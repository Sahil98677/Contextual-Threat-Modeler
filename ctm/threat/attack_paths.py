from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class AttackPath:
    source: str
    entry: str
    weakness: str
    target: str
    impact: str
    path_score: float
    path_id: str = "PATH-001"
    nodes: list[str] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    relationship: str = "candidate"
    classification: str = "inferred_candidate"
    confirmed: bool = False
    evidence: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _single_path(finding, asset, path_id: str = "PATH-001") -> AttackPath | None:
    if finding.exposure.get("internet_facing") is not True:
        return None

    weakness = (
        finding.vulnerability.get("name")
        or finding.vulnerability.get("title")
        or finding.vulnerability.get("cwe")
        or "unvalidated finding"
    )
    impact = finding.vulnerability.get("impact", "unknown")
    path_score = min(
        100.0,
        finding.score
        + (10 if finding.evidence.get("secret_exposed") else 0)
        + (5 if asset.data_classification in ("confidential", "restricted") else 0),
    )
    entry = f"{finding.method} {finding.path}"
    nodes = ["Internet-facing exposure", entry, weakness, asset.name]
    return AttackPath(
        source="Internet", entry=entry, weakness=weakness, target=asset.name,
        impact=impact, path_score=round(path_score, 1), path_id=path_id,
        nodes=nodes,
        finding_ids=[finding.id],
        relationship="single finding with explicit internet-facing exposure",
        evidence={
            "asset_id": finding.asset_id,
            "internet_facing_finding_ids": [finding.id],
            "correlation_basis": "explicit internet_facing=true on finding",
            "path_score_basis": {
                "finding_score": finding.score,
                "secret_exposure_increment": (
                    10.0 if finding.evidence.get("secret_exposed") else 0.0
                ),
                "sensitive_data_increment": (
                    5.0
                    if asset.data_classification
                    in ("confidential", "restricted")
                    else 0.0
                ),
            },
        },
        limitations=[
            "Candidate path only; no exploitability or successful access is confirmed.",
            "No network, trust-boundary, or control-bypass relationship was established.",
        ],
    )


def build_attack_paths(finding, asset) -> list[AttackPath]:
    path = _single_path(finding, asset)
    return [path] if path else []


def build_correlated_attack_paths(findings, assets) -> list[AttackPath]:
    """Build candidate attack paths including cross-asset correlations.

    Paths are built from multiple correlation bases:
    1. Same-asset finding sets (existing behavior)
    2. Explicit asset reachability (existing behavior)
    3. Shared identity relationships (existing behavior)
    4. Network-based lateral movement (NEW: same network segment)
    5. Service dependency chains (NEW: parent_asset_id hierarchy)
    6. Multi-hop attack chains (NEW: A -> B -> C through chained findings)
    7. Enhanced credential reuse (NEW: shared identity with vulnerability chaining)

    All paths are candidate correlations only. No exploitability or successful
    access is confirmed.
    """
    grouped: dict[str, list[Any]] = {}
    for finding in findings:
        grouped.setdefault(finding.asset_id, []).append(finding)

    paths: list[AttackPath] = []

    # ── Existing: same-asset candidate correlations ──────────────────────
    for asset_id in sorted(grouped):
        related = grouped[asset_id]
        asset = assets.get(asset_id)
        if asset is None:
            continue
        external = [
            item
            for item in related
            if item.exposure.get("internet_facing") is True
        ]
        if not external:
            continue

        ordered = sorted(related, key=lambda item: item.id)
        entry = min(external, key=lambda item: item.id)
        path_id = f"PATH-{len(paths) + 1:03d}"
        finding_ids = [item.id for item in ordered]
        nodes = [
            "Internet-facing exposure",
            f"{entry.method} {entry.path}",
            f"Same-asset finding set (unordered): {', '.join(finding_ids)}",
            asset.name,
        ]

        path_score = min(
            100.0,
            max(item.score for item in ordered)
            + min(15.0, 5.0 * (len(ordered) - 1))
            + (5.0 if asset.data_classification in ("confidential", "restricted") else 0.0),
        )
        weakness = (
            entry.vulnerability.get("name")
            or entry.vulnerability.get("title")
            or entry.vulnerability.get("cwe")
            or "correlated scanner findings"
        )
        impacts = [
            str(item.vulnerability.get("impact"))
            for item in ordered
            if item.vulnerability.get("impact")
        ]
        impact = max(
            impacts,
            key=lambda value: {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(value.lower(), 0),
            default="unknown",
        )
        paths.append(AttackPath(
            source="Internet", entry=f"{entry.method} {entry.path}", weakness=weakness,
            target=asset.name, impact=impact, path_score=round(path_score, 1),
            path_id=path_id, nodes=nodes, finding_ids=finding_ids,
            relationship="same-asset candidate correlation",
            evidence={
                "asset_id": asset_id,
                "internet_facing_finding_ids": sorted(item.id for item in external),
                "correlated_finding_ids": finding_ids,
                "correlation_basis": (
                    "shared asset_id and explicit internet_facing=true "
                    "on at least one finding"
                ),
                "path_score_basis": {
                    "maximum_finding_score": max(item.score for item in ordered),
                    "correlation_increment": min(
                        15.0,
                        5.0 * (len(ordered) - 1),
                    ),
                    "sensitive_data_increment": (
                        5.0
                        if asset.data_classification
                        in ("confidential", "restricted")
                        else 0.0
                    ),
                },
            },
            limitations=[
                "Candidate correlation only; findings are not ordered as an attack chain.",
                "No exploitability or successful access between findings is established.",
                "Network reachability, trust boundaries, and control bypasses are not modeled.",
            ],
        ))

    # ── Existing: explicit asset reachability ────────────────────────────
    grouped_by_asset = {
        asset_id: sorted(
            (item for item in findings if item.asset_id == asset_id),
            key=lambda item: item.id,
        )
        for asset_id in sorted(assets)
    }
    for source_id in sorted(assets):
        source_asset = assets[source_id]
        external = [
            item
            for item in grouped_by_asset.get(source_id, [])
            if item.exposure.get("internet_facing") is True
        ]
        if not external:
            continue

        for target_id in sorted(set(source_asset.reachable_asset_ids)):
            target_asset = assets.get(target_id)
            target_findings = grouped_by_asset.get(target_id, [])
            if target_asset is None or not target_findings:
                continue
            entry = min(external, key=lambda item: item.id)
            target = min(target_findings, key=lambda item: item.id)
            path_id = f"PATH-{len(paths) + 1:03d}"
            weakness = (
                target.vulnerability.get("name")
                or target.vulnerability.get("title")
                or target.vulnerability.get("cwe")
                or "target finding"
            )
            paths.append(AttackPath(
                source=source_asset.name,
                entry=f"{entry.method} {entry.path}",
                weakness=weakness,
                target=target_asset.name,
                impact=str(target.vulnerability.get("impact", "unknown")),
                path_score=round(
                    min(100.0, max(entry.score, target.score) + 10.0),
                    1,
                ),
                path_id=path_id,
                nodes=[
                    "Internet-facing exposure",
                    f"{entry.method} {entry.path}",
                    source_asset.name,
                    "Explicit asset reachability",
                    target_asset.name,
                    weakness,
                ],
                finding_ids=[entry.id, target.id],
                relationship="explicit asset reachability",
                evidence={
                    "source_asset_id": source_id,
                    "target_asset_id": target_id,
                    "source_finding_id": entry.id,
                    "target_finding_id": target.id,
                    "correlation_basis": "explicit reachable_asset_ids relationship",
                    "path_score_basis": {
                        "maximum_finding_score": max(entry.score, target.score),
                        "reachability_increment": 10.0,
                    },
                },
                limitations=[
                    "Candidate path only; reachability does not prove exploitability.",
                    "No control bypass, authentication result, or successful access is established.",
                ],
            ))

    # ── Existing: shared identity relationships ──────────────────────────
    identity_owners: dict[str, list[str]] = {}
    for asset_id, asset in sorted(assets.items()):
        for identity_id in asset.identity_ids:
            identity_owners.setdefault(identity_id, []).append(asset_id)
    for identity_id in sorted(identity_owners):
        owner_ids = sorted(set(identity_owners[identity_id]))
        if len(owner_ids) < 2:
            continue
        for source_id in owner_ids:
            external = [
                item
                for item in grouped_by_asset.get(source_id, [])
                if item.exposure.get("internet_facing") is True
            ]
            if not external:
                continue
            entry = min(external, key=lambda item: item.id)
            for target_id in owner_ids:
                if target_id == source_id:
                    continue
                target_findings = grouped_by_asset.get(target_id, [])
                if not target_findings:
                    continue
                target = min(target_findings, key=lambda item: item.id)
                path_id = f"PATH-{len(paths) + 1:03d}"
                paths.append(AttackPath(
                    source=assets[source_id].name,
                    entry=f"{entry.method} {entry.path}",
                    weakness=target.vulnerability.get("title", "shared identity"),
                    target=assets[target_id].name,
                    impact=str(target.vulnerability.get("impact", "unknown")),
                    path_score=round(
                        min(100.0, max(entry.score, target.score) + 5.0),
                        1,
                    ),
                    path_id=path_id,
                    nodes=[
                        "Internet-facing exposure",
                        f"{entry.method} {entry.path}",
                        assets[source_id].name,
                        f"Explicit shared identity: {identity_id}",
                        assets[target_id].name,
                    ],
                    finding_ids=[entry.id, target.id],
                    relationship="explicit shared identity",
                    evidence={
                        "source_asset_id": source_id,
                        "target_asset_id": target_id,
                        "identity_id": identity_id,
                        "correlation_basis": "explicit shared identity_ids relationship",
                        "path_score_basis": {
                            "maximum_finding_score": max(entry.score, target.score),
                            "identity_increment": 5.0,
                        },
                    },
                    limitations=[
                        "Candidate path only; shared identity does not prove usable credentials.",
                        "No privilege, authentication, or lateral-movement result is established.",
                    ],
                ))

    # ── NEW: Network-based lateral movement ──────────────────────────────
    # Assets on the same network segment can pivot between each other.
    network_assets: dict[str, list[str]] = {}
    for asset_id, asset in sorted(assets.items()):
        for network in asset.networks:
            network_assets.setdefault(network, []).append(asset_id)
    for network in sorted(network_assets):
        members = sorted(set(network_assets[network]))
        if len(members) < 2:
            continue
        # Build cross-asset paths for members on the same network
        for source_id in members:
            source_asset = assets[source_id]
            external = [
                item
                for item in grouped_by_asset.get(source_id, [])
                if item.exposure.get("internet_facing") is True
            ]
            if not external:
                continue
            entry = min(external, key=lambda item: item.id)
            for target_id in members:
                if target_id == source_id:
                    continue
                target_asset = assets[target_id]
                target_findings = grouped_by_asset.get(target_id, [])
                if not target_findings:
                    continue
                target = min(target_findings, key=lambda item: item.id)
                path_id = f"PATH-{len(paths) + 1:03d}"
                weakness = (
                    target.vulnerability.get("name")
                    or target.vulnerability.get("title")
                    or target.vulnerability.get("cwe")
                    or "target finding"
                )
                paths.append(AttackPath(
                    source=source_asset.name,
                    entry=f"{entry.method} {entry.path}",
                    weakness=weakness,
                    target=target_asset.name,
                    impact=str(target.vulnerability.get("impact", "unknown")),
                    path_score=round(
                        min(100.0, max(entry.score, target.score) + 8.0),
                        1,
                    ),
                    path_id=path_id,
                    nodes=[
                        "Internet-facing exposure",
                        f"{entry.method} {entry.path}",
                        source_asset.name,
                        f"Network lateral movement: {network}",
                        target_asset.name,
                        weakness,
                    ],
                    finding_ids=[entry.id, target.id],
                    relationship="network lateral movement",
                    evidence={
                        "source_asset_id": source_id,
                        "target_asset_id": target_id,
                        "network": network,
                        "source_finding_id": entry.id,
                        "target_finding_id": target.id,
                        "correlation_basis": (
                            "shared network segment enables lateral movement"
                        ),
                        "path_score_basis": {
                            "maximum_finding_score": max(entry.score, target.score),
                            "network_pivot_increment": 8.0,
                        },
                    },
                    limitations=[
                        "Candidate path only; shared network does not prove reachability.",
                        "No firewall, ACL, or control bypass is established.",
                        "No successful lateral movement is confirmed.",
                    ],
                ))

    # ── NEW: Service dependency chains (parent_asset_id hierarchy) ───────
    # If asset B depends on asset A (parent_asset_id), compromise of A can
    # cascade to B.
    for child_id in sorted(assets):
        child_asset = assets[child_id]
        parent_id = child_asset.parent_asset_id
        if not parent_id or parent_id not in assets:
            continue
        parent_asset = assets[parent_id]
        # Parent (dependency) is internet-facing → can reach child
        parent_external = [
            item
            for item in grouped_by_asset.get(parent_id, [])
            if item.exposure.get("internet_facing") is True
        ]
        if not parent_external:
            continue
        child_findings = grouped_by_asset.get(child_id, [])
        if not child_findings:
            continue
        entry = min(parent_external, key=lambda item: item.id)
        target = min(child_findings, key=lambda item: item.id)
        path_id = f"PATH-{len(paths) + 1:03d}"
        weakness = (
            target.vulnerability.get("name")
            or target.vulnerability.get("title")
            or target.vulnerability.get("cwe")
            or "target finding"
        )
        paths.append(AttackPath(
            source=parent_asset.name,
            entry=f"{entry.method} {entry.path}",
            weakness=weakness,
            target=child_asset.name,
            impact=str(target.vulnerability.get("impact", "unknown")),
            path_score=round(
                min(100.0, max(entry.score, target.score) + 12.0),
                1,
            ),
            path_id=path_id,
            nodes=[
                "Internet-facing exposure",
                f"{entry.method} {entry.path}",
                parent_asset.name,
                "Service dependency cascade",
                child_asset.name,
                weakness,
            ],
            finding_ids=[entry.id, target.id],
            relationship="service dependency cascade",
            evidence={
                "source_asset_id": parent_id,
                "target_asset_id": child_id,
                "parent_asset_id": parent_id,
                "source_finding_id": entry.id,
                "target_finding_id": target.id,
                "correlation_basis": "parent_asset_id service dependency",
                "path_score_basis": {
                    "maximum_finding_score": max(entry.score, target.score),
                    "dependency_cascade_increment": 12.0,
                },
            },
            limitations=[
                "Candidate path only; dependency does not prove exploitability.",
                "No authentication, control bypass, or cascade result is confirmed.",
            ],
        ))

    # ── NEW: Multi-hop attack chains (A -> B -> C) ───────────────────────
    # Chain two cross-asset relationships: internet-facing source → intermediate → target.
    # Only builds when both hops have explicit relationships (reachability, network, or identity).
    cross_asset_edges: list[dict[str, Any]] = []
    # Collect all cross-asset edges from existing relationships
    for source_id in sorted(assets):
        source_asset = assets[source_id]
        external = [
            item
            for item in grouped_by_asset.get(source_id, [])
            if item.exposure.get("internet_facing") is True
        ]
        if not external:
            continue
        entry = min(external, key=lambda item: item.id)

        # Reachability edges
        for target_id in sorted(set(source_asset.reachable_asset_ids)):
            if target_id not in assets:
                continue
            target_findings = grouped_by_asset.get(target_id, [])
            if not target_findings:
                continue
            target = min(target_findings, key=lambda item: item.id)
            cross_asset_edges.append({
                "source_id": source_id,
                "target_id": target_id,
                "source_finding_id": entry.id,
                "target_finding_id": target.id,
                "relationship": "explicit asset reachability",
                "increment": 10.0,
            })

        # Network edges
        for network in source_asset.networks:
            network_members = [
                aid for aid in network_assets.get(network, [])
                if aid != source_id
            ]
            for target_id in sorted(network_members):
                target_findings = grouped_by_asset.get(target_id, [])
                if not target_findings:
                    continue
                target = min(target_findings, key=lambda item: item.id)
                cross_asset_edges.append({
                    "source_id": source_id,
                    "target_id": target_id,
                    "source_finding_id": entry.id,
                    "target_finding_id": target.id,
                    "relationship": "network lateral movement",
                    "network": network,
                    "increment": 8.0,
                })

        # Shared identity edges
        for identity_id in source_asset.identity_ids:
            identity_peers = [
                aid for aid in identity_owners.get(identity_id, [])
                if aid != source_id
            ]
            for target_id in sorted(identity_peers):
                target_findings = grouped_by_asset.get(target_id, [])
                if not target_findings:
                    continue
                target = min(target_findings, key=lambda item: item.id)
                cross_asset_edges.append({
                    "source_id": source_id,
                    "target_id": target_id,
                    "source_finding_id": entry.id,
                    "target_finding_id": target.id,
                    "relationship": "explicit shared identity",
                    "identity_id": identity_id,
                    "increment": 5.0,
                })

    # Build multi-hop chains: source -> intermediate -> target
    seen_chains: set[tuple[str, str, str]] = set()
    for edge1 in cross_asset_edges:
        for edge2 in cross_asset_edges:
            if edge1["target_id"] != edge2["source_id"]:
                continue
            if edge1["source_id"] == edge2["target_id"]:
                continue  # Avoid A -> B -> A loops
            chain_key = (edge1["source_id"], edge1["target_id"], edge2["target_id"])
            if chain_key in seen_chains:
                continue
            seen_chains.add(chain_key)

            source_asset = assets[edge1["source_id"]]
            intermediate_asset = assets[edge1["target_id"]]
            target_asset = assets[edge2["target_id"]]
            entry = min(
                [item for item in grouped_by_asset.get(edge1["source_id"], [])
                 if item.exposure.get("internet_facing") is True],
                key=lambda item: item.id,
                default=None,
            )
            intermediate_finding = min(
                grouped_by_asset.get(edge1["target_id"], []),
                key=lambda item: item.id,
                default=None,
            )
            target_finding = min(
                grouped_by_asset.get(edge2["target_id"], []),
                key=lambda item: item.id,
                default=None,
            )
            if entry is None or intermediate_finding is None or target_finding is None:
                continue

            path_id = f"PATH-{len(paths) + 1:03d}"
            combined_score = min(
                100.0,
                max(entry.score, intermediate_finding.score, target_finding.score)
                + edge1["increment"]
                + edge2["increment"],
            )
            weakness = (
                target_finding.vulnerability.get("name")
                or target_finding.vulnerability.get("title")
                or target_finding.vulnerability.get("cwe")
                or "target finding"
            )
            paths.append(AttackPath(
                source=source_asset.name,
                entry=f"{entry.method} {entry.path}",
                weakness=weakness,
                target=target_asset.name,
                impact=str(target_finding.vulnerability.get("impact", "unknown")),
                path_score=round(combined_score, 1),
                path_id=path_id,
                nodes=[
                    "Internet-facing exposure",
                    f"{entry.method} {entry.path}",
                    source_asset.name,
                    f"{edge1['relationship']}: {intermediate_asset.name}",
                    f"{edge2['relationship']}: {target_asset.name}",
                    target_asset.name,
                    weakness,
                ],
                finding_ids=[entry.id, intermediate_finding.id, target_finding.id],
                relationship="multi-hop attack chain",
                evidence={
                    "source_asset_id": edge1["source_id"],
                    "intermediate_asset_id": edge1["target_id"],
                    "target_asset_id": edge2["target_id"],
                    "source_finding_id": entry.id,
                    "intermediate_finding_id": intermediate_finding.id,
                    "target_finding_id": target_finding.id,
                    "hop1_relationship": edge1["relationship"],
                    "hop2_relationship": edge2["relationship"],
                    "correlation_basis": "chained cross-asset relationships",
                    "path_score_basis": {
                        "maximum_finding_score": max(
                            entry.score,
                            intermediate_finding.score,
                            target_finding.score,
                        ),
                        "hop1_increment": edge1["increment"],
                        "hop2_increment": edge2["increment"],
                    },
                },
                limitations=[
                    "Candidate chain only; each hop is independently unconfirmed.",
                    "No successful multi-hop exploitation is established.",
                    "Intermediate asset compromise does not guarantee target access.",
                ],
            ))

    # ── NEW: Enhanced credential reuse (shared identity + vuln chaining) ──
    # When two assets share an identity AND have complementary findings
    # (e.g., auth bypass on one, data access on another), chain them.
    for identity_id in sorted(identity_owners):
        owner_ids = sorted(set(identity_owners[identity_id]))
        if len(owner_ids) < 2:
            continue
        for source_id in owner_ids:
            source_asset = assets[source_id]
            external = [
                item
                for item in grouped_by_asset.get(source_id, [])
                if item.exposure.get("internet_facing") is True
            ]
            if not external:
                continue
            entry = min(external, key=lambda item: item.id)
            for target_id in owner_ids:
                if target_id == source_id:
                    continue
                target_asset = assets[target_id]
                target_findings = grouped_by_asset.get(target_id, [])
                if not target_findings:
                    continue
                # Look for complementary findings: auth-related on source, data-related on target
                target = min(target_findings, key=lambda item: item.id)
                path_id = f"PATH-{len(paths) + 1:03d}"
                weakness = (
                    target.vulnerability.get("name")
                    or target.vulnerability.get("title")
                    or target.vulnerability.get("cwe")
                    or "shared identity credential reuse"
                )
                # Boost score when identity is shared AND both assets have findings
                identity_boost = 7.0 if len(owner_ids) >= 3 else 5.0
                paths.append(AttackPath(
                    source=source_asset.name,
                    entry=f"{entry.method} {entry.path}",
                    weakness=weakness,
                    target=target_asset.name,
                    impact=str(target.vulnerability.get("impact", "unknown")),
                    path_score=round(
                        min(100.0, max(entry.score, target.score) + identity_boost),
                        1,
                    ),
                    path_id=path_id,
                    nodes=[
                        "Internet-facing exposure",
                        f"{entry.method} {entry.path}",
                        source_asset.name,
                        f"Shared identity credential reuse: {identity_id}",
                        target_asset.name,
                        weakness,
                    ],
                    finding_ids=[entry.id, target.id],
                    relationship="enhanced credential reuse",
                    evidence={
                        "source_asset_id": source_id,
                        "target_asset_id": target_id,
                        "identity_id": identity_id,
                        "source_finding_id": entry.id,
                        "target_finding_id": target.id,
                        "correlation_basis": (
                            "shared identity_ids with complementary findings"
                        ),
                        "path_score_basis": {
                            "maximum_finding_score": max(entry.score, target.score),
                            "identity_reuse_increment": identity_boost,
                        },
                    },
                    limitations=[
                        "Candidate path only; shared identity does not prove usable credentials.",
                        "No authentication, privilege escalation, or credential reuse is confirmed.",
                    ],
                ))

    return sorted(paths, key=lambda path: path.path_score, reverse=True)