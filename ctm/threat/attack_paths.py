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
    """Build deterministic same-asset candidate correlations, not attack chains.

    Findings are correlated only when they belong to the same asset and at
    least one finding explicitly declares internet-facing exposure. The set is
    unordered: this function has no evidence that one finding enables another.
    """
    grouped: dict[str, list[Any]] = {}
    for finding in findings:
        grouped.setdefault(finding.asset_id, []).append(finding)

    paths: list[AttackPath] = []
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

    return sorted(paths, key=lambda path: path.path_score, reverse=True)
