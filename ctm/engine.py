from typing import Any

from .context.asset import build_asset
from .decision.decision_engine import decide
from .ingestion import load_inputs, normalize
from .models import Finding
from .scoring.risk import calculate_risk
from .compliance import enrich_finding_with_compliance
from .threat.attack_paths import build_correlated_attack_paths
from .threat.mapping import apply_threat_mappings


def run(input_dir: str = "mock_inputs"):
    data = normalize(load_inputs(input_dir))
    assets = {key: build_asset(value) for key, value in data["assets"].items()}
    results = []
    for raw in data["findings"]:
        finding = Finding(**raw)
        asset = assets.get(finding.asset_id, build_asset({"id": finding.asset_id, "name": finding.asset_id}))
        apply_threat_mappings(finding)
        enrich_finding_with_compliance(finding)
        calculate_risk(finding, asset)
        finding.decision = decide(finding.score, finding.confidence)
        results.append(finding)

    correlated_paths = build_correlated_attack_paths(results, assets)
    by_finding: dict[str, list[dict[str, Any]]] = {
        finding.id: [] for finding in results
    }
    for path in correlated_paths:
        for finding_id in path.finding_ids:
            by_finding.setdefault(finding_id, []).append(path.to_dict())
    for finding in results:
        finding.attack_paths = by_finding.get(finding.id, [])
    return sorted(results, key=lambda item: item.score, reverse=True)
