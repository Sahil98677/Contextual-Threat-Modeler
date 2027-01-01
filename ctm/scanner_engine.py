"""Unified scanner-to-CTM execution pipeline."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from adapters.registry import parse_export_with_diagnostics

from .context.asset import build_asset
from .decision.decision_engine import decide
from .enrichment import PublicEnrichmentProvider
from .models import Finding
from .scanner import normalize_scanner_records
from .scoring.risk import calculate_risk
from .compliance import enrich_finding_with_compliance
from .false_positives import reduce_false_positives
from .threat.attack_paths import build_correlated_attack_paths
from .threat.mapping import apply_threat_mappings


def _ingestion_summary(
    records: list[dict[str, Any]],
    diagnostics: list[dict[str, Any]],
) -> dict[str, Any]:
    warning_counts: dict[str, int] = {}
    for diagnostic in diagnostics:
        code = str(diagnostic.get("code", "unknown"))
        warning_counts[code] = warning_counts.get(code, 0) + 1
    dropped = warning_counts.get("duplicate_finding", 0)
    analyzed = len(records)
    return {
        "records_parsed": analyzed + dropped,
        "records_analyzed": analyzed,
        "records_dropped": dropped,
        "warning_count": len(diagnostics),
        "warning_codes": dict(sorted(warning_counts.items())),
        "warnings": diagnostics,
    }


def run_scanner_with_diagnostics(
    scanner: str,
    export_path: str | Path,
    enrichment: PublicEnrichmentProvider | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    """Run the complete pipeline and return structured ingestion quality data."""
    records, diagnostics = parse_export_with_diagnostics(scanner, export_path)
    findings = analyze_scanner_records(records, scanner, enrichment)
    return findings, _ingestion_summary(records, diagnostics)


def analyze_scanner_records(
    records: list[dict[str, Any]],
    scanner: str,
    enrichment: PublicEnrichmentProvider | None = None,
) -> list[Finding]:
    """Run already-parsed scanner records through the complete CTM engine."""
    normalized = normalize_scanner_records(records, scanner)

    assets = {
        key: build_asset(value)
        for key, value in normalized["assets"].items()
    }

    results: list[Finding] = []

    for raw in normalized["findings"]:
        finding = Finding(**raw)
        asset = assets.get(
            finding.asset_id,
            build_asset({"id": finding.asset_id, "name": finding.asset_id}),
        )

        apply_threat_mappings(finding)
        enrich_finding_with_compliance(finding)

        cves = [
            cve.strip()
            for cve in str(finding.vulnerability.get("cve", "")).split(",")
            if cve.strip()
        ]
        if enrichment is not None and cves:
            finding.vulnerability["enrichment"] = enrichment.enrich(cves)

        calculate_risk(finding, asset)
        finding.decision = decide(finding.score, finding.confidence)
        results.append(finding)

    # False positive reduction: confidence adjustment, deduplication, filtering
    fp_result = reduce_false_positives(results, min_confidence=0.0, enable_dedup=True)
    results = fp_result["findings"]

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


def run_scanner(
    scanner: str,
    export_path: str | Path,
) -> list[Finding]:
    """Parse one scanner export and run it through the complete CTM engine."""
    findings, _ = run_scanner_with_diagnostics(scanner, export_path)
    return findings


def run_scanner_dicts(
    scanner: str,
    export_path: str | Path,
) -> list[dict[str, Any]]:
    """Convenience wrapper returning JSON-serializable finding dictionaries."""
    return [finding.to_dict() for finding in run_scanner(scanner, export_path)]
