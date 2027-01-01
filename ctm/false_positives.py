"""False positive reduction for CTM findings.

Provides:
1. Duplicate finding detection and merging (same CWE + same asset)
2. Confidence-based filtering (optionally drop low-confidence findings)
3. Validation-aware confidence adjustment (boosted for independently verified findings)

All functions are deterministic and preserve finding ordering.
"""

from __future__ import annotations

from typing import Any


def _cwe_key(finding: Any) -> str:
    """Extract a normalized CWE key from a finding for deduplication."""
    vuln = getattr(finding, "vulnerability", {}) or {}
    cwe = vuln.get("cwe", "")
    if not cwe:
        return ""
    # Normalize: uppercase, strip whitespace, take first CWE if comma-separated
    normalized = cwe.strip().upper()
    if "," in normalized:
        normalized = normalized.split(",")[0].strip()
    return normalized


def _fingerprint(finding: Any) -> str:
    """Create a deterministic fingerprint for duplicate detection.

    Two findings are duplicates when they share the same asset and CWE.
    When no CWE is available, fall back to asset + path to avoid
    over-merging distinct findings on the same asset.
    This is conservative: it won't merge findings on different assets or
    with different weakness classes.
    """
    asset_id = getattr(finding, "asset_id", "")
    cwe = _cwe_key(finding)
    if cwe:
        return f"{asset_id}|{cwe}"
    # No CWE: use path as secondary differentiator
    path = getattr(finding, "path", "")
    return f"{asset_id}|NO-CWE|{path}"


def deduplicate_findings(findings: list[Any]) -> tuple[list[Any], list[dict[str, Any]]]:
    """Merge duplicate findings (same asset_id + same CWE).

    When duplicates are found, the finding with the highest score is kept.
    Duplicate findings are noted in the kept finding's rationale.

    Returns:
        (deduplicated_findings, duplicate_records)
        where duplicate_records describes what was merged and into what.
    """
    seen: dict[str, Any] = {}
    duplicates: list[dict[str, Any]] = []
    result: list[Any] = []

    for finding in findings:
        key = _fingerprint(finding)
        if not key:
            # No CWE or asset: cannot deduplicate, keep as-is
            result.append(finding)
            continue

        if key in seen:
            existing = seen[key]
            # Keep the higher-scoring finding
            if finding.score >= existing.score:
                kept = finding
                dropped = existing
                seen[key] = finding
                # Replace in result
                result = [f if f is not existing else kept for f in result]
            else:
                kept = existing
                dropped = finding

            duplicates.append({
                "kept_finding_id": kept.id,
                "dropped_finding_id": dropped.id,
                "dropped_score": dropped.score,
                "reason": "duplicate_cwe_on_same_asset",
                "cwe": _cwe_key(dropped),
            })

            # Add rationale note about the merge
            merge_note = (
                f"Merged with duplicate finding {dropped.id} "
                f"(score {dropped.score})"
            )
            if merge_note not in kept.rationale:
                kept.rationale.append(merge_note)
        else:
            seen[key] = finding
            result.append(finding)

    return result, duplicates


def adjust_confidence_for_validation(finding: Any) -> None:
    """Boost confidence for findings with independent validation evidence.

    Modifies the finding in-place. Findings with independently verified
    validation provenance get a confidence boost. Findings with only
    scanner-reported status get a slight reduction to reflect uncertainty.
    """
    evidence = getattr(finding, "evidence", {}) or {}
    provenance = evidence.get("validation_provenance", {}) or {}
    status_origin = provenance.get("status_origin", "ctm_defaulted")
    independently_verified = provenance.get("independently_verified", False)

    current = finding.confidence

    if independently_verified:
        # Independently verified findings are more trustworthy
        finding.confidence = min(1.0, round(current + 0.15, 2))
    elif status_origin == "scanner_reported":
        # Scanner-reported-only findings are less certain
        finding.confidence = max(0.0, round(current - 0.10, 2))
    # ctm_defaulted: no adjustment


def filter_by_confidence(
    findings: list[Any],
    min_confidence: float = 0.0,
) -> tuple[list[Any], list[dict[str, Any]]]:
    """Filter findings below a minimum confidence threshold.

    Returns:
        (filtered_findings, filtered_out_records)
    """
    kept: list[Any] = []
    filtered_out: list[dict[str, Any]] = []

    for finding in findings:
        if finding.confidence >= min_confidence:
            kept.append(finding)
        else:
            filtered_out.append({
                "finding_id": finding.id,
                "dropped_confidence": finding.confidence,
                "min_confidence": min_confidence,
                "reason": "below_confidence_threshold",
            })

    return kept, filtered_out


def reduce_false_positives(
    findings: list[Any],
    min_confidence: float = 0.0,
    enable_dedup: bool = True,
) -> dict[str, Any]:
    """Run the full false positive reduction pipeline.

    Steps:
    1. Adjust confidence for validation evidence
    2. Deduplicate findings (same asset + same CWE)
    3. Filter by minimum confidence

    Returns a dict with:
        - findings: the reduced finding list
        - dedup_duplicates: records of merged duplicates
        - filter_filtered_out: records of confidence-filtered findings
    """
    # Step 1: Confidence adjustment
    for finding in findings:
        adjust_confidence_for_validation(finding)

    # Step 2: Deduplication
    if enable_dedup:
        findings, dedup_duplicates = deduplicate_findings(findings)
    else:
        dedup_duplicates = []

    # Step 3: Confidence filtering
    findings, filter_filtered_out = filter_by_confidence(
        findings, min_confidence=min_confidence
    )

    return {
        "findings": findings,
        "dedup_duplicates": dedup_duplicates,
        "filter_filtered_out": filter_filtered_out,
    }