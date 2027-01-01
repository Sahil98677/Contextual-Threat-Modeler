from .. import __version__
from ..compliance import compliance_summary, finding_compliance_controls
from ..decision.decision_engine import risk_level
from .remediation import build_remediation_plan

RISK_COLORS = {
    "CRITICAL": "\033[91m",
    "HIGH": "\033[93m",
    "MEDIUM": "\033[94m",
    "LOW": "\033[96m",
}
RESET = "\033[0m"


def render_console(results, trend=None, color: bool = False) -> str:
    results = list(results)
    remediation = {
        item["finding_id"]: item for item in build_remediation_plan(results)
    }
    paths = []
    seen = set()
    lines = ["", "=" * 78, f"              CTM SECURITY DECISION ENGINE v{__version__}", "=" * 78]
    for i, finding in enumerate(results, start=1):
        for path in finding.attack_paths:
            if path.get("path_id") not in seen:
                seen.add(path.get("path_id")); paths.append(path)
        level = risk_level(finding.score)
        level_text = (
            f"{RISK_COLORS.get(level, '')}{level}{RESET}" if color else level
        )
        lines.extend([
            f"\n[{i:02d}] {level_text} | {finding.score:.1f}/100 | {finding.decision}",
            f"  {finding.method} {finding.path} [{finding.endpoint_type}]",
            f"  Likelihood: {finding.likelihood:.2f}/10 | Impact: {finding.impact:.2f}/10 | Confidence: {finding.confidence:.0%}",
            f"  Threats: {', '.join(finding.threats) or 'None'}",
            f"  ATT&CK: {', '.join(finding.attack_techniques) or 'No direct mapping'}",
            "  Compliance: " + (
                ", ".join(
                    f"{ctrl['framework']} {ctrl['control_id']}"
                    for ctrl in finding_compliance_controls(finding)
                )
                or "None mapped"
            ),
            f"  Attack paths: {len(finding.attack_paths)}",
            "  Why: " + (" ".join(finding.rationale[:3]) or "No additional rationale."),
            f"  Remediation: {remediation[finding.id]['priority']} - {remediation[finding.id]['action']}",
        ])
    if paths:
        lines.extend(["", "ATTACK PATHS", "-" * 78])
        for path in paths:
            path_level = risk_level(path["path_score"])
            path_level_text = (
                f"{RISK_COLORS.get(path_level, '')}{path_level}{RESET}"
                if color
                else path_level
            )
            lines.append(f"  {path['path_id']} | {path_level_text} | {path['path_score']:.1f}/100")
            lines.append(f"    Classification: {path['classification']} (confirmed: {path['confirmed']})")
            lines.append("    Candidate summary: " + " | ".join(path["nodes"]))
            lines.append(f"    Correlation: {path['relationship']}")
            for limitation in path["limitations"]:
                lines.append(f"    Limitation: {limitation}")
    if trend:
        lines.extend(["", "RISK TREND", "-" * 78])
        lines.append(f"  Status: {trend['status']}")
        if trend.get("available"):
            delta = trend["average_score_delta"]
            lines.append(f"  Average risk delta: {delta:+.1f}")
            lines.append(f"  Previous snapshot: {trend['previous_timestamp']}")
            for asset in trend.get("assets", []):
                value = "n/a" if asset["delta"] is None else f"{asset['delta']:+.1f}"
                lines.append(f"  {asset['asset_id']}: {asset['status']} ({value})")
        else:
            lines.append("  No previous snapshot available; this run establishes the baseline.")
    compliance = compliance_summary(results)
    lines.extend(["", "COMPLIANCE MAPPING", "-" * 78])
    if compliance["frameworks"]:
        lines.append(
            f"  Mapped findings: {compliance['findings_with_controls']}/{compliance['total_findings']}"
        )
        for framework, count in compliance["frameworks"].items():
            lines.append(f"  {framework}: {count} control mappings")
        lines.append("  Heuristic CWE mappings; not a formal compliance assessment.")
    else:
        lines.append("  No compliance controls mapped for this dataset.")
    lines.extend(["", "=" * 78, f"Findings analyzed: {len(results)}", f"Attack paths correlated: {len(paths)}"])
    return "\n".join(lines)
