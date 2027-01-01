"""Compliance framework mappings for CTM findings.

Maps Common Weakness Enumeration (CWE) identifiers to security compliance
controls across major frameworks:

- NIST Cybersecurity Framework (CSF) v1.1
- ISO/IEC 27001:2022
- SOC 2 Trust Services Criteria
- PCI DSS v4.0

Mappings are heuristic and intended to help security teams map findings to
their compliance obligations. They are not a substitute for a formal
compliance assessment.

All mappings are intentionally conservative: a CWE maps to a control only
when the weakness class clearly relates to that control's domain.
"""

from __future__ import annotations

from typing import Any

# CWE -> list of (framework, control_id, control_name)
# Framework codes: NIST-CSF, ISO-27001, SOC2, PCI-DSS
_CWE_TO_COMPLIANCE: dict[str, list[tuple[str, str, str]]] = {
    # Injection
    "CWE-89": [  # SQL Injection
        ("NIST-CSF", "PR.AC-6", "Identity and credentials management"),
        ("ISO-27001", "A.8.23", "Web filtering"),
        ("SOC2", "CC6.1", "Logical and physical access controls"),
        ("PCI-DSS", "6.5.1", "Injection vulnerabilities"),
    ],
    "CWE-78": [  # OS Command Injection
        ("NIST-CSF", "PR.AC-6", "Identity and credentials management"),
        ("ISO-27001", "A.8.23", "Web filtering"),
        ("SOC2", "CC6.1", "Logical and physical access controls"),
        ("PCI-DSS", "6.5.2", "Buffer overflows"),
    ],
    "CWE-79": [  # Cross-Site Scripting
        ("NIST-CSF", "PR.AC-6", "Identity and credentials management"),
        ("ISO-27001", "A.8.23", "Web filtering"),
        ("SOC2", "CC6.1", "Logical and physical access controls"),
        ("PCI-DSS", "6.5.2", "Broken authentication"),
    ],
    # Broken Access Control
    "CWE-287": [  # Improper Authentication
        ("NIST-CSF", "PR.AC-7", "Identity and authentication management"),
        ("ISO-27001", "A.9.2.1", "User registration and de-registration"),
        ("SOC2", "CC6.2", "User access provisioning"),
        ("PCI-DSS", "8.2", "User identification and authentication"),
    ],
    "CWE-276": [  # Incorrect Default Permissions
        ("NIST-CSF", "PR.AC-4", "Data security"),
        ("ISO-27001", "A.9.1.2", "Access to networks and network services"),
        ("SOC2", "CC6.6", "Logical access security"),
        ("PCI-DSS", "7.1", "Access to cardholder data"),
    ],
    "CWE-284": [  # Improper Access Control
        ("NIST-CSF", "PR.AC-6", "Identity and credentials management"),
        ("ISO-27001", "A.9.1.2", "Access to networks and network services"),
        ("SOC2", "CC6.6", "Logical access security"),
        ("PCI-DSS", "7.1", "Access to cardholder data"),
    ],
    # Cryptographic Issues
    "CWE-310": [  # Cryptographic Issues
        ("NIST-CSF", "PR.DS-1", "Data-at-rest protection"),
        ("ISO-27001", "A.8.24", "Use of cryptography"),
        ("SOC2", "CC7.1", "Transmission and input/output"),
        ("PCI-DSS", "3.4", "Render PAN unreadable"),
    ],
    "CWE-327": [  # Broken or Risky Crypto Algorithm
        ("NIST-CSF", "PR.DS-1", "Data-at-rest protection"),
        ("ISO-27001", "A.8.24", "Use of cryptography"),
        ("SOC2", "CC7.1", "Transmission and input/output"),
        ("PCI-DSS", "3.5", "Documented cryptographic architecture"),
    ],
    # Security Misconfiguration
    "CWE-16": [  # Configuration
        ("NIST-CSF", "PR.PT-1", "Audit/log review"),
        ("ISO-27001", "A.8.8", "Management of technical vulnerabilities"),
        ("SOC2", "CC7.2", "System monitoring"),
        ("PCI-DSS", "11.2", "Vulnerability scans"),
    ],
    # Sensitive Data Exposure
    "CWE-200": [  # Information Exposure
        ("NIST-CSF", "PR.DS-2", "Data-in-transit protection"),
        ("ISO-27001", "A.8.2", "Information classification"),
        ("SOC2", "CC6.6", "Logical access security"),
        ("PCI-DSS", "3.2", "Protected stored cardholder data"),
    ],
    # XML External Entity
    "CWE-611": [  # XXE
        ("NIST-CSF", "PR.AC-6", "Identity and credentials management"),
        ("ISO-27001", "A.8.23", "Web filtering"),
        ("SOC2", "CC6.1", "Logical and physical access controls"),
        ("PCI-DSS", "6.5.7", "XML external entity"),
    ],
    # Broken Access Control - IDOR
    "CWE-639": [  # IDOR
        ("NIST-CSF", "PR.AC-6", "Identity and credentials management"),
        ("ISO-27001", "A.9.1.2", "Access to networks and network services"),
        ("SOC2", "CC6.6", "Logical access security"),
        ("PCI-DSS", "6.5.5", "Cross-site request forgery"),
    ],
    # CSRF
    "CWE-352": [  # Cross-Site Request Forgery
        ("NIST-CSF", "PR.AC-6", "Identity and credentials management"),
        ("ISO-27001", "A.8.23", "Web filtering"),
        ("SOC2", "CC6.1", "Logical and physical access controls"),
        ("PCI-DSS", "6.5.5", "Cross-site request forgery"),
    ],
    # Open Redirect
    "CWE-601": [  # Open Redirect
        ("NIST-CSF", "PR.AC-6", "Identity and credentials management"),
        ("ISO-27001", "A.8.23", "Web filtering"),
        ("SOC2", "CC6.1", "Logical and physical access controls"),
        ("PCI-DSS", "6.5.8", "Broken access control"),
    ],
    # Server-Side Request Forgery
    "CWE-918": [  # SSRF
        ("NIST-CSF", "PR.AC-5", "Network integrity"),
        ("ISO-27001", "A.8.23", "Web filtering"),
        ("SOC2", "CC6.1", "Logical and physical access controls"),
        ("PCI-DSS", "6.5.9", "Improper access control"),
    ],
    # Deserialization
    "CWE-502": [  # Deserialization of Untrusted Data
        ("NIST-CSF", "PR.AC-6", "Identity and credentials management"),
        ("ISO-27001", "A.8.23", "Web filtering"),
        ("SOC2", "CC6.1", "Logical and physical access controls"),
        ("PCI-DSS", "6.5.4", "Insecure deserialization"),
    ],
    # Prototype Pollution (JS-specific)
    "CWE-1321": [  # Prototype Pollution
        ("NIST-CSF", "PR.AC-6", "Identity and credentials management"),
        ("ISO-27001", "A.8.23", "Web filtering"),
        ("SOC2", "CC6.1", "Logical and physical access controls"),
        ("PCI-DSS", "6.5.1", "Injection vulnerabilities"),
    ],
}


def compliance_controls_for_cwe(cwe: str | None) -> list[dict[str, str]]:
    """Return compliance control mappings for a CWE identifier.

    Returns a list of dicts with keys: framework, control_id, control_name.
    Returns an empty list when the CWE is unknown or not mapped.
    """
    if not cwe:
        return []
    normalized = cwe.strip().upper()
    # Handle comma-separated CWEs
    if "," in normalized:
        results: list[dict[str, str]] = []
        for part in normalized.split(","):
            part = part.strip()
            if part:
                results.extend(compliance_controls_for_cwe(part))
        return results
    mappings = _CWE_TO_COMPLIANCE.get(normalized, [])
    return [
        {"framework": fw, "control_id": cid, "control_name": name}
        for fw, cid, name in mappings
    ]


def finding_compliance_controls(finding: Any) -> list[dict[str, str]]:
    """Return compliance controls for a finding.

    Prefers controls attached during engine enrichment; falls back to deriving
    them from the finding's CWE for callers that construct findings directly.
    """
    controls = getattr(finding, "compliance_controls", None)
    if isinstance(controls, list) and controls:
        return controls
    vuln = getattr(finding, "vulnerability", {}) or {}
    return compliance_controls_for_cwe(vuln.get("cwe", ""))


def compliance_summary(findings: list[Any]) -> dict[str, Any]:
    """Aggregate compliance control coverage across findings.

    Returns counts per framework and the most common controls.
    """
    framework_counts: dict[str, int] = {}
    control_counts: dict[str, int] = {}
    findings_with_controls = 0

    for finding in findings:
        controls = finding_compliance_controls(finding)
        if controls:
            findings_with_controls += 1
            for ctrl in controls:
                fw = ctrl["framework"]
                cid = ctrl["control_id"]
                framework_counts[fw] = framework_counts.get(fw, 0) + 1
                control_counts[cid] = control_counts.get(cid, 0) + 1

    top_controls = sorted(
        control_counts.items(), key=lambda item: item[1], reverse=True
    )[:10]

    return {
        "frameworks": dict(sorted(framework_counts.items())),
        "findings_with_controls": findings_with_controls,
        "total_findings": len(findings),
        "top_controls": [
            {"control_id": cid, "count": count}
            for cid, count in top_controls
        ],
    }


def compliance_control_matrix(findings: list[Any]) -> list[dict[str, Any]]:
    """Return a deterministic per-control matrix with mapped finding IDs."""
    matrix: dict[tuple[str, str], dict[str, Any]] = {}

    for finding in findings:
        for ctrl in finding_compliance_controls(finding):
            key = (ctrl["framework"], ctrl["control_id"])
            entry = matrix.setdefault(
                key,
                {
                    "framework": ctrl["framework"],
                    "control_id": ctrl["control_id"],
                    "control_name": ctrl["control_name"],
                    "finding_ids": [],
                },
            )
            if finding.id not in entry["finding_ids"]:
                entry["finding_ids"].append(finding.id)

    rows = list(matrix.values())
    for row in rows:
        row["finding_ids"].sort()
        row["finding_count"] = len(row["finding_ids"])
    return sorted(
        rows,
        key=lambda row: (row["framework"], row["control_id"]),
    )


def enrich_finding_with_compliance(finding: Any) -> None:
    """Attach compliance control mappings to a Finding object in-place.

    Sets ``finding.compliance_controls`` to a list of dicts.
    """
    vuln = getattr(finding, "vulnerability", {}) or {}
    cwe = vuln.get("cwe", "")
    finding.compliance_controls = compliance_controls_for_cwe(cwe)