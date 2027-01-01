"""Burp Suite XML scanner adapter.

Parses Burp Suite Professional issue XML exports into CTM-neutral records.
Expected root element: <issues> with <issue> children containing:
  <name>, <severity>, <confidence>, <issueBackground>, <remediationBackground>,
  <issueDetail>, <issueType>, <request>, <response>, <host>, <port>,
  <path>, <protocol>, <issueName>
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from defusedxml import ElementTree as ET

from .base import ScannerAdapter, ensure_adapter_path, require_mapping


def _local_name(element: ET.Element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def _child_text(element: ET.Element, name: str, default: str = "") -> str:
    for child in element:
        if _local_name(child) == name:
            return (child.text or "").strip() or default
    return default


def _severity_to_score(severity: str) -> float:
    normalized = severity.strip().lower()
    mapping = {
        "high": 8.0,
        "medium": 5.0,
        "low": 2.0,
        "informational": 1.0,
        "info": 1.0,
    }
    return mapping.get(normalized, 3.0)


class BurpAdapter(ScannerAdapter):
    name = "burp"

    def parse(self, path: str | Path) -> list[dict[str, Any]]:
        file_path = ensure_adapter_path(path)
        tree = ET.parse(str(file_path))
        root = tree.getroot()

        if _local_name(root) != "issues":
            raise ValueError("Burp XML export must have <issues> as root element")

        records = []
        for index, issue in enumerate(root):
            if not hasattr(issue, "tag"):
                continue
            if _local_name(issue) != "issue":
                continue

            issue_record = _extract_issue(issue, index)
            records.append(issue_record)

        return records


def _extract_issue(issue: ET.Element, index: int) -> dict[str, Any]:
    name = _child_text(issue, "issueName", "").strip() or _child_text(
        issue, "name", f"Burp issue {index + 1}"
    )
    severity_raw = _child_text(issue, "severity", "medium").strip()
    confidence_raw = _child_text(issue, "confidence", "medium").strip()
    severity_score = _severity_to_score(severity_raw)

    host = _child_text(issue, "host", "unknown").strip()
    port_raw = _child_text(issue, "port", "").strip()
    port = int(port_raw) if port_raw.isdigit() else None
    protocol = _child_text(issue, "protocol", "https").strip().lower()
    path_val = _child_text(issue, "path", "/").strip()
    if not path_val.startswith("/"):
        path_val = f"/{path_val}"

    method = "GET"
    url = f"{protocol}://{host}"
    if port:
        url += f":{port}"
    url += path_val

    issue_type = _child_text(issue, "issueType", "").strip()
    issue_background = _child_text(issue, "issueBackground", "").strip()
    remediation = _child_text(issue, "remediationBackground", "").strip()
    issue_detail = _child_text(issue, "issueDetail", "").strip()

    cwe = ""
    for child in issue:
        if _local_name(child) == "cwe":
            cwe = (child.text or "").strip()
            break
    cve = ""
    for child in issue:
        if _local_name(child) == "cve":
            cve = (child.text or "").strip()
            break

    return {
        "source": "burp",
        "target": host,
        "vulnerability_id": issue_type or name,
        "package": "",
        "severity": severity_raw,
        "cvss_v3": severity_score,
        "title": name,
        "description": issue_detail or issue_background,
        "solution": remediation,
        "cwe": cwe,
        "cve": cve,
        "method": method,
        "path": path_val,
        "port": port,
        "service": protocol,
        "internet_facing": protocol in ("https", "http") and port in (443, 80),
        "authentication_required": False,
        "trust_zone": "EXTERNAL" if protocol in ("https", "http") else None,
        "networks": [],
        "identity_ids": [],
        "reachable_asset_ids": [],
        "status": "discovered",
        "exploit_available": False,
        "attack_complexity": "unknown",
        "impact": severity_raw.lower(),
        "risk_factor": "",
        "secret_exposed": False,
        "secret_type": "",
        "controls": {},
        "tags": ["burp-suite"],
    }