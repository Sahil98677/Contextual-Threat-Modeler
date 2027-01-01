"""Snyk JSON scanner adapter.

Parses Snyk JSON test/monitor output into CTM-neutral records.
Expected structure:
  {
    "ok": true,
    "vulnerabilities": [
      {
        "id": "npm:lodash:2021-1234",
        "title": "Prototype Pollution",
        "severity": "high",
        "packageName": "lodash",
        "packageManager": "npm",
        "version": "4.17.20",
        "identifiers": {
          "CVE": ["CVE-2021-23337"],
          "CWE": ["CWE-1321"]
        },
        "cvssScore": 7.5,
        "description": "...",
        "isPatchable": true,
        "language": "javascript"
      }
    ]
  }
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .base import ScannerAdapter, ensure_adapter_path, require_mapping


def _severity_to_score(severity: str) -> float:
    normalized = severity.strip().lower()
    mapping = {
        "critical": 9.0,
        "high": 7.0,
        "medium": 5.0,
        "low": 2.0,
    }
    return mapping.get(normalized, 3.0)


class SnykAdapter(ScannerAdapter):
    name = "snyk"

    def parse(self, path: str | Path) -> list[dict[str, Any]]:
        file_path = ensure_adapter_path(path)
        with file_path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)

        payload = require_mapping(data, "Snyk JSON export")

        vulnerabilities = payload.get("vulnerabilities", [])
        if isinstance(vulnerabilities, dict):
            vulnerabilities = [vulnerabilities]
        if not isinstance(vulnerabilities, list):
            return []

        records = []
        for index, vuln in enumerate(vulnerabilities):
            vuln_record = require_mapping(
                vuln, f"Snyk vulnerability {index}"
            )
            severity_raw = str(
                vuln_record.get("severity", "medium")
            ).strip()
            score = _severity_to_score(severity_raw)

            package_name = vuln_record.get("packageName", "unknown")
            package_manager = vuln_record.get("packageManager", "unknown")
            version = vuln_record.get("version", "unknown")
            vuln_id = vuln_record.get("id", f"SNYK-{index}")

            identifiers = vuln_record.get("identifiers", {})
            if not isinstance(identifiers, dict):
                identifiers = {}

            cve_list = identifiers.get("CVE", [])
            if isinstance(cve_list, str):
                cve_list = [cve_list]
            elif not isinstance(cve_list, list):
                cve_list = []

            cwe_list = identifiers.get("CWE", [])
            if isinstance(cwe_list, str):
                cwe_list = [cwe_list]
            elif not isinstance(cwe_list, list):
                cwe_list = []

            cvss_score = vuln_record.get("cvssScore")
            if cvss_score is not None:
                try:
                    score = float(cvss_score)
                    if not 0.0 <= score <= 10.0:
                        score = _severity_to_score(severity_raw)
                except (TypeError, ValueError):
                    score = _severity_to_score(severity_raw)

            records.append({
                "source": "snyk",
                "target": f"{package_manager}:{package_name}",
                "vulnerability_id": vuln_id,
                "package": package_name,
                "severity": severity_raw,
                "cvss_v3": score,
                "title": vuln_record.get("title", f"Snyk vulnerability {index}"),
                "description": vuln_record.get("description", ""),
                "solution": "",
                "cwe": ", ".join(cwe_list),
                "cve": ", ".join(cve_list),
                "method": "GET",
                "path": f"/{package_manager}/{package_name}@{version}",
                "port": None,
                "service": package_manager,
                "internet_facing": False,
                "authentication_required": False,
                "trust_zone": "INTERNAL",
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
                "tags": ["snyk", package_manager],
            })

        return records