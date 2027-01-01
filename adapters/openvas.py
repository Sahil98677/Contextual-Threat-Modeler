"""OpenVAS / Greenbone XML scanner adapter.

Parses OpenVAS scan result XML into CTM-neutral records.
Expected structure:
  <get_tasks_response>
    <task>
      <results>
        <result>
          <name>Vulnerability title</name>
          <severity>high</severity>
          <cvss_base>7.5</cvss_base>
          <description>Vulnerability description</description>
          <host>192.168.1.1</host>
          <port>443/tcp</port>
          <nvt>
            <oid>1.3.6.1.4.1.25623...</oid>
            <cve>CVE-2021-1234</cve>
          </nvt>
        </result>
      </results>
    </task>
  </get_tasks_response>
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
        "critical": 9.0,
        "high": 7.0,
        "medium": 5.0,
        "low": 2.0,
        "informational": 1.0,
        "info": 1.0,
        "none": 0.0,
    }
    return mapping.get(normalized, 3.0)


class OpenVASAdapter(ScannerAdapter):
    name = "openvas"

    def parse(self, path: str | Path) -> list[dict[str, Any]]:
        file_path = ensure_adapter_path(path)
        tree = ET.parse(str(file_path))
        root = tree.getroot()

        records = []
        for result in root.iter():
            if not hasattr(result, "tag"):
                continue
            if _local_name(result) != "result":
                continue
            result_record = _extract_result(result)
            records.append(result_record)

        return records


def _extract_result(result: ET.Element, index: int = 0) -> dict[str, Any]:
    name = _child_text(result, "name", f"OpenVAS result {index}").strip()
    severity_raw = _child_text(result, "severity", "medium").strip()
    cvss_raw = _child_text(result, "cvss_base", "").strip()
    description = _child_text(result, "description", "").strip()
    host = _child_text(result, "host", "unknown").strip()
    port_raw = _child_text(result, "port", "").strip()

    port = None
    service = "tcp"
    if "/" in port_raw:
        parts = port_raw.split("/", 1)
        if parts[0].isdigit():
            port = int(parts[0])
        service = parts[1] if len(parts) > 1 else "tcp"
    elif port_raw.isdigit():
        port = int(port_raw)

    score = _severity_to_score(severity_raw)
    if cvss_raw:
        try:
            parsed_cvss = float(cvss_raw)
            if 0.0 <= parsed_cvss <= 10.0:
                score = parsed_cvss
        except (TypeError, ValueError):
            pass

    nvt = None
    for child in result:
        if _local_name(child) == "nvt":
            nvt = child
            break

    cve = ""
    oid = ""
    if nvt is not None:
        for nvt_child in nvt:
            if _local_name(nvt_child) == "cve":
                cve = (nvt_child.text or "").strip()
            elif _local_name(nvt_child) == "oid":
                oid = (nvt_child.text or "").strip()

    return {
        "source": "openvas",
        "target": host,
        "vulnerability_id": oid or name,
        "package": "",
        "severity": severity_raw,
        "cvss_v3": score,
        "title": name,
        "description": description,
        "solution": "",
        "cwe": "",
        "cve": cve,
        "method": "GET",
        "path": "/",
        "port": port,
        "service": service,
        "internet_facing": port in (443, 80) if port else False,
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
        "tags": ["openvas", f"oid:{oid}"] if oid else ["openvas"],
    }