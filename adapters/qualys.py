"""Qualys XML and CSV scanner adapters."""
from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as ET

from .base import ScannerAdapter, ensure_adapter_path


def _local_name(element: ET.Element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def _child_text(element: ET.Element, *names: str) -> str:
    for name in names:
        for child in element.iter():
            if _local_name(child) == name and child.text:
                return child.text.strip()
    return ""


def _attr_or_child(element: ET.Element, *names: str) -> str:
    for name in names:
        value = element.get(name)
        if value not in (None, ""):
            return value
    return _child_text(element, *names)


def _host_for_vulnerability(
    vuln: ET.Element,
    parents: dict[ET.Element, ET.Element],
) -> str:
    """Find a host on the vulnerability or one of its enclosing asset elements."""
    host = _attr_or_child(vuln, "host", "IP", "ip", "asset", "asset_id")
    if host:
        return host

    current = parents.get(vuln)
    while current is not None:
        tag = current.tag.rsplit("}", 1)[-1].lower()
        if tag in {"host", "ip", "asset"}:
            # Qualys exports commonly store the host address as the text of an
            # enclosing <IP> element rather than as a child of <VULN>.
            value = (current.text or "").strip()
            if value:
                return value
            value = _attr_or_child(
                current,
                "host",
                "IP",
                "ip",
                "asset",
                "asset_id",
                "name",
            )
            if value:
                return value
        current = parents.get(current)
    return ""


def _float(value: str | None) -> float | None:
    try:
        return float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


class QualysXMLAdapter(ScannerAdapter):
    name = "qualys-xml"

    def parse(self, path: str | Path) -> list[dict[str, Any]]:
        file_path = ensure_adapter_path(path)
        root = ET.parse(file_path).getroot()
        if root is None:
            return []
        records = []
        elements = [
            element
            for element in root.iter()
            if _local_name(element) in {"VULN", "Vulnerability"}
        ]
        parents = {child: parent for parent in root.iter() for child in parent}

        for vuln in elements:
            records.append({
                "source": "qualys",
                "host": _host_for_vulnerability(vuln, parents),
                "qid": _attr_or_child(vuln, "number", "qid", "QID", "id"),
                "title": _attr_or_child(vuln, "title", "TITLE", "name"),
                "severity": _attr_or_child(vuln, "severity", "SEVERITY"),
                "cvss_v3": _float(_attr_or_child(vuln, "cvss3_base", "CVSS3_BASE", "cvss_v3")),
                "cve": _attr_or_child(vuln, "cve", "CVE_ID", "cve_id"),
                "category": _attr_or_child(vuln, "category", "CATEGORY"),
                "diagnosis": _child_text(vuln, "DIAGNOSIS", "diagnosis"),
                "solution": _child_text(vuln, "SOLUTION", "solution"),
            })
        return records


class QualysCSVAdapter(ScannerAdapter):
    name = "qualys-csv"

    def parse(self, path: str | Path) -> list[dict[str, Any]]:
        file_path = ensure_adapter_path(path)
        records = []
        with file_path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None:
                return []
            for row_number, row in enumerate(reader, start=2):
                if row is None:
                    continue
                if not isinstance(row, dict):
                    raise TypeError(f"Qualys CSV row {row_number} is malformed")
                lowered = {str(k).strip().lower(): v for k, v in row.items()}
                records.append({
                    "source": "qualys",
                    "host": lowered.get("host") or lowered.get("ip") or lowered.get("asset") or "",
                    "qid": lowered.get("qid") or lowered.get("qid id") or "",
                    "title": lowered.get("title") or lowered.get("vulnerability") or "",
                    "severity": lowered.get("severity") or "",
                    "cvss_v3": _float(
                        lowered.get("cvss v3")
                        or lowered.get("cvss v3 base")
                        or lowered.get("cvss3 base score")
                    ),
                    "cve": lowered.get("cve") or lowered.get("cve id") or "",
                    "category": lowered.get("category") or "",
                    "diagnosis": lowered.get("diagnosis") or "",
                    "solution": lowered.get("solution") or "",
                })
        return records
