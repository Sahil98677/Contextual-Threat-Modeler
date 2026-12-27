"""Nessus .nessus XML scanner adapter."""
from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as ET

from .base import ScannerAdapter, ensure_adapter_path


def _local_name(element: ET.Element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def _elements(element: ET.Element, name: str) -> list[ET.Element]:
    return [
        child
        for child in element
        if _local_name(child) == name
    ]


def _text(element: ET.Element | None, name: str) -> str | None:
    child = next(iter(_elements(element, name)), None) if element is not None else None
    return child.text.strip() if child is not None and child.text else None


def _float(value: str | None) -> float | None:
    try:
        parsed = float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None
    if parsed is None or not math.isfinite(parsed):
        return None
    return parsed


def _cvss_score(value: str | None) -> float | None:
    parsed = _float(value)
    if parsed is None or not 0 <= parsed <= 10:
        return None
    return parsed


def _port(value: str | None) -> int | None:
    try:
        parsed = int(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None
    if parsed is None or not 1 <= parsed <= 65535:
        return None
    return parsed


def _bool(value: str | None) -> bool | None:
    if value is None:
        return None
    normalized = value.strip().lower()
    if normalized in {"true", "yes", "1"}:
        return True
    if normalized in {"false", "no", "0"}:
        return False
    return None


def _texts(element: ET.Element, name: str) -> list[str]:
    return [
        child.text.strip()
        for child in _elements(element, name)
        if child.text and child.text.strip()
    ]


def _host_property(host: ET.Element, name: str) -> str | None:
    host_properties = next(iter(_elements(host, "HostProperties")), None)
    if host_properties is None:
        return None
    for tag in _elements(host_properties, "tag"):
        if tag.get("name") == name and tag.text and tag.text.strip():
            return tag.text.strip()
    return None


def _deduplication_key(record: dict[str, Any]) -> tuple[Any, ...] | None:
    plugin_id = record.get("plugin_id")
    if not plugin_id:
        return None
    return (
        record.get("host"),
        plugin_id,
        record.get("port"),
        record.get("protocol"),
    )


class NessusAdapter(ScannerAdapter):
    name = "nessus"

    def parse(self, path: str | Path) -> list[dict[str, Any]]:
        self.diagnostics = []
        file_path = ensure_adapter_path(path)
        records = []
        seen: set[tuple[Any, ...]] = set()
        report_host_count = 0

        for _, report_host in ET.iterparse(file_path, events=("end",)):
            if _local_name(report_host) != "ReportHost":
                continue
            report_host_count += 1
            host = report_host.get("name", "unknown")
            host_fqdn = _host_property(report_host, "host-fqdn")
            operating_system = _host_property(report_host, "operating-system")
            for item in _elements(report_host, "ReportItem"):
                severity = item.get("severity", "0")
                plugin_id = item.get("pluginID")
                raw_port = item.get("port")
                port = _port(raw_port)
                raw_cvss_v2 = _text(item, "cvss_base_score") or item.get("cvss_base_score")
                raw_cvss_v3 = _text(item, "cvss3_base_score") or item.get("cvss3_base_score")
                cvss_v2 = _cvss_score(raw_cvss_v2)
                cvss_v3 = _cvss_score(raw_cvss_v3)

                if not plugin_id:
                    self.record_diagnostic(
                        "missing_plugin_id",
                        "A Nessus ReportItem has no pluginID.",
                        host=host,
                        port=port,
                        protocol=item.get("protocol", ""),
                    )
                if raw_port not in (None, "") and port is None:
                    self.record_diagnostic(
                        "invalid_port",
                        "A Nessus ReportItem has an invalid port.",
                        host=host,
                        plugin_id=plugin_id,
                        value=raw_port,
                    )
                if raw_cvss_v2 not in (None, "") and cvss_v2 is None:
                    self.record_diagnostic(
                        "invalid_cvss_v2",
                        "A Nessus ReportItem has an invalid CVSS v2 score.",
                        host=host,
                        plugin_id=plugin_id,
                        value=raw_cvss_v2,
                    )
                if raw_cvss_v3 not in (None, "") and cvss_v3 is None:
                    self.record_diagnostic(
                        "invalid_cvss_v3",
                        "A Nessus ReportItem has an invalid CVSS v3 score.",
                        host=host,
                        plugin_id=plugin_id,
                        value=raw_cvss_v3,
                    )
                if severity not in {"0", "1", "2", "3", "4"}:
                    self.record_diagnostic(
                        "invalid_severity",
                        "A Nessus ReportItem has an unsupported severity.",
                        host=host,
                        plugin_id=plugin_id,
                        value=severity,
                    )
                cves = _texts(item, "cve")
                cwes = _texts(item, "cwe")
                record = {
                    "source": self.name,
                    "host": host,
                    "host_fqdn": host_fqdn,
                    "operating_system": operating_system,
                    "plugin_id": plugin_id,
                    "plugin_name": item.get("pluginName", ""),
                    "plugin_family": item.get("pluginFamily"),
                    "port": port,
                    "protocol": item.get("protocol", ""),
                    "service": item.get("svc_name", ""),
                    "severity": int(severity) if severity.isdigit() else severity,
                    "risk_factor": (
                        _text(item, "risk_factor") or item.get("risk_factor", "")
                    ),
                    "cve": ", ".join(cves) or item.get("cve", ""),
                    "cwe": ", ".join(cwes) or item.get("cwe", ""),
                    "cvss_v2": cvss_v2,
                    "cvss_v3": cvss_v3,
                    "cvss_v2_vector": _text(item, "cvss_vector"),
                    "cvss_v3_vector": _text(item, "cvss3_vector"),
                    "exploit_available": _bool(
                        _text(item, "exploit_available")
                        or item.get("exploit_available")
                    ),
                    "exploit_frameworks": _texts(item, "exploit_framework"),
                    "synopsis": _text(item, "synopsis") or "",
                    "description": _text(item, "description") or "",
                    "solution": _text(item, "solution") or "",
                    "plugin_output": _text(item, "plugin_output") or "",
                    "references": _texts(item, "see_also"),
                    "vuln_publication_date": _text(item, "vuln_publication_date"),
                    "patch_publication_date": _text(item, "patch_publication_date"),
                    "plugin_publication_date": _text(item, "plugin_publication_date"),
                    "plugin_modification_date": _text(item, "plugin_modification_date"),
                }
                key = _deduplication_key(record)
                if key is not None:
                    if key in seen:
                        self.record_diagnostic(
                            "duplicate_finding",
                            "A duplicate Nessus finding was omitted.",
                            host=record.get("host"),
                            plugin_id=plugin_id,
                            port=port,
                            protocol=record.get("protocol"),
                        )
                        continue
                    seen.add(key)
                records.append(record)
            report_host.clear()

        if report_host_count == 0:
            self.record_diagnostic(
                "no_report_hosts",
                "The Nessus export contains no ReportHost elements.",
            )
        return records
