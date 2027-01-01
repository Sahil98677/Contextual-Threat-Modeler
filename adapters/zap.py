"""OWASP ZAP JSON scanner adapter.

Parses OWASP ZAP JSON reports into CTM-neutral records.
Expected structure:
  {
    "site": [
      {
        "@host": "example.com",
        "@port": "443",
        "alert": [
          {
            "@name": "...",
            "@risk": "high",
            "@confidence": "high",
            "@cweid": "...",
            "@wascid": "...",
            "@description": "...",
            "@solution": "...",
            "@reference": "...",
            "@pluginid": "...",
            "instances": [...]
          }
        ]
      }
    ]
  }
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .base import ScannerAdapter, ensure_adapter_path, require_mapping


def _risk_to_score(risk: str) -> float:
    normalized = risk.strip().lower()
    mapping = {
        "high": 7.0,
        "medium": 5.0,
        "low": 2.0,
        "informational": 1.0,
        "info": 1.0,
    }
    return mapping.get(normalized, 3.0)


class ZAPAdapter(ScannerAdapter):
    name = "zap"

    def parse(self, path: str | Path) -> list[dict[str, Any]]:
        file_path = ensure_adapter_path(path)
        with file_path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)

        payload = require_mapping(data, "ZAP JSON report")

        sites = payload.get("site", [])
        if isinstance(sites, dict):
            sites = [sites]
        if not isinstance(sites, list):
            return []

        records = []
        for site_index, site in enumerate(sites):
            site_record = require_mapping(site, f"ZAP site {site_index}")
            host = site_record.get("@host", "unknown")
            port_raw = site_record.get("@port", "")
            port = int(port_raw) if str(port_raw).isdigit() else None
            scheme = "https" if port == 443 else "http"

            alerts = site_record.get("alert", [])
            if isinstance(alerts, dict):
                alerts = [alerts]
            if not isinstance(alerts, list):
                continue

            for alert_index, alert in enumerate(alerts):
                alert_record = require_mapping(
                    alert, f"ZAP alert {alert_index} on site {site_index}"
                )
                risk_raw = alert_record.get("@risk", "medium").strip()
                confidence_raw = alert_record.get(
                    "@confidence", "medium"
                ).strip()
                score = _risk_to_score(risk_raw)

                path_val = "/"
                instances = alert_record.get("instances", [])
                if isinstance(instances, list) and instances:
                    first_instance = require_mapping(
                        instances[0], f"ZAP instance {alert_index}"
                    )
                    uri = first_instance.get("@uri", "")
                    if uri:
                        path_val = uri.split("?")[0]
                        if not path_val.startswith("/"):
                            parsed = urlparse(uri)
                            path_val = parsed.path or "/"

                cwe_id = alert_record.get("@cweid", "").strip()
                wasc_id = alert_record.get("@wascid", "").strip()
                plugin_id = alert_record.get("@pluginid", "").strip()

                tags = ["owasp-zap"]
                if wasc_id:
                    tags.append(f"wasc:{wasc_id}")

                records.append({
                    "source": "zap",
                    "target": host,
                    "vulnerability_id": plugin_id or alert_record.get(
                        "@name", f"ZAP-{alert_index}"
                    ),
                    "package": "",
                    "severity": risk_raw,
                    "cvss_v3": score,
                    "title": alert_record.get("@name", f"ZAP alert {alert_index}"),
                    "description": alert_record.get("@description", ""),
                    "solution": alert_record.get("@solution", ""),
                    "cwe": cwe_id,
                    "cve": "",
                    "method": "GET",
                    "path": path_val,
                    "port": port,
                    "service": scheme,
                    "internet_facing": scheme in ("https", "http"),
                    "authentication_required": False,
                    "trust_zone": "EXTERNAL",
                    "networks": [],
                    "identity_ids": [],
                    "reachable_asset_ids": [],
                    "status": "discovered",
                    "exploit_available": False,
                    "attack_complexity": "unknown",
                    "impact": risk_raw.lower(),
                    "risk_factor": "",
                    "secret_exposed": False,
                    "secret_type": "",
                    "controls": {},
                    "tags": tags,
                })

        return records