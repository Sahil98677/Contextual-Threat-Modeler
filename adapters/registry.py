"""Registry for CTM scanner adapters."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import ScannerAdapter
from .burp import BurpAdapter
from .generic_json import GenericJSONAdapter
from .nessus import NessusAdapter
from .nmap import NmapAdapter
from .nuclei import NucleiAdapter
from .openvas import OpenVASAdapter
from .qualys import QualysCSVAdapter, QualysXMLAdapter
from .snyk import SnykAdapter
from .trivy import TrivyAdapter
from .zap import ZAPAdapter

ADAPTERS: dict[str, type[ScannerAdapter]] = {
    "burp": BurpAdapter,
    "generic-json": GenericJSONAdapter,
    "nessus": NessusAdapter,
    "nmap": NmapAdapter,
    "nuclei": NucleiAdapter,
    "openvas": OpenVASAdapter,
    "qualys-xml": QualysXMLAdapter,
    "qualys-csv": QualysCSVAdapter,
    "snyk": SnykAdapter,
    "trivy": TrivyAdapter,
    "zap": ZAPAdapter,
}


def get_adapter(name: str) -> ScannerAdapter:
    key = name.strip().lower()
    try:
        return ADAPTERS[key]()
    except KeyError as exc:
        supported = ", ".join(sorted(ADAPTERS))
        raise ValueError(f"Unknown scanner '{name}'. Supported: {supported}") from exc


def parse_export(name: str, path: str | Path) -> list[dict]:
    return get_adapter(name).parse(path)


def parse_export_with_diagnostics(
    name: str,
    path: str | Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse an export and return structured non-fatal ingestion warnings."""
    adapter = get_adapter(name)
    records = adapter.parse(path)
    return records, adapter.diagnostic_summary()["warnings"]


def list_adapters() -> list[str]:
    return sorted(ADAPTERS)
