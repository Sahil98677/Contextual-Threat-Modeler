"""Configuration file support for CTM.

Reads optional ``ctm.yaml`` from the current working directory and
provides defaults for CLI arguments. All config values can be
overridden by command-line flags.

Expected ``ctm.yaml`` structure:

    scanner: nuclei
    output_dir: ./reports
    format: json
    enrichment:
      enabled: false
      cache: .ctm-enrichment.sqlite
    api:
      host: 127.0.0.1
      port: 8765
    incremental: false
    trend_db: .ctm-trends.sqlite
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path("ctm.yaml")


def load_config(path: str | Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    """Load configuration from a YAML file.

    Returns an empty dict if the file doesn't exist or can't be read.
    YAML parsing uses the standard library only (no PyYAML dependency)
    to avoid adding a heavy dependency. A minimal subset of YAML is
    supported: top-level key: value pairs and nested mappings.
    """
    config_path = Path(path)
    if not config_path.exists():
        return {}

    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:
        return _parse_minimal_yaml(config_path.read_text(encoding="utf-8"))

    try:
        data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return _parse_minimal_yaml(config_path.read_text(encoding="utf-8"))


def _parse_minimal_yaml(text: str) -> dict[str, Any]:
    """Parse a minimal subset of YAML without external dependencies.

    Supports:
    - key: value (string, number, boolean)
    - key:
        subkey: value  (nested mapping, 2-space indent)
    - key:  (null value)
    - # comments
    """
    result: dict[str, Any] = {}
    current_section: str | None = None

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue

        # Detect nested section (indented key: value)
        if line.startswith("  ") or line.startswith("\t"):
            if current_section is None:
                continue
            indent = len(line) - len(line.lstrip())
            if indent < 2:
                continue
            key_value = line.strip()
            if ":" not in key_value:
                continue
            key, _, value = key_value.partition(":")
            key = key.strip()
            value = value.strip()
            if current_section not in result:
                result[current_section] = {}
            result[current_section][key] = _parse_yaml_value(value)
            continue

        # Top-level key: value
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip()
        value = value.strip()

        if not value:
            current_section = key
            result[key] = {}
        else:
            result[key] = _parse_yaml_value(value)
            current_section = None

    return result


def _parse_yaml_value(value: str) -> Any:
    """Parse a YAML scalar value."""
    if not value:
        return ""
    if value.lower() in ("true", "yes", "on"):
        return True
    if value.lower() in ("false", "no", "off"):
        return False
    if value.lower() in ("null", "none", "~"):
        return None
    # Try integer
    try:
        return int(value)
    except ValueError:
        pass
    # Try float
    try:
        return float(value)
    except ValueError:
        pass
    # Strip quotes
    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        return value[1:-1]
    return value


def apply_config_defaults(
    args: Any, config: dict[str, Any]
) -> None:
    """Apply config file values as defaults for unset CLI args.

    Only sets attributes on ``args`` that are not already set (i.e.,
    are at their argparse default). Command-line flags always win.
    """
    # Scanner default
    if "scanner" in config and not getattr(args, "scanner", None):
        args.scanner = config["scanner"]

    # Output dir / format
    if "output_dir" in config:
        # output_dir is used to construct default output path
        pass
    if "format" in config and not getattr(args, "format", None):
        args.format = config["format"]

    # Enrichment defaults
    enrich_cfg = config.get("enrichment", {}) if isinstance(config.get("enrichment"), dict) else {}
    if enrich_cfg.get("enabled") and not getattr(args, "enrich", False):
        args.enrich = True
    if enrich_cfg.get("cache") and not getattr(args, "enrichment_cache", None):
        args.enrichment_cache = enrich_cfg["cache"]

    # API defaults
    api_cfg = config.get("api", {}) if isinstance(config.get("api"), dict) else {}
    if api_cfg.get("host") and not getattr(args, "api_host", None):
        args.api_host = api_cfg["host"]
    if api_cfg.get("port") and not getattr(args, "api_port", None):
        args.api_port = api_cfg["port"]

    # Incremental
    if config.get("incremental") and not getattr(args, "incremental", False):
        args.incremental = True

    # Trend DB
    if config.get("trend_db") and not getattr(args, "trend_db", None):
        args.trend_db = config["trend_db"]

    # History dir
    if config.get("history_dir") and not getattr(args, "history_dir", None):
        args.history_dir = config["history_dir"]