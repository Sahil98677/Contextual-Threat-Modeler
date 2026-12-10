from typing import Any

from ..models import Asset
from .values import as_bool


def normalize_criticality(value: Any) -> int:
    """Normalize a criticality value to CTM's 1-5 range without raising."""
    try:
        parsed = int(float(value))
    except (OverflowError, TypeError, ValueError):
        return 3
    return max(1, min(5, parsed))


def _text(value: Any, default: str = "") -> str:
    if not isinstance(value, str):
        return default
    normalized = value.strip()
    return normalized if normalized else default


def build_asset(raw: dict) -> Asset:
    data_classification = raw.get("data_classification", "internal")
    if isinstance(data_classification, str):
        data_classification = data_classification.strip().lower() or "internal"
    else:
        # Preserve the original conservative default for missing/invalid values
        # instead of inflating impact by rewriting them as "unknown".
        data_classification = "internal"

    tags = raw.get("tags", [])
    if not isinstance(tags, (list, tuple)):
        tags = []
    tags = [tag.strip() for tag in tags if isinstance(tag, str) and tag.strip()]

    return Asset(
        id=_text(raw.get("id"), ""),
        name=_text(raw.get("name"), ""),
        asset_type=_text(raw.get("asset_type"), "web_application") or "web_application",
        criticality=normalize_criticality(raw.get("criticality", 3)),
        data_classification=data_classification,
        production=as_bool(raw.get("production", True), True),
        owner=_text(raw.get("owner"), ""),
        tags=tags,
        aliases=[
            alias.strip()
            for alias in raw.get("aliases", [])
            if isinstance(alias, str) and alias.strip()
        ],
    )
