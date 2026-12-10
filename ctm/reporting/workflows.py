"""Remediation workflow, SLA, and exception reporting helpers."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from .remediation import build_remediation_plan

DEFAULT_SLA_DAYS = {"P1": 1, "P2": 7, "P3": 30, "P4": 90}


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def build_workflow_summary(
    findings: list[Any],
    *,
    now: datetime,
    sla_days: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Build remediation workflow metadata without changing finding scores."""
    policy = dict(DEFAULT_SLA_DAYS)
    if sla_days:
        policy.update(sla_days)
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    now = now.astimezone(timezone.utc)

    remediation = {
        item["finding_id"]: item
        for item in build_remediation_plan(findings)
    }
    items: list[dict[str, Any]] = []
    owners: Counter[str] = Counter()
    assets: Counter[str] = Counter()
    cwes: Counter[str] = Counter()

    for finding in findings:
        priority = remediation[finding.id]["priority"]
        owner = str(finding.evidence.get("owner") or "unassigned")
        cwe = str(finding.vulnerability.get("cwe") or "uncategorized")
        owners[owner] += 1
        assets[finding.asset_id] += 1
        cwes[cwe] += 1

        exception = finding.evidence.get("remediation_exception")
        exception_expires = _timestamp(
            exception.get("expires_at") if isinstance(exception, dict) else None
        )
        exception_active = (
            isinstance(exception, dict)
            and bool(exception.get("reason"))
            and bool(exception.get("approver"))
            and exception_expires is not None
            and exception_expires >= now
        )

        first_seen = _timestamp(finding.evidence.get("first_seen_at"))
        due_at = (
            first_seen + timedelta(days=policy.get(priority, 90))
            if first_seen is not None
            else None
        )
        if exception_active:
            status = "exception"
        elif due_at is None:
            status = "unscheduled"
        elif due_at < now:
            status = "overdue"
        elif due_at - now <= timedelta(days=2):
            status = "due-soon"
        else:
            status = "on-track"

        item = {
            "finding_id": finding.id,
            "priority": priority,
            "owner": owner,
            "asset_id": finding.asset_id,
            "cwe": cwe,
            "due_at": _iso(due_at) if due_at else None,
            "status": status,
        }
        if exception_active and exception_expires is not None:
            item["exception"] = {
                "reason": exception["reason"],
                "approver": exception["approver"],
                "expires_at": _iso(exception_expires),
            }
        items.append(item)

    status_counts = Counter(item["status"] for item in items)
    return {
        "summary": {
            "total": len(items),
            "overdue": status_counts["overdue"],
            "due_soon": status_counts["due-soon"],
            "on_track": status_counts["on-track"],
            "exception": status_counts["exception"],
            "unscheduled": status_counts["unscheduled"],
        },
        "groups": {
            "owners": dict(sorted(owners.items())),
            "assets": dict(sorted(assets.items())),
            "cwes": dict(sorted(cwes.items())),
        },
        "items": sorted(items, key=lambda item: item["finding_id"]),
    }


def apply_remediation_exception(
    finding: Any,
    *,
    reason: str,
    approver: str,
    expires_at: str,
    approved_at: str,
) -> None:
    """Attach a validated, time-bounded remediation exception."""
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("exception reason must be a non-empty string")
    if not isinstance(approver, str) or not approver.strip():
        raise ValueError("exception approver must be a non-empty string")
    expiration = _timestamp(expires_at)
    approval = _timestamp(approved_at)
    if expiration is None or approval is None:
        raise ValueError("exception timestamps must be timezone-aware ISO-8601 values")
    if expiration <= approval:
        raise ValueError("exception expiration must be after approval")
    finding.evidence["remediation_exception"] = {
        "reason": reason.strip(),
        "approver": approver.strip(),
        "expires_at": _iso(expiration),
        "approved_at": _iso(approval),
    }
