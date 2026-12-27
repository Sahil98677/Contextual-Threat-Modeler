from datetime import datetime, timezone

from ctm.models import Finding
from ctm.reporting.workflows import (
    apply_remediation_exception,
    build_workflow_summary,
)


def _finding(finding_id: str = "F-1") -> Finding:
    return Finding(
        id=finding_id,
        asset_id="A-1",
        method="GET",
        path="/test",
        endpoint_type="api",
        vulnerability={"cwe": "CWE-89", "severity": "critical"},
        evidence={
            "owner": "security-team",
            "first_seen_at": "2026-01-01T00:00:00Z",
        },
        score=90,
        decision="TEST_IMMEDIATELY",
    )


def test_workflow_summary_groups_and_calculates_sla():
    finding = _finding()
    now = datetime(2026, 1, 10, tzinfo=timezone.utc)

    result = build_workflow_summary([finding], now=now)

    assert result["summary"]["overdue"] == 1
    assert result["groups"]["owners"] == {"security-team": 1}
    assert result["groups"]["assets"] == {"A-1": 1}
    assert result["groups"]["cwes"] == {"CWE-89": 1}
    assert result["items"][0]["due_at"] == "2026-01-02T00:00:00Z"
    assert result["items"][0]["status"] == "overdue"


def test_remediation_exception_is_time_bounded():
    finding = _finding()
    apply_remediation_exception(
        finding,
        reason="Vendor patch is not yet available.",
        approver="risk-owner",
        expires_at="2026-01-05T00:00:00Z",
        approved_at="2026-01-02T00:00:00Z",
    )

    result = build_workflow_summary(
        [finding],
        now=datetime(2026, 1, 3, tzinfo=timezone.utc),
    )

    assert result["summary"]["exception"] == 1
    assert result["items"][0]["status"] == "exception"
    assert result["items"][0]["exception"]["approver"] == "risk-owner"
