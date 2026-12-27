from __future__ import annotations

import json
from datetime import datetime, timezone

from ctm.decision.decision_engine import risk_level
from ctm.engine import run
from ctm.models import Finding
from ctm.reporting.html_report import render_html
from ctm.reporting.json_report import render_json
from ctm.reporting.sarif_report import render_sarif
from ctm.scanner_validation import summarize_findings
from ctm_dashboard import (
    _distribution_markup,
    _path_markup,
    build_asset_summary,
    build_command_center,
    build_dashboard_summary,
    filter_findings,
    finding_table_rows,
    update_finding_workflow,
)


def test_dashboard_summary_uses_actual_engine_results() -> None:
    findings = run("mock_inputs")
    dashboard = build_dashboard_summary(findings)
    existing = summarize_findings(findings)

    assert dashboard["total"] == existing["total_findings"]
    assert dashboard["average_score"] == round(existing["average_score"], 1)
    assert dashboard["critical_high"] == (
        existing["risk_levels"].get("CRITICAL", 0)
        + existing["risk_levels"].get("HIGH", 0)
    )
    assert sum(dashboard["risk_levels"].values()) == len(findings)
    assert all(risk_level(item.score) in dashboard["risk_levels"] for item in findings)


def test_findings_table_contains_engine_values_and_remediation_priority() -> None:
    findings = run("mock_inputs")
    rows = finding_table_rows(findings)

    assert len(rows) == len(findings)
    if findings:
        first = rows[0]
        assert first["ID"] == findings[0].id
        assert first["Score"] == round(findings[0].score, 1)
        assert first["Decision"] == findings[0].decision
        assert first["Priority"] in {"P1", "P2", "P3", "P4"}


def test_attack_paths_are_deduplicated_by_path_id() -> None:
    findings = run("mock_inputs")
    summary = build_dashboard_summary(findings)
    path_ids = [path["path_id"] for path in summary["attack_paths"]]
    assert len(path_ids) == len(set(path_ids))


def test_attack_path_markup_escapes_untrusted_text_and_labels_candidate() -> None:
    markup = _path_markup({
        "path_id": "PATH-001",
        "path_score": 72.5,
        "classification": "inferred_candidate",
        "nodes": ["<script>alert(1)</script>", "target & asset"],
        "evidence": {"basis": "<not html>"},
        "limitations": ["candidate only"],
    })
    assert "<script>" not in markup
    assert "&lt;script&gt;" in markup
    assert "target &amp; asset" in markup
    assert "inferred candidate" in markup
    assert "Priority score 72.5 / 100" in markup
    assert "not a probability" in markup


def test_dashboard_does_not_change_existing_report_renderers() -> None:
    findings = run("mock_inputs")
    json_payload = json.loads(render_json(findings))
    html_report = render_html(findings)
    sarif_payload = json.loads(render_sarif(findings))

    assert json_payload["report"]["finding_count"] == len(findings)
    assert "Contextual Threat Modeler" in html_report
    assert sarif_payload["version"] == "2.1.0"
    assert isinstance(sarif_payload["runs"][0]["results"], list)


def test_empty_results_are_supported() -> None:
    summary = build_dashboard_summary([])
    assert summary["total"] == 0
    assert summary["critical_high"] == 0
    assert summary["average_score"] == 0.0
    assert summary["attack_paths"] == []
    assert finding_table_rows([]) == []


def test_distribution_markup_uses_labeled_relative_bars() -> None:
    markup = _distribution_markup(
        [("Critical", 2), ("Low", 1)],
        empty_message="No data",
    )

    assert "ctm-distribution-row" in markup
    assert "Critical" in markup
    assert "width:66.67%" in markup
    assert "width:33.33%" in markup


def test_distribution_markup_handles_empty_data() -> None:
    markup = _distribution_markup([], empty_message="No data")

    assert "No data" in markup
    assert "ctm-distribution-empty" in markup


def test_command_center_prioritizes_overdue_unverified_findings() -> None:
    findings = [
        Finding(
            id="F-OVERDUE",
            asset_id="A-1",
            method="GET",
            path="/admin",
            endpoint_type="api",
            vulnerability={"status": "discovered", "severity": "critical"},
            evidence={
                "first_seen_at": "2026-01-01T00:00:00Z",
                "validation_provenance": {
                    "status_origin": "scanner_reported",
                    "independently_verified": False,
                },
            },
            score=95,
            decision="TEST_IMMEDIATELY",
        ),
        Finding(
            id="F-LOW",
            asset_id="A-2",
            method="GET",
            path="/health",
            endpoint_type="api",
            vulnerability={"status": "confirmed", "severity": "low"},
            evidence={
                "first_seen_at": "2026-01-01T00:00:00Z",
                "validation_provenance": {
                    "status_origin": "ctm_verified",
                    "independently_verified": True,
                    "decision": "verified",
                    "reviewer_id": "reviewer-1",
                    "verified_at": "2026-01-02T00:00:00Z",
                    "evidence_reference": "EVIDENCE-1",
                },
            },
            score=20,
            decision="MONITOR",
        ),
    ]

    command_center = build_command_center(
        findings,
        now=datetime(2026, 4, 2, tzinfo=timezone.utc),
    )

    assert command_center["summary"]["overdue"] == 2
    assert command_center["summary"]["unverified"] == 1
    assert command_center["actions"][0]["finding_id"] == "F-OVERDUE"
    assert command_center["actions"][0]["reasons"] == [
        "SLA overdue",
        "P1 remediation",
        "Independent verification pending",
    ]


def test_command_center_handles_empty_results() -> None:
    command_center = build_command_center(
        [],
        now=datetime(2026, 1, 10, tzinfo=timezone.utc),
    )

    assert command_center["summary"] == {
        "actions": 0,
        "overdue": 0,
        "due_soon": 0,
        "unverified": 0,
        "candidate_paths": 0,
    }
    assert command_center["actions"] == []


def test_filter_findings_applies_owner_cwe_cve_status_and_sla() -> None:
    finding = Finding(
        id="F-FILTER",
        asset_id="A-1",
        method="GET",
        path="/admin",
        endpoint_type="api",
        vulnerability={
            "cwe": "CWE-89",
            "cve": "CVE-2026-0001",
            "status": "validated",
        },
        evidence={
            "owner": "security-team",
            "first_seen_at": "2026-01-01T00:00:00Z",
        },
        score=90,
        confidence=0.8,
        decision="TEST_IMMEDIATELY",
    )

    filtered = filter_findings(
        [finding],
        risk_levels=["CRITICAL"],
        decisions=["TEST_IMMEDIATELY"],
        owners=["security-team"],
        cwes=["CWE-89"],
        cves=["CVE-2026-0001"],
        statuses=["validated"],
        sla_statuses=["overdue"],
        minimum_confidence=0.8,
        search="CVE-2026-0001",
        now=datetime(2026, 1, 10, tzinfo=timezone.utc),
    )

    assert filtered == [finding]


def test_filter_findings_rejects_non_matching_values() -> None:
    finding = Finding(
        id="F-FILTER",
        asset_id="A-1",
        method="GET",
        path="/admin",
        endpoint_type="api",
        vulnerability={"status": "discovered"},
        evidence={"owner": "security-team"},
        score=90,
        confidence=0.35,
        decision="TEST_IMMEDIATELY",
    )

    filtered = filter_findings(
        [finding],
        risk_levels=["LOW"],
        decisions=["MONITOR"],
        owners=["other-team"],
        cwes=["uncategorized"],
        cves=["uncategorized"],
        statuses=["discovered"],
        sla_statuses=["unscheduled"],
        minimum_confidence=0.0,
        search="",
        now=datetime(2026, 1, 10, tzinfo=timezone.utc),
    )

    assert filtered == []


def test_asset_summary_aggregates_risk_exposure_and_workflow() -> None:
    findings = [
        Finding(
            id="F-1",
            asset_id="A-1",
            method="GET",
            path="/public",
            endpoint_type="api",
            exposure={"internet_facing": True},
            vulnerability={"status": "discovered"},
            evidence={
                "owner": "security-team",
                "first_seen_at": "2026-01-01T00:00:00Z",
            },
            score=95,
            decision="TEST_IMMEDIATELY",
        ),
        Finding(
            id="F-2",
            asset_id="A-1",
            method="GET",
            path="/internal",
            endpoint_type="api",
            vulnerability={"status": "confirmed"},
            evidence={
                "owner": "security-team",
                "first_seen_at": "2026-01-01T00:00:00Z",
                "validation_provenance": {
                    "status_origin": "ctm_verified",
                    "independently_verified": True,
                    "decision": "verified",
                    "reviewer_id": "reviewer-1",
                    "verified_at": "2026-01-02T00:00:00Z",
                    "evidence_reference": "EVIDENCE-1",
                },
            },
            score=70,
            decision="INVESTIGATE",
        ),
    ]

    rows = build_asset_summary(
        findings,
        now=datetime(2026, 2, 1, tzinfo=timezone.utc),
    )

    assert rows == [{
        "Asset": "A-1",
        "Owner": "security-team",
        "Findings": 2,
        "Highest risk": "CRITICAL",
        "Average score": 82.5,
        "Internet-facing": 1,
        "Verified": 1,
        "Overdue": 2,
    }]


def test_asset_summary_handles_empty_results() -> None:
    assert build_asset_summary(
        [],
        now=datetime(2026, 1, 10, tzinfo=timezone.utc),
    ) == []


def test_update_finding_workflow_records_valid_session_metadata() -> None:
    finding = Finding(
        id="F-WORKFLOW",
        asset_id="A-1",
        method="GET",
        path="/test",
        endpoint_type="api",
        evidence={},
    )

    update_finding_workflow(
        finding,
        owner="security-team",
        status="in-progress",
        ticket_url="https://example.test/issues/123",
        exception_reason="Vendor patch pending.",
        exception_approver="risk-owner",
        exception_expires_at="2026-02-01T00:00:00Z",
        approved_at="2026-01-01T00:00:00Z",
    )

    assert finding.evidence["owner"] == "security-team"
    assert finding.evidence["remediation_status"] == "in-progress"
    assert finding.evidence["ticket_url"] == "https://example.test/issues/123"
    assert finding.evidence["remediation_exception"]["approver"] == "risk-owner"


def test_update_finding_workflow_rejects_invalid_ticket_url() -> None:
    finding = Finding(
        id="F-WORKFLOW",
        asset_id="A-1",
        method="GET",
        path="/test",
        endpoint_type="api",
        evidence={},
    )

    try:
        update_finding_workflow(
            finding,
            owner="security-team",
            status="open",
            ticket_url="http://example.test/issues/123",
            exception_reason="",
            exception_approver="",
            exception_expires_at="",
            approved_at="2026-01-01T00:00:00Z",
        )
        raise AssertionError("Expected invalid ticket URL to raise")
    except ValueError as exc:
        assert "HTTPS" in str(exc)

    assert finding.evidence == {}
