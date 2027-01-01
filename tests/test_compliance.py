"""Tests for compliance mapping across engine, dashboard, and reports."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from jsonschema import validate

from ctm.compliance import (
    compliance_control_matrix,
    compliance_controls_for_cwe,
    compliance_summary,
    finding_compliance_controls,
)
from ctm.engine import run
from ctm.models import Finding
from ctm.reporting.html_report import render_html
from ctm.reporting.json_report import render_json
from ctm.reporting.sarif_report import render_sarif
from ctm.reporting.schemas import CTM_REPORT_SCHEMA
from ctm_dashboard import (
    build_dashboard_summary,
    filter_findings,
    finding_table_rows,
)


def _finding(finding_id: str, cwe: str) -> Finding:
    return Finding(
        id=finding_id,
        asset_id="A-1",
        method="GET",
        path=f"/{finding_id.lower()}",
        endpoint_type="api",
        vulnerability={"cwe": cwe, "status": "discovered"},
        score=70.0,
        confidence=0.6,
        decision="INVESTIGATE",
    )


def test_cwe_mapping_covers_four_frameworks_and_handles_unknown() -> None:
    controls = compliance_controls_for_cwe("CWE-89")
    assert {ctrl["framework"] for ctrl in controls} == {
        "NIST-CSF",
        "ISO-27001",
        "SOC2",
        "PCI-DSS",
    }
    assert compliance_controls_for_cwe("CWE-999999") == []
    assert compliance_controls_for_cwe(None) == []
    assert len(compliance_controls_for_cwe("CWE-89, CWE-352")) == 8


def test_comma_separated_cwes_combine_controls() -> None:
    controls = compliance_controls_for_cwe("CWE-89, CWE-352")
    assert any(ctrl["control_id"] == "6.5.1" for ctrl in controls)
    assert any(ctrl["control_id"] == "6.5.5" for ctrl in controls)


def test_enrichment_and_summary_are_consistent() -> None:
    from ctm.compliance import enrich_finding_with_compliance

    findings = [_finding("F-1", "CWE-89"), _finding("F-2", "CWE-999999")]
    for finding in findings:
        enrich_finding_with_compliance(finding)

    assert len(findings[0].compliance_controls) == 4
    assert findings[1].compliance_controls == []
    assert finding_compliance_controls(findings[0]) == findings[0].compliance_controls
    assert finding_compliance_controls(_finding("F-3", "CWE-89"))

    summary = compliance_summary(findings)
    assert summary["total_findings"] == 2
    assert summary["findings_with_controls"] == 1
    assert set(summary["frameworks"]) == {"NIST-CSF", "ISO-27001", "SOC2", "PCI-DSS"}

    matrix = compliance_control_matrix(findings)
    assert len(matrix) == 4
    assert all(row["finding_ids"] == ["F-1"] for row in matrix)


def test_report_outputs_include_compliance_data() -> None:
    findings = run("mock_inputs")
    assert findings

    json_payload = json.loads(render_json(findings))
    validate(instance=json_payload, schema=CTM_REPORT_SCHEMA)
    assert "compliance" in json_payload
    assert "frameworks" in json_payload["compliance"]
    assert any("compliance_controls" in item for item in json_payload["findings"])

    sarif_payload = json.loads(render_sarif(findings))
    assert all(
        "complianceControls" in item["properties"]
        for item in sarif_payload["runs"][0]["results"]
    )

    html = render_html(findings)
    assert "Compliance mapping" in html
    assert "Compliance:" in html


def test_dashboard_compliance_summary_filter_and_rows() -> None:
    findings = run("mock_inputs")
    assert findings

    summary = build_dashboard_summary(findings)
    assert "compliance" in summary
    assert summary["compliance"]["total_findings"] == len(findings)

    rows = finding_table_rows(findings)
    assert all("Compliance" in row for row in rows)

    all_frameworks = sorted({
        ctrl["framework"]
        for item in findings
        for ctrl in finding_compliance_controls(item)
    })
    if all_frameworks:
        filtered = filter_findings(
            findings,
            risk_levels=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            decisions=sorted({item.decision for item in findings}),
            owners=sorted({
                str(item.evidence.get("owner") or "unassigned")
                for item in findings
            }),
            cwes=sorted({
                str(item.vulnerability.get("cwe") or "uncategorized")
                for item in findings
            }),
            cves=sorted({
                str(item.vulnerability.get("cve") or "uncategorized")
                for item in findings
            }),
            statuses=sorted({
                str(item.vulnerability.get("status") or "discovered")
                for item in findings
            }),
            sla_statuses=[
                "overdue", "due-soon", "on-track", "exception", "unscheduled",
            ],
            minimum_confidence=0.0,
            search="",
            now=datetime.now(timezone.utc),
            frameworks=[all_frameworks[0]],
        )
        assert all(
            any(
                ctrl["framework"] == all_frameworks[0]
                for ctrl in finding_compliance_controls(item)
            )
            for item in filtered
        )
