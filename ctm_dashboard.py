"""Local Streamlit dashboard for Contextual Threat Modeler.

Run from the repository root:
    python -m streamlit run ctm_dashboard.py --server.address 127.0.0.1 --server.port 8501
"""
from __future__ import annotations

import csv
import html
import json
import tempfile
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from defusedxml.ElementTree import ParseError

from ctm.decision.decision_engine import risk_level
from ctm.engine import run
from ctm.reporting.html_report import render_html
from ctm.reporting.json_report import render_json
from ctm.reporting.remediation import build_remediation_plan
from ctm.reporting.sarif_report import render_sarif
from ctm.reporting.workflows import apply_remediation_exception, build_workflow_summary
from ctm.scanner_engine import run_scanner
from ctm.verification import has_controlled_verification

SCANNERS = (
    "burp",
    "generic-json",
    "nessus",
    "nmap",
    "nuclei",
    "openvas",
    "qualys-csv",
    "qualys-xml",
    "snyk",
    "trivy",
    "zap",
)


RISK_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
RISK_COLORS = {
    "CRITICAL": "#F87171",
    "HIGH": "#FB923C",
    "MEDIUM": "#FBBF24",
    "LOW": "#60A5FA",
}


def build_dashboard_summary(findings: Iterable[Any]) -> dict[str, Any]:
    """Summarize actual engine findings without recalculating their risk."""
    items = list(findings)
    levels = {level: 0 for level in RISK_ORDER}
    decisions: dict[str, int] = {}
    for finding in items:
        levels[risk_level(float(finding.score))] += 1
        decisions[finding.decision] = decisions.get(finding.decision, 0) + 1
    scores = [float(item.score) for item in items]
    paths = {
        str(path.get("path_id")): path
        for item in items
        for path in (item.attack_paths or [])
        if path.get("path_id")
    }
    return {
        "total": len(items),
        "critical_high": levels["CRITICAL"] + levels["HIGH"],
        "average_score": round(sum(scores) / len(scores), 1) if scores else 0.0,
        "risk_levels": levels,
        "decisions": decisions,
        "attack_paths": sorted(paths.values(), key=lambda p: (-float(p.get("path_score", 0)), str(p.get("path_id", "")))),
    }


def finding_table_rows(findings: Iterable[Any]) -> list[dict[str, Any]]:
    items = list(findings)
    rows = []
    remediation = {item["finding_id"]: item for item in build_remediation_plan(items)}
    for finding in items:
        rows.append({
            "ID": finding.id,
            "Risk": risk_level(float(finding.score)),
            "Score": round(float(finding.score), 1),
            "Confidence": round(float(finding.confidence), 2),
            "Decision": finding.decision,
            "Priority": remediation.get(finding.id, {}).get("priority", ""),
            "Asset": finding.asset_id,
            "Endpoint": f"{finding.method} {finding.path}".strip(),
        })
    return rows


def filter_findings(
    findings: Iterable[Any],
    *,
    risk_levels: list[str],
    decisions: list[str],
    owners: list[str],
    cwes: list[str],
    cves: list[str],
    statuses: list[str],
    sla_statuses: list[str],
    minimum_confidence: float,
    search: str,
    now: datetime,
) -> list[Any]:
    """Apply dashboard filters without changing finding or risk data."""
    items = list(findings)
    workflow_by_id = {
        item["finding_id"]: item
        for item in build_workflow_summary(items, now=now)["items"]
    }
    query = search.strip().casefold()
    filtered: list[Any] = []

    for finding in items:
        owner = str(finding.evidence.get("owner") or "unassigned")
        cwe = str(finding.vulnerability.get("cwe") or "uncategorized")
        cves_value = str(finding.vulnerability.get("cve") or "uncategorized")
        status = str(finding.vulnerability.get("status") or "discovered")
        searchable = " ".join([
            finding.id,
            finding.asset_id,
            finding.method,
            finding.path,
            str(finding.vulnerability.get("name", "")),
            str(finding.vulnerability.get("title", "")),
            owner,
            cwe,
            cves_value,
        ]).casefold()
        if risk_level(float(finding.score)) not in risk_levels:
            continue
        if finding.decision not in decisions:
            continue
        if owner not in owners:
            continue
        if cwe not in cwes:
            continue
        if cves_value not in cves:
            continue
        if status not in statuses:
            continue
        if workflow_by_id[finding.id]["status"] not in sla_statuses:
            continue
        if float(finding.confidence) < minimum_confidence:
            continue
        if query and query not in searchable:
            continue
        filtered.append(finding)

    return filtered


def build_command_center(
    findings: Iterable[Any],
    *,
    now: datetime,
) -> dict[str, Any]:
    """Build a deterministic analyst action list from existing CTM evidence."""
    items = list(findings)
    workflow = build_workflow_summary(items, now=now)
    workflow_by_id = {
        item["finding_id"]: item
        for item in workflow["items"]
    }
    remediation = {
        item["finding_id"]: item
        for item in build_remediation_plan(items)
    }
    actions: list[dict[str, Any]] = []

    for finding in items:
        workflow_item = workflow_by_id[finding.id]
        priority = remediation[finding.id]["priority"]
        provenance = finding.evidence.get("validation_provenance")
        verified = has_controlled_verification(provenance)
        reasons: list[str] = []
        urgency = 0

        if workflow_item["status"] == "overdue":
            reasons.append("SLA overdue")
            urgency = max(urgency, 100)
        elif workflow_item["status"] == "due-soon":
            reasons.append("SLA due soon")
            urgency = max(urgency, 90)
        if priority in {"P1", "P2"}:
            reasons.append(f"{priority} remediation")
            urgency = max(urgency, 80 if priority == "P1" else 70)
        if not verified:
            reasons.append("Independent verification pending")
            urgency = max(urgency, 60)
        if finding.attack_paths:
            reasons.append("Candidate attack path")
            urgency = max(urgency, 50)

        if reasons:
            actions.append({
                "finding_id": finding.id,
                "asset_id": finding.asset_id,
                "risk": risk_level(float(finding.score)),
                "score": round(float(finding.score), 1),
                "priority": priority,
                "status": workflow_item["status"],
                "verified": verified,
                "reasons": reasons,
                "urgency": urgency,
            })

    actions.sort(
        key=lambda item: (
            -item["urgency"],
            -item["score"],
            item["finding_id"],
        )
    )
    return {
        "summary": {
            "actions": len(actions),
            "overdue": workflow["summary"]["overdue"],
            "due_soon": workflow["summary"]["due_soon"],
            "unverified": sum(
                1
                for finding in items
                if not has_controlled_verification(
                    finding.evidence.get("validation_provenance")
                )
            ),
            "candidate_paths": len({
                path["path_id"]
                for finding in items
                for path in finding.attack_paths
                if path.get("path_id")
            }),
        },
        "actions": actions[:8],
    }


def build_asset_summary(
    findings: Iterable[Any],
    *,
    now: datetime,
) -> list[dict[str, Any]]:
    """Aggregate findings into deterministic asset-level dashboard rows."""
    items = list(findings)
    workflow_by_id = {
        item["finding_id"]: item
        for item in build_workflow_summary(items, now=now)["items"]
    }
    grouped: dict[str, list[Any]] = {}
    for finding in items:
        grouped.setdefault(finding.asset_id, []).append(finding)

    rows: list[dict[str, Any]] = []
    for asset_id in sorted(grouped):
        asset_findings = grouped[asset_id]
        owners = sorted({
            str(finding.evidence.get("owner") or "unassigned")
            for finding in asset_findings
        })
        scores = [float(finding.score) for finding in asset_findings]
        risks = [risk_level(score) for score in scores]
        verified = sum(
            1
            for finding in asset_findings
            if has_controlled_verification(
                finding.evidence.get("validation_provenance")
            )
        )
        overdue = sum(
            1
            for finding in asset_findings
            if workflow_by_id[finding.id]["status"] == "overdue"
        )
        internet_facing = sum(
            1
            for finding in asset_findings
            if finding.exposure.get("internet_facing") is True
        )
        rows.append({
            "Asset": asset_id,
            "Owner": ", ".join(owners),
            "Findings": len(asset_findings),
            "Highest risk": min(risks, key=lambda value: RISK_ORDER.index(value)),
            "Average score": round(sum(scores) / len(scores), 1),
            "Internet-facing": internet_facing,
            "Verified": verified,
            "Overdue": overdue,
        })

    return sorted(
        rows,
        key=lambda item: (
            -item["Average score"],
            item["Asset"],
        ),
    )


def update_finding_workflow(
    finding: Any,
    *,
    owner: str,
    status: str,
    ticket_url: str,
    exception_reason: str,
    exception_approver: str,
    exception_expires_at: str,
    approved_at: str,
) -> None:
    """Apply validated analyst workflow metadata to a session finding."""
    allowed_statuses = {
        "open",
        "in-progress",
        "blocked",
        "resolved",
        "accepted-risk",
    }
    if not isinstance(owner, str) or not owner.strip():
        raise ValueError("Owner is required.")
    if status not in allowed_statuses:
        raise ValueError("Invalid remediation status.")
    if ticket_url:
        parsed = urlparse(ticket_url)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            raise ValueError("Ticket URL must use HTTPS.")

    exception_requested = any([
        exception_reason.strip(),
        exception_approver.strip(),
        exception_expires_at.strip(),
    ])
    if exception_requested:
        apply_remediation_exception(
            finding,
            reason=exception_reason,
            approver=exception_approver,
            expires_at=exception_expires_at,
            approved_at=approved_at,
        )

    finding.evidence["owner"] = owner.strip()
    finding.evidence["remediation_status"] = status
    finding.evidence["ticket_url"] = ticket_url.strip() or None




def _theme_css(dark_mode: bool = True) -> str:
    """Return the CTM security operations visual system."""
    if dark_mode:
        values = {
            "CTM_BG": "#081018",
            "CTM_PANEL": "#0d1722",
            "CTM_PANEL_2": "#111e2b",
            "CTM_BORDER": "#345064",
            "CTM_BORDER_STRONG": "#45d9ff",
            "CTM_TEXT": "#ffffff",
            "CTM_MUTED": "#cbd5e1",
            "CTM_CYAN": "#45d9ff",
            "CTM_CYAN_SOFT": "rgba(69, 217, 255, .15)",
            "CTM_AMBER": "#ffbd55",
            "CTM_RED": "#ff6b6b",
            "CTM_GREEN": "#69d5a4",
            "CTM_SHADOW": "0 18px 50px rgba(0, 0, 0, .4)",
            "CTM_HEADER_BG": "#0d1722",
            "CTM_HEADER_BORDER": "#345064",
            "CTM_SIDEBAR_BG": "#0d1722",
            "CTM_SIDEBAR_TEXT": "#e6edf3",
            "CTM_RADIO_CHECKED_BG": "var(--ctm-cyan-soft)",
            "CTM_RADIO_CHECKED_BORDER": "#45d9ff",
            "CTM_KPI_AFTER_BORDER": "rgba(69, 217, 255, .25)",
            "CTM_PANEL_GRADIENT": "linear-gradient(145deg, #0d1722, #081018)",
            "CTM_APP_GRADIENT": (
                "linear-gradient(180deg, #081018 0%, #0d1722 52%, #111e2b 100%)"
            ),
        }
    else:
        # Light mode = professional dark-slate (like a SOC dashboard), NOT bright white
        values = {
            "CTM_BG": "#0f172a",
            "CTM_PANEL": "#1e293b",
            "CTM_PANEL_2": "#334155",
            "CTM_BORDER": "#475569",
            "CTM_BORDER_STRONG": "#22d3ee",
            "CTM_TEXT": "#f8fafc",
            "CTM_MUTED": "#94a3b8",
            "CTM_CYAN": "#22d3ee",
            "CTM_CYAN_SOFT": "rgba(34, 211, 238, .15)",
            "CTM_AMBER": "#fbbf24",
            "CTM_RED": "#ef4444",
            "CTM_GREEN": "#22c55e",
            "CTM_SHADOW": "0 4px 20px rgba(0, 0, 0, .4)",
            "CTM_HEADER_BG": "#1e293b",
            "CTM_HEADER_BORDER": "#475569",
            "CTM_SIDEBAR_BG": "#1e293b",
            "CTM_SIDEBAR_TEXT": "#cbd5e1",
            "CTM_RADIO_CHECKED_BG": "var(--ctm-cyan-soft)",
            "CTM_RADIO_CHECKED_BORDER": "rgba(34, 211, 238, .4)",
            "CTM_KPI_AFTER_BORDER": "rgba(34, 211, 238, .15)",
            "CTM_PANEL_GRADIENT": "linear-gradient(145deg, #1e293b, #0f172a)",
            "CTM_APP_GRADIENT": (
                "radial-gradient(circle at 86% 0%, rgba(34, 211, 238, .06), transparent 28%), "
                "linear-gradient(180deg, #0f172a 0%, #1e293b 100%)"
            ),
        }

    css = """
    :root {
        --ctm-bg: __CTM_BG__;
        --ctm-panel: __CTM_PANEL__;
        --ctm-panel-2: __CTM_PANEL_2__;
        --ctm-border: __CTM_BORDER__;
        --ctm-border-strong: __CTM_BORDER_STRONG__;
        --ctm-text: __CTM_TEXT__;
        --ctm-muted: __CTM_MUTED__;
        --ctm-cyan: __CTM_CYAN__;
        --ctm-cyan-soft: __CTM_CYAN_SOFT__;
        --ctm-amber: __CTM_AMBER__;
        --ctm-red: __CTM_RED__;
        --ctm-green: __CTM_GREEN__;
        --ctm-shadow: __CTM_SHADOW__;
    }
    .stApp {
        background: __CTM_APP_GRADIENT__ !important;
        color: var(--ctm-text);
        font-family: Inter, Aptos, "Segoe UI", sans-serif;
    }
    [data-testid="stHeader"] {
        background: __CTM_HEADER_BG__ !important;
        border-bottom: 1px solid __CTM_HEADER_BORDER__;
        backdrop-filter: blur(18px);
    }
    [data-testid="stAppViewContainer"] .main,
    [data-testid="stMain"] {
        padding-top: 3.25rem !important;
    }
    [data-testid="stSidebar"] {
        background: __CTM_SIDEBAR_BG__ !important;
        border-right: 1px solid var(--ctm-border);
    }
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p,
    [data-testid="stSidebar"] label {
        color: __CTM_SIDEBAR_TEXT__;
    }
    [data-testid="stSidebar"] h2 {
        color: var(--ctm-text);
        letter-spacing: -.02em;
    }
    [data-testid="stSidebar"] .ctm-sidebar-label {
        color: var(--ctm-cyan);
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: .68rem;
        font-weight: 500;
        letter-spacing: .12em;
        text-transform: uppercase;
    }
    [data-testid="stSidebar"] [role="radiogroup"] {
        gap: 4px;
    }
    [data-testid="stSidebar"] [role="radio"] {
        border: 1px solid transparent;
        border-radius: 8px;
        padding: 7px 9px;
        transition: border-color .18s ease, background .18s ease;
    }
    [data-testid="stSidebar"] [role="radio"]:has(input:checked) {
        background: __CTM_RADIO_CHECKED_BG__;
        border-color: __CTM_RADIO_CHECKED_BORDER__;
    }
    .block-container {
        max-width: 1480px;
        padding-top: 4.25rem !important;
        padding-bottom: 3.5rem;
    }
    h1, h2, h3 {
        color: var(--ctm-text);
        letter-spacing: -.035em;
    }
    h1 {
        font-size: clamp(2.15rem, 4vw, 3.6rem);
        line-height: 1;
        margin-bottom: .35rem;
    }
    h3 {
        font-size: 1rem;
        text-transform: uppercase;
        letter-spacing: .11em;
    }
    .ctm-eyebrow {
        color: var(--ctm-cyan);
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: .72rem;
        font-weight: 800;
        letter-spacing: .16em;
        text-transform: uppercase;
    }
    .ctm-title-row {
        display: flex;
        align-items: flex-end;
        justify-content: space-between;
        gap: 24px;
        min-height: 150px;
        border-bottom: 1px solid var(--ctm-border);
        padding-bottom: 20px;
        margin-bottom: 24px;
        position: relative;
        z-index: 1;
    }
    .ctm-status {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        color: var(--ctm-muted);
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: .72rem;
        white-space: nowrap;
    }
    .ctm-status::before {
        content: "";
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: var(--ctm-green);
        box-shadow: 0 0 14px var(--ctm-green);
    }
    .ctm-subtitle, .muted {
        color: var(--ctm-muted);
    }
    .ctm-kpi-grid {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 12px;
        margin: 10px 0 22px;
    }
    .ctm-kpi {
        position: relative;
        overflow: hidden;
        min-height: 112px;
        padding: 18px;
        background: linear-gradient(145deg, var(--ctm-panel-2), var(--ctm-panel));
        border: 1px solid var(--ctm-border);
        border-radius: 14px;
        box-shadow: var(--ctm-shadow);
    }
    .ctm-kpi::after {
        content: "";
        position: absolute;
        inset: auto -25px -44px auto;
        width: 100px;
        height: 100px;
        border: 1px solid __CTM_KPI_AFTER_BORDER__;
        border-radius: 50%;
    }
    .ctm-kpi-label {
        color: var(--ctm-muted);
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: .68rem;
        letter-spacing: .12em;
        text-transform: uppercase;
    }
    .ctm-kpi-value {
        display: block;
        color: var(--ctm-text);
        font-size: clamp(1.7rem, 3vw, 2.45rem);
        font-weight: 760;
        line-height: 1.1;
        margin-top: 12px;
    }
    .ctm-kpi-accent .ctm-kpi-value { color: var(--ctm-cyan); }
    .ctm-kpi-alert .ctm-kpi-value { color: var(--ctm-amber); }
    .ctm-panel {
        background: __CTM_PANEL_GRADIENT__;
        border: 1px solid var(--ctm-border);
        border-radius: 14px;
        padding: 18px;
        box-shadow: var(--ctm-shadow);
    }
    .ctm-section-label {
        color: var(--ctm-cyan);
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: .68rem;
        font-weight: 800;
        letter-spacing: .14em;
        text-transform: uppercase;
    }
    .ctm-view-header {
        border-left: 2px solid var(--ctm-cyan);
        padding: 2px 0 2px 16px;
        margin: 4px 0 26px;
    }
    .ctm-view-header h2 {
        font-size: clamp(1.65rem, 3vw, 2.35rem);
        margin: 7px 0 4px;
    }
    .ctm-view-header p {
        max-width: 760px;
        margin: 0;
    }
    .ctm-distribution {
        display: grid;
        gap: 13px;
        padding: 4px 2px 8px;
    }
    .ctm-distribution-row {
        display: grid;
        grid-template-columns: minmax(120px, 170px) minmax(90px, 1fr) 42px;
        align-items: center;
        gap: 12px;
    }
    .ctm-distribution-label {
        color: var(--ctm-text);
        font-size: .82rem;
        font-weight: 680;
        line-height: 1.25;
        overflow-wrap: anywhere;
    }
    .ctm-distribution-track {
        height: 9px;
        overflow: hidden;
        background: rgba(143, 165, 184, .12);
        border: 1px solid rgba(143, 165, 184, .10);
        border-radius: 999px;
    }
    .ctm-distribution-fill {
        height: 100%;
        min-width: 0;
        border-radius: inherit;
        background: linear-gradient(90deg, var(--ctm-cyan), #9be8ff);
        box-shadow: 0 0 16px rgba(69, 217, 255, .30);
    }
    .ctm-distribution-count {
        color: var(--ctm-muted);
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: .78rem;
        text-align: right;
    }
    .ctm-distribution-empty {
        color: var(--ctm-muted);
        font-size: .82rem;
        padding: 10px 0;
    }
    [data-testid="stMetric"] {
        background: linear-gradient(145deg, var(--ctm-panel-2), var(--ctm-panel));
        border: 1px solid var(--ctm-border);
        border-radius: 14px;
        padding: 16px;
        box-shadow: var(--ctm-shadow);
    }
    [data-testid="stMetricLabel"], [data-testid="stMetricDelta"] {
        color: var(--ctm-muted);
    }
    [data-testid="stMetricValue"] {
        color: var(--ctm-text);
        font-weight: 750;
    }
    .path-card {
        background: var(--ctm-panel);
        border: 1px solid var(--ctm-border);
        border-radius: 14px;
        padding: 16px;
        margin: 12px 0;
        color: inherit;
        box-shadow: var(--ctm-shadow);
    }
    .path-top { display:flex; flex-wrap:wrap; align-items:center; gap:10px; margin-bottom:14px; }
    .path-score { color: var(--ctm-accent); font-weight:700; }
    .path-classification {
        background: var(--ctm-warning-soft);
        color: var(--ctm-warning);
        border-radius:999px;
        padding:3px 9px;
        font-size:12px;
    }
    .path-nodes { display:flex; flex-wrap:wrap; align-items:center; gap:8px; }
    .path-node {
        background: var(--ctm-panel-2);
        border:1px solid var(--ctm-border);
        color: inherit;
        padding:9px 12px;
        border-radius:8px;
    }
    .path-arrow { color: var(--ctm-accent); font-size:20px; font-weight:700; }
    .path-card pre {
        white-space:pre-wrap;
        overflow-wrap:anywhere;
        background: var(--ctm-panel-2);
        color: inherit;
        padding:12px;
        border-radius:8px;
        border: 1px solid var(--ctm-border);
    }
    div[data-testid="stDataFrame"] {
        border: 1px solid var(--ctm-border);
        border-radius: 10px;
        overflow:hidden;
    }
    .risk-pill {
        display:inline-flex;
        align-items:center;
        gap:6px;
        padding:2px 8px;
        border-radius:999px;
        font-size:11px;
        font-weight:700;
        border:1px solid var(--ctm-border);
        color: inherit;
        background: var(--ctm-panel-2);
    }
    .risk-pill.risk-critical { border-color: var(--ctm-red); color: var(--ctm-red); background: rgba(255,107,107,.10); }
    .risk-pill.risk-high { border-color: var(--ctm-amber); color: var(--ctm-amber); background: rgba(255,189,85,.10); }
    .risk-pill.risk-medium { border-color: var(--ctm-cyan); color: var(--ctm-cyan); background: var(--ctm-cyan-soft); }
    .risk-pill.risk-low { border-color: var(--ctm-green); color: var(--ctm-green); background: rgba(105,213,164,.10); }
    .decision-pill {
        display:inline-flex;
        align-items:center;
        gap:6px;
        padding:2px 8px;
        border-radius:999px;
        font-size:11px;
        font-weight:700;
        border:1px solid var(--ctm-border);
        color: inherit;
        background: var(--ctm-panel-2);
    }
    div[data-testid="stDataFrame"], div[data-testid="stDataEditor"] {
        border: 1px solid var(--ctm-border);
        border-radius: 14px;
        overflow: hidden;
        box-shadow: var(--ctm-shadow);
    }
    div[data-testid="stForm"], div[data-testid="stExpander"] {
        background: var(--ctm-panel);
        border: 1px solid var(--ctm-border);
        border-radius: 14px;
    }
    .stButton > button, .stDownloadButton > button {
        border: 1px solid var(--ctm-border-strong);
        border-radius: 8px;
        background: var(--ctm-panel-2);
        color: var(--ctm-text);
        font-weight: 650;
    }
    .stButton > button[kind="primary"] {
        background: var(--ctm-cyan);
        border-color: var(--ctm-cyan);
        color: #041018;
    }
    .stButton > button[kind="primary"] p,
    .stButton > button[kind="primary"] span,
    .stButton > button[kind="primary"] div {
        color: #041018 !important;
        font-weight: 760;
    }
    .stButton > button:hover, .stDownloadButton > button:hover {
        border-color: var(--ctm-cyan);
        color: var(--ctm-cyan);
    }
    .stButton > button[kind="primary"]:hover {
        background: #75e5ff;
        border-color: #75e5ff;
        color: #041018;
    }
    @media (max-width: 900px) {
        .ctm-kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        .ctm-title-row {
            align-items: flex-start;
            flex-direction: column;
            min-height: 0;
            padding-top: 12px;
        }
        h1 { font-size: clamp(1.85rem, 10vw, 2.65rem); }
        .ctm-distribution-row {
            grid-template-columns: minmax(105px, 135px) minmax(70px, 1fr) 34px;
            gap: 8px;
        }
        .ctm-distribution-label { font-size: .76rem; }
    }
    /* ── Visibility Enhancements ── */
    .stApp, .stApp * {
        font-size: 1rem !important;
    }
    h1, h2, h3, h4 {
        font-weight: 700 !important;
        color: var(--ctm-text) !important;
    }
    .stMarkdown, .stMarkdown p, .stMarkdown div {
        color: var(--ctm-text) !important;
        font-size: 1rem !important;
    }
    .stMetricLabel, .stMetricDelta, .stMetricValue {
        color: var(--ctm-text) !important;
        font-weight: 600 !important;
    }
    .stMetricValue {
        font-size: 1.5rem !important;
    }
    [data-testid="stMetric"] {
        background: linear-gradient(145deg, var(--ctm-panel-2), var(--ctm-panel)) !important;
        border: 2px solid var(--ctm-border) !important;
        padding: 20px !important;
    }
    .stButton > button, .stDownloadButton > button {
        font-size: 1rem !important;
        font-weight: 600 !important;
        padding: 10px 20px !important;
        border: 2px solid var(--ctm-border-strong) !important;
        background: var(--ctm-panel-2) !important;
        color: var(--ctm-text) !important;
    }
    .stButton > button[kind="primary"] {
        background: var(--ctm-cyan) !important;
        color: #081018 !important;
        border: 2px solid var(--ctm-cyan) !important;
        font-weight: 700 !important;
    }
    .stButton > button:hover, .stDownloadButton > button:hover {
        border-color: var(--ctm-cyan) !important;
        color: var(--ctm-cyan) !important;
    }
    .stButton > button[kind="primary"]:hover {
        background: #75e5ff !important;
    }
    .stSelectbox > div > div, .stMultiSelect > div > div {
        background: var(--ctm-panel-2) !important;
        border: 2px solid var(--ctm-border) !important;
        color: var(--ctm-text) !important;
    }
    .stTextInput > div > div > input {
        background: var(--ctm-panel-2) !important;
        border: 2px solid var(--ctm-border) !important;
        color: var(--ctm-text) !important;
    }
    .stSlider > div > div > div {
        color: var(--ctm-cyan) !important;
    }
    .stRadio > div, .stToggle > div {
        color: var(--ctm-text) !important;
    }
    .stDataFrame, .stDataEditor {
        border: 2px solid var(--ctm-border) !important;
        font-size: 1rem !important;
    }
    .stDataFrame th, .stDataEditor th {
        background: var(--ctm-panel-2) !important;
        color: var(--ctm-text) !important;
        font-weight: 700 !important;
    }
    .stDataFrame td, .stDataEditor td {
        background: var(--ctm-panel) !important;
        color: var(--ctm-text) !important;
    }
    .risk-pill, .decision-pill {
        font-size: 12px !important;
        font-weight: 700 !important;
        padding: 4px 10px !important;
        border: 2px solid var(--ctm-border) !important;
    }
    .ctm-kpi-label {
        font-size: .85rem !important;
        font-weight: 700 !important;
        color: var(--ctm-muted) !important;
    }
    .ctm-kpi-value {
        font-size: 2rem !important;
        font-weight: 800 !important;
        color: var(--ctm-text) !important;
    }
    .ctm-eyebrow {
        font-size: .8rem !important;
        font-weight: 800 !important;
        letter-spacing: .2em !important;
    }
    .ctm-sidebar-label {
        font-size: .8rem !important;
        font-weight: 800 !important;
    }
    .stSidebar, [data-testid="stSidebar"] {
        background: var(--ctm-sidebar-bg) !important;
        border-right: 2px solid var(--ctm-border) !important;
    }
    .stSidebar * {
        color: var(--ctm-sidebar-text) !important;
        font-weight: 400 !important;
    }
    .path-node {
        background: var(--ctm-panel-2) !important;
        border: 2px solid var(--ctm-border) !important;
        color: var(--ctm-text) !important;
        font-weight: 600 !important;
        padding: 10px 14px !important;
    }
    .path-card {
        border: 2px solid var(--ctm-border) !important;
        padding: 20px !important;
        margin: 16px 0 !important;
    }
    div[data-testid="stForm"], div[data-testid="stExpander"] {
        background: var(--ctm-panel) !important;
        border: 2px solid var(--ctm-border) !important;
        padding: 20px !important;
        border-radius: 14px !important;
    }
    div[data-testid="stExpander"] > div > div {
        background: var(--ctm-panel) !important;
    }
    .stExpander header {
        color: var(--ctm-text) !important;
        font-weight: 700 !important;
        font-size: 1.1rem !important;
    }
    .stAlert, .stSuccess, .stError, .stWarning, .stInfo {
        font-size: 1rem !important;
        font-weight: 600 !important;
        border: 2px solid !important;
        padding: 16px !important;
    }
    /* Ensure all text is readable */
    p, span, div, label, td, th, li {
        color: var(--ctm-text) !important;
        opacity: 1 !important;
    }
    .muted, [data-testid="stMetricLabel"], [data-testid="stMetricDelta"] {
        color: var(--ctm-muted) !important;
        opacity: 0.9 !important;
    }
    """
    for key, val in values.items():
        css = css.replace(f"__{key}__", val)
    return css


def _path_markup(path: dict[str, Any]) -> str:
    nodes = path.get("nodes") or [path.get("source", "Unknown"), path.get("entry", "Entry"), path.get("target", "Target")]
    node_markup = []
    for index, node in enumerate(nodes):
        node_markup.append(
            '<span class="path-node">' + html.escape(str(node)) + "</span>"
        )
        if index < len(nodes) - 1:
            node_markup.append('<span class="path-arrow" aria-hidden="true">→</span>')
    classification = html.escape(str(path.get("classification", "inferred_candidate")))
    relationship = html.escape(str(path.get("relationship", "candidate")))
    limitations = path.get("limitations") or []
    limits_markup = "".join(f"<li>{html.escape(str(item))}</li>" for item in limitations)
    return (
        '<div class="path-card"><div class="path-top"><strong>'
        + html.escape(str(path.get("path_id", "Candidate path")))
        + '</strong><span class="path-score">Priority score '
        + html.escape(str(path.get("path_score", "n/a")))
        + ' / 100 (heuristic; not a probability)</span><span class="path-classification">'
        + classification.replace("_", " ")
        + '</span></div><div class="path-nodes">'
        + "".join(node_markup)
        + '</div><p class="muted">Relationship: '
        + relationship
        + '</p><details><summary>Evidence and limitations</summary><pre>'
        + html.escape(json.dumps(path.get("evidence", {}), indent=2, sort_keys=True))
        + '</pre><ul>'
        + limits_markup
        + "</ul></details></div>"
    )


def _load_findings(st: Any) -> tuple[list[Any] | None, str]:
    mode = st.sidebar.radio("Data source", ("Sample input directory", "Scanner export"))
    previous_mode = st.session_state.get("ctm_mode")
    if previous_mode != mode:
        st.session_state["ctm_mode"] = mode
        st.session_state.pop("ctm_findings", None)
        st.session_state.pop("ctm_source", None)
        st.session_state.pop("ctm_error", None)
    if mode == "Sample input directory":
        default_dir = str(Path("mock_inputs"))
        input_dir = st.sidebar.text_input("Input directory", value=default_dir)
        if st.sidebar.button("Run CTM analysis", type="primary"):
            st.session_state.pop("ctm_findings", None)
            try:
                st.session_state["ctm_findings"] = run(input_dir)
                st.session_state["ctm_source"] = f"Input directory: {input_dir}"
                st.session_state.pop("ctm_error", None)
            except (OSError, TypeError, ValueError) as exc:
                st.session_state["ctm_error"] = f"{type(exc).__name__}: {exc}"
        if "ctm_findings" not in st.session_state:
            try:
                st.session_state["ctm_findings"] = run(input_dir)
                st.session_state["ctm_source"] = f"Input directory: {input_dir}"
            except (OSError, TypeError, ValueError) as exc:
                st.session_state["ctm_error"] = f"{type(exc).__name__}: {exc}"
    else:
        scanner = st.sidebar.selectbox("Scanner format", SCANNERS)
        uploaded = st.sidebar.file_uploader(
            "Upload an existing scanner export",
            type=["json", "jsonl", "xml", "nessus", "csv", "txt"],
            help="The file is processed locally by CTM; it is not uploaded to a service.",
        )
        if uploaded is not None and st.sidebar.button("Analyze scanner export", type="primary"):
            st.session_state.pop("ctm_findings", None)
            try:
                suffix = Path(uploaded.name).suffix or ".data"
                temporary_path = None
                try:
                    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as temporary:
                        temporary.write(uploaded.getvalue())
                        temporary_path = temporary.name
                    findings = run_scanner(scanner, temporary_path)
                finally:
                    if temporary_path:
                        Path(temporary_path).unlink(missing_ok=True)
                st.session_state["ctm_findings"] = findings
                st.session_state["ctm_source"] = f"{scanner}: {uploaded.name}"
                st.session_state.pop("ctm_error", None)
            except (OSError, TypeError, ValueError, csv.Error, ParseError) as exc:
                st.session_state["ctm_error"] = f"{type(exc).__name__}: {exc}"

    if st.session_state.get("ctm_error"):
        st.sidebar.error(st.session_state["ctm_error"])
    return st.session_state.get("ctm_findings"), st.session_state.get("ctm_source", "No analysis loaded")


def _risk_pill(level: str) -> str:
    """Return a small HTML pill for a risk level, theme-adaptive via currentColor."""
    return (
        f'<span class="risk-pill risk-{level.lower()}">{level}</span>'
    )


def _decision_pill(decision: str) -> str:
    """Return a small HTML pill for a security decision."""
    return f'<span class="decision-pill">{decision}</span>'


def _kpi_grid(items: list[tuple[str, str, str]]) -> str:
    cards = "".join(
        f'<div class="ctm-kpi {tone}">'
        f'<span class="ctm-kpi-label">{html.escape(label)}</span>'
        f'<strong class="ctm-kpi-value">{html.escape(value)}</strong>'
        "</div>"
        for label, value, tone in items
    )
    return f'<div class="ctm-kpi-grid">{cards}</div>'


def _view_header(eyebrow: str, title: str, description: str) -> str:
    return (
        '<div class="ctm-view-header">'
        f'<div class="ctm-section-label">{html.escape(eyebrow)}</div>'
        f'<h2>{html.escape(title)}</h2>'
        f'<p class="muted">{html.escape(description)}</p>'
        '</div>'
    )


def _distribution_markup(
    items: list[tuple[str, int]],
    *,
    empty_message: str,
) -> str:
    total = sum(count for _, count in items)
    if total == 0:
        return f'<p class="ctm-distribution-empty">{html.escape(empty_message)}</p>'

    rows = []
    for label, count in items:
        percentage = count / total * 100
        rows.append(
            '<div class="ctm-distribution-row">'
            f'<span class="ctm-distribution-label">{html.escape(label)}</span>'
            '<span class="ctm-distribution-track">'
            f'<span class="ctm-distribution-fill" style="width:{percentage:.2f}%"></span>'
            '</span>'
            f'<span class="ctm-distribution-count">{count}</span>'
            '</div>'
        )
    return '<div class="ctm-distribution">' + "".join(rows) + "</div>"


def main() -> None:
    import pandas as pd
    import streamlit as st

    # ── Auto-refresh ─────────────────────────────────────────────
    if "ctm_auto_refresh_count" not in st.session_state:
        st.session_state["ctm_auto_refresh_count"] = 0

    # ── UX controls (must come before CSS) ───────────────────────
    theme_mode = st.sidebar.radio("Theme", ("Dark", "Light"), index=0)
    dark_mode = theme_mode == "Dark"

    auto_refresh = st.sidebar.toggle("Auto-refresh", value=False, key="ctm_auto_refresh_toggle")
    if auto_refresh:
        st.sidebar.caption("Reloads findings every 30 seconds")

    st.set_page_config(page_title="CTM Security Workbench", page_icon="\U0001f6e1\ufe0f", layout="wide")
    st.markdown(f"<style>{_theme_css(dark_mode=dark_mode)}</style>", unsafe_allow_html=True)

    st.sidebar.markdown("## CTM")
    st.sidebar.markdown(
        '<div class="ctm-sidebar-label">Security operations console</div>',
        unsafe_allow_html=True,
    )
    st.sidebar.caption("Contextual Threat Modeler")

    st.sidebar.divider()

    # ── Saved filter presets ─────────────────────────────────────
    st.sidebar.markdown('<div class="ctm-sidebar-label">Saved filter presets</div>', unsafe_allow_html=True)
    preset_name = st.sidebar.text_input("Save current filters as", key="preset_name")
    if st.sidebar.button("Save preset", key="save_preset"):
        if preset_name:
            presets = st.session_state.get("ctm_filter_presets", {})
            presets[preset_name] = {
                "risk_levels": st.session_state.get("ctm_filter_risk", []),
                "decisions": st.session_state.get("ctm_filter_decision", []),
                "owners": st.session_state.get("ctm_filter_owner", []),
                "cwes": st.session_state.get("ctm_filter_cwe", []),
                "cves": st.session_state.get("ctm_filter_cve", []),
                "statuses": st.session_state.get("ctm_filter_status", []),
                "sla_statuses": st.session_state.get("ctm_filter_sla", []),
                "minimum_confidence": st.session_state.get("ctm_filter_confidence", 0.0),
                "search": st.session_state.get("ctm_filter_search", ""),
            }
            st.session_state["ctm_filter_presets"] = presets
            st.sidebar.success(f"Preset '{preset_name}' saved")

    presets = st.session_state.get("ctm_filter_presets", {})
    if presets:
        selected_preset = st.sidebar.selectbox(
            "Load preset",
            options=["(none)"] + sorted(presets.keys()),
            key="preset_select",
        )
        if selected_preset != "(none)" and st.sidebar.button("Apply preset", key="apply_preset"):
            preset = presets[selected_preset]
            st.session_state["ctm_filter_risk"] = preset.get("risk_levels", [])
            st.session_state["ctm_filter_decision"] = preset.get("decisions", [])
            st.session_state["ctm_filter_owner"] = preset.get("owners", [])
            st.session_state["ctm_filter_cwe"] = preset.get("cwes", [])
            st.session_state["ctm_filter_cve"] = preset.get("cves", [])
            st.session_state["ctm_filter_status"] = preset.get("statuses", [])
            st.session_state["ctm_filter_sla"] = preset.get("sla_statuses", [])
            st.session_state["ctm_filter_confidence"] = preset.get("minimum_confidence", 0.0)
            st.session_state["ctm_filter_search"] = preset.get("search", "")
            st.sidebar.success(f"Preset '{selected_preset}' applied")

    st.sidebar.divider()
    findings, source_label = _load_findings(st)

    st.markdown(
        '<div class="ctm-title-row">'
        '<div><div class="ctm-eyebrow">Threat intelligence / contextual risk</div>'
        '<h1>Security Operations</h1>'
        f'<p class="ctm-subtitle">Local analysis · <code>{html.escape(source_label)}</code></p>'
        '</div><div class="ctm-status">Engine ready · local-only processing</div>'
        '</div>',
        unsafe_allow_html=True,
    )
    if findings is None:
        st.info("Choose a local input directory or upload an existing scanner export to begin.")
        return

    findings = list(findings)
    summary = build_dashboard_summary(findings)
    command_center = build_command_center(
        findings,
        now=datetime.now(timezone.utc),
    )
    remediation = {item["finding_id"]: item for item in build_remediation_plan(findings)}
    all_rows = finding_table_rows(findings)

    nav = st.sidebar.radio(
        "Workspace",
        (
            "Overview",
            "Findings explorer",
            "Assets",
            "Attack paths",
            "Threat mappings",
            "Reports",
        ),
    )

    if nav == "Overview":
        st.markdown('<div class="ctm-section-label">Analyst command center</div>', unsafe_allow_html=True)
        st.markdown(
            _kpi_grid([
                ("Actions", str(command_center["summary"]["actions"]), "ctm-kpi-accent"),
                ("SLA overdue", str(command_center["summary"]["overdue"]), "ctm-kpi-alert"),
                ("Unverified", str(command_center["summary"]["unverified"]), ""),
                ("Candidate paths", str(command_center["summary"]["candidate_paths"]), ""),
            ]),
            unsafe_allow_html=True,
        )

        if command_center["actions"]:
            action_rows = [
                {
                    "Finding": item["finding_id"],
                    "Asset": item["asset_id"],
                    "Risk": item["risk"],
                    "Score": f'{item["score"]:.1f}',
                    "Priority": item["priority"],
                    "SLA": item["status"],
                    "Verification": "Verified" if item["verified"] else "Pending",
                    "Why now": " · ".join(item["reasons"]),
                }
                for item in command_center["actions"]
            ]
            st.dataframe(
                pd.DataFrame(action_rows),
                width="stretch",
                hide_index=True,
            )
        else:
            st.success("No urgent analyst actions were identified.")

        st.divider()

        st.markdown('<div class="ctm-section-label">Exposure snapshot</div>', unsafe_allow_html=True)
        st.markdown(
            _kpi_grid([
                ("Total findings", str(summary["total"]), ""),
                ("Critical / high", str(summary["critical_high"]), "ctm-kpi-alert"),
                ("Average risk", f'{summary["average_score"]:.1f}/100', "ctm-kpi-accent"),
                ("Candidate paths", str(len(summary["attack_paths"])), ""),
            ]),
            unsafe_allow_html=True,
        )

        st.divider()

        col_left, col_right = st.columns([1, 1])
        with col_left:
            st.subheader("Risk distribution")
            st.markdown(
                _distribution_markup(
                    [
                        (level.title(), summary["risk_levels"][level])
                        for level in RISK_ORDER
                    ],
                    empty_message="No risk distribution is available.",
                ),
                unsafe_allow_html=True,
            )
        with col_right:
            st.subheader("Security decisions")
            decisions = summary["decisions"]
            if decisions:
                st.markdown(
                    _distribution_markup(
                        [
                            (label.replace("_", " ").title(), count)
                            for label, count in sorted(decisions.items())
                        ],
                        empty_message="No decisions to display for the current dataset.",
                    ),
                    unsafe_allow_html=True,
                )
            else:
                st.caption("No decisions to display for the current dataset.")

        st.divider()

        st.subheader("Highest-priority findings")
        if all_rows:
            top_rows = all_rows[:8]
            table_rows = [
                {
                    "Risk": row["Risk"],
                    "ID": row["ID"],
                    "Asset": row["Asset"],
                    "Endpoint": row["Endpoint"],
                    "Score": f'{row["Score"]:.1f}',
                    "Decision": row["Decision"],
                }
                for row in top_rows
            ]
            st.dataframe(
                pd.DataFrame(table_rows),
                width="stretch",
                hide_index=True,
            )
        else:
            st.success("No findings were returned by CTM for this input.")

        st.divider()

        st.subheader("Candidate attack paths")
        st.caption("Candidate correlations are not proof of exploitability or a confirmed attack chain.")
        if summary["attack_paths"]:
            for path in summary["attack_paths"][:5]:
                st.markdown(_path_markup(path), unsafe_allow_html=True)
        else:
            st.caption("No candidate attack paths were returned by the engine.")

    elif nav == "Findings explorer":
        st.markdown(
            _view_header(
                "Evidence queue",
                "Findings Explorer",
                "Filter the analyst queue by risk, ownership, validation, and remediation state.",
            ),
            unsafe_allow_html=True,
        )
        f1, f2, f3, f4 = st.columns(4)
        risk_filter = f1.multiselect(
            "Risk level", RISK_ORDER, default=list(RISK_ORDER),
            key="ctm_filter_risk",
        )
        decision_options = sorted({item.decision for item in findings})
        decision_filter = f2.multiselect(
            "Decision", decision_options, default=decision_options,
            key="ctm_filter_decision",
        )
        owner_options = sorted({
            str(item.evidence.get("owner") or "unassigned")
            for item in findings
        })
        owner_filter = f3.multiselect(
            "Owner", owner_options, default=owner_options,
            key="ctm_filter_owner",
        )
        status_options = sorted({
            str(item.vulnerability.get("status") or "discovered")
            for item in findings
        })
        status_filter = f4.multiselect(
            "Validation status", status_options, default=status_options,
            key="ctm_filter_status",
        )

        f5, f6, f7, f8 = st.columns(4)
        cwe_options = sorted({
            str(item.vulnerability.get("cwe") or "uncategorized")
            for item in findings
        })
        cwe_filter = f5.multiselect(
            "CWE", cwe_options, default=cwe_options,
            key="ctm_filter_cwe",
        )
        cve_options = sorted({
            str(item.vulnerability.get("cve") or "uncategorized")
            for item in findings
        })
        cve_filter = f6.multiselect(
            "CVE", cve_options, default=cve_options,
            key="ctm_filter_cve",
        )
        sla_options = [
            "overdue",
            "due-soon",
            "on-track",
            "exception",
            "unscheduled",
        ]
        sla_filter = f7.multiselect(
            "SLA status", sla_options, default=sla_options,
            key="ctm_filter_sla",
        )
        min_confidence = f8.slider(
            "Minimum confidence", 0.0, 1.0, 0.0, 0.05,
            key="ctm_filter_confidence",
        )

        search = st.text_input(
            "Search ID, asset, endpoint, or vulnerability",
            key="ctm_filter_search",
        )
        filtered = filter_findings(
            findings,
            risk_levels=risk_filter,
            decisions=decision_filter,
            owners=owner_filter,
            cwes=cwe_filter,
            cves=cve_filter,
            statuses=status_filter,
            sla_statuses=sla_filter,
            minimum_confidence=min_confidence,
            search=search,
            now=datetime.now(timezone.utc),
        )
        filtered_rows = finding_table_rows(filtered)
        st.caption(f"{len(filtered)} of {len(findings)} findings")
        if filtered_rows:
            for row in filtered_rows:
                level = row["Risk"].upper()
                pill = _risk_pill(level)
                decision_pill = _decision_pill(row["Decision"])
                cols = st.columns([0.10, 0.26, 0.16, 0.24, 0.14, 0.10])
                cols[0].markdown(pill, unsafe_allow_html=True)
                cols[1].write(f'**{row["ID"]}**')
                cols[2].write(row["Asset"])
                cols[3].write(f'{row["Endpoint"]}')
                cols[4].write(f'{row["Score"]:.1f}/100')
                cols[5].markdown(decision_pill, unsafe_allow_html=True)
        else:
            st.info("No findings match the selected filters.")

        if filtered:
            st.divider()
            selected_id = st.selectbox("Inspect finding", [item.id for item in filtered])
            finding = next(item for item in filtered if item.id == selected_id)
            s1, s2, s3, s4 = st.columns(4)
            s1.metric("Risk score", f"{finding.score:.1f}/100")
            s2.metric("Likelihood", f"{finding.likelihood:.1f}/10")
            s3.metric("Impact", f"{finding.impact:.1f}/10")
            s4.metric("Confidence", f"{finding.confidence:.0%}")
            d1, d2 = st.columns([0.30, 0.70])
            d1.write(f"**Decision:** {_decision_pill(finding.decision)}", unsafe_allow_html=True)
            d2.write(f"**Asset:** `{finding.asset_id}`")
            st.markdown("#### Rationale")
            for reason in finding.rationale or ["No additional rationale recorded."]:
                st.write(f"- {reason}")
            st.markdown("#### Remediation guidance")
            recommendation = remediation.get(finding.id, {})
            st.write(f"**{recommendation.get('priority', '-')}** - {recommendation.get('action', 'No recommendation available.')}")
            with st.expander("Evidence and context"):
                st.json({
                    "evidence": finding.evidence,
                    "exposure": finding.exposure,
                    "controls": finding.controls,
                    "vulnerability": finding.vulnerability,
                })
            with st.expander("Threat mappings"):
                st.write("**STRIDE:** " + (", ".join(finding.threats) or "None mapped"))
                st.write("**MITRE ATT&CK:** " + (", ".join(finding.attack_techniques) or "None mapped"))
            with st.expander("Associated candidate paths"):
                if finding.attack_paths:
                    for path in finding.attack_paths:
                        st.markdown(_path_markup(path), unsafe_allow_html=True)
                else:
                    st.caption("No candidate path associated with this finding.")
            with st.expander("Analyst workflow"), st.form(key=f"workflow-{finding.id}"):
                owner = st.text_input(
                    "Owner",
                    value=str(finding.evidence.get("owner") or ""),
                )
                workflow_status = st.selectbox(
                    "Remediation status",
                    [
                        "open",
                        "in-progress",
                        "blocked",
                        "resolved",
                        "accepted-risk",
                    ],
                    index=[
                        "open",
                        "in-progress",
                        "blocked",
                        "resolved",
                        "accepted-risk",
                    ].index(
                        str(finding.evidence.get("remediation_status") or "open")
                    ),
                )
                ticket_url = st.text_input(
                    "Ticket URL",
                    value=str(finding.evidence.get("ticket_url") or ""),
                )
                exception_reason = st.text_input(
                    "Exception reason",
                    value=str(
                        finding.evidence.get("remediation_exception", {}).get(
                            "reason",
                            "",
                        )
                    ),
                )
                exception_approver = st.text_input(
                    "Exception approver",
                    value=str(
                        finding.evidence.get("remediation_exception", {}).get(
                            "approver",
                            "",
                        )
                    ),
                )
                exception_expires_at = st.text_input(
                    "Exception expiry (ISO-8601)",
                    value=str(
                        finding.evidence.get("remediation_exception", {}).get(
                            "expires_at",
                            "",
                        )
                    ),
                )
                submitted = st.form_submit_button("Save workflow")
                if submitted:
                    try:
                        update_finding_workflow(
                            finding,
                            owner=owner,
                            status=workflow_status,
                            ticket_url=ticket_url,
                            exception_reason=exception_reason,
                            exception_approver=exception_approver,
                            exception_expires_at=exception_expires_at,
                            approved_at=datetime.now(timezone.utc).isoformat(),
                        )
                    except ValueError as exc:
                        st.error(str(exc))
                    else:
                        st.success("Workflow metadata saved for this session.")

    elif nav == "Assets":
        st.markdown(
            _view_header(
                "Asset posture",
                "Asset Inventory",
                "Review risk concentration, exposure, verification, and overdue work by asset.",
            ),
            unsafe_allow_html=True,
        )
        asset_rows = build_asset_summary(findings, now=datetime.now(timezone.utc))
        if not asset_rows:
            st.info("No assets were returned by the CTM engine.")
        else:
            selected_asset = st.selectbox(
                "Inspect asset",
                [row["Asset"] for row in asset_rows],
            )
            selected = next(row for row in asset_rows if row["Asset"] == selected_asset)
            a1, a2, a3, a4 = st.columns(4)
            a1.metric("Findings", selected["Findings"])
            a2.metric("Average risk", f'{selected["Average score"]:.1f}/100')
            a3.metric("Verified", selected["Verified"])
            a4.metric("SLA overdue", selected["Overdue"])
            st.caption(f"Owner: {selected['Owner']}")
            st.caption(
                f"Internet-facing findings: {selected['Internet-facing']}"
            )
            st.divider()
            st.dataframe(
                pd.DataFrame(asset_rows),
                width="stretch",
                hide_index=True,
            )

    elif nav == "Attack paths":
        st.markdown(
            _view_header(
                "Candidate graph",
                "Attack Paths",
                "Inspect evidence-backed correlations without treating them as confirmed attack chains.",
            ),
            unsafe_allow_html=True,
        )
        paths = summary["attack_paths"]
        st.caption(
            "Path-priority score uses a 0-100 heuristic, not a probability of a "
            "successful attack. It combines the highest finding score, +5 per "
            "additional same-asset finding (capped at +15), and +5 for "
            "confidential or restricted data, then caps the total at 100."
        )
        st.warning("These are CTM candidate correlations. They do not establish exploitability, successful access, or a confirmed multi-step attack chain.")
        if not paths:
            st.info("No candidate paths were returned by the CTM engine.")
        for path in paths:
            st.markdown(_path_markup(path), unsafe_allow_html=True)
            st.caption("Finding IDs: " + (", ".join(path.get("finding_ids", [])) or "Not specified"))

    elif nav == "Threat mappings":
        st.markdown(
            _view_header(
                "Evidence mappings",
                "Threat Mappings",
                "Trace STRIDE and MITRE ATT&CK candidates back to finding evidence.",
            ),
            unsafe_allow_html=True,
        )
        mapping_rows = [
            {
                "ID": item.id,
                "Asset": item.asset_id,
                "Risk": risk_level(float(item.score)),
                "STRIDE": ", ".join(item.threats),
                "MITRE ATT&CK": ", ".join(item.attack_techniques),
                "Evidence references": len(item.evidence),
            }
            for item in findings
        ]
        st.dataframe(pd.DataFrame(mapping_rows), width="stretch", hide_index=True)
        st.caption("Mappings are those produced by CTM. Review source evidence and limitations before treating them as confirmed.")

    else:
        st.markdown(
            _view_header(
                "Evidence export",
                "Reports",
                "Download validated CTM reports for analysts, leadership, and security tooling.",
            ),
            unsafe_allow_html=True,
        )
        import csv as _csv
        import io as _io

        # Build CSV from current findings
        csv_buffer = _io.StringIO()
        csv_writer = _csv.writer(csv_buffer)
        csv_writer.writerow([
            "ID", "Asset", "Risk", "Score", "Confidence", "Decision",
            "Priority", "Endpoint", "Method", "Path", "CWE", "CVE",
            "Status", "Internet-facing", "Auth required",
        ])
        for finding in findings:
            remediation = build_remediation_plan([finding])
            priority = remediation[0].get("priority", "") if remediation else ""
            csv_writer.writerow([
                finding.id,
                finding.asset_id,
                risk_level(float(finding.score)),
                f"{float(finding.score):.1f}",
                f"{float(finding.confidence):.2f}",
                finding.decision,
                priority,
                f"{finding.method} {finding.path}".strip(),
                finding.method,
                finding.path,
                finding.vulnerability.get("cwe", ""),
                finding.vulnerability.get("cve", ""),
                finding.vulnerability.get("status", "discovered"),
                finding.exposure.get("internet_facing", False),
                finding.exposure.get("authentication_required", False),
            ])
        csv_content = csv_buffer.getvalue()

        formats = (
            ("JSON report", "application/json", render_json(findings), "ctm-report.json"),
            ("HTML report", "text/html", render_html(findings), "ctm-report.html"),
            ("SARIF 2.1.0", "application/sarif+json", render_sarif(findings), "ctm-report.sarif"),
            ("CSV export", "text/csv", csv_content, "ctm-findings.csv"),
        )
        r1, r2, r3, r4 = st.columns(4)
        for (label, mime, content, filename), col in zip(formats, (r1, r2, r3, r4)):
            col.download_button(
                label,
                data=content,
                file_name=filename,
                mime=mime,
                key=f"download-{filename}",
                use_container_width=True,
            )
        st.caption("The dashboard does not replace or alter CTM's CLI reporting behavior.")

    # ── Auto-refresh ─────────────────────────────────────────────
    if auto_refresh:
        import time

        time.sleep(30)
        st.rerun()


if __name__ == "__main__":
    main()
