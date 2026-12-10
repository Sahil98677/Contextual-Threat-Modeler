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

SCANNERS = ("generic-json", "nmap", "nuclei", "trivy", "qualys-xml", "qualys-csv", "nessus")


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




def _theme_css() -> str:
    """Return theme-agnostic dashboard CSS that adapts to Streamlit's theme.

    Colors are derived from ``currentColor`` with ``color-mix`` so the custom
    components stay legible in both the light and dark Streamlit themes without
    needing to know which theme is active.
    """
    return """
    :root {
        color-scheme: light dark;
        --ctm-bg: color-mix(in srgb, currentColor 4%, transparent);
        --ctm-surface: color-mix(in srgb, currentColor 6%, transparent);
        --ctm-surface-2: color-mix(in srgb, currentColor 10%, transparent);
        --ctm-border: color-mix(in srgb, currentColor 22%, transparent);
        --ctm-muted: color-mix(in srgb, currentColor 72%, transparent);
        --ctm-accent: color-mix(in srgb, currentColor 72%, #0d9488);
        --ctm-warning: color-mix(in srgb, currentColor 72%, #b45309);
        --ctm-warning-soft: color-mix(in srgb, currentColor 12%, transparent);
    }
    .stApp {
        background: var(--ctm-bg) !important;
    }
    [data-testid="stMetric"] {
        background: var(--ctm-surface);
        border: 1px solid var(--ctm-border);
        border-radius: 12px;
        padding: 12px;
    }
    .ctm-subtitle, .muted { color: var(--ctm-muted); }
    .path-card {
        background: var(--ctm-surface);
        border: 1px solid var(--ctm-border);
        border-radius: 12px;
        padding: 16px;
        margin: 12px 0;
        color: inherit;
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
        background: var(--ctm-surface-2);
        border:1px solid var(--ctm-border);
        color: inherit;
        padding:9px 12px;
        border-radius:8px;
    }
    .path-arrow { color: var(--ctm-accent); font-size:20px; font-weight:700; }
    .path-card pre {
        white-space:pre-wrap;
        overflow-wrap:anywhere;
        background: var(--ctm-surface-2);
        color: inherit;
        padding:12px;
        border-radius:8px;
        border: 1px solid var(--ctm-border);
    }
    div[data-testid="stDataFrame"] {
        border: 1px solid var(--ctm-border);
        border-radius: 10px;
        overflow:hidden;
    }}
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
        background: var(--ctm-surface-2);
    }}
    .risk-pill.risk-critical { border-color: var(--ctm-accent); background: var(--ctm-accent-soft); color: var(--ctm-accent); }
    .risk-pill.risk-high { border-color: var(--ctm-accent); background: var(--ctm-accent-soft); color: var(--ctm-accent); }
    .risk-pill.risk-medium { border-color: var(--ctm-border); background: var(--ctm-surface-2); color: var(--ctm-text); }
    .risk-pill.risk-low { border-color: var(--ctm-border); background: var(--ctm-surface-2); color: var(--ctm-text); }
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
        background: var(--ctm-surface-2);
    }}
    """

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


def main() -> None:
    import pandas as pd
    import streamlit as st

    st.set_page_config(page_title="CTM Security Workbench", page_icon="\U0001f6e1\ufe0f", layout="wide")
    st.markdown(f"<style>{_theme_css()}</style>", unsafe_allow_html=True)

    st.sidebar.markdown("## \U0001F6E1\uFE0F CTM")
    st.sidebar.caption("Contextual Threat Modeler - Local workbench")
    findings, source_label = _load_findings(st)

    st.title("Security Workbench")
    st.markdown(
        f'<p class="ctm-subtitle">Local analysis - <code>{html.escape(source_label)}</code></p>',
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
        st.subheader("Analyst command center")
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Actions", command_center["summary"]["actions"])
        c2.metric("SLA overdue", command_center["summary"]["overdue"])
        c3.metric("Unverified", command_center["summary"]["unverified"])
        c4.metric("Candidate paths", command_center["summary"]["candidate_paths"])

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

        # Key metrics row
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Total findings", summary["total"])
        m2.metric("Critical / High", summary["critical_high"])
        m3.metric("Average risk score", f'{summary["average_score"]:.1f}/100')
        m4.metric("Candidate paths", len(summary["attack_paths"]))

        st.divider()

        col_left, col_right = st.columns([1, 1])
        with col_left:
            st.subheader("Risk distribution")
            chart_data = pd.DataFrame(
                {"Findings": [summary["risk_levels"][level] for level in RISK_ORDER]},
                index=RISK_ORDER,
            )
            st.bar_chart(chart_data, color="#0f766e")
        with col_right:
            st.subheader("Security decisions")
            decisions = summary["decisions"]
            if decisions:
                st.bar_chart(pd.DataFrame({"Findings": decisions}), color="#0f766e")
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
        st.subheader("Findings explorer")
        f1, f2, f3, f4 = st.columns(4)
        risk_filter = f1.multiselect("Risk level", RISK_ORDER, default=list(RISK_ORDER))
        decision_options = sorted({item.decision for item in findings})
        decision_filter = f2.multiselect("Decision", decision_options, default=decision_options)
        owner_options = sorted({
            str(item.evidence.get("owner") or "unassigned")
            for item in findings
        })
        owner_filter = f3.multiselect("Owner", owner_options, default=owner_options)
        status_options = sorted({
            str(item.vulnerability.get("status") or "discovered")
            for item in findings
        })
        status_filter = f4.multiselect("Validation status", status_options, default=status_options)

        f5, f6, f7, f8 = st.columns(4)
        cwe_options = sorted({
            str(item.vulnerability.get("cwe") or "uncategorized")
            for item in findings
        })
        cwe_filter = f5.multiselect("CWE", cwe_options, default=cwe_options)
        cve_options = sorted({
            str(item.vulnerability.get("cve") or "uncategorized")
            for item in findings
        })
        cve_filter = f6.multiselect("CVE", cve_options, default=cve_options)
        sla_options = [
            "overdue",
            "due-soon",
            "on-track",
            "exception",
            "unscheduled",
        ]
        sla_filter = f7.multiselect("SLA status", sla_options, default=sla_options)
        min_confidence = f8.slider("Minimum confidence", 0.0, 1.0, 0.0, 0.05)

        search = st.text_input("Search ID, asset, endpoint, or vulnerability")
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
        st.subheader("Asset inventory")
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
        st.subheader("Attack-path visualization")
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
        st.subheader("Threat mappings")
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
        st.subheader("Reports")
        st.write("Download reports rendered by CTM's existing reporting modules.")
        formats = (
            ("JSON report", "application/json", render_json(findings), "ctm-report.json"),
            ("HTML report", "text/html", render_html(findings), "ctm-report.html"),
            ("SARIF 2.1.0", "application/sarif+json", render_sarif(findings), "ctm-report.sarif"),
        )
        r1, r2, r3 = st.columns(3)
        for (label, mime, content, filename), col in zip(formats, (r1, r2, r3)):
            col.download_button(
                label,
                data=content,
                file_name=filename,
                mime=mime,
                key=f"download-{filename}",
                use_container_width=True,
            )
        st.caption("The dashboard does not replace or alter CTM's CLI reporting behavior.")


if __name__ == "__main__":
    main()
