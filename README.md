# Contextual Threat Modeler (CTM)

<p align="center">
  <strong>Turn scanner findings into context-aware security decisions.</strong><br>
  Prioritize what to investigate with asset context, evidence, controls, and clear analyst-facing reports.
</p>

<p align="center">
  <a href="https://github.com/Sahil98677/Contextual-Threat-Modeler/actions/workflows/ci.yml">
    <img src="https://github.com/Sahil98677/Contextual-Threat-Modeler/actions/workflows/ci.yml/badge.svg?branch=main" alt="CTM CI">
  </a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/License-MIT-green" alt="MIT License">
</p>

CTM does not replace vulnerability scanners. It consumes their results, adds business and security context, maps threats and attack techniques, calculates contextual risk, analyzes candidate attack paths, and helps determine what should be investigated or tested first.

## Dashboard Preview

Run the dashboard locally with the included synthetic examples—no scanner or hosted service required. Scanner exports are analyzed on your machine.

<p align="center">
  <img src="docs/images/dashboard-overview.png" alt="CTM security operations dashboard with analyst actions, risk metrics, and priority findings" width="49%">
  <img src="docs/images/dashboard-attack-paths.png" alt="CTM highest-priority findings and candidate attack-path visualization" width="49%">
</p>

> **Analyst note:** Path-priority scores are 0–100 heuristics, not probabilities. Same-asset findings are shown as an unordered set, not a confirmed attack sequence.

### Quick dashboard launch

From the repository root, after installing Python 3.10 or newer:

```bash
python -m pip install -e ".[dashboard]"
python -m streamlit run ctm_dashboard.py --server.address 127.0.0.1 --server.port 8501
```

Open [http://127.0.0.1:8501](http://127.0.0.1:8501). For virtual-environment setup on Windows, Linux, Kali Linux, and macOS, see [Getting Started](#getting-started).

## Contents

- [Why CTM?](#why-ctm)
- [Core capabilities](#core-capabilities)
- [Getting Started](#getting-started)
- [Reports and scanner inputs](#7-generate-reports)
- [Compliance, false positives, and performance](#13-map-findings-to-compliance-controls)
- [Architecture](#architecture)
- [Risk and decision models](#risk-model)
- [Validation](#validation)
- [Troubleshooting](#troubleshooting)
- [Security boundary](#security-boundary)
- [License](#license)

## Why CTM?

Traditional scanners tell you:

> "This vulnerability exists."

CTM asks:

> "How dangerous is this vulnerability in this environment, how confident are we, what security controls exist, and what should we do about it?"

```text
Scanner Finding
      ↓
Asset Criticality + Internet Exposure + Authentication Context
      + Data Classification + Vulnerability Evidence + Security Controls
      ↓
Contextual Risk Score → Security Decision → Candidate Attack Paths
```

## Core Capabilities

- Scanner and reconnaissance result ingestion across **11 adapter formats**
- Unified scanner adapter architecture
- Asset and exposure context
- Vulnerability normalization and duplicate / false-positive reduction
- STRIDE threat mapping
- MITRE ATT&CK enrichment
- Cross-asset attack-path correlation (network lateral movement, dependency cascade, multi-hop chains)
- Heuristic CWE-to-compliance mapping (NIST CSF, ISO/IEC 27001, SOC 2, PCI DSS)
- Context-aware likelihood and business-impact calculation
- Security-control adjustment and confidence scoring
- Risk prioritization and automated security decisions
- Prioritized remediation recommendations
- Console, JSON, HTML, SARIF 2.1.0, and CSV reporting
- Historical risk snapshots, posture trends, and SQLite trend database
- Parallel ingestion, incremental caching, and YAML configuration
- Interactive research dashboard with dark/light theme, filter presets, and auto-refresh
- Regression and end-to-end testing

---

## Getting Started

You can run CTM locally on **Windows, Linux, Kali Linux, or macOS** with **Python 3.10 or newer**. You can start with the synthetic sample data included in this repository; you do not need to install a scanner to try CTM.

### 1. Download the repository

**Option A — Git (recommended)**

```bash
git clone https://github.com/Sahil98677/Contextual-Threat-Modeler.git
cd Contextual-Threat-Modeler
```

**Option B — Download ZIP**

1. Open the [CTM GitHub repository](https://github.com/Sahil98677/Contextual-Threat-Modeler).
2. Select **Code → Download ZIP**.
3. Extract the ZIP file.
4. Open a terminal in the extracted `Contextual-Threat-Modeler` folder.

Run the remaining commands from the repository's root folder.

### 2. Check your Python version

```bash
python --version
```

The version must be Python 3.10 or newer. On Linux/macOS, you may need to use `python3 --version`.

### 3. Create a virtual environment

**Windows — PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell prevents activation, use Command Prompt instead:

```bat
py -3 -m venv .venv
.venv\Scripts\activate.bat
```

**Linux, Kali Linux, or macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

If creating the virtual environment fails on Debian/Kali-based Linux, install the Python venv package appropriate for your Python version. For example:

```bash
sudo apt install python3-venv
```

### 4. Install CTM

With the virtual environment activated, run this from the repository root:

```bash
python -m pip install --upgrade pip
python -m pip install -e .
```

### 5. Run CTM for the first time

```bash
ctm
```

This runs CTM against the sample input files in `mock_inputs/` and prints prioritized findings and security decisions in the terminal.

The included sample data is **synthetic demonstration data**. It does not represent real customer infrastructure, credentials, or scan results.

If your terminal cannot find the `ctm` command, try:

```bash
python ctm_cli.py
```

### 6. Open the local dashboard

Install the optional dashboard dependencies in the activated virtual environment:

```bash
python -m pip install -e ".[dashboard]"
```

Start the dashboard from the repository root. It binds to loopback only and opens in your browser at `http://127.0.0.1:8501`:

```bash
python -m streamlit run ctm_dashboard.py --server.address 127.0.0.1 --server.port 8501
```

The Overview, Findings Explorer, Assets, Attack Paths, Threat Mappings, Compliance, and Reports views use results from CTM's existing engine. By default, the dashboard analyzes the repository's `mock_inputs/` synthetic examples. To analyze an existing scanner export, choose **Scanner export**, select the matching adapter, upload the file, and select **Analyze scanner export**. Uploaded files are processed locally in a temporary file; the dashboard does not send them to a hosted service.

The dashboard offers downloads using CTM's existing JSON, HTML, and SARIF report renderers plus findings and compliance CSV exports. Risk scores and decisions are not recalculated in the UI. Attack paths are explicitly labelled candidate correlations and must not be interpreted as confirmed attack chains or proof of exploitability. Compliance mappings are heuristic CWE associations and are not a formal compliance assessment.

To stop the local server, press `Ctrl+C` in the terminal running Streamlit. The dashboard is optional; the `ctm` CLI and its reporting commands work without installing the dashboard extra.

### Dashboard workspace

The local dashboard uses a compact security-operations layout with:

- Analyst command center for urgent actions, SLA state, verification, and candidate paths
- Responsive, labeled risk and decision distributions that remain readable at narrow widths
- Dark / light theme toggle with a dark-slate SOC color palette
- Saved filter presets (sidebar) and optional 30-second auto-refresh
- Findings Explorer filters for risk, decision, owner, CWE, CVE, validation status, SLA, compliance framework, confidence, and text search
- Asset inventory with risk concentration, exposure, verification, and overdue work
- Candidate attack-path views with explicit limitations
- Compliance view with framework coverage, top controls, and a control-to-findings matrix
- Session-local workflow controls for ownership, remediation status, ticket links, and exceptions
- JSON, HTML, SARIF 2.1.0, findings CSV, and compliance CSV downloads

Workflow edits remain in the active browser session and do not replace the
server-side verification or audit trail. The dashboard processes uploaded
scanner exports locally and does not send them to a hosted service.

### 7. Generate reports

**Print JSON to the terminal**

```bash
ctm --format json
```

**Save a JSON report**

```bash
ctm --format json --output report.json
```

**Save an HTML report**

```bash
ctm --format html --output report.html
```

Open `report.html` in your browser to review the report.

**Save a SARIF report for code-scanning integrations**

```bash
ctm --format sarif --output report.sarif
```

JSON report payloads and SARIF output are validated before they are returned.
Reports include decision-derived P1–P4 priorities; CWE-specific remediation
suggestions are conditional guidance, not claims that a finding is exploitable.
All report formats also include heuristic CWE-to-compliance control mappings.

### 8. Analyze an existing scanner export

CTM analyzes existing scanner output; **it does not launch scanners or automatically exploit targets**. Choose the adapter that matches the export file.

**Nuclei — JSONL export**

```bash
ctm --scanner nuclei --export path/to/nuclei_results.jsonl
```

**Trivy — JSON export**

```bash
ctm --scanner trivy --export path/to/trivy_results.json --format json --output trivy_report.json
```

**Nessus — `.nessus` XML export**

```bash
ctm --scanner nessus --export path/to/scan.nessus --format html --output nessus_report.html
```

**Burp Suite, OWASP ZAP, Snyk, and OpenVAS examples**

```bash
ctm --scanner burp --export path/to/burp_issues.xml --format json
ctm --scanner zap --export path/to/zap_report.json --format html
ctm --scanner snyk --export path/to/snyk.json --format sarif
ctm --scanner openvas --export path/to/openvas.xml --format console
```

Replace each example path with the location of your actual export file.

Supported adapters:

| Scanner / input | Expected export | Adapter name |
|---|---|---|
| Generic JSON | JSON | `generic-json` |
| Burp Suite | XML | `burp` |
| Nessus | `.nessus` XML | `nessus` |
| Nmap | XML | `nmap` |
| Nuclei | JSONL | `nuclei` |
| OpenVAS / Greenbone | XML | `openvas` |
| Qualys | XML | `qualys-xml` |
| Qualys | CSV | `qualys-csv` |
| Snyk | JSON | `snyk` |
| Trivy | JSON | `trivy` |
| OWASP ZAP | JSON | `zap` |

The adapter list is discovered dynamically from `adapters/registry.py`, so
`ctm --help` always reflects the supported formats. Synthetic fixtures for
every adapter live in `mock_inputs/scanner_samples/`, and versioned
compatibility fixtures under `mock_inputs/scanner_samples/compatibility/` cover
namespace and field-shape variations. Test representative exports from your
scanner version before operational use.

Optional CVE enrichment uses cached EPSS, CISA KEV, and NVD metadata:

```bash
ctm --scanner nessus --export path/to/scan.nessus --enrich \
  --enrichment-cache .ctm-enrichment.sqlite --format json
```

Enrichment is opt-in and preserves per-source status and timestamps. Network
failures are reported in the result rather than silently discarded.

### 9. Serve the authenticated local API

The REST API accepts scanner-neutral records and binds to loopback by default:

```bash
ctm --serve-api --api-host 127.0.0.1 --api-port 8765 \
  --api-key "replace-with-a-random-secret-of-at-least-16-characters"
```

Send authenticated requests to `POST /v1/analyze`; `GET /health` is public.
The API does not execute scanners or accept file paths.

### 10. Configure workflow integrations

The `ctm.integrations` module provides signed webhook delivery and adapters for
Jira, ServiceNow, Splunk HTTP Event Collector, and GitHub code-scanning SARIF.
All remote endpoints require HTTPS. Credentials are supplied by the caller and
are never written to findings or reports.

### 11. Compare risk over time

```bash
ctm --history-dir .ctm-history
```

The first run creates a baseline. Later runs compare new results with earlier snapshots. Reuse the same history directory across assessments to compare them.

### 12. Run the test suite

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

### 13. Map findings to compliance controls

CTM maps CWE identifiers to controls in **NIST CSF v1.1**, **ISO/IEC 27001:2022**,
**SOC 2 Trust Services Criteria**, and **PCI DSS v4.0**. Mappings are attached
to each finding (`compliance_controls`), aggregated in JSON and HTML reports,
included in SARIF result properties, and surfaced in the dashboard's Compliance
view and Compliance CSV download.

```bash
ctm --format json --output report.json
python -c "import json; print(json.load(open('report.json'))['compliance'])"
```

These are heuristic CWE associations for prioritization only, not a formal
compliance audit or certification.

### 14. Reduce duplicate and false-positive noise

The scanner pipeline applies conservative false-positive reduction before
contextual scoring:

- Deduplicates repeated findings on the same asset and CWE (with a path-based
  fallback when CWE is absent)
- Filters out low-confidence records below a configurable threshold
- Adjusts confidence based on validation status so scanner-reported severity is
  never treated as independent verification

See `ctm/false_positives.py` for the exact rules.

### 15. Scale, cache, and configure runs

```bash
# Analyze multiple scanner exports concurrently (comma-separated --export)
ctm --parallel --scanner nuclei \
  --export scan-a.jsonl,scan-b.jsonl --format json

# Skip unchanged input directories using a content-hash cache
ctm --incremental --input-dir mock_inputs

# Persist SQLite trend snapshots across runs
ctm --trend-db .ctm-trends.sqlite --input-dir mock_inputs

# Validate export files without running analysis
ctm --dry-run --scanner burp --export mock_inputs/scanner_samples/burp_sample.xml

# Guided scanner and export selection
ctm --interactive
```

Optional defaults can be stored in a `ctm.yaml` file in the working directory;
command-line flags always override the config file:

```yaml
scanner: nuclei
format: json
enrichment:
  enabled: false
  cache: .ctm-enrichment.sqlite
api:
  host: 127.0.0.1
  port: 8765
incremental: false
trend_db: .ctm-trends.sqlite
```

---

## Architecture

```text
                    Scanner / Recon Data
                            │
                            ▼
                    Scanner Adapters
                            │
                            ▼
                 Neutral Scanner Records
                            │
                            ▼
                      Normalization
                            │
                            ▼
              ┌─────────────────────────┐
              │      Security Context   │
              │  Asset Criticality      │
              │  Exposure               │
              │  Authentication         │
              │  Data Classification    │
              │  Security Controls      │
              └────────────┬────────────┘
                           ▼
                 STRIDE + MITRE ATT&CK
                            ▼
              False-Positive Reduction & Deduplication
                           ▼
                    Risk Calculation
                           ▼
                    Decision Engine
                           ▼
                Candidate Attack Paths
                            ▼
               Compliance Control Mapping
                           ▼
                Historical Risk Trends
                           ▼
                       Reporting
```

## Risk Model

CTM calculates contextual risk using:

**Risk = Likelihood × Impact × Control Modifier**

The resulting score is capped at 100.

Contextual factors include internet exposure, authentication requirements, DMZ placement, asset criticality, data classification, vulnerability severity, exploit availability, attack complexity, validation status, security controls, and secret exposure.

The score is a heuristic prioritization aid, not a probability of exploitation or a substitute for organization-specific risk assessment. Review and tune the model for your environment before using its scores to drive operational decisions.

See the [detailed risk model documentation](docs/risk-model.md) for scoring weights, control relevance rules, confidence limitations, and decision thresholds.

### Decision Model

| Risk Score | Decision |
|---:|---|
| ≥ 85 and confidence ≥ 0.60 | `TEST_IMMEDIATELY` |
| ≥ 70 | `PRIORITIZE_VALIDATION` |
| ≥ 45 | `INVESTIGATE` |
| < 45 | `MONITOR` |

At scores ≥ 85 with confidence below 0.60, CTM falls through to
`PRIORITIZE_VALIDATION`. See the detailed risk model documentation for the
complete scoring formula and decision rules.

## Validation

The project includes unit tests, scanner adapter tests, normalization tests, risk-scoring tests, security-control tests, scanner fixture tests, end-to-end scanner pipeline tests, attack-path correlation tests, historical trend tests, CLI regression tests, and CI validation.

Synthetic fixtures are used for pipeline validation and do not represent real customer infrastructure or credentials.

The CI workflow runs the test suite, Ruff, Bandit, and Mypy across Python 3.10,
3.11, and 3.12, then builds source and wheel distributions and smoke-tests an
installation of the wheel in a clean environment. To run the checks locally:

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
python -m ruff check .
python -m bandit -r ctm adapters -ll
python -m mypy ctm adapters
```

Scanner exports are untrusted input. XML adapters use `defusedxml` to guard against unsafe XML constructs, and JSON-based adapters validate expected top-level and nested structures. Adapter format support is based on the documented scanner export shapes; validate representative exports from your scanner version before operational use.

## Current Status

CTM is intended for internal security modeling, research, and assessment prioritization. It is decision support, not an autonomous production security control. Keep an analyst in the loop for critical findings and verify results against the source scanner and your organization's policies.

### Completed

- Core CTM risk engine
- Context engine
- STRIDE enrichment
- MITRE ATT&CK enrichment
- Decision engine
- Scanner adapter framework
- Generic JSON, Burp Suite, Nessus, Nmap, Nuclei, OpenVAS, Qualys XML, Qualys CSV, Snyk, Trivy, and OWASP ZAP adapters
- Scanner normalization and validation
- Structured ingestion diagnostics and quality summaries
- False-positive reduction (asset/CWE deduplication, confidence filtering, validation-aware confidence)
- Cross-asset attack-path correlation (network lateral movement, dependency cascade, multi-hop chains)
- Heuristic CWE-to-compliance mappings for NIST CSF, ISO/IEC 27001, SOC 2, and PCI DSS
- Parallel ingestion, incremental caching, SQLite trend database, YAML config, `--dry-run`, and `--interactive` modes
- Interactive dashboard with dark/light theme, saved presets, auto-refresh, compliance view, and CSV exports
- Stable asset merging by host, IP, FQDN, MAC, and explicit identifiers
- Opt-in cached EPSS, CISA KEV, and NVD enrichment
- Structured, hash-chained verification evidence
- End-to-end scanner testing
- Versioned synthetic scanner compatibility fixtures
- Authenticated local REST API
- Signed webhooks and Jira, ServiceNow, Splunk, and GitHub integrations
- Remediation grouping, SLA tracking, and time-bounded exceptions
- Analyst-oriented CLI
- Prioritized remediation guidance
- Schema-validated JSON and SARIF 2.1.0, plus self-contained HTML reporting
- Conservative same-asset attack-path correlation
- Scanner-engine attack-path parity
- Historical risk snapshots and trend comparison
- CI test matrix for Python 3.10, 3.11, and 3.12

### Roadmap

See the [CTM project milestone roadmap](docs/ROADMAP.md) for completed
foundations, upcoming work, dependencies, and milestone exit criteria.

## Documentation

Detailed documentation is maintained under `docs/`. Key documentation covers CTM architecture, the scanner pipeline, validation and reporting, hardening, attack-path correlation, risk trend analysis, and the project changelog.

Development history is tracked in `docs/CTM_CHANGELOG.md`; planned work and
milestone status are tracked in [docs/ROADMAP.md](docs/ROADMAP.md).

- [Contributing to CTM](CONTRIBUTING.md) — development setup, testing, and pull request guidelines.

## Troubleshooting

- **`ctm` is not recognized / command not found:** Activate the virtual environment and install the project with `python -m pip install -e .`. You can also try `python ctm_cli.py` from the repository root.
- **Python version error:** Install and select Python 3.10 or newer.
- **Missing input files:** Run the built-in workflow from the repository root so the `mock_inputs/` directory can be found. To use a different input directory, pass `--input-dir path/to/input_directory`.
- **Scanner export error:** Confirm that the export file exists and matches the selected adapter's expected format.
- **Virtual environment creation fails:** On Debian/Kali-based systems, install the matching `python3-venv` package.

## Security Boundary

CTM is an **analysis and prioritization engine**. It does not automatically exploit targets, bypass authentication, execute destructive payloads, or launch vulnerability scanners. Scanner exports and reconnaissance data are inputs to the decision engine.

Only analyze systems and data you are authorized to assess.

## License

MIT
