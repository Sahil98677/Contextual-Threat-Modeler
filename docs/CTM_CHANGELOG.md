## Documentation — End-User Getting Started Guide

Status: Completed — README updated

### Changes
- Added installation and first-run instructions for Windows, Linux, Kali Linux, and macOS
- Documented Python version requirements and virtual environment setup
- Added editable installation instructions using `pip install -e .`
- Added first-run instructions using the built-in synthetic sample data
- Added examples for console, JSON, and HTML reporting
- Added instructions for analyzing existing Nuclei, Trivy, and Nessus scanner exports
- Documented historical risk comparisons using `--history-dir`
- Added test execution instructions and troubleshooting guidance
- Clarified that CTM consumes scanner exports and does not launch scanners or automatically exploit targets

### Scope
Documentation-only update. No application logic changed.

## Phase 6.2 — Input Handling Hardening

Status: Completed — CI passed

### Changes
- Added a shared boolean-normalization helper for common string and numeric representations.
- Fixed asset production parsing so `"false"` is not interpreted as true.
- Fixed boolean parsing for WAF, file validation, antivirus scanning, and MFA controls.
- Hardened exposure-factor calculation for direct calls with string boolean values.
- Added regression tests for asset, control, and exposure boolean handling.
- Added `docs/PHASE_6_2_INPUT_HARDENING.md`.

### Validation
- GitHub Actions CI run #48 passed on the `main` branch.
- Regression tests for context boolean handling are included in `tests/test_context.py`.

### Scope
This phase preserves existing risk modifier values and thresholds. It only makes input handling consistent and predictable; it does not add scanning or exploitation behavior.

## Extended Analysis, Adapters, Compliance, and Dashboard UX

Status: Completed - CI validated on `main`

### Changes
- Added cross-asset attack-path correlation (network lateral movement, dependency cascade, and multi-hop candidate chains) in `ctm/threat/attack_paths.py`.
- Added four scanner adapters (Burp Suite, OWASP ZAP, Snyk, OpenVAS) with synthetic fixtures; the CLI `--scanner` choices are now generated dynamically from `adapters/registry.py` (11 adapters total).
- Added heuristic CWE-to-compliance mapping for NIST CSF, ISO/IEC 27001, SOC 2, and PCI DSS in `ctm/compliance.py`; surfaced in the dashboard Compliance view, framework filter, finding inspector, findings/compliance CSV, console, JSON, HTML, and SARIF outputs.
- Added false-positive reduction in `ctm/false_positives.py` (asset/CWE deduplication, confidence filtering, validation-aware confidence adjustment).
- Added dashboard UX improvements: dark/light theme with `.streamlit/config.toml`, highlighted text/search inputs, saved filter presets synced to widgets, auto-refresh, and compliance views.
- Added performance and CLI enhancements in `ctm/performance.py` and `ctm/config.py`: `--parallel`, `--incremental`, `--trend-db`, `ctm.yaml`, `--dry-run`, and `--interactive`.
- Fixed an unbound `ingestion` variable in the standard CLI path.
- Added `tests/test_compliance.py` and refreshed `README.md` and `docs/ROADMAP.md`.

### Validation
- Full pytest suite, Ruff, Mypy, Bandit, and GitHub Actions CI pass on Python 3.10-3.12.
- Local CLI smoke tests exercised console, JSON, HTML, and SARIF formats against `mock_inputs`.

### Scope
Compliance mappings and attack paths remain heuristic candidate correlations, not formal compliance assessments or proof of exploitability.
