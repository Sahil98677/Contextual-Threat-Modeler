import json
from pathlib import Path

from ctm.enrichment import PublicEnrichmentProvider
from ctm.scanner_engine import (
    run_scanner,
    run_scanner_dicts,
    run_scanner_with_diagnostics,
)


def test_nuclei_export_reaches_risk_engine(tmp_path: Path):
    path = tmp_path / "nuclei.jsonl"
    path.write_text(
        json.dumps({
            "host": "api.example.test",
            "path": "/api/users",
            "service": "https",
            "severity": "critical",
            "internet_facing": True,
            "authentication_required": False,
            "cve": "CVE-2026-0001",
            "impact": "critical",
            "exploit_available": True,
            "attack_complexity": "low",
        }),
        encoding="utf-8",
    )

    results = run_scanner("nuclei", path)

    assert len(results) == 1
    finding = results[0]
    assert finding.id == "NUCLEI-0001"
    assert finding.score > 0
    assert finding.confidence > 0
    assert finding.decision in {
        "TEST_IMMEDIATELY",
        "PRIORITIZE_VALIDATION",
        "INVESTIGATE",
        "MONITOR",
    }
    assert isinstance(finding.threats, list)
    assert isinstance(finding.attack_techniques, list)
    assert isinstance(finding.attack_paths, list)


def test_scanner_export_correlates_same_asset_findings(tmp_path: Path):
    path = tmp_path / "nuclei.jsonl"
    path.write_text(
        "\n".join([
            json.dumps({
                "host": "api.example.test",
                "path": "/api/users",
                "service": "https",
                "endpoint_type": "api",
                "severity": "critical",
                "internet_facing": True,
                "authentication_required": False,
                "criticality": 5,
                "data_classification": "restricted",
                "cve": "CVE-2026-0001",
                "impact": "critical",
                "exploit_available": True,
                "attack_complexity": "low",
                "title": "Example public API vulnerability",
            }),
            json.dumps({
                "host": "api.example.test",
                "path": "/api/profile",
                "service": "https",
                "endpoint_type": "api",
                "severity": "medium",
                "internet_facing": True,
                "authentication_required": True,
                "title": "Example medium API finding",
            }),
        ]),
        encoding="utf-8",
    )

    results = run_scanner("nuclei", path)

    assert len(results) == 2
    path_ids = {path["path_id"] for finding in results for path in finding.attack_paths}
    assert path_ids == {"PATH-001"}
    correlated = results[0].attack_paths[0]
    assert correlated["relationship"] == "same-asset candidate correlation"
    assert correlated["finding_ids"] == ["NUCLEI-0001", "NUCLEI-0002"]
    assert correlated["nodes"][-1] == "api.example.test"


def test_scanner_dict_wrapper_is_json_serializable(tmp_path: Path):
    path = tmp_path / "report.json"
    path.write_text(
        json.dumps({
            "host": "10.0.0.10",
            "severity": "high",
            "cve": "CVE-2026-0002",
        }),
        encoding="utf-8",
    )

    results = run_scanner_dicts("generic-json", path)

    assert len(results) == 1
    assert results[0]["id"] == "GENERIC-JSON-0001"
    assert "score" in results[0]
    assert "decision" in results[0]
    assert "threats" in results[0]
    assert "attack_techniques" in results[0]


def test_scanner_diagnostics_report_ingestion_quality(tmp_path: Path):
    path = tmp_path / "scan.nessus"
    path.write_text(
        '<NessusClientData_v2><Report><ReportHost name="10.0.0.10">'
        '<ReportItem pluginID="900" pluginName="Demo" severity="3" port="443" '
        'protocol="tcp"/>'
        '<ReportItem pluginID="900" pluginName="Demo" severity="3" port="443" '
        'protocol="tcp"/>'
        '</ReportHost></Report></NessusClientData_v2>',
        encoding="utf-8",
    )

    findings, ingestion = run_scanner_with_diagnostics("nessus", path)

    assert len(findings) == 1
    assert ingestion["records_parsed"] == 2
    assert ingestion["records_analyzed"] == 1
    assert ingestion["records_dropped"] == 1
    assert ingestion["warning_codes"] == {"duplicate_finding": 1}


def test_scanner_enrichment_is_attached_with_provenance(tmp_path: Path):
    path = tmp_path / "report.json"
    path.write_text(
        json.dumps({"host": "api.example.test", "cve": "CVE-2026-0001"}),
        encoding="utf-8",
    )

    def fetcher(url: str):
        if "api.first.org" in url:
            return {
                "data": [{
                    "cve": "CVE-2026-0001",
                    "epss": "0.75",
                    "percentile": "0.99",
                }],
            }
        if "cisa.gov" in url:
            return {"vulnerabilities": [{"cveID": "CVE-2026-0001"}]}
        return {
            "vulnerabilities": [{
                "cve": {
                    "published": "2026-01-01",
                    "lastModified": "2026-02-01",
                    "descriptions": [{"lang": "en", "value": "Example vulnerability"}],
                    "metrics": {
                        "cvssMetricV31": [{
                            "cvssData": {
                                "version": "3.1",
                                "baseScore": "9.8",
                                "vectorString": "CVSS:3.1/AV:N",
                            },
                        }],
                    },
                },
            }],
        }

    with PublicEnrichmentProvider(
        tmp_path / "enrichment.sqlite",
        fetcher=fetcher,
    ) as enrichment:
        findings, _ = run_scanner_with_diagnostics(
            "generic-json",
            path,
            enrichment,
        )

    metadata = findings[0].vulnerability["enrichment"]
    assert metadata["cves"]["CVE-2026-0001"]["epss"] == 0.75
    assert metadata["cves"]["CVE-2026-0001"]["known_exploited"] is True
    assert metadata["cves"]["CVE-2026-0001"]["nvd"]["cvss"]["base_score"] == 9.8
    assert metadata["summary"]["kev_count"] == 1
    assert {source["name"] for source in metadata["sources"]} == {
        "epss",
        "cisa-kev",
        "nvd",
    }
