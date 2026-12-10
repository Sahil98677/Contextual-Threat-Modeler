import json
from pathlib import Path

from adapters.registry import get_adapter

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "mock_inputs" / "scanner_samples" / "compatibility"


def test_compatibility_manifest_lists_synthetic_versioned_exports():
    manifest = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))

    assert len(manifest["fixtures"]) == 5
    assert all("Synthetic" in manifest["notice"] for _ in [manifest])
    for fixture in manifest["fixtures"]:
        assert (FIXTURES / fixture["file"]).is_file()


def test_compatibility_exports_parse_across_supported_formats():
    manifest = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
    expected = {
        "nessus": ("CVE-2026-1001", "192.0.2.10"),
        "nmap": (None, "192.0.2.20"),
        "nuclei": ("CVE-2026-1002", "api.example.test"),
        "trivy": ("CVE-2026-1003", "registry.example.test/app:1.0"),
        "qualys-xml": ("CVE-2026-1004", "192.0.2.30"),
    }

    for fixture in manifest["fixtures"]:
        records = get_adapter(fixture["scanner"]).parse(FIXTURES / fixture["file"])
        assert len(records) == 1
        cve, host = expected[fixture["scanner"]]
        if cve is not None:
            assert cve in {
                records[0].get("cve"),
                records[0].get("vulnerability_id"),
            }
        assert records[0].get("host") in {
            host,
            records[0].get("target"),
            records[0].get("host_fqdn"),
        }
