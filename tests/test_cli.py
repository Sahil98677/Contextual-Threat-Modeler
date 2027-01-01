import json
from pathlib import Path

from ctm_cli import main


def test_history_dir_creates_snapshot(tmp_path, monkeypatch):
    monkeypatch.setattr("sys.argv", ["ctm", "--history-dir", str(tmp_path)])
    assert main() == 0
    assert list(tmp_path.glob("*.json"))


def test_console_output_accepts_color_option(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv",
        ["ctm", "--history-dir", str(tmp_path), "--no-color"],
    )

    assert main() == 0
    assert "CTM SECURITY DECISION ENGINE" in capsys.readouterr().out


def test_scanner_export_cli_emits_risk_analyzed_json(tmp_path, monkeypatch, capsys):
    export_path = tmp_path / "finding.json"
    export_path.write_text(
        json.dumps(
            {
                "host": "api.example.test",
                "path": "/api/search",
                "severity": "high",
                "cwe": "CWE-89",
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        "sys.argv",
        [
            "ctm",
            "--scanner",
            "generic-json",
            "--export",
            str(export_path),
            "--format",
            "json",
        ],
    )

    assert main() == 0

    report = json.loads(capsys.readouterr().out)
    assert report["report"]["finding_count"] == 1
    finding = report["findings"][0]
    assert finding["vulnerability"]["cwe"] == "CWE-89"
    assert finding["score"] > 0
    assert finding["decision"] in {
        "TEST_IMMEDIATELY",
        "PRIORITIZE_VALIDATION",
        "INVESTIGATE",
        "MONITOR",
    }
    assert report["ingestion"]["records_parsed"] == 1
    assert report["ingestion"]["records_analyzed"] == 1


def test_sarif_report_can_be_written_to_file(tmp_path, monkeypatch):
    output_path = tmp_path / "report.sarif"
    monkeypatch.setattr(
        "sys.argv",
        [
            "ctm",
            "--input-dir",
            "mock_inputs",
            "--format",
            "sarif",
            "--output",
            str(output_path),
        ],
    )

    assert main() == 0

    report = json.loads(output_path.read_text(encoding="utf-8"))
    assert report["version"] == "2.1.0"
    assert report["runs"][0]["results"]

def test_version_flag_exits_successfully(monkeypatch):
    monkeypatch.setattr("sys.argv", ["ctm", "--version"])
    try:
        main()
    except SystemExit as exc:
        assert exc.code == 0
    else:
        raise AssertionError("--version did not exit")


def test_missing_input_dir_returns_clean_error(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["ctm", "--input-dir", "definitely-missing"])
    assert main() == 1
    captured = capsys.readouterr()
    assert "ctm: error:" in captured.err


def test_parallel_json_report_matches_ingestion_schema(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    sample = Path(__file__).resolve().parents[1] / "mock_inputs" / "scanner_samples" / "nuclei_sample.jsonl"
    monkeypatch.setattr(
        "sys.argv",
        [
            "ctm",
            "--parallel",
            "--scanner",
            "nuclei",
            "--export",
            f"{sample},{sample}",
            "--format",
            "json",
        ],
    )

    assert main() == 0
    report = json.loads(capsys.readouterr().out)
    ingestion = report["ingestion"]
    assert ingestion["parallel"] is True
    assert ingestion["records_parsed"] >= ingestion["records_analyzed"]
    assert "warning_codes" in ingestion
    assert "compliance" in report


def test_incremental_json_report_matches_ingestion_schema(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    source = Path(__file__).resolve().parents[1] / "mock_inputs"
    target = tmp_path / "input"
    target.mkdir()
    for item in source.glob("*.json"):
        (target / item.name).write_bytes(item.read_bytes())

    monkeypatch.setattr(
        "sys.argv",
        ["ctm", "--input-dir", str(target), "--incremental", "--format", "json"],
    )
    assert main() == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ingestion"]["incremental"] is True
    assert report["ingestion"]["records_parsed"] >= report["ingestion"]["records_analyzed"]
    assert "warning_codes" in report["ingestion"]

    # Second run uses the cache and must also produce a valid report
    assert main() == 0
    cached = json.loads(capsys.readouterr().out)
    assert cached["ingestion"]["cache_hit"] is True

