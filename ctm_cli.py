import argparse
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from ctm import __version__
from ctm.api import serve_api
from ctm.engine import run
from ctm.enrichment import PublicEnrichmentProvider
from ctm.reporting.console import render_console
from ctm.reporting.html_report import render_html
from ctm.reporting.json_report import render_json
from ctm.reporting.sarif_report import render_sarif
from ctm.reporting.workflows import build_workflow_summary
from ctm.scanner_engine import run_scanner_with_diagnostics
from ctm.trends import build_trend

SCANNERS = (
    "generic-json",
    "nmap",
    "nuclei",
    "trivy",
    "qualys-xml",
    "qualys-csv",
    "nessus",
)


def _write_output(path: str, content: str) -> None:
    """Write *content* atomically so a failed run cannot leave a partial file."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", dir=destination.parent
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, destination)
    except BaseException:
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise


def main() -> int:
    try:
        parser = argparse.ArgumentParser(
            description="Contextual Threat Modeler security decision engine"
        )
        parser.add_argument(
            "--version",
            action="version",
            version=f"ctm {__version__}",
        )
        source = parser.add_mutually_exclusive_group()
        source.add_argument(
            "--input-dir",
            default="mock_inputs",
            help="Directory containing CTM JSON input files (default: mock_inputs)",
        )
        source.add_argument("--export", help="Existing scanner export to analyze")
        parser.add_argument(
            "--scanner", choices=SCANNERS, help="Scanner format used by --export"
        )
        parser.add_argument(
            "--format",
            choices=("console", "json", "html", "sarif"),
            default="console",
            help="Report format (default: console)",
        )
        parser.add_argument(
            "--output",
            help="Write JSON/HTML/SARIF report to a file instead of stdout",
        )
        parser.add_argument(
            "--history-dir",
            help="Persist a risk snapshot and compare it with the previous run",
        )
        parser.add_argument(
            "--enrich",
            action="store_true",
            help="Enrich CVEs with EPSS, CISA KEV, and NVD metadata",
        )
        parser.add_argument(
            "--enrichment-cache",
            default=".ctm-enrichment.sqlite",
            help="SQLite cache for vulnerability enrichment",
        )
        parser.add_argument(
            "--serve-api",
            action="store_true",
            help="Serve the authenticated local REST API",
        )
        parser.add_argument("--api-host", default="127.0.0.1")
        parser.add_argument("--api-port", type=int, default=8765)
        parser.add_argument(
            "--api-key",
            help="Bearer token for the REST API (minimum 16 characters)",
        )
        parser.add_argument(
            "--no-color",
            action="store_true",
            help="Disable ANSI color in console output",
        )
        args = parser.parse_args()

        if args.export and not args.scanner:
            parser.error("--export requires --scanner")
        if args.scanner and not args.export:
            parser.error("--scanner requires --export")
        if args.output and args.format == "console":
            parser.error("--output is only valid with --format json, html, or sarif")
        if args.serve_api:
            if args.export or args.input_dir != "mock_inputs":
                parser.error("--serve-api cannot be combined with an input source")
            if not args.api_key:
                parser.error("--serve-api requires --api-key")
            serve_api(host=args.api_host, port=args.api_port, api_key=args.api_key)
            return 0

        ingestion = None
        if args.export:
            if args.enrich:
                with PublicEnrichmentProvider(args.enrichment_cache) as enrichment:
                    results, ingestion = run_scanner_with_diagnostics(
                        args.scanner,
                        args.export,
                        enrichment,
                    )
            else:
                results, ingestion = run_scanner_with_diagnostics(args.scanner, args.export)
        else:
            results = run(args.input_dir)

        trend = None
        if args.history_dir:
            _, trend, _ = build_trend(results, args.history_dir)

        workflows = build_workflow_summary(
            results,
            now=datetime.now(timezone.utc),
        )

        if args.format == "console":
            use_color = (
                not args.no_color
                and hasattr(sys.stdout, "isatty")
                and sys.stdout.isatty()
            )
            print(render_console(results, trend=trend, color=use_color))
            return 0

        content = (
            render_json(
                results,
                trend=trend,
                ingestion=ingestion,
                workflows=workflows,
            )
            if args.format == "json"
            else (
                render_html(results, trend=trend)
                if args.format == "html"
                else render_sarif(results)
            )
        )
        if args.output:
            _write_output(args.output, content)
        else:
            print(content)
        return 0
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:  # noqa: BLE001 - CLI must report any unexpected failure cleanly
        print(f"ctm: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
