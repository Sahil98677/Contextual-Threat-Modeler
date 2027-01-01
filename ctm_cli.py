import argparse
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from adapters.registry import list_adapters
from ctm import __version__
from ctm.api import serve_api
from ctm.config import apply_config_defaults, load_config
from ctm.engine import run
from ctm.enrichment import PublicEnrichmentProvider
from ctm.performance import (
    IncrementalCache,
    TrendDatabase,
    hash_directory,
    merge_parallel_results,
    run_scanner_parallel,
)
from ctm.reporting.console import render_console
from ctm.reporting.html_report import render_html
from ctm.reporting.json_report import render_json
from ctm.reporting.sarif_report import render_sarif
from ctm.reporting.workflows import build_workflow_summary
from ctm.scanner_engine import _ingestion_summary, run_scanner_with_diagnostics
from ctm.trends import build_trend

SCANNERS = tuple(list_adapters())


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
        parser.add_argument(
            "--parallel",
            action="store_true",
            help="Run multiple scanner exports in parallel (requires --export to accept multiple paths)",
        )
        parser.add_argument(
            "--incremental",
            action="store_true",
            help="Use incremental cache to skip unchanged input directories",
        )
        parser.add_argument(
            "--trend-db",
            default=".ctm-trends.sqlite",
            help="SQLite trend database path (default: .ctm-trends.sqlite)",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Validate scanner export files without running analysis",
        )
        parser.add_argument(
            "--interactive",
            action="store_true",
            help="Interactive mode: guided scanner and export selection",
        )
        args = parser.parse_args()

        # Apply config file defaults (command-line flags always win)
        config = load_config()
        apply_config_defaults(args, config)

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

        # ── Dry-run mode ─────────────────────────────────────────
        if args.dry_run:
            if not args.export:
                parser.error("--dry-run requires --export")
            from adapters.registry import get_adapter

            try:
                adapter = get_adapter(args.scanner)
                records = adapter.parse(args.export)
                print(f"Dry-run: {args.scanner} export at {args.export}")
                print(f"  Records parsed: {len(records)}")
                print(f"  Adapter: {adapter.name}")
                print("  Dry-run complete: no analysis performed.")
                return 0
            except Exception as exc:  # noqa: BLE001
                print(f"ctm: error: dry-run validation failed: {exc}", file=sys.stderr)
                return 1

        # ── Interactive mode ─────────────────────────────────────
        if args.interactive:
            print("CTM Interactive Mode")
            print("=" * 40)
            print("Available scanners:")
            for i, scanner in enumerate(sorted(SCANNERS), 1):
                print(f"  {i}. {scanner}")
            try:
                choice = input("\nSelect scanner (number or name): ").strip()
                if choice.isdigit():
                    idx = int(choice) - 1
                    scanner_name = sorted(SCANNERS)[idx]
                else:
                    scanner_name = choice.lower()
                adapter = get_adapter(scanner_name)
            except (ValueError, IndexError, KeyError) as exc:
                print(f"ctm: error: invalid scanner selection: {exc}", file=sys.stderr)
                return 1

            export_path = input("Enter path to scanner export: ").strip()
            if not Path(export_path).exists():
                print(f"ctm: error: file not found: {export_path}", file=sys.stderr)
                return 1

            args.scanner = scanner_name
            args.export = export_path
            if not args.format:
                args.format = "console"

        # ── Incremental cache check ──────────────────────────────
        cache = None
        input_hash = None
        if args.incremental and not args.export:
            cache = IncrementalCache()
            input_hash = hash_directory(Path(args.input_dir))
            cached = cache.get(args.input_dir)
            if cached is not None and cached[0] == input_hash:
                # Deserialize cached findings back into Finding objects
                from ctm.models import Finding

                results = [Finding(**item) for item in cached[1]]
                ingestion = _ingestion_summary([{}] * len(results), [])
                ingestion.update({"incremental": True, "cache_hit": True})
            else:
                results = run(args.input_dir)
                ingestion = _ingestion_summary([{}] * len(results), [])
                ingestion.update({"incremental": True, "cache_hit": False})
        elif args.export:
            if args.parallel:
                # Support multiple --export values (comma-separated)
                export_paths = [p.strip() for p in args.export.split(",")]
                scanner_exports = [(args.scanner, p) for p in export_paths]
                enrichment_provider = None
                if args.enrich:
                    enrichment_provider = PublicEnrichmentProvider(
                        args.enrichment_cache
                    )
                def _progress(done: int, total: int) -> None:
                    pct = done / total * 100
                    bar = "#" * int(pct // 5) + "-" * (20 - int(pct // 5))
                    print(
                        f"\r  Progress: [{bar}] {pct:.0f}% ({done}/{total})",
                        end="",
                        flush=True,
                        file=sys.stderr,
                    )

                print(
                    f"\n  Running {len(scanner_exports)} scanner(s) in parallel...",
                    file=sys.stderr,
                )
                parallel_results = run_scanner_parallel(
                    scanner_exports,
                    enrichment=enrichment_provider,
                    progress_callback=_progress,
                )
                print(file=sys.stderr)  # Newline after progress bar
                if enrichment_provider is not None:
                    enrichment_provider.close()
                results, ingestion = merge_parallel_results(parallel_results)
            else:
                if args.enrich:
                    with PublicEnrichmentProvider(args.enrichment_cache) as enrichment:
                        results, ingestion = run_scanner_with_diagnostics(
                            args.scanner,
                            args.export,
                            enrichment,
                        )
                else:
                    results, ingestion = run_scanner_with_diagnostics(
                        args.scanner, args.export
                    )
        else:
            results = run(args.input_dir)
            ingestion = None

        # ── Save to incremental cache ────────────────────────────
        if cache is not None and (ingestion is None or not ingestion.get("cache_hit", False)):
            cache.set(
                args.input_dir,
                input_hash,
                [finding.to_dict() for finding in results],
            )

        # ── Trend database ───────────────────────────────────────
        trend_db = TrendDatabase(args.trend_db)
        snapshot_id = trend_db.save_snapshot(results, input_hash=input_hash)
        history = trend_db.get_history(limit=2)
        trend_info = {
            "status": "baseline" if len(history) < 2 else "comparing",
            "available": len(history) >= 2,
            "snapshot_id": snapshot_id,
        }
        if len(history) >= 2:
            trend_info["average_score_delta"] = round(
                history[0]["average_score"] - history[1]["average_score"], 1
            )
            trend_info["previous_timestamp"] = history[1]["run_at"]

        if args.history_dir:
            _, trend, _ = build_trend(results, args.history_dir)
        else:
            trend = trend_info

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
