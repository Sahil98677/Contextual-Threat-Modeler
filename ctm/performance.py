"""Performance and scale utilities for CTM.

Provides:
1. Parallel scanner ingestion using ThreadPoolExecutor
2. Incremental analysis with file-based caching (content-hash driven)
3. SQLite trend database backend for historical risk snapshots
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ctm.scanner_engine import run_scanner_with_diagnostics


@dataclass
class ParallelResult:
    """Result from parallel scanner ingestion."""

    scanner: str
    export_path: str
    findings: list[Any] = field(default_factory=list)
    ingestion: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    duration_seconds: float = 0.0


def _hash_file(path: Path) -> str:
    """Return SHA-256 of a file's contents for change detection."""
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_directory(directory: Path) -> str:
    """Return a combined hash of all files in a directory for change detection."""
    h = hashlib.sha256()
    files = sorted(directory.rglob("*"))
    for path in files:
        if path.is_file():
            h.update(path.name.encode("utf-8"))
            h.update(_hash_file(path).encode("utf-8"))
    return h.hexdigest()


def run_scanner_parallel(
    scanner_exports: list[tuple[str, str]],
    max_workers: int = 4,
    enrichment: Any | None = None,
    progress_callback: Any | None = None,
) -> list[ParallelResult]:
    """Run multiple scanner exports in parallel.

    Args:
        scanner_exports: List of (scanner_name, export_path) tuples.
        max_workers: Maximum number of worker threads.
        enrichment: Optional enrichment provider shared across scans.
        progress_callback: Optional callback called with (completed, total)
                           after each scanner finishes.

    Returns:
        List of ParallelResult, one per export, in submission order.
    """
    results: list[ParallelResult | None] = [None] * len(scanner_exports)
    lock = threading.Lock()
    completed = [0]

    def _run_one(index: int, scanner: str, path: str) -> None:
        import time

        start = time.monotonic()
        try:
            findings, ingestion = run_scanner_with_diagnostics(
                scanner, path, enrichment
            )
            with lock:
                results[index] = ParallelResult(
                    scanner=scanner,
                    export_path=path,
                    findings=findings,
                    ingestion=ingestion,
                    duration_seconds=round(time.monotonic() - start, 3),
                )
                completed[0] += 1
                if progress_callback is not None:
                    progress_callback(completed[0], len(scanner_exports))
        except Exception as exc:  # noqa: BLE001 - capture per-scanner errors
            with lock:
                results[index] = ParallelResult(
                    scanner=scanner,
                    export_path=path,
                    error=str(exc),
                    duration_seconds=round(time.monotonic() - start, 3),
                )
                completed[0] += 1
                if progress_callback is not None:
                    progress_callback(completed[0], len(scanner_exports))

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(_run_one, i, scanner, path): i
            for i, (scanner, path) in enumerate(scanner_exports)
        }
        for future in as_completed(futures):
            future.result()  # Surface any thread-level exceptions

    return [result for result in results if result is not None]


def merge_parallel_results(results: list[ParallelResult]) -> tuple[list[Any], dict[str, Any]]:
    """Merge parallel scanner results into a unified finding list.

    Returns:
        (merged_findings, merged_ingestion)
    """
    from ctm.scanner_engine import _ingestion_summary

    all_findings: list[Any] = []
    all_records: list[dict[str, Any]] = []
    errors: list[str] = []
    total_duration = 0.0
    records_analyzed = 0
    records_dropped = 0

    for result in results:
        if result.error:
            errors.append(f"{result.scanner}:{result.export_path}: {result.error}")
            continue
        all_findings.extend(result.findings)
        all_records.extend(result.ingestion.get("warnings", []))
        records_analyzed += int(
            result.ingestion.get("records_analyzed", len(result.findings))
        )
        records_dropped += int(result.ingestion.get("records_dropped", 0))
        total_duration += result.duration_seconds

    merged_ingestion = _ingestion_summary([{}] * records_analyzed, all_records)
    merged_ingestion.update({
        "records_parsed": records_analyzed + records_dropped,
        "parallel": True,
        "scanners": len(results),
        "successful": sum(1 for r in results if not r.error),
        "failed": sum(1 for r in results if r.error),
        "total_duration_seconds": round(total_duration, 3),
        "errors": errors,
    })

    return all_findings, merged_ingestion


# ── Incremental analysis cache ───────────────────────────────────


class IncrementalCache:
    """File-based cache for incremental CTM analysis.

    Stores a content hash of the input directory and the serialized
    findings. On subsequent runs, if the hash matches, the cached
    findings are returned without re-running the engine.
    """

    def __init__(self, cache_dir: str | Path = ".ctm-cache"):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _cache_path(self, input_dir: str) -> Path:
        input_hash = hashlib.sha256(input_dir.encode("utf-8")).hexdigest()[:16]
        return self.cache_dir / f"cache-{input_hash}.json"

    def get(self, input_dir: str) -> tuple[str, list[dict[str, Any]]] | None:
        """Return (hash, findings) if cache is valid, else None."""
        path = self._cache_path(input_dir)
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data.get("input_hash"), data.get("findings", [])
        except (json.JSONDecodeError, OSError):
            return None

    def set(
        self,
        input_dir: str,
        input_hash: str,
        findings: list[dict[str, Any]],
    ) -> None:
        """Store findings in the cache."""
        path = self._cache_path(input_dir)
        data = {
            "input_hash": input_hash,
            "findings": findings,
            "cached_at": datetime.now(timezone.utc).isoformat(),
        }
        with self._lock:
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def clear(self) -> None:
        """Remove all cache files."""
        with self._lock:
            for path in self.cache_dir.glob("cache-*.json"):
                path.unlink(missing_ok=True)


# ── SQLite trend database ────────────────────────────────────────


class TrendDatabase:
    """SQLite-backed trend storage for historical risk snapshots.

    Replaces JSON-file-based trend storage with a relational backend
    that supports concurrent access and efficient querying.
    """

    def __init__(self, db_path: str | Path = ".ctm-trends.sqlite"):
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS snapshots (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        run_at TEXT NOT NULL,
                        total_findings INTEGER NOT NULL,
                        critical_count INTEGER NOT NULL,
                        high_count INTEGER NOT NULL,
                        medium_count INTEGER NOT NULL,
                        low_count INTEGER NOT NULL,
                        average_score REAL NOT NULL,
                        input_hash TEXT
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS findings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        snapshot_id INTEGER NOT NULL,
                        finding_id TEXT NOT NULL,
                        asset_id TEXT NOT NULL,
                        score REAL NOT NULL,
                        decision TEXT NOT NULL,
                        risk_level TEXT NOT NULL,
                        FOREIGN KEY (snapshot_id) REFERENCES snapshots(id)
                    )
                    """
                )
                conn.commit()
            finally:
                conn.close()

    def save_snapshot(
        self,
        findings: list[Any],
        input_hash: str | None = None,
    ) -> int:
        """Save a risk snapshot and return its ID."""
        from ctm.decision.decision_engine import risk_level

        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                levels = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
                scores = []
                for finding in findings:
                    level = risk_level(float(finding.score))
                    levels[level] += 1
                    scores.append(float(finding.score))

                avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0
                run_at = datetime.now(timezone.utc).isoformat()

                cursor = conn.execute(
                    """
                    INSERT INTO snapshots
                    (run_at, total_findings, critical_count, high_count,
                     medium_count, low_count, average_score, input_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_at,
                        len(findings),
                        levels["CRITICAL"],
                        levels["HIGH"],
                        levels["MEDIUM"],
                        levels["LOW"],
                        avg_score,
                        input_hash,
                    ),
                )
                snapshot_id = cursor.lastrowid

                for finding in findings:
                    conn.execute(
                        """
                        INSERT INTO findings
                        (snapshot_id, finding_id, asset_id, score, decision, risk_level)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            snapshot_id,
                            finding.id,
                            finding.asset_id,
                            float(finding.score),
                            finding.decision,
                            risk_level(float(finding.score)),
                        ),
                    )

                conn.commit()
                assert snapshot_id is not None
                return snapshot_id
            finally:
                conn.close()

    def get_history(self, limit: int = 10) -> list[dict[str, Any]]:
        """Return the most recent snapshots."""
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    """
                    SELECT * FROM snapshots
                    ORDER BY run_at DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
                return [dict(row) for row in rows]
            finally:
                conn.close()

    def get_trend(self) -> dict[str, Any]:
        """Return trend summary across all snapshots."""
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    """
                    SELECT * FROM snapshots
                    ORDER BY run_at ASC
                    """
                ).fetchall()
                if not rows:
                    return {"snapshots": 0, "trend": "no data"}

                scores = [row["average_score"] for row in rows]
                total_findings = [row["total_findings"] for row in rows]

                if len(scores) >= 2:
                    direction = "improving" if scores[-1] < scores[0] else "degrading"
                else:
                    direction = "stable"

                return {
                    "snapshots": len(rows),
                    "first_run": rows[0]["run_at"],
                    "last_run": rows[-1]["run_at"],
                    "average_score_trend": {
                        "first": scores[0],
                        "last": scores[-1],
                        "direction": direction,
                    },
                    "total_findings_trend": {
                        "first": total_findings[0],
                        "last": total_findings[-1],
                    },
                }
            finally:
                conn.close()