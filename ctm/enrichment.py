"""Optional vulnerability enrichment with durable caching."""
from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

JsonFetcher = Callable[[str], Any]


class EnrichmentCache:
    """Store successful enrichment responses with a TTL."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(self.path)
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS enrichment_cache (
                cache_key TEXT PRIMARY KEY,
                payload TEXT NOT NULL,
                expires_at REAL NOT NULL
            )
            """
        )
        self._connection.commit()

    def get(self, key: str) -> Any | None:
        row = self._connection.execute(
            "SELECT payload FROM enrichment_cache WHERE cache_key = ? AND expires_at > ?",
            (key, time.time()),
        ).fetchone()
        if row is None:
            return None
        try:
            return json.loads(row[0])
        except json.JSONDecodeError:
            return None

    def set(self, key: str, value: Any, ttl_seconds: int) -> None:
        self._connection.execute(
            """
            INSERT INTO enrichment_cache (cache_key, payload, expires_at)
            VALUES (?, ?, ?)
            ON CONFLICT(cache_key) DO UPDATE SET
                payload = excluded.payload,
                expires_at = excluded.expires_at
            """,
            (key, json.dumps(value, sort_keys=True), time.time() + ttl_seconds),
        )
        self._connection.commit()

    def close(self) -> None:
        self._connection.close()


def _default_fetcher(url: str) -> Any:
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "CTM"})
    with urlopen(request, timeout=15) as response:  # nosec B310
        return json.load(response)


def _canonical_cves(cves: list[str]) -> list[str]:
    return sorted({
        cve.strip().upper()
        for cve in cves
        if isinstance(cve, str) and cve.strip()
    })


def _source_result(name: str, status: str, retrieved_at: str, **data: Any) -> dict[str, Any]:
    return {
        "name": name,
        "status": status,
        "retrieved_at": retrieved_at,
        **data,
    }


class PublicEnrichmentProvider:
    """Fetch EPSS, CISA KEV, and NVD metadata for CVE identifiers."""

    def __init__(
        self,
        cache_path: str | Path,
        *,
        fetcher: JsonFetcher | None = None,
        ttl_seconds: int = 24 * 60 * 60,
    ) -> None:
        self.cache = EnrichmentCache(cache_path)
        self.fetcher = fetcher or _default_fetcher
        self.ttl_seconds = ttl_seconds

    def close(self) -> None:
        self.cache.close()

    def __enter__(self) -> PublicEnrichmentProvider:  # noqa: PYI034
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _fetch_cached(self, key: str, url: str) -> Any:
        cached = self.cache.get(key)
        if cached is not None:
            return cached
        payload = self.fetcher(url)
        self.cache.set(key, payload, self.ttl_seconds)
        return payload

    def enrich(self, cves: list[str]) -> dict[str, Any]:
        canonical_cves = _canonical_cves(cves)
        if not canonical_cves:
            return {
                "cves": {},
                "sources": [],
                "summary": {"kev_count": 0, "highest_epss": None},
            }

        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        per_cve: dict[str, dict[str, Any]] = {
            cve: {} for cve in canonical_cves
        }
        sources: list[dict[str, Any]] = []

        epss_url = "https://api.first.org/data/v1/epss?" + urlencode(
            {"cve": ",".join(canonical_cves)}
        )
        try:
            epss_payload = self._fetch_cached("epss:" + ",".join(canonical_cves), epss_url)
            epss_rows = epss_payload.get("data", []) if isinstance(epss_payload, dict) else []
            for row in epss_rows:
                if not isinstance(row, dict):
                    continue
                cve = str(row.get("cve", "")).upper()
                if cve not in per_cve:
                    continue
                per_cve[cve]["epss"] = _optional_float(row.get("epss"))
                per_cve[cve]["epss_percentile"] = _optional_float(row.get("percentile"))
            sources.append(_source_result("epss", "success", timestamp))
        except (OSError, HTTPError, URLError, TimeoutError, ValueError, TypeError) as exc:
            sources.append(_source_result("epss", "error", timestamp, error=str(exc)))

        kev_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        try:
            kev_payload = self._fetch_cached("cisa-kev", kev_url)
            kev_rows = (
                kev_payload.get("vulnerabilities", [])
                if isinstance(kev_payload, dict)
                else []
            )
            kev_ids = {
                str(row.get("cveID", "")).upper()
                for row in kev_rows
                if isinstance(row, dict)
            }
            for cve in canonical_cves:
                per_cve[cve]["known_exploited"] = cve in kev_ids
            sources.append(_source_result("cisa-kev", "success", timestamp))
        except (OSError, HTTPError, URLError, TimeoutError, ValueError, TypeError) as exc:
            sources.append(_source_result("cisa-kev", "error", timestamp, error=str(exc)))

        nvd_errors = 0
        for cve in canonical_cves:
            url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urlencode({"cveId": cve})
            try:
                payload = self._fetch_cached("nvd:" + cve, url)
                item = _first_nvd_item(payload)
                if item is not None:
                    per_cve[cve]["nvd"] = _nvd_metadata(item)
            except (OSError, HTTPError, URLError, TimeoutError, ValueError, TypeError) as exc:
                nvd_errors += 1
                per_cve[cve]["nvd_error"] = str(exc)
        sources.append(_source_result(
            "nvd",
            "error" if nvd_errors else "success",
            timestamp,
            error_count=nvd_errors,
        ))

        epss_scores = [
            value
            for item in per_cve.values()
            for value in [item.get("epss")]
            if isinstance(value, float)
        ]
        return {
            "cves": per_cve,
            "sources": sources,
            "summary": {
                "kev_count": sum(
                    1 for item in per_cve.values() if item.get("known_exploited") is True
                ),
                "highest_epss": max(epss_scores) if epss_scores else None,
            },
        }


def _optional_float(value: Any) -> float | None:
    return _bounded_float(value, 0, 1)


def _bounded_float(value: Any, minimum: float, maximum: float) -> float | None:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    return parsed if minimum <= parsed <= maximum else None


def _first_nvd_item(payload: Any) -> dict[str, Any] | None:
    if not isinstance(payload, dict):
        return None
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or not vulnerabilities:
        return None
    item = vulnerabilities[0]
    if not isinstance(item, dict):
        return None
    cve = item.get("cve")
    return cve if isinstance(cve, dict) else None


def _nvd_metadata(cve: dict[str, Any]) -> dict[str, Any]:
    metrics = cve.get("metrics")
    metrics = metrics if isinstance(metrics, dict) else {}
    cvss: dict[str, Any] = {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        values = metrics.get(key)
        if not isinstance(values, list) or not values:
            continue
        first = values[0]
        if not isinstance(first, dict):
            continue
        data = first.get("cvssData")
        if isinstance(data, dict):
            cvss = {
                "version": data.get("version"),
                "base_score": _bounded_float(data.get("baseScore"), 0, 10),
                "vector": data.get("vectorString"),
            }
            break

    descriptions = cve.get("descriptions")
    description = ""
    if isinstance(descriptions, list):
        description = next(
            (
                str(item.get("value", "")).strip()
                for item in descriptions
                if isinstance(item, dict)
                and item.get("lang") == "en"
                and isinstance(item.get("value"), str)
            ),
            "",
        )
    return {
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "description": description,
        "cvss": cvss,
    }
