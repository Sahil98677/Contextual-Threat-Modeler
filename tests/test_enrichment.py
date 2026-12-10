from ctm.enrichment import PublicEnrichmentProvider


def test_enrichment_cache_reuses_successful_results(tmp_path):
    calls = []

    def fetcher(url: str):
        calls.append(url)
        if "api.first.org" in url:
            return {"data": [{"cve": "CVE-2026-0001", "epss": "0.1"}]}
        if "cisa.gov" in url:
            return {"vulnerabilities": []}
        return {"vulnerabilities": []}

    cache_path = tmp_path / "cache.sqlite"
    with PublicEnrichmentProvider(cache_path, fetcher=fetcher) as provider:
        first = provider.enrich(["CVE-2026-0001"])
        second = provider.enrich(["CVE-2026-0001"])

    assert first == second
    assert len(calls) == 3


def test_enrichment_reports_source_errors_without_hiding_other_sources(tmp_path):
    def fetcher(url: str):
        if "api.first.org" in url:
            raise ValueError("EPSS unavailable")
        if "cisa.gov" in url:
            return {"vulnerabilities": [{"cveID": "CVE-2026-0001"}]}
        return {"vulnerabilities": []}

    with PublicEnrichmentProvider(tmp_path / "cache.sqlite", fetcher=fetcher) as provider:
        result = provider.enrich(["CVE-2026-0001"])

    epss = next(source for source in result["sources"] if source["name"] == "epss")
    assert epss["status"] == "error"
    assert epss["error"] == "EPSS unavailable"
    assert result["cves"]["CVE-2026-0001"]["known_exploited"] is True
