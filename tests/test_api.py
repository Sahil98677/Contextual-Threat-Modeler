import json
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from ctm.api import create_api_server


@pytest.fixture
def api_server():
    server = create_api_server(port=0, api_key="test-api-key-123456")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    thread.join(timeout=5)
    server.server_close()


def _request(url: str, method: str = "GET", payload=None, token=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(url, data=data, headers=headers, method=method)
    with urlopen(request, timeout=5) as response:
        return response.status, json.load(response)


def test_api_health_is_public(api_server):
    status, payload = _request(f"{api_server}/health")

    assert status == 200
    assert payload["status"] == "ok"


def test_api_analyze_requires_bearer_token(api_server):
    with pytest.raises(HTTPError) as error:
        _request(
            f"{api_server}/v1/analyze",
            method="POST",
            payload={"scanner": "generic-json", "records": []},
        )

    assert error.value.code == 401


def test_api_analyze_returns_ctm_findings(api_server):
    status, payload = _request(
        f"{api_server}/v1/analyze",
        method="POST",
        payload={
            "scanner": "generic-json",
            "records": [{
                "host": "api.example.test",
                "severity": "high",
                "cve": "CVE-2026-0001",
            }],
        },
        token="test-api-key-123456",
    )

    assert status == 200
    assert len(payload["findings"]) == 1
    assert payload["findings"][0]["asset_id"].startswith("SCANNER-GENERIC-JSON")


def test_api_rejects_invalid_records(api_server):
    with pytest.raises(HTTPError) as error:
        _request(
            f"{api_server}/v1/analyze",
            method="POST",
            payload={"scanner": "generic-json", "records": ["invalid"]},
            token="test-api-key-123456",
        )

    assert error.value.code == 400
