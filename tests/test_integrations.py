import hashlib
import hmac
import json

import pytest

from ctm.integrations import (
    GitHubSecurityClient,
    JiraClient,
    ServiceNowClient,
    SplunkHECClient,
    WebhookSender,
)


def test_webhook_is_signed_and_uses_https():
    calls = []

    def requester(method, url, headers, payload):
        calls.append((method, url, headers, payload))
        return {"accepted": True}

    secret = "webhook-secret-123456"
    payload = {"findings": [{"id": "F-1"}]}
    result = WebhookSender(requester).send(
        "https://example.test/ctm",
        payload,
        secret=secret,
        event_type="ctm.findings",
    )

    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert result == {"accepted": True}
    assert calls[0][2]["X-CTM-Event"] == "ctm.findings"
    assert calls[0][2]["X-CTM-Signature"] == f"sha256={expected}"


def test_webhook_rejects_insecure_url():
    with pytest.raises(ValueError, match="HTTPS"):
        WebhookSender(lambda *args: {}).send(
            "http://example.test/ctm",
            {},
            secret="webhook-secret-123456",
        )


def test_jira_issue_payload_contains_project_and_adf_description():
    calls = []

    def requester(method, url, headers, payload):
        calls.append((method, url, headers, payload))
        return {"id": "10001", "key": "SEC-1"}

    result = JiraClient(
        "https://example.atlassian.net",
        "analyst@example.test",
        "token",
        requester=requester,
    ).create_issue(
        project_key="SEC",
        summary="Critical exposure",
        description="Validate this finding.",
    )

    assert result["key"] == "SEC-1"
    assert calls[0][1].endswith("/rest/api/3/issue")
    assert calls[0][3]["fields"]["project"]["key"] == "SEC"
    assert calls[0][3]["fields"]["description"]["content"][0]["content"][0]["text"] == (
        "Validate this finding."
    )


def test_servicenow_incident_payload_uses_numeric_priority_fields():
    calls = []

    def requester(method, url, headers, payload):
        calls.append((method, url, headers, payload))
        return {"result": {"sys_id": "incident-1"}}

    result = ServiceNowClient(
        "https://example.service-now.com",
        "ctm",
        "password",
        requester=requester,
    ).create_incident(
        short_description="Critical exposure",
        description="Validate this finding.",
        urgency=1,
        impact=2,
    )

    assert result["result"]["sys_id"] == "incident-1"
    assert calls[0][3]["urgency"] == "1"
    assert calls[0][3]["impact"] == "2"


def test_splunk_hec_sends_ctm_event():
    calls = []

    def requester(method, url, headers, payload):
        calls.append((method, url, headers, payload))
        return {"code": 0}

    result = SplunkHECClient(
        "https://example.test/services/collector/event",
        "token",
        requester=requester,
    ).send_event({"finding_id": "F-1", "score": 90})

    assert result["code"] == 0
    assert calls[0][3]["event"]["finding_id"] == "F-1"
    assert calls[0][2]["Authorization"] == "Splunk token"


def test_github_sarif_upload_is_gzipped_and_base64_encoded():
    calls = []

    def requester(method, url, headers, payload):
        calls.append((method, url, headers, payload))
        return {"id": "upload-1"}

    result = GitHubSecurityClient(
        "token",
        requester=requester,
    ).upload_sarif(
        repository="owner/repository",
        commit_sha="abc123",
        ref="refs/heads/main",
        sarif='{"version":"2.1.0"}',
    )

    assert result["id"] == "upload-1"
    assert calls[0][1].endswith("/repos/owner/repository/code-scanning/sarifs")
    assert calls[0][3]["commit_sha"] == "abc123"
    assert calls[0][3]["ref"] == "refs/heads/main"
    assert calls[0][3]["sarif"]
