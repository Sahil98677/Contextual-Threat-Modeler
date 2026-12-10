"""Outbound workflow and security-platform integrations."""
from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import json
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse
from urllib.request import Request, urlopen

JSONRequester = Callable[[str, str, dict[str, str], dict[str, Any]], dict[str, Any]]


def _request_json(
    method: str,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
) -> dict[str, Any]:
    _require_https(url)
    body = json.dumps(payload).encode("utf-8")
    request = Request(
        url,
        data=body,
        headers={"Accept": "application/json", **headers},
        method=method,
    )
    with urlopen(request, timeout=15) as response:  # nosec B310
        result = json.load(response)
    if not isinstance(result, dict):
        raise TypeError("integration response must be a JSON object")
    return result


def _require_https(url: str) -> str:
    if not isinstance(url, str) or urlparse(url).scheme.lower() != "https":
        raise ValueError("integration URL must use HTTPS")
    return url.rstrip("/")


def _basic_auth(username: str, password: str) -> str:
    if not username or not password:
        raise ValueError("integration username and password are required")
    encoded = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return f"Basic {encoded}"


class WebhookSender:
    """Send signed JSON events to a webhook endpoint."""

    def __init__(
        self,
        requester: JSONRequester = _request_json,
    ) -> None:
        self.requester = requester

    def send(
        self,
        url: str,
        payload: dict[str, Any],
        *,
        secret: str,
        event_type: str = "ctm.analysis",
    ) -> dict[str, Any]:
        if not isinstance(secret, str) or len(secret) < 16:
            raise ValueError("webhook secret must contain at least 16 characters")
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        headers = {
            "Content-Type": "application/json",
            "X-CTM-Event": event_type,
            "X-CTM-Signature": f"sha256={signature}",
        }
        return self.requester("POST", _require_https(url), headers, payload)


class JiraClient:
    """Create Jira issues through the Jira REST API."""

    def __init__(
        self,
        base_url: str,
        username: str,
        api_token: str,
        *,
        requester: JSONRequester = _request_json,
    ) -> None:
        self.base_url = _require_https(base_url)
        self.authorization = _basic_auth(username, api_token)
        self.requester = requester

    def create_issue(
        self,
        *,
        project_key: str,
        summary: str,
        description: str,
        issue_type: str = "Task",
    ) -> dict[str, Any]:
        if not project_key or not summary or not description:
            raise ValueError("Jira project, summary, and description are required")
        payload = {
            "fields": {
                "project": {"key": project_key},
                "summary": summary,
                "description": {
                    "type": "doc",
                    "version": 1,
                    "content": [{
                        "type": "paragraph",
                        "content": [{"type": "text", "text": description}],
                    }],
                },
                "issuetype": {"name": issue_type},
            },
        }
        return self.requester(
            "POST",
            f"{self.base_url}/rest/api/3/issue",
            {"Authorization": self.authorization, "Content-Type": "application/json"},
            payload,
        )


class ServiceNowClient:
    """Create ServiceNow incidents through the Table API."""

    def __init__(
        self,
        instance_url: str,
        username: str,
        password: str,
        *,
        requester: JSONRequester = _request_json,
    ) -> None:
        self.base_url = _require_https(instance_url)
        self.authorization = _basic_auth(username, password)
        self.requester = requester

    def create_incident(
        self,
        *,
        short_description: str,
        description: str,
        urgency: int = 2,
        impact: int = 2,
    ) -> dict[str, Any]:
        if not short_description or not description:
            raise ValueError("ServiceNow short description and description are required")
        if urgency not in {1, 2, 3} or impact not in {1, 2, 3}:
            raise ValueError("ServiceNow urgency and impact must be 1, 2, or 3")
        payload = {
            "short_description": short_description,
            "description": description,
            "urgency": str(urgency),
            "impact": str(impact),
        }
        return self.requester(
            "POST",
            f"{self.base_url}/api/now/table/incident",
            {"Authorization": self.authorization, "Content-Type": "application/json"},
            payload,
        )


class SplunkHECClient:
    """Send CTM events to Splunk HTTP Event Collector."""

    def __init__(
        self,
        endpoint_url: str,
        token: str,
        *,
        requester: JSONRequester = _request_json,
    ) -> None:
        self.endpoint_url = _require_https(endpoint_url)
        if not token:
            raise ValueError("Splunk HEC token is required")
        self.token = token
        self.requester = requester

    def send_event(
        self,
        event: dict[str, Any],
        *,
        source: str = "ctm",
        sourcetype: str = "_json",
    ) -> dict[str, Any]:
        payload = {
            "event": event,
            "source": source,
            "sourcetype": sourcetype,
        }
        return self.requester(
            "POST",
            self.endpoint_url,
            {"Authorization": f"Splunk {self.token}", "Content-Type": "application/json"},
            payload,
        )


class GitHubSecurityClient:
    """Upload CTM SARIF to GitHub code scanning."""

    def __init__(
        self,
        token: str,
        *,
        api_base_url: str = "https://api.github.com",
        requester: JSONRequester = _request_json,
    ) -> None:
        self.api_base_url = _require_https(api_base_url)
        if not token:
            raise ValueError("GitHub token is required")
        self.token = token
        self.requester = requester

    def upload_sarif(
        self,
        *,
        repository: str,
        commit_sha: str,
        ref: str,
        sarif: str,
    ) -> dict[str, Any]:
        parts = repository.split("/")
        if len(parts) != 2 or not all(parts):
            raise ValueError("repository must be in owner/name format")
        if not commit_sha or not ref or not sarif:
            raise ValueError("commit_sha, ref, and SARIF content are required")
        encoded = base64.b64encode(gzip.compress(sarif.encode("utf-8"))).decode("ascii")
        payload = {
            "commit_sha": commit_sha,
            "ref": ref,
            "sarif": encoded,
        }
        return self.requester(
            "POST",
            f"{self.api_base_url}/repos/{repository}/code-scanning/sarifs",
            {
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
            },
            payload,
        )
