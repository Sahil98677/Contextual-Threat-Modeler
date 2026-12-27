"""Local authenticated REST API for CTM scanner-neutral records."""
from __future__ import annotations

import hmac
import json
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .scanner_engine import analyze_scanner_records

MAX_REQUEST_BYTES = 10 * 1024 * 1024


def _json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True).encode("utf-8")


def create_api_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    api_key: str,
    analyzer: Callable[[list[dict[str, Any]], str], list[Any]] = analyze_scanner_records,
) -> ThreadingHTTPServer:
    """Create a local API server without starting it."""
    if not isinstance(api_key, str) or len(api_key.strip()) < 16:
        raise ValueError("api_key must contain at least 16 characters")

    class CTMRequestHandler(BaseHTTPRequestHandler):
        server_version = "CTMAPI/1.0"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, payload: Any) -> None:
            body = _json_bytes(payload)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self) -> bool:
            authorization = self.headers.get("Authorization", "")
            scheme, separator, supplied = authorization.partition(" ")
            return (
                separator == " "
                and scheme.lower() == "bearer"
                and hmac.compare_digest(supplied, api_key)
            )

        def do_GET(self) -> None:
            if self.path != "/health":
                self._send_json(404, {"error": "not_found"})
                return
            self._send_json(200, {"status": "ok", "product": "Contextual Threat Modeler"})

        def do_POST(self) -> None:
            if self.path != "/v1/analyze":
                self._send_json(404, {"error": "not_found"})
                return

            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return
            if content_length <= 0 or content_length > MAX_REQUEST_BYTES:
                self._send_json(413, {"error": "request_too_large"})
                return

            request_body = self.rfile.read(content_length)
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return

            try:
                payload = json.loads(request_body)
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._send_json(400, {"error": "invalid_json"})
                return
            if not isinstance(payload, dict):
                self._send_json(400, {"error": "request_must_be_object"})
                return
            scanner = payload.get("scanner")
            records = payload.get("records")
            if not isinstance(scanner, str) or not scanner.strip():
                self._send_json(400, {"error": "scanner_must_be_non_empty"})
                return
            if not isinstance(records, list) or not all(
                isinstance(record, dict) for record in records
            ):
                self._send_json(400, {"error": "records_must_be_object_array"})
                return

            try:
                findings = analyzer(records, scanner.strip())
            except (TypeError, ValueError) as exc:
                self._send_json(400, {"error": "analysis_failed", "message": str(exc)})
                return
            serialized = [
                finding.to_dict() if hasattr(finding, "to_dict") else finding
                for finding in findings
            ]
            self._send_json(200, {"findings": serialized})

    return ThreadingHTTPServer((host, port), CTMRequestHandler)


def serve_api(*, host: str, port: int, api_key: str) -> None:
    """Serve the API until interrupted."""
    server = create_api_server(host=host, port=port, api_key=api_key)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        thread.join()
    finally:
        server.server_close()
