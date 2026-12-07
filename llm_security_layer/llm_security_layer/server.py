"""Zero-dependency HTTP security gateway server for inspecting LLM inputs & outputs."""

from __future__ import annotations

import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

from .models import PolicyPreset, SecurityPolicy
from .pipeline import SecurityLayer


def create_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    security: Optional[SecurityLayer] = None,
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer exposing the SecurityLayer JSON API."""
    layer = security or SecurityLayer(SecurityPolicy.from_preset(PolicyPreset.BALANCED))

    class SecurityGatewayHandler(BaseHTTPRequestHandler):
        server_version = "LLMSecurityLayer/1.0"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
            # Keep default stdout clean during tests; audit events are stored in layer.audit.
            return

        def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None, "Invalid Content-Length header"
            if length <= 0 or length > 5_000_000:
                return None, "Request body must be between 1 and 5,000,000 bytes"
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return None, f"Invalid JSON payload: {exc}"
            if not isinstance(data, dict):
                return None, "JSON body must be an object"
            return data, None

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send_json(HTTPStatus.OK, {"status": "ok"})
                return
            if self.path.startswith("/v1/audit"):
                self._send_json(HTTPStatus.OK, {"events": layer.audit.recent(limit=100)})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            data, err = self._read_json()
            if err or data is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": err or "Bad request"})
                return

            if self.path == "/v1/guard/input":
                prompt = str(data.get("prompt", ""))
                context_docs = data.get("context_docs")
                session_id = data.get("session_id")
                res = layer.inspect_input(
                    prompt,
                    context_docs=context_docs if isinstance(context_docs, list) else None,
                    session_id=str(session_id) if session_id else None,
                )
                status = HTTPStatus.OK if res.allowed else HTTPStatus.FORBIDDEN
                self._send_json(status, res.to_dict())
                return

            if self.path == "/v1/guard/output":
                output_text = str(data.get("output", ""))
                system_prompt = data.get("system_prompt")
                canary_token = data.get("canary_token")
                session_id = data.get("session_id")
                res = layer.inspect_output(
                    output_text,
                    system_prompt=str(system_prompt) if system_prompt else None,
                    canary_token=str(canary_token) if canary_token else None,
                    session_id=str(session_id) if session_id else None,
                )
                status = HTTPStatus.OK if res.allowed else HTTPStatus.FORBIDDEN
                self._send_json(status, res.to_dict())
                return

            if self.path == "/v1/guard/messages":
                messages = data.get("messages")
                if not isinstance(messages, list):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST, {"error": "'messages' must be a list"}
                    )
                    return
                context_docs = data.get("context_docs")
                session_id = data.get("session_id")
                protected_msgs, res, canary, _ = layer.prepare_messages(
                    messages,
                    context_docs=context_docs if isinstance(context_docs, list) else None,
                    session_id=str(session_id) if session_id else None,
                )
                status = HTTPStatus.OK if res.allowed else HTTPStatus.FORBIDDEN
                self._send_json(
                    status,
                    {
                        "decision": res.to_dict(),
                        "protected_messages": protected_msgs if res.allowed else [],
                        "canary_token": canary,
                    },
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    return ThreadingHTTPServer((host, port), SecurityGatewayHandler)
