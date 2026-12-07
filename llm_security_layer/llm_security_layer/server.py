"""Zero-dependency HTTP security gateway server for inspecting LLM inputs & outputs."""

from __future__ import annotations

import hmac
import json
import secrets
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from .benchmark import run_benchmark
from .dashboard import DASHBOARD_HTML
from .models import PolicyPreset, SecurityPolicy
from .pipeline import SecurityLayer

_MAX_CONTEXT_DOCS = 50
_MAX_MESSAGES = 200
_MAX_BODY_BYTES = 2_000_000


def create_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    security: Optional[SecurityLayer] = None,
    *,
    api_key: Optional[str] = None,
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer exposing the SecurityLayer web dashboard & JSON API."""
    layer = security or SecurityLayer(SecurityPolicy.from_preset(PolicyPreset.BALANCED))

    class SecurityGatewayHandler(BaseHTTPRequestHandler):
        server_version = "LLMSecurityLayer/1.0"

        def setup(self) -> None:
            super().setup()
            self.request.settimeout(15.0)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
            return

        def _send_security_headers(self, *, csp: Optional[str] = None) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            if csp:
                self.send_header("Content-Security-Policy", csp)

        def _send_html(self, status: int, html_template: str) -> None:
            nonce = secrets.token_urlsafe(16)
            rendered = html_template.replace("__CSP_NONCE__", nonce)
            body = rendered.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers(
                csp=(
                    f"default-src 'self'; script-src 'nonce-{nonce}'; "
                    "style-src 'unsafe-inline'; object-src 'none'; "
                    "base-uri 'none'; frame-ancestors 'none'"
                )
            )
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(body)

        def _check_auth(self) -> bool:
            if not api_key:
                return True
            auth_header = self.headers.get("Authorization", "")
            prefix = "Bearer "
            if not auth_header.startswith(prefix):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"})
                return False
            token = auth_header[len(prefix) :]
            if not hmac.compare_digest(token.encode("utf-8"), api_key.encode("utf-8")):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"})
                return False
            return True

        def _layer_for_preset(self, preset_val: Any) -> SecurityLayer:
            if preset_val is None:
                return layer
            if not isinstance(preset_val, str):
                raise ValueError("'preset' must be a string")
            return SecurityLayer(
                SecurityPolicy.from_preset(PolicyPreset(preset_val)),
                audit_logger=layer.audit,
                session_tracker=layer.session_tracker,
            )

        @staticmethod
        def _validate_context_docs(raw_docs: Any) -> Tuple[Optional[List[str]], Optional[str]]:
            if raw_docs is None:
                return None, None
            if not isinstance(raw_docs, list) or len(raw_docs) > _MAX_CONTEXT_DOCS:
                return None, f"'context_docs' must be a list of at most {_MAX_CONTEXT_DOCS} strings"
            if not all(isinstance(d, str) for d in raw_docs):
                return None, "All entries in 'context_docs' must be strings"
            return raw_docs, None

        def _read_json(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None, "Invalid Content-Length header"
            if length <= 0 or length > _MAX_BODY_BYTES:
                return None, f"Request body must be between 1 and {_MAX_BODY_BYTES} bytes"
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return None, f"Invalid JSON payload: {exc}"
            if not isinstance(data, dict):
                return None, "JSON body must be an object"
            return data, None

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            route = parsed.path
            if route in ("/", "/dashboard"):
                self._send_html(HTTPStatus.OK, DASHBOARD_HTML)
                return
            if route == "/health":
                self._send_json(HTTPStatus.OK, {"status": "ok"})
                return
            if not self._check_auth():
                return
            if route == "/v1/audit":
                self._send_json(HTTPStatus.OK, {"events": layer.audit.recent(limit=100)})
                return
            if route == "/v1/benchmark":
                params = parse_qs(parsed.query)
                preset_str = (params.get("preset") or [PolicyPreset.BALANCED.value])[0]
                try:
                    preset = PolicyPreset(preset_str)
                except ValueError:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST, {"error": f"Invalid preset: {preset_str}"}
                    )
                    return
                report = run_benchmark(preset=preset)
                self._send_json(HTTPStatus.OK, report.to_dict(include_results=False))
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_auth():
                return
            data, err = self._read_json()
            if err or data is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": err or "Bad request"})
                return

            try:
                active_layer = self._layer_for_preset(data.get("preset"))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            docs, doc_err = self._validate_context_docs(data.get("context_docs"))
            if doc_err:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": doc_err})
                return

            raw_sid = data.get("session_id")
            session_id = str(raw_sid) if isinstance(raw_sid, (str, int)) and raw_sid != "" else None

            if self.path == "/v1/guard/input":
                prompt = data.get("prompt", "")
                if not isinstance(prompt, str):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "'prompt' must be a string"})
                    return
                res = active_layer.inspect_input(
                    prompt,
                    context_docs=docs,
                    session_id=session_id,
                )
                status = HTTPStatus.OK if res.allowed else HTTPStatus.FORBIDDEN
                self._send_json(status, res.to_dict())
                return

            if self.path == "/v1/guard/output":
                output_text = data.get("output", "")
                if not isinstance(output_text, str):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "'output' must be a string"})
                    return
                system_prompt = data.get("system_prompt")
                canary_token = data.get("canary_token")
                res = active_layer.inspect_output(
                    output_text,
                    system_prompt=system_prompt if isinstance(system_prompt, str) and system_prompt else None,
                    canary_token=canary_token if isinstance(canary_token, str) and canary_token else None,
                    session_id=session_id,
                )
                status = HTTPStatus.OK if res.allowed else HTTPStatus.FORBIDDEN
                self._send_json(status, res.to_dict())
                return

            if self.path == "/v1/guard/messages":
                messages = data.get("messages")
                if (
                    not isinstance(messages, list)
                    or len(messages) > _MAX_MESSAGES
                    or not all(isinstance(m, dict) for m in messages)
                ):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"'messages' must be a list of at most {_MAX_MESSAGES} objects"},
                    )
                    return
                protected_msgs, res, canary, _ = active_layer.prepare_messages(
                    messages,
                    context_docs=docs,
                    session_id=session_id,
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
