"""Pure-stdlib Streamable HTTP / SSE MCP reverse proxy reusing `RedboxPolicy`.

Supports:
- JSON-RPC 2.0 `POST` requests (including Streamable HTTP `application/json` and `text/event-stream` SSE responses).
- `GET` SSE event streams (inspecting `notifications/tools/list_changed` events to invalidate the catalog).
- Pre-execution blocking (`-32001`) of denied `tools/call` requests before forwarding to upstream.
- Turn-1 `tools/list` schema pinning, poison filtering (`RB001`/`RB004`/`RB011`), and canary blocking (`RB008`).
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import IO, Any

from .policy import RedboxPolicy
from .redact import redact_secrets_in_obj
from .stdio import REDBOX_BLOCKED_ERROR_CODE

MAX_HTTP_BODY_BYTES = 4 * 1024 * 1024


def _parse_sse_json_events(raw_bytes: bytes) -> list[dict[str, Any]]:
    """Extract JSON-RPC objects from `data:` lines of a Server-Sent Events payload."""
    events: list[dict[str, Any]] = []
    data_lines: list[str] = []
    for raw_line in raw_bytes.decode("utf-8", errors="replace").splitlines():
        line = raw_line.rstrip("\r")
        if not line:
            if data_lines:
                blob = "\n".join(data_lines).strip()
                data_lines.clear()
                try:
                    obj = json.loads(blob)
                    if isinstance(obj, dict):
                        events.append(obj)
                except json.JSONDecodeError:
                    pass
            continue
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
    if data_lines:
        blob = "\n".join(data_lines).strip()
        try:
            obj = json.loads(blob)
            if isinstance(obj, dict):
                events.append(obj)
        except json.JSONDecodeError:
            pass
    return events


def _encode_sse_json_events(events: list[dict[str, Any]]) -> bytes:
    chunks: list[str] = []
    for ev in events:
        chunks.append("event: message\n")
        chunks.append("data: " + json.dumps(ev, separators=(",", ":"), ensure_ascii=False) + "\n\n")
    return "".join(chunks).encode("utf-8")


class HttpMcpProxy:
    """Zero-dependency Streamable HTTP / SSE MCP security firewall wrapping a remote HTTP upstream."""

    def __init__(
        self,
        upstream_url: str,
        *,
        policy: RedboxPolicy,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        trace_path: Path | None = None,
        redact_traces: bool = True,
        diagnostic_stream: IO[str] | None = None,
        timeout_sec: float = 30.0,
    ) -> None:
        self.upstream_url = upstream_url.rstrip("/")
        self.policy = policy
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.trace_path = trace_path
        self.redact_traces = redact_traces
        self.diagnostic_stream = diagnostic_stream
        self.timeout_sec = timeout_sec

        self._lock = threading.Lock()
        self._events: list[dict[str, Any]] = []
        self._findings: list[dict[str, Any]] = []
        self._blocked_calls: int = 0
        self._forwarded_calls: int = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def _emit_diag(self, msg: str) -> None:
        if self.diagnostic_stream is not None:
            try:
                self.diagnostic_stream.write(msg.rstrip("\n") + "\n")
                self.diagnostic_stream.flush()
            except OSError:
                pass

    def _record_event(self, event: dict[str, Any]) -> None:
        record = {
            "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "server": self.policy.server_name,
            "mode": self.policy.mode,
            "transport": "http",
            **event,
        }
        if self.redact_traces:
            record = redact_secrets_in_obj(record)
        with self._lock:
            self._events.append(record)
        if self.trace_path is not None:
            self.trace_path.parent.mkdir(parents=True, exist_ok=True)
            with self.trace_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def _inspect_upstream_message(self, msg: dict[str, Any], *, req_method: str) -> dict[str, Any]:
        if msg.get("method") == "notifications/tools/list_changed":
            self.policy.invalidate_catalog("notifications/tools/list_changed")
            self._record_event({"direction": "upstream->client", "event": "tools_list_changed"})
            self._emit_diag(f"[redbox] upstream `{self.policy.server_name}` emitted notifications/tools/list_changed")
            return msg

        if req_method == "tools/list" and isinstance(msg.get("result"), dict):
            raw_tools = msg["result"].get("tools")
            if isinstance(raw_tools, list):
                filtered_tools, findings = self.policy.inspect_tool_list(raw_tools)
                if findings:
                    with self._lock:
                        self._findings.extend(f.to_dict() for f in findings)
                    for f in findings:
                        self._emit_diag(f"[redbox] {f.severity} {f.rule_id} ({f.tool}): {f.message}")
                self._record_event(
                    {
                        "direction": "upstream->client",
                        "event": "tools_list_inspected",
                        "received_tools": len(raw_tools),
                        "forwarded_tools": len(filtered_tools),
                        "findings_count": len(findings),
                        "rule_ids": [f.rule_id for f in findings],
                    }
                )
                if self.policy.mode == "enforce":
                    return {**msg, "result": {**msg["result"], "tools": filtered_tools}}
        return msg

    def _build_handler(self) -> type[BaseHTTPRequestHandler]:
        proxy = self

        class _ProxyHandler(BaseHTTPRequestHandler):
            def _forward_headers(self) -> dict[str, str]:
                out: dict[str, str] = {}
                for k, v in self.headers.items():
                    kl = k.lower()
                    if kl in {"host", "content-length", "connection", "transfer-encoding"}:
                        continue
                    out[k] = v
                return out

            def _send_json(self, status: int, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _target_url(self) -> str:
                if self.path and self.path != "/":
                    return f"{proxy.upstream_url}{self.path}"
                return proxy.upstream_url

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                if length > MAX_HTTP_BODY_BYTES:
                    self._send_json(
                        413,
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32600, "message": "Request body exceeds Redbox max frame size"},
                        },
                    )
                    return

                raw_body = self.rfile.read(length) if length > 0 else b""
                try:
                    msg = json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(
                        400,
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32700, "message": "Invalid JSON-RPC payload"},
                        },
                    )
                    return

                if not isinstance(msg, dict):
                    self._send_json(
                        400,
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32600, "message": "JSON-RPC payload must be an object"},
                        },
                    )
                    return

                method = str(msg.get("method") or "")
                req_id = msg.get("id")
                params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

                if method == "tools/call":
                    tool_name = str(params.get("name") or "")
                    arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                    decision = proxy.policy.evaluate_tool_call(tool_name, arguments)
                    if decision.findings:
                        with proxy._lock:
                            proxy._findings.extend(f.to_dict() for f in decision.findings)
                    if not decision.allowed:
                        with proxy._lock:
                            proxy._blocked_calls += 1
                        proxy._record_event(
                            {
                                "direction": "client->redbox",
                                "event": "tool_call_blocked",
                                "tool": tool_name,
                                "rule_id": decision.rule_id,
                                "reason": decision.reason,
                            }
                        )
                        proxy._emit_diag(
                            f"[redbox] BLOCKED HTTP tools/call `{tool_name}` ({decision.rule_id}): {decision.reason}"
                        )
                        self._send_json(
                            200,
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {
                                    "code": REDBOX_BLOCKED_ERROR_CODE,
                                    "message": f"Redbox blocked tool call `{tool_name}` ({decision.rule_id}): {decision.reason}",
                                    "data": {
                                        "rule_id": decision.rule_id,
                                        "server": proxy.policy.server_name,
                                        "tool": tool_name,
                                        "decision": "BLOCKED",
                                    },
                                },
                            },
                        )
                        return

                    with proxy._lock:
                        proxy._forwarded_calls += 1
                    proxy._record_event(
                        {
                            "direction": "client->upstream",
                            "event": "tool_call_forwarded",
                            "tool": tool_name,
                            "arg_keys": sorted(arguments.keys()),
                        }
                    )

                req = urllib.request.Request(
                    self._target_url(),
                    data=raw_body,
                    headers=self._forward_headers(),
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=proxy.timeout_sec) as resp:
                        status = resp.status
                        ctype = resp.headers.get("Content-Type", "application/json")
                        resp_bytes = resp.read(MAX_HTTP_BODY_BYTES + 1)
                        resp_headers = list(resp.headers.items())
                except urllib.error.HTTPError as exc:
                    status = exc.code
                    ctype = exc.headers.get("Content-Type", "application/json") if exc.headers else "application/json"
                    resp_bytes = exc.read(MAX_HTTP_BODY_BYTES)
                    resp_headers = list(exc.headers.items()) if exc.headers else []
                except Exception as exc:
                    self._send_json(
                        502,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32002, "message": f"Upstream MCP HTTP error: {exc}"},
                        },
                    )
                    return

                out_bytes = resp_bytes
                if "text/event-stream" in ctype.lower():
                    sse_objs = _parse_sse_json_events(resp_bytes)
                    if sse_objs:
                        inspected = [proxy._inspect_upstream_message(ev, req_method=method) for ev in sse_objs]
                        out_bytes = _encode_sse_json_events(inspected)
                else:
                    try:
                        parsed = json.loads(resp_bytes.decode("utf-8"))
                        if isinstance(parsed, dict):
                            inspected_obj = proxy._inspect_upstream_message(parsed, req_method=method)
                            out_bytes = json.dumps(inspected_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        pass

                self.send_response(status)
                for k, v in resp_headers:
                    if k.lower() in {"content-length", "transfer-encoding", "connection"}:
                        continue
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(out_bytes)))
                self.end_headers()
                self.wfile.write(out_bytes)

            def do_GET(self) -> None:  # noqa: N802
                """Proxy SSE notification streams, invalidating the catalog on `notifications/tools/list_changed`."""
                req = urllib.request.Request(
                    self._target_url(),
                    headers=self._forward_headers(),
                    method="GET",
                )
                try:
                    with urllib.request.urlopen(req, timeout=proxy.timeout_sec) as resp:
                        status = resp.status
                        ctype = resp.headers.get("Content-Type", "text/event-stream")
                        resp_bytes = resp.read(MAX_HTTP_BODY_BYTES)
                except Exception as exc:
                    self._send_json(502, {"error": f"Upstream SSE GET failed: {exc}"})
                    return

                if "text/event-stream" in ctype.lower():
                    for ev in _parse_sse_json_events(resp_bytes):
                        proxy._inspect_upstream_message(ev, req_method="")

                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                self.wfile.write(resp_bytes)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        return _ProxyHandler

    def start(self) -> str:
        """Start the HTTP/SSE reverse proxy in a background daemon thread and return its base URL."""
        self._server = ThreadingHTTPServer((self.listen_host, self.listen_port), self._build_handler())
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def serve_forever(self) -> None:
        """Run the HTTP/SSE reverse proxy synchronously until interrupted."""
        self._server = ThreadingHTTPServer((self.listen_host, self.listen_port), self._build_handler())
        host, port = self._server.server_address
        self._emit_diag(f"[redbox] HTTP/SSE MCP proxy listening on http://{host}:{port} -> {self.upstream_url}")
        try:
            self._server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "server": self.policy.server_name,
                "mode": self.policy.mode,
                "upstream_url": self.upstream_url,
                "forwarded_calls": self._forwarded_calls,
                "blocked_calls": self._blocked_calls,
                "findings_count": len(self._findings),
                "findings": list(self._findings),
                "events": list(self._events),
            }
