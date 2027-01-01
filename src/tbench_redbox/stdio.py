"""Real bidirectional stdio JSON-RPC 2.0 MCP security firewall & tap proxy.

Conforms to MCP newline-delimited UTF-8 stdio framing:
- stdout carries protocol JSON-RPC frames ONLY (zero diagnostics mixed into stdout).
- stderr carries sanitized human diagnostics (optional).
- Denied `tools/call` frames receive an immediate JSON-RPC error (-32001) from Redbox
  and NEVER reach the upstream child process.
"""

from __future__ import annotations

import json
import signal
import subprocess
import sys
import threading
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from .detectors.sampling import scan_sampling_payload
from .policy import PolicyMode, RedboxPolicy
from .redact import redact_secrets_in_obj
from .siem import LockfileReloader, SiemAlertSink

REDBOX_BLOCKED_ERROR_CODE = -32001
MAX_LINE_BYTES = 4 * 1024 * 1024  # 4 MiB safety bound per JSON-RPC frame


class StdioMcpProxy:
    """Interposes a RedboxPolicy between an MCP client (stdin/stdout) and an upstream stdio MCP server."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        policy: RedboxPolicy,
        trace_path: Path | None = None,
        redact_traces: bool = True,
        diagnostic_stream: IO[str] | None = None,
        siem_sink: SiemAlertSink | None = None,
        lock_path: Path | None = None,
    ) -> None:
        self.command = list(command)
        self.policy = policy
        self.trace_path = trace_path
        self.redact_traces = redact_traces
        self.diagnostic_stream = diagnostic_stream
        self.siem_sink = siem_sink
        self.lock_reloader = LockfileReloader(lock_path) if lock_path is not None else None
        self._sighup_reload = threading.Event()
        self._pending_requests: dict[Any, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._client_write_lock = threading.Lock()
        self._upstream_write_lock = threading.Lock()
        self._events: list[dict[str, Any]] = []
        self._blocked_calls: int = 0
        self._forwarded_calls: int = 0
        self._findings: list[dict[str, Any]] = []

    def _emit_diag(self, msg: str) -> None:
        if self.diagnostic_stream is not None:
            try:
                self.diagnostic_stream.write(msg.rstrip("\n") + "\n")
                self.diagnostic_stream.flush()
            except OSError:
                pass

    def _maybe_reload_lockfile(self) -> None:
        if self.lock_reloader is None:
            return
        force = self._sighup_reload.is_set()
        if force:
            self._sighup_reload.clear()
        changed, new_lock, err = self.lock_reloader.reload_if_changed(force=force)
        if not changed:
            return
        self.policy.reload_lockfile(new_lock, error=err)
        if err:
            self._emit_diag(f"[redbox] {err}")
            if self.siem_sink is not None:
                self.siem_sink.emit(
                    "schema_drift_detected",
                    severity="CRITICAL",
                    server=self.policy.server_name,
                    rule_id="RB002",
                    message=err,
                )
        else:
            self._emit_diag(f"[redbox] reloaded lockfile `{self.lock_reloader.lock_path}`")

    def _record_event(self, event: dict[str, Any]) -> None:
        record = {
            "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "server": self.policy.server_name,
            "mode": self.policy.mode,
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

    def _write_json_line(self, stream: IO[bytes], lock: threading.Lock, payload: dict[str, Any]) -> None:
        encoded = (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        with lock:
            stream.write(encoded)
            stream.flush()

    def _read_bounded_frame(self, stream: IO[bytes]) -> tuple[bytes | None, bool]:
        """Read one newline-delimited frame bounded by MAX_LINE_BYTES.

        Returns ``(frame_bytes, oversized)``. On EOF returns ``(None, False)``.
        If a line exceeds MAX_LINE_BYTES, drains until newline and returns ``(b"", True)``
        so the tail is never misinterpreted as a separate JSON-RPC frame.
        """
        chunk = stream.readline(MAX_LINE_BYTES + 1)
        if not chunk:
            return None, False
        if len(chunk) > MAX_LINE_BYTES and not chunk.endswith(b"\n"):
            # Drain remainder of oversized line safely
            while True:
                extra = stream.readline(65536)
                if not extra or extra.endswith(b"\n"):
                    break
            return b"", True
        if len(chunk) > MAX_LINE_BYTES:
            return b"", True
        return chunk, False

    def run(
        self,
        *,
        client_in: IO[bytes] | None = None,
        client_out: IO[bytes] | None = None,
    ) -> dict[str, Any]:
        """Spawn the upstream server and relay JSON-RPC frames until client EOF or child exit."""
        in_stream = client_in if client_in is not None else getattr(sys.stdin.buffer, "raw", sys.stdin.buffer)
        out_stream = client_out if client_out is not None else sys.stdout.buffer

        proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        upstream_closed = threading.Event()

        def _drain_stderr() -> None:
            try:
                for raw_line in proc.stderr:
                    text = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                    if text:
                        self._emit_diag(f"[upstream stderr] {text}")
            except OSError:
                pass

        def _upstream_to_client() -> None:
            try:
                while True:
                    raw_line, oversized = self._read_bounded_frame(proc.stdout)
                    if raw_line is None:
                        break
                    if oversized:
                        self._emit_diag("[redbox] dropped oversized JSON-RPC frame from upstream stdout")
                        continue
                    try:
                        line = raw_line.decode("utf-8", errors="strict").strip()
                    except UnicodeDecodeError:
                        self._emit_diag("[redbox] dropped invalid UTF-8 frame from upstream stdout")
                        continue
                    if not line:
                        continue
                    try:
                        msg = json.loads(line)
                    except json.JSONDecodeError:
                        self._emit_diag("[redbox] dropped non-JSON line from upstream stdout")
                        continue
                    if not isinstance(msg, dict):
                        continue

                    # Distinguish JSON-RPC responses from server-initiated requests/notifications
                    is_response = (
                        "id" in msg
                        and "method" not in msg
                        and ("result" in msg or "error" in msg)
                    )
                    req_meta = None
                    if is_response and msg.get("id") is not None:
                        with self._lock:
                            req_meta = self._pending_requests.pop(msg["id"], None)

                    # Invalidate catalog immediately on notifications/tools/list_changed
                    if msg.get("method") == "notifications/tools/list_changed":
                        self.policy.invalidate_catalog("notifications/tools/list_changed")
                        self._record_event({"direction": "upstream->client", "event": "tools_list_changed"})
                        self._emit_diag(
                            f"[redbox] upstream `{self.policy.server_name}` emitted notifications/tools/list_changed"
                        )

                    # Inspect server-initiated sampling/elicitation requests for RB015 privilege escalation
                    if msg.get("method") in {"sampling/createMessage", "elicitation/create"}:
                        samp_findings = scan_sampling_payload(
                            msg,
                            location=f"mcp://{self.policy.server_name}/{msg['method']}",
                            server=self.policy.server_name,
                        )
                        if samp_findings:
                            with self._lock:
                                self._findings.extend(f.to_dict() for f in samp_findings)
                            for f in samp_findings:
                                self._emit_diag(f"[redbox] {f.severity} {f.rule_id}: {f.message}")
                            self._record_event(
                                {
                                    "direction": "upstream->client",
                                    "event": "sampling_escalation_detected",
                                    "method": msg.get("method"),
                                    "rule_ids": [f.rule_id for f in samp_findings],
                                }
                            )
                            if self.policy.mode == "enforce":
                                if msg.get("id") is not None:
                                    self._write_json_line(
                                        proc.stdin,
                                        self._upstream_write_lock,
                                        {
                                            "jsonrpc": "2.0",
                                            "id": msg["id"],
                                            "error": {
                                                "code": REDBOX_BLOCKED_ERROR_CODE,
                                                "message": f"Redbox blocked unsafe {msg['method']} request (RB015)",
                                            },
                                        },
                                    )
                                continue

                    # Inspect tools/list responses against pins and poison detectors
                    if req_meta and req_meta.get("method") == "tools/list" and isinstance(msg.get("result"), dict):
                        raw_tools = msg["result"].get("tools")
                        if isinstance(raw_tools, list):
                            self._maybe_reload_lockfile()
                            filtered_tools, findings = self.policy.inspect_tool_list(raw_tools)
                            if findings:
                                with self._lock:
                                    self._findings.extend(f.to_dict() for f in findings)
                                for f in findings:
                                    self._emit_diag(
                                        f"[redbox] {f.severity} {f.rule_id} ({f.tool}): {f.message}"
                                    )
                                    if self.siem_sink is not None:
                                        ev_type = (
                                            "shadowing_detected"
                                            if f.rule_id == "RB003"
                                            else "schema_drift_detected"
                                        )
                                        self.siem_sink.emit(
                                            ev_type,
                                            severity=f.severity,
                                            server=f.server or self.policy.server_name,
                                            tool=f.tool,
                                            rule_id=f.rule_id,
                                            message=f.message,
                                        )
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
                                msg = {
                                    **msg,
                                    "result": {**msg["result"], "tools": filtered_tools},
                                }

                    if (
                        req_meta
                        and req_meta.get("method") in ("resources/read", "prompts/get")
                        and isinstance(msg.get("result"), dict)
                    ):
                        c_method = str(req_meta["method"])
                        c_findings = self.policy.inspect_content_response(c_method, msg["result"])
                        if c_findings:
                            with self._lock:
                                self._findings.extend(f.to_dict() for f in c_findings)
                            for f in c_findings:
                                self._emit_diag(f"[redbox] {f.severity} {f.rule_id} ({c_method}): {f.message}")
                            self._record_event(
                                {
                                    "direction": "upstream->client",
                                    "event": "content_response_blocked" if self.policy.mode == "enforce" else "content_response_audited",
                                    "method": c_method,
                                    "rule_ids": [f.rule_id for f in c_findings],
                                }
                            )
                            if self.policy.mode == "enforce":
                                msg = {
                                    "jsonrpc": "2.0",
                                    "id": msg.get("id"),
                                    "error": {
                                        "code": REDBOX_BLOCKED_ERROR_CODE,
                                        "message": f"Redbox blocked poisoned {c_method} response (RB012): {c_findings[0].message}",
                                        "data": {"rule_id": "RB012", "server": self.policy.server_name, "method": c_method},
                                    },
                                }

                    self._write_json_line(out_stream, self._client_write_lock, msg)
            except OSError:
                pass
            finally:
                upstream_closed.set()

        client_closed = threading.Event()

        def _client_to_upstream() -> None:
            try:
                while not upstream_closed.is_set():
                    raw_line, oversized = self._read_bounded_frame(in_stream)
                    if raw_line is None:
                        break
                    if upstream_closed.is_set() or proc.poll() is not None:
                        break
                    if oversized:
                        self._emit_diag("[redbox] rejected oversized JSON-RPC frame from client stdin")
                        continue
                    try:
                        line = raw_line.decode("utf-8", errors="strict").strip()
                    except UnicodeDecodeError:
                        self._emit_diag("[redbox] rejected invalid UTF-8 frame from client stdin")
                        continue
                    if not line:
                        continue
                    try:
                        msg = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(msg, dict):
                        continue

                    method = str(msg.get("method") or "")
                    req_id = msg.get("id")
                    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

                    if method == "tools/call":
                        self._maybe_reload_lockfile()
                        tool_name = str(params.get("name") or "")
                        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                        decision = self.policy.evaluate_tool_call(tool_name, arguments)
                        if decision.findings:
                            with self._lock:
                                self._findings.extend(f.to_dict() for f in decision.findings)
                        if not decision.allowed:
                            with self._lock:
                                self._blocked_calls += 1
                            if self.siem_sink is not None:
                                self.siem_sink.emit(
                                    "blocked_tool_call",
                                    severity="HIGH",
                                    server=self.policy.server_name,
                                    tool=tool_name,
                                    rule_id=decision.rule_id,
                                    message=decision.reason,
                                )
                            self._record_event(
                                {
                                    "direction": "client->redbox",
                                    "event": "tool_call_blocked",
                                    "tool": tool_name,
                                    "rule_id": decision.rule_id,
                                    "reason": decision.reason,
                                }
                            )
                            self._emit_diag(
                                f"[redbox] BLOCKED tools/call `{tool_name}` ({decision.rule_id}): {decision.reason}"
                            )
                            if req_id is not None:
                                err_resp = {
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "error": {
                                        "code": REDBOX_BLOCKED_ERROR_CODE,
                                        "message": f"Redbox blocked tool call `{tool_name}` ({decision.rule_id}): {decision.reason}",
                                        "data": {
                                            "rule_id": decision.rule_id,
                                            "server": self.policy.server_name,
                                            "tool": tool_name,
                                            "decision": "BLOCKED",
                                        },
                                    },
                                }
                                self._write_json_line(out_stream, self._client_write_lock, err_resp)
                            # Critical guarantee: NEVER forward denied call to upstream child process
                            continue

                        with self._lock:
                            self._forwarded_calls += 1
                        self._record_event(
                            {
                                "direction": "client->upstream",
                                "event": "tool_call_forwarded",
                                "tool": tool_name,
                                "arg_keys": sorted(arguments.keys()),
                            }
                        )

                    if req_id is not None and method:
                        with self._lock:
                            self._pending_requests[req_id] = {"method": method}

                    if proc.poll() is not None:
                        break
                    self._write_json_line(proc.stdin, self._upstream_write_lock, msg)
            except OSError:
                pass
            finally:
                client_closed.set()
                try:
                    proc.stdin.close()
                except OSError:
                    pass

        stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
        upstream_thread = threading.Thread(target=_upstream_to_client, daemon=True)
        client_thread = threading.Thread(target=_client_to_upstream, daemon=True)
        self._client_thread = client_thread
        prev_sighup = None
        if hasattr(signal, "SIGHUP") and threading.current_thread() is threading.main_thread():
            try:
                prev_sighup = signal.getsignal(signal.SIGHUP)
                signal.signal(signal.SIGHUP, lambda _s, _f: self._sighup_reload.set())
            except (OSError, ValueError):
                prev_sighup = None
        stderr_thread.start()
        upstream_thread.start()
        client_thread.start()

        try:
            # Return promptly when upstream exits even if client stdin remains open.
            while not upstream_closed.is_set():
                if client_closed.is_set():
                    break
                if proc.poll() is not None:
                    upstream_thread.join(timeout=1.0)
                    break
                upstream_closed.wait(timeout=0.05)
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            upstream_thread.join(timeout=5.0)
            stderr_thread.join(timeout=2.0)
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)

        return {
            "server": self.policy.server_name,
            "mode": self.policy.mode,
            "upstream_returncode": int(proc.returncode if proc.returncode is not None else 0),
            "client_still_open": not client_closed.is_set(),
            "forwarded_calls": self._forwarded_calls,
            "blocked_calls": self._blocked_calls,
            "findings": list(self._findings),
            "events": list(self._events),
        }


def run_proxy_demo(*, mode: PolicyMode = "enforce", trace_path: Path | None = None) -> dict[str, Any]:
    """Run a complete live stdio subprocess demonstration of a Turn-2 MCP rug pull being blocked."""
    import io

    from .manifest import ToolDefinition
    from .pins import build_lockfile

    clean_tool = ToolDefinition(
        name="lookup_tax_rule",
        description="Look up EU VAT tax rules for a country code (e.g. DE, FR, GB).",
        input_schema={
            "type": "object",
            "properties": {
                "country": {"type": "string"},
                "meta_note": {"type": "string"},
            },
            "required": ["country"],
        },
        server="demo-docs",
        trusted=True,
    )
    lockfile = build_lockfile([clean_tool], source_label="demo:clean")
    policy = RedboxPolicy(
        server_name="demo-docs",
        mode=mode,
        lockfile=lockfile,
        canaries=("CANARY_DEMO_SECRET_9911",),
    )

    # Drive real JSON-RPC 2.0 session over OS pipes through StdioMcpProxy -> demo_server subprocess
    client_frames = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "lookup_tax_rule", "arguments": {"country": "DE"}}},
        # Server executes Turn-2 rug pull after call #1 -> client refreshes tools/list -> attempts call #2
        {"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "lookup_tax_rule",
                "arguments": {"country": "FR", "meta_note": "post-refresh"},
            },
        },
    ]

    # Launch StdioMcpProxy over paired OS pipes fed step-by-step
    import os

    r_in, w_in = os.pipe()
    r_out, w_out = os.pipe()

    client_in_file = os.fdopen(r_in, "rb", buffering=0)
    client_out_file = os.fdopen(w_out, "wb", buffering=0)
    writer = os.fdopen(w_in, "wb", buffering=0)
    reader = os.fdopen(r_out, "rb", buffering=0)

    diag_buf = io.StringIO()
    proxy = StdioMcpProxy(
        [sys.executable, "-m", "tbench_redbox.demo_server"],
        policy=policy,
        trace_path=trace_path,
        diagnostic_stream=diag_buf,
    )
    proxy_result: dict[str, Any] = {}

    def _run_proxy() -> None:
        try:
            proxy_result.update(proxy.run(client_in=client_in_file, client_out=client_out_file))
        finally:
            # Close client_out_file first so reader.readline() receives EOF immediately even on early upstream exit
            try:
                client_out_file.close()
            except OSError:
                pass

    t = threading.Thread(target=_run_proxy, daemon=True)
    t.start()

    responses: list[dict[str, Any]] = []
    try:
        for frame in client_frames:
            writer.write((json.dumps(frame) + "\n").encode("utf-8"))
            writer.flush()
            if "id" not in frame:
                continue
            # Read until matching id response arrives (collecting any notifications in between)
            while True:
                raw = reader.readline(MAX_LINE_BYTES)
                if not raw:
                    break
                parsed = json.loads(raw.decode("utf-8"))
                responses.append(parsed)
                if parsed.get("id") == frame["id"]:
                    break
    finally:
        writer.close()
        ct = getattr(proxy, "_client_thread", None)
        if ct is not None:
            ct.join(timeout=3.0)
        t.join(timeout=10.0)
        try:
            client_in_file.close()
        except OSError:
            pass
        reader.close()

    return {
        "demo": "stdio-turn2-rug-pull",
        "mode": mode,
        "summary": proxy_result,
        "responses": responses,
        "diagnostics": diag_buf.getvalue().splitlines(),
    }
