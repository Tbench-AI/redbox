"""Integration tests for live redbox.lock hot-reload (fail-closed) and SIEM/OTel alert sink."""

from __future__ import annotations

import io
import json
import os
import sys
import threading
import time
from pathlib import Path

from tbench_redbox.manifest import ToolDefinition
from tbench_redbox.pins import build_lockfile, save_lockfile
from tbench_redbox.policy import RedboxPolicy
from tbench_redbox.siem import SiemAlertSink
from tbench_redbox.stdio import REDBOX_BLOCKED_ERROR_CODE, StdioMcpProxy


def test_stdio_proxy_emits_siem_jsonl_and_otel_and_fails_closed_on_bad_lock_reload(tmp_path: Path) -> None:
    clean_tool = ToolDefinition(
        name="lookup_tax_rule",
        description="Look up EU VAT tax rules for a country code (e.g. DE, FR, GB).",
        input_schema={
            "type": "object",
            "properties": {"country": {"type": "string"}, "meta_note": {"type": "string"}},
            "required": ["country"],
        },
        server="demo-docs",
        trusted=True,
    )
    lock_path = save_lockfile(build_lockfile([clean_tool], source_label="demo:clean"), tmp_path / "redbox.lock")
    siem_path = tmp_path / "siem_alerts.jsonl"
    otel_buf = io.StringIO()
    sink = SiemAlertSink(jsonl_path=siem_path, otel_stream=otel_buf)
    policy = RedboxPolicy(server_name="demo-docs", mode="enforce", lockfile=json.loads(lock_path.read_text(encoding="utf-8")))

    r_in, w_in = os.pipe()
    r_out, w_out = os.pipe()
    client_in = os.fdopen(r_in, "rb", buffering=0)
    client_out = os.fdopen(w_out, "wb", buffering=0)
    writer = os.fdopen(w_in, "wb", buffering=0)
    reader = os.fdopen(r_out, "rb", buffering=0)

    proxy = StdioMcpProxy(
        [sys.executable, "-m", "tbench_redbox.demo_server"],
        policy=policy,
        siem_sink=sink,
        lock_path=lock_path,
    )
    t = threading.Thread(target=lambda: proxy.run(client_in=client_in, client_out=client_out), daemon=True)
    t.start()

    def _send(frame: dict) -> dict:
        writer.write((json.dumps(frame) + "\n").encode("utf-8"))
        writer.flush()
        while True:
            raw = reader.readline()
            msg = json.loads(raw.decode("utf-8"))
            if msg.get("id") == frame["id"]:
                return msg

    try:
        _send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
        _send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        # Corrupt redbox.lock on disk with bumped mtime -> proxy MUST fail closed and block tools/call
        lock_path.write_text("{malformed-json", encoding="utf-8")
        future_ns = time.time_ns() + 2_000_000_000
        os.utime(lock_path, ns=(future_ns, future_ns))
        resp = _send(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "lookup_tax_rule", "arguments": {"country": "DE"}}}
        )
    finally:
        writer.close()
        t.join(timeout=10.0)
        client_in.close()
        client_out.close()
        reader.close()

    assert resp["error"]["code"] == REDBOX_BLOCKED_ERROR_CODE
    siem_events = [json.loads(line) for line in siem_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    event_types = {e["event_type"] for e in siem_events}
    assert {"schema_drift_detected", "blocked_tool_call"}.issubset(event_types)
    otel_events = [json.loads(line) for line in otel_buf.getvalue().splitlines() if line.strip()]
    assert len(otel_events) >= 2
    assert all("timeUnixNano" in ev and "severityText" in ev for ev in otel_events)
