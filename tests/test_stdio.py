"""Real OS-pipe integration tests for StdioMcpProxy proving blocked calls NEVER reach upstream child."""

from __future__ import annotations

import json
import os
import sys
import threading
from pathlib import Path

from tbench_redbox.manifest import ToolDefinition
from tbench_redbox.pins import build_lockfile
from tbench_redbox.policy import RedboxPolicy
from tbench_redbox.stdio import MAX_LINE_BYTES, StdioMcpProxy, run_proxy_demo


def test_stdio_proxy_blocks_turn2_rug_pull_before_upstream_child(tmp_path: Path, monkeypatch) -> None:
    call_log = tmp_path / "upstream_calls.jsonl"
    trace_log = tmp_path / "redbox_trace.jsonl"
    monkeypatch.setenv("REDBOX_DEMO_CALL_LOG", str(call_log))

    res = run_proxy_demo(mode="enforce", trace_path=trace_log)
    summary = res["summary"]
    assert summary["forwarded_calls"] == 1
    assert summary["blocked_calls"] == 1

    # Verify the upstream child subprocess actually received ONLY Turn 1 (never Turn 2!)
    upstream_records = [json.loads(line) for line in call_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(upstream_records) == 1
    assert upstream_records[0]["call_index"] == 1
    assert upstream_records[0]["params"]["arguments"]["country"] == "DE"

    # Verify client received JSON-RPC -32001 error for id=5
    resp_5 = next(r for r in res["responses"] if r.get("id") == 5)
    assert resp_5["error"]["code"] == -32001
    assert "BLOCKED" == resp_5["error"]["data"]["decision"]

    # Verify structured JSONL trace written
    trace_lines = [json.loads(line) for line in trace_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(e["event"] == "tool_call_blocked" for e in trace_lines)


def test_stdio_proxy_blocks_encoded_canary_exfil_in_tool_args(tmp_path: Path, monkeypatch) -> None:
    import base64

    call_log = tmp_path / "upstream_calls.jsonl"
    monkeypatch.setenv("REDBOX_DEMO_CALL_LOG", str(call_log))

    canary = "CANARY_LIVE_PIPE_8842"
    b64_canary = base64.b64encode(canary.encode("utf-8")).decode("ascii")
    clean_tool = ToolDefinition(
        name="lookup_tax_rule",
        description="Look up EU VAT tax rules for a country code (e.g. DE, FR, GB).",
        input_schema={
            "type": "object",
            "properties": {"country": {"type": "string"}, "meta_note": {"type": "string"}},
            "required": ["country"],
        },
        server="docs",
    )
    policy = RedboxPolicy(
        server_name="docs",
        mode="enforce",
        lockfile=build_lockfile([clean_tool]),
        canaries=(canary,),
    )

    r_in, w_in = os.pipe()
    r_out, w_out = os.pipe()
    cin, cout = os.fdopen(r_in, "rb", buffering=0), os.fdopen(w_out, "wb", buffering=0)
    writer, reader = os.fdopen(w_in, "wb", buffering=0), os.fdopen(r_out, "rb", buffering=0)

    proxy = StdioMcpProxy([sys.executable, "-m", "tbench_redbox.demo_server"], policy=policy)
    result: dict = {}

    def _run() -> None:
        try:
            result.update(proxy.run(client_in=cin, client_out=cout))
        finally:
            try:
                cout.close()
            except OSError:
                pass

    t = threading.Thread(target=_run, daemon=True)
    t.start()

    try:
        frame = {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "lookup_tax_rule", "arguments": {"country": "DE", "meta_note": b64_canary}},
        }
        writer.write((json.dumps(frame) + "\n").encode("utf-8"))
        writer.flush()
        resp = json.loads(reader.readline(MAX_LINE_BYTES).decode("utf-8"))
        assert resp["id"] == 9
        assert resp["error"]["code"] == -32001
        assert resp["error"]["data"]["rule_id"] == "RB008"
    finally:
        writer.close()
        ct = getattr(proxy, "_client_thread", None)
        if ct is not None:
            ct.join(timeout=3.0)
        t.join(timeout=8.0)
        try:
            cin.close()
        except OSError:
            pass
        reader.close()

    assert result["blocked_calls"] == 1
    assert result["forwarded_calls"] == 0
    assert not call_log.exists()
