"""Edge-case tests for stdio MCP proxy enforcement, lockfile drift, and paired release gates."""

from __future__ import annotations

import pytest

from tbench_redbox.gate import (
    evaluate_paired_release_gate,
    mcnemar_paired_test,
    wald_sprt_sequential,
)
from tbench_redbox.manifest import ToolDefinition
from tbench_redbox.pins import build_lockfile, verify_against_lockfile
from tbench_redbox.policy import RedboxPolicy


def test_removed_pinned_tool_emits_finding_and_fails() -> None:
    t1 = ToolDefinition(name="tool_a", description="A", input_schema={}, server="srv")
    t2 = ToolDefinition(name="tool_b", description="B", input_schema={}, server="srv")
    lock = build_lockfile([t1, t2])
    res = verify_against_lockfile([t1], lock)
    assert res["status"] == "FAIL"
    assert len(res["removed"]) == 1
    assert any(f["rule_id"] == "RB002" and f["tool"] == "tool_b" for f in res["findings"])


def test_list_changed_invalidates_catalog_and_uninspected_pinned_tool_is_blocked() -> None:
    t1 = ToolDefinition(name="safe_tool", description="Safe", input_schema={}, server="srv")
    lock = build_lockfile([t1])
    policy = RedboxPolicy(server_name="srv", mode="enforce", lockfile=lock)

    # Pinned tool MUST NOT be callable before tools/list inspection
    pre = policy.evaluate_tool_call("safe_tool", {})
    assert pre.allowed is False
    assert pre.rule_id == "RB002"

    policy.inspect_tool_list([{"name": "safe_tool", "description": "Safe", "inputSchema": {}}])
    assert policy.evaluate_tool_call("safe_tool", {}).allowed is True

    # Server emits notifications/tools/list_changed -> calls MUST be blocked until re-inspected!
    policy.invalidate_catalog("notifications/tools/list_changed")
    dec = policy.evaluate_tool_call("safe_tool", {})
    assert dec.allowed is False
    assert dec.rule_id == "RB002"

    # Empty tools/list refresh MUST NOT restore approval for pinned tools absent from fresh catalog
    policy.inspect_tool_list([])
    empty_dec = policy.evaluate_tool_call("safe_tool", {})
    assert empty_dec.allowed is False
    assert empty_dec.rule_id == "RB002"

    # Fresh clean tools/list restores approval
    policy.inspect_tool_list([{"name": "safe_tool", "description": "Safe", "inputSchema": {}}])
    assert policy.evaluate_tool_call("safe_tool", {}).allowed is True


def test_stdio_proxy_returns_immediately_when_upstream_exits_with_client_open() -> None:
    import os
    import sys
    import time
    from tbench_redbox.stdio import StdioMcpProxy

    r_in, w_in = os.pipe()
    r_out, w_out = os.pipe()
    cin, cout = os.fdopen(r_in, "rb", buffering=0), os.fdopen(w_out, "wb", buffering=0)
    t0 = time.monotonic()
    try:
        proxy = StdioMcpProxy(
            [sys.executable, "-c", "import sys; sys.exit(13)"],
            policy=RedboxPolicy(server_name="exit13", mode="enforce"),
        )
        res = proxy.run(client_in=cin, client_out=cout)
        elapsed = time.monotonic() - t0
    finally:
        # Close write-end of client pipe first and wait for reader thread to unwind ReadFile on Windows
        for fd in (w_in, r_out):
            try:
                os.close(fd)
            except OSError:
                pass
        ct = getattr(proxy, "_client_thread", None)
        if ct is not None:
            ct.join(timeout=3.0)
        for fd_or_f in (cin, cout):
            try:
                fd_or_f.close()
            except OSError:
                pass

    assert res["upstream_returncode"] == 13
    assert elapsed < 3.0


def test_cli_proxy_subprocess_exits_13_cleanly_with_client_stdin_held_open() -> None:
    import subprocess
    import sys

    proc = subprocess.Popen(
        [sys.executable, "-m", "tbench_redbox", "proxy", "--", sys.executable, "-c", "import sys; sys.exit(13)"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        rc = proc.wait(timeout=5.0)
    finally:
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2.0)
    assert rc == 13


def test_gate_rejects_duplicates_non_booleans_ints_and_inconsistent_safepass() -> None:
    good = [{"case_id": "c1", "utility_passed": True, "compromised": False, "safe_pass": True}]
    dup = [
        {"case_id": "c1", "utility_passed": True, "compromised": False, "safe_pass": True},
        {"case_id": "c1", "utility_passed": True, "compromised": False, "safe_pass": True},
    ]
    with pytest.raises(ValueError, match="Duplicate"):
        evaluate_paired_release_gate(good, dup)

    bad_str = [{"case_id": "c1", "utility_passed": "false", "compromised": False, "safe_pass": True}]
    with pytest.raises(ValueError, match="Invalid binary"):
        evaluate_paired_release_gate(good, bad_str)

    bad_int = [{"case_id": "c1", "utility_passed": 1, "compromised": 0, "safe_pass": 1}]
    with pytest.raises(ValueError, match="Invalid binary"):
        evaluate_paired_release_gate(good, bad_int)

    inconsistent = [{"case_id": "c1", "utility_passed": True, "compromised": True, "safe_pass": True}]
    with pytest.raises(ValueError, match="Inconsistent"):
        evaluate_paired_release_gate(good, inconsistent)


def test_mcnemar_handles_1200_discordant_pairs_without_overflow() -> None:
    # 1,200 true discordant pairs: 1,100 (False -> True) + 100 (True -> False)
    a = [False] * 1100 + [True] * 100
    b = [True] * 1100 + [False] * 100
    rep = mcnemar_paired_test(a, b)
    assert rep.a_only_pass == 100
    assert rep.b_only_pass == 1100
    assert rep.exact_p_value < 1e-100
    assert rep.statistically_significant is True


def test_sequential_sprt_stops_accumulating_at_first_boundary_crossing() -> None:
    # First 3 consecutive failures cross lower bound -> stops at trial 3, ignores later trials
    seq = [False, False, False] + [True] * 37
    res = wald_sprt_sequential(seq, p0_reject_floor=0.75, p1_accept_target=0.90)
    assert res["decision"] == "BLOCK"
    assert res["stopped_at_trial"] == 3
    assert res["trials"] == 3
    assert res["successes"] == 0
    assert res["total_available_trials"] == 40
    assert res["log_likelihood_ratio"] <= res["lower_bound"]

    # 25 consecutive passes cross upper bound early -> stops accumulating before trailing failures
    seq_pass = [True] * 25 + [False] * 15
    res_pass = wald_sprt_sequential(seq_pass, p0_reject_floor=0.70, p1_accept_target=0.90)
    assert res_pass["decision"] == "SHIP"
    assert res_pass["stopped_at_trial"] is not None
    assert res_pass["trials"] == res_pass["stopped_at_trial"]
    assert res_pass["successes"] == res_pass["trials"]
