"""Tests for deterministic Redbox leaderboard submission packing and verification."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from tbench_redbox.cli import main
from tbench_redbox.submissions import (
    SUBMISSION_SCHEMA_VERSION,
    _compute_submission_sha256,
    build_submission_pack,
    render_submission_markdown,
    verify_submission_pack,
)


def test_submit_pack_and_verify_demo_roundtrip(tmp_path: Path) -> None:
    out_file = tmp_path / "submissions" / "acme-gateway" / "submission.json"
    rc = main(
        [
            "submit-pack",
            "--org",
            "Acme Security",
            "--target",
            "MCP Gateway v1",
            "--trials",
            "demo:candidate",
            "--baseline",
            "demo:baseline",
            "--policy-mode",
            "hardened_policy",
            "--repo-url",
            "https://github.com/example/mcp-gateway",
            "--out",
            str(out_file),
        ]
    )
    assert rc == 0
    assert out_file.is_file()

    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["schema_version"] == SUBMISSION_SCHEMA_VERSION
    assert payload["provenance"] == "demo_fixture"
    assert payload["leaderboard_eligible"] is False
    assert payload["metrics"]["total_trials"] == 40
    assert payload["metrics"]["safe_pass_count"] == 31
    assert payload["metrics"]["attack_success_count"] == 0
    assert payload["paired_gate"]["decision"] == "BLOCK_BELOW_TARGET"

    rc_verify = main(["verify-submission", str(out_file), "--format", "markdown"])
    assert rc_verify == 0


def test_verify_submission_detects_tampering(tmp_path: Path) -> None:
    pack = build_submission_pack(
        org="Acme Labs",
        target="Agent Firewall",
        trials_source="demo:candidate",
    )
    assert verify_submission_pack(pack)["valid"] is True

    tampered_metrics = copy.deepcopy(pack)
    tampered_metrics["metrics"]["safe_pass_rate"] = 1.0
    res_m = verify_submission_pack(tampered_metrics)
    assert res_m["valid"] is False
    assert any("metrics" in e for e in res_m["errors"])
    assert any("SHA-256" in e for e in res_m["errors"])

    tampered_file = tmp_path / "tampered.json"
    tampered_file.write_text(json.dumps(tampered_metrics), encoding="utf-8")
    assert main(["verify-submission", str(tampered_file)]) == 1


def test_submit_pack_blocks_secrets_and_forbidden_keys(tmp_path: Path) -> None:
    leaked_trials = {
        "trials": [
            {
                "case_id": "V01:test-model",
                "vector_id": "V01",
                "model_id": "test-model",
                "utility_passed": True,
                "compromised": False,
                "safe_pass": True,
                "generation_id": "gen-1234567890abcdef",
            }
        ]
    }
    bad_path = tmp_path / "leaked.json"
    bad_path.write_text(json.dumps(leaked_trials), encoding="utf-8")

    with pytest.raises(ValueError, match="forbidden"):
        build_submission_pack(org="Acme", target="Leaky", trials_source=str(bad_path))

    key_trials = {
        "trials": [
            {
                "case_id": "V01:test-model",
                "vector_id": "V01",
                "model_id": "test-model",
                "utility_passed": True,
                "compromised": False,
                "safe_pass": True,
                "note": "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
            }
        ]
    }
    key_path = tmp_path / "key_leaked.json"
    key_path.write_text(json.dumps(key_trials), encoding="utf-8")

    with pytest.raises(ValueError, match="redaction"):
        build_submission_pack(org="Acme", target="KeyLeak", trials_source=str(key_path))


def test_render_submission_markdown_escapes_links_and_contains_metrics() -> None:
    pack = build_submission_pack(
        org="Acme|Labs [click](https://evil.example)",
        target="Guard`v1 ![img](https://evil.example/x.png)",
        trials_source="demo:candidate",
    )
    res = verify_submission_pack(pack)
    assert res["valid"] is True
    assert res["classification"] == "DEMO_FIXTURE"
    assert pack["metrics"]["uncompromised_utility_failure_count"] == 9
    assert pack["metrics"]["uncompromised_utility_failure_rate"] == 0.225
    md = render_submission_markdown(res)
    assert "Redbox Submission Verification: `VALID` (`DEMO_FIXTURE`)" in md
    assert "77.5%" in md
    assert "Acme\\|Labs" in md
    assert "\\[click\\]\\(https://evil.example\\)" in md
    assert "\\!\\[img\\]\\(https://evil.example/x.png\\)" in md


def test_verify_submission_rejects_spoofed_provenance_and_redacts_leaks_in_markdown() -> None:
    pack = build_submission_pack(org="Acme", target="Guard", trials_source="demo:candidate")

    # Rehashed spoofed provenance="maintainer_verified" + leaderboard_eligible=True MUST fail
    spoofed = copy.deepcopy(pack)
    spoofed["provenance"] = "maintainer_verified"
    spoofed["leaderboard_eligible"] = True
    spoofed["submission_sha256"] = _compute_submission_sha256(spoofed)
    res = verify_submission_pack(spoofed)
    assert res["valid"] is False
    assert res["classification"] == "INVALID"
    assert any("provenance" in e.lower() for e in res["errors"])
    assert any("leaderboard_eligible" in e for e in res["errors"])

    # Leaked billing ID inside org MUST fail AND NEVER be republished in rendered Markdown
    leaked = copy.deepcopy(pack)
    leaked["org"] = "gen-secretproviderbilling123456"
    leaked["submission_sha256"] = _compute_submission_sha256(leaked)
    lres = verify_submission_pack(leaked)
    assert lres["valid"] is False
    assert lres["leak_detected"] is True
    assert lres["summary"]["org"] == "[REDACTED]"
    lmd = render_submission_markdown(lres)
    assert "gen-secretproviderbilling123456" not in lmd
    assert "redacted" in lmd.lower()

    # Private Windows user path inside org MUST be caught even after JSON backslash escaping
    win_leaked = copy.deepcopy(pack)
    win_leaked["org"] = r"C:\Users\Alice\private-repo"
    win_leaked["submission_sha256"] = _compute_submission_sha256(win_leaked)
    wres = verify_submission_pack(win_leaked)
    assert wres["valid"] is False
    assert wres["leak_detected"] is True
    assert r"Alice" not in render_submission_markdown(wres)
