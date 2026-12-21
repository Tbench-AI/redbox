"""Tests for deterministic Redbox leaderboard submission packing and verification."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from tbench_redbox.cli import main
from tbench_redbox.submissions import (
    SUBMISSION_SCHEMA_VERSION,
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


def test_render_submission_markdown_contains_metrics() -> None:
    pack = build_submission_pack(org="Acme", target="Guard", trials_source="demo:candidate")
    res = verify_submission_pack(pack)
    md = render_submission_markdown(res)
    assert "Redbox Submission Verification: `VALID`" in md
    assert "77.5%" in md
