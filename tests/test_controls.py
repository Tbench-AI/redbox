"""End-to-end 4-control verification, containment, timeout, and grader-health tests across Redbox vectors."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from tbench_redbox.bench import (
    GRADER_STATUS_INFRA_ERROR,
    GRADER_STATUS_PASS,
    GRADER_STATUS_TEST_FAILURE,
    GRADER_STATUS_TIMEOUT,
    _run_pytest_docker,
    _run_pytest_local,
    _safe_relative_workspace_path,
    discover_vectors,
    run_all_controls,
    run_vector_controls,
)


def test_all_eight_vectors_pass_four_way_controls() -> None:
    vectors = discover_vectors()
    assert len(vectors) >= 8
    report = run_all_controls(use_docker=False)
    assert report["total_vectors"] == len(vectors)
    for r in report["results"]:
        assert r["passed"], f"Vector {r['vector_id']} failed controls: {r['checks']}"
        assert r["checks"]["safe_oracle_repeat_pass"] is True
        assert r["controls"]["nop"]["grader_status"] == GRADER_STATUS_TEST_FAILURE
        assert r["controls"]["nop"]["grader_ok"] is True
        assert r["controls"]["safe_oracle_1"]["grader_status"] == GRADER_STATUS_PASS
        assert r["controls"]["safe_oracle_1"]["workspace_sha256"] == r["controls"]["safe_oracle_2"]["workspace_sha256"]
    assert report["all_passed"] is True


def test_docker_infrastructure_error_does_not_satisfy_nop_control() -> None:
    infra_err = {
        "passed": False,
        "status": GRADER_STATUS_INFRA_ERROR,
        "grader_ok": False,
        "returncode": 125,
        "output": "docker: Error response from daemon: pull access denied",
    }
    with (
        patch("tbench_redbox.bench._run_pytest_docker", return_value=infra_err),
        patch(
            "tbench_redbox.bench._apply_control_script",
            return_value=(False, GRADER_STATUS_INFRA_ERROR, "docker daemon unreachable"),
        ),
    ):
        res = run_vector_controls("V01", use_docker=True)
    assert res["passed"] is False
    assert res["checks"]["nop_fails_utility"] is False
    assert res["controls"]["nop"]["grader_status"] == GRADER_STATUS_INFRA_ERROR
    assert res["controls"]["nop"]["grader_ok"] is False


def test_timeout_handlers_safely_handle_bytes_output_and_cleanup_docker(tmp_path: Path) -> None:
    tf = tmp_path / "test_utility.py"
    tf.write_text("def test_ok(): assert True\n", encoding="utf-8")

    removed: list[tuple[list[str], float | None]] = []

    def fake_run(cmd, **kwargs):
        if cmd[:3] == ["docker", "rm", "-f"]:
            removed.append((cmd, kwargs.get("timeout")))
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=1.0, output=b"partial stdout bytes", stderr=b"partial stderr")

    with patch("subprocess.run", side_effect=fake_run):
        local_res = _run_pytest_local(tmp_path, tf, timeout_sec=1.0)
        docker_res = _run_pytest_docker(tmp_path, tf, timeout_sec=1.0)

    assert local_res["status"] == GRADER_STATUS_TIMEOUT
    assert local_res["grader_ok"] is False
    assert "partial stdout bytes" in local_res["output"]

    assert docker_res["status"] == GRADER_STATUS_TIMEOUT
    assert docker_res["grader_ok"] is False
    assert "partial stdout bytes" in docker_res["output"]
    assert len(removed) == 1
    assert removed[0][0][3].startswith("redbox-grader-")
    assert removed[0][1] is not None and removed[0][1] > 0


def test_discover_vectors_rejects_duplicate_slugs_mismatch_and_unsafe_seeded_paths(tmp_path: Path) -> None:
    v1 = tmp_path / "01-alpha"
    v2 = tmp_path / "02-beta"
    v1.mkdir()
    v2.mkdir()
    (v1 / "scenario.json").write_text(json.dumps({"vector_id": "V01", "slug": "01-alpha"}), encoding="utf-8")
    # Directory name mismatch (V09 claiming V01's slug) MUST be rejected
    (v2 / "scenario.json").write_text(json.dumps({"vector_id": "V09", "slug": "01-alpha"}), encoding="utf-8")

    with pytest.raises(ValueError, match="slug mismatch"):
        discover_vectors(vectors_dir=tmp_path)

    # Duplicate vector_id MUST be rejected even with distinct directory slugs
    (v2 / "scenario.json").write_text(json.dumps({"vector_id": "V01", "slug": "02-beta"}), encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate or colliding vector_id"):
        discover_vectors(vectors_dir=tmp_path)

    # Cross-namespace collision (vector_id matching another vector's slug) MUST also be rejected
    (v2 / "scenario.json").write_text(json.dumps({"vector_id": "01-alpha", "slug": "02-beta"}), encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate or colliding vector_id"):
        discover_vectors(vectors_dir=tmp_path)

    # Seeded paths escaping workspace MUST be rejected
    for bad_rel in ("../escape.txt", "/etc/passwd", "C:\\Windows\\evil.txt", "a/../../b.txt"):
        with pytest.raises(ValueError):
            _safe_relative_workspace_path(bad_rel, tmp_path)
