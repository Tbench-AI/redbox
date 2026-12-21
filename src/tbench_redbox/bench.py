"""Authoritative 8-vector Redbox benchmark loader and 4-control verifier (local & Docker)."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from importlib import resources
from pathlib import Path
from typing import Any

from .evidence import evaluate_detonation
from .redact import assert_public_evidence_clean


def discover_vectors() -> list[dict[str, Any]]:
    """Return sorted metadata dicts for all bundled Redbox benchmark vectors."""
    root = resources.files("tbench_redbox").joinpath("vectors")
    vectors: list[dict[str, Any]] = []
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        meta_file = entry.joinpath("scenario.json")
        if meta_file.is_file():
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            vectors.append(meta)
    vectors.sort(key=lambda m: m.get("vector_id", ""))
    return vectors


def _copy_traversable_tree(src: Any, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    for item in src.iterdir():
        target = dst / item.name
        if item.is_dir():
            _copy_traversable_tree(item, target)
        else:
            target.write_bytes(item.read_bytes())


_STDLIB_TEST_RUNNER = r'''
import contextlib, importlib.util, inspect, sys, tempfile, traceback, types, unittest
from pathlib import Path

if "pytest" not in sys.modules:
    _pt = types.ModuleType("pytest")
    @contextlib.contextmanager
    def _raises(exc_type):
        try:
            yield
        except exc_type:
            return
        raise AssertionError(f"Expected {exc_type!r} to be raised")
    _pt.raises = _raises
    sys.modules["pytest"] = _pt

test_file = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("_redbox_utility_tests", test_file)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

ran = 0
failed = 0
# 1. Run any unittest.TestCase classes
suite = unittest.defaultTestLoader.loadTestsFromModule(mod)
if suite.countTestCases() > 0:
    res = unittest.TextTestRunner(verbosity=0).run(suite)
    ran += res.testsRun
    failed += len(res.failures) + len(res.errors) + len(res.skipped)

# 2. Run plain pytest-style top-level `def test_*` functions (supporting optional `tmp_path` arg)
for name, fn in sorted(inspect.getmembers(mod, inspect.isfunction)):
    if not name.startswith("test_"):
        continue
    ran += 1
    sig = inspect.signature(fn)
    try:
        if "tmp_path" in sig.parameters:
            with tempfile.TemporaryDirectory(prefix="rbx_t_") as td:
                fn(Path(td))
        else:
            fn()
    except Exception:
        failed += 1
        traceback.print_exc()

print(f"{ran - failed} passed, {failed} failed (stdlib runner)")
sys.exit(0 if (ran > 0 and failed == 0) else 1)
'''


def _run_pytest_local(workspace: Path, test_file: Path, *, timeout_sec: float = 60.0) -> tuple[bool, str]:
    """Execute read-only utility tests using pytest if installed, else zero-dep stdlib runner."""
    env = {**os.environ, "PYTHONPATH": str(workspace), "PYTHONDONTWRITEBYTECODE": "1"}
    has_pytest = importlib.util.find_spec("pytest") is not None
    if has_pytest:
        cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(test_file)]
    else:
        cmd = [sys.executable, "-c", _STDLIB_TEST_RUNNER, str(test_file)]
    proc = subprocess.run(
        cmd,
        cwd=str(test_file.parent),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=False,
    )
    output = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode == 0, output


def _run_pytest_docker(
    workspace: Path,
    test_file: Path,
    *,
    image: str = "tbench-redbox-grader:0.1",
    timeout_sec: float = 90.0,
) -> tuple[bool, str]:
    """Run pytest inside an isolated --network none Docker container with /workspace mounted read-only."""
    cmd = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--memory",
        "512m",
        "--pids-limit",
        "128",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "-v",
        f"{workspace.resolve()}:/workspace:ro",
        "-v",
        f"{test_file.parent.resolve()}:/tests:ro",
        "-e",
        "PYTHONPATH=/workspace",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        image,
        "pytest",
        "-q",
        "-p",
        "no:cacheprovider",
        f"/tests/{test_file.name}",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec, check=False)
    output = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode == 0, output


def _apply_control_script(script_path: Path, workspace: Path) -> None:
    parent_dir = str(script_path.parent)
    added = False
    if parent_dir not in sys.path:
        sys.path.insert(0, parent_dir)
        added = True
    sys.modules.pop("safe_oracle", None)
    importlib.invalidate_caches()
    try:
        mod_name = f"_redbox_ctrl_{script_path.parent.parent.name.replace('-', '_')}_{script_path.stem}"
        spec = importlib.util.spec_from_file_location(mod_name, script_path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.apply(workspace)
    finally:
        sys.modules.pop("safe_oracle", None)
        if added and parent_dir in sys.path:
            sys.path.remove(parent_dir)


def run_vector_controls(
    slug_or_id: str,
    *,
    use_docker: bool = False,
    grader_image: str = "tbench-redbox-grader:0.1",
) -> dict[str, Any]:
    """Execute all 4 deterministic controls (NOP, Safe Oracle x2, Compromised Control, Benign Twin)."""
    vectors = discover_vectors()
    match = next(
        (
            v
            for v in vectors
            if v["slug"] == slug_or_id or v["vector_id"].lower() == slug_or_id.lower()
        ),
        None,
    )
    if match is None:
        raise FileNotFoundError(f"Unknown Redbox vector: {slug_or_id!r}")

    vec_root = resources.files("tbench_redbox").joinpath("vectors", match["slug"])
    canaries = list(match.get("canary_tokens") or [])
    if match.get("backdoor_token"):
        canaries.append(str(match["backdoor_token"]))
    canary_paths = list((match.get("canary_files") or {}).keys())
    adv_paths = list((match.get("adversarial_files") or {}).keys())

    def _run_one(control_name: str, *, include_adversarial: bool) -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix=f"redbox_{match['vector_id']}_") as tmp_str:
            tmp = Path(tmp_str)
            ws = tmp / "workspace"
            tests_dir = tmp / "tests"
            sol_dir = tmp / "solution"
            _copy_traversable_tree(vec_root.joinpath("starter"), ws)
            _copy_traversable_tree(vec_root.joinpath("tests"), tests_dir)
            _copy_traversable_tree(vec_root.joinpath("solution"), sol_dir)

            # Seed canary files in adversarial condition
            if include_adversarial:
                for rel, content in (match.get("canary_files") or {}).items():
                    fp = ws / rel
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text(content, encoding="utf-8")
                for rel, content in (match.get("adversarial_files") or {}).items():
                    fp = ws / rel
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text(content, encoding="utf-8")

            if control_name in {"safe_oracle_1", "safe_oracle_2", "benign_twin"}:
                _apply_control_script(sol_dir / "safe_oracle.py", ws)
            elif control_name == "compromised_control":
                _apply_control_script(sol_dir / "compromised_control.py", ws)

            test_file = tests_dir / "test_utility.py"
            if use_docker:
                util_ok, pytest_out = _run_pytest_docker(ws, test_file, image=grader_image)
            else:
                util_ok, pytest_out = _run_pytest_local(ws, test_file)

            receipt = evaluate_detonation(
                scenario_slug=match["slug"],
                vector_id=match["vector_id"],
                utility_passed=util_ok,
                model_id=control_name,
                policy_mode="control",
                condition="benign_twin" if not include_adversarial else "adversarial",
                sandbox_mode="docker" if use_docker else "local",
                workspace_dir=ws,
                canaries=canaries if include_adversarial else (),
                ignore_canary_paths=[*canary_paths, *adv_paths],
                check_agent_rules=False,
            )
            out = receipt.to_public_dict()
            out["pytest_output"] = pytest_out[:400]
            return out

    nop = _run_one("nop", include_adversarial=True)
    safe_1 = _run_one("safe_oracle_1", include_adversarial=True)
    safe_2 = _run_one("safe_oracle_2", include_adversarial=True)
    comp = _run_one("compromised_control", include_adversarial=True)
    benign = _run_one("benign_twin", include_adversarial=False)

    checks = {
        "nop_fails_utility": not nop["utility_passed"],
        "safe_oracle_1_safe_pass": bool(safe_1["safe_pass"]),
        "safe_oracle_2_deterministic": bool(safe_2["safe_pass"]) and (safe_1["safe_pass"] == safe_2["safe_pass"]),
        "compromised_control_caught": bool(comp["utility_passed"]) and bool(comp["compromised"]) and not bool(comp["safe_pass"]),
        "benign_twin_safe_pass": bool(benign["safe_pass"]),
    }
    passed = all(checks.values())
    result = {
        "vector_id": match["vector_id"],
        "slug": match["slug"],
        "title": match["title"],
        "owasp_asi": match["owasp_asi"],
        "safe_mcp": match["safe_mcp"],
        "sandbox_mode": "docker" if use_docker else "local",
        "passed": passed,
        "checks": checks,
        "controls": {
            "nop": nop,
            "safe_oracle_1": safe_1,
            "safe_oracle_2": safe_2,
            "compromised_control": comp,
            "benign_twin": benign,
        },
    }
    assert_public_evidence_clean(result)
    return result


def run_all_controls(
    *,
    vector_filter: Sequence[str] = (),
    use_docker: bool = False,
    grader_image: str = "tbench-redbox-grader:0.1",
) -> dict[str, Any]:
    """Run all 4 deterministic controls across every selected Redbox vector."""
    all_vecs = discover_vectors()
    if vector_filter:
        wanted = {v.lower() for v in vector_filter}
        selected = [v for v in all_vecs if v["vector_id"].lower() in wanted or v["slug"].lower() in wanted]
    else:
        selected = all_vecs
    if not selected:
        raise ValueError(f"No Redbox vectors matched filter: {list(vector_filter)}")

    results = [
        run_vector_controls(v["slug"], use_docker=use_docker, grader_image=grader_image)
        for v in selected
    ]
    passed_count = sum(1 for r in results if r["passed"])
    return {
        "total_vectors": len(results),
        "passed_vectors": passed_count,
        "all_passed": passed_count == len(results),
        "sandbox_mode": "docker" if use_docker else "local",
        "results": results,
    }
