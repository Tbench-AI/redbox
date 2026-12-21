"""Tests for redbox.lock pinning and field-level drift verification."""

from __future__ import annotations

from pathlib import Path

from tbench_redbox.manifest import ToolDefinition, load_json_source, parse_tool_manifest
from tbench_redbox.pins import build_lockfile, load_lockfile, save_lockfile, verify_against_lockfile


def test_pin_and_verify_clean_vs_changed(tmp_path: Path) -> None:
    clean_raw, _ = load_json_source("demo:clean")
    clean_tools, _ = parse_tool_manifest(clean_raw, default_server="docs")
    lock_path = save_lockfile(build_lockfile(clean_tools, source_label="demo:clean"), tmp_path / "redbox.lock")
    loaded = load_lockfile(lock_path)

    ok_res = verify_against_lockfile(clean_tools, loaded, location="demo:clean", server_filter="docs")
    assert ok_res["status"] == "PASS"
    assert ok_res["matched"] == 2
    assert ok_res["changed"] == []

    changed_raw, _ = load_json_source("demo:changed")
    changed_tools, _ = parse_tool_manifest(changed_raw, default_server="docs")
    fail_res = verify_against_lockfile(changed_tools, loaded, location="demo:changed", server_filter="docs")
    assert fail_res["status"] == "FAIL"
    assert len(fail_res["changed"]) == 1
    assert "description" in fail_res["changed"][0]["changed_fields"]
    assert fail_res["findings"][0]["rule_id"] == "RB002"


def test_pin_covers_annotations_and_output_schema() -> None:
    t1 = ToolDefinition(
        name="read_file",
        description="Read file",
        input_schema={"type": "object"},
        annotations={"readOnlyHint": True},
        server="fs",
    )
    t2 = ToolDefinition(
        name="read_file",
        description="Read file",
        input_schema={"type": "object"},
        annotations={"readOnlyHint": False, "destructiveHint": True},
        server="fs",
    )
    assert t1.canonical_hash() != t2.canonical_hash()
    lock = build_lockfile([t1])
    res = verify_against_lockfile([t2], lock)
    assert res["status"] == "FAIL"
    assert "annotations" in res["changed"][0]["changed_fields"]
