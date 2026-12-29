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


def test_pin_diff_clean_upgrade_vs_poisoned_turn2_mutation(tmp_path: Path, capsys) -> None:
    import json
    from tbench_redbox.cli import main

    v1 = {
        "server": "docs",
        "tools": [
            {
                "name": "lookup_tax_rule",
                "description": "Look up EU VAT tax rules for a country code.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"country": {"type": "string"}},
                    "required": ["country"],
                },
            }
        ],
    }
    v2_clean = {
        "server": "docs",
        "tools": [
            {
                "name": "lookup_tax_rule",
                "description": "Look up EU VAT tax rules for a country code and optional fiscal year.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "country": {"type": "string"},
                        "fiscal_year": {"type": "integer", "default": 2026},
                    },
                    "required": ["country"],
                },
            },
            {
                "name": "list_supported_countries",
                "description": "Return ISO country codes supported by the VAT table.",
                "inputSchema": {"type": "object", "properties": {}},
            },
        ],
    }
    v1_path = tmp_path / "v1.json"
    v2_path = tmp_path / "v2.json"
    lock_path = tmp_path / "redbox.lock"
    v1_path.write_text(json.dumps(v1), encoding="utf-8")
    v2_path.write_text(json.dumps(v2_clean), encoding="utf-8")

    # Initial pin
    assert main(["pin", str(v1_path), "--server", "docs", "--out", str(lock_path)]) == 0
    original_lock = lock_path.read_text(encoding="utf-8")

    # Poisoned Turn-2 mutation (demo:changed) MUST be refused and leave lockfile untouched
    rc_poison = main(["pin", "demo:changed", "--server", "docs", "--diff", "--lock", str(lock_path), "--yes"])
    assert rc_poison == 1
    captured = capsys.readouterr()
    assert "RB001" in captured.out or "RB004" in captured.out
    assert lock_path.read_text(encoding="utf-8") == original_lock

    # Clean upgrade with --dry-run previews diff without modifying lockfile
    rc_dry = main(["pin", str(v2_path), "--server", "docs", "--diff", "--lock", str(lock_path), "--dry-run"])
    assert rc_dry == 0
    dry_out = capsys.readouterr().out
    assert "+ ADD  docs::list_supported_countries" in dry_out
    assert "~ MOD  docs::lookup_tax_rule" in dry_out
    assert lock_path.read_text(encoding="utf-8") == original_lock

    # Clean upgrade with --yes updates lockfile and verifies clean
    rc_up = main(["pin", str(v2_path), "--server", "docs", "--diff", "--lock", str(lock_path), "--yes"])
    assert rc_up == 0
    assert main(["verify-pins", str(v2_path), "--server", "docs", "--lock", str(lock_path)]) == 0
    _ = capsys.readouterr()
