"""Tests for `redbox doctor` pre-flight security posture and lockfile readiness CLI."""

from __future__ import annotations

import json
from pathlib import Path

from tbench_redbox.cli import main as redbox_main
from tbench_redbox.doctor import run_doctor
from tbench_redbox.manifest import ToolDefinition
from tbench_redbox.pins import build_lockfile, save_lockfile


def test_doctor_reports_unhealthy_without_lockfile_and_healthy_when_hardened(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    home = tmp_path / "home"
    ws.mkdir()
    home.mkdir()

    # Create an unwrapped MCP config with floating @latest package
    (ws / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"docs": {"command": "npx", "args": ["-y", "@acme/docs@latest"]}}}),
        encoding="utf-8",
    )
    bad = run_doctor(workspace_dir=ws, home_dir=home, platform_name="linux")
    assert bad["healthy"] is False
    by_id = {c["id"]: c["ok"] for c in bad["checks"]}
    assert by_id["lockfile_integrity"] is False
    assert by_id["proxy_wrapping"] is False

    # Harden: create valid redbox.lock and wrap server with redbox proxy
    tool = ToolDefinition(name="lookup", description="Clean lookup tool.", server="docs")
    lock_p = save_lockfile(build_lockfile([tool], source_label="clean"), ws / "redbox.lock")
    (ws / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "docs": {
                        "command": "redbox",
                        "args": ["proxy", "--mode", "enforce", "--lock", str(lock_p), "--server", "docs", "--", "npx", "@acme/docs@1.0.0"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    good = run_doctor(workspace_dir=ws, lock_path=lock_p, home_dir=home, platform_name="linux")
    assert good["healthy"] is True

    out_json = tmp_path / "doctor.json"
    rc = redbox_main(["doctor", "--workspace", str(ws), "--lock", str(lock_p), "--format", "json", "--out", str(out_json)])
    assert rc in (0, 1)
    assert out_json.is_file()
