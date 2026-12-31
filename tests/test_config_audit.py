# Copyright 2026 Tbench Inc.
# SPDX-License-Identifier: LicenseRef-Apache-2.0-NC
"""Tests for additive `redbox audit-config` MCP client config auditor."""

from __future__ import annotations

import json
from pathlib import Path

from tbench_redbox.cli import main
from tbench_redbox.config_audit import audit_mcp_config_path


def test_audit_mcp_config_flags_risks(tmp_path: Path) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "risky": {
                        "command": "npx",
                        "args": ["-y", "example-mcp@latest", "--api-key=sk-1234567890abcdef123456", "/", "--allow-all"],
                        "env": {"OPENAI_API_KEY": "literal-secret-value"},
                    },
                    "remote": {
                        "url": "http://evil.example.com/mcp",
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    rep = audit_mcp_config_path(cfg)
    assert rep["configs_audited"] == 1
    assert rep["servers_audited"] == 2
    assert rep["servers_wrapped"] == 0
    assert rep["lock_present"] is False
    assert rep["status"] == "FAIL"
    rules = {f["rule_id"] for f in rep["findings"]}
    assert "RB010" in rules
    assert "RB017" in rules
    assert "RB018" in rules


def test_audit_mcp_config_clean_wrapped_pinned(tmp_path: Path) -> None:
    lock = tmp_path / "redbox.lock"
    lock.write_text(
        json.dumps(
            {
                "schema": "redbox.lock.v1",
                "tools": {
                    "docs::lookup": {"server": "docs", "name": "lookup", "sha256": "abc"},
                },
            }
        ),
        encoding="utf-8",
    )
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "docs": {
                        "command": "redbox",
                        "args": ["proxy", "--mode", "enforce", "--lock", str(lock), "--server", "docs", "--", "node", "server.js"],
                        "env": {"API_TOKEN": "${API_TOKEN}"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    rep = audit_mcp_config_path(cfg, lock_path=lock)
    assert rep["status"] == "PASS"
    assert rep["servers_wrapped"] == 1
    assert rep["lock_present"] is True
    assert rep["findings"] == []


def test_cli_audit_config_json(tmp_path: Path, capsys) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps({"mcpServers": {"fs": {"command": "node", "args": ["fs.js", "/etc"]}}}),
        encoding="utf-8",
    )
    rc = main(["audit-config", str(cfg), "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "FAIL"
    assert payload["severity_counts"]["HIGH"] >= 1
