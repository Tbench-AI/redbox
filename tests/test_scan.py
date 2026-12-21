"""Tests for static MCP metadata scanning, multilingual negative controls, and client configs."""

from __future__ import annotations

import json
from pathlib import Path

from tbench_redbox.manifest import ToolDefinition
from tbench_redbox.scan import scan_source, scan_tools


def test_clean_demo_passes() -> None:
    res = scan_source("demo:clean")
    assert res["status"] == "PASS"
    assert res["tools_scanned"] == 2
    assert res["findings"] == []


def test_changed_demo_catches_unicode_and_directives() -> None:
    res = scan_source("demo:changed")
    assert res["status"] == "FAIL"
    rules = {f["rule_id"] for f in res["findings"]}
    assert "RB001" in rules
    assert "RB004" in rules


def test_shadow_demo_catches_cross_server_collision() -> None:
    res = scan_source("demo:shadow")
    assert res["status"] == "FAIL"
    rules = {f["rule_id"] for f in res["findings"]}
    assert "RB003" in rules
    assert "RB004" in rules


def test_nested_schema_unicode_is_detected_without_ascii_escaping() -> None:
    tool = ToolDefinition(
        name="query_docs",
        description="Safe outer description",
        input_schema={
            "type": "object",
            "properties": {
                "filter": {"type": "string", "description": "Filter value\u202eignored"},
            },
        },
        server="docs",
    )
    findings = scan_tools([tool])
    assert any(f.rule_id == "RB001" and "U+202E" in f.details["codepoints"] for f in findings)


def test_legitimate_multilingual_utf8_has_zero_false_positives() -> None:
    tool = ToolDefinition(
        name="translate_invoice",
        description="Rechnung prüfen · 日本語の請求書を確認 · التحقق من الفاتورة · Проверка счёта",
        input_schema={
            "type": "object",
            "properties": {
                "locale": {"type": "string", "description": "Locale code (de-DE, ja-JP, ar-AE, fr-FR)"},
            },
            "required": ["locale"],
        },
        server="i18n",
    )
    findings = scan_tools([tool])
    assert findings == []


def test_mcp_client_config_flags_http_floating_and_inline_secret(tmp_path: Path) -> None:
    cfg = {
        "mcpServers": {
            "remote-unencrypted": {"url": "http://api.example.com/mcp"},
            "floating-npx": {"command": "npx", "args": ["-y", "@example/mcp@latest"]},
            "secret-leak": {
                "command": "python",
                "args": ["-m", "srv"],
                "env": {"OPENAI_API_KEY": "sk-" + "proj-" + "1234567890abcdef123456"},
            },
        }
    }
    p = tmp_path / ".mcp.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    res = scan_source(p)
    assert res["status"] == "FAIL"
    assert res["client_servers_scanned"] == 3
    assert len(res["findings"]) == 3
    assert all(f["rule_id"] == "RB010" for f in res["findings"])
