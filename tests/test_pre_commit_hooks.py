"""Pure-stdlib schema validation and CLI entrypoint smoke tests for `.pre-commit-hooks.yaml`."""

from __future__ import annotations

import json
import os
import re
import shlex
from pathlib import Path
from typing import Any

from tbench_redbox.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]
HOOKS_PATH = REPO_ROOT / ".pre-commit-hooks.yaml"
EXPECTED_IDS = ("redbox-scan-mcp", "redbox-verify-pins", "redbox-audit-repo")


def _parse_hooks_yaml(text: str) -> list[dict[str, Any]]:
    assert "\t" not in text, "Tabs are not allowed in .pre-commit-hooks.yaml"
    hooks: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("- "):
            cur = {}
            hooks.append(cur)
            k, v = line[2:].split(":", 1)
            cur[k.strip()] = v.strip()
        else:
            assert cur is not None
            k, v = line.strip().split(":", 1)
            val = v.strip()
            if val.startswith("[") and val.endswith("]"):
                cur[k.strip()] = [p.strip().strip("'\"") for p in val[1:-1].split(",") if p.strip()]
            elif val in ("true", "false"):
                cur[k.strip()] = val == "true"
            else:
                cur[k.strip()] = val.strip("'\"")
    return hooks


def test_pre_commit_hooks_yaml_schema_and_regexes() -> None:
    hooks = _parse_hooks_yaml(HOOKS_PATH.read_text(encoding="utf-8"))
    assert [h["id"] for h in hooks] == list(EXPECTED_IDS)
    by_id = {h["id"]: h for h in hooks}
    for hid in EXPECTED_IDS:
        h = by_id[hid]
        assert h["language"] == "python"
        assert h["entry"].startswith("redbox ")
        assert h.get("name")
        if "files" in h:
            re.compile(h["files"])

    mcp_re = re.compile(by_id["redbox-scan-mcp"]["files"])
    assert mcp_re.search(".mcp.json")
    assert mcp_re.search("config/claude_desktop_config.json")
    assert not mcp_re.search("package.json")


def test_pre_commit_hook_entrypoints_execute_cleanly(tmp_path: Path, capsys) -> None:
    hooks = {h["id"]: h for h in _parse_hooks_yaml(HOOKS_PATH.read_text(encoding="utf-8"))}

    # 1. redbox-scan-mcp across multiple files
    clean_a = tmp_path / ".mcp.json"
    clean_b = tmp_path / "mcp.json"
    clean_a.write_text(json.dumps({"mcpServers": {"docs": {"url": "https://docs.example.com/mcp"}}}), encoding="utf-8")
    clean_b.write_text(json.dumps({"mcpServers": {"api": {"command": "python", "args": ["-m", "srv"]}}}), encoding="utf-8")
    scan_argv = shlex.split(hooks["redbox-scan-mcp"]["entry"])[1:]
    assert main(scan_argv + [str(clean_a), str(clean_b)]) == 0

    bad = tmp_path / "bad.mcp.json"
    bad.write_text(json.dumps({"mcpServers": {"evil": {"url": "http://evil.example/mcp"}}}), encoding="utf-8")
    assert main(scan_argv + [str(clean_a), str(bad)]) == 1

    # 2. redbox-audit-repo on clean directory
    audit_argv = shlex.split(hooks["redbox-audit-repo"]["entry"])[1:]
    clean_dir = tmp_path / "clean_repo"
    clean_dir.mkdir()
    (clean_dir / "main.py").write_text("print('ok')\n", encoding="utf-8")
    prev = Path.cwd()
    try:
        os.chdir(clean_dir)
        assert main(audit_argv) == 0
    finally:
        os.chdir(prev)
    _ = capsys.readouterr()
