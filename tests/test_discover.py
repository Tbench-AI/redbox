"""Tests for cross-platform MCP config auto-discovery (`redbox scan --auto`, `redbox init`)."""

from __future__ import annotations

import json
from pathlib import Path

from tbench_redbox.discover import (
    candidate_client_paths,
    discover_mcp_configs,
    plan_or_apply_init,
    scan_discovered_configs,
)


def _seed_os_configs(tmp_path: Path, platform_name: str) -> tuple[Path, dict[str, str], Path]:
    home = tmp_path / platform_name / "home"
    ws = tmp_path / platform_name / "workspace"
    home.mkdir(parents=True, exist_ok=True)
    ws.mkdir(parents=True, exist_ok=True)

    env: dict[str, str] = {}
    if platform_name == "win32":
        appdata = home / "AppData" / "Roaming"
        env["APPDATA"] = str(appdata)
    elif platform_name == "linux":
        env["XDG_CONFIG_HOME"] = str(home / ".config")

    sample_mcp = {
        "mcpServers": {
            "docs": {"command": "npx", "args": ["-y", "@acme/docs-mcp@latest"], "env": {"API_KEY": "sk-live-hardcoded-123"}},
            "remote": {"url": "http://mcp.insecure.example/sse"},
        }
    }
    zed_cfg = {
        "context_servers": {
            "local-fs": {"command": {"path": "uvx", "args": ["mcp-fs@1.2.0"]}},
        }
    }
    vscode_cfg = {
        "servers": {
            "github": {"command": "npx", "args": ["@github/mcp-server@1.0.0"]},
        }
    }

    for cand in candidate_client_paths(platform_name=platform_name, home_dir=home, env=env, workspace_dir=ws):
        cand.path.parent.mkdir(parents=True, exist_ok=True)
        if cand.client == "zed":
            cand.path.write_text(json.dumps(zed_cfg, indent=2), encoding="utf-8")
        elif cand.client == "vscode":
            cand.path.write_text(json.dumps(vscode_cfg, indent=2), encoding="utf-8")
        else:
            cand.path.write_text(json.dumps(sample_mcp, indent=2), encoding="utf-8")

    return home, env, ws


def test_auto_discovery_covers_all_clients_across_linux_macos_windows(tmp_path: Path) -> None:
    expected_clients = {"cursor", "claude-desktop", "vscode", "windsurf", "cline", "zed"}
    for plat in ("linux", "darwin", "win32"):
        home, env, ws = _seed_os_configs(tmp_path, plat)
        discovered = discover_mcp_configs(platform_name=plat, home_dir=home, env=env, workspace_dir=ws)
        found_clients = {d.client for d in discovered}
        assert expected_clients.issubset(found_clients), f"{plat} missing {expected_clients - found_clients}"

        scan_res = scan_discovered_configs(discovered)
        assert scan_res["configs_discovered"] == len(discovered)
        assert scan_res["client_servers_scanned"] >= 6
        assert any(f["rule_id"] == "RB010" for f in scan_res["findings"])


def test_init_dry_run_is_readonly_and_write_creates_atomic_bak_and_is_idempotent(tmp_path: Path) -> None:
    home, env, ws = _seed_os_configs(tmp_path, "linux")
    configs = discover_mcp_configs(
        platform_name="linux",
        home_dir=home,
        env=env,
        workspace_dir=ws,
        clients=["cursor", "zed"],
    )
    assert len(configs) >= 2
    before_texts = {c.path: c.path.read_text(encoding="utf-8") for c in configs}

    # Dry-run MUST NOT mutate any file or create .bak
    dry = plan_or_apply_init(configs, lock_path="redbox.lock", write=False)
    assert dry["write_mode"] is False
    assert dry["wrapped_total"] >= 2
    for c in configs:
        assert c.path.read_text(encoding="utf-8") == before_texts[c.path]
        assert not Path(f"{c.path}.bak").exists()

    # Apply with --write MUST create *.bak and wrap stdio servers while leaving remote URL untouched
    applied = plan_or_apply_init(configs, lock_path="redbox.lock", write=True)
    assert applied["write_mode"] is True
    assert applied["wrapped_total"] >= 2
    for p in applied["plans"]:
        if p["wrapped_servers"]:
            bak = Path(p["backup_path"])
            assert bak.is_file()
            assert bak.read_text(encoding="utf-8") == before_texts[Path(p["path"])]
            updated = json.loads(Path(p["path"]).read_text(encoding="utf-8"))
            if p["client"] == "cursor":
                docs = updated["mcpServers"]["docs"]
                assert docs["command"] == "redbox"
                assert docs["args"][:7] == ["proxy", "--mode", "enforce", "--lock", "redbox.lock", "--server", "docs"]
                assert docs["args"][7] == "--"
                assert docs["args"][8] == "npx"
                # Remote URL entry left unwrapped
                assert "url" in updated["mcpServers"]["remote"]
            elif p["client"] == "zed":
                fs_cmd = updated["context_servers"]["local-fs"]["command"]
                assert fs_cmd["path"] == "redbox"
                assert "--lock" in fs_cmd["args"]

    # Re-running init MUST be idempotent (0 newly wrapped servers)
    second = plan_or_apply_init(configs, lock_path="redbox.lock", write=True)
    assert second["wrapped_total"] == 0
