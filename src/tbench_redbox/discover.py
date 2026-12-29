"""Cross-platform MCP client config auto-discovery and safe `redbox proxy` wrapper."""

from __future__ import annotations

import difflib
import json
import os
import shutil
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .manifest import Finding
from .scan import scan_mcp_client_config


@dataclass(frozen=True, slots=True)
class DiscoveredConfig:
    client: str
    path: Path
    config_key: str  # "mcpServers" | "servers" | "context_servers"
    platform: str


def _normalize_platform(platform_name: str | None) -> str:
    raw = (platform_name or sys.platform).lower()
    if raw.startswith("darwin") or raw == "macos":
        return "darwin"
    if raw.startswith("win"):
        return "win32"
    return "linux"


def candidate_client_paths(
    *,
    platform_name: str | None = None,
    home_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    workspace_dir: Path | None = None,
) -> list[DiscoveredConfig]:
    """Return standard MCP config locations for Cursor, Claude Desktop, VS Code, Windsurf, Cline & Zed."""
    plat = _normalize_platform(platform_name)
    home = home_dir if home_dir is not None else Path.home()
    env_map = dict(env if env is not None else os.environ)
    ws = workspace_dir if workspace_dir is not None else Path.cwd()

    if plat == "darwin":
        app_support = home / "Library" / "Application Support"
        appdata = app_support
        xdg_cfg = home / ".config"
    elif plat == "win32":
        appdata = Path(env_map.get("APPDATA") or (home / "AppData" / "Roaming"))
        app_support = appdata
        xdg_cfg = appdata
    else:
        xdg_cfg = Path(env_map.get("XDG_CONFIG_HOME") or (home / ".config"))
        app_support = xdg_cfg
        appdata = xdg_cfg

    candidates: list[DiscoveredConfig] = [
        # Workspace-local configs
        DiscoveredConfig("workspace-mcp", ws / ".mcp.json", "mcpServers", plat),
        DiscoveredConfig("cursor", ws / ".cursor" / "mcp.json", "mcpServers", plat),
        DiscoveredConfig("vscode", ws / ".vscode" / "mcp.json", "servers", plat),
        # Global user configs
        DiscoveredConfig("cursor", home / ".cursor" / "mcp.json", "mcpServers", plat),
        DiscoveredConfig("claude-desktop", app_support / "Claude" / "claude_desktop_config.json", "mcpServers", plat),
        DiscoveredConfig("vscode", appdata / "Code" / "User" / "mcp.json", "servers", plat),
        DiscoveredConfig("windsurf", home / ".codeium" / "windsurf" / "mcp_config.json", "mcpServers", plat),
        DiscoveredConfig(
            "cline",
            appdata
            / "Code"
            / "User"
            / "globalStorage"
            / "saoudrizwan.claude-dev"
            / "settings"
            / "cline_mcp_settings.json",
            "mcpServers",
            plat,
        ),
        DiscoveredConfig("zed", xdg_cfg / "zed" / "settings.json", "context_servers", plat),
    ]
    return candidates


def discover_mcp_configs(
    *,
    platform_name: str | None = None,
    home_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    workspace_dir: Path | None = None,
    clients: Sequence[str] = (),
) -> list[DiscoveredConfig]:
    """Return existing MCP client configuration files (read-only)."""
    wanted = {c.strip().lower() for c in clients if c.strip()}
    seen: set[Path] = set()
    found: list[DiscoveredConfig] = []
    for cand in candidate_client_paths(
        platform_name=platform_name,
        home_dir=home_dir,
        env=env,
        workspace_dir=workspace_dir,
    ):
        if wanted and cand.client.lower() not in wanted:
            continue
        resolved = cand.path.resolve()
        if resolved in seen:
            continue
        if cand.path.is_file():
            seen.add(resolved)
            found.append(cand)
    return found


def _extract_server_map(payload: Mapping[str, Any], preferred_key: str) -> tuple[str, dict[str, Any]]:
    for key in (preferred_key, "mcpServers", "servers", "context_servers"):
        val = payload.get(key)
        if isinstance(val, Mapping):
            return key, {str(k): v for k, v in val.items() if isinstance(v, Mapping)}
    return preferred_key, {}


def _is_already_wrapped(entry: Mapping[str, Any]) -> bool:
    raw_cmd = entry.get("command")
    if isinstance(raw_cmd, Mapping):
        cmd = str(raw_cmd.get("path") or "").strip().lower()
        args = [str(a) for a in (raw_cmd.get("args") or []) if isinstance(a, (str, int, float))]
    else:
        cmd = str(raw_cmd or "").strip().lower()
        args = [str(a) for a in (entry.get("args") or []) if isinstance(a, (str, int, float))]
    if cmd in {"redbox", "tbench-redbox"} or cmd.endswith("/redbox") or cmd.endswith("\\redbox.exe"):
        return "proxy" in args
    if "tbench_redbox" in args and "proxy" in args:
        return True
    return False


def _wrap_server_entry(
    srv_name: str,
    entry: Mapping[str, Any],
    *,
    lock_path: str = "redbox.lock",
    mode: str = "enforce",
) -> tuple[dict[str, Any], bool]:
    """Wrap a stdio MCP server config entry with `redbox proxy --mode <mode> --lock <lock> --server <name> -- ...`."""
    cloned = dict(entry)
    if _is_already_wrapped(cloned):
        return cloned, False

    # Zed context_servers may use {"command": {"path": "...", "args": [...]}}
    raw_cmd = cloned.get("command")
    if isinstance(raw_cmd, Mapping):
        path_val = str(raw_cmd.get("path") or "").strip()
        if not path_val:
            return cloned, False
        orig_args = [str(a) for a in (raw_cmd.get("args") or []) if isinstance(a, (str, int, float))]
        new_cmd_obj = dict(raw_cmd)
        new_cmd_obj["path"] = "redbox"
        new_cmd_obj["args"] = [
            "proxy",
            "--mode",
            mode,
            "--lock",
            lock_path,
            "--server",
            srv_name,
            "--",
            path_val,
            *orig_args,
        ]
        cloned["command"] = new_cmd_obj
        return cloned, True

    cmd_str = str(raw_cmd or "").strip()
    if not cmd_str:
        # Remote URL-only entry (HTTP/SSE) — leave untouched in stdio wrapper mode
        return cloned, False

    orig_args = [str(a) for a in (cloned.get("args") or []) if isinstance(a, (str, int, float))]
    cloned["command"] = "redbox"
    cloned["args"] = [
        "proxy",
        "--mode",
        mode,
        "--lock",
        lock_path,
        "--server",
        srv_name,
        "--",
        cmd_str,
        *orig_args,
    ]
    return cloned, True


def scan_discovered_configs(
    configs: Sequence[DiscoveredConfig],
) -> dict[str, Any]:
    """Read-only security scan across all auto-discovered MCP client config files."""
    all_findings: list[Finding] = []
    scanned_files: list[dict[str, Any]] = []
    total_servers = 0

    for cfg in configs:
        try:
            payload = json.loads(cfg.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            scanned_files.append(
                {
                    "client": cfg.client,
                    "path": str(cfg.path),
                    "servers": 0,
                    "error": str(exc),
                    "findings_count": 0,
                }
            )
            continue
        if not isinstance(payload, Mapping):
            continue
        _key, server_map = _extract_server_map(payload, cfg.config_key)
        total_servers += len(server_map)
        file_findings = scan_mcp_client_config(server_map, location=str(cfg.path))
        all_findings.extend(file_findings)
        scanned_files.append(
            {
                "client": cfg.client,
                "path": str(cfg.path),
                "servers": len(server_map),
                "findings_count": len(file_findings),
            }
        )

    return {
        "source": "auto-discovery",
        "configs_discovered": len(configs),
        "tools_scanned": 0,
        "client_servers_scanned": total_servers,
        "files": scanned_files,
        "findings": [f.to_dict() for f in all_findings],
        "finding_objects": all_findings,
        "status": "FAIL" if all_findings else "PASS",
    }


def _atomic_write_with_backup(path: Path, new_text: str) -> Path:
    """Create `<path>.bak` backup and atomically replace `<path>` using a same-dir temp file."""
    backup_path = Path(f"{path}.bak")
    shutil.copy2(path, backup_path)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(new_text)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return backup_path


def plan_or_apply_init(
    configs: Sequence[DiscoveredConfig],
    *,
    lock_path: str = "redbox.lock",
    mode: str = "enforce",
    servers: Sequence[str] = (),
    write: bool = False,
) -> dict[str, Any]:
    """Compute safe wrapper diffs for discovered MCP configs, optionally applying with atomic `*.bak` backup."""
    wanted_servers = {s.strip() for s in servers if s.strip()}
    plans: list[dict[str, Any]] = []
    wrapped_total = 0

    for cfg in configs:
        try:
            original_text = cfg.path.read_text(encoding="utf-8")
            payload = json.loads(original_text)
        except (OSError, json.JSONDecodeError) as exc:
            plans.append(
                {
                    "client": cfg.client,
                    "path": str(cfg.path),
                    "wrapped_servers": [],
                    "skipped_servers": [],
                    "written": False,
                    "backup_path": "",
                    "diff": "",
                    "error": str(exc),
                }
            )
            continue
        if not isinstance(payload, dict):
            continue

        key, server_map = _extract_server_map(payload, cfg.config_key)
        if not server_map:
            plans.append(
                {
                    "client": cfg.client,
                    "path": str(cfg.path),
                    "wrapped_servers": [],
                    "skipped_servers": [],
                    "written": False,
                    "backup_path": "",
                    "diff": "",
                }
            )
            continue

        updated_payload = json.loads(json.dumps(payload))
        target_map = updated_payload.get(key)
        if not isinstance(target_map, dict):
            continue

        wrapped: list[str] = []
        skipped: list[str] = []
        for srv_name, entry in sorted(server_map.items()):
            if wanted_servers and srv_name not in wanted_servers:
                skipped.append(srv_name)
                continue
            new_entry, changed = _wrap_server_entry(srv_name, entry, lock_path=lock_path, mode=mode)
            if changed:
                target_map[srv_name] = new_entry
                wrapped.append(srv_name)
            else:
                skipped.append(srv_name)

        new_text = json.dumps(updated_payload, indent=2, ensure_ascii=False) + "\n"
        diff_text = "".join(
            difflib.unified_diff(
                original_text.splitlines(keepends=True),
                new_text.splitlines(keepends=True),
                fromfile=f"a/{cfg.path.name}",
                tofile=f"b/{cfg.path.name}",
            )
        )

        written = False
        backup_path = ""
        if write and wrapped:
            bak = _atomic_write_with_backup(cfg.path, new_text)
            written = True
            backup_path = str(bak)

        wrapped_total += len(wrapped)
        plans.append(
            {
                "client": cfg.client,
                "path": str(cfg.path),
                "config_key": key,
                "wrapped_servers": wrapped,
                "skipped_servers": skipped,
                "written": written,
                "backup_path": backup_path,
                "diff": diff_text,
            }
        )

    return {
        "configs_discovered": len(configs),
        "wrapped_total": wrapped_total,
        "write_mode": write,
        "lock_path": lock_path,
        "mode": mode,
        "plans": plans,
    }
