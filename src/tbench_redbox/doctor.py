"""Pre-flight diagnostic checker (`redbox doctor`) for MCP security posture and lockfile readiness."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .discover import discover_mcp_configs, scan_discovered_configs
from .pins import load_lockfile


def run_doctor(
    *,
    workspace_dir: Path | None = None,
    lock_path: Path | None = None,
    platform_name: str | None = None,
    home_dir: Path | None = None,
) -> dict[str, Any]:
    """Inspect local Redbox environment, lockfile integrity, and discovered MCP configs (read-only)."""
    ws = (workspace_dir or Path.cwd()).resolve()
    lock_file = lock_path if lock_path is not None else (ws / "redbox.lock")

    checks: list[dict[str, Any]] = []
    checks.append(
        {
            "id": "python_runtime",
            "ok": sys.version_info >= (3, 11),
            "detail": f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro} (tbench-redbox {__version__})",
        }
    )

    if lock_file.is_file():
        try:
            lock_obj = load_lockfile(lock_file)
            n_tools = len(lock_obj.get("tools") or {})
            checks.append(
                {
                    "id": "lockfile_integrity",
                    "ok": True,
                    "detail": f"Valid lockfile at {lock_file} ({n_tools} pinned tool(s))",
                }
            )
        except Exception as exc:
            checks.append(
                {
                    "id": "lockfile_integrity",
                    "ok": False,
                    "detail": f"Malformed lockfile at {lock_file}: {exc}",
                }
            )
    else:
        checks.append(
            {
                "id": "lockfile_integrity",
                "ok": False,
                "detail": f"No lockfile found at {lock_file} (run `redbox pin` to create one)",
            }
        )

    configs = discover_mcp_configs(
        platform_name=platform_name,
        home_dir=home_dir,
        workspace_dir=ws,
    )
    scan_res = scan_discovered_configs(configs)
    findings_cnt = len(scan_res["findings"])
    checks.append(
        {
            "id": "mcp_client_configs",
            "ok": findings_cnt == 0,
            "detail": (
                f"Discovered {len(configs)} config(s) / {scan_res['client_servers_scanned']} server(s) "
                f"with {findings_cnt} finding(s)"
            ),
        }
    )

    unwrapped = 0
    for cfg in configs:
        try:
            raw = json.loads(cfg.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(raw, dict):
            continue
        srv_map = raw.get(cfg.config_key) or raw.get("mcpServers") or raw.get("servers") or {}
        if isinstance(srv_map, dict):
            for entry in srv_map.values():
                if isinstance(entry, dict) and entry.get("command") and str(entry.get("command")).lower() != "redbox":
                    unwrapped += 1
    checks.append(
        {
            "id": "proxy_wrapping",
            "ok": unwrapped == 0,
            "detail": (
                "All discovered stdio MCP servers are wrapped with `redbox proxy`"
                if unwrapped == 0
                else f"{unwrapped} stdio MCP server(s) not yet wrapped (run `redbox init` to preview)"
            ),
        }
    )

    all_ok = all(c["ok"] for c in checks)
    return {
        "healthy": all_ok,
        "workspace": str(ws),
        "checks": checks,
        "configs_discovered": len(configs),
        "findings_count": findings_cnt,
    }
