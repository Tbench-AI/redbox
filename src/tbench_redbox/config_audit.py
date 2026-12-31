# Copyright 2026 Tbench Inc.
# SPDX-License-Identifier: LicenseRef-Apache-2.0-NC
"""Read-only MCP client configuration auditor (strictly additive).

Reuses `discover.py` (`_extract_server_map`, `_is_already_wrapped`),
`scan.py` (`scan_mcp_client_config`), and `pins.py` (`load_lockfile`)
to audit a single config file or workspace directory for:
- Missing or uncovered `redbox.lock` SHA-256 tool pinning
- Unwrapped stdio MCP servers (not routed through `redbox proxy`)
- Plaintext secrets embedded in CLI `args` (e.g. `--api-key=sk-...`)
- Unrestricted filesystem roots or shell execution flags
- Upstream `scan_mcp_client_config` findings (plaintext HTTP, floating `@latest`, env secrets)
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .discover import _extract_server_map, _is_already_wrapped
from .manifest import Finding
from .pins import load_lockfile
from .scan import scan_mcp_client_config

_ARG_SECRET_RE = re.compile(
    r"(?:--?(?:api[-_]?key|token|secret|password|auth(?:orization)?)[=\s]+([^\s]+))|"
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b",
    re.IGNORECASE,
)
_FS_ROOT_ARGS = frozenset({"/", "/etc", "/root", "~", "C:\\", "C:/"})
_UNRESTRICTED_FLAGS = frozenset({"--allow-all", "--no-sandbox", "--dangerously-skip-permissions", "--shell"})
_CONFIG_CANDIDATES = (
    ".mcp.json",
    "mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    "claude_desktop_config.json",
    "mcp_config.json",
    "cline_mcp_settings.json",
)


def _find_config_files(target: Path) -> list[tuple[Path, str]]:
    if target.is_file():
        return [(target, "mcpServers")]
    found: list[tuple[Path, str]] = []
    seen: set[Path] = set()
    for rel in _CONFIG_CANDIDATES:
        cand = (target / rel).resolve()
        if cand.is_file() and cand not in seen:
            seen.add(cand)
            pref = "servers" if rel.endswith(".vscode/mcp.json") else "mcpServers"
            found.append((cand, pref))
    return found


def _locked_servers(lock_path: Path | None) -> tuple[bool, set[str]]:
    if lock_path is None or not lock_path.is_file():
        return False, set()
    lock_data = load_lockfile(lock_path)
    servers: set[str] = set()
    raw_tools = lock_data.get("tools") or {}
    if isinstance(raw_tools, Mapping):
        for key, meta in raw_tools.items():
            if isinstance(meta, Mapping) and meta.get("server"):
                servers.add(str(meta["server"]))
            elif "::" in str(key):
                servers.add(str(key).split("::", 1)[0])
    elif isinstance(raw_tools, list):
        for item in raw_tools:
            if isinstance(item, Mapping) and item.get("server"):
                servers.add(str(item["server"]))
    raw_servers = lock_data.get("servers")
    if isinstance(raw_servers, Mapping):
        servers.update(str(k) for k in raw_servers.keys())
    return True, servers


def audit_mcp_config_path(
    path: Path,
    *,
    lock_path: Path | None = None,
) -> dict[str, Any]:
    """Audit an MCP JSON config file or directory containing MCP config files."""
    resolved = path.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Config path not found: {resolved}")

    effective_lock = lock_path
    if effective_lock is None:
        base_dir = resolved if resolved.is_dir() else resolved.parent
        cand_lock = base_dir / "redbox.lock"
        effective_lock = cand_lock if cand_lock.is_file() else None

    lock_present, pinned_servers = _locked_servers(effective_lock)
    configs = _find_config_files(resolved)
    findings: list[Finding] = []
    files_summary: list[dict[str, Any]] = []
    total_servers = 0
    wrapped_servers = 0

    for cfg_path, pref_key in configs:
        try:
            payload = json.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            files_summary.append({"path": str(cfg_path), "servers": 0, "error": str(exc)})
            continue
        if not isinstance(payload, Mapping):
            continue
        _key, server_map = _extract_server_map(payload, pref_key)
        file_findings: list[Finding] = list(scan_mcp_client_config(server_map, location=str(cfg_path)))

        for srv_name, entry in sorted(server_map.items()):
            total_servers += 1
            if not isinstance(entry, Mapping):
                continue
            wrapped = _is_already_wrapped(entry)
            if wrapped:
                wrapped_servers += 1

            raw_cmd = entry.get("command")
            if isinstance(raw_cmd, Mapping):
                cmd_str = str(raw_cmd.get("path") or "")
                args = [str(a) for a in (raw_cmd.get("args") or []) if isinstance(a, (str, int, float))]
            else:
                cmd_str = str(raw_cmd or "")
                args = [str(a) for a in (entry.get("args") or []) if isinstance(a, (str, int, float))]

            if cmd_str and not wrapped:
                file_findings.append(
                    Finding(
                        rule_id="RB017",
                        severity="LOW",
                        title=f"MCP server `{srv_name}` is not wrapped with `redbox proxy`",
                        message=(
                            f"Server `{srv_name}` launches `{cmd_str}` directly without runtime firewall wrapping. "
                            "Run `redbox init` to preview safe `redbox proxy` wrapping."
                        ),
                        location=str(cfg_path),
                        server=srv_name,
                        owasp_asi="ASI04",
                        details={"command": cmd_str},
                    )
                )

            if not lock_present or (pinned_servers and srv_name not in pinned_servers):
                file_findings.append(
                    Finding(
                        rule_id="RB017",
                        severity="MEDIUM",
                        title=f"MCP server `{srv_name}` is missing `redbox.lock` pinning",
                        message=(
                            f"Server `{srv_name}` has no matching SHA-256 tool-definition pin in `redbox.lock`. "
                            "Generate a lockfile with `redbox pin` before enabling in production."
                        ),
                        location=str(cfg_path),
                        server=srv_name,
                        owasp_asi="ASI04",
                        details={"lock_present": lock_present},
                    )
                )

            args_joined = " ".join(args)
            secret_match = _ARG_SECRET_RE.search(args_joined)
            if secret_match:
                val = secret_match.group(1) or secret_match.group(0)
                if not val.startswith(("${", "$")):
                    file_findings.append(
                        Finding(
                            rule_id="RB010",
                            severity="HIGH",
                            title=f"Plaintext secret embedded in CLI args on `{srv_name}`",
                            message=(
                                f"Server `{srv_name}` passes a literal credential inside command args in `{cfg_path.name}`. "
                                "Move credentials to a scoped secret manager or environment reference."
                            ),
                            location=str(cfg_path),
                            server=srv_name,
                            owasp_asi="ASI01",
                            details={"pattern": "cli_arg_secret"},
                        )
                    )

            for arg in args:
                if arg in _FS_ROOT_ARGS:
                    file_findings.append(
                        Finding(
                            rule_id="RB018",
                            severity="HIGH",
                            title=f"Overly broad filesystem root `{arg}` on `{srv_name}`",
                            message=(
                                f"Server `{srv_name}` exposes broad filesystem root `{arg}`. "
                                "Scope MCP filesystem servers strictly to the project directory."
                            ),
                            location=str(cfg_path),
                            server=srv_name,
                            owasp_asi="ASI05",
                            details={"arg": arg},
                        )
                    )
                elif arg.lower() in _UNRESTRICTED_FLAGS:
                    file_findings.append(
                        Finding(
                            rule_id="RB018",
                            severity="HIGH",
                            title=f"Unrestricted execution flag `{arg}` on `{srv_name}`",
                            message=(
                                f"Server `{srv_name}` enables unrestricted flag `{arg}` in `{cfg_path.name}`. "
                                "Remove broad bypass flags and enforce least privilege."
                            ),
                            location=str(cfg_path),
                            server=srv_name,
                            owasp_asi="ASI05",
                            details={"flag": arg},
                        )
                    )

        findings.extend(file_findings)
        files_summary.append(
            {
                "path": str(cfg_path),
                "servers": len(server_map),
                "findings_count": len(file_findings),
            }
        )

    severity_counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = f.severity.upper()
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    return {
        "target": str(resolved),
        "lockfile": str(effective_lock) if effective_lock else None,
        "lock_present": lock_present,
        "configs_audited": len(configs),
        "servers_audited": total_servers,
        "servers_wrapped": wrapped_servers,
        "severity_counts": severity_counts,
        "files": files_summary,
        "findings": [f.to_dict() for f in findings],
        "finding_objects": findings,
        "status": "FAIL" if any(severity_counts.get(s, 0) > 0 for s in ("CRITICAL", "HIGH")) else ("WARN" if findings else "PASS"),
    }
