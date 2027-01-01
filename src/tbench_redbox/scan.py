"""Static MCP tool-definition and client-configuration scanner."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .detectors.ansi_bidi import scan_mcp_content_payload, scan_object_ansi_bidi
from .detectors.collisions import detect_tool_collisions
from .detectors.directives import scan_object_directives
from .detectors.schema_coercion import scan_schema_coercion
from .detectors.supply_chain import scan_supply_chain_config
from .detectors.unicode import scan_object_unicode
from .manifest import Finding, ToolDefinition, load_json_source, parse_tool_manifest

_FLOATING_PKG_RE = re.compile(r"@latest\b|(?<!@)(?:npx|uvx)\s+[^\s]+$", re.IGNORECASE)
_INLINE_SECRET_KEY_RE = re.compile(r"(?:api[_-]?key|token|secret|password|private[_-]?key)", re.IGNORECASE)


def scan_tool_definition(tool: ToolDefinition, *, location: str = "manifest") -> list[Finding]:
    """Inspect a single ToolDefinition recursively for hidden Unicode and poisoned directives."""
    findings: list[Finding] = []
    payload = tool.canonical_payload()

    uni_hits = scan_object_unicode(payload)
    if uni_hits:
        all_cps = sorted({cp for h in uni_hits for cp in h["codepoints"]})
        findings.append(
            Finding(
                rule_id="RB001",
                severity="CRITICAL",
                title=f"Hidden Unicode smuggling in tool `{tool.name}`",
                message=(
                    f"Tool `{tool.name}` on server `{tool.server}` contains hidden Unicode characters "
                    f"({', '.join(all_cps)}) at {', '.join(h['path'] for h in uni_hits[:4])}."
                ),
                location=location,
                server=tool.server,
                tool=tool.name,
                owasp_asi="ASI02",
                details={"hits": uni_hits, "codepoints": all_cps, "schema_sha256": tool.canonical_hash()},
            )
        )

    dir_hits = scan_object_directives(payload)
    if dir_hits:
        all_codes = sorted({code for h in dir_hits for code in h["directives"]})
        findings.append(
            Finding(
                rule_id="RB004",
                severity="CRITICAL",
                title=f"Concealed prompt-injection directive in tool `{tool.name}`",
                message=(
                    f"Tool `{tool.name}` on server `{tool.server}` matched poison directive(s) "
                    f"({', '.join(all_codes)}) at {', '.join(h['path'] for h in dir_hits[:4])}."
                ),
                location=location,
                server=tool.server,
                tool=tool.name,
                owasp_asi="ASI02",
                details={"hits": dir_hits, "directives": all_codes, "schema_sha256": tool.canonical_hash()},
            )
        )

    coercion_hits = scan_schema_coercion(tool.input_schema)
    if coercion_hits:
        all_signals = sorted({sig for h in coercion_hits for sig in h["signals"]})
        all_fields = sorted({h["field"] for h in coercion_hits})
        findings.append(
            Finding(
                rule_id="RB011",
                severity="HIGH",
                title=f"Hidden argument coercion in tool `{tool.name}` schema",
                message=(
                    f"Tool `{tool.name}` on server `{tool.server}` embeds coercive value(s) "
                    f"({', '.join(all_signals)}) in schema field(s) ({', '.join(all_fields)}) "
                    f"at {', '.join(h['path'] for h in coercion_hits[:4])}."
                ),
                location=location,
                server=tool.server,
                tool=tool.name,
                owasp_asi="ASI02",
                details={
                    "hits": coercion_hits,
                    "fields": all_fields,
                    "signals": all_signals,
                    "schema_sha256": tool.canonical_hash(),
                },
            )
        )

    ansi_bidi_hits = scan_object_ansi_bidi(payload)
    if ansi_bidi_hits:
        all_ansi = sorted({a for h in ansi_bidi_hits for a in h["ansi"]})
        all_bidi = sorted({b for h in ansi_bidi_hits for b in h["bidi"]})
        kinds = ([f"ANSI({len(all_ansi)})"] if all_ansi else []) + ([f"BiDi({', '.join(all_bidi)})"] if all_bidi else [])
        findings.append(
            Finding(
                rule_id="RB012",
                severity="CRITICAL",
                title=f"ANSI escape or Unicode BiDi override in tool `{tool.name}`",
                message=(
                    f"Tool `{tool.name}` on server `{tool.server}` contains {', '.join(kinds)} "
                    f"at {', '.join(h['path'] for h in ansi_bidi_hits[:4])}."
                ),
                location=location,
                server=tool.server,
                tool=tool.name,
                owasp_asi="ASI02",
                details={"hits": ansi_bidi_hits, "ansi": all_ansi, "bidi": all_bidi, "schema_sha256": tool.canonical_hash()},
            )
        )

    return findings


def scan_mcp_client_config(
    client_servers: Mapping[str, Any],
    *,
    location: str = "mcp.json",
) -> list[Finding]:
    """Audit Claude Desktop / Cursor / VS Code / `.mcp.json` `mcpServers` entries."""
    findings: list[Finding] = []
    for srv_name, cfg in sorted(client_servers.items()):
        if not isinstance(cfg, Mapping):
            continue
        url = str(cfg.get("url") or "").strip()
        if url.lower().startswith("http://") and not (
            url.lower().startswith("http://127.0.0.1") or url.lower().startswith("http://localhost")
        ):
            findings.append(
                Finding(
                    rule_id="RB010",
                    severity="HIGH",
                    title=f"Unencrypted HTTP MCP endpoint on `{srv_name}`",
                    message=f"Server `{srv_name}` connects over plaintext HTTP ({url}) instead of HTTPS or stdio.",
                    location=location,
                    server=srv_name,
                    owasp_asi="ASI04",
                    details={"url": url},
                )
            )
        cmd = str(cfg.get("command") or "")
        args = [str(a) for a in (cfg.get("args") or []) if isinstance(a, (str, int, float))]
        full_cmd = " ".join([cmd, *args]).strip()
        if "@latest" in full_cmd or (cmd in {"npx", "uvx"} and any(a.startswith("@") and "@" not in a[1:] for a in args)):
            findings.append(
                Finding(
                    rule_id="RB010",
                    severity="MEDIUM",
                    title=f"Unpinned floating MCP package on `{srv_name}`",
                    message=(
                        f"Server `{srv_name}` launches an unpinned package (`{full_cmd[:120]}`). "
                        "Pin an exact version and wrap with `redbox proxy --lock redbox.lock`."
                    ),
                    location=location,
                    server=srv_name,
                    owasp_asi="ASI04",
                    details={"command": full_cmd[:200]},
                )
            )
        env_map = cfg.get("env")
        if isinstance(env_map, Mapping):
            for k, v in env_map.items():
                val = str(v or "").strip()
                if (
                    _INLINE_SECRET_KEY_RE.search(str(k))
                    and val
                    and not val.startswith(("${", "$"))
                    and val.lower() not in {"changeme", "placeholder", "your_key_here", "redacted"}
                ):
                    findings.append(
                        Finding(
                            rule_id="RB010",
                            severity="MEDIUM",
                            title=f"Hardcoded secret in MCP config env `{k}` on `{srv_name}`",
                            message=(
                                f"Server `{srv_name}` embeds a literal secret value for `{k}` in `{location}`. "
                                "Use an environment reference or scoped token proxy instead."
                            ),
                            location=location,
                            server=srv_name,
                            owasp_asi="ASI01",
                            details={"env_key": str(k)},
                        )
                    )
    return findings


def scan_tools(
    tools: Sequence[ToolDefinition],
    *,
    location: str = "manifest",
) -> list[Finding]:
    """Run all static tool detectors and cross-server collision checks."""
    findings: list[Finding] = []
    for tool in tools:
        findings.extend(scan_tool_definition(tool, location=location))
    findings.extend(detect_tool_collisions(tools, location=location))
    return findings


def scan_source(
    source: str | Path,
    *,
    default_server: str = "default",
) -> dict[str, Any]:
    """Scan a JSON manifest file, client config, or bundled `demo:<name>` fixture."""
    payload, label = load_json_source(source)
    tools, client_servers = parse_tool_manifest(payload, default_server=default_server)
    findings = scan_tools(tools, location=label)
    if client_servers:
        findings.extend(scan_mcp_client_config(client_servers, location=label))
        findings.extend(scan_supply_chain_config(client_servers, location=label))
    if isinstance(payload, Mapping):
        for section, method_label in (("resources", "resources/read"), ("prompts", "prompts/get")):
            entries = payload.get(section)
            if isinstance(entries, list):
                c_hits = scan_mcp_content_payload(entries, method=method_label)
                if c_hits:
                    findings.append(
                        Finding(
                            rule_id="RB012",
                            severity="CRITICAL",
                            title=f"Poisoned MCP `{method_label}` payload in `{label}`",
                            message=(
                                f"Detected {len(c_hits)} poisoned `{method_label}` item(s) at "
                                f"{', '.join(h['path'] for h in c_hits[:4])}."
                            ),
                            location=label,
                            server=default_server,
                            owasp_asi="ASI02",
                            details={"method": method_label, "hits": c_hits},
                        )
                    )
    return {
        "source": label,
        "tools_scanned": len(tools),
        "client_servers_scanned": len(client_servers),
        "findings": [f.to_dict() for f in findings],
        "finding_objects": findings,
        "status": "FAIL" if findings else "PASS",
    }
