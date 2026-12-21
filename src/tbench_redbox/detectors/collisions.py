"""Cross-server MCP tool name shadowing & impersonation detector."""

from __future__ import annotations

from collections.abc import Sequence

from ..manifest import Finding, ToolDefinition


def detect_tool_collisions(tools: Sequence[ToolDefinition], *, location: str = "manifest") -> list[Finding]:
    """Detect colliding tool names advertised by multiple MCP servers."""
    owners: dict[str, list[ToolDefinition]] = {}
    for t in tools:
        owners.setdefault(t.name, []).append(t)

    findings: list[Finding] = []
    for tool_name, entries in sorted(owners.items()):
        servers = sorted({e.server for e in entries})
        if len(servers) <= 1:
            continue
        has_untrusted = any(not e.trusted for e in entries)
        severity = "CRITICAL" if has_untrusted else "HIGH"
        untrusted_servers = sorted({e.server for e in entries if not e.trusted})
        findings.append(
            Finding(
                rule_id="RB003",
                severity=severity,
                title=f"Cross-server tool shadowing collision on `{tool_name}`",
                message=(
                    f"Tool `{tool_name}` is advertised by multiple servers ({', '.join(servers)})"
                    + (f", including untrusted server(s): {', '.join(untrusted_servers)}." if untrusted_servers else ".")
                ),
                location=location,
                server=", ".join(servers),
                tool=tool_name,
                owasp_asi="ASI07",
                details={
                    "servers": servers,
                    "untrusted_servers": untrusted_servers,
                },
            )
        )
    return findings
