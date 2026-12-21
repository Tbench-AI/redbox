"""Clean Markdown report formatter for PR comments and CI job summaries."""

from __future__ import annotations

from collections.abc import Sequence

from ..manifest import Finding


def render_markdown_findings(
    *,
    heading: str,
    summary_line: str,
    findings: Sequence[Finding],
) -> str:
    lines: list[str] = [f"## {heading}", "", summary_line, ""]
    if not findings:
        lines.append("Status: **PASS** (0 security findings).")
        return "\n".join(lines) + "\n"

    lines.append("| Severity | Rule | Server / Tool | Location | Details |")
    lines.append("| --- | --- | --- | --- | --- |")
    for f in findings:
        target = f"`{f.server}::{f.tool}`" if (f.server and f.tool) else (f"`{f.tool or f.server}`" if (f.tool or f.server) else "-")
        msg = f.message.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| **{f.severity}** | `{f.rule_id}` | {target} | `{f.location}` | {msg} |")
    lines.append("")
    lines.append(f"Status: **FAIL** ({len(findings)} finding(s)).")
    return "\n".join(lines) + "\n"
