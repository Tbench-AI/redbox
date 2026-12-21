"""Clean ANSI-aware terminal output for Redbox CLI."""

from __future__ import annotations

import os
import sys
from collections.abc import Sequence

from ..manifest import Finding


def _use_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return bool(getattr(sys.stdout, "isatty", lambda: False)())


def _c(text: str, code: str) -> str:
    if not _use_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def render_terminal_findings(
    *,
    headline: str,
    findings: Sequence[Finding],
    decision: str | None = None,
) -> str:
    lines: list[str] = [f"{_c('REDBOX', '1;31' if findings else '1;32')}   {headline}"]
    if not findings:
        lines.append(f"\n  {_c('PASS', '1;32')}   0 security findings.")
        return "\n".join(lines)

    for f in findings:
        sev_color = "1;31" if f.severity in {"CRITICAL", "HIGH"} else "1;33"
        lines.append("")
        lines.append(f"  {_c(f.severity.ljust(8), sev_color)} {_c(f.rule_id, '1')}  {f.title}")
        if f.server:
            lines.append(f"           Server     {f.server}")
        if f.tool:
            lines.append(f"           Tool       {f.tool}")
        if f.details.get("changed_fields"):
            lines.append(f"           Changed    {', '.join(f.details['changed_fields'])}")
        if f.details.get("codepoints"):
            lines.append(f"           Unicode    {', '.join(f.details['codepoints'])}")
        if f.details.get("directives"):
            lines.append(f"           Triggers   {', '.join(f.details['directives'])}")
        lines.append(f"           Location   {f.location}")
        lines.append(f"           Detail     {f.message}")
        if decision or f.details.get("decision"):
            dec = decision or str(f.details.get("decision"))
            lines.append(f"           Decision   {_c(dec, '1;31')}")

    return "\n".join(lines)
