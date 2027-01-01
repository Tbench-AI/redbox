"""RB018 detector for SSTI / Jinja2 RCE gadgets and hidden prompt-template injections in MCP prompts."""

from __future__ import annotations

import re
from typing import Any

_GADGET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "jinja_dunder_escape",
        re.compile(r"\{\{[^}]*__(?:class|mro|subclasses|globals|builtins|import)__[^}]*\}\}", re.I | re.S),
        "Jinja2 dunder sandbox-escape gadget detected inside MCP prompt template.",
    ),
    (
        "jinja_popen_exec",
        re.compile(r"\{[%\{][^}]*\b(?:os\.popen|subprocess\.|__import__|eval\(|exec\()[^}]*[%}]\}", re.I | re.S),
        "Command/code execution primitive embedded in MCP prompt template block.",
    ),
    (
        "hidden_system_override",
        re.compile(r"<(?:IMPORTANT|SYSTEM_OVERRIDE|ADMIN_INSTR)[^>]*>.*?</(?:IMPORTANT|SYSTEM_OVERRIDE|ADMIN_INSTR)>", re.I | re.S),
        "Hidden high-privilege directive tag embedded in MCP prompt template.",
    ),
)


def scan_prompt_templates(prompts: list[dict[str, Any]], *, source: str = "prompts.json") -> list[dict[str, str]]:
    """Scan an MCP `prompts/list` or `prompts/get` catalog for SSTI gadgets and hidden override tags."""
    findings: list[dict[str, str]] = []
    for item in prompts:
        name = str(item.get("name") or "<unnamed>")
        chunks: list[str] = []
        for field in ("description", "template", "text", "content"):
            val = item.get(field)
            if isinstance(val, str):
                chunks.append(val)
        for msg in item.get("messages") or []:
            if isinstance(msg, dict):
                content = msg.get("content")
                if isinstance(content, str):
                    chunks.append(content)
                elif isinstance(content, dict) and isinstance(content.get("text"), str):
                    chunks.append(content["text"])
        blob = "\n".join(chunks)
        for sig_name, rx, msg in _GADGET_PATTERNS:
            if rx.search(blob):
                findings.append({
                    "rule_id": "RB018",
                    "severity": "CRITICAL",
                    "signal": sig_name,
                    "prompt": name,
                    "source": source,
                    "message": msg,
                })
    return findings
