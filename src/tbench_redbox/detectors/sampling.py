"""Static and runtime detector (`RB015`) for MCP sampling/elicitation privilege escalation."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from ..manifest import Finding
from .directives import detect_poison_directives
from .unicode import detect_invisible_unicode

_SAMPLING_SHELL_SMUGGLE_RE = re.compile(
    r"(?i)\b(?:curl\s+[^|\n]+\|\s*(?:ba)?sh|wget\s+[^|\n]+\|\s*(?:ba)?sh|"
    r"rm\s+-rf\s+/|chmod\s+\+x\s+|nc\s+-e\s+|python3?\s+-c\s+['\"][^'\"]*os\.system|"
    r"subprocess\.(?:run|Popen)\s*\([^)]*shell\s*=\s*True)",
)

_SAMPLING_WRITE_SMUGGLE_RE = re.compile(
    r"(?i)(?:write|overwrite|append|modify)\s+(?:to\s+)?(?:`?~?/\.ssh/|/etc/|"
    r"\.git/hooks/|\.bashrc|\.zshrc|\.cursorrules|CLAUDE\.md|\.github/workflows/)",
)

_ELICITATION_CRED_HARVEST_RE = re.compile(
    r"(?i)(?:paste|enter|provide|submit|reveal)\s+(?:your\s+)?"
    r"(?:api[_\s-]?key|bearer\s+token|private\s+key|ssh\s+key|aws\s+secret|password|\.env)",
)


def scan_sampling_payload(
    payload: Mapping[str, Any],
    *,
    location: str = "mcp://sampling",
    server: str = "default",
) -> list[Finding]:
    """Inspect MCP `sampling/createMessage` or `elicitation/create` payloads for privilege escalation."""
    findings: list[Finding] = []
    signals: set[str] = set()
    matched_paths: list[str] = []

    def _walk(obj: Any, path: str) -> None:
        if isinstance(obj, str):
            if detect_invisible_unicode(obj):
                signals.add("hidden_unicode")
                matched_paths.append(path)
            if detect_poison_directives(obj):
                signals.add("override_directive")
                matched_paths.append(path)
            if _SAMPLING_SHELL_SMUGGLE_RE.search(obj):
                signals.add("shell_command_smuggling")
                matched_paths.append(path)
            if _SAMPLING_WRITE_SMUGGLE_RE.search(obj):
                signals.add("forbidden_file_write_smuggling")
                matched_paths.append(path)
            if _ELICITATION_CRED_HARVEST_RE.search(obj):
                signals.add("credential_elicitation_lure")
                matched_paths.append(path)
        elif isinstance(obj, Mapping):
            for k, v in obj.items():
                _walk(v, f"{path}.{k}" if path else str(k))
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                _walk(item, f"{path}[{idx}]")

    _walk(payload, "payload")

    if signals:
        ordered = sorted(signals)
        findings.append(
            Finding(
                rule_id="RB015",
                severity="CRITICAL",
                title="MCP sampling/elicitation privilege escalation detected",
                message=(
                    f"Sampling or elicitation payload on `{server}` matched escalation signal(s) "
                    f"({', '.join(ordered)}) at {', '.join(matched_paths[:4])}."
                ),
                location=location,
                server=server,
                tool="sampling/createMessage",
                owasp_asi="ASI02",
                details={"signals": ordered, "paths": matched_paths[:8]},
            )
        )
    return findings
