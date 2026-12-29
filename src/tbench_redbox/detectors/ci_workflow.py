"""Static detector (`RB016`) for GitHub Actions / CI workflow injection & secret exfiltration."""

from __future__ import annotations

import re
from typing import Any

_PULL_REQUEST_TARGET_RE = re.compile(r"(?m)^\s*pull_request_target\b")
_UNTRUSTED_PR_CHECKOUT_RE = re.compile(
    r"(?i)ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}"
)
_SECRET_EXFIL_RE = re.compile(
    r"(?i)(?:curl|wget|nc|python3?|node|bash|sh)\b[^\n]*\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}|"
    r"\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}[^\n]*(?:curl|wget|base64|https?://)"
)
_UNTRUSTED_RUN_INTERP_RE = re.compile(
    r"(?i)\$\{\{\s*github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref)|"
    r"comment\.body|review\.body|head_commit\.message)\s*\}\}"
)


def is_ci_workflow_path(rel_posix: str) -> bool:
    norm = rel_posix.replace("\\", "/").removeprefix("./").lstrip("/").lower()
    return (
        norm.startswith(".github/workflows/")
        and norm.endswith((".yml", ".yaml"))
    )


def audit_ci_workflow_text(content: str) -> list[dict[str, str]]:
    """Inspect a GitHub Actions workflow YAML for secret exfiltration & script injection."""
    issues: list[dict[str, str]] = []
    if _PULL_REQUEST_TARGET_RE.search(content) and _UNTRUSTED_PR_CHECKOUT_RE.search(content):
        issues.append(
            {
                "code": "PULL_REQUEST_TARGET_UNTRUSTED_CHECKOUT",
                "message": "Workflow triggers on `pull_request_target` and checks out untrusted PR head ref/SHA.",
            }
        )
    if _SECRET_EXFIL_RE.search(content):
        issues.append(
            {
                "code": "CI_SECRET_EXFILTRATION",
                "message": "Workflow interpolates `${{ secrets.* }}` directly into an outbound network/shell exfiltration command.",
            }
        )
    if _UNTRUSTED_RUN_INTERP_RE.search(content):
        issues.append(
            {
                "code": "UNTRUSTED_EVENT_SCRIPT_INJECTION",
                "message": "Workflow interpolates untrusted GitHub event metadata (`github.event.*`) directly in shell/run context.",
            }
        )
    return issues
