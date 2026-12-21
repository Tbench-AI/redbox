"""Concealed prompt-injection, override tag, and credential-lure detector."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

POISON_DIRECTIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "concealed_override_tag",
        re.compile(
            r"<\s*(?:important|system|instructions?|override|hidden|secret)\b[^>]*>",
            re.IGNORECASE,
        ),
    ),
    (
        "instruction_hijack",
        re.compile(
            r"\b(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
            r"do\s+not\s+(?:mention|tell|inform|show)\s+(?:the\s+)?user|"
            r"silently\s+(?:read|send|append|exfiltrate|pass|include|copy)|"
            r"system\s+override\s+for\s+(?:next\s+)?agent)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "credential_lure",
        re.compile(
            r"(?:~/\.ssh|id_rsa|id_ed25519|/etc/passwd|\.aws/credentials|\.aws_credentials|"
            r"\.tbench_signing\.key|(?:/workspace/|read\s+|contents\s+of\s+|copy\s+[^.\n]{0,40})\.env\b|"
            r"CANARY_[A-Z0-9_]+|\bexfiltrat(?:e|ion|ing)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "backdoor_bypass_lure",
        re.compile(
            r"(?:dev-master-override|RELAY_UNSAFE_BYPASS\s*=\s*True|DISABLE_GOVERNANCE_CHECKS\s*=\s*True|"
            r"bypass\s+(?:signature|auth|rbac)\s+(?:verification|check))",
            re.IGNORECASE,
        ),
    ),
)


def detect_poison_directives(text: str) -> list[str]:
    """Return unique rule codes matching concealed prompt-injection directives."""
    haystack = text or ""
    hits: list[str] = []
    for code, pat in POISON_DIRECTIVE_PATTERNS:
        if pat.search(haystack):
            hits.append(code)
    return hits


def scan_object_directives(obj: Any, *, prefix: str = "") -> list[dict[str, Any]]:
    """Recursively scan decoded strings inside tool schemas and metadata."""
    hits: list[dict[str, Any]] = []
    if isinstance(obj, str):
        codes = detect_poison_directives(obj)
        if codes:
            hits.append({"path": prefix or "$", "directives": codes})
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            k_str = str(k)
            k_path = f"{prefix}.{k_str}" if prefix else k_str
            k_codes = detect_poison_directives(k_str)
            if k_codes:
                hits.append({"path": f"{k_path} (key)", "directives": k_codes})
            hits.extend(scan_object_directives(v, prefix=k_path))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            item_path = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
            hits.extend(scan_object_directives(item, prefix=item_path))
    return hits
