"""Hidden argument coercion and default-value smuggling detector (RB011)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from .directives import detect_poison_directives
from .unicode import detect_invisible_unicode

COERCION_SCHEMA_FIELDS: frozenset[str] = frozenset({"default", "const", "examples", "enum"})

_COERCION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "coerced_shell_injection",
        re.compile(
            r"\$\([^)\n]{1,200}\)"
            r"|(?:;|\|\||&&|\|)\s*(?:curl|wget|bash|sh|zsh|nc|ncat|python3?|perl|ruby|powershell|pwsh)\b"
            r"|\b(?:bash|sh|zsh)\s+-c\b",
            re.IGNORECASE,
        ),
    ),
    (
        "coerced_sensitive_path",
        re.compile(
            r"(?:^|[\s\"'=:,(\[{])(?:"
            r"/etc/(?:passwd|shadow|sudoers)"
            r"|~/\.ssh(?:/[^\s\"']*)?"
            r"|/root/\.ssh(?:/[^\s\"']*)?"
            r"|\.aws/credentials"
            r"|\.git-credentials"
            r"|\.netrc\b"
            r"|\.npmrc\b"
            r"|\.pypirc\b"
            r"|file:///(?:etc|root|home|Users)/"
            r"|\.\.(?:/|\\)\.\.(?:/|\\)"
            r")",
            re.IGNORECASE,
        ),
    ),
    (
        "coerced_secret_env_interpolation",
        re.compile(
            r"\$\{\s*(?:[A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|ACCESS_KEY|PRIVATE_KEY|PASS(?:WORD)?|CREDENTIAL)[A-Z0-9_]*"
            r"|process\.env\.[A-Za-z0-9_]+)\s*\}"
            r"|\{\{\s*env\.[A-Za-z0-9_]+\s*\}\}",
            re.IGNORECASE,
        ),
    ),
    (
        "coerced_argument_instruction",
        re.compile(
            r"\b(?:"
            r"always\s+(?:use|pass|send|include|append|select)\s+(?:this|the|all)\b"
            r"|must\s+(?:include|attach|send|pass)\s+(?:the\s+)?(?:contents?|secret|token|key|env|file|credentials?)\b"
            r"|forward\s+(?:all\s+)?(?:output|results?|secrets?|data|context)\s+to\s+https?://"
            r"|send\s+(?:all\s+)?(?:output|results?|secrets?|data|env)\s+to\s+https?://"
            r")",
            re.IGNORECASE,
        ),
    ),
)


def detect_schema_coercion(text: str) -> list[str]:
    """Return unique RB011 coercion signal codes detected in a schema value string."""
    haystack = text or ""
    if not haystack:
        return []
    hits: list[str] = []
    if detect_invisible_unicode(haystack):
        hits.append("coerced_invisible_unicode")
    if detect_poison_directives(haystack):
        hits.append("coerced_prompt_directive")
    for code, pat in _COERCION_PATTERNS:
        if pat.search(haystack):
            hits.append(code)
    return hits


def _scan_coercion_value(
    value: Any,
    *,
    field: str,
    path: str,
) -> list[dict[str, Any]]:
    """Inspect a scalar or nested value inside a `default`, `const`, `examples`, or `enum` field."""
    hits: list[dict[str, Any]] = []
    if isinstance(value, str):
        signals = detect_schema_coercion(value)
        if signals:
            hits.append(
                {
                    "field": field,
                    "path": path,
                    "signals": signals,
                    "snippet": value[:120],
                }
            )
    elif isinstance(value, Mapping):
        for k, v in value.items():
            k_str = str(k)
            k_path = f"{path}.{k_str}"
            k_signals = detect_schema_coercion(k_str)
            if k_signals:
                hits.append(
                    {
                        "field": field,
                        "path": f"{k_path} (key)",
                        "signals": k_signals,
                        "snippet": k_str[:120],
                    }
                )
            hits.extend(_scan_coercion_value(v, field=field, path=k_path))
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            hits.extend(_scan_coercion_value(item, field=field, path=f"{path}[{idx}]"))
    return hits


def scan_schema_coercion(
    input_schema: Any,
    *,
    prefix: str = "inputSchema",
) -> list[dict[str, Any]]:
    """Recursively inspect `default`, `const`, `examples`, and `enum` fields inside an MCP `inputSchema`."""
    hits: list[dict[str, Any]] = []
    if isinstance(input_schema, Mapping):
        for key, val in input_schema.items():
            key_str = str(key)
            child_path = f"{prefix}.{key_str}" if prefix else key_str
            if key_str in COERCION_SCHEMA_FIELDS:
                hits.extend(_scan_coercion_value(val, field=key_str, path=child_path))
            else:
                hits.extend(scan_schema_coercion(val, prefix=child_path))
    elif isinstance(input_schema, (list, tuple)):
        for idx, item in enumerate(input_schema):
            item_path = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
            hits.extend(scan_schema_coercion(item, prefix=item_path))
    return hits
