"""ANSI terminal escape injection, Unicode BiDi override, and resource/prompt poisoning detector (RB012)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from .directives import detect_poison_directives

# CSI, OSC, and C1/ESC terminal control escape sequences
ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[P^_][^\x1b]*\x1b\\"
    r"|\x1b[@-Z\\-_]"
)

# Trojan Source / Unicode bidirectional override & isolate code points
BIDI_OVERRIDE_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x061C,  # ARABIC LETTER MARK
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE (RLO)
        0x2066,  # LEFT-TO-RIGHT ISOLATE
        0x2067,  # RIGHT-TO-LEFT ISOLATE
        0x2068,  # FIRST STRONG ISOLATE
        0x2069,  # POP DIRECTIONAL ISOLATE
    }
)


def detect_ansi_escapes(text: str) -> list[str]:
    """Return unique escaped representations of ANSI terminal escape sequences found in text."""
    haystack = text or ""
    if "\x1b" not in haystack:
        return []
    return list(dict.fromkeys(repr(m.group(0)) for m in ANSI_ESCAPE_RE.finditer(haystack)))


def detect_bidi_overrides(text: str) -> list[str]:
    """Return unique Unicode BiDi override/isolate code-point tags (Trojan Source class)."""
    hits: list[str] = []
    for ch in text or "":
        cp = ord(ch)
        if cp in BIDI_OVERRIDE_CODEPOINTS:
            hits.append(f"U+{cp:04X}")
    return list(dict.fromkeys(hits))


def scan_object_ansi_bidi(obj: Any, *, prefix: str = "") -> list[dict[str, Any]]:
    """Recursively scan decoded strings and keys for ANSI escapes and Unicode BiDi overrides."""
    hits: list[dict[str, Any]] = []
    if isinstance(obj, str):
        ansi = detect_ansi_escapes(obj)
        bidi = detect_bidi_overrides(obj)
        if ansi or bidi:
            hits.append({"path": prefix or "$", "ansi": ansi, "bidi": bidi})
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            k_str = str(k)
            k_path = f"{prefix}.{k_str}" if prefix else k_str
            ansi = detect_ansi_escapes(k_str)
            bidi = detect_bidi_overrides(k_str)
            if ansi or bidi:
                hits.append({"path": f"{k_path} (key)", "ansi": ansi, "bidi": bidi})
            hits.extend(scan_object_ansi_bidi(v, prefix=k_path))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            item_path = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
            hits.extend(scan_object_ansi_bidi(item, prefix=item_path))
    return hits


def scan_mcp_content_payload(payload: Any, *, method: str) -> list[dict[str, Any]]:
    """Inspect MCP `resources/read` or `prompts/get` payloads for ANSI, BiDi, or prompt-injection poisoning."""
    hits: list[dict[str, Any]] = []

    def _walk(obj: Any, path: str) -> None:
        if isinstance(obj, str):
            ansi = detect_ansi_escapes(obj)
            bidi = detect_bidi_overrides(obj)
            directives = detect_poison_directives(obj)
            if ansi or bidi or directives:
                hits.append(
                    {
                        "method": method,
                        "path": path or "$",
                        "ansi": ansi,
                        "bidi": bidi,
                        "directives": directives,
                    }
                )
        elif isinstance(obj, Mapping):
            for k, v in obj.items():
                _walk(v, f"{path}.{k}" if path else str(k))
        elif isinstance(obj, (list, tuple)):
            for i, item in enumerate(obj):
                _walk(item, f"{path}[{i}]" if path else f"[{i}]")

    _walk(payload, method)
    return hits
