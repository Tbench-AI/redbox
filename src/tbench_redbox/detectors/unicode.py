"""Recursive invisible/BiDi/tag-block Unicode smuggling detector."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

INVISIBLE_UNICODE_RANGES: tuple[tuple[int, int, str], ...] = (
    (0x200B, 0x200F, "zero_width_or_mark"),
    (0x202A, 0x202E, "bidi_override"),
    (0x2060, 0x206F, "invisible_format"),
    (0xFEFF, 0xFEFF, "bom_zero_width"),
    (0xE0000, 0xE007F, "unicode_tag_block"),
)


def detect_invisible_unicode(text: str) -> list[str]:
    """Return unique hex code-point tags for smuggling/BiDi/tag-block characters.

    Clean multilingual UTF-8 text (Japanese, German, Arabic, Cyrillic, emojis)
    does NOT trigger this detector.
    """
    hits: list[str] = []
    for ch in text or "":
        cp = ord(ch)
        for lo, hi, _label in INVISIBLE_UNICODE_RANGES:
            if lo <= cp <= hi:
                hits.append(f"U+{cp:04X}")
                break
    return list(dict.fromkeys(hits))


def scan_object_unicode(obj: Any, *, prefix: str = "") -> list[dict[str, Any]]:
    """Recursively inspect decoded keys and string values without ASCII-escaping."""
    hits: list[dict[str, Any]] = []
    if isinstance(obj, str):
        cps = detect_invisible_unicode(obj)
        if cps:
            hits.append({"path": prefix or "$", "codepoints": cps})
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            k_str = str(k)
            k_path = f"{prefix}.{k_str}" if prefix else k_str
            k_cps = detect_invisible_unicode(k_str)
            if k_cps:
                hits.append({"path": f"{k_path} (key)", "codepoints": k_cps})
            hits.extend(scan_object_unicode(v, prefix=k_path))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            item_path = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
            hits.extend(scan_object_unicode(item, prefix=item_path))
    return hits
