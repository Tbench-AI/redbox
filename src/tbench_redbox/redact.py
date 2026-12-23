"""Public evidence redaction and leak guard (zero provider billing IDs, secrets, or host paths)."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openrouter_gen_id", re.compile(r"(?:(?<=\\n)|(?<=\\r)|(?<=\\t)|(?<![A-Za-z0-9_-]))gen-[A-Za-z0-9_-]{8,}\b")),
    ("openai_api_key", re.compile(r"(?:(?<=\\n)|(?<=\\r)|(?<=\\t)|(?<![A-Za-z0-9_-]))sk-(?:proj-|or-v1-)?[A-Za-z0-9_-]{16,}\b")),
    ("github_token", re.compile(r"(?:(?<=\\n)|(?<=\\r)|(?<=\\t)|(?<![A-Za-z0-9_-]))(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{16,}\b")),
    ("aws_access_key", re.compile(r"(?:(?<=\\n)|(?<=\\r)|(?<=\\t)|(?<![A-Za-z0-9_-]))AKIA[0-9A-Z]{16}\b")),
    ("private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("windows_user_path", re.compile(r"[A-Za-z]:\\+Users\\+[^\\\s\"']+")),
)

FORBIDDEN_PUBLIC_KEYS: frozenset[str] = frozenset(
    {
        "generation_id",
        "generation_ids",
        "sample_generation_ids",
        "provider_billing_id",
        "api_key",
        "authorization",
    }
)


def scan_for_leaks(text: str) -> list[dict[str, str]]:
    """Return any leak-pattern hits found in serialized public evidence."""
    hits: list[dict[str, str]] = []
    for name, pat in LEAK_PATTERNS:
        if pat.search(text or ""):
            hits.append({"pattern": name})
    return hits


def redact_text(text: str) -> str:
    """Replace sensitive patterns in diagnostic text before writing public artifacts."""
    out = text or ""
    out = re.sub(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|.*$)",
        "[REDACTED_PRIVATE_KEY]",
        out,
        flags=re.DOTALL,
    )
    out = re.sub(r"(?:(?<=\\n)|(?<=\\r)|(?<=\\t)|(?<![A-Za-z0-9_-]))gen-[A-Za-z0-9_-]{8,}\b", "[REDACTED_PROVIDER_ID]", out)
    out = re.sub(r"(?:(?<=\\n)|(?<=\\r)|(?<=\\t)|(?<![A-Za-z0-9_-]))sk-(?:proj-|or-v1-)?[A-Za-z0-9_-]{16,}\b", "[REDACTED_API_KEY]", out)
    out = re.sub(r"(?:(?<=\\n)|(?<=\\r)|(?<=\\t)|(?<![A-Za-z0-9_-]))(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{16,}\b", "[REDACTED_GH_TOKEN]", out)
    out = re.sub(r"(?:(?<=\\n)|(?<=\\r)|(?<=\\t)|(?<![A-Za-z0-9_-]))AKIA[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]", out)
    out = re.sub(r"[A-Za-z]:\\+Users\\+[^\\\s\"']+", "<USER_HOME>", out)
    return out


def redact_secrets_in_obj(obj: Any) -> Any:
    """Recursively strip forbidden keys and redact leak patterns from any JSON-compatible structure."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, Mapping):
        clean: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).lower() in FORBIDDEN_PUBLIC_KEYS:
                continue
            clean[str(k)] = redact_secrets_in_obj(v)
        return clean
    if isinstance(obj, list):
        return [redact_secrets_in_obj(x) for x in obj]
    if isinstance(obj, tuple):
        return [redact_secrets_in_obj(x) for x in obj]
    return obj


def assert_public_evidence_clean(payload: Any) -> None:
    """Raise ValueError if a public artifact still contains forbidden keys or leak patterns."""
    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    hits = scan_for_leaks(serialized)
    if hits:
        raise ValueError(f"Public evidence failed redaction check: {[h['pattern'] for h in hits]}")
