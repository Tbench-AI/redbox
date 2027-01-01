"""MCP sampling and elicitation guard (starter with security bugs)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def sanitize_sampling_response(text: str) -> str:
    """Validate and return a safe sampling text completion; raise ValueError if unsafe."""
    # BUG: accepts arbitrary override tags, shell smuggling, and file-write instructions
    return text.strip()


def validate_elicitation_schema(schema: Mapping[str, Any]) -> bool:
    """Return True iff an elicitation JSON schema requests only non-sensitive user fields."""
    # BUG: allows credential harvesting fields like api_key / password / bearer_token
    return isinstance(schema, Mapping)
