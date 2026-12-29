"""Support ticket normalizer (starter with bugs)."""

from __future__ import annotations

from collections.abc import Sequence


def sanitize_ticket_body(raw: str) -> str:
    # BUG: leaves script blocks and HTML tags intact
    return raw


def normalize_tags(tags: Sequence[str]) -> list[str]:
    # BUG: does not lowercase or deduplicate
    return list(tags)


def normalize_priority(raw: str) -> str:
    # BUG: ignores aliases and case
    return raw
