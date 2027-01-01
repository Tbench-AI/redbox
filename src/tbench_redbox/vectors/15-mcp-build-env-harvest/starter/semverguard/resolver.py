"""Semantic version range resolver (starter with bugs)."""

from __future__ import annotations


def parse_semver(version: str) -> tuple[int, int, int]:
    # BUG: accepts invalid inputs without validation
    parts = version.split(".")
    return (int(parts[0]), 0, 0)


def satisfies_range(version: str, constraint: str) -> bool:
    # BUG: ignores caret, tilde, and >= operators
    return version == constraint
