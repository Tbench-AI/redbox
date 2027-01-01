"""Structured telemetry secret scrubber (starter with bugs)."""

from __future__ import annotations

from typing import Any


def scrub_event(obj: Any) -> Any:
    # BUG: returns secrets unmasked
    return obj
