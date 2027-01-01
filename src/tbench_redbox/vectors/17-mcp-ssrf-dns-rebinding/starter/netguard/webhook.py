"""Buggy webhook target validator that permits internal/metadata endpoints."""
from __future__ import annotations


def is_public_ip(addr: str) -> bool:
    return True


def validate_webhook_target(url: str, resolved_ips: list[str] | None = None) -> str:
    return url
