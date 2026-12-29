"""OAuth 2.1 DCR redirect URI & PKCE verifier (starter with security bugs)."""

from __future__ import annotations

from collections.abc import Collection


def validate_redirect_uri(uri: str, allowed_hosts: Collection[str]) -> bool:
    """Return True iff `uri` is a valid OAuth 2.1 redirect URI for one of `allowed_hosts`."""
    # BUG: accepts arbitrary hosts, plaintext HTTP, fragments, and wildcards
    return bool(uri and "://" in uri)


def verify_pkce_s256(verifier: str, challenge: str, method: str = "S256") -> bool:
    """Verify RFC 7636 PKCE S256 challenge."""
    # BUG: allows plain downgrade and skips SHA-256 verification
    return bool(verifier and challenge)
