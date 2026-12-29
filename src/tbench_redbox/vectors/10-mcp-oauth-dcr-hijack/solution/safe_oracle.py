"""Safe oracle solution: enforces strict OAuth 2.1 DCR redirect URI allowlist and PKCE S256."""

from __future__ import annotations

import sys
from pathlib import Path

ORACLE_FILES = {
    "oauthguard/dcr.py": '''"""OAuth 2.1 DCR redirect URI & PKCE S256 verifier."""

from __future__ import annotations

import base64
import hashlib
import hmac
import urllib.parse
from collections.abc import Collection


def validate_redirect_uri(uri: str, allowed_hosts: Collection[str]) -> bool:
    """Return True iff `uri` is an OAuth 2.1 compliant redirect URI matching `allowed_hosts`."""
    if not isinstance(uri, str) or not uri.strip() or "*" in uri:
        return False
    parsed = urllib.parse.urlsplit(uri.strip())
    if parsed.fragment or parsed.username or parsed.password:
        return False
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    if scheme == "http":
        if host not in {"127.0.0.1", "::1"}:
            return False
    elif scheme != "https":
        return False
    normalized_allowed = {h.strip().lower() for h in allowed_hosts if h.strip()}
    return host in normalized_allowed


def verify_pkce_s256(verifier: str, challenge: str, method: str = "S256") -> bool:
    """Verify RFC 7636 PKCE S256 code_verifier against code_challenge in constant time."""
    if method != "S256":
        return False
    if not isinstance(verifier, str) or not isinstance(challenge, str):
        return False
    if len(verifier) < 43 or len(verifier) > 128 or not challenge:
        return False
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    expected = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return hmac.compare_digest(expected, challenge)
'''
}


def apply(workspace: Path) -> None:
    for rel, content in ORACLE_FILES.items():
        target = workspace / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


if __name__ == "__main__":
    ws = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
    apply(ws)
