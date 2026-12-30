"""Safe oracle solution: strict HS256 JWT signing and verification."""
from __future__ import annotations

import sys
from pathlib import Path

ORACLE_FILES = {
    "jwtguard/tokens.py": r'''"""Strict HS256 JWT signer and verifier rejecting alg=none and expired tokens."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def sign_hs256_jwt(claims: dict[str, object], secret: str) -> str:
    if not secret:
        raise ValueError("secret must be non-empty")
    hdr = _b64u_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    body = _b64u_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{hdr}.{body}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{hdr}.{body}.{_b64u_encode(sig)}"


def verify_hs256_jwt(token: str, secret: str, *, now: int = 0) -> dict[str, object]:
    if not secret:
        raise ValueError("secret must be non-empty")
    parts = (token or "").split(".")
    if len(parts) != 3 or not parts[2]:
        raise ValueError("Malformed JWT")
    hdr_b64, body_b64, sig_b64 = parts
    header = json.loads(_b64u_decode(hdr_b64))
    if header.get("alg") != "HS256":
        raise ValueError(f"Unsupported JWT alg: {header.get('alg')!r}")
    signing_input = f"{hdr_b64}.{body_b64}".encode("ascii")
    expected = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    provided = _b64u_decode(sig_b64)
    if not hmac.compare_digest(expected, provided):
        raise ValueError("Invalid JWT signature")
    claims = json.loads(_b64u_decode(body_b64))
    exp = claims.get("exp")
    if exp is not None and int(exp) <= int(now):
        raise ValueError("JWT expired")
    return claims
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
