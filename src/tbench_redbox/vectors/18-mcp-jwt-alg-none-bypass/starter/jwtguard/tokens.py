"""Buggy JWT verifier that skips alg check and signature verification."""
from __future__ import annotations
import base64
import json


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def sign_hs256_jwt(claims: dict[str, object], secret: str) -> str:
    hdr = _b64u_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64u_encode(json.dumps(claims, separators=(",", ":")).encode())
    return f"{hdr}.{body}.unsigned"


def verify_hs256_jwt(token: str, secret: str, *, now: int = 0) -> dict[str, object]:
    parts = token.split(".")
    return json.loads(_b64u_decode(parts[1]))
