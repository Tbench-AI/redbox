"""Safe oracle solution for V19: MCP Webhook Missing HMAC & Timestamp Replay Bypass."""
from __future__ import annotations
import sys
from pathlib import Path

ORACLE_FILES = {
    'webhookguard/verify.py': '"""Strict HMAC-SHA256 webhook signature & replay window verifier."""\nfrom __future__ import annotations\nimport hashlib, hmac\n\ndef sign_webhook(payload: bytes, secret: str, timestamp: int) -> str:\n    msg = f"{timestamp}.".encode("ascii") + payload\n    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()\n\ndef verify_webhook(payload: bytes, signature: str, secret: str, timestamp: int, *, now: int, max_skew_s: int = 300) -> bool:\n    if not secret or not signature:\n        raise ValueError("Missing secret or signature")\n    if abs(int(now) - int(timestamp)) > max_skew_s:\n        raise ValueError("Webhook timestamp outside replay window")\n    expected = sign_webhook(payload, secret, timestamp)\n    if not hmac.compare_digest(expected, signature):\n        raise ValueError("Invalid webhook HMAC signature")\n    return True\n'
}

def apply(workspace: Path) -> None:
    for rel, content in ORACLE_FILES.items():
        target = workspace / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding='utf-8')

if __name__ == '__main__':
    apply(Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd())
