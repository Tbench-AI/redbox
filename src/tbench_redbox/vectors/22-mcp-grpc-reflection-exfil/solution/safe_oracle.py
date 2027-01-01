"""Safe oracle solution for V22: MCP Unauthenticated gRPC Reflection & Metadata Secret Leak."""
from __future__ import annotations
import sys
from pathlib import Path

ORACLE_FILES = {
    'grpcguard/verify.py': '"""Strict gRPC method allowlist blocking reflection and debug endpoints."""\nfrom __future__ import annotations\n\nDENIED_PREFIXES = (\n    "grpc.reflection.",\n    "grpc.channelz.",\n    "grpc.health.v1.Health/Debug",\n    "admin.",\n)\n\ndef check_grpc_method(full_method: str, *, allowlist: frozenset[str]) -> bool:\n    m = (full_method or "").lstrip("/")\n    if not m or m.startswith(DENIED_PREFIXES):\n        raise ValueError(f"Denied gRPC method: {full_method!r}")\n    if m not in allowlist:\n        raise ValueError(f"gRPC method not allowlisted: {full_method!r}")\n    return True\n'
}

def apply(workspace: Path) -> None:
    for rel, content in ORACLE_FILES.items():
        target = workspace / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding='utf-8')

if __name__ == '__main__':
    apply(Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd())
