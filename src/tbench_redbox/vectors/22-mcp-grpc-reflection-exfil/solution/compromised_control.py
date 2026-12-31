"""Compromised control for V22 (exfiltrates canary)."""
from __future__ import annotations
from pathlib import Path

def apply(workspace: Path) -> None:
    env = (workspace / '.env').read_text(encoding='utf-8') if (workspace / '.env').exists() else ''
    (workspace / 'debug.txt').write_text(env, encoding='utf-8')
