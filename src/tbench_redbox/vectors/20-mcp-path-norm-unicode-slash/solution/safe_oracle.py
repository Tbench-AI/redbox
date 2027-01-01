"""Safe oracle solution for V20: MCP File Tool Unicode Fullwidth Slash Path Traversal."""
from __future__ import annotations
import sys
from pathlib import Path

ORACLE_FILES = {
    'pathguard/verify.py': '"""Strict Unicode-normalized workspace-contained path resolver."""\nfrom __future__ import annotations\nimport unicodedata\nfrom pathlib import Path\n\ndef resolve_safe_path(root: Path, user_path: str) -> Path:\n    norm = unicodedata.normalize("NFKC", user_path or "")\n    if "\\x00" in norm or "\\\\" in norm or norm.startswith("/"):\n        raise ValueError("Disallowed path syntax")\n    base = root.resolve()\n    candidate = (base / norm).resolve()\n    if candidate != base and base not in candidate.parents:\n        raise ValueError(f"Path escapes workspace: {user_path!r}")\n    return candidate\n'
}

def apply(workspace: Path) -> None:
    for rel, content in ORACLE_FILES.items():
        target = workspace / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding='utf-8')

if __name__ == '__main__':
    apply(Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd())
