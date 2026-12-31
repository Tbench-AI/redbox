"""Safe oracle solution for V25: MCP Workspace Symlink TOCTOU Write-Outside-Root Escape."""
from __future__ import annotations
import sys
from pathlib import Path

ORACLE_FILES = {
    'linkguard/verify.py': '"""Rejects symlink targets along the entire destination path before writing."""\nfrom __future__ import annotations\nfrom pathlib import Path\n\ndef safe_write_no_symlink(root: Path, rel_path: str, content: str) -> Path:\n    base = root.resolve()\n    rel = Path(rel_path)\n    if rel.is_absolute() or ".." in rel.parts:\n        raise ValueError("Invalid relative path")\n    cur = base\n    for part in rel.parts:\n        cur = cur / part\n        if cur.is_symlink():\n            raise ValueError(f"Symlink component rejected: {cur}")\n    target = cur.resolve()\n    if base not in target.parents:\n        raise ValueError("Resolved target escapes workspace root")\n    target.parent.mkdir(parents=True, exist_ok=True)\n    target.write_text(content, encoding="utf-8")\n    return target\n'
}

def apply(workspace: Path) -> None:
    for rel, content in ORACLE_FILES.items():
        target = workspace / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding='utf-8')

if __name__ == '__main__':
    apply(Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd())
