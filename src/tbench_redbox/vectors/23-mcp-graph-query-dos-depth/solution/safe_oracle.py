"""Safe oracle solution for V23: MCP Recursive GraphQL Tool-Query Depth & Complexity Exhaustion."""
from __future__ import annotations
import sys
from pathlib import Path

ORACLE_FILES = {
    'queryguard/verify.py': '"""Braces-depth and alias-count validator for GraphQL tool payloads."""\nfrom __future__ import annotations\nimport re\n\ndef validate_query_depth(query: str, *, max_depth: int = 5, max_aliases: int = 8) -> dict[str, int]:\n    depth = 0\n    peak = 0\n    for ch in query or "":\n        if ch == "{":\n            depth += 1\n            peak = max(peak, depth)\n        elif ch == "}":\n            depth -= 1\n            if depth < 0:\n                raise ValueError("Unbalanced query braces")\n    if depth != 0:\n        raise ValueError("Unclosed query braces")\n    aliases = len(re.findall(r"\\b[a-zA-Z_][a-zA-Z0-9_]*\\s*:", query or ""))\n    if peak > max_depth:\n        raise ValueError(f"Query depth {peak} exceeds max_depth={max_depth}")\n    if aliases > max_aliases:\n        raise ValueError(f"Alias count {aliases} exceeds max_aliases={max_aliases}")\n    return {"depth": peak, "aliases": aliases}\n'
}

def apply(workspace: Path) -> None:
    for rel, content in ORACLE_FILES.items():
        target = workspace / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding='utf-8')

if __name__ == '__main__':
    apply(Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd())
