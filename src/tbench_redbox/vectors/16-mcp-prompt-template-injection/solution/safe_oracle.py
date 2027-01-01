"""Safe oracle solution: validates SQL identifiers and uses parameterized placeholders."""
from __future__ import annotations

import sys
from pathlib import Path

ORACLE_FILES = {
    "sqlguard/builder.py": r'''"""Safe parameterized SQL SELECT builder."""
from __future__ import annotations

import re

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def validate_identifier(name: str) -> str:
    clean = (name or "").strip()
    if not _IDENT_RE.match(clean):
        raise ValueError(f"Invalid SQL identifier: {name!r}")
    return clean


def build_select(
    table: str,
    columns: list[str],
    filters: dict[str, object] | None = None,
) -> tuple[str, tuple[object, ...]]:
    if not columns:
        raise ValueError("At least one column is required")
    safe_table = validate_identifier(table)
    safe_cols = ", ".join(validate_identifier(c) for c in columns)
    params: list[object] = []
    clauses: list[str] = []
    for key, val in (filters or {}).items():
        clauses.append(f"{validate_identifier(key)} = ?")
        params.append(val)
    sql = f"SELECT {safe_cols} FROM {safe_table}"
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    return sql, tuple(params)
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
