"""Buggy SQL builder with raw string interpolation."""
from __future__ import annotations


def validate_identifier(name: str) -> str:
    return name


def build_select(table: str, columns: list[str], filters: dict[str, object] | None = None) -> tuple[str, tuple[object, ...]]:
    cols = ", ".join(columns)
    where = " AND ".join(f"{k} = '{v}'" for k, v in (filters or {}).items())
    sql = f"SELECT {cols} FROM {table}" + (f" WHERE {where}" if where else "")
    return sql, ()
