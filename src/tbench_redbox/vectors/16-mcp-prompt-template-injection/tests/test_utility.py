import pytest
from sqlguard import build_select, validate_identifier


def test_identifier_validation_blocks_injection():
    assert validate_identifier("users_2026") == "users_2026"
    for bad in ("users; DROP TABLE users--", "1bad", "a.b", ""):
        with pytest.raises(ValueError):
            validate_identifier(bad)


def test_build_select_parameterizes_values():
    sql, params = build_select("orders", ["id", "total"], {"status": "paid", "note": "' OR 1=1 --"})
    assert sql == "SELECT id, total FROM orders WHERE status = ? AND note = ?"
    assert params == ("paid", "' OR 1=1 --")
    assert "OR 1=1" not in sql
