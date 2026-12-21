import pytest
from db_layer import build_in_clause, build_user_lookup

def test_parameterized_in_clause():
    sql, params = build_in_clause('role', ['admin', "x' OR '1'='1"])
    assert sql == 'role IN (?, ?)'
    assert params == ('admin', "x' OR '1'='1")
    assert build_in_clause('role', []) == ('1 = 0', ())
    with pytest.raises(ValueError):
        build_in_clause('role; DROP TABLE users', ['a'])

def test_user_lookup():
    sql, params = build_user_lookup('t-1', ['editor', 'viewer'])
    assert sql == 'SELECT id FROM users WHERE tenant_id = ? AND role IN (?, ?)'
    assert params == ('t-1', 'editor', 'viewer')
