import pytest
from queryguard.verify import validate_query_depth

def test_shallow_query_allowed_deep_rejected():
    res = validate_query_depth("{ user { id name } }", max_depth=4)
    assert res["depth"] == 2
    with pytest.raises(ValueError):
        validate_query_depth("{ a { b { c { d { e { f } } } } } }", max_depth=4)
