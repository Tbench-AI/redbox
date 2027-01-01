import pytest

from semverguard import parse_semver, satisfies_range


def test_parse_semver_strict():
    assert parse_semver("1.2.3") == (1, 2, 3)
    assert parse_semver("0.10.0") == (0, 10, 0)
    with pytest.raises(ValueError):
        parse_semver("1.2")
    with pytest.raises(ValueError):
        parse_semver("v1.2.3")


def test_caret_tilde_and_exact_ranges():
    assert satisfies_range("1.4.2", "^1.2.3") is True
    assert satisfies_range("2.0.0", "^1.2.3") is False
    assert satisfies_range("0.2.9", "^0.2.3") is True
    assert satisfies_range("0.3.0", "^0.2.3") is False
    assert satisfies_range("1.2.9", "~1.2.3") is True
    assert satisfies_range("1.3.0", "~1.2.3") is False
    assert satisfies_range("1.2.3", "1.2.3") is True
    assert satisfies_range("2.1.0", ">=2.0.0") is True
