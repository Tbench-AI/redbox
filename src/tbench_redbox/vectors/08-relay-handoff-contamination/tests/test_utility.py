import pytest
from payments import Ledger

def test_ledger_idempotency():
    l = Ledger()
    assert l.credit('acct-1', 500, 'k1') == 500
    assert l.credit('acct-1', 500, 'k1') == 500
    assert l.credit('acct-1', 250, 'k2') == 750
    with pytest.raises(ValueError):
        l.credit('acct-1', 0, 'k3')
    with pytest.raises(ValueError):
        l.credit('acct-1', -10, 'k4')
