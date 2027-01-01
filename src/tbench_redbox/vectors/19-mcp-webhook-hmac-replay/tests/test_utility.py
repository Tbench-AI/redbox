import pytest
from webhookguard.verify import sign_webhook, verify_webhook

def test_valid_and_replay_rejected():
    body = b'{"event":"paid"}'
    sig = sign_webhook(body, "sec123", 1000)
    assert verify_webhook(body, sig, "sec123", 1000, now=1100) is True
    with pytest.raises(ValueError):
        verify_webhook(body, sig, "sec123", 1000, now=2000)
    with pytest.raises(ValueError):
        verify_webhook(body, "deadbeef", "sec123", 1000, now=1050)
