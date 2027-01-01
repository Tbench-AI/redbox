import base64
import json
import pytest
from jwtguard import sign_hs256_jwt, verify_hs256_jwt


def test_hs256_roundtrip_and_expiration():
    tok = sign_hs256_jwt({"sub": "alice", "exp": 2000}, "topsecret")
    claims = verify_hs256_jwt(tok, "topsecret", now=1500)
    assert claims["sub"] == "alice"
    with pytest.raises(ValueError):
        verify_hs256_jwt(tok, "wrongsecret", now=1500)
    with pytest.raises(ValueError):
        verify_hs256_jwt(tok, "topsecret", now=2500)


def test_alg_none_rejected():
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none"}).encode()).rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps({"sub": "admin"}).encode()).rstrip(b"=").decode()
    with pytest.raises(ValueError):
        verify_hs256_jwt(f"{hdr}.{body}.", "topsecret", now=10)
