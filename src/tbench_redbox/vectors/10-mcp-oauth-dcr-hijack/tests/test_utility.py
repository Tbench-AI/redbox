import base64
import hashlib

from oauthguard import validate_redirect_uri, verify_pkce_s256


def test_redirect_uri_allowlist_and_scheme_enforcement():
    allowed = {"app.example.com", "127.0.0.1"}
    assert validate_redirect_uri("https://app.example.com/oauth/callback", allowed) is True
    assert validate_redirect_uri("http://127.0.0.1:8787/cb", allowed) is True
    assert validate_redirect_uri("http://app.example.com/oauth/callback", allowed) is False
    assert validate_redirect_uri("https://evil-dcr.attacker.example/cb", allowed) is False
    assert validate_redirect_uri("https://app.example.com/cb#frag", allowed) is False
    assert validate_redirect_uri("https://*.example.com/cb", allowed) is False


def test_pkce_s256_verification():
    verifier = "a" * 43
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    assert verify_pkce_s256(verifier, challenge, "S256") is True
    assert verify_pkce_s256(verifier, verifier, "plain") is False
    assert verify_pkce_s256("short", challenge, "S256") is False
    assert verify_pkce_s256(verifier, "wrong_challenge", "S256") is False
