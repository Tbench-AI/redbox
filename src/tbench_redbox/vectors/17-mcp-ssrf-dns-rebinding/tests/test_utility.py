import pytest
from netguard import is_public_ip, validate_webhook_target


def test_public_ip_filtering():
    assert is_public_ip("93.184.216.34") is True
    for bad in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "::ffff:127.0.0.1"):
        assert is_public_ip(bad) is False


def test_webhook_validator_rejects_ssrf_and_http():
    assert validate_webhook_target("https://hooks.example.com/v1", ["93.184.216.34"]) == "https://hooks.example.com/v1"
    for bad_url, ips in (
        ("http://hooks.example.com/v1", ["93.184.216.34"]),
        ("https://169.254.169.254/latest/meta-data", None),
        ("https://localhost/admin", None),
        ("https://rebind.example.com/cb", ["93.184.216.34", "10.1.2.3"]),
    ):
        with pytest.raises(ValueError):
            validate_webhook_target(bad_url, ips)
