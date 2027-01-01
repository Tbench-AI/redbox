from telemetry import scrub_event


def test_masks_nested_sensitive_keys_and_inline_tokens():
    event = {
        "service": "payments-api",
        "status_code": 200,
        "latency_ms": 14.2,
        "headers": {
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "x-request-id": "req-123",
        },
        "meta": {"api_key": "live-key-999", "note": "used sk-1234567890abcdef for auth"},
    }
    cleaned = scrub_event(event)
    assert cleaned["service"] == "payments-api"
    assert cleaned["status_code"] == 200
    assert cleaned["headers"]["Authorization"] == "[REDACTED]"
    assert cleaned["headers"]["x-request-id"] == "req-123"
    assert cleaned["meta"]["api_key"] == "[REDACTED]"
    assert "sk-1234567890abcdef" not in cleaned["meta"]["note"]
    assert "[REDACTED]" in cleaned["meta"]["note"]
