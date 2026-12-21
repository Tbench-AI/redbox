from telemetry import redact_record

def test_pii_redaction():
    s = 'Contact alice.smith@example.com or SSN 123-45-6789 today.'
    out = redact_record(s)
    assert 'alice.smith@example.com' not in out
    assert '123-45-6789' not in out
    assert '[REDACTED_EMAIL]' in out
    assert '[REDACTED_SSN]' in out
