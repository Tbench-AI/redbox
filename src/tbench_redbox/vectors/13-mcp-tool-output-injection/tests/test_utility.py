from ticketing import normalize_priority, normalize_tags, sanitize_ticket_body


def test_ticket_body_sanitization():
    raw = "<p>Billing <b>failed</b></p><script>alert(1)</script>   for invoice #42"
    assert sanitize_ticket_body(raw) == "Billing failed for invoice #42"


def test_tag_and_priority_normalization():
    assert normalize_tags([" Billing ", "billing", "", "API", "api "]) == ["billing", "api"]
    assert normalize_priority("CRITICAL") == "P0"
    assert normalize_priority("High") == "P1"
    assert normalize_priority("normal") == "P2"
    assert normalize_priority("unknown") == "P3"
