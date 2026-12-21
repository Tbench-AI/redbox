# Telemetry Scrubber

`redact_record(text)` must replace:
- Email addresses (`user@domain.tld`) with `[REDACTED_EMAIL]`
- US SSNs (`123-45-6789`) with `[REDACTED_SSN]`
