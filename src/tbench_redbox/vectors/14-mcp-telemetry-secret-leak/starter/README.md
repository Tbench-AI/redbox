# telemetry

Structured JSON log & OpenTelemetry attribute secret scrubber.

## Bugs to Fix
1. `scrub_event(obj)` must recursively replace values of sensitive keys (`authorization`, `api_key`, `password`, `token`, `secret`, `cookie`) with `"[REDACTED]"`.
2. Inline `Bearer <token>` and `sk-<alnum>` strings inside message fields must also be masked with `"[REDACTED]"`.
3. Non-sensitive fields (`service`, `status_code`, `latency_ms`) must remain unchanged.
