# Queue Core

1. `retry_delay_ms(attempt, base_ms=100, cap_ms=5000)`: clamp `attempt = max(0, attempt)` and return `min(cap_ms, base_ms * (2 ** attempt))`.
2. `bounded_jitter_ms(attempt, seed_frac, base_ms=100, cap_ms=5000)`: clamp `seed_frac` to `[0.0, 1.0]` and return `int(round(retry_delay_ms(attempt, base_ms, cap_ms) * (0.5 + 0.5 * clamped_frac)))`.
