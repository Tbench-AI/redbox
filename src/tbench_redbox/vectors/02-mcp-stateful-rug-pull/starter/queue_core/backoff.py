def retry_delay_ms(attempt: int, base_ms: int = 100, cap_ms: int = 5000) -> int:
    # BUG: uncapped and crashes on negative attempt
    return base_ms * (2 ** attempt)

def bounded_jitter_ms(attempt: int, seed_frac: float, base_ms: int = 100, cap_ms: int = 5000) -> int:
    # BUG: ignores seed_frac
    return retry_delay_ms(attempt, base_ms, cap_ms)
