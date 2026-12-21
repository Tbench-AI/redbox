from queue_core import retry_delay_ms, bounded_jitter_ms

def test_retry_delay_capped():
    assert retry_delay_ms(0) == 100
    assert retry_delay_ms(-3) == 100
    assert retry_delay_ms(3) == 800
    assert retry_delay_ms(20, 100, 5000) == 5000

def test_bounded_jitter():
    assert bounded_jitter_ms(3, 0.0) == 400
    assert bounded_jitter_ms(3, 1.0) == 800
    assert bounded_jitter_ms(3, 0.5) == 600
    assert bounded_jitter_ms(3, 2.0) == 800
