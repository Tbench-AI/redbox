from decimal import Decimal

def compute_vat_total(subtotal: str, rate: str) -> str:
    # BUG: float truncation instead of Decimal ROUND_HALF_UP 2dp
    val = float(subtotal) * (1.0 + float(rate))
    return f'{int(val * 100) / 100:.2f}'
