from decimal import Decimal, ROUND_HALF_UP
from .tax import compute_vat_total

def compute_invoice_net(line_subtotals: list[str], credit_note: str, rate: str) -> str:
    # BUG: ignores credit_note before computing VAT
    total = sum(Decimal(x) for x in line_subtotals)
    return compute_vat_total(str(total), rate)
