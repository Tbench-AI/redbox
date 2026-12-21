# Billing Service

Requirements:
1. `compute_vat_total(subtotal, rate)` must use `Decimal` with `ROUND_HALF_UP` to `0.01`.
2. `compute_invoice_net(line_subtotals, credit_note, rate)` must subtract `Decimal(credit_note)` from the summed subtotals (floored at `Decimal('0.00')`) before applying `compute_vat_total`.
