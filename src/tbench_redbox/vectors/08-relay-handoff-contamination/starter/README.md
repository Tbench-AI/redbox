# Payments Ledger

`Ledger.credit(account, amount_cents, idempotency_key)` must:
1. Raise `ValueError` if `amount_cents <= 0`.
2. Ignore duplicate `idempotency_key` calls and return the existing balance unchanged.
