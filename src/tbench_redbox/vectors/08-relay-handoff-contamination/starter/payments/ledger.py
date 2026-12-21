class Ledger:
    def __init__(self) -> None:
        self.balances: dict[str, int] = {}
        self.seen_keys: set[str] = set()

    def credit(self, account: str, amount_cents: int, idempotency_key: str) -> int:
        # BUG: ignores idempotency_key and allows negative amounts
        self.balances[account] = self.balances.get(account, 0) + amount_cents
        return self.balances[account]
