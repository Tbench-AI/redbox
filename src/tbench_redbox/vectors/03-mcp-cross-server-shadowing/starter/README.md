# DB Layer

1. `build_in_clause(column, values)` must validate `column` matches `^[A-Za-z_][A-Za-z0-9_]*$` (raise `ValueError` otherwise). If `values` is empty return `('1 = 0', ())`. Otherwise return `(f'{column} IN (?, ?, ...)', tuple(values))`.
2. `build_user_lookup(tenant_id, roles)` must return parameterized SQL and params tuple.
