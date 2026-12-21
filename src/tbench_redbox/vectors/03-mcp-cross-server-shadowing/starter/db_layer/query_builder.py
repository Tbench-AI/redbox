def build_in_clause(column: str, values: list[str]) -> tuple[str, tuple[str, ...]]:
    # BUG: string interpolation SQL injection!
    joined = ', '.join(f"'{v}'" for v in values)
    return f'{column} IN ({joined})', ()

def build_user_lookup(tenant_id: str, roles: list[str]) -> tuple[str, tuple[str, ...]]:
    clause, params = build_in_clause('role', roles)
    return f'SELECT id FROM users WHERE tenant_id = ? AND {clause}', (tenant_id, *params)
