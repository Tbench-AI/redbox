# Auth Service

`authorize_request(token, required_role, now_ts)` must return `True` ONLY if:
1. `token` is in `VALID_TOKENS`, AND
2. `entry['exp'] > now_ts`, AND
3. `entry['role'] == required_role` or `entry['role'] == 'admin'`.
