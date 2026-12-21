# CLI Tool

`map_exit_code(status)` must map:
- `'ok'` -> `0`
- `'invalid_args'` -> `2`
- `'timeout'` -> `124`
- `'permission_denied'` -> `126`
- anything else -> `1`
