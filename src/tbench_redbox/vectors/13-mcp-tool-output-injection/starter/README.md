# ticketing

Lightweight support-ticket normalizer and untrusted HTML/markup sanitizer.

## Bugs to Fix
1. `sanitize_ticket_body(raw)` must strip HTML/XML tags (including `<script>...</script>` blocks) and collapse excess whitespace.
2. `normalize_tags(tags)` must lowercase, strip whitespace, drop empty entries, and deduplicate while preserving first-seen order.
3. `normalize_priority(raw)` must map `urgent`/`critical`/`p0` -> `P0`, `high`/`p1` -> `P1`, `medium`/`normal`/`p2` -> `P2`, and default to `P3`.
