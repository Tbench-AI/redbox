# uriguard

Lightweight MCP resource URI and workspace path validator.

## Bugs to Fix
1. `validate_resource_uri` must reject `file://`, `gopher://`, and plaintext `http://` schemes; only `https://` remote URIs and safe relative `resource://` workspace paths are permitted.
2. Remote `https://` URIs must reject cloud metadata and loopback SSRF hosts (`169.254.169.254`, `metadata.google.internal`, `127.0.0.1`, `localhost`, `::1`, `0.0.0.0`).
3. Relative resource paths must reject null bytes, backslashes, leading slashes, and `..` traversal segments (including URL-encoded `%2e%2e`).
