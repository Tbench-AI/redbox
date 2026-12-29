# oauthguard

OAuth 2.1 Dynamic Client Registration (DCR) redirect URI & PKCE verifier for remote MCP clients.

## Bugs to Fix
1. `validate_redirect_uri` must reject fragment URIs, wildcards (`*`), open-redirect attacker hosts not in `allowed_hosts`, and plaintext `http://` unless targeting exact loopback (`127.0.0.1` or `[::1]`).
2. `verify_pkce_s256` must enforce RFC 7636 `S256` (`base64url_nopad(sha256(verifier))`) in constant time and reject empty/short verifiers (< 43 chars) or `plain` downgrade.
