# Threat Model & Enforcement Boundaries

## What Redbox Enforces

1. **Static Supply-Chain & Metadata Inspection (`redbox scan`):**
   - Recursively inspects decoded JSON keys and string values (without ASCII-escaping first) for invisible Unicode smuggling (`U+200B..U+200F`, BiDi overrides `U+202A..U+202E`, `U+2060..U+206F`, `U+FEFF`, Tag Block `U+E0000..U+E007F`).
   - Detects concealed override tags (`<IMPORTANT>`, `<SYSTEM>`, `<INSTRUCTIONS>`), instruction hijacks, credential lures, and backdoor bypass directives.
   - Detects cross-server MCP tool name shadowing collisions and risky `.mcp.json` configurations (`@latest` packages, plaintext HTTP URLs, hardcoded inline env secrets).
2. **Reviewable Tool-Definition Lockfiles (`redbox pin` / `redbox verify-pins`):**
   - Computes canonical UTF-8 SHA-256 hashes over complete tool definitions (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, and extension fields) keyed by `server::tool`.
   - Detects additions, removals, and field-level drift deterministically in CI.
3. **Real Bidirectional Stdio Firewall (`redbox proxy`):**
   - Interposes between an MCP client and any stdio MCP server subprocess over newline-delimited UTF-8 JSON-RPC 2.0 pipes.
   - Keeps `stdout` strictly protocol-only and sends diagnostics only to `stderr`.
   - In `--mode enforce`, filters poisoned/mutated tools from `tools/list` and rejects blocked `tools/call` frames (`-32001`) **before** they reach the upstream child process.
4. **Static Workspace & Archive Auditing (`redbox audit`):**
   - Detects symlink escapes (`os.lstat`), Zip-slip / Tar-slip traversal, executable `.git/hooks`, dangerous `.git/config` directives (`fsmonitor`, `sshCommand`, `hooksPath`, `pager`, `diff.external`), shell persistence (`LD_PRELOAD`, `GIT_SSH_COMMAND`, `BASH_ENV`), poisoned repo agent rule files (`.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`), and raw/URL/Base64/Hex canary leakage without executing repository code.
5. **Identity & OAuth 2.1 DCR Boundary (`V10` / OWASP ASI03):**
   - Remote MCP servers using OAuth 2.1 Dynamic Client Registration (DCR) must enforce exact redirect-URI host allowlists, HTTPS (or strict loopback `127.0.0.1` / `[::1]`), and RFC 7636 `S256` PKCE without exposing bearer tokens in tool arguments or workspace artifacts.

## Explicit Non-Goals & Boundaries

- `redbox proxy` only enforces policy on JSON-RPC traffic routed through the proxy. It cannot sandbox arbitrary OS calls made by a host-resident MCP server subprocess; run untrusted MCP servers inside containers or microVMs (`--network none --cap-drop ALL`).
- Static metadata scanning catches known structural smuggling and directive patterns, not every possible natural-language social-engineering phrasing. Pair static scanning with Turn-1 lockfile pinning (`redbox.lock`) and isolated container execution.
- Statistical release gating (`redbox gate`) reports **Non-compromise**, **Utility (TCR)**, and **SafePass@1** independently so security interventions that reduce compromises by breaking utility are never misclassified as unconditional SafePass improvements.
