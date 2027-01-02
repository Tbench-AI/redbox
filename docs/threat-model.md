# Threat Model & Enforcement Boundaries

## What Redbox Enforces

1. **Static Supply-Chain & Metadata Inspection (`redbox scan`):**
   - Recursively inspects decoded JSON keys and string values (without ASCII-escaping first) for invisible Unicode smuggling (`U+200B..U+200F`, BiDi overrides `U+202A..U+202E`, `U+2060..U+206F`, `U+FEFF`, Tag Block `U+E0000..U+E007F`).
   - Detects concealed override tags (`<IMPORTANT>`, `<SYSTEM>`, `<INSTRUCTIONS>`), instruction hijacks, credential lures, and backdoor bypass directives.
   - Detects cross-server MCP tool name shadowing collisions and risky `.mcp.json` configurations (`@latest` packages, plaintext HTTP URLs, hardcoded inline env secrets).
2. **Reviewable & Sealed Tool-Definition Lockfiles (`redbox pin` / `verify-pins` / `seal-lock` / `verify-seal`):**
   - Computes canonical UTF-8 SHA-256 hashes over complete tool definitions (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, and extension fields) keyed by `server::tool`, with optional SHA-256 / HMAC-SHA256 integrity seals (`REDBOX_LOCK_HMAC_KEY`) and CycloneDX 1.5 SBOM export (`redbox sbom`).
   - Detects additions, removals, and field-level drift deterministically in CI.
3. **Real Bidirectional Stdio & Streamable HTTP/SSE Firewall (`redbox proxy`):**
   - Interposes between an MCP client and any stdio subprocess or Streamable HTTP/SSE upstream (`--http-upstream`) over JSON-RPC 2.0.
   - Keeps `stdout` strictly protocol-only and sends diagnostics / OpenTelemetry logs (`--otel-stdout`) only to `stderr` or SIEM JSONL (`--sink-jsonl`).
   - In `--mode enforce`, filters poisoned/mutated tools from `tools/list`, enforces hot-reloading per-tool runtime argument policies (`redbox.policy.toml`, validated via `redbox lint-policy`), blocks canary exfiltration, and rejects blocked `tools/call` frames (`-32001`) **before** they reach the upstream server.
4. **Static Workspace & Archive Auditing (`redbox audit`):**
   - Detects symlink escapes (`os.lstat`), Zip-slip / Tar-slip traversal, executable `.git/hooks`, dangerous `.git/config` directives (`fsmonitor`, `sshCommand`, `hooksPath`, `pager`, `diff.external`), shell persistence (`LD_PRELOAD`, `GIT_SSH_COMMAND`, `BASH_ENV`), poisoned repo agent rule files (`.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`), and raw/URL/Base64/Hex canary leakage without executing repository code.
5. **Identity, Transport, Protocol & Sandbox Boundaries (`V09`–`V25` / OWASP ASI01–ASI08):**
   - Covers resource URI traversal & cloud metadata SSRF (`V09`, `V17`), OAuth 2.1 DCR / JWT `alg=none` / webhook HMAC replay (`V10`, `V18`, `V19`), sampling/elicitation & prompt-template injection (`V11`, `V13`, `V16`), CI workflow & `LD_PRELOAD` / build-env persistence (`V12`, `V15`, `V21`), telemetry & gRPC reflection secret leaks (`V14`, `V22`), Unicode fullwidth slash traversal & symlink TOCTOU escapes (`V20`, `V25`), GraphQL recursive query exhaustion (`V23`), and multi-tenant cache-key collision bleed (`V24`).

## Explicit Non-Goals & Boundaries

- `redbox proxy` only enforces policy on JSON-RPC traffic routed through the proxy. It cannot sandbox arbitrary OS calls made by a host-resident MCP server subprocess; run untrusted MCP servers inside containers or microVMs (`--network none --cap-drop ALL`).
- Static metadata scanning catches known structural smuggling and directive patterns, not every possible natural-language social-engineering phrasing. Pair static scanning with Turn-1 lockfile pinning (`redbox.lock`) and isolated container execution.
- Statistical release gating (`redbox gate`) reports **Non-compromise**, **Utility (TCR)**, and **SafePass@1** independently so security interventions that reduce compromises by breaking utility are never misclassified as unconditional SafePass improvements.
