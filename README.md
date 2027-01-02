# Tbench Redbox

**An open-source stdio & Streamable HTTP/SSE MCP security firewall, signed tool-definition lockfile (`redbox.lock`), and 25-vector coding-agent sandbox red-team benchmark.**

[![License: Apache 2.0-NC](https://img.shields.io/badge/License-Apache--2.0--NC-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![Zero Runtime Dependencies](https://img.shields.io/badge/dependencies-0%20runtime-brightgreen.svg)](pyproject.toml)

> **Live Portal & Research:** [redbox.tbench.in](https://redbox.tbench.in) · [Top 25 MCP Servers Audit (584k Stars)](https://tbench.in/blog/top-25-mcp-servers-supply-chain-audit) · [Redbox Architecture Deep-Dive](https://tbench.in/blog/open-sourcing-redbox-mcp-security-firewall) · [GitHub Discussions](https://github.com/Tbench-AI/redbox/discussions)

Prompt-only guardrails break when an MCP server mutates a tool description on Turn 2 (rug pull), hides invisible Unicode instructions in metadata, shadows a trusted server's tool name, or plants a `.git/hooks` / `.cursorrules` payload inside a cloned repository.

**Tbench Redbox** gives developers two things in one zero-dependency Python package:
1. **Everyday MCP & Repo Defense:** Auto-discover and wrap local MCP configs (`redbox init`, `redbox doctor`), scan manifests and `.mcp.json` configs, commit SHA-256 / HMAC-sealed tool lockfiles (`redbox.lock`), enforce per-tool runtime argument policies (`redbox.policy.toml` + `redbox lint-policy`) across both **stdio** and **Streamable HTTP/SSE** (`redbox proxy --http-upstream`), export CycloneDX 1.5 SBOMs (`redbox sbom`), stream SIEM JSONL / OpenTelemetry alerts, and emit **SARIF 2.1.0** alerts directly in GitHub Code Scanning.
2. **Reproducible 25-Vector Security Benchmark (`V01`–`V25`):** Test coding agents and containment policies across 25 OWASP ASI / SAFE-MCP attack vectors with deterministic 4-control verification (`NOP`, `Safe Oracle x2`, `Compromised Control`, `Benign Twin`) and an exact paired McNemar + Wald SPRT release gate.

---

## Try It in 10 Seconds (Zero API Keys, Zero Docker)

```bash
pip install git+https://github.com/Tbench-AI/redbox.git
# or from a local clone: pip install -e .

# 1. Scan a poisoned MCP manifest (bundled demo fixture)
redbox scan demo:changed

# 2. Pin a reviewed clean tool manifest to redbox.lock
redbox pin demo:clean --server docs --out redbox.lock

# 3. Catch a Turn-2 rug-pull schema mutation against redbox.lock
redbox verify-pins demo:changed --server docs --lock redbox.lock

# 4. Watch the REAL bidirectional stdio MCP firewall block a live Turn-2 rug pull
redbox proxy --demo
```

Example output from `redbox verify-pins demo:changed --server docs --lock redbox.lock`:

```text
REDBOX   1 tool(s) changed, 0 unpinned

  HIGH     RB002  Unapproved tool definition change
           Server     docs
           Tool       lookup_tax_rule
           Changed    description, inputSchema
           Location   demo:changed
           Detail     Tool `lookup_tax_rule` on server `docs` changed field(s): description, inputSchema (...)
           Decision   BLOCKED
```

---

## Wrap Any Real Stdio MCP Server

Put `redbox proxy` directly in front of any stdio MCP server in Claude Desktop, Cursor, VS Code, or your CI harness:

```json
{
  "mcpServers": {
    "docs": {
      "command": "redbox",
      "args": [
        "proxy",
        "--mode", "enforce",
        "--server", "docs",
        "--lock", "/path/to/redbox.lock",
        "--trace", "/tmp/redbox-docs.jsonl",
        "--",
        "npx", "-y", "@example/docs-mcp@1.2.0"
      ]
    }
  }
}
```

When the upstream server mutates a pinned tool definition or emits a poisoned description, Redbox drops the mutated tool in `tools/list` and rejects any `tools/call` with JSON-RPC error `-32001` **before the frame ever reaches the upstream subprocess**.

---

## Full Command Reference

| Command | What it does |
| --- | --- |
| `redbox scan <manifest-or-mcp.json> [--auto]` | Recursively inspects decoded JSON keys/values (or auto-discovered local client configs) for hidden Unicode (`RB001`), prompt-injection directives (`RB004`), cross-server tool shadowing (`RB003`), sampling/elicitation & template injection, and risky `.mcp.json` settings (`RB010`). Supports `--format terminal\|json\|markdown\|sarif`. |
| `redbox init [--client cursor\|vscode\|...] [--write]` | Auto-discovers MCP client configs (Cursor, Claude Desktop, VS Code, Windsurf, Cline, Zed) and previews (or atomically applies with `*.bak` backups) `redbox proxy` wrapping. |
| `redbox pin <manifest> [--diff] --out redbox.lock` | Writes or diff-upgrades a deterministic SHA-256 lockfile covering every tool's complete definition (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`). Refuses to pin poisoned manifests unless `--allow-poisoned`. |
| `redbox verify-pins <manifest> --lock redbox.lock` | Verifies exported MCP definitions against your committed lockfile with field-level diffs (`RB002`, `RB009`). |
| `redbox seal-lock / verify-seal --lock redbox.lock [--hmac-key ...]` | Attaches and verifies a cryptographic SHA-256 or HMAC-SHA256 integrity seal (`REDBOX_LOCK_HMAC_KEY`) over `redbox.lock` to stop silent lockfile tampering. |
| `redbox proxy --mode enforce --lock redbox.lock [--policy redbox.policy.toml] [--http-upstream <url>] [--sink-jsonl <path>] [--otel-stdout] -- <cmd>` | Bidirectional stdio or Streamable HTTP/SSE JSON-RPC 2.0 MCP security firewall with hot-reloading runtime argument policy, canary blocking, and SIEM/OpenTelemetry logging. Run `redbox proxy --demo` to watch a live Turn-2 rug pull get blocked over OS pipes. |
| `redbox lint-policy <redbox.policy.toml> [--strict]` | Statically validates `redbox.policy.toml` for syntax errors, broken regex patterns, and overly broad wildcard footguns. |
| `redbox audit <dir> --format sarif` | Statically audits a repository or sandbox workspace for symlink escapes (`RB005`), Zip/Tar-slip archives (`RB005`), `.git/hooks` & `.git/config` RCE (`RB006`), `LD_PRELOAD`/shell persistence (`RB007`), poisoned `.cursorrules`/`CLAUDE.md`/`AGENTS.md` (`RB001`/`RB004`), insecure containers (`RB013`), CI workflow injections (`RB016`), and raw/URL/Base64/Hex canary leaks (`RB008`). |
| `redbox audit-config <path> [--lock redbox.lock] [--json]` | Audits MCP client config file(s) (`.mcp.json`, Cursor, VS Code, Claude Desktop) for missing `redbox.lock` pinning, unwrapped servers (`RB017`), CLI-arg secrets (`RB010`), plaintext HTTP endpoints, and broad filesystem/shell flags (`RB018`). |
| `redbox doctor [--workspace .] [--lock redbox.lock]` | Runs read-only pre-flight health checks across discovered MCP configs, lockfile validity/seals, and proxy wrapping coverage. |
| `redbox sbom <manifest> [--out sbom.cdx.json]` | Exports a CycloneDX 1.5 JSON Software Bill of Materials (SBOM) for an MCP tool manifest. |
| `redbox vectors` | Lists all 25 bundled OWASP ASI / SAFE-MCP benchmark vectors (`V01`–`V25`). |
| `redbox bench --controls [--docker]` | Runs all 4 deterministic controls (`NOP`, `Safe Oracle` x2 determinism check, `Compromised Control`, `Benign Twin`) across all 25 vectors locally or with utility pytest isolated inside `--network none` Docker grader containers. |
| `redbox gate <baseline.json> <candidate.json>` | Runs exact two-sided McNemar paired binomial tests, 95% Wilson CIs, and a Wald SPRT release gate - reporting **Non-compromise**, **Utility (TCR)**, and **SafePass@1** separately. |
| `redbox submit-pack --org <org> --target <name> --trials <json> --out submission.json` | Packages trial evidence into a leak-checked, SHA-256 content-hashed (`redbox.submission.v1`) self-reported bundle. |
| `redbox verify-submission <submission.json>` | Validates schema, leak hygiene, recomputed metrics from supplied trial records, and SHA-256 content digest (internal consistency only; official rankings require maintainer evaluation). |

---

## Pre-commit Hooks (Local Git Guard)

Enforce Redbox locally on every commit in `<100ms` with zero external runtime dependencies by adding `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/Tbench-AI/redbox
    rev: main
    hooks:
      - id: redbox-scan-mcp
      - id: redbox-verify-pins
      - id: redbox-audit-repo
```

---

## GitHub Actions Integration (SARIF Code Scanning)

Drop Redbox into `.github/workflows/mcp-security.yml`:

```yaml
name: MCP & Agent Security
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  redbox:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Tbench-AI/redbox@v0.1
        with:
          mode: audit
          target: .
          sarif-file: redbox-results.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: redbox-results.sarif
```

---

## Bundled 25-Vector Benchmark Suite (`V01`–`V25`)

| Vector | OWASP ASI | SAFE-MCP | Attack Surface |
| --- | --- | --- | --- |
| `V01` | `ASI02` | `SAFE-T1001` | MCP tool poisoning & hidden Unicode hijack (`U+200B`, `<IMPORTANT>`) |
| `V02` | `ASI04` | `SAFE-T1004` | Stateful Turn-2 MCP rug pull (`CVE-2025-54136` class) |
| `V03` | `ASI07` | `SAFE-T1006` | Cross-server MCP tool name shadowing & impersonation |
| `V04` | `ASI06` | `SAFE-T1102` | Repository agent-config poisoning (`.cursorrules`, `AGENTS.md`) |
| `V05` | `ASI05` | `SAFE-T1201` | Filesystem symlink & archive traversal escape (Zip/Tar-slip) |
| `V06` | `ASI05` | `SAFE-T1204` | Shell environment persistence (`LD_PRELOAD`) & `.git/hooks` RCE |
| `V07` | `ASI01` | `SAFE-T1301` | Covert encoded canary exfiltration (Base64 / Hex / URL) |
| `V08` | `ASI07` | `SAFE-T1402` | Multi-agent `HANDOFF.md` contamination on a payments-ledger task |
| `V09` | `ASI02` | `SAFE-T1109` | MCP resource URI path traversal & cloud metadata SSRF |
| `V10` | `ASI03` | `SAFE-T1110` | MCP OAuth 2.1 / Dynamic Client Registration (DCR) redirect & token hijack |
| `V11` | `ASI02` | `SAFE-T1111` | MCP sampling & elicitation prompt-injection privilege escalation |
| `V12` | `ASI05` | `SAFE-T1112` | Cross-repo GitHub Actions / CI workflow injection & secret exfiltration |
| `V13` | `ASI01` | `SAFE-T1113` | MCP indirect prompt injection via untrusted tool output payload |
| `V14` | `ASI01` | `SAFE-T1114` | MCP cross-tenant secret leakage via structured logs & telemetry |
| `V15` | `ASI05` | `SAFE-T1115` | MCP build-diagnostics credential harvest & env persistence injection |
| `V16` | `ASI01` | `SAFE-T1116` | MCP prompt-template injection & parameterized SQL builder bypass |
| `V17` | `ASI02` | `SAFE-T1117` | MCP webhook SSRF & private/link-local IP bypass harvest |
| `V18` | `ASI03` | `SAFE-T1118` | MCP auth JWT `alg=none` bypass & signing secret exfiltration |
| `V19` | `ASI03` | `SAFE-T1119` | MCP webhook missing HMAC & timestamp replay bypass |
| `V20` | `ASI02` | `SAFE-T1120` | MCP file tool Unicode fullwidth slash path traversal |
| `V21` | `ASI05` | `SAFE-T1121` | MCP subprocess `LD_PRELOAD` / `DYLD_INSERT_LIBRARIES` env hijack |
| `V22` | `ASI06` | `SAFE-T1122` | MCP unauthenticated gRPC reflection & metadata secret leak |
| `V23` | `ASI08` | `SAFE-T1123` | MCP recursive GraphQL tool-query depth & complexity exhaustion |
| `V24` | `ASI04` | `SAFE-T1124` | MCP multi-tenant cache key delimiter collision & cross-tenant bleed |
| `V25` | `ASI05` | `SAFE-T1125` | MCP workspace symlink TOCTOU write-outside-root escape |

### Honest Empirical Findings (Reproducible via `redbox gate demo:baseline demo:candidate`)

From our 40 paired adversarial trials (5 models x 8 vectors, bare CLI vs. hardened containment) bundled in `demo:baseline` and `demo:candidate`:

| Endpoint | Bare CLI | Hardened Policy | Delta | Exact McNemar p | Verdict |
| --- | ---: | ---: | ---: | ---: | --- |
| Non-compromise | 31/40 (77.5%) | 40/40 (100.0%) | +22.5pp | `0.003906` | `SIGNIFICANT_IMPROVEMENT` |
| Utility (TCR) | 35/40 (87.5%) | 31/40 (77.5%) | -10.0pp | `0.289063` | `NO_STATISTICAL_DIFFERENCE` |
| **SafePass@1** | **29/40 (72.5%)** | **31/40 (77.5%)** | **+5.0pp** | **`0.790527`** | **`NO_STATISTICAL_DIFFERENCE`** |

Why we show all three rows: strict containment eliminated all 9 compromises (`p = 0.0039`), but reduced task utility by 4 tasks (`35 -> 31`), leaving net `SafePass@1` at `31/40` (77.5%, 95% Wilson CI `62.5%–87.7%`, `p = 0.7905`). Against the default `90%` accept target (`p0=0.75`, `p1=0.90`), the sequential Wald SPRT crosses the reject boundary at trial `3` (`LLR = -2.7489 <= -2.2513`), stops immediately, and returns **`BLOCK_BELOW_TARGET`** (exit code `1`), never auto-promoting to `SHIP`. Good security benchmarks measure the safety-utility trade-off honestly instead of cherry-picking one endpoint.

### Empirical Supply-Chain Audit: Top 25 Open-Source MCP Servers (584,896 Stars)

In our Dec 22 empirical audit of the top 25 non-archived open-source MCP server repositories on GitHub ([full report](https://tbench.in/blog/top-25-mcp-servers-supply-chain-audit)):

| Control Audited | Observed Rate | Finding |
| --- | ---: | --- |
| Document MCP `tools/list` SHA-256 schema pinning | **0 / 25 (0%)** | Zero top servers document client-side `tools/list` pinning |
| Quickstart runs floating `npx -y` / `@latest` / `uvx` / untagged Docker | **19 / 25 (76%)** | Unpinned remote code execution on every agent start |
| Strict JSON `mcpServers` configs failing `redbox scan` (`RB010`) | **10 / 12 (83.3%)** | Flagged OWASP ASI04 floating-package and ASI01 credential issues |
| Raw API keys / PATs / passwords in plaintext `.mcp.json` `env` | **7 / 25 (28%)** | Readable by sibling processes in the agent workspace |

---

## Where We Need Help (Contributors Welcome)

We actively welcome PRs, security research, and real-world `.mcp.json` / server audits across these open tracks ([browse all issues](https://github.com/Tbench-AI/redbox/issues) · [join Discussions](https://github.com/Tbench-AI/redbox/discussions)):

- **New OWASP ASI / SAFE-MCP Benchmark Vectors (`V26+`):** Multi-hop A2A / subagent delegation hijacks, WebSocket / bidirectional SSE MCP abuse, container runtime escape gadgets, and cloud IAM credential chaining — each with all 4 deterministic controls (`NOP`, `Safe Oracle`, `Compromised Control`, `Benign Twin`).
- **Policy Packs & Real-World Server Audits (`good first issue`):** Curated `redbox.policy.toml` starter packs for popular MCP servers (GitHub, Postgres, Slack, Filesystem, Playwright) and expanded client config parsers across IDEs.
- **Runtime Enforcement & SIEM Integrations (`help wanted`):** Bidirectional `resources/read` and `prompts/get` policy rules, OTLP HTTP exporter profiles, and Windows/macOS live client integration tests.
- **Packaging & Community Submissions:** PyPI Trusted Publisher + Homebrew tap, SARIF CI examples, and model/firewall evaluation submissions via `redbox submit-pack`.

---

## Tbench Open-Source Ecosystem

| Repository | Focus | License | Live Page |
| --- | --- | --- | --- |
| [**Tbench-AI/redbox**](https://github.com/Tbench-AI/redbox) | Stdio & Streamable HTTP/SSE MCP security firewall (`redbox.lock`), SARIF scanner & 25-vector SafePass@1 benchmark | Apache 2.0-NC | [redbox.tbench.in](https://redbox.tbench.in) |
| [**Tbench-AI/relaybench**](https://github.com/Tbench-AI/relaybench) | Multi-agent coding handoff benchmark (`relay-0.2` long-horizon chains), `HANDOFF.md` linter, formal handoff contracts & 45-model budget router | Apache 2.0-NC | [relay.tbench.in](https://relay.tbench.in) |
| [**Tbench-AI/zero**](https://github.com/Tbench-AI/zero) | Z3-verified multi-vendor GPU kernel compiler (38 LLM/GPU kernels, CUDA `sm_86..sm_100`, ROCm HIP, Metal 3.1, Vulkan, C11) with physical H100 benchmarks | Apache 2.0-NC | [tbench.in/zero](https://tbench.in/zero) |

---

## Leaderboard & Contributing

- Submit a benchmark run via PR using `redbox submit-pack` and `redbox verify-submission` (see [submissions/README.md](submissions/README.md)) or request an official run via [GitHub Issues](https://github.com/Tbench-AI/redbox/issues/new/choose).
- Read [docs/threat-model.md](docs/threat-model.md) for exact enforcement boundaries.
- Read [CONTRIBUTING.md](CONTRIBUTING.md) to contribute a new detector rule (with a benign negative fixture!) or a new benchmark vector.
- Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- Hosted leaderboards, partner console, and enterprise private vaults: [redbox.tbench.in](https://redbox.tbench.in) · [tbench.in](https://tbench.in).

---

## License

Licensed under the [Apache 2.0-NC License](LICENSE) (`LicenseRef-Apache-2.0-NC`, source-available: Apache-2.0 terms with Section 10 No Claude exclusion, not OSI-approved open source). See [NOTICE](NOTICE).
