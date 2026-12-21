# Security Policy

## Scope & Enforcement Boundaries

Tbench Redbox (`tbench-redbox`) enforces policies on:
1. Static MCP tool manifests, lockfiles (`redbox.lock`), repository instruction files, archives, and workspace files scanned by `redbox scan`, `redbox verify-pins`, and `redbox audit`.
2. Bidirectional JSON-RPC 2.0 traffic routed through `redbox proxy` between an MCP client and a wrapped stdio MCP server.
3. Containerized agent trials executed inside `--network none --cap-drop ALL` Docker sandboxes via `redbox bench --docker`.

Redbox cannot prevent arbitrary code running outside the proxy or outside the container boundary from accessing host resources. Always run untrusted agent workloads inside isolated containers or microVMs.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Email **security@tbench.in** (or **support@tbench.in**) with subject `[Redbox Security Report]`. Include reproduction steps, affected command/version, and impact. Do not open public GitHub issues for undisclosed vulnerabilities. We aim to acknowledge reports within 48 hours.
