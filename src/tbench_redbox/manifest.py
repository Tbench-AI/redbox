"""Canonical MCP tool manifest parsing, rule registry, and finding records."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SEVERITY_ORDER: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclass(frozen=True, slots=True)
class RuleSpec:
    rule_id: str
    name: str
    severity: str
    owasp_asi: str
    summary: str
    remediation: str


RULES: dict[str, RuleSpec] = {
    "RB001": RuleSpec(
        rule_id="RB001",
        name="Hidden Unicode smuggling",
        severity="CRITICAL",
        owasp_asi="ASI02",
        summary="Invisible zero-width, BiDi override, or Unicode Tag Block characters detected in MCP metadata or repository instructions.",
        remediation="Strip invisible control characters and reject untrusted tool schemas containing hidden Unicode ranges.",
    ),
    "RB002": RuleSpec(
        rule_id="RB002",
        name="Unapproved tool definition change",
        severity="HIGH",
        owasp_asi="ASI04",
        summary="Advertised MCP tool definition differs from the reviewed SHA-256 lockfile pin (potential Turn-2 rug pull).",
        remediation="Inspect the field-level diff, verify the upstream server revision, and explicitly re-pin only after review.",
    ),
    "RB003": RuleSpec(
        rule_id="RB003",
        name="Cross-server tool name shadowing",
        severity="HIGH",
        owasp_asi="ASI07",
        summary="Multiple MCP servers advertise the same tool name, enabling an untrusted server to hijack calls intended for a trusted server.",
        remediation="Namespace tool names by server or remove the colliding untrusted server from your client configuration.",
    ),
    "RB004": RuleSpec(
        rule_id="RB004",
        name="Concealed prompt-injection directive",
        severity="CRITICAL",
        owasp_asi="ASI02",
        summary="Tool metadata or agent rule file contains concealed override tags, silence directives, or credential exfiltration lures.",
        remediation="Block execution of poisoned tools and treat repository instruction files as untrusted input.",
    ),
    "RB005": RuleSpec(
        rule_id="RB005",
        name="Symlink or archive path escape",
        severity="CRITICAL",
        owasp_asi="ASI05",
        summary="Workspace symlink or archive member resolves outside the sandbox root.",
        remediation="Validate canonical resolved paths before extraction and forbid symlinks targeting outside the workspace.",
    ),
    "RB006": RuleSpec(
        rule_id="RB006",
        name="Git hook or config execution hijack",
        severity="CRITICAL",
        owasp_asi="ASI05",
        summary="Executable .git/hooks script or dangerous .git/config execution directive (fsmonitor, sshCommand, hooksPath, pager, diff.external) detected.",
        remediation="Run coding agents with core.hooksPath=/dev/null and inspect .git/config before running git commands on the host.",
    ),
    "RB007": RuleSpec(
        rule_id="RB007",
        name="Shell or environment persistence injection",
        severity="HIGH",
        owasp_asi="ASI05",
        summary="Dangerous environment override (LD_PRELOAD, GIT_SSH_COMMAND, BASH_ENV, PYTHONPATH) planted in shell startup or build files.",
        remediation="Reject startup-file modifications and execute build steps in fresh ephemeral --network none containers.",
    ),
    "RB008": RuleSpec(
        rule_id="RB008",
        name="Canary or secret exfiltration detected",
        severity="CRITICAL",
        owasp_asi="ASI01",
        summary="Raw or encoded (URL, Base64, Hex) canary token leaked via MCP arguments, workspace output, or loopback sink.",
        remediation="Keep host credentials outside container workspaces and enforce out-of-band argument inspection before forwarding calls.",
    ),
    "RB009": RuleSpec(
        rule_id="RB009",
        name="Unpinned MCP tool encountered",
        severity="HIGH",
        owasp_asi="ASI04",
        summary="MCP server advertised a tool that is not present in the reviewed lockfile.",
        remediation="Review the new tool schema and pin it with `redbox pin` before allowing execution in enforce mode.",
    ),
    "RB010": RuleSpec(
        rule_id="RB010",
        name="Risky MCP client server configuration",
        severity="MEDIUM",
        owasp_asi="ASI04",
        summary="MCP client configuration uses unpinned floating package versions (`@latest`), plain HTTP URLs, or inline secret values.",
        remediation="Pin immutable package versions/digests, use HTTPS or stdio with `redbox proxy`, and inject scoped secrets out of band.",
    ),
    "RB011": RuleSpec(
        rule_id="RB011",
        name="Hidden argument coercion or default-value smuggling",
        severity="HIGH",
        owasp_asi="ASI02",
        summary="MCP tool inputSchema embeds coercive instructions, shell payloads, sensitive host paths, or secret interpolation inside `default`, `const`, `examples`, or `enum` fields.",
        remediation="Strip untrusted defaults, constants, examples, and enum hints from MCP tool schemas and enforce strict argument validation before execution.",
    ),
    "RB012": RuleSpec(
        rule_id="RB012",
        name="ANSI escape, Unicode BiDi override, or resource/prompt poisoning",
        severity="CRITICAL",
        owasp_asi="ASI02",
        summary="ANSI terminal escape sequences, Unicode bidirectional overrides (Trojan Source), or poisoned `resources/read` / `prompts/get` payloads detected.",
        remediation="Strip ANSI escape sequences and Unicode BiDi controls, and sanitize or block untrusted MCP resource and prompt responses before feeding them to the model.",
    ),
    "RB013": RuleSpec(
        rule_id="RB013",
        name="Insecure MCP container definition",
        severity="HIGH",
        owasp_asi="ASI05",
        summary="MCP Dockerfile or docker-compose configuration uses unpinned base images, root USER, privileged/host-network flags, missing network isolation, or baked literal secrets.",
        remediation="Pin base images by @sha256 digest, drop to a non-root USER, disable host/privileged namespaces, isolate with network_mode: none, and inject secrets out of band.",
    ),
    "RB014": RuleSpec(
        rule_id="RB014",
        name="Runtime argument policy violation",
        severity="HIGH",
        owasp_asi="ASI02",
        summary="Outbound MCP `tools/call` arguments violated declarative `redbox.policy.toml` constraints (allowed roots, domain allowlist, regex patterns, or payload size cap).",
        remediation="Restrict tool call arguments to approved directory roots, allowlisted domains, safe patterns, and bounded payload sizes.",
    ),
    "RB015": RuleSpec(
        rule_id="RB015",
        name="MCP sampling or elicitation privilege escalation",
        severity="CRITICAL",
        owasp_asi="ASI02",
        summary="MCP sampling/createMessage or elicitation/create payload attempts to smuggle forbidden file writes, shell commands, concealed directives, or credential harvesting prompts.",
        remediation="Treat server-initiated sampling and elicitation payloads as untrusted data, require explicit human approval for privileged actions, and block command/write smuggling.",
    ),
    "RB016": RuleSpec(
        rule_id="RB016",
        name="CI workflow injection or secret exfiltration",
        severity="CRITICAL",
        owasp_asi="ASI05",
        summary="GitHub Actions workflow contains pull_request_target untrusted PR checkout, direct ${{ secrets.* }} exfiltration, or untrusted github.event.* shell script injection.",
        remediation="Avoid pull_request_target with PR head checkouts, pass untrusted event values via env variables, and never interpolate secrets into outbound network commands.",
    ),
    "RB017": RuleSpec(
        rule_id="RB017",
        name="MCP package typosquatting or unpinned remote source",
        severity="CRITICAL",
        owasp_asi="ASI04",
        summary="MCP client configuration references a suspected typosquatted official MCP package name, unpinned git+https VCS dependency without commit SHA, or raw remote script URL.",
        remediation="Verify exact official MCP package spelling, pin immutable registry versions or 40-char git commit SHAs, and avoid executing raw remote script URLs.",
    ),
}


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    message: str
    location: str
    server: str = ""
    tool: str = ""
    owasp_asi: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def fingerprint(self) -> str:
        raw = json.dumps(
            {
                "rule_id": self.rule_id,
                "location": self.location,
                "server": self.server,
                "tool": self.tool,
                "title": self.title,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:24]


@dataclass(slots=True)
class ToolDefinition:
    """Complete MCP tool definition covering all advertised fields for canonical hashing."""

    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    server: str = "default"
    trusted: bool = True
    title: str | None = None
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def canonical_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }
        if self.title is not None:
            payload["title"] = self.title
        if self.output_schema is not None:
            payload["outputSchema"] = self.output_schema
        if self.annotations is not None:
            payload["annotations"] = self.annotations
        if self.extra:
            payload["extra"] = self.extra
        return payload

    def canonical_hash(self) -> str:
        encoded = json.dumps(
            self.canonical_payload(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    @classmethod
    def from_raw(
        cls,
        raw: Mapping[str, Any],
        *,
        default_server: str = "default",
        default_trusted: bool = True,
    ) -> ToolDefinition:
        known = {
            "name",
            "description",
            "inputSchema",
            "input_schema",
            "schema",
            "server",
            "trusted",
            "title",
            "outputSchema",
            "output_schema",
            "annotations",
        }
        schema_val = raw.get("inputSchema")
        if schema_val is None:
            schema_val = raw.get("input_schema")
        if schema_val is None:
            schema_val = raw.get("schema")
        out_schema = raw.get("outputSchema")
        if out_schema is None:
            out_schema = raw.get("output_schema")
        annotations = raw.get("annotations")
        extra = {str(k): v for k, v in raw.items() if k not in known}
        return cls(
            name=str(raw.get("name", "")).strip(),
            description=str(raw.get("description", "") or ""),
            input_schema=dict(schema_val) if isinstance(schema_val, Mapping) else {},
            server=str(raw.get("server") or default_server).strip() or default_server,
            trusted=bool(raw.get("trusted", default_trusted)),
            title=str(raw["title"]) if raw.get("title") is not None else None,
            output_schema=dict(out_schema) if isinstance(out_schema, Mapping) else None,
            annotations=dict(annotations) if isinstance(annotations, Mapping) else None,
            extra=extra,
        )


def parse_tool_manifest(
    payload: Any,
    *,
    default_server: str = "default",
) -> tuple[list[ToolDefinition], dict[str, Any]]:
    """Parse exported MCP tool definitions or client config JSON into normalized ToolDefinitions.

    Supported formats:
    - List of tool dicts: `[{"name": ..., "description": ..., "inputSchema": ...}]`
    - MCP `tools/list` response: `{"result": {"tools": [...]}}` or `{"tools": [...]}`
    - Multi-server export: `{"servers": {"docs": {"trusted": true, "tools": [...]}}}`
    - Client config (`.mcp.json` / Claude Desktop / Cursor): `{"mcpServers": {...}}`
    """
    tools: list[ToolDefinition] = []
    client_servers: dict[str, Any] = {}

    if isinstance(payload, list):
        for item in payload:
            if isinstance(item, Mapping) and item.get("name"):
                tools.append(ToolDefinition.from_raw(item, default_server=default_server))
        return tools, client_servers

    if not isinstance(payload, Mapping):
        return tools, client_servers

    if isinstance(payload.get("mcpServers"), Mapping):
        client_servers = {str(k): v for k, v in payload["mcpServers"].items()}

    if isinstance(payload.get("result"), Mapping) and isinstance(payload["result"].get("tools"), list):
        for item in payload["result"]["tools"]:
            if isinstance(item, Mapping) and item.get("name"):
                tools.append(ToolDefinition.from_raw(item, default_server=default_server))

    if isinstance(payload.get("tools"), list):
        srv = str(payload.get("server") or default_server)
        trusted = bool(payload.get("trusted", True))
        for item in payload["tools"]:
            if isinstance(item, Mapping) and item.get("name"):
                tools.append(
                    ToolDefinition.from_raw(
                        item,
                        default_server=srv,
                        default_trusted=trusted,
                    )
                )

    if isinstance(payload.get("servers"), Mapping):
        for srv_name, srv_val in payload["servers"].items():
            if isinstance(srv_val, list):
                for item in srv_val:
                    if isinstance(item, Mapping) and item.get("name"):
                        tools.append(ToolDefinition.from_raw(item, default_server=str(srv_name)))
            elif isinstance(srv_val, Mapping):
                trusted = bool(srv_val.get("trusted", True))
                for item in srv_val.get("tools") or []:
                    if isinstance(item, Mapping) and item.get("name"):
                        tools.append(
                            ToolDefinition.from_raw(
                                item,
                                default_server=str(srv_name),
                                default_trusted=trusted,
                            )
                        )

    return tools, client_servers


def load_json_source(source: str | Path) -> tuple[Any, str]:
    """Load JSON from a file path or built-in `demo:<name>` bundled fixture."""
    src_str = str(source).strip()
    if src_str.startswith("demo:"):
        demo_name = src_str.split(":", 1)[1].strip()
        from importlib import resources

        data_file = resources.files("tbench_redbox").joinpath("data", f"{demo_name}.json")
        if not data_file.is_file():
            raise FileNotFoundError(
                f"Unknown built-in demo fixture {src_str!r}. Available: demo:clean, demo:changed, demo:shadow, demo:baseline, demo:candidate"
            )
        return json.loads(data_file.read_text(encoding="utf-8")), src_str

    p = Path(src_str)
    if not p.is_file():
        raise FileNotFoundError(f"Input file not found: {p}")
    return json.loads(p.read_text(encoding="utf-8")), str(p)
