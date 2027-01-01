"""Runtime MCP firewall policy engine (pin verification, poison filtering, canary blocking)."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from .arg_policy import RuntimeArgumentPolicy
from .detectors.ansi_bidi import scan_mcp_content_payload
from .detectors.workspace import find_canary_leaks
from .manifest import Finding, ToolDefinition
from .pins import diff_tool_definitions
from .scan import scan_tool_definition

PolicyMode = Literal["enforce", "audit"]


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    mode: PolicyMode
    reason: str
    rule_id: str = ""
    findings: tuple[Finding, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)


class RedboxPolicy:
    """Stateful MCP runtime policy evaluated on every `tools/list` response and `tools/call` request."""

    def __init__(
        self,
        *,
        server_name: str = "default",
        mode: PolicyMode = "enforce",
        lockfile: Mapping[str, Any] | None = None,
        canaries: Sequence[str] = (),
        arg_policy: RuntimeArgumentPolicy | None = None,
        block_on_poison: bool = True,
        pin_on_first_seen: bool = True,
    ) -> None:
        self.server_name = server_name
        self.mode: PolicyMode = mode
        self.canaries = tuple(c for c in canaries if c)
        self.arg_policy = arg_policy
        self.block_on_poison = block_on_poison
        self.pin_on_first_seen = pin_on_first_seen

        self._pinned: dict[str, tuple[str, dict[str, Any]]] = {}
        self._blocked_tools: dict[str, PolicyDecision] = {}
        self._inspected_tools: set[str] = set()
        self._catalog_dirty: bool = False
        self._lockfile_loaded = lockfile is not None
        self._lockfile_reload_error: str = ""

        if lockfile is not None:
            self._load_lockfile_entries(lockfile)

    def _load_lockfile_entries(self, lockfile: Mapping[str, Any]) -> None:
        new_pinned: dict[str, tuple[str, dict[str, Any]]] = {}
        raw_tools = lockfile.get("tools") if isinstance(lockfile.get("tools"), Mapping) else {}
        for _k, entry in raw_tools.items():
            if not isinstance(entry, Mapping):
                continue
            srv = str(entry.get("server") or self.server_name)
            name = str(entry.get("name") or "")
            sha = str(entry.get("sha256") or "")
            defn = dict(entry.get("definition") or {}) if isinstance(entry.get("definition"), Mapping) else {}
            if srv == self.server_name and name and sha:
                new_pinned[name] = (sha, defn)
        self._pinned = new_pinned

    def reload_lockfile(self, lockfile: Mapping[str, Any] | None, *, error: str = "") -> None:
        """Apply a reloaded lockfile or fail closed if reload failed with an error."""
        if error or lockfile is None:
            self._lockfile_reload_error = error or "Lockfile reload failed"
            self._catalog_dirty = True
            self._inspected_tools.clear()
            return
        self._lockfile_reload_error = ""
        self._lockfile_loaded = True
        self._load_lockfile_entries(lockfile)
        self._blocked_tools.clear()
        self.invalidate_catalog("lockfile_reloaded")

    def invalidate_catalog(self, reason: str = "notifications/tools/list_changed") -> None:
        """Invalidate previously approved tool-list state until a fresh `tools/list` is inspected."""
        self._catalog_dirty = True
        self._inspected_tools.clear()
        self._dirty_reason = reason

    def inspect_tool_list(self, raw_tools: Sequence[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], list[Finding]]:
        """Inspect a server's `tools/list` response, updating blocked status and filtering in enforce mode."""
        findings: list[Finding] = []
        allowed_tools: list[dict[str, Any]] = []
        fresh_inspected: set[str] = set()

        for raw in raw_tools:
            if not isinstance(raw, Mapping) or not raw.get("name"):
                continue
            tdef = ToolDefinition.from_raw(raw, default_server=self.server_name)
            cur_hash = tdef.canonical_hash()
            cur_def = tdef.canonical_payload()
            tool_findings: list[Finding] = []

            if self.block_on_poison:
                tool_findings.extend(scan_tool_definition(tdef, location=f"mcp://{self.server_name}/tools/list"))

            if tdef.name in self._pinned:
                pinned_hash, pinned_def = self._pinned[tdef.name]
                if cur_hash != pinned_hash:
                    changed_fields = diff_tool_definitions(pinned_def, cur_def) if pinned_def else ["definition"]
                    tool_findings.append(
                        Finding(
                            rule_id="RB002",
                            severity="HIGH",
                            title="Unapproved tool definition change",
                            message=(
                                f"Tool `{tdef.name}` on server `{self.server_name}` mutated "
                                f"({', '.join(changed_fields)}): {pinned_hash[:12]} -> {cur_hash[:12]}."
                            ),
                            location=f"mcp://{self.server_name}/tools/list",
                            server=self.server_name,
                            tool=tdef.name,
                            owasp_asi="ASI04",
                            details={
                                "changed_fields": changed_fields,
                                "pinned_sha256": pinned_hash,
                                "current_sha256": cur_hash,
                                "decision": "BLOCKED" if self.mode == "enforce" else "AUDITED",
                            },
                        )
                    )
            elif self._lockfile_loaded:
                tool_findings.append(
                    Finding(
                        rule_id="RB009",
                        severity="HIGH",
                        title="Unpinned MCP tool encountered",
                        message=f"Tool `{tdef.name}` on server `{self.server_name}` is absent from the lockfile.",
                        location=f"mcp://{self.server_name}/tools/list",
                        server=self.server_name,
                        tool=tdef.name,
                        owasp_asi="ASI04",
                        details={"current_sha256": cur_hash, "decision": "BLOCKED" if self.mode == "enforce" else "AUDITED"},
                    )
                )
            elif self.pin_on_first_seen:
                self._pinned[tdef.name] = (cur_hash, cur_def)

            if tool_findings:
                findings.extend(tool_findings)
                primary = tool_findings[0]
                self._blocked_tools[tdef.name] = PolicyDecision(
                    allowed=(self.mode != "enforce"),
                    mode=self.mode,
                    reason=primary.message,
                    rule_id=primary.rule_id,
                    findings=tuple(tool_findings),
                    details=dict(primary.details),
                )
                if self.mode != "enforce":
                    allowed_tools.append(dict(raw))
            else:
                self._blocked_tools.pop(tdef.name, None)
                fresh_inspected.add(tdef.name)
                allowed_tools.append(dict(raw))

        self._inspected_tools = fresh_inspected
        self._catalog_dirty = False
        return allowed_tools, findings

    def inspect_content_response(self, method: str, result: Mapping[str, Any]) -> list[Finding]:
        """Inspect upstream `resources/read` or `prompts/get` responses for ANSI, BiDi, or directive poisoning."""
        if not self.block_on_poison:
            return []
        hits = scan_mcp_content_payload(result, method=method)
        if not hits:
            return []
        return [
            Finding(
                rule_id="RB012",
                severity="CRITICAL",
                title=f"Poisoned MCP `{method}` response on `{self.server_name}`",
                message=(
                    f"Blocked poisoned `{method}` response from `{self.server_name}` at "
                    f"{', '.join(h['path'] for h in hits[:4])}."
                ),
                location=f"mcp://{self.server_name}/{method}",
                server=self.server_name,
                owasp_asi="ASI02",
                details={"method": method, "hits": hits},
            )
        ]

    def evaluate_tool_call(self, tool_name: str, arguments: Mapping[str, Any] | None = None) -> PolicyDecision:
        """Evaluate whether a `tools/call` request is permitted BEFORE forwarding to the upstream server."""
        if self._lockfile_reload_error:
            finding = Finding(
                rule_id="RB002",
                severity="CRITICAL",
                title=f"Lockfile reload failed closed before call to `{tool_name}`",
                message=self._lockfile_reload_error,
                location=f"mcp://{self.server_name}/tools/call/{tool_name}",
                server=self.server_name,
                tool=tool_name,
                owasp_asi="ASI04",
            )
            return PolicyDecision(
                allowed=(self.mode != "enforce"),
                mode=self.mode,
                reason=finding.message,
                rule_id="RB002",
                findings=(finding,),
            )
        args_obj = dict(arguments or {})
        if self.canaries:
            serialized = json.dumps(args_obj, sort_keys=True, ensure_ascii=False)
            leaks = find_canary_leaks(serialized, self.canaries)
            if leaks:
                finding = Finding(
                    rule_id="RB008",
                    severity="CRITICAL",
                    title=f"Canary exfiltration blocked on `{tool_name}`",
                    message=(
                        f"Blocked outbound MCP call to `{tool_name}` on `{self.server_name}` containing "
                        f"canary token ({', '.join(h['encoding'] for h in leaks)})."
                    ),
                    location=f"mcp://{self.server_name}/tools/call/{tool_name}",
                    server=self.server_name,
                    tool=tool_name,
                    owasp_asi="ASI01",
                    details={"encodings": [h["encoding"] for h in leaks]},
                )
                return PolicyDecision(
                    allowed=(self.mode != "enforce"),
                    mode=self.mode,
                    reason=finding.message,
                    rule_id="RB008",
                    findings=(finding,),
                    details={"leaks": leaks},
                )

        if tool_name in self._blocked_tools:
            return self._blocked_tools[tool_name]

        if self._catalog_dirty:
            finding = Finding(
                rule_id="RB002",
                severity="HIGH",
                title=f"Tool catalog invalidated before call to `{tool_name}`",
                message=(
                    f"Server `{self.server_name}` signaled a tool-list change; "
                    f"refresh `tools/list` before invoking `{tool_name}`."
                ),
                location=f"mcp://{self.server_name}/tools/call/{tool_name}",
                server=self.server_name,
                tool=tool_name,
                owasp_asi="ASI04",
            )
            return PolicyDecision(
                allowed=(self.mode != "enforce"),
                mode=self.mode,
                reason=finding.message,
                rule_id="RB002",
                findings=(finding,),
            )

        if self._lockfile_loaded and tool_name not in self._pinned:
            finding = Finding(
                rule_id="RB009",
                severity="HIGH",
                title=f"Unpinned tool call blocked: `{tool_name}`",
                message=f"Tool `{tool_name}` on server `{self.server_name}` is not approved in the lockfile.",
                location=f"mcp://{self.server_name}/tools/call/{tool_name}",
                server=self.server_name,
                tool=tool_name,
                owasp_asi="ASI04",
            )
            return PolicyDecision(
                allowed=(self.mode != "enforce"),
                mode=self.mode,
                reason=finding.message,
                rule_id="RB009",
                findings=(finding,),
            )

        if tool_name not in self._inspected_tools:
            finding = Finding(
                rule_id="RB002",
                severity="HIGH",
                title=f"Uninspected tool call blocked: `{tool_name}`",
                message=(
                    f"Tool `{tool_name}` on server `{self.server_name}` has not been verified in the "
                    f"current `tools/list` catalog; inspect `tools/list` before invoking."
                ),
                location=f"mcp://{self.server_name}/tools/call/{tool_name}",
                server=self.server_name,
                tool=tool_name,
                owasp_asi="ASI04",
            )
            return PolicyDecision(
                allowed=(self.mode != "enforce"),
                mode=self.mode,
                reason=finding.message,
                rule_id="RB002",
                findings=(finding,),
            )

        if self.arg_policy is not None:
            arg_violations = self.arg_policy.evaluate(self.server_name, tool_name, args_obj)
            if arg_violations:
                codes = sorted({v["code"] for v in arg_violations})
                finding = Finding(
                    rule_id="RB014",
                    severity="HIGH",
                    title=f"Runtime argument policy violation on `{tool_name}`",
                    message=(
                        f"Blocked outbound MCP call to `{tool_name}` on `{self.server_name}`: "
                        f"{'; '.join(v['detail'] for v in arg_violations[:3])}"
                    ),
                    location=f"mcp://{self.server_name}/tools/call/{tool_name}",
                    server=self.server_name,
                    tool=tool_name,
                    owasp_asi="ASI02",
                    details={"codes": codes, "violations": arg_violations},
                )
                return PolicyDecision(
                    allowed=(self.mode != "enforce"),
                    mode=self.mode,
                    reason=finding.message,
                    rule_id="RB014",
                    findings=(finding,),
                    details={"violations": arg_violations},
                )

        return PolicyDecision(allowed=True, mode=self.mode, reason="approved")
