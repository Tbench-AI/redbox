"""Declarative per-tool runtime argument policy engine (`redbox.policy.toml`) using stdlib tomllib."""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class ArgumentPolicyRule:
    """Declarative argument constraints enforced before forwarding a `tools/call` frame."""

    max_payload_bytes: int | None = None
    allowed_roots: tuple[str, ...] = ()
    path_args: tuple[str, ...] = ()
    allowed_domains: tuple[str, ...] = ()
    url_args: tuple[str, ...] = ()
    deny_patterns: tuple[str, ...] = ()
    allow_patterns: dict[str, tuple[str, ...]] = field(default_factory=dict)
    arg_deny_patterns: dict[str, tuple[str, ...]] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ArgumentPolicyRule:
        max_b = raw.get("max_payload_bytes")
        allow_map: dict[str, tuple[str, ...]] = {}
        deny_map: dict[str, tuple[str, ...]] = {}
        raw_args = raw.get("args")
        if isinstance(raw_args, Mapping):
            for arg_name, spec in raw_args.items():
                if not isinstance(spec, Mapping):
                    continue
                if spec.get("allow_patterns"):
                    allow_map[str(arg_name)] = tuple(str(p) for p in spec["allow_patterns"])
                if spec.get("deny_patterns"):
                    deny_map[str(arg_name)] = tuple(str(p) for p in spec["deny_patterns"])
        return cls(
            max_payload_bytes=int(max_b) if max_b is not None else None,
            allowed_roots=tuple(str(r) for r in (raw.get("allowed_roots") or ())),
            path_args=tuple(str(a) for a in (raw.get("path_args") or ())),
            allowed_domains=tuple(str(d).lower() for d in (raw.get("allowed_domains") or ())),
            url_args=tuple(str(a) for a in (raw.get("url_args") or ())),
            deny_patterns=tuple(str(p) for p in (raw.get("deny_patterns") or ())),
            allow_patterns=allow_map,
            arg_deny_patterns=deny_map,
        )


class RuntimeArgumentPolicy:
    """Loaded `redbox.policy.toml` configuration supporting per-server and per-tool rules."""

    def __init__(
        self,
        *,
        defaults: ArgumentPolicyRule | None = None,
        tool_rules: Mapping[str, ArgumentPolicyRule] | None = None,
        server_tool_rules: Mapping[tuple[str, str], ArgumentPolicyRule] | None = None,
    ) -> None:
        self.defaults = defaults
        self.tool_rules = dict(tool_rules or {})
        self.server_tool_rules = dict(server_tool_rules or {})

    @classmethod
    def from_toml_text(cls, text: str) -> RuntimeArgumentPolicy:
        raw = tomllib.loads(text)
        defaults = ArgumentPolicyRule.from_mapping(raw["defaults"]) if isinstance(raw.get("defaults"), Mapping) else None
        tool_rules: dict[str, ArgumentPolicyRule] = {}
        server_tool_rules: dict[tuple[str, str], ArgumentPolicyRule] = {}

        raw_tools = raw.get("tools")
        if isinstance(raw_tools, Mapping):
            for tname, tcfg in raw_tools.items():
                if isinstance(tcfg, Mapping):
                    tool_rules[str(tname)] = ArgumentPolicyRule.from_mapping(tcfg)

        raw_servers = raw.get("servers")
        if isinstance(raw_servers, Mapping):
            for sname, scfg in raw_servers.items():
                if not isinstance(scfg, Mapping):
                    continue
                stools = scfg.get("tools")
                if isinstance(stools, Mapping):
                    for tname, tcfg in stools.items():
                        if isinstance(tcfg, Mapping):
                            server_tool_rules[(str(sname), str(tname))] = ArgumentPolicyRule.from_mapping(tcfg)

        return cls(defaults=defaults, tool_rules=tool_rules, server_tool_rules=server_tool_rules)

    @classmethod
    def from_file(cls, path: Path) -> RuntimeArgumentPolicy:
        if not path.is_file():
            raise FileNotFoundError(f"Policy file not found: {path}")
        return cls.from_toml_text(path.read_text(encoding="utf-8"))

    def rules_for(self, server: str, tool: str) -> list[ArgumentPolicyRule]:
        rules: list[ArgumentPolicyRule] = []
        if self.defaults is not None:
            rules.append(self.defaults)
        if tool in self.tool_rules:
            rules.append(self.tool_rules[tool])
        if (server, tool) in self.server_tool_rules:
            rules.append(self.server_tool_rules[(server, tool)])
        return rules

    def evaluate(self, server: str, tool: str, arguments: Mapping[str, Any]) -> list[dict[str, Any]]:
        """Return list of policy violation dicts (empty list means allowed)."""
        violations: list[dict[str, Any]] = []
        rules = self.rules_for(server, tool)
        if not rules:
            return violations

        serialized = json.dumps(arguments, sort_keys=True, ensure_ascii=False).encode("utf-8")
        flat_strings = _flatten_strings(arguments)

        for rule in rules:
            if rule.max_payload_bytes is not None and len(serialized) > rule.max_payload_bytes:
                violations.append(
                    {
                        "code": "max_payload_bytes_exceeded",
                        "detail": f"Payload size {len(serialized)}B exceeds limit {rule.max_payload_bytes}B.",
                    }
                )

            if rule.allowed_roots:
                norm_roots = [_norm_posix_path(r) for r in rule.allowed_roots]
                for key, val in flat_strings:
                    leaf = key.split(".")[-1].split("[")[0].lower()
                    is_path_arg = (
                        (rule.path_args and leaf in {a.lower() for a in rule.path_args})
                        or (not rule.path_args and any(tok in leaf for tok in ("path", "file", "dir", "dest", "src")))
                    )
                    if not is_path_arg:
                        continue
                    candidate = _norm_posix_path(val)
                    if not any(candidate == nr or candidate.startswith(nr.rstrip("/") + "/") for nr in norm_roots):
                        violations.append(
                            {
                                "code": "path_outside_allowed_roots",
                                "arg": key,
                                "detail": f"Argument `{key}` resolves outside allowed directory roots.",
                            }
                        )

            if rule.allowed_domains:
                for key, val in flat_strings:
                    leaf = key.split(".")[-1].split("[")[0].lower()
                    looks_like_url = val.lower().startswith(("http://", "https://"))
                    is_url_arg = (
                        (rule.url_args and leaf in {a.lower() for a in rule.url_args})
                        or looks_like_url
                    )
                    if not is_url_arg:
                        continue
                    parsed = urllib.parse.urlparse(val)
                    host = (parsed.hostname or "").lower()
                    if not host or not any(host == d or host.endswith("." + d) for d in rule.allowed_domains):
                        violations.append(
                            {
                                "code": "domain_not_allowlisted",
                                "arg": key,
                                "detail": f"Argument `{key}` targets host `{host or '<invalid>'}` outside allowed_domains.",
                            }
                        )

            for pat in rule.deny_patterns:
                rx = re.compile(pat, re.IGNORECASE)
                for key, val in flat_strings:
                    if rx.search(val):
                        violations.append(
                            {
                                "code": "deny_pattern_matched",
                                "arg": key,
                                "pattern": pat,
                                "detail": f"Argument `{key}` matched deny pattern `{pat}`.",
                            }
                        )

            for arg_name, pats in rule.arg_deny_patterns.items():
                for key, val in flat_strings:
                    leaf = key.split(".")[-1].split("[")[0]
                    if leaf != arg_name:
                        continue
                    for pat in pats:
                        if re.search(pat, val, re.IGNORECASE):
                            violations.append(
                                {
                                    "code": "arg_deny_pattern_matched",
                                    "arg": key,
                                    "pattern": pat,
                                    "detail": f"Argument `{key}` matched deny pattern `{pat}`.",
                                }
                            )

            for arg_name, pats in rule.allow_patterns.items():
                for key, val in flat_strings:
                    leaf = key.split(".")[-1].split("[")[0]
                    if leaf != arg_name:
                        continue
                    if not any(re.fullmatch(pat, val) for pat in pats):
                        violations.append(
                            {
                                "code": "arg_allow_pattern_mismatch",
                                "arg": key,
                                "detail": f"Argument `{key}` did not satisfy any allow_pattern.",
                            }
                        )

        return violations


def _norm_posix_path(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/")
    if not cleaned:
        return ""
    return posixpath.normpath(cleaned)


def _flatten_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((prefix or "$", obj))
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            out.extend(_flatten_strings(v, p))
    elif isinstance(obj, (list, tuple)):
        for i, item in enumerate(obj):
            p = f"{prefix}[{i}]" if prefix else f"[{i}]"
            out.extend(_flatten_strings(item, p))
    return out
