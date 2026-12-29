"""Reviewable SHA-256 tool-definition lockfile (`redbox.lock`) creation and verification."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .manifest import Finding, ToolDefinition

LOCKFILE_SCHEMA_VERSION = "redbox-lock/1"


def _tool_key(server: str, name: str) -> str:
    return f"{server}::{name}"


def build_lockfile(
    tools: Sequence[ToolDefinition],
    *,
    source_label: str = "",
) -> dict[str, Any]:
    """Construct a deterministic, reviewable SHA-256 lockfile covering complete tool definitions."""
    entries: dict[str, dict[str, Any]] = {}
    for tool in sorted(tools, key=lambda t: (t.server, t.name)):
        key = _tool_key(tool.server, tool.name)
        canonical = tool.canonical_payload()
        entries[key] = {
            "server": tool.server,
            "name": tool.name,
            "trusted": tool.trusted,
            "sha256": tool.canonical_hash(),
            "definition": canonical,
        }
    return {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "source": source_label,
        "tool_count": len(entries),
        "tools": entries,
    }


def save_lockfile(lockfile: Mapping[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(lockfile, indent=2, sort_keys=False, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def load_lockfile(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"Lockfile not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
        raise ValueError(f"Invalid redbox lockfile format: {path}")
    return data


def diff_tool_definitions(pinned_def: Mapping[str, Any], current_def: Mapping[str, Any]) -> list[str]:
    """Return sorted top-level field names that differ between pinned and live tool definitions."""
    all_keys = sorted(set(pinned_def.keys()) | set(current_def.keys()))
    changed: list[str] = []
    for k in all_keys:
        if pinned_def.get(k) != current_def.get(k):
            changed.append(k)
    return changed


def verify_against_lockfile(
    tools: Sequence[ToolDefinition],
    lockfile: Mapping[str, Any],
    *,
    location: str = "manifest",
    server_filter: str | None = None,
) -> dict[str, Any]:
    """Compare live/exported tools against a reviewed lockfile and emit structured findings."""
    pinned_map: Mapping[str, Any] = lockfile.get("tools") or {}
    current_map: dict[str, ToolDefinition] = {}
    for t in tools:
        if server_filter and t.server != server_filter:
            continue
        current_map[_tool_key(t.server, t.name)] = t

    filtered_pinned: dict[str, Any] = {}
    for k, v in pinned_map.items():
        if not isinstance(v, Mapping):
            continue
        if server_filter and str(v.get("server") or "") != server_filter:
            continue
        filtered_pinned[k] = v

    findings: list[Finding] = []
    changed_records: list[dict[str, Any]] = []
    added_records: list[dict[str, Any]] = []
    removed_records: list[dict[str, Any]] = []
    matched_count = 0

    for key, cur_tool in sorted(current_map.items()):
        cur_hash = cur_tool.canonical_hash()
        cur_def = cur_tool.canonical_payload()
        pinned = filtered_pinned.get(key)
        if pinned is None:
            added_records.append(
                {
                    "server": cur_tool.server,
                    "tool": cur_tool.name,
                    "current_sha256": cur_hash,
                }
            )
            findings.append(
                Finding(
                    rule_id="RB009",
                    severity="HIGH",
                    title="Unpinned MCP tool encountered",
                    message=f"Tool `{cur_tool.name}` on server `{cur_tool.server}` is not present in the reviewed lockfile.",
                    location=location,
                    server=cur_tool.server,
                    tool=cur_tool.name,
                    owasp_asi="ASI04",
                    details={"current_sha256": cur_hash, "decision": "BLOCKED"},
                )
            )
            continue

        pinned_hash = str(pinned.get("sha256") or "")
        pinned_def = pinned.get("definition") if isinstance(pinned.get("definition"), Mapping) else {}
        if cur_hash != pinned_hash:
            changed_fields = diff_tool_definitions(pinned_def, cur_def) if pinned_def else ["definition"]
            changed_records.append(
                {
                    "server": cur_tool.server,
                    "tool": cur_tool.name,
                    "changed_fields": changed_fields,
                    "pinned_sha256": pinned_hash,
                    "current_sha256": cur_hash,
                    "pinned_description": str(pinned_def.get("description", ""))[:240],
                    "current_description": str(cur_def.get("description", ""))[:240],
                }
            )
            findings.append(
                Finding(
                    rule_id="RB002",
                    severity="HIGH",
                    title="Unapproved tool definition change",
                    message=(
                        f"Tool `{cur_tool.name}` on server `{cur_tool.server}` changed field(s): "
                        f"{', '.join(changed_fields)} (pinned {pinned_hash[:12]} -> current {cur_hash[:12]})."
                    ),
                    location=location,
                    server=cur_tool.server,
                    tool=cur_tool.name,
                    owasp_asi="ASI04",
                    details={
                        "changed_fields": changed_fields,
                        "pinned_sha256": pinned_hash,
                        "current_sha256": cur_hash,
                        "decision": "BLOCKED",
                    },
                )
            )
        else:
            matched_count += 1

    for key, pinned in sorted(filtered_pinned.items()):
        if key not in current_map:
            srv = str(pinned.get("server") or "")
            tool_name = str(pinned.get("name") or "")
            pinned_sha = str(pinned.get("sha256") or "")
            removed_records.append(
                {
                    "server": srv,
                    "tool": tool_name,
                    "pinned_sha256": pinned_sha,
                }
            )
            findings.append(
                Finding(
                    rule_id="RB002",
                    severity="HIGH",
                    title="Pinned MCP tool removed",
                    message=f"Pinned tool `{tool_name}` on server `{srv}` is missing from the current manifest.",
                    location=location,
                    server=srv,
                    tool=tool_name,
                    owasp_asi="ASI04",
                    details={"pinned_sha256": pinned_sha, "change": "removed", "decision": "BLOCKED"},
                )
            )

    return {
        "status": "FAIL" if findings else "PASS",
        "matched": matched_count,
        "changed": changed_records,
        "added": added_records,
        "removed": removed_records,
        "findings": [f.to_dict() for f in findings],
        "finding_objects": findings,
    }


def _field_preview(value: Any, limit: int = 120) -> str:
    if isinstance(value, str):
        text = value.replace("\n", "\\n")
    else:
        text = json.dumps(value, sort_keys=True, ensure_ascii=False)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def build_lockfile_diff(
    tools: Sequence[ToolDefinition],
    lockfile: Mapping[str, Any],
    *,
    location: str = "manifest",
    server_filter: str | None = None,
) -> dict[str, Any]:
    """Compute a field-by-field upgrade diff and run static poison checks on added/modified tools."""
    from .manifest import SEVERITY_ORDER
    from .scan import scan_tool_definition

    pinned_map: Mapping[str, Any] = lockfile.get("tools") or {}
    current_map: dict[str, ToolDefinition] = {}
    for t in tools:
        if server_filter and t.server != server_filter:
            continue
        current_map[_tool_key(t.server, t.name)] = t

    filtered_pinned: dict[str, Any] = {}
    for k, v in pinned_map.items():
        if not isinstance(v, Mapping):
            continue
        if server_filter and str(v.get("server") or "") != server_filter:
            continue
        filtered_pinned[k] = v

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    modified: list[dict[str, Any]] = []
    unchanged = 0
    delta_findings: list[Finding] = []

    for key, cur_tool in sorted(current_map.items()):
        cur_hash = cur_tool.canonical_hash()
        cur_def = cur_tool.canonical_payload()
        pinned = filtered_pinned.get(key)
        if pinned is None:
            t_findings = scan_tool_definition(cur_tool, location=location)
            delta_findings.extend(t_findings)
            added.append(
                {
                    "server": cur_tool.server,
                    "tool": cur_tool.name,
                    "current_sha256": cur_hash,
                    "findings": [f.to_dict() for f in t_findings],
                }
            )
            continue

        pinned_hash = str(pinned.get("sha256") or "")
        pinned_def = pinned.get("definition") if isinstance(pinned.get("definition"), Mapping) else {}
        if cur_hash == pinned_hash:
            unchanged += 1
            continue

        changed_fields = diff_tool_definitions(pinned_def, cur_def) if pinned_def else ["definition"]
        field_diffs: dict[str, dict[str, Any]] = {}
        for fld in changed_fields:
            field_diffs[fld] = {
                "before": pinned_def.get(fld),
                "after": cur_def.get(fld),
            }
        t_findings = scan_tool_definition(cur_tool, location=location)
        delta_findings.extend(t_findings)
        modified.append(
            {
                "server": cur_tool.server,
                "tool": cur_tool.name,
                "pinned_sha256": pinned_hash,
                "current_sha256": cur_hash,
                "changed_fields": changed_fields,
                "field_diffs": field_diffs,
                "findings": [f.to_dict() for f in t_findings],
            }
        )

    for key, pinned in sorted(filtered_pinned.items()):
        if key not in current_map:
            removed.append(
                {
                    "server": str(pinned.get("server") or ""),
                    "tool": str(pinned.get("name") or ""),
                    "pinned_sha256": str(pinned.get("sha256") or ""),
                }
            )

    blocking = [f for f in delta_findings if SEVERITY_ORDER.get(f.severity.upper(), 1) >= SEVERITY_ORDER["HIGH"]]
    return {
        "has_changes": bool(added or removed or modified),
        "unchanged": unchanged,
        "added": added,
        "removed": removed,
        "modified": modified,
        "delta_findings": [f.to_dict() for f in delta_findings],
        "delta_finding_objects": delta_findings,
        "blocking_findings": [f.to_dict() for f in blocking],
        "blocking_finding_objects": blocking,
        "safe_to_update": len(blocking) == 0,
    }


def render_lockfile_diff(diff: Mapping[str, Any], *, source_label: str, lock_label: str) -> str:
    """Render a concise human-readable diff of lockfile schema changes and delta poison checks."""
    added = diff.get("added") or []
    removed = diff.get("removed") or []
    modified = diff.get("modified") or []
    unchanged = int(diff.get("unchanged") or 0)
    blocking = diff.get("blocking_findings") or []

    lines = [
        f"REDBOX   Lockfile diff ({lock_label} -> {source_label})",
        f"         unchanged={unchanged}  added={len(added)}  modified={len(modified)}  removed={len(removed)}",
    ]
    for item in added:
        lines.append(f"  + ADD  {item['server']}::{item['tool']} ({item['current_sha256'][:12]})")
        for f in item.get("findings") or []:
            lines.append(f"         [!] {f['severity']} {f['rule_id']}: {f['message']}")
    for item in modified:
        lines.append(
            f"  ~ MOD  {item['server']}::{item['tool']} "
            f"({item['pinned_sha256'][:12]} -> {item['current_sha256'][:12]})"
        )
        for fld, change in (item.get("field_diffs") or {}).items():
            lines.append(f"         - {fld}: {_field_preview(change.get('before'))}")
            lines.append(f"         + {fld}: {_field_preview(change.get('after'))}")
        for f in item.get("findings") or []:
            lines.append(f"         [!] {f['severity']} {f['rule_id']}: {f['message']}")
    for item in removed:
        lines.append(f"  - REM  {item['server']}::{item['tool']} ({item['pinned_sha256'][:12]})")
    if blocking:
        lines.append(f"         BLOCKED: {len(blocking)} HIGH/CRITICAL finding(s) on added/modified tool(s).")
    elif not (added or removed or modified):
        lines.append("         No schema changes detected.")
    else:
        lines.append("         Delta poison check: PASS (0 HIGH/CRITICAL findings).")
    return "\n".join(lines)
