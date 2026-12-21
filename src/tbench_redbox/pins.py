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
