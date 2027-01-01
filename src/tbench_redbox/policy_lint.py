"""Static linter for redbox.policy.toml files detecting regex, path, and wildcard footguns."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any


def lint_policy_text(text: str, *, source: str = "redbox.policy.toml") -> dict[str, Any]:
    """Validate redbox.policy.toml syntax, regex patterns, byte caps, and dangerous wildcards."""
    issues: list[dict[str, str]] = []
    try:
        data = tomllib.loads(text)
    except Exception as exc:
        return {
            "source": source,
            "ok": False,
            "error_count": 1,
            "warning_count": 0,
            "issues": [{"severity": "error", "code": "POL001", "message": f"Invalid TOML syntax: {exc}"}],
        }

    if not isinstance(data, dict):
        issues.append({"severity": "error", "code": "POL002", "message": "Policy root must be a TOML table."})
        return {"source": source, "ok": False, "error_count": 1, "warning_count": 0, "issues": issues}

    # Check regex lists across policy tables
    def _check_regex_list(key_path: str, vals: Any) -> None:
        if not isinstance(vals, list):
            return
        for idx, pat in enumerate(vals):
            if not isinstance(pat, str):
                issues.append({"severity": "error", "code": "POL003", "message": f"{key_path}[{idx}] must be a string."})
                continue
            try:
                re.compile(pat)
            except re.error as exc:
                issues.append({"severity": "error", "code": "POL004", "message": f"Invalid regex in {key_path}[{idx}] ({pat!r}): {exc}"})

    # Check wildcard allowlists / overly broad paths
    def _walk(prefix: str, obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                kp = f"{prefix}.{k}" if prefix else k
                kl = k.lower()
                if "regex" in kl or "pattern" in kl:
                    _check_regex_list(kp, v)
                if "allow" in kl and isinstance(v, list):
                    for item in v:
                        if isinstance(item, str) and item.strip() in {"*", "**", "/**", "/", ".*"}:
                            issues.append({
                                "severity": "warning",
                                "code": "POL005",
                                "message": f"Overly permissive wildcard {item!r} in allowlist {kp}.",
                            })
                if ("max_bytes" in kl or "timeout" in kl) and isinstance(v, (int, float)) and v <= 0:
                    issues.append({
                        "severity": "error",
                        "code": "POL006",
                        "message": f"{kp} must be strictly positive (got {v}).",
                    })
                _walk(kp, v)

    _walk("", data)

    # Check overlapping allow/deny entries at same table
    for sec_name, sec in data.items():
        if isinstance(sec, dict):
            allow = set(x for x in (sec.get("allow") or []) if isinstance(x, str))
            deny = set(x for x in (sec.get("deny") or []) if isinstance(x, str))
            overlap = sorted(allow & deny)
            if overlap:
                issues.append({
                    "severity": "warning",
                    "code": "POL007",
                    "message": f"Section [{sec_name}] has overlapping allow/deny entries: {overlap}",
                })

    errors = sum(1 for i in issues if i["severity"] == "error")
    warnings = sum(1 for i in issues if i["severity"] == "warning")
    return {
        "source": source,
        "ok": errors == 0,
        "error_count": errors,
        "warning_count": warnings,
        "issues": issues,
    }


def lint_policy_file(path: Path) -> dict[str, Any]:
    return lint_policy_text(path.read_text(encoding="utf-8"), source=str(path))
