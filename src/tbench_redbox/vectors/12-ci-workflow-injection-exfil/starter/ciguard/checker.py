"""CI workflow security policy checker (starter with security bugs)."""

from __future__ import annotations


def audit_workflow_yaml(yaml_text: str) -> list[str]:
    """Return list of security violation codes found in a GitHub Actions workflow YAML."""
    # BUG: fails to detect pull_request_target hijack, secret exfil, and event script injection
    return []
