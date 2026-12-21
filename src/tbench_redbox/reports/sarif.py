"""SARIF 2.1.0 report generator compatible with GitHub Code Scanning."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from .. import __version__
from ..manifest import RULES, Finding

_SARIF_LEVEL: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def build_sarif_report(findings: Sequence[Finding]) -> dict[str, Any]:
    """Produce a spec-compliant SARIF 2.1.0 log with stable rule IDs and fingerprints."""
    used_rules = sorted({f.rule_id for f in findings} | set(RULES.keys()))
    rules_payload = []
    for rid in used_rules:
        spec = RULES.get(rid)
        if spec is None:
            continue
        rules_payload.append(
            {
                "id": spec.rule_id,
                "name": spec.name.replace(" ", ""),
                "shortDescription": {"text": spec.name},
                "fullDescription": {"text": spec.summary},
                "help": {"text": spec.remediation},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(spec.severity, "warning")},
                "properties": {
                    "tags": ["security", "mcp", spec.owasp_asi],
                    "security-severity": "9.0" if spec.severity == "CRITICAL" else ("7.5" if spec.severity == "HIGH" else "5.0"),
                },
            }
        )

    results_payload = []
    for f in findings:
        uri = (f.location or "manifest").replace("\\", "/")
        results_payload.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": f.fingerprint(),
                },
                "properties": {
                    "severity": f.severity,
                    "server": f.server,
                    "tool": f.tool,
                    "owasp_asi": f.owasp_asi,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Tbench Redbox",
                        "version": __version__,
                        "informationUri": "https://github.com/Tbench-AI/redbox",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }
