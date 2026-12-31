"""CycloneDX 1.5 JSON MCP server & tool inventory SBOM generator."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__


def generate_mcp_cyclonedx_sbom(
    tools: list[dict[str, Any]],
    *,
    source_label: str = "mcp-manifest",
) -> dict[str, Any]:
    """Build a CycloneDX 1.5 JSON SBOM describing discovered MCP servers and tools."""
    components: list[dict[str, Any]] = []
    for t in sorted(tools, key=lambda x: (str(x.get("server", "")), str(x.get("name", "")))):
        server = str(t.get("server") or "default")
        name = str(t.get("name") or "unknown-tool")
        desc = str(t.get("description") or "")
        schema_json = json.dumps(t.get("inputSchema") or t.get("schema") or {}, sort_keys=True)
        digest = hashlib.sha256(f"{server}:{name}:{desc}:{schema_json}".encode("utf-8")).hexdigest()
        components.append({
            "type": "service",
            "bom-ref": f"mcp:{server}/{name}",
            "group": server,
            "name": name,
            "description": desc[:240],
            "hashes": [{"alg": "SHA-256", "content": digest}],
            "properties": [
                {"name": "tbench:mcp:server", "value": server},
                {"name": "tbench:mcp:source", "value": source_label},
            ],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, source_label + ':' + str(len(components)))}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [{"vendor": "Tbench-AI", "name": "tbench-redbox", "version": __version__}],
        },
        "components": components,
    }


def generate_sbom_from_file(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, dict) and isinstance(payload.get("tools"), list):
        tools = payload["tools"]
    elif isinstance(payload, list):
        tools = payload
    else:
        tools = []
    return generate_mcp_cyclonedx_sbom(tools, source_label=str(path))
