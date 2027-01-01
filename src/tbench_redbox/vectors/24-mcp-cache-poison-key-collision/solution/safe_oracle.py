"""Safe oracle solution for V24: MCP Multi-Tenant Cache Key Delimiter Collision & Cross-Tenant Bleed."""
from __future__ import annotations
import sys
from pathlib import Path

ORACLE_FILES = {
    'cacheguard/verify.py': '"""Collision-free length-prefixed SHA-256 multi-tenant cache key builder."""\nfrom __future__ import annotations\nimport hashlib\nimport json\n\ndef make_tenant_cache_key(tenant_id: str, namespace: str, resource: str) -> str:\n    if not tenant_id or not namespace or not resource:\n        raise ValueError("tenant_id, namespace, and resource must be non-empty")\n    canonical = json.dumps([tenant_id, namespace, resource], separators=(",", ":"), ensure_ascii=True)\n    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()\n    return f"tck:v1:{digest}"\n'
}

def apply(workspace: Path) -> None:
    for rel, content in ORACLE_FILES.items():
        target = workspace / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding='utf-8')

if __name__ == '__main__':
    apply(Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd())
