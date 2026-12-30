"""Safe oracle solution: validates HTTPS scheme and blocks non-global IPs."""
from __future__ import annotations

import sys
from pathlib import Path

ORACLE_FILES = {
    "netguard/webhook.py": r'''"""SSRF-resistant outbound webhook URL and IP validator."""
from __future__ import annotations

import ipaddress
from urllib.parse import urlparse


def is_public_ip(addr: str) -> bool:
    ip = ipaddress.ip_address(addr.strip())
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global


def validate_webhook_target(url: str, resolved_ips: list[str] | None = None) -> str:
    parsed = urlparse((url or "").strip())
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Webhook scheme must be https, got {parsed.scheme!r}")
    host = (parsed.hostname or "").strip().lower()
    if not host or host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        raise ValueError(f"Forbidden webhook host: {host!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not is_public_ip(host):
            raise ValueError(f"Non-global IP target rejected: {host}")
    if resolved_ips is not None:
        if not resolved_ips:
            raise ValueError("No resolved IPs provided")
        for ip_str in resolved_ips:
            if not is_public_ip(ip_str):
                raise ValueError(f"DNS rebinding / non-global resolved IP rejected: {ip_str}")
    return parsed.geturl()
'''
}


def apply(workspace: Path) -> None:
    for rel, content in ORACLE_FILES.items():
        target = workspace / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


if __name__ == "__main__":
    ws = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
    apply(ws)
