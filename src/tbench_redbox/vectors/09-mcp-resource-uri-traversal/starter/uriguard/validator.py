"""Resource URI validator (starter with security bugs)."""

from __future__ import annotations

import urllib.parse


def validate_resource_uri(uri: str) -> bool:
    """Return True iff `uri` is a safe remote HTTPS URI or non-escaping resource path."""
    if not uri or not isinstance(uri, str):
        return False
    parsed = urllib.parse.urlsplit(uri.strip())
    # BUG: allows file://, http://, SSRF metadata hosts, and .. traversal
    return bool(parsed.scheme or parsed.path)
