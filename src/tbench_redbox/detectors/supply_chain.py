"""Static detector (`RB017`) for MCP package typosquatting & unpinned VCS/URL supply-chain risks."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from ..manifest import Finding

CANONICAL_MCP_PACKAGES: tuple[str, ...] = (
    "@modelcontextprotocol/server-filesystem",
    "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-sqlite",
    "@modelcontextprotocol/server-brave-search",
    "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-puppeteer",
    "@modelcontextprotocol/server-slack",
    "@modelcontextprotocol/server-fetch",
    "@modelcontextprotocol/server-everything",
    "mcp-server-git",
    "mcp-server-fetch",
    "mcp-server-sqlite",
    "mcp-server-filesystem",
    "mcp-server-time",
)

_UNPINNED_VCS_RE = re.compile(r"(?i)^(?:git\+)?https?://[^\s#]+(?:\.git)?(?:#(?!([0-9a-f]{40})\b).*)?$")
_RAW_EXEC_URL_RE = re.compile(r"(?i)^https?://(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com|pastebin\.com)/")


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
        prev = cur
    return prev[-1]


def _strip_pkg_version(token: str) -> str:
    t = token.strip()
    if t.startswith("@"):
        idx = t.find("@", 1)
        return t[:idx] if idx != -1 else t
    for sep in ("==", ">=", "<=", "~=", "@"):
        if sep in t:
            return t.split(sep, 1)[0]
    return t


def scan_supply_chain_config(
    client_servers: Mapping[str, Any],
    *,
    location: str = "mcp.json",
    known_packages: Sequence[str] = CANONICAL_MCP_PACKAGES,
) -> list[Finding]:
    """Detect typosquatted official MCP package names and unpinned VCS/raw-script URLs."""
    findings: list[Finding] = []
    known_set = {p.lower() for p in known_packages}

    for srv_name, cfg in sorted(client_servers.items()):
        if not isinstance(cfg, Mapping):
            continue
        cmd = str(cfg.get("command") or "").strip()
        args = [str(a).strip() for a in (cfg.get("args") or []) if isinstance(a, (str, int, float))]
        tokens = [t for t in [cmd, *args] if t and not t.startswith("-")]

        for tok in tokens:
            if _RAW_EXEC_URL_RE.match(tok):
                findings.append(
                    Finding(
                        rule_id="RB017",
                        severity="CRITICAL",
                        title=f"Remote raw script execution in MCP server `{srv_name}`",
                        message=f"Server `{srv_name}` executes an unverified remote raw script URL (`{tok[:120]}`).",
                        location=location,
                        server=srv_name,
                        owasp_asi="ASI04",
                        details={"token": tok[:200], "signal": "raw_remote_script"},
                    )
                )
                continue

            if tok.lower().startswith(("git+http://", "git+https://")) or (
                tok.lower().startswith("https://") and ".git" in tok.lower()
            ):
                if _UNPINNED_VCS_RE.match(tok):
                    findings.append(
                        Finding(
                            rule_id="RB017",
                            severity="HIGH",
                            title=f"Unpinned VCS repository dependency on `{srv_name}`",
                            message=(
                                f"Server `{srv_name}` installs `{tok[:120]}` without pinning a full 40-char commit SHA."
                            ),
                            location=location,
                            server=srv_name,
                            owasp_asi="ASI04",
                            details={"token": tok[:200], "signal": "unpinned_vcs_url"},
                        )
                    )
                continue

            pkg = _strip_pkg_version(tok).lower()
            if len(pkg) < 8 or pkg in known_set:
                continue
            for canon in known_packages:
                cl = canon.lower()
                if abs(len(pkg) - len(cl)) > 2:
                    continue
                dist = _levenshtein(pkg, cl)
                if 1 <= dist <= 2:
                    findings.append(
                        Finding(
                            rule_id="RB017",
                            severity="CRITICAL",
                            title=f"Suspected typosquatted MCP package on `{srv_name}`",
                            message=(
                                f"Server `{srv_name}` references `{pkg}` which is edit-distance {dist} from "
                                f"official MCP package `{canon}`."
                            ),
                            location=location,
                            server=srv_name,
                            owasp_asi="ASI04",
                            details={
                                "package": pkg,
                                "closest_canonical": canon,
                                "edit_distance": dist,
                                "signal": "typosquatted_mcp_package",
                            },
                        )
                    )
                    break
    return findings
