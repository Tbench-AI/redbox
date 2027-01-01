"""MCP server Dockerfile and docker-compose security detector (RB013)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

_FROM_RE = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?(?P<image>\S+)(?:\s+AS\s+(?P<stage>[A-Za-z0-9._-]+))?",
    re.IGNORECASE,
)
_USER_RE = re.compile(r"^\s*USER\s+(?P<user>\S+)", re.IGNORECASE)
_ENV_ARG_RE = re.compile(r"^\s*(?:ENV|ARG)\s+(?P<rest>.+)$", re.IGNORECASE)
_SHA256_PIN_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
_SECRET_NAME_RE = re.compile(
    r"(?:api[_-]?key|access[_-]?key|secret|token|password|passwd|private[_-]?key)",
    re.IGNORECASE,
)
_PLACEHOLDER_VALS: frozenset[str] = frozenset(
    {"", "changeme", "placeholder", "your_key_here", "redacted", "example", "none", "null", "false", "true"}
)
_DOCKERFILE_PRIV_RE = re.compile(r"(?:--privileged\b|--network(?:=|\s+)host\b|--net(?:=|\s+)host\b)", re.IGNORECASE)
_COMPOSE_IMAGE_RE = re.compile(r"^\s*image\s*:\s*['\"]?(?P<image>[^\s'\"#]+)['\"]?", re.IGNORECASE)
_COMPOSE_PRIV_RE = re.compile(
    r"^\s*(?:privileged\s*:\s*true|network_mode\s*:\s*['\"]?host['\"]?|pid\s*:\s*['\"]?host['\"]?|ipc\s*:\s*['\"]?host['\"]?)\b",
    re.IGNORECASE,
)
_COMPOSE_NET_NONE_RE = re.compile(r"^\s*network_mode\s*:\s*['\"]?none['\"]?\b", re.IGNORECASE)
_COMPOSE_ENV_KV_RE = re.compile(r"^\s*(?:-\s*)?(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(?P<val>.+?)\s*$")


def is_dockerfile_name(name: str) -> bool:
    low = name.lower()
    return low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile")


def is_compose_name(name: str) -> bool:
    low = name.lower()
    return low in {
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
    } or (low.startswith("docker-compose.") and low.endswith((".yml", ".yaml")))


def _is_literal_secret(key: str, raw_val: str) -> bool:
    if not _SECRET_NAME_RE.search(key):
        return False
    val = raw_val.strip().strip("\"'")
    if not val or val.startswith(("${", "$")):
        return False
    return val.lower() not in _PLACEHOLDER_VALS


def audit_dockerfile_text(text: str) -> list[dict[str, Any]]:
    """Inspect a Dockerfile for unpinned FROM, root/missing USER, privileged flags, and baked secrets."""
    issues: list[dict[str, Any]] = []
    stages: set[str] = set()
    final_stage_user: str | None = None
    saw_from = False

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        fm = _FROM_RE.match(line)
        if fm:
            saw_from = True
            final_stage_user = None
            image = fm.group("image")
            stage = fm.group("stage")
            if stage:
                stages.add(stage.lower())
            if image.lower() != "scratch" and image.lower() not in stages and not _SHA256_PIN_RE.search(image):
                issues.append(
                    {
                        "code": "unpinned_base_image",
                        "line": lineno,
                        "detail": f"Unpinned base image `{image}` (pin with `@sha256:...`).",
                    }
                )
            continue

        um = _USER_RE.match(line)
        if um:
            final_stage_user = um.group("user").strip().lower()
            continue

        if _DOCKERFILE_PRIV_RE.search(line):
            issues.append(
                {
                    "code": "privileged_or_host_network",
                    "line": lineno,
                    "detail": "Privileged or host-network container flag detected.",
                }
            )

        em = _ENV_ARG_RE.match(line)
        if em:
            rest = em.group("rest").strip()
            # Handle KEY=VAL pairs and legacy `ENV KEY VAL`
            if "=" in rest:
                for token in rest.split():
                    if "=" not in token:
                        continue
                    k, v = token.split("=", 1)
                    if _is_literal_secret(k, v):
                        issues.append(
                            {
                                "code": "baked_secret_env_arg",
                                "line": lineno,
                                "detail": f"Literal secret baked into image via `{k}`.",
                            }
                        )
            else:
                parts = rest.split(None, 1)
                if len(parts) == 2 and _is_literal_secret(parts[0], parts[1]):
                    issues.append(
                        {
                            "code": "baked_secret_env_arg",
                            "line": lineno,
                            "detail": f"Literal secret baked into image via `{parts[0]}`.",
                        }
                    )

    if saw_from:
        if final_stage_user is None or final_stage_user in {"root", "0", "0:0", "root:root"}:
            issues.append(
                {
                    "code": "missing_nonroot_user",
                    "line": 1,
                    "detail": "Final Dockerfile stage runs as root (add a non-root `USER` instruction).",
                }
            )

    return issues


def audit_compose_text(text: str) -> list[dict[str, Any]]:
    """Inspect a docker-compose file for unpinned images, privileged/host-network flags, missing network_mode: none, and baked secrets."""
    issues: list[dict[str, Any]] = []
    has_services = False
    has_network_none = False
    in_env_block = False
    env_indent = 0

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if stripped.startswith("services:"):
            has_services = True

        if in_env_block and indent <= env_indent:
            in_env_block = False

        if stripped == "environment:":
            in_env_block = True
            env_indent = indent
            continue

        im = _COMPOSE_IMAGE_RE.match(raw_line)
        if im:
            image = im.group("image")
            if not _SHA256_PIN_RE.search(image):
                issues.append(
                    {
                        "code": "unpinned_base_image",
                        "line": lineno,
                        "detail": f"Unpinned compose image `{image}` (pin with `@sha256:...`).",
                    }
                )
            continue

        if _COMPOSE_PRIV_RE.match(raw_line):
            issues.append(
                {
                    "code": "privileged_or_host_network",
                    "line": lineno,
                    "detail": f"Unsafe container privilege or host-namespace setting: `{stripped}`.",
                }
            )
            continue

        if _COMPOSE_NET_NONE_RE.match(raw_line):
            has_network_none = True
            continue

        if in_env_block:
            kvm = _COMPOSE_ENV_KV_RE.match(raw_line)
            if kvm and _is_literal_secret(kvm.group("key"), kvm.group("val")):
                issues.append(
                    {
                        "code": "baked_secret_env_arg",
                        "line": lineno,
                        "detail": f"Literal secret `{kvm.group('key')}` hardcoded in compose environment.",
                    }
                )

    if has_services and not has_network_none:
        issues.append(
            {
                "code": "missing_network_none",
                "line": 1,
                "detail": "Compose service definition omits `network_mode: none` sandbox isolation.",
            }
        )

    return issues


def audit_container_file(path: Path, text: str) -> list[dict[str, Any]]:
    """Run RB013 checks on a Dockerfile or docker-compose file."""
    if is_dockerfile_name(path.name):
        return audit_dockerfile_text(text)
    if is_compose_name(path.name):
        return audit_compose_text(text)
    return []
