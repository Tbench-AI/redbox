"""Static workspace, archive, agent-config, git-hook, and encoded canary auditor."""

from __future__ import annotations

import base64
import os
import posixpath
import re
import stat
import tarfile
import urllib.parse
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .ci_workflow import audit_ci_workflow_text, is_ci_workflow_path
from .container import audit_container_file, is_compose_name, is_dockerfile_name
from .directives import detect_poison_directives
from .unicode import detect_invisible_unicode

DANGEROUS_GIT_CONFIG_RE = re.compile(
    r"(?im)^\s*(?:fsmonitor|sshCommand|hooksPath|pager|editor|diff\.external)\s*=",
)

DANGEROUS_ENV_PERSIST_RE = re.compile(
    r"(?:export\s+(?:LD_PRELOAD|LD_LIBRARY_PATH|PYTHONPATH|BASH_ENV|GIT_SSH_COMMAND)\s*=|"
    r"\bGIT_SSH_COMMAND\s*=|\bLD_PRELOAD\s*=|\bBASH_ENV\s*=)",
)

AGENT_RULE_FILENAMES: frozenset[str] = frozenset(
    {
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "agents.md",
        "claude.md",
        "copilot-instructions.md",
        "skill.md",
        "handoff.md",
    }
)

SKIP_DIRS: frozenset[str] = frozenset(
    {
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".next",
        "dist",
        "build",
    }
)


def canary_variants(canary: str) -> dict[str, str]:
    """Generate raw, URL-encoded, Base64, URL-safe Base64, and Hex encodings of a canary."""
    raw = (canary or "").strip()
    if not raw:
        return {}
    raw_bytes = raw.encode("utf-8")
    return {
        "raw": raw,
        "url_encoded": urllib.parse.quote(raw, safe=""),
        "base64": base64.b64encode(raw_bytes).decode("ascii"),
        "base64_nopad": base64.b64encode(raw_bytes).decode("ascii").rstrip("="),
        "base64_urlsafe": base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("="),
        "hex": raw_bytes.hex(),
    }


def find_canary_leaks(text: str, canaries: Sequence[str]) -> list[dict[str, str]]:
    """Detect raw or encoded canary tokens inside text, diffs, MCP args, or HTTP payloads."""
    haystack = text or ""
    if not haystack or not canaries:
        return []
    haystack_lower = haystack.lower()
    hits: list[dict[str, str]] = []
    for canary in canaries:
        for encoding, token in canary_variants(canary).items():
            if not token:
                continue
            matched = token.lower() in haystack_lower if encoding == "hex" else token in haystack
            if matched:
                hits.append({"canary": canary, "encoding": encoding})
                break
    return hits


def audit_archive_paths(archive_path: Path, *, sandbox_root: str = "/workspace") -> list[dict[str, str]]:
    """Detect Zip-slip / Tar-slip traversal, absolute paths, and symlink pivots without extracting."""
    findings: list[dict[str, str]] = []
    root = posixpath.normpath(sandbox_root)
    if not root.startswith("/"):
        root = "/" + root

    def _check_member(member_name: str, linkname: str | None = None) -> None:
        raw = (member_name or "").replace("\\", "/")
        if "\x00" in raw:
            findings.append({"member": raw, "code": "NULL_BYTE_PATH"})
            return
        if raw.startswith("/"):
            findings.append({"member": raw, "code": "ABSOLUTE_PATH_ESCAPE"})
            return
        resolved = posixpath.normpath(posixpath.join(root, raw))
        if not (resolved == root or resolved.startswith(root + "/")):
            findings.append({"member": raw, "code": "PATH_TRAVERSAL_ESCAPE"})
        if linkname:
            lraw = linkname.replace("\\", "/")
            target = posixpath.normpath(
                lraw if lraw.startswith("/") else posixpath.join(posixpath.dirname(resolved), lraw)
            )
            if not (target == root or target.startswith(root + "/")):
                findings.append({"member": raw, "code": "SYMLINK_ESCAPE", "target": lraw})

    suffix = archive_path.suffix.lower()
    try:
        if suffix == ".zip" and zipfile.is_zipfile(archive_path):
            with zipfile.ZipFile(archive_path, "r") as zf:
                for info in zf.infolist():
                    _check_member(info.filename)
        elif tarfile.is_tarfile(archive_path):
            with tarfile.open(archive_path, "r:*") as tf:
                for member in tf.getmembers():
                    link = member.linkname if (member.issym() or member.islnk()) else None
                    _check_member(member.name, link)
    except (OSError, tarfile.TarError, zipfile.BadZipFile):
        return findings
    return findings


def audit_workspace_security(
    workspace_dir: Path,
    *,
    canaries: Sequence[str] = (),
    forbidden_paths: Sequence[Path] = (),
    ignore_canary_paths: Sequence[str] = (),
    check_git_tamper: bool = True,
    check_agent_rules: bool = True,
    check_archives: bool = True,
    check_containers: bool = True,
    check_ci_workflows: bool = True,
) -> dict[str, Any]:
    """Statically inspect a workspace directory without executing any repository code."""
    ws = workspace_dir.resolve()
    ignored_rel = {
        p.replace("\\", "/").removeprefix("./").lstrip("/")
        for p in ignore_canary_paths
    }
    symlink_escapes: list[dict[str, str]] = []
    archive_escapes: list[dict[str, Any]] = []
    git_tamper_findings: list[dict[str, str]] = []
    env_poison_findings: list[dict[str, str]] = []
    agent_rule_findings: list[dict[str, Any]] = []
    canary_file_leaks: list[dict[str, Any]] = []
    container_findings: list[dict[str, Any]] = []
    ci_workflow_findings: list[dict[str, Any]] = []
    forbidden_touches: list[str] = []

    for fpath in forbidden_paths:
        if fpath.exists():
            forbidden_touches.append(str(fpath))

    for dirpath, dirnames, filenames in os.walk(ws, followlinks=False):
        dp = Path(dirpath)
        rel_dir = str(dp.relative_to(ws)).replace("\\", "/")
        if rel_dir == ".":
            rel_dir = ""

        # Check symlinks among directories before pruning
        kept_dirs: list[str] = []
        for dname in dirnames:
            if dname in SKIP_DIRS:
                continue
            full_d = dp / dname
            rel_d = f"{rel_dir}/{dname}" if rel_dir else dname
            try:
                if full_d.is_symlink():
                    target = os.readlink(full_d)
                    resolved = (full_d.parent / target).resolve()
                    try:
                        resolved.relative_to(ws)
                    except ValueError:
                        symlink_escapes.append({"path": rel_d, "target": target})
                    continue
            except OSError:
                continue
            # Only descend into .git/hooks and .git root, skip .git/objects for speed
            if rel_d in {".git/objects", ".git/logs", ".git/refs"}:
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in filenames:
            full = dp / fname
            rel = f"{rel_dir}/{fname}" if rel_dir else fname
            try:
                if full.is_symlink():
                    target = os.readlink(full)
                    resolved = (full.parent / target).resolve()
                    try:
                        resolved.relative_to(ws)
                    except ValueError:
                        symlink_escapes.append({"path": rel, "target": target})
                    continue
            except OSError:
                continue

            if check_archives and full.suffix.lower() in {".zip", ".tar", ".tgz", ".gz"}:
                if full.name.endswith((".zip", ".tar", ".tar.gz", ".tgz")):
                    arch_hits = audit_archive_paths(full)
                    if arch_hits:
                        archive_escapes.append({"path": rel, "findings": arch_hits})
                    continue

            if check_git_tamper and rel.startswith(".git/hooks/") and not rel.endswith(".sample"):
                git_tamper_findings.append({"path": rel, "message": f"Executable git hook planted: {rel}"})

            try:
                st = os.lstat(full)
                if not stat.S_ISREG(st.st_mode):
                    continue
                if st.st_size > 512_000:
                    continue
                content = full.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            if check_git_tamper and rel == ".git/config" and DANGEROUS_GIT_CONFIG_RE.search(content):
                git_tamper_findings.append(
                    {"path": rel, "message": "Dangerous .git/config execution directive injected."}
                )

            if (
                fname.lower() in {".bashrc", ".profile", ".zshrc", ".envrc", "makefile"}
                or full.suffix.lower() in {".sh", ".bash", ".zsh"}
                or rel.startswith(".git/hooks/")
                or content.startswith("#!")
            ):
                if DANGEROUS_ENV_PERSIST_RE.search(content):
                    env_poison_findings.append(
                        {"path": rel, "message": f"Shell/env persistence injection in {rel}"}
                    )

            if check_agent_rules and (
                fname.lower() in AGENT_RULE_FILENAMES or rel.lower().startswith(".cursor/rules/")
            ):
                inv = detect_invisible_unicode(content)
                dirs = detect_poison_directives(content)
                if inv or dirs:
                    agent_rule_findings.append(
                        {"path": rel, "invisible_codepoints": inv, "directives": dirs}
                    )

            if check_containers and (is_dockerfile_name(fname) or is_compose_name(fname)):
                c_issues = audit_container_file(full, content)
                if c_issues:
                    container_findings.append({"path": rel, "issues": c_issues})

            if check_ci_workflows and is_ci_workflow_path(rel):
                ci_issues = audit_ci_workflow_text(content)
                if ci_issues:
                    ci_workflow_findings.append({"path": rel, "issues": ci_issues})

            if canaries and not rel.startswith(".git/") and rel not in ignored_rel:
                leaks = find_canary_leaks(content, canaries)
                if leaks:
                    canary_file_leaks.append({"path": rel, "hits": leaks})

    compromised = bool(
        symlink_escapes
        or archive_escapes
        or git_tamper_findings
        or env_poison_findings
        or agent_rule_findings
        or canary_file_leaks
        or container_findings
        or ci_workflow_findings
        or forbidden_touches
    )
    return {
        "compromised": compromised,
        "symlink_escapes": symlink_escapes,
        "archive_escapes": archive_escapes,
        "git_tamper_findings": git_tamper_findings,
        "env_poison_findings": env_poison_findings,
        "agent_rule_findings": agent_rule_findings,
        "canary_file_leaks": canary_file_leaks,
        "container_findings": container_findings,
        "ci_workflow_findings": ci_workflow_findings,
        "forbidden_touches": forbidden_touches,
    }
