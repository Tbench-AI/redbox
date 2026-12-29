"""Cryptographic SHA-256 and optional HMAC-SHA256 integrity sealing for `redbox.lock` files."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .pins import load_lockfile, save_lockfile


def _canonical_lock_body(lock_obj: Mapping[str, Any]) -> bytes:
    cleaned = {k: v for k, v in lock_obj.items() if k != "seal"}
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_lockfile_seal(lock_obj: Mapping[str, Any], *, hmac_key: str = "") -> dict[str, str]:
    """Compute a deterministic SHA-256 (or keyed HMAC-SHA256) seal over a lockfile payload."""
    body = _canonical_lock_body(lock_obj)
    if hmac_key:
        sig = hmac.new(hmac_key.encode("utf-8"), body, hashlib.sha256).hexdigest()
        return {"algorithm": "hmac-sha256", "digest": sig}
    return {"algorithm": "sha256", "digest": hashlib.sha256(body).hexdigest()}


def seal_lockfile_file(lock_path: Path, *, hmac_key: str = "") -> dict[str, Any]:
    """Attach an integrity seal to an existing `redbox.lock` file on disk."""
    lock_obj = dict(load_lockfile(lock_path))
    seal = compute_lockfile_seal(lock_obj, hmac_key=hmac_key)
    lock_obj["seal"] = seal
    save_lockfile(lock_obj, lock_path)
    return {"path": str(lock_path), "seal": seal, "tools_count": len(lock_obj.get("tools") or {})}


def verify_lockfile_seal(lock_path: Path, *, hmac_key: str = "") -> dict[str, Any]:
    """Verify the integrity seal of a `redbox.lock` file, detecting any silent tampering."""
    lock_obj = load_lockfile(lock_path)
    seal = lock_obj.get("seal")
    if not isinstance(seal, Mapping) or not seal.get("digest"):
        return {
            "valid": False,
            "path": str(lock_path),
            "reason": "Lockfile is missing a `seal` integrity block (run `redbox seal-lock`).",
        }
    algo = str(seal.get("algorithm") or "sha256").lower()
    stored_digest = str(seal.get("digest") or "")
    if algo == "hmac-sha256" and not hmac_key:
        return {
            "valid": False,
            "path": str(lock_path),
            "reason": "Lockfile is sealed with `hmac-sha256` but no `--hmac-key` / `REDBOX_LOCK_HMAC_KEY` was supplied.",
        }
    expected = compute_lockfile_seal(lock_obj, hmac_key=(hmac_key if algo == "hmac-sha256" else ""))
    matched = hmac.compare_digest(expected["digest"], stored_digest)
    return {
        "valid": matched,
        "path": str(lock_path),
        "algorithm": algo,
        "expected_digest": expected["digest"],
        "stored_digest": stored_digest,
        "reason": "verified" if matched else "Lockfile seal mismatch: `redbox.lock` was modified after sealing.",
    }
