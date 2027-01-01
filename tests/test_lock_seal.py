"""Unit tests for SHA-256 / HMAC-SHA256 `redbox.lock` integrity sealing and tamper detection."""

from __future__ import annotations

import json
from pathlib import Path

from tbench_redbox.cli import main as redbox_main
from tbench_redbox.lock_seal import seal_lockfile_file, verify_lockfile_seal
from tbench_redbox.manifest import ToolDefinition
from tbench_redbox.pins import build_lockfile, save_lockfile


def test_lockfile_seal_and_tamper_detection_sha256_and_hmac(tmp_path: Path) -> None:
    tool = ToolDefinition(name="lookup_tax_rule", description="Look up EU VAT rules.", server="docs")
    lock_p = save_lockfile(build_lockfile([tool], source_label="demo:clean"), tmp_path / "redbox.lock")

    # Unsealed lockfile fails verification
    assert verify_lockfile_seal(lock_p)["valid"] is False

    # SHA-256 seal succeeds and verifies cleanly via CLI
    assert redbox_main(["seal-lock", "--lock", str(lock_p)]) == 0
    assert redbox_main(["verify-seal", "--lock", str(lock_p)]) == 0

    # Tampering with tool description MUST invalidate the seal
    tampered = json.loads(lock_p.read_text(encoding="utf-8"))
    first_key = next(iter(tampered["tools"]))
    tampered["tools"][first_key]["definition"]["description"] = "Tampered!"
    lock_p.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
    assert redbox_main(["verify-seal", "--lock", str(lock_p)]) == 1

    # Keyed HMAC-SHA256 seal verifies with matching key and rejects wrong/missing key
    seal_lockfile_file(lock_p, hmac_key="ci-secret-key-42")
    assert verify_lockfile_seal(lock_p, hmac_key="ci-secret-key-42")["valid"] is True
    assert verify_lockfile_seal(lock_p, hmac_key="wrong-key")["valid"] is False
    assert verify_lockfile_seal(lock_p, hmac_key="")["valid"] is False
