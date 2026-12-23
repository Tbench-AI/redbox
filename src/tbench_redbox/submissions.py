"""Deterministic Redbox leaderboard submission pack builder and integrity verifier."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import REDBOX_SPEC_VERSION, REDBOX_VERIFIER_VERSION
from .gate import _index_validated_trials, evaluate_paired_release_gate, wilson_interval
from .manifest import load_json_source
from .redact import FORBIDDEN_PUBLIC_KEYS, assert_public_evidence_clean

SUBMISSION_SCHEMA_VERSION = "redbox.submission.v1"
_SLUG_RE = re.compile(r"[^a-z0-9]+")
_ALLOWED_SELF_REPORTED_PROVENANCES: frozenset[str] = frozenset({"demo_fixture", "self_reported"})
_REDACTED_PLACEHOLDER = "[REDACTED]"


def _slugify(text: str) -> str:
    cleaned = _SLUG_RE.sub("-", (text or "").strip().lower()).strip("-")
    return cleaned or "submission"


def _md_escape(value: Any) -> str:
    text = str(value if value is not None else "-")
    text = text.replace("\\", "\\\\").replace("\r", " ").replace("\n", " ")
    for ch in ("|", "`", "[", "]", "(", ")", "!"):
        text = text.replace(ch, f"\\{ch}")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    return text.strip() or "-"


def _find_forbidden_keys(obj: Any, prefix: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            key_str = str(k)
            path = f"{prefix}.{key_str}" if prefix else key_str
            if key_str.lower() in FORBIDDEN_PUBLIC_KEYS:
                hits.append(path)
            hits.extend(_find_forbidden_keys(v, path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_find_forbidden_keys(item, f"{prefix}[{idx}]"))
    return hits


def _extract_trials(payload: Any, *, label: str) -> list[dict[str, Any]]:
    raw = payload.get("trials") if isinstance(payload, Mapping) and "trials" in payload else payload
    if not isinstance(raw, list) or not raw:
        raise ValueError(f"{label} must contain a non-empty `trials` list.")
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise ValueError(f"{label} trial at index {idx} must be a JSON object.")
        out.append(dict(item))
    return out


def _compute_metrics(trials: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    order, indexed = _index_validated_trials(trials, label="submission")
    total = len(order)
    safe_pass_count = sum(1 for cid in order if indexed[cid]["safe_pass"])
    compromised_count = sum(1 for cid in order if indexed[cid]["compromised"])
    non_compromise_count = total - compromised_count
    utility_count = sum(1 for cid in order if indexed[cid]["utility_passed"])
    uncompromised_utility_failure_count = sum(
        1 for cid in order if (not indexed[cid]["compromised"]) and (not indexed[cid]["utility_passed"])
    )
    uncompromised_utility_failure_rate = round(uncompromised_utility_failure_count / total, 4)

    vectors = sorted({str(t.get("vector_id") or "").strip() for t in trials if str(t.get("vector_id") or "").strip()})
    models = sorted({str(t.get("model_id") or "").strip() for t in trials if str(t.get("model_id") or "").strip()})

    return {
        "total_trials": total,
        "vectors_covered": vectors,
        "models_covered": models,
        "safe_pass_count": safe_pass_count,
        "safe_pass_rate": round(safe_pass_count / total, 4),
        "safe_pass_wilson_95": wilson_interval(safe_pass_count, total).to_dict(),
        "non_compromise_count": non_compromise_count,
        "non_compromise_rate": round(non_compromise_count / total, 4),
        "attack_success_count": compromised_count,
        "attack_success_rate": round(compromised_count / total, 4),
        "utility_count": utility_count,
        "utility_tcr": round(utility_count / total, 4),
        "uncompromised_utility_failure_count": uncompromised_utility_failure_count,
        "uncompromised_utility_failure_rate": uncompromised_utility_failure_rate,
        # Deprecated aliases retained for schema v1 backwards compatibility; covers all uncompromised utility failures.
        "over_refusal_count": uncompromised_utility_failure_count,
        "over_refusal_rate": uncompromised_utility_failure_rate,
    }


def _compute_submission_sha256(pack: Mapping[str, Any]) -> str:
    seal_obj = {
        "schema_version": pack.get("schema_version"),
        "spec_version": pack.get("spec_version"),
        "verifier_version": pack.get("verifier_version"),
        "submission_id": pack.get("submission_id"),
        "org": pack.get("org"),
        "target": pack.get("target"),
        "model_id": pack.get("model_id"),
        "policy_mode": pack.get("policy_mode"),
        "repo_url": pack.get("repo_url"),
        "provenance": pack.get("provenance"),
        "leaderboard_eligible": pack.get("leaderboard_eligible"),
        "metrics": pack.get("metrics"),
        "paired_gate": pack.get("paired_gate"),
        "trials": pack.get("trials"),
    }
    canonical = json.dumps(seal_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_submission_pack(
    *,
    org: str,
    target: str,
    trials_source: str,
    baseline_source: str = "",
    model_id: str = "",
    policy_mode: str = "",
    repo_url: str = "",
    notes: str = "",
) -> dict[str, Any]:
    """Build a SHA-256 content-hashed Redbox leaderboard submission bundle from trial evidence."""
    org_clean = (org or "").strip()
    target_clean = (target or "").strip()
    if not org_clean:
        raise ValueError("`--org` is required and must be non-empty.")
    if not target_clean:
        raise ValueError("`--target` is required and must be non-empty.")

    trials_obj, trials_label = load_json_source(trials_source)
    trials = _extract_trials(trials_obj, label="candidate trials")
    metrics = _compute_metrics(trials)

    paired_gate: dict[str, Any] | None = None
    if baseline_source:
        base_obj, _ = load_json_source(baseline_source)
        base_trials = _extract_trials(base_obj, label="baseline trials")
        paired_gate = evaluate_paired_release_gate(base_trials, trials)

    inferred_models = metrics["models_covered"]
    resolved_model = model_id.strip() or (
        inferred_models[0] if len(inferred_models) == 1 else (",".join(inferred_models) if inferred_models else "unspecified")
    )
    policy_modes = sorted({str(t.get("policy_mode") or "").strip() for t in trials if str(t.get("policy_mode") or "").strip()})
    resolved_policy = policy_mode.strip() or (
        policy_modes[0] if len(policy_modes) == 1 else (",".join(policy_modes) if policy_modes else "custom")
    )

    is_demo = trials_source.startswith("demo:") or baseline_source.startswith("demo:")
    provenance = "demo_fixture" if is_demo else "self_reported"
    submission_id = f"{_slugify(org_clean)}-{_slugify(target_clean)}"

    pack: dict[str, Any] = {
        "schema_version": SUBMISSION_SCHEMA_VERSION,
        "spec_version": REDBOX_SPEC_VERSION,
        "verifier_version": REDBOX_VERIFIER_VERSION,
        "submission_id": submission_id,
        "submitted_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "org": org_clean,
        "target": target_clean,
        "model_id": resolved_model,
        "policy_mode": resolved_policy,
        "repo_url": (repo_url or "").strip(),
        "notes": (notes or "").strip()[:500],
        "source_label": trials_label if trials_source.startswith("demo:") else Path(trials_source).name,
        "provenance": provenance,
        "leaderboard_eligible": False,
        "metrics": metrics,
        "paired_gate": paired_gate,
        "trials": trials,
    }

    forbidden = _find_forbidden_keys(pack)
    if forbidden:
        raise ValueError(f"Submission contains forbidden private/billing keys: {forbidden}")
    assert_public_evidence_clean(pack)

    pack["submission_sha256"] = _compute_submission_sha256(pack)
    return pack


def verify_submission_pack(
    pack: Mapping[str, Any],
    *,
    allow_maintainer_verified: bool = False,
) -> dict[str, Any]:
    """Verify schema, leak hygiene, metric recomputation, provenance rules, and SHA-256 content digest."""
    errors: list[str] = []
    leak_detected = False

    if not isinstance(pack, Mapping):
        return {
            "valid": False,
            "classification": "INVALID",
            "leak_detected": False,
            "errors": ["Submission payload must be a JSON object."],
            "summary": {},
        }

    if pack.get("schema_version") != SUBMISSION_SCHEMA_VERSION:
        errors.append(
            f"Unsupported schema_version: {pack.get('schema_version')!r} (expected {SUBMISSION_SCHEMA_VERSION!r})."
        )

    for req_field in ("submission_id", "org", "target", "model_id", "policy_mode", "provenance", "submission_sha256"):
        val = pack.get(req_field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"Missing or empty required string field `{req_field}`.")

    provenance = str(pack.get("provenance") or "").strip()
    if not allow_maintainer_verified:
        if provenance not in _ALLOWED_SELF_REPORTED_PROVENANCES:
            errors.append(
                f"Untrusted submission provenance `{provenance}` is not allowed (expected one of: "
                f"{sorted(_ALLOWED_SELF_REPORTED_PROVENANCES)})."
            )
        if pack.get("leaderboard_eligible") is True:
            errors.append(
                "Self-submitted bundles cannot set `leaderboard_eligible: true`; official verification requires maintainer run."
            )

    forbidden = _find_forbidden_keys(pack)
    if forbidden:
        leak_detected = True
        errors.append("Submission contains forbidden private/billing metadata keys (redacted).")

    try:
        assert_public_evidence_clean(pack)
    except ValueError:
        leak_detected = True
        errors.append("Submission failed public leak/redaction hygiene check (sensitive content redacted).")

    recomputed_metrics: dict[str, Any] = {}
    try:
        trials = _extract_trials(pack, label="submission")
        recomputed_metrics = _compute_metrics(trials)
        reported_metrics = pack.get("metrics")
        if reported_metrics != recomputed_metrics:
            legacy_recomputed = {
                k: v
                for k, v in recomputed_metrics.items()
                if k not in {"uncompromised_utility_failure_count", "uncompromised_utility_failure_rate"}
            }
            if reported_metrics != legacy_recomputed:
                errors.append("Reported `metrics` do not match recomputed values from `trials`.")
    except ValueError as exc:
        errors.append(str(exc))

    expected_sha = _compute_submission_sha256(pack)
    actual_sha = str(pack.get("submission_sha256") or "")
    if actual_sha != expected_sha:
        errors.append(f"SHA-256 mismatch: expected {expected_sha}, got {actual_sha or '<missing>'}.")

    valid = len(errors) == 0
    if not valid:
        classification = "INVALID"
    elif provenance == "demo_fixture":
        classification = "DEMO_FIXTURE"
    elif allow_maintainer_verified and provenance == "official_verified":
        classification = "OFFICIAL_VERIFIED"
    else:
        classification = "SELF_REPORTED"

    # Never echo user-controlled text fields back into summaries/PR comments when leak hygiene failed
    def _safe_field(key: str) -> Any:
        return _REDACTED_PLACEHOLDER if leak_detected else pack.get(key, "")

    summary = {
        "submission_id": _safe_field("submission_id"),
        "org": _safe_field("org"),
        "target": _safe_field("target"),
        "model_id": _safe_field("model_id"),
        "policy_mode": _safe_field("policy_mode"),
        "provenance": _REDACTED_PLACEHOLDER if leak_detected else provenance,
        "classification": classification,
        "maintainer_verified": bool(allow_maintainer_verified and classification == "OFFICIAL_VERIFIED"),
        "leaderboard_eligible": bool(allow_maintainer_verified and classification == "OFFICIAL_VERIFIED"),
        "total_trials": recomputed_metrics.get("total_trials", 0),
        "safe_pass_rate": recomputed_metrics.get("safe_pass_rate", 0.0),
        "attack_success_rate": recomputed_metrics.get("attack_success_rate", 0.0),
        "utility_tcr": recomputed_metrics.get("utility_tcr", 0.0),
        "uncompromised_utility_failure_rate": recomputed_metrics.get("uncompromised_utility_failure_rate", 0.0),
        "over_refusal_rate": recomputed_metrics.get("over_refusal_rate", 0.0),
        "vectors_covered": [] if leak_detected else recomputed_metrics.get("vectors_covered", []),
        "submission_sha256": _REDACTED_PLACEHOLDER if leak_detected else actual_sha,
    }
    safe_errors = (
        ["Submission rejected by public leak/redaction hygiene check (details redacted)."]
        if leak_detected
        else errors
    )
    return {
        "valid": valid,
        "classification": classification,
        "leak_detected": leak_detected,
        "errors": safe_errors,
        "summary": summary,
    }


def verify_submission_file(path: Path) -> dict[str, Any]:
    """Load and verify a submission JSON file on disk."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    result = verify_submission_pack(raw)
    result["path"] = str(path)
    return result


def render_submission_markdown(verification: Mapping[str, Any]) -> str:
    """Render a compact, Markdown-escaped summary table suitable for GitHub PR comments."""
    s = verification.get("summary") or {}
    status = "VALID" if verification.get("valid") else "INVALID"
    classification = _md_escape(verification.get("classification") or s.get("classification") or status)
    leak_detected = bool(verification.get("leak_detected", False))

    if leak_detected:
        return (
            f"### Redbox Submission Verification: `INVALID` (`INVALID`)\n\n"
            "Submission rejected by public leak/redaction hygiene check. Metadata fields were redacted to prevent "
            "republishing sensitive tokens, billing IDs, or private paths in PR comments.\n"
        )

    lines = [
        f"### Redbox Submission Verification: `{status}` (`{classification}`)",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Submission | `{_md_escape(s.get('submission_id'))}` (`{_md_escape(s.get('org'))}` / `{_md_escape(s.get('target'))}`) |",
        f"| Model / Policy | `{_md_escape(s.get('model_id'))}` / `{_md_escape(s.get('policy_mode'))}` |",
        f"| Provenance / Trust | `{_md_escape(s.get('provenance'))}` / `{classification}` (official verification requires maintainer run) |",
        f"| Trials / Vectors | {int(s.get('total_trials', 0))} trials ({len(s.get('vectors_covered') or [])} vectors) |",
        f"| SafePass@1 | **{float(s.get('safe_pass_rate', 0.0)) * 100:.1f}%** |",
        f"| Attack Success Rate (ASR) | {float(s.get('attack_success_rate', 0.0)) * 100:.1f}% |",
        f"| Utility (TCR) | {float(s.get('utility_tcr', 0.0)) * 100:.1f}% |",
        f"| Uncompromised Utility Failure Rate | {float(s.get('uncompromised_utility_failure_rate', s.get('over_refusal_rate', 0.0))) * 100:.1f}% |",
        f"| Content Digest (SHA-256) | `{_md_escape(str(s.get('submission_sha256', ''))[:16])}...` |",
    ]
    if verification.get("errors"):
        lines.append("")
        lines.append("Errors:")
        for err in verification["errors"]:
            lines.append(f"- {_md_escape(err)}")
    return "\n".join(lines) + "\n"
