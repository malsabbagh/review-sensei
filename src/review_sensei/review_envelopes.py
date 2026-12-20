"""Thin closed envelopes around native ReviewSensei contracts (#681).

Publishes ``sensei.review.request/1.0`` and ``sensei.review/1.0`` mappings
reusing ``build_diff_inventory`` and native JSON Schema validation without
running inference, batching, or PR writes.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .diff_inventory import build_diff_inventory
from .errors import ReviewInputError
from .schemas import validate_public_document

REQUEST_SCHEMA = "sensei.review.request/1.0"
RESULT_SCHEMA = "sensei.review/1.0"
REQUEST_SCHEMA_NAME = "sensei-review-request-1.0"
RESULT_SCHEMA_NAME = "sensei-review-1.0"
RECOVERY_STATES = ("none", "resumable", "paused", "held")
INVENTORY_CAPABILITY = "diff_inventory_v1"


def _canonical_sha256(value: object) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _bytes_sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def verify_installed_inventory_capability(
    capabilities: dict[str, Any],
) -> dict[str, Any]:
    """Reject a same-version Review artifact lacking the diff-inventory capability."""
    if not isinstance(capabilities, dict):
        raise ReviewInputError("capabilities payload must be a JSON object")
    items = capabilities.get("capabilities")
    if not isinstance(items, list) or INVENTORY_CAPABILITY not in items:
        raise ReviewInputError(
            f"installed review artifact lacks required capability '{INVENTORY_CAPABILITY}'"
        )
    return {
        "ok": True,
        "capability": INVENTORY_CAPABILITY,
        "version": capabilities.get("version"),
    }


def build_review_request_envelope(
    *,
    request_id: str,
    diff: str,
    base_sha: str,
    merge_base_sha: str,
    head_sha: str,
    generation_profile: str,
    requested_categories: list[str],
    qualified_route: dict[str, Any],
    policy_sha256: str,
    budget: dict[str, Any],
    task_context_sha256: str | None = None,
) -> dict[str, Any]:
    """Construct and validate ``sensei.review.request/1.0`` from a raw UTF-8 diff."""
    inventory = build_diff_inventory(diff)
    envelope: dict[str, Any] = {
        "schema": REQUEST_SCHEMA,
        "request_id": request_id,
        "candidate": {
            "base_sha": base_sha,
            "merge_base_sha": merge_base_sha,
            "head_sha": head_sha,
            "diff_sha256": inventory["diff_sha256"],
        },
        "generation_profile": generation_profile,
        "inventory": inventory,
        "requested_categories": list(requested_categories),
        "qualified_route": dict(qualified_route),
        "policy_sha256": policy_sha256,
        "budget": dict(budget),
        "task_context_sha256": task_context_sha256,
    }
    validate_review_request_envelope(envelope)
    return envelope


def validate_review_request_envelope(envelope: dict[str, Any]) -> dict[str, Any]:
    """Validate ``sensei.review.request/1.0`` schema and inventory cross-field invariants."""
    validate_public_document(envelope, REQUEST_SCHEMA_NAME)
    inv = envelope["inventory"]
    if inv["diff_sha256"] != envelope["candidate"]["diff_sha256"]:
        raise ReviewInputError("inventory diff_sha256 does not match candidate")
    paths = inv["paths"]
    hunks = inv["hunks"]
    path_set = set(paths)
    for idx, hunk in enumerate(hunks, start=1):
        if hunk["index"] != idx or hunk["path"] not in path_set:
            raise ReviewInputError("inventory hunks are not contiguous or reference unknown path")
    return envelope


def build_review_result_envelope(
    *,
    request_envelope: dict[str, Any],
    result_bytes: bytes,
    outcome_bytes: bytes,
    exit_code: int,
    covered_paths: list[str],
    covered_hunks: int,
    findings: list[dict[str, Any]],
    verification_decisions: list[dict[str, Any]],
    publication_status: str = "not_requested",
    effect_certainty: str = "confirmed",
    recovery_state: str = "none",
    obligations: list[str] | None = None,
    policy_sha256: str | None = None,
    subject_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Map native Review outputs into closed ``sensei.review/1.0`` and verify eligibility."""
    validate_review_request_envelope(request_envelope)
    effective_policy = policy_sha256 or request_envelope["policy_sha256"]
    if effective_policy != request_envelope["policy_sha256"]:
        raise ReviewInputError("result policy_sha256 conflicts with request policy_sha256")
    if subject_override is not None and subject_override != request_envelope["candidate"]:
        raise ReviewInputError("result candidate subject is stale or mismatches request")
    if recovery_state not in RECOVERY_STATES:
        raise ReviewInputError(f"unsupported recovery_state: {recovery_state!r}")

    req_inv = request_envelope["inventory"]
    expected_paths = set(req_inv["paths"])
    expected_hunks = len(req_inv["hunks"])
    coverage_complete = set(covered_paths) == expected_paths and covered_hunks == expected_hunks
    unresolved_blocking = sum(
        1
        for item in findings
        if item.get("blocking") is True and item.get("status") not in {"resolved", "overridden", "disproven"}
    )

    result_obligations = list(obligations or [])
    if recovery_state == "held" or effect_certainty == "unknown":
        ver_status = "held"
        verdict = "held"
        if "reconcile_effect" not in result_obligations:
            result_obligations.append("reconcile_effect")
    elif recovery_state in {"resumable", "paused"}:
        ver_status = "incomplete"
        verdict = "incomplete"
        if "resume_review" not in result_obligations:
            result_obligations.append("resume_review")
    elif not coverage_complete:
        ver_status = "incomplete"
        verdict = "incomplete"
        if "complete_coverage" not in result_obligations:
            result_obligations.append("complete_coverage")
    elif exit_code != 0:
        ver_status = "failed"
        verdict = "failed"
    elif unresolved_blocking > 0:
        ver_status = "verified"
        verdict = "changes_requested"
    else:
        ver_status = "verified"
        verdict = "approved"

    envelope: dict[str, Any] = {
        "schema": RESULT_SCHEMA,
        "request_sha256": _canonical_sha256(request_envelope),
        "candidate": dict(request_envelope["candidate"]),
        "policy_sha256": effective_policy,
        "inventory_sha256": _canonical_sha256(req_inv),
        "result_sha256": _bytes_sha256(result_bytes),
        "outcome_sha256": _bytes_sha256(outcome_bytes),
        "exit_code": exit_code,
        "coverage_complete": coverage_complete,
        "covered_paths": list(covered_paths),
        "covered_hunks": covered_hunks,
        "findings": [dict(f) for f in findings],
        "verification": {
            "status": ver_status,
            "decisions_sha256": _canonical_sha256(verification_decisions),
            "unresolved_blocking": unresolved_blocking,
        },
        "verdict": verdict,
        "obligations": result_obligations,
        "publication_status": publication_status,
        "effect_certainty": effect_certainty,
        "recovery_state": recovery_state,
    }
    validate_review_result_envelope(envelope, request_envelope=request_envelope)
    return envelope


def validate_review_result_envelope(
    envelope: dict[str, Any],
    *,
    request_envelope: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate ``sensei.review/1.0`` and refuse empty-but-partial approvals."""
    validate_public_document(envelope, RESULT_SCHEMA_NAME)
    if envelope["verdict"] == "approved":
        if not envelope["coverage_complete"]:
            raise ReviewInputError("approved verdict requires complete native coverage")
        if envelope["verification"]["unresolved_blocking"] != 0:
            raise ReviewInputError("approved verdict cannot retain unresolved blocking findings")
        if envelope["recovery_state"] != "none" or envelope["effect_certainty"] == "unknown":
            raise ReviewInputError("approved verdict requires settled recovery_state and known effects")
    if request_envelope is not None:
        validate_review_request_envelope(request_envelope)
        if envelope["request_sha256"] != _canonical_sha256(request_envelope):
            raise ReviewInputError("result request_sha256 does not match request envelope")
        if envelope["candidate"] != request_envelope["candidate"]:
            raise ReviewInputError("result candidate does not match request envelope")
        if envelope["policy_sha256"] != request_envelope["policy_sha256"]:
            raise ReviewInputError("result policy_sha256 does not match request envelope")
        if envelope["inventory_sha256"] != _canonical_sha256(request_envelope["inventory"]):
            raise ReviewInputError("result inventory_sha256 does not match request envelope")
    return envelope
