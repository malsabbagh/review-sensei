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
    version = capabilities.get("version")
    if not isinstance(version, str) or not version.strip():
        raise ReviewInputError(
            "capabilities payload requires a non-empty string version"
        )
    items = capabilities.get("capabilities")
    if (
        not isinstance(items, list)
        or any(not isinstance(item, str) or not item.strip() for item in items)
        or INVENTORY_CAPABILITY not in items
    ):
        raise ReviewInputError(
            f"installed review artifact lacks required capability '{INVENTORY_CAPABILITY}'"
        )
    return {
        "ok": True,
        "capability": INVENTORY_CAPABILITY,
        "version": version,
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
            raise ReviewInputError(
                "inventory hunks are not contiguous or reference unknown path"
            )
    return envelope


def _validate_coverage_inputs(
    covered_paths: Any,
    covered_hunks: Any,
    expected_paths: set[str],
    expected_hunks: int,
) -> list[str]:
    if not isinstance(covered_paths, list) or any(
        not isinstance(p, str) or not p.strip() for p in covered_paths
    ):
        raise ReviewInputError("covered_paths must be a list of non-empty strings")
    if len(set(covered_paths)) != len(covered_paths):
        raise ReviewInputError("covered_paths must not contain duplicate entries")
    unknown_paths = set(covered_paths) - expected_paths
    if unknown_paths:
        raise ReviewInputError(
            f"covered_paths contains unknown path(s): {sorted(unknown_paths)}"
        )
    if (
        type(covered_hunks) is not int
        or covered_hunks < 0
        or covered_hunks > expected_hunks
    ):
        raise ReviewInputError(
            f"covered_hunks must be an integer in [0, {expected_hunks}]"
        )
    return list(covered_paths)


_MAX_FINDINGS = 500
_MAX_VERIFICATION_DECISIONS = 500
_FINDING_KEYS = frozenset({"fingerprint", "path", "severity", "blocking", "status"})
_RESOLVED_FINDING_STATUSES = frozenset({"resolved", "overridden", "disproven"})


def _validate_findings(findings: Any) -> list[dict[str, Any]]:
    if not isinstance(findings, list):
        raise ReviewInputError("findings must be a list")
    if len(findings) > _MAX_FINDINGS:
        raise ReviewInputError(f"findings exceeds maximum length ({_MAX_FINDINGS})")
    normalized: list[dict[str, Any]] = []
    for idx, item in enumerate(findings):
        if not isinstance(item, dict) or set(item) != _FINDING_KEYS:
            raise ReviewInputError(
                f"findings[{idx}] must contain exact keys {sorted(_FINDING_KEYS)}"
            )
        for field, max_len in (
            ("fingerprint", 256),
            ("path", 4096),
            ("severity", 32),
            ("status", 64),
        ):
            val = item[field]
            if not isinstance(val, str) or not val.strip() or len(val) > max_len:
                raise ReviewInputError(
                    f"findings[{idx}].{field} must be a non-empty string (<= {max_len} chars)"
                )
        if type(item["blocking"]) is not bool:
            raise ReviewInputError(f"findings[{idx}].blocking must be a boolean")
        normalized.append(dict(item))
    return normalized


def _validate_verification_decisions(decisions: Any) -> list[dict[str, Any]]:
    if not isinstance(decisions, list):
        raise ReviewInputError("verification_decisions must be a list")
    if len(decisions) > _MAX_VERIFICATION_DECISIONS:
        raise ReviewInputError(
            f"verification_decisions exceeds maximum length ({_MAX_VERIFICATION_DECISIONS})"
        )
    for idx, item in enumerate(decisions):
        if not isinstance(item, dict):
            raise ReviewInputError(
                f"verification_decisions[{idx}] must be a JSON object"
            )
    return decisions


def _count_unresolved_blocking(findings: list[dict[str, Any]]) -> int:
    return sum(
        1
        for item in findings
        if item["blocking"] is True and item["status"] not in _RESOLVED_FINDING_STATUSES
    )


def _derive_verdict_and_status(
    *,
    recovery_state: str,
    effect_certainty: str,
    publication_status: str,
    coverage_complete: bool,
    exit_code: int,
    unresolved_blocking: int,
    expect_publication: bool,
) -> tuple[str, str, list[str]]:
    required_obligations: list[str] = []
    if (
        recovery_state == "held"
        or effect_certainty == "unknown"
        or publication_status == "unknown"
    ):
        required_obligations.append("reconcile_effect")
        return "held", "held", required_obligations
    if recovery_state in {"resumable", "paused"}:
        required_obligations.append("resume_review")
        return "incomplete", "incomplete", required_obligations
    if not coverage_complete:
        required_obligations.append("complete_coverage")
        return "incomplete", "incomplete", required_obligations
    if exit_code != 0:
        return "failed", "failed", required_obligations
    if unresolved_blocking > 0:
        return "verified", "changes_requested", required_obligations
    if expect_publication and publication_status != "published":
        required_obligations.append("reconcile_publication")
        return "incomplete", "incomplete", required_obligations
    return "verified", "approved", required_obligations


def _check_effect_publication_consistency(
    effect_certainty: str,
    publication_status: str,
) -> None:
    if effect_certainty == "none" and publication_status == "published":
        raise ReviewInputError(
            "publication_status 'published' contradicts effect_certainty 'none'"
        )
    if effect_certainty == "confirmed" and publication_status == "not_requested":
        raise ReviewInputError(
            "effect_certainty 'confirmed' contradicts publication_status 'not_requested'"
        )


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
    effect_certainty: str | None = None,
    recovery_state: str = "none",
    expect_publication: bool = False,
    obligations: list[str] | None = None,
    policy_sha256: str | None = None,
    subject_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Map native Review outputs into closed ``sensei.review/1.0`` and verify eligibility."""
    validate_review_request_envelope(request_envelope)
    effective_policy = policy_sha256 or request_envelope["policy_sha256"]
    if effective_policy != request_envelope["policy_sha256"]:
        raise ReviewInputError(
            "result policy_sha256 conflicts with request policy_sha256"
        )
    if (
        subject_override is not None
        and subject_override != request_envelope["candidate"]
    ):
        raise ReviewInputError(
            "result candidate subject is stale or mismatches request"
        )
    if recovery_state not in RECOVERY_STATES:
        raise ReviewInputError(f"unsupported recovery_state: {recovery_state!r}")
    resolved_effect = (
        ("none" if publication_status == "not_requested" else "confirmed")
        if effect_certainty is None
        else effect_certainty
    )
    _check_effect_publication_consistency(resolved_effect, publication_status)
    validated_findings = _validate_findings(findings)
    _validate_verification_decisions(verification_decisions)

    req_inv = request_envelope["inventory"]
    expected_paths = set(req_inv["paths"])
    expected_hunks = len(req_inv["hunks"])
    validated_paths = _validate_coverage_inputs(
        covered_paths, covered_hunks, expected_paths, expected_hunks
    )
    coverage_complete = (
        set(validated_paths) == expected_paths and covered_hunks == expected_hunks
    )
    unresolved_blocking = _count_unresolved_blocking(validated_findings)
    ver_status, verdict, required_obligations = _derive_verdict_and_status(
        recovery_state=recovery_state,
        effect_certainty=resolved_effect,
        publication_status=publication_status,
        coverage_complete=coverage_complete,
        exit_code=exit_code,
        unresolved_blocking=unresolved_blocking,
        expect_publication=expect_publication,
    )
    result_obligations = list(obligations or [])
    for item in required_obligations:
        if item not in result_obligations:
            result_obligations.append(item)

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
        "covered_paths": validated_paths,
        "covered_hunks": covered_hunks,
        "findings": validated_findings,
        "verification": {
            "status": ver_status,
            "decisions_sha256": _canonical_sha256(verification_decisions),
            "unresolved_blocking": unresolved_blocking,
        },
        "verdict": verdict,
        "obligations": result_obligations,
        "publication_status": publication_status,
        "effect_certainty": resolved_effect,
        "recovery_state": recovery_state,
    }
    validate_review_result_envelope(envelope, request_envelope=request_envelope)
    return envelope


def validate_review_result_envelope(
    envelope: dict[str, Any],
    *,
    request_envelope: dict[str, Any],
) -> dict[str, Any]:
    """Validate ``sensei.review/1.0`` against its request and recompute verdict invariants."""
    if not isinstance(request_envelope, dict):
        raise ReviewInputError(
            "request_envelope is required to validate a review result envelope"
        )
    validate_review_request_envelope(request_envelope)
    validate_public_document(envelope, RESULT_SCHEMA_NAME)

    if envelope["request_sha256"] != _canonical_sha256(request_envelope):
        raise ReviewInputError("result request_sha256 does not match request envelope")
    if envelope["candidate"] != request_envelope["candidate"]:
        raise ReviewInputError("result candidate does not match request envelope")
    if envelope["policy_sha256"] != request_envelope["policy_sha256"]:
        raise ReviewInputError("result policy_sha256 does not match request envelope")
    req_inv = request_envelope["inventory"]
    if envelope["inventory_sha256"] != _canonical_sha256(req_inv):
        raise ReviewInputError(
            "result inventory_sha256 does not match request envelope"
        )

    expected_paths = set(req_inv["paths"])
    expected_hunks = len(req_inv["hunks"])
    validated_paths = _validate_coverage_inputs(
        envelope["covered_paths"],
        envelope["covered_hunks"],
        expected_paths,
        expected_hunks,
    )
    actual_complete = (
        set(validated_paths) == expected_paths
        and envelope["covered_hunks"] == expected_hunks
    )
    if envelope["coverage_complete"] != actual_complete:
        raise ReviewInputError(
            "coverage_complete does not match covered_paths/covered_hunks vs inventory"
        )
    _check_effect_publication_consistency(
        envelope["effect_certainty"], envelope["publication_status"]
    )
    validated_findings = _validate_findings(envelope["findings"])
    recomputed_blocking = _count_unresolved_blocking(validated_findings)
    if envelope["verification"]["unresolved_blocking"] != recomputed_blocking:
        raise ReviewInputError(
            "verification.unresolved_blocking does not match findings"
        )
    expect_pub = (
        "reconcile_publication" in envelope["obligations"]
        and envelope["publication_status"] != "published"
    )
    expected_status, expected_verdict, required_obligations = (
        _derive_verdict_and_status(
            recovery_state=envelope["recovery_state"],
            effect_certainty=envelope["effect_certainty"],
            publication_status=envelope["publication_status"],
            coverage_complete=actual_complete,
            exit_code=envelope["exit_code"],
            unresolved_blocking=recomputed_blocking,
            expect_publication=expect_pub,
        )
    )
    if envelope["verification"]["status"] != expected_status:
        raise ReviewInputError(
            f"verification.status {envelope['verification']['status']!r} does not match derived {expected_status!r}"
        )
    if envelope["verdict"] != expected_verdict:
        raise ReviewInputError(
            f"verdict {envelope['verdict']!r} does not match derived {expected_verdict!r}"
        )
    missing_obligations = [
        item for item in required_obligations if item not in envelope["obligations"]
    ]
    if missing_obligations:
        raise ReviewInputError(
            f"result envelope is missing required obligation(s): {missing_obligations}"
        )
    return envelope
