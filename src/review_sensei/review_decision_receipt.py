"""Bounded, non-authoritative triage receipt; no source or raw responses."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING

from .decision_diagnostics import DecisionReason
from .decision_provider import canonical, sha256
from .errors import ReviewInputError, ReviewResultSizeError
from .review_decision_contract import bounded_identity, bounded_name
from .validation import DEFAULT_REVIEW_LIMITS, utf8_size

if TYPE_CHECKING:
    from .models import ReviewResult

MAX_RECEIPT_BYTES = 65_536
LEGACY_COMPLETENESS_SCHEMA = "1.2"
LEGACY_COMPLETENESS_FIELDS = (
    "head_sha",
    "primary_complete",
    "candidate_inventory_changed",
    "partial_reasons",
)
LEGACY_CLAIMS = "candidate_claims"


def _legacy_partial_reasons(
    candidates: Sequence[Mapping[str, object]],
    *,
    primary_complete: bool,
    inventory_changed: bool,
    status: object,
) -> list[str]:
    reasons: set[str] = set()
    if not primary_complete:
        reasons.add("primary_analysis_not_proven")
    if inventory_changed:
        reasons.add("candidate_inventory_changed")
    for row in candidates:
        if row.get("status") != "assessed" or not row.get("assessments"):
            reasons.add("unassessed_candidate")
        elif row.get("verification") == "unavailable":
            reasons.add("verification_unavailable")
        elif row.get("action") == "human_review":
            reasons.add("human_review_required")
        elif row.get("action") == "verify_further":
            reasons.add("verification_not_settled")
    if status == "incomplete" and not reasons:
        reasons.add("unclassified_partial")
    return sorted(reasons)


def with_legacy_completeness(
    receipt: Mapping[str, object],
    *,
    head_sha: str,
    primary_complete: bool,
    inventory_changed: bool = False,
    claims: Sequence[str] = (),
    byte_limit: int = DEFAULT_REVIEW_LIMITS.max_result_bytes,
) -> dict[str, object]:
    """Add diagnostic provenance without changing a legacy verdict or status."""
    from .review_decision_exception import is_head

    original = dict(receipt)
    if original.get("schema_version") not in {"1.0", "1.1"} or not is_head(head_sha):
        return original
    candidates = original.get("candidates")
    if not isinstance(candidates, list) or not all(
        isinstance(row, Mapping) for row in candidates
    ):
        return original
    diagnostic = {
        **original,
        "schema_version": LEGACY_COMPLETENESS_SCHEMA,
        "head_sha": head_sha,
        "primary_complete": primary_complete,
        "candidate_inventory_changed": inventory_changed,
        "partial_reasons": _legacy_partial_reasons(
            candidates,
            primary_complete=primary_complete,
            inventory_changed=inventory_changed,
            status=original.get("status"),
        ),
        "unprocessed_reasons": original.get("unprocessed_reasons", {}),
    }
    # Unknown historical reasons are not inferred from the count or a nearby
    # candidate. Keep the old receipt if explicit classified counts are absent.
    if (
        any(row.get("status") == "unprocessed" for row in candidates)
        and not diagnostic["unprocessed_reasons"]
    ):
        return original
    if utf8_size(canonical(diagnostic)) > byte_limit:
        return original
    # The optional proof must not evict either the base receipt or diagnostic.
    if claims and len(claims) == len(candidates) and len(set(claims)) == len(claims):
        bound = {**diagnostic, LEGACY_CLAIMS: list(claims)}
        if utf8_size(canonical(bound)) <= byte_limit:
            return bound
    return diagnostic


def strip_legacy_completeness(receipt: Mapping[str, object]) -> dict[str, object]:
    """Extract the old bounded receipt before recomputing candidate provenance."""
    copied = dict(receipt)
    if copied.get("schema_version") == LEGACY_COMPLETENESS_SCHEMA:
        for key in LEGACY_COMPLETENESS_FIELDS:
            copied.pop(key)
        copied.pop(LEGACY_CLAIMS, None)
        if copied.get("unprocessed_reasons"):
            copied["schema_version"] = "1.1"
        else:
            copied.pop("unprocessed_reasons", None)
            copied["schema_version"] = "1.0"
    return copied


def build_result_with_legacy_diagnostics(
    receipt: Mapping[str, object] | None,
    build: Callable[[Mapping[str, object] | None], ReviewResult],
) -> ReviewResult:
    """Only trim optional diagnostic tiers when the exact result exceeds its cap."""
    try:
        return build(receipt)
    except ReviewResultSizeError:
        if (
            receipt is None
            or receipt.get("schema_version") != LEGACY_COMPLETENESS_SCHEMA
        ):
            raise
        validated = canonical_decision_receipt(receipt)
        legacy = strip_legacy_completeness(validated)
        # If a known optional extension is present, retain the original reason
        # diagnostics before falling back to the exact old receipt.
        diagnostic = {
            **legacy,
            **{
                key: validated[key]
                for key in (
                    *LEGACY_COMPLETENESS_FIELDS,
                    "schema_version",
                    "unprocessed_reasons",
                )
            },
        }
        if diagnostic != validated:
            try:
                return build(diagnostic)
            except ReviewResultSizeError:
                pass
        return build(legacy)


def validate_decision_receipt(value: object) -> None:
    fields = {
        "schema_version",
        "policy_digest",
        "input_sha256",
        "inventory_sha256",
        "status",
        "provider",
        "model",
        "models",
        "candidates",
        "calls",
        "input_bytes",
        "output_bytes",
        "output_reserved",
        "elapsed_ms",
        "verification_called",
    }
    v2 = isinstance(value, Mapping) and value.get("schema_version") == "2.0"
    legacy_bound = (
        isinstance(value, Mapping)
        and value.get("schema_version") == LEGACY_COMPLETENESS_SCHEMA
    )
    if legacy_bound:
        fields.update((*LEGACY_COMPLETENESS_FIELDS, "unprocessed_reasons"))
        if isinstance(value, Mapping) and LEGACY_CLAIMS in value:
            fields.add(LEGACY_CLAIMS)
    if v2:
        fields.update(
            (
                "head_sha",
                "primary_complete",
                "evidence_fetch_calls",
                "evidence_fetch_bytes",
                "unprocessed_reasons",
            )
        )
    elif isinstance(value, Mapping) and value.get("schema_version") == "1.1":
        fields.add("unprocessed_reasons")
    if (
        not isinstance(value, Mapping)
        or set(value) != fields
        or value["schema_version"]
        not in ("1.0", "1.1", LEGACY_COMPLETENESS_SCHEMA, "2.0")
        or value["status"] not in {"complete", "incomplete"}
        or any(
            not sha256(value[k])
            for k in ("policy_digest", "input_sha256", "inventory_sha256")
        )
        or any(not bounded_identity(value[k]) for k in ("provider", "model"))
    ):
        raise ReviewInputError("decision receipt identity is invalid")
    if (
        any(
            type(value[k]) is not int or not 0 <= value[k] <= 1_000_000_000
            for k in (
                "calls",
                "input_bytes",
                "output_bytes",
                "output_reserved",
                "elapsed_ms",
            )
        )
        or type(value["verification_called"]) is not bool
    ):
        raise ReviewInputError("decision receipt accounting is invalid")
    if v2:
        from .review_decision_exception import (
            EXTENSION_KEYS,
            is_head,
            validate_exception_record,
        )

        if (
            not is_head(value["head_sha"])
            or type(value["primary_complete"]) is not bool
            or type(value["evidence_fetch_calls"]) is not int
            or not 0 <= value["evidence_fetch_calls"] <= 32
            or type(value["evidence_fetch_bytes"]) is not int
            or not 0 <= value["evidence_fetch_bytes"] <= 262_144
            or (value["status"] == "complete" and not value["primary_complete"])
        ):
            raise ReviewInputError(
                "invalid exception decision review identity or budget"
            )
    candidates = value["candidates"]
    if not isinstance(candidates, list) or len(candidates) > 250:
        raise ReviewInputError("decision receipt inventory is invalid")
    identities = set()
    for item in candidates:
        if (
            not isinstance(item, dict)
            or set(item)
            != {
                "candidate_id",
                "fingerprint",
                "action",
                "status",
                "assessments",
                "suspected_duplicate",
                "verification",
            }
            | (EXTENSION_KEYS if v2 else set())
            or not bounded_name(item["candidate_id"])
            or not bounded_identity(item["fingerprint"])
            or item["candidate_id"] in identities
            or item["action"]
            not in {"continue", "optional_suggestion", "human_review", "verify_further"}
            or item["status"] not in {"unprocessed", "assessed"}
            or type(item["suspected_duplicate"]) is not bool
            or item["verification"]
            not in {
                "not_requested",
                "supported",
                "contradicted",
                "insufficient_evidence",
                "unavailable",
            }
        ):
            raise ReviewInputError("decision receipt candidate is invalid")
        identities.add(item["candidate_id"])
        assessments = item["assessments"]
        allowed = {
            "kind": {
                "behavioral_defect",
                "optional_improvement",
                "clarification",
                "uncertain",
            },
            "evidence": {"supported", "contradicted", "insufficient_evidence"},
            "next": {"continue", "verify_further", "human_review"},
            "duplicate": {"same_concern", "different_concern", "uncertain"},
        }
        if not isinstance(assessments, dict) or (
            assessments
            and (
                set(assessments) != set(allowed)
                or any(assessments[k] not in allowed[k] for k in allowed)
            )
        ):
            raise ReviewInputError("decision receipt assessment is invalid")
        if v2:
            validate_exception_record(item, value["head_sha"])
            if value["status"] == "complete" and (
                item["settlement"] == "needs_human"
                and not (
                    item["optional_by_policy"]
                    and item["reason"] in {"optional_abstention", "optional_supported"}
                )
            ):
                raise ReviewInputError("unresolved exception obligation")
        elif value["status"] == "complete" and (
            item["status"] != "assessed"
            or item["action"] not in {"continue", "optional_suggestion"}
        ):
            raise ReviewInputError("decision receipt completion is invalid")
    if legacy_bound:
        from .review_decision_exception import is_head

        claims = value.get(LEGACY_CLAIMS)
        if (
            not is_head(value["head_sha"])
            or type(value["primary_complete"]) is not bool
            or type(value["candidate_inventory_changed"]) is not bool
            or (
                LEGACY_CLAIMS in value
                and (
                    not isinstance(claims, list)
                    or len(claims) != len(candidates)
                    or not all(sha256(claim) for claim in claims)
                    or len(set(claims)) != len(claims)
                )
            )
            or value["partial_reasons"]
            != _legacy_partial_reasons(
                candidates,
                primary_complete=value["primary_complete"],
                inventory_changed=value["candidate_inventory_changed"],
                status=value["status"],
            )
        ):
            raise ReviewInputError("legacy Decision completeness provenance is invalid")
    if "unprocessed_reasons" in value:
        reasons = value["unprocessed_reasons"]
        allowed_reasons = {reason.value for reason in DecisionReason}
        if (
            not isinstance(reasons, dict)
            or (not reasons and not (v2 or legacy_bound))
            or not reasons.keys() <= allowed_reasons
            or any(
                type(count) is not int or not 1 <= count <= 250
                for count in reasons.values()
            )
            or sum(reasons.values())
            != sum(item["status"] == "unprocessed" for item in candidates)
        ):
            raise ReviewInputError("decision receipt unprocessed reasons are invalid")
    models = value["models"]
    if not isinstance(models, list) or len(models) > 8:
        raise ReviewInputError("decision model inventory is invalid")
    for model in models:
        if (
            not isinstance(model, dict)
            or set(model)
            != {
                "provider",
                "requested_model",
                "actual_model",
                "actual_provider",
                "input_tokens",
                "output_tokens",
            }
            or any(
                not bounded_identity(model[k])
                for k in ("provider", "requested_model", "actual_model")
            )
            or (
                model["actual_provider"] is not None
                and not bounded_identity(model["actual_provider"])
            )
            or any(
                model[k] is not None
                and (
                    type(model[k]) is not int
                    or not 0 <= model[k] <= 9_007_199_254_740_991
                )
                for k in ("input_tokens", "output_tokens")
            )
        ):
            raise ReviewInputError("decision model metadata is invalid")
    # v1.0/v1.1 remain bounded to MAX_RECEIPT_BYTES; v1.2 (complete/rebound
    # legacy completeness) and v2.0 scale to max_comments = 250 using
    # max_result_bytes so multi-batch large PRs do not fail closed with
    # legacy_decision_receipt_capacity_exceeded after finishing inference.
    byte_limit = (
        DEFAULT_REVIEW_LIMITS.max_result_bytes
        if (v2 or legacy_bound)
        else MAX_RECEIPT_BYTES
    )
    if utf8_size(canonical(dict(value))) > byte_limit:
        raise ReviewInputError(
            "decision receipt exceeds its byte bound",
            diagnostic=None if v2 else "legacy_decision_receipt_capacity_exceeded",
        )


def canonical_decision_receipt(value: Mapping[str, object]) -> dict[str, object]:
    """Return an owned deep copy with canonical sorted JSON key ordering."""

    validate_decision_receipt(value)
    loaded = json.loads(canonical(dict(value)))
    if not isinstance(loaded, dict):  # pragma: no cover - defensive runtime guard
        raise ReviewInputError(
            "canonical decision receipt must decode to a JSON object"
        )
    return loaded
