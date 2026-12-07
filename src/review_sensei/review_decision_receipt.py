"""Bounded, non-authoritative triage receipt; no source or raw responses."""

from __future__ import annotations

import json
from collections.abc import Mapping

from .decision_diagnostics import DecisionReason
from .decision_provider import canonical, sha256
from .errors import ReviewInputError
from .review_decision_contract import bounded_identity, bounded_name
from .validation import DEFAULT_REVIEW_LIMITS

MAX_RECEIPT_BYTES = 65_536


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
        or value["schema_version"] not in ("1.0", "1.1", "2.0")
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
    if "unprocessed_reasons" in value:
        reasons = value["unprocessed_reasons"]
        allowed_reasons = {reason.value for reason in DecisionReason}
        if (
            not isinstance(reasons, dict)
            or (not reasons and not v2)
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
    # v1 remains byte-for-byte bounded as before. Additional per-candidate
    # evidence in v2 is still subject to the existing result-document limit;
    # do not lose all 250 dispatch receipts just because v1 was smaller.
    byte_limit = DEFAULT_REVIEW_LIMITS.max_result_bytes if v2 else MAX_RECEIPT_BYTES
    if len(canonical(dict(value)).encode("utf-8")) > byte_limit:
        raise ReviewInputError("decision receipt exceeds its byte bound")


def canonical_decision_receipt(value: Mapping[str, object]) -> dict[str, object]:
    """Return an owned deep copy with canonical sorted JSON key ordering."""

    validate_decision_receipt(value)
    loaded = json.loads(canonical(dict(value)))
    if not isinstance(loaded, dict):  # pragma: no cover - defensive runtime guard
        raise ReviewInputError(
            "canonical decision receipt must decode to a JSON object"
        )
    return loaded
