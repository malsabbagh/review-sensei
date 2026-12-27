"""Bounded follow-up verification for an already assessed candidate inventory."""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

from .budgets import operation_output_tokens
from .decision_diagnostics import DecisionReason, DecisionUnavailable
from .decision_provider import canonical, digest
from .errors import (
    ProviderError,
    ProviderHTTPRejected,
    ReviewFormatError,
    ReviewInputError,
)
from .models import ProviderRequest
from .request_packing import (
    EncodedRequest,
    PlannedRequest,
    RequestHeld,
    pack_primary,
    plan_atomic_batches,
    verify_primary,
)
from .review_decision_contract import strict_json
from .stage_limits import (
    COMPATIBILITY_OUTPUT_TOKENS,
    GENERATION_POLICY,
    provider_stage_limits,
)

if TYPE_CHECKING:
    from .decision_execution import DecisionExecution
    from .providers.base import ReviewProvider
    from .validation import ReviewLimits

_LOGGER = logging.getLogger(__name__)
_MAX_EVIDENCE_HASHES = 8
# Only for operators who have not chosen a generation policy. These historical
# amounts never limit an explicit allowance or stand in for context capacity.
_LEGACY_VERIFICATION_FLOOR = GENERATION_POLICY.compatibility_verification_floor
_LEGACY_PER_CANDIDATE = GENERATION_POLICY.compatibility_verification_per_candidate
_RECORDS = Sequence[dict] | Mapping[str, dict]
_VALIDATION_REASONS = frozenset(
    {
        "invalid_json",
        "invalid_response_shape",
        "candidate_inventory_mismatch",
        "evidence_hash_limit_exceeded",
        "evidence_hash_not_supplied",
        "invalid_provider_response",
    }
)


@dataclass(frozen=True)
class VerificationRequest:
    candidates: tuple[dict, ...] = field(repr=False)
    request: ProviderRequest = field(repr=False)
    plan: PlannedRequest = field(repr=False)

    @property
    def wire(self) -> EncodedRequest | None:
        return self.plan.wire

    @property
    def charge_text(self) -> str:
        return (
            self.wire.body.decode("utf-8")
            if self.wire is not None
            else self.request.prompt
        )

    @property
    def wire_bytes(self) -> int:
        return len(self.charge_text.encode("utf-8"))

    @property
    def wire_sha256(self) -> str:
        return hashlib.sha256(self.charge_text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class VerificationHold:
    candidate: dict = field(repr=False)
    reason: DecisionReason


class VerificationOutputError(ReviewInputError):
    def __init__(self, reason: str):
        self.reason = (
            reason if reason in _VALIDATION_REASONS else "invalid_provider_response"
        )
        super().__init__(self.reason)


def build_verification_prompt_context(context: Mapping[str, Any]) -> dict[str, Any]:
    """Return the verification stage prompt header context."""
    return {
        **context,
        "instructions": (
            "Verify only these candidate IDs against supplied evidence. Return exactly "
            "an object keyed by candidate ID, each with outcome (supported, contradicted, "
            "insufficient_evidence) and evidence_sha256 (array of supplied hunk hashes). "
            f"Use at most {_MAX_EVIDENCE_HASHES} evidence hashes per answer, each from that "
            "candidate's evidence only. No new findings, commands, dispositions or prose. "
            "Model agreement is not independent proof."
        ),
    }


def _verification_documents(
    batch: Sequence[dict], context: Mapping[str, Any]
) -> Iterator[dict[str, Any]]:
    focused = [
        {
            k: packet[k]
            for k in ("candidate_id", "fingerprint", "original", "evidence", "missing")
        }
        for packet in batch
    ]
    yield {**context, "candidates": focused}
    if (
        len(focused) < 2
        or {"shared_reviewed_diff_hunks", "shared_evidence_rule"} & context.keys()
    ):
        return

    # The reference key binds both the original finding path and the exact
    # hunk identity. Head excerpts, even equal-text ones, keep their own file,
    # range, revision and provenance; never compact them into a diff hunk.
    occurrences: dict[tuple[str, str], set[int]] = {}
    hunks: dict[tuple[str, str], dict] = {}
    for index, entry in enumerate(focused):
        path = entry["original"]["path"]
        for evidence in entry["evidence"]:
            if (
                set(evidence) != {"kind", "text", "sha256"}
                or evidence["kind"] != "reviewed_diff_hunk"
            ):
                continue
            key = (path, evidence["sha256"])
            if (
                not isinstance(evidence["text"], str)
                or not isinstance(evidence["sha256"], str)
                or digest(evidence["text"]) != evidence["sha256"]
                or (key in hunks and hunks[key] != evidence)
            ):
                return
            hunks[key] = evidence
            occurrences.setdefault(key, set()).add(index)
    shared: dict[str, dict[str, dict]] = {}
    for (path, sha), indexes in occurrences.items():
        if len(indexes) > 1:
            shared.setdefault(path, {})[sha] = hunks[path, sha]
    if not shared:
        return
    yield {
        **context,
        "candidates": [
            {
                **entry,
                "evidence": [
                    item["sha256"]
                    if item
                    == shared.get(entry["original"]["path"], {}).get(item["sha256"])
                    else item
                    for item in entry["evidence"]
                ],
            }
            for entry in focused
        ],
        "shared_reviewed_diff_hunks": shared,
        "shared_evidence_rule": (
            "A string evidence item is an exact hunk hash in shared_reviewed_diff_hunks "
            "under that candidate's original.path. It verifies only candidates whose "
            "evidence lists that reference. Inline evidence is unchanged."
        ),
    }


def _budget_stop(work: DecisionExecution) -> DecisionReason | None:
    if work.remaining_seconds() <= 0:
        return DecisionReason.DEADLINE
    if (
        work.calls >= work.settings.max_calls
        or work.call_limit_reached(decision_api=False)
        or work.remaining_input_bytes() <= 0
        or work.remaining_response_bytes() <= 0
        or work._output_bound_exceeded
        or work.tracker.transport_retries > 0
    ):
        return DecisionReason.BUDGET
    return None


def _measure(
    batch: tuple[dict, ...],
    context: Mapping[str, Any],
    request: ProviderRequest,
    provider: ReviewProvider,
    work: DecisionExecution,
    require_wire: bool,
) -> tuple[VerificationRequest | None, DecisionReason | None]:
    if stop := _budget_stop(work):
        return None, stop
    cap = work.tracker.input_window(request.max_prompt_bytes)
    limit = min(cap, work.remaining_input_bytes())
    best: VerificationRequest | None = None
    smallest: int | None = None
    for doc in _verification_documents(batch, context):
        prompt = canonical(doc)
        prompt_size = len(prompt.encode("utf-8"))
        if prompt_size > cap:
            smallest = prompt_size if smallest is None else min(smallest, prompt_size)
            continue
        candidate = replace(request, prompt=prompt)
        try:
            plan = pack_primary(
                provider,
                candidate,
                window=cap,
                require_wire=require_wire,
                evidence_ids=tuple(row["candidate_id"] for row in batch),
            )
            if plan.wire is not None:
                plan.wire.body.decode("utf-8")
        except RequestHeld as exc:
            if exc.diagnostic == "prompt_budget" and smallest is None:
                smallest = cap + 1
            continue
        except UnicodeDecodeError:
            continue
        size = plan.input_bytes
        smallest = size if smallest is None else min(smallest, size)
        if size <= limit and (best is None or size < best.wire_bytes):
            best = VerificationRequest(batch, candidate, plan)
    if best is not None:
        return best, None
    if smallest is None:
        return None, DecisionReason.INVALID_RESPONSE
    return None, DecisionReason.BUDGET if smallest <= cap else DecisionReason.PACKET


def plan_verification_batches(
    packets: Sequence[dict],
    context: Mapping[str, Any],
    prompt_cap: int,
    work: DecisionExecution,
    *,
    provider: ReviewProvider,
    model: str | None,
    limits: ReviewLimits,
    require_wire: bool = False,
) -> Iterator[VerificationRequest | VerificationHold]:
    """Pack every intact candidate against the smaller route and remaining window."""
    if not packets:
        return
    stage_limits = provider_stage_limits(provider).for_stage("evidence-verification")
    template = ProviderRequest(
        prompt="?",
        model=(model or provider.model)
        if getattr(provider, "allow_model_override", True)
        else provider.model,
        max_prompt_bytes=prompt_cap,
        max_response_bytes=min(
            limits.max_provider_response_bytes, max(1, work.remaining_response_bytes())
        ),
        max_output_tokens=None,
        limits=limits,
    )

    def admit(
        group: tuple[dict, ...],
    ) -> tuple[VerificationRequest | None, DecisionReason | None]:
        if work.tracker.admit_stage(stage_limits):
            return None, DecisionReason.BUDGET
        # Size the normalized response for this group's actual IDs and possible
        # citations. Never cut the evidence or infer a tokenizer from byte size.
        envelope = {
            item["candidate_id"]: {
                "outcome": "insufficient_evidence",
                "evidence_sha256": [
                    entry["sha256"] for entry in item["evidence"][:_MAX_EVIDENCE_HASHES]
                ],
            }
            for item in group
        }
        if len(canonical(envelope).encode("utf-8")) > min(
            template.max_response_bytes, work.remaining_response_bytes()
        ):
            return None, DecisionReason.BUDGET
        batch_tokens = operation_output_tokens(
            provider,
            compatibility=min(
                COMPATIBILITY_OUTPUT_TOKENS,
                max(_LEGACY_VERIFICATION_FLOOR, len(group) * _LEGACY_PER_CANDIDATE),
            ),
        )
        return _measure(
            group,
            context,
            replace(template, max_output_tokens=batch_tokens),
            provider,
            work,
            require_wire,
        )

    for group, admitted, reason in plan_atomic_batches(packets, admit):
        if admitted is None:
            assert reason is not None
            yield VerificationHold(group[0], reason)
        else:
            yield admitted


def _record(packet: Mapping[str, Any], records: _RECORDS) -> dict:
    cid = packet["candidate_id"]
    return records[cid] if isinstance(records, Mapping) else records[int(cid[1:])]


def withhold_verification(packet: Mapping[str, Any], records: _RECORDS) -> None:
    """Withhold verification without clearing candidate findings or blockers."""
    _record(packet, records).update(action="human_review", verification="unavailable")


def _stopped(phase: str, reason: str, count: int) -> None:
    # These values come only from fixed labels or closed reason enums.
    _LOGGER.warning(
        "review-sensei: decision_verification_stopped %s",
        canonical({"phase": phase, "reason": reason, "candidate_count": count}),
    )


def apply_verification_hold(hold: VerificationHold, records: _RECORDS) -> None:
    withhold_verification(hold.candidate, records)
    _stopped("planning", hold.reason.value, 1)


def parse_and_apply_verification_response(
    batch: Sequence[Mapping[str, Any]], raw: str, records: _RECORDS
) -> None:
    """Validate the entire response before applying any scoped assessment."""
    try:
        value = strict_json(raw)
    except (ReviewInputError, TypeError) as exc:
        raise VerificationOutputError("invalid_json") from exc
    if not isinstance(value, dict):
        raise VerificationOutputError("invalid_response_shape")
    if set(value) != {p["candidate_id"] for p in batch}:
        raise VerificationOutputError("candidate_inventory_mismatch")
    for packet in batch:
        answer = value[packet["candidate_id"]]
        if (
            not isinstance(answer, dict)
            or set(answer) != {"outcome", "evidence_sha256"}
            or answer["outcome"]
            not in ("supported", "contradicted", "insufficient_evidence")
            or not isinstance(answer["evidence_sha256"], list)
        ):
            raise VerificationOutputError("invalid_response_shape")
        hashes = answer["evidence_sha256"]
        if len(hashes) > _MAX_EVIDENCE_HASHES:
            raise VerificationOutputError("evidence_hash_limit_exceeded")
        supplied = {e["sha256"] for e in packet["evidence"]}
        if any(not isinstance(h, str) or h not in supplied for h in hashes):
            raise VerificationOutputError("evidence_hash_not_supplied")
    for packet in batch:
        answer = value[packet["candidate_id"]]
        _record(packet, records).update(
            verification=answer["outcome"],
            action="continue"
            if answer["outcome"] == "supported" and answer["evidence_sha256"]
            else "human_review",
        )


def _provider_error_detail(exc: ProviderError) -> str:
    """Map provider failures to a fixed closed diagnostic without leaking error text."""
    if isinstance(exc, ProviderHTTPRejected):
        return "provider_http_rejected"
    msg = str(exc).lower()
    if (
        "did not stop normally" in msg
        or "token limit" in msg
        or "token bound" in msg
        or "completion is incomplete" in msg
    ):
        return "provider_output_truncated"
    if "size limit" in msg:
        return "provider_response_too_large"
    if "timed out" in msg:
        return "provider_timeout"
    return DecisionReason.TRANSPORT_ERROR.value


def execute_verification(
    item: VerificationRequest,
    provider: ReviewProvider,
    work: DecisionExecution,
    records: _RECORDS,
) -> DecisionReason | None:
    """Use the exact same byte body for planning, charging and the allowed POST."""

    before = work.calls
    try:
        raw = verify_primary(
            provider, item.request, work, plan=item.plan, allow_cache=False
        )
        parse_and_apply_verification_response(item.candidates, raw, records)
        return None
    except VerificationOutputError as exc:
        phase, reason, detail = (
            "output_validation",
            DecisionReason.INVALID_RESPONSE,
            exc.reason,
        )
    except DecisionUnavailable as exc:
        phase = "admission" if work.calls == before else "provider"
        reason, detail = exc.reason, exc.reason.value
    except ProviderError as exc:
        phase, reason, detail = (
            "provider",
            DecisionReason.TRANSPORT_ERROR,
            _provider_error_detail(exc),
        )
    except (ReviewFormatError, ReviewInputError, ValueError, TypeError):
        phase, reason, detail = (
            "provider",
            DecisionReason.INVALID_RESPONSE,
            "invalid_provider_response",
        )
    for packet in item.candidates:
        withhold_verification(packet, records)
    _stopped(phase, detail, len(item.candidates))
    return reason
