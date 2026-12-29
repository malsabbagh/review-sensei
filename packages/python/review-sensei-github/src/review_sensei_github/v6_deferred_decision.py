"""Durable post-discovery deferred Decision pass with per-request ledger checkpoints."""

from __future__ import annotations

import inspect
import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
from copy import deepcopy
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Literal

from review_sensei.budgets import MAX_TOTAL_OUTPUT_BYTES
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_diagnostics import (
    DecisionAnswerError,
    DecisionReason,
    DecisionUnavailable,
)
from review_sensei.decision_execution import DecisionExecution
from review_sensei.decision_provider import canonical, digest
from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.models import (
    ReviewComment,
    ReviewRequest,
    ReviewResult,
)
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.request_gateway import (
    BoundedInMemoryRequestCache,
    with_request_cache,
)
from review_sensei.request_packing import (
    dispatch_decision,
)
from review_sensei.review_decision import (
    apply_decision_response_to_records,
    build_authenticated_packets,
    build_decision_context,
    decision_route_input_limit,
    plan_authenticated_decision_requests,
)
from review_sensei.review_decision_contract import (
    ReviewDecisionProvider,
)
from review_sensei.review_decision_receipt import (
    LEGACY_CLAIMS,
    LEGACY_COMPLETENESS_SCHEMA,
    MAX_RECEIPT_BYTES,
    build_result_with_legacy_diagnostics,
    canonical_decision_receipt,
    strip_legacy_completeness,
    with_legacy_completeness,
)
from review_sensei.review_verification import (
    VerificationHold,
    apply_verification_hold,
    build_verification_prompt_context,
    execute_verification,
    plan_verification_batches,
)
from review_sensei.sanitization import sanitization_scope
from review_sensei.scale_profile import resolve_scale_policy
from review_sensei.validation import DEFAULT_REVIEW_LIMITS

from .v6_batch_usage import require_exception_charge
from .v6_decision_evidence import (
    AuthenticatedBatchCoverage,
    verify_and_assemble_candidate_evidence,
)
from .v6_recovery_ledger import (
    BatchOutputRecord,
    BatchPlanRecord,
    ReassessmentPartRecord,
    canonical_sha256,
    record_to_dict,
)

if TYPE_CHECKING:
    from .v6_batch_usage import BatchUsage
    from .v6_fresh_analysis import V6FreshAnalysisContext, V6PlannedBatch


class DeferredCheckpointWriteError(RuntimeError):
    """Raised when persisting a deferred-decision checkpoint had an uncertain outcome."""


_RETRYABLE_VERIFICATION_FAILURE_REASONS = frozenset(
    {
        DecisionReason.TRANSPORT_ERROR.value,
        DecisionReason.TRANSPORT_TIMEOUT.value,
        DecisionReason.HTTP_ERROR.value,
        DecisionReason.DEADLINE.value,
        DecisionReason.BUDGET.value,
    }
)


def decision_deadline_run_kwargs(
    run_fn: Any,
    *,
    wall_clock_ms: Callable[[], int] | None,
    outer_deadline_ms: int | None,
) -> dict[str, Any]:
    """Pass Decision origin-deadline kwargs only when ``run_fn`` accepts them."""
    try:
        params = inspect.signature(run_fn).parameters
    except (TypeError, ValueError):
        return {}
    accepts_var_kw = any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
    )
    out: dict[str, Any] = {}
    if wall_clock_ms is not None and (accepts_var_kw or "wall_clock_ms" in params):
        out["wall_clock_ms"] = wall_clock_ms
    if outer_deadline_ms is not None and (
        accepts_var_kw or "outer_deadline_ms" in params
    ):
        out["outer_deadline_ms"] = outer_deadline_ms
    return out


def deferred_decision_prefix(operation_id: str) -> str:
    """Return the disjoint ReassessmentPartRecord ID prefix for ``operation_id``."""
    return f"deferred-decision:{operation_id}:"


def deferred_decision_call_summary(
    assessment_parts: Sequence[ReassessmentPartRecord],
    operation_id: str,
) -> tuple[int, bool, tuple[str, ...]]:
    """Summarize confirmed and unconfirmed deferred-decision provider calls for an op."""
    prefix = deferred_decision_prefix(operation_id)
    intents: dict[tuple[str, int, str], ReassessmentPartRecord] = {}
    outcomes: dict[tuple[str, int, str], ReassessmentPartRecord] = {}
    for rec in assessment_parts:
        if not rec.record_id.startswith(prefix):
            continue
        payload = rec.part_payload
        kind = payload.get("kind")
        if kind == "intent":
            key = _request_key(payload)
            if key is not None:
                intents[key] = rec
        elif kind == "outcome":
            key = _request_key(payload)
            if key is not None:
                outcomes[key] = rec

    confirmed_calls = 0
    unconfirmed: list[str] = []
    for key, intent in intents.items():
        outcome = outcomes.get(key)
        if outcome is None or outcome.binding != intent.binding:
            unconfirmed.append(intent.record_id)
            continue
        charge = outcome.part_payload.get("actual_charge")
        calls = charge.get("calls") if isinstance(charge, Mapping) else None
        if type(calls) is not int or calls < 0:
            unconfirmed.append(intent.record_id)
            continue
        confirmed_calls += calls
    return confirmed_calls, bool(unconfirmed), tuple(unconfirmed)


def _request_key(payload: Mapping[str, Any]) -> tuple[str, int, str] | None:
    batch_id = payload.get("originating_batch_id")
    seq = payload.get("request_seq")
    req_digest = payload.get("request_digest")
    if (
        isinstance(batch_id, str)
        and batch_id
        and type(seq) is int
        and seq >= 0
        and isinstance(req_digest, str)
        and len(req_digest) >= 12
    ):
        return (batch_id, seq, req_digest[:12])
    return None


@dataclass(frozen=True)
class DeferredDecisionPassOutcome:
    """Result and durable accounting from the post-discovery deferred Decision pass."""

    batch_results: tuple[ReviewResult, ...]
    new_calls: int = 0
    replayed_calls: int = 0
    total_calls: int = 0
    hold_blocker: str | None = None
    hold_missing_evidence: tuple[str, ...] = ()
    hold_calls_unknown: bool = False
    input_bytes: int = 0
    output_liability: int = 0
    primary_calls: int = 0


def _bound_counter(value: object) -> int:
    if type(value) is not int or value < 0 or value > 1_000_000_000:
        raise ReviewInputError("invalid authenticated decision spend")
    return value


def _batch_has_complete_coverage(result: ReviewResult) -> bool:
    if (
        result.decision_pass
        and result.decision_pass.get("schema_version") == "2.0"
        and result.decision_pass.get("primary_complete") is not True
    ):
        return False
    if result.review_status == "complete":
        return True
    if result.review_status != "partial":
        return False
    if (
        result.persistence_status is None
        and (result.coverage is None or result.coverage.fully_reviewed)
        and isinstance(result.decision_pass, Mapping)
        and result.decision_pass.get("status") == "incomplete"
    ):
        return True
    return False


def originating_output_digest(
    output: BatchOutputRecord, decision_pass: Mapping[str, Any] | None
) -> str:
    return canonical_sha256(
        {
            "output_record": record_to_dict(output),
            "decision_pass": dict(decision_pass) if decision_pass is not None else {},
        }
    )


def _originating_output_proof(
    batch_id: str,
    res: ReviewResult,
    outputs_by_id: Mapping[str, BatchOutputRecord] | None,
) -> tuple[str, str]:
    out_rec = outputs_by_id.get(batch_id) if outputs_by_id else None
    if out_rec is not None:
        return out_rec.record_id, originating_output_digest(out_rec, res.decision_pass)
    dp = dict(res.decision_pass) if res.decision_pass is not None else {}
    return (
        f"local-output:{batch_id}",
        canonical_sha256({"batch_id": batch_id, "decision_pass": dp}),
    )


def _deferred_binding_scope(
    *,
    plan_sha256: str,
    context: V6FreshAnalysisContext | BatchPlanRecord,
    decision_policy_digest: str,
    batch_id: str,
    orig_output_record_id: str,
    orig_output_sha256: str,
) -> dict[str, str]:
    return {
        "plan_sha256": plan_sha256,
        "base_sha": context.base_sha,
        "merge_base_sha": context.merge_base_sha,
        "head_sha": context.pr_head_sha
        if isinstance(context, BatchPlanRecord)
        else context.head_sha,
        "policy_digest": context.policy_digest,
        "configuration_digest": context.configuration_digest,
        "decision_policy_digest": decision_policy_digest,
        "originating_batch_id": batch_id,
        "originating_output_record_id": orig_output_record_id,
        "originating_output_sha256": orig_output_sha256,
    }


def _batch_checkpoint_binding(
    *,
    kind: str,
    plan_sha256: str,
    context: V6FreshAnalysisContext,
    settings: DecisionConfiguration,
    batch_id: str,
    orig_output_record_id: str,
    orig_output_sha256: str,
) -> str:
    """Compute domain-separated checkpoint binding for an origin or window record.

    Keeping ``kind`` distinct prevents origin and window checkpoints sharing
    identical inputs from colliding or substituting for one another on replay.
    """
    return canonical_sha256(
        {
            "kind": kind,
            **_deferred_binding_scope(
                plan_sha256=plan_sha256,
                context=context,
                decision_policy_digest=settings.digest(),
                batch_id=batch_id,
                orig_output_record_id=orig_output_record_id,
                orig_output_sha256=orig_output_sha256,
            ),
        }
    )


def _origin_binding(
    *,
    plan_sha256: str,
    context: V6FreshAnalysisContext,
    settings: DecisionConfiguration,
    batch_id: str,
    orig_output_record_id: str,
    orig_output_sha256: str,
) -> str:
    return _batch_checkpoint_binding(
        kind="deferred-decision-origin-v1",
        plan_sha256=plan_sha256,
        context=context,
        settings=settings,
        batch_id=batch_id,
        orig_output_record_id=orig_output_record_id,
        orig_output_sha256=orig_output_sha256,
    )


def _window_binding(
    *,
    plan_sha256: str,
    context: V6FreshAnalysisContext,
    settings: DecisionConfiguration,
    batch_id: str,
    orig_output_record_id: str,
    orig_output_sha256: str,
) -> str:
    return _batch_checkpoint_binding(
        kind="deferred-decision-window-v1",
        plan_sha256=plan_sha256,
        context=context,
        settings=settings,
        batch_id=batch_id,
        orig_output_record_id=orig_output_record_id,
        orig_output_sha256=orig_output_sha256,
    )


def _request_binding(
    *,
    plan_sha256: str,
    context: V6FreshAnalysisContext,
    settings: DecisionConfiguration,
    batch_id: str,
    orig_output_record_id: str,
    orig_output_sha256: str,
    request_kind: str,
    request_seq: int,
    candidate_ids: Sequence[str],
    evidence_digests: Mapping[str, str],
    request_digest: str,
    wire_sha256: str,
    wire_bytes: int,
) -> str:
    return canonical_sha256(
        {
            "kind": "deferred-decision-request-v1",
            **_deferred_binding_scope(
                plan_sha256=plan_sha256,
                context=context,
                decision_policy_digest=settings.digest(),
                batch_id=batch_id,
                orig_output_record_id=orig_output_record_id,
                orig_output_sha256=orig_output_sha256,
            ),
            "request_kind": request_kind,
            "request_seq": request_seq,
            "candidate_ids": list(candidate_ids),
            "evidence_digests": {
                k: evidence_digests[k] for k in sorted(evidence_digests)
            },
            "request_digest": request_digest,
            "wire_sha256": wire_sha256,
            "wire_bytes": wire_bytes,
        }
    )


def deferred_usage_bindings_match(
    decision_policy_digest: str | None,
    *,
    plan: BatchPlanRecord,
    plan_sha256: str,
    window: ReassessmentPartRecord,
    intent: ReassessmentPartRecord,
    adoption_checkpoint: ReassessmentPartRecord | None = None,
    originating_receipt: Mapping[str, Any] | None = None,
) -> bool:
    """Check the window and packet bindings against the same verified plan."""
    if decision_policy_digest is None:
        return False
    payload = intent.part_payload
    request_fields = (
        "request_kind",
        "request_seq",
        "candidate_ids",
        "evidence_digests",
        "request_digest",
        "wire_sha256",
        "wire_bytes",
    )
    if not all(key in payload for key in request_fields):
        return False
    scope = _deferred_binding_scope(
        plan_sha256=plan_sha256,
        context=plan,
        decision_policy_digest=decision_policy_digest,
        batch_id=payload["originating_batch_id"],
        orig_output_record_id=payload["originating_output_record_id"],
        orig_output_sha256=payload["originating_output_sha256"],
    )
    if adoption_checkpoint is not None and (
        adoption_checkpoint.binding
        != canonical_sha256({"kind": "deferred-decision-origin-v1", **scope})
        or _validate_origin_provenance(
            originating_receipt, adoption_checkpoint.part_payload
        )
        is None
    ):
        return False
    return window.binding == canonical_sha256(
        {"kind": "deferred-decision-window-v1", **scope}
    ) and intent.binding == canonical_sha256(
        {
            "kind": "deferred-decision-request-v1",
            **scope,
            **{key: payload[key] for key in request_fields},
        }
    )


def _make_anchored_tracker(
    *,
    now_fn: Callable[[], float],
    budget: ResourceBudget,
    expired: bool,
    pre_calls: int,
    pre_input_bytes: int,
    pre_output_bytes: int,
    pre_output_reserved: int,
) -> ResourceBudgetTracker:
    """Create a ``ResourceBudgetTracker`` bound cleanly to an absolute deadline and pre-spend."""
    init_done = False
    anchor_sec = now_fn()

    def _monotonic() -> float:
        nonlocal init_done
        if not init_done:
            init_done = True
            return 0.0
        if expired:
            return (budget.timeout_ms / 1000.0) + 1.0
        return max(0.0, now_fn() - anchor_sec)

    tracker = ResourceBudgetTracker(budget, monotonic=_monotonic)
    tracker.provider_calls = pre_calls
    tracker.prompt_bytes = pre_input_bytes
    tracker.response_bytes = pre_output_bytes
    tracker.response_bytes_reserved = pre_output_reserved
    return tracker


_ALLOWED_DECISION_REASONS: frozenset[str] = frozenset(
    reason.value for reason in DecisionReason
)


def _validate_origin_provenance(
    orig_dp: Mapping[str, Any] | None,
    provenance: Any,
) -> tuple[int, int, dict[str, tuple[str, str | None]]] | None:
    """Validate immutable origin deadline and per-candidate dispatch/reason provenance."""
    if not isinstance(orig_dp, Mapping) or not isinstance(provenance, Mapping):
        return None
    v2 = orig_dp.get("schema_version") == "2.0"
    if provenance.get("schema_version") != ("2.0" if v2 else "1.0") or (
        "kind" in provenance and provenance.get("kind") != "origin"
    ):
        return None
    deadline_ms = provenance.get("absolute_deadline_ms")
    if type(deadline_ms) is not int or deadline_ms <= 0:
        return None
    # Old origin checkpoints retain their original (shorter) cutoff.
    deferred_deadline_ms = provenance.get("deferred_absolute_deadline_ms", deadline_ms)
    if type(deferred_deadline_ms) is not int or deferred_deadline_ms < deadline_ms:
        return None
    raw_dp_cands = orig_dp.get("candidates")
    raw_prov_cands = provenance.get("candidates")
    if not isinstance(raw_dp_cands, list) or not isinstance(raw_prov_cands, Mapping):
        return None
    parsed: dict[str, tuple[str, str | None]] = {}
    for cand in raw_dp_cands:
        if not isinstance(cand, Mapping):
            return None
        cid = cand.get("candidate_id")
        if not isinstance(cid, str) or not cid:
            return None
        entry = raw_prov_cands.get(cid)
        if not isinstance(entry, Mapping):
            return None
        if v2:
            state = entry.get("dispatch_state")
            if (
                state not in ("never_sent", "possibly_accepted", "completed")
                or state != cand.get("dispatch_state")
                or entry.get("reason") != cand.get("dispatch_reason")
            ):
                return None
        else:
            dispatched = entry.get("dispatched")
            if type(dispatched) is not bool:
                return None
            # Legacy True means attempted, never proof of completed validation.
            state = "possibly_accepted" if dispatched else "never_sent"
        reason = entry.get("reason")
        if reason is not None and (
            not isinstance(reason, str) or reason not in _ALLOWED_DECISION_REASONS
        ):
            return None
        if cand.get("status") == "unprocessed" and reason is None:
            return None
        if cid in parsed:
            return None
        parsed[cid] = (state, reason)
    if set(parsed) != set(raw_prov_cands):
        return None
    return deadline_ms, deferred_deadline_ms, parsed


def has_defer_eligible_candidates(
    decision_pass: Mapping[str, Any] | None,
    origin_provenance: Mapping[str, Any] | None,
    *,
    allow_budget_or_deadline: bool = False,
) -> bool:
    """Return True when at least one candidate is eligible for deferred decision or verification."""
    validated = _validate_origin_provenance(decision_pass, origin_provenance)
    if validated is None or not isinstance(decision_pass, Mapping):
        return False
    _, _, cand_map = validated
    raw_candidates = decision_pass.get("candidates")
    if not isinstance(raw_candidates, list):
        return False
    eligible_states = {("never_sent", DecisionReason.ANALYSIS.value)}
    if allow_budget_or_deadline:
        eligible_states |= {
            ("never_sent", DecisionReason.BUDGET.value),
            ("never_sent", DecisionReason.DEADLINE.value),
        }
    allowed_verify_states = {
        ("completed", None),
        ("possibly_accepted", None),
        ("never_sent", DecisionReason.ANALYSIS.value),
        *(
            {("completed", r) for r in _RETRYABLE_VERIFICATION_FAILURE_REASONS}
            | {
                ("possibly_accepted", r)
                for r in _RETRYABLE_VERIFICATION_FAILURE_REASONS
            }
        ),
    }
    return any(
        isinstance(cand, Mapping)
        and (
            (
                cand.get("status") == "unprocessed"
                and cand_map.get(str(cand.get("candidate_id"))) in eligible_states
            )
            or (
                cand.get("status") == "assessed"
                and cand.get("verification") == "unavailable"
                and cand.get("proof") is None
                and bool(cand.get("assessments"))
                and cand_map.get(str(cand.get("candidate_id"))) in allowed_verify_states
            )
        )
        for cand in raw_candidates
    )


def build_deferred_origin_record(
    *,
    plan_sha256: str,
    context: V6FreshAnalysisContext,
    settings: DecisionConfiguration,
    operation_id: str,
    batch_id: str,
    batch_result: ReviewResult,
    output_record: BatchOutputRecord | None,
) -> ReassessmentPartRecord | None:
    """Build an immutable ``origin`` checkpoint binding originating deadline and candidate states."""
    orig_dp = batch_result.decision_pass
    orig_prov = batch_result.decision_origin_provenance
    validated = _validate_origin_provenance(orig_dp, orig_prov)
    if validated is None or not isinstance(orig_prov, Mapping):
        return None
    deadline_ms, deferred_deadline_ms, cand_map = validated
    orig_out_id, orig_out_sha = _originating_output_proof(
        batch_id,
        batch_result,
        {batch_id: output_record} if output_record is not None else None,
    )
    return ReassessmentPartRecord(
        record_id=f"{deferred_decision_prefix(operation_id)}origin:{batch_id}",
        operation_id=operation_id,
        pr_head_sha=context.head_sha,
        binding=_origin_binding(
            plan_sha256=plan_sha256,
            context=context,
            settings=settings,
            batch_id=batch_id,
            orig_output_record_id=orig_out_id,
            orig_output_sha256=orig_out_sha,
        ),
        part_payload={
            "kind": "origin",
            "schema_version": orig_prov["schema_version"],
            "originating_batch_id": batch_id,
            "originating_output_record_id": orig_out_id,
            "originating_output_sha256": orig_out_sha,
            "absolute_deadline_ms": deadline_ms,
            **(
                {"deferred_absolute_deadline_ms": deferred_deadline_ms}
                if "deferred_absolute_deadline_ms" in orig_prov
                else {}
            ),
            "candidates": {
                cid: (
                    {"dispatch_state": state, "reason": reason}
                    if orig_prov["schema_version"] == "2.0"
                    else {"dispatched": state != "never_sent", "reason": reason}
                )
                for cid, (state, reason) in sorted(cand_map.items())
            },
        },
    )


def _compute_initial_window(
    *,
    orig_dp: Mapping[str, Any],
    settings: DecisionConfiguration,
    remaining_review_calls: int,
    verify_deadline_ms: int,
    origin_deadline_ms: int,
    reset_window_allowance: bool = False,
) -> tuple[dict[str, int], int] | None:
    parsed_counters: dict[str, int] = {}
    for key in (
        "calls",
        "input_bytes",
        "output_bytes",
        "output_reserved",
        "elapsed_ms",
    ):
        if key not in orig_dp:
            return None
        val = orig_dp.get(key)
        if type(val) is not int or val < 0:
            return None
        parsed_counters[key] = val

    orig_calls = parsed_counters["calls"]
    orig_input = parsed_counters["input_bytes"]
    orig_output = parsed_counters["output_bytes"]
    orig_reserved = parsed_counters["output_reserved"]
    orig_elapsed = parsed_counters["elapsed_ms"]

    if reset_window_allowance:
        # A grant resets admission, not the cumulative receipt. The stored
        # elapsed offset controls the window clock; cumulative time always
        # comes from orig_dp, plus the outcomes paid in this operation.
        absolute_deadline_ms = verify_deadline_ms
        entitlement = {
            "remaining_calls": settings.max_calls,
            "remaining_input_bytes": settings.max_input_bytes,
            "remaining_output_bytes": settings.max_output_bytes,
            "review_remaining_calls_at_open": max(0, remaining_review_calls),
            "orig_calls": orig_calls,
            "orig_input_bytes": orig_input,
            "orig_output_bytes": orig_output,
            "orig_output_reserved": orig_reserved,
            "orig_elapsed_ms": 0,
        }
        return entitlement, absolute_deadline_ms

    absolute_deadline_ms = min(verify_deadline_ms, origin_deadline_ms)

    entitlement = {
        "remaining_calls": max(0, settings.max_calls - orig_calls),
        "remaining_input_bytes": max(0, settings.max_input_bytes - orig_input),
        "remaining_output_bytes": max(0, settings.max_output_bytes - orig_reserved),
        "review_remaining_calls_at_open": max(0, remaining_review_calls),
        "orig_calls": orig_calls,
        "orig_input_bytes": orig_input,
        "orig_output_bytes": orig_output,
        "orig_output_reserved": orig_reserved,
        "orig_elapsed_ms": orig_elapsed,
    }
    return entitlement, absolute_deadline_ms


def _v2_fetch_charge(charge: object) -> tuple[int, int] | None:
    if not isinstance(charge, Mapping):
        return None
    calls, nbytes = (
        charge.get("evidence_fetch_calls"),
        charge.get("evidence_fetch_bytes"),
    )
    if (
        type(calls) is not int
        or calls < 0
        or calls > 1_000_000_000
        or type(nbytes) is not int
        or nbytes < 0
        or nbytes > 1_000_000_000
    ):
        return None
    return calls, nbytes


def _validate_candidate_update(
    item: Any, expected_by_id: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any] | None:
    if not isinstance(item, Mapping):
        return None
    cid = item.get("candidate_id")
    if not isinstance(cid, str) or cid not in expected_by_id:
        return None
    expected = expected_by_id[cid]
    if item.get("fingerprint") != expected.get("fingerprint"):
        return None
    return dict(item)


def replay_prior_deferred_checkpoints(
    *,
    context: V6FreshAnalysisContext,
    plan_sha256: str,
    operation_id: str,
    batch_results: Sequence[ReviewResult],
    outputs_by_id: Mapping[str, BatchOutputRecord],
    existing_parts: Sequence[ReassessmentPartRecord],
    now_fn: Callable[[], float],
    allow_resumed_budget_or_deadline: bool = False,
    verified_output_plans: Mapping[str, str] | None = None,
) -> DeferredDecisionPassOutcome:
    """Verify and replay a prior operation's deferred checkpoints onto adopted batch results."""
    return run_deferred_decision_pass(
        context=context,
        plan_sha256=plan_sha256,
        operation_id=operation_id,
        batch_results=batch_results,
        outputs_by_id=outputs_by_id,
        remaining_review_calls=0,
        verify_deadline_ms=0,
        now_fn=now_fn,
        existing_parts=existing_parts,
        persist_part=lambda _rec: 0,
        replay_only=True,
        allow_resumed_budget_or_deadline=allow_resumed_budget_or_deadline,
        verified_output_plans=verified_output_plans,
    )


def run_deferred_decision_pass(
    *,
    context: V6FreshAnalysisContext,
    plan_sha256: str,
    operation_id: str,
    batch_results: Sequence[ReviewResult],
    outputs_by_id: Mapping[str, BatchOutputRecord] | None,
    remaining_review_calls: int,
    verify_deadline_ms: int,
    now_fn: Callable[[], float],
    existing_parts: Sequence[ReassessmentPartRecord],
    persist_part: Callable[[ReassessmentPartRecord], int],
    total_input_limit: int | None = None,
    total_output_limit: int = MAX_TOTAL_OUTPUT_BYTES,
    primary_usage: BatchUsage | None = None,
    on_primary_usage: Callable[[int], None] | None = None,
    reset_window_allowance: bool = False,
    replay_only: bool = False,
    allow_resumed_budget_or_deadline: bool = False,
    verified_output_plans: Mapping[str, str] | None = None,
) -> DeferredDecisionPassOutcome:
    """Authenticate cross-batch evidence and run/replay deferred Decision triage."""
    scale_policy = resolve_scale_policy(
        batch_count=len(context.planned_batches),
        total_files=max(
            len(context.inventory),
            len({p for b in context.planned_batches for p in b.paths}),
        ),
        candidate_count=sum(len(res.comments) for res in batch_results),
    )
    cache_cm = (
        with_request_cache(BoundedInMemoryRequestCache())
        if scale_policy.enable_scoped_request_cache and not replay_only
        else nullcontext()
    )
    with (
        cache_cm,
        sanitization_scope(
            task_id=f"v6-deferred-decision:{operation_id}",
            surface="decision",
        ),
    ):
        return _run_deferred_decision_pass_impl(
            context=context,
            plan_sha256=plan_sha256,
            operation_id=operation_id,
            batch_results=batch_results,
            outputs_by_id=outputs_by_id,
            remaining_review_calls=remaining_review_calls,
            verify_deadline_ms=verify_deadline_ms,
            now_fn=now_fn,
            existing_parts=existing_parts,
            persist_part=persist_part,
            total_input_limit=total_input_limit,
            total_output_limit=total_output_limit,
            primary_usage=primary_usage,
            on_primary_usage=on_primary_usage,
            reset_window_allowance=reset_window_allowance,
            replay_only=replay_only,
            allow_resumed_budget_or_deadline=allow_resumed_budget_or_deadline,
            verified_output_plans=verified_output_plans,
            enable_resumable_pause=scale_policy.enable_resumable_deferred_decision_pause,
        )


def _run_deferred_decision_pass_impl(
    *,
    context: V6FreshAnalysisContext,
    plan_sha256: str,
    operation_id: str,
    batch_results: Sequence[ReviewResult],
    outputs_by_id: Mapping[str, BatchOutputRecord] | None,
    remaining_review_calls: int,
    verify_deadline_ms: int,
    now_fn: Callable[[], float],
    existing_parts: Sequence[ReassessmentPartRecord],
    persist_part: Callable[[ReassessmentPartRecord], int],
    total_input_limit: int | None = None,
    total_output_limit: int = MAX_TOTAL_OUTPUT_BYTES,
    primary_usage: BatchUsage | None = None,
    on_primary_usage: Callable[[int], None] | None = None,
    reset_window_allowance: bool = False,
    replay_only: bool = False,
    allow_resumed_budget_or_deadline: bool = False,
    verified_output_plans: Mapping[str, str] | None = None,
    enable_resumable_pause: bool = False,
) -> DeferredDecisionPassOutcome:
    prefix = deferred_decision_prefix(operation_id)
    matching_parts = [p for p in existing_parts if p.record_id.startswith(prefix)]

    settings = getattr(context.service, "decision_configuration", None)
    decision_provider: ReviewDecisionProvider | None = getattr(
        context.service, "decision_provider", None
    )
    verification_provider = getattr(context.service, "verification_provider", None)
    review_provider = verification_provider or getattr(
        context.service, "provider", None
    )
    verification_model = (
        verification_provider.model
        if verification_provider is not None
        else context.model_name
    )

    if not (
        isinstance(settings, DecisionConfiguration)
        and settings.enabled
        and decision_provider is not None
        and review_provider is not None
    ):
        if matching_parts:
            return DeferredDecisionPassOutcome(
                tuple(batch_results),
                hold_blocker="v6_deferred_decision_checkpoint_unverified",
                hold_missing_evidence=tuple(p.record_id for p in matching_parts),
                hold_calls_unknown=True,
            )
        return DeferredDecisionPassOutcome(tuple(batch_results))

    batches_by_id: dict[str, tuple[V6PlannedBatch, ReviewResult]] = {
        b.batch_id: (b, res)
        for b, res in zip(context.planned_batches, batch_results, strict=True)
    }

    # Index and verify all existing deferred-decision checkpoint records fail-closed.
    seen_ids: set[str] = set()
    origins_by_batch: dict[str, ReassessmentPartRecord] = {}
    windows_by_batch: dict[str, ReassessmentPartRecord] = {}
    intents_by_batch: dict[str, dict[int, ReassessmentPartRecord]] = {}
    outcomes_by_batch: dict[str, dict[int, ReassessmentPartRecord]] = {}

    for rec in matching_parts:
        if rec.record_id in seen_ids or rec.pr_head_sha != context.head_sha:
            return DeferredDecisionPassOutcome(
                tuple(batch_results),
                hold_blocker="v6_deferred_decision_checkpoint_unverified",
                hold_missing_evidence=(rec.record_id,),
                hold_calls_unknown=True,
            )
        seen_ids.add(rec.record_id)
        payload = rec.part_payload
        kind = payload.get("kind")
        bid = payload.get("originating_batch_id")
        if not isinstance(bid, str) or bid not in batches_by_id:
            return DeferredDecisionPassOutcome(
                tuple(batch_results),
                hold_blocker="v6_deferred_decision_checkpoint_unverified",
                hold_missing_evidence=(rec.record_id,),
                hold_calls_unknown=True,
            )
        _, batch_res = batches_by_id[bid]
        orig_out_id, orig_out_sha = _originating_output_proof(
            bid, batch_res, outputs_by_id
        )
        if kind == "origin":
            expected_origin_binding = _origin_binding(
                plan_sha256=plan_sha256,
                context=context,
                settings=settings,
                batch_id=bid,
                orig_output_record_id=orig_out_id,
                orig_output_sha256=orig_out_sha,
            )
            if (
                bid in origins_by_batch
                or rec.binding != expected_origin_binding
                or payload.get("originating_output_record_id") != orig_out_id
                or payload.get("originating_output_sha256") != orig_out_sha
                or _validate_origin_provenance(batch_res.decision_pass, payload) is None
            ):
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(rec.record_id,),
                    hold_calls_unknown=True,
                )
            origins_by_batch[bid] = rec
        elif kind == "window":
            expected_binding = _window_binding(
                plan_sha256=plan_sha256,
                context=context,
                settings=settings,
                batch_id=bid,
                orig_output_record_id=orig_out_id,
                orig_output_sha256=orig_out_sha,
            )
            ent = payload.get("entitlement")
            deadline_ms = payload.get("absolute_deadline_ms")
            if (
                bid in windows_by_batch
                or rec.binding != expected_binding
                or payload.get("originating_output_record_id") != orig_out_id
                or payload.get("originating_output_sha256") != orig_out_sha
                or not isinstance(ent, Mapping)
                or type(deadline_ms) is not int
                or any(
                    type(ent.get(k)) is not int or int(ent.get(k, -1)) < 0
                    for k in (
                        "remaining_calls",
                        "remaining_input_bytes",
                        "remaining_output_bytes",
                        "review_remaining_calls_at_open",
                        "orig_calls",
                        "orig_input_bytes",
                        "orig_output_bytes",
                        "orig_output_reserved",
                        "orig_elapsed_ms",
                    )
                )
            ):
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(rec.record_id,),
                    hold_calls_unknown=True,
                )
            windows_by_batch[bid] = rec
        elif kind == "intent":
            seq = payload.get("request_seq")
            if type(seq) is not int or seq < 0:
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(rec.record_id,),
                    hold_calls_unknown=True,
                )
            batch_intents = intents_by_batch.setdefault(bid, {})
            if seq in batch_intents:
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(rec.record_id,),
                    hold_calls_unknown=True,
                )
            batch_intents[seq] = rec
        elif kind == "outcome":
            seq = payload.get("request_seq")
            if type(seq) is not int or seq < 0:
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(rec.record_id,),
                    hold_calls_unknown=True,
                )
            batch_outcomes = outcomes_by_batch.setdefault(bid, {})
            if seq in batch_outcomes:
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(rec.record_id,),
                    hold_calls_unknown=True,
                )
            batch_outcomes[seq] = rec
        else:
            return DeferredDecisionPassOutcome(
                tuple(batch_results),
                hold_blocker="v6_deferred_decision_checkpoint_unverified",
                hold_missing_evidence=(rec.record_id,),
                hold_calls_unknown=True,
            )

    # Hold if any intent lacks a confirmed matching outcome, or any orphan outcome exists.
    for bid in set(intents_by_batch) | set(outcomes_by_batch):
        b_intents = intents_by_batch.get(bid, {})
        b_outcomes = outcomes_by_batch.get(bid, {})
        for seq, intent in sorted(b_intents.items()):
            outcome = b_outcomes.get(seq)
            if outcome is None:
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    hold_blocker="ambiguous_deferred_decision_outcome",
                    hold_missing_evidence=(intent.record_id,),
                    hold_calls_unknown=True,
                )
            if (
                bid not in windows_by_batch
                or outcome.binding != intent.binding
                or outcome.part_payload.get("intent_record_id") != intent.record_id
                or outcome.part_payload.get("request_digest")
                != intent.part_payload.get("request_digest")
                or outcome.part_payload.get("originating_batch_id") != bid
                or outcome.part_payload.get("request_kind")
                != intent.part_payload.get("request_kind")
                or outcome.part_payload.get("candidate_ids")
                != intent.part_payload.get("candidate_ids")
            ):
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(intent.record_id, outcome.record_id),
                    hold_calls_unknown=True,
                )
        for seq, outcome in sorted(b_outcomes.items()):
            if seq not in b_intents:
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(outcome.record_id,),
                    hold_calls_unknown=True,
                )
        expected_seqs = list(range(len(b_intents)))
        if sorted(b_intents) != expected_seqs:
            return DeferredDecisionPassOutcome(
                tuple(batch_results),
                hold_blocker="v6_deferred_decision_checkpoint_unverified",
                hold_missing_evidence=(*(r.record_id for r in b_intents.values()),),
                hold_calls_unknown=True,
            )

    # Reserve confirmed evidence consumption from the entire original review
    # before reconsidering any pending candidate, including an earlier batch.
    # The individual charges are also used below to reconstruct each receipt,
    # not added to the session a second time.
    replayed_spend: dict[str, tuple[int, int]] = {}
    replayed_primary_charges: dict[str, int] = {}
    # The originating plan SHA binds the call policy. Old entitlements retain
    # combined charges; do not infer routes from either provider or result text.
    primary_only = (
        primary_usage is not None and primary_usage.decision_api_calls is not None
    )
    deferred_input_used = 0
    deferred_output_liability = 0
    for bid, outcomes in outcomes_by_batch.items():
        _, original = batches_by_id[bid]
        receipt = original.decision_pass or {}
        v2 = receipt.get("schema_version") == "2.0"
        verification_called = receipt.get("verification_called") is True
        replayed_in_pass = 0
        for seq, outcome in sorted(outcomes.items()):
            charge = outcome.part_payload.get("actual_charge")
            try:
                if not isinstance(charge, Mapping):
                    raise ReviewInputError("missing authenticated decision spend")
                input_bytes = _bound_counter(charge.get("input_bytes"))
                output_bytes = _bound_counter(charge.get("output_bytes"))
                output_liability = _bound_counter(charge.get("output_reserved"))
                if primary_usage is not None:
                    proof = intents_by_batch[bid][seq].part_payload
                    calls = _bound_counter(charge.get("calls"))
                    if primary_only:
                        reserved = proof.get("budget_charge")
                        if not isinstance(reserved, Mapping):
                            raise ReviewInputError(
                                "missing authenticated primary allowance"
                            )
                        primary_charge = _bound_counter(charge.get("primary_calls"))
                        request_kind = proof.get("request_kind")
                        replayed_in_pass += calls
                        # Apply the same cap as live admission: a fresh grant
                        # pays only for outcomes from this operation. A restart
                        # of that grant must still account for all of them.
                        window_calls = replayed_in_pass
                        if not reset_window_allowance:
                            window_calls += _bound_counter(receipt.get("calls"))
                        if (
                            window_calls > settings.max_calls
                            or calls > _bound_counter(reserved.get("calls"))
                            or primary_charge > calls
                            or primary_charge
                            > _bound_counter(reserved.get("primary_calls"))
                            or request_kind not in ("decision", "verification")
                            or (
                                request_kind == "verification"
                                and (v2 or primary_charge != calls)
                            )
                            or (
                                request_kind == "decision"
                                and not v2
                                and primary_charge != 0
                            )
                        ):
                            raise ReviewInputError(
                                "inconsistent authenticated primary spend"
                            )
                        if v2:
                            # Verification is cumulative within this batch, but
                            # the attempt IDs and charge belong to this group.
                            verification_called |= primary_charge > 0
                            request_digest = proof.get("request_digest")
                            recorded = outcome.part_payload.get("verification_called")
                            if recorded is not verification_called or not isinstance(
                                request_digest, str
                            ):
                                raise ReviewInputError("inconsistent verifier evidence")
                            require_exception_charge(
                                outcome.part_payload.get("candidate_updates"),
                                decision_calls=calls - primary_charge,
                                verifier_calls=primary_charge,
                                request_digest=request_digest,
                            )
                        replayed_primary_charges[outcome.record_id] = primary_charge
                    elif "primary_calls" in charge:
                        raise ReviewInputError(
                            "primary spend is not bound to the legacy plan"
                        )
                    wire_bytes = proof.get("wire_bytes")
                    wire_sha = proof.get("wire_sha256")
                    if (
                        type(wire_bytes) is not int
                        or wire_bytes < 1
                        or not isinstance(wire_sha, str)
                        or not re.fullmatch(r"[0-9a-f]{64}", wire_sha)
                        or output_bytes > output_liability
                        or (calls > 0 and input_bytes < wire_bytes)
                        or (calls == 0 and (input_bytes or output_liability))
                    ):
                        raise ReviewInputError(
                            "inconsistent authenticated request spend"
                        )
            except ReviewInputError:
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(outcome.record_id,),
                    hold_calls_unknown=True,
                )
            deferred_input_used += input_bytes
            deferred_output_liability += max(output_bytes, output_liability)
            if not v2:
                continue
            spend = _v2_fetch_charge(charge)
            if spend is None or (context.evidence_session is None and any(spend)):
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(outcome.record_id,),
                    hold_calls_unknown=True,
                )
            replayed_spend[outcome.record_id] = spend
    if context.evidence_session is not None:
        try:
            context.evidence_session.restore_spend(
                sum(c for c, _ in replayed_spend.values()),
                sum(n for _, n in replayed_spend.values()),
            )
        except ReviewInputError:
            return DeferredDecisionPassOutcome(
                tuple(batch_results),
                hold_blocker="v6_deferred_decision_checkpoint_unverified",
                hold_missing_evidence=tuple(replayed_spend),
                hold_calls_unknown=True,
            )

    completed_batches_list: list[AuthenticatedBatchCoverage] = []
    for b, res in zip(context.planned_batches, batch_results, strict=True):
        if outputs_by_id is not None:
            out_rec = outputs_by_id.get(b.batch_id)
            cov_plan_sha = out_rec.plan_sha256 if out_rec is not None else ""
            # Operation IDs change the record digest. Only the engine can
            # attest that another operation has the identical snapshot and
            # partition. Preserve the original record for checkpoint proofs.
            if (
                out_rec is not None
                and verified_output_plans is not None
                and verified_output_plans.get(out_rec.operation_id) == cov_plan_sha
            ):
                cov_plan_sha = plan_sha256
            cov_head_sha = context.head_sha if out_rec is not None else ""
            cov_reviewed = (
                tuple(out_rec.hunk_ids_reviewed) if out_rec is not None else ()
            )
            cov_complete = out_rec is not None and _batch_has_complete_coverage(res)
        else:
            cov_plan_sha = plan_sha256
            cov_head_sha = context.head_sha
            cov_reviewed = b.primary_hunk_ids
            cov_complete = _batch_has_complete_coverage(res)
        completed_batches_list.append(
            AuthenticatedBatchCoverage(
                batch_id=b.batch_id,
                plan_sha256=cov_plan_sha,
                base_sha=context.merge_base_sha,
                head_sha=cov_head_sha,
                primary_hunk_ids=b.primary_hunk_ids,
                hunk_ids_reviewed=cov_reviewed,
                diff_text=b.diff_text,
                complete_coverage=cov_complete,
            )
        )
    completed_batches = tuple(completed_batches_list)

    updated_results: list[ReviewResult] = []
    replayed_calls_total = 0
    new_calls_total = 0
    deferred_primary_total = sum(replayed_primary_charges.values())
    calls_remaining = max(0, remaining_review_calls)
    last_checkpoint_record_id: str | None = None
    resumable_budget_stop = False
    resumable_deadline_stop = False
    if primary_only:
        if deferred_primary_total > calls_remaining and not replay_only:
            return DeferredDecisionPassOutcome(
                tuple(batch_results),
                hold_blocker="v6_deferred_decision_checkpoint_unverified",
                hold_missing_evidence=tuple(replayed_primary_charges),
                hold_calls_unknown=True,
            )
        calls_remaining = max(0, calls_remaining - deferred_primary_total)

    for b, res in zip(context.planned_batches, batch_results, strict=True):
        orig_dp = res.decision_pass
        if not isinstance(orig_dp, Mapping):
            updated_results.append(res)
            continue
        v2 = orig_dp.get("schema_version") == "2.0"
        if v2 and (
            getattr(settings, "verdict_mode", None) != "enforce"
            or orig_dp.get("head_sha") != context.head_sha
            or orig_dp.get("policy_digest") != settings.digest()
        ):
            return DeferredDecisionPassOutcome(
                tuple(batch_results),
                hold_blocker="v6_deferred_decision_checkpoint_unverified",
            )
        raw_candidates = orig_dp.get("candidates")
        if not isinstance(raw_candidates, list) or len(raw_candidates) != len(
            res.comments
        ):
            updated_results.append(res)
            continue

        unprocessed_cids = [
            str(cand["candidate_id"])
            for cand in raw_candidates
            if isinstance(cand, Mapping) and cand.get("status") == "unprocessed"
        ]
        b_intents = intents_by_batch.get(b.batch_id, {})
        b_outcomes = outcomes_by_batch.get(b.batch_id, {})
        origin_rec = origins_by_batch.get(b.batch_id)
        if origin_rec is not None:
            validated_origin = _validate_origin_provenance(
                orig_dp, origin_rec.part_payload
            )
        elif outputs_by_id is None or reset_window_allowance:
            validated_origin = _validate_origin_provenance(
                orig_dp, res.decision_origin_provenance
            )
        else:
            validated_origin = None

        if validated_origin is None:
            if b.batch_id in windows_by_batch or b_intents or b_outcomes:
                missing_ref = (
                    windows_by_batch[b.batch_id].record_id
                    if b.batch_id in windows_by_batch
                    else next(iter(b_intents.values())).record_id
                )
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    new_calls=new_calls_total,
                    replayed_calls=replayed_calls_total,
                    total_calls=replayed_calls_total + new_calls_total,
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(missing_ref,),
                    hold_calls_unknown=True,
                )
            # Legacy BatchOutputRecords emitted before verification-only origin
            # checkpoints existed still prove all candidates were assessed on
            # complete primary coverage; allow an explicit remaining grant to
            # verify unavailable rows when no unprocessed rows remain.
            if (
                reset_window_allowance
                and not replay_only
                and not v2
                and origin_rec is None
                and res.decision_origin_provenance is None
                and orig_dp.get("schema_version") == LEGACY_COMPLETENESS_SCHEMA
                and orig_dp.get("primary_complete") is True
                and orig_dp.get("unprocessed_reasons") in ({}, None)
                and raw_candidates
                and all(
                    isinstance(c, Mapping)
                    and c.get("status") == "assessed"
                    and bool(c.get("assessments"))
                    for c in raw_candidates
                )
                and any(
                    c.get("verification") == "unavailable" and c.get("proof") is None
                    for c in raw_candidates
                )
            ):
                synthesized_origin_prov = {
                    "schema_version": "1.0",
                    "absolute_deadline_ms": verify_deadline_ms,
                    "deferred_absolute_deadline_ms": verify_deadline_ms,
                    "candidates": {
                        str(c["candidate_id"]): {"dispatched": True, "reason": None}
                        for c in raw_candidates
                    },
                }
                res = replace(res, decision_origin_provenance=synthesized_origin_prov)
                validated_origin = _validate_origin_provenance(
                    orig_dp, synthesized_origin_prov
                )
                if validated_origin is None:
                    updated_results.append(res)
                    continue
            else:
                # Fail closed without dispatching when origin deadline/provenance is missing.
                updated_results.append(res)
                continue

        _, deferred_origin_deadline_ms, origin_cand_map = validated_origin
        eligible_origin_states = {("never_sent", DecisionReason.ANALYSIS.value)}
        if reset_window_allowance or allow_resumed_budget_or_deadline:
            eligible_origin_states |= {
                ("never_sent", DecisionReason.BUDGET.value),
                ("never_sent", DecisionReason.DEADLINE.value),
            }
        eligible_cids = [
            cid
            for cid in unprocessed_cids
            if origin_cand_map.get(cid) in eligible_origin_states
        ]
        eligible_set = set(eligible_cids)
        allowed_verify_origin_states = {
            ("completed", None),
            ("possibly_accepted", None),
            ("never_sent", DecisionReason.ANALYSIS.value),
        }
        if reset_window_allowance or allow_resumed_budget_or_deadline:
            allowed_verify_origin_states |= {
                ("completed", r) for r in _RETRYABLE_VERIFICATION_FAILURE_REASONS
            } | {
                ("possibly_accepted", r)
                for r in _RETRYABLE_VERIFICATION_FAILURE_REASONS
            }
        unavailable_verify_cids = [
            str(cand["candidate_id"])
            for cand in raw_candidates
            if isinstance(cand, Mapping)
            and cand.get("status") == "assessed"
            and cand.get("verification") == "unavailable"
            and cand.get("proof") is None
            and bool(cand.get("assessments"))
            and str(cand["candidate_id"]) not in eligible_set
            and origin_cand_map.get(str(cand["candidate_id"]))
            in allowed_verify_origin_states
        ]
        unavailable_verify_set = set(unavailable_verify_cids)
        locked_reasons = {
            cid: str(origin_cand_map[cid][1])
            for cid in unprocessed_cids
            if cid not in eligible_set and origin_cand_map[cid][1] is not None
        }
        for intent in b_intents.values():
            raw_cids = intent.part_payload.get("candidate_ids") or ()
            allowed_intent_cids = (
                eligible_set
                if intent.part_payload.get("request_kind") == "decision"
                else (eligible_set | unavailable_verify_set)
            )
            if not isinstance(raw_cids, list) or not all(
                isinstance(c, str) and c in allowed_intent_cids for c in raw_cids
            ):
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    new_calls=new_calls_total,
                    replayed_calls=replayed_calls_total,
                    total_calls=replayed_calls_total + new_calls_total,
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(intent.record_id,),
                    hold_calls_unknown=True,
                )

        if replay_only and b.batch_id not in windows_by_batch and not b_intents:
            # An origin can be the last durable write before interruption.
            # The reconstructed primary output does not include provenance.
            if origin_rec is not None:
                res = replace(res, decision_origin_provenance=origin_rec.part_payload)
            updated_results.append(res)
            continue
        if (
            not eligible_cids
            and not unavailable_verify_cids
            and b.batch_id not in windows_by_batch
            and not b_intents
        ):
            updated_results.append(res)
            continue

        # v2 rows carry nested mutable attempt/excerpt arrays. Do not change the
        # batch whose digest is already bound into the immutable origin record.
        records_list = [deepcopy(dict(cand)) for cand in raw_candidates]
        records_by_id = {r["candidate_id"]: r for r in records_list}
        comments_by_id = {
            f"c{idx:04d}": comment for idx, comment in enumerate(res.comments)
        }
        raw_models = orig_dp.get("models")
        orig_models: list[dict[str, Any]] = (
            [dict(m) for m in raw_models if isinstance(m, Mapping)]
            if isinstance(raw_models, list)
            else []
        )

        orig_out_id, orig_out_sha = _originating_output_proof(
            b.batch_id, res, outputs_by_id
        )
        if (
            origin_rec is None
            and (outputs_by_id is None or reset_window_allowance)
            and (eligible_cids or unavailable_verify_cids)
            and not replay_only
        ):
            origin_rec = build_deferred_origin_record(
                plan_sha256=plan_sha256,
                context=context,
                settings=settings,
                operation_id=operation_id,
                batch_id=b.batch_id,
                batch_result=res,
                output_record=outputs_by_id.get(b.batch_id) if outputs_by_id else None,
            )
            if origin_rec is not None:
                try:
                    persist_part(origin_rec)
                except DeferredCheckpointWriteError:
                    return DeferredDecisionPassOutcome(
                        tuple(batch_results),
                        new_calls=new_calls_total,
                        replayed_calls=replayed_calls_total,
                        total_calls=replayed_calls_total + new_calls_total,
                        hold_blocker="ambiguous_write_outcome",
                        hold_missing_evidence=(origin_rec.record_id,),
                        hold_calls_unknown=bool(new_calls_total),
                    )
        win_rec = windows_by_batch.get(b.batch_id)
        opened_window = win_rec is None
        if win_rec is None:
            computed_window = _compute_initial_window(
                orig_dp=orig_dp,
                settings=settings,
                remaining_review_calls=calls_remaining,
                verify_deadline_ms=verify_deadline_ms,
                origin_deadline_ms=deferred_origin_deadline_ms,
                reset_window_allowance=reset_window_allowance,
            )
            if computed_window is None:
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    new_calls=new_calls_total,
                    replayed_calls=replayed_calls_total,
                    total_calls=replayed_calls_total + new_calls_total,
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(f"{prefix}window:{b.batch_id}",),
                    hold_calls_unknown=True,
                )
            entitlement, absolute_deadline_ms = computed_window
            # Discovery/ledger settlement before this window does not spend
            # Decision time. Persist the remaining allowance once, so replay
            # cannot replenish it, and never extend the original review.
            absolute_deadline_ms = min(
                absolute_deadline_ms,
                int(now_fn() * 1000)
                + max(0, settings.timeout_ms - entitlement["orig_elapsed_ms"]),
            )
            win_binding = _window_binding(
                plan_sha256=plan_sha256,
                context=context,
                settings=settings,
                batch_id=b.batch_id,
                orig_output_record_id=orig_out_id,
                orig_output_sha256=orig_out_sha,
            )
            win_rec = ReassessmentPartRecord(
                record_id=f"{prefix}window:{b.batch_id}",
                operation_id=operation_id,
                pr_head_sha=context.head_sha,
                binding=win_binding,
                part_payload={
                    "kind": "window",
                    "originating_batch_id": b.batch_id,
                    "originating_output_record_id": orig_out_id,
                    "originating_output_sha256": orig_out_sha,
                    "entitlement": entitlement,
                    "absolute_deadline_ms": absolute_deadline_ms,
                },
            )
            try:
                persist_part(win_rec)
            except DeferredCheckpointWriteError:
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    new_calls=new_calls_total,
                    replayed_calls=replayed_calls_total,
                    total_calls=replayed_calls_total + new_calls_total,
                    hold_blocker="ambiguous_write_outcome",
                    hold_missing_evidence=(win_rec.record_id,),
                    hold_calls_unknown=bool(new_calls_total),
                )
        else:
            entitlement = dict(win_rec.part_payload["entitlement"])
            absolute_deadline_ms = (
                int(win_rec.part_payload["absolute_deadline_ms"])
                if replay_only
                else min(
                    int(win_rec.part_payload["absolute_deadline_ms"]),
                    verify_deadline_ms
                    if reset_window_allowance
                    else min(deferred_origin_deadline_ms, verify_deadline_ms),
                )
            )

        # Assemble authenticated evidence for deferred candidates and unverified retries.
        evidence_cids = [*eligible_cids, *unavailable_verify_cids]
        assembled = verify_and_assemble_candidate_evidence(
            candidates=[(cid, comments_by_id[cid]) for cid in evidence_cids],
            evidence_index=context.decision_file_evidence,
            completed_batches=completed_batches,
            expected_plan_sha256=plan_sha256,
            expected_base_sha=context.merge_base_sha,
            expected_head_sha=context.head_sha,
        )
        evidence_sha_by_id: dict[str, str] = {}
        auth_items: list[tuple[str, ReviewComment, tuple[str, ...]]] = []
        withheld: dict[str, DecisionReason] = {}
        for cid in evidence_cids:
            ev = assembled[cid]
            if ev.provenance_reason is not None or ev.evidence_sha256 is None:
                if cid in eligible_set:
                    withheld[cid] = DecisionReason.ANALYSIS
                auth_items.append((cid, comments_by_id[cid], ()))
            else:
                evidence_sha_by_id[cid] = ev.evidence_sha256
                auth_items.append((cid, comments_by_id[cid], ev.hunks))

        # Replay confirmed intent/outcome checkpoints before planning any remaining work.
        deferred_calls = 0
        deferred_primary_in_batch = 0
        deferred_input = 0
        deferred_output = 0
        deferred_reserved = 0
        deferred_elapsed = 0
        newly_charged_ms = 0
        replayed_fetch_calls = 0
        replayed_fetch_bytes = 0
        verification_called = bool(orig_dp.get("verification_called"))
        attempted_decision_cids: set[str] = set()
        attempted_verify_cids: set[str] = set()
        replay_reasons: Counter[str] = Counter()

        # Only a presend stop on this particular candidate is resumable.
        # A paid timeout must not make an unrelated failure retryable.
        unpaid_by_id: dict[str, str] = {}
        replayed_failures: dict[str, tuple[bool, str]] = {}
        for seq in sorted(b_intents):
            intent = b_intents[seq]
            outcome = b_outcomes[seq]
            ip = intent.part_payload
            op = outcome.part_payload
            req_kind = str(ip["request_kind"])
            cids = [str(c) for c in ip["candidate_ids"]]
            charge = op["actual_charge"]
            if v2:
                reserved = ip.get("budget_charge")
                ev_map = ip.get("evidence_digests")
                wire_bytes = ip.get("wire_bytes")
                req_digest = ip.get("request_digest")
                wire_sha = ip.get("wire_sha256")
                if (
                    req_kind != "decision"
                    or ip.get("attempt_window") != "bounded-exception-v2"
                    or ip.get("dispatch_state") != "possibly_accepted"
                    or ip.get("originating_output_record_id") != orig_out_id
                    or ip.get("originating_output_sha256") != orig_out_sha
                    or ip.get("provider") != settings.provider
                    or ip.get("model") != settings.model
                    or type(ip.get("absolute_deadline_ms")) is not int
                    or ip["absolute_deadline_ms"]
                    > win_rec.part_payload["absolute_deadline_ms"]
                    or not cids
                    or len(set(cids)) != len(cids)
                    or any(cid in attempted_decision_cids for cid in cids)
                    or not isinstance(ev_map, Mapping)
                    or dict(ev_map)
                    != {cid: evidence_sha_by_id.get(cid) for cid in cids}
                    or any(not isinstance(v, str) for v in ev_map.values())
                    or type(wire_bytes) is not int
                    or wire_bytes < 1
                    or not isinstance(req_digest, str)
                    or not isinstance(wire_sha, str)
                    or intent.binding
                    != _request_binding(
                        plan_sha256=plan_sha256,
                        context=context,
                        settings=settings,
                        batch_id=b.batch_id,
                        orig_output_record_id=orig_out_id,
                        orig_output_sha256=orig_out_sha,
                        request_kind=req_kind,
                        request_seq=seq,
                        candidate_ids=cids,
                        evidence_digests=ev_map,
                        request_digest=req_digest,
                        wire_sha256=wire_sha,
                        wire_bytes=wire_bytes,
                    )
                    or not isinstance(reserved, Mapping)
                    or type(reserved.get("calls")) is not int
                    or not isinstance(charge, Mapping)
                    or any(
                        type(charge.get(k)) is not int or charge[k] < 0
                        for k in (
                            "calls",
                            "input_bytes",
                            "output_bytes",
                            "output_reserved",
                            "elapsed_ms",
                        )
                    )
                    or charge["calls"] > reserved["calls"]
                ):
                    return DeferredDecisionPassOutcome(
                        tuple(batch_results),
                        hold_blocker="v6_deferred_decision_checkpoint_unverified",
                        hold_missing_evidence=(intent.record_id, outcome.record_id),
                        hold_calls_unknown=True,
                    )
            c_calls = int(charge["calls"])
            c_in = int(charge["input_bytes"])
            c_out = int(charge["output_bytes"])
            c_res = int(charge["output_reserved"])
            c_ms = int(charge["elapsed_ms"])
            deferred_calls += c_calls
            deferred_primary_in_batch += replayed_primary_charges.get(
                outcome.record_id, 0
            )
            deferred_input += c_in
            deferred_output += c_out
            deferred_reserved += c_res
            deferred_elapsed += c_ms
            replayed_calls_total += c_calls
            if req_kind == "decision":
                attempted_decision_cids.update(cids)
            else:
                # A settled attempt cannot be repeated, even if the deadline
                # prevented admission after its intent was written.
                attempted_verify_cids.update(cids)
                verification_called |= c_calls > 0
            meta = op.get("model_metadata")
            if isinstance(meta, Mapping) and len(orig_models) < 8:
                orig_models.append(dict(meta))
            if v2:
                fetch_calls, fetch_bytes = replayed_spend[outcome.record_id]
                saved_updates = op.get("candidate_updates")
                if (
                    not isinstance(saved_updates, list)
                    or len(saved_updates) != len(cids)
                    or any(not isinstance(u, Mapping) for u in saved_updates)
                    or [u.get("candidate_id") for u in saved_updates] != cids
                ):
                    return DeferredDecisionPassOutcome(
                        tuple(batch_results),
                        hold_blocker="v6_deferred_decision_checkpoint_unverified",
                        hold_missing_evidence=(outcome.record_id,),
                        hold_calls_unknown=True,
                    )
                replayed_fetch_calls += fetch_calls
                replayed_fetch_bytes += fetch_bytes
                verification_called |= op.get("verification_called") is True
            if op.get("status") == "failed" and not v2:
                reason_str = str(op.get("reason") or DecisionReason.UNKNOWN.value)
                if c_calls == 0:
                    unpaid_by_id.update(dict.fromkeys(cids, reason_str))
                if req_kind == "decision":
                    replay_reasons[reason_str] += len(cids)
                    for cid in cids:
                        replayed_failures[cid] = (c_calls > 0, reason_str)
                else:
                    for cid in cids:
                        if c_calls > 0:
                            # Preserve the paid verifier failure across grants,
                            # just as for a failed Decision above.
                            replayed_failures[cid] = (True, reason_str)
                        if cid in records_by_id:
                            records_by_id[cid]["action"] = "human_review"
                            records_by_id[cid]["verification"] = "unavailable"
            else:
                for raw_upd in op.get("candidate_updates") or ():
                    upd = _validate_candidate_update(raw_upd, records_by_id)
                    if upd is None or (
                        v2
                        and (
                            upd.get("claim_digest")
                            != records_by_id[upd["candidate_id"]].get("claim_digest")
                            or upd.get("optional_by_policy")
                            != records_by_id[upd["candidate_id"]].get(
                                "optional_by_policy"
                            )
                        )
                    ):
                        return DeferredDecisionPassOutcome(
                            tuple(batch_results),
                            new_calls=new_calls_total,
                            replayed_calls=replayed_calls_total,
                            total_calls=replayed_calls_total + new_calls_total,
                            hold_blocker="v6_deferred_decision_checkpoint_unverified",
                            hold_missing_evidence=(outcome.record_id,),
                            hold_calls_unknown=True,
                        )
                    records_by_id[upd["candidate_id"]] = upd

        # Set up DecisionExecution anchored to the exact persisted entitlement and deadline.
        orig_calls = int(entitlement["orig_calls"])
        orig_input = int(entitlement["orig_input_bytes"])
        orig_output = int(entitlement["orig_output_bytes"])
        orig_reserved = int(entitlement["orig_output_reserved"])
        orig_elapsed = int(entitlement["orig_elapsed_ms"])

        calls_available = calls_remaining
        if (v2 or primary_only) and not replay_only:
            # A cold restart can shrink this entitlement (e.g. the global
            # window was exhausted by another batch), but cannot grow it.
            expected = _compute_initial_window(
                orig_dp=orig_dp,
                settings=settings,
                remaining_review_calls=int(
                    entitlement["review_remaining_calls_at_open"]
                ),
                verify_deadline_ms=verify_deadline_ms,
                origin_deadline_ms=deferred_origin_deadline_ms,
                reset_window_allowance=reset_window_allowance,
            )
            batch_call_allowance = min(
                int(entitlement["review_remaining_calls_at_open"]),
                int(entitlement["remaining_calls"]),
            )
            metered_replay = (
                deferred_primary_in_batch if primary_only else deferred_calls
            )
            if (
                expected is None
                or expected[0] != entitlement
                or metered_replay > batch_call_allowance
                or deferred_input > int(entitlement["remaining_input_bytes"])
                or deferred_reserved > int(entitlement["remaining_output_bytes"])
            ):
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(win_rec.record_id,),
                    hold_calls_unknown=True,
                )
            calls_available = min(
                calls_available, batch_call_allowance - metered_replay
            )

        pre_calls = (
            deferred_calls if reset_window_allowance else (orig_calls + deferred_calls)
        )
        pre_input = (
            deferred_input if reset_window_allowance else (orig_input + deferred_input)
        )
        pre_output = (
            deferred_output
            if reset_window_allowance
            else (orig_output + deferred_output)
        )
        pre_reserved = (
            deferred_reserved
            if reset_window_allowance
            else (orig_reserved + deferred_reserved)
        )
        batch_input_limit: int | None = total_input_limit
        batch_output_limit = total_output_limit
        if primary_usage is not None:
            # The replay scan has reserved spend from every batch. Add the
            # remainder to this batch's receipt baseline so original Decision
            # counters can still be reported independently of operation bytes.
            if total_input_limit is not None:
                batch_input_limit = pre_input + max(
                    0,
                    total_input_limit - primary_usage.input_bytes - deferred_input_used,
                )
            batch_output_limit = max(pre_reserved, pre_output) + max(
                0,
                total_output_limit
                - primary_usage.output_liability
                - deferred_output_liability,
            )
        # No need to reclassify orig_calls: the coordinator already metered
        # them exactly, while work.calls still binds the per-batch Decision cap.
        total_call_limit = (
            calls_available if primary_only else pre_calls + calls_available
        )

        now_ms = int(now_fn() * 1000)
        # These are independent ceilings, not additive charges. The persisted
        # wall window includes ledger wait; receipt elapsed counts confirmed
        # Decision work and still limits admission if the clock moves backward.
        remaining_wall_ms = absolute_deadline_ms - now_ms
        remaining_decision_ms = max(
            0, settings.timeout_ms - orig_elapsed - deferred_elapsed
        )
        remaining_time_ms = min(remaining_wall_ms, remaining_decision_ms)
        expired = remaining_time_ms <= 0

        service_budget = getattr(context.service, "budget", None)
        max_prompt_bytes = (
            service_budget.max_prompt_bytes
            if isinstance(service_budget, ResourceBudget)
            else DEFAULT_REVIEW_LIMITS.max_prompt_bytes
        )
        max_output_bytes = (
            service_budget.max_output_bytes
            if isinstance(service_budget, ResourceBudget)
            else DEFAULT_REVIEW_LIMITS.max_provider_response_bytes
        )
        budget = ResourceBudget.create(
            max_prompt_bytes=max_prompt_bytes,
            max_output_bytes=max_output_bytes,
            max_provider_calls=max(1, total_call_limit),
            timeout_ms=1 if expired else remaining_time_ms,
        )
        # work.output_reserved tracks combined observed output_bytes + still-held unknown
        # reservations, whereas tracker.response_bytes_reserved holds only the unrecovered part.
        tracker = _make_anchored_tracker(
            now_fn=now_fn,
            budget=budget,
            expired=expired,
            pre_calls=0 if primary_only else pre_calls,
            pre_input_bytes=pre_input,
            pre_output_bytes=pre_output,
            pre_output_reserved=max(0, pre_reserved - pre_output),
        )
        tracker.count_decision_api_against_call_limit = not primary_only
        resolve_window = getattr(context.service, "request_window_bytes", None)
        if context.request_window_bytes is not None and callable(resolve_window):
            tracker.request_window_bytes = min(
                context.request_window_bytes,
                resolve_window(
                    ReviewRequest(diff=b.diff_text, model=context.model_name), budget
                ),
            )
        work = DecisionExecution(
            tracker,
            settings,
            total_call_limit,
            calls=pre_calls,
            input_bytes=pre_input,
            output_bytes=pre_output,
            output_reserved=pre_reserved,
            total_input_limit=batch_input_limit,
            total_output_limit=batch_output_limit,
            wall_deadline_ms=absolute_deadline_ms,
            wall_clock_ms=lambda: int(now_fn() * 1000),
        )
        route_limit = decision_route_input_limit(
            settings, tracker, total_input_limit=batch_input_limit
        )
        prompt_cap = min(DEFAULT_REVIEW_LIMITS.max_prompt_bytes, max_prompt_bytes)

        # Build packets ONLY for eligible deferred candidates not already attempted in confirmed checkpoints.
        pending_items = [
            item
            for item in auth_items
            if item[0] in eligible_set and item[0] not in attempted_decision_cids
        ]
        pending_withheld = {
            cid: reason
            for cid, reason in withheld.items()
            if cid in eligible_set and cid not in attempted_decision_cids
        }
        packets, build_withheld = build_authenticated_packets(
            pending_items,
            withheld_reasons=pending_withheld,
            max_evidence_bytes=route_limit,
        )
        # Also include any replayed-assessed candidates needing verification that weren't verified yet,
        # plus any verification="unavailable" candidates with authenticated evidence.
        all_packets, _ = build_authenticated_packets(
            auth_items,
            withheld_reasons=withheld,
            max_evidence_bytes=max(route_limit, prompt_cap),
        )
        all_packets_by_id = {p["candidate_id"]: p for p in all_packets}
        verify_queue: list[dict] = []
        for cid in eligible_cids:
            if (
                cid in attempted_decision_cids
                and cid not in attempted_verify_cids
                and not v2
                and records_by_id[cid].get("action") == "verify_further"
            ):
                pkt = all_packets_by_id.get(cid)
                if pkt is not None and pkt["evidence"] and cid in evidence_sha_by_id:
                    verify_queue.append(dict(pkt))
                else:
                    records_by_id[cid]["action"] = "human_review"
                    records_by_id[cid]["verification"] = "unavailable"
        for cid in unavailable_verify_cids:
            if (
                not v2
                and cid not in attempted_verify_cids
                and records_by_id[cid].get("status") == "assessed"
                and records_by_id[cid].get("verification") == "unavailable"
                and records_by_id[cid].get("proof") is None
            ):
                pkt = all_packets_by_id.get(cid)
                if pkt is not None and pkt["evidence"] and cid in evidence_sha_by_id:
                    verify_queue.append(dict(pkt))

        context_doc = build_decision_context(
            repository=f"{context.owner}/{context.repo}",
            base_sha=context.merge_base_sha,
            head_sha=context.head_sha,
            diff_sha256=digest(b.diff_text),
            comments=res.comments,
        )

        next_seq = len(b_intents)
        new_reasons: Counter[str] = Counter()
        skipped_by_id: dict[str, str] = {}
        session = context.evidence_session
        fetch_calls_at_start = session.total_calls_used if session is not None else 0
        fetch_bytes_at_start = session.total_bytes_used if session is not None else 0

        for (
            grouped_batch,
            dec_req,
            packed_decision,
        ) in (
            ()
            if replay_only
            else plan_authenticated_decision_requests(
                packets,
                build_withheld,
                context_doc,
                decision_provider,
                work,
                new_reasons,
                skipped_by_id=skipped_by_id if v2 else unpaid_by_id,
            )
        ):
            seq = next_seq
            next_seq += 1
            cids = [p["candidate_id"] for p in grouped_batch]
            req_digest = dec_req.digest()
            assert packed_decision.wire is not None
            wire_sha, wire_bytes = (
                packed_decision.wire.digest,
                packed_decision.input_bytes,
            )
            ev_map = {cid: evidence_sha_by_id[cid] for cid in cids}
            req_bind = _request_binding(
                plan_sha256=plan_sha256,
                context=context,
                settings=settings,
                batch_id=b.batch_id,
                orig_output_record_id=orig_out_id,
                orig_output_sha256=orig_out_sha,
                request_kind="decision",
                request_seq=seq,
                candidate_ids=cids,
                evidence_digests=ev_map,
                request_digest=req_digest,
                wire_sha256=wire_sha,
                wire_bytes=wire_bytes,
            )
            intent_rec = ReassessmentPartRecord(
                record_id=f"{prefix}intent:{b.batch_id}:{seq:03d}:{req_digest[:12]}",
                operation_id=operation_id,
                pr_head_sha=context.head_sha,
                binding=req_bind,
                part_payload={
                    "kind": "intent",
                    "originating_batch_id": b.batch_id,
                    "originating_output_record_id": orig_out_id,
                    "originating_output_sha256": orig_out_sha,
                    "request_kind": "decision",
                    "request_seq": seq,
                    "candidate_ids": cids,
                    "evidence_digests": ev_map,
                    "request_digest": req_digest,
                    "wire_sha256": wire_sha,
                    "wire_bytes": wire_bytes,
                    # A v2 parent write-ahead intent fences the complete bounded
                    # decision acquisition + final verifier for this packet.
                    # An uncertain outcome never restarts any stage of it.
                    **(
                        {
                            "attempt_window": "bounded-exception-v2",
                            "dispatch_state": "possibly_accepted",
                        }
                        if v2
                        else {}
                    ),
                    "budget_charge": {
                        "calls": (
                            settings.max_calls - work.calls
                            if primary_only
                            else min(
                                settings.max_calls - work.calls,
                                total_call_limit - tracker.metered_provider_calls,
                            )
                        )
                        if v2
                        else 1,
                        **(
                            {
                                "primary_calls": (
                                    min(
                                        settings.max_calls - work.calls,
                                        total_call_limit
                                        - tracker.metered_provider_calls,
                                    )
                                    if v2
                                    else 0
                                )
                            }
                            if primary_only
                            else {}
                        ),
                        "input_bytes": wire_bytes,
                        "output_reserved": work.remaining_response_bytes(),
                    },
                    "provider": dec_req.provider,
                    "model": dec_req.model,
                    "absolute_deadline_ms": absolute_deadline_ms,
                },
            )
            try:
                persist_part(intent_rec)
            except DeferredCheckpointWriteError:
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    new_calls=new_calls_total,
                    replayed_calls=replayed_calls_total,
                    total_calls=replayed_calls_total + new_calls_total,
                    hold_blocker="ambiguous_write_outcome",
                    hold_missing_evidence=(intent_rec.record_id,),
                    hold_calls_unknown=bool(new_calls_total),
                )
            attempted_decision_cids.update(cids)

            before_calls = work.calls
            before_primary = tracker.metered_provider_calls
            before_in = work.input_bytes
            before_out = work.output_bytes
            before_res = work.output_reserved
            before_ms = tracker.elapsed_ms()
            status = "assessed"
            failure_reason: str | None = None
            model_meta: dict[str, Any] | None = None
            updates: list[dict[str, Any]] = []

            before_fetch_calls = session.total_calls_used if session else 0
            before_fetch_bytes = session.total_bytes_used if session else 0
            if v2:
                from review_sensei.review_decision import (
                    dispatch_exception_batch,
                    run_exception_followups,
                )

                response, failure_reason = dispatch_exception_batch(
                    grouped_batch,
                    dec_req,
                    decision_provider,
                    work,
                    records_by_id,
                    comments_by_id,
                    plan=packed_decision,
                )
                if response is None:
                    status = "failed"
                else:
                    model_meta = response.metadata()
                    if len(orig_models) < 8:
                        orig_models.append(dict(model_meta))
                verification_called |= run_exception_followups(
                    grouped_batch,
                    records_by_id,
                    comments_by_id,
                    context=context_doc,
                    request=ReviewRequest(
                        diff=b.diff_text,
                        repository=f"{context.owner}/{context.repo}",
                        base_sha=context.merge_base_sha,
                        head_sha=context.head_sha,
                        model=verification_model,
                    ),
                    provider=decision_provider,
                    review_provider=review_provider,
                    work=work,
                    evidence_session=session,
                    candidate_namespace=b.batch_id,
                )
                updates = [dict(records_by_id[cid]) for cid in cids]
            else:
                try:
                    response = dispatch_decision(
                        decision_provider,
                        dec_req,
                        work,
                        plan=packed_decision,
                        allow_cache=True,
                    )
                    response.validate(dec_req)
                except (DecisionAnswerError, DecisionUnavailable) as exc:
                    status = "failed"
                    failure_reason = exc.reason.value
                    new_reasons[failure_reason] += len(grouped_batch)
                except (ProviderError, ReviewInputError, ValueError, TypeError):
                    status = "failed"
                    failure_reason = DecisionReason.UNKNOWN.value
                    new_reasons[failure_reason] += len(grouped_batch)
                else:
                    model_meta = response.metadata()
                    if len(orig_models) < 8:
                        orig_models.append(dict(model_meta))
                    verify_queue.extend(
                        apply_decision_response_to_records(
                            grouped_batch, response, records_by_id, comments_by_id
                        )
                    )
                    updates = [dict(records_by_id[cid]) for cid in cids]

            calls_delta = work.calls - before_calls
            metered_delta = tracker.metered_provider_calls - before_primary
            if calls_delta > 0:
                new_calls_total += calls_delta
                calls_remaining = max(0, calls_remaining - metered_delta)
                if primary_only:
                    deferred_primary_total += metered_delta
                    if metered_delta and on_primary_usage and primary_usage is not None:
                        on_primary_usage(
                            primary_usage.metered_calls + deferred_primary_total
                        )
            outcome_rec = ReassessmentPartRecord(
                record_id=f"{prefix}outcome:{b.batch_id}:{seq:03d}:{req_digest[:12]}",
                operation_id=operation_id,
                pr_head_sha=context.head_sha,
                binding=req_bind,
                part_payload={
                    "kind": "outcome",
                    "intent_record_id": intent_rec.record_id,
                    "originating_batch_id": b.batch_id,
                    "request_kind": "decision",
                    "request_seq": seq,
                    "candidate_ids": cids,
                    "request_digest": req_digest,
                    "status": status,
                    "reason": failure_reason,
                    **({"verification_called": verification_called} if v2 else {}),
                    "actual_charge": {
                        **(
                            {
                                "evidence_fetch_calls": session.total_calls_used
                                - before_fetch_calls
                                if session
                                else 0,
                                "evidence_fetch_bytes": session.total_bytes_used
                                - before_fetch_bytes
                                if session
                                else 0,
                            }
                            if v2
                            else {}
                        ),
                        "calls": calls_delta,
                        **({"primary_calls": metered_delta} if primary_only else {}),
                        "input_bytes": work.input_bytes - before_in,
                        "output_bytes": work.output_bytes - before_out,
                        "output_reserved": work.output_reserved - before_res,
                        "elapsed_ms": max(0, tracker.elapsed_ms() - before_ms),
                    },
                    "model_metadata": model_meta,
                    "candidate_updates": updates,
                },
            )
            try:
                persist_part(outcome_rec)
            except DeferredCheckpointWriteError:
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    new_calls=new_calls_total,
                    replayed_calls=replayed_calls_total,
                    total_calls=replayed_calls_total + new_calls_total,
                    hold_blocker="ambiguous_write_outcome",
                    hold_missing_evidence=(outcome_rec.record_id,),
                    hold_calls_unknown=True,
                )
            last_checkpoint_record_id = outcome_rec.record_id
            newly_charged_ms += outcome_rec.part_payload["actual_charge"]["elapsed_ms"]
            if not v2 and calls_delta == 0 and failure_reason is not None:
                unpaid_by_id.update(dict.fromkeys(cids, failure_reason))

        # Follow-up verification for deferred assessed candidates needing verification.
        if verify_queue:
            filtered_verify_queue: list[dict] = []
            for pkt in verify_queue:
                if pkt["candidate_id"] in evidence_sha_by_id:
                    filtered_verify_queue.append(pkt)
                else:
                    apply_verification_hold(
                        VerificationHold(pkt, DecisionReason.ANALYSIS), records_by_id
                    )
            verify_queue = filtered_verify_queue
        if replay_only:
            # A paid Decision can exhaust admission before verification has
            # an intent. Keep verification pending for the next grant, without
            # paying for the same Decision again.
            for pkt in verify_queue:
                row = records_by_id[pkt["candidate_id"]]
                row["action"] = "human_review"
                row["verification"] = "unavailable"
        if verify_queue and not replay_only:
            prompt_context = build_verification_prompt_context(context_doc)
            verify_provider_name = str(getattr(review_provider, "name", res.provider))
            for item in plan_verification_batches(
                verify_queue,
                prompt_context,
                prompt_cap,
                work,
                provider=review_provider,
                model=verification_model,
                limits=DEFAULT_REVIEW_LIMITS,
                require_wire=True,
            ):
                if isinstance(item, VerificationHold):
                    unpaid_by_id[item.candidate["candidate_id"]] = item.reason.value
                    apply_verification_hold(item, records_by_id)
                    continue
                selected = item.candidates
                verify_model = item.request.model
                seq = next_seq
                next_seq += 1
                cids = [p["candidate_id"] for p in selected]
                v_sha = canonical_sha256(
                    {
                        "verification_prompt": item.request.prompt,
                        "provider": verify_provider_name,
                        "model": verify_model,
                        "max_output_tokens": item.request.max_output_tokens,
                        "max_prompt_bytes": prompt_cap,
                    }
                )
                v_bytes = item.wire_bytes
                v_wire_sha = item.wire_sha256
                ev_map = {cid: evidence_sha_by_id[cid] for cid in cids}
                v_bind = _request_binding(
                    plan_sha256=plan_sha256,
                    context=context,
                    settings=settings,
                    batch_id=b.batch_id,
                    orig_output_record_id=orig_out_id,
                    orig_output_sha256=orig_out_sha,
                    request_kind="verification",
                    request_seq=seq,
                    candidate_ids=cids,
                    evidence_digests=ev_map,
                    request_digest=v_sha,
                    wire_sha256=v_wire_sha,
                    wire_bytes=v_bytes,
                )
                v_intent = ReassessmentPartRecord(
                    record_id=f"{prefix}intent:{b.batch_id}:{seq:03d}:{v_sha[:12]}",
                    operation_id=operation_id,
                    pr_head_sha=context.head_sha,
                    binding=v_bind,
                    part_payload={
                        "kind": "intent",
                        "originating_batch_id": b.batch_id,
                        "originating_output_record_id": orig_out_id,
                        "originating_output_sha256": orig_out_sha,
                        "request_kind": "verification",
                        "request_seq": seq,
                        "candidate_ids": cids,
                        "evidence_digests": ev_map,
                        "request_digest": v_sha,
                        "wire_sha256": v_wire_sha,
                        "charge_basis": "encoded_request"
                        if item.wire is not None
                        else "prompt",
                        "wire_bytes": v_bytes,
                        "budget_charge": {
                            "calls": 1,
                            **({"primary_calls": 1} if primary_only else {}),
                            "input_bytes": v_bytes,
                            "output_reserved": work.remaining_response_bytes(),
                        },
                        "provider": verify_provider_name,
                        "model": verify_model,
                        "max_output_tokens": item.request.max_output_tokens,
                        "absolute_deadline_ms": absolute_deadline_ms,
                    },
                )
                try:
                    persist_part(v_intent)
                except DeferredCheckpointWriteError:
                    return DeferredDecisionPassOutcome(
                        tuple(batch_results),
                        new_calls=new_calls_total,
                        replayed_calls=replayed_calls_total,
                        total_calls=replayed_calls_total + new_calls_total,
                        hold_blocker="ambiguous_write_outcome",
                        hold_missing_evidence=(v_intent.record_id,),
                        hold_calls_unknown=bool(new_calls_total),
                    )
                attempted_verify_cids.update(cids)

                before_calls = work.calls
                before_in = work.input_bytes
                before_out = work.output_bytes
                before_res = work.output_reserved
                before_ms = tracker.elapsed_ms()
                failed = execute_verification(
                    item, review_provider, work, records_by_id
                )
                v_status = "verified" if failed is None else "failed"
                v_reason = None if failed is None else failed.value

                calls_delta = work.calls - before_calls
                if calls_delta > 0:
                    verification_called = True
                    new_calls_total += calls_delta
                    calls_remaining = max(0, calls_remaining - calls_delta)
                    if primary_only:
                        deferred_primary_total += calls_delta
                        if on_primary_usage and primary_usage is not None:
                            on_primary_usage(
                                primary_usage.metered_calls + deferred_primary_total
                            )
                v_updates = (
                    []
                    if v_status == "failed"
                    else [dict(records_by_id[cid]) for cid in cids]
                )
                v_outcome = ReassessmentPartRecord(
                    record_id=f"{prefix}outcome:{b.batch_id}:{seq:03d}:{v_sha[:12]}",
                    operation_id=operation_id,
                    pr_head_sha=context.head_sha,
                    binding=v_bind,
                    part_payload={
                        "kind": "outcome",
                        "intent_record_id": v_intent.record_id,
                        "originating_batch_id": b.batch_id,
                        "request_kind": "verification",
                        "request_seq": seq,
                        "candidate_ids": cids,
                        "request_digest": v_sha,
                        "status": v_status,
                        "reason": v_reason,
                        "actual_charge": {
                            "calls": calls_delta,
                            **({"primary_calls": calls_delta} if primary_only else {}),
                            "input_bytes": work.input_bytes - before_in,
                            "output_bytes": work.output_bytes - before_out,
                            "output_reserved": work.output_reserved - before_res,
                            "elapsed_ms": max(0, tracker.elapsed_ms() - before_ms),
                        },
                        "model_metadata": None,
                        "candidate_updates": v_updates,
                    },
                )
                try:
                    persist_part(v_outcome)
                except DeferredCheckpointWriteError:
                    return DeferredDecisionPassOutcome(
                        tuple(batch_results),
                        new_calls=new_calls_total,
                        replayed_calls=replayed_calls_total,
                        total_calls=replayed_calls_total + new_calls_total,
                        hold_blocker="ambiguous_write_outcome",
                        hold_missing_evidence=(v_outcome.record_id,),
                        hold_calls_unknown=True,
                    )
                last_checkpoint_record_id = v_outcome.record_id
                newly_charged_ms += v_outcome.part_payload["actual_charge"][
                    "elapsed_ms"
                ]
                if calls_delta == 0 and v_reason is not None:
                    unpaid_by_id.update(dict.fromkeys(cids, v_reason))

        deferred_input_used += work.input_bytes - pre_input
        deferred_output_liability += work.output_reserved - pre_reserved

        if v2:
            from review_sensei.review_decision_exception import record_dispatch

            # The planner excludes skipped candidates from every dispatched
            # group. Apply their presend reasons before materializing the
            # receipt; they have no paid intent or outcome of their own.
            for cid, reason in skipped_by_id.items():
                row = records_by_id[cid]
                record_dispatch(row, None, "never_sent", reason)
                row["reason"] = (
                    "optional_abstention"
                    if row["optional_by_policy"]
                    else reason
                    if reason in {"budget_exhausted", "deadline_exceeded"}
                    else "unprocessed"
                )

        # Build updated in-memory decision_pass receipt for this batch.
        updated_candidates = [records_by_id[c["candidate_id"]] for c in raw_candidates]
        combined_reasons = Counter(locked_reasons.values())
        combined_reasons.update(replay_reasons)
        combined_reasons.update(new_reasons)
        if replay_only:
            for cid in eligible_cids:
                if (
                    cid not in attempted_decision_cids
                    and records_by_id.get(cid, {}).get("status") == "unprocessed"
                ):
                    origin_reason = origin_cand_map[cid][1]
                    if origin_reason is not None:
                        combined_reasons[str(origin_reason)] += 1
        decisions_complete = all(
            c.get("status") == "assessed"
            and c.get("action") in {"continue", "optional_suggestion"}
            for c in updated_candidates
        )
        if v2:
            pending_reasons = {
                c.get("dispatch_reason")
                for c in updated_candidates
                if c["candidate_id"] in eligible_set
                and c.get("status") == "unprocessed"
                and c.get("dispatch_state") == "never_sent"
            }
        else:
            pending_reasons = {
                unpaid_by_id.get(c["candidate_id"])
                for c in updated_candidates
                if c.get("status") == "unprocessed"
                or (
                    c.get("status") == "assessed"
                    and c.get("verification") == "unavailable"
                    and c.get("proof") is None
                    and c["candidate_id"] in evidence_sha_by_id
                )
            }
        batch_budget_stop = DecisionReason.BUDGET.value in pending_reasons
        resumable_budget_stop |= batch_budget_stop
        resumable_deadline_stop |= DecisionReason.DEADLINE.value in pending_reasons
        # Inline Decisions can consume the batch's call allowance even when
        # the PR has calls left. The first authenticated window can hand off
        # a presend verification stop, but replay and fresh grants cannot
        # keep renewing that zero-progress hold.
        if (
            opened_window
            and batch_budget_stop
            and not reset_window_allowance
            and (
                remaining_review_calls == 0
                or (
                    entitlement["remaining_calls"] == 0
                    and any(
                        unpaid_by_id.get(cid) == DecisionReason.BUDGET.value
                        for cid in unavailable_verify_cids
                    )
                )
            )
        ):
            last_checkpoint_record_id = win_rec.record_id

        # Receipts are cumulative across authorized windows. Add confirmed
        # outcomes once, then only this pass's delta from its admission base.
        new_dp: dict[str, object] = {
            **strip_legacy_completeness(orig_dp),
            "schema_version": "1.0",
            "status": "complete" if decisions_complete else "incomplete",
            "models": orig_models[:8],
            "candidates": updated_candidates,
            "calls": orig_calls + deferred_calls + (work.calls - pre_calls),
            "input_bytes": orig_input + deferred_input + (work.input_bytes - pre_input),
            "output_bytes": orig_output
            + deferred_output
            + (work.output_bytes - pre_output),
            "output_reserved": orig_reserved
            + deferred_reserved
            + (work.output_reserved - pre_reserved),
            "elapsed_ms": _bound_counter(orig_dp["elapsed_ms"])
            + deferred_elapsed
            + newly_charged_ms,
            "verification_called": verification_called,
        }
        new_dp.pop("unprocessed_reasons", None)
        if combined_reasons:
            diag_dp = {
                **new_dp,
                "schema_version": "1.1",
                "unprocessed_reasons": dict(combined_reasons),
            }
            if len(canonical(diag_dp).encode("utf-8")) <= MAX_RECEIPT_BYTES:
                new_dp = diag_dp
        if v2:
            # Keep the closed-vocabulary *per candidate* admission state,
            # including mixed failed/never-sent/assessed groups after restart.
            new_dp.update(
                schema_version="2.0",
                status="complete"
                if orig_dp["primary_complete"]
                and all(
                    row["settlement"]
                    in {"supported_blocker", "same_as_open", "disproven_verified"}
                    or row["reason"] in {"optional_supported", "optional_abstention"}
                    for row in updated_candidates
                )
                and (
                    not any(
                        row["reason"] == "optional_abstention"
                        for row in updated_candidates
                    )
                    or (
                        not any(
                            pf.blocks_approval or pf.needs_human
                            for pf in context.prior_findings
                        )
                        and all(
                            row["optional_by_policy"]
                            or row["settlement"] == "disproven_verified"
                            for row in updated_candidates
                        )
                    )
                )
                else "incomplete",
                unprocessed_reasons=dict(
                    Counter(
                        r["dispatch_reason"] or DecisionReason.UNKNOWN.value
                        for r in updated_candidates
                        if r["status"] == "unprocessed"
                    )
                ),
                evidence_fetch_calls=_bound_counter(orig_dp["evidence_fetch_calls"])
                + replayed_fetch_calls
                + ((session.total_calls_used - fetch_calls_at_start) if session else 0),
                evidence_fetch_bytes=_bound_counter(orig_dp["evidence_fetch_bytes"])
                + replayed_fetch_bytes
                + ((session.total_bytes_used - fetch_bytes_at_start) if session else 0),
            )
        if (
            orig_dp.get("schema_version") == LEGACY_COMPLETENESS_SCHEMA
            and orig_dp.get("head_sha") == context.head_sha
        ):
            from review_sensei.human_assessment import finding_instance_fingerprint

            claims = [finding_instance_fingerprint(c) for c in res.comments]
            new_dp = with_legacy_completeness(
                new_dp,
                head_sha=context.head_sha,
                claims=claims if orig_dp.get(LEGACY_CLAIMS) == claims else (),
                primary_complete=orig_dp["primary_complete"] is True,
                inventory_changed=orig_dp["candidate_inventory_changed"] is True,
            )
        validated_dp = canonical_decision_receipt(new_dp)
        new_review_status: Literal["complete", "partial", "incomplete", "summary-only"]
        if validated_dp["status"] == "complete":
            new_review_status = "partial" if res.coverage_only_partial else "complete"
        else:
            new_review_status = "partial"
        updated_prov = res.decision_origin_provenance
        base_prov = (
            origin_rec.part_payload
            if origin_rec is not None
            else res.decision_origin_provenance
        )
        if replay_only and isinstance(base_prov, Mapping):
            prov_copy = {
                "schema_version": base_prov["schema_version"],
                "absolute_deadline_ms": base_prov["absolute_deadline_ms"],
                **(
                    {
                        "deferred_absolute_deadline_ms": base_prov[
                            "deferred_absolute_deadline_ms"
                        ]
                    }
                    if "deferred_absolute_deadline_ms" in base_prov
                    else {}
                ),
            }
            cand_prov: dict[str, dict[str, Any]] = {}
            for cand in updated_candidates:
                cid = str(cand["candidate_id"])
                if v2:
                    cand_prov[cid] = {
                        "dispatch_state": cand["dispatch_state"],
                        "reason": cand["dispatch_reason"],
                    }
                elif cid in replayed_failures:
                    dispatched, reason = replayed_failures[cid]
                    cand_prov[cid] = {"dispatched": dispatched, "reason": reason}
                elif (
                    cid in attempted_decision_cids and cand.get("status") == "assessed"
                ):
                    cand_prov[cid] = {"dispatched": True, "reason": None}
                else:
                    orig_state, orig_reason = origin_cand_map[cid]
                    cand_prov[cid] = {
                        "dispatched": orig_state != "never_sent",
                        "reason": orig_reason,
                    }
            prov_copy["candidates"] = cand_prov
            if _validate_origin_provenance(validated_dp, prov_copy) is None:
                return DeferredDecisionPassOutcome(
                    tuple(batch_results),
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(win_rec.record_id,),
                    hold_calls_unknown=True,
                )
            updated_prov = prov_copy

        def _apply_updated(
            receipt: Mapping[str, object] | None,
            *,
            _res: ReviewResult = res,
            _prov: Any = updated_prov,
            _status: Literal[
                "complete", "partial", "incomplete", "summary-only"
            ] = new_review_status,
        ) -> ReviewResult:
            return replace(
                _res,
                decision_pass=receipt,
                decision_origin_provenance=_prov,
                review_status=_status,
            )

        updated_results.append(
            build_result_with_legacy_diagnostics(validated_dp, _apply_updated)
        )

    if (
        enable_resumable_pause
        and not replay_only
        and outputs_by_id is not None
        and (resumable_budget_stop or resumable_deadline_stop)
        and last_checkpoint_record_id is not None
    ):
        hold_blocker = (
            "v6_deferred_decision_deadline_exceeded"
            if resumable_deadline_stop and not resumable_budget_stop
            else "v6_deferred_decision_budget_exhausted"
        )
        return DeferredDecisionPassOutcome(
            tuple(updated_results),
            new_calls=new_calls_total,
            replayed_calls=replayed_calls_total,
            total_calls=replayed_calls_total + new_calls_total,
            hold_blocker=hold_blocker,
            hold_missing_evidence=(last_checkpoint_record_id,),
            hold_calls_unknown=False,
            input_bytes=deferred_input_used,
            output_liability=deferred_output_liability,
            primary_calls=deferred_primary_total,
        )

    return DeferredDecisionPassOutcome(
        tuple(updated_results),
        new_calls=new_calls_total,
        replayed_calls=replayed_calls_total,
        total_calls=replayed_calls_total + new_calls_total,
        input_bytes=deferred_input_used,
        output_liability=deferred_output_liability,
        primary_calls=deferred_primary_total,
    )
