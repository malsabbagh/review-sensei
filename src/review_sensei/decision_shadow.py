"""Read-only replay of a frozen discovery result, deliberately outside publication."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any

from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.models import ReviewRequest, ReviewResult
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.request_packing import route_input_ceiling
from review_sensei.review_decision import run_decisions
from review_sensei.review_decision_contract import ReviewDecisionProvider

if TYPE_CHECKING:
    from review_sensei.providers.base import ReviewProvider


@dataclass(frozen=True)
class ShadowReplayOutcome:
    """Observations only. This type is not accepted by the native review writer."""

    status: str
    decision_pass: dict[str, Any] | None = None
    diagnostic: str | None = None
    # A row-only receipt cannot tell us about findings outside publication selection.
    has_unselected_obligation: bool | None = None


def shadow_observation(
    outcome: ShadowReplayOutcome, *, unresolved_carried_blockers: bool | None = None
) -> dict[str, Any]:
    """Safe CLI diagnostic: never include finding prose, source, or provider payloads."""
    from .review_decision_receipt import validate_decision_receipt

    if outcome.status != "completed" or outcome.decision_pass is None:
        return {
            "status": outcome.status
            if outcome.status in {"ineligible", "error"}
            else "error",
            "proposed_verdict": "unavailable",
        }
    receipt = outcome.decision_pass
    validate_decision_receipt(receipt)
    if receipt["schema_version"] != "2.0":
        return {"status": "error", "proposed_verdict": "unavailable"}
    candidates = [
        {
            k: row[k]
            for k in (
                "candidate_id",
                "settlement",
                "dispatch_state",
                "reason",
                "settled_at_round",
            )
        }
        for row in receipt["candidates"]
    ]
    if (
        not receipt["primary_complete"]
        or receipt["status"] != "complete"
        or outcome.has_unselected_obligation is not False
    ):
        proposed = "hold"
    elif any(
        row["settlement"] in {"supported_blocker", "same_as_open"} for row in candidates
    ):
        proposed = "request_changes"
    elif unresolved_carried_blockers is not False:
        proposed = "hold"
    else:
        proposed = "approve"
    return {
        "status": "completed",
        "head_sha": receipt["head_sha"],
        "proposed_verdict": proposed,
        "candidates": candidates,
        "calls": receipt["calls"],
        "evidence_fetch_calls": receipt["evidence_fetch_calls"],
        "evidence_fetch_bytes": receipt["evidence_fetch_bytes"],
    }


def replay_finalized_shadow(
    *,
    request: ReviewRequest,
    primary_result: ReviewResult,
    settings: DecisionConfiguration,
    decision_provider: ReviewDecisionProvider,
    review_provider: ReviewProvider,
    primary_complete: bool,
    finding_classification: str | None = None,
    unresolved_carried_blockers: bool | None = None,
    evidence_fetcher: Any = None,
    candidate_namespace: str = "shadow",
) -> ShadowReplayOutcome:
    """Run only on an already finalized snapshot in a separate read-only process.

    This API has no real response writer, credentials for GitHub writes, live
    result mutator, parent tracker, clock origin, or continuation window.
    """
    if settings.verdict_mode != "shadow" or not request.head_sha:
        return ShadowReplayOutcome("ineligible", diagnostic="shadow_not_configured")
    try:
        config = settings.shadow_configuration()
        limits = primary_result.limits
        budget = ResourceBudget.create(
            limits=limits,
            max_provider_calls=config.max_calls,
            timeout_ms=config.timeout_ms,
            max_prompt_bytes=route_input_ceiling(
                review_provider,
                route_input_ceiling(
                    decision_provider,
                    min(config.max_input_bytes, limits.max_prompt_bytes),
                ),
            ),
            max_output_bytes=min(
                config.max_output_bytes, limits.max_provider_response_bytes
            ),
        )
        real_snapshot = replace(
            primary_result,
            decision_pass=None,
            decision_origin_provenance=None,
            review_status="complete" if primary_complete else "partial",
        )
        tracker = ResourceBudgetTracker(budget)
        tracker.request_window_bytes = budget.max_prompt_bytes
        projection = run_decisions(
            request,
            real_snapshot,
            settings=config,
            provider=decision_provider,
            review_provider=review_provider,
            tracker=tracker,
            analysis_complete=primary_complete,
            total_input_limit=config.max_input_bytes,
            total_output_limit=config.max_output_bytes,
            evidence_fetcher=evidence_fetcher,
            candidate_namespace=candidate_namespace,
            finding_classification=finding_classification,
            unresolved_carried_blockers=unresolved_carried_blockers,
            shadow_replay=True,
        )
        if projection.decision_pass is None:
            return ShadowReplayOutcome("error", diagnostic="shadow_receipt_missing")
        verdict = primary_result.review_verdict
        return ShadowReplayOutcome(
            "completed",
            deepcopy(dict(projection.decision_pass)),
            has_unselected_obligation=verdict is not None
            and (
                verdict.unselected_blocking_defect or verdict.unselected_human_decision
            ),
        )
    except Exception:
        # A shadow artifact may describe failure, never leak provider text or
        # throw after a successful publication. Do not catch process shutdown.
        return ShadowReplayOutcome("error", diagnostic="shadow_replay_unavailable")
