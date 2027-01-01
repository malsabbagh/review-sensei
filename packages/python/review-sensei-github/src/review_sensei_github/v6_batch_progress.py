"""Resume one accounted discovery pass against the original batch and resource limits."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, replace
from typing import Any

from review_sensei.diff import analyze_diff
from review_sensei.errors import ReviewInputError
from review_sensei.hunk_subdivision import MAX_HUNK_SEGMENTS
from review_sensei.models import ReviewRequest, ReviewResult
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.remaining_progress import (
    coverage_units,
    matches_remaining_coverage,
    validate_execution_receipt,
)
from review_sensei.service import ReviewRun, ReviewService

from .v6_batch_usage import BatchAccounting, unverified_accounting
from .v6_recovery_ledger import PARTIAL_BATCH_REASONS


class BatchProgressError(ReviewInputError):
    """A coverage/accounting witness failed before it could authorize reuse."""

    def __init__(self, calls: int) -> None:
        super().__init__("v6_batch_continuation_unverified")
        self.calls = calls


@dataclass(frozen=True)
class BatchCounters:
    provider_calls: int = 0
    prompt_bytes: int = 0
    response_bytes: int = 0
    transport_retries: int = 0
    structural_retries: int = 0
    request_body_bytes: int | None = None
    discovery_subdivision_remaining: int | None = None

    def __post_init__(self) -> None:
        if any(type(n) is not int or n < 0 for n in self.to_document().values()) or (
            self.discovery_subdivision_remaining is not None
            and self.discovery_subdivision_remaining >= MAX_HUNK_SEGMENTS
        ):
            raise ReviewInputError("invalid batch resource counters")

    def to_document(self) -> dict[str, int]:
        return {key: value for key, value in asdict(self).items() if value is not None}


@dataclass(frozen=True)
class BatchProgress:
    result: ReviewResult
    call_ceiling: int
    counters: BatchCounters
    remaining_chunks: dict[str, int]
    expansion_used: bool
    deadline_ms: int
    retry_in_window: bool
    compact_output: bool

    def __post_init__(self) -> None:
        if (
            type(self.call_ceiling) is not int
            or not 0 < self.call_ceiling <= 64
            or self.counters.provider_calls > self.call_ceiling
            or not isinstance(self.remaining_chunks, dict)
            or any(
                not isinstance(k, str) or type(v) is not int or v < 0
                for k, v in self.remaining_chunks.items()
            )
            or type(self.deadline_ms) is not int
            or self.deadline_ms < 1
            or type(self.retry_in_window) is not bool
            or type(self.expansion_used) is not bool
            or type(self.compact_output) is not bool
            or self.result.review_status != "partial"
            or self.result.continuation_scope_digest is None
            or self.result.coverage is None
            or not self.result.coverage.enumeration_complete
        ):
            raise ReviewInputError("invalid batch coverage checkpoint")
        if self.result.bounded_work_receipt is not None:
            validate_execution_receipt(self.result)
            if (
                self.result.bounded_work_receipt["provider_calls"]
                != self.counters.provider_calls
            ):
                raise ReviewInputError("batch receipt differs from saved charges")

    def to_document(self) -> dict[str, Any]:
        return {
            "result": self.result.to_dict(),
            "call_ceiling": self.call_ceiling,
            "counters": self.counters.to_document(),
            "remaining_chunks": self.remaining_chunks,
            "expansion_used": self.expansion_used,
            "deadline_ms": self.deadline_ms,
            "retry_in_window": self.retry_in_window,
            "compact_output": self.compact_output,
        }

    @classmethod
    def from_document(cls, doc: Mapping[str, Any]) -> BatchProgress:
        if (
            set(doc)
            != {
                "result",
                "call_ceiling",
                "counters",
                "remaining_chunks",
                "expansion_used",
                "deadline_ms",
                "retry_in_window",
                "compact_output",
            }
            or not isinstance(doc["result"], Mapping)
            or not isinstance(doc["counters"], Mapping)
            or set(doc["counters"])
            - {"request_body_bytes", "discovery_subdivision_remaining"}
            != set(BatchCounters().to_document())
            or any(
                field in doc["counters"] and type(doc["counters"][field]) is not int
                for field in ("request_body_bytes", "discovery_subdivision_remaining")
            )
        ):
            raise ReviewInputError("invalid batch coverage checkpoint fields")
        return cls(
            ReviewResult.from_dict(doc["result"]),
            doc["call_ceiling"],
            BatchCounters(**doc["counters"]),
            doc["remaining_chunks"],
            doc["expansion_used"],
            doc["deadline_ms"],
            doc["retry_in_window"],
            doc["compact_output"],
        )


@dataclass(frozen=True)
class BatchWindow:
    deadline_ms: int
    now: Callable[[], float]
    max_calls: int
    prior: BatchProgress | None = None
    new_allowance: bool = False
    accounting: BatchAccounting | None = None
    settle: Callable[[BatchAccounting], None] | None = None

    def record_usage(self, tracker: ResourceBudgetTracker, new_calls: int) -> None:
        if self.accounting is not None:
            if self.settle is None:
                raise unverified_accounting()
            self.settle(
                replace(
                    self.accounting,
                    usage=self.accounting.usage.after(tracker, new_calls=new_calls),
                )
            )


class _WindowTracker(ResourceBudgetTracker):
    """Keep the original scope digest while enforcing the smaller live allowance."""

    call_stop: int
    window: BatchWindow

    def remaining_seconds(self) -> float:
        return min(
            super().remaining_seconds(),
            max(0.0, self.window.deadline_ms / 1000 - self.window.now()),
        )

    @property
    def discovery_call_limit(self) -> int:
        return self.call_stop

    def admit_call(self, prompt: str) -> str | None:
        if self.metered_provider_calls >= self.call_stop:
            return "provider_call_limit"
        return super().admit_call(prompt)

    def admit_transport_retry(self, retry_after_seconds: float | None) -> str | None:
        return super().admit_transport_retry(self._retry_delay(retry_after_seconds))

    def sleep_transport_retry(self, retry_after_seconds: float | None) -> None:
        super().sleep_transport_retry(self._retry_delay(retry_after_seconds))

    def _retry_delay(self, retry_after_seconds: float | None) -> float:
        return max(
            retry_after_seconds or 0.0, min(2.0, 0.25 * 2**self.transport_retries)
        )


def new_batch_tracker(
    budget: ResourceBudget, window: BatchWindow
) -> ResourceBudgetTracker:
    tracker = _WindowTracker(budget)
    tracker.window = window
    tracker.call_stop = min(budget.max_provider_calls, window.max_calls)
    if window.accounting is not None:
        if window.deadline_ms != window.accounting.deadline_ms:
            raise unverified_accounting()
        window.accounting.usage.apply(tracker)
    return tracker


def matches_discovery_receipt(
    result: ReviewResult, tracker: ResourceBudgetTracker
) -> bool:
    try:
        validate_execution_receipt(result)
    except ReviewInputError:
        return False
    receipt = result.bounded_work_receipt
    return (
        receipt is not None
        and receipt["execution_identity"] == tracker.execution_identity
        and receipt["provider_calls"] == tracker.provider_calls
    )


def _verified_units(
    result: ReviewResult, request: ReviewRequest
) -> set[tuple[str, str, int]]:
    coverage = result.coverage
    if coverage is None or not coverage.enumeration_complete:
        raise ReviewInputError("missing batch coverage")
    work = request.work_budget
    diff = analyze_diff(
        request.diff,
        limits=request.limits,
        max_bytes=work.max_total_diff_bytes,
        max_lines=work.max_total_diff_lines,
        max_files=work.max_total_files,
        max_hunks=work.max_total_hunks,
    )
    inventory, reviewed = coverage_units(coverage)
    expected = {("file", path, -1) for path in diff.changed_paths}
    for hunk in diff.hunk_records:
        path = hunk.new_path or hunk.old_path
        if path is None:
            raise ReviewInputError("batch hunk has no path")
        expected.add(("hunk", path, hunk.index))
    if (
        set(coverage.enumerated_paths) != set(diff.changed_paths)
        or inventory != expected
    ):
        raise ReviewInputError("batch coverage inventory differs from its dispatch")
    return reviewed


def run_batch_pass(
    service: ReviewService,
    request: ReviewRequest,
    budget: ResourceBudget,
    window: BatchWindow,
) -> tuple[ReviewRun, int, str, BatchProgress | None]:
    """Execute once. Only a verified, accounted result can enter the PR checkpoint."""
    prior = window.prior
    original_limit = min(window.max_calls, request.work_budget.max_provider_calls)
    chunks = {stage.name: request.work_budget.max_chunks for stage in service.stages}
    if prior:
        if (
            prior.call_ceiling != original_limit
            or set(chunks) != set(prior.remaining_chunks)
            or any(
                v > request.work_budget.max_chunks
                for v in prior.remaining_chunks.values()
            )
        ):
            raise BatchProgressError(0)
        if not window.new_allowance:
            chunks.update(prior.remaining_chunks)
    # A lost response reserves its entire byte allowance. Leave room for a
    # bounded transport retry without releasing that unknown reservation.
    possible_transports = min(original_limit, budget.max_retry_attempts + 1)
    response_limit = max(
        1, service.work_budgets.max_total_output_bytes // possible_transports
    )
    tracker = _WindowTracker(
        replace(
            budget,
            max_provider_calls=original_limit,
            max_output_bytes=min(budget.max_output_bytes, response_limit),
        ),
        remaining_discovery_chunks=chunks,
    )
    tracker.window = window
    counters = prior.counters if prior and not window.new_allowance else BatchCounters()
    if prior:
        tracker.discovery_expansion_used = prior.expansion_used
        tracker.discovery_subdivision_remaining = (
            prior.counters.discovery_subdivision_remaining
        )
    for name, count in counters.to_document().items():
        setattr(tracker, name, count)
    if window.accounting is not None:
        if window.deadline_ms != window.accounting.deadline_ms:
            raise BatchProgressError(0)
        window.accounting.usage.apply(tracker)
    elif counters.provider_calls:
        tracker.retain_unattributed_spend()
    if (
        tracker.structural_retries > budget.primary_output_retry_limit
        or tracker.transport_retries > budget.max_retry_attempts
    ):
        raise BatchProgressError(0)
    tracker.call_stop = min(
        original_limit, counters.provider_calls + budget.max_provider_calls
    )
    seconds_left = max(0.0, window.deadline_ms / 1000 - window.now())
    tracker.started -= max(0.0, tracker.budget.timeout_ms / 1000 - seconds_left)
    result_before = prior.result if prior else None
    compact = bool(prior and prior.compact_output)
    from .v6_deferred_decision import decision_deadline_run_kwargs

    try:
        reviewed_before = (
            _verified_units(result_before, request) if result_before else set()
        )
        run = service.run(
            request,
            tracker=tracker,
            prior_partial=result_before,
            compact_summary=compact,
            **decision_deadline_run_kwargs(
                service.run,
                wall_clock_ms=lambda: int(window.now() * 1000),
                outer_deadline_ms=window.deadline_ms,
            ),
        )
    except ReviewInputError as exc:
        raise BatchProgressError(
            tracker.provider_calls - counters.provider_calls
        ) from exc
    finally:
        window.record_usage(tracker, tracker.provider_calls - counters.provider_calls)
    calls = tracker.provider_calls - counters.provider_calls
    result = run.result
    if (
        not 0 <= calls <= budget.max_provider_calls
        or run.outcome.provider_calls != tracker.provider_calls
    ):
        raise BatchProgressError(calls)
    reason = next(
        (code for code in PARTIAL_BATCH_REASONS if code in run.pending_reasons),
        "no-progress" if run.outcome.diagnostic == "no-progress" else "unknown",
    )
    if result is None or result.review_status not in {"partial", "complete"}:
        return run, calls, reason, None
    if not run.analysis_accounted:
        if result.bounded_work_receipt is not None or (
            result_before and result.review_status == "complete"
        ):
            raise BatchProgressError(calls)
        if result.review_status == "partial":
            return run, calls, reason, None
    try:
        reviewed = _verified_units(result, request)
        if prior and calls == 0 and reviewed != reviewed_before:
            raise ReviewInputError(
                "a zero-call continuation cannot extend review coverage"
            )
        if result.bounded_work_receipt is not None and not matches_discovery_receipt(
            result, tracker
        ):
            raise ReviewInputError("batch receipt conflicts with the tracker")
        unchanged_stop = (
            result.review_status == "partial"
            and result.bounded_work_receipt is None
            and run.outcome.diagnostic == "no-progress"
        )
        if result_before and not matches_remaining_coverage(
            result_before, result, expect_progress=not unchanged_stop
        ):
            raise ReviewInputError("batch continuation lost verified work")
        if result.review_status == "complete":
            if (
                not result.coverage
                or not result.coverage.fully_reviewed
                or (prior and reviewed == reviewed_before)
            ):
                raise ReviewInputError("batch completion lacks full coverage")
            return run, calls, reason, None
        if result.coverage is None or result.coverage.fully_reviewed:
            raise ReviewInputError("partial batch has no verifiable remaining diff")
        if 0 in chunks.values() and result.bounded_work_receipt is not None:
            reason = "discovery-chunk-limit"
        retry_compact = reason == "output_budget" and not compact
        return (
            run,
            calls,
            reason,
            BatchProgress(
                result,
                original_limit,
                BatchCounters(
                    provider_calls=tracker.provider_calls,
                    prompt_bytes=tracker.prompt_bytes,
                    request_body_bytes=tracker.request_body_bytes,
                    discovery_subdivision_remaining=tracker.discovery_subdivision_remaining,
                    response_bytes=tracker.response_bytes,
                    transport_retries=tracker.transport_retries,
                    structural_retries=tracker.structural_retries,
                ),
                dict(chunks),
                tracker.discovery_expansion_used,
                window.deadline_ms,
                # At most one changed-size retry without new coverage. Identical
                # failures need a separately funded request.
                calls > 0
                and (reviewed > reviewed_before or retry_compact)
                and 0 not in chunks.values()
                and tracker.provider_calls < original_limit
                and tracker.remaining_seconds() > 0,
                compact or retry_compact,
            ),
        )
    except ReviewInputError as exc:
        raise BatchProgressError(calls) from exc
