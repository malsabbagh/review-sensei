"""Session ledger subpackage module."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, replace
from datetime import datetime
from typing import TYPE_CHECKING, Any, Callable, Mapping, Protocol

from ..convergence import (
    DEFAULT_MAX_FAILED_ATTEMPTS,
    DIAGNOSTIC_ROUND_CEILING,
    MAX_FAILED_ATTEMPTS,
    OPERATOR_REVIEW_MODES,
    ReviewConvergencePolicy,
    RoundAdmissionDecision,
    evaluate_round_admission,
)
from ..coverage import FileCoverage, HunkCoverage
from ..errors import ReviewInputError, ReviewSenseiError
from ..models import ReviewResult, ReviewTransaction
from .record import (
    SessionIdentity,
    SessionRecord,
    failed_attempts_for_head,
    has_irrecoverable_transaction_grant,
    has_unconsumed_irrecoverable_transaction_grant,
    has_unconsumed_successor_grant,
    read_session_baseline,
)
from .serialization import (
    _SHA256,
    LOAD_STATUSES,
    MAX_CONVERGENCE_PROGRESS_ENTRIES,
    MAX_DURABLE_BLOCKER_COUNT,
    MAX_GENERATION,
    MAX_STORED_CONTINUATION_GRANTS,
    RESERVATION_SLOTS,
    _facade,
    _format_datetime,
    _require_bounded_int,
    _reservation_id,
)

if TYPE_CHECKING:
    from ..rescan import AuthorizedRescan


@dataclass(frozen=True)
class SessionLoadResult:
    """Result of a fail-closed ledger load. Missing state is explicit."""

    status: str
    record: SessionRecord | None = None
    detail: str | None = None

    def __post_init__(self) -> None:
        if self.status not in LOAD_STATUSES:
            raise ReviewInputError("session load status is invalid")
        if self.detail is not None and (
            not isinstance(self.detail, str)
            or not self.detail
            or len(self.detail) > 160
            or not self.detail.isprintable()
        ):
            raise ReviewInputError("session load detail is invalid")
        if self.status in {"ok", "migrated"}:
            if not isinstance(self.record, SessionRecord):
                raise ReviewInputError("session load requires a record")
        elif self.record is not None:
            raise ReviewInputError("failed session load cannot include a record")


@dataclass(frozen=True)
class PreparedSessionRound:
    """Reservation plus C1 decision. C5 skips work when ``admit`` is false."""

    record: SessionRecord
    decision: RoundAdmissionDecision
    reservation_id: str | None
    transaction: ReviewTransaction | None = None


class SessionLedger(Protocol):
    """Durable store for one session identity."""

    def load(
        self, identity: SessionIdentity, *, now: datetime | None = None
    ) -> SessionLoadResult: ...

    def initialize(
        self,
        identity: SessionIdentity,
        *,
        now: datetime | None = None,
        expires_at: datetime | str | None = None,
    ) -> SessionRecord: ...

    def replace(
        self,
        identity: SessionIdentity,
        mutate: Callable[[SessionRecord], SessionRecord],
        *,
        now: datetime | None = None,
    ) -> SessionRecord: ...

    def reserve(
        self,
        identity: SessionIdentity,
        *,
        slot: str,
        reservation_id: str,
        expected_generation: int,
        head_sha: str | None = None,
        rescan_request: AuthorizedRescan | None = None,
        now: datetime | None = None,
    ) -> SessionRecord: ...

    def commit(
        self,
        identity: SessionIdentity,
        *,
        reservation_id: str,
        expected_generation: int,
        now: datetime | None = None,
    ) -> SessionRecord: ...

    def abort(
        self,
        identity: SessionIdentity,
        *,
        reservation_id: str,
        expected_generation: int,
        now: datetime | None = None,
    ) -> SessionRecord: ...

    def reenroll(
        self,
        identity: SessionIdentity,
        *,
        now: datetime | None = None,
    ) -> SessionRecord:
        """Recover an expired or witness-only session so a new one can enroll."""
        ...


def _expected_after_slot(record: SessionRecord, slot: str) -> tuple[int, int, int]:
    """Return the full counter snapshot used to verify a committed replay."""

    written = _facade()._apply_slot(record, slot)
    return (
        written.get("completed_initial_reviews", record.completed_initial_reviews),
        written.get(
            "completed_verification_rounds", record.completed_verification_rounds
        ),
        written.get("failed_attempts", record.failed_attempts),
    )


def _apply_slot(record: SessionRecord, slot: str) -> dict[str, int]:
    """Return the bounded counter value written by the reserved slot."""

    if slot == "initial":
        return {
            "completed_initial_reviews": min(
                record.completed_initial_reviews + 1, DIAGNOSTIC_ROUND_CEILING
            )
        }
    if slot == "verification":
        return {
            "completed_verification_rounds": min(
                record.completed_verification_rounds + 1, DIAGNOSTIC_ROUND_CEILING
            )
        }
    if slot == "failed-attempt":
        # The stored count is also the maximum configurable per-head retry
        # budget, so further failure cleanups remain valid at the bound.
        return {"failed_attempts": min(record.failed_attempts + 1, MAX_FAILED_ATTEMPTS)}
    raise ReviewInputError("reserved_slot is invalid")


def _next_generation(record: SessionRecord) -> int:
    if record.generation >= MAX_GENERATION:
        raise ReviewInputError("session generation is exhausted")
    return record.generation + 1


def next_session_generation(record: SessionRecord) -> int:
    """Return the generation the next checkpoint will advance this record to.

    Callers that build a baseline envelope for a checkpoint need this value
    before the session layer verifies it. Recomputing ``generation + 1`` at the
    call site would duplicate an invariant this module owns, so the caller asks
    for it here instead.
    """

    return _next_generation(record)


def _failed_attempt_scope(
    record: SessionRecord, head_sha: str | None
) -> dict[str, Any]:
    """Return the failed-attempt bookkeeping a reservation for this head owes.

    The retry budget belongs to the head that burned it.  A changed head
    starts a fresh per-invocation budget instead of inheriting another head's
    failures, and a record written before per-head scoping carries no head at
    all, so an upgrade never keeps an obsolete cumulative count.
    """

    if head_sha is None or record.failed_attempts_head_sha == head_sha:
        return {}
    return {"failed_attempts": 0, "failed_attempts_head_sha": head_sha}


def mutate_reserved(
    record: SessionRecord,
    *,
    slot: str,
    reservation_id: str,
    expected_generation: int,
    head_sha: str | None = None,
    policy_digest: str | None = None,
    rescan_request: AuthorizedRescan | None = None,
    now: datetime | None = None,
) -> SessionRecord:
    if record.last_committed_reservation_id == reservation_id:
        # A committed id is an idempotency key for the same logical attempt;
        # callers must not reuse it for a different reservation slot.
        return record
    if record.generation != expected_generation:
        raise ReviewInputError("session generation conflict")
    if record.reservation_id == reservation_id and record.reserved_slot == slot:
        return record
    if record.reservation_id is not None:
        raise ReviewInputError("session reservation is already held")
    if rescan_request is not None:
        from ..rescan import AuthorizedRescan, consume_rescan_request

        if not isinstance(rescan_request, AuthorizedRescan):
            raise ReviewInputError("explicit rescan authority is invalid")
        record = consume_rescan_request(record, rescan_request, reservation_id)
    if record.transaction is not None:
        # A completed transaction is historical metadata.  A new admitted
        # head gets a fresh transaction; an active analysis cannot be silently
        # replaced by a competing reservation.
        if record.transaction.phase == "analysis":
            raise ReviewInputError("session analysis transaction is already active")
        record = record.evolve(transaction=None, now=now)
    if slot not in RESERVATION_SLOTS:
        raise ReviewInputError("reserved_slot is invalid")
    _reservation_id(reservation_id, label="reservation_id")
    next_generation = _next_generation(record)
    updated_grants = record.continuation_grants
    next_last_committed: str | None = record.last_committed_reservation_id
    target_head = head_sha or record.failed_attempts_head_sha
    active_successor = has_unconsumed_successor_grant(
        record, target_head, policy_digest=policy_digest
    )
    if active_successor is not None:
        grants_list = [dict(item) for item in record.continuation_grants]
        for idx in range(len(grants_list) - 1, -1, -1):
            item = grants_list[idx]
            if (
                item.get("command_id") == active_successor.get("command_id")
                and item.get("consumed_reservation_id") is None
            ):
                grants_list[idx] = {
                    **item,
                    "consumed_reservation_id": reservation_id,
                    "consumed_generation": next_generation,
                }
                updated_grants = tuple(grants_list)
                break
    elif (
        active_irrecoverable := has_unconsumed_irrecoverable_transaction_grant(
            record, target_head, policy_digest=policy_digest
        )
    ) is not None:
        retired_res = active_irrecoverable.get("consumed_reservation_id")
        if isinstance(retired_res, str) and retired_res:
            next_last_committed = hashlib.sha256(
                f"{retired_res}|irrecoverable-consumed".encode("utf-8")
            ).hexdigest()
    return record.evolve(
        now=now,
        generation=next_generation,
        reservation_id=reservation_id,
        reserved_slot=slot,
        continuation_grants=updated_grants,
        last_committed_reservation_id=next_last_committed,
        **_failed_attempt_scope(record, head_sha),
    )


def mutate_commit(
    record: SessionRecord,
    *,
    reservation_id: str,
    expected_generation: int,
    now: datetime | None = None,
) -> SessionRecord:
    if record.transaction is not None:
        raise ReviewInputError(
            "transaction reservations require an analysis checkpoint"
        )
    if (
        record.last_committed_reservation_id == reservation_id
        and record.reservation_id is None
    ):
        return record
    if record.generation != expected_generation:
        raise ReviewInputError("session generation conflict")
    if record.reservation_id != reservation_id or record.reserved_slot is None:
        raise ReviewInputError("session reservation does not match")
    increments = _facade()._apply_slot(record, record.reserved_slot)
    allowed_increments = {
        "completed_initial_reviews",
        "completed_verification_rounds",
        "failed_attempts",
    }
    unexpected_increments = set(increments) - allowed_increments
    if unexpected_increments:
        raise ReviewInputError("session counter increment is unsupported")
    return record.evolve(
        now=now,
        generation=_next_generation(record),
        reservation_id=None,
        reserved_slot=None,
        transaction=None,
        last_committed_reservation_id=reservation_id,
        completed_initial_reviews=increments.get("completed_initial_reviews"),
        completed_verification_rounds=increments.get("completed_verification_rounds"),
        failed_attempts=increments.get("failed_attempts"),
    )


def mutate_abort(
    record: SessionRecord,
    *,
    reservation_id: str,
    expected_generation: int,
    now: datetime | None = None,
) -> SessionRecord:
    """Release a reservation with CAS.

    An already-absent reservation is a no-op because there is no hold left to
    release. A live reservation owned by another id remains a conflict.
    """

    if (
        record.reservation_id is None
        and record.last_committed_reservation_id != reservation_id
    ):
        return record
    if (
        record.last_committed_reservation_id == reservation_id
        and record.reservation_id is None
    ):
        return record
    if record.generation != expected_generation:
        raise ReviewInputError("session generation conflict")
    if record.reservation_id != reservation_id:
        raise ReviewInputError("session reservation does not match")
    return record.evolve(
        now=now,
        generation=_next_generation(record),
        reservation_id=None,
        reserved_slot=None,
        transaction=None,
    )


def prepare_session_round(
    ledger: SessionLedger,
    identity: SessionIdentity,
    policy: ReviewConvergencePolicy,
    *,
    reservation_id: str,
    now: datetime | None = None,
    head_sha: str | None = None,
    rescan_request: AuthorizedRescan | None = None,
    **state_flags: bool,
) -> PreparedSessionRound:
    """Reserve a counted slot when C1 would admit the round.

    Any in-flight reservation pauses this job, including a retry carrying the
    same reservation id. The same ``reservation_id`` after commit is a
    same-head duplicate. Unadmitted operator rounds are not reserved so C5 can
    refuse inference and publication without consuming the budget.
    """

    if not isinstance(policy, ReviewConvergencePolicy):
        raise ReviewInputError("review convergence policy is invalid")
    retired = sorted({"continuation_rounds"} & set(state_flags))
    if retired:
        raise ReviewInputError(
            "round count continuation is no longer supported: " + ", ".join(retired)
        )
    loaded = ledger.load(identity, now=now)
    if loaded.status == "missing":
        record = ledger.initialize(identity, now=now)
    elif loaded.status == "expired":
        # An expired budget stays authoritative instead of being silently
        # reinitialized. Name the operator recovery step so hosted and CLI
        # runs surface an actionable message rather than an internal error.
        raise ReviewInputError(
            "session ledger load failed: expired; authenticated recovery is "
            "required: re-enroll the session or explicitly replace the "
            "expired session marker"
        )
    elif loaded.status in {"ok", "migrated"} and loaded.record is not None:
        record = loaded.record
    else:
        raise ReviewInputError(f"session ledger load failed: {loaded.status}")
    from ..rescan import (
        AuthorizedRescan,
        ordinary_rescan_duplicate,
        replayed_rescan,
        rescan_publication_recovery,
        rescan_reservation,
    )

    current_policy_digest = policy.digest()
    if isinstance(rescan_request, AuthorizedRescan):
        rescan_request = replace(rescan_request, ordinary_reservation=reservation_id)
    if rescan_request is not None:
        reservation_id = rescan_reservation(record, rescan_request, head_sha)
    elif (
        head_sha is not None
        and (
            irrecoverable_grant := has_irrecoverable_transaction_grant(
                record, head_sha, policy_digest=current_policy_digest
            )
        )
        is not None
    ):
        reservation_id = hashlib.sha256(
            f"{reservation_id}|{irrecoverable_grant['command_id']}:{irrecoverable_grant['consumed_generation']}".encode(
                "utf-8"
            )
        ).hexdigest()
    elif (
        successor_grant := has_unconsumed_successor_grant(
            record,
            head_sha or record.failed_attempts_head_sha,
            policy_digest=current_policy_digest,
        )
    ) is not None:
        reservation_id = hashlib.sha256(
            f"{reservation_id}|{successor_grant['command_id']}".encode("utf-8")
        ).hexdigest()
    flags = dict(state_flags)
    if (
        (
            isinstance(rescan_request, AuthorizedRescan)
            and replayed_rescan(record, rescan_request)
        )
        or ordinary_rescan_duplicate(record, reservation_id, head_sha)
        or rescan_publication_recovery(record, head_sha)
    ):
        flags.setdefault("same_head_duplicate", True)
    if record.operator_paused:
        flags.setdefault("paused", True)
    held = record.reservation_id
    if held is not None and not record.operator_paused:
        # Admission self-heal (ADR 0079): a leaked reservation from a lost
        # runner must not block this review until expiry when the owner
        # run provably completed. A maintainer pause is checked first and
        # is never cleared here. Any recovery failure keeps today's
        # blocked behavior exactly.
        recover = getattr(ledger, "recover_abandoned_analysis", None)
        if callable(recover):
            try:
                recovered = recover(identity, now=now)
            except (ReviewSenseiError, OSError):
                recovered = None
            if (
                recovered is not None
                and recovered.reservation_id is None
                and recovered.repository == identity.repository
                and recovered.pull_request == identity.pull_request
                and recovered.repository_id == identity.repository_id
            ):
                record = recovered
                held = None
    if held is not None:
        flags.setdefault("paused", True)
    elif record.last_committed_reservation_id == reservation_id and held is None:
        flags.setdefault("same_head_duplicate", True)
    decision = evaluate_round_admission(
        record.to_round_state(
            head_sha=head_sha,
            policy_digest=current_policy_digest,
            **flags,
        ),
        policy,
    )
    if (
        policy.mode not in OPERATOR_REVIEW_MODES
        or not decision.admit
        or not decision.count_as_completed_round
    ):
        return PreparedSessionRound(
            record=record, decision=decision, reservation_id=None
        )
    if decision.round_kind not in RESERVATION_SLOTS:
        raise ReviewInputError("admitted round kind cannot be reserved")
    # Reservation ids are deterministic for a repository, PR head, and slot.
    # Once that exact attempt committed, a retry is an idempotent no-op rather
    # than a second reservation that would alias last_committed_reservation_id.
    if (
        record.reservation_id is None
        and record.last_committed_reservation_id == reservation_id
    ):
        return PreparedSessionRound(
            record=record, decision=decision, reservation_id=None
        )
    reserved = ledger.reserve(
        identity,
        slot=decision.round_kind,
        reservation_id=reservation_id,
        expected_generation=record.generation,
        head_sha=head_sha,
        rescan_request=rescan_request,
        now=now,
    )
    return PreparedSessionRound(
        record=reserved, decision=decision, reservation_id=reservation_id
    )


def prepare_review_transaction(
    ledger: SessionLedger,
    identity: SessionIdentity,
    policy: ReviewConvergencePolicy,
    *,
    reservation_id: str,
    base_sha: str,
    head_sha: str,
    configuration_digest: str,
    evidence_digest: str,
    now: datetime | None = None,
    rescan_request: AuthorizedRescan | None = None,
    **state_flags: bool,
) -> PreparedSessionRound:
    """Reserve and bind one logical analysis transaction before inference."""

    for label, value in (
        ("base_sha", base_sha),
        ("head_sha", head_sha),
    ):
        if (
            not isinstance(value, str)
            or len(value) != 40
            or not re.fullmatch(r"[a-f0-9]{40}", value)
        ):
            raise ReviewInputError(f"review transaction {label} is invalid")
    if not re.fullmatch(r"[a-f0-9]{64}", configuration_digest):
        raise ReviewInputError("review transaction configuration digest is invalid")
    if not re.fullmatch(r"[a-f0-9]{64}", evidence_digest):
        raise ReviewInputError("review transaction evidence digest is invalid")
    if not isinstance(policy, ReviewConvergencePolicy):
        raise ReviewInputError("review convergence policy is invalid")
    from .. import reservation_transaction_fusion
    from ..source_registry import require_module_seal

    require_module_seal(reservation_transaction_fusion)
    prepared, fused = reservation_transaction_fusion.reserve_transaction(
        ledger,
        identity,
        policy,
        binding={
            "base_sha": base_sha,
            "head_sha": head_sha,
            "policy_digest": policy.digest(),
            "configuration_digest": configuration_digest,
            "evidence_digest": evidence_digest,
        },
        reservation_id=reservation_id,
        now=now,
        head_sha=head_sha,
        rescan_request=rescan_request,
        **state_flags,
    )
    if prepared.reservation_id is None:
        return prepared
    transaction = ReviewTransaction.create(
        repository=identity.repository,
        pull_request=identity.pull_request,
        base_sha=base_sha,
        head_sha=head_sha,
        policy_digest=policy.digest(),
        configuration_digest=configuration_digest,
        evidence_digest=evidence_digest,
        reservation_id=prepared.reservation_id,
        generation=prepared.record.generation,
    )

    if fused:
        if prepared.record.transaction != transaction:
            raise ReviewInputError("atomic reservation transaction changed")
        return PreparedSessionRound(
            record=prepared.record,
            decision=prepared.decision,
            reservation_id=prepared.reservation_id,
            transaction=transaction,
        )

    def attach(record: SessionRecord) -> SessionRecord:
        if record.generation != prepared.record.generation:
            raise ReviewInputError("session generation conflict")
        if record.reservation_id != prepared.reservation_id:
            raise ReviewInputError("session reservation does not match")
        if record.transaction is not None:
            if record.transaction.transaction_id == transaction.transaction_id:
                return record
            raise ReviewInputError("session already has a different transaction")
        return record.evolve(transaction=transaction, now=now)

    attached = ledger.replace(identity, attach, now=now)
    return PreparedSessionRound(
        record=attached,
        decision=prepared.decision,
        reservation_id=prepared.reservation_id,
        transaction=transaction,
    )


def _checkpoint_transaction_record(
    record: SessionRecord,
    transaction: ReviewTransaction,
    result_digest: str,
    *,
    baseline: object | None = None,
    review_complete: bool = True,
    progress: Mapping[str, object] | None = None,
    now: datetime | None = None,
    partition_writer: Callable[[dict[str, object], int, int], dict[str, object]]
    | None = None,
) -> SessionRecord:
    if (
        record.transaction is None
        or record.transaction.transaction_id != transaction.transaction_id
    ):
        raise ReviewInputError("session transaction does not match")
    if record.transaction.phase in {
        "publication_pending",
        "publication_failed",
        "publication_succeeded",
        "publication_suppressed",
    }:
        if record.transaction.result_sha256 != result_digest:
            raise ReviewInputError("session transaction result digest does not match")
        return record
    if record.transaction.phase != "analysis":
        raise ReviewInputError("session transaction is not checkpointable")
    if not record.transaction.logical_identity_matches(transaction):
        raise ReviewInputError("session transaction identity does not match")
    if record.generation != transaction.generation:
        raise ReviewInputError("session generation conflict")
    if (
        record.reservation_id != transaction.reservation_id
        or record.reserved_slot
        not in {
            "initial",
            "verification",
        }
    ):
        raise ReviewInputError("session analysis reservation does not match")
    # Retained partial findings are publishable, but cannot complete a round
    # or replace its last complete baseline. Charge their bounded incomplete
    # attempt once, at the checkpoint, rather than again on publication retry.
    increments = (
        {}
        if not review_complete and progress is not None
        else _facade()._apply_slot(
            record, record.reserved_slot if review_complete else "failed-attempt"
        )
    )
    rescan_state = record.rescan_state
    if progress is not None:
        if review_complete or rescan_state is None:
            raise ReviewInputError("productive checkpoint has no remaining authority")
        rescan_state = json.loads(json.dumps(rescan_state))
        receipt = next(
            (
                item
                for item in rescan_state["receipts"]
                if item["reservation"] == transaction.reservation_id
            ),
            None,
        )
        if (
            receipt is None
            or receipt.get("mode") != "remaining"
            or progress.get("child_digest") != result_digest
            or progress.get("parent_digest") != receipt["source"]["result_sha256"]
        ):
            raise ReviewInputError("productive checkpoint authority differs")
        receipt["progress"] = dict(progress)
    next_generation = _next_generation(record)
    convergence_history: Mapping[str, object] | None = record.convergence_history
    if not review_complete and baseline is not None:
        raise ReviewInputError("a partial review cannot checkpoint a baseline")
    if baseline is not None:
        from ..baseline import ReviewBaseline, baseline_history_document

        if not isinstance(baseline, ReviewBaseline) or not baseline.complete:
            raise ReviewInputError("only a complete baseline can be checkpointed")
        if (
            baseline.cache_key.repository != transaction.repository
            or baseline.cache_key.pull_request != transaction.pull_request
            or baseline.cache_key.base_sha != transaction.base_sha
            or baseline.cache_key.head_sha != transaction.head_sha
            or baseline.policy_digest != transaction.policy_digest
            or baseline.generation != next_generation
        ):
            raise ReviewInputError("baseline does not match the review transaction")
        prior_progress: list[object] = []
        if isinstance(convergence_history, Mapping):
            stored_progress = convergence_history.get("progress")
            if isinstance(stored_progress, list):
                # A checkpoint writes a markerless lifecycle placeholder for
                # the transaction that is about to be admitted.  Keep the
                # comparable blocker-bearing entries, rather than letting
                # that placeholder evict the immediately preceding F3
                # evidence from the bounded window.
                comparable_progress: list[object] = [
                    item
                    for item in stored_progress
                    if isinstance(item, Mapping)
                    and item.get("event") == "completed"
                    and "blocker_set_sha256" in item
                    and "blocker_count" in item
                ]
                prior_progress = comparable_progress[
                    -(MAX_CONVERGENCE_PROGRESS_ENTRIES - 1) :
                ]
        convergence_history = {
            "state": "completed",
            "baseline": baseline_history_document(
                baseline,
                max_bytes=_facade().checkpoint_baseline_capacity(record),
                require_complete=True,
                partition_writer=partition_writer,
            ),
            "progress": [
                *prior_progress,
                {"event": "completed", "generation": next_generation},
            ],
            # Bind the checkpoint to the integrity-protected ledger state it
            # advances.  It is not a self-reference to the newly computed
            # record digest.
            "provenance": {"ledger_digest": record.record_sha256},
        }
    pending = replace(
        transaction.with_result(result_digest),
        generation=next_generation,
    )
    return record.evolve(
        now=now,
        generation=next_generation,
        reservation_id=None,
        reserved_slot=None,
        last_committed_reservation_id=transaction.reservation_id,
        completed_initial_reviews=increments.get("completed_initial_reviews"),
        completed_verification_rounds=increments.get("completed_verification_rounds"),
        failed_attempts=increments.get("failed_attempts"),
        transaction=pending,
        convergence_history=convergence_history,
        rescan_state=rescan_state,
    )


def review_analysis_checkpoint_eligible(result: ReviewResult) -> bool:
    """Admit complete compatibility or explicitly covered validated partial work.

    Failed chunks may carry ``partially-reviewed`` without validated output;
    those entries alone cannot justify a checkpoint. Missing coverage and
    unknown enumeration also fail closed. Partial evidence never becomes a
    complete convergence baseline.
    """

    if result.review_status == "complete":
        return result.coverage is None or result.coverage.fully_reviewed
    coverage = result.coverage
    if (
        result.review_status != "partial"
        or coverage is None
        or not coverage.enumeration_complete
    ):
        return False
    entries: tuple[FileCoverage | HunkCoverage, ...] = (
        *coverage.files,
        *coverage.hunks,
    )
    return any(
        entry.outcome == "reviewed"
        or (
            entry.outcome == "partially-reviewed"
            and entry.reason == "cross-file-relationship"
        )
        for entry in entries
    )


def checkpoint_review_analysis(
    ledger: SessionLedger,
    identity: SessionIdentity,
    prepared: PreparedSessionRound,
    result: ReviewResult,
    *,
    baseline: object | None = None,
    now: datetime | None = None,
    retain_result: Callable[[ReviewResult], None] | None = None,
) -> ReviewResult:
    """Durably commit validated analysis once and return its bound artifact."""

    if not isinstance(result, ReviewResult):
        raise ReviewInputError("review analysis result is invalid")
    if not review_analysis_checkpoint_eligible(result):
        raise ReviewInputError("review has no checkpointable validated coverage")
    if result.review_status != "complete" and baseline is not None:
        raise ReviewInputError("a partial review cannot checkpoint a baseline")
    transaction = prepared.transaction
    if transaction is None or prepared.reservation_id != transaction.reservation_id:
        raise ReviewInputError("prepared review transaction is invalid")
    result_digest = result.content_digest()
    if result.transaction is not None and (
        not result.transaction.logical_identity_matches(transaction)
        or result.transaction.result_sha256 not in {None, result_digest}
    ):
        raise ReviewInputError("review result transaction does not match")

    if retain_result is None:
        hook = getattr(ledger, "retain_checkpoint_result", None)
        if callable(hook):
            retain_result = hook
    if retain_result is not None:
        pending_preview = replace(
            transaction.with_result(result_digest),
            generation=transaction.generation + 1,
        )
        retain_result(replace(result, transaction=pending_preview))

    from ..remaining_progress import checkpoint_remaining_progress

    updated = ledger.replace(
        identity,
        lambda record: _checkpoint_transaction_record(
            record,
            transaction,
            result_digest,
            baseline=baseline,
            review_complete=result.review_status == "complete"
            and not any(
                item.state == "uncertain" for item in result.finding_lifecycles
            ),
            progress=checkpoint_remaining_progress(ledger, identity, record, result),
            now=now,
            partition_writer=(
                lambda document, count, allowance: getattr(ledger, "stage_evidence")(
                    identity,
                    binding={
                        "repository": transaction.repository,
                        "repository_id": identity.repository_id,
                        "pull_request": transaction.pull_request,
                        "base_sha": transaction.base_sha,
                        "head_sha": transaction.head_sha,
                        "policy_digest": transaction.policy_digest,
                        "configuration_digest": transaction.configuration_digest,
                        "generation": record.generation + 1,
                        "producer": getattr(ledger, "evidence_producer")(),
                        "purpose": "baseline",
                        "schema_version": "1.0",
                    },
                    document=document,
                    item_count=count,
                    max_manifest_bytes=allowance,
                )
            )
            if getattr(ledger, "enable_partition_writes", False)
            else None,
        ),
        now=now,
    )
    bound = updated.transaction
    if bound is None:
        raise ReviewInputError("session checkpoint did not persist a transaction")
    return replace(result, transaction=bound)


def load_review_transaction_for_publication(
    ledger: SessionLedger,
    identity: SessionIdentity,
    result: ReviewResult,
    *,
    base_sha: str,
    head_sha: str,
    policy_digest: str,
    configuration_digest: str,
    evidence_digest: str,
    baseline: object | None = None,
    now: datetime | None = None,
    commit_analysis: bool = True,
    loaded: SessionLoadResult | None = None,
) -> SessionRecord:
    """Validate a result against durable state, recovering a crash checkpoint.

    A retry may carry the transaction generation captured before publication
    advanced the durable phase.  The durable result digest and identity are
    authoritative in that case: publication rebinds the result to the current
    record, and the application short-circuits a terminal success as
    ``already_published``.  Possession of that older result artifact is not
    standalone authorization: the caller must still reach the identity-bound
    ledger selected for publication and pass the expected policy, configuration,
    evidence, head/base, and result-digest checks. The analysis-phase recovery
    path still requires an exact durable generation and reservation owner.
    """

    if result.transaction is None:
        raise ReviewInputError(
            "publication requires an identity-bound review transaction"
        )
    if result.provider_completion == "unqualified":
        raise ReviewInputError("publication requires qualified provider completion")
    if not review_analysis_checkpoint_eligible(result):
        raise ReviewInputError("publication requires checkpointable validated coverage")
    transaction = result.transaction
    if not transaction.identity_matches(
        repository=identity.repository,
        pull_request=identity.pull_request,
        base_sha=base_sha,
        head_sha=head_sha,
        policy_digest=policy_digest,
        configuration_digest=configuration_digest,
        evidence_digest=evidence_digest,
    ):
        raise ReviewInputError(
            "review transaction identity or trusted context mismatches"
        )
    result_digest = result.content_digest()
    if transaction.result_sha256 not in {None, result_digest}:
        raise ReviewInputError("review result digest does not match transaction")
    if loaded is None:
        loaded = ledger.load(identity, now=now)
    if loaded.status not in {"ok", "migrated"} or loaded.record is None:
        raise ReviewInputError(f"session ledger load failed: {loaded.status}")
    record = loaded.record
    if (
        record.transaction is None
        or record.transaction.transaction_id != transaction.transaction_id
    ):
        raise ReviewInputError("durable transaction does not match result")
    if not record.transaction.logical_identity_matches(transaction):
        raise ReviewInputError("durable transaction identity does not match result")
    retained_preview = (
        record.transaction.phase == "analysis"
        and transaction.phase == "publication_pending"
        and transaction.generation == record.transaction.generation + 1
        and transaction.result_sha256 == result_digest
    )
    if transaction.generation > record.transaction.generation and not retained_preview:
        raise ReviewInputError("review transaction generation is stale")
    if record.transaction.phase == "analysis":
        if (
            transaction.generation != record.transaction.generation
            and not retained_preview
        ) or record.reservation_id != transaction.reservation_id:
            raise ReviewInputError("review transaction generation does not match")
        if not commit_analysis:
            return record
        from ..remaining_progress import checkpoint_remaining_progress

        analysis_transaction = record.transaction
        return ledger.replace(
            identity,
            lambda current: _checkpoint_transaction_record(
                current,
                analysis_transaction,
                result_digest,
                baseline=baseline,
                review_complete=result.review_status == "complete"
                and not any(
                    item.state == "uncertain" for item in result.finding_lifecycles
                ),
                progress=checkpoint_remaining_progress(
                    ledger, identity, current, result
                ),
                now=now,
            ),
            now=now,
        )
    if record.transaction.result_sha256 != result_digest:
        raise ReviewInputError("durable result digest does not match")
    return record


def transition_irrecoverable_transaction(
    ledger: SessionLedger,
    identity: SessionIdentity,
    *,
    actor: str,
    head_sha: str | None = None,
    policy_digest: str | None = None,
    command_id: str | None = None,
    now: datetime | None = None,
) -> tuple[SessionRecord, bool]:
    """Retire an irrecoverable committed transaction and authorize one successor."""

    if not isinstance(actor, str) or not actor.strip():
        raise ReviewInputError("irrecoverable transaction transition requires an actor")
    effective_now = _facade()._aware_now(now)
    applied = False

    def mutate(record: SessionRecord) -> SessionRecord:
        nonlocal applied
        tx = record.transaction
        if tx is None:
            existing = has_unconsumed_irrecoverable_transaction_grant(
                record,
                head_sha or record.failed_attempts_head_sha,
                policy_digest=policy_digest,
            )
            if existing is not None:
                return record
            raise ReviewInputError(
                "session has no committed transaction awaiting publication recovery"
            )
        if tx.phase not in {"publication_pending", "publication_failed"}:
            raise ReviewInputError(
                f"transaction in phase {tx.phase!r} is not eligible for irrecoverable transition"
            )
        if head_sha is not None and tx.head_sha != head_sha:
            raise ReviewInputError(
                "irrecoverable transaction head does not match current head"
            )
        effective_policy_digest = policy_digest or tx.policy_digest
        next_generation = _next_generation(record)
        base_failed = (
            0
            if record.failed_attempts_head_sha not in {None, tx.head_sha}
            else record.failed_attempts
        )
        next_failed = min(base_failed + 1, MAX_FAILED_ATTEMPTS)
        grant_cmd_id = f"irrecoverable-tx:{tx.transaction_id[:32]}"
        if command_id:
            grant_cmd_id = (
                f"irrecoverable-tx:{command_id[:20]}:{tx.transaction_id[:24]}"[:64]
            )
        grant_entry: dict[str, object] = {
            "command_id": grant_cmd_id,
            "actor": actor.strip(),
            "head_sha": tx.head_sha,
            "policy_digest": effective_policy_digest,
            "issued_at": _format_datetime(effective_now),
            "expires_at": record.expires_at,
            "consumed_reservation_id": tx.reservation_id,
            "consumed_generation": next_generation,
        }
        prior_grants = list(
            record.continuation_grants[-(MAX_STORED_CONTINUATION_GRANTS - 1) :]
        )
        prior_grants.append(grant_entry)
        retired_marker = hashlib.sha256(
            f"{tx.reservation_id}|irrecoverable-retired".encode("utf-8")
        ).hexdigest()
        applied = True
        return record.evolve(
            now=effective_now,
            generation=next_generation,
            reservation_id=None,
            reserved_slot=None,
            reservation_owner=None,
            last_committed_reservation_id=retired_marker,
            failed_attempts=next_failed,
            failed_attempts_head_sha=tx.head_sha,
            transaction=None,
            operator_paused=False,
            continuation_grants=tuple(prior_grants),
        )

    updated = ledger.replace(identity, mutate, now=effective_now)
    return updated, applied


def grant_successor_continuation(
    ledger: SessionLedger,
    identity: SessionIdentity,
    *,
    actor: str,
    actor_role: str | None = None,
    head_sha: str | None = None,
    policy_digest: str | None = None,
    command_id: str | None = None,
    expected_generation: int | None = None,
    now: datetime | None = None,
) -> tuple[SessionRecord, bool]:
    """Issue an explicit, bounded, idempotent successor continuation grant."""

    if not isinstance(actor, str) or not actor.strip():
        raise ReviewInputError("successor continuation grant requires an actor")
    if actor_role not in {"maintain", "admin", "OWNER", "MEMBER"}:
        raise ReviewInputError(
            "successor continuation grant requires maintain or admin permission"
        )
    effective_now = _facade()._aware_now(now)
    applied = False

    def mutate(record: SessionRecord) -> SessionRecord:
        nonlocal applied
        if record.reservation_id is not None:
            raise ReviewInputError(
                "cannot grant successor continuation while a session reservation is held"
            )
        if record.transaction is not None and record.transaction.phase in {
            "analysis",
            "publication_pending",
            "publication_failed",
        }:
            raise ReviewInputError(
                f"cannot grant successor continuation while transaction is in phase {record.transaction.phase!r}"
            )
        target_head = (
            head_sha
            or record.failed_attempts_head_sha
            or (record.transaction.head_sha if record.transaction is not None else None)
        )
        if not isinstance(target_head, str) or not re.fullmatch(
            r"[a-f0-9]{40}", target_head
        ):
            raise ReviewInputError(
                "successor continuation grant requires a valid 40-char hex head SHA"
            )
        if (
            record.failed_attempts_head_sha is not None
            and record.failed_attempts_head_sha != target_head
        ):
            raise ReviewInputError(
                "successor continuation grant head does not match failed-attempt head"
            )
        effective_policy_digest = (
            policy_digest
            or (
                record.transaction.policy_digest
                if record.transaction is not None
                else None
            )
            or ReviewConvergencePolicy().digest()
        )
        if not isinstance(effective_policy_digest, str) or not re.fullmatch(
            r"[a-f0-9]{64}", effective_policy_digest
        ):
            raise ReviewInputError(
                "successor continuation grant requires a valid 64-char hex policy digest"
            )
        existing = has_unconsumed_successor_grant(
            record, target_head, policy_digest=effective_policy_digest
        )
        if existing is not None:
            if expected_generation is not None:
                existing_cmd = str(existing.get("command_id", ""))
                if (
                    record.generation != expected_generation
                    and not existing_cmd.startswith(f"successor:{expected_generation}:")
                ):
                    raise ReviewInputError(
                        "successor continuation grant generation does not match"
                    )
            if record.operator_paused:
                applied = True
                return record.evolve(
                    now=effective_now,
                    generation=_next_generation(record),
                    operator_paused=False,
                )
            return record

        if expected_generation is not None and record.generation != expected_generation:
            raise ReviewInputError(
                "successor continuation grant generation does not match"
            )
        current_failed = failed_attempts_for_head(record, target_head)
        if current_failed < DEFAULT_MAX_FAILED_ATTEMPTS:
            raise ReviewInputError(
                "failed-attempt allowance is not exhausted; successor grant is not needed"
            )
        if current_failed >= MAX_FAILED_ATTEMPTS:
            raise ReviewInputError(
                "hard failed-attempt ceiling is reached; push a new head to continue"
            )
        raw_token = (command_id or target_head[:16]).strip()
        safe_token = re.sub(r"[^A-Za-z0-9._:-]+", "-", raw_token).strip("-") or "grant"
        grant_cmd_id = f"successor:{record.generation}:{safe_token}"[:128]
        grant_entry: dict[str, object] = {
            "command_id": grant_cmd_id,
            "actor": actor.strip(),
            "head_sha": target_head,
            "policy_digest": effective_policy_digest,
            "issued_at": _format_datetime(effective_now),
            "expires_at": record.expires_at,
            "consumed_reservation_id": None,
            "consumed_generation": None,
        }
        prior_grants = list(
            record.continuation_grants[-(MAX_STORED_CONTINUATION_GRANTS - 1) :]
        )
        prior_grants.append(grant_entry)
        applied = True
        return record.evolve(
            now=effective_now,
            generation=_next_generation(record),
            operator_paused=False,
            continuation_grants=tuple(prior_grants),
        )

    updated = ledger.replace(identity, mutate, now=effective_now)
    return updated, applied


def _publication_state_mutation(
    transaction: ReviewTransaction,
    *,
    published: bool,
    now: datetime | None = None,
) -> Callable[[SessionRecord], SessionRecord]:
    """Advance publication state without charging the failed-attempt budget.

    Publication failures remain retryable.  The failed-attempt counter is
    reserved for inference or reservation failures, so a retry of a
    ``publication_failed`` transaction does not consume another analysis
    attempt.
    """

    if not isinstance(transaction, ReviewTransaction):
        raise ReviewInputError("review transaction is invalid")
    target = "publication_succeeded" if published else "publication_failed"

    def mutate(record: SessionRecord) -> SessionRecord:
        current = record.transaction
        if current is None or current.transaction_id != transaction.transaction_id:
            raise ReviewInputError("durable transaction does not match")
        if not current.logical_identity_matches(transaction):
            raise ReviewInputError("publication transaction identity does not match")
        # ``current`` is the durable ReviewTransaction, not the enclosing
        # SessionRecord. Older bound result artifacts are allowed to replay;
        # only a caller that claims a generation newer than the durable
        # transaction is stale. The marker-generation check below refers to
        # this same transaction generation and is skipped for an owned
        # terminal replay.
        if transaction.generation > current.generation:
            raise ReviewInputError("publication transaction generation is stale")
        # A durable success is terminal for the publication side of the
        # transaction. A later timeout or duplicate failure observation must
        # not downgrade it or raise while the caller is retrying at-least-once
        # delivery.
        if current.phase in {"publication_succeeded", "publication_suppressed"}:
            return record
        if current.phase == "publication_failed" and not published:
            return record
        if current.phase not in {"publication_pending", "publication_failed"}:
            raise ReviewInputError("publication phase transition is invalid")
        if (
            transaction.result_sha256 is None
            or current.result_sha256 != transaction.result_sha256
        ):
            raise ReviewInputError("publication result digest does not match")
        next_generation = _next_generation(record)
        updated_transaction = ReviewTransaction(
            transaction_id=current.transaction_id,
            repository=current.repository,
            pull_request=current.pull_request,
            base_sha=current.base_sha,
            head_sha=current.head_sha,
            policy_digest=current.policy_digest,
            configuration_digest=current.configuration_digest,
            evidence_digest=current.evidence_digest,
            reservation_id=current.reservation_id,
            # Caller ownership/accounting checkpoints advance the root without
            # advancing this business transaction. Preserve its own next step,
            # including the exact checkpoint-placeholder relationship checked
            # by blocker admission after a stopped-owner recovery.
            generation=(
                current.generation + 1
                if record.api_run_accounting is not None
                else next_generation
            ),
            phase=target,
            result_sha256=current.result_sha256,
        )
        return record.evolve(
            now=now, generation=next_generation, transaction=updated_transaction
        )

    return mutate


def complete_review_publication(
    ledger: SessionLedger,
    identity: SessionIdentity,
    transaction: ReviewTransaction,
    *,
    published: bool,
    now: datetime | None = None,
) -> SessionRecord:
    """The application's sole terminal publication completion/failed outcome."""
    mutation = _publication_state_mutation(transaction, published=published, now=now)
    claim = getattr(ledger, "claim_publication_completion", None)
    if callable(claim):
        claim(identity, transaction, published)
    return ledger.replace(identity, mutation, now=now)


def mark_review_publication_unconfirmed(
    ledger: SessionLedger,
    identity: SessionIdentity,
    transaction: ReviewTransaction,
    *,
    now: datetime | None = None,
) -> SessionRecord:
    """Fence a pre-publication write; never claim terminal completion authority.

    Retain the existing publication_failed uncertainty state and every exact
    transaction/result/generation check. This is the original write-intent
    mutation, not a finalizer or an extra state/allowance.
    """
    mutation = _publication_state_mutation(transaction, published=False, now=now)
    return ledger.replace(identity, mutation, now=now)


def suppress_review_publication(
    ledger: SessionLedger,
    identity: SessionIdentity,
    transaction: ReviewTransaction,
    *,
    now: datetime | None = None,
) -> SessionRecord:
    """Terminally record a policy handoff without making it retryable publish work."""

    if not isinstance(transaction, ReviewTransaction):
        raise ReviewInputError("review transaction is invalid")

    def mutate(record: SessionRecord) -> SessionRecord:
        current = record.transaction
        if current is None or current.transaction_id != transaction.transaction_id:
            raise ReviewInputError("durable transaction does not match")
        if not current.logical_identity_matches(transaction):
            raise ReviewInputError("publication transaction identity does not match")
        if current.phase == "publication_suppressed":
            return record
        if current.phase not in {"publication_pending", "publication_failed"}:
            raise ReviewInputError(
                "publication suppression phase transition is invalid"
            )
        if (
            transaction.result_sha256 is None
            or current.result_sha256 != transaction.result_sha256
        ):
            raise ReviewInputError("publication result digest does not match")
        return record.evolve(
            now=now,
            generation=_next_generation(record),
            transaction=current.with_phase("publication_suppressed"),
        )

    return ledger.replace(identity, mutate, now=now)


def record_admitted_blocker_progress(
    ledger: SessionLedger,
    identity: SessionIdentity,
    transaction: ReviewTransaction,
    *,
    blocker_set_sha256: str,
    blocker_count: int,
    suppress_publication: bool,
    now: datetime | None = None,
) -> SessionRecord:
    """Persist one post-admission blocker identity and optionally hand off.

    The only writer is the publication boundary after it has admitted the
    exact result it will hand to the GitHub publisher. A suppression and its
    evidence are consequently one compare-and-swap transition, rather than a
    retryable publication failure.
    """

    mutate = _admitted_blocker_progress_mutation(
        ledger,
        identity,
        transaction,
        blocker_set_sha256=blocker_set_sha256,
        blocker_count=blocker_count,
        suppress_publication=suppress_publication,
        now=now,
    )
    return ledger.replace(identity, mutate, now=now)


def _admitted_blocker_progress_mutation(
    ledger: SessionLedger,
    identity: SessionIdentity,
    transaction: ReviewTransaction,
    *,
    blocker_set_sha256: str,
    blocker_count: int,
    suppress_publication: bool,
    now: datetime | None = None,
) -> Callable[[SessionRecord], SessionRecord]:
    """Persist one post-admission blocker identity and optionally hand off.

    The only writer is the publication boundary after it has admitted the
    exact result it will hand to the GitHub publisher. A suppression and its
    evidence are consequently one compare-and-swap transition, rather than a
    retryable publication failure.
    """

    if not isinstance(transaction, ReviewTransaction):
        raise ReviewInputError("review transaction is invalid")
    if not isinstance(blocker_set_sha256, str) or not _SHA256.fullmatch(
        blocker_set_sha256
    ):
        raise ReviewInputError("blocker set digest is invalid")
    _require_bounded_int(
        blocker_count,
        label="blocker set count",
        minimum=0,
        maximum=MAX_DURABLE_BLOCKER_COUNT,
    )
    if not isinstance(suppress_publication, bool):
        raise ReviewInputError("publication suppression flag is invalid")

    def mutate(record: SessionRecord) -> SessionRecord:
        current = record.transaction
        if current is None or current.transaction_id != transaction.transaction_id:
            raise ReviewInputError("durable transaction does not match")
        if not current.logical_identity_matches(transaction):
            raise ReviewInputError("publication transaction identity does not match")
        if transaction.generation > current.generation:
            raise ReviewInputError("publication transaction generation is stale")
        if (
            transaction.result_sha256 is None
            or current.result_sha256 != transaction.result_sha256
        ):
            raise ReviewInputError("publication result digest does not match")
        history = record.convergence_history
        if not isinstance(history, Mapping) or history.get("state") != "completed":
            raise ReviewInputError("durable convergence history is unavailable")
        progress = history.get("progress")
        if not isinstance(progress, list) or not progress:
            raise ReviewInputError("durable convergence progress is unavailable")
        if len(progress) > MAX_CONVERGENCE_PROGRESS_ENTRIES:
            raise ReviewInputError(
                "durable convergence progress exceeds the configured bound"
            )
        last = progress[-1]
        if not isinstance(last, Mapping) or last.get("event") != "completed":
            raise ReviewInputError("durable convergence progress is invalid")
        item = {
            "event": "completed",
            "generation": current.generation,
            "blocker_set_sha256": blocker_set_sha256,
            "blocker_count": blocker_count,
            "transaction_id": current.transaction_id,
        }
        marker_matches = (
            last.get("blocker_set_sha256") == blocker_set_sha256
            and last.get("blocker_count") == blocker_count
            and last.get("transaction_id") == current.transaction_id
        )
        if (
            current.phase in {"publication_failed", "publication_succeeded"}
            and marker_matches
        ):
            # A retry can observe a terminal transaction whose record
            # generation advanced while the admitted progress marker still
            # carries the transaction generation from before publication. The
            # transaction id is the ownership witness: an older round with
            # the same blocker set must never be treated as this retry.
            if current.phase == "publication_failed" and suppress_publication:
                updated_history = dict(history)
                updated_history["progress"] = [*progress[:-1], item]
                return record.evolve(
                    now=now,
                    generation=_next_generation(record),
                    transaction=current.with_phase("publication_suppressed"),
                    convergence_history=updated_history,
                )
            # The exact marker is already durable; do not charge a second
            # generation for a retry that remains failed or already succeeded.
            return record
        if current.phase == "publication_suppressed":
            if dict(last) != item:
                raise ReviewInputError("durable blocker progress does not match")
            return record
        if (
            current.phase in {"publication_pending", "publication_failed"}
            and dict(last) == item
        ):
            # A retry can observe the same admitted result after the caller
            # crashed between this CAS and the GitHub write. The progress
            # evidence is already durable; do not charge another generation.
            return record
        failed_checkpoint_placeholder = False
        if (
            current.phase == "publication_failed"
            and set(last) == {"event", "generation"}
            and type(last.get("generation")) is int
            and last["generation"] + 1 == current.generation
            and record.last_committed_reservation_id == current.reservation_id
        ):
            # A publication can become unconfirmed before preparation admits
            # its blocker set (including the pre-POST retention crash fence).
            # Only the exact checkpoint baseline and reservation can bind this
            # markerless placeholder to the current durable transaction. An
            # older/foreign blocker-bearing marker never takes this path.
            checkpoint = read_session_baseline(ledger, record)
            failed_checkpoint_placeholder = (
                checkpoint is not None
                and checkpoint.complete
                and checkpoint.generation == last["generation"]
                and checkpoint.cache_key.repository == current.repository
                and checkpoint.cache_key.pull_request == current.pull_request
                and checkpoint.cache_key.base_sha == current.base_sha
                and checkpoint.cache_key.head_sha == current.head_sha
                and checkpoint.policy_digest == current.policy_digest
            )
        if (
            last.get("generation") != current.generation
            and not failed_checkpoint_placeholder
        ):
            raise ReviewInputError(
                "durable convergence progress does not match transaction"
            )
        if current.phase != "publication_pending" and not failed_checkpoint_placeholder:
            raise ReviewInputError("publication progress phase transition is invalid")
        if set(last) == set(item) and dict(last) != item:
            raise ReviewInputError("durable blocker progress does not match")
        # Admission replaces the transaction's final checkpoint placeholder;
        # it never appends a fourth lifecycle entry. The loader and this
        # explicit guard keep a bypassed in-memory record from silently
        # evicting or reordering older evidence.
        updated_history = dict(history)
        updated_history["progress"] = [*progress[:-1], item]
        next_transaction = (
            current.with_phase("publication_suppressed")
            if suppress_publication
            else current
        )
        return record.evolve(
            now=now,
            generation=_next_generation(record),
            transaction=next_transaction,
            convergence_history=updated_history,
        )

    return mutate


def reclaim_abandoned_review_transaction(
    ledger: SessionLedger,
    identity: SessionIdentity,
    *,
    reservation_id: str,
    expected_generation: int,
    now: datetime | None = None,
) -> SessionRecord:
    """Release an explicitly owned abandoned analysis reservation.

    A crash can occur between the reservation CAS and transaction attachment,
    leaving a reservation-only record. The owner and generation checks still
    make that recovery bounded and safe, so reclaim both that state and a
    fully attached analysis transaction.
    """

    loaded = ledger.load(identity, now=now)
    if loaded.status not in {"ok", "migrated"} or loaded.record is None:
        raise ReviewInputError(f"session ledger load failed: {loaded.status}")
    record = loaded.record
    if (
        record.generation != expected_generation
        or record.reservation_id != reservation_id
        or record.reserved_slot not in {"initial", "verification"}
    ):
        raise ReviewInputError("abandoned transaction ownership or generation mismatch")
    if record.transaction is not None and (
        record.transaction.reservation_id != reservation_id
        or record.transaction.phase != "analysis"
    ):
        raise ReviewInputError("abandoned transaction ownership or generation mismatch")
    return ledger.replace(
        identity,
        lambda current: mutate_abort(
            current,
            reservation_id=reservation_id,
            expected_generation=expected_generation,
            now=now,
        ),
        now=now,
    )


def complete_session_round(
    ledger: SessionLedger,
    identity: SessionIdentity,
    prepared: PreparedSessionRound,
    *,
    published: bool,
    now: datetime | None = None,
) -> SessionRecord:
    """Commit a reservation after a successful write, or abort it."""

    if prepared.reservation_id is None:
        return prepared.record
    # A publisher retry can invoke completion after a previous commit already
    # advanced the durable generation. Only that exact reservation replay may
    # use the fresh record; otherwise retain the generation captured at reserve
    # so a competing writer still loses the CAS race instead of double-counting.
    loaded = ledger.load(identity, now=now)
    if (
        loaded.status in {"ok", "migrated"}
        and loaded.record is not None
        and loaded.record.reservation_id is None
        and loaded.record.last_committed_reservation_id == prepared.reservation_id
    ):
        if not published:
            raise ReviewInputError(
                "session completion outcome conflicts with committed reservation"
            )
        slot = prepared.record.reserved_slot
        if slot is None:
            raise ReviewInputError("prepared session reservation is invalid")
        expected_initial, expected_verification, expected_failed = _expected_after_slot(
            prepared.record, slot
        )
        if (
            loaded.record.generation == prepared.record.generation + 1
            and loaded.record.completed_initial_reviews == expected_initial
            and loaded.record.completed_verification_rounds == expected_verification
            and loaded.record.failed_attempts == expected_failed
        ):
            return loaded.record
        raise ReviewInputError("session completion replay is inconsistent")
    if published:
        return ledger.commit(
            identity,
            reservation_id=prepared.reservation_id,
            expected_generation=prepared.record.generation,
            now=now,
        )
    return ledger.abort(
        identity,
        reservation_id=prepared.reservation_id,
        expected_generation=prepared.record.generation,
        now=now,
    )


def session_reservation_id(
    *, repository: str, pull_request: int, head_sha: str, kind: str
) -> str:
    payload = f"{repository}|{pull_request}|{head_sha}|{kind}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def admission_diagnostic(decision: RoundAdmissionDecision) -> str:
    """Return a closed public diagnostic for a refused admission decision."""

    if not isinstance(decision, RoundAdmissionDecision):
        raise ReviewInputError("round admission decision is invalid")
    if decision.handoff_reason is not None:
        return decision.handoff_reason
    if decision.handoff:
        return "incomplete-coverage"
    return "already_published"


def should_skip_automation(
    decision: RoundAdmissionDecision, *, inference: bool
) -> bool:
    """Whether C5 must refuse inference or a new automated review event.

    Same-head duplicates, publication recovery, and transport retries do not
    infer again, but they may still publish an already-produced result.
    Handoff states refuse new REQUEST_CHANGES; ``may_emit_approve`` can still
    finalize an independently eligible last-round result.
    """

    if not isinstance(decision, RoundAdmissionDecision):
        raise ReviewInputError("round admission decision is invalid")
    if decision.admit:
        return False
    if inference:
        return True
    if decision.may_emit_approve:
        return False
    return decision.handoff


def record_session_failed_attempt(
    ledger: SessionLedger,
    identity: SessionIdentity,
    *,
    reservation_id: str,
    head_sha: str | None = None,
    expected_generation: int | None = None,
    now: datetime | None = None,
) -> SessionRecord:
    """Abort a held round reservation and charge the failed-attempt budget."""

    loaded = ledger.load(identity, now=now)
    if loaded.status in {"missing", "expired"} or loaded.record is None:
        record = ledger.initialize(identity, now=now)
    elif loaded.status in {"ok", "migrated"}:
        record = loaded.record
    else:
        raise ReviewInputError(f"session ledger load failed: {loaded.status}")
    if expected_generation is not None:
        if (
            record.generation != expected_generation
            or record.reservation_id != reservation_id
        ):
            raise ReviewInputError(
                "failed-attempt cleanup ownership or generation mismatch"
            )
    if record.reservation_id == reservation_id:
        record = ledger.abort(
            identity,
            reservation_id=reservation_id,
            expected_generation=record.generation,
            now=now,
        )
    fail_id = hashlib.sha256(
        f"{reservation_id}|failed-attempt".encode("utf-8")
    ).hexdigest()
    reserved = ledger.reserve(
        identity,
        slot="failed-attempt",
        reservation_id=fail_id,
        expected_generation=record.generation,
        head_sha=head_sha,
        now=now,
    )
    return ledger.commit(
        identity,
        reservation_id=fail_id,
        expected_generation=reserved.generation,
        now=now,
    )


def load_session_status(
    record: SessionRecord, *, now: datetime | None = None
) -> SessionLoadResult:
    if record.expired(now=now):
        return SessionLoadResult(status="expired")
    return SessionLoadResult(status="ok", record=record)


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
