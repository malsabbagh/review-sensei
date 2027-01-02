"""Part of the ReviewSensei v6 GitHub-governed recovery engine."""

from __future__ import annotations

import logging
import os
import re
import sys
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, TypeAlias

from review_sensei.configuration import default_configuration
from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewResult

from ..v6_credential_matrix import (
    GitHubEventKind,
    RepositoryVisibility,
)
from ..v6_fresh_analysis import (
    V6FreshAnalysisContext,
    compute_trusted_policy_and_config_digests,
)
from ..v6_pagination import (
    PaginatedRecord,
)
from ..v6_provider_pricing import ProviderRateTable
from ..v6_reassessment_parts import (
    PartJournal,
)
from ..v6_recovery_ledger import (
    PARTIAL_BATCH_REASONS,
    VALID_NON_SUBMISSION_PROOF_KINDS,
    AdvisoryProgressHint,
    BatchPlanRecord,
    CompletionReceiptRecord,
    DurableHoldRecord,
    GitHubThrottleCheckpoint,
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    WriterOwnershipProof,
    redact_secrets,
)
from ..v6_transport import (
    MAINTAINER_RERUN_COMMAND,
)

DEFAULT_MUTATION_SANITY_MAX_WRITES = 16
DEFAULT_CLOCK_MARGIN_MS = 300_000
DEFAULT_MAX_NATIVE_REVIEW_BODY_BYTES = 65_536
DEFAULT_MAX_NATIVE_REVIEW_INLINE_COMMENTS = 50
REVIEW_REMAINING_RERUN_COMMAND = "@reviewsensei review remaining"
_PR_SCOPED_PATH_RE = re.compile(
    r"^/repos/([^/]+)/([^/]+)/(pulls|issues)/([1-9][0-9]*)(?:/|$)"
)
_SHA1_40_RE = re.compile(r"^[0-9a-f]{40}$")
_LOGGER = logging.getLogger("review_sensei_github.v6_recovery_engine")


def _default_trusted_digests() -> tuple[str, str]:
    global _CACHED_DEFAULT_DIGESTS
    if _CACHED_DEFAULT_DIGESTS is None:
        _CACHED_DEFAULT_DIGESTS = compute_trusted_policy_and_config_digests(
            default_configuration(),
            provider_name="ollama",
            model_name="llama3.2",
        )
    return _CACHED_DEFAULT_DIGESTS


_CACHED_DEFAULT_DIGESTS: tuple[str, str] | None = None


class StaleWriterOwnershipError(ReviewInputError):
    """Raised at a write boundary when exclusive writer ownership cannot be proved."""

    error_category = "v6_stale_writer_ownership"


class MutationSanityBoundError(ReviewInputError):
    """Raised when an operation exceeds its per-operation mutation sanity bound."""

    error_category = "v6_mutation_sanity_bound"


class _PreAttemptHeadVerifierAbort(Exception):
    """Internal signal for pre-dispatch ReviewInputError from pre_publish_head_verifier."""

    def __init__(self, error: ReviewInputError) -> None:
        super().__init__(str(error))
        self.error = error


@dataclass
class MutationSanityBound:
    """Bounded per-operation write guard independent of removed read ceilings."""

    max_writes: int = DEFAULT_MUTATION_SANITY_MAX_WRITES
    writes_attempted: int = 0
    write_history: list[tuple[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if type(self.max_writes) is not int or self.max_writes <= 0:
            raise ValueError("max_writes must be a positive integer")
        if type(self.writes_attempted) is not int or self.writes_attempted < 0:
            raise ValueError("writes_attempted must be a non-negative integer")

    def consume(self, endpoint_id: str, effect_kind: str) -> None:
        """Record an impending mutation or fail closed if ``max_writes`` is reached."""

        if self.writes_attempted + 1 > self.max_writes:
            raise MutationSanityBoundError(
                f"mutation sanity bound exceeded ({self.writes_attempted}/{self.max_writes}) "
                f"before dispatching {endpoint_id!r} ({effect_kind})",
                diagnostic="v6_mutation_sanity_bound_exceeded",
            )
        self.writes_attempted += 1
        self.write_history.append((endpoint_id, effect_kind))


@dataclass(frozen=True)
class RecoveryCompleted:
    """Terminal success outcome of v6 GitHub-governed recovery/publication."""

    operation_id: str
    pr_head_sha: str
    receipt: CompletionReceiptRecord
    github_effect_id: str | int
    reconciled_from_existing_effect: bool
    used_pr_resident_result: bool
    readback_gets_emitted: int = 0
    model_calls_started: int = 0
    owner_comment_id: int | None = None
    intent_comment_id: int | None = None
    receipt_comment_id: int | None = None
    intent_record: WriteIntentRecord | None = None
    reconciled_after_lost_write: bool = False
    detail_comment_ids: tuple[int, ...] = ()
    detail_resolutions: tuple[Mapping[str, Any], ...] = ()
    operation_model_calls_total: int | None = None
    published_payloads: tuple[Mapping[str, Any], ...] = ()
    provider_usage: Mapping[str, Any] | None = field(default=None, compare=False)

    def __post_init__(self) -> None:
        if type(self.model_calls_started) is not int or self.model_calls_started < 0:
            raise ValueError(
                "v6 recovery model_calls_started must be a non-negative integer"
            )
        if self.operation_model_calls_total is not None and (
            type(self.operation_model_calls_total) is not int
            or self.operation_model_calls_total < 0
        ):
            raise ValueError(
                "v6 recovery operation_model_calls_total must be None or a non-negative integer"
            )
        if (
            self.reconciled_after_lost_write
            and not self.reconciled_from_existing_effect
        ):
            raise ValueError(
                "reconciled_after_lost_write requires reconciled_from_existing_effect"
            )
        if (
            self.reconciled_from_existing_effect
            and not self.reconciled_after_lost_write
            and self.model_calls_started != 0
        ):
            raise ValueError(
                "v6 recovery from existing effect must never start a fresh model call"
            )
        # Note: reconciled_after_lost_write=True may have model_calls_started >= 2
        # when multi-batch (or multi-call mention) analysis completes before a
        # lost write during publish is reconciled via readback.


@dataclass(frozen=True)
class RecoveryPaused:
    """Paused recovery with optional PR evidence authorizing a workflow resume."""

    operation_id: str
    resume_after_epoch: float
    checkpoint_state: AdvisoryProgressHint
    reason: str
    rerun_command: str = MAINTAINER_RERUN_COMMAND
    reused_prior_durable_state: bool = False
    model_calls_started: int = 0
    operation_model_calls_total: int | None = None
    operation_model_calls_unknown: bool = False
    throttled_credential: str | None = None
    can_checkpoint_with_app: bool = False
    workflow_checkpoint: GitHubThrottleCheckpoint | None = None
    provider_usage: Mapping[str, Any] | None = field(default=None, compare=False)

    @property
    def github_throttled(self) -> bool:
        return (
            self.throttled_credential is not None
            or self.workflow_checkpoint is not None
            or self.reason == "v6_throttle_resume_pending"
        )

    def __post_init__(self) -> None:
        if type(self.model_calls_started) is not int or self.model_calls_started < 0:
            raise ValueError(
                "RecoveryPaused model_calls_started must be a non-negative integer"
            )
        if self.operation_model_calls_total is not None and (
            type(self.operation_model_calls_total) is not int
            or self.operation_model_calls_total < 0
        ):
            raise ValueError(
                "RecoveryPaused operation_model_calls_total must be None or a non-negative integer"
            )
        if (
            self.operation_model_calls_unknown
            and self.operation_model_calls_total is not None
        ):
            raise ValueError(
                "RecoveryPaused cannot have a numeric operation_model_calls_total when unknown=True"
            )


@dataclass(frozen=True)
class RecoveryHold:
    """Fail-closed hold outcome identifying exact missing evidence or blocker."""

    operation_id: str
    blocker: str
    missing_evidence: tuple[str, ...]
    zero_model_calls_started: bool = True
    model_calls_started: int | None = 0
    operation_model_calls_total: int | None = None
    operation_model_calls_unknown: bool = False
    non_submission_proof_comment_id: int | None = None
    provider_usage: Mapping[str, Any] | None = field(default=None, compare=False)

    def __post_init__(self) -> None:
        if self.model_calls_started is not None and (
            type(self.model_calls_started) is not int or self.model_calls_started < 0
        ):
            raise ValueError(
                "RecoveryHold model_calls_started must be None or a non-negative integer"
            )
        if self.operation_model_calls_total is not None and (
            type(self.operation_model_calls_total) is not int
            or self.operation_model_calls_total < 0
        ):
            raise ValueError(
                "RecoveryHold operation_model_calls_total must be None or a non-negative integer"
            )
        if (
            self.operation_model_calls_unknown
            and self.operation_model_calls_total is not None
        ):
            raise ValueError(
                "RecoveryHold cannot have a numeric operation_model_calls_total when unknown=True"
            )
        expected_zero = self.model_calls_started == 0
        if self.zero_model_calls_started is not expected_zero:
            raise ValueError(
                "RecoveryHold must guarantee zero_model_calls_started matches model_calls_started == 0"
            )


RecoveryOutcome: TypeAlias = RecoveryCompleted | RecoveryPaused | RecoveryHold


@dataclass(frozen=True)
class TakeoverReconciliationResult:
    """Read-only takeover reconciliation outcome prior to write authority."""

    reconciliation_outcome: str
    adopted_effects: tuple[tuple[WriteIntentRecord, str | int], ...]
    unsubmitted_intents: tuple[WriteIntentRecord, ...]
    pending_unresolved_results: tuple[UnresolvedResultRecord, ...]
    owner_lineage: tuple[OwnerMarkerRecord, ...]
    unresolved_holds: tuple[DurableHoldRecord, ...]
    completed_operations: tuple[str, ...]
    reconciliation_evidence: Mapping[str, Any] | None = None
    old_owner_comment_id: int | None = None
    prior_analysis_hold_comment_id: int | None = None
    blocker: str | None = None
    missing_evidence: tuple[str, ...] = ()
    anchor_comment_id: int | None = None
    model_calls_started: int = 0
    operation_model_calls_total: int | None = None
    operation_model_calls_unknown: bool = False
    verified_lost_write_hold_comment_id: int | None = None
    reconciled_zero_call_mention_hold: bool = False
    recovered_publication_hold: str | None = None
    recovered_inventory_hold: str | None = None
    provider_usage: Mapping[str, Any] | None = field(default=None, compare=False)

    def __post_init__(self) -> None:
        if self.reconciliation_outcome not in {
            "clean_receipts",
            "adopted_missing_receipt",
            "proved_not_submitted",
            "ambiguous_hold",
            "incomplete",
        }:
            raise ValueError(
                f"invalid reconciliation_outcome: {self.reconciliation_outcome!r}"
            )
        if self.model_calls_started != 0:
            raise ValueError("takeover reconciliation must never start model calls")


@dataclass(frozen=True)
class RecoveryRequest:
    """Inputs defining a bounded v6 recovery and publication operation."""

    owner: str
    repo: str
    repository_id: int
    pull_request: int
    operation_id: str
    ownership_proof: WriterOwnershipProof
    event: GitHubEventKind
    visibility: RepositoryVisibility
    granted_scopes: Collection[str]
    effect_kind: str = "pr_review_publish"
    effect_endpoint_id: str = "pr_review_publish"
    effect_method: str = "POST"
    effect_path: str | None = None
    target_digest: str = ""
    expected_app_id: int | None = None
    expected_bot_login: str | None = None
    expected_bot_user_id: int | None = None
    advisory_comment_id: int | None = None
    observed_evidence_digests: Collection[str] | None = None
    artifact_cache: Mapping[str, Any] | None = None
    known_records: tuple[PaginatedRecord, ...] = ()
    graphql_query: str | None = None
    graphql_stability_probe: Mapping[str, Any] | None = None
    slot_key: str | None = None
    generation: int | None = None
    token_expires_at_ms: int | None = None
    clock_margin_ms: int = DEFAULT_CLOCK_MARGIN_MS
    owner_marker: OwnerMarkerRecord | None = None
    mac_verifier: Callable[[OwnerMarkerRecord], bool] | None = None
    affirmative_non_submission: bool = False
    has_active_write_lease: bool = True
    fresh_pull_request_review: bool = False
    emit_durable_hold_on_pr: bool = False
    step_summary_sink: Callable[[str], None] | Path | None = None
    initial_result_loader: (
        Callable[[], tuple[Sequence[Mapping[str, Any]], Sequence[str]]] | None
    ) = None
    part_result_loader: (
        Callable[[PartJournal], tuple[Sequence[Mapping[str, Any]], Sequence[str]]]
        | None
    ) = None
    pre_publish_head_verifier: Callable[[], Any] | None = None
    targeted_reassessment: bool = False
    verify_targeted_reassessment: Callable[[Mapping[str, Any]], None] | None = None
    base_sha: str | None = None
    merge_base_sha: str | None = None
    inventory_sha256: str | None = None
    policy_digest: str | None = None
    configuration_digest: str | None = None
    current_scope: Mapping[str, str | None] | None = None
    max_native_review_body_bytes: int = DEFAULT_MAX_NATIVE_REVIEW_BODY_BYTES
    max_native_review_inline_comments: int = DEFAULT_MAX_NATIVE_REVIEW_INLINE_COMMENTS
    fresh_analysis_context_loader: Callable[[], V6FreshAnalysisContext] | None = None
    fresh_analysis_context_loader_no_prior: (
        Callable[[], V6FreshAnalysisContext] | None
    ) = None
    remaining_disposed_instances: frozenset[str] = frozenset()
    review_remaining: bool = False
    full_rescan: bool = False
    recovered_publication_hold: str | None = None
    recovered_inventory_hold: str | None = None
    required_throttle_checkpoint: GitHubThrottleCheckpoint | None = None
    requests_changes: (
        Callable[[UnresolvedResultRecord, BatchPlanRecord | None], bool] | None
    ) = None
    review_plan: BatchPlanRecord | None = None
    post_analysis_transform: Callable[[ReviewResult], ReviewResult] | None = None
    delivery_integrity_digest: Callable[[], str] | None = None
    provider_rates: ProviderRateTable | None = None
    defer_usage_overflow: (
        Callable[[str, Callable[[], Mapping[str, Any]]], None] | None
    ) = None


@dataclass(frozen=True)
class _NativeReviewWriter:
    app_id: int
    user_id: int
    login: str


_NON_ANALYSIS_HOLD_BLOCKERS = frozenset(
    {
        "ambiguous_write_outcome",
        "ambiguous_receipt_outcome",
        "unproved_non_submission_after_intent",
        "lost_write_outcome_unverified",
        "v6_ledger_write_unconfirmed",
        "corrupted_app_ledger_marker",
        "unresolved_durable_hold",
        "conflicting_immutable_records",
        "pr_result_digest_mismatch_with_intent",
        "stale_detail_receipt_payload_mismatch",
        "v6_review_detail_unverified",
        "native_review_differs_from_write_intent",
        "corrupted_pr_unresolved_result_digest",
        "stale_unpublished_result_inputs_changed",
        "incomplete_partitioned_result_missing_manifest",
        "missing_pr_unresolved_result",
        "missing_required_pr_evidence",
        "v6_batch_findings_unverified",
        "v6_lease_slot_continuity_unproved",
        "v6_event_predecessor_head_changed",
        "v6_pr_head_mismatch",
        "corrupted_pr_batch_plan",
        "v6_mention_prior_analysis_uncertain",
        "v6_remaining_requires_retained_coverage",
        "v6_remaining_prior_mode_unverified",
        "v6_mutation_sanity_bound_exceeded",
        "v6_fresh_analysis_failed",
        "v6_batch_provider_calls_unknown",
        "v6_batch_partial:unknown",
    }
)

_UNVERIFIED_BATCH_DEADLINE = "v6_batch_unverified:deadline_exceeded"
_ACCOUNTED_UNVERIFIED_BATCH_HOLD_REASONS = frozenset(
    f"v6_batch_unverified:{reason}"
    for reason in PARTIAL_BATCH_REASONS
    if reason != "unknown"
)
_COMMAND_OWNER_OPERATION_RE = re.compile(
    r"^(v6:[1-9][0-9]*:[1-9][0-9]*):command:[1-9][0-9]*$"
)
_RESCAN_OWNER_OPERATION_RE = re.compile(
    r"^(v6:[1-9][0-9]*:[1-9][0-9]*):rescan:[1-9][0-9]*$"
)
_ALLOWED_PREPLAN_DIAGNOSTIC_EVIDENCE = frozenset({"v6_missing_provider_credential"})
_INTERRUPTED_FETCH = re.compile(
    r"failed to fetch git blob [a-f0-9]{40}: GitHub HTTP request failed \((?:RemoteDisconnected|URLError|TimeoutError)\)"
)
_EFFECT_VERIFICATION_EVIDENCE_RE = re.compile(
    r"^effect_verification:(.+):([0-9a-f]{64})$"
)


def _lost_write_hold_expected_effects(
    hold: DurableHoldRecord,
) -> tuple[tuple[str, str], ...] | None:
    """Return parsed ``(operation_id, payload_sha256)`` pairs or ``None`` if invalid."""

    if (
        hold.reason_code != "lost_write_outcome_unverified"
        or hold.resolved_by_record_id is not None
        or not hold.missing_evidence
    ):
        return None
    parsed: list[tuple[str, str]] = []
    for item in hold.missing_evidence:
        match = _EFFECT_VERIFICATION_EVIDENCE_RE.fullmatch(item)
        if match is None:
            return None
        op_id, payload_sha = match.groups()
        parsed.append((op_id, payload_sha))
    return tuple(parsed)


def _lost_write_hold_settled_by_ledger(
    hold: DurableHoldRecord,
    *,
    slot_key: str | None,
    intents: Sequence[WriteIntentRecord],
    matched_receipts: Sequence[CompletionReceiptRecord],
    non_submissions: Sequence[NonSubmissionProofRecord],
    comment_ids_by_record_id: Mapping[str, int],
) -> bool:
    """Return True when every missing effect of a lost-write hold is proved in ledger records."""

    expected = _lost_write_hold_expected_effects(hold)
    if expected is None or slot_key is None or hold.slot_key != slot_key:
        return False
    for op_id, payload_sha in expected:
        has_matching_intent = any(
            intent.operation_id == op_id
            and intent.payload_sha256 == payload_sha
            and intent.pr_head_sha == hold.pr_head_sha
            and intent.writer_epoch == hold.lease_epoch
            and (intent.generation is None or intent.generation == hold.generation)
            for intent in intents
        )
        if not has_matching_intent:
            return False
        has_receipt = any(
            receipt.operation_id == op_id
            and receipt.payload_sha256 == payload_sha
            and receipt.writer_epoch == hold.lease_epoch
            for receipt in matched_receipts
        )
        has_proof = any(
            proof.operation_id == op_id
            and proof.payload_sha256 == payload_sha
            and proof.generation == hold.generation
            and proof.pr_head_sha == hold.pr_head_sha
            and proof.slot_key == slot_key
            and proof.proof_kind in VALID_NON_SUBMISSION_PROOF_KINDS
            and comment_ids_by_record_id.get(proof.record_id) is not None
            for proof in non_submissions
        )
        if not (has_receipt or has_proof):
            return False
    return True


def _owner_matches_prior_analysis_hold_operation(
    owner: OwnerMarkerRecord, hold: DurableHoldRecord
) -> bool:
    """Return True when a prior hold's operation belongs to the owner record."""

    if owner.operation_id == hold.operation_id:
        return True
    if hold.operation_id == f"{owner.operation_id}:verify":
        return True
    match = _COMMAND_OWNER_OPERATION_RE.fullmatch(owner.operation_id)
    if match is None:
        return False
    prefix = match.group(1)
    return hold.operation_id == f"{prefix}:{owner.pr_head_sha[:12]}:pr_review_publish"


_DEFERRED_DECISION_HOLD_REASON_CODES = frozenset(
    {
        "v6_deferred_decision_budget_exhausted",
        "v6_deferred_decision_deadline_exceeded",
    }
)


_TARGETED_REASSESSMENT_PLAN_DIAGNOSTICS = frozenset(
    {
        "v6_reassessment_target_result_unverified",
        "v6_reassessment_target_inventory_unverified",
        "v6_reassessment_target_ambiguous",
        "v6_reassessment_target_not_pending",
        "v6_reassessment_result_unverified",
        "v6_reassessment_context_failed",
        "v6_reassessment_malformed_pending_finding",
        "v6_pr_head_mismatch",
        "v6_pr_metadata_invalid",
        "v6_pr_not_reviewable",
    }
)

ZERO_CALL_MENTION_HOLD_REASON_CODES = frozenset(
    {
        "v6_mention_binding_invalid",
        "v6_reassessment_context_failed",
        "v6_reassessment_target_not_pending",
        "v6_reassessment_target_ambiguous",
        "v6_reassessment_target_request_invalid",
        "v6_reassessment_target_stale",
        "v6_reassessment_target_unauthorized",
        "v6_rescan_permission_unverified",
        "v6_pr_metadata_invalid",
        "v6_pr_head_mismatch",
    }
)

_ANALYSIS_STOP_HOLD_REASON_CODES = frozenset(
    {
        *_ACCOUNTED_UNVERIFIED_BATCH_HOLD_REASONS,
        "v6_batch_incomplete_coverage",
        "ambiguous_batch_inference_outcome",
        "review_provider_call_budget_exhausted",
        "v6_batch_continuation_unverified",
        "v6_batch_inference_failed",
        "v6_secret_in_ledger",
        "v6_event_binding_invalid",
        *ZERO_CALL_MENTION_HOLD_REASON_CODES,
        "provider_failed",
        "invalid_provider_output",
        "review_provider_format_invalid",
        "provider_identity_changed",
        "prompt_budget",
        "output_budget",
        "deadline_exceeded",
        "stage_failed",
        "no-progress",
        "transport_retry_exhausted",
        "provider-call-budget",
        "provider_call_limit",
        "discovery-chunk-limit",
        "planning-deadline-exceeded",
        "mandatory-context-and-evidence-oversized",
        "required-evidence-oversized",
        "required-evidence-missing",
        "host-context-output-oversized",
        "host-context-diagnostics-oversized",
        "scope-expansion-pending",
        "v6_deferred_decision_budget_exhausted",
        "v6_deferred_decision_deadline_exceeded",
        "v6_deferred_decision_checkpoint_unverified",
        *(
            f"v6_batch_partial:{reason}"
            for reason in PARTIAL_BATCH_REASONS
            if reason != "unknown"
        ),
    }
)


class _AmbiguousWriteOutcomeError(RuntimeError):
    """Internal signal that a mutation response was lost, 5xx, or unverified."""


class _UnconfirmedLedgerRecord(ReviewInputError):
    """An intended publication record has no authenticated PR evidence."""


class _AmbiguousReceiptOutcomeError(RuntimeError):
    """Internal signal that a receipt write outcome could not be confirmed."""


class _ThrottlePausedSignal(Exception):
    """Internal control-flow carrying a clean ``RecoveryPaused`` outcome."""

    def __init__(
        self, outcome: RecoveryPaused, *, accounting_attached: bool = False
    ) -> None:
        super().__init__(outcome.reason)
        self.outcome = outcome
        self.accounting_attached = accounting_attached


def render_v6_hold_summary(
    *,
    operation_id: str,
    blocker: str,
    missing_evidence: Sequence[str] = (),
    non_submission_proof_comment_id: int | None = None,
    slot_key: str | None = None,
    repository: str | None = None,
    pull_request: int | None = None,
    pr_head_sha: str | None = None,
    model_calls: int | Literal["unknown"] = 0,
) -> str:
    """Render a sanitized Markdown diagnostic summary for ``GITHUB_STEP_SUMMARY``."""

    lines = [
        "## ⏸️ ReviewSensei v6 recovery hold",
        "",
        f"- blocker: `{redact_secrets(blocker)}`",
    ]
    if missing_evidence:
        cleaned = ", ".join(f"`{redact_secrets(item)}`" for item in missing_evidence)
        lines.append(f"- missing_evidence: {cleaned}")
    if repository:
        lines.append(f"- repository: `{redact_secrets(repository)}`")
    if type(pull_request) is int and pull_request > 0:
        lines.append(f"- pull_request: #{pull_request}")
    if slot_key:
        lines.append(f"- slot_key: `{redact_secrets(slot_key)}`")
    if pr_head_sha:
        lines.append(f"- head: `{redact_secrets(pr_head_sha[:12])}`")
    lines.append(f"- operation_id: `{redact_secrets(operation_id)}`")
    if non_submission_proof_comment_id is not None:
        lines.append(
            f"- non_submission_proof_comment_id: {non_submission_proof_comment_id}"
        )
    lines.append(f"- model_calls: {model_calls} during this phase")
    return "\n".join(lines) + "\n"


def write_v6_step_summary(
    markdown: str,
    *,
    sink: Callable[[str], None] | Path | None = None,
) -> bool:
    """Write sanitized Markdown to a configurable sink or ``GITHUB_STEP_SUMMARY``."""

    sanitized = redact_secrets(markdown)
    if callable(sink):
        sink(sanitized)
        return True
    target: Path | None = None
    if isinstance(sink, Path):
        target = sink
    else:
        env_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
        if env_path:
            target = Path(env_path)
    if target is None:
        return False
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as handle:
            handle.write(sanitized)
        return True
    except OSError:
        return False


_MENTION_EFFECT = re.compile(
    r"v6:[1-9][0-9]*:[1-9][0-9]*:(issue_reply|inline_reply):[1-9][0-9]*"
)


def _facade() -> Any:
    assert __package__ is not None
    return sys.modules[__package__]
