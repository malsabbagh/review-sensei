"""ReviewSensei v6 GitHub-governed recovery orchestrator (Phases 2 & 3).

Coordinates exclusive broker writer-ownership fencing, immutable write
intent/receipt persistence, stability-verified pagination, persistent
no-progress guarding, write-response-as-readback request compression,
reconcile-before-retry lost-write recovery, and PR-resident evidence checks
without ever starting a fresh model call as a recovery fallback.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
from collections import Counter, deque
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum, auto
from pathlib import Path
from typing import Any, Literal, TypeAlias
from urllib.parse import urlsplit

from review_sensei.bounded_evidence import (
    AuthenticatedPart,
    EvidenceReadBudget,
    evidence_manifest,
    partition_evidence,
    read_partitioned_evidence,
)
from review_sensei.budgets import MAX_TOTAL_OUTPUT_BYTES, ReviewWorkBudgets
from review_sensei.configuration import default_configuration
from review_sensei.diff import DiffFileRecord, analyze_diff
from review_sensei.errors import ReviewInputError, ReviewSenseiError
from review_sensei.models import ReviewResult
from review_sensei.outcomes import (
    DEFAULT_RESOURCE_BUDGET_TIMEOUT_MS,
    RESOURCE_BUDGET_MAX_PROVIDER_CALLS_CEILING,
    ResourceBudget,
)
from review_sensei.review_decision_receipt import canonical_decision_receipt

from . import v6_maintainer_commands
from .errors import (
    GitHubHTTPError,
    GitHubHTTPPermissionError,
    GitHubHTTPRateLimitError,
    GitHubHTTPTransientError,
    GitHubResponseTooLargeError,
)
from .review_guidance import unsupported_hunk_guidance
from .v6_batch_checkpoint import (
    prepare_checkpoint,
    read_checkpoint,
    restore_batch_accounting,
)
from .v6_batch_progress import BatchProgress, BatchWindow, new_batch_tracker
from .v6_batch_usage import BatchAccounting, BatchUsage, unverified_accounting
from .v6_credential_matrix import (
    CredentialKind,
    GitHubEventKind,
    RepositoryVisibility,
    authorize_v6_endpoint_credential,
)
from .v6_deferred_decision import (
    DeferredCheckpointWriteError,
    DeferredDecisionPassOutcome,
    build_deferred_origin_record,
    deferred_decision_call_summary,
    deferred_decision_prefix,
    has_defer_eligible_candidates,
    run_deferred_decision_pass,
)
from .v6_finding_history import (
    PriorFinding,
    PriorFindingResolution,
    merge_carried_forward_into_review_body,
    parse_carried_forward_findings,
)
from .v6_finding_targets import FindingTarget, FindingTargets
from .v6_fresh_analysis import (
    V6_FINDING_CLASSIFICATION,
    V6FreshAnalysisContext,
    V6FreshAnalysisError,
    V6PartialBatchError,
    V6PlannedBatch,
    batch_has_complete_analysis_coverage,
    compute_trusted_policy_and_config_digests,
    execute_v6_batch,
    finalize_v6_fresh_analysis_result,
    merge_and_admit_v6_batch_results,
    require_saved_review_classification,
    restore_v6_finding,
    scope_v6_batch_result_to_paths,
    serialize_v6_finding,
    v6_review_envelope_from_payloads,
    verify_context_carried_forward_fixes,
    verify_expected_hunks_reviewed,
)
from .v6_native_review_placement import place_review_comments
from .v6_pagination import (
    NoProgressGuard,
    PaginatedRecord,
    StabilityVerifiedPaginator,
)
from .v6_reassessment_parts import (
    JOINT_DISPATCH_UNCONFIRMED,
    PART_DISPATCH_UNCONFIRMED,
    PartJournal,
)
from .v6_reassessment_parts import refused as refuse_part_recovery
from .v6_reassessment_progress import is_zero_call_deferral
from .v6_recovery_ledger import (
    MAX_MARKER_ENCODED_BYTES,
    PARTIAL_BATCH_REASONS,
    RESUMABLE_ANALYSIS_HOLD_REASON_CODES,
    VALID_BATCH_ATTEMPT_STATUSES,
    VALID_NON_SUBMISSION_PROOF_KINDS,
    AdvisoryProgressHint,
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanManifestRecord,
    BatchPlanPartRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    DurableHoldRecord,
    GitHubThrottleCheckpoint,
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    ReassessmentPartRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    V6LedgerIntegrityError,
    V6LedgerRecord,
    WriteIntentRecord,
    WriterOwnershipProof,
    _record_from_mapping,
    _to_json_compatible,
    batch_output_has_complete_analysis_coverage,
    canonical_json_dumps,
    canonical_sha256,
    extract_v6_record_markers,
    format_hold_guidance,
    format_v6_record_comment,
    format_v6_record_marker,
    reconcile_immutable_records,
    record_to_dict,
    redact_secrets,
    validate_owner_lineage,
    verify_app_authored_record,
)
from .v6_recovery_ledger import effect_tag as _effect_tag
from .v6_remaining_review import (
    V6RetainedCoverageSummary,
    compute_plan_content_sha256,
    reconstruct_split_batch_plan,
    require_retained_coverage,
    verified_remaining_primary_batches,
)
from .v6_review_details import (
    detail_content_sha256,
    detail_operation_index,
    verified_detail_count,
)
from .v6_review_presentation import ReviewStyle, github_review_body
from .v6_throttle_resume import (
    ThrottleLedger,
    throttle_rerun_target,
    within_workflow_window,
)
from .v6_transport import (
    DEFAULT_MAX_IN_JOB_SLEEP_SECONDS,
    MAINTAINER_RERUN_COMMAND,
    DualCredentialGitHubClient,
    DualCredentialResponse,
    evaluate_throttle_wait,
    pause_throttled_wake,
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
_LOGGER = logging.getLogger(__name__)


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
    max_native_review_body_bytes: int = DEFAULT_MAX_NATIVE_REVIEW_BODY_BYTES
    max_native_review_inline_comments: int = DEFAULT_MAX_NATIVE_REVIEW_INLINE_COMMENTS
    fresh_analysis_context_loader: Callable[[], V6FreshAnalysisContext] | None = None
    fresh_analysis_context_loader_no_prior: (
        Callable[[], V6FreshAnalysisContext] | None
    ) = None
    review_remaining: bool = False
    full_rescan: bool = False
    required_throttle_checkpoint: GitHubThrottleCheckpoint | None = None
    requests_changes: (
        Callable[[UnresolvedResultRecord, BatchPlanRecord | None], bool] | None
    ) = None
    review_plan: BatchPlanRecord | None = None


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
        *(
            f"v6_batch_partial:{reason}"
            for reason in PARTIAL_BATCH_REASONS
            if reason != "unknown"
        ),
    }
)


@dataclass(frozen=True)
class _CollectedLedger:
    owners: tuple[OwnerMarkerRecord, ...]
    intents: tuple[WriteIntentRecord, ...]
    receipts: tuple[CompletionReceiptRecord, ...]
    non_submissions: tuple[NonSubmissionProofRecord, ...]
    holds: tuple[DurableHoldRecord, ...]
    unresolved_results: tuple[UnresolvedResultRecord, ...]
    hints: tuple[AdvisoryProgressHint, ...]
    app_marker_comments: tuple[PaginatedRecord, ...]
    review_writers: Mapping[WriteIntentRecord, _NativeReviewWriter]
    anchor_comment_id: int | None
    comment_ids_by_record_id: Mapping[str, int]
    owner_comment_ids_by_generation: Mapping[int, int]
    assessment_parts: tuple[ReassessmentPartRecord, ...] = ()
    result_parts: tuple[ResultPartRecord, ...] = ()
    result_manifests: tuple[ResultManifestRecord, ...] = ()
    batch_plans: tuple[BatchPlanRecord, ...] = ()
    batch_plan_parts: tuple[BatchPlanPartRecord, ...] = ()
    batch_plan_manifests: tuple[BatchPlanManifestRecord, ...] = ()
    batch_dispatches: tuple[BatchDispatchRecord, ...] = ()
    batch_attempts: tuple[BatchAttemptRecord, ...] = ()
    batch_outputs: tuple[BatchOutputRecord, ...] = ()
    malformed_app_markers: tuple[tuple[int | None, str], ...] = ()

    def verified_plan_and_prompts(
        self, *, operation_id: str, pr_head_sha: str
    ) -> tuple[BatchPlanRecord, str, dict[str, str]] | None:
        """Return the unique verified batch plan, digest, and prompt digests or ``None``."""

        plans = [
            p
            for p in self.batch_plans
            if p.operation_id == operation_id and p.pr_head_sha == pr_head_sha
        ]
        for manifest in self.batch_plan_manifests:
            if (
                manifest.operation_id == operation_id
                and manifest.pr_head_sha == pr_head_sha
            ):
                try:
                    plans.append(
                        reconstruct_split_batch_plan(
                            manifest_rec=manifest, plan_parts=self.batch_plan_parts
                        )
                    )
                except ReviewInputError:
                    return None
        if not plans or any(p != plans[0] for p in plans):
            return None
        plan = plans[0]
        plan_sha = canonical_sha256(record_to_dict(plan))
        prompts = {b["batch_id"]: canonical_sha256(dict(b)) for b in plan.batches}
        if len(prompts) != len(plan.batches):
            return None
        return plan, plan_sha, prompts

    def _confirmed_batch_attempts(
        self,
        hold: DurableHoldRecord,
        *,
        plan_sha: str,
        dispatched: Mapping[tuple[str, int], BatchDispatchRecord],
    ) -> dict[tuple[str, int], BatchAttemptRecord] | None:
        """Return unambiguous attempt markers for ``dispatched`` or ``None`` on conflict."""
        attempts: dict[tuple[str, int], BatchAttemptRecord] = {}
        for attempt in self.batch_attempts:
            key = (attempt.batch_id, attempt.attempt)
            if (
                attempt.operation_id != hold.operation_id
                or attempt.plan_sha256 != plan_sha
                or key not in dispatched
            ):
                continue
            if key in attempts and attempts[key] != attempt:
                return None
            if any(
                output.operation_id == hold.operation_id
                and output.plan_sha256 == plan_sha
                and (output.batch_id, output.attempt) == key
                for output in self.batch_outputs
            ):
                return None
            attempts[key] = attempt
        return attempts

    def prior_analysis_hold(
        self,
        hold: DurableHoldRecord,
        *,
        slot_key: str | None,
        generation: int | None,
        head_sha: str | None,
        operation_id: str,
        fresh_pull_request_review: bool,
        allow_same_head_rescan: bool = False,
        allow_same_head_review_remaining: bool = False,
    ) -> bool:
        """Scope an old analysis stop to its own plan. Native writes reconcile separately.

        ``generation`` must be bounded strictly below any newly admitted generation
        (for example ``effective_old_gen`` during takeover or ``request.generation - 1``
        inside ``run_recovery``) so a newly written current-generation owner never clears
        an earlier hold under ``allow_same_head_rescan=False``.
        """
        if (
            hold.reason_code not in _ANALYSIS_STOP_HOLD_REASON_CODES
            or slot_key != hold.slot_key
            or generation is None
            or hold.generation > generation
            or head_sha is None
            or hold.operation_id == operation_id
        ):
            return False
        same_head_resumable = (
            allow_same_head_review_remaining
            and hold.reason_code in RESUMABLE_ANALYSIS_HOLD_REASON_CODES
        )
        superseded_by_same_head_rescan = hold.pr_head_sha == head_sha and any(
            owner.slot_key == slot_key
            and hold.generation < owner.generation <= generation
            and owner.pr_head_sha == hold.pr_head_sha
            and _RESCAN_OWNER_OPERATION_RE.fullmatch(owner.operation_id) is not None
            and owner.operation_id not in {hold.operation_id, operation_id}
            for owner in self.owners
        )
        if (
            hold.pr_head_sha == head_sha
            and not allow_same_head_rescan
            and not same_head_resumable
            and not superseded_by_same_head_rescan
        ):
            return False
        if not any(
            owner.slot_key == slot_key
            and owner.generation == hold.generation
            and owner.lease_epoch == hold.lease_epoch
            and owner.pr_head_sha == hold.pr_head_sha
            and _owner_matches_prior_analysis_hold_operation(owner, hold)
            for owner in self.owners
        ):
            return False
        # A later attested writer on another head keeps this historical marker
        # from blocking subsequent takeovers after the initial full review.
        # A strictly later attested same-head rescan owner already cleared it
        # for subsequent same-head continuation or maintainer commands.
        if (
            not fresh_pull_request_review
            and not allow_same_head_rescan
            and not same_head_resumable
            and not superseded_by_same_head_rescan
            and not any(
                owner.slot_key == slot_key
                and hold.generation < owner.generation <= generation
                and owner.pr_head_sha != hold.pr_head_sha
                for owner in self.owners
            )
        ):
            return False
        if hold.reason_code in _ACCOUNTED_UNVERIFIED_BATCH_HOLD_REASONS:
            return self._accounted_unverified_batch_hold(hold)
        plan_info = self.verified_plan_and_prompts(
            operation_id=hold.operation_id,
            pr_head_sha=hold.pr_head_sha,
        )
        if plan_info is None:
            return False
        plan, plan_sha, prompts = plan_info
        dispatched: dict[tuple[str, int], BatchDispatchRecord] = {}
        for d in self.batch_dispatches:
            if d.operation_id != hold.operation_id or d.generation != hold.generation:
                continue
            key = (d.batch_id, d.attempt)
            if (
                d.plan_sha256 != plan_sha
                or d.prompt_sha256 != prompts.get(d.batch_id)
                or (key in dispatched and dispatched[key] != d)
            ):
                return False
            dispatched[key] = d
        if not dispatched:
            return False
        if len(hold.missing_evidence) == 2:
            evidence, diag_evidence = hold.missing_evidence
            if not evidence.startswith(
                "batch_attempt:"
            ) or not diag_evidence.startswith("diagnostic:"):
                return False
            attempts = self._confirmed_batch_attempts(
                hold, plan_sha=plan_sha, dispatched=dispatched
            )
            if attempts is None:
                return False
            expected_diag = diag_evidence.removeprefix("diagnostic:")
            return any(
                a.diagnostic == expected_diag
                and hold.reason_code != a.diagnostic
                and not a.diagnostic.startswith("v6_batch_unverified:")
                and a.diagnostic not in _NON_ANALYSIS_HOLD_BLOCKERS
                and evidence
                == (
                    f"batch_attempt:{a.batch_id}:attempt:{a.attempt}:calls:{a.provider_calls}:status:{a.status}"
                )
                for a in attempts.values()
            )
        if len(hold.missing_evidence) != 1:
            return False
        evidence = hold.missing_evidence[0]
        if evidence.startswith("batch_attempt:"):
            attempts = self._confirmed_batch_attempts(
                hold, plan_sha=plan_sha, dispatched=dispatched
            )
            if attempts is None:
                return False
            return any(
                a.diagnostic == hold.reason_code
                and evidence
                == (
                    f"batch_attempt:{a.batch_id}:attempt:{a.attempt}:calls:{a.provider_calls}:status:{a.status}"
                )
                for a in attempts.values()
            )
        if hold.reason_code == "v6_batch_continuation_unverified":
            attempts = self._confirmed_batch_attempts(
                hold, plan_sha=plan_sha, dispatched=dispatched
            )
            if attempts is None:
                return False
            return any(
                a.record_id == evidence
                and (
                    a.diagnostic == "v6_batch_continuation_unverified"
                    or a.confirmed_analysis_stop
                )
                for a in attempts.values()
            )
        if hold.reason_code == "ambiguous_batch_inference_outcome":
            return any(
                evidence
                in {
                    f"batch_dispatch:{bid}:attempt:{attempt_no}",
                    f"batch_hunk_coverage:{bid}",
                    f"batch_output_parts:{bid}",
                }
                for bid, attempt_no in dispatched
            )
        if hold.reason_code == "review_provider_call_budget_exhausted":
            if plan.primary_call_budget:
                outcomes: tuple[BatchOutputRecord | BatchAttemptRecord, ...] = (
                    *self.batch_outputs,
                    *self.batch_attempts,
                )
                paid = [r for r in outcomes if r.operation_id == plan.operation_id]
                if not paid:
                    return False
                latest = max(
                    paid,
                    key=lambda r: self.comment_ids_by_record_id.get(r.record_id, 0),
                )
                return (
                    _attempt_plan(self, latest) == plan
                    and latest.accounting is not None
                    and latest.accounting.usage.metered_calls
                    == plan.effective_provider_calls
                    and evidence
                    == f"primary_call_budget:{plan.effective_provider_calls}/{plan.effective_provider_calls}"
                )
            _, _, used = _summarize_operation_provider_calls(
                self, operation_id=hold.operation_id, plan_sha256=plan_sha
            )
            return (
                used >= plan.max_provider_calls
                and evidence == f"batch_budget:{used}/{plan.max_provider_calls}"
            )
        if hold.reason_code == "v6_batch_incomplete_coverage":
            return evidence.startswith(
                "missing reviewed coverage for expected hunk(s):"
            )
        return False

    def _accounted_unverified_batch_hold(self, hold: DurableHoldRecord) -> bool:
        """Prove the old dispatches stopped without granting credit for partial coverage."""
        stopped = next(
            (
                a
                for a in self.batch_attempts
                if a.operation_id == hold.operation_id
                and a.diagnostic == hold.reason_code
                and a.status == "partial"
                and hold.missing_evidence
                == (
                    f"batch_attempt:{a.batch_id}:attempt:{a.attempt}:calls:{a.provider_calls}:status:partial",
                )
            ),
            None,
        )
        if stopped is None:
            return False
        # Verifies the plan, prompt digests, charges and one outcome per dispatch.
        plan = _attempt_plan(self, stopped)
        if plan is None or plan.pr_head_sha != hold.pr_head_sha:
            return False
        charges: tuple[BatchOutputRecord | BatchAttemptRecord, ...] = (
            *self.batch_outputs,
            *self.batch_attempts,
        )
        outcomes = {
            (r.batch_id, r.attempt): r
            for r in charges
            if r.operation_id == hold.operation_id
        }
        ids = self.comment_ids_by_record_id
        hold_id = ids.get(hold.record_id, 0)
        for dispatch in self.batch_dispatches:
            if dispatch.operation_id != hold.operation_id:
                continue
            outcome = outcomes.get((dispatch.batch_id, dispatch.attempt))
            if outcome is None or dispatch.generation != hold.generation:
                return False
            dispatch_id = ids.get(dispatch.record_id, 0)
            outcome_id = ids.get(outcome.record_id, 0)
            if not 0 < dispatch_id < outcome_id < hold_id:
                return False
            if isinstance(outcome, BatchOutputRecord):
                if not _batch_output_has_complete_analysis_coverage(outcome):
                    return False
            elif outcome != stopped and not outcome.confirmed_analysis_stop:
                return False
        return True


_batch_output_has_complete_analysis_coverage = (
    batch_output_has_complete_analysis_coverage
)


def _attempt_plan(
    ledger: _CollectedLedger, attempt: BatchAttemptRecord | BatchOutputRecord
) -> BatchPlanRecord | None:
    """Resolve the authenticated plan and exact dispatch for a paid batch attempt."""
    plans = [p for p in ledger.batch_plans if p.operation_id == attempt.operation_id]
    manifests = [
        m for m in ledger.batch_plan_manifests if m.operation_id == attempt.operation_id
    ]
    if len(plans) + len(manifests) != 1:
        return None
    if manifests:
        try:
            plan = reconstruct_split_batch_plan(
                manifest_rec=manifests[0], plan_parts=ledger.batch_plan_parts
            )
        except ReviewInputError:
            return None
    else:
        plan = plans[0]
    if canonical_sha256(record_to_dict(plan)) != attempt.plan_sha256:
        return None
    planned = {b["batch_id"]: b for b in plan.batches}
    dispatches = [
        d for d in ledger.batch_dispatches if d.operation_id == plan.operation_id
    ]
    outcomes: tuple[BatchOutputRecord | BatchAttemptRecord, ...] = (
        *ledger.batch_outputs,
        *ledger.batch_attempts,
    )
    charges = [r for r in outcomes if r.operation_id == plan.operation_id]
    keys = {(d.batch_id, d.attempt) for d in dispatches}
    if (
        len(keys) != len(dispatches)
        or len(keys) != len(charges)
        or keys != {(r.batch_id, r.attempt) for r in charges}
        or (
            not plan.primary_call_budget
            and sum(r.provider_calls for r in charges) > plan.max_provider_calls
        )
        or any(r.plan_sha256 != attempt.plan_sha256 for r in charges)
        or any(
            d.plan_sha256 != attempt.plan_sha256
            or d.batch_id not in planned
            or d.prompt_sha256 != canonical_sha256(planned[d.batch_id])
            for d in dispatches
        )
    ):
        return None
    # A retry can carry a paid prefix. Each prior attempt must still have its
    # paired charge before the next authenticated dispatch in GitHub order.
    by_key = {(r.batch_id, r.attempt): r for r in charges}
    if plan.primary_call_budget:
        ids = ledger.comment_ids_by_record_id
        previous_accounting: BatchAccounting | None = None
        previous_end = 0
        for dispatch in sorted(dispatches, key=lambda r: ids.get(r.record_id, 0)):
            terminal = by_key[dispatch.batch_id, dispatch.attempt]
            before, after = dispatch.accounting, terminal.accounting
            start = ids.get(dispatch.record_id, 0)
            end = ids.get(terminal.record_id, 0)
            if (
                before is None
                or after is None
                or before.usage.decision_api_calls is None
                or before.deadline_ms != after.deadline_ms
                or after.usage.metered_calls > plan.effective_provider_calls
                or not previous_end < start < end
                or (previous_accounting is not None and previous_accounting != before)
            ):
                return None
            try:
                before.usage.require_successor(
                    after.usage, new_calls=terminal.provider_calls
                )
            except ReviewInputError:
                return None
            previous_accounting, previous_end = after, end
    for dispatch in dispatches:
        if dispatch.attempt > 1:
            previous = by_key.get((dispatch.batch_id, dispatch.attempt - 1))
            ids = ledger.comment_ids_by_record_id
            if (
                not isinstance(previous, BatchAttemptRecord)
                or not previous.confirmed_analysis_stop
                or not 0
                < ids.get(previous.record_id, 0)
                < ids.get(dispatch.record_id, 0)
            ):
                return None
    return plan


@dataclass
class _PriorBatchWindow:
    """Prior provider charges and the latest verified outcome for each batch."""

    base_calls: int
    provider_call_reserve: int = 0
    calls: int = 0
    primary_call_budget: bool | None = None
    started_at: float | None = None
    remaining_operations: frozenset[str] | None = None
    latest: dict[str, BatchAttemptRecord | BatchOutputRecord] = field(
        default_factory=dict
    )
    paid_dispatches: list[BatchDispatchRecord] = field(default_factory=list)
    paid_outcomes: list[BatchAttemptRecord | BatchOutputRecord] = field(
        default_factory=list
    )

    @property
    def call_limit(self) -> int:
        return self.base_calls + self.provider_call_reserve

    def restrict_to(self, plan: BatchPlanRecord) -> None:
        # A takeover cannot turn the remaining base or reserve into a new grant.
        self.base_calls = min(self.base_calls, plan.max_provider_calls)
        self.provider_call_reserve = min(
            self.provider_call_reserve, plan.provider_call_reserve
        )

    def add_outcomes(
        self,
        records: Iterable[BatchAttemptRecord | BatchOutputRecord],
        comment_ids: Mapping[str, int],
    ) -> str | None:
        """Keep the most recent authenticated outcome per batch in GitHub order."""
        for record in records:
            position = comment_ids.get(record.record_id)
            if position is None:
                return record.record_id
            previous = self.latest.get(record.batch_id)
            if previous is not None:
                previous_position = comment_ids[previous.record_id]
                if previous_position == position and previous != record:
                    return record.record_id
                if previous_position >= position:
                    continue
            self.latest[record.batch_id] = record
        return None


def _snapshot_plans(
    ledger: _CollectedLedger, context: V6FreshAnalysisContext
) -> list[BatchPlanRecord | BatchPlanManifestRecord]:
    plans: tuple[BatchPlanRecord | BatchPlanManifestRecord, ...] = (
        *ledger.batch_plans,
        *ledger.batch_plan_manifests,
    )
    return [
        p
        for p in plans
        if (
            p.pr_head_sha,
            p.base_sha,
            p.merge_base_sha,
            p.inventory_sha256,
            p.policy_digest,
            p.configuration_digest,
        )
        == (
            context.head_sha,
            context.base_sha,
            context.merge_base_sha,
            context.inventory_sha256,
            context.policy_digest,
            context.configuration_digest,
        )
    ]


def _reserve_plan_conflict(
    ledger: _CollectedLedger, context: V6FreshAnalysisContext, request: RecoveryRequest
) -> str | None:
    """A changed configuration must not hide charges on an unfinished review."""
    pending = {request.operation_id}
    if not request.full_rescan:
        published = {i.operation_id for i in ledger.intents} | {
            r.operation_id for r in ledger.receipts
        }
        pending.update(
            d.operation_id
            for d in ledger.batch_dispatches
            if d.operation_id not in published
        )
    plans: tuple[BatchPlanRecord | BatchPlanManifestRecord, ...] = (
        *ledger.batch_plans,
        *ledger.batch_plan_manifests,
    )
    for plan in plans:
        if (
            plan.operation_id in pending
            and (plan.provider_call_reserve or context.provider_call_reserve)
            and plan.pr_head_sha == context.head_sha
            and plan.base_sha == context.base_sha
            and plan.merge_base_sha == context.merge_base_sha
            and plan.inventory_sha256 == context.inventory_sha256
            and (
                plan.configuration_digest != context.configuration_digest
                or plan.policy_digest != context.policy_digest
            )
        ):
            return plan.record_id
    return None


def _checkpoint_context(
    ledger: _CollectedLedger,
    context: V6FreshAnalysisContext,
    *,
    operation_id: str | None = None,
) -> tuple[V6FreshAnalysisContext, str | None]:
    """Keep a snapshot's plan format stable across upgrades."""
    if not context.planned_batches or (
        not context.budgeted_discovery and context.request_window_bytes is None
    ):
        return context, None
    hunk_context = (
        replace(
            context,
            planned_batches=tuple(
                replace(batch, hunk_checkpoints=True)
                for batch in context.planned_batches
            ),
        )
        if context.budgeted_discovery
        else context
    )
    legacy_layout = tuple(batch.to_plan_dict() for batch in context.planned_batches)
    hunk_layout = tuple(batch.to_plan_dict() for batch in hunk_context.planned_batches)
    formats: set[bool] = set()
    legacy_packing: tuple[V6PlannedBatch, ...] | None = None
    for candidate in _snapshot_plans(ledger, context):
        try:
            plan = (
                reconstruct_split_batch_plan(
                    manifest_rec=candidate, plan_parts=ledger.batch_plan_parts
                )
                if isinstance(candidate, BatchPlanManifestRecord)
                else candidate
            )
        except ReviewInputError:
            # The normal plan reader handles incomplete or conflicting evidence.
            continue
        if plan.non_text_changes == context.non_text_changes:
            if plan.batches == legacy_layout:
                formats.add(False)
            elif plan.batches == hunk_layout:
                formats.add(True)
            elif (
                context.request_window_bytes is not None
                and plan.operation_id == operation_id
                and len(plan.batches) == len(context.planned_batches)
                and all(
                    "request_packing" not in entry
                    and type(entry.get("prompt_bytes")) is int
                    and 0 <= entry["prompt_bytes"] <= 4_194_304
                    for entry in plan.batches
                )
            ):
                original = tuple(
                    replace(
                        batch,
                        input_window_bytes=None,
                        sized_request_bytes=None,
                        prompt_bytes=entry["prompt_bytes"],
                        hunk_checkpoints=entry.get("checkpoint_format") == "hunks-v1",
                    )
                    for batch, entry in zip(
                        context.planned_batches, plan.batches, strict=True
                    )
                )
                if plan.batches == tuple(batch.to_plan_dict() for batch in original):
                    if legacy_packing is not None and legacy_packing != original:
                        return hunk_context, plan.record_id
                    legacy_packing = original
        if len(formats) > 1 or (formats and legacy_packing is not None):
            return hunk_context, plan.record_id
    if legacy_packing is not None:
        # Keep exact v1 batch identity for output adoption. The current
        # operation window remains available to enforce verified allowances.
        return replace(context, planned_batches=legacy_packing), None
    # A pre-upgrade reader could resume a legacy plan using whole batches.
    # Keep that plan's semantics for every operation on its exact layout.
    return (context if False in formats else hunk_context), None


def _retain_prior_window(
    ledger: _CollectedLedger,
    context: V6FreshAnalysisContext,
    operation_id: str,
    window: _PriorBatchWindow,
    *,
    review_remaining: bool,
) -> str | None:
    """Keep completed batches and charges, returning a record ID on uncertainty."""
    candidates = _snapshot_plans(ledger, context)
    expected_hunks = {
        b.batch_id: set(b.primary_hunk_ids) for b in context.planned_batches
    }
    settled_operations: set[str] = set()
    for op in dict.fromkeys(p.operation_id for p in candidates):
        if op == operation_id:
            continue
        # Native publication has its own idempotency and reconciliation path.
        if any(i.operation_id == op for i in ledger.intents) or any(
            r.operation_id == op for r in ledger.receipts
        ):
            continue
        attempts = [a for a in ledger.batch_attempts if a.operation_id == op]
        outputs = [o for o in ledger.batch_outputs if o.operation_id == op]
        if review_remaining and not any(a.confirmed_analysis_stop for a in attempts):
            # Legacy coverage without a paired dispatch follows the existing
            # remaining-work reader; it cannot establish a newer paid window.
            if (
                attempts
                or not outputs
                or not any(d.operation_id == op for d in ledger.batch_dispatches)
            ):
                continue
        outcomes: list[BatchAttemptRecord | BatchOutputRecord] = [*attempts, *outputs]
        if not outcomes:
            missing = next(
                (d for d in ledger.batch_dispatches if d.operation_id == op), None
            )
            if missing is not None:
                return missing.record_id
            continue
        plan = _attempt_plan(ledger, outcomes[0])
        if plan is None:
            return outcomes[0].record_id
        if canonical_sha256(plan.batches) != canonical_sha256(
            [b.to_plan_dict() for b in context.planned_batches]
        ) or canonical_sha256(plan.non_text_changes) != canonical_sha256(
            context.non_text_changes
        ):
            if plan.provider_call_reserve or context.provider_call_reserve:
                return plan.record_id
            continue
        if context.request_window_bytes is not None and not review_remaining:
            # A follow-on allowance can replay bounded primary receipts. Post-
            # batch receipts belong to their original output and operation.
            # Adopting primary coverage cannot reopen already-spent post work.
            deferred_calls, deferred_unknown, _ = deferred_decision_call_summary(
                ledger.assessment_parts, op
            )
            post_calls, post_unknown = _retained_post_batch_cost(ledger, op)
            if (
                deferred_calls
                or deferred_unknown
                or post_calls
                or post_unknown
                or _carried_finding_intents(ledger, op)
            ):
                return plan.record_id
        for out in outputs:
            if not _batch_output_has_complete_analysis_coverage(out) or set(
                out.hunk_ids_reviewed
            ) != expected_hunks.get(out.batch_id):
                return out.record_id
        for attempt in attempts:
            if not attempt.confirmed_analysis_stop:
                return attempt.record_id
        invalid = window.add_outcomes(outcomes, ledger.comment_ids_by_record_id)
        if invalid is not None:
            return invalid
        settled_operations.add(op)
        if not review_remaining:
            if window.primary_call_budget not in (None, plan.primary_call_budget):
                return plan.record_id
            window.primary_call_budget = plan.primary_call_budget
            for owner in ledger.owners:
                if owner.operation_id == op:
                    acquired = datetime.fromisoformat(owner.acquired_at).timestamp()
                    window.started_at = min(acquired, window.started_at or acquired)
            window.calls += sum(r.provider_calls for r in outcomes)
            window.restrict_to(plan)
            window.paid_dispatches.extend(
                d for d in ledger.batch_dispatches if d.operation_id == op
            )
            window.paid_outcomes.extend(outcomes)

    if review_remaining and window.latest:
        # A completed review closes its window. A later independently verified
        # plan with settled work can be continued without borrowing old coverage.
        comment_ids = ledger.comment_ids_by_record_id
        starts = {p.operation_id: comment_ids.get(p.record_id, 0) for p in candidates}
        receipts = [
            comment_ids.get(r.record_id, 0)
            for r in ledger.receipts
            if r.operation_id in starts
        ]
        if (
            receipts
            and all(receipts)
            and all(starts.values())
            and len(starts) == len(candidates)
        ):
            last_publication = max(receipts)
            later = frozenset(
                op for op in settled_operations if starts[op] > last_publication
            )
            if later:
                window.remaining_operations = later
                window.latest = {
                    bid: r
                    for bid, r in window.latest.items()
                    if r.operation_id in later
                }
    return None


_HOLD_BLOCKER_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,127}$")


def _sanitize_attempt_diagnostic(raw_diagnostic: Any) -> str:
    """Normalize arbitrary failure diagnostics to a bounded single-line marker field."""

    if not isinstance(raw_diagnostic, str):
        return "v6_batch_inference_failed"
    collapsed = " ".join(redact_secrets(raw_diagnostic).splitlines()).strip()
    if not collapsed:
        return "v6_batch_inference_failed"
    return collapsed[:256].strip() or "v6_batch_inference_failed"


def _ambiguous_batch_dispatch_guidance(exc: Exception | None = None) -> str:
    """Describe the boundary without leaking arbitrary exception text or inferring spend."""
    if exc is None:
        cause = "No cause was recorded for this attempt."
    else:
        if isinstance(exc, TimeoutError):
            category = "timeout_exception"
        elif isinstance(exc, ConnectionError):
            category = "connection_exception"
        elif isinstance(exc, RuntimeError):
            category = "runtime_error"
        elif isinstance(exc, ValueError):
            category = "value_error"
        else:
            category = "unexpected_exception"
        cause = (
            f"Cause category: `{category}` while executing the dispatched batch. "
            "This does not establish whether a model request started."
        )
    return (
        "The PR records a batch dispatch but no verified terminal result. "
        f"{cause} "
        "Do not retry this dispatch or accept the missing coverage as verified. "
        "Check the original Actions run and PR ledger for a matching terminal record. "
        "If none can be verified, keep the hold and review the uncovered changes manually."
    )


def _normalize_hold_blocker(
    raw_code: Any, *, default: str = "v6_batch_inference_failed"
) -> str:
    """Return a clean blocker identifier, falling back when raw_code is free-form prose."""

    if isinstance(raw_code, str) and _HOLD_BLOCKER_CODE_RE.fullmatch(raw_code):
        return raw_code
    return default


def _redact_json_strings(value: Any) -> Any:
    """Redact secret-like token patterns from string values while preserving dict keys."""

    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, Mapping):
        return {k: _redact_json_strings(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return tuple(_redact_json_strings(item) for item in value)
    if isinstance(value, list):
        return [_redact_json_strings(item) for item in value]
    return value


def _redact_batch_result_secrets(batch_res: ReviewResult) -> ReviewResult:
    """Scrub token-like substrings from LLM prose before persisting batch output."""

    return replace(
        batch_res,
        summary=redact_secrets(batch_res.summary),
        comments=tuple(
            replace(
                c,
                body=redact_secrets(c.body),
                symbol=redact_secrets(c.symbol) if c.symbol is not None else None,
                defect_kind=(
                    redact_secrets(c.defect_kind) if c.defect_kind is not None else None
                ),
                evidence_id=(
                    redact_secrets(c.evidence_id) if c.evidence_id is not None else None
                ),
            )
            for c in batch_res.comments
        ),
        decision_pass=(
            _redact_json_strings(batch_res.decision_pass)
            if batch_res.decision_pass is not None
            else None
        ),
    )


# Qualify the missing result with the tracker's confirmed dispatch count. This
# is an accounting witness in the existing checksummed hold, not a new result
# or authority to continue. Older readers still recognize the exact hold schema.
_MISSING_MENTION_AFTER_CALLS = "retained_mention_result:after_provider_calls:"
_MENTION_COST_WITNESSES = {
    f"{_MISSING_MENTION_AFTER_CALLS}{n}": n
    for n in range(1, RESOURCE_BUDGET_MAX_PROVIDER_CALLS_CEILING + 1)
}


def _held_mention_calls(
    collected: _CollectedLedger, operation_id: str
) -> list[int | None]:
    owners = {
        (o.slot_key, o.generation, o.lease_epoch, o.pr_head_sha)
        for o in collected.owners
        if o.operation_id == operation_id
    }
    counts: list[int | None] = []
    for hold in collected.holds:
        if (
            hold.operation_id != operation_id
            or (hold.slot_key, hold.generation, hold.lease_epoch, hold.pr_head_sha)
            not in owners
        ):
            continue
        counts.extend(
            _MENTION_COST_WITNESSES.get(e)
            for e in hold.missing_evidence
            if e.startswith(_MISSING_MENTION_AFTER_CALLS)
        )
    return counts


# This App-authored result metadata records the verifier/association calls made
# *after* all batch outputs were sealed. It is not an input-evidence requirement
# and confers no authority to submit, clear a finding, retry or approve.
_POST_BATCH_CALLS = "v6:post_batch_provider_calls:"
_POST_BATCH_PRIMARY_CALLS = "v6:post_batch_primary_calls:"
# Storage digit-width bound for serialized deferred + verify post-batch call counts
# (Decision API calls are not capped by primary_limit).
_MAX_POST_BATCH_CALL_COUNT_DIGITS = 7
_POST_BATCH_COST_WITNESSES = {
    f"{_POST_BATCH_CALLS}{n}": n
    for n in range(RESOURCE_BUDGET_MAX_PROVIDER_CALLS_CEILING + 1)
}


_CARRIED_FINDING_PREFIX = "carried-finding-intent:"


def _carried_finding_intents(
    collected: _CollectedLedger, operation_id: str
) -> tuple[str, ...]:
    return tuple(
        part.record_id
        for part in collected.assessment_parts
        if part.operation_id == operation_id
        and part.record_id.startswith(f"{_CARRIED_FINDING_PREFIX}{operation_id}:")
    )


def _retained_post_batch_cost(
    collected: _CollectedLedger, operation_id: str
) -> tuple[int, bool]:
    charges: dict[tuple[str, str], int] = {}
    primary_charges: dict[tuple[str, str], int] = {}
    plans: tuple[BatchPlanRecord | BatchPlanManifestRecord, ...] = (
        *collected.batch_plans,
        *collected.batch_plan_manifests,
    )
    primary_limit = min(
        (
            plan.effective_provider_calls
            for plan in plans
            if plan.operation_id == operation_id and plan.primary_call_budget
        ),
        default=None,
    )
    unknown = False
    results: tuple[UnresolvedResultRecord | ResultManifestRecord, ...] = (
        *collected.unresolved_results,
        *collected.result_manifests,
    )
    for record in results:
        if record.operation_id != operation_id:
            continue
        tags = [
            t
            for t in record.required_evidence_digests
            if t.startswith(_POST_BATCH_CALLS)
        ]
        if not tags:
            # Legacy reviews did not record post-batch verification spend.
            # verify_context_carried_forward_fixes returns ({}, 0) unless prior
            # findings exist, so an inline validated-inputs-v1 first-review
            # envelope (no prior_head_sha or prior-finding history fields) has
            # 0 post-batch spend; any prior-finding inline review, non-v6/empty
            # inline batch result, or partition root without a witness is unknown.
            has_batch_plan = any(
                r.operation_id == operation_id for r in collected.batch_plans
            ) or any(
                r.operation_id == operation_id for r in collected.batch_plan_manifests
            )
            if primary_limit is not None:
                unknown = True
                continue
            if isinstance(record, UnresolvedResultRecord):
                has_v6_rows = bool(record.findings_payload) and all(
                    isinstance(row, Mapping)
                    and row.get("finding_classification") == V6_FINDING_CLASSIFICATION
                    for row in record.findings_payload
                )
                has_prior_context = any(
                    isinstance(row, Mapping)
                    and (
                        bool(row.get("prior_head_sha"))
                        or bool(row.get("prior_finding_dispositions"))
                        or bool(row.get("carried_forward_findings"))
                    )
                    for row in record.findings_payload
                )
                if has_v6_rows and not has_prior_context:
                    continue
                unknown |= has_prior_context or has_batch_plan
            else:
                # A legacy partition root alone cannot prove there were no prior findings.
                unknown |= has_batch_plan
            continue
        # Inline records and partition roots represent the same logical result.
        # Their IDs differ only by the storage prefix. Identical copies are not spend.
        key = (record.pr_head_sha, record.record_id.partition(":")[2])
        if primary_limit is not None:
            primary_tags = [
                tag.removeprefix(_POST_BATCH_PRIMARY_CALLS)
                for tag in record.required_evidence_digests
                if tag.startswith(_POST_BATCH_PRIMARY_CALLS)
            ]
            raw_total = tags[0].removeprefix(_POST_BATCH_CALLS)
            if (
                len(tags) != 1
                or len(primary_tags) != 1
                # Every admitted request has at least one wire byte. Use a
                # storage bound, not a second call cap for the Decision API.
                or len(raw_total) > _MAX_POST_BATCH_CALL_COUNT_DIGITS
                or not re.fullmatch(r"0|[1-9][0-9]*", raw_total)
                or not re.fullmatch(r"0|[1-9][0-9]?", primary_tags[0])
            ):
                unknown = True
                continue
            count = int(raw_total)
            primary = int(primary_tags[0])
            if not primary <= min(primary_limit, count) or (
                key in primary_charges and primary_charges[key] != primary
            ):
                unknown = True
                continue
            primary_charges[key] = primary
        else:
            if len(tags) != 1 or tags[0] not in _POST_BATCH_COST_WITNESSES:
                unknown = True
                continue
            count = _POST_BATCH_COST_WITNESSES[tags[0]]
        if key in charges and charges[key] != count:
            unknown = True
        charges[key] = max(charges.get(key, 0), count)
    return sum(charges.values()), unknown


def _summarize_operation_provider_calls(
    collected: _CollectedLedger,
    *,
    operation_id: str,
    plan_sha256: str | None = None,
) -> tuple[int | None, bool, int]:
    """Return ``(known_total, total_unknown, conservative_budget_used)`` for an operation.

    Distinguishes verified zero-call records (``provider_calls == 0``),
    counted calls, and unresolved dispatches with missing outcome records
    (``total_unknown = True``). Unknown dispatches never synthesize ``0`` and
    still reserve at least ``1`` call against the conservative batch budget.
    """

    if _MENTION_EFFECT.fullmatch(operation_id):
        counts = [
            entry.get("provider_calls")
            if entry.get("provider_calls") != 0 or is_zero_call_deferral(entry)
            else None
            for record in collected.unresolved_results
            if record.operation_id == operation_id
            for entry in record.findings_payload
            if isinstance(entry, Mapping)
            and entry.get("schema") == "reviewsensei:v6:mention-reply:v1"
        ]
        counts.extend(_held_mention_calls(collected, operation_id))
        if (
            counts
            and type(counts[0]) is int
            and counts[0] >= 0
            and all(type(count) is int and count == counts[0] for count in counts)
        ):
            return counts[0], False, counts[0]
        if (
            counts
            or any(o.operation_id == operation_id for o in collected.owners)
            or any(h.operation_id == operation_id for h in collected.holds)
        ):
            return None, True, 1
    dispatches = [
        d
        for d in collected.batch_dispatches
        if d.operation_id == operation_id
        and (plan_sha256 is None or d.plan_sha256 == plan_sha256)
    ]
    outputs = [
        o
        for o in collected.batch_outputs
        if o.operation_id == operation_id
        and (plan_sha256 is None or o.plan_sha256 == plan_sha256)
    ]
    attempts = [
        a
        for a in collected.batch_attempts
        if a.operation_id == operation_id
        and (plan_sha256 is None or a.plan_sha256 == plan_sha256)
    ]
    recorded_calls_by_key: dict[tuple[str, int], int] = {}
    for out_rec in outputs:
        key = (out_rec.batch_id, out_rec.attempt)
        recorded_calls_by_key[key] = (
            max(recorded_calls_by_key[key], out_rec.provider_calls)
            if key in recorded_calls_by_key
            else out_rec.provider_calls
        )
    for att_rec in attempts:
        key = (att_rec.batch_id, att_rec.attempt)
        recorded_calls_by_key[key] = (
            max(recorded_calls_by_key[key], att_rec.provider_calls)
            if key in recorded_calls_by_key
            else att_rec.provider_calls
        )
    dispatch_keys = {(d.batch_id, d.attempt) for d in dispatches}
    unknown_dispatch_keys = dispatch_keys - set(recorded_calls_by_key)
    known_sum = sum(recorded_calls_by_key.values())
    # Batch-window accounting is intentionally batch-only. An already retained
    # result is reused before the engine ever considers additional batch work.
    deferred_calls, deferred_unknown, _ = deferred_decision_call_summary(
        collected.assessment_parts, operation_id
    )
    if plan_sha256 is None:
        post_calls, post_unknown = _retained_post_batch_cost(collected, operation_id)
        has_retained_result = any(
            r.operation_id == operation_id for r in collected.unresolved_results
        ) or any(r.operation_id == operation_id for r in collected.result_manifests)
        # Retained results already record deferred_total_calls + verify_calls in _POST_BATCH_CALLS.
        known_sum += (
            max(post_calls, deferred_calls)
            if has_retained_result
            else post_calls + deferred_calls
        )
    else:
        post_calls, post_unknown = 0, False
        known_sum += deferred_calls
    carried_unknown = (
        bool(_carried_finding_intents(collected, operation_id))
        and not any(
            r.operation_id == operation_id for r in collected.unresolved_results
        )
        and not any(r.operation_id == operation_id for r in collected.result_manifests)
    )
    if unknown_dispatch_keys or post_unknown or deferred_unknown or carried_unknown:
        return (
            None,
            True,
            known_sum
            + len(unknown_dispatch_keys)
            + int(deferred_unknown)
            + int(carried_unknown),
        )
    return known_sum, False, known_sum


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


def _assert_target_pr_binding(
    request: RecoveryRequest,
    *,
    path: str,
) -> None:
    """Refuse any cross-repository or cross-PR mutation despite repo-scoped tokens."""

    proof = request.ownership_proof
    if (
        proof.repository_id != request.repository_id
        or proof.pull_request != request.pull_request
    ):
        raise StaleWriterOwnershipError(
            "writer ownership proof target mismatch: "
            f"proof=({proof.repository_id},{proof.pull_request}) != "
            f"request=({request.repository_id},{request.pull_request})",
            diagnostic="v6_cross_pr_write_refused",
        )
    if request.owner_marker is not None and (
        request.owner_marker.pr_head_sha != proof.pr_head_sha
        or (
            request.slot_key is not None
            and request.owner_marker.slot_key != request.slot_key
        )
    ):
        raise StaleWriterOwnershipError(
            "owner_marker binding does not match active lease slot/head",
            diagnostic="v6_cross_pr_write_refused",
        )

    parsed_path = urlsplit(path).path
    if parsed_path == "/graphql":
        return
    expected_prefix = f"/repos/{request.owner}/{request.repo}/"
    if not parsed_path.startswith(expected_prefix):
        raise StaleWriterOwnershipError(
            f"refusing mutation outside leased repository {request.owner}/{request.repo}: {parsed_path!r}",
            diagnostic="v6_cross_pr_write_refused",
        )
    pr_match = _PR_SCOPED_PATH_RE.match(parsed_path)
    if pr_match is not None and int(pr_match.group(4)) != request.pull_request:
        raise StaleWriterOwnershipError(
            f"refusing cross-PR mutation targeting PR #{pr_match.group(4)} "
            f"under lease for PR #{request.pull_request}",
            diagnostic="v6_cross_pr_write_refused",
        )


def verify_writer_ownership(
    proof: WriterOwnershipProof,
    *,
    live_repository_id: int,
    live_pull_request: int,
    live_pr_head_sha: str,
    active_writer_epoch: int,
    pr_state: str = "open",
    active_run_id: int | None = None,
    active_run_attempt: int | None = None,
    run_status: str | None = None,
    allow_head_mismatch: bool = False,
) -> None:
    """Fail closed unless ``proof`` proves exclusive ownership against live PR state."""

    if not isinstance(proof, WriterOwnershipProof):
        raise TypeError("proof must be a WriterOwnershipProof")
    if not proof.verified_by_broker:
        raise StaleWriterOwnershipError(
            f"writer ownership proof for {proof.operation_id!r} was not verified by broker",
            diagnostic="v6_unverified_writer_proof",
        )
    if (
        proof.repository_id != live_repository_id
        or proof.pull_request != live_pull_request
    ):
        raise StaleWriterOwnershipError(
            "writer ownership proof target mismatch: expected "
            f"repo={live_repository_id}/pr={live_pull_request}, got "
            f"repo={proof.repository_id}/pr={proof.pull_request}",
            diagnostic="v6_writer_target_mismatch",
        )
    if pr_state.lower() != "open":
        raise StaleWriterOwnershipError(
            f"refusing write to non-open PR state {pr_state!r}",
            diagnostic="v6_pr_not_open",
        )
    if not allow_head_mismatch and proof.pr_head_sha != live_pr_head_sha:
        raise StaleWriterOwnershipError(
            f"stale writer head SHA {proof.pr_head_sha} != live {live_pr_head_sha}",
            diagnostic="v6_stale_writer_head",
        )
    if proof.writer_epoch != active_writer_epoch:
        raise StaleWriterOwnershipError(
            f"superseded writer epoch {proof.writer_epoch} != active {active_writer_epoch}",
            diagnostic="v6_superseded_writer_epoch",
        )
    if active_run_id is not None and proof.run_id != active_run_id:
        raise StaleWriterOwnershipError(
            f"superseded writer run_id {proof.run_id} != active {active_run_id}",
            diagnostic="v6_superseded_writer_run",
        )
    if active_run_attempt is not None and proof.run_attempt != active_run_attempt:
        raise StaleWriterOwnershipError(
            f"superseded writer run_attempt {proof.run_attempt} != active {active_run_attempt}",
            diagnostic="v6_superseded_writer_attempt",
        )
    if run_status is not None and run_status.lower() in {
        "completed",
        "cancelled",
        "failure",
        "timed_out",
    }:
        raise StaleWriterOwnershipError(
            f"writer run {proof.run_id} is already terminal ({run_status})",
            diagnostic="v6_terminal_writer_run",
        )


def _confirmed_immutable_comment(
    comments: Iterable[Mapping[str, Any]],
    record: V6LedgerRecord,
    *,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
    inferred_bot_user_id: int | None = None,
) -> Mapping[str, Any] | None:
    """Find the unique authenticated comment for the exact immutable record in a complete PR scan."""
    record_id = getattr(record, "record_id", None)
    if record_id is None:
        return None
    marker = format_v6_record_marker(record)
    found = None
    for comment in comments:
        body = comment.get("body")
        if not isinstance(body, str) or not verify_app_authored_record(
            comment,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
            inferred_bot_user_id=inferred_bot_user_id,
        ):
            continue
        try:
            records = extract_v6_record_markers(body, strict=True)
        except ReviewInputError:
            return None
        for candidate in records:
            if getattr(candidate, "record_id", None) != record_id:
                continue
            cid = comment.get("id")
            if (
                found is not None
                or candidate != record
                or marker not in body.splitlines()
                or type(cid) is not int
                or cid <= 0
            ):
                return None
            found = comment
    return found


def _exact_ledger_marker_at(
    comments: Sequence[PaginatedRecord],
    *,
    request: RecoveryRequest,
    record: V6LedgerRecord,
    comment_id: int,
) -> bool:
    found = _confirmed_immutable_comment(
        (item.payload for item in comments),
        record,
        expected_app_id=request.expected_app_id,
        expected_bot_login=request.expected_bot_login,
        expected_bot_user_id=request.expected_bot_user_id,
    )
    return found is not None and found["id"] == comment_id


def confirm_publication_record(
    client: DualCredentialGitHubClient,
    *,
    post: Callable[[], DualCredentialResponse],
    record: WriteIntentRecord
    | OwnerMarkerRecord
    | NonSubmissionProofRecord
    | CompletionReceiptRecord,
    comment_path: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    now_epoch: float | None,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
    inferred_bot_user_id: int | None = None,
) -> Mapping[str, Any]:
    """Submit once and require the intended authenticated ledger record before proceeding."""
    try:
        response = post()
        verify_write_response_readback(
            response,
            expected_marker=record,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
            inferred_bot_user_id=inferred_bot_user_id,
        )
        return response.body
    except (_AmbiguousWriteOutcomeError, GitHubHTTPTransientError, OSError):
        pass

    # A fresh complete PR read can confirm a write even if its response had no authorship.
    # The cached admission snapshot predates this submission.
    try:
        comments = v6_maintainer_commands.read_maintainer_surface(
            client,
            endpoint_id="pr_issue_comments",
            path=comment_path,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            now_epoch=now_epoch,
        )
    except (ReviewSenseiError, OSError) as exc:
        raise _UnconfirmedLedgerRecord(
            f"PR readback unavailable for {record.record_id}",
            diagnostic="v6_ledger_write_unconfirmed",
        ) from exc
    confirmed = _confirmed_immutable_comment(
        comments,
        record,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
        inferred_bot_user_id=inferred_bot_user_id,
    )
    if confirmed is None:
        raise _UnconfirmedLedgerRecord(
            f"expected one authenticated PR record for {record.record_id}",
            diagnostic="v6_ledger_write_unconfirmed",
        )
    if client.throttle_ledger is not None:
        client.throttle_ledger.confirm_writes(
            confirmed, submitted={(format_v6_record_marker(record), None)}
        )
    return confirmed


def verify_write_response_readback(
    response: DualCredentialResponse,
    *,
    expected_marker: V6LedgerRecord | None = None,
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
    inferred_bot_user_id: int | None = None,
    expected_operation_id: str | None = None,
    expected_payload_sha256: str | None = None,
) -> str | int:
    """Validate a ``200``/``201`` mutation response directly without a readback GET."""

    if response.status not in (200, 201):
        raise _AmbiguousWriteOutcomeError(
            f"unexpected mutation HTTP status {response.status}"
        )
    body = response.body
    if not isinstance(body, Mapping):
        raise _AmbiguousWriteOutcomeError(
            "mutation response body is not a JSON mapping"
        )

    effect_id = body.get("id")
    if type(effect_id) is int:
        if effect_id <= 0:
            raise _AmbiguousWriteOutcomeError(
                f"invalid numeric effect id in response: {effect_id!r}"
            )
    elif not isinstance(effect_id, str) or not effect_id.strip():
        raise _AmbiguousWriteOutcomeError(
            f"missing effect id in {response.status} mutation response"
        )

    resp_body_text = body.get("body")
    if expected_marker is not None:
        if type(effect_id) is not int or not verify_app_authored_record(
            body,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
            inferred_bot_user_id=inferred_bot_user_id,
        ):
            raise _AmbiguousWriteOutcomeError(
                "ledger write response has no authenticated comment ID"
            )
        if not isinstance(resp_body_text, str):
            raise _AmbiguousWriteOutcomeError(
                "mutation response missing body text for marker verification"
            )
        expected_marker_str = format_v6_record_marker(expected_marker)
        if expected_marker_str not in resp_body_text.splitlines():
            raise _AmbiguousWriteOutcomeError(
                "mutation response body does not match written v6 marker byte-for-byte"
            )
        parsed_markers = extract_v6_record_markers(resp_body_text, strict=True)
        if parsed_markers != (expected_marker,):
            raise _AmbiguousWriteOutcomeError(
                "mutation response did not contain the single submitted ledger record"
            )
    elif expected_operation_id is not None and isinstance(resp_body_text, str):
        if expected_operation_id not in resp_body_text or (
            expected_payload_sha256 is not None
            and expected_payload_sha256 not in resp_body_text
        ):
            raise _AmbiguousWriteOutcomeError(
                "mutation response body missing expected operation_id/payload_sha256 tag"
            )

    return effect_id


def _utc_now_iso() -> str:
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_LEDGER_MARKER_PREFIXES: tuple[str, ...] = (
    "<!-- reviewsensei:v6:record",
    "<!-- reviewsensei:v6:intent",
    "<!-- reviewsensei:v6:receipt",
    "<!-- reviewsensei:v6:owner",
    "<!-- reviewsensei:v6:hold",
    "<!-- reviewsensei:v6:result",
    "<!-- reviewsensei:v6:batch-",
    "<!-- reviewsensei:v6:non-submission",
    "<!-- reviewsensei:v6:hint",
)


def _matches_effect_payload(
    payload: Mapping[str, Any],
    *,
    operation_id: str,
    payload_sha256: str,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
    expected_head_sha: str | None = None,
) -> bool:
    if not verify_app_authored_record(
        payload,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
    ):
        return False
    if expected_head_sha is not None and not _MENTION_EFFECT.fullmatch(operation_id):
        commit_id = payload.get("commit_id")
        if isinstance(commit_id, str) and commit_id != expected_head_sha:
            return False
    body = payload.get("body")
    if not isinstance(body, str):
        return False
    if _effect_tag(operation_id, payload_sha256) in body:
        return True
    if any(prefix in body for prefix in _LEDGER_MARKER_PREFIXES):
        return False
    return operation_id in body and payload_sha256 in body


_EFFECT_OP_RE = re.compile(
    r"<!--\s*reviewsensei:v6:effect\s+op=([^\s]+)\s+sha256=([0-9a-f]{64})\s*-->"
)


def _has_contradictory_effect_marker(
    payload: Mapping[str, Any],
    *,
    operation_id: str,
    payload_sha256: str,
    expected_head_sha: str | None,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
) -> bool:
    if not verify_app_authored_record(
        payload,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
    ):
        return False
    body = payload.get("body")
    if not isinstance(body, str):
        return False
    match = _EFFECT_OP_RE.search(body)
    if match is None:
        return False
    if match.group(1) != operation_id:
        return False
    if match.group(2) != payload_sha256:
        return True
    if expected_head_sha is not None and not _MENTION_EFFECT.fullmatch(operation_id):
        commit_id = payload.get("commit_id")
        if isinstance(commit_id, str) and commit_id != expected_head_sha:
            return True
    return False


def _check_create_projection(row: Mapping[str, Any]) -> dict[str, Any]:
    """Only the fields originally sent on a native check create, not GitHub decoration."""
    output = row.get("output")
    return {
        **{
            k: row.get(k)
            for k in ("head_sha", "name", "external_id", "status", "conclusion")
        },
        "output": {k: output.get(k) for k in ("title", "summary", "text")}
        if isinstance(output, Mapping)
        else {},
    }


def _match_check_run_payload(
    payload: Mapping[str, Any],
    *,
    intent: WriteIntentRecord,
    expected_app_id: int | None,
) -> tuple[bool, bool]:
    """Return ``(matched, contradictory)`` for a GitHub check-run object."""

    app_info = payload.get("app")
    if expected_app_id is not None:
        if not isinstance(app_info, Mapping) or app_info.get("id") != expected_app_id:
            return False, False
    elif isinstance(app_info, Mapping):
        if type(app_info.get("id")) is not int or int(app_info["id"]) <= 0:
            return False, False
    else:
        return False, False

    if re.fullmatch(
        r"v6:[1-9][0-9]*:[1-9][0-9]*:[0-9a-f]{40}:check", intent.operation_id
    ):
        # Unlike older synthetic intents, a v6 post-delivery reservation binds
        # the entire initial projection, not text that happens to contain its ID.
        projection = _check_create_projection(payload)
        text = projection["output"].get("text")
        if not isinstance(text, str) or f"op={intent.operation_id} " not in text:
            return False, False
        verified = (
            type(expected_app_id) is int
            and expected_app_id > 0
            and isinstance(app_info, Mapping)
            and type(app_info.get("id")) is int
            and text == _effect_tag(intent.operation_id, intent.payload_sha256)
            and intent.operation_id.endswith(f":{intent.pr_head_sha}:check")
            and projection["head_sha"] == intent.pr_head_sha
            and canonical_sha256(projection) == intent.target_digest
        )
        return verified, not verified

    head_sha = payload.get("head_sha")
    output = payload.get("output")
    output_text = ""
    if isinstance(output, Mapping):
        summary = output.get("summary")
        text = output.get("text")
        output_text = "\n".join(
            part for part in (summary, text) if isinstance(part, str)
        )
    ext_id = payload.get("external_id")
    effect_tag = _effect_tag(intent.operation_id, intent.payload_sha256)
    has_op = ext_id == intent.operation_id or intent.operation_id in output_text
    has_sha = intent.payload_sha256 in output_text or effect_tag in output_text
    if has_op:
        if head_sha != intent.pr_head_sha:
            return False, True
        if has_sha or (ext_id == intent.operation_id and not output_text):
            return True, False
        if _EFFECT_OP_RE.search(output_text) is not None:
            return False, True
    return False, False


def _match_review_thread_node(
    payload: Mapping[str, Any],
    *,
    intent: WriteIntentRecord,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
) -> tuple[bool, bool]:
    """Return ``(matched, contradictory)`` for a GraphQL reviewThread node."""

    thread_id = payload.get("id")
    if not isinstance(thread_id, str) or not thread_id:
        return False, False
    candidate_digests = {
        thread_id,
        canonical_sha256({"thread_id": thread_id}),
        canonical_sha256({"thread_id": thread_id, "head": intent.pr_head_sha}),
    }
    comments_obj = payload.get("comments")
    comment_nodes: Sequence[Any] = (
        comments_obj.get("nodes", ())
        if isinstance(comments_obj, Mapping)
        and isinstance(comments_obj.get("nodes"), Sequence)
        else ()
    )
    for node in comment_nodes:
        if not isinstance(node, Mapping):
            continue
        if _has_contradictory_effect_marker(
            node,
            operation_id=intent.operation_id,
            payload_sha256=intent.payload_sha256,
            expected_head_sha=None,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        ):
            return False, True
        if _matches_effect_payload(
            node,
            operation_id=intent.operation_id,
            payload_sha256=intent.payload_sha256,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        ):
            return True, False

    if intent.target_digest in candidate_digests:
        expected_resolved = intent.effect_kind != "thread_unresolve"
        if payload.get("isResolved") is expected_resolved:
            return True, False
    return False, False


def _canonical_native_effect_kind(effect_kind: str) -> str:
    if effect_kind in {
        "pull_request_review",
        "pr_review_publish",
        "companion_prose_review_publish",
        "pr_approval_publish",
    }:
        return "pull_request_review"
    if effect_kind in {
        "pr_issue_comment",
        "issue_comment",
        "issue_comment_write",
        "command_reply",
        "issue_reply",
        "session_comment",
    }:
        return "issue_comment"
    if effect_kind in {
        "pull_request_review_comment",
        "pr_inline_reply",
        "inline_reply",
        "pr_review_comment",
    }:
        return "pull_request_review_comment"
    if effect_kind in {"check_run", "pr_check_run", "check_run_write", "check_publish"}:
        return "check_run"
    return effect_kind


_MENTION_EFFECT = re.compile(
    r"v6:[1-9][0-9]*:[1-9][0-9]*:(issue_reply|inline_reply):[1-9][0-9]*"
)


def _is_inline_mention(operation_id: str, effect_kind: str) -> bool:
    match = _MENTION_EFFECT.fullmatch(operation_id)
    return (
        effect_kind == "inline_reply" and match is not None and match[1] == effect_kind
    )


def _inline_reply_matches_intent(
    payload: Mapping[str, Any], intent: WriteIntentRecord
) -> bool:
    # Inline comments can be anchored to an older commit. Bind to the actual
    # PR and root comment instead of treating their commit_id as the run head.
    target = re.fullmatch(
        r"(/repos/[^/]+/[^/]+/pulls/[1-9][0-9]*)/comments/[1-9][0-9]*/replies",
        intent.target_location or "",
    )
    url = payload.get("pull_request_url")
    return (
        target is not None
        and type(payload.get("id")) is int
        and payload["id"] > 0
        and isinstance(url, str)
        and url.endswith(target[1])
        and _mention_effect_matches(payload, intent)
    )


def _mention_effect_matches(
    payload: Mapping[str, Any], intent: WriteIntentRecord
) -> bool:
    """Require the actual body and inline parent to match the durable native intent."""
    body = payload.get("body")
    path = intent.target_location or ""
    if (
        not isinstance(body, str)
        or not body.endswith(_effect_tag(intent.operation_id, intent.payload_sha256))
        or canonical_sha256({"body": body}) != intent.target_digest
    ):
        return False
    if intent.effect_kind == "inline_reply":
        root = payload.get("in_reply_to_id")
        return (
            type(root) is int
            and root > 0
            and path.endswith(f"/comments/{root}/replies")
        )
    return intent.effect_kind == "issue_reply"


def _approval_effect_matches(
    payload: Mapping[str, Any], intent: WriteIntentRecord
) -> bool:
    body = payload.get("body")
    return (
        payload.get("state") == "APPROVED"
        and payload.get("commit_id") == intent.pr_head_sha
        and type(payload.get("id")) is int
        and payload["id"] > 0
        and isinstance(body, str)
        and body.endswith(_effect_tag(intent.operation_id, intent.payload_sha256))
        and canonical_sha256(
            {"event": "APPROVE", "commit_id": intent.pr_head_sha, "body": body}
        )
        == intent.target_digest
    )


def _native_review_writer(
    intent: WriteIntentRecord,
    comment: Any,
    *,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
) -> _NativeReviewWriter | None:
    """Bind the effect writer to the App on the exact PR-resident write intent."""
    if (
        expected_app_id is None
        or (
            _canonical_native_effect_kind(intent.effect_kind) != "pull_request_review"
            and not _is_inline_mention(intent.operation_id, intent.effect_kind)
        )
        or not isinstance(comment, Mapping)
        or comment.get("body")
        not in (
            format_v6_record_marker(intent),
            format_v6_record_comment(intent),
        )
        or not verify_app_authored_record(
            comment,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        )
    ):
        return None
    app = comment.get("performed_via_github_app")
    user = comment.get("user")
    if not isinstance(app, Mapping) or not isinstance(user, Mapping):
        return None
    slug = app.get("slug")
    uid, login = user.get("id"), user.get("login")
    if (
        not isinstance(slug, str)
        or not slug
        or type(uid) is not int
        or uid <= 0
        or user.get("type") != "Bot"
        or not isinstance(login, str)
        or login.casefold() != f"{slug}[bot]".casefold()
    ):
        return None
    return _NativeReviewWriter(expected_app_id, uid, login)


class _EffectMatch(Enum):
    UNRELATED = auto()
    MATCHED = auto()
    CONTRADICTORY = auto()


def _classify_submitted_review(
    payload: Mapping[str, Any],
    *,
    operation_id: str,
    payload_sha256: str,
    expected_head_sha: str | None,
    expected_state: str | None,
) -> _EffectMatch:
    """Check a bound bot's submitted review against the exact durable intent."""
    body = payload.get("body")
    if not isinstance(body, str):
        return _EffectMatch.UNRELATED
    markers = _EFFECT_OP_RE.findall(body)
    if not any(op == operation_id for op, _ in markers):
        return _EffectMatch.UNRELATED
    matched = (
        type(payload.get("id")) is int
        and payload["id"] > 0
        and expected_head_sha is not None
        and payload.get("commit_id") == expected_head_sha
        and payload.get("state")
        in ("COMMENTED", "APPROVED", "CHANGES_REQUESTED", "DISMISSED")
        and (expected_state is None or payload["state"] == expected_state)
        and markers == [(operation_id, payload_sha256)]
        and body.rstrip().endswith(_effect_tag(operation_id, payload_sha256))
    )
    if matched:
        return _EffectMatch.MATCHED
    # The bound writer names this exact operation. A different head, state or
    # marker conflicts with its durable intent and must hold recovery.
    return _EffectMatch.CONTRADICTORY


def _classify_effect(
    payload: Mapping[str, Any],
    *,
    operation_id: str,
    payload_sha256: str,
    expected_head_sha: str | None,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
    review_writer: _NativeReviewWriter | None,
    effect_kind: str,
    require_submitted_review: bool = False,
    intent: WriteIntentRecord | None = None,
) -> _EffectMatch:
    """Classify a listed effect or its targeted readback against the intent."""
    if _is_inline_mention(operation_id, effect_kind):
        body = payload.get("body")
        if not isinstance(body, str):
            return _EffectMatch.UNRELATED
        markers = _EFFECT_OP_RE.findall(body)
        if not any(op == operation_id for op, _ in markers):
            return _EffectMatch.UNRELATED
        app = payload.get("performed_via_github_app")
        if app is None and expected_app_id is not None:
            # GitHub's inline-reply REST surface can omit App attribution. Only
            # an authenticated exact write intent can bind its immutable bot ID.
            authored = (
                review_writer is not None
                and review_writer.app_id == expected_app_id
                and verify_app_authored_record(
                    payload,
                    expected_bot_login=review_writer.login,
                    expected_bot_user_id=review_writer.user_id,
                )
            )
        else:
            authored = verify_app_authored_record(
                payload,
                expected_app_id=expected_app_id,
                expected_bot_login=expected_bot_login,
                expected_bot_user_id=expected_bot_user_id,
            )
        if not authored:
            return _EffectMatch.UNRELATED
        # An authenticated operation marker without its matching intent is
        # contradictory evidence, not permission to dispatch the reply again.
        if (
            intent is not None
            and intent.operation_id == operation_id
            and intent.effect_kind == effect_kind
            and intent.payload_sha256 == payload_sha256
            and (expected_head_sha is None or intent.pr_head_sha == expected_head_sha)
            and not require_submitted_review
            and markers == [(operation_id, payload_sha256)]
            and _inline_reply_matches_intent(payload, intent)
        ):
            return _EffectMatch.MATCHED
        return _EffectMatch.CONTRADICTORY
    expected_state = {
        "pr_review_publish": intent.finding_review_state
        if intent is not None
        else "COMMENTED",
        "companion_prose_review_publish": "COMMENTED",
        "pr_approval_publish": "APPROVED",
    }.get(effect_kind)
    if review_writer is not None:
        if review_writer.app_id != expected_app_id:
            return _EffectMatch.UNRELATED
        app = payload.get("performed_via_github_app")
        user = payload.get("user")
        bound_bot = isinstance(user, Mapping) and verify_app_authored_record(
            payload,
            expected_app_id=review_writer.app_id if app is not None else None,
            expected_bot_login=review_writer.login,
            expected_bot_user_id=review_writer.user_id,
        )
        if bound_bot and (
            expected_state is not None
            or app is None
            or require_submitted_review
            or payload.get("state") == "PENDING"
        ):
            return _classify_submitted_review(
                payload,
                operation_id=operation_id,
                payload_sha256=payload_sha256,
                expected_head_sha=expected_head_sha,
                expected_state=expected_state,
            )
        if not bound_bot:
            # Only the bound App or immutable bot ID can contradict its own
            # operation. Other reviews on the PR do not speak for this writer.
            app_id = app.get("id") if isinstance(app, Mapping) else None
            bot_id = user.get("id") if isinstance(user, Mapping) else None
            identifies_writer = (
                type(app_id) is int and app_id == review_writer.app_id
            ) or (type(bot_id) is int and bot_id == review_writer.user_id)
            body = payload.get("body")
            if (
                identifies_writer
                and isinstance(body, str)
                and any(op == operation_id for op, _ in _EFFECT_OP_RE.findall(body))
            ):
                return _EffectMatch.CONTRADICTORY
            return _EffectMatch.UNRELATED
    if effect_kind == "issue_comment" and detail_operation_index(operation_id):
        body = payload.get("body")
        if (
            not isinstance(body, str)
            or not verify_app_authored_record(
                payload,
                expected_app_id=expected_app_id,
                expected_bot_login=expected_bot_login,
                expected_bot_user_id=expected_bot_user_id,
            )
            or not any(op == operation_id for op, _ in _EFFECT_OP_RE.findall(body))
        ):
            return _EffectMatch.UNRELATED
        if (
            expected_head_sha is not None
            and verified_detail_count(
                body,
                operation_id=operation_id,
                head_sha=expected_head_sha,
                payload_sha256=payload_sha256,
            )
            is not None
        ):
            return _EffectMatch.MATCHED
        return _EffectMatch.CONTRADICTORY
    if _has_contradictory_effect_marker(
        payload,
        operation_id=operation_id,
        payload_sha256=payload_sha256,
        expected_head_sha=expected_head_sha,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
    ):
        return _EffectMatch.CONTRADICTORY
    matched = _matches_effect_payload(
        payload,
        operation_id=operation_id,
        payload_sha256=payload_sha256,
        expected_head_sha=expected_head_sha,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
    )
    if (
        matched
        and expected_state is not None
        and payload.get("state") != expected_state
    ):
        return _EffectMatch.CONTRADICTORY
    return _EffectMatch.MATCHED if matched else _EffectMatch.UNRELATED


def _match_native_effects_for_intent(
    intent: WriteIntentRecord,
    *,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
    review_writer: _NativeReviewWriter | None,
    reviews: Sequence[PaginatedRecord],
    issue_comments: Sequence[PaginatedRecord],
    review_comments: Sequence[PaginatedRecord],
    check_runs: Sequence[PaginatedRecord],
    review_threads: Sequence[PaginatedRecord],
) -> tuple[tuple[str | int, ...], bool]:
    """Match an unmatched intent against native PR surfaces using ``intent.pr_head_sha``."""

    kind = intent.effect_kind
    matched_ids: list[str | int] = []
    contradictory = False

    if kind in {
        "pull_request_review",
        "pr_review_publish",
        "companion_prose_review_publish",
        "pr_approval_publish",
    }:
        candidates = reviews
    elif kind in {
        "pr_issue_comment",
        "issue_comment",
        "issue_comment_write",
        "command_reply",
        "issue_reply",
        "session_comment",
    }:
        candidates = issue_comments
    elif kind in {
        "pull_request_review_comment",
        "pr_inline_reply",
        "inline_reply",
        "pr_review_comment",
    }:
        candidates = review_comments
    elif kind in {"check_run", "pr_check_run", "check_run_write", "check_publish"}:
        for rec in check_runs:
            if not isinstance(rec.payload, Mapping):
                continue
            matched, conflict = _match_check_run_payload(
                rec.payload, intent=intent, expected_app_id=expected_app_id
            )
            if conflict:
                contradictory = True
            elif matched:
                matched_ids.append(rec.payload.get("id", rec.record_id))
        return tuple(matched_ids), contradictory
    elif kind in {"review_thread_mutation", "thread_resolve", "thread_unresolve"}:
        for rec in review_threads:
            if not isinstance(rec.payload, Mapping):
                continue
            matched, conflict = _match_review_thread_node(
                rec.payload,
                intent=intent,
                expected_app_id=expected_app_id,
                expected_bot_login=expected_bot_login,
                expected_bot_user_id=expected_bot_user_id,
            )
            if conflict:
                contradictory = True
            elif matched:
                matched_ids.append(rec.payload.get("id", rec.record_id))
        return tuple(matched_ids), contradictory
    else:
        candidates = reviews

    for rec in candidates:
        if not isinstance(rec.payload, Mapping):
            continue
        body = rec.payload.get("body")
        if kind in {
            "pr_issue_comment",
            "issue_comment",
            "issue_comment_write",
            "command_reply",
            "issue_reply",
            "session_comment",
        } and isinstance(body, str):
            # Ignore pure v6 ledger markers when matching native issue comment effects.
            non_ledger_lines = [
                line
                for line in body.splitlines()
                if not line.strip().startswith("<!-- reviewsensei:v6:record ")
            ]
            if not any(line.strip() for line in non_ledger_lines):
                continue
        match = _classify_effect(
            rec.payload,
            operation_id=intent.operation_id,
            payload_sha256=intent.payload_sha256,
            expected_head_sha=intent.pr_head_sha,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
            review_writer=review_writer,
            effect_kind=intent.effect_kind,
            intent=intent,
        )
        if match is _EffectMatch.CONTRADICTORY:
            contradictory = True
            continue
        if match is _EffectMatch.MATCHED:
            if kind == "pr_approval_publish" and not _approval_effect_matches(
                rec.payload, intent
            ):
                contradictory = True
                continue
            if _MENTION_EFFECT.fullmatch(
                intent.operation_id
            ) and not _mention_effect_matches(rec.payload, intent):
                contradictory = True
                continue
            matched_ids.append(rec.payload.get("id", rec.record_id))
    return tuple(matched_ids), contradictory


def _effective_binding_inputs(
    request: RecoveryRequest, *, pr_head_sha: str
) -> tuple[str, str, str, str, str]:
    base_sha = (
        request.base_sha
        or request.merge_base_sha
        or canonical_sha256(
            {
                "repository": f"{request.owner}/{request.repo}",
                "pull_request": request.pull_request,
                "head_sha": pr_head_sha,
            }
        )[:40]
    )
    merge_base_sha = request.merge_base_sha or base_sha
    inventory_sha256 = request.inventory_sha256 or canonical_sha256(
        {"head_sha": pr_head_sha, "base_sha": merge_base_sha}
    )
    default_policy_digest, default_config_digest = _default_trusted_digests()
    policy_digest = request.policy_digest or default_policy_digest
    configuration_digest = request.configuration_digest or default_config_digest
    return (
        base_sha,
        merge_base_sha,
        inventory_sha256,
        policy_digest,
        configuration_digest,
    )


def _request_has_explicit_inputs(request: RecoveryRequest) -> bool:
    return any(
        val is not None
        for val in (
            request.base_sha,
            request.merge_base_sha,
            request.inventory_sha256,
            request.policy_digest,
            request.configuration_digest,
        )
    )


def _request_input_digest(request: RecoveryRequest, *, pr_head_sha: str) -> str:
    base_sha, merge_base_sha, inventory_sha256, policy_digest, configuration_digest = (
        _effective_binding_inputs(request, pr_head_sha=pr_head_sha)
    )
    return canonical_sha256(
        {
            "base_sha": base_sha,
            "merge_base_sha": merge_base_sha,
            "head_sha": pr_head_sha,
            "inventory_sha256": inventory_sha256,
            "policy_digest": policy_digest,
            "configuration_digest": configuration_digest,
        }
    )[:12]


def _input_binding_tags(
    request: RecoveryRequest, *, pr_head_sha: str
) -> tuple[str, ...]:
    base_sha, merge_base_sha, inventory_sha256, policy_digest, configuration_digest = (
        _effective_binding_inputs(request, pr_head_sha=pr_head_sha)
    )
    return (
        f"v6:base:{base_sha}",
        f"v6:merge_base:{merge_base_sha}",
        f"v6:inventory:{inventory_sha256}",
        f"v6:policy:{policy_digest}",
        f"v6:config:{configuration_digest}",
    )


def _split_v6_binding_tags(
    digests: Sequence[str],
) -> tuple[dict[str, str], tuple[str, ...]]:
    binding_map: dict[str, str] = {}
    plain: list[str] = []
    for item in digests:
        if item.startswith((_POST_BATCH_CALLS, _POST_BATCH_PRIMARY_CALLS)):
            continue
        if item.startswith("v6:"):
            parts = item.split(":", 2)
            if len(parts) == 3 and parts[1] in {
                "base",
                "merge_base",
                "inventory",
                "policy",
                "config",
            }:
                binding_map[parts[1]] = parts[2]
                continue
        plain.append(item)
    return binding_map, tuple(plain)


def _result_matches_request_inputs(
    request: RecoveryRequest,
    *,
    required_digests: Sequence[str],
    pr_head_sha: str,
) -> bool:
    stored_tags, _ = _split_v6_binding_tags(required_digests)
    if not stored_tags:
        return True
    base_sha, merge_base_sha, inventory_sha256, policy_digest, configuration_digest = (
        _effective_binding_inputs(request, pr_head_sha=pr_head_sha)
    )
    expected: dict[str, str] = {}
    if request.base_sha is not None:
        expected["base"] = base_sha
    if request.merge_base_sha is not None:
        expected["merge_base"] = merge_base_sha
    if request.inventory_sha256 is not None:
        expected["inventory"] = inventory_sha256
    if request.policy_digest is not None:
        expected["policy"] = policy_digest
    if request.configuration_digest is not None:
        expected["config"] = configuration_digest
    if not expected:
        # Even without explicit overrides, mismatched non-default stored config/policy must fail closed.
        expected = {
            "policy": policy_digest,
            "config": configuration_digest,
        }
    for key, expected_val in expected.items():
        if key in stored_tags and stored_tags[key] != expected_val:
            return False
    return True


def _evidence_binding_for_request(
    request: RecoveryRequest, *, pr_head_sha: str
) -> dict[str, Any]:
    producer = (
        f"github-bot:{request.expected_app_id}"
        if type(request.expected_app_id) is int and request.expected_app_id > 0
        else "local-ledger"
    )
    base_sha, _, _, policy_digest, configuration_digest = _effective_binding_inputs(
        request, pr_head_sha=pr_head_sha
    )
    return {
        "repository": f"{request.owner}/{request.repo}",
        "repository_id": request.repository_id,
        "pull_request": request.pull_request,
        "base_sha": base_sha,
        "head_sha": pr_head_sha,
        "policy_digest": policy_digest,
        "configuration_digest": configuration_digest,
        "generation": 0,
        "producer": producer,
        "purpose": "evidence",
        "schema_version": "1.0",
    }


def _partition_storage_id(idx: int, part_record_id: str) -> str:
    digest = hashlib.sha256(part_record_id.encode("utf-8")).hexdigest()[:48]
    return f"part_{idx:03d}_{digest}"


def _read_partitioned_batch_output(
    output: BatchOutputRecord,
    parts: Sequence[ResultPartRecord],
    request: RecoveryRequest,
    input_digest: str,
) -> Mapping[str, Any]:
    """Verify the authenticated batch parts against their plan, manifest and output."""
    _, expected_sha, count = output.summary.split(":", 2)
    expected_count = int(count)
    head = request.ownership_proof.pr_head_sha
    prefix = f"batch-part:{output.operation_id}:{head[:12]}:{input_digest}:{output.batch_id}:"
    ordered = sorted(
        (
            part
            for part in parts
            if part.operation_id == output.operation_id
            and part.pr_head_sha == head
            and part.payload_sha256 == expected_sha
            and part.record_id.startswith(prefix)
        ),
        key=lambda part: part.part_index,
    )
    if not ordered or len(ordered) != expected_count:
        raise ReviewInputError("missing batch output part(s)")
    binding = _evidence_binding_for_request(request, pr_head_sha=head)
    documents: dict[str, AuthenticatedPart] = {}
    for index, part in enumerate(ordered):
        if (
            part.part_index != index
            or part.part_count != expected_count
            or part.record_id != f"{prefix}{index:03d}"
            or canonical_sha256(part.part_payload) != part.part_sha256
        ):
            raise ReviewInputError("corrupted batch output part")
        chunk = dict(part.part_payload)
        chunk.pop("_batch_manifest", None)
        documents[_partition_storage_id(index, part.record_id)] = AuthenticatedPart(
            document=_to_json_compatible(chunk), producer=str(binding["producer"])
        )
    manifest = ordered[0].part_payload.get("_batch_manifest")
    if (
        not isinstance(manifest, Mapping)
        or not isinstance(manifest.get("parts"), list)
        or len(manifest["parts"]) != expected_count
    ):
        raise ReviewInputError("missing or incomplete batch output manifest")
    restored = read_partitioned_evidence(
        manifest,
        reader=documents.__getitem__,
        expected_binding=binding,
        budget=EvidenceReadBudget(),
    )
    if (
        not isinstance(restored, Mapping)
        or canonical_sha256(dict(restored)) != expected_sha
    ):
        raise ReviewInputError("batch output digest mismatch")
    return restored


def _reconstruct_partitioned_result(
    *,
    request: RecoveryRequest,
    manifest_rec: ResultManifestRecord,
    result_parts: Sequence[ResultPartRecord],
    comment_ids_by_record_id: Mapping[str, int] | None,
) -> UnresolvedResultRecord:
    expected_binding = _evidence_binding_for_request(
        request, pr_head_sha=manifest_rec.pr_head_sha
    )
    matching_parts = [
        part
        for part in result_parts
        if part.operation_id == manifest_rec.operation_id
        and part.pr_head_sha == manifest_rec.pr_head_sha
        and part.payload_sha256 == manifest_rec.payload_sha256
    ]
    part_counts = Counter(part.record_id for part in matching_parts)
    parts_by_record_id = {part.record_id: part for part in matching_parts}
    manifest_dict = _to_json_compatible(manifest_rec.manifest)
    manifest_parts = (
        manifest_dict.get("parts") if isinstance(manifest_dict, Mapping) else None
    )
    if not isinstance(manifest_parts, list) or len(manifest_parts) != len(
        manifest_rec.part_record_ids
    ):
        raise ReviewInputError(
            "partition manifest parts length mismatch",
            diagnostic="corrupted_pr_unresolved_result_digest",
        )

    storage_to_part: dict[str, ResultPartRecord] = {}
    for idx, (part_rec_id, expected_cid, manifest_part_ref) in enumerate(
        zip(
            manifest_rec.part_record_ids,
            manifest_rec.part_comment_ids,
            manifest_parts,
        )
    ):
        if not isinstance(manifest_part_ref, Mapping):
            raise ReviewInputError(
                "partition manifest entry is not a mapping",
                diagnostic="corrupted_pr_unresolved_result_digest",
            )
        storage_id = manifest_part_ref.get("storage_id")
        part_rec = parts_by_record_id.get(part_rec_id)
        if (
            not isinstance(storage_id, str)
            or part_rec is None
            or part_counts.get(part_rec_id, 0) != 1
        ):
            raise ReviewInputError(
                f"missing or duplicate result part {part_rec_id!r} referenced by manifest",
                diagnostic="corrupted_pr_unresolved_result_digest",
            )
        if part_rec.part_index != idx or part_rec.part_count != len(
            manifest_rec.part_record_ids
        ):
            raise ReviewInputError(
                f"result part {part_rec_id!r} index/count mismatch",
                diagnostic="corrupted_pr_unresolved_result_digest",
            )
        part_payload_plain = _to_json_compatible(part_rec.part_payload)
        if canonical_sha256(part_payload_plain) != part_rec.part_sha256:
            raise ReviewInputError(
                f"result part {part_rec_id!r} SHA-256 mismatch",
                diagnostic="corrupted_pr_unresolved_result_digest",
            )
        if comment_ids_by_record_id is not None:
            observed_cid = comment_ids_by_record_id.get(part_rec_id)
            if observed_cid is not None and observed_cid != expected_cid:
                raise ReviewInputError(
                    f"result part {part_rec_id!r} comment ID mismatch",
                    diagnostic="corrupted_pr_unresolved_result_digest",
                )
        storage_to_part[storage_id] = part_rec

    def _read_part(sid: str) -> AuthenticatedPart:
        part_rec = storage_to_part.get(sid)
        if part_rec is None:
            raise ReviewInputError(
                f"missing storage part {sid!r}",
                diagnostic="corrupted_pr_unresolved_result_digest",
            )
        return AuthenticatedPart(
            document=_to_json_compatible(part_rec.part_payload),
            producer=str(expected_binding["producer"]),
        )

    restored = read_partitioned_evidence(
        manifest_dict,
        reader=_read_part,
        expected_binding=expected_binding,
        budget=EvidenceReadBudget(),
    )
    if not isinstance(restored, Mapping) or not isinstance(
        restored.get("findings_payload"), list
    ):
        raise ReviewInputError(
            "reconstructed partitioned result missing findings_payload list",
            diagnostic="corrupted_pr_unresolved_result_digest",
        )
    restored_findings = tuple(dict(item) for item in restored["findings_payload"])
    if canonical_sha256(restored_findings) != manifest_rec.payload_sha256:
        raise ReviewInputError(
            "reconstructed partitioned findings digest mismatch",
            diagnostic="corrupted_pr_unresolved_result_digest",
        )
    return UnresolvedResultRecord(
        record_id=manifest_rec.record_id,
        operation_id=manifest_rec.operation_id,
        pr_head_sha=manifest_rec.pr_head_sha,
        payload_sha256=manifest_rec.payload_sha256,
        findings_payload=restored_findings,
        required_evidence_digests=manifest_rec.required_evidence_digests,
        artifact_cache_sha256=manifest_rec.artifact_cache_sha256,
    )


def _escaped_json_string_content_bytes(text: str) -> int:
    """Return UTF-8 byte length of ``text`` after JSON string and HTML-comment escaping."""

    escaped = (
        json.dumps(text, ensure_ascii=False, allow_nan=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    return len(escaped.encode("utf-8")) - 2


def _split_json_into_escaped_chunks(
    plan_json: str, *, max_escaped_bytes: int
) -> tuple[str, ...]:
    """Split ``plan_json`` deterministically into substrings bounded after escaping."""

    if max_escaped_bytes < 16:
        raise V6LedgerIntegrityError(
            "insufficient remaining marker budget for batch-plan part chunk",
            diagnostic="v6_marker_too_large",
        )
    if not plan_json:
        return ("",)
    chunks: list[str] = []
    start = 0
    total_len = len(plan_json)
    while start < total_len:
        hi = min(total_len, start + max_escaped_bytes)
        if _escaped_json_string_content_bytes(plan_json[start:hi]) <= max_escaped_bytes:
            best = hi
        else:
            lo = start + 1
            if (
                _escaped_json_string_content_bytes(plan_json[start:lo])
                > max_escaped_bytes
            ):
                raise V6LedgerIntegrityError(
                    "single character exceeded remaining batch-plan marker budget",
                    diagnostic="v6_marker_too_large",
                )
            best = lo
            while lo <= hi:
                mid = (lo + hi) // 2
                if (
                    _escaped_json_string_content_bytes(plan_json[start:mid])
                    <= max_escaped_bytes
                ):
                    best = mid
                    lo = mid + 1
                else:
                    hi = mid - 1
        chunks.append(plan_json[start:best])
        start = best
    return tuple(chunks)


def _split_batch_plan_into_parts(
    plan_rec: BatchPlanRecord,
    *,
    input_digest: str,
) -> tuple[str, tuple[BatchPlanPartRecord, ...], BatchPlanManifestRecord]:
    """Split an oversized ``BatchPlanRecord`` deterministically into bounded parts + manifest."""

    plan_dict = record_to_dict(plan_rec)
    plan_sha256 = canonical_sha256(plan_dict)
    plan_json = canonical_json_dumps(plan_dict)
    part_prefix = (
        f"batch-plan-part:{plan_rec.operation_id}:"
        f"{plan_rec.pr_head_sha[:12]}:{input_digest}"
    )
    probe_part = BatchPlanPartRecord(
        record_id=f"{part_prefix}:999999",
        operation_id=plan_rec.operation_id,
        pr_head_sha=plan_rec.pr_head_sha,
        plan_sha256=plan_sha256,
        part_index=999_998,
        total_parts=999_999,
        part_sha256=canonical_sha256({"chunk": ""}),
        part_payload={"chunk": ""},
    )
    overhead_bytes = len(format_v6_record_comment(probe_part).encode("utf-8"))
    max_escaped_chunk_bytes = MAX_MARKER_ENCODED_BYTES - overhead_bytes - 16
    chunks = _split_json_into_escaped_chunks(
        plan_json, max_escaped_bytes=max_escaped_chunk_bytes
    )
    total_parts = len(chunks)

    parts: list[BatchPlanPartRecord] = []
    for idx, chunk in enumerate(chunks):
        part_payload = {"chunk": chunk}
        part_sha256 = canonical_sha256(part_payload)
        part_rec = BatchPlanPartRecord(
            record_id=f"{part_prefix}:{idx:04d}",
            operation_id=plan_rec.operation_id,
            pr_head_sha=plan_rec.pr_head_sha,
            plan_sha256=plan_sha256,
            part_index=idx,
            total_parts=total_parts,
            part_sha256=part_sha256,
            part_payload=part_payload,
        )
        format_v6_record_comment(part_rec)
        parts.append(part_rec)

    manifest_rec = BatchPlanManifestRecord(
        record_id=(
            f"batch-plan-manifest:{plan_rec.operation_id}:"
            f"{plan_rec.pr_head_sha[:12]}:{input_digest}"
        ),
        operation_id=plan_rec.operation_id,
        base_sha=plan_rec.base_sha,
        merge_base_sha=plan_rec.merge_base_sha,
        pr_head_sha=plan_rec.pr_head_sha,
        inventory_sha256=plan_rec.inventory_sha256,
        policy_digest=plan_rec.policy_digest,
        configuration_digest=plan_rec.configuration_digest,
        max_provider_calls=plan_rec.max_provider_calls,
        primary_call_budget=plan_rec.primary_call_budget,
        provider_call_reserve=plan_rec.provider_call_reserve,
        plan_sha256=plan_sha256,
        total_parts=total_parts,
        part_record_ids=tuple(part.record_id for part in parts),
        part_sha256s=tuple(part.part_sha256 for part in parts),
        batch_count=len(plan_rec.batches),
    )
    format_v6_record_comment(manifest_rec)
    return plan_sha256, tuple(parts), manifest_rec


_reconstruct_split_batch_plan = reconstruct_split_batch_plan


@dataclass(frozen=True)
class _PlannedDetailComment:
    """Single bounded, deterministically addressable PR issue detail comment."""

    index: int
    operation_id: str
    payload_sha256: str
    content_markdown: str
    posted_body: str
    effect_path: str


_FindingReviewEvent = Literal["COMMENT", "REQUEST_CHANGES"]


@dataclass(frozen=True)
class _PlannedDelivery:
    """Preflighted delivery plan: K>=0 detail comments + 1 bounded native review."""

    detail_comments: tuple[_PlannedDetailComment, ...]
    native_lead_body: str
    native_inline_comments: tuple[Mapping[str, Any], ...]
    payload_sha256: str
    review_event: _FindingReviewEvent


def _utf8_prefix(text: str, max_bytes: int) -> str:
    """Take a byte-bounded prefix, preferring a newline in its latter half."""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    prefix = raw[: max(0, max_bytes)].decode("utf-8", errors="ignore")
    newline = prefix.rfind("\n")
    return prefix[: newline + 1] if newline > len(prefix) // 2 else prefix


def _utf8_split_chunks(text: str, max_bytes: int) -> list[str]:
    """Split ``text`` losslessly into UTF-8 chunks each at most ``max_bytes``."""

    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    chunks: list[str] = []
    while text:
        chunk = _utf8_prefix(text, max_bytes)
        if not chunk:
            raise ValueError("max_bytes is too small for the next UTF-8 character")
        chunks.append(chunk)
        text = text[len(chunk) :]
    return chunks


def _extract_detail_comment_url(
    payload: Mapping[str, Any] | None,
    *,
    owner: str,
    repo: str,
    pull_request: int,
    comment_id: str | int,
) -> str:
    if isinstance(payload, Mapping):
        raw_url = payload.get("html_url")
        if isinstance(raw_url, str) and raw_url.strip():
            return raw_url.strip()
    return f"https://github.com/{owner}/{repo}/pull/{pull_request}#issuecomment-{comment_id}"


def _format_overflow_finding_section(
    idx: int,
    comment: Mapping[str, Any],
) -> str:
    path = str(comment.get("path") or "<general>")
    line = comment.get("line")
    side = comment.get("side")
    loc = f"`{path}:{line}`" if isinstance(line, int) and line > 0 else f"`{path}`"
    if isinstance(side, str) and side:
        loc = f"{loc} ({side})"
    body = str(comment.get("body") or "").strip()
    return f"### Finding {idx + 1} — {loc}\n\n{body}\n"


def _extract_review_components(
    pr_result: UnresolvedResultRecord,
) -> tuple[str, list[dict[str, Any]], Mapping[str, Any]]:
    findings = pr_result.findings_payload
    envelope = v6_review_envelope_from_payloads(findings)
    if envelope is not None:
        if (
            not isinstance(envelope.get("review_body"), str)
            or not isinstance(envelope.get("comments"), Sequence)
            or isinstance(envelope.get("comments"), (str, bytes, bytearray))
        ):
            raise ReviewInputError(
                "malformed v6 review envelope",
                diagnostic="v6_invalid_review_envelope",
            )
        raw_comments = envelope["comments"]
        if not all(isinstance(c, Mapping) for c in raw_comments):
            raise ReviewInputError(
                "review envelope comments must be JSON objects",
                diagnostic="v6_invalid_review_envelope",
            )
        raw_event = envelope.get("event")
        if raw_event is not None and raw_event != "COMMENT":
            raise ReviewInputError(
                f"v6 pilot publisher forbids non-COMMENT review event {raw_event!r}",
                diagnostic="v6_unsupported_review_event",
            )
        review_body = str(envelope["review_body"]).rstrip()
        raw_carried = envelope.get("carried_forward_findings")
        if isinstance(raw_carried, Sequence) and not isinstance(
            raw_carried, (str, bytes, bytearray)
        ):
            raw_current = envelope.get("findings")
            if not isinstance(raw_current, Sequence) or isinstance(
                raw_current, (str, bytes, bytearray)
            ):
                raw_current = raw_comments
            targets = [
                FindingTarget.for_comment(pf.comment, item)
                for pf, item in parse_carried_forward_findings(raw_carried)
            ]
            for item in raw_current:
                if isinstance(item, Mapping):
                    pf = PriorFinding.from_mapping(item, prior_head_sha="")
                    if pf is not None:
                        targets.append(FindingTarget.for_comment(pf.comment, item))
            review_body = merge_carried_forward_into_review_body(
                review_body,
                [item for item in raw_carried if isinstance(item, Mapping)],
                identifiers=FindingTargets(targets).identifiers(),
            ).rstrip()
        return review_body, [dict(c) for c in raw_comments], envelope

    return (
        f"ReviewSensei recovery publication ({len(findings)} finding(s)).",
        [dict(entry) for entry in findings],
        {},
    )


def _build_detail_comment_bodies(
    sections: Sequence[str],
    *,
    max_content_bytes: int,
) -> list[str]:
    """Pack markdown sections into detail comments <= ``max_content_bytes`` losslessly."""

    if not sections:
        return []
    items: list[str] = []
    for section in sections:
        if len(section.encode("utf-8")) <= max_content_bytes:
            items.append(section)
            continue
        sub_chunks = _utf8_split_chunks(section, max(512, max_content_bytes - 128))
        for part_idx, sub in enumerate(sub_chunks):
            items.append(
                f"_(Continued chunk {part_idx + 1}/{len(sub_chunks)})_\n\n{sub.rstrip()}\n"
            )

    grouped: list[str] = []
    current_parts: list[str] = []
    current_bytes = 0
    for item in items:
        sep = "\n\n---\n\n" if current_parts else ""
        candidate_bytes = len((sep + item).encode("utf-8"))
        if current_parts and current_bytes + candidate_bytes > max_content_bytes:
            grouped.append("\n\n---\n\n".join(current_parts).rstrip())
            current_parts = [item]
            current_bytes = len(item.encode("utf-8"))
        else:
            current_parts.append(item)
            current_bytes += candidate_bytes
    if current_parts:
        grouped.append("\n\n---\n\n".join(current_parts).rstrip())
    return grouped


def _native_review_body_limit(request: RecoveryRequest) -> int:
    return min(
        request.max_native_review_body_bytes, DEFAULT_MAX_NATIVE_REVIEW_BODY_BYTES
    )


_CONTINUATION_NOTE = "\n\n_(Review output exceeded native review limits; full details continue in linked PR detail comment(s) below.)_"


def _detail_content_budget(operation_id: str) -> int:
    marker = _effect_tag(f"{operation_id}:detail:999", "0" * 64)
    return max(1024, MAX_MARKER_ENCODED_BYTES - len(marker.encode("utf-8")) - 64)


def confirmed_continued_review_body(
    record: UnresolvedResultRecord, native_text: str, details: Sequence[str]
) -> str | None:
    """Recover split rows only by proving the writer emitted the complete report.

    The native byte cut and further UTF-8 detail cuts can fall inside a row.
    Guessing the stripped whitespace (or trusting an unseen ledger row) is not
    sufficient. Replay the original packing against the authenticated, ordered
    readback; only surplus, separately delimited overflow sections may follow.
    """
    native, sep, _ = ("\n\n" + native_text).rpartition("\n\n### Detail Comments\n")
    if not sep or not details:
        return None
    native = native.removeprefix("\n\n")
    lead = native.removesuffix(_CONTINUATION_NOTE).rstrip()
    if native == _CONTINUATION_NOTE.strip():
        lead = ""
    raw, comments, envelope = _extract_review_components(record)
    style = ReviewStyle.from_envelope(envelope)
    guidance = unsupported_hunk_guidance(envelope.get("file_inventory"))
    if style is ReviewStyle.PLAIN and guidance:
        raw = f"{guidance}\n\n{raw}"

    def verify(body: str) -> str | None:
        rendered = github_review_body(envelope, body, guidance)
        if not rendered.startswith(lead):
            return None
        remainder = rendered[len(lead) :].lstrip()
        if not remainder:
            return None
        chunks = _build_detail_comment_bodies(
            [f"### Review Body (Continued)\n\n{remainder}\n"],
            max_content_bytes=_detail_content_budget(record.operation_id),
        )
        if len(chunks) > len(details):
            return None
        for index, chunk in enumerate(chunks):
            content = details[index].partition("\n\n")[2]
            if content != chunk and not (
                index == len(chunks) - 1
                and content.startswith((chunk + "\n\n---\n\n", chunk + "\n\n\n---\n\n"))
            ):
                return None
        return rendered

    if verified := verify(raw):
        return verified
    if comments:
        # Placement can append unanchored candidates absent from older summaries.
        # This is only a proposed rendering: every byte must still pass readback.
        unanchored, _, _ = place_review_comments(
            raw,
            comments,
            saved_findings=envelope.get("findings"),
            load_diff_files=None,
            max_inline=0,
            style=style,
        )
        if raw != unanchored:
            return verify(unanchored)
    return None


def _render_native_review_with_detail_links(
    *,
    request: RecoveryRequest,
    lead_body: str,
    inline_comments: Sequence[Mapping[str, Any]],
    payload_sha256: str,
    detail_links: Sequence[tuple[int, str]],
    review_event: str,
) -> dict[str, Any]:
    effect_tag = _effect_tag(request.operation_id, payload_sha256)
    parts: list[str] = []
    cleaned_lead = lead_body.rstrip()
    if cleaned_lead:
        parts.append(cleaned_lead)
    if detail_links:
        total = len(detail_links)
        link_lines = [
            f"- [Detail comment {idx + 1}/{total}]({url})" for idx, url in detail_links
        ]
        parts.append("### Detail Comments\n" + "\n".join(link_lines))
    joined = "\n\n".join(parts).rstrip()
    if effect_tag not in joined.splitlines():
        joined = f"{joined}\n\n{effect_tag}" if joined else effect_tag
    if request.effect_endpoint_id in {"issue_reply", "inline_reply"}:
        return {"body": joined}
    if len(joined.encode("utf-8")) > _native_review_body_limit(request):
        raise ReviewInputError(
            "bounded native review body exceeded max_native_review_body_bytes",
            diagnostic="v6_native_review_too_large",
        )
    return {
        "commit_id": request.ownership_proof.pr_head_sha,
        "event": review_event,
        "body": joined,
        "comments": [dict(c) for c in inline_comments],
    }


def _plan_review_and_detail_comments(
    request: RecoveryRequest,
    *,
    pr_result: UnresolvedResultRecord,
    payload_sha256: str,
    load_diff_files: Callable[[], Mapping[str, DiffFileRecord]] | None = None,
) -> _PlannedDelivery:
    """Partition findings/body into K>=0 bounded detail comments + 1 bounded native review."""

    if request.effect_endpoint_id in {"issue_reply", "inline_reply"}:
        kind = request.effect_endpoint_id
        items = pr_result.findings_payload
        item = items[0] if len(items) == 1 and isinstance(items[0], Mapping) else {}
        source, root, body = (
            item.get("source_id"),
            item.get("root_id"),
            item.get("body"),
        )
        prefix = f"/repos/{request.owner}/{request.repo}"
        target = (
            f"{prefix}/pulls/{request.pull_request}/comments/{root}/replies"
            if kind == "inline_reply"
            else f"{prefix}/issues/{request.pull_request}/comments"
        )
        if (
            item.get("schema") != "reviewsensei:v6:mention-reply:v1"
            or request.effect_kind != kind
            or item.get("kind") != kind
            or type(root) is not int
            or root <= 0
            or type(source) is not int
            or source <= 0
            or request.effect_path != target
            or request.observed_evidence_digests != (item.get("source"),)
            or request.operation_id
            != f"v6:{request.repository_id}:{request.pull_request}:{kind}:{source}"
            or not isinstance(body, str)
            or not body.strip()
            or len(body.encode("utf-8")) > 60_000
        ):
            raise ReviewInputError(
                "reply evidence differs from the authenticated event",
                diagnostic="v6_mention_binding_invalid",
            )
        reassessment = item.get("reassessment")
        targeted = isinstance(reassessment, Mapping) and "target" in reassessment
        if targeted != request.targeted_reassessment:
            raise ReviewInputError(
                "reply target scope differs from the authenticated event",
                diagnostic="v6_reassessment_target_result_unverified",
            )
        fair = isinstance(reassessment, Mapping) and "progress" in reassessment
        if targeted or fair:
            if request.verify_targeted_reassessment is None:
                raise ReviewInputError(
                    "scoped reply verifier is missing",
                    diagnostic="v6_reassessment_queue_unverified"
                    if fair
                    else "v6_reassessment_target_result_unverified",
                )
            request.verify_targeted_reassessment(item)
        return _PlannedDelivery((), body, (), payload_sha256, review_event="COMMENT")
    max_review_bytes = _native_review_body_limit(request)
    max_inline = max(0, request.max_native_review_inline_comments)
    raw_review_body, raw_comments, envelope = _extract_review_components(pr_result)
    style = ReviewStyle.from_envelope(envelope)
    guidance = unsupported_hunk_guidance(envelope.get("file_inventory"))
    if style is ReviewStyle.PLAIN and guidance:
        # Older persisted reviews already included this prefix during placement.
        raw_review_body = f"{guidance}\n\n{raw_review_body}"
    raw_review_body, inline_kept, overflow_comments = place_review_comments(
        raw_review_body,
        raw_comments,
        saved_findings=envelope.get("findings"),
        load_diff_files=load_diff_files
        if pr_result.pr_head_sha == request.ownership_proof.pr_head_sha
        else None,
        max_inline=max_inline,
        style=style,
    )
    raw_review_body = github_review_body(envelope, raw_review_body, guidance)

    effect_tag = _effect_tag(request.operation_id, payload_sha256)
    effect_tag_bytes = len(effect_tag.encode("utf-8"))
    worst_link_len = len(
        f"- [Detail comment 999/999](https://github.com/{request.owner}/{request.repo}/pull/{request.pull_request}#issuecomment-999999999999)\n".encode(
            "utf-8"
        )
    )
    max_detail_content_bytes = _detail_content_budget(request.operation_id)
    issue_comments_path = (
        f"/repos/{request.owner}/{request.repo}/issues/{request.pull_request}/comments"
    )
    head_sha = request.ownership_proof.pr_head_sha

    overflow_sections = [
        _format_overflow_finding_section(idx, c) for idx, c in overflow_comments
    ]

    # Converge lead body prefix + detail comments so final native review fits even with all links.
    continuation_note = _CONTINUATION_NOTE
    note_bytes = len(continuation_note.encode("utf-8"))
    raw_body_bytes = len(raw_review_body.encode("utf-8"))
    estimated_detail_count = len(overflow_sections)
    for _ in range(4):
        links_overhead = (
            len("\n\n### Detail Comments\n".encode("utf-8"))
            + (estimated_detail_count * worst_link_len)
            if estimated_detail_count > 0
            else 0
        )
        separator_bytes = 4 if estimated_detail_count else 2
        lead_budget = (
            max_review_bytes - effect_tag_bytes - links_overhead - separator_bytes
        )
        detail_sections: list[str] = []
        lead_body = raw_review_body
        if raw_body_bytes > lead_budget or (
            overflow_sections and continuation_note not in raw_review_body
        ):
            # The links identify the rest of the report even when the optional
            # continuation note, or the first whole character, cannot fit.
            note = continuation_note if note_bytes <= lead_budget else ""
            prefix = _utf8_prefix(
                raw_review_body, lead_budget - (note_bytes if note else 0)
            )
            lead_body = f"{prefix.rstrip()}{note}" if prefix else note.strip()
            remainder = (
                raw_review_body[len(prefix) :].lstrip() if prefix else raw_review_body
            )
            if remainder:
                detail_sections.append(f"### Review Body (Continued)\n\n{remainder}\n")

        detail_sections.extend(overflow_sections)
        grouped_contents = _build_detail_comment_bodies(
            detail_sections, max_content_bytes=max_detail_content_bytes
        )
        if len(grouped_contents) <= estimated_detail_count:
            break
        estimated_detail_count = len(grouped_contents)

    detail_records: list[_PlannedDetailComment] = []
    total_details = len(grouped_contents)
    for idx, content in enumerate(grouped_contents):
        header = f"## ReviewSensei Detail ({idx + 1}/{total_details})\n\n"
        full_content = f"{header}{content.rstrip()}"
        d_op_id = f"{request.operation_id}:detail:{idx}"
        d_sha = detail_content_sha256(
            parent=request.operation_id,
            head_sha=head_sha,
            index=idx,
            count=total_details,
            content=full_content,
        )
        d_tag = _effect_tag(d_op_id, d_sha)
        posted_body = f"{full_content}\n\n{d_tag}"
        if len(posted_body.encode("utf-8")) > MAX_MARKER_ENCODED_BYTES:
            raise ReviewInputError(
                f"detail comment {idx} exceeded 65536 byte ceiling after splitting",
                diagnostic="v6_detail_comment_too_large",
            )
        detail_records.append(
            _PlannedDetailComment(
                index=idx,
                operation_id=d_op_id,
                payload_sha256=d_sha,
                content_markdown=full_content,
                posted_body=posted_body,
                effect_path=issue_comments_path,
            )
        )

    # Verify worst-case native review payload strictly respects bounds upfront.
    review_event: _FindingReviewEvent = (
        "REQUEST_CHANGES"
        if request.effect_kind == "pr_review_publish"
        and request.effect_endpoint_id == "pr_review_publish"
        and request.requests_changes is not None
        and request.requests_changes(pr_result, request.review_plan)
        else "COMMENT"
    )
    worst_links = [
        (
            d.index,
            f"https://github.com/{request.owner}/{request.repo}/pull/{request.pull_request}#issuecomment-999999999999",
        )
        for d in detail_records
    ]
    _render_native_review_with_detail_links(
        request=request,
        lead_body=lead_body,
        inline_comments=inline_kept,
        payload_sha256=payload_sha256,
        detail_links=worst_links,
        review_event=review_event,
    )
    if len(inline_kept) > request.max_native_review_inline_comments:
        raise ReviewInputError(
            "bounded native COMMENT review exceeded max_native_review_inline_comments",
            diagnostic="v6_native_review_too_many_comments",
        )

    return _PlannedDelivery(
        detail_comments=tuple(detail_records),
        native_lead_body=lead_body,
        native_inline_comments=tuple(inline_kept),
        payload_sha256=payload_sha256,
        review_event=review_event,
    )


def _build_review_effect_payload(
    request: RecoveryRequest,
    *,
    pr_result: UnresolvedResultRecord,
    payload_sha256: str,
    detail_links: Sequence[tuple[int, str]] = (),
) -> dict[str, Any]:
    """Validate the result and build a bounded GitHub finding review or reply."""

    planned = _plan_review_and_detail_comments(
        request,
        pr_result=pr_result,
        payload_sha256=payload_sha256,
    )
    effective_links = detail_links
    if planned.detail_comments and not effective_links:
        effective_links = tuple(
            (
                d.index,
                _extract_detail_comment_url(
                    None,
                    owner=request.owner,
                    repo=request.repo,
                    pull_request=request.pull_request,
                    comment_id=0,
                ),
            )
            for d in planned.detail_comments
        )
    return _render_native_review_with_detail_links(
        request=request,
        lead_body=planned.native_lead_body,
        inline_comments=planned.native_inline_comments,
        payload_sha256=payload_sha256,
        detail_links=effective_links,
        review_event=planned.review_event,
    )


def _definitive_rejection_diagnostic(status: int, body: Any = None) -> str:
    if status == 413:
        return "github_native_review_size_refused"
    if status == 422 and body is not None:
        text = str(body).lower()
        if any(
            token in text
            for token in (
                "too large",
                "exceed",
                "size",
                "limit",
                "length",
                "characters",
                "bytes",
                "maximum",
            )
        ):
            return "github_native_review_size_refused"
    return f"definitive_github_rejection_{status}"


class V6RecoveryEngine:
    """Orchestrates v6 GitHub-governed recovery and reconcile-before-retry writes."""

    def __init__(
        self,
        client: DualCredentialGitHubClient,
        *,
        paginator: StabilityVerifiedPaginator | None = None,
        mutation_bound: MutationSanityBound | None = None,
        sleeper: Callable[[float], None] = time.sleep,
        max_in_job_sleep_seconds: float = DEFAULT_MAX_IN_JOB_SLEEP_SECONDS,
        remaining_job_seconds: float = 1800.0,
        now_fn: Callable[[], float] = time.time,
        broker_fence_verifier: Callable[[WriterOwnershipProof], Mapping[str, Any]]
        | None = None,
        throttle_ledger: ThrottleLedger | None = None,
    ) -> None:
        if not isinstance(client, DualCredentialGitHubClient):
            raise TypeError("client must be a DualCredentialGitHubClient")
        self.client = client
        self.paginator = (
            StabilityVerifiedPaginator(client) if paginator is None else paginator
        )
        self.mutation_bound = (
            MutationSanityBound() if mutation_bound is None else mutation_bound
        )
        self.sleeper = sleeper
        self.max_in_job_sleep_seconds = max_in_job_sleep_seconds
        self.remaining_job_seconds = float(remaining_job_seconds)
        self.now_fn = now_fn
        self.broker_fence_verifier = broker_fence_verifier
        self._known_owner_comment_ids: dict[tuple[str, int, int, str], int] = {}
        if throttle_ledger is not None:
            self.client.throttle_ledger = throttle_ledger

    @property
    def throttle_ledger(self) -> ThrottleLedger | None:
        return self.client.throttle_ledger

    def _execute_with_throttle(
        self,
        *,
        request: RecoveryRequest | None,
        guard: NoProgressGuard,
        prior_durable_hint: AdvisoryProgressHint | None,
        call_fn: Callable[[float], DualCredentialResponse],
        pre_attempt_hook: Callable[[], None] | None = None,
        allow_throttle_pause: bool = True,
    ) -> DualCredentialResponse:
        attempt = 1
        while True:
            try:
                if pre_attempt_hook is not None:
                    pre_attempt_hook()
                return call_fn(self.now_fn())
            except GitHubHTTPPermissionError:
                # Never retry 403 permission errors or fall back to App token.
                raise
            except GitHubHTTPRateLimitError as rate_err:
                pause_throttled_wake(rate_err)
                if not allow_throttle_pause:
                    raise
                now_epoch = self.now_fn()
                decision = evaluate_throttle_wait(
                    rate_err,
                    max_in_job_sleep_seconds=self.max_in_job_sleep_seconds,
                    remaining_job_seconds=self.remaining_job_seconds,
                    attempt=attempt,
                    now_epoch=now_epoch,
                )
                reason = decision.reason
                if decision.action == "sleep":
                    self.sleeper(decision.wait_seconds)
                    self.remaining_job_seconds = max(
                        0.0, self.remaining_job_seconds - decision.wait_seconds
                    )
                    if (
                        request is not None
                        or self.now_fn() >= decision.resume_after_epoch
                    ):
                        attempt += 1
                        continue
                    reason = "v6_throttle_wait_pending"

                if request is None:
                    # Admission has a read-only workflow token and no writer lease.
                    checkpoint_hint, reused = guard.to_advisory_hint(), False
                else:
                    checkpoint_hint, reused = self._persist_pause_checkpoint(
                        request=request,
                        guard=guard,
                        prior_durable_hint=prior_durable_hint,
                        resume_after_epoch=decision.resume_after_epoch,
                        reason=reason,
                        now_epoch=now_epoch,
                        github_throttled=True,
                    )
                raise _ThrottlePausedSignal(
                    RecoveryPaused(
                        operation_id=request.operation_id
                        if request is not None
                        else guard.operation_id,
                        resume_after_epoch=decision.resume_after_epoch,
                        rerun_command=decision.rerun_command
                        or MAINTAINER_RERUN_COMMAND,
                        checkpoint_state=checkpoint_hint,
                        reason=reason,
                        reused_prior_durable_state=reused,
                        model_calls_started=0,
                        throttled_credential=rate_err.credential_kind,
                        can_checkpoint_with_app=request is not None
                        and request.has_active_write_lease
                        and (
                            rate_err.credential_kind
                            == CredentialKind.WORKFLOW_GITHUB_TOKEN.value
                            or (
                                rate_err.credential_kind
                                == CredentialKind.APP_BROKER.value
                                and rate_err.http_status is None
                                and (rate_err.remaining or 0) > 0
                            )
                        ),
                    )
                ) from rate_err

    def _persist_pause_checkpoint(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_durable_hint: AdvisoryProgressHint | None,
        resume_after_epoch: float,
        reason: str,
        now_epoch: float,
        github_throttled: bool = False,
        rerun_command: str = MAINTAINER_RERUN_COMMAND,
    ) -> tuple[AdvisoryProgressHint, bool]:
        current_hint = guard.to_advisory_hint()
        if request.advisory_comment_id is None:
            return current_hint, False
        patch_path = (
            f"/repos/{request.owner}/{request.repo}/issues/"
            f"{request.pull_request}/comments/{request.advisory_comment_id}"
        )
        authorize_v6_endpoint_credential(
            "advisory_progress_hint",
            CredentialKind.APP_BROKER,
            event=request.event,
            visibility=request.visibility,
            granted_scopes=request.granted_scopes,
        )
        caption = (
            "GitHub throttled this review. See the Actions run for recovery status."
            if github_throttled
            else (
                f"ReviewSensei paused ({reason}); "
                f"rerun `{rerun_command}` after {int(resume_after_epoch)}."
            )
        )
        try:
            self._verify_write_boundary(
                request=request,
                guard=guard,
                prior_durable_hint=prior_durable_hint,
                target_path=patch_path,
                allow_throttle_pause=False,
            )
            self.mutation_bound.consume(
                "advisory_progress_hint", "advisory_progress_hint"
            )
            self.client.execute(
                "advisory_progress_hint",
                method="PATCH",
                path=patch_path,
                event=request.event,
                visibility=request.visibility,
                granted_scopes=request.granted_scopes,
                credential_kind=CredentialKind.APP_BROKER,
                body={"body": (f"{caption}\n{format_v6_record_marker(current_hint)}")},
                allow_checkpoint_reserve_override=True,
                now_epoch=now_epoch,
            )
            return current_hint, False
        except (GitHubHTTPPermissionError, StaleWriterOwnershipError):
            raise
        except (GitHubHTTPRateLimitError, GitHubHTTPTransientError, TimeoutError):
            fallback = (
                prior_durable_hint if prior_durable_hint is not None else current_hint
            )
            return fallback, True

    def _verify_credential_not_expired(self, request: RecoveryRequest) -> None:
        if request.token_expires_at_ms is None:
            return
        now_ms = int(self.now_fn() * 1000)
        if (
            type(request.token_expires_at_ms) is not int
            or request.token_expires_at_ms <= 0
            or type(request.clock_margin_ms) is not int
            or request.clock_margin_ms < 0
            or now_ms + request.clock_margin_ms >= request.token_expires_at_ms
        ):
            raise StaleWriterOwnershipError(
                "lease installation token expired or within clock_margin_ms safety window",
                diagnostic="v6_lease_clock_untrusted",
            )

    def _make_write_pre_attempt_hook(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_durable_hint: AdvisoryProgressHint | None,
        endpoint_id: str,
        target_path: str | None = None,
        allow_head_mismatch: bool = False,
    ) -> Callable[[], None]:
        """Build a pre-attempt authority and write-policy recheck hook."""

        def _hook() -> None:
            if (
                endpoint_id in {"issue_reply", "inline_reply", "pr_approval_publish"}
                or (
                    request.event == GitHubEventKind.ISSUE_COMMENT
                    and endpoint_id == "pr_review_publish"
                )
            ) and request.pre_publish_head_verifier:
                request.pre_publish_head_verifier()
            authorize_v6_endpoint_credential(
                endpoint_id,
                CredentialKind.APP_BROKER,
                event=request.event,
                visibility=request.visibility,
                granted_scopes=request.granted_scopes,
            )
            self._verify_write_boundary(
                request=request,
                guard=guard,
                prior_durable_hint=prior_durable_hint,
                target_path=target_path,
                allow_head_mismatch=allow_head_mismatch,
            )

        return _hook

    def _verify_write_boundary(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_durable_hint: AdvisoryProgressHint | None,
        target_path: str | None = None,
        allow_throttle_pause: bool = True,
        fence_verifier: Callable[[WriterOwnershipProof], Mapping[str, Any]]
        | None = None,
        allow_head_mismatch: bool = False,
    ) -> None:
        if not request.has_active_write_lease:
            raise StaleWriterOwnershipError(
                "refusing write without an active coordinator write lease",
                diagnostic="v6_no_active_write_lease",
            )
        check_path = (
            target_path
            if target_path is not None
            else (
                f"/repos/{request.owner}/{request.repo}/issues/"
                f"{request.pull_request}/comments"
            )
        )
        _assert_target_pr_binding(request, path=check_path)
        self._verify_credential_not_expired(request)

        proof = request.ownership_proof
        verifier = fence_verifier or self.broker_fence_verifier
        if verifier is not None:
            fence = verifier(proof)
            if not isinstance(fence, Mapping):
                raise StaleWriterOwnershipError(
                    "broker fence verifier returned invalid payload",
                    diagnostic="v6_missing_authoritative_fence",
                )
            if fence.get("verified_by_broker") is False:
                raise StaleWriterOwnershipError(
                    "broker fence rejected writer ownership verification",
                    diagnostic="v6_unverified_writer_proof",
                )
            live_repo_id = fence.get("repository_id")
            live_pr = fence.get("pull_request")
            live_head = fence.get("pr_head_sha")
            active_epoch = fence.get("active_writer_epoch", fence.get("writer_epoch"))
            if (
                type(live_repo_id) is not int
                or live_repo_id <= 0
                or type(live_pr) is not int
                or live_pr <= 0
                or type(live_head) is not str
                or _SHA1_40_RE.fullmatch(live_head) is None
                or type(active_epoch) is not int
                or active_epoch < 0
            ):
                raise StaleWriterOwnershipError(
                    "broker fence missing authoritative repository, PR, head, or epoch",
                    diagnostic="v6_missing_authoritative_fence",
                )
            verify_writer_ownership(
                proof,
                live_repository_id=live_repo_id,
                live_pull_request=live_pr,
                live_pr_head_sha=live_head,
                active_writer_epoch=active_epoch,
                pr_state=str(fence.get("pr_state", "open")),
                active_run_id=fence.get("active_run_id"),
                active_run_attempt=fence.get("active_run_attempt"),
                run_status=fence.get("run_status"),
                allow_head_mismatch=allow_head_mismatch,
            )
            return

        pr_resp = self._execute_with_throttle(
            request=request,
            guard=guard,
            prior_durable_hint=prior_durable_hint,
            allow_throttle_pause=allow_throttle_pause,
            call_fn=lambda ts: self.client.execute(
                "broker_pr_binding_fence",
                method="GET",
                path=(
                    f"/repos/{request.owner}/{request.repo}/pulls/"
                    f"{request.pull_request}"
                ),
                event=request.event,
                visibility=request.visibility,
                granted_scopes=request.granted_scopes,
                credential_kind=CredentialKind.APP_BROKER,
                now_epoch=ts,
            ),
        )
        run_resp = self._execute_with_throttle(
            request=request,
            guard=guard,
            prior_durable_hint=prior_durable_hint,
            allow_throttle_pause=allow_throttle_pause,
            call_fn=lambda ts: self.client.execute(
                "broker_active_writer_fence",
                method="GET",
                path=(
                    f"/repos/{request.owner}/{request.repo}/actions/runs/{proof.run_id}"
                ),
                event=request.event,
                visibility=request.visibility,
                granted_scopes=request.granted_scopes,
                credential_kind=CredentialKind.APP_BROKER,
                now_epoch=ts,
            ),
        )
        pr_body = pr_resp.body if isinstance(pr_resp.body, Mapping) else {}
        run_body = run_resp.body if isinstance(run_resp.body, Mapping) else {}
        raw_head = pr_body.get("head")
        head_info: Mapping[str, Any] = raw_head if isinstance(raw_head, Mapping) else {}
        raw_base = pr_body.get("base")
        base_info: Mapping[str, Any] = raw_base if isinstance(raw_base, Mapping) else {}
        raw_base_repo = base_info.get("repo")
        base_repo: Mapping[str, Any] = (
            raw_base_repo if isinstance(raw_base_repo, Mapping) else {}
        )
        live_repo_id = base_repo.get("id")
        live_head_sha = head_info.get("sha")
        pr_state = pr_body.get("state")
        active_epoch = (
            run_body.get("writer_epoch")
            if "writer_epoch" in run_body
            else run_body.get("lease_epoch")
        )
        active_run_id = (
            run_body.get("active_run_id")
            if "active_run_id" in run_body
            else run_body.get("id")
        )
        active_attempt = run_body.get("run_attempt")
        run_status = run_body.get("status")

        if (
            type(live_repo_id) is not int
            or live_repo_id <= 0
            or type(live_head_sha) is not str
            or _SHA1_40_RE.fullmatch(live_head_sha) is None
            or type(pr_state) is not str
            or not pr_state.strip()
            or type(active_epoch) is not int
            or active_epoch < 0
            or type(active_run_id) is not int
            or active_run_id <= 0
            or type(active_attempt) is not int
            or active_attempt < 1
            or type(run_status) is not str
            or not run_status.strip()
        ):
            raise StaleWriterOwnershipError(
                "missing authoritative coordinator/broker ownership fields at write boundary",
                diagnostic="v6_missing_authoritative_fence",
            )
        verify_writer_ownership(
            proof,
            live_repository_id=live_repo_id,
            live_pull_request=request.pull_request,
            live_pr_head_sha=live_head_sha,
            active_writer_epoch=active_epoch,
            pr_state=pr_state,
            active_run_id=active_run_id,
            active_run_attempt=active_attempt,
            run_status=run_status,
            allow_head_mismatch=allow_head_mismatch,
        )

    def verify_throttle_claim(
        self,
        request: RecoveryRequest,
        ticket: GitHubThrottleCheckpoint,
        comments: Sequence[Mapping[str, Any]],
        *,
        app_id: int,
    ) -> None:
        """Verify the checkpoint and its multipart dependencies in the same lease read."""
        head = request.ownership_proof.pr_head_sha
        live = ThrottleLedger(
            request.operation_id,
            head,
            app_id,
            not request.full_rescan,
            expected_bot_login=request.expected_bot_login,
            expected_bot_user_id=request.expected_bot_user_id,
        )
        plans: list[BatchPlanRecord | BatchPlanManifestRecord] = []
        plan_parts: list[BatchPlanPartRecord] = []
        output_parts: list[ResultPartRecord] = []
        result_manifests: list[ResultManifestRecord] = []
        final_parts: dict[str, tuple[int, ResultPartRecord]] = {}
        outputs: dict[str, list[BatchOutputRecord]] = {}
        settled: set[str] = set()
        for comment in comments:
            for record in live.observe(comment):
                if comment["id"] > ticket.through_comment_id:
                    continue
                if isinstance(record, (BatchPlanRecord, BatchPlanManifestRecord)):
                    if (
                        record.pr_head_sha == head
                        and record.base_sha == request.base_sha
                        and record.policy_digest == request.policy_digest
                        and record.configuration_digest == request.configuration_digest
                        and (
                            record.operation_id == request.operation_id
                            or not request.full_rescan
                        )
                    ):
                        plans.append(record)
                elif isinstance(record, BatchPlanPartRecord):
                    plan_parts.append(record)
                elif isinstance(record, ResultPartRecord):
                    if record.record_id.startswith("batch-part:"):
                        output_parts.append(record)
                    elif (
                        record.operation_id == request.operation_id
                        and record.pr_head_sha == head
                    ):
                        located = (comment["id"], record)
                        if final_parts.setdefault(record.record_id, located) != located:
                            raise ReviewInputError(
                                "ambiguous result part comment",
                                diagnostic="v6_throttle_progress_unverified",
                            )
                elif (
                    isinstance(record, ResultManifestRecord)
                    and record.operation_id == request.operation_id
                    and record.pr_head_sha == head
                ):
                    result_manifests.append(record)
                elif isinstance(record, BatchOutputRecord):
                    if not record.findings and record.summary.startswith(
                        "__partitioned__:"
                    ):
                        outputs.setdefault(record.operation_id, []).append(record)
                elif isinstance(record, (WriteIntentRecord, CompletionReceiptRecord)):
                    settled.add(record.operation_id)
        live.verify(ticket)
        try:
            if final_parts or result_manifests:
                if (
                    not result_manifests
                    or any(m != result_manifests[0] for m in result_manifests)
                    or set(final_parts) != set(result_manifests[0].part_record_ids)
                ):
                    raise ReviewInputError(
                        "incomplete or ambiguous final result manifest"
                    )
                result = self._validate_pr_resident_result(
                    request=request,
                    unresolved_results=(),
                    result_manifests=result_manifests,
                    result_parts=[part for _, part in final_parts.values()],
                    comment_ids_by_record_id={
                        key: cid for key, (cid, _) in final_parts.items()
                    },
                )
                if isinstance(result, RecoveryHold):
                    raise ReviewInputError(result.blocker)
            for candidate in plans:
                if (
                    candidate.operation_id != request.operation_id
                    and candidate.operation_id in settled
                    and not request.review_remaining
                ):
                    continue
                plan = (
                    reconstruct_split_batch_plan(
                        manifest_rec=candidate, plan_parts=plan_parts
                    )
                    if isinstance(candidate, BatchPlanManifestRecord)
                    else candidate
                )
                if plan.operation_id not in outputs:
                    continue
                plan_sha = canonical_sha256(record_to_dict(plan))
                scoped = replace(
                    request,
                    merge_base_sha=plan.merge_base_sha,
                    inventory_sha256=plan.inventory_sha256,
                )
                input_digest = _request_input_digest(scoped, pr_head_sha=head)
                for output in outputs[plan.operation_id]:
                    if output.plan_sha256 != plan_sha:
                        raise ReviewInputError("batch output does not match its plan")
                    _read_partitioned_batch_output(
                        output, output_parts, scoped, input_digest
                    )
        except (ReviewInputError, ValueError, TypeError, KeyError, IndexError) as exc:
            raise ReviewInputError(
                "checkpointed multipart evidence is incomplete or inconsistent",
                diagnostic="v6_throttle_progress_unverified",
            ) from exc
        if live.claimed is not None:
            raise ReviewInputError(
                "throttle resume is already claimed",
                diagnostic="v6_throttle_checkpoint_superseded",
            )
        if self.now_fn() < ticket.eligible_at:
            raise _ThrottlePausedSignal(
                RecoveryPaused(
                    operation_id=ticket.operation_id,
                    reason="v6_throttle_resume_pending",
                    resume_after_epoch=ticket.eligible_at,
                    checkpoint_state=ticket.progress,
                    operation_model_calls_unknown=True,
                )
            )

    def post_throttle_record(
        self,
        request: RecoveryRequest,
        record: OwnerMarkerRecord | GitHubThrottleCheckpoint,
        *,
        fence_verifier: Callable[[WriterOwnershipProof], Mapping[str, Any]],
    ) -> None:
        """One fenced checkpoint write. An uncertain response cannot start a timer."""
        path = f"/repos/{request.owner}/{request.repo}/issues/{request.pull_request}/comments"
        quota = self.client.quota_for(CredentialKind.APP_BROKER, "core")
        if quota.remaining == 0:
            raise ReviewInputError(
                "no App quota for checkpoint fence",
                diagnostic="v6_throttle_checkpoint_unavailable",
            )
        self._verify_write_boundary(
            request=request,
            guard=NoProgressGuard(operation_id=request.operation_id),
            prior_durable_hint=None,
            target_path=path,
            allow_throttle_pause=False,
            fence_verifier=fence_verifier,
        )
        self.mutation_bound.consume(
            "write_intent_comment", "github_throttle_checkpoint"
        )
        if quota.remaining == 0:
            raise ReviewInputError(
                "no App quota for checkpoint write",
                diagnostic="v6_throttle_checkpoint_unavailable",
            )
        body = format_v6_record_marker(record)
        if isinstance(record, GitHubThrottleCheckpoint):
            caption = (
                "ReviewSensei claimed the scheduled GitHub throttle resume."
                if record.claimed
                else f"GitHub throttled this review. The workflow can resume once after "
                f"epoch {record.eligible_at} on commit `{record.pr_head_sha}`."
            )
            if not within_workflow_window(record):
                # This comment can become visible even if its write response
                # is lost or release is unconfirmed. The run, not this comment,
                # confirms the prerequisites for external redelivery.
                caption = (
                    "GitHub throttled this review beyond the workflow wait limit. "
                    "Check the Actions run's summary for confirmed recovery status."
                )
                proof = request.ownership_proof
                target = throttle_rerun_target(
                    record, repository=f"{request.owner}/{request.repo}"
                )
                if target is not None and (record.run_id, record.run_attempt) == (
                    proof.run_id,
                    proof.run_attempt,
                ):
                    caption += "\n\n" + target.notice
            body = caption + "\n\n" + body
        try:
            resp = self.client.execute(
                "write_intent_comment",
                method="POST",
                path=path,
                event=request.event,
                visibility=request.visibility,
                granted_scopes=request.granted_scopes,
                credential_kind=CredentialKind.APP_BROKER,
                body={"body": body},
                allow_checkpoint_reserve_override=True,
                now_epoch=self.now_fn(),
            )
            verify_write_response_readback(
                resp,
                expected_marker=record,
                expected_app_id=request.expected_app_id,
                expected_bot_login=request.expected_bot_login,
                expected_bot_user_id=request.expected_bot_user_id,
            )
            if isinstance(record, OwnerMarkerRecord) and isinstance(resp.body, Mapping):
                cid = resp.body.get("id")
                if type(cid) is int:
                    self._known_owner_comment_ids[
                        (
                            record.slot_key,
                            record.generation,
                            record.lease_epoch,
                            record.reservation_id,
                        )
                    ] = cid
        except (_AmbiguousWriteOutcomeError, OSError) as exc:
            raise ReviewInputError(
                "unconfirmed throttle checkpoint write",
                diagnostic="v6_throttle_checkpoint_unverified",
            ) from exc

    def _throttled_page_executor(
        self,
        *,
        request: RecoveryRequest | None,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
    ) -> Callable[..., DualCredentialResponse]:
        def _exec(*args: Any, **kwargs: Any) -> DualCredentialResponse:
            return self._execute_with_throttle(
                request=request,
                guard=guard,
                prior_durable_hint=prior_hint,
                call_fn=lambda ts: self.client.execute(
                    *args,
                    **{**kwargs, "now_epoch": ts},
                ),
            )

        return _exec

    def read_throttle_admission_comments(
        self,
        *,
        operation_id: str,
        path: str,
        event: GitHubEventKind,
        visibility: RepositoryVisibility,
        granted_scopes: Collection[str],
        allow_short_waits: bool,
    ) -> list[Mapping[str, Any]]:
        """Read the PR ledger before acquiring a writer, retrying only the affected page."""
        guard = NoProgressGuard(operation_id=operation_id)
        result = self.paginator.scan_rest(
            endpoint_id="pr_issue_comments",
            path=path,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            progress_guard=guard,
            phase_name="throttle_admission",
            now_epoch=self.now_fn(),
            execute_fn=(
                self._throttled_page_executor(
                    request=None, guard=guard, prior_hint=None
                )
                if allow_short_waits
                else None
            ),
        )
        return [record.payload for record in result.records]

    def _scan_pr_surfaces(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
    ) -> tuple[
        tuple[PaginatedRecord, ...],
        tuple[PaginatedRecord, ...],
        AdvisoryProgressHint | None,
    ]:
        exec_fn = self._throttled_page_executor(
            request=request, guard=guard, prior_hint=prior_hint
        )
        if request.graphql_query is not None:
            probe = request.graphql_stability_probe or {}
            gql_res = self.paginator.scan_graphql(
                query=request.graphql_query,
                variables={
                    "owner": request.owner,
                    "repo": request.repo,
                    "pullNumber": request.pull_request,
                },
                event=request.event,
                visibility=request.visibility,
                granted_scopes=request.granted_scopes,
                progress_guard=guard,
                advisory_hint=prior_hint,
                known_records=request.known_records,
                current_total_count=probe.get("current_total_count"),
                current_prefix_digest=probe.get("current_prefix_digest"),
                anchor_resolved_id=probe.get("anchor_resolved_id"),
                anchor_content_sha256=probe.get("anchor_content_sha256"),
                expected_anchor_sha256=probe.get("expected_anchor_sha256"),
                phase_name="scan_ledger",
                now_epoch=self.now_fn(),
                execute_fn=exec_fn,
            )
            comment_records = gql_res.records
            latest_hint = gql_res.updated_hint
        else:
            comment_res = self.paginator.scan_rest(
                endpoint_id="pr_issue_comments",
                path=(
                    f"/repos/{request.owner}/{request.repo}/issues/"
                    f"{request.pull_request}/comments?per_page=100"
                ),
                event=request.event,
                visibility=request.visibility,
                granted_scopes=request.granted_scopes,
                progress_guard=guard,
                advisory_hint=prior_hint,
                known_records=request.known_records,
                phase_name="scan_comments",
                now_epoch=self.now_fn(),
                execute_fn=exec_fn,
            )
            comment_records = comment_res.records
            latest_hint = comment_res.updated_hint

        review_res = self.paginator.scan_rest(
            endpoint_id="pr_reviews",
            path=(
                f"/repos/{request.owner}/{request.repo}/pulls/"
                f"{request.pull_request}/reviews?per_page=100"
            ),
            event=request.event,
            visibility=request.visibility,
            granted_scopes=request.granted_scopes,
            progress_guard=guard,
            phase_name="scan_reviews",
            now_epoch=self.now_fn(),
            execute_fn=exec_fn,
        )
        return comment_records, review_res.records, latest_hint

    @staticmethod
    def _format_malformed_marker_evidence(
        malformed: Sequence[tuple[int | None, str]],
    ) -> tuple[str, ...]:
        return tuple(
            f"comment:{cid}:{diag}" if cid is not None else f"comment:unknown:{diag}"
            for cid, diag in malformed
        )

    def _collect_full_ledger(
        self,
        comment_records: Sequence[PaginatedRecord],
        *,
        expected_app_id: int | None,
        expected_bot_login: str | None,
        expected_bot_user_id: int | None,
    ) -> _CollectedLedger:
        owners: list[OwnerMarkerRecord] = []
        intents: list[WriteIntentRecord] = []
        review_writers: dict[WriteIntentRecord, _NativeReviewWriter] = {}
        receipts: list[CompletionReceiptRecord] = []
        non_submissions: list[NonSubmissionProofRecord] = []
        holds: list[DurableHoldRecord] = []
        unresolved_results: list[UnresolvedResultRecord] = []
        assessment_parts: list[ReassessmentPartRecord] = []
        result_parts: list[ResultPartRecord] = []
        result_manifests: list[ResultManifestRecord] = []
        batch_plans: list[BatchPlanRecord] = []
        batch_plan_parts: list[BatchPlanPartRecord] = []
        batch_plan_manifests: list[BatchPlanManifestRecord] = []
        batch_dispatches: list[BatchDispatchRecord] = []
        batch_attempts: list[BatchAttemptRecord] = []
        batch_outputs: list[BatchOutputRecord] = []
        hints: list[AdvisoryProgressHint] = []
        app_marker_comments: list[PaginatedRecord] = []
        anchor_comment_id: int | None = None
        comment_ids_by_record_id: dict[str, int] = {}
        owner_comment_ids_by_generation: dict[int, int] = {}
        malformed_app_markers: list[tuple[int | None, str]] = []

        for item in comment_records:
            payload = item.payload
            if not isinstance(payload, Mapping):
                continue
            body = payload.get("body")
            if not isinstance(body, str) or "<!-- reviewsensei:v6:" not in body:
                continue
            if not verify_app_authored_record(
                payload,
                expected_app_id=expected_app_id,
                expected_bot_login=expected_bot_login,
                expected_bot_user_id=expected_bot_user_id,
            ):
                if "reviewsensei:v6:owner" in body:
                    # Preserve spoofed owner comments so validate_owner_lineage fails closed.
                    app_marker_comments.append(item)
                continue
            raw_cid = payload.get("id", item.record_id)
            cid: int | None = raw_cid if type(raw_cid) is int and raw_cid > 0 else None
            parsed_records: list[V6LedgerRecord] = []
            for raw_line in body.splitlines():
                stripped = raw_line.strip()
                if not (
                    stripped.startswith("<!-- reviewsensei:v6:")
                    or "<!-- reviewsensei:v6:record" in stripped
                ):
                    continue
                try:
                    parsed_records.extend(
                        extract_v6_record_markers(stripped, strict=True)
                    )
                except ReviewInputError as exc:
                    diag = getattr(exc, "diagnostic", None) or "v6_malformed_marker"
                    malformed_app_markers.append((cid, str(diag)))
            if not parsed_records:
                continue
            parsed = tuple(parsed_records)
            app_marker_comments.append(item)
            if cid is not None:
                anchor_comment_id = (
                    cid if anchor_comment_id is None else max(anchor_comment_id, cid)
                )
            for rec in parsed:
                rec_id = getattr(rec, "record_id", None)
                if isinstance(rec_id, str) and cid is not None:
                    comment_ids_by_record_id.setdefault(rec_id, cid)
                if isinstance(rec, OwnerMarkerRecord):
                    owners.append(rec)
                    if cid is not None:
                        owner_comment_ids_by_generation.setdefault(rec.generation, cid)
                elif isinstance(rec, WriteIntentRecord):
                    intents.append(rec)
                    writer = _native_review_writer(
                        rec,
                        payload,
                        expected_app_id=expected_app_id,
                        expected_bot_login=expected_bot_login,
                        expected_bot_user_id=expected_bot_user_id,
                    )
                    if writer is not None:
                        review_writers[rec] = writer
                elif isinstance(rec, CompletionReceiptRecord):
                    receipts.append(rec)
                elif isinstance(rec, NonSubmissionProofRecord):
                    non_submissions.append(rec)
                elif isinstance(rec, DurableHoldRecord):
                    holds.append(rec)
                elif isinstance(rec, UnresolvedResultRecord):
                    unresolved_results.append(rec)
                elif isinstance(rec, ReassessmentPartRecord):
                    assessment_parts.append(rec)
                elif isinstance(rec, ResultPartRecord):
                    result_parts.append(rec)
                elif isinstance(rec, ResultManifestRecord):
                    result_manifests.append(rec)
                elif isinstance(rec, BatchPlanRecord):
                    batch_plans.append(rec)
                elif isinstance(rec, BatchPlanPartRecord):
                    batch_plan_parts.append(rec)
                elif isinstance(rec, BatchPlanManifestRecord):
                    batch_plan_manifests.append(rec)
                elif isinstance(rec, BatchDispatchRecord):
                    batch_dispatches.append(rec)
                elif isinstance(rec, BatchAttemptRecord):
                    batch_attempts.append(rec)
                elif isinstance(rec, BatchOutputRecord):
                    batch_outputs.append(rec)
                elif isinstance(rec, AdvisoryProgressHint):
                    hints.append(rec)
        if (
            self.throttle_ledger is not None
            and not self.throttle_ledger.writes_verified
            and not malformed_app_markers
        ):
            for item in comment_records:
                self.throttle_ledger.confirm_writes(item.payload)
        return _CollectedLedger(
            owners=tuple(owners),
            intents=tuple(intents),
            receipts=tuple(receipts),
            non_submissions=tuple(non_submissions),
            holds=tuple(holds),
            unresolved_results=tuple(unresolved_results),
            hints=tuple(hints),
            app_marker_comments=tuple(app_marker_comments),
            review_writers=review_writers,
            anchor_comment_id=anchor_comment_id,
            comment_ids_by_record_id=comment_ids_by_record_id,
            owner_comment_ids_by_generation=owner_comment_ids_by_generation,
            assessment_parts=tuple(assessment_parts),
            result_parts=tuple(result_parts),
            result_manifests=tuple(result_manifests),
            batch_plans=tuple(batch_plans),
            batch_plan_parts=tuple(batch_plan_parts),
            batch_plan_manifests=tuple(batch_plan_manifests),
            batch_dispatches=tuple(batch_dispatches),
            batch_attempts=tuple(batch_attempts),
            batch_outputs=tuple(batch_outputs),
            malformed_app_markers=tuple(malformed_app_markers),
        )

    def _collect_ledger_records(
        self,
        comment_records: Sequence[PaginatedRecord],
        *,
        request: RecoveryRequest,
    ) -> tuple[
        list[WriteIntentRecord],
        list[CompletionReceiptRecord],
        list[UnresolvedResultRecord],
        list[AdvisoryProgressHint],
    ]:
        collected = self._collect_full_ledger(
            comment_records,
            expected_app_id=request.expected_app_id,
            expected_bot_login=request.expected_bot_login,
            expected_bot_user_id=request.expected_bot_user_id,
        )
        return (
            list(collected.intents),
            list(collected.receipts),
            list(collected.unresolved_results),
            list(collected.hints),
        )

    def _verify_candidate_effect_with_broker(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        candidate_effect_id: str | int,
        expected_payload_sha256: str,
        expected_head_sha: str | None = None,
        operation_id: str | None = None,
        effect_kind: str | None = None,
        intent: WriteIntentRecord | None = None,
        review_writer: _NativeReviewWriter | None = None,
        require_submitted_review: bool = False,
    ) -> tuple[bool, bool, str | int | None]:
        """Return ``(outcome_known, landed, verified_effect_id)`` via broker."""

        target_op_id = operation_id or request.operation_id
        canonical_kind = _canonical_native_effect_kind(
            effect_kind or request.effect_kind
        )
        repo_path = f"/repos/{request.owner}/{request.repo}"
        if canonical_kind == "issue_comment":
            verify_path = f"{repo_path}/issues/comments/{candidate_effect_id}"
        elif canonical_kind == "pull_request_review_comment":
            verify_path = f"{repo_path}/pulls/comments/{candidate_effect_id}"
        else:
            verify_path = f"{repo_path}/pulls/{request.pull_request}/reviews/{candidate_effect_id}"
        try:
            resp = self._execute_with_throttle(
                request=request,
                guard=guard,
                prior_durable_hint=prior_hint,
                call_fn=lambda ts: self.client.execute(
                    "broker_effect_verification",
                    method="GET",
                    path=verify_path,
                    event=request.event,
                    visibility=request.visibility,
                    granted_scopes=request.granted_scopes,
                    credential_kind=CredentialKind.APP_BROKER,
                    now_epoch=ts,
                ),
            )
        except (GitHubHTTPTransientError, TimeoutError, ConnectionError):
            return False, False, None

        if resp.status in (404, 410):
            return True, False, None
        if resp.status not in (200, 201) or not isinstance(resp.body, Mapping):
            return False, False, None
        if _MENTION_EFFECT.fullmatch(target_op_id) and (
            intent is None
            or resp.body.get("id") != candidate_effect_id
            or not _mention_effect_matches(resp.body, intent)
        ):
            return False, False, None
        if (effect_kind or request.effect_kind) == "pr_approval_publish" and (
            intent is None or not _approval_effect_matches(resp.body, intent)
        ):
            return False, False, None
        if (
            canonical_kind == "pull_request_review"
            and resp.body.get("id") != candidate_effect_id
        ):
            return False, False, None
        match = _classify_effect(
            resp.body,
            operation_id=target_op_id,
            payload_sha256=expected_payload_sha256,
            expected_app_id=request.expected_app_id,
            expected_bot_login=request.expected_bot_login,
            expected_bot_user_id=request.expected_bot_user_id,
            expected_head_sha=expected_head_sha,
            review_writer=review_writer,
            effect_kind=effect_kind or request.effect_kind,
            require_submitted_review=require_submitted_review,
            intent=intent,
        )
        if match is not _EffectMatch.MATCHED:
            # A listed candidate changed or conflicts with the intent. The
            # write remains unverified, so the caller holds without replay.
            return False, False, None
        verified_id = resp.body.get("id", candidate_effect_id)
        return True, True, verified_id

    def _reconcile_effect_surface(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        expected_payload_sha256: str,
        scanned_reviews: Sequence[PaginatedRecord],
        expected_head_sha: str | None = None,
        rescan_before_verify: bool = False,
        operation_id: str | None = None,
        effect_kind: str | None = None,
        intent: WriteIntentRecord | None = None,
        review_writer: _NativeReviewWriter | None = None,
    ) -> tuple[bool, bool, str | int | None, int]:
        """Determine whether the target mutation landed without duplicate writes."""

        target_op_id = operation_id or request.operation_id
        effective_kind = effect_kind or request.effect_kind
        canonical_kind = _canonical_native_effect_kind(effective_kind)
        surfaces = scanned_reviews
        if rescan_before_verify or _MENTION_EFFECT.fullmatch(target_op_id):
            exec_fn = self._throttled_page_executor(
                request=request, guard=guard, prior_hint=prior_hint
            )
            if canonical_kind == "issue_comment":
                rescan = self.paginator.scan_rest(
                    endpoint_id="pr_issue_comments",
                    path=(
                        f"/repos/{request.owner}/{request.repo}/issues/"
                        f"{request.pull_request}/comments?per_page=100"
                    ),
                    event=request.event,
                    visibility=request.visibility,
                    granted_scopes=request.granted_scopes,
                    progress_guard=guard,
                    phase_name="reconcile_issue_comments",
                    now_epoch=self.now_fn(),
                    execute_fn=exec_fn,
                )
            elif canonical_kind == "pull_request_review_comment":
                rescan = self.paginator.scan_rest(
                    endpoint_id="pr_review_comments",
                    path=f"/repos/{request.owner}/{request.repo}/pulls/{request.pull_request}/comments?per_page=100",
                    event=request.event,
                    visibility=request.visibility,
                    granted_scopes=request.granted_scopes,
                    progress_guard=guard,
                    phase_name="reconcile_inline_replies",
                    now_epoch=self.now_fn(),
                    execute_fn=exec_fn,
                )
            else:
                rescan = self.paginator.scan_rest(
                    endpoint_id="pr_reviews",
                    path=(
                        f"/repos/{request.owner}/{request.repo}/pulls/"
                        f"{request.pull_request}/reviews?per_page=100"
                    ),
                    event=request.event,
                    visibility=request.visibility,
                    granted_scopes=request.granted_scopes,
                    progress_guard=guard,
                    phase_name="reconcile_reviews",
                    now_epoch=self.now_fn(),
                    execute_fn=exec_fn,
                )
            surfaces = rescan.records

        candidate: tuple[str | int, bool] | None = None
        for record in surfaces:
            if not isinstance(record.payload, Mapping):
                continue
            match = _classify_effect(
                record.payload,
                operation_id=target_op_id,
                payload_sha256=expected_payload_sha256,
                expected_head_sha=expected_head_sha,
                expected_app_id=request.expected_app_id,
                expected_bot_login=request.expected_bot_login,
                expected_bot_user_id=request.expected_bot_user_id,
                review_writer=review_writer,
                effect_kind=effective_kind,
                intent=intent,
            )
            if match is _EffectMatch.CONTRADICTORY:
                return False, False, None, 0
            if match is _EffectMatch.MATCHED:
                if candidate is not None:
                    # A receipt must identify exactly one submitted effect.
                    return False, False, None, 0
                candidate = (
                    record.payload.get("id", record.record_id),
                    canonical_kind == "pull_request_review"
                    and review_writer is not None
                    and record.payload.get("performed_via_github_app") is None,
                )

        if candidate is None:
            return True, False, None, 0

        candidate_id, require_submitted_review = candidate
        readbacks = 1
        known, landed, verified_id = self._verify_candidate_effect_with_broker(
            request=request,
            guard=guard,
            prior_hint=prior_hint,
            candidate_effect_id=candidate_id,
            expected_payload_sha256=expected_payload_sha256,
            expected_head_sha=expected_head_sha,
            operation_id=target_op_id,
            effect_kind=effective_kind,
            intent=intent,
            review_writer=review_writer,
            require_submitted_review=require_submitted_review,
        )
        if not known:
            return False, False, None, readbacks
        if landed:
            return True, True, verified_id, readbacks
        return True, False, None, readbacks

    def _find_existing_receipt_on_pr(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        receipt: CompletionReceiptRecord,
    ) -> tuple[CompletionReceiptRecord, int | None] | None:
        exec_fn = self._throttled_page_executor(
            request=request, guard=guard, prior_hint=prior_hint
        )
        rescan = self.paginator.scan_rest(
            endpoint_id="pr_issue_comments",
            path=(
                f"/repos/{request.owner}/{request.repo}/issues/"
                f"{request.pull_request}/comments?per_page=100"
            ),
            event=request.event,
            visibility=request.visibility,
            granted_scopes=request.granted_scopes,
            progress_guard=guard,
            phase_name="reconcile_receipts",
            now_epoch=self.now_fn(),
            execute_fn=exec_fn,
        )
        collected = self._collect_full_ledger(
            rescan.records,
            expected_app_id=request.expected_app_id,
            expected_bot_login=request.expected_bot_login,
            expected_bot_user_id=request.expected_bot_user_id,
        )
        if collected.malformed_app_markers:
            raise V6LedgerIntegrityError(
                "corrupted App ledger marker detected during receipt rescan",
                diagnostic="corrupted_app_ledger_marker",
            )
        for existing in collected.receipts:
            if (
                existing.operation_id == receipt.operation_id
                and existing.payload_sha256 == receipt.payload_sha256
                and existing.writer_epoch == receipt.writer_epoch
                and str(existing.github_effect_id) == str(receipt.github_effect_id)
            ):
                cid = collected.comment_ids_by_record_id.get(existing.record_id)
                if cid is not None and _exact_ledger_marker_at(
                    rescan.records, request=request, record=receipt, comment_id=cid
                ):
                    return existing, cid
        return None

    def _persist_completion_receipt(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        github_effect_id: str | int,
        payload_sha256: str,
        existing_receipts: Sequence[CompletionReceiptRecord] = (),
        comment_ids_by_record_id: Mapping[str, int] | None = None,
        operation_id: str | None = None,
        effect_writer_epoch: int | None = None,
    ) -> tuple[CompletionReceiptRecord, int, int | None]:
        target_op_id = operation_id or request.operation_id
        # A successor fences the receipt write with its current lease. The
        # receipt identifies the writer epoch of the confirmed native effect.
        receipt_epoch = (
            request.ownership_proof.writer_epoch
            if effect_writer_epoch is None
            else effect_writer_epoch
        )
        for existing in existing_receipts:
            if (
                existing.operation_id == target_op_id
                and existing.payload_sha256 == payload_sha256
                and (
                    effect_writer_epoch is None
                    or existing.writer_epoch == receipt_epoch
                )
                and str(existing.github_effect_id) == str(github_effect_id)
            ):
                existing_cid = (
                    comment_ids_by_record_id.get(existing.record_id)
                    if comment_ids_by_record_id is not None
                    else None
                )
                return existing, 0, existing_cid

        receipt = CompletionReceiptRecord(
            record_id=f"receipt:{target_op_id}:{receipt_epoch}",
            operation_id=target_op_id,
            writer_epoch=receipt_epoch,
            github_effect_id=github_effect_id,
            payload_sha256=payload_sha256,
            completed_at=_utc_now_iso(),
        )
        receipt_path = (
            f"/repos/{request.owner}/{request.repo}/issues/"
            f"{request.pull_request}/comments"
        )
        self.mutation_bound.consume("completion_receipt_comment", "completion_receipt")
        try:
            resp = self._execute_with_throttle(
                request=request,
                guard=guard,
                prior_durable_hint=prior_hint,
                pre_attempt_hook=self._make_write_pre_attempt_hook(
                    request=request,
                    guard=guard,
                    prior_durable_hint=prior_hint,
                    endpoint_id="completion_receipt_comment",
                    target_path=receipt_path,
                ),
                call_fn=lambda ts: self.client.execute(
                    "completion_receipt_comment",
                    method="POST",
                    path=receipt_path,
                    event=request.event,
                    visibility=request.visibility,
                    granted_scopes=request.granted_scopes,
                    credential_kind=CredentialKind.APP_BROKER,
                    body={"body": format_v6_record_comment(receipt)},
                    allow_checkpoint_reserve_override=True,
                    now_epoch=ts,
                ),
            )
            eff_id = verify_write_response_readback(
                resp,
                expected_marker=receipt,
                expected_app_id=request.expected_app_id,
                expected_bot_login=request.expected_bot_login,
                expected_bot_user_id=request.expected_bot_user_id,
            )
            receipt_cid = eff_id if type(eff_id) is int and eff_id > 0 else None
            return receipt, 0, receipt_cid
        except (
            _AmbiguousWriteOutcomeError,
            TimeoutError,
            ConnectionError,
            GitHubHTTPTransientError,
        ) as exc:
            reconciled = self._find_existing_receipt_on_pr(
                request=request,
                guard=guard,
                prior_hint=prior_hint,
                receipt=receipt,
            )
            if reconciled is not None:
                found_receipt, found_cid = reconciled
                return found_receipt, 0, found_cid
            if effect_writer_epoch is not None:
                raise ReviewInputError(
                    "The adopted effect's receipt write could not be verified.",
                    diagnostic="lost_write_outcome_unverified",
                ) from exc
            raise _AmbiguousReceiptOutcomeError(
                f"receipt write outcome unconfirmed for {request.operation_id!r}"
            ) from exc

    def _finalize_hold(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        blocker: str,
        missing_evidence: tuple[str, ...],
        model_calls_started: int | None = 0,
        operation_model_calls_total: int | None = None,
        operation_model_calls_unknown: bool = False,
        analysis_checkpoint: BatchAttemptRecord | None = None,
        step_summary_detail: str | None = None,
        batch_execution_error: Exception | None = None,
        non_submission_proof_comment_id: int | None = None,
    ) -> RecoveryHold:
        if (
            request.emit_durable_hold_on_pr
            and blocker != "v6_batch_findings_unverified"
            and not (
                analysis_checkpoint is not None
                and analysis_checkpoint.confirmed_analysis_stop
            )
            and request.has_active_write_lease
            and request.slot_key is not None
            and request.generation is not None
        ):
            try:
                hold_record = DurableHoldRecord(
                    record_id=(
                        f"hold:{request.operation_id}:{request.generation}:"
                        f"{request.ownership_proof.writer_epoch}"
                    ),
                    slot_key=request.slot_key,
                    generation=request.generation,
                    lease_epoch=request.ownership_proof.writer_epoch,
                    operation_id=request.operation_id,
                    pr_head_sha=request.ownership_proof.pr_head_sha,
                    reason_code=blocker,
                    missing_evidence=missing_evidence or ("unresolved_evidence",),
                    held_at=_utc_now_iso(),
                    resolved_by_record_id=None,
                )
                hold_path = (
                    f"/repos/{request.owner}/{request.repo}/issues/"
                    f"{request.pull_request}/comments"
                )
                self.mutation_bound.consume("write_intent_comment", "durable_hold")
                hold_resp = self._execute_with_throttle(
                    request=request,
                    guard=guard,
                    prior_durable_hint=prior_hint,
                    pre_attempt_hook=self._make_write_pre_attempt_hook(
                        request=request,
                        guard=guard,
                        prior_durable_hint=prior_hint,
                        endpoint_id="write_intent_comment",
                        target_path=hold_path,
                    ),
                    call_fn=lambda ts: self.client.execute(
                        "write_intent_comment",
                        method="POST",
                        path=hold_path,
                        event=request.event,
                        visibility=request.visibility,
                        granted_scopes=request.granted_scopes,
                        credential_kind=CredentialKind.APP_BROKER,
                        body={"body": format_v6_record_comment(hold_record)},
                        allow_checkpoint_reserve_override=True,
                        now_epoch=ts,
                    ),
                )
                verify_write_response_readback(
                    hold_resp,
                    expected_marker=hold_record,
                    expected_app_id=request.expected_app_id,
                    expected_bot_login=request.expected_bot_login,
                    expected_bot_user_id=request.expected_bot_user_id,
                )
            except _ThrottlePausedSignal:
                if request.required_throttle_checkpoint is not None:
                    raise
            except (
                StaleWriterOwnershipError,
                MutationSanityBoundError,
                _AmbiguousWriteOutcomeError,
                GitHubHTTPPermissionError,
                GitHubHTTPRateLimitError,
                GitHubHTTPTransientError,
                TimeoutError,
                ConnectionError,
                ReviewInputError,
            ):
                pass

        if blocker in (PART_DISPATCH_UNCONFIRMED, JOINT_DISPATCH_UNCONFIRMED):
            step_summary_detail = (
                "Do not retry this dispatch or repost the reassessment command. "
                "The PR records an outstanding provider dispatch but no confirmed outcome. "
                "The lifetime call count is unknown; another request could be charged twice. "
                "Keep the finding open for manual review."
            )
        if (
            blocker == "ambiguous_batch_inference_outcome"
            and step_summary_detail is None
            and any(item.startswith("batch_dispatch:") for item in missing_evidence)
        ):
            step_summary_detail = _ambiguous_batch_dispatch_guidance(
                batch_execution_error
            )
        if step_summary_detail is None:
            step_summary_detail = format_hold_guidance(
                blocker, pr_head_sha=request.ownership_proof.pr_head_sha
            )
        if (
            step_summary_detail is not None
            or not request.has_active_write_lease
            or request.step_summary_sink is not None
        ):
            summary = render_v6_hold_summary(
                operation_id=request.operation_id,
                blocker=blocker,
                missing_evidence=missing_evidence,
                slot_key=request.slot_key,
                repository=f"{request.owner}/{request.repo}",
                pull_request=request.pull_request,
                pr_head_sha=request.ownership_proof.pr_head_sha,
                model_calls=model_calls_started
                if model_calls_started is not None
                else "unknown",
            )
            if step_summary_detail is not None:
                summary += f"\n{step_summary_detail}\n"
            write_v6_step_summary(summary, sink=request.step_summary_sink)

        return RecoveryHold(
            operation_id=request.operation_id,
            blocker=blocker,
            missing_evidence=missing_evidence,
            zero_model_calls_started=(model_calls_started == 0),
            model_calls_started=model_calls_started,
            operation_model_calls_total=operation_model_calls_total,
            operation_model_calls_unknown=operation_model_calls_unknown,
            non_submission_proof_comment_id=non_submission_proof_comment_id,
        )

    def summarize_operation_provider_calls_read_only(
        self,
        *,
        owner: str,
        repo: str,
        pull_request: int,
        operation_id: str,
        event: GitHubEventKind,
        visibility: RepositoryVisibility,
        granted_scopes: Collection[str],
        expected_app_id: int | None = None,
        expected_bot_login: str | None = None,
        expected_bot_user_id: int | None = None,
    ) -> tuple[int | None, bool]:
        """Read PR-resident batch ledger using read-only credentials only."""

        guard = NoProgressGuard(operation_id=operation_id)

        def _exec(*args: Any, **kwargs: Any) -> DualCredentialResponse:
            return self.client.execute(*args, **{**kwargs, "now_epoch": self.now_fn()})

        comment_res = self.paginator.scan_rest(
            endpoint_id="pr_issue_comments",
            path=f"/repos/{owner}/{repo}/issues/{pull_request}/comments?per_page=100",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            progress_guard=guard,
            phase_name="read_only_call_summary_comments",
            now_epoch=self.now_fn(),
            execute_fn=_exec,
        )
        collected = self._collect_full_ledger(
            comment_res.records,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        )
        total, unknown, _ = _summarize_operation_provider_calls(
            collected, operation_id=operation_id
        )
        return total, unknown

    def _persist_owner_marker_if_needed(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        existing_owners: Sequence[OwnerMarkerRecord],
        comment_ids_by_record_id: Mapping[str, int] | None = None,
    ) -> int | None:
        owner_marker = request.owner_marker
        if owner_marker is None:
            return None
        owner_key = (
            owner_marker.slot_key,
            owner_marker.generation,
            owner_marker.lease_epoch,
            owner_marker.reservation_id,
        )
        for existing in existing_owners:
            if (
                existing.slot_key == owner_marker.slot_key
                and existing.generation == owner_marker.generation
                and existing.lease_epoch == owner_marker.lease_epoch
                and existing.reservation_id == owner_marker.reservation_id
            ):
                cid = (
                    comment_ids_by_record_id.get(existing.record_id)
                    if comment_ids_by_record_id is not None
                    else None
                )
                if cid is not None:
                    self._known_owner_comment_ids[owner_key] = cid
                return cid
        comment = self._post_publication_record(
            request, guard, prior_hint, owner_marker, "owner_marker"
        )
        cid = int(comment["id"])
        self._known_owner_comment_ids[owner_key] = cid
        return cid

    def _post_publication_record(
        self,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        record: WriteIntentRecord | OwnerMarkerRecord | NonSubmissionProofRecord,
        effect_kind_label: str,
    ) -> Mapping[str, Any]:
        path = f"/repos/{request.owner}/{request.repo}/issues/{request.pull_request}/comments"
        endpoint = "write_intent_comment"
        self.mutation_bound.consume(endpoint, effect_kind_label)
        return confirm_publication_record(
            self.client,
            post=lambda: self._execute_with_throttle(
                request=request,
                guard=guard,
                prior_durable_hint=prior_hint,
                pre_attempt_hook=self._make_write_pre_attempt_hook(
                    request=request,
                    guard=guard,
                    prior_durable_hint=prior_hint,
                    endpoint_id=endpoint,
                    target_path=path,
                ),
                call_fn=lambda ts: self.client.execute(
                    endpoint,
                    method="POST",
                    path=path,
                    event=request.event,
                    visibility=request.visibility,
                    granted_scopes=request.granted_scopes,
                    credential_kind=CredentialKind.APP_BROKER,
                    body={"body": format_v6_record_comment(record)},
                    now_epoch=ts,
                    allow_checkpoint_reserve_override=isinstance(
                        record, NonSubmissionProofRecord
                    ),
                ),
            ),
            record=record,
            comment_path=path,
            event=request.event,
            visibility=request.visibility,
            granted_scopes=request.granted_scopes,
            now_epoch=self.now_fn(),
            expected_app_id=request.expected_app_id,
            expected_bot_login=request.expected_bot_login,
            expected_bot_user_id=request.expected_bot_user_id,
        )

    def _read_native_review_files(
        self,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
    ) -> Mapping[str, DiffFileRecord]:
        """Read GitHub's own changed lines on the immutable PR comparison."""
        repo_path = f"/repos/{request.owner}/{request.repo}"

        def unavailable(reason: str) -> Mapping[str, DiffFileRecord]:
            write_v6_step_summary(
                f"Native review diff unavailable ({reason}). "
                "Findings are retained in the review body.\n",
                sink=request.step_summary_sink,
            )
            return {}

        def read(endpoint: str, path: str, accept: str) -> DualCredentialResponse:
            return self._execute_with_throttle(
                request=request,
                guard=guard,
                prior_durable_hint=prior_hint,
                call_fn=lambda ts: self.client.execute(
                    endpoint,
                    method="GET",
                    path=path,
                    headers={"Accept": accept},
                    event=request.event,
                    visibility=request.visibility,
                    granted_scopes=request.granted_scopes,
                    credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
                    now_epoch=ts,
                ),
            )

        pr = read(
            "pr_metadata",
            f"{repo_path}/pulls/{request.pull_request}",
            "application/vnd.github+json",
        )
        if pr.status != 200 or not isinstance(pr.body, Mapping):
            return unavailable("PR metadata unavailable")
        head, base = pr.body.get("head"), pr.body.get("base")
        head_sha = request.ownership_proof.pr_head_sha
        if not isinstance(head, Mapping) or head.get("sha") != head_sha:
            raise StaleWriterOwnershipError(
                "PR head differs from the native review target",
                diagnostic="v6_pr_head_mismatch",
            )
        base_sha = base.get("sha") if isinstance(base, Mapping) else None
        if not isinstance(base_sha, str) or not _SHA1_40_RE.fullmatch(base_sha):
            return unavailable("missing base commit")
        try:
            diff = read(
                "pr_compare",
                f"{repo_path}/compare/{base_sha}...{head_sha}",
                "application/vnd.github.v3.diff",
            )
        except (GitHubResponseTooLargeError, UnicodeDecodeError, json.JSONDecodeError):
            return unavailable("comparison response unreadable or too large")
        if diff.status != 200:
            return unavailable(f"comparison returned HTTP {diff.status}")
        if not isinstance(diff.body, str) or not diff.body.strip():
            return unavailable("missing comparison diff")
        try:
            analysis = analyze_diff(diff.body)
        except ReviewInputError:
            return unavailable("invalid comparison diff")
        if not analysis.file_records:
            return unavailable("no comparison file records")
        return {
            file.canonical_path: file
            for file in analysis.file_records
            if file.canonical_path is not None and not file.binary
        }

    def _persist_non_submission_proof(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        payload_sha256: str,
        proof_kind: str,
        http_status: int | None,
        diagnostic: str | None,
        operation_id: str | None = None,
    ) -> int | None:
        if (
            not request.has_active_write_lease
            or request.slot_key is None
            or request.generation is None
            or proof_kind not in VALID_NON_SUBMISSION_PROOF_KINDS
        ):
            return None
        target_op_id = operation_id or request.operation_id
        proof_record = NonSubmissionProofRecord(
            record_id=(
                f"non-submission:{target_op_id}:{request.generation}:"
                f"{request.ownership_proof.writer_epoch}"
            ),
            slot_key=request.slot_key,
            generation=request.generation,
            operation_id=target_op_id,
            pr_head_sha=request.ownership_proof.pr_head_sha,
            proof_kind=proof_kind,
            payload_sha256=payload_sha256,
            recorded_at=_utc_now_iso(),
            http_status=http_status,
            diagnostic=diagnostic,
        )
        proof_path = (
            f"/repos/{request.owner}/{request.repo}/issues/"
            f"{request.pull_request}/comments"
        )
        allow_head_mismatch = (
            proof_kind == "pre_dispatch_terminal_abort"
            and diagnostic
            in (
                "v6_pr_head_mismatch",
                "v6_pr_base_mismatch",
            )
        )
        self.mutation_bound.consume("write_intent_comment", "non_submission_proof")
        resp = self._execute_with_throttle(
            request=request,
            guard=guard,
            prior_durable_hint=prior_hint,
            pre_attempt_hook=self._make_write_pre_attempt_hook(
                request=request,
                guard=guard,
                prior_durable_hint=prior_hint,
                endpoint_id="write_intent_comment",
                target_path=proof_path,
                allow_head_mismatch=allow_head_mismatch,
            ),
            call_fn=lambda ts: self.client.execute(
                "write_intent_comment",
                method="POST",
                path=proof_path,
                event=request.event,
                visibility=request.visibility,
                granted_scopes=request.granted_scopes,
                credential_kind=CredentialKind.APP_BROKER,
                body={"body": format_v6_record_comment(proof_record)},
                allow_checkpoint_reserve_override=True,
                now_epoch=ts,
            ),
        )
        eff_id = verify_write_response_readback(
            resp,
            expected_marker=proof_record,
            expected_app_id=request.expected_app_id,
            expected_bot_login=request.expected_bot_login,
            expected_bot_user_id=request.expected_bot_user_id,
        )
        return eff_id if type(eff_id) is int and eff_id > 0 else None

    def _hold_after_review_rejection(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        payload_sha256: str,
        status: int,
        blocker: str,
    ) -> RecoveryHold:
        proof_note = ""
        try:
            proof_id = self._persist_non_submission_proof(
                request=request,
                guard=guard,
                prior_hint=prior_hint,
                payload_sha256=payload_sha256,
                proof_kind="definitive_github_rejection",
                http_status=status,
                diagnostic=blocker,
            )
        except GitHubHTTPRateLimitError:
            raise
        except (
            _AmbiguousWriteOutcomeError,
            GitHubHTTPError,
            GitHubResponseTooLargeError,
            TimeoutError,
            ConnectionError,
            UnicodeDecodeError,
            json.JSONDecodeError,
        ) as exc:
            # The proof comment is a separate write. Its failure cannot change
            # the known native response or authorize another attempt.
            proof_id = None
            if isinstance(exc, GitHubHTTPPermissionError):
                proof_note = (
                    "\nGitHub denied permission to record the non-submission proof.\n"
                )
        missing = (
            (f"non_submission_proof:{request.operation_id}:{payload_sha256}",)
            if proof_id is None
            else ()
        )
        write_v6_step_summary(
            render_v6_hold_summary(
                operation_id=request.operation_id,
                blocker=blocker,
                missing_evidence=missing,
                non_submission_proof_comment_id=proof_id,
                slot_key=request.slot_key,
                repository=f"{request.owner}/{request.repo}",
                pull_request=request.pull_request,
                pr_head_sha=request.ownership_proof.pr_head_sha,
            )
            + proof_note,
            sink=request.step_summary_sink,
        )
        return RecoveryHold(
            operation_id=request.operation_id,
            blocker=blocker,
            missing_evidence=missing,
            non_submission_proof_comment_id=proof_id,
        )

    def _validate_pr_resident_result(
        self,
        *,
        request: RecoveryRequest,
        unresolved_results: Sequence[UnresolvedResultRecord],
        result_parts: Sequence[ResultPartRecord] = (),
        result_manifests: Sequence[ResultManifestRecord] = (),
        comment_ids_by_record_id: Mapping[str, int] | None = None,
    ) -> UnresolvedResultRecord | RecoveryHold:
        head_sha = request.ownership_proof.pr_head_sha
        all_for_head = [
            rec
            for rec in unresolved_results
            if rec.operation_id == request.operation_id and rec.pr_head_sha == head_sha
        ]
        matching = [
            rec
            for rec in all_for_head
            if _result_matches_request_inputs(
                request,
                required_digests=rec.required_evidence_digests,
                pr_head_sha=head_sha,
            )
        ]
        if _request_has_explicit_inputs(request):
            expected_suffix = f":{_request_input_digest(request, pr_head_sha=head_sha)}"
            scoped_matching = [
                rec for rec in matching if rec.record_id.endswith(expected_suffix)
            ]
            if scoped_matching:
                matching = scoped_matching

        stale_inputs_changed = bool(all_for_head) and not matching

        if matching:
            result = matching[-1]
            expected_digest = canonical_sha256(result.findings_payload)
            if result.payload_sha256 != expected_digest:
                return RecoveryHold(
                    operation_id=request.operation_id,
                    blocker="corrupted_pr_unresolved_result_digest",
                    missing_evidence=(f"payload_sha256:{result.payload_sha256}",),
                    zero_model_calls_started=True,
                )
        else:
            all_manifests_for_head = [
                rec
                for rec in result_manifests
                if rec.operation_id == request.operation_id
                and rec.pr_head_sha == head_sha
            ]
            expected_binding = _evidence_binding_for_request(
                request, pr_head_sha=head_sha
            )
            matching_manifests = [
                rec
                for rec in all_manifests_for_head
                if _result_matches_request_inputs(
                    request,
                    required_digests=rec.required_evidence_digests,
                    pr_head_sha=head_sha,
                )
                and (
                    not isinstance(rec.manifest.get("binding"), Mapping)
                    or (
                        rec.manifest["binding"].get("base_sha")
                        == expected_binding["base_sha"]
                        and rec.manifest["binding"].get("policy_digest")
                        == expected_binding["policy_digest"]
                        and rec.manifest["binding"].get("configuration_digest")
                        == expected_binding["configuration_digest"]
                    )
                )
            ]
            if all_manifests_for_head and not matching_manifests:
                stale_inputs_changed = True
            if matching_manifests:
                manifest_rec = matching_manifests[-1]
                try:
                    result = _reconstruct_partitioned_result(
                        request=request,
                        manifest_rec=manifest_rec,
                        result_parts=result_parts,
                        comment_ids_by_record_id=comment_ids_by_record_id,
                    )
                except ReviewInputError:
                    return RecoveryHold(
                        operation_id=request.operation_id,
                        blocker="corrupted_pr_unresolved_result_digest",
                        missing_evidence=(
                            f"result_manifest:{manifest_rec.record_id}:{manifest_rec.payload_sha256}",
                        ),
                        zero_model_calls_started=True,
                    )
            else:
                if stale_inputs_changed:
                    return RecoveryHold(
                        operation_id=request.operation_id,
                        blocker="stale_unpublished_result_inputs_changed",
                        missing_evidence=(
                            f"input_binding:{request.operation_id}:{head_sha}",
                        ),
                        zero_model_calls_started=True,
                    )
                orphan_parts = [
                    part
                    for part in result_parts
                    if part.operation_id == request.operation_id
                    and part.pr_head_sha == head_sha
                    and not part.record_id.startswith("batch-part:")
                ]
                if orphan_parts:
                    return RecoveryHold(
                        operation_id=request.operation_id,
                        blocker="incomplete_partitioned_result_missing_manifest",
                        missing_evidence=tuple(p.record_id for p in orphan_parts),
                        zero_model_calls_started=True,
                    )
                return RecoveryHold(
                    operation_id=request.operation_id,
                    blocker="missing_pr_unresolved_result",
                    missing_evidence=(
                        f"unresolved_result:{request.operation_id}:{head_sha}",
                    ),
                    zero_model_calls_started=True,
                )

        if request.observed_evidence_digests is not None:
            observed = set(request.observed_evidence_digests)
            _, plain_required = _split_v6_binding_tags(result.required_evidence_digests)
            missing = tuple(
                digest for digest in plain_required if digest not in observed
            )
            if missing:
                return RecoveryHold(
                    operation_id=request.operation_id,
                    blocker="missing_required_pr_evidence",
                    missing_evidence=missing,
                    zero_model_calls_started=True,
                )
        # Batch assembly records the inventory and a versioned classification.
        # Legacy COMMENT deliveries can carry unrelated extension metadata.
        if request.fresh_analysis_context_loader is not None or any(
            "file_inventory" in payload
            or payload.get("finding_classification") == V6_FINDING_CLASSIFICATION
            for payload in result.findings_payload
        ):
            try:
                require_saved_review_classification(result.findings_payload)
            except ReviewInputError:
                return RecoveryHold(
                    operation_id=request.operation_id,
                    blocker="v6_batch_findings_unverified",
                    missing_evidence=(result.record_id,),
                    zero_model_calls_started=True,
                )
        return result

    def _post_ledger_marker_with_rescan(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        record: V6LedgerRecord,
        effect_kind_label: str,
        find_existing_cid: Callable[[_CollectedLedger], int | None],
        exception_caption: str | None = None,
    ) -> int:
        marker_body = format_v6_record_comment(
            record, legacy_checkpoint_guidance=exception_caption is None
        )
        if exception_caption:
            decorated = marker_body + "\n\n" + exception_caption
            if len(decorated.encode("utf-8")) <= MAX_MARKER_ENCODED_BYTES:
                marker_body = decorated
        marker_path = (
            f"/repos/{request.owner}/{request.repo}/issues/"
            f"{request.pull_request}/comments"
        )
        self.mutation_bound.consume("write_intent_comment", effect_kind_label)
        try:
            resp = self._execute_with_throttle(
                request=request,
                guard=guard,
                prior_durable_hint=prior_hint,
                pre_attempt_hook=self._make_write_pre_attempt_hook(
                    request=request,
                    guard=guard,
                    prior_durable_hint=prior_hint,
                    endpoint_id="write_intent_comment",
                    target_path=marker_path,
                ),
                call_fn=lambda ts: self.client.execute(
                    "write_intent_comment",
                    method="POST",
                    path=marker_path,
                    event=request.event,
                    visibility=request.visibility,
                    granted_scopes=request.granted_scopes,
                    credential_kind=CredentialKind.APP_BROKER,
                    body={"body": marker_body},
                    now_epoch=ts,
                ),
            )
            eff_id = verify_write_response_readback(
                resp,
                expected_marker=record,
                expected_app_id=request.expected_app_id,
                expected_bot_login=request.expected_bot_login,
                expected_bot_user_id=request.expected_bot_user_id,
            )
            if type(eff_id) is int and eff_id > 0:
                return eff_id
            raise _AmbiguousWriteOutcomeError(
                "ledger comment response missing positive integer id"
            )
        except (
            _AmbiguousWriteOutcomeError,
            TimeoutError,
            ConnectionError,
            GitHubHTTPTransientError,
        ) as exc:
            exec_fn = self._throttled_page_executor(
                request=request, guard=guard, prior_hint=prior_hint
            )
            rescan = self.paginator.scan_rest(
                endpoint_id="pr_issue_comments",
                path=(
                    f"/repos/{request.owner}/{request.repo}/issues/"
                    f"{request.pull_request}/comments?per_page=100"
                ),
                event=request.event,
                visibility=request.visibility,
                granted_scopes=request.granted_scopes,
                progress_guard=guard,
                phase_name="rescan_result_parts",
                now_epoch=self.now_fn(),
                execute_fn=exec_fn,
            )
            rescanned = self._collect_full_ledger(
                rescan.records,
                expected_app_id=request.expected_app_id,
                expected_bot_login=request.expected_bot_login,
                expected_bot_user_id=request.expected_bot_user_id,
            )
            if rescanned.malformed_app_markers:
                raise V6LedgerIntegrityError(
                    "corrupted App ledger marker detected during rescan",
                    diagnostic="corrupted_app_ledger_marker",
                ) from exc
            found_cid = find_existing_cid(rescanned)
            if found_cid is not None and _exact_ledger_marker_at(
                rescan.records, request=request, record=record, comment_id=found_cid
            ):
                return found_cid
            raise _AmbiguousWriteOutcomeError(
                f"ledger marker write unconfirmed for {effect_kind_label}"
            ) from exc

    def _mention_part_journal(
        self,
        request: RecoveryRequest,
        collected: _CollectedLedger,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        restoring: bool,
    ) -> PartJournal:
        def store(record: ReassessmentPartRecord) -> int:
            return self._post_ledger_marker_with_rescan(
                request=request,
                guard=guard,
                prior_hint=prior_hint,
                record=record,
                effect_kind_label="reassessment_part",
                find_existing_cid=lambda snapshot: (
                    snapshot.comment_ids_by_record_id.get(record.record_id)
                ),
            )

        def update(cid: int, record: ReassessmentPartRecord) -> None:
            # cid comes ONLY from our verified creation response or from a complete
            # PR scan of the authenticated cursor matching the immutable anchor.
            path = f"/repos/{request.owner}/{request.repo}/issues/comments/{cid}"
            endpoint = "reassessment_dispatch_cursor"
            self.mutation_bound.consume(endpoint, "reassessment_part")
            result = self._execute_with_throttle(
                request=request,
                guard=guard,
                prior_durable_hint=prior_hint,
                pre_attempt_hook=self._make_write_pre_attempt_hook(
                    request=request,
                    guard=guard,
                    prior_durable_hint=prior_hint,
                    endpoint_id=endpoint,
                    target_path=path,
                ),
                call_fn=lambda ts: self.client.execute(
                    endpoint,
                    method="PATCH",
                    path=path,
                    event=request.event,
                    visibility=request.visibility,
                    granted_scopes=request.granted_scopes,
                    credential_kind=CredentialKind.APP_BROKER,
                    body={"body": format_v6_record_comment(record)},
                    now_epoch=ts,
                ),
            )
            if (
                verify_write_response_readback(
                    result,
                    expected_marker=record,
                    expected_app_id=request.expected_app_id,
                    expected_bot_login=request.expected_bot_login,
                    expected_bot_user_id=request.expected_bot_user_id,
                )
                != cid
            ):
                raise refuse_part_recovery()

        records: dict[str, tuple[int, ReassessmentPartRecord]] = {}
        for record in collected.assessment_parts:
            if not record.record_id.startswith(
                PartJournal.prefix(request.operation_id)
            ):
                continue
            cid = collected.comment_ids_by_record_id.get(record.record_id)
            if (
                record.record_id in records
                or not cid
                or not _exact_ledger_marker_at(
                    collected.app_marker_comments,
                    request=request,
                    record=record,
                    comment_id=cid,
                )
            ):
                raise refuse_part_recovery()
            records[record.record_id] = (cid, record)
        if records and not restoring:
            raise refuse_part_recovery()
        return PartJournal(
            request.operation_id,
            request.ownership_proof.pr_head_sha,
            canonical_sha256(
                [
                    request.repository_id,
                    request.pull_request,
                    request.operation_id,
                    request.owner_marker.workflow_sha if request.owner_marker else None,
                    _input_binding_tags(
                        request, pr_head_sha=request.ownership_proof.pr_head_sha
                    ),
                ]
            ),
            records,
            store,
            update,
            self.now_fn,
            restoring,
            uncertain=restoring,
        )

    def _persist_initial_result(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        findings_tuple: tuple[dict[str, Any], ...],
        raw_digests: Sequence[str],
        collected: _CollectedLedger,
    ) -> tuple[
        tuple[UnresolvedResultRecord, ...],
        tuple[ResultPartRecord, ...],
        tuple[ResultManifestRecord, ...],
        dict[str, int],
    ]:
        head_sha = request.ownership_proof.pr_head_sha
        payload_sha256 = canonical_sha256(findings_tuple)
        has_explicit_inputs = _request_has_explicit_inputs(request)
        id_suffix = (
            f":{_request_input_digest(request, pr_head_sha=head_sha)}"
            if has_explicit_inputs
            else ""
        )
        effective_digests: list[str] = list(raw_digests)
        if has_explicit_inputs:
            for tag in _input_binding_tags(request, pr_head_sha=head_sha):
                if tag not in effective_digests:
                    effective_digests.append(tag)

        target_result_record_id = (
            f"result:{request.operation_id}:{head_sha[:12]}{id_suffix}"
        )
        inline_rec = UnresolvedResultRecord(
            record_id=target_result_record_id,
            operation_id=request.operation_id,
            pr_head_sha=head_sha,
            payload_sha256=payload_sha256,
            findings_payload=findings_tuple,
            required_evidence_digests=tuple(effective_digests),
        )
        fits_inline = False
        inline_marker = ""
        try:
            inline_marker = format_v6_record_comment(inline_rec)
            fits_inline = len(inline_marker.encode("utf-8")) <= MAX_MARKER_ENCODED_BYTES
        except V6LedgerIntegrityError as exc:
            if exc.diagnostic != "v6_marker_too_large":
                raise
            fits_inline = False

        updated_cids = dict(collected.comment_ids_by_record_id)
        if fits_inline:

            def _find_inline_cid(ledger: _CollectedLedger) -> int | None:
                for cand in ledger.unresolved_results:
                    if (
                        cand.record_id == inline_rec.record_id
                        and cand.operation_id == inline_rec.operation_id
                        and cand.pr_head_sha == inline_rec.pr_head_sha
                        and cand.payload_sha256 == inline_rec.payload_sha256
                    ):
                        return ledger.comment_ids_by_record_id.get(cand.record_id)
                return None

            cid = self._post_ledger_marker_with_rescan(
                request=request,
                guard=guard,
                prior_hint=prior_hint,
                record=inline_rec,
                effect_kind_label="unresolved_result",
                find_existing_cid=_find_inline_cid,
            )
            if type(cid) is int and cid > 0:
                updated_cids[inline_rec.record_id] = cid
            return (
                (*collected.unresolved_results, inline_rec),
                collected.result_parts,
                collected.result_manifests,
                updated_cids,
            )

        # Inline exceeded 64 KiB marker bound: partition losslessly into result-part:v1 + manifest-last.
        binding = _evidence_binding_for_request(request, pr_head_sha=head_sha)
        envelope_value = {"findings_payload": _to_json_compatible(findings_tuple)}
        raw_parts = partition_evidence(
            envelope_value,
            binding=binding,
            item_count=len(findings_tuple),
        )
        existing_parts_by_idx: dict[int, tuple[ResultPartRecord, int]] = {}
        for existing_part in collected.result_parts:
            if (
                existing_part.operation_id == request.operation_id
                and existing_part.pr_head_sha == head_sha
                and existing_part.payload_sha256 == payload_sha256
                and existing_part.part_count == len(raw_parts)
                and (not id_suffix or id_suffix in existing_part.record_id)
            ):
                ecid = updated_cids.get(existing_part.record_id)
                if type(ecid) is int and ecid > 0:
                    existing_parts_by_idx[existing_part.part_index] = (
                        existing_part,
                        ecid,
                    )

        # Preflight the COMPLETE multipart write plan before posting part 0.
        candidate_parts: list[ResultPartRecord] = []
        storage_ids: list[str] = []
        pending_part_writes = 0
        for idx, part_dict in enumerate(raw_parts):
            part_record_id = f"result-part:{request.operation_id}:{head_sha[:12]}{id_suffix}:{idx:03d}"
            storage_ids.append(_partition_storage_id(idx, part_record_id))
            part_sha = canonical_sha256(part_dict)
            part_rec = ResultPartRecord(
                record_id=part_record_id,
                operation_id=request.operation_id,
                pr_head_sha=head_sha,
                payload_sha256=payload_sha256,
                part_index=idx,
                part_count=len(raw_parts),
                part_sha256=part_sha,
                part_payload=part_dict,
            )
            format_v6_record_comment(part_rec)
            reused = existing_parts_by_idx.get(idx)
            if reused is None or reused[0].part_sha256 != part_sha:
                pending_part_writes += 1
            candidate_parts.append(part_rec)

        manifest_dict = evidence_manifest(
            envelope_value,
            binding=binding,
            item_count=len(findings_tuple),
            parts=raw_parts,
            storage_ids=tuple(storage_ids),
        )
        manifest_record_id = (
            f"result-manifest:{request.operation_id}:{head_sha[:12]}{id_suffix}"
        )
        prospective_manifest = ResultManifestRecord(
            record_id=manifest_record_id,
            operation_id=request.operation_id,
            pr_head_sha=head_sha,
            payload_sha256=payload_sha256,
            part_record_ids=tuple(p.record_id for p in candidate_parts),
            part_comment_ids=tuple(999_999_999_999 for _ in candidate_parts),
            manifest=manifest_dict,
            required_evidence_digests=tuple(effective_digests),
        )
        format_v6_record_comment(prospective_manifest)
        planned_multipart_writes = pending_part_writes + 1
        if (
            self.mutation_bound.writes_attempted + planned_multipart_writes
            > self.mutation_bound.max_writes
        ):
            raise MutationSanityBoundError(
                f"mutation sanity bound insufficient for complete multipart write plan "
                f"({self.mutation_bound.writes_attempted}+{planned_multipart_writes}/"
                f"{self.mutation_bound.max_writes})",
                diagnostic="v6_mutation_sanity_bound_exceeded",
            )

        posted_parts: list[ResultPartRecord] = []
        part_cids: list[int] = []
        for idx, part_rec in enumerate(candidate_parts):
            reused = existing_parts_by_idx.get(idx)
            if reused is not None and reused[0].part_sha256 == part_rec.part_sha256:
                posted_parts.append(reused[0])
                part_cids.append(reused[1])
                continue

            def _find_part_cid(
                ledger: _CollectedLedger,
                *,
                expected_rec: ResultPartRecord = part_rec,
            ) -> int | None:
                for cand in ledger.result_parts:
                    if (
                        cand.record_id == expected_rec.record_id
                        and cand.operation_id == expected_rec.operation_id
                        and cand.pr_head_sha == expected_rec.pr_head_sha
                        and cand.payload_sha256 == expected_rec.payload_sha256
                        and cand.part_sha256 == expected_rec.part_sha256
                    ):
                        return ledger.comment_ids_by_record_id.get(cand.record_id)
                return None

            part_cid = self._post_ledger_marker_with_rescan(
                request=request,
                guard=guard,
                prior_hint=prior_hint,
                record=part_rec,
                effect_kind_label="result_part",
                find_existing_cid=_find_part_cid,
            )
            updated_cids[part_rec.record_id] = part_cid
            posted_parts.append(part_rec)
            part_cids.append(part_cid)

        manifest_rec = ResultManifestRecord(
            record_id=manifest_record_id,
            operation_id=request.operation_id,
            pr_head_sha=head_sha,
            payload_sha256=payload_sha256,
            part_record_ids=tuple(p.record_id for p in posted_parts),
            part_comment_ids=tuple(part_cids),
            manifest=manifest_dict,
            required_evidence_digests=tuple(effective_digests),
        )

        def _find_manifest_cid(ledger: _CollectedLedger) -> int | None:
            for cand in ledger.result_manifests:
                if (
                    cand.record_id == manifest_rec.record_id
                    and cand.operation_id == manifest_rec.operation_id
                    and cand.pr_head_sha == manifest_rec.pr_head_sha
                    and cand.payload_sha256 == manifest_rec.payload_sha256
                ):
                    return ledger.comment_ids_by_record_id.get(cand.record_id)
            return None

        manifest_cid = self._post_ledger_marker_with_rescan(
            request=request,
            guard=guard,
            prior_hint=prior_hint,
            record=manifest_rec,
            effect_kind_label="result_manifest",
            find_existing_cid=_find_manifest_cid,
        )
        updated_cids[manifest_rec.record_id] = manifest_cid
        return (
            collected.unresolved_results,
            (*collected.result_parts, *posted_parts),
            (*collected.result_manifests, manifest_rec),
            updated_cids,
        )

    def reconcile_takeover_read_only(
        self,
        *,
        owner: str,
        repo: str,
        repository_id: int,
        pull_request: int,
        slot_key: str,
        event: GitHubEventKind,
        visibility: RepositoryVisibility,
        granted_scopes: Collection[str],
        old_generation: int | None = None,
        old_lease_epoch: int | None = None,
        expected_app_id: int | None = None,
        expected_bot_login: str | None = None,
        expected_bot_user_id: int | None = None,
        mac_verifier: Callable[[OwnerMarkerRecord], bool] | None = None,
        affirmative_non_submission_ops: Collection[str] = (),
        scan_review_comments: bool = True,
        scan_check_runs: bool = True,
        graphql_query: str | None = None,
        step_summary_sink: Callable[[str], None] | Path | None = None,
        operation_id: str = "takeover-reconcile",
        current_head_sha: str | None = None,
        fresh_pull_request_review: bool = False,
        allow_same_head_rescan: bool = False,
        allow_same_head_review_remaining: bool = False,
        token_cleared: bool = False,
    ) -> TakeoverReconciliationResult:
        """Execute read-only takeover reconciliation strictly on ``GITHUB_TOKEN``."""

        guard = NoProgressGuard(operation_id=operation_id)
        dummy_proof = WriterOwnershipProof(
            repository_id=repository_id,
            pull_request=pull_request,
            operation_id=operation_id,
            run_id=1,
            run_attempt=1,
            writer_epoch=0,
            pr_head_sha="0" * 40,
            verified_by_broker=False,
        )
        req = RecoveryRequest(
            owner=owner,
            repo=repo,
            repository_id=repository_id,
            pull_request=pull_request,
            operation_id=operation_id,
            ownership_proof=dummy_proof,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
            graphql_query=graphql_query,
            has_active_write_lease=False,
            step_summary_sink=step_summary_sink,
        )
        exec_fn = self._throttled_page_executor(
            request=req, guard=guard, prior_hint=None
        )

        comment_res = self.paginator.scan_rest(
            endpoint_id="pr_issue_comments",
            path=f"/repos/{owner}/{repo}/issues/{pull_request}/comments?per_page=100",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            progress_guard=guard,
            phase_name="takeover_scan_comments",
            now_epoch=self.now_fn(),
            execute_fn=exec_fn,
        )
        review_res = self.paginator.scan_rest(
            endpoint_id="pr_reviews",
            path=f"/repos/{owner}/{repo}/pulls/{pull_request}/reviews?per_page=100",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            progress_guard=guard,
            phase_name="takeover_scan_reviews",
            now_epoch=self.now_fn(),
            execute_fn=exec_fn,
        )
        review_comments: tuple[PaginatedRecord, ...] = ()
        if scan_review_comments:
            rc_res = self.paginator.scan_rest(
                endpoint_id="pr_review_comments",
                path=f"/repos/{owner}/{repo}/pulls/{pull_request}/comments?per_page=100",
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                progress_guard=guard,
                phase_name="takeover_scan_review_comments",
                now_epoch=self.now_fn(),
                execute_fn=exec_fn,
            )
            review_comments = rc_res.records

        review_threads: tuple[PaginatedRecord, ...] = ()
        if graphql_query is not None:
            gql_res = self.paginator.scan_graphql(
                query=graphql_query,
                variables={"owner": owner, "repo": repo, "pullNumber": pull_request},
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                progress_guard=guard,
                phase_name="takeover_scan_threads",
                now_epoch=self.now_fn(),
                execute_fn=exec_fn,
            )
            review_threads = gql_res.records

        collected = self._collect_full_ledger(
            comment_res.records,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        )
        op_calls_total, op_calls_unknown, _ = _summarize_operation_provider_calls(
            collected, operation_id=operation_id
        )
        owners = collected.owners
        intents = collected.intents
        receipts = collected.receipts
        non_submissions = collected.non_submissions
        holds = collected.holds
        unresolved_results = collected.unresolved_results
        app_marker_comments = collected.app_marker_comments
        anchor_comment_id = collected.anchor_comment_id

        if collected.malformed_app_markers:
            blocker = "corrupted_app_ledger_marker"
            missing = self._format_malformed_marker_evidence(
                collected.malformed_app_markers
            )
            write_v6_step_summary(
                render_v6_hold_summary(
                    operation_id=operation_id,
                    blocker=blocker,
                    missing_evidence=missing,
                    slot_key=slot_key,
                    repository=f"{owner}/{repo}",
                    pull_request=pull_request,
                ),
                sink=step_summary_sink,
            )
            return TakeoverReconciliationResult(
                reconciliation_outcome="ambiguous_hold",
                adopted_effects=(),
                unsubmitted_intents=(),
                pending_unresolved_results=unresolved_results,
                owner_lineage=(),
                unresolved_holds=holds,
                completed_operations=(),
                reconciliation_evidence=None,
                old_owner_comment_id=anchor_comment_id,
                blocker=blocker,
                missing_evidence=missing,
                anchor_comment_id=anchor_comment_id,
            )

        # Validate App-authored owner lineage if slot/bot login is configured or owners exist.
        validated_owners: tuple[OwnerMarkerRecord, ...] = owners
        if expected_bot_login is not None:
            try:
                validated_owners = validate_owner_lineage(
                    app_marker_comments,
                    slot_key=slot_key,
                    repository_id=repository_id,
                    pull_request=pull_request,
                    app_login=expected_bot_login,
                    mac_verifier=mac_verifier,
                )
            except V6LedgerIntegrityError as exc:
                blocker = exc.diagnostic or "v6_lease_slot_continuity_unproved"
                write_v6_step_summary(
                    render_v6_hold_summary(
                        operation_id=operation_id,
                        blocker=blocker,
                        missing_evidence=(str(exc),),
                        slot_key=slot_key,
                        repository=f"{owner}/{repo}",
                        pull_request=pull_request,
                    ),
                    sink=step_summary_sink,
                )
                return TakeoverReconciliationResult(
                    reconciliation_outcome="ambiguous_hold",
                    adopted_effects=(),
                    unsubmitted_intents=(),
                    pending_unresolved_results=unresolved_results,
                    owner_lineage=(),
                    unresolved_holds=holds,
                    completed_operations=(),
                    reconciliation_evidence=None,
                    old_owner_comment_id=anchor_comment_id,
                    blocker=blocker,
                    missing_evidence=(str(exc),),
                    anchor_comment_id=anchor_comment_id,
                    operation_model_calls_total=op_calls_total,
                    operation_model_calls_unknown=op_calls_unknown,
                )

        if old_generation is not None and old_generation >= 1:
            effective_old_gen = old_generation
        elif validated_owners:
            effective_old_gen = max(o.generation for o in validated_owners)
        else:
            gen_ints = [i.generation for i in intents if i.generation is not None]
            effective_old_gen = max(gen_ints) if gen_ints else 1

        # Only surface an owner comment belonging to effective_old_gen itself;
        # an earlier generation's owner lives in slot.owner_comment_id / anchor_comment_id.
        old_owner_comment_id = collected.owner_comment_ids_by_generation.get(
            effective_old_gen
        )

        if old_generation is not None and old_generation >= 1:
            target_intents = [
                i
                for i in intents
                if (i.generation is not None and i.generation == old_generation)
                or (
                    i.generation is None
                    and old_lease_epoch is not None
                    and i.writer_epoch == old_lease_epoch
                )
            ]
        else:
            target_intents = list(intents)

        def _build_evidence(resolutions: list[dict[str, Any]]) -> dict[str, Any]:
            ev: dict[str, Any] = {
                "old_generation": effective_old_gen,
                "intent_resolutions": resolutions,
            }
            if old_owner_comment_id is not None:
                ev["old_owner_comment_id"] = old_owner_comment_id
            return ev

        def _unresolved_resolutions() -> list[dict[str, Any]]:
            items: list[dict[str, Any]] = []
            for ti in target_intents:
                tcid = collected.comment_ids_by_record_id.get(ti.record_id)
                if tcid is not None:
                    items.append(
                        {
                            "operation_id": ti.operation_id,
                            "intent_comment_id": tcid,
                            "resolution": "ambiguous_hold",
                        }
                    )
            return items

        unresolved_holds = []
        prior_analysis_hold_cid = None
        superseded_analysis_operations: set[str] = set()
        candidate_lost_write_holds: list[DurableHoldRecord] = []
        older_lost_write_holds: list[DurableHoldRecord] = []
        for hold in holds:
            if hold.resolved_by_record_id is not None:
                continue
            same_generation = hold.generation == effective_old_gen
            if (
                (not same_generation or hold.lease_epoch == old_lease_epoch)
                and expected_app_id is not None
                and collected.prior_analysis_hold(
                    hold,
                    slot_key=slot_key,
                    generation=effective_old_gen,
                    head_sha=current_head_sha,
                    operation_id=operation_id,
                    fresh_pull_request_review=fresh_pull_request_review,
                    allow_same_head_rescan=allow_same_head_rescan,
                    allow_same_head_review_remaining=allow_same_head_review_remaining,
                )
            ):
                if same_generation:
                    superseded_analysis_operations.add(hold.operation_id)
                    prior_analysis_hold_cid = collected.comment_ids_by_record_id.get(
                        hold.record_id
                    )
                continue
            if (
                expected_app_id is not None
                and hold.slot_key == slot_key
                and _lost_write_hold_expected_effects(hold) is not None
                and collected.comment_ids_by_record_id.get(hold.record_id) is not None
            ):
                if (
                    same_generation
                    and (old_lease_epoch is None or hold.lease_epoch == old_lease_epoch)
                    and not candidate_lost_write_holds
                ):
                    candidate_lost_write_holds.append(hold)
                    continue
                if hold.generation < effective_old_gen:
                    older_lost_write_holds.append(hold)
                    continue
            unresolved_holds.append(hold)
        charges: tuple[BatchAttemptRecord | BatchOutputRecord, ...] = (
            *collected.batch_attempts,
            *collected.batch_outputs,
        )
        witnessed: dict[
            tuple[str, str, str, int], BatchAttemptRecord | BatchOutputRecord | None
        ] = {}
        for charge in charges:
            key = (
                charge.operation_id,
                charge.plan_sha256,
                charge.batch_id,
                charge.attempt,
            )
            confirmed = (
                isinstance(charge, BatchOutputRecord)
                and _batch_output_has_complete_analysis_coverage(charge)
            ) or (
                isinstance(charge, BatchAttemptRecord)
                and charge.confirmed_analysis_stop
            )
            if key in witnessed and witnessed[key] != charge:
                # Conflicting outcomes cannot settle an interrupted dispatch.
                witnessed[key] = None
            else:
                witnessed[key] = charge if confirmed else None

        def _orphaned_dispatch_superseded_by_new_review(d: BatchDispatchRecord) -> bool:
            if (
                expected_app_id is None
                or current_head_sha is None
                or d.operation_id == operation_id
                or not (fresh_pull_request_review or allow_same_head_rescan)
                or (d.operation_id, d.plan_sha256, d.batch_id, d.attempt) in witnessed
                or any(
                    other != d
                    and other.operation_id == d.operation_id
                    and other.generation == d.generation
                    and other.batch_id == d.batch_id
                    and other.attempt == d.attempt
                    for other in collected.batch_dispatches
                )
            ):
                return False
            matching_owners = [
                o
                for o in validated_owners
                if o.slot_key == slot_key
                and o.generation == effective_old_gen
                and (old_lease_epoch is None or o.lease_epoch == old_lease_epoch)
                and (
                    o.operation_id == d.operation_id
                    or (
                        (m := _COMMAND_OWNER_OPERATION_RE.fullmatch(o.operation_id))
                        is not None
                        and d.operation_id
                        == f"{m.group(1)}:{o.pr_head_sha[:12]}:pr_review_publish"
                    )
                )
            ]
            if len(matching_owners) != 1:
                return False
            old_owner = matching_owners[0]
            if not (
                (
                    fresh_pull_request_review
                    and old_owner.pr_head_sha != current_head_sha
                )
                or allow_same_head_rescan
            ):
                return False
            plan_info = collected.verified_plan_and_prompts(
                operation_id=d.operation_id,
                pr_head_sha=old_owner.pr_head_sha,
            )
            if plan_info is None:
                return False
            _, plan_sha, prompts = plan_info
            return d.plan_sha256 == plan_sha and d.prompt_sha256 == prompts.get(
                d.batch_id
            )

        pending_dispatches = tuple(
            d
            for d in collected.batch_dispatches
            if d.generation == effective_old_gen
            and d.operation_id not in superseded_analysis_operations
            and witnessed.get((d.operation_id, d.plan_sha256, d.batch_id, d.attempt))
            is None
            and not _orphaned_dispatch_superseded_by_new_review(d)
        )
        pending_deferred_intents: list[str] = []
        prior_ops = {
            o.operation_id
            for o in collected.owners
            if o.generation == effective_old_gen
            and o.operation_id not in superseded_analysis_operations
        }
        for prior_op in sorted(prior_ops):
            _, _, unconfirmed_ids = deferred_decision_call_summary(
                collected.assessment_parts, prior_op
            )
            pending_deferred_intents.extend(unconfirmed_ids)
        if unresolved_holds or pending_dispatches or pending_deferred_intents:
            blocker = (
                "unresolved_durable_hold"
                if unresolved_holds
                else (
                    "ambiguous_deferred_decision_outcome"
                    if pending_deferred_intents and not pending_dispatches
                    else "ambiguous_batch_inference_outcome"
                )
            )
            missing = (
                tuple(h.record_id for h in unresolved_holds)
                + tuple(d.record_id for d in pending_dispatches)
                + tuple(pending_deferred_intents)
            )
            write_v6_step_summary(
                render_v6_hold_summary(
                    operation_id=operation_id,
                    blocker=blocker,
                    missing_evidence=missing,
                    slot_key=slot_key,
                    repository=f"{owner}/{repo}",
                    pull_request=pull_request,
                ),
                sink=step_summary_sink,
            )
            return TakeoverReconciliationResult(
                reconciliation_outcome="ambiguous_hold",
                adopted_effects=(),
                unsubmitted_intents=(),
                pending_unresolved_results=unresolved_results,
                owner_lineage=validated_owners,
                unresolved_holds=tuple(unresolved_holds),
                completed_operations=(),
                reconciliation_evidence=_build_evidence(_unresolved_resolutions()),
                old_owner_comment_id=old_owner_comment_id,
                blocker=blocker,
                missing_evidence=missing,
                anchor_comment_id=anchor_comment_id,
                operation_model_calls_total=op_calls_total,
                operation_model_calls_unknown=op_calls_unknown,
            )

        summary = reconcile_immutable_records(intents, receipts)
        if summary.conflicting_records:
            blocker = "conflicting_immutable_records"
            missing = tuple(c.record_id for c in summary.conflicting_records)
            write_v6_step_summary(
                render_v6_hold_summary(
                    operation_id=operation_id,
                    blocker=blocker,
                    missing_evidence=missing,
                    slot_key=slot_key,
                    repository=f"{owner}/{repo}",
                    pull_request=pull_request,
                ),
                sink=step_summary_sink,
            )
            return TakeoverReconciliationResult(
                reconciliation_outcome="ambiguous_hold",
                adopted_effects=(),
                unsubmitted_intents=(),
                pending_unresolved_results=unresolved_results,
                owner_lineage=validated_owners,
                unresolved_holds=tuple(candidate_lost_write_holds),
                completed_operations=summary.completed_operations,
                reconciliation_evidence=_build_evidence(_unresolved_resolutions()),
                old_owner_comment_id=old_owner_comment_id,
                blocker=blocker,
                missing_evidence=missing,
                anchor_comment_id=anchor_comment_id,
                operation_model_calls_total=op_calls_total,
                operation_model_calls_unknown=op_calls_unknown,
            )

        unsettled_older_holds = tuple(
            hold
            for hold in older_lost_write_holds
            if not _lost_write_hold_settled_by_ledger(
                hold,
                slot_key=slot_key,
                intents=intents,
                matched_receipts=summary.matched_receipts,
                non_submissions=non_submissions,
                comment_ids_by_record_id=collected.comment_ids_by_record_id,
            )
        )
        if unsettled_older_holds:
            blocker = "unresolved_durable_hold"
            missing = tuple(h.record_id for h in unsettled_older_holds)
            write_v6_step_summary(
                render_v6_hold_summary(
                    operation_id=operation_id,
                    blocker=blocker,
                    missing_evidence=missing,
                    slot_key=slot_key,
                    repository=f"{owner}/{repo}",
                    pull_request=pull_request,
                ),
                sink=step_summary_sink,
            )
            return TakeoverReconciliationResult(
                reconciliation_outcome="ambiguous_hold",
                adopted_effects=(),
                unsubmitted_intents=(),
                pending_unresolved_results=unresolved_results,
                owner_lineage=validated_owners,
                unresolved_holds=unsettled_older_holds,
                completed_operations=summary.completed_operations,
                reconciliation_evidence=_build_evidence(_unresolved_resolutions()),
                old_owner_comment_id=old_owner_comment_id,
                blocker=blocker,
                missing_evidence=missing,
                anchor_comment_id=anchor_comment_id,
                operation_model_calls_total=op_calls_total,
                operation_model_calls_unknown=op_calls_unknown,
            )

        check_runs_by_head: dict[str, tuple[PaginatedRecord, ...]] = {}
        if scan_check_runs:
            for intent in target_intents:
                if intent.effect_kind in {
                    "check_run",
                    "pr_check_run",
                    "check_run_write",
                    "check_publish",
                } and (intent.pr_head_sha not in check_runs_by_head):
                    cr_res = self.paginator.scan_rest(
                        endpoint_id="check_runs_and_suites",
                        path=(
                            f"/repos/{owner}/{repo}/commits/"
                            f"{intent.pr_head_sha}/check-runs?filter=all&per_page=100"
                        ),
                        event=event,
                        visibility=visibility,
                        granted_scopes=granted_scopes,
                        progress_guard=guard,
                        phase_name=f"takeover_scan_check_runs:{intent.pr_head_sha[:7]}",
                        now_epoch=self.now_fn(),
                        execute_fn=exec_fn,
                        record_extractor=lambda body: tuple(
                            PaginatedRecord.from_payload(
                                item.get("id", item.get("node_id")), item
                            )
                            for item in (
                                body.get("check_runs", ())
                                if isinstance(body, Mapping)
                                else body
                            )
                            if isinstance(item, Mapping)
                        ),
                    )
                    check_runs_by_head[intent.pr_head_sha] = cr_res.records

        receipt_by_op_payload: dict[tuple[str, str], CompletionReceiptRecord] = {
            (r.operation_id, r.payload_sha256): r for r in summary.matched_receipts
        }
        adopted: list[tuple[WriteIntentRecord, str | int]] = []
        unsubmitted: list[WriteIntentRecord] = []
        intent_resolutions: list[dict[str, Any]] = []
        hold_blocker: str | None = None
        hold_missing: list[str] = []
        hold_head_sha: str | None = None
        hold_op_id: str | None = None

        del (
            affirmative_non_submission_ops
        )  # Read-only Gate 2 requires PR-resident NonSubmissionProofRecord.

        for intent in target_intents:
            intent_cid = collected.comment_ids_by_record_id.get(intent.record_id)
            if intent_cid is None:
                hold_blocker = hold_blocker or "missing_intent_comment_id"
                hold_missing.append(f"intent_comment_id:{intent.record_id}")
                hold_head_sha = hold_head_sha or intent.pr_head_sha
                hold_op_id = hold_op_id or intent.operation_id
                continue

            existing_receipt = receipt_by_op_payload.get(
                (intent.operation_id, intent.payload_sha256)
            )
            if existing_receipt is not None:
                if existing_receipt.writer_epoch != intent.writer_epoch:
                    hold_blocker = hold_blocker or "ambiguous_receipt_outcome"
                    hold_missing.append(
                        f"receipt_writer_epoch:{existing_receipt.record_id}"
                    )
                    hold_head_sha = hold_head_sha or intent.pr_head_sha
                    hold_op_id = hold_op_id or intent.operation_id
                    intent_resolutions.append(
                        {
                            "operation_id": intent.operation_id,
                            "intent_comment_id": intent_cid,
                            "resolution": "ambiguous_hold",
                        }
                    )
                    continue
                receipt_cid = collected.comment_ids_by_record_id.get(
                    existing_receipt.record_id
                )
                if receipt_cid is not None:
                    intent_resolutions.append(
                        {
                            "operation_id": intent.operation_id,
                            "intent_comment_id": intent_cid,
                            "resolution": "receipt_present",
                            "receipt_comment_id": receipt_cid,
                        }
                    )
                    continue
                hold_blocker = hold_blocker or "missing_receipt_comment_id"
                hold_missing.append(f"receipt_comment_id:{existing_receipt.record_id}")
                hold_head_sha = hold_head_sha or intent.pr_head_sha
                hold_op_id = hold_op_id or intent.operation_id
                intent_resolutions.append(
                    {
                        "operation_id": intent.operation_id,
                        "intent_comment_id": intent_cid,
                        "resolution": "ambiguous_hold",
                    }
                )
                continue

            matched_ids, contradictory = _match_native_effects_for_intent(
                intent,
                review_writer=collected.review_writers.get(intent),
                expected_app_id=expected_app_id,
                expected_bot_login=expected_bot_login,
                expected_bot_user_id=expected_bot_user_id,
                reviews=review_res.records,
                issue_comments=comment_res.records,
                review_comments=review_comments,
                check_runs=check_runs_by_head.get(intent.pr_head_sha, ()),
                review_threads=review_threads,
            )
            if contradictory:
                hold_blocker = hold_blocker or "contradictory_effect_match"
                hold_missing.append(f"contradictory_effect:{intent.operation_id}")
                hold_head_sha = hold_head_sha or intent.pr_head_sha
                hold_op_id = hold_op_id or intent.operation_id
                intent_resolutions.append(
                    {
                        "operation_id": intent.operation_id,
                        "intent_comment_id": intent_cid,
                        "resolution": "ambiguous_hold",
                    }
                )
                continue
            if len(matched_ids) > 1:
                hold_blocker = hold_blocker or "duplicate_effect_match"
                hold_missing.append(f"duplicate_effect:{intent.operation_id}")
                hold_head_sha = hold_head_sha or intent.pr_head_sha
                hold_op_id = hold_op_id or intent.operation_id
                intent_resolutions.append(
                    {
                        "operation_id": intent.operation_id,
                        "intent_comment_id": intent_cid,
                        "resolution": "ambiguous_hold",
                    }
                )
                continue
            if len(matched_ids) == 1:
                eff_id = matched_ids[0]
                adopted.append((intent, eff_id))
                intent_resolutions.append(
                    {
                        "operation_id": intent.operation_id,
                        "intent_comment_id": intent_cid,
                        "resolution": "adopted_effect",
                        "native_effect_kind": _canonical_native_effect_kind(
                            intent.effect_kind
                        ),
                        "native_effect_id": eff_id,
                    }
                )
                continue

            intent_gen = (
                intent.generation
                if intent.generation is not None
                else effective_old_gen
            )
            matched_proof: NonSubmissionProofRecord | None = None
            matched_proof_cid: int | None = None
            for proof in non_submissions:
                if (
                    proof.operation_id == intent.operation_id
                    and proof.generation == intent_gen
                    and proof.payload_sha256 == intent.payload_sha256
                    and proof.pr_head_sha == intent.pr_head_sha
                    and proof.slot_key == slot_key
                    and proof.proof_kind in VALID_NON_SUBMISSION_PROOF_KINDS
                ):
                    pcid = collected.comment_ids_by_record_id.get(proof.record_id)
                    if pcid is not None:
                        matched_proof = proof
                        matched_proof_cid = pcid
                        break

            if matched_proof is not None and matched_proof_cid is not None:
                unsubmitted.append(intent)
                intent_resolutions.append(
                    {
                        "operation_id": intent.operation_id,
                        "intent_comment_id": intent_cid,
                        "resolution": "proved_not_submitted",
                        "proof_comment_id": matched_proof_cid,
                    }
                )
                continue

            canonical_kind = _canonical_native_effect_kind(intent.effect_kind)
            surface_completely_scanned = (
                canonical_kind
                in {
                    "pull_request_review",
                    "issue_comment",
                    "pull_request_review_comment",
                    "check_run",
                }
                and (
                    canonical_kind != "pull_request_review_comment"
                    or scan_review_comments
                )
                and (canonical_kind != "check_run" or scan_check_runs)
            )
            if (
                token_cleared
                and surface_completely_scanned
                and isinstance(current_head_sha, str)
                and bool(current_head_sha.strip())
                and intent.pr_head_sha != current_head_sha
            ):
                unsubmitted.append(intent)
                intent_resolutions.append(
                    {
                        "operation_id": intent.operation_id,
                        "intent_comment_id": intent_cid,
                        "resolution": "proved_not_submitted",
                        "stale_head_zero_effect": True,
                    }
                )
                continue

            hold_blocker = hold_blocker or "unproved_non_submission_after_intent"
            hold_missing.append(
                f"effect_verification:{intent.operation_id}:{intent.payload_sha256}"
            )
            hold_head_sha = hold_head_sha or intent.pr_head_sha
            hold_op_id = hold_op_id or intent.operation_id
            intent_resolutions.append(
                {
                    "operation_id": intent.operation_id,
                    "intent_comment_id": intent_cid,
                    "resolution": "ambiguous_hold",
                }
            )

        evidence = _build_evidence(intent_resolutions)
        if hold_blocker is not None:
            effective_blocker = (
                "unresolved_durable_hold"
                if candidate_lost_write_holds
                else hold_blocker
            )
            missing_tuple = (
                tuple(h.record_id for h in candidate_lost_write_holds)
                + tuple(hold_missing)
                if candidate_lost_write_holds
                else tuple(hold_missing)
            )
            write_v6_step_summary(
                render_v6_hold_summary(
                    operation_id=hold_op_id or operation_id,
                    blocker=effective_blocker,
                    missing_evidence=missing_tuple,
                    slot_key=slot_key,
                    repository=f"{owner}/{repo}",
                    pull_request=pull_request,
                    pr_head_sha=hold_head_sha,
                ),
                sink=step_summary_sink,
            )
            return TakeoverReconciliationResult(
                reconciliation_outcome="ambiguous_hold",
                adopted_effects=tuple(adopted),
                unsubmitted_intents=(),
                pending_unresolved_results=unresolved_results,
                owner_lineage=validated_owners,
                unresolved_holds=tuple(candidate_lost_write_holds),
                completed_operations=summary.completed_operations,
                reconciliation_evidence=evidence,
                old_owner_comment_id=old_owner_comment_id,
                blocker=effective_blocker,
                missing_evidence=missing_tuple,
                anchor_comment_id=anchor_comment_id,
                operation_model_calls_total=op_calls_total,
                operation_model_calls_unknown=op_calls_unknown,
            )

        verified_lost_write_hold_cid: int | None = None
        if candidate_lost_write_holds:
            resolved_by_effect_key: dict[tuple[str, str, str, int], str] = {}
            resolution_by_cid = {
                int(item["intent_comment_id"]): str(item.get("resolution") or "")
                for item in intent_resolutions
                if type(item.get("intent_comment_id")) is int
            }
            for intent in target_intents:
                icid = collected.comment_ids_by_record_id.get(intent.record_id)
                if icid is None:
                    continue
                res_kind = resolution_by_cid.get(icid)
                if res_kind in {
                    "receipt_present",
                    "adopted_effect",
                    "proved_not_submitted",
                }:
                    resolved_by_effect_key[
                        (
                            intent.operation_id,
                            intent.payload_sha256,
                            intent.pr_head_sha,
                            intent.writer_epoch,
                        )
                    ] = res_kind

            unverified_candidate_holds: list[DurableHoldRecord] = []
            for hold in candidate_lost_write_holds:
                expected_effects = _lost_write_hold_expected_effects(hold) or ()
                hold_cid = collected.comment_ids_by_record_id.get(hold.record_id)
                all_verified = (
                    hold_cid is not None
                    and bool(expected_effects)
                    and all(
                        (
                            op_id,
                            payload_sha,
                            hold.pr_head_sha,
                            hold.lease_epoch,
                        )
                        in resolved_by_effect_key
                        for op_id, payload_sha in expected_effects
                    )
                )
                if all_verified:
                    verified_lost_write_hold_cid = hold_cid
                else:
                    unverified_candidate_holds.append(hold)
            if unverified_candidate_holds:
                missing_tuple = tuple(h.record_id for h in unverified_candidate_holds)
                write_v6_step_summary(
                    render_v6_hold_summary(
                        operation_id=operation_id,
                        blocker="unresolved_durable_hold",
                        missing_evidence=missing_tuple,
                        slot_key=slot_key,
                        repository=f"{owner}/{repo}",
                        pull_request=pull_request,
                    ),
                    sink=step_summary_sink,
                )
                return TakeoverReconciliationResult(
                    reconciliation_outcome="ambiguous_hold",
                    adopted_effects=tuple(adopted),
                    unsubmitted_intents=(),
                    pending_unresolved_results=unresolved_results,
                    owner_lineage=validated_owners,
                    unresolved_holds=tuple(unverified_candidate_holds),
                    completed_operations=summary.completed_operations,
                    reconciliation_evidence=evidence,
                    old_owner_comment_id=old_owner_comment_id,
                    blocker="unresolved_durable_hold",
                    missing_evidence=missing_tuple,
                    anchor_comment_id=anchor_comment_id,
                    operation_model_calls_total=op_calls_total,
                    operation_model_calls_unknown=op_calls_unknown,
                )

        if adopted:
            outcome = "adopted_missing_receipt"
        elif unsubmitted:
            outcome = "proved_not_submitted"
        else:
            outcome = "clean_receipts"

        return TakeoverReconciliationResult(
            reconciliation_outcome=outcome,
            adopted_effects=tuple(adopted),
            unsubmitted_intents=tuple(unsubmitted),
            pending_unresolved_results=unresolved_results,
            owner_lineage=validated_owners,
            unresolved_holds=(),
            completed_operations=summary.completed_operations,
            reconciliation_evidence=evidence,
            old_owner_comment_id=old_owner_comment_id,
            prior_analysis_hold_comment_id=prior_analysis_hold_cid,
            anchor_comment_id=anchor_comment_id,
            operation_model_calls_total=op_calls_total,
            operation_model_calls_unknown=op_calls_unknown,
            verified_lost_write_hold_comment_id=verified_lost_write_hold_cid,
        )

    def _reconcile_unreconciled_detail_intents(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        comment_records: Sequence[PaginatedRecord],
        intents: Sequence[WriteIntentRecord],
        receipts: Sequence[CompletionReceiptRecord],
        non_submissions: Sequence[NonSubmissionProofRecord],
        owners: Sequence[OwnerMarkerRecord],
        owner_cid: int | None,
        comment_ids_by_record_id: dict[str, int],
        summary: Any,
    ) -> tuple[
        tuple[CompletionReceiptRecord, ...],
        Any,
        int | None,
        int,
        RecoveryHold | None,
    ]:
        """Reconcile any unfinished ``:detail:*`` intents before new analysis or publication."""

        detail_prefix = f"{request.operation_id}:detail:"
        detail_unreconciled = [
            intent
            for intent in summary.unreconciled_intents
            if intent.operation_id.startswith(detail_prefix)
        ]
        if not detail_unreconciled:
            return tuple(receipts), summary, owner_cid, 0, None

        readback_gets = 0
        updated_receipts = list(receipts)
        by_op: dict[str, list[WriteIntentRecord]] = {}
        for intent in detail_unreconciled:
            by_op.setdefault(intent.operation_id, []).append(intent)

        for d_op_id, d_intents in by_op.items():
            latest = d_intents[-1]
            outcome_known, landed, verified_id, gets = self._reconcile_effect_surface(
                request=request,
                guard=guard,
                prior_hint=prior_hint,
                expected_payload_sha256=latest.payload_sha256,
                scanned_reviews=comment_records,
                expected_head_sha=latest.pr_head_sha,
                rescan_before_verify=False,
                operation_id=d_op_id,
                effect_kind=latest.effect_kind or "issue_comment",
            )
            readback_gets += gets
            if not outcome_known:
                return (
                    tuple(updated_receipts),
                    summary,
                    owner_cid,
                    readback_gets,
                    self._finalize_hold(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="ambiguous_write_outcome",
                        missing_evidence=(
                            f"effect_verification:{d_op_id}:{latest.payload_sha256}",
                        ),
                    ),
                )
            if landed and verified_id is not None:
                guard.record_step(
                    new_records_count=0,
                    reconciled_effect=True,
                    new_phase="reconcile_detail_landed",
                    state_digest=latest.payload_sha256,
                )
                if owner_cid is None:
                    owner_cid = self._persist_owner_marker_if_needed(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        existing_owners=owners,
                        comment_ids_by_record_id=comment_ids_by_record_id,
                    )
                try:
                    receipt, r_gets, r_cid = self._persist_completion_receipt(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        github_effect_id=verified_id,
                        payload_sha256=latest.payload_sha256,
                        existing_receipts=updated_receipts,
                        comment_ids_by_record_id=comment_ids_by_record_id,
                        operation_id=d_op_id,
                        effect_writer_epoch=latest.writer_epoch,
                    )
                except (_AmbiguousReceiptOutcomeError, ReviewInputError) as exc:
                    if (
                        isinstance(exc, ReviewInputError)
                        and exc.diagnostic != "lost_write_outcome_unverified"
                    ):
                        raise
                    return (
                        tuple(updated_receipts),
                        summary,
                        owner_cid,
                        readback_gets,
                        self._finalize_hold(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="ambiguous_receipt_outcome",
                            missing_evidence=(
                                f"receipt_verification:{d_op_id}:{latest.payload_sha256}",
                            ),
                        ),
                    )
                readback_gets += r_gets
                updated_receipts.append(receipt)
                if r_cid is not None:
                    comment_ids_by_record_id[receipt.record_id] = r_cid
                continue

            has_non_sub = any(
                proof.operation_id == latest.operation_id
                and proof.payload_sha256 == latest.payload_sha256
                and proof.pr_head_sha == latest.pr_head_sha
                and proof.proof_kind in VALID_NON_SUBMISSION_PROOF_KINDS
                and (request.slot_key is None or proof.slot_key == request.slot_key)
                and (latest.generation is None or proof.generation == latest.generation)
                for proof in non_submissions
            )
            if not has_non_sub and not request.affirmative_non_submission:
                if request.has_active_write_lease:
                    self._verify_write_boundary(
                        request=request,
                        guard=guard,
                        prior_durable_hint=prior_hint,
                    )
                return (
                    tuple(updated_receipts),
                    summary,
                    owner_cid,
                    readback_gets,
                    self._finalize_hold(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="unproved_non_submission_after_intent",
                        missing_evidence=(
                            f"non_submission_proof:{d_op_id}:{latest.payload_sha256}",
                        ),
                    ),
                )

        new_summary = reconcile_immutable_records(intents, updated_receipts)
        return tuple(updated_receipts), new_summary, owner_cid, readback_gets, None

    def _ensure_pr_batch_plan(
        self,
        *,
        request: RecoveryRequest,
        context: V6FreshAnalysisContext,
        input_digest: str,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        collected: _CollectedLedger,
        comment_ids_by_record_id: dict[str, int],
        model_calls_started: int = 0,
        operation_model_calls_total: int | None = None,
        operation_model_calls_unknown: bool = False,
        primary_call_budget: bool = False,
    ) -> tuple[BatchPlanRecord | None, RecoveryHold | None]:
        """Load, reconstruct, or persist the PR-resident batch plan (inline or split)."""

        def _hold(
            blocker: str, missing_evidence: tuple[str, ...]
        ) -> tuple[None, RecoveryHold]:
            return (
                None,
                self._finalize_hold(
                    request=request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker=blocker,
                    missing_evidence=missing_evidence,
                    model_calls_started=model_calls_started,
                    operation_model_calls_total=operation_model_calls_total,
                    operation_model_calls_unknown=operation_model_calls_unknown,
                ),
            )

        matching_plans = [
            p
            for p in collected.batch_plans
            if p.operation_id == request.operation_id
            and p.base_sha == context.base_sha
            and p.merge_base_sha == context.merge_base_sha
            and p.pr_head_sha == context.head_sha
            and p.inventory_sha256 == context.inventory_sha256
            and p.policy_digest == context.policy_digest
            and p.configuration_digest == context.configuration_digest
        ]
        matching_manifests = [
            m
            for m in collected.batch_plan_manifests
            if m.operation_id == request.operation_id
            and m.base_sha == context.base_sha
            and m.merge_base_sha == context.merge_base_sha
            and m.pr_head_sha == context.head_sha
            and m.inventory_sha256 == context.inventory_sha256
            and m.policy_digest == context.policy_digest
            and m.configuration_digest == context.configuration_digest
        ]
        if len({canonical_sha256(record_to_dict(p)) for p in matching_plans}) > 1:
            return _hold(
                "corrupted_pr_batch_plan",
                tuple(f"conflicting_batch_plan:{p.record_id}" for p in matching_plans),
            )
        if len({m.plan_sha256 for m in matching_manifests}) > 1:
            return _hold(
                "corrupted_pr_batch_plan",
                tuple(
                    f"conflicting_batch_plan_manifest:{m.record_id}"
                    for m in matching_manifests
                ),
            )
        if matching_plans and matching_manifests:
            plan_sha = canonical_sha256(record_to_dict(matching_plans[-1]))
            manifest_sha = matching_manifests[-1].plan_sha256
            if plan_sha != manifest_sha:
                return _hold(
                    "corrupted_pr_batch_plan",
                    (
                        f"conflicting_batch_plan:{matching_plans[-1].record_id}",
                        f"conflicting_batch_plan_manifest:{matching_manifests[-1].record_id}",
                    ),
                )
        if matching_plans:
            return matching_plans[-1], None

        if matching_manifests:
            manifest_rec = matching_manifests[-1]
            try:
                reconstructed = _reconstruct_split_batch_plan(
                    manifest_rec=manifest_rec,
                    plan_parts=collected.batch_plan_parts,
                )
            except ReviewInputError as exc:
                if exc.diagnostic == "incomplete_partitioned_batch_plan_missing_part":
                    present_rids = {
                        p.record_id
                        for p in collected.batch_plan_parts
                        if p.operation_id == manifest_rec.operation_id
                        and p.pr_head_sha == manifest_rec.pr_head_sha
                    }
                    missing_evidence: tuple[str, ...] = (
                        *(
                            f"batch_plan_part:{rid}"
                            for rid in manifest_rec.part_record_ids
                            if rid not in present_rids
                        ),
                        f"batch_plan_manifest:{manifest_rec.record_id}",
                        str(exc),
                    )
                else:
                    missing_evidence = (
                        f"batch_plan_manifest:{manifest_rec.record_id}",
                        str(exc),
                    )
                return _hold(
                    exc.diagnostic or "corrupted_pr_batch_plan", missing_evidence
                )
            return reconstructed, None

        plan_rec = BatchPlanRecord(
            record_id=(
                f"batch-plan:{request.operation_id}:"
                f"{context.head_sha[:12]}:{input_digest}"
            ),
            operation_id=request.operation_id,
            base_sha=context.base_sha,
            merge_base_sha=context.merge_base_sha,
            pr_head_sha=context.head_sha,
            inventory_sha256=context.inventory_sha256,
            policy_digest=context.policy_digest,
            configuration_digest=context.configuration_digest,
            max_provider_calls=context.max_provider_calls,
            primary_call_budget=primary_call_budget,
            provider_call_reserve=context.provider_call_reserve
            if primary_call_budget
            else 0,
            batches=tuple(b.to_plan_dict() for b in context.planned_batches),
            non_text_changes=context.non_text_changes,
        )

        fits_inline = False
        try:
            inline_marker = format_v6_record_comment(plan_rec)
            fits_inline = len(inline_marker.encode("utf-8")) <= MAX_MARKER_ENCODED_BYTES
        except V6LedgerIntegrityError as exc:
            if exc.diagnostic != "v6_marker_too_large":
                raise
            fits_inline = False

        if fits_inline:

            def _find_plan_cid(ledger: _CollectedLedger) -> int | None:
                for cand in ledger.batch_plans:
                    if cand.record_id == plan_rec.record_id:
                        return ledger.comment_ids_by_record_id.get(cand.record_id)
                return None

            try:
                plan_cid = self._post_ledger_marker_with_rescan(
                    request=request,
                    guard=guard,
                    prior_hint=prior_hint,
                    record=plan_rec,
                    effect_kind_label="batch_plan",
                    find_existing_cid=_find_plan_cid,
                )
                comment_ids_by_record_id[plan_rec.record_id] = plan_cid
                return plan_rec, None
            except (
                _AmbiguousWriteOutcomeError,
                TimeoutError,
                ConnectionError,
                GitHubHTTPTransientError,
            ):
                return _hold(
                    "ambiguous_write_outcome",
                    (f"batch_plan:{plan_rec.record_id}",),
                )

        plan_sha256, candidate_parts, manifest_rec = _split_batch_plan_into_parts(
            plan_rec, input_digest=input_digest
        )
        expected_by_rid = {part.record_id: part for part in candidate_parts}
        reusable_parts_by_idx: dict[int, BatchPlanPartRecord] = {}
        for existing in collected.batch_plan_parts:
            if existing.operation_id != request.operation_id:
                continue
            if existing.record_id in expected_by_rid:
                expected = expected_by_rid[existing.record_id]
                if (
                    existing != expected
                    or canonical_sha256(_to_json_compatible(existing.part_payload))
                    != expected.part_sha256
                ):
                    return _hold(
                        "corrupted_pr_batch_plan_digest",
                        (
                            f"batch_plan_part:{existing.record_id}:{existing.part_sha256}",
                        ),
                    )
                reusable_parts_by_idx[expected.part_index] = existing
            elif existing.pr_head_sha == context.head_sha:
                if existing.plan_sha256 != plan_sha256:
                    return _hold(
                        "corrupted_pr_batch_plan",
                        (
                            f"unexpected_batch_plan_part:{existing.record_id}:{existing.plan_sha256}",
                        ),
                    )
                if (
                    existing.part_index >= len(candidate_parts)
                    or existing.total_parts != len(candidate_parts)
                    or existing != candidate_parts[existing.part_index]
                    or canonical_sha256(_to_json_compatible(existing.part_payload))
                    != candidate_parts[existing.part_index].part_sha256
                ):
                    return _hold(
                        "corrupted_pr_batch_plan_digest",
                        (
                            f"batch_plan_part:{existing.record_id}:{existing.part_sha256}",
                        ),
                    )
                reusable_parts_by_idx[existing.part_index] = existing

        pending_part_writes = sum(
            1
            for part in candidate_parts
            if part.part_index not in reusable_parts_by_idx
        )
        planned_writes = pending_part_writes + 1
        if (
            self.mutation_bound.writes_attempted + planned_writes
            > self.mutation_bound.max_writes
        ):
            raise MutationSanityBoundError(
                f"mutation sanity bound insufficient for split batch plan "
                f"({self.mutation_bound.writes_attempted}+{planned_writes}/"
                f"{self.mutation_bound.max_writes})",
                diagnostic="v6_mutation_sanity_bound_exceeded",
            )

        persisted_parts: list[BatchPlanPartRecord] = []
        for part_rec in candidate_parts:
            reused = reusable_parts_by_idx.get(part_rec.part_index)
            if reused is not None:
                persisted_parts.append(reused)
                continue

            def _find_plan_part_cid(
                ledger: _CollectedLedger,
                *,
                expected_part: BatchPlanPartRecord = part_rec,
            ) -> int | None:
                for cand in ledger.batch_plan_parts:
                    if (
                        cand == expected_part
                        and canonical_sha256(_to_json_compatible(cand.part_payload))
                        == expected_part.part_sha256
                    ):
                        return ledger.comment_ids_by_record_id.get(cand.record_id)
                return None

            try:
                part_cid = self._post_ledger_marker_with_rescan(
                    request=request,
                    guard=guard,
                    prior_hint=prior_hint,
                    record=part_rec,
                    effect_kind_label="batch_plan_part",
                    find_existing_cid=_find_plan_part_cid,
                )
                comment_ids_by_record_id[part_rec.record_id] = part_cid
                persisted_parts.append(part_rec)
            except (
                _AmbiguousWriteOutcomeError,
                TimeoutError,
                ConnectionError,
                GitHubHTTPTransientError,
            ):
                return _hold(
                    "ambiguous_write_outcome",
                    (f"batch_plan_part:{part_rec.record_id}",),
                )

        def _find_plan_manifest_cid(ledger: _CollectedLedger) -> int | None:
            for cand in ledger.batch_plan_manifests:
                if cand == manifest_rec:
                    return ledger.comment_ids_by_record_id.get(cand.record_id)
            return None

        try:
            manifest_cid = self._post_ledger_marker_with_rescan(
                request=request,
                guard=guard,
                prior_hint=prior_hint,
                record=manifest_rec,
                effect_kind_label="batch_plan_manifest",
                find_existing_cid=_find_plan_manifest_cid,
            )
            comment_ids_by_record_id[manifest_rec.record_id] = manifest_cid
        except (
            _AmbiguousWriteOutcomeError,
            TimeoutError,
            ConnectionError,
            GitHubHTTPTransientError,
        ):
            return _hold(
                "ambiguous_write_outcome",
                (f"batch_plan_manifest:{manifest_rec.record_id}",),
            )

        try:
            verified_plan = _reconstruct_split_batch_plan(
                manifest_rec=manifest_rec,
                plan_parts=persisted_parts,
            )
        except ReviewInputError as exc:
            if exc.diagnostic == "incomplete_partitioned_batch_plan_missing_part":
                present_rids = {p.record_id for p in persisted_parts}
                missing_evidence = (
                    *(
                        f"batch_plan_part:{rid}"
                        for rid in manifest_rec.part_record_ids
                        if rid not in present_rids
                    ),
                    f"batch_plan_manifest:{manifest_rec.record_id}",
                    str(exc),
                )
            else:
                missing_evidence = (
                    f"batch_plan_manifest:{manifest_rec.record_id}",
                    str(exc),
                )
            return _hold(exc.diagnostic or "corrupted_pr_batch_plan", missing_evidence)
        return verified_plan, None

    def _run_restartable_batch_analysis(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        collected: _CollectedLedger,
        owners: tuple[OwnerMarkerRecord, ...],
        owner_cid: int | None,
        unresolved_results: tuple[UnresolvedResultRecord, ...],
        result_parts: tuple[ResultPartRecord, ...],
        result_manifests: tuple[ResultManifestRecord, ...],
        comment_ids_by_record_id: dict[str, int],
        verified_throttle_checkpoint: GitHubThrottleCheckpoint | None = None,
    ) -> tuple[
        RecoveryRequest,
        UnresolvedResultRecord | None,
        int,
        tuple[OwnerMarkerRecord, ...],
        int | None,
        tuple[UnresolvedResultRecord, ...],
        tuple[ResultPartRecord, ...],
        tuple[ResultManifestRecord, ...],
        dict[str, int],
        RecoveryHold | None,
    ]:
        """Run or resume prompt-budgeted restartable batch analysis."""

        init_calls, init_unknown, _ = _summarize_operation_provider_calls(
            collected, operation_id=request.operation_id
        )
        pause_accounting: dict[str, Any] = {
            "run_calls": 0,
            "op_calls_total": init_calls,
            "op_calls_unknown": init_unknown,
        }
        try:
            return self._run_restartable_batch_analysis_impl(
                request=request,
                guard=guard,
                prior_hint=prior_hint,
                collected=collected,
                owners=owners,
                owner_cid=owner_cid,
                unresolved_results=unresolved_results,
                result_parts=result_parts,
                result_manifests=result_manifests,
                comment_ids_by_record_id=comment_ids_by_record_id,
                pause_accounting=pause_accounting,
                verified_throttle_checkpoint=verified_throttle_checkpoint,
            )
        except _ThrottlePausedSignal as paused:
            op_unknown = bool(pause_accounting["op_calls_unknown"])
            op_total = None if op_unknown else pause_accounting["op_calls_total"]
            raise _ThrottlePausedSignal(
                replace(
                    paused.outcome,
                    model_calls_started=int(pause_accounting["run_calls"]),
                    operation_model_calls_total=op_total,
                    operation_model_calls_unknown=op_unknown,
                ),
                accounting_attached=True,
            ) from paused
        finally:
            # Report only newly charged primary work, including failed attempts.
            # Pure replay and Decision API calls never create another warning.
            if "reserve_usage" in pause_accounting:
                base, reserve, total = pause_accounting["reserve_usage"]
                warning = (
                    f"Provider call reserve used {total - base} of {reserve} extra primary calls "
                    f"(base {base}, total {total} of {base + reserve})."
                )
                try:
                    written = write_v6_step_summary(
                        f"\n> [!WARNING]\n> {warning}\n", sink=request.step_summary_sink
                    )
                except Exception:
                    # A caller's optional summary callback must not mask the outcome.
                    written = False
                if not written:
                    _LOGGER.warning("%s", warning)

    def _run_restartable_batch_analysis_impl(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        collected: _CollectedLedger,
        owners: tuple[OwnerMarkerRecord, ...],
        owner_cid: int | None,
        unresolved_results: tuple[UnresolvedResultRecord, ...],
        result_parts: tuple[ResultPartRecord, ...],
        result_manifests: tuple[ResultManifestRecord, ...],
        comment_ids_by_record_id: dict[str, int],
        pause_accounting: dict[str, Any],
        verified_throttle_checkpoint: GitHubThrottleCheckpoint | None = None,
    ) -> tuple[
        RecoveryRequest,
        UnresolvedResultRecord | None,
        int,
        tuple[OwnerMarkerRecord, ...],
        int | None,
        tuple[UnresolvedResultRecord, ...],
        tuple[ResultPartRecord, ...],
        tuple[ResultManifestRecord, ...],
        dict[str, int],
        RecoveryHold | None,
    ]:
        """Internal implementation for restartable batch analysis."""

        calls_started_this_run = 0
        known_op_calls: int | None = pause_accounting["op_calls_total"]
        op_calls_unknown = bool(pause_accounting["op_calls_unknown"])

        context_loader = request.fresh_analysis_context_loader
        if (
            request.review_remaining
            and request.fresh_analysis_context_loader_no_prior is not None
        ):
            head_plans: list[BatchPlanRecord | BatchPlanManifestRecord] = [
                p
                for p in collected.batch_plans
                if p.pr_head_sha == request.ownership_proof.pr_head_sha
            ]
            head_plans.extend(
                m
                for m in collected.batch_plan_manifests
                if m.pr_head_sha == request.ownership_proof.pr_head_sha
            )
            if head_plans:
                latest_plan = max(
                    head_plans,
                    key=lambda p: collected.comment_ids_by_record_id.get(
                        p.record_id, 0
                    ),
                )
                if f":{request.pull_request}:rescan:" in latest_plan.operation_id:
                    context_loader = request.fresh_analysis_context_loader_no_prior
        assert context_loader is not None
        try:
            context = context_loader()
        except V6FreshAnalysisError as exc:
            return (
                request,
                None,
                0,
                owners,
                owner_cid,
                unresolved_results,
                result_parts,
                result_manifests,
                comment_ids_by_record_id,
                self._finalize_hold(
                    request=request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker=_normalize_hold_blocker(
                        exc.diagnostic, default="v6_fresh_analysis_failed"
                    ),
                    missing_evidence=(str(exc),),
                    model_calls_started=calls_started_this_run,
                    operation_model_calls_total=(
                        None if op_calls_unknown else known_op_calls
                    ),
                    operation_model_calls_unknown=op_calls_unknown,
                ),
            )

        scoped_request = replace(
            request,
            base_sha=context.base_sha,
            merge_base_sha=context.merge_base_sha,
            inventory_sha256=context.inventory_sha256,
            policy_digest=context.policy_digest,
            configuration_digest=context.configuration_digest,
        )
        existing_validated = self._validate_pr_resident_result(
            request=scoped_request,
            unresolved_results=unresolved_results,
            result_parts=result_parts,
            result_manifests=result_manifests,
            comment_ids_by_record_id=comment_ids_by_record_id,
        )
        if isinstance(existing_validated, UnresolvedResultRecord):
            return (
                scoped_request,
                existing_validated,
                0,
                owners,
                owner_cid,
                unresolved_results,
                result_parts,
                result_manifests,
                comment_ids_by_record_id,
                None,
            )
        if isinstance(
            existing_validated, RecoveryHold
        ) and existing_validated.blocker in {
            "corrupted_pr_unresolved_result_digest",
            "incomplete_partitioned_result_missing_manifest",
            "missing_required_pr_evidence",
            "v6_batch_findings_unverified",
        }:
            if (
                existing_validated.blocker == "v6_batch_findings_unverified"
                and owner_cid is None
            ):
                # Record this generation's owner so a later full rescan can reconcile it.
                owner_cid = self._persist_owner_marker_if_needed(
                    request=scoped_request,
                    guard=guard,
                    prior_hint=prior_hint,
                    existing_owners=owners,
                    comment_ids_by_record_id=comment_ids_by_record_id,
                )
            return (
                scoped_request,
                None,
                0,
                owners,
                owner_cid,
                unresolved_results,
                result_parts,
                result_manifests,
                comment_ids_by_record_id,
                self._finalize_hold(
                    request=scoped_request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker=existing_validated.blocker,
                    missing_evidence=existing_validated.missing_evidence,
                    model_calls_started=calls_started_this_run,
                    operation_model_calls_total=(
                        None if op_calls_unknown else known_op_calls
                    ),
                    operation_model_calls_unknown=op_calls_unknown,
                ),
            )

        context, conflicting_plan_id = _checkpoint_context(
            collected, context, operation_id=scoped_request.operation_id
        )
        prior_window = _PriorBatchWindow(
            context.max_provider_calls,
            # An explicit remaining-work operation already owns a separate
            # base allowance. It cannot renew the original reserve.
            context.provider_call_reserve
            if context.planned_batches
            and context.request_window_bytes is not None
            and not scoped_request.review_remaining
            else 0,
        )

        def record_primary_usage(total: int) -> None:
            if prior_window.base_calls < total <= prior_window.call_limit:
                pause_accounting["reserve_usage"] = (
                    prior_window.base_calls,
                    prior_window.provider_call_reserve,
                    total,
                )

        incomplete_batches: dict[str, BatchAttemptRecord] = {}
        record_id = _reserve_plan_conflict(collected, context, scoped_request)
        if not scoped_request.full_rescan:
            record_id = (
                record_id
                or conflicting_plan_id
                or _retain_prior_window(
                    collected,
                    context,
                    scoped_request.operation_id,
                    prior_window,
                    review_remaining=scoped_request.review_remaining,
                )
            )
        if record_id is not None:
            return (
                scoped_request,
                None,
                calls_started_this_run,
                owners,
                owner_cid,
                unresolved_results,
                result_parts,
                result_manifests,
                comment_ids_by_record_id,
                self._finalize_hold(
                    request=scoped_request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker="ambiguous_batch_inference_outcome",
                    missing_evidence=(record_id,),
                    model_calls_started=calls_started_this_run,
                    operation_model_calls_total=known_op_calls,
                    operation_model_calls_unknown=op_calls_unknown,
                ),
            )

        retained_coverage: V6RetainedCoverageSummary | None = None
        if scoped_request.review_remaining:
            if not context.planned_batches:
                return (
                    scoped_request,
                    None,
                    calls_started_this_run,
                    owners,
                    owner_cid,
                    unresolved_results,
                    result_parts,
                    result_manifests,
                    comment_ids_by_record_id,
                    self._finalize_hold(
                        request=replace(scoped_request, emit_durable_hold_on_pr=False),
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="v6_remaining_requires_retained_coverage",
                        missing_evidence=("retained_batch_coverage",),
                        model_calls_started=0,
                        operation_model_calls_total=(
                            None if op_calls_unknown else known_op_calls
                        ),
                        operation_model_calls_unknown=op_calls_unknown,
                    ),
                )
            expected_plan_content_sha = compute_plan_content_sha256(
                base_sha=context.base_sha,
                merge_base_sha=context.merge_base_sha,
                pr_head_sha=context.head_sha,
                inventory_sha256=context.inventory_sha256,
                policy_digest=context.policy_digest,
                configuration_digest=context.configuration_digest,
                batches=[b.to_plan_dict() for b in context.planned_batches],
                non_text_changes=context.non_text_changes,
            )
            try:
                retained_coverage = require_retained_coverage(
                    pr_head_sha=context.head_sha,
                    policy_digest=context.policy_digest,
                    configuration_digest=context.configuration_digest,
                    inventory_sha256=context.inventory_sha256,
                    plan_sha256=expected_plan_content_sha,
                    base_sha=context.base_sha,
                    merge_base_sha=context.merge_base_sha,
                    planned_batches=context.planned_batches,
                    non_text_changes=context.non_text_changes,
                    batch_plans=tuple(
                        p
                        for p in collected.batch_plans
                        if prior_window.remaining_operations is None
                        or p.operation_id in prior_window.remaining_operations
                    ),
                    batch_plan_parts=collected.batch_plan_parts,
                    batch_plan_manifests=tuple(
                        m
                        for m in collected.batch_plan_manifests
                        if prior_window.remaining_operations is None
                        or m.operation_id in prior_window.remaining_operations
                    ),
                    batch_outputs=collected.batch_outputs,
                    completion_receipts=collected.receipts,
                    intents=collected.intents,
                )
            except ReviewInputError as exc:
                return (
                    scoped_request,
                    None,
                    calls_started_this_run,
                    owners,
                    owner_cid,
                    unresolved_results,
                    result_parts,
                    result_manifests,
                    comment_ids_by_record_id,
                    self._finalize_hold(
                        request=(
                            replace(scoped_request, emit_durable_hold_on_pr=False)
                            if exc.diagnostic
                            == "v6_remaining_requires_retained_coverage"
                            else scoped_request
                        ),
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker=(
                            exc.diagnostic or "v6_remaining_requires_retained_coverage"
                        ),
                        missing_evidence=("retained_batch_coverage",),
                        model_calls_started=0,
                        operation_model_calls_total=(
                            None if op_calls_unknown else known_op_calls
                        ),
                        operation_model_calls_unknown=op_calls_unknown,
                    ),
                )

        if owner_cid is None:
            owner_cid = self._persist_owner_marker_if_needed(
                request=scoped_request,
                guard=guard,
                prior_hint=prior_hint,
                existing_owners=owners,
                comment_ids_by_record_id=comment_ids_by_record_id,
            )
            if (
                scoped_request.owner_marker is not None
                and scoped_request.owner_marker not in owners
            ):
                owners = (*owners, scoped_request.owner_marker)

        input_digest = _request_input_digest(
            scoped_request, pr_head_sha=context.head_sha
        )
        pending_carried = _carried_finding_intents(
            collected, scoped_request.operation_id
        )
        if pending_carried:
            return (
                scoped_request,
                None,
                calls_started_this_run,
                owners,
                owner_cid,
                unresolved_results,
                result_parts,
                result_manifests,
                comment_ids_by_record_id,
                self._finalize_hold(
                    request=scoped_request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker="ambiguous_carried_finding_outcome",
                    missing_evidence=pending_carried,
                    model_calls_started=calls_started_this_run,
                    operation_model_calls_total=None,
                    operation_model_calls_unknown=True,
                ),
            )

        batch_results_by_id: dict[str, Any] = {}
        outputs_by_id: dict[str, BatchOutputRecord] = {}
        session_deferred_parts: list[ReassessmentPartRecord] = []
        plan_sha256_for_deferred: str = ""
        run_timeout_ms = (
            context.review_deadline_seconds * 1000
            if context.review_deadline_seconds is not None
            else DEFAULT_RESOURCE_BUDGET_TIMEOUT_MS
        )
        verify_deadline_ms: int = int(self.now_fn() * 1000) + run_timeout_ms
        batch_window_calls_used: int | None = None
        batch_accounting: BatchAccounting | None = None
        accounting_unverified = False
        if context.planned_batches:
            plan_rec, plan_hold = self._ensure_pr_batch_plan(
                request=scoped_request,
                context=replace(
                    context,
                    max_provider_calls=prior_window.base_calls,
                    provider_call_reserve=prior_window.provider_call_reserve,
                ),
                input_digest=input_digest,
                guard=guard,
                prior_hint=prior_hint,
                collected=collected,
                comment_ids_by_record_id=comment_ids_by_record_id,
                model_calls_started=calls_started_this_run,
                operation_model_calls_total=(
                    None if op_calls_unknown else known_op_calls
                ),
                operation_model_calls_unknown=op_calls_unknown,
                primary_call_budget=(
                    context.request_window_bytes is not None
                    and prior_window.primary_call_budget is not False
                ),
            )
            if plan_hold is not None:
                return (
                    scoped_request,
                    None,
                    calls_started_this_run,
                    owners,
                    owner_cid,
                    unresolved_results,
                    result_parts,
                    result_manifests,
                    comment_ids_by_record_id,
                    plan_hold,
                )
            if (
                plan_rec is None
                or plan_rec.batches
                != tuple(b.to_plan_dict() for b in context.planned_batches)
                or plan_rec.non_text_changes != context.non_text_changes
            ):
                return (
                    scoped_request,
                    None,
                    calls_started_this_run,
                    owners,
                    owner_cid,
                    unresolved_results,
                    result_parts,
                    result_manifests,
                    comment_ids_by_record_id,
                    self._finalize_hold(
                        request=scoped_request,
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="corrupted_pr_batch_plan",
                        missing_evidence=(
                            f"batch_plan:{scoped_request.operation_id}:{context.head_sha[:12]}",
                        ),
                        model_calls_started=calls_started_this_run,
                        operation_model_calls_total=(
                            None if op_calls_unknown else known_op_calls
                        ),
                        operation_model_calls_unknown=op_calls_unknown,
                    ),
                )

            prior_window.restrict_to(plan_rec)
            accounting_unverified = (
                plan_rec.primary_call_budget and context.request_window_bytes is None
            ) or prior_window.primary_call_budget not in (
                None,
                plan_rec.primary_call_budget,
            )
            prior_window.primary_call_budget = plan_rec.primary_call_budget
            plan_sha256 = canonical_sha256(record_to_dict(plan_rec))
            plan_sha256_for_deferred = plan_sha256
            scoped_request = replace(scoped_request, review_plan=plan_rec)
            planned_by_id = {b.batch_id: b for b in context.planned_batches}
            matching_dispatches = [
                d
                for d in collected.batch_dispatches
                if d.operation_id == scoped_request.operation_id
                and d.plan_sha256 == plan_sha256
            ]
            matching_outputs = [
                o
                for o in collected.batch_outputs
                if o.operation_id == scoped_request.operation_id
                and o.plan_sha256 == plan_sha256
            ]
            matching_attempts = [
                a
                for a in collected.batch_attempts
                if a.operation_id == scoped_request.operation_id
                and a.plan_sha256 == plan_sha256
            ]
            attempts_by_key: dict[tuple[str, int], BatchAttemptRecord] = {
                (a.batch_id, a.attempt): a for a in matching_attempts
            }
            paid = matching_attempts or matching_outputs
            settled_plan = _attempt_plan(collected, paid[0]) if paid else None
            for out_rec in matching_outputs:
                if out_rec.batch_id in planned_by_id:
                    expected_hunks = set(
                        planned_by_id[out_rec.batch_id].primary_hunk_ids
                    )
                    previous = attempts_by_key.get(
                        (out_rec.batch_id, out_rec.attempt - 1)
                    )
                    legacy_recovery = (
                        previous is not None and not previous.has_checkpoint
                    )
                    if (
                        out_rec.batch_id in outputs_by_id
                        or not _batch_output_has_complete_analysis_coverage(out_rec)
                        or set(out_rec.hunk_ids_reviewed) != expected_hunks
                        or (
                            out_rec.attempt > 1
                            and settled_plan != plan_rec
                            and not legacy_recovery
                        )
                    ):
                        return (
                            scoped_request,
                            None,
                            calls_started_this_run,
                            owners,
                            owner_cid,
                            unresolved_results,
                            result_parts,
                            result_manifests,
                            comment_ids_by_record_id,
                            self._finalize_hold(
                                request=scoped_request,
                                guard=guard,
                                prior_hint=prior_hint,
                                blocker="ambiguous_batch_inference_outcome",
                                missing_evidence=(
                                    f"batch_hunk_coverage:{out_rec.batch_id}",
                                ),
                                model_calls_started=calls_started_this_run,
                                operation_model_calls_total=(
                                    None if op_calls_unknown else known_op_calls
                                ),
                                operation_model_calls_unknown=op_calls_unknown,
                            ),
                        )
                    outputs_by_id[out_rec.batch_id] = out_rec
            if retained_coverage is not None:
                for batch_id, out_payload in retained_coverage.adopted_outputs_by_batch:
                    if batch_id in outputs_by_id:
                        continue
                    adopted_rec = _record_from_mapping(dict(out_payload))
                    if (
                        isinstance(adopted_rec, BatchOutputRecord)
                        and adopted_rec.batch_id in planned_by_id
                        and _batch_output_has_complete_analysis_coverage(adopted_rec)
                        and set(adopted_rec.hunk_ids_reviewed)
                        == set(planned_by_id[adopted_rec.batch_id].primary_hunk_ids)
                    ):
                        outputs_by_id[batch_id] = adopted_rec

            known_op_calls, op_calls_unknown, used_provider_calls = (
                _summarize_operation_provider_calls(
                    collected,
                    operation_id=scoped_request.operation_id,
                    plan_sha256=plan_sha256,
                )
            )
            used_provider_calls += prior_window.calls
            pause_accounting["op_calls_total"] = known_op_calls
            pause_accounting["op_calls_unknown"] = op_calls_unknown
            paired_stops = set()
            for dispatch in sorted(matching_dispatches, key=lambda d: d.attempt):
                matched_out = outputs_by_id.get(dispatch.batch_id)
                if (
                    matched_out is None
                    or matched_out.operation_id != dispatch.operation_id
                    or matched_out.attempt != dispatch.attempt
                ):
                    att_rec = attempts_by_key.get((dispatch.batch_id, dispatch.attempt))
                    if (
                        matched_out is not None
                        and matched_out.operation_id == dispatch.operation_id
                        and matched_out.attempt > dispatch.attempt
                        and att_rec is not None
                        and not att_rec.has_checkpoint
                        and not op_calls_unknown
                    ):
                        # Historical complete outputs can supersede a paired,
                        # charged legacy stop. It contributes no hunk checkpoint.
                        continue
                    if (
                        att_rec is not None
                        and att_rec.confirmed_analysis_stop
                        and not op_calls_unknown
                        and settled_plan == plan_rec
                    ):
                        if (
                            matched_out is None
                            or matched_out.operation_id != att_rec.operation_id
                            or matched_out.attempt < att_rec.attempt
                        ):
                            incomplete_batches[att_rec.batch_id] = att_rec
                        paired_stops.add((att_rec.batch_id, att_rec.attempt))
                        continue
                    hold_blocker = (
                        _normalize_hold_blocker(att_rec.diagnostic)
                        if att_rec is not None
                        else "ambiguous_batch_inference_outcome"
                    )
                    hold_missing = (
                        (
                            f"batch_attempt:{att_rec.batch_id}:attempt:{att_rec.attempt}:"
                            f"calls:{att_rec.provider_calls}:status:{att_rec.status}",
                            *(
                                (f"diagnostic:{att_rec.diagnostic}",)
                                if hold_blocker != att_rec.diagnostic
                                else ()
                            ),
                        )
                        if att_rec is not None
                        else (
                            f"batch_dispatch:{dispatch.batch_id}:attempt:{dispatch.attempt}",
                        )
                    )
                    return (
                        scoped_request,
                        None,
                        calls_started_this_run,
                        owners,
                        owner_cid,
                        unresolved_results,
                        result_parts,
                        result_manifests,
                        comment_ids_by_record_id,
                        self._finalize_hold(
                            request=scoped_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker=hold_blocker,
                            missing_evidence=hold_missing,
                            model_calls_started=0,
                            operation_model_calls_total=known_op_calls,
                            operation_model_calls_unknown=op_calls_unknown,
                        ),
                    )
            for att_rec in matching_attempts:
                if (att_rec.batch_id, att_rec.attempt) in paired_stops:
                    continue
                matched_out = outputs_by_id.get(att_rec.batch_id)
                if (
                    matched_out is None
                    or matched_out.operation_id != att_rec.operation_id
                    or matched_out.attempt < att_rec.attempt
                ):
                    att_blocker = _normalize_hold_blocker(att_rec.diagnostic)
                    return (
                        scoped_request,
                        None,
                        calls_started_this_run,
                        owners,
                        owner_cid,
                        unresolved_results,
                        result_parts,
                        result_manifests,
                        comment_ids_by_record_id,
                        self._finalize_hold(
                            request=scoped_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker=att_blocker,
                            missing_evidence=(
                                f"batch_attempt:{att_rec.batch_id}:attempt:{att_rec.attempt}:"
                                f"calls:{att_rec.provider_calls}:status:{att_rec.status}",
                                *(
                                    (f"diagnostic:{att_rec.diagnostic}",)
                                    if att_blocker != att_rec.diagnostic
                                    else ()
                                ),
                            ),
                            model_calls_started=0,
                            operation_model_calls_total=known_op_calls,
                            operation_model_calls_unknown=op_calls_unknown,
                        ),
                    )
            if prior_window.latest:
                record_id = prior_window.add_outcomes(
                    (*outputs_by_id.values(), *incomplete_batches.values()),
                    collected.comment_ids_by_record_id,
                )
                if record_id is not None:
                    return (
                        scoped_request,
                        None,
                        calls_started_this_run,
                        owners,
                        owner_cid,
                        unresolved_results,
                        result_parts,
                        result_manifests,
                        comment_ids_by_record_id,
                        self._finalize_hold(
                            request=scoped_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="ambiguous_batch_inference_outcome",
                            missing_evidence=(record_id,),
                            model_calls_started=calls_started_this_run,
                            operation_model_calls_total=known_op_calls,
                            operation_model_calls_unknown=op_calls_unknown,
                        ),
                    )
                outputs_by_id = {
                    bid: record
                    for bid, record in prior_window.latest.items()
                    if isinstance(record, BatchOutputRecord)
                }
                incomplete_batches = {
                    bid: record
                    for bid, record in prior_window.latest.items()
                    if isinstance(record, BatchAttemptRecord)
                    and (
                        record.has_checkpoint
                        or not scoped_request.review_remaining
                        or record.operation_id == scoped_request.operation_id
                    )
                }
            dispatch_gen = (
                scoped_request.generation
                if type(scoped_request.generation) is int
                and scoped_request.generation >= 1
                else max(1, scoped_request.ownership_proof.writer_epoch)
            )

            from review_sensei.models import ReviewResult

            checkpoint_binding = _evidence_binding_for_request(
                scoped_request, pr_head_sha=context.head_sha
            )
            checkpoints: dict[str, BatchProgress] = {}
            for bid, retained in incomplete_batches.items():
                if not retained.has_checkpoint:
                    continue
                try:
                    checkpoints[bid] = read_checkpoint(
                        retained, result_parts, checkpoint_binding
                    )
                except ReviewInputError:
                    return (
                        scoped_request,
                        None,
                        calls_started_this_run,
                        owners,
                        owner_cid,
                        unresolved_results,
                        result_parts,
                        result_manifests,
                        comment_ids_by_record_id,
                        self._finalize_hold(
                            request=scoped_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="v6_batch_continuation_unverified",
                            missing_evidence=(retained.record_id,),
                            model_calls_started=calls_started_this_run,
                            operation_model_calls_total=known_op_calls,
                            operation_model_calls_unknown=op_calls_unknown,
                        ),
                    )

            now = self.now_fn()
            starts = [
                now,
                *(
                    datetime.fromisoformat(o.acquired_at).timestamp()
                    for o in owners
                    if o.operation_id == scoped_request.operation_id
                ),
            ]
            if scoped_request.owner_marker is not None:
                starts.append(
                    datetime.fromisoformat(
                        scoped_request.owner_marker.acquired_at
                    ).timestamp()
                )
            if prior_window.started_at is not None:
                starts.append(prior_window.started_at)
            timeout_ms = (
                context.review_deadline_seconds * 1000
                if context.review_deadline_seconds is not None
                else DEFAULT_RESOURCE_BUDGET_TIMEOUT_MS
            )
            deadline_ms = int(min(starts) * 1000) + timeout_ms

            def newly_funded(bid: str) -> bool:
                return (
                    scoped_request.review_remaining
                    and incomplete_batches[bid].operation_id
                    != scoped_request.operation_id
                )

            for bid, checkpoint in checkpoints.items():
                if not newly_funded(bid):
                    deadline_ms = min(deadline_ms, checkpoint.deadline_ms)
            if (
                verified_throttle_checkpoint is not None
                and within_workflow_window(verified_throttle_checkpoint)
                and verified_throttle_checkpoint.paused_at * 1000 < deadline_ms
            ):
                throttle_wait_ms = (
                    max(
                        0,
                        verified_throttle_checkpoint.eligible_at
                        - verified_throttle_checkpoint.paused_at,
                    )
                    * 1000
                )
                deadline_ms = min(
                    deadline_ms + throttle_wait_ms,
                    int(now * 1000) + timeout_ms,
                )
            partitioned_outputs: dict[str, Mapping[str, Any]] = {}
            if context.request_window_bytes is not None:
                try:
                    paid_outcomes = (
                        *prior_window.paid_outcomes,
                        *matching_attempts,
                        *matching_outputs,
                    )
                    if plan_rec.primary_call_budget:
                        # A later paid batch can affect admission of an earlier
                        # pending batch. Authenticate all its receipts up front.
                        for output in paid_outcomes:
                            if (
                                isinstance(output, BatchOutputRecord)
                                and not output.findings
                                and output.summary.startswith("__partitioned__:")
                            ):
                                partitioned_outputs[output.record_id] = (
                                    _read_partitioned_batch_output(
                                        output,
                                        result_parts,
                                        scoped_request,
                                        input_digest,
                                    )
                                )
                    restored_accounting = restore_batch_accounting(
                        (*prior_window.paid_dispatches, *matching_dispatches),
                        paid_outcomes,
                        collected.comment_ids_by_record_id,
                        {
                            item.batch_id: canonical_sha256(item.to_plan_dict())
                            for item in context.planned_batches
                        },
                        primary_call_budget=plan_rec.primary_call_budget,
                        max_provider_calls=prior_window.call_limit,
                        partitioned_outputs=partitioned_outputs,
                    )
                    batch_accounting = restored_accounting or BatchAccounting(
                        deadline_ms,
                        BatchUsage(
                            decision_api_calls=0
                            if plan_rec.primary_call_budget
                            else None
                        ),
                    )
                    if restored_accounting is not None:
                        deadline_ms = restored_accounting.deadline_ms
                except (ReviewInputError, ValueError, TypeError, KeyError, IndexError):
                    accounting_unverified = True
            verify_deadline_ms = deadline_ms
            pending_batches = deque(
                b
                for b in context.planned_batches
                if b.batch_id not in incomplete_batches
            )
            pending_batches.extend(
                b
                for b in context.planned_batches
                if b.batch_id in checkpoints
                and (
                    newly_funded(b.batch_id) or checkpoints[b.batch_id].retry_in_window
                )
            )

            def retained_primary() -> tuple[str, ...]:
                # The plan has passed _ensure_pr_batch_plan; outputs_by_id holds
                # only adopted/POST-read-back results. Include the prior plans for
                # adopted results but never bridge distinct configuration or heads.
                allowed = prior_window.remaining_operations
                return verified_remaining_primary_batches(
                    pr_head_sha=context.head_sha,
                    policy_digest=context.policy_digest,
                    configuration_digest=context.configuration_digest,
                    inventory_sha256=context.inventory_sha256,
                    plan_sha256=compute_plan_content_sha256(
                        base_sha=context.base_sha,
                        merge_base_sha=context.merge_base_sha,
                        pr_head_sha=context.head_sha,
                        inventory_sha256=context.inventory_sha256,
                        policy_digest=context.policy_digest,
                        configuration_digest=context.configuration_digest,
                        batches=plan_rec.batches,
                        non_text_changes=plan_rec.non_text_changes,
                    ),
                    batch_plans=(
                        plan_rec,
                        *(
                            p
                            for p in collected.batch_plans
                            if allowed is None or p.operation_id in allowed
                        ),
                    ),
                    batch_plan_manifests=tuple(
                        m
                        for m in collected.batch_plan_manifests
                        if allowed is None or m.operation_id in allowed
                    ),
                    batch_plan_parts=collected.batch_plan_parts,
                    batch_outputs=tuple(outputs_by_id.values()),
                    intents=collected.intents,
                    completion_receipts=collected.receipts,
                )

            def coverage_action(
                scope: Sequence[str], diagnostic: str, *, remaining: tuple[str, ...]
            ) -> str:
                from .v6_exception_escalation import render_coverage_escalation

                return render_coverage_escalation(
                    scope=scope, diagnostic=diagnostic, eligible_remaining=remaining
                )

            while pending_batches:
                b = pending_batches.popleft()
                existing_out = outputs_by_id.get(b.batch_id)
                # Primary-only plans require verified charges even when every
                # output is present and the only remaining step is publication.
                if existing_out is not None and not (
                    plan_rec.primary_call_budget and accounting_unverified
                ):
                    loaded_findings: Sequence[Mapping[str, Any]] = existing_out.findings
                    loaded_summary = existing_out.summary
                    loaded_decision_pass: Mapping[str, Any] | None = (
                        existing_out.decision_pass
                    )
                    if not loaded_findings and loaded_summary.startswith(
                        "__partitioned__:"
                    ):
                        try:
                            restored = partitioned_outputs.pop(
                                existing_out.record_id, None
                            )
                            if restored is None:
                                restored = _read_partitioned_batch_output(
                                    existing_out,
                                    result_parts,
                                    scoped_request,
                                    input_digest,
                                )
                            loaded_summary = str(restored.get("summary") or "")
                            raw_restored_findings = restored.get("findings")
                            if not isinstance(raw_restored_findings, list) or not all(
                                isinstance(f, Mapping) for f in raw_restored_findings
                            ):
                                raise ReviewInputError(
                                    "invalid restored batch findings"
                                )
                            raw_restored_dp = restored.get("decision_pass")
                            if raw_restored_dp is not None:
                                canonical_dp = canonical_decision_receipt(
                                    raw_restored_dp
                                )
                                if (
                                    canonical_dp["status"] == "incomplete"
                                    and existing_out.review_status == "complete"
                                ):
                                    raise ReviewInputError(
                                        "incomplete restored batch decision_pass cannot authorize complete review"
                                    )
                                loaded_decision_pass = canonical_dp
                            loaded_findings = raw_restored_findings
                        except (ReviewInputError, ValueError, KeyError, IndexError):
                            return (
                                scoped_request,
                                None,
                                calls_started_this_run,
                                owners,
                                owner_cid,
                                unresolved_results,
                                result_parts,
                                result_manifests,
                                comment_ids_by_record_id,
                                self._finalize_hold(
                                    request=scoped_request,
                                    guard=guard,
                                    prior_hint=prior_hint,
                                    blocker="ambiguous_batch_inference_outcome",
                                    missing_evidence=(
                                        f"batch_output_parts:{b.batch_id}",
                                    ),
                                    model_calls_started=calls_started_this_run,
                                    operation_model_calls_total=(
                                        None if op_calls_unknown else known_op_calls
                                    ),
                                    operation_model_calls_unknown=op_calls_unknown,
                                ),
                            )

                    try:
                        reconstructed_comments = tuple(
                            restore_v6_finding(c) for c in loaded_findings
                        )
                        if context.evidence_session is not None:
                            if (
                                not isinstance(loaded_decision_pass, Mapping)
                                or loaded_decision_pass.get("schema_version") != "2.0"
                            ):
                                raise ReviewInputError(
                                    "Retained exception evidence accounting is missing",
                                    diagnostic="v6_batch_findings_unverified",
                                )
                            calls = loaded_decision_pass.get("evidence_fetch_calls")
                            nbytes = loaded_decision_pass.get("evidence_fetch_bytes")
                            if type(calls) is not int or type(nbytes) is not int:
                                raise ReviewInputError(
                                    "Retained exception evidence spend is missing"
                                )
                            context.evidence_session.restore_spend(calls, nbytes)
                    except (ReviewInputError, TypeError):
                        return (
                            scoped_request,
                            None,
                            calls_started_this_run,
                            owners,
                            owner_cid,
                            unresolved_results,
                            result_parts,
                            result_manifests,
                            comment_ids_by_record_id,
                            self._finalize_hold(
                                request=scoped_request,
                                guard=guard,
                                prior_hint=prior_hint,
                                blocker="v6_batch_findings_unverified",
                                missing_evidence=(existing_out.record_id,),
                                model_calls_started=calls_started_this_run,
                                operation_model_calls_total=known_op_calls,
                                operation_model_calls_unknown=op_calls_unknown,
                            ),
                        )
                    # Uses the same (*b.paths, *b.alias_paths) + diff_text scope as
                    # finalize_v6_fresh_analysis_result so idempotent re-scoping matches.
                    batch_results_by_id[b.batch_id] = scope_v6_batch_result_to_paths(
                        ReviewResult(
                            summary=loaded_summary,
                            comments=reconstructed_comments,
                            provider=existing_out.provider,
                            model=existing_out.model,
                            review_status=existing_out.review_status,
                            decision_pass=loaded_decision_pass,
                        ),
                        (*b.paths, *b.alias_paths),
                        batch_id=b.batch_id,
                        diff_text=b.diff_text,
                    )
                    continue

                if accounting_unverified or (
                    batch_accounting is not None
                    and batch_accounting.usage.provider_calls != used_provider_calls
                ):
                    return (
                        scoped_request,
                        None,
                        calls_started_this_run,
                        owners,
                        owner_cid,
                        unresolved_results,
                        result_parts,
                        result_manifests,
                        comment_ids_by_record_id,
                        self._finalize_hold(
                            request=scoped_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="v6_batch_accounting_unverified",
                            missing_evidence=(plan_rec.record_id,),
                            model_calls_started=calls_started_this_run,
                            operation_model_calls_total=known_op_calls,
                            operation_model_calls_unknown=op_calls_unknown,
                        ),
                    )

                metered_calls = (
                    batch_accounting.usage.metered_calls
                    if batch_accounting is not None and plan_rec.primary_call_budget
                    else used_provider_calls
                )
                if (
                    metered_calls >= prior_window.call_limit
                    or self.now_fn() * 1000 >= deadline_ms
                ):
                    exhaustion = (
                        "review_provider_call_budget_exhausted"
                        if metered_calls >= prior_window.call_limit
                        else "deadline_exceeded"
                    )
                    if incomplete_batches:
                        break
                    remaining = retained_primary() if context.exception_eligible else ()
                    if scoped_request.review_remaining and (
                        not context.exception_eligible or remaining
                    ):
                        now_ep = self.now_fn()
                        checkpoint_hint, reused = self._persist_pause_checkpoint(
                            request=scoped_request,
                            guard=guard,
                            prior_durable_hint=prior_hint,
                            resume_after_epoch=now_ep,
                            reason=exhaustion,
                            now_epoch=now_ep,
                            rerun_command=REVIEW_REMAINING_RERUN_COMMAND,
                        )
                        raise _ThrottlePausedSignal(
                            RecoveryPaused(
                                operation_id=scoped_request.operation_id,
                                resume_after_epoch=now_ep,
                                checkpoint_state=checkpoint_hint,
                                reason=exhaustion,
                                rerun_command=REVIEW_REMAINING_RERUN_COMMAND,
                                reused_prior_durable_state=reused,
                                model_calls_started=calls_started_this_run,
                            )
                        )
                    return (
                        scoped_request,
                        None,
                        calls_started_this_run,
                        owners,
                        owner_cid,
                        unresolved_results,
                        result_parts,
                        result_manifests,
                        comment_ids_by_record_id,
                        self._finalize_hold(
                            request=(
                                scoped_request
                                if op_calls_unknown
                                else replace(
                                    scoped_request, emit_durable_hold_on_pr=False
                                )
                            ),
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker=exhaustion,
                            step_summary_detail=(
                                coverage_action(
                                    tuple(
                                        i.batch_id
                                        for i in context.planned_batches
                                        if i.batch_id not in outputs_by_id
                                    ),
                                    exhaustion,
                                    remaining=remaining,
                                )
                                if context.exception_eligible
                                else None
                            ),
                            missing_evidence=(
                                f"primary_call_budget:{metered_calls}/{prior_window.call_limit}"
                                if plan_rec.primary_call_budget
                                else f"batch_budget:{used_provider_calls}/{prior_window.call_limit}",
                            ),
                            model_calls_started=calls_started_this_run,
                            operation_model_calls_total=known_op_calls,
                            operation_model_calls_unknown=op_calls_unknown,
                        ),
                    )

                prior_attempt = incomplete_batches.get(b.batch_id)
                attempt = (
                    prior_attempt.attempt + 1
                    if prior_attempt
                    and prior_attempt.operation_id == scoped_request.operation_id
                    else 1
                )
                batch_prompt_sha256 = canonical_sha256(b.to_plan_dict())
                dispatch_rec = BatchDispatchRecord(
                    record_id=(
                        f"batch-dispatch:{scoped_request.operation_id}:"
                        f"{context.head_sha[:12]}:{input_digest}:{b.batch_id}:{attempt}"
                    ),
                    operation_id=scoped_request.operation_id,
                    batch_id=b.batch_id,
                    attempt=attempt,
                    plan_sha256=plan_sha256,
                    prompt_sha256=batch_prompt_sha256,
                    generation=dispatch_gen,
                    accounting=batch_accounting,
                )
                batch_accounting_after: BatchAccounting | None = None

                def record_batch_usage(after: BatchAccounting) -> None:
                    nonlocal batch_accounting_after
                    if batch_accounting is None or batch_accounting_after is not None:
                        raise unverified_accounting()
                    batch_accounting_after = after
                    if after.usage.metered_calls > batch_accounting.usage.metered_calls:
                        record_primary_usage(after.usage.metered_calls)

                def _find_dispatch_cid(
                    ledger: _CollectedLedger,
                    *,
                    expected: BatchDispatchRecord = dispatch_rec,
                ) -> int | None:
                    for cand in ledger.batch_dispatches:
                        if cand == expected:
                            return ledger.comment_ids_by_record_id.get(cand.record_id)
                    return None

                try:
                    dcid = self._post_ledger_marker_with_rescan(
                        request=scoped_request,
                        guard=guard,
                        prior_hint=prior_hint,
                        record=dispatch_rec,
                        effect_kind_label="batch_dispatch",
                        find_existing_cid=_find_dispatch_cid,
                    )
                    comment_ids_by_record_id[dispatch_rec.record_id] = dcid
                except (
                    _AmbiguousWriteOutcomeError,
                    TimeoutError,
                    ConnectionError,
                    GitHubHTTPTransientError,
                ):
                    return (
                        scoped_request,
                        None,
                        calls_started_this_run,
                        owners,
                        owner_cid,
                        unresolved_results,
                        result_parts,
                        result_manifests,
                        comment_ids_by_record_id,
                        self._finalize_hold(
                            request=scoped_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="ambiguous_write_outcome",
                            missing_evidence=(
                                f"batch_dispatch:{dispatch_rec.record_id}",
                            ),
                            model_calls_started=calls_started_this_run,
                            operation_model_calls_total=(
                                None if op_calls_unknown else known_op_calls
                            ),
                            operation_model_calls_unknown=op_calls_unknown,
                        ),
                    )

                def _persist_incomplete_attempt(
                    *,
                    attempt_status: str,
                    attempt_calls: int,
                    attempt_diag: str,
                    run_calls: int,
                    total_calls: int | None,
                    total_unknown: bool,
                    progress: BatchProgress | None = None,
                ) -> (
                    tuple[
                        RecoveryRequest,
                        UnresolvedResultRecord | None,
                        int,
                        tuple[OwnerMarkerRecord, ...],
                        int | None,
                        tuple[UnresolvedResultRecord, ...],
                        tuple[ResultPartRecord, ...],
                        tuple[ResultManifestRecord, ...],
                        dict[str, int],
                        RecoveryHold | None,
                    ]
                    | None
                ):
                    nonlocal result_parts
                    safe_diag = _sanitize_attempt_diagnostic(attempt_diag)
                    attempt_rec = BatchAttemptRecord(
                        record_id=(
                            f"batch-attempt:{scoped_request.operation_id}:"
                            f"{context.head_sha[:12]}:{input_digest}:{b.batch_id}:{attempt}"
                        ),
                        operation_id=scoped_request.operation_id,
                        batch_id=b.batch_id,
                        attempt=attempt,
                        plan_sha256=plan_sha256,
                        status=attempt_status,
                        provider_calls=attempt_calls,
                        diagnostic=safe_diag,
                        accounting=batch_accounting_after,
                    )

                    parts: tuple[ResultPartRecord, ...] = ()
                    if progress is not None:
                        attempt_rec, parts = prepare_checkpoint(
                            attempt_rec, progress, checkpoint_binding
                        )
                        if (
                            self.mutation_bound.writes_attempted + len(parts) + 1
                            > self.mutation_bound.max_writes
                        ):
                            raise MutationSanityBoundError(
                                "insufficient writes for batch checkpoint",
                                diagnostic="v6_mutation_sanity_bound_exceeded",
                            )

                    def _find_attempt_cid(
                        ledger: _CollectedLedger,
                        *,
                        expected: BatchAttemptRecord = attempt_rec,
                    ) -> int | None:
                        for cand in ledger.batch_attempts:
                            if cand == expected:
                                return ledger.comment_ids_by_record_id.get(
                                    cand.record_id
                                )
                        return None

                    try:
                        for part in parts:

                            def find_part(
                                ledger: _CollectedLedger,
                                expected: ResultPartRecord = part,
                            ) -> int | None:
                                if expected in ledger.result_parts:
                                    return ledger.comment_ids_by_record_id.get(
                                        expected.record_id
                                    )
                                return None

                            cid = self._post_ledger_marker_with_rescan(
                                request=scoped_request,
                                guard=guard,
                                prior_hint=prior_hint,
                                record=part,
                                effect_kind_label="batch_checkpoint_part",
                                find_existing_cid=find_part,
                            )
                            comment_ids_by_record_id[part.record_id] = cid
                            result_parts = (*result_parts, part)
                        acid = self._post_ledger_marker_with_rescan(
                            request=scoped_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            record=attempt_rec,
                            # An intermediate checkpoint is not a call to action.
                            # Only the final confirmed primary stop can show one,
                            # using previous authenticated coverage (not this write).
                            exception_caption=(
                                coverage_action(
                                    tuple(
                                        x.batch_id
                                        for x in context.planned_batches
                                        if x.batch_id not in outputs_by_id
                                    ),
                                    safe_diag,
                                    remaining=retained_primary()
                                    if attempt_rec.confirmed_analysis_stop
                                    and not total_unknown
                                    else (),
                                )
                                if (
                                    context.exception_eligible
                                    and (
                                        not attempt_rec.confirmed_analysis_stop
                                        or total_unknown
                                        or (
                                            not pending_batches
                                            and (
                                                progress is None
                                                or not progress.retry_in_window
                                            )
                                        )
                                    )
                                )
                                else ""
                                if context.exception_eligible
                                else None
                            ),
                            effect_kind_label="batch_attempt",
                            find_existing_cid=_find_attempt_cid,
                        )
                        comment_ids_by_record_id[attempt_rec.record_id] = acid
                    except (
                        _AmbiguousWriteOutcomeError,
                        TimeoutError,
                        ConnectionError,
                        GitHubHTTPTransientError,
                    ):
                        return (
                            scoped_request,
                            None,
                            run_calls,
                            owners,
                            owner_cid,
                            unresolved_results,
                            result_parts,
                            result_manifests,
                            comment_ids_by_record_id,
                            self._finalize_hold(
                                request=scoped_request,
                                guard=guard,
                                prior_hint=prior_hint,
                                blocker="ambiguous_write_outcome",
                                missing_evidence=(
                                    f"batch_attempt:{attempt_rec.record_id}",
                                ),
                                model_calls_started=run_calls,
                                operation_model_calls_total=total_calls,
                                operation_model_calls_unknown=total_unknown,
                            ),
                        )

                    if attempt_rec.confirmed_analysis_stop and not total_unknown:
                        incomplete_batches[b.batch_id] = attempt_rec
                        if progress is not None:
                            checkpoints[b.batch_id] = progress
                            if progress.retry_in_window:
                                pending_batches.append(b)
                        return None
                    attempt_blocker = _normalize_hold_blocker(safe_diag)
                    if (
                        scoped_request.review_remaining
                        and attempt_blocker == "review_provider_call_budget_exhausted"
                        and (not context.exception_eligible or retained_primary())
                    ):
                        now_ep = self.now_fn()
                        checkpoint_hint, reused = self._persist_pause_checkpoint(
                            request=scoped_request,
                            guard=guard,
                            prior_durable_hint=prior_hint,
                            resume_after_epoch=now_ep,
                            reason=attempt_blocker,
                            now_epoch=now_ep,
                            rerun_command=REVIEW_REMAINING_RERUN_COMMAND,
                        )
                        raise _ThrottlePausedSignal(
                            RecoveryPaused(
                                operation_id=scoped_request.operation_id,
                                resume_after_epoch=now_ep,
                                checkpoint_state=checkpoint_hint,
                                reason=attempt_blocker,
                                rerun_command=REVIEW_REMAINING_RERUN_COMMAND,
                                reused_prior_durable_state=reused,
                                model_calls_started=run_calls,
                            )
                        )
                    return (
                        scoped_request,
                        None,
                        run_calls,
                        owners,
                        owner_cid,
                        unresolved_results,
                        result_parts,
                        result_manifests,
                        comment_ids_by_record_id,
                        self._finalize_hold(
                            request=scoped_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker=attempt_blocker,
                            missing_evidence=(
                                f"batch_attempt:{b.batch_id}:attempt:{attempt}:"
                                f"calls:{attempt_calls}:status:{attempt_status}",
                                *(
                                    (f"diagnostic:{safe_diag}",)
                                    if attempt_blocker != safe_diag
                                    else ()
                                ),
                            ),
                            model_calls_started=run_calls,
                            operation_model_calls_total=total_calls,
                            operation_model_calls_unknown=total_unknown,
                        ),
                    )

                try:
                    if (
                        request.event
                        in {
                            GitHubEventKind.WORKFLOW_DISPATCH,
                            GitHubEventKind.ISSUE_COMMENT,
                        }
                        and request.pre_publish_head_verifier is not None
                    ):
                        try:
                            request.pre_publish_head_verifier()
                        except ReviewInputError as exc:
                            raise V6FreshAnalysisError(
                                exc.diagnostic or "v6_event_binding_invalid",
                                provider_calls=0,
                            ) from exc
                    prior_checkpoint = checkpoints.get(b.batch_id)
                    scope_calls = prior_window.call_limit
                    if (
                        scoped_request.review_remaining
                        and plan_rec.primary_call_budget
                        and prior_checkpoint is not None
                        and prior_checkpoint.call_ceiling > scope_calls
                    ):
                        # The original scope authenticates partial discovery.
                        # Only the smaller live allowance can fund new calls.
                        scope_calls = (
                            context.max_provider_calls + context.provider_call_reserve
                        )
                    batch_res, batch_calls = execute_v6_batch(
                        context,
                        b,
                        remaining_provider_calls=min(
                            RESOURCE_BUDGET_MAX_PROVIDER_CALLS_CEILING,
                            prior_window.call_limit - metered_calls,
                        ),
                        window=BatchWindow(
                            deadline_ms,
                            self.now_fn,
                            min(
                                RESOURCE_BUDGET_MAX_PROVIDER_CALLS_CEILING, scope_calls
                            ),
                            prior_checkpoint,
                            bool(prior_attempt and newly_funded(b.batch_id)),
                            accounting=batch_accounting,
                            settle=record_batch_usage
                            if batch_accounting is not None
                            else None,
                        ),
                    )
                    if batch_accounting is not None:
                        if batch_accounting_after is None or (
                            batch_accounting_after.usage.provider_calls
                            != batch_accounting.usage.provider_calls + batch_calls
                            or batch_accounting_after.usage.metered_calls
                            > prior_window.call_limit
                        ):
                            raise V6FreshAnalysisError(
                                "v6_batch_accounting_unverified",
                                provider_calls=batch_calls,
                            )
                except V6FreshAnalysisError as batch_exc:
                    attempt_diag = _sanitize_attempt_diagnostic(
                        batch_exc.diagnostic or "v6_batch_inference_failed"
                    )
                    if (
                        type(batch_exc.provider_calls) is int
                        and batch_exc.provider_calls >= 0
                    ):
                        if batch_accounting is not None:
                            if (
                                batch_accounting_after is None
                                and batch_exc.provider_calls == 0
                            ):
                                batch_accounting_after = batch_accounting
                            if batch_accounting_after is None or (
                                batch_accounting_after.usage.provider_calls
                                != batch_accounting.usage.provider_calls
                                + batch_exc.provider_calls
                                or batch_accounting_after.usage.metered_calls
                                > prior_window.call_limit
                            ):
                                batch_accounting_after = None
                                attempt_diag = "v6_batch_accounting_unverified"
                        used_provider_calls += batch_exc.provider_calls
                        calls_started_this_run += batch_exc.provider_calls
                        if known_op_calls is not None and not op_calls_unknown:
                            known_op_calls += batch_exc.provider_calls
                        pause_accounting["run_calls"] = calls_started_this_run
                        pause_accounting["op_calls_total"] = known_op_calls
                        pause_accounting["op_calls_unknown"] = op_calls_unknown
                        terminal = _persist_incomplete_attempt(
                            attempt_status="partial"
                            if isinstance(batch_exc, V6PartialBatchError)
                            else "failed",
                            attempt_calls=batch_exc.provider_calls,
                            attempt_diag=attempt_diag,
                            progress=batch_exc.progress
                            if isinstance(batch_exc, V6PartialBatchError)
                            and attempt_diag != "v6_batch_accounting_unverified"
                            else None,
                            run_calls=calls_started_this_run,
                            total_calls=known_op_calls,
                            total_unknown=op_calls_unknown,
                        )
                        if terminal is not None:
                            return terminal
                        batch_accounting = batch_accounting_after
                        continue
                    pause_accounting["op_calls_total"] = None
                    pause_accounting["op_calls_unknown"] = True
                    return (
                        scoped_request,
                        None,
                        calls_started_this_run,
                        owners,
                        owner_cid,
                        unresolved_results,
                        result_parts,
                        result_manifests,
                        comment_ids_by_record_id,
                        self._finalize_hold(
                            request=scoped_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker=_normalize_hold_blocker(attempt_diag),
                            missing_evidence=(
                                f"batch_dispatch:{b.batch_id}:attempt:{attempt}",
                                str(batch_exc),
                            ),
                            model_calls_started=None,
                            operation_model_calls_total=None,
                            operation_model_calls_unknown=True,
                        ),
                    )
                except _ThrottlePausedSignal:
                    raise
                except Exception as batch_exc:
                    pause_accounting["op_calls_total"] = None
                    pause_accounting["op_calls_unknown"] = True
                    return (
                        scoped_request,
                        None,
                        calls_started_this_run,
                        owners,
                        owner_cid,
                        unresolved_results,
                        result_parts,
                        result_manifests,
                        comment_ids_by_record_id,
                        self._finalize_hold(
                            request=scoped_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="ambiguous_batch_inference_outcome",
                            missing_evidence=(
                                f"batch_dispatch:{b.batch_id}:attempt:{attempt}",
                            ),
                            model_calls_started=None,
                            operation_model_calls_total=None,
                            operation_model_calls_unknown=True,
                            batch_execution_error=batch_exc,
                        ),
                    )

                used_provider_calls += batch_calls
                calls_started_this_run += batch_calls
                if known_op_calls is not None and not op_calls_unknown:
                    known_op_calls += batch_calls
                pause_accounting["run_calls"] = calls_started_this_run
                pause_accounting["op_calls_total"] = known_op_calls
                pause_accounting["op_calls_unknown"] = op_calls_unknown
                if not batch_has_complete_analysis_coverage(batch_res):
                    terminal = _persist_incomplete_attempt(
                        attempt_status=(
                            batch_res.review_status
                            if batch_res.review_status in VALID_BATCH_ATTEMPT_STATUSES
                            else "partial"
                        ),
                        attempt_calls=batch_calls,
                        attempt_diag="v6_batch_incomplete_coverage",
                        run_calls=calls_started_this_run,
                        total_calls=known_op_calls,
                        total_unknown=op_calls_unknown,
                    )
                    assert (
                        terminal is not None
                    )  # Untyped partials have no accounting proof.
                    return terminal
                batch_res = scope_v6_batch_result_to_paths(
                    batch_res,
                    (*b.paths, *b.alias_paths),
                    batch_id=b.batch_id,
                    diff_text=b.diff_text,
                )
                batch_res = _redact_batch_result_secrets(batch_res)
                incomplete_batches.pop(b.batch_id, None)
                batch_results_by_id[b.batch_id] = batch_res

                serialized_findings = tuple(
                    serialize_v6_finding(c) for c in batch_res.comments
                )
                partitioned_mode = False
                candidate_bparts: list[ResultPartRecord] = []
                b_manifest: dict[str, Any] = {}
                b_sha = ""
                try:
                    output_rec = BatchOutputRecord(
                        record_id=(
                            f"batch-output:{scoped_request.operation_id}:"
                            f"{context.head_sha[:12]}:{input_digest}:{b.batch_id}:{attempt}"
                        ),
                        operation_id=scoped_request.operation_id,
                        batch_id=b.batch_id,
                        plan_sha256=plan_sha256,
                        hunk_ids_reviewed=b.primary_hunk_ids,
                        findings=serialized_findings,
                        summary=batch_res.summary,
                        provider=batch_res.provider,
                        model=batch_res.model,
                        review_status=batch_res.review_status,
                        attempt=attempt,
                        provider_calls=batch_calls,
                        accounting=batch_accounting_after,
                        decision_pass=batch_res.decision_pass,
                    )
                    try:
                        format_v6_record_comment(output_rec)
                    except V6LedgerIntegrityError as marker_exc:
                        if marker_exc.diagnostic != "v6_marker_too_large":
                            raise
                        partitioned_mode = True
                        # Partition large batch output losslessly into ResultPartRecords <= 64 KiB.
                        b_binding = _evidence_binding_for_request(
                            scoped_request, pr_head_sha=context.head_sha
                        )
                        b_env: dict[str, Any] = {
                            "summary": batch_res.summary,
                            "findings": _to_json_compatible(serialized_findings),
                        }
                        if batch_res.decision_pass is not None:
                            b_env["decision_pass"] = _to_json_compatible(
                                dict(batch_res.decision_pass)
                            )
                        b_sha = canonical_sha256(b_env)
                        raw_bparts = partition_evidence(
                            b_env,
                            binding=b_binding,
                            item_count=len(serialized_findings),
                        )
                        b_storage_ids = tuple(
                            _partition_storage_id(
                                idx_p,
                                f"batch-part:{scoped_request.operation_id}:{context.head_sha[:12]}:{input_digest}:{b.batch_id}:{idx_p:03d}",
                            )
                            for idx_p in range(len(raw_bparts))
                        )
                        b_manifest = evidence_manifest(
                            b_env,
                            binding=b_binding,
                            item_count=len(serialized_findings),
                            parts=raw_bparts,
                            storage_ids=b_storage_ids,
                        )
                        for idx_p, part_d in enumerate(raw_bparts):
                            payload_copy = dict(part_d)
                            if idx_p == 0:
                                payload_copy["_batch_manifest"] = b_manifest
                            part_rid = (
                                f"batch-part:{scoped_request.operation_id}:"
                                f"{context.head_sha[:12]}:{input_digest}:{b.batch_id}:{idx_p:03d}"
                            )
                            bp_rec = ResultPartRecord(
                                record_id=part_rid,
                                operation_id=scoped_request.operation_id,
                                pr_head_sha=context.head_sha,
                                payload_sha256=b_sha,
                                part_index=idx_p,
                                part_count=len(raw_bparts),
                                part_sha256=canonical_sha256(payload_copy),
                                part_payload=payload_copy,
                            )
                            format_v6_record_comment(bp_rec)
                            candidate_bparts.append(bp_rec)
                except V6LedgerIntegrityError as secret_exc:
                    if secret_exc.diagnostic != "v6_secret_in_ledger":
                        raise
                    batch_results_by_id.pop(b.batch_id, None)
                    terminal = _persist_incomplete_attempt(
                        attempt_status="failed",
                        attempt_calls=batch_calls,
                        attempt_diag="v6_secret_in_ledger",
                        run_calls=calls_started_this_run,
                        total_calls=known_op_calls,
                        total_unknown=op_calls_unknown,
                    )
                    assert terminal is not None
                    return terminal

                if partitioned_mode:
                    if (
                        self.mutation_bound.writes_attempted + len(candidate_bparts) + 1
                        > self.mutation_bound.max_writes
                    ):
                        raise MutationSanityBoundError(
                            f"mutation sanity bound insufficient for batch-output parts "
                            f"({self.mutation_bound.writes_attempted}+"
                            f"{len(candidate_bparts) + 1}/{self.mutation_bound.max_writes})",
                            diagnostic="v6_mutation_sanity_bound_exceeded",
                        )

                    for bp_rec in candidate_bparts:

                        def _find_bp_cid(
                            ledger: _CollectedLedger,
                            *,
                            expected_bp: ResultPartRecord = bp_rec,
                        ) -> int | None:
                            for cand in ledger.result_parts:
                                if cand.record_id == expected_bp.record_id:
                                    return ledger.comment_ids_by_record_id.get(
                                        cand.record_id
                                    )
                            return None

                        try:
                            bpcid = self._post_ledger_marker_with_rescan(
                                request=scoped_request,
                                guard=guard,
                                prior_hint=prior_hint,
                                record=bp_rec,
                                effect_kind_label="batch_output_part",
                                find_existing_cid=_find_bp_cid,
                            )
                            comment_ids_by_record_id[bp_rec.record_id] = bpcid
                            result_parts = (*result_parts, bp_rec)
                        except (
                            _AmbiguousWriteOutcomeError,
                            TimeoutError,
                            ConnectionError,
                            GitHubHTTPTransientError,
                        ):
                            return (
                                scoped_request,
                                None,
                                calls_started_this_run,
                                owners,
                                owner_cid,
                                unresolved_results,
                                result_parts,
                                result_manifests,
                                comment_ids_by_record_id,
                                self._finalize_hold(
                                    request=scoped_request,
                                    guard=guard,
                                    prior_hint=prior_hint,
                                    blocker="ambiguous_write_outcome",
                                    missing_evidence=(
                                        f"batch_output_part:{bp_rec.record_id}",
                                    ),
                                    model_calls_started=calls_started_this_run,
                                    operation_model_calls_total=(
                                        None if op_calls_unknown else known_op_calls
                                    ),
                                    operation_model_calls_unknown=op_calls_unknown,
                                ),
                            )

                    output_rec = BatchOutputRecord(
                        record_id=output_rec.record_id,
                        operation_id=scoped_request.operation_id,
                        batch_id=b.batch_id,
                        plan_sha256=plan_sha256,
                        hunk_ids_reviewed=b.primary_hunk_ids,
                        findings=(),
                        summary=f"__partitioned__:{b_sha}:{len(candidate_bparts)}",
                        provider=batch_res.provider,
                        model=batch_res.model,
                        review_status=batch_res.review_status,
                        attempt=attempt,
                        provider_calls=batch_calls,
                        accounting=batch_accounting_after,
                    )

                def _find_output_cid(
                    ledger: _CollectedLedger,
                    *,
                    expected: BatchOutputRecord = output_rec,
                ) -> int | None:
                    for cand in ledger.batch_outputs:
                        if cand == expected:
                            return ledger.comment_ids_by_record_id.get(cand.record_id)
                    return None

                try:
                    ocid = self._post_ledger_marker_with_rescan(
                        request=scoped_request,
                        guard=guard,
                        prior_hint=prior_hint,
                        record=output_rec,
                        effect_kind_label="batch_output",
                        find_existing_cid=_find_output_cid,
                        # A prior batch may have stopped, then the last independent
                        # sibling finished. Attach the same single escalation to
                        # this existing checkpoint, not a separate comment writer.
                        exception_caption=(
                            coverage_action(
                                tuple(incomplete_batches),
                                next(iter(incomplete_batches.values())).diagnostic,
                                remaining=retained_primary(),
                            )
                            if context.exception_eligible
                            and incomplete_batches
                            and not pending_batches
                            else None
                        ),
                    )
                    comment_ids_by_record_id[output_rec.record_id] = ocid
                    outputs_by_id[b.batch_id] = output_rec
                    batch_accounting = batch_accounting_after
                except (
                    _AmbiguousWriteOutcomeError,
                    TimeoutError,
                    ConnectionError,
                    GitHubHTTPTransientError,
                ):
                    return (
                        scoped_request,
                        None,
                        calls_started_this_run,
                        owners,
                        owner_cid,
                        unresolved_results,
                        result_parts,
                        result_manifests,
                        comment_ids_by_record_id,
                        self._finalize_hold(
                            request=scoped_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="ambiguous_write_outcome",
                            missing_evidence=(f"batch_output:{output_rec.record_id}",),
                            model_calls_started=calls_started_this_run,
                            operation_model_calls_total=(
                                None if op_calls_unknown else known_op_calls
                            ),
                            operation_model_calls_unknown=op_calls_unknown,
                        ),
                    )
                dec_settings = getattr(context.service, "decision_configuration", None)
                if (
                    dec_settings is not None
                    and bool(getattr(dec_settings, "enabled", False))
                    and has_defer_eligible_candidates(
                        batch_res.decision_pass, batch_res.decision_origin_provenance
                    )
                ):
                    origin_rec = build_deferred_origin_record(
                        plan_sha256=plan_sha256,
                        context=context,
                        settings=dec_settings,
                        operation_id=scoped_request.operation_id,
                        batch_id=b.batch_id,
                        batch_result=batch_res,
                        output_record=output_rec,
                    )
                    if origin_rec is not None:
                        if (
                            self.mutation_bound.writes_attempted + 1
                            > self.mutation_bound.max_writes
                        ):
                            raise MutationSanityBoundError(
                                f"mutation sanity bound insufficient for deferred origin checkpoint "
                                f"({self.mutation_bound.writes_attempted}+1/{self.mutation_bound.max_writes})",
                                diagnostic="v6_mutation_sanity_bound_exceeded",
                            )

                        def _find_origin_cid(
                            ledger: _CollectedLedger,
                            *,
                            expected_rid: str = origin_rec.record_id,
                        ) -> int | None:
                            return ledger.comment_ids_by_record_id.get(expected_rid)

                        try:
                            orig_cid = self._post_ledger_marker_with_rescan(
                                request=scoped_request,
                                guard=guard,
                                prior_hint=prior_hint,
                                record=origin_rec,
                                effect_kind_label="deferred_decision_origin",
                                find_existing_cid=_find_origin_cid,
                            )
                            comment_ids_by_record_id[origin_rec.record_id] = orig_cid
                            session_deferred_parts.append(origin_rec)
                        except (
                            _AmbiguousWriteOutcomeError,
                            TimeoutError,
                            ConnectionError,
                            GitHubHTTPTransientError,
                        ):
                            return (
                                scoped_request,
                                None,
                                calls_started_this_run,
                                owners,
                                owner_cid,
                                unresolved_results,
                                result_parts,
                                result_manifests,
                                comment_ids_by_record_id,
                                self._finalize_hold(
                                    request=scoped_request,
                                    guard=guard,
                                    prior_hint=prior_hint,
                                    blocker="ambiguous_write_outcome",
                                    missing_evidence=(origin_rec.record_id,),
                                    model_calls_started=calls_started_this_run,
                                    operation_model_calls_total=(
                                        None if op_calls_unknown else known_op_calls
                                    ),
                                    operation_model_calls_unknown=op_calls_unknown,
                                ),
                            )
            batch_window_calls_used = used_provider_calls

        if incomplete_batches:
            first = next(iter(incomplete_batches.values()))
            return (
                scoped_request,
                None,
                calls_started_this_run,
                owners,
                owner_cid,
                unresolved_results,
                result_parts,
                result_manifests,
                comment_ids_by_record_id,
                self._finalize_hold(
                    request=scoped_request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker=first.diagnostic,
                    missing_evidence=tuple(
                        r.record_id for r in incomplete_batches.values()
                    ),
                    analysis_checkpoint=first,
                    step_summary_detail=(
                        coverage_action(
                            tuple(incomplete_batches),
                            first.diagnostic,
                            remaining=retained_primary(),
                        )
                        if context.exception_eligible
                        else None
                    ),
                    model_calls_started=calls_started_this_run,
                    operation_model_calls_total=known_op_calls,
                    operation_model_calls_unknown=op_calls_unknown,
                ),
            )
        ordered_batch_results = [
            batch_results_by_id[b.batch_id] for b in context.planned_batches
        ]
        reviewed_hunk_ids = [
            hid
            for b in context.planned_batches
            if batch_has_complete_analysis_coverage(batch_results_by_id[b.batch_id])
            for hid in b.primary_hunk_ids
        ]
        try:
            verify_expected_hunks_reviewed(context, reviewed_hunk_ids)
        except V6FreshAnalysisError as cov_exc:
            return (
                scoped_request,
                None,
                calls_started_this_run,
                owners,
                owner_cid,
                unresolved_results,
                result_parts,
                result_manifests,
                comment_ids_by_record_id,
                self._finalize_hold(
                    request=scoped_request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker=cov_exc.diagnostic or "v6_batch_incomplete_coverage",
                    missing_evidence=(str(cov_exc),),
                    model_calls_started=calls_started_this_run,
                    operation_model_calls_total=(
                        None if op_calls_unknown else known_op_calls
                    ),
                    operation_model_calls_unknown=op_calls_unknown,
                ),
            )
        primary_only = (
            not accounting_unverified
            and not op_calls_unknown
            and batch_accounting is not None
            and batch_accounting.usage.decision_api_calls is not None
        )
        deferred_total_calls = 0
        deferred_primary_calls = 0
        deferred_output_liability = 0
        work_budgets = getattr(context.service, "work_budgets", None)
        total_output_limit = MAX_TOTAL_OUTPUT_BYTES
        if isinstance(work_budgets, ReviewWorkBudgets):
            total_output_limit = work_budgets.max_total_output_bytes
        if context.planned_batches and plan_sha256_for_deferred:
            def_prefix = deferred_decision_prefix(scoped_request.operation_id)
            verified_deferred_parts: list[ReassessmentPartRecord] = []
            for dpart in collected.assessment_parts:
                if not dpart.record_id.startswith(def_prefix):
                    continue
                dpart_cid = comment_ids_by_record_id.get(dpart.record_id)
                if not dpart_cid or not _exact_ledger_marker_at(
                    collected.app_marker_comments,
                    request=scoped_request,
                    record=dpart,
                    comment_id=dpart_cid,
                ):
                    return (
                        scoped_request,
                        None,
                        calls_started_this_run,
                        owners,
                        owner_cid,
                        unresolved_results,
                        result_parts,
                        result_manifests,
                        comment_ids_by_record_id,
                        self._finalize_hold(
                            request=scoped_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="v6_deferred_decision_checkpoint_unverified",
                            missing_evidence=(dpart.record_id,),
                            model_calls_started=calls_started_this_run,
                            operation_model_calls_total=(
                                None if op_calls_unknown else known_op_calls
                            ),
                            operation_model_calls_unknown=op_calls_unknown,
                        ),
                    )
                verified_deferred_parts.append(dpart)
            verified_ids = {p.record_id for p in verified_deferred_parts}
            for s_part in session_deferred_parts:
                if s_part.record_id not in verified_ids:
                    verified_deferred_parts.append(s_part)
                    verified_ids.add(s_part.record_id)

            remaining_deferred_calls = 0
            if (
                not accounting_unverified
                and not op_calls_unknown
                and known_op_calls is not None
            ):
                in_window_deferred = known_op_calls + prior_window.calls
                if batch_window_calls_used is not None:
                    in_window_deferred = max(
                        in_window_deferred, batch_window_calls_used
                    )
                if primary_only:
                    assert batch_accounting is not None
                    # Deferred replay validates and subtracts its own already
                    # confirmed primary charges before any further dispatch.
                    in_window_deferred = batch_accounting.usage.metered_calls
                remaining_deferred_calls = max(
                    0, prior_window.call_limit - in_window_deferred
                )

            def _persist_deferred_part(part_rec: ReassessmentPartRecord) -> int:
                if (
                    self.mutation_bound.writes_attempted + 1
                    > self.mutation_bound.max_writes
                ):
                    raise MutationSanityBoundError(
                        f"mutation sanity bound insufficient for deferred decision part "
                        f"({self.mutation_bound.writes_attempted}+1/{self.mutation_bound.max_writes})",
                        diagnostic="v6_mutation_sanity_bound_exceeded",
                    )
                try:
                    pcid = self._post_ledger_marker_with_rescan(
                        request=scoped_request,
                        guard=guard,
                        prior_hint=prior_hint,
                        record=part_rec,
                        effect_kind_label="deferred_decision_part",
                        find_existing_cid=lambda snap: (
                            snap.comment_ids_by_record_id.get(part_rec.record_id)
                        ),
                    )
                except (
                    _AmbiguousWriteOutcomeError,
                    TimeoutError,
                    ConnectionError,
                    GitHubHTTPTransientError,
                ) as exc:
                    raise DeferredCheckpointWriteError(str(exc)) from exc
                comment_ids_by_record_id[part_rec.record_id] = pcid
                return pcid

            deferred_outcome: DeferredDecisionPassOutcome = run_deferred_decision_pass(
                context=context,
                plan_sha256=plan_sha256_for_deferred,
                operation_id=scoped_request.operation_id,
                batch_results=ordered_batch_results,
                outputs_by_id=outputs_by_id,
                remaining_review_calls=remaining_deferred_calls,
                verify_deadline_ms=verify_deadline_ms,
                now_fn=self.now_fn,
                existing_parts=verified_deferred_parts,
                persist_part=_persist_deferred_part,
                on_primary_usage=record_primary_usage,
                total_output_limit=total_output_limit,
                primary_usage=(
                    batch_accounting.usage
                    if batch_accounting
                    and not accounting_unverified
                    and not op_calls_unknown
                    else None
                ),
            )
            if deferred_outcome.new_calls > 0:
                calls_started_this_run += deferred_outcome.new_calls
                if known_op_calls is not None and not op_calls_unknown:
                    known_op_calls += deferred_outcome.new_calls
                pause_accounting["run_calls"] = calls_started_this_run
                pause_accounting["op_calls_total"] = known_op_calls
                pause_accounting["op_calls_unknown"] = op_calls_unknown
            if deferred_outcome.hold_blocker is not None:
                if deferred_outcome.hold_calls_unknown:
                    op_calls_unknown = True
                    pause_accounting["op_calls_unknown"] = True
                return (
                    scoped_request,
                    None,
                    calls_started_this_run,
                    owners,
                    owner_cid,
                    unresolved_results,
                    result_parts,
                    result_manifests,
                    comment_ids_by_record_id,
                    self._finalize_hold(
                        request=scoped_request,
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker=deferred_outcome.hold_blocker,
                        missing_evidence=deferred_outcome.hold_missing_evidence,
                        model_calls_started=calls_started_this_run,
                        operation_model_calls_total=(
                            None if op_calls_unknown else known_op_calls
                        ),
                        operation_model_calls_unknown=op_calls_unknown,
                    ),
                )
            ordered_batch_results = list(deferred_outcome.batch_results)
            deferred_total_calls = deferred_outcome.total_calls
            deferred_primary_calls = deferred_outcome.primary_calls
            deferred_output_liability = deferred_outcome.output_liability

        merged_result = merge_and_admit_v6_batch_results(context, ordered_batch_results)
        assessments: dict[str, PriorFindingResolution] = {}
        verify_calls = 0
        verify_primary_calls = 0
        can_associate_at_primary_limit = (
            primary_only
            and bool(merged_result.comments)
            and getattr(context.service, "decision_provider", None) is not None
        )
        if (
            not accounting_unverified
            and not op_calls_unknown
            and known_op_calls is not None
        ):
            in_window_calls_used = known_op_calls + prior_window.calls
            if batch_window_calls_used is not None:
                in_window_calls_used = max(
                    in_window_calls_used, batch_window_calls_used
                )
            if primary_only:
                assert batch_accounting is not None
                in_window_calls_used = (
                    batch_accounting.usage.metered_calls + deferred_primary_calls
                )
            remaining_verify_calls = min(
                RESOURCE_BUDGET_MAX_PROVIDER_CALLS_CEILING,
                max(0, prior_window.call_limit - in_window_calls_used),
            )
            verify_timeout_seconds: float | None = None
            if remaining_verify_calls > 0 or can_associate_at_primary_limit:
                remaining_ms = verify_deadline_ms - int(self.now_fn() * 1000)
                if remaining_ms <= 0:
                    remaining_verify_calls = 0
                else:
                    verify_timeout_seconds = min(3600.0, remaining_ms / 1000.0)
            verification_tracker = None
            if batch_accounting is not None:
                usage = batch_accounting.usage
                total_output_limit = max(
                    0,
                    total_output_limit
                    - usage.output_liability
                    - deferred_output_liability,
                )
                if total_output_limit == 0:
                    remaining_verify_calls = 0
                    verify_timeout_seconds = None
                service_budget = getattr(context.service, "budget", None)
                if (
                    context.prior_findings
                    and (remaining_verify_calls > 0 or can_associate_at_primary_limit)
                    and verify_timeout_seconds is not None
                    and isinstance(service_budget, ResourceBudget)
                ):
                    if (
                        primary_only
                        and prior_window.provider_call_reserve
                        and remaining_verify_calls > service_budget.max_provider_calls
                    ):
                        service_budget = replace(
                            service_budget, max_provider_calls=remaining_verify_calls
                        )
                    verification_tracker = new_batch_tracker(
                        service_budget,
                        BatchWindow(
                            deadline_ms=verify_deadline_ms,
                            now=self.now_fn,
                            max_calls=remaining_verify_calls,
                        ),
                    )
                    verification_tracker.request_window_bytes = (
                        context.request_window_bytes
                    )
                    verification_tracker.count_decision_api_against_call_limit = (
                        not primary_only
                    )
                    claim = {
                        "kind": "packed-carried-finding-intent-v1",
                        "input_digest": input_digest,
                        "plan_sha256": plan_sha256_for_deferred,
                        "deadline_ms": verify_deadline_ms,
                        "remaining_calls": remaining_verify_calls,
                        **({"primary_call_budget": True} if primary_only else {}),
                        "remaining_output_bytes": total_output_limit,
                    }
                    binding = canonical_sha256(claim)
                    carried_intent = ReassessmentPartRecord(
                        record_id=(
                            f"{_CARRIED_FINDING_PREFIX}{scoped_request.operation_id}:"
                            f"{binding[:24]}"
                        ),
                        operation_id=scoped_request.operation_id,
                        pr_head_sha=context.head_sha,
                        binding=binding,
                        part_payload=claim,
                    )
                    try:
                        self._post_ledger_marker_with_rescan(
                            request=scoped_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            record=carried_intent,
                            effect_kind_label="carried_finding_intent",
                            find_existing_cid=lambda ledger: (
                                ledger.comment_ids_by_record_id.get(
                                    carried_intent.record_id
                                )
                            ),
                        )
                    except (
                        _AmbiguousWriteOutcomeError,
                        TimeoutError,
                        ConnectionError,
                        GitHubHTTPTransientError,
                    ):
                        return (
                            scoped_request,
                            None,
                            calls_started_this_run,
                            owners,
                            owner_cid,
                            unresolved_results,
                            result_parts,
                            result_manifests,
                            comment_ids_by_record_id,
                            self._finalize_hold(
                                request=scoped_request,
                                guard=guard,
                                prior_hint=prior_hint,
                                blocker="ambiguous_write_outcome",
                                missing_evidence=(carried_intent.record_id,),
                                model_calls_started=calls_started_this_run,
                                operation_model_calls_total=known_op_calls,
                                operation_model_calls_unknown=op_calls_unknown,
                            ),
                        )
            assessments, verify_calls = verify_context_carried_forward_fixes(
                context,
                merged_result=merged_result,
                batch_results=ordered_batch_results,
                remaining_provider_calls=remaining_verify_calls,
                timeout_seconds=verify_timeout_seconds,
                tracker=verification_tracker,
                total_output_limit=total_output_limit,
            )
            if verification_tracker is not None and primary_only:
                verify_primary_calls = verification_tracker.metered_provider_calls
                if verify_primary_calls:
                    record_primary_usage(in_window_calls_used + verify_primary_calls)
            if verify_calls > 0:
                calls_started_this_run += verify_calls
                known_op_calls += verify_calls
                pause_accounting["run_calls"] = calls_started_this_run
                pause_accounting["op_calls_total"] = known_op_calls
                pause_accounting["op_calls_unknown"] = op_calls_unknown
        raw_findings, raw_digests = finalize_v6_fresh_analysis_result(
            context,
            ordered_batch_results,
            assessments=assessments,
            merged_result=merged_result,
            legacy_settlement_plan_sha256=plan_sha256_for_deferred,
            legacy_settlement_covered_hunks=reviewed_hunk_ids,
            **(
                {"exception_plan_sha256": plan_sha256_for_deferred}
                if context.exception_eligible
                else {}
            ),
        )
        # Reuse the existing checksummed inline/manifest result: no second
        # charge, API write, client-side cache or ledger schema on restart.
        raw_digests = (
            *raw_digests,
            f"{_POST_BATCH_CALLS}{deferred_total_calls + verify_calls}",
        )
        if prior_window.primary_call_budget:
            raw_digests = (
                *raw_digests,
                f"{_POST_BATCH_PRIMARY_CALLS}{deferred_primary_calls + verify_primary_calls}",
            )
        findings_tuple = tuple(dict(entry) for entry in raw_findings)
        persisted_collected = replace(
            collected,
            unresolved_results=unresolved_results,
            result_parts=result_parts,
            result_manifests=result_manifests,
            comment_ids_by_record_id=comment_ids_by_record_id,
        )
        try:
            (
                unresolved_results,
                result_parts,
                result_manifests,
                comment_ids_by_record_id,
            ) = self._persist_initial_result(
                request=scoped_request,
                guard=guard,
                prior_hint=prior_hint,
                findings_tuple=findings_tuple,
                raw_digests=raw_digests,
                collected=persisted_collected,
            )
        except (
            _AmbiguousWriteOutcomeError,
            TimeoutError,
            ConnectionError,
            GitHubHTTPTransientError,
        ):
            return (
                scoped_request,
                None,
                calls_started_this_run,
                owners,
                owner_cid,
                unresolved_results,
                result_parts,
                result_manifests,
                comment_ids_by_record_id,
                self._finalize_hold(
                    request=scoped_request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker="ambiguous_write_outcome",
                    missing_evidence=(
                        f"result_persistence:{scoped_request.operation_id}:{context.head_sha}",
                    ),
                    model_calls_started=calls_started_this_run,
                    operation_model_calls_total=(
                        None if op_calls_unknown else known_op_calls
                    ),
                    operation_model_calls_unknown=op_calls_unknown,
                ),
            )

        validated = self._validate_pr_resident_result(
            request=scoped_request,
            unresolved_results=unresolved_results,
            result_parts=result_parts,
            result_manifests=result_manifests,
            comment_ids_by_record_id=comment_ids_by_record_id,
        )
        if isinstance(validated, RecoveryHold):
            return (
                scoped_request,
                None,
                calls_started_this_run,
                owners,
                owner_cid,
                unresolved_results,
                result_parts,
                result_manifests,
                comment_ids_by_record_id,
                self._finalize_hold(
                    request=scoped_request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker=validated.blocker,
                    missing_evidence=validated.missing_evidence,
                    model_calls_started=calls_started_this_run,
                    operation_model_calls_total=(
                        None if op_calls_unknown else known_op_calls
                    ),
                    operation_model_calls_unknown=op_calls_unknown,
                ),
            )
        return (
            scoped_request,
            validated,
            calls_started_this_run,
            owners,
            owner_cid,
            unresolved_results,
            result_parts,
            result_manifests,
            comment_ids_by_record_id,
            None,
        )

    def _deliver_detail_comments(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        planned_delivery: _PlannedDelivery,
        comment_records: Sequence[PaginatedRecord],
        intents: Sequence[WriteIntentRecord],
        receipts: Sequence[CompletionReceiptRecord],
        non_submissions: Sequence[NonSubmissionProofRecord],
        owners: tuple[OwnerMarkerRecord, ...],
        owner_cid: int | None,
        comment_ids_by_record_id: dict[str, int],
        summary: Any,
        main_review_has_current_intent: bool,
    ) -> tuple[
        tuple[tuple[int, str], ...],
        tuple[int, ...],
        tuple[Mapping[str, Any], ...],
        int | None,
        int,
        RecoveryHold | None,
    ]:
        """Publish or reconcile every planned PR detail comment before native review."""

        if not planned_delivery.detail_comments:
            return (), (), (), owner_cid, 0, None

        # Preflight write plan capacity across all pending detail comments + native review.
        planned_writes = 0
        for detail in planned_delivery.detail_comments:
            if detail.operation_id in summary.completed_operations:
                continue
            has_cur_intent = any(
                i.operation_id == detail.operation_id
                and (
                    (
                        request.generation is not None
                        and i.generation == request.generation
                    )
                    or (
                        request.generation is None
                        and i.writer_epoch == request.ownership_proof.writer_epoch
                    )
                )
                for i in intents
            )
            planned_writes += (0 if has_cur_intent else 1) + 2
        planned_writes += (0 if main_review_has_current_intent else 1) + 2
        if (
            self.mutation_bound.writes_attempted + planned_writes
            > self.mutation_bound.max_writes
        ):
            raise MutationSanityBoundError(
                f"mutation sanity bound insufficient for detail+review delivery plan "
                f"({self.mutation_bound.writes_attempted}+{planned_writes}/"
                f"{self.mutation_bound.max_writes})",
                diagnostic="v6_mutation_sanity_bound_exceeded",
            )

        if request.pre_publish_head_verifier is not None:
            try:
                request.pre_publish_head_verifier()
            except ReviewInputError as head_exc:
                return (
                    (),
                    (),
                    (),
                    owner_cid,
                    0,
                    self._finalize_hold(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker=head_exc.diagnostic or "v6_pr_head_mismatch",
                        missing_evidence=(
                            f"pr_head_match:{request.ownership_proof.pr_head_sha}",
                        ),
                    ),
                )

        comment_payload_by_id: dict[int, Mapping[str, Any]] = {}
        for rec in comment_records:
            if isinstance(rec.payload, Mapping):
                raw_id = rec.payload.get("id", rec.record_id)
                if type(raw_id) is int and raw_id > 0:
                    comment_payload_by_id[raw_id] = rec.payload

        detail_links: list[tuple[int, str]] = []
        detail_cids: list[int] = []
        detail_resolutions: list[Mapping[str, Any]] = []
        readback_gets = 0
        updated_receipts = list(receipts)

        for detail in planned_delivery.detail_comments:
            d_op_id = detail.operation_id
            _assert_target_pr_binding(request, path=detail.effect_path)
            if d_op_id in summary.completed_operations:
                matched = next(
                    r for r in summary.matched_receipts if r.operation_id == d_op_id
                )
                if matched.payload_sha256 != detail.payload_sha256:
                    return (
                        (),
                        (),
                        (),
                        owner_cid,
                        readback_gets,
                        self._finalize_hold(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="stale_detail_receipt_payload_mismatch",
                            missing_evidence=(
                                f"detail_receipt_payload_mismatch:{d_op_id}",
                            ),
                        ),
                    )
                eff_id = matched.github_effect_id
                eff_int = int(eff_id) if str(eff_id).isdigit() else 0
                comment = comment_payload_by_id.get(eff_int)
                if (
                    comment is None
                    or comment.get("body") != detail.posted_body
                    or not verify_app_authored_record(
                        comment,
                        expected_app_id=request.expected_app_id,
                        expected_bot_login=request.expected_bot_login,
                        expected_bot_user_id=request.expected_bot_user_id,
                    )
                ):
                    return (
                        tuple(detail_links),
                        tuple(detail_cids),
                        tuple(detail_resolutions),
                        owner_cid,
                        readback_gets,
                        self._finalize_hold(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="v6_review_detail_unverified",
                            missing_evidence=(f"detail_comment:{d_op_id}:{eff_id}",),
                        ),
                    )
                detail_cids.append(eff_int)
                url = _extract_detail_comment_url(
                    comment,
                    owner=request.owner,
                    repo=request.repo,
                    pull_request=request.pull_request,
                    comment_id=eff_id,
                )
                detail_links.append((detail.index, url))
                continue

            cur_intent = next(
                (
                    i
                    for i in reversed(intents)
                    if i.operation_id == d_op_id
                    and (
                        (
                            request.generation is not None
                            and i.generation == request.generation
                        )
                        or (
                            request.generation is None
                            and i.writer_epoch == request.ownership_proof.writer_epoch
                        )
                    )
                ),
                None,
            )
            cur_intent_cid = (
                comment_ids_by_record_id.get(cur_intent.record_id)
                if cur_intent is not None
                else None
            )

            existing_d_intent = next(
                (
                    i
                    for i in reversed(summary.unreconciled_intents)
                    if i.operation_id == d_op_id
                ),
                None,
            )
            if existing_d_intent is not None:
                if existing_d_intent.payload_sha256 != detail.payload_sha256:
                    return (
                        tuple(detail_links),
                        tuple(detail_cids),
                        tuple(detail_resolutions),
                        owner_cid,
                        readback_gets,
                        self._finalize_hold(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="pr_result_digest_mismatch_with_intent",
                            missing_evidence=(
                                f"detail_intent_digest:{existing_d_intent.record_id}",
                            ),
                        ),
                    )
                outcome_known, landed, verified_id, gets = (
                    self._reconcile_effect_surface(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        expected_payload_sha256=detail.payload_sha256,
                        scanned_reviews=comment_records,
                        expected_head_sha=existing_d_intent.pr_head_sha,
                        rescan_before_verify=False,
                        operation_id=d_op_id,
                        effect_kind="issue_comment",
                    )
                )
                readback_gets += gets
                if not outcome_known:
                    return (
                        tuple(detail_links),
                        tuple(detail_cids),
                        tuple(detail_resolutions),
                        owner_cid,
                        readback_gets,
                        self._finalize_hold(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="ambiguous_write_outcome",
                            missing_evidence=(
                                f"effect_verification:{d_op_id}:{detail.payload_sha256}",
                            ),
                        ),
                    )
                if landed and verified_id is not None:
                    if owner_cid is None:
                        owner_cid = self._persist_owner_marker_if_needed(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            existing_owners=owners,
                            comment_ids_by_record_id=comment_ids_by_record_id,
                        )
                    try:
                        receipt, r_gets, r_cid = self._persist_completion_receipt(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            github_effect_id=verified_id,
                            payload_sha256=detail.payload_sha256,
                            existing_receipts=updated_receipts,
                            comment_ids_by_record_id=comment_ids_by_record_id,
                            operation_id=d_op_id,
                            effect_writer_epoch=existing_d_intent.writer_epoch,
                        )
                    except (_AmbiguousReceiptOutcomeError, ReviewInputError) as exc:
                        if (
                            isinstance(exc, ReviewInputError)
                            and exc.diagnostic != "lost_write_outcome_unverified"
                        ):
                            raise
                        return (
                            tuple(detail_links),
                            tuple(detail_cids),
                            tuple(detail_resolutions),
                            owner_cid,
                            readback_gets,
                            self._finalize_hold(
                                request=request,
                                guard=guard,
                                prior_hint=prior_hint,
                                blocker="ambiguous_receipt_outcome",
                                missing_evidence=(
                                    f"receipt_verification:{d_op_id}:{detail.payload_sha256}",
                                ),
                            ),
                        )
                    readback_gets += r_gets
                    updated_receipts.append(receipt)
                    eff_int = int(verified_id) if str(verified_id).isdigit() else 0
                    if eff_int > 0:
                        detail_cids.append(eff_int)
                    url = _extract_detail_comment_url(
                        comment_payload_by_id.get(eff_int),
                        owner=request.owner,
                        repo=request.repo,
                        pull_request=request.pull_request,
                        comment_id=verified_id,
                    )
                    detail_links.append((detail.index, url))
                    if (
                        request.generation is not None
                        and cur_intent_cid is not None
                        and r_cid is not None
                    ):
                        detail_resolutions.append(
                            {
                                "operation_id": d_op_id,
                                "intent_comment_id": cur_intent_cid,
                                "resolution": "receipt_present",
                                "receipt_comment_id": r_cid,
                            }
                        )
                    continue

                has_non_sub = any(
                    proof.operation_id == existing_d_intent.operation_id
                    and proof.payload_sha256 == existing_d_intent.payload_sha256
                    and proof.pr_head_sha == existing_d_intent.pr_head_sha
                    and proof.proof_kind in VALID_NON_SUBMISSION_PROOF_KINDS
                    and (request.slot_key is None or proof.slot_key == request.slot_key)
                    and (
                        existing_d_intent.generation is None
                        or proof.generation == existing_d_intent.generation
                    )
                    for proof in non_submissions
                )
                if not has_non_sub and not request.affirmative_non_submission:
                    return (
                        tuple(detail_links),
                        tuple(detail_cids),
                        tuple(detail_resolutions),
                        owner_cid,
                        readback_gets,
                        self._finalize_hold(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="unproved_non_submission_after_intent",
                            missing_evidence=(
                                f"non_submission_proof:{d_op_id}:{detail.payload_sha256}",
                            ),
                        ),
                    )

            if cur_intent is not None and (
                cur_intent_cid is None
                or not _exact_ledger_marker_at(
                    comment_records,
                    request=request,
                    record=cur_intent,
                    comment_id=cur_intent_cid,
                )
            ):
                raise _UnconfirmedLedgerRecord(
                    f"unconfirmed intent {cur_intent.record_id}",
                    diagnostic="v6_ledger_write_unconfirmed",
                )
            if cur_intent is None:
                if owner_cid is None:
                    owner_cid = self._persist_owner_marker_if_needed(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        existing_owners=owners,
                        comment_ids_by_record_id=comment_ids_by_record_id,
                    )
                cur_intent = WriteIntentRecord(
                    record_id=(
                        f"intent:{d_op_id}:g{request.generation or 0}:"
                        f"{request.ownership_proof.writer_epoch}"
                    ),
                    operation_id=d_op_id,
                    writer_epoch=request.ownership_proof.writer_epoch,
                    pr_head_sha=request.ownership_proof.pr_head_sha,
                    effect_kind="issue_comment",
                    payload_sha256=detail.payload_sha256,
                    target_digest=detail.payload_sha256,
                    generation=request.generation,
                    target_location=detail.effect_path,
                )
                confirmed = self._post_publication_record(
                    request, guard, prior_hint, cur_intent, "write_intent"
                )
                cur_intent_cid = int(confirmed["id"])
                comment_ids_by_record_id[cur_intent.record_id] = cur_intent_cid

            if request.pre_publish_head_verifier is not None:
                try:
                    request.pre_publish_head_verifier()
                except ReviewInputError as head_exc:
                    blocker = head_exc.diagnostic or "v6_pr_head_mismatch"
                    proof_cid: int | None = None
                    if (
                        request.has_active_write_lease
                        and request.slot_key is not None
                        and request.generation is not None
                    ):
                        try:
                            proof_cid = self._persist_non_submission_proof(
                                request=request,
                                guard=guard,
                                prior_hint=prior_hint,
                                payload_sha256=detail.payload_sha256,
                                proof_kind="pre_dispatch_terminal_abort",
                                http_status=None,
                                diagnostic=blocker,
                                operation_id=d_op_id,
                            )
                        except StaleWriterOwnershipError:
                            pass
                    return (
                        tuple(detail_links),
                        tuple(detail_cids),
                        tuple(detail_resolutions),
                        owner_cid,
                        readback_gets,
                        self._finalize_hold(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker=blocker,
                            missing_evidence=(
                                f"non_submission_proof:{d_op_id}:{detail.payload_sha256}",
                            ),
                            non_submission_proof_comment_id=proof_cid,
                        ),
                    )

            self.mutation_bound.consume("write_intent_comment", "issue_comment")
            detail_effect_id: str | int | None = None
            detail_resp_body: Mapping[str, Any] | None = None
            try:
                detail_body_to_post = detail.posted_body
                detail_post_path = detail.effect_path

                def _post_detail_comment(ts: float) -> DualCredentialResponse:
                    return self.client.execute(
                        "write_intent_comment",
                        method="POST",
                        path=detail_post_path,
                        event=request.event,
                        visibility=request.visibility,
                        granted_scopes=request.granted_scopes,
                        credential_kind=CredentialKind.APP_BROKER,
                        body={"body": detail_body_to_post},
                        now_epoch=ts,
                    )

                post_resp = self._execute_with_throttle(
                    request=request,
                    guard=guard,
                    prior_durable_hint=prior_hint,
                    pre_attempt_hook=self._make_write_pre_attempt_hook(
                        request=request,
                        guard=guard,
                        prior_durable_hint=prior_hint,
                        endpoint_id="write_intent_comment",
                        target_path=detail_post_path,
                    ),
                    call_fn=_post_detail_comment,
                )
                if post_resp.status in {400, 404, 409, 410, 413, 422}:
                    blocker = _definitive_rejection_diagnostic(
                        post_resp.status, post_resp.body
                    )
                    if (
                        request.has_active_write_lease
                        and request.slot_key is not None
                        and request.generation is not None
                    ):
                        self._persist_non_submission_proof(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            payload_sha256=detail.payload_sha256,
                            proof_kind="definitive_github_rejection",
                            http_status=post_resp.status,
                            diagnostic=blocker,
                            operation_id=d_op_id,
                        )
                    return (
                        tuple(detail_links),
                        tuple(detail_cids),
                        tuple(detail_resolutions),
                        owner_cid,
                        readback_gets,
                        self._finalize_hold(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker=blocker,
                            missing_evidence=(
                                f"non_submission_proof:{d_op_id}:{detail.payload_sha256}",
                            ),
                        ),
                    )
                detail_effect_id = verify_write_response_readback(
                    post_resp,
                    expected_operation_id=d_op_id,
                    expected_payload_sha256=detail.payload_sha256,
                )
                if (
                    not isinstance(post_resp.body, Mapping)
                    or post_resp.body.get("body") != detail.posted_body
                    or not verify_app_authored_record(
                        post_resp.body,
                        expected_app_id=request.expected_app_id,
                        expected_bot_login=request.expected_bot_login,
                        expected_bot_user_id=request.expected_bot_user_id,
                    )
                ):
                    raise _AmbiguousWriteOutcomeError("unverified detail comment body")
                detail_resp_body = post_resp.body
            except (
                _AmbiguousWriteOutcomeError,
                TimeoutError,
                ConnectionError,
                GitHubHTTPTransientError,
            ):
                outcome_known, landed, verified_id, gets = (
                    self._reconcile_effect_surface(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        expected_payload_sha256=detail.payload_sha256,
                        scanned_reviews=comment_records,
                        expected_head_sha=request.ownership_proof.pr_head_sha,
                        rescan_before_verify=True,
                        operation_id=d_op_id,
                        effect_kind="issue_comment",
                    )
                )
                readback_gets += gets
                if not outcome_known or not landed or verified_id is None:
                    return (
                        tuple(detail_links),
                        tuple(detail_cids),
                        tuple(detail_resolutions),
                        owner_cid,
                        readback_gets,
                        self._finalize_hold(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="lost_write_outcome_unverified",
                            missing_evidence=(
                                f"effect_verification:{d_op_id}:{detail.payload_sha256}",
                            ),
                        ),
                    )
                detail_effect_id = verified_id

            try:
                receipt, r_gets, r_cid = self._persist_completion_receipt(
                    request=request,
                    guard=guard,
                    prior_hint=prior_hint,
                    github_effect_id=detail_effect_id,
                    payload_sha256=detail.payload_sha256,
                    existing_receipts=updated_receipts,
                    comment_ids_by_record_id=comment_ids_by_record_id,
                    operation_id=d_op_id,
                )
            except _AmbiguousReceiptOutcomeError:
                return (
                    tuple(detail_links),
                    tuple(detail_cids),
                    tuple(detail_resolutions),
                    owner_cid,
                    readback_gets,
                    self._finalize_hold(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="ambiguous_receipt_outcome",
                        missing_evidence=(
                            f"receipt_verification:{d_op_id}:{detail.payload_sha256}",
                        ),
                    ),
                )
            readback_gets += r_gets
            updated_receipts.append(receipt)
            if r_cid is not None:
                comment_ids_by_record_id[receipt.record_id] = r_cid
            eff_int = int(detail_effect_id) if str(detail_effect_id).isdigit() else 0
            if eff_int > 0:
                detail_cids.append(eff_int)
            url = _extract_detail_comment_url(
                detail_resp_body or comment_payload_by_id.get(eff_int),
                owner=request.owner,
                repo=request.repo,
                pull_request=request.pull_request,
                comment_id=detail_effect_id,
            )
            detail_links.append((detail.index, url))
            if cur_intent_cid is not None and r_cid is not None:
                detail_resolutions.append(
                    {
                        "operation_id": d_op_id,
                        "intent_comment_id": cur_intent_cid,
                        "resolution": "receipt_present",
                        "receipt_comment_id": r_cid,
                    }
                )

        return (
            tuple(detail_links),
            tuple(detail_cids),
            tuple(detail_resolutions),
            owner_cid,
            readback_gets,
            None,
        )

    def recover_and_publish(
        self,
        request: RecoveryRequest,
        *,
        progress_guard: NoProgressGuard | None = None,
    ) -> RecoveryOutcome:
        """Execute v6 recovery & publication with zero fallback model calls."""

        if (request.slot_key is not None or request.owner_marker is not None) and (
            request.generation is None or request.generation < 1
        ):
            raise StaleWriterOwnershipError(
                "v6 pilot recovery requires a positive coordinator generation",
                diagnostic="v6_lease_slot_continuity_unproved",
            )

        guard = (
            NoProgressGuard(operation_id=request.operation_id)
            if progress_guard is None
            else progress_guard
        )
        guard.ensure_not_stalled()

        prior_hint: AdvisoryProgressHint | None = None
        model_calls_started = 0
        op_calls_total: int | None = None
        op_calls_unknown = False
        try:
            comment_records, review_records, latest_hint = self._scan_pr_surfaces(
                request=request,
                guard=guard,
                prior_hint=None,
            )
            prior_hint = latest_hint

            verified_throttle_checkpoint: GitHubThrottleCheckpoint | None = None
            if self.throttle_ledger is not None:
                # Bind the very scan used for recovery, including immutable records
                # written since admission. An earlier preflight cannot vouch for it.
                ledger = ThrottleLedger.from_comments(
                    request.operation_id,
                    request.ownership_proof.pr_head_sha,
                    self.throttle_ledger.expected_app_id,
                    (item.payload for item in comment_records),
                    include_prior_batches=not request.full_rescan,
                    expected_bot_login=request.expected_bot_login,
                    expected_bot_user_id=request.expected_bot_user_id,
                )
                required = request.required_throttle_checkpoint
                if required is not None:
                    ledger.verify(required)
                    if ledger.claimed is None:
                        raise ReviewInputError(
                            "throttle resume claim missing",
                            diagnostic="v6_throttle_checkpoint_unverified",
                        )
                    verified_throttle_checkpoint = required
                self.throttle_ledger.evidence.update(ledger.evidence)
                self.throttle_ledger.same_head_plans.update(ledger.same_head_plans)

            collected = self._collect_full_ledger(
                comment_records,
                expected_app_id=request.expected_app_id,
                expected_bot_login=request.expected_bot_login,
                expected_bot_user_id=request.expected_bot_user_id,
            )
            if collected.malformed_app_markers:
                return self._finalize_hold(
                    request=replace(request, emit_durable_hold_on_pr=False),
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker="corrupted_app_ledger_marker",
                    missing_evidence=self._format_malformed_marker_evidence(
                        collected.malformed_app_markers
                    ),
                )
            owners = collected.owners
            intents = collected.intents
            receipts = collected.receipts
            non_submissions = collected.non_submissions
            holds = collected.holds
            unresolved_results = collected.unresolved_results
            found_hints = collected.hints
            app_marker_comments = collected.app_marker_comments
            owner_cid: int | None = (
                collected.owner_comment_ids_by_generation.get(request.generation)
                if request.generation is not None
                else None
            )
            if owner_cid is not None and request.owner_marker is not None:
                self._known_owner_comment_ids[
                    (
                        request.owner_marker.slot_key,
                        request.owner_marker.generation,
                        request.owner_marker.lease_epoch,
                        request.owner_marker.reservation_id,
                    )
                ] = owner_cid

            matching_hints = [
                h for h in found_hints if h.operation_id == request.operation_id
            ]
            if matching_hints:
                persisted_hint = matching_hints[-1]
                prior_hint = persisted_hint
                if progress_guard is None:
                    guard = NoProgressGuard.from_advisory_hint(
                        persisted_hint,
                        max_stall_steps=guard.max_stall_steps,
                        max_transient_retries=guard.max_transient_retries,
                    )
                else:
                    guard.stall_count = max(
                        guard.stall_count, persisted_hint.stall_count
                    )
                    guard.transient_error_count = max(
                        guard.transient_error_count,
                        persisted_hint.transient_error_count,
                    )
                guard.ensure_not_stalled()

            if request.slot_key is not None and request.expected_bot_login is not None:
                try:
                    validate_owner_lineage(
                        app_marker_comments,
                        slot_key=request.slot_key,
                        repository_id=request.repository_id,
                        pull_request=request.pull_request,
                        app_login=request.expected_bot_login,
                        mac_verifier=request.mac_verifier,
                    )
                except V6LedgerIntegrityError as exc:
                    return self._finalize_hold(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker=exc.diagnostic or "v6_lease_slot_continuity_unproved",
                        missing_evidence=(str(exc),),
                    )

            op_calls_total, op_calls_unknown, _ = _summarize_operation_provider_calls(
                collected, operation_id=request.operation_id
            )
            summary = reconcile_immutable_records(intents, receipts)
            unresolved_holds = [
                h
                for h in holds
                if h.resolved_by_record_id is None
                and (
                    h.operation_id == request.operation_id
                    or (request.slot_key is not None and h.slot_key == request.slot_key)
                )
                and not (
                    request.expected_app_id is not None
                    and request.generation is not None
                    and h.generation < request.generation
                    and (
                        collected.prior_analysis_hold(
                            h,
                            slot_key=request.slot_key,
                            # Bound superseding owners strictly before the currently admitted
                            # generation so this run's own owner marker cannot clear prior holds.
                            generation=request.generation - 1,
                            head_sha=request.ownership_proof.pr_head_sha,
                            operation_id=request.operation_id,
                            fresh_pull_request_review=request.fresh_pull_request_review,
                            allow_same_head_rescan=request.full_rescan,
                            allow_same_head_review_remaining=request.review_remaining,
                        )
                        or _lost_write_hold_settled_by_ledger(
                            h,
                            slot_key=request.slot_key,
                            intents=intents,
                            matched_receipts=summary.matched_receipts,
                            non_submissions=non_submissions,
                            comment_ids_by_record_id=collected.comment_ids_by_record_id,
                        )
                    )
                )
            ]
            if unresolved_holds:
                return self._finalize_hold(
                    request=replace(request, emit_durable_hold_on_pr=False),
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker="unresolved_durable_hold",
                    missing_evidence=tuple(h.record_id for h in unresolved_holds),
                    model_calls_started=0,
                    operation_model_calls_total=op_calls_total,
                    operation_model_calls_unknown=op_calls_unknown,
                )

            detail_prefix = f"{request.operation_id}:detail:"
            op_conflicts = [
                c
                for c in summary.conflicting_records
                if c.operation_id == request.operation_id
                or c.operation_id.startswith(detail_prefix)
            ]
            if op_conflicts:
                return self._finalize_hold(
                    request=request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker="conflicting_immutable_records",
                    missing_evidence=tuple(c.record_id for c in op_conflicts),
                )

            comment_ids_by_record_id = dict(collected.comment_ids_by_record_id)
            (
                receipts,
                summary,
                owner_cid,
                detail_recon_gets,
                early_detail_hold,
            ) = self._reconcile_unreconciled_detail_intents(
                request=request,
                guard=guard,
                prior_hint=prior_hint,
                comment_records=comment_records,
                intents=intents,
                receipts=receipts,
                non_submissions=non_submissions,
                owners=owners,
                owner_cid=owner_cid,
                comment_ids_by_record_id=comment_ids_by_record_id,
                summary=summary,
            )
            if early_detail_hold is not None:
                return early_detail_hold

            existing_detail_cids = tuple(
                int(r.github_effect_id)
                for r in summary.matched_receipts
                if r.operation_id.startswith(detail_prefix)
                and str(r.github_effect_id).isdigit()
            )

            if request.operation_id in summary.completed_operations:
                matched = next(
                    r
                    for r in summary.matched_receipts
                    if r.operation_id == request.operation_id
                )
                completed_payloads: tuple[Mapping[str, Any], ...] = ()
                existing_res = self._validate_pr_resident_result(
                    request=request,
                    unresolved_results=unresolved_results,
                    result_parts=collected.result_parts,
                    result_manifests=collected.result_manifests,
                    comment_ids_by_record_id=comment_ids_by_record_id,
                )
                if (
                    isinstance(existing_res, UnresolvedResultRecord)
                    and existing_res.payload_sha256 == matched.payload_sha256
                ):
                    completed_payloads = existing_res.findings_payload
                return RecoveryCompleted(
                    operation_id=request.operation_id,
                    pr_head_sha=request.ownership_proof.pr_head_sha,
                    receipt=matched,
                    github_effect_id=matched.github_effect_id,
                    reconciled_from_existing_effect=True,
                    used_pr_resident_result=False,
                    readback_gets_emitted=detail_recon_gets,
                    model_calls_started=0,
                    owner_comment_id=owner_cid,
                    receipt_comment_id=comment_ids_by_record_id.get(matched.record_id),
                    detail_comment_ids=existing_detail_cids,
                    operation_model_calls_total=op_calls_total,
                    published_payloads=completed_payloads,
                )

            if re.fullmatch(
                r"v6:[1-9][0-9]*:[1-9][0-9]*:(?:issue_reply|inline_reply|rescan|dispatch):[1-9][0-9]*",
                request.operation_id,
            ) and any(
                owner.operation_id == request.operation_id
                and owner.pr_head_sha != request.ownership_proof.pr_head_sha
                for owner in owners
            ):
                return self._finalize_hold(
                    request=request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker="v6_event_predecessor_head_changed",
                    missing_evidence=("original_event_head",),
                )

            op_unreconciled = [
                i
                for i in summary.unreconciled_intents
                if i.operation_id == request.operation_id
            ]
            readback_gets = detail_recon_gets
            existing_intent: WriteIntentRecord | None = (
                op_unreconciled[-1] if op_unreconciled else None
            )
            current_gen_intents = [
                i
                for i in op_unreconciled
                if (
                    request.generation is not None
                    and i.generation == request.generation
                )
                or (
                    request.generation is None
                    and i.writer_epoch == request.ownership_proof.writer_epoch
                )
            ]
            current_intent: WriteIntentRecord | None = (
                current_gen_intents[-1] if current_gen_intents else None
            )
            intent_cid: int | None = (
                comment_ids_by_record_id.get(current_intent.record_id)
                if current_intent is not None
                else None
            )

            if existing_intent is not None:
                outcome_known, landed, verified_id, gets = (
                    self._reconcile_effect_surface(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        expected_payload_sha256=existing_intent.payload_sha256,
                        scanned_reviews=review_records,
                        expected_head_sha=existing_intent.pr_head_sha,
                        rescan_before_verify=False,
                        intent=existing_intent,
                        review_writer=collected.review_writers.get(existing_intent),
                    )
                )
                readback_gets += gets
                if not outcome_known:
                    return self._finalize_hold(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="ambiguous_write_outcome",
                        missing_evidence=(
                            f"effect_verification:{request.operation_id}:{existing_intent.payload_sha256}",
                        ),
                    )
                if landed and verified_id is not None:
                    guard.record_step(
                        new_records_count=0,
                        reconciled_effect=True,
                        new_phase="reconcile_landed",
                        state_digest=existing_intent.payload_sha256,
                    )
                    if owner_cid is None:
                        owner_cid = self._persist_owner_marker_if_needed(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            existing_owners=owners,
                            comment_ids_by_record_id=comment_ids_by_record_id,
                        )
                    try:
                        receipt, receipt_gets, receipt_cid = (
                            self._persist_completion_receipt(
                                request=request,
                                guard=guard,
                                prior_hint=prior_hint,
                                github_effect_id=verified_id,
                                payload_sha256=existing_intent.payload_sha256,
                                existing_receipts=receipts,
                                comment_ids_by_record_id=comment_ids_by_record_id,
                            )
                        )
                    except _AmbiguousReceiptOutcomeError:
                        return self._finalize_hold(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="ambiguous_receipt_outcome",
                            missing_evidence=(
                                f"receipt_verification:{request.operation_id}:{existing_intent.payload_sha256}",
                            ),
                        )
                    adopted_payloads: tuple[Mapping[str, Any], ...] = ()
                    existing_res = self._validate_pr_resident_result(
                        request=request,
                        unresolved_results=unresolved_results,
                        result_parts=collected.result_parts,
                        result_manifests=collected.result_manifests,
                        comment_ids_by_record_id=comment_ids_by_record_id,
                    )
                    if (
                        isinstance(existing_res, UnresolvedResultRecord)
                        and existing_res.payload_sha256
                        == existing_intent.payload_sha256
                    ):
                        adopted_payloads = existing_res.findings_payload
                    return RecoveryCompleted(
                        operation_id=request.operation_id,
                        pr_head_sha=request.ownership_proof.pr_head_sha,
                        receipt=receipt,
                        github_effect_id=verified_id,
                        reconciled_from_existing_effect=True,
                        used_pr_resident_result=False,
                        readback_gets_emitted=readback_gets + receipt_gets,
                        model_calls_started=0,
                        owner_comment_id=owner_cid,
                        intent_comment_id=intent_cid,
                        receipt_comment_id=receipt_cid,
                        intent_record=current_intent,
                        detail_comment_ids=existing_detail_cids,
                        operation_model_calls_total=op_calls_total,
                        published_payloads=adopted_payloads,
                    )

            # Effect not yet landed: recover from PR-resident result or execute restartable batch analysis.
            new_mention_result = False
            model_calls_started = 0
            result_parts = collected.result_parts
            result_manifests = collected.result_manifests
            effective_request = request
            validated: UnresolvedResultRecord | RecoveryHold
            if (
                existing_intent is None
                and request.operation_id not in summary.completed_operations
                and request.fresh_analysis_context_loader is not None
                and request.has_active_write_lease
            ):
                (
                    effective_request,
                    batch_validated,
                    model_calls_started,
                    owners,
                    owner_cid,
                    unresolved_results,
                    result_parts,
                    result_manifests,
                    comment_ids_by_record_id,
                    batch_hold,
                ) = self._run_restartable_batch_analysis(
                    request=request,
                    guard=guard,
                    prior_hint=prior_hint,
                    collected=collected,
                    owners=owners,
                    owner_cid=owner_cid,
                    unresolved_results=unresolved_results,
                    result_parts=result_parts,
                    result_manifests=result_manifests,
                    comment_ids_by_record_id=comment_ids_by_record_id,
                    verified_throttle_checkpoint=verified_throttle_checkpoint,
                )
                if batch_hold is not None:
                    return batch_hold
                assert batch_validated is not None
                validated = batch_validated
            else:
                validated = self._validate_pr_resident_result(
                    request=request,
                    unresolved_results=unresolved_results,
                    result_parts=result_parts,
                    result_manifests=result_manifests,
                    comment_ids_by_record_id=comment_ids_by_record_id,
                )
                head_sha_prefix = request.ownership_proof.pr_head_sha[:12]
                id_suffix = (
                    f":{_request_input_digest(request, pr_head_sha=request.ownership_proof.pr_head_sha)}"
                    if _request_has_explicit_inputs(request)
                    else ""
                )
                target_result_record_id = (
                    f"result:{request.operation_id}:{head_sha_prefix}{id_suffix}"
                )
                target_manifest_record_id = f"result-manifest:{request.operation_id}:{head_sha_prefix}{id_suffix}"
                result_id_absent = (
                    target_result_record_id not in comment_ids_by_record_id
                    and target_manifest_record_id not in comment_ids_by_record_id
                    and not any(
                        r.record_id == target_result_record_id
                        for r in unresolved_results
                    )
                    and not any(
                        m.record_id == target_manifest_record_id
                        for m in result_manifests
                    )
                )
                if (
                    existing_intent is None
                    and request.operation_id not in summary.completed_operations
                    and request.review_remaining
                    and isinstance(validated, RecoveryHold)
                    and validated.blocker == "missing_pr_unresolved_result"
                ):
                    return self._finalize_hold(
                        request=(
                            replace(request, emit_durable_hold_on_pr=False)
                            if result_id_absent
                            and op_calls_total == 0
                            and not op_calls_unknown
                            else request
                        ),
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="v6_remaining_requires_retained_coverage",
                        missing_evidence=("retained_batch_coverage",),
                        model_calls_started=0,
                        operation_model_calls_total=op_calls_total,
                        operation_model_calls_unknown=op_calls_unknown,
                    )
                if (
                    existing_intent is None
                    and request.operation_id not in summary.completed_operations
                    and isinstance(validated, RecoveryHold)
                    and validated.blocker == "missing_pr_unresolved_result"
                    and result_id_absent
                    and request.initial_result_loader is not None
                    and request.has_active_write_lease
                ):
                    prior_mention = bool(
                        _MENTION_EFFECT.fullmatch(request.operation_id)
                    ) and any(o.operation_id == request.operation_id for o in owners)
                    can_resume = (
                        request.targeted_reassessment
                        and request.part_result_loader is not None
                        and any(
                            r.record_id
                            == PartJournal.prefix(request.operation_id) + "anchor"
                            for r in collected.assessment_parts
                        )
                    )
                    if prior_mention and not can_resume:
                        return self._finalize_hold(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="v6_mention_prior_analysis_uncertain",
                            missing_evidence=("retained_mention_result",),
                            operation_model_calls_unknown=True,
                        )
                    if owner_cid is None:
                        owner_cid = self._persist_owner_marker_if_needed(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            existing_owners=owners,
                            comment_ids_by_record_id=comment_ids_by_record_id,
                        )
                        if (
                            request.owner_marker is not None
                            and request.owner_marker not in owners
                        ):
                            owners = (*owners, request.owner_marker)
                    journal = None
                    try:
                        if (
                            request.targeted_reassessment
                            and request.part_result_loader is not None
                        ):
                            journal = self._mention_part_journal(
                                request, collected, guard, prior_hint, prior_mention
                            )
                            raw_findings, raw_digests = request.part_result_loader(
                                journal
                            )
                            if prior_mention and not journal.cursor_id:
                                raise refuse_part_recovery()
                        else:
                            raw_findings, raw_digests = request.initial_result_loader()
                    except ReviewSenseiError as exc:
                        if not _MENTION_EFFECT.fullmatch(request.operation_id):
                            raise
                        used = (
                            exc.provider_calls
                            if isinstance(exc, V6FreshAnalysisError)
                            else 0
                        )
                        # The current process has not called the provider if recovery
                        # failed validating prior evidence; unknown is the lifetime charge.
                        started = (
                            None
                            if used is None
                            else max(0, used - (journal.prior_calls if journal else 0))
                        )
                        if prior_mention and (journal is None or journal.uncertain):
                            used = None
                        return self._finalize_hold(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker=getattr(exc, "diagnostic", None)
                            or "v6_mention_analysis_failed",
                            model_calls_started=started,
                            operation_model_calls_total=used,
                            missing_evidence=(
                                f"{_MISSING_MENTION_AFTER_CALLS}{used}"
                                if used is not None and used > 0
                                else "retained_mention_result",
                            ),
                            operation_model_calls_unknown=used is None,
                        )
                    model_calls_started = 1
                    if _MENTION_EFFECT.fullmatch(request.operation_id):
                        count = (
                            raw_findings[0].get("provider_calls")
                            if len(raw_findings) == 1
                            else None
                        )
                        if type(count) is not int or (
                            count < 1 and not is_zero_call_deferral(raw_findings[0])
                        ):
                            raise ReviewInputError(
                                "missing mention provider call accounting"
                            )
                        previous = journal.prior_calls if journal is not None else 0
                        if previous:
                            op_calls_total, op_calls_unknown = previous, False
                        model_calls_started = count - previous
                        # op_calls_total counts PRIOR work from the scan. The
                        # current loader's calls are added once when reporting.
                        new_mention_result = True
                    findings_tuple = tuple(dict(entry) for entry in raw_findings)
                    try:
                        (
                            unresolved_results,
                            result_parts,
                            result_manifests,
                            comment_ids_by_record_id,
                        ) = self._persist_initial_result(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            findings_tuple=findings_tuple,
                            raw_digests=raw_digests,
                            collected=replace(
                                collected,
                                unresolved_results=unresolved_results,
                                result_parts=result_parts,
                                result_manifests=result_manifests,
                                comment_ids_by_record_id=comment_ids_by_record_id,
                            ),
                        )
                    except (
                        _AmbiguousWriteOutcomeError,
                        TimeoutError,
                        ConnectionError,
                        GitHubHTTPTransientError,
                    ):
                        return self._finalize_hold(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="ambiguous_write_outcome",
                            missing_evidence=(
                                f"result_persistence:{request.operation_id}:{request.ownership_proof.pr_head_sha}",
                            ),
                        )
                    validated = self._validate_pr_resident_result(
                        request=request,
                        unresolved_results=unresolved_results,
                        result_parts=result_parts,
                        result_manifests=result_manifests,
                        comment_ids_by_record_id=comment_ids_by_record_id,
                    )
            if isinstance(validated, RecoveryHold):
                if (
                    validated.blocker == "v6_batch_findings_unverified"
                    and effective_request.has_active_write_lease
                    and owner_cid is None
                ):
                    self._persist_owner_marker_if_needed(
                        request=effective_request,
                        guard=guard,
                        prior_hint=prior_hint,
                        existing_owners=owners,
                        comment_ids_by_record_id=comment_ids_by_record_id,
                    )
                return self._finalize_hold(
                    request=effective_request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker=validated.blocker,
                    missing_evidence=validated.missing_evidence,
                )
            pr_result = validated
            delivery_calls = (
                None
                if op_calls_unknown
                else (op_calls_total or 0) + model_calls_started
            )
            payload_sha256 = pr_result.payload_sha256

            if (
                existing_intent is not None
                and existing_intent.payload_sha256 != payload_sha256
            ):
                return self._finalize_hold(
                    request=effective_request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker="pr_result_digest_mismatch_with_intent",
                    missing_evidence=(
                        f"intent_digest_match:{existing_intent.record_id}:"
                        f"{existing_intent.payload_sha256}",
                    ),
                )

            effect_path = (
                effective_request.effect_path
                if effective_request.effect_path is not None
                else (
                    f"/repos/{effective_request.owner}/{effective_request.repo}/pulls/"
                    f"{effective_request.pull_request}/reviews"
                )
            )
            _assert_target_pr_binding(effective_request, path=effect_path)

            if existing_intent is not None:
                has_pr_non_submission_proof = any(
                    proof.operation_id == existing_intent.operation_id
                    and proof.payload_sha256 == existing_intent.payload_sha256
                    and proof.pr_head_sha == existing_intent.pr_head_sha
                    and proof.proof_kind in VALID_NON_SUBMISSION_PROOF_KINDS
                    and (
                        effective_request.slot_key is None
                        or proof.slot_key == effective_request.slot_key
                    )
                    and (
                        existing_intent.generation is None
                        or proof.generation == existing_intent.generation
                    )
                    for proof in non_submissions
                )
                if (
                    not has_pr_non_submission_proof
                    and not effective_request.affirmative_non_submission
                ):
                    if effective_request.has_active_write_lease:
                        self._verify_write_boundary(
                            request=effective_request,
                            guard=guard,
                            prior_durable_hint=prior_hint,
                            target_path=effect_path,
                        )
                    return self._finalize_hold(
                        request=effective_request,
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="unproved_non_submission_after_intent",
                        missing_evidence=(
                            f"non_submission_proof:{effective_request.operation_id}:{existing_intent.payload_sha256}",
                        ),
                    )

            try:
                if (
                    effective_request.requests_changes is not None
                    and effective_request.review_plan is None
                ):
                    retained_plan = collected.verified_plan_and_prompts(
                        operation_id=effective_request.operation_id,
                        pr_head_sha=effective_request.ownership_proof.pr_head_sha,
                    )
                    if retained_plan:
                        effective_request = replace(
                            effective_request, review_plan=retained_plan[0]
                        )
                planned_delivery = _plan_review_and_detail_comments(
                    effective_request,
                    pr_result=pr_result,
                    payload_sha256=payload_sha256,
                    load_diff_files=lambda: self._read_native_review_files(
                        effective_request, guard, prior_hint
                    ),
                )
            except ReviewInputError as exc:
                fair_hold = exc.diagnostic in {
                    "v6_reassessment_queue_unverified",
                    "v6_reassessment_queue_delivery_unverified",
                }
                if not fair_hold and (
                    not effective_request.targeted_reassessment
                    or exc.diagnostic not in _TARGETED_REASSESSMENT_PLAN_DIAGNOSTICS
                ):
                    raise
                return self._finalize_hold(
                    request=effective_request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker=exc.diagnostic
                    or "v6_reassessment_target_result_unverified",
                    missing_evidence=(
                        "current_fair_reassessment"
                        if fair_hold
                        else "current_targeted_reassessment",
                    ),
                    model_calls_started=model_calls_started,
                    operation_model_calls_total=delivery_calls,
                    operation_model_calls_unknown=op_calls_unknown,
                )
            if current_intent is not None and (
                intent_cid is None
                or not _exact_ledger_marker_at(
                    comment_records,
                    request=request,
                    record=current_intent,
                    comment_id=intent_cid,
                )
            ):
                raise _UnconfirmedLedgerRecord(
                    f"unconfirmed intent {current_intent.record_id}",
                    diagnostic="v6_ledger_write_unconfirmed",
                )

            (
                detail_links,
                detail_cids,
                detail_resolutions,
                owner_cid,
                detail_gets,
                detail_hold,
            ) = self._deliver_detail_comments(
                request=effective_request,
                guard=guard,
                prior_hint=prior_hint,
                planned_delivery=planned_delivery,
                comment_records=comment_records,
                intents=intents,
                receipts=receipts,
                non_submissions=non_submissions,
                owners=owners,
                owner_cid=owner_cid,
                comment_ids_by_record_id=comment_ids_by_record_id,
                summary=summary,
                main_review_has_current_intent=current_intent is not None,
            )
            readback_gets += detail_gets
            if detail_hold is not None:
                return detail_hold

            effect_payload = _render_native_review_with_detail_links(
                request=effective_request,
                lead_body=planned_delivery.native_lead_body,
                inline_comments=planned_delivery.native_inline_comments,
                payload_sha256=payload_sha256,
                detail_links=detail_links,
                review_event=planned_delivery.review_event,
            )
            effect_payload_sha256 = canonical_sha256(effect_payload)

            if (
                current_intent is not None
                and effective_request.effect_endpoint_id == "pr_review_publish"
                and current_intent.target_digest != effect_payload_sha256
            ):
                # A change in available anchor evidence can change the native
                # bytes while the immutable findings digest stays identical.
                return self._finalize_hold(
                    request=effective_request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker="native_review_differs_from_write_intent",
                    missing_evidence=(
                        f"target_digest_match:{current_intent.record_id}",
                    ),
                    step_summary_detail=(
                        f"The proposed native review payload has SHA-256 `{effect_payload_sha256}`. "
                        "It differs from the target digest in the saved write intent."
                    ),
                )

            review_writer = (
                collected.review_writers.get(current_intent)
                if current_intent is not None
                else None
            )
            if current_intent is None:
                if request.pre_publish_head_verifier is not None:
                    try:
                        request.pre_publish_head_verifier()
                    except ReviewInputError as head_exc:
                        return self._finalize_hold(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker=head_exc.diagnostic or "v6_pr_head_mismatch",
                            model_calls_started=model_calls_started,
                            operation_model_calls_total=delivery_calls,
                            missing_evidence=(
                                f"pr_head_match:{request.ownership_proof.pr_head_sha}",
                            ),
                        )
                if owner_cid is None:
                    owner_cid = self._persist_owner_marker_if_needed(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        existing_owners=owners,
                        comment_ids_by_record_id=comment_ids_by_record_id,
                    )
                target_digest = request.target_digest or effect_payload_sha256
                intent_record_id = (
                    f"intent:{request.operation_id}:{request.ownership_proof.writer_epoch}"
                    if existing_intent is None
                    else (
                        f"intent:{request.operation_id}:g{request.generation or 0}:"
                        f"{request.ownership_proof.writer_epoch}"
                    )
                )
                current_intent = WriteIntentRecord(
                    record_id=intent_record_id,
                    operation_id=request.operation_id,
                    writer_epoch=request.ownership_proof.writer_epoch,
                    pr_head_sha=request.ownership_proof.pr_head_sha,
                    effect_kind=request.effect_kind,
                    payload_sha256=payload_sha256,
                    target_digest=target_digest,
                    generation=request.generation,
                    target_location=effect_path,
                    review_event="REQUEST_CHANGES"
                    if planned_delivery.review_event == "REQUEST_CHANGES"
                    else None,
                )
                confirmed = self._post_publication_record(
                    request, guard, prior_hint, current_intent, "write_intent"
                )
                intent_cid = int(confirmed["id"])
                review_writer = _native_review_writer(
                    current_intent,
                    confirmed,
                    expected_app_id=request.expected_app_id,
                    expected_bot_login=request.expected_bot_login,
                    expected_bot_user_id=request.expected_bot_user_id,
                )

            # Verify live PR head and exclusive writer ownership again immediately before external write.
            if request.pre_publish_head_verifier is not None:
                try:
                    request.pre_publish_head_verifier()
                except ReviewInputError as head_exc:
                    blocker = head_exc.diagnostic or "v6_pr_head_mismatch"
                    missing = (
                        f"non_submission_proof:{request.operation_id}:{payload_sha256}",
                    )
                    proof_cid: int | None = None
                    if (
                        request.has_active_write_lease
                        and request.slot_key is not None
                        and request.generation is not None
                    ):
                        try:
                            proof_cid = self._persist_non_submission_proof(
                                request=request,
                                guard=guard,
                                prior_hint=prior_hint,
                                payload_sha256=payload_sha256,
                                proof_kind="pre_dispatch_terminal_abort",
                                http_status=None,
                                diagnostic=blocker,
                            )
                        except StaleWriterOwnershipError:
                            pass
                    return self._finalize_hold(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker=blocker,
                        missing_evidence=missing,
                        non_submission_proof_comment_id=proof_cid,
                    )

            self.mutation_bound.consume(request.effect_endpoint_id, request.effect_kind)
            effect_id: str | int | None = None
            reconciled_after_lost_write = False
            try:
                write_resp = self._execute_with_throttle(
                    request=request,
                    guard=guard,
                    prior_durable_hint=prior_hint,
                    pre_attempt_hook=self._make_write_pre_attempt_hook(
                        request=request,
                        guard=guard,
                        prior_durable_hint=prior_hint,
                        endpoint_id=request.effect_endpoint_id,
                        target_path=effect_path,
                    ),
                    call_fn=lambda ts: self.client.execute(
                        request.effect_endpoint_id,
                        method=request.effect_method,
                        path=effect_path,
                        event=request.event,
                        visibility=request.visibility,
                        granted_scopes=request.granted_scopes,
                        credential_kind=CredentialKind.APP_BROKER,
                        body=effect_payload,
                        now_epoch=ts,
                    ),
                )
                if write_resp.status in {400, 404, 409, 410, 413, 422}:
                    blocker = _definitive_rejection_diagnostic(
                        write_resp.status, write_resp.body
                    )
                    missing = (
                        f"non_submission_proof:{request.operation_id}:{payload_sha256}",
                    )
                    if (
                        request.has_active_write_lease
                        and request.slot_key is not None
                        and request.generation is not None
                    ):
                        return self._hold_after_review_rejection(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            payload_sha256=payload_sha256,
                            status=write_resp.status,
                            blocker=blocker,
                        )
                    return self._finalize_hold(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker=blocker,
                        missing_evidence=missing,
                    )
                if _MENTION_EFFECT.fullmatch(request.operation_id) and (
                    not isinstance(write_resp.body, Mapping)
                    or not _mention_effect_matches(write_resp.body, current_intent)
                    or _classify_effect(
                        write_resp.body,
                        operation_id=request.operation_id,
                        payload_sha256=payload_sha256,
                        expected_head_sha=current_intent.pr_head_sha,
                        expected_app_id=request.expected_app_id,
                        expected_bot_login=request.expected_bot_login,
                        expected_bot_user_id=request.expected_bot_user_id,
                        review_writer=review_writer,
                        effect_kind=request.effect_kind,
                        intent=current_intent,
                    )
                    is not _EffectMatch.MATCHED
                ):
                    raise _AmbiguousWriteOutcomeError(
                        "reply response did not confirm the original intent"
                    )
                effect_id = verify_write_response_readback(
                    write_resp,
                    expected_operation_id=request.operation_id,
                    expected_payload_sha256=payload_sha256,
                )
            # Catch transient/dropped-reply errors before GitHubHTTPError because
            # GitHubHTTPTransientError subclasses GitHubHTTPError.
            except (
                _AmbiguousWriteOutcomeError,
                TimeoutError,
                ConnectionError,
                GitHubHTTPTransientError,
            ):
                outcome_known, landed, verified_id, gets = (
                    self._reconcile_effect_surface(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        expected_payload_sha256=payload_sha256,
                        scanned_reviews=review_records,
                        expected_head_sha=request.ownership_proof.pr_head_sha,
                        rescan_before_verify=True,
                        intent=current_intent,
                        review_writer=review_writer,
                    )
                )
                readback_gets += gets
                if not outcome_known or not landed or verified_id is None:
                    return self._finalize_hold(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="lost_write_outcome_unverified",
                        missing_evidence=(
                            f"effect_verification:{request.operation_id}:{payload_sha256}",
                        ),
                    )
                effect_id = verified_id
                reconciled_after_lost_write = True
            except GitHubHTTPError as http_err:
                if (
                    not isinstance(
                        http_err,
                        (
                            GitHubHTTPRateLimitError,
                            GitHubHTTPPermissionError,
                            GitHubHTTPTransientError,
                        ),
                    )
                    and http_err.http_status in {400, 404, 409, 410, 413, 422}
                    and request.has_active_write_lease
                    and request.slot_key is not None
                    and request.generation is not None
                ):
                    blocker = _definitive_rejection_diagnostic(
                        http_err.http_status, str(http_err)
                    )
                    return self._hold_after_review_rejection(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        payload_sha256=payload_sha256,
                        status=http_err.http_status,
                        blocker=blocker,
                    )
                raise

            try:
                receipt, receipt_gets, receipt_cid = self._persist_completion_receipt(
                    request=effective_request,
                    guard=guard,
                    prior_hint=prior_hint,
                    github_effect_id=effect_id,
                    payload_sha256=payload_sha256,
                    existing_receipts=receipts,
                    comment_ids_by_record_id=comment_ids_by_record_id,
                )
            except _AmbiguousReceiptOutcomeError:
                return self._finalize_hold(
                    request=request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker="ambiguous_receipt_outcome",
                    missing_evidence=(
                        f"receipt_verification:{request.operation_id}:{payload_sha256}",
                    ),
                )
            return RecoveryCompleted(
                operation_id=request.operation_id,
                pr_head_sha=request.ownership_proof.pr_head_sha,
                receipt=receipt,
                github_effect_id=effect_id,
                reconciled_from_existing_effect=reconciled_after_lost_write,
                used_pr_resident_result=model_calls_started == 0
                and not new_mention_result,
                readback_gets_emitted=readback_gets + receipt_gets,
                model_calls_started=model_calls_started,
                owner_comment_id=owner_cid,
                intent_comment_id=intent_cid,
                receipt_comment_id=receipt_cid,
                intent_record=current_intent,
                reconciled_after_lost_write=reconciled_after_lost_write,
                detail_comment_ids=detail_cids,
                detail_resolutions=detail_resolutions,
                operation_model_calls_total=delivery_calls,
                published_payloads=pr_result.findings_payload,
            )
        except _UnconfirmedLedgerRecord as exc:
            return self._finalize_hold(
                request=replace(request, emit_durable_hold_on_pr=False),
                guard=guard,
                prior_hint=prior_hint,
                blocker="v6_ledger_write_unconfirmed",
                missing_evidence=(str(exc),),
                model_calls_started=model_calls_started,
                operation_model_calls_total=None
                if op_calls_unknown
                else (op_calls_total or 0) + model_calls_started,
                operation_model_calls_unknown=op_calls_unknown,
            )
        except V6LedgerIntegrityError as integrity_err:
            if integrity_err.diagnostic != "corrupted_app_ledger_marker":
                raise
            return self._finalize_hold(
                request=replace(request, emit_durable_hold_on_pr=False),
                guard=guard,
                prior_hint=prior_hint,
                blocker="corrupted_app_ledger_marker",
                missing_evidence=(str(integrity_err),),
            )
        except _ThrottlePausedSignal as paused:
            if paused.accounting_attached:
                return paused.outcome
            paused_total: int | None
            if op_calls_unknown:
                paused_total = None
            elif op_calls_total is not None:
                paused_total = op_calls_total + model_calls_started
            elif model_calls_started > 0:
                paused_total = model_calls_started
            else:
                paused_total = None
            return replace(
                paused.outcome,
                model_calls_started=model_calls_started,
                operation_model_calls_total=paused_total,
                operation_model_calls_unknown=op_calls_unknown,
            )
