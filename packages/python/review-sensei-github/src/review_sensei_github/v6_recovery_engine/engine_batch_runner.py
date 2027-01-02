"""Part of the ReviewSensei v6 GitHub-governed recovery engine."""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import fields, replace
from datetime import datetime
from typing import Any

from review_sensei.bounded_evidence import (
    evidence_manifest,
    partition_evidence,
)
from review_sensei.budgets import (
    MAX_TOTAL_OUTPUT_BYTES,
    ReviewWorkBudgets,
)
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.errors import ReviewInputError, ReviewSenseiError
from review_sensei.models import ReviewResult
from review_sensei.outcomes import (
    DEFAULT_RESOURCE_BUDGET_TIMEOUT_MS,
    RESOURCE_BUDGET_MAX_PROVIDER_CALLS_CEILING,
    ResourceBudget,
)
from review_sensei.provider_usage import (
    ProviderUsageObservation,
    UsageCapture,
    capture_provider_usage,
    take_provider_usage,
)
from review_sensei.review_decision_receipt import canonical_decision_receipt

from ..errors import (
    GitHubHTTPRateLimitError,
    GitHubHTTPTransientError,
)
from ..v6_batch_checkpoint import (
    prepare_checkpoint,
    read_checkpoint,
    restore_batch_accounting,
)
from ..v6_batch_progress import BatchProgress, BatchWindow, new_batch_tracker
from ..v6_batch_usage import BatchAccounting, BatchUsage, unverified_accounting
from ..v6_credential_matrix import (
    GitHubEventKind,
)
from ..v6_deferred_decision import (
    DeferredCheckpointWriteError,
    DeferredDecisionPassOutcome,
    build_deferred_origin_record,
    deferred_decision_prefix,
    has_defer_eligible_candidates,
)
from ..v6_finding_history import (
    PriorFindingResolution,
)
from ..v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6FreshAnalysisError,
    V6PartialBatchError,
    batch_has_complete_analysis_coverage,
    finalize_v6_fresh_analysis_result,
    merge_and_admit_v6_batch_results,
    restore_v6_finding,
    scope_v6_batch_result_to_paths,
    verify_expected_hunks_reviewed,
)
from ..v6_pagination import (
    NoProgressGuard,
    PaginatedRecord,
)
from ..v6_provider_usage import adoption_digest
from ..v6_recovery_ledger import (
    INVENTORY_FAILURE,
    MAX_MARKER_ENCODED_BYTES,
    PREPLAN_FAILURE,
    PREPLAN_FAILURE_EVIDENCE,
    SERVICE_SETUP_EVIDENCE,
    SERVICE_SETUP_FAILURE,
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
    GitHubThrottleCheckpoint,
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    ReassessmentPartRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    V6LedgerIntegrityError,
    WriteIntentRecord,
    _record_from_mapping,
    _to_json_compatible,
    canonical_sha256,
    format_v6_record_comment,
    reconcile_immutable_records,
    record_to_dict,
)
from ..v6_remaining_review import (
    V6RetainedCoverageSummary,
    compute_plan_content_sha256,
    require_retained_coverage,
    verified_remaining_primary_batches,
)
from ..v6_throttle_resume import (
    within_workflow_window,
)
from ..v6_transport import evaluate_throttle_wait
from .batch_planning import (
    _evidence_binding_for_request,
    _partition_storage_id,
    _read_partitioned_batch_output,
    _reconstruct_partitioned_result,
    _reconstruct_split_batch_plan,
    _request_input_digest,
    _split_batch_plan_into_parts,
)
from .decision_plan_replay import DecisionPlanReplay, decision_plan_replay
from .effects_and_fencing import (
    _exact_ledger_marker_at,
)
from .engine_takeover import (
    _V6TakeoverBase,
)
from .ledger_window import (
    _CARRIED_FINDING_PREFIX,
    _POST_BATCH_CALLS,
    _POST_BATCH_PRIMARY_CALLS,
    _attempt_plan,
    _batch_output_has_complete_analysis_coverage,
    _carried_finding_intents,
    _CollectedLedger,
    _is_non_adopted_deferred_decision_op,
    _normalize_hold_blocker,
    _PriorBatchWindow,
    _redact_batch_result_secrets,
    _reserve_plan_conflict,
    _retain_prior_window,
    _sanitize_attempt_diagnostic,
)
from .models import (
    _ALLOWED_PREPLAN_DIAGNOSTIC_EVIDENCE,
    _INTERRUPTED_FETCH,
    _LOGGER,
    REVIEW_REMAINING_RERUN_COMMAND,
    MutationSanityBoundError,
    RecoveryHold,
    RecoveryPaused,
    RecoveryRequest,
    StaleWriterOwnershipError,
    _AmbiguousReceiptOutcomeError,
    _AmbiguousWriteOutcomeError,
    _facade,
    _ThrottlePausedSignal,
    write_v6_step_summary,
)


def _replay_preserves_batch_inputs(
    context: V6FreshAnalysisContext,
    before: Sequence[ReviewResult],
    after: Sequence[ReviewResult],
) -> bool:
    """Replay can update decisions, not substitute or reorder primary results."""
    if len(after) != len(before) or len(after) != len(context.planned_batches):
        return False
    for batch, source, replayed in zip(
        context.planned_batches, before, after, strict=True
    ):
        # Only the Decision receipt, its origin and resulting aggregate
        # status may change. In particular all primary coverage is immutable.
        if any(
            getattr(replayed, field.name) != getattr(source, field.name)
            for field in fields(ReviewResult)
            if field.name
            not in {"decision_pass", "decision_origin_provenance", "review_status"}
        ):
            return False
        # Legacy receipts have no head field. Their identity is bound by
        # the head-specific plan and the authenticated origin checkpoint.
        origin = replayed.decision_origin_provenance
        if (
            origin is not None
            and "originating_batch_id" in origin
            and origin["originating_batch_id"] != batch.batch_id
        ):
            return False
        old, new = source.decision_pass, replayed.decision_pass
        if old is None or new is None:
            if old is not new or source.review_status != replayed.review_status:
                return False
            continue
        if ("head_sha" in new and new["head_sha"] != context.head_sha) or any(
            new.get(key) != old.get(key)
            for key in ("input_sha256", "inventory_sha256", "policy_digest")
        ):
            return False
        # Legacy result-size fallback may drop optional diagnostics, never
        # add or change a coverage claim.
        for key in ("primary_complete", "candidate_inventory_changed"):
            if key in new and new[key] != old.get(key):
                return False
    return True


def _plan_matches_scope_bindings(
    plan: BatchPlanRecord | BatchPlanManifestRecord,
    *,
    pr_head_sha: str,
    base_sha: str | None = None,
    merge_base_sha: str | None = None,
    inventory_sha256: str | None = None,
    policy_digest: str | None = None,
    configuration_digest: str | None = None,
) -> bool:
    if plan.pr_head_sha != pr_head_sha:
        return False
    for field_name, expected in (
        ("base_sha", base_sha),
        ("merge_base_sha", merge_base_sha),
        ("inventory_sha256", inventory_sha256),
        ("policy_digest", policy_digest),
        ("configuration_digest", configuration_digest),
    ):
        if expected is not None and getattr(plan, field_name) != expected:
            return False
    return True


def _resolve_latest_plan_prior_mode(
    collected: _CollectedLedger,
    *,
    pr_head_sha: str,
    pull_request: int,
    base_sha: str | None = None,
    merge_base_sha: str | None = None,
    inventory_sha256: str | None = None,
    policy_digest: str | None = None,
    configuration_digest: str | None = None,
    allowed_operations: frozenset[str] | None = None,
) -> tuple[str, str | None]:
    """Return ``("prior" | "no_prior" | "ambiguous", latest_plan_record_id)``."""
    head_plans: list[BatchPlanRecord | BatchPlanManifestRecord] = [
        p
        for p in collected.batch_plans
        if (allowed_operations is None or p.operation_id in allowed_operations)
        and _plan_matches_scope_bindings(
            p,
            pr_head_sha=pr_head_sha,
            base_sha=base_sha,
            merge_base_sha=merge_base_sha,
            inventory_sha256=inventory_sha256,
            policy_digest=policy_digest,
            configuration_digest=configuration_digest,
        )
    ]
    head_plans.extend(
        m
        for m in collected.batch_plan_manifests
        if (allowed_operations is None or m.operation_id in allowed_operations)
        and _plan_matches_scope_bindings(
            m,
            pr_head_sha=pr_head_sha,
            base_sha=base_sha,
            merge_base_sha=merge_base_sha,
            inventory_sha256=inventory_sha256,
            policy_digest=policy_digest,
            configuration_digest=configuration_digest,
        )
    )
    if not head_plans:
        return "prior", None
    comment_ids = collected.comment_ids_by_record_id
    latest_plan = max(head_plans, key=lambda p: comment_ids.get(p.record_id, 0))
    resolved: BatchPlanRecord
    if isinstance(latest_plan, BatchPlanManifestRecord):
        try:
            resolved = _reconstruct_split_batch_plan(
                manifest_rec=latest_plan,
                plan_parts=collected.batch_plan_parts,
            )
        except ReviewInputError:
            return "ambiguous", latest_plan.record_id
    else:
        resolved = latest_plan
    if resolved.exclude_prior_findings is not None:
        return (
            "no_prior" if resolved.exclude_prior_findings else "prior",
            latest_plan.record_id,
        )
    if f":{pull_request}:rescan:" not in resolved.operation_id:
        return "prior", latest_plan.record_id
    return "ambiguous", latest_plan.record_id


def _plan_matches_prior_mode(
    plan: BatchPlanRecord | BatchPlanManifestRecord,
    *,
    pull_request: int,
    exclude_prior_findings: bool,
) -> bool:
    if plan.exclude_prior_findings is not None:
        return plan.exclude_prior_findings is exclude_prior_findings
    return (
        not exclude_prior_findings
        and f":{pull_request}:rescan:" not in plan.operation_id
    )


class _V6BatchRunnerMixin(_V6TakeoverBase):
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
        exclude_prior_findings: bool | None = None,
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
            exclude_prior_findings=exclude_prior_findings,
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

        init_calls, init_unknown, _ = _facade()._summarize_operation_provider_calls(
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

        has_complete_request_bindings = all(
            value is not None
            for value in (
                request.base_sha,
                request.merge_base_sha,
                request.inventory_sha256,
                request.policy_digest,
                request.configuration_digest,
            )
        )
        use_no_prior = False
        if request.review_remaining:
            prior_mode, latest_plan_id = _resolve_latest_plan_prior_mode(
                collected,
                pr_head_sha=request.ownership_proof.pr_head_sha,
                pull_request=request.pull_request,
                base_sha=request.base_sha,
                merge_base_sha=request.merge_base_sha,
                inventory_sha256=request.inventory_sha256,
                policy_digest=request.policy_digest,
                configuration_digest=request.configuration_digest,
            )
            if has_complete_request_bindings and (
                prior_mode == "ambiguous"
                or (
                    prior_mode == "no_prior"
                    and request.fresh_analysis_context_loader_no_prior is None
                )
            ):
                evidence_kind = (
                    "prior_findings_mode"
                    if prior_mode == "ambiguous"
                    else "prior_findings_loader_unavailable"
                )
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
                        request=replace(request, emit_durable_hold_on_pr=False),
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="v6_remaining_prior_mode_unverified",
                        missing_evidence=(f"{evidence_kind}:{latest_plan_id}",),
                        model_calls_started=0,
                        operation_model_calls_total=(
                            None if op_calls_unknown else known_op_calls
                        ),
                        operation_model_calls_unknown=op_calls_unknown,
                    ),
                )
            use_no_prior = (
                prior_mode == "no_prior"
                and request.fresh_analysis_context_loader_no_prior is not None
            )
        plan_excludes_prior_findings = bool(request.full_rescan or use_no_prior)
        context_loader = (
            request.fresh_analysis_context_loader_no_prior
            if use_no_prior
            else request.fresh_analysis_context_loader
        )
        assert context_loader is not None
        context: V6FreshAnalysisContext | None = None
        for _load_attempt in range(2):
            try:
                context = context_loader()
            except (
                GitHubHTTPRateLimitError,
                _ThrottlePausedSignal,
                StaleWriterOwnershipError,
            ):
                raise
            except V6FreshAnalysisError as exc:
                evidence = str(exc)
                reported_calls: int | None = calls_started_this_run
                if exc.diagnostic == SERVICE_SETUP_FAILURE:
                    reported_calls = exc.provider_calls
                    if reported_calls is None or known_op_calls is None:
                        op_calls_unknown = True
                    else:
                        known_op_calls += reported_calls
                    pause_accounting.update(
                        run_calls=reported_calls or 0,
                        op_calls_total=known_op_calls,
                        op_calls_unknown=op_calls_unknown,
                    )
                    # The setup witness is reserved for the exact pre-dispatch
                    # rejection. Keep uncertain or charged work on hold.
                    if (
                        evidence != SERVICE_SETUP_EVIDENCE
                        or reported_calls != 0
                        or op_calls_unknown
                        or known_op_calls != 0
                    ):
                        evidence = "unverified_service_setup"
                return (
                    request,
                    None,
                    reported_calls or 0,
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
                        missing_evidence=(evidence,),
                        model_calls_started=reported_calls,
                        operation_model_calls_total=(
                            None if op_calls_unknown else known_op_calls
                        ),
                        operation_model_calls_unknown=op_calls_unknown,
                    ),
                )
            except ReviewSenseiError as exc:
                raw_diag = getattr(exc, "diagnostic", None)
                raw_message = str(exc)
                safe_diag = (
                    raw_diag
                    if isinstance(raw_diag, str)
                    and (
                        raw_diag in _ALLOWED_PREPLAN_DIAGNOSTIC_EVIDENCE
                        or raw_diag
                        in {
                            INVENTORY_FAILURE,
                            SERVICE_SETUP_FAILURE,
                            PREPLAN_FAILURE,
                            "v6_github_response_status",
                            "v6_github_response_incomplete",
                            "v6_github_response_media_type",
                            "v6_github_response_encoding",
                            "v6_github_response_too_large",
                            "v6_transient_retries_exhausted",
                            "v6_pr_metadata_invalid",
                            "v6_pr_not_open",
                            "v6_pr_head_mismatch",
                            "v6_merge_base_ancestry_incomplete",
                            "v6_empty_pr_diff",
                            "v6_batch_partition_invalid",
                            "v6_primary_wire_plan_unfit",
                        }
                    )
                    else "unclassified_preplan_error"
                )
                _LOGGER.warning(
                    "pre-plan fresh analysis failed for %s: %s (classification=%s)",
                    request.operation_id,
                    type(exc).__name__,
                    safe_diag,
                )
                step_detail = f"Pre-plan failure classification: {safe_diag} ({type(exc).__name__})."
                if (
                    calls_started_this_run == 0
                    and known_op_calls == 0
                    and not op_calls_unknown
                ):
                    if (
                        raw_diag == INVENTORY_FAILURE
                        and _INTERRUPTED_FETCH.fullmatch(raw_message) is not None
                    ):
                        blocker = INVENTORY_FAILURE
                        missing_evidence: tuple[str, ...] = (raw_message,)
                    elif (
                        isinstance(raw_diag, str)
                        and raw_diag in _ALLOWED_PREPLAN_DIAGNOSTIC_EVIDENCE
                    ):
                        blocker = PREPLAN_FAILURE
                        missing_evidence = (PREPLAN_FAILURE_EVIDENCE, raw_diag)
                    else:
                        blocker = PREPLAN_FAILURE
                        missing_evidence = (PREPLAN_FAILURE_EVIDENCE,)
                else:
                    blocker = _normalize_hold_blocker(
                        raw_diag, default="v6_fresh_analysis_failed"
                    )
                    missing_evidence = (PREPLAN_FAILURE_EVIDENCE,)
                return (
                    request,
                    None,
                    calls_started_this_run,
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
                        blocker=blocker,
                        missing_evidence=missing_evidence,
                        model_calls_started=calls_started_this_run,
                        operation_model_calls_total=(
                            None if op_calls_unknown else known_op_calls
                        ),
                        operation_model_calls_unknown=op_calls_unknown,
                        step_summary_detail=step_detail,
                    ),
                )
            if not request.review_remaining:
                break
            probe_window = _PriorBatchWindow(context.max_provider_calls, 0)
            _retain_prior_window(
                collected,
                context,
                request.operation_id,
                probe_window,
                review_remaining=True,
            )
            verified_mode, verified_plan_id = _resolve_latest_plan_prior_mode(
                collected,
                pr_head_sha=request.ownership_proof.pr_head_sha,
                pull_request=request.pull_request,
                base_sha=context.base_sha,
                merge_base_sha=context.merge_base_sha,
                inventory_sha256=context.inventory_sha256,
                policy_digest=context.policy_digest,
                configuration_digest=context.configuration_digest,
                allowed_operations=probe_window.remaining_operations,
            )
            if verified_mode == "ambiguous" or (
                verified_mode == "no_prior"
                and request.fresh_analysis_context_loader_no_prior is None
            ):
                evidence_kind = (
                    "prior_findings_mode"
                    if verified_mode == "ambiguous"
                    else "prior_findings_loader_unavailable"
                )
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
                        request=replace(request, emit_durable_hold_on_pr=False),
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="v6_remaining_prior_mode_unverified",
                        missing_evidence=(f"{evidence_kind}:{verified_plan_id}",),
                        model_calls_started=0,
                        operation_model_calls_total=(
                            None if op_calls_unknown else known_op_calls
                        ),
                        operation_model_calls_unknown=op_calls_unknown,
                    ),
                )
            verified_no_prior = verified_mode == "no_prior"
            if verified_no_prior == use_no_prior:
                break
            if _load_attempt == 1:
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
                        request=replace(request, emit_durable_hold_on_pr=False),
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="v6_remaining_prior_mode_unverified",
                        missing_evidence=(
                            f"prior_findings_mode_mismatch:{verified_plan_id}",
                        ),
                        model_calls_started=0,
                        operation_model_calls_total=(
                            None if op_calls_unknown else known_op_calls
                        ),
                        operation_model_calls_unknown=op_calls_unknown,
                    ),
                )
            use_no_prior = verified_no_prior
            plan_excludes_prior_findings = bool(request.full_rescan or use_no_prior)
            context_loader = (
                request.fresh_analysis_context_loader_no_prior
                if use_no_prior
                else request.fresh_analysis_context_loader
            )
            assert context_loader is not None
        assert context is not None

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

        context, conflicting_plan_id = _facade()._checkpoint_context(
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

        historical_replay: DecisionPlanReplay | None = None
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
            retained_unresolved: list[UnresolvedResultRecord] = list(unresolved_results)
            seen_unresolved_keys = {
                (u.operation_id, u.payload_sha256) for u in retained_unresolved
            }
            receipted_result_keys = {
                (r.operation_id, r.payload_sha256) for r in collected.receipts
            }
            for manifest_rec in result_manifests:
                key = (manifest_rec.operation_id, manifest_rec.payload_sha256)
                if (
                    manifest_rec.pr_head_sha != context.head_sha
                    or key not in receipted_result_keys
                    or key in seen_unresolved_keys
                ):
                    continue
                try:
                    reconstructed = _reconstruct_partitioned_result(
                        request=scoped_request,
                        manifest_rec=manifest_rec,
                        result_parts=result_parts,
                        comment_ids_by_record_id=comment_ids_by_record_id,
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
                            request=scoped_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker=(
                                exc.diagnostic
                                or "corrupted_pr_unresolved_result_digest"
                            ),
                            missing_evidence=(manifest_rec.record_id,),
                            model_calls_started=0,
                            operation_model_calls_total=(
                                None if op_calls_unknown else known_op_calls
                            ),
                            operation_model_calls_unknown=op_calls_unknown,
                        ),
                    )
                retained_unresolved.append(reconstructed)
                seen_unresolved_keys.add(key)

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
                        if (
                            prior_window.remaining_operations is None
                            or p.operation_id in prior_window.remaining_operations
                        )
                        and _plan_matches_prior_mode(
                            p,
                            pull_request=scoped_request.pull_request,
                            exclude_prior_findings=plan_excludes_prior_findings,
                        )
                    ),
                    batch_plan_parts=collected.batch_plan_parts,
                    batch_plan_manifests=tuple(
                        m
                        for m in collected.batch_plan_manifests
                        if (
                            prior_window.remaining_operations is None
                            or m.operation_id in prior_window.remaining_operations
                        )
                        and _plan_matches_prior_mode(
                            m,
                            pull_request=scoped_request.pull_request,
                            exclude_prior_findings=plan_excludes_prior_findings,
                        )
                    ),
                    batch_outputs=collected.batch_outputs,
                    completion_receipts=collected.receipts,
                    intents=collected.intents,
                    unresolved_results=tuple(retained_unresolved),
                )
            except ReviewInputError as exc:
                if exc.diagnostic == "v6_remaining_requires_retained_coverage":
                    historical_replay = decision_plan_replay(
                        context=context,
                        ledger=collected,
                        unresolved_results=retained_unresolved,
                        disposed_instances=scoped_request.remaining_disposed_instances,
                        allowed_operations=prior_window.remaining_operations,
                        current_operation=scoped_request.operation_id,
                        request=scoped_request,
                    )
                if historical_replay is None:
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
                                exc.diagnostic
                                or "v6_remaining_requires_retained_coverage"
                            ),
                            missing_evidence=("retained_batch_coverage",),
                            model_calls_started=0,
                            operation_model_calls_total=(
                                None if op_calls_unknown else known_op_calls
                            ),
                            operation_model_calls_unknown=op_calls_unknown,
                        ),
                    )
                context = historical_replay.context
                retained_coverage = historical_replay.coverage
                expected_plan_content_sha = historical_replay.plan_content_sha
                # The separate verified event gets at most the original base;
                # the completed source's allowance and reserve are not reopened.
                prior_window.base_calls = min(
                    prior_window.base_calls, historical_replay.original_call_limit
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
                exclude_prior_findings=plan_excludes_prior_findings,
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

            if historical_replay is not None and set(outputs_by_id) != set(
                planned_by_id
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
                        blocker="v6_remaining_requires_retained_coverage",
                        missing_evidence=("retained_batch_coverage",),
                        model_calls_started=0,
                        operation_model_calls_total=known_op_calls,
                        operation_model_calls_unknown=op_calls_unknown,
                    ),
                )

            known_op_calls, op_calls_unknown, used_provider_calls = (
                _facade()._summarize_operation_provider_calls(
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
                            if (allowed is None or p.operation_id in allowed)
                            and _plan_matches_prior_mode(
                                p,
                                pull_request=scoped_request.pull_request,
                                exclude_prior_findings=plan_excludes_prior_findings,
                            )
                        ),
                    ),
                    batch_plan_manifests=tuple(
                        m
                        for m in collected.batch_plan_manifests
                        if (allowed is None or m.operation_id in allowed)
                        and _plan_matches_prior_mode(
                            m,
                            pull_request=scoped_request.pull_request,
                            exclude_prior_findings=plan_excludes_prior_findings,
                        )
                    ),
                    batch_plan_parts=collected.batch_plan_parts,
                    batch_outputs=tuple(outputs_by_id.values()),
                    intents=collected.intents,
                    completion_receipts=collected.receipts,
                )

            def coverage_action(
                scope: Sequence[str], diagnostic: str, *, remaining: tuple[str, ...]
            ) -> str:
                from ..v6_exception_escalation import render_coverage_escalation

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
                batch_usage: UsageCapture | None = None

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
                            usage_rows=batch_usage.snapshot()
                            if batch_usage is not None
                            else (),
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
                    with capture_provider_usage() as batch_usage:
                        batch_res, batch_calls = _facade().execute_v6_batch(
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
                                    RESOURCE_BUDGET_MAX_PROVIDER_CALLS_CEILING,
                                    scope_calls,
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
                    _facade().serialize_v6_finding(c) for c in batch_res.comments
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
                        usage_rows=batch_usage.snapshot()
                        if batch_usage is not None
                        else (),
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
                        batch_res.decision_pass,
                        batch_res.decision_origin_provenance,
                        allow_budget_or_deadline=scoped_request.review_remaining,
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
                    usage_rows = (
                        take_provider_usage()
                        if part_rec.part_payload.get("kind") == "outcome"
                        else ()
                    )
                    adoption = None
                    settings = getattr(context.service, "decision_configuration", None)
                    if (
                        usage_rows
                        and scoped_request.review_remaining
                        and part_rec.operation_id == scoped_request.operation_id
                    ):
                        batch_id = part_rec.part_payload.get("originating_batch_id")
                        origin = (
                            outputs_by_id.get(batch_id)
                            if isinstance(batch_id, str)
                            else None
                        )
                        if (
                            origin is not None
                            and origin.operation_id != part_rec.operation_id
                            and verified_output_plans.get(origin.operation_id)
                            == origin.plan_sha256
                        ):
                            adoption = adoption_digest(part_rec, origin)
                    pcid = self._post_ledger_marker_with_rescan(
                        request=scoped_request,
                        guard=guard,
                        prior_hint=prior_hint,
                        record=part_rec,
                        effect_kind_label="deferred_decision_part",
                        usage_rows=usage_rows,
                        usage_adoption=adoption,
                        usage_decision_policy=settings.digest()
                        if usage_rows and isinstance(settings, DecisionConfiguration)
                        else None,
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

            def _prior_op_chronology_key(op_id: str) -> tuple[int, int, int, str]:
                gens = [
                    o.generation
                    for o in collected.owners
                    if o.operation_id == op_id and o.pr_head_sha == context.head_sha
                ]
                min_gen = min(gens) if gens else 0
                op_record_ids: list[str] = [
                    *(
                        o.record_id
                        for o in collected.owners
                        if o.operation_id == op_id and o.pr_head_sha == context.head_sha
                    ),
                    *(
                        p.record_id
                        for p in collected.batch_plans
                        if p.operation_id == op_id and p.pr_head_sha == context.head_sha
                    ),
                    *(
                        m.record_id
                        for m in collected.batch_plan_manifests
                        if m.operation_id == op_id and m.pr_head_sha == context.head_sha
                    ),
                    *(
                        out.record_id
                        for out in outputs_by_id.values()
                        if out.operation_id == op_id
                    ),
                    *(
                        dp.record_id
                        for dp in collected.assessment_parts
                        if dp.operation_id == op_id
                        and dp.pr_head_sha == context.head_sha
                    ),
                ]
                cids = [
                    comment_ids_by_record_id[rid]
                    for rid in op_record_ids
                    if rid in comment_ids_by_record_id
                ]
                return (0 if cids else 1, min_gen, min(cids) if cids else 0, op_id)

            adopted_output_ops = {out.operation_id for out in outputs_by_id.values()}
            adopted_output_record_ids = {
                out.record_id for out in outputs_by_id.values()
            }
            authenticated_output_record_ids = (
                collected._same_head_authenticated_output_record_ids(context.head_sha)
            )
            deferred_part_ops = {
                dpart.operation_id
                for dpart in collected.assessment_parts
                if dpart.record_id.startswith("deferred-decision:")
                and dpart.pr_head_sha == context.head_sha
                and dpart.operation_id != scoped_request.operation_id
            }
            prior_source_op_candidates = (
                adopted_output_ops - {scoped_request.operation_id}
            ) | {
                op_id
                for op_id in deferred_part_ops
                if not _is_non_adopted_deferred_decision_op(
                    operation_id=op_id,
                    pr_head_sha=context.head_sha,
                    assessment_parts=collected.assessment_parts,
                    adopted_output_ops=adopted_output_ops,
                    adopted_output_record_ids=adopted_output_record_ids,
                    authenticated_output_record_ids=authenticated_output_record_ids,
                )
            }
            prior_source_ops = sorted(
                prior_source_op_candidates, key=_prior_op_chronology_key
            )
            # The per-operation plan digest includes operation ID and budget.
            # Authenticate the complete snapshot and partition before treating
            # distinct plan records as the same evidence inventory on replay.
            verified_output_plans = {
                scoped_request.operation_id: plan_sha256_for_deferred
            }
            if scoped_request.review_remaining and prior_source_ops:
                for prior_op in prior_source_ops:
                    info = collected.verified_plan_and_prompts(
                        operation_id=prior_op, pr_head_sha=context.head_sha
                    )
                    if info is not None:
                        prior_plan, prior_sha, _ = info
                        prior_content = compute_plan_content_sha256(
                            base_sha=prior_plan.base_sha,
                            merge_base_sha=prior_plan.merge_base_sha,
                            pr_head_sha=prior_plan.pr_head_sha,
                            inventory_sha256=prior_plan.inventory_sha256,
                            policy_digest=prior_plan.policy_digest,
                            configuration_digest=prior_plan.configuration_digest,
                            batches=prior_plan.batches,
                            non_text_changes=prior_plan.non_text_changes,
                        )
                        if prior_content == expected_plan_content_sha and all(
                            out.plan_sha256 == prior_sha
                            for out in outputs_by_id.values()
                            if out.operation_id == prior_op
                        ):
                            verified_output_plans[prior_op] = prior_sha
                            continue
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
                            missing_evidence=(
                                f"batch_plan:{prior_op}:{context.head_sha[:12]}",
                            ),
                            model_calls_started=calls_started_this_run,
                            operation_model_calls_total=(
                                None if op_calls_unknown else known_op_calls
                            ),
                            operation_model_calls_unknown=op_calls_unknown,
                        ),
                    )
                for prior_op in prior_source_ops:
                    prior_prefix = deferred_decision_prefix(prior_op)
                    prior_parts: list[ReassessmentPartRecord] = []
                    for dpart in collected.assessment_parts:
                        if not dpart.record_id.startswith(prior_prefix):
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
                        prior_parts.append(dpart)
                    if prior_parts:
                        replayed_prior = _facade().replay_prior_deferred_checkpoints(
                            context=context,
                            plan_sha256=verified_output_plans[prior_op],
                            verified_output_plans=verified_output_plans,
                            operation_id=prior_op,
                            batch_results=ordered_batch_results,
                            outputs_by_id=outputs_by_id,
                            existing_parts=prior_parts,
                            now_fn=self.now_fn,
                            allow_resumed_budget_or_deadline=True,
                        )
                        if (
                            replayed_prior.hold_blocker is None
                            and not _replay_preserves_batch_inputs(
                                context,
                                ordered_batch_results,
                                replayed_prior.batch_results,
                            )
                        ):
                            replayed_prior = replace(
                                replayed_prior,
                                hold_blocker="v6_deferred_decision_checkpoint_unverified",
                                hold_missing_evidence=(prior_parts[0].record_id,),
                                hold_calls_unknown=True,
                            )
                        if replayed_prior.hold_blocker is not None:
                            if replayed_prior.hold_calls_unknown:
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
                                    blocker=replayed_prior.hold_blocker,
                                    missing_evidence=replayed_prior.hold_missing_evidence,
                                    model_calls_started=calls_started_this_run,
                                    operation_model_calls_total=(
                                        None if op_calls_unknown else known_op_calls
                                    ),
                                    operation_model_calls_unknown=op_calls_unknown,
                                ),
                            )
                        ordered_batch_results = list(replayed_prior.batch_results)

            with capture_provider_usage("decision"):
                deferred_outcome: DeferredDecisionPassOutcome = (
                    _facade().run_deferred_decision_pass(
                        context=context,
                        plan_sha256=plan_sha256_for_deferred,
                        verified_output_plans=verified_output_plans,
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
                        reset_window_allowance=bool(
                            scoped_request.review_remaining and prior_source_ops
                        ),
                    )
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
        carried_usage: tuple[ProviderUsageObservation, ...] = ()
        verify_calls = 0
        verify_primary_calls = 0
        can_associate_at_primary_limit = (
            primary_only
            and bool(merged_result.comments)
            and getattr(context.service, "decision_provider", None) is not None
        )
        # Deferred Decision above checks its own allowance. The recovered scope
        # authorizes no additional carried-thread verification here.
        if (
            historical_replay is None
            and not accounting_unverified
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
            with capture_provider_usage("carried-verification") as verify_usage:
                assessments, verify_calls = (
                    _facade().verify_context_carried_forward_fixes(
                        context,
                        merged_result=merged_result,
                        batch_results=ordered_batch_results,
                        remaining_provider_calls=remaining_verify_calls,
                        timeout_seconds=verify_timeout_seconds,
                        tracker=verification_tracker,
                        total_output_limit=total_output_limit,
                    )
                )
            carried_usage = verify_usage.snapshot()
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
        if scoped_request.post_analysis_transform is not None:
            try:
                merged_result = scoped_request.post_analysis_transform(merged_result)
            except GitHubHTTPRateLimitError as exc:
                # Do not repeat the read or the paid analysis. The enclosing
                # pause handler attaches the run and operation call counts.
                wait = evaluate_throttle_wait(
                    exc,
                    max_in_job_sleep_seconds=0,
                    remaining_job_seconds=0,
                    now_epoch=self.now_fn(),
                )
                raise _ThrottlePausedSignal(
                    RecoveryPaused(
                        operation_id=scoped_request.operation_id,
                        resume_after_epoch=wait.resume_after_epoch,
                        checkpoint_state=guard.to_advisory_hint(),
                        reason=wait.reason,
                        throttled_credential=exc.credential_kind,
                    )
                ) from exc
            except (ReviewSenseiError, OSError) as exc:
                # Late inventory and check reads can fail after paid analysis.
                # Keep the original blocker and the current run's exact spend.
                raise V6FreshAnalysisError(
                    getattr(exc, "diagnostic", None)
                    or "v6_delivery_integrity_inputs_unverified",
                    "Delivery evidence could not be verified after analysis",
                    provider_calls=calls_started_this_run,
                ) from exc
        has_di_blockers = scoped_request.post_analysis_transform is not None and any(
            c.category == "delivery_integrity" and c.blocks_approval
            for c in merged_result.comments
        )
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
        if scoped_request.delivery_integrity_digest is not None:
            if scoped_request.post_analysis_transform is None or len(raw_findings) != 1:
                raise ReviewInputError(
                    "Missing delivery assessment or ambiguous review envelope",
                    diagnostic="v6_delivery_integrity_inputs_missing",
                )
            # Bind the external observations to the checksummed review payload,
            # independent of any summary text produced by the model.
            raw_findings = (
                {
                    **raw_findings[0],
                    "delivery_integrity_inputs_sha256": scoped_request.delivery_integrity_digest(),
                },
            )
        if has_di_blockers and not any(
            isinstance(item, Mapping)
            and item.get("category") == "delivery_integrity"
            and bool(item.get("effective_blocking", item.get("blocking")))
            for env in raw_findings
            if isinstance(env, Mapping)
            for item in (env.get("findings") or ())
        ):
            raise ReviewInputError(
                "delivery integrity blocking findings dropped during finalization",
                diagnostic="v6_delivery_integrity_findings_dropped",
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
        from .result_persistence_rebuild import result_persistence_witness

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
                usage_rows=carried_usage,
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
                        result_persistence_witness(
                            scoped_request, findings_tuple, raw_digests
                        ),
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
