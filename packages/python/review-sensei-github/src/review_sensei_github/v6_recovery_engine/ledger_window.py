"""Part of the ReviewSensei v6 GitHub-governed recovery engine."""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewResult
from review_sensei.outcomes import (
    RESOURCE_BUDGET_MAX_PROVIDER_CALLS_CEILING,
)

from ..v6_batch_usage import BatchAccounting
from ..v6_deferred_decision import (
    deferred_decision_call_summary,
    deferred_decision_prefix,
)
from ..v6_fresh_analysis import (
    V6_FINDING_CLASSIFICATION,
    V6FreshAnalysisContext,
    V6PlannedBatch,
)
from ..v6_pagination import (
    PaginatedRecord,
)
from ..v6_reassessment_parts import PartJournal
from ..v6_reassessment_progress import is_zero_call_deferral
from ..v6_recovery_ledger import (
    _RESCAN_ONLY_ANALYSIS_HOLD_REASONS,
    RESUMABLE_ANALYSIS_HOLD_REASON_CODES,
    AdvisoryProgressHint,
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanManifestRecord,
    BatchPlanPartRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    DurableHoldRecord,
    MaintainerStateRecord,
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    ReassessmentPartRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    V6LedgerRecord,
    WriteIntentRecord,
    batch_output_has_complete_analysis_coverage,
    canonical_sha256,
    record_to_dict,
    redact_secrets,
)
from ..v6_remaining_review import (
    compute_plan_content_sha256,
    reconstruct_split_batch_plan,
)
from .models import (
    _ACCOUNTED_UNVERIFIED_BATCH_HOLD_REASONS,
    _ANALYSIS_STOP_HOLD_REASON_CODES,
    _DEFERRED_DECISION_HOLD_REASON_CODES,
    _MENTION_EFFECT,
    _NON_ANALYSIS_HOLD_BLOCKERS,
    _RESCAN_OWNER_OPERATION_RE,
    ZERO_CALL_MENTION_HOLD_REASON_CODES,
    RecoveryRequest,
    _facade,
    _NativeReviewWriter,
    _owner_matches_prior_analysis_hold_operation,
)


def _plan_content_sha256(plan: BatchPlanRecord) -> str:
    """Return canonical plan content digest for a verified batch plan."""

    return compute_plan_content_sha256(
        base_sha=plan.base_sha,
        merge_base_sha=plan.merge_base_sha,
        pr_head_sha=plan.pr_head_sha,
        inventory_sha256=plan.inventory_sha256,
        policy_digest=plan.policy_digest,
        configuration_digest=plan.configuration_digest,
        batches=plan.batches,
        non_text_changes=plan.non_text_changes,
    )


def _is_non_adopted_deferred_decision_op(
    *,
    operation_id: str,
    pr_head_sha: str,
    assessment_parts: Sequence[ReassessmentPartRecord],
    adopted_output_ops: Collection[str],
    adopted_output_record_ids: Collection[str],
    authenticated_output_record_ids: Collection[str],
) -> bool:
    """Return True when ``operation_id`` has deferred parts bound only to non-adopted outputs."""

    if operation_id in adopted_output_ops:
        return False
    op_parts = [
        part
        for part in assessment_parts
        if part.operation_id == operation_id
        and part.pr_head_sha == pr_head_sha
        and part.record_id.startswith("deferred-decision:")
    ]
    if not op_parts:
        return False
    prefix = deferred_decision_prefix(operation_id)
    if any(not part.record_id.startswith(prefix) for part in op_parts):
        return False
    non_adopted_output_ids = set(authenticated_output_record_ids) - set(
        adopted_output_record_ids
    )
    non_adopted_intent_ids = {
        part.record_id
        for part in op_parts
        if part.part_payload.get("kind") == "intent"
        and isinstance(part.part_payload.get("originating_output_record_id"), str)
        and part.part_payload["originating_output_record_id"] in non_adopted_output_ids
    }
    for part in op_parts:
        payload = part.part_payload
        kind = payload.get("kind")
        if kind in {"origin", "window", "intent"}:
            orig_id = payload.get("originating_output_record_id")
            if not isinstance(orig_id, str) or orig_id not in non_adopted_output_ids:
                return False
        elif kind == "outcome":
            intent_id = payload.get("intent_record_id")
            if (
                not isinstance(intent_id, str)
                or intent_id not in non_adopted_intent_ids
            ):
                return False
        else:
            return False
    return True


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
    maintainer_states: tuple[MaintainerStateRecord, ...] = ()
    malformed_app_markers: tuple[tuple[int | None, str], ...] = ()
    usage_comments: tuple[tuple[int | None, str], ...] = ()
    usage_comment_ids_by_digest: Mapping[str, int] = field(default_factory=dict)
    issue_comment_count: int = 0

    def verified_plan_and_prompts(
        self,
        *,
        operation_id: str,
        pr_head_sha: str,
        before_comment_id: int | None = None,
        comment_position: Callable[[V6LedgerRecord], int] | None = None,
    ) -> tuple[BatchPlanRecord, str, dict[str, str]] | None:
        """Return the unique verified batch plan, digest, and prompt digests or ``None``."""

        def recorded_before(
            record: BatchPlanRecord | BatchPlanPartRecord | BatchPlanManifestRecord,
        ) -> bool:
            if before_comment_id is None:
                return True
            position = (
                comment_position(record)
                if comment_position is not None
                else self.comment_ids_by_record_id.get(record.record_id, 0)
            )
            return 0 < position < before_comment_id

        plans = [
            p
            for p in self.batch_plans
            if p.operation_id == operation_id
            and p.pr_head_sha == pr_head_sha
            and recorded_before(p)
        ]
        plan_parts = (
            self.batch_plan_parts
            if before_comment_id is None
            else tuple(p for p in self.batch_plan_parts if recorded_before(p))
        )
        for manifest in self.batch_plan_manifests:
            if (
                manifest.operation_id == operation_id
                and manifest.pr_head_sha == pr_head_sha
                and recorded_before(manifest)
            ):
                try:
                    plans.append(
                        reconstruct_split_batch_plan(
                            manifest_rec=manifest, plan_parts=plan_parts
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

    def _same_head_authenticated_output_record_ids(self, pr_head_sha: str) -> set[str]:
        """Return record IDs of ``BatchOutputRecord``s bound to plans on ``pr_head_sha``."""

        same_head_ops = {
            p.operation_id for p in self.batch_plans if p.pr_head_sha == pr_head_sha
        } | {
            m.operation_id
            for m in self.batch_plan_manifests
            if m.pr_head_sha == pr_head_sha
        }
        return {
            out.record_id
            for out in self.batch_outputs
            if out.operation_id in same_head_ops
        }

    def _deferred_hold_adopted_outputs(
        self,
        hold: DurableHoldRecord,
        *,
        slot_key: str | None,
        plan: BatchPlanRecord,
        plan_sha: str,
        dispatched: Mapping[tuple[str, int], BatchDispatchRecord],
        require_matching_plan_content: bool,
    ) -> dict[str, BatchOutputRecord] | None:
        """Verify full primary coverage for a deferred-decision hold and return adopted outputs."""

        expected_hunks = {
            b["batch_id"]: frozenset(b["primary_hunk_ids"]) for b in plan.batches
        }
        if not expected_hunks:
            return None
        def_charges: tuple[BatchOutputRecord | BatchAttemptRecord, ...] = (
            *self.batch_outputs,
            *self.batch_attempts,
        )
        outcomes_by_key: dict[
            tuple[str, int], BatchOutputRecord | BatchAttemptRecord
        ] = {}
        for charge in def_charges:
            if (
                charge.operation_id != hold.operation_id
                or charge.plan_sha256 != plan_sha
            ):
                continue
            key = (charge.batch_id, charge.attempt)
            if key in outcomes_by_key and outcomes_by_key[key] != charge:
                return None
            outcomes_by_key[key] = charge
        last_dispatch: dict[str, int] = {}
        adopted_by_batch: dict[str, BatchOutputRecord] = {}
        adopted_order: dict[str, tuple[int, int]] = {}
        for key in dispatched:
            outcome = outcomes_by_key.get(key)
            if outcome is None or outcome.batch_id not in expected_hunks:
                return None
            if isinstance(outcome, BatchOutputRecord):
                if frozenset(outcome.hunk_ids_reviewed) != expected_hunks[
                    outcome.batch_id
                ] or not _batch_output_has_complete_analysis_coverage(outcome):
                    return None
                if outcome.attempt >= last_dispatch.get(outcome.batch_id, 0):
                    adopted_by_batch[outcome.batch_id] = outcome
            elif not outcome.confirmed_analysis_stop:
                return None
            last_dispatch[outcome.batch_id] = max(
                outcome.attempt, last_dispatch.get(outcome.batch_id, 0)
            )
        # A confirmed stop accounts for a paid retry, not primary coverage.
        # Only batches not dispatched here can use a retained output instead.
        if any(
            not isinstance(outcomes_by_key[key], BatchOutputRecord)
            for key in last_dispatch.items()
        ):
            return None
        retained = expected_hunks.keys() - last_dispatch.keys()
        if retained:
            allowed_ops = {hold.operation_id} | {
                o.operation_id
                for o in self.owners
                if o.slot_key == slot_key
                and o.generation <= hold.generation
                and o.pr_head_sha == hold.pr_head_sha
            }
            allowed_plan_shas: dict[str, str] | None = None
            if require_matching_plan_content:
                hold_plan_content = _plan_content_sha256(plan)
                allowed_plan_shas = {}
                for op_id in allowed_ops:
                    op_info = self.verified_plan_and_prompts(
                        operation_id=op_id, pr_head_sha=hold.pr_head_sha
                    )
                    if (
                        op_info is not None
                        and _plan_content_sha256(op_info[0]) == hold_plan_content
                    ):
                        allowed_plan_shas[op_id] = op_info[1]
            for idx, out in enumerate(self.batch_outputs):
                if out.batch_id not in retained or out.operation_id not in allowed_ops:
                    continue
                if allowed_plan_shas is not None:
                    if out.plan_sha256 != allowed_plan_shas.get(out.operation_id):
                        continue
                elif (
                    out.operation_id == hold.operation_id
                    and out.plan_sha256 != plan_sha
                ):
                    continue
                if frozenset(out.hunk_ids_reviewed) != expected_hunks[
                    out.batch_id
                ] or not _batch_output_has_complete_analysis_coverage(out):
                    continue
                order = (self.comment_ids_by_record_id.get(out.record_id, 0), idx)
                if (
                    out.batch_id not in adopted_by_batch
                    or order >= adopted_order[out.batch_id]
                ):
                    adopted_by_batch[out.batch_id] = out
                    adopted_order[out.batch_id] = order
            if retained - adopted_by_batch.keys():
                return None
        _, deferred_unknown, _ = deferred_decision_call_summary(
            self.assessment_parts, hold.operation_id
        )
        if deferred_unknown:
            return None
        return adopted_by_batch

    def _receipted_zero_call_successor_gap(
        self,
        hold: DurableHoldRecord,
        successors: tuple[OwnerMarkerRecord, ...],
        *,
        native_reviews: Sequence[PaginatedRecord],
        expected_app_id: int | None,
        expected_bot_login: str | None,
        expected_bot_user_id: int | None,
    ) -> bool:
        """Prove one internal ownerless generation was followed by a native review."""

        if expected_app_id is None:
            return False

        ordered = sorted(successors, key=lambda owner: owner.generation)
        previous = hold.generation
        gaps: list[tuple[int, OwnerMarkerRecord]] = []
        for owner in ordered:
            distance = owner.generation - previous
            if distance == 2:
                gaps.append((previous + 1, owner))
            elif distance != 1:
                return False
            previous = owner.generation
        if len(gaps) != 1:
            return False

        missing_generation, reentry = gaps[0]
        if (
            any(
                intent.generation == missing_generation
                or intent.writer_epoch == missing_generation
                for intent in self.intents
            )
            or any(
                receipt.writer_epoch == missing_generation for receipt in self.receipts
            )
            or any(
                proof.generation == missing_generation for proof in self.non_submissions
            )
            or any(item.generation == missing_generation for item in self.holds)
            or any(
                item.generation == missing_generation for item in self.batch_dispatches
            )
        ):
            return False

        from .effects_and_fencing import _match_native_effects_for_intent

        owner_id = self.comment_ids_by_record_id.get(reentry.record_id, 0)
        for intent in self.intents:
            intent_id = self.comment_ids_by_record_id.get(intent.record_id, 0)
            if not (
                intent.operation_id == reentry.operation_id
                and intent.generation == reentry.generation
                and intent.writer_epoch == reentry.lease_epoch
                and intent.pr_head_sha == reentry.pr_head_sha
                and intent.effect_kind == "pr_review_publish"
                and 0 < owner_id < intent_id
            ):
                continue
            # The installed v6 caller does not configure a bot user ID or login.
            # Bind both to the immutable GitHub actor on this exact App-authored
            # write intent, as verified while collecting the ledger. A configured
            # identity must still agree with that actor.
            review_writer = self.review_writers.get(intent)
            if (
                review_writer is None
                or review_writer.app_id != expected_app_id
                or (
                    expected_bot_login is not None
                    and review_writer.login != expected_bot_login
                )
                or (
                    expected_bot_user_id is not None
                    and review_writer.user_id != expected_bot_user_id
                )
            ):
                continue
            matched_ids, contradictory = _match_native_effects_for_intent(
                intent,
                expected_app_id=expected_app_id,
                expected_bot_login=review_writer.login,
                expected_bot_user_id=review_writer.user_id,
                review_writer=review_writer,
                reviews=native_reviews,
                issue_comments=(),
                review_comments=(),
                check_runs=(),
                review_threads=(),
            )
            if contradictory or len(matched_ids) != 1:
                continue
            if any(
                receipt.operation_id == intent.operation_id
                and receipt.writer_epoch == intent.writer_epoch
                and receipt.payload_sha256 == intent.payload_sha256
                and receipt.github_effect_id == matched_ids[0]
                and intent_id < self.comment_ids_by_record_id.get(receipt.record_id, 0)
                for receipt in self.receipts
            ):
                return True
        return False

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
        native_reviews: Sequence[PaginatedRecord] = (),
        expected_app_id: int | None = None,
        expected_bot_login: str | None = None,
        expected_bot_user_id: int | None = None,
    ) -> bool:
        """Scope an old analysis stop to its own plan and bound native proof.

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
        same_head_resumable = allow_same_head_review_remaining and (
            hold.reason_code in RESUMABLE_ANALYSIS_HOLD_REASON_CODES
            or hold.reason_code == "v6_deferred_decision_checkpoint_unverified"
        )
        superseded_by_same_head_rescan = hold.pr_head_sha == head_sha and any(
            owner.slot_key == slot_key
            and hold.generation < owner.generation <= generation
            and owner.pr_head_sha == hold.pr_head_sha
            and _RESCAN_OWNER_OPERATION_RE.fullmatch(owner.operation_id) is not None
            and owner.operation_id not in {hold.operation_id, operation_id}
            for owner in self.owners
        )
        # Every generation through the latest successor normally has one owner.
        # A single internal ownerless generation can also be passed when the
        # immediately following owner has an ordered, receipted native review.
        # That later write proves re-entry; the old zero-call mention still has
        # no analysis or native effect of its own. Other gap evidence stays held.
        successor_owners = tuple(
            owner
            for owner in self.owners
            if hold.generation < owner.generation <= generation
        )
        latest_successor_generation = max(
            (owner.generation for owner in successor_owners),
            default=hold.generation,
        )
        successor_generations = {owner.generation for owner in successor_owners}
        continuous_successors = (
            len(successor_owners) == len(successor_generations)
            and len(successor_generations)
            == latest_successor_generation - hold.generation
        )
        receipted_gap = (
            hold.reason_code in ZERO_CALL_MENTION_HOLD_REASON_CODES
            and not continuous_successors
            and self._receipted_zero_call_successor_gap(
                hold,
                successor_owners,
                native_reviews=native_reviews,
                expected_app_id=expected_app_id,
                expected_bot_login=expected_bot_login,
                expected_bot_user_id=expected_bot_user_id,
            )
        )
        superseded_zero_call_mention_hold = (
            hold.reason_code in ZERO_CALL_MENTION_HOLD_REASON_CODES
            and bool(successor_owners)
            and len(successor_owners) == len(successor_generations)
            and (continuous_successors or receipted_gap)
            and all(
                owner.slot_key == slot_key
                and owner.operation_id not in {hold.operation_id, operation_id}
                for owner in successor_owners
            )
            and self._zero_call_mention_binding_hold(hold)
        )
        zero_call_mention_hold = (
            hold.reason_code in ZERO_CALL_MENTION_HOLD_REASON_CODES
            and hold.generation == generation
            and self._zero_call_mention_binding_hold(hold)
        ) or superseded_zero_call_mention_hold
        if (
            hold.pr_head_sha == head_sha
            and not allow_same_head_rescan
            and not same_head_resumable
            and not superseded_by_same_head_rescan
            and not zero_call_mention_hold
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
            and not zero_call_mention_hold
            and not any(
                owner.slot_key == slot_key
                and hold.generation < owner.generation <= generation
                and owner.pr_head_sha != hold.pr_head_sha
                for owner in self.owners
            )
        ):
            return False
        if zero_call_mention_hold:
            return True
        if hold.reason_code in ZERO_CALL_MENTION_HOLD_REASON_CODES:
            return False
        if hold.reason_code in _ACCOUNTED_UNVERIFIED_BATCH_HOLD_REASONS:
            return self._accounted_unverified_batch_hold(hold)
        plan_info = self.verified_plan_and_prompts(
            operation_id=hold.operation_id,
            pr_head_sha=hold.pr_head_sha,
        )
        if plan_info is None:
            return self._pre_plan_ambiguous_batch_hold(hold)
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
        if (
            not dispatched
            and hold.reason_code not in _DEFERRED_DECISION_HOLD_REASON_CODES
            and hold.reason_code != "v6_deferred_decision_checkpoint_unverified"
        ):
            return False
        if hold.reason_code == "v6_deferred_decision_checkpoint_unverified":
            if not hold.missing_evidence or not all(
                item.startswith(("deferred-decision:", "batch_plan:"))
                for item in hold.missing_evidence
            ):
                return False
            only_same_head_review_remaining = (
                hold.pr_head_sha == head_sha
                and not allow_same_head_rescan
                and not superseded_by_same_head_rescan
            )
            if not only_same_head_review_remaining:
                return True
            if len(hold.missing_evidence) != 1:
                return False
            evidence = hold.missing_evidence[0]
            prefix = "batch_plan:"
            suffix = f":{hold.pr_head_sha[:12]}"
            if not (evidence.startswith(prefix) and evidence.endswith(suffix)):
                return False
            prior_op = evidence[len(prefix) : -len(suffix)]
            if not prior_op or prior_op == hold.operation_id:
                return False
            adopted_outputs = self._deferred_hold_adopted_outputs(
                hold,
                slot_key=slot_key,
                plan=plan,
                plan_sha=plan_sha,
                dispatched=dispatched,
                require_matching_plan_content=True,
            )
            if adopted_outputs is None:
                return False
            prior_plan_info = self.verified_plan_and_prompts(
                operation_id=prior_op, pr_head_sha=hold.pr_head_sha
            )
            if prior_plan_info is None:
                return False
            if _plan_content_sha256(prior_plan_info[0]) == _plan_content_sha256(plan):
                return False
            return _is_non_adopted_deferred_decision_op(
                operation_id=prior_op,
                pr_head_sha=hold.pr_head_sha,
                assessment_parts=self.assessment_parts,
                adopted_output_ops={
                    out.operation_id for out in adopted_outputs.values()
                },
                adopted_output_record_ids={
                    out.record_id for out in adopted_outputs.values()
                },
                authenticated_output_record_ids=self._same_head_authenticated_output_record_ids(
                    hold.pr_head_sha
                ),
            )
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
            _, _, used = _facade()._summarize_operation_provider_calls(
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
        if hold.reason_code in _DEFERRED_DECISION_HOLD_REASON_CODES:
            if (
                self._deferred_hold_adopted_outputs(
                    hold,
                    slot_key=slot_key,
                    plan=plan,
                    plan_sha=plan_sha,
                    dispatched=dispatched,
                    require_matching_plan_content=False,
                )
                is None
            ):
                return False
            def_prefix = deferred_decision_prefix(hold.operation_id)
            if evidence.startswith(def_prefix):
                return any(
                    part.record_id == evidence and part.pr_head_sha == hold.pr_head_sha
                    for part in self.assessment_parts
                )
            return any(
                evidence == f"deferred_decision:{batch['batch_id']}"
                for batch in plan.batches
            )
        return False

    def _has_no_operation_analysis_writes(
        self,
        op_id: str,
        generation: int,
        *,
        allow_check_run_intents: bool = False,
        allow_command_reply_intents: bool = False,
        allow_approval_intents: bool = False,
    ) -> bool:
        """Return True when ``op_id`` / ``generation`` left zero analysis writes or intents."""

        op_prefix = f"{op_id}:"
        part_prefix = PartJournal.prefix(op_id)
        if any(
            (i.operation_id == op_id or i.operation_id.startswith(op_prefix))
            and not (allow_check_run_intents and i.effect_kind == "check_run")
            and not (allow_approval_intents and i.effect_kind == "pr_approval_publish")
            and not (
                allow_command_reply_intents
                and i.operation_id == op_id
                and i.effect_kind in {"inline_reply", "issue_reply"}
            )
            for i in self.intents
        ) or any(
            i.generation is not None
            and i.generation == generation
            and not (allow_check_run_intents and i.effect_kind == "check_run")
            and not (allow_approval_intents and i.effect_kind == "pr_approval_publish")
            and not (
                allow_command_reply_intents
                and i.operation_id == op_id
                and i.effect_kind in {"inline_reply", "issue_reply"}
            )
            for i in self.intents
        ):
            return False
        if any(
            (r.operation_id == op_id and not allow_command_reply_intents)
            or r.operation_id.startswith(op_prefix)
            for r in self.receipts
        ) or any(
            ns.operation_id == op_id or ns.operation_id.startswith(op_prefix)
            for ns in self.non_submissions
        ):
            return False
        if any(
            u.operation_id == op_id or u.operation_id.startswith(op_prefix)
            for u in self.unresolved_results
        ):
            return False
        if (
            any(
                p.operation_id == op_id or p.operation_id.startswith(op_prefix)
                for p in self.result_parts
            )
            or any(
                m.operation_id == op_id or m.operation_id.startswith(op_prefix)
                for m in self.result_manifests
            )
            or any(
                bp.operation_id == op_id or bp.operation_id.startswith(op_prefix)
                for bp in self.batch_plans
            )
            or any(
                bpp.operation_id == op_id or bpp.operation_id.startswith(op_prefix)
                for bpp in self.batch_plan_parts
            )
            or any(
                bpm.operation_id == op_id or bpm.operation_id.startswith(op_prefix)
                for bpm in self.batch_plan_manifests
            )
        ):
            return False
        if any(
            a.operation_id == op_id
            or a.operation_id.startswith(op_prefix)
            or a.record_id.startswith(part_prefix)
            for a in self.assessment_parts
        ):
            return False
        if (
            any(
                d.operation_id == op_id or d.generation == generation
                for d in self.batch_dispatches
            )
            or any(att.operation_id == op_id for att in self.batch_attempts)
            or any(out.operation_id == op_id for out in self.batch_outputs)
        ):
            return False
        return True

    def _pre_plan_ambiguous_batch_hold(self, hold: DurableHoldRecord) -> bool:
        """Allow rescan/new-head takeover past pre-plan ambiguous-outcome holds.

        When a run stops on ``ambiguous_batch_inference_outcome`` from an older
        operation's record before creating its own batch plan or dispatches,
        the failing run itself made zero batch writes on ``hold.operation_id``.
        """

        if (
            hold.reason_code != "ambiguous_batch_inference_outcome"
            or hold.resolved_by_record_id is not None
            or len(hold.missing_evidence) != 1
        ):
            return False
        evidence = hold.missing_evidence[0]
        if evidence not in self.comment_ids_by_record_id:
            return False
        head_plans: tuple[BatchPlanRecord | BatchPlanManifestRecord, ...] = (
            *self.batch_plans,
            *self.batch_plan_manifests,
        )
        head_plan_ops = {
            p.operation_id for p in head_plans if p.pr_head_sha == hold.pr_head_sha
        }
        prior_records: tuple[
            BatchPlanRecord
            | BatchPlanManifestRecord
            | BatchDispatchRecord
            | BatchOutputRecord
            | BatchAttemptRecord,
            ...,
        ] = (
            *head_plans,
            *self.batch_dispatches,
            *self.batch_outputs,
            *self.batch_attempts,
        )
        matched_prior = any(
            rec.record_id == evidence
            and rec.operation_id != hold.operation_id
            and (
                rec.pr_head_sha == hold.pr_head_sha
                if isinstance(rec, (BatchPlanRecord, BatchPlanManifestRecord))
                else rec.operation_id in head_plan_ops
            )
            for rec in prior_records
        )
        if not matched_prior:
            return False
        return self._has_no_operation_analysis_writes(
            hold.operation_id,
            hold.generation,
            allow_check_run_intents=True,
        )

    def _zero_call_mention_binding_hold(self, hold: DurableHoldRecord) -> bool:
        """Return True only when a mention binding hold is proved zero-call and zero-intent."""

        op_id = hold.operation_id
        if (
            hold.reason_code not in ZERO_CALL_MENTION_HOLD_REASON_CODES
            or hold.resolved_by_record_id is not None
            or _MENTION_EFFECT.fullmatch(op_id) is None
        ):
            return False
        if any(
            item.startswith(_MISSING_MENTION_AFTER_CALLS)
            for item in hold.missing_evidence
        ):
            return False
        if any(
            other.operation_id == op_id
            and any(
                item.startswith(_MISSING_MENTION_AFTER_CALLS)
                for item in other.missing_evidence
            )
            for other in self.holds
        ):
            return False
        if hold.missing_evidence != ("retained_mention_result",):
            return False
        return self._has_no_operation_analysis_writes(
            op_id,
            hold.generation,
            allow_check_run_intents=False,
        )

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


def _superseded_prior_window_cutoff(
    ledger: _CollectedLedger,
    context: V6FreshAnalysisContext,
    candidates: list[BatchPlanRecord | BatchPlanManifestRecord],
    operation_id: str,
) -> int:
    """Return comment ID cutoff strictly superseded by a later same-head rescan plan."""

    comment_ids = ledger.comment_ids_by_record_id
    other_candidates = [p for p in candidates if p.operation_id != operation_id]
    starts = {p.operation_id: comment_ids.get(p.record_id, 0) for p in other_candidates}
    if (
        not starts
        or len(starts) != len(other_candidates)
        or not all(starts.values())
        or not context.planned_batches
    ):
        return 0

    owner_by_op: dict[str, tuple[str, int]] = {}
    for op in starts:
        op_owners = {
            (o.slot_key, o.generation)
            for o in ledger.owners
            if o.operation_id == op and o.pr_head_sha == context.head_sha
        }
        if len(op_owners) == 1:
            owner_by_op[op] = next(iter(op_owners))

    first_batch_id = context.planned_batches[0].batch_id
    rescan_ops = {
        op
        for op in starts
        if _RESCAN_OWNER_OPERATION_RE.fullmatch(op) is not None
        and op in owner_by_op
        and any(
            d.operation_id == op and d.batch_id == first_batch_id
            for d in ledger.batch_dispatches
        )
    }
    if not rescan_ops:
        return 0

    cutoff = 0
    all_outcomes: tuple[BatchAttemptRecord | BatchOutputRecord, ...] = (
        *ledger.batch_attempts,
        *ledger.batch_outputs,
    )
    for broken_op, broken_start in starts.items():
        if broken_op not in owner_by_op:
            continue
        broken_dispatches = [
            d for d in ledger.batch_dispatches if d.operation_id == broken_op
        ]
        broken_outcomes = [r for r in all_outcomes if r.operation_id == broken_op]
        has_unmatched_dispatch = len(broken_dispatches) != len(broken_outcomes) or {
            (d.batch_id, d.attempt) for d in broken_dispatches
        } != {(r.batch_id, r.attempt) for r in broken_outcomes}
        if not has_unmatched_dispatch:
            continue
        broken_slot, broken_gen = owner_by_op[broken_op]
        if any(
            owner_by_op[rescan_op][0] == broken_slot
            and owner_by_op[rescan_op][1] > broken_gen
            and starts[rescan_op] > broken_start
            for rescan_op in rescan_ops
        ):
            cutoff = max(cutoff, broken_start)

    for hold in ledger.holds:
        if (
            hold.pr_head_sha != context.head_sha
            or hold.reason_code not in _RESCAN_ONLY_ANALYSIS_HOLD_REASONS
        ):
            continue
        hold_cid = comment_ids.get(hold.record_id, 0)
        if hold_cid > 0 and any(
            owner_by_op[rescan_op][0] == hold.slot_key
            and owner_by_op[rescan_op][1] > hold.generation
            and starts[rescan_op] > hold_cid
            for rescan_op in rescan_ops
        ):
            cutoff = max(cutoff, hold_cid)
    return cutoff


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
    superseded_cutoff = (
        _superseded_prior_window_cutoff(ledger, context, candidates, operation_id)
        if review_remaining
        else 0
    )
    op_starts = (
        {
            p.operation_id: ledger.comment_ids_by_record_id.get(p.record_id, 0)
            for p in candidates
            if p.operation_id != operation_id
        }
        if review_remaining
        else {}
    )
    for op in dict.fromkeys(p.operation_id for p in candidates):
        if op == operation_id:
            continue
        if (
            review_remaining
            and superseded_cutoff
            and 0 < op_starts.get(op, 0) <= superseded_cutoff
        ):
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
        # A completed review or later verified rescan closes its predecessor window.
        comment_ids = ledger.comment_ids_by_record_id
        starts = {p.operation_id: comment_ids.get(p.record_id, 0) for p in candidates}
        receipts = [
            comment_ids.get(r.record_id, 0)
            for r in ledger.receipts
            if r.operation_id in starts
        ]
        last_publication = (
            max(receipts)
            if (
                receipts
                and all(receipts)
                and all(starts.values())
                and len(starts) == len(candidates)
            )
            else 0
        )
        window_cutoff = max(last_publication, superseded_cutoff)
        if window_cutoff > 0 and all(starts.values()):
            later = frozenset(
                op for op in settled_operations if starts[op] > window_cutoff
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
            not counts
            and (
                mention_holds := [
                    h for h in collected.holds if h.operation_id == operation_id
                ]
            )
            and all(collected._zero_call_mention_binding_hold(h) for h in mention_holds)
        ):
            return 0, False, 0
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
