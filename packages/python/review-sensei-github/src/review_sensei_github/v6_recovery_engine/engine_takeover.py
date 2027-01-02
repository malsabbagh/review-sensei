"""Part of the ReviewSensei v6 GitHub-governed recovery engine."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from review_sensei.bounded_evidence import (
    evidence_manifest,
    partition_evidence,
)
from review_sensei.diff import DiffFileRecord, analyze_diff
from review_sensei.errors import ReviewInputError, ReviewSenseiError
from review_sensei.provider_usage import ProviderUsageObservation, take_provider_usage

from ..errors import (
    GitHubHTTPError,
    GitHubHTTPPermissionError,
    GitHubHTTPRateLimitError,
    GitHubHTTPTransientError,
    GitHubResponseTooLargeError,
)
from ..v6_coordinator_client import V6SlotStatus
from ..v6_credential_matrix import (
    CredentialKind,
    GitHubEventKind,
    RepositoryVisibility,
    authorize_v6_endpoint_credential,
)
from ..v6_deferred_decision import (
    deferred_decision_call_summary,
)
from ..v6_fresh_analysis import (
    V6_FINDING_CLASSIFICATION,
    V6FreshAnalysisContext,
    require_saved_review_classification,
)
from ..v6_pagination import (
    NoProgressGuard,
    PaginatedRecord,
    StabilityVerifiedPaginator,
)
from ..v6_provider_pricing import ProviderRateTable
from ..v6_provider_usage import (
    USAGE_APPEND_PREFIX,
    USAGE_PREFIX,
    UsageJournal,
    UsageSubject,
    source_digest,
    usage_journal,
)
from ..v6_reassessment_parts import (
    JOINT_DISPATCH_UNCONFIRMED,
    PART_DISPATCH_UNCONFIRMED,
    PartJournal,
)
from ..v6_reassessment_parts import refused as refuse_part_recovery
from ..v6_recovery_ledger import (
    MAX_MARKER_ENCODED_BYTES,
    PREPLAN_HOLD_REASONS,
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
    MaintainerStateRecord,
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
    _to_json_compatible,
    canonical_sha256,
    extract_v6_record_markers,
    format_hold_guidance,
    format_v6_record_comment,
    format_v6_record_marker,
    iter_v6_ledger_lines,
    reconcile_immutable_records,
    record_to_dict,
    validate_owner_lineage,
    verify_app_authored_record,
)
from ..v6_remaining_review import (
    reconstruct_split_batch_plan,
)
from ..v6_throttle_resume import (
    ThrottleLedger,
    throttle_rerun_target,
    within_workflow_window,
)
from ..v6_transport import (
    DEFAULT_MAX_IN_JOB_SLEEP_SECONDS,
    MAINTAINER_RERUN_COMMAND,
    DualCredentialGitHubClient,
    DualCredentialResponse,
    evaluate_throttle_wait,
    pause_throttled_wake,
)
from .batch_planning import (
    _evidence_binding_for_request,
    _input_binding_tags,
    _partition_storage_id,
    _read_partitioned_batch_output,
    _reconstruct_partitioned_result,
    _request_has_explicit_inputs,
    _request_input_digest,
    _result_matches_request_inputs,
    _split_v6_binding_tags,
)
from .effects_and_fencing import (
    _approval_effect_matches,
    _assert_target_pr_binding,
    _canonical_native_effect_kind,
    _classify_effect,
    _EffectMatch,
    _exact_ledger_marker_at,
    _is_command_reply_effect,
    _match_native_effects_for_intent,
    _mention_effect_matches,
    _native_review_writer,
    _utc_now_iso,
    confirm_publication_record,
    verify_write_response_readback,
    verify_writer_ownership,
)
from .ledger_usage import recovery_usage_summary
from .ledger_window import (
    _ambiguous_batch_dispatch_guidance,
    _batch_output_has_complete_analysis_coverage,
    _CollectedLedger,
)
from .models import (
    _COMMAND_OWNER_OPERATION_RE,
    _LOGGER,
    _MENTION_EFFECT,
    _SHA1_40_RE,
    ZERO_CALL_MENTION_HOLD_REASON_CODES,
    MutationSanityBound,
    MutationSanityBoundError,
    RecoveryHold,
    RecoveryPaused,
    RecoveryRequest,
    StaleWriterOwnershipError,
    TakeoverReconciliationResult,
    _AmbiguousReceiptOutcomeError,
    _AmbiguousWriteOutcomeError,
    _facade,
    _lost_write_hold_expected_effects,
    _lost_write_hold_settled_by_ledger,
    _NativeReviewWriter,
    _PreAttemptHeadVerifierAbort,
    _ThrottlePausedSignal,
    render_v6_hold_summary,
    write_v6_step_summary,
)


class _V6TakeoverBase:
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
        usage_caller_allowance: Callable[[], int] | None = None,
        usage_coordinator_requests: Callable[[], int] | None = None,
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
        self.usage_caller_allowance = usage_caller_allowance
        self.usage_coordinator_requests = usage_coordinator_requests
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
        wrap_head_verifier_abort: bool = False,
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
                if wrap_head_verifier_abort:
                    try:
                        request.pre_publish_head_verifier()
                    except ReviewInputError as exc:
                        if isinstance(exc, StaleWriterOwnershipError):
                            raise
                        raise _PreAttemptHeadVerifierAbort(exc) from exc
                else:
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
        maintainer_states: list[MaintainerStateRecord] = []
        hints: list[AdvisoryProgressHint] = []
        app_marker_comments: list[PaginatedRecord] = []
        anchor_comment_id: int | None = None
        comment_ids_by_record_id: dict[str, int] = {}
        owner_comment_ids_by_generation: dict[int, int] = {}
        malformed_app_markers: list[tuple[int | None, str]] = []
        usage_comments: list[tuple[int | None, str]] = []
        usage_comment_ids_by_digest: dict[str, int] = {}

        for item in comment_records:
            payload = item.payload
            if not isinstance(payload, Mapping):
                continue
            body = payload.get("body")
            if not isinstance(body, str) or (
                "<!-- reviewsensei:v6:" not in body
                and USAGE_PREFIX not in body
                and USAGE_APPEND_PREFIX not in body
            ):
                continue
            raw_cid = payload.get("id", item.record_id)
            cid: int | None = raw_cid if type(raw_cid) is int and raw_cid > 0 else None
            if not verify_app_authored_record(
                payload,
                expected_app_id=expected_app_id,
                expected_bot_login=expected_bot_login,
                expected_bot_user_id=expected_bot_user_id,
            ):
                app = payload.get("performed_via_github_app")
                if (
                    expected_app_id is not None
                    and isinstance(app, Mapping)
                    and type(app.get("id")) is int
                    and app.get("id") == expected_app_id
                    and "<!-- reviewsensei:v6:record " in body
                ):
                    # GitHub attributes this ledger marker to the expected App,
                    # but its actor disagrees with the configured bot identity.
                    # Treat it as a conflict instead of hiding the old writer.
                    malformed_app_markers.append(
                        (cid, "v6_untrusted_app_ledger_author")
                    )
                if "reviewsensei:v6:owner" in body:
                    # Preserve spoofed owner comments so validate_owner_lineage fails closed.
                    app_marker_comments.append(item)
                continue
            if USAGE_PREFIX in body or USAGE_APPEND_PREFIX in body:
                usage_comments.append((cid, body))
            if "<!-- reviewsensei:v6:" not in body:
                continue
            parsed_records: list[V6LedgerRecord] = []
            for raw_line in iter_v6_ledger_lines(body):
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
                    digest = source_digest(rec)
                    usage_comment_ids_by_digest[digest] = min(
                        cid, usage_comment_ids_by_digest.get(digest, cid)
                    )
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
                elif isinstance(rec, MaintainerStateRecord):
                    maintainer_states.append(rec)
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
            maintainer_states=tuple(maintainer_states),
            malformed_app_markers=tuple(malformed_app_markers),
            usage_comments=tuple(usage_comments),
            usage_comment_ids_by_digest=usage_comment_ids_by_digest,
            issue_comment_count=len(comment_records),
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
        if (
            _MENTION_EFFECT.fullmatch(target_op_id)
            or _is_command_reply_effect(
                target_op_id, effect_kind or request.effect_kind
            )
        ) and (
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
        usage_rows: Sequence[ProviderUsageObservation] = (),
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
                hold_body = format_v6_record_comment(hold_record)
                journal = usage_journal.get()
                overflow: tuple[str, ...] = ()
                if journal is not None and usage_rows:
                    try:
                        hold_body, overflow = journal.decorate(
                            hold_body, hold_record, usage_rows
                        )
                    except Exception:
                        overflow = ()
                        journal.incomplete_operations.add(hold_record.operation_id)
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
                        body={"body": hold_body},
                        allow_checkpoint_reserve_override=True,
                        now_epoch=ts,
                    ),
                )
                hold_cid = verify_write_response_readback(
                    hold_resp,
                    expected_marker=hold_record,
                    expected_app_id=request.expected_app_id,
                    expected_bot_login=request.expected_bot_login,
                    expected_bot_user_id=request.expected_bot_user_id,
                )
                if journal is not None:
                    journal.confirm(
                        hold_record,
                        hold_resp.body.get("body"),
                        overflow,
                        comment_id=hold_cid if type(hold_cid) is int else None,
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
            ) as hold_exc:
                if isinstance(hold_exc, StaleWriterOwnershipError):
                    hold_failure_kind = "stale_writer"
                elif isinstance(hold_exc, MutationSanityBoundError):
                    hold_failure_kind = "mutation_bound"
                elif isinstance(hold_exc, _AmbiguousWriteOutcomeError):
                    hold_failure_kind = "ambiguous_write"
                elif isinstance(hold_exc, GitHubHTTPPermissionError):
                    hold_failure_kind = "permission_denied"
                elif isinstance(hold_exc, GitHubHTTPRateLimitError):
                    hold_failure_kind = "rate_limit"
                elif isinstance(hold_exc, GitHubHTTPTransientError):
                    hold_failure_kind = "transient_http"
                elif isinstance(hold_exc, TimeoutError):
                    hold_failure_kind = "timeout"
                elif isinstance(hold_exc, ConnectionError):
                    hold_failure_kind = "connection_error"
                else:
                    hold_failure_kind = "invalid_input"
                _LOGGER.warning(
                    "failed to persist durable hold %s for %s: %s",
                    blocker,
                    request.operation_id,
                    hold_failure_kind,
                )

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
        total, unknown, _ = _facade()._summarize_operation_provider_calls(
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
        usage_rows: Sequence[ProviderUsageObservation] = (),
        usage_adoption: str | None = None,
        usage_decision_policy: str | None = None,
    ) -> int:
        marker_body = format_v6_record_comment(
            record, legacy_checkpoint_guidance=exception_caption is None
        )
        if exception_caption:
            decorated = marker_body + "\n\n" + exception_caption
            if len(decorated.encode("utf-8")) <= MAX_MARKER_ENCODED_BYTES:
                marker_body = decorated
        journal = usage_journal.get()
        overflow: tuple[str, ...] = ()
        if journal is not None and usage_rows:
            # Historical finding qualification compares the whole review result
            # comment. Reply results use the line-framed recovery reader.
            keep_body = isinstance(
                record, (UnresolvedResultRecord, ResultManifestRecord)
            ) and (request.effect_kind not in {"issue_reply", "inline_reply"})
            try:
                marker_body, overflow = journal.decorate(
                    marker_body,
                    record,
                    usage_rows,
                    keep_body=keep_body,
                    adoption=usage_adoption,
                    decision_policy=usage_decision_policy,
                )
            except Exception:
                overflow = ()
                journal.incomplete_operations.add(record.operation_id)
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
                if journal is not None:
                    journal.confirm(
                        record, resp.body.get("body"), overflow, comment_id=eff_id
                    )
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
                if journal is not None:
                    for usage_cid, usage_body in rescanned.usage_comments:
                        journal.read_body(usage_body, comment_id=usage_cid)
                    journal.confirm(record, None, overflow, comment_id=found_cid)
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
                usage_rows=take_provider_usage()
                if "response_bytes" in record.part_payload
                else (),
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
            journal = usage_journal.get()
            if journal is not None:
                journal.updated_mention_cursors[record.record_id] = (cid, record)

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
        recovered_from: DurableHoldRecord | None = None,
        usage_rows: Sequence[ProviderUsageObservation] = (),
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
        if recovered_from is not None:
            # Distinct, immutable successor checkpoint: do not retry the predecessor's POST.
            id_suffix = f":recovered:{canonical_sha256(record_to_dict(recovered_from))}{id_suffix}"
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
                usage_rows=usage_rows,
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
            usage_rows=usage_rows,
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
        inventory_slot: V6SlotStatus | None = None,
        read_drained_slot: Callable[[], V6SlotStatus] | None = None,
        publication_context: Callable[[bool], V6FreshAnalysisContext | None]
        | None = None,
        current_scope: Mapping[str, str | None] | None = None,
        provider_rates: ProviderRateTable | None = None,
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
        op_calls_total, op_calls_unknown, _ = (
            _facade()._summarize_operation_provider_calls(
                collected, operation_id=operation_id
            )
        )
        provider_usage = None
        if current_head_sha is not None:
            journal = UsageJournal(
                UsageSubject(repository_id, pull_request, current_head_sha),
                operation_id,
            )
            provider_usage = recovery_usage_summary(
                journal,
                collected,
                provider_rates,
                operation=operation_id,
                repository=f"{owner}/{repo}",
                expected_app_id=expected_app_id,
                reported_total=op_calls_total,
                reported_unknown=op_calls_unknown,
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
                old_owner_comment_id=None,
                blocker=blocker,
                missing_evidence=missing,
                anchor_comment_id=anchor_comment_id,
            )

        # Validate App-authored owner lineage if slot/bot login is configured or owners exist.
        from .result_persistence_flow import publication_owner_login

        validated_owners: tuple[OwnerMarkerRecord, ...] = owners
        lineage_login = expected_bot_login or publication_owner_login(
            collected, expected_app_id
        )
        if lineage_login is not None:
            try:
                validated_owners = validate_owner_lineage(
                    app_marker_comments,
                    slot_key=slot_key,
                    repository_id=repository_id,
                    pull_request=pull_request,
                    app_login=lineage_login,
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
                    old_owner_comment_id=None,
                    blocker=blocker,
                    missing_evidence=(str(exc),),
                    anchor_comment_id=anchor_comment_id,
                    operation_model_calls_total=op_calls_total,
                    operation_model_calls_unknown=op_calls_unknown,
                    provider_usage=provider_usage,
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

        from .inventory_hold_recovery import (
            prove_check_only_preplan_hold,
            prove_inventory_hold,
            refresh_drained_slot,
        )
        from .result_persistence_flow import recover_publication_candidate
        from .result_persistence_recovery import (
            settled_publication_recovery,
            superseded_unrecoverable_result_persistence_hold,
        )

        recovered_publication_hold = None
        recovered_inventory_hold = None
        unresolved_holds = []
        prior_analysis_hold_cid: int | None = None
        reconciled_zero_call_mention_hold = False
        superseded_analysis_operations: set[str] = set()
        candidate_lost_write_holds: list[DurableHoldRecord] = []
        older_lost_write_holds: list[DurableHoldRecord] = []
        same_gen_owners = [
            o
            for o in validated_owners
            if o.slot_key == slot_key
            and o.generation == effective_old_gen
            and (old_lease_epoch is None or o.lease_epoch == old_lease_epoch)
        ]
        if (
            inventory_slot is not None
            and read_drained_slot is not None
            and token_cleared is True
            and any(h.reason_code in PREPLAN_HOLD_REASONS for h in holds)
        ):
            inventory_slot = refresh_drained_slot(inventory_slot, read_drained_slot)
        has_check_only_preplan_candidate = (
            len(same_gen_owners) == 1
            and not any(h.generation == effective_old_gen for h in holds)
            and len(target_intents) == 1
            and target_intents[0].effect_kind == "check_run"
            and same_gen_owners[0].operation_id
            == f"v6:{repository_id}:{pull_request}:{same_gen_owners[0].pr_head_sha[:12]}:pr_review_publish"
            and not any(
                p.operation_id == same_gen_owners[0].operation_id
                for p in collected.batch_plans
            )
            and not any(
                p.operation_id == same_gen_owners[0].operation_id
                for p in collected.batch_plan_manifests
            )
        )
        preplan_holds = [h for h in holds if h.reason_code in PREPLAN_HOLD_REASONS]
        newest_preplan_hold = (
            max(preplan_holds, key=lambda h: h.generation) if preplan_holds else None
        )
        proved_newest_preplan = False
        earlier_preplan_holds: list[DurableHoldRecord] = []
        for hold in holds:
            if hold.reason_code in PREPLAN_HOLD_REASONS:
                if newest_preplan_hold is not None and (
                    hold.generation < newest_preplan_hold.generation
                    or has_check_only_preplan_candidate
                ):
                    earlier_preplan_holds.append(hold)
                    continue
                witness = None
                if (
                    inventory_slot is not None
                    and token_cleared is True
                    and scan_check_runs
                    and scan_review_comments
                    and lineage_login
                    and old_generation == inventory_slot.generation
                    and old_lease_epoch == inventory_slot.lease_epoch
                    and current_head_sha is not None
                    and _SHA1_40_RE.fullmatch(current_head_sha) is not None
                ):
                    witness = prove_inventory_hold(
                        collected,
                        hold,
                        request=replace(
                            req,
                            slot_key=slot_key,
                            ownership_proof=replace(
                                dummy_proof, pr_head_sha=current_head_sha
                            ),
                            fresh_pull_request_review=fresh_pull_request_review,
                            full_rescan=allow_same_head_rescan,
                            review_remaining=allow_same_head_review_remaining,
                        ),
                        owners=validated_owners,
                        comments=comment_res.records,
                        reviews=review_res.records,
                        review_comments=review_comments,
                        client=self.client,
                        now=self.now_fn(),
                        slot=inventory_slot,
                    )
                if witness is None:
                    unresolved_holds.append(hold)
                else:
                    proved_newest_preplan = True
                    if hold.generation == effective_old_gen:
                        recovered_inventory_hold = witness
                        prior_analysis_hold_cid = collected.comment_ids_by_record_id[
                            hold.record_id
                        ]
                continue
            if hold.resolved_by_record_id is not None:
                continue
            if (
                hold.slot_key == slot_key
                and hold.reason_code == "ambiguous_write_outcome"
            ):
                recovery_request = replace(
                    req,
                    slot_key=slot_key,
                    ownership_proof=replace(
                        dummy_proof,
                        pr_head_sha=current_head_sha or dummy_proof.pr_head_sha,
                    ),
                )
                if (
                    expected_app_id is not None
                    and lineage_login is not None
                    and settled_publication_recovery(
                        collected,
                        hold,
                        request=recovery_request,
                        validated_owners=validated_owners,
                    )
                ):
                    continue
                if (
                    allow_same_head_review_remaining
                    and publication_context is not None
                    and current_head_sha == hold.pr_head_sha
                    and hold.generation == effective_old_gen
                    and hold.lease_epoch == old_lease_epoch
                    and hold.operation_id != operation_id
                    and recovered_publication_hold is None
                    and expected_app_id is not None
                    and lineage_login is not None
                ):
                    publication_proof = recover_publication_candidate(
                        collected,
                        hold,
                        request=recovery_request,
                        validated_owners=validated_owners,
                        load_context=publication_context,
                    )
                    if publication_proof is not None:
                        recovered_publication_hold = publication_proof.fingerprint
                        prior_analysis_hold_cid = publication_proof.hold_comment_id
                        continue
                if expected_app_id is not None and lineage_login is not None:
                    superseded_cid = superseded_unrecoverable_result_persistence_hold(
                        collected,
                        hold,
                        request=recovery_request,
                        validated_owners=validated_owners,
                        max_generation=effective_old_gen,
                        current_head_sha=current_head_sha,
                        operation_id=operation_id,
                        fresh_pull_request_review=fresh_pull_request_review,
                        allow_same_head_rescan=allow_same_head_rescan,
                        current_scope=current_scope,
                    )
                    if superseded_cid is not None:
                        if hold.generation == effective_old_gen:
                            superseded_analysis_operations.add(hold.operation_id)
                            if (
                                prior_analysis_hold_cid is None
                                or superseded_cid > prior_analysis_hold_cid
                            ):
                                prior_analysis_hold_cid = superseded_cid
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
                    native_reviews=review_res.records,
                    expected_app_id=expected_app_id,
                    expected_bot_login=expected_bot_login,
                    expected_bot_user_id=expected_bot_user_id,
                )
            ):
                if same_generation:
                    superseded_analysis_operations.add(hold.operation_id)
                    cid = collected.comment_ids_by_record_id.get(hold.record_id)
                    if cid is not None and (
                        prior_analysis_hold_cid is None or cid > prior_analysis_hold_cid
                    ):
                        prior_analysis_hold_cid = cid
                    if (
                        hold.reason_code in ZERO_CALL_MENTION_HOLD_REASON_CODES
                        and cid is not None
                        and len(same_gen_owners) == 1
                        and same_gen_owners[0].operation_id == hold.operation_id
                        and same_gen_owners[0].pr_head_sha == hold.pr_head_sha
                        and same_gen_owners[0].lease_epoch == hold.lease_epoch
                        and _MENTION_EFFECT.fullmatch(hold.operation_id) is not None
                    ):
                        reconciled_zero_call_mention_hold = True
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

        def _match_non_submission_proof(
            intent: WriteIntentRecord,
        ) -> tuple[NonSubmissionProofRecord | None, int | None]:
            intent_cid = collected.comment_ids_by_record_id.get(intent.record_id)
            if intent_cid is None:
                return None, None
            intent_gen = (
                intent.generation
                if intent.generation is not None
                else effective_old_gen
            )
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
                    if pcid is not None and pcid > intent_cid:
                        return proof, pcid
            return None, None

        check_runs_by_head: dict[str, tuple[PaginatedRecord, ...]] = {}

        # Losing the hold itself must not convert a check-only automatic
        # writer into an ordinary completed review.
        missing_inventory_hold = (
            inventory_slot is not None
            and len(same_gen_owners) == 1
            and not any(h.generation == effective_old_gen for h in holds)
            and len(target_intents) == 1
            and target_intents[0].effect_kind == "check_run"
            and same_gen_owners[0].operation_id
            == f"v6:{repository_id}:{pull_request}:{same_gen_owners[0].pr_head_sha[:12]}:pr_review_publish"
            and not any(
                p.operation_id == same_gen_owners[0].operation_id
                for p in collected.batch_plans
            )
            and not any(
                p.operation_id == same_gen_owners[0].operation_id
                for p in collected.batch_plan_manifests
            )
        )
        # Allow a sole check_run intent proved aborted before dispatch with zero
        # receipts and a strictly validated, suite-complete zero-match check
        # inventory to flow through normal non-submission reconciliation instead
        # of wedging as a missing hold.
        if (
            missing_inventory_hold
            and not unresolved_holds
            and not pending_dispatches
            and not pending_deferred_intents
            and type(expected_app_id) is int
            and expected_app_id > 0
            and scan_check_runs
            and recovered_inventory_hold is None
        ):
            check_intent = target_intents[0]
            has_receipt = any(
                r.operation_id == check_intent.operation_id for r in receipts
            )
            matched_check_proof, matched_check_proof_cid = _match_non_submission_proof(
                check_intent
            )
            if (
                not has_receipt
                and matched_check_proof is not None
                and matched_check_proof_cid is not None
                and matched_check_proof.proof_kind == "pre_dispatch_terminal_abort"
            ):
                from ..v6_native_check import NativeCheck

                native_check = NativeCheck(
                    client=self.client,
                    repository=f"{owner}/{repo}",
                    repository_id=repository_id,
                    pull_request=pull_request,
                    head=check_intent.pr_head_sha,
                    event=event,
                    visibility=visibility,
                    scopes=granted_scopes,
                    now=self.now_fn(),
                    app_id=expected_app_id,
                    bot_login=expected_bot_login,
                    bot_user_id=expected_bot_user_id,
                    ledger=lambda: (),
                    writer=None,
                )
                try:
                    raw_suite_runs = native_check.scan_all_via_suites(
                        execute_fn=exec_fn
                    )
                except (ReviewSenseiError, OSError, ValueError, TypeError):
                    raw_suite_runs = None
                if raw_suite_runs is not None:
                    check_runs = tuple(
                        PaginatedRecord.from_payload(item["id"], item)
                        for item in raw_suite_runs
                    )
                    matched_check_ids, contradictory_check = (
                        _match_native_effects_for_intent(
                            check_intent,
                            review_writer=collected.review_writers.get(check_intent),
                            expected_app_id=expected_app_id,
                            expected_bot_login=expected_bot_login,
                            expected_bot_user_id=expected_bot_user_id,
                            reviews=review_res.records,
                            issue_comments=comment_res.records,
                            review_comments=review_comments,
                            check_runs=check_runs,
                            review_threads=review_threads,
                        )
                    )
                    if not matched_check_ids and not contradictory_check:
                        check_runs_by_head[check_intent.pr_head_sha] = check_runs
                        missing_inventory_hold = False
        if (
            missing_inventory_hold
            and not unresolved_holds
            and not pending_dispatches
            and not pending_deferred_intents
            and inventory_slot is not None
            and token_cleared is True
            and scan_check_runs
            and scan_review_comments
            and lineage_login
            and old_generation == inventory_slot.generation
            and old_lease_epoch == inventory_slot.lease_epoch
            and current_head_sha is not None
            and _SHA1_40_RE.fullmatch(current_head_sha) is not None
            and len(same_gen_owners) == 1
            and recovered_inventory_hold is None
        ):
            refreshed_slot = (
                refresh_drained_slot(inventory_slot, read_drained_slot)
                if read_drained_slot is not None
                else inventory_slot
            )
            if refreshed_slot is not None:
                inventory_slot = refreshed_slot
                check_only_witness = prove_check_only_preplan_hold(
                    collected,
                    same_gen_owners[0],
                    request=replace(
                        req,
                        slot_key=slot_key,
                        ownership_proof=replace(
                            dummy_proof, pr_head_sha=current_head_sha
                        ),
                        fresh_pull_request_review=fresh_pull_request_review,
                        full_rescan=allow_same_head_rescan,
                        review_remaining=allow_same_head_review_remaining,
                    ),
                    owners=validated_owners,
                    comments=comment_res.records,
                    reviews=review_res.records,
                    review_comments=review_comments,
                    client=self.client,
                    now=self.now_fn(),
                    slot=inventory_slot,
                )
                if check_only_witness is not None:
                    recovered_inventory_hold = check_only_witness
                    missing_inventory_hold = False
        if (
            earlier_preplan_holds
            and recovered_inventory_hold is None
            and not proved_newest_preplan
        ):
            unresolved_holds.extend(earlier_preplan_holds)
        if (
            missing_inventory_hold
            or unresolved_holds
            or pending_dispatches
            or pending_deferred_intents
        ):
            blocker = (
                "unresolved_durable_hold"
                if unresolved_holds or missing_inventory_hold
                else (
                    "ambiguous_deferred_decision_outcome"
                    if pending_deferred_intents and not pending_dispatches
                    else "ambiguous_batch_inference_outcome"
                )
            )
            missing = (
                (("inventory_hold_witness",) if missing_inventory_hold else ())
                + tuple(h.record_id for h in unresolved_holds)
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
                provider_usage=provider_usage,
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
                provider_usage=provider_usage,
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
                provider_usage=provider_usage,
            )

        # The sole confirmed check for an inventory witness has already had
        # the stricter bound NativeCheck.scan() readback above.
        if scan_check_runs and recovered_inventory_hold is None:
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
        receipt_by_op_epoch_payload: dict[
            tuple[str, int, str], CompletionReceiptRecord
        ] = {
            (r.operation_id, r.writer_epoch, r.payload_sha256): r
            for r in receipts
            if (r.operation_id, r.payload_sha256) in receipt_by_op_payload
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

            existing_receipt = receipt_by_op_epoch_payload.get(
                (intent.operation_id, intent.writer_epoch, intent.payload_sha256)
            ) or receipt_by_op_payload.get((intent.operation_id, intent.payload_sha256))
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

            matched_proof, matched_proof_cid = _match_non_submission_proof(intent)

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
                provider_usage=provider_usage,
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
                    provider_usage=provider_usage,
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
            provider_usage=provider_usage,
            verified_lost_write_hold_comment_id=verified_lost_write_hold_cid,
            reconciled_zero_call_mention_hold=reconciled_zero_call_mention_hold,
            recovered_publication_hold=recovered_publication_hold,
            recovered_inventory_hold=recovered_inventory_hold,
        )
