"""Part of the ReviewSensei v6 GitHub-governed recovery engine."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from typing import Any

from review_sensei.errors import ReviewInputError, ReviewSenseiError
from review_sensei.provider_usage import capture_provider_usage

from ..errors import (
    GitHubHTTPError,
    GitHubHTTPPermissionError,
    GitHubHTTPRateLimitError,
    GitHubHTTPResponseTooLargeError,
    GitHubHTTPTransientError,
    GitHubResponseTooLargeError,
)
from ..v6_credential_matrix import (
    CredentialKind,
)
from ..v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6FreshAnalysisError,
)
from ..v6_pagination import (
    REST_PAGE_SIZE,
    NoProgressGuard,
    PaginatedRecord,
    rest_scan_request_bound,
)
from ..v6_provider_usage import (
    UsageJournal,
    UsageSubject,
    standalone_usage_marker,
    usage_journal,
)
from ..v6_reassessment_parts import (
    PartJournal,
)
from ..v6_reassessment_parts import refused as refuse_part_recovery
from ..v6_reassessment_progress import is_zero_call_deferral
from ..v6_recovery_ledger import (
    MAX_MARKER_ENCODED_BYTES,
    PREPLAN_HOLD_REASONS,
    VALID_NON_SUBMISSION_PROOF_KINDS,
    AdvisoryProgressHint,
    CompletionReceiptRecord,
    DurableHoldRecord,
    GitHubThrottleCheckpoint,
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    UnresolvedResultRecord,
    V6LedgerIntegrityError,
    WriteIntentRecord,
    canonical_sha256,
    reconcile_immutable_records,
    validate_owner_lineage,
    verify_app_authored_record,
)
from ..v6_throttle_resume import (
    ThrottleLedger,
)
from ..v6_transport import (
    DualCredentialResponse,
)
from .batch_planning import (
    _definitive_rejection_diagnostic,
    _extract_detail_comment_url,
    _plan_review_and_detail_comments,
    _PlannedDelivery,
    _render_native_review_with_detail_links,
    _request_has_explicit_inputs,
    _request_input_digest,
)
from .effects_and_fencing import (
    _assert_target_pr_binding,
    _classify_effect,
    _EffectMatch,
    _exact_ledger_marker_at,
    _mention_effect_matches,
    _native_review_writer,
    verify_write_response_readback,
)
from .engine_batch_runner import (
    _V6BatchRunnerMixin,
)
from .ledger_usage import recovery_usage_summary
from .ledger_window import (
    _MISSING_MENTION_AFTER_CALLS,
    _CollectedLedger,
)
from .models import (
    _MENTION_EFFECT,
    _TARGETED_REASSESSMENT_PLAN_DIAGNOSTICS,
    MutationSanityBoundError,
    RecoveryCompleted,
    RecoveryHold,
    RecoveryOutcome,
    RecoveryRequest,
    StaleWriterOwnershipError,
    _AmbiguousReceiptOutcomeError,
    _AmbiguousWriteOutcomeError,
    _facade,
    _lost_write_hold_settled_by_ledger,
    _PreAttemptHeadVerifierAbort,
    _ThrottlePausedSignal,
    _UnconfirmedLedgerRecord,
    render_v6_hold_summary,
    write_v6_step_summary,
)

USAGE_FLUSH_MAX_SECONDS = 30.0
USAGE_FLUSH_RELEASE_MARGIN_MS = 30_000


class V6RecoveryEngine(_V6BatchRunnerMixin):
    def _hold_on_pre_dispatch_abort(
        self,
        *,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        prior_hint: AdvisoryProgressHint | None,
        payload_sha256: str,
        head_exc: ReviewInputError,
        operation_id: str | None = None,
    ) -> RecoveryHold:
        """Persist pre_dispatch_terminal_abort proof and fail closed before dispatch."""

        blocker = head_exc.diagnostic or "v6_pr_head_mismatch"
        effective_op = operation_id or request.operation_id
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
                    operation_id=operation_id,
                )
            except StaleWriterOwnershipError:
                pass
        if proof_cid is not None:
            write_v6_step_summary(
                render_v6_hold_summary(
                    operation_id=request.operation_id,
                    blocker=blocker,
                    missing_evidence=(),
                    non_submission_proof_comment_id=proof_cid,
                    slot_key=request.slot_key,
                    repository=f"{request.owner}/{request.repo}",
                    pull_request=request.pull_request,
                    pr_head_sha=request.ownership_proof.pr_head_sha,
                ),
                sink=request.step_summary_sink,
            )
            return RecoveryHold(
                operation_id=request.operation_id,
                blocker=blocker,
                missing_evidence=(),
                non_submission_proof_comment_id=proof_cid,
            )
        return self._finalize_hold(
            request=request,
            guard=guard,
            prior_hint=prior_hint,
            blocker=blocker,
            missing_evidence=(f"non_submission_proof:{effective_op}:{payload_sha256}",),
            non_submission_proof_comment_id=None,
        )

    def _call_tracked_mutation(
        self,
        *,
        mark_dispatched: Callable[[], None],
        endpoint_id: str,
        method: str,
        path: str,
        request: RecoveryRequest,
        body: dict[str, Any],
        now_epoch: float,
    ) -> DualCredentialResponse:
        """Execute one write attempt, marking dispatch only if it reached transport."""
        try:
            resp = self.client.execute(
                endpoint_id,
                method=method,
                path=path,
                event=request.event,
                visibility=request.visibility,
                granted_scopes=request.granted_scopes,
                credential_kind=CredentialKind.APP_BROKER,
                body=body,
                now_epoch=now_epoch,
            )
        except GitHubHTTPRateLimitError as rate_err:
            if rate_err.http_status is not None:
                mark_dispatched()
            raise
        except Exception:
            mark_dispatched()
            raise
        mark_dispatched()
        return resp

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
                    return (
                        tuple(detail_links),
                        tuple(detail_cids),
                        tuple(detail_resolutions),
                        owner_cid,
                        readback_gets,
                        self._hold_on_pre_dispatch_abort(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            payload_sha256=detail.payload_sha256,
                            head_exc=head_exc,
                            operation_id=d_op_id,
                        ),
                    )

            self.mutation_bound.consume("write_intent_comment", "issue_comment")
            detail_effect_id: str | int | None = None
            detail_resp_body: Mapping[str, Any] | None = None
            attempt_dispatched = False
            try:
                detail_body_to_post = detail.posted_body
                detail_post_path = detail.effect_path

                def _mark_detail_dispatched() -> None:
                    nonlocal attempt_dispatched
                    attempt_dispatched = True

                def _post_detail_comment(ts: float) -> DualCredentialResponse:
                    return self._call_tracked_mutation(
                        mark_dispatched=_mark_detail_dispatched,
                        endpoint_id="write_intent_comment",
                        method="POST",
                        path=detail_post_path,
                        request=request,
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
                        wrap_head_verifier_abort=True,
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
            except _PreAttemptHeadVerifierAbort as hook_abort:
                if not attempt_dispatched:
                    return (
                        tuple(detail_links),
                        tuple(detail_cids),
                        tuple(detail_resolutions),
                        owner_cid,
                        readback_gets,
                        self._hold_on_pre_dispatch_abort(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            payload_sha256=detail.payload_sha256,
                            head_exc=hook_abort.error,
                            operation_id=d_op_id,
                        ),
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
                        blocker="lost_write_outcome_unverified",
                        missing_evidence=(
                            f"effect_verification:{d_op_id}:{detail.payload_sha256}",
                        ),
                    ),
                )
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
        """Execute v6 recovery and report usage from the authenticated PR ledger."""
        guard = (
            progress_guard
            if progress_guard is not None
            else NoProgressGuard(operation_id=request.operation_id)
        )
        snapshots: list[_CollectedLedger] = []
        journal = UsageJournal(
            UsageSubject(
                request.repository_id,
                request.pull_request,
                request.ownership_proof.pr_head_sha,
            ),
            request.operation_id,
            inline_allowed=lambda: (
                bool(snapshots)
                and self._usage_scan_can_fit(
                    snapshots[0].issue_comment_count + self.mutation_bound.max_writes,
                    remaining_writes=max(
                        0,
                        self.mutation_bound.max_writes
                        - self.mutation_bound.writes_attempted,
                    ),
                )
            ),
        )

        def retain_guard(restored: NoProgressGuard) -> None:
            nonlocal guard
            guard = restored

        token = usage_journal.set(journal)
        try:
            outcome = self._recover_and_publish(
                request,
                guard=guard,
                on_scan=snapshots.append,
                on_restore_guard=retain_guard,
                restore_progress=progress_guard is None,
            )
        finally:
            usage_journal.reset(token)

        def summary() -> dict[str, Any]:
            return recovery_usage_summary(
                journal,
                snapshots[0] if snapshots else None,
                request.provider_rates,
                operation=outcome.operation_id,
                repository=f"{request.owner}/{request.repo}",
                expected_app_id=request.expected_app_id,
                reported_total=outcome.operation_model_calls_total,
                reported_unknown=getattr(
                    outcome, "operation_model_calls_unknown", False
                ),
            )

        def flush() -> Mapping[str, Any]:
            if not snapshots:
                return summary()
            # The initial owned scan includes all heads on this PR. Bound its
            # retained supplemental inventory to one ordinary REST page.
            retained = 0
            for comment_id, body in snapshots[0].usage_comments:
                if journal.read_body(body, comment_id=comment_id):
                    retained += 1
            self._flush_usage_overflow(
                request,
                guard,
                journal,
                retained=retained,
                scanned_comments=snapshots[0].issue_comment_count,
            )
            return summary()

        if journal.overflow and request.has_active_write_lease:
            if request.defer_usage_overflow is None:
                try:
                    usage = flush()
                except Exception:
                    usage = summary()
                return replace(outcome, provider_usage=usage)
            request.defer_usage_overflow(outcome.operation_id, flush)
        return replace(outcome, provider_usage=summary())

    def _usage_scan_can_fit(
        self, comment_count: int, *, appends: int = 0, remaining_writes: int = 0
    ) -> bool:
        quota = self.client.workflow_quota
        remaining = quota.remaining
        if remaining is None:
            remaining = quota.limit - quota.observed_requests
        # Preserve room for the other authoritative workflow reads observed
        # during recovery, including the companion review scan and PR binding.
        # The append fence uses the App credential and coordinator.
        # Only its adaptive readback spends workflow-token quota.
        scan_bound = rest_scan_request_bound(comment_count)
        workflow_required = scan_bound + self.client.workflow_core_non_comment_reads
        if workflow_required > min(quota.limit, remaining):
            return False
        if self.usage_caller_allowance is None:
            return True
        coordinator_cb = getattr(self, "usage_coordinator_requests", None)
        coordinator_reserve = coordinator_cb() if coordinator_cb is not None else 0
        caller_non_scan = (
            max(
                self.client.workflow_core_non_comment_reads,
                getattr(self.client, "non_comment_requests", 0),
            )
            + coordinator_reserve
        )
        # The hosted write fence needs a GitHub read and a two-request
        # coordinator exchange. Each append or remaining write adds its POST.
        return (
            scan_bound
            + caller_non_scan
            + (max(remaining_writes, 0) + max(appends, 0)) * 4
            <= self.usage_caller_allowance()
        )

    def _flush_usage_overflow(
        self,
        request: RecoveryRequest,
        guard: NoProgressGuard,
        journal: UsageJournal,
        *,
        retained: int,
        scanned_comments: int,
    ) -> None:
        """Settle optional usage appends without changing publication recovery."""
        started_at = float(self.now_fn())
        flush_deadline = started_at + USAGE_FLUSH_MAX_SECONDS
        margin_ms = (
            max(
                request.clock_margin_ms if type(request.clock_margin_ms) is int else 0,
                0,
            )
            + USAGE_FLUSH_RELEASE_MARGIN_MS
        )
        if type(request.token_expires_at_ms) is int and request.token_expires_at_ms > 0:
            flush_deadline = min(
                flush_deadline, (request.token_expires_at_ms - margin_ms) / 1000.0
            )
        remaining_job = getattr(self, "remaining_job_seconds", None)
        if not isinstance(remaining_job, bool) and isinstance(
            remaining_job, (int, float)
        ):
            flush_deadline = min(
                flush_deadline,
                started_at
                + float(remaining_job)
                - (USAGE_FLUSH_RELEASE_MARGIN_MS / 1000.0),
            )

        def has_flush_time() -> bool:
            return float(self.now_fn()) < flush_deadline

        def bounded_readback_execute(
            *args: Any, **kwargs: Any
        ) -> DualCredentialResponse:
            remaining_s = flush_deadline - float(self.now_fn())
            if remaining_s <= 0:
                raise TimeoutError("usage flush deadline reached")
            kwargs["timeout_seconds"] = max(1.0, min(30.0, remaining_s))
            return self.client.execute(*args, **kwargs)

        path = f"/repos/{request.owner}/{request.repo}/issues/{request.pull_request}/comments"
        endpoint = "write_intent_comment"
        fenced_request = (
            replace(request, clock_margin_ms=margin_ms)
            if isinstance(request, RecoveryRequest)
            else request
        )
        fence = self._make_write_pre_attempt_hook(
            request=fenced_request,
            guard=guard,
            prior_durable_hint=None,
            endpoint_id=endpoint,
            target_path=path,
        )

        def owns_body(data: object, body: str) -> bool:
            return (
                isinstance(data, Mapping)
                and type(data.get("id")) is int
                and data["id"] > 0
                and data.get("body") == body
                and verify_app_authored_record(
                    data,
                    expected_app_id=request.expected_app_id,
                    expected_bot_login=request.expected_bot_login,
                    expected_bot_user_id=request.expected_bot_user_id,
                )
            )

        def append(body: str) -> int | None:
            if not has_flush_time():
                return None
            fence()
            if not has_flush_time():
                return None
            self.mutation_bound.consume(endpoint, "provider_usage")
            try:
                response = self.client.execute(
                    endpoint,
                    method="POST",
                    path=path,
                    event=request.event,
                    visibility=request.visibility,
                    granted_scopes=request.granted_scopes,
                    credential_kind=CredentialKind.APP_BROKER,
                    body={"body": body},
                    timeout_seconds=max(
                        1.0, min(30.0, flush_deadline - float(self.now_fn()))
                    ),
                    now_epoch=self.now_fn(),
                )
            except (
                TimeoutError,
                ConnectionError,
                GitHubHTTPTransientError,
                GitHubHTTPResponseTooLargeError,
                GitHubResponseTooLargeError,
            ):
                pass
            else:
                if response.status == 201 and owns_body(response.body, body):
                    return int(response.body["id"])
                if 400 <= response.status < 500:
                    return None
            # A lost response may follow a successful append. Only a matching
            # App-authored comment settles it. Never POST again on this path.
            if not has_flush_time():
                return None
            scan = self.paginator.scan_rest(
                endpoint_id="pr_issue_comments",
                path=f"{path}?per_page=100",
                event=request.event,
                visibility=request.visibility,
                granted_scopes=request.granted_scopes,
                progress_guard=guard,
                phase_name="rescan_usage_append",
                now_epoch=self.now_fn(),
                execute_fn=bounded_readback_execute,
            )
            return next(
                (
                    int(item.payload["id"])
                    for item in scan.records
                    if owns_body(item.payload, body)
                ),
                None,
            )

        for line in dict.fromkeys(journal.overflow):
            if line in journal.lines:
                continue
            if retained + 2 > REST_PAGE_SIZE or not has_flush_time():
                return
            # After publication the attempted writes bound new comments.
            comment_count = scanned_comments + self.mutation_bound.writes_attempted + 2
            if not self._usage_scan_can_fit(comment_count, appends=2):
                return
            comments = journal.subject.append_comments(line)
            if comments is None:
                continue
            intent_body, part_body = comments
            if len(part_body.encode("utf-8")) > MAX_MARKER_ENCODED_BYTES:
                if len(line.encode("utf-8")) > MAX_MARKER_ENCODED_BYTES:
                    continue
                part_body = line
            intent_marker = standalone_usage_marker(intent_body)
            # Apply the rollback writer's retention predicate before either POST.
            if intent_marker is None or standalone_usage_marker(part_body) is None:
                continue
            try:
                if intent_marker in journal.standalone:
                    return
                intent_id = append(intent_body)
                if intent_id is None:
                    return
                journal.read_body(intent_body, comment_id=intent_id)
                comment_count = (
                    scanned_comments + self.mutation_bound.writes_attempted + 1
                )
                if not has_flush_time() or not self._usage_scan_can_fit(
                    comment_count, appends=1
                ):
                    return
                part_id = append(part_body)
                if part_id is None:
                    return
            except Exception:
                # An unsettled reporting append leaves its source incomplete.
                return
            journal.read_body(part_body, comment_id=part_id)
            retained += 2

    def _recover_and_publish(
        self,
        request: RecoveryRequest,
        *,
        guard: NoProgressGuard,
        on_scan: Callable[[_CollectedLedger], None],
        on_restore_guard: Callable[[NoProgressGuard], None],
        restore_progress: bool,
    ) -> RecoveryOutcome:
        if (request.slot_key is not None or request.owner_marker is not None) and (
            request.generation is None or request.generation < 1
        ):
            raise StaleWriterOwnershipError(
                "v6 pilot recovery requires a positive coordinator generation",
                diagnostic="v6_lease_slot_continuity_unproved",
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
            on_scan(collected)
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
                if restore_progress:
                    guard = NoProgressGuard.from_advisory_hint(
                        persisted_hint,
                        max_stall_steps=guard.max_stall_steps,
                        max_transient_retries=guard.max_transient_retries,
                    )
                    on_restore_guard(guard)
                else:
                    guard.stall_count = max(
                        guard.stall_count, persisted_hint.stall_count
                    )
                    guard.transient_error_count = max(
                        guard.transient_error_count,
                        persisted_hint.transient_error_count,
                    )
                guard.ensure_not_stalled()

            from .result_persistence_flow import publication_owner_login

            validated_owners: tuple[OwnerMarkerRecord, ...] = ()
            lineage_login = request.expected_bot_login or publication_owner_login(
                collected, request.expected_app_id
            )
            if request.slot_key is not None and lineage_login is not None:
                try:
                    validated_owners = validate_owner_lineage(
                        app_marker_comments,
                        slot_key=request.slot_key,
                        repository_id=request.repository_id,
                        pull_request=request.pull_request,
                        app_login=lineage_login,
                        mac_verifier=request.mac_verifier,
                    )
                except V6LedgerIntegrityError as exc:
                    verifying_inventory = request.recovered_inventory_hold is not None
                    return self._finalize_hold(
                        request=replace(request, emit_durable_hold_on_pr=False)
                        if verifying_inventory
                        else request,
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="unresolved_durable_hold"
                        if verifying_inventory
                        else exc.diagnostic or "v6_lease_slot_continuity_unproved",
                        missing_evidence=(str(exc),),
                    )

            op_calls_total, op_calls_unknown, _ = (
                _facade()._summarize_operation_provider_calls(
                    collected, operation_id=request.operation_id
                )
            )
            summary = reconcile_immutable_records(intents, receipts)
            from .inventory_hold_recovery import (
                prove_check_only_preplan_hold,
                prove_inventory_hold,
            )
            from .result_persistence_flow import (
                PublicationReplay,
                recover_publication_candidate,
            )
            from .result_persistence_recovery import (
                settled_publication_recovery,
                superseded_unrecoverable_result_persistence_hold,
            )

            inventory_holds = [
                h for h in holds if h.reason_code in PREPLAN_HOLD_REASONS
            ]
            if inventory_holds or request.recovered_inventory_hold is not None:
                target_hold_gen = (
                    request.generation - 1 if request.generation is not None else None
                )
                matching_inventory_holds = (
                    [h for h in inventory_holds if h.generation == target_hold_gen]
                    if target_hold_gen is not None
                    else inventory_holds
                )
                inventory_hold: DurableHoldRecord | None = None
                check_only_owner: OwnerMarkerRecord | None = None
                if len(matching_inventory_holds) == 1:
                    inventory_hold = matching_inventory_holds[0]
                elif (
                    target_hold_gen is not None
                    and not matching_inventory_holds
                    and request.recovered_inventory_hold is not None
                    and validated_owners
                    and validated_owners[-1].generation == target_hold_gen
                ):
                    check_only_owner = validated_owners[-1]
                elif request.recovered_inventory_hold is None and inventory_holds:
                    inventory_hold = (
                        inventory_holds[0]
                        if len(inventory_holds) == 1
                        else max(inventory_holds, key=lambda h: h.generation)
                    )
                inventory_review_comments: tuple[PaginatedRecord, ...] = ()
                if inventory_hold is not None or check_only_owner is not None:
                    rc_res = self.paginator.scan_rest(
                        endpoint_id="pr_review_comments",
                        path=(
                            f"/repos/{request.owner}/{request.repo}/pulls/"
                            f"{request.pull_request}/comments?per_page=100"
                        ),
                        event=request.event,
                        visibility=request.visibility,
                        granted_scopes=request.granted_scopes,
                        progress_guard=guard,
                        phase_name="inventory_hold_review_comments",
                        now_epoch=self.now_fn(),
                        execute_fn=self._throttled_page_executor(
                            request=request, guard=guard, prior_hint=prior_hint
                        ),
                    )
                    inventory_review_comments = rc_res.records
                if inventory_hold is not None:
                    witness = prove_inventory_hold(
                        collected,
                        inventory_hold,
                        request=request,
                        owners=validated_owners,
                        comments=comment_records,
                        reviews=review_records,
                        review_comments=inventory_review_comments,
                        client=self.client,
                        now=self.now_fn(),
                    )
                elif check_only_owner is not None:
                    witness = prove_check_only_preplan_hold(
                        collected,
                        check_only_owner,
                        request=request,
                        owners=validated_owners,
                        comments=comment_records,
                        reviews=review_records,
                        review_comments=inventory_review_comments,
                        client=self.client,
                        now=self.now_fn(),
                    )
                else:
                    witness = None
                if witness is None or (
                    request.recovered_inventory_hold is not None
                    and witness != request.recovered_inventory_hold
                ):
                    return self._finalize_hold(
                        request=replace(request, emit_durable_hold_on_pr=False),
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="unresolved_durable_hold",
                        missing_evidence=("inventory_hold_witness",),
                        operation_model_calls_total=op_calls_total,
                        operation_model_calls_unknown=op_calls_unknown,
                    )

            replay: PublicationReplay | None = None
            if request.recovered_publication_hold is not None:

                def source_context(
                    source_was_rescan: bool,
                ) -> V6FreshAnalysisContext | None:
                    loader = (
                        request.fresh_analysis_context_loader_no_prior
                        if source_was_rescan
                        else request.fresh_analysis_context_loader
                    )
                    return loader() if loader is not None else None

                if request.review_remaining and request.has_active_write_lease:
                    for old_hold in holds:
                        if (
                            request.generation is None
                            or old_hold.generation >= request.generation
                            or old_hold.slot_key != request.slot_key
                        ):
                            continue
                        candidate = recover_publication_candidate(
                            collected,
                            old_hold,
                            request=request,
                            validated_owners=validated_owners,
                            load_context=source_context,
                        )
                        if (
                            candidate is not None
                            and candidate.fingerprint
                            == request.recovered_publication_hold
                        ):
                            replay = candidate
                            break
                if replay is None:
                    return self._finalize_hold(
                        request=replace(request, emit_durable_hold_on_pr=False),
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="unresolved_durable_hold",
                        missing_evidence=("original_publication_witness",),
                    )
            delivery_scope: dict[str, str | None] = (
                dict(request.current_scope) if request.current_scope is not None else {}
            )
            for _scope_field in (
                "base_sha",
                "merge_base_sha",
                "inventory_sha256",
                "policy_digest",
                "configuration_digest",
            ):
                _scope_val = getattr(request, _scope_field)
                if _scope_val is not None:
                    delivery_scope[_scope_field] = _scope_val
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
                        h in inventory_holds
                        or (replay is not None and replay.hold == h)
                        or (
                            h.reason_code == "ambiguous_write_outcome"
                            and settled_publication_recovery(
                                collected,
                                h,
                                request=request,
                                validated_owners=validated_owners,
                            )
                        )
                        or (
                            h.reason_code == "ambiguous_write_outcome"
                            and lineage_login is not None
                            and superseded_unrecoverable_result_persistence_hold(
                                collected,
                                h,
                                request=request,
                                validated_owners=validated_owners,
                                max_generation=request.generation - 1,
                                current_head_sha=request.ownership_proof.pr_head_sha,
                                operation_id=request.operation_id,
                                fresh_pull_request_review=request.fresh_pull_request_review,
                                allow_same_head_rescan=request.full_rescan,
                                current_scope=delivery_scope or None,
                            )
                            is not None
                        )
                        or collected.prior_analysis_hold(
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
                            native_reviews=review_records,
                            expected_app_id=request.expected_app_id,
                            expected_bot_login=request.expected_bot_login,
                            expected_bot_user_id=request.expected_bot_user_id,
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
            if replay is not None:
                # No provider entry in this branch. Record the original result under the
                # authorized successor, never POST an uncertain predecessor record again.
                effective_request = replay.request
                existing = (
                    any(
                        r.operation_id == request.operation_id
                        for r in unresolved_results
                    )
                    or any(
                        m.operation_id == request.operation_id for m in result_manifests
                    )
                    or any(p.operation_id == request.operation_id for p in result_parts)
                )
                if not existing and existing_intent is None:
                    if owner_cid is None:
                        owner_cid = self._persist_owner_marker_if_needed(
                            request=effective_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            existing_owners=owners,
                            comment_ids_by_record_id=comment_ids_by_record_id,
                        )
                    try:
                        (
                            unresolved_results,
                            result_parts,
                            result_manifests,
                            comment_ids_by_record_id,
                        ) = self._persist_initial_result(
                            request=effective_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            collected=collected,
                            findings_tuple=tuple(
                                dict(row) for row in replay.result.findings_payload
                            ),
                            raw_digests=replay.result.required_evidence_digests,
                            recovered_from=replay.hold,
                        )
                    except (
                        _AmbiguousWriteOutcomeError,
                        TimeoutError,
                        ConnectionError,
                        GitHubHTTPTransientError,
                    ):
                        return self._finalize_hold(
                            request=effective_request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker="ambiguous_write_outcome",
                            missing_evidence=(
                                f"publication_recovery_checkpoint:{replay.hold.record_id}",
                            ),
                        )
                validated = self._validate_pr_resident_result(
                    request=effective_request,
                    unresolved_results=unresolved_results,
                    result_parts=result_parts,
                    result_manifests=result_manifests,
                    comment_ids_by_record_id=comment_ids_by_record_id,
                )
                if isinstance(validated, UnresolvedResultRecord) and (
                    validated.payload_sha256 != replay.result.payload_sha256
                    or validated.required_evidence_digests
                    != replay.result.required_evidence_digests
                ):
                    return self._finalize_hold(
                        request=effective_request,
                        guard=guard,
                        prior_hint=prior_hint,
                        blocker="unresolved_durable_hold",
                        missing_evidence=("successor_publication_result_mismatch",),
                    )
            elif (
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
                        with capture_provider_usage(
                            "mention"
                            if _MENTION_EFFECT.fullmatch(request.operation_id)
                            else "primary",
                        ) as mention_usage:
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
                                raw_findings, raw_digests = (
                                    request.initial_result_loader()
                                )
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
                        # Preserve uncertainty in the durable hold. Only the
                        # bare retained-result marker attests to zero calls.
                        if used is None:
                            missing_result = f"{_MISSING_MENTION_AFTER_CALLS}unknown"
                        elif used > 0:
                            missing_result = f"{_MISSING_MENTION_AFTER_CALLS}{used}"
                        else:
                            missing_result = "retained_mention_result"
                        return self._finalize_hold(
                            request=request,
                            guard=guard,
                            prior_hint=prior_hint,
                            blocker=getattr(exc, "diagnostic", None)
                            or "v6_mention_analysis_failed",
                            model_calls_started=started,
                            operation_model_calls_total=used,
                            missing_evidence=(missing_result,),
                            operation_model_calls_unknown=used is None,
                            usage_rows=mention_usage.take(),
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
                            usage_rows=mention_usage.take(),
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
                    return self._hold_on_pre_dispatch_abort(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        payload_sha256=payload_sha256,
                        head_exc=head_exc,
                    )

            self.mutation_bound.consume(request.effect_endpoint_id, request.effect_kind)
            effect_id: str | int | None = None
            reconciled_after_lost_write = False
            attempt_dispatched = False
            try:

                def _mark_main_dispatched() -> None:
                    nonlocal attempt_dispatched
                    attempt_dispatched = True

                def _post_main_effect(ts: float) -> DualCredentialResponse:
                    return self._call_tracked_mutation(
                        mark_dispatched=_mark_main_dispatched,
                        endpoint_id=request.effect_endpoint_id,
                        method=request.effect_method,
                        path=effect_path,
                        request=request,
                        body=effect_payload,
                        now_epoch=ts,
                    )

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
                        wrap_head_verifier_abort=True,
                    ),
                    call_fn=_post_main_effect,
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
            except _PreAttemptHeadVerifierAbort as hook_abort:
                if not attempt_dispatched:
                    return self._hold_on_pre_dispatch_abort(
                        request=request,
                        guard=guard,
                        prior_hint=prior_hint,
                        payload_sha256=payload_sha256,
                        head_exc=hook_abort.error,
                    )
                return self._finalize_hold(
                    request=request,
                    guard=guard,
                    prior_hint=prior_hint,
                    blocker="lost_write_outcome_unverified",
                    missing_evidence=(
                        f"effect_verification:{request.operation_id}:{payload_sha256}",
                    ),
                )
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
