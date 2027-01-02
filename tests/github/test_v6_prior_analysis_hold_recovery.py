"""Regression tests for clearing prior-head analysis holds on subsequent head pushes."""

from __future__ import annotations

import copy
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import patch

from review_sensei_github.v6_coordinator_client import (
    V6CoordinatorClient,
    build_v6_slot_key,
)
from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_pagination import PaginatedRecord
from review_sensei_github.v6_pilot_runner import V6PilotRunConfig, V6PilotRunner
from review_sensei_github.v6_recovery_engine import (
    TakeoverReconciliationResult,
    V6RecoveryEngine,
)
from review_sensei_github.v6_recovery_ledger import (
    BATCH_CHECKPOINT_ID_PREFIX,
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    DurableHoldRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
    record_to_dict,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient
from review_sensei_github.v6_workflow_event import WorkflowOperation

from review_sensei.models import ProviderResponse, ReviewComment, ReviewResult
from review_sensei.outcomes import RunOutcome
from review_sensei.service import ReviewRun, ReviewService
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    BOT_LOGIN,
    BOT_USER_ID,
    HEAD_A,
    HEAD_B,
    INSTALLATION_ID,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
    WORKFLOW_SHA,
    _make_owner_record,
    _ScriptedTransport,
    _SimulatedCoordinatorStore,
    _SimulatedPRSurface,
)
from tests.github.test_v6_restartable_batching_and_delivery import (
    _git,
    _load_real_repo_into_transport,
)
from tests.github.test_v6_wave2b_integration import _Wave2BHarness


def _build_batch_plan(
    *,
    operation_id: str,
    head_sha: str = HEAD_A,
    batch_ids: tuple[str, ...] = ("batch-001-de3a16b316e9",),
) -> tuple[BatchPlanRecord, str, dict[str, str]]:
    batches = tuple(
        {
            "batch_id": batch_id,
            "primary_hunk_ids": [f"src/{batch_id}.py#h0"],
        }
        for batch_id in batch_ids
    )
    plan = BatchPlanRecord(
        record_id=f"batch-plan:{operation_id}:{head_sha[:12]}",
        operation_id=operation_id,
        base_sha="0" * 40,
        merge_base_sha="0" * 40,
        pr_head_sha=head_sha,
        inventory_sha256="d" * 64,
        policy_digest="e" * 64,
        configuration_digest="f" * 64,
        batches=batches,
        max_provider_calls=4,
    )
    plan_sha = canonical_sha256(record_to_dict(plan))
    prompts = {b["batch_id"]: canonical_sha256(dict(b)) for b in plan.batches}
    return plan, plan_sha, prompts


class PriorAnalysisHoldRecoveryTests(unittest.TestCase):
    def _setup_prior_hold_pr(
        self,
        *,
        operation_id: str = "op-gen7",
        batch_ids: tuple[str, ...] = ("batch-001-de3a16b316e9",),
        target_batch_id: str = "batch-001-de3a16b316e9",
        attempt_no: int = 1,
        attempt_record_id: str | None = None,
        attempt_status: str = "failed",
        attempt_calls: int = 0,
        attempt_diagnostic: str = "v6_batch_continuation_unverified",
        include_attempt: bool = True,
        hold_reason_code: str = "v6_batch_continuation_unverified",
        hold_missing_evidence: tuple[str, ...] | None = None,
        extra_records: tuple[Any, ...] = (),
        live_head_sha: str = HEAD_B,
    ) -> tuple[_SimulatedPRSurface, str, int, BatchAttemptRecord, str]:
        pr = _SimulatedPRSurface(head_sha=live_head_sha)
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        owner = _make_owner_record(
            slot_key=slot_key,
            operation_id=operation_id,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        pr.add_comment(format_v6_record_marker(owner), is_app=True)
        plan, plan_sha, prompts = _build_batch_plan(
            operation_id=operation_id, head_sha=HEAD_A, batch_ids=batch_ids
        )
        pr.add_comment(format_v6_record_marker(plan), is_app=True)
        for bid in batch_ids:
            dispatch = BatchDispatchRecord(
                record_id=f"batch-dispatch:{operation_id}:{bid}:1",
                operation_id=operation_id,
                generation=1,
                batch_id=bid,
                attempt=1,
                plan_sha256=plan_sha,
                prompt_sha256=prompts[bid],
            )
            pr.add_comment(format_v6_record_marker(dispatch), is_app=True)
        attempt = BatchAttemptRecord(
            record_id=attempt_record_id
            or f"batch-attempt:{operation_id}:{HEAD_A[:12]}:{target_batch_id}:{attempt_no}",
            operation_id=operation_id,
            batch_id=target_batch_id,
            attempt=attempt_no,
            plan_sha256=plan_sha,
            status=attempt_status,
            provider_calls=attempt_calls,
            diagnostic=attempt_diagnostic,
        )
        if include_attempt:
            pr.add_comment(format_v6_record_marker(attempt), is_app=True)
        for extra in extra_records:
            pr.add_comment(format_v6_record_marker(extra), is_app=True)
        hold = DurableHoldRecord(
            record_id=f"hold:{operation_id}:1:1",
            operation_id=operation_id,
            slot_key=slot_key,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
            held_at=owner.acquired_at,
            reason_code=hold_reason_code,
            missing_evidence=hold_missing_evidence
            if hold_missing_evidence is not None
            else (
                f"batch_attempt:{target_batch_id}:attempt:{attempt_no}:calls:{attempt_calls}:status:{attempt_status}",
            ),
        )
        hold_cid = pr.add_comment(format_v6_record_marker(hold), is_app=True)["id"]
        return pr, slot_key, hold_cid, attempt, plan_sha

    def _reconcile_takeover(
        self,
        pr: _SimulatedPRSurface,
        *,
        slot_key: str,
        current_head_sha: str = HEAD_B,
        operation_id: str = "op-gen8-head-b",
        old_generation: int = 1,
        old_lease_epoch: int = 1,
        fresh_pull_request_review: bool = True,
        allow_same_head_rescan: bool = False,
        allow_same_head_review_remaining: bool = False,
        expected_bot_login: str | None = BOT_LOGIN,
        expected_bot_user_id: int | None = BOT_USER_ID,
    ) -> TakeoverReconciliationResult:
        ro_client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            broker_app_transport=_ScriptedTransport(
                lambda _c: (
                    500,
                    {},
                    {"message": "read-only takeover must not call app"},
                )
            ),
        )
        return V6RecoveryEngine(ro_client).reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            slot_key=slot_key,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            old_generation=old_generation,
            old_lease_epoch=old_lease_epoch,
            expected_app_id=APP_ID,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
            operation_id=operation_id,
            current_head_sha=current_head_sha,
            fresh_pull_request_review=fresh_pull_request_review,
            allow_same_head_rescan=allow_same_head_rescan,
            allow_same_head_review_remaining=allow_same_head_review_remaining,
        )

    def test_historical_zero_call_mention_hold_survives_an_orphaned_generation(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_engine import _CollectedLedger

        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        mention_op = f"v6:{REPO_ID}:{PR_NUMBER}:issue_reply:501"
        hold_owner = _make_owner_record(
            slot_key=slot_key,
            operation_id=mention_op,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        hold = DurableHoldRecord(
            record_id=f"hold:{mention_op}:1:1",
            slot_key=slot_key,
            generation=1,
            lease_epoch=1,
            operation_id=mention_op,
            pr_head_sha=HEAD_A,
            reason_code="v6_reassessment_target_not_pending",
            missing_evidence=("retained_mention_result",),
            held_at="2026-10-09T00:00:01Z",
            resolved_by_record_id=None,
        )
        later_owner = _make_owner_record(
            slot_key=slot_key,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_B[:12]}:pr_review_publish",
            generation=2,
            lease_epoch=2,
            pr_head_sha=HEAD_B,
        )
        ledger = _CollectedLedger(
            owners=(hold_owner, later_owner),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(hold,),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=12,
            comment_ids_by_record_id={
                hold_owner.record_id: 10,
                hold.record_id: 11,
                later_owner.record_id: 12,
            },
            owner_comment_ids_by_generation={1: 10, 2: 12},
        )
        current_op = f"v6:{REPO_ID}:{PR_NUMBER}:command:503"

        def settled(
            candidate: _CollectedLedger,
            candidate_hold: DurableHoldRecord,
            *,
            generation: int = 3,
        ) -> bool:
            return candidate.prior_analysis_hold(
                candidate_hold,
                slot_key=slot_key,
                generation=generation,
                head_sha=HEAD_B,
                operation_id=current_op,
                fresh_pull_request_review=False,
            )

        # Generation 3 was reserved but never wrote an owner marker. The
        # generation 2 owner still proves that the zero-call hold was passed.
        self.assertTrue(settled(ledger, hold))
        next_owner = _make_owner_record(
            slot_key=slot_key,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:502",
            generation=3,
            lease_epoch=3,
            pr_head_sha=HEAD_B,
        )
        continuous = replace(ledger, owners=(hold_owner, later_owner, next_owner))
        self.assertTrue(settled(continuous, hold, generation=4))
        gap = replace(ledger, owners=(hold_owner, next_owner))
        self.assertFalse(settled(gap, hold, generation=4))
        other_slot = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER + 1,
        )
        foreign_latest = replace(
            ledger,
            owners=(hold_owner, later_owner, replace(next_owner, slot_key=other_slot)),
        )
        self.assertFalse(settled(foreign_latest, hold, generation=4))
        self.assertFalse(settled(replace(ledger, owners=(hold_owner,)), hold))
        self.assertFalse(
            settled(
                replace(
                    ledger, owners=(hold_owner, replace(later_owner, generation=4))
                ),
                hold,
            )
        )
        self.assertFalse(
            settled(
                replace(
                    ledger,
                    owners=(
                        hold_owner,
                        replace(
                            later_owner,
                            slot_key=other_slot,
                        ),
                    ),
                ),
                hold,
            )
        )
        self.assertFalse(
            settled(
                replace(
                    ledger,
                    owners=(hold_owner, replace(later_owner, operation_id=current_op)),
                ),
                hold,
            )
        )
        self.assertFalse(
            settled(
                replace(
                    ledger,
                    intents=(
                        WriteIntentRecord(
                            record_id=f"intent:{mention_op}:1",
                            operation_id=mention_op,
                            effect_kind="issue_reply",
                            payload_sha256="a" * 64,
                            pr_head_sha=HEAD_A,
                            writer_epoch=1,
                            generation=1,
                            target_location=f"/repos/acme/widgets/issues/{PR_NUMBER}/comments",
                            target_digest="b" * 64,
                        ),
                    ),
                ),
                hold,
            )
        )
        unknown = replace(
            hold,
            missing_evidence=("retained_mention_result:after_provider_calls:unknown",),
        )
        self.assertFalse(settled(replace(ledger, holds=(unknown,)), unknown))

        pr = _SimulatedPRSurface(head_sha=HEAD_B)
        for record in (hold_owner, hold, later_owner):
            pr.add_comment(format_v6_record_marker(record), is_app=True)
        recon = self._reconcile_takeover(
            pr,
            slot_key=slot_key,
            operation_id=current_op,
            old_generation=3,
            old_lease_epoch=3,
            fresh_pull_request_review=False,
        )
        self.assertIsNone(recon.blocker)
        pr_without_successor = _SimulatedPRSurface(head_sha=HEAD_B)
        for record in (hold_owner, hold):
            pr_without_successor.add_comment(
                format_v6_record_marker(record), is_app=True
            )
        blocked = self._reconcile_takeover(
            pr_without_successor,
            slot_key=slot_key,
            operation_id=current_op,
            old_generation=3,
            old_lease_epoch=3,
            fresh_pull_request_review=False,
        )
        self.assertEqual(blocked.blocker, "unresolved_durable_hold")
        pr_with_gap = _SimulatedPRSurface(head_sha=HEAD_B)
        for record in (hold_owner, hold, next_owner):
            pr_with_gap.add_comment(format_v6_record_marker(record), is_app=True)
        blocked_gap = self._reconcile_takeover(
            pr_with_gap,
            slot_key=slot_key,
            operation_id=current_op,
            old_generation=4,
            old_lease_epoch=4,
            fresh_pull_request_review=False,
        )
        self.assertEqual(blocked_gap.blocker, "unresolved_durable_hold")

    def test_internal_ownerless_gap_requires_receipted_review_reentry(self) -> None:
        from review_sensei_github.v6_recovery_engine import (
            _CollectedLedger,
            _effect_tag,
            _NativeReviewWriter,
        )

        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        mention_op = f"v6:{REPO_ID}:{PR_NUMBER}:issue_reply:501"
        hold_owner = _make_owner_record(
            slot_key=slot_key,
            operation_id=mention_op,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        hold = DurableHoldRecord(
            record_id=f"hold:{mention_op}:1:1",
            slot_key=slot_key,
            generation=1,
            lease_epoch=1,
            operation_id=mention_op,
            pr_head_sha=HEAD_A,
            reason_code="v6_reassessment_target_not_pending",
            missing_evidence=("retained_mention_result",),
            held_at="2026-12-01T08:00:00Z",
        )
        owner2 = _make_owner_record(
            slot_key=slot_key,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:502",
            generation=2,
            lease_epoch=2,
            pr_head_sha=HEAD_A,
        )
        review_op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_B[:12]}:pr_review_publish"
        owner4 = _make_owner_record(
            slot_key=slot_key,
            operation_id=review_op,
            generation=4,
            lease_epoch=4,
            pr_head_sha=HEAD_B,
        )
        intent4 = WriteIntentRecord(
            record_id=f"intent:{review_op}:4",
            operation_id=review_op,
            writer_epoch=4,
            generation=4,
            pr_head_sha=HEAD_B,
            effect_kind="pr_review_publish",
            payload_sha256="a" * 64,
            target_digest="b" * 64,
        )
        receipt4 = CompletionReceiptRecord(
            record_id=f"receipt:{review_op}:4",
            operation_id=review_op,
            writer_epoch=4,
            github_effect_id=6004,
            payload_sha256="a" * 64,
            completed_at="2026-12-01T08:01:00Z",
        )
        ledger = _CollectedLedger(
            owners=(hold_owner, owner2, owner4),
            intents=(intent4,),
            receipts=(receipt4,),
            non_submissions=(),
            holds=(hold,),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={
                intent4: _NativeReviewWriter(APP_ID, BOT_USER_ID, BOT_LOGIN)
            },
            anchor_comment_id=42,
            comment_ids_by_record_id={
                hold_owner.record_id: 10,
                hold.record_id: 11,
                owner2.record_id: 20,
                owner4.record_id: 40,
                intent4.record_id: 41,
                receipt4.record_id: 42,
            },
            owner_comment_ids_by_generation={1: 10, 2: 20, 4: 40},
        )
        review_payload = _SimulatedPRSurface(head_sha=HEAD_B).add_review(
            f"Review body\n\n{_effect_tag(review_op, intent4.payload_sha256)}",
            commit_id=HEAD_B,
            review_id=receipt4.github_effect_id,
        )
        native_review = PaginatedRecord(
            record_id=receipt4.github_effect_id,
            content_sha256=canonical_sha256(review_payload),
            payload=review_payload,
        )

        def settled(
            candidate: _CollectedLedger,
            generation: int = 5,
            native_reviews: tuple[PaginatedRecord, ...] = (native_review,),
            expected_bot_login: str | None = BOT_LOGIN,
            expected_bot_user_id: int | None = BOT_USER_ID,
        ) -> bool:
            return candidate.prior_analysis_hold(
                hold,
                slot_key=slot_key,
                generation=generation,
                head_sha=HEAD_B,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:503",
                fresh_pull_request_review=False,
                native_reviews=native_reviews,
                expected_app_id=APP_ID,
                expected_bot_login=expected_bot_login,
                expected_bot_user_id=expected_bot_user_id,
            )

        # The generation-3 owner is absent, but generation 4 has an ordered,
        # authenticated review intent and completion receipt after re-entry.
        self.assertTrue(settled(ledger))
        self.assertTrue(
            settled(ledger, expected_bot_login=None, expected_bot_user_id=None)
        )
        self.assertFalse(
            settled(
                replace(ledger, review_writers={}),
                expected_bot_login=None,
                expected_bot_user_id=None,
            )
        )
        self.assertFalse(settled(ledger, expected_bot_login="other[bot]"))
        self.assertFalse(settled(ledger, expected_bot_login=BOT_LOGIN.swapcase()))
        self.assertFalse(settled(ledger, expected_bot_user_id=BOT_USER_ID + 1))
        self.assertFalse(settled(ledger, native_reviews=()))
        foreign_review_payload = copy.deepcopy(review_payload)
        foreign_review_payload["user"]["id"] = BOT_USER_ID + 1
        self.assertFalse(
            settled(
                ledger,
                native_reviews=(
                    PaginatedRecord(
                        record_id=receipt4.github_effect_id,
                        content_sha256=canonical_sha256(foreign_review_payload),
                        payload=foreign_review_payload,
                    ),
                ),
            )
        )
        self.assertFalse(settled(replace(ledger, receipts=())))
        self.assertFalse(
            settled(replace(ledger, receipts=(replace(receipt4, writer_epoch=3),)))
        )
        self.assertFalse(
            settled(
                replace(ledger, receipts=(replace(receipt4, github_effect_id=6005),))
            )
        )
        self.assertFalse(
            settled(
                replace(ledger, receipts=(replace(receipt4, payload_sha256="c" * 64),))
            )
        )
        self.assertFalse(
            settled(
                replace(
                    ledger,
                    comment_ids_by_record_id={
                        **ledger.comment_ids_by_record_id,
                        receipt4.record_id: 39,
                    },
                )
            )
        )
        gap_intent = replace(
            intent4,
            record_id="intent:gap:3",
            operation_id="gap",
            generation=3,
            writer_epoch=3,
        )
        self.assertFalse(settled(replace(ledger, intents=(intent4, gap_intent))))
        self.assertFalse(
            settled(
                replace(
                    ledger,
                    holds=(hold, replace(hold, record_id="hold:gap:3", generation=3)),
                )
            )
        )
        owner6 = replace(owner4, record_id="owner:later:6", generation=6, lease_epoch=6)
        self.assertFalse(
            settled(replace(ledger, owners=(*ledger.owners, owner6)), generation=7)
        )

        def takeover(
            *,
            native_review: bool,
            intent_is_app: bool = True,
            expected_bot_login: str | None = None,
            expected_bot_user_id: int | None = None,
        ) -> TakeoverReconciliationResult:
            pr = _SimulatedPRSurface(head_sha=HEAD_B)
            for record in (hold_owner, hold, owner2, owner4):
                pr.add_comment(format_v6_record_marker(record), is_app=True)
            pr.add_comment(format_v6_record_marker(intent4), is_app=intent_is_app)
            if native_review:
                pr.add_review(
                    f"Review body\n\n{_effect_tag(review_op, intent4.payload_sha256)}",
                    commit_id=HEAD_B,
                    review_id=receipt4.github_effect_id,
                )
            pr.add_comment(format_v6_record_marker(receipt4), is_app=True)
            return self._reconcile_takeover(
                pr,
                slot_key=slot_key,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:503",
                old_generation=4,
                old_lease_epoch=4,
                fresh_pull_request_review=False,
                expected_bot_login=expected_bot_login,
                expected_bot_user_id=expected_bot_user_id,
            )

        self.assertIsNone(takeover(native_review=True).blocker)
        without_native_review = takeover(native_review=False)
        self.assertIsNotNone(without_native_review.blocker, without_native_review)
        self.assertEqual(
            takeover(native_review=True, intent_is_app=False).blocker,
            "unresolved_durable_hold",
        )
        self.assertEqual(
            takeover(native_review=True, expected_bot_login="other[bot]").blocker,
            "corrupted_app_ledger_marker",
        )
        self.assertEqual(
            takeover(
                native_review=True, expected_bot_login=BOT_LOGIN.swapcase()
            ).blocker,
            "corrupted_app_ledger_marker",
        )
        self.assertEqual(
            takeover(native_review=True, expected_bot_user_id=BOT_USER_ID + 1).blocker,
            "corrupted_app_ledger_marker",
        )

        # Even without an owner marker, a genuine App ledger record with the
        # wrong configured actor cannot disappear from takeover evidence.
        non_owner_pr = _SimulatedPRSurface(head_sha=HEAD_B)
        non_owner_pr.add_comment(format_v6_record_marker(hold), is_app=True)
        self.assertEqual(
            self._reconcile_takeover(
                non_owner_pr,
                slot_key=slot_key,
                old_generation=4,
                old_lease_epoch=4,
                expected_bot_login=None,
                expected_bot_user_id=BOT_USER_ID + 1,
            ).blocker,
            "corrupted_app_ledger_marker",
        )
        spoofed_pr = _SimulatedPRSurface(head_sha=HEAD_B)
        spoofed_pr.add_comment(format_v6_record_marker(hold), is_app=False)
        self.assertNotEqual(
            self._reconcile_takeover(
                spoofed_pr,
                slot_key=slot_key,
                old_generation=4,
                old_lease_epoch=4,
                expected_bot_login=None,
                expected_bot_user_id=BOT_USER_ID + 1,
            ).blocker,
            "corrupted_app_ledger_marker",
        )

    def test_token_cleared_ownerless_holds_use_inherited_owner(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_engine import RecoveryHold

        now = 1_764_200_000.0
        live_head = "c" * 40
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        pr = _SimulatedPRSurface(head_sha=live_head)
        prior_owner = _make_owner_record(
            slot_key=slot_key,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish",
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        prior_cid = pr.add_comment(format_v6_record_marker(prior_owner), is_app=True)[
            "id"
        ]

        class _OwnerlessContinuityStore(_SimulatedCoordinatorStore):
            owner_record_sha256: str | None = None

            def opener(self, request: Any, timeout: float | None = None) -> Any:
                import json
                from urllib.parse import urlsplit

                if urlsplit(request.full_url).path == "/github/v6/lease/status":
                    response = super().opener(request, timeout=timeout)
                    body = json.loads(response.read())
                    body["owner_record_sha256"] = self.owner_record_sha256
                    return self._json(response.status, body)
                if urlsplit(request.full_url).path == "/github/v6/lease/resolve-hold":
                    payload = json.loads(request.data.decode("utf-8"))
                    self.calls.append(("/github/v6/lease/resolve-hold", payload))
                    self.state = "RECONCILING"
                    return self._json(
                        200,
                        {
                            "slot_key": self.slot_key,
                            "state": self.state,
                            "generation": self.generation,
                            "lease_epoch": self.lease_epoch,
                        },
                    )
                return super().opener(request, timeout=timeout)

        prior_sha = canonical_sha256(record_to_dict(prior_owner))

        def make_store_and_runner(
            reason: str,
            *,
            token_cleared: bool = True,
            owner_cid: int | None = prior_cid,
            owner_sha: str | None = prior_sha,
            lease_epoch: int = 2,
        ) -> tuple[_OwnerlessContinuityStore, V6PilotRunner]:
            store = _OwnerlessContinuityStore(clock=lambda: now, pr=pr)
            store.state = "HOLD"
            store.last_reason_code = reason
            store.token_cleared = token_cleared
            store.generation = 2
            store.lease_epoch = lease_epoch
            store.owner_head_sha = HEAD_B
            store.live_head_sha = live_head
            store.owner_comment_id = owner_cid
            store.owner_record_sha256 = owner_sha
            runner = V6PilotRunner(
                coordinator=V6CoordinatorClient(
                    base_url="https://coordinator.invalid",
                    oidc_token_provider=lambda: "fixture",
                    opener=store.opener,
                    clock=lambda: now,
                ),
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
                clock=lambda: now,
            )
            return store, runner

        config = V6PilotRunConfig(
            provider="local-ollama",
            model="qwen3.5:4b",
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=live_head,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{live_head[:12]}:pr_review_publish",
            workflow_sha=WORKFLOW_SHA,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            event=GitHubEventKind.PULL_REQUEST,
            analyze_fresh_pr=True,
            workflow_operation=WorkflowOperation(live_head, "review", lambda: None),
        )
        for reason in (
            "v6_lease_slot_continuity_unproved",
            "v6_lease_hold",
        ):
            with self.subTest(reason=reason):
                store, runner = make_store_and_runner(reason)
                with patch.object(
                    V6RecoveryEngine,
                    "recover_and_publish",
                    return_value=RecoveryHold(
                        operation_id=config.operation_id,
                        blocker="stop_after_takeover",
                        missing_evidence=("fixture",),
                    ),
                ):
                    result = runner.run(config)
                self.assertEqual(result.status, "hold")
                resolve = [
                    payload
                    for path, payload in store.calls
                    if path == "/github/v6/lease/resolve-hold"
                ]
                self.assertEqual(len(resolve), 1)
                self.assertNotIn("hold_record_comment_id", resolve[0])
                self.assertEqual(resolve[0]["anchor_comment_id"], prior_cid)
                complete = [
                    payload
                    for path, payload in store.calls
                    if path == "/github/v6/lease/complete-reconcile"
                ]
                self.assertTrue(complete)
                self.assertIsNone(
                    complete[0]["reconciliation_evidence"].get("old_owner_comment_id")
                )
                self.assertNotIn("anchor_comment_id", complete[0])

        # Missing clearance, anchor, or matching owner hash stays held.
        for reason in (
            "v6_lease_slot_continuity_unproved",
            "v6_lease_hold",
        ):
            for token_cleared, owner_cid, owner_sha, lease_epoch in [
                (False, prior_cid, prior_sha, 2),
                (True, None, prior_sha, 2),
                (True, prior_cid, "a" * 64, 2),
                (True, prior_cid, prior_sha, 1),
            ]:
                with self.subTest(
                    reason=reason,
                    owner_cid=owner_cid,
                    owner_sha=owner_sha,
                    lease_epoch=lease_epoch,
                ):
                    denied, denied_runner = make_store_and_runner(
                        reason,
                        token_cleared=token_cleared,
                        owner_cid=owner_cid,
                        owner_sha=owner_sha,
                        lease_epoch=lease_epoch,
                    )
                    denied_runner.run(config)
                    self.assertFalse(
                        any(
                            path == "/github/v6/lease/resolve-hold"
                            for path, _ in denied.calls
                        )
                    )

    def test_v6_batch_continuation_unverified_zero_call_hold_clears_on_new_head(
        self,
    ) -> None:
        # Matches PR #572 generation 7: batch-000 completed, batch-001 failed with 0 calls.
        _, plan_sha, _ = _build_batch_plan(
            operation_id="op-gen7",
            batch_ids=("batch-000-111111111111", "batch-001-de3a16b316e9"),
        )
        completed_batch_0 = BatchOutputRecord(
            record_id="batch-output:op-gen7:batch-000:1",
            operation_id="op-gen7",
            batch_id="batch-000-111111111111",
            plan_sha256=plan_sha,
            hunk_ids_reviewed=("src/batch-000-111111111111.py#h0",),
            findings=(),
            summary="Batch 0 ok",
            provider="openai-compatible",
            model="gpt-4o-mini",
            attempt=1,
        )
        pr, slot_key, hold_cid, _attempt, _ = self._setup_prior_hold_pr(
            operation_id="op-gen7",
            batch_ids=("batch-000-111111111111", "batch-001-de3a16b316e9"),
            target_batch_id="batch-001-de3a16b316e9",
            attempt_status="failed",
            attempt_calls=0,
            attempt_diagnostic="v6_batch_continuation_unverified",
            hold_reason_code="v6_batch_continuation_unverified",
            extra_records=(completed_batch_0,),
        )
        recon = self._reconcile_takeover(pr, slot_key=slot_key)
        self.assertIsNone(recon.blocker)
        self.assertEqual(recon.prior_analysis_hold_comment_id, hold_cid)
        self.assertEqual(recon.unresolved_holds, ())

    def test_pilot_runner_resolves_prior_continuation_unverified_hold_on_new_head(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_engine import RecoveryCompleted

        now = 1_764_200_000.0
        pr, _slot_key, hold_cid, _attempt, _ = self._setup_prior_hold_pr(
            operation_id="op-gen7",
            attempt_status="failed",
            attempt_calls=0,
            attempt_diagnostic="v6_batch_continuation_unverified",
            hold_reason_code="v6_batch_continuation_unverified",
        )

        class _HoldResolvableStore(_SimulatedCoordinatorStore):
            def opener(self, request: Any, timeout: float | None = None) -> Any:
                import json
                from urllib.parse import urlsplit

                if urlsplit(request.full_url).path == "/github/v6/lease/resolve-hold":
                    payload = json.loads(request.data.decode("utf-8"))
                    self.calls.append(("/github/v6/lease/resolve-hold", payload))
                    self.state = "RECONCILING"
                    return self._json(
                        200,
                        {
                            "slot_key": self.slot_key,
                            "state": self.state,
                            "generation": self.generation,
                            "lease_epoch": self.lease_epoch,
                        },
                    )
                return super().opener(request, timeout=timeout)

        store = _HoldResolvableStore(clock=lambda: now, pr=pr)
        store.state = "HOLD"
        store.last_reason_code = "v6_lease_hold"
        store.token_cleared = True
        store.drain_revocation_outcome = "204"
        store.generation = store.lease_epoch = 1
        store.owner_head_sha = HEAD_A
        store.live_head_sha = HEAD_B
        store.owner_comment_id = pr.comments[0]["id"]

        runner = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "fixture",
                opener=store.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
        )
        config = V6PilotRunConfig(
            provider="local-ollama",
            model="qwen3.5:4b",
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_B,
            operation_id="op-gen8-head-b",
            workflow_sha=WORKFLOW_SHA,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            analyze_fresh_pr=True,
            workflow_operation=WorkflowOperation(HEAD_B, "review", lambda: None),
        )

        def _fake_recover_and_publish(
            _self: Any, req: Any, **_kwargs: Any
        ) -> RecoveryCompleted:
            gen2_owner = _make_owner_record(
                slot_key=req.slot_key,
                operation_id=req.operation_id,
                generation=req.generation,
                lease_epoch=req.ownership_proof.writer_epoch,
                pr_head_sha=HEAD_B,
            )
            gen2_owner_cid = pr.add_comment(
                format_v6_record_marker(gen2_owner), is_app=True
            )["id"]
            receipt = CompletionReceiptRecord(
                record_id="receipt:op-gen8-head-b:2",
                operation_id="op-gen8-head-b",
                writer_epoch=2,
                github_effect_id="rev-1",
                payload_sha256="0" * 64,
                completed_at="2026-12-01T08:00:00Z",
            )
            receipt_cid = pr.add_comment(format_v6_record_marker(receipt), is_app=True)[
                "id"
            ]
            return RecoveryCompleted(
                operation_id="op-gen8-head-b",
                pr_head_sha=HEAD_B,
                receipt=receipt,
                github_effect_id="rev-1",
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                owner_comment_id=gen2_owner_cid,
                receipt_comment_id=receipt_cid,
                model_calls_started=1,
                operation_model_calls_total=1,
            )

        with patch.object(
            V6RecoveryEngine,
            "recover_and_publish",
            autospec=True,
            side_effect=_fake_recover_and_publish,
        ):
            out = runner.run(config)
        self.assertEqual(out.status, "completed")
        self.assertIsNotNone(out.takeover_reconciliation)
        assert out.takeover_reconciliation is not None
        self.assertIsNone(out.takeover_reconciliation.blocker)
        self.assertEqual(
            out.takeover_reconciliation.prior_analysis_hold_comment_id, hold_cid
        )
        resolve_calls = [
            payload
            for path, payload in store.calls
            if path == "/github/v6/lease/resolve-hold"
        ]
        self.assertEqual(len(resolve_calls), 1)
        self.assertEqual(resolve_calls[0]["hold_record_comment_id"], hold_cid)

    def test_deferred_hold_requires_exact_primary_coverage_after_dispatch(self) -> None:
        op = "op-gen7"
        bid = "batch-001-de3a16b316e9"
        _, plan_sha, prompts = _build_batch_plan(operation_id=op, batch_ids=(bid,))
        output = BatchOutputRecord(
            record_id=f"batch-output:{op}:{bid}:1",
            operation_id=op,
            batch_id=bid,
            plan_sha256=plan_sha,
            hunk_ids_reviewed=(f"src/{bid}.py#h0",),
            findings=(),
            summary="Reviewed",
            provider="fixture",
        )
        retry = BatchDispatchRecord(
            record_id=f"batch-dispatch:{op}:{bid}:2",
            operation_id=op,
            generation=1,
            batch_id=bid,
            attempt=2,
            plan_sha256=plan_sha,
            prompt_sha256=prompts[bid],
        )
        finished = replace(output, record_id=f"batch-output:{op}:{bid}:2", attempt=2)
        for case, stopped, records, accepted in (
            ("complete", False, (output,), True),
            (
                "wrong hunks",
                False,
                (replace(output, hunk_ids_reviewed=("other",)),),
                False,
            ),
            ("stop only", True, (), False),
            ("paid stop then completion", True, (retry, finished), True),
        ):
            with self.subTest(case=case):
                pr, slot, hold_cid, _, _ = self._setup_prior_hold_pr(
                    operation_id=op,
                    batch_ids=(bid,),
                    target_batch_id=bid,
                    include_attempt=stopped,
                    attempt_status="partial",
                    attempt_calls=1,
                    attempt_diagnostic="v6_batch_partial:prompt_budget",
                    hold_reason_code="v6_deferred_decision_budget_exhausted",
                    hold_missing_evidence=(f"deferred_decision:{bid}",),
                    extra_records=records,
                    live_head_sha=HEAD_A,
                )
                recon = self._reconcile_takeover(
                    pr,
                    slot_key=slot,
                    current_head_sha=HEAD_A,
                    allow_same_head_review_remaining=True,
                    fresh_pull_request_review=False,
                )
                if accepted:
                    self.assertIsNone(recon.blocker)
                    self.assertEqual(recon.prior_analysis_hold_comment_id, hold_cid)
                else:
                    self.assertEqual(recon.blocker, "unresolved_durable_hold")
                    self.assertIsNone(recon.prior_analysis_hold_comment_id)

    def test_other_confirmed_analysis_stop_diagnostics_clear_on_new_head(self) -> None:
        for diag in (
            "v6_batch_inference_failed",
            "provider_failed",
            "invalid_provider_output",
            "v6_batch_partial:invalid_provider_output",
        ):
            with self.subTest(diag=diag):
                status = (
                    "incomplete" if diag.startswith("v6_batch_partial:") else "failed"
                )
                record_id = (
                    f"{BATCH_CHECKPOINT_ID_PREFIX}{'1' * 64}"
                    if status == "incomplete"
                    else None
                )
                pr, slot_key, hold_cid, _attempt, _ = self._setup_prior_hold_pr(
                    attempt_record_id=record_id,
                    attempt_status=status,
                    attempt_calls=1,
                    attempt_diagnostic=diag,
                    hold_reason_code=diag,
                )
                recon = self._reconcile_takeover(pr, slot_key=slot_key)
                self.assertIsNone(recon.blocker)
                self.assertEqual(recon.prior_analysis_hold_comment_id, hold_cid)

    def test_two_element_batch_attempt_and_diagnostic_hold_clears_on_new_head(
        self,
    ) -> None:
        for reason_code, attempt_diag in (
            ("v6_batch_incomplete_coverage", "review_provider_format_invalid"),
            ("v6_batch_inference_failed", "Provider HTTP 502 Bad Gateway"),
        ):
            with self.subTest(reason_code=reason_code, attempt_diag=attempt_diag):
                pr, slot_key, hold_cid, _attempt, _ = self._setup_prior_hold_pr(
                    attempt_status="failed",
                    attempt_calls=1,
                    attempt_diagnostic=attempt_diag,
                    hold_reason_code=reason_code,
                    hold_missing_evidence=(
                        "batch_attempt:batch-001-de3a16b316e9:attempt:1:calls:1:status:failed",
                        f"diagnostic:{attempt_diag}",
                    ),
                )
                recon = self._reconcile_takeover(pr, slot_key=slot_key)
                self.assertIsNone(recon.blocker)
                self.assertEqual(recon.prior_analysis_hold_comment_id, hold_cid)
                self.assertEqual(recon.unresolved_holds, ())

    def test_v6_batch_continuation_unverified_retained_record_id_clears_on_new_head(
        self,
    ) -> None:
        cases = (
            (
                f"{BATCH_CHECKPOINT_ID_PREFIX}{'a' * 64}",
                "incomplete",
                "v6_batch_partial:invalid_provider_output",
            ),
            (
                "batch-attempt:op-gen7:aaaaaaaaaaaa:batch-001-de3a16b316e9:1",
                "failed",
                "v6_batch_continuation_unverified",
            ),
        )
        for record_id, status, diag in cases:
            with self.subTest(record_id=record_id, diag=diag):
                pr, slot_key, hold_cid, attempt, _ = self._setup_prior_hold_pr(
                    attempt_record_id=record_id,
                    attempt_status=status,
                    attempt_calls=1,
                    attempt_diagnostic=diag,
                    hold_reason_code="v6_batch_continuation_unverified",
                    hold_missing_evidence=(record_id,),
                )
                self.assertEqual(attempt.record_id, record_id)
                recon = self._reconcile_takeover(pr, slot_key=slot_key)
                self.assertIsNone(recon.blocker)
                self.assertEqual(recon.prior_analysis_hold_comment_id, hold_cid)
                self.assertEqual(recon.unresolved_holds, ())

    def test_accounted_unverified_invalid_provider_output_hold_allows_new_head_and_rescan(
        self,
    ) -> None:
        # Exact PR #652 stop shape: 1 batch dispatched, 1 partial attempt with 2 calls
        # and v6_batch_unverified:invalid_provider_output before the HOLD record.
        pr, slot_key, hold_cid, _attempt, _ = self._setup_prior_hold_pr(
            attempt_status="partial",
            attempt_calls=2,
            attempt_diagnostic="v6_batch_unverified:invalid_provider_output",
            hold_reason_code="v6_batch_unverified:invalid_provider_output",
        )
        recon_new_head = self._reconcile_takeover(pr, slot_key=slot_key)
        self.assertIsNone(recon_new_head.blocker)
        self.assertEqual(recon_new_head.prior_analysis_hold_comment_id, hold_cid)
        self.assertEqual(recon_new_head.unresolved_holds, ())

        # Same-head explicit full rescan is allowed while same-head non-rescan stays held.
        recon_same_head = self._reconcile_takeover(
            pr, slot_key=slot_key, current_head_sha=HEAD_A
        )
        self.assertEqual(recon_same_head.blocker, "unresolved_durable_hold")
        self.assertIsNone(recon_same_head.prior_analysis_hold_comment_id)

        recon_rescan = self._reconcile_takeover(
            pr,
            slot_key=slot_key,
            current_head_sha=HEAD_A,
            allow_same_head_rescan=True,
        )
        self.assertIsNone(recon_rescan.blocker)
        self.assertEqual(recon_rescan.prior_analysis_hold_comment_id, hold_cid)
        self.assertEqual(recon_rescan.unresolved_holds, ())

        # Missing/out-of-order dispatch or attempt stays held.
        pr_missing, slot_missing, _, _, _ = self._setup_prior_hold_pr(
            include_attempt=False,
            attempt_status="partial",
            attempt_calls=2,
            attempt_diagnostic="v6_batch_unverified:invalid_provider_output",
            hold_reason_code="v6_batch_unverified:invalid_provider_output",
        )
        recon_missing = self._reconcile_takeover(pr_missing, slot_key=slot_missing)
        self.assertEqual(recon_missing.blocker, "unresolved_durable_hold")
        self.assertIsNone(recon_missing.prior_analysis_hold_comment_id)

    def test_same_head_rescan_owner_supersedes_prior_hold_for_subsequent_runs(
        self,
    ) -> None:
        gen1_op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish"
        pr, slot_key, _hold_cid, _attempt, _ = self._setup_prior_hold_pr(
            operation_id=gen1_op,
            attempt_status="partial",
            attempt_calls=2,
            attempt_diagnostic="v6_batch_unverified:invalid_provider_output",
            hold_reason_code="v6_batch_unverified:invalid_provider_output",
        )
        rescan_gen2_op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:1001"
        owner_gen2 = _make_owner_record(
            slot_key=slot_key,
            operation_id=rescan_gen2_op,
            generation=2,
            lease_epoch=2,
            pr_head_sha=HEAD_A,
        )
        pr.add_comment(format_v6_record_marker(owner_gen2), is_app=True)
        plan2, plan2_sha, prompts2 = _build_batch_plan(
            operation_id=rescan_gen2_op,
            head_sha=HEAD_A,
            batch_ids=("batch-000-111111111111", "batch-001-222222222222"),
        )
        pr.add_comment(format_v6_record_marker(plan2), is_app=True)
        pr.add_comment(
            format_v6_record_marker(
                BatchDispatchRecord(
                    record_id=f"batch-dispatch:{rescan_gen2_op}:batch-000-111111111111:1",
                    operation_id=rescan_gen2_op,
                    generation=2,
                    batch_id="batch-000-111111111111",
                    attempt=1,
                    plan_sha256=plan2_sha,
                    prompt_sha256=prompts2["batch-000-111111111111"],
                )
            ),
            is_app=True,
        )
        pr.add_comment(
            format_v6_record_marker(
                BatchOutputRecord(
                    record_id=f"batch-output:{rescan_gen2_op}:batch-000-111111111111:1",
                    operation_id=rescan_gen2_op,
                    batch_id="batch-000-111111111111",
                    plan_sha256=plan2_sha,
                    hunk_ids_reviewed=("src/batch-000-111111111111.py#h0",),
                    findings=(),
                    summary="Batch 0 ok",
                    provider="fixture",
                    review_status="complete",
                )
            ),
            is_app=True,
        )

        # Subsequent same-head continuation (`review remaining`) and `:command:`
        # runs must not re-trip on the gen-1 hold already superseded by gen-2 rescan.
        remaining_gen3_op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:1002"
        recon_remaining = self._reconcile_takeover(
            pr,
            slot_key=slot_key,
            current_head_sha=HEAD_A,
            operation_id=remaining_gen3_op,
            old_generation=2,
            old_lease_epoch=2,
            fresh_pull_request_review=False,
            allow_same_head_rescan=False,
        )
        self.assertIsNone(recon_remaining.blocker)
        self.assertEqual(recon_remaining.unresolved_holds, ())

        command_gen3_op = f"v6:{REPO_ID}:{PR_NUMBER}:command:1003"
        recon_command = self._reconcile_takeover(
            pr,
            slot_key=slot_key,
            current_head_sha=HEAD_A,
            operation_id=command_gen3_op,
            old_generation=2,
            old_lease_epoch=2,
            fresh_pull_request_review=False,
            allow_same_head_rescan=False,
        )
        self.assertIsNone(recon_command.blocker)
        self.assertEqual(recon_command.unresolved_holds, ())

        # Self-superseding check: if gen-2 itself has an unresolved hold and gen-3
        # has written its own rescan owner, gen-3's own owner must NOT clear gen-2's
        # hold under allow_same_head_rescan=False.
        pr.add_comment(
            format_v6_record_marker(
                BatchDispatchRecord(
                    record_id=f"batch-dispatch:{rescan_gen2_op}:batch-001-222222222222:1",
                    operation_id=rescan_gen2_op,
                    generation=2,
                    batch_id="batch-001-222222222222",
                    attempt=1,
                    plan_sha256=plan2_sha,
                    prompt_sha256=prompts2["batch-001-222222222222"],
                )
            ),
            is_app=True,
        )
        gen2_attempt = BatchAttemptRecord(
            record_id=f"batch-attempt:{rescan_gen2_op}:{HEAD_A[:12]}:batch-001:1",
            operation_id=rescan_gen2_op,
            batch_id="batch-001-222222222222",
            attempt=1,
            plan_sha256=plan2_sha,
            status="partial",
            provider_calls=2,
            diagnostic="v6_batch_unverified:invalid_provider_output",
        )
        pr.add_comment(format_v6_record_marker(gen2_attempt), is_app=True)
        hold_gen2 = DurableHoldRecord(
            record_id=f"hold:{rescan_gen2_op}:2:2",
            operation_id=rescan_gen2_op,
            slot_key=slot_key,
            generation=2,
            lease_epoch=2,
            pr_head_sha=HEAD_A,
            held_at=owner_gen2.acquired_at,
            reason_code="v6_batch_unverified:invalid_provider_output",
            missing_evidence=(
                "batch_attempt:batch-001-222222222222:attempt:1:calls:2:status:partial",
            ),
        )
        pr.add_comment(format_v6_record_marker(hold_gen2), is_app=True)
        pr.add_comment(
            format_v6_record_marker(
                _make_owner_record(
                    slot_key=slot_key,
                    operation_id=remaining_gen3_op,
                    generation=3,
                    lease_epoch=3,
                    pr_head_sha=HEAD_A,
                )
            ),
            is_app=True,
        )
        ro_client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            broker_app_transport=_ScriptedTransport(
                lambda _c: (
                    500,
                    {},
                    {"message": "read-only ledger inspection must not call app"},
                )
            ),
        )
        collected = V6RecoveryEngine(ro_client)._collect_full_ledger(
            [
                PaginatedRecord(
                    record_id=comment["id"],
                    content_sha256=canonical_sha256(comment),
                    payload=comment,
                )
                for comment in pr.comments
            ],
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        hold_gen1 = next(h for h in collected.holds if h.generation == 1)
        self.assertTrue(
            collected.prior_analysis_hold(
                hold_gen1,
                slot_key=slot_key,
                generation=3 - 1,
                head_sha=HEAD_A,
                operation_id=f"{remaining_gen3_op}:verify",
                fresh_pull_request_review=False,
                allow_same_head_rescan=False,
            )
        )
        self.assertFalse(
            collected.prior_analysis_hold(
                hold_gen2,
                slot_key=slot_key,
                generation=3 - 1,
                head_sha=HEAD_A,
                operation_id=f"{remaining_gen3_op}:verify",
                fresh_pull_request_review=False,
                allow_same_head_rescan=False,
            )
        )
        recon_self = self._reconcile_takeover(
            pr,
            slot_key=slot_key,
            current_head_sha=HEAD_A,
            operation_id=remaining_gen3_op,
            old_generation=3,
            old_lease_epoch=3,
            fresh_pull_request_review=False,
            allow_same_head_rescan=False,
        )
        self.assertEqual(recon_self.blocker, "unresolved_durable_hold")

        # Non-rescan `:command:` owner at gen-2 must NOT supersede a gen-1 same-head hold.
        pr_cmd, slot_cmd, _, _, _ = self._setup_prior_hold_pr(
            operation_id=gen1_op,
            attempt_status="partial",
            attempt_calls=2,
            attempt_diagnostic="v6_batch_unverified:invalid_provider_output",
            hold_reason_code="v6_batch_unverified:invalid_provider_output",
        )
        pr_cmd.add_comment(
            format_v6_record_marker(
                _make_owner_record(
                    slot_key=slot_cmd,
                    operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:2001",
                    generation=2,
                    lease_epoch=2,
                    pr_head_sha=HEAD_A,
                )
            ),
            is_app=True,
        )
        recon_cmd_only = self._reconcile_takeover(
            pr_cmd,
            slot_key=slot_cmd,
            current_head_sha=HEAD_A,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:2002",
            old_generation=2,
            old_lease_epoch=2,
            fresh_pull_request_review=False,
            allow_same_head_rescan=False,
        )
        self.assertEqual(recon_cmd_only.blocker, "unresolved_durable_hold")

    def test_takeover_recovers_orphaned_batch_dispatch_on_new_head_or_rescan_only(
        self,
    ) -> None:
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        old_op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish"

        def build_pr(
            *,
            include_owner: bool = True,
            plan_sha_override: str | None = None,
            prompt_sha_override: str | None = None,
            duplicate_dispatch: bool = False,
            conflicting_attempt: bool = False,
        ) -> _SimulatedPRSurface:
            pr = _SimulatedPRSurface(head_sha=HEAD_A)
            if include_owner:
                pr.add_comment(
                    format_v6_record_marker(
                        _make_owner_record(
                            slot_key=slot_key,
                            operation_id=old_op,
                            generation=1,
                            lease_epoch=1,
                            pr_head_sha=HEAD_A,
                        )
                    ),
                    is_app=True,
                )
            plan, plan_sha, prompts = _build_batch_plan(
                operation_id=old_op,
                head_sha=HEAD_A,
                batch_ids=("batch-000-111111111111", "batch-003-d12e65e78278"),
            )
            pr.add_comment(format_v6_record_marker(plan), is_app=True)
            completed = BatchOutputRecord(
                record_id=f"batch-output:{old_op}:{HEAD_A[:12]}:batch-000-111111111111:1",
                operation_id=old_op,
                batch_id="batch-000-111111111111",
                plan_sha256=plan_sha,
                hunk_ids_reviewed=("src/batch-000-111111111111.py#h0",),
                findings=(),
                summary="Batch 0 clean.",
                provider="fixture",
                model="fixture-model",
                review_status="complete",
                attempt=1,
                provider_calls=1,
            )
            pr.add_comment(format_v6_record_marker(completed), is_app=True)
            orphan_dispatch = BatchDispatchRecord(
                record_id=f"batch-dispatch:{old_op}:batch-003-d12e65e78278:1",
                operation_id=old_op,
                generation=1,
                batch_id="batch-003-d12e65e78278",
                attempt=1,
                plan_sha256=plan_sha_override or plan_sha,
                prompt_sha256=prompt_sha_override or prompts["batch-003-d12e65e78278"],
            )
            pr.add_comment(format_v6_record_marker(orphan_dispatch), is_app=True)
            if duplicate_dispatch:
                pr.add_comment(
                    format_v6_record_marker(
                        BatchDispatchRecord(
                            record_id=f"batch-dispatch:{old_op}:batch-003-d12e65e78278:1:dup",
                            operation_id=old_op,
                            generation=1,
                            batch_id="batch-003-d12e65e78278",
                            attempt=1,
                            plan_sha256=plan_sha,
                            prompt_sha256="2" * 64,
                        )
                    ),
                    is_app=True,
                )
            if conflicting_attempt:
                pr.add_comment(
                    format_v6_record_marker(
                        BatchAttemptRecord(
                            record_id=f"batch-attempt:{old_op}:{HEAD_A[:12]}:batch-003-d12e65e78278:1",
                            operation_id=old_op,
                            batch_id="batch-003-d12e65e78278",
                            attempt=1,
                            plan_sha256=plan_sha,
                            status="failed",
                            provider_calls=1,
                            diagnostic="v6_secret_in_ledger",
                        )
                    ),
                    is_app=True,
                )
            check_op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:check"
            check_sha = canonical_sha256({"conclusion": "action_required"})
            pr.add_comment(
                format_v6_record_marker(
                    WriteIntentRecord(
                        record_id=f"intent:{check_op}:1",
                        operation_id=check_op,
                        writer_epoch=1,
                        pr_head_sha=HEAD_A,
                        effect_kind="check_run",
                        payload_sha256=check_sha,
                        target_digest=check_sha,
                        generation=1,
                        target_location=f"/repos/{OWNER}/{REPO}/check-runs",
                    )
                ),
                is_app=True,
            )
            pr.add_comment(
                format_v6_record_marker(
                    CompletionReceiptRecord(
                        record_id=f"receipt:{check_op}:1",
                        operation_id=check_op,
                        writer_epoch=1,
                        github_effect_id=5001,
                        payload_sha256=check_sha,
                        completed_at="2026-12-09T01:31:39Z",
                    )
                ),
                is_app=True,
            )
            return pr

        negative_cases = [
            (
                "same_op_retry_stays_held",
                build_pr(),
                {
                    "current_head_sha": HEAD_B,
                    "operation_id": old_op,
                    "fresh_pull_request_review": True,
                },
            ),
            (
                "same_head_non_rescan_stays_held",
                build_pr(),
                {
                    "current_head_sha": HEAD_A,
                    "operation_id": f"v6:{REPO_ID}:{PR_NUMBER}:command:2003",
                    "fresh_pull_request_review": False,
                    "allow_same_head_rescan": False,
                },
            ),
            (
                "different_head_non_fresh_stays_held",
                build_pr(),
                {
                    "current_head_sha": HEAD_B,
                    "operation_id": f"v6:{REPO_ID}:{PR_NUMBER}:command:2004",
                    "fresh_pull_request_review": False,
                    "allow_same_head_rescan": False,
                },
            ),
            (
                "tampered_plan_sha_stays_held",
                build_pr(plan_sha_override="0" * 64),
                {
                    "current_head_sha": HEAD_B,
                    "operation_id": f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_B[:12]}:pr_review_publish",
                    "fresh_pull_request_review": True,
                },
            ),
            (
                "tampered_prompt_sha_stays_held",
                build_pr(prompt_sha_override="1" * 64),
                {
                    "current_head_sha": HEAD_B,
                    "operation_id": f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_B[:12]}:pr_review_publish",
                    "fresh_pull_request_review": True,
                },
            ),
            (
                "missing_attested_owner_stays_held",
                build_pr(include_owner=False),
                {
                    "current_head_sha": HEAD_B,
                    "operation_id": f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_B[:12]}:pr_review_publish",
                    "fresh_pull_request_review": True,
                },
            ),
            (
                "conflicting_duplicate_dispatch_stays_held",
                build_pr(duplicate_dispatch=True),
                {
                    "current_head_sha": HEAD_B,
                    "operation_id": f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_B[:12]}:pr_review_publish",
                    "fresh_pull_request_review": True,
                },
            ),
            (
                "unheld_attempt_conflict_stays_held",
                build_pr(conflicting_attempt=True),
                {
                    "current_head_sha": HEAD_B,
                    "operation_id": f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_B[:12]}:pr_review_publish",
                    "fresh_pull_request_review": True,
                },
            ),
        ]
        for label, pr_neg, kwargs in negative_cases:
            with self.subTest(case=label):
                recon = self._reconcile_takeover(
                    pr_neg,
                    slot_key=slot_key,
                    old_generation=1,
                    old_lease_epoch=1,
                    **kwargs,
                )
                self.assertEqual(recon.blocker, "ambiguous_batch_inference_outcome")

        recon_fresh = self._reconcile_takeover(
            build_pr(),
            slot_key=slot_key,
            current_head_sha=HEAD_B,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_B[:12]}:pr_review_publish",
            old_generation=1,
            old_lease_epoch=1,
            fresh_pull_request_review=True,
        )
        self.assertIsNone(recon_fresh.blocker)
        self.assertEqual(recon_fresh.reconciliation_outcome, "clean_receipts")
        self.assertEqual(len(recon_fresh.completed_operations), 1)

        recon_rescan = self._reconcile_takeover(
            build_pr(),
            slot_key=slot_key,
            current_head_sha=HEAD_A,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:2005",
            old_generation=1,
            old_lease_epoch=1,
            fresh_pull_request_review=True,
            allow_same_head_rescan=True,
        )
        self.assertIsNone(recon_rescan.blocker)
        self.assertEqual(recon_rescan.reconciliation_outcome, "clean_receipts")
        self.assertEqual(len(recon_rescan.completed_operations), 1)

    def test_pilot_runner_review_remaining_resolves_holdless_v6_lease_hold_via_owner_anchor(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_engine import RecoveryCompleted

        now = 1_764_200_000.0
        gen1_op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish"
        pr, slot_key, _hold1_cid, _attempt, _ = self._setup_prior_hold_pr(
            operation_id=gen1_op,
            live_head_sha=HEAD_A,
            attempt_status="partial",
            attempt_calls=2,
            attempt_diagnostic="v6_batch_unverified:invalid_provider_output",
            hold_reason_code="v6_batch_unverified:invalid_provider_output",
        )
        rescan_gen2_op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:1001"
        owner_gen2 = _make_owner_record(
            slot_key=slot_key,
            operation_id=rescan_gen2_op,
            generation=2,
            lease_epoch=2,
            pr_head_sha=HEAD_A,
        )
        owner2_cid = pr.add_comment(format_v6_record_marker(owner_gen2), is_app=True)[
            "id"
        ]
        plan2, plan2_sha, prompts2 = _build_batch_plan(
            operation_id=rescan_gen2_op,
            head_sha=HEAD_A,
            batch_ids=("batch-000-111111111111",),
        )
        pr.add_comment(format_v6_record_marker(plan2), is_app=True)
        pr.add_comment(
            format_v6_record_marker(
                BatchDispatchRecord(
                    record_id=f"batch-dispatch:{rescan_gen2_op}:batch-000-111111111111:1",
                    operation_id=rescan_gen2_op,
                    generation=2,
                    batch_id="batch-000-111111111111",
                    attempt=1,
                    plan_sha256=plan2_sha,
                    prompt_sha256=prompts2["batch-000-111111111111"],
                )
            ),
            is_app=True,
        )
        pr.add_comment(
            format_v6_record_marker(
                BatchOutputRecord(
                    record_id=f"batch-output:{rescan_gen2_op}:batch-000-111111111111:1",
                    operation_id=rescan_gen2_op,
                    batch_id="batch-000-111111111111",
                    plan_sha256=plan2_sha,
                    hunk_ids_reviewed=("src/batch-000-111111111111.py#h0",),
                    findings=(),
                    summary="Batch 0 ok",
                    provider="fixture",
                    review_status="complete",
                )
            ),
            is_app=True,
        )

        class _HoldResolvableStore(_SimulatedCoordinatorStore):
            def opener(self, request: Any, timeout: float | None = None) -> Any:
                import json
                from urllib.parse import urlsplit

                if urlsplit(request.full_url).path == "/github/v6/lease/resolve-hold":
                    payload = json.loads(request.data.decode("utf-8"))
                    self.calls.append(("/github/v6/lease/resolve-hold", payload))
                    self.state = "RECONCILING"
                    return self._json(
                        200,
                        {
                            "slot_key": self.slot_key,
                            "state": self.state,
                            "generation": self.generation,
                            "lease_epoch": self.lease_epoch,
                        },
                    )
                return super().opener(request, timeout=timeout)

        def make_store(reason: str = "v6_lease_hold") -> _HoldResolvableStore:
            st = _HoldResolvableStore(clock=lambda: now, pr=pr)
            st.state = "HOLD"
            st.last_reason_code = reason
            st.token_cleared = True
            st.drain_revocation_outcome = "204"
            st.generation = st.lease_epoch = 2
            st.owner_head_sha = HEAD_A
            st.live_head_sha = HEAD_A
            st.owner_comment_id = owner2_cid
            return st

        remaining_op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:1002"
        config = V6PilotRunConfig(
            provider="local-ollama",
            model="qwen3.5:4b",
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            operation_id=remaining_op,
            workflow_sha=WORKFLOW_SHA,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            event=GitHubEventKind.ISSUE_COMMENT,
            analyze_fresh_pr=True,
            review_remaining=True,
            workflow_operation=WorkflowOperation(
                HEAD_A,
                "review",
                lambda: None,
                source_id="1002",
                review_remaining=True,
                full_rescan=False,
            ),
        )

        # Negative: non-v6_lease_hold HOLD reason must stay held without /resolve-hold.
        wrong_reason_store = make_store("v6_lease_escrow_lost")
        wrong_runner = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "fixture",
                opener=wrong_reason_store.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
        )
        wrong_out = wrong_runner.run(config)
        self.assertEqual(wrong_out.status, "hold")
        self.assertEqual(wrong_out.diagnostic, "v6_lease_escrow_lost")
        self.assertFalse(
            any(
                path == "/github/v6/lease/resolve-hold"
                for path, _ in wrong_reason_store.calls
            )
        )

        # Positive: v6_lease_hold with no gen-2 hold:v1 resolves via owner2_cid and proceeds.
        store = make_store("v6_lease_hold")
        runner = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "fixture",
                opener=store.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
        )

        def _fake_recover_and_publish(
            _self: Any, req: Any, **_kwargs: Any
        ) -> RecoveryCompleted:
            gen3_owner = _make_owner_record(
                slot_key=req.slot_key,
                operation_id=req.operation_id,
                generation=req.generation,
                lease_epoch=req.ownership_proof.writer_epoch,
                pr_head_sha=HEAD_A,
            )
            gen3_owner_cid = pr.add_comment(
                format_v6_record_marker(gen3_owner), is_app=True
            )["id"]
            receipt = CompletionReceiptRecord(
                record_id=f"receipt:{remaining_op}:3",
                operation_id=remaining_op,
                writer_epoch=3,
                github_effect_id="rev-3",
                payload_sha256="0" * 64,
                completed_at="2026-12-01T08:00:00Z",
            )
            receipt_cid = pr.add_comment(format_v6_record_marker(receipt), is_app=True)[
                "id"
            ]
            return RecoveryCompleted(
                operation_id=remaining_op,
                pr_head_sha=HEAD_A,
                receipt=receipt,
                github_effect_id="rev-3",
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                owner_comment_id=gen3_owner_cid,
                receipt_comment_id=receipt_cid,
                model_calls_started=1,
                operation_model_calls_total=1,
            )

        with patch.object(
            V6RecoveryEngine,
            "recover_and_publish",
            autospec=True,
            side_effect=_fake_recover_and_publish,
        ):
            out = runner.run(config)
        self.assertEqual(out.status, "completed")
        resolve_calls = [
            payload
            for path, payload in store.calls
            if path == "/github/v6/lease/resolve-hold"
        ]
        self.assertEqual(len(resolve_calls), 1)
        self.assertEqual(resolve_calls[0]["hold_record_comment_id"], owner2_cid)
        self.assertEqual(resolve_calls[0]["resolution_kind"], "enter_reconcile")
        self.assertEqual(resolve_calls[0]["anchor_comment_id"], owner2_cid)

    def test_pilot_runner_recovers_continuity_hold_with_unrevoked_escrow(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_engine import RecoveryCompleted

        now = 1_764_200_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        pr_op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish"
        owner1 = _make_owner_record(
            slot_key=slot_key,
            operation_id=pr_op,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        owner1_cid = pr.add_comment(format_v6_record_marker(owner1), is_app=True)["id"]
        owner2 = _make_owner_record(
            slot_key=slot_key,
            operation_id=pr_op,
            generation=2,
            lease_epoch=2,
            pr_head_sha=HEAD_A,
        )
        owner2_cid = pr.add_comment(format_v6_record_marker(owner2), is_app=True)["id"]

        class _ContinuityHoldStore(_SimulatedCoordinatorStore):
            def opener(self, request: Any, timeout: float | None = None) -> Any:
                import json
                from urllib.parse import urlsplit

                if urlsplit(request.full_url).path == "/github/v6/lease/resolve-hold":
                    payload = json.loads(request.data.decode("utf-8"))
                    self.calls.append(("/github/v6/lease/resolve-hold", payload))
                    if self.last_reason_code not in {
                        "v6_lease_hold",
                        "v6_lease_reconciliation_evidence_invalid",
                        "v6_lease_slot_continuity_unproved",
                    }:
                        return self._err(
                            409,
                            "v6_lease_slot_continuity_unproved",
                            "v6_lease_slot_continuity_unproved",
                        )
                    if not self.token_cleared:
                        if (
                            self.last_reason_code == "v6_lease_slot_continuity_unproved"
                            and self.active_token is not None
                        ):
                            self.active_token = None
                            self.token_cleared = True
                        else:
                            return self._err(
                                409,
                                "v6_lease_revocation_uncertain",
                                "v6_lease_revocation_uncertain",
                            )
                    self.state = "RECONCILING"
                    self.owner_comment_id = payload.get("anchor_comment_id")
                    self.last_reason_code = None
                    return self._json(
                        200,
                        {
                            "slot_key": self.slot_key,
                            "state": self.state,
                            "generation": self.generation,
                            "lease_epoch": self.lease_epoch,
                        },
                    )
                return super().opener(request, timeout=timeout)

        def make_store(
            reason: str,
            *,
            reservation_id: str | None = owner2.reservation_id,
            owner_comment_id: int | None = owner1_cid,
        ) -> _ContinuityHoldStore:
            st = _ContinuityHoldStore(clock=lambda: now, pr=pr)
            st.state = "HOLD"
            st.last_reason_code = reason
            st.token_cleared = False
            st.active_token = "escrowed-gen2-token"
            st.drain_revocation_outcome = "204"
            st.generation = st.lease_epoch = 2
            st.reservation_id = reservation_id
            st.owner_run_id = owner2.run_id
            st.owner_run_attempt = owner2.run_attempt
            st.owner_head_sha = HEAD_A
            st.live_head_sha = HEAD_A
            st.owner_comment_id = owner_comment_id
            return st

        rescan_op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:1003"
        config = V6PilotRunConfig(
            provider="local-ollama",
            model="qwen3.5:4b",
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            operation_id=rescan_op,
            workflow_sha=WORKFLOW_SHA,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            event=GitHubEventKind.ISSUE_COMMENT,
            analyze_fresh_pr=True,
            review_remaining=False,
            workflow_operation=WorkflowOperation(
                HEAD_A,
                "review",
                lambda: None,
                source_id="1003",
                review_remaining=False,
                full_rescan=True,
            ),
        )

        # Negative: integrity holds, cold-start state-loss continuity holds, and
        # mismatched-reservation continuity holds stay held without calling /resolve-hold.
        for label, bad_store in (
            ("escrow_lost", make_store("v6_lease_escrow_lost")),
            ("revocation_uncertain", make_store("v6_lease_revocation_uncertain")),
            (
                "cold_start_continuity_hold",
                make_store(
                    "v6_lease_slot_continuity_unproved",
                    reservation_id=None,
                    owner_comment_id=owner2_cid,
                ),
            ),
            (
                "mismatched_reservation_continuity_hold",
                make_store(
                    "v6_lease_slot_continuity_unproved",
                    reservation_id="res-mismatch",
                ),
            ),
        ):
            with self.subTest(case=label):
                bad_runner = V6PilotRunner(
                    coordinator=V6CoordinatorClient(
                        base_url="https://coordinator.invalid",
                        oidc_token_provider=lambda: "fixture",
                        opener=bad_store.opener,
                        clock=lambda: now,
                    ),
                    workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                    app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
                    clock=lambda: now,
                )
                bad_out = bad_runner.run(config)
                self.assertEqual(bad_out.status, "hold")
                self.assertEqual(
                    bad_out.diagnostic,
                    bad_store.last_reason_code,
                )
                self.assertFalse(
                    any(
                        path == "/github/v6/lease/resolve-hold"
                        for path, _ in bad_store.calls
                    )
                )

        # Negative: even with an explicit hold record present (hold_cid is not None),
        # an unrevoked continuity hold with no active reservation stays held fail-closed.
        pr_with_hold = copy.deepcopy(pr)
        plan_h, plan_h_sha, prompts_h = _build_batch_plan(
            operation_id=pr_op,
            head_sha=HEAD_A,
            batch_ids=("batch-000-111111111111",),
        )
        pr_with_hold.add_comment(format_v6_record_marker(plan_h), is_app=True)
        pr_with_hold.add_comment(
            format_v6_record_marker(
                BatchDispatchRecord(
                    record_id=f"batch-dispatch:{pr_op}:batch-000-111111111111:1",
                    operation_id=pr_op,
                    generation=2,
                    batch_id="batch-000-111111111111",
                    attempt=1,
                    plan_sha256=plan_h_sha,
                    prompt_sha256=prompts_h["batch-000-111111111111"],
                )
            ),
            is_app=True,
        )
        pr_with_hold.add_comment(
            format_v6_record_marker(
                BatchAttemptRecord(
                    record_id=f"batch-attempt:{pr_op}:{HEAD_A[:12]}:batch-000-111111111111:1",
                    operation_id=pr_op,
                    batch_id="batch-000-111111111111",
                    attempt=1,
                    plan_sha256=plan_h_sha,
                    status="partial",
                    provider_calls=1,
                    diagnostic="v6_batch_unverified:invalid_provider_output",
                )
            ),
            is_app=True,
        )
        pr_with_hold.add_comment(
            format_v6_record_marker(
                DurableHoldRecord(
                    record_id=f"hold:{pr_op}:2:2",
                    operation_id=pr_op,
                    slot_key=slot_key,
                    generation=2,
                    lease_epoch=2,
                    pr_head_sha=HEAD_A,
                    held_at=owner2.acquired_at,
                    reason_code="v6_batch_unverified:invalid_provider_output",
                    missing_evidence=(
                        "batch_attempt:batch-000-111111111111:attempt:1:calls:1:status:partial",
                    ),
                )
            ),
            is_app=True,
        )
        with self.subTest(case="hold_record_unrevoked_without_reservation"):
            bad_hold_store = _ContinuityHoldStore(clock=lambda: now, pr=pr_with_hold)
            bad_hold_store.state = "HOLD"
            bad_hold_store.last_reason_code = "v6_lease_slot_continuity_unproved"
            bad_hold_store.token_cleared = False
            bad_hold_store.active_token = "escrowed-gen2-token"
            bad_hold_store.generation = bad_hold_store.lease_epoch = 2
            bad_hold_store.reservation_id = None
            bad_hold_store.owner_run_id = owner2.run_id
            bad_hold_store.owner_run_attempt = owner2.run_attempt
            bad_hold_store.owner_head_sha = HEAD_A
            bad_hold_store.live_head_sha = HEAD_A
            bad_hold_store.owner_comment_id = owner1_cid
            bad_hold_runner = V6PilotRunner(
                coordinator=V6CoordinatorClient(
                    base_url="https://coordinator.invalid",
                    oidc_token_provider=lambda: "fixture",
                    opener=bad_hold_store.opener,
                    clock=lambda: now,
                ),
                workflow_token_transport=_ScriptedTransport(pr_with_hold.handle_wf),
                app_transport_factory=lambda _g: _ScriptedTransport(
                    pr_with_hold.handle_app
                ),
                clock=lambda: now,
            )
            bad_hold_out = bad_hold_runner.run(config)
            self.assertEqual(bad_hold_out.status, "hold")
            self.assertEqual(
                bad_hold_out.diagnostic, "v6_lease_slot_continuity_unproved"
            )
            self.assertFalse(
                any(
                    path == "/github/v6/lease/resolve-hold"
                    for path, _ in bad_hold_store.calls
                )
            )

        # Positive: v6_lease_slot_continuity_unproved with token_cleared=False resolves via
        # owner2_cid (revoking Gen 2 token), completes reconciliation, and acquires Gen 3.
        store = make_store("v6_lease_slot_continuity_unproved")
        runner = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "fixture",
                opener=store.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
        )

        def _fake_recover_and_publish(
            _self: Any, req: Any, **_kwargs: Any
        ) -> RecoveryCompleted:
            gen3_owner = _make_owner_record(
                slot_key=req.slot_key,
                operation_id=req.operation_id,
                generation=req.generation,
                lease_epoch=req.ownership_proof.writer_epoch,
                pr_head_sha=HEAD_A,
            )
            gen3_owner_cid = pr.add_comment(
                format_v6_record_marker(gen3_owner), is_app=True
            )["id"]
            receipt = CompletionReceiptRecord(
                record_id=f"receipt:{rescan_op}:3",
                operation_id=rescan_op,
                writer_epoch=3,
                github_effect_id="rev-3",
                payload_sha256="0" * 64,
                completed_at="2026-12-01T08:00:00Z",
            )
            receipt_cid = pr.add_comment(format_v6_record_marker(receipt), is_app=True)[
                "id"
            ]
            return RecoveryCompleted(
                operation_id=rescan_op,
                pr_head_sha=HEAD_A,
                receipt=receipt,
                github_effect_id="rev-3",
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                owner_comment_id=gen3_owner_cid,
                receipt_comment_id=receipt_cid,
                model_calls_started=1,
                operation_model_calls_total=1,
            )

        with patch.object(
            V6RecoveryEngine,
            "recover_and_publish",
            autospec=True,
            side_effect=_fake_recover_and_publish,
        ):
            out = runner.run(config)
        self.assertEqual(out.status, "completed")
        self.assertTrue(store.token_cleared)
        self.assertIsNone(store.active_token)
        self.assertEqual(store.state, "IDLE")
        resolve_calls = [
            payload
            for path, payload in store.calls
            if path == "/github/v6/lease/resolve-hold"
        ]
        self.assertEqual(len(resolve_calls), 1)
        self.assertEqual(resolve_calls[0]["hold_record_comment_id"], owner2_cid)
        self.assertEqual(resolve_calls[0]["resolution_kind"], "enter_reconcile")
        self.assertEqual(resolve_calls[0]["anchor_comment_id"], owner2_cid)

    def test_pilot_runner_same_head_command_resolves_clean_holdless_evidence_invalid_only(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_engine import RecoveryCompleted

        now = 1_764_200_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        gen1_op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish"
        owner1 = _make_owner_record(
            slot_key=slot_key,
            operation_id=gen1_op,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        owner1_cid = pr.add_comment(format_v6_record_marker(owner1), is_app=True)["id"]
        intent1 = WriteIntentRecord(
            record_id=f"intent:{gen1_op}:1",
            operation_id=gen1_op,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_review_publish",
            payload_sha256="a" * 64,
            target_digest="b" * 64,
            generation=1,
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )
        pr.add_comment(format_v6_record_marker(intent1), is_app=True)
        receipt1 = CompletionReceiptRecord(
            record_id=f"receipt:{gen1_op}:1",
            operation_id=gen1_op,
            writer_epoch=1,
            github_effect_id=6001,
            payload_sha256="a" * 64,
            completed_at="2026-12-01T08:00:00Z",
        )
        pr.add_comment(format_v6_record_marker(receipt1), is_app=True)

        class _HoldResolvableStore(_SimulatedCoordinatorStore):
            def opener(self, request: Any, timeout: float | None = None) -> Any:
                import json
                from urllib.parse import urlsplit

                if urlsplit(request.full_url).path == "/github/v6/lease/resolve-hold":
                    payload = json.loads(request.data.decode("utf-8"))
                    self.calls.append(("/github/v6/lease/resolve-hold", payload))
                    self.state = "RECONCILING"
                    return self._json(
                        200,
                        {
                            "slot_key": self.slot_key,
                            "state": self.state,
                            "generation": self.generation,
                            "lease_epoch": self.lease_epoch,
                        },
                    )
                return super().opener(request, timeout=timeout)

        cmd_op = f"v6:{REPO_ID}:{PR_NUMBER}:command:2001"
        cmd_config = V6PilotRunConfig(
            provider="local-ollama",
            model="qwen3.5:4b",
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            operation_id=cmd_op,
            workflow_sha=WORKFLOW_SHA,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            event=GitHubEventKind.ISSUE_COMMENT,
            analyze_fresh_pr=False,
            workflow_operation=WorkflowOperation(
                HEAD_A,
                "command",
                lambda: None,
                source_id=2001,
                command_body="@reviewsensei override RS-123456 acceptable risk",
                command_actor="maintainer",
            ),
        )

        # Positive: clean_receipts on v6_lease_reconciliation_evidence_invalid resolves via owner1_cid and executes command.
        clean_store = _HoldResolvableStore(clock=lambda: now, pr=pr)
        clean_store.state = "HOLD"
        clean_store.last_reason_code = "v6_lease_reconciliation_evidence_invalid"
        clean_store.token_cleared = True
        clean_store.drain_revocation_outcome = "204"
        clean_store.generation = clean_store.lease_epoch = 1
        clean_store.owner_head_sha = HEAD_A
        clean_store.live_head_sha = HEAD_A
        clean_store.owner_comment_id = owner1_cid

        clean_runner = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "fixture",
                opener=clean_store.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
        )
        fake_outcome = RecoveryCompleted(
            operation_id=cmd_op,
            pr_head_sha=HEAD_A,
            receipt=None,
            github_effect_id=None,
            reconciled_from_existing_effect=False,
            used_pr_resident_result=False,
            model_calls_started=0,
            operation_model_calls_total=0,
        )
        with patch.object(
            clean_runner,
            "_execute_maintainer_command",
            return_value=(
                fake_outcome,
                "completed",
                None,
                None,
                [],
                True,
                None,
                None,
                (),
                None,
            ),
        ) as cmd_mock:
            out = clean_runner.run(cmd_config)
        self.assertEqual(out.status, "completed", out)
        cmd_mock.assert_called_once()
        resolve_calls = [
            payload
            for path, payload in clean_store.calls
            if path == "/github/v6/lease/resolve-hold"
        ]
        self.assertEqual(len(resolve_calls), 1)
        self.assertEqual(resolve_calls[0]["hold_record_comment_id"], owner1_cid)
        self.assertEqual(resolve_calls[0]["resolution_kind"], "enter_reconcile")
        self.assertEqual(resolve_calls[0]["anchor_comment_id"], owner1_cid)

        # Negative: without clean_receipts (missing receipt on an isolated PR), holdless v6_lease_reconciliation_evidence_invalid stays held without /resolve-hold or command execution.
        dirty_pr = _SimulatedPRSurface(head_sha=HEAD_A)
        dirty_owner1_cid = dirty_pr.add_comment(
            format_v6_record_marker(owner1), is_app=True
        )["id"]
        dirty_pr.add_comment(format_v6_record_marker(intent1), is_app=True)
        dirty_store = _HoldResolvableStore(clock=lambda: now, pr=dirty_pr)
        dirty_store.state = "HOLD"
        dirty_store.last_reason_code = "v6_lease_reconciliation_evidence_invalid"
        dirty_store.token_cleared = True
        dirty_store.drain_revocation_outcome = "204"
        dirty_store.generation = dirty_store.lease_epoch = 1
        dirty_store.owner_head_sha = HEAD_A
        dirty_store.live_head_sha = HEAD_A
        dirty_store.owner_comment_id = dirty_owner1_cid
        dirty_runner = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "fixture",
                opener=dirty_store.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(dirty_pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(dirty_pr.handle_app),
            clock=lambda: now,
        )
        with patch.object(
            dirty_runner,
            "_execute_maintainer_command",
        ) as dirty_cmd_mock:
            dirty_out = dirty_runner.run(cmd_config)
        self.assertEqual(dirty_out.status, "hold")
        dirty_cmd_mock.assert_not_called()
        self.assertFalse(
            any(
                path == "/github/v6/lease/resolve-hold" for path, _ in dirty_store.calls
            )
        )

    def test_deadline_hold_requires_prior_completed_output_from_the_same_plan(
        self,
    ) -> None:
        batches = ("batch-one", "batch-two", "batch-three")
        _, plan_sha, _ = _build_batch_plan(operation_id="op-gen7", batch_ids=batches)
        completed = BatchOutputRecord(
            record_id="batch-output:one",
            operation_id="op-gen7",
            batch_id=batches[0],
            plan_sha256=plan_sha,
            hunk_ids_reviewed=("src/batch-one.py#h0",),
            findings=(),
            summary="Checked.",
            provider="fixture",
        )
        checkpoint = BatchAttemptRecord(
            record_id=BATCH_CHECKPOINT_ID_PREFIX + "a" * 64,
            operation_id="op-gen7",
            batch_id=batches[1],
            attempt=1,
            plan_sha256=plan_sha,
            status="incomplete",
            provider_calls=2,
            diagnostic="v6_batch_partial:deadline_exceeded",
        )
        for output, blocker in (
            (completed, None),
            (replace(completed, plan_sha256="0" * 64), "unresolved_durable_hold"),
        ):
            with self.subTest(output_plan=output.plan_sha256):
                pr, slot, cid, _, _ = self._setup_prior_hold_pr(
                    batch_ids=batches,
                    target_batch_id=batches[2],
                    attempt_status="partial",
                    attempt_calls=1,
                    attempt_diagnostic="v6_batch_unverified:deadline_exceeded",
                    hold_reason_code="v6_batch_unverified:deadline_exceeded",
                    extra_records=(output, checkpoint),
                )
                recon = self._reconcile_takeover(pr, slot_key=slot)
                self.assertEqual(recon.blocker, blocker)
                self.assertEqual(
                    recon.prior_analysis_hold_comment_id,
                    cid if blocker is None else None,
                )

    def test_deadline_hold_stays_unresolved_for_dispatch_without_attempt_or_output(
        self,
    ) -> None:
        deadline = "v6_batch_unverified:deadline_exceeded"
        for missing_batch, batches in (
            ("held", ("held",)),
            ("sibling", ("sibling", "held")),
        ):
            with self.subTest(missing_batch=missing_batch):
                pr, slot, _, _, _ = self._setup_prior_hold_pr(
                    batch_ids=batches,
                    target_batch_id="held",
                    include_attempt=missing_batch != "held",
                    attempt_status="partial",
                    attempt_calls=1,
                    attempt_diagnostic=deadline,
                    hold_reason_code=deadline,
                )
                recon = self._reconcile_takeover(pr, slot_key=slot)
                self.assertEqual(recon.blocker, "unresolved_durable_hold")
                self.assertIsNone(recon.prior_analysis_hold_comment_id)

    def test_foreign_operation_cannot_supply_missing_deadline_sibling_charge(
        self,
    ) -> None:
        foreign, _, _, _, _ = self._setup_prior_hold_pr(
            operation_id="other-review",
            batch_ids=("sibling",),
            target_batch_id="sibling",
            attempt_record_id=BATCH_CHECKPOINT_ID_PREFIX + "b" * 64,
            attempt_status="incomplete",
            attempt_calls=1,
            attempt_diagnostic="v6_batch_partial:deadline_exceeded",
        )
        foreign_batch_records = tuple(
            record
            for comment in foreign.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(
                record, (BatchPlanRecord, BatchDispatchRecord, BatchAttemptRecord)
            )
        )
        deadline = "v6_batch_unverified:deadline_exceeded"
        pr, slot, _, _, _ = self._setup_prior_hold_pr(
            batch_ids=("sibling", "held"),
            target_batch_id="held",
            attempt_status="partial",
            attempt_calls=1,
            attempt_diagnostic=deadline,
            hold_reason_code=deadline,
            extra_records=foreign_batch_records,
        )
        recon = self._reconcile_takeover(pr, slot_key=slot)
        self.assertEqual(recon.blocker, "unresolved_durable_hold")
        self.assertIsNone(recon.prior_analysis_hold_comment_id)

    def test_deadline_hold_requires_a_paired_partial_on_a_different_head(self) -> None:
        deadline = "v6_batch_unverified:deadline_exceeded"
        batch = "batch-001-de3a16b316e9"
        for label, overrides, head in (
            ("charge exceeds plan", {"attempt_calls": 5}, HEAD_B),
            ("missing hold evidence", {"hold_missing_evidence": ()}, HEAD_B),
            ("failed instead of partial", {"attempt_status": "failed"}, HEAD_B),
            ("mismatched reason", {"attempt_diagnostic": "deadline_exceeded"}, HEAD_B),
            (
                "mismatched charge",
                {
                    "hold_missing_evidence": (
                        f"batch_attempt:{batch}:attempt:1:calls:0:status:partial",
                    )
                },
                HEAD_B,
            ),
            ("held head", {}, HEAD_A),
        ):
            with self.subTest(label=label):
                settings = {
                    "attempt_status": "partial",
                    "attempt_calls": 1,
                    "attempt_diagnostic": deadline,
                    "hold_reason_code": deadline,
                    **overrides,
                }
                pr, slot, _, _, _ = self._setup_prior_hold_pr(**settings)
                recon = self._reconcile_takeover(
                    pr, slot_key=slot, current_head_sha=head
                )
                self.assertEqual(recon.blocker, "unresolved_durable_hold")
                self.assertIsNone(recon.prior_analysis_hold_comment_id)

    def test_fail_closed_negative_cases_keep_unresolved_durable_hold(self) -> None:
        _, plan_sha, _ = _build_batch_plan(operation_id="op-gen7")
        conflicting_output = BatchOutputRecord(
            record_id="batch-output:op-gen7:batch-001:1",
            operation_id="op-gen7",
            batch_id="batch-001-de3a16b316e9",
            plan_sha256=plan_sha,
            hunk_ids_reviewed=("src/batch-001-de3a16b316e9.py#h0",),
            findings=(),
            summary="Conflict",
            provider="openai-compatible",
            model="gpt-4o-mini",
            attempt=1,
        )
        conflicting_attempt = BatchAttemptRecord(
            record_id="batch-attempt:op-gen7:conflict",
            operation_id="op-gen7",
            batch_id="batch-001-de3a16b316e9",
            attempt=1,
            plan_sha256=plan_sha,
            status="failed",
            provider_calls=1,
            diagnostic="v6_batch_continuation_unverified",
        )
        retained_id = f"{BATCH_CHECKPOINT_ID_PREFIX}{'b' * 64}"

        cases: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
            (
                "mismatched 1-element diagnostic",
                {
                    "attempt_diagnostic": "provider_failed",
                    "hold_reason_code": "v6_batch_continuation_unverified",
                },
                {},
            ),
            (
                "mismatched 2-element diagnostic tag",
                {
                    "attempt_diagnostic": "review_provider_format_invalid",
                    "hold_reason_code": "v6_batch_incomplete_coverage",
                    "hold_missing_evidence": (
                        "batch_attempt:batch-001-de3a16b316e9:attempt:1:calls:0:status:failed",
                        "diagnostic:other_diagnostic",
                    ),
                },
                {},
            ),
            (
                "2-element diagnostic equals reason_code",
                {
                    "attempt_diagnostic": "v6_batch_incomplete_coverage",
                    "hold_reason_code": "v6_batch_incomplete_coverage",
                    "hold_missing_evidence": (
                        "batch_attempt:batch-001-de3a16b316e9:attempt:1:calls:0:status:failed",
                        "diagnostic:v6_batch_incomplete_coverage",
                    ),
                },
                {},
            ),
            (
                "forged batch_attempt evidence",
                {
                    "attempt_diagnostic": "v6_batch_continuation_unverified",
                    "hold_reason_code": "v6_batch_continuation_unverified",
                    "hold_missing_evidence": (
                        "batch_attempt:batch-999:attempt:1:calls:0:status:failed",
                    ),
                },
                {},
            ),
            (
                "forged retained record_id",
                {
                    "attempt_record_id": retained_id,
                    "attempt_status": "incomplete",
                    "attempt_diagnostic": "v6_batch_partial:invalid_provider_output",
                    "hold_reason_code": "v6_batch_continuation_unverified",
                    "hold_missing_evidence": ("batch-checkpoint:" + "c" * 64,),
                },
                {},
            ),
            (
                "retained record_id with wrong reason_code",
                {
                    "attempt_record_id": retained_id,
                    "attempt_status": "incomplete",
                    "attempt_diagnostic": "v6_batch_partial:invalid_provider_output",
                    "hold_reason_code": "v6_batch_incomplete_coverage",
                    "hold_missing_evidence": (retained_id,),
                },
                {},
            ),
            (
                "retained record_id on unconfirmed failed non-continuation attempt",
                {
                    "attempt_record_id": "batch-attempt:op-gen7:non-cont",
                    "attempt_status": "failed",
                    "attempt_diagnostic": "provider_failed",
                    "hold_reason_code": "v6_batch_continuation_unverified",
                    "hold_missing_evidence": ("batch-attempt:op-gen7:non-cont",),
                },
                {},
            ),
            (
                "missing reviewed coverage shape rejected for continuation hold",
                {
                    "attempt_diagnostic": "v6_batch_continuation_unverified",
                    "hold_reason_code": "v6_batch_continuation_unverified",
                    "hold_missing_evidence": (
                        "missing reviewed coverage for expected hunk(s): ['h1']",
                    ),
                },
                {},
            ),
            (
                "ambiguous_write_outcome with effect_verification",
                {
                    "hold_reason_code": "ambiguous_write_outcome",
                    "hold_missing_evidence": (
                        "effect_verification:op-gen7:" + "0" * 64,
                    ),
                },
                {},
            ),
            (
                "ambiguous_write_outcome mimicking batch_attempt",
                {
                    "attempt_diagnostic": "ambiguous_write_outcome",
                    "hold_reason_code": "ambiguous_write_outcome",
                },
                {},
            ),
            (
                "2-element masking ambiguous_write_outcome",
                {
                    "attempt_diagnostic": "ambiguous_write_outcome",
                    "hold_reason_code": "v6_batch_inference_failed",
                    "hold_missing_evidence": (
                        "batch_attempt:batch-001-de3a16b316e9:attempt:1:calls:0:status:failed",
                        "diagnostic:ambiguous_write_outcome",
                    ),
                },
                {},
            ),
            (
                "unverified accounting v6_batch_unverified:unknown stays held",
                {
                    "attempt_status": "partial",
                    "attempt_calls": 2,
                    "attempt_diagnostic": "v6_batch_unverified:unknown",
                    "hold_reason_code": "v6_batch_unverified:unknown",
                },
                {},
            ),
            (
                "conflicting BatchOutputRecord fails closed for invalid_provider_output hold",
                {
                    "attempt_status": "partial",
                    "attempt_calls": 2,
                    "attempt_diagnostic": "v6_batch_unverified:invalid_provider_output",
                    "hold_reason_code": "v6_batch_unverified:invalid_provider_output",
                    "extra_records": (conflicting_output,),
                },
                {},
            ),
            (
                "2-element masking v6_batch_unverified stays held",
                {
                    "attempt_status": "partial",
                    "attempt_calls": 2,
                    "attempt_diagnostic": "v6_batch_unverified:invalid_provider_output",
                    "hold_reason_code": "v6_batch_inference_failed",
                    "hold_missing_evidence": (
                        "batch_attempt:batch-001-de3a16b316e9:attempt:1:calls:2:status:partial",
                        "diagnostic:v6_batch_unverified:invalid_provider_output",
                    ),
                },
                {},
            ),
            (
                "same head_sha refuses clearing hold",
                {
                    "attempt_diagnostic": "v6_batch_continuation_unverified",
                    "hold_reason_code": "v6_batch_continuation_unverified",
                    "live_head_sha": HEAD_A,
                },
                {"current_head_sha": HEAD_A},
            ),
            (
                "conflicting BatchOutputRecord fails closed",
                {
                    "attempt_diagnostic": "v6_batch_continuation_unverified",
                    "hold_reason_code": "v6_batch_continuation_unverified",
                    "extra_records": (conflicting_output,),
                },
                {},
            ),
            (
                "conflicting BatchOutputRecord fails closed on retained record_id",
                {
                    "attempt_record_id": retained_id,
                    "attempt_status": "incomplete",
                    "attempt_diagnostic": "v6_batch_partial:invalid_provider_output",
                    "hold_reason_code": "v6_batch_continuation_unverified",
                    "hold_missing_evidence": (retained_id,),
                    "extra_records": (conflicting_output,),
                },
                {},
            ),
            (
                "conflicting duplicate BatchAttemptRecord fails closed",
                {
                    "attempt_diagnostic": "v6_batch_continuation_unverified",
                    "hold_reason_code": "v6_batch_continuation_unverified",
                    "extra_records": (conflicting_attempt,),
                },
                {},
            ),
        ]

        for label, setup_kwargs, recon_kwargs in cases:
            with self.subTest(case=label):
                pr, slot_key, _hold_cid, _attempt, _ = self._setup_prior_hold_pr(
                    **setup_kwargs
                )
                recon = self._reconcile_takeover(pr, slot_key=slot_key, **recon_kwargs)
                self.assertEqual(recon.blocker, "unresolved_durable_hold")
                self.assertIsNone(recon.prior_analysis_hold_comment_id)
                self.assertEqual(len(recon.unresolved_holds), 1)

    def test_review_remaining_clears_planning_deadline_hold_and_resumes_pilot_runner(
        self,
    ) -> None:
        from review_sensei_github.v6_fresh_analysis import (
            V6FreshAnalysisContext,
            V6PlannedBatch,
            compute_trusted_policy_and_config_digests,
        )

        from review_sensei.configuration import default_configuration
        from review_sensei.models import ReviewRequest, ReviewResult

        now = 1_764_200_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        config_obj = default_configuration()
        policy_digest, config_digest = compute_trusted_policy_and_config_digests(
            config_obj, provider_name="openai-compatible", model_name="gpt-4o-mini"
        )
        batches: list[V6PlannedBatch] = []
        hunk_ids: list[str] = []
        inventory: list[dict[str, Any]] = []
        combined_diff = ""
        for idx, path in enumerate(("src/a.py", "src/b.py")):
            diff_text = (
                f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
                f"@@ -1 +1 @@\n-v = {idx}\n+v = {idx + 1}\n"
            )
            combined_diff += diff_text
            hunk_id = canonical_sha256({"path": path, "idx": idx})[:16]
            hunk_ids.append(hunk_id)
            batches.append(
                V6PlannedBatch(
                    batch_id=f"batch-{idx:03d}-{hunk_id[:12]}",
                    diff_text=diff_text,
                    diff_sha256=canonical_sha256(diff_text),
                    prompt_bytes=512,
                    paths=(path,),
                    primary_hunk_ids=(hunk_id,),
                    parent_hunk_ids=(hunk_id,),
                )
            )
            inventory.append(
                {
                    "path": path,
                    "status": "modified",
                    "disposition": "text",
                    "hunk_ids": [hunk_id],
                }
            )
        inv_sha = canonical_sha256(["src/a.py", "src/b.py"])
        dispatched_diffs: list[str] = []
        stop_batch_one = [True]

        class _PlanningDeadlineSvc:
            def run(
                self, req: ReviewRequest, budget: Any = None, **_: Any
            ) -> ReviewRun:
                dispatched_diffs.append(req.diff)
                if stop_batch_one[0] and "src/b.py" in req.diff:
                    return ReviewRun(
                        RunOutcome(status="partial", provider_calls=0),
                        ReviewResult(
                            summary="Planning deadline expired.",
                            comments=(),
                            provider="openai-compatible",
                            model="gpt-4o-mini",
                            review_status="partial",
                        ),
                        pending_reasons=("planning-deadline-exceeded",),
                    )
                return ReviewRun(
                    RunOutcome(status="reviewed", provider_calls=1),
                    ReviewResult(
                        summary="Batch clean.",
                        comments=(),
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                        review_status="complete",
                    ),
                )

        def _make_ctx() -> V6FreshAnalysisContext:
            return V6FreshAnalysisContext(
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                pr_title="PR #731 planning deadline repro",
                base_sha="1" * 40,
                merge_base_sha="1" * 40,
                head_sha=HEAD_A,
                inventory_sha256=inv_sha,
                inventory=tuple(inventory),
                non_text_changes=(),
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                max_provider_calls=4,
                planned_batches=tuple(batches),
                all_expected_hunk_ids=tuple(hunk_ids),
                sub_hunks_by_parent={},
                combined_diff_sha256=canonical_sha256(combined_diff),
                provider_name="openai-compatible",
                model_name="gpt-4o-mini",
                service=_PlanningDeadlineSvc(),
                review_deadline_seconds=1800,
            )

        store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        runner = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "fixture",
                opener=store.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
        )

        op1 = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish"
        step_summaries: list[str] = []
        cfg1 = V6PilotRunConfig(
            provider="local-ollama",
            model="qwen3.5:4b",
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            operation_id=op1,
            run_id=pr.run_id,
            run_attempt=pr.run_attempt,
            workflow_sha=WORKFLOW_SHA,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            event=GitHubEventKind.PULL_REQUEST,
            analyze_fresh_pr=True,
            step_summary_sink=step_summaries.append,
            fresh_analysis_context_loader=_make_ctx,
            workflow_operation=WorkflowOperation(HEAD_A, "review", lambda: None),
        )
        out1 = runner.run(cfg1)
        self.assertEqual(out1.status, "hold")
        self.assertEqual(
            out1.diagnostic, "v6_batch_unverified:planning-deadline-exceeded"
        )
        self.assertEqual(len(dispatched_diffs), 2)
        self.assertEqual(pr.reviews, [])
        self.assertTrue(
            any(
                "The review deadline expired during planning." in s
                and f"`@reviewsensei review remaining commit {HEAD_A[:12]}`" in s
                for s in step_summaries
            ),
            step_summaries,
        )

        hold_comments = [
            (c["body"], r)
            for c in pr.comments
            for r in extract_v6_record_markers(c["body"])
            if isinstance(r, DurableHoldRecord)
        ]
        self.assertEqual(len(hold_comments), 1)
        hold_body, hold_rec = hold_comments[0]
        self.assertEqual(
            hold_rec.reason_code, "v6_batch_unverified:planning-deadline-exceeded"
        )
        self.assertIn("The review deadline expired during planning.", hold_body)
        self.assertIn(
            f"`@reviewsensei review remaining commit {HEAD_A[:12]}`", hold_body
        )

        # Negative: ordinary same-head takeover without review_remaining or rescan stays held.
        recon_blocked = self._reconcile_takeover(
            pr,
            slot_key=store.slot_key,
            current_head_sha=HEAD_A,
            fresh_pull_request_review=False,
            allow_same_head_rescan=False,
            allow_same_head_review_remaining=False,
        )
        self.assertEqual(recon_blocked.blocker, "unresolved_durable_hold")

        # Negative: ambiguous_batch_inference_outcome must NOT clear under allow_same_head_review_remaining=True.
        pr_ambig, slot_ambig, _, _, _ = self._setup_prior_hold_pr(
            attempt_status="failed",
            include_attempt=False,
            hold_reason_code="ambiguous_batch_inference_outcome",
            hold_missing_evidence=("batch_dispatch:batch-001-de3a16b316e9:attempt:1",),
            live_head_sha=HEAD_A,
        )
        recon_ambig = self._reconcile_takeover(
            pr_ambig,
            slot_key=slot_ambig,
            current_head_sha=HEAD_A,
            fresh_pull_request_review=False,
            allow_same_head_rescan=False,
            allow_same_head_review_remaining=True,
        )
        self.assertEqual(recon_ambig.blocker, "unresolved_durable_hold")

        # Simulate coordinator HOLD state after gen-1 stop (as in production PR #731).
        store.state = "HOLD"
        store.last_reason_code = "v6_lease_hold"

        # Positive: @reviewsensei review remaining commit <sha> clears the hold,
        # adopts batch-000 with zero duplicate calls, runs only batch-001, and publishes!
        stop_batch_one[0] = False
        pr.run_id = 5003
        pr.run_attempt = 1
        op2 = f"v6:{REPO_ID}:{PR_NUMBER}:remaining:5001"
        cfg2 = V6PilotRunConfig(
            provider="local-ollama",
            model="qwen3.5:4b",
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            operation_id=op2,
            run_id=pr.run_id,
            run_attempt=pr.run_attempt,
            workflow_sha=WORKFLOW_SHA,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            event=GitHubEventKind.ISSUE_COMMENT,
            analyze_fresh_pr=True,
            review_remaining=True,
            fresh_analysis_context_loader=_make_ctx,
            workflow_operation=WorkflowOperation(
                HEAD_A,
                "review",
                lambda: None,
                source_id="5001",
                review_remaining=True,
                full_rescan=False,
            ),
        )
        out2 = runner.run(cfg2)
        self.assertEqual(out2.status, "completed", out2.diagnostic)
        self.assertEqual(len(dispatched_diffs), 3)
        self.assertIn("src/b.py", dispatched_diffs[2])
        self.assertNotIn("src/a.py", dispatched_diffs[2])
        self.assertEqual(len(pr.reviews), 1)
        self.assertEqual(pr.reviews[0]["commit_id"], HEAD_A)


class FreshHeadWorkflowTests(_Wave2BHarness):
    """Drive consecutive pull_request events against the same PR and coordinator."""

    def setUp(self):
        # Build the Git history before the workflow harness clears the process PATH.
        checkout = Path(self.enterContext(tempfile.TemporaryDirectory()))
        _git(checkout, "init", "-q")

        def commit(filename, content):
            (checkout / filename).write_text(content, encoding="utf-8")
            _git(checkout, "add", filename)
            _git(checkout, "-c", "commit.gpgsign=false", "commit", "-qm", filename)
            return _git(checkout, "rev-parse", "HEAD")

        base = commit("limits.py", "MAX_ITEMS = 10\n")
        published = commit("limits.py", "MAX_ITEMS = 0\n")
        self.old_head = commit("count.py", "count = 1\n")
        self.new_head = commit("count.py", "count = 2\n")
        git_transport = _load_real_repo_into_transport(
            checkout, base_sha=base, head_sha=self.new_head
        )
        super().setUp()
        pr_read = self.pr.handle_wf

        def read(call):
            if "/git/" in call["path"] or "/compare/" in call["path"]:
                return git_transport.request(
                    call["method"], call["path"], headers=call.get("headers")
                )
            return pr_read(call)

        self.sandbox.enter_context(patch.object(self.pr, "handle_wf", side_effect=read))
        self.pull["base"]["sha"] = self.pr.base_sha = base
        self.finding = ReviewComment(
            "limits.py", 1, "Retain a positive limit.", blocking=True
        )
        self._seed_review_envelope_and_thread(
            comments=(self.finding,), review_head=published
        )
        self.published_review = copy.deepcopy(self.pr.reviews[0])
        self.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_fresh_analysis.default_registry",
                return_value=self.registry.return_value,
            )
        )
        self.provider.complete.return_value = ProviderResponse(
            '{"summary":"Checked.","comments":[]}', "fixture"
        )

    def push(self, head):
        self.pull["head"]["sha"] = self.pr.head_sha = self.store.live_head_sha = head
        payload = self._event("pull_request")
        payload["action"] = "synchronize"
        return self._invoke_cli("pull_request", payload)

    def records(self, kind):
        return [
            record
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, kind)
        ]

    def stop_at_deadline(self):
        # Inject a bounded provider result at the discovery pass. The workflow
        # writes its own dispatch, attempt, durable HOLD and coordinator release.
        partial = ReviewRun(
            RunOutcome(status="partial", provider_calls=1),
            ReviewResult("Deadline reached.", (), "fixture", review_status="partial"),
            pending_reasons=("deadline_exceeded",),
        )
        with patch.object(ReviewService, "run", return_value=partial):
            rc, held = self.push(self.old_head)
        self.assertEqual(
            (rc, held["status"], held["diagnostic"]),
            (1, "hold", "v6_batch_unverified:deadline_exceeded"),
            held,
        )
        (attempt,) = self.records(BatchAttemptRecord)
        (hold,) = self.records(DurableHoldRecord)
        self.assertEqual(
            (attempt.status, attempt.provider_calls, attempt.diagnostic),
            ("partial", 1, hold.reason_code),
        )
        self.assertEqual(hold.pr_head_sha, self.old_head)
        self.assertEqual(self.pr.reviews, [self.published_review])
        return hold

    def test_fresh_head_reviews_after_deadline_and_retains_open_published_finding(self):
        old_hold = self.stop_at_deadline()
        old_attempts = self.records(BatchAttemptRecord)
        old_threads = copy.deepcopy(self.pr.review_threads)
        old_checks = copy.deepcopy(self.pr.check_runs)
        rc, fresh = self.push(self.new_head)
        self.assertEqual((rc, fresh["status"]), (0, "completed"), fresh)
        self.assertGreater(fresh["model_calls_started"], 0)
        self.assertEqual(self.records(DurableHoldRecord), [old_hold])
        self.assertEqual(self.records(BatchAttemptRecord), old_attempts)
        old_review, new_review = self.pr.reviews
        self.assertEqual(old_review, self.published_review)
        self.assertEqual(
            (new_review["commit_id"], new_review["state"]), (self.new_head, "COMMENTED")
        )
        self.assertEqual(fresh["check_conclusion"], "failure")
        (envelope,) = [
            record.findings_payload[0]
            for record in self.records(UnresolvedResultRecord)
            if record.pr_head_sha == self.new_head
        ]
        self.assertEqual(
            [row["body"] for row in envelope["carried_forward_findings"]],
            [self.finding.body],
        )
        self.assertEqual(self.pr.review_threads, old_threads)
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertEqual(self.pr.check_runs[:-1], old_checks)
        self.assertEqual(self.pr.check_runs[-1]["head_sha"], self.new_head)

    def test_batch_output_redacts_secret_patterns_in_llm_prose_before_ledger_write(
        self,
    ) -> None:
        token_like = "ghs" + "_test_token_12345"
        self.provider.complete.return_value = ProviderResponse(
            (
                '{"summary":"Observed literal '
                + token_like
                + ' in test fixture.","comments":[{"path":"count.py","line":1,'
                '"body":"Fixture assigns '
                + token_like
                + ' directly.","blocking":false,"severity":"low",'
                '"category":"maintainability"}]}'
            ),
            "fixture",
        )
        rc, outcome = self.push(self.old_head)
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        outputs = self.records(BatchOutputRecord)
        self.assertEqual(len(outputs), 1)
        self.assertNotIn(token_like, outputs[0].summary)
        self.assertIn("[REDACTED]", outputs[0].summary)
        self.assertEqual(len(outputs[0].findings), 1)
        self.assertIn("[REDACTED]", str(outputs[0].findings[0]["body"]))
        for comment in self.pr.comments:
            self.assertNotIn(token_like, comment["body"])

    def test_v6_secret_in_ledger_key_persists_accounted_failed_attempt_and_hold(
        self,
    ) -> None:
        from review_sensei_github import v6_fresh_analysis as _fa

        self.provider.complete.return_value = ProviderResponse(
            (
                '{"summary":"Checked.","comments":[{"path":"count.py","line":1,'
                '"body":"Finding to serialize.","blocking":false,"severity":"low",'
                '"category":"maintainability"}]}'
            ),
            "fixture",
        )

        def _poison_finding(comment: ReviewComment) -> dict[str, object]:
            row = _fa.serialize_v6_finding(comment)
            row["workflow_github_token"] = "forbidden-field-value"
            return row

        with patch(
            "review_sensei_github.v6_recovery_engine.serialize_v6_finding",
            side_effect=_poison_finding,
        ):
            rc_hold, held = self.push(self.old_head)
        self.assertEqual(
            (rc_hold, held["status"], held["diagnostic"]),
            (1, "hold", "v6_secret_in_ledger"),
            held,
        )
        self.assertEqual(self.records(BatchOutputRecord), [])
        (attempt,) = self.records(BatchAttemptRecord)
        self.assertEqual(attempt.status, "failed")
        self.assertEqual(attempt.diagnostic, "v6_secret_in_ledger")
        (hold,) = self.records(DurableHoldRecord)
        self.assertEqual(hold.reason_code, "v6_secret_in_ledger")

        rc_fresh, fresh = self.push(self.new_head)
        self.assertEqual((rc_fresh, fresh["status"]), (0, "completed"), fresh)

    def test_fresh_head_after_deadline_holds_when_broker_fence_reports_old_head(self):
        old_hold = self.stop_at_deadline()
        old_threads = copy.deepcopy(self.pr.review_threads)
        old_checks = copy.deepcopy(self.pr.check_runs)
        self.broker_head_sha = self.old_head

        rc, fresh = self.push(self.new_head)
        self.assertEqual(self.captured_configs[-1].head_sha, self.new_head)
        self.assertEqual(self.pr.head_sha, self.new_head)
        self.assertEqual(
            [
                body["head_sha"]
                for route, body in self.store.calls
                if route == "/github/v6/lease/acquire"
            ],
            [self.old_head, self.new_head],
        )
        self.assertEqual(
            (rc, fresh["status"], fresh["diagnostic"], fresh["model_calls_started"]),
            (1, "hold", "v6_stale_writer_head", 0),
            fresh,
        )
        self.provider.complete.assert_not_called()
        self.assertIn(old_hold, self.records(DurableHoldRecord))
        self.assertEqual(self.pr.reviews, [self.published_review])
        self.assertEqual(self.pr.review_threads, old_threads)
        # The broker attests the old head, so it cannot authorize even a
        # failing check (or a fresh check reservation) for the new head.
        self.assertEqual(self.pr.check_runs, old_checks)
        self.assertNotIn("check_run_id", fresh)

    def test_fresh_head_keeps_uncertain_native_write_held(self):
        old_hold = self.stop_at_deadline()
        # Simulate a crash after retaining a native write intent on an unscanned
        # surface (review_thread_mutation): no receipt or proof exists, so the
        # write stays uncertain even after revocation on a new head.
        intent = WriteIntentRecord(
            record_id="intent:old-thread-mutation",
            operation_id=old_hold.operation_id,
            writer_epoch=old_hold.lease_epoch,
            pr_head_sha=self.old_head,
            effect_kind="review_thread_mutation",
            payload_sha256="1" * 64,
            target_digest="1" * 64,
            target_location="/graphql",
        )
        self.pr.add_comment(format_v6_record_marker(intent))
        rc, fresh = self.push(self.new_head)
        self.assertEqual(
            (rc, fresh["status"], fresh["diagnostic"]),
            (1, "hold", "unproved_non_submission_after_intent"),
            fresh,
        )
        self.assertEqual(self.pr.reviews, [self.published_review])
        self.assertEqual(
            [(row["head_sha"], row["conclusion"]) for row in self.pr.check_runs],
            [(self.old_head, "action_required")],
        )
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertFalse(
            any(route.endswith("/resolve-hold") for route, _ in self.store.calls)
        )

    def test_fresh_head_recovers_stale_head_orphaned_review_intent_after_revocation(
        self,
    ):
        old_hold = self.stop_at_deadline()
        # Simulate an interrupted native review write with no landed review or
        # receipt while token_cleared=True: advancing to new_head proves zero
        # effect and recovers HOLD -> RECONCILING -> IDLE before reviewing new_head.
        intent = WriteIntentRecord(
            record_id="intent:old-review",
            operation_id=old_hold.operation_id,
            writer_epoch=old_hold.lease_epoch,
            pr_head_sha=self.old_head,
            effect_kind="pr_review_publish",
            payload_sha256="1" * 64,
            target_digest="1" * 64,
            target_location=f"/repos/{self.slug}/pulls/{PR_NUMBER}/reviews",
        )
        self.pr.add_comment(format_v6_record_marker(intent))
        rc, fresh = self.push(self.new_head)
        self.assertEqual((rc, fresh["status"]), (0, "completed"), fresh)
        self.assertTrue(any(r["commit_id"] == self.new_head for r in self.pr.reviews))
        reconcile_calls = [
            body
            for route, body in self.store.calls
            if route == "/github/v6/lease/complete-reconcile"
        ]
        self.assertTrue(
            any(
                item.get("resolution") == "proved_not_submitted"
                and item.get("stale_head_zero_effect") is True
                for call in reconcile_calls
                for item in call.get("reconciliation_evidence", {}).get(
                    "intent_resolutions", []
                )
            ),
            reconcile_calls,
        )

    def test_rescan_skips_prior_findings_and_recovers_verified_lost_write_and_ownerless_holds(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_engine import (
            _effect_tag,
            reconcile_immutable_records,
        )

        now = 1_764_200_000.0
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )

        # Gap A: _build_fresh_analysis_context_loader in active writer rescan sets include_prior_findings=False.
        pr_rescan = _SimulatedPRSurface(head_sha=HEAD_A)
        store_rescan = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr_rescan)
        runner_rescan = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "fixture",
                opener=store_rescan.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr_rescan.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(pr_rescan.handle_app),
            clock=lambda: now,
        )
        rescan_cfg = V6PilotRunConfig(
            provider="local-ollama",
            model="qwen3.5:4b",
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:9001",
            workflow_sha=WORKFLOW_SHA,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            event=GitHubEventKind.ISSUE_COMMENT,
            analyze_fresh_pr=True,
            workflow_operation=WorkflowOperation(
                HEAD_A,
                "review",
                lambda: None,
                source_id=9001,
                full_rescan=True,
            ),
        )
        from review_sensei_github.v6_fresh_analysis import V6FreshAnalysisError

        captured_include_prior: list[bool] = []
        with patch(
            "review_sensei_github.v6_pilot_runner._build_fresh_analysis_context_loader",
            side_effect=lambda *args, **kwargs: (
                captured_include_prior.append(
                    bool(kwargs.get("include_prior_findings", True))
                )
                or (
                    lambda: (_ for _ in ()).throw(
                        V6FreshAnalysisError(
                            "v6_fresh_analysis_failed",
                            "stop_after_probe",
                        )
                    )
                )
            ),
        ):
            out_a = runner_rescan.run(rescan_cfg)
        self.assertEqual(out_a.status, "hold")
        self.assertEqual(captured_include_prior, [False])

        # Gap B: lost_write_outcome_unverified hold recovers when live native review matches missing_evidence,
        # and fails closed when no live native review exists.
        pr_b = _SimulatedPRSurface(head_sha=HEAD_A)
        gen1_op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish"
        owner1 = _make_owner_record(
            slot_key=slot_key,
            operation_id=gen1_op,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        owner1_cid = pr_b.add_comment(format_v6_record_marker(owner1), is_app=True)[
            "id"
        ]
        payload_sha = canonical_sha256({"review": "landed"})
        intent1 = WriteIntentRecord(
            record_id=f"intent:{gen1_op}:1",
            operation_id=gen1_op,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_review_publish",
            payload_sha256=payload_sha,
            target_digest=payload_sha,
            generation=1,
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )
        pr_b.add_comment(format_v6_record_marker(intent1), is_app=True)
        hold1 = DurableHoldRecord(
            record_id=f"hold:{gen1_op}:1:1",
            slot_key=slot_key,
            generation=1,
            lease_epoch=1,
            operation_id=gen1_op,
            pr_head_sha=HEAD_A,
            reason_code="lost_write_outcome_unverified",
            missing_evidence=(f"effect_verification:{gen1_op}:{payload_sha}",),
            held_at="2026-12-01T08:01:00Z",
        )
        hold1_cid = pr_b.add_comment(format_v6_record_marker(hold1), is_app=True)["id"]
        ro_client_b = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr_b.handle_wf),
            broker_app_transport=_ScriptedTransport(
                lambda _c: (500, {}, {"message": "read-only"})
            ),
        )
        ro_engine_b = V6RecoveryEngine(ro_client_b, now_fn=lambda: now)

        # Negative first: without a landed native review, stay held on unresolved_durable_hold.
        recon_missing = ro_engine_b.reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            slot_key=slot_key,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            old_generation=1,
            old_lease_epoch=1,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            operation_id=rescan_cfg.operation_id,
            current_head_sha=HEAD_A,
            fresh_pull_request_review=False,
            allow_same_head_rescan=True,
            token_cleared=True,
        )
        self.assertEqual(recon_missing.blocker, "unresolved_durable_hold")
        self.assertIsNone(recon_missing.verified_lost_write_hold_comment_id)

        # Positive: add matching App review -> reconcile_takeover_read_only adopts it and resolves hold1_cid.
        rev_b = pr_b.add_review(
            f"Body\n\n{_effect_tag(gen1_op, payload_sha)}", commit_id=HEAD_A
        )
        recon_ok = ro_engine_b.reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            slot_key=slot_key,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            old_generation=1,
            old_lease_epoch=1,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            operation_id=rescan_cfg.operation_id,
            current_head_sha=HEAD_A,
            fresh_pull_request_review=False,
            allow_same_head_rescan=True,
            token_cleared=True,
        )
        self.assertIsNone(recon_ok.blocker)
        self.assertEqual(recon_ok.reconciliation_outcome, "adopted_missing_receipt")
        self.assertEqual(recon_ok.verified_lost_write_hold_comment_id, hold1_cid)
        self.assertEqual(recon_ok.old_owner_comment_id, owner1_cid)
        self.assertEqual(recon_ok.adopted_effects, ((intent1, rev_b["id"]),))

        # Check run_recovery helper skips hold1 once receipt1 matches intent1 (and rejects without receipt).
        from review_sensei_github.v6_recovery_engine import (
            _lost_write_hold_settled_by_ledger,
        )

        summary_unsettled = reconcile_immutable_records((intent1,), ())
        self.assertFalse(
            _lost_write_hold_settled_by_ledger(
                hold1,
                slot_key=slot_key,
                intents=(intent1,),
                matched_receipts=summary_unsettled.matched_receipts,
                non_submissions=(),
                comment_ids_by_record_id={},
            )
        )
        receipt1 = CompletionReceiptRecord(
            record_id=f"receipt:{gen1_op}:1",
            operation_id=gen1_op,
            writer_epoch=1,
            github_effect_id=rev_b["id"],
            payload_sha256=payload_sha,
            completed_at="2026-12-07T04:00:00Z",
        )
        summary_settled = reconcile_immutable_records((intent1,), (receipt1,))
        self.assertTrue(
            _lost_write_hold_settled_by_ledger(
                hold1,
                slot_key=slot_key,
                intents=(intent1,),
                matched_receipts=summary_settled.matched_receipts,
                non_submissions=(),
                comment_ids_by_record_id={},
            )
        )

        # Gap C: ownerless generation 2 (with inherited gen-1 owner in slot) recovers HOLD -> RECONCILING -> IDLE.
        from review_sensei_github.v6_recovery_engine import RecoveryCompleted

        pr_c = _SimulatedPRSurface(head_sha=HEAD_B)
        gen1_c_op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish"
        owner1_c = _make_owner_record(
            slot_key=slot_key,
            operation_id=gen1_c_op,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        owner1_c_cid = pr_c.add_comment(format_v6_record_marker(owner1_c), is_app=True)[
            "id"
        ]
        gen2_c_op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_B[:12]}:check"
        chk_sha = canonical_sha256({"conclusion": "action_required"})
        intent2_c = WriteIntentRecord(
            record_id=f"intent:{gen2_c_op}:2",
            operation_id=gen2_c_op,
            writer_epoch=2,
            pr_head_sha=HEAD_B,
            effect_kind="check_run",
            payload_sha256=chk_sha,
            target_digest=chk_sha,
            generation=2,
            target_location=f"/repos/{OWNER}/{REPO}/check-runs",
        )
        intent2_c_cid = pr_c.add_comment(
            format_v6_record_marker(intent2_c), is_app=True
        )["id"]
        receipt2_c = CompletionReceiptRecord(
            record_id=f"receipt:{gen2_c_op}:2",
            operation_id=gen2_c_op,
            writer_epoch=2,
            github_effect_id=8801,
            payload_sha256=chk_sha,
            completed_at="2026-12-07T04:12:00Z",
        )
        pr_c.add_comment(format_v6_record_marker(receipt2_c), is_app=True)

        class _OwnerlessHoldStore(_SimulatedCoordinatorStore):
            def opener(self, request: Any, timeout: float | None = None) -> Any:
                import json
                from urllib.parse import urlsplit

                if urlsplit(request.full_url).path == "/github/v6/lease/resolve-hold":
                    payload = json.loads(request.data.decode("utf-8"))
                    self.calls.append(("/github/v6/lease/resolve-hold", payload))
                    self.state = "RECONCILING"
                    return self._json(
                        200,
                        {
                            "slot_key": self.slot_key,
                            "state": self.state,
                            "generation": self.generation,
                            "lease_epoch": self.lease_epoch,
                        },
                    )
                return super().opener(request, timeout=timeout)

        store_c = _OwnerlessHoldStore(clock=lambda: now, pr=pr_c)
        store_c.state = "HOLD"
        store_c.last_reason_code = "v6_lease_reconciliation_evidence_invalid"
        store_c.token_cleared = True
        store_c.drain_revocation_outcome = "204"
        store_c.generation = store_c.lease_epoch = 2
        store_c.owner_head_sha = HEAD_B
        store_c.live_head_sha = HEAD_B
        store_c.owner_comment_id = owner1_c_cid

        runner_c = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "fixture",
                opener=store_c.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr_c.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(pr_c.handle_app),
            clock=lambda: now,
        )
        rescan_b_cfg = V6PilotRunConfig(
            provider="local-ollama",
            model="qwen3.5:4b",
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_B,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:9002",
            workflow_sha=WORKFLOW_SHA,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            event=GitHubEventKind.ISSUE_COMMENT,
            analyze_fresh_pr=True,
            workflow_operation=WorkflowOperation(
                HEAD_B,
                "review",
                lambda: None,
                source_id=9002,
                full_rescan=True,
            ),
        )

        def _fake_recover_gen3(
            _self: Any, req: Any, **_kwargs: Any
        ) -> RecoveryCompleted:
            gen3_owner = _make_owner_record(
                slot_key=req.slot_key,
                operation_id=req.operation_id,
                generation=req.generation,
                lease_epoch=req.ownership_proof.writer_epoch,
                pr_head_sha=HEAD_B,
            )
            gen3_owner_cid = pr_c.add_comment(
                format_v6_record_marker(gen3_owner), is_app=True
            )["id"]
            receipt = CompletionReceiptRecord(
                record_id=f"receipt:{req.operation_id}:3",
                operation_id=req.operation_id,
                writer_epoch=req.ownership_proof.writer_epoch,
                github_effect_id=8802,
                payload_sha256="0" * 64,
                completed_at="2026-12-07T04:15:00Z",
            )
            receipt_cid = pr_c.add_comment(
                format_v6_record_marker(receipt), is_app=True
            )["id"]
            return RecoveryCompleted(
                operation_id=req.operation_id,
                pr_head_sha=HEAD_B,
                receipt=receipt,
                github_effect_id=8802,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                owner_comment_id=gen3_owner_cid,
                receipt_comment_id=receipt_cid,
                model_calls_started=1,
                operation_model_calls_total=1,
            )

        with patch.object(
            V6RecoveryEngine,
            "recover_and_publish",
            autospec=True,
            side_effect=_fake_recover_gen3,
        ):
            out_c = runner_c.run(rescan_b_cfg)
        self.assertEqual(out_c.status, "completed", out_c)
        resolve_c = [
            p for path, p in store_c.calls if path == "/github/v6/lease/resolve-hold"
        ]
        self.assertEqual(len(resolve_c), 1)
        self.assertIsNone(resolve_c[0].get("hold_record_comment_id"))
        self.assertEqual(resolve_c[0].get("anchor_comment_id"), intent2_c_cid)
        reconcile_c = [
            p
            for path, p in store_c.calls
            if path == "/github/v6/lease/complete-reconcile"
        ]
        # First complete-reconcile is takeover for gen 2: must omit old_owner_comment_id and anchor_comment_id.
        self.assertNotIn(
            "old_owner_comment_id", reconcile_c[0]["reconciliation_evidence"]
        )
        self.assertNotIn("anchor_comment_id", reconcile_c[0])
        acquire_c = [
            p for path, p in store_c.calls if path == "/github/v6/lease/acquire"
        ]
        self.assertEqual(len(acquire_c), 1)
        self.assertNotIn("predecessor_anchor_comment_id", acquire_c[0])

    def test_review_remaining_skips_prior_findings_when_continuing_rescan_plan(
        self,
    ) -> None:
        from review_sensei_github.v6_fresh_analysis import V6FreshAnalysisError
        from review_sensei_github.v6_pagination import NoProgressGuard
        from review_sensei_github.v6_recovery_engine import (
            RecoveryRequest,
            V6RecoveryEngine,
            _CollectedLedger,
        )
        from review_sensei_github.v6_recovery_ledger import (
            BatchPlanRecord,
            WriterOwnershipProof,
        )

        rescan_op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:9001"
        pr_op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_B[:12]}:pr_review_publish"
        rem_op = f"v6:{REPO_ID}:{PR_NUMBER}:remaining:9002"
        common_batches = (
            {
                "batch_id": "batch-000",
                "diff_sha256": "0" * 64,
                "primary_hunk_ids": ("a.py#h1",),
            },
        )
        rescan_plan = BatchPlanRecord(
            record_id=f"batch-plan:{rescan_op}:0",
            operation_id=rescan_op,
            base_sha="a" * 40,
            merge_base_sha="b" * 40,
            pr_head_sha=HEAD_B,
            inventory_sha256="1" * 64,
            policy_digest="2" * 64,
            configuration_digest="3" * 64,
            max_provider_calls=4,
            batches=common_batches,
            exclude_prior_findings=True,
        )
        normal_plan = BatchPlanRecord(
            record_id=f"batch-plan:{pr_op}:0",
            operation_id=pr_op,
            base_sha="a" * 40,
            merge_base_sha="b" * 40,
            pr_head_sha=HEAD_B,
            inventory_sha256="1" * 64,
            policy_digest="2" * 64,
            configuration_digest="3" * 64,
            max_provider_calls=4,
            batches=common_batches,
        )

        def _fail_prior() -> Any:
            raise V6FreshAnalysisError("used_prior", "used_prior")

        def _fail_no_prior() -> Any:
            raise V6FreshAnalysisError("used_no_prior", "used_no_prior")

        pr_surface = _SimulatedPRSurface(head_sha=HEAD_B)
        engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr_surface.handle_wf),
                broker_app_transport=_ScriptedTransport(pr_surface.handle_app),
                is_ghec=False,
            ),
            now_fn=lambda: 1_764_200_000.0,
        )
        req = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id=rem_op,
            ownership_proof=WriterOwnershipProof(
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                operation_id=rem_op,
                run_id=101,
                run_attempt=1,
                writer_epoch=5,
                pr_head_sha=HEAD_B,
                verified_by_broker=True,
            ),
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=(),
            emit_durable_hold_on_pr=False,
            fresh_analysis_context_loader=_fail_prior,
            fresh_analysis_context_loader_no_prior=_fail_no_prior,
            review_remaining=True,
        )

        rescan_ledger = _CollectedLedger(
            owners=(),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=None,
            comment_ids_by_record_id={rescan_plan.record_id: 100},
            owner_comment_ids_by_generation={},
            batch_plans=(rescan_plan,),
        )
        _, _, _, _, _, _, _, _, _, hold_rescan = (
            engine._run_restartable_batch_analysis_impl(
                request=req,
                guard=NoProgressGuard(operation_id=req.operation_id),
                prior_hint=None,
                collected=rescan_ledger,
                owners=(),
                owner_cid=None,
                unresolved_results=(),
                result_parts=(),
                result_manifests=(),
                comment_ids_by_record_id={rescan_plan.record_id: 100},
                pause_accounting={"op_calls_total": 0, "op_calls_unknown": False},
            )
        )
        assert hold_rescan is not None
        self.assertEqual(hold_rescan.blocker, "used_no_prior")

        normal_ledger = _CollectedLedger(
            owners=(),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=None,
            comment_ids_by_record_id={
                rescan_plan.record_id: 100,
                normal_plan.record_id: 200,
            },
            owner_comment_ids_by_generation={},
            batch_plans=(rescan_plan, normal_plan),
        )
        _, _, _, _, _, _, _, _, _, hold_normal = (
            engine._run_restartable_batch_analysis_impl(
                request=req,
                guard=NoProgressGuard(operation_id=req.operation_id),
                prior_hint=None,
                collected=normal_ledger,
                owners=(),
                owner_cid=None,
                unresolved_results=(),
                result_parts=(),
                result_manifests=(),
                comment_ids_by_record_id={
                    rescan_plan.record_id: 100,
                    normal_plan.record_id: 200,
                },
                pause_accounting={"op_calls_total": 0, "op_calls_unknown": False},
            )
        )
        assert hold_normal is not None
        self.assertEqual(hold_normal.blocker, "used_prior")

    def test_chained_review_remaining_preserves_prior_findings_after_normal_pr_plan(
        self,
    ) -> None:
        from dataclasses import replace

        from review_sensei_github.v6_fresh_analysis import (
            V6FreshAnalysisContext,
            V6FreshAnalysisError,
            V6PlannedBatch,
        )
        from review_sensei_github.v6_pagination import NoProgressGuard
        from review_sensei_github.v6_recovery_engine import (
            RecoveryRequest,
            V6RecoveryEngine,
            _CollectedLedger,
        )
        from review_sensei_github.v6_recovery_engine.batch_planning import (
            _split_batch_plan_into_parts,
        )
        from review_sensei_github.v6_recovery_ledger import (
            BatchPlanManifestRecord,
            BatchPlanRecord,
            WriterOwnershipProof,
            extract_v6_record_markers,
            format_v6_record_comment,
        )
        from review_sensei_github.v6_remaining_review import (
            reconstruct_split_batch_plan,
        )

        from review_sensei.errors import ReviewInputError

        pr_op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_B[:12]}:pr_review_publish"
        rem1_op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:9001"
        rem2_op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:9002"
        common_batches = (
            {
                "batch_id": "batch-000",
                "diff_sha256": "0" * 64,
                "primary_hunk_ids": ("a.py#h1",),
            },
        )

        normal_plan = BatchPlanRecord(
            record_id=f"batch-plan:{pr_op}:0",
            operation_id=pr_op,
            base_sha="a" * 40,
            merge_base_sha="b" * 40,
            pr_head_sha=HEAD_B,
            inventory_sha256="1" * 64,
            policy_digest="2" * 64,
            configuration_digest="3" * 64,
            max_provider_calls=4,
            batches=common_batches,
            exclude_prior_findings=False,
        )
        rem1_continuation_plan = BatchPlanRecord(
            record_id=f"batch-plan:{rem1_op}:0",
            operation_id=rem1_op,
            base_sha="a" * 40,
            merge_base_sha="b" * 40,
            pr_head_sha=HEAD_B,
            inventory_sha256="1" * 64,
            policy_digest="2" * 64,
            configuration_digest="3" * 64,
            max_provider_calls=4,
            batches=common_batches,
            exclude_prior_findings=False,
        )
        # Same head, same batches, no completion receipt, but explicitly started as rescan.
        rem1_same_content_rescan_plan = replace(
            rem1_continuation_plan, exclude_prior_findings=True
        )

        def _fail_prior() -> Any:
            raise V6FreshAnalysisError("used_prior", "used_prior")

        def _fail_no_prior() -> Any:
            raise V6FreshAnalysisError("used_no_prior", "used_no_prior")

        pr_surface = _SimulatedPRSurface(head_sha=HEAD_B)
        engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr_surface.handle_wf),
                broker_app_transport=_ScriptedTransport(pr_surface.handle_app),
                is_ghec=False,
            ),
            now_fn=lambda: 1_764_200_000.0,
        )
        req = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id=rem2_op,
            ownership_proof=WriterOwnershipProof(
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                operation_id=rem2_op,
                run_id=101,
                run_attempt=1,
                writer_epoch=5,
                pr_head_sha=HEAD_B,
                verified_by_broker=True,
            ),
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=(),
            emit_durable_hold_on_pr=False,
            fresh_analysis_context_loader=_fail_prior,
            fresh_analysis_context_loader_no_prior=_fail_no_prior,
            review_remaining=True,
        )

        def _run_with_ledger(
            plans: tuple[BatchPlanRecord, ...],
            cids: dict[str, int],
            manifests: tuple[BatchPlanManifestRecord, ...] = (),
            plan_parts: tuple[Any, ...] = (),
            request_override: RecoveryRequest | None = None,
        ) -> str:
            ledger = _CollectedLedger(
                owners=(),
                intents=(),
                receipts=(),
                non_submissions=(),
                holds=(),
                unresolved_results=(),
                hints=(),
                app_marker_comments=(),
                review_writers={},
                anchor_comment_id=None,
                comment_ids_by_record_id=cids,
                owner_comment_ids_by_generation={},
                batch_plans=plans,
                batch_plan_manifests=manifests,
                batch_plan_parts=plan_parts,
            )
            effective_req = request_override or req
            _, _, _, _, _, _, _, _, _, hold = (
                engine._run_restartable_batch_analysis_impl(
                    request=effective_req,
                    guard=NoProgressGuard(operation_id=effective_req.operation_id),
                    prior_hint=None,
                    collected=ledger,
                    owners=(),
                    owner_cid=None,
                    unresolved_results=(),
                    result_parts=(),
                    result_manifests=(),
                    comment_ids_by_record_id=cids,
                    pause_accounting={"op_calls_total": 0, "op_calls_unknown": False},
                )
            )
            assert hold is not None
            return hold.blocker

        # 1. Unfinished normal PR plan + 1st review remaining (exclude_prior_findings=False) -> keeps prior findings.
        self.assertEqual(
            _run_with_ledger(
                (normal_plan, rem1_continuation_plan),
                {normal_plan.record_id: 100, rem1_continuation_plan.record_id: 200},
            ),
            "used_prior",
        )
        # 2. Unfinished normal PR plan (no receipt) + explicit same-content rescan (exclude_prior_findings=True) -> skips prior findings.
        self.assertEqual(
            _run_with_ledger(
                (normal_plan, rem1_same_content_rescan_plan),
                {
                    normal_plan.record_id: 100,
                    rem1_same_content_rescan_plan.record_id: 200,
                },
            ),
            "used_no_prior",
        )

        scoped_req = replace(
            req,
            base_sha="a" * 40,
            merge_base_sha="b" * 40,
            inventory_sha256="1" * 64,
            policy_digest="2" * 64,
            configuration_digest="3" * 64,
        )

        # 2b. Flagless legacy :rescan: plan after a normal PR plan is ambiguous -> fail closed.
        rem1_legacy_plan = replace(rem1_continuation_plan, exclude_prior_findings=None)
        legacy_ledger = _CollectedLedger(
            owners=(),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=None,
            comment_ids_by_record_id={
                normal_plan.record_id: 100,
                rem1_legacy_plan.record_id: 200,
            },
            owner_comment_ids_by_generation={},
            batch_plans=(normal_plan, rem1_legacy_plan),
        )
        _, _, _, _, _, _, _, _, _, legacy_hold = (
            engine._run_restartable_batch_analysis_impl(
                request=scoped_req,
                guard=NoProgressGuard(operation_id=scoped_req.operation_id),
                prior_hint=None,
                collected=legacy_ledger,
                owners=(),
                owner_cid=None,
                unresolved_results=(),
                result_parts=(),
                result_manifests=(),
                comment_ids_by_record_id={
                    normal_plan.record_id: 100,
                    rem1_legacy_plan.record_id: 200,
                },
                pause_accounting={"op_calls_total": 0, "op_calls_unknown": False},
            )
        )
        assert legacy_hold is not None
        self.assertEqual(legacy_hold.blocker, "v6_remaining_prior_mode_unverified")
        self.assertEqual(
            legacy_hold.missing_evidence,
            (f"prior_findings_mode:{rem1_legacy_plan.record_id}",),
        )

        # 2c. Flagless legacy :rescan: plan with NO predecessor visible is still ambiguous -> fail closed.
        lone_legacy_ledger = _CollectedLedger(
            owners=(),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=None,
            comment_ids_by_record_id={rem1_legacy_plan.record_id: 200},
            owner_comment_ids_by_generation={},
            batch_plans=(rem1_legacy_plan,),
        )
        _, _, _, _, _, _, _, _, _, lone_legacy_hold = (
            engine._run_restartable_batch_analysis_impl(
                request=scoped_req,
                guard=NoProgressGuard(operation_id=scoped_req.operation_id),
                prior_hint=None,
                collected=lone_legacy_ledger,
                owners=(),
                owner_cid=None,
                unresolved_results=(),
                result_parts=(),
                result_manifests=(),
                comment_ids_by_record_id={rem1_legacy_plan.record_id: 200},
                pause_accounting={"op_calls_total": 0, "op_calls_unknown": False},
            )
        )
        assert lone_legacy_hold is not None
        self.assertEqual(lone_legacy_hold.blocker, "v6_remaining_prior_mode_unverified")
        self.assertEqual(
            lone_legacy_hold.missing_evidence,
            (f"prior_findings_mode:{rem1_legacy_plan.record_id}",),
        )

        # 2d. Even without no-prior loader, hold on ambiguous legacy plan or explicit no-prior plan.
        req_without_no_prior = replace(
            scoped_req, fresh_analysis_context_loader_no_prior=None
        )
        _, _, _, _, _, _, _, _, _, no_loader_ambig_hold = (
            engine._run_restartable_batch_analysis_impl(
                request=req_without_no_prior,
                guard=NoProgressGuard(operation_id=req.operation_id),
                prior_hint=None,
                collected=lone_legacy_ledger,
                owners=(),
                owner_cid=None,
                unresolved_results=(),
                result_parts=(),
                result_manifests=(),
                comment_ids_by_record_id={rem1_legacy_plan.record_id: 200},
                pause_accounting={"op_calls_total": 0, "op_calls_unknown": False},
            )
        )
        assert no_loader_ambig_hold is not None
        self.assertEqual(
            no_loader_ambig_hold.blocker, "v6_remaining_prior_mode_unverified"
        )
        self.assertEqual(
            no_loader_ambig_hold.missing_evidence,
            (f"prior_findings_mode:{rem1_legacy_plan.record_id}",),
        )
        explicit_rescan_ledger = _CollectedLedger(
            owners=(),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=None,
            comment_ids_by_record_id={rem1_same_content_rescan_plan.record_id: 200},
            owner_comment_ids_by_generation={},
            batch_plans=(rem1_same_content_rescan_plan,),
        )
        _, _, _, _, _, _, _, _, _, no_loader_rescan_hold = (
            engine._run_restartable_batch_analysis_impl(
                request=req_without_no_prior,
                guard=NoProgressGuard(operation_id=req.operation_id),
                prior_hint=None,
                collected=explicit_rescan_ledger,
                owners=(),
                owner_cid=None,
                unresolved_results=(),
                result_parts=(),
                result_manifests=(),
                comment_ids_by_record_id={rem1_same_content_rescan_plan.record_id: 200},
                pause_accounting={"op_calls_total": 0, "op_calls_unknown": False},
            )
        )
        assert no_loader_rescan_hold is not None
        self.assertEqual(
            no_loader_rescan_hold.blocker, "v6_remaining_prior_mode_unverified"
        )
        self.assertEqual(
            no_loader_rescan_hold.missing_evidence,
            (
                f"prior_findings_loader_unavailable:{rem1_same_content_rescan_plan.record_id}",
            ),
        )

        # 3. Split manifest selection, marker round-trip, and mismatch rejection.
        _, cont_parts, cont_manifest = _split_batch_plan_into_parts(
            rem1_continuation_plan, input_digest="a" * 12
        )
        _, rescan_parts, rescan_manifest = _split_batch_plan_into_parts(
            rem1_same_content_rescan_plan, input_digest="a" * 12
        )
        self.assertIs(cont_manifest.exclude_prior_findings, False)
        self.assertIs(rescan_manifest.exclude_prior_findings, True)
        self.assertEqual(
            extract_v6_record_markers(format_v6_record_comment(cont_manifest)),
            (cont_manifest,),
        )
        self.assertEqual(
            extract_v6_record_markers(format_v6_record_comment(rescan_manifest)),
            (rescan_manifest,),
        )
        self.assertEqual(
            reconstruct_split_batch_plan(
                manifest_rec=cont_manifest, plan_parts=cont_parts
            ).exclude_prior_findings,
            False,
        )
        self.assertEqual(
            reconstruct_split_batch_plan(
                manifest_rec=rescan_manifest, plan_parts=rescan_parts
            ).exclude_prior_findings,
            True,
        )
        with self.assertRaises(ReviewInputError):
            reconstruct_split_batch_plan(
                manifest_rec=replace(cont_manifest, exclude_prior_findings=True),
                plan_parts=cont_parts,
            )
        self.assertEqual(
            _run_with_ledger(
                (normal_plan,),
                {normal_plan.record_id: 100, cont_manifest.record_id: 200},
                manifests=(cont_manifest,),
                plan_parts=cont_parts,
            ),
            "used_prior",
        )
        self.assertEqual(
            _run_with_ledger(
                (normal_plan,),
                {normal_plan.record_id: 100, rescan_manifest.record_id: 200},
                manifests=(rescan_manifest,),
                plan_parts=rescan_parts,
            ),
            "used_no_prior",
        )
        # Split manifest missing its parts must fail closed without invoking either loader.
        self.assertEqual(
            _run_with_ledger(
                (normal_plan,),
                {normal_plan.record_id: 100, rescan_manifest.record_id: 200},
                manifests=(rescan_manifest,),
                plan_parts=(),
                request_override=scoped_req,
            ),
            "v6_remaining_prior_mode_unverified",
        )
        # Newer plan with mismatched policy_digest must not override a scoped normal plan's mode.
        mismatched_policy_rescan = replace(
            rem1_same_content_rescan_plan, policy_digest="f" * 64
        )
        self.assertEqual(
            _run_with_ledger(
                (normal_plan, mismatched_policy_rescan),
                {
                    normal_plan.record_id: 100,
                    mismatched_policy_rescan.record_id: 200,
                },
                request_override=scoped_req,
            ),
            "used_prior",
        )
        # Coverage adoption must agree with the continuation's prior-finding mode.
        from review_sensei_github.v6_recovery_engine.engine_batch_runner import (
            _plan_matches_prior_mode,
            _resolve_latest_plan_prior_mode,
        )

        # allowed_operations filters out newer opposite-mode plans outside the window.
        self.assertEqual(
            _resolve_latest_plan_prior_mode(
                _CollectedLedger(
                    owners=(),
                    intents=(),
                    receipts=(),
                    non_submissions=(),
                    holds=(),
                    unresolved_results=(),
                    hints=(),
                    app_marker_comments=(),
                    review_writers={},
                    anchor_comment_id=None,
                    comment_ids_by_record_id={
                        normal_plan.record_id: 100,
                        rem1_same_content_rescan_plan.record_id: 200,
                    },
                    owner_comment_ids_by_generation={},
                    batch_plans=(normal_plan, rem1_same_content_rescan_plan),
                ),
                pr_head_sha=HEAD_B,
                pull_request=PR_NUMBER,
                allowed_operations=frozenset({normal_plan.operation_id}),
            ),
            ("prior", normal_plan.record_id),
        )

        self.assertFalse(
            _plan_matches_prior_mode(
                normal_plan, pull_request=PR_NUMBER, exclude_prior_findings=True
            )
        )
        self.assertTrue(
            _plan_matches_prior_mode(
                rem1_same_content_rescan_plan,
                pull_request=PR_NUMBER,
                exclude_prior_findings=True,
            )
        )
        self.assertFalse(
            _plan_matches_prior_mode(
                rem1_legacy_plan,
                pull_request=PR_NUMBER,
                exclude_prior_findings=False,
            )
        )

        # 4. End-to-end runner plan persistence -> marker reload -> next review remaining.
        class _StopAfterPlanCapture(RuntimeError):
            pass

        planned_batch = V6PlannedBatch(
            batch_id="batch-000",
            diff_text="diff --git a/a.py b/a.py\n",
            diff_sha256="0" * 64,
            paths=("a.py",),
            primary_hunk_ids=("a.py#h1",),
            parent_hunk_ids=("a.py#h1",),
            prompt_bytes=100,
        )
        matching_normal_plan = replace(
            normal_plan, batches=(planned_batch.to_plan_dict(),)
        )
        e2e_ctx = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            pr_title="Test PR",
            base_sha="a" * 40,
            merge_base_sha="b" * 40,
            head_sha=HEAD_B,
            inventory_sha256="1" * 64,
            inventory=(),
            non_text_changes=(),
            policy_digest="2" * 64,
            configuration_digest="3" * 64,
            max_provider_calls=4,
            planned_batches=(planned_batch,),
            discovery_hunk_records=(),
            all_expected_hunk_ids=("a.py#h1",),
            combined_diff_sha256="0" * 64,
            has_unsupported=False,
            sub_hunks_by_parent={},
            provider_name="openai-compatible",
            model_name="test-model",
            service=None,
        )
        for full_rescan, expected_exclude, expected_next_loader in (
            (False, False, "used_prior"),
            (True, True, "used_no_prior"),
        ):
            op_id = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:{9100 + int(full_rescan)}"
            runner_surface = _SimulatedPRSurface(head_sha=HEAD_B)
            runner_engine = V6RecoveryEngine(
                DualCredentialGitHubClient(
                    workflow_token_transport=_ScriptedTransport(
                        runner_surface.handle_wf
                    ),
                    broker_app_transport=_ScriptedTransport(runner_surface.handle_app),
                    is_ghec=False,
                ),
                now_fn=lambda: 1_764_200_000.0,
            )
            run1_req = replace(
                req,
                operation_id=op_id,
                ownership_proof=replace(req.ownership_proof, operation_id=op_id),
                fresh_analysis_context_loader=lambda: e2e_ctx,
                fresh_analysis_context_loader_no_prior=_fail_no_prior,
                review_remaining=not full_rescan,
                full_rescan=full_rescan,
            )
            run1_ledger = _CollectedLedger(
                owners=(),
                intents=(),
                receipts=(),
                non_submissions=(),
                holds=(),
                unresolved_results=(),
                hints=(),
                app_marker_comments=(),
                review_writers={},
                anchor_comment_id=None,
                comment_ids_by_record_id={matching_normal_plan.record_id: 100},
                owner_comment_ids_by_generation={},
                batch_plans=(matching_normal_plan,),
            )
            captured_markers: list[str] = []

            def _capture_marker_and_stop(**kwargs: Any) -> int:
                captured_markers.append(format_v6_record_comment(kwargs["record"]))
                raise _StopAfterPlanCapture

            with (
                unittest.mock.patch.object(
                    runner_engine,
                    "_post_ledger_marker_with_rescan",
                    side_effect=_capture_marker_and_stop,
                ),
                self.assertRaises(_StopAfterPlanCapture),
            ):
                runner_engine._run_restartable_batch_analysis_impl(
                    request=run1_req,
                    guard=NoProgressGuard(operation_id=op_id),
                    prior_hint=None,
                    collected=run1_ledger,
                    owners=(),
                    owner_cid=10,
                    unresolved_results=(),
                    result_parts=(),
                    result_manifests=(),
                    comment_ids_by_record_id={matching_normal_plan.record_id: 100},
                    pause_accounting={"op_calls_total": 0, "op_calls_unknown": False},
                )
            self.assertEqual(len(captured_markers), 1)
            (reloaded_plan,) = extract_v6_record_markers(captured_markers[0])
            assert isinstance(reloaded_plan, BatchPlanRecord)
            self.assertIs(reloaded_plan.exclude_prior_findings, expected_exclude)
            self.assertEqual(
                _run_with_ledger(
                    (matching_normal_plan, reloaded_plan),
                    {
                        matching_normal_plan.record_id: 100,
                        reloaded_plan.record_id: 200,
                    },
                ),
                expected_next_loader,
            )

        # 5. Unset request bindings must resolve live scope before treating ambiguity as terminal.
        mismatched_legacy = replace(
            rem1_legacy_plan,
            policy_digest="f" * 64,
            batches=(planned_batch.to_plan_dict(),),
        )
        unset_surface = _SimulatedPRSurface(head_sha=HEAD_B)
        unset_engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(unset_surface.handle_wf),
                broker_app_transport=_ScriptedTransport(unset_surface.handle_app),
                is_ghec=False,
            ),
            now_fn=lambda: 1_764_200_000.0,
        )
        unset_markers: list[str] = []

        def _capture_unset(**kwargs: Any) -> int:
            unset_markers.append(format_v6_record_comment(kwargs["record"]))
            raise _StopAfterPlanCapture

        unset_req = replace(
            req,
            base_sha=None,
            merge_base_sha=None,
            inventory_sha256=None,
            policy_digest=None,
            configuration_digest=None,
            fresh_analysis_context_loader=lambda: e2e_ctx,
            fresh_analysis_context_loader_no_prior=_fail_no_prior,
        )
        unset_ledger = _CollectedLedger(
            owners=(),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=None,
            comment_ids_by_record_id={
                matching_normal_plan.record_id: 100,
                mismatched_legacy.record_id: 200,
            },
            owner_comment_ids_by_generation={},
            batch_plans=(matching_normal_plan, mismatched_legacy),
        )
        with (
            unittest.mock.patch.object(
                unset_engine,
                "_post_ledger_marker_with_rescan",
                side_effect=_capture_unset,
            ),
            self.assertRaises(_StopAfterPlanCapture),
        ):
            unset_engine._run_restartable_batch_analysis_impl(
                request=unset_req,
                guard=NoProgressGuard(operation_id=unset_req.operation_id),
                prior_hint=None,
                collected=unset_ledger,
                owners=(),
                owner_cid=10,
                unresolved_results=(),
                result_parts=(),
                result_manifests=(),
                comment_ids_by_record_id={
                    matching_normal_plan.record_id: 100,
                    mismatched_legacy.record_id: 200,
                },
                pause_accounting={"op_calls_total": 0, "op_calls_unknown": False},
            )
        (unset_reloaded,) = extract_v6_record_markers(unset_markers[0])
        assert isinstance(unset_reloaded, BatchPlanRecord)
        self.assertIs(unset_reloaded.exclude_prior_findings, False)

        # 6. Shifting scope bindings across two loads must hold instead of accepting mismatch.
        prior_plan_for_4 = replace(
            matching_normal_plan,
            record_id=f"batch-plan:v6:{REPO_ID}:{PR_NUMBER}:p4:0",
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:p4",
            policy_digest="4" * 64,
            exclude_prior_findings=False,
        )
        no_prior_plan_for_2 = replace(
            rem1_same_content_rescan_plan,
            record_id=f"batch-plan:v6:{REPO_ID}:{PR_NUMBER}:np2:0",
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:np2",
            policy_digest="2" * 64,
            batches=(planned_batch.to_plan_dict(),),
            exclude_prior_findings=True,
        )
        shift_ctx_4 = replace(e2e_ctx, policy_digest="4" * 64)
        shift_ledger = _CollectedLedger(
            owners=(),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=None,
            comment_ids_by_record_id={
                prior_plan_for_4.record_id: 100,
                no_prior_plan_for_2.record_id: 200,
            },
            owner_comment_ids_by_generation={},
            batch_plans=(prior_plan_for_4, no_prior_plan_for_2),
        )
        shift_req = replace(
            req,
            base_sha=None,
            merge_base_sha=None,
            inventory_sha256=None,
            policy_digest=None,
            configuration_digest=None,
            fresh_analysis_context_loader=lambda: e2e_ctx,
            fresh_analysis_context_loader_no_prior=lambda: shift_ctx_4,
        )
        _, _, _, _, _, _, _, _, _, shift_hold = (
            unset_engine._run_restartable_batch_analysis_impl(
                request=shift_req,
                guard=NoProgressGuard(operation_id=shift_req.operation_id),
                prior_hint=None,
                collected=shift_ledger,
                owners=(),
                owner_cid=10,
                unresolved_results=(),
                result_parts=(),
                result_manifests=(),
                comment_ids_by_record_id={
                    prior_plan_for_4.record_id: 100,
                    no_prior_plan_for_2.record_id: 200,
                },
                pause_accounting={"op_calls_total": 0, "op_calls_unknown": False},
            )
        )
        assert shift_hold is not None
        self.assertEqual(shift_hold.blocker, "v6_remaining_prior_mode_unverified")
        self.assertEqual(
            shift_hold.missing_evidence,
            (f"prior_findings_mode_mismatch:{no_prior_plan_for_2.record_id}",),
        )

    def test_zero_call_mention_binding_invalid_hold_is_reconcilable_and_fail_closed(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_engine import (
            _CollectedLedger,
            _summarize_operation_provider_calls,
        )

        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        mention_op = f"v6:{REPO_ID}:{PR_NUMBER}:issue_reply:501"
        owner_rec = _make_owner_record(
            slot_key=slot_key,
            operation_id=mention_op,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        hold_rec = DurableHoldRecord(
            record_id=f"hold:{mention_op}:1:1",
            slot_key=slot_key,
            generation=1,
            lease_epoch=1,
            operation_id=mention_op,
            pr_head_sha=HEAD_A,
            reason_code="v6_mention_binding_invalid",
            missing_evidence=("retained_mention_result",),
            held_at="2026-10-09T00:00:01Z",
            resolved_by_record_id=None,
        )
        ledger = _CollectedLedger(
            owners=(owner_rec,),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(hold_rec,),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=10,
            comment_ids_by_record_id={owner_rec.record_id: 10, hold_rec.record_id: 11},
            owner_comment_ids_by_generation={1: 10},
        )
        # Reconciles even on the same head (maintainer command or next reply).
        self.assertTrue(
            ledger.prior_analysis_hold(
                hold_rec,
                slot_key=slot_key,
                generation=1,
                head_sha=HEAD_A,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:502",
                fresh_pull_request_review=False,
            )
        )
        self.assertEqual(
            _summarize_operation_provider_calls(ledger, operation_id=mention_op),
            (0, False, 0),
        )

        # An explicitly unknown provider count is not a zero-call attestation.
        unknown_hold = replace(
            hold_rec,
            missing_evidence=("retained_mention_result:after_provider_calls:unknown",),
        )
        unknown_ledger = replace(ledger, holds=(unknown_hold,))
        self.assertFalse(unknown_ledger._zero_call_mention_binding_hold(unknown_hold))
        self.assertEqual(
            _summarize_operation_provider_calls(
                unknown_ledger, operation_id=mention_op
            ),
            (None, True, 1),
        )

        # Fail closed when after_provider_calls evidence or a WriteIntentRecord exists.
        paid_hold = replace(
            hold_rec,
            missing_evidence=("retained_mention_result:after_provider_calls:1",),
        )
        paid_ledger = replace(ledger, holds=(paid_hold,))
        self.assertFalse(
            paid_ledger.prior_analysis_hold(
                paid_hold,
                slot_key=slot_key,
                generation=1,
                head_sha=HEAD_A,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:502",
                fresh_pull_request_review=False,
            )
        )
        intent_rec = WriteIntentRecord(
            record_id=f"intent:{mention_op}:1",
            operation_id=mention_op,
            effect_kind="issue_reply",
            payload_sha256="a" * 64,
            pr_head_sha=HEAD_A,
            writer_epoch=1,
            generation=1,
            target_location=f"/repos/acme/widgets/issues/{PR_NUMBER}/comments",
            target_digest="b" * 64,
        )
        intent_ledger = replace(ledger, intents=(intent_rec,))
        self.assertFalse(
            intent_ledger.prior_analysis_hold(
                hold_rec,
                slot_key=slot_key,
                generation=1,
                head_sha=HEAD_A,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:502",
                fresh_pull_request_review=False,
            )
        )

        # Older-generation mention holds (hold.generation < current_generation) fail closed.
        self.assertFalse(
            ledger.prior_analysis_hold(
                hold_rec,
                slot_key=slot_key,
                generation=2,
                head_sha=HEAD_A,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:502",
                fresh_pull_request_review=False,
            )
        )
        # Missing exact retained_mention_result marker fails closed.
        alt_hold = replace(hold_rec, missing_evidence=("unresolved_evidence",))
        self.assertFalse(
            replace(ledger, holds=(alt_hold,)).prior_analysis_hold(
                alt_hold,
                slot_key=slot_key,
                generation=1,
                head_sha=HEAD_A,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:502",
                fresh_pull_request_review=False,
            )
        )

        # Pilot runner same-head maintainer command MUST fail closed on a v6_lease_hold
        # or v6_mention_binding_invalid crash lacking a DurableHoldRecord.
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        holdless_mention_op = f"v6:{REPO_ID}:{PR_NUMBER}:issue_reply:701"
        holdless_owner = _make_owner_record(
            slot_key=slot_key,
            operation_id=holdless_mention_op,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        holdless_owner_cid = pr.add_comment(
            format_v6_record_marker(holdless_owner), is_app=True
        )

        class _HoldResolvableStore(_SimulatedCoordinatorStore):
            def opener(self, request: Any, timeout: float | None = None) -> Any:
                import json as _json
                from urllib.parse import urlsplit as _urlsplit

                if _urlsplit(request.full_url).path == "/github/v6/lease/resolve-hold":
                    payload = _json.loads(request.data.decode("utf-8"))
                    self.calls.append(("/github/v6/lease/resolve-hold", payload))
                    self.state = "RECONCILING"
                    return self._json(
                        200,
                        {
                            "slot_key": self.slot_key,
                            "state": self.state,
                            "generation": self.generation,
                            "lease_epoch": self.lease_epoch,
                        },
                    )
                return super().opener(request, timeout=timeout)

        for hold_reason in ("v6_lease_hold", "v6_mention_binding_invalid"):
            store = _HoldResolvableStore(clock=lambda: 1_700_000_000.0, pr=pr)
            store.state = "HOLD"
            store.last_reason_code = hold_reason
            store.token_cleared = True
            store.generation = store.lease_epoch = 1
            store.owner_head_sha = HEAD_A
            store.live_head_sha = HEAD_A
            store.owner_comment_id = holdless_owner_cid
            runner = V6PilotRunner(
                coordinator=V6CoordinatorClient(
                    base_url="https://coordinator.invalid",
                    oidc_token_provider=lambda: "fixture",
                    opener=store.opener,
                    clock=lambda: 1_700_000_000.0,
                ),
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
                clock=lambda: 1_700_000_000.0,
            )
            cmd_cfg = V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:702",
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                event=GitHubEventKind.ISSUE_COMMENT,
                analyze_fresh_pr=False,
                workflow_operation=WorkflowOperation(
                    HEAD_A,
                    "command",
                    lambda: None,
                    source_id=702,
                    command_body="@reviewsensei accept-risk",
                    command_actor="maintainer",
                    command_kind="accept-risk",
                ),
            )
            out = runner.run(cmd_cfg)
            self.assertEqual(out.status, "hold")
            self.assertFalse(
                any(path == "/github/v6/lease/resolve-hold" for path, _ in store.calls)
            )

    def test_pre_plan_ambiguous_batch_hold_clears_on_rescan_and_new_head_only(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_engine import _CollectedLedger

        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        prior_op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:801"
        hold_op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:802"
        plan, plan_sha, _ = _build_batch_plan(operation_id=prior_op, head_sha=HEAD_A)
        prior_out = BatchOutputRecord(
            record_id=f"batch-output:{prior_op}:{HEAD_A[:12]}:1",
            operation_id=prior_op,
            plan_sha256=plan_sha,
            batch_id="batch-001-de3a16b316e9",
            attempt=1,
            provider="openai-compatible",
            provider_calls=1,
            hunk_ids_reviewed=("src/batch-001-de3a16b316e9.py#h0",),
            review_status="complete",
            summary="Done.",
            findings=(),
        )
        owner_hold = _make_owner_record(
            slot_key=slot_key,
            operation_id=hold_op,
            generation=2,
            lease_epoch=2,
            pr_head_sha=HEAD_A,
        )
        hold_rec = DurableHoldRecord(
            record_id=f"hold:{hold_op}:2:2",
            slot_key=slot_key,
            generation=2,
            lease_epoch=2,
            operation_id=hold_op,
            pr_head_sha=HEAD_A,
            reason_code="ambiguous_batch_inference_outcome",
            missing_evidence=(prior_out.record_id,),
            held_at="2026-10-09T00:00:02Z",
            resolved_by_record_id=None,
        )
        ledger = _CollectedLedger(
            owners=(owner_hold,),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(hold_rec,),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=20,
            comment_ids_by_record_id={
                plan.record_id: 10,
                prior_out.record_id: 11,
                owner_hold.record_id: 20,
                hold_rec.record_id: 21,
            },
            owner_comment_ids_by_generation={2: 20},
            batch_plans=(plan,),
            batch_outputs=(prior_out,),
        )

        # Positive 1: same-head rescan clears pre-plan ambiguous hold.
        self.assertTrue(
            ledger.prior_analysis_hold(
                hold_rec,
                slot_key=slot_key,
                generation=2,
                head_sha=HEAD_A,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:803",
                fresh_pull_request_review=False,
                allow_same_head_rescan=True,
            )
        )
        # Positive 2: new head review clears pre-plan ambiguous hold.
        self.assertTrue(
            ledger.prior_analysis_hold(
                hold_rec,
                slot_key=slot_key,
                generation=2,
                head_sha=HEAD_B,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_B[:12]}:pr_review_publish",
                fresh_pull_request_review=True,
            )
        )
        # Check-run intent on hold generation does not block clearing.
        check_intent = WriteIntentRecord(
            record_id=f"intent:{hold_op}:check:2",
            operation_id=hold_op,
            effect_kind="check_run",
            payload_sha256="c" * 64,
            pr_head_sha=HEAD_A,
            writer_epoch=2,
            generation=2,
            target_location=f"/repos/{OWNER}/{REPO}/check-runs/1",
            target_digest="d" * 64,
        )
        self.assertTrue(
            replace(ledger, intents=(check_intent,)).prior_analysis_hold(
                hold_rec,
                slot_key=slot_key,
                generation=2,
                head_sha=HEAD_A,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:803",
                fresh_pull_request_review=False,
                allow_same_head_rescan=True,
            )
        )

        # Negative 1: allow_same_head_review_remaining=True stays fail-closed on same head.
        self.assertFalse(
            ledger.prior_analysis_hold(
                hold_rec,
                slot_key=slot_key,
                generation=2,
                head_sha=HEAD_A,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:803",
                fresh_pull_request_review=False,
                allow_same_head_review_remaining=True,
            )
        )
        # Negative 2: normal same-head takeover stays fail-closed.
        self.assertFalse(
            ledger.prior_analysis_hold(
                hold_rec,
                slot_key=slot_key,
                generation=2,
                head_sha=HEAD_A,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:803",
                fresh_pull_request_review=False,
            )
        )
        # Negative 3: unattested / nonexistent missing_evidence fails closed.
        bad_hold = replace(
            hold_rec,
            missing_evidence=("batch-output:nonexistent",),
        )
        self.assertFalse(
            replace(
                ledger,
                holds=(bad_hold,),
                comment_ids_by_record_id={
                    **ledger.comment_ids_by_record_id,
                    bad_hold.record_id: 21,
                },
            ).prior_analysis_hold(
                bad_hold,
                slot_key=slot_key,
                generation=2,
                head_sha=HEAD_A,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:803",
                fresh_pull_request_review=False,
                allow_same_head_rescan=True,
            )
        )
        # Negative 4: dispatch or non-check WriteIntentRecord on hold_op fails closed.
        hold_dispatch = BatchDispatchRecord(
            record_id=f"batch-dispatch:{hold_op}:batch-001:1",
            operation_id=hold_op,
            plan_sha256="a" * 64,
            batch_id="batch-001-de3a16b316e9",
            attempt=1,
            prompt_sha256="b" * 64,
            generation=2,
        )
        self.assertFalse(
            replace(ledger, batch_dispatches=(hold_dispatch,)).prior_analysis_hold(
                hold_rec,
                slot_key=slot_key,
                generation=2,
                head_sha=HEAD_A,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:803",
                fresh_pull_request_review=False,
                allow_same_head_rescan=True,
            )
        )
        review_intent = replace(
            check_intent,
            record_id=f"intent:{hold_op}:pr_review_publish:2",
            effect_kind="pr_review_publish",
        )
        self.assertFalse(
            replace(ledger, intents=(review_intent,)).prior_analysis_hold(
                hold_rec,
                slot_key=slot_key,
                generation=2,
                head_sha=HEAD_A,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:803",
                fresh_pull_request_review=False,
                allow_same_head_rescan=True,
            )
        )

    def test_retain_prior_window_skips_rescan_superseded_orphaned_and_held_operations(
        self,
    ) -> None:
        from review_sensei_github.v6_fresh_analysis import (
            V6FreshAnalysisContext,
            V6PlannedBatch,
        )
        from review_sensei_github.v6_recovery_engine import _CollectedLedger
        from review_sensei_github.v6_recovery_engine.ledger_window import (
            _PriorBatchWindow,
            _retain_prior_window,
        )

        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        b0 = "batch-000-111111111111"
        b1 = "batch-001-222222222222"
        planned_batches = (
            V6PlannedBatch(
                batch_id=b0,
                diff_text="",
                diff_sha256="1" * 64,
                prompt_bytes=100,
                paths=(f"src/{b0}.py",),
                primary_hunk_ids=(f"src/{b0}.py#h0",),
                parent_hunk_ids=(f"src/{b0}.py#h0",),
            ),
            V6PlannedBatch(
                batch_id=b1,
                diff_text="",
                diff_sha256="2" * 64,
                prompt_bytes=100,
                paths=(f"src/{b1}.py",),
                primary_hunk_ids=(f"src/{b1}.py#h0",),
                parent_hunk_ids=(f"src/{b1}.py#h0",),
            ),
        )
        context = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            pr_title="PR #732 rescan window test",
            base_sha="0" * 40,
            merge_base_sha="0" * 40,
            head_sha=HEAD_A,
            inventory_sha256="d" * 64,
            inventory=(),
            non_text_changes=(),
            policy_digest="e" * 64,
            configuration_digest="f" * 64,
            max_provider_calls=4,
            planned_batches=planned_batches,
            all_expected_hunk_ids=(f"src/{b0}.py#h0", f"src/{b1}.py#h0"),
            sub_hunks_by_parent={},
            combined_diff_sha256="3" * 64,
            provider_name="openai-compatible",
            model_name="gpt-4o-mini",
            service=None,  # type: ignore[arg-type]
        )

        broken_op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:9001"
        hold_op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:9002"
        new_rescan_op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:9003"
        rem_op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:9004"

        def _make_plan(op_id: str) -> tuple[BatchPlanRecord, str, dict[str, str]]:
            raw_batches = tuple(b.to_plan_dict() for b in planned_batches)
            rec = BatchPlanRecord(
                record_id=f"batch-plan:{op_id}:{HEAD_A[:12]}",
                operation_id=op_id,
                base_sha="0" * 40,
                merge_base_sha="0" * 40,
                pr_head_sha=HEAD_A,
                inventory_sha256="d" * 64,
                policy_digest="e" * 64,
                configuration_digest="f" * 64,
                batches=raw_batches,
                max_provider_calls=4,
            )
            return (
                rec,
                canonical_sha256(record_to_dict(rec)),
                {
                    entry["batch_id"]: canonical_sha256(dict(entry))
                    for entry in rec.batches
                },
            )

        broken_plan, broken_sha, broken_prompts = _make_plan(broken_op)
        hold_plan, hold_sha, hold_prompts = _make_plan(hold_op)
        rescan_plan, rescan_sha, rescan_prompts = _make_plan(new_rescan_op)

        broken_owner = _make_owner_record(
            slot_key=slot_key,
            operation_id=broken_op,
            generation=23,
            lease_epoch=23,
            pr_head_sha=HEAD_A,
        )
        hold_owner = _make_owner_record(
            slot_key=slot_key,
            operation_id=hold_op,
            generation=24,
            lease_epoch=24,
            pr_head_sha=HEAD_A,
        )
        rescan_owner = _make_owner_record(
            slot_key=slot_key,
            operation_id=new_rescan_op,
            generation=25,
            lease_epoch=25,
            pr_head_sha=HEAD_A,
        )

        broken_d0 = BatchDispatchRecord(
            record_id=f"batch-dispatch:{broken_op}:{b0}:1",
            operation_id=broken_op,
            plan_sha256=broken_sha,
            batch_id=b0,
            attempt=1,
            prompt_sha256=broken_prompts[b0],
            generation=23,
        )
        broken_out0 = BatchOutputRecord(
            record_id=f"batch-output:{broken_op}:{b0}:1",
            operation_id=broken_op,
            plan_sha256=broken_sha,
            batch_id=b0,
            attempt=1,
            provider="openai-compatible",
            provider_calls=1,
            hunk_ids_reviewed=(f"src/{b0}.py#h0",),
            review_status="complete",
            summary="Done.",
            findings=(),
        )
        broken_d1 = BatchDispatchRecord(
            record_id=f"batch-dispatch:{broken_op}:{b1}:1",
            operation_id=broken_op,
            plan_sha256=broken_sha,
            batch_id=b1,
            attempt=1,
            prompt_sha256=broken_prompts[b1],
            generation=23,
        )

        # Older op before a rescan-only hold (hold_op paused at b1 -> later hold at cid 250).
        hold_d0 = BatchDispatchRecord(
            record_id=f"batch-dispatch:{hold_op}:{b0}:1",
            operation_id=hold_op,
            plan_sha256=hold_sha,
            batch_id=b0,
            attempt=1,
            prompt_sha256=hold_prompts[b0],
            generation=24,
        )
        hold_out0 = BatchOutputRecord(
            record_id=f"batch-output:{hold_op}:{b0}:1",
            operation_id=hold_op,
            plan_sha256=hold_sha,
            batch_id=b0,
            attempt=1,
            provider="openai-compatible",
            provider_calls=1,
            hunk_ids_reviewed=(f"src/{b0}.py#h0",),
            review_status="complete",
            summary="Done.",
            findings=(),
        )
        rescan_only_hold = DurableHoldRecord(
            record_id=f"hold:{hold_op}:24:24",
            slot_key=slot_key,
            generation=24,
            lease_epoch=24,
            operation_id=hold_op,
            pr_head_sha=HEAD_A,
            reason_code="ambiguous_batch_inference_outcome",
            missing_evidence=(broken_out0.record_id,),
            held_at="2026-10-09T00:00:05Z",
            resolved_by_record_id=None,
        )

        rescan_d0 = BatchDispatchRecord(
            record_id=f"batch-dispatch:{new_rescan_op}:{b0}:1",
            operation_id=new_rescan_op,
            plan_sha256=rescan_sha,
            batch_id=b0,
            attempt=1,
            prompt_sha256=rescan_prompts[b0],
            generation=25,
        )
        rescan_out0 = BatchOutputRecord(
            record_id=f"batch-output:{new_rescan_op}:{b0}:1",
            operation_id=new_rescan_op,
            plan_sha256=rescan_sha,
            batch_id=b0,
            attempt=1,
            provider="openai-compatible",
            provider_calls=1,
            hunk_ids_reviewed=(f"src/{b0}.py#h0",),
            review_status="complete",
            summary="Done.",
            findings=(),
        )
        rescan_d1 = BatchDispatchRecord(
            record_id=f"batch-dispatch:{new_rescan_op}:{b1}:1",
            operation_id=new_rescan_op,
            plan_sha256=rescan_sha,
            batch_id=b1,
            attempt=1,
            prompt_sha256=rescan_prompts[b1],
            generation=25,
        )
        rescan_att1 = BatchAttemptRecord(
            record_id=f"batch-attempt:{new_rescan_op}:{b1}:1",
            operation_id=new_rescan_op,
            plan_sha256=rescan_sha,
            batch_id=b1,
            attempt=1,
            status="partial",
            provider_calls=1,
            diagnostic="v6_batch_partial:deadline_exceeded",
        )

        cids = {
            broken_owner.record_id: 100,
            broken_plan.record_id: 101,
            broken_d0.record_id: 102,
            broken_out0.record_id: 103,
            broken_d1.record_id: 104,
            hold_owner.record_id: 200,
            hold_plan.record_id: 201,
            hold_d0.record_id: 202,
            hold_out0.record_id: 203,
            rescan_only_hold.record_id: 250,
            rescan_owner.record_id: 300,
            rescan_plan.record_id: 301,
            rescan_d0.record_id: 302,
            rescan_out0.record_id: 303,
            rescan_d1.record_id: 304,
            rescan_att1.record_id: 305,
        }
        ledger = _CollectedLedger(
            owners=(broken_owner, hold_owner, rescan_owner),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(rescan_only_hold,),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=300,
            comment_ids_by_record_id=cids,
            owner_comment_ids_by_generation={23: 100, 24: 200, 25: 300},
            batch_plans=(broken_plan, hold_plan, rescan_plan),
            batch_dispatches=(broken_d0, broken_d1, hold_d0, rescan_d0, rescan_d1),
            batch_outputs=(broken_out0, hold_out0, rescan_out0),
            batch_attempts=(rescan_att1,),
        )

        # Positive: review_remaining=True skips broken_op and hold_op superseded by new_rescan_op.
        win = _PriorBatchWindow(base_calls=4)
        blocker = _retain_prior_window(
            ledger, context, rem_op, win, review_remaining=True
        )
        self.assertIsNone(blocker)
        self.assertEqual(win.remaining_operations, frozenset({new_rescan_op}))
        self.assertEqual(win.latest, {b0: rescan_out0, b1: rescan_att1})

        # Negative 1: without a strictly later attested rescan owner, orphaned op fails closed.
        no_rescan_ledger = replace(
            ledger,
            owners=(broken_owner,),
            holds=(),
            batch_plans=(broken_plan,),
            batch_dispatches=(broken_d0, broken_d1),
            batch_outputs=(broken_out0,),
            batch_attempts=(),
        )
        self.assertIsNotNone(
            _retain_prior_window(
                no_rescan_ledger,
                context,
                rem_op,
                _PriorBatchWindow(base_calls=4),
                review_remaining=True,
            )
        )

        # Negative 2: if the later rescan op itself has an unmatched dispatch, fail closed.
        broken_later_ledger = replace(
            ledger,
            batch_attempts=(),
        )
        self.assertIsNotNone(
            _retain_prior_window(
                broken_later_ledger,
                context,
                rem_op,
                _PriorBatchWindow(base_calls=4),
                review_remaining=True,
            )
        )

        # Negative 3: review_remaining=False still inspects the earlier broken op and fails closed.
        self.assertIsNotNone(
            _retain_prior_window(
                ledger,
                context,
                rem_op,
                _PriorBatchWindow(base_calls=4),
                review_remaining=False,
            )
        )


if __name__ == "__main__":
    unittest.main()
