"""Regression tests for clearing prior-head analysis holds on subsequent head pushes."""

from __future__ import annotations

import unittest
from typing import Any

from review_sensei_github.v6_coordinator_client import (
    V6CoordinatorClient,
    build_v6_slot_key,
)
from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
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
    canonical_sha256,
    format_v6_record_marker,
    record_to_dict,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient
from review_sensei_github.v6_workflow_event import WorkflowOperation

from tests.test_v6_one_writer_runner import (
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
            or (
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
        fresh_pull_request_review: bool = True,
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
            old_generation=1,
            old_lease_epoch=1,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            operation_id=operation_id,
            current_head_sha=current_head_sha,
            fresh_pull_request_review=fresh_pull_request_review,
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
        from unittest.mock import patch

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
                "unverified accounting v6_batch_unverified stays held",
                {
                    "attempt_status": "partial",
                    "attempt_calls": 2,
                    "attempt_diagnostic": "v6_batch_unverified:invalid_provider_output",
                    "hold_reason_code": "v6_batch_unverified:invalid_provider_output",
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


if __name__ == "__main__":
    unittest.main()
