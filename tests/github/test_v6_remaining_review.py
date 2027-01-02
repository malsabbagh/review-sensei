"""Unit tests for v6 bounded ``review_remaining`` and retained batch coverage."""

from __future__ import annotations

import unittest
from dataclasses import replace
from typing import Any

from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6PlannedBatch,
    compute_trusted_policy_and_config_digests,
)
from review_sensei_github.v6_pagination import PaginatedRecord
from review_sensei_github.v6_recovery_engine import (
    MutationSanityBound,
    RecoveryCompleted,
    RecoveryHold,
    RecoveryPaused,
    RecoveryRequest,
    V6RecoveryEngine,
    _evidence_binding_for_request,
    _partition_storage_id,
    _split_batch_plan_into_parts,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    OwnerMarkerRecord,
    ResultPartRecord,
    WriterOwnershipProof,
    _to_json_compatible,
    canonical_sha256,
    format_v6_record_marker,
    record_to_dict,
)
from review_sensei_github.v6_remaining_review import (
    V6RetainedCoverageSummary,
    compute_plan_content_sha256,
    inspect_retained_batch_coverage,
    require_retained_coverage,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient

from review_sensei.bounded_evidence import evidence_manifest, partition_evidence
from review_sensei.configuration import default_configuration
from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.outcomes import RunOutcome
from review_sensei.service import ReviewRun
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    BOT_LOGIN,
    BOT_USER_ID,
    HEAD_A,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
    _make_owner_record,
    _ScriptedTransport,
    _SimulatedPRSurface,
)

BASE_SHA = "1" * 40
HEAD_B = "b" * 40
SLOT_REM = f"v6-pr:github.com:{APP_ID}:9901:{REPO_ID}:{PR_NUMBER}"


def _fence_verifier(proof: WriterOwnershipProof) -> dict[str, Any]:
    return {
        "repository_id": proof.repository_id,
        "pull_request": proof.pull_request,
        "pr_head_sha": proof.pr_head_sha,
        "pr_state": "open",
        "active_writer_epoch": proof.writer_epoch,
        "active_run_id": proof.run_id,
        "active_run_attempt": proof.run_attempt,
        "run_status": "in_progress",
        "verified_by_broker": True,
    }


def _build_three_batch_fixture() -> tuple[
    str,
    str,
    str,
    tuple[V6PlannedBatch, ...],
    tuple[str, ...],
    tuple[dict[str, Any], ...],
    str,
]:
    config = default_configuration()
    policy_digest, config_digest = compute_trusted_policy_and_config_digests(
        config, provider_name="openai-compatible", model_name="gpt-4o-mini"
    )
    batches: list[V6PlannedBatch] = []
    hunk_ids: list[str] = []
    inventory: list[dict[str, Any]] = []
    combined_diff = ""
    for idx, name in enumerate(("src/a.py", "src/b.py", "src/c.py")):
        diff_text = (
            f"diff --git a/{name} b/{name}\n--- a/{name}\n+++ b/{name}\n"
            f"@@ -1 +1 @@\n-v = {idx}\n+v = {idx + 1}\n"
        )
        combined_diff += diff_text
        hunk_id = canonical_sha256({"path": name, "idx": idx})[:16]
        hunk_ids.append(hunk_id)
        batches.append(
            V6PlannedBatch(
                batch_id=f"batch-{idx:03d}",
                diff_text=diff_text,
                diff_sha256=canonical_sha256(diff_text),
                prompt_bytes=512,
                paths=(name,),
                primary_hunk_ids=(hunk_id,),
                parent_hunk_ids=(hunk_id,),
            )
        )
        inventory.append(
            {
                "path": name,
                "status": "modified",
                "disposition": "text",
                "hunk_ids": [hunk_id],
            }
        )
    inv_sha = canonical_sha256(["src/a.py", "src/b.py", "src/c.py"])
    return (
        policy_digest,
        config_digest,
        inv_sha,
        tuple(batches),
        tuple(hunk_ids),
        tuple(inventory),
        combined_diff,
    )


def _make_batch_plan(
    *,
    operation_id: str,
    head_sha: str,
    inv_sha: str,
    policy_digest: str,
    config_digest: str,
    batches: tuple[V6PlannedBatch, ...],
    max_provider_calls: int = 1,
    exclude_prior_findings: bool | None = None,
) -> tuple[BatchPlanRecord, str, str]:
    input_digest = canonical_sha256(
        {
            "base_sha": BASE_SHA,
            "merge_base_sha": BASE_SHA,
            "head_sha": head_sha,
            "inventory_sha256": inv_sha,
            "policy_digest": policy_digest,
            "configuration_digest": config_digest,
        }
    )[:12]
    plan_rec = BatchPlanRecord(
        record_id=f"batch-plan:{operation_id}:{head_sha[:12]}:{input_digest}",
        operation_id=operation_id,
        base_sha=BASE_SHA,
        merge_base_sha=BASE_SHA,
        pr_head_sha=head_sha,
        inventory_sha256=inv_sha,
        policy_digest=policy_digest,
        configuration_digest=config_digest,
        max_provider_calls=max_provider_calls,
        batches=tuple(b.to_plan_dict() for b in batches),
        non_text_changes=(),
        exclude_prior_findings=exclude_prior_findings,
    )
    return plan_rec, canonical_sha256(record_to_dict(plan_rec)), input_digest


def _make_recovery_request(
    *,
    operation_id: str,
    event: GitHubEventKind,
    head_sha: str = HEAD_A,
    review_remaining: bool = False,
    context_loader: Any = None,
    generation: int = 1,
    owner_marker: OwnerMarkerRecord | None = None,
) -> RecoveryRequest:
    return RecoveryRequest(
        owner=OWNER,
        repo=REPO,
        repository_id=REPO_ID,
        pull_request=PR_NUMBER,
        operation_id=operation_id,
        ownership_proof=WriterOwnershipProof(
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id=operation_id,
            run_id=900 + generation,
            run_attempt=1,
            writer_epoch=generation,
            pr_head_sha=head_sha,
            verified_by_broker=True,
        ),
        event=event,
        visibility=RepositoryVisibility.PUBLIC,
        granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
        expected_app_id=APP_ID,
        expected_bot_login=BOT_LOGIN,
        expected_bot_user_id=BOT_USER_ID,
        slot_key=SLOT_REM,
        generation=generation,
        owner_marker=owner_marker,
        fresh_analysis_context_loader=context_loader,
        review_remaining=review_remaining,
    )


class V6RemainingReviewTests(unittest.TestCase):
    def test_inspect_and_require_retained_coverage_unit_contracts(self) -> None:
        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            _hunk_ids,
            _inventory,
            _combined_diff,
        ) = _build_three_batch_fixture()

        empty = inspect_retained_batch_coverage(
            pr_head_sha=HEAD_A,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            inventory_sha256=inv_sha,
        )
        self.assertIsInstance(empty, V6RetainedCoverageSummary)
        self.assertFalse(empty.has_retained_coverage)
        self.assertIsNone(empty.source_operation_id)
        self.assertEqual(empty.completed_batch_ids, ())
        self.assertEqual(empty.remaining_batch_ids, ())
        self.assertEqual(empty.adopted_outputs_by_batch, ())
        self.assertFalse(empty.already_complete)
        with self.assertRaises(ReviewInputError) as empty_ctx:
            require_retained_coverage(
                pr_head_sha=HEAD_A,
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                inventory_sha256=inv_sha,
            )
        self.assertEqual(
            empty_ctx.exception.diagnostic, "v6_remaining_requires_retained_coverage"
        )

        # Split BatchPlanManifestRecord + BatchPlanPartRecord + 1 of 3 BatchOutputRecords.
        op1 = f"v6:{REPO_ID}:{PR_NUMBER}:pull_request:101"
        plan1, plan1_sha, in_dig = _make_batch_plan(
            operation_id=op1,
            head_sha=HEAD_A,
            inv_sha=inv_sha,
            policy_digest=policy_digest,
            config_digest=config_digest,
            batches=batches,
            max_provider_calls=1,
        )
        split_sha, split_parts, split_manifest = _split_batch_plan_into_parts(
            plan1, input_digest=in_dig
        )
        self.assertEqual(split_sha, plan1_sha)
        out0 = BatchOutputRecord(
            record_id=f"batch-output:{op1}:{HEAD_A[:12]}:{in_dig}:batch-000:1",
            operation_id=op1,
            batch_id="batch-000",
            plan_sha256=plan1_sha,
            hunk_ids_reviewed=batches[0].primary_hunk_ids,
            findings=(
                {
                    "path": "src/a.py",
                    "line": 1,
                    "side": "RIGHT",
                    "body": "Batch 0 finding",
                    "severity": "medium",
                },
            ),
            summary="Batch 0 summary",
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="complete",
            attempt=1,
            provider_calls=1,
        )
        content_sha = compute_plan_content_sha256(
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            pr_head_sha=HEAD_A,
            inventory_sha256=inv_sha,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            batches=tuple(b.to_plan_dict() for b in batches),
            non_text_changes=(),
        )

        partial_summary = require_retained_coverage(
            pr_head_sha=HEAD_A,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            inventory_sha256=inv_sha,
            plan_sha256=content_sha,
            batch_plan_parts=split_parts,
            batch_plan_manifests=(split_manifest,),
            batch_outputs=(out0,),
        )
        self.assertTrue(partial_summary.has_retained_coverage)
        self.assertEqual(partial_summary.source_operation_id, op1)
        self.assertEqual(partial_summary.completed_batch_ids, ("batch-000",))
        self.assertEqual(
            partial_summary.remaining_batch_ids, ("batch-001", "batch-002")
        )
        self.assertEqual(len(partial_summary.adopted_outputs_by_batch), 1)
        self.assertEqual(partial_summary.adopted_outputs_by_batch[0][0], "batch-000")
        self.assertFalse(partial_summary.already_complete)

        # Adding CompletionReceiptRecord for op1 marks coverage already_complete and fails closed.
        receipt = CompletionReceiptRecord(
            record_id=f"receipt:{op1}:1",
            operation_id=op1,
            writer_epoch=1,
            github_effect_id=777,
            payload_sha256="a" * 64,
            completed_at="2026-11-28T00:00:00Z",
        )
        done_summary = inspect_retained_batch_coverage(
            pr_head_sha=HEAD_A,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            inventory_sha256=inv_sha,
            plan_sha256=content_sha,
            batch_plans=(plan1,),
            batch_outputs=(out0,),
            completion_receipts=(receipt,),
        )
        self.assertTrue(done_summary.already_complete)
        with self.assertRaises(ReviewInputError) as done_ctx:
            require_retained_coverage(
                pr_head_sha=HEAD_A,
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                inventory_sha256=inv_sha,
                plan_sha256=content_sha,
                batch_plans=(plan1,),
                batch_outputs=(out0,),
                completion_receipts=(receipt,),
            )
        self.assertEqual(
            done_ctx.exception.diagnostic, "v6_remaining_requires_retained_coverage"
        )

    def test_review_remaining_without_retained_coverage_fails_closed_zero_calls(
        self,
    ) -> None:
        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            hunk_ids,
            inventory,
            combined_diff,
        ) = _build_three_batch_fixture()
        calls_made: list[str] = []

        class _Svc:
            def review(self, req: Any) -> ReviewResult:
                calls_made.append(req.diff)
                return ReviewResult(
                    summary="unexpected",
                    comments=(),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    review_status="complete",
                )

        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        owner1 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=1,
            lease_epoch=1,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:dispatch:901",
            pr_head_sha=HEAD_A,
        )
        engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(pr.handle_app),
            ),
            now_fn=lambda: 1_700_000_000.0,
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=32),
        )
        ctx = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            pr_title="Three-batch PR",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            head_sha=HEAD_A,
            inventory_sha256=inv_sha,
            inventory=inventory,
            non_text_changes=(),
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            max_provider_calls=2,
            planned_batches=batches,
            all_expected_hunk_ids=hunk_ids,
            sub_hunks_by_parent={},
            combined_diff_sha256=canonical_sha256(combined_diff),
            provider_name="openai-compatible",
            model_name="gpt-4o-mini",
            service=_Svc(),
        )
        outcome = engine.recover_and_publish(
            _make_recovery_request(
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:dispatch:901",
                event=GitHubEventKind.WORKFLOW_DISPATCH,
                review_remaining=True,
                context_loader=lambda: ctx,
                generation=1,
                owner_marker=owner1,
            )
        )
        self.assertIsInstance(outcome, RecoveryHold)
        assert isinstance(outcome, RecoveryHold)
        self.assertEqual(outcome.blocker, "v6_remaining_requires_retained_coverage")
        self.assertTrue(outcome.zero_model_calls_started)
        self.assertEqual(outcome.model_calls_started, 0)
        self.assertEqual(calls_made, [])
        self.assertEqual(pr.comments, [])
        self.assertEqual(pr.reviews, [])

    def test_review_remaining_adopts_batch1_executes_only_2_and_3_and_publishes(
        self,
    ) -> None:
        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            hunk_ids,
            inventory,
            combined_diff,
        ) = _build_three_batch_fixture()
        for op_kind, op_id in (
            ("dispatch", f"v6:{REPO_ID}:{PR_NUMBER}:dispatch:902"),
            ("remaining", f"v6:{REPO_ID}:{PR_NUMBER}:remaining:802"),
        ):
            with self.subTest(op_kind=op_kind):
                pr = _SimulatedPRSurface(head_sha=HEAD_A)
                op_pr = f"v6:{REPO_ID}:{PR_NUMBER}:pull_request:100"
                owner_pr = _make_owner_record(
                    slot_key=SLOT_REM,
                    generation=1,
                    lease_epoch=1,
                    operation_id=op_pr,
                    pr_head_sha=HEAD_A,
                )
                plan_pr, plan_pr_sha, in_dig = _make_batch_plan(
                    operation_id=op_pr,
                    head_sha=HEAD_A,
                    inv_sha=inv_sha,
                    policy_digest=policy_digest,
                    config_digest=config_digest,
                    batches=batches,
                    max_provider_calls=1,
                )
                pr.add_comment(format_v6_record_marker(owner_pr), is_app=True)
                pr.add_comment(format_v6_record_marker(plan_pr), is_app=True)
                pr.add_comment(
                    format_v6_record_marker(
                        BatchDispatchRecord(
                            record_id=f"batch-dispatch:{op_pr}:{HEAD_A[:12]}:{in_dig}:batch-000:1",
                            operation_id=op_pr,
                            batch_id="batch-000",
                            attempt=1,
                            plan_sha256=plan_pr_sha,
                            prompt_sha256=canonical_sha256(batches[0].to_plan_dict()),
                            generation=1,
                        )
                    ),
                    is_app=True,
                )
                pr.add_comment(
                    format_v6_record_marker(
                        BatchOutputRecord(
                            record_id=f"batch-output:{op_pr}:{HEAD_A[:12]}:{in_dig}:batch-000:1",
                            operation_id=op_pr,
                            batch_id="batch-000",
                            plan_sha256=plan_pr_sha,
                            hunk_ids_reviewed=batches[0].primary_hunk_ids,
                            findings=(
                                {
                                    "path": "src/a.py",
                                    "line": 1,
                                    "side": "RIGHT",
                                    "body": "Adopted batch 0 finding",
                                    "severity": "medium",
                                    "blocking": True,
                                    "effective_blocking": None,
                                    "needs_human": False,
                                },
                            ),
                            summary="Adopted batch 0 summary",
                            provider="openai-compatible",
                            model="gpt-4o-mini",
                            review_status="complete",
                            attempt=1,
                            provider_calls=1,
                        )
                    ),
                    is_app=True,
                )

                calls_made: list[str] = []

                class _Svc:
                    def review(self, req: Any) -> ReviewResult:
                        calls_made.append(req.diff)
                        if "src/b.py" in req.diff:
                            return ReviewResult(
                                summary="Executed batch 1 summary",
                                comments=(
                                    ReviewComment(
                                        path="src/b.py",
                                        line=1,
                                        side="RIGHT",
                                        body="Executed batch 1 finding",
                                        severity="high",
                                    ),
                                ),
                                provider="openai-compatible",
                                model="gpt-4o-mini",
                                review_status="complete",
                            )
                        return ReviewResult(
                            summary="Executed batch 2 summary",
                            comments=(
                                ReviewComment(
                                    path="src/c.py",
                                    line=1,
                                    side="RIGHT",
                                    body="Executed batch 2 finding",
                                    severity="low",
                                ),
                            ),
                            provider="openai-compatible",
                            model="gpt-4o-mini",
                            review_status="complete",
                        )

                ctx = V6FreshAnalysisContext(
                    owner=OWNER,
                    repo=REPO,
                    pull_request=PR_NUMBER,
                    pr_title="Three-batch PR",
                    base_sha=BASE_SHA,
                    merge_base_sha=BASE_SHA,
                    head_sha=HEAD_A,
                    inventory_sha256=inv_sha,
                    inventory=inventory,
                    non_text_changes=(),
                    policy_digest=policy_digest,
                    configuration_digest=config_digest,
                    max_provider_calls=2,
                    planned_batches=batches,
                    all_expected_hunk_ids=hunk_ids,
                    sub_hunks_by_parent={},
                    combined_diff_sha256=canonical_sha256(combined_diff),
                    provider_name="openai-compatible",
                    model_name="gpt-4o-mini",
                    service=_Svc(),
                )
                owner_rem = _make_owner_record(
                    slot_key=SLOT_REM,
                    generation=2,
                    lease_epoch=2,
                    operation_id=op_id,
                    pr_head_sha=HEAD_A,
                )
                engine = V6RecoveryEngine(
                    DualCredentialGitHubClient(
                        workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                        broker_app_transport=_ScriptedTransport(pr.handle_app),
                    ),
                    now_fn=lambda: 1_700_000_000.0,
                    sleeper=lambda _s: None,
                    broker_fence_verifier=_fence_verifier,
                    mutation_bound=MutationSanityBound(max_writes=32),
                )
                event = (
                    GitHubEventKind.WORKFLOW_DISPATCH
                    if op_kind == "dispatch"
                    else GitHubEventKind.ISSUE_COMMENT
                )
                outcome = engine.recover_and_publish(
                    _make_recovery_request(
                        operation_id=op_id,
                        event=event,
                        review_remaining=True,
                        context_loader=lambda: ctx,
                        generation=2,
                        owner_marker=owner_rem,
                    )
                )
                self.assertIsInstance(outcome, RecoveryCompleted)
                assert isinstance(outcome, RecoveryCompleted)
                self.assertEqual(outcome.model_calls_started, 2)
                self.assertEqual(len(calls_made), 2)
                self.assertTrue(all("src/a.py" not in d for d in calls_made))
                self.assertIn("src/b.py", calls_made[0])
                self.assertIn("src/c.py", calls_made[1])
                self.assertEqual(len(pr.reviews), 1)
                published = pr.reviews[0]
                self.assertIn("Adopted batch 0 summary", published["body"])
                self.assertIn("Executed batch 1 summary", published["body"])
                self.assertIn("Executed batch 2 summary", published["body"])
                published_paths = {
                    c["path"]
                    for p in outcome.published_payloads
                    for c in p.get("comments", ())
                }
                self.assertEqual(published_paths, {"src/a.py", "src/b.py", "src/c.py"})

    def test_consecutive_bounded_review_remaining_runs_monotonic_progress_and_publish(
        self,
    ) -> None:
        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            hunk_ids,
            inventory,
            combined_diff,
        ) = _build_three_batch_fixture()
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        calls_made: list[str] = []

        class _Svc:
            def review(self, req: Any) -> ReviewResult:
                calls_made.append(req.diff)
                if "src/a.py" in req.diff:
                    return ReviewResult(
                        summary="Run 1 batch 0",
                        comments=(
                            ReviewComment(
                                path="src/a.py",
                                line=1,
                                side="RIGHT",
                                body="Finding A",
                                severity="medium",
                            ),
                        ),
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                        review_status="complete",
                    )
                if "src/b.py" in req.diff:
                    return ReviewResult(
                        summary="Run 2 batch 1",
                        comments=(
                            ReviewComment(
                                path="src/b.py",
                                line=1,
                                side="RIGHT",
                                body="Finding B",
                                severity="medium",
                            ),
                        ),
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                        review_status="complete",
                    )
                return ReviewResult(
                    summary="Run 3 batch 2",
                    comments=(
                        ReviewComment(
                            path="src/c.py",
                            line=1,
                            side="RIGHT",
                            body="Finding C",
                            severity="medium",
                        ),
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    review_status="complete",
                )

        def _make_ctx(max_calls: int) -> V6FreshAnalysisContext:
            return V6FreshAnalysisContext(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                pr_title="Three-batch bounded PR",
                base_sha=BASE_SHA,
                merge_base_sha=BASE_SHA,
                head_sha=HEAD_A,
                inventory_sha256=inv_sha,
                inventory=inventory,
                non_text_changes=(),
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                max_provider_calls=max_calls,
                planned_batches=batches,
                all_expected_hunk_ids=hunk_ids,
                sub_hunks_by_parent={},
                combined_diff_sha256=canonical_sha256(combined_diff),
                provider_name="openai-compatible",
                model_name="gpt-4o-mini",
                service=_Svc(),
            )

        engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(pr.handle_app),
            ),
            now_fn=lambda: 1_700_000_000.0,
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=64),
        )

        # Run 1 (pull_request, budget=1): executes batch-000, stops at batch-001 budget.
        op1 = f"v6:{REPO_ID}:{PR_NUMBER}:pull_request:1"
        owner1 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=1,
            lease_epoch=1,
            operation_id=op1,
            pr_head_sha=HEAD_A,
        )
        out1 = engine.recover_and_publish(
            _make_recovery_request(
                operation_id=op1,
                event=GitHubEventKind.PULL_REQUEST,
                review_remaining=False,
                context_loader=lambda: _make_ctx(1),
                generation=1,
                owner_marker=owner1,
            )
        )
        self.assertIsInstance(out1, RecoveryHold)
        assert isinstance(out1, RecoveryHold)
        self.assertEqual(out1.blocker, "review_provider_call_budget_exhausted")
        self.assertEqual(out1.model_calls_started, 1)
        self.assertEqual(len(calls_made), 1)
        self.assertIn("src/a.py", calls_made[0])

        # Run 2 (workflow_dispatch, review_remaining=True, budget=1): adopts batch-000, executes batch-001, pauses before batch-002.
        op2 = f"v6:{REPO_ID}:{PR_NUMBER}:dispatch:2"
        owner2 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=2,
            lease_epoch=2,
            operation_id=op2,
            pr_head_sha=HEAD_A,
        )
        out2 = engine.recover_and_publish(
            _make_recovery_request(
                operation_id=op2,
                event=GitHubEventKind.WORKFLOW_DISPATCH,
                review_remaining=True,
                context_loader=lambda: _make_ctx(1),
                generation=2,
                owner_marker=owner2,
            )
        )
        self.assertIsInstance(out2, RecoveryPaused)
        assert isinstance(out2, RecoveryPaused)
        self.assertEqual(out2.reason, "review_provider_call_budget_exhausted")
        self.assertEqual(out2.rerun_command, "@reviewsensei review remaining")
        self.assertEqual(out2.model_calls_started, 1)
        self.assertEqual(len(calls_made), 2)
        self.assertIn("src/b.py", calls_made[1])
        self.assertEqual(pr.reviews, [])

        # Run 3 (@sensei review remaining, review_remaining=True, budget=1): adopts batch-000 & batch-001, executes batch-002, publishes!
        op3 = f"v6:{REPO_ID}:{PR_NUMBER}:remaining:3"
        owner3 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=3,
            lease_epoch=3,
            operation_id=op3,
            pr_head_sha=HEAD_A,
        )
        out3 = engine.recover_and_publish(
            _make_recovery_request(
                operation_id=op3,
                event=GitHubEventKind.ISSUE_COMMENT,
                review_remaining=True,
                context_loader=lambda: _make_ctx(1),
                generation=3,
                owner_marker=owner3,
            )
        )
        self.assertIsInstance(out3, RecoveryCompleted)
        assert isinstance(out3, RecoveryCompleted)
        self.assertEqual(out3.model_calls_started, 1)
        self.assertEqual(len(calls_made), 3)
        self.assertIn("src/c.py", calls_made[2])
        self.assertEqual(len(pr.reviews), 1)
        self.assertEqual(
            {c["path"] for p in out3.published_payloads for c in p.get("comments", ())},
            {"src/a.py", "src/b.py", "src/c.py"},
        )

        # Run 4 (post-completion review_remaining=True): already_complete -> fails closed with 0 calls!
        op4 = f"v6:{REPO_ID}:{PR_NUMBER}:remaining:4"
        owner4 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=4,
            lease_epoch=4,
            operation_id=op4,
            pr_head_sha=HEAD_A,
        )
        out4 = engine.recover_and_publish(
            _make_recovery_request(
                operation_id=op4,
                event=GitHubEventKind.ISSUE_COMMENT,
                review_remaining=True,
                context_loader=lambda: _make_ctx(1),
                generation=4,
                owner_marker=owner4,
            )
        )
        self.assertIsInstance(out4, RecoveryHold)
        assert isinstance(out4, RecoveryHold)
        self.assertEqual(out4.blocker, "v6_remaining_requires_retained_coverage")
        self.assertEqual(out4.model_calls_started, 0)
        self.assertEqual(len(calls_made), 3)

    def test_policy_config_head_mismatch_refuses_adoption_fail_closed(self) -> None:
        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            hunk_ids,
            inventory,
            combined_diff,
        ) = _build_three_batch_fixture()
        op1 = f"v6:{REPO_ID}:{PR_NUMBER}:pull_request:11"
        plan1, plan1_sha, in_dig = _make_batch_plan(
            operation_id=op1,
            head_sha=HEAD_A,
            inv_sha=inv_sha,
            policy_digest=policy_digest,
            config_digest=config_digest,
            batches=batches,
            max_provider_calls=1,
        )
        out0 = BatchOutputRecord(
            record_id=f"batch-output:{op1}:{HEAD_A[:12]}:{in_dig}:batch-000:1",
            operation_id=op1,
            batch_id="batch-000",
            plan_sha256=plan1_sha,
            hunk_ids_reviewed=batches[0].primary_hunk_ids,
            findings=(),
            summary="Batch 0",
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="complete",
            attempt=1,
            provider_calls=1,
        )
        owner1 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=1,
            lease_epoch=1,
            operation_id=op1,
            pr_head_sha=HEAD_A,
        )

        mismatch_cases = [
            ("head_sha", HEAD_B, policy_digest, config_digest, inv_sha),
            ("policy_digest", HEAD_A, "f" * 64, config_digest, inv_sha),
            ("configuration_digest", HEAD_A, policy_digest, "e" * 64, inv_sha),
            ("inventory_sha256", HEAD_A, policy_digest, config_digest, "d" * 64),
        ]
        for label, req_head, req_policy, req_cfg, req_inv in mismatch_cases:
            with self.subTest(mismatch=label):
                pr = _SimulatedPRSurface(head_sha=req_head)
                pr.add_comment(format_v6_record_marker(owner1), is_app=True)
                pr.add_comment(format_v6_record_marker(plan1), is_app=True)
                pr.add_comment(format_v6_record_marker(out0), is_app=True)

                calls_made: list[str] = []

                class _Svc:
                    def review(self, req: Any) -> ReviewResult:
                        calls_made.append(req.diff)
                        return ReviewResult(
                            summary="unexpected",
                            comments=(),
                            provider="openai-compatible",
                            model="gpt-4o-mini",
                            review_status="complete",
                        )

                ctx = V6FreshAnalysisContext(
                    owner=OWNER,
                    repo=REPO,
                    pull_request=PR_NUMBER,
                    pr_title="Mismatch PR",
                    base_sha=BASE_SHA,
                    merge_base_sha=BASE_SHA,
                    head_sha=req_head,
                    inventory_sha256=req_inv,
                    inventory=inventory,
                    non_text_changes=(),
                    policy_digest=req_policy,
                    configuration_digest=req_cfg,
                    max_provider_calls=2,
                    planned_batches=batches,
                    all_expected_hunk_ids=hunk_ids,
                    sub_hunks_by_parent={},
                    combined_diff_sha256=canonical_sha256(combined_diff),
                    provider_name="openai-compatible",
                    model_name="gpt-4o-mini",
                    service=_Svc(),
                )
                op2 = f"v6:{REPO_ID}:{PR_NUMBER}:dispatch:12"
                owner2 = _make_owner_record(
                    slot_key=SLOT_REM,
                    generation=2,
                    lease_epoch=2,
                    operation_id=op2,
                    pr_head_sha=req_head,
                )
                engine = V6RecoveryEngine(
                    DualCredentialGitHubClient(
                        workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                        broker_app_transport=_ScriptedTransport(pr.handle_app),
                    ),
                    now_fn=lambda: 1_700_000_000.0,
                    sleeper=lambda _s: None,
                    broker_fence_verifier=_fence_verifier,
                    mutation_bound=MutationSanityBound(max_writes=32),
                )
                outcome = engine.recover_and_publish(
                    _make_recovery_request(
                        operation_id=op2,
                        event=GitHubEventKind.WORKFLOW_DISPATCH,
                        head_sha=req_head,
                        review_remaining=True,
                        context_loader=lambda: ctx,
                        generation=2,
                        owner_marker=owner2,
                    )
                )
                self.assertIsInstance(outcome, RecoveryHold)
                assert isinstance(outcome, RecoveryHold)
                self.assertEqual(
                    outcome.blocker, "v6_remaining_requires_retained_coverage"
                )
                self.assertEqual(outcome.model_calls_started, 0)
                self.assertEqual(calls_made, [])

    def test_spoofed_human_batch_output_record_is_ignored(self) -> None:
        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            hunk_ids,
            inventory,
            combined_diff,
        ) = _build_three_batch_fixture()
        op1 = f"v6:{REPO_ID}:{PR_NUMBER}:pull_request:21"
        plan1, plan1_sha, in_dig = _make_batch_plan(
            operation_id=op1,
            head_sha=HEAD_A,
            inv_sha=inv_sha,
            policy_digest=policy_digest,
            config_digest=config_digest,
            batches=batches,
            max_provider_calls=1,
        )
        real_out0 = BatchOutputRecord(
            record_id=f"batch-output:{op1}:{HEAD_A[:12]}:{in_dig}:batch-000:1",
            operation_id=op1,
            batch_id="batch-000",
            plan_sha256=plan1_sha,
            hunk_ids_reviewed=batches[0].primary_hunk_ids,
            findings=(),
            summary="Real batch 0",
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="complete",
            attempt=1,
            provider_calls=1,
        )
        spoofed_out1 = BatchOutputRecord(
            record_id=f"batch-output:{op1}:{HEAD_A[:12]}:{in_dig}:batch-001:1",
            operation_id=op1,
            batch_id="batch-001",
            plan_sha256=plan1_sha,
            hunk_ids_reviewed=batches[1].primary_hunk_ids,
            findings=(),
            summary="Spoofed batch 1",
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="complete",
            attempt=1,
            provider_calls=1,
        )

        # 1. Direct inspection over comments ignores human-authored plan & output markers.
        spoof_comment = PaginatedRecord.from_payload(
            9001,
            {
                "id": 9001,
                "user": {"login": "attacker", "id": 99999, "type": "User"},
                "body": (
                    f"{format_v6_record_marker(plan1)}\n"
                    f"{format_v6_record_marker(spoofed_out1)}"
                ),
            },
        )
        direct_summary = inspect_retained_batch_coverage(
            pr_head_sha=HEAD_A,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            inventory_sha256=inv_sha,
            comment_records=(spoof_comment,),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertFalse(direct_summary.has_retained_coverage)
        self.assertEqual(direct_summary.completed_batch_ids, ())

        # 2. Engine with real App plan + real batch-000 + spoofed human batch-001 still executes batch-001 & batch-002!
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        owner1 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=1,
            lease_epoch=1,
            operation_id=op1,
            pr_head_sha=HEAD_A,
        )
        pr.add_comment(format_v6_record_marker(owner1), is_app=True)
        pr.add_comment(format_v6_record_marker(plan1), is_app=True)
        pr.add_comment(format_v6_record_marker(real_out0), is_app=True)
        pr.add_comment(format_v6_record_marker(spoofed_out1), is_app=False)

        calls_made: list[str] = []

        class _Svc:
            def review(self, req: Any) -> ReviewResult:
                calls_made.append(req.diff)
                return ReviewResult(
                    summary=f"Real executed {len(calls_made)}",
                    comments=(),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    review_status="complete",
                )

        ctx = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            pr_title="Spoof ignore PR",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            head_sha=HEAD_A,
            inventory_sha256=inv_sha,
            inventory=inventory,
            non_text_changes=(),
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            max_provider_calls=2,
            planned_batches=batches,
            all_expected_hunk_ids=hunk_ids,
            sub_hunks_by_parent={},
            combined_diff_sha256=canonical_sha256(combined_diff),
            provider_name="openai-compatible",
            model_name="gpt-4o-mini",
            service=_Svc(),
        )
        op2 = f"v6:{REPO_ID}:{PR_NUMBER}:remaining:22"
        owner2 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=2,
            lease_epoch=2,
            operation_id=op2,
            pr_head_sha=HEAD_A,
        )
        engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(pr.handle_app),
            ),
            now_fn=lambda: 1_700_000_000.0,
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=32),
        )
        outcome = engine.recover_and_publish(
            _make_recovery_request(
                operation_id=op2,
                event=GitHubEventKind.ISSUE_COMMENT,
                review_remaining=True,
                context_loader=lambda: ctx,
                generation=2,
                owner_marker=owner2,
            )
        )
        self.assertIsInstance(outcome, RecoveryCompleted)
        assert isinstance(outcome, RecoveryCompleted)
        self.assertEqual(outcome.model_calls_started, 2)
        self.assertEqual(len(calls_made), 2)
        self.assertIn("src/b.py", calls_made[0])
        self.assertIn("src/c.py", calls_made[1])
        self.assertNotIn("Spoofed batch 1", pr.reviews[0]["body"])

    def test_rate_limit_pause_during_review_remaining_preserves_progress_and_completes_on_rerun(
        self,
    ) -> None:
        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            hunk_ids,
            inventory,
            combined_diff,
        ) = _build_three_batch_fixture()
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        op1 = f"v6:{REPO_ID}:{PR_NUMBER}:pull_request:31"
        owner1 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=1,
            lease_epoch=1,
            operation_id=op1,
            pr_head_sha=HEAD_A,
        )
        plan1, plan1_sha, in_dig = _make_batch_plan(
            operation_id=op1,
            head_sha=HEAD_A,
            inv_sha=inv_sha,
            policy_digest=policy_digest,
            config_digest=config_digest,
            batches=batches,
            max_provider_calls=1,
        )
        pr.add_comment(format_v6_record_marker(owner1), is_app=True)
        pr.add_comment(format_v6_record_marker(plan1), is_app=True)
        pr.add_comment(
            format_v6_record_marker(
                BatchOutputRecord(
                    record_id=f"batch-output:{op1}:{HEAD_A[:12]}:{in_dig}:batch-000:1",
                    operation_id=op1,
                    batch_id="batch-000",
                    plan_sha256=plan1_sha,
                    hunk_ids_reviewed=batches[0].primary_hunk_ids,
                    findings=(),
                    summary="Prior batch 0",
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    review_status="complete",
                    attempt=1,
                    provider_calls=1,
                )
            ),
            is_app=True,
        )

        calls_made: list[str] = []

        class _Svc:
            def review(self, req: Any) -> ReviewResult:
                calls_made.append(req.diff)
                if "src/b.py" in req.diff:
                    return ReviewResult(
                        summary="Paused run batch 1",
                        comments=(),
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                        review_status="complete",
                    )
                return ReviewResult(
                    summary="Final run batch 2",
                    comments=(),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    review_status="complete",
                )

        ctx = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            pr_title="Rate limit pause PR",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            head_sha=HEAD_A,
            inventory_sha256=inv_sha,
            inventory=inventory,
            non_text_changes=(),
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            max_provider_calls=2,
            planned_batches=batches,
            all_expected_hunk_ids=hunk_ids,
            sub_hunks_by_parent={},
            combined_diff_sha256=canonical_sha256(combined_diff),
            provider_name="openai-compatible",
            model_name="gpt-4o-mini",
            service=_Svc(),
        )

        def _throttle_on_b2_dispatch(call: dict[str, Any]) -> tuple[int, Any, Any]:
            if call["method"] == "POST" and "/issues/" in call["path"]:
                body_text = str((call.get("body") or {}).get("body") or "")
                if "batch-002" in body_text and "batch-dispatch" in body_text:
                    return (
                        429,
                        {"Retry-After": "3600"},
                        {"message": "rate limit on batch-002 dispatch"},
                    )
            return pr.handle_app(call)

        op2 = f"v6:{REPO_ID}:{PR_NUMBER}:dispatch:32"
        owner2 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=2,
            lease_epoch=2,
            operation_id=op2,
            pr_head_sha=HEAD_A,
        )
        eng_paused = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(_throttle_on_b2_dispatch),
            ),
            now_fn=lambda: 1_700_000_000.0,
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=32),
        )
        res_paused = eng_paused.recover_and_publish(
            _make_recovery_request(
                operation_id=op2,
                event=GitHubEventKind.WORKFLOW_DISPATCH,
                review_remaining=True,
                context_loader=lambda: ctx,
                generation=2,
                owner_marker=owner2,
            )
        )
        self.assertIsInstance(res_paused, RecoveryPaused)
        assert isinstance(res_paused, RecoveryPaused)
        self.assertEqual(res_paused.model_calls_started, 1)
        self.assertEqual(len(calls_made), 1)
        self.assertIn("src/b.py", calls_made[0])

        # Subsequent review_remaining adopts batch-000 (op1) AND batch-001 (op2), executes ONLY batch-002!
        op3 = f"v6:{REPO_ID}:{PR_NUMBER}:remaining:33"
        owner3 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=3,
            lease_epoch=3,
            operation_id=op3,
            pr_head_sha=HEAD_A,
        )
        eng_resume = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(pr.handle_app),
            ),
            now_fn=lambda: 1_700_004_000.0,
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=32),
        )
        res_done = eng_resume.recover_and_publish(
            _make_recovery_request(
                operation_id=op3,
                event=GitHubEventKind.ISSUE_COMMENT,
                review_remaining=True,
                context_loader=lambda: ctx,
                generation=3,
                owner_marker=owner3,
            )
        )
        self.assertIsInstance(res_done, RecoveryCompleted)
        assert isinstance(res_done, RecoveryCompleted)
        self.assertEqual(res_done.model_calls_started, 1)
        self.assertEqual(len(calls_made), 2)
        self.assertIn("src/c.py", calls_made[1])
        self.assertIn("Prior batch 0", pr.reviews[0]["body"])
        self.assertIn("Paused run batch 1", pr.reviews[0]["body"])
        self.assertIn("Final run batch 2", pr.reviews[0]["body"])

    def test_adopted_partitioned_batch_output_and_split_plan_reconstructs_from_source_op(
        self,
    ) -> None:
        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            hunk_ids,
            inventory,
            combined_diff,
        ) = _build_three_batch_fixture()
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        op1 = f"v6:{REPO_ID}:{PR_NUMBER}:pull_request:41"
        owner1 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=1,
            lease_epoch=1,
            operation_id=op1,
            pr_head_sha=HEAD_A,
        )
        plan1, plan1_sha, in_dig = _make_batch_plan(
            operation_id=op1,
            head_sha=HEAD_A,
            inv_sha=inv_sha,
            policy_digest=policy_digest,
            config_digest=config_digest,
            batches=batches,
            max_provider_calls=1,
        )
        _, split_parts, split_manifest = _split_batch_plan_into_parts(
            plan1, input_digest=in_dig
        )
        pr.add_comment(format_v6_record_marker(owner1), is_app=True)
        for part_rec in split_parts:
            pr.add_comment(format_v6_record_marker(part_rec), is_app=True)
        pr.add_comment(format_v6_record_marker(split_manifest), is_app=True)

        req_for_binding = replace(
            _make_recovery_request(
                operation_id=op1,
                event=GitHubEventKind.PULL_REQUEST,
                generation=1,
                owner_marker=owner1,
            ),
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            inventory_sha256=inv_sha,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
        )
        b_binding = _evidence_binding_for_request(req_for_binding, pr_head_sha=HEAD_A)
        b0_findings = [
            {
                "path": "src/a.py",
                "line": 1,
                "side": "RIGHT",
                "body": "Partitioned batch 0 finding",
                "severity": "medium",
                "blocking": True,
                "effective_blocking": None,
                "needs_human": False,
            }
        ]
        b0_env = {
            "summary": "Partitioned batch 0 summary",
            "findings": _to_json_compatible(b0_findings),
        }
        b0_sha = canonical_sha256(b0_env)
        raw_bparts = partition_evidence(
            b0_env, binding=b_binding, item_count=len(b0_findings)
        )
        b_storage_ids = tuple(
            _partition_storage_id(
                idx_p,
                f"batch-part:{op1}:{HEAD_A[:12]}:{in_dig}:batch-000:{idx_p:03d}",
            )
            for idx_p in range(len(raw_bparts))
        )
        b_manifest = evidence_manifest(
            b0_env,
            binding=b_binding,
            item_count=len(b0_findings),
            parts=raw_bparts,
            storage_ids=b_storage_ids,
        )
        for idx_p, part_d in enumerate(raw_bparts):
            payload_copy = dict(part_d)
            if idx_p == 0:
                payload_copy["_batch_manifest"] = b_manifest
            pr.add_comment(
                format_v6_record_marker(
                    ResultPartRecord(
                        record_id=f"batch-part:{op1}:{HEAD_A[:12]}:{in_dig}:batch-000:{idx_p:03d}",
                        operation_id=op1,
                        pr_head_sha=HEAD_A,
                        payload_sha256=b0_sha,
                        part_index=idx_p,
                        part_count=len(raw_bparts),
                        part_sha256=canonical_sha256(payload_copy),
                        part_payload=payload_copy,
                    )
                ),
                is_app=True,
            )
        pr.add_comment(
            format_v6_record_marker(
                BatchOutputRecord(
                    record_id=f"batch-output:{op1}:{HEAD_A[:12]}:{in_dig}:batch-000:1",
                    operation_id=op1,
                    batch_id="batch-000",
                    plan_sha256=plan1_sha,
                    hunk_ids_reviewed=batches[0].primary_hunk_ids,
                    findings=(),
                    summary=f"__partitioned__:{b0_sha}:{len(raw_bparts)}",
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    review_status="complete",
                    attempt=1,
                    provider_calls=1,
                )
            ),
            is_app=True,
        )

        calls_made: list[str] = []

        class _Svc:
            def review(self, req: Any) -> ReviewResult:
                calls_made.append(req.diff)
                return ReviewResult(
                    summary=f"Executed {len(calls_made)}",
                    comments=(),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    review_status="complete",
                )

        ctx = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            pr_title="Partitioned adoption PR",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            head_sha=HEAD_A,
            inventory_sha256=inv_sha,
            inventory=inventory,
            non_text_changes=(),
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            max_provider_calls=2,
            planned_batches=batches,
            all_expected_hunk_ids=hunk_ids,
            sub_hunks_by_parent={},
            combined_diff_sha256=canonical_sha256(combined_diff),
            provider_name="openai-compatible",
            model_name="gpt-4o-mini",
            service=_Svc(),
        )
        op2 = f"v6:{REPO_ID}:{PR_NUMBER}:dispatch:42"
        owner2 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=2,
            lease_epoch=2,
            operation_id=op2,
            pr_head_sha=HEAD_A,
        )
        engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(pr.handle_app),
            ),
            now_fn=lambda: 1_700_000_000.0,
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=32),
        )
        outcome = engine.recover_and_publish(
            _make_recovery_request(
                operation_id=op2,
                event=GitHubEventKind.WORKFLOW_DISPATCH,
                review_remaining=True,
                context_loader=lambda: ctx,
                generation=2,
                owner_marker=owner2,
            )
        )
        self.assertIsInstance(outcome, RecoveryCompleted)
        assert isinstance(outcome, RecoveryCompleted)
        self.assertEqual(outcome.model_calls_started, 2)
        self.assertEqual(len(calls_made), 2)
        self.assertIn("Partitioned batch 0 summary", pr.reviews[0]["body"])
        self.assertEqual(
            {
                c["path"]
                for p in outcome.published_payloads
                for c in p.get("comments", ())
            },
            {"src/a.py"},
        )

    def test_review_remaining_without_context_loader_fails_closed(self) -> None:
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(pr.handle_app),
            ),
            now_fn=lambda: 1_700_000_000.0,
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=32),
        )
        op1 = f"v6:{REPO_ID}:{PR_NUMBER}:dispatch:51"
        owner1 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=1,
            lease_epoch=1,
            operation_id=op1,
            pr_head_sha=HEAD_A,
        )
        outcome = engine.recover_and_publish(
            _make_recovery_request(
                operation_id=op1,
                event=GitHubEventKind.WORKFLOW_DISPATCH,
                review_remaining=True,
                context_loader=None,
                generation=1,
                owner_marker=owner1,
            )
        )
        self.assertIsInstance(outcome, RecoveryHold)
        assert isinstance(outcome, RecoveryHold)
        self.assertEqual(outcome.blocker, "v6_remaining_requires_retained_coverage")
        self.assertEqual(outcome.model_calls_started, 0)

    def test_inspect_retained_coverage_requires_app_trust_anchor_for_comments(
        self,
    ) -> None:
        (
            policy_digest,
            config_digest,
            inv_sha,
            _batches,
            _hunk_ids,
            _inventory,
            _combined_diff,
        ) = _build_three_batch_fixture()
        with self.assertRaises(ReviewInputError) as exc_ctx:
            inspect_retained_batch_coverage(
                pr_head_sha=HEAD_A,
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                inventory_sha256=inv_sha,
                comment_records=(),
            )
        self.assertEqual(
            exc_ctx.exception.diagnostic, "v6_remaining_unverified_identity"
        )

    def test_corrupt_historical_app_marker_does_not_wedge_retained_coverage(
        self,
    ) -> None:
        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            _hunk_ids,
            _inventory,
            _combined_diff,
        ) = _build_three_batch_fixture()
        op1 = f"v6:{REPO_ID}:{PR_NUMBER}:pull_request:61"
        plan1, plan1_sha, in_dig = _make_batch_plan(
            operation_id=op1,
            head_sha=HEAD_A,
            inv_sha=inv_sha,
            policy_digest=policy_digest,
            config_digest=config_digest,
            batches=batches,
            max_provider_calls=1,
        )
        out0 = BatchOutputRecord(
            record_id=f"batch-output:{op1}:{HEAD_A[:12]}:{in_dig}:batch-000:1",
            operation_id=op1,
            batch_id="batch-000",
            plan_sha256=plan1_sha,
            hunk_ids_reviewed=batches[0].primary_hunk_ids,
            findings=(),
            summary="Valid batch 0",
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="complete",
            attempt=1,
            provider_calls=1,
        )
        corrupt_app_comment = PaginatedRecord.from_payload(
            8101,
            {
                "id": 8101,
                "performed_via_github_app": {"id": APP_ID},
                "user": {"login": BOT_LOGIN, "id": BOT_USER_ID, "type": "Bot"},
                "body": (
                    '<!-- reviewsensei:v6:record sha256=bad payload={"broken":true -->\n'
                    f"{format_v6_record_marker(plan1)}"
                ),
            },
        )
        valid_output_comment = PaginatedRecord.from_payload(
            8102,
            {
                "id": 8102,
                "performed_via_github_app": {"id": APP_ID},
                "user": {"login": BOT_LOGIN, "id": BOT_USER_ID, "type": "Bot"},
                "body": format_v6_record_marker(out0),
            },
        )
        summary = inspect_retained_batch_coverage(
            pr_head_sha=HEAD_A,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            inventory_sha256=inv_sha,
            comment_records=(corrupt_app_comment, valid_output_comment),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(summary.has_retained_coverage)
        self.assertEqual(summary.source_operation_id, op1)
        self.assertEqual(summary.completed_batch_ids, ("batch-000",))
        self.assertEqual(summary.remaining_batch_ids, ("batch-001", "batch-002"))
        self.assertFalse(summary.already_complete)

    def test_review_remaining_deadline_pause_emits_review_remaining_rerun_command(
        self,
    ) -> None:
        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            hunk_ids,
            inventory,
            combined_diff,
        ) = _build_three_batch_fixture()
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        current_now = [1_700_000_000.0]

        class _DeadlineAdvancingSvc:
            def review(self, req: Any) -> ReviewResult:
                if "src/a.py" in req.diff:
                    return ReviewResult(
                        summary="Batch 0 done",
                        comments=(),
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                        review_status="complete",
                    )
                if "src/b.py" in req.diff:
                    # Simulate elapsed wall time crossing the 10s batch deadline.
                    current_now[0] += 50.0
                    return ReviewResult(
                        summary="Batch 1 done",
                        comments=(),
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                        review_status="complete",
                    )
                raise AssertionError(f"unexpected call on expired deadline: {req.diff}")

        def _make_ctx(
            max_calls: int, deadline_seconds: int = 300
        ) -> V6FreshAnalysisContext:
            return V6FreshAnalysisContext(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                pr_title="Deadline pause rerun command PR",
                base_sha=BASE_SHA,
                merge_base_sha=BASE_SHA,
                head_sha=HEAD_A,
                inventory_sha256=inv_sha,
                inventory=inventory,
                non_text_changes=(),
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                max_provider_calls=max_calls,
                planned_batches=batches,
                all_expected_hunk_ids=hunk_ids,
                sub_hunks_by_parent={},
                combined_diff_sha256=canonical_sha256(combined_diff),
                provider_name="openai-compatible",
                model_name="gpt-4o-mini",
                service=_DeadlineAdvancingSvc(),
                review_deadline_seconds=deadline_seconds,
            )

        def _handle_app(call: dict[str, Any]) -> tuple[int, Any, Any]:
            if call["method"] == "PATCH" and call["path"].startswith(
                f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments/"
            ):
                cid = int(call["path"].rsplit("/", 1)[-1])
                for comment in pr.comments:
                    if comment["id"] == cid:
                        comment.update(call["body"])
                        return 200, {"X-RateLimit-Remaining": "4995"}, dict(comment)
                return 404, {}, {}
            return pr.handle_app(call)

        engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(_handle_app),
            ),
            now_fn=lambda: current_now[0],
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=64),
        )
        op1 = f"v6:{REPO_ID}:{PR_NUMBER}:pull_request:81"
        owner1 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=1,
            lease_epoch=1,
            operation_id=op1,
            pr_head_sha=HEAD_A,
        )
        out1 = engine.recover_and_publish(
            _make_recovery_request(
                operation_id=op1,
                event=GitHubEventKind.PULL_REQUEST,
                review_remaining=False,
                context_loader=lambda: _make_ctx(1),
                generation=1,
                owner_marker=owner1,
            )
        )
        self.assertIsInstance(out1, RecoveryHold)

        adv_rec = pr.add_comment("ReviewSensei progress placeholder", is_app=True)
        adv_cid = int(adv_rec["id"])
        op2 = f"v6:{REPO_ID}:{PR_NUMBER}:remaining:82"
        owner2 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=2,
            lease_epoch=2,
            operation_id=op2,
            pr_head_sha=HEAD_A,
        )
        req = replace(
            _make_recovery_request(
                operation_id=op2,
                event=GitHubEventKind.ISSUE_COMMENT,
                review_remaining=True,
                context_loader=lambda: _make_ctx(4, deadline_seconds=10),
                generation=2,
                owner_marker=owner2,
            ),
            advisory_comment_id=adv_cid,
        )
        paused = engine.recover_and_publish(req)
        self.assertIsInstance(paused, RecoveryPaused)
        assert isinstance(paused, RecoveryPaused)
        self.assertEqual(paused.reason, "deadline_exceeded")
        self.assertEqual(paused.rerun_command, "@reviewsensei review remaining")
        adv_body = next(c["body"] for c in pr.comments if c["id"] == adv_cid)
        self.assertIn("rerun `@reviewsensei review remaining`", adv_body)
        self.assertNotIn("@reviewsensei verify", adv_body)

    def test_require_retained_coverage_adopts_decision_partial_primary_complete_outputs(
        self,
    ) -> None:
        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            _hunk_ids,
            _inventory,
            _combined_diff,
        ) = _build_three_batch_fixture()
        op1 = f"v6:{REPO_ID}:{PR_NUMBER}:pull_request:91"
        plan1, plan1_sha, in_dig = _make_batch_plan(
            operation_id=op1,
            head_sha=HEAD_A,
            inv_sha=inv_sha,
            policy_digest=policy_digest,
            config_digest=config_digest,
            batches=batches,
            max_provider_calls=4,
        )
        finding_row = {
            "path": "src/a.py",
            "line": 1,
            "side": "RIGHT",
            "body": "Batch 0 finding needing human review",
            "severity": "medium",
        }
        decision_partial = {
            "schema_version": "1.2",
            "policy_digest": "a" * 64,
            "input_sha256": "b" * 64,
            "inventory_sha256": "c" * 64,
            "head_sha": HEAD_A,
            "primary_complete": True,
            "candidate_inventory_changed": False,
            "partial_reasons": ["human_review_required"],
            "unprocessed_reasons": {},
            "status": "incomplete",
            "provider": "cloud-ollama",
            "model": "clef",
            "models": [],
            "candidates": [
                {
                    "candidate_id": "c0000",
                    "fingerprint": "fp-0000",
                    "action": "human_review",
                    "status": "assessed",
                    "assessments": {
                        "kind": "behavioral_defect",
                        "evidence": "supported",
                        "next": "human_review",
                        "duplicate": "different_concern",
                    },
                    "suspected_duplicate": False,
                    "verification": "not_requested",
                }
            ],
            "calls": 1,
            "input_bytes": 1024,
            "output_bytes": 256,
            "output_reserved": 0,
            "elapsed_ms": 10,
            "verification_called": False,
        }
        out0_decision_partial = BatchOutputRecord(
            record_id=f"batch-output:{op1}:{HEAD_A[:12]}:{in_dig}:batch-000:1",
            operation_id=op1,
            batch_id="batch-000",
            plan_sha256=plan1_sha,
            hunk_ids_reviewed=batches[0].primary_hunk_ids,
            findings=(finding_row,),
            summary="Batch 0 summary",
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="partial",
            attempt=1,
            provider_calls=1,
            decision_pass=decision_partial,
        )
        summary = require_retained_coverage(
            pr_head_sha=HEAD_A,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            inventory_sha256=inv_sha,
            plan_sha256=plan1_sha,
            batch_plans=(plan1,),
            batch_outputs=(out0_decision_partial,),
        )
        self.assertTrue(summary.has_retained_coverage)
        self.assertEqual(summary.completed_batch_ids, ("batch-000",))
        self.assertEqual(summary.remaining_batch_ids, ("batch-001", "batch-002"))

        out0_unsettled = BatchOutputRecord(
            record_id=f"batch-output:{op1}:{HEAD_A[:12]}:{in_dig}:batch-000:1",
            operation_id=op1,
            batch_id="batch-000",
            plan_sha256=plan1_sha,
            hunk_ids_reviewed=batches[0].primary_hunk_ids,
            findings=(finding_row,),
            summary="Batch 0 incomplete without decision receipt",
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="partial",
            attempt=1,
            provider_calls=1,
            decision_pass=None,
        )
        unsettled_summary = require_retained_coverage(
            pr_head_sha=HEAD_A,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            inventory_sha256=inv_sha,
            plan_sha256=plan1_sha,
            batch_plans=(plan1,),
            batch_outputs=(out0_unsettled,),
        )
        self.assertEqual(unsettled_summary.completed_batch_ids, ())
        self.assertEqual(
            unsettled_summary.remaining_batch_ids,
            ("batch-000", "batch-001", "batch-002"),
        )

    def test_review_remaining_clears_resumable_hold_and_adopts_decision_partial_batches(
        self,
    ) -> None:
        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            hunk_ids,
            inventory,
            combined_diff,
        ) = _build_three_batch_fixture()
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        decision_partial = {
            "schema_version": "1.2",
            "policy_digest": "a" * 64,
            "input_sha256": "b" * 64,
            "inventory_sha256": "c" * 64,
            "head_sha": HEAD_A,
            "primary_complete": True,
            "candidate_inventory_changed": False,
            "partial_reasons": ["unclassified_partial"],
            "unprocessed_reasons": {},
            "status": "incomplete",
            "provider": "cloud-ollama",
            "model": "clef",
            "models": [],
            "candidates": [],
            "calls": 1,
            "input_bytes": 512,
            "output_bytes": 128,
            "output_reserved": 0,
            "elapsed_ms": 5,
            "verification_called": False,
        }
        seen_diffs: list[str] = []
        fail_batch_one = [True]

        class _PartialThenRemainingSvc:
            def run(self, req: Any, budget: Any = None, **_: Any) -> ReviewRun:
                seen_diffs.append(req.diff)
                if "src/a.py" in req.diff:
                    if not fail_batch_one[0]:
                        raise AssertionError("batch-000 should be adopted, not re-run")
                    return ReviewRun(
                        RunOutcome(status="reviewed", provider_calls=1),
                        ReviewResult(
                            summary="Batch 0 primary complete, decision incomplete",
                            comments=(),
                            provider="openai-compatible",
                            model="gpt-4o-mini",
                            review_status="partial",
                            decision_pass=decision_partial,
                        ),
                    )
                if fail_batch_one[0] and "src/b.py" in req.diff:
                    return ReviewRun(
                        RunOutcome(status="partial", provider_calls=1),
                        ReviewResult(
                            summary="Batch 1 validation failure",
                            comments=(),
                            provider="openai-compatible",
                            model="gpt-4o-mini",
                            review_status="partial",
                        ),
                        pending_reasons=("invalid_provider_output",),
                    )
                return ReviewRun(
                    RunOutcome(status="reviewed", provider_calls=1),
                    ReviewResult(
                        summary="Remaining batch clean",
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
                pull_request=PR_NUMBER,
                pr_title="Adopt decision-partial batch on resume PR",
                base_sha=BASE_SHA,
                merge_base_sha=BASE_SHA,
                head_sha=HEAD_A,
                inventory_sha256=inv_sha,
                inventory=inventory,
                non_text_changes=(),
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                max_provider_calls=4,
                planned_batches=batches,
                all_expected_hunk_ids=hunk_ids,
                sub_hunks_by_parent={},
                combined_diff_sha256=canonical_sha256(combined_diff),
                provider_name="openai-compatible",
                model_name="gpt-4o-mini",
                service=_PartialThenRemainingSvc(),
                review_deadline_seconds=300,
            )

        engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(pr.handle_app),
            ),
            now_fn=lambda: 1_700_000_000.0,
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=64),
        )
        op1 = f"v6:{REPO_ID}:{PR_NUMBER}:pull_request:92"
        owner1 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=1,
            lease_epoch=1,
            operation_id=op1,
            pr_head_sha=HEAD_A,
        )
        hold = engine.recover_and_publish(
            _make_recovery_request(
                operation_id=op1,
                event=GitHubEventKind.PULL_REQUEST,
                review_remaining=False,
                context_loader=_make_ctx,
                generation=1,
                owner_marker=owner1,
            )
        )
        self.assertIsInstance(hold, RecoveryHold)
        assert isinstance(hold, RecoveryHold)
        self.assertEqual(hold.blocker, "v6_batch_unverified:invalid_provider_output")
        self.assertEqual(len(seen_diffs), 2)

        fail_batch_one[0] = False
        seen_diffs.clear()
        op2 = f"v6:{REPO_ID}:{PR_NUMBER}:remaining:93"
        owner2 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=2,
            lease_epoch=2,
            operation_id=op2,
            pr_head_sha=HEAD_A,
        )
        completed = engine.recover_and_publish(
            _make_recovery_request(
                operation_id=op2,
                event=GitHubEventKind.ISSUE_COMMENT,
                review_remaining=True,
                context_loader=_make_ctx,
                generation=2,
                owner_marker=owner2,
            )
        )
        self.assertIsInstance(completed, RecoveryCompleted)
        self.assertEqual(len(seen_diffs), 2)
        self.assertTrue(all("src/a.py" not in d for d in seen_diffs))
        self.assertTrue(any("src/b.py" in d for d in seen_diffs))
        self.assertTrue(any("src/c.py" in d for d in seen_diffs))

    def test_multi_hop_deferred_pause_clears_zero_dispatch_hold_and_replays_chronologically(
        self,
    ) -> None:
        for case in (
            "complete",
            "ascending_ids",
            "later_replay_hold",
            "different_partition",
            "reversed_results",
            "different_head",
            "different_coverage",
        ):
            with self.subTest(case=case):
                self._exercise_multi_hop(case)

    def _exercise_multi_hop(self, case: str) -> None:
        from unittest import mock

        from review_sensei_github.v6_deferred_decision import (
            DeferredDecisionPassOutcome,
            build_deferred_origin_record,
            replay_prior_deferred_checkpoints,
            run_deferred_decision_pass,
        )
        from review_sensei_github.v6_recovery_engine import _CollectedLedger
        from review_sensei_github.v6_recovery_ledger import DurableHoldRecord

        from review_sensei.review_decision_receipt import with_legacy_completeness
        from tests.github.test_v6_decision_evidence_and_deferred_pass import (
            _decision_settings,
            _DummyReviewProvider,
            _make_origin_provenance,
            _make_sample_dp,
            _RecordingClefAdapter,
        )

        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            _hunk_ids,
            inventory,
            combined_diff,
        ) = _build_three_batch_fixture()
        first_id = 901 if case == "ascending_ids" else 999
        op1 = f"v6:{REPO_ID}:{PR_NUMBER}:remaining:{first_id}"
        op2 = f"v6:{REPO_ID}:{PR_NUMBER}:remaining:902"
        op10 = f"v6:{REPO_ID}:{PR_NUMBER}:remaining:100"
        # Neither ascending nor descending operation IDs determine chronology.
        self.assertEqual(op1 < op2, case == "ascending_ids")

        plan1, plan1_sha, _ = _make_batch_plan(
            operation_id=op1,
            head_sha=HEAD_A,
            inv_sha=inv_sha,
            policy_digest=policy_digest,
            config_digest=config_digest,
            batches=batches,
            max_provider_calls=4,
        )
        plan2, plan2_sha, _ = _make_batch_plan(
            operation_id=op2,
            head_sha=HEAD_A,
            inv_sha=inv_sha,
            policy_digest=policy_digest,
            config_digest=config_digest,
            batches=batches,
            max_provider_calls=4,
        )
        owner1 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=1,
            lease_epoch=1,
            operation_id=op1,
            pr_head_sha=HEAD_A,
        )
        owner2 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=2,
            lease_epoch=2,
            operation_id=op2,
            pr_head_sha=HEAD_A,
        )
        settings = _decision_settings()

        class _NoPrimaryRunSvc:
            decision_configuration = settings
            decision_provider = _RecordingClefAdapter(settings)
            provider = _DummyReviewProvider()

            def run(self, req: Any) -> Any:
                raise AssertionError("all batches should be adopted")

        def _make_ctx() -> V6FreshAnalysisContext:
            return V6FreshAnalysisContext(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                pr_title="Multi-hop deferred",
                base_sha=BASE_SHA,
                merge_base_sha=BASE_SHA,
                head_sha=HEAD_A,
                inventory_sha256=inv_sha,
                inventory=inventory,
                non_text_changes=(),
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                max_provider_calls=4,
                planned_batches=batches,
                all_expected_hunk_ids=tuple(
                    hid for b in batches for hid in b.primary_hunk_ids
                ),
                sub_hunks_by_parent={},
                combined_diff_sha256=canonical_sha256(combined_diff),
                provider_name="openai-compatible",
                model_name="gpt-4o-mini",
                service=_NoPrimaryRunSvc(),
                review_deadline_seconds=300,
            )

        outputs_op1 = tuple(
            BatchOutputRecord(
                record_id=f"batch-output:{op1}:{HEAD_A[:12]}:{inv_sha[:8]}:{b.batch_id}:1",
                operation_id=op1,
                batch_id=b.batch_id,
                plan_sha256=plan1_sha,
                hunk_ids_reviewed=b.primary_hunk_ids,
                findings=(),
                summary=f"Done {b.batch_id}",
                provider="openai-compatible",
                model="gpt-4o-mini",
                review_status="complete",
                attempt=1,
                provider_calls=1,
                decision_pass=_make_sample_dp(
                    (),
                    summary=f"Done {b.batch_id}",
                    status="complete",
                    calls=0,
                    input_bytes=0,
                    output_bytes=0,
                    output_reserved=0,
                    elapsed_ms=0,
                ),
            )
            for b in batches
        )

        def origin(op, plan_sha, output):
            part = build_deferred_origin_record(
                context=_make_ctx(),
                settings=settings,
                operation_id=op,
                plan_sha256=plan_sha,
                batch_id=output.batch_id,
                batch_result=ReviewResult(
                    output.summary,
                    (),
                    output.provider,
                    model=output.model,
                    review_status="complete",
                    decision_pass=output.decision_pass,
                    decision_origin_provenance=_make_origin_provenance(
                        (), deadline_ms=1_700_000_060_000
                    ),
                ),
                output_record=output,
            )
            assert part is not None
            return part

        # The first operation owns batch 0's origin. The next leaves its
        # markers in reverse batch order. Reads must still track the plan.
        part_op1 = origin(op1, plan1_sha, outputs_op1[0])
        part_op2 = origin(op2, plan2_sha, outputs_op1[1])
        part_op2_last = origin(op2, plan2_sha, outputs_op1[2])
        # Blocking #2: op2 paused in deferred with ZERO primary dispatches (adopted from op1).
        hold_op2 = DurableHoldRecord(
            record_id=f"hold:{op2}:2:2",
            slot_key=SLOT_REM,
            generation=2,
            lease_epoch=2,
            operation_id=op2,
            pr_head_sha=HEAD_A,
            reason_code="v6_deferred_decision_budget_exhausted",
            missing_evidence=(part_op2.record_id,),
            held_at="2026-10-09T00:00:05Z",
            resolved_by_record_id=None,
        )
        ledger = _CollectedLedger(
            owners=(owner1, owner2),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(hold_op2,),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=1,
            comment_ids_by_record_id={
                owner1.record_id: 1,
                plan1.record_id: 2,
                **{o.record_id: 3 + i for i, o in enumerate(outputs_op1)},
                part_op1.record_id: 10,
                owner2.record_id: 11,
                plan2.record_id: 12,
                part_op2_last.record_id: 13,
                part_op2.record_id: 14,
                hold_op2.record_id: 15,
            },
            owner_comment_ids_by_generation={1: 1, 2: 11},
            assessment_parts=(part_op1, part_op2_last, part_op2),
            batch_plans=(plan1, plan2),
            batch_outputs=outputs_op1,
        )
        self.assertTrue(
            ledger.prior_analysis_hold(
                hold_op2,
                slot_key=SLOT_REM,
                generation=2,
                head_sha=HEAD_A,
                operation_id=op10,
                fresh_pull_request_review=False,
                allow_same_head_review_remaining=True,
            )
        )
        # Missing primary BatchOutputRecord coverage still fails closed even for deferred holds.
        missing_batch = batches[1].batch_id
        incomplete_ledger = replace(
            ledger,
            batch_outputs=tuple(o for o in outputs_op1 if o.batch_id != missing_batch),
        )
        coverage = inspect_retained_batch_coverage(
            pr_head_sha=HEAD_A,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            inventory_sha256=inv_sha,
            planned_batches=batches,
            batch_plans=ledger.batch_plans,
            batch_outputs=incomplete_ledger.batch_outputs,
        )
        self.assertEqual(coverage.remaining_batch_ids, (missing_batch,))
        self.assertFalse(
            incomplete_ledger.prior_analysis_hold(
                hold_op2,
                slot_key=SLOT_REM,
                generation=2,
                head_sha=HEAD_A,
                operation_id=op10,
                fresh_pull_request_review=False,
                allow_same_head_review_remaining=True,
            )
        )

        # A checkpoint-only operation has no batch output of its own to bind
        # its partition. Its published plan must still match the current one.
        if case == "different_partition":
            plan2 = replace(plan2, batches=tuple(reversed(plan2.batches)))
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        for rec in (
            owner1,
            plan1,
            *outputs_op1,
            part_op1,
            owner2,
            plan2,
            part_op2_last,
            part_op2,
            hold_op2,
        ):
            pr.add_comment(format_v6_record_marker(rec), is_app=True)

        op3 = op10
        owner3 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=3,
            lease_epoch=3,
            operation_id=op3,
            pr_head_sha=HEAD_A,
        )

        engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(pr.handle_app),
            ),
            now_fn=lambda: 1_700_000_000.0,
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=64),
        )
        replayed_ops: list[str] = []

        def _observe_replay(**kwargs: Any) -> DeferredDecisionPassOutcome:
            op = kwargs["operation_id"]
            self.assertEqual(op, (op1, op2)[len(replayed_ops)])
            self.assertEqual(
                kwargs["existing_parts"],
                [part_op1] if op == op1 else [part_op2_last, part_op2],
            )
            self.assertEqual(
                kwargs["plan_sha256"], plan1_sha if op == op1 else plan2_sha
            )
            self.assertEqual(
                kwargs["outputs_by_id"], {o.batch_id: o for o in outputs_op1}
            )
            rows = kwargs["batch_results"]
            if op == op1:
                self.assertIsNone(rows[0].decision_origin_provenance)
            else:
                self.assertEqual(
                    rows[0].decision_origin_provenance, part_op1.part_payload
                )
            replayed_ops.append(op)
            if op == op2 and case == "later_replay_hold":
                return DeferredDecisionPassOutcome(
                    tuple(rows),
                    hold_blocker="v6_deferred_decision_checkpoint_unverified",
                    hold_missing_evidence=(part_op2.record_id,),
                )
            result = replay_prior_deferred_checkpoints(**kwargs)
            self.assertIsNone(result.hold_blocker)
            self.assertEqual(result.new_calls, 0)
            self.assertEqual(
                [r.summary for r in result.batch_results],
                [o.summary for o in outputs_op1],
            )
            if op == op2 and case == "reversed_results":
                return replace(
                    result, batch_results=tuple(reversed(result.batch_results))
                )
            if op == op2 and case == "different_coverage":
                from review_sensei.coverage import CoverageManifest, FileCoverage

                first, *rest = result.batch_results
                changed = replace(
                    first,
                    review_status="partial",
                    coverage_only_partial=True,
                    coverage=CoverageManifest(
                        files=(FileCoverage("logo.png", "unsupported", "binary"),),
                        enumerated_paths=("logo.png",),
                    ),
                )
                return replace(result, batch_results=(changed, *rest))
            if op == op2 and case == "different_head":
                first, *rest = result.batch_results
                stale = with_legacy_completeness(
                    first.decision_pass, head_sha=HEAD_B, primary_complete=True
                )
                self.assertEqual(stale["head_sha"], HEAD_B)
                return replace(
                    result, batch_results=(replace(first, decision_pass=stale), *rest)
                )
            return result

        def _finish(**kwargs: Any) -> DeferredDecisionPassOutcome:
            self.assertEqual(
                [r.decision_origin_provenance for r in kwargs["batch_results"]],
                [
                    part_op1.part_payload,
                    part_op2.part_payload,
                    part_op2_last.part_payload,
                ],
            )
            self.assertTrue(kwargs["reset_window_allowance"])
            return run_deferred_decision_pass(**kwargs)

        with (
            mock.patch(
                "review_sensei_github.v6_recovery_engine.replay_prior_deferred_checkpoints",
                side_effect=_observe_replay,
            ),
            mock.patch(
                "review_sensei_github.v6_recovery_engine.run_deferred_decision_pass",
                side_effect=_finish,
            ) as finish,
        ):
            completed = engine.recover_and_publish(
                _make_recovery_request(
                    operation_id=op3,
                    event=GitHubEventKind.ISSUE_COMMENT,
                    review_remaining=True,
                    context_loader=_make_ctx,
                    generation=3,
                    owner_marker=owner3,
                )
            )
        self.assertEqual(
            replayed_ops, [] if case == "different_partition" else [op1, op2]
        )
        if case in {"complete", "ascending_ids"}:
            self.assertIsInstance(completed, RecoveryCompleted)
            finish.assert_called_once()
        else:
            self.assertIsInstance(completed, RecoveryHold)
            self.assertEqual(
                completed.blocker, "v6_deferred_decision_checkpoint_unverified"
            )
            finish.assert_not_called()
            self.assertEqual(pr.reviews, [])

    def test_superseded_deferred_decision_ops_skipped_on_review_remaining_and_fail_closed_on_tamper(
        self,
    ) -> None:
        from unittest import mock

        from review_sensei_github.v6_deferred_decision import (
            build_deferred_origin_record,
            deferred_decision_prefix,
            run_deferred_decision_pass,
        )
        from review_sensei_github.v6_recovery_ledger import (
            ReassessmentPartRecord,
        )

        from tests.github.test_v6_decision_evidence_and_deferred_pass import (
            _decision_settings,
            _DummyReviewProvider,
            _make_origin_provenance,
            _make_sample_dp,
            _RecordingClefAdapter,
        )

        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            _hunk_ids,
            inventory,
            combined_diff,
        ) = _build_three_batch_fixture()
        settings = _decision_settings()

        class _NoPrimaryRunSvc:
            decision_configuration = settings
            decision_provider = _RecordingClefAdapter(settings)
            provider = _DummyReviewProvider()

            def run(self, req: Any) -> Any:
                raise AssertionError("all batches should be adopted")

        def _make_ctx(
            ctx_batches: tuple[V6PlannedBatch, ...],
        ) -> V6FreshAnalysisContext:
            return V6FreshAnalysisContext(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                pr_title="Superseded deferred cleanup",
                base_sha=BASE_SHA,
                merge_base_sha=BASE_SHA,
                head_sha=HEAD_A,
                inventory_sha256=inv_sha,
                inventory=inventory,
                non_text_changes=(),
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                max_provider_calls=4,
                planned_batches=ctx_batches,
                all_expected_hunk_ids=tuple(
                    hid for b in ctx_batches for hid in b.primary_hunk_ids
                ),
                sub_hunks_by_parent={},
                combined_diff_sha256=canonical_sha256(combined_diff),
                provider_name="openai-compatible",
                model_name="gpt-4o-mini",
                service=_NoPrimaryRunSvc(),
                review_deadline_seconds=300,
            )

        def _output_for(op: str, plan_sha: str, b: V6PlannedBatch) -> BatchOutputRecord:
            return BatchOutputRecord(
                record_id=f"batch-output:{op}:{HEAD_A[:12]}:{inv_sha[:8]}:{b.batch_id}:1",
                operation_id=op,
                batch_id=b.batch_id,
                plan_sha256=plan_sha,
                hunk_ids_reviewed=b.primary_hunk_ids,
                findings=(),
                summary=f"Done {b.batch_id}",
                provider="openai-compatible",
                model="gpt-4o-mini",
                review_status="complete",
                attempt=1,
                provider_calls=1,
                decision_pass=_make_sample_dp(
                    (),
                    summary=f"Done {b.batch_id}",
                    status="complete",
                    calls=0,
                    input_bytes=0,
                    output_bytes=0,
                    output_reserved=0,
                    elapsed_ms=0,
                ),
            )

        def _non_adopted_parts(
            op: str,
            plan_sha: str,
            ctx_batches: tuple[V6PlannedBatch, ...],
            out: BatchOutputRecord,
        ) -> list[ReassessmentPartRecord]:
            ctx = _make_ctx(ctx_batches)
            origin = build_deferred_origin_record(
                context=ctx,
                settings=settings,
                operation_id=op,
                plan_sha256=plan_sha,
                batch_id=out.batch_id,
                batch_result=ReviewResult(
                    out.summary,
                    (),
                    out.provider,
                    model=out.model,
                    review_status="complete",
                    decision_pass=out.decision_pass,
                    decision_origin_provenance=_make_origin_provenance(
                        (), deadline_ms=1_700_000_060_000
                    ),
                ),
                output_record=out,
            )
            assert origin is not None
            pref = deferred_decision_prefix(op)
            window = ReassessmentPartRecord(
                record_id=f"{pref}window:{out.batch_id}",
                operation_id=op,
                pr_head_sha=HEAD_A,
                binding=canonical_sha256({"w": out.record_id}),
                part_payload={
                    "kind": "window",
                    "originating_batch_id": out.batch_id,
                    "originating_output_record_id": out.record_id,
                    "originating_output_sha256": canonical_sha256(record_to_dict(out)),
                },
            )
            intent = ReassessmentPartRecord(
                record_id=f"{pref}intent:{out.batch_id}:001:deadbeef0001",
                operation_id=op,
                pr_head_sha=HEAD_A,
                binding=canonical_sha256({"i": out.record_id}),
                part_payload={
                    "kind": "intent",
                    "originating_batch_id": out.batch_id,
                    "originating_output_record_id": out.record_id,
                    "originating_output_sha256": canonical_sha256(record_to_dict(out)),
                },
            )
            outcome = ReassessmentPartRecord(
                record_id=f"{pref}outcome:{out.batch_id}:001:deadbeef0001",
                operation_id=op,
                pr_head_sha=HEAD_A,
                binding=canonical_sha256({"i": out.record_id}),
                part_payload={
                    "kind": "outcome",
                    "intent_record_id": intent.record_id,
                    "originating_batch_id": out.batch_id,
                    "actual_charge": {"calls": 1},
                },
            )
            return [origin, window, intent, outcome]

        shifted_batches = tuple(
            replace(b, prompt_bytes=b.prompt_bytes + 64) for b in batches
        )
        for case in (
            "different_plan_content_sha",
            "same_plan_content_overwritten",
            "tamper_unknown_kind",
            "tamper_missing_originating_output_id",
            "tamper_orphan_outcome",
            "tamper_unknown_output_id",
        ):
            with self.subTest(case=case):
                op_old = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:101"
                op_cur = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:102"
                op_rem = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:103"

                old_batches = (
                    shifted_batches if case == "different_plan_content_sha" else batches
                )
                plan_old, plan_old_sha, _ = _make_batch_plan(
                    operation_id=op_old,
                    head_sha=HEAD_A,
                    inv_sha=inv_sha,
                    policy_digest=policy_digest,
                    config_digest=config_digest,
                    batches=old_batches,
                    max_provider_calls=4,
                    exclude_prior_findings=False,
                )
                plan_cur, plan_cur_sha, _ = _make_batch_plan(
                    operation_id=op_cur,
                    head_sha=HEAD_A,
                    inv_sha=inv_sha,
                    policy_digest=policy_digest,
                    config_digest=config_digest,
                    batches=batches,
                    max_provider_calls=4,
                    exclude_prior_findings=False,
                )
                owner_old = _make_owner_record(
                    slot_key=SLOT_REM,
                    generation=1,
                    lease_epoch=1,
                    operation_id=op_old,
                    pr_head_sha=HEAD_A,
                )
                owner_cur = _make_owner_record(
                    slot_key=SLOT_REM,
                    generation=2,
                    lease_epoch=2,
                    operation_id=op_cur,
                    pr_head_sha=HEAD_A,
                )
                owner_rem = _make_owner_record(
                    slot_key=SLOT_REM,
                    generation=3,
                    lease_epoch=3,
                    operation_id=op_rem,
                    pr_head_sha=HEAD_A,
                )

                old_out0 = _output_for(op_old, plan_old_sha, old_batches[0])
                cur_outputs = tuple(
                    _output_for(op_cur, plan_cur_sha, b) for b in batches
                )
                old_parts = _non_adopted_parts(
                    op_old, plan_old_sha, old_batches, old_out0
                )
                if case == "tamper_unknown_kind":
                    old_parts[0] = replace(
                        old_parts[0],
                        part_payload={**old_parts[0].part_payload, "kind": "bogus"},
                    )
                elif case == "tamper_missing_originating_output_id":
                    bad_payload = dict(old_parts[0].part_payload)
                    bad_payload.pop("originating_output_record_id", None)
                    old_parts[0] = replace(old_parts[0], part_payload=bad_payload)
                elif case == "tamper_orphan_outcome":
                    old_parts[3] = replace(
                        old_parts[3],
                        part_payload={
                            **old_parts[3].part_payload,
                            "intent_record_id": f"{deferred_decision_prefix(op_old)}intent:{batches[0].batch_id}:999:missing",
                        },
                    )
                elif case == "tamper_unknown_output_id":
                    old_parts[1] = replace(
                        old_parts[1],
                        part_payload={
                            **old_parts[1].part_payload,
                            "originating_output_record_id": f"batch-output:{op_old}:{HEAD_B[:12]}:{inv_sha[:8]}:{batches[0].batch_id}:1",
                        },
                    )

                pr = _SimulatedPRSurface(head_sha=HEAD_A)
                for rec in (
                    owner_old,
                    plan_old,
                    old_out0,
                    *old_parts,
                    owner_cur,
                    plan_cur,
                    *cur_outputs,
                ):
                    pr.add_comment(format_v6_record_marker(rec), is_app=True)

                engine = V6RecoveryEngine(
                    DualCredentialGitHubClient(
                        workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                        broker_app_transport=_ScriptedTransport(pr.handle_app),
                    ),
                    now_fn=lambda: 1_700_000_000.0,
                    sleeper=lambda _s: None,
                    broker_fence_verifier=_fence_verifier,
                    mutation_bound=MutationSanityBound(max_writes=64),
                )

                with mock.patch(
                    "review_sensei_github.v6_recovery_engine.run_deferred_decision_pass",
                    side_effect=run_deferred_decision_pass,
                ) as finish:
                    result = engine.recover_and_publish(
                        _make_recovery_request(
                            operation_id=op_rem,
                            event=GitHubEventKind.ISSUE_COMMENT,
                            review_remaining=True,
                            context_loader=lambda: _make_ctx(batches),
                            generation=3,
                            owner_marker=owner_rem,
                        )
                    )

                if case in {
                    "different_plan_content_sha",
                    "same_plan_content_overwritten",
                }:
                    self.assertIsInstance(result, RecoveryCompleted)
                    finish.assert_called_once()
                else:
                    self.assertIsInstance(result, RecoveryHold)
                    self.assertEqual(
                        result.blocker, "v6_deferred_decision_checkpoint_unverified"
                    )
                    finish.assert_not_called()
                    self.assertEqual(pr.reviews, [])

    def test_prior_analysis_hold_clears_verified_deferred_checkpoint_unverified(
        self,
    ) -> None:
        from review_sensei_github.v6_deferred_decision import (
            build_deferred_origin_record,
        )
        from review_sensei_github.v6_recovery_engine import _CollectedLedger
        from review_sensei_github.v6_recovery_ledger import DurableHoldRecord

        from tests.github.test_v6_decision_evidence_and_deferred_pass import (
            _decision_settings,
            _DummyReviewProvider,
            _make_origin_provenance,
            _make_sample_dp,
            _RecordingClefAdapter,
        )

        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            _hunk_ids,
            inventory,
            combined_diff,
        ) = _build_three_batch_fixture()
        settings = _decision_settings()
        shifted_batches = tuple(
            replace(b, prompt_bytes=b.prompt_bytes + 64) for b in batches
        )

        class _Svc:
            decision_configuration = settings
            decision_provider = _RecordingClefAdapter(settings)
            provider = _DummyReviewProvider()

        def _ctx(ctx_batches: tuple[V6PlannedBatch, ...]) -> V6FreshAnalysisContext:
            return V6FreshAnalysisContext(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                pr_title="Hold clear contract",
                base_sha=BASE_SHA,
                merge_base_sha=BASE_SHA,
                head_sha=HEAD_A,
                inventory_sha256=inv_sha,
                inventory=inventory,
                non_text_changes=(),
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                max_provider_calls=4,
                planned_batches=ctx_batches,
                all_expected_hunk_ids=tuple(
                    hid for b in ctx_batches for hid in b.primary_hunk_ids
                ),
                sub_hunks_by_parent={},
                combined_diff_sha256=canonical_sha256(combined_diff),
                provider_name="openai-compatible",
                model_name="gpt-4o-mini",
                service=_Svc(),
            )

        op_old = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:201"
        op_held = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:202"
        op_next = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:203"

        plan_old, plan_old_sha, _ = _make_batch_plan(
            operation_id=op_old,
            head_sha=HEAD_A,
            inv_sha=inv_sha,
            policy_digest=policy_digest,
            config_digest=config_digest,
            batches=shifted_batches,
            max_provider_calls=4,
        )
        plan_held, plan_held_sha, _ = _make_batch_plan(
            operation_id=op_held,
            head_sha=HEAD_A,
            inv_sha=inv_sha,
            policy_digest=policy_digest,
            config_digest=config_digest,
            batches=batches,
            max_provider_calls=4,
        )
        owner_old = _make_owner_record(
            slot_key=SLOT_REM,
            generation=1,
            lease_epoch=1,
            operation_id=op_old,
            pr_head_sha=HEAD_A,
        )
        owner_held = _make_owner_record(
            slot_key=SLOT_REM,
            generation=2,
            lease_epoch=2,
            operation_id=op_held,
            pr_head_sha=HEAD_A,
        )

        def _make_out(op: str, p_sha: str, b: V6PlannedBatch) -> BatchOutputRecord:
            return BatchOutputRecord(
                record_id=f"batch-output:{op}:{HEAD_A[:12]}:{inv_sha[:8]}:{b.batch_id}:1",
                operation_id=op,
                batch_id=b.batch_id,
                plan_sha256=p_sha,
                hunk_ids_reviewed=b.primary_hunk_ids,
                findings=(),
                summary=f"Done {b.batch_id}",
                provider="openai-compatible",
                model="gpt-4o-mini",
                review_status="complete",
                attempt=1,
                provider_calls=1,
                decision_pass=_make_sample_dp(
                    (),
                    summary=f"Done {b.batch_id}",
                    status="complete",
                    calls=0,
                    input_bytes=0,
                    output_bytes=0,
                    output_reserved=0,
                    elapsed_ms=0,
                ),
            )

        out_old0 = _make_out(op_old, plan_old_sha, shifted_batches[0])
        part_old = build_deferred_origin_record(
            context=_ctx(shifted_batches),
            settings=settings,
            operation_id=op_old,
            plan_sha256=plan_old_sha,
            batch_id=out_old0.batch_id,
            batch_result=ReviewResult(
                out_old0.summary,
                (),
                out_old0.provider,
                model=out_old0.model,
                review_status="complete",
                decision_pass=out_old0.decision_pass,
                decision_origin_provenance=_make_origin_provenance(
                    (), deadline_ms=1_700_000_060_000
                ),
            ),
            output_record=out_old0,
        )
        assert part_old is not None

        held_outputs = tuple(_make_out(op_held, plan_held_sha, b) for b in batches)
        dispatches = tuple(
            BatchDispatchRecord(
                record_id=f"batch-dispatch:{op_held}:{HEAD_A[:12]}:{inv_sha[:8]}:{b.batch_id}:1",
                operation_id=op_held,
                generation=2,
                batch_id=b.batch_id,
                attempt=1,
                plan_sha256=plan_held_sha,
                prompt_sha256=canonical_sha256(b.to_plan_dict()),
            )
            for b in batches
        )
        hold_superseded = DurableHoldRecord(
            record_id=f"hold:{op_held}:2:2",
            slot_key=SLOT_REM,
            generation=2,
            lease_epoch=2,
            operation_id=op_held,
            pr_head_sha=HEAD_A,
            reason_code="v6_deferred_decision_checkpoint_unverified",
            missing_evidence=(f"batch_plan:{op_old}:{HEAD_A[:12]}",),
            held_at="2026-10-09T00:00:05Z",
            resolved_by_record_id=None,
        )

        ledger = _CollectedLedger(
            owners=(owner_old, owner_held),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(hold_superseded,),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=1,
            comment_ids_by_record_id={
                owner_old.record_id: 1,
                plan_old.record_id: 2,
                out_old0.record_id: 3,
                part_old.record_id: 4,
                owner_held.record_id: 5,
                plan_held.record_id: 6,
                **{d.record_id: 7 + i for i, d in enumerate(dispatches)},
                **{o.record_id: 10 + i for i, o in enumerate(held_outputs)},
                hold_superseded.record_id: 20,
            },
            owner_comment_ids_by_generation={1: 1, 2: 5},
            assessment_parts=(part_old,),
            batch_plans=(plan_old, plan_held),
            batch_dispatches=dispatches,
            batch_outputs=(out_old0, *held_outputs),
        )

        # Clears under review_remaining=True for verified superseded-plan hold.
        self.assertTrue(
            ledger.prior_analysis_hold(
                hold_superseded,
                slot_key=SLOT_REM,
                generation=2,
                head_sha=HEAD_A,
                operation_id=op_next,
                fresh_pull_request_review=False,
                allow_same_head_review_remaining=True,
            )
        )
        # Refuses under review_remaining=True if op_old had the SAME plan content SHA.
        same_plan_old, same_plan_old_sha, _ = _make_batch_plan(
            operation_id=op_old,
            head_sha=HEAD_A,
            inv_sha=inv_sha,
            policy_digest=policy_digest,
            config_digest=config_digest,
            batches=batches,
            max_provider_calls=4,
        )
        self.assertFalse(
            replace(ledger, batch_plans=(same_plan_old, plan_held)).prior_analysis_hold(
                hold_superseded,
                slot_key=SLOT_REM,
                generation=2,
                head_sha=HEAD_A,
                operation_id=op_next,
                fresh_pull_request_review=False,
                allow_same_head_review_remaining=True,
            )
        )
        # Refuses under review_remaining=True when active-window deferred checkpoint failed.
        hold_active_corrupt = replace(
            hold_superseded,
            missing_evidence=(
                f"deferred-decision:{op_held}:origin:{batches[0].batch_id}",
            ),
        )
        self.assertFalse(
            ledger.prior_analysis_hold(
                hold_active_corrupt,
                slot_key=SLOT_REM,
                generation=2,
                head_sha=HEAD_A,
                operation_id=op_next,
                fresh_pull_request_review=False,
                allow_same_head_review_remaining=True,
            )
        )
        # Refuses under review_remaining=True if deferred call accounting is unconfirmed.
        from review_sensei_github.v6_recovery_ledger import ReassessmentPartRecord

        unconfirmed_intent = ReassessmentPartRecord(
            record_id=f"deferred-decision:{op_held}:intent:{batches[0].batch_id}:001:abc123",
            operation_id=op_held,
            pr_head_sha=HEAD_A,
            binding=canonical_sha256({"b": 1}),
            part_payload={
                "kind": "intent",
                "originating_batch_id": batches[0].batch_id,
                "request_seq": 1,
                "request_digest": canonical_sha256({"req": 1}),
            },
        )
        self.assertFalse(
            replace(
                ledger, assessment_parts=(part_old, unconfirmed_intent)
            ).prior_analysis_hold(
                hold_superseded,
                slot_key=SLOT_REM,
                generation=2,
                head_sha=HEAD_A,
                operation_id=op_next,
                fresh_pull_request_review=False,
                allow_same_head_review_remaining=True,
            )
        )
        # Refuses under review_remaining=True if primary coverage is incomplete.
        self.assertFalse(
            replace(
                ledger,
                batch_dispatches=dispatches[:2],
                batch_outputs=(out_old0, *held_outputs[:2]),
            ).prior_analysis_hold(
                hold_superseded,
                slot_key=SLOT_REM,
                generation=2,
                head_sha=HEAD_A,
                operation_id=op_next,
                fresh_pull_request_review=False,
                allow_same_head_review_remaining=True,
            )
        )
        # Clears under allow_same_head_rescan=True and moved-head fresh review,
        # including multi-item missing_evidence.
        multi_evidence_hold = replace(
            hold_superseded,
            missing_evidence=(
                f"deferred-decision:{op_held}:origin:{batches[0].batch_id}",
                f"deferred-decision:{op_held}:window:{batches[0].batch_id}",
            ),
        )
        self.assertTrue(
            ledger.prior_analysis_hold(
                multi_evidence_hold,
                slot_key=SLOT_REM,
                generation=2,
                head_sha=HEAD_A,
                operation_id=op_next,
                fresh_pull_request_review=False,
                allow_same_head_rescan=True,
            )
        )
        self.assertTrue(
            ledger.prior_analysis_hold(
                multi_evidence_hold,
                slot_key=SLOT_REM,
                generation=2,
                head_sha=HEAD_B,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_B[:12]}:pr_review_publish",
                fresh_pull_request_review=True,
            )
        )

    def test_published_partial_decision_incomplete_allows_review_remaining(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_ledger import UnresolvedResultRecord

        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            _hunk_ids,
            _inventory,
            _combined_diff,
        ) = _build_three_batch_fixture()
        op1 = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:500"
        plan1, plan1_sha, in_dig = _make_batch_plan(
            operation_id=op1,
            head_sha=HEAD_A,
            batches=batches,
            policy_digest=policy_digest,
            config_digest=config_digest,
            inv_sha=inv_sha,
        )
        out0 = BatchOutputRecord(
            record_id=f"batch-output:{op1}:{HEAD_A[:12]}:{in_dig}:{batches[0].batch_id}:1",
            operation_id=op1,
            batch_id=batches[0].batch_id,
            plan_sha256=plan1_sha,
            hunk_ids_reviewed=batches[0].primary_hunk_ids,
            findings=(),
            summary="Batch 0",
            provider="cloud-ollama",
            model="test-model",
            review_status="partial",
            decision_pass={
                "schema_version": "1.2",
                "policy_digest": policy_digest,
                "input_sha256": "b" * 64,
                "inventory_sha256": inv_sha,
                "head_sha": HEAD_A,
                "primary_complete": True,
                "candidate_inventory_changed": False,
                "partial_reasons": ["verification_unavailable"],
                "unprocessed_reasons": {},
                "status": "incomplete",
                "provider": "cloud-ollama",
                "model": "clef",
                "models": [],
                "candidates": [
                    {
                        "candidate_id": "c0000",
                        "fingerprint": "fp-0000",
                        "action": "human_review",
                        "status": "assessed",
                        "assessments": {
                            "kind": "behavioral_defect",
                            "evidence": "supported",
                            "next": "verify_further",
                            "duplicate": "different_concern",
                        },
                        "suspected_duplicate": False,
                        "verification": "unavailable",
                    }
                ],
                "calls": 1,
                "input_bytes": 1024,
                "output_bytes": 256,
                "output_reserved": 0,
                "elapsed_ms": 10,
                "verification_called": True,
            },
        )
        out1 = BatchOutputRecord(
            record_id=f"batch-output:{op1}:{HEAD_A[:12]}:{in_dig}:{batches[1].batch_id}:1",
            operation_id=op1,
            batch_id=batches[1].batch_id,
            plan_sha256=plan1_sha,
            hunk_ids_reviewed=batches[1].primary_hunk_ids,
            findings=(),
            summary="Batch 1",
            provider="cloud-ollama",
            model="test-model",
            review_status="complete",
        )
        out2 = BatchOutputRecord(
            record_id=f"batch-output:{op1}:{HEAD_A[:12]}:{in_dig}:{batches[2].batch_id}:1",
            operation_id=op1,
            batch_id=batches[2].batch_id,
            plan_sha256=plan1_sha,
            hunk_ids_reviewed=batches[2].primary_hunk_ids,
            findings=(),
            summary="Batch 2",
            provider="cloud-ollama",
            model="test-model",
            review_status="complete",
        )
        partial_payload = (
            {
                "review_status": "partial",
                "decision_pass": {
                    "schema_version": "1.2",
                    "status": "incomplete",
                    "primary_complete": True,
                    "candidates": [
                        {"status": "assessed", "verification": "unavailable"},
                    ],
                },
            },
        )
        partial_sha = canonical_sha256(partial_payload)
        res_partial = UnresolvedResultRecord(
            record_id=f"result:{op1}:1",
            operation_id=op1,
            pr_head_sha=HEAD_A,
            payload_sha256=partial_sha,
            findings_payload=partial_payload,
            required_evidence_digests=(),
        )
        receipt = CompletionReceiptRecord(
            record_id=f"receipt:{op1}:1",
            operation_id=op1,
            writer_epoch=1,
            github_effect_id=888,
            payload_sha256=partial_sha,
            completed_at="2026-12-15T12:00:00Z",
        )
        summary = inspect_retained_batch_coverage(
            pr_head_sha=HEAD_A,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            inventory_sha256=inv_sha,
            primary_coverage_only=True,
            batch_plans=(plan1,),
            batch_outputs=(out0, out1, out2),
            completion_receipts=(receipt,),
            unresolved_results=(res_partial,),
        )
        self.assertTrue(summary.has_retained_coverage)
        self.assertFalse(summary.already_complete)
        self.assertEqual(
            summary.completed_batch_ids,
            ("batch-000", "batch-001", "batch-002"),
        )
        self.assertEqual(summary.remaining_batch_ids, ())
        req_summary = require_retained_coverage(
            pr_head_sha=HEAD_A,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            inventory_sha256=inv_sha,
            batch_plans=(plan1,),
            batch_outputs=(out0, out1, out2),
            completion_receipts=(receipt,),
            unresolved_results=(res_partial,),
        )
        self.assertFalse(req_summary.already_complete)

        # Human-review-only partial result has no resumable decision work -> stays already_complete.
        human_payload = (
            {
                "review_status": "partial",
                "decision_pass": {
                    "schema_version": "1.2",
                    "status": "incomplete",
                    "primary_complete": True,
                    "candidates": [
                        {"status": "assessed", "verification": "insufficient_evidence"},
                    ],
                },
            },
        )
        human_sha = canonical_sha256(human_payload)
        res_human = UnresolvedResultRecord(
            record_id=f"result:{op1}:2",
            operation_id=op1,
            pr_head_sha=HEAD_A,
            payload_sha256=human_sha,
            findings_payload=human_payload,
            required_evidence_digests=(),
        )
        human_receipt = replace(receipt, payload_sha256=human_sha)
        human_summary = inspect_retained_batch_coverage(
            pr_head_sha=HEAD_A,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            inventory_sha256=inv_sha,
            batch_plans=(plan1,),
            batch_outputs=(out0, out1, out2),
            completion_receipts=(human_receipt,),
            unresolved_results=(res_human,),
        )
        self.assertTrue(human_summary.already_complete)

    def test_engine_review_remaining_adopts_partitioned_partial_result_manifest(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_ledger import (
            ResultManifestRecord,
            ResultPartRecord,
            UnresolvedResultRecord,
            extract_v6_record_markers,
            format_v6_record_comment,
        )

        from review_sensei.review_decision_receipt import with_legacy_completeness

        (
            policy_digest,
            config_digest,
            inv_sha,
            batches,
            hunk_ids,
            inventory,
            combined_diff,
        ) = _build_three_batch_fixture()
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        # Force the published envelope > 64 KiB using 24 bounded FILE findings so Run 1
        # persists a partitioned ResultManifestRecord + ResultPartRecords (with
        # unresolved_results=()).
        detail_pad = "detail " * 450
        phase = [1]

        class _PartitionedPartialThenRemainingSvc:
            def run(self, req: Any, budget: Any = None, **_: Any) -> ReviewRun:
                if phase[0] != 1:
                    raise AssertionError("all 3 primary batches must be adopted")
                from review_sensei.human_assessment import finding_instance_fingerprint

                if "src/a.py" in req.diff:
                    comments_a = tuple(
                        ReviewComment(
                            path="src/a.py",
                            line=None,
                            side="FILE",
                            body=f"Batch 0 finding {idx}: {detail_pad}",
                            blocking=True,
                        )
                        for idx in range(24)
                    )
                    dp_partial = with_legacy_completeness(
                        {
                            "schema_version": "1.0",
                            "policy_digest": policy_digest,
                            "input_sha256": "b" * 64,
                            "inventory_sha256": inv_sha,
                            "status": "incomplete",
                            "provider": "openai-compatible",
                            "model": "gpt-4o-mini",
                            "models": [],
                            "candidates": [
                                {
                                    "candidate_id": f"c{idx:04d}",
                                    "fingerprint": finding_instance_fingerprint(cm),
                                    "action": "human_review",
                                    "status": "assessed",
                                    "assessments": {
                                        "kind": "behavioral_defect",
                                        "evidence": "supported",
                                        "next": "verify_further",
                                        "duplicate": "different_concern",
                                    },
                                    "suspected_duplicate": False,
                                    "verification": "unavailable",
                                }
                                for idx, cm in enumerate(comments_a)
                            ],
                            "calls": 1,
                            "input_bytes": 512,
                            "output_bytes": 128,
                            "output_reserved": 0,
                            "elapsed_ms": 5,
                            "verification_called": True,
                        },
                        head_sha=HEAD_A,
                        claims=[finding_instance_fingerprint(cm) for cm in comments_a],
                        primary_complete=True,
                    )
                    return ReviewRun(
                        RunOutcome(status="reviewed", provider_calls=1),
                        ReviewResult(
                            summary="Batch 0 unavailable",
                            comments=comments_a,
                            provider="openai-compatible",
                            model="gpt-4o-mini",
                            review_status="partial",
                            decision_pass=dp_partial,
                        ),
                    )
                dp_clean = with_legacy_completeness(
                    {
                        "schema_version": "1.0",
                        "policy_digest": policy_digest,
                        "input_sha256": "b" * 64,
                        "inventory_sha256": inv_sha,
                        "status": "complete",
                        "provider": "openai-compatible",
                        "model": "gpt-4o-mini",
                        "models": [],
                        "candidates": [],
                        "calls": 1,
                        "input_bytes": 256,
                        "output_bytes": 64,
                        "output_reserved": 0,
                        "elapsed_ms": 2,
                        "verification_called": False,
                    },
                    head_sha=HEAD_A,
                    claims=(),
                    primary_complete=True,
                )
                return ReviewRun(
                    RunOutcome(status="reviewed", provider_calls=1),
                    ReviewResult(
                        summary="Clean batch",
                        comments=(),
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                        review_status="complete",
                        decision_pass=dp_clean,
                    ),
                )

        def _make_ctx() -> V6FreshAnalysisContext:
            return V6FreshAnalysisContext(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                pr_title="Partitioned partial review_remaining PR",
                base_sha=BASE_SHA,
                merge_base_sha=BASE_SHA,
                head_sha=HEAD_A,
                inventory_sha256=inv_sha,
                inventory=inventory,
                non_text_changes=(),
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                max_provider_calls=8,
                planned_batches=batches,
                all_expected_hunk_ids=hunk_ids,
                sub_hunks_by_parent={},
                combined_diff_sha256=canonical_sha256(combined_diff),
                provider_name="openai-compatible",
                model_name="gpt-4o-mini",
                service=_PartitionedPartialThenRemainingSvc(),
                review_deadline_seconds=300,
            )

        engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(pr.handle_app),
            ),
            now_fn=lambda: 1_700_000_000.0,
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=64),
        )
        op1 = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:901"
        owner1 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=1,
            lease_epoch=1,
            operation_id=op1,
            pr_head_sha=HEAD_A,
        )
        res1 = engine.recover_and_publish(
            _make_recovery_request(
                operation_id=op1,
                event=GitHubEventKind.ISSUE_COMMENT,
                review_remaining=False,
                context_loader=_make_ctx,
                generation=1,
                owner_marker=owner1,
            )
        )
        self.assertIsInstance(res1, RecoveryCompleted)
        all_recs = [
            rec
            for c in pr.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
        ]
        self.assertEqual(
            [r for r in all_recs if isinstance(r, UnresolvedResultRecord)], []
        )
        self.assertEqual(
            len([r for r in all_recs if isinstance(r, ResultManifestRecord)]), 1
        )
        self.assertGreaterEqual(
            len([r for r in all_recs if isinstance(r, ResultPartRecord)]), 1
        )

        # Clone PR state right after op1 before op2 publishes, then construct two
        # corruption cases across all copies of op1's first part_record_id:
        # (a) dropped part and (b) parseable-but-corrupt part payload (valid marker
        # digest, mismatched part_sha256). Both must fail closed.
        corrupted_pr = _SimulatedPRSurface(head_sha=HEAD_A)
        tampered_part_pr = _SimulatedPRSurface(head_sha=HEAD_A)
        manifest_op1 = next(
            r
            for r in all_recs
            if isinstance(r, ResultManifestRecord) and r.operation_id == op1
        )
        target_part_id = manifest_op1.part_record_ids[0]
        dropped_count = 0
        tampered_count = 0
        for c in pr.comments:
            recs = extract_v6_record_markers(c["body"], strict=True)
            part_rec = next(
                (
                    r
                    for r in recs
                    if isinstance(r, ResultPartRecord)
                    and r.operation_id == op1
                    and r.record_id == target_part_id
                ),
                None,
            )
            if part_rec is not None:
                dropped_count += 1
                tampered_count += 1
                bad_part = replace(part_rec, part_payload={"chunk": "truncated"})
                tampered_part_pr.comments.append(
                    {
                        **dict(c),
                        "body": f"{format_v6_record_comment(bad_part)}\n\ntampered",
                    }
                )
            else:
                corrupted_pr.comments.append(dict(c))
                tampered_part_pr.comments.append(dict(c))
        self.assertGreaterEqual(dropped_count, 1)
        self.assertEqual(dropped_count, tampered_count)

        # Run 2 with review_remaining=True must reconstruct the partitioned manifest
        # and proceed (0 model calls since all 3 primary batches are adopted), not
        # fail closed with v6_remaining_requires_retained_coverage.
        phase[0] = 2
        op2 = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:902"
        owner2 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=2,
            lease_epoch=2,
            operation_id=op2,
            pr_head_sha=HEAD_A,
        )
        res2 = engine.recover_and_publish(
            _make_recovery_request(
                operation_id=op2,
                event=GitHubEventKind.ISSUE_COMMENT,
                review_remaining=True,
                context_loader=_make_ctx,
                generation=2,
                owner_marker=owner2,
            )
        )
        self.assertIsInstance(res2, RecoveryCompleted)
        self.assertEqual(res2.model_calls_started, 0)

        corrupted_engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(corrupted_pr.handle_wf),
                broker_app_transport=_ScriptedTransport(corrupted_pr.handle_app),
            ),
            now_fn=lambda: 1_700_000_000.0,
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=64),
        )
        op3 = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:903"
        owner3 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=2,
            lease_epoch=2,
            operation_id=op3,
            pr_head_sha=HEAD_A,
        )
        res3 = corrupted_engine.recover_and_publish(
            _make_recovery_request(
                operation_id=op3,
                event=GitHubEventKind.ISSUE_COMMENT,
                review_remaining=True,
                context_loader=_make_ctx,
                generation=2,
                owner_marker=owner3,
            )
        )
        self.assertIsInstance(res3, RecoveryHold)
        assert isinstance(res3, RecoveryHold)
        self.assertEqual(res3.blocker, "corrupted_pr_unresolved_result_digest")
        self.assertEqual(res3.missing_evidence, (manifest_op1.record_id,))
        self.assertEqual(res3.model_calls_started, 0)

        tampered_engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(tampered_part_pr.handle_wf),
                broker_app_transport=_ScriptedTransport(tampered_part_pr.handle_app),
            ),
            now_fn=lambda: 1_700_000_000.0,
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=64),
        )
        op4 = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:904"
        owner4 = _make_owner_record(
            slot_key=SLOT_REM,
            generation=2,
            lease_epoch=2,
            operation_id=op4,
            pr_head_sha=HEAD_A,
        )
        res4 = tampered_engine.recover_and_publish(
            _make_recovery_request(
                operation_id=op4,
                event=GitHubEventKind.ISSUE_COMMENT,
                review_remaining=True,
                context_loader=_make_ctx,
                generation=2,
                owner_marker=owner4,
            )
        )
        self.assertIsInstance(res4, RecoveryHold)
        assert isinstance(res4, RecoveryHold)
        self.assertEqual(res4.blocker, "corrupted_pr_unresolved_result_digest")
        self.assertEqual(res4.missing_evidence, (manifest_op1.record_id,))
        self.assertEqual(res4.model_calls_started, 0)
