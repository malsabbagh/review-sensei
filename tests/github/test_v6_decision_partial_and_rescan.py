"""Regression tests for decision-only partial batches and same-head rescan recovery."""

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from typing import Any
from unittest.mock import patch
from urllib.parse import urlsplit

from review_sensei_github.v6_coordinator_client import (
    V6CoordinatorClient,
    build_v6_slot_key,
)
from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6FreshAnalysisError,
    V6PlannedBatch,
    analyze_v6_context,
    batch_has_complete_analysis_coverage,
    compute_trusted_policy_and_config_digests,
    is_decision_only_partial_result,
    serialize_v6_finding,
)
from review_sensei_github.v6_pilot_runner import V6PilotRunConfig, V6PilotRunner
from review_sensei_github.v6_post_delivery import (
    _reconstruct_review_envelope_details,
)
from review_sensei_github.v6_recovery_engine import (
    MutationSanityBound,
    RecoveryCompleted,
    RecoveryRequest,
    V6RecoveryEngine,
    _evidence_binding_for_request,
    _partition_storage_id,
    _request_input_digest,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    DurableHoldRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    V6LedgerIntegrityError,
    WriterOwnershipProof,
    _record_from_mapping,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
    record_to_dict,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient
from review_sensei_github.v6_workflow_event import WorkflowOperation

from review_sensei.bounded_evidence import evidence_manifest, partition_evidence
from review_sensei.configuration import default_configuration
from review_sensei.coverage import (
    CoverageManifest,
    FileCoverage,
    HunkCoverage,
)
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_provider import digest as decision_digest
from review_sensei.errors import ReviewInputError
from review_sensei.models import (
    ProviderResponse,
    ReviewComment,
    ReviewRequest,
    ReviewResult,
)
from review_sensei.outcomes import RunOutcome
from review_sensei.providers.base import ReviewProvider
from review_sensei.review_decision_contract import (
    ReviewDecisionAnswer,
    ReviewDecisionProvider,
    ReviewDecisionRequest,
    ReviewDecisionResponse,
)
from review_sensei.service import ReviewRun, ReviewService
from review_sensei.stages import Stage
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    BOT_LOGIN,
    BOT_USER_ID,
    HEAD_A,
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


def _sample_decision_pass(
    *,
    comments: tuple[ReviewComment, ...],
    summary: str = "Summary",
    status: str = "incomplete",
    action: str = "human_review",
    calls: int = 1,
) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "policy_digest": "a" * 64,
        "input_sha256": decision_digest(
            {"summary": summary, "comments": [c.to_dict() for c in comments]}
        ),
        "inventory_sha256": decision_digest([c.to_dict() for c in comments]),
        "status": status,
        "provider": "cloud-ollama",
        "model": "clef",
        "models": [
            {
                "provider": "cloud-ollama",
                "requested_model": "clef",
                "actual_model": "clef",
                "actual_provider": None,
                "input_tokens": None,
                "output_tokens": None,
            }
        ],
        "candidates": [
            {
                "candidate_id": f"c{idx:04d}",
                "fingerprint": "b" * 64,
                "action": action,
                "status": "assessed",
                "assessments": {
                    "kind": (
                        "optional_improvement"
                        if action == "optional_suggestion"
                        else "behavioral_defect"
                    ),
                    "evidence": "supported",
                    "duplicate": "different_concern",
                    "next": ("continue" if action == "optional_suggestion" else action),
                },
                "suspected_duplicate": False,
                "verification": "not_requested",
            }
            for idx, _c in enumerate(comments)
        ],
        "calls": calls,
        "input_bytes": 128,
        "output_bytes": 64,
        "output_reserved": 0,
        "elapsed_ms": 10,
        "verification_called": False,
    }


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


def _build_prior_hold_pr(
    *,
    operation_id: str = "op-gen1",
    owner_operation_id: str | None = None,
    batch_ids: tuple[str, ...] = ("batch-000-de3a16b316e9",),
    target_batch_id: str = "batch-000-de3a16b316e9",
    attempt_status: str = "partial",
    attempt_calls: int = 3,
    attempt_diagnostic: str = "v6_batch_incomplete_coverage",
    include_attempt: bool = True,
    hold_reason_code: str = "v6_batch_incomplete_coverage",
    hold_missing_evidence: tuple[str, ...] | None = None,
    head_sha: str = HEAD_A,
) -> tuple[_SimulatedPRSurface, str, int]:
    pr = _SimulatedPRSurface(head_sha=head_sha)
    slot_key = build_v6_slot_key(
        host="github.com",
        app_id=APP_ID,
        installation_id=INSTALLATION_ID,
        base_repo_id=REPO_ID,
        pr_number=PR_NUMBER,
    )
    owner = _make_owner_record(
        slot_key=slot_key,
        operation_id=owner_operation_id
        if owner_operation_id is not None
        else operation_id,
        generation=1,
        lease_epoch=1,
        pr_head_sha=head_sha,
    )
    pr.add_comment(format_v6_record_marker(owner), is_app=True)
    batches = tuple(
        {
            "batch_id": bid,
            "primary_hunk_ids": [f"src/{bid}.py#h0"],
        }
        for bid in batch_ids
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
        max_provider_calls=8,
    )
    plan_sha = canonical_sha256(record_to_dict(plan))
    prompts = {b["batch_id"]: canonical_sha256(dict(b)) for b in plan.batches}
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
    if include_attempt:
        attempt = BatchAttemptRecord(
            record_id=f"batch-attempt:{operation_id}:{head_sha[:12]}:{target_batch_id}:1",
            operation_id=operation_id,
            batch_id=target_batch_id,
            attempt=1,
            plan_sha256=plan_sha,
            status=attempt_status,
            provider_calls=attempt_calls,
            diagnostic=attempt_diagnostic,
        )
        pr.add_comment(format_v6_record_marker(attempt), is_app=True)
    hold = DurableHoldRecord(
        record_id=f"hold:{operation_id}:1:1",
        operation_id=operation_id,
        slot_key=slot_key,
        generation=1,
        lease_epoch=1,
        pr_head_sha=head_sha,
        held_at=owner.acquired_at,
        reason_code=hold_reason_code,
        missing_evidence=hold_missing_evidence
        if hold_missing_evidence is not None
        else (
            f"batch_attempt:{target_batch_id}:attempt:1:calls:{attempt_calls}:status:{attempt_status}",
        ),
    )
    hold_cid = pr.add_comment(format_v6_record_marker(hold), is_app=True)["id"]
    return pr, slot_key, hold_cid


class V6DecisionPartialAndRescanTests(unittest.TestCase):
    def test_service_run_sets_analysis_complete_flag(self) -> None:
        class _StaticReviewProvider(ReviewProvider):
            name = "cloud-ollama"
            model = "deepseek-v4.1-flash:cloud"

            def complete(self, request: Any) -> ProviderResponse:
                del request
                return ProviderResponse(
                    text=json.dumps(
                        {
                            "summary": "Found an issue",
                            "comments": [
                                {
                                    "path": "src/a.py",
                                    "line": 1,
                                    "body": "Check value.",
                                    "blocking": True,
                                    "severity": "high",
                                }
                            ],
                        }
                    ),
                    provider=self.name,
                    model=self.model,
                )

        class _HumanReviewDecisionProvider(ReviewDecisionProvider):
            name = "cloud-ollama"
            model = "clef"

            def evaluate(
                self, request: ReviewDecisionRequest, execution: Any
            ) -> ReviewDecisionResponse:
                answers = []
                for q in request.questions:
                    if q.name.endswith("_next"):
                        choice = "human_review"
                    elif q.name.endswith("_kind"):
                        choice = "behavioral_defect"
                    elif q.name.endswith("_evidence"):
                        choice = "supported"
                    else:
                        choice = "different_concern"
                    answers.append(ReviewDecisionAnswer(q.name, choice))
                execution.execute(
                    json.dumps(request.to_dict(), sort_keys=True),
                    lambda _t, _m: json.dumps({a.name: a.choice for a in answers}),
                )
                return ReviewDecisionResponse(
                    request.digest(), self.name, self.model, self.model, tuple(answers)
                )

        settings = DecisionConfiguration(
            enabled=True,
            provider="cloud-ollama",
            model="clef",
            allow_remote=True,
            api_key_env="OLLAMA_API_KEY",
        )
        svc = ReviewService(
            _StaticReviewProvider(),
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            decision_configuration=settings,
            decision_provider=_HumanReviewDecisionProvider(),
        )
        diff = (
            "diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n"
            "@@ -1 +1 @@\n-a = 1\n+a = 2\n"
        )
        run = svc.run(ReviewRequest(diff=diff))
        self.assertTrue(run.analysis_complete)
        self.assertIsNotNone(run.result)
        assert run.result is not None
        self.assertEqual(run.result.review_status, "partial")
        self.assertIsNotNone(run.result.decision_pass)
        assert run.result.decision_pass is not None
        self.assertEqual(run.result.decision_pass["status"], "incomplete")
        self.assertTrue(is_decision_only_partial_result(run.result))
        self.assertTrue(batch_has_complete_analysis_coverage(run.result))

        # When analysis itself is partial, analysis_complete is False and run_decisions skips dispatches.
        partial_res = ReviewResult(
            summary="Partial analysis",
            comments=(
                ReviewComment(path="src/a.py", line=1, side="RIGHT", body="Note"),
            ),
            provider="cloud-ollama",
            model="deepseek-v4.1-flash:cloud",
            review_status="partial",
        )
        partial_outcome = RunOutcome(
            status="partial", diagnostic="partial_coverage", provider_calls=1
        )
        with patch.object(
            svc,
            "_run_analysis",
            return_value=ReviewRun(outcome=partial_outcome, result=partial_res),
        ):
            partial_run = svc.run(ReviewRequest(diff=diff))
        self.assertIs(partial_run.analysis_complete, False)
        self.assertIsNotNone(partial_run.result)
        assert partial_run.result is not None
        self.assertEqual(partial_run.result.review_status, "partial")
        self.assertIsNotNone(partial_run.result.decision_pass)
        assert partial_run.result.decision_pass is not None
        self.assertEqual(partial_run.result.decision_pass["status"], "incomplete")

    def test_analyze_and_recovery_engine_accept_decision_only_partial_inline_and_partitioned(
        self,
    ) -> None:
        config = default_configuration()
        policy_digest, config_digest = compute_trusted_policy_and_config_digests(
            config, provider_name="cloud-ollama", model_name="deepseek-v4.1-flash:cloud"
        )
        diff_a = (
            "diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n"
            "@@ -1 +1 @@\n-a = 1\n+a = 2\n"
        )
        diff_b = (
            "diff --git a/src/b.py b/src/b.py\n--- a/src/b.py\n+++ b/src/b.py\n"
            "@@ -1 +1 @@\n-b = 1\n+b = 2\n"
        )
        hunk_a = canonical_sha256({"path": "src/a.py", "idx": 0})[:16]
        hunk_b = canonical_sha256({"path": "src/b.py", "idx": 1})[:16]
        b0 = V6PlannedBatch(
            batch_id="batch-000",
            diff_text=diff_a,
            diff_sha256=canonical_sha256(diff_a),
            prompt_bytes=256,
            paths=("src/a.py",),
            primary_hunk_ids=(hunk_a,),
            parent_hunk_ids=(hunk_a,),
        )
        b1 = V6PlannedBatch(
            batch_id="batch-001",
            diff_text=diff_b,
            diff_sha256=canonical_sha256(diff_b),
            prompt_bytes=256,
            paths=("src/b.py",),
            primary_hunk_ids=(hunk_b,),
            parent_hunk_ids=(hunk_b,),
        )

        class _Svc:
            def run(self, req: Any, **_kwargs: Any) -> ReviewRun:
                if "src/a.py" in req.diff:
                    c = ReviewComment(
                        path="src/a.py",
                        line=1,
                        side="RIGHT",
                        body="Human check needed",
                        blocking=True,
                    )
                    dp = _sample_decision_pass(
                        comments=(c,), summary="Summary src/a.py", status="incomplete"
                    )
                    return ReviewRun(
                        outcome=RunOutcome(
                            status="partial",
                            diagnostic="partial_coverage",
                            provider_calls=2,
                        ),
                        result=ReviewResult(
                            summary="Summary src/a.py",
                            comments=(c,),
                            provider="cloud-ollama",
                            model="deepseek-v4.1-flash:cloud",
                            review_status="partial",
                            decision_pass=dp,
                        ),
                        analysis_complete=True,
                    )
                c = ReviewComment(
                    path="src/b.py",
                    line=1,
                    side="RIGHT",
                    body="Looks ok note",
                    blocking=False,
                )
                dp = _sample_decision_pass(
                    comments=(c,),
                    summary="Summary src/b.py",
                    status="complete",
                    action="optional_suggestion",
                )
                return ReviewRun(
                    outcome=RunOutcome(status="reviewed", provider_calls=2),
                    result=ReviewResult(
                        summary="Summary src/b.py",
                        comments=(c,),
                        provider="cloud-ollama",
                        model="deepseek-v4.1-flash:cloud",
                        review_status="complete",
                        decision_pass=dp,
                    ),
                    analysis_complete=True,
                )

        inventory = (
            {"path": "src/a.py", "status": "modified"},
            {"path": "src/b.py", "status": "modified"},
        )
        ctx = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            pr_title="Decision partial test",
            base_sha="0" * 40,
            merge_base_sha="0" * 40,
            head_sha=HEAD_A,
            combined_diff_sha256=canonical_sha256(diff_a + diff_b),
            inventory=inventory,
            inventory_sha256=canonical_sha256(inventory),
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            max_provider_calls=8,
            provider_name="cloud-ollama",
            model_name="deepseek-v4.1-flash:cloud",
            non_text_changes=(),
            planned_batches=(b0, b1),
            all_expected_hunk_ids=(hunk_a, hunk_b),
            sub_hunks_by_parent={},
            service=_Svc(),
        )
        envelopes, _digests, calls = analyze_v6_context(ctx)
        self.assertEqual(calls, 4)
        self.assertEqual(envelopes[0]["review_status"], "partial")
        self.assertEqual(envelopes[0]["decision_pass"]["status"], "incomplete")
        reconstructed, has_env, _c, _inv = _reconstruct_review_envelope_details(
            envelopes
        )
        self.assertTrue(has_env)
        self.assertIsNotNone(reconstructed.decision_pass)
        assert reconstructed.decision_pass is not None
        self.assertEqual(reconstructed.decision_pass["status"], "incomplete")

        # Exercise V6RecoveryEngine end-to-end across partitioned batch output storage & reload.
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        pr.add_comment(
            format_v6_record_marker(
                _make_owner_record(slot_key=slot_key, operation_id="op-part")
            ),
            is_app=True,
        )
        req = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id="op-part",
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            ownership_proof=WriterOwnershipProof(
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                operation_id="op-part",
                run_id=1,
                run_attempt=1,
                writer_epoch=1,
                pr_head_sha=HEAD_A,
                verified_by_broker=True,
            ),
            effect_kind="pr_review",
            effect_path=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
            base_sha="0" * 40,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            fresh_analysis_context_loader=lambda: ctx,
        )
        client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            broker_app_transport=_ScriptedTransport(pr.handle_app),
        )
        eng = V6RecoveryEngine(
            client,
            now_fn=lambda: 1_700_000_000.0,
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=64),
        )
        out_res = eng.recover_and_publish(req)
        self.assertIsInstance(out_res, RecoveryCompleted)
        batch_outputs = [
            rec
            for c in pr.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, BatchOutputRecord)
        ]
        self.assertEqual(len(batch_outputs), 2)
        b0_rec = next(r for r in batch_outputs if r.batch_id == "batch-000")
        self.assertEqual(b0_rec.review_status, "partial")
        self.assertIsNotNone(b0_rec.decision_pass)
        assert b0_rec.decision_pass is not None
        self.assertEqual(b0_rec.decision_pass["status"], "incomplete")

        # Verify partitioned batch output storage & reload across runs retains decision_pass.
        dp_b0 = _sample_decision_pass(
            comments=(
                ReviewComment(
                    path="src/a.py", line=1, side="RIGHT", body="Human", blocking=True
                ),
            ),
            summary="Summary src/a.py",
            status="incomplete",
        )
        # Roundtrip inline BatchOutputRecord when decision_pass is None vs present.
        no_dp = BatchOutputRecord(
            record_id="batch-output:op:1",
            operation_id="op",
            batch_id="batch-000",
            plan_sha256="a" * 64,
            hunk_ids_reviewed=(hunk_a,),
            findings=(),
            summary="OK",
            provider="cloud-ollama",
        )
        self.assertNotIn("decision_pass", record_to_dict(no_dp))
        with_dp = BatchOutputRecord(
            record_id="batch-output:op:2",
            operation_id="op",
            batch_id="batch-000",
            plan_sha256="a" * 64,
            hunk_ids_reviewed=(hunk_a,),
            findings=(),
            summary="OK",
            provider="cloud-ollama",
            review_status="partial",
            decision_pass=dp_b0,
        )
        parsed = _record_from_mapping(record_to_dict(with_dp))
        self.assertIsInstance(parsed, BatchOutputRecord)
        assert isinstance(parsed, BatchOutputRecord)
        self.assertEqual(parsed.decision_pass, with_dp.decision_pass)

        # Simulate a partitioned BatchOutputRecord stub from batch-000 + ResultPartRecord reload into batch-001 run.
        pr_part = _SimulatedPRSurface(head_sha=HEAD_A)
        pr_part.add_comment(
            format_v6_record_marker(
                _make_owner_record(slot_key=slot_key, operation_id="op-part2")
            ),
            is_app=True,
        )
        plan_rec = BatchPlanRecord(
            record_id=f"batch-plan:op-part2:{HEAD_A[:12]}",
            operation_id="op-part2",
            base_sha="0" * 40,
            merge_base_sha="0" * 40,
            pr_head_sha=HEAD_A,
            inventory_sha256=ctx.inventory_sha256,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            batches=tuple(b.to_plan_dict() for b in ctx.planned_batches),
            max_provider_calls=8,
        )
        plan_sha = canonical_sha256(record_to_dict(plan_rec))
        pr_part.add_comment(format_v6_record_marker(plan_rec), is_app=True)
        pr_part.add_comment(
            format_v6_record_marker(
                BatchDispatchRecord(
                    record_id="batch-dispatch:op-part2:batch-000:1",
                    operation_id="op-part2",
                    generation=1,
                    batch_id="batch-000",
                    attempt=1,
                    plan_sha256=plan_sha,
                    prompt_sha256=canonical_sha256(b0.to_plan_dict()),
                )
            ),
            is_app=True,
        )
        part_env = {
            "summary": "Summary src/a.py",
            "findings": [
                serialize_v6_finding(
                    ReviewComment(
                        path="src/a.py",
                        line=1,
                        side="RIGHT",
                        body="Human",
                        blocking=True,
                    )
                )
            ],
            "decision_pass": dp_b0,
        }
        req_part = replace(
            req,
            operation_id="op-part2",
            merge_base_sha="0" * 40,
            inventory_sha256=ctx.inventory_sha256,
            ownership_proof=replace(req.ownership_proof, operation_id="op-part2"),
        )
        part_sha = canonical_sha256(part_env)
        binding = _evidence_binding_for_request(req_part, pr_head_sha=HEAD_A)
        input_digest = _request_input_digest(req_part, pr_head_sha=HEAD_A)
        raw_parts = partition_evidence(part_env, binding=binding, item_count=1)
        storage_ids = tuple(
            _partition_storage_id(
                idx,
                f"batch-part:op-part2:{HEAD_A[:12]}:{input_digest}:batch-000:{idx:03d}",
            )
            for idx in range(len(raw_parts))
        )
        manifest = evidence_manifest(
            part_env,
            binding=binding,
            item_count=1,
            parts=raw_parts,
            storage_ids=storage_ids,
        )
        for idx, part_d in enumerate(raw_parts):
            payload_i = dict(part_d)
            if idx == 0:
                payload_i["_batch_manifest"] = manifest
            pr_part.add_comment(
                format_v6_record_marker(
                    ResultPartRecord(
                        record_id=f"batch-part:op-part2:{HEAD_A[:12]}:{input_digest}:batch-000:{idx:03d}",
                        operation_id="op-part2",
                        pr_head_sha=HEAD_A,
                        payload_sha256=part_sha,
                        part_index=idx,
                        part_count=len(raw_parts),
                        part_sha256=canonical_sha256(payload_i),
                        part_payload=payload_i,
                    )
                ),
                is_app=True,
            )
        pr_part.add_comment(
            format_v6_record_marker(
                BatchOutputRecord(
                    record_id="batch-output:op-part2:batch-000:1",
                    operation_id="op-part2",
                    batch_id="batch-000",
                    plan_sha256=plan_sha,
                    hunk_ids_reviewed=(hunk_a,),
                    findings=(),
                    summary=f"__partitioned__:{part_sha}:{len(raw_parts)}",
                    provider="cloud-ollama",
                    model="deepseek-v4.1-flash:cloud",
                    review_status="partial",
                    attempt=1,
                    provider_calls=2,
                )
            ),
            is_app=True,
        )
        eng_part = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr_part.handle_wf),
                broker_app_transport=_ScriptedTransport(pr_part.handle_app),
            ),
            now_fn=lambda: 1_700_000_000.0,
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=64),
        )
        out_part = eng_part.recover_and_publish(req_part)
        self.assertIsInstance(out_part, RecoveryCompleted)
        unresolved = [
            rec
            for c in pr_part.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, UnresolvedResultRecord)
        ]
        self.assertGreaterEqual(len(unresolved), 1)
        self.assertEqual(unresolved[0].findings_payload[0]["review_status"], "partial")
        self.assertEqual(
            unresolved[0].findings_payload[0]["decision_pass"]["status"], "incomplete"
        )

    def test_fail_closed_for_genuine_incomplete_coverage_and_malformed_decision_pass(
        self,
    ) -> None:
        config = default_configuration()
        policy_digest, config_digest = compute_trusted_policy_and_config_digests(
            config, provider_name="cloud-ollama", model_name="deepseek-v4.1-flash:cloud"
        )
        diff_a = (
            "diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n"
            "@@ -1 +1 @@\n-a = 1\n+a = 2\n"
        )
        hunk_a = canonical_sha256({"path": "src/a.py", "idx": 0})[:16]
        b0 = V6PlannedBatch(
            batch_id="batch-000",
            diff_text=diff_a,
            diff_sha256=canonical_sha256(diff_a),
            prompt_bytes=256,
            paths=("src/a.py",),
            primary_hunk_ids=(hunk_a,),
            parent_hunk_ids=(hunk_a,),
        )
        c = ReviewComment(path="src/a.py", line=1, side="RIGHT", body="Note")
        inc_dp = _sample_decision_pass(
            comments=(c,), summary="Partial", status="incomplete"
        )

        # Case A: analysis_complete=False must still fail closed with v6_batch_incomplete_coverage.
        class _PartialAnalysisSvc:
            def run(self, _req: Any, **_kwargs: Any) -> ReviewRun:
                return ReviewRun(
                    outcome=RunOutcome(
                        status="partial",
                        diagnostic="partial_coverage",
                        provider_calls=1,
                    ),
                    result=ReviewResult(
                        summary="Partial",
                        comments=(c,),
                        provider="cloud-ollama",
                        model="deepseek-v4.1-flash:cloud",
                        review_status="partial",
                        decision_pass=inc_dp,
                    ),
                    analysis_complete=False,
                )

        # Case B: coverage.fully_reviewed=False must fail closed even with incomplete decision_pass.
        partial_cov = CoverageManifest(
            enumerated_paths=("src/a.py",),
            files=(
                FileCoverage(
                    path="src/a.py",
                    outcome="partially-reviewed",
                    reason="chunk-failed",
                ),
            ),
            hunks=(
                HunkCoverage(
                    index=1,
                    path="src/a.py",
                    outcome="partially-reviewed",
                    reason="chunk-failed",
                ),
            ),
            enumeration_complete=True,
        )

        class _PartialCovResultSvc:
            def run(self, _req: Any, **_kwargs: Any) -> ReviewRun:
                return ReviewRun(
                    outcome=RunOutcome(
                        status="partial",
                        diagnostic="partial_coverage",
                        provider_calls=1,
                    ),
                    result=ReviewResult(
                        summary="Partial",
                        comments=(c,),
                        provider="cloud-ollama",
                        model="deepseek-v4.1-flash:cloud",
                        review_status="partial",
                        coverage=partial_cov,
                        decision_pass=inc_dp,
                    ),
                )

        # Case C: review_status='partial' with decision_pass=None must fail closed.
        class _NoDecisionPartialSvc:
            def run(self, _req: Any, **_kwargs: Any) -> ReviewRun:
                return ReviewRun(
                    outcome=RunOutcome(
                        status="partial",
                        diagnostic="partial_coverage",
                        provider_calls=1,
                    ),
                    result=ReviewResult(
                        summary="Partial",
                        comments=(c,),
                        provider="cloud-ollama",
                        model="deepseek-v4.1-flash:cloud",
                        review_status="partial",
                    ),
                )

        base_ctx = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            pr_title="Fail-closed negative cases",
            base_sha="0" * 40,
            merge_base_sha="0" * 40,
            head_sha=HEAD_A,
            combined_diff_sha256=canonical_sha256(diff_a),
            inventory=({"path": "src/a.py", "status": "modified"},),
            inventory_sha256=canonical_sha256(
                ({"path": "src/a.py", "status": "modified"},)
            ),
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            max_provider_calls=8,
            provider_name="cloud-ollama",
            model_name="deepseek-v4.1-flash:cloud",
            non_text_changes=(),
            planned_batches=(b0,),
            all_expected_hunk_ids=(hunk_a,),
            sub_hunks_by_parent={},
            service=_PartialAnalysisSvc(),
        )
        for label, svc in (
            ("analysis_complete=False", _PartialAnalysisSvc()),
            ("coverage.fully_reviewed=False", _PartialCovResultSvc()),
            ("decision_pass=None", _NoDecisionPartialSvc()),
        ):
            with self.subTest(label=label):
                with self.assertRaises(V6FreshAnalysisError) as exc:
                    analyze_v6_context(replace(base_ctx, service=svc))
                self.assertEqual(
                    exc.exception.diagnostic, "v6_batch_incomplete_coverage"
                )

        # Case D: BatchOutputRecord rejects review_status='complete' with incomplete decision_pass.
        with self.assertRaises(ReviewInputError):
            BatchOutputRecord(
                record_id="batch-output:op:bad",
                operation_id="op",
                batch_id="batch-000",
                plan_sha256="a" * 64,
                hunk_ids_reviewed=(hunk_a,),
                findings=(),
                summary="OK",
                provider="cloud-ollama",
                review_status="complete",
                decision_pass=inc_dp,
            )

        bad_payload = {
            "schema": "reviewsensei:v6:batch-output:v1",
            "record_id": "batch-output:op:bad2",
            "operation_id": "op",
            "batch_id": "batch-000",
            "plan_sha256": "a" * 64,
            "hunk_ids_reviewed": [hunk_a],
            "findings": [],
            "summary": "OK",
            "provider": "cloud-ollama",
            "model": None,
            "review_status": "partial",
            "attempt": 1,
            "decision_pass": {"status": "incomplete"},
        }
        with self.assertRaises(V6LedgerIntegrityError):
            _record_from_mapping(bad_payload)

    def test_same_head_rescan_clears_accounted_analysis_hold_and_preserves_fail_closed_guards(
        self,
    ) -> None:
        # 1. Read-only takeover reconciliation clears same-head v6_batch_incomplete_coverage ONLY for allow_same_head_rescan=True.
        pr, slot_key, hold_cid = _build_prior_hold_pr(head_sha=HEAD_A)
        ro_client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            broker_app_transport=_ScriptedTransport(
                lambda _c: (500, {}, {"message": "read-only"})
            ),
        )
        engine = V6RecoveryEngine(ro_client)
        recon_denied = engine.reconcile_takeover_read_only(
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
            operation_id="op-rescan-2",
            current_head_sha=HEAD_A,
            fresh_pull_request_review=False,
            allow_same_head_rescan=False,
        )
        self.assertEqual(recon_denied.blocker, "unresolved_durable_hold")
        self.assertIsNone(recon_denied.prior_analysis_hold_comment_id)

        recon_allowed = engine.reconcile_takeover_read_only(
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
            operation_id="op-rescan-2",
            current_head_sha=HEAD_A,
            fresh_pull_request_review=False,
            allow_same_head_rescan=True,
        )
        self.assertIsNone(recon_allowed.blocker)
        self.assertEqual(recon_allowed.prior_analysis_hold_comment_id, hold_cid)

        # 2. Negative: same-head rescan MUST NOT clear write-uncertainty holds or unverified dispatches.
        for label, overrides, expected_blocker in (
            (
                "ambiguous_write_outcome",
                {"hold_reason_code": "ambiguous_write_outcome"},
                "unresolved_durable_hold",
            ),
            (
                "lost_write_outcome_unverified",
                {"hold_reason_code": "lost_write_outcome_unverified"},
                "unresolved_durable_hold",
            ),
            (
                "missing_attempt_record",
                {"include_attempt": False},
                "unresolved_durable_hold",
            ),
        ):
            with self.subTest(label=label):
                bad_pr, bad_slot, _bad_cid = _build_prior_hold_pr(
                    head_sha=HEAD_A, **overrides
                )
                bad_engine = V6RecoveryEngine(
                    DualCredentialGitHubClient(
                        workflow_token_transport=_ScriptedTransport(bad_pr.handle_wf),
                        broker_app_transport=_ScriptedTransport(
                            lambda _c: (500, {}, {"message": "read-only"})
                        ),
                    )
                )
                recon = bad_engine.reconcile_takeover_read_only(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    slot_key=bad_slot,
                    event=GitHubEventKind.ISSUE_COMMENT,
                    visibility=RepositoryVisibility.PUBLIC,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    old_generation=1,
                    old_lease_epoch=1,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    operation_id="op-rescan-2",
                    current_head_sha=HEAD_A,
                    fresh_pull_request_review=False,
                    allow_same_head_rescan=True,
                )
                self.assertEqual(recon.blocker, expected_blocker)
                self.assertIsNone(recon.prior_analysis_hold_comment_id)

        # 3. End-to-end V6PilotRunner same-head full_rescan resolves HOLD -> RECONCILING -> IDLE and completes!
        class _HoldResolvableStore(_SimulatedCoordinatorStore):
            def opener(self, request: Any, timeout: float | None = None) -> Any:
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

        for start_state in ("HOLD", "RECONCILING"):
            with self.subTest(start_state=start_state):
                now = 1_764_200_000.0
                run_pr, run_slot, run_hold_cid = _build_prior_hold_pr(head_sha=HEAD_A)
                store = _HoldResolvableStore(clock=lambda: now, pr=run_pr)
                store.state = start_state
                store.last_reason_code = "v6_lease_hold"
                store.token_cleared = True
                store.drain_revocation_outcome = "204"
                store.generation = store.lease_epoch = 1
                store.owner_head_sha = HEAD_A
                store.live_head_sha = HEAD_A
                store.owner_comment_id = run_pr.comments[0]["id"]

                verified_calls: list[str] = []
                runner = V6PilotRunner(
                    coordinator=V6CoordinatorClient(
                        base_url="https://coordinator.invalid",
                        oidc_token_provider=lambda: "fixture",
                        opener=store.opener,
                        clock=lambda: now,
                    ),
                    workflow_token_transport=_ScriptedTransport(run_pr.handle_wf),
                    app_transport_factory=lambda _g: _ScriptedTransport(
                        run_pr.handle_app
                    ),
                    clock=lambda: now,
                )
                cfg = V6PilotRunConfig(
                    provider="local-ollama",
                    model="qwen3.5:4b",
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    operation_id="op-rescan-2",
                    event=GitHubEventKind.ISSUE_COMMENT,
                    workflow_sha=WORKFLOW_SHA,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    analyze_fresh_pr=True,
                    workflow_operation=WorkflowOperation(
                        HEAD_A,
                        "review",
                        lambda: verified_calls.append("verified"),
                        full_rescan=True,
                        source_id=999,
                    ),
                )

                def _fake_recover(
                    _self: Any, req: Any, **_kwargs: Any
                ) -> RecoveryCompleted:
                    gen2_owner = _make_owner_record(
                        slot_key=req.slot_key,
                        operation_id=req.operation_id,
                        generation=req.generation,
                        lease_epoch=req.ownership_proof.writer_epoch,
                        pr_head_sha=HEAD_A,
                    )
                    gen2_cid = run_pr.add_comment(
                        format_v6_record_marker(gen2_owner), is_app=True
                    )["id"]
                    receipt = CompletionReceiptRecord(
                        record_id="receipt:op-rescan-2:2",
                        operation_id="op-rescan-2",
                        writer_epoch=2,
                        github_effect_id="rev-2",
                        payload_sha256="0" * 64,
                        completed_at="2026-12-03T07:30:00Z",
                    )
                    rcid = run_pr.add_comment(
                        format_v6_record_marker(receipt), is_app=True
                    )["id"]
                    return RecoveryCompleted(
                        operation_id="op-rescan-2",
                        pr_head_sha=HEAD_A,
                        receipt=receipt,
                        github_effect_id="rev-2",
                        reconciled_from_existing_effect=False,
                        used_pr_resident_result=False,
                        owner_comment_id=gen2_cid,
                        receipt_comment_id=rcid,
                        model_calls_started=1,
                        operation_model_calls_total=1,
                    )

                with patch.object(
                    V6RecoveryEngine,
                    "recover_and_publish",
                    autospec=True,
                    side_effect=_fake_recover,
                ):
                    out = runner.run(cfg)
                self.assertEqual(out.status, "completed")
                self.assertGreaterEqual(len(verified_calls), 1)
                resolve_calls = [
                    p
                    for path, p in store.calls
                    if path == "/github/v6/lease/resolve-hold"
                ]
                if start_state == "HOLD":
                    self.assertEqual(len(resolve_calls), 1)
                    self.assertEqual(
                        resolve_calls[0]["hold_record_comment_id"], run_hold_cid
                    )
                else:
                    self.assertEqual(resolve_calls, [])

    def test_command_suboperation_analysis_holds_recover_and_reject_mismatches(
        self,
    ) -> None:
        command_owner_op = f"v6:{REPO_ID}:{PR_NUMBER}:command:7370216474"
        verify_hold_op = f"{command_owner_op}:verify"
        head_b = "b" * 40
        default_review_hold_op = (
            f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish"
        )

        # 1. Both ':verify' and command-triggered default pr_review_publish holds recover
        #    on same-head @reviewsensei rescan AND new-head fresh PR review, while
        #    same-head non-rescan still stays held.
        for label, hold_op in (
            ("verify subop", verify_hold_op),
            ("command default pr_review_publish subop", default_review_hold_op),
        ):
            with self.subTest(label=label):
                pr, slot_key, hold_cid = _build_prior_hold_pr(
                    operation_id=hold_op,
                    owner_operation_id=command_owner_op,
                    head_sha=HEAD_A,
                )
                ro_client = DualCredentialGitHubClient(
                    workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                    broker_app_transport=_ScriptedTransport(
                        lambda _c: (500, {}, {"message": "read-only"})
                    ),
                )
                engine = V6RecoveryEngine(ro_client)

                recon_rescan = engine.reconcile_takeover_read_only(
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
                    operation_id="op-rescan-after-verify",
                    current_head_sha=HEAD_A,
                    fresh_pull_request_review=False,
                    allow_same_head_rescan=True,
                )
                self.assertEqual(recon_rescan.prior_analysis_hold_comment_id, hold_cid)
                self.assertIsNone(recon_rescan.blocker)

                recon_new_head = engine.reconcile_takeover_read_only(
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
                    operation_id="op-new-head",
                    current_head_sha=head_b,
                    fresh_pull_request_review=True,
                    allow_same_head_rescan=False,
                )
                self.assertEqual(
                    recon_new_head.prior_analysis_hold_comment_id, hold_cid
                )
                self.assertIsNone(recon_new_head.blocker)

                recon_non_rescan = engine.reconcile_takeover_read_only(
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
                    operation_id="op-same-head-comment",
                    current_head_sha=HEAD_A,
                    fresh_pull_request_review=False,
                    allow_same_head_rescan=False,
                )
                self.assertEqual(recon_non_rescan.blocker, "unresolved_durable_hold")
                self.assertIsNone(recon_non_rescan.prior_analysis_hold_comment_id)

        # 2. Negative tests: mismatched suffix, wrong repo/PR prefix, or wrong head prefix
        #    remain fail-closed even for explicit rescan.
        for label, bad_hold_op, bad_owner_op in (
            ("wrong suffix", f"{command_owner_op}:override", command_owner_op),
            (
                "wrong PR prefix",
                f"v6:{REPO_ID}:{PR_NUMBER + 1}:{HEAD_A[:12]}:pr_review_publish",
                command_owner_op,
            ),
            (
                "wrong head prefix",
                f"v6:{REPO_ID}:{PR_NUMBER}:{head_b[:12]}:pr_review_publish",
                command_owner_op,
            ),
            (
                "non-command owner op",
                default_review_hold_op,
                f"v6:{REPO_ID}:{PR_NUMBER}:rescan:7370216474",
            ),
        ):
            with self.subTest(label=label):
                pr, slot_key, _hold_cid = _build_prior_hold_pr(
                    operation_id=bad_hold_op,
                    owner_operation_id=bad_owner_op,
                    head_sha=HEAD_A,
                )
                ro_client = DualCredentialGitHubClient(
                    workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                    broker_app_transport=_ScriptedTransport(
                        lambda _c: (500, {}, {"message": "read-only"})
                    ),
                )
                recon = V6RecoveryEngine(ro_client).reconcile_takeover_read_only(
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
                    operation_id="op-rescan-bad",
                    current_head_sha=HEAD_A,
                    fresh_pull_request_review=False,
                    allow_same_head_rescan=True,
                )
                self.assertEqual(recon.blocker, "unresolved_durable_hold")
                self.assertIsNone(recon.prior_analysis_hold_comment_id)
