"""Exercise partial v6 review through the runner with an offline provider and GitHub."""

from __future__ import annotations

import json
import re
import unittest
from dataclasses import replace
from unittest import mock

from review_sensei_github.v6_batch_progress import BatchWindow, run_batch_pass
from review_sensei_github.v6_coordinator_client import V6CoordinatorClient
from review_sensei_github.v6_credential_matrix import GitHubEventKind
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6FreshAnalysisError,
    V6PlannedBatch,
    _run_budgeted_discovery,
)
from review_sensei_github.v6_pilot_runner import V6PilotRunConfig, V6PilotRunner
from review_sensei_github.v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    DurableHoldRecord,
    OwnerMarkerRecord,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
    record_to_dict,
)
from review_sensei_github.v6_workflow_event import WorkflowOperation

from review_sensei.budgets import ReviewWorkBudgets
from review_sensei.errors import ReviewFormatError
from review_sensei.execution import execute_plan
from review_sensei.models import ProviderResponse, ReviewRequest
from review_sensei.outcomes import ResourceBudget
from review_sensei.remaining_progress import execution_receipt
from review_sensei.service import ReviewService
from review_sensei.stages import Stage
from review_sensei.validation import TotalWorkBudget
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    BOT_LOGIN,
    BOT_USER_ID,
    HEAD_A,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
    WORKFLOW_SHA,
    _ScriptedTransport,
    _SimulatedCoordinatorStore,
    _SimulatedPRSurface,
)
from tests.github.test_v6_restartable_batching_and_delivery import (
    BASE_SHA,
    _fence_verifier,
)


class InterruptedErrorDuringJob(BaseException):
    """Simulate a process exiting after dispatch, before its response is retained."""


class PartialBatchProgressTests(unittest.TestCase):
    def setUp(self):
        self.pr = _SimulatedPRSurface(head_sha=HEAD_A)
        self.store = _SimulatedCoordinatorStore(
            clock=lambda: 1_700_000_000.0, pr=self.pr
        )
        self.prompts = []
        self.invalid = False
        self.uncertain = False
        self.interrupt_after = None
        self.invalid_path = "+++ b/file0"
        self.provider_calls_budget = 7
        self.single_stage = False
        self.config = V6PilotRunConfig(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            operation_id="partial-review-a",
            workflow_sha=WORKFLOW_SHA,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            policy_digest="c" * 64,
            configuration_digest="d" * 64,
            fresh_analysis_context_loader=lambda: self.context(self.pr.head_sha),
        )

    def context(self, head):
        fixture = self

        class Provider:
            name = model = "fixture"

            def complete(self, request):
                fixture.prompts.append(request.prompt)
                if fixture.interrupt_after == len(fixture.prompts):
                    raise InterruptedErrorDuringJob()
                if fixture.uncertain:
                    raise ReviewFormatError(
                        "fixture adapter could not account for the response"
                    )
                if fixture.invalid and fixture.invalid_path in request.prompt:
                    return ProviderResponse("invalid fixture output", self.name)
                comments = (
                    [{"path": "file0", "line": 1, "body": "Retain this finding."}]
                    if (
                        "+++ b/file0" in request.prompt
                        and "+++ b/file1" not in request.prompt
                    )
                    else []
                )
                return ProviderResponse(
                    json.dumps({"summary": "Checked.", "comments": comments}), self.name
                )

        batches = []
        paths = ("first", "file0", "file1", "file2")
        for idx, group in enumerate((paths[:1], paths[1:])):
            diff = "".join(
                f"diff --git a/{p} b/{p}\n--- a/{p}\n+++ b/{p}\n@@ -1 +1 @@\n-old\n+"
                + "a" * 700
                + "\n"
                for p in group
            )
            batches.append(
                V6PlannedBatch(
                    batch_id=f"batch-{idx}",
                    diff_text=diff,
                    diff_sha256=canonical_sha256(diff),
                    prompt_bytes=len(diff.encode()),
                    paths=group,
                    primary_hunk_ids=group,
                    parent_hunk_ids=group,
                )
            )
        inventory = tuple(
            {"path": p, "status": "modified", "disposition": "text", "hunk_ids": [p]}
            for p in paths
        )
        return V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            pr_title=None,
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            head_sha=head,
            inventory_sha256=canonical_sha256(inventory),
            inventory=inventory,
            non_text_changes=(),
            policy_digest="c" * 64,
            configuration_digest="d" * 64,
            max_provider_calls=self.provider_calls_budget,
            planned_batches=tuple(batches),
            all_expected_hunk_ids=paths,
            sub_hunks_by_parent={},
            combined_diff_sha256=canonical_sha256(tuple(b.diff_text for b in batches)),
            provider_name="fixture",
            model_name="fixture",
            service=ReviewService(
                Provider(),
                stages=(
                    Stage("first", "Read {diff}", ("summary", "comments")),
                    Stage(
                        "second", "B" * 750 + " Read {diff}", ("summary", "comments")
                    ),
                )[: 1 if self.single_stage else 2],
                work_budgets=ReviewWorkBudgets(mode="unified", batch_prompt_bytes=4000),
            ),
        )

    def run_pilot(self, config):
        return V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "fixture",
                opener=self.store.opener,
                clock=self.store.clock,
            ),
            workflow_token_transport=_ScriptedTransport(self.pr.handle_wf),
            app_transport_factory=lambda _: _ScriptedTransport(self.pr.handle_app),
            broker_fence_verifier=_fence_verifier,
            clock=self.store.clock,
            sleeper=lambda _: None,
        ).run(config)

    def checkpoints(self, record_type):
        return [
            (record, comment["body"].split("-->", 1)[-1].strip())
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, record_type)
        ]

    def constrain_planner_window(self, batches):
        # Exercise real partials with a smaller per-pass admission window. A
        # fully funded adaptive run can now finish in one pass. Never expand
        # the live allowance or replace the real dispatch/accounting checks.
        from review_sensei.discovery_work import stage_batch_allowance

        def narrow(tracker, *, remaining_stages):
            return min(
                batches,
                stage_batch_allowance(tracker, remaining_stages=remaining_stages),
            )

        self.enterContext(
            mock.patch(
                "review_sensei.discovery_work.stage_batch_allowance", side_effect=narrow
            )
        )

    def discovery_request(self, max_chunks):
        context = self.context(HEAD_A)
        request = ReviewRequest(
            diff=context.planned_batches[1].diff_text,
            model=context.model_name,
            work_budget=TotalWorkBudget(max_chunks=max_chunks, max_provider_calls=5),
        )
        budget = ResourceBudget.create(limits=request.limits, max_provider_calls=5)
        return context.service, request, budget

    def test_chunks_and_calls_limit_continuation_independently(self):
        for chunks, status, calls in ((3, "complete", 4), (2, "partial", 3)):
            with self.subTest(chunks=chunks):
                self.prompts.clear()
                service, request, budget = self.discovery_request(chunks)
                run = _run_budgeted_discovery(service, request, budget)
                self.assertEqual(run.result.review_status, status)
                self.assertEqual(run.outcome.provider_calls, calls)
                self.assertEqual(len(self.prompts), calls)
                if status == "partial":
                    self.assertEqual(run.pending_reasons, ("discovery-chunk-limit",))
                for prompt in self.prompts[3:]:
                    self.assertIn("+++ b/file2", prompt)
                    self.assertNotIn("+++ b/file0", prompt)
                    self.assertNotIn("+++ b/file1", prompt)

    def test_contradictory_second_partial_holds_with_all_dispatched_calls(self):
        self.constrain_planner_window(2)
        for fault in (
            "no new coverage",
            "wrong call count",
            "wrong execution",
            "unaccounted",
            "invalid receipt",
        ):
            with self.subTest(fault=fault):
                self.prompts.clear()
                service, request, budget = self.discovery_request(8)
                real_run = service.run

                def faulty_continuation(request, *, tracker, prior_partial=None):
                    run = real_run(
                        request, tracker=tracker, prior_partial=prior_partial
                    )
                    if prior_partial is None:
                        return run
                    # The provider calls happened. Return a partial with either a
                    # fresh receipt over unchanged coverage or contradictory accounting.
                    result = (
                        prior_partial
                        if fault == "no new coverage"
                        else replace(run.result, review_status="partial")
                    )
                    receipt = execution_receipt(
                        result,
                        execution_identity="0" * 32
                        if fault == "wrong execution"
                        else tracker.execution_identity,
                        provider_calls=tracker.provider_calls,
                    )
                    result = replace(result, bounded_work_receipt=receipt)
                    if fault == "invalid receipt":
                        # The service returned a validated result, but its shared
                        # receipt mapping no longer matches the covered inventory.
                        result.bounded_work_receipt["reviewed_digest"] = "0" * 64
                    return replace(
                        run,
                        result=result,
                        analysis_accounted=fault != "unaccounted",
                        outcome=replace(
                            run.outcome,
                            provider_calls=(
                                1
                                if fault == "wrong call count"
                                else tracker.provider_calls
                            ),
                        ),
                        pending_reasons=("provider-call-budget",),
                    )

                with (
                    mock.patch.object(
                        service, "run", side_effect=faulty_continuation
                    ) as spy,
                    self.assertRaises(V6FreshAnalysisError) as raised,
                ):
                    _run_budgeted_discovery(service, request, budget)
                self.assertEqual(
                    raised.exception.diagnostic, "v6_batch_continuation_unverified"
                )
                self.assertEqual(raised.exception.provider_calls, 5)
                self.assertEqual(len(self.prompts), 5)
                self.assertEqual(spy.call_count, 2)

    def test_accounted_terminal_second_partial_keeps_cause_and_dispatched_calls(self):
        self.constrain_planner_window(2)
        service, request, budget = self.discovery_request(8)
        complete = service.provider.complete

        def large_remaining_summary(request):
            response = complete(request)
            if "+++ b/file2" in request.prompt and "+++ b/file1" not in request.prompt:
                return ProviderResponse(
                    json.dumps({"summary": "x" * 32000, "comments": []}), "fixture"
                )
            return response

        with mock.patch.object(
            service.provider, "complete", side_effect=large_remaining_summary
        ):
            run = _run_budgeted_discovery(service, request, budget)
        self.assertEqual(
            (run.result.review_status, run.outcome.diagnostic),
            ("partial", "no-progress"),
        )
        self.assertTrue(run.analysis_accounted)
        self.assertIsNone(run.result.bounded_work_receipt)
        self.assertEqual(run.pending_reasons, ("output_budget",))
        self.assertEqual(run.outcome.provider_calls, len(self.prompts))
        self.assertEqual(len(self.prompts), 5)

    def test_remaining_prompt_budget_can_stop_before_another_dispatch(self):
        self.constrain_planner_window(2)
        service, request, budget = self.discovery_request(8)
        first = service.run(request, budget=budget)
        self.assertIsNotNone(first.result.bounded_work_receipt)
        # Tightening per-batch batch_prompt_bytes below the smallest single-file
        # prompt stops cleanly with mandatory-context-and-evidence-oversized before dispatching a call.
        service.work_budgets = replace(service.work_budgets, batch_prompt_bytes=1200)
        self.prompts.clear()
        run = _run_budgeted_discovery(service, request, budget)
        self.assertEqual(
            (run.outcome.diagnostic, run.result.review_status),
            ("partial_coverage", "partial"),
        )
        self.assertTrue(run.analysis_accounted)
        self.assertIsNone(run.result.bounded_work_receipt)
        self.assertEqual(
            run.pending_reasons, ("mandatory-context-and-evidence-oversized",)
        )
        self.assertEqual((run.outcome.provider_calls, len(self.prompts)), (0, 0))

    def test_continuation_shares_one_joint_context_expansion(self):
        self.constrain_planner_window(4)
        request = ReviewRequest(
            diff="".join(
                f"diff --git a/{p} b/{p}\n--- a/{p}\n+++ b/{p}\n@@ -1 +1 @@\n-old\n+"
                + "a" * 700
                + "\n"
                for p in (f"file{i}" for i in range(6))
            ),
            model="fixture",
            work_budget=TotalWorkBudget(max_chunks=6, max_provider_calls=18),
        )
        budget = ResourceBudget.create(limits=request.limits, max_provider_calls=18)
        for first_request, new_window in ((1, False), (2, False), (1, True)):
            with self.subTest(first_request=first_request, new_window=new_window):
                provider = self.context(HEAD_A).service.provider
                service = ReviewService(
                    provider,
                    stages=tuple(
                        Stage(
                            f"s{i}",
                            ("B" * 750 if i == 3 else "") + " Read {diff}",
                            ("summary", "comments"),
                        )
                        for i in range(4)
                    ),
                    work_budgets=ReviewWorkBudgets(
                        mode="unified", batch_prompt_bytes=4000
                    ),
                )
                requested = {}
                bridges = []

                def respond(call):
                    paths = re.findall(
                        r"^\+\+\+ b/(file\d+)$", call.prompt, re.MULTILINE
                    )
                    response = {"summary": "Checked.", "comments": []}
                    if (
                        passes.call_count >= first_request
                        and passes.call_count not in requested
                        and len(paths) >= 2
                    ):
                        requested[passes.call_count] = tuple(paths[:2])
                        response["context_requests"] = [
                            {
                                "kind": "joint",
                                "reference": paths[0],
                                "required_paths": [paths[1]],
                                "reason": "Review these changed files together.",
                            }
                        ]
                    return ProviderResponse(json.dumps(response), "fixture")

                def observe(plan, **kwargs):
                    execution = execute_plan(plan, **kwargs)
                    for item in execution.completed:
                        if any(
                            key.startswith("bridge:")
                            for key in item.batch.requirement_ids
                        ):
                            bridges.append(
                                (passes.call_count, tuple(sorted(item.batch.paths)))
                            )
                    return execution

                with (
                    mock.patch.object(service, "run", wraps=service.run) as passes,
                    mock.patch.object(provider, "complete", side_effect=respond),
                    mock.patch(
                        "review_sensei.discovery_work.execute_plan", side_effect=observe
                    ),
                ):
                    if new_window:
                        window = BatchWindow(120_000, lambda: 0.0, 18)
                        _, _, _, checkpoint = run_batch_pass(
                            service, request, budget, window
                        )
                        self.assertTrue(checkpoint.expansion_used)
                        run, _, _, _ = run_batch_pass(
                            service,
                            request,
                            budget,
                            replace(window, prior=checkpoint, new_allowance=True),
                        )
                    else:
                        run = _run_budgeted_discovery(service, request, budget)
                self.assertEqual(bridges, [(first_request, requested[first_request])])
                self.assertLessEqual(run.outcome.provider_calls, 18)
                if first_request == 1:
                    self.assertIn(2, requested)
                    self.assertIn("scope-expansion-pending", run.pending_reasons)
                    self.assertEqual(run.result.review_status, "partial")

    def test_cargo_lock_only_batch_publishes_after_the_raw_hunk_is_reviewed(self):
        self.single_stage = True
        original = self.context(HEAD_A)
        path = "src-tauri/Cargo.lock"
        diff = (
            f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
            '@@ -1,3 +1,3 @@\n name = "fixture"\n'
            '-version = "1.0.0"\n+version = "1.0.1"\n'
            f'-checksum = "{"a" * 64}"\n+checksum = "{"b" * 64}"\n'
        )
        batch = replace(
            original.planned_batches[0],
            diff_text=diff,
            diff_sha256=canonical_sha256(diff),
            prompt_bytes=len(diff.encode()),
            paths=(path,),
            primary_hunk_ids=(path,),
            parent_hunk_ids=(path,),
        )
        inventory = (
            {
                "path": path,
                "status": "modified",
                "disposition": "text",
                "hunk_ids": [path],
            },
        )
        context = replace(
            original,
            service=ReviewService(
                original.service.provider, stages=original.service.stages
            ),
            inventory=inventory,
            inventory_sha256=canonical_sha256(inventory),
            planned_batches=(batch,),
            all_expected_hunk_ids=(path,),
            combined_diff_sha256=canonical_sha256((diff,)),
        )
        out = self.run_pilot(
            replace(self.config, fresh_analysis_context_loader=lambda: context)
        )
        self.assertEqual(out.status, "completed", out.diagnostic)
        self.assertEqual(len(self.prompts), 1)
        self.assertIn(diff, self.prompts[0])
        self.assertEqual(len(self.checkpoints(BatchOutputRecord)), 1)
        self.assertEqual(len(self.pr.reviews), 1)
        self.assertEqual(self.pr.reviews[0]["commit_id"], HEAD_A)

    def test_unused_first_stage_calls_fund_the_longer_stage_without_duplicate_evidence(
        self,
    ):
        self.provider_calls_budget = 6
        out = self.run_pilot(self.config)
        self.assertEqual(
            (out.status, out.model_calls_started), ("completed", 6), out.diagnostic
        )
        self.assertEqual(len(self.prompts), 6)
        self.assertEqual(len(self.pr.reviews), 1)
        self.assertFalse(self.checkpoints(BatchAttemptRecord))
        self.assertEqual(
            [
                (record.batch_id, record.provider_calls)
                for record, _ in self.checkpoints(BatchOutputRecord)
            ],
            [("batch-0", 2), ("batch-1", 4)],
        )
        for path in ("file0", "file1", "file2"):
            self.assertEqual(
                sum(f"+++ b/{path}" in prompt for prompt in self.prompts), 2
            )

    def test_funded_remaining_scope_finishes_once_inside_the_original_budget(self):
        self.constrain_planner_window(2)
        out = self.run_pilot(self.config)
        self.assertEqual(out.status, "completed", out.diagnostic)
        self.assertEqual(out.model_calls_started, 7)
        self.assertEqual(len(self.prompts), 7)
        self.assertEqual(len(self.pr.reviews), 1)
        outputs = self.checkpoints(BatchOutputRecord)
        self.assertEqual(
            [(r.batch_id, r.provider_calls) for r, _ in outputs],
            [("batch-0", 2), ("batch-1", 2)],
        )
        self.assertEqual(
            [
                (r.batch_id, r.provider_calls)
                for r, _ in self.checkpoints(BatchAttemptRecord)
            ],
            [("batch-1", 3)],
        )
        self.assertIn("3 diff hunks", outputs[1][1])
        self.assertEqual(
            [item["body"] for item in outputs[1][0].findings], ["Retain this finding."]
        )
        self.assertEqual(self.pr.reviews[0]["commit_id"], HEAD_A)
        for prompt in self.prompts[-2:]:
            self.assertIn("+++ b/file2", prompt)
            self.assertNotIn("+++ b/file0", prompt)
            self.assertNotIn("+++ b/file1", prompt)
            self.assertNotIn("+++ b/first", prompt)

    def test_invalid_output_records_cause_blocks_same_head_and_new_head_starts_fresh(
        self,
    ):
        self.invalid = True
        out = self.run_pilot(self.config)
        self.assertEqual(out.status, "hold")
        self.assertEqual(out.diagnostic, "v6_batch_partial:invalid_provider_output")
        self.assertEqual(self.pr.reviews, [])
        ((attempt, caption),) = self.checkpoints(BatchAttemptRecord)
        self.assertEqual(attempt.status, "incomplete")
        self.assertEqual(
            attempt.provider_calls
            + sum(r.provider_calls for r, _ in self.checkpoints(BatchOutputRecord)),
            len(self.prompts),
        )
        self.assertIn("provider response", caption)
        self.assertNotIn("invalid fixture output", caption)
        self.assertFalse(self.checkpoints(DurableHoldRecord))
        calls_before = len(self.prompts)
        again = self.run_pilot(replace(self.config, run_attempt=2))
        self.assertEqual(again.status, "hold")
        self.assertEqual(len(self.prompts), calls_before)
        self.assertFalse(self.checkpoints(DurableHoldRecord))
        other = self.run_pilot(
            replace(self.config, operation_id="verify-same-head", run_id=102)
        )
        self.assertEqual(other.status, "hold")
        self.assertEqual(len(self.prompts), calls_before)
        self.invalid = False
        self.pr.head_sha = "e" * 40
        self.store.live_head_sha = self.pr.head_sha
        fresh = self.run_pilot(
            replace(
                self.config,
                head_sha=self.pr.head_sha,
                operation_id="partial-review-b",
                run_id=101,
            )
        )
        self.assertEqual(fresh.status, "completed", fresh.diagnostic)
        self.assertEqual(len(self.prompts) - calls_before, 6)
        self.assertEqual(len(self.pr.reviews), 1)

    def test_legacy_partial_marker_alone_cannot_settle_an_old_writer_hold(
        self,
    ):
        for matched in (True, False):
            with self.subTest(matched=matched):
                self.setUp()
                self.invalid = True
                self.assertEqual(self.run_pilot(self.config).status, "hold")
                ((attempt, _),) = self.checkpoints(BatchAttemptRecord)
                ((owner, _),) = self.checkpoints(OwnerMarkerRecord)
                historical = replace(
                    attempt,
                    record_id="historical-attempt",
                    status="partial",
                    diagnostic="v6_batch_incomplete_coverage",
                )
                for comment in self.pr.comments:
                    if attempt in extract_v6_record_markers(comment["body"]):
                        comment["body"] = format_v6_record_marker(historical)
                hold = DurableHoldRecord(
                    record_id=f"hold:{owner.operation_id}:{owner.generation}:{owner.lease_epoch}",
                    operation_id=owner.operation_id,
                    slot_key=owner.slot_key,
                    generation=owner.generation,
                    lease_epoch=owner.lease_epoch,
                    pr_head_sha=owner.pr_head_sha,
                    reason_code=historical.diagnostic,
                    missing_evidence=(
                        f"batch_attempt:{historical.batch_id}:attempt:{historical.attempt}:calls:{historical.provider_calls if matched else historical.provider_calls + 1}:status:partial",
                    ),
                    held_at=owner.acquired_at,
                )
                self.pr.add_comment(format_v6_record_marker(hold))
                self.invalid = False
                self.store.live_head_sha = self.pr.head_sha = "e" * 40
                prior_calls = len(self.prompts)
                out = self.run_pilot(
                    replace(
                        self.config,
                        head_sha=self.pr.head_sha,
                        operation_id="partial-review-b",
                        run_id=101,
                    )
                )
                self.assertEqual(out.status, "hold", out.diagnostic)
                self.assertEqual(len(self.prompts) - prior_calls, 0)
                self.assertEqual(len(self.pr.reviews), 0)

    def test_terminal_analysis_partial_still_saves_untouched_outer_batch(self):
        self.invalid = True
        self.invalid_path = "+++ b/first"
        self.provider_calls_budget = 10
        initial = self.run_pilot(self.config)
        self.assertEqual(initial.status, "hold")
        self.assertEqual(initial.diagnostic, "v6_batch_partial:invalid_provider_output")
        outputs = self.checkpoints(BatchOutputRecord)
        self.assertEqual([r.batch_id for r, _ in outputs], ["batch-1"])
        self.assertEqual(self.pr.reviews, [])
        self.assertLessEqual(len(self.prompts), 10)
        before = len(self.prompts)
        self.run_pilot(replace(self.config, run_attempt=2))
        self.assertEqual(len(self.prompts), before)
        self.assertEqual(len(self.checkpoints(BatchOutputRecord)), 1)

    def test_remaining_without_coverage_leaves_next_push_eligible_for_full_review(self):
        empty = self.run_pilot(replace(self.config, review_remaining=True))
        self.assertEqual(empty.diagnostic, "v6_remaining_requires_retained_coverage")
        self.assertFalse(self.prompts)
        self.assertFalse(self.checkpoints(DurableHoldRecord))
        self.store.live_head_sha = self.pr.head_sha = "e" * 40
        out = self.run_pilot(
            replace(
                self.config,
                head_sha=self.pr.head_sha,
                operation_id="next-push",
                run_id=101,
            )
        )
        self.assertEqual(
            (out.status, out.model_calls_started), ("completed", 6), out.diagnostic
        )

    def test_one_call_short_withholds_publication_at_original_limit(self):
        self.provider_calls_budget = 5
        out = self.run_pilot(self.config)
        self.assertEqual(out.status, "hold")
        self.assertEqual(len(self.prompts), 5)
        self.assertEqual(out.operation_model_calls_total, 5)
        self.assertEqual(self.pr.reviews, [])
        self.assertEqual(
            [r.batch_id for r, _ in self.checkpoints(BatchOutputRecord)], ["batch-0"]
        )

    def test_remaining_without_a_context_or_prior_work_does_not_lock_the_pr(self):
        out = self.run_pilot(
            replace(
                self.config, fresh_analysis_context_loader=None, review_remaining=True
            )
        )
        self.assertEqual(out.diagnostic, "v6_remaining_requires_retained_coverage")
        self.assertEqual(out.model_calls_started, 0)
        self.assertFalse(self.checkpoints(DurableHoldRecord))

    def test_unknown_response_accounting_keeps_writer_hold_after_a_push(self):
        self.uncertain = True
        out = self.run_pilot(self.config)
        self.assertEqual(out.status, "hold")
        self.assertTrue(self.checkpoints(DurableHoldRecord))
        calls = len(self.prompts)
        self.store.live_head_sha = self.pr.head_sha = "e" * 40
        next_head = self.run_pilot(
            replace(
                self.config,
                head_sha=self.pr.head_sha,
                operation_id="next-push",
                run_id=101,
            )
        )
        self.assertEqual(next_head.status, "hold")
        self.assertEqual(len(self.prompts), calls)
        self.assertEqual(self.pr.reviews, [])

    def test_fully_spent_plan_on_one_head_does_not_freeze_the_next_head(self):
        self.provider_calls_budget = 1
        self.single_stage = True
        initial = self.run_pilot(self.config)
        self.assertEqual(initial.diagnostic, "review_provider_call_budget_exhausted")
        self.assertFalse(self.checkpoints(DurableHoldRecord))
        self.assertEqual(len(self.prompts), 1)
        repeated = self.run_pilot(
            replace(self.config, operation_id="verify-same-head", run_id=103)
        )
        self.assertEqual((repeated.status, repeated.model_calls_started), ("hold", 0))
        self.assertEqual(len(self.prompts), 1)
        self.store.live_head_sha = self.pr.head_sha = "e" * 40
        new = self.run_pilot(
            replace(
                self.config,
                head_sha=self.pr.head_sha,
                operation_id="new-head",
                run_id=101,
            )
        )
        self.assertEqual((new.status, new.model_calls_started), ("hold", 1))
        self.assertEqual(len(self.prompts), 2)
        self.assertEqual(self.pr.reviews, [])

    def test_explicit_remaining_reuses_completed_batch_with_its_own_window(self):
        self.invalid = True
        self.assertEqual(self.run_pilot(self.config).status, "hold")
        self.invalid = False
        before = len(self.prompts)
        out = self.run_pilot(
            replace(
                self.config,
                operation_id="explicit-remaining",
                run_id=103,
                review_remaining=True,
            )
        )
        self.assertEqual(out.status, "completed", out.diagnostic)
        self.assertEqual(len(self.pr.reviews), 1)
        self.assertGreater(len(self.prompts), before)
        self.assertFalse(any("+++ b/first" in p for p in self.prompts[before:]))

    def test_accounted_stops_in_separate_windows_leave_the_next_push_eligible(self):
        self.invalid = True
        stopped = self.run_pilot(self.config)
        remaining = self.run_pilot(
            replace(
                self.config, operation_id="remaining", run_id=103, review_remaining=True
            )
        )
        self.assertEqual(stopped.diagnostic, "v6_batch_partial:invalid_provider_output")
        self.assertEqual(remaining.diagnostic, stopped.diagnostic)
        attempts = [record for record, _ in self.checkpoints(BatchAttemptRecord)]
        self.assertEqual(len({a.operation_id for a in attempts}), 2)
        self.assertEqual({a.batch_id for a in attempts}, {"batch-1"})
        self.assertTrue(all(a.confirmed_analysis_stop for a in attempts))
        calls = len(self.prompts)
        verify = self.run_pilot(replace(self.config, operation_id="verify", run_id=104))
        self.assertEqual(
            (verify.diagnostic, verify.model_calls_started), (stopped.diagnostic, 0)
        )
        self.assertEqual(len(self.prompts), calls)
        self.assertFalse(self.checkpoints(DurableHoldRecord))
        self.assertFalse(self.pr.reviews)
        self.invalid = False
        self.store.live_head_sha = self.pr.head_sha = "e" * 40
        out = self.run_pilot(
            replace(
                self.config, head_sha=self.pr.head_sha, operation_id="push", run_id=105
            )
        )
        self.assertEqual((out.status, out.model_calls_started), ("completed", 6))
        self.assertEqual([r["commit_id"] for r in self.pr.reviews], [self.pr.head_sha])

    def test_interrupted_sibling_stays_held_on_same_head_and_after_push(self):
        for new_head, explicit in ((False, False), (True, False), (False, True)):
            with self.subTest(new_head=new_head, explicit=explicit):
                self.setUp()
                self.invalid = True
                self.invalid_path = "+++ b/first"
                self.provider_calls_budget = 10
                # Exhaust all three corrections on the first batch, then
                # interrupt the same sibling dispatch as the cold replay.
                self.interrupt_after = 7
                with self.assertRaises(InterruptedErrorDuringJob):
                    self.run_pilot(self.config)
                self.assertEqual(len(self.checkpoints(BatchAttemptRecord)), 1)
                self.assertEqual(len(self.prompts), 7)
                self.invalid = False
                self.interrupt_after = None
                if new_head:
                    self.store.live_head_sha = self.pr.head_sha = "e" * 40
                again = self.run_pilot(
                    replace(
                        self.config,
                        operation_id="next-op",
                        head_sha=self.pr.head_sha,
                        run_id=101,
                        review_remaining=explicit,
                    )
                )
                self.assertEqual(again.status, "hold", again.diagnostic)
                self.assertEqual(len(self.prompts), 7)
                self.assertEqual(self.pr.reviews, [])

    def stop_after_next_output(self, config):
        original_handle = self.pr.handle_app

        def interrupt_after_output(call):
            response = original_handle(call)
            payload = call.get("body") or {}
            if call["method"] == "POST" and any(
                isinstance(r, BatchOutputRecord)
                for r in extract_v6_record_markers(payload.get("body", ""))
            ):
                raise InterruptedErrorDuringJob()
            return response

        with mock.patch.object(
            self.pr, "handle_app", side_effect=interrupt_after_output
        ):
            with self.assertRaises(InterruptedErrorDuringJob):
                self.run_pilot(config)

    def test_new_operation_resumes_a_confirmed_output_before_the_next_dispatch(self):
        self.stop_after_next_output(self.config)
        self.assertEqual(len(self.prompts), 2)
        out = self.run_pilot(
            replace(self.config, operation_id="verification", run_id=102)
        )
        self.assertEqual(out.status, "completed", out.diagnostic)
        self.assertEqual((out.model_calls_started, len(self.prompts)), (4, 6))
        self.assertFalse(any("+++ b/first" in p for p in self.prompts[2:]))
        self.assertEqual(len(self.pr.reviews), 1)

    def test_completed_remaining_output_settles_an_earlier_accounted_batch(self):
        self.invalid = True
        self.assertEqual(self.run_pilot(self.config).status, "hold")
        self.invalid = False
        self.stop_after_next_output(
            replace(
                self.config, operation_id="remaining", run_id=103, review_remaining=True
            )
        )
        self.assertFalse(self.pr.reviews)
        self.assertEqual(
            [r.batch_id for r, _ in self.checkpoints(BatchOutputRecord)],
            ["batch-0", "batch-1"],
        )
        out = self.run_pilot(replace(self.config, operation_id="verify", run_id=104))
        self.assertEqual((out.status, out.model_calls_started), ("completed", 0))
        self.assertFalse(self.checkpoints(DurableHoldRecord))
        self.assertEqual([r["commit_id"] for r in self.pr.reviews], [HEAD_A])

    def test_newer_failed_rescan_supersedes_older_output_until_that_batch_completes(
        self,
    ):
        self.provider_calls_budget = 10
        self.stop_after_next_output(self.config)
        self.invalid = True
        self.invalid_path = "+++ b/first"
        rescan = self.run_pilot(
            replace(
                self.config,
                event=GitHubEventKind.ISSUE_COMMENT,
                operation_id="full-rescan",
                run_id=102,
                workflow_operation=WorkflowOperation(
                    HEAD_A, "review", lambda: None, 17, full_rescan=True
                ),
            )
        )
        self.assertEqual(rescan.diagnostic, "v6_batch_partial:invalid_provider_output")
        self.assertEqual(
            [r.batch_id for r, _ in self.checkpoints(BatchOutputRecord)],
            ["batch-0", "batch-1"],
        )
        self.invalid = False
        for cfg in (
            replace(self.config, operation_id="verify", run_id=103),
            replace(self.config, run_attempt=2, run_id=104),
        ):
            out = self.run_pilot(cfg)
            self.assertEqual(
                (out.diagnostic, out.model_calls_started), (rescan.diagnostic, 0)
            )
            self.assertFalse(self.pr.reviews)
            self.assertFalse(self.checkpoints(DurableHoldRecord))
        before = len(self.prompts)
        done = self.run_pilot(
            replace(
                self.config, operation_id="remaining", run_id=105, review_remaining=True
            )
        )
        self.assertEqual((done.status, done.model_calls_started), ("completed", 2))
        self.assertTrue(all("+++ b/first" in p for p in self.prompts[before:]))
        self.assertEqual([r["commit_id"] for r in self.pr.reviews], [HEAD_A])

    def test_remaining_finishes_newer_rescan_after_an_earlier_published_review(self):
        self.provider_calls_budget = 10
        self.assertEqual(self.run_pilot(self.config).status, "completed")
        self.assertEqual(len(self.pr.reviews), 1)
        self.invalid = True
        self.invalid_path = "+++ b/first"
        rescan = self.run_pilot(
            replace(
                self.config,
                event=GitHubEventKind.ISSUE_COMMENT,
                operation_id="rescan-after-publication",
                run_id=102,
                workflow_operation=WorkflowOperation(
                    HEAD_A, "review", lambda: None, 17, full_rescan=True
                ),
            )
        )
        self.assertEqual(rescan.diagnostic, "v6_batch_partial:invalid_provider_output")
        self.invalid = False
        remaining = replace(
            self.config, operation_id="remaining", run_id=103, review_remaining=True
        )
        before = len(self.prompts)
        done = self.run_pilot(remaining)
        self.assertEqual(
            (done.status, done.model_calls_started), ("completed", 2), done.diagnostic
        )
        self.assertTrue(all("+++ b/first" in p for p in self.prompts[before:]))
        review_ids = [r["id"] for r in self.pr.reviews]
        self.assertEqual(len(set(review_ids)), 2)
        for request in (
            replace(remaining, run_attempt=2),
            replace(remaining, operation_id="later", run_id=104),
        ):
            self.assertEqual(self.run_pilot(request).model_calls_started, 0)
            self.assertEqual([r["id"] for r in self.pr.reviews], review_ids)

    def test_remaining_after_publication_uses_only_independently_accounted_plans(self):
        self.provider_calls_budget = 10
        self.assertEqual(self.run_pilot(self.config).status, "completed")
        original_plan, _ = self.checkpoints(BatchPlanRecord)[0]
        legacy = replace(original_plan, record_id="legacy-plan", operation_id="legacy")
        original_output, _ = self.checkpoints(BatchOutputRecord)[-1]
        legacy_output = replace(
            original_output,
            record_id="legacy-output",
            operation_id=legacy.operation_id,
            plan_sha256=canonical_sha256(record_to_dict(legacy)),
        )
        for record in (legacy, legacy_output):
            self.pr.add_comment(format_v6_record_marker(record), is_app=True)
        self.stop_after_next_output(
            replace(
                self.config,
                event=GitHubEventKind.ISSUE_COMMENT,
                operation_id="full-rescan",
                run_id=102,
                workflow_operation=WorkflowOperation(
                    HEAD_A, "review", lambda: None, 17, full_rescan=True
                ),
            )
        )
        before = len(self.prompts)
        out = self.run_pilot(
            replace(
                self.config, operation_id="remaining", run_id=103, review_remaining=True
            )
        )
        self.assertEqual(out.status, "completed", out.diagnostic)
        self.assertGreater(out.model_calls_started, 0)
        new_work = "\n".join(self.prompts[before:])
        self.assertNotIn("+++ b/first", new_work)
        for path in ("file0", "file1", "file2"):
            self.assertIn("+++ b/" + path, new_work)
        self.assertEqual(len(self.pr.reviews), 2)
