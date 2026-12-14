"""Qualify hosted primary-call accounting with same-vendor offline adapters."""

from __future__ import annotations

import json
import re
import unittest
from dataclasses import replace
from unittest.mock import patch

from review_sensei_github.v6_batch_usage import BatchAccounting, BatchUsage
from review_sensei_github.v6_deferred_decision import run_deferred_decision_pass
from review_sensei_github.v6_fresh_analysis import V6PlannedBatch, _compute_hunk_id
from review_sensei_github.v6_recovery_engine import V6RecoveryEngine
from review_sensei_github.v6_recovery_ledger import (
    BatchOutputRecord,
    BatchPlanRecord,
    canonical_sha256,
    format_v6_record_marker,
)

from review_sensei.budgets import ReviewWorkBudgets
from review_sensei.decision_diagnostics import DecisionReason, DecisionUnavailable
from review_sensei.decision_execution import DecisionExecution
from review_sensei.diff import analyze_materialized_file_diff
from review_sensei.errors import ReviewInputError
from review_sensei.models import (
    ProviderRequest,
    ProviderResponse,
    ReviewComment,
    ReviewRequest,
    ReviewResult,
)
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.request_packing import consume_transport, verify_primary
from review_sensei.review_decision import run_decisions
from review_sensei.service import ReviewService
from review_sensei.stages import Stage
from tests.github import test_v6_decision_evidence_and_deferred_pass as decision_fixture
from tests.github import test_v6_partial_batch_progress as pilot_fixture


class _PrimaryProvider(decision_fixture._DummyReviewProvider):
    """Always use the encoded transport and never make a network request."""

    def __init__(self, comment_counts=(), *, retry_first=False):
        super().__init__()
        self.comment_counts = comment_counts
        self.primary_paths: list[str] = []
        self.retry_first = retry_first

    def complete(self, request):
        encoded = self.encode_request(request)
        body, _ = consume_transport(encoded, request.timeout_seconds)
        assert body == request.prompt.encode()
        if request.prompt.startswith("{"):
            if "claim_digest" in json.loads(request.prompt):
                # An inconclusive enforce-mode verifier still consumes a call.
                self.calls.append(request)
                return ProviderResponse("{}", self.name, self.model)
            return super().complete(request)
        path = re.findall(r"(?m)^\+\+\+ b/(src/f\d+\.py)$", request.prompt)[0]
        self.primary_paths.append(path)
        index = int(path.removeprefix("src/f").removesuffix(".py"))
        if self.retry_first and len(self.primary_paths) == 1:
            return ProviderResponse("{", self.name, self.model)
        count = self.comment_counts[index]
        return ProviderResponse(
            json.dumps(
                {
                    "summary": "Checked the assigned change.",
                    "comments": [
                        {
                            "path": path,
                            "line": 1,
                            "side": "RIGHT",
                            "body": f"Check behavior {i} for fixture {index}.",
                        }
                        for i in range(count)
                    ],
                }
            ),
            self.name,
            self.model,
        )


class PrimaryCallBudgetTests(unittest.TestCase):
    def _prepare(self, counts, *, cap=64, next_choice="continue", retry_first=False):
        self.fixture = pilot_fixture.PartialBatchProgressTests()
        self.fixture.setUp()
        base = self.fixture.context(pilot_fixture.HEAD_A)
        settings = decision_fixture._decision_settings()
        provider = _PrimaryProvider(counts, retry_first=retry_first)
        clef = decision_fixture._RecordingClefAdapter(settings, next_choice=next_choice)
        service = ReviewService(
            provider,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=cap),
            work_budgets=ReviewWorkBudgets(mode="unified"),
            decision_provider=clef,
            decision_configuration=settings,
        )
        batches = []
        inventory = []
        for i in range(len(counts)):
            path = f"src/f{i:02}.py"
            diff = (
                f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
                "@@ -1 +1 @@\n-old = 1\n+value = 2\n"
            )
            hunk = analyze_materialized_file_diff(diff).file_records[0].hunks[0]
            hid = _compute_hunk_id(path, hunk)
            batches.append(
                V6PlannedBatch(
                    batch_id=f"batch-{i:03}",
                    diff_text=diff,
                    diff_sha256=canonical_sha256(diff),
                    prompt_bytes=len(diff.encode()),
                    paths=(path,),
                    primary_hunk_ids=(hid,),
                    parent_hunk_ids=(hid,),
                )
            )
            inventory.append(
                {
                    "path": path,
                    "status": "modified",
                    "disposition": "text",
                    "hunk_ids": [hid],
                }
            )
        context = replace(
            base,
            max_provider_calls=cap,
            service=service,
            provider_name=provider.name,
            model_name=provider.model,
            planned_batches=tuple(batches),
            all_expected_hunk_ids=tuple(h for b in batches for h in b.primary_hunk_ids),
            inventory=tuple(inventory),
            inventory_sha256=canonical_sha256(inventory),
            combined_diff_sha256=canonical_sha256([b.diff_sha256 for b in batches]),
            request_window_bytes=49152,
        )
        config = replace(
            self.fixture.config, fresh_analysis_context_loader=lambda: context
        )
        return config, provider, clef

    def _completed(self, count, primary, decision, *, retry=False):
        config, provider, clef = self._prepare(count, retry_first=retry)
        res = self.fixture.run_pilot(config)
        self.assertEqual(res.status, "completed", res.diagnostic)
        self.assertEqual(res.model_calls_started, primary + decision)
        self.assertEqual(res.operation_model_calls_total, primary + decision)
        self.assertEqual(
            (len(provider.primary_paths), len(clef.requests)), (primary, decision)
        )
        ((plan, _),) = self.fixture.checkpoints(BatchPlanRecord)
        self.assertTrue(plan.primary_call_budget)
        outputs = self.fixture.checkpoints(BatchOutputRecord)
        self.assertEqual(len(outputs), len(count))
        usage = outputs[-1][0].accounting.usage
        self.assertEqual(
            (usage.metered_calls, usage.decision_api_calls), (primary, decision)
        )
        return config, provider, clef

    def test_hosted_over_sixty_four_decision_api_calls(self):
        # MAX_QUESTIONS=16; five candidates produce two bounded Clef requests.
        config, _, _ = self._completed([5] * 37, 37, 74)
        replay = self.fixture.run_pilot(replace(config, run_attempt=2))
        self.assertEqual(replay.status, "completed", replay.diagnostic)
        self.assertEqual(replay.model_calls_started, 0)
        self.assertEqual(replay.operation_model_calls_total, 111)

    def test_hosted_724_shape_keeps_reviewing_after_64_total_calls(self):
        self._completed([5] * 6 + [1] * 23 + [0] * 19, 49, 35, retry=True)

    def test_hosted_sixty_fifth_llm_call_never_dispatched(self):
        config, provider, clef = self._prepare([0] * 65)
        res = self.fixture.run_pilot(config)
        self.assertEqual(res.diagnostic, "review_provider_call_budget_exhausted")
        self.assertEqual(res.operation_model_calls_total, 64)
        self.assertEqual(len(provider.primary_paths), 64)
        self.assertFalse(clef.requests)
        self.assertFalse(self.fixture.pr.reviews)

    def test_actual_llm_fallback_cannot_escape_same_primary_cap(self):
        config, provider, clef = self._prepare([1], cap=1, next_choice="verify_further")
        res = self.fixture.run_pilot(config)
        self.assertEqual(res.status, "completed", res.diagnostic)
        self.assertEqual((len(provider.primary_paths), len(clef.requests)), (1, 1))
        self.assertFalse(provider.calls)
        ((output, _),) = self.fixture.checkpoints(BatchOutputRecord)
        self.assertEqual(output.accounting.usage.metered_calls, 1)
        self.assertEqual(output.review_status, "partial")
        self.assertEqual(output.decision_pass["status"], "incomplete")
        self.assertFalse(output.decision_pass["verification_called"])

    def test_completed_llm_fallback_is_a_metered_primary_call(self):
        config, provider, clef = self._prepare([1], cap=2, next_choice="verify_further")
        res = self.fixture.run_pilot(config)
        self.assertEqual(res.status, "completed", res.diagnostic)
        self.assertEqual((len(provider.primary_paths), len(clef.requests)), (1, 1))
        self.assertEqual(len(provider.calls), 1)
        ((output, _),) = self.fixture.checkpoints(BatchOutputRecord)
        self.assertEqual(output.accounting.usage.metered_calls, 2)
        self.assertEqual(output.accounting.usage.decision_api_calls, 1)
        self.assertTrue(output.decision_pass["verification_called"])

    def test_cold_continuation_retains_paid_primary_and_decision_calls(self):
        config, provider, clef = self._prepare([1, 1, 0], cap=2)
        self.fixture.stop_after_next_output(config)
        first_output = self.fixture.checkpoints(BatchOutputRecord)[0][0]
        first_usage = first_output.accounting.usage
        self.assertEqual(
            (first_usage.metered_calls, first_usage.decision_api_calls), (1, 1)
        )
        res = self.fixture.run_pilot(
            replace(config, operation_id="new-writer", run_id=102)
        )
        self.assertEqual(res.diagnostic, "review_provider_call_budget_exhausted")
        self.assertEqual(provider.primary_paths, ["src/f00.py", "src/f01.py"])
        self.assertEqual(len(clef.requests), 2)

    def test_legacy_accounted_operation_keeps_its_combined_cap(self):
        config, provider, clef = self._prepare([1, 1, 0], cap=2)
        ensure = V6RecoveryEngine._ensure_pr_batch_plan

        def old_policy(engine, **kwargs):
            return ensure(engine, **{**kwargs, "primary_call_budget": False})

        with patch.object(V6RecoveryEngine, "_ensure_pr_batch_plan", old_policy):
            self.fixture.stop_after_next_output(config)
        ((plan, _),) = self.fixture.checkpoints(BatchPlanRecord)
        self.assertFalse(plan.primary_call_budget)
        self.assertNotIn(
            "decision_api_calls",
            self.fixture.checkpoints(BatchOutputRecord)[0][0].accounting.to_document()[
                "usage"
            ],
        )
        res = self.fixture.run_pilot(
            replace(config, operation_id="new-writer", run_id=102)
        )
        self.assertEqual(res.diagnostic, "review_provider_call_budget_exhausted")
        self.assertEqual(provider.primary_paths, ["src/f00.py"])
        self.assertEqual(len(clef.requests), 1)

    def _change_decision_counter(self, calls):
        ((original, _),) = self.fixture.checkpoints(BatchOutputRecord)
        altered = replace(
            original,
            accounting=replace(
                original.accounting,
                usage=replace(original.accounting.usage, decision_api_calls=calls),
            ),
        )
        for row in self.fixture.pr.comments:
            if original in pilot_fixture.extract_v6_record_markers(row["body"]):
                row["body"] = format_v6_record_marker(altered)
                return
        self.fail("missing output marker")

    def test_missing_stage_disagrees_with_authenticated_plan_and_stops(self):
        config, provider, clef = self._prepare([1, 0], cap=2)
        self.fixture.stop_after_next_output(config)
        self._change_decision_counter(None)
        res = self.fixture.run_pilot(
            replace(config, operation_id="new-writer", run_id=102)
        )
        self.assertEqual(res.diagnostic, "ambiguous_batch_inference_outcome")
        self.assertEqual(len(provider.primary_paths), 1)
        self.assertEqual(len(clef.requests), 1)

    def test_replay_cannot_reclassify_discovery_or_verification_as_decision(self):
        for cap, choice in ((1, "continue"), (2, "verify_further")):
            with self.subTest(choice=choice):
                config, provider, clef = self._prepare(
                    [1, 0], cap=cap, next_choice=choice
                )
                self.fixture.stop_after_next_output(config)
                ((out, _),) = self.fixture.checkpoints(BatchOutputRecord)
                self.assertEqual(out.accounting.usage.metered_calls, cap)
                self.assertEqual(out.decision_pass["calls"], cap)
                self._change_decision_counter(2)
                res = self.fixture.run_pilot(
                    replace(config, operation_id="new-writer", run_id=102)
                )
                self.assertEqual(res.status, "hold", res.diagnostic)
                self.assertEqual(provider.primary_paths, ["src/f00.py"])
                self.assertEqual(len(clef.requests), 1)
                self.assertFalse(self.fixture.pr.reviews)

    def test_partitioned_decision_receipt_checks_the_batch_charge(self):
        for corrupt in (False, True):
            with self.subTest(corrupt=corrupt):
                config, provider, clef = self._prepare([150, 0], cap=3)
                self.fixture.stop_after_next_output(config)
                ((out, _),) = self.fixture.checkpoints(BatchOutputRecord)
                self.assertTrue(out.summary.startswith("__partitioned__:"))
                self.assertIsNone(out.decision_pass)
                if corrupt:
                    self._change_decision_counter(len(clef.requests) - 1)
                res = self.fixture.run_pilot(replace(config, run_attempt=2))
                self.assertEqual(
                    res.status, "hold" if corrupt else "completed", res.diagnostic
                )
                self.assertEqual(len(provider.primary_paths), 1 if corrupt else 2)

    def test_missing_final_counter_holds_before_publication(self):
        config, _, _ = self._prepare([1], cap=1)
        self.fixture.stop_after_next_output(config)
        self._change_decision_counter(None)
        res = self.fixture.run_pilot(replace(config, run_attempt=2))
        self.assertEqual(res.diagnostic, "v6_batch_accounting_unverified")
        self.assertEqual(res.model_calls_started, 0)
        self.assertFalse(self.fixture.pr.reviews)

    def test_observed_evidence_does_not_require_internal_cost_tags(self):
        config, _, _ = self._prepare([0], cap=1)
        context = config.fresh_analysis_context_loader()
        observed = ("diff:sha256:" + context.combined_diff_sha256,) + tuple(
            f"v6:{key}:{getattr(context, key)}"
            for key in (
                "base_sha",
                "merge_base_sha",
                "inventory_sha256",
                "policy_digest",
                "configuration_digest",
            )
        )
        res = self.fixture.run_pilot(
            replace(config, observed_evidence_digests=observed)
        )
        self.assertEqual(res.status, "completed", res.diagnostic)


class DeferredPrimaryCallBudgetTests(unittest.TestCase):
    def _deferred_pass(self, *, enforce=False, candidates=1):
        settings = decision_fixture._decision_settings(
            verdict_mode="enforce" if enforce else None
        )
        clef = decision_fixture._RecordingClefAdapter(
            settings,
            next_choice="continue" if enforce else "verify_further",
            evidence_choice="contradicted" if enforce else "supported",
        )
        provider = _PrimaryProvider()
        budget = ResourceBudget.create(max_provider_calls=64)
        service = ReviewService(
            provider,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=budget,
            decision_provider=clef,
            decision_configuration=settings,
        )
        context, plan_sha = decision_fixture._build_two_batch_split_context(
            service=service
        )
        context = replace(
            context, request_window_bytes=49152, exception_eligible=enforce
        )
        now = 1000.0
        deadline = 1_600_000
        original = tuple(
            run_decisions(
                ReviewRequest(
                    diff=batch.diff_text,
                    repository=f"{context.owner}/{context.repo}",
                    base_sha=context.merge_base_sha,
                    head_sha=context.head_sha,
                    decision_whole_diff_paths=(),
                ),
                ReviewResult(
                    "Original batch",
                    tuple(
                        ReviewComment(
                            path=batch.paths[0],
                            side="FILE",
                            line=None,
                            body=f"Check full file symptom {i} {j}.",
                            blocking=enforce,
                            effective_blocking=enforce,
                        )
                        for j in range(candidates)
                    ),
                    provider.name,
                    review_status="complete",
                ),
                provider=clef,
                review_provider=provider,
                settings=settings,
                tracker=ResourceBudgetTracker(budget, monotonic=lambda: now),
                wall_clock_ms=lambda: int(now * 1000),
                outer_deadline_ms=deadline,
            )
            for i, batch in enumerate(context.planned_batches)
        )
        self.assertFalse(clef.requests)
        self.assertFalse(provider.calls)
        parts = []

        def run():
            return run_deferred_decision_pass(
                context=context,
                plan_sha256=plan_sha,
                operation_id="route-accounted-deferred",
                batch_results=original,
                outputs_by_id=None,
                remaining_review_calls=1,
                verify_deadline_ms=deadline,
                now_fn=lambda: now,
                existing_parts=parts,
                persist_part=lambda record: parts.append(record) or len(parts),
                primary_usage=BatchUsage(provider_calls=63, decision_api_calls=0),
            )

        return run, parts, provider, clef

    def test_mixed_decision_replay_cannot_erase_a_verifier(self):
        run, parts, provider, clef = self._deferred_pass(enforce=True, candidates=2)
        self.assertIsNone(run().hold_blocker)
        self.assertEqual((len(clef.requests), len(provider.calls)), (2, 1))
        index = next(
            i for i, p in enumerate(parts) if p.part_payload["kind"] == "outcome"
        )
        first = parts[index]
        payload = first.part_payload
        charge = payload["actual_charge"]
        self.assertEqual((charge["calls"], charge["primary_calls"]), (2, 1))
        self.assertTrue(payload["verification_called"])
        left, right = payload["candidate_updates"]
        self.assertEqual(left["attempt_ids"], right["attempt_ids"])
        # Restart after only the first group. Its verifier spent the 64th LLM call.
        del parts[index + 1 :]
        replay = run()
        self.assertIsNone(replay.hold_blocker)
        self.assertEqual((replay.new_calls, len(provider.calls)), (1, 1))
        del parts[index + 1 :]
        for change in (
            {"actual_charge": {**charge, "primary_calls": 0}},
            {"actual_charge": {**charge, "calls": 3}},
            {"verification_called": False},
            {"candidate_updates": [left, {**right, "attempt_ids": [[]]}]},
        ):
            with self.subTest(field=next(iter(change))):
                parts[index] = replace(first, part_payload={**payload, **change})
                invalid = run()
                self.assertEqual(
                    invalid.hold_blocker, "v6_deferred_decision_checkpoint_unverified"
                )
                self.assertEqual(invalid.new_calls, 0)
                self.assertEqual((len(clef.requests), len(provider.calls)), (3, 1))

    def test_durable_route_charges_allow_decision_but_not_a_second_verifier(self):
        run, parts, provider, clef = self._deferred_pass()
        outcome = run()
        self.assertIsNone(outcome.hold_blocker)
        self.assertEqual((outcome.new_calls, outcome.primary_calls), (3, 1))
        self.assertEqual((len(clef.requests), len(provider.calls)), (2, 1))
        charges = [
            (
                row.part_payload["request_kind"],
                row.part_payload["actual_charge"]["primary_calls"],
            )
            for row in parts
            if row.part_payload["kind"] == "outcome"
        ]
        self.assertEqual(
            charges, [("decision", 0), ("verification", 1), ("decision", 0)]
        )
        replay = run()
        self.assertIsNone(replay.hold_blocker)
        self.assertEqual(
            (replay.new_calls, replay.replayed_calls, replay.primary_calls), (0, 3, 1)
        )
        self.assertEqual((len(clef.requests), len(provider.calls)), (2, 1))
        for index, record in enumerate(parts):
            if (
                record.part_payload.get("request_kind") == "verification"
                and record.part_payload.get("kind") == "outcome"
            ):
                modified = dict(record.part_payload)
                modified["actual_charge"] = {
                    **modified["actual_charge"],
                    "primary_calls": 0,
                }
                parts[index] = replace(record, part_payload=modified)
                break
        invalid = run()
        self.assertEqual(
            invalid.hold_blocker, "v6_deferred_decision_checkpoint_unverified"
        )
        self.assertEqual(invalid.new_calls, 0)
        self.assertEqual((len(clef.requests), len(provider.calls)), (2, 1))


class RequestRouteBudgetTests(unittest.TestCase):
    def test_same_vendor_verifier_is_primary_and_decision_api_still_runs(self):
        now = [0.0]
        tracker = ResourceBudgetTracker(
            ResourceBudget.create(max_provider_calls=1),
            monotonic=lambda: now[0],
        )
        tracker.count_decision_api_against_call_limit = False
        settings = decision_fixture._decision_settings(max_calls=8)
        provider = _PrimaryProvider()
        request = ProviderRequest(
            prompt='{"candidates":[]}', model=provider.model, max_response_bytes=8192
        )
        work = DecisionExecution(tracker, settings, 1)
        self.assertEqual(verify_primary(provider, request, work), "{}")
        with self.assertRaises(DecisionUnavailable) as blocked:
            verify_primary(provider, request, work)
        self.assertEqual(blocked.exception.reason, DecisionReason.BUDGET)
        self.assertEqual(len(provider.calls), 1)
        self.assertEqual(work.execute("{}", lambda *_: "{}"), "{}")
        self.assertEqual(
            (tracker.metered_provider_calls, tracker.decision_api_calls), (1, 1)
        )
        now[0] = 600.0
        with self.assertRaises(DecisionUnavailable) as deadline:
            work.execute("{}", lambda *_: self.fail("expired attempt dispatched"))
        self.assertEqual(deadline.exception.reason, DecisionReason.DEADLINE)
        self.assertEqual(tracker.provider_calls, 2)

    def test_byte_and_per_pass_call_limits_are_preserved(self):
        tracker = ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=1))
        tracker.count_decision_api_against_call_limit = False
        tracker.record_call("{}")
        work = DecisionExecution(
            tracker,
            decision_fixture._decision_settings(max_calls=1),
            1,
            total_input_limit=6,
        )
        self.assertEqual(work.execute("{}", lambda *_: "{}"), "{}")
        with self.assertRaises(DecisionUnavailable):
            work.execute("{}", lambda *_: self.fail("second per-pass call dispatched"))
        other = DecisionExecution(
            tracker, decision_fixture._decision_settings(), 1, total_input_limit=6
        )
        with self.assertRaises(DecisionUnavailable):
            other.execute(
                '{"n":1}', lambda *_: self.fail("over-budget input dispatched")
            )
        self.assertEqual(tracker.provider_calls, 2)

    def test_replay_cannot_move_a_paid_call_out_of_the_primary_bucket(self):
        before = BatchAccounting(
            1000, BatchUsage(provider_calls=2, decision_api_calls=0, input_bytes=20)
        )
        rewritten = BatchUsage(provider_calls=3, decision_api_calls=2, input_bytes=50)
        with self.assertRaises(ReviewInputError):
            before.usage.require_successor(rewritten, new_calls=1)
        self.assertEqual(BatchAccounting.from_document(before.to_document()), before)
        altered = before.to_document()
        altered["usage"]["prompt_bytes"] = None
        with self.assertRaises(ReviewInputError):
            BatchAccounting.from_document(altered)
        with self.assertRaises(ReviewInputError):
            BatchUsage(provider_calls=65)
        self.assertEqual(
            BatchUsage(provider_calls=160, decision_api_calls=96).metered_calls, 64
        )
