"""Exercise the hosted reserve with scripted GitHub and provider transports."""

from __future__ import annotations

import unittest
from dataclasses import replace
from unittest.mock import patch

from review_sensei_github.v6_recovery_ledger import (
    BatchOutputRecord,
    BatchPlanRecord,
    canonical_sha256,
)

from review_sensei.service import ReviewService
from tests import test_v6_primary_call_budget as pilot


class HostedProviderCallReserveTests(unittest.TestCase):
    def _prepare(self, counts, *, cap=1, reserve=1, **kwargs):
        fixture = pilot.PrimaryCallBudgetTests()
        config, provider, clef = fixture._prepare(counts, cap=cap, **kwargs)
        self.runner = fixture.fixture
        self.summaries = []
        context = replace(
            config.fresh_analysis_context_loader(), provider_call_reserve=reserve
        )
        config = replace(
            config,
            fresh_analysis_context_loader=lambda: context,
            step_summary_sink=self.summaries.append,
        )
        return config, provider, clef

    def _warnings(self):
        return [s for s in self.summaries if "Provider call reserve" in s]

    def test_ninety_sixth_primary_call_runs_but_ninety_seventh_holds(self):
        config, provider, clef = self._prepare([0] * 97, cap=64, reserve=32)
        result = self.runner.run_pilot(config)
        self.assertEqual(result.diagnostic, "review_provider_call_budget_exhausted")
        self.assertEqual(result.operation_model_calls_total, 96)
        self.assertEqual(len(provider.primary_paths), 96)
        self.assertFalse(clef.requests)
        self.assertFalse(self.runner.pr.reviews)
        (warning,) = self._warnings()
        self.assertIn(
            "used 32 of 32 extra primary calls (base 64, total 96 of 96)", warning
        )
        replay = self.runner.run_pilot(replace(config, run_attempt=2))
        self.assertEqual(replay.model_calls_started, 0)
        self.assertEqual(len(provider.primary_paths), 96)
        self.assertEqual(self._warnings(), [warning])

    def test_structural_retry_spends_reserve_once(self):
        config, provider, _ = self._prepare([0], retry_first=True)
        result = self.runner.run_pilot(config)
        self.assertEqual(result.status, "completed", result.diagnostic)
        self.assertEqual(provider.primary_paths, ["src/f00.py"] * 2)
        ((plan, _),) = self.runner.checkpoints(BatchPlanRecord)
        self.assertEqual((plan.max_provider_calls, plan.provider_call_reserve), (1, 1))
        (warning,) = self._warnings()
        self.assertIn("used 1 of 1 extra primary calls (base 1, total 2 of 2)", warning)
        replay = self.runner.run_pilot(replace(config, run_attempt=2))
        self.assertEqual((replay.status, replay.model_calls_started), ("completed", 0))
        self.assertEqual(self._warnings(), [warning])

    def test_decision_api_never_consumes_reserve_but_llm_verification_does(self):
        for count, choice, api_calls, verifiers in (
            (5, "continue", 2, 0),
            (1, "verify_further", 1, 1),
        ):
            with self.subTest(choice=choice):
                config, provider, clef = self._prepare([count], next_choice=choice)
                result = self.runner.run_pilot(config)
                self.assertEqual(result.status, "completed", result.diagnostic)
                self.assertEqual(len(clef.requests), api_calls)
                self.assertEqual(len(provider.calls), verifiers)
                ((output, _),) = self.runner.checkpoints(BatchOutputRecord)
                usage = output.accounting.usage
                self.assertEqual(
                    (usage.metered_calls, usage.decision_api_calls),
                    (1 + verifiers, api_calls),
                )
                self.assertEqual(len(self._warnings()), verifiers)

    def test_cold_resume_retains_paid_base_and_only_spends_one_extra_call(self):
        config, provider, clef = self._prepare([1, 1, 0])
        self.runner.stop_after_next_output(config)
        self.assertFalse(self._warnings())
        result = self.runner.run_pilot(
            replace(config, operation_id="new-writer", run_id=102)
        )
        self.assertEqual(result.diagnostic, "review_provider_call_budget_exhausted")
        self.assertEqual(provider.primary_paths, ["src/f00.py", "src/f01.py"])
        self.assertEqual(len(clef.requests), 2)
        (warning,) = self._warnings()
        self.assertIn("used 1 of 1 extra primary calls (base 1, total 2 of 2)", warning)

    def test_unpacked_review_cannot_use_a_configured_reserve(self):
        config, provider, _ = self._prepare([0, 0], reserve=32)
        context = replace(
            config.fresh_analysis_context_loader(), request_window_bytes=None
        )
        result = self.runner.run_pilot(
            replace(config, fresh_analysis_context_loader=lambda: context)
        )
        self.assertEqual(result.diagnostic, "review_provider_call_budget_exhausted")
        ((plan, _),) = self.runner.checkpoints(BatchPlanRecord)
        self.assertFalse(plan.primary_call_budget)
        self.assertEqual(plan.provider_call_reserve, 0)
        self.assertEqual(provider.primary_paths, ["src/f00.py"])
        self.assertFalse(self._warnings())

    def test_cold_writer_cannot_increase_the_authenticated_plan_allowance(self):
        for reserve in (0, 1):
            with self.subTest(reserve=reserve):
                config, provider, _ = self._prepare([0, 0, 0], reserve=reserve)
                self.runner.stop_after_next_output(config)
                # Even a loader reporting a larger allowance under the same
                # identity must defer to the recorded plan.
                context = replace(
                    config.fresh_analysis_context_loader(),
                    max_provider_calls=64,
                    provider_call_reserve=32,
                )
                result = self.runner.run_pilot(
                    replace(
                        config,
                        operation_id="new-writer",
                        run_id=102,
                        fresh_analysis_context_loader=lambda: context,
                    )
                )
                self.assertEqual(
                    result.diagnostic, "review_provider_call_budget_exhausted"
                )
                self.assertEqual(len(provider.primary_paths), 1 + reserve)
                self.assertEqual(len(self._warnings()), reserve)
                self.assertEqual(
                    [
                        (plan.max_provider_calls, plan.provider_call_reserve)
                        for plan, _ in self.runner.checkpoints(BatchPlanRecord)
                    ],
                    [(1, reserve), (1, reserve)],
                )

    def test_remaining_work_grant_is_base_only(self):
        config, provider, _ = self._prepare([0] * 4)
        result = self.runner.run_pilot(config)
        self.assertEqual(result.diagnostic, "review_provider_call_budget_exhausted")
        remaining = self.runner.run_pilot(
            replace(config, operation_id="remaining", run_id=103, review_remaining=True)
        )
        self.assertEqual(remaining.diagnostic, "review_provider_call_budget_exhausted")
        self.assertEqual(len(provider.primary_paths), 3)
        self.assertEqual(len(self._warnings()), 1)
        self.assertEqual(
            [
                plan.provider_call_reserve
                for plan, _ in self.runner.checkpoints(BatchPlanRecord)
            ],
            [1, 0],
        )

    def test_changed_configuration_cannot_restart_paid_batch(self):
        for old, new in ((0, 1), (1, 32), (1, 0)):
            for takeover in (False, True):
                with self.subTest(old=old, new=new, takeover=takeover):
                    config, provider, _ = self._prepare([0, 0], reserve=old)
                    self.runner.stop_after_next_output(config)
                    changed = replace(
                        config.fresh_analysis_context_loader(),
                        provider_call_reserve=new,
                        configuration_digest="9" * 64,
                    )
                    resume = replace(
                        config,
                        configuration_digest=changed.configuration_digest,
                        fresh_analysis_context_loader=lambda: changed,
                        run_attempt=2,
                    )
                    if takeover:
                        resume = replace(resume, operation_id="new-writer", run_id=102)
                    result = self.runner.run_pilot(resume)
                    self.assertEqual(
                        result.diagnostic, "ambiguous_batch_inference_outcome"
                    )
                    self.assertEqual(provider.primary_paths, ["src/f00.py"])
                    self.assertFalse(self._warnings())

    def test_remaining_work_can_resume_a_partial_packed_checkpoint(self):
        config, provider, _ = self._prepare([0, 0, 0])
        context = config.fresh_analysis_context_loader()
        # One outer batch, three independently reviewable discovery chunks.
        batches = context.planned_batches
        diff = "".join(batch.diff_text for batch in batches)
        joined = replace(
            batches[0],
            diff_text=diff,
            diff_sha256=canonical_sha256(diff),
            prompt_bytes=len(diff.encode()),
            paths=tuple(batch.paths[0] for batch in batches),
            primary_hunk_ids=context.all_expected_hunk_ids,
            parent_hunk_ids=context.all_expected_hunk_ids,
        )
        service = ReviewService(
            provider,
            stages=context.service.stages,
            budget=context.service.budget,
            work_budgets=replace(context.service.work_budgets, batch_diff_bytes=150),
        )
        context = replace(context, planned_batches=(joined,), service=service)
        config = replace(config, fresh_analysis_context_loader=lambda: context)
        first = self.runner.run_pilot(config)
        self.assertEqual(first.diagnostic, "v6_batch_partial:provider-call-budget")
        self.assertEqual(first.model_calls_started, 2)
        remaining = self.runner.run_pilot(
            replace(config, operation_id="remaining", run_id=103, review_remaining=True)
        )
        self.assertEqual(remaining.status, "completed", remaining.diagnostic)
        self.assertEqual(remaining.model_calls_started, 1)
        self.assertEqual(provider.primary_paths, list(joined.paths))
        self.assertEqual(len(self._warnings()), 1)

    def test_deferred_verification_reports_only_new_primary_charges(self):
        run_pass = pilot.run_deferred_decision_pass
        for enforce in (False, True):
            with self.subTest(enforce=enforce):
                run, _, provider, clef = (
                    pilot.DeferredPrimaryCallBudgetTests()._deferred_pass(
                        enforce=enforce
                    )
                )
                totals = []

                def report(**kwargs):
                    kwargs["primary_usage"] = replace(
                        kwargs["primary_usage"], provider_calls=64
                    )
                    return run_pass(**kwargs, on_primary_usage=totals.append)

                with patch.object(pilot, "run_deferred_decision_pass", report):
                    self.assertIsNone(run().hold_blocker)
                    self.assertEqual(run().new_calls, 0)
                self.assertEqual((len(provider.calls), len(clef.requests)), (1, 2))
                self.assertEqual(totals, [65])
