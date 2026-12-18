"""Public review boundaries for the optional independent correctness call."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from review_sensei.budgets import ReviewWorkBudgets
from review_sensei.direct_correctness import SCOPE, STAGE
from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ProviderResponse, ReviewRequest, ReviewResult
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.request_gateway import (
    BoundedInMemoryRequestCache,
    with_request_cache,
)
from review_sensei.service import ReviewService
from review_sensei.stages import Stage
from review_sensei.work_recovery import WorkRecoveryStore
from tests.core.test_review_decision_engine import DecisionFixture, configuration

PATCH = """diff --git a/reader.py b/reader.py
--- a/reader.py
+++ b/reader.py
@@ -1,2 +1,2 @@
 def newest(rows):
-    return rows[-1]
+    return rows[len(rows)]
"""
FINDING = dict(
    path="reader.py",
    line=2,
    body="A one-item list now reads index 1 and raises instead of returning its only item.",
    severity="high",
    fix_effort="small",
    blocking=True,
    category="correctness",
)


def response(*items):
    return json.dumps({"summary": "Review complete.", "comments": list(items)})


CLEAR = response()
BLOCK = response(FINDING)


class Provider:
    name = "fixture"
    model = "fixture-v1"

    def __init__(self, *answers):
        self.answers = answers
        self.calls = []

    def complete(self, request):
        self.calls.append(request)
        answer = self.answers[len(self.calls) - 1]
        if isinstance(answer, Exception):
            raise answer
        if callable(answer):
            answer = answer()
        return ProviderResponse(answer, self.name, self.model)


class DirectCorrectnessTests(unittest.TestCase):
    def review(
        self,
        *answers,
        mode="legacy",
        request=None,
        tracker=None,
        direct=True,
        run_kwargs=None,
        **kwargs,
    ):
        provider = Provider(*answers)
        service = ReviewService(
            provider,
            direct_correctness=direct,
            work_budgets=ReviewWorkBudgets(mode=mode),
            **kwargs,
        )
        run = service.run(
            request or ReviewRequest(PATCH), tracker=tracker, **(run_kwargs or {})
        )
        self.assertEqual(run.outcome.provider_calls, len(provider.calls))
        return run, provider

    def test_direct_only_candidate_is_native_and_prompt_is_independent(self):
        for mode in ("legacy", "unified"):
            with self.subTest(mode=mode):
                request = ReviewRequest(
                    PATCH,
                    repository="org/project",
                    pull_request_number=7,
                    title="private PR title",
                )
                run, p = self.review(CLEAR, BLOCK, mode=mode, request=request)
                self.assertEqual(run.outcome.status, "reviewed")
                self.assertEqual(len(p.calls), 2)
                self.assertIn("<review-categories>", p.calls[0].prompt)
                self.assertTrue(p.calls[1].prompt.startswith(SCOPE))
                self.assertTrue(
                    p.calls[1].prompt.endswith(
                        "<pull-request-diff>\n" + PATCH + "\n</pull-request-diff>"
                    )
                )
                for unwanted in (
                    "<review-categories>",
                    "private PR title",
                    "org/project",
                    "Review complete.",
                ):
                    self.assertNotIn(unwanted, p.calls[1].prompt)
                self.assertEqual(run.outcome.stage_summary[STAGE], "added=1 overlap=0")
                self.assertTrue(run.result.coverage.fully_reviewed)
                self.assertEqual(len(run.result.finding_lifecycles), 1)
                restored = ReviewResult.from_dict(run.result.to_dict())
                self.assertEqual(restored.comments[0].to_dict(), FINDING)
                self.assertEqual(
                    run.direct_finding_ids,
                    (finding_instance_fingerprint(restored.comments[0]),),
                )
                self.assertTrue(restored.comments[0].blocks_approval)

    def test_disabled_is_identical_and_replay_is_bound(self):
        request = ReviewRequest(
            PATCH,
            model="fixture-v1",
            repository="org/project",
            pull_request_number=3,
            base_sha="a" * 40,
            head_sha="b" * 40,
        )
        for mode in ("legacy", "unified"):
            normal = ReviewService(
                Provider(BLOCK), work_budgets=ReviewWorkBudgets(mode=mode)
            )
            explicit = ReviewService(
                Provider(BLOCK),
                direct_correctness=False,
                work_budgets=normal.work_budgets,
            )
            combined = ReviewService(
                Provider(BLOCK, CLEAR),
                direct_correctness=True,
                work_budgets=normal.work_budgets,
            )
            x = normal.run(request)
            y = explicit.run(request)
            self.assertEqual(x.result.to_dict(), y.result.to_dict())
            self.assertEqual(x.outcome.provider_calls, 1)
            self.assertNotIn(STAGE, x.outcome.stage_summary)
            self.assertNotEqual(normal.work_policy_digest, combined.work_policy_digest)
            self.assertNotEqual(
                normal.context_cache_key(request), combined.context_cache_key(request)
            )
            with self.assertRaises(ReviewInputError):
                combined.run(request, current_key=normal.context_cache_key(request))
            self.assertEqual(combined.provider.calls, [])

    def test_lens_blocker_survives_clean_duplicate_and_conflicting_direct(self):
        for answer in (
            CLEAR,
            BLOCK,
            response(FINDING | {"blocking": False, "body": FINDING["body"].upper()}),
        ):
            run, p = self.review(BLOCK, answer)
            self.assertEqual(len(p.calls), 2)
            self.assertEqual([x.to_dict() for x in run.result.comments], [FINDING])
            self.assertEqual(
                run.outcome.stage_summary[STAGE],
                "clean" if answer == CLEAR else "overlap",
            )

    def test_different_findings_same_line_survive(self):
        other = FINDING | {"body": "A different issue.", "blocking": False}
        run, _ = self.review(response(other), BLOCK)
        self.assertEqual([x.to_dict() for x in run.result.comments], [other, FINDING])

    def test_malformed_or_unsupported_responses_cannot_create_authority(self):
        for invalid in (
            "not JSON",
            '{"summary":"approve"}',
            response(FINDING | {"category": "security"}),
            response(FINDING | {"line": 1}),
            response(FINDING | {"path": "other.py"}),
            response(FINDING | {"blocking": "true"}),
            response(FINDING | {"evidence_id": "forged"}),
            response(FINDING, FINDING | {"blocking": False}),
        ):
            with self.subTest(invalid=invalid):
                run, p = self.review(CLEAR, invalid)
                self.assertEqual(len(p.calls), 2)
                self.assertEqual(run.outcome.stage_summary[STAGE], "invalid")
                self.assertEqual(run.result.comments, ())
                self.assertEqual(run.outcome.structural_retries, 0)

    def test_failed_optional_attempt_never_retries_or_removes_lens(self):
        for mode in ("legacy", "unified"):
            tracker = ResourceBudgetTracker(ResourceBudget.create())
            run, p = self.review(
                BLOCK,
                ProviderError("private provider text", transient=True),
                tracker=tracker,
                mode=mode,
            )
            self.assertEqual(len(p.calls), 2)
            self.assertEqual(run.outcome.stage_summary[STAGE], "unavailable")
            self.assertEqual(run.outcome.retry_attempts, 0)
            self.assertNotIn("private provider text", str(run.outcome.to_dict()))
            self.assertTrue(run.result.comments[0].blocks_approval)
            self.assertGreater(tracker.response_bytes_reserved, 0)

    def test_more_work_or_broader_context_skips(self):
        multi = PATCH + PATCH.replace("reader.py", "other.py")
        huge = PATCH.replace("rows[-1]", "x" * 12289)
        for item in (
            ReviewRequest(multi),
            ReviewRequest(huge),
            ReviewRequest(PATCH, instructions="Check the caller in the service layer."),
            ReviewRequest(PATCH, direct_whole_change=False),
            ReviewRequest(PATCH, active_category_ids=("tests",)),
            ReviewRequest(PATCH, decision_whole_diff_paths=()),
        ):
            with self.subTest(path=item.diff[:32]):
                run, p = self.review(CLEAR, request=item)
                self.assertEqual(len(p.calls), 1)
                self.assertEqual(run.outcome.stage_summary[STAGE], "ineligible")
                self.assertTrue(run.result.coverage.fully_reviewed)
        run, p = self.review(
            CLEAR, stages=(Stage("Only", "Review {diff}", ("summary", "comments")),)
        )
        self.assertEqual(len(p.calls), 1)
        self.assertEqual(run.outcome.stage_summary[STAGE], "ineligible")

    def test_insufficient_budget_never_steals_the_lens_or_decision_allowance(self):
        for mode in ("legacy", "unified"):
            run, p = self.review(
                BLOCK, mode=mode, budget=ResourceBudget.create(max_provider_calls=1)
            )
            self.assertEqual(len(p.calls), 1)
            self.assertEqual(run.outcome.stage_summary[STAGE], "budget")
            self.assertTrue(run.result.comments[0].blocks_approval)
        run, p = self.review(
            CLEAR,
            decision_configuration=configuration(),
            decision_provider=DecisionFixture(),
            budget=ResourceBudget.create(max_provider_calls=4),
        )
        self.assertEqual(len(p.calls), 1)
        self.assertEqual(run.outcome.stage_summary[STAGE], "budget")

    def test_failure_or_partial_primary_is_never_replaced_by_direct(self):
        for mode in ("legacy", "unified"):
            run, p = self.review(
                "bad json",
                CLEAR,
                mode=mode,
                budget=ResourceBudget.create(max_retry_attempts=0),
            )
            self.assertEqual(len(p.calls), 1)
            self.assertNotEqual(run.outcome.status, "reviewed")
            self.assertTrue(
                run.result is None or run.result.review_status != "complete"
            )

    def test_one_aggregate_decision_sees_direct_candidate(self):
        for mode in ("legacy", "unified"):
            provider = Provider(CLEAR, BLOCK)
            decision = DecisionFixture()
            run = ReviewService(
                provider,
                direct_correctness=True,
                decision_provider=decision,
                decision_configuration=configuration(),
                work_budgets=ReviewWorkBudgets(mode=mode),
            ).run(ReviewRequest(PATCH))
            self.assertEqual(len(provider.calls), 2)
            self.assertEqual(len(decision.dispatches), 1)
            self.assertEqual(run.outcome.provider_calls, 3)
            self.assertEqual(
                len(json.loads(decision.requests[0].state)["candidates"]), 1
            )
            self.assertEqual(run.result.review_status, "complete")
            self.assertTrue(run.result.comments[0].blocks_approval)

    def test_late_direct_result_does_not_become_a_pass(self):
        now = [0.0]

        def late():
            now[0] = 2
            return CLEAR

        tracker = ResourceBudgetTracker(
            ResourceBudget.create(timeout_ms=1000), monotonic=lambda: now[0]
        )
        run, p = self.review(BLOCK, late, tracker=tracker)
        self.assertLessEqual(p.calls[1].timeout_seconds, 1)
        self.assertEqual(run.outcome.status, "budget_exhausted")
        self.assertEqual(run.result.review_status, "partial")
        self.assertTrue(run.result.comments[0].blocks_approval)

    def test_invalid_scope_and_stale_snapshot_rejected_before_calls(self):
        provider = Provider(CLEAR, BLOCK)
        service = ReviewService(provider, direct_correctness=True)
        with self.assertRaises(ReviewInputError):
            service.run(
                ReviewRequest(PATCH, base_sha="a" * 40, head_sha="b" * 40),
                trusted_base_sha="a" * 40,
                trusted_head_sha="c" * 40,
            )
        self.assertEqual(provider.calls, [])

    def test_same_trigger_and_effect_different_wording_keep_one_lens_record(self):
        first = FINDING | {
            "body": "`rows[len(rows)]` raises `IndexError` for any nonempty list."
        }
        same = FINDING | {
            "body": "A one-item input throws `IndexError` at `rows[len(rows)]`."
        }
        other = FINDING | {
            "body": "For this other case, `rows[len(rows)]` fails with `KeyError`."
        }
        run, _ = self.review(response(first), response(same, other))
        self.assertEqual([x.to_dict() for x in run.result.comments], [first, other])
        self.assertEqual(run.outcome.stage_summary[STAGE], "added=1 overlap=1")
        self.assertEqual(
            run.direct_finding_ids,
            (finding_instance_fingerprint(run.result.comments[1]),),
        )

    def test_exact_admission_boundaries(self):
        header = "diff --git a/f b/f\n--- a/f\n+++ b/f\n"

        def hunks(n):
            return header + "".join(
                f"@@ -{line} +{line} @@\n-old\n+new\n" for line in range(1, n * 10, 10)
            )

        def lines(n):
            return header + f"@@ -1 +1,{n - 1} @@\n-old\n" + "+new\n" * (n - 1)

        def sized(n):
            return PATCH.replace(
                "rows[-1]", "rows[-1]" + "a" * (n - len(PATCH.encode()))
            )

        for ok, oversized in [
            (hunks(3), hunks(4)),
            (lines(120), lines(121)),
            (sized(12288), sized(12289)),
        ]:
            for diff, expected in [(ok, 2), (oversized, 1)]:
                with self.subTest(size=len(diff), expected=expected):
                    run, p = self.review(CLEAR, CLEAR, request=ReviewRequest(diff))
                    self.assertEqual(len(p.calls), expected)
                    self.assertEqual(
                        run.outcome.stage_summary[STAGE],
                        "clean" if expected == 2 else "ineligible",
                    )

    def test_unified_split_and_prior_retry_never_dispatch_supplement(self):
        provider = Provider(CLEAR, CLEAR)
        service = ReviewService(
            provider,
            direct_correctness=True,
            work_budgets=ReviewWorkBudgets(mode="unified", batch_diff_bytes=200),
        )
        run = service.run(ReviewRequest(PATCH + PATCH.replace("reader.py", "copy.py")))
        self.assertEqual(run.primary_batches, 2)
        self.assertTrue(run.result.coverage.fully_reviewed)
        self.assertEqual(len(provider.calls), 2)
        self.assertTrue(all("<review-categories>" in c.prompt for c in provider.calls))
        self.assertEqual(run.outcome.stage_summary[STAGE], "ineligible")
        retry, p = self.review("not json", CLEAR)
        self.assertEqual(len(p.calls), 2)
        self.assertGreater(retry.outcome.structural_retries, 0)
        self.assertEqual(retry.outcome.stage_summary[STAGE], "ineligible")

    def test_no_supplement_with_recovery_or_nontext_changes(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        store = WorkRecoveryStore(root, key=b"k" * 32, artifacts="diagnostics")
        request = ReviewRequest(
            PATCH,
            repository="org/project",
            pull_request_number=3,
            base_sha="a" * 40,
            head_sha="b" * 40,
            model="fixture-v1",
        )
        run, p = self.review(
            CLEAR, request=request, mode="unified", run_kwargs={"work_recovery": store}
        )
        self.assertEqual(len(p.calls), 1)
        self.assertEqual(run.outcome.stage_summary[STAGE], "ineligible")
        for diff in (
            PATCH + "diff --git a/p b/p\nBinary files a/p and b/p differ\n",
            PATCH.replace("rows[-1]", "'<pull-request-diff>'"),
        ):
            run, p = self.review(CLEAR, request=ReviewRequest(diff))
            self.assertEqual(len(p.calls), 1)
            self.assertEqual(run.outcome.stage_summary[STAGE], "ineligible")

    def test_output_reserve_and_absolute_deadline_are_shared(self):
        provider = Provider(CLEAR)
        budget = ReviewWorkBudgets(max_total_output_bytes=len(CLEAR.encode()))
        run = ReviewService(provider, direct_correctness=True, work_budgets=budget).run(
            ReviewRequest(PATCH)
        )
        self.assertEqual(run.outcome.stage_summary[STAGE], "budget")
        self.assertEqual(len(provider.calls), 1)
        run, p = self.review(
            CLEAR,
            CLEAR,
            run_kwargs={"wall_clock_ms": lambda: 10, "outer_deadline_ms": 260},
        )
        self.assertTrue(0 < p.calls[-1].timeout_seconds <= 0.25)
        self.assertEqual(run.outcome.stage_summary[STAGE], "clean")
        run, p = self.review(
            CLEAR, run_kwargs={"wall_clock_ms": lambda: 260, "outer_deadline_ms": 260}
        )
        self.assertEqual(len(p.calls), 1)
        self.assertEqual(run.outcome.status, "budget_exhausted")
        self.assertEqual(run.result.review_status, "partial")

    def test_rejected_direct_reply_cannot_clear_primary_or_leak_diagnostics(self):
        for bad in (
            response(*[FINDING | {"body": str(i)} for i in range(5)]),
            response(FINDING | {"body": "x" * 16384}),
        ):
            run, p = self.review(BLOCK, bad)
            self.assertEqual(len(p.calls), 2)
            self.assertEqual(run.outcome.stage_summary[STAGE], "invalid")
            self.assertTrue(run.result.comments[0].blocks_approval)
            self.assertEqual(run.direct_finding_ids, ())

    def test_neighboring_anchors_for_the_same_edit_count_once(self):
        diff = (
            PATCH.replace("rows[-1]", "last_entry(rows, rank)")
            .replace(
                "rows[len(rows)]", "first_entry(rows, rank)\n+    # keep this result"
            )
            .replace("+1,2 @@", "+1,3 @@")
        )
        lens = FINDING | {
            "body": "Switching last_entry to first_entry reverses the winning rows when rank is tied."
        }
        direct = FINDING | {
            "body": "For rows equal in rank, first_entry selects the first row instead of the last_entry winner.",
            "line": 3,
        }
        run, _ = self.review(
            response(lens), response(direct), request=ReviewRequest(diff)
        )
        self.assertEqual([c.to_dict() for c in run.result.comments], [lens])
        self.assertEqual(run.outcome.stage_summary[STAGE], "overlap")
        self.assertEqual(run.direct_finding_ids, ())
        for different in (
            direct
            | {
                "body": "The rank argument passed to first_entry is missing when rows are empty."
            },
            direct | {"blocking": False},
        ):
            run, _ = self.review(
                response(lens), response(different), request=ReviewRequest(diff)
            )
            self.assertEqual(len(run.result.comments), 2)

    def test_single_possible_target_can_match_a_file_fallback(self):
        diff = PATCH.replace("rows[-1]", "old_reader(rows, limit)").replace(
            "rows[len(rows)]", "new_reader(rows, limit)"
        )
        lens = FINDING | {
            "body": "old_reader rounds up to limit, new_reader truncates rows.",
            "line": 345,
        }
        direct = FINDING | {
            "body": "new_reader drops rows exactly at limit previously included by old_reader."
        }
        run, _ = self.review(
            response(lens), response(direct), request=ReviewRequest(diff)
        )
        self.assertEqual(len(run.result.comments), 1)
        self.assertEqual(run.result.comments[0].side, "FILE")
        self.assertEqual(run.outcome.stage_summary[STAGE], "overlap")

    def test_shared_names_and_different_conditions_do_not_collapse(self):
        diff = PATCH.replace("rows[-1]", "rows[cursor - 1]").replace(
            "rows[len(rows)]", "rows[cursor + 1]"
        )
        first = FINDING | {
            "body": "When cursor is zero, rows[cursor + 1] now returns the second row."
        }
        second = FINDING | {
            "body": "At the final cursor, rows[cursor + 1] raises instead of returning the prior row."
        }
        run, _ = self.review(
            response(first), response(second), request=ReviewRequest(diff)
        )
        self.assertEqual(len(run.result.comments), 2)

    def test_scoped_cache_is_not_a_fresh_independent_observation(self):
        with with_request_cache(BoundedInMemoryRequestCache()):
            run, p = self.review(BLOCK)
        self.assertEqual(len(p.calls), 1)
        self.assertTrue(run.result.comments[0].blocks_approval)
        self.assertEqual(run.outcome.stage_summary[STAGE], "ineligible")

    def test_combined_limits_bind_the_replay_policy_in_legacy_too(self):
        small = ReviewService(
            Provider(CLEAR),
            direct_correctness=True,
            budget=ResourceBudget.create(max_provider_calls=1),
        )
        larger = ReviewService(
            Provider(CLEAR),
            direct_correctness=True,
            budget=ResourceBudget.create(max_provider_calls=2),
        )
        self.assertNotEqual(small.work_policy_digest, larger.work_policy_digest)
        with self.assertRaises(ReviewInputError):
            larger.run(
                ReviewRequest(PATCH, work_policy_digest=small.work_policy_digest)
            )
        self.assertEqual(larger.provider.calls, [])
