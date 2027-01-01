"""Provider-free contracts for opt-in aggregate review decisions."""

from __future__ import annotations

import json
import re
import unittest
from dataclasses import replace
from unittest.mock import patch

from review_sensei.budgets import ReviewWorkBudgets
from review_sensei.configuration import parse_configuration_text
from review_sensei.context import ReviewContextCache
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_provider import canonical
from review_sensei.errors import ProviderError
from review_sensei.models import (
    ProviderResponse,
    ReviewComment,
    ReviewRequest,
    ReviewResult,
)
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.review_decision import run_decisions
from review_sensei.review_decision_contract import (
    ReviewDecisionAnswer,
    ReviewDecisionResponse,
    strict_json,
)
from review_sensei.service import ReviewService
from review_sensei.stages import ReviewCategory, Stage
from review_sensei.validation import ReviewLimits


def diff_for(*paths):
    return "".join(
        f"diff --git a/{path} b/{path}\n"
        f"--- a/{path}\n+++ b/{path}\n"
        "@@ -1 +1 @@\n-old\n+new\n"
        for path in paths
    )


def comment(path="src/app.py", *, blocking=True, body="A concrete defect."):
    return {
        "path": path,
        "line": 1,
        "body": body,
        "blocking": blocking,
        "severity": "high" if blocking else "low",
    }


def configuration(**changes):
    return replace(
        DecisionConfiguration(enabled=True, provider="ollama", model="decision-v1"),
        **changes,
    )


class ReviewFixture:
    name = "fixture"
    model = "review-fixture"

    def __init__(self, *, comments=None, verification="supported", after_review=None):
        self.comments = comments
        self.verification = verification
        self.after_review = after_review
        self.review_requests = []
        self.verification_requests = []

    def complete(self, request):
        if request.prompt.startswith('{"'):
            packet = json.loads(request.prompt)
            if "candidates" in packet and "instructions" in packet:
                self.verification_requests.append(request)
                if self.verification == "malformed":
                    text = "not JSON"
                elif self.verification == "transport_failure":
                    raise ProviderError(
                        "synthetic verification failure", transient=True
                    )
                else:
                    text = canonical(
                        {
                            p["candidate_id"]: {
                                "outcome": self.verification,
                                "evidence_sha256": [
                                    e if isinstance(e, str) else e["sha256"]
                                    for e in p["evidence"][:1]
                                ],
                            }
                            for p in packet["candidates"]
                        }
                    )
                return ProviderResponse(text, self.name, self.model)
        self.review_requests.append(request)
        comments = self.comments
        if comments is None:
            paths = dict.fromkeys(re.findall(r"^\+\+\+ b/(.+)$", request.prompt, re.M))
            comments = [comment(path) for path in paths]
        if self.after_review is not None:
            self.after_review()
        return ProviderResponse(
            canonical({"summary": "Reviewed synthetic changes.", "comments": comments}),
            self.name,
            self.model,
        )


class DecisionFixture:
    """Use the same admitted execution seam as an installed decision adapter."""

    name = "ollama"

    def __init__(
        self, *, model="decision-v1", answers=None, failure=None, after_send=None
    ):
        self.model = model
        self.answers = {
            "kind": "behavioral_defect",
            "evidence": "supported",
            "next": "continue",
            "duplicate": "different_concern",
            **(answers or {}),
        }
        self.failure = failure
        self.after_send = after_send
        self.requests = []
        self.executions = []
        self.dispatches = []

    def serialize_request(self, request):
        return canonical(request.to_dict())

    def evaluate(self, request, execution):
        self.requests.append(request)
        self.executions.append(execution)
        payload = self.serialize_request(request)

        def send(timeout, maximum):
            self.dispatches.append((payload, timeout, maximum))
            if self.after_send is not None:
                self.after_send()
            if self.failure == "transport":
                raise ProviderError("synthetic decision failure", transient=True)
            if self.failure == "malformed":
                return "not JSON"
            answers = {
                q.name: self.answers[q.name.rsplit("_", 1)[1]]
                for q in request.questions
            }
            if self.failure == "incomplete":
                answers.pop(next(iter(answers)))
            return canonical(answers)

        value = strict_json(execution.execute(payload, send))
        response = ReviewDecisionResponse(
            request.digest(),
            self.name,
            self.model,
            self.model,
            tuple(ReviewDecisionAnswer(name, choice) for name, choice in value.items()),
        )
        response.validate(request)
        return response


class ReviewDecisionEngineTests(unittest.TestCase):
    def request(self, *paths, **changes):
        return ReviewRequest(
            diff=diff_for(*(paths or ("src/app.py",))),
            model="review-fixture",
            **changes,
        )

    def service(self, review, decision, *, settings=None, stages=None, **kwargs):
        return ReviewService(
            review,
            stages=stages
            or (Stage("review", "Review {diff}", ("summary", "comments")),),
            decision_configuration=settings or configuration(),
            decision_provider=decision,
            **kwargs,
        )

    def test_disabled_configuration_preserves_serialized_result_and_digest(self):
        request = self.request()
        stages = (Stage("review", "Review {diff}", ("summary", "comments")),)
        baseline = ReviewService(ReviewFixture(), stages=stages).run(request)
        disabled = ReviewService(
            ReviewFixture(),
            stages=stages,
            decision_configuration=configuration(enabled=False),
        ).run(request)
        self.assertEqual(baseline.result.to_dict(), disabled.result.to_dict())
        self.assertEqual(
            baseline.result.content_digest(), disabled.result.content_digest()
        )
        self.assertNotIn("decision_pass", disabled.result.to_dict())
        self.assertEqual(disabled.outcome.provider_calls, 1)

    def test_decision_runs_on_aggregate_after_all_review_stages(self):
        review = ReviewFixture()
        decision = DecisionFixture()
        stages = tuple(
            Stage(name, "Review {diff}", ("summary", "comments"))
            for name in ("first", "second")
        )
        run = self.service(review, decision, stages=stages).run(self.request())
        self.assertEqual(len(review.review_requests), 2)
        self.assertEqual(len(decision.dispatches), 1)
        self.assertEqual(len(json.loads(decision.requests[0].state)["candidates"]), 1)
        self.assertEqual(run.outcome.provider_calls, 3)
        self.assertEqual(run.result.review_status, "complete")
        self.assertTrue(run.result.comments[0].blocks_approval)

    def test_chunked_review_decides_on_complete_aggregate_once(self):
        for mode in ("legacy", "unified"):
            with self.subTest(mode=mode):
                review = ReviewFixture()
                decision = DecisionFixture()
                request = self.request(
                    "src/one.py",
                    "src/two.py",
                    orchestrate_large_changes=True,
                    limits=ReviewLimits(max_diff_files=1),
                )
                run = self.service(
                    review, decision, work_budgets=ReviewWorkBudgets(mode=mode)
                ).run(request)
                self.assertGreaterEqual(len(review.review_requests), 2)
                self.assertEqual(len(decision.dispatches), 1)
                packets = json.loads(decision.requests[0].state)["candidates"]
                self.assertEqual(
                    {p["original"]["path"] for p in packets},
                    {"src/one.py", "src/two.py"},
                )
                self.assertEqual(len(run.result.comments), 2)
                self.assertEqual(
                    run.outcome.provider_calls, len(review.review_requests) + 1
                )

    def test_primary_diff_target_does_not_expand_decision_admission(self):
        # Each exact hunk fits alone, but two consume more than the entire
        # default Decision pass. All four fit in one default primary batch.
        diff = diff_for("src/a.py", "src/b.py", "src/c.py", "src/d.py").replace(
            "+new\n", "+" + "é" * 17_000 + "\n"
        )
        self.assertGreater(len(diff.encode()), 128 * 1024)
        self.assertLess(len(diff.encode()), 256 * 1024)
        policy = (
            "schema: 1\ndecision:\n  enabled: true\n  provider: ollama\n  model: decision-v1\n"
            "advanced:\n  review_work:\n    mode: unified\n"
        )
        payloads = set()
        for override, primary_calls in (
            ("    batch_diff_bytes: 65536\n", 4),
            ("    batch_diff_bytes: 262144\n", 1),
            ("", 1),
        ):
            with self.subTest(override=override):
                config = parse_configuration_text(policy + override)
                self.assertEqual(config.decision.max_input_bytes, 65_536)
                review, decision = ReviewFixture(), DecisionFixture()
                run = self.service(
                    review,
                    decision,
                    settings=config.decision,
                    work_budgets=config.advanced.review_work,
                ).run(replace(self.request(), diff=diff))
                self.assertEqual(len(review.review_requests), primary_calls)
                [exact] = decision.requests
                self.assertGreater(len(exact.state.encode()), 16_384)
                self.assertEqual(exact.max_state_bytes, 65_536)
                [(payload, _, _)] = decision.dispatches
                payloads.add(payload)
                receipt = run.result.decision_pass
                self.assertEqual(receipt["input_bytes"], len(payload.encode()))
                self.assertEqual(
                    receipt["unprocessed_reasons"], {"budget_exhausted": 3}
                )
                self.assertEqual(run.result.review_status, "partial")
        self.assertEqual(len(payloads), 1)

    def test_zero_candidates_do_not_dispatch_decision_or_verification(self):
        review = ReviewFixture(comments=[])
        decision = DecisionFixture()
        run = self.service(review, decision).run(self.request())
        self.assertEqual(decision.requests, [])
        self.assertEqual(review.verification_requests, [])
        self.assertEqual(run.outcome.provider_calls, 1)
        self.assertEqual(run.result.comments, ())
        self.assertEqual(run.result.review_status, "complete")

    def test_decisions_retain_original_tracker_and_prior_charges(self):
        tracker = ResourceBudgetTracker(ResourceBudget.create())
        tracker.record_call("previous admitted work", "previous bounded response")
        decision = DecisionFixture()
        run = self.service(ReviewFixture(), decision).run(
            self.request(), tracker=tracker
        )
        self.assertIs(decision.executions[0].tracker, tracker)
        self.assertEqual(tracker.provider_calls, 3)
        self.assertEqual(run.outcome.provider_calls, 3)
        self.assertEqual(run.outcome.prompt_bytes, tracker.prompt_bytes)
        self.assertEqual(run.outcome.response_bytes, tracker.response_bytes)
        self.assertGreater(tracker.prompt_bytes, decision.executions[0].input_bytes)

    def test_original_call_budget_refuses_decision_and_retains_blocker(self):
        review = ReviewFixture()
        decision = DecisionFixture()
        tracker = ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=1))
        run = self.service(review, decision).run(self.request(), tracker=tracker)
        self.assertEqual(decision.dispatches, [])
        self.assertEqual(tracker.provider_calls, 1)
        self.assertEqual(run.outcome.status, "partial")
        self.assertEqual(run.result.review_status, "partial")
        self.assertEqual(run.result.comments[0].to_dict(), comment())
        self.assertTrue(run.result.comments[0].blocks_approval)
        self.assertEqual(run.result.decision_pass["status"], "incomplete")

    def test_work_call_limit_also_caps_decision_dispatch(self):
        request = self.request()
        request = replace(
            request, work_budget=replace(request.work_budget, max_provider_calls=1)
        )
        decision = DecisionFixture()
        run = self.service(ReviewFixture(), decision).run(request)
        self.assertEqual(decision.dispatches, [])
        self.assertEqual(run.outcome.provider_calls, 1)
        self.assertEqual(run.result.review_status, "partial")

    def test_split_three_candidates_when_exact_state_overflows(self):
        paths = [f"src/item_{i}.py" for i in range(3)]
        # Three independently bounded, genuine hunks reproduce the #639 HOLD shape.
        diff = diff_for(*paths).replace("+new\n", "+field = '" + "é" * 2_900 + "'\n")
        originals = [comment(path) for path in paths]

        # Default 65_536-byte allowance batches all three distinct files into one call.
        batched = DecisionFixture()
        batched_run = self.service(ReviewFixture(comments=originals), batched).run(
            replace(self.request(), diff=diff)
        )
        self.assertEqual(len(batched.requests), 1)
        self.assertLessEqual(len(batched.requests[0].state.encode("utf-8")), 65_536)
        self.assertEqual(batched_run.result.decision_pass["status"], "complete")

        # A 16_384-byte per-request window splits cleanly across two requests
        # without dropping candidates when cumulative max_input_bytes allows both.
        decision = DecisionFixture()
        window_tracker = ResourceBudgetTracker(
            ResourceBudget.create(max_provider_calls=8)
        )
        window_tracker.request_window_bytes = 16_384
        split_result = run_decisions(
            replace(self.request(), diff=diff),
            batched_run.result,
            provider=decision,
            review_provider=ReviewFixture(comments=originals),
            settings=configuration(),
            tracker=window_tracker,
        )
        self.assertEqual(
            split_result.comments, tuple(ReviewComment(**c) for c in originals)
        )
        sizes = [len(request.state.encode("utf-8")) for request in decision.requests]
        self.assertEqual(len(sizes), 2)
        self.assertTrue(all(n <= 16_384 for n in sizes))
        packets = [
            p for req in decision.requests for p in json.loads(req.state)["candidates"]
        ]
        self.assertEqual(
            [p["candidate_id"] for p in packets], ["c0000", "c0001", "c0002"]
        )
        self.assertTrue(all("é" * 2_900 in p["evidence"][0]["text"] for p in packets))
        self.assertEqual(split_result.decision_pass["status"], "complete")

    def test_shared_exact_hunk_leaves_budget_for_followup(self):
        path = "tests/test_ledger.py"
        large = diff_for(path).replace("+new\n", "+value = '" + "é" * 6_300 + "'\n")
        request = replace(self.request(), diff=large + diff_for("src/other.py"))
        comments = [comment(path, body=f"Distinct concern {i}.") for i in range(3)] + [
            comment("src/other.py")
        ]
        review = ReviewFixture(comments=comments)
        decision = DecisionFixture(answers={"next": "verify_further"})
        run = self.service(review, decision).run(request)

        self.assertEqual(len(decision.requests), 1)
        [group] = decision.requests
        state = json.loads(group.state)
        [shared_hash] = state["shared_reviewed_diff_hunks"]
        self.assertIn("independent_behavioral_verification", state["missing"])
        shared_text = state["shared_reviewed_diff_hunks"][shared_hash]
        self.assertIn("é" * 6_300, shared_text)
        for packet in state["candidates"][:3]:
            self.assertEqual(
                packet["evidence"],
                [shared_hash],
            )
        self.assertIn("text", state["candidates"][3]["evidence"][0])
        [followup] = review.verification_requests
        verification = json.loads(followup.prompt)
        candidates = verification["candidates"]
        checked = [p["candidate_id"] for p in candidates]
        self.assertEqual(checked, ["c0000", "c0001", "c0002", "c0003"])
        for packet in candidates[:3]:
            self.assertEqual(packet["evidence"], [shared_hash])
            self.assertEqual(
                verification["shared_reviewed_diff_hunks"][path][shared_hash]["text"],
                shared_text,
            )
        self.assertEqual(run.result.decision_pass["calls"], 2)
        self.assertEqual(run.result.review_status, "complete")
        self.assertTrue(all(c.blocks_approval for c in run.result.comments))

    def test_decision_whole_diff_paths_restricts_only_file_level_candidates(self):
        split_file = ReviewComment(
            "src/split.py",
            None,
            "Partial-batch file concern",
            blocking=True,
            side="FILE",
        )
        split_line = ReviewComment(
            "src/split.py", 1, "Anchored line concern", blocking=True
        )
        whole_file = ReviewComment(
            "src/complete.py", None, "Complete-file concern", blocking=True, side="FILE"
        )
        request = replace(
            self.request(),
            diff=diff_for("src/split.py", "src/complete.py"),
            decision_whole_diff_paths=("src/complete.py",),
        )
        decisions = DecisionFixture()
        primary = ReviewFixture()
        run = run_decisions(
            request,
            ReviewResult("Fixture", (split_file, split_line, whole_file), "fixture"),
            provider=decisions,
            review_provider=primary,
            settings=configuration(),
            tracker=ResourceBudgetTracker(ResourceBudget.create()),
        )
        self.assertEqual(
            run.decision_pass["unprocessed_reasons"], {"analysis_incomplete": 1}
        )
        self.assertEqual(
            [c["status"] for c in run.decision_pass["candidates"]],
            ["unprocessed", "assessed", "assessed"],
        )
        self.assertTrue(run.comments[0].blocks_approval)
        packets = [
            p for req in decisions.requests for p in json.loads(req.state)["candidates"]
        ]
        self.assertEqual([p["candidate_id"] for p in packets], ["c0001", "c0002"])
        self.assertEqual(run.review_status, "partial")

    def test_wire_bytes_beyond_state_limit_split_at_configured_prompt_bound(self):
        request = self.request("src/a.py", "src/b.py")
        decision = DecisionFixture()
        self.service(ReviewFixture(), decision).run(request)
        (joined,) = decision.requests
        # The aggregate state still fits exactly. Its wire envelope does not.
        limit = len(decision.serialize_request(joined).encode("utf-8")) - 1
        self.assertLess(len(joined.state.encode("utf-8")), limit)
        result = ReviewResult(
            "Fixture",
            (
                ReviewComment(**comment("src/a.py")),
                ReviewComment(**comment("src/b.py")),
            ),
            "fixture",
            review_status="complete",
        )
        tracker = ResourceBudgetTracker(ResourceBudget(max_prompt_bytes=limit))
        decision = DecisionFixture()
        out = run_decisions(
            request,
            result,
            provider=decision,
            review_provider=ReviewFixture(),
            settings=configuration(),
            tracker=tracker,
        )
        self.assertEqual(out.review_status, "complete")
        self.assertEqual(len(decision.dispatches), 2)
        self.assertTrue(
            all(
                len(payload.encode("utf-8")) <= limit
                for payload, _, _ in decision.dispatches
            )
        )
        self.assertEqual(out.decision_pass["input_bytes"], tracker.prompt_bytes)

    def test_singleton_within_frame_preflight_uses_total_remaining_bytes(self):
        specimens = ["src/a.py", "src/b.py", "src/c.py"]
        request = replace(
            self.request(),
            diff="".join(
                diff_for(path).replace("+new\n", "+" + "x" * size + "\n")
                for path, size in zip(specimens, (9_000, 8_500, 150), strict=True)
            ),
        )
        decisions = DecisionFixture()
        result = (
            self.service(
                ReviewFixture(comments=[comment(path) for path in specimens]),
                decisions,
                settings=configuration(max_input_bytes=13_500),
            )
            .run(request)
            .result
        )
        self.assertEqual(
            [c["status"] for c in result.decision_pass["candidates"]],
            ["assessed", "unprocessed", "assessed"],
        )
        self.assertEqual(
            result.decision_pass["unprocessed_reasons"], {"budget_exhausted": 1}
        )
        self.assertEqual(result.decision_pass["calls"], 2)
        self.assertLessEqual(result.decision_pass["input_bytes"], 13_500)
        self.assertIn("x" * 9_000, decisions.dispatches[0][0])

    def test_singleton_beyond_state_does_not_consume_or_split_neighbors(self):
        specimens = ["src/a.py", "src/b.py", "src/c.py"]
        request = replace(
            self.request(),
            diff=diff_for(specimens[0])
            + diff_for(specimens[1]).replace("+new\n", "+" + "\\" * 35_000 + "\n")
            + diff_for(specimens[2]),
        )
        decisions = DecisionFixture()
        result = (
            self.service(
                ReviewFixture(
                    comments=[comment(path, blocking=True) for path in specimens]
                ),
                decisions,
            )
            .run(request)
            .result
        )
        self.assertEqual(
            result.decision_pass["unprocessed_reasons"], {"packet_too_large": 1}
        )
        self.assertEqual(len(decisions.dispatches), 1)
        self.assertEqual(
            [
                c["candidate_id"]
                for c in json.loads(decisions.requests[0].state)["candidates"]
            ],
            ["c0000", "c0002"],
        )
        self.assertEqual(result.decision_pass["candidates"][1]["status"], "unprocessed")
        self.assertEqual(result.review_status, "partial")
        self.assertTrue(result.comments[1].blocks_approval)

    def test_no_exact_anchor_cannot_be_repaired_by_guessing_or_retry(self):
        file_level = ReviewComment(
            "src/whole.py", None, "A file-level issue", blocking=True, side="FILE"
        )
        missing = ReviewComment(
            "src/whole.py", 7, "No exact evidence here", blocking=True
        )
        request = replace(
            self.request(),
            diff=diff_for("src/whole.py").rstrip()
            + "\n@@ -18 +18 @@\n-before\n+after\n",
        )
        decisions = DecisionFixture()
        primary = ReviewFixture()
        run = run_decisions(
            request,
            ReviewResult("Fixture", (file_level, missing), "fixture"),
            provider=decisions,
            review_provider=primary,
            settings=configuration(),
            tracker=ResourceBudgetTracker(ResourceBudget.create()),
        )
        self.assertEqual(run.comments, (file_level, missing))
        self.assertEqual(
            run.decision_pass["unprocessed_reasons"], {"analysis_incomplete": 1}
        )
        (packet,) = json.loads(decisions.requests[0].state)["candidates"]
        self.assertEqual(packet["original"]["side"], "FILE")
        self.assertEqual(len(packet["evidence"]), 2)
        self.assertIn("+new", packet["evidence"][0]["text"])
        self.assertIn("+after", packet["evidence"][1]["text"])
        self.assertFalse(primary.verification_requests)
        self.assertEqual(run.review_status, "partial")

    def test_subordinate_batch_budget_retains_every_unprocessed_candidate(self):
        originals = [comment(body=f"Distinct concern {i}.") for i in range(5)]
        decision = DecisionFixture()
        run = self.service(
            ReviewFixture(comments=originals),
            decision,
            settings=configuration(max_calls=1),
        ).run(self.request())
        self.assertEqual(len(decision.dispatches), 1)
        self.assertEqual(run.outcome.provider_calls, 2)
        self.assertEqual([c.to_dict() for c in run.result.comments], originals)
        self.assertEqual(len(run.result.decision_pass["candidates"]), 5)
        self.assertEqual(
            run.result.decision_pass["candidates"][-1]["status"], "unprocessed"
        )
        self.assertEqual(run.result.review_status, "partial")
        self.assertEqual(
            run.result.decision_pass["unprocessed_reasons"], {"budget_exhausted": 1}
        )

    def test_unknown_output_reservation_is_not_refunded_for_later_batch(self):
        originals = [comment(body=f"Distinct concern {i}.") for i in range(5)]
        decision = DecisionFixture(failure="transport")
        run = self.service(
            ReviewFixture(comments=originals),
            decision,
            settings=configuration(max_output_bytes=8192),
        ).run(self.request())
        self.assertEqual(len(decision.dispatches), 1)
        self.assertEqual(run.outcome.provider_calls, 2)
        self.assertEqual(run.outcome.retry_attempts, 0)
        self.assertEqual(run.result.decision_pass["output_reserved"], 8192)
        self.assertEqual([c.to_dict() for c in run.result.comments], originals)
        self.assertEqual(run.result.review_status, "partial")

        self.assertEqual(
            run.result.decision_pass["unprocessed_reasons"],
            {"unclassified": 4, "budget_exhausted": 1},
        )

    def test_diagnostic_cannot_evict_near_limit_legacy_receipt(self):
        def run():
            tracker = ResourceBudgetTracker(ResourceBudget(), monotonic=lambda: 0.0)
            return (
                self.service(ReviewFixture(), DecisionFixture(failure="transport"))
                .run(self.request(), tracker=tracker)
                .result
            )

        result = run()
        legacy = dict(result.decision_pass, schema_version="1.0")
        del legacy["unprocessed_reasons"]
        with patch(
            "review_sensei.review_decision.MAX_RECEIPT_BYTES",
            len(canonical(legacy).encode()),
        ):
            near_limit = run()
        self.assertEqual(near_limit.review_status, "partial")
        self.assertEqual(near_limit.comments, result.comments)
        self.assertEqual(near_limit.decision_pass, legacy)

    def test_oversized_extension_output_stops_later_dispatch_and_retains_charges(self):
        for unknown_first in (False, True):
            with self.subTest(unknown_first=unknown_first):

                class OversizedDecision(DecisionFixture):
                    def evaluate(self, request, execution):
                        if not self.requests:
                            self.before_response_bytes = (
                                execution.tracker.response_bytes
                            )
                        self.requests.append(request)

                        def send(timeout, maximum):
                            self.dispatches.append((request.state, timeout, maximum))
                            if unknown_first and len(self.dispatches) == 1:
                                raise ProviderError("synthetic unknown response")
                            return "x" * (maximum + 1)

                        execution.execute(self.serialize_request(request), send)
                        raise AssertionError("oversized output must not be accepted")

                expected_calls = 2 if unknown_first else 1
                originals = [
                    comment(body=f"Distinct concern {i}.")
                    for i in range(7 if unknown_first else 4)
                ]
                decision = OversizedDecision()
                run = self.service(ReviewFixture(comments=originals), decision).run(
                    self.request()
                )
                self.assertEqual(len(decision.dispatches), expected_calls)
                receipt = run.result.decision_pass
                self.assertEqual(receipt["calls"], expected_calls)
                self.assertEqual(receipt["output_bytes"], 8193)
                self.assertEqual(receipt["output_reserved"], expected_calls * 8192 + 1)
                self.assertEqual(run.outcome.provider_calls, 1 + expected_calls)
                self.assertEqual(
                    run.outcome.response_bytes, decision.before_response_bytes + 8193
                )
                self.assertEqual(run.outcome.retry_attempts, 0)
                self.assertEqual([c.to_dict() for c in run.result.comments], originals)
                self.assertEqual(receipt["status"], "incomplete")
                self.assertEqual(run.result.review_status, "partial")

    def test_decision_input_bound_refuses_before_dispatch_without_losing_candidate(
        self,
    ):
        decision = DecisionFixture()
        run = self.service(
            ReviewFixture(), decision, settings=configuration(max_input_bytes=1)
        ).run(self.request())
        self.assertEqual(decision.dispatches, [])
        self.assertEqual(run.outcome.provider_calls, 1)
        self.assertEqual(run.result.comments[0].to_dict(), comment())
        self.assertEqual(run.result.review_status, "partial")

    def test_original_deadline_caps_decision_and_late_completion_is_partial(self):
        clock = [0.0]
        tracker = ResourceBudgetTracker(
            ResourceBudget.create(timeout_ms=1000), monotonic=lambda: clock[0]
        )
        review = ReviewFixture(after_review=lambda: clock.__setitem__(0, 0.8))
        decision = DecisionFixture(after_send=lambda: clock.__setitem__(0, 1.1))
        run = self.service(review, decision).run(self.request(), tracker=tracker)
        self.assertEqual(len(decision.dispatches), 1)
        self.assertAlmostEqual(decision.dispatches[0][1], 0.2)
        self.assertEqual(run.outcome.provider_calls, 2)
        self.assertEqual(run.result.review_status, "partial")
        self.assertTrue(run.result.comments[0].blocks_approval)
        self.assertEqual(
            run.result.decision_pass["unprocessed_reasons"], {"deadline_exceeded": 1}
        )

    def test_malformed_incomplete_and_transport_failures_retain_candidates(self):
        for failure in ("malformed", "incomplete", "transport"):
            with self.subTest(failure=failure):
                decision = DecisionFixture(failure=failure)
                run = self.service(ReviewFixture(), decision).run(self.request())
                self.assertEqual(len(decision.dispatches), 1)
                self.assertEqual(run.outcome.provider_calls, 2)
                self.assertEqual(run.result.review_status, "partial")
                self.assertEqual(run.result.comments[0].to_dict(), comment())
                self.assertEqual(run.result.decision_pass["status"], "incomplete")
                self.assertFalse(run.result.coverage_only_partial)
                self.assertIsNone(run.result.bounded_work_receipt)

    def test_optional_nonblocking_classification_retains_original_comment(self):
        original = comment(blocking=False)
        decision = DecisionFixture(answers={"kind": "optional_improvement"})
        run = self.service(ReviewFixture(comments=[original]), decision).run(
            self.request()
        )
        self.assertEqual(run.result.comments[0].to_dict(), original)
        self.assertFalse(run.result.comments[0].blocks_approval)
        self.assertEqual(run.result.review_status, "complete")
        self.assertEqual(
            run.result.decision_pass["candidates"][0]["action"], "optional_suggestion"
        )

    def test_optional_classification_cannot_waive_existing_blocker(self):
        decision = DecisionFixture(answers={"kind": "optional_improvement"})
        review = ReviewFixture()
        run = self.service(review, decision).run(self.request())
        self.assertEqual(run.result.comments[0].to_dict(), comment())
        self.assertTrue(run.result.comments[0].blocks_approval)
        self.assertEqual(run.result.review_status, "partial")
        self.assertEqual(
            run.result.decision_pass["candidates"][0]["action"], "human_review"
        )
        self.assertEqual(review.verification_requests, [])

    def test_duplicate_assessment_does_not_delete_candidates(self):
        originals = [comment(body="First concern."), comment(body="Second concern.")]
        decision = DecisionFixture(answers={"duplicate": "same_concern"})
        run = self.service(ReviewFixture(comments=originals), decision).run(
            self.request()
        )
        self.assertEqual([c.to_dict() for c in run.result.comments], originals)
        records = run.result.decision_pass["candidates"]
        self.assertEqual(len(records), 2)
        self.assertTrue(records[1]["suspected_duplicate"])
        self.assertTrue(all(c.blocks_approval for c in run.result.comments))

    def test_targeted_followup_batches_all_requested_candidates_once(self):
        review = ReviewFixture()
        decision = DecisionFixture(answers={"next": "verify_further"})
        run = self.service(review, decision).run(self.request("src/a.py", "src/b.py"))
        self.assertEqual(len(decision.dispatches), 1)
        self.assertEqual(len(review.verification_requests), 1)
        packet = json.loads(review.verification_requests[0].prompt)
        self.assertEqual(len(packet["candidates"]), 2)
        self.assertEqual(run.outcome.provider_calls, 3)
        self.assertEqual(len(run.result.comments), 2)
        self.assertTrue(all(c.blocks_approval for c in run.result.comments))
        self.assertTrue(run.result.decision_pass["verification_called"])
        self.assertEqual(run.result.review_status, "complete")

    def test_bounded_followup_keeps_candidate_that_does_not_fit_pending(self):
        request = replace(
            self.request(),
            diff=diff_for("src/a.py", "src/b.py").replace(
                "+new\n", "+data = '" + "é" * 1_500 + "'\n"
            ),
        )
        baseline_review = ReviewFixture()
        baseline_result = (
            self.service(
                baseline_review, DecisionFixture(answers={"next": "verify_further"})
            )
            .run(request)
            .result
        )
        baseline_prompt = baseline_review.verification_requests[0].prompt
        # Leave enough for one whole candidate, not enough for both.
        cap = baseline_result.decision_pass["input_bytes"] - 500
        review = ReviewFixture()
        result = (
            self.service(
                review,
                DecisionFixture(answers={"next": "verify_further"}),
                settings=configuration(max_input_bytes=cap),
            )
            .run(request)
            .result
        )
        self.assertEqual(len(review.verification_requests), 1)
        fitted = json.loads(review.verification_requests[0].prompt)["candidates"]
        self.assertEqual(fitted, json.loads(baseline_prompt)["candidates"][:1])
        self.assertEqual(
            [c["verification"] for c in result.decision_pass["candidates"]],
            ["supported", "unavailable"],
        )
        self.assertEqual(result.comments, baseline_result.comments)
        self.assertEqual(result.review_status, "partial")
        self.assertIn("Remaining verification input budget", result.summary)
        self.assertNotIn("Complete verification evidence did not fit", result.summary)
        self.assertLessEqual(result.decision_pass["input_bytes"], cap)

    def test_verification_deadline_stop_reports_deadline_not_input_budget(self):
        request = replace(
            self.request(),
            diff=diff_for("src/a.py", "src/b.py"),
        )
        initial = ReviewResult(
            "Fixture",
            tuple(ReviewComment(**comment(path)) for path in ("src/a.py", "src/b.py")),
            "fixture",
            review_status="complete",
        )
        clock = [0.0]

        class _SlowDecision(DecisionFixture):
            def evaluate(self, req, execution):
                res = super().evaluate(req, execution)
                clock[0] = 60.0
                return res

        review = ReviewFixture()
        result = run_decisions(
            request,
            initial,
            provider=_SlowDecision(answers={"next": "verify_further"}),
            review_provider=review,
            settings=configuration(timeout_ms=30_000),
            tracker=ResourceBudgetTracker(
                ResourceBudget.create(max_provider_calls=8, timeout_ms=120_000),
                monotonic=lambda: clock[0],
            ),
        )
        self.assertEqual(review.verification_requests, [])
        self.assertEqual(
            [c["verification"] for c in result.decision_pass["candidates"]],
            ["unavailable", "unavailable"],
        )
        self.assertIn("Remaining verification deadline expired", result.summary)
        self.assertNotIn("Remaining verification input budget", result.summary)

    def test_followup_splits_combined_overflow_without_dropping_evidence(self):
        request = replace(
            self.request(),
            diff=diff_for("src/a.py", "src/b.py").replace(
                "+new\n", "+x='" + "é" * 1_500 + "'\n"
            ),
        )
        initial = ReviewResult(
            "Fixture",
            tuple(ReviewComment(**comment(path)) for path in ("src/a.py", "src/b.py")),
            "fixture",
            review_status="complete",
        )

        def drive(candidate_request, review, **bounds):
            decision = DecisionFixture(answers={"next": "verify_further"})
            result = run_decisions(
                candidate_request,
                initial,
                provider=decision,
                review_provider=review,
                settings=configuration(),
                tracker=ResourceBudgetTracker(ResourceBudget.create(**bounds)),
            )
            self.assertEqual(
                result.decision_pass["calls"],
                len(decision.dispatches) + len(review.verification_requests),
            )
            return result

        baseline = ReviewFixture()
        drive(request, baseline)
        combined = baseline.verification_requests[0].prompt
        cap = len(combined.encode("utf-8")) - 1
        expected = json.loads(combined)["candidates"]
        for dimension in ("request", "tracker"):
            with self.subTest(dimension=dimension):
                review = ReviewFixture()
                result = drive(
                    replace(
                        request, limits=replace(request.limits, max_prompt_bytes=cap)
                    )
                    if dimension == "request"
                    else request,
                    review,
                    **({"max_prompt_bytes": cap} if dimension == "tracker" else {}),
                )
                self.assertEqual(len(review.verification_requests), 2)
                actual = []
                for sent in review.verification_requests:
                    self.assertLessEqual(len(sent.prompt.encode("utf-8")), cap)
                    actual.extend(json.loads(sent.prompt)["candidates"])
                self.assertEqual(actual, expected)
                self.assertEqual(
                    [c["verification"] for c in result.decision_pass["candidates"]],
                    ["supported", "supported"],
                )
                self.assertNotIn("verification evidence did not fit", result.summary)
                self.assertEqual(result.comments, initial.comments)
                self.assertTrue(all(c.blocks_approval for c in result.comments))

        review = ReviewFixture()
        limited = drive(
            replace(request, limits=replace(request.limits, max_prompt_bytes=cap)),
            review,
            max_provider_calls=2,
        )
        self.assertEqual(len(review.verification_requests), 1)
        self.assertEqual(limited.decision_pass["calls"], 2)
        self.assertEqual(limited.review_status, "partial")
        self.assertEqual(limited.comments, initial.comments)

    def test_singleton_can_fit_without_duplicate_triage_metadata(self):
        request = self.request()
        initial = ReviewResult(
            "Fixture",
            (ReviewComment(**comment()),),
            "fixture",
            review_status="complete",
        )
        review = ReviewFixture()
        decision = DecisionFixture(answers={"next": "verify_further"})

        def drive(candidate_request):
            return run_decisions(
                candidate_request,
                initial,
                provider=decision,
                review_provider=review,
                settings=configuration(),
                tracker=ResourceBudgetTracker(ResourceBudget.create()),
            )

        drive(request)
        compact = review.verification_requests.pop().prompt
        state = json.loads(decision.requests[0].state)
        original = state["candidates"][0]
        focused = json.loads(compact)["candidates"][0]
        self.assertEqual(focused["evidence"], original["evidence"])
        self.assertEqual(focused["original"], original["original"])
        self.assertNotIn("prior_matches", focused)
        legacy = canonical({**json.loads(compact), "candidates": [original]})
        cap = len(compact.encode("utf-8"))
        self.assertLess(cap, len(legacy.encode("utf-8")))
        result = drive(
            replace(
                request,
                limits=replace(request.limits, max_prompt_bytes=cap),
            )
        )
        self.assertEqual(len(review.verification_requests), 1)
        self.assertEqual(review.verification_requests[0].prompt, compact)
        self.assertEqual(
            result.decision_pass["candidates"][0]["verification"], "supported"
        )
        self.assertEqual(result.comments, initial.comments)

    def test_true_singleton_overflow_withholds_only_that_finding(self):
        request = replace(
            self.request(),
            diff=diff_for("src/a.py", "src/b.py").replace(
                "+new\n", "+x='" + "é" * 2_000 + "'\n", 1
            ),
        )
        initial = ReviewResult(
            "Fixture",
            tuple(ReviewComment(**comment(path)) for path in ("src/a.py", "src/b.py")),
            "fixture",
            review_status="complete",
        )
        review = ReviewFixture()
        # The decision transport is still admitted by its own tracker limit.
        request = replace(
            request, limits=replace(request.limits, max_prompt_bytes=3_500)
        )
        result = run_decisions(
            request,
            initial,
            provider=DecisionFixture(answers={"next": "verify_further"}),
            review_provider=review,
            settings=configuration(),
            tracker=ResourceBudgetTracker(ResourceBudget.create()),
        )
        self.assertEqual(len(review.verification_requests), 1)
        [sent] = json.loads(review.verification_requests[0].prompt)["candidates"]
        self.assertEqual(sent["candidate_id"], "c0001")
        self.assertEqual(
            [c["verification"] for c in result.decision_pass["candidates"]],
            ["unavailable", "supported"],
        )
        self.assertIn(
            "verification evidence did not fit for 1 candidate", result.summary
        )
        self.assertEqual(result.comments, initial.comments)
        self.assertEqual(result.review_status, "partial")

    def test_failed_verification_does_not_retry_or_clear_candidates(self):
        for outcome in (
            "malformed",
            "transport_failure",
            "contradicted",
            "insufficient_evidence",
        ):
            with self.subTest(outcome=outcome):
                review = ReviewFixture(verification=outcome)
                decision = DecisionFixture(answers={"next": "verify_further"})
                run = self.service(review, decision).run(self.request())
                self.assertEqual(len(review.verification_requests), 1)
                self.assertEqual(len(decision.dispatches), 1)
                self.assertEqual(run.outcome.provider_calls, 3)
                self.assertEqual(run.outcome.retry_attempts, 0)
                self.assertEqual(run.result.review_status, "partial")
                self.assertEqual(run.result.comments[0].to_dict(), comment())

    def test_followup_respects_remaining_original_call_budget(self):
        tracker = ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=2))
        decision = DecisionFixture(answers={"next": "verify_further"})
        review = ReviewFixture()
        run = self.service(review, decision).run(self.request(), tracker=tracker)
        self.assertEqual(len(decision.dispatches), 1)
        self.assertEqual(review.verification_requests, [])
        self.assertEqual(run.outcome.provider_calls, 2)
        self.assertEqual(run.result.review_status, "partial")
        self.assertTrue(run.result.comments[0].blocks_approval)

    def test_followup_preserves_explicit_review_model_selection(self):
        review = ReviewFixture()
        decision = DecisionFixture(answers={"next": "verify_further"})
        request = replace(self.request(), model="explicit-review-model")
        self.service(review, decision).run(request)
        self.assertEqual(review.review_requests[0].model, "explicit-review-model")
        self.assertEqual(len(review.verification_requests), 1)
        self.assertEqual(review.verification_requests[0].model, "explicit-review-model")

    def test_partial_analysis_refuses_decisions_and_preserves_incomplete_status(self):
        inactive = ReviewCategory(
            id="code",
            title="Code Quality",
            focus=("Accuracy",),
            applies_to=("src/**",),
        )
        stages = (
            Stage("review", "Review {diff}", ("summary", "comments")),
            Stage(
                "code",
                "Review {review_categories} {diff}",
                ("comments",),
                categories=(inactive,),
            ),
        )
        decision = DecisionFixture()
        run = self.service(ReviewFixture(), decision, stages=stages).run(
            replace(self.request(), active_category_ids=())
        )
        self.assertEqual(decision.dispatches, [])
        self.assertEqual(run.result.decision_pass["status"], "incomplete")
        self.assertEqual(run.result.review_status, "partial")
        self.assertEqual(run.outcome.status, "partial")

    def test_terminal_analysis_failure_keeps_unknown_output_reserved(self):
        class FailsSecondBatch(ReviewFixture):
            def complete(self, request):
                if self.review_requests:
                    self.review_requests.append(request)
                    raise ProviderError("synthetic terminal failure", transient=False)
                return super().complete(request)

        review = FailsSecondBatch()
        decision = DecisionFixture()
        tracker = ResourceBudgetTracker(ResourceBudget.create())
        request = self.request(
            "src/a.py",
            "src/b.py",
            orchestrate_large_changes=True,
            limits=ReviewLimits(max_diff_files=1),
        )
        run = self.service(
            review,
            decision,
            work_budgets=ReviewWorkBudgets(mode="unified", max_total_output_bytes=4096),
        ).run(request, tracker=tracker)
        self.assertEqual(len(review.review_requests), 2)
        self.assertGreater(review.review_requests[1].max_response_bytes, 0)
        self.assertEqual(tracker.transport_retries, 0)
        self.assertEqual(decision.dispatches, [])
        self.assertEqual(run.outcome.provider_calls, 2)
        self.assertEqual(run.result.review_status, "partial")
        self.assertEqual(run.result.comments[0].path, "src/a.py")
        self.assertTrue(run.result.comments[0].blocks_approval)
        self.assertEqual(run.result.decision_pass["status"], "incomplete")

    def test_full_summary_omits_optional_appendix_and_preserves_receipt(self):
        summary = "Reviewed synthetic changes."
        request = self.request(
            limits=ReviewLimits(max_summary_bytes=len(summary.encode()))
        )
        run = self.service(ReviewFixture(), DecisionFixture()).run(request)
        self.assertEqual(run.result.summary, summary)
        self.assertEqual(run.result.comments[0].to_dict(), comment())
        self.assertEqual(run.result.decision_pass["status"], "complete")
        self.assertEqual(run.result.review_status, "complete")
        self.assertEqual(run.outcome.provider_calls, 2)

    def test_result_capacity_failure_preserves_candidates_as_partial_without_receipt(
        self,
    ):
        stages = (Stage("review", "Review {diff}", ("summary", "comments")),)
        baseline = ReviewService(ReviewFixture(), stages=stages).run(self.request())
        original_bytes = len(
            json.dumps(baseline.result.to_dict(), separators=(",", ":")).encode()
        )
        request = self.request(limits=ReviewLimits(max_result_bytes=original_bytes))
        run = self.service(ReviewFixture(), DecisionFixture(), stages=stages).run(
            request
        )
        self.assertIsNotNone(run.result)
        self.assertEqual(run.result.summary, baseline.result.summary)
        self.assertEqual(run.result.comments, baseline.result.comments)
        self.assertIsNone(run.result.decision_pass)
        self.assertEqual(run.result.review_status, "partial")
        self.assertEqual(run.outcome.status, "partial")
        self.assertEqual(run.outcome.stage_summary["decision"], "incomplete")
        self.assertEqual(run.outcome.provider_calls, 2)

    def test_failed_decision_does_not_cache_complete_analysis_or_evict_prior(self):
        cache = ReviewContextCache()
        request = self.request(
            repository="org/repo",
            pull_request_number=1,
            base_sha="a" * 40,
            head_sha="b" * 40,
        )
        service = self.service(
            ReviewFixture(), DecisionFixture(failure="malformed"), cache=cache
        )
        current_key = service.context_cache_key(request)
        prior_key = replace(current_key, head_sha="c" * 40, model="older-model")
        cache.put(prior_key, (1, "full", 1))
        run = service.run(request)
        self.assertEqual(run.result.review_status, "partial")
        self.assertIsNone(cache.get(current_key))
        self.assertEqual(cache.get(prior_key), (1, "full", 1))

    def test_receipt_roundtrip_preserves_digest_and_candidates(self):
        run = self.service(ReviewFixture(), DecisionFixture()).run(self.request())
        document = json.loads(json.dumps(run.result.to_dict()))
        restored = ReviewResult.from_dict(document)
        self.assertEqual(restored.to_dict(), document)
        self.assertEqual(restored.content_digest(), run.result.content_digest())
        self.assertEqual(restored.comments, run.result.comments)

    def test_decision_model_and_policy_change_cache_identity(self):
        request = self.request(
            repository="org/repo",
            pull_request_number=1,
            base_sha="a" * 40,
            head_sha="b" * 40,
        )
        original = self.service(ReviewFixture(), DecisionFixture())
        changed_model = self.service(
            ReviewFixture(),
            DecisionFixture(model="decision-v2"),
            settings=configuration(model="decision-v2"),
        )
        changed_budget = self.service(
            ReviewFixture(), DecisionFixture(), settings=configuration(max_calls=2)
        )
        original_key = original.context_cache_key(request)
        self.assertIsNotNone(original_key)
        self.assertNotEqual(original_key, changed_model.context_cache_key(request))
        self.assertNotEqual(original_key, changed_budget.context_cache_key(request))
        disabled = ReviewService(
            ReviewFixture(),
            stages=original.stages,
            decision_configuration=configuration(enabled=False),
        )
        baseline = ReviewService(ReviewFixture(), stages=original.stages)
        self.assertEqual(
            disabled.context_cache_key(request), baseline.context_cache_key(request)
        )
        self.assertNotEqual(original_key, baseline.context_cache_key(request))

    def test_binary_only_partial_preserved_only_when_decisions_complete(self):
        binary_diff = (
            "diff --git a/assets/logo.png b/assets/logo.png\n"
            "index 1111111..2222222 100644\n"
            "Binary files a/assets/logo.png and b/assets/logo.png differ\n"
        )

        binary_request = replace(
            self.request("src/app.py"),
            diff=diff_for("src/app.py") + binary_diff,
        )
        clean_decision = DecisionFixture()
        clean_binary_run = self.service(ReviewFixture(comments=[]), clean_decision).run(
            binary_request
        )
        self.assertEqual(clean_binary_run.result.review_status, "partial")
        self.assertTrue(clean_binary_run.result.coverage_only_partial)
        self.assertEqual(clean_decision.dispatches, [])
        self.assertEqual(clean_binary_run.result.decision_pass["candidates"], [])

        advisory_decision = DecisionFixture(answers={"kind": "optional_improvement"})
        advisory_binary_run = self.service(
            ReviewFixture(comments=[comment(blocking=False)]),
            advisory_decision,
        ).run(binary_request)
        self.assertGreater(len(advisory_decision.dispatches), 0)
        self.assertEqual(advisory_binary_run.result.review_status, "partial")
        self.assertTrue(advisory_binary_run.result.coverage_only_partial)
        self.assertEqual(
            advisory_binary_run.result.decision_pass["candidates"][0]["action"],
            "optional_suggestion",
        )

        continue_blocking_decision = DecisionFixture()
        continue_blocking_run = self.service(
            ReviewFixture(comments=[comment(blocking=True)]),
            continue_blocking_decision,
        ).run(binary_request)
        self.assertGreater(len(continue_blocking_decision.dispatches), 0)
        self.assertEqual(continue_blocking_run.result.review_status, "partial")
        self.assertTrue(continue_blocking_run.result.coverage_only_partial)
        self.assertEqual(
            continue_blocking_run.result.decision_pass["candidates"][0]["action"],
            "continue",
        )

        human_review_decision = DecisionFixture(answers={"next": "human_review"})
        human_review_binary_run = self.service(
            ReviewFixture(comments=[comment(blocking=True)]),
            human_review_decision,
        ).run(binary_request)
        self.assertGreater(len(human_review_decision.dispatches), 0)
        self.assertEqual(human_review_binary_run.result.review_status, "partial")
        self.assertFalse(human_review_binary_run.result.coverage_only_partial)
        self.assertEqual(
            human_review_binary_run.result.decision_pass["candidates"][0]["action"],
            "human_review",
        )

        for failure in ("malformed", "transport"):
            with self.subTest(failure=failure):
                failed_decision = DecisionFixture(failure=failure)
                failed_run = self.service(
                    ReviewFixture(comments=[comment(blocking=False)]),
                    failed_decision,
                ).run(binary_request)
                self.assertGreater(len(failed_decision.dispatches), 0)
                self.assertEqual(failed_run.result.review_status, "partial")
                self.assertFalse(failed_run.result.coverage_only_partial)


if __name__ == "__main__":
    unittest.main()
