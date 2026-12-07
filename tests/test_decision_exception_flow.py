"""Integration of the actual aggregate planner, wire encoder, bounded fetch and settlement."""

import hashlib
import unittest
from dataclasses import replace

from test_decision_disproven_witness import CLAIM, DIFF, HEAD, Verifier
from test_review_decision_engine import DecisionFixture, configuration

from review_sensei.decision_diagnostics import DecisionReason, DecisionUnavailable
from review_sensei.decision_provider import canonical
from review_sensei.models import ReviewRequest, ReviewResult
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.review_decision import run_decisions
from review_sensei.review_decision_evidence import PinnedEvidenceExcerpt


def excerpt(path, text, line=1, kind="caller"):
    return PinnedEvidenceExcerpt(
        path,
        HEAD,
        line,
        line + len(text.splitlines()) - 1,
        None,
        kind,
        text,
        hashlib.sha256(text.encode()).hexdigest(),
    )


class Source:
    def __init__(self, contents):
        self.contents = iter(contents)
        self.calls = 0

    def fetch(self, **inputs):
        self.calls += 1
        return next(self.contents, ())


class SequenceDecisions(DecisionFixture):
    def __init__(self, answers):
        super().__init__()
        self.steps = iter(answers)

    def evaluate(self, request, work):
        evidence = next(self.steps)
        if evidence == "timeout":

            def failed(timeout, maximum):
                raise DecisionUnavailable(DecisionReason.TRANSPORT_TIMEOUT, "ambiguous")

            work.execute(self.serialize_request(request), failed)
        self.answers.update(evidence=evidence)
        return super().evaluate(request, work)


class IntegratedDecisionTests(unittest.TestCase):
    def execute(
        self,
        *,
        comments=(CLAIM,),
        diff=DIFF,
        decisions,
        source,
        settings=None,
        verifier=None,
        **options,
    ):
        return run_decisions(
            ReviewRequest(diff=diff, head_sha=HEAD),
            ReviewResult("Complete.", comments, "fixture", review_status="complete"),
            provider=decisions,
            review_provider=verifier or Verifier(),
            settings=settings or configuration(verdict_mode="enforce", max_calls=8),
            tracker=ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=8)),
            evidence_fetcher=source,
            **options,
        )

    def test_real_progress_two_distinct_requests_exact_state_and_terminal_verifier_once(
        self,
    ):
        raw = "def consumes_flag():\n    return ready()\n"
        source = Source([(excerpt("usage.py", raw),)])
        decision = SequenceDecisions(["insufficient_evidence", "contradicted"])
        verifier = Verifier()
        result = self.execute(source=source, decisions=decision, verifier=verifier)
        row = result.decision_pass["candidates"][0]
        self.assertEqual(
            (source.calls, len(decision.requests), verifier.calls), (1, 2, 1)
        )
        self.assertEqual(
            (row["settled_at_round"], row["settlement"]), (1, "disproven_verified")
        )
        self.assertNotEqual(*row["attempt_ids"])
        self.assertNotIn("consumes_flag", decision.requests[0].state)
        self.assertIn("consumes_flag", decision.requests[1].state)
        self.assertEqual(
            result.decision_pass["evidence_fetch_bytes"], len(raw.encode())
        )
        self.assertNotIn("consumes_flag", canonical(result.decision_pass))

    def test_duplicate_hash_changed_by_padding_cannot_trigger_another_provider_request(
        self,
    ):
        # Contains the original two lines only, plus a comment not executable evidence.
        source = Source(
            [
                (
                    excerpt(
                        "app.py",
                        "def ready():\n    return False\n# padding only\n",
                        kind="enclosing_scope",
                    ),
                )
            ]
        )
        decision = SequenceDecisions(["insufficient_evidence"])
        result = self.execute(source=source, decisions=decision)
        row = result.decision_pass["candidates"][0]
        self.assertEqual(
            (row["reason"], source.calls, len(decision.requests)),
            ("no_new_evidence", 1, 1),
        )
        self.assertEqual(result.decision_pass["evidence_fetch_calls"], 1)

    def test_global_fetch_bound_across_findings(self):
        source = Source(
            [(excerpt("first.py", "call()\n"),), (excerpt("unused.py", "other()\n"),)]
        )
        decision = SequenceDecisions(["insufficient_evidence", "supported"])
        other = replace(CLAIM, body="Second concern.")
        result = self.execute(
            comments=(CLAIM, other),
            source=source,
            decisions=decision,
            settings=configuration(
                verdict_mode="enforce", max_total_evidence_fetch_calls=1
            ),
        )
        self.assertEqual((source.calls, len(decision.requests)), (1, 2))
        self.assertEqual(
            [r["reason"] for r in result.decision_pass["candidates"]],
            ["confirmed_defect", "budget_exhausted"],
        )

    def test_ambiguous_hop_is_never_replayed_and_cannot_clear(self):
        source = Source([(excerpt("other.py", "new_line()\n"),)])
        decision = SequenceDecisions(["insufficient_evidence", "timeout"])
        res = self.execute(source=source, decisions=decision)
        row = res.decision_pass["candidates"][0]
        self.assertEqual(
            (
                res.review_status,
                source.calls,
                row["dispatch_state"],
                len(row["attempt_ids"]),
            ),
            ("partial", 1, "possibly_accepted", 2),
        )
        self.assertEqual(row["reason"], "ambiguous_dispatch")
        self.assertIsNone(row["proof"])

    def test_budget_or_expired_outer_deadline_is_not_a_new_entitlement(self):
        s = Source([(excerpt("not_read.py", "x()\n"),)])
        settings = configuration(verdict_mode="enforce", max_calls=1)
        v = self.execute(
            source=s,
            decisions=SequenceDecisions(["insufficient_evidence"]),
            settings=settings,
        )
        self.assertEqual(
            (s.calls, v.decision_pass["candidates"][0]["reason"]),
            (0, "budget_exhausted"),
        )
        v = self.execute(
            source=s,
            decisions=SequenceDecisions([]),
            outer_deadline_ms=10,
            wall_clock_ms=lambda: 11,
        )
        row = v.decision_pass["candidates"][0]
        self.assertEqual(
            (s.calls, row["dispatch_reason"], row["dispatch_state"]),
            (0, "deadline_exceeded", "never_sent"),
        )

    def test_shadow_off_and_shadow_real_pass_use_same_legacy_config_and_no_fetch(self):
        source = Source([])
        results = []
        for mode in (None, "shadow"):
            d = SequenceDecisions(["supported"])
            res = self.execute(
                source=source,
                decisions=d,
                settings=configuration(verdict_mode=mode),
                wall_clock_ms=lambda: 10,
            )
            # Legacy receipt contains real elapsed time; do not erase semantic data.
            row = dict(res.decision_pass)
            row.pop("elapsed_ms")
            results.append(
                (
                    res.review_status,
                    row,
                    res.comments,
                    res.summary,
                    [req.digest() for req in d.requests],
                )
            )
        self.assertEqual(source.calls, 0)
        self.assertEqual(results[0], results[1])
