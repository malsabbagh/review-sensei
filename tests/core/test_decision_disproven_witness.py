"""Paired exact-head check: logic, original claim, control-flow scope and bytes."""

import copy
import json
import unittest
from dataclasses import replace

from test_review_decision_engine import DecisionFixture, configuration

from review_sensei.decision_provider import canonical
from review_sensei.errors import ReviewInputError
from review_sensei.models import (
    ProviderResponse,
    ReviewComment,
    ReviewRequest,
    ReviewResult,
)
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.review_decision import run_decisions
from review_sensei.review_decision_exception import verified_fresh_settlement
from review_sensei.review_decision_receipt import validate_decision_receipt

HEAD = "1" * 40
DIFF = (
    "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
    "@@ -1,2 +1,2 @@\n def ready():\n-    return None\n+    return False\n"
)
CLAIM = ReviewComment(
    "app.py",
    2,
    "This return statement returns None.",
    blocking=True,
    effective_blocking=True,
)


class Verifier:
    model = "verifier"
    name = "fixture"

    def __init__(self, **overrides):
        self.calls = 0
        self.overrides = overrides

    def complete(self, request):
        self.calls += 1
        self.request = request
        data = json.loads(request.prompt)
        answer = dict(
            outcome="contradicted",
            claim_digest=data["claim_digest"],
            quantifier="single_statement",
            path_check="contradiction_established",
            scope_check="complete",
            witness_ids=[data["witnesses"][0]["witness_id"]],
        )
        answer.update(self.overrides)
        return ProviderResponse(canonical(answer), self.name, self.model)


def examine(
    claim=CLAIM, *, diff=DIFF, decision=None, verifier=None, mode="enforce", **options
):
    request = ReviewRequest(diff=diff, head_sha=HEAD)
    original = ReviewResult("Evaluated.", (claim,), "fixture", review_status="complete")
    return run_decisions(
        request,
        original,
        provider=decision or DecisionFixture(answers={"evidence": "contradicted"}),
        review_provider=verifier or Verifier(),
        settings=configuration(verdict_mode=mode),
        tracker=ResourceBudgetTracker(ResourceBudget.create()),
        **options,
    )


class ClaimProofTests(unittest.TestCase):
    def test_disproven_is_fresh_claim_and_head_bound_and_does_not_delete_comment(self):
        verifier = Verifier()
        result = examine(verifier=verifier)
        self.assertTrue(verifier.request.json_mode)
        self.assertIn("JSON", json.loads(verifier.request.prompt)["instructions"])
        [record] = result.decision_pass["candidates"]
        self.assertEqual(
            (result.review_status, record["settlement"], verifier.calls),
            ("complete", "disproven_verified", 1),
        )
        self.assertEqual(result.comments, (CLAIM,))
        self.assertTrue(verified_fresh_settlement(record, CLAIM, head_sha=HEAD))
        self.assertFalse(verified_fresh_settlement(record, CLAIM, head_sha="2" * 40))
        self.assertFalse(
            verified_fresh_settlement(
                record,
                replace(CLAIM, body="This return statement returns True."),
                head_sha=HEAD,
            )
        )
        self.assertNotIn("return False", canonical(result.decision_pass))
        self.assertNotIn("This return statement", canonical(result.decision_pass))
        self.assertEqual(
            ReviewResult.from_dict(result.to_dict()).decision_pass, result.decision_pass
        )

    def test_nearby_source_and_verifier_agreement_never_close_a_cross_caller_concern(
        self,
    ):
        for body in (
            "No caller validates the result.",
            "A caller passes a malformed value.",
            "This return statement returns None. A caller skips the check.",
            "This return statement returns False.",
        ):
            with self.subTest(body=body):
                result = examine(replace(CLAIM, body=body))
                [row] = result.decision_pass["candidates"]
                self.assertEqual(
                    (result.review_status, row["settlement"], row["reason"]),
                    ("partial", "needs_human", "unverified_claim_scope"),
                )
                self.assertIsNone(row["proof"])

    def test_control_flow_is_not_a_line_regex_or_a_hash(self):
        for source in (
            "@@ -1,3 +1,3 @@\n msg='''\n-return None\n+return False\n '''\n",
            "@@ -1,5 +1,5 @@\n def ready():\n     try:\n-        return None\n+        return False\n     finally:\n         return None\n",
            "@@ -1,2 +7,2 @@\n def ready():\n-    return None\n+    return False\n",
        ):
            line = 3 if "try:" in source else 8 if "+7,2" in source else 2
            diff = DIFF[: DIFF.index("@@")] + source
            result = examine(replace(CLAIM, line=line), diff=diff)
            self.assertIsNone(result.decision_pass["candidates"][0]["proof"])
        for invalid in (
            {"outcome": "supported"},
            {"path_check": "not_established"},
            {"scope_check": "incomplete"},
            {"witness_ids": ["f" * 64]},
            {"quantifier": "cross_caller"},
            {"claim_digest": "d" * 64},
        ):
            self.assertEqual(
                examine(verifier=Verifier(**invalid)).review_status, "partial"
            )

    def test_tampered_evidence_and_reason_are_rejected_during_receipt_restore(self):
        good = examine().decision_pass
        for target, value in (
            ("sha256", "0" * 64),
            ("head_sha", "0" * 40),
            ("path", "somewhere.py"),
        ):
            receipt = copy.deepcopy(good)
            receipt["candidates"][0]["excerpts"][0][target] = value
            with self.assertRaises(ReviewInputError):
                validate_decision_receipt(receipt)
        bad = copy.deepcopy(good)
        bad["candidates"][0]["assessments"]["evidence"] = "insufficient_evidence"
        with self.assertRaises(ReviewInputError):
            validate_decision_receipt(bad)

    def test_uncertain_or_insufficient_never_runs_contradiction_verifier(self):
        primary = Verifier()
        result = examine(
            decision=DecisionFixture(answers={"evidence": "insufficient_evidence"}),
            verifier=primary,
        )
        self.assertEqual((result.review_status, primary.calls), ("partial", 0))
