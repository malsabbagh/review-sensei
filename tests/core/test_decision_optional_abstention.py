"""Contract for per-row dispatch state and trusted optional abstentions."""

import unittest
from dataclasses import replace

from test_decision_disproven_witness import CLAIM, examine
from test_review_decision_engine import DecisionFixture

from review_sensei.decision_diagnostics import (
    DecisionAnswerError,
    DecisionReason,
    DecisionUnavailable,
)
from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewResult
from review_sensei.review_decision_exception import record_dispatch

CERT = dict(
    finding_classification="validated-inputs-v1", unresolved_carried_blockers=False
)
OPTIONAL = replace(CLAIM, blocking=False, effective_blocking=False)


class Fail(DecisionFixture):
    def __init__(self, mode):
        super().__init__()
        self.mode = mode

    def evaluate(self, request, work):
        if self.mode == "presend":
            raise DecisionUnavailable(
                DecisionReason.BUDGET, "rejected before transmission"
            )
        work.execute(self.serialize_request(request), lambda timeout, maximum: "{}")
        if self.mode == "refusal":
            raise DecisionAnswerError(
                DecisionReason.REFUSAL, refused_subject=request.questions[0].subject
            )
        if self.mode == "badjson":
            raise DecisionAnswerError(DecisionReason.INVALID_RESPONSE)
        raise DecisionUnavailable(
            DecisionReason.TRANSPORT_TIMEOUT, "uncertain delivery"
        )


class OptionalAndDispatchTests(unittest.TestCase):
    def test_states_distinguish_presend_ambiguous_and_completed_refusal(self):
        for mode, state in (
            ("presend", "never_sent"),
            ("refusal", "completed"),
            ("timeout", "possibly_accepted"),
            ("badjson", "possibly_accepted"),
        ):
            with self.subTest(mode=mode):
                result = examine(decision=Fail(mode))
                row = result.decision_pass["candidates"][0]
                self.assertEqual(row["dispatch_state"], state)
                self.assertEqual(
                    result.decision_origin_provenance["candidates"][
                        row["candidate_id"]
                    ]["dispatch_state"],
                    state,
                )
                self.assertEqual(len(row["attempt_ids"]), int(state != "never_sent"))
                self.assertEqual(result.review_status, "partial")
                self.assertFalse(result.decision_pass["verification_called"])
                if state != "never_sent":
                    with self.assertRaises(ReviewInputError):
                        record_dispatch(row, row["attempt_ids"][0], state)

    def test_carveout_keeps_optional_finding_and_diagnostic_without_holding_complete_primary(
        self,
    ):
        res = examine(OPTIONAL, decision=Fail("presend"), **CERT)
        self.assertEqual(res.review_status, "complete")
        self.assertEqual(res.comments, (OPTIONAL,))
        row = res.decision_pass["candidates"][0]
        self.assertEqual(
            (row["reason"], row["dispatch_state"]),
            ("optional_abstention", "never_sent"),
        )
        self.assertEqual(
            res.decision_pass["unprocessed_reasons"], {"budget_exhausted": 1}
        )
        self.assertEqual(
            ReviewResult.from_dict(res.to_dict()).decision_pass, res.decision_pass
        )

    def test_carveout_is_not_a_raw_optional_label_coverage_or_retained_blocker_override(
        self,
    ):
        for finding, changes in (
            (OPTIONAL, {"finding_classification": None}),
            (replace(OPTIONAL, body="Optional nit", blocking=None), {}),
            (replace(OPTIONAL, effective_blocking=None), {}),
            (replace(OPTIONAL, needs_human=True), {}),
            (OPTIONAL, {"analysis_complete": False}),
            (OPTIONAL, {"unresolved_carried_blockers": True}),
            (OPTIONAL, {"unresolved_carried_blockers": None}),
        ):
            with self.subTest(changes=changes, finding=finding):
                result = examine(
                    finding, decision=Fail("presend"), **{**CERT, **changes}
                )
                self.assertEqual(result.review_status, "partial")

    def test_unclassified_low_impact_model_proposal_is_never_assumed_safe(self):
        c = replace(OPTIONAL, effective_blocking=None, blocking=None)
        result = examine(c, decision=DecisionFixture(), **CERT)
        self.assertEqual(result.review_status, "partial")
        self.assertEqual(
            result.decision_pass["candidates"][0]["settlement"], "needs_human"
        )
