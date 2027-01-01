"""Exercise the qualification double through the real grouped-reassessment caller."""

import json
import unittest
from types import SimpleNamespace

from review_sensei_github.v6_reassessment_evidence import assess_group
from review_sensei_github.v6_reply_reassessment import (
    V6PendingFinding,
    V6ReassessmentContext,
    reassess_v6_human_reply,
)

from review_sensei.errors import ReviewInputError
from review_sensei.models import ProviderResponse
from tests.qualification.check_v6_reassessment_capture_qa import send


class GroupedQualificationTests(unittest.TestCase):
    def review(self, *, duplicate=False, disposition="addressed", omit=None):
        rule, guide = "limits.py", "limits.md"
        witnesses = {
            rule: "+refund_window_days = 14",
            guide: "+Refunds close after 14 days.",
        }
        explanation = (
            "The refund rule and merchant guide now use the same fourteen-day window."
        )
        finding = V6PendingFinding(
            "e" * 64,
            rule,
            "Does the guide agree with the enforced refund window?",
            required_paths=(guide,),
        )
        context = V6ReassessmentContext(
            "1" * 40,
            "2" * 40,
            (finding,),
            {path: f"@@ -0,0 +1 @@\n{quote}\n" for path, quote in witnesses.items()},
            explanation,
            immutable_evidence=True,
        )
        assessment = {
            "fingerprint": finding.fingerprint,
            "disposition": disposition,
            "rationale": explanation,
            "reply_excerpt": explanation,
            "diff_excerpt": witnesses[rule],
            "path_witnesses": witnesses,
        }
        if omit is not None:
            assessment.pop(omit)
        captured = []

        def complete(request):
            wire_group = json.loads(request.prompt.split("\n", 1)[1])["group_sha256"]
            scripted = {
                "group_sha256": wire_group,
                "reply_body": "Compared both refund-window changes.",
                "assessments": [assessment, assessment] if duplicate else [assessment],
            }
            event, actual, _ = send(request.prompt, {"reassessment_response": scripted})
            captured.append((event, actual, wire_group))
            return ProviderResponse(provider="fixture", text=json.dumps(actual))

        outcome = reassess_v6_human_reply(
            provider=SimpleNamespace(
                name="fixture", model="fixture", complete=complete
            ),
            context=context,
        )
        self.assertEqual(outcome.provider_calls, 1)
        ((event, returned, group),) = captured
        self.assertEqual(event["kind"], "infer_reassessment")
        self.assertEqual(event["packet"]["group_sha256"], group)
        self.assertEqual(event["packet"]["required_paths"], sorted(witnesses))
        return finding.fingerprint, returned, outcome

    def test_scripted_two_file_reply_clears_only_its_anchored_finding(self):
        fingerprint, _, outcome = self.review()
        self.assertEqual(outcome.cleared_fingerprints, (fingerprint,))

    def test_duplicate_scripted_assessment_is_not_forwarded_or_cleared(self):
        fingerprint, returned, outcome = self.review(duplicate=True)
        self.assertEqual(returned["assessments"], [])
        self.assertEqual(outcome.cleared_fingerprints, ())
        self.assertEqual(outcome.remaining_pending_fingerprints, (fingerprint,))

    def test_unhashable_scripted_dispositions_leave_the_finding_pending(self):
        for invalid in (["addressed"], {"value": "addressed"}):
            with self.subTest(disposition=invalid):
                fingerprint, returned, outcome = self.review(disposition=invalid)
                self.assertEqual(returned["assessments"], [])
                self.assertEqual(outcome.cleared_fingerprints, ())
                self.assertEqual(outcome.remaining_pending_fingerprints, (fingerprint,))

    def test_scripted_clearance_requires_complete_joint_evidence(self):
        for field in ("rationale", "reply_excerpt", "diff_excerpt", "path_witnesses"):
            with self.subTest(omit=field):
                fingerprint, returned, outcome = self.review(omit=field)
                self.assertEqual(returned["assessments"], [])
                self.assertEqual(outcome.remaining_pending_fingerprints, (fingerprint,))

    def test_reject_ambiguous_or_changed_pending_finding_shape(self):
        item = V6PendingFinding("e" * 64, "a.py", "Check consistency.")
        row = {**item.to_dict(), "required_paths": ["a.py", "b.py"]}

        def inspect(prompt, key, _plan):
            group = json.loads(prompt.split("\n", 1)[1])[key]
            scripted = {
                key: group,
                "reply_body": "Synthetic answer.",
                "assessments": [
                    {"fingerprint": item.fingerprint, "disposition": "addressed"}
                ],
            }
            event, actual, _ = send(prompt, {"reassessment_response": scripted})
            self.assertEqual(event["kind"], "infer_reassessment")
            self.assertEqual(event["packet"], {"unsupported": True})
            self.assertEqual(actual["assessments"], [])
            return actual

        for findings in (
            [row, row],
            [row | {"extra": "unexpected"}],
            [{key: value for key, value in row.items() if key != "body"}],
        ):
            with self.subTest(findings=findings):
                with self.assertRaises(ReviewInputError) as held:
                    assess_group(
                        head="1" * 40,
                        base="2" * 40,
                        findings=findings,
                        reply="Both files agree.",
                        patches={"a.py": "+window = 14", "b.py": "+limit = 14"},
                        limit=16_384,
                        available_calls=1,
                        available_bytes=16_384,
                        dispatch=inspect,
                    )
                self.assertEqual(
                    held.exception.diagnostic, "v6_reassessment_joint_unverified"
                )
