"""A duplicated concern digest does not remove either original thread as a competitor."""

from dataclasses import replace

from review_sensei.human_assessment import finding_instance_fingerprint
from tests.github.test_v6_prior_disposition_delivery import (
    FIRST,
    MOVED,
    ORIGINAL,
    OTHER,
    SECOND,
    _fp,
    _PriorDispositionHarness,
)


class CompetingPriorPublicationsTests(_PriorDispositionHarness):
    def test_competing_original_prevents_linking_to_another_thread(self):
        self._assert_separate_finding(competing=True)

    def test_unassessed_original_prevents_linking_to_another_thread(self):
        self._assert_separate_finding(competing=False)

    def _assert_separate_finding(self, *, competing):
        duplicate = replace(OTHER, symbol="save_item", defect_kind="missing_guard")
        sibling = replace(
            duplicate, line=3, body="A second store path also misses its guard."
        )
        self.assertEqual(_fp(duplicate), _fp(sibling))
        self.assertNotEqual(
            finding_instance_fingerprint(duplicate),
            finding_instance_fingerprint(sibling),
        )
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self._seed_review_envelope_and_thread(
            comments=(duplicate, sibling), review_head=SECOND
        )
        new_id = finding_instance_fingerprint(MOVED)
        self.new_findings = (MOVED,)
        self.same = {(_fp(ORIGINAL), new_id)}
        (self.same if competing else self.uncertain_pairs).add((_fp(duplicate), new_id))

        out, env = self._run()

        self.assertEqual(
            [r["new_finding_id"] for r in env["prior_finding_dispositions"]],
            [None, None, None],
        )
        (comment,) = env["comments"]
        self.assertIn(MOVED.body, comment["body"])
        self.assertEqual(
            {
                p["thread_id"]
                for packet in self.decisions
                for p in packet["prior_findings"].values()
            },
            {"THREAD-1", "THREAD-2", "THREAD-3"},
        )
        self.assertFalse(any(n["isResolved"] for n in self.pr.review_threads))
        self.assertNotIn("approval_review_id", out)
