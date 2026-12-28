"""Run two changed-head finding checks with the released wheel environment.

From the checkout root, use python -m tests.qualification.qualify_v6_installed_dispositions.
"""

import unittest
from collections import Counter

from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment
from tests.qualification.qualify_v6_installed_convergence import InstalledPRCase

ORIGINAL = ReviewComment(
    "legacy.py",
    2,
    "save_item persists absent values without validation.",
    blocking=True,
    severity="high",
)
MOVED = ReviewComment(
    "store.py", 5, "An absent item is still written.", blocking=True, severity="high"
)
DISTINCT = ReviewComment(
    "store.py", 2, "An absent item is deleted.", blocking=True, severity="high"
)
SAVE = "def save_item(value):\n    return write_item(value)\n"
GUARD = "    if value is None: raise ValueError('missing')"


class InstalledPriorFindingNegatives(InstalledPRCase):
    def setUp(self):
        super().setUp()
        (self.repo / ORIGINAL.path).write_text(SAVE, encoding="utf-8")
        self.first = self.commit_changes("Add save operation")
        initial, _ = self.run_head(
            "original", self.first, {"findings": [ORIGINAL.to_dict()]}, run_id=5002
        )
        self.assert_verdict(initial, self.first, eligible=False)
        (original_thread,) = initial["pr"]["review_threads"]
        self.thread = original_thread["id"]
        self.fingerprint = finding_lifecycle_for_comment(ORIGINAL).fingerprint
        self.initial_pid = initial["pid"]
        self.initial_comments = initial["pr"]["comments"]

    def commit_changes(self, subject):
        self.git("add", "--all")
        self.git("commit", "-qm", subject)
        return self.git("rev-parse", "HEAD")

    def assert_changed_head(self, result, head, counts, *, scenario, status, run_id):
        self.assertNotEqual(self.initial_pid, result["pid"])
        self.assert_verdict(result, head, eligible=False)
        expected = Counter(counts)
        expected["issue_comment"] += 2 * self.expect_check_ledger
        actual = Counter(e["kind"] for e in result["events"])
        if self.expect_packed_changed_head:
            # Keep the old event contract intact. Remove only the one physical
            # carried intent that satisfied the independent packed fixture oracle.
            from tests.qualification.v6_changed_head_controls import assert_controls
            from tests.qualification.v6_changed_head_oracle import (
                assert_packed_publication,
            )

            marker_id = assert_packed_publication(
                self, result, head=head, run_id=run_id, status=status
            )
            # The oracle binds the reporting append and intent to the result.
            expected["issue_comment"] += 2 * int(
                result["outcome"].get("provider_usage") is not None
            )
            assert_controls(
                self,
                result,
                marker_id=marker_id,
                head=head,
                run_id=run_id,
                status=status,
            )
            actual = Counter(
                e["kind"]
                for e in result["events"]
                if (e["kind"], e.get("id")) != ("issue_comment", marker_id)
            )
        self.assertEqual(actual, expected)
        self.assertEqual(
            [e["event"] for e in result["events"] if e["kind"] == "review"],
            ["REQUEST_CHANGES"],
        )
        self.assertTrue(
            all(not t["isResolved"] for t in result["pr"]["review_threads"])
        )

        if self.expect_packed_changed_head:
            calls = sum(v for kind, v in expected.items() if kind.startswith("infer_"))
            self.assertEqual(result["outcome"]["model_calls_started"], calls)
            self.assertEqual(result["outcome"]["operation_model_calls_total"], calls)
            replay, _ = self.run_head(
                "same changed-head event", head, scenario, run_id=run_id
            )
            self.assert_replay(result, replay)
            self.assertEqual(
                result["outcome"]["operation_model_calls_total"],
                replay["outcome"]["operation_model_calls_total"],
            )

    def test_moved_match_and_distinct_operation(self):
        (self.repo / ORIGINAL.path).rename(self.repo / MOVED.path)
        (self.repo / MOVED.path).write_text(
            "def remove_item(value):\n    return delete_item(value)\n\n" + SAVE,
            encoding="utf-8",
        )
        head = self.commit_changes("Move save and add a separate deletion operation")
        moved_id = finding_instance_fingerprint(MOVED)
        scenario = {
            "findings": [MOVED.to_dict(), DISTINCT.to_dict()],
            "equivalence": {moved_id: {self.fingerprint: "write_item(value)"}},
        }
        result, envelope = self.run_head(
            "moved and distinct", head, scenario, run_id=5003
        )
        (row,) = envelope["prior_finding_dispositions"]
        self.assertEqual(
            (row["status"], row["thread_id"], row["new_finding_id"], row["head_sha"]),
            ("still_present", self.thread, moved_id, head),
        )
        self.assertIn("return write_item(value)", row["evidence_excerpt"])
        self.assertEqual(row["fingerprint"], self.fingerprint)
        self.assertEqual(
            [(c["path"], c["line"]) for c in envelope["comments"]],
            [(DISTINCT.path, DISTINCT.line)],
        )
        self.assertEqual(len(result["pr"]["review_threads"]), 2)
        self.assert_changed_head(
            result,
            head,
            {
                "infer_review": 1,
                "infer_verify": 1,
                "infer_decision": 3,
                "issue_comment": 7,
                "review": 1,
                "inline_comment": 1,
                "check": 1,
            },
            scenario=scenario,
            status="still_present",
            run_id=5003,
        )

    def test_stale_fix_keeps_original_open(self):
        (self.repo / ORIGINAL.path).write_text(
            SAVE.replace("    return", GUARD + "\n    return"), encoding="utf-8"
        )
        head = self.commit_changes("Guard the save operation")
        scenario = {
            "response_head": self.first,
            "assessments": [
                {
                    "fingerprint": self.fingerprint,
                    "evidence_path": ORIGINAL.path,
                    "evidence_excerpt": "+" + GUARD,
                    "rationale": "The guard rejects an absent value before it reaches write_item.",
                }
            ],
        }
        result, envelope = self.run_head("stale fix", head, scenario, run_id=5003)
        (verification,) = (e for e in result["events"] if e["kind"] == "infer_verify")
        self.assertEqual(
            (verification["head"], verification["response_head"]), (head, self.first)
        )
        self.assertEqual(verification["candidates"], [self.fingerprint])
        (row,) = envelope["prior_finding_dispositions"]
        self.assertEqual(
            (row["status"], row["thread_id"], row["head_sha"], row["evidence_excerpt"]),
            ("uncertain", self.thread, head, ""),
        )
        self.assertEqual(row["fingerprint"], self.fingerprint)
        self.assertEqual(envelope["resolved_finding_fingerprints"], [])
        self.assertEqual(len(result["pr"]["review_threads"]), 1)
        self.assert_changed_head(
            result,
            head,
            {
                "infer_review": 1,
                "infer_verify": 1,
                "issue_comment": 7,
                "review": 1,
                "check": 1,
            },
            scenario=scenario,
            status="uncertain",
            run_id=5003,
        )


if __name__ == "__main__":
    unittest.main()
