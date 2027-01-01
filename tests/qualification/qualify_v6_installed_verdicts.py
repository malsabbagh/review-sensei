"""Exercise the installed workflow's shell status and native verdict together."""

import json

from tests.qualification.qualify_v6_installed_convergence import (
    A_FIX,
    BASE,
    BUGS,
    POLICY,
    A,
    B,
    InstalledPRCase,
    finding,
)
from tests.qualification.qualify_v6_installed_finding_lifecycle import PRICE_FIXED
from tests.qualification.v6_qualification_transport import run_installed


class InstalledWorkflowVerdicts(InstalledPRCase):
    def setUp(self):
        super().setUp()
        self.head = self.commit(BUGS, "Exercise a finding-bearing review")

    def review(self, run_id, *, blocker=False, fault=None, scenario=None):
        output = run_installed(
            launcher=self.launcher,
            repo=self.repo,
            state_dir=self.state,
            head=self.head,
            base=self.base,
            run_id=run_id,
            workflow_sha=self.workflow_sha,
            scenario=scenario
            if scenario is not None
            else {"findings": [finding(A, 4)] if blocker else []},
            candidate_archives=self.candidate_archives,
            fault=fault,
        )
        outcome = output["outcome"] or {}
        self.evidence.append(
            {
                "step": str(run_id),
                "rc": output["rc"],
                "verdict": outcome.get("published_review_verdict"),
                "diagnostic": outcome.get("diagnostic"),
                "artifacts": output["artifacts"],
                "effects": [
                    e for e in output["events"] if e["kind"] in {"review", "check"}
                ],
            }
        )
        return output

    def assert_replayed_verdict(self, *, blocker, verdict, states, gate):
        result = self.review(6101, blocker=blocker)
        replay = self.review(6102, blocker=blocker)
        for output in (result, replay):
            outcome = output["outcome"]
            self.assertEqual(
                (
                    output["rc"],
                    outcome.get("published_review_verdict"),
                    outcome.get("check_conclusion"),
                ),
                (0, verdict, gate),
                outcome,
            )
            self.assertEqual(
                [(r["state"], r["commit_id"]) for r in output["pr"]["reviews"]],
                [(s, self.head) for s in states],
            )
            self.assertEqual(len(output["pr"]["check_runs"]), 1)
        self.assert_replay(result, replay)
        return result

    def test_clean_approval_and_replay(self):
        self.assert_replayed_verdict(
            blocker=False, verdict=0, states=["COMMENTED", "APPROVED"], gate="success"
        )

    def test_verified_fix_resolves_original_change_request_thread_and_approves(self):
        first = self.review(6201, blocker=True)
        self.assertEqual(
            (first["rc"], first["outcome"].get("published_review_verdict")), (0, 1)
        )
        (original,) = first["pr"]["review_threads"]
        self.head = self.commit(
            BUGS.replace("return price + quantity", A_FIX.strip()),
            "Fix the price calculation",
        )
        scenario = {"assessments": [PRICE_FIXED]}
        fixed = self.review(6202, scenario=scenario)
        self.assertEqual(
            (
                fixed["rc"],
                fixed["outcome"].get("published_review_verdict"),
                fixed["outcome"].get("check_conclusion"),
            ),
            (0, 0, "success"),
            fixed["outcome"],
        )
        self.assertEqual(
            [(t["id"], t["isResolved"]) for t in fixed["pr"]["review_threads"]],
            [(original["id"], True)],
        )
        self.assertEqual(
            fixed["pr"]["reviews"][-1]["id"], fixed["outcome"]["approval_review_id"]
        )
        self.assert_replay(fixed, self.review(6203, scenario=scenario))

    def test_required_fixes_and_replay(self):
        result = self.assert_replayed_verdict(
            blocker=True, verdict=1, states=["CHANGES_REQUESTED"], gate="failure"
        )
        (review,) = result["pr"]["reviews"]
        (thread,) = result["pr"]["review_threads"]
        (root,) = thread["comments"]["nodes"]
        self.assertEqual(root["pullRequestReview"]["databaseId"], review["id"])
        self.assertIn(A, root["body"])
        self.assertIn("Reviewed the inventory changes.", review["body"])
        # A live readback that loses the submitted state cannot confirm the saved receipt.
        ledger = self.state / "host.json"
        state = json.loads(ledger.read_text())
        state["pr"]["reviews"][0]["state"] = "COMMENTED"
        ledger.write_text(json.dumps(state))
        contradicted = self.review(6103, blocker=True)
        self.assertNotEqual(contradicted["rc"], 0)
        self.assertNotIn("published_review_verdict", contradicted["outcome"])
        self.assertEqual(len(contradicted["pr"]["reviews"]), 1)

    def test_denied_request_changes_is_job_failure(self):
        out = self.review(6104, blocker=True, fault={"deny_review": "REQUEST_CHANGES"})
        self.assertEqual(out["rc"], 1)
        self.assertNotIn("published_review_verdict", out["outcome"])
        self.assertEqual(out["pr"]["reviews"], [])

    def test_retry_adopts_an_accepted_change_request_after_a_lost_response(self):
        interrupted = self.review(
            6111, blocker=True, fault={"kill_after": "REQUEST_CHANGES"}
        )
        self.assertIsNone(interrupted["outcome"])
        (review,) = interrupted["pr"]["reviews"]
        self.assertEqual(review["state"], "CHANGES_REQUESTED")
        recovered = self.review(6112, blocker=True)
        self.assertEqual(recovered["rc"], 0, recovered["outcome"])
        self.assertEqual(recovered["outcome"]["published_review_verdict"], 1)
        self.assertEqual(recovered["outcome"]["check_conclusion"], "failure")
        self.assertEqual(recovered["outcome"]["model_calls_started"], 0)
        self.assertEqual(recovered["pr"]["reviews"], [review])
        self.assertFalse(any(e["kind"] == "review" for e in recovered["events"]))

    def test_invalid_runner_input_preserves_exit_two(self):
        out = self.review(6110, fault={"invalid_runner_input": "pull_request"})
        self.assertEqual(out["rc"], 2)
        self.assertIsNone(out["outcome"])
        self.assertEqual(out["events"], [])

    def test_denied_approval_is_job_failure(self):
        out = self.review(6105, fault={"deny_review": "APPROVE"})
        self.assertNotEqual(out["rc"], 0)
        self.assertNotIn("published_review_verdict", out["outcome"])
        self.assertEqual([r["state"] for r in out["pr"]["reviews"]], ["COMMENTED"])

    def test_head_changed_before_verdict_is_job_failure(self):
        future = self.commit(BUGS + "\n", "Advance synthetic PR head")
        out = self.review(6106, fault={"advance_after_thread_scan": future})
        self.assertTrue(
            any(e["kind"] == "head_advanced_after_thread_scan" for e in out["events"])
        )
        self.assertNotEqual(out["rc"], 0)
        self.assertNotIn("published_review_verdict", out["outcome"])

    def use_policy(self, policy):
        self.git("checkout", "-q", self.base)
        (self.repo / ".reviewsensei.yml").write_text(policy, encoding="utf-8")
        self.base = self.commit(BASE, "Select review policy")
        self.head = self.commit(BUGS, "Review on the selected policy")

    def test_blocking_policy_keeps_its_failing_check_and_comment(self):
        self.use_policy(POLICY.replace("reviews: auto-approve", "reviews: blocking"))
        out = self.review(6109, blocker=True)
        self.assertEqual(out["rc"], 0)
        self.assertEqual(out["outcome"].get("published_review_verdict"), 2)
        self.assertEqual(out["outcome"]["check_conclusion"], "failure")
        self.assertEqual([r["state"] for r in out["pr"]["reviews"]], ["COMMENTED"])

    def test_human_decision_does_not_complete_the_job(self):
        self.use_policy(POLICY + "review:\n  quality: high-signal\n")
        out = self.review(6107, scenario={"findings": [finding(B, 8)]})
        self.assertEqual(out["rc"], 0)
        self.assertEqual(out["outcome"].get("published_review_verdict"), 2)
        self.assertEqual(out["outcome"]["check_conclusion"], "action_required")
        self.assertIn(
            "human_adjudication_open",
            out["outcome"].get("post_delivery_diagnostics", []),
        )
        self.assertEqual([r["state"] for r in out["pr"]["reviews"]], ["COMMENTED"])

    def test_provider_error_does_not_complete_the_job(self):
        out = self.review(6108, scenario={"unavailable": True})
        self.assertNotEqual(out["rc"], 0)
        self.assertNotIn("published_review_verdict", out["outcome"])
        self.assertFalse(
            any(
                r["state"] in {"CHANGES_REQUESTED", "APPROVED"}
                for r in out["pr"]["reviews"]
            )
        )
