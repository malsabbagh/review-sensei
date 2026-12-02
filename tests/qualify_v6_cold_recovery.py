"""Cold-run recovery at the public v6 workflow's native GitHub write boundary."""

from __future__ import annotations

import signal

from review_sensei_github.v6_recovery_ledger import (
    BatchDispatchRecord,
    BatchOutputRecord,
    CompletionReceiptRecord,
    OwnerMarkerRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    extract_v6_record_markers,
    verify_app_authored_record,
)

from tests.qualify_v6_installed_convergence import BASE, D, InstalledPRCase, finding
from tests.test_v6_one_writer_runner import APP_ID
from tests.v6_qualification_transport import run_installed

CLEAN = BASE + "\n\ndef total_price(price, quantity):\n    return price * quantity\n"
WITH_BLOCKER = (
    CLEAN + "\n\ndef limited_order(limit, quantity):\n    return max(limit, quantity)\n"
)
BLOCKER_LINE = len(WITH_BLOCKER.splitlines())
EFFECT = {
    "COMMENT": "pr_review_publish",
    "check": "check_run",
    "APPROVE": "pr_approval_publish",
}
DRAIN = "/github/v6/lease/drain"
RECONCILE = "/github/v6/lease/complete-reconcile"
ACQUIRE = "/github/v6/lease/acquire"


class InstalledColdRecovery(InstalledPRCase):
    """Keep only synthetic GitHub and coordinator state between killed runner jobs."""

    def setUp(self):
        if not hasattr(signal, "SIGKILL"):
            self.skipTest("requires a POSIX runner for real process interruption")
        super().setUp()
        self.policy = self.policy.replace(
            "  writes: true\n", "  writes: true\n  artifacts: none\n"
        )
        self.run_number = 6000
        # Put the artifact policy into the trusted base. Follow-up heads retain it.
        self.git("checkout", "-q", "main")
        (self.repo / ".reviewsensei.yml").write_text(self.policy, encoding="utf-8")
        self.base = self.commit(BASE, "Disable diagnostics artifacts")
        self.git("checkout", "-q", "-B", "feature", self.base)
        self.first = self.commit(CLEAN, "Compute total price")

    def job(self, head, *, label, scenario=None, fault=None):
        self.run_number += 1
        result = run_installed(
            launcher=self.launcher,
            repo=self.repo,
            state_dir=self.state,
            head=head,
            base=self.base,
            run_id=self.run_number,
            scenario=scenario or {},
            workflow_sha=self.workflow_sha,
            candidate_archives=self.candidate_archives,
            event_action="synchronize",
            fault=fault,
        )
        self.assertEqual(result["plan"]["artifacts"], "none")
        scope = result["coordinator"]
        self.evidence.append(
            {
                "label": label,
                "workflow": self.workflow_sha,
                "head": head,
                "pid": result["pid"],
                "run": self.run_number,
                "rc": result["rc"],
                "outcome": result["outcome"],
                "interrupted": result["interrupted"],
                "events": result["events"],
                "coordinator": {
                    k: scope[k]
                    for k in ("state", "generation", "lease_epoch", "token_cleared")
                },
            }
        )
        return result

    @staticmethod
    def durable(pr):
        return [
            (c, r) for c in pr["comments"] for r in extract_v6_record_markers(c["body"])
        ]

    @classmethod
    def selected(cls, job, cls_, **keys):
        return [
            r
            for _, r in cls.durable(job["pr"])
            if isinstance(r, cls_)
            and all(getattr(r, key, None) == value for key, value in keys.items())
        ]

    @staticmethod
    def model_calls(job):
        return [event for event in job["events"] if event["kind"].startswith("infer_")]

    @staticmethod
    def effect_ids(job, name):
        if name == "check":
            return [r["id"] for r in job["pr"]["check_runs"]]
        state = {"COMMENT": "COMMENTED", "APPROVE": "APPROVED"}[name]
        return [r["id"] for r in job["pr"]["reviews"] if r["state"] == state]

    def assert_interrupted(self, killed, stage):
        self.assertEqual(killed["rc"], 128 + signal.SIGKILL)
        self.assertIsNone(killed["outcome"])
        self.assertTrue(self.model_calls(killed), "initial review did no actual work")
        self.assertEqual(killed["coordinator"]["state"], "ACTIVE")
        self.assertFalse(killed["coordinator"]["token_cleared"])
        self.assertNotIn("active_token", killed["coordinator"])
        self.assertEqual(self.effect_ids(killed, stage), [killed["interrupted"]["id"]])
        (intent,) = self.selected(killed, WriteIntentRecord, effect_kind=EFFECT[stage])
        (owner,) = self.selected(killed, OwnerMarkerRecord)
        self.assertEqual(
            (intent.pr_head_sha, intent.generation, intent.writer_epoch),
            (self.first, owner.generation, owner.lease_epoch),
        )
        self.assertEqual(
            self.selected(
                killed, CompletionReceiptRecord, operation_id=intent.operation_id
            ),
            [],
        )
        for c, r in self.durable(killed["pr"]):
            if r == intent:
                self.assertTrue(verify_app_authored_record(c, expected_app_id=APP_ID))
        (result,) = self.selected(
            killed, UnresolvedResultRecord, pr_head_sha=self.first
        )
        (dispatch,) = self.selected(
            killed, BatchDispatchRecord, operation_id=result.operation_id
        )
        (output,) = self.selected(
            killed, BatchOutputRecord, operation_id=result.operation_id
        )
        self.assertEqual(
            (dispatch.batch_id, dispatch.plan_sha256, dispatch.attempt),
            (output.batch_id, output.plan_sha256, output.attempt),
        )
        self.assertEqual(output.provider_calls, len(self.model_calls(killed)))
        self.evidence[-1]["durable_analysis"] = {
            "dispatch": dispatch.record_id,
            "output": output.record_id,
            "result": result.payload_sha256,
            "recorded_calls": output.provider_calls,
        }
        return intent

    def assert_pr_recovery(self, stage):
        killed = self.job(
            self.first,
            label=f"accepted {stage}, runner killed",
            fault={"kill_after": stage},
        )
        intent = self.assert_interrupted(killed, stage)
        resumed = self.job(self.first, label=f"recover {stage} on same head")
        self.assertNotEqual(killed["pid"], resumed["pid"])
        self.assertEqual(
            (resumed["rc"], resumed["outcome"]["status"]), (0, "completed")
        )
        self.assertTrue(resumed["outcome"]["lease_released"])
        self.assertEqual(resumed["outcome"]["model_calls_started"], 0)
        self.assertEqual(self.model_calls(resumed), [])
        self.assertEqual(
            resumed["outcome"]["operation_model_calls_total"],
            len(self.model_calls(killed)),
        )
        calls = resumed["coordinator_calls"]
        self.assertLess(calls.index(DRAIN), calls.index(RECONCILE))
        self.assertLess(calls.index(RECONCILE), calls.index(ACQUIRE))
        self.assertEqual(
            resumed["coordinator"]["generation"],
            killed["coordinator"]["generation"] + 1,
        )
        self.assertTrue(resumed["coordinator"]["token_cleared"])
        self.assertEqual(resumed["coordinator"]["state"], "IDLE")
        (receipt,) = self.selected(
            resumed, CompletionReceiptRecord, operation_id=intent.operation_id
        )
        self.assertEqual(
            (receipt.writer_epoch, receipt.payload_sha256, receipt.github_effect_id),
            (intent.writer_epoch, intent.payload_sha256, killed["interrupted"]["id"]),
        )
        self.assertTrue(
            any(
                r == receipt and verify_app_authored_record(c, expected_app_id=APP_ID)
                for c, r in self.durable(resumed["pr"])
            )
        )
        self.assertEqual(
            resumed["pr"]["comments"][: len(killed["pr"]["comments"])],
            killed["pr"]["comments"],
        )
        for name in EFFECT:
            before, after = (
                self.effect_ids(killed, name),
                self.effect_ids(resumed, name),
            )
            self.assertEqual(len(after), 1, f"{name} must appear exactly once")
            if before:
                self.assertEqual(after, before)
        self.assertEqual(resumed["outcome"]["check_conclusion"], "success")
        self.assertEqual(
            resumed["outcome"]["approval_review_id"],
            self.effect_ids(resumed, "APPROVE")[0],
        )
        self.assertTrue(
            all(r["commit_id"] == self.first for r in resumed["pr"]["reviews"])
        )
        replay = self.job(
            self.first, label="same-head redelivery after successful recovery"
        )
        self.assertEqual((replay["rc"], replay["outcome"]["status"]), (0, "completed"))
        self.assertEqual(replay["outcome"]["model_calls_started"], 0)
        self.assertEqual(
            replay["outcome"]["operation_model_calls_total"],
            len(self.model_calls(killed)),
        )
        self.assertEqual(replay["events"], [])
        for key in (
            "reviews",
            "check_runs",
            "comments",
            "review_comments",
            "review_threads",
        ):
            self.assertEqual(replay["pr"][key], resumed["pr"][key], key)

    def test_kill_after_accepted_comment(self):
        self.assert_pr_recovery("COMMENT")

    def test_kill_after_accepted_check(self):
        self.assert_pr_recovery("check")

    def test_kill_after_accepted_approval(self):
        self.assert_pr_recovery("APPROVE")

    def test_head_changes_during_predecessor_check_readback(self):
        killed = self.job(
            self.first,
            label="old head check accepted, runner killed",
            fault={"kill_after": "check"},
        )
        intent = self.assert_interrupted(killed, "check")
        next_head = self.commit(WITH_BLOCKER, "Introduce a distinct order-limit defect")
        stale = self.job(
            self.first,
            label="new head arrives during old-head readback",
            fault={"advance_during_check_read": next_head},
        )
        (barrier,) = stale["events"]
        self.assertEqual(
            barrier,
            {
                "kind": "head_advanced_during_reconciliation",
                "old_head": self.first,
                "new_head": next_head,
                "old_check_ids": self.effect_ids(killed, "check"),
            },
        )
        self.assertEqual((stale["rc"], stale["outcome"]["status"]), (1, "hold"))
        self.assertEqual(stale["outcome"]["diagnostic"], "v6_pr_head_mismatch")
        self.assertEqual(stale["outcome"]["model_calls_started"], 0)
        self.assertEqual(
            stale["outcome"]["operation_model_calls_total"],
            len(self.model_calls(killed)),
        )
        self.assertNotIn(ACQUIRE, stale["coordinator_calls"])
        self.assertTrue(stale["coordinator"]["token_cleared"])
        self.assertNotIn("approval_review_id", stale["outcome"])
        self.assertEqual(stale["pr"]["head_sha"], next_head)
        for key in (
            "reviews",
            "check_runs",
            "comments",
            "review_comments",
            "review_threads",
        ):
            self.assertEqual(stale["pr"][key], killed["pr"][key], key)
        self.assertFalse(
            self.selected(
                stale, CompletionReceiptRecord, operation_id=intent.operation_id
            )
        )
        current = self.job(
            next_head,
            label="review actual new head",
            scenario={"findings": [finding(D, BLOCKER_LINE)]},
        )
        self.assertEqual(
            (current["rc"], current["outcome"]["status"]), (0, "completed")
        )
        self.assertTrue(
            self.model_calls(current),
            "must review the new diff, not reuse the old verdict",
        )
        self.assertEqual(self.effect_ids(current, "APPROVE"), [])
        self.assertIn(
            current["outcome"]["check_conclusion"], {"failure", "action_required"}
        )
        self.assertEqual(
            [r["commit_id"] for r in current["pr"]["reviews"]], [self.first, next_head]
        )
        self.assertEqual(
            [r["head_sha"] for r in current["pr"]["check_runs"]],
            [self.first, next_head],
        )
        self.assertEqual(current["pr"]["check_runs"][0], killed["pr"]["check_runs"][0])
        replay = self.job(next_head, label="new head redelivery")
        self.assertEqual(replay["events"], [])
        self.assertEqual(replay["outcome"]["model_calls_started"], 0)
        for key in (
            "reviews",
            "check_runs",
            "comments",
            "review_comments",
            "review_threads",
        ):
            self.assertEqual(replay["pr"][key], current["pr"][key], key)
