"""Cold-run recovery at the public v6 workflow's native GitHub write boundary."""

from __future__ import annotations

import json
import signal
import tempfile
from pathlib import Path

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

from tests.github.test_v6_one_writer_runner import APP_ID
from tests.qualification.qualify_v6_installed_convergence import (
    BASE,
    D,
    InstalledPRCase,
    finding,
)
from tests.qualification.v6_qualification_transport import run_installed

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

    check_workspace = False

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
        with tempfile.TemporaryDirectory() as scratch:
            workspace = Path(scratch) / "projection" if self.check_workspace else None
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
                workspace=workspace,
            )
            if workspace is not None:
                self.check_projection(result, workspace, head)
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

    def check_projection(self, result, workspace, head):
        from review_sensei_github.v6_workspace_projection import (
            V6LocalProjectionIndex,
            inspect_v6_workspace_offline,
        )

        outcome = result["outcome"]
        if result["interrupted"]:
            self.assertIsNone(outcome)
            self.assertFalse(list(workspace.rglob("projection.sqlite")))
            return
        (blob,) = workspace.glob("review-sensei/v1/runs/*/artifacts/sha256/*")
        data = json.loads(blob.read_bytes())
        self.assertFalse(data["local_projection_authoritative"])
        if outcome["status"] != "completed":
            self.assertFalse(data.get("current_approval_valid"))
            return
        (index,) = workspace.rglob("projection.sqlite")
        snap = V6LocalProjectionIndex(index, read_only=True).snapshot()
        self.assertEqual(snap["meta"]["writer_authority"], "false")
        self.assertTrue(snap["batches"])
        self.assertEqual(data["projected_head_sha"], head)
        self.assertEqual(data["effect_certainty"], "confirmed")
        (review,) = [
            r for r in result["pr"]["reviews"] if r["id"] == data["github_effect_id"]
        ]
        self.assertEqual(review["commit_id"], head)
        self.assertIn(review["state"], ("COMMENTED", "CHANGES_REQUESTED"))
        (check,) = [
            r for r in result["pr"]["check_runs"] if r["id"] == data["check_run_id"]
        ]
        self.assertEqual(check["head_sha"], head)
        self.assertEqual(check["conclusion"], data["check_conclusion"])
        self.assertEqual(data["check_conclusion"], outcome["check_conclusion"])
        self.assertEqual(
            data["current_approval_valid"], outcome["check_conclusion"] == "success"
        )
        if data["current_approval_valid"]:
            (approval,) = [
                r
                for r in result["pr"]["reviews"]
                if r["id"] == data["approval_review_id"]
            ]
            self.assertEqual(
                (approval["commit_id"], approval["state"]), (head, "APPROVED")
            )
        else:
            self.assertTrue(data["finding_instances"])
        offline = inspect_v6_workspace_offline(workspace, index.parents[1].name)
        self.assertFalse(offline["authoritative_approval"])
        self.assertEqual(offline["next_safe_action"], "hold")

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
        state = {
            "COMMENT": "COMMENTED",
            "REQUEST_CHANGES": "CHANGES_REQUESTED",
            "APPROVE": "APPROVED",
        }[name]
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
        self.assert_no_new_inference(resumed, len(self.model_calls(killed)))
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
        self.assert_no_new_inference(replay, len(self.model_calls(killed)))
        self.assert_no_new_effects(replay, resumed)

    def test_kill_after_accepted_comment(self):
        self.assert_pr_recovery("COMMENT")

    def test_kill_after_accepted_check(self):
        self.assert_pr_recovery("check")

    def test_kill_after_accepted_approval(self):
        self.assert_pr_recovery("APPROVE")

    def assert_ledger_cut(self, killed, record):
        self.assertEqual(killed["rc"], 128 + signal.SIGKILL)
        self.assertIsNone(killed["outcome"])
        self.assertEqual(killed["coordinator"]["state"], "ACTIVE")
        self.assertEqual(killed["interrupted"]["kind"], "issue_comment")
        (comment,) = [c for c, r in self.durable(killed["pr"]) if r == record]
        self.assertEqual(comment["id"], killed["interrupted"]["id"])
        self.assertTrue(verify_app_authored_record(comment, expected_app_id=APP_ID))

    def assert_no_new_inference(self, job, original_calls):
        self.assertEqual(self.model_calls(job), [])
        self.assertEqual(job["outcome"]["model_calls_started"], 0)
        self.assertEqual(job["outcome"]["operation_model_calls_total"], original_calls)

    def assert_no_new_effects(self, job, prior):
        self.assertEqual(job["events"], [])
        for key in (
            "reviews",
            "check_runs",
            "comments",
            "review_comments",
            "review_threads",
        ):
            self.assertEqual(job["pr"][key], prior["pr"][key], key)

    def assert_order_limit_blocks(self, job, head):
        self.assertEqual((job["rc"], job["outcome"]["status"]), (0, "completed"))
        (review,) = job["pr"]["reviews"]
        self.assertEqual(
            (review["commit_id"], review["state"]), (head, "CHANGES_REQUESTED")
        )
        (inline,) = job["pr"]["review_comments"]
        self.assertIn(D, inline["body"])
        self.assertEqual(inline["original_commit_id"], head)
        (check,) = job["pr"]["check_runs"]
        self.assertEqual((check["head_sha"], check["conclusion"]), (head, "failure"))
        self.assertNotIn("approval_review_id", job["outcome"])

    def test_kill_after_validated_batch_before_assembled_result(self):
        head = self.commit(WITH_BLOCKER, "Introduce a distinct order-limit defect")
        killed = self.job(
            head,
            label="validated blocking batch stored, acknowledgment lost",
            scenario={"findings": [finding(D, BLOCKER_LINE)]},
            fault={"kill_after": "validated_batch_output"},
        )
        (output,) = self.selected(killed, BatchOutputRecord)
        self.assert_ledger_cut(killed, output)
        (dispatch,) = self.selected(killed, BatchDispatchRecord)
        self.assertEqual(
            (output.operation_id, output.plan_sha256, output.batch_id, output.attempt),
            (
                dispatch.operation_id,
                dispatch.plan_sha256,
                dispatch.batch_id,
                dispatch.attempt,
            ),
        )
        self.assertEqual(
            [e["kind"] for e in self.model_calls(killed)],
            ["infer_review", "infer_decision"],
        )
        self.assertEqual(output.provider_calls, 2)
        self.assertEqual(output.decision_pass["status"], "complete")
        self.assertEqual(self.selected(killed, UnresolvedResultRecord), [])
        self.assertEqual(self.selected(killed, WriteIntentRecord), [])
        self.assertFalse(killed["pr"]["reviews"] or killed["pr"]["check_runs"])

        # A different runner, with no findings supplied to its provider: only the
        # accepted batch on the PR can account for the blocking inline finding.
        resumed = self.job(head, label="assemble from the accepted batch")
        self.assertNotEqual(killed["pid"], resumed["pid"])
        self.assert_order_limit_blocks(resumed, head)
        self.assert_no_new_inference(resumed, output.provider_calls)
        self.assertEqual(self.selected(resumed, BatchDispatchRecord), [dispatch])
        self.assertEqual(self.selected(resumed, BatchOutputRecord), [output])
        (comment,) = [c for c, r in self.durable(resumed["pr"]) if r == output]
        self.assertEqual(comment["id"], killed["interrupted"]["id"])
        self.assertTrue(verify_app_authored_record(comment, expected_app_id=APP_ID))
        replay = self.job(head, label="repeat the delivery of the validated batch")
        self.assertEqual((replay["rc"], replay["outcome"]["status"]), (0, "completed"))
        self.assert_no_new_inference(replay, output.provider_calls)
        self.assert_no_new_effects(replay, resumed)

    def test_push_after_validated_clean_batch_requires_new_analysis(self):
        killed = self.job(
            self.first,
            label="clean batch accepted before the push",
            fault={"kill_after": "validated_batch_output"},
        )
        (old_output,) = self.selected(killed, BatchOutputRecord)
        self.assert_ledger_cut(killed, old_output)
        self.assertEqual(old_output.findings, ())
        self.assertEqual(old_output.provider_calls, 1)
        head = self.commit(WITH_BLOCKER, "Introduce a defect after the runner died")
        current = self.job(
            head,
            label="review changed head after losing the old batch acknowledgment",
            scenario={"findings": [finding(D, BLOCKER_LINE)]},
        )
        self.assert_order_limit_blocks(current, head)
        self.assertNotEqual(current["pid"], killed["pid"])
        self.assertEqual(
            [e["kind"] for e in self.model_calls(current)],
            ["infer_review", "infer_decision"],
        )
        self.assertEqual(current["outcome"]["operation_model_calls_total"], 2)
        (result,) = self.selected(current, UnresolvedResultRecord)
        self.assertEqual(result.pr_head_sha, head)
        self.assertNotEqual(result.operation_id, old_output.operation_id)
        (new_output,) = self.selected(
            current, BatchOutputRecord, operation_id=result.operation_id
        )
        self.assertEqual(new_output.provider_calls, 2)
        self.assertEqual(
            self.selected(current, BatchOutputRecord), [old_output, new_output]
        )

    def assert_recovered_saved_result(self, head, findings):
        killed = self.job(
            head,
            label="saved result before any publication intent",
            scenario={"findings": findings},
            fault={"kill_after": "saved_result"},
        )
        (result,) = self.selected(killed, UnresolvedResultRecord, pr_head_sha=head)
        self.assert_ledger_cut(killed, result)
        self.assertEqual(self.selected(killed, WriteIntentRecord), [])
        for name in EFFECT:
            self.assertEqual(self.effect_ids(killed, name), [])
        original_calls = len(self.model_calls(killed))
        self.assertGreater(original_calls, 0)
        # No provider scenario is repeated. The PR is the only surviving review result.
        recovered = self.job(
            head, label="publish the retained result on a fresh runner"
        )
        self.assertEqual(
            (recovered["rc"], recovered["outcome"]["status"]), (0, "completed")
        )
        self.assertNotEqual(recovered["pid"], killed["pid"])
        self.assert_no_new_inference(recovered, original_calls)
        self.assertEqual(self.selected(recovered, UnresolvedResultRecord), [result])
        review_stage = "REQUEST_CHANGES" if findings else "COMMENT"
        self.assertEqual(len(self.effect_ids(recovered, review_stage)), 1)
        self.assertEqual(len(self.effect_ids(recovered, "check")), 1)
        self.assertEqual(
            recovered["outcome"]["check_conclusion"],
            "failure" if findings else "success",
        )
        self.assertEqual(
            len(self.effect_ids(recovered, "APPROVE")), 0 if findings else 1
        )
        self.assertTrue(all(r["commit_id"] == head for r in recovered["pr"]["reviews"]))
        self.assertEqual([c["head_sha"] for c in recovered["pr"]["check_runs"]], [head])
        self.assertEqual(
            recovered["outcome"]["check_run_id"], self.effect_ids(recovered, "check")[0]
        )
        if findings:
            self.assertNotIn("approval_review_id", recovered["outcome"])
            (inline,) = recovered["pr"]["review_comments"]
            self.assertIn(D, inline["body"])
            self.assertEqual(inline["original_commit_id"], head)
        else:
            self.assertEqual(
                recovered["outcome"]["approval_review_id"],
                self.effect_ids(recovered, "APPROVE")[0],
            )
        replay = self.job(head, label="redelivery after publishing the retained result")
        self.assertEqual((replay["rc"], replay["outcome"]["status"]), (0, "completed"))
        self.assert_no_new_inference(replay, original_calls)
        self.assert_no_new_effects(replay, recovered)

    def test_kill_after_clean_result_before_first_publication_intent(self):
        self.assert_recovered_saved_result(self.first, [])

    def test_kill_after_blocking_result_before_first_publication_intent(self):
        head = self.commit(WITH_BLOCKER, "Introduce a distinct order-limit defect")
        self.assert_recovered_saved_result(head, [finding(D, BLOCKER_LINE)])

    def assert_hold_after_intent(self, stage, previous):
        killed = self.job(
            self.first,
            label=f"intent retained but no native {stage} submitted",
            fault={"kill_after": f"intent:{EFFECT[stage]}"},
        )
        (intent,) = self.selected(
            killed, WriteIntentRecord, pr_head_sha=self.first, effect_kind=EFFECT[stage]
        )
        self.assert_ledger_cut(killed, intent)
        self.assertEqual(
            self.selected(
                killed, CompletionReceiptRecord, operation_id=intent.operation_id
            ),
            [],
        )
        for name in EFFECT:
            self.assertEqual(
                len(self.effect_ids(killed, name)), int(name in previous), name
            )
        original_calls = len(self.model_calls(killed))
        self.assertGreater(original_calls, 0)
        for attempt in range(2):
            held = self.job(
                self.first,
                label=f"redelivery {attempt + 1} with ambiguous {stage} intent",
            )
            self.assertNotEqual(held["pid"], killed["pid"])
            self.assertEqual((held["rc"], held["outcome"]["status"]), (1, "hold"))
            if attempt == 0:
                self.assertEqual(
                    held["outcome"]["diagnostic"],
                    "unproved_non_submission_after_intent",
                )
            self.assert_no_new_inference(held, original_calls)
            self.assert_no_new_effects(held, killed)
            self.assertNotIn("approval_review_id", held["outcome"])

    def test_kill_before_submitting_native_comment(self):
        self.assert_hold_after_intent("COMMENT", ())

    def test_kill_before_submitting_native_check(self):
        self.assert_hold_after_intent("check", ("COMMENT",))

    def test_kill_before_submitting_native_approval(self):
        self.assert_hold_after_intent("APPROVE", ("COMMENT", "check"))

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
