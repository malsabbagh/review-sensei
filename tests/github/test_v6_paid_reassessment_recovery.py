"""Cold V6 reply recovery at three distinct paid-analysis boundaries (#245)."""

from __future__ import annotations

import copy
import json
import multiprocessing
import os
import tempfile
import unittest
from dataclasses import replace
from unittest.mock import patch

from review_sensei_github.v6_recovery_ledger import (
    CompletionReceiptRecord,
    DurableHoldRecord,
    UnresolvedResultRecord,
    extract_v6_record_markers,
    format_v6_record_comment,
)

from review_sensei.models import ProviderResponse, ReviewComment
from review_sensei.outcomes import ResourceBudgetTracker
from tests.github.test_v6_wave2b_integration import _Wave2BHarness

_OP_END = ":issue_reply:904"


def _job(connection, mode, prior, run_id, scratch):
    """Only synthetic PR and coordinator state cross process boundaries, never a token."""
    tempfile.tempdir = scratch  # the parent cleans up even after a hard kill
    h = _Wave2BHarness()
    h.setUp()
    try:
        h.sandbox.enter_context(
            patch("socket.socket.connect", side_effect=AssertionError("offline"))
        )
        if prior is None:
            h._seed_review_envelope_and_thread(
                comments=tuple(
                    ReviewComment(path, None, body, side="FILE", needs_human=True)
                    for path, body in [
                        ("src/a.py", "Verify the full oversized policy."),
                        ("src/b.py", "Verify the normal change."),
                    ]
                )
            )
        else:
            vars(h.pr).update(prior["pr"])
            vars(h.store).update(prior["coordinator"])
        h.pr.run_id = run_id
        os.environ["GITHUB_RUN_ID"] = str(run_id)
        h.source_comment.update(
            id=904, body="@sensei The policy is checked against the updated code."
        )
        # Repetition fits the lossless final dictionary frame, but the whole actual
        # patch does not fit a single request. An ordinary second file follows it.
        h.reassessment_base["src/a.py"] = ("before " + "δ" * 91 + "\n") * 800
        h.reassessment_head["src/a.py"] = ("after " + "ϐ" * 91 + "\n") * 800
        calls = []
        clock_reads = None

        def snapshot(stage, result=None):
            connection.send(
                {
                    "stage": stage,
                    "outcome": result,
                    "calls": calls,
                    "pid": os.getpid(),
                    "pr": {
                        k: v
                        for k, v in vars(h.pr).items()
                        if k not in {"handle_app", "handle_wf"}
                    },
                    "coordinator": {
                        k: v
                        for k, v in vars(h.store).items()
                        if k not in {"pr", "clock", "calls", "active_token"}
                    },
                }
            )
            if stage != "done":
                # Parent kills the runner after the remote endpoint accepted
                # the request. No finally/cleanup can produce a new receipt.
                connection.recv()

        def now():
            return next(clock_reads, 10_000.0) if clock_reads is not None else 0.0

        def tracker(budget):
            return ResourceBudgetTracker(budget, monotonic=now)

        h.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_workflow_event.ResourceBudgetTracker",
                side_effect=tracker,
            )
        )

        def infer(request):
            nonlocal clock_reads
            if mode == "replay":
                raise AssertionError("a cold replay unexpectedly paid for reassessment")
            ref = json.loads(request.prompt.split("\n", 1)[1])
            assert [r["path"] for r in ref["pending_findings"]] == [
                "src/a.py",
                "src/b.py",
            ]
            if "piece_sha256" in ref:
                calls.append("piece:" + ref["path"])
                if mode == "dispatch":
                    snapshot("dispatch")
                result = {
                    "piece_sha256": ref["piece_sha256"],
                    "coverage": "checked",
                    "read_excerpt": ref["exact_patch_part"][:40],
                    "observation": "needs_joint",
                }
                if mode == "deadline":
                    # The first response is timely. Between this validated
                    # response and the next request the original clock expires.
                    clock_reads = iter([0.0])
            else:
                calls.append("joint")
                result = {
                    "group_sha256": ref["group_sha256"],
                    "reply_body": "Both findings still require independent evidence.",
                    "assessments": [
                        {
                            "fingerprint": r["fingerprint"],
                            "disposition": "unresolved",
                            "rationale": "No demonstrated correction.",
                            "reply_excerpt": "",
                            "diff_excerpt": "",
                        }
                        for r in ref["pending_findings"]
                    ],
                }
            return ProviderResponse(provider="fixture", text=json.dumps(result))

        h.provider.complete.side_effect = infer
        write = h.pr.handle_app

        def after_result(call):
            response = write(call)
            body = (call.get("body") or {}).get("body", "")
            if mode == "validated" and any(
                isinstance(r, UnresolvedResultRecord)
                and r.operation_id.endswith(_OP_END)
                for r in extract_v6_record_markers(body, strict=False)
            ):
                snapshot("validated")
            return response

        with patch.object(h.pr, "handle_app", side_effect=after_result):
            _, outcome = h._invoke_cli("issue_comment")
        snapshot("done", outcome)
    finally:
        h.doCleanups()
        connection.close()


class PaidReassessmentRecovery(unittest.TestCase):
    def setUp(self):
        self.scratch = self.enterContext(tempfile.TemporaryDirectory())

    def job(self, mode, prior=None, run_id=5002):
        ctx = multiprocessing.get_context("spawn")
        parent, child = ctx.Pipe()
        process = ctx.Process(
            target=_job, args=(child, mode, prior, run_id, self.scratch)
        )
        process.start()
        child.close()
        try:
            self.assertTrue(
                parent.poll(45), "runner did not reach the requested boundary"
            )
            row = parent.recv()
            self.assertEqual(
                row["stage"],
                mode if mode in {"dispatch", "validated"} else "done",
                row["outcome"],
            )
            if row["stage"] != "done":
                self.assertEqual(row["coordinator"]["state"], "ACTIVE")
                process.kill()
            process.join(10)
            self.assertFalse(process.is_alive())
            self.assertEqual(process.exitcode == 0, row["stage"] == "done")
            return row
        finally:
            if process.is_alive():
                process.kill()
                process.join(10)
            parent.close()

    @staticmethod
    def records(row, kind):
        return [
            r
            for c in row["pr"]["comments"]
            for r in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(r, kind) and r.operation_id.endswith(_OP_END)
        ]

    def still_pending(self, row):
        self.assertFalse(any(t["isResolved"] for t in row["pr"]["review_threads"]))
        self.assertFalse(any(r["state"] == "APPROVED" for r in row["pr"]["reviews"]))
        self.assertFalse(
            any(r.get("conclusion") == "success" for r in row["pr"]["check_runs"])
        )

    def test_paid_prefix_then_deadline_keeps_original_charge(self):
        first = self.job("deadline")
        self.assertEqual(first["calls"], ["piece:src/a.py"])
        self.assertEqual(
            first["outcome"]["diagnostic"], "deadline_exceeded", first["outcome"]
        )
        self.assertEqual(first["outcome"]["model_calls_started"], 1)
        self.assertEqual(first["outcome"]["operation_model_calls_total"], 1)
        replay = self.job("replay", first, 5003)
        self.assertEqual(replay["calls"], [])
        self.assertEqual(replay["outcome"]["model_calls_started"], 0)
        self.assertEqual(
            replay["outcome"]["operation_model_calls_total"], 1, replay["outcome"]
        )
        for row in (first, replay):
            self.assertEqual(row["outcome"]["status"], "hold")
            self.assertEqual(self.records(row, UnresolvedResultRecord), [])
            self.still_pending(row)

    def test_unbound_or_older_hold_does_not_acquire_an_exact_cost(self):
        first = self.job("deadline")
        (hold,) = self.records(first, DurableHoldRecord)
        comment = next(
            c
            for c in first["pr"]["comments"]
            if hold in extract_v6_record_markers(c["body"], strict=True)
        )
        witness = hold.missing_evidence[0]
        for label, fields in [
            ("legacy", {"missing_evidence": ("retained_mention_result",)}),
            ("wrong_epoch", {"lease_epoch": hold.lease_epoch + 1}),
            ("invalid", {"missing_evidence": (witness + "0000",)}),
            ("mixed-invalid", {"missing_evidence": (witness, witness + "oops")}),
            ("conflict", {"missing_evidence": (witness, witness[:-1] + "2")}),
        ]:
            with self.subTest(label=label):
                comment["body"] = format_v6_record_comment(replace(hold, **fields))
                replay = self.job("replay", first, 5003)
                self.assertEqual(replay["calls"], [])
                self.assertEqual(
                    replay["outcome"]["operation_model_calls_total"], "unknown"
                )
                self.assertEqual(replay["outcome"]["status"], "hold")
                self.still_pending(replay)

    def test_merge_only_costs_from_authenticated_bound_holds(self):
        first = self.job("deadline")
        (hold,) = self.records(first, DurableHoldRecord)
        witness = hold.missing_evidence[0]
        comment = next(
            c
            for c in first["pr"]["comments"]
            if hold in extract_v6_record_markers(c["body"])
        )
        for fields, expected in [
            ({"missing_evidence": ("retained_mention_result",)}, 1),
            ({"slot_key": hold.slot_key.rsplit(":", 1)[0] + ":13"}, 1),
            ({"missing_evidence": (witness[:-1] + "2",)}, "unknown"),
        ]:
            with self.subTest(fields=fields):
                mixed = copy.deepcopy(first)
                extra = replace(hold, record_id=hold.record_id + ":other", **fields)
                mixed["pr"]["comments"].append(
                    {**comment, "id": 99111, "body": format_v6_record_comment(extra)}
                )
                replay = self.job("replay", mixed, 5003)
                self.assertEqual(
                    replay["outcome"]["operation_model_calls_total"], expected
                )
                self.assertEqual(replay["calls"], [])
                self.assertEqual(replay["outcome"]["status"], "hold")
                self.still_pending(replay)

    def test_joint_original_and_replay_report_the_same_total(self):
        first = self.job("complete")
        self.assertEqual(first["outcome"]["status"], "completed")
        self.assertGreaterEqual(len(first["calls"]), 4)
        self.assertEqual(first["outcome"]["model_calls_started"], len(first["calls"]))
        self.assertEqual(
            first["outcome"]["operation_model_calls_total"], len(first["calls"])
        )
        replay = self.job("replay", first, 5003)
        self.assertEqual(replay["outcome"]["model_calls_started"], 0)
        self.assertEqual(
            replay["outcome"]["operation_model_calls_total"], len(first["calls"])
        )

    def test_kill_in_dispatch_holds_without_inventing_zero_or_retrying(self):
        killed = self.job("dispatch")
        self.assertEqual(killed["calls"], ["piece:src/a.py"])
        self.assertEqual(self.records(killed, UnresolvedResultRecord), [])
        replay = self.job("replay", killed, 5003)
        self.assertNotEqual(replay["pid"], killed["pid"])
        for row in (replay, self.job("replay", replay, 5004)):
            self.assertEqual(row["calls"], [])
            self.assertEqual(row["outcome"]["status"], "hold")
            self.assertEqual(row["outcome"]["operation_model_calls_total"], "unknown")
            self.assertEqual(self.records(row, UnresolvedResultRecord), [])
            self.still_pending(row)

    def test_kill_after_durable_validated_joint_reuses_decision_once(self):
        killed = self.job("validated")
        self.assertEqual(killed["calls"][-1], "joint")
        self.assertGreaterEqual(len(killed["calls"]), 4)
        (original,) = self.records(killed, UnresolvedResultRecord)
        payload = original.findings_payload[0]
        self.assertEqual(payload["provider_calls"], len(killed["calls"]))
        self.assertFalse(payload["reassessment"]["progress"]["deferred"])
        self.assertEqual(self.records(killed, CompletionReceiptRecord), [])
        resumed = self.job("replay", killed, 5003)
        repeated = self.job("replay", resumed, 5004)
        for row in (resumed, repeated):
            self.assertEqual(row["outcome"]["status"], "completed", row["outcome"])
            self.assertEqual(row["outcome"]["model_calls_started"], 0)
            self.assertEqual(
                row["outcome"]["operation_model_calls_total"], len(killed["calls"])
            )
            self.assertEqual(row["calls"], [])
            self.assertEqual(self.records(row, UnresolvedResultRecord), [original])
            self.still_pending(row)
        (receipt,) = self.records(resumed, CompletionReceiptRecord)
        self.assertEqual(self.records(repeated, CompletionReceiptRecord), [receipt])
        self.assertEqual(
            [c["id"] for c in repeated["pr"]["comments"]],
            [c["id"] for c in resumed["pr"]["comments"]],
        )
