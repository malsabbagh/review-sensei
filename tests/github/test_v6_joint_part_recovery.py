"""Kill a real installed v6 entry-point process; only the simulated PR/fence survive."""

import copy
import json
import multiprocessing
import os
import tempfile
import unittest
from dataclasses import replace
from unittest.mock import patch

from review_sensei_github.v6_recovery_ledger import (
    OwnerMarkerRecord,
    ReassessmentPartRecord,
    extract_v6_record_markers,
    format_v6_record_comment,
)

from review_sensei.models import ProviderResponse
from tests.github import test_v6_joint_reassessment_evidence as fixture


def _records(body):
    return [
        r
        for r in extract_v6_record_markers(body, strict=True)
        if isinstance(r, ReassessmentPartRecord)
    ]


def _runner(pipe, mode, prior, scratch):
    tempfile.tempdir = scratch
    h = fixture.JointReassessmentCLI()
    h.setUp()
    try:
        if prior:
            vars(h.pr).update(prior["pr"])
            vars(h.store).update(prior["fence"])
        # GitHub re-runs the original event with the same run ID and a new
        # attempt; a different-run delivery is not the operator rerun.
        h.pr.run_attempt = 1 if prior is None else prior["attempt"] + 1
        if mode == "new_comment":
            # Same words at a new comment ID are not continuation. Stop at its
            # new anchor before making any provider calls.
            h.source_comment["id"] += 1
            h.pr.run_id += 1
            h.pr.run_attempt = 1
        os.environ["GITHUB_RUN_ID"] = str(h.pr.run_id)
        os.environ["GITHUB_RUN_ATTEMPT"] = str(h.pr.run_attempt)
        summary = h.tmp / "summary"
        if mode == "changed_workflow":
            h.enterContext(
                patch("tests.github.test_v6_wave2b_integration.WORKFLOW_SHA", "f" * 40)
            )
        if mode == "changed_policy":
            policy = h.tmp / ".reviewsensei.yml"
            policy.write_text(
                policy.read_text()
                + "\ninference:\n  backend: local-ollama\n  model: changed-fixture-model\n"
            )
        if mode == "elapsed":
            h.now += 7 * 24 * 60 * 60
        used = []

        def snapshot(where, result=None):
            pipe.send(
                {
                    "where": where,
                    "pid": os.getpid(),
                    "run_id": h.pr.run_id,
                    "attempt": h.pr.run_attempt,
                    "summary": (
                        summary.read_text(encoding="utf-8") if summary.exists() else ""
                    ),
                    "result": result,
                    "calls": used,
                    "pr": {
                        k: v
                        for k, v in vars(h.pr).items()
                        if k not in {"handle_app", "handle_wf"}
                    },
                    "fence": {
                        k: v
                        for k, v in vars(h.store).items()
                        if k not in {"pr", "clock", "calls", "active_token"}
                    },
                }
            )
            if where != "done":
                pipe.recv()

        def infer(req):
            r = json.loads(req.prompt.split("\n", 1)[1])
            if "piece_sha256" in r:
                used.append(
                    (
                        r["piece_sha256"],
                        r["offset_bytes"],
                        r["path"],
                        r["exact_patch_part"],
                    )
                )
                if mode == "inflight":
                    snapshot("inflight")
                value = {
                    "piece_sha256": r["piece_sha256"],
                    "coverage": "checked",
                    "read_excerpt": r["exact_patch_part"][:47],
                    "observation": "needs_joint",
                }
            else:
                used.append(("joint", fixture._decode(r["dictionary_patches"])))
                if mode == "joint_inflight":
                    snapshot("joint_inflight")
                value = {
                    "group_sha256": r["group_sha256"],
                    "reply_body": "Rechecked both implementations.",
                    "assessments": [
                        {
                            "fingerprint": h.fp,
                            "disposition": "addressed",
                            "rationale": fixture._REPLY,
                            "reply_excerpt": fixture._REPLY,
                            "diff_excerpt": fixture._WITNESS[fixture._A],
                            "path_witnesses": fixture._WITNESS,
                        }
                    ],
                }
            return ProviderResponse(text=json.dumps(value), provider="fixture")

        h.provider.complete.side_effect = infer
        app = h.pr.handle_app

        def after(call):
            out = app(call)
            markers = _records((call.get("body") or {}).get("body", ""))
            if (
                mode == "new_comment"
                and call["method"] == "POST"
                and any(r.record_id.endswith(":anchor") for r in markers)
            ):
                snapshot("new_comment")
            if (
                mode == "confirmation_lost"
                and call["method"] == "POST"
                and any(r.record_id.endswith(":1") for r in markers)
            ):
                snapshot("confirmation_lost")
            if (
                mode == "checkpoint"
                and call["method"] == "PATCH"
                and any(
                    r.record_id.endswith(":cursor")
                    and r.part_payload.get("pending") is None
                    and len(r.part_payload.get("confirmed", [])) == 2
                    for r in markers
                )
            ):
                snapshot("checkpoint")
            return out

        with patch.object(h.pr, "handle_app", side_effect=after):
            _, result = h._invoke_cli("issue_comment")
        snapshot("done", result)
    finally:
        h.doCleanups()
        pipe.close()


class JointColdRestart(unittest.TestCase):
    def setUp(self):
        self.scratch = self.enterContext(tempfile.TemporaryDirectory())

    def job(self, mode, previous=None):
        ctx = multiprocessing.get_context("spawn")
        parent, child = ctx.Pipe()
        proc = ctx.Process(target=_runner, args=(child, mode, previous, self.scratch))
        proc.start()
        child.close()
        try:
            self.assertTrue(parent.poll(30), "no result")
            row = parent.recv()
            self.assertEqual(
                row["where"],
                mode
                if mode
                in {
                    "checkpoint",
                    "inflight",
                    "joint_inflight",
                    "confirmation_lost",
                    "new_comment",
                }
                else "done",
                row["result"],
            )
            if row["where"] != "done":
                proc.kill()
            proc.join(10)
            self.assertFalse(proc.is_alive())
            self.assertEqual(proc.exitcode == 0, row["where"] == "done")
            return row
        finally:
            if proc.is_alive():
                proc.kill()
                proc.join()
            parent.close()

    @staticmethod
    def find(row, key):
        return next(
            (c, r)
            for c in row["pr"]["comments"]
            for r in _records(c["body"])
            if r.record_id.endswith(":" + key)
        )

    @staticmethod
    def owners(row):
        return [
            r
            for c in row["pr"]["comments"]
            for r in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(r, OwnerMarkerRecord)
        ]

    def test_fresh_process_skips_only_validated_prefix_and_preserves_cost(self):
        first = self.job("checkpoint")
        self.assertEqual(len(first["calls"]), 2)
        self.assertFalse(any(t["isResolved"] for t in first["pr"]["review_threads"]))
        second = self.job("resume", first)
        self.assertNotEqual(first["pid"], second["pid"])
        self.assertEqual((first["run_id"], first["attempt"]), (5002, 1))
        self.assertEqual((second["run_id"], second["attempt"]), (5002, 2))
        _, original = self.find(first, "cursor")
        _, resumed = self.find(second, "cursor")
        self.assertEqual(resumed.operation_id, original.operation_id)
        self.assertEqual(resumed.pr_head_sha, original.pr_head_sha)
        self.assertEqual(resumed.binding, original.binding)
        self.assertTrue(original.operation_id.endswith(":729"), original.operation_id)
        before, after = self.owners(second)
        self.assertEqual((before.run_id, before.run_attempt), ("5002", 1))
        self.assertEqual((after.run_id, after.run_attempt), ("5002", 2))
        self.assertEqual(before.workflow_sha, after.workflow_sha)
        self.assertEqual(
            (before.operation_id, after.operation_id), (original.operation_id,) * 2
        )
        self.assertGreater(after.generation, before.generation)
        self.assertEqual(second["result"]["status"], "completed", second["result"])
        self.assertTrue(
            second["pr"]["review_threads"][0]["isResolved"], second["result"]
        )
        all_calls = first["calls"] + second["calls"]
        self.assertEqual(all_calls[-1][0], "joint")
        pieces = all_calls[:-1]
        self.assertEqual(len(pieces), 4)
        self.assertEqual(len({p[0] for p in pieces}), len(pieces))
        full = {}
        for _, offset, path, part in pieces:
            prefix = full.get(path, "")
            self.assertEqual(offset, len(prefix.encode()))
            full[path] = prefix + part
        self.assertEqual(full, all_calls[-1][1])
        self.assertEqual(
            second["result"]["model_calls_started"],
            len(second["calls"]),
            second["result"],
        )
        self.assertEqual(
            second["result"]["operation_model_calls_total"],
            len(all_calls),
            second["result"],
        )
        clean = self.job("uninterrupted")
        self.assertEqual(
            [r["state"] for r in second["pr"]["reviews"]],
            [r["state"] for r in clean["pr"]["reviews"]],
        )
        self.assertEqual(len(clean["calls"]), len(all_calls))
        third = self.job("replay", second)
        self.assertEqual((third["run_id"], third["attempt"]), (5002, 3))
        self.assertEqual(third["calls"], [])
        self.assertEqual(third["result"]["operation_model_calls_total"], len(all_calls))

    def test_reposting_the_same_command_does_not_resume_the_original_parts(self):
        first = self.job("checkpoint")
        repost = self.job("new_comment", first)
        self.assertEqual((repost["run_id"], repost["attempt"]), (5003, 1))
        self.assertEqual(repost["calls"], [])
        old_cursor = self.find(first, "cursor")[1]
        new_cursor = next(
            r
            for c in repost["pr"]["comments"]
            for r in _records(c["body"])
            if r.record_id.endswith(":cursor")
            and r.operation_id != old_cursor.operation_id
        )
        self.assertTrue(new_cursor.operation_id.endswith(":730"))
        self.assertEqual(len(old_cursor.part_payload["confirmed"]), 2)
        self.assertEqual(new_cursor.part_payload["confirmed"], [])
        before, after = self.owners(repost)
        self.assertEqual((before.run_id, before.run_attempt), ("5002", 1))
        self.assertEqual((after.run_id, after.run_attempt), ("5003", 1))
        self.assertGreater(after.generation, before.generation)
        self.assertNotEqual(after.reservation_id, before.reservation_id)

    def test_lost_confirmation_never_authorizes_duplicate_dispatch_or_clearance(self):
        first = self.job("confirmation_lost")
        self.assertEqual(len(first["calls"]), 2)
        replay = self.job("resume", first)
        self.assertEqual(replay["calls"], [])
        self.assert_unconfirmed(replay, "part")

    def test_changed_policy_or_workflow_cannot_reuse_prior_part_evidence(self):
        first = self.job("checkpoint")
        for mode in ("changed_policy", "changed_workflow"):
            with self.subTest(mode=mode):
                replay = self.job(mode, first)
                self.assertEqual(replay["calls"], [])
                self.assertEqual(replay["result"]["status"], "hold", replay["result"])
                self.assertFalse(replay["pr"]["review_threads"][0]["isResolved"])

    def test_redelivery_after_original_deadline_never_receives_fresh_budget(self):
        first = self.job("checkpoint")
        replay = self.job("elapsed", first)
        self.assertEqual(replay["calls"], [])
        self.assertEqual(replay["result"]["status"], "hold", replay["result"])
        self.assertIn("deadline_exceeded", str(replay["result"]))
        self.assertEqual(replay["result"]["operation_model_calls_total"], 2)
        self.assertFalse(replay["pr"]["review_threads"][0]["isResolved"])

    def assert_unconfirmed(self, replay, kind):
        result = replay["result"]
        self.assertEqual(result["status"], "hold", result)
        self.assertEqual(
            result["blocker"], f"v6_reassessment_{kind}_dispatch_unconfirmed"
        )
        self.assertEqual(result["model_calls_started"], 0)
        self.assertEqual(result["operation_model_calls_total"], "unknown")
        self.assertIn("Do not retry", replay["summary"])
        self.assertIn("manual review", replay["summary"])
        self.assertFalse(replay["pr"]["review_threads"][0]["isResolved"])
        self.assertFalse(any(r["state"] == "APPROVED" for r in replay["pr"]["reviews"]))

    def test_interrupted_unconfirmed_dispatch_stays_unknown_no_repeat(self):
        for mode, kind in (("inflight", "part"), ("joint_inflight", "joint")):
            with self.subTest(mode=mode):
                first = self.job(mode)
                replay = self.job("resume", first)
                self.assertEqual(replay["calls"], [])
                self.assert_unconfirmed(replay, kind)
                again = self.job("replay", replay)
                self.assertEqual(again["calls"], [])
                self.assertEqual(again["result"]["status"], "hold")
                self.assertFalse(again["pr"]["review_threads"][0]["isResolved"])

    def test_unexplained_extra_receipt_on_joint_claim_is_not_a_confirmed_result(self):
        first = self.job("joint_inflight")
        c, part = self.find(first, "0")
        # The final joint result is not another numbered part. A surplus
        # authenticated part record cannot stand in for it.
        extra = replace(part, record_id=part.record_id[:-1] + "4")
        first["pr"]["comments"].append(
            {**c, "id": 900100, "body": format_v6_record_comment(extra)}
        )
        replay = self.job("resume", first)
        self.assertEqual(replay["calls"], [])
        self.assertEqual(replay["result"]["status"], "hold")
        self.assertEqual(
            replay["result"]["blocker"], "v6_reassessment_parts_unverified"
        )
        self.assertFalse(replay["pr"]["review_threads"][0]["isResolved"])
        self.assertFalse(any(r["state"] == "APPROVED" for r in replay["pr"]["reviews"]))

    def test_mismatched_pending_identity_is_not_reported_as_a_known_dispatch(self):
        first = self.job("inflight")
        c, r = self.find(first, "cursor")
        c["body"] = format_v6_record_comment(
            replace(r, part_payload={**r.part_payload, "pending": "f" * 64})
        )
        replay = self.job("resume", first)
        self.assertEqual(replay["calls"], [])
        self.assertEqual(
            replay["result"]["blocker"], "v6_reassessment_parts_unverified"
        )
        self.assertNotIn("records an outstanding provider dispatch", replay["summary"])
        self.assertFalse(replay["pr"]["review_threads"][0]["isResolved"])

    def test_missing_moved_duplicated_wrong_witness_and_expired_prefix_withhold(self):
        first = self.job("checkpoint")
        for mode in (
            "missing",
            "relocated",
            "duplicate",
            "wrong_witness",
            "expired",
            "cursor_missing",
            "binding",
        ):
            with self.subTest(mode=mode):
                modified = copy.deepcopy(first)
                c, r = self.find(
                    modified,
                    "0"
                    if mode not in {"expired", "cursor_missing"}
                    else ("anchor" if mode == "expired" else "cursor"),
                )
                if mode in {"missing", "cursor_missing"}:
                    modified["pr"]["comments"].remove(c)
                elif mode == "relocated":
                    c["id"] += 900000
                elif mode == "duplicate":
                    modified["pr"]["comments"].append({**c, "id": 900100})
                elif mode == "binding":
                    c["body"] = format_v6_record_comment(replace(r, binding="f" * 64))
                else:
                    payload = dict(r.part_payload)
                    if mode == "expired":
                        payload["expires_ms"] = 1
                    else:
                        payload["witness"] = "f" * 64
                    c["body"] = format_v6_record_comment(
                        replace(r, part_payload=payload)
                    )
                row = self.job("resume", modified)
                self.assertEqual(row["calls"], [])
                self.assertEqual(row["result"]["status"], "hold", row["result"])
                self.assertFalse(row["pr"]["review_threads"][0]["isResolved"])
                self.assertFalse(
                    any(r["state"] == "APPROVED" for r in row["pr"]["reviews"])
                )
