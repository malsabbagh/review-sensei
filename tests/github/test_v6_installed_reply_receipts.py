"""Verify human reply boundaries and native receipts through installed v6-run."""

import copy
import importlib.metadata
import json
from contextlib import contextmanager
from unittest.mock import patch

from review_sensei_github.v6_maintainer_commands import load_v6_maintainer_state
from review_sensei_github.v6_recovery_ledger import (
    CompletionReceiptRecord,
    extract_v6_record_markers,
)

from review_sensei.models import ReviewComment
from tests.github.test_v6_installed_provider_matrix import _MatrixHarnessMixin
from tests.github.test_v6_wave2b_integration import APP_ID, HEAD_A, PR_NUMBER, REPO_ID

SOURCE_LIMIT = 32 * 1024
REPLY = "Input length needs independent verification."
OPERATION = f"v6:{REPO_ID}:{PR_NUMBER}:issue_reply:501"


def source(size, unit):
    prefix = "@reviewsensei Please reassess the input length. "
    repeats, tail = divmod(size - len(prefix.encode()), len(unit.encode()))
    return prefix + unit * repeats + "x" * tail


def native_replies(pr):
    return [c for c in pr.comments if not extract_v6_record_markers(c["body"])]


def receipt_ids(pr):
    return [
        record.github_effect_id
        for comment in pr.comments
        for record in extract_v6_record_markers(comment["body"])
        if isinstance(record, CompletionReceiptRecord)
        and record.operation_id == OPERATION
    ]


class InstalledReplyReceiptTests(_MatrixHarnessMixin):
    @contextmanager
    def pending(self, body):
        answer = {}
        with self.matrix_fixture(mention_answer=answer) as (h, requests):
            finding = ReviewComment(
                path="src/a.py",
                line=2,
                body="Verify MAX_SIZE enforcement on input length.",
                blocking=False,
                effective_blocking=False,
                needs_human=True,
            )
            (fingerprint,) = h._seed_review_envelope_and_thread(comments=(finding,))
            h.source_comment.update(id=501, body=body)
            answer.update(
                reply_body=REPLY,
                assessments=[
                    {
                        "fingerprint": fingerprint,
                        "disposition": "unresolved",
                        "rationale": "Further evidence is required.",
                        "reply_excerpt": "",
                        "diff_excerpt": "",
                    }
                ],
            )
            before = copy.deepcopy((h.pr.reviews, h.pr.review_threads))

            def assert_authority():
                self.assertEqual((h.pr.reviews, h.pr.review_threads), before)
                state = load_v6_maintainer_state(
                    h.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
                )
                self.assertFalse(state.reassessed_fingerprints_for_head(HEAD_A))
                self.assertFalse(state.dispositions_for_head(HEAD_A))

            self.assertEqual(native_replies(h.pr), [])
            self.assertEqual(receipt_ids(h.pr), [])
            assert_authority()
            try:
                plan = self.plan_event(h, "issue_comment")
                yield h, requests, plan["plan_sha"]
            finally:
                assert_authority()

    def invoke(self, h, plan, run):
        # Exercise the wheel's registered console entry with synthetic transports.
        dist = importlib.metadata.distribution("review-sensei-github")
        (entry,) = dist.entry_points.select(
            group="console_scripts", name="review-sensei-github"
        )
        command = entry.load()
        self.assertTrue(callable(command))
        return self.invoke_v6(
            h, "issue_comment", plan_sha=plan, run_id=run, entry_point=command
        )

    def test_complete_source_reaches_provider_and_replay_reuses_one_receipt(self):
        for unit in ("x", "😀", "\\"):
            for size in (SOURCE_LIMIT - 1, SOURCE_LIMIT):
                body = source(size, unit)
                with self.subTest(unit=unit, size=size), self.pending(body) as fixture:
                    h, requests, plan = fixture
                    self.assertEqual(len(body.encode()), size)
                    rc, result = self.invoke(h, plan, 5003)
                    self.assertEqual(rc, 0, result)
                    self.assertEqual(result["status"], "completed")
                    self.assertEqual(result["model_calls_started"], 1)
                    (request,) = requests
                    evidence = json.loads(request["prompt"].rsplit("\n", 1)[-1])
                    self.assertEqual(evidence["human_reply"], body)
                    (reply,) = native_replies(h.pr)
                    self.assertTrue(reply["body"].startswith(REPLY))
                    self.assertEqual(receipt_ids(h.pr), [reply["id"]])
                    original = copy.deepcopy(reply)
                    h.pr.run_status = "completed"
                    rc, replay = self.invoke(h, plan, 5004)
                    self.assertEqual(rc, 0, replay)
                    self.assertEqual(replay["status"], "completed")
                    self.assertEqual(replay["model_calls_started"], 0)
                    self.assertEqual(len(requests), 1)
                    self.assertEqual(native_replies(h.pr), [original])
                    self.assertEqual(receipt_ids(h.pr), [original["id"]])

    def test_oversized_source_holds_before_inference_or_reply(self):
        for unit in ("x", "😀", "\\"):
            body = source(SOURCE_LIMIT + 1, unit)
            with self.subTest(unit=unit), self.pending(body) as fixture:
                h, requests, plan = fixture
                self.assertEqual(len(body.encode()), SOURCE_LIMIT + 1)
                rc, result = self.invoke(h, plan, 5003)
                self.assertNotEqual(rc, 0)
                self.assertEqual(result["status"], "hold")
                self.assertEqual(result["diagnostic"], "v6_mention_analysis_failed")
                self.assertEqual(result["model_calls_started"], 0)
                self.assertEqual(requests, [])
                self.assertEqual(native_replies(h.pr), [])
                self.assertEqual(receipt_ids(h.pr), [])

    def test_conflicting_native_reply_cannot_receive_a_recovery_receipt(self):
        with self.pending(source(128, "x")) as (h, requests, plan):
            write = h.pr.handle_app

            def interrupt(call):
                response = write(call)
                if (
                    call["method"] == "POST"
                    and call["path"].endswith(f"/issues/{PR_NUMBER}/comments")
                    and (call.get("body") or {}).get("body", "").startswith(REPLY)
                    and response[0] == 201
                ):
                    raise RuntimeError("lost reply response")
                return response

            with (
                patch.object(h.pr, "handle_app", side_effect=interrupt),
                patch.object(
                    h.coordinator, "release", side_effect=RuntimeError("lost runner")
                ),
                self.assertRaisesRegex(RuntimeError, "lost runner"),
            ):
                self.invoke(h, plan, 5003)
            self.assertEqual(len(requests), 1)
            self.assertEqual(h.store.state, "ACTIVE")
            (reply,) = native_replies(h.pr)
            self.assertTrue(reply["body"].startswith(REPLY))
            self.assertEqual(receipt_ids(h.pr), [])
            reply["body"] = "Changed " + reply["body"]
            changed = copy.deepcopy(reply)
            h.pr.run_status = "completed"
            rc, result = self.invoke(h, plan, 5004)
            self.assertNotEqual(rc, 0)
            self.assertEqual(result["status"], "hold")
            self.assertEqual(result["diagnostic"], "contradictory_effect_match")
            self.assertEqual(result["model_calls_started"], 0)
            self.assertEqual(len(requests), 1)
            self.assertEqual(native_replies(h.pr), [changed])
            self.assertEqual(receipt_ids(h.pr), [])
