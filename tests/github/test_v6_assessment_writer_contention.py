"""Same-head reply and command contenders at either side of an assessment write."""

from __future__ import annotations

import json
import os
from unittest.mock import patch

from review_sensei_github.v6_maintainer_commands import load_v6_maintainer_state
from review_sensei_github.v6_recovery_ledger import (
    MaintainerStateRecord,
    extract_v6_record_markers,
    verify_app_authored_record,
)

from review_sensei.models import ProviderResponse, ReviewComment
from tests.github.test_v6_one_writer_runner import APP_ID, HEAD_A
from tests.github.test_v6_wave2b_integration import _Wave2BHarness


class AssessmentWriterContentionTests(_Wave2BHarness):
    def test_competing_verify_before_assessment_is_visible(self):
        self.check_interleaving(accepted=False, competing_reply=False)

    def test_competing_verify_after_assessment_is_visible_before_ack(self):
        self.check_interleaving(accepted=True, competing_reply=False)

    def test_competing_assessment_before_first_assessment_is_visible(self):
        self.check_interleaving(accepted=False, competing_reply=True)

    def test_competing_assessment_after_first_assessment_is_visible_before_ack(self):
        self.check_interleaving(accepted=True, competing_reply=True)

    def proof(self, finding, explanation, diff):
        self.provider.complete.return_value = ProviderResponse(
            text=json.dumps(
                {
                    "reply_body": explanation,
                    "assessments": [
                        {
                            "fingerprint": finding,
                            "disposition": "addressed",
                            "rationale": explanation,
                            "reply_excerpt": explanation,
                            "diff_excerpt": diff,
                        }
                    ],
                }
            ),
            provider="fixture",
        )

    def assessed(self):
        return load_v6_maintainer_state(
            self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
        ).reassessed_fingerprints_for_head(HEAD_A)

    def assessment_ids(self):
        return [
            c["id"]
            for c in self.pr.comments
            if verify_app_authored_record(c, expected_app_id=APP_ID)
            and any(
                isinstance(r, MaintainerStateRecord)
                for r in extract_v6_record_markers(c["body"])
            )
        ]

    def native_ids(self):
        return (
            [(r["id"], r["state"], r["commit_id"]) for r in self.pr.reviews],
            [(r["id"], r["conclusion"]) for r in self.pr.check_runs],
            [(r["id"], r["isResolved"]) for r in self.pr.review_threads],
            # A verify command may add its own acknowledgement. Count actual
            # review replies instead, including duplicate replies without tags.
            [(r["id"], r["body"]) for r in self.pr.review_comments],
            [
                r["id"]
                for r in self.pr.comments
                if "<!-- reviewsensei:v6:effect " in r["body"]
                and "<!-- reviewsensei:command-reply op=" not in r["body"]
            ],
        )

    def check_interleaving(self, *, accepted, competing_reply):
        self.enterContext(
            patch(
                "socket.socket.connect", side_effect=AssertionError("offline fixture")
            )
        )
        a, b = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    path="src/a.py",
                    line=2,
                    body="Verify input length.",
                    needs_human=True,
                ),
                ReviewComment(
                    path="src/b.py",
                    line=2,
                    body="Verify missing token.",
                    needs_human=True,
                ),
            )
        )
        input_check = "Added explicit MAX_SIZE check on input length."
        self.source_comment.update(id=701, body=f"@sensei {input_check}")
        self.proof(
            a, input_check, "+    if len(data) > MAX_SIZE: raise ValueError('too big')"
        )
        other_runner = self.tmp / "other-run"
        other_runner.mkdir()
        (other_runner / ".reviewsensei.yml").write_bytes(
            (self.tmp / ".reviewsensei.yml").read_bytes()
        )
        verify_command = {
            **self.source_comment,
            "id": 702,
            "body": "@reviewsensei verify",
        }

        token_check = "Added an explicit missing token check in validate."
        second = {**self.source_comment, "id": 703, "body": f"@sensei {token_check}"}

        def deliver(run, source, event="issue_comment"):
            with (
                patch.object(self, "tmp", other_runner),
                patch.object(self, "source_comment", source),
                patch.object(self.pr, "run_id", run),
                patch.dict(os.environ, {"GITHUB_RUN_ID": str(run)}),
            ):
                return self._invoke_cli(event)

        original = self.pr.handle_app
        overlaps = []

        def interleave(call):
            body = (call.get("body") or {}).get("body", "")
            assessment = call["method"] == "POST" and any(
                isinstance(r, MaintainerStateRecord)
                for r in extract_v6_record_markers(body)
            )
            if not assessment or overlaps:
                return original(call)
            # Stop the publisher on the wire; do not return its POST response.
            result = original(call) if accepted else None
            self.assertEqual(self.assessed(), {a} if accepted else set())
            self.assertEqual(self.store.owner_run_id, "5002")
            self.assertEqual(self.store.state, "ACTIVE")
            self.assertEqual(self.provider.complete.call_count, 1)
            mark = len(self.store.calls)
            # A second v6-run command has a separate run ID, workspace and
            # event, the same PR/ledger, and a known nonterminal predecessor.
            with (
                patch.object(self.store, "predecessor_terminal", False),
                patch.object(
                    self.pr,
                    "handle_app",
                    side_effect=AssertionError("contender reached App transport"),
                ) as app,
            ):
                rc, held = (
                    deliver(5003, second, "pull_request_review_comment")
                    if competing_reply
                    else deliver(5003, verify_command)
                )
                app.assert_not_called()
            self.assertNotEqual(rc, 0, held)
            self.assertEqual(
                (held["status"], held["diagnostic"]),
                ("hold", "v6_lease_predecessor_not_terminal"),
            )
            self.assertEqual(held["model_calls_started"], 0)
            self.assertEqual(self.provider.complete.call_count, 1)
            self.assertNotIn("approval_review_id", held)
            self.assertEqual(self.store.owner_run_id, "5002")
            self.assertEqual(self.store.state, "ACTIVE")
            self.assertNotIn(
                "/github/v6/lease/acquire", [p for p, _ in self.store.calls[mark:]]
            )
            overlaps.append(held["lease_epoch"])
            return result if accepted else original(call)

        with patch.object(self.pr, "handle_app", interleave):
            rc, publisher = self._invoke_cli("issue_comment")
        self.assertEqual((rc, publisher.get("status")), (0, "completed"), publisher)
        self.assertEqual(overlaps, [publisher["lease_epoch"]])
        self.assertTrue(publisher["lease_released"])
        self.assertEqual(publisher["check_conclusion"], "action_required")
        self.assertNotIn("approval_review_id", publisher)
        self.assertEqual(self.assessed(), {a})
        self.assertEqual(
            [t["isResolved"] for t in self.pr.review_threads], [True, False]
        )
        first_ids = self.native_ids()
        first_inline_count = len(self.pr.review_comments)
        first_decisions = self.assessment_ids()
        self.assertEqual(len(first_decisions), 1)

        # Once the first owner exits, verify (redelivered in the command race)
        # must not manufacture the second decision or replace the old check.
        rc, resumed = deliver(5004, verify_command)
        self.assertEqual((rc, resumed["status"]), (0, "completed"), resumed)
        self.assertGreater(resumed["lease_epoch"], publisher["lease_epoch"])
        self.assertTrue(resumed["lease_released"])
        self.assertEqual(resumed["model_calls_started"], 0)
        self.assertEqual(self.provider.complete.call_count, 1)
        self.assertEqual(resumed["check_conclusion"], "action_required")
        self.assertEqual(resumed["check_run_id"], publisher["check_run_id"])
        self.assertNotIn("approval_review_id", resumed)
        self.assertEqual(self.native_ids(), first_ids)
        self.assertEqual(self.assessment_ids(), first_decisions)
        self.assertEqual(self.assessed(), {a})

        # Positive control: additional explicit evidence for B, supplied by
        # the very same comment that was held in the two-assessment race.
        self.proof(
            b, token_check, "+    if not token: raise ValueError('missing token')"
        )
        rc, complete = deliver(5005, second, "pull_request_review_comment")
        self.assertEqual((rc, complete["status"]), (0, "completed"), complete)
        self.assertEqual(self.provider.complete.call_count, 2)
        self.assertEqual(self.assessed(), {a, b})
        self.assertEqual(
            [t["isResolved"] for t in self.pr.review_threads], [True, True]
        )
        approvals = [r for r in self.pr.reviews if r["state"] == "APPROVED"]
        self.assertEqual(
            [(r["id"], r["commit_id"]) for r in approvals],
            [(complete["approval_review_id"], HEAD_A)],
        )
        self.assertEqual(complete["check_conclusion"], "success")
        complete_ids = self.native_ids()
        self.assertEqual(len(self.pr.review_comments), first_inline_count + 1)
        decisions = self.assessment_ids()
        self.assertEqual(decisions[:1], first_decisions)
        self.assertEqual(len(decisions), 2)

        rc, replay = deliver(5006, second, "pull_request_review_comment")
        self.assertEqual(rc, 0, replay)
        self.assertEqual(replay["model_calls_started"], 0)
        self.assertEqual(self.provider.complete.call_count, 2)
        self.assertEqual(self.native_ids(), complete_ids)
        self.assertEqual(self.assessment_ids(), decisions)
