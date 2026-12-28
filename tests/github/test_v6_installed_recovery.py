"""Replay installed v6-run with only the two simulated remote services retained."""

import copy
import json
from dataclasses import replace
from unittest.mock import patch

from review_sensei_github.v6_recovery_ledger import (
    CompletionReceiptRecord,
    extract_v6_record_markers,
    format_v6_record_marker,
)

from tests.github.test_v6_installed_provider_matrix import _MatrixHarnessMixin
from tests.github.test_v6_wave2b_integration import PR_NUMBER


class InstalledRecoveryTests(_MatrixHarnessMixin):
    def invoke(self, h, kind, run_id):
        plan = self.plan_event(h, kind)
        return self.invoke_v6(
            h,
            kind,
            run_id=run_id,
            plan_sha=plan["plan_sha"],
            extra_args=["--require-published-verdict"],
        )

    def checkpoint(self, h):
        # No workspace, method overrides, HTTP history, provider or token survives.
        pr = {
            k: v for k, v in vars(h.pr).items() if k not in {"handle_wf", "handle_app"}
        }
        transient = {"pr", "clock", "calls", "active_token"}
        store = {k: v for k, v in vars(h.store).items() if k not in transient}
        return json.dumps({"pr": pr, "coordinator": store})

    def restore(self, h, checkpoint):
        state = json.loads(checkpoint)
        vars(h.pr).update(state["pr"])
        vars(h.store).update(state["coordinator"])
        h.pr.run_status = "completed"

    def interrupt_after_review(self):
        with self.matrix_fixture() as (h, requests):
            write = h.pr.handle_app

            def interrupt(call):
                response = write(call)
                if (
                    call["method"] == "POST"
                    and call["path"].endswith(f"/pulls/{PR_NUMBER}/reviews")
                    and response[0] == 201
                ):
                    raise RuntimeError("interrupted after native write")
                return response

            h.pr.handle_app = interrupt
            with (
                patch.object(
                    h.coordinator, "release", side_effect=RuntimeError("lost runner")
                ),
                self.assertRaisesRegex(RuntimeError, "lost runner"),
            ):
                self.invoke(h, "pull_request", 5002)
            self.assertEqual(len(requests), 1)
            self.assertEqual(h.store.state, "ACTIVE")
            self.assertEqual([r["state"] for r in h.pr.reviews], ["COMMENTED"])
            self.assertFalse(self.review_receipts(h))
            return self.checkpoint(h)

    def review_receipts(self, h):
        return [
            c
            for c in h.pr.comments
            for record in extract_v6_record_markers(c["body"])
            if isinstance(record, CompletionReceiptRecord)
            and record.github_effect_id == h.pr.reviews[0]["id"]
        ]

    def recover_review(self):
        interrupted = self.interrupt_after_review()
        with self.matrix_fixture() as (h, requests):
            self.restore(h, interrupted)
            review_id = h.pr.reviews[0]["id"]
            rc, result = self.invoke(h, "pull_request", 5003)
            self.assertEqual(rc, 0, result)
            self.assertEqual(result["published_review_verdict"], 0)
            self.assertEqual(result["model_calls_started"], 0)
            usage = result["provider_usage"]
            self.assertTrue(usage["dispatch_inventory_complete"], usage)
            self.assertEqual(usage["dispatched_attempts"], 1)
            self.assertEqual(usage["tokens"]["completion_tokens"]["complete_total"], 1)
            self.assertIsNone(usage["tokens"]["prompt_tokens"]["complete_total"])
            self.assertEqual(requests, [])
            self.assertTrue(result["lease_released"])
            self.assertEqual(h.store.state, "IDLE")
            self.assertIn(
                "/github/v6/lease/complete-reconcile", [p for p, _ in h.store.calls]
            )
            self.assertEqual(
                [r["state"] for r in h.pr.reviews], ["COMMENTED", "APPROVED"]
            )
            self.assertEqual(h.pr.reviews[0]["id"], review_id)
            self.assertEqual(len(self.review_receipts(h)), 1)
            self.assertEqual(result["approval_review_id"], h.pr.reviews[1]["id"])
            return self.checkpoint(h)

    def test_changed_native_review_cannot_be_adopted_after_interruption(self):
        interrupted = self.interrupt_after_review()
        with self.matrix_fixture() as (h, requests):
            self.restore(h, interrupted)
            h.pr.reviews[0]["body"] = "different native effect"
            rc, result = self.invoke(h, "pull_request", 5003)
            self.assertNotEqual(rc, 0)
            self.assertEqual(result["status"], "hold")
            self.assertNotIn("published_review_verdict", result)
            self.assertEqual(result["model_calls_started"], 0)
            self.assertEqual(requests, [])
            self.assertFalse(self.review_receipts(h))
            self.assertEqual([r["state"] for r in h.pr.reviews], ["COMMENTED"])

    def test_replay_requires_the_receipted_native_review(self):
        recovered = self.recover_review()
        with self.matrix_fixture() as (h, requests):
            self.restore(h, recovered)
            h.pr.reviews[0]["body"] = "different native effect"
            before = copy.deepcopy(h.pr.reviews)
            rc, result = self.invoke(h, "pull_request", 5004)
            self.assertNotEqual(rc, 0)
            self.assertEqual(result["status"], "hold")
            self.assertEqual(result["check_conclusion"], "action_required")
            self.assertNotIn("published_review_verdict", result)
            self.assertEqual(result["model_calls_started"], 0)
            self.assertEqual(requests, [])
            self.assertEqual(h.pr.reviews, before)

    def verify(self, *, remove_receipt):
        recovered = self.recover_review()
        with self.matrix_fixture() as (h, requests):
            self.restore(h, recovered)
            if remove_receipt:
                (receipt,) = self.review_receipts(h)
                h.pr.comments.remove(receipt)
            before = copy.deepcopy(h.pr.reviews)
            h.source_comment.update(id=301, body="@reviewsensei verify")
            rc, result = self.invoke(h, "issue_comment", 5004)
            self.assertEqual(rc, 0, result)
            self.assertEqual(result["status"], "completed")
            self.assertTrue(result["lease_released"])
            self.assertEqual(result["model_calls_started"], 0)
            self.assertEqual(requests, [])
            self.assertEqual(h.pr.reviews, before)
            if remove_receipt:
                self.assertNotIn("approval_review_id", result)
                self.assertEqual(result["check_conclusion"], "action_required")
                self.assertIn(
                    "approval_review_receipt_unverified",
                    result["post_delivery_diagnostics"],
                )
            else:
                self.assertEqual(result["approval_review_id"], before[1]["id"])
                self.assertEqual(result["check_conclusion"], "success")

    def test_independent_verify_reuses_recovered_approval(self):
        self.verify(remove_receipt=False)

    def test_independent_verify_withholds_when_review_receipt_is_missing(self):
        self.verify(remove_receipt=True)

    def test_independent_verify_requires_a_matching_approval_receipt(self):
        recovered = self.recover_review()
        for missing in (True, False):
            with self.subTest(missing=missing), self.matrix_fixture() as (h, requests):
                self.restore(h, recovered)
                before = copy.deepcopy(h.pr.reviews)
                approval_id = before[1]["id"]
                ((comment, receipt),) = [
                    (c, r)
                    for c in h.pr.comments
                    for r in extract_v6_record_markers(c["body"])
                    if isinstance(r, CompletionReceiptRecord)
                    and r.github_effect_id == approval_id
                ]
                if missing:
                    h.pr.comments.remove(comment)
                else:
                    comment["body"] = format_v6_record_marker(
                        replace(receipt, github_effect_id=approval_id + 1000)
                    )
                h.source_comment.update(id=301, body="@reviewsensei verify")
                rc, result = self.invoke(h, "issue_comment", 5004)
                self.assertEqual(rc, 0, result)
                self.assertEqual(result["model_calls_started"], 0)
                self.assertEqual(requests, [])
                self.assertEqual(h.pr.reviews, before)
                self.assertTrue(result["lease_released"])
                if missing:
                    # A confirmed native approval can repair its lost receipt.
                    # It cannot supply a missing finding-review receipt.
                    self.assertEqual(result["approval_review_id"], approval_id)
                    self.assertEqual(
                        [
                            r.github_effect_id
                            for c in h.pr.comments
                            for r in extract_v6_record_markers(c["body"])
                            if isinstance(r, CompletionReceiptRecord)
                            and r.operation_id == receipt.operation_id
                        ],
                        [approval_id],
                    )
                else:
                    self.assertNotIn("approval_review_id", result)
                    self.assertIn(
                        "approval_receipt_ambiguous",
                        result["post_delivery_diagnostics"],
                    )
