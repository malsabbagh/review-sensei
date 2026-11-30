"""Timed recovery through the installed workflow's v6-run command and PR ledger."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock, patch

from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6PlannedBatch,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    GitHubThrottleCheckpoint,
    OwnerMarkerRecord,
    WriteIntentRecord,
    extract_v6_record_markers,
    format_v6_record_marker,
)

from review_sensei.models import ReviewResult
from tests.test_v6_one_writer_runner import HEAD_A, OWNER, PR_NUMBER, REPO
from tests.test_v6_wave2b_integration import BASE_SHA, _Wave2BHarness


class WorkflowThrottleResumeTests(_Wave2BHarness):
    def setUp(self):
        super().setUp()
        self.start = self.now
        self.waits = []
        self.at_wake = lambda: None
        self.calls = []
        batches = tuple(
            V6PlannedBatch(
                f"batch-{i}",
                f"@@ -1 +1 @@\n-old\n+new{i}",
                str(i) * 64,
                32,
                (f"src/{i}.py",),
                (f"h{i}",),
                (f"h{i}",),
            )
            for i in (1, 2)
        )
        policy, configuration = self._trusted_digests()
        self.context = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            pr_title="Throttle fixture",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            head_sha=HEAD_A,
            inventory_sha256="c" * 64,
            inventory=tuple(
                {
                    "path": b.paths[0],
                    "status": "modified",
                    "disposition": "text",
                    "hunk_ids": list(b.primary_hunk_ids),
                }
                for b in batches
            ),
            non_text_changes=(),
            policy_digest=policy,
            configuration_digest=configuration,
            max_provider_calls=2,
            planned_batches=batches,
            all_expected_hunk_ids=("h1", "h2"),
            sub_hunks_by_parent={},
            combined_diff_sha256="f" * 64,
            provider_name="fixture",
            model_name="fixture",
            service=SimpleNamespace(review=Mock(side_effect=self._review)),
        )
        self.prepare = self.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
                side_effect=lambda **_: self.context,
            )
        )

    def _review(self, prompt, **_):
        self.calls.append((prompt.diff, self.now))
        return ReviewResult(
            summary="Checked",
            comments=(),
            provider="fixture",
            model="fixture",
            review_status="complete",
        )

    def _sleep(self, seconds):
        self.waits.append(seconds)
        self.assertTrue(self.store.token_cleared)
        self.assertEqual(self.store.state, "RECONCILING")
        self.now += seconds
        self.at_wake()

    def _records(self, kind):
        return [
            r
            for comment in self.pr.comments
            for r in extract_v6_record_markers(comment["body"])
            if isinstance(r, kind)
        ]

    def _reserve_after_first_output(self):
        send = self.pr.handle_app

        def limited(call):
            status, headers, body = send(call)
            if call["method"] == "POST" and any(
                isinstance(r, BatchOutputRecord) and r.batch_id == "batch-1"
                for r in extract_v6_record_markers(
                    (call.get("body") or {}).get("body", "")
                )
            ):
                return (
                    status,
                    {
                        "X-RateLimit-Remaining": "10",
                        "X-RateLimit-Reset": str(int(self.start) + 600),
                    },
                    body,
                )
            return status, headers, body

        self.sandbox.enter_context(
            patch.object(self.pr, "handle_app", side_effect=limited)
        )

    def test_app_reserve_resumes_only_unfinished_batch_and_coalesces_redelivery(self):
        self._reserve_after_first_output()
        rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertEqual(self.waits, [600])
        self.assertEqual([t for _, t in self.calls], [self.start, self.start + 600])
        self.assertEqual(
            [diff for diff, _ in self.calls],
            [b.diff_text for b in self.context.planned_batches],
        )
        self.assertEqual(
            [r.batch_id for r in self._records(BatchDispatchRecord)],
            ["batch-1", "batch-2"],
        )
        waiting, claim = self._records(GitHubThrottleCheckpoint)
        self.assertEqual(claim, replace(waiting, claimed=True))
        self.assertEqual(waiting.pr_head_sha, HEAD_A)
        self.assertEqual(outcome["operation_model_calls_total"], 2)
        self.assertEqual(outcome["model_calls_started"], 2)
        self.assertTrue(outcome["lease_released"])
        self.assertEqual(self.store.state, "IDLE")
        writes = len(self.pr.comments), len(self.pr.reviews), self.store.generation
        rc, replay = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, replay["diagnostic"]),
            (0, "v6_throttle_resume_already_claimed"),
            replay,
        )
        self.assertEqual(
            writes, (len(self.pr.comments), len(self.pr.reviews), self.store.generation)
        )
        self.assertEqual(len(self.calls), 2)

    def test_stale_head_at_wake_blocks_second_writer(self):
        self._reserve_after_first_output()

        def move():
            self.pull["head"]["sha"] = HEAD_A[:12] + "d" * 28

        self.at_wake = move
        rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["diagnostic"]), (1, "v6_pr_head_mismatch"), outcome
        )
        self.assertEqual(
            (self.store.generation, len(self.calls), self.pr.reviews), (1, 1, [])
        )

    def test_missing_checkpointed_output_blocks_inference_and_publication(self):
        self._reserve_after_first_output()

        def lose_output():
            self.pr.comments[:] = [
                c
                for c in self.pr.comments
                if not any(
                    isinstance(r, BatchOutputRecord)
                    for r in extract_v6_record_markers(c["body"])
                )
            ]

        self.at_wake = lose_output
        rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["diagnostic"]), (1, "v6_throttle_progress_unverified"), outcome
        )
        self.assertEqual((len(self.calls), self.pr.reviews), (1, []))

    def _resume_with_prior_batch(self, *, drop_plan=False):
        # A normal review can reuse paid work from an earlier operation on this head.
        class InterruptedAfterOutput(BaseException):
            pass

        send = self.pr.handle_app

        def interrupt(call):
            result = send(call)
            if any(
                isinstance(r, BatchOutputRecord)
                for r in extract_v6_record_markers(
                    (call.get("body") or {}).get("body", "")
                )
            ):
                raise InterruptedAfterOutput
            return result

        with patch.object(self.pr, "handle_app", side_effect=interrupt):
            with self.assertRaises(InterruptedAfterOutput):
                self._invoke_cli("workflow_dispatch")
        (plan,) = self._records(BatchPlanRecord)
        self.assertEqual(len(self.calls), 1)
        read = self.pr.handle_wf

        def pause_next_operation(call):
            if (
                self.store.generation == 2
                and self.now < self.start + 600
                and "/reviews?" in call["path"]
            ):
                return 429, {"Retry-After": "600"}, {"message": "secondary rate limit"}
            return read(call)

        def lose_prior_plan():
            self.pr.comments[:] = [
                comment
                for comment in self.pr.comments
                if plan not in extract_v6_record_markers(comment["body"])
            ]

        if drop_plan:
            self.at_wake = lose_prior_plan
        with patch.object(self.pr, "handle_wf", side_effect=pause_next_operation):
            return self._invoke_cli("pull_request")

    def test_resume_reuses_same_head_output_from_prior_operation(self):
        rc, outcome = self._resume_with_prior_batch()
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertEqual(self.waits, [600])
        self.assertEqual(
            [diff for diff, _ in self.calls],
            [b.diff_text for b in self.context.planned_batches],
        )
        self.assertEqual(outcome["model_calls_started"], 1)

    def test_missing_prior_operations_same_head_plan_blocks_resume(self):
        rc, outcome = self._resume_with_prior_batch(drop_plan=True)
        self.assertEqual(self.waits, [600])
        self.assertEqual(
            (rc, outcome["diagnostic"]), (1, "v6_throttle_progress_unverified"), outcome
        )
        self.assertEqual((len(self.calls), self.pr.reviews), (1, []))

    def test_workflow_429_waits_for_both_headers_before_next_read(self):
        read = self.pr.handle_wf
        observed = []

        def limited(call):
            if observed:
                self.assertGreaterEqual(self.now, self.start + 610)
            if not observed and "/reviews?" in call["path"]:
                observed.append(call["path"])
                return (
                    429,
                    {
                        "Retry-After": "330",
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": str(int(self.start) + 610),
                    },
                    {},
                )
            return read(call)

        with patch.object(self.pr, "handle_wf", side_effect=limited):
            rc, outcome = self._invoke_cli("workflow_dispatch")
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertEqual(self.waits, [610])
        self.assertEqual(len(self._records(GitHubThrottleCheckpoint)), 2)
        self.assertEqual(len(self.calls), 2)

    def test_provider_budget_pause_never_schedules(self):
        self.context = replace(self.context, max_provider_calls=1)
        rc, outcome = self._invoke_cli("pull_request")
        self.assertIn(outcome["status"], ("hold", "paused"), (rc, outcome))
        self.assertEqual(outcome["diagnostic"], "review_provider_call_budget_exhausted")
        self.assertEqual(
            (self.waits, self._records(GitHubThrottleCheckpoint)), ([], [])
        )

    def test_cold_duplicate_claims_pending_pr_checkpoint_once(self):
        self._reserve_after_first_output()
        # End one invocation before the timer is due. Discard its local outcome.
        with patch.object(self, "_sleep", return_value=None):
            rc, paused = self._invoke_cli("pull_request")
        self.assertEqual((rc, paused["status"], len(self.calls)), (0, "paused", 1))
        for path in self.tmp.glob("outcome*.json"):
            path.unlink()
        self.now += 600
        rc, completed = self._invoke_cli("pull_request")
        self.assertEqual((rc, completed["status"]), (0, "completed"), completed)
        self.assertEqual(completed["model_calls_started"], 1)
        self.assertEqual(completed["operation_model_calls_total"], 2)
        self.assertEqual(len(self._records(GitHubThrottleCheckpoint)), 2)
        self.assertEqual(self.store.generation, 2)

    def test_two_wakes_share_one_claim_and_successor_writer(self):
        self._reserve_after_first_output()
        other = []

        def competing_wake():
            other.append(self._invoke_cli("pull_request"))

        self.at_wake = competing_wake
        rc, original = self._invoke_cli("pull_request")
        self.assertEqual(len(other), 1)
        self.assertEqual((other[0][0], other[0][1]["status"]), (0, "completed"))
        self.assertEqual(
            (rc, original["diagnostic"]), (0, "v6_throttle_resume_already_claimed")
        )
        self.assertEqual(self.store.generation, 2)
        self.assertEqual(len(self._records(GitHubThrottleCheckpoint)), 2)
        self.assertEqual(
            [review["state"] for review in self.pr.reviews], ["COMMENTED", "APPROVED"]
        )
        self.assertEqual(len(self.calls), 2)

    def test_uncertain_native_intent_blocks_resume_publication(self):
        self._reserve_after_first_output()

        def add_intent():
            (owner,) = self._records(OwnerMarkerRecord)
            intent = WriteIntentRecord(
                record_id="fixture-unreconciled",
                operation_id=owner.operation_id,
                writer_epoch=owner.lease_epoch,
                generation=owner.generation,
                pr_head_sha=HEAD_A,
                effect_kind="pr_review_publish",
                payload_sha256="a" * 64,
                target_digest="b" * 64,
                target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
            )
            self.pr.add_comment(format_v6_record_marker(intent), is_app=True)

        self.at_wake = add_intent
        rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual((rc, outcome["status"]), (1, "hold"), outcome)
        self.assertEqual((len(self.calls), self.pr.reviews), (1, []))
        self.assertEqual(len(self._records(GitHubThrottleCheckpoint)), 1)

    def test_lost_checkpoint_response_never_sleeps_or_resends(self):
        self._reserve_after_first_output()
        send = self.pr.handle_app

        def lose(call):
            result = send(call)
            if any(
                isinstance(r, GitHubThrottleCheckpoint)
                for r in extract_v6_record_markers(
                    (call.get("body") or {}).get("body", "")
                )
            ):
                raise TimeoutError("response lost after save")
            return result

        with patch.object(self.pr, "handle_app", side_effect=lose):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual((rc, outcome["status"]), (0, "paused"), outcome)
        self.assertEqual(outcome["diagnostic"], "v6_throttle_checkpoint_unverified")
        self.assertEqual(
            (self.waits, len(self._records(GitHubThrottleCheckpoint)), len(self.calls)),
            ([], 1, 1),
        )

    def test_uncertain_claim_response_releases_writer_without_spend_or_replay(self):
        self._reserve_after_first_output()
        send = self.pr.handle_app

        def lose_claim(call):
            result = send(call)
            if any(
                isinstance(r, GitHubThrottleCheckpoint) and r.claimed
                for r in extract_v6_record_markers(
                    (call.get("body") or {}).get("body", "")
                )
            ):
                raise TimeoutError("claim saved but response lost")
            return result

        with patch.object(self.pr, "handle_app", side_effect=lose_claim):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["diagnostic"]), (1, "v6_throttle_checkpoint_unverified")
        )
        self.assertTrue(self.store.token_cleared)
        self.assertEqual(outcome["coordinator_state"], "RECONCILING")
        rc, replay = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, replay["diagnostic"]), (0, "v6_throttle_resume_already_claimed")
        )
        self.assertEqual((self.waits, len(self.calls), self.pr.reviews), ([600], 1, []))
        self.assertEqual(len(self._records(GitHubThrottleCheckpoint)), 2)

    def test_throttle_rechecking_claim_honors_next_reset_without_another_read(self):
        self._reserve_after_first_output()
        read = self.pr.handle_wf
        limited = False

        def throttle_recheck(call):
            nonlocal limited
            self.assertFalse(limited, "retried the workflow token before its reset")
            if (
                self.store.generation == 2
                and "/issues/" in call["path"]
                and "/comments?" in call["path"]
            ):
                limited = True
                return 429, {"Retry-After": "700"}, {"message": "secondary rate limit"}
            return read(call)

        with patch.object(self.pr, "handle_wf", side_effect=throttle_recheck):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertTrue(limited)
        self.assertEqual((rc, outcome["status"]), (0, "paused"), outcome)
        self.assertEqual(outcome["resume_after_epoch"], self.now + 700)
        self.assertTrue(self.store.token_cleared)
        self.assertEqual(outcome["coordinator_state"], "RECONCILING")
        self.assertEqual((self.waits, len(self.calls), self.pr.reviews), ([600], 1, []))
        self.assertEqual(len(self._records(GitHubThrottleCheckpoint)), 1)

    def test_second_long_throttle_stays_paused_without_a_second_wake(self):
        self._reserve_after_first_output()
        read = self.pr.handle_wf

        def throttle_recovery(call):
            # Gate 2 and admission finish, then the resumed engine is throttled again.
            if self.store.generation == 2 and "/reviews?" in call["path"]:
                return 429, {"Retry-After": "700"}, {"message": "secondary rate limit"}
            return read(call)

        with patch.object(self.pr, "handle_wf", side_effect=throttle_recovery):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual((rc, outcome["status"]), (0, "paused"), outcome)
        self.assertEqual(
            (self.waits, self.store.generation, len(self.calls)), ([600], 2, 1)
        )
        self.assertEqual(outcome["resume_after_epoch"], self.now + 700)
        self.assertEqual(self.pr.reviews, [])

    def test_reset_beyond_window_retains_time_without_holding_runner(self):
        read = self.pr.handle_wf

        def long_wait(call):
            if "/reviews?" in call["path"]:
                return (
                    403,
                    {
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": str(int(self.start) + 7200),
                    },
                    {},
                )
            return read(call)

        with patch.object(self.pr, "handle_wf", side_effect=long_wait):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual((rc, outcome["status"]), (0, "paused"), outcome)
        (ticket,) = self._records(GitHubThrottleCheckpoint)
        self.assertEqual(ticket.eligible_at, self.start + 7200)
        self.assertEqual((self.waits, self.calls, self.pr.reviews), ([], [], []))

    def test_hard_app_throttle_cannot_authorize_a_checkpoint(self):
        send = self.pr.handle_app
        throttled = False

        def hard_limit(call):
            nonlocal throttled
            self.assertFalse(throttled, "retried the throttled App")
            if call["method"] == "POST":
                throttled = True
                return 429, {"Retry-After": "600"}, {"message": "secondary rate limit"}
            return send(call)

        with patch.object(self.pr, "handle_app", side_effect=hard_limit):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual((rc, outcome["status"]), (0, "paused"), outcome)
        self.assertEqual(outcome["resume_after_epoch"], self.start + 600)
        self.assertEqual(
            (self._records(GitHubThrottleCheckpoint), self.waits, self.calls),
            ([], [], []),
        )
