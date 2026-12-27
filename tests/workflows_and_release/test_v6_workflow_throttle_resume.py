"""Timed recovery through the installed workflow's v6-run command and PR ledger."""

from __future__ import annotations

import hashlib
import io
import os
from dataclasses import asdict, replace
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

from review_sensei_github.v6_coordinator_client import V6CoordinatorError
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6PlannedBatch,
)
from review_sensei_github.v6_pilot_runner import V6PilotRunner
from review_sensei_github.v6_recovery_engine import (
    V6RecoveryEngine,
    _split_batch_plan_into_parts,
)
from review_sensei_github.v6_recovery_ledger import (
    AdvisoryProgressHint,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    GitHubThrottleCheckpoint,
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    extract_v6_record_markers,
    format_v6_record_marker,
    record_to_dict,
)
from review_sensei_github.v6_throttle_resume import (
    ThrottleLedger,
    workflow_wait_seconds,
)
from review_sensei_github.v6_workflow_event import workflow_reader

from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewComment, ReviewResult
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    BOT_LOGIN,
    BOT_USER_ID,
    HEAD_A,
    OWNER,
    PR_NUMBER,
    REPO,
    _FakeUrllibResponse,
)
from tests.github.test_v6_wave2b_integration import BASE_SHA, _Wave2BHarness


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

    def _receipt_ids_with_native_checks(self):
        return sorted([r["id"] for r in (*self.pr.reviews, *self.pr.check_runs)])

    def _reserve_after_first_output(self, *, wait_seconds=600):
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
                        "X-RateLimit-Reset": str(int(self.start) + wait_seconds),
                    },
                    body,
                )
            return status, headers, body

        self.sandbox.enter_context(
            patch.object(self.pr, "handle_app", side_effect=limited)
        )

    def test_app_reserve_resumes_only_unfinished_batch_and_coalesces_redelivery(self):
        self._reserve_after_first_output()
        recover = V6RecoveryEngine.recover_and_publish
        required_checkpoints = []

        def observe_request(engine, request, **kwargs):
            required_checkpoints.append(request.required_throttle_checkpoint)
            return recover(engine, request, **kwargs)

        with patch.object(V6RecoveryEngine, "recover_and_publish", observe_request):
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
        self.assertEqual(required_checkpoints, [None, waiting])
        self.assertTrue(outcome["workflow_resume_attempted"])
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

    def test_stale_base_at_wake_blocks_second_writer(self):
        self._reserve_after_first_output()
        self.at_wake = lambda: self.pull["base"].update(sha=BASE_SHA[:12] + "d" * 28)
        rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["diagnostic"]), (1, "v6_pr_base_mismatch"), outcome
        )
        self.assertEqual(
            (self.store.generation, len(self.calls), self.pr.reviews), (1, 1, [])
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )

    def _throttle_wake_pr_read(self, status, limited_read):
        self._reserve_after_first_output()
        reads = []

        def open_pr(request, *, timeout):
            self.assertEqual(request.get_method(), "GET")
            self.assertEqual(
                request.full_url,
                f"https://api.github.com/repos/{self.slug}/pulls/{PR_NUMBER}",
            )
            reads.append((self.now, 200 if len(reads) + 1 < limited_read else status))
            if len(reads) < limited_read:
                return _FakeUrllibResponse(200, self.pull)
            headers = {"Retry-After": "700"}
            if status == 403:
                headers.update(
                    {
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": str(int(self.now + 900)),
                    }
                )
            raise HTTPError(
                request.full_url,
                status,
                "rate limited",
                headers,
                io.BytesIO(b'{"message":"rate limit exceeded"}'),
            )

        with patch("review_sensei_github.v6_workflow_event.build_opener") as build:
            build.return_value.open.side_effect = open_pr
            reader = workflow_reader("https://api.github.com", self.slug)

            def wake():
                self.http.request.side_effect = reader.request

            self.at_wake = wake
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual((rc, outcome["status"]), (0, "paused"), outcome)
        self.assertEqual(
            outcome["resume_after_epoch"], self.now + (900 if status == 403 else 700)
        )
        self.assertEqual(
            reads,
            [(self.start + 600, s) for s in ([200] * (limited_read - 1) + [status])],
        )
        self.assertEqual(
            (self.waits, self.store.generation, len(self.calls), self.pr.reviews),
            ([600], 1, 1, []),
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )

    def test_429_on_wake_pr_read_preserves_retry_after(self):
        self._throttle_wake_pr_read(429, 1)

    def test_403_on_pre_acquire_pr_read_preserves_later_reset(self):
        self._throttle_wake_pr_read(403, 2)

    def _limit_event_read_at_wake(self, kind, suffix, *, denied=False):
        self._reserve_after_first_output()
        payload = self._event(kind)
        if kind == "issue_comment":
            self.source_comment["body"] = "@reviewsensei rescan"
            self.source_comment["updated_at"] = self.source_comment["created_at"]
            payload = self._event(kind)
        calls = []
        limited = None

        def open_event(req, *, timeout):
            nonlocal limited
            path = req.full_url.removeprefix("https://api.github.com")
            calls.append((path, self.now))
            if path.endswith(suffix):
                if limited is None:
                    limited = len(calls)
                headers = {} if denied else {"Retry-After": "70"}
                raise HTTPError(
                    req.full_url,
                    403,
                    "forbidden",
                    headers,
                    io.BytesIO(b'{"message":"forbidden"}'),
                )
            status, body = self._http_get("GET", path, token="fixture")
            return _FakeUrllibResponse(status, body)

        with patch("review_sensei_github.v6_workflow_event.build_opener") as build:
            build.return_value.open.side_effect = open_event
            reader = workflow_reader("https://api.github.com", self.slug)
            self.at_wake = lambda: setattr(
                self.http.request, "side_effect", reader.request
            )
            rc, outcome = self._invoke_cli(kind, payload)
        self.assertIsNotNone(limited, (calls, outcome))
        self.assertEqual(
            len(calls), limited, "made an event read after the throttle or denial"
        )
        self.assertEqual((self.waits, len(self.calls), self.pr.reviews), ([600], 1, []))
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )
        if denied:
            self.assertEqual(
                (rc, outcome["diagnostic"]),
                (1, "v6_rescan_permission_unverified"),
                outcome,
            )
        else:
            self.assertEqual(
                (rc, outcome["status"], outcome["resume_after_epoch"]),
                (0, "paused", self.now + 70),
                outcome,
            )

    def test_dispatch_permission_read_preserves_timed_403(self):
        self._limit_event_read_at_wake(
            "workflow_dispatch", "/collaborators/maintainer/permission"
        )

    def test_wake_keeps_genuine_403_permission_denial_closed(self):
        self._limit_event_read_at_wake(
            "workflow_dispatch", "/collaborators/maintainer/permission", denied=True
        )

    def test_rescan_source_read_preserves_timed_403(self):
        self._limit_event_read_at_wake(
            "issue_comment", f"/issues/comments/{self.source_comment['id']}"
        )

    def _throttle_wake_ledger_phase(self, phase):
        self._reserve_after_first_output()
        original = self.pr.handle_wf
        calls = []
        limited = None

        def respond(call):
            nonlocal limited
            if self.now > self.start:
                calls.append(call["path"])
                after_reconcile = self.store.calls[-1][0].endswith(
                    "/complete-reconcile"
                )
                target = (
                    phase == "maintainer"
                    and after_reconcile
                    and "/comments?" in call["path"]
                ) or (
                    phase == "reconcile"
                    and self.store.generation == 1
                    and "/reviews?" in call["path"]
                )
                if target:
                    if limited is None:
                        limited = len(calls)
                    return (
                        429,
                        {"Retry-After": "7"},
                        {"message": "secondary rate limit"},
                    )
            return original(call)

        with patch.object(self.pr, "handle_wf", side_effect=respond):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertIsNotNone(limited, (calls, outcome))
        self.assertEqual(
            len(calls),
            limited,
            "retried a read after GitHub supplied its next deadline",
        )
        self.assertEqual(
            (rc, outcome["status"], outcome["resume_after_epoch"]),
            (0, "paused", self.now + 7),
            outcome,
        )
        self.assertEqual(
            (self.waits, self.store.generation, len(self.calls), self.pr.reviews),
            ([600], 1, 1, []),
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )

    def test_wake_app_fence_read_preserves_time_and_releases_without_claim(self):
        self._reserve_after_first_output()
        run, send = V6PilotRunner.run, self.pr.handle_app
        calls = []

        def use_broker_fence(runner, config, *, resume=None):
            if resume is not None:
                runner.broker_fence_verifier = None
            return run(runner, config, resume=resume)

        def limit_fence(call):
            if self.store.generation == 2:
                calls.append((call["method"], call["path"]))
                if (
                    call["method"] == "GET"
                    and call["path"] == f"/repos/{self.slug}/pulls/{PR_NUMBER}"
                ):
                    return (
                        429,
                        {"Retry-After": "13"},
                        {"message": "secondary rate limit"},
                    )
            return send(call)

        with (
            patch.object(V6PilotRunner, "run", use_broker_fence),
            patch.object(self.pr, "handle_app", side_effect=limit_fence),
        ):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["status"], outcome["resume_after_epoch"]),
            (0, "paused", self.now + 13),
            outcome,
        )
        self.assertEqual(calls, [("GET", f"/repos/{self.slug}/pulls/{PR_NUMBER}")])
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )
        self.assertEqual(
            (len(self.calls), self.pr.reviews, self.store.token_cleared), (1, [], True)
        )

    def test_wake_maintainer_state_read_preserves_timed_429(self):
        self._throttle_wake_ledger_phase("maintainer")

    def test_wake_takeover_read_pauses_even_for_a_short_throttle(self):
        self._throttle_wake_ledger_phase("reconcile")

    def test_clock_rollback_at_resume_entry_returns_pause_without_io(self):
        self._reserve_after_first_output()
        run = V6PilotRunner.run

        def roll_back(runner, config, *, resume=None):
            if resume is None:
                return run(runner, config)
            self.now = resume.eligible_at - 1

            def effects():
                return (
                    len(self.store.calls),
                    self.http.request.call_count,
                    len(self.pr.comments),
                    len(self.pr.reviews),
                    len(self.calls),
                )

            before = effects()
            outcome = run(runner, config, resume=resume)
            self.assertEqual(effects(), before)
            return outcome

        with patch.object(V6PilotRunner, "run", roll_back):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["status"], outcome["diagnostic"]),
            (0, "paused", "v6_throttle_resume_pending"),
            outcome,
        )
        self.assertEqual(outcome["resume_after_epoch"], self.start + 600)
        self.assertEqual(
            (self.waits, len(self.calls), self.store.generation), ([600], 1, 1)
        )
        self.assertEqual(len(self._records(GitHubThrottleCheckpoint)), 1)

    def test_clock_retreat_at_claim_writes_timed_pause_and_releases(self):
        self._reserve_after_first_output()
        read = self.pr.handle_wf

        def retreat(call):
            if self.store.generation == 2 and "/comments?" in call["path"]:
                self.now = self.start + 599
            return read(call)

        with patch.object(self.pr, "handle_wf", side_effect=retreat):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (
                rc,
                outcome["status"],
                outcome["diagnostic"],
                outcome["resume_after_epoch"],
            ),
            (0, "paused", "v6_throttle_resume_pending", self.start + 600),
            outcome,
        )
        self.assertTrue(self.store.token_cleared)
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )
        self.assertEqual((self.waits, len(self.calls), self.pr.reviews), ([600], 1, []))

    def test_changed_workflow_binding_refuses_claim_under_successor_lease(self):
        self._reserve_after_first_output()
        run = V6PilotRunner.run

        def change(runner, config, *, resume=None):
            if resume is not None:
                config = replace(
                    config,
                    workflow_sha="a" * 40
                    if config.workflow_sha != "a" * 40
                    else "b" * 40,
                )
            return run(runner, config, resume=resume)

        with patch.object(V6PilotRunner, "run", change):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["diagnostic"]),
            (1, "v6_throttle_checkpoint_superseded"),
            outcome,
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )
        self.assertTrue(self.store.token_cleared)
        self.assertEqual((len(self.calls), self.pr.reviews), (1, []))

    def test_trusted_policy_disabling_writes_at_wake_skips_before_claim(self):
        self._reserve_after_first_output()
        self.at_wake = lambda: (self.tmp / ".reviewsensei.yml").write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: false\n  automatic_reviews: true\n",
            encoding="utf-8",
        )
        rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["status"], outcome["diagnostic"]),
            (0, "skipped", "v6_policy_writes_disabled"),
            outcome,
        )
        self.assertEqual(
            (self.store.generation, len(self.calls), self.pr.reviews), (1, 1, [])
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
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

    def _resume_with_prior_batch(self, *, drop_plan=False, before_checkpoint=None):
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
        if before_checkpoint is not None:
            before_checkpoint()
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
        ticket, _ = self._records(GitHubThrottleCheckpoint)
        for comments in (self.pr.comments, reversed(self.pr.comments)):
            ledger = ThrottleLedger.from_comments(
                ticket.operation_id,
                HEAD_A,
                APP_ID,
                comments,
                include_prior_batches=True,
            )
            ledger.verify(ticket)

    def test_missing_prior_operations_same_head_plan_blocks_resume(self):
        rc, outcome = self._resume_with_prior_batch(drop_plan=True)
        self.assertEqual(self.waits, [600])
        self.assertEqual(
            (rc, outcome["diagnostic"]), (1, "v6_throttle_progress_unverified"), outcome
        )
        self.assertEqual((len(self.calls), self.pr.reviews), (1, []))
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )

    def _partition_first_batch(self):
        def review(prompt, **kwargs):
            result = self._review(prompt, **kwargs)
            if len(self.calls) == 1:
                return replace(
                    result,
                    comments=tuple(
                        ReviewComment(
                            path="src/1.py",
                            line=1,
                            body=hashlib.shake_256(bytes([i])).hexdigest(4200),
                        )
                        for i in range(9)
                    ),
                )
            return result

        self.context.service.review.side_effect = review

    def _remove_prior_output_part(self):
        parts = self._records(ResultPartRecord)
        self.assertGreaterEqual(len(parts), 2)
        self.pr.comments[:] = [
            c
            for c in self.pr.comments
            if parts[-1] not in extract_v6_record_markers(c["body"])
        ]

    def _resume_final_result(self, change=None):
        self._partition_first_batch()

        class InterruptedAfterManifest(BaseException):
            pass

        send = self.pr.handle_app

        def save_manifest(call):
            response = send(call)
            if any(
                isinstance(record, ResultManifestRecord)
                for record in extract_v6_record_markers(
                    (call.get("body") or {}).get("body", "")
                )
            ):
                raise InterruptedAfterManifest
            return response

        with (
            patch.object(self.pr, "handle_app", side_effect=save_manifest),
            self.assertRaises(InterruptedAfterManifest),
        ):
            self._invoke_cli("pull_request")
        (manifest,) = self._records(ResultManifestRecord)
        self.assertGreater(len(manifest.part_comment_ids), 1)
        self.assertEqual(len(self.calls), 2)
        if change:
            change(manifest)
        read = self.pr.handle_wf

        def pause_before_reload(call):
            if (
                self.store.generation == 2
                and self.now == self.start
                and "/reviews?" in call["path"]
            ):
                return 429, {"Retry-After": "600"}, {"message": "secondary rate limit"}
            return read(call)

        with patch.object(self.pr, "handle_wf", side_effect=pause_before_reload):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(self.waits, [600])
        self.assertEqual(len(self.calls), 2)
        return rc, outcome

    def test_complete_final_result_is_verified_before_claim_and_reused(self):
        rc, outcome = self._resume_final_result()
        self.assertEqual(
            (rc, outcome["status"], outcome["model_calls_started"]),
            (0, "completed", 0),
            outcome,
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False, True]
        )

    def test_final_manifest_with_missing_part_at_checkpoint_keeps_claim(self):
        def remove_part(manifest):
            self.pr.comments[:] = [
                c for c in self.pr.comments if c["id"] != manifest.part_comment_ids[-1]
            ]

        rc, outcome = self._resume_final_result(remove_part)
        self.assertEqual(
            (rc, outcome["diagnostic"]), (1, "v6_throttle_progress_unverified"), outcome
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )
        self.assertEqual(self.pr.reviews, [])

    def test_final_result_parts_without_manifest_at_checkpoint_keep_claim(self):
        def remove_manifest(manifest):
            self.pr.comments[:] = [
                c
                for c in self.pr.comments
                if manifest not in extract_v6_record_markers(c["body"])
            ]

        rc, outcome = self._resume_final_result(remove_manifest)
        self.assertEqual(
            (rc, outcome["diagnostic"]), (1, "v6_throttle_progress_unverified"), outcome
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )
        self.assertEqual(self.pr.reviews, [])

    def test_final_manifest_binds_physical_part_comment_ids_before_claim(self):
        def change_reference(manifest):
            comment = next(
                c
                for c in self.pr.comments
                if manifest in extract_v6_record_markers(c["body"])
            )
            changed = replace(
                manifest, part_comment_ids=tuple(reversed(manifest.part_comment_ids))
            )
            comment["body"] = format_v6_record_marker(changed)

        rc, outcome = self._resume_final_result(change_reference)
        self.assertEqual(
            (rc, outcome["diagnostic"]), (1, "v6_throttle_progress_unverified"), outcome
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )
        self.assertEqual(self.pr.reviews, [])

    def test_final_result_part_checksum_is_verified_before_claim(self):
        def change_checksum(manifest):
            comment = next(
                c for c in self.pr.comments if c["id"] == manifest.part_comment_ids[0]
            )
            (part,) = extract_v6_record_markers(comment["body"])
            comment["body"] = format_v6_record_marker(
                replace(part, part_sha256="0" * 64)
            )

        rc, outcome = self._resume_final_result(change_checksum)
        self.assertEqual(
            (rc, outcome["diagnostic"]), (1, "v6_throttle_progress_unverified"), outcome
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )
        self.assertEqual(self.pr.reviews, [])

    def test_complete_prior_multipart_output_resumes_once(self):
        self._partition_first_batch()
        rc, outcome = self._resume_with_prior_batch()
        self.assertGreaterEqual(
            len(
                [
                    p
                    for p in self._records(ResultPartRecord)
                    if p.record_id.startswith("batch-part:")
                ]
            ),
            2,
        )
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertEqual(
            [diff for diff, _ in self.calls],
            [b.diff_text for b in self.context.planned_batches],
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False, True]
        )

    def test_prior_part_lost_during_wait_blocks_successor_before_claim(self):
        self._partition_first_batch()
        self.at_wake = self._remove_prior_output_part
        rc, outcome = self._resume_with_prior_batch()
        self.assertEqual(
            (rc, outcome["diagnostic"]), (1, "v6_throttle_progress_unverified"), outcome
        )
        self.assertEqual(self.store.generation, 2)
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )
        self.assertEqual((self.waits, len(self.calls), self.pr.reviews), ([600], 1, []))

    def test_incomplete_prior_output_already_in_snapshot_cannot_consume_claim(self):
        self._partition_first_batch()
        rc, outcome = self._resume_with_prior_batch(
            before_checkpoint=self._remove_prior_output_part
        )
        self.assertEqual(
            (rc, outcome["diagnostic"]), (1, "v6_throttle_progress_unverified"), outcome
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )
        self.assertEqual((self.waits, len(self.calls), self.pr.reviews), ([600], 1, []))

    def test_inconsistent_prior_part_count_in_snapshot_cannot_consume_claim(self):
        self._partition_first_batch()

        def inconsistent_count():
            part = self._records(ResultPartRecord)[-1]
            comment = next(
                c
                for c in self.pr.comments
                if part in extract_v6_record_markers(c["body"])
            )
            comment["body"] = format_v6_record_marker(
                replace(part, part_count=part.part_count + 1)
            )

        rc, outcome = self._resume_with_prior_batch(
            before_checkpoint=inconsistent_count
        )
        self.assertEqual(
            (rc, outcome["diagnostic"]), (1, "v6_throttle_progress_unverified"), outcome
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )
        self.assertEqual((len(self.calls), self.pr.reviews), (1, []))

    def test_incomplete_split_plan_in_snapshot_cannot_consume_claim(self):
        def incomplete_plan():
            (plan,) = self._records(BatchPlanRecord)
            _, parts, manifest = _split_batch_plan_into_parts(
                plan, input_digest=plan.record_id.rsplit(":", 1)[-1]
            )
            self.assertEqual(
                manifest.part_record_ids, tuple(p.record_id for p in parts)
            )
            comment = next(
                c
                for c in self.pr.comments
                if plan in extract_v6_record_markers(c["body"])
            )
            comment["body"] = format_v6_record_marker(manifest)

        rc, outcome = self._resume_with_prior_batch(before_checkpoint=incomplete_plan)
        self.assertEqual(
            (rc, outcome["diagnostic"]), (1, "v6_throttle_progress_unverified"), outcome
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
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

    def test_fresh_admission_retries_only_the_limited_page_at_its_deadline(self):
        read = self.pr.handle_wf
        pages = []
        path = f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments"

        def limited(call):
            if self.store.generation or not call["path"].startswith(path + "?"):
                return read(call)
            page = int(parse_qs(urlsplit(call["path"]).query).get("page", ["1"])[0])
            pages.append((page, self.now))
            if page == 1:
                return (
                    200,
                    {
                        "Link": f'<https://api.github.com{path}?page=2&per_page=100&sort=created&direction=asc>; rel="next"'
                    },
                    [{"id": 1, "body": "fixture"}],
                )
            if len(pages) == 2:
                return 429, {"Retry-After": "5"}, {"message": "secondary rate limit"}
            self.assertGreaterEqual(self.now, self.start + 5)
            return 200, {}, []

        def idle_sleep(seconds):
            self.assertEqual(
                (self.store.state, self.store.generation, self.calls), ("IDLE", 0, [])
            )
            self.waits.append(seconds)
            self.now += seconds

        with (
            patch.object(self.pr, "handle_wf", side_effect=limited),
            patch.object(self, "_sleep", idle_sleep),
        ):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertEqual(pages, [(1, self.start), (2, self.start), (2, self.start + 5)])
        self.assertEqual((self.waits, self.store.generation), ([5], 1))
        self.assertEqual(self._records(GitHubThrottleCheckpoint), [])

    def test_long_throttle_at_fresh_admission_reports_reset_without_writer(self):
        with patch.object(
            self.pr, "handle_wf", return_value=(429, {"Retry-After": "610"}, {})
        ) as read:
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual((rc, outcome["status"]), (0, "paused"), outcome)
        self.assertEqual(outcome["resume_after_epoch"], self.start + 610)
        self.assertNotIn("throttle_rerun", outcome)
        self.assertIsNone(outcome["rerun_command"])
        self.assertEqual(
            (read.call_count, self.store.generation, self.waits, self.calls),
            (1, 0, [], []),
        )
        self.assertEqual(self.pr.comments, [])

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

    def test_drained_predecessor_checks_pending_deadline_before_successor(self):
        ticket, _ = self._saved_checkpoint()
        self.now = ticket.eligible_at - 1
        for state in ("ACTIVE", "DRAINING", "RECONCILING"):
            with self.subTest(state=state):
                self.store.state, self.store.token_cleared = state, False
                self.store.calls.clear()
                before = len(self.pr.comments)
                with patch.object(self, "_sleep") as wait:
                    rc, outcome = self._invoke_cli("pull_request")
                self.assertEqual(
                    (rc, outcome["status"], outcome["resume_after_epoch"]),
                    (0, "paused", ticket.eligible_at),
                    outcome,
                )
                wait.assert_called_once_with(ticket.eligible_at - self.now)
                self.assertEqual(
                    [route.rsplit("/", 1)[-1] for route, _ in self.store.calls],
                    ["status", "drain"],
                )
                self.assertTrue(self.store.token_cleared)
                self.assertEqual(
                    (len(self.pr.comments), len(self.calls), self.pr.reviews),
                    (before, 1, []),
                )
        self.now = ticket.eligible_at
        rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertEqual([t for _, t in self.calls], [self.start, ticket.eligible_at])
        self.assertEqual(
            self._records(GitHubThrottleCheckpoint),
            [ticket, replace(ticket, claimed=True)],
        )

    def test_drained_predecessor_coalesces_an_already_claimed_wake(self):
        self._reserve_after_first_output()
        self.assertEqual(self._invoke_cli("pull_request")[0], 0)
        self.store.state, self.store.token_cleared = "DRAINING", False
        self.store.calls.clear()
        before = (
            len(self.pr.comments),
            len(self.pr.reviews),
            len(self.calls),
            self.store.generation,
        )
        rc, replay = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, replay["diagnostic"]),
            (0, "v6_throttle_resume_already_claimed"),
            replay,
        )
        self.assertEqual(
            [route.rsplit("/", 1)[-1] for route, _ in self.store.calls],
            ["status", "drain"],
        )
        self.assertTrue(self.store.token_cleared)
        self.assertEqual(
            (
                len(self.pr.comments),
                len(self.pr.reviews),
                len(self.calls),
                self.store.generation,
            ),
            before,
        )

    def test_active_predecessor_must_finish_before_checkpoint_admission(self):
        self._saved_checkpoint()
        self.store.state = "ACTIVE"
        self.store.token_cleared = self.store.predecessor_terminal = False
        self.store.calls.clear()
        rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["diagnostic"]),
            (1, "v6_lease_predecessor_not_terminal"),
            outcome,
        )
        self.assertEqual(
            [route.rsplit("/", 1)[-1] for route, _ in self.store.calls],
            ["status", "drain"],
        )
        self.assertFalse(self.store.token_cleared)
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )
        self.assertEqual((self.waits, len(self.calls), self.pr.reviews), ([], 1, []))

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
        self.assertEqual(
            [diff for diff, _ in self.calls],
            [b.diff_text for b in self.context.planned_batches],
        )

    def _saved_checkpoint(self):
        self._reserve_after_first_output()
        with patch.object(self, "_sleep", return_value=None):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual((rc, outcome["status"]), (0, "paused"), outcome)
        (ticket,) = self._records(GitHubThrottleCheckpoint)
        self.assertIsInstance(ticket.progress, AdvisoryProgressHint)
        ledger = ThrottleLedger.from_comments(
            ticket.operation_id,
            HEAD_A,
            APP_ID,
            self.pr.comments,
            include_prior_batches=True,
        )
        return ticket, ledger

    def test_checkpoint_v1_wire_format_round_trips_existing_records(self):
        ticket, _ = self._saved_checkpoint()
        self.assertEqual(record_to_dict(ticket), asdict(ticket))
        self.assertEqual(
            tuple(extract_v6_record_markers(format_v6_record_marker(ticket))), (ticket,)
        )

    def test_duplicate_comment_metadata_coalesces_and_conflicting_schedules_hold(self):
        ticket, ledger = self._saved_checkpoint()
        comment = next(
            c
            for c in self.pr.comments
            if ticket in extract_v6_record_markers(c["body"])
        )
        duplicate = dict(
            comment, id=comment["id"] + 100, created_at="2026-11-30T00:00:00Z"
        )
        ledger.observe(duplicate)
        ledger.verify(ticket)
        different = replace(ticket, eligible_at=ticket.eligible_at + 1)
        with self.assertRaises(ReviewInputError) as caught:
            ledger.observe(dict(duplicate, body=format_v6_record_marker(different)))
        self.assertEqual(caught.exception.diagnostic, "v6_throttle_checkpoint_conflict")

    def test_missing_owner_and_foreign_operation_claim_are_scoped_to_ticket(self):
        ticket, ledger = self._saved_checkpoint()
        with self.assertRaises(ReviewInputError) as held:
            replace(ledger, owners=[]).verify(ticket)
        self.assertEqual(held.exception.diagnostic, "v6_throttle_progress_unverified")
        foreign = replace(
            ticket,
            operation_id="other-review",
            progress=replace(ticket.progress, operation_id="other-review"),
            claimed=True,
        )
        meta = self.pr.add_comment(format_v6_record_marker(foreign), is_app=True)
        ledger.observe(meta)
        self.assertEqual(
            ledger.route(
                ticket,
                generation=ticket.generation,
                run_id=ticket.run_id,
                run_attempt=ticket.run_attempt,
                now=ticket.eligible_at,
            ),
            "resume",
        )
        self.assertIsNone(ledger.claimed)

    def test_checkpoint_digest_generation_and_manual_rerun_invariants(self):
        ticket, ledger = self._saved_checkpoint()
        wrong_digest = replace(ticket, evidence_sha256="0" * 64)
        with self.assertRaises(ReviewInputError) as caught:
            replace(ledger, checkpoint=wrong_digest).verify(wrong_digest)
        self.assertEqual(caught.exception.diagnostic, "v6_throttle_progress_unverified")
        with self.assertRaises(ReviewInputError) as caught:
            ledger.verify(replace(ticket, claimed=True))
        self.assertEqual(
            caught.exception.diagnostic, "v6_throttle_checkpoint_unverified"
        )

        successor = dict(
            generation=ticket.generation + 1,
            run_id=ticket.run_id,
            now=ticket.eligible_at,
        )
        with self.assertRaises(ReviewInputError) as caught:
            ledger.route(None, run_attempt=ticket.run_attempt, **successor)
        self.assertEqual(
            caught.exception.diagnostic, "v6_throttle_checkpoint_superseded"
        )
        claim = replace(ticket, claimed=True)
        claimed = replace(ledger, claimed=claim)
        self.assertEqual(
            claimed.route(None, run_attempt=ticket.run_attempt, **successor), "claimed"
        )
        self.assertEqual(
            claimed.route(None, run_attempt=ticket.run_attempt + 1, **successor),
            "review",
        )
        self.assertEqual(claimed.claimed, claim)
        self.assertEqual(workflow_wait_seconds(ticket, ticket.eligible_at), 0.0)
        self.assertEqual(workflow_wait_seconds(ticket, ticket.eligible_at + 15), 0.0)
        self.assertEqual(workflow_wait_seconds(ticket, ticket.eligible_at - 5), 5.0)
        self.assertIsNone(workflow_wait_seconds(ticket, ticket.eligible_at - 3601))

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
        self.assertEqual(
            (rc, outcome["status"], outcome["diagnostic"]),
            (1, "hold", "unproved_non_submission_after_intent"),
            outcome,
        )
        (intent,) = self._records(WriteIntentRecord)
        self.assertEqual(intent.record_id, "fixture-unreconciled")
        self.assertEqual(self._records(CompletionReceiptRecord), [])
        self.assertEqual((len(self.calls), self.pr.reviews), (1, []))
        self.assertEqual(len(self._records(GitHubThrottleCheckpoint)), 1)

    def _unconfirmed_output(self, response):
        send, read = self.pr.handle_app, self.pr.handle_wf
        output_posts = []

        def unconfirmed(call):
            result = send(call)
            if any(
                isinstance(r, BatchOutputRecord)
                for r in extract_v6_record_markers(
                    (call.get("body") or {}).get("body", "")
                )
            ):
                output_posts.append(self.now)
                if response == "lost":
                    raise TimeoutError("response lost after ledger POST")
                if response == "different_marker":
                    other = next(
                        c
                        for c in self.pr.comments
                        if any(
                            isinstance(r, BatchDispatchRecord)
                            for r in extract_v6_record_markers(c["body"])
                        )
                    )
                    return 201, {}, dict(other)
                return response, {}, None
            return result

        def limited(call):
            if output_posts and "/comments?" in call["path"]:
                return 429, {"Retry-After": "600"}, {"message": "secondary rate limit"}
            return read(call)

        with (
            patch.object(self.pr, "handle_app", side_effect=unconfirmed),
            patch.object(self.pr, "handle_wf", side_effect=limited),
        ):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["status"], outcome["resume_after_epoch"]),
            (0, "paused", self.start + 600),
            outcome,
        )
        self.assertEqual(
            (output_posts, self.waits, self.pr.reviews, len(self.calls)),
            ([self.start], [], [], 1),
        )
        self.assertEqual(self._records(GitHubThrottleCheckpoint), [])
        self.assertTrue(self.store.token_cleared)

    def test_no_content_ledger_write_with_throttled_reconciliation_cannot_schedule(
        self,
    ):
        self._unconfirmed_output(204)

    def test_lost_ledger_response_with_throttled_reconciliation_cannot_schedule(self):
        self._unconfirmed_output("lost")

    def test_unavailable_ledger_response_with_throttled_reconciliation_cannot_schedule(
        self,
    ):
        self._unconfirmed_output(503)

    def test_different_authenticated_marker_with_throttled_reconciliation_cannot_schedule(
        self,
    ):
        self._unconfirmed_output("different_marker")

    def _reconciled_output_at_reserve(self, *, change_marker=False):
        send = self.pr.handle_app
        submissions = []

        def ambiguous(call):
            status, headers, body = send(call)
            if self.store.generation == 1 and isinstance(body, dict):
                output = next(
                    (
                        r
                        for r in extract_v6_record_markers(body.get("body", ""))
                        if isinstance(r, BatchOutputRecord) and r.batch_id == "batch-1"
                    ),
                    None,
                )
                if output is not None:
                    submissions.append(body["id"])
                    if change_marker:
                        saved = next(
                            c for c in self.pr.comments if c["id"] == body["id"]
                        )
                        saved["body"] = format_v6_record_marker(
                            replace(output, summary="different confirmed result")
                        )
                    return (
                        204,
                        {
                            "X-RateLimit-Remaining": "10",
                            "X-RateLimit-Reset": str(int(self.start + 600)),
                        },
                        None,
                    )
            return status, headers, body

        with patch.object(self.pr, "handle_app", side_effect=ambiguous):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(len(submissions), 1)
        return rc, outcome

    def test_exact_reconciled_output_restores_checkpoint_eligibility(self):
        rc, outcome = self._reconciled_output_at_reserve()
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        ticket, claim = self._records(GitHubThrottleCheckpoint)
        self.assertEqual(claim, replace(ticket, claimed=True))
        self.assertEqual(self.waits, [600])
        self.assertEqual(
            [diff for diff, _ in self.calls],
            [batch.diff_text for batch in self.context.planned_batches],
        )
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
        )

    def test_same_record_id_with_different_marker_cannot_confirm_output(self):
        rc, outcome = self._reconciled_output_at_reserve(change_marker=True)
        self.assertEqual(
            (rc, outcome["status"], outcome["diagnostic"]),
            (1, "hold", "ambiguous_write_outcome"),
            outcome,
        )
        self.assertEqual((self.waits, len(self.calls), self.pr.reviews), ([], 1, []))
        self.assertEqual(self._records(GitHubThrottleCheckpoint), [])

    def test_pending_writes_require_their_own_exact_marker_and_patch_comment_id(self):
        ticket, ledger = self._saved_checkpoint()
        original = next(
            c
            for c in self.pr.comments
            if ticket in extract_v6_record_markers(c["body"])
        )
        hint = format_v6_record_marker(ticket.progress)
        submitted = ledger.begin_write(hint, comment_id=original["id"])
        ticket_write = ledger.begin_write(
            format_v6_record_marker(ticket), comment_id=None
        )
        ledger.confirm_writes(original, submitted=submitted)
        ledger.confirm_writes(dict(original, id=original["id"] + 1, body=hint))
        self.assertEqual(ledger.pending_writes, submitted | ticket_write)
        ledger.confirm_writes(original)
        self.assertEqual(ledger.pending_writes, submitted)
        ledger.confirm_writes(dict(original, body=hint))
        self.assertTrue(ledger.writes_verified)

    def test_checkpoint_without_configured_bot_id_cannot_start_timer(self):
        self._reserve_after_first_output()
        run, send = V6PilotRunner.run, self.pr.handle_app

        def with_bot_identity(runner, config, **kwargs):
            return run(
                runner,
                replace(
                    config,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                ),
                **kwargs,
            )

        def incomplete_author(call):
            status, headers, body = send(call)
            if isinstance(body, dict) and any(
                isinstance(record, GitHubThrottleCheckpoint)
                for record in extract_v6_record_markers(body.get("body", ""))
            ):
                return (
                    status,
                    headers,
                    {**body, "user": {"login": BOT_LOGIN, "type": "Bot"}},
                )
            return status, headers, body

        with (
            patch.object(V6PilotRunner, "run", with_bot_identity),
            patch.object(self.pr, "handle_app", side_effect=incomplete_author),
        ):
            rc, out = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, out["status"], out["diagnostic"], self.waits),
            (0, "paused", "v6_throttle_checkpoint_unverified", []),
            out,
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )

    def test_throttled_checkpoint_post_leaves_resume_unscheduled(self):
        self._reserve_after_first_output()
        send = self.pr.handle_app
        posts = []

        def limited(call):
            marker = (call.get("body") or {}).get("body", "")
            if any(
                isinstance(r, GitHubThrottleCheckpoint)
                for r in extract_v6_record_markers(marker)
            ):
                posts.append(self.now)
                return 429, {"Retry-After": "700"}, {"message": "secondary rate limit"}
            return send(call)

        with patch.object(self.pr, "handle_app", side_effect=limited):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["status"], outcome["diagnostic"]),
            (0, "paused", "v6_throttle_checkpoint_unverified"),
            outcome,
        )
        self.assertEqual(
            (posts, self.waits, self._records(GitHubThrottleCheckpoint)),
            ([self.start], [], []),
        )
        self.assertTrue(self.store.token_cleared)

    def test_unconfirmed_release_keeps_ticket_durable_and_skips_timer(self):
        self._reserve_after_first_output()
        self.store.drain_revocation_outcome = "uncertain"
        rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["status"], outcome["diagnostic"]),
            (0, "paused", "v6_throttle_release_unconfirmed"),
            outcome,
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )
        self.assertFalse(self.store.token_cleared)
        self.assertEqual((self.waits, len(self.calls), self.pr.reviews), ([], 1, []))

    def test_completed_run_holds_when_release_raises(self):
        with patch.object(
            self.coordinator,
            "release",
            side_effect=V6CoordinatorError(
                "release unavailable", diagnostic="v6_lease_release_failed"
            ),
        ):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["status"], outcome["diagnostic"], outcome["lease_released"]),
            (1, "hold", "v6_lease_release_failed", False),
            outcome,
        )

    def test_missing_ticket_after_write_holds_before_successor_acquisition(self):
        self._reserve_after_first_output()

        def lose_ticket():
            self.pr.comments[:] = [
                c
                for c in self.pr.comments
                if not any(
                    isinstance(r, GitHubThrottleCheckpoint)
                    for r in extract_v6_record_markers(c["body"])
                )
            ]

        self.at_wake = lose_ticket
        rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["diagnostic"], self.store.generation),
            (1, "v6_throttle_checkpoint_unverified", 1),
            outcome,
        )
        self.assertEqual((self.waits, len(self.calls), self.pr.reviews), ([600], 1, []))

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

    def test_checkpoint_response_requires_exact_submitted_marker_line(self):
        self._reserve_after_first_output()
        send = self.pr.handle_app

        def incomplete_echo(call):
            status, headers, body = send(call)
            if isinstance(body, dict) and any(
                isinstance(r, GitHubThrottleCheckpoint)
                for r in extract_v6_record_markers(body.get("body", ""))
            ):
                return status, headers, {**body, "body": body["body"] + " "}
            return status, headers, body

        with patch.object(self.pr, "handle_app", side_effect=incomplete_echo):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["status"], outcome["diagnostic"]),
            (0, "paused", "v6_throttle_checkpoint_unverified"),
            outcome,
        )
        self.assertEqual((self.waits, len(self.calls), self.pr.reviews), ([], 1, []))
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False]
        )
        self.assertTrue(self.store.token_cleared)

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
        ticket, claim = self._records(GitHubThrottleCheckpoint)
        self.assertEqual(claim, replace(ticket, claimed=True))
        self.assertEqual(self.waits, [ticket.eligible_at - self.start])
        self.assertEqual(
            self.calls, [(self.context.planned_batches[0].diff_text, self.start)]
        )
        self.assertEqual(self.pr.reviews, [])

    def test_throttle_rechecking_claim_honors_next_reset_without_another_read(self):
        self._reserve_after_first_output()
        read = self.pr.handle_wf
        calls = []
        limited_at = None

        def throttle_recheck(call):
            nonlocal limited_at
            calls.append(call["path"])
            if (
                self.store.generation == 2
                and "/issues/" in call["path"]
                and "/comments?" in call["path"]
            ):
                if limited_at is None:
                    limited_at = len(calls)
                return 429, {"Retry-After": "700"}, {"message": "secondary rate limit"}
            return read(call)

        with patch.object(self.pr, "handle_wf", side_effect=throttle_recheck):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertIsNotNone(limited_at)
        self.assertEqual(
            len(calls), limited_at, "retried the workflow token before its reset"
        )
        self.assertEqual((rc, outcome["status"]), (0, "paused"), outcome)
        self.assertEqual(outcome["resume_after_epoch"], self.now + 700)
        self.assertTrue(self.store.token_cleared)
        self.assertEqual(outcome["coordinator_state"], "RECONCILING")
        self.assertEqual((self.waits, len(self.calls), self.pr.reviews), ([600], 1, []))
        self.assertEqual(len(self._records(GitHubThrottleCheckpoint)), 1)

    def _publish_with_incomplete_intent_response(
        self, effect_kind, readback, *, retain_app=False
    ):
        app, workflow = self.pr.handle_app, self.pr.handle_wf
        trace = []
        intent_cid = None

        def write(call):
            nonlocal intent_cid
            status, headers, body = app(call)
            if call["method"] != "POST":
                return status, headers, body
            if call["path"].endswith("/reviews"):
                trace.append((call["body"].get("event"), None))
            elif (
                (call.get("body") or {})
                .get("body", "")
                .startswith("## ReviewSensei Detail")
            ):
                trace.append(("detail", None))
            for record in extract_v6_record_markers(
                (call.get("body") or {}).get("body", "")
            ):
                if (
                    not isinstance(record, WriteIntentRecord)
                    or record.effect_kind != effect_kind
                ):
                    continue
                intent_cid = body["id"]
                trace.append(("intent", intent_cid))
                if readback == "missing":
                    self.pr.comments[:] = [
                        c for c in self.pr.comments if c["id"] != intent_cid
                    ]
                elif readback == "actor_absent":
                    stored = next(c for c in self.pr.comments if c["id"] == intent_cid)
                    stored.pop("user", None)
                    stored.pop("author", None)
                elif readback == "unattributed":
                    stored = next(c for c in self.pr.comments if c["id"] == intent_cid)
                    stored.pop("performed_via_github_app")
                elif readback == "conflicting":
                    stored = next(c for c in self.pr.comments if c["id"] == intent_cid)
                    other = format_v6_record_marker(
                        replace(record, target_digest="e" * 64)
                    )
                    stored["body"] += "\n" + other
                    return status, headers, dict(stored)
                elif readback == "different":
                    stored = next(c for c in self.pr.comments if c["id"] == intent_cid)
                    stored["body"] = format_v6_record_marker(
                        replace(record, target_digest="f" * 64)
                    )
                partial = {"id": intent_cid, "body": body["body"]}
                if retain_app:
                    partial["performed_via_github_app"] = body[
                        "performed_via_github_app"
                    ]
                return status, headers, partial
            return status, headers, body

        def read(call):
            result = workflow(call)
            if intent_cid is not None and "/comments?" in call["path"]:
                trace.append(("read", intent_cid))
                if readback == "unavailable":
                    return 503, {}, {"message": "PR comments temporarily unavailable"}
            return result

        with (
            patch.object(self.pr, "handle_app", side_effect=write),
            patch.object(self.pr, "handle_wf", side_effect=read),
        ):
            rc, out = self._invoke_cli("pull_request")
        self.assertIsNotNone(intent_cid, out)
        self.assertEqual(
            (out["model_calls_started"], out["operation_model_calls_total"]),
            (2, 2),
            out,
        )
        self.assertEqual(trace.count(("intent", intent_cid)), 1)
        effect = {
            "pr_review_publish": "COMMENT",
            "pr_approval_publish": "APPROVE",
            "issue_comment": "detail",
        }[effect_kind]
        if readback in {"exact", "app_only"}:
            self.assertEqual(
                (rc, out["status"], self.store.state), (0, "completed", "IDLE"), out
            )
            self.assertEqual(trace.count((effect, None)), 1, trace)
            before_effect = trace[: trace.index((effect, None))]
            if readback == "exact":
                self.assertIn(("read", intent_cid), before_effect)
            else:
                self.assertNotIn(("read", intent_cid), before_effect)
            self.assertEqual(
                [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
            )
        else:
            self.assertEqual(
                (rc, out["status"], self.store.state), (1, "hold", "RECONCILING"), out
            )
            self.assertNotIn((effect, None), trace)
            self.assertEqual(
                [r["state"] for r in self.pr.reviews],
                ["COMMENTED"] if effect == "APPROVE" else [],
            )
        self.assertTrue(self.store.token_cleared)
        self.assertEqual(
            sorted(r.github_effect_id for r in self._records(CompletionReceiptRecord)),
            self._receipt_ids_with_native_checks(),
        )

    def test_review_requires_authenticated_intent_before_publication(self):
        self._publish_with_incomplete_intent_response("pr_review_publish", "missing")

    def _publish_with_bound_actor(self, effect_kind, readback, **binding):
        run = V6PilotRunner.run

        def with_actor(runner, config, **kwargs):
            return run(runner, replace(config, **binding), **kwargs)

        with patch.object(V6PilotRunner, "run", with_actor):
            self._publish_with_incomplete_intent_response(
                effect_kind, readback, retain_app=True
            )

    def test_configured_login_holds_review_when_app_intent_lacks_actor(self):
        self._publish_with_bound_actor(
            "pr_review_publish", "actor_absent", expected_bot_login=BOT_LOGIN
        )

    def test_app_only_response_can_confirm_review_intent_without_actor(self):
        self._publish_with_incomplete_intent_response(
            "pr_review_publish", "app_only", retain_app=True
        )

    def test_app_only_verdict_after_binding_a_native_review_actor(self):
        write = self.pr.handle_app

        def write_review(call):
            result = write(call)
            if (
                call["method"] == "POST"
                and call["path"].endswith("/reviews")
                and call["body"].get("event") == "COMMENT"
            ):
                self.pr.reviews[-1].pop("performed_via_github_app")
            return result

        with patch.object(self.pr, "handle_app", side_effect=write_review):
            self._publish_with_incomplete_intent_response(
                "pr_approval_publish", "app_only", retain_app=True
            )
        self.assertNotIn("performed_via_github_app", self.pr.reviews[0])

    def test_configured_numeric_actor_holds_verdict_when_app_intent_lacks_actor(self):
        self._publish_with_bound_actor(
            "pr_approval_publish", "actor_absent", expected_bot_user_id=BOT_USER_ID
        )

    def test_matching_actor_readback_confirms_app_intent_before_verdict(self):
        self._publish_with_bound_actor(
            "pr_approval_publish",
            "exact",
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )

    def test_detail_requires_authenticated_intent_before_publication(self):
        def review(prompt, **kwargs):
            result = self._review(prompt, **kwargs)
            if len(self.calls) == 1:
                return replace(
                    result,
                    comments=(
                        ReviewComment(
                            path="src/1.py",
                            line=1,
                            body="Check the new return value. " + ("x" * 350),
                        ),
                    ),
                )
            return result

        self.context.service.review.side_effect = review
        recover = V6RecoveryEngine.recover_and_publish

        def require_detail(engine, request, **kwargs):
            return recover(
                engine,
                replace(
                    request,
                    max_native_review_inline_comments=0,
                    max_native_review_body_bytes=300,
                ),
                **kwargs,
            )

        with patch.object(V6RecoveryEngine, "recover_and_publish", require_detail):
            self._publish_with_incomplete_intent_response("issue_comment", "missing")

    def test_review_can_confirm_exact_intent_before_publication(self):
        self._publish_with_incomplete_intent_response("pr_review_publish", "exact")

    def test_verdict_requires_authenticated_intent_before_publication(self):
        self._publish_with_incomplete_intent_response("pr_approval_publish", "missing")

    def test_verdict_can_confirm_exact_intent_before_publication(self):
        self._publish_with_incomplete_intent_response("pr_approval_publish", "exact")

    def test_different_record_at_intent_comment_id_cannot_authorize_verdict(self):
        self._publish_with_incomplete_intent_response(
            "pr_approval_publish", "different"
        )

    def test_conflicting_authenticated_intent_records_cannot_authorize_review(self):
        self._publish_with_incomplete_intent_response(
            "pr_review_publish", "conflicting"
        )

    def test_absent_authorship_on_response_and_readback_keeps_review_unsubmitted(self):
        self._publish_with_incomplete_intent_response(
            "pr_review_publish", "unattributed"
        )

    def test_unavailable_intent_readback_keeps_verdict_unsubmitted(self):
        self._publish_with_incomplete_intent_response(
            "pr_approval_publish", "unavailable"
        )

    def _wake_with_limited_write(self, target, expected_reviews):
        self._reserve_after_first_output()
        app, workflow = self.pr.handle_app, self.pr.handle_wf
        attempts, after = [], []

        def limited(call):
            if attempts:
                after.append(("App", call["path"]))
            payload = call.get("body") or {}
            if call["method"] == "POST" and self.store.generation == 2:
                if call["path"].endswith("/check-runs"):
                    kind = "check"
                elif call["path"].endswith("/reviews"):
                    kind = "approval" if payload.get("event") == "APPROVE" else "review"
                elif any(
                    isinstance(r, CompletionReceiptRecord)
                    for r in extract_v6_record_markers(payload.get("body", ""))
                ):
                    kind = "receipt"
                else:
                    kind = "other"
                if kind == target:
                    attempts.append(self.now)
                    if kind == "review":
                        return (
                            403,
                            {
                                "Retry-After": "7",
                                "X-RateLimit-Remaining": "0",
                                "X-RateLimit-Reset": str(int(self.now + 31)),
                            },
                            {"message": "API rate limit exceeded"},
                        )
                    return (
                        429,
                        {"Retry-After": "7"},
                        {"message": "secondary rate limit"},
                    )
            return app(call)

        def read(call):
            if attempts:
                after.append(("workflow", call["path"]))
            return workflow(call)

        with (
            patch.object(self.pr, "handle_app", side_effect=limited),
            patch.object(self.pr, "handle_wf", side_effect=read),
        ):
            rc, out = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, out["status"], out.get("resume_after_epoch")),
            (0, "paused", self.now + (31 if target == "review" else 7)),
            out,
        )
        self.assertEqual(
            (out["model_calls_started"], out["operation_model_calls_total"]), (2, 2)
        )
        self.assertEqual((attempts, after, self.waits), ([self.start + 600], [], [600]))
        self.assertEqual(
            (self.store.state, self.store.token_cleared), ("RECONCILING", True)
        )
        self.assertEqual([r["state"] for r in self.pr.reviews], expected_reviews)
        if target == "approval":
            (check,) = self.pr.check_runs
            self.assertEqual(
                (out["check_run_id"], out["check_conclusion"]),
                (check["id"], check["conclusion"]),
            )
        else:
            self.assertNotIn("check_run_id", out)
        receipts = self._records(CompletionReceiptRecord)
        self.assertEqual(
            sorted(r.github_effect_id for r in receipts),
            self._receipt_ids_with_native_checks()
            if target in {"check", "approval"}
            else [],
        )
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False, True]
        )
        self.assertTrue(self._records(WriteIntentRecord))
        self.assertFalse(self._records(NonSubmissionProofRecord))
        rc, replay = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, replay["diagnostic"]),
            (0, "v6_throttle_resume_already_claimed"),
            replay,
        )
        self.assertEqual(
            (len(self.calls), self.waits, [r["state"] for r in self.pr.reviews]),
            (2, [600], expected_reviews),
        )

    def test_wake_check_write_429_preserves_deadline_and_landed_review_receipt(self):
        self._wake_with_limited_write("check", ["COMMENTED"])

    def test_wake_native_review_403_preserves_later_reset_and_intent(self):
        self._wake_with_limited_write("review", [])

    def test_wake_approval_write_429_preserves_deadline_and_prior_receipt(self):
        self._wake_with_limited_write("approval", ["COMMENTED"])

    def test_wake_receipt_write_429_keeps_review_for_fenced_reconciliation(self):
        self._wake_with_limited_write("receipt", ["COMMENTED"])

    def test_wake_receipt_reconciliation_refuses_changed_marker_for_same_effect(self):
        self._reserve_after_first_output()
        app = self.pr.handle_app
        receipt_posts = []

        def lose_receipt(call):
            response = app(call)
            if call["method"] == "POST":
                receipt = next(
                    (
                        r
                        for r in extract_v6_record_markers(
                            (call.get("body") or {}).get("body", "")
                        )
                        if isinstance(r, CompletionReceiptRecord)
                    ),
                    None,
                )
                if receipt is not None:
                    receipt_posts.append(response[2]["id"])
                    comment = next(
                        c for c in self.pr.comments if c["id"] == receipt_posts[-1]
                    )
                    comment["body"] = format_v6_record_marker(
                        replace(receipt, completed_at="2025-01-01T00:00:00Z")
                    )
                    raise TimeoutError("receipt response lost")
            return response

        with patch.object(self.pr, "handle_app", side_effect=lose_receipt):
            rc, out = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, out["status"], out["diagnostic"]),
            (1, "hold", "ambiguous_receipt_outcome"),
            out,
        )
        self.assertEqual(
            (self.store.state, self.store.token_cleared), ("RECONCILING", True)
        )
        self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])
        self.assertEqual(
            (len(receipt_posts), len(self.calls), self.waits), (1, 2, [600])
        )

    def _wake_native_delivery(self, mode):
        self._reserve_after_first_output()
        app = self.pr.handle_app
        posts = []

        def respond(call):
            if (
                call["method"] == "POST"
                and call["path"].endswith("/reviews")
                and (call.get("body") or {}).get("event") != "APPROVE"
            ):
                posts.append(self.now)
                if mode == "refused":
                    return 422, {}, {"message": "invalid review"}
                if mode == "landed":
                    app(call)
                raise TimeoutError("native response unavailable")
            return app(call)

        with patch.object(self.pr, "handle_app", side_effect=respond):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (posts, self.waits, len(self.calls)), ([self.start + 600], [600], 2)
        )
        return rc, outcome

    def test_wake_definitive_native_rejection_keeps_non_submission_proof(self):
        rc, out = self._wake_native_delivery("refused")
        self.assertEqual(
            (rc, out["status"], out["diagnostic"]),
            (1, "hold", "definitive_github_rejection_422"),
            out,
        )
        self.assertEqual(
            [
                (p.proof_kind, p.http_status)
                for p in self._records(NonSubmissionProofRecord)
            ],
            [("definitive_github_rejection", 422)],
        )
        (held_check,) = self.pr.check_runs
        self.assertNotEqual(held_check["conclusion"], "success")
        self.assertEqual(
            [r.github_effect_id for r in self._records(CompletionReceiptRecord)],
            [held_check["id"]],
        )
        self.assertEqual(self.pr.reviews, [])

    def test_wake_ambiguous_native_post_keeps_intent_without_proof_or_retry(self):
        rc, out = self._wake_native_delivery("unconfirmed")
        self.assertEqual(
            (rc, out["status"], out["diagnostic"]),
            (1, "hold", "lost_write_outcome_unverified"),
            out,
        )
        self.assertTrue(self._records(WriteIntentRecord))
        (held_check,) = self.pr.check_runs
        self.assertNotEqual(held_check["conclusion"], "success")
        self.assertEqual(
            [r.github_effect_id for r in self._records(CompletionReceiptRecord)],
            [held_check["id"]],
        )
        self.assertEqual(
            (self._records(NonSubmissionProofRecord), self.pr.reviews), ([], [])
        )

    def test_wake_lost_response_after_landed_review_is_adopted_once(self):
        rc, out = self._wake_native_delivery("landed")
        self.assertEqual((rc, out["status"]), (0, "completed"), out)
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
        )
        self.assertEqual(
            sorted(r.github_effect_id for r in self._records(CompletionReceiptRecord)),
            self._receipt_ids_with_native_checks(),
        )
        self.assertEqual(self._records(NonSubmissionProofRecord), [])

    def test_throttled_post_delivery_graphql_preserves_completed_calls_and_receipt(
        self,
    ):
        self._reserve_after_first_output()
        read = self.pr.handle_wf
        calls = []
        limited_at = None

        def limit_graphql(call):
            nonlocal limited_at
            calls.append(call["path"])
            if self.pr.reviews and call["path"] == "/graphql":
                if limited_at is None:
                    limited_at = len(calls)
                return (
                    200,
                    {
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": str(int(self.now + 17)),
                    },
                    {
                        "errors": [
                            {
                                "type": "RATE_LIMITED",
                                "message": "API rate limit exceeded",
                            }
                        ]
                    },
                )
            return read(call)

        with patch.object(self.pr, "handle_wf", side_effect=limit_graphql):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertIsNotNone(limited_at)
        self.assertEqual(
            len(calls), limited_at, "made a read after the GraphQL throttle"
        )
        self.assertEqual(
            (rc, outcome["status"], outcome["resume_after_epoch"]),
            (0, "paused", self.now + 17),
            outcome,
        )
        self.assertEqual(
            (
                outcome["model_calls_started"],
                outcome["operation_model_calls_total"],
                self.waits,
            ),
            (2, 2, [600]),
        )
        self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])
        self.assertTrue(self._records(CompletionReceiptRecord))
        self.assertTrue(self.store.token_cleared)
        self.assertEqual(
            [r.claimed for r in self._records(GitHubThrottleCheckpoint)], [False, True]
        )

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
        ticket, claim = self._records(GitHubThrottleCheckpoint)
        self.assertEqual(claim, replace(ticket, claimed=True))
        self.assertEqual(self.waits, [ticket.eligible_at - self.start])
        self.assertEqual(self.store.generation, 2)
        self.assertEqual(
            [diff for diff, _ in self.calls],
            [self.context.planned_batches[0].diff_text],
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
                        "Retry-After": "330",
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
        self.now += 7200
        rc, replay = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, replay["status"], replay["diagnostic"]),
            (0, "paused", "v6_throttle_resume_requires_rerun"),
            replay,
        )
        self.assertNotIn("workflow_resume_attempted", replay)
        self.assertIsNone(workflow_wait_seconds(ticket, self.now))
        self.assertEqual(self.store.generation, 1)
        self.assertEqual((self.waits, self.calls, self.pr.reviews), ([], [], []))

    def _rerun(self, attempt):
        with (
            patch.dict(os.environ, {"GITHUB_RUN_ATTEMPT": str(attempt)}),
            patch.object(self.pr, "run_attempt", attempt),
        ):
            return self._invoke_cli("pull_request")

    def test_later_attempt_of_original_run_recovers_saved_result(self):
        app = self.pr.handle_app

        def limit_after_result(call):
            status, headers, body = app(call)
            if any(
                isinstance(r, UnresolvedResultRecord)
                for r in extract_v6_record_markers(
                    (call.get("body") or {}).get("body", "")
                )
            ):
                headers = {
                    "X-RateLimit-Remaining": "10",
                    "X-RateLimit-Reset": str(int(self.start) + 7200),
                }
            return status, headers, body

        with (
            patch.dict(os.environ, {"GITHUB_SERVER_URL": "https://mirror.invalid"}),
            patch.object(self.pr, "handle_app", side_effect=limit_after_result),
        ):
            rc, first = self._invoke_cli("pull_request")
        self.assertEqual((rc, first["status"]), (0, "paused"), first)
        (ticket,) = self._records(GitHubThrottleCheckpoint)
        (saved_result,) = self._records(UnresolvedResultRecord)
        self.assertEqual(ticket.eligible_at, self.start + 7200)
        run_url = f"https://github.com/{OWNER}/{REPO}/actions/runs/{ticket.run_id}"
        eligible_utc = "2025-11-29T03:33:20Z"
        expected_target = {"run_url": run_url, "eligible_at_utc": eligible_utc}
        self.assertEqual(first["throttle_rerun"], expected_target)
        self.assertIsNone(first["rerun_command"])
        summary = (self.tmp / "summary").read_text(encoding="utf-8")
        self.assertIn(run_url, summary)
        self.assertIn(eligible_utc, summary)
        self.assertIn("**Re-run job** on the ReviewSensei v6 job", summary)
        self.assertNotIn("@reviewsensei verify", summary)
        self.assertNotIn("mirror.invalid", summary)
        (checkpoint_comment,) = (
            c["body"]
            for c in self.pr.comments
            if ticket in extract_v6_record_markers(c["body"])
        )
        self.assertIn(run_url, checkpoint_comment)
        self.assertIn(eligible_utc, checkpoint_comment)
        self.assertNotIn("**Re-run job**", checkpoint_comment)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.waits, [])

        original_comments = self.pr.comments.copy()
        self.now = ticket.eligible_at - 1
        rc, early = self._rerun(ticket.run_attempt + 1)
        self.assertEqual(
            (rc, early["status"], early["diagnostic"]),
            (0, "paused", "v6_throttle_resume_requires_rerun"),
            early,
        )
        self.assertEqual(early["throttle_rerun"], expected_target)
        self.assertIsNone(early["rerun_command"])
        self.assertEqual(self.pr.comments, original_comments)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self._receipt_ids_with_native_checks(), [])
        self.assertEqual(self.store.generation, ticket.generation)

        self.now = ticket.eligible_at
        other_run = ticket.run_id + 1
        with (
            patch.dict(os.environ, {"GITHUB_RUN_ID": str(other_run)}),
            patch.object(self.pr, "run_id", other_run),
        ):
            rc, wrong_run = self._rerun(ticket.run_attempt + 2)
        self.assertEqual(
            (rc, wrong_run["status"], wrong_run["diagnostic"]),
            (0, "paused", "v6_throttle_resume_requires_rerun"),
            wrong_run,
        )
        self.assertEqual(wrong_run["throttle_rerun"], expected_target)
        self.assertEqual(self.pr.comments, original_comments)
        self.assertEqual(self._receipt_ids_with_native_checks(), [])
        self.assertEqual(len(self.calls), 2)

        rc, resumed = self._rerun(ticket.run_attempt + 2)
        self.assertEqual((rc, resumed["status"]), (0, "completed"), resumed)
        self.assertEqual(resumed["model_calls_started"], 0)
        self.assertEqual(resumed["operation_model_calls_total"], 2)
        self.assertEqual(self._records(GitHubThrottleCheckpoint), [ticket])
        self.assertEqual(self._records(UnresolvedResultRecord), [saved_result])
        ids = self._receipt_ids_with_native_checks()
        self.assertEqual(len(ids), 3)
        self.assertEqual({r["commit_id"] for r in self.pr.reviews}, {HEAD_A})
        rc, replay = self._rerun(ticket.run_attempt + 3)
        self.assertEqual((rc, replay["status"]), (0, "completed"), replay)
        self.assertEqual(replay["model_calls_started"], 0)
        self.assertEqual(self._receipt_ids_with_native_checks(), ids)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(
            len([r for r in self.pr.reviews if r["state"] == "APPROVED"]), 1
        )

    def test_long_wait_does_not_extend_unfinished_review_deadline(self):
        self._reserve_after_first_output(wait_seconds=7200)
        rc, first = self._invoke_cli("pull_request")
        self.assertEqual((rc, first["status"]), (0, "paused"), first)
        (ticket,) = self._records(GitHubThrottleCheckpoint)
        summary = (self.tmp / "summary").read_text(encoding="utf-8")
        self.assertIn("rerunning cannot finish unfinished inference", summary)
        self.assertIn("If a complete result was already saved", summary)
        self.now = ticket.eligible_at
        rc, held = self._rerun(ticket.run_attempt + 1)
        self.assertEqual(
            (rc, held["status"], held["diagnostic"]),
            (1, "hold", "deadline_exceeded"),
            held,
        )
        self.assertEqual(held["model_calls_started"], 0)
        self.assertEqual(held["operation_model_calls_total"], 1)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.pr.reviews, [])
        self.assertNotIn("throttle_rerun", held)

    def test_unconfirmed_long_checkpoint_has_no_rerun_instruction(self):
        self._reserve_after_first_output(wait_seconds=7200)
        self.store.drain_revocation_outcome = "uncertain"
        rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(
            (rc, outcome["status"], outcome["diagnostic"]),
            (0, "paused", "v6_throttle_release_unconfirmed"),
            outcome,
        )
        (ticket,) = self._records(GitHubThrottleCheckpoint)
        self.assertEqual(ticket.eligible_at, self.start + 7200)
        self.assertNotIn("throttle_rerun", outcome)
        self.assertIsNone(outcome["rerun_command"])
        self.assertEqual(self.waits, [])
        for comment in self.pr.comments:
            self.assertNotIn("**Re-run job**", comment["body"])
        summary = self.tmp / "summary"
        if summary.is_file():
            self.assertNotIn("**Re-run job**", summary.read_text(encoding="utf-8"))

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

    def test_expired_deadline_before_throttle_pause_still_holds_on_wake(self):
        self.context = replace(self.context, review_deadline_seconds=100)
        self._reserve_after_first_output()
        post_marker = V6RecoveryEngine._post_ledger_marker_with_rescan
        recover = V6RecoveryEngine.recover_and_publish

        def advance_before_second_dispatch(
            engine, *, request, guard, prior_hint, record, effect_kind_label, **kwargs
        ):
            if isinstance(record, BatchDispatchRecord) and record.batch_id == "batch-2":
                # Reach exact deadline boundary (paused_at * 1000 == deadline_ms)
                # right as the second batch dispatch hits the App reserve pause.
                self.now = self.start + 100
            return post_marker(
                engine,
                request=request,
                guard=guard,
                prior_hint=prior_hint,
                record=record,
                effect_kind_label=effect_kind_label,
                **kwargs,
            )

        def skew_recovery_clock(engine, request, **kwargs):
            if request.required_throttle_checkpoint is not None:
                # Even if recovery sees a clock slightly before eligible_at,
                # an already-expired deadline (paused_at * 1000 >= deadline_ms)
                # must never be resurrected.
                engine.now_fn = lambda: self.start + 599.0
            return recover(engine, request, **kwargs)

        with (
            patch.object(
                V6RecoveryEngine,
                "_post_ledger_marker_with_rescan",
                advance_before_second_dispatch,
            ),
            patch.object(V6RecoveryEngine, "recover_and_publish", skew_recovery_clock),
        ):
            rc, outcome = self._invoke_cli("pull_request")

        self.assertEqual(
            (rc, outcome["status"], outcome["diagnostic"]),
            (1, "hold", "deadline_exceeded"),
            outcome,
        )
        self.assertEqual(self.waits, [500])
        self.assertEqual(
            [diff for diff, _ in self.calls],
            [self.context.planned_batches[0].diff_text],
        )
        waiting, claim = self._records(GitHubThrottleCheckpoint)
        self.assertEqual(waiting.paused_at, int(self.start) + 100)
        self.assertEqual(claim, replace(waiting, claimed=True))
        self.assertEqual(self.pr.reviews, [])

    def test_unverified_throttle_checkpoint_without_ledger_does_not_extend_deadline(
        self,
    ):
        self.context = replace(self.context, review_deadline_seconds=100)
        self._reserve_after_first_output()
        recover = V6RecoveryEngine.recover_and_publish
        seen_checkpoints = []

        def drop_ledger_on_wake(engine, request, **kwargs):
            seen_checkpoints.append(request.required_throttle_checkpoint)
            if request.required_throttle_checkpoint is not None:
                engine.client.throttle_ledger = None
            return recover(engine, request, **kwargs)

        with patch.object(V6RecoveryEngine, "recover_and_publish", drop_ledger_on_wake):
            rc, outcome = self._invoke_cli("pull_request")

        self.assertEqual(
            (rc, outcome["status"], outcome["diagnostic"]),
            (1, "hold", "deadline_exceeded"),
            outcome,
        )
        self.assertEqual(self.waits, [600])
        self.assertEqual(len(seen_checkpoints), 2)
        self.assertIsNotNone(seen_checkpoints[1])
        self.assertEqual(
            [diff for diff, _ in self.calls],
            [self.context.planned_batches[0].diff_text],
        )
        self.assertEqual(self.pr.reviews, [])
