"""Exercise accounted partials through the hosted command with an offline provider."""

from __future__ import annotations

import json
import re
from dataclasses import replace
from unittest.mock import patch

from review_sensei_github.v6_batch_checkpoint import prepare_checkpoint, read_checkpoint
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    _pack_units_into_planned_batches,
    _split_and_group_diff_units,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    GitHubThrottleCheckpoint,
    ResultPartRecord,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
    record_to_dict,
)

from review_sensei.budgets import MAX_TOTAL_OUTPUT_BYTES, ReviewWorkBudgets
from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.evidence import EvidenceSnapshot
from review_sensei.models import ProviderResponse, ReviewComment
from review_sensei.service import ReviewService
from review_sensei.stages import Stage
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    HEAD_A,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
)
from tests.github.test_v6_wave2b_integration import BASE_SHA, _Wave2BHarness


class HunkCheckpointTests(_Wave2BHarness):
    def setUp(self):
        super().setUp()
        self.seen = []
        self.bad = True
        self.inner_bytes = 50_000
        self.first_summary_oversized = True
        self.shared_width = 450
        self.prompts = []
        self.call_limit = 16
        self.keep_finding = False
        self.transient_responses = 0
        self.total_output_bytes = MAX_TOTAL_OUTPUT_BYTES
        self.stages = (Stage("inspect", "Review {diff}", ("summary", "comments")),)
        self.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
                side_effect=lambda **_: self.context(),
            )
        )

    def context(self):
        def file_diff(path, unit_numbers, width):
            hunks = "".join(
                f"@@ -{n * 10} +{n * 10} @@\n-old\n+unit_{n:02} {'x' * width}\n"
                for n in unit_numbers
            )
            return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n{hunks}"

        # Size packs the nine hunks of shared.py into adjacent batches of eight and one.
        diffs = (
            file_diff("first.py", range(1, 29), 2),
            file_diff("shared.py", range(29, 38), self.shared_width),
        )
        units, parents, oversized = _split_and_group_diff_units(
            diffs,
            snapshot=EvidenceSnapshot(self.slug, PR_NUMBER, BASE_SHA, HEAD_A),
            batch_max_bytes=4200,
            batch_max_hunks=200,
            prompt_ceiling_bytes=100_000,
            measure_prompt_fn=len,
        )
        self.assertFalse(oversized)
        batches = _pack_units_into_planned_batches(
            units,
            batch_max_bytes=4200,
            batch_max_files=1,
            batch_max_hunks=200,
            prompt_ceiling_bytes=100_000,
            measure_prompt_fn=len,
        )
        self.assertEqual([len(b.primary_hunk_ids) for b in batches], [28, 8, 1])
        inventory = tuple(
            {
                "path": path,
                "status": "modified",
                "disposition": "text",
                "hunk_ids": [u.hunk_id for u in units if u.file_path == path],
            }
            for path in ("first.py", "shared.py")
        )
        fixture = self

        class Provider:
            name = model = "fixture"
            max_output_tokens = 32768

            def complete(self, request):
                seen = frozenset(map(int, re.findall(r"\+unit_(\d+) ", request.prompt)))
                fixture.seen.append(seen)
                fixture.prompts.append(request)
                if fixture.transient_responses:
                    fixture.transient_responses -= 1
                    raise ProviderError("private transient failure", transient=True)
                if fixture.bad and 36 in seen:
                    if fixture.first_summary_oversized:
                        fixture.first_summary_oversized = False
                        return ProviderResponse(
                            json.dumps({"summary": "x" * 31_500, "comments": []}),
                            self.name,
                        )
                    return ProviderResponse("PRIVATE_FAKE_RESPONSE", self.name)
                comments = []
                if fixture.keep_finding and 29 in seen:
                    comments.append(
                        {
                            "path": "shared.py",
                            "line": 290,
                            "body": "Retain this finding.",
                            "blocking": True,
                        }
                    )
                return ProviderResponse(
                    json.dumps({"summary": "Checked.", "comments": comments}), self.name
                )

        policy, config = self._trusted_digests()
        return V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            pr_title=None,
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            head_sha=HEAD_A,
            inventory_sha256=canonical_sha256(inventory),
            inventory=inventory,
            non_text_changes=(),
            policy_digest=policy,
            configuration_digest=config,
            max_provider_calls=self.call_limit,
            planned_batches=batches,
            all_expected_hunk_ids=tuple(parents),
            sub_hunks_by_parent=parents,
            combined_diff_sha256=canonical_sha256(diffs),
            provider_name="fixture",
            model_name="fixture",
            service=ReviewService(
                Provider(),
                stages=self.stages,
                work_budgets=ReviewWorkBudgets(
                    mode="unified",
                    batch_diff_bytes=self.inner_bytes,
                    max_total_output_bytes=self.total_output_bytes,
                ),
            ),
        )

    def records(self, kind):
        return [
            record
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, kind)
        ]

    def remaining(self, source):
        self.source_comment.update(id=source, body="@reviewsensei review remaining")
        return self._invoke_cli("issue_comment")

    def test_in_memory_stage_charge_survives_a_whole_batch_boundary(self):
        from review_sensei_github.v6_fresh_analysis import (
            V6FreshAnalysisError,
            analyze_v6_context,
        )

        from review_sensei.stage_limits import StageLimits

        self.bad = False
        context = self.context()
        context.service.provider.stage_limits = StageLimits(max_calls=1)
        with self.assertRaises(V6FreshAnalysisError) as blocked:
            analyze_v6_context(context)
        self.assertEqual(blocked.exception.provider_calls, 1)
        self.assertIn("provider_call_limit", blocked.exception.diagnostic)
        self.assertEqual(self.seen, [set(range(1, 29))])

    def test_inner_request_uses_configured_call_and_chunk_allowance(self):
        from review_sensei_github.v6_fresh_analysis import execute_v6_batch

        self.bad = False
        self.call_limit = 64
        context = self.context()
        with patch.object(
            context.service, "run", wraps=context.service.run
        ) as observed:
            _, calls = execute_v6_batch(
                context, context.planned_batches[0], remaining_provider_calls=12
            )
        self.assertEqual(calls, 1)
        request = observed.call_args.args[0]
        self.assertEqual(request.work_budget.max_provider_calls, 64)
        self.assertEqual(request.work_budget.max_chunks, 64)
        self.assertEqual(
            observed.call_args.kwargs["tracker"].budget.max_provider_calls, 12
        )

    def test_middle_batch_saves_cause_runs_sibling_then_retries_only_pending(self):
        _, first = self._invoke_cli("pull_request")
        self.assertEqual(first["status"], "hold", first)
        expected = [set(range(1, 29)), set(range(29, 37)), {37}]
        self.assertEqual(self.seen[:3], expected)
        self.assertEqual(len(self.records(BatchOutputRecord)), 2)
        self.assertFalse(self.pr.reviews)
        attempts = self.records(BatchAttemptRecord)
        self.assertEqual(
            (attempts[0].provider_calls, attempts[0].diagnostic),
            (1, "v6_batch_partial:output_budget"),
        )
        # Fourteen calls were still available after the first two responses.
        self.assertEqual(16 - len(self.seen[:2]), 14)
        self.assertGreater(len(self.seen), 3)
        self.assertEqual(self.prompts[3].max_output_tokens, 32768)
        self.assertIn("512 UTF-8 bytes", self.prompts[3].prompt)
        self.assertTrue(all(s and s <= expected[1] for s in self.seen[3:]))
        self.assertLess(len(self.seen), 16)
        self.assertNotIn("PRIVATE_FAKE_RESPONSE", str(self.pr.comments))
        count = len(self.seen)
        self._invoke_cli("pull_request")
        self.assertEqual(len(self.seen), count)
        self.bad = False
        rc, resumed = self.remaining(406)
        self.assertEqual((rc, resumed["status"]), (0, "completed"), resumed)
        self.assertEqual(self.seen[count:], [expected[1]])
        self.assertIsNotNone(resumed["approval_review_id"])

    def test_remaining_refuses_checkpoints_from_another_plan_on_the_same_head(self):
        _, held = self._invoke_cli("pull_request")
        self.assertEqual(held["status"], "hold", held)
        count = len(self.seen)
        self.bad = False
        self.shared_width += 1
        _, stale = self.remaining(408)
        self.assertEqual(
            stale["diagnostic"], "v6_remaining_requires_retained_coverage", stale
        )
        self.assertEqual(self.seen[count:], [])
        self.assertFalse(self.pr.reviews)

    def test_unconfirmed_checkpoint_write_stops_before_the_next_batch(self):
        original = self.pr.handle_app

        def lose_checkpoint(call):
            body = (call.get("body") or {}).get("body", "")
            if call["method"] == "POST" and any(
                isinstance(record, BatchAttemptRecord)
                for record in extract_v6_record_markers(body)
            ):
                raise TimeoutError("synthetic checkpoint delivery timeout")
            return original(call)

        with patch.object(self.pr, "handle_app", side_effect=lose_checkpoint):
            _, initial = self._invoke_cli("pull_request")
        self.assertEqual(initial["status"], "hold", initial)
        self.assertEqual(self.seen, [set(range(1, 29)), set(range(29, 37))])
        self.assertFalse(self.records(BatchAttemptRecord))
        count = len(self.seen)
        self.bad = False
        _, replay = self.remaining(409)
        self.assertEqual(replay["status"], "hold", replay)
        self.assertEqual(self.seen[count:], [])
        self.assertFalse(self.pr.reviews)

    def test_verification_failure_keeps_the_charge_and_withholds_publication(self):
        original = ReviewService.run

        def wrong_count(service, *args, **kwargs):
            run = original(service, *args, **kwargs)
            return replace(run, outcome=replace(run.outcome, provider_calls=0))

        with patch.object(ReviewService, "run", wrong_count):
            _, held = self._invoke_cli("pull_request")
        (attempt,) = self.records(BatchAttemptRecord)
        self.assertEqual((attempt.status, attempt.provider_calls), ("failed", 1))
        self.assertEqual(attempt.diagnostic, "v6_batch_continuation_unverified")
        self.assertEqual(held["operation_model_calls_total"], len(self.seen))
        self.assertEqual(held["status"], "hold")
        self.assertFalse(self.pr.reviews)

    def test_restart_skips_verified_hunks_inside_the_partial_file(self):
        self.inner_bytes = 1100
        self.first_summary_oversized = False
        self.keep_finding = True
        _, first = self._invoke_cli("pull_request")
        self.assertEqual(first["status"], "hold", first)
        self.assertFalse(self.pr.reviews)
        pending = set.union(*(set(s) for s in self.seen if 36 in s))
        self.assertEqual(pending, {35, 36})
        self.assertIn({37}, self.seen)
        count = len(self.seen)
        self.bad = False
        rc, resumed = self.remaining(407)
        self.assertEqual((rc, resumed["status"]), (0, "completed"), resumed)
        self.assertEqual(set.union(*(set(s) for s in self.seen[count:])), pending)
        self.assertEqual(
            [
                c["body"]
                for out in self.records(BatchOutputRecord)
                for c in out.findings
            ],
            ["Retain this finding."],
        )
        self.assertIsNone(resumed.get("approval_review_id"))

    def test_missing_earlier_attempt_prevents_a_new_window(self):
        self._invoke_cli("pull_request")
        first, last = self.records(BatchAttemptRecord)
        self.assertEqual((first.attempt, last.attempt), (1, 2))
        for comment in self.pr.comments.copy():
            for record in extract_v6_record_markers(comment["body"]):
                if isinstance(record, (BatchAttemptRecord, BatchDispatchRecord)) and (
                    record.batch_id,
                    record.attempt,
                ) == (first.batch_id, 1):
                    self.pr.comments.remove(comment)
        count = len(self.seen)
        _, held = self.remaining(413)
        self.assertEqual(held["status"], "hold", held)
        self.assertEqual(len(self.seen), count)
        self.assertFalse(self.pr.reviews)

    def test_no_known_cause_is_explicit_and_only_remaining_work_is_funded(self):
        original = ReviewService.run

        def without_cause(service, *args, **kwargs):
            run = original(service, *args, **kwargs)
            return replace(
                run, pending_reasons=(), outcome=replace(run.outcome, diagnostic=None)
            )

        with patch.object(ReviewService, "run", without_cause):
            _, held = self._invoke_cli("pull_request")
        self.assertEqual(held["diagnostic"], "v6_batch_partial:unknown", held)
        (attempt,) = self.records(BatchAttemptRecord)
        self.assertTrue(attempt.has_checkpoint)
        self.assertEqual(self.seen[-1], {37})
        self.assertFalse(self.pr.reviews)
        count = len(self.seen)
        self.bad = False
        _, resumed = self.remaining(414)
        self.assertEqual(resumed["status"], "completed", resumed)
        self.assertEqual(self.seen[count:], [set(range(29, 37))])

    def test_large_checkpoint_uses_authenticated_parts_and_requires_them_all(self):
        self._invoke_cli("pull_request")
        attempt = self.records(BatchAttemptRecord)[0]
        policy, config = self._trusted_digests()
        binding = dict(
            repository=self.slug,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            base_sha=BASE_SHA,
            head_sha=HEAD_A,
            policy_digest=policy,
            configuration_digest=config,
            producer=f"github-bot:{APP_ID}",
            generation=0,
            purpose="evidence",
            schema_version="1.0",
        )
        saved_parts = self.records(ResultPartRecord)
        progress = read_checkpoint(attempt, saved_parts, binding)
        wrong_scope = {**binding, "repository_id": 102}
        with self.assertRaises(ReviewInputError):
            read_checkpoint(attempt, saved_parts, wrong_scope)
        with self.assertRaises(ReviewInputError):
            read_checkpoint(
                replace(attempt, plan_sha256="f" * 64), saved_parts, binding
            )
        comments = tuple(
            ReviewComment(
                path="shared.py", line=290, body=f"Finding {i}. " + "a" * 3500
            )
            for i in range(20)
        )
        large = replace(progress, result=replace(progress.result, comments=comments))
        charged = replace(attempt, record_id="original-attempt", status="partial")
        manifest, parts = prepare_checkpoint(charged, large, binding)
        self.assertGreater(len(parts), 1)
        self.assertEqual(
            read_checkpoint(manifest, parts, binding).to_document(), large.to_document()
        )
        with self.assertRaises(ReviewInputError):
            read_checkpoint(manifest, parts[1:], binding)
        with self.assertRaises(ReviewInputError):
            read_checkpoint(manifest, parts, wrong_scope)
        chunks, root = parts[:-1], parts[-1]
        extra_index = len(chunks)
        first = chunks[0]
        prefix = first.record_id.rsplit(":", 1)[0]
        extra = replace(
            first,
            record_id=f"{prefix}:{extra_index}",
            part_count=extra_index + 1,
            part_index=extra_index,
        )
        with self.assertRaises(ReviewInputError):
            read_checkpoint(
                manifest,
                (
                    *(replace(chunk, part_count=extra_index + 1) for chunk in chunks),
                    extra,
                    root,
                ),
                binding,
            )

    def test_transient_retry_stays_bounded_and_keeps_details_out_of_the_ledger(self):
        self.transient_responses = 1
        self.bad = False
        _, complete = self._invoke_cli("pull_request")
        self.assertEqual(complete["status"], "completed", complete)
        self.assertEqual(
            self.seen, [set(range(1, 29)), set(range(1, 29)), set(range(29, 37)), {37}]
        )
        self.assertEqual(complete["operation_model_calls_total"], 4)
        self.assertNotIn("private transient failure", str(self.pr.comments))

    def test_lost_responses_stay_reserved_across_discovery_stages(self):
        self.bad = False
        self.transient_responses = 2
        self.total_output_bytes = 180
        self.stages += (Stage("verify", "Verify {diff}", ("summary", "comments")),)
        _, held = self._invoke_cli("pull_request")
        first_batch = set(range(1, 29))
        limits = [
            request.max_response_bytes
            for seen, request in zip(self.seen, self.prompts)
            if seen == first_batch
        ]
        known_bytes = len(json.dumps({"summary": "Checked.", "comments": []}).encode())
        self.assertEqual(limits, [60, 60, 60, 60 - known_bytes])
        self.assertEqual(held["status"], "hold", held)
        self.assertFalse(self.pr.reviews)

    def test_checkpoint_has_rollback_readable_attempt_and_authenticated_parts(self):
        _, held = self._invoke_cli("pull_request")
        self.assertEqual(held["status"], "hold", held)
        attempt = self.records(BatchAttemptRecord)[-1]
        self.assertEqual(
            set(record_to_dict(attempt)),
            {
                "schema",
                "record_id",
                "operation_id",
                "batch_id",
                "attempt",
                "plan_sha256",
                "status",
                "provider_calls",
                "diagnostic",
            },
        )
        self.assertEqual(attempt.status, "incomplete")
        (plan,) = self.records(BatchPlanRecord)
        self.assertTrue(all(b["checkpoint_format"] == "hunks-v1" for b in plan.batches))
        roots = [
            c
            for c in self.pr.comments
            if any(
                isinstance(r, ResultPartRecord)
                and r.record_id == f"batch-part:{attempt.record_id}:root"
                for r in extract_v6_record_markers(c["body"])
            )
        ]
        self.assertEqual(len(roots), 1)
        # A valid-looking copy by a different author cannot activate this stop.
        roots[0].update(
            user={"id": 12, "login": "contributor"}, performed_via_github_app=None
        )
        count = len(self.seen)
        self.bad = False
        _, refused = self.remaining(415)
        self.assertEqual(
            refused["diagnostic"], "v6_batch_continuation_unverified", refused
        )
        self.assertEqual(len(self.seen), count)
        self.assertFalse(self.pr.reviews)

    def test_upgrade_resumes_an_existing_whole_batch_plan(self):
        with patch(
            "review_sensei_github.v6_recovery_engine._checkpoint_context",
            side_effect=lambda ledger, context, **_kw: (context, None),
        ):
            _, held = self._invoke_cli("pull_request")
        self.assertEqual(held["status"], "hold", held)
        (old_plan,) = self.records(BatchPlanRecord)
        self.assertFalse(any("checkpoint_format" in b for b in old_plan.batches))
        self.assertFalse(self.pr.reviews)
        count = len(self.seen)
        self.bad = False
        _, resumed = self.remaining(416)
        self.assertEqual(resumed["status"], "completed", resumed)
        self.assertEqual(self.seen[count:], [set(range(29, 37))])

    def test_mixed_plan_formats_cannot_fund_remaining_work(self):
        self._invoke_cli("pull_request")
        (plan,) = self.records(BatchPlanRecord)
        historical = replace(
            plan,
            record_id="older-layout",
            operation_id="older-operation",
            batches=tuple(b.to_plan_dict() for b in self.context().planned_batches),
        )
        self.pr.add_comment(format_v6_record_marker(historical))
        count = len(self.seen)
        _, held = self.remaining(417)
        self.assertEqual(held["diagnostic"], "ambiguous_batch_inference_outcome", held)
        self.assertEqual(self.seen[count:], [])
        self.assertFalse(self.pr.reviews)

    def test_exhausted_window_waits_for_a_new_remaining_request(self):
        self.call_limit = 3
        _, held = self._invoke_cli("pull_request")
        self.assertEqual(held["status"], "hold", held)
        self.assertEqual(self.seen, [set(range(1, 29)), set(range(29, 37)), {37}])
        self.assertFalse(self.pr.reviews)
        self.bad = False
        self._invoke_cli("pull_request")
        self.assertEqual(len(self.seen), 3)
        _, resumed = self.remaining(411)
        self.assertEqual(resumed["status"], "completed", resumed)
        self.assertEqual(self.seen[3:], [set(range(29, 37))])

    def test_deadline_survives_process_restart_and_a_new_grant_gets_a_new_deadline(
        self,
    ):
        self.call_limit = 16

        def elapse_after_sibling(call):
            response = original(call)
            if call["method"] == "POST" and any(
                isinstance(record, BatchOutputRecord)
                and len(record.hunk_ids_reviewed) == 1
                for record in extract_v6_record_markers(
                    (call.get("body") or {}).get("body", "")
                )
            ):
                self.now += 605
            return response

        original = self.pr.handle_app
        with patch.object(self.pr, "handle_app", side_effect=elapse_after_sibling):
            _, held = self._invoke_cli("pull_request")
        self.assertEqual(held["status"], "hold", held)
        self.assertEqual(len(self.seen), 3)
        self.assertFalse(self.pr.reviews)
        self.bad = False
        self._invoke_cli("pull_request")
        self.assertEqual(len(self.seen), 3)
        _, resumed = self.remaining(412)
        self.assertEqual(resumed["status"], "completed", resumed)
        self.assertEqual(self.seen[3:], [set(range(29, 37))])

    def _run_partial_checkpoint_with_throttle(self, *, post_wake_delay: int):
        start = self.now
        self.inner_bytes = 1100
        self.first_summary_oversized = False
        waits = []
        wake_index = []
        original_handle_app = self.pr.handle_app
        original_service_run = ReviewService.run

        def timed_service_run(service, request, *args, **kwargs):
            result = original_service_run(service, request, *args, **kwargs)
            if self.bad and result.result and result.result.review_status == "partial":
                # Spend 550s of the 600s deadline before the throttle pause (50s left).
                self.now += 550
            elif not self.bad and self.seen and self.seen[-1] == {37}:
                # Sibling batch {37} on wake consumes post_wake_delay seconds.
                self.now += post_wake_delay
            return result

        def reserve_after_partial_attempt(call):
            status, headers, body = original_handle_app(call)
            if call["method"] == "POST" and any(
                isinstance(record, BatchAttemptRecord)
                for record in extract_v6_record_markers(
                    (call.get("body") or {}).get("body", "")
                )
            ):
                return (
                    status,
                    {
                        "X-RateLimit-Remaining": "10",
                        "X-RateLimit-Reset": str(int(start) + 1150),
                    },
                    body,
                )
            return status, headers, body

        def advance_sleep(seconds):
            waits.append(seconds)
            wake_index.append(len(self.seen))
            self.now += seconds
            self.bad = False

        with (
            patch.object(ReviewService, "run", timed_service_run),
            patch.object(
                self.pr, "handle_app", side_effect=reserve_after_partial_attempt
            ),
            patch.object(self, "_sleep", side_effect=advance_sleep),
        ):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(len(wake_index), 1)
        return rc, outcome, waits, self.seen[wake_index[0] :]

    def test_partial_hunk_checkpoint_followed_by_throttle_preserves_remaining_deadline(
        self,
    ):
        from review_sensei_github import v6_recovery_engine

        original_execute = v6_recovery_engine.execute_v6_batch
        wake_windows = []

        def observe_execute(context, batch, *, remaining_provider_calls, window=None):
            if not self.bad and window is not None:
                wake_windows.append((batch.batch_id, window.deadline_ms))
            return original_execute(
                context,
                batch,
                remaining_provider_calls=remaining_provider_calls,
                window=window,
            )

        start = self.now
        with patch.object(
            v6_recovery_engine, "execute_v6_batch", side_effect=observe_execute
        ):
            rc, completed, waits, after_wake = (
                self._run_partial_checkpoint_with_throttle(post_wake_delay=40)
            )
        self.assertEqual((rc, completed["status"]), (0, "completed"), completed)
        self.assertEqual(waits, [600])
        self.assertEqual(after_wake, [{37}, {35, 36}])
        # 600s original deadline - 550s spent before pause = 50s remaining after wake at start+1150.
        expected_deadline_ms = int((start + 1200) * 1000)
        self.assertEqual(
            [ms for _, ms in wake_windows],
            [expected_deadline_ms, expected_deadline_ms],
        )
        waiting, claim = self.records(GitHubThrottleCheckpoint)
        self.assertEqual(claim, replace(waiting, claimed=True))
        self.assertIsNotNone(completed["approval_review_id"])

    def test_partial_hunk_checkpoint_followed_by_throttle_holds_when_wake_exceeds_remaining_deadline(
        self,
    ):
        rc, held, waits, after_wake = self._run_partial_checkpoint_with_throttle(
            post_wake_delay=60
        )
        self.assertEqual(
            (rc, held["status"], held["diagnostic"]),
            (1, "hold", "v6_batch_partial:invalid_provider_output"),
            held,
        )
        self.assertEqual(waits, [600])
        # Only sibling {37} ran on wake; {35, 36} was blocked by the remaining 50s deadline
        # even though 60s < 600s full timeout.
        self.assertEqual(after_wake, [{37}])
        waiting, claim = self.records(GitHubThrottleCheckpoint)
        self.assertEqual(claim, replace(waiting, claimed=True))
        self.assertFalse(self.pr.reviews)
