"""V6 entry point, real aggregate decision adapter, synthetic GitHub/HTTP."""

import difflib
import io
import json
import os
from dataclasses import replace
from functools import partial
from types import SimpleNamespace
from unittest.mock import patch

from review_sensei_github import v6_pilot_runner
from review_sensei_github.v6_batch_checkpoint import restore_batch_accounting
from review_sensei_github.v6_batch_usage import BatchUsage
from review_sensei_github.v6_fresh_analysis import (
    prepare_v6_fresh_analysis_context,
    restore_v6_finding,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    UnresolvedResultRecord,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
)

from review_sensei.decision_provider import canonical, digest
from review_sensei.errors import ReviewInputError
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.review_decision_contract import MAX_PACKET_BYTES
from tests.github.test_v6_wave2b_integration import HEAD_A, _Wave2BHarness
from tests.qualification.qualify_v6_installed_convergence import POLICY
from tests.support.provider_common_flow_contract import assert_transport_admission


class V6DecisionRequestPackingTests(_Wave2BHarness):
    def _run_synthetic_geometry(
        self,
        old,
        new,
        *,
        late_line,
        interrupt_at=None,
        resume_blocker=None,
        lose_first_response=False,
    ):
        class LostResponse(BaseException):
            pass

        owner = "src/reviewed.py"
        sibling = "src/sibling.py"
        self.reassessment_base = {owner: old, sibling: "units = 1\n"}
        self.reassessment_head = {owner: new, sibling: "units = -1\n"}
        self.files = [
            {
                "filename": path,
                "status": "modified",
                "patch": "".join(
                    list(
                        difflib.unified_diff(
                            before.splitlines(True), after.splitlines(True)
                        )
                    )[2:]
                ),
            }
            for path, before in self.reassessment_base.items()
            for after in (self.reassessment_head[path],)
        ]
        (self.tmp / ".reviewsensei.yml").write_text(POLICY, encoding="utf-8")
        git = v6_pilot_runner.UrllibGitHubTransport()
        original_read = self.pr.handle_wf

        def workflow_read(call):
            if "/compare/" in call["path"] or "/git/" in call["path"]:
                return git.request(**call)
            return original_read(call)

        self.pr.handle_wf = workflow_read
        contexts = []
        bodies = []
        bridges = []
        wire_sizes = []

        def prepare(**kwargs):
            context = prepare_v6_fresh_analysis_context(
                **kwargs, batch_max_files=1, batch_max_bytes=64 * 1024
            )
            contexts.append(context)
            return context

        def respond(request, **_):
            assert_transport_admission(request)
            self.assertLessEqual(len(request.data), 49_152)
            wire_sizes.append(len(request.data))
            if lose_first_response and len(wire_sizes) == 1:
                raise LostResponse()
            model = json.loads(request.data)["model"]
            prompt = json.loads(request.data)["prompt"]
            bridge = "Targeted diff evidence for the final context wave." in prompt
            output = {"summary": "Reviewed synthetic evidence.", "comments": []}
            if bridge:
                bridges.append(prompt)
                self.assertIn("+late_marker", prompt)
                scope = next(
                    line
                    for line in prompt.splitlines()
                    if line.startswith('{"base_sha":')
                )
                [excerpt] = json.loads(scope)["head_excerpts"]
                self.assertIn("units = -1", excerpt["text"])
                output["comments"] = [
                    {
                        "path": owner,
                        "line": late_line,
                        "severity": "high",
                        "blocking": True,
                        "body": "The late assignment uses the caller's negative unit value.",
                    }
                ]
            else:
                bodies.append(prompt)
                if "+late_marker" in prompt:
                    output["context_requests"] = [
                        {
                            "kind": "joint",
                            "reference": owner,
                            "required_paths": [sibling],
                            "head_ranges": {sibling: [1, 1]},
                            "reason": "Cross-check the exact caller units against the late assignment.",
                        }
                    ]
            return io.BytesIO(
                canonical(
                    {
                        "model": model,
                        "done": True,
                        "done_reason": "stop",
                        "response": canonical(output),
                    }
                ).encode()
            )

        decisions = []

        def decide(request, **_):
            assert_transport_admission(request)
            self.assertLessEqual(len(request.data), 49_152)
            wire_sizes.append(len(request.data))
            payload = json.loads(request.data)
            packet = json.loads(payload["prompt"])
            state = json.loads(packet["untrusted_state"])
            for candidate in state["candidates"]:
                for evidence in candidate["evidence"]:
                    self.assertTrue(
                        all(
                            line[1:] in new
                            for line in evidence["text"].splitlines()
                            if line.startswith("+")
                        )
                    )
                    self.assertEqual(evidence["sha256"], digest(evidence["text"]))
            decisions.append(state)
            choices = {
                "kind": "behavioral_defect",
                "evidence": "supported",
                "next": "continue",
                "duplicate": "different_concern",
            }
            answers = {
                question["name"]: choices[question["name"].rsplit("_", 1)[1]]
                for question in packet["questions"]
            }
            return io.BytesIO(
                canonical(
                    {
                        "model": payload["model"],
                        "done": True,
                        "done_reason": "stop",
                        "response": canonical(answers),
                    }
                ).encode()
            )

        with (
            patch.dict(os.environ, {"OLLAMA_API_KEY": "synthetic"}),
            patch.object(
                v6_pilot_runner,
                "prepare_v6_fresh_analysis_context",
                side_effect=prepare,
            ),
            patch(
                "review_sensei.providers.registry.OllamaProvider",
                partial(OllamaProvider, opener=respond),
            ),
            patch(
                "review_sensei.providers.decision.build_opener",
                return_value=SimpleNamespace(open=decide),
            ),
            patch(
                "socket.socket.connect",
                side_effect=AssertionError("unexpected network"),
            ),
        ):
            if interrupt_at is not None:
                self._interrupt_after_record(interrupt_at)
                self.now += 1.0
                if resume_blocker is not None:
                    [(comment, output)] = [
                        (comment, record)
                        for comment in self.pr.comments
                        for record in extract_v6_record_markers(comment["body"])
                        if isinstance(record, BatchOutputRecord)
                    ]
                    if resume_blocker == "deadline_exceeded":
                        self.now = output.accounting.deadline_ms / 1000 + 1
                    else:
                        comment["body"] = format_v6_record_marker(
                            replace(output, accounting=None)
                        )
            if lose_first_response:
                with self.assertRaises(LostResponse):
                    self._invoke_cli("pull_request")
                self.now += 1.0
            sends_at_restart = len(wire_sizes)
            rc, outcome = self._invoke_cli("pull_request")
        if (
            lose_first_response
            or interrupt_at is BatchDispatchRecord
            or resume_blocker is not None
        ):
            self.assertNotEqual(rc, 0, outcome)
            self.assertEqual(
                outcome["diagnostic"],
                resume_blocker or "ambiguous_batch_inference_outcome",
            )
            self.assertEqual(outcome["model_calls_started"], 0)
            self.assertEqual(len(wire_sizes), sends_at_restart)
            self.assertFalse(self.pr.reviews)
            return None
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertEqual(outcome["check_conclusion"], "failure")
        self.assertNotIn("approval_review_id", outcome)
        self.assertEqual(len(bridges), 1)
        context = contexts[-1]
        expected = {
            key for batch in context.planned_batches for key in batch.primary_hunk_ids
        }
        actual = [
            key
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, BatchOutputRecord)
            and record.review_status == "complete"
            for key in record.hunk_ids_reviewed
        ]
        self.assertCountEqual(actual, expected)
        ledger = [
            (comment["id"], record)
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, (BatchDispatchRecord, BatchOutputRecord))
        ]
        dispatches = tuple(r for _, r in ledger if isinstance(r, BatchDispatchRecord))
        outputs = tuple(r for _, r in ledger if isinstance(r, BatchOutputRecord))
        positions = {r.record_id: cid for cid, r in ledger}
        digests = {
            b.batch_id: canonical_sha256(b.to_plan_dict())
            for b in context.planned_batches
        }
        # The engine's hunk-checkpoint layout, when active, is preserved in
        # the durable plan and is included in its dispatch witness.
        [plan] = [
            record
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, BatchPlanRecord)
        ]
        self.assertTrue(plan.primary_call_budget)
        policy = {
            "primary_call_budget": plan.primary_call_budget,
            "max_provider_calls": plan.max_provider_calls,
        }
        accounting = restore_batch_accounting(
            dispatches, outputs, positions, digests, **policy
        )
        self.assertEqual(accounting.usage.input_bytes, sum(wire_sizes))
        self.assertEqual(accounting.usage.provider_calls, len(wire_sizes))
        self.assertEqual(accounting.usage.decision_api_calls, len(decisions))
        self.assertEqual(
            dispatches[0].accounting.usage, BatchUsage(decision_api_calls=0)
        )
        self.assertEqual(dispatches[1].accounting, outputs[0].accounting)
        self.assertEqual(
            {d.accounting.deadline_ms for d in dispatches}, {accounting.deadline_ms}
        )
        if interrupt_at is BatchOutputRecord:
            self.assertEqual(
                outcome["model_calls_started"],
                len(wire_sizes) - outputs[0].provider_calls,
            )
            with self.assertRaises(ReviewInputError) as caught:
                restore_batch_accounting(
                    dispatches, outputs[1:], positions, digests, **policy
                )
            self.assertEqual(
                caught.exception.diagnostic, "v6_batch_accounting_unverified"
            )
        return context, bodies, bridges[0]

    def test_two_intact_hunks_fit_one_primary_batch_and_one_joint_assessment(self):
        old = [f"row_{idx:03d} = 0\n" for idx in range(68)]
        new = old.copy()
        for idx in (*range(22), *range(46, 68)):
            name = "late_marker" if idx == 67 else f"row_{idx:03d}"
            new[idx] = f"{name} = 'value_{idx:03d}_" + "a" * 730 + "'\n"
        context, bodies, joint = self._run_synthetic_geometry(
            "".join(old), "".join(new), late_line=68
        )
        [owner_batch] = [
            b for b in context.planned_batches if "src/reviewed.py" in b.paths
        ]
        self.assertEqual(owner_batch.primary_hunk_ids, owner_batch.parent_hunk_ids)
        self.assertEqual(len(owner_batch.primary_hunk_ids), 2)
        self.assertIn("+row_000", joint)
        self.assertEqual(sum("+late_marker" in prompt for prompt in bodies), 1)

    def test_cold_v6_keeps_receipts_and_absolute_deadline_between_batches(self):
        _, bodies, _ = self._run_synthetic_geometry(
            "old_value = 1\n",
            "late_marker = 2\n",
            late_line=1,
            interrupt_at=BatchOutputRecord,
        )
        self.assertEqual(len(bodies), 2)

    def test_unconfirmed_v6_dispatch_cannot_start_another_paid_batch(self):
        self._run_synthetic_geometry(
            "old_value = 1\n",
            "late_marker = 2\n",
            late_line=1,
            interrupt_at=BatchDispatchRecord,
        )

    def test_cold_v6_after_unconfirmed_transport_cannot_repeat_the_request(self):
        self._run_synthetic_geometry(
            "old_value = 1\n",
            "late_marker = 2\n",
            late_line=1,
            lose_first_response=True,
        )

    def test_expired_original_v6_deadline_cannot_restart_later_batch(self):
        self._run_synthetic_geometry(
            "old_value = 1\n",
            "late_marker = 2\n",
            late_line=1,
            interrupt_at=BatchOutputRecord,
            resume_blocker="deadline_exceeded",
        )

    def test_v6_holds_when_retained_output_has_no_verifiable_spend(self):
        self._run_synthetic_geometry(
            "old_value = 1\n",
            "late_marker = 2\n",
            late_line=1,
            interrupt_at=BatchOutputRecord,
            resume_blocker="v6_batch_accounting_unverified",
        )

    def test_432_added_lines_use_assigned_second_segment_for_joint_assessment(self):
        lines = [
            f"{'late_marker' if idx == 432 else f'row_{idx:03d}'} = 'val_{idx:03d}_"
            + "x" * 140
            + "'\n"
            for idx in range(1, 433)
        ]
        context, bodies, joint = self._run_synthetic_geometry(
            "# anchor\n", "# anchor\n" + "".join(lines), late_line=433
        )
        segments = [
            key
            for key in context.all_expected_hunk_ids
            if key.startswith("src/reviewed.py#")
        ]
        self.assertEqual([key.rsplit("#", 1)[1] for key in segments], ["s0", "s1"])
        self.assertIn("+late_marker", joint)
        self.assertNotIn("+row_001", joint)
        for line in lines:
            self.assertEqual(sum(("+" + line) in prompt for prompt in bodies), 1)

    def test_large_three_candidate_group_publishes_complete_review_without_approval(
        self,
    ):
        paths = [f"src/item_{i}.py" for i in range(3)]
        self.reassessment_base = {}
        self.reassessment_head = {}
        self.files = []
        findings = []
        for i, path in enumerate(paths):
            old = f"field = {i}\n"
            # Preserve 5,800 UTF-8 evidence bytes per path and some escaping,
            # but keep the full primary wire request below its separate ceiling.
            evidence = "é" * 512 + "x" * 4_776
            new = f"field = {i} + '{evidence}'\n"
            self.reassessment_base[path] = old
            self.reassessment_head[path] = new
            self.files.append(
                {
                    "filename": path,
                    "status": "modified",
                    "patch": f"@@ -1 +1 @@\n-{old}+{new}",
                }
            )
            findings.append(
                {
                    "path": path,
                    "line": 1,
                    "body": f"The expression in file {i} adds a string to an integer and raises TypeError.",
                    "severity": "high",
                    "blocking": True,
                }
            )
        self.assertGreater(
            sum(len(text.encode("utf-8")) for text in self.reassessment_head.values()),
            MAX_PACKET_BYTES,
        )
        (self.tmp / ".reviewsensei.yml").write_text(
            "schema: 1\n"
            "inference:\n  backend: cloud-ollama\n  model: fixture-review\n"
            "decision:\n  enabled: true\n  provider: cloud-ollama\n"
            "  model: clef\n  allow_remote: true\n  api_key_env: OLLAMA_API_KEY\n"
            "github:\n  writes: true\n  reviews: auto-approve\n"
            "advanced:\n  review_work:\n    mode: unified\n",
            encoding="utf-8",
        )

        def review_response(request, **kwargs):
            self.assertEqual(request.full_url, "https://ollama.com/api/generate")
            assert_transport_admission(request)
            prompt = json.loads(request.data)["prompt"]
            diff = prompt.split("<pull-request-diff>", 1)[1]
            self.assertTrue(
                all(f"diff --git a/{path} b/{path}" in diff for path in paths)
            )
            scoped = [item for item in findings if f"+++ b/{item['path']}\n" in prompt]
            return io.BytesIO(
                canonical(
                    {
                        "model": "fixture-review",
                        "done": True,
                        "done_reason": "stop",
                        "response": canonical(
                            {
                                "summary": "Synthetic typed expressions",
                                "comments": scoped,
                            }
                        ),
                    }
                ).encode()
            )

        # The harness supplies provider input from exact synthetic blob IDs and
        # an independent fake PR surface for reads/writes. Pass through Git data.
        git = v6_pilot_runner.UrllibGitHubTransport()
        old_read = self.pr.handle_wf

        def workflow_read(call):
            if "/compare/" in call["path"] or "/git/" in call["path"]:
                return git.request(**call)
            return old_read(call)

        self.pr.handle_wf = workflow_read
        dispatched = []

        def respond(req, *, timeout):
            self.assertEqual(req.full_url, "https://ollama.com/v1/systemone")
            assert_transport_admission(req)
            wire = json.loads(req.data)
            self.assertEqual(wire["model"], "clef")
            state = wire["state"]
            self.assertLessEqual(len(canonical(state).encode()), 65_536)
            self.assertEqual(state["head_sha"], HEAD_A)
            for packet in state["candidates"]:
                (evidence,) = packet["evidence"]
                exact = self.reassessment_head[packet["original"]["path"]].rstrip("\n")
                self.assertIn("+" + exact, evidence["text"])
                self.assertEqual(evidence["sha256"], digest(evidence["text"]))
            dispatched.append((state, len(req.data)))
            picks = {
                "kind": "behavioral_defect",
                "evidence": "supported",
                "next": "continue",
                "duplicate": "different_concern",
            }
            answers = {}
            for name, question in wire["questions"].items():
                chosen = picks[name.rsplit("_", 1)[1]]
                answers[name] = {
                    "type": "choice",
                    "choice": chosen,
                    "confidence": 1.0,
                    "probabilities": {
                        choice: float(choice == chosen)
                        for choice in question["criteria"]
                    },
                }
            return io.BytesIO(
                canonical(
                    {
                        "model": "clef",
                        "answers": answers,
                        "usage": {"input_tokens": 10, "output_tokens": 1},
                    }
                ).encode()
            )

        with (
            patch.dict(os.environ, {"OLLAMA_API_KEY": "fixture"}),
            patch(
                "review_sensei.providers.registry.OllamaProvider",
                partial(OllamaProvider, opener=review_response),
            ),
            patch(
                "review_sensei.providers.decision.build_opener",
                return_value=SimpleNamespace(open=respond),
            ),
            patch(
                "socket.socket.connect",
                side_effect=AssertionError("unexpected network"),
            ),
        ):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(rc, 0, outcome)
        self.assertEqual(outcome["status"], "completed")
        [plan] = [
            record
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, BatchPlanRecord)
        ]
        self.assertEqual(len(plan.batches), 1)
        self.assertEqual(len(dispatched), 1)
        paths_by_packet = [
            [c["original"]["path"] for c in state["candidates"]]
            for state, _ in dispatched
        ]
        self.assertEqual(paths_by_packet, [paths])
        [result] = [
            rec
            for comment in self.pr.comments
            for rec in extract_v6_record_markers(comment["body"])
            if isinstance(rec, UnresolvedResultRecord) and rec.pr_head_sha == HEAD_A
        ]
        envelope = result.findings_payload[0]
        decision = envelope["decision_pass"]
        self.assertEqual(decision["status"], "complete")
        self.assertEqual(decision["calls"], 1)
        self.assertEqual(decision["input_bytes"], sum(size for _, size in dispatched))
        self.assertEqual(decision["unprocessed_reasons"], {})
        self.assertTrue(
            all(restore_v6_finding(c).blocks_approval for c in envelope["findings"])
        )
        self.assertEqual(outcome["check_conclusion"], "failure")
        self.assertNotIn("approval_review_id", outcome)

    def test_multi_file_candidates_batch_up_to_question_and_route_limits(self):
        from review_sensei.decision_configuration import DecisionConfiguration
        from review_sensei.models import ReviewComment, ReviewRequest, ReviewResult
        from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
        from review_sensei.review_decision import (
            build_decision_context,
            measure_decision_request,
            run_decisions,
        )
        from review_sensei.review_decision_contract import (
            MAX_PACKET_BYTES,
            MAX_QUESTIONS,
            ReviewDecisionAnswer,
            ReviewDecisionResponse,
        )

        # 7 distinct files (~6 KB each -> ~42 KB total, above 16 KB MAX_PACKET_BYTES)
        paths = [f"src/part_{i}.py" for i in range(7)]
        diff_parts = []
        comments = []
        for i, path in enumerate(paths):
            old = f"value_{i} = 0\n"
            new = f"value_{i} = '{'y' * 5_500}'\n"
            diff_parts.append(
                f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
                f"@@ -1 +1 @@\n-{old}+{new}"
            )
            comments.append(
                ReviewComment(
                    path=path,
                    line=1,
                    side="RIGHT",
                    body=f"Check value_{i}.",
                    blocking=True,
                )
            )
        diff = "".join(diff_parts)
        self.assertGreater(len(diff.encode("utf-8")), 2 * MAX_PACKET_BYTES)

        class _RecordingBatchProvider:
            name = "cloud-ollama"
            model = "clef"

            def __init__(self) -> None:
                self.batches: list[list[str]] = []

            def evaluate(self, request, execution):
                state = json.loads(request.state)
                self.batches.append(
                    [c["original"]["path"] for c in state["candidates"]]
                )
                execution.execute(request.state, lambda _t, _m: '{"ok": true}')
                picks = {
                    "kind": "behavioral_defect",
                    "evidence": "supported",
                    "next": "continue",
                    "duplicate": "different_concern",
                }
                answers = tuple(
                    ReviewDecisionAnswer(q.name, picks[q.name.rsplit("_", 1)[1]])
                    for q in request.questions
                )
                return ReviewDecisionResponse(
                    request_sha256=request.digest(),
                    answers=answers,
                    provider=self.name,
                    requested_model=self.model,
                    actual_model=self.model,
                )

        req = ReviewRequest(
            diff=diff,
            repository="o/r",
            pull_request_number=1,
            base_sha="a" * 40,
            head_sha=HEAD_A,
            model="fixture-review",
        )
        res = ReviewResult(
            "Summary", tuple(comments), "cloud-ollama", review_status="complete"
        )
        provider_big = _RecordingBatchProvider()
        out_big = run_decisions(
            req,
            res,
            provider=provider_big,
            review_provider=SimpleNamespace(
                name="cloud-ollama", model="fixture-review"
            ),
            settings=DecisionConfiguration(
                enabled=True,
                provider="cloud-ollama",
                model="clef",
                allow_remote=True,
                api_key_env="OLLAMA_API_KEY",
                max_calls=8,
                max_input_bytes=262_144,
            ),
            tracker=ResourceBudgetTracker(
                ResourceBudget.create(max_provider_calls=16, max_prompt_bytes=262_144)
            ),
        )
        # MAX_QUESTIONS = 16 -> 4 questions per candidate -> max 4 candidates per request -> [4, 3].
        self.assertEqual(MAX_QUESTIONS, 16)
        self.assertEqual(provider_big.batches, [paths[:4], paths[4:]])
        self.assertEqual(out_big.decision_pass["calls"], 2)
        self.assertEqual(out_big.decision_pass["status"], "complete")
        self.assertEqual(out_big.decision_pass["unprocessed_reasons"], {})

        # A 16_384-byte per-request window still splits all 7 candidates without drops.
        provider_small = _RecordingBatchProvider()
        window_tracker = ResourceBudgetTracker(
            ResourceBudget.create(max_provider_calls=16, max_prompt_bytes=262_144)
        )
        window_tracker.request_window_bytes = MAX_PACKET_BYTES
        out_small = run_decisions(
            req,
            res,
            provider=provider_small,
            review_provider=SimpleNamespace(
                name="cloud-ollama", model="fixture-review"
            ),
            settings=DecisionConfiguration(
                enabled=True,
                provider="cloud-ollama",
                model="clef",
                allow_remote=True,
                api_key_env="OLLAMA_API_KEY",
                max_calls=8,
                max_input_bytes=262_144,
            ),
            tracker=window_tracker,
        )
        self.assertEqual(
            provider_small.batches,
            [[p, q] for p, q in zip(paths[::2], paths[1::2])] + [[paths[-1]]],
        )
        self.assertEqual(out_small.decision_pass["calls"], 4)
        self.assertEqual(out_small.decision_pass["status"], "complete")
        self.assertEqual(out_small.decision_pass["unprocessed_reasons"], {})
        ctx = build_decision_context(
            repository="o/r",
            base_sha="a" * 40,
            head_sha=HEAD_A,
            diff_sha256=digest(diff),
            comments=comments,
        )
        self.assertGreater(
            measure_decision_request(
                [
                    {
                        "candidate_id": f"c{i:04d}",
                        "fingerprint": "a" * 64,
                        "original": c.to_dict(),
                        "evidence": [
                            {
                                "kind": "reviewed_diff_hunk",
                                "sha256": digest(f"+{i}"),
                                "text": f"+{i}",
                            }
                        ],
                        "missing": [],
                        "matches": [],
                        "prior_matches": [],
                        "prior_matches_total": 0,
                        "prior_state": "not_supplied",
                    }
                    for i, c in enumerate(comments[:4])
                ],
                ctx,
                provider_big,
            ).state_bytes,
            0,
        )
