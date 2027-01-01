"""Qualification suite for v6 targeted and fair human-assessment continuation (#242)."""

from __future__ import annotations

import json
import os
from typing import Any
from unittest.mock import patch

from review_sensei_github.v6_maintainer_commands import load_v6_maintainer_state
from review_sensei_github.v6_recovery_ledger import (
    CompletionReceiptRecord,
    MaintainerStateRecord,
    ReassessmentPartRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
    record_to_dict,
)

from review_sensei.bounded_evidence import evidence_manifest, partition_evidence
from review_sensei.models import ProviderRequest, ProviderResponse, ReviewComment
from tests.github.test_v6_one_writer_runner import HEAD_B
from tests.github.test_v6_wave2b_integration import (
    APP_ID,
    BASE_SHA,
    HEAD_A,
    PR_NUMBER,
    REPO_ID,
    _Wave2BHarness,
)

_EVIDENCE_A = "+    if len(data) > MAX_SIZE: raise ValueError('too big')"
_EVIDENCE_B = "+    if not token: raise ValueError('missing token')"
_EXPLANATION_A = (
    "Added an explicit MAX_SIZE comparison to reject oversized data inputs."
)
_EXPLANATION_B = (
    "Added an explicit missing token guard inside validate before processing."
)


class _ReassessmentQualificationHarness(_Wave2BHarness):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(
            patch("socket.socket.connect", side_effect=AssertionError("offline"))
        )

    def _http_get(
        self,
        method: str,
        path: str,
        *,
        token: str,
        body: dict[str, object] | None = None,
        timeout_seconds: float | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.assertIsNone(body)
        return super()._http_get(method, path, token=token)

    def _store_review(self, rec: UnresolvedResultRecord) -> None:
        policy, config = self._trusted_digests()
        binding = {
            "repository": self.slug,
            "repository_id": REPO_ID,
            "pull_request": PR_NUMBER,
            "head_sha": HEAD_A,
            "base_sha": BASE_SHA,
            "generation": 0,
            "policy_digest": policy,
            "configuration_digest": config,
            "producer": f"github-bot:{APP_ID}",
            "purpose": "evidence",
            "schema_version": "1.0",
        }
        envelope = {"findings_payload": record_to_dict(rec)["findings_payload"]}
        parts = partition_evidence(envelope, binding=binding, item_count=1)
        ids, comments = [], []
        for i, raw in enumerate(parts):
            row = ResultPartRecord(
                f"result-part:{rec.operation_id}:{i}",
                rec.operation_id,
                HEAD_A,
                rec.payload_sha256,
                i,
                len(parts),
                canonical_sha256(raw),
                raw,
            )
            ids.append(row.record_id)
            comments.append(
                self.pr.add_comment(format_v6_record_marker(row), is_app=True)["id"]
            )
        manifest = evidence_manifest(
            envelope,
            binding=binding,
            item_count=1,
            parts=parts,
            storage_ids=tuple(f"part_{i:03d}_fixture" for i in range(len(parts))),
        )
        self.pr.add_comment(
            format_v6_record_marker(
                ResultManifestRecord(
                    record_id="manifest:" + rec.operation_id,
                    operation_id=rec.operation_id,
                    pr_head_sha=HEAD_A,
                    payload_sha256=rec.payload_sha256,
                    required_evidence_digests=rec.required_evidence_digests,
                    part_record_ids=tuple(ids),
                    part_comment_ids=tuple(comments),
                    manifest=manifest,
                )
            ),
            is_app=True,
        )

    def _reassessment_entries(self, *, kind: str | None = None) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        for comment in self.pr.comments:
            for row in extract_v6_record_markers(comment["body"], strict=False):
                if (
                    not isinstance(row, UnresolvedResultRecord)
                    or not row.findings_payload
                ):
                    continue
                payload = record_to_dict(row)["findings_payload"][0]
                block = payload.get("reassessment")
                if not isinstance(block, dict):
                    continue
                if kind == "fair" and "progress" not in block:
                    continue
                if kind == "targeted" and "target" not in block:
                    continue
                entries.append(payload)
        return entries

    def _assessed_fps(self) -> frozenset[str]:
        return load_v6_maintainer_state(
            self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
        ).reassessed_fingerprints_for_head(HEAD_A)

    def _invoke_in_runner(
        self,
        *,
        run_id: int,
        comment: dict[str, Any],
        event: str = "issue_comment",
        workspace_name: str | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        runner_dir = self.tmp
        if workspace_name is not None:
            runner_dir = self.tmp / workspace_name
            runner_dir.mkdir(exist_ok=True)
            (runner_dir / ".reviewsensei.yml").write_bytes(
                (self.tmp / ".reviewsensei.yml").read_bytes()
            )
        env = {"GITHUB_RUN_ID": str(run_id), **(extra_env or {})}
        with (
            patch.object(self, "tmp", runner_dir),
            patch.object(self, "source_comment", comment),
            patch.object(self.pr, "run_id", run_id),
            patch.dict(os.environ, env),
        ):
            return self._invoke_cli(event)

    @staticmethod
    def _build_assessments(
        items: list[dict[str, Any]],
        *,
        clear_fps: set[str],
        reply_text: str,
    ) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for item in items:
            fp = item["fingerprint"]
            if fp not in clear_fps:
                rows.append(
                    {
                        "fingerprint": fp,
                        "disposition": "unresolved",
                        "rationale": "Remaining finding lacks specific evidence in this reply.",
                        "reply_excerpt": "",
                        "diff_excerpt": "",
                    }
                )
                continue
            is_b = item["path"] == "src/b.py"
            excerpt = _EXPLANATION_B if is_b else _EXPLANATION_A
            if excerpt not in reply_text:
                excerpt = reply_text.strip()
            rows.append(
                {
                    "fingerprint": fp,
                    "disposition": "addressed",
                    "rationale": (
                        "The validate token check enforces non-empty token input."
                        if is_b
                        else "The MAX_SIZE comparison enforces input length limits."
                    ),
                    "reply_excerpt": excerpt,
                    "diff_excerpt": _EVIDENCE_B if is_b else _EVIDENCE_A,
                }
            )
        return rows


class V6ReassessmentContinuationQualificationTests(_ReassessmentQualificationHarness):
    def test_competing_disjoint_targeted_and_fair_replies_preserve_all_resolutions(
        self,
    ) -> None:
        comments = tuple(
            ReviewComment(
                "src/a.py" if i < 20 else "src/b.py",
                i + 1,
                f"Verify boundary condition {i}.",
                needs_human=True,
            )
            for i in range(25)
        )
        ids = self._seed_review_envelope_and_thread(
            comments=comments, write_result=self._store_review
        )
        clear_on_call: set[str] = set(ids[:5])

        def provider(req: ProviderRequest) -> ProviderResponse:
            ref = json.loads(req.prompt.splitlines()[-1])
            items = ref["pending_findings"]
            rows = self._build_assessments(
                items, clear_fps=clear_on_call, reply_text=ref["human_reply"]
            )
            return ProviderResponse(
                provider="fixture",
                text=json.dumps(
                    {"reply_body": "Assessed supplied findings.", "assessments": rows}
                ),
            )

        self.provider.complete.side_effect = provider

        # 1. Untargeted fair Turn 1 visits 0..19, clearing 0..4.
        fair_1 = {
            **self.source_comment,
            "id": 91001,
            "body": f"@reviewsensei {_EXPLANATION_A}",
        }
        rc, out1 = self._invoke_in_runner(run_id=5010, comment=fair_1)
        self.assertEqual((rc, out1["status"]), (0, "completed"), out1)
        self.assertEqual(len(out1["resolved_thread_ids"]), 5)
        self.assertEqual(out1["check_conclusion"], "action_required")
        self.assertIsNone(out1.get("approval_review_id"))
        self.assertEqual(self._assessed_fps(), set(ids[:5]))

        # 2. Targeted reply clears finding #23 without shifting fair cursor.
        clear_on_call = {ids[23]}
        target_23 = {
            **self.source_comment,
            "id": 91002,
            "body": f"@reviewsensei reassess finding RS-{ids[23][:6]} commit {HEAD_A}\n{_EXPLANATION_B}",
        }
        rc, out2 = self._invoke_in_runner(
            run_id=5011, comment=target_23, workspace_name="runner-2"
        )
        self.assertEqual((rc, out2["status"]), (0, "completed"), out2)
        self.assertEqual(self._assessed_fps(), set(ids[:5]) | {ids[23]})
        t23 = self._reassessment_entries(kind="targeted")[-1]["reassessment"]
        self.assertEqual(t23["cleared_fingerprints"], [ids[23]])
        self.assertNotIn(ids[23], t23["remaining_pending_fingerprints"])

        # 3. Another disjoint targeted reply clears finding #24; both remain saved.
        clear_on_call = {ids[24]}
        target_24 = {
            **self.source_comment,
            "id": 91003,
            "body": f"@reviewsensei reassess finding {ids[24]} commit {HEAD_A}\n{_EXPLANATION_B}",
        }
        rc, out3 = self._invoke_in_runner(
            run_id=5012, comment=target_24, workspace_name="runner-3"
        )
        self.assertEqual((rc, out3["status"]), (0, "completed"), out3)
        self.assertEqual(self._assessed_fps(), set(ids[:5]) | {ids[23], ids[24]})

        # 4. Fair Turn 2 resumes after ids[19] and skips already-cleared 23 & 24.
        clear_on_call = {ids[20], ids[21], ids[22]}
        fair_2 = {
            **self.source_comment,
            "id": 91004,
            "body": f"@reviewsensei {_EXPLANATION_B}",
        }
        rc, out4 = self._invoke_in_runner(
            run_id=5013, comment=fair_2, workspace_name="runner-4"
        )
        self.assertEqual((rc, out4["status"]), (0, "completed"), out4)
        turn2 = self._reassessment_entries(kind="fair")[-1]["reassessment"]
        self.assertEqual(turn2["progress"]["visited"], ids[20:23])
        self.assertEqual(self._assessed_fps(), set(ids[:5]) | set(ids[20:25]))
        self.assertEqual(out4["check_conclusion"], "action_required")
        self.assertIsNone(out4.get("approval_review_id"))

    def test_contending_writers_during_targeted_and_fair_writes_preserve_resolutions(
        self,
    ) -> None:
        a, b, c = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    "src/a.py", 2, "Verify MAX_SIZE check.", needs_human=True
                ),
                ReviewComment("src/b.py", 2, "Verify missing token.", needs_human=True),
                ReviewComment(
                    "src/a.py", 3, "Verify trailing length.", needs_human=True
                ),
            )
        )
        active_clear: set[str] = {a}

        def provider(req: ProviderRequest) -> ProviderResponse:
            ref = json.loads(req.prompt.splitlines()[-1])
            rows = self._build_assessments(
                ref["pending_findings"],
                clear_fps=active_clear,
                reply_text=ref["human_reply"],
            )
            return ProviderResponse(
                provider="fixture",
                text=json.dumps({"reply_body": "Assessed.", "assessments": rows}),
            )

        self.provider.complete.side_effect = provider
        cmd_a = {
            **self.source_comment,
            "id": 92001,
            "body": f"@reviewsensei reassess finding {a} commit {HEAD_A}\n{_EXPLANATION_A}",
        }
        contender_b = {
            **self.source_comment,
            "id": 92002,
            "body": f"@reviewsensei reassess finding {b} commit {HEAD_A}\n{_EXPLANATION_B}",
        }

        actual_app = self.pr.handle_app
        contended_epochs: list[int] = []

        def contend_on_state_write(call: dict[str, Any]) -> Any:
            body = (call.get("body") or {}).get("body", "")
            is_state = call["method"] == "POST" and any(
                isinstance(r, MaintainerStateRecord)
                for r in extract_v6_record_markers(body, strict=False)
            )
            if not is_state or contended_epochs:
                return actual_app(call)
            response = actual_app(call)
            self.assertEqual(self._assessed_fps(), {a})
            with (
                patch.object(self.store, "predecessor_terminal", False),
                patch.object(
                    self.pr,
                    "handle_app",
                    side_effect=AssertionError("contender touched App transport"),
                ) as app_mock,
            ):
                rc_held, held = self._invoke_in_runner(
                    run_id=5021,
                    comment=contender_b,
                    event="pull_request_review_comment",
                    workspace_name="contender-ws",
                )
                app_mock.assert_not_called()
            self.assertNotEqual(rc_held, 0, held)
            self.assertEqual(
                (held["status"], held["diagnostic"]),
                ("hold", "v6_lease_predecessor_not_terminal"),
            )
            self.assertEqual(held["model_calls_started"], 0)
            contended_epochs.append(held["lease_epoch"])
            return response

        with patch.object(self.pr, "handle_app", side_effect=contend_on_state_write):
            rc1, out1 = self._invoke_in_runner(run_id=5020, comment=cmd_a)
        self.assertEqual((rc1, out1["status"]), (0, "completed"), out1)
        self.assertEqual(contended_epochs, [out1["lease_epoch"]])
        self.assertEqual(self._assessed_fps(), {a})

        # Contender runs after release and keeps `a` while clearing `b`.
        active_clear = {b}
        rc2, out2 = self._invoke_in_runner(
            run_id=5022,
            comment=contender_b,
            event="pull_request_review_comment",
            workspace_name="contender-ws",
        )
        self.assertEqual((rc2, out2["status"]), (0, "completed"), out2)
        self.assertEqual(self._assessed_fps(), {a, b})
        self.assertEqual(out2["check_conclusion"], "action_required")
        self.assertIsNone(out2.get("approval_review_id"))

        # Untargeted fair reply clears final finding `c` and finalizes approval.
        active_clear = {c}
        fair_c = {
            **self.source_comment,
            "id": 92003,
            "body": f"@reviewsensei {_EXPLANATION_A}",
        }
        rc3, out3 = self._invoke_in_runner(
            run_id=5023, comment=fair_c, workspace_name="final-ws"
        )
        self.assertEqual((rc3, out3["status"]), (0, "completed"), out3)
        self.assertEqual(self._assessed_fps(), {a, b, c})
        self.assertTrue(all(t["isResolved"] for t in self.pr.review_threads))
        self.assertEqual(out3["check_conclusion"], "success")
        self.assertIsInstance(out3.get("approval_review_id"), int)

    def test_interleaved_crash_between_receipt_and_state_preserves_disjoint_resolutions(
        self,
    ) -> None:
        # Subtest 1: targeted op1 crashes after CompletionReceiptRecord before
        # MaintainerStateRecord, targeted op2 runs in between, op1 retries without
        # duplicate spend and preserves both resolutions.
        with self.subTest(mode="targeted"):
            a, b, c = self._seed_review_envelope_and_thread(
                comments=(
                    ReviewComment(
                        "src/a.py", 2, "Verify MAX_SIZE check.", needs_human=True
                    ),
                    ReviewComment(
                        "src/b.py", 2, "Verify missing token.", needs_human=True
                    ),
                    ReviewComment(
                        "src/a.py", 3, "Verify trailing check.", needs_human=True
                    ),
                )
            )
            active_clear = {a}

            def provider(req: ProviderRequest) -> ProviderResponse:
                ref = json.loads(req.prompt.splitlines()[-1])
                rows = self._build_assessments(
                    ref["pending_findings"],
                    clear_fps=active_clear,
                    reply_text=ref["human_reply"],
                )
                return ProviderResponse(
                    provider="fixture",
                    text=json.dumps({"reply_body": "Assessed.", "assessments": rows}),
                )

            self.provider.complete.side_effect = provider
            op1_comment = {
                **self.source_comment,
                "id": 93001,
                "body": f"@reviewsensei reassess finding {a} commit {HEAD_A}\n{_EXPLANATION_A}",
            }
            op2_comment = {
                **self.source_comment,
                "id": 93002,
                "body": f"@reviewsensei reassess finding {b} commit {HEAD_A}\n{_EXPLANATION_B}",
            }
            op3_comment = {
                **self.source_comment,
                "id": 93003,
                "body": f"@reviewsensei reassess finding {c} commit {HEAD_A}\n{_EXPLANATION_A}",
            }

            class CrashBeforeMaintainerState(BaseException):
                pass

            actual_app = self.pr.handle_app

            def crash_before_state(call: dict[str, Any]) -> Any:
                body = (call.get("body") or {}).get("body", "")
                if call["method"] == "POST" and any(
                    isinstance(r, MaintainerStateRecord)
                    for r in extract_v6_record_markers(body, strict=False)
                ):
                    raise CrashBeforeMaintainerState()
                return actual_app(call)

            with (
                patch.object(self.pr, "handle_app", side_effect=crash_before_state),
                self.assertRaises(CrashBeforeMaintainerState),
            ):
                self._invoke_in_runner(run_id=5030, comment=op1_comment)

            # op1 delivered its CompletionReceiptRecord, no MaintainerStateRecord yet.
            self.assertEqual(self.provider.complete.call_count, 1)
            self.assertEqual(self._assessed_fps(), set())
            self.assertTrue(
                any(
                    isinstance(r, CompletionReceiptRecord)
                    and r.operation_id.endswith(":issue_reply:93001")
                    for cm in self.pr.comments
                    for r in extract_v6_record_markers(cm["body"], strict=False)
                )
            )
            # Simulate expired/released predecessor lease so op2 can run cleanly.
            self.store.state = "IDLE"
            self.store.active_token = None

            active_clear = {b}
            rc2, out2 = self._invoke_in_runner(
                run_id=5031, comment=op2_comment, workspace_name="t-op2"
            )
            self.assertEqual((rc2, out2["status"]), (0, "completed"), out2)
            self.assertEqual(self.provider.complete.call_count, 2)
            self.assertEqual(self._assessed_fps(), {b})

            # Retry op1: zero model calls, merges {a, b} without losing either.
            rc1_retry, out1_retry = self._invoke_in_runner(
                run_id=5032, comment=op1_comment, workspace_name="t-op1-retry"
            )
            self.assertEqual(
                (rc1_retry, out1_retry["status"]), (0, "completed"), out1_retry
            )
            self.assertEqual(out1_retry["model_calls_started"], 0)
            self.assertEqual(out1_retry["operation_model_calls_total"], 1)
            self.assertEqual(self.provider.complete.call_count, 2)
            self.assertEqual(self._assessed_fps(), {a, b})

            # op3 clears c and reaches approval.
            active_clear = {c}
            rc3, out3 = self._invoke_in_runner(
                run_id=5033, comment=op3_comment, workspace_name="t-op3"
            )
            self.assertEqual((rc3, out3["status"]), (0, "completed"), out3)
            self.assertEqual(self._assessed_fps(), {a, b, c})
            self.assertEqual(out3["check_conclusion"], "success")
            self.assertIsInstance(out3.get("approval_review_id"), int)

        # Subtest 2: fair turn 1 crashes after CompletionReceiptRecord before
        # MaintainerStateRecord, fair turn 2 runs in between, turn 1 retries and
        # merges, and fair turn 3 continues cleanly without queue verification failure.
        with self.subTest(mode="fair"):
            self.setUp()
            comments = tuple(
                ReviewComment(
                    "src/a.py" if i < 20 else "src/b.py",
                    None,
                    f"Verify fair boundary {i}.",
                    side="FILE",
                    needs_human=True,
                )
                for i in range(25)
            )
            ids = self._seed_review_envelope_and_thread(
                comments=comments, write_result=self._store_review
            )
            active_clear = {ids[0], ids[20]}

            def fair_provider(req: ProviderRequest) -> ProviderResponse:
                ref = json.loads(req.prompt.splitlines()[-1])
                rows = self._build_assessments(
                    ref["pending_findings"],
                    clear_fps=active_clear,
                    reply_text=ref["human_reply"],
                )
                return ProviderResponse(
                    provider="fixture",
                    text=json.dumps({"reply_body": "Assessed.", "assessments": rows}),
                )

            self.provider.complete.side_effect = fair_provider
            f1 = {
                **self.source_comment,
                "id": 94001,
                "body": f"@reviewsensei {_EXPLANATION_A}",
            }
            f2 = {
                **self.source_comment,
                "id": 94002,
                "body": f"@reviewsensei {_EXPLANATION_B}",
            }
            f3 = {
                **self.source_comment,
                "id": 94003,
                "body": f"@reviewsensei {_EXPLANATION_A}",
            }

            class CrashFairState(BaseException):
                pass

            actual_app = self.pr.handle_app

            def crash_state(call: dict[str, Any]) -> Any:
                body = (call.get("body") or {}).get("body", "")
                if call["method"] == "POST" and any(
                    isinstance(r, MaintainerStateRecord)
                    for r in extract_v6_record_markers(body, strict=False)
                ):
                    raise CrashFairState()
                return actual_app(call)

            with (
                patch.object(self.pr, "handle_app", side_effect=crash_state),
                self.assertRaises(CrashFairState),
            ):
                self._invoke_in_runner(run_id=5040, comment=f1)

            self.assertEqual(self.provider.complete.call_count, 1)
            self.assertEqual(self._assessed_fps(), set())
            self.store.state = "IDLE"
            self.store.active_token = None

            rc2, out2 = self._invoke_in_runner(
                run_id=5041, comment=f2, workspace_name="f-op2"
            )
            self.assertEqual((rc2, out2["status"]), (0, "completed"), out2)
            self.assertEqual(self.provider.complete.call_count, 2)
            self.assertEqual(self._assessed_fps(), {ids[20]})

            rc1_retry, out1_retry = self._invoke_in_runner(
                run_id=5042, comment=f1, workspace_name="f-op1-retry"
            )
            self.assertEqual(
                (rc1_retry, out1_retry["status"]), (0, "completed"), out1_retry
            )
            self.assertEqual(out1_retry["model_calls_started"], 0)
            self.assertEqual(out1_retry["operation_model_calls_total"], 1)
            self.assertEqual(self.provider.complete.call_count, 2)
            self.assertEqual(self._assessed_fps(), {ids[0], ids[20]})

            # Turn 3 wraps around and skips BOTH ids[0] and ids[20].
            rc3, out3 = self._invoke_in_runner(
                run_id=5043, comment=f3, workspace_name="f-op3"
            )
            self.assertEqual((rc3, out3["status"]), (0, "completed"), out3)
            self.assertEqual(self.provider.complete.call_count, 3)
            turn3 = self._reassessment_entries(kind="fair")[-1]["reassessment"]
            self.assertEqual(turn3["progress"]["visited"], ids[1:20] + ids[21:22])
            self.assertNotIn(ids[0], turn3["progress"]["visited"])
            self.assertNotIn(ids[20], turn3["progress"]["visited"])

    def test_targeted_multipart_and_fair_interrupted_retries_avoid_duplicate_spend(
        self,
    ) -> None:
        # Subtest 1: Targeted multi-part PartJournal resumes after confirmed part 0
        # without repeating part 0, and holds on in-flight claimed dispatch.
        with self.subTest(mode="targeted_parts"):
            self.reassessment_base = {
                "src/a.py": ("old " + "δ" * 92 + "\n") * 400 + "return data\n",
                "src/b.py": ("old " + "δ" * 92 + "\n") * 400 + "return token\n",
            }
            self.reassessment_head = {
                "src/a.py": ("new " + "ϐ" * 91 + "\n") * 400 + _EVIDENCE_A[1:] + "\n",
                "src/b.py": ("new " + "ϐ" * 91 + "\n") * 400 + _EVIDENCE_B[1:] + "\n",
            }
            self.files = [
                {"filename": p, "status": "modified", "patch": "+untrusted"}
                for p in ("src/a.py", "src/b.py")
            ]
            (fp, _extra) = self._seed_review_envelope_and_thread(
                comments=(
                    ReviewComment(
                        "src/a.py", 2, "Verify cross-file check.", needs_human=True
                    ),
                    ReviewComment(
                        "src/b.py", 2, "Verify secondary check.", needs_human=True
                    ),
                )
            )
            reply = f"{_EXPLANATION_A} {_EXPLANATION_B}"
            cmd = {
                **self.source_comment,
                "id": 95001,
                "body": f'@sensei reassess finding {fp} commit {HEAD_A}\n{reply}\nEvidence paths: ["src/b.py"]',
            }
            seen_pieces: list[str] = []

            def part_provider(req: ProviderRequest) -> ProviderResponse:
                ref = json.loads(req.prompt.split("\n", 1)[1])
                if "piece_sha256" in ref:
                    seen_pieces.append(ref["piece_sha256"])
                    return ProviderResponse(
                        provider="fixture",
                        text=json.dumps(
                            {
                                "piece_sha256": ref["piece_sha256"],
                                "coverage": "checked",
                                "read_excerpt": ref["exact_patch_part"][:80],
                                "observation": "needs_joint",
                            }
                        ),
                    )
                seen_pieces.append("joint")
                return ProviderResponse(
                    provider="fixture",
                    text=json.dumps(
                        {
                            "group_sha256": ref["group_sha256"],
                            "reply_body": "Verified both files.",
                            "assessments": [
                                {
                                    "fingerprint": fp,
                                    "disposition": "addressed",
                                    "rationale": reply,
                                    "reply_excerpt": reply,
                                    "diff_excerpt": _EVIDENCE_A,
                                    "path_witnesses": {
                                        "src/a.py": _EVIDENCE_A,
                                        "src/b.py": _EVIDENCE_B,
                                    },
                                }
                            ],
                        }
                    ),
                )

            self.provider.complete.side_effect = part_provider
            actual_app = self.pr.handle_app

            class InterruptAfterPart0Confirm(BaseException):
                pass

            def stop_after_cursor_confirm(call: dict[str, Any]) -> Any:
                resp = actual_app(call)
                body = (call.get("body") or {}).get("body", "")
                if call["method"] == "PATCH" and any(
                    isinstance(r, ReassessmentPartRecord)
                    and r.record_id.endswith(":cursor")
                    and len(r.part_payload.get("confirmed", [])) == 1
                    and r.part_payload.get("pending") is None
                    for r in extract_v6_record_markers(body, strict=False)
                ):
                    raise InterruptAfterPart0Confirm()
                return resp

            with (
                patch.object(
                    self.pr, "handle_app", side_effect=stop_after_cursor_confirm
                ),
                self.assertRaises(InterruptAfterPart0Confirm),
            ):
                self._invoke_in_runner(run_id=5050, comment=cmd)
            self.assertEqual(len(seen_pieces), 1)
            part0_id = seen_pieces[0]

            # Resume in new runner: part 0 is NOT re-run, remaining parts + joint complete.
            self.store.state = "IDLE"
            self.store.active_token = None
            rc, resumed = self._invoke_in_runner(
                run_id=5051, comment=cmd, workspace_name="parts-resume"
            )
            self.assertEqual((rc, resumed["status"]), (0, "completed"), resumed)
            self.assertEqual(seen_pieces.count(part0_id), 1)
            self.assertEqual(seen_pieces[-1], "joint")
            self.assertEqual(resumed["model_calls_started"], len(seen_pieces) - 1)
            self.assertEqual(resumed["operation_model_calls_total"], len(seen_pieces))
            self.assertEqual(self._assessed_fps(), {fp})

            # Cold replay incurs 0 model calls and reports identical total.
            rc_rep, replay = self._invoke_in_runner(
                run_id=5052, comment=cmd, workspace_name="parts-replay"
            )
            self.assertEqual((rc_rep, replay["status"]), (0, "completed"), replay)
            self.assertEqual(replay["model_calls_started"], 0)
            self.assertEqual(replay["operation_model_calls_total"], len(seen_pieces))
            self.assertTrue(replay["reconciled_from_existing_effect"])

        # Subtest 2: In-flight part claim holds with v6_reassessment_part_dispatch_unconfirmed
        # without duplicate spend.
        with self.subTest(mode="targeted_part_inflight_claim"):
            self.setUp()
            self.reassessment_base = {
                "src/a.py": ("old " + "δ" * 92 + "\n") * 400 + "return data\n",
                "src/b.py": ("old " + "δ" * 92 + "\n") * 400 + "return token\n",
            }
            self.reassessment_head = {
                "src/a.py": ("new " + "ϐ" * 91 + "\n") * 400 + _EVIDENCE_A[1:] + "\n",
                "src/b.py": ("new " + "ϐ" * 91 + "\n") * 400 + _EVIDENCE_B[1:] + "\n",
            }
            self.files = [
                {"filename": p, "status": "modified", "patch": "+untrusted"}
                for p in ("src/a.py", "src/b.py")
            ]
            (fp, _extra) = self._seed_review_envelope_and_thread(
                comments=(
                    ReviewComment(
                        "src/a.py", 2, "Verify cross-file check.", needs_human=True
                    ),
                    ReviewComment(
                        "src/b.py", 2, "Verify secondary check.", needs_human=True
                    ),
                )
            )
            reply = f"{_EXPLANATION_A} {_EXPLANATION_B}"
            cmd = {
                **self.source_comment,
                "id": 95002,
                "body": f'@sensei reassess finding {fp} commit {HEAD_A}\n{reply}\nEvidence paths: ["src/b.py"]',
            }

            class CrashInFlightClaim(BaseException):
                pass

            def crash_after_claim(req: ProviderRequest) -> ProviderResponse:
                raise CrashInFlightClaim()

            self.provider.complete.side_effect = crash_after_claim
            with self.assertRaises(CrashInFlightClaim):
                self._invoke_in_runner(run_id=5053, comment=cmd)
            self.assertEqual(self.provider.complete.call_count, 1)

            self.store.state = "IDLE"
            self.store.active_token = None
            self.provider.complete.side_effect = AssertionError(
                "must not retry in-flight claimed part"
            )
            rc_hold, held = self._invoke_in_runner(
                run_id=5054, comment=cmd, workspace_name="parts-claim-hold"
            )
            self.assertNotEqual(rc_hold, 0, held)
            self.assertEqual(held["status"], "hold")
            self.assertEqual(
                held["diagnostic"], "v6_reassessment_part_dispatch_unconfirmed"
            )
            self.assertEqual(held["model_calls_started"], 0)
            self.assertEqual(self._assessed_fps(), set())

        # Subtest 3: Fair turn interrupted after UnresolvedResultRecord replays cleanly
        # with zero duplicate spend; and a distinct turn cannot jump over a missing
        # delivery receipt.
        with self.subTest(mode="fair_delivery_recovery"):
            self.setUp()
            comments = tuple(
                ReviewComment(
                    "src/a.py",
                    None,
                    f"Verify fair retry item {i}.",
                    side="FILE",
                    needs_human=True,
                )
                for i in range(25)
            )
            ids = self._seed_review_envelope_and_thread(
                comments=comments, write_result=self._store_review
            )

            def fair_provider(req: ProviderRequest) -> ProviderResponse:
                ref = json.loads(req.prompt.splitlines()[-1])
                items = ref["pending_findings"]
                rows = self._build_assessments(
                    items, clear_fps={ids[0]}, reply_text=ref["human_reply"]
                )
                return ProviderResponse(
                    provider="fixture",
                    text=json.dumps({"reply_body": "Reviewed.", "assessments": rows}),
                )

            self.provider.complete.side_effect = fair_provider
            c1 = {
                **self.source_comment,
                "id": 95010,
                "body": f"@reviewsensei {_EXPLANATION_A}",
            }
            c2 = {
                **self.source_comment,
                "id": 95011,
                "body": f"@reviewsensei {_EXPLANATION_A}",
            }

            class CrashAfterResult(BaseException):
                pass

            actual_app = self.pr.handle_app

            def stop_after_result(call: dict[str, Any]) -> Any:
                resp = actual_app(call)
                body = (call.get("body") or {}).get("body", "")
                if call["method"] == "POST" and any(
                    isinstance(r, UnresolvedResultRecord)
                    and r.operation_id.endswith(":issue_reply:95010")
                    for r in extract_v6_record_markers(body, strict=False)
                ):
                    raise CrashAfterResult()
                return resp

            with (
                patch.object(self.pr, "handle_app", side_effect=stop_after_result),
                self.assertRaises(CrashAfterResult),
            ):
                self._invoke_in_runner(run_id=5055, comment=c1)
            self.assertEqual(self.provider.complete.call_count, 1)

            rc_rep, replayed = self._invoke_in_runner(
                run_id=5057, comment=c1, workspace_name="fair-replay"
            )
            self.assertEqual((rc_rep, replayed["status"]), (0, "completed"), replayed)
            self.assertEqual(replayed["model_calls_started"], 0)
            self.assertEqual(replayed["operation_model_calls_total"], 1)
            self.assertEqual(self.provider.complete.call_count, 1)
            self.assertEqual(self._assessed_fps(), {ids[0]})

            # If c1's CompletionReceiptRecord is absent, a distinct turn c2 cannot jump.
            saved_comments = list(self.pr.comments)
            self.pr.comments = [
                cm
                for cm in self.pr.comments
                if not any(
                    isinstance(row, CompletionReceiptRecord)
                    and row.operation_id.endswith(":issue_reply:95010")
                    for row in extract_v6_record_markers(cm["body"], strict=False)
                )
            ]
            rc_jump, jumped = self._invoke_in_runner(
                run_id=5056, comment=c2, workspace_name="fair-jump"
            )
            self.assertNotEqual(rc_jump, 0, jumped)
            self.assertEqual(
                jumped["diagnostic"], "v6_reassessment_queue_delivery_unverified"
            )
            self.assertEqual(jumped["model_calls_started"], 0)
            self.assertEqual(self.provider.complete.call_count, 1)

            # Restore receipt and clear the hold record from c2's refused jump so c3 advances.
            self.pr.comments = saved_comments
            self.store.state = "IDLE"
            self.store.active_token = None
            c3 = {
                **self.source_comment,
                "id": 95012,
                "body": f"@reviewsensei {_EXPLANATION_A}",
            }
            rc_next, next_turn = self._invoke_in_runner(
                run_id=5058, comment=c3, workspace_name="fair-next"
            )
            self.assertEqual(
                (rc_next, next_turn["status"]), (0, "completed"), next_turn
            )
            self.assertEqual(self.provider.complete.call_count, 2)
            self.assertEqual(
                self._reassessment_entries(kind="fair")[-1]["reassessment"]["progress"][
                    "visited"
                ],
                ids[20:25],
            )

    def test_preserved_visited_id_checkpoints_across_mixed_bounded_windows(
        self,
    ) -> None:
        # 45 findings: 0..4 missing.txt (unassessable), 5..19 src/a.py,
        # 20..39 src/b.py, 40..44 src/a.py.
        comments = tuple(
            ReviewComment(
                "missing.txt"
                if i < 5
                else ("src/b.py" if 20 <= i < 40 else "src/a.py"),
                None,
                f"Verify mixed inventory item {i}.",
                side="FILE",
                needs_human=True,
            )
            for i in range(45)
        )
        ids = self._seed_review_envelope_and_thread(
            comments=comments, write_result=self._store_review
        )
        clear_targets: set[str] = set()

        def provider(req: ProviderRequest) -> ProviderResponse:
            ref = json.loads(req.prompt.splitlines()[-1])
            items = ref["pending_findings"]
            self.assertNotIn("missing.txt", ref["current_file_diffs"])
            self.assertLessEqual(len(items), 20)
            rows = self._build_assessments(
                items, clear_fps=clear_targets, reply_text=ref["human_reply"]
            )
            return ProviderResponse(
                provider="fixture",
                text=json.dumps(
                    {"reply_body": "Window reviewed.", "assessments": rows}
                ),
            )

        self.provider.complete.side_effect = provider

        def run_comment(cid: int, body: str, run_id: int) -> dict[str, Any]:
            c = {**self.source_comment, "id": cid, "body": body}
            rc, out = self._invoke_in_runner(
                run_id=run_id, comment=c, workspace_name=f"w-{cid}"
            )
            self.assertEqual((rc, out["status"]), (0, "completed"), out)
            return out

        # Turn 1: window 0..19 -> defers 0..4, assesses 5..19, clears 5..9.
        clear_targets = set(ids[5:10])
        run_comment(96001, f"@reviewsensei {_EXPLANATION_A}", 5060)
        t1 = self._reassessment_entries(kind="fair")[-1]["reassessment"]
        self.assertEqual(t1["progress"]["visited"], ids[:20])
        self.assertIs(t1["progress"]["deferred"], False)
        self.assertEqual(t1["cleared_fingerprints"], ids[5:10])

        # Targeted reply clears ids[42] without altering the fair cursor (after=ids[19]).
        clear_targets = {ids[42]}
        run_comment(
            96002,
            f"@reviewsensei reassess finding RS-{ids[42][:6]} commit {HEAD_A}\n{_EXPLANATION_A}",
            5061,
        )

        # Turn 2: window 20..39 -> clears all 20..39.
        clear_targets = set(ids[20:40])
        run_comment(96003, f"@reviewsensei {_EXPLANATION_B}", 5062)
        t2 = self._reassessment_entries(kind="fair")[-1]["reassessment"]
        self.assertEqual(t2["progress"]["visited"], ids[20:40])

        # Turn 3: window 40..44 minus already-cleared 42 -> visits [40, 41, 43, 44], clears 40, 41.
        clear_targets = {ids[40], ids[41]}
        run_comment(96004, f"@reviewsensei {_EXPLANATION_A}", 5063)
        t3 = self._reassessment_entries(kind="fair")[-1]["reassessment"]
        self.assertEqual(
            t3["progress"]["visited"], [ids[40], ids[41], ids[43], ids[44]]
        )

        # Turn 4: wraps around -> defers 0..4, assesses remaining [10..19, 43, 44].
        clear_targets = set(ids[10:20]) | {ids[43], ids[44]}
        run_comment(96005, f"@reviewsensei {_EXPLANATION_A}", 5064)
        t4 = self._reassessment_entries(kind="fair")[-1]["reassessment"]
        self.assertEqual(
            t4["progress"]["visited"], ids[:5] + ids[10:20] + [ids[43], ids[44]]
        )
        self.assertEqual(t4["remaining_pending_fingerprints"], ids[:5])
        self.assertFalse(t4["all_pending_cleared"])
        self.assertEqual(self._assessed_fps(), set(ids[5:]))

    def test_drift_holds_withhold_clearance_across_head_base_policy_and_evidence(
        self,
    ) -> None:
        # 1. Head drift: stale commit on targeted command & live head change mid-turn.
        with self.subTest(drift="head"):
            (fp,) = self._seed_review_envelope_and_thread(
                comments=(
                    ReviewComment(
                        "src/a.py", 2, "Verify MAX_SIZE check.", needs_human=True
                    ),
                )
            )
            stale_cmd = {
                **self.source_comment,
                "id": 97001,
                "body": f"@reviewsensei reassess finding {fp} commit {HEAD_A}\n{_EXPLANATION_A}",
            }
            self.pull["head"]["sha"] = HEAD_B
            self.pr.head_sha = HEAD_B
            rc_stale, stale_out = self._invoke_in_runner(run_id=5070, comment=stale_cmd)
            self.assertNotEqual(rc_stale, 0, stale_out)
            self.assertIn("v6_reassessment_target_stale", str(stale_out))
            self.provider.complete.assert_not_called()

            # Reset PR head to HEAD_A, then drift head mid-inference before delivery.
            self.pull["head"]["sha"] = HEAD_A
            self.pr.head_sha = HEAD_A

            def drift_head_during_call(req: ProviderRequest) -> ProviderResponse:
                self.pull["head"]["sha"] = HEAD_B
                self.pr.head_sha = HEAD_B
                return ProviderResponse(
                    provider="fixture",
                    text=json.dumps(
                        {
                            "reply_body": "Cleared.",
                            "assessments": [
                                {
                                    "fingerprint": fp,
                                    "disposition": "addressed",
                                    "rationale": _EXPLANATION_A,
                                    "reply_excerpt": _EXPLANATION_A,
                                    "diff_excerpt": _EVIDENCE_A,
                                }
                            ],
                        }
                    ),
                )

            self.provider.complete.side_effect = drift_head_during_call
            rc_mid, mid_out = self._invoke_in_runner(
                run_id=5071, comment=stale_cmd, workspace_name="head-mid"
            )
            self.assertNotEqual(rc_mid, 0, mid_out)
            self.assertEqual(mid_out["status"], "hold")
            self.assertIn(
                mid_out["diagnostic"],
                {"feedback_snapshot_invalid", "v6_pr_head_mismatch"},
            )
            self.assertFalse(self.pr.review_threads[0]["isResolved"])
            self.assertFalse(any(r["state"] == "APPROVED" for r in self.pr.reviews))
            self.pull["head"]["sha"] = HEAD_A
            self.pr.head_sha = HEAD_A
            self.assertEqual(self._assessed_fps(), set())

        # 2. Base drift: live PR base differs from review's v6:base_sha digest.
        with self.subTest(drift="base"):
            self.setUp()
            comments = tuple(
                ReviewComment(
                    "src/a.py",
                    None,
                    f"Verify base binding {i}.",
                    side="FILE",
                    needs_human=True,
                )
                for i in range(22)
            )
            ids = self._seed_review_envelope_and_thread(
                comments=comments, write_result=self._store_review
            )
            self.pull["base"]["sha"] = "c" * 40
            t_cmd = {
                **self.source_comment,
                "id": 97002,
                "body": f"@reviewsensei reassess finding {ids[0]} commit {HEAD_A}\n{_EXPLANATION_A}",
            }
            rc_t, out_t = self._invoke_in_runner(run_id=5072, comment=t_cmd)
            self.assertNotEqual(rc_t, 0, out_t)
            self.assertEqual(
                out_t["diagnostic"], "v6_reassessment_target_inventory_unverified"
            )
            # Use a fresh PR slot so t_cmd's hold does not mask f_cmd's queue check.
            self.setUp()
            ids = self._seed_review_envelope_and_thread(
                comments=comments, write_result=self._store_review
            )
            self.pull["base"]["sha"] = "c" * 40
            f_cmd = {
                **self.source_comment,
                "id": 97003,
                "body": f"@reviewsensei {_EXPLANATION_A}",
            }
            rc_f, out_f = self._invoke_in_runner(
                run_id=5073, comment=f_cmd, workspace_name="base-fair"
            )
            self.assertNotEqual(rc_f, 0, out_f)
            self.assertEqual(out_f["diagnostic"], "v6_reassessment_queue_unverified")
            self.provider.complete.assert_not_called()

        # 3. Policy / plan / PartJournal drift.
        with self.subTest(drift="policy_and_part_binding"):
            self.setUp()
            self.reassessment_base = {
                "src/a.py": ("old " + "δ" * 92 + "\n") * 400 + "return data\n",
                "src/b.py": ("old " + "δ" * 92 + "\n") * 400 + "return token\n",
            }
            self.reassessment_head = {
                "src/a.py": ("new " + "ϐ" * 91 + "\n") * 400 + _EVIDENCE_A[1:] + "\n",
                "src/b.py": ("new " + "ϐ" * 91 + "\n") * 400 + _EVIDENCE_B[1:] + "\n",
            }
            self.files = [
                {"filename": p, "status": "modified", "patch": "+untrusted"}
                for p in ("src/a.py", "src/b.py")
            ]
            (fp, _extra) = self._seed_review_envelope_and_thread(
                comments=(
                    ReviewComment(
                        "src/a.py", 2, "Verify cross-file check.", needs_human=True
                    ),
                    ReviewComment(
                        "src/b.py", 2, "Verify secondary check.", needs_human=True
                    ),
                )
            )
            reply = f"{_EXPLANATION_A} {_EXPLANATION_B}"
            cmd = {
                **self.source_comment,
                "id": 97004,
                "body": f'@sensei reassess finding {fp} commit {HEAD_A}\n{reply}\nEvidence paths: ["src/b.py"]',
            }

            # Plan SHA mismatch before inference.
            rc_plan, out_plan = self._invoke_in_runner(
                run_id=5074,
                comment=cmd,
                extra_env={"V6_EXPECTED_PLAN_SHA": "0" * 64},
            )
            self.assertNotEqual(rc_plan, 0, out_plan)
            self.assertIn("trusted inference plan changed", str(out_plan))
            self.provider.complete.assert_not_called()

            # Interrupted part 0 followed by evidence drift on src/b.py fails closed.
            def part0_only(req: ProviderRequest) -> ProviderResponse:
                ref = json.loads(req.prompt.split("\n", 1)[1])
                return ProviderResponse(
                    provider="fixture",
                    text=json.dumps(
                        {
                            "piece_sha256": ref["piece_sha256"],
                            "coverage": "checked",
                            "read_excerpt": ref["exact_patch_part"][:80],
                            "observation": "needs_joint",
                        }
                    ),
                )

            self.provider.complete.side_effect = part0_only
            actual_app = self.pr.handle_app

            class StopPart0(BaseException):
                pass

            def stop_on_part0(call: dict[str, Any]) -> Any:
                resp = actual_app(call)
                body = (call.get("body") or {}).get("body", "")
                if call["method"] == "PATCH" and any(
                    isinstance(r, ReassessmentPartRecord)
                    and r.record_id.endswith(":cursor")
                    and len(r.part_payload.get("confirmed", [])) == 1
                    for r in extract_v6_record_markers(body, strict=False)
                ):
                    raise StopPart0()
                return resp

            with (
                patch.object(self.pr, "handle_app", side_effect=stop_on_part0),
                self.assertRaises(StopPart0),
            ):
                self._invoke_in_runner(run_id=5075, comment=cmd)
            self.assertEqual(self.provider.complete.call_count, 1)

            # Mutate evidence blob on src/b.py before retry -> PartJournal binding fails.
            self.store.state = "IDLE"
            self.store.active_token = None
            self.reassessment_head["src/b.py"] += "# drifted line\n"
            self.provider.complete.side_effect = AssertionError(
                "drifted part binding must not call provider"
            )
            rc_drift, out_drift = self._invoke_in_runner(
                run_id=5076, comment=cmd, workspace_name="part-drift"
            )
            self.assertNotEqual(rc_drift, 0, out_drift)
            self.assertEqual(
                out_drift["diagnostic"], "v6_reassessment_parts_unverified"
            )
            self.assertEqual(self._assessed_fps(), set())

            # Fair turn rejects policy/model configuration drift before inference.
            self.setUp()
            self._seed_review_envelope_and_thread(
                comments=(
                    ReviewComment("src/a.py", 2, "Verify check A.", needs_human=True),
                    ReviewComment("src/b.py", 2, "Verify check B.", needs_human=True),
                )
            )
            config_file = self.tmp / ".reviewsensei.yml"
            previous_config = config_file.read_text(encoding="utf-8")
            self.assertIn("model: qwen3.5:4b", previous_config)
            config_file.write_text(
                previous_config.replace("model: qwen3.5:4b", "model: drifted-model", 1),
                encoding="utf-8",
            )
            rc_cfg, out_cfg = self._invoke_in_runner(
                run_id=5078,
                comment={
                    **self.source_comment,
                    "id": 97006,
                    "body": f"@reviewsensei {_EXPLANATION_A}",
                },
            )
            self.assertNotEqual(rc_cfg, 0, out_cfg)
            self.assertEqual(out_cfg["diagnostic"], "v6_reassessment_queue_unverified")
            self.provider.complete.assert_not_called()

        # 4. Superseding same-head review during fair turn inference withholds clearance.
        with self.subTest(drift="superseded_inventory"):
            self.setUp()
            comments = tuple(
                ReviewComment(
                    "src/a.py",
                    None,
                    f"Verify inventory drift {i}.",
                    side="FILE",
                    needs_human=True,
                )
                for i in range(22)
            )
            ids = self._seed_review_envelope_and_thread(
                comments=comments, write_result=self._store_review
            )

            def supersede_during_fair_call(req: ProviderRequest) -> ProviderResponse:
                ref = json.loads(req.prompt.splitlines()[-1])
                rows = self._build_assessments(
                    ref["pending_findings"],
                    clear_fps={ids[0]},
                    reply_text=ref["human_reply"],
                )
                self._seed_review_envelope_and_thread(
                    comments=(
                        ReviewComment("src/b.py", 2, "New concern.", needs_human=True),
                    ),
                    suffix="superseding",
                )
                return ProviderResponse(
                    provider="fixture",
                    text=json.dumps({"reply_body": "Assessed.", "assessments": rows}),
                )

            self.provider.complete.side_effect = supersede_during_fair_call
            f_cmd = {
                **self.source_comment,
                "id": 97005,
                "body": f"@reviewsensei {_EXPLANATION_A}",
            }
            rc_sup, out_sup = self._invoke_in_runner(run_id=5077, comment=f_cmd)
            self.assertNotEqual(rc_sup, 0, out_sup)
            self.assertEqual(out_sup["diagnostic"], "v6_reassessment_queue_unverified")
            self.assertEqual(self._assessed_fps(), set())
            self.assertIsNone(out_sup.get("approval_review_id"))

    def test_distinct_pending_processed_and_finalized_diagnostics_across_multibatch_runs(
        self,
    ) -> None:
        # Variant A: 45 findings (25 inline needs_human, 19 file needs_human,
        # 1 inline blocking non-human). Clearing all 44 human findings across 3
        # batches reports source delivery + all_pending_cleared=True while
        # finalizer keeps check=action_required and approval_blocking_thread_open.
        with self.subTest(variant="blocking_blocker_separates_finalizer"):
            human_comments = tuple(
                ReviewComment(
                    "src/a.py" if i < 20 else "src/b.py",
                    i + 1 if i < 25 else None,
                    f"Verify multi-batch human item {i}.",
                    side="RIGHT" if i < 25 else "FILE",
                    needs_human=True,
                )
                for i in range(44)
            )
            non_human_blocker = ReviewComment(
                "src/b.py",
                30,
                "Fix deterministic null dereference.",
                blocking=True,
                effective_blocking=True,
                needs_human=False,
            )
            ids = self._seed_review_envelope_and_thread(
                comments=(*human_comments, non_human_blocker),
                write_result=self._store_review,
            )
            human_ids = ids[:44]
            clear_set: set[str] = set()

            def provider(req: ProviderRequest) -> ProviderResponse:
                ref = json.loads(req.prompt.splitlines()[-1])
                rows = self._build_assessments(
                    ref["pending_findings"],
                    clear_fps=clear_set,
                    reply_text=ref["human_reply"],
                )
                return ProviderResponse(
                    provider="fixture",
                    text=json.dumps({"reply_body": "Batch done.", "assessments": rows}),
                )

            self.provider.complete.side_effect = provider

            # Batch 1: visits 0..19, clears 0..9 (10 inline cleared, 34 remain).
            clear_set = set(human_ids[:10])
            rc1, out1 = self._invoke_in_runner(
                run_id=5080,
                comment={
                    **self.source_comment,
                    "id": 98001,
                    "body": f"@reviewsensei {_EXPLANATION_A}",
                },
            )
            self.assertEqual((rc1, out1["status"]), (0, "completed"), out1)
            self.assertTrue(out1.get("receipt_record_id"))
            self.assertEqual(len(out1["resolved_thread_ids"]), 10)
            self.assertEqual(out1["check_conclusion"], "failure")
            self.assertIsNone(out1.get("approval_review_id"))
            self.assertIn(
                "approval_human_thread_open", out1["post_delivery_diagnostics"]
            )
            r1 = self._reassessment_entries(kind="fair")[-1]["reassessment"]
            self.assertEqual(r1["progress"]["visited"], human_ids[:20])
            self.assertEqual(len(r1["assessments"]), 20)
            self.assertEqual(r1["cleared_fingerprints"], human_ids[:10])
            self.assertEqual(len(r1["remaining_pending_fingerprints"]), 34)
            self.assertFalse(r1["all_pending_cleared"])

            # Batch 2: visits 20..39, clears 20..39 (5 inline + 15 file cleared).
            clear_set = set(human_ids[20:40])
            rc2, out2 = self._invoke_in_runner(
                run_id=5081,
                comment={
                    **self.source_comment,
                    "id": 98002,
                    "body": f"@reviewsensei {_EXPLANATION_B}",
                },
                workspace_name="mb-b2",
            )
            self.assertEqual((rc2, out2["status"]), (0, "completed"), out2)
            self.assertEqual(len(out2["resolved_thread_ids"]), 5)
            self.assertEqual(out2["check_conclusion"], "failure")
            self.assertIsNone(out2.get("approval_review_id"))
            # Open inline human threads remain (10..19) -> approval_human_thread_open.
            self.assertIn(
                "approval_human_thread_open", out2["post_delivery_diagnostics"]
            )
            r2 = self._reassessment_entries(kind="fair")[-1]["reassessment"]
            self.assertEqual(r2["progress"]["visited"], human_ids[20:40])
            self.assertEqual(len(r2["remaining_pending_fingerprints"]), 14)

            # Batch 3: visits 40..43, clears 40..43; wrap-around Batch 4 clears 10..19.
            clear_set = set(human_ids[40:44])
            rc3, out3 = self._invoke_in_runner(
                run_id=5082,
                comment={
                    **self.source_comment,
                    "id": 98003,
                    "body": f"@reviewsensei {_EXPLANATION_B}",
                },
                workspace_name="mb-b3",
            )
            self.assertEqual((rc3, out3["status"]), (0, "completed"), out3)
            r3 = self._reassessment_entries(kind="fair")[-1]["reassessment"]
            self.assertEqual(r3["progress"]["visited"], human_ids[40:44])
            self.assertEqual(len(r3["remaining_pending_fingerprints"]), 10)
            self.assertIn(
                "approval_human_thread_open", out3["post_delivery_diagnostics"]
            )

            clear_set = set(human_ids[10:20])
            rc4, out4 = self._invoke_in_runner(
                run_id=5083,
                comment={
                    **self.source_comment,
                    "id": 98004,
                    "body": f"@reviewsensei {_EXPLANATION_A}",
                },
                workspace_name="mb-b4",
            )
            self.assertEqual((rc4, out4["status"]), (0, "completed"), out4)
            self.assertTrue(out4.get("receipt_record_id"))
            self.assertEqual(len(out4["resolved_thread_ids"]), 10)
            r4 = self._reassessment_entries(kind="fair")[-1]["reassessment"]
            self.assertEqual(r4["progress"]["visited"], human_ids[10:20])
            self.assertEqual(r4["remaining_pending_fingerprints"], [])
            self.assertTrue(r4["all_pending_cleared"])
            # All human findings are cleared, yet finalizer distinct diagnostic
            # still blocks approval because the non-human blocking thread is open.
            self.assertEqual(out4["check_conclusion"], "failure")
            self.assertIsNone(out4.get("approval_review_id"))
            self.assertEqual(
                out4["post_delivery_diagnostics"],
                ["required_fixes_open", "approval_blocking_thread_open"],
            )

        # Variant B: Final human batch clears all remaining human findings, approval
        # write fails transiently -> distinct delivery completed + check success +
        # finalizer hold, then @reviewsensei verify finalizes approval with 0 spend.
        with self.subTest(variant="approval_finalizer_retry_without_inference"):
            self.setUp()
            comments = tuple(
                ReviewComment(
                    "src/a.py" if i < 20 else "src/b.py",
                    i + 1,
                    f"Verify finalizer batch item {i}.",
                    needs_human=True,
                )
                for i in range(25)
            )
            ids = self._seed_review_envelope_and_thread(
                comments=comments, write_result=self._store_review
            )

            def clear_all_provider(req: ProviderRequest) -> ProviderResponse:
                ref = json.loads(req.prompt.splitlines()[-1])
                items = ref["pending_findings"]
                rows = self._build_assessments(
                    items,
                    clear_fps={it["fingerprint"] for it in items},
                    reply_text=ref["human_reply"],
                )
                return ProviderResponse(
                    provider="fixture",
                    text=json.dumps(
                        {"reply_body": "Cleared batch.", "assessments": rows}
                    ),
                )

            self.provider.complete.side_effect = clear_all_provider

            rc1, out1 = self._invoke_in_runner(
                run_id=5090,
                comment={
                    **self.source_comment,
                    "id": 99001,
                    "body": f"@reviewsensei {_EXPLANATION_A}",
                },
            )
            self.assertEqual((rc1, out1["status"]), (0, "completed"), out1)
            self.assertEqual(out1["check_conclusion"], "action_required")
            self.assertEqual(
                out1["post_delivery_diagnostics"],
                ["human_adjudication_open", "approval_human_thread_open"],
            )

            actual_app = self.pr.handle_app

            def fail_approval_post(call: dict[str, Any]) -> Any:
                if (
                    call["method"] == "POST"
                    and call["path"].endswith(f"/pulls/{PR_NUMBER}/reviews")
                    and (call.get("body") or {}).get("event") == "APPROVE"
                ):
                    return 500, {}, {"message": "transient approval outage"}
                return actual_app(call)

            with patch.object(self.pr, "handle_app", side_effect=fail_approval_post):
                rc2, out2 = self._invoke_in_runner(
                    run_id=5091,
                    comment={
                        **self.source_comment,
                        "id": 99002,
                        "body": f"@reviewsensei {_EXPLANATION_B}",
                    },
                    workspace_name="fin-b2",
                )
            self.assertNotEqual(rc2, 0, out2)
            self.assertEqual(out2["status"], "hold")
            self.assertEqual(out2["diagnostic"], "v6_approval_intent_unresolved")
            self.assertTrue(out2.get("receipt_record_id"))
            self.assertEqual(out2["check_conclusion"], "success")
            self.assertIsNone(out2.get("approval_review_id"))
            self.assertEqual(
                out2["post_delivery_diagnostics"],
                ["approval_write_outcome_unverified"],
            )
            r2 = self._reassessment_entries(kind="fair")[-1]["reassessment"]
            self.assertTrue(r2["all_pending_cleared"])
            self.assertEqual(r2["remaining_pending_fingerprints"], [])

            # Verify refuses to double-submit an unresolved approval intent and
            # starts zero reassessment model calls.
            self.store.state = "IDLE"
            self.store.active_token = None
            calls_before = self.provider.complete.call_count
            rc_ver, out_ver = self._invoke_in_runner(
                run_id=5092,
                comment={
                    **self.source_comment,
                    "id": 99003,
                    "body": "@reviewsensei verify",
                },
                workspace_name="fin-verify",
            )
            self.assertNotEqual(rc_ver, 0, out_ver)
            self.assertEqual(out_ver["status"], "hold")
            self.assertEqual(out_ver["diagnostic"], "v6_approval_intent_unresolved")
            self.assertEqual(out_ver["model_calls_started"], 0)
            self.assertEqual(self.provider.complete.call_count, calls_before)
            self.assertEqual(out_ver["check_conclusion"], "success")
            self.assertIsNone(out_ver.get("approval_review_id"))
            self.assertEqual(
                out_ver["post_delivery_diagnostics"],
                ["approval_write_outcome_unverified"],
            )
