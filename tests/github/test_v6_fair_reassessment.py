"""Exercise fair untargeted reassessment through the public v6-run entry point."""

from __future__ import annotations

import json
from typing import Any

from review_sensei_github.v6_maintainer_commands import load_v6_maintainer_state
from review_sensei_github.v6_recovery_ledger import (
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
from tests.github.test_v6_wave2b_integration import (
    APP_ID,
    BASE_SHA,
    HEAD_A,
    PR_NUMBER,
    REPO_ID,
    _Wave2BHarness,
)


class V6FairReassessmentTests(_Wave2BHarness):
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

    def _turns(self) -> list[dict[str, Any]]:
        return [
            record_to_dict(row)["findings_payload"][0]
            for c in self.pr.comments
            for row in extract_v6_record_markers(c["body"])
            if isinstance(row, UnresolvedResultRecord)
            and row.findings_payload
            and "progress" in row.findings_payload[0].get("reassessment", {})
        ]

    def _large_run(self, count: int) -> None:
        # First file simply has no current diff. Other findings have whole patches.
        comments = tuple(
            ReviewComment(
                "missing.txt" if i < 20 else "src/a.py",
                None,
                f"Verify checked size boundary number {i}, including café {i}.",
                side="FILE",
                needs_human=True,
            )
            for i in range(count)
        )
        ids = self._seed_review_envelope_and_thread(
            comments=comments, write_result=self._store_review
        )
        visited: list[str] = []

        self.assertGreater(count, 20)

        def provider(req: ProviderRequest) -> ProviderResponse:
            ref = json.loads(req.prompt.splitlines()[-1])
            items = ref["pending_findings"]
            self.assertNotIn("missing.txt", ref["current_file_diffs"])
            self.assertLessEqual(len(items), 20)
            selected = [f["fingerprint"] for f in items]
            visited.extend(selected)
            rows = [
                {
                    "fingerprint": fp,
                    "disposition": "unresolved",
                    "rationale": "No accepted witness yet.",
                    "reply_excerpt": "",
                    "diff_excerpt": "",
                }
                for fp in selected
            ]
            if ids[-1] in selected:
                rows[selected.index(ids[-1])].update(
                    disposition="addressed",
                    rationale="MAX_SIZE checks exactly the boundary described.",
                    reply_excerpt="The explicit MAX_SIZE comparison checks input length.",
                    diff_excerpt="+    if len(data) > MAX_SIZE: raise ValueError('too big')",
                )
            return ProviderResponse(
                provider="fixture",
                text=json.dumps(
                    {"reply_body": "Reviewed selected findings.", "assessments": rows}
                ),
            )

        self.provider.complete.side_effect = provider
        explanation = "@sensei The explicit MAX_SIZE comparison checks input length."

        def invoke(i: int) -> dict[str, Any]:
            self.source_comment.update(id=90000 + i, body=explanation)
            rc, out = self._invoke_cli("issue_comment")
            self.assertEqual(rc, 0, out)
            self.assertEqual(out["status"], "completed", out)
            self.assertIsNone(out.get("approval_review_id"))
            self.assertNotEqual(out.get("check_conclusion"), "success")
            return out

        first = invoke(0)
        self.assertEqual(first["model_calls_started"], 0)
        self.assertEqual(first["operation_model_calls_total"], 0)
        initial = self._turns()[-1]["reassessment"]
        self.assertEqual(initial["progress"]["visited"], ids[:20])
        self.assertIs(initial["progress"]["deferred"], True)
        self.assertEqual(initial["remaining_pending_fingerprints"], ids)
        replay = invoke(0)
        self.assertEqual(replay["model_calls_started"], 0)
        self.assertEqual(replay["operation_model_calls_total"], 0)
        self.assertEqual(len(self._turns()), 1)
        self.assertEqual(self.provider.complete.call_count, 0)
        for i in range(1, (count - 1) // 20 + 1):
            outcome = invoke(i)
            self.assertEqual(outcome["model_calls_started"], 1)
            if i == 1:
                # New runner/tracker; the only durable state it can see is the PR.
                replay = invoke(i)
                self.assertEqual(replay["model_calls_started"], 0)
                self.assertEqual(replay["operation_model_calls_total"], 1)
        self.assertEqual(visited, ids[20:])
        result = self._turns()[-1]["reassessment"]
        self.assertIn(ids[-1], result["cleared_fingerprints"])
        self.assertEqual(set(result["remaining_pending_fingerprints"]), set(ids[:-1]))
        self.assertFalse(result["all_pending_cleared"])
        state = load_v6_maintainer_state(
            self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
        )
        self.assertEqual(state.reassessed_fingerprints_for_head(HEAD_A), {ids[-1]})
        self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])

    def test_full_100(self) -> None:
        self._large_run(100)

    def test_full_250(self) -> None:
        self._large_run(250)

    def _mixed(self) -> list[str]:
        items = (
            ReviewComment(
                "missing.txt",
                None,
                "Verify this missing change.",
                side="FILE",
                needs_human=True,
            ),
            ReviewComment(
                "src/a.py",
                None,
                "Verify the new rejection.",
                side="FILE",
                needs_human=True,
            ),
        )
        ids = self._seed_review_envelope_and_thread(comments=items)
        self.source_comment.update(
            id=89995,
            body="@sensei The explicit MAX_SIZE comparison checks input length.",
        )
        self.provider.complete.return_value = ProviderResponse(
            provider="fixture",
            text=json.dumps(
                {
                    "reply_body": "Evidence in the changed size comparison.",
                    "assessments": [
                        {
                            "fingerprint": ids[1],
                            "disposition": "addressed",
                            "rationale": "The new size comparison enforces the specified threshold.",
                            "reply_excerpt": "The explicit MAX_SIZE comparison checks input length.",
                            "diff_excerpt": "+    if len(data) > MAX_SIZE: raise ValueError('too big')",
                        }
                    ],
                }
            ),
        )
        return ids

    def test_interrupted_mixed_turn_reuses_paid_result_and_activates_only_proved_clearance(
        self,
    ) -> None:
        from unittest.mock import patch

        ids = self._mixed()
        actual = self.pr.handle_app

        class StopAtDurableResult(BaseException):
            pass

        def interrupt(call):
            response = actual(call)
            body = (call.get("body") or {}).get("body", "")
            if call["method"] == "POST" and any(
                isinstance(r, UnresolvedResultRecord)
                for r in extract_v6_record_markers(body, strict=False)
            ):
                raise StopAtDurableResult()
            return response

        with (
            patch.object(self.pr, "handle_app", side_effect=interrupt),
            self.assertRaises(StopAtDurableResult),
        ):
            self._invoke_cli("issue_comment")
        self.assertEqual(self.provider.complete.call_count, 1)
        self.assertFalse(
            load_v6_maintainer_state(
                self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
            ).reassessed_fingerprints_for_head(HEAD_A)
        )
        rc, resumed = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, resumed)
        self.assertEqual(resumed["model_calls_started"], 0)
        self.assertEqual(resumed["operation_model_calls_total"], 1)
        self.assertEqual(self.provider.complete.call_count, 1)
        self.assertIsNone(resumed.get("approval_review_id"))
        self.assertEqual(
            self._turns()[-1]["reassessment"]["remaining_pending_fingerprints"],
            [ids[0]],
        )
        self.assertEqual(
            load_v6_maintainer_state(
                self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
            ).reassessed_fingerprints_for_head(HEAD_A),
            {ids[1]},
        )

    def test_replaced_inventory_after_paid_decision_cannot_be_cleared_or_receive_old_progress(
        self,
    ) -> None:
        ids = self._mixed()
        original = self.provider.complete.return_value

        def replace_review(_request: ProviderRequest) -> ProviderResponse:
            self._seed_review_envelope_and_thread(
                comments=(
                    ReviewComment(
                        "src/b.py",
                        None,
                        "Verify the new token.",
                        side="FILE",
                        needs_human=True,
                    ),
                    ReviewComment(
                        "src/a.py",
                        None,
                        "Verify the new rejection.",
                        side="FILE",
                        needs_human=True,
                    ),
                ),
                suffix="fresh-authority",
            )
            return original

        self.provider.complete.side_effect = replace_review
        rc, out = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(out["diagnostic"], "v6_reassessment_queue_unverified")
        self.assertEqual(out["operation_model_calls_total"], 1)
        self.assertEqual(self.provider.complete.call_count, 1)
        state = load_v6_maintainer_state(
            self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
        )
        self.assertNotIn(ids[1], state.reassessed_fingerprints_for_head(HEAD_A))
        self.assertIsNone(out.get("approval_review_id"))

    def test_previous_model_configuration_never_starts_a_new_fair_turn(self) -> None:
        self._mixed()
        config = self.tmp / ".reviewsensei.yml"
        original = config.read_text(encoding="utf-8")
        self.assertIn("model: qwen3.5:4b", original)
        config.write_text(
            original.replace("model: qwen3.5:4b", "model: fixture-model", 1),
            encoding="utf-8",
        )
        rc, out = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(out["diagnostic"], "v6_reassessment_queue_unverified")
        self.assertEqual(out["model_calls_started"], 0)
        self.provider.complete.assert_not_called()
        self.assertEqual(self._turns(), [])
        self.assertIsNone(out.get("approval_review_id"))

    def test_distinct_reply_cannot_jump_over_missing_delivery_receipt(self) -> None:
        from review_sensei_github.v6_recovery_ledger import CompletionReceiptRecord

        ids = self._mixed()
        rc, first = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, first)
        original = self._turns()[-1]
        self.assertEqual(original["reassessment"]["cleared_fingerprints"], [ids[1]])
        # A new runner only sees GitHub. Do not interpret a missing original
        # receipt as a new queue or fabricate a second model charge.
        self.pr.comments = [
            c
            for c in self.pr.comments
            if not any(
                isinstance(row, CompletionReceiptRecord)
                and row.operation_id.endswith(":issue_reply:89995")
                for row in extract_v6_record_markers(c["body"], strict=False)
            )
        ]
        self.source_comment.update(id=89996)
        rc, out = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(out["diagnostic"], "v6_reassessment_queue_delivery_unverified")
        self.assertEqual(out["model_calls_started"], 0)
        self.assertEqual(self.provider.complete.call_count, 1)

    def test_confirmed_clearance_is_subtracted_before_next_turn_is_verified(
        self,
    ) -> None:
        ids = self._mixed()
        self.assertEqual(self._invoke_cli("issue_comment")[0], 0)
        self.source_comment.update(id=89998)
        rc, out = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, out)
        marker = self._turns()[-1]["reassessment"]
        self.assertEqual(marker["progress"]["visited"], [ids[0]])
        self.assertEqual(marker["remaining_pending_fingerprints"], [ids[0]])
        self.assertEqual(out["model_calls_started"], 0)
        self.assertIsNone(out.get("approval_review_id"))
