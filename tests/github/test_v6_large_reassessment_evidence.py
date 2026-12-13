"""V6 reassessment never grants clearance from an incomplete rendered patch."""

from __future__ import annotations

import json
import os
import unittest
from collections.abc import Mapping
from unittest.mock import patch

from review_sensei_github.v6_maintainer_commands import load_v6_maintainer_state
from review_sensei_github.v6_recovery_ledger import (
    UnresolvedResultRecord,
    extract_v6_record_markers,
)
from review_sensei_github.v6_reply_reassessment import (
    V6PendingFinding,
    V6ReassessmentContext,
    reassess_v6_human_reply,
)

from review_sensei.errors import ReviewInputError
from review_sensei.models import ProviderRequest, ProviderResponse, ReviewComment
from tests.github.test_v6_one_writer_runner import APP_ID, HEAD_A
from tests.github.test_v6_wave2b_integration import _Wave2BHarness

_HEAD = "a" * 40
_BASE = "b" * 40
_PATH = "parts/catalog.txt"
_FP = "c" * 64
_EXPLANATION = "The catalog now explicitly marks the final shipped component available."
_LATE = "+final shipped component: available"


def _material() -> tuple[str, str, str]:
    before = ["previous inventory " + "é" * 750 + "\n" for _ in range(10)]
    after = ["current inventory " + "ø" * 750 + "\n" for _ in range(10)]
    common = [f"stable component {n}\n" for n in range(12)]
    left = "final shipped component: unknown\n"
    right = _LATE[1:] + "\n"
    patch = "".join(
        [
            f"diff --git a/{_PATH} b/{_PATH}\n--- a/{_PATH}\n+++ b/{_PATH}\n",
            "@@ -1,13 +1,13 @@\n",
            *("-" + line for line in before),
            *("+" + line for line in after),
            *(" " + line for line in common[:3]),
            "@@ -20,4 +20,4 @@\n",
            *(" " + line for line in common[-3:]),
            "-" + left,
            "+" + right,
        ]
    )
    return "".join((*before, *common, left)), "".join((*after, *common, right)), patch


class _FixtureProvider:
    name = "openai-compatible"
    model = "fixture"

    def __init__(self) -> None:
        self.requests: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.requests.append(request)
        ref = json.JSONDecoder().raw_decode(
            request.prompt[request.prompt.index('{"head_sha":') :]
        )[0]
        diffs = ref["current_file_diffs"]
        patch = diffs[_PATH] if isinstance(diffs, Mapping) else diffs
        assess = (
            [
                {
                    "fingerprint": _FP,
                    "disposition": "addressed",
                    "rationale": _EXPLANATION,
                    "reply_excerpt": _EXPLANATION,
                    "diff_excerpt": _LATE,
                }
            ]
            if _LATE in patch
            else []
        )
        return ProviderResponse(
            text=json.dumps(
                {"reply_body": "Checked available evidence.", "assessments": assess}
            ),
            provider=self.name,
            model=self.model,
        )


class LargeReassessmentPromptTests(unittest.TestCase):
    def _context(self, file_diffs: dict[str, str]) -> V6ReassessmentContext:
        return V6ReassessmentContext(
            head_sha=_HEAD,
            base_sha=_BASE,
            pending_findings=(
                V6PendingFinding(
                    _FP, _PATH, "Verify the final component's status.", line=23
                ),
            ),
            file_diffs=file_diffs,
            human_reply="@sensei " + _EXPLANATION,
        )

    def test_atomic_patch_larger_than_old_selection_target_is_not_truncated(
        self,
    ) -> None:
        _, _, diff = _material()
        self.assertGreater(len(diff.encode()), 24 * 1024)
        provider = _FixtureProvider()
        outcome = reassess_v6_human_reply(
            provider=provider, context=self._context({_PATH: diff})
        )
        self.assertEqual(outcome.cleared_fingerprints, (_FP,))
        (request,) = provider.requests
        ref = json.loads(request.prompt[request.prompt.index('{"head_sha":') :])
        self.assertEqual(ref["current_file_diffs"], {_PATH: diff})
        self.assertLessEqual(len(request.prompt.encode()), request.max_prompt_bytes)

    def test_missing_and_true_overflow_never_start_inference(self) -> None:
        _, _, diff = _material()
        for evidence, diagnostic in (
            ({}, "v6_reassessment_diff_unverified"),
            (
                {_PATH: diff.replace(" inventory ", " inventory " + "é" * 7000)},
                "v6_reassessment_diff_does_not_fit",
            ),
        ):
            with self.subTest(diagnostic=diagnostic):
                provider = _FixtureProvider()
                try:
                    outcome = reassess_v6_human_reply(
                        provider=provider, context=self._context(evidence)
                    )
                except ReviewInputError as err:
                    self.assertEqual(err.diagnostic, diagnostic)
                else:
                    self.assertEqual(outcome.assessments[0].diagnostic, diagnostic)
                    self.assertEqual(outcome.remaining_pending_fingerprints, (_FP,))
                self.assertEqual(provider.requests, [])


class LargeReassessmentRecoveryTests(_Wave2BHarness):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(
            patch(
                "socket.socket.connect", side_effect=AssertionError("offline fixture")
            )
        )
        base, head, self.expected = _material()
        # The mutable PR file listing has only the first hunk, the normal case
        # when GitHub omits part of a large patch. Exact inputs retain both.
        first_hunk = self.expected[
            self.expected.index("@@") : self.expected.index("@@ -20,4")
        ]
        self.files = [{"filename": _PATH, "status": "modified", "patch": first_hunk}]
        self.reassessment_base = {_PATH: base, "unrelated.txt": "unrelated baseline\n"}
        self.reassessment_head = {_PATH: head, "unrelated.txt": "unrelated update\n"}
        self.source_comment.update(id=707, body="@sensei " + _EXPLANATION)
        (self.fingerprint,) = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    path=_PATH,
                    line=23,
                    body="Verify the final shipped component is available.",
                    needs_human=True,
                ),
            )
        )

    def _assessments(self) -> frozenset[str]:
        return load_v6_maintainer_state(
            self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
        ).reassessed_fingerprints_for_head(HEAD_A)

    def _assert_withheld(self) -> None:
        self.assertEqual(self._assessments(), set())
        self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

    def _provider_response(self, request: ProviderRequest) -> ProviderResponse:
        ref = json.loads(request.prompt[request.prompt.index('{"head_sha":') :])
        self.assertEqual(ref["head_sha"], HEAD_A)
        self.assertEqual(ref["base_sha"], self.pull["base"]["sha"])
        self.assertEqual(ref["current_file_diffs"], {_PATH: self.expected})
        self.assertLessEqual(len(request.prompt.encode()), request.max_prompt_bytes)
        # The late evidence is beyond the old 24 KiB prompt selection.
        self.assertGreater(self.expected.encode().index(_LATE.encode()), 24 * 1024)
        return ProviderResponse(
            text=json.dumps(
                {
                    "reply_body": "Verified the complete catalog diff.",
                    "assessments": [
                        {
                            "fingerprint": self.fingerprint,
                            "disposition": "addressed",
                            "rationale": _EXPLANATION,
                            "reply_excerpt": _EXPLANATION,
                            "diff_excerpt": _LATE,
                        }
                    ],
                }
            ),
            provider="fixture",
        )

    def _interrupt_after_saved_result(self) -> None:
        self.provider.complete.side_effect = self._provider_response
        original = self.pr.handle_app

        class AfterSavedResult(BaseException):
            pass

        def interrupt(call):
            response = original(call)
            body = (call.get("body") or {}).get("body", "")
            if call["method"] == "POST" and any(
                isinstance(rec, UnresolvedResultRecord)
                and rec.operation_id.endswith("issue_reply:707")
                for rec in extract_v6_record_markers(body)
            ):
                raise AfterSavedResult()
            return response

        with (
            patch.object(self.pr, "handle_app", side_effect=interrupt),
            self.assertRaises(AfterSavedResult),
        ):
            self._invoke_cli("issue_comment")
        self._assert_withheld()
        self.provider.complete.assert_called_once()
        self.assertTrue(any("/compare/" in path for _, path in self.reassessment_reads))
        self.assertEqual(
            sum("/git/blobs/" in path for _, path in self.reassessment_reads), 2
        )
        self.assertTrue(all(method == "GET" for method, _ in self.reassessment_reads))

    def _replay_from_new_workspace(self):
        # New workspace and run identity; the only committed state is on the PR.
        self.provider.complete.side_effect = AssertionError(
            "restart repeated inference"
        )
        self.reassessment_reads.clear()
        resumed = self.tmp / "resume"
        resumed.mkdir()
        (resumed / ".reviewsensei.yml").write_bytes(
            (self.tmp / ".reviewsensei.yml").read_bytes()
        )
        with (
            patch.object(self, "tmp", resumed),
            patch.object(self.pr, "run_id", 5003),
            patch.dict(os.environ, {"GITHUB_RUN_ID": "5003"}),
        ):
            return self._invoke_cli("issue_comment")

    def test_complete_exact_evidence_is_replayed_after_assessment_result_interrupt(
        self,
    ) -> None:
        self._interrupt_after_saved_result()
        code, result = self._replay_from_new_workspace()
        self.assertEqual((code, result["status"]), (0, "completed"), result)
        self.assertEqual(result["model_calls_started"], 0)
        self.provider.complete.assert_called_once()
        self.assertEqual(self.reassessment_reads, [])
        self.assertEqual(self._assessments(), {self.fingerprint})
        self.assertTrue(self.pr.review_threads[0]["isResolved"])
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
        )
        self.assertIsNotNone(result.get("approval_review_id"))

    def test_required_path_missing_from_verified_snapshot_holds_even_with_rest_patch(
        self,
    ) -> None:
        self.reassessment_base.pop(_PATH)
        self.reassessment_head.pop(_PATH)
        self.provider.complete.side_effect = AssertionError(
            "missing evidence reached provider"
        )
        code, result = self._invoke_cli("issue_comment")
        self.assertNotEqual(code, 0, result)
        self.assertEqual(result["diagnostic"], "v6_reassessment_diff_unverified")
        self.assertEqual(result["model_calls_started"], 0)
        self.provider.complete.assert_not_called()
        self._assert_withheld()

    def test_restart_after_the_base_advances_does_not_reuse_the_result(self) -> None:
        self._interrupt_after_saved_result()
        self.pull["base"]["sha"] = self.pr.base_sha = "5" * 40
        code, result = self._replay_from_new_workspace()
        self.assertNotEqual(code, 0, result)
        self.assertEqual(
            result["diagnostic"], "stale_unpublished_result_inputs_changed"
        )
        self.assertEqual(result["model_calls_started"], 0)
        self._assert_withheld()
        self.provider.complete.assert_called_once()
