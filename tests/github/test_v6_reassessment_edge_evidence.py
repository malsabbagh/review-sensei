"""Edge-case qualifications for exhaustive V6 reassessment evidence materialization."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from unittest.mock import patch

from review_sensei_github.errors import GitHubResponseTooLargeError
from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_fresh_analysis import (
    materialize_v6_reassessment_diffs,
    prepare_v6_fresh_analysis_context,
)
from review_sensei_github.v6_maintainer_commands import load_v6_maintainer_state
from review_sensei_github.v6_reassessment_evidence import (
    assess_group,
    quotes_changed_code,
)
from review_sensei_github.v6_recovery_ledger import (
    ReassessmentPartRecord,
    UnresolvedResultRecord,
    canonical_sha256,
    extract_v6_record_markers,
)
from review_sensei_github.v6_reply_reassessment import (
    V6PendingFinding,
    V6ReassessmentContext,
    load_v6_reassessment_context,
    reassess_v6_human_reply,
)

from review_sensei.errors import ReviewInputError
from review_sensei.models import ProviderRequest, ProviderResponse, ReviewComment
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    HEAD_A,
    OWNER,
    PR_NUMBER,
    REPO,
)
from tests.github.test_v6_restartable_batching_and_delivery import _DictGitTransport
from tests.github.test_v6_wave2b_integration import BASE_SHA, _Wave2BHarness

_NEW_BASE = "5" * 40
_HEAD_B = "e" * 40
_EXPLANATION = (
    "Verified the complete updated implementation and removed obsolete fallback path."
)


def _prompt_json(req: ProviderRequest) -> dict[str, Any]:
    return json.loads(req.prompt[req.prompt.index('{"head_sha":') :])


def _blob_sha(raw: bytes) -> str:
    return hashlib.sha1(
        f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False
    ).hexdigest()


class _EdgeEvidenceHarness(_Wave2BHarness):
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

    def setUp(self) -> None:
        super().setUp()
        self.enterContext(
            patch("socket.socket.connect", side_effect=AssertionError("offline"))
        )
        self.raw_base_blobs: dict[str, bytes] = {}
        self.raw_head_blobs: dict[str, bytes] = {}
        self.tree_mode_overrides: dict[tuple[str, str], tuple[str, str]] = {}
        self.oversized_blob_shas: set[str] = set()
        self.missing_blob_shas: set[str] = set()

        def build_transport(**_kwargs: Any) -> _DictGitTransport:
            trees: dict[tuple[str, bool], dict[str, Any]] = {}
            blobs: dict[str, bytes] = {}
            base_map: dict[str, bytes] = {
                path: text.encode("utf-8")
                for path, text in self.reassessment_base.items()
            }
            base_map.update(self.raw_base_blobs)
            head_map: dict[str, bytes] = {
                path: text.encode("utf-8")
                for path, text in self.reassessment_head.items()
            }
            head_map.update(self.raw_head_blobs)
            for ref, mapping in (
                (self.pull["base"]["sha"], base_map),
                (self.pull["head"]["sha"], head_map),
            ):
                entries = []
                for path, raw in mapping.items():
                    sha = _blob_sha(raw)
                    blobs[sha] = raw
                    mode, kind = self.tree_mode_overrides.get(
                        (ref, path), ("100644", "blob")
                    )
                    entries.append(
                        {"path": path, "type": kind, "mode": mode, "sha": sha}
                    )
                trees[ref, True] = {"truncated": False, "tree": entries}

            transport = _DictGitTransport(
                commits={},
                trees=trees,
                blobs=blobs,
                pr_base_sha=self.pull["base"]["sha"],
                pr_head_sha=self.pull["head"]["sha"],
                compare_handler=lambda *_: (
                    200,
                    {},
                    {
                        "merge_base_commit": {"sha": self.pull["base"]["sha"]},
                        "files": self.files,
                    },
                ),
            )
            original_request = transport.request

            def guarded_request(
                method: str,
                path: str,
                *,
                headers: dict[str, str] | None = None,
                body: Any = None,
                timeout_seconds: float | None = None,
            ) -> tuple[int, dict[str, str], Any]:
                for sha in self.oversized_blob_shas:
                    if path.endswith(f"/git/blobs/{sha}"):
                        raise GitHubResponseTooLargeError("blob exceeds limit")
                for sha in self.missing_blob_shas:
                    if path.endswith(f"/git/blobs/{sha}"):
                        return 404, {}, {"message": "Not Found"}
                return original_request(
                    method,
                    path,
                    headers=headers,
                    body=body,
                    timeout_seconds=timeout_seconds,
                )

            transport.request = guarded_request  # type: ignore[method-assign]
            transport.calls = self.reassessment_reads
            return transport

        self.enterContext(
            patch(
                "review_sensei_github.v6_pilot_runner.UrllibGitHubTransport",
                side_effect=build_transport,
            )
        )
        self._build_transport = build_transport


class RenameAndDeletionEdgeTests(_EdgeEvidenceHarness):
    def test_pure_rename_rejects_both_source_and_destination_even_with_forged_rest_patch(
        self,
    ) -> None:
        self.reassessment_base = {"old/module.py": "def stable():\n    return 1\n"}
        self.reassessment_head = {"new/module.py": "def stable():\n    return 1\n"}
        # Even if mutable REST files claim a modified patch, immutable trees prove pure rename.
        self.files = [
            {
                "filename": "new/module.py",
                "previous_filename": "old/module.py",
                "status": "modified",
                "patch": "@@ -1,2 +1,2 @@\n-def stable():\n+def forged():\n     return 1\n",
            }
        ]
        for target_path in ("new/module.py", "old/module.py"):
            with self.subTest(target_path=target_path):
                self.pr.comments.clear()
                self.pr.reviews.clear()
                self.pr.review_threads.clear()
                (fp,) = self._seed_review_envelope_and_thread(
                    comments=(
                        ReviewComment(
                            target_path,
                            None,
                            "Verify renamed module semantics.",
                            side="FILE",
                            needs_human=True,
                        ),
                    ),
                    suffix=target_path.replace("/", "_"),
                )
                self.source_comment.update(
                    id=710,
                    body=f"@reviewsensei reassess finding {fp} commit {HEAD_A}\n{_EXPLANATION}",
                )
                self.provider.complete.side_effect = AssertionError(
                    "pure rename should not invoke provider"
                )
                rc, result = self._invoke_cli("issue_comment")
                self.assertNotEqual(rc, 0, result)
                self.assertEqual(
                    result["diagnostic"], "v6_reassessment_diff_unverified"
                )
                self.assertEqual(result["model_calls_started"], 0)
                self.provider.complete.assert_not_called()

    def test_edited_rename_with_truncated_rest_patch_rebuilds_full_blob_diff_and_clears(
        self,
    ) -> None:
        prefix = [f"# unchanged line {i:03d} " + "é" * 200 + "\n" for i in range(45)]
        old_tail = "status = 'pending'\n"
        new_tail = "status = 'verified'\n"
        self.reassessment_base = {"old/worker.py": "".join(prefix) + old_tail}
        self.reassessment_head = {"new/worker.py": "".join(prefix) + new_tail}
        # Compare JSON supplies rename metadata, while its REST patch is truncated/opaque.
        self.files = [
            {
                "filename": "new/worker.py",
                "previous_filename": "old/worker.py",
                "status": "renamed",
                "patch": "@@ -1,1 +1,1 @@\n # truncated REST prefix",
            }
        ]
        (fp,) = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    "new/worker.py",
                    46,
                    "Verify the worker status transition.",
                    needs_human=True,
                ),
            )
        )
        self.source_comment.update(
            id=711,
            body=f"@reviewsensei reassess finding {fp} commit {HEAD_A}\n{_EXPLANATION}",
        )

        def reply(req: ProviderRequest) -> ProviderResponse:
            ref = _prompt_json(req)
            diff_text = ref["current_file_diffs"]["new/worker.py"]
            self.assertIn("diff --git a/old/worker.py b/new/worker.py", diff_text)
            self.assertIn("--- a/old/worker.py", diff_text)
            self.assertIn("+++ b/new/worker.py", diff_text)
            self.assertIn("+status = 'verified'", diff_text)
            self.assertNotIn("truncated REST prefix", diff_text)
            return ProviderResponse(
                provider="fixture",
                text=json.dumps(
                    {
                        "reply_body": "Verified status update across edited rename.",
                        "assessments": [
                            {
                                "fingerprint": fp,
                                "disposition": "addressed",
                                "rationale": "The edited rename sets status to verified.",
                                "reply_excerpt": _EXPLANATION,
                                "diff_excerpt": "+status = 'verified'",
                            }
                        ],
                    }
                ),
            )

        self.provider.complete.side_effect = reply
        rc, result = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, result)
        self.assertEqual(result["status"], "completed", result)
        self.assertEqual(result["model_calls_started"], 1)
        self.assertTrue(self.pr.review_threads[0]["isResolved"])
        state = load_v6_maintainer_state(
            self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
        )
        self.assertEqual(state.reassessed_fingerprints_for_head(HEAD_A), {fp})

    def test_edited_rename_rejects_stale_old_path_without_splitting_into_delete(
        self,
    ) -> None:
        self.reassessment_base = {"old/worker.py": "x = 1\n"}
        self.reassessment_head = {"new/worker.py": "x = 2\n"}
        self.files = [
            {
                "filename": "new/worker.py",
                "previous_filename": "old/worker.py",
                "status": "renamed",
                "patch": "@@ -1 +1 @@\n-x = 1\n+x = 2\n",
            }
        ]
        (fp,) = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    "old/worker.py",
                    None,
                    "Verify the old worker path.",
                    side="FILE",
                    needs_human=True,
                ),
            )
        )
        self.source_comment.update(
            id=712,
            body=f"@reviewsensei reassess finding {fp} commit {HEAD_A}\n{_EXPLANATION}",
        )
        self.provider.complete.side_effect = AssertionError(
            "suppressed rename source should not reach provider"
        )
        rc, result = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, result)
        self.assertEqual(result["diagnostic"], "v6_reassessment_diff_unverified")
        self.assertEqual(result["model_calls_started"], 0)

    def test_deleted_file_materializes_exact_removals_for_clearance_and_rejects_empty_delete(
        self,
    ) -> None:
        removed_lines = [f"legacy_entry_{i} = '{'z' * 120}'\n" for i in range(60)]
        self.reassessment_base = {"legacy/obsolete.py": "".join(removed_lines)}
        self.reassessment_head = {}
        # REST falsely claims modified + addition; immutable trees prove deletion.
        self.files = [
            {
                "filename": "legacy/obsolete.py",
                "status": "modified",
                "patch": "@@ -1 +1 @@\n+forged addition\n",
            }
        ]
        (fp,) = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    "legacy/obsolete.py",
                    60,
                    "Confirm legacy module is removed cleanly.",
                    side="LEFT",
                    needs_human=True,
                ),
            )
        )
        self.source_comment.update(
            id=713,
            body=f"@reviewsensei reassess finding {fp} commit {HEAD_A}\n{_EXPLANATION}",
        )
        witness = "-" + removed_lines[-1].rstrip("\n")
        self.assertTrue(quotes_changed_code(witness, f"@@ -1,1 +0,0 @@\n{witness}\n"))

        def reply(req: ProviderRequest) -> ProviderResponse:
            ref = _prompt_json(req)
            diff_text = ref["current_file_diffs"]["legacy/obsolete.py"]
            self.assertIn("+++ /dev/null", diff_text)
            self.assertIn(witness, diff_text)
            self.assertNotIn("forged addition", diff_text)
            return ProviderResponse(
                provider="fixture",
                text=json.dumps(
                    {
                        "reply_body": "Confirmed complete removal of legacy module.",
                        "assessments": [
                            {
                                "fingerprint": fp,
                                "disposition": "addressed",
                                "rationale": "The obsolete module was completely deleted.",
                                "reply_excerpt": _EXPLANATION,
                                "diff_excerpt": witness,
                            }
                        ],
                    }
                ),
            )

        self.provider.complete.side_effect = reply
        rc, result = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, result)
        self.assertEqual(result["model_calls_started"], 1)
        self.assertTrue(self.pr.review_threads[0]["isResolved"])

        # Empty 0-byte deleted file has no line-diff content and holds without inference.
        self.pr.comments.clear()
        self.pr.reviews.clear()
        self.pr.review_threads.clear()
        self.reassessment_base = {"legacy/empty.py": ""}
        self.reassessment_head = {}
        self.files = [{"filename": "legacy/empty.py", "status": "removed"}]
        (empty_fp,) = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    "legacy/empty.py",
                    None,
                    "Verify empty file deletion.",
                    side="FILE",
                    needs_human=True,
                ),
            ),
            suffix="empty-delete",
        )
        self.source_comment.update(
            id=714,
            body=f"@reviewsensei reassess finding {empty_fp} commit {HEAD_A}\n{_EXPLANATION}",
        )
        self.provider.complete.side_effect = AssertionError("must not call provider")
        rc, empty_result = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, empty_result)
        self.assertEqual(empty_result["diagnostic"], "v6_reassessment_diff_unverified")
        self.assertEqual(empty_result["model_calls_started"], 0)


class BinaryMissingOpaqueEdgeTests(_EdgeEvidenceHarness):
    def test_binary_blobs_nul_and_invalid_utf8_hold_without_inference(self) -> None:
        for label, raw_bytes in (
            ("nul_byte", b"PNG\x00\x01\x02binary"),
            ("invalid_utf8", b"\x80\xff\xfe\xfd"),
        ):
            with self.subTest(label=label):
                self.pr.comments.clear()
                self.pr.reviews.clear()
                self.pr.review_threads.clear()
                self.reassessment_base = {
                    "src/a.py": "def check(data):\n    return data\n"
                }
                self.reassessment_head = {
                    "src/a.py": "def check(data):\n    if len(data) > MAX_SIZE: raise ValueError('too big')\n    return data\n"
                }
                self.raw_base_blobs = {}
                self.raw_head_blobs = {"assets/data.bin": raw_bytes}
                self.files = [
                    {
                        "filename": "src/a.py",
                        "status": "modified",
                        "patch": "@@ -1,2 +1,3 @@\n def check(data):\n+    if len(data) > MAX_SIZE: raise ValueError('too big')\n     return data\n",
                    },
                    {
                        "filename": "assets/data.bin",
                        "status": "added",
                        "patch": "+forged text patch for binary file",
                    },
                ]
                (fp,) = self._seed_review_envelope_and_thread(
                    comments=(
                        ReviewComment(
                            "src/a.py",
                            2,
                            "Verify size check and binary asset together.",
                            needs_human=True,
                        ),
                    ),
                    suffix=label,
                )
                self.source_comment.update(
                    id=720,
                    body=(
                        f"@reviewsensei reassess finding {fp} commit {HEAD_A}\n"
                        f'{_EXPLANATION}\nEvidence paths: ["assets/data.bin"]'
                    ),
                )
                self.provider.complete.side_effect = AssertionError(
                    "binary path must block before inference"
                )
                rc, result = self._invoke_cli("issue_comment")
                self.assertNotEqual(rc, 0, result)
                self.assertEqual(
                    result["diagnostic"], "v6_reassessment_diff_unverified"
                )
                self.assertEqual(result["model_calls_started"], 0)
                self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertNotIn("APPROVED", [r["state"] for r in self.pr.reviews])

    def test_opaque_and_unreadable_immutable_sources_hold_without_rest_fallback(
        self,
    ) -> None:
        for mode, expected_diag in (
            ("oversized_blob", "v6_reassessment_diff_unverified"),
            ("missing_blob", "v6_diff_inventory_incomplete"),
            ("mode_change_only", "v6_reassessment_diff_unverified"),
            ("symlink_mode", "v6_reassessment_diff_unverified"),
            ("submodule_mode", "v6_reassessment_diff_unverified"),
            ("unchanged_content", "v6_reassessment_diff_unverified"),
            ("missing_path", "v6_reassessment_diff_unverified"),
        ):
            with self.subTest(mode=mode):
                self.pr.comments.clear()
                self.pr.reviews.clear()
                self.pr.review_threads.clear()
                self.oversized_blob_shas.clear()
                self.missing_blob_shas.clear()
                self.tree_mode_overrides.clear()
                self.raw_base_blobs.clear()
                self.raw_head_blobs.clear()
                self.reassessment_base = {"src/opaque.py": "value = 1\n"}
                self.reassessment_head = {"src/opaque.py": "value = 2\n"}
                self.files = [
                    {
                        "filename": "src/opaque.py",
                        "status": "modified",
                        "patch": "@@ -1 +1 @@\n-value = 1\n+value = 2\n",
                    }
                ]
                head_sha = _blob_sha(b"value = 2\n")
                if mode == "oversized_blob":
                    self.oversized_blob_shas.add(head_sha)
                elif mode == "missing_blob":
                    self.missing_blob_shas.add(head_sha)
                elif mode == "mode_change_only":
                    self.reassessment_head["src/opaque.py"] = "value = 1\n"
                    self.tree_mode_overrides[(HEAD_A, "src/opaque.py")] = (
                        "100755",
                        "blob",
                    )
                elif mode == "symlink_mode":
                    self.tree_mode_overrides[(HEAD_A, "src/opaque.py")] = (
                        "120000",
                        "blob",
                    )
                elif mode == "submodule_mode":
                    self.tree_mode_overrides[(HEAD_A, "src/opaque.py")] = (
                        "160000",
                        "commit",
                    )
                elif mode == "unchanged_content":
                    self.reassessment_head["src/opaque.py"] = "value = 1\n"
                elif mode == "missing_path":
                    self.reassessment_base = {}
                    self.reassessment_head = {}

                (fp,) = self._seed_review_envelope_and_thread(
                    comments=(
                        ReviewComment(
                            "src/opaque.py",
                            None,
                            "Verify opaque file change.",
                            side="FILE",
                            needs_human=True,
                        ),
                    ),
                    suffix=mode,
                )
                self.source_comment.update(
                    id=721,
                    body=f"@reviewsensei reassess finding {fp} commit {HEAD_A}\n{_EXPLANATION}",
                )
                self.provider.complete.side_effect = AssertionError(
                    f"{mode} must not reach provider"
                )
                rc, result = self._invoke_cli("issue_comment")
                self.assertNotEqual(rc, 0, result)
                self.assertEqual(result["diagnostic"], expected_diag)
                self.assertEqual(result["model_calls_started"], 0)

    def test_opaque_rest_null_patch_is_recovered_from_blobs_but_rejected_without_immutable(
        self,
    ) -> None:
        self.reassessment_base = {"src/a.py": "def check(data):\n    return data\n"}
        self.reassessment_head = {
            "src/a.py": (
                "def check(data):\n"
                "    if len(data) > MAX_SIZE: raise ValueError('too big')\n"
                "    return data\n"
            )
        }
        # REST omits patch (null) as GitHub does for large/opaque responses.
        self.files = [{"filename": "src/a.py", "status": "modified", "patch": None}]
        (fp,) = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    "src/a.py",
                    2,
                    "Verify size check when REST patch is null.",
                    needs_human=True,
                ),
            )
        )
        # Without materialize (live PR fallback), opaque REST patch holds before inference.
        ctx_live = load_v6_reassessment_context(
            http=self.http,
            token="fixture",
            repository=self.slug,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            human_reply="@sensei " + _EXPLANATION,
            include_published_reviews=False,
        )
        self.assertEqual(dict(ctx_live.file_diffs), {})
        provider_guard = self.provider
        provider_guard.complete.side_effect = AssertionError("must not call")
        live_outcome = reassess_v6_human_reply(
            provider=provider_guard, context=ctx_live
        )
        self.assertEqual(live_outcome.provider_calls, 0)
        self.assertEqual(
            live_outcome.assessments[0].diagnostic, "v6_reassessment_diff_unverified"
        )
        self.assertEqual(live_outcome.remaining_pending_fingerprints, (fp,))

        # With immutable Git materialization, the exact blob diff succeeds.
        self.source_comment.update(
            id=722,
            body=f"@reviewsensei reassess finding {fp} commit {HEAD_A}\n{_EXPLANATION}",
        )
        self.provider.complete.side_effect = lambda _req: ProviderResponse(
            provider="fixture",
            text=json.dumps(
                {
                    "reply_body": "Recovered full blob diff despite null REST patch.",
                    "assessments": [
                        {
                            "fingerprint": fp,
                            "disposition": "addressed",
                            "rationale": "The blob diff shows the MAX_SIZE guard.",
                            "reply_excerpt": _EXPLANATION,
                            "diff_excerpt": "+    if len(data) > MAX_SIZE: raise ValueError('too big')",
                        }
                    ],
                }
            ),
        )
        rc, result = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, result)
        self.assertEqual(result["model_calls_started"], 1)
        self.assertTrue(self.pr.review_threads[0]["isResolved"])


class IndivisibleGiantGroupTests(_EdgeEvidenceHarness):
    def _giant_unique_lines(self, count: int = 4500) -> str:
        return "".join(
            hashlib.sha256(f"unique-{i}".encode()).hexdigest() + "\n"
            for i in range(count)
        )

    def test_single_giant_line_and_multi_file_atomic_group_with_giant_file_stay_pending(
        self,
    ) -> None:
        # 1) Single line > 256 KiB cannot fit even after dictionary encoding.
        # 2) Normal file + indivisible giant unique-line file via Evidence paths.
        cases = (
            (
                "single_giant_line",
                {"src/giant.py": "payload = '" + "x" * 300_000 + "'\n"},
                (),
            ),
            (
                "atomic_group_with_giant",
                {
                    "src/a.py": "def check(data):\n    if len(data) > MAX_SIZE: raise ValueError('too big')\n    return data\n",
                    "src/giant.py": self._giant_unique_lines(),
                },
                ("src/giant.py",),
            ),
        )
        for label, head_files, extra_paths in cases:
            with self.subTest(label=label):
                self.pr.comments.clear()
                self.pr.reviews.clear()
                self.pr.review_threads.clear()
                self.reassessment_base = {p: "old = 1\n" for p in head_files}
                self.reassessment_head = head_files
                self.files = [
                    {"filename": p, "status": "modified", "patch": None}
                    for p in head_files
                ]
                primary_path = "src/a.py" if extra_paths else "src/giant.py"
                (fp,) = self._seed_review_envelope_and_thread(
                    comments=(
                        ReviewComment(
                            primary_path,
                            None,
                            "Verify giant atomic evidence.",
                            side="FILE",
                            needs_human=True,
                        ),
                    ),
                    suffix=label,
                )
                extra_line = (
                    f"\nEvidence paths: {json.dumps(list(extra_paths))}"
                    if extra_paths
                    else ""
                )
                self.source_comment.update(
                    id=730,
                    body=f"@reviewsensei reassess finding {fp} commit {HEAD_A}\n{_EXPLANATION}{extra_line}",
                )
                self.provider.complete.side_effect = AssertionError(
                    "indivisible giant group must not dispatch guessed prefixes"
                )
                rc, result = self._invoke_cli("issue_comment")
                self.assertNotEqual(rc, 0, result)
                self.assertEqual(
                    result["diagnostic"], "v6_reassessment_diff_does_not_fit"
                )
                self.assertEqual(result["model_calls_started"], 0)
                state = load_v6_maintainer_state(
                    self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
                )
                self.assertEqual(state.reassessed_fingerprints_for_head(HEAD_A), set())

    def test_multi_finding_atomic_context_never_partially_clears_when_one_file_is_giant(
        self,
    ) -> None:
        small = V6PendingFinding(
            "a" * 64, "src/small.py", "Verify small helper.", line=1
        )
        giant = V6PendingFinding(
            "b" * 64, "src/giant.py", "Verify giant module.", line=1
        )
        context = V6ReassessmentContext(
            head_sha=HEAD_A,
            base_sha=BASE_SHA,
            pending_findings=(small, giant),
            file_diffs={
                "src/small.py": "@@ -1 +1 @@\n-x = 1\n+x = 2\n",
                "src/giant.py": "@@ -0,0 +1,4500 @@\n"
                + "".join(
                    "+" + hashlib.sha256(str(i).encode()).hexdigest() + "\n"
                    for i in range(4500)
                ),
            },
            human_reply="@sensei " + _EXPLANATION,
            immutable_evidence=True,
        )
        self.provider.complete.side_effect = AssertionError("must not invoke provider")
        with self.assertRaises(ReviewInputError) as exc_ctx:
            reassess_v6_human_reply(provider=self.provider, context=context)
        self.assertEqual(
            exc_ctx.exception.diagnostic, "v6_reassessment_diff_does_not_fit"
        )
        self.provider.complete.assert_not_called()

    def test_multipart_preflight_budget_exhaustion_never_spends_on_prefix(self) -> None:
        # Dictionary encoding fits in 48 KiB, but _pieces requires > 2 calls.
        repeated_lines = "\n".join(
            f"+repeated validation line {i % 10} " + "é" * 90 for i in range(400)
        )
        patches = {
            "src/a.py": "@@ -0,0 +1,400 @@\n" + repeated_lines + "\n",
        }
        for max_calls, max_bytes, expected_diag in (
            (2, 10**7, "provider_call_limit"),
            (20, 50_000, "prompt_budget"),
        ):
            with (
                self.subTest(expected_diag=expected_diag),
                self.assertRaises(ReviewInputError) as exc_ctx,
            ):
                assess_group(
                    head=HEAD_A,
                    base=BASE_SHA,
                    findings=[{"fingerprint": "a" * 64, "path": "src/a.py"}],
                    reply=_EXPLANATION,
                    patches=patches,
                    limit=48 * 1024,
                    available_calls=max_calls,
                    available_bytes=max_bytes,
                    dispatch=lambda *_: self.fail("preflight must not dispatch prefix"),
                )
            self.assertEqual(exc_ctx.exception.diagnostic, expected_diag)

    def test_fair_turn_defers_indivisible_giant_without_prefixes_and_assesses_normal_sibling(
        self,
    ) -> None:
        giant_text = self._giant_unique_lines()
        self.reassessment_base = {
            "src/giant.py": "old = 1\n",
            "src/a.py": "def check(data):\n    return data\n",
        }
        self.reassessment_head = {
            "src/giant.py": giant_text,
            "src/a.py": (
                "def check(data):\n"
                "    if len(data) > MAX_SIZE: raise ValueError('too big')\n"
                "    return data\n"
            ),
        }
        self.files = [
            {"filename": "src/giant.py", "status": "modified", "patch": None},
            {"filename": "src/a.py", "status": "modified", "patch": None},
        ]
        fp_giant, fp_small = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    "src/giant.py",
                    None,
                    "Verify giant module.",
                    side="FILE",
                    needs_human=True,
                ),
                ReviewComment(
                    "src/a.py",
                    2,
                    "Verify small size guard.",
                    needs_human=True,
                ),
            )
        )
        self.source_comment.update(id=731, body="@sensei " + _EXPLANATION)

        def reply(req: ProviderRequest) -> ProviderResponse:
            ref = _prompt_json(req)
            self.assertEqual(
                [f["fingerprint"] for f in ref["pending_findings"]], [fp_small]
            )
            self.assertNotIn("src/giant.py", ref["current_file_diffs"])
            return ProviderResponse(
                provider="fixture",
                text=json.dumps(
                    {
                        "reply_body": "Cleared the small finding while deferring the giant module.",
                        "assessments": [
                            {
                                "fingerprint": fp_small,
                                "disposition": "addressed",
                                "rationale": "MAX_SIZE check added in src/a.py.",
                                "reply_excerpt": _EXPLANATION,
                                "diff_excerpt": "+    if len(data) > MAX_SIZE: raise ValueError('too big')",
                            }
                        ],
                    }
                ),
            )

        self.provider.complete.side_effect = reply
        rc, result = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, result)
        self.assertEqual(result["model_calls_started"], 1)
        self.assertTrue(self.pr.review_threads[0]["isResolved"])
        self.assertNotIn("APPROVED", [r["state"] for r in self.pr.reviews])
        turns = [
            row.findings_payload[0]["reassessment"]
            for c in self.pr.comments
            for row in extract_v6_record_markers(c["body"])
            if isinstance(row, UnresolvedResultRecord)
            and "progress" in row.findings_payload[0].get("reassessment", {})
        ]
        (turn,) = turns
        self.assertEqual(turn["cleared_fingerprints"], [fp_small])
        self.assertEqual(turn["remaining_pending_fingerprints"], [fp_giant])
        self.assertEqual(turn["assessments"][0]["fingerprint"], fp_giant)
        self.assertEqual(
            turn["assessments"][0]["diagnostic"], "v6_reassessment_diff_does_not_fit"
        )
        self.assertFalse(turn["progress"]["deferred"])


class RebaseAndBaseAdvanceTests(_EdgeEvidenceHarness):
    def test_targeted_reassessment_rejects_base_advance_without_reads_or_inference(
        self,
    ) -> None:
        (fp,) = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment("src/a.py", 2, "Verify size guard.", needs_human=True),
            )
        )
        self.pull["base"]["sha"] = self.pr.base_sha = _NEW_BASE
        self.source_comment.update(
            id=740,
            body=f"@reviewsensei reassess finding {fp} commit {HEAD_A}\n{_EXPLANATION}",
        )
        self.provider.complete.side_effect = AssertionError("must not call provider")
        rc, result = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, result)
        self.assertEqual(
            result["diagnostic"], "v6_reassessment_target_inventory_unverified"
        )
        self.assertEqual(result["model_calls_started"], 0)
        self.assertEqual(self.reassessment_reads, [])
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertNotIn("APPROVED", [r["state"] for r in self.pr.reviews])

    def test_rebase_to_new_head_invalidates_prior_target_and_prior_head_receipts(
        self,
    ) -> None:
        (fp_a,) = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment("src/a.py", 2, "Verify size guard.", needs_human=True),
            )
        )
        # Rebase changes head SHA from HEAD_A to _HEAD_B.
        self.pull["head"]["sha"] = self.pr.head_sha = _HEAD_B
        self.provider.complete.side_effect = AssertionError("must not call provider")

        # 1) Command targeting the old head_sha fails as stale before runner entry.
        self.source_comment.update(
            id=741,
            body=f"@reviewsensei reassess finding {fp_a} commit {HEAD_A}\n{_EXPLANATION}",
        )
        rc_stale, stale_result = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc_stale, 0, stale_result)
        self.assertIn("v6_reassessment_target_stale", str(stale_result))

        # 2) Even once the coordinator tracks the rebased head _HEAD_B, targeting
        # HEAD_A's finding before a _HEAD_B review exists holds without inference.
        self.store.live_head_sha = _HEAD_B
        self.source_comment.update(
            id=742,
            body=f"@reviewsensei reassess finding {fp_a} commit {_HEAD_B}\n{_EXPLANATION}",
        )
        rc_unverified, unverified_result = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc_unverified, 0, unverified_result)
        self.assertEqual(
            unverified_result["diagnostic"],
            "v6_reassessment_target_inventory_unverified",
        )
        self.assertEqual(unverified_result["model_calls_started"], 0)

        # 3) On a clean _HEAD_B coordinator/PR slot after a fresh _HEAD_B review lands:
        # HEAD_A's finding (if absent from _HEAD_B) fails as not_pending, and any
        # prior HEAD_A clearance/receipt never auto-clears a rebased _HEAD_B finding.
        self.pr.comments.clear()
        self.pr.reviews.clear()
        self.pr.review_threads.clear()
        self.pull["head"]["sha"] = self.pr.head_sha = HEAD_A
        self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment("src/a.py", 2, "Verify size guard.", needs_human=True),
            ),
            review_head=HEAD_A,
            suffix="head-a-prior",
        )
        self.pull["head"]["sha"] = self.pr.head_sha = _HEAD_B
        self.store = type(self.store)(clock=lambda: self.now, pr=self.pr)
        self.store.live_head_sha = _HEAD_B
        self.coordinator.opener = self.store.opener
        self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    "src/b.py", 2, "Verify rebased token check.", needs_human=True
                ),
            ),
            review_head=_HEAD_B,
            suffix="head-b",
        )
        self.source_comment.update(
            id=743,
            body=f"@reviewsensei reassess finding {fp_a} commit {_HEAD_B}\n{_EXPLANATION}",
        )
        rc_old_fp, old_fp_result = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc_old_fp, 0, old_fp_result)
        self.assertEqual(
            old_fp_result["diagnostic"], "v6_reassessment_target_not_pending"
        )
        self.assertEqual(old_fp_result["model_calls_started"], 0)

        # Even if HEAD_A had an accepted clearance for fp_a and _HEAD_B re-raises the
        # same finding comment, load_v6_reassessment_context on _HEAD_B keeps it pending.
        from review_sensei_github.v6_recovery_ledger import (
            MaintainerStateRecord,
            format_v6_record_marker,
        )

        self.pr.add_comment(
            format_v6_record_marker(
                MaintainerStateRecord(
                    record_id="state:head-a-clear",
                    operation_id="op-head-a-clear",
                    pr_head_sha=HEAD_A,
                    paused=False,
                    actor="maintainer",
                    updated_at="2026-11-29T00:05:00Z",
                    reassessed_human_fingerprints=(fp_a,),
                )
            ),
            is_app=True,
        )
        self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment("src/a.py", 2, "Verify size guard.", needs_human=True),
            ),
            review_head=_HEAD_B,
            suffix="head-b-same-comment",
        )
        ctx_b = load_v6_reassessment_context(
            http=self.http,
            token="fixture",
            repository=self.slug,
            pull_request=PR_NUMBER,
            head_sha=_HEAD_B,
            include_published_reviews=False,
        )
        self.assertEqual([f.fingerprint for f in ctx_b.pending_findings], [fp_a])

    def test_checkpointed_targeted_part_journal_refuses_after_base_advances(
        self,
    ) -> None:
        large_a = (
            "new " + "ϐ" * 91 + "\n"
        ) * 400 + "if len(data) > MAX_SIZE: raise ValueError('too big')\n"
        large_b = (
            "new " + "δ" * 91 + "\n"
        ) * 400 + "if not token: raise ValueError('missing token')\n"
        self.reassessment_base = {
            "src/a.py": ("old " + "α" * 91 + "\n") * 400 + "return data\n",
            "src/b.py": ("old " + "β" * 91 + "\n") * 400 + "return token\n",
        }
        self.reassessment_head = {"src/a.py": large_a, "src/b.py": large_b}
        self.files = [
            {"filename": "src/a.py", "status": "modified", "patch": None},
            {"filename": "src/b.py", "status": "modified", "patch": None},
        ]
        (fp,) = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    "src/a.py", 2, "Verify joint contract.", needs_human=True
                ),
            )
        )
        self.source_comment.update(
            id=743,
            body=(
                f"@reviewsensei reassess finding {fp} commit {HEAD_A}\n"
                f'{_EXPLANATION}\nEvidence paths: ["src/b.py"]'
            ),
        )

        class StopAfterCheckpoint(BaseException):
            pass

        def part_responder(req: ProviderRequest) -> ProviderResponse:
            ref = _prompt_json(req)
            return ProviderResponse(
                provider="fixture",
                text=json.dumps(
                    {
                        "piece_sha256": ref["piece_sha256"],
                        "coverage": "checked",
                        "read_excerpt": ref["exact_patch_part"][:48],
                        "observation": "needs_joint",
                    }
                ),
            )

        self.provider.complete.side_effect = part_responder
        original_app = self.pr.handle_app

        def interrupt_at_cursor(call: dict[str, Any]) -> Any:
            out = original_app(call)
            body = (call.get("body") or {}).get("body", "")
            markers = [
                r
                for r in extract_v6_record_markers(body, strict=False)
                if isinstance(r, ReassessmentPartRecord)
            ]
            if call["method"] == "PATCH" and any(
                r.record_id.endswith(":cursor")
                and r.part_payload.get("pending") is None
                and len(r.part_payload.get("confirmed", [])) >= 1
                for r in markers
            ):
                raise StopAfterCheckpoint()
            return out

        with (
            patch.object(self.pr, "handle_app", side_effect=interrupt_at_cursor),
            self.assertRaises(StopAfterCheckpoint),
        ):
            self._invoke_cli("issue_comment")
        prior_calls = self.provider.complete.call_count
        self.assertGreaterEqual(prior_calls, 1)

        # Now base advances before the rerun executes; prior part journal must not resume.
        self.pull["base"]["sha"] = self.pr.base_sha = _NEW_BASE
        self.provider.complete.side_effect = AssertionError(
            "stale part journal must not call provider after base advance"
        )
        with (
            patch.object(self.pr, "run_attempt", 2),
            patch.dict(os.environ, {"GITHUB_RUN_ATTEMPT": "2"}),
        ):
            rc, rerun = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, rerun)
        self.assertEqual(
            rerun["diagnostic"], "v6_reassessment_target_inventory_unverified"
        )
        self.assertEqual(rerun["model_calls_started"], 0)
        self.assertEqual(self.provider.complete.call_count, prior_calls)
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertNotIn("APPROVED", [r["state"] for r in self.pr.reviews])

    def test_fair_turn_progress_invalidated_when_base_advances_on_large_queue(
        self,
    ) -> None:
        comments = tuple(
            ReviewComment(
                "src/a.py",
                None,
                f"Verify queue item {i:02d}.",
                side="FILE",
                needs_human=True,
            )
            for i in range(22)
        )
        ids = self._seed_review_envelope_and_thread(comments=comments)
        self.source_comment.update(id=744, body="@sensei " + _EXPLANATION)

        def first_turn(req: ProviderRequest) -> ProviderResponse:
            ref = _prompt_json(req)
            rows = [
                {
                    "fingerprint": f["fingerprint"],
                    "disposition": "addressed"
                    if f["fingerprint"] == ids[0]
                    else "unresolved",
                    "rationale": "Checked the MAX_SIZE guard for item 0.",
                    "reply_excerpt": _EXPLANATION,
                    "diff_excerpt": "+    if len(data) > MAX_SIZE: raise ValueError('too big')",
                }
                for f in ref["pending_findings"]
            ]
            return ProviderResponse(
                provider="fixture",
                text=json.dumps(
                    {
                        "reply_body": "Assessed first fair-turn window.",
                        "assessments": rows,
                    }
                ),
            )

        self.provider.complete.side_effect = first_turn
        rc, out = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, out)
        self.assertEqual(out["model_calls_started"], 1)

        # Base advances; next reply cannot continue the old BASE_SHA queue.
        self.pull["base"]["sha"] = self.pr.base_sha = _NEW_BASE
        self.source_comment.update(id=745, body="@sensei " + _EXPLANATION)
        self.provider.complete.side_effect = AssertionError("must not reuse queue")
        rc2, out2 = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc2, 0, out2)
        self.assertEqual(out2["diagnostic"], "v6_reassessment_queue_unverified")
        self.assertEqual(out2["model_calls_started"], 0)


class ImmutableEvidenceViewConsistencyTests(_EdgeEvidenceHarness):
    def test_full_untargeted_targeted_and_broader_views_materialize_identical_diffs(
        self,
    ) -> None:
        # Mix modified, edited-rename, and deleted files; REST Compare patches are
        # truncated/missing so all views reconstruct from the same immutable blobs.
        self.reassessment_base = {
            "src/a.py": "def check(data):\n    return data\n",
            "old/b.py": "def validate(token):\n    return token\n",
            "src/removed.py": "dead_code = True\n",
        }
        self.reassessment_head = {
            "src/a.py": (
                "def check(data):\n"
                "    if len(data) > MAX_SIZE: raise ValueError('too big')\n"
                "    return data\n"
            ),
            "new/b.py": (
                "def validate(token):\n"
                "    if not token: raise ValueError('missing token')\n"
                "    return token\n"
            ),
        }
        self.files = [
            {"filename": "src/a.py", "status": "modified", "patch": None},
            {
                "filename": "new/b.py",
                "previous_filename": "old/b.py",
                "status": "renamed",
                "patch": "@@ -1 +1 @@\n # truncated",
            },
            {"filename": "src/removed.py", "status": "removed", "patch": None},
        ]
        transport = self._build_transport()
        with TemporaryDirectory() as policy_dir:
            (Path(policy_dir) / ".reviewsensei.yml").write_text(
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\n",
                encoding="utf-8",
            )
            fresh = prepare_v6_fresh_analysis_context(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                workflow_token_transport=transport,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                policy_root=Path(policy_dir),
            )
        from review_sensei.diff import analyze_diff

        fresh_records = {
            rec.canonical_path: rec.text
            for batch in fresh.planned_batches
            for rec in analyze_diff(batch.diff_text).file_records
        }
        self.assertEqual(set(fresh_records), {"src/a.py", "new/b.py", "src/removed.py"})

        common_kwargs: dict[str, Any] = {
            "workflow_token_transport": transport,
            "owner": OWNER,
            "repo": REPO,
            "base_sha": BASE_SHA,
            "head_sha": HEAD_A,
            "event": GitHubEventKind.ISSUE_COMMENT,
            "visibility": RepositoryVisibility.PUBLIC,
            "granted_scopes": WORKFLOW_READ_ONLY_SCOPES,
        }
        full_reassess = materialize_v6_reassessment_diffs(
            required_paths=("src/a.py", "new/b.py", "src/removed.py"), **common_kwargs
        )
        targeted_b = materialize_v6_reassessment_diffs(
            required_paths=("new/b.py",), **common_kwargs
        )
        broader_a_b = materialize_v6_reassessment_diffs(
            required_paths=("src/a.py", "new/b.py"), **common_kwargs
        )
        self.assertEqual(full_reassess, fresh_records)
        self.assertEqual(targeted_b["new/b.py"], full_reassess["new/b.py"])
        self.assertEqual(broader_a_b["src/a.py"], full_reassess["src/a.py"])
        self.assertEqual(broader_a_b["new/b.py"], full_reassess["new/b.py"])

        # Verify end-to-end targeted & broader CLI receipts bind the exact same digests.
        (fp_a,) = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    "src/a.py",
                    2,
                    "Verify size check with renamed validator.",
                    needs_human=True,
                ),
            )
        )
        self.source_comment.update(
            id=750,
            body=(
                f"@reviewsensei reassess finding {fp_a} commit {HEAD_A}\n"
                f'{_EXPLANATION}\nEvidence paths: ["new/b.py"]'
            ),
        )

        def joint_reply(req: ProviderRequest) -> ProviderResponse:
            ref = _prompt_json(req)
            self.assertEqual(ref["literal_patches"], broader_a_b)
            return ProviderResponse(
                provider="fixture",
                text=json.dumps(
                    {
                        "group_sha256": ref["group_sha256"],
                        "reply_body": "Verified both src/a.py and renamed new/b.py.",
                        "assessments": [
                            {
                                "fingerprint": fp_a,
                                "disposition": "addressed",
                                "rationale": "Both src/a.py and new/b.py enforce input guards.",
                                "reply_excerpt": _EXPLANATION,
                                "diff_excerpt": "+    if len(data) > MAX_SIZE: raise ValueError('too big')",
                                "path_witnesses": {
                                    "src/a.py": "+    if len(data) > MAX_SIZE: raise ValueError('too big')",
                                    "new/b.py": "+    if not token: raise ValueError('missing token')",
                                },
                            }
                        ],
                    }
                ),
            )

        self.provider.complete.side_effect = joint_reply
        rc, out = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, out)
        self.assertEqual(out["model_calls_started"], 1)
        receipts = [
            row.findings_payload[0]["reassessment"]
            for c in self.pr.comments
            for row in extract_v6_record_markers(c["body"], strict=False)
            if isinstance(row, UnresolvedResultRecord)
            and row.operation_id.endswith("issue_reply:750")
        ]
        (receipt,) = receipts
        self.assertEqual(
            receipt["target"]["file_evidence_sha256"],
            canonical_sha256(["src/a.py", full_reassess["src/a.py"]]),
        )
        self.assertEqual(
            dict(receipt["assessments"][0]["path_witnesses"]),
            {
                "src/a.py": "+    if len(data) > MAX_SIZE: raise ValueError('too big')",
                "new/b.py": "+    if not token: raise ValueError('missing token')",
            },
        )
        # Untargeted reply must never inherit Evidence paths: metadata as additive scope.
        self.assertFalse(
            load_v6_reassessment_context(
                http=self.http,
                token="fixture",
                repository=self.slug,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                human_reply=f'{_EXPLANATION}\nEvidence paths: ["new/b.py"]',
                include_published_reviews=False,
            ).pending_findings
        )
