"""Regression tests for Issue #244: reassessment diff anchor parity with fresh review."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from unittest.mock import patch

from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_fresh_analysis import (
    materialize_v6_reassessment_diffs,
    prepare_v6_fresh_analysis_context,
)
from review_sensei_github.v6_recovery_ledger import (
    UnresolvedResultRecord,
    extract_v6_record_markers,
)

from review_sensei.diff import analyze_diff
from review_sensei.models import ProviderRequest, ProviderResponse, ReviewComment
from review_sensei.primary_diff_planner import compute_hunk_id
from tests.github.test_v6_one_writer_runner import HEAD_A, OWNER, PR_NUMBER, REPO
from tests.github.test_v6_reassessment_edge_evidence import (
    _EXPLANATION,
    _EdgeEvidenceHarness,
    _prompt_json,
)
from tests.github.test_v6_wave2b_integration import BASE_SHA

_ORDERS_BASE = "def process_order():\n    record()\n    save()\n    record()\n"
_ORDERS_HEAD = "def process_order():\n    save()\n    record()\n    save()\n"
_CONTROL_BASE = (
    "def compute():\n    first_value = 1\n    second_value = 2\n"
    "    return first_value + second_value\n"
)
_CONTROL_HEAD = (
    "def compute():\n    first_value = 1\n    second_value = 3\n"
    "    return first_value + second_value\n"
)
_ORDERS_WITNESS = "-    record()\n     save()\n     record()\n+    save()"
_CONTROL_WITNESS = "+    second_value = 3"
_REAL_GIT_HUNK_ID = "orders.py#h1:1,4+1,4:37fdda6ebbdbb911"
_DIFFLIB_HUNK_ID = "orders.py#h1:1,4+1,4:bce71da91ef795d8"


# Captured from real Git diff output for the exact synthetic base/head texts
# above (and unrelated.py: a = 1 -> a = 2). Keep the recorded Git rendering
# as an independent anchor oracle even in compatibility lanes without git on PATH.
_GIT_DIFF = """diff --git a/control.py b/control.py
index f9b380a..eab52f7 100644
--- a/control.py
+++ b/control.py
@@ -1,4 +1,4 @@
 def compute():
     first_value = 1
-    second_value = 2
+    second_value = 3
     return first_value + second_value
diff --git a/orders.py b/orders.py
index e895969..24f7720 100644
--- a/orders.py
+++ b/orders.py
@@ -1,4 +1,4 @@
 def process_order():
-    record()
     save()
     record()
+    save()
"""
_UNRELATED_GIT_DIFF = """diff --git a/unrelated.py b/unrelated.py
index 1337a53..e7cabca 100644
--- a/unrelated.py
+++ b/unrelated.py
@@ -1 +1 @@
-a = 1
+a = 2
"""


def _compare_file_entries(full_diff: str) -> list[dict[str, Any]]:
    """Build GitHub Compare JSON ``files`` entries from real ``git diff`` output."""

    entries: list[dict[str, Any]] = []
    for rec in analyze_diff(full_diff).file_records:
        path = rec.canonical_path or rec.old_path or ""
        hunk_start = rec.text.index("@@ ")
        entries.append(
            {
                "filename": path,
                "status": "modified",
                "patch": rec.text[hunk_start:],
            }
        )
    return entries


def _hunk_id_for(diff_text: str, path: str) -> str:
    rec = analyze_diff(diff_text).file_records[0]
    return compute_hunk_id(path, rec.hunks[0])


def _assert_orders_git_anchors(testcase: Any, orders_diff: str) -> None:
    analysis = analyze_diff(orders_diff)
    testcase.assertEqual(analysis.deleted_lines.get("orders.py"), frozenset({2}))
    testcase.assertEqual(analysis.changed_lines.get("orders.py"), frozenset({4}))
    hunk_id = _hunk_id_for(orders_diff, "orders.py")
    testcase.assertEqual(hunk_id, _REAL_GIT_HUNK_ID)
    testcase.assertNotEqual(hunk_id, _DIFFLIB_HUNK_ID)
    # Verify line 4 (`    save()`) is marked as added (`+`), not unchanged context.
    hunk_lines = [
        line for line in orders_diff.splitlines() if not line.startswith("---")
    ]
    body_lines = hunk_lines[hunk_lines.index("@@ -1,4 +1,4 @@") + 1 :]
    testcase.assertEqual(
        body_lines,
        [
            " def process_order():",
            "-    record()",
            "     save()",
            "     record()",
            "+    save()",
        ],
    )


def _assert_control_anchors(testcase: Any, control_diff: str) -> None:
    analysis = analyze_diff(control_diff)
    testcase.assertEqual(analysis.deleted_lines.get("control.py"), frozenset({3}))
    testcase.assertEqual(analysis.changed_lines.get("control.py"), frozenset({3}))


class V6ReassessmentDiffAnchorTests(_EdgeEvidenceHarness):
    def _configure_compare_diff(
        self,
        *,
        v3_diff_response: tuple[int, Mapping[str, str], Any] | None,
    ) -> list[tuple[str, Mapping[str, str]]]:
        compare_calls: list[tuple[str, Mapping[str, str]]] = []
        base_builder = getattr(self, "_root_build_transport", self._build_transport)
        self._root_build_transport = base_builder

        def build_with_compare(**kwargs: Any) -> Any:
            transport = base_builder(**kwargs)
            original_compare = transport.compare_handler

            def compare_handler(
                path: str, headers: Mapping[str, str]
            ) -> tuple[int, Mapping[str, str], Any]:
                compare_calls.append((path, dict(headers)))
                accept = next(
                    (v for k, v in headers.items() if k.lower() == "accept"), ""
                )
                if accept == "application/vnd.github.v3.diff":
                    if v3_diff_response is not None:
                        return v3_diff_response
                    return 406, {}, {"message": "Not Acceptable"}
                assert original_compare is not None
                return original_compare(path, headers)

            transport.compare_handler = compare_handler
            return transport

        self._build_transport = build_with_compare
        patcher = patch(
            "review_sensei_github.v6_pilot_runner.UrllibGitHubTransport",
            side_effect=build_with_compare,
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        return compare_calls

    def _materialize(self, paths: tuple[str, ...]) -> dict[str, str]:
        return materialize_v6_reassessment_diffs(
            workflow_token_transport=self._build_transport(),
            owner=OWNER,
            repo=REPO,
            base_sha=BASE_SHA,
            head_sha=HEAD_A,
            required_paths=paths,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
        )

    def test_repeated_lines_match_across_fresh_ordinary_targeted_and_grouped_reassessment(
        self,
    ) -> None:
        self.reassessment_base = {
            "orders.py": _ORDERS_BASE,
            "control.py": _CONTROL_BASE,
        }
        self.reassessment_head = {
            "orders.py": _ORDERS_HEAD,
            "control.py": _CONTROL_HEAD,
        }
        full_diff = _GIT_DIFF
        self.files = _compare_file_entries(full_diff)
        compare_calls = self._configure_compare_diff(
            v3_diff_response=(200, {}, full_diff)
        )

        # Fresh review baseline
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
                workflow_token_transport=self._build_transport(),
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                policy_root=Path(policy_dir),
            )
        fresh_records = {
            rec.canonical_path: rec.text
            for batch in fresh.planned_batches
            for rec in analyze_diff(batch.diff_text).file_records
        }
        self.assertEqual(set(fresh_records), {"orders.py", "control.py"})
        _assert_orders_git_anchors(self, fresh_records["orders.py"])
        _assert_control_anchors(self, fresh_records["control.py"])
        self.assertTrue(
            any(
                h.get("Accept") == "application/vnd.github.v3.diff"
                for _, h in compare_calls
            )
        )

        # Direct materialization matches fresh review byte-for-byte
        reassessed_both = self._materialize(("orders.py", "control.py"))
        reassessed_orders = self._materialize(("orders.py",))
        self.assertEqual(reassessed_both, fresh_records)
        self.assertEqual(reassessed_orders["orders.py"], fresh_records["orders.py"])

        # Seed inline findings on orders.py line 4 and control.py line 3
        fp_orders, fp_control = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    "orders.py",
                    4,
                    "Verify final save() order after record().",
                    needs_human=True,
                ),
                ReviewComment(
                    "control.py",
                    3,
                    "Verify updated y value in compute().",
                    needs_human=True,
                ),
            )
        )

        # 1. Ordinary (untargeted) reassessment
        captured_ordinary: list[dict[str, Any]] = []
        self.source_comment.update(
            id=801,
            body=f"@reviewsensei {_EXPLANATION}",
        )

        def ordinary_reply(req: ProviderRequest) -> ProviderResponse:
            ref = _prompt_json(req)
            captured_ordinary.append(ref)
            return ProviderResponse(
                provider="fixture",
                text=json.dumps(
                    {
                        "reply_body": "Verified orders.py line 4 and control.py line 3.",
                        "assessments": [
                            {
                                "fingerprint": fp_orders,
                                "disposition": "addressed",
                                "rationale": "Line 4 explicitly adds save() after record().",
                                "reply_excerpt": _EXPLANATION,
                                "diff_excerpt": "+    save()",
                            },
                            {
                                "fingerprint": fp_control,
                                "disposition": "addressed",
                                "rationale": "Line 3 updates y from 2 to 3 as intended.",
                                "reply_excerpt": _EXPLANATION,
                                "diff_excerpt": _CONTROL_WITNESS,
                            },
                        ],
                    }
                ),
            )

        self.provider.complete.side_effect = ordinary_reply
        rc, out = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(captured_ordinary), 1)
        ordinary_diffs = captured_ordinary[0]["current_file_diffs"]
        self.assertEqual(ordinary_diffs["orders.py"], fresh_records["orders.py"])
        self.assertEqual(ordinary_diffs["control.py"], fresh_records["control.py"])
        _assert_orders_git_anchors(self, ordinary_diffs["orders.py"])
        _assert_control_anchors(self, ordinary_diffs["control.py"])

        # Re-seed clean threads for single-target reassessment
        self.pr.comments.clear()
        self.pr.reviews.clear()
        self.pr.review_threads.clear()
        fp_orders, _ = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    "orders.py",
                    4,
                    "Verify final save() order after record().",
                    needs_human=True,
                ),
                ReviewComment(
                    "control.py",
                    3,
                    "Verify updated y value in compute().",
                    needs_human=True,
                ),
            ),
            suffix="targeted",
        )

        # 2. Single-target reassessment
        captured_targeted: list[dict[str, Any]] = []
        self.source_comment.update(
            id=802,
            body=(
                f"@reviewsensei reassess finding {fp_orders} commit {HEAD_A}\n"
                f"{_EXPLANATION}"
            ),
        )

        def targeted_reply(req: ProviderRequest) -> ProviderResponse:
            ref = _prompt_json(req)
            captured_targeted.append(ref)
            return ProviderResponse(
                provider="fixture",
                text=json.dumps(
                    {
                        "reply_body": "Verified targeted finding on orders.py line 4.",
                        "assessments": [
                            {
                                "fingerprint": fp_orders,
                                "disposition": "addressed",
                                "rationale": "Line 4 explicitly adds save() after record().",
                                "reply_excerpt": _EXPLANATION,
                                "diff_excerpt": "+    save()",
                            }
                        ],
                    }
                ),
            )

        self.provider.complete.side_effect = targeted_reply
        rc_t, out_t = self._invoke_cli("issue_comment")
        self.assertEqual(rc_t, 0, out_t)
        self.assertEqual(len(captured_targeted), 1)
        targeted_diffs = captured_targeted[0]["current_file_diffs"]
        self.assertEqual(set(targeted_diffs), {"orders.py"})
        self.assertEqual(targeted_diffs["orders.py"], fresh_records["orders.py"])
        _assert_orders_git_anchors(self, targeted_diffs["orders.py"])

        # Re-seed clean threads for grouped reassessment
        self.pr.comments.clear()
        self.pr.reviews.clear()
        self.pr.review_threads.clear()
        fp_orders, _ = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    "orders.py",
                    4,
                    "Verify final save() order after record().",
                    needs_human=True,
                ),
                ReviewComment(
                    "control.py",
                    3,
                    "Verify updated y value in compute().",
                    needs_human=True,
                ),
            ),
            suffix="grouped",
        )

        # 3. Grouped reassessment (Evidence paths joins control.py with orders.py)
        captured_grouped: list[dict[str, Any]] = []
        self.source_comment.update(
            id=803,
            body=(
                f"@reviewsensei reassess finding {fp_orders} commit {HEAD_A}\n"
                f'{_EXPLANATION}\nEvidence paths: ["control.py"]'
            ),
        )

        def grouped_reply(req: ProviderRequest) -> ProviderResponse:
            ref = _prompt_json(req)
            captured_grouped.append(ref)
            return ProviderResponse(
                provider="fixture",
                text=json.dumps(
                    {
                        "group_sha256": ref["group_sha256"],
                        "reply_body": "Verified orders.py line 4 together with control.py line 3.",
                        "assessments": [
                            {
                                "fingerprint": fp_orders,
                                "disposition": "addressed",
                                "rationale": "Line 4 adds save() after record(), paired with control.py line 3.",
                                "reply_excerpt": _EXPLANATION,
                                "diff_excerpt": _ORDERS_WITNESS,
                                "path_witnesses": {
                                    "orders.py": _ORDERS_WITNESS,
                                    "control.py": _CONTROL_WITNESS,
                                },
                            }
                        ],
                    }
                ),
            )

        self.provider.complete.side_effect = grouped_reply
        rc_g, out_g = self._invoke_cli("issue_comment")
        self.assertEqual(rc_g, 0, out_g)
        self.assertEqual(len(captured_grouped), 1)
        grouped_patches = captured_grouped[0]["literal_patches"]
        self.assertEqual(grouped_patches["orders.py"], fresh_records["orders.py"])
        self.assertEqual(grouped_patches["control.py"], fresh_records["control.py"])
        _assert_orders_git_anchors(self, grouped_patches["orders.py"])
        _assert_control_anchors(self, grouped_patches["control.py"])

        # Confirm receipt recorded the clearance on the grouped run
        receipts = [
            row.findings_payload[0]["reassessment"]
            for c in self.pr.comments
            for row in extract_v6_record_markers(c["body"], strict=False)
            if isinstance(row, UnresolvedResultRecord)
            and row.operation_id.endswith("issue_reply:803")
        ]
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0]["assessments"][0]["disposition"], "addressed")

    def _fresh_records(self) -> dict[str, str]:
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
                workflow_token_transport=self._build_transport(),
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                policy_root=Path(policy_dir),
            )
        return {
            str(rec.canonical_path): rec.text
            for batch in fresh.planned_batches
            for rec in analyze_diff(batch.diff_text).file_records
        }

    def test_compare_fallback_matches_fresh_review_for_missing_v3_or_patch(
        self,
    ) -> None:
        self.reassessment_base = {
            "orders.py": _ORDERS_BASE,
            "control.py": _CONTROL_BASE,
            "unrelated.py": "a = 1\n",
        }
        self.reassessment_head = {
            "orders.py": _ORDERS_HEAD,
            "control.py": _CONTROL_HEAD,
            "unrelated.py": "a = 2\n",
        }
        all_entries = _compare_file_entries(_GIT_DIFF + _UNRELATED_GIT_DIFF)
        cases = (
            ("unavailable", None, (406, {}, {"message": "Not Acceptable"}), True),
            ("missing_unrelated_patch", "unrelated.py", None, False),
            ("missing_pending_patch", "orders.py", None, False),
            # A successful partial v3.diff response omits the pending orders path.
            (
                "partial_v3",
                None,
                (200, {}, _GIT_DIFF.split("diff --git a/orders.py")[0]),
                True,
            ),
        )
        for label, missing, response, expect_v3 in cases:
            with self.subTest(case=label):
                self.files = [
                    {**entry, "patch": None} if entry["filename"] == missing else entry
                    for entry in all_entries
                ]
                calls = self._configure_compare_diff(v3_diff_response=response)
                fresh = self._fresh_records()
                diffs = self._materialize(("orders.py", "control.py"))
                self.assertEqual(
                    diffs, {path: fresh[path] for path in ("orders.py", "control.py")}
                )
                self.assertEqual(
                    self._materialize(("orders.py",)), {"orders.py": fresh["orders.py"]}
                )
                self.assertEqual(
                    any(
                        h.get("Accept") == "application/vnd.github.v3.diff"
                        for _, h in calls
                    ),
                    expect_v3,
                )
                self.assertEqual(
                    _hunk_id_for(diffs["orders.py"], "orders.py"), _DIFFLIB_HUNK_ID
                )
                _assert_control_anchors(self, diffs["control.py"])

    def test_tampered_or_truncated_compare_patch_falls_back_to_authoritative_blobs(
        self,
    ) -> None:
        self.reassessment_base = {
            "orders.py": _ORDERS_BASE,
            "control.py": _CONTROL_BASE,
        }
        self.reassessment_head = {
            "orders.py": _ORDERS_HEAD,
            "control.py": _CONTROL_HEAD,
        }
        full_diff = _GIT_DIFF
        real_entries = _compare_file_entries(full_diff)

        cases = (
            (
                "truncated_json_patch",
                [
                    {
                        **entry,
                        "patch": "@@ -1,2 +1,2 @@\n def process_order():\n-    record()\n",
                    }
                    if entry["filename"] == "orders.py"
                    else entry
                    for entry in real_entries
                ],
                None,
            ),
            (
                "wrong_header_coordinate",
                [
                    {
                        **entry,
                        "patch": entry["patch"].replace(
                            "@@ -1,4 +1,4 @@", "@@ -1,4 +2,4 @@"
                        ),
                    }
                    if entry["filename"] == "orders.py"
                    else entry
                    for entry in real_entries
                ],
                None,
            ),
            (
                "tampered_v3_diff_and_json_patch_drop_changed_line",
                [
                    {
                        **entry,
                        "patch": "@@ -1,4 +1,3 @@\n def process_order():\n-    record()\n     save()\n     record()\n",
                    }
                    if entry["filename"] == "orders.py"
                    else entry
                    for entry in real_entries
                ],
                (
                    200,
                    {},
                    full_diff.replace("@@ -1,4 +1,4 @@", "@@ -1,4 +1,3 @@").replace(
                        "+    save()\n", ""
                    ),
                ),
            ),
            (
                "malformed_json_patch_syntax",
                [
                    {**entry, "patch": "@@ not a hunk header @@\n+oops\n"}
                    if entry["filename"] == "orders.py"
                    else entry
                    for entry in real_entries
                ],
                None,
            ),
        )

        for label, files, v3_response in cases:
            with self.subTest(case=label):
                self.files = files
                self._configure_compare_diff(v3_diff_response=v3_response)
                diffs = self._materialize(("orders.py", "control.py"))
                # Control file retains authoritative Git anchors.
                _assert_control_anchors(self, diffs["control.py"])
                # Rejected Compare patch for orders.py falls back to authoritative
                # blob_lines.unified_diff (never drops a line or accepts tampered patch).
                orders_analysis = analyze_diff(diffs["orders.py"])
                self.assertEqual(
                    orders_analysis.changed_lines.get("orders.py"), frozenset({2})
                )
                self.assertEqual(
                    orders_analysis.deleted_lines.get("orders.py"), frozenset({4})
                )
                self.assertEqual(
                    _hunk_id_for(diffs["orders.py"], "orders.py"), _DIFFLIB_HUNK_ID
                )
                self.assertIn("+    save()", diffs["orders.py"])
                self.assertIn("-    record()", diffs["orders.py"])
