"""Offline workflow coverage for text ranges that exceed the v6 review limit."""

from __future__ import annotations

import difflib
import hashlib
from typing import Any
from unittest.mock import patch

from review_sensei_github.v6_recovery_ledger import (
    BatchOutputRecord,
    BatchPlanRecord,
    MaintainerStateRecord,
    UnresolvedResultRecord,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
)

from review_sensei.models import ProviderResponse
from tests.test_v6_one_writer_runner import HEAD_A
from tests.test_v6_restartable_batching_and_delivery import _DictGitTransport
from tests.test_v6_wave2b_integration import BASE_SHA, _Wave2BHarness


class V6UnsupportedHunkTests(_Wave2BHarness):
    def _install_git_and_provider(
        self, base: dict[str, str], head: dict[str, str]
    ) -> None:
        blobs = {}
        trees = {}
        for ref, files in ((BASE_SHA, base), (HEAD_A, head)):
            entries = []
            for path, content in files.items():
                raw = content.encode()
                sha = hashlib.sha1(
                    f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False
                ).hexdigest()
                blobs[sha] = raw
                entries.append(
                    {"path": path, "type": "blob", "mode": "100644", "sha": sha}
                )
            trees[ref, True] = {"truncated": False, "tree": entries}

        # Serve GitHub's PR-wide Compare numbering as well as immutable trees/blobs.
        patches = []
        diffs = []
        for path in sorted(head):
            diff = list(
                difflib.unified_diff(
                    base.get(path, "").splitlines(),
                    head[path].splitlines(),
                    fromfile=f"a/{path}" if path in base else "/dev/null",
                    tofile=f"b/{path}",
                    lineterm="",
                )
            )
            patches.append(
                {
                    "filename": path,
                    "status": "modified" if path in base else "added",
                    "patch": "\n".join(diff[2:]),
                }
            )
            diffs.append(f"diff --git a/{path} b/{path}\n" + "\n".join(diff) + "\n")
        git_objects = _DictGitTransport(
            commits={},
            trees=trees,
            blobs=blobs,
            compare_handler=lambda _path, headers: (
                200,
                {},
                "".join(diffs)
                if "v3.diff" in headers.get("Accept", "")
                else {"merge_base_commit": {"sha": BASE_SHA}, "files": patches},
            ),
        )
        read_pr = self.pr.handle_wf

        def read(call: dict[str, Any]) -> Any:
            if "/git/" in call["path"] or "/compare/" in call["path"]:
                return git_objects.request(**call)
            return read_pr(call)

        self.sandbox.enter_context(patch.object(self.pr, "handle_wf", side_effect=read))
        self.provider.complete.return_value = ProviderResponse(
            text='{"summary":"Checked the supplied changes.","comments":[]}',
            provider="fixture",
        )
        self.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_fresh_analysis.default_registry",
                return_value=self.registry.return_value,
            )
        )

    def test_reviews_both_normal_hunks_and_withholds_approval_for_the_oversized_line(
        self,
    ) -> None:
        base = [f"setting_{i} = {i}" for i in range(1, 32)]
        head = base.copy()
        head[1] = "first_change = 22"
        head[15] = "oversized_setting = " + "X" * 70_000
        head[29] = "last_change = 300"
        self._install_git_and_provider(
            {"src/mixed.py": "\n".join(base) + "\n"},
            {"src/mixed.py": "\n".join(head) + "\n"},
        )
        # A coverage exception for this head but a different inventory cannot
        # accept this gap. A pre-plan head-only decision cannot accept it either.
        self.pr.add_comment(
            format_v6_record_marker(
                MaintainerStateRecord(
                    record_id="state:old-inventory",
                    operation_id="old-inventory",
                    pr_head_sha=HEAD_A,
                    paused=False,
                    actor="maintainer",
                    updated_at="2025-11-29T00:10:00Z",
                    accepted_coverage_heads=(HEAD_A, f"{HEAD_A}:{'e' * 64}"),
                )
            ),
            is_app=True,
        )
        rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(rc, 0, outcome)
        self.assertEqual(outcome["status"], "completed", outcome)
        prompts = "\n".join(
            call.args[0].prompt for call in self.provider.complete.call_args_list
        )
        self.assertIn("+first_change = 22", prompts)
        self.assertIn("+last_change = 300", prompts)
        self.assertIn("-setting_16 = 16", prompts)
        self.assertNotIn("oversized_setting", prompts)
        self.assertNotIn("X" * 100, prompts)
        self.assertEqual(outcome["check_conclusion"], "action_required", outcome)
        self.assertNotIn("approval_review_id", outcome)
        self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])

        records = [
            record
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
        ]
        (plan,) = (record for record in records if isinstance(record, BatchPlanRecord))
        (result,) = (
            record for record in records if isinstance(record, UnresolvedResultRecord)
        )
        (envelope,) = result.findings_payload
        self.assertEqual(envelope["review_status"], "partial")

        (file,) = envelope["file_inventory"]
        first, middle, last = file["hunk_ids"]
        self.assertEqual(file["disposition"], "partial_text")
        self.assertEqual(plan.inventory_sha256, canonical_sha256([file]))
        self.assertEqual(envelope["inventory_sha256"], plan.inventory_sha256)
        (pending,) = plan.non_text_changes
        self.assertEqual(pending["path"], "src/mixed.py")
        self.assertEqual(pending["unsupported_hunks"], file["unsupported_hunks"])
        (gap,) = pending["unsupported_hunks"]
        self.assertEqual(gap["parent_hunk_id"], middle)
        self.assertEqual(gap["reason"], "single-line-oversized")
        self.assertEqual(
            (gap["old_start"], gap["old_count"], gap["new_start"], gap["new_count"]),
            (16, 0, 16, 1),
        )
        self.assertEqual(pending["hunk_ids"], [gap["hunk_id"]])
        planned = [hid for b in plan.batches for hid in b["primary_hunk_ids"]]
        reviewed = [
            hid
            for output in records
            if isinstance(output, BatchOutputRecord)
            for hid in output.hunk_ids_reviewed
        ]
        self.assertCountEqual(planned, reviewed)
        self.assertTrue({first, last}.issubset(reviewed))
        self.assertTrue(any(hid.startswith(middle + "#s") for hid in reviewed))
        self.assertNotIn(middle, reviewed)
        self.assertNotIn(gap["hunk_id"], reviewed)
        self.assertNotIn("oversized_setting", str(records))
        review_body = self.pr.reviews[0]["body"]
        self.assertIn("human assessment", review_body)
        self.assertIn("src/mixed.py", review_body)
        self.assertIn("@@ -16,0 +16,1 @@", review_body)

        def command(source_id: int, body: str) -> dict[str, Any]:
            self.source_comment.update(id=source_id, body=body)
            code, response = self._invoke_cli("issue_comment")
            self.assertEqual(code, 0, response)
            return response

        self.actor_permission = "maintain"
        for source_id, body in (
            (431, "@reviewsensei verify"),
            (432, "@reviewsensei I reviewed the media files and I approve"),
        ):
            response = command(source_id, body)
            self.assertEqual(response["check_conclusion"], "action_required")
            self.assertNotIn("approval_review_id", response)
        command(433, "@reviewsensei review status")
        status = self.pr.comments[-1]["body"]
        self.assertIn(f"{len(plan.batches)}/{len(plan.batches)} complete", status)
        self.assertIn("human assessment", status)
        self.assertIn("@@ -16,0 +16,1 @@", status)
        self.assertNotIn("APPROVED", [r["state"] for r in self.pr.reviews])

        accepted = command(
            434,
            "@reviewsensei accept-coverage-uncertainty --reason "
            "Inspected the oversized addition on line 16 of the current head",
        )
        self.assertEqual(accepted["check_conclusion"], "success", accepted)
        self.assertEqual(accepted["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertEqual(self.pr.reviews[-1]["state"], "APPROVED")
        self.assertEqual(accepted["model_calls_started"], 0)
        updated_results = [
            r.findings_payload[0]["review_status"]
            for c in self.pr.comments
            for r in extract_v6_record_markers(c["body"])
            if isinstance(r, UnresolvedResultRecord)
            and "_v6_review_envelope" in r.findings_payload[0]
        ]
        self.assertEqual(set(updated_results), {"partial"})

    def test_second_compare_file_with_only_oversized_text_has_no_reviewed_ids(
        self,
    ) -> None:
        self._install_git_and_provider(
            {"a.py": "a = 1\n"},
            {"a.py": "a = 2\n", "z.py": "X" * 70_000 + "\n"},
        )
        code, outcome = self._invoke_cli("pull_request")
        self.assertEqual(code, 0, outcome)
        self.assertEqual(outcome["check_conclusion"], "action_required")
        records = [
            r for c in self.pr.comments for r in extract_v6_record_markers(c["body"])
        ]
        (plan,) = (r for r in records if isinstance(r, BatchPlanRecord))
        (pending,) = plan.non_text_changes
        (result,) = (r for r in records if isinstance(r, UnresolvedResultRecord))
        (envelope,) = result.findings_payload
        normal_file, oversized_file = envelope["file_inventory"]
        self.assertEqual(normal_file["reason"], "compare_reconciled")
        self.assertEqual(oversized_file["disposition"], "unsupported")
        self.assertEqual(
            oversized_file["hunk_ids"],
            [pending["unsupported_hunks"][0]["parent_hunk_id"]],
        )
        (output,) = (r for r in records if isinstance(r, BatchOutputRecord))
        self.assertEqual(list(output.hunk_ids_reviewed), normal_file["hunk_ids"])
        self.assertEqual(envelope["review_status"], "partial")
