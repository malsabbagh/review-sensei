"""Offline workflow coverage for text ranges that exceed the v6 review limit."""

from __future__ import annotations

import difflib
import hashlib
from dataclasses import replace
from typing import Any
from unittest.mock import patch

from review_sensei_github.review_guidance import unsupported_hunk_guidance
from review_sensei_github.v6_credential_matrix import WORKFLOW_READ_ONLY_SCOPES
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisError,
    prepare_v6_fresh_analysis_context,
    verify_expected_hunks_reviewed,
)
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
from tests.github.test_v6_one_writer_runner import HEAD_A, OWNER, PR_NUMBER, REPO
from tests.github.test_v6_restartable_batching_and_delivery import _DictGitTransport
from tests.github.test_v6_wave2b_integration import BASE_SHA, _Wave2BHarness


class V6UnsupportedHunkTests(_Wave2BHarness):
    def _install_git_and_provider(
        self, base: dict[str, str], head: dict[str, str]
    ) -> _DictGitTransport:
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
            pr_base_sha=BASE_SHA,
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
        return git_objects

    def test_partial_text_keeps_has_unsupported_with_reviewable_primary_ids(
        self,
    ) -> None:
        transport = self._install_git_and_provider(
            {"mixed.py": "value = 1\n"},
            {"mixed.py": "value = 2\n" + "X" * 270_000 + "\n"},
        )
        context = prepare_v6_fresh_analysis_context(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            workflow_token_transport=transport,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            policy_root=self.tmp,
        )
        (entry,) = context.inventory
        (pending,) = context.non_text_changes
        self.assertEqual(entry["disposition"], "partial_text")
        self.assertEqual(pending["disposition"], "unsupported")
        self.assertEqual(len(pending["hunk_ids"]), 1)
        self.assertTrue(context.all_expected_hunk_ids)
        self.assertTrue(
            set(pending["hunk_ids"]).isdisjoint(context.all_expected_hunk_ids)
        )
        self.assertTrue(context.has_unsupported)
        (gap,) = entry["unsupported_hunks"]
        parent = gap["parent_hunk_id"]
        admitted = context.all_expected_hunk_ids
        self.assertNotIn(parent, context.sub_hunks_by_parent)
        self.assertTrue(all(hid.startswith(parent + "#s") for hid in admitted))
        verify_expected_hunks_reviewed(context, admitted)
        # A parent receipt cannot replace a missing fragment, and the admitted
        # subset cannot certify the entire parent when it is requested.
        for expected, receipts in (
            (admitted, (parent, *admitted[1:])),
            ((parent,), admitted),
        ):
            with (
                self.subTest(expected=expected),
                self.assertRaises(V6FreshAnalysisError) as err,
            ):
                verify_expected_hunks_reviewed(
                    replace(context, all_expected_hunk_ids=expected), receipts
                )
            self.assertEqual(err.exception.diagnostic, "v6_batch_incomplete_coverage")

    def test_recovery_and_status_show_per_file_counts_from_the_saved_inventory(
        self,
    ) -> None:
        counts = {"a.py": 6, "b.py": 6, "c.py": 1}
        self._install_git_and_provider(
            {path: "value = 1\n" for path in counts},
            {
                path: "value = 2\n" + ("X" * 270_000 + "\n") * n
                for path, n in counts.items()
            },
        )

        class InterruptedAfterResult(BaseException):
            pass

        write = self.pr.handle_app

        def interrupt_after_result(call: dict[str, Any]) -> Any:
            response = write(call)
            if call["method"] == "POST" and any(
                isinstance(record, UnresolvedResultRecord)
                for record in extract_v6_record_markers(
                    (call.get("body") or {}).get("body", "")
                )
            ):
                raise InterruptedAfterResult()
            return response

        with (
            patch.object(self.pr, "handle_app", side_effect=interrupt_after_result),
            self.assertRaises(InterruptedAfterResult),
        ):
            self._invoke_cli("pull_request")
        self.assertFalse(self.pr.reviews)
        records = [
            r for c in self.pr.comments for r in extract_v6_record_markers(c["body"])
        ]
        (plan,) = (r for r in records if isinstance(r, BatchPlanRecord))
        (result,) = (r for r in records if isinstance(r, UnresolvedResultRecord))
        (envelope,) = result.findings_payload
        gaps = {
            row["path"]: row["unsupported_hunks"] for row in envelope["file_inventory"]
        }
        self.assertEqual({path: len(ranges) for path, ranges in gaps.items()}, counts)
        self.assertEqual(
            gaps,
            {row["path"]: row["unsupported_hunks"] for row in plan.non_text_changes},
        )
        self.assertEqual(
            plan.inventory_sha256, canonical_sha256(envelope["file_inventory"])
        )
        self.assertEqual(envelope["review_status"], "partial")

        self.provider.complete.reset_mock()
        code, replay = self._invoke_cli("pull_request")
        self.assertEqual(code, 0, replay)
        self.assertEqual(replay["model_calls_started"], 0)
        self.assertEqual(replay["check_conclusion"], "action_required")
        self.assertNotIn("approval_review_id", replay)
        self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])
        code, status = self._invoke_cli("issue_comment")
        self.assertEqual(code, 0, status)
        self.provider.complete.assert_not_called()
        latest_status = next(
            c["body"]
            for c in reversed(self.pr.comments)
            if "<!-- reviewsensei:command-reply op=" in c["body"]
        )
        for body in (self.pr.reviews[0]["body"], latest_status):
            self.assertIn(
                "The saved PR inventory lists all 13 unsupported ranges.", body
            )
            self.assertEqual(body.count("`@@ -"), 10)
            for path, shown in (("a.py", 6), ("b.py", 3), ("c.py", 1)):
                heading = (
                    f"<code>&quot;{path}&quot;</code> ({shown} of {counts[path]} shown)"
                )
                self.assertIn(heading, body)
                group = body.split(heading)[1].split("\n- ")[0]
                for gap in gaps[path][:shown]:
                    self.assertIn(
                        f"@@ -{gap['old_start']},{gap['old_count']} +{gap['new_start']},{gap['new_count']} @@",
                        group,
                    )

    def test_status_keeps_whole_file_uncertainty_after_media_acknowledgement(
        self,
    ) -> None:
        transport = self._install_git_and_provider(
            {"app.py": "old\n", "script.sh": "run\n", "old.txt": "moved\n"},
            {
                "app.py": "new\n",
                "script.sh": "run\n",
                "new.txt": "moved\n",
                "image.bin": "a\0b",
            },
        )
        for entry in transport.trees[HEAD_A, True]["tree"]:
            if entry["path"] == "script.sh":
                entry["mode"] = "100755"
        code, review = self._invoke_cli("pull_request")
        self.assertEqual(code, 0, review)
        self.assertEqual(review["check_conclusion"], "action_required")
        self.actor_permission = "maintain"

        def command(source_id: int, body: str) -> dict[str, Any]:
            self.source_comment.update(id=source_id, body=body)
            code, response = self._invoke_cli("issue_comment")
            self.assertEqual(code, 0, response)
            return response

        command(431, "@reviewsensei review status")
        before = next(
            c["body"]
            for c in reversed(self.pr.comments)
            if "<!-- reviewsensei:command-reply op=" in c["body"]
        )
        self.assertIn("1/1 complete, 0 remaining", before)
        self.assertIn(
            "- **Remaining files**: `image.bin`, `script.sh`", before.splitlines()
        )
        media = command(432, "@reviewsensei I reviewed the media files and I approve")
        self.assertEqual(media["check_conclusion"], "action_required")
        command(433, "@reviewsensei review status")
        after = next(
            c["body"]
            for c in reversed(self.pr.comments)
            if "<!-- reviewsensei:command-reply op=" in c["body"]
        )
        self.assertIn("- **Remaining files**: `script.sh`", after.splitlines())
        self.assertIn("**Media accepted**: `yes`", after)

    def test_status_shows_saved_ranges_when_no_text_fits_a_batch(self) -> None:
        self._install_git_and_provider(
            {}, {"generated.txt": ("X" * 270_000 + "\n") * 11}
        )
        code, review = self._invoke_cli("pull_request")
        self.assertEqual(code, 0, review)
        self.assertEqual(review["model_calls_started"], 0)
        self.assertEqual(review["check_conclusion"], "action_required")
        records = [
            r for c in self.pr.comments for r in extract_v6_record_markers(c["body"])
        ]
        self.assertFalse(any(isinstance(r, BatchPlanRecord) for r in records))
        (result,) = (r for r in records if isinstance(r, UnresolvedResultRecord))
        (entry,) = result.findings_payload[0]["file_inventory"]
        self.assertEqual(len(entry["unsupported_hunks"]), 11)
        code, status = self._invoke_cli("issue_comment")
        self.assertEqual(code, 0, status)
        body = next(
            c["body"]
            for c in reversed(self.pr.comments)
            if "<!-- reviewsensei:command-reply op=" in c["body"]
        )
        self.assertIn("0 planned", body)
        self.assertIn("- **Remaining files**: `generated.txt`", body.splitlines())
        self.assertIn("@@ -0,0 +1,1 @@", body)
        self.assertIn("The saved PR inventory lists all 11 unsupported ranges.", body)

    def test_status_reports_unknown_files_for_a_partial_review_without_verified_inventory(
        self,
    ) -> None:
        for source_id, metadata in (
            (431, {}),
            (
                432,
                {
                    "file_inventory": [
                        {"path": "previous.txt", "disposition": "unsupported"}
                    ],
                    "inventory_sha256": canonical_sha256([]),
                },
            ),
        ):
            with self.subTest(metadata=metadata):
                operation = f"partial-{source_id}"
                payload = (
                    {
                        "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
                        "review_status": "partial",
                        "review_body": "Partial review",
                        "event": "COMMENT",
                        "comments": [],
                        **metadata,
                    },
                )
                record = UnresolvedResultRecord(
                    record_id=f"result:{operation}",
                    operation_id=operation,
                    pr_head_sha=HEAD_A,
                    payload_sha256=canonical_sha256(payload),
                    findings_payload=payload,
                    required_evidence_digests=(),
                )
                self.pr.add_comment(format_v6_record_marker(record), is_app=True)
                self.source_comment.update(
                    id=source_id, body="@reviewsensei review status"
                )
                code, status = self._invoke_cli("issue_comment")
                self.assertEqual(code, 0, status)
                body = next(
                    c["body"]
                    for c in reversed(self.pr.comments)
                    if "<!-- reviewsensei:command-reply op=" in c["body"]
                )
                self.assertIn("Remaining files**: unknown", body)
                self.assertIn("partial review", body)
                self.assertNotIn("previous.txt", body)
                self.assertNotIn("approval_review_id", status)

    def test_preview_bounds_path_names_and_attributes_additional_files(self) -> None:
        gap = {"old_start": 0, "old_count": 0, "new_start": 1, "new_count": 1}
        inventory = [
            {"path": f"@file-{i}.py", "unsupported_hunks": [gap]} for i in range(12)
        ]
        for index in (0, -1):
            inventory[index]["unsupported_hunks"] = [
                gap,
                {**gap, "new_start": 2},
                {**gap, "new_start": 3},
            ]
        preview = unsupported_hunk_guidance(inventory)
        self.assertEqual(preview.count("<code>"), 10)
        self.assertEqual(preview.count("`@@ -"), 10)
        self.assertIn("&#64;file-0.py&quot;</code> (1 of 3 shown)", preview)
        self.assertNotIn("@file-", preview)
        self.assertIn("Showing 10 of 12 affected files.", preview)
        self.assertIn("Unlisted files account for 4 of the 16 ranges.", preview)
        self.assertIn(
            "The saved PR inventory lists all 16 unsupported ranges.", preview
        )

    def test_edited_renames_bind_gaps_and_receipts_to_the_destination(self) -> None:
        previous_paths = {
            "src/moved name.py": "old/first.py",
            "src/moved.py": "old/second.py",
        }
        long_line = "X" * 270_000
        # Most of each renamed file is unchanged and distinct from its sibling.
        tails = {path: f"# unchanged {path}\n" * 3_000 for path in previous_paths}
        transport = self._install_git_and_provider(
            {old: "value = 1\n" + tails[path] for path, old in previous_paths.items()},
            {path: f"value = 2\n{long_line}\n" + tail for path, tail in tails.items()},
        )
        patch_body = f"@@ -1 +1,2 @@\n-value = 1\n+value = 2\n+{long_line}\n"
        files = [
            {
                "filename": path,
                "previous_filename": old,
                "status": "renamed",
                "patch": patch_body,
            }
            for path, old in previous_paths.items()
        ]
        # Compare lists both renames but only returns the first raw diff. The
        # second must be reconstructed from the immutable old/new blobs.
        first = files[0]
        old, new = first["previous_filename"], first["filename"]
        diff = f"diff --git a/{old} b/{new}\nrename from {old}\nrename to {new}\n--- a/{old}\n+++ b/{new}\n{patch_body}"
        transport.compare_handler = lambda _path, headers: (
            200,
            {},
            diff
            if "v3.diff" in headers.get("Accept", "")
            else {"merge_base_commit": {"sha": BASE_SHA}, "files": files},
        )
        code, outcome = self._invoke_cli("pull_request")
        self.assertEqual(code, 0, outcome)
        self.assertEqual(outcome["check_conclusion"], "action_required")
        self.assertNotIn("approval_review_id", outcome)
        records = [
            r for c in self.pr.comments for r in extract_v6_record_markers(c["body"])
        ]
        (plan,) = (r for r in records if isinstance(r, BatchPlanRecord))
        (result,) = (r for r in records if isinstance(r, UnresolvedResultRecord))
        (envelope,) = result.findings_payload
        inventory = {row["path"]: row for row in envelope["file_inventory"]}
        pending = {row["path"]: row for row in plan.non_text_changes}
        reviewed = {
            hid
            for r in records
            if isinstance(r, BatchOutputRecord)
            for hid in r.hunk_ids_reviewed
        }
        self.assertEqual(inventory.keys(), previous_paths.keys())
        self.assertEqual(pending.keys(), previous_paths.keys())
        for path, previous in previous_paths.items():
            with self.subTest(path=path):
                row, gap_row = inventory[path], pending[path]
                self.assertEqual(
                    row["reason"],
                    "compare_reconciled" if path == new else "blob_unified_diff",
                )
                self.assertEqual(
                    (row["status"], row["disposition"], row["previous_path"]),
                    ("renamed", "partial_text", previous),
                )
                self.assertEqual(
                    (gap_row["disposition"], gap_row["previous_path"]),
                    ("unsupported", previous),
                )
                self.assertEqual(gap_row["unsupported_hunks"], row["unsupported_hunks"])
                (gap,) = row["unsupported_hunks"]
                (parent,) = row["hunk_ids"]
                self.assertTrue(parent.startswith(path + "#h"))
                self.assertEqual(gap["parent_hunk_id"], parent)
                self.assertTrue(any(hid.startswith(parent + "#s") for hid in reviewed))
                self.assertEqual(gap_row["hunk_ids"], [gap["hunk_id"]])
                self.assertNotIn(gap["hunk_id"], reviewed)

    def test_reviews_both_normal_hunks_and_withholds_approval_for_the_oversized_line(
        self,
    ) -> None:
        base = [f"setting_{i} = {i}" for i in range(1, 32)]
        head = base.copy()
        head[1] = "first_change = 22"
        head[15] = "oversized_setting = " + "X" * 270_000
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
        status = next(
            c["body"]
            for c in reversed(self.pr.comments)
            if "<!-- reviewsensei:command-reply op=" in c["body"]
        )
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
            {"a.py": "a = 2\n", "z.py": "X" * 270_000 + "\n"},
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
