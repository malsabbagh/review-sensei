"""Exercise discovery context requests through the automatic v6-run CLI."""

from __future__ import annotations

import difflib
import hashlib
import json
import unittest
from dataclasses import replace
from functools import partial
from unittest.mock import patch

from review_sensei_github import v6_pilot_runner
from review_sensei_github.v6_fresh_analysis import (
    _targeted_diff_evidence,
    prepare_v6_fresh_analysis_context,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchOutputRecord,
    extract_v6_record_markers,
)

from review_sensei.diff import analyze_diff
from review_sensei.discovery_work import _targeted_work_fits
from review_sensei.errors import ReviewInputError
from review_sensei.evidence import EvidenceRecord, EvidenceSnapshot, patch_diff
from review_sensei.models import ProviderResponse, ReviewRequest
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.validation import DEFAULT_TOTAL_WORK_BUDGET
from tests.qualify_v6_installed_convergence import POLICY
from tests.test_v6_wave2b_integration import BASE_SHA, HEAD_A, _Wave2BHarness
from tests.v6_qualification_provider import install


def request_for(path: str, *, reference: str = "app.py") -> dict:
    return {
        "context_requests": [
            {
                "kind": "joint",
                "reference": reference,
                "required_paths": [path],
                "reason": "Check the units used by the caller.",
            }
        ]
    }


class V6TargetedDiffEvidenceTests(_Wave2BHarness):
    def setUp(self):
        super().setUp()
        self.prompts = []
        self.reads_at_dispatch = []
        self.decisions = []
        self.reassessment_base = {
            "app.py": "price = cents\n",
            "units.py": "cents = 1\n",
            "notes.txt": "other old\n",
            "unchanged.txt": "UNREQUESTED_UNCHANGED_BYTES\n",
        }
        self.reassessment_head = {
            **self.reassessment_base,
            "app.py": "price = cents * 100\n",
            "units.py": "cents = 100\n",
            "notes.txt": "UNRELATED_DIFF_BYTES\n",
        }
        self.files = [
            {
                "filename": path,
                "status": "modified",
                "patch": "".join(
                    list(
                        difflib.unified_diff(
                            self.reassessment_base[path].splitlines(True),
                            self.reassessment_head[path].splitlines(True),
                        )
                    )[2:]
                ),
            }
            for path in self.reassessment_head
            if self.reassessment_head[path] != self.reassessment_base[path]
        ]
        self.policy = self.tmp / ".reviewsensei.yml"
        self.policy.write_text(POLICY)
        git = v6_pilot_runner.UrllibGitHubTransport()
        original = self.pr.handle_wf

        def read(call):
            if "/compare/" in call["path"] or "/git/" in call["path"]:
                return git.request(**call)
            return original(call)

        self.pr.handle_wf = read
        # Force ordinary small files into separate outer batches with the real planner.
        self.sandbox.enter_context(
            patch.object(
                v6_pilot_runner,
                "prepare_v6_fresh_analysis_context",
                partial(prepare_v6_fresh_analysis_context, batch_max_files=1),
            )
        )
        install(self.sandbox, {}, self.decisions)

    def run_review(self, replies):
        responses = iter(replies)

        def respond(request):
            self.prompts.append(request.prompt)
            self.reads_at_dispatch.append(tuple(self.reassessment_reads))
            output = {"summary": "Reviewed.", "comments": []}
            if "+price = cents * 100" in request.prompt:
                output.update(next(responses))
            return ProviderResponse(json.dumps(output), "ollama")

        with patch.object(OllamaProvider, "complete", side_effect=respond):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertIsNone(next(responses, None), outcome)
        return rc, outcome

    def test_sibling_diff_informs_a_blocker_without_credit_for_the_sibling(self):
        finding = {
            "path": "app.py",
            "line": 1,
            "blocking": True,
            "severity": "high",
            "body": "The caller multiplies cents twice.",
        }
        rc, outcome = self.run_review(
            [request_for("units.py"), {"comments": [finding]}]
        )
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertIsNone(outcome.get("approval_review_id"))
        self.assertEqual([e["kind"] for e in self.decisions], ["infer_decision"])
        self.assertEqual(
            len(self.prompts), 4
        )  # Three primary batches plus one evidence wave.
        first, bridge = self.prompts[:2]
        self.assertNotIn("+cents = 100", first)
        self.assertIn("+cents = 100", bridge)
        self.assertNotIn("UNRELATED_DIFF_BYTES", bridge)
        self.assertNotIn("UNREQUESTED_UNCHANGED_BYTES", bridge)
        self.assertIn(HEAD_A, bridge)
        self.assertIn(BASE_SHA, bridge)
        unit_diff = "diff --git a/units.py b/units.py\n--- a/units.py\n+++ b/units.py\n@@ -1 +1 @@\n-cents = 1\n+cents = 100\n"
        self.assertIn(hashlib.sha256(unit_diff.encode()).hexdigest(), bridge)
        self.assertEqual(self.reads_at_dispatch[0], self.reads_at_dispatch[1])
        self.assertTrue(
            any("multiplies cents twice" in r["body"] for r in self.pr.reviews)
        )
        self.assertEqual(self.pr.check_runs[-1]["conclusion"], "failure")
        outputs = [
            r
            for c in self.pr.comments
            for r in extract_v6_record_markers(c["body"])
            if isinstance(r, BatchOutputRecord)
        ]
        self.assertEqual(len(outputs), 3)
        self.assertTrue(all(len(r.hunk_ids_reviewed) == 1 for r in outputs))
        self.assertEqual(len({r.hunk_ids_reviewed[0] for r in outputs}), 3)
        self.assertEqual(
            sum(r.provider_calls for r in outputs),
            len(self.prompts) + len(self.decisions),
        )

    def test_denied_request_can_recover_with_a_literal_approved_alternative(self):
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review(
                [request_for("unchanged.txt"), request_for("units.py"), {}]
            )
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertIn("replace each request", self.prompts[1])
        self.assertIn("app.py, notes.txt, units.py", self.prompts[1])
        self.assertNotIn("unchanged.txt", self.prompts[1])
        self.assertNotIn("Check the units used by the caller.", self.prompts[1])
        self.assertIn("+cents = 100", self.prompts[2])
        self.assertEqual(len(set(self.reads_at_dispatch[:3])), 1)
        self.assertTrue(
            all("UNREQUESTED_UNCHANGED_BYTES" not in p for p in self.prompts)
        )
        raw = self.reassessment_head["unchanged.txt"].encode()
        oid = hashlib.sha1(
            f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False
        ).hexdigest()
        self.assertFalse(
            any(path.endswith("/" + oid) for _, path in self.reassessment_reads)
        )
        self.assertNotIn("unchanged.txt", str(logs.output))
        self.assertEqual(len(self.pr.reviews), 2)
        self.assertEqual(self.pr.reviews[-1]["state"], "APPROVED")
        self.assertEqual(self.pr.reviews[-1]["commit_id"], HEAD_A)
        ids = (
            [r["id"] for r in self.pr.reviews],
            [c["id"] for c in self.pr.check_runs],
        )
        rc, replay = self.run_review([])
        self.assertEqual((rc, replay["model_calls_started"]), (0, 0), replay)
        self.assertEqual(
            ids,
            ([r["id"] for r in self.pr.reviews], [c["id"] for c in self.pr.check_runs]),
        )

    def check_denial(self, last_reply):
        with self.assertLogs("review_sensei.execution") as logs:
            _, outcome = self.run_review([request_for("unchanged.txt"), last_reply])
        self.assertEqual(len(self.prompts), 2, outcome)
        self.assertEqual(self.reads_at_dispatch[0], self.reads_at_dispatch[1])
        self.assertTrue(
            all("UNREQUESTED_UNCHANGED_BYTES" not in p for p in self.prompts)
        )
        self.assertIsNone(outcome.get("approval_review_id"))
        self.assertNotEqual(outcome["status"], "completed")
        self.assertFalse(any(r.get("state") == "APPROVED" for r in self.pr.reviews))
        self.assertFalse(self.decisions)
        self.assertIn('"reason":"scope_request_out_of_scope"', str(logs.output))
        self.assertNotIn("unchanged.txt", str(logs.output))

    def test_repeated_denial_stays_incomplete(self):
        self.check_denial(request_for("unchanged.txt"))

    def test_dropping_denied_request_stays_incomplete(self):
        self.check_denial({})

    def test_correction_retains_already_approved_parts_of_the_request(self):
        mixed = request_for("unchanged.txt")
        mixed["context_requests"][0]["required_paths"].append("units.py")
        with self.assertLogs("review_sensei.execution"):
            _, outcome = self.run_review([mixed, request_for("app.py")])
        self.assertNotEqual(outcome["status"], "completed")
        self.assertEqual(len(self.prompts), 2)
        self.assertNotIn("+cents = 100", self.prompts[-1])

    def test_configured_path_filter_applies_even_with_symbol_crawl_off(self):
        self.policy.write_text(
            POLICY + "  context:\n    symbol_context:\n"
            "      enabled: false\n      allowed_paths:\n        - app.py\n"
        )
        with self.assertLogs("review_sensei.execution"):
            _, outcome = self.run_review([request_for("units.py")] * 2)
        self.assertNotEqual(outcome["status"], "completed")
        self.assertEqual(len(self.prompts), 2)
        self.assertTrue(all("+cents = 100" not in p for p in self.prompts))

    def test_sibling_cannot_be_the_reference_for_another_batch(self):
        with self.assertLogs("review_sensei.execution"):
            _, outcome = self.run_review(
                [request_for("units.py", reference="units.py")] * 2
            )
        self.assertNotEqual(outcome["status"], "completed")
        self.assertTrue(all("+cents = 100" not in p for p in self.prompts))

    def test_wildcard_cannot_select_changed_files(self):
        with self.assertLogs("review_sensei.execution"):
            _, outcome = self.run_review([request_for("*.py")] * 2)
        self.assertNotEqual(outcome["status"], "completed")
        self.assertTrue(all("+cents = 100" not in p for p in self.prompts))

    def test_borrowed_evidence_cannot_publish_a_finding_on_the_sibling(self):
        finding = {"path": "units.py", "line": 1, "body": "A sibling-only finding."}
        with self.assertLogs("review_sensei.execution"):
            _, outcome = self.run_review(
                [request_for("units.py"), {"comments": [finding]}]
            )
        self.assertNotEqual(outcome["status"], "completed")
        self.assertIsNone(outcome.get("approval_review_id"))
        self.assertFalse(self.decisions)

    def test_unfunded_correction_withholds_approval(self):
        self.policy.write_text(POLICY + "  resources:\n    max_provider_calls: 1\n")
        with self.assertLogs("review_sensei.execution"):
            _, outcome = self.run_review([request_for("unchanged.txt")])
        self.assertNotEqual(outcome["status"], "completed")
        self.assertEqual(len(self.prompts), 1)
        self.assertFalse(self.decisions)

    def test_explicit_opt_out_preserves_batch_scope(self):
        self.policy.write_text(
            POLICY + "  context:\n    targeted_diff_evidence: false\n"
        )
        with self.assertLogs("review_sensei.execution"):
            _, outcome = self.run_review([request_for("units.py")])
        self.assertNotEqual(outcome["status"], "completed")
        self.assertEqual(len(self.prompts), 1)
        self.assertNotIn("+cents = 100", self.prompts[0])
        self.assertFalse(self.decisions)


class TargetedInventoryTests(unittest.TestCase):
    def test_primary_and_supplemental_diffs_share_one_aggregate_budget(self):
        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        primary = analyze_diff(patch_diff("a.py", "@@ -1 +1 @@\n-old\n+new\n"))
        sibling = analyze_diff(patch_diff("b.py", "@@ -1 +1 @@\n-old\n+new\n"))
        records = tuple(
            EvidenceRecord.from_diff_record(item.file_records[0], snapshot)
            for item in (primary, sibling)
        )
        for field, limit in (
            ("max_total_diff_bytes", primary.diff_bytes),
            ("max_total_diff_lines", primary.diff_lines),
            ("max_total_files", 1),
            ("max_total_hunks", 1),
        ):
            with self.subTest(field=field):
                bounded = replace(DEFAULT_TOTAL_WORK_BUDGET, **{field: limit})
                self.assertTrue(_targeted_work_fits(primary, records[:1], bounded))
                self.assertFalse(_targeted_work_fits(primary, records, bounded))

    def test_paths_content_snapshot_and_both_sides_of_renames(self):
        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        changes = (
            ("src/ok.py", None, "text", "safe"),
            ("src/.env", None, "text", "private"),
            ("src/code.py", None, "text", "Bearer " + "synthetic_fixture"),
            ("src/renamed.py", "src/credentials.json", "text", "private"),
            ("src/moved.py", "outside/moved.py", "text", "outside"),
            ("src/partial.py", None, "partial_text", "partial"),
            ("src/unverified.py", None, "unsupported", "unsupported"),
        )
        inventory = []
        records = []
        for path, old, disposition, line in changes:
            row = {"path": path, "disposition": disposition}
            if old:
                row["previous_path"] = old
            inventory.append(row)
            diff = patch_diff(path, f"@@ -1 +1 @@\n-old\n+{line}\n", old_path=old)
            records.append((analyze_diff(diff).file_records[0], ()))
        index = _targeted_diff_evidence(
            snapshot,
            inventory,
            records,
            allowed_paths=("src/**",),
            max_diff_bytes=4096,
            verified_mirrors=(),
        )
        self.assertEqual(set(index.by_path), {"src/ok.py"})
        for changed in (
            {"repository": "other/repo"},
            {"pull_request_number": 2},
            {"base_sha": "1" * 40},
            {"head_sha": "2" * 40},
        ):
            fields = dict(
                repository=snapshot.repository,
                pull_request_number=1,
                base_sha=BASE_SHA,
                head_sha=HEAD_A,
            )
            with (
                self.subTest(changed=changed),
                self.assertRaisesRegex(ReviewInputError, "snapshot"),
            ):
                ReviewRequest(
                    diff=records[0][0].text,
                    targeted_diff_evidence=index,
                    **(fields | changed),
                )
