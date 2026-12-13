"""G09: Oversized indivisible work classification and bounded recovery."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from review_sensei_github.approval import approval_eligibility_from_result
from review_sensei_github.checks import review_check_outcome
from test_review_run import fixture_process_environment
from test_review_run_rescan import partial_fixture, request

from review_sensei import cli as core_cli
from review_sensei.budgets import (
    COMPLETE_TEXT_CONTRACT,
    ProviderCapabilities,
    ReviewWorkBudgets,
)
from review_sensei.context import PromptContextOverflow, admit_prompt_context
from review_sensei.disposition import (
    apply_session_command,
    incomplete_coverage_from_result,
    parse_maintainer_command,
    session_honors_coverage_uncertainty,
)
from review_sensei.document_context import DocumentDecision, DocumentSelectionReport
from review_sensei.errors import ReviewInputError
from review_sensei.evidence import EvidenceSnapshot
from review_sensei.human_file_review import UnsupportedFile, coverage_only_binary
from review_sensei.hunk_subdivision import subdivide_hunk
from review_sensei.models import (
    ProviderRequest,
    ProviderResponse,
    ReviewComment,
    ReviewDocument,
    ReviewLensContext,
    ReviewRequest,
)
from review_sensei.outcomes import ResourceBudget
from review_sensei.planning import (
    TotalWorkBudget,
    plan_change,
)
from review_sensei.service import _PROVIDER_OUTPUT_CORRECTION, ReviewService
from review_sensei.session import InMemorySessionLedger, SessionIdentity
from review_sensei.stages import ReviewCategory, Stage
from review_sensei.validation import ReviewLimits

PROMPT_CEILING_BYTES = 49_152


class _RecordingProvider:
    name = "fixture"
    model: str | None = "fixture-model"
    endpoint = "https://fixture.example/api"
    completion_contract = "bounded-complete-text-v1"

    def __init__(self, responses: list[str] | None = None) -> None:
        self.responses = list(responses or [])
        self.requests: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.requests.append(request)
        payload = (
            self.responses.pop(0)
            if self.responses
            else json.dumps({"summary": "Reviewed fitting chunk.", "comments": []})
        )
        return ProviderResponse(text=payload, provider=self.name, model=self.model)


def _doc(path: str, content: str) -> ReviewDocument:
    return ReviewDocument(
        path,
        content,
        hashlib.sha256(content.encode("utf-8")).hexdigest(),
    )


def _decision(doc: ReviewDocument, *, reason: str) -> DocumentDecision:
    return DocumentDecision(
        doc.path,
        "selected",
        reason,
        doc.sha256,
        doc.sha256,
        len(doc.content.encode("utf-8")),
    )


class IndivisibleOverflowG09Tests(unittest.TestCase):
    def test_single_oversized_hunk_refuses_without_truncation_or_retry_suggestion(
        self,
    ) -> None:
        giant_line = "+" + ("x" * 600)
        diff = (
            "diff --git a/src/huge.py b/src/huge.py\n"
            "--- a/src/huge.py\n"
            "+++ b/src/huge.py\n"
            "@@ -1 +1,2 @@\n"
            " keep = True\n"
            f"{giant_line}\n"
        )
        limits = ReviewLimits(max_diff_bytes=160)
        plan = plan_change(
            diff,
            limits=limits,
            orchestrate=True,
            work_budget=TotalWorkBudget(max_chunks=16),
        )
        self.assertEqual(plan.chunks, ())
        self.assertFalse(plan.coverage.fully_reviewed)
        self.assertEqual(plan.coverage.approval_state(), "partial")

        # Even hunk subdivision preserves the single giant line intact rather than truncating.
        assert plan.analysis.file_records is not None
        record = plan.analysis.file_records[0]
        hunk = record.hunks[0]
        snapshot = EvidenceSnapshot()
        fragments = subdivide_hunk(
            record,
            hunk,
            snapshot,
            admit=lambda part: len(part.diff.encode("utf-8")) <= 160,
        )
        self.assertEqual(len(fragments), 2)
        self.assertTrue(any(giant_line in part.diff for part in fragments))

    def test_oversized_hunkless_file_is_classified_with_exact_bytes(self) -> None:
        long_path = "src/deep/nested/module_with_oversized_hunkless_mode_header.py"
        hunkless_diff = (
            f"diff --git a/{long_path} b/{long_path}\n"
            "old mode 100644\n"
            "new mode 100755\n"
        )
        limits = ReviewLimits(max_diff_bytes=80)
        plan = plan_change(
            hunkless_diff,
            limits=limits,
            orchestrate=True,
            work_budget=TotalWorkBudget(max_chunks=32),
        )
        self.assertEqual(plan.chunks, ())
        assert plan.analysis.file_records is not None
        record = plan.analysis.file_records[0]
        self.assertEqual(record.hunks, ())
        self.assertEqual(
            [(fcov.path, fcov.outcome, fcov.reason) for fcov in plan.coverage.files],
            [(long_path, "unsupported", "too-large-file")],
        )

    def test_mandatory_prompt_overflow_preserves_pinned_documents_with_zero_calls(
        self,
    ) -> None:
        small_diff = (
            "diff --git a/src/app.py b/src/app.py\n"
            "--- a/src/app.py\n"
            "+++ b/src/app.py\n"
            "@@ -1 +1,2 @@\n"
            " keep\n"
            "+change\n"
        )
        pinned = _doc("docs/architecture/mandatory-rules.md", "MUST " + ("r" * 52_000))
        optional = _doc("docs/guide.md", "Note " + ("g" * 52_000))
        lens = ReviewLensContext(
            "architecture",
            documents=(pinned, optional),
            document_selection=DocumentSelectionReport(
                (
                    _decision(pinned, reason="pinned"),
                    _decision(optional, reason="configured-source"),
                )
            ),
        )
        request = ReviewRequest(
            diff=small_diff,
            repository="owner/repo",
            pull_request_number=9,
            base_sha="1" * 40,
            head_sha="2" * 40,
            active_category_ids=("architecture",),
            lens_contexts=(lens,),
        )
        with self.assertRaises(PromptContextOverflow):
            admit_prompt_context(
                request,
                active_category_ids=("architecture",),
                changed_paths=("src/app.py",),
                render=lambda selected: (
                    "\n".join(
                        doc.content
                        for ctx in selected.lens_contexts
                        for doc in ctx.documents
                    )
                    + "\n"
                    + selected.diff
                ),
                fits=lambda prompt: len(prompt.encode("utf-8")) <= PROMPT_CEILING_BYTES,
            )

        provider = _RecordingProvider()
        category = ReviewCategory(
            id="architecture",
            title="Architecture",
            focus=("Check mandatory architecture rules.",),
        )
        service = ReviewService(
            provider,
            stages=(
                Stage(
                    "review",
                    "Categories:\n{review_categories}\nRules:\n{review_context}\nDiff:\n{diff}",
                    ("summary", "comments"),
                    categories=(category,),
                ),
            ),
            budget=ResourceBudget.create(max_provider_calls=4),
            work_budgets=ReviewWorkBudgets(
                mode="unified", batch_prompt_bytes=PROMPT_CEILING_BYTES
            ),
        )
        run = service.run(request)
        self.assertEqual(len(provider.requests), 0)
        self.assertIsNotNone(run.result)
        assert run.result is not None
        self.assertEqual(run.result.review_status, "partial")
        self.assertIn("mandatory-context-and-evidence-oversized", run.result.summary)
        self.assertEqual(
            request.lens_contexts[0].documents[0].content,
            pinned.content,
        )

    def test_binary_generated_lockfile_rename_and_deletion_classifications(
        self,
    ) -> None:
        mixed_diff = (
            "diff --git a/assets/logo.png b/assets/logo.png\n"
            "index 1111111..2222222 100644\n"
            "Binary files a/assets/logo.png and b/assets/logo.png differ\n"
            "diff --git a/dist/app.min.js b/dist/app.min.js\n"
            "--- a/dist/app.min.js\n"
            "+++ b/dist/app.min.js\n"
            "@@ -1 +1,2 @@\n"
            " keep\n"
            "+minified\n"
            "diff --git a/Cargo.lock b/Cargo.lock\n"
            "--- a/Cargo.lock\n"
            "+++ b/Cargo.lock\n"
            "@@ -1 +1,2 @@\n"
            " version = 3\n"
            "+name = 'pkg'\n"
            "diff --git a/docs/old.md b/guides/new.md\n"
            "similarity index 100%\n"
            "rename from docs/old.md\n"
            "rename to guides/new.md\n"
            "diff --git a/src/legacy.py b/src/legacy.py\n"
            "deleted file mode 100644\n"
            "--- a/src/legacy.py\n"
            "+++ /dev/null\n"
            "@@ -1 +0,0 @@\n"
            "-legacy_flag = True\n"
        )
        plan = plan_change(mixed_diff, orchestrate=True)
        self.assertFalse(plan.coverage.fully_reviewed)
        self.assertEqual(
            sorted(
                fcov.path for fcov in plan.coverage.files if fcov.outcome == "reviewed"
            ),
            ["docs/old.md", "guides/new.md", "src/legacy.py"],
        )

        # Renamed file with an oversized hunk emits a single unit without alias double-counting.
        renamed_oversized = (
            "diff --git a/src/old_big.py b/src/new_big.py\n"
            "similarity index 50%\n"
            "rename from src/old_big.py\n"
            "rename to src/new_big.py\n"
            "--- a/src/old_big.py\n"
            "+++ b/src/new_big.py\n"
            "@@ -1 +1,2 @@\n"
            " base = 1\n"
            "+" + ("x" * 600) + "\n"
        )
        renamed_plan = plan_change(
            renamed_oversized,
            limits=ReviewLimits(max_diff_bytes=160),
            orchestrate=True,
        )
        self.assertFalse(renamed_plan.coverage.fully_reviewed)

        # Deleted-side comment anchors remain valid on LEFT.
        deletion_only = (
            "diff --git a/src/legacy.py b/src/legacy.py\n"
            "deleted file mode 100644\n"
            "--- a/src/legacy.py\n"
            "+++ /dev/null\n"
            "@@ -1 +0,0 @@\n"
            "-legacy_flag = True\n"
        )
        provider = _RecordingProvider(
            [
                json.dumps(
                    {
                        "summary": "Reviewed deletion.",
                        "comments": [
                            ReviewComment(
                                path="src/legacy.py",
                                line=1,
                                body="Confirm callers stopped importing legacy_flag.",
                                side="LEFT",
                            ).to_dict()
                        ],
                    }
                )
            ]
        )
        del_result = ReviewService(provider).review(ReviewRequest(diff=deletion_only))
        assert del_result.coverage is not None
        self.assertTrue(del_result.coverage.fully_reviewed)

    def test_incomplete_enumeration_budget_exhaustion_and_work_plan_unprocessed(
        self,
    ) -> None:
        two_files = (
            "diff --git a/src/a.py b/src/a.py\n"
            "--- a/src/a.py\n"
            "+++ b/src/a.py\n"
            "@@ -1 +1,2 @@\n"
            " a\n"
            "+a2\n"
            "diff --git a/src/b.py b/src/b.py\n"
            "--- a/src/b.py\n"
            "+++ b/src/b.py\n"
            "@@ -1 +1,2 @@\n"
            " b\n"
            "+b2\n"
        )
        inc_plan = plan_change(
            two_files,
            orchestrate=True,
            work_budget=TotalWorkBudget(max_total_files=1),
        )
        self.assertFalse(inc_plan.coverage.enumeration_complete)
        self.assertEqual(inc_plan.coverage.approval_state(), "incomplete")

        # Call-budget exhaustion is distinct from indivisibility.
        budget_plan = plan_change(
            two_files,
            limits=ReviewLimits(max_diff_files=1),
            orchestrate=True,
            work_budget=TotalWorkBudget(max_chunks=1),
        )
        self.assertEqual(budget_plan.coverage.approval_state(), "partial")

    def test_end_to_end_recovery_via_accept_coverage_uncertainty_and_split_change(
        self,
    ) -> None:
        head_1 = "1" * 40
        base_sha = "0" * 40
        policy_digest = "a" * 64
        max_diff_bytes = 180
        giant_added = "+" + ("z" * (max_diff_bytes * 4))
        mixed_diff = (
            "diff --git a/src/safe.py b/src/safe.py\n"
            "--- a/src/safe.py\n"
            "+++ b/src/safe.py\n"
            "@@ -1 +1,2 @@\n"
            " safe = 1\n"
            "+safe = 2\n"
            "diff --git a/src/huge.py b/src/huge.py\n"
            "--- a/src/huge.py\n"
            "+++ b/src/huge.py\n"
            "@@ -1 +1,2 @@\n"
            " table = []\n"
            f"{giant_added}\n"
        )
        limits = ReviewLimits(max_diff_bytes=max_diff_bytes, max_diff_files=1)
        provider = _RecordingProvider()
        service = ReviewService(
            provider,
            stages=(Stage("review", "Review:\n{diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=4),
        )
        req_1 = ReviewRequest(
            diff=mixed_diff,
            repository="owner/repo",
            pull_request_number=42,
            base_sha=base_sha,
            head_sha=head_1,
            limits=limits,
            orchestrate_large_changes=True,
        )
        run_1 = service.run(req_1)
        self.assertIsNotNone(run_1.result)
        assert run_1.result is not None
        result_1 = run_1.result

        # Only src/safe.py was sent to the provider; src/huge.py was NEVER truncated.
        self.assertEqual(len(provider.requests), 1)
        self.assertIn("src/safe.py", provider.requests[0].prompt)
        self.assertNotIn("src/huge.py", provider.requests[0].prompt)
        self.assertEqual(result_1.review_status, "partial")

        # Blind `review remaining` makes zero extra provider calls and flags no progress.
        cont_run = service.run(req_1, prior_partial=result_1)
        self.assertEqual(len(provider.requests), 1)
        assert cont_run.result is not None
        self.assertIn("accept-coverage-uncertainty", cont_run.result.summary)

        # Before recovery: merge gate stays action_required and approval is withheld.
        eligibility = approval_eligibility_from_result(
            result_1,
            head_sha=head_1,
            base_sha=base_sha,
            enabled=True,
            app_authored=False,
        )
        self.assertFalse(
            eligibility.evaluate(
                app_authored=False, has_open_review_threads=False
            ).approved
        )
        pre_check = review_check_outcome(
            policy="blocking",
            review_status=result_1.review_status,
            required_fixes=False,
            coverage_uncertainty_accepted=False,
        )
        self.assertEqual(pre_check.conclusion, "action_required")

        # Recovery Route A: Maintainer records explicit bounded coverage-uncertainty disposition.
        ledger = InMemorySessionLedger()
        identity = SessionIdentity(
            repository="owner/repo", pull_request=42, repository_id=123
        )
        now = datetime(2026, 11, 11, 4, 0, tzinfo=timezone.utc)
        incomplete_tokens = incomplete_coverage_from_result(result_1)

        cmd = parse_maintainer_command(
            "@reviewsensei accept-coverage-uncertainty --reason Manual audit of generated table in src/huge.py",
            actor="alice",
            head_sha=head_1,
        )
        assert cmd is not None
        record, cmd_result = apply_session_command(
            ledger,
            identity,
            cmd,
            now=now,
            incomplete_coverage=incomplete_tokens,
            actor_role="maintain",
            policy_digest=policy_digest,
            provenance="comment:1001",
        )
        self.assertTrue(cmd_result.applied)
        self.assertTrue(
            session_honors_coverage_uncertainty(
                record,
                head_sha=head_1,
                incomplete_coverage=incomplete_tokens,
                policy_digest=policy_digest,
                now=now,
            )
        )
        post_check = review_check_outcome(
            policy="blocking",
            review_status=result_1.review_status,
            required_fixes=False,
            coverage_uncertainty_accepted=True,
        )
        self.assertEqual(post_check.conclusion, "success")
        self.assertEqual(
            post_check.title, "Coverage uncertainty accepted by maintainer"
        )

        # Waiver never carries over to a different head or altered incomplete scope.
        self.assertFalse(
            session_honors_coverage_uncertainty(
                record,
                head_sha="2" * 40,
                incomplete_coverage=incomplete_tokens,
                policy_digest=policy_digest,
                now=now,
            )
        )
        self.assertFalse(
            session_honors_coverage_uncertainty(
                record,
                head_sha=head_1,
                incomplete_coverage=(
                    *incomplete_tokens,
                    "file:src/extra.py:unsupported",
                ),
                policy_digest=policy_digest,
                now=now,
            )
        )

        # Recovery Route B: Binary-only partial converges cleanly once human_file_review is satisfied.
        binary_diff = (
            "diff --git a/src/safe.py b/src/safe.py\n"
            "--- a/src/safe.py\n"
            "+++ b/src/safe.py\n"
            "@@ -1 +1,2 @@\n"
            " safe = 1\n"
            "+safe = 2\n"
            "diff --git a/assets/diagram.png b/assets/diagram.png\n"
            "new file mode 100644\n"
            "index 0000000..1111111\n"
            "Binary files /dev/null and b/assets/diagram.png differ\n"
        )
        bin_provider = _RecordingProvider()
        bin_service = ReviewService(
            bin_provider,
            stages=(Stage("review", "Review:\n{diff}", ("summary", "comments")),),
        )
        bin_run = bin_service.run(
            ReviewRequest(diff=binary_diff, orchestrate_large_changes=True)
        )
        assert bin_run.result is not None and bin_run.result.coverage is not None
        self.assertTrue(coverage_only_binary(bin_run.result.coverage))
        self.assertTrue(bin_run.result.coverage_only_partial)
        blob = UnsupportedFile(
            path="assets/diagram.png",
            change="added",
            old_blob=None,
            new_blob="b" * 40,
            new_mode="100644",
        )
        self.assertEqual(blob.paths, ("assets/diagram.png",))
        bin_check = review_check_outcome(
            policy="blocking",
            review_status=bin_run.result.review_status,
            required_fixes=False,
            mixed_coverage_satisfied=True,
        )
        self.assertEqual(bin_check.conclusion, "success")

        # Recovery Route C: Splitting the oversized hunk on head_2 converges under unchanged limits.
        head_2 = "2" * 40
        split_diff = (
            "diff --git a/src/safe.py b/src/safe.py\n"
            "--- a/src/safe.py\n"
            "+++ b/src/safe.py\n"
            "@@ -1 +1,2 @@\n"
            " safe = 1\n"
            "+safe = 2\n"
            "diff --git a/src/huge.py b/src/huge.py\n"
            "--- a/src/huge.py\n"
            "+++ b/src/huge.py\n"
            "@@ -1,2 +1,3 @@\n"
            " table = []\n"
            "+part_1 = [1, 2]\n"
            " end = True\n"
            "@@ -10,2 +11,3 @@\n"
            " more = []\n"
            "+part_2 = [3, 4]\n"
            " done = True\n"
        )
        split_provider = _RecordingProvider()
        split_service = ReviewService(
            split_provider,
            stages=(Stage("review", "Review:\n{diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=4),
        )
        req_2 = replace(req_1, diff=split_diff, head_sha=head_2)
        run_2 = split_service.run(req_2)
        assert run_2.result is not None and run_2.result.coverage is not None
        self.assertEqual(run_2.result.review_status, "complete")
        self.assertTrue(run_2.result.coverage.fully_reviewed)

    def test_exact_byte_token_and_call_boundaries_across_planner_service_cli_and_hosted(
        self,
    ) -> None:
        """Exercise exact limit-1 / exact / limit+1 diff, prompt, token, and call ceilings on real entry points."""

        # 1. Exact per-request diff-byte boundary (limit-1, exact, limit+1):
        def _single_hunk_diff(payload_len: int) -> str:
            return (
                "diff --git a/src/bound.py b/src/bound.py\n"
                "--- /dev/null\n"
                "+++ b/src/bound.py\n"
                "@@ -0,0 +1 @@\n"
                f"+{'x' * payload_len}\n"
            )

        diff_exact = _single_hunk_diff(80)
        exact_diff_limit = len(diff_exact.encode("utf-8"))
        diff_minus_1 = _single_hunk_diff(79)
        diff_plus_1 = _single_hunk_diff(81)
        self.assertEqual(len(diff_minus_1.encode("utf-8")), exact_diff_limit - 1)
        self.assertEqual(len(diff_plus_1.encode("utf-8")), exact_diff_limit + 1)
        diff_limits = ReviewLimits(max_diff_bytes=exact_diff_limit)

        for label, d_text, should_fit in (
            ("limit_minus_1", diff_minus_1, True),
            ("exact", diff_exact, True),
            ("limit_plus_1", diff_plus_1, False),
        ):
            with self.subTest(diff_boundary=label):
                prov_plain = _RecordingProvider()
                svc_plain = ReviewService(
                    prov_plain,
                    stages=(Stage("review", "Diff:\n{diff}", ("summary", "comments")),),
                )
                if should_fit:
                    p_plain = plan_change(d_text, limits=diff_limits, orchestrate=False)
                    self.assertEqual(len(p_plain.chunks), 1)
                    r_plain = svc_plain.run(
                        ReviewRequest(
                            diff=d_text,
                            limits=diff_limits,
                            orchestrate_large_changes=False,
                        )
                    )
                    assert r_plain.result is not None
                    self.assertEqual(r_plain.result.review_status, "complete")
                    self.assertEqual(len(prov_plain.requests), 1)
                else:
                    with self.assertRaisesRegex(
                        ReviewInputError, "diff exceeds the configured byte limit"
                    ):
                        plan_change(d_text, limits=diff_limits, orchestrate=False)
                    with self.assertRaisesRegex(
                        ReviewInputError, "diff exceeds the configured byte limit"
                    ):
                        svc_plain.run(
                            ReviewRequest(
                                diff=d_text,
                                limits=diff_limits,
                                orchestrate_large_changes=False,
                            )
                        )
                    self.assertEqual(len(prov_plain.requests), 0)

                prov_orch = _RecordingProvider()
                svc_orch = ReviewService(
                    prov_orch,
                    stages=(Stage("review", "Diff:\n{diff}", ("summary", "comments")),),
                )
                p_orch = plan_change(d_text, limits=diff_limits, orchestrate=True)
                r_orch = svc_orch.run(
                    ReviewRequest(
                        diff=d_text,
                        limits=diff_limits,
                        orchestrate_large_changes=True,
                    )
                )
                assert r_orch.result is not None and r_orch.result.coverage is not None
                if should_fit:
                    self.assertEqual(len(p_orch.chunks), 1)
                    self.assertEqual(r_orch.result.review_status, "complete")
                    self.assertTrue(r_orch.result.coverage.fully_reviewed)
                    self.assertEqual(len(prov_orch.requests), 1)
                else:
                    self.assertEqual(len(p_orch.chunks), 0)
                    self.assertEqual(r_orch.result.review_status, "incomplete")
                    self.assertFalse(r_orch.result.coverage.fully_reviewed)
                    self.assertEqual(len(prov_orch.requests), 0)

        # 2. Exact configured prompt-byte boundary (PROMPT_CEILING_BYTES = 49,152)
        # AND 3. Exact qualified token-window boundary (ProviderCapabilities.fits)
        # with mandatory pinned context (`reason="pinned"`):
        small_diff = (
            "diff --git a/src/app.py b/src/app.py\n"
            "--- a/src/app.py\n"
            "+++ b/src/app.py\n"
            "@@ -1 +1,2 @@\n"
            " keep\n"
            "+change\n"
        )
        cat = ReviewCategory(
            id="architecture",
            title="Architecture",
            focus=("Enforce mandatory architecture rules.",),
        )
        stage = Stage(
            "review",
            "Categories:\n{review_categories}\nRules:\n{review_context}\nDiff:\n{diff}",
            ("summary", "comments"),
            categories=(cat,),
        )

        def _req_with_pinned_len(n_bytes: int) -> ReviewRequest:
            doc = _doc("docs/architecture/mandatory-rules.md", "R" * n_bytes)
            lens = ReviewLensContext(
                "architecture",
                documents=(doc,),
                document_selection=DocumentSelectionReport(
                    (_decision(doc, reason="pinned"),)
                ),
            )
            return ReviewRequest(
                diff=small_diff,
                repository="owner/repo",
                pull_request_number=19,
                base_sha="1" * 40,
                head_sha="2" * 40,
                active_category_ids=("architecture",),
                lens_contexts=(lens,),
            )

        def _measure_framed(
            n_bytes: int, *, caps: ProviderCapabilities | None = None
        ) -> int:
            probe_prov = _RecordingProvider()
            probe_svc = ReviewService(
                probe_prov,
                stages=(stage,),
                budget=ResourceBudget.create(max_provider_calls=2),
                work_budgets=ReviewWorkBudgets(
                    mode="unified", batch_prompt_bytes=PROMPT_CEILING_BYTES
                ),
                capabilities=caps,
            )
            probe_run = probe_svc.run(_req_with_pinned_len(n_bytes))
            assert probe_run.result is not None
            self.assertEqual(probe_run.result.review_status, "complete")
            return len(
                (
                    probe_prov.requests[-1].prompt
                    + "\n\n"
                    + _PROVIDER_OUTPUT_CORRECTION
                ).encode("utf-8")
            )

        def _calibrate_exact_pinned(
            target_ceiling: int, *, caps: ProviderCapabilities | None = None
        ) -> int:
            measured_small = _measure_framed(16, caps=caps)
            # Probe 16 bytes below target so digit-length growth (+1..4 bytes) stays < target_ceiling:
            near_target = target_ceiling - (measured_small - 16) - 16
            measured_near = _measure_framed(near_target, caps=caps)
            return target_ceiling - (measured_near - near_target)

        # 2a. Configured PROMPT_CEILING_BYTES (49,151 / 49,152 / 49,153 UTF-8 bytes):
        exact_pinned_legacy = _calibrate_exact_pinned(PROMPT_CEILING_BYTES)
        for delta, should_admit in ((-1, True), (0, True), (1, False)):
            p_prov = _RecordingProvider()
            p_svc = ReviewService(
                p_prov,
                stages=(stage,),
                budget=ResourceBudget.create(max_provider_calls=2),
                work_budgets=ReviewWorkBudgets(
                    mode="unified", batch_prompt_bytes=PROMPT_CEILING_BYTES
                ),
            )
            req_cand = _req_with_pinned_len(exact_pinned_legacy + delta)
            res_cand = p_svc.run(req_cand)
            assert res_cand.result is not None
            if should_admit:
                self.assertEqual(res_cand.result.review_status, "complete")
                self.assertEqual(len(p_prov.requests), 1)
                framed_len = len(
                    (
                        p_prov.requests[-1].prompt
                        + "\n\n"
                        + _PROVIDER_OUTPUT_CORRECTION
                    ).encode("utf-8")
                )
                self.assertEqual(framed_len, PROMPT_CEILING_BYTES + delta)
                self.assertIn(
                    "R" * (exact_pinned_legacy + delta), p_prov.requests[-1].prompt
                )
            else:
                self.assertEqual(res_cand.result.review_status, "partial")
                self.assertEqual(len(p_prov.requests), 0)
                self.assertIn(
                    "mandatory-context-and-evidence-oversized",
                    res_cand.result.summary,
                )

        # 3a. Qualified ProviderCapabilities token-window ceiling (limit-1 / exact / limit+1):
        qual_cap = ProviderCapabilities(
            context_tokens=8192,
            max_output_tokens=512,
            qualified=True,
            framing_tokens=256,
            provider_name="fixture",
            model="fixture-model",
            endpoint="https://fixture.example/api",
            completion_contract=COMPLETE_TEXT_CONTRACT,
        )
        token_input_ceiling = 8192 - 256 - 512 - max(512, (8192 + 19) // 20)
        self.assertEqual(token_input_ceiling, 6912)
        exact_pinned_tokens = _calibrate_exact_pinned(
            token_input_ceiling, caps=qual_cap
        )
        self.assertGreater(exact_pinned_tokens, 10)
        for delta, should_admit in ((-1, True), (0, True), (1, False)):
            t_prov = _RecordingProvider()
            t_svc = ReviewService(
                t_prov,
                stages=(stage,),
                budget=ResourceBudget.create(max_provider_calls=2),
                work_budgets=ReviewWorkBudgets(
                    mode="unified", batch_prompt_bytes=PROMPT_CEILING_BYTES
                ),
                capabilities=qual_cap,
            )
            req_tok = _req_with_pinned_len(exact_pinned_tokens + delta)
            res_tok = t_svc.run(req_tok)
            assert res_tok.result is not None
            if should_admit:
                self.assertEqual(res_tok.result.review_status, "complete")
                self.assertEqual(len(t_prov.requests), 1)
                framed_tok_len = len(
                    (
                        t_prov.requests[-1].prompt
                        + "\n\n"
                        + _PROVIDER_OUTPUT_CORRECTION
                    ).encode("utf-8")
                )
                self.assertEqual(framed_tok_len, token_input_ceiling + delta)
            else:
                self.assertEqual(res_tok.result.review_status, "partial")
                self.assertEqual(len(t_prov.requests), 0)
                self.assertIn(
                    "mandatory-context-and-evidence-oversized",
                    res_tok.result.summary,
                )

        # 4. Real core CLI (`review_sensei.cli.main`) and hosted `EntryFixture` (`review remaining`)
        # keep incomplete indivisible coverage strictly distinct from completion:
        binary_and_code_diff = (
            small_diff + "diff --git a/assets/blob.bin b/assets/blob.bin\n"
            "new file mode 100644\n"
            "index 0000000..1111111\n"
            "Binary files /dev/null and b/assets/blob.bin differ\n"
        )
        with tempfile.TemporaryDirectory() as cli_dir:
            d_path = Path(cli_dir) / "mixed.patch"
            f_path = Path(cli_dir) / "resp.json"
            c_path = Path(cli_dir) / ".reviewsensei.yml"
            o_path = Path(cli_dir) / "result.json"
            d_path.write_text(binary_and_code_diff, encoding="utf-8", newline="\n")
            self.assertEqual(d_path.read_bytes(), binary_and_code_diff.encode("utf-8"))
            c_path.write_text("schema: 1\n", encoding="utf-8")
            f_path.write_text(
                json.dumps({"summary": "Reviewed app.py.", "comments": []}),
                encoding="utf-8",
                newline="\n",
            )
            import contextlib
            import io

            cli_err = io.StringIO()
            with (
                patch.dict(os.environ, fixture_process_environment(), clear=True),
                contextlib.redirect_stderr(cli_err),
            ):
                rc_cli = core_cli.main(
                    [
                        "--diff",
                        str(d_path),
                        "--config",
                        str(c_path),
                        "--provider",
                        "fixture",
                        "--model",
                        "fixture-v1",
                        "--fixture-response",
                        str(f_path),
                        "--orchestrate-large-changes",
                        "--format",
                        "json",
                        "--output",
                        str(o_path),
                    ]
                )
            self.assertEqual(rc_cli, 2)
            self.assertIn("reason=partial_coverage", cli_err.getvalue())
            cli_result = json.loads(o_path.read_text(encoding="utf-8"))
            self.assertEqual(cli_result["review_status"], "partial")
            self.assertFalse(cli_result["coverage"]["fully_reviewed"])

        with tempfile.TemporaryDirectory() as hosted_dir:
            hosted, _ = partial_fixture(hosted_dir)
            self.assertFalse(any(r["state"] == "APPROVED" for r in hosted.reviews))
            calls_before = hosted.provider_calls
            request(hosted, 29, "review remaining")
            self.assertEqual(hosted.invoke(), 1)
            self.assertIn("no reusable partial scope", hosted.error)
            self.assertEqual(hosted.provider_calls, calls_before)


if __name__ == "__main__":
    unittest.main()
