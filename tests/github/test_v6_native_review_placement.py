"""Native v6 placement and rejection evidence using local PR and diff fixtures."""

import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from review_sensei_github.errors import (
    GitHubHTTPError,
    GitHubHTTPPermissionError,
    GitHubHTTPTransientError,
    GitHubResponseTooLargeError,
)
from review_sensei_github.v6_coordinator_client import build_v6_slot_key
from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_finding_markers import (
    finding_instance_from_body,
    finding_publication_scope,
)
from review_sensei_github.v6_fresh_analysis import (
    _review_result_to_unresolved_payload,
    v6_inline_comment_body,
)
from review_sensei_github.v6_pagination import NoProgressGuard
from review_sensei_github.v6_post_delivery import (
    _receipted_inline_findings,
    _reconstruct_review_result,
)
from review_sensei_github.v6_recovery_engine import (
    RecoveryCompleted,
    RecoveryHold,
    RecoveryRequest,
    StaleWriterOwnershipError,
    V6RecoveryEngine,
    _plan_review_and_detail_comments,
)
from review_sensei_github.v6_recovery_ledger import (
    NonSubmissionProofRecord,
    WriteIntentRecord,
    WriterOwnershipProof,
    extract_v6_record_markers,
    format_v6_record_marker,
)
from review_sensei_github.v6_review_presentation import (
    _REVIEW_STATUS_HEADINGS,
    V6_RESPONSE_INSTRUCTIONS,
    ReviewStyle,
    github_markdown_finding,
    github_review_body,
    render_inline_finding,
    render_review_overview,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient

from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.presentation import render_markdown_finding, render_review_markdown
from review_sensei.review_verdict import ReviewVerdict, comment_selection_digest
from review_sensei.validation import DEFAULT_REVIEW_LIMITS
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    HEAD_A,
    HEAD_B,
    INSTALLATION_ID,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
    _make_unresolved,
    _ScriptedTransport,
    _SimulatedPRSurface,
)


def _legacy_envelope(envelope, findings, *, marked=False):
    """Recreate the pre-overview writer for tests that restore historical rows."""
    legacy = dict(envelope)
    for style in ReviewStyle:
        if style is not ReviewStyle.PLAIN:
            legacy.pop(style.value, None)
    candidates = []
    for row, finding in zip(legacy["comments"], findings, strict=True):
        body = finding.body
        if marked:
            _, instance, marker = row["body"].rsplit("\n\n", 2)
            body = body.replace("<!-- reviewsensei:", "&lt;!-- reviewsensei:")
            body = f"{body}\n\n{instance}\n\n{marker}"
        candidates.append({**row, "body": body})
    return {**legacy, "comments": candidates}


class V6NativeReviewPlacementTests(unittest.TestCase):
    def fixture(self, pr, app_handler=None, *, read_handler=None):
        reads = _ScriptedTransport(read_handler or pr.handle_wf)
        writes = _ScriptedTransport(app_handler or pr.handle_app)
        engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=reads, broker_app_transport=writes
            ),
            broker_fence_verifier=lambda _: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": pr.head_sha,
                "active_writer_epoch": 1,
            },
        )
        request = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id="op-1",
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            ownership_proof=WriterOwnershipProof(
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                operation_id="op-1",
                run_id=pr.run_id,
                run_attempt=1,
                writer_epoch=1,
                pr_head_sha=HEAD_A,
                verified_by_broker=True,
            ),
            expected_app_id=APP_ID,
        )
        return engine, request, reads, writes

    def publish_saved(self, envelope):
        pr = _SimulatedPRSurface()
        pr.native_review_diff = (
            "diff --git a/rows.py b/rows.py\n--- a/rows.py\n+++ b/rows.py\n"
            "@@ -0,0 +1 @@\n+return rows[:-1]\n"
        )
        record = _make_unresolved(findings=(envelope,))
        pr.add_comment(format_v6_record_marker(record))
        engine, request, _, writes = self.fixture(pr)
        outcome = engine.recover_and_publish(request)
        self.assertIsInstance(outcome, RecoveryCompleted)
        self.assertEqual(outcome.model_calls_started, 0)
        (native,) = [
            c["body"]
            for c in writes.calls
            if c["method"] == "POST" and c["path"].endswith("/reviews")
        ]
        self.assertEqual((native["event"], native["commit_id"]), ("COMMENT", HEAD_A))
        visible, marker = native["body"].rsplit("\n\n", 1)
        self.assertEqual(
            marker,
            f"<!-- reviewsensei:v6:effect op=op-1 sha256={record.payload_sha256} -->",
        )
        return visible, native["comments"], pr

    def test_status_and_coverage_in_native_review(self):
        for status, heading in (
            ("complete", "ℹ️ Analysis complete"),
            ("incomplete", _REVIEW_STATUS_HEADINGS["incomplete"]),
            ("summary-only", _REVIEW_STATUS_HEADINGS["summary-only"]),
            ("partial", _REVIEW_STATUS_HEADINGS["partial"]),
        ):
            with self.subTest(status=status):
                inventory = (
                    [{"path": "sample.bin", "disposition": "binary"}]
                    if status == "partial"
                    else []
                )
                rows, _ = _review_result_to_unresolved_payload(
                    ReviewResult(
                        "Review notes from the fixture.",
                        (),
                        "fixture",
                        review_status=status,
                    ),
                    diff_sha256="e" * 64,
                    file_inventory=inventory,
                )
                body, comments, _ = self.publish_saved(rows[0])
                coverage = (
                    "\n\n**Coverage** · 1 file with unreviewed changes"
                    if inventory
                    else ""
                )
                self.assertEqual(
                    body,
                    f"## {heading} · ReviewSensei\n\n**Reported here** · 0 findings{coverage}"
                    f"\n\n> [!NOTE]\n> **Review notes**\n>\n> Review notes from the fixture."
                    f"\n\n---\n\n{V6_RESPONSE_INSTRUCTIONS}",
                )
                self.assertEqual(comments, [])

    def test_native_overview_counts_displayed_findings_and_keeps_unknown_counts_out(
        self,
    ):
        comments = (
            ReviewComment(
                "rows.py",
                1,
                "Keep the final row.",
                blocking=False,
                effective_blocking=True,
            ),
            ReviewComment("rows.py", 1, "Choose the output order.", needs_human=True),
            ReviewComment(
                "rows.py",
                1,
                "Include an example.",
                severity="high",
                effective_blocking=False,
            ),
        )
        result = ReviewResult(
            "Notes.\n\n### From the provider",
            comments,
            "fixture",
            review_status="complete",
        )
        carried = {
            "path": "earlier.py",
            "line": 2,
            "body": "Check the previous row.",
            "blocking": True,
            "fingerprint": "a" * 64,
            "category": "security",
            "severity": "critical",
            "prior_head_sha": "a" * 40,
        }
        rows, _ = _review_result_to_unresolved_payload(
            result,
            diff_sha256="e" * 64,
            carried_forward_findings=(carried, carried),
            publication_scope=(REPO_ID, PR_NUMBER, HEAD_A, HEAD_B),
        )
        body, inline, _ = self.publish_saved(rows[0])
        self.assertTrue(
            body.startswith(
                "## ⚠️ Action needed · ReviewSensei\n\n**Reported here** · 1 required fix · 1 required decision · 1 optional finding"
                "\n\n**Carried forward** · 1 required fix"
                "\n\n> [!NOTE]\n> **Review notes**\n>\n> Notes.\n>\n> \\### From the provider"
                "\n\n### 🔴 Required fixes"
            )
        )
        self.assertLess(
            body.index("### ↪️ Carried-forward required fixes"),
            body.index("### 🔵 Optional findings"),
        )
        self.assertEqual(
            body.count(
                "[🔧 required fix] [🚨 severity: critical] [🛡️ lens: Security] [↪️ carried forward from `aaaaaaa`]"
            ),
            1,
        )
        self.assertTrue(body.endswith(f"\n\n---\n\n{V6_RESPONSE_INSTRUCTIONS}"))
        self.assertIn("> [!TIP]\n> **How to respond**", body)
        self.assertEqual(
            [c["body"].rsplit("\n\n", 2)[0] for c in inline],
            [
                "🔧 **Required fix**\n\n**Keep the final row.**",
                "💬 **Required decision**\n\n**Choose the output order.**",
                "ℹ️ **Optional finding** · 🟠 high severity\n\n**Include an example.**",
            ],
        )
        verdict = ReviewVerdict(
            "c" * 64, comment_selection_digest(()), unselected_blocking_defect=True
        )
        rows, _ = _review_result_to_unresolved_payload(
            replace(result, comments=(), review_verdict=verdict), diff_sha256="e" * 64
        )
        held, _, _ = self.publish_saved(rows[0])
        self.assertTrue(
            held.startswith(
                "## ⚠️ Action needed · ReviewSensei\n\n**Reported here** · 0 findings\n\n**Outside the displayed findings** · required fixes"
            )
        )
        rows, _ = _review_result_to_unresolved_payload(
            result, diff_sha256="e" * 64, advisory=True
        )
        advisory, _, _ = self.publish_saved(rows[0])
        self.assertTrue(advisory.startswith("## ℹ️ Advisory review"))
        self.assertIn("Merge enforcement is disabled", advisory)

    def test_native_metadata_variants_and_custom_labels(self):
        cases = (
            ("critical", "🚨", "correctness", "🎯 Correctness", "trivial", "🪶"),
            ("high", "🟠", "security", "🛡️ Security", "large", "🏗️"),
            ("medium", "🟡", "architecture", "🏛️ Architecture", "moderate", "🔶"),
            ("low", "🔵", "maintainability", "🧰 Maintainability", "unknown", "❔"),
            ("advisory", "📊", "custom_lens", "🔍 Custom Lens", "variable", "📐"),
        )
        for severity, impact_icon, lens, lens_label, effort, effort_icon in cases:
            with self.subTest(lens=lens):
                finding = ReviewComment(
                    "rows.py",
                    1,
                    "Confirm the contract.",
                    blocking=True,
                    needs_human=True,
                    severity=severity,
                    category=lens,
                    fix_effort=effort,
                )
                rows, _ = _review_result_to_unresolved_payload(
                    ReviewResult("Notes.", (finding,), "fixture"),
                    diff_sha256="e" * 64,
                    publication_scope=(REPO_ID, PR_NUMBER, HEAD_A, HEAD_B),
                )
                body, (inline,), _ = self.publish_saved(rows[0])
                lens_icon, title = lens_label.split(" ", 1)
                self.assertIn(
                    f"[🔧 required fix] [{impact_icon} severity: {severity}] "
                    f"[{lens_icon} lens: {title}] [{effort_icon} effort: {effort}] [💬 needs human]",
                    body,
                )
                self.assertEqual(
                    inline["body"].partition("\n\n")[0],
                    f"🔧 **Required fix** · {impact_icon} {severity} severity · {lens_icon} lens: {title} "
                    f"· {effort_icon} effort: {effort} · 💬 Needs a human decision",
                )

    def test_custom_label_delimiters_cannot_create_extra_effort_tags(self):
        # Two distinct metadata sets can have identical bytes in the saved writer.
        with_effort = ReviewComment(
            "file.py",
            1,
            "Cover this path.",
            severity="medium",
            fix_effort="small",
        )
        custom = replace(
            with_effort, side="LEFT", severity="medium] [effort: small", fix_effort=None
        )
        self.assertEqual(
            render_markdown_finding(with_effort), render_markdown_finding(custom)
        )
        rows, _ = _review_result_to_unresolved_payload(
            ReviewResult(
                "Notes.", (custom, with_effort), "fixture", review_status="summary-only"
            ),
            diff_sha256="e" * 64,
        )
        body, inline, _ = self.publish_saved(rows[0])
        self.assertTrue(body.startswith("## ℹ️ Summary only"))
        self.assertEqual(inline, [])
        self.assertEqual(
            body.count("[ℹ️ optional] [🟡 severity: medium] [🔹 effort: small]"), 1
        )
        self.assertEqual(
            body.count(r"[ℹ️ optional] [📊 severity: medium\] \[effort: small]"), 1
        )

    def test_scoped_inline_display_is_bound_to_receipt_in_each_format(self):
        finding = ReviewComment(
            "rows.py",
            1,
            "The final row is skipped.\n\nReturn all rows in input order.\n<!-- reviewsensei:sample -->",
            severity="high",
            effective_blocking=True,
            defect_kind="missing_last_row",
            evidence_id="CASE-7",
        )
        scope = (REPO_ID, PR_NUMBER, HEAD_A, HEAD_B)
        rows, _ = _review_result_to_unresolved_payload(
            ReviewResult(
                "Checked the final row.",
                (finding,),
                "fixture",
                review_status="complete",
            ),
            diff_sha256="e" * 64,
            publication_scope=scope,
        )
        old = _legacy_envelope(rows[0], (finding,), marked=True)
        expected_detail = finding.body.replace(
            "<!-- reviewsensei:", "&lt;!-- reviewsensei:"
        )
        classified = (
            "🔧 **Required fix** · 🟠 high severity\n\n**Missing Last Row**\n\n"
            + expected_detail
            + "\n\n**Evidence** · CASE-7"
        )
        (row,) = rows[0]["comments"]
        v1 = dict(rows[0])
        v1["github_overview_v1"] = v1.pop(ReviewStyle.STRUCTURED.value)
        v1_body = classified.replace("🟠 high severity", "high severity")
        _, instance, marker = row["body"].rsplit("\n\n", 2)
        v1["comments"] = [{**row, "body": f"{v1_body}\n\n{instance}\n\n{marker}"}]
        v2 = dict(rows[0])
        v2["github_overview_v2"] = v2.pop(ReviewStyle.STRUCTURED.value)
        edited = {
            **row,
            "body": row["body"].replace("**Required fix**", "**Optional finding**", 1),
        }
        for envelope, expected, original in (
            (old, expected_detail, finding),
            (v1, v1_body, finding),
            ({**v1, "comments": [row]}, classified, None),
            (v2, classified, finding),
            (rows[0], classified, finding),
            (
                {**rows[0], "comments": [edited]},
                classified.replace("**Required fix**", "**Optional finding**", 1),
                None,
            ),
        ):
            with self.subTest(
                display=expected, style=ReviewStyle.from_envelope(envelope)
            ):
                summary, (inline,), pr = self.publish_saved(envelope)
                labels = (
                    "[🔧 required fix] [🟠 severity: high]"
                    if ReviewStyle.from_envelope(envelope).uses_metadata_icons
                    else "[required fix] [severity: high]"
                )
                self.assertIn(f"**rows.py:1**\n\n{labels}\n\n", summary)
                body = inline["body"]
                self.assertEqual(body.rsplit("\n\n", 2)[0], expected)
                self.assertEqual(
                    body.rsplit("\n\n", 2)[1:],
                    old["comments"][0]["body"].rsplit("\n\n", 2)[1:],
                )
                self.assertEqual(
                    finding_instance_from_body(body),
                    finding_instance_fingerprint(finding),
                )
                self.assertEqual(finding_publication_scope(body), (*scope, True, None))
                records = [
                    r for c in pr.comments for r in extract_v6_record_markers(c["body"])
                ]
                matched = _receipted_inline_findings(
                    repository=f"{OWNER}/{REPO}",
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    review=pr.reviews[0],
                    records=records,
                )
                self.assertEqual(matched, {("rows.py", 1, "RIGHT", body): original})

    def test_reconstruction_validates_the_summary_separately_from_the_rendered_body(
        self,
    ):
        limit = DEFAULT_REVIEW_LIMITS.max_summary_bytes
        findings = tuple(
            ReviewComment("rows.py", line, "é" * 6000, blocking=True)
            for line in (1, 2, 3)
        )
        result = ReviewResult("Résumé", findings, "fixture", review_status="complete")
        rows, _ = _review_result_to_unresolved_payload(result, diff_sha256="e" * 64)
        (envelope,) = rows
        self.assertGreater(len(envelope["review_body"].encode()), limit)
        self.assertEqual(envelope["review_summary"], result.summary)
        rebuilt, valid = _reconstruct_review_result(rows)
        self.assertTrue(valid)
        self.assertEqual(rebuilt.summary, result.summary)
        self.assertEqual(rebuilt.comments, findings)
        for field, value in (
            ("review_summary", "é" * (limit // 2 + 1)),
            ("review_summary", None),
            ("review_summary", ""),
            ("review_body", None),
            ("review_body", ""),
            ("review_body", "\ud800"),
        ):
            with self.subTest(field=field, invalid=type(value).__name__):
                rebuilt, valid = _reconstruct_review_result(
                    ({**envelope, field: value},)
                )
                self.assertFalse(valid)
                self.assertEqual(rebuilt.review_status, "incomplete")

    def test_overview_and_inline_labels_preserve_original_byte_boundaries(self):
        comment = ReviewComment("rows.py", 1, "x", severity="medium", category="tests")
        result = ReviewResult("x", (comment,), "fixture", review_status="complete")
        rows, _ = _review_result_to_unresolved_payload(result, diff_sha256="e" * 64)
        remaining = DEFAULT_REVIEW_LIMITS.max_summary_bytes - len(
            rows[0]["review_body"].encode()
        )
        result = replace(result, summary="x" * (1 + remaining))
        rows, _ = _review_result_to_unresolved_payload(result, diff_sha256="e" * 64)
        self.assertEqual(
            len(rows[0]["review_body"].encode()),
            DEFAULT_REVIEW_LIMITS.max_summary_bytes,
        )
        rebuilt, valid = _reconstruct_review_result(rows)
        self.assertTrue(valid)
        self.assertEqual(rebuilt.review_status, "complete")

        scope = (REPO_ID, PR_NUMBER, HEAD_A, HEAD_B)
        marker_size = (
            len(
                v6_inline_comment_body(
                    comment, result, scope, style=ReviewStyle.PLAIN
                ).encode()
            )
            - 1
        )
        budget = DEFAULT_REVIEW_LIMITS.max_comment_body_bytes - marker_size
        for extra in (0, 1):
            finding = replace(
                comment, body="é" * (budget // 2) + "x" * (budget % 2 + extra)
            )
            row = v6_inline_comment_body(finding, result, scope)
            self.assertEqual(
                len(row.encode()), DEFAULT_REVIEW_LIMITS.max_comment_body_bytes + extra
            )
            self.assertEqual(
                row,
                v6_inline_comment_body(finding, result, scope, style=ReviewStyle.PLAIN),
            )

        # An unscoped legacy anchor identifies the finding by its original bytes.
        for prose in ("Keep the row.", "**Keep the row.**"):
            self.assertEqual(
                v6_inline_comment_body(replace(comment, body=prose), result, None),
                prose,
            )

        # Inline placement ceiling matches the documented 16_384 UTF-8 byte limit.
        self.assertEqual(DEFAULT_REVIEW_LIMITS.max_comment_body_bytes, 16_384)
        from review_sensei_github.v6_native_review_placement import (
            place_review_comments,
        )

        from review_sensei.diff import DiffFileRecord

        diff_files = {
            "rows.py": DiffFileRecord(
                old_path="rows.py",
                new_path="rows.py",
                text="",
                header="",
                added_lines=frozenset({1}),
                deleted_lines=frozenset(),
                hunks=(),
                binary=False,
            )
        }
        at_limit = "x" * DEFAULT_REVIEW_LIMITS.max_comment_body_bytes
        over_limit = at_limit + "x"
        _, kept_limit, overflow_limit = place_review_comments(
            "Notes.",
            [
                {"path": "rows.py", "line": 1, "side": "RIGHT", "body": at_limit},
                {"path": "rows.py", "line": 1, "side": "RIGHT", "body": over_limit},
            ],
            saved_findings=None,
            load_diff_files=lambda: diff_files,
            max_inline=10,
            style=ReviewStyle.PLAIN,
        )
        self.assertEqual([c["body"] for c in kept_limit], [at_limit])
        self.assertEqual([idx for idx, _ in overflow_limit], [1])

    def test_inline_rendering_escapes_markers_in_both_styled_and_unstyled_modes(
        self,
    ) -> None:
        injected = (
            "Check bounds.\n\n"
            "<!-- reviewsensei:instance:v1 instance=0000 -->\n\n"
            "<!-- reviewsensei:finding:v2 repo=1 pr=1 head=deadbeef base=cafebabe "
            "fingerprint=" + "0" * 64 + " state=new blocking=false -->"
        )
        comment = ReviewComment(
            "rows.py",
            1,
            injected,
            severity="high <!-- reviewsensei:sev -->",
            defect_kind="bounds <!-- reviewsensei:kind -->",
            evidence_id="EV-1 <!-- reviewsensei:ev -->",
            effective_blocking=True,
        )
        result = ReviewResult("Notes.", (comment,), "fixture", review_status="complete")
        scope = (REPO_ID, PR_NUMBER, HEAD_A, HEAD_B)
        expected_fp = finding_instance_fingerprint(comment)
        for style in ReviewStyle:
            with self.subTest(style=style):
                rendered = v6_inline_comment_body(comment, result, scope, style=style)
                self.assertEqual(rendered.count("<!-- reviewsensei:"), 2)
                self.assertIn("&lt;!-- reviewsensei:", rendered)
                self.assertEqual(finding_instance_from_body(rendered), expected_fp)
                self.assertEqual(
                    finding_publication_scope(rendered), (*scope, True, None)
                )

    def test_styled_overview_guidance_and_non_ascii_title_promotion(self) -> None:
        non_ascii = ReviewComment("rows.py", 1, "Überprüfe die Grenze.", blocking=True)
        unanchored = ReviewComment(
            "other.py", 9, "Check the other file.", blocking=True
        )
        result = ReviewResult(
            "Notes from fixture.",
            (non_ascii, unanchored),
            "fixture",
            review_status="partial",
        )
        rows, _ = _review_result_to_unresolved_payload(
            result,
            diff_sha256="e" * 64,
            file_inventory=[
                {
                    "path": "big.py",
                    "disposition": "partial_text",
                    "unsupported_hunks": [
                        {
                            "old_start": 1,
                            "old_count": 2,
                            "new_start": 1,
                            "new_count": 3,
                            "reason": "too_large",
                        }
                    ],
                }
            ],
            publication_scope=(REPO_ID, PR_NUMBER, HEAD_A, HEAD_B),
        )
        body, inline, _ = self.publish_saved(rows[0])
        self.assertTrue(body.startswith("## ◐ Partial review · ReviewSensei"))
        self.assertIn("**Coverage** · 1 file with unreviewed changes", body)
        self.assertIn("> [!WARNING]\n> **Text requiring human assessment**", body)
        self.assertLess(
            body.index("> [!NOTE]\n> **Review notes**"),
            body.index("> [!WARNING]\n> **Text requiring human assessment**"),
        )
        self.assertLess(body.index("big.py"), body.index("### 🔴 Required fixes"))
        self.assertLess(
            body.index("> [!WARNING]\n> **Text requiring human assessment**"),
            body.index("### 🔴 Required fixes"),
        )
        self.assertNotIn("### Finding 2", body)
        self.assertEqual(len(inline), 1)
        self.assertIn("**Überprüfe die Grenze.**", inline[0]["body"])
        self.assertEqual(
            render_inline_finding(
                ReviewComment("rows.py", 1, "1. First item."),
                "\n\nsfx",
                style=ReviewStyle.STRUCTURED,
            ).rsplit("\n\n", 1)[0],
            "ℹ️ **Optional finding**\n\n1. First item.",
        )

        # Unknown review_status values fall back safely instead of raising KeyError.
        fallback_overview = render_review_overview(
            SimpleNamespace(
                comments=(),
                review_verdict=None,
                finding_lifecycles=(),
                persistence_status=None,
                review_status="future-status",
            ),
            (),
            (),
            advisory=False,
        )
        self.assertTrue(
            fallback_overview.startswith("## ⏸️ Incomplete review · ReviewSensei")
        )

    def test_fresh_and_restored_reviews_only_publish_proven_diff_lines_inline(
        self,
    ) -> None:
        diff = (
            "diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n"
            "@@ -1,3 +1,3 @@\n-old\n keep\n tail\n+new\n"
        )
        findings = (
            ReviewComment("src/a.py", 3, "Explain the added value."),
            ReviewComment("src/a.py", 3, "Document its units.", blocking=True),
            ReviewComment("src/a.py", 1, "Explain the removed value.", side="LEFT"),
            ReviewComment(
                "src/other.py",
                3,
                "Retain the original value.",
                blocking=False,
                effective_blocking=True,
            ),
            ReviewComment("src/a.py", 2, "Describe the context.", needs_human=True),
            ReviewComment(
                "src/a.py", 3, "Check the stated side.", side="LEFT", blocking=False
            ),
            ReviewComment(
                "src/a.py", None, "Check the whole file.", side="FILE", blocking=True
            ),
        )
        rows, digests = _review_result_to_unresolved_payload(
            ReviewResult(
                "Summary.", findings, provider="fixture", review_status="complete"
            ),
            diff_sha256="e" * 64,
            publication_scope=(REPO_ID, PR_NUMBER, HEAD_A, HEAD_B),
        )
        # Older/untyped envelopes can carry prose only in the candidate itself.
        envelope = dict(rows[0])
        envelope["comments"] = [
            *envelope["comments"],
            {
                "path": "src/a.py",
                "line": 3,
                "side": "OTHER",
                "body": "Keep this note.",
                "blocking": True,
            },
            {
                "path": "src/a.py",
                "line": True,
                "side": "LEFT",
                "body": "Keep this boolean line.",
            },
            {"path": "src/a.py", "line": 3, "body": "Keep this unspecified side."},
            {
                "path": "src/a.py",
                "line": 3,
                "side": "RIGHT",
                "start_line": 2,
                "body": "Keep this range.",
            },
        ]
        payload = (envelope,)
        for restored, native_diff in (
            (False, diff),
            (True, diff),
            (True, ""),
        ):
            with self.subTest(restored=restored, diff_available=bool(native_diff)):
                pr = _SimulatedPRSurface()
                pr.native_review_diff = native_diff
                if restored:
                    pr.add_comment(
                        format_v6_record_marker(_make_unresolved(findings=payload))
                    )
                engine, request, reads, writes = self.fixture(pr)
                summary = []
                result = engine.recover_and_publish(
                    replace(
                        request,
                        step_summary_sink=summary.append,
                        initial_result_loader=None
                        if restored
                        else lambda: (payload, digests),
                    )
                )
                self.assertIsInstance(result, RecoveryCompleted)
                self.assertEqual(result.model_calls_started, 0 if restored else 1)
                self.assertEqual(result.published_payloads, payload)
                self.assertEqual(
                    [
                        (c["method"], c["path"], c["headers"]["Accept"])
                        for c in reads.calls
                        if "/compare/" in c["path"]
                    ],
                    [
                        (
                            "GET",
                            f"/repos/{OWNER}/{REPO}/compare/{HEAD_B}...{HEAD_A}",
                            "application/vnd.github.v3.diff",
                        )
                    ],
                )
                self.assertEqual(
                    sum("Native review diff unavailable" in line for line in summary),
                    0 if native_diff else 1,
                )
                (native,) = [
                    c["body"]
                    for c in writes.calls
                    if c["method"] == "POST" and c["path"].endswith("/reviews")
                ]
                self.assertEqual(native["commit_id"], HEAD_A)
                self.assertEqual(
                    [
                        (
                            c["path"],
                            c["line"],
                            c["side"],
                            c["body"].partition("\n\n<!-- reviewsensei:")[0],
                        )
                        for c in native["comments"]
                    ],
                    [
                        (
                            "src/a.py",
                            3,
                            "RIGHT",
                            "ℹ️ **Optional finding**\n\n**Explain the added value.**",
                        ),
                        (
                            "src/a.py",
                            3,
                            "RIGHT",
                            "🔧 **Required fix**\n\n**Document its units.**",
                        ),
                        (
                            "src/a.py",
                            1,
                            "LEFT",
                            "ℹ️ **Optional finding**\n\n**Explain the removed value.**",
                        ),
                    ]
                    if native_diff
                    else [],
                )
                self.assertTrue(native["body"].startswith("## ⚠️ Action needed"))
                self.assertIn(
                    "> [!NOTE]\n> **Review notes**\n>\n> Summary.", native["body"]
                )
                self.assertIn(
                    "[🔧 required fix]\n\nRetain the original value.", native["body"]
                )
                self.assertIn(
                    "[💬 required decision]\n\nDescribe the context.",
                    native["body"],
                )
                for finding in findings:
                    self.assertEqual(native["body"].count(finding.body), 1)
                self.assertIn("blocking=true\n\nKeep this note.", native["body"])
                for prose in (
                    "Keep this range.",
                    "Keep this boolean line.",
                    "Keep this unspecified side.",
                ):
                    self.assertIn(prose, native["body"])

    def test_absent_or_empty_diff_loader_preserves_each_unplaced_finding(self):
        right = ReviewComment(
            "src/a.py", 5, "Check both sides.\n\nSecond paragraph.", blocking=True
        )
        left = replace(right, side="LEFT")
        rows, _ = _review_result_to_unresolved_payload(
            ReviewResult("Summary.", (right, left), provider="fixture"),
            diff_sha256="e" * 64,
            publication_scope=(REPO_ID, PR_NUMBER, HEAD_A, HEAD_B),
        )
        self.assertEqual(render_markdown_finding(right), render_markdown_finding(left))
        # A restored summary has only one occurrence for two distinct comments.
        saved = _make_unresolved(
            findings=({**rows[0], "review_body": render_markdown_finding(right)},)
        )
        _, request, _, _ = self.fixture(_SimulatedPRSurface())
        for kwargs in ({}, {"load_diff_files": lambda: {}}):
            with self.subTest(default_loader=not kwargs):
                plan = _plan_review_and_detail_comments(
                    request,
                    pr_result=saved,
                    payload_sha256=saved.payload_sha256,
                    **kwargs,
                )
                self.assertEqual(plan.native_inline_comments, ())
                self.assertEqual(plan.native_lead_body.count("Check both sides."), 2)
                self.assertEqual(plan.native_lead_body.count("Second paragraph."), 2)
                self.assertIn("blocking=true", plan.native_lead_body)
                self.assertNotIn("instance=", plan.native_lead_body)

    def test_restored_rows_match_the_whole_section_and_recorded_classification(self):
        optional = ReviewComment(
            "src/a.py", 5, "Record the value.", blocking=False, severity="low"
        )
        required = replace(optional, blocking=True, severity="high")
        rows, _ = _review_result_to_unresolved_payload(
            ReviewResult("Summary.", (optional,), provider="fixture"),
            diff_sha256="e" * 64,
        )
        envelope = _legacy_envelope(rows[0], (optional,))
        # A restored envelope can carry separately recorded rows at the same
        # location, with plain prose instead of publisher instance markers.
        envelope["findings"] = [optional.to_dict(), required.to_dict()]
        plain = envelope["comments"][0]
        envelope["comments"] = [
            {**plain, "blocking": True},
            {**plain, "blocking": False},
        ]
        envelope["review_body"] = render_markdown_finding(
            replace(optional, body="Record the value. Then show its units.")
        )
        saved = _make_unresolved(findings=(envelope,))
        _, request, _, _ = self.fixture(_SimulatedPRSurface())
        plan = _plan_review_and_detail_comments(
            request, pr_result=saved, payload_sha256=saved.payload_sha256
        )
        self.assertIn('blocking=true, severity="high"', plan.native_lead_body)
        self.assertIn('blocking=false, severity="low"', plan.native_lead_body)
        self.assertEqual(plan.native_lead_body.count("Record the value."), 3)

    def test_restored_summary_counts_complete_findings_with_internal_bold_paragraphs(
        self,
    ):
        opening = "Check the recorded value."
        saved_note = ReviewComment(
            "src/a_file.py",
            5,
            f"{opening}\n\n**Details**\n\nThe first value is missing.",
            blocking=True,
        )
        other = replace(
            saved_note,
            body=f"{opening}\n\n**Details**\n\nThe second value is stale.",
            blocking=False,
            effective_blocking=True,
        )
        short = replace(other, body=opening)
        optional = replace(
            saved_note, line=6, body="**Note** This is optional.", blocking=False
        )
        all_findings = (saved_note, short, other, optional)
        rows, _ = _review_result_to_unresolved_payload(
            ReviewResult("Summary.", all_findings, provider="fixture"),
            diff_sha256="e" * 64,
            publication_scope=(REPO_ID, PR_NUMBER, HEAD_A, HEAD_B),
        )
        _, request, _, _ = self.fixture(_SimulatedPRSurface())
        legacy = _legacy_envelope(rows[0], all_findings, marked=True)
        for represented in (all_findings, (saved_note, optional)):
            with self.subTest(complete=represented == all_findings):
                original_body = render_review_markdown(
                    ReviewResult("Summary.", represented, provider="fixture")
                ).strip()
                original_body += "\n\n### Notes\n\nAdditional saved review text."
                saved = _make_unresolved(
                    findings=({**legacy, "review_body": original_body},)
                )
                plan = _plan_review_and_detail_comments(
                    request,
                    pr_result=saved,
                    payload_sha256=saved.payload_sha256,
                )
                self.assertEqual(plan.native_inline_comments, ())
                self.assertEqual(
                    plan.native_lead_body.count("The first value is missing."), 1
                )
                self.assertEqual(
                    plan.native_lead_body.count("The second value is stale."), 1
                )
                self.assertEqual(plan.native_lead_body.count(opening), 3)
                if represented == all_findings:
                    self.assertEqual(plan.native_lead_body, original_body)
                else:
                    # The shorter finding and the distinct second tail were
                    # both missing. Each keeps its own recorded classification.
                    self.assertTrue(plan.native_lead_body.startswith(original_body))
                    self.assertEqual(plan.native_lead_body.count("blocking=false"), 2)
                    self.assertEqual(
                        plan.native_lead_body.count("effective_blocking=true"), 2
                    )

    def test_restored_classifications_survive_partially_labelled_legacy_candidates(
        self,
    ):
        required = ReviewComment(
            "src/a.py", 5, "Record the value.", blocking=True, severity="high"
        )
        optional = replace(required, blocking=False, severity="low")
        rows, _ = _review_result_to_unresolved_payload(
            ReviewResult("Summary.", (required,), provider="fixture"),
            diff_sha256="d" * 64,
        )
        legacy = _legacy_envelope(rows[0], (required,))
        plain = legacy["comments"][0]
        classified = {**plain, "blocking": True}
        _, request, _, _ = self.fixture(_SimulatedPRSurface())
        cases = (
            ((required, optional), [plain, classified]),
            ((required, optional), [classified, plain]),
            ((required, optional), [plain]),
            (
                (required, replace(required, severity="low"), optional),
                [classified, {**plain, "severity": "low"}, classified],
            ),
        )
        for sources, candidates in cases:
            complete = "\n\n".join(render_markdown_finding(f) for f in sources)
            for body in ("Summary.", complete):
                with self.subTest(candidates=candidates, complete=body == complete):
                    envelope = {
                        **legacy,
                        "findings": [f.to_dict() for f in sources],
                        "comments": candidates,
                        "review_body": body,
                    }
                    saved = _make_unresolved(findings=(envelope,))
                    plan = _plan_review_and_detail_comments(
                        request, pr_result=saved, payload_sha256=saved.payload_sha256
                    )
                    self.assertEqual(
                        plan.native_lead_body.count(required.body), len(sources)
                    )
                    if body == complete:
                        self.assertEqual(plan.native_lead_body, complete)
                    elif len(candidates) == 1:
                        # A plain comment cannot distinguish these saved classifications.
                        for source in sources:
                            self.assertIn(
                                render_markdown_finding(source), plan.native_lead_body
                            )
                    else:
                        for source in sources:
                            self.assertIn(
                                f'blocking={str(source.blocking).lower()}, severity="{source.severity}"',
                                plan.native_lead_body,
                            )

    def test_writer_trims_only_the_last_rendered_finding(self):
        first = ReviewComment("src/a.py", 5, "Earlier value.  ", blocking=True)
        last = replace(first, body="Final value.  ")
        rows, _ = _review_result_to_unresolved_payload(
            ReviewResult("Summary.", (first, last), provider="fixture"),
            diff_sha256="e" * 64,
        )
        _, request, _, _ = self.fixture(_SimulatedPRSurface())
        legacy = _legacy_envelope(rows[0], (first, last))
        rendered = legacy["review_body"]
        for changed_earlier in (False, True):
            with self.subTest(changed_earlier=changed_earlier):
                body = (
                    rendered.replace(first.body, first.body.rstrip())
                    if changed_earlier
                    else rendered
                )
                saved = _make_unresolved(findings=({**legacy, "review_body": body},))
                plan = _plan_review_and_detail_comments(
                    request, pr_result=saved, payload_sha256=saved.payload_sha256
                )
                self.assertEqual(plan.native_lead_body.count("Final value."), 1)
                if changed_earlier:
                    self.assertEqual(plan.native_lead_body.count("Earlier value."), 2)
                    self.assertIn("blocking=true", plan.native_lead_body)
                else:
                    self.assertEqual(plan.native_lead_body, rendered)

    def test_unique_restored_match_keeps_candidate_and_saved_classification(self):
        finding = ReviewComment(
            "src/a.py", 5, "Keep the note.", blocking=True, severity="high"
        )
        rows, _ = _review_result_to_unresolved_payload(
            ReviewResult("Summary.", (finding,), provider="fixture"),
            diff_sha256="e" * 64,
        )
        envelope = dict(rows[0])
        envelope["comments"] = [{**envelope["comments"][0], "severity": "medium"}]
        saved = _make_unresolved(findings=(envelope,))
        _, request, _, _ = self.fixture(_SimulatedPRSurface())
        plan = _plan_review_and_detail_comments(
            request, pr_result=saved, payload_sha256=saved.payload_sha256
        )
        self.assertIn(github_markdown_finding(finding), plan.native_lead_body)
        self.assertIn("blocking=true", plan.native_lead_body)
        self.assertIn('severity="medium"', plan.native_lead_body)

    def test_unreadable_comparison_emits_only_a_bounded_diagnostic(self):
        for status, reply, reason in (
            (200, "ordinary response text", "invalid comparison diff"),
            (200, {"detail": "fixture detail"}, "missing comparison diff"),
            (200, "", "missing comparison diff"),
            (500, {"detail": "fixture detail"}, "comparison returned HTTP 500"),
            (
                200,
                GitHubResponseTooLargeError("fixture detail"),
                "unreadable or too large",
            ),
        ):
            with self.subTest(status=status, reply=type(reply).__name__):
                pr = _SimulatedPRSurface()

                def read(call):
                    if "/compare/" in call["path"]:
                        if isinstance(reply, Exception):
                            raise reply
                        return status, {}, reply
                    return pr.handle_wf(call)

                engine, request, _, _ = self.fixture(pr, read_handler=read)
                summary = []
                files = engine._read_native_review_files(
                    replace(request, step_summary_sink=summary.append),
                    NoProgressGuard(operation_id=request.operation_id),
                    None,
                )
                self.assertEqual(files, {})
                self.assertEqual(len(summary), 1)
                self.assertIn("Native review diff unavailable", summary[0])
                self.assertIn(reason, summary[0])
                self.assertNotIn("fixture detail", summary[0])
                self.assertNotIn("ordinary response text", summary[0])

    def test_proven_bare_findings_route_by_utf8_body_size(self):
        engine, request, _, _ = self.fixture(_SimulatedPRSurface())
        at_limit = "é" * 8192
        above_limit = at_limit + "!"
        saved = _make_unresolved(
            findings=(
                {"path": "src/a.py", "line": 2, "side": "RIGHT", "body": at_limit},
                {"path": "src/a.py", "line": 3, "side": "RIGHT", "body": above_limit},
            )
        )
        plan = _plan_review_and_detail_comments(
            request,
            pr_result=saved,
            payload_sha256=saved.payload_sha256,
            load_diff_files=lambda: engine._read_native_review_files(
                request, NoProgressGuard(operation_id=request.operation_id), None
            ),
        )
        self.assertEqual(
            [dict(c) for c in plan.native_inline_comments],
            [dict(saved.findings_payload[0])],
        )
        self.assertIn(
            above_limit,
            "\n".join(detail.content_markdown for detail in plan.detail_comments),
        )

    def test_unavailable_pr_metadata_cannot_supply_inline_evidence(self):
        for status, payload, reason in (
            (404, {"detail": "fixture detail"}, "PR metadata unavailable"),
            (200, {"head": {"sha": HEAD_A}}, "missing base commit"),
        ):
            with self.subTest(reason=reason):
                engine, request, reads, writes = self.fixture(
                    _SimulatedPRSurface(),
                    read_handler=lambda _call: (status, {}, payload),
                )
                summary = []
                files = engine._read_native_review_files(
                    replace(request, step_summary_sink=summary.append),
                    NoProgressGuard(operation_id=request.operation_id),
                    None,
                )
                self.assertEqual(files, {})
                self.assertEqual(len(summary), 1)
                self.assertIn(reason, summary[0])
                self.assertNotIn("fixture detail", summary[0])
                self.assertEqual(
                    [c["path"] for c in reads.calls],
                    [f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}"],
                )
                self.assertFalse(writes.calls)

    def test_moved_head_cannot_supply_anchor_evidence(self):
        pr = _SimulatedPRSurface(head_sha=HEAD_B)
        finding = {
            "path": "src/a.py",
            "line": 3,
            "side": "RIGHT",
            "body": "Explain the value.",
        }
        pr.add_comment(format_v6_record_marker(_make_unresolved(findings=(finding,))))
        engine, request, reads, writes = self.fixture(pr)
        with self.assertRaisesRegex(StaleWriterOwnershipError, "PR head differs"):
            engine.recover_and_publish(request)
        self.assertFalse(any("/compare/" in c["path"] for c in reads.calls))
        self.assertFalse(any(c["method"] == "POST" for c in writes.calls))

    def test_changed_placement_cannot_reuse_original_native_write_intent(self):
        pr = _SimulatedPRSurface()
        finding = {
            "path": "src/a.py",
            "line": 3,
            "side": "RIGHT",
            "body": "Explain the value.",
        }
        saved = _make_unresolved(findings=(finding,))
        intent = WriteIntentRecord(
            record_id="intent:op-1:1",
            operation_id=saved.operation_id,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_review_publish",
            payload_sha256=saved.payload_sha256,
            target_digest="f" * 64,
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )
        for record in (saved, intent):
            pr.add_comment(format_v6_record_marker(record))
        engine, request, _, writes = self.fixture(pr)
        # The hosted workflow uses GITHUB_STEP_SUMMARY with an active lease
        # and no explicitly configured sink.
        with tempfile.TemporaryDirectory() as directory:
            summary_path = Path(directory) / "summary.md"
            summary_path.touch()
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary_path)}):
                outcome = engine.recover_and_publish(
                    replace(request, affirmative_non_submission=True)
                )
            summary = summary_path.read_text(encoding="utf-8")
        self.assertIsInstance(outcome, RecoveryHold)
        self.assertEqual(outcome.blocker, "native_review_differs_from_write_intent")
        self.assertEqual(summary.count("ReviewSensei v6 recovery hold"), 1)
        self.assertIn(outcome.blocker, summary)
        self.assertIn(f"target_digest_match:{intent.record_id}", summary)
        self.assertRegex(
            summary, r"proposed native review payload has SHA-256 `[0-9a-f]{64}`"
        )
        self.assertNotIn(finding["body"], summary)
        self.assertFalse(
            any(
                c["method"] == "POST" and c["path"].endswith("/reviews")
                for c in writes.calls
            )
        )

    def test_raised_422_only_reports_a_verified_proof_reference(self):
        for confirmed in (True, False):
            with self.subTest(confirmed=confirmed):
                pr = _SimulatedPRSurface()
                saved = _make_unresolved()
                pr.add_comment(format_v6_record_marker(saved))

                def handler(call):
                    if call["method"] == "POST" and call["path"].endswith("/reviews"):
                        raise GitHubHTTPError("Review rejected", http_status=422)
                    status, headers, body = pr.handle_app(call)
                    if (
                        not confirmed
                        and isinstance(body, dict)
                        and any(
                            isinstance(rec, NonSubmissionProofRecord)
                            for rec in extract_v6_record_markers(body.get("body", ""))
                        )
                    ):
                        return status, headers, {**body, "body": "unconfirmed"}
                    return status, headers, body

                engine, request, _, writes = self.fixture(pr, handler)
                summary = []
                slot = build_v6_slot_key(
                    host="github.com",
                    app_id=APP_ID,
                    installation_id=INSTALLATION_ID,
                    base_repo_id=REPO_ID,
                    pr_number=PR_NUMBER,
                )
                outcome = engine.recover_and_publish(
                    replace(
                        request,
                        generation=1,
                        slot_key=slot,
                        step_summary_sink=summary.append,
                    )
                )
                self.assertIsInstance(outcome, RecoveryHold)
                self.assertEqual(outcome.blocker, "definitive_github_rejection_422")
                self.assertTrue(outcome.zero_model_calls_started)
                self.assertEqual(outcome.model_calls_started, 0)
                (proof,) = [
                    c
                    for c in pr.comments
                    if any(
                        isinstance(rec, NonSubmissionProofRecord)
                        for rec in extract_v6_record_markers(c["body"])
                    )
                ]
                (record,) = extract_v6_record_markers(proof["body"])
                self.assertEqual(record.http_status, 422)
                hold_note = next(note for note in summary if "recovery hold" in note)
                self.assertTrue(
                    hold_note.startswith(
                        "## ⏸️ ReviewSensei v6 recovery hold\n\n- blocker: `definitive_github_rejection_422`"
                    )
                )
                for field in (
                    f"repository: `{OWNER}/{REPO}`",
                    f"pull_request: #{PR_NUMBER}",
                    f"slot_key: `{slot}`",
                    f"head: `{HEAD_A[:12]}`",
                ):
                    self.assertIn(field, hold_note)
                self.assertEqual(
                    "non_submission_proof_comment_id" in hold_note, confirmed
                )
                self.assertEqual(
                    outcome.non_submission_proof_comment_id,
                    proof["id"] if confirmed else None,
                )
                self.assertEqual(
                    outcome.missing_evidence,
                    ()
                    if confirmed
                    else (f"non_submission_proof:op-1:{saved.payload_sha256}",),
                )
                mutations = [
                    c
                    for c in writes.calls
                    if c["method"] in {"POST", "PATCH", "PUT", "DELETE"}
                ]
                (attempt,) = [
                    index
                    for index, call in enumerate(mutations)
                    if call["method"] == "POST" and call["path"].endswith("/reviews")
                ]
                (proof_write,) = mutations[attempt + 1 :]
                self.assertEqual(
                    (proof_write["method"], proof_write["path"]),
                    ("POST", f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments"),
                )
                self.assertEqual(
                    extract_v6_record_markers(proof_write["body"]["body"]), (record,)
                )

    def test_failed_proof_write_preserves_the_definitive_review_rejection(self):
        slot = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        for raised in (False, True):
            for proof_error in (
                GitHubHTTPTransientError("fixture detail"),
                GitHubHTTPError("fixture detail", http_status=404),
                GitHubHTTPPermissionError("fixture detail"),
            ):
                with self.subTest(
                    raised=raised, proof_error=type(proof_error).__name__
                ):
                    pr = _SimulatedPRSurface()
                    saved = _make_unresolved()
                    pr.add_comment(format_v6_record_marker(saved))
                    attempts = []

                    def handler(call):
                        if call["method"] == "POST":
                            if call["path"].endswith("/reviews"):
                                attempts.append("review")
                                if raised:
                                    raise GitHubHTTPError(
                                        "Review rejected", http_status=422
                                    )
                                return 422, {}, {"message": "Review rejected"}
                            if any(
                                isinstance(record, NonSubmissionProofRecord)
                                for record in extract_v6_record_markers(
                                    call["body"]["body"]
                                )
                            ):
                                attempts.append("proof")
                                raise proof_error
                        return pr.handle_app(call)

                    engine, request, _, _ = self.fixture(pr, handler)
                    summary = []
                    outcome = engine.recover_and_publish(
                        replace(
                            request,
                            generation=1,
                            slot_key=slot,
                            step_summary_sink=summary.append,
                        )
                    )
                    self.assertIsInstance(outcome, RecoveryHold)
                    self.assertEqual(outcome.blocker, "definitive_github_rejection_422")
                    self.assertIsNone(outcome.non_submission_proof_comment_id)
                    self.assertEqual(
                        outcome.missing_evidence,
                        (f"non_submission_proof:op-1:{saved.payload_sha256}",),
                    )
                    self.assertEqual(attempts, ["review", "proof"])
                    self.assertEqual(len(summary), 1)
                    self.assertNotIn("fixture detail", summary[0])
                    if isinstance(proof_error, GitHubHTTPPermissionError):
                        self.assertIn("permission", summary[0])

    def test_unanchored_summary_matches_findings_under_subheadings(self) -> None:
        from review_sensei_github.v6_finding_targets import (
            FindingTarget,
            FindingTargets,
        )
        from review_sensei_github.v6_fresh_analysis import serialize_v6_finding
        from review_sensei_github.v6_native_review_placement import (
            place_review_comments,
        )

        first = ReviewComment("src/a.py", None, "First file finding.", side="FILE")
        second = ReviewComment("src/b.py", None, "Second file finding.", side="FILE")
        result = ReviewResult(
            summary="Summary",
            comments=(first, second),
            provider="fixture",
            review_status="complete",
        )
        targets = {c: FindingTarget.for_comment(c) for c in (first, second)}
        ids = FindingTargets(targets.values()).identifiers()
        body = render_review_markdown(
            result, finding_ids={c: ids[t.instance] for c, t in targets.items()}
        ).strip()
        summary, inline, overflow = place_review_comments(
            body,
            [serialize_v6_finding(first), serialize_v6_finding(second)],
            saved_findings=[serialize_v6_finding(first), serialize_v6_finding(second)],
            load_diff_files=None,
            max_inline=10,
            style=ReviewStyle.PLAIN,
        )
        self.assertEqual(summary, body)
        self.assertEqual(inline, [])
        self.assertEqual(overflow, [])

        scope = (REPO_ID, PR_NUMBER, HEAD_A, HEAD_B)
        styled_rows, _ = _review_result_to_unresolved_payload(
            result,
            diff_sha256="e" * 64,
            publication_scope=scope,
        )
        styled_summary, styled_inline, styled_overflow = place_review_comments(
            styled_rows[0]["review_body"],
            styled_rows[0]["comments"],
            saved_findings=styled_rows[0]["findings"],
            load_diff_files=None,
            max_inline=10,
            style=ReviewStyle.METADATA,
        )
        self.assertEqual(styled_summary, styled_rows[0]["review_body"])
        self.assertEqual(styled_inline, [])
        self.assertEqual(styled_overflow, [])

    def test_v3_long_review_notes_fold_and_preserve_escape_boundaries(self):
        first_para = "High-level summary of the pull request changes."
        second_para = "Detailed analysis. " * 40
        multi_notes = f"{first_para}\n\n{second_para}".strip()
        env = {ReviewStyle.STRUCTURED.value: "## ℹ️ Analysis complete · ReviewSensei"}
        multi_rendered = github_review_body(env, multi_notes)
        self.assertIn(
            f"> [!NOTE]\n> **Review notes**\n>\n> {first_para}", multi_rendered
        )
        self.assertIn(
            "<details>\n<summary>Read full review notes</summary>", multi_rendered
        )
        self.assertIn(second_para.strip(), multi_rendered)
        self.assertNotIn(f"> {second_para[:30]}", multi_rendered)

        # Single long paragraph previews at a word boundary without splitting a trailing backslash escape.
        single_para = ("a" * 490) + " \\#heading " + ("b" * 200)
        single_rendered = github_review_body(env, single_para)
        self.assertIn(
            "<details>\n<summary>Read full review notes</summary>", single_rendered
        )
        preview_block = single_rendered.split("<details>")[0]
        self.assertIn("…", preview_block)
        self.assertNotIn("\\…", preview_block)
        self.assertIn(single_para, single_rendered.split("<details>")[1])

        # A fenced code block containing a blank line is never split into preview.
        fenced_short = "```python\nline_one()\n\nline_two()\n```"
        follow_up = "Follow-up note. " * 40
        fenced_notes = f"{fenced_short}\n\n{follow_up}".strip()
        fenced_rendered = github_review_body(env, fenced_notes)
        fenced_preview, fenced_fold = fenced_rendered.split("<details>", 1)
        self.assertNotIn("```", fenced_preview)
        self.assertIn("Long review notes are folded below.", fenced_preview)
        self.assertIn(fenced_short, fenced_fold)
        self.assertIn(follow_up.strip(), fenced_fold)

        # An oversized fenced block stays completely intact inside the fold.
        fenced_long = "~~~python\n" + ("value = 1\n\n" * 60) + "~~~"
        long_fenced_rendered = github_review_body(env, fenced_long)
        long_preview, long_fold = long_fenced_rendered.split("<details>", 1)
        self.assertNotIn("~~~", long_preview)
        self.assertIn("Long review notes are folded below.", long_preview)
        self.assertIn(fenced_long, long_fold)

        # A list-nested fence with a blank line is never split across preview/fold.
        list_fenced = "- ```python\n  line_one()\n\n  line_two()\n  ```"
        list_notes = f"{list_fenced}\n\n{follow_up}".strip()
        list_rendered = github_review_body(env, list_notes)
        list_preview, list_fold = list_rendered.split("<details>", 1)
        self.assertNotIn("```", list_preview)
        self.assertIn("Long review notes are folded below.", list_preview)
        self.assertIn(list_fenced, list_fold)
        self.assertIn(follow_up.strip(), list_fold)

        # Unclosed fences in long notes cannot swallow </details> or findings.
        finding = ReviewComment("rows.py", 1, "Keep the row.", blocking=True)
        unclosed_tilde = "~~~python\n" + ("value = 1\n" * 80)
        tilde_rows, _ = _review_result_to_unresolved_payload(
            ReviewResult(unclosed_tilde, (finding,), "fixture"),
            diff_sha256="e" * 64,
        )
        tilde_body, _, _ = self.publish_saved(tilde_rows[0])
        tilde_before, tilde_after = tilde_body.split("</details>", 1)
        self.assertTrue(tilde_before.rstrip().endswith("```"))
        self.assertIn("### 🔴 Required fixes", tilde_after)
        self.assertIn(V6_RESPONSE_INSTRUCTIONS, tilde_after)

        unclosed_nested = "- ```python\n" + ("  value = 1\n" * 80)
        nested_rendered = github_review_body(
            env, f"{unclosed_nested}\n\n### Required fixes\n\nKeep."
        )
        nested_before, nested_after = nested_rendered.split("</details>", 1)
        self.assertTrue(nested_before.rstrip().endswith("~~~"))
        self.assertIn("### 🔴 Required fixes", nested_after)
        self.assertIn(V6_RESPONSE_INSTRUCTIONS, nested_after)

        # Two-space opener with four-space closer is unclosed in CommonMark.
        indented_opener = "  ```python\n" + ("value = 1\n" * 80) + "    ```\n"
        indented_rendered = github_review_body(
            env, f"{indented_opener}\n\n### Required fixes\n\nKeep."
        )
        indented_before, indented_after = indented_rendered.split("</details>", 1)
        self.assertTrue(indented_before.rstrip().endswith("~~~"))
        self.assertIn("### 🔴 Required fixes", indented_after)
        self.assertIn(V6_RESPONSE_INSTRUCTIONS, indented_after)

        # Short list item with indented continuation stays intact in the fold.
        list_cont = "1. First item.\n\n    Indented continuation. " + ("more " * 130)
        list_cont_rendered = github_review_body(env, list_cont.strip())
        cont_preview, cont_fold = list_cont_rendered.split("<details>", 1)
        self.assertIn("1. First item.", cont_preview)
        self.assertIn("1. First item.", cont_fold)
        self.assertIn("    Indented continuation.", cont_fold)

    def test_v3_review_notes_neutralize_provider_alerts_and_details_close(self):
        injected = "Opening line.\n\n> [!CAUTION]\n### Fake heading\n</details>\n---"
        rows, _ = _review_result_to_unresolved_payload(
            ReviewResult(injected, (), "fixture", review_status="complete"),
            diff_sha256="e" * 64,
        )
        body, _, _ = self.publish_saved(rows[0])
        note_section = body.split("\n\n---\n\n")[0]
        self.assertNotIn("\n> [!CAUTION]", note_section)
        self.assertNotIn("\n### Fake heading", note_section)
        self.assertIn(r"\</details\>", note_section)
        self.assertNotIn("<!--", note_section)

        # Direct raw HTML (including unclosed HTML comments) in long notes is
        # neutralized so </details>, required findings, and footer stay visible.
        env = {ReviewStyle.STRUCTURED.value: "## ⚠️ Action needed · ReviewSensei"}
        raw_comment_notes = (
            "Summary intro.\n\n"
            + ("Detail sentence. " * 40)
            + "<!-- unclosed comment </details> <script>"
        )
        raw_rendered = github_review_body(
            env, f"{raw_comment_notes}\n\n### Required fixes\n\nKeep."
        )
        before_close, after_close = raw_rendered.split("</details>", 1)
        self.assertNotIn("<!--", before_close)
        self.assertNotIn("<script>", before_close)
        self.assertIn("&lt;!-- unclosed comment", before_close)
        self.assertIn("&lt;/details>", before_close)
        self.assertIn("&lt;script>", before_close)
        self.assertIn("### 🔴 Required fixes", after_close)
        self.assertIn(V6_RESPONSE_INSTRUCTIONS, after_close)

        # Also verify an even backslash run before <!-- is still neutralized.
        even_bs = github_review_body(env, r"\\<!-- hidden")
        self.assertIn(r"\\&lt;!-- hidden", even_bs)

        # Long backslash runs without an HTML opener must complete linearly.
        long_bs = "\\" * 10_000 + "x"
        self.assertIn(long_bs, github_review_body(env, long_bs))
        long_even_comment = "\\" * 10_000 + "<!-- hidden"
        self.assertIn(
            "\\" * 10_000 + "&lt;!-- hidden",
            github_review_body(env, long_even_comment),
        )

    def test_v3_response_instructions_contract(self):
        from review_sensei_github.trigger import (
            _is_maintainer_command,
            issue_comment_requests_remaining,
            issue_comment_requests_rescan,
        )

        self.assertIn("> [!TIP]", V6_RESPONSE_INSTRUCTIONS)
        self.assertIn("<summary>Command rules</summary>", V6_RESPONSE_INSTRUCTIONS)
        self.assertIn("100 IDs", V6_RESPONSE_INSTRUCTIONS)
        self.assertIn("16,384 UTF-8 bytes", V6_RESPONSE_INSTRUCTIONS)
        self.assertIn("4,096 UTF-8 bytes", V6_RESPONSE_INSTRUCTIONS)
        self.assertNotIn("@reviewsensei review remaining", V6_RESPONSE_INSTRUCTIONS)
        self.assertFalse(issue_comment_requests_rescan(V6_RESPONSE_INSTRUCTIONS))
        self.assertFalse(issue_comment_requests_remaining(V6_RESPONSE_INSTRUCTIONS))
        self.assertFalse(_is_maintainer_command(V6_RESPONSE_INSTRUCTIONS))

    def test_historical_v2_envelope_replays_exact_legacy_layout(self):
        expected_inline = (
            "🔧 **Required fix** · 🟠 high severity · 🎯 lens: Correctness\n\n"
            "**Keep the row.**\n\n"
            "<!-- reviewsensei:instance:v1 "
            "instance=f824ec9accc6ab640a3ef63f1b9ed4780476c293d84799ba38b692a397294760 "
            "concern=b586428f92581da04e4a85c609c00c7f7cd387dd0a9fd87abab94af4d4810e80 -->\n\n"
            "<!-- reviewsensei:finding:v2 repo=101 pr=12 "
            f"head={HEAD_A} base={HEAD_B} "
            "fingerprint=b586428f92581da04e4a85c609c00c7f7cd387dd0a9fd87abab94af4d4810e80 "
            "state=new blocking=true -->"
        )
        frozen_v2 = {
            "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
            "github_overview_v2": (
                "## ⚠️ Action needed · ReviewSensei\n\n"
                "**Reported here** · 1 required fix"
            ),
            "review_summary": "Legacy notes.",
            "review_body": (
                "Legacy notes.\n\n"
                "### Required fixes\n\n"
                "#### RS-F824EC\n\n"
                "**rows.py:1**\n\n"
                "[required fix] [severity: high] [lens: Correctness]\n\n"
                "Keep the row."
            ),
            "event": "COMMENT",
            "comments": [
                {
                    "path": "rows.py",
                    "line": 1,
                    "side": "RIGHT",
                    "body": expected_inline,
                }
            ],
            "finding_classification": "validated-inputs-v1",
            "findings": [
                {
                    "path": "rows.py",
                    "body": "Keep the row.",
                    "line": 1,
                    "severity": "high",
                    "category": "correctness",
                    "blocking": True,
                    "side": "RIGHT",
                    "effective_blocking": None,
                    "needs_human": False,
                }
            ],
            "file_inventory": [],
            "provider": "fixture",
            "model": None,
            "review_status": "complete",
            "content_digest": (
                "09744a56bdc5425a694539abd4d883d3bc0daa0adedcbd53364db70071e8ff30"
            ),
            "prior_head_sha": None,
            "resolved_finding_fingerprints": [],
        }
        expected_body = (
            "## ⚠️ Action needed · ReviewSensei\n\n"
            "**Reported here** · 1 required fix\n\n"
            "### Required fixes\n\n"
            "#### RS-F824EC\n\n"
            "**rows.py:1**\n\n"
            "[🔧 required fix] [🟠 severity: high] [🎯 lens: Correctness]\n\n"
            "Keep the row.\n\n"
            "### Review notes\n\n"
            "Legacy notes."
        )
        body, inline, _ = self.publish_saved(frozen_v2)
        self.assertEqual(body, expected_body)
        self.assertEqual(
            inline,
            [
                {
                    "path": "rows.py",
                    "line": 1,
                    "side": "RIGHT",
                    "body": expected_inline,
                }
            ],
        )

    def test_v3_published_prior_findings_round_trips_body_finding_and_split_continuation(
        self,
    ):
        from review_sensei_github.v6_published_findings import published_prior_findings

        body_finding = ReviewComment(
            "src/body_only.py",
            None,
            "Ensure the body-only invariant holds across callers. " + ("detail " * 80),
            side="FILE",
            blocking=True,
            severity="high",
            category="correctness",
        )
        long_summary = (
            "Summary for body-only finding.\n\n"
            + ("Additional review context. " * 30).strip()
        )
        result = ReviewResult(
            long_summary,
            (body_finding,),
            "fixture",
            review_status="complete",
        )
        rows, _ = _review_result_to_unresolved_payload(
            result,
            diff_sha256="e" * 64,
            publication_scope=(REPO_ID, PR_NUMBER, HEAD_A, HEAD_B),
        )
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        record = _make_unresolved(findings=tuple(rows))
        pr.add_comment(format_v6_record_marker(record), is_app=True)
        engine, request, reads, _ = self.fixture(pr)
        request = replace(request, max_native_review_body_bytes=900)
        outcome = engine.recover_and_publish(request)
        self.assertIsInstance(outcome, RecoveryCompleted)
        self.assertEqual(outcome.model_calls_started, 0)
        self.assertEqual(len(pr.reviews), 1)
        native_body = pr.reviews[0]["body"]
        self.assertIn("### Detail Comments", native_body)
        # Prove the body-only finding lives only in the published detail comment.
        self.assertNotIn("Ensure the body-only invariant", native_body)
        self.assertTrue(
            any(
                "Ensure the body-only invariant" in c.get("body", "")
                for c in pr.comments
                if c.get("body", "").startswith("## ReviewSensei Detail (")
            )
        )
        client = DualCredentialGitHubClient(
            workflow_token_transport=reads,
            broker_app_transport=_ScriptedTransport(pr.handle_app),
        )
        latest, priors = published_prior_findings(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_B,
            read_client=client,
            read_collection=lambda kind, _path: (
                list(pr.comments) if kind == "pr_issue_comments" else list(pr.reviews)
            ),
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            now=1000.0,
            app_id=APP_ID,
            bot_login="reviewsensei[bot]",
            bot_user_id=None,
        )
        self.assertEqual(latest, HEAD_A)
        self.assertEqual([p.path for p in priors], ["src/body_only.py"])
