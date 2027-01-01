"""Unit tests for v6 cross-push finding history & verification (Gap #8)."""

from __future__ import annotations

import base64
import hashlib
import os
import subprocess
import tempfile
import unittest
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_finding_history import (
    MAX_EVIDENCE_EXCERPT_BYTES,
    MAX_RATIONALE_BYTES,
    PriorFinding,
    PriorFindingResolution,
    _bound_incremental_diff_with_paths,
    carried_forward_target,
    fixed_prior_rows,
    format_prior_findings_instructions,
    load_prior_finding_history,
    merge_carried_forward_into_review_body,
    parse_carried_forward_findings,
    read_prior_evidence,
    reconcile_prior_findings,
)
from review_sensei_github.v6_finding_targets import FindingTarget, FindingTargets
from review_sensei_github.v6_fresh_analysis import (
    _review_result_to_unresolved_payload,
    analyze_v6_context,
    execute_v6_batch,
    finalize_v6_fresh_analysis_result,
    prepare_v6_fresh_analysis_context,
)
from review_sensei_github.v6_recovery_engine import (
    RecoveryRequest,
    WriterOwnershipProof,
    _build_review_effect_payload,
    _effect_tag,
    _evidence_binding_for_request,
    _plan_review_and_detail_comments,
)
from review_sensei_github.v6_recovery_ledger import (
    CompletionReceiptRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    canonical_sha256,
    format_v6_record_marker,
)
from review_sensei_github.v6_review_presentation import github_review_body

from review_sensei.bounded_evidence import evidence_manifest, partition_evidence
from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import (
    FindingLifecycleRecord,
    ReviewComment,
    ReviewRequest,
    ReviewResult,
)
from review_sensei.outcomes import ResourceBudget, RunOutcome
from review_sensei.presentation import escape_markdown_label, finding_identifier

OWNER = "octo-org"
REPO = "widget"
REPO_ID = 9001
PR_NUMBER = 42
APP_ID = 777
BOT_LOGIN = "reviewsensei[bot]"
BOT_USER_ID = 8888


def _git(repo_dir: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Bot",
        "GIT_AUTHOR_EMAIL": "bot@example.com",
        "GIT_COMMITTER_NAME": "Test Bot",
        "GIT_COMMITTER_EMAIL": "bot@example.com",
    }
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_dir),
        env=env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return proc.stdout.strip()


class _HistoryGitTransport:
    """In-memory GitHub transport supporting git history, comments, reviews, and compare."""

    def __init__(
        self,
        *,
        commits: Mapping[str, Mapping[str, Any]],
        trees: Mapping[tuple[str, bool], Mapping[str, Any]],
        blobs: Mapping[str, bytes],
        pr_base_sha: str,
        pr_head_sha: str,
        merge_base_sha: str | None = None,
        issue_comments: list[dict[str, Any]] | None = None,
        pr_reviews: list[dict[str, Any]] | None = None,
        pr_review_comments: list[dict[str, Any]] | None = None,
    ) -> None:
        self.commits = dict(commits)
        self.trees = dict(trees)
        self.blobs = dict(blobs)
        self.pr_base_sha = pr_base_sha
        self.pr_head_sha = pr_head_sha
        self.merge_base_sha = merge_base_sha or pr_base_sha
        self.issue_comments = list(issue_comments or [])
        self.pr_reviews = list(pr_reviews or [])
        self.pr_review_comments = list(pr_review_comments or [])

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: dict[str, Any] | None = None,
        timeout_seconds: float | None = None,
    ) -> tuple[int, Mapping[str, str], Any]:
        del method, headers, body, timeout_seconds
        parsed = urlsplit(path)
        qs = parse_qs(parsed.query)

        if parsed.path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}":
            return (
                200,
                {},
                {
                    "number": PR_NUMBER,
                    "title": "Cross-push PR",
                    "state": "open",
                    "head": {"sha": self.pr_head_sha},
                    "base": {"sha": self.pr_base_sha, "repo": {"id": REPO_ID}},
                },
            )

        if parsed.path.startswith(f"/repos/{OWNER}/{REPO}/compare/"):
            return 200, {}, {"merge_base_commit": {"sha": self.merge_base_sha}}

        if parsed.path.startswith(f"/repos/{OWNER}/{REPO}/git/commits/"):
            sha = parsed.path.rsplit("/", 1)[-1]
            commit = self.commits.get(sha)
            if commit is None:
                return 404, {}, {"message": "Not Found"}
            return 200, {}, dict(commit)

        if parsed.path.startswith(f"/repos/{OWNER}/{REPO}/git/trees/"):
            sha = parsed.path.rsplit("/", 1)[-1]
            recursive = qs.get("recursive", ["0"])[0] == "1"
            tree = self.trees.get((sha, recursive)) or (
                self.trees.get((sha, False)) if recursive else None
            )
            if tree is None:
                return 404, {}, {"message": "Not Found"}
            return 200, {}, dict(tree)

        if parsed.path.startswith(f"/repos/{OWNER}/{REPO}/git/blobs/"):
            sha = parsed.path.rsplit("/", 1)[-1]
            blob = self.blobs.get(sha)
            if blob is None:
                return 404, {}, {"message": "Not Found"}
            return (
                200,
                {},
                {
                    "sha": sha,
                    "size": len(blob),
                    "encoding": "base64",
                    "content": base64.b64encode(blob).decode("ascii"),
                },
            )

        if parsed.path == "/graphql":
            return (
                200,
                {},
                {
                    "data": {
                        "repository": {
                            "pullRequest": {
                                "headRefOid": self.pr_head_sha,
                                "reviewThreads": {
                                    "nodes": [],
                                    "pageInfo": {"hasNextPage": False},
                                },
                            }
                        }
                    }
                },
            )
        if parsed.path == f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments":
            return 200, {}, list(self.issue_comments)

        if parsed.path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews":
            return 200, {}, list(self.pr_reviews)

        if parsed.path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/comments":
            return 200, {}, list(self.pr_review_comments)

        return 404, {}, {"message": "Not Found"}


def _export_transport(
    repo_dir: Path,
    *,
    base_sha: str,
    head_sha: str,
    issue_comments: list[dict[str, Any]] | None = None,
    pr_reviews: list[dict[str, Any]] | None = None,
    confirmed: tuple[UnresolvedResultRecord, ...] = (),
    pr_review_comments: list[dict[str, Any]] | None = None,
) -> _HistoryGitTransport:
    commits: dict[str, dict[str, Any]] = {}
    trees: dict[tuple[str, bool], dict[str, Any]] = {}
    blobs: dict[str, bytes] = {}
    for sha in _git(repo_dir, "rev-list", "--all").splitlines():
        tree_sha = _git(repo_dir, "rev-parse", f"{sha}^{{tree}}")
        c_date = _git(repo_dir, "show", "-s", "--format=%cI", sha)
        parents_line = _git(repo_dir, "show", "-s", "--format=%P", sha)
        commits[sha] = {
            "sha": sha,
            "tree": {"sha": tree_sha},
            "committer": {"date": c_date},
            "parents": [{"sha": p} for p in parents_line.split() if p],
        }
        entries: list[dict[str, Any]] = []
        for line in _git(repo_dir, "ls-tree", "-r", tree_sha).splitlines():
            mode_type_sha, path = line.split("\t", 1)
            mode, obj_type, obj_sha = mode_type_sha.split(" ")
            entries.append(
                {
                    "path": path,
                    "type": obj_type,
                    "sha": obj_sha,
                    "mode": mode,
                }
            )
            if obj_type == "blob" and obj_sha not in blobs:
                blobs[obj_sha] = subprocess.check_output(
                    ["git", "cat-file", "blob", obj_sha],
                    cwd=str(repo_dir),
                )
        tree_payload = {
            "sha": tree_sha,
            "truncated": False,
            "tree": entries,
        }
        trees[(tree_sha, True)] = tree_payload
        trees[(sha, True)] = tree_payload
    issue_comments = list(issue_comments or [])
    pr_reviews = list(pr_reviews or [])
    for index, record in enumerate(confirmed):
        markers, review = _publication(record, 10000 + 10 * index)
        issue_comments.extend(markers)
        pr_reviews.append(review)
    return _HistoryGitTransport(
        commits=commits,
        trees=trees,
        blobs=blobs,
        pr_base_sha=base_sha,
        pr_head_sha=head_sha,
        merge_base_sha=base_sha,
        issue_comments=issue_comments,
        pr_reviews=pr_reviews,
        pr_review_comments=pr_review_comments,
    )


def _app_issue_comment(
    *,
    comment_id: int,
    record: Any,
    created_at: str = "2026-11-28T00:00:00Z",
) -> dict[str, Any]:
    return {
        "id": comment_id,
        "body": format_v6_record_marker(record),
        "created_at": created_at,
        "performed_via_github_app": {"id": APP_ID, "slug": "reviewsensei"},
        "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
    }


def _publication(
    record: UnresolvedResultRecord, effect_id: int
) -> tuple[list[dict], dict]:
    intent = WriteIntentRecord(
        record_id=f"intent-{effect_id}",
        operation_id=record.operation_id,
        writer_epoch=0,
        pr_head_sha=record.pr_head_sha,
        effect_kind="pr_review_publish",
        payload_sha256=record.payload_sha256,
        target_digest=record.payload_sha256,
        target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
    )
    receipt = CompletionReceiptRecord(
        record_id=f"receipt-{effect_id}",
        operation_id=record.operation_id,
        writer_epoch=0,
        github_effect_id=effect_id,
        payload_sha256=record.payload_sha256,
        completed_at="2026-01-01T00:00:00Z",
    )
    markers = [
        _app_issue_comment(comment_id=effect_id + i, record=r)
        for i, r in enumerate((intent, receipt))
    ]
    envelope = record.findings_payload[0]
    review = {
        **markers[0],
        "id": effect_id,
        "state": "COMMENTED",
        "commit_id": record.pr_head_sha,
        "body": github_review_body(envelope, envelope["review_body"]).rstrip()
        + "\n\n"
        + _effect_tag(record.operation_id, record.payload_sha256),
    }
    return markers, review


def _published_envelope(*comments: ReviewComment) -> dict[str, Any]:
    payloads, _ = _review_result_to_unresolved_payload(
        ReviewResult(summary="Prior review", comments=comments, provider="fixture"),
        diff_sha256="a" * 64,
    )
    return dict(payloads[0])


def _unresolved_record_for_comment(
    *,
    head_sha: str,
    comment: ReviewComment,
    record_id: str = "res-1",
    operation_id: str = "op-1",
    carried_forward: tuple[PriorFinding, ...] = (),
) -> UnresolvedResultRecord:
    envelope = _published_envelope(comment)
    if carried_forward:
        envelope["carried_forward_findings"] = [pf.to_dict() for pf in carried_forward]
    findings_payload = (envelope,)
    return UnresolvedResultRecord(
        record_id=record_id,
        operation_id=operation_id,
        pr_head_sha=head_sha,
        payload_sha256=canonical_sha256(findings_payload),
        findings_payload=findings_payload,
        required_evidence_digests=("diff:sha256:" + ("a" * 64),),
    )


class V6FindingHistoryTests(unittest.TestCase):
    """Tests covering all Gap #8 invariants and cross-push reconciliation paths."""

    def test_legacy_ledger_group_keeps_distinct_instances_in_both_orders(self) -> None:
        head = "1" * 40
        first = ReviewComment(
            "report.txt", None, "Include the date.", side="FILE", blocking=True
        )
        advisory = replace(first, body="Shorten the title.", blocking=False)
        human = replace(advisory, body="Confirm the unit.", needs_human=True)
        fp = finding_lifecycle_for_comment(first).fingerprint
        for rows in ((advisory, first, human), (human, first, advisory)):
            payloads, _ = _review_result_to_unresolved_payload(
                ReviewResult("Prior", rows, "fixture", review_status="complete"),
                diff_sha256="0" * 64,
            )
            # Older ledgers can publish a group-level resolution with several
            # distinct rows. None of the rows is identified by that decision.
            payloads = ({**payloads[0], "resolved_finding_fingerprints": [fp]},)
            rec = UnresolvedResultRecord(
                record_id="prior",
                operation_id="prior",
                pr_head_sha=head,
                payload_sha256=canonical_sha256(payloads),
                findings_payload=payloads,
                required_evidence_digests=(),
            )
            markers, review = _publication(rec, 10000)
            transport = _HistoryGitTransport(
                commits={},
                trees={},
                blobs={},
                pr_base_sha=head,
                pr_head_sha="2" * 40,
                issue_comments=[_app_issue_comment(comment_id=1, record=rec), *markers],
                pr_reviews=[review],
            )
            history = load_prior_finding_history(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                repository_id=REPO_ID,
                current_head_sha="2" * 40,
                workflow_token_transport=transport,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                expected_app_id=APP_ID,
            )
            self.assertEqual(history.source, "ledger")
            self.assertEqual(
                [p.body for p in history.prior_findings], [r.body for r in rows]
            )
            reviewed = ReviewResult(
                "Current",
                (advisory,),
                "fixture",
                review_status="complete",
                finding_lifecycles=(FindingLifecycleRecord(fp, "fixed"),),
            )
            reconciliation = reconcile_prior_findings(
                prior_head_sha=head,
                prior_findings=history.prior_findings,
                merged_result=reviewed,
            )
            self.assertEqual(
                {p.body for p in reconciliation.carried_forward_findings},
                {first.body, advisory.body, human.body},
            )
            self.assertEqual(reconciliation.resolved_finding_fingerprints, ())
            self.assertEqual(
                reconciliation.finding_lifecycles,
                (FindingLifecycleRecord(fp, "still-present"),),
            )

    def test_legacy_rendered_section_updates_ids_and_adds_missing_sibling_once(
        self,
    ) -> None:
        fp = "a" * 64
        rows = [
            {
                "path": "report.txt",
                "side": "FILE",
                "body": text,
                "blocking": True,
                "fingerprint": fp,
            }
            for text in ("Include the date.", "Include the unit.")
        ]
        instance = finding_instance_fingerprint(
            ReviewComment("report.txt", None, rows[0]["body"], side="FILE")
        )
        # Hand-written legacy rendered body using the lifecycle RS-id instead of
        # the instance RS-id, followed by an Optional findings section.
        body = (
            "Overview\n\n"
            "### Carried-forward required fixes\n\n"
            "Unresolved blocking findings carried forward from prior review(s):\n\n"
            f"**{finding_identifier(fp)} — report.txt**\n\n"
            "[required fix] [carried forward]\n\n"
            "Include the date.\n\n"
            "### Optional findings\n\n"
            "Keep this note."
        )
        refreshed = merge_carried_forward_into_review_body(body, rows)
        self.assertNotIn(finding_identifier(fp), refreshed)
        for row in rows:
            self.assertEqual(refreshed.count(row["body"]), 1)
        self.assertLess(
            refreshed.index(rows[0]["body"]), refreshed.index(rows[1]["body"])
        )
        self.assertTrue(refreshed.endswith("Keep this note."))
        self.assertEqual(
            merge_carried_forward_into_review_body(refreshed, rows), refreshed
        )

        # Single-newline boundary before ### Optional findings exercises len(trailing) < 2,
        # and terminal sections ending in a single newline still match old_id.
        tight_before_opt = (
            "Overview\n\n"
            "### Carried-forward required fixes\n\n"
            "Unresolved blocking findings carried forward from prior review(s):\n\n"
            f"**{finding_identifier(fp)} — report.txt**\n\n"
            "[required fix] [carried forward]\n\n"
            "Include the date.\n"
            "### Optional findings\n\n"
            "Keep this note."
        )
        tight_refreshed = merge_carried_forward_into_review_body(tight_before_opt, rows)
        self.assertNotIn(finding_identifier(fp), tight_refreshed)
        self.assertIn("Include the unit.\n\n### Optional findings", tight_refreshed)
        terminal_single_nl = (
            "Overview\n\n"
            "### Carried-forward required fixes\n\n"
            "Unresolved blocking findings carried forward from prior review(s):\n\n"
            f"**{finding_identifier(fp)} — report.txt**\n\n"
            "[required fix] [carried forward]\n\n"
            "Include the date.\n"
        )
        terminal_refreshed = merge_carried_forward_into_review_body(
            terminal_single_nl, rows[:1]
        )
        self.assertEqual(terminal_refreshed.count(rows[0]["body"]), 1)
        self.assertNotIn(finding_identifier(fp), terminal_refreshed)

        # Prose and fenced code blocks containing the heading text are never rewritten.
        prose_and_fence = (
            "Overview mentions `### Carried-forward required fixes` inline.\n\n"
            "```markdown\n"
            "### Carried-forward required fixes\n\n"
            "Unresolved blocking findings carried forward from prior review(s):\n\n"
            "**RS-DEADBEEF — report.txt**\n"
            "```"
        )
        fenced_merged = merge_carried_forward_into_review_body(
            prose_and_fence, rows[:1]
        )
        self.assertIn("**RS-DEADBEEF — report.txt**", fenced_merged)
        self.assertEqual(fenced_merged.count("Include the date."), 1)

        # Invalid caller-supplied identifiers fall back to canonical RS-IDs.
        sanitized = merge_carried_forward_into_review_body(
            "Overview", rows[:1], identifiers={instance: "not-valid-**markdown**"}
        )
        self.assertNotIn("not-valid", sanitized)
        self.assertIn(finding_identifier(instance), sanitized)

        # parse_carried_forward_findings preserves distinct siblings sharing a fingerprint.
        parsed_siblings = parse_carried_forward_findings(rows)
        self.assertEqual(len(parsed_siblings), 2)
        self.assertEqual(
            [pf.body for pf, _ in parsed_siblings],
            ["Include the date.", "Include the unit."],
        )

        # Required present with stale IDs + decisions missing + Optional findings preserved,
        # followed by in-place refresh of both sections preserving Optional findings order.
        decision_row = {
            "path": "report.txt",
            "side": "FILE",
            "body": "Confirm report period.",
            "blocking": False,
            "needs_human": True,
            "fingerprint": "b" * 64,
        }
        mixed_rows = [rows[0], decision_row]
        req_only_stale = (
            "Overview\n\n"
            "### Carried-forward required fixes\n\n"
            "Unresolved blocking findings carried forward from prior review(s):\n\n"
            f"**{finding_identifier(fp)} — report.txt**\n\n"
            "[required fix] [carried forward]\n\n"
            "Include the date.\n\n"
            "### Optional findings\n\n"
            "Keep optional intact."
        )
        mixed_once = merge_carried_forward_into_review_body(req_only_stale, mixed_rows)
        self.assertNotIn(finding_identifier(fp), mixed_once)
        self.assertIn("### Carried-forward required decisions", mixed_once)
        self.assertLess(
            mixed_once.index("### Carried-forward required fixes"),
            mixed_once.index("### Carried-forward required decisions"),
        )
        self.assertLess(
            mixed_once.index("### Carried-forward required decisions"),
            mixed_once.index("### Optional findings\n\nKeep optional intact."),
        )
        both_stale = mixed_once.replace(
            finding_identifier(
                finding_instance_fingerprint(
                    ReviewComment(
                        "report.txt",
                        None,
                        decision_row["body"],
                        side="FILE",
                        needs_human=True,
                    )
                )
            ),
            finding_identifier("b" * 64),
        )
        both_refreshed = merge_carried_forward_into_review_body(both_stale, mixed_rows)
        self.assertNotIn(finding_identifier("b" * 64), both_refreshed)
        self.assertTrue(
            both_refreshed.endswith("### Optional findings\n\nKeep optional intact.")
        )
        both_again = merge_carried_forward_into_review_body(both_refreshed, mixed_rows)
        self.assertEqual(both_again.count(rows[0]["body"]), 1)
        self.assertEqual(both_again.count(decision_row["body"]), 1)
        self.assertTrue(
            both_again.endswith("### Optional findings\n\nKeep optional intact.")
        )

        # Single-newline heading separation is still recognized in-place (not duplicated).
        single_nl_heading = (
            "Overview\n"
            "### Carried-forward required fixes\n\n"
            "Unresolved blocking findings carried forward from prior review(s):\n\n"
            f"**{finding_identifier(fp)} — report.txt**\n\n"
            "[required fix] [carried forward]\n\n"
            "Include the date."
        )
        single_nl_refreshed = merge_carried_forward_into_review_body(
            single_nl_heading, rows[:1]
        )
        self.assertEqual(
            single_nl_refreshed.count("### Carried-forward required fixes"), 1
        )
        self.assertNotIn(finding_identifier(fp), single_nl_refreshed)

        # Appending to an existing terminal section preserves existing order and
        # separates appended rows cleanly with double newlines.
        first_only = merge_carried_forward_into_review_body("Overview", rows[:1])
        appended = merge_carried_forward_into_review_body(first_only, rows)
        self.assertLess(
            appended.index(rows[0]["body"]), appended.index(rows[1]["body"])
        )
        self.assertEqual(
            merge_carried_forward_into_review_body(appended, rows), appended
        )
        self.assertIn("\n\nInclude the date.\n\n**RS-", appended)

        # Partial identifiers mapping falls back cleanly without KeyError.
        partial_refreshed = merge_carried_forward_into_review_body(
            "Overview", rows, identifiers={instance: finding_identifier(instance)}
        )
        self.assertIn(finding_identifier(instance), partial_refreshed)
        second_instance = finding_instance_fingerprint(
            ReviewComment("report.txt", None, rows[1]["body"], side="FILE")
        )
        self.assertIn(finding_identifier(second_instance), partial_refreshed)

        # Duplicate carried + current targets produce identical, deterministic IDs.
        carried_target = FindingTarget.for_comment(
            ReviewComment("report.txt", None, rows[0]["body"], side="FILE"), rows[0]
        )
        deduped_ids = FindingTargets((carried_target, carried_target)).identifiers()
        self.assertEqual(deduped_ids, FindingTargets((carried_target,)).identifiers())

    def test_published_prior_finding_clears_unverified_fingerprint_on_instance_mismatch(
        self,
    ) -> None:
        from review_sensei_github.v6_finding_history import _published_prior_finding
        from review_sensei_github.v6_finding_markers import (
            finding_instance_marker,
            finding_marker,
        )

        head = "1" * 40
        base = "2" * 40
        actual_comment = ReviewComment(
            "src/app.py", 12, "Check bounds before indexing.", effective_blocking=True
        )
        spoofed_fp = "f" * 64
        marker = finding_marker(
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=head,
            base_sha=base,
            result="0" * 64,
            blocking=True,
            fingerprint=spoofed_fp,
            state="new",
            needs_human=False,
        )
        inst_marker = finding_instance_marker(actual_comment).replace(
            finding_lifecycle_for_comment(actual_comment).fingerprint, spoofed_fp
        )
        # Wrapped/altered explanation breaks the instance digest verification.
        wrapped_body = f"Wrapped: {actual_comment.body}\n\n{inst_marker}\n\n{marker}"
        parsed = _published_prior_finding(
            {
                "path": "src/app.py",
                "side": "RIGHT",
                "original_line": 12,
                "body": wrapped_body,
            },
            head=head,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
        )
        assert parsed is not None
        self.assertNotEqual(parsed.fingerprint, spoofed_fp)
        expected_fp = finding_lifecycle_for_comment(
            ReviewComment(
                "src/app.py",
                12,
                f"Wrapped: {actual_comment.body}",
                side="RIGHT",
                effective_blocking=True,
                needs_human=True,
            )
        ).fingerprint
        self.assertEqual(parsed.fingerprint, expected_fp)

    def test_published_prior_finding_recovers_styled_inline_comments(self) -> None:
        from review_sensei_github.v6_finding_history import _published_prior_finding
        from review_sensei_github.v6_fresh_analysis import v6_inline_comment_body

        head = "1" * 40
        base = "2" * 40
        cases = (
            ReviewComment(
                "src/app.py",
                10,
                "Check bounds before indexing.",
                side="RIGHT",
                effective_blocking=True,
                severity="high",
            ),
            ReviewComment(
                "src/app.py",
                11,
                "Confirm the retry backoff.\n\nEnsure jitter is applied.",
                side="RIGHT",
                effective_blocking=False,
                needs_human=True,
                defect_kind="retry_logic",
                evidence_id="ev-42",
            ),
            ReviewComment(
                "src/app.py",
                12,
                "Use a shorter heading.",
                side="RIGHT",
                effective_blocking=False,
                needs_human=False,
            ),
        )
        result = ReviewResult("Prior", cases, "fixture", review_status="complete")
        for comment in cases:
            rendered = v6_inline_comment_body(
                comment, result, (REPO_ID, PR_NUMBER, head, base)
            )
            parsed = _published_prior_finding(
                {
                    "path": comment.path,
                    "side": comment.side,
                    "original_line": comment.line,
                    "body": rendered,
                },
                head=head,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
            )
            assert parsed is not None
            self.assertEqual(parsed.body, comment.body)
            self.assertEqual(parsed.blocks_approval, comment.blocks_approval)
            self.assertEqual(parsed.needs_human, comment.needs_human)
            self.assertEqual(parsed.instance, finding_instance_fingerprint(comment))
            self.assertEqual(
                parsed.fingerprint, finding_lifecycle_for_comment(comment).fingerprint
            )

    def test_published_prior_finding_clears_unverified_fingerprint_when_instance_marker_missing(
        self,
    ) -> None:
        from review_sensei_github.v6_finding_history import _published_prior_finding
        from review_sensei_github.v6_finding_markers import finding_marker

        head = "1" * 40
        base = "2" * 40
        prose = "Check bounds before indexing."
        spoofed_fp = "f" * 64
        marker = finding_marker(
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=head,
            base_sha=base,
            result="0" * 64,
            blocking=True,
            fingerprint=spoofed_fp,
            state="new",
            needs_human=False,
        )
        parsed = _published_prior_finding(
            {
                "path": "src/app.py",
                "side": "RIGHT",
                "original_line": 12,
                "body": f"{prose}\n\n{marker}",
            },
            head=head,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
        )
        assert parsed is not None
        self.assertNotEqual(parsed.fingerprint, spoofed_fp)
        expected_fp = finding_lifecycle_for_comment(
            ReviewComment(
                "src/app.py",
                12,
                prose,
                side="RIGHT",
                effective_blocking=True,
                needs_human=False,
            )
        ).fingerprint
        self.assertEqual(parsed.fingerprint, expected_fp)

    def test_reconcile_multi_sibling_group_exact_instance_exact_prose_and_unmatched(
        self,
    ) -> None:
        fp = "b" * 64
        sib_exact = PriorFinding(
            fp, "src/lib.py", 10, "RIGHT", "First sibling explanation.", blocking=True
        )
        sib_shifted = PriorFinding(
            fp, "src/lib.py", 20, "RIGHT", "Second sibling explanation.", blocking=True
        )
        sib_unmatched = PriorFinding(
            fp, "src/lib.py", 30, "RIGHT", "Third sibling explanation.", blocking=True
        )
        current_exact = ReviewComment(
            "src/lib.py",
            10,
            "First sibling explanation.",
            side="RIGHT",
            blocking=True,
        )
        current_shifted_exact_prose = ReviewComment(
            "src/lib.py",
            22,
            "Second sibling explanation.",
            side="RIGHT",
            blocking=True,
        )
        current_reworded = ReviewComment(
            "src/lib.py",
            40,
            "Completely reworded sibling.",
            side="RIGHT",
            blocking=True,
        )
        result = reconcile_prior_findings(
            prior_head_sha="1" * 40,
            prior_findings=(sib_exact, sib_shifted, sib_unmatched),
            merged_result=ReviewResult(
                "Partial re-report",
                (current_exact, current_shifted_exact_prose, current_reworded),
                "fixture",
                review_status="complete",
                finding_lifecycles=(FindingLifecycleRecord(fp, "fixed"),),
            ),
        )
        # Sibling group cannot be implicitly absorbed or group-resolved; all
        # three prior findings stay carried forward until verified individually.
        self.assertEqual(
            [pf.body for pf in result.carried_forward_findings],
            [sib_exact.body, sib_shifted.body, sib_unmatched.body],
        )
        self.assertEqual(result.resolved_finding_fingerprints, ())
        self.assertEqual(
            [r.status for r in result.resolutions],
            ["uncertain", "uncertain", "uncertain"],
        )
        self.assertIn(
            FindingLifecycleRecord(fp, "still-present"),
            result.finding_lifecycles,
        )

    def test_reconcile_resolves_conflicting_review_and_incremental_renames(
        self,
    ) -> None:
        prior = PriorFinding(
            "a" * 64, "src/a.py", 5, "RIGHT", "Handle null input.", blocking=True
        )
        result = reconcile_prior_findings(
            prior_head_sha="1" * 40,
            prior_findings=(prior,),
            merged_result=ReviewResult(
                "Clean", (), "fixture", review_status="complete"
            ),
            incremental_renames={"src/a.py": "src/c.py"},
            review_renames={"src/a.py": "src/b.py"},
        )
        self.assertEqual(
            [p.path for p in result.carried_forward_findings], ["src/c.py"]
        )
        self.assertEqual(result.resolved_finding_fingerprints, ())

    def test_reconcile_merges_deleted_lines_for_review_renames(self) -> None:
        prior = PriorFinding(
            "a" * 64, "src/old.py", 10, "RIGHT", "Fix line 10.", blocking=True
        )
        unverified = reconcile_prior_findings(
            prior_head_sha="1" * 40,
            head_sha="2" * 40,
            prior_findings=(prior,),
            merged_result=ReviewResult(
                "Clean", (), "fixture", review_status="complete"
            ),
            review_renames={"src/old.py": "src/new.py"},
        )
        self.assertEqual(
            [p.path for p in unverified.carried_forward_findings], ["src/new.py"]
        )
        self.assertEqual(unverified.resolved_finding_fingerprints, ())

        # Unsupported new path still blocks explicit fix resolution after rename.
        blocked_renamed = reconcile_prior_findings(
            prior_head_sha="1" * 40,
            head_sha="2" * 40,
            prior_findings=(prior,),
            merged_result=ReviewResult(
                "Clean", (), "fixture", review_status="complete"
            ),
            assessments={
                "a" * 64: PriorFindingResolution(
                    fingerprint="a" * 64,
                    head_sha="2" * 40,
                    status="fixed",
                    reason="Added validation check on renamed path.",
                    evidence_path="src/new.py",
                    evidence_excerpt="+if value is None:\n+    raise ValueError('bad')",
                )
            },
            unsupported_paths=("src/new.py",),
            review_renames={"src/old.py": "src/new.py"},
        )
        self.assertEqual(
            [p.path for p in blocked_renamed.carried_forward_findings], ["src/new.py"]
        )
        self.assertEqual(blocked_renamed.resolved_finding_fingerprints, ())

        verified = reconcile_prior_findings(
            prior_head_sha="1" * 40,
            head_sha="2" * 40,
            prior_findings=(prior,),
            merged_result=ReviewResult(
                "Clean", (), "fixture", review_status="complete"
            ),
            assessments={
                "a" * 64: PriorFindingResolution(
                    fingerprint="a" * 64,
                    head_sha="2" * 40,
                    status="fixed",
                    reason="Added validation check on renamed path.",
                    evidence_path="src/new.py",
                    evidence_excerpt="+if value is None:\n+    raise ValueError('bad')",
                )
            },
            review_renames={"src/old.py": "src/new.py"},
        )
        self.assertEqual(verified.carried_forward_findings, ())
        self.assertEqual(verified.resolved_finding_fingerprints, ("a" * 64,))

    def test_reconcile_review_renames_only_with_changed_lines_on_other_lines(
        self,
    ) -> None:
        # A PR-wide review_renames-only FILE finding with no changed/deleted lines
        # and a line finding on a renamed path both carry forward cleanly.
        file_prior = PriorFinding(
            "a" * 64, "old.txt", None, "FILE", "Include the date.", blocking=True
        )
        line_prior = PriorFinding(
            "b" * 64, "src/old.py", 10, "RIGHT", "Check line 10.", blocking=True
        )
        result = reconcile_prior_findings(
            prior_head_sha="1" * 40,
            prior_findings=(file_prior, line_prior),
            merged_result=ReviewResult(
                "Clean", (), "fixture", review_status="complete"
            ),
            review_renames={"old.txt": "new.txt", "src/old.py": "src/new.py"},
        )
        self.assertEqual(result.resolved_finding_fingerprints, ())
        self.assertEqual(
            [(pf.path, pf.body) for pf in result.carried_forward_findings],
            [("new.txt", "Include the date."), ("src/new.py", "Check line 10.")],
        )

    def test_fallback_blob_comparison_rename_and_duplicate_blob_copy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            _git(repo_dir, "init")
            (repo_dir / "src").mkdir()
            (repo_dir / "src" / "unique_old.py").write_text(
                "x = 1\ny = 2\n", encoding="utf-8"
            )
            (repo_dir / "src" / "dup_a.py").write_text("same = 1\n", encoding="utf-8")
            (repo_dir / "src" / "dup_b.py").write_text("same = 1\n", encoding="utf-8")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "head1")
            head1_sha = _git(repo_dir, "rev-parse", "HEAD")

            _git(repo_dir, "mv", "src/unique_old.py", "src/unique_new.py")
            _git(repo_dir, "rm", "src/dup_a.py")
            (repo_dir / "src" / "dup_copy.py").write_text(
                "same = 1\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "head2")
            head2_sha = _git(repo_dir, "rev-parse", "HEAD")

            prior_unique = ReviewComment(
                "src/unique_old.py",
                None,
                "Check module invariants.",
                side="FILE",
                blocking=True,
            )
            prior_dup = ReviewComment(
                "src/dup_a.py",
                1,
                "Check dup_a.",
                side="RIGHT",
                blocking=True,
            )
            rec = _unresolved_record_for_comment(
                head_sha=head1_sha, comment=prior_unique
            )
            base_transport = _export_transport(
                repo_dir,
                base_sha=head1_sha,
                head_sha=head2_sha,
                issue_comments=[_app_issue_comment(comment_id=1, record=rec)],
                confirmed=(rec,),
            )

            class _CompareFailTransport:
                def request(self, method: str, path: str, **kwargs: Any) -> Any:
                    if "/compare/" in path:
                        return 500, {}, {"message": "compare unavailable"}
                    return base_transport.request(method, path, **kwargs)

            history = load_prior_finding_history(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                current_head_sha=head2_sha,
                workflow_token_transport=_CompareFailTransport(),  # type: ignore[arg-type]
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                expected_app_id=APP_ID,
            )
            # Unique moved blob is paired as a verified rename; duplicate blob is not.
            self.assertEqual(
                history.incremental_renames, {"src/unique_old.py": "src/unique_new.py"}
            )
            self.assertIn("src/dup_a.py", history.incremental_removed_paths)
            reconciled = reconcile_prior_findings(
                prior_head_sha=head1_sha,
                head_sha=head2_sha,
                prior_findings=(
                    *history.prior_findings,
                    PriorFinding(
                        finding_lifecycle_for_comment(prior_dup).fingerprint,
                        prior_dup.path,
                        prior_dup.line,
                        prior_dup.side,
                        prior_dup.body,
                        blocking=True,
                    ),
                ),
                merged_result=ReviewResult(
                    "Clean", (), "fixture", review_status="complete"
                ),
                incremental_renames=history.incremental_renames,
            )
            self.assertEqual(
                [pf.path for pf in reconciled.carried_forward_findings],
                ["src/unique_new.py", "src/dup_a.py"],
            )
            self.assertEqual(reconciled.resolved_finding_fingerprints, ())

    def test_verified_rename_only_does_not_resolve_a_file_finding(self) -> None:
        prior = PriorFinding(
            "a" * 64, "old.txt", None, "FILE", "Include the date.", blocking=True
        )
        for proof in (
            {"incremental_renames": {"old.txt": "new.txt"}},
            {"review_renames": {"old.txt": "new.txt"}},
        ):
            with self.subTest(proof=proof):
                result = reconcile_prior_findings(
                    prior_head_sha="1" * 40,
                    prior_findings=(prior,),
                    merged_result=ReviewResult(
                        "Clean", (), "fixture", review_status="complete"
                    ),
                    **proof,
                )
                self.assertEqual(result.resolved_finding_fingerprints, ())
                self.assertEqual(
                    [p.path for p in result.carried_forward_findings], ["new.txt"]
                )

    def test_reconcile_matches_file_side_finding_emitted_on_old_rename_path(
        self,
    ) -> None:
        prior = PriorFinding(
            "a" * 64, "old.py", None, "FILE", "Check invariants.", blocking=True
        )
        re_reported_old_path = ReviewComment(
            "old.py", None, "Check invariants.", side="FILE", blocking=True
        )
        result = reconcile_prior_findings(
            prior_head_sha="1" * 40,
            prior_findings=(prior,),
            merged_result=ReviewResult(
                "Re-reported",
                (re_reported_old_path,),
                "fixture",
                review_status="complete",
            ),
            incremental_renames={"old.py": "new.py"},
        )
        self.assertEqual(
            [(pf.path, pf.body) for pf in result.carried_forward_findings],
            [("new.py", "Check invariants.")],
        )
        self.assertEqual(result.resolved_finding_fingerprints, ())
        self.assertEqual(len(result.resolutions), 1)
        self.assertEqual(result.resolutions[0].status, "uncertain")
        self.assertIn(
            FindingLifecycleRecord("a" * 64, "still-present"),
            result.finding_lifecycles,
        )

    def test_finding_targets_aliases_verified_false_preserves_collision_only(
        self,
    ) -> None:
        shared_alias = "c" * 64
        verified_comment = ReviewComment(
            "src/a.py", 10, "Verified finding", blocking=True
        )
        verified_target = FindingTarget(
            finding_instance_fingerprint(verified_comment),
            frozenset({shared_alias}),
            aliases_verified=True,
        )
        unscoped_only_alias = "d" * 64
        unverified_target = FindingTarget(
            "e" * 64,
            frozenset({shared_alias, unscoped_only_alias}),
            aliases_verified=False,
        )
        targets = FindingTargets((verified_target, unverified_target))
        self.assertIsNone(targets.unique_instance(unscoped_only_alias))
        self.assertEqual(
            targets.matching_prefix(unscoped_only_alias, displayed=False), set()
        )
        self.assertEqual(
            targets.matching_prefix(shared_alias, displayed=False),
            {verified_target.instance, unverified_target.instance},
        )
        self.assertIsNone(targets.unique_instance(shared_alias))

    def test_first_push_pr_no_prior_history_behaves_identically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            _git(repo_dir, "init")
            (repo_dir / "src").mkdir()
            (repo_dir / "src" / "auth.py").write_text(
                "def login(user):\n    return user\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "base")
            base_sha = _git(repo_dir, "rev-parse", "HEAD")

            (repo_dir / "src" / "auth.py").write_text(
                "def login(user):\n    return user.name\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 1")
            head1_sha = _git(repo_dir, "rev-parse", "HEAD")

            transport = _export_transport(
                repo_dir, base_sha=base_sha, head_sha=head1_sha
            )
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}):
                ctx = prepare_v6_fresh_analysis_context(
                    owner=OWNER,
                    repo=REPO,
                    pull_request=PR_NUMBER,
                    head_sha=head1_sha,
                    workflow_token_transport=transport,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    allow_custom_endpoint=True,
                )

            self.assertIsNone(ctx.prior_head_sha)
            self.assertEqual(ctx.prior_findings, ())
            self.assertEqual(ctx.incremental_changed_paths, ())

            captured: list[ReviewRequest] = []

            class _CaptureSvc:
                def run(
                    self, req: ReviewRequest, budget: ResourceBudget | None = None
                ) -> SimpleNamespace:
                    del budget
                    captured.append(req)
                    c = ReviewComment(
                        path="src/auth.py",
                        line=2,
                        side="RIGHT",
                        body="Possible NoneType dereference on user.name",
                        blocking=True,
                        severity="high",
                        category="correctness",
                        symbol="login",
                        defect_kind="null_dereference",
                    )
                    fp = finding_lifecycle_for_comment(c).fingerprint
                    return SimpleNamespace(
                        outcome=RunOutcome("reviewed", provider_calls=1),
                        result=ReviewResult(
                            summary="Found 1 issue",
                            comments=(c,),
                            provider="openai-compatible",
                            model="gpt-4o-mini",
                            review_status="complete",
                            finding_lifecycles=(FindingLifecycleRecord(fp, "new"),),
                        ),
                    )

            ctx_spy = replace(ctx, service=_CaptureSvc())
            payloads, _digests, calls = analyze_v6_context(ctx_spy)
            self.assertEqual(calls, 1)
            self.assertEqual(captured[0].metadata, {})
            self.assertIsNone(captured[0].instructions)
            envelope = payloads[0]
            self.assertIsNone(envelope["prior_head_sha"])
            self.assertEqual(envelope["resolved_finding_fingerprints"], [])
            self.assertEqual(envelope["finding_lifecycles"][0]["state"], "new")

    def test_omitted_finding_survives_clean_complete_review_after_anchor_edit(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            _git(repo_dir, "init")
            (repo_dir / "src").mkdir()
            (repo_dir / "src" / "auth.py").write_text(
                "def login(user):\n    return user\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "base")
            base_sha = _git(repo_dir, "rev-parse", "HEAD")

            (repo_dir / "src" / "auth.py").write_text(
                "def login(user):\n    name = user.name\n    return name\n",
                encoding="utf-8",
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 1")
            head1_sha = _git(repo_dir, "rev-parse", "HEAD")

            prior_comment = ReviewComment(
                path="src/auth.py",
                line=2,
                side="RIGHT",
                body="Potential None dereference when accessing user.name",
                blocking=True,
                severity="high",
                category="correctness",
                symbol="login",
                defect_kind="null_dereference",
            )
            prior_fp = finding_lifecycle_for_comment(prior_comment).fingerprint
            prior_rec = _unresolved_record_for_comment(
                head_sha=head1_sha, comment=prior_comment
            )

            # Push 2 fixes line 2 in src/auth.py.
            (repo_dir / "src" / "auth.py").write_text(
                "def login(user):\n    name = user.name if user is not None else 'anon'\n    return name\n",
                encoding="utf-8",
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 2 fix")
            head2_sha = _git(repo_dir, "rev-parse", "HEAD")

            transport = _export_transport(
                repo_dir,
                base_sha=base_sha,
                head_sha=head2_sha,
                issue_comments=[_app_issue_comment(comment_id=101, record=prior_rec)],
                confirmed=(prior_rec,),
            )
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}):
                ctx = prepare_v6_fresh_analysis_context(
                    owner=OWNER,
                    repo=REPO,
                    pull_request=PR_NUMBER,
                    head_sha=head2_sha,
                    workflow_token_transport=transport,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    allow_custom_endpoint=True,
                    expected_app_id=APP_ID,
                )

            self.assertEqual(ctx.prior_head_sha, head1_sha)
            self.assertEqual(len(ctx.prior_findings), 1)
            self.assertEqual(ctx.prior_findings[0].fingerprint, prior_fp)
            self.assertIn("src/auth.py", ctx.incremental_changed_paths)

            captured: list[ReviewRequest] = []

            class _CleanSvc:
                def run(
                    self, req: ReviewRequest, budget: ResourceBudget | None = None
                ) -> SimpleNamespace:
                    del budget
                    captured.append(req)
                    return SimpleNamespace(
                        outcome=RunOutcome("reviewed", provider_calls=1),
                        result=ReviewResult(
                            summary="No issues found.",
                            comments=(),
                            provider="openai-compatible",
                            model="gpt-4o-mini",
                            review_status="complete",
                        ),
                    )

            ctx_spy = replace(ctx, service=_CleanSvc())
            payloads, _digests, _calls = analyze_v6_context(ctx_spy)
            self.assertEqual(len(captured), 1)
            self.assertEqual(captured[0].metadata["prior_head_sha"], head1_sha)
            self.assertEqual(
                captured[0].metadata["prior_finding_fingerprints"], prior_fp
            )
            assert captured[0].instructions is not None
            self.assertIn("<prior-finding-history", captured[0].instructions)
            self.assertIn("src/auth.py:2", captured[0].instructions)

            envelope = payloads[0]
            self.assertEqual(envelope["prior_head_sha"], head1_sha)
            self.assertEqual(envelope["resolved_finding_fingerprints"], [])
            self.assertEqual(
                envelope["finding_lifecycles"],
                [{"fingerprint": prior_fp, "state": "still-present"}],
            )
            self.assertEqual(len(envelope["carried_forward_findings"]), 1)
            self.assertEqual(
                envelope["carried_forward_findings"][0]["fingerprint"], prior_fp
            )
            self.assertEqual(
                envelope["prior_finding_dispositions"][0]["status"], "uncertain"
            )

    def test_second_push_not_touching_finding_file_never_marks_fixed_on_omission(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            _git(repo_dir, "init")
            (repo_dir / "src").mkdir()
            (repo_dir / "src" / "auth.py").write_text(
                "def login(user):\n    return user\n", encoding="utf-8"
            )
            (repo_dir / "src" / "other.py").write_text("val = 1\n", encoding="utf-8")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "base")
            base_sha = _git(repo_dir, "rev-parse", "HEAD")

            # Push 1 introduces bug in src/auth.py
            (repo_dir / "src" / "auth.py").write_text(
                "def login(user):\n    return user.name\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 1")
            head1_sha = _git(repo_dir, "rev-parse", "HEAD")

            prior_comment = ReviewComment(
                path="src/auth.py",
                line=2,
                side="RIGHT",
                body="Potential None dereference on user.name",
                blocking=True,
                severity="high",
                category="correctness",
                symbol="login",
                defect_kind="null_dereference",
            )
            prior_fp = finding_lifecycle_for_comment(prior_comment).fingerprint
            prior_rec = _unresolved_record_for_comment(
                head_sha=head1_sha, comment=prior_comment
            )

            # Push 2 ONLY edits src/other.py; src/auth.py is completely untouched.
            (repo_dir / "src" / "other.py").write_text("val = 2\n", encoding="utf-8")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 2 unrelated")
            head2_sha = _git(repo_dir, "rev-parse", "HEAD")

            transport = _export_transport(
                repo_dir,
                base_sha=base_sha,
                head_sha=head2_sha,
                issue_comments=[_app_issue_comment(comment_id=102, record=prior_rec)],
                confirmed=(prior_rec,),
            )
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}):
                ctx = prepare_v6_fresh_analysis_context(
                    owner=OWNER,
                    repo=REPO,
                    pull_request=PR_NUMBER,
                    head_sha=head2_sha,
                    workflow_token_transport=transport,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    allow_custom_endpoint=True,
                    expected_app_id=APP_ID,
                )

            self.assertNotIn("src/auth.py", ctx.incremental_changed_paths)
            self.assertIn("src/other.py", ctx.incremental_changed_paths)

            clean_complete = ReviewResult(
                summary="Looks clean on this pass.",
                comments=(),
                provider="openai-compatible",
                model="gpt-4o-mini",
                review_status="complete",
            )
            payloads, _ = finalize_v6_fresh_analysis_result(ctx, (clean_complete,))
            envelope = payloads[0]
            self.assertEqual(envelope["prior_head_sha"], head1_sha)
            # Critical Gap #8 invariant: omission on untouched file is NOT a fix!
            self.assertEqual(envelope["resolved_finding_fingerprints"], [])
            self.assertEqual(
                envelope["finding_lifecycles"],
                [{"fingerprint": prior_fp, "state": "still-present"}],
            )
            self.assertEqual(len(envelope["carried_forward_findings"]), 1)
            self.assertEqual(
                envelope["carried_forward_findings"][0]["fingerprint"], prior_fp
            )

    def test_second_push_touching_distant_lines_in_same_file_does_not_resolve_finding(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            _git(repo_dir, "init")
            lines = [f"line_{i} = {i}" for i in range(1, 35)]
            (repo_dir / "mod.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "base")
            base_sha = _git(repo_dir, "rev-parse", "HEAD")

            lines_p1 = list(lines)
            lines_p1[1] = "line_2 = bad.attr"
            (repo_dir / "mod.py").write_text(
                "\n".join(lines_p1) + "\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 1")
            head1_sha = _git(repo_dir, "rev-parse", "HEAD")

            prior_comment = ReviewComment(
                path="mod.py",
                line=2,
                side="RIGHT",
                body="Unchecked bad.attr access",
                blocking=True,
                severity="high",
            )
            prior_fp = finding_lifecycle_for_comment(prior_comment).fingerprint
            prior_rec = _unresolved_record_for_comment(
                head_sha=head1_sha, comment=prior_comment
            )

            # Push 2 only touches line 30, far away from line 2.
            lines_p2 = list(lines_p1)
            lines_p2[29] = "line_30 = 999"
            (repo_dir / "mod.py").write_text(
                "\n".join(lines_p2) + "\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 2 distant edit")
            head2_sha = _git(repo_dir, "rev-parse", "HEAD")

            transport = _export_transport(
                repo_dir,
                base_sha=base_sha,
                head_sha=head2_sha,
                issue_comments=[_app_issue_comment(comment_id=103, record=prior_rec)],
                confirmed=(prior_rec,),
            )
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}):
                ctx = prepare_v6_fresh_analysis_context(
                    owner=OWNER,
                    repo=REPO,
                    pull_request=PR_NUMBER,
                    head_sha=head2_sha,
                    workflow_token_transport=transport,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    allow_custom_endpoint=True,
                    expected_app_id=APP_ID,
                )

            clean_complete = ReviewResult(
                summary="Clean",
                comments=(),
                provider="openai-compatible",
                model="gpt-4o-mini",
                review_status="complete",
            )
            payloads, _ = finalize_v6_fresh_analysis_result(ctx, (clean_complete,))
            envelope = payloads[0]
            self.assertEqual(envelope["resolved_finding_fingerprints"], [])
            self.assertEqual(
                envelope["finding_lifecycles"],
                [{"fingerprint": prior_fp, "state": "still-present"}],
            )

    def test_partial_review_on_second_push_never_establishes_fix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            _git(repo_dir, "init")
            (repo_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "base")
            base_sha = _git(repo_dir, "rev-parse", "HEAD")

            (repo_dir / "app.py").write_text("x = 1 / 0\n", encoding="utf-8")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 1")
            head1_sha = _git(repo_dir, "rev-parse", "HEAD")

            prior_comment = ReviewComment(
                path="app.py",
                line=1,
                side="RIGHT",
                body="Division by zero",
                blocking=True,
                severity="critical",
            )
            prior_fp = finding_lifecycle_for_comment(prior_comment).fingerprint
            prior_rec = _unresolved_record_for_comment(
                head_sha=head1_sha, comment=prior_comment
            )

            # Push 2 touches app.py:1 AND introduces a binary file (making merged review partial).
            (repo_dir / "app.py").write_text("x = 1 / 2\n", encoding="utf-8")
            (repo_dir / "img.bin").write_bytes(b"\x00\x01\xff")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 2 with binary")
            head2_sha = _git(repo_dir, "rev-parse", "HEAD")

            transport = _export_transport(
                repo_dir,
                base_sha=base_sha,
                head_sha=head2_sha,
                issue_comments=[_app_issue_comment(comment_id=104, record=prior_rec)],
                confirmed=(prior_rec,),
            )
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}):
                ctx = prepare_v6_fresh_analysis_context(
                    owner=OWNER,
                    repo=REPO,
                    pull_request=PR_NUMBER,
                    head_sha=head2_sha,
                    workflow_token_transport=transport,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    allow_custom_endpoint=True,
                    expected_app_id=APP_ID,
                )

            self.assertTrue(ctx.has_unsupported)
            clean_batch = ReviewResult(
                summary="Text batch clean",
                comments=(),
                provider="openai-compatible",
                model="gpt-4o-mini",
                review_status="complete",
            )
            payloads, _ = finalize_v6_fresh_analysis_result(ctx, (clean_batch,))
            envelope = payloads[0]
            self.assertEqual(envelope["review_status"], "partial")
            self.assertEqual(envelope["resolved_finding_fingerprints"], [])
            self.assertEqual(
                envelope["finding_lifecycles"],
                [{"fingerprint": prior_fp, "state": "still-present"}],
            )

    def test_untrusted_human_spoof_corrupt_and_same_head_markers_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            _git(repo_dir, "init")
            (repo_dir / "app.py").write_text("a = 1\n", encoding="utf-8")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "base")
            base_sha = _git(repo_dir, "rev-parse", "HEAD")

            (repo_dir / "app.py").write_text("a = 2\n", encoding="utf-8")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 1")
            head1_sha = _git(repo_dir, "rev-parse", "HEAD")

            (repo_dir / "app.py").write_text("a = 3\n", encoding="utf-8")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 2")
            head2_sha = _git(repo_dir, "rev-parse", "HEAD")

            spoof_comment = ReviewComment(
                path="app.py",
                line=1,
                side="RIGHT",
                body="Spoofed finding from human user",
                blocking=True,
                severity="high",
            )
            spoof_rec = _unresolved_record_for_comment(
                head_sha=head1_sha, comment=spoof_comment, record_id="spoof-1"
            )
            same_head_rec = _unresolved_record_for_comment(
                head_sha=head2_sha, comment=spoof_comment, record_id="same-head-1"
            )

            comments = [
                # 1. Human user spoofing valid SHA-256 v6 marker (even with fake app block)
                {
                    "id": 201,
                    "body": format_v6_record_marker(spoof_rec),
                    "performed_via_github_app": {"id": APP_ID, "slug": "reviewsensei"},
                    "user": {"id": 99999, "login": "mallory", "type": "User"},
                },
                # 2. Wrong bot / app ID
                {
                    "id": 202,
                    "body": format_v6_record_marker(spoof_rec),
                    "performed_via_github_app": {"id": 999999, "slug": "other-app"},
                    "user": {"id": 1234, "login": "other[bot]", "type": "Bot"},
                },
                # 3. Corrupt / tampered marker from App
                {
                    "id": 203,
                    "body": "<!-- reviewsensei:v6:record sha256="
                    + ("0" * 64)
                    + ' payload={"broken":true} -->',
                    "performed_via_github_app": {"id": APP_ID, "slug": "reviewsensei"},
                    "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
                },
                # 4. Valid App record on the SAME head_sha (must be ignored)
                _app_issue_comment(comment_id=204, record=same_head_rec),
            ]
            # Human review + human inline comment must also be rejected
            reviews = [
                {
                    "id": 301,
                    "commit_id": head1_sha,
                    "body": "Human review",
                    "user": {"id": 99999, "login": "mallory", "type": "User"},
                }
            ]
            review_comments = [
                {
                    "id": 401,
                    "pull_request_review_id": 301,
                    "path": "app.py",
                    "line": 1,
                    "side": "RIGHT",
                    "body": "Spoofed inline comment",
                    "user": {"id": 99999, "login": "mallory", "type": "User"},
                }
            ]

            transport = _export_transport(
                repo_dir,
                base_sha=base_sha,
                head_sha=head2_sha,
                issue_comments=comments,
                pr_reviews=reviews,
                pr_review_comments=review_comments,
            )
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}):
                ctx = prepare_v6_fresh_analysis_context(
                    owner=OWNER,
                    repo=REPO,
                    pull_request=PR_NUMBER,
                    head_sha=head2_sha,
                    workflow_token_transport=transport,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    allow_custom_endpoint=True,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                )

            self.assertIsNone(ctx.prior_head_sha)
            self.assertEqual(ctx.prior_findings, ())

    def test_rewording_requires_an_explicit_association(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            _git(repo_dir, "init")
            (repo_dir / "src").mkdir()
            (repo_dir / "src" / "auth.py").write_text(
                "def login(user):\n    return user\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "base")
            base_sha = _git(repo_dir, "rev-parse", "HEAD")

            (repo_dir / "src" / "auth.py").write_text(
                "def login(user):\n    return user.name\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 1")
            head1_sha = _git(repo_dir, "rev-parse", "HEAD")

            prior_comment = ReviewComment(
                path="src/auth.py",
                line=2,
                side="RIGHT",
                body="Potential None dereference when accessing user.name",
                blocking=True,
                severity="high",
                category="correctness",
                symbol="login",
                defect_kind="null_dereference",
            )
            prior_fp = finding_lifecycle_for_comment(prior_comment).fingerprint
            prior_rec = _unresolved_record_for_comment(
                head_sha=head1_sha, comment=prior_comment
            )

            # Push 2 edits src/auth.py:2 but fails to fix the bug; model re-reports it.
            (repo_dir / "src" / "auth.py").write_text(
                "def login(user):\n    return user.name.strip()\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 2 still buggy")
            head2_sha = _git(repo_dir, "rev-parse", "HEAD")

            transport = _export_transport(
                repo_dir,
                base_sha=base_sha,
                head_sha=head2_sha,
                issue_comments=[_app_issue_comment(comment_id=105, record=prior_rec)],
                confirmed=(prior_rec,),
            )
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}):
                ctx = prepare_v6_fresh_analysis_context(
                    owner=OWNER,
                    repo=REPO,
                    pull_request=PR_NUMBER,
                    head_sha=head2_sha,
                    workflow_token_transport=transport,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    allow_custom_endpoint=True,
                    expected_app_id=APP_ID,
                )

            # Even if the batch initially emitted state="new", reconciliation must mark it "still-present".
            reraised_comment = ReviewComment(
                path="src/auth.py",
                line=2,
                side="RIGHT",
                body="user.name.strip() still dereferences user when user is None",
                blocking=True,
                severity="high",
                category="correctness",
                symbol="login",
                defect_kind="null_dereference",
            )
            reraised_fp = finding_lifecycle_for_comment(reraised_comment).fingerprint
            self.assertEqual(reraised_fp, prior_fp)

            batch_res = ReviewResult(
                summary="Still present",
                comments=(reraised_comment,),
                provider="openai-compatible",
                model="gpt-4o-mini",
                review_status="complete",
                finding_lifecycles=(FindingLifecycleRecord(reraised_fp, "new"),),
            )
            payloads, _ = finalize_v6_fresh_analysis_result(ctx, (batch_res,))
            envelope = payloads[0]
            self.assertEqual(envelope["resolved_finding_fingerprints"], [])
            self.assertEqual(
                envelope["finding_lifecycles"],
                [{"fingerprint": prior_fp, "state": "still-present"}],
            )

            # Semantic re-report (different fingerprint due to omitted symbol/defect_kind, same path + concern)
            # must also classify as "still-present" and NOT duplicate or mark the prior finding fixed.
            reworded_comment = ReviewComment(
                path="src/auth.py",
                line=2,
                side="RIGHT",
                body="Potential None dereference when accessing user.name attribute",
                blocking=True,
                severity="high",
                category="correctness",
            )
            reworded_fp = finding_lifecycle_for_comment(reworded_comment).fingerprint
            self.assertNotEqual(reworded_fp, prior_fp)

            captured_batch_reqs: list[ReviewRequest] = []

            class _RewordedSvc:
                def run(
                    self, req: ReviewRequest, budget: ResourceBudget | None = None
                ) -> SimpleNamespace:
                    del budget
                    captured_batch_reqs.append(req)
                    return SimpleNamespace(
                        outcome=RunOutcome("reviewed", provider_calls=1),
                        result=ReviewResult(
                            summary="Reworded still present",
                            comments=(reworded_comment,),
                            provider="openai-compatible",
                            model="gpt-4o-mini",
                            review_status="complete",
                            finding_lifecycles=(
                                FindingLifecycleRecord(reworded_fp, "new"),
                            ),
                        ),
                    )

            batch_res_reworded, _ = execute_v6_batch(
                replace(ctx, service=_RewordedSvc()),
                ctx.planned_batches[0],
                remaining_provider_calls=1,
            )
            self.assertEqual(len(captured_batch_reqs), 1)
            self.assertEqual(
                captured_batch_reqs[0].metadata["prior_head_sha"], head1_sha
            )
            payloads_reworded, _ = finalize_v6_fresh_analysis_result(
                ctx, (batch_res_reworded,)
            )
            env_reworded = payloads_reworded[0]
            self.assertEqual(env_reworded["resolved_finding_fingerprints"], [])
            self.assertEqual(
                env_reworded["finding_lifecycles"],
                [
                    {"fingerprint": reworded_fp, "state": "new"},
                    {"fingerprint": prior_fp, "state": "still-present"},
                ],
            )

    def test_published_reviews_partitioned_manifests_explicit_fix_and_push3_carry_forward(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            _git(repo_dir, "init")
            (repo_dir / "src").mkdir()
            (repo_dir / "src" / "a.py").write_text("a = 1\n", encoding="utf-8")
            (repo_dir / "src" / "b.py").write_text("b = 1\n", encoding="utf-8")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "base")
            base_sha = _git(repo_dir, "rev-parse", "HEAD")

            (repo_dir / "src" / "a.py").write_text("a = 1 / 0\n", encoding="utf-8")
            (repo_dir / "src" / "b.py").write_text("b = 2 / 0\n", encoding="utf-8")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 1")
            head1_sha = _git(repo_dir, "rev-parse", "HEAD")

            (repo_dir / "src" / "b.py").write_text("b = 2 / 1\n", encoding="utf-8")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 2")
            head2_sha = _git(repo_dir, "rev-parse", "HEAD")

            # A review without its original publication receipt has no ledger confirmation.
            app_review = {
                "id": 501,
                "commit_id": head1_sha,
                "body": "Review on push 1",
                "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
            }
            app_inline = {
                "id": 601,
                "pull_request_review_id": 501,
                "path": "src/b.py",
                "line": 1,
                "side": "RIGHT",
                "body": "Division by zero in b.py",
                "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
            }
            human_reply = {
                "id": 602,
                "pull_request_review_id": 501,
                "in_reply_to_id": 601,
                "path": "src/a.py",
                "line": 1,
                "side": "RIGHT",
                "body": "Human reply comment should be ignored",
                "user": {"id": 99999, "login": "dev", "type": "User"},
            }
            transport_rev = _export_transport(
                repo_dir,
                base_sha=base_sha,
                head_sha=head2_sha,
                pr_reviews=[app_review],
                pr_review_comments=[app_inline, human_reply],
            )
            hist_rev = load_prior_finding_history(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                current_head_sha=head2_sha,
                workflow_token_transport=transport_rev,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
            )
            self.assertIsNone(hist_rev.prior_head_sha)
            self.assertEqual(hist_rev.prior_findings, ())

            # 2. Partitioned ResultManifestRecord + ResultPartRecord reconstruction.
            finding_a = ReviewComment(
                path="src/a.py",
                line=1,
                side="RIGHT",
                body="Division by zero in a.py",
                blocking=True,
                severity="high",
            )
            finding_b = ReviewComment(
                path="src/b.py",
                line=1,
                side="RIGHT",
                body="Division by zero in b.py",
                blocking=True,
                severity="high",
            )
            envelope_p1 = _published_envelope(finding_a, finding_b)
            findings_tuple = (envelope_p1,)
            payload_sha = canonical_sha256(findings_tuple)
            binding = _evidence_binding_for_request(
                SimpleNamespace(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    base_sha=base_sha,
                    merge_base_sha=base_sha,
                    inventory_sha256="1" * 64,
                    policy_digest="2" * 64,
                    configuration_digest="3" * 64,
                    expected_app_id=APP_ID,
                ),
                pr_head_sha=head1_sha,
            )
            envelope_doc = {"findings_payload": [envelope_p1]}
            raw_parts = partition_evidence(envelope_doc, binding=binding, item_count=1)
            part_recs: list[ResultPartRecord] = []
            storage_ids: list[str] = []
            part_cids: list[int] = []
            issue_comments: list[dict[str, Any]] = []
            for idx, part_dict in enumerate(raw_parts):
                rec_id = f"result-part:op-p1:{head1_sha[:12]}:{idx:03d}"
                storage_ids.append(
                    f"part_{idx:03d}_{hashlib.sha256(rec_id.encode('utf-8')).hexdigest()[:48]}"
                )
                part_rec = ResultPartRecord(
                    record_id=rec_id,
                    operation_id="op-p1",
                    pr_head_sha=head1_sha,
                    payload_sha256=payload_sha,
                    part_index=idx,
                    part_count=len(raw_parts),
                    part_sha256=canonical_sha256(part_dict),
                    part_payload=part_dict,
                )
                part_recs.append(part_rec)
                cid = 700 + idx
                part_cids.append(cid)
                issue_comments.append(
                    _app_issue_comment(comment_id=cid, record=part_rec)
                )

            manifest_dict = evidence_manifest(
                envelope_doc,
                binding=binding,
                item_count=1,
                parts=raw_parts,
                storage_ids=tuple(storage_ids),
            )
            manifest_rec = ResultManifestRecord(
                record_id=f"result-manifest:op-p1:{head1_sha[:12]}",
                operation_id="op-p1",
                pr_head_sha=head1_sha,
                payload_sha256=payload_sha,
                part_record_ids=tuple(p.record_id for p in part_recs),
                part_comment_ids=tuple(part_cids),
                manifest=manifest_dict,
                required_evidence_digests=("diff:sha256:" + ("a" * 64),),
            )
            issue_comments.append(
                _app_issue_comment(comment_id=799, record=manifest_rec)
            )

            published_record = UnresolvedResultRecord(
                record_id="partition-fixture",
                operation_id=manifest_rec.operation_id,
                pr_head_sha=head1_sha,
                payload_sha256=payload_sha,
                findings_payload=findings_tuple,
                required_evidence_digests=manifest_rec.required_evidence_digests,
            )
            transport_part = _export_transport(
                repo_dir,
                base_sha=base_sha,
                head_sha=head2_sha,
                issue_comments=issue_comments,
                confirmed=(published_record,),
            )
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}):
                ctx_p2 = prepare_v6_fresh_analysis_context(
                    owner=OWNER,
                    repo=REPO,
                    pull_request=PR_NUMBER,
                    head_sha=head2_sha,
                    workflow_token_transport=transport_part,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    allow_custom_endpoint=True,
                    expected_app_id=APP_ID,
                )

            self.assertEqual(ctx_p2.prior_head_sha, head1_sha)
            self.assertEqual(len(ctx_p2.prior_findings), 2)

            fp_a = finding_lifecycle_for_comment(finding_a).fingerprint
            fp_b = finding_lifecycle_for_comment(finding_b).fingerprint

            # Push 2 edits src/b.py and omits both previous findings.
            payloads_p2, _ = finalize_v6_fresh_analysis_result(
                ctx_p2,
                (
                    ReviewResult(
                        summary="Clean on b.py",
                        comments=(),
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                        review_status="complete",
                    ),
                ),
            )
            env_p2 = payloads_p2[0]
            self.assertEqual(env_p2["resolved_finding_fingerprints"], [])
            self.assertEqual(
                {
                    item["fingerprint"]: item["state"]
                    for item in env_p2["finding_lifecycles"]
                },
                {fp_a: "still-present", fp_b: "still-present"},
            )
            self.assertEqual(len(env_p2["carried_forward_findings"]), 2)
            self.assertEqual(env_p2["carried_forward_findings"][0]["fingerprint"], fp_a)

            # 3. Push 3 reads Push 2's UnresolvedResultRecord and still preserves carried-forward finding A,
            #    and also verifies explicit "fixed" lifecycle evidence.
            (repo_dir / "src" / "a.py").write_text(
                "a = 1 / 0  # comment\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 3")
            head3_sha = _git(repo_dir, "rev-parse", "HEAD")

            rec_p2 = UnresolvedResultRecord(
                record_id="res-p2",
                operation_id="op-p2",
                pr_head_sha=head2_sha,
                payload_sha256=canonical_sha256((env_p2,)),
                findings_payload=(env_p2,),
                required_evidence_digests=("diff:sha256:" + ("b" * 64),),
            )
            issue_comments.append(_app_issue_comment(comment_id=800, record=rec_p2))
            transport_p3 = _export_transport(
                repo_dir,
                base_sha=base_sha,
                head_sha=head3_sha,
                issue_comments=issue_comments,
                confirmed=(published_record,),
            )
            hist_p3 = load_prior_finding_history(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                current_head_sha=head3_sha,
                workflow_token_transport=transport_p3,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                expected_app_id=APP_ID,
            )
            self.assertEqual(hist_p3.prior_head_sha, head1_sha)
            # The unreceipted Push 2 result changes neither original obligation.
            self.assertEqual(
                [pf.fingerprint for pf in hist_p3.prior_findings], [fp_a, fp_b]
            )

            # A lifecycle label without a dedicated assessment carries no fix evidence.
            reconciled_explicit = reconcile_prior_findings(
                prior_head_sha=head2_sha,
                prior_findings=hist_p3.prior_findings,
                merged_result=ReviewResult(
                    summary="Explicitly verified fixed",
                    comments=(),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    review_status="complete",
                    finding_lifecycles=(FindingLifecycleRecord(fp_a, "fixed"),),
                ),
                head_sha=head3_sha,
            )
            self.assertEqual(reconciled_explicit.resolved_finding_fingerprints, ())
            self.assertEqual(len(reconciled_explicit.carried_forward_findings), 2)

    def test_out_of_batch_findings_dropped_without_breaking_carried_forward_reconciliation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            _git(repo_dir, "init")
            (repo_dir / "src").mkdir()
            (repo_dir / "src" / "a.py").write_text("a = 1\n", encoding="utf-8")
            (repo_dir / "src" / "b.py").write_text("b = 1\n", encoding="utf-8")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "base")
            base_sha = _git(repo_dir, "rev-parse", "HEAD")

            (repo_dir / "src" / "a.py").write_text("a = 1 / 0\n", encoding="utf-8")
            (repo_dir / "src" / "b.py").write_text("b = 2 / 0\n", encoding="utf-8")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 1")
            head1_sha = _git(repo_dir, "rev-parse", "HEAD")

            (repo_dir / "src" / "b.py").write_text("b = 2 / 1\n", encoding="utf-8")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 2")
            head2_sha = _git(repo_dir, "rev-parse", "HEAD")

            finding_a = ReviewComment(
                path="src/a.py",
                line=1,
                side="RIGHT",
                body="Division by zero in a.py",
                blocking=True,
                severity="high",
            )
            finding_b = ReviewComment(
                path="src/b.py",
                line=1,
                side="RIGHT",
                body="Division by zero in b.py",
                blocking=True,
                severity="high",
            )
            fp_a = finding_lifecycle_for_comment(finding_a).fingerprint
            fp_b = finding_lifecycle_for_comment(finding_b).fingerprint

            prior_envelope = _published_envelope(finding_a, finding_b)
            prior_rec = UnresolvedResultRecord(
                record_id="res-p1",
                operation_id="op-p1",
                pr_head_sha=head1_sha,
                payload_sha256=canonical_sha256((prior_envelope,)),
                findings_payload=(prior_envelope,),
                required_evidence_digests=("diff:sha256:" + ("a" * 64),),
            )
            transport = _export_transport(
                repo_dir,
                base_sha=base_sha,
                head_sha=head2_sha,
                issue_comments=[_app_issue_comment(comment_id=901, record=prior_rec)],
                confirmed=(prior_rec,),
            )
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}):
                ctx = prepare_v6_fresh_analysis_context(
                    owner=OWNER,
                    repo=REPO,
                    pull_request=PR_NUMBER,
                    head_sha=head2_sha,
                    workflow_token_transport=transport,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    allow_custom_endpoint=True,
                    expected_app_id=APP_ID,
                    batch_max_files=1,
                )

            self.assertEqual(len(ctx.planned_batches), 2)
            hallucinated_out_of_batch = ReviewComment(
                path="src/a.py",
                line=None,
                side="FILE",
                body="Duplicate out-of-batch FILE blocker for a.py",
                blocking=True,
                severity="high",
            )
            batch_results = []
            for batch in ctx.planned_batches:
                if batch.paths == ("src/b.py",):
                    batch_results.append(
                        ReviewResult(
                            summary="Clean on b.py",
                            comments=(hallucinated_out_of_batch,),
                            provider="openai-compatible",
                            model="gpt-4o-mini",
                            review_status="complete",
                        )
                    )
                else:
                    batch_results.append(
                        ReviewResult(
                            summary="Clean on a.py",
                            comments=(),
                            provider="openai-compatible",
                            model="gpt-4o-mini",
                            review_status="complete",
                        )
                    )

            payloads, _ = finalize_v6_fresh_analysis_result(ctx, batch_results)
            envelope = payloads[0]
            self.assertEqual(envelope["findings"], [])
            self.assertEqual(envelope["resolved_finding_fingerprints"], [])
            self.assertEqual(
                {
                    item["fingerprint"]: item["state"]
                    for item in envelope["finding_lifecycles"]
                },
                {fp_a: "still-present", fp_b: "still-present"},
            )
            self.assertEqual(len(envelope["carried_forward_findings"]), 2)
            self.assertEqual(
                envelope["carried_forward_findings"][0]["fingerprint"], fp_a
            )

    def test_format_prior_findings_instructions_scopes_to_batch_paths(self) -> None:
        pf_ledger = PriorFinding(
            fingerprint="a" * 64,
            path="src/v6_recovery_ledger.py",
            line=42,
            side="RIGHT",
            body="Ledger validation defect",
            severity="high",
            blocking=True,
            category="correctness",
            prior_head_sha="1" * 40,
        )
        pf_event = PriorFinding(
            fingerprint="b" * 64,
            path="src/v6_workflow_event.py",
            line=17,
            side="RIGHT",
            body="Workflow event defect",
            severity="medium",
            blocking=False,
            category="correctness",
            prior_head_sha="1" * 40,
        )
        findings = (pf_ledger, pf_event)

        # Unbatched (batch_paths=None) retains all prior findings.
        whole_pr = format_prior_findings_instructions(
            findings,
            prior_head_sha="1" * 40,
            base_instructions="Base guidance",
        )
        assert whole_pr is not None
        self.assertIn("Base guidance", whole_pr)
        self.assertIn("<prior-finding-history", whole_pr)
        self.assertIn("src/v6_recovery_ledger.py:42", whole_pr)
        self.assertIn("src/v6_workflow_event.py:17", whole_pr)

        # A batch covering unrelated paths gets no out-of-batch prior findings.
        unrelated_batch = format_prior_findings_instructions(
            findings,
            prior_head_sha="1" * 40,
            base_instructions="Base guidance",
            batch_paths=("tests/test_v6_workflow_throttle_resume.py",),
        )
        self.assertEqual(unrelated_batch, "Base guidance")
        self.assertIsNone(
            format_prior_findings_instructions(
                findings,
                prior_head_sha="1" * 40,
                base_instructions=None,
                batch_paths=("tests/test_v6_workflow_throttle_resume.py",),
            )
        )
        self.assertIsNone(
            format_prior_findings_instructions(
                findings,
                prior_head_sha="1" * 40,
                base_instructions=None,
                batch_paths=(),
            )
        )

        # A batch covering one of the prior-finding files only receives that file's findings.
        scoped_batch = format_prior_findings_instructions(
            findings,
            prior_head_sha="1" * 40,
            base_instructions=None,
            batch_paths=("src/v6_recovery_ledger.py",),
        )
        assert scoped_batch is not None
        self.assertIn("src/v6_recovery_ledger.py:42", scoped_batch)
        self.assertNotIn("src/v6_workflow_event.py", scoped_batch)

    def test_multi_batch_scopes_batch_prompts_while_preserving_carry_forward(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            _git(repo_dir, "init")
            (repo_dir / "src").mkdir()
            (repo_dir / "tests").mkdir()
            (repo_dir / "src" / "alpha.py").write_text("alpha = 1\n", encoding="utf-8")
            (repo_dir / "src" / "beta.py").write_text("beta = 1\n", encoding="utf-8")
            (repo_dir / "tests" / "test_gamma.py").write_text(
                "def test_ok():\n    assert True\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "base")
            base_sha = _git(repo_dir, "rev-parse", "HEAD")

            # Push 1 introduces bugs in alpha.py and beta.py.
            (repo_dir / "src" / "alpha.py").write_text(
                "alpha = 1 / 0\n", encoding="utf-8"
            )
            (repo_dir / "src" / "beta.py").write_text(
                "beta = 2 / 0\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 1")
            head1_sha = _git(repo_dir, "rev-parse", "HEAD")

            comment_alpha = ReviewComment(
                path="src/alpha.py",
                line=1,
                side="RIGHT",
                body="Division by zero in alpha",
                blocking=True,
                severity="high",
                category="correctness",
            )
            comment_beta = ReviewComment(
                path="src/beta.py",
                line=1,
                side="RIGHT",
                body="Division by zero in beta",
                blocking=True,
                severity="high",
                category="correctness",
            )
            fp_alpha = finding_lifecycle_for_comment(comment_alpha).fingerprint
            fp_beta = finding_lifecycle_for_comment(comment_beta).fingerprint

            envelope_p1 = _published_envelope(comment_alpha, comment_beta)
            payload_p1 = (envelope_p1,)
            rec_p1 = UnresolvedResultRecord(
                record_id="res-multi-1",
                operation_id="op-multi-1",
                pr_head_sha=head1_sha,
                payload_sha256=canonical_sha256(payload_p1),
                findings_payload=payload_p1,
                required_evidence_digests=("diff:sha256:" + ("a" * 64),),
            )

            # Push 2 fixes src/alpha.py and adds a test in tests/test_gamma.py;
            # src/beta.py is untouched since Push 1.
            (repo_dir / "src" / "alpha.py").write_text(
                "alpha = 1 / 2\n", encoding="utf-8"
            )
            (repo_dir / "tests" / "test_gamma.py").write_text(
                "def test_ok():\n    assert 1 == 1\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 2")
            head2_sha = _git(repo_dir, "rev-parse", "HEAD")

            transport = _export_transport(
                repo_dir,
                base_sha=base_sha,
                head_sha=head2_sha,
                issue_comments=[_app_issue_comment(comment_id=901, record=rec_p1)],
                confirmed=(rec_p1,),
            )
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}):
                ctx = prepare_v6_fresh_analysis_context(
                    owner=OWNER,
                    repo=REPO,
                    pull_request=PR_NUMBER,
                    head_sha=head2_sha,
                    workflow_token_transport=transport,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    allow_custom_endpoint=True,
                    batch_max_files=1,
                    expected_app_id=APP_ID,
                )

            self.assertEqual(len(ctx.planned_batches), 3)
            captured_by_path: dict[tuple[str, ...], ReviewRequest] = {}

            class _MultiBatchSvc:
                def run(
                    self, req: ReviewRequest, budget: ResourceBudget | None = None
                ) -> SimpleNamespace:
                    del budget
                    # Identify batch by diff content.
                    for batch in ctx.planned_batches:
                        if batch.diff_text == req.diff:
                            captured_by_path[batch.paths] = req
                            break
                    return SimpleNamespace(
                        outcome=RunOutcome("reviewed", provider_calls=1),
                        result=ReviewResult(
                            summary="Clean batch",
                            comments=(),
                            provider="openai-compatible",
                            model="gpt-4o-mini",
                            review_status="complete",
                        ),
                    )

            payloads, _digests, calls = analyze_v6_context(
                replace(ctx, service=_MultiBatchSvc())
            )
            self.assertEqual(calls, 3)

            req_alpha = captured_by_path[("src/alpha.py",)]
            req_beta = captured_by_path[("src/beta.py",)]
            req_gamma = captured_by_path[("tests/test_gamma.py",)]

            def _prior_history_block(text: str | None) -> str:
                assert text is not None
                start = text.index("<prior-finding-history")
                end = text.index("</prior-finding-history>", start)
                return text[start:end]

            alpha_prior = _prior_history_block(req_alpha.instructions)
            self.assertIn("src/alpha.py:1", alpha_prior)
            self.assertNotIn("src/beta.py", alpha_prior)
            assert req_alpha.instructions is not None
            self.assertIn("<pr-batch-inventory ", req_alpha.instructions)

            beta_prior = _prior_history_block(req_beta.instructions)
            self.assertIn("src/beta.py:1", beta_prior)
            self.assertNotIn("src/alpha.py", beta_prior)
            assert req_beta.instructions is not None
            self.assertIn("<pr-batch-inventory ", req_beta.instructions)

            assert req_gamma.instructions is not None
            self.assertNotIn("<prior-finding-history", req_gamma.instructions)
            self.assertIn("<pr-batch-inventory ", req_gamma.instructions)

            # Reconciliation still accounts for all prior findings across batches.
            envelope = payloads[0]
            self.assertEqual(envelope["resolved_finding_fingerprints"], [])
            self.assertEqual(
                {
                    item["fingerprint"]: item["state"]
                    for item in envelope["finding_lifecycles"]
                },
                {fp_alpha: "still-present", fp_beta: "still-present"},
            )
            self.assertEqual(len(envelope["carried_forward_findings"]), 2)
            self.assertEqual(
                envelope["carried_forward_findings"][1]["fingerprint"], fp_beta
            )

    def test_carried_forward_blockers_and_decisions_surfaced_in_review_body(
        self,
    ) -> None:
        fp_blk = "a" * 64
        fp_hum = "b" * 64
        fp_opt = "c" * 64
        prior_head = "1" * 40
        current_head = "2" * 40

        optional_current = ReviewComment(
            path="src/new.py",
            line=12,
            body="Minor style note on new code.",
            blocking=False,
            severity="low",
            category="maintainability",
            side="RIGHT",
        )
        result = ReviewResult(
            summary="No new defects in modified files.",
            comments=(optional_current,),
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="complete",
        )
        carried_forward = (
            {
                "fingerprint": fp_blk,
                "path": "tests/v6_worker_http_bridge.mjs",
                "line": 177,
                "side": "RIGHT",
                "body": "Shared DB leaks state across tests.\n<!-- reviewsensei:fake -->",
                "blocking": True,
                "severity": "medium",
                "category": "correctness",
                "prior_head_sha": prior_head,
            },
            {
                "fingerprint": fp_hum,
                "path": "src/auth.py",
                "line": 42,
                "side": "RIGHT",
                "body": "Confirm intentional timeout relaxation.",
                "blocking": False,
                "needs_human": True,
                "severity": "medium",
                "category": "security",
                "prior_head_sha": prior_head,
            },
            {
                "fingerprint": fp_opt,
                "path": "src/notes.py",
                "line": 5,
                "side": "RIGHT",
                "body": "Optional old nit.",
                "blocking": False,
                "severity": "low",
                "prior_head_sha": prior_head,
            },
        )
        payloads, _ = _review_result_to_unresolved_payload(
            result,
            diff_sha256="d" * 64,
            prior_head_sha=prior_head,
            carried_forward_findings=carried_forward,
        )
        envelope = payloads[0]
        body = envelope["review_body"]
        cf_targets = {
            pf.fingerprint: carried_forward_target(pf, raw_cf)
            for pf, raw_cf in parse_carried_forward_findings(carried_forward)
        }
        all_ids = FindingTargets(
            (FindingTarget.for_comment(optional_current), *cf_targets.values())
        ).identifiers()
        blk_id = all_ids[cf_targets[fp_blk].instance]
        hum_id = all_ids[cf_targets[fp_hum].instance]
        opt_id = all_ids[cf_targets[fp_opt].instance]

        self.assertIn("### Carried-forward required fixes", body)
        self.assertIn(blk_id, body)
        self.assertIn(
            escape_markdown_label("tests/v6_worker_http_bridge.mjs:177"), body
        )
        self.assertIn(f"carried forward from `{prior_head[:7]}`", body)
        self.assertIn("Shared DB leaks state across tests.", body)
        # Untrusted HTML comment in body must be escaped at the markdown sink.
        self.assertNotIn("<!-- reviewsensei:fake -->", body)

        self.assertIn("### Carried-forward required decisions", body)
        self.assertIn(hum_id, body)
        self.assertIn("src/auth.py:42", body)
        self.assertIn("[needs human]", body)

        # Optional carried-forward items stay omitted from the blockers sections.
        self.assertNotIn(opt_id, body)
        self.assertNotIn("Optional old nit.", body)

        # Carried-forward sections appear BEFORE Optional findings so truncation never drops blockers first.
        self.assertLess(
            body.index("### Carried-forward required fixes"),
            body.index("### Optional findings"),
        )
        self.assertLess(
            body.index("### Carried-forward required decisions"),
            body.index("### Optional findings"),
        )

        # Recovery engine publication must preserve without duplicating, and support legacy envelopes too.
        req = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{current_head}:pr_review_publish",
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            ownership_proof=WriterOwnershipProof(
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{current_head}:pr_review_publish",
                run_id=1,
                run_attempt=1,
                writer_epoch=1,
                pr_head_sha=current_head,
                verified_by_broker=True,
            ),
            effect_kind="pr_review",
            effect_path=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
            observed_evidence_digests=("diff:sha256:" + ("d" * 64),),
        )
        rec_with_rendered = UnresolvedResultRecord(
            record_id="res-rendered",
            operation_id=req.operation_id,
            pr_head_sha=current_head,
            payload_sha256=canonical_sha256(payloads),
            findings_payload=tuple(payloads),
            required_evidence_digests=req.observed_evidence_digests,
        )
        published_payload = _build_review_effect_payload(
            req,
            pr_result=rec_with_rendered,
            payload_sha256=rec_with_rendered.payload_sha256,
        )
        self.assertEqual(
            published_payload["body"].count("### ↪️ Carried-forward required fixes"), 1
        )
        self.assertEqual(
            published_payload["body"].count("### ↪️ Carried-forward required decisions"),
            1,
        )

        # Legacy/pre-fix envelope where envelope["review_body"] lacked carried-forward sections:
        legacy_env = dict(envelope)
        legacy_env["review_body"] = "No new defects on this push."
        legacy_payloads = (legacy_env,)
        rec_legacy = UnresolvedResultRecord(
            record_id="res-legacy",
            operation_id=req.operation_id,
            pr_head_sha=current_head,
            payload_sha256=canonical_sha256(legacy_payloads),
            findings_payload=legacy_payloads,
            required_evidence_digests=req.observed_evidence_digests,
        )
        legacy_published = _build_review_effect_payload(
            req,
            pr_result=rec_legacy,
            payload_sha256=rec_legacy.payload_sha256,
        )
        self.assertIn("### ↪️ Carried-forward required fixes", legacy_published["body"])
        self.assertIn(blk_id, legacy_published["body"])
        self.assertIn(
            "### ↪️ Carried-forward required decisions", legacy_published["body"]
        )
        self.assertIn(hum_id, legacy_published["body"])

    def test_carried_forward_findings_respect_body_limit_and_detail_fallback(
        self,
    ) -> None:
        prior_head = "1" * 40
        current_head = "2" * 40
        carried = [
            {
                "fingerprint": f"{idx:064x}",
                "path": f"src/file_{idx}.py",
                "line": idx + 1,
                "side": "RIGHT",
                "body": f"Carried blocker {idx}: " + ("detail " * 80),
                "blocking": True,
                "severity": "high",
                "prior_head_sha": prior_head,
            }
            for idx in range(1, 10)
        ]
        body = merge_carried_forward_into_review_body(
            "Clean on modified files.",
            carried,
        )
        envelope = {
            "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
            "review_body": body,
            "event": "COMMENT",
            "comments": [],
            "findings": [],
            "carried_forward_findings": carried,
        }
        req = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{current_head}:pr_review_publish",
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            ownership_proof=WriterOwnershipProof(
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{current_head}:pr_review_publish",
                run_id=1,
                run_attempt=1,
                writer_epoch=1,
                pr_head_sha=current_head,
                verified_by_broker=True,
            ),
            effect_kind="pr_review",
            effect_path=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
            observed_evidence_digests=("diff:sha256:" + ("e" * 64),),
            max_native_review_body_bytes=1500,
        )
        rec = UnresolvedResultRecord(
            record_id="res-overflow",
            operation_id=req.operation_id,
            pr_head_sha=current_head,
            payload_sha256=canonical_sha256((envelope,)),
            findings_payload=(envelope,),
            required_evidence_digests=req.observed_evidence_digests,
        )
        planned = _plan_review_and_detail_comments(
            req,
            pr_result=rec,
            payload_sha256=rec.payload_sha256,
        )
        self.assertGreaterEqual(len(planned.detail_comments), 1)
        rendered = _build_review_effect_payload(
            req,
            pr_result=rec,
            payload_sha256=rec.payload_sha256,
            detail_links=[
                (
                    d.index,
                    f"https://github.com/{OWNER}/{REPO}/pull/{PR_NUMBER}#issuecomment-{100 + d.index}",
                )
                for d in planned.detail_comments
            ],
        )
        self.assertLessEqual(len(rendered["body"].encode("utf-8")), 1500)
        self.assertIn("### Carried-forward required fixes", rendered["body"])
        self.assertIn("### Detail Comments", rendered["body"])
        combined = (
            rendered["body"]
            + "\n"
            + "\n".join(d.content_markdown for d in planned.detail_comments)
        )
        cf_targets = [
            carried_forward_target(pf, raw_cf)
            for pf, raw_cf in parse_carried_forward_findings(carried)
        ]
        cf_ids = FindingTargets(cf_targets).identifiers()
        for idx, target in enumerate(cf_targets, start=1):
            self.assertIn(cf_ids[target.instance], combined)
            self.assertIn(
                escape_markdown_label(f"src/file_{idx}.py:{idx + 1}"), combined
            )

    def test_carried_forward_ids_match_finding_targets_on_shared_concern_and_collision(
        self,
    ) -> None:
        shared_fp = "a" * 64
        prior_head = "1" * 40
        current = ReviewComment(
            path="src/cur.py",
            line=10,
            body="Current finding sharing concern.",
            blocking=True,
            severity="high",
            side="RIGHT",
        )
        carried_same_concern = {
            "fingerprint": shared_fp,
            "concern": shared_fp,
            "path": "src/old.py",
            "line": 20,
            "side": "RIGHT",
            "body": "Carried blocker sharing concern.",
            "blocking": True,
            "severity": "high",
            "prior_head_sha": prior_head,
        }
        cur_target = FindingTarget.for_comment(current)
        cf_pf, cf_raw = parse_carried_forward_findings((carried_same_concern,))[0]
        cf_target = carried_forward_target(cf_pf, cf_raw)
        # Simulate a 6-hex prefix collision between current and carried-forward instances.
        colliding_cf_instance = cur_target.instance[:6] + cf_target.instance[6:]
        with mock.patch(
            "review_sensei_github.v6_finding_targets.finding_instance_fingerprint",
            side_effect=lambda c: (
                cur_target.instance if c.path == "src/cur.py" else colliding_cf_instance
            ),
        ):
            payloads, _ = _review_result_to_unresolved_payload(
                ReviewResult(
                    summary="One current finding.",
                    comments=(current,),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    review_status="complete",
                ),
                diff_sha256="d" * 64,
                prior_head_sha=prior_head,
                carried_forward_findings=(carried_same_concern,),
            )
            combined_targets = FindingTargets(
                (
                    FindingTarget.for_comment(current),
                    carried_forward_target(cf_pf, cf_raw),
                )
            )
            labels = combined_targets.identifiers()
        body = payloads[0]["review_body"]
        cur_id = labels[cur_target.instance]
        cf_id = labels[colliding_cf_instance]
        self.assertGreater(len(cf_id.removeprefix("RS-")), 6)
        self.assertIn(cur_id, body)
        self.assertIn(cf_id, body)
        self.assertEqual(
            combined_targets.matching_prefix(
                cf_id.removeprefix("RS-").lower(), displayed=True
            ),
            {colliding_cf_instance},
        )
        self.assertEqual(
            combined_targets.matching_prefix(
                cur_id.removeprefix("RS-").lower(), displayed=True
            ),
            {cur_target.instance},
        )

    def test_recovery_build_review_effect_payload_carried_and_current_collision_order_independent(
        self,
    ) -> None:
        prior_head = "1" * 40
        current_head = "2" * 40
        current = ReviewComment(
            path="src/cur.py",
            line=10,
            body="Current finding sharing prefix.",
            blocking=True,
            severity="high",
            side="RIGHT",
        )
        carried_same_prefix = {
            "fingerprint": "a" * 64,
            "path": "src/old.py",
            "line": 20,
            "side": "RIGHT",
            "body": "Carried blocker sharing prefix.",
            "blocking": True,
            "severity": "high",
            "prior_head_sha": prior_head,
        }
        cur_target = FindingTarget.for_comment(current)
        cf_pf, cf_raw = parse_carried_forward_findings((carried_same_prefix,))[0]
        cf_target = carried_forward_target(cf_pf, cf_raw)
        colliding_cf_instance = cur_target.instance[:6] + cf_target.instance[6:]

        with mock.patch(
            "review_sensei_github.v6_finding_targets.finding_instance_fingerprint",
            side_effect=lambda c: (
                cur_target.instance if c.path == "src/cur.py" else colliding_cf_instance
            ),
        ):
            carried_first = FindingTargets(
                (
                    carried_forward_target(cf_pf, cf_raw),
                    FindingTarget.for_comment(current),
                )
            ).identifiers()
            current_first = FindingTargets(
                (
                    FindingTarget.for_comment(current),
                    carried_forward_target(cf_pf, cf_raw),
                )
            ).identifiers()
            self.assertEqual(carried_first, current_first)

            envelope = {
                "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
                "review_body": "Current review body.",
                "event": "COMMENT",
                "comments": [],
                "findings": [
                    {
                        "path": current.path,
                        "line": current.line,
                        "side": current.side,
                        "body": current.body,
                        "blocking": True,
                        "severity": "high",
                    }
                ],
                "carried_forward_findings": [carried_same_prefix],
            }
            req = RecoveryRequest(
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{current_head}:pr_review_publish",
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                ownership_proof=WriterOwnershipProof(
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{current_head}:pr_review_publish",
                    run_id=1,
                    run_attempt=1,
                    writer_epoch=1,
                    pr_head_sha=current_head,
                    verified_by_broker=True,
                ),
                effect_kind="pr_review",
                effect_path=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
                observed_evidence_digests=("diff:sha256:" + ("e" * 64),),
            )
            rec = UnresolvedResultRecord(
                record_id="res-collision",
                operation_id=req.operation_id,
                pr_head_sha=current_head,
                payload_sha256=canonical_sha256((envelope,)),
                findings_payload=(envelope,),
                required_evidence_digests=req.observed_evidence_digests,
            )
            published = _build_review_effect_payload(
                req, pr_result=rec, payload_sha256=rec.payload_sha256
            )
        self.assertIn(carried_first[colliding_cf_instance], published["body"])
        self.assertGreater(
            len(carried_first[colliding_cf_instance].removeprefix("RS-")), 6
        )

        # Identical derived instance between carried and current targets yields the
        # exact same identifier through both carried_forward_target and FindingTarget.for_comment.
        identical_row = {
            "fingerprint": "c" * 64,
            "path": current.path,
            "line": current.line,
            "side": current.side,
            "body": current.body,
            "blocking": True,
            "severity": "high",
            "prior_head_sha": prior_head,
        }
        id_pf, id_raw = parse_carried_forward_findings((identical_row,))[0]
        self.assertEqual(
            carried_forward_target(id_pf, id_raw).instance,
            FindingTarget.for_comment(current).instance,
        )
        identical_env = {
            **envelope,
            "carried_forward_findings": [identical_row],
        }
        identical_rec = UnresolvedResultRecord(
            record_id="res-identical",
            operation_id=req.operation_id,
            pr_head_sha=current_head,
            payload_sha256=canonical_sha256((identical_env,)),
            findings_payload=(identical_env,),
            required_evidence_digests=req.observed_evidence_digests,
        )
        identical_pub = _build_review_effect_payload(
            req, pr_result=identical_rec, payload_sha256=identical_rec.payload_sha256
        )
        self.assertIn(
            finding_identifier(FindingTarget.for_comment(current).instance),
            identical_pub["body"],
        )

    def test_fixed_prior_rows_and_read_prior_evidence_reject_invalid_proofs(
        self,
    ) -> None:
        head = "a" * 40
        prior_head = "b" * 40
        comment = ReviewComment(
            path="src/auth.py",
            line=10,
            body="Missing null guard in login",
            blocking=True,
        )
        fp = finding_lifecycle_for_comment(comment).fingerprint
        inst = finding_instance_fingerprint(comment)
        # Legacy resolved_finding_fingerprints without prior_finding_dispositions is rejected.
        legacy_env = {
            "review_status": "complete",
            "resolved_finding_fingerprints": [fp],
        }
        self.assertEqual(fixed_prior_rows(legacy_env, head), {})

        valid_reason = "Added explicit null guard before dereferencing user."
        valid_excerpt = (
            "+    if user is None:\n+        raise ValueError('missing user')"
        )
        self.assertIsNotNone(
            read_prior_evidence("src/auth.py", valid_excerpt, f"  {valid_reason}  ")
        )
        # Boilerplate, short/oversized excerpts, marker injections, short/oversized reasons, bad paths
        self.assertIsNone(
            read_prior_evidence(
                "src/auth.py", "+import os\n+# just a comment", valid_reason
            )
        )
        self.assertIsNone(read_prior_evidence("src/auth.py", "+x=1", valid_reason))
        self.assertIsNone(
            read_prior_evidence(
                "src/auth.py",
                "+x = '" + ("a" * (MAX_EVIDENCE_EXCERPT_BYTES + 10)) + "'",
                valid_reason,
            )
        )
        self.assertIsNone(
            read_prior_evidence(
                "src/auth.py",
                "+<!-- reviewsensei:v6:record -->\n+return True",
                valid_reason,
            )
        )
        self.assertIsNone(
            read_prior_evidence(
                "src/auth.py",
                valid_excerpt,
                valid_reason + " <!-- reviewsensei:inject -->",
            )
        )
        self.assertIsNone(
            read_prior_evidence("src/auth.py", valid_excerpt, "too short")
        )
        self.assertIsNone(
            read_prior_evidence(
                "src/auth.py", valid_excerpt, "r" * (MAX_RATIONALE_BYTES + 1)
            )
        )
        self.assertIsNone(
            read_prior_evidence("../secret.py", valid_excerpt, valid_reason)
        )
        self.assertIsNone(
            read_prior_evidence("/abs/path.py", valid_excerpt, valid_reason)
        )

        # fixed_prior_rows admits only corroborated rows and rejects bad evidence
        valid_env = {
            "review_status": "complete",
            "resolved_finding_fingerprints": [fp],
            "prior_finding_dispositions": [
                {
                    "fingerprint": fp,
                    "instance": inst,
                    "head_sha": head,
                    "prior_head_sha": prior_head,
                    "thread_id": "PRRT_1",
                    "status": "fixed",
                    "new_finding_id": None,
                    "evidence_path": "src/auth.py",
                    "evidence_excerpt": valid_excerpt,
                    "reason": valid_reason,
                }
            ],
        }
        self.assertIn(fp, fixed_prior_rows(valid_env, head))

    def test_bound_incremental_diff_with_paths_drops_partially_covered_trailing_file(
        self,
    ) -> None:
        first_file = (
            "diff --git a/src/first.py b/src/first.py\n"
            "--- a/src/first.py\n"
            "+++ b/src/first.py\n"
            "@@ -1,2 +1,3 @@\n"
            " def first():\n"
            "+    validate_first()\n"
            "     return 1\n"
        )
        second_file = (
            "diff --git a/src/second.py b/src/second.py\n"
            "--- a/src/second.py\n"
            "+++ b/src/second.py\n"
            "@@ -1,2 +1,3 @@\n"
            " def second_a():\n"
            "+    validate_second_a()\n"
            "     return 2\n"
            "@@ -10,2 +11,3 @@\n"
            " def second_b():\n"
            "+    validate_second_b()\n"
            "     return 3\n"
        )
        # Allow first file + first hunk of second file, cutting off second hunk of second file.
        hunk2_marker = "@@ -10,2 +11,3 @@"
        max_bytes = len((first_file + second_file.split(hunk2_marker)[0]).encode()) + 10
        bounded, covered = _bound_incremental_diff_with_paths(
            first_file + second_file, max_bytes=max_bytes
        )
        self.assertIn("src/first.py", bounded)
        self.assertEqual(covered, ("src/first.py",))

    def test_parse_carried_forward_findings_preserves_distinct_fingerprints_without_thread_id(
        self,
    ) -> None:
        prior_head = "a" * 40
        item_a = {
            "fingerprint": "1" * 64,
            "path": "src/app.py",
            "line": 5,
            "side": "RIGHT",
            "body": "Unchecked input",
            "symbol": "alpha",
            "prior_head_sha": prior_head,
        }
        item_b = {
            **item_a,
            "fingerprint": "2" * 64,
            "symbol": "beta",
        }
        item_a_dup = dict(item_a)
        parsed = parse_carried_forward_findings((item_a, item_b, item_a_dup))
        self.assertEqual([pf.fingerprint for pf, _ in parsed], ["1" * 64, "2" * 64])


if __name__ == "__main__":
    unittest.main()
