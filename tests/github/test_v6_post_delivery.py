"""Unit tests for v6 post-delivery checks, native auto-approval, and thread resolution."""

from __future__ import annotations

import os
import tempfile
import unittest
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from review_sensei_github.checks import REVIEW_CHECK_EXTERNAL_ID, REVIEW_CHECK_NAME
from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_finding_markers import finding_marker
from review_sensei_github.v6_fresh_analysis import (
    V6_FINDING_CLASSIFICATION,
    _review_result_to_unresolved_payload,
)
from review_sensei_github.v6_maintainer_commands import (
    V6MaintainerDisposition,
    V6MaintainerState,
    format_maintainer_state_comment,
    load_v6_maintainer_state,
)
from review_sensei_github.v6_post_delivery import (
    V6ApprovalWriter,
    V6PostDeliveryOutcome,
    _receipted_review_proof,
    _scan_existing_reviews,
    run_v6_post_delivery,
)
from review_sensei_github.v6_recovery_engine import (
    RecoveryCompleted,
    RecoveryHold,
    RecoveryPaused,
    _effect_tag,
)
from review_sensei_github.v6_recovery_ledger import (
    AdvisoryProgressHint,
    CompletionReceiptRecord,
    MaintainerStateRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient
from review_sensei_github.v6_workflow_event import WorkflowOperation, analyze_mention

from review_sensei.configuration import (
    GitHubSection,
    InferenceSection,
    ProductConfiguration,
    default_configuration,
)
from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.coverage import CoverageManifest, FileCoverage, HunkCoverage
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import (
    ConversationReply,
    FindingLifecycleRecord,
    ProviderResponse,
    ReviewComment,
    ReviewResult,
)
from review_sensei.review_verdict import ReviewVerdict, comment_selection_digest

OWNER = "octo"
REPO = "repo"
REPO_ID = 101
PR_NUMBER = 12
APP_ID = 424242
BOT_LOGIN = "reviewsensei[bot]"
BOT_USER_ID = 9001
HEAD_A = "a" * 40
BASE_A = "b" * 40


def _app_meta() -> dict[str, Any]:
    return {
        "performed_via_github_app": {"id": APP_ID, "slug": "reviewsensei"},
        "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
    }


def _human_user() -> dict[str, Any]:
    return {"id": 55, "login": "contributor", "type": "User"}


def _config_with_reviews(reviews_mode: str) -> ProductConfiguration:
    return replace(
        default_configuration(),
        github=GitHubSection(writes=True, reviews=reviews_mode),
    )


def _receipt(op_id: str = "op-1") -> CompletionReceiptRecord:
    return CompletionReceiptRecord(
        record_id=f"receipt:{op_id}",
        operation_id=op_id,
        writer_epoch=1,
        github_effect_id=7001,
        payload_sha256="c" * 64,
        completed_at="2026-11-29T00:00:00Z",
    )


def _dummy_result() -> ReviewResult:
    return ReviewResult(
        summary="Ok",
        comments=(),
        provider="openai-compatible",
        model="gpt-4o-mini",
        review_status="complete",
    )


def _paused_hint(op_id: str) -> AdvisoryProgressHint:
    return AdvisoryProgressHint(
        operation_id=op_id,
        recovery_phase="batch_inference",
        cursor_hint=None,
        verified_prefix_count=0,
        verified_prefix_digest="a" * 64,
        last_verified_id=None,
        stall_count=0,
        last_progress_digest="a" * 64,
        transient_error_count=0,
    )


def _review_envelope(
    *,
    review_status: str = "complete",
    findings: list[dict[str, Any]] | None = None,
    resolved_fingerprints: list[str] | None = None,
) -> dict[str, Any]:
    env: dict[str, Any] = {
        "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
        "review_body": "Review summary.",
        "event": "COMMENT",
        "comments": [],
        "finding_classification": V6_FINDING_CLASSIFICATION,
        "findings": [
            {"blocking": None, "effective_blocking": None, "needs_human": False, **row}
            for row in findings or []
        ],
        "provider": "openai-compatible",
        "model": "gpt-4o-mini",
        "review_status": review_status,
        "content_digest": "d" * 64,
    }
    if resolved_fingerprints is not None:
        env["resolved_finding_fingerprints"] = list(resolved_fingerprints)
    return env


class _RecordingTransport:
    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.calls: list[dict[str, Any]] = []

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: dict[str, Any] | None = None,
        timeout_seconds: float | None = None,
    ) -> tuple[int, Mapping[str, str], Any]:
        call = {
            "method": method,
            "path": path,
            "headers": dict(headers or {}),
            "body": body,
        }
        self.calls.append(call)
        return self._handler(call)


class _FakeGitHub:
    def __init__(self) -> None:
        self.head_sha: str = HEAD_A
        self.pr_user: dict[str, Any] = _human_user()
        self.reviews: list[dict[str, Any]] = []
        self.comments: list[dict[str, Any]] = []
        self.check_runs: list[dict[str, Any]] = []
        self.threads: list[dict[str, Any]] = []
        self.fail_check_status: int | None = None
        self.fail_threads_graphql: bool = False
        self._next_id = 500

    def add_receipted_thread(
        self, comment: ReviewComment, *, thread_id: str, root_id: int
    ) -> None:
        payload, digests = _review_result_to_unresolved_payload(
            replace(_dummy_result(), comments=(comment,)),
            diff_sha256="d" * 64,
            publication_scope=(REPO_ID, PR_NUMBER, self.head_sha, BASE_A),
        )
        digest = canonical_sha256(payload)
        operation = f"review-{root_id}"
        native_review = {
            "commit_id": self.head_sha,
            "event": "COMMENT",
            "body": f"{payload[0]['review_body'].rstrip()}\n\n{_effect_tag(operation, digest)}",
            "comments": payload[0]["comments"],
        }
        result = UnresolvedResultRecord(
            record_id=f"result-{root_id}",
            operation_id=operation,
            pr_head_sha=self.head_sha,
            payload_sha256=digest,
            findings_payload=tuple(payload),
            required_evidence_digests=tuple(digests),
        )
        intent = WriteIntentRecord(
            record_id=f"intent-{root_id}",
            operation_id=operation,
            writer_epoch=1,
            pr_head_sha=self.head_sha,
            effect_kind="pr_review_publish",
            payload_sha256=digest,
            target_digest=canonical_sha256(native_review),
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )
        receipt = replace(
            _receipt(operation), github_effect_id=root_id, payload_sha256=digest
        )
        for record in (result, intent, receipt):
            self.comments.append(
                {
                    "id": len(self.comments) + 1,
                    "body": format_v6_record_marker(record),
                    **_app_meta(),
                }
            )
        self.reviews.append(
            {
                "id": root_id,
                "state": "COMMENTED",
                "commit_id": self.head_sha,
                **_app_meta(),
                "body": native_review["body"],
            }
        )
        self.threads.append(
            {
                "id": thread_id,
                "isResolved": False,
                "path": comment.path,
                "originalLine": comment.line,
                "diffSide": comment.side,
                "comments": {
                    "nodes": [
                        {
                            "databaseId": root_id,
                            "body": native_review["comments"][0]["body"],
                            "author": {"login": "reviewsensei", "__typename": "Bot"},
                            "originalCommit": {"oid": self.head_sha},
                            "pullRequestReview": {
                                "databaseId": root_id,
                                "commit": {"oid": self.head_sha},
                            },
                        }
                    ]
                },
            }
        )

    def handle_wf(self, call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
        method, path = call["method"], call["path"]
        if (
            method == "GET"
            and path.split("?")[0]
            == f"/repos/{OWNER}/{REPO}/commits/{self.head_sha}/check-runs"
        ):
            runs = [r for r in self.check_runs if r["head_sha"] == self.head_sha]
            return 200, {}, {"total_count": len(runs), "check_runs": runs}
        if method == "GET" and path.startswith(
            f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments?"
        ):
            return 200, {}, list(self.comments)
        if method == "GET" and path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}":
            return (
                200,
                {"X-RateLimit-Remaining": "999"},
                {
                    "state": "open",
                    "head": {"sha": self.head_sha},
                    "user": dict(self.pr_user),
                },
            )
        if method == "GET" and path.startswith(
            f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews"
        ):
            return (
                200,
                {"X-RateLimit-Remaining": "999"},
                [dict(r) for r in self.reviews],
            )
        if method == "POST" and path == "/graphql":
            if self.fail_threads_graphql:
                return 500, {}, {"message": "GraphQL unavailable"}
            return (
                200,
                {"X-RateLimit-Remaining": "999"},
                {
                    "data": {
                        "repository": {
                            "pullRequest": {
                                "headRefOid": self.head_sha,
                                "reviewThreads": {
                                    "nodes": [dict(t) for t in self.threads],
                                    "pageInfo": {
                                        "hasNextPage": False,
                                        "endCursor": None,
                                    },
                                },
                            }
                        }
                    }
                },
            )
        raise AssertionError(f"unexpected wf call: {call}")

    def handle_app(self, call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
        method, path, body = call["method"], call["path"], call.get("body") or {}
        if (
            method == "POST"
            and path == f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments"
        ):
            self._next_id += 1
            comment = {"id": self._next_id, "body": body["body"], **_app_meta()}
            self.comments.append(comment)
            return 201, {}, dict(comment)
        if method == "PATCH" and path.startswith(f"/repos/{OWNER}/{REPO}/check-runs/"):
            check = next(
                r for r in self.check_runs if str(r["id"]) == path.rsplit("/", 1)[-1]
            )
            check.update(body)
            return 200, {}, dict(check)
        if method == "POST" and path == f"/repos/{OWNER}/{REPO}/check-runs":
            if self.fail_check_status is not None:
                return self.fail_check_status, {}, {"message": "check failure"}
            cid = self._next_id
            self._next_id += 1
            cr = {"id": cid, **body, "app": {"id": APP_ID, "slug": "reviewsensei"}}
            self.check_runs.append(cr)
            return 201, {"X-RateLimit-Remaining": "4999"}, dict(cr)
        if (
            method == "POST"
            and path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews"
        ):
            rid = self._next_id
            self._next_id += 1
            rev = {
                "id": rid,
                "commit_id": body.get("commit_id"),
                "state": "APPROVED" if body.get("event") == "APPROVE" else "COMMENTED",
                "body": body.get("body"),
                **_app_meta(),
            }
            self.reviews.append(rev)
            return 201, {"X-RateLimit-Remaining": "4998"}, dict(rev)
        if method == "POST" and path == "/graphql":
            tid = (body.get("variables") or {}).get("input", {}).get("threadId")
            for t in self.threads:
                if t["id"] == tid:
                    t["isResolved"] = True
                    return (
                        200,
                        {"X-RateLimit-Remaining": "4997"},
                        {
                            "data": {
                                "resolveReviewThread": {
                                    "thread": {"id": tid, "isResolved": True}
                                }
                            }
                        },
                    )
            return 200, {}, {"errors": [{"message": "not found"}]}
        raise AssertionError(f"unexpected app call: {call}")

    def client(
        self,
    ) -> tuple[DualCredentialGitHubClient, _RecordingTransport, _RecordingTransport]:
        wf_tr = _RecordingTransport(self.handle_wf)
        app_tr = _RecordingTransport(self.handle_app)
        return (
            DualCredentialGitHubClient(
                workflow_token_transport=wf_tr,
                broker_app_transport=app_tr,
            ),
            wf_tr,
            app_tr,
        )


class V6PostDeliveryTests(unittest.TestCase):
    def test_verify_probe_does_not_promote_legacy_partial_receipt(self) -> None:
        from tests.core.test_review_decision_engine import (
            DecisionFixture,
            ReviewDecisionEngineTests,
            ReviewFixture,
            comment,
        )

        engine = ReviewDecisionEngineTests()
        result = (
            engine.service(
                ReviewFixture(comments=[comment("src/app.py")]),
                DecisionFixture(answers={"next": "human_review"}),
            )
            .run(engine.request("src/app.py", base_sha=BASE_A))
            .result
        )
        # Preserve the historical receipt shape even on newer writers: the
        # original Decision pass has no independent exact-head proof.
        self.assertEqual(result.review_status, "partial")
        self.assertEqual(result.decision_pass["schema_version"], "1.0")
        self.assertEqual(result.decision_pass["status"], "incomplete")
        payload, _ = _review_result_to_unresolved_payload(
            result,
            diff_sha256="e" * 64,
        )
        original_digest = canonical_sha256(payload)
        state = V6MaintainerState(
            head_sha=HEAD_A,
            dispositions=(
                V6MaintainerDisposition(
                    action="accept-risk",
                    fingerprint=finding_instance_fingerprint(result.comments[0]),
                    reason="independently assessed",
                    actor="maintainer",
                    head_sha=HEAD_A,
                    recorded_at="2026-12-12T00:00:00Z",
                ),
            ),
        )
        gh = _FakeGitHub()
        dual, _, app = gh.client()
        kwargs = dict(
            dual_client=dual,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish", "thread_resolve"),
            outcome_status="completed",
            recovery_outcome=None,
            configuration=_config_with_reviews("auto-approve"),
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            maintainer_state=state,
            review_published_payloads=payload,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        probe = run_v6_post_delivery(**kwargs, probe_settled_decision=True)
        self.assertFalse(probe.settled_decision_reusable)
        self.assertEqual(app.calls, [])
        self.assertEqual(canonical_sha256(payload), original_digest)

        normal = run_v6_post_delivery(**kwargs)
        self.assertIsNone(normal.approval_review_id)
        self.assertEqual(normal.check_conclusion, "action_required")
        self.assertIn("review_incomplete", normal.diagnostics)

    def test_check_run_conclusions_across_modes_and_outcomes(self) -> None:
        clean_completed = RecoveryCompleted(
            operation_id="op-clean",
            pr_head_sha=HEAD_A,
            receipt=_receipt("op-clean"),
            github_effect_id=7001,
            reconciled_from_existing_effect=False,
            used_pr_resident_result=False,
            published_payloads=(_review_envelope(review_status="complete"),),
        )
        legacy_envelope = dict(clean_completed.published_payloads[0])
        del legacy_envelope["finding_classification"]
        replay_without_classification = replace(
            clean_completed,
            reconciled_from_existing_effect=True,
            published_payloads=(legacy_envelope,),
        )
        blocking_completed = RecoveryCompleted(
            operation_id="op-block",
            pr_head_sha=HEAD_A,
            receipt=_receipt("op-block"),
            github_effect_id=7002,
            reconciled_from_existing_effect=False,
            used_pr_resident_result=False,
            published_payloads=(
                _review_envelope(
                    review_status="complete",
                    findings=[
                        {
                            "path": "src/a.py",
                            "line": 10,
                            "body": "Bug",
                            "blocking": True,
                            "effective_blocking": True,
                        }
                    ],
                ),
            ),
        )
        human_completed = RecoveryCompleted(
            operation_id="op-human",
            pr_head_sha=HEAD_A,
            receipt=_receipt("op-human"),
            github_effect_id=7003,
            reconciled_from_existing_effect=False,
            used_pr_resident_result=False,
            published_payloads=(
                _review_envelope(
                    review_status="complete",
                    findings=[
                        {
                            "path": "src/a.py",
                            "line": 10,
                            "body": "Decision needed",
                            "blocking": False,
                            "effective_blocking": False,
                            "needs_human": True,
                        }
                    ],
                ),
            ),
        )
        partial_completed = RecoveryCompleted(
            operation_id="op-partial",
            pr_head_sha=HEAD_A,
            receipt=_receipt("op-partial"),
            github_effect_id=7004,
            reconciled_from_existing_effect=False,
            used_pr_resident_result=False,
            published_payloads=(_review_envelope(review_status="partial"),),
        )
        paused_outcome = RecoveryPaused(
            operation_id="op-paused",
            resume_after_epoch=1_764_203_600.0,
            checkpoint_state=_paused_hint("op-paused"),
            reason="rate_limit_wait_exceeds_in_job_cap",
        )
        hold_outcome = RecoveryHold(
            operation_id="op-hold",
            blocker="missing_required_pr_evidence",
            missing_evidence=("ev-1", "ev-2"),
        )

        cases = [
            (
                "blocking_pass",
                _config_with_reviews("blocking"),
                "completed",
                clean_completed,
                "success",
            ),
            (
                "unclassified_receipt_replay",
                _config_with_reviews("blocking"),
                "completed",
                replay_without_classification,
                "action_required",
            ),
            (
                "blocking_fail",
                _config_with_reviews("blocking"),
                "completed",
                blocking_completed,
                "failure",
            ),
            (
                "blocking_human",
                _config_with_reviews("blocking"),
                "completed",
                human_completed,
                "action_required",
            ),
            (
                "blocking_partial",
                _config_with_reviews("blocking"),
                "completed",
                partial_completed,
                "action_required",
            ),
            (
                "advisory_blocking",
                _config_with_reviews("advisory"),
                "completed",
                blocking_completed,
                "neutral",
            ),
            (
                "paused",
                _config_with_reviews("blocking"),
                "paused",
                paused_outcome,
                "action_required",
            ),
            (
                "paused_advisory",
                _config_with_reviews("advisory"),
                "paused",
                paused_outcome,
                "neutral",
            ),
            (
                "hold",
                _config_with_reviews("blocking"),
                "hold",
                hold_outcome,
                "action_required",
            ),
        ]

        # A completed operation can still contain an older "complete" label
        # alongside more precise coverage. Check the actual App write on replay.
        path = "src/runner.py"
        full = CoverageManifest(
            files=(FileCoverage(path, "reviewed"),),
            hunks=(HunkCoverage(1, path, "reviewed"),),
            enumerated_paths=(path,),
        )
        missing_file = replace(
            full,
            files=(FileCoverage(path, "budget-exhausted", "provider-call-budget"),),
            hunks=(),
        )
        missing_hunk = replace(
            full,
            hunks=(HunkCoverage(1, path, "budget-exhausted", "provider-call-budget"),),
        )
        for label, mode, coverage, conclusion in (
            ("full_replay", "auto-approve", full, "success"),
            ("file_gap", "auto-approve", missing_file, "action_required"),
            (
                "media_gap",
                "auto-approve",
                replace(
                    missing_file, files=(FileCoverage(path, "unsupported", "binary"),)
                ),
                "action_required",
            ),
            ("hunk_gap", "blocking", missing_hunk, "action_required"),
            (
                "unlisted",
                "auto-approve",
                replace(full, enumeration_complete=False),
                "action_required",
            ),
            ("advisory_gap", "advisory", missing_file, "neutral"),
        ):
            replay = replace(
                clean_completed,
                reconciled_from_existing_effect=True,
                used_pr_resident_result=True,
                published_payloads=(
                    {**_review_envelope(), "coverage": coverage.to_dict()},
                ),
            )
            cases.append(
                (label, _config_with_reviews(mode), "completed", replay, conclusion)
            )

        for label, cfg, status, rec_out, expected_conclusion in cases:
            with self.subTest(label=label):
                gh = _FakeGitHub()
                client, _, app_tr = gh.client()
                out = run_v6_post_delivery(
                    approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
                    dual_client=client,
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    event=GitHubEventKind.PULL_REQUEST,
                    visibility=RepositoryVisibility.PUBLIC,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    capabilities=("review_publish", "check_publish"),
                    outcome_status=status,
                    recovery_outcome=rec_out,
                    configuration=cfg,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                )
                self.assertEqual(out.check_conclusion, expected_conclusion)
                if label == "unclassified_receipt_replay":
                    self.assertIn("v6_batch_findings_unverified", out.diagnostics)
                    self.assertIsNone(out.approval_review_id)
                self.assertIsNotNone(out.check_run_id)
                self.assertEqual(len(gh.check_runs), 1)
                cr = gh.check_runs[0]
                self.assertEqual(cr["name"], REVIEW_CHECK_NAME)
                self.assertEqual(cr["external_id"], REVIEW_CHECK_EXTERNAL_ID)
                self.assertEqual(cr["conclusion"], expected_conclusion)
                if label == "full_replay":
                    self.assertEqual([r["state"] for r in gh.reviews], ["APPROVED"])
                if label in {
                    "file_gap",
                    "hunk_gap",
                    "unlisted",
                    "advisory_gap",
                    "media_gap",
                }:
                    self.assertIsNone(out.approval_review_id)
                    self.assertEqual(gh.reviews, [])
                    self.assertIn("rescan", cr["output"]["summary"])
                    self.assertNotIn(
                        "confirm human file review", cr["output"]["summary"]
                    )
                if label.startswith("paused"):
                    self.assertIn("paused-rate-limited", cr["output"]["summary"])
                    self.assertIn("@reviewsensei verify", cr["output"]["summary"])
                    self.assertIn("2025-", cr["output"]["summary"])
                if label == "hold":
                    self.assertIn(
                        "missing_required_pr_evidence", cr["output"]["summary"]
                    )
                    self.assertIn("ev-1", cr["output"]["summary"])
                # Never emit REQUEST_CHANGES anywhere.
                self.assertFalse(
                    any(
                        (c.get("body") or {}).get("event") == "REQUEST_CHANGES"
                        for c in app_tr.calls
                    )
                )

    def test_check_run_error_does_not_mask_primary_outcome(self) -> None:
        gh = _FakeGitHub()
        gh.fail_check_status = 403
        client, _, _ = gh.client()
        out = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=client,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="hold",
            recovery_outcome=RecoveryHold(
                operation_id="op-hold",
                blocker="ambiguous_write_outcome",
                missing_evidence=("effect_verification:op-hold",),
            ),
            configuration=_config_with_reviews("blocking"),
            expected_app_id=APP_ID,
        )
        self.assertIsNone(out.check_run_id)
        self.assertIn("check_access_denied", out.diagnostics)

    def test_approval_history_with_app_evidence_and_absent_actor(self) -> None:
        gh = _FakeGitHub()
        client, _, _ = gh.client()

        def run(writer: V6ApprovalWriter, **identity: Any):
            return run_v6_post_delivery(
                approval_writer=writer,
                dual_client=client,
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                capabilities=("review_publish", "check_publish"),
                outcome_status="completed",
                recovery_outcome=RecoveryCompleted(
                    operation_id="op-approve",
                    pr_head_sha=HEAD_A,
                    receipt=_receipt("op-approve"),
                    github_effect_id=7010,
                    reconciled_from_existing_effect=False,
                    used_pr_resident_result=False,
                    published_payloads=(_review_envelope(),),
                ),
                configuration=_config_with_reviews("auto-approve"),
                expected_app_id=APP_ID,
                **identity,
            )

        def stop_before_approval(endpoint: str, path: str) -> None:
            if endpoint == "pr_approval_publish":
                raise RuntimeError("stopped before approval")

        initial = run(V6ApprovalWriter(1, 1, stop_before_approval))
        self.assertIn("approval_evaluation_unavailable", initial.diagnostics)
        check_intent, check_receipt, prior_intent = gh.comments
        for identity, actor, diagnostic in (
            ({}, None, "approval_write_outcome_unverified"),
            ({"expected_bot_login": BOT_LOGIN}, None, "approval_intent_scan_failed"),
            (
                {"expected_bot_user_id": BOT_USER_ID},
                None,
                "approval_intent_scan_failed",
            ),
            (
                {"expected_bot_login": BOT_LOGIN},
                {"type": "Bot", "id": BOT_USER_ID},
                "approval_intent_scan_failed",
            ),
            ({"expected_bot_user_id": BOT_USER_ID}, {}, "approval_intent_scan_failed"),
        ):
            with self.subTest(identity=identity, actor=actor):
                prior_intent.pop("user", None)
                if actor is not None:
                    prior_intent["user"] = actor
                out = run(V6ApprovalWriter(2, 2, lambda *_: None), **identity)
                self.assertIsNone(out.approval_review_id)
                self.assertIn(diagnostic, out.diagnostics)
                self.assertEqual(
                    gh.comments, [check_intent, check_receipt, prior_intent]
                )
                self.assertEqual(gh.reviews, [])

    def test_review_pagination_requires_the_next_page_of_the_same_pull_request(
        self,
    ) -> None:
        named = f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews"
        numeric = f"/repositories/{REPO_ID}/pulls/{PR_NUMBER}/reviews"

        def scan(
            links: list[str], transport: type[_RecordingTransport] = _RecordingTransport
        ) -> tuple[list[int] | None, list[str]]:
            def page(call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
                self.assertEqual(call["method"], "GET")
                n = len(workflow.calls)
                headers = (
                    {"Link": f'<{links[n - 1]}>; rel="next"'} if n <= len(links) else {}
                )
                return 200, headers, [{"id": n}]

            workflow = transport(page)
            client = DualCredentialGitHubClient(
                workflow_token_transport=workflow,
                broker_app_transport=_RecordingTransport(
                    lambda _: self.fail("unexpected App call")
                ),
            )
            rows = _scan_existing_reviews(
                client,
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                event=GitHubEventKind.ISSUE_COMMENT,
                visibility=RepositoryVisibility.PRIVATE,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                now_epoch=None,
            )
            return (
                None if rows is None else [row["id"] for row in rows],
                [call["path"] for call in workflow.calls],
            )

        first = f"{named}?per_page=100"
        for path in (named, numeric):
            for origin in ("", "https://api.github.com"):
                with self.subTest(origin=origin, path=path):
                    links = [f"{origin}{path}?page={n}&per_page=100" for n in (2, 3)]
                    self.assertEqual(
                        scan(links),
                        ([1, 2, 3], [first, first + "&page=2", first + "&page=3"]),
                    )

        # Missing per_page retains the original page size, even with a query-only link.
        for target in (named, f"https://api.github.com{numeric}", ""):
            with self.subTest(target=target):
                self.assertEqual(
                    scan([f"{target}?page=2"]), ([1, 2], [first, first + "&page=2"])
                )

        with mock.patch("review_sensei_github.v6_post_delivery._REVIEW_PAGE_SIZE", 50):
            smaller = f"{named}?per_page=50"
            self.assertEqual(
                scan(["?page=2", f"{numeric}?per_page=50&page=3"]),
                ([1, 2, 3], [smaller, smaller + "&page=2", smaller + "&page=3"]),
            )
            self.assertEqual(scan(["?page=2&per_page=100"]), (None, [smaller]))

        class EnterpriseTransport(_RecordingTransport):
            api_url = "https://ghe.example.invalid/api/v3/"

        enterprise = "https://ghe.example.invalid/api/v3"
        self.assertEqual(
            scan(
                [f"{enterprise}{numeric}?page=2", f"{enterprise}{named}?page=3"],
                EnterpriseTransport,
            ),
            ([1, 2, 3], [first, first + "&page=2", first + "&page=3"]),
        )
        self.assertEqual(
            scan([f"https://api.github.com{numeric}?page=2"], EnterpriseTransport),
            (None, [first]),
        )

        for link in (
            f"/repositories/{REPO_ID + 1}/pulls/{PR_NUMBER}/reviews?page=2",
            f"/repos/{OWNER}/other/pulls/{PR_NUMBER}/reviews?page=2",
            f"/repositories/{REPO_ID}/pulls/{PR_NUMBER + 1}/reviews?page=2",
            f"{named}/comments?page=2",
            f"https://other.invalid{named}?page=2",
            f"{named}?per_page=100",
            f"{named}?page=1",
            f"{named}?page=3",
            f"{named}?page=2&page=3",
            f"{named}?page=2&per_page=50",
            "?page=2&per_page=",
            "?page=2&per_page=100&per_page=100",
            "?page=2&unexpected=1",
            "?page=3",
        ):
            with self.subTest(link=link):
                self.assertEqual(scan([link]), (None, [first]))
        repeated = f"{numeric}?page=2"
        self.assertEqual(scan([repeated, repeated]), (None, [first, first + "&page=2"]))
        # The last allowed page must terminate the scan.
        ten_pages = [f"{numeric}?page={n}" for n in range(2, 11)]
        self.assertEqual(scan(ten_pages)[0], list(range(1, 11)))
        pages, paths = scan([*ten_pages, f"{numeric}?page=11"])
        self.assertIsNone(pages)
        self.assertEqual(len(paths), 10)

    def test_lost_approval_response_reconciles_on_repository_id_page_two(self) -> None:
        review_path = f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews"
        first_page = f"{review_path}?per_page=100"
        second_page = f"{first_page}&page=2"
        next_link = (
            f"<https://api.github.com/repositories/{REPO_ID}/pulls/{PR_NUMBER}"
            '/reviews?per_page=100&page=2>; rel="next"'
        )
        earlier_reviews = [
            {"id": i, "state": "COMMENTED", "user": _human_user()}
            for i in range(1, 101)
        ]

        class PaginatedGitHub(_FakeGitHub):
            def handle_wf(
                self, call: dict[str, Any]
            ) -> tuple[int, Mapping[str, str], Any]:
                if call["method"] == "GET" and call["path"] == first_page:
                    headers = {"Link": next_link} if self.reviews else {}
                    return 200, headers, earlier_reviews
                return super().handle_wf(call)

            def handle_app(
                self, call: dict[str, Any]
            ) -> tuple[int, Mapping[str, str], Any]:
                if (
                    call["method"] == "GET"
                    and self.reviews
                    and call["path"] == f"{review_path}/{self.reviews[0]['id']}"
                ):
                    return 200, {}, dict(self.reviews[0])
                response = super().handle_app(call)
                if call["method"] == "POST" and call["path"] == review_path:
                    raise TimeoutError("Lost response after GitHub saved the approval")
                return response

        gh = PaginatedGitHub()
        client, workflow, app = gh.client()

        def deliver() -> V6PostDeliveryOutcome:
            return run_v6_post_delivery(
                approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
                dual_client=client,
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                capabilities=("review_publish", "check_publish"),
                outcome_status="completed",
                recovery_outcome=RecoveryCompleted(
                    operation_id="op-approve",
                    pr_head_sha=HEAD_A,
                    receipt=_receipt("op-approve"),
                    github_effect_id=7001,
                    reconciled_from_existing_effect=False,
                    used_pr_resident_result=False,
                    published_payloads=(_review_envelope(),),
                ),
                configuration=_config_with_reviews("auto-approve"),
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
            )

        recovered = deliver()
        (approval,) = gh.reviews
        self.assertEqual(
            recovered.approval_review_id, approval["id"], recovered.diagnostics
        )
        self.assertEqual(approval["state"], "APPROVED")
        self.assertEqual(approval["commit_id"], HEAD_A)
        self.assertIn(second_page, [call["path"] for call in workflow.calls])
        self.assertIn(
            ("GET", f"{review_path}/{approval['id']}"),
            [(call["method"], call["path"]) for call in app.calls],
        )

        before_retry = len(workflow.calls)
        replay = deliver()
        self.assertEqual(replay.approval_review_id, approval["id"], replay.diagnostics)
        self.assertIn("approval_already_submitted", replay.diagnostics)
        self.assertIn(
            second_page, [call["path"] for call in workflow.calls[before_retry:]]
        )
        self.assertEqual(
            [call["method"] for call in app.calls if call["path"] == review_path],
            ["POST"],
        )

    def test_retargeted_approval_does_not_consume_current_head_publication(
        self,
    ) -> None:
        def approval_body(
            head: str, pr: int = PR_NUMBER, *, legacy: bool = False
        ) -> str:
            text = (
                f"ReviewSensei approved `{head[:12]}`: review complete with no "
                "blocking findings or unresolved blocking threads."
                if legacy
                else f"✅ **ReviewSensei approved** commit `{head[:12]}`."
            )
            digest = canonical_sha256(
                {"event": "APPROVE", "commit_id": head, "body": text}
            )
            return (
                f"{text}\n\n{_effect_tag(f'v6:{REPO_ID}:{pr}:{head}:approval', digest)}"
            )

        class InterleavedNativeVerdict(_FakeGitHub):
            def __init__(self, change: str) -> None:
                super().__init__()
                self.change = change

            def handle_wf(
                self, call: dict[str, Any]
            ) -> tuple[int, Mapping[str, str], Any]:
                response = super().handle_wf(call)
                if (
                    call["method"] == "GET"
                    and call["path"].startswith(
                        f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews?"
                    )
                    and len(self.reviews) == 1
                ):
                    if self.change == "body_changed_on_duplicate_row":
                        # A changing paginated inventory can expose conflicting
                        # snapshots of one native row. The exact body and REST
                        # head must be checked on the same latest App verdict.
                        self.reviews.append(
                            {**self.reviews[0], "body": "Changed approval body"}
                        )
                    elif self.change == "retargeted_during_reuse":
                        self.reviews[0]["commit_id"] = "c" * 40
                    else:
                        self.reviews.append(
                            {
                                "id": 481,
                                "state": "CHANGES_REQUESTED",
                                "commit_id": HEAD_A,
                                "body": "Newer App verdict after the first inventory.",
                                **_app_meta(),
                            }
                        )
                return response

        previous_head = "c" * 40
        original_body = approval_body(previous_head)
        prior_reviews = {
            "retargeted": (HEAD_A, original_body),
            "retargeted_legacy": (HEAD_A, approval_body(previous_head, legacy=True)),
            "edited": (HEAD_A, "Edited\n" + original_body),
            "wrong_pr": (HEAD_A, approval_body(previous_head, PR_NUMBER + 1)),
            "reverse_retarget": (previous_head, approval_body(HEAD_A)),
            "unparseable_same_head": (HEAD_A, "Older unbound App approval"),
            "unparseable_other_head": (previous_head, "Older unbound App approval"),
            "human_approval": (HEAD_A, "Human reviewer approved."),
            "blocking": (HEAD_A, original_body),
            "already_superseded": (HEAD_A, approval_body(HEAD_A)),
            "superseded_during_reuse": (HEAD_A, approval_body(HEAD_A)),
            "retargeted_during_reuse": (HEAD_A, approval_body(HEAD_A)),
            "body_changed_on_duplicate_row": (HEAD_A, approval_body(HEAD_A)),
            "superseded_after_publication": (HEAD_A, original_body),
        }
        for scenario, (rest_head, body) in prior_reviews.items():
            with self.subTest(scenario=scenario):
                interleaved = scenario in (
                    "superseded_during_reuse",
                    "retargeted_during_reuse",
                    "body_changed_on_duplicate_row",
                )
                gh = (
                    InterleavedNativeVerdict(scenario) if interleaved else _FakeGitHub()
                )
                gh.reviews.append(
                    {
                        "id": 480,
                        "state": "APPROVED",
                        # GitHub can replace the REST commit while retaining
                        # the prior head in the original App-authored body.
                        "commit_id": rest_head,
                        "body": body,
                        "submitted_at": "2026-12-26T21:13:40Z",
                        **(
                            {"user": _human_user()}
                            if scenario == "human_approval"
                            else _app_meta()
                        ),
                    }
                )
                if not interleaved:
                    gh.reviews.append(
                        {
                            "id": 481,
                            "state": "CHANGES_REQUESTED",
                            "commit_id": HEAD_A,
                            "body": "Current native review requested changes.",
                            "submitted_at": "2026-12-26T23:22:28Z",
                            **_app_meta(),
                        }
                    )
                client, _, app = gh.client()
                envelope = _review_envelope(
                    findings=[
                        {
                            "path": "src/a.py",
                            "line": 5,
                            "body": "A genuine required fix",
                            "blocking": True,
                            "effective_blocking": True,
                        }
                    ]
                    if scenario == "blocking"
                    else None
                )

                def deliver() -> V6PostDeliveryOutcome:
                    return run_v6_post_delivery(
                        approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
                        dual_client=client,
                        owner=OWNER,
                        repo=REPO,
                        repository_id=REPO_ID,
                        pull_request=PR_NUMBER,
                        head_sha=HEAD_A,
                        event=GitHubEventKind.PULL_REQUEST,
                        visibility=RepositoryVisibility.PUBLIC,
                        granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                        capabilities=("review_publish", "check_publish"),
                        outcome_status="completed",
                        recovery_outcome=RecoveryCompleted(
                            operation_id="op-current-review",
                            pr_head_sha=HEAD_A,
                            receipt=_receipt("op-current-review"),
                            github_effect_id=7001,
                            reconciled_from_existing_effect=False,
                            used_pr_resident_result=False,
                            published_payloads=(envelope,),
                        ),
                        configuration=_config_with_reviews("auto-approve"),
                        expected_app_id=APP_ID,
                        expected_bot_login=BOT_LOGIN,
                        expected_bot_user_id=BOT_USER_ID,
                    )

                first = deliver()
                should_publish = scenario in (
                    "retargeted",
                    "retargeted_legacy",
                    "human_approval",
                    "superseded_after_publication",
                )
                if not should_publish:
                    self.assertIsNone(first.approval_review_id, first.diagnostics)
                    self.assertEqual(
                        len(gh.reviews),
                        1 if scenario == "retargeted_during_reuse" else 2,
                    )
                    if interleaved or scenario == "already_superseded":
                        self.assertIn(
                            "v6_native_verdict_unconfirmed", first.diagnostics
                        )
                    elif scenario != "blocking":
                        self.assertIn("approval_receipt_ambiguous", first.diagnostics)
                else:
                    self.assertEqual(len(gh.reviews), 3, first.diagnostics)
                    new_review = gh.reviews[-1]
                    self.assertEqual(first.approval_review_id, new_review["id"])
                    self.assertEqual(new_review["state"], "APPROVED")
                    self.assertEqual(new_review["commit_id"], HEAD_A)
                    self.assertEqual(new_review["body"], approval_body(HEAD_A))
                    self.assertEqual(gh.reviews[0]["body"], body)
                    self.assertEqual(gh.reviews[1]["state"], "CHANGES_REQUESTED")
                    if scenario == "superseded_after_publication":
                        gh.reviews.append(
                            {
                                "id": 999,
                                "state": "CHANGES_REQUESTED",
                                "commit_id": HEAD_A,
                                "body": "Newer App verdict.",
                                **_app_meta(),
                            }
                        )
                    replay = deliver()
                    if scenario == "superseded_after_publication":
                        self.assertIsNone(replay.approval_review_id, replay.diagnostics)
                        self.assertIn(
                            "v6_native_verdict_unconfirmed", replay.diagnostics
                        )
                    else:
                        self.assertEqual(replay.approval_review_id, new_review["id"])
                        self.assertIn("approval_already_submitted", replay.diagnostics)
                approval_posts = [
                    call
                    for call in app.calls
                    if call["method"] == "POST"
                    and (call.get("body") or {}).get("event") == "APPROVE"
                ]
                self.assertEqual(len(approval_posts), int(should_publish))

    def test_reconciled_approval_receipt_does_not_report_a_newer_block_as_approved(
        self,
    ) -> None:
        from review_sensei_github.v6_coordinator_client import build_v6_slot_key
        from review_sensei_github.v6_recovery_ledger import OwnerMarkerRecord

        approval_id = 480
        review_path = f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews"
        operation = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A}:approval"
        body = f"✅ **ReviewSensei approved** commit `{HEAD_A[:12]}`."
        payload = {"commit_id": HEAD_A, "event": "APPROVE", "body": body}
        digest = canonical_sha256(payload)
        payload["body"] += f"\n\n{_effect_tag(operation, digest)}"
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=1,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        prior_intent = WriteIntentRecord(
            record_id=f"intent:{operation}:1",
            operation_id=operation,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_approval_publish",
            payload_sha256=digest,
            target_digest=canonical_sha256(payload),
            target_location=review_path,
            generation=1,
        )
        owner_marker = OwnerMarkerRecord(
            record_id=f"owner:{operation}:1:1",
            slot_key=slot_key,
            generation=1,
            lease_epoch=1,
            reservation_id="res-1",
            operation_id=operation,
            run_id="5001",
            run_attempt=1,
            pr_head_sha=HEAD_A,
            workflow_sha="c" * 40,
            acquired_at="2026-01-01T00:00:00Z",
            expires_at="2026-01-01T01:00:00Z",
            coordinator_attestation_mac="d" * 64,
        )

        class ConcurrentNativeVerdict(_FakeGitHub):
            def handle_app(
                self, call: dict[str, Any]
            ) -> tuple[int, Mapping[str, str], Any]:
                if (
                    call["method"] == "GET"
                    and call["path"] == f"{review_path}/{approval_id}"
                ):
                    return 200, {}, dict(self.reviews[0])
                response = super().handle_app(call)
                text = (call.get("body") or {}).get("body") or ""
                if (
                    isinstance(text, str)
                    and response[0] == 201
                    and any(
                        isinstance(record, CompletionReceiptRecord)
                        and record.github_effect_id == approval_id
                        for record in extract_v6_record_markers(text, strict=False)
                    )
                ):
                    self.reviews.append(
                        {
                            "id": 499,
                            "state": "CHANGES_REQUESTED",
                            "commit_id": HEAD_A,
                            "body": "Newer App verdict during receipt recovery.",
                            **_app_meta(),
                        }
                    )
                return response

        gh = ConcurrentNativeVerdict()
        gh.reviews.append(
            {
                "id": approval_id,
                "state": "APPROVED",
                "commit_id": HEAD_A,
                "body": payload["body"],
                **_app_meta(),
            }
        )
        for record in (prior_intent, owner_marker):
            gh.comments.append(
                {
                    "id": len(gh.comments) + 1,
                    "body": format_v6_record_marker(record),
                    **_app_meta(),
                }
            )
        client, _, app = gh.client()
        writer = V6ApprovalWriter(2, 2, lambda *_: None, slot_key=slot_key)
        recovered = run_v6_post_delivery(
            approval_writer=writer,
            dual_client=client,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-current-review",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-current-review"),
                github_effect_id=7001,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(_review_envelope(),),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        (receipt,) = [
            record
            for row in gh.comments
            for record in extract_v6_record_markers(row["body"])
            if isinstance(record, CompletionReceiptRecord)
            and record.github_effect_id == approval_id
        ]
        self.assertEqual(receipt.writer_epoch, prior_intent.writer_epoch)
        self.assertFalse(writer.unresolved_intent)
        self.assertEqual(recovered.check_conclusion, "success")
        self.assertIsNone(recovered.approval_review_id, recovered.diagnostics)
        self.assertIn("v6_native_verdict_unconfirmed", recovered.diagnostics)
        self.assertEqual(
            [r["state"] for r in gh.reviews], ["APPROVED", "CHANGES_REQUESTED"]
        )
        self.assertFalse(
            any(
                call["method"] == "POST" and call["path"] == review_path
                for call in app.calls
            )
        )

    def test_auto_approve_eligible_vs_withheld_and_idempotency(self) -> None:
        clean_completed = RecoveryCompleted(
            operation_id="op-approve",
            pr_head_sha=HEAD_A,
            receipt=_receipt("op-approve"),
            github_effect_id=7010,
            reconciled_from_existing_effect=False,
            used_pr_resident_result=False,
            published_payloads=(_review_envelope(review_status="complete"),),
        )

        # 1. Eligible -> submits APPROVE once; rerun is idempotent.
        gh = _FakeGitHub()
        client, _, _ = gh.client()

        def verify_clean():
            return run_v6_post_delivery(
                approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
                dual_client=client,
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                capabilities=("review_publish", "check_publish"),
                outcome_status="completed",
                recovery_outcome=clean_completed,
                configuration=_config_with_reviews("auto-approve"),
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
            )

        out1 = verify_clean()
        self.assertIsNotNone(out1.approval_review_id)
        self.assertEqual(len(gh.reviews), 1)
        self.assertEqual(gh.reviews[0]["state"], "APPROVED")
        self.assertEqual(
            gh.reviews[0]["body"].split("\n\n")[0],
            f"✅ **ReviewSensei approved** commit `{HEAD_A[:12]}`.",
        )

        out2 = verify_clean()
        self.assertEqual(out2.approval_review_id, out1.approval_review_id)
        self.assertEqual(len(gh.reviews), 1)
        self.assertIn("approval_already_submitted", out2.diagnostics)

        # Reconstruct a pre-upgrade approval at the same head, including both
        # original digests. It must verify without submitting a second review.
        legacy_text = f"ReviewSensei approved `{HEAD_A[:12]}`: review complete with no blocking findings or unresolved blocking threads."
        payload = {"commit_id": HEAD_A, "event": "APPROVE", "body": legacy_text}
        digest = canonical_sha256(payload)
        operation = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A}:approval"
        payload["body"] += "\n\n" + _effect_tag(operation, digest)
        gh.reviews[0]["body"] = payload["body"]
        for saved in gh.comments:
            (record,) = extract_v6_record_markers(saved["body"])
            if record.operation_id != operation:
                continue
            record = replace(record, payload_sha256=digest)
            if isinstance(record, WriteIntentRecord):
                record = replace(record, target_digest=canonical_sha256(payload))
            saved["body"] = format_v6_record_marker(record)
        self.assertEqual(verify_clean().approval_review_id, out1.approval_review_id)
        self.assertEqual(len(gh.reviews), 1)
        self.assertEqual(gh.reviews[0]["body"], payload["body"])
        gh.reviews[0]["body"] = "Edited\n" + payload["body"]
        self.assertIn("approval_receipt_ambiguous", verify_clean().diagnostics)
        self.assertEqual(len(gh.reviews), 1)
        self.assertEqual(gh.reviews[0]["body"], "Edited\n" + payload["body"])

        # 2. Withheld on blocking finding, needs_human, partial coverage, open blocking thread, failed thread scan, and App-authored PR.
        withheld_cases: list[tuple[str, Any, dict[str, Any]]] = [
            (
                "partial_coverage",
                _review_envelope(review_status="partial"),
                {},
            ),
            (
                "blocking_finding",
                _review_envelope(
                    review_status="complete",
                    findings=[
                        {
                            "path": "src/a.py",
                            "line": 5,
                            "body": "Fix",
                            "blocking": True,
                            "effective_blocking": True,
                        }
                    ],
                ),
                {},
            ),
            (
                "needs_human_finding",
                _review_envelope(
                    review_status="complete",
                    findings=[
                        {
                            "path": "src/a.py",
                            "line": 5,
                            "body": "Check",
                            "blocking": False,
                            "effective_blocking": False,
                            "needs_human": True,
                        }
                    ],
                ),
                {},
            ),
            (
                "open_blocking_thread",
                _review_envelope(review_status="complete"),
                {
                    "threads": [
                        {
                            "id": "THREAD-OPEN-1",
                            "isResolved": False,
                            "comments": {
                                "nodes": [
                                    {
                                        "databaseId": 100,
                                        "body": "Fix\n\n"
                                        + finding_marker(
                                            repository_id=REPO_ID,
                                            pull_request=PR_NUMBER,
                                            head_sha=HEAD_A,
                                            base_sha=BASE_A,
                                            result=_dummy_result(),
                                            blocking=True,
                                            fingerprint="a" * 64,
                                        ),
                                        "author": {
                                            "login": "reviewsensei",
                                            "__typename": "Bot",
                                        },
                                    }
                                ]
                            },
                        }
                    ]
                },
            ),
            (
                "incomplete_thread_scan",
                _review_envelope(review_status="complete"),
                {"fail_threads_graphql": True},
            ),
            (
                "app_authored_pr",
                _review_envelope(review_status="complete"),
                {"pr_user": _app_meta()["user"]},
            ),
        ]
        for label, env, gh_overrides in withheld_cases:
            with self.subTest(label=label):
                gh_w = _FakeGitHub()
                for k, v in gh_overrides.items():
                    setattr(gh_w, k, v)
                c_w, _, _ = gh_w.client()
                out_w = run_v6_post_delivery(
                    approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
                    dual_client=c_w,
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    event=GitHubEventKind.PULL_REQUEST,
                    visibility=RepositoryVisibility.PUBLIC,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    capabilities=("review_publish", "check_publish"),
                    outcome_status="completed",
                    recovery_outcome=RecoveryCompleted(
                        operation_id=f"op-{label}",
                        pr_head_sha=HEAD_A,
                        receipt=_receipt(f"op-{label}"),
                        github_effect_id=7011,
                        reconciled_from_existing_effect=False,
                        used_pr_resident_result=False,
                        published_payloads=(env,),
                    ),
                    configuration=_config_with_reviews("auto-approve"),
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                )
                self.assertIsNone(out_w.approval_review_id)
                self.assertEqual(gh_w.reviews, [])

    def test_inline_reply_and_fingerprint_thread_resolution(self) -> None:
        # 1. Inline reply with resolve=True resolves App-authored thread, ignores human or needs_human threads.
        gh = _FakeGitHub()
        blocker = ReviewComment(
            path="src/a.py", line=1, body="Fixture requirement", blocking=True
        )
        gh.add_receipted_thread(blocker, thread_id="THREAD-APP-OK", root_id=17)
        gh.threads += [
            {
                "id": "THREAD-HUMAN",
                "isResolved": False,
                "comments": {
                    "nodes": [
                        {
                            "databaseId": 18,
                            "body": "Human question",
                            "author": {"login": "contributor", "__typename": "User"},
                        }
                    ]
                },
            },
            {
                "id": "THREAD-NEEDS-HUMAN",
                "isResolved": False,
                "comments": {
                    "nodes": [
                        {
                            "databaseId": 19,
                            "body": "Human gate\n\n"
                            + finding_marker(
                                repository_id=REPO_ID,
                                pull_request=PR_NUMBER,
                                head_sha=HEAD_A,
                                base_sha=BASE_A,
                                result=_dummy_result(),
                                blocking=False,
                                fingerprint="2" * 64,
                                needs_human=True,
                            ),
                            "author": {"login": "reviewsensei", "__typename": "Bot"},
                        }
                    ]
                },
            },
        ]
        client, _, _ = gh.client()
        out_ok = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=client,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST_REVIEW_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("inline_reply", "thread_resolve"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-inline-1",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-inline-1"),
                github_effect_id=800,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(
                    {
                        "schema": "reviewsensei:v6:mention-reply:v1",
                        "kind": "inline_reply",
                        "source": "e" * 64,
                        "source_id": 27,
                        "root_id": 17,
                        "body": "Fixed.",
                        "resolve": True,
                        "provider_calls": 1,
                    },
                ),
            ),
            effect_kind="inline_reply",
            effect_endpoint_id="inline_reply",
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_ok.resolved_thread_ids, ("THREAD-APP-OK",))
        self.assertTrue(gh.threads[0]["isResolved"])

        # Human thread and needs_human thread must NOT be resolved.
        for bad_root_id in (18, 19):
            out_blocked = run_v6_post_delivery(
                approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
                dual_client=client,
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                event=GitHubEventKind.PULL_REQUEST_REVIEW_COMMENT,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                capabilities=("inline_reply", "thread_resolve"),
                outcome_status="completed",
                recovery_outcome=RecoveryCompleted(
                    operation_id=f"op-inline-{bad_root_id}",
                    pr_head_sha=HEAD_A,
                    receipt=_receipt(f"op-inline-{bad_root_id}"),
                    github_effect_id=801,
                    reconciled_from_existing_effect=False,
                    used_pr_resident_result=False,
                    published_payloads=(
                        {
                            "schema": "reviewsensei:v6:mention-reply:v1",
                            "kind": "inline_reply",
                            "source": "e" * 64,
                            "source_id": 28,
                            "root_id": bad_root_id,
                            "body": "Trying.",
                            "resolve": True,
                            "provider_calls": 1,
                        },
                    ),
                ),
                effect_kind="inline_reply",
                effect_endpoint_id="inline_reply",
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
            )
            self.assertEqual(out_blocked.resolved_thread_ids, ())
        self.assertFalse(gh.threads[1]["isResolved"])
        self.assertFalse(gh.threads[2]["isResolved"])

        # 2. PR review resolved_finding_fingerprints resolves matching App thread BEFORE auto-approval live scan!
        gh_fp = _FakeGitHub()
        fp_target = finding_lifecycle_for_comment(blocker).fingerprint
        prior_head = "e" * 40
        gh_fp.head_sha = prior_head
        gh_fp.add_receipted_thread(blocker, thread_id="THREAD-FP-1", root_id=50)
        gh_fp.head_sha = HEAD_A
        c_fp, _, _ = gh_fp.client()
        thread_fence = mock.Mock()

        def publish_reconciliation(
            review,
            *,
            result_head=HEAD_A,
            supplied_payloads=None,
            receipt_digest=None,
            has_thread_fence=True,
        ):
            return run_v6_post_delivery(
                approval_writer=V6ApprovalWriter(
                    1,
                    1,
                    lambda *_: None,
                    thread_before_write=thread_fence if has_thread_fence else None,
                ),
                dual_client=c_fp,
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                capabilities=("review_publish", "check_publish", "thread_resolve"),
                outcome_status="completed",
                review_published_payloads=supplied_payloads,
                recovery_outcome=RecoveryCompleted(
                    operation_id="op-fp",
                    pr_head_sha=result_head,
                    receipt=replace(
                        _receipt("op-fp"),
                        github_effect_id=7020,
                        payload_sha256=receipt_digest or canonical_sha256((review,)),
                    ),
                    github_effect_id=7020,
                    reconciled_from_existing_effect=False,
                    used_pr_resident_result=False,
                    published_payloads=(review,),
                ),
                configuration=_config_with_reviews("auto-approve"),
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
            )

        qualified = _review_envelope(
            review_status="complete", resolved_fingerprints=[f" {fp_target.upper()} "]
        )
        bare = publish_reconciliation(qualified)
        self.assertEqual(bare.resolved_thread_ids, ())
        self.assertIsNone(bare.approval_review_id)
        qualified["resolved_finding_fingerprints"] = [fp_target]
        qualified["prior_finding_dispositions"] = [
            {
                "fingerprint": fp_target,
                "instance": finding_instance_fingerprint(blocker),
                "head_sha": HEAD_A,
                "prior_head_sha": prior_head,
                "thread_id": "THREAD-FP-1",
                "status": "fixed",
                "reason": "The current check rejects the missing input.",
                "evidence_path": "src/a.py",
                "evidence_excerpt": "+validate_input(value)",
            }
        ]
        old = dict(qualified)
        old.pop("finding_classification")
        held = publish_reconciliation(old)
        self.assertIn("v6_batch_findings_unverified", held.diagnostics)
        self.assertEqual(held.resolved_thread_ids, ())
        self.assertFalse(gh_fp.threads[0]["isResolved"])
        self.assertIsNone(held.approval_review_id)

        for supplied in (None, (qualified,)):
            with self.subTest(separate_payloads=supplied is not None):
                stale = publish_reconciliation(
                    qualified, result_head="c" * 40, supplied_payloads=supplied
                )
                self.assertEqual(stale.resolved_thread_ids, ())
                self.assertFalse(gh_fp.threads[0]["isResolved"])
                # The stale result must also withhold a verdict on an otherwise clear PR.
                with mock.patch.object(gh_fp, "threads", []):
                    stale = publish_reconciliation(
                        qualified, result_head="c" * 40, supplied_payloads=supplied
                    )
                self.assertIn("approval_pr_head_mismatch", stale.diagnostics)
                self.assertEqual(stale.check_conclusion, "action_required")
                self.assertIsNone(stale.approval_review_id)
                self.assertEqual([r["state"] for r in gh_fp.reviews], ["COMMENTED"])

        for altered in ("short evidence", "stale receipt"):
            bad = dict(qualified)
            if altered == "short evidence":
                bad["prior_finding_dispositions"] = [
                    {
                        **qualified["prior_finding_dispositions"][0],
                        "evidence_excerpt": "x",
                    }
                ]
            out = publish_reconciliation(
                bad, receipt_digest="3" * 64 if altered == "stale receipt" else None
            )
            self.assertEqual(out.resolved_thread_ids, ())
            self.assertFalse(gh_fp.threads[0]["isResolved"])
            self.assertIsNone(out.approval_review_id)

        unfenced = publish_reconciliation(qualified, has_thread_fence=False)
        self.assertIn("thread_resolution_write_fence_unverified", unfenced.diagnostics)
        self.assertEqual(unfenced.resolved_thread_ids, ())
        self.assertFalse(gh_fp.threads[0]["isResolved"])
        self.assertIsNone(unfenced.approval_review_id)
        thread_fence.assert_not_called()

        out_fp = publish_reconciliation(qualified)
        thread_fence.assert_called_once_with()
        self.assertEqual(out_fp.resolved_thread_ids, ("THREAD-FP-1",))
        self.assertTrue(gh_fp.threads[0]["isResolved"])
        self.assertEqual(out_fp.check_conclusion, "success")
        self.assertIsNotNone(out_fp.approval_review_id)
        self.assertEqual([r["state"] for r in gh_fp.reviews], ["COMMENTED", "APPROVED"])

    def test_independent_resolution_cannot_qualify_an_unclassified_review(self) -> None:
        gh = _FakeGitHub()
        finding = ReviewComment(path="a.py", line=1, body="Fixture note", blocking=True)
        gh.add_receipted_thread(finding, thread_id="DISPOSED", root_id=19)
        fingerprint = finding_lifecycle_for_comment(finding).fingerprint
        disposition = V6MaintainerDisposition(
            fingerprint=fingerprint,
            action="accept-risk",
            reason="Fixture decision",
            actor="maintainer",
            head_sha=HEAD_A,
            recorded_at="2026-01-01T00:00:00Z",
        )
        delivered = _review_envelope(resolved_fingerprints=["f" * 64])
        del delivered["finding_classification"]
        client, _, _ = gh.client()

        def reconcile(review, supplemental):
            return run_v6_post_delivery(
                dual_client=client,
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                capabilities=("thread_resolve", "check_publish", "review_publish"),
                outcome_status="completed",
                configuration=_config_with_reviews("auto-approve"),
                recovery_outcome=RecoveryCompleted(
                    operation_id="review",
                    pr_head_sha=HEAD_A,
                    receipt=_receipt("review"),
                    github_effect_id=7001,
                    reconciled_from_existing_effect=False,
                    used_pr_resident_result=True,
                    published_payloads=(review,),
                ),
                review_published_payloads=(supplemental,),
                extra_resolved_fingerprints=(fingerprint,),
                maintainer_state=V6MaintainerState(
                    head_sha=HEAD_A, dispositions=(disposition,)
                ),
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            )

        clean = _review_envelope()
        with mock.patch.object(gh, "fail_threads_graphql", True):
            unavailable = reconcile(delivered, clean)
        self.assertIn("thread_resolution_lookup_failed", unavailable.diagnostics)
        self.assertIn(
            "thread_resolution_classification_unverified", unavailable.diagnostics
        )
        self.assertEqual(unavailable.resolved_thread_ids, ())
        self.assertIsNone(unavailable.approval_review_id)

        out = reconcile(delivered, clean)
        self.assertEqual(out.resolved_thread_ids, ("DISPOSED",))
        self.assertIn("thread_resolution_classification_unverified", out.diagnostics)
        self.assertIn("v6_batch_findings_unverified", out.diagnostics)
        self.assertEqual(out.check_conclusion, "action_required")
        self.assertIsNone(out.approval_review_id)
        self.assertEqual([r["state"] for r in gh.reviews], ["COMMENTED"])

        blocking = _review_envelope(
            findings=[
                {
                    "path": "b.py",
                    "line": 2,
                    "body": "Fixture requirement",
                    "blocking": True,
                }
            ]
        )
        conflict = reconcile(blocking, clean)
        self.assertIn("approval_review_result_unverified", conflict.diagnostics)
        self.assertEqual(conflict.check_conclusion, "action_required")
        self.assertIsNone(conflict.approval_review_id)
        agreeing = reconcile(clean, dict(clean))
        self.assertEqual(agreeing.check_conclusion, "success")
        self.assertEqual(agreeing.approval_review_id, gh.reviews[-1]["id"])

    def test_normalized_resolution_targets_require_matching_clearance(self) -> None:
        human = ReviewComment(
            path="src/a.py",
            line=2,
            body="Review the fixture note.",
            blocking=False,
            needs_human=True,
        )
        fp = finding_lifecycle_for_comment(human).fingerprint
        target = f"  {fp.upper()}  "
        disposition = V6MaintainerDisposition(
            fingerprint=fp,
            action="accept-risk",
            reason="Fixture decision",
            actor="maintainer",
            head_sha=HEAD_A,
            recorded_at="2026-01-01T00:00:00Z",
        )
        for source in ("command", "reply"):
            for cleared in (False, True):
                with self.subTest(source=source, cleared=cleared):
                    gh = _FakeGitHub()
                    gh.add_receipted_thread(human, thread_id="HUMAN", root_id=17)
                    client, _, _ = gh.client()
                    state = V6MaintainerState(
                        head_sha=HEAD_A,
                        dispositions=(disposition,)
                        if cleared and source == "command"
                        else (),
                        reassessed_human_fingerprints=(fp,)
                        if cleared and source == "reply"
                        else (),
                    )
                    outcome = run_v6_post_delivery(
                        dual_client=client,
                        owner=OWNER,
                        repo=REPO,
                        repository_id=REPO_ID,
                        pull_request=PR_NUMBER,
                        head_sha=HEAD_A,
                        event=GitHubEventKind.ISSUE_COMMENT,
                        visibility=RepositoryVisibility.PUBLIC,
                        granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                        capabilities=("thread_resolve",),
                        outcome_status="completed",
                        recovery_outcome=RecoveryCompleted(
                            operation_id="op-reply",
                            pr_head_sha=HEAD_A,
                            receipt=_receipt("op-reply"),
                            github_effect_id=800,
                            reconciled_from_existing_effect=False,
                            used_pr_resident_result=False,
                            published_payloads=(
                                {
                                    "schema": "reviewsensei:v6:mention-reply:v1",
                                    "kind": "issue_reply",
                                    "resolved_finding_fingerprints": [target],
                                },
                            ),
                        )
                        if source == "reply"
                        else None,
                        effect_kind="issue_reply",
                        effect_endpoint_id="issue_reply",
                        expected_app_id=APP_ID,
                        expected_bot_login=BOT_LOGIN,
                        expected_bot_user_id=BOT_USER_ID,
                        maintainer_state=state,
                        extra_resolved_fingerprints=(target,)
                        if source == "command"
                        else (),
                    )
                    self.assertEqual(
                        outcome.resolved_thread_ids, ("HUMAN",) if cleared else ()
                    )
                    self.assertEqual(gh.threads[0]["isResolved"], cleared)

    def test_analyze_mention_includes_resolve_without_static_open_note(self) -> None:
        prepared = SimpleNamespace(
            context=SimpleNamespace(prompt="explain", path="a.py")
        )
        op = WorkflowOperation(
            head_sha=HEAD_A,
            operation="inline_reply",
            verify=lambda: None,
            source_id=18,
            root_id=17,
            source_digest="a" * 64,
            conversation=lambda: prepared,  # type: ignore[return-value]
        )
        provider = SimpleNamespace(
            name="fixture",
            model="fixture",
            complete=mock.Mock(
                return_value=ProviderResponse(
                    text='{"body":"Looks fixed now.","resolve":true}',
                    provider="fixture",
                )
            ),
        )
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch(
                "review_sensei_github.v6_workflow_event.default_registry"
            ) as reg_mock,
            mock.patch(
                "review_sensei_github.v6_workflow_event.ConversationService"
            ) as conv_mock,
        ):
            reg_mock.return_value.create.return_value = provider
            conv_mock.return_value.reply.return_value = ConversationReply(
                body="Looks fixed now.", resolve=True
            )
            with tempfile.TemporaryDirectory() as tmpdir:
                cfg = replace(
                    _config_with_reviews("auto-approve"),
                    inference=InferenceSection(backend="local-ollama", model="fixture"),
                )
                payloads, digests = analyze_mention(
                    op,
                    cfg,
                    expected_plan_sha="",
                )
                self.assertEqual(Path(tmpdir).exists(), True)
        self.assertEqual(digests, ("a" * 64,))
        self.assertEqual(len(payloads), 1)
        self.assertIs(payloads[0]["resolve"], True)
        self.assertNotIn(
            "This thread remains open for a maintainer to resolve.",
            payloads[0]["body"],
        )

    def test_maintainer_dispositions_unlock_check_and_approve_exact_head_only(
        self,
    ) -> None:
        fp_1 = finding_lifecycle_for_comment(
            ReviewComment(
                path="src/a.py",
                line=10,
                body="Null deref",
                blocking=True,
                effective_blocking=True,
                side="RIGHT",
            )
        ).fingerprint
        fp_2 = finding_lifecycle_for_comment(
            ReviewComment(
                path="src/b.py",
                line=20,
                body="Second bug",
                blocking=True,
                effective_blocking=True,
                side="RIGHT",
            )
        ).fingerprint

        one_finding_env = _review_envelope(
            review_status="complete",
            findings=[
                {
                    "path": "src/a.py",
                    "line": 10,
                    "body": "Null deref",
                    "blocking": True,
                    "effective_blocking": True,
                }
            ],
        )
        two_finding_env = _review_envelope(
            review_status="complete",
            findings=[
                {
                    "path": "src/a.py",
                    "line": 10,
                    "body": "Null deref",
                    "blocking": True,
                    "effective_blocking": True,
                },
                {
                    "path": "src/b.py",
                    "line": 20,
                    "body": "Second bug",
                    "blocking": True,
                    "effective_blocking": True,
                },
            ],
        )

        # 1. Exact-head disposition clears both finding gate AND open App blocking thread.
        state_a = V6MaintainerState(
            head_sha=HEAD_A,
            dispositions=(
                V6MaintainerDisposition(
                    fingerprint=fp_1,
                    action="accept-risk",
                    reason="acceptable risk",
                    actor="alice",
                    head_sha=HEAD_A,
                    recorded_at="2026-11-29T00:00:00Z",
                ),
            ),
        )
        gh_ok = _FakeGitHub()
        gh_ok.threads = [
            {
                "id": "THREAD-DISP-1",
                "isResolved": False,
                "path": "src/a.py",
                "diffSide": "RIGHT",
                "originalLine": 10,
                "comments": {
                    "nodes": [
                        {
                            "databaseId": 101,
                            "body": "Null deref\n\n"
                            + finding_marker(
                                repository_id=REPO_ID,
                                pull_request=PR_NUMBER,
                                head_sha=HEAD_A,
                                base_sha=BASE_A,
                                result=_dummy_result(),
                                blocking=True,
                                fingerprint=fp_1,
                            ),
                            "author": {"login": "reviewsensei", "__typename": "Bot"},
                        }
                    ]
                },
            }
        ]
        c_ok, _, _ = gh_ok.client()
        out_ok = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_ok,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-disp-ok",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-disp-ok"),
                github_effect_id=7100,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(one_finding_env,),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            maintainer_state=state_a,
        )
        self.assertEqual(out_ok.check_conclusion, "success")
        self.assertIsNotNone(out_ok.approval_review_id)
        self.assertEqual(gh_ok.reviews[0]["state"], "APPROVED")

        # 2. Stale-head disposition (state_a for HEAD_A) MUST NOT unlock a newer head (HEAD_B).
        head_b = "c" * 40
        gh_stale = _FakeGitHub()
        gh_stale.head_sha = head_b
        c_stale, _, _ = gh_stale.client()
        out_stale = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_stale,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=head_b,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-disp-stale",
                pr_head_sha=head_b,
                receipt=_receipt("op-disp-stale"),
                github_effect_id=7101,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(one_finding_env,),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            maintainer_state=state_a,
        )
        self.assertEqual(out_stale.check_conclusion, "failure")
        self.assertIsNone(out_stale.approval_review_id)
        self.assertEqual(gh_stale.reviews, [])

        # 3. Partial disposition (only fp_1 disposed, fp_2 still open) stays fail-closed.
        gh_partial = _FakeGitHub()
        c_partial, _, _ = gh_partial.client()
        out_partial = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_partial,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-disp-partial",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-disp-partial"),
                github_effect_id=7102,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(two_finding_env,),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            maintainer_state=state_a,
        )
        self.assertEqual(out_partial.check_conclusion, "failure")
        self.assertIsNone(out_partial.approval_review_id)
        self.assertEqual(fp_2 in state_a.disposed_fingerprints_for_head(HEAD_A), False)

    def test_reassessed_human_fingerprints_unlock_only_cleared_human_findings(
        self,
    ) -> None:
        human = ReviewComment(
            path="src/a.py",
            line=5,
            body="Human check 1",
            blocking=False,
            effective_blocking=False,
            needs_human=True,
        )
        fp_h1 = finding_lifecycle_for_comment(human).fingerprint
        fp_h2 = finding_lifecycle_for_comment(
            ReviewComment(
                path="src/b.py",
                line=8,
                body="Human check 2",
                blocking=False,
                effective_blocking=False,
                needs_human=True,
                side="RIGHT",
            )
        ).fingerprint

        single_human_env = _review_envelope(
            review_status="complete",
            findings=[
                {
                    "path": "src/a.py",
                    "line": 5,
                    "body": "Human check 1",
                    "blocking": False,
                    "effective_blocking": False,
                    "needs_human": True,
                }
            ],
        )
        two_human_env = _review_envelope(
            review_status="complete",
            findings=[
                {
                    "path": "src/a.py",
                    "line": 5,
                    "body": "Human check 1",
                    "blocking": False,
                    "effective_blocking": False,
                    "needs_human": True,
                },
                {
                    "path": "src/b.py",
                    "line": 8,
                    "body": "Human check 2",
                    "blocking": False,
                    "effective_blocking": False,
                    "needs_human": True,
                },
            ],
        )

        # 1. Passing reassessed_human_fingerprints clears needs_human finding & non-blocking human thread.
        gh_ok = _FakeGitHub()
        gh_ok.add_receipted_thread(human, thread_id="THREAD-HUMAN-1", root_id=201)
        c_ok, _, _ = gh_ok.client()
        out_ok = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_ok,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-reassess-ok",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-reassess-ok"),
                github_effect_id=7200,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(single_human_env,),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            reassessed_human_fingerprints=(fp_h1,),
        )
        self.assertEqual(out_ok.check_conclusion, "success")
        self.assertIsNotNone(out_ok.approval_review_id)

        # 2. Loaded from MaintainerStateRecord on HEAD_A unlocks HEAD_A, NOT HEAD_B.
        ms = MaintainerStateRecord(
            record_id="ms-reassess",
            operation_id="op-reassess",
            pr_head_sha=HEAD_A,
            paused=False,
            reassessed_human_fingerprints=(fp_h1,),
            actor="reviewsensei[bot]",
            updated_at="2026-11-29T00:05:00Z",
        )
        state_a = load_v6_maintainer_state(
            [
                {
                    "id": 1,
                    "body": format_maintainer_state_comment(ms),
                    **_app_meta(),
                }
            ],
            head_sha=HEAD_A,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        gh_ms = _FakeGitHub()
        c_ms, _, _ = gh_ms.client()
        out_ms = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_ms,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-reassess-ms",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-reassess-ms"),
                github_effect_id=7201,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(single_human_env,),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            maintainer_state=state_a,
        )
        self.assertEqual(out_ms.check_conclusion, "success")
        self.assertIsNotNone(out_ms.approval_review_id)

        # 3. Uncleared second needs_human finding still withholds Check Run and APPROVE.
        gh_rem = _FakeGitHub()
        c_rem, _, _ = gh_rem.client()
        out_rem = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_rem,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-reassess-rem",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-reassess-rem"),
                github_effect_id=7202,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(two_human_env,),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            reassessed_human_fingerprints=(fp_h1,),
        )
        self.assertEqual(out_rem.check_conclusion, "action_required")
        self.assertIsNone(out_rem.approval_review_id)
        self.assertIn("human_adjudication_open", out_rem.diagnostics)
        self.assertNotEqual(fp_h2, fp_h1)

    def test_accepted_partial_receipt_requires_classification_at_final_verdict(
        self,
    ) -> None:
        inventory = "1" * 64
        state = V6MaintainerState(
            head_sha=HEAD_A, accepted_coverage=(f"{HEAD_A}:{inventory}",)
        )
        note = {
            "path": "src/a.py",
            "line": 2,
            "body": "Fixture note",
            "severity": "low",
            "blocking": False,
        }
        partial = _review_envelope(review_status="partial", findings=[note])
        row = partial["findings"][0]
        admitted = ReviewVerdict(
            policy_digest="a" * 64,
            selected_comments_sha256=comment_selection_digest((ReviewComment(**row),)),
            selected_admission="A",
        ).to_dict()
        cases = (
            ("classified", partial, "success", None),
            (
                "qualified admission",
                {
                    **partial,
                    "review_verdict": admitted,
                    "findings": [{**row, "effective_blocking": False}],
                },
                "success",
                None,
            ),
            (
                "conflicting admission",
                {
                    **partial,
                    "review_verdict": admitted,
                    "findings": [{**row, "effective_blocking": True}],
                },
                "action_required",
                "v6_batch_findings_unverified",
            ),
            (
                "blocker",
                {**partial, "findings": [{**row, "blocking": True}]},
                "failure",
                "required_fixes_open",
            ),
            (
                "legacy empty selection",
                {
                    k: v
                    for k, v in _review_envelope(review_status="partial").items()
                    if k != "finding_classification"
                },
                "action_required",
                "v6_batch_findings_unverified",
            ),
            (
                "missing proposal",
                {
                    **partial,
                    "findings": [{k: v for k, v in row.items() if k != "blocking"}],
                },
                "action_required",
                "v6_batch_findings_unverified",
            ),
        )
        for label, envelope, conclusion, diagnostic in cases:
            with self.subTest(label=label):
                gh = _FakeGitHub()
                client, _, _ = gh.client()
                out = run_v6_post_delivery(
                    approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
                    dual_client=client,
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    event=GitHubEventKind.PULL_REQUEST,
                    visibility=RepositoryVisibility.PUBLIC,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    capabilities=("review_publish", "check_publish"),
                    outcome_status="completed",
                    recovery_outcome=RecoveryCompleted(
                        operation_id="op-partial",
                        pr_head_sha=HEAD_A,
                        receipt=_receipt("op-partial"),
                        github_effect_id=7001,
                        reconciled_from_existing_effect=True,
                        used_pr_resident_result=True,
                        published_payloads=(envelope,),
                    ),
                    configuration=_config_with_reviews("auto-approve"),
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    maintainer_state=state,
                    inventory_sha256=inventory,
                )
                self.assertEqual(out.check_conclusion, conclusion)
                if diagnostic is None:
                    self.assertEqual([r["state"] for r in gh.reviews], ["APPROVED"])
                    self.assertEqual(out.approval_review_id, gh.reviews[0]["id"])
                else:
                    self.assertIn(diagnostic, out.diagnostics)
                    self.assertIsNone(out.approval_review_id)
                    self.assertEqual(gh.reviews, [])

    def test_coverage_and_media_acceptance_unlock_exact_head_and_fail_closed_otherwise(
        self,
    ) -> None:
        inv_1 = "1" * 64
        partial_env = _review_envelope(review_status="partial")
        binary_partial_env = {
            **_review_envelope(review_status="partial"),
            "coverage": {
                "schema_version": "1.0",
                "enumeration_complete": True,
                "fully_reviewed": False,
                "enumerated_paths": ["src/a.py", "assets/logo.png"],
                "files": [
                    {"path": "src/a.py", "outcome": "reviewed"},
                    {
                        "path": "assets/logo.png",
                        "outcome": "unsupported",
                        "reason": "binary",
                    },
                ],
                "hunks": [],
            },
        }
        mixed_budget_partial_env = {
            **_review_envelope(review_status="partial"),
            "coverage": {
                "schema_version": "1.0",
                "enumeration_complete": True,
                "fully_reviewed": False,
                "enumerated_paths": ["src/big.py", "assets/logo.png"],
                "files": [
                    {
                        "path": "src/big.py",
                        "outcome": "budget-exhausted",
                        "reason": "provider-call-budget",
                    },
                    {
                        "path": "assets/logo.png",
                        "outcome": "unsupported",
                        "reason": "binary",
                    },
                ],
                "hunks": [],
            },
        }

        # 1. accepted_coverage unlocks partial review on exact head & inventory.
        cov_state = V6MaintainerState(
            head_sha=HEAD_A,
            accepted_coverage=(f"{HEAD_A}:{inv_1}",),
        )
        gh_cov = _FakeGitHub()
        c_cov, _, _ = gh_cov.client()
        out_cov = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_cov,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-cov-ok",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-cov-ok"),
                github_effect_id=7300,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(partial_env,),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            maintainer_state=cov_state,
            inventory_sha256=inv_1,
        )
        self.assertEqual(out_cov.check_conclusion, "success")
        self.assertIsNotNone(out_cov.approval_review_id)
        self.assertEqual(
            gh_cov.reviews[-1]["body"].split("\n\n")[0],
            f"✅ **ReviewSensei approved** commit `{HEAD_A[:12]}`.",
        )

        # Mismatched inventory_sha256 keeps check & approval withheld.
        gh_cov_bad_inv = _FakeGitHub()
        c_cov_bad, _, _ = gh_cov_bad_inv.client()
        out_cov_bad = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_cov_bad,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-cov-bad-inv",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-cov-bad-inv"),
                github_effect_id=7301,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(partial_env,),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            maintainer_state=cov_state,
            inventory_sha256="9" * 64,
        )
        self.assertEqual(out_cov_bad.check_conclusion, "action_required")
        self.assertIsNone(out_cov_bad.approval_review_id)

        # 2. accepted_media unlocks binary-only partial coverage, but NOT budget-exhausted text file.
        media_state = V6MaintainerState(
            head_sha=HEAD_A,
            accepted_media=(HEAD_A,),
        )
        gh_media_ok = _FakeGitHub()
        c_media_ok, _, _ = gh_media_ok.client()
        out_media_ok = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_media_ok,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-media-ok",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-media-ok"),
                github_effect_id=7302,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(binary_partial_env,),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            maintainer_state=media_state,
        )
        self.assertEqual(out_media_ok.check_conclusion, "success")
        self.assertIsNotNone(out_media_ok.approval_review_id)

        gh_media_fail = _FakeGitHub()
        c_media_fail, _, _ = gh_media_fail.client()
        out_media_fail = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_media_fail,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-media-fail",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-media-fail"),
                github_effect_id=7303,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(mixed_budget_partial_env,),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            maintainer_state=media_state,
        )
        self.assertEqual(out_media_fail.check_conclusion, "action_required")
        self.assertIsNone(out_media_fail.approval_review_id)

        # 3. accepted_media with missing coverage manifest (coverage=None) stays fail-closed.
        gh_media_nocov = _FakeGitHub()
        c_media_nocov, _, _ = gh_media_nocov.client()
        out_media_nocov = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_media_nocov,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-media-nocov",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-media-nocov"),
                github_effect_id=7304,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(partial_env,),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            maintainer_state=media_state,
        )
        self.assertEqual(out_media_nocov.check_conclusion, "action_required")
        self.assertIsNone(out_media_nocov.approval_review_id)
        self.assertIn(
            "lacks file and hunk coverage evidence",
            gh_media_nocov.check_runs[-1]["output"]["summary"],
        )

    def test_media_confirmation_preserves_independent_holds(self) -> None:
        inv = "1" * 64
        media = V6MaintainerState(head_sha=HEAD_A, accepted_media=(f"{HEAD_A}:{inv}",))
        binary = {
            **_review_envelope(review_status="partial"),
            "coverage": {
                "schema_version": "1.0",
                "enumeration_complete": True,
                "fully_reviewed": False,
                "enumerated_paths": ["src/a.py", "assets/logo.png"],
                "files": [
                    {"path": "src/a.py", "outcome": "reviewed"},
                    {
                        "path": "assets/logo.png",
                        "outcome": "unsupported",
                        "reason": "binary",
                    },
                ],
                "hunks": [],
            },
        }

        def deliver(envelope, *, configuration=None, state=None, operation="op-hold"):
            github = _FakeGitHub()
            client, _, _ = github.client()
            outcome = run_v6_post_delivery(
                approval_writer=V6ApprovalWriter(1, 1, lambda *_args: None),
                dual_client=client,
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                capabilities=("review_publish", "check_publish"),
                outcome_status="completed",
                recovery_outcome=RecoveryCompleted(
                    operation_id=operation,
                    pr_head_sha=HEAD_A,
                    receipt=_receipt(operation),
                    github_effect_id=7400,
                    reconciled_from_existing_effect=False,
                    used_pr_resident_result=False,
                    published_payloads=(envelope,),
                ),
                configuration=configuration or _config_with_reviews("auto-approve"),
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                maintainer_state=media if state is None else state,
                inventory_sha256=inv,
            )
            return github, outcome

        mismatched = {
            **binary,
            "coverage": {**binary["coverage"], "fully_reviewed": True},
        }
        malformed_github, malformed = deliver(mismatched, operation="op-malformed")
        self.assertEqual(malformed.check_conclusion, "action_required")
        self.assertIsNone(malformed.approval_review_id)
        self.assertEqual(malformed_github.reviews, [])
        self.assertIn(
            "malformed",
            malformed_github.check_runs[-1]["output"]["summary"],
        )

        capacity_github, capacity = deliver(
            {**binary, "persistence_status": "capacity-exceeded"},
            operation="op-capacity",
        )
        self.assertIsNone(capacity.approval_review_id)
        self.assertEqual(capacity_github.reviews, [])
        self.assertIn(
            "capacity",
            capacity_github.check_runs[-1]["output"]["title"].lower(),
        )

        advisory_github, advisory = deliver(
            binary,
            configuration=_config_with_reviews("advisory"),
            operation="op-advisory",
        )
        self.assertEqual(advisory.check_conclusion, "neutral")
        self.assertIsNone(advisory.approval_review_id)
        self.assertEqual(advisory_github.reviews, [])

        disabled_github, disabled = deliver(
            binary,
            configuration=_config_with_reviews("blocking"),
            operation="op-disabled",
        )
        self.assertIsNone(disabled.approval_review_id)
        self.assertEqual(disabled_github.reviews, [])

        blocking_github, blocking = deliver(
            {
                **binary,
                "findings": [
                    {
                        "path": "src/a.py",
                        "line": 10,
                        "body": "Bug",
                        "blocking": True,
                        "effective_blocking": True,
                        "needs_human": False,
                    }
                ],
            },
            operation="op-blocker",
        )
        self.assertEqual(blocking.check_conclusion, "failure")
        self.assertIsNone(blocking.approval_review_id)
        self.assertEqual(blocking_github.reviews, [])

        from tests.core.test_review_decision_engine import (
            DecisionFixture,
            ReviewDecisionEngineTests,
            ReviewFixture,
        )

        decision = (
            ReviewDecisionEngineTests()
            .service(ReviewFixture(), DecisionFixture(answers={"next": "human_review"}))
            .run(ReviewDecisionEngineTests().request("src/a.py", base_sha=BASE_A))
            .result.decision_pass
        )
        decided = {
            **binary,
            "decision_pass": dict(decision),
            "coverage_only_partial": True,
        }
        both = V6MaintainerState(
            head_sha=HEAD_A,
            accepted_media=(f"{HEAD_A}:{inv}",),
            accepted_coverage=(f"{HEAD_A}:{inv}",),
        )
        decided_github, decided_outcome = deliver(
            decided,
            state=both,
            operation="op-decision",
        )
        self.assertEqual(decided_outcome.check_conclusion, "action_required")
        self.assertIsNone(decided_outcome.approval_review_id)
        self.assertEqual(decided_github.reviews, [])

    def test_uncertain_lifecycle_requires_each_member_disposition(self) -> None:
        from review_sensei_github.v6_fresh_analysis import (
            _review_result_to_unresolved_payload,
        )
        from review_sensei_github.v6_post_delivery import _apply_maintainer_clearances

        first, second = (
            ReviewComment("report.txt", None, body, side="FILE", needs_human=True)
            for body in ("Round the total.", "Include the units.")
        )
        concern = finding_lifecycle_for_comment(first).fingerprint
        group = FindingLifecycleRecord(fingerprint=concern, state="uncertain")
        result = ReviewResult(
            summary="Report findings",
            provider="fixture",
            comments=(first, second),
            finding_lifecycles=(group,),
            review_status="complete",
        )
        payloads, _ = _review_result_to_unresolved_payload(result, diff_sha256="d" * 64)
        instances = [finding_instance_fingerprint(c) for c in result.comments]
        for disposed, expected_human, expected_state in (
            ([concern], [True, True], "uncertain"),
            (instances[:1], [False, True], "uncertain"),
            (instances, [False, False], "fixed"),
        ):
            effective = _apply_maintainer_clearances(
                result,
                (),
                disposed_fps=frozenset(disposed),
                cleared_human_fps=frozenset({concern}),
            )
            self.assertEqual(
                [c.needs_human for c in effective.comments], expected_human
            )
            self.assertEqual(effective.finding_lifecycles[0].state, expected_state)

            gh = _FakeGitHub()
            decisions = tuple(
                V6MaintainerDisposition(
                    fingerprint=fp,
                    head_sha=HEAD_A,
                    actor="maintainer",
                    action="dismiss",
                    reason="Reviewed",
                    recorded_at="2026-01-01T00:00:00Z",
                )
                for fp in disposed
            )
            outcome = run_v6_post_delivery(
                dual_client=gh.client()[0],
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                capabilities=("check_publish", "review_publish"),
                outcome_status="completed",
                recovery_outcome=None,
                review_published_payloads=payloads,
                maintainer_state=V6MaintainerState(
                    head_sha=HEAD_A, dispositions=decisions
                ),
                reassessed_human_fingerprints=(concern,),
                configuration=_config_with_reviews("auto-approve"),
                approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
            )
            pending = any(expected_human)
            self.assertEqual(
                outcome.check_conclusion, "action_required" if pending else "success"
            )
            self.assertEqual("human_adjudication_open" in outcome.diagnostics, pending)
            self.assertEqual(outcome.approval_review_id is None, pending)
        self.assertEqual(result.finding_lifecycles, (group,))

    def test_apply_maintainer_clearances_does_not_misalign_raw_fingerprints(
        self,
    ) -> None:
        from review_sensei_github.v6_post_delivery import _apply_maintainer_clearances

        c1 = ReviewComment(
            path="src/a.py",
            line=10,
            body="First bug",
            blocking=True,
            effective_blocking=True,
            side="RIGHT",
        )
        c2 = ReviewComment(
            path="src/b.py",
            line=20,
            body="Second bug",
            blocking=True,
            effective_blocking=True,
            side="RIGHT",
        )
        res = ReviewResult(
            summary="Review summary",
            comments=(c1, c2),
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="complete",
        )
        # Reordered / misaligned raw_comments with c2's raw fingerprint at index 0 must NOT clear c1!
        raw_comments = [
            {
                "path": "src/b.py",
                "line": 20,
                "body": "Second bug",
                "fingerprint": "b" * 64,
            }
        ]
        filtered = _apply_maintainer_clearances(
            res,
            raw_comments,
            disposed_fps=frozenset({"b" * 64}),
            cleared_human_fps=frozenset(),
        )
        self.assertTrue(filtered.comments[0].blocks_approval)
        self.assertFalse(filtered.comments[1].blocks_approval)

    def test_unmatched_saved_alias_is_reported_independently_of_dispositions(
        self,
    ) -> None:
        from review_sensei_github.v6_post_delivery import (
            _apply_maintainer_clearances,
            _reconstruct_review_envelope_details,
            _review_finding_targets,
        )

        alias = "b" * 64
        warning = "v6_finding_alias_unmatched"
        all_effects = ("check_publish", "thread_resolve", "review_publish")
        decision = V6MaintainerDisposition(
            fingerprint=alias,
            action="dismiss",
            reason="Reviewed",
            actor="maintainer",
            head_sha=HEAD_A,
            recorded_at="2026-01-01T00:00:00Z",
        )
        for side, saved_alias, decisions, capabilities, warns, clears in (
            (None, alias, (), ("check_publish",), True, False),
            (None, alias, (decision,), all_effects, True, False),
            ("RIGHT", alias.upper(), (decision,), all_effects, False, True),
            ("RIGHT", alias, (), all_effects, False, False),
            (None, "invalid fixture alias", (), all_effects, False, False),
        ):
            with self.subTest(
                side=side,
                alias=saved_alias,
                decisions=bool(decisions),
                capabilities=capabilities,
            ):
                # The legacy result parser defaults a null side to RIGHT. The raw
                # alias has no exact side evidence for that retained finding.
                row = {
                    "path": "units.txt",
                    "line": 2,
                    "body": "Include the units.",
                    "side": side,
                    "concern_fingerprint": saved_alias,
                    "blocking": True,
                }
                rows = [row, {**row, "line": 3}] if warns else [row]
                envelope = _review_envelope(findings=rows)
                parsed, has_env, raw_rows, _ = _reconstruct_review_envelope_details(
                    (envelope,)
                )
                self.assertTrue(has_env)
                diags: list[str] = []
                state = V6MaintainerState(head_sha=HEAD_A, dispositions=decisions)
                targets = _review_finding_targets(
                    parsed, raw_rows, state, HEAD_A, diagnostics=diags
                )
                cleared = _apply_maintainer_clearances(
                    parsed,
                    raw_rows,
                    disposed_fps=state.disposed_fingerprints_for_head(HEAD_A),
                    cleared_human_fps=frozenset(),
                    targets=targets,
                )
                self.assertEqual(diags.count(warning), int(warns))
                self.assertEqual(
                    all(not c.blocks_approval for c in cleared.comments), clears
                )
                for value in (saved_alias, row["body"], row["path"]):
                    self.assertNotIn(value, " ".join(diags))

                gh = _FakeGitHub()
                client, _, _ = gh.client()
                out = run_v6_post_delivery(
                    dual_client=client,
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    event=GitHubEventKind.PULL_REQUEST,
                    visibility=RepositoryVisibility.PUBLIC,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    capabilities=capabilities,
                    outcome_status="completed",
                    recovery_outcome=RecoveryCompleted(
                        operation_id="op-1",
                        pr_head_sha=HEAD_A,
                        receipt=_receipt(),
                        github_effect_id=7001,
                        reconciled_from_existing_effect=False,
                        used_pr_resident_result=False,
                        published_payloads=(envelope,),
                    ),
                    maintainer_state=state,
                    configuration=_config_with_reviews("auto-approve"),
                    approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                )
                self.assertEqual(out.check_conclusion, "action_required")
                self.assertIn("v6_batch_findings_unverified", out.diagnostics)
                self.assertIsNone(out.approval_review_id)
                self.assertEqual(out.resolved_thread_ids, ())
                records = [
                    r for c in gh.comments for r in extract_v6_record_markers(c["body"])
                ]
                self.assertEqual(
                    [type(r) for r in records],
                    [WriteIntentRecord, CompletionReceiptRecord],
                )
                self.assertTrue(
                    all(
                        r.operation_id == f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A}:check"
                        for r in records
                    )
                )

    def test_needs_human_thread_resolution_is_head_scoped_and_reports_unverified_instance(
        self,
    ) -> None:
        from review_sensei_github.v6_finding_targets import FindingTarget

        human = ReviewComment(
            path="src/a.py",
            line=2,
            body="Verify the edge case.",
            blocking=False,
            effective_blocking=False,
            needs_human=True,
        )
        instance = finding_instance_fingerprint(human)
        decision = V6MaintainerDisposition(
            fingerprint=instance,
            action="dismiss",
            reason="Verified",
            actor="maintainer",
            head_sha=HEAD_A,
            recorded_at="2026-01-01T00:00:00Z",
        )
        gh = _FakeGitHub()
        gh.add_receipted_thread(human, thread_id="THREAD-CURRENT", root_id=21)
        gh.head_sha = "e" * 40
        gh.add_receipted_thread(human, thread_id="THREAD-OTHER-HEAD", root_id=22)
        gh.head_sha = HEAD_A
        gh.add_receipted_thread(human, thread_id="THREAD-UNVERIFIED", root_id=23)
        unverified_root = gh.threads[2]["comments"]["nodes"][0]
        prose, _, group = unverified_root["body"].rsplit("\n\n", 2)
        unverified_root["body"] = (
            f"{prose}\n\n<!-- reviewsensei:instance:v1 incomplete -->\n\n{group}"
        )

        client, _, _ = gh.client()
        out = run_v6_post_delivery(
            dual_client=client,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("thread_resolve",),
            outcome_status="completed",
            recovery_outcome=None,
            maintainer_state=V6MaintainerState(
                head_sha=HEAD_A,
                dispositions=(decision,),
                finding_targets_by_head={HEAD_A: (FindingTarget.for_comment(human),)},
            ),
            extra_resolved_fingerprints=(instance,),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out.resolved_thread_ids, ("THREAD-CURRENT",))
        self.assertTrue(gh.threads[0]["isResolved"])
        self.assertFalse(gh.threads[1]["isResolved"])
        self.assertFalse(gh.threads[2]["isResolved"])
        self.assertIn("thread_resolution_instance_unverified", out.diagnostics)

    def test_carried_forward_blockers_and_decisions_gate_check_and_approval(
        self,
    ) -> None:
        fp_blk = "a" * 64
        fp_hum = "b" * 64
        fp_opt = "c" * 64
        prior_head = "9" * 40

        def _payloads(carried: list[dict[str, Any]]) -> tuple[dict[str, Any], ...]:
            return (
                {
                    "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
                    "review_body": "Clean on modified files.",
                    "event": "COMMENT",
                    "comments": [],
                    "finding_classification": V6_FINDING_CLASSIFICATION,
                    "findings": [],
                    "carried_forward_findings": carried,
                    "provider": "openai",
                    "model": "gpt-4o",
                    "review_status": "complete",
                },
            )

        def _completed(
            op_id: str, effect_id: int, carried: list[dict[str, Any]]
        ) -> RecoveryCompleted:
            return RecoveryCompleted(
                operation_id=op_id,
                pr_head_sha=HEAD_A,
                receipt=_receipt(op_id),
                github_effect_id=effect_id,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=_payloads(carried),
            )

        # 1. Blocking carried-forward finding fails check & withholds approval even when
        #    current findings are empty and no open GitHub threads exist.
        gh_blk = _FakeGitHub()
        client_blk, _, _ = gh_blk.client()
        out_blk = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=client_blk,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=_completed(
                "op-cf-blk",
                8101,
                [
                    {
                        "fingerprint": fp_blk,
                        "path": "tests/v6_worker_http_bridge.mjs",
                        "line": 177,
                        "side": "RIGHT",
                        "body": "Carried blocker",
                        "blocking": True,
                        "severity": "medium",
                        "prior_head_sha": prior_head,
                    }
                ],
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_blk.check_conclusion, "failure")
        self.assertIsNone(out_blk.approval_review_id)
        self.assertIn("required_fixes_open", out_blk.diagnostics)

        # 2. Disposing the carried-forward blocker via maintainer override clears the gate.
        gh_disp = _FakeGitHub()
        client_disp, _, _ = gh_disp.client()
        disp_state = V6MaintainerState(
            dispositions=(
                V6MaintainerDisposition(
                    fingerprint=fp_blk,
                    action="accept-risk",
                    reason="acceptable risk",
                    actor="maintainer",
                    head_sha=HEAD_A,
                    recorded_at="2026-11-30T00:00:00Z",
                    finding_reference="RS-AAAAAA",
                ),
            ),
        )
        out_disp = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=client_disp,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=_completed(
                "op-cf-disp",
                8102,
                [
                    {
                        "fingerprint": fp_blk,
                        "path": "tests/v6_worker_http_bridge.mjs",
                        "line": 177,
                        "side": "RIGHT",
                        "body": "Carried blocker",
                        "blocking": True,
                        "severity": "medium",
                        "prior_head_sha": prior_head,
                    }
                ],
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            maintainer_state=disp_state,
        )
        self.assertEqual(out_disp.check_conclusion, "success")
        self.assertIsNotNone(out_disp.approval_review_id)

        # 3. needs_human carried-forward finding produces action_required and withholds approval.
        gh_hum = _FakeGitHub()
        client_hum, _, _ = gh_hum.client()
        out_hum = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=client_hum,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=_completed(
                "op-cf-hum",
                8103,
                [
                    {
                        "fingerprint": fp_hum,
                        "path": "src/auth.py",
                        "line": 42,
                        "side": "RIGHT",
                        "body": "Needs maintainer decision",
                        "blocking": False,
                        "needs_human": True,
                        "severity": "medium",
                        "prior_head_sha": prior_head,
                    }
                ],
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_hum.check_conclusion, "action_required")
        self.assertIsNone(out_hum.approval_review_id)
        self.assertIn("human_adjudication_open", out_hum.diagnostics)

        # 4. Optional-only carried-forward finding does not block check or approval.
        gh_opt = _FakeGitHub()
        client_opt, _, _ = gh_opt.client()
        out_opt = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=client_opt,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=_completed(
                "op-cf-opt",
                8104,
                [
                    {
                        "fingerprint": fp_opt,
                        "path": "src/notes.py",
                        "line": 5,
                        "side": "RIGHT",
                        "body": "Optional carried-forward nit",
                        "blocking": False,
                        "severity": "low",
                        "prior_head_sha": prior_head,
                    }
                ],
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_opt.check_conclusion, "success")
        self.assertIsNotNone(out_opt.approval_review_id)

        # 5. Carried-forward finding with both blocking=True and needs_human=True
        #    surfaces both required fixes and required decisions independently.
        gh_both = _FakeGitHub()
        client_both, _, _ = gh_both.client()
        out_both = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=client_both,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=_completed(
                "op-cf-both",
                8105,
                [
                    {
                        "fingerprint": "d" * 64,
                        "path": "src/auth.py",
                        "line": 50,
                        "side": "RIGHT",
                        "body": "Blocking and needs maintainer decision",
                        "blocking": True,
                        "needs_human": True,
                        "severity": "high",
                        "prior_head_sha": prior_head,
                    }
                ],
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_both.check_conclusion, "failure")
        self.assertIsNone(out_both.approval_review_id)
        posted_check = gh_both.check_runs[-1]
        self.assertEqual(
            posted_check["output"]["title"],
            "Required fixes and human decisions remain",
        )

    def test_receipted_review_proof_handles_empty_findings_payload(self) -> None:
        empty_payload: tuple[Mapping[str, Any], ...] = ()
        op_id = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A}:review"
        digest = canonical_sha256(())
        intent = WriteIntentRecord(
            record_id="intent-empty",
            operation_id=op_id,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_review_publish",
            payload_sha256=digest,
            target_digest=digest,
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )
        receipt = CompletionReceiptRecord(
            record_id="receipt-empty",
            operation_id=op_id,
            writer_epoch=1,
            github_effect_id=77,
            payload_sha256=digest,
            completed_at="2026-01-01T00:00:00Z",
        )
        unresolved = UnresolvedResultRecord(
            record_id="unresolved-empty",
            operation_id=op_id,
            pr_head_sha=HEAD_A,
            payload_sha256=digest,
            findings_payload=empty_payload,
            required_evidence_digests=(),
        )
        review = {
            "id": 77,
            "state": "COMMENTED",
            "commit_id": HEAD_A,
            "body": f"Review\n\n{_effect_tag(op_id, digest)}",
        }
        proof = _receipted_review_proof(
            repository=f"{OWNER}/{REPO}",
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            review=review,
            records=(intent, receipt, unresolved),
        )
        self.assertFalse(proof.classified)
        self.assertEqual(proof.inline_findings, {})

    def test_pre_upgrade_approval_intent_retries_with_exact_legacy_bytes(self) -> None:
        clean_completed = RecoveryCompleted(
            operation_id="op-review-legacy",
            pr_head_sha=HEAD_A,
            receipt=_receipt("op-review-legacy"),
            github_effect_id=8106,
            reconciled_from_existing_effect=False,
            used_pr_resident_result=False,
            published_payloads=(_review_envelope(review_status="complete"),),
        )
        gh = _FakeGitHub()
        client, _, _ = gh.client()
        legacy_text = (
            f"ReviewSensei approved `{HEAD_A[:12]}`: review complete with no "
            "blocking findings or unresolved blocking threads."
        )
        operation = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A}:approval"
        digest = canonical_sha256(
            {"commit_id": HEAD_A, "event": "APPROVE", "body": legacy_text}
        )
        expected_body = f"{legacy_text}\n\n{_effect_tag(operation, digest)}"
        target_digest = canonical_sha256(
            {"commit_id": HEAD_A, "event": "APPROVE", "body": expected_body}
        )
        from review_sensei_github.v6_coordinator_client import build_v6_slot_key
        from review_sensei_github.v6_recovery_ledger import (
            NonSubmissionProofRecord,
            OwnerMarkerRecord,
        )

        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=1,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        prior_intent = WriteIntentRecord(
            record_id=f"intent:{operation}:1",
            operation_id=operation,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_approval_publish",
            payload_sha256=digest,
            target_digest=target_digest,
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
            generation=1,
        )
        owner_marker = OwnerMarkerRecord(
            record_id=f"owner:{operation}:1:1",
            slot_key=slot_key,
            generation=1,
            lease_epoch=1,
            reservation_id="res-1",
            operation_id=operation,
            run_id="5001",
            run_attempt=1,
            pr_head_sha=HEAD_A,
            workflow_sha="c" * 40,
            acquired_at="2026-01-01T00:00:00Z",
            expires_at="2026-01-01T01:00:00Z",
            coordinator_attestation_mac="d" * 64,
        )
        non_sub = NonSubmissionProofRecord(
            record_id=f"non-sub:{operation}:1:1",
            slot_key=slot_key,
            generation=1,
            operation_id=operation,
            pr_head_sha=HEAD_A,
            proof_kind="pre_dispatch_terminal_abort",
            payload_sha256=digest,
            recorded_at="2026-01-01T00:00:01Z",
        )
        for rec in (prior_intent, owner_marker, non_sub):
            gh.comments.append(
                {
                    "id": len(gh.comments) + 1,
                    "body": format_v6_record_marker(rec),
                    **_app_meta(),
                }
            )
        out = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(2, 2, lambda *_: None, slot_key=slot_key),
            dual_client=client,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=clean_completed,
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertIsNotNone(out.approval_review_id, out.diagnostics)
        self.assertEqual(len(gh.reviews), 1)
        self.assertEqual(gh.reviews[0]["body"], expected_body)

    def test_completed_unverified_batch_findings_appends_rescan_hint_only_when_not_held_or_clean(
        self,
    ) -> None:
        # 1. Completed run whose saved review envelope lacks finding_classification
        #    triggers v6_batch_findings_unverified and appends @reviewsensei rescan hint.
        legacy_envelope = {
            k: v
            for k, v in _review_envelope(review_status="complete").items()
            if k != "finding_classification"
        }
        gh_unverified = _FakeGitHub()
        client_unverified, _, _ = gh_unverified.client()
        out_unverified = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=client_unverified,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-legacy-unverified",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-legacy-unverified"),
                github_effect_id=7001,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                model_calls_started=1,
                published_payloads=(legacy_envelope,),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_unverified.check_conclusion, "action_required")
        self.assertIsNone(out_unverified.approval_review_id)
        self.assertIn("v6_batch_findings_unverified", out_unverified.diagnostics)
        summary_unverified = gh_unverified.check_runs[-1]["output"]["summary"]
        self.assertIn("v6_batch_findings_unverified", summary_unverified)
        self.assertIn("`@reviewsensei rescan`", summary_unverified)

        # 2. Hold outcome does NOT append @reviewsensei rescan guidance.
        gh_hold = _FakeGitHub()
        client_hold, _, _ = gh_hold.client()
        out_hold = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=client_hold,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("check_publish",),
            outcome_status="hold",
            recovery_outcome=RecoveryHold(
                operation_id="op-hold-unverified",
                blocker="v6_batch_findings_unverified",
                missing_evidence=("finding_classification",),
                model_calls_started=0,
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_hold.check_conclusion, "action_required")
        self.assertNotIn(
            "`@reviewsensei rescan`",
            gh_hold.check_runs[-1]["output"]["summary"],
        )

        # 3. Clean verified completed run does NOT append @reviewsensei rescan guidance.
        clean_envelope = _review_envelope(review_status="complete")
        gh_clean = _FakeGitHub()
        client_clean, _, _ = gh_clean.client()
        out_clean = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=client_clean,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-clean-verified",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-clean-verified"),
                github_effect_id=7001,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                model_calls_started=1,
                published_payloads=(clean_envelope,),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_clean.check_conclusion, "success")
        self.assertIsNotNone(out_clean.approval_review_id)
        self.assertNotIn(
            "`@reviewsensei rescan`",
            gh_clean.check_runs[-1]["output"]["summary"],
        )

        # 4. Unverified envelope combined with carried-forward findings fails closed
        #    with action_required and still appends the @reviewsensei rescan hint.
        for label, cf_row in (
            (
                "carried blocking",
                {
                    "fingerprint": "e" * 64,
                    "path": "src/a.py",
                    "line": 9,
                    "side": "RIGHT",
                    "body": "Carried blocker on unverified envelope",
                    "blocking": True,
                    "severity": "high",
                    "prior_head_sha": "9" * 40,
                },
            ),
            (
                "carried needs_human",
                {
                    "fingerprint": "f" * 64,
                    "path": "src/a.py",
                    "line": 10,
                    "side": "RIGHT",
                    "body": "Carried human decision on unverified envelope",
                    "blocking": False,
                    "needs_human": True,
                    "severity": "low",
                    "prior_head_sha": "9" * 40,
                },
            ),
        ):
            with self.subTest(label=label):
                gh_cf = _FakeGitHub()
                client_cf, _, _ = gh_cf.client()
                out_cf = run_v6_post_delivery(
                    approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
                    dual_client=client_cf,
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    event=GitHubEventKind.PULL_REQUEST,
                    visibility=RepositoryVisibility.PUBLIC,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    capabilities=("review_publish", "check_publish"),
                    outcome_status="completed",
                    recovery_outcome=RecoveryCompleted(
                        operation_id=f"op-cf-unverified-{label}",
                        pr_head_sha=HEAD_A,
                        receipt=_receipt(f"op-cf-unverified-{label}"),
                        github_effect_id=7002,
                        reconciled_from_existing_effect=False,
                        used_pr_resident_result=False,
                        model_calls_started=1,
                        published_payloads=(
                            {**legacy_envelope, "carried_forward_findings": [cf_row]},
                        ),
                    ),
                    configuration=_config_with_reviews("auto-approve"),
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                )
                self.assertEqual(out_cf.check_conclusion, "action_required")
                self.assertIsNone(out_cf.approval_review_id)
                self.assertIn("v6_batch_findings_unverified", out_cf.diagnostics)
                self.assertIn(
                    "`@reviewsensei rescan`", gh_cf.check_runs[-1]["output"]["summary"]
                )

        # 5. Verified envelope (finding_classification present) with a carried
        #    blocking finding fails the gate without appending @reviewsensei rescan.
        gh_ver_cf = _FakeGitHub()
        client_ver_cf, _, _ = gh_ver_cf.client()
        out_ver_cf = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=client_ver_cf,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-cf-verified",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-cf-verified"),
                github_effect_id=7003,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                model_calls_started=1,
                published_payloads=(
                    {
                        **_review_envelope(review_status="complete"),
                        "carried_forward_findings": [
                            {
                                "fingerprint": "e" * 64,
                                "path": "src/a.py",
                                "line": 9,
                                "side": "RIGHT",
                                "body": "Carried blocker on verified envelope",
                                "blocking": True,
                                "severity": "high",
                                "prior_head_sha": "9" * 40,
                            }
                        ],
                    },
                ),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_ver_cf.check_conclusion, "failure")
        self.assertIsNone(out_ver_cf.approval_review_id)
        self.assertNotIn("v6_batch_findings_unverified", out_ver_cf.diagnostics)
        self.assertNotIn(
            "`@reviewsensei rescan`", gh_ver_cf.check_runs[-1]["output"]["summary"]
        )

        # 6. Advisory mode (neutral conclusion) with v6_batch_findings_unverified
        #    does NOT append @reviewsensei rescan guidance.
        gh_adv = _FakeGitHub()
        client_adv, _, _ = gh_adv.client()
        out_adv = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=client_adv,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-adv-unverified",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-adv-unverified"),
                github_effect_id=7004,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                model_calls_started=1,
                published_payloads=(legacy_envelope,),
            ),
            configuration=_config_with_reviews("advisory"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_adv.check_conclusion, "neutral")
        self.assertNotIn(
            "`@reviewsensei rescan`", gh_adv.check_runs[-1]["output"]["summary"]
        )

    def test_carried_forward_clearance_covers_unique_aliases_and_rejects_shared_aliases(
        self,
    ) -> None:
        from review_sensei_github.v6_finding_history import (
            parse_carried_forward_findings,
        )
        from review_sensei_github.v6_post_delivery import (
            _carried_forward_gate_flags,
            _review_finding_targets,
        )

        concern_alias = "a" * 64
        concern_fp_alias = "b" * 64
        shared_alias = "c" * 64
        row_unique = {
            "fingerprint": "1" * 64,
            "concern": concern_alias,
            "concern_fingerprint": concern_fp_alias,
            "path": "src/a.py",
            "line": 12,
            "side": "RIGHT",
            "body": "Unique carried blocker",
            "blocking": True,
            "prior_head_sha": "9" * 40,
        }
        row_shared_1 = {
            "fingerprint": shared_alias,
            "path": "src/b.py",
            "line": 1,
            "side": "RIGHT",
            "body": "Sibling one",
            "blocking": True,
            "prior_head_sha": "9" * 40,
        }
        row_shared_2 = {
            "fingerprint": shared_alias,
            "path": "src/b.py",
            "line": 2,
            "side": "RIGHT",
            "body": "Sibling two",
            "blocking": True,
            "prior_head_sha": "9" * 40,
        }
        empty_res = ReviewResult("Clean", (), "fixture", review_status="complete")
        carried_unique = parse_carried_forward_findings((row_unique,))
        targets_unique = _review_finding_targets(empty_res, (), carried=carried_unique)
        for alias in (concern_alias, concern_fp_alias):
            with self.subTest(alias=alias):
                blk, hum = _carried_forward_gate_flags(
                    {},
                    carried_unique,
                    targets_unique,
                    disposed_fps=frozenset({alias}),
                )
                self.assertFalse(blk)
                self.assertFalse(hum)

        carried_shared = parse_carried_forward_findings((row_shared_1, row_shared_2))
        targets_shared = _review_finding_targets(empty_res, (), carried=carried_shared)
        blk_shared, _ = _carried_forward_gate_flags(
            {},
            carried_shared,
            targets_shared,
            disposed_fps=frozenset({shared_alias}),
        )
        self.assertTrue(blk_shared)

    def test_ambiguous_sibling_thread_blocks_auto_resolution_without_blocking_explicit_override(
        self,
    ) -> None:
        blocker = ReviewComment(
            path="src/a.py",
            line=1,
            body="Missing input validation",
            blocking=True,
        )
        fp = finding_lifecycle_for_comment(blocker).fingerprint
        inst = finding_instance_fingerprint(blocker)
        prior_head = "e" * 40
        envelope = {
            "_v6_review_envelope": 1,
            "review_body": "Fixed.",
            "event": "COMMENT",
            "comments": [],
            "finding_classification": V6_FINDING_CLASSIFICATION,
            "findings": [],
            "file_inventory": [],
            "provider": "openai-compatible",
            "model": "gpt-4o-mini",
            "review_status": "complete",
            "content_digest": "a" * 64,
            "prior_head_sha": prior_head,
            "resolved_finding_fingerprints": [fp],
            "prior_finding_dispositions": [
                {
                    "fingerprint": fp,
                    "instance": inst,
                    "head_sha": HEAD_A,
                    "prior_head_sha": prior_head,
                    "thread_id": "THREAD-FP-1",
                    "status": "fixed",
                    "new_finding_id": None,
                    "reason": "The current check rejects missing input.",
                    "evidence_path": "src/a.py",
                    "evidence_excerpt": "+validate_input(value)",
                }
            ],
        }

        sibling_marker = finding_marker(
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha="f" * 40,
            base_sha="0" * 40,
            result=ReviewResult(
                summary="Sibling",
                comments=(blocker,),
                provider="openai-compatible",
                model="gpt-4o-mini",
                review_status="complete",
            ),
            blocking=True,
            fingerprint=fp,
        )

        def _setup_gh() -> _FakeGitHub:
            gh = _FakeGitHub()
            gh.head_sha = prior_head
            gh.add_receipted_thread(blocker, thread_id="THREAD-FP-1", root_id=50)
            # Second open App thread sharing fp (unreceipted/unverified sibling).
            gh.threads.append(
                {
                    "id": "THREAD-UNVERIFIED",
                    "isResolved": False,
                    "path": "src/b.py",
                    "originalLine": 9,
                    "diffSide": "RIGHT",
                    "comments": {
                        "nodes": [
                            {
                                "databaseId": 99,
                                "body": f"Sibling\n{sibling_marker}",
                                "author": {"login": BOT_LOGIN, "__typename": "Bot"},
                                "originalCommit": {"oid": "f" * 40},
                            }
                        ]
                    },
                }
            )
            gh.head_sha = HEAD_A
            return gh

        gh_auto = _setup_gh()
        c_auto, _, _ = gh_auto.client()
        out_auto = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_auto,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish", "thread_resolve"),
            outcome_status="completed",
            review_published_payloads=(envelope,),
            recovery_outcome=RecoveryCompleted(
                operation_id="op-ambig-auto",
                pr_head_sha=HEAD_A,
                receipt=replace(
                    _receipt("op-ambig-auto"),
                    github_effect_id=7030,
                    payload_sha256=canonical_sha256((envelope,)),
                ),
                github_effect_id=7030,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(envelope,),
            ),
            configuration=_config_with_reviews("comment"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        # Auto-resolution must stay fail-closed when another open App thread shares fp.
        self.assertEqual(out_auto.resolved_thread_ids, ())
        self.assertFalse(gh_auto.threads[0]["isResolved"])

        # Explicit maintainer command on the current-head thread is not blocked by auto ambiguity.
        gh_cmd = _FakeGitHub()
        gh_cmd.head_sha = HEAD_A
        gh_cmd.add_receipted_thread(blocker, thread_id="THREAD-FP-1", root_id=50)
        gh_cmd.threads.append(
            {
                "id": "THREAD-UNVERIFIED",
                "isResolved": False,
                "path": "src/b.py",
                "originalLine": 9,
                "diffSide": "RIGHT",
                "comments": {
                    "nodes": [
                        {
                            "databaseId": 99,
                            "body": f"Sibling\n{sibling_marker}",
                            "author": {"login": BOT_LOGIN, "__typename": "Bot"},
                            "originalCommit": {"oid": "f" * 40},
                        }
                    ]
                },
            }
        )
        c_cmd, _, _ = gh_cmd.client()
        disposition = V6MaintainerDisposition(
            fingerprint=fp,
            action="accept-risk",
            reason="Verified override",
            actor="maintainer",
            head_sha=HEAD_A,
            recorded_at="2026-01-01T00:00:00Z",
        )
        out_cmd = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_cmd,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish", "thread_resolve"),
            outcome_status="completed",
            review_published_payloads=(envelope,),
            recovery_outcome=RecoveryCompleted(
                operation_id="op-ambig-cmd",
                pr_head_sha=HEAD_A,
                receipt=replace(
                    _receipt("op-ambig-cmd"),
                    github_effect_id=7031,
                    payload_sha256=canonical_sha256((envelope,)),
                ),
                github_effect_id=7031,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(envelope,),
            ),
            maintainer_state=V6MaintainerState(
                head_sha=HEAD_A, dispositions=(disposition,)
            ),
            extra_resolved_fingerprints=(fp,),
            configuration=_config_with_reviews("comment"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_cmd.resolved_thread_ids, ("THREAD-FP-1",))
        self.assertTrue(gh_cmd.threads[0]["isResolved"])

    def test_complete_visible_review_details_rejects_nested_detail_parent_mismatch(
        self,
    ) -> None:
        from review_sensei_github.v6_post_delivery import (
            _complete_visible_review_details,
        )
        from review_sensei_github.v6_review_details import detail_content_sha256

        parent_op = "op-nested-check"
        nested_op = f"{parent_op}:detail:0:detail:1"
        detail_content = "## ReviewSensei Detail (2/2)\n\nNested continuation"
        detail_sha = detail_content_sha256(
            parent=f"{parent_op}:detail:0",
            head_sha=HEAD_A,
            index=1,
            count=2,
            content=detail_content,
        )
        detail_cid = 777
        detail_url = (
            f"https://github.com/{OWNER}/{REPO}/pull/{PR_NUMBER}"
            f"#issuecomment-{detail_cid}"
        )
        result_rec = UnresolvedResultRecord(
            record_id="res-nested",
            operation_id=parent_op,
            pr_head_sha=HEAD_A,
            payload_sha256="c" * 64,
            findings_payload=({"review_body": "Summary", "comments": []},),
            required_evidence_digests=(),
        )
        nested_intent = WriteIntentRecord(
            record_id="intent-nested",
            operation_id=nested_op,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="issue_comment",
            payload_sha256=detail_sha,
            target_digest=detail_sha,
            target_location=f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments",
            generation=1,
        )
        nested_receipt = replace(
            _receipt(nested_op),
            payload_sha256=detail_sha,
            github_effect_id=detail_cid,
        )
        detail_comment = {
            "id": detail_cid,
            "html_url": detail_url,
            "body": f"{detail_content}\n\n{_effect_tag(nested_op, detail_sha)}",
            **_app_meta(),
        }
        review = {
            "id": 888,
            "state": "COMMENTED",
            "commit_id": HEAD_A,
            "body": (
                "Summary\n\n"
                "### Detail Comments\n"
                f"- [Detail comment 1/1]({detail_url})\n\n"
                f"{_effect_tag(parent_op, result_rec.payload_sha256)}"
            ),
            **_app_meta(),
        }
        self.assertFalse(
            _complete_visible_review_details(
                record=result_rec,
                review=review,
                records=(nested_intent, nested_receipt),
                comments=(detail_comment,),
                repository=f"{OWNER}/{REPO}",
                pull_request=PR_NUMBER,
                app_id=APP_ID,
                bot_login=BOT_LOGIN,
                bot_user_id=BOT_USER_ID,
            )
        )

    def test_overridden_carried_forward_thread_resolved_and_cleared_for_approval(
        self,
    ) -> None:
        prior_head = "9" * 40
        prior_blocker = ReviewComment(
            path="src/old.py",
            line=12,
            side="RIGHT",
            body="Prior head blocker",
            severity="medium",
            blocking=True,
        )
        fp = finding_instance_fingerprint(prior_blocker)
        clean_envelope = {
            "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
            "review_body": "Clean on current head.",
            "event": "COMMENT",
            "comments": [],
            "finding_classification": V6_FINDING_CLASSIFICATION,
            "findings": [],
            "carried_forward_findings": [
                {
                    "fingerprint": fp,
                    "thread_id": "THREAD-CARRIED",
                    "path": prior_blocker.path,
                    "line": prior_blocker.line,
                    "side": prior_blocker.side,
                    "body": prior_blocker.body,
                    "blocking": True,
                    "severity": "medium",
                    "prior_head_sha": prior_head,
                }
            ],
            "provider": "openai",
            "model": "gpt-4o",
            "review_status": "complete",
        }
        payload_digest = canonical_sha256((clean_envelope,))

        def _setup_gh() -> _FakeGitHub:
            gh = _FakeGitHub()
            gh.head_sha = prior_head
            gh.add_receipted_thread(
                prior_blocker, thread_id="THREAD-CARRIED", root_id=401
            )
            gh.head_sha = HEAD_A
            return gh

        def _recovery(op_id: str, effect_id: int) -> RecoveryCompleted:
            return RecoveryCompleted(
                operation_id=op_id,
                pr_head_sha=HEAD_A,
                receipt=replace(
                    _receipt(op_id),
                    github_effect_id=effect_id,
                    payload_sha256=payload_digest,
                ),
                github_effect_id=effect_id,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(clean_envelope,),
            )

        # Without maintainer override, carried thread stays open and blocks approval.
        gh_open = _setup_gh()
        c_open, _, _ = gh_open.client()
        out_open = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_open,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish", "thread_resolve"),
            outcome_status="completed",
            recovery_outcome=_recovery("op-cf-open", 8401),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_open.resolved_thread_ids, ())
        self.assertFalse(gh_open.threads[0]["isResolved"])
        self.assertIsNone(out_open.approval_review_id)

        # With maintainer override, carried thread is cleared for approval even without thread_resolve.
        gh_no_resolve = _setup_gh()
        c_no_resolve, _, _ = gh_no_resolve.client()
        disp_state = V6MaintainerState(
            head_sha=HEAD_A,
            dispositions=(
                V6MaintainerDisposition(
                    fingerprint=fp,
                    action="accept-risk",
                    reason="Confirmed false positive",
                    actor="maintainer",
                    head_sha=HEAD_A,
                    recorded_at="2026-12-04T00:00:00Z",
                ),
            ),
        )
        out_no_resolve = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_no_resolve,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=_recovery("op-cf-no-resolve", 8402),
            maintainer_state=disp_state,
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_no_resolve.check_conclusion, "success")
        self.assertIsNotNone(out_no_resolve.approval_review_id)
        self.assertNotIn("approval_blocking_thread_open", out_no_resolve.diagnostics)

        # Without extra_resolved_fingerprints, thread_resolve leaves carried thread untouched.
        gh_no_cmd = _setup_gh()
        c_no_cmd, _, _ = gh_no_cmd.client()
        out_no_cmd = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_no_cmd,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish", "thread_resolve"),
            outcome_status="completed",
            recovery_outcome=_recovery("op-cf-no-cmd", 8404),
            maintainer_state=disp_state,
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_no_cmd.resolved_thread_ids, ())
        self.assertFalse(gh_no_cmd.threads[0]["isResolved"])

        # Mismatched prior_head_sha does NOT allow carried-forward thread resolution.
        mismatched_envelope = {
            **clean_envelope,
            "carried_forward_findings": [
                {
                    **clean_envelope["carried_forward_findings"][0],
                    "prior_head_sha": "8" * 40,
                }
            ],
        }
        gh_mismatch = _setup_gh()
        c_mismatch, _, _ = gh_mismatch.client()
        out_mismatch = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_mismatch,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish", "thread_resolve"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-cf-mismatch",
                pr_head_sha=HEAD_A,
                receipt=replace(
                    _receipt("op-cf-mismatch"),
                    github_effect_id=8405,
                    payload_sha256=canonical_sha256((mismatched_envelope,)),
                ),
                github_effect_id=8405,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(mismatched_envelope,),
            ),
            maintainer_state=disp_state,
            extra_resolved_fingerprints=(fp,),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_mismatch.resolved_thread_ids, ())
        self.assertFalse(gh_mismatch.threads[0]["isResolved"])

        # With thread_resolve and extra_resolved_fingerprints, the overridden carried-forward thread is resolved cleanly.
        gh_disp = _setup_gh()
        c_disp, _, _ = gh_disp.client()
        out_disp = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_disp,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish", "thread_resolve"),
            outcome_status="completed",
            recovery_outcome=_recovery("op-cf-disp", 8403),
            maintainer_state=disp_state,
            extra_resolved_fingerprints=(fp,),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_disp.resolved_thread_ids, ("THREAD-CARRIED",))
        self.assertTrue(gh_disp.threads[0]["isResolved"])
        self.assertEqual(out_disp.check_conclusion, "success")
        self.assertIsNotNone(out_disp.approval_review_id)

    def test_superseded_same_head_review_thread_cleared_only_by_newer_receipted_review(
        self,
    ) -> None:
        from review_sensei_github.v6_post_delivery import _ReviewEvidence

        old_blocker = ReviewComment(
            path="src/rescan.py",
            line=24,
            side="RIGHT",
            body="Transient blocker from earlier same-head review",
            severity="medium",
            blocking=True,
        )
        new_blocker = ReviewComment(
            path="src/rescan.py",
            line=48,
            side="RIGHT",
            body="Remaining blocker in newer same-head review",
            severity="medium",
            blocking=True,
        )

        def _publish_receipted_clean_review(
            gh: _FakeGitHub,
            *,
            op_id: str,
            review_id: int,
            review_status: str = "complete",
            carried_forward_findings: tuple[dict[str, Any], ...] = (),
        ) -> tuple[RecoveryCompleted, dict[str, Any]]:
            payload, digests = _review_result_to_unresolved_payload(
                replace(_dummy_result(), comments=(), review_status=review_status),
                diff_sha256="d" * 64,
                publication_scope=(REPO_ID, PR_NUMBER, HEAD_A, BASE_A),
            )
            if carried_forward_findings:
                payload = (
                    {
                        **payload[0],
                        "carried_forward_findings": list(carried_forward_findings),
                    },
                )
            digest = canonical_sha256(payload)
            native_review = {
                "commit_id": HEAD_A,
                "event": "COMMENT",
                "body": f"{payload[0]['review_body'].rstrip()}\n\n{_effect_tag(op_id, digest)}",
                "comments": [],
            }
            for rec in (
                UnresolvedResultRecord(
                    record_id=f"result-{review_id}",
                    operation_id=op_id,
                    pr_head_sha=HEAD_A,
                    payload_sha256=digest,
                    findings_payload=tuple(payload),
                    required_evidence_digests=tuple(digests),
                ),
                WriteIntentRecord(
                    record_id=f"intent-{review_id}",
                    operation_id=op_id,
                    writer_epoch=1,
                    pr_head_sha=HEAD_A,
                    effect_kind="pr_review_publish",
                    payload_sha256=digest,
                    target_digest=canonical_sha256(native_review),
                    target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
                ),
                replace(
                    _receipt(op_id), github_effect_id=review_id, payload_sha256=digest
                ),
            ):
                gh.comments.append(
                    {
                        "id": len(gh.comments) + 1,
                        "body": format_v6_record_marker(rec),
                        **_app_meta(),
                    }
                )
            gh.reviews.append(
                {
                    "id": review_id,
                    "state": "COMMENTED",
                    "commit_id": HEAD_A,
                    **_app_meta(),
                    "body": native_review["body"],
                }
            )
            outcome = RecoveryCompleted(
                operation_id=op_id,
                pr_head_sha=HEAD_A,
                receipt=replace(
                    _receipt(op_id), github_effect_id=review_id, payload_sha256=digest
                ),
                github_effect_id=review_id,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=tuple(payload),
            )
            return outcome, payload[0]

        def _base_gh_with_old_thread() -> _FakeGitHub:
            gh = _FakeGitHub()
            gh.head_sha = HEAD_A
            gh.add_receipted_thread(
                old_blocker, thread_id="THREAD-OLD-RESCAN", root_id=501
            )
            return gh

        def _make_evidence(gh: _FakeGitHub) -> _ReviewEvidence:
            return _ReviewEvidence(
                repository=f"{OWNER}/{REPO}",
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                app_id=APP_ID,
                app_slug=BOT_LOGIN,
                configured_bot_id=BOT_USER_ID,
                fetch_comments=lambda: gh.comments,
                fetch_reviews=lambda: gh.reviews,
                expected_bot_login=BOT_LOGIN,
            )

        # 1. Newer receipted clean same-head review supersedes older same-head thread.
        old_fp = finding_instance_fingerprint(old_blocker)
        gh_superseded = _base_gh_with_old_thread()
        outcome_sup, _ = _publish_receipted_clean_review(
            gh_superseded, op_id="op-rescan-502", review_id=502
        )
        ev_sup = _make_evidence(gh_superseded)
        self.assertTrue(ev_sup.is_superseded_same_head_review(501, instance=old_fp))
        # Missing instance guard must never mark a thread as superseded.
        self.assertFalse(ev_sup.is_superseded_same_head_review(501, instance=None))
        c_sup, _, _ = gh_superseded.client()
        out_sup = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_sup,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=outcome_sup,
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_sup.check_conclusion, "success")
        self.assertNotIn("approval_blocking_thread_open", out_sup.diagnostics)
        self.assertIsNotNone(out_sup.approval_review_id)

        # 2. Un-receipted (intent without completion receipt) review does NOT supersede older thread.
        gh_unreceipted = _base_gh_with_old_thread()
        clean_payload, clean_digests = _review_result_to_unresolved_payload(
            replace(_dummy_result(), comments=()),
            diff_sha256="d" * 64,
            publication_scope=(REPO_ID, PR_NUMBER, HEAD_A, BASE_A),
        )
        unrec_digest = canonical_sha256(clean_payload)
        unrec_native = {
            "commit_id": HEAD_A,
            "event": "COMMENT",
            "body": f"{clean_payload[0]['review_body'].rstrip()}\n\n{_effect_tag('op-unreceipted-503', unrec_digest)}",
            "comments": [],
        }
        for rec in (
            UnresolvedResultRecord(
                record_id="result-503",
                operation_id="op-unreceipted-503",
                pr_head_sha=HEAD_A,
                payload_sha256=unrec_digest,
                findings_payload=tuple(clean_payload),
                required_evidence_digests=tuple(clean_digests),
            ),
            WriteIntentRecord(
                record_id="intent-503",
                operation_id="op-unreceipted-503",
                writer_epoch=1,
                pr_head_sha=HEAD_A,
                effect_kind="pr_review_publish",
                payload_sha256=unrec_digest,
                target_digest=canonical_sha256(unrec_native),
                target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
            ),
        ):
            gh_unreceipted.comments.append(
                {
                    "id": len(gh_unreceipted.comments) + 1,
                    "body": format_v6_record_marker(rec),
                    **_app_meta(),
                }
            )
        gh_unreceipted.reviews.append(
            {
                "id": 503,
                "state": "COMMENTED",
                "commit_id": HEAD_A,
                **_app_meta(),
                "body": unrec_native["body"],
            }
        )
        self.assertFalse(
            _make_evidence(gh_unreceipted).is_superseded_same_head_review(
                501, instance=old_fp
            )
        )
        c_unrec, _, _ = gh_unreceipted.client()
        out_unrec = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_unrec,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-clean-external",
                pr_head_sha=HEAD_A,
                receipt=replace(
                    _receipt("op-clean-external"),
                    github_effect_id=503,
                    payload_sha256=canonical_sha256(clean_payload),
                ),
                github_effect_id=503,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=tuple(clean_payload),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertIn("approval_blocking_thread_open", out_unrec.diagnostics)
        self.assertIsNone(out_unrec.approval_review_id)

        # 3. Same-operation duplicate review does NOT supersede older thread.
        gh_same_op = _base_gh_with_old_thread()
        prior_op = _make_evidence(gh_same_op)._proof_for_review(501).operation_id
        self.assertEqual(prior_op, "review-501")
        same_op_receipt = replace(
            _receipt("review-501"),
            record_id="receipt:review-501:dup",
            github_effect_id=504,
            payload_sha256=unrec_digest,
        )
        gh_same_op.comments.append(
            {
                "id": len(gh_same_op.comments) + 1,
                "body": format_v6_record_marker(same_op_receipt),
                **_app_meta(),
            }
        )
        gh_same_op.reviews.append(
            {
                "id": 504,
                "state": "COMMENTED",
                "commit_id": HEAD_A,
                **_app_meta(),
                "body": f"Duplicate\n\n{_effect_tag('review-501', same_op_receipt.payload_sha256)}",
            }
        )
        self.assertFalse(
            _make_evidence(gh_same_op).is_superseded_same_head_review(
                501, instance=old_fp
            )
        )
        c_same_op, _, _ = gh_same_op.client()
        out_same_op = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_same_op,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-clean-same-op",
                pr_head_sha=HEAD_A,
                receipt=replace(
                    _receipt("op-clean-same-op"),
                    github_effect_id=504,
                    payload_sha256=canonical_sha256(clean_payload),
                ),
                github_effect_id=504,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=tuple(clean_payload),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertIn("approval_blocking_thread_open", out_same_op.diagnostics)
        self.assertIsNone(out_same_op.approval_review_id)

        # 4. Newer receipted review with its own open blocker still blocks approval.
        gh_new_blk = _base_gh_with_old_thread()
        gh_new_blk.add_receipted_thread(
            new_blocker, thread_id="THREAD-NEW-BLOCKER", root_id=505
        )
        c_new_blk, _, _ = gh_new_blk.client()
        out_new_blk = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_new_blk,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="review-505",
                pr_head_sha=HEAD_A,
                receipt=replace(
                    _receipt("review-505"),
                    github_effect_id=505,
                    payload_sha256=canonical_sha256(clean_payload),
                ),
                github_effect_id=505,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=tuple(clean_payload),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertIn("approval_blocking_thread_open", out_new_blk.diagnostics)
        self.assertIsNone(out_new_blk.approval_review_id)

        # 5. Newer receipted same-head review with partial coverage does NOT supersede older thread.
        gh_partial = _base_gh_with_old_thread()
        outcome_partial, _ = _publish_receipted_clean_review(
            gh_partial,
            op_id="op-rescan-partial-506",
            review_id=506,
            review_status="partial",
        )
        self.assertFalse(
            _make_evidence(gh_partial).is_superseded_same_head_review(
                501, instance=old_fp
            )
        )
        c_partial, _, _ = gh_partial.client()
        out_partial = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_partial,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=outcome_partial,
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertIsNone(out_partial.approval_review_id)

        # 6. Newer complete receipted review carrying old_blocker in carried_forward_findings does NOT supersede it.
        gh_carried = _base_gh_with_old_thread()
        outcome_carried, _ = _publish_receipted_clean_review(
            gh_carried,
            op_id="op-rescan-carried-507",
            review_id=507,
            carried_forward_findings=(
                {
                    "fingerprint": old_fp,
                    "thread_id": "THREAD-OLD-RESCAN",
                    "path": old_blocker.path,
                    "line": old_blocker.line,
                    "side": old_blocker.side,
                    "body": old_blocker.body,
                    "blocking": True,
                    "severity": "medium",
                    "prior_head_sha": HEAD_A,
                },
            ),
        )
        self.assertFalse(
            _make_evidence(gh_carried).is_superseded_same_head_review(
                501, instance=old_fp
            )
        )
        c_carried, _, _ = gh_carried.client()
        out_carried = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_carried,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=outcome_carried,
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertIsNone(out_carried.approval_review_id)

    def test_approval_pre_dispatch_head_mismatch_uses_non_submission_before_write(
        self,
    ) -> None:
        from review_sensei_github.v6_coordinator_client import build_v6_slot_key
        from review_sensei_github.v6_recovery_ledger import NonSubmissionProofRecord

        from review_sensei.errors import ReviewInputError

        envelope = {
            "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
            "review_body": "Clean.",
            "event": "COMMENT",
            "comments": [],
            "finding_classification": V6_FINDING_CLASSIFICATION,
            "findings": [],
            "provider": "openai",
            "model": "gpt-4o",
            "review_status": "complete",
        }
        digest = canonical_sha256((envelope,))
        gh = _FakeGitHub()
        client, _, _ = gh.client()
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=1,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        non_sub_calls: list[tuple[str, str]] = []

        def _before_write(endpoint: str, _path: str) -> None:
            if endpoint == "pr_approval_publish":
                raise ReviewInputError(
                    "PR head moved before approval", diagnostic="v6_pr_head_mismatch"
                )

        def _non_sub_before_write(endpoint: str, path: str) -> None:
            non_sub_calls.append((endpoint, path))

        writer = V6ApprovalWriter(
            1,
            1,
            _before_write,
            slot_key=slot_key,
            non_submission_before_write=_non_sub_before_write,
        )
        out = run_v6_post_delivery(
            approval_writer=writer,
            dual_client=client,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-app-head-move",
                pr_head_sha=HEAD_A,
                receipt=replace(
                    _receipt("op-app-head-move"),
                    github_effect_id=8501,
                    payload_sha256=digest,
                ),
                github_effect_id=8501,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(envelope,),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertIsNone(out.approval_review_id)
        self.assertIn("v6_pr_head_mismatch", out.diagnostics)
        self.assertFalse(writer.unresolved_intent)
        self.assertIsNotNone(writer.resolution)
        self.assertEqual(writer.resolution["resolution"], "proved_not_submitted")
        self.assertEqual(len(non_sub_calls), 1)
        self.assertEqual(non_sub_calls[0][0], "write_intent_comment")
        proofs = [
            rec
            for c in gh.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, NonSubmissionProofRecord)
        ]
        self.assertEqual(len(proofs), 1)
        self.assertEqual(proofs[0].proof_kind, "pre_dispatch_terminal_abort")
        self.assertEqual(proofs[0].diagnostic, "v6_pr_head_mismatch")

    def test_partial_decision_check_summary_guidance_and_fail_closed_approval(
        self,
    ) -> None:
        from review_sensei_github.v6_finding_targets import FindingTargets
        from review_sensei_github.v6_post_delivery import (
            _PreparedReview,
            _publish_check_run,
        )

        from review_sensei.decision_provider import digest as decision_digest

        captured_checks: list[dict[str, Any]] = []

        class _NativeCheckStub:
            def reconcile(
                self, payload: dict[str, Any]
            ) -> tuple[int, str, tuple[str, ...]]:
                captured_checks.append(payload)
                return 9101, str(payload["conclusion"]), ()

        inv_sha = decision_digest([])
        partial_dp_result = ReviewResult(
            summary="Reviewed code.",
            comments=(),
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="partial",
            decision_pass={
                "schema_version": "2.0",
                "status": "incomplete",
                "primary_complete": True,
                "candidates": [],
                "calls": 1,
                "input_bytes": 100,
                "output_bytes": 50,
                "output_reserved": 0,
                "elapsed_ms": 10,
                "verification_called": False,
                "models": [],
                "provider": "cloud-ollama",
                "model": "clef",
                "policy_digest": "a" * 64,
                "input_sha256": decision_digest(
                    {"summary": "Reviewed code.", "comments": []}
                ),
                "inventory_sha256": inv_sha,
                "head_sha": HEAD_A,
                "evidence_fetch_calls": 0,
                "evidence_fetch_bytes": 0,
                "unprocessed_reasons": {},
            },
        )
        prepared = _PreparedReview(
            result=partial_dp_result,
            targets=FindingTargets(()),
            has_envelope=True,
            inventory_sha256=inv_sha,
        )
        check_id, conclusion, diags = _publish_check_run(
            native=_NativeCheckStub(),  # type: ignore[arg-type]
            head_sha=HEAD_A,
            outcome_status="completed",
            recovery_outcome=None,
            configuration=_config_with_reviews("auto-approve"),
            review=prepared,
            maintainer_state=None,
        )
        self.assertEqual(check_id, 9101)
        self.assertEqual(conclusion, "action_required")
        self.assertEqual(diags, ())
        self.assertEqual(len(captured_checks), 1)
        summary = captured_checks[0]["output"]["summary"]
        self.assertIn(f"@reviewsensei review remaining commit {HEAD_A}", summary)
        self.assertIn("@reviewsensei override <id> --reason", summary)
        self.assertIn("@reviewsensei accept-coverage-uncertainty --reason", summary)

        # Automated approval remains strictly fail-closed on incomplete Decision passes.
        gh = _FakeGitHub()
        client, _, _ = gh.client()
        out = run_v6_post_delivery(
            approval_writer=None,
            dual_client=client,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish",),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-partial-dp-no-approve",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-partial-dp-no-approve"),
                github_effect_id=7100,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(
                    {
                        **_review_envelope(review_status="partial"),
                        "decision_pass": partial_dp_result.decision_pass,
                    },
                ),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertIsNone(out.approval_review_id)

    def test_hold_and_capacity_check_outcomes_include_recovery_guidance(self) -> None:
        from review_sensei_github.checks import check_outcome_for_result
        from review_sensei_github.v6_post_delivery import _hold_check_outcome
        from review_sensei_github.v6_recovery_engine import RecoveryHold

        intent_hold = _hold_check_outcome(
            RecoveryHold(
                operation_id="op-intent",
                blocker="unproved_non_submission_after_intent",
                missing_evidence=("effect_verification:op-intent",),
            ),
            policy="auto-approve",
            head_sha=HEAD_A,
        )
        self.assertEqual(intent_hold.conclusion, "action_required")
        self.assertIn("push an updated commit", intent_hold.summary)

        batch_hold = _hold_check_outcome(
            RecoveryHold(
                operation_id="op-batch",
                blocker="v6_batch_unverified:invalid_provider_output",
                missing_evidence=("batch_attempt:b0",),
            ),
            policy="auto-approve",
            head_sha=HEAD_A,
        )
        self.assertIn(
            f"@reviewsensei review remaining commit {HEAD_A}", batch_hold.summary
        )

        from review_sensei_github.v6_recovery_ledger import format_hold_guidance

        no_retained_hold = _hold_check_outcome(
            RecoveryHold(
                operation_id="op-rem",
                blocker="v6_remaining_requires_retained_coverage",
                missing_evidence=("retained_batch_coverage",),
            ),
            policy="auto-approve",
            head_sha=HEAD_A,
        )
        self.assertIn(f"@reviewsensei rescan commit {HEAD_A}", no_retained_hold.summary)
        self.assertNotIn("@reviewsensei review remaining", no_retained_hold.summary)
        guidance = format_hold_guidance(
            "v6_remaining_requires_retained_coverage", pr_head_sha=HEAD_A
        )
        assert guidance is not None
        self.assertIn(f"@reviewsensei rescan commit {HEAD_A[:12]}", guidance)
        self.assertNotIn("@reviewsensei review remaining", guidance)

        prior_mode_hold = _hold_check_outcome(
            RecoveryHold(
                operation_id="op-rem-mode",
                blocker="v6_remaining_prior_mode_unverified",
                missing_evidence=("prior_findings_mode:plan-1",),
            ),
            policy="auto-approve",
            head_sha=HEAD_A,
        )
        self.assertIn(f"@reviewsensei rescan commit {HEAD_A}", prior_mode_hold.summary)
        self.assertNotIn("@reviewsensei review remaining", prior_mode_hold.summary)
        prior_mode_guidance = format_hold_guidance(
            "v6_remaining_prior_mode_unverified", pr_head_sha=HEAD_A
        )
        assert prior_mode_guidance is not None
        self.assertIn("prior-finding mode could not be verified", prior_mode_guidance)
        self.assertIn(f"@reviewsensei rescan commit {HEAD_A[:12]}", prior_mode_guidance)
        self.assertNotIn("@reviewsensei review remaining", prior_mode_guidance)

        reconcile_hold = _hold_check_outcome(
            RecoveryHold(
                operation_id="op-rec",
                blocker="v6_lease_reconciling",
                missing_evidence=("reconcile",),
            ),
            policy="auto-approve",
            head_sha=HEAD_A,
        )
        self.assertIn(f"@reviewsensei rescan commit {HEAD_A}", reconcile_hold.summary)

        untrusted_sha_hold = _hold_check_outcome(
            RecoveryHold(
                operation_id="op-rec-bad",
                blocker="v6_lease_reconciling",
                missing_evidence=("reconcile",),
            ),
            policy="auto-approve",
            head_sha="not-a-sha\n@reviewsensei override all",
        )
        self.assertNotIn("not-a-sha", untrusted_sha_hold.summary)
        self.assertIn("`@reviewsensei rescan`", untrusted_sha_hold.summary)

        advisory_hold = _hold_check_outcome(
            RecoveryHold(
                operation_id="op-adv",
                blocker="v6_lease_reconciling",
                missing_evidence=("reconcile",),
            ),
            policy="advisory",
            head_sha=HEAD_A,
        )
        self.assertEqual(advisory_hold.conclusion, "neutral")
        self.assertIn(
            "Advisory mode does not impose a merge gate", advisory_hold.summary
        )

        cap_result = ReviewResult(
            summary="Large review.",
            comments=(),
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="partial",
            persistence_status="capacity-exceeded",
        )
        cap_outcome = check_outcome_for_result(cap_result, policy="auto-approve")
        self.assertEqual(cap_outcome.conclusion, "action_required")
        self.assertIn("split the PR", cap_outcome.summary)

    def test_graphql_app_author_fails_closed_when_alias_typename_unreadable(self):
        from review_sensei_github.errors import GitHubPublicationError
        from review_sensei_github.thread_resolution import graphql_app_author

        self.assertTrue(
            graphql_app_author({"login": "reviewsensei[bot]"}, "reviewsensei[bot]")
        )
        self.assertTrue(
            graphql_app_author(
                {"login": "reviewsensei", "__typename": "Bot"}, "reviewsensei[bot]"
            )
        )
        self.assertFalse(
            graphql_app_author(
                {"login": "reviewsensei", "__typename": "User"}, "reviewsensei[bot]"
            )
        )
        self.assertFalse(
            graphql_app_author({"login": "other-user"}, "reviewsensei[bot]")
        )
        for bad_author in (
            {"login": "reviewsensei"},
            {"login": "reviewsensei", "__typename": ""},
            {"login": "reviewsensei", "__typename": 123},
            {"login": "reviewsensei[bot]", "__typename": ""},
        ):
            with (
                self.subTest(bad_author=bad_author),
                self.assertRaisesRegex(
                    GitHubPublicationError,
                    "review thread App actor identity is unreadable",
                ),
            ):
                graphql_app_author(bad_author, "reviewsensei[bot]")

    def test_partial_decision_coverage_acceptance_and_non_resumable_hint(
        self,
    ) -> None:
        from review_sensei_github.v6_finding_targets import FindingTargets
        from review_sensei_github.v6_post_delivery import (
            _effective_coverage_flags,
            _PreparedReview,
            _publish_check_run,
        )

        from review_sensei.decision_provider import digest as decision_digest

        captured_checks: list[dict[str, Any]] = []

        class _NativeCheckStub:
            def reconcile(
                self, payload: dict[str, Any]
            ) -> tuple[int, str, tuple[str, ...]]:
                captured_checks.append(payload)
                return 9201, str(payload["conclusion"]), ()

        inv_sha = decision_digest([])

        def _dp(*, primary_complete: bool | None) -> dict[str, Any]:
            base: dict[str, Any] = {
                "schema_version": "1.2" if primary_complete is not None else "1.0",
                "status": "incomplete",
                "candidates": [
                    {
                        "candidate_id": "c0000",
                        "fingerprint": "a" * 64,
                        "status": "assessed",
                        "action": "human_review",
                        "verification": "not_requested",
                        "suspected_duplicate": False,
                        "assessments": {
                            "duplicate": "different_concern",
                            "evidence": "supported",
                            "kind": "behavioral_defect",
                            "next": "human_review",
                        },
                    }
                ],
                "calls": 1,
                "input_bytes": 100,
                "output_bytes": 50,
                "output_reserved": 0,
                "elapsed_ms": 10,
                "verification_called": False,
                "models": [],
                "provider": "cloud-ollama",
                "model": "clef",
                "policy_digest": "a" * 64,
                "input_sha256": decision_digest(
                    {"summary": "Reviewed code.", "comments": []}
                ),
                "inventory_sha256": inv_sha,
            }
            if primary_complete is not None:
                base.update(
                    head_sha=HEAD_A,
                    primary_complete=primary_complete,
                    candidate_inventory_changed=False,
                    partial_reasons=(
                        ["human_review_required"]
                        if primary_complete
                        else ["human_review_required", "primary_analysis_not_proven"]
                    ),
                    unprocessed_reasons={},
                )
            return base

        # 1. Non-resumable incomplete Decision (all candidates assessed, none unavailable):
        #    summary omits `review remaining` and recommends override + accept-coverage-uncertainty.
        partial_complete_primary = ReviewResult(
            summary="Reviewed code.",
            comments=(),
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="partial",
            decision_pass=_dp(primary_complete=True),
        )
        prepared_non_resumable = _PreparedReview(
            result=partial_complete_primary,
            targets=FindingTargets(()),
            has_envelope=True,
            inventory_sha256=inv_sha,
        )
        _, conclusion, _ = _publish_check_run(
            native=_NativeCheckStub(),  # type: ignore[arg-type]
            head_sha=HEAD_A,
            outcome_status="completed",
            recovery_outcome=None,
            configuration=_config_with_reviews("auto-approve"),
            review=prepared_non_resumable,
            maintainer_state=None,
        )
        self.assertEqual(conclusion, "action_required")
        summary = captured_checks[-1]["output"]["summary"]
        self.assertNotIn("@reviewsensei review remaining", summary)
        self.assertIn("@reviewsensei override <id> --reason", summary)
        self.assertIn("@reviewsensei accept-coverage-uncertainty --reason", summary)

        # 2. accept-coverage-uncertainty unlocks primary_complete=True incomplete Decision
        #    when zero blocking findings remain, while accept-media-uncertainty alone does not.
        cov_state = V6MaintainerState(
            head_sha=HEAD_A,
            accepted_coverage=(f"{HEAD_A}:{inv_sha}",),
        )
        media_state = V6MaintainerState(
            head_sha=HEAD_A,
            accepted_media=(f"{HEAD_A}:{inv_sha}",),
        )
        self.assertEqual(
            _effective_coverage_flags(
                partial_complete_primary,
                head_sha=HEAD_A,
                maintainer_state=cov_state,
                inventory_sha256=inv_sha,
            ),
            (True, False),
        )
        self.assertEqual(
            _effective_coverage_flags(
                partial_complete_primary,
                head_sha=HEAD_A,
                maintainer_state=media_state,
                inventory_sha256=inv_sha,
            ),
            (False, False),
        )
        gh_ok = _FakeGitHub()
        c_ok, _, _ = gh_ok.client()
        out_ok = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_ok,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-partial-dp-accepted",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-partial-dp-accepted"),
                github_effect_id=7200,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(
                    {
                        **_review_envelope(review_status="partial"),
                        "decision_pass": _dp(primary_complete=True),
                    },
                ),
            ),
            configuration=_config_with_reviews("auto-approve"),
            maintainer_state=cov_state,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertIsNotNone(out_ok.approval_review_id)

        # 3. Blocking finding still blocks approval even with accept-coverage-uncertainty.
        blocking_comment = ReviewComment(
            path="src/app.py", line=1, side="RIGHT", body="Real bug.", blocking=True
        )
        gh_blk = _FakeGitHub()
        c_blk, _, _ = gh_blk.client()
        blk_inv = decision_digest([blocking_comment.to_dict()])
        out_blk = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=c_blk,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id="op-partial-dp-blocking",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-partial-dp-blocking"),
                github_effect_id=7201,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(
                    {
                        **_review_envelope(
                            review_status="partial",
                            findings=[blocking_comment.to_dict()],
                        ),
                        "decision_pass": _dp(primary_complete=True),
                    },
                ),
            ),
            configuration=_config_with_reviews("auto-approve"),
            maintainer_state=V6MaintainerState(
                head_sha=HEAD_A, accepted_coverage=(f"{HEAD_A}:{blk_inv}",)
            ),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertIsNone(out_blk.approval_review_id)

        # 4. primary_complete=False and legacy receipt without primary_complete remain blocked.
        for pc in (False, None):
            with self.subTest(primary_complete=pc):
                unproven = ReviewResult(
                    summary="Reviewed code.",
                    comments=(),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    review_status="partial",
                    decision_pass=_dp(primary_complete=pc),
                )
                self.assertEqual(
                    _effective_coverage_flags(
                        unproven,
                        head_sha=HEAD_A,
                        maintainer_state=cov_state,
                        inventory_sha256=inv_sha,
                    ),
                    (False, False),
                )


if __name__ == "__main__":
    unittest.main()
