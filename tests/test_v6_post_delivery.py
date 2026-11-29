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
from review_sensei_github.publication import finding_marker
from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_post_delivery import run_v6_post_delivery
from review_sensei_github.v6_recovery_engine import (
    RecoveryCompleted,
    RecoveryHold,
    RecoveryPaused,
)
from review_sensei_github.v6_recovery_ledger import (
    AdvisoryProgressHint,
    CompletionReceiptRecord,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient
from review_sensei_github.v6_workflow_event import WorkflowOperation, analyze_mention

from review_sensei.configuration import (
    GitHubSection,
    ProductConfiguration,
    default_configuration,
)
from review_sensei.models import ConversationReply, ProviderResponse, ReviewResult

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
        "findings": findings or [],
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
        self.pr_user: dict[str, Any] = _human_user()
        self.reviews: list[dict[str, Any]] = []
        self.check_runs: list[dict[str, Any]] = []
        self.threads: list[dict[str, Any]] = []
        self.fail_check_status: int | None = None
        self.fail_threads_graphql: bool = False
        self._next_id = 500

    def handle_wf(self, call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
        method, path = call["method"], call["path"]
        if method == "GET" and path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}":
            return (
                200,
                {"X-RateLimit-Remaining": "999"},
                {
                    "state": "open",
                    "head": {"sha": HEAD_A},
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
                                "reviewThreads": {
                                    "nodes": [dict(t) for t in self.threads],
                                    "pageInfo": {
                                        "hasNextPage": False,
                                        "endCursor": None,
                                    },
                                }
                            }
                        }
                    }
                },
            )
        raise AssertionError(f"unexpected wf call: {call}")

    def handle_app(self, call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
        method, path, body = call["method"], call["path"], call.get("body") or {}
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

        for label, cfg, status, rec_out, expected_conclusion in cases:
            with self.subTest(label=label):
                gh = _FakeGitHub()
                client, _, app_tr = gh.client()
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
                    capabilities=("review_publish", "check_publish"),
                    outcome_status=status,
                    recovery_outcome=rec_out,
                    configuration=cfg,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                )
                self.assertEqual(out.check_conclusion, expected_conclusion)
                self.assertIsNotNone(out.check_run_id)
                self.assertEqual(len(gh.check_runs), 1)
                cr = gh.check_runs[0]
                self.assertEqual(cr["name"], REVIEW_CHECK_NAME)
                self.assertEqual(cr["external_id"], REVIEW_CHECK_EXTERNAL_ID)
                self.assertEqual(cr["conclusion"], expected_conclusion)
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
        )
        self.assertIsNone(out.check_run_id)
        self.assertIn("check_access_denied", out.diagnostics)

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
        out1 = run_v6_post_delivery(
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
        self.assertIsNotNone(out1.approval_review_id)
        self.assertEqual(len(gh.reviews), 1)
        self.assertEqual(gh.reviews[0]["state"], "APPROVED")

        out2 = run_v6_post_delivery(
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
        self.assertEqual(out2.approval_review_id, out1.approval_review_id)
        self.assertEqual(len(gh.reviews), 1)
        self.assertIn("approval_already_submitted", out2.diagnostics)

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
        gh.threads = [
            {
                "id": "THREAD-APP-OK",
                "isResolved": False,
                "comments": {
                    "nodes": [
                        {
                            "databaseId": 17,
                            "body": "Issue\n\n"
                            + finding_marker(
                                repository_id=REPO_ID,
                                pull_request=PR_NUMBER,
                                head_sha=HEAD_A,
                                base_sha=BASE_A,
                                result=_dummy_result(),
                                blocking=True,
                                fingerprint="1" * 64,
                            ),
                            "author": {"login": "reviewsensei", "__typename": "Bot"},
                        }
                    ]
                },
            },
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
        fp_target = "f" * 64
        gh_fp.threads = [
            {
                "id": "THREAD-FP-1",
                "isResolved": False,
                "comments": {
                    "nodes": [
                        {
                            "databaseId": 50,
                            "body": "Prior blocking finding\n\n"
                            + finding_marker(
                                repository_id=REPO_ID,
                                pull_request=PR_NUMBER,
                                head_sha=HEAD_A,
                                base_sha=BASE_A,
                                result=_dummy_result(),
                                blocking=True,
                                fingerprint=fp_target,
                            ),
                            "author": {"login": "reviewsensei", "__typename": "Bot"},
                        }
                    ]
                },
            }
        ]
        c_fp, _, _ = gh_fp.client()
        out_fp = run_v6_post_delivery(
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
            recovery_outcome=RecoveryCompleted(
                operation_id="op-fp",
                pr_head_sha=HEAD_A,
                receipt=_receipt("op-fp"),
                github_effect_id=7020,
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                published_payloads=(
                    _review_envelope(
                        review_status="complete",
                        resolved_fingerprints=[fp_target],
                    ),
                ),
            ),
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(out_fp.resolved_thread_ids, ("THREAD-FP-1",))
        self.assertTrue(gh_fp.threads[0]["isResolved"])
        self.assertEqual(out_fp.check_conclusion, "success")
        self.assertIsNotNone(out_fp.approval_review_id)
        self.assertEqual(gh_fp.reviews[0]["state"], "APPROVED")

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
                cfg = _config_with_reviews("auto-approve")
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


if __name__ == "__main__":
    unittest.main()
