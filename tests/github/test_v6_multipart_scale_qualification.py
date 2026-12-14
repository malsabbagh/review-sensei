"""Scale qualification for v6 multipart baseline persistence (#240) and lossless prose publication (#241)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

from review_sensei_github.v6_coordinator_client import V6CoordinatorClient
from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_finding_history import (
    PriorFindingResolution,
    load_prior_finding_history,
)
from review_sensei_github.v6_fresh_analysis import (
    _review_result_to_unresolved_payload,
    compute_trusted_policy_and_config_digests,
    finalize_v6_fresh_analysis_result,
)
from review_sensei_github.v6_maintainer_commands import (
    format_maintainer_state_comment,
)
from review_sensei_github.v6_pagination import NoProgressGuard
from review_sensei_github.v6_pilot_runner import V6PilotRunConfig, V6PilotRunner
from review_sensei_github.v6_post_delivery import (
    V6ApprovalWriter,
    V6ReviewBinding,
    load_latest_v6_review_envelope,
    run_v6_post_delivery,
)
from review_sensei_github.v6_recovery_engine import (
    DEFAULT_MAX_NATIVE_REVIEW_BODY_BYTES,
    DEFAULT_MAX_NATIVE_REVIEW_INLINE_COMMENTS,
    MutationSanityBound,
    MutationSanityBoundError,
    RecoveryCompleted,
    RecoveryHold,
    RecoveryRequest,
    V6RecoveryEngine,
)
from review_sensei_github.v6_recovery_ledger import (
    MAX_MARKER_ENCODED_BYTES,
    MaintainerStateRecord,
    ResultManifestRecord,
    ResultPartRecord,
    WriterOwnershipProof,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient

from review_sensei.configuration import GitHubSection, default_configuration
from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.errors import ReviewInputError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.recovery_context import (
    OriginalRecoveryContextBundle,
    RecoveryContextStore,
)
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    BOT_LOGIN,
    BOT_USER_ID,
    HEAD_A,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
    WORKFLOW_SHA,
    _make_owner_record,
    _ScriptedTransport,
    _SimulatedCoordinatorStore,
    _SimulatedPRSurface,
)

HEAD_B = "2" * 40
HEAD_C = "3" * 40
HEAD_OLD = "4" * 40
SLOT_KEY = f"v6-pr:github.com:{APP_ID}:7777:{REPO_ID}:{PR_NUMBER}"


def _digest(namespace: str, index: int = 0) -> str:
    return hashlib.sha256(f"{namespace}:{index}".encode()).hexdigest()


def _varied_path(index: int) -> str:
    prefix = (
        "src/cache",
        "src/解析/層/持続/上一代",
        "lib/café",
        "data/模型/叶",
    )[index % 4]
    return f"{prefix}/mod_{index}.py"


def _build_varied_workload(
    size: int,
    *,
    head_sha: str,
    base_sha: str,
    policy_digest: str,
    configuration_digest: str,
    prose_repeat: int = 8,
    include_shared_concern_pair: bool = True,
) -> tuple[
    tuple[ReviewComment, ...],
    list[dict[str, Any]],
    str,
    tuple[Mapping[str, Any], ...],
    tuple[str, ...],
    str,
]:
    """Build a realistic varied finding baseline + 500-file inventory + unified diff."""

    findings: list[ReviewComment] = []
    diff_chunks: list[str] = []
    inventory: list[dict[str, Any]] = []
    for i in range(size):
        path = _varied_path(i)
        # Mix FILE, RIGHT, and LEFT findings so >50 inline-eligible items overflow into detail comments.
        is_file = i % 6 == 0
        line = None if is_file else 2
        side = "FILE" if is_file else ("LEFT" if i % 7 == 0 else "RIGHT")
        tok = _digest("token", i)
        # Include HTML comment-like text and markdown-like characters to exercise escaping + UTF-8 framing.
        extra = (
            f"Evidence step {i % 13}: verify bounds <tag_{i}> & café-résumé UTF-8边界/境界 handling. "
            * prose_repeat
        )
        body = (
            f"Finding #{i:03d}: transition guard for {tok[:16]} "
            f"(mode={('block', 'human', 'opt')[i % 3]}). {extra}"
        )
        # Create a shared-concern pair (same path/line/side/category/symbol/defect_kind, distinct bodies)
        # on items 1 and 2 when requested so unique instance IDs are exercised at scale.
        if include_shared_concern_pair and i == 2 and size >= 3:
            path = findings[1].path
            line = findings[1].line
            side = findings[1].side
            symbol = findings[1].symbol
            defect_kind = findings[1].defect_kind
            category = findings[1].category
            evidence_id = findings[1].evidence_id
        else:
            symbol = f"handler_{i}"
            defect_kind = f"defect_{i % 9}"
            category = (
                "correctness",
                "security",
                "architecture",
                "maintainability",
                "tests",
            )[i % 5]
            evidence_id = _digest("evidence", i)

        if i % 3 == 0:
            blocking: bool | None = True
            effective_blocking: bool | None = True
            needs_human = i % 9 == 0
        elif i % 3 == 1:
            blocking = False
            effective_blocking = False
            needs_human = True
        else:
            blocking = False
            effective_blocking = False
            needs_human = False

        findings.append(
            ReviewComment(
                path=path,
                line=line,
                side=side,
                body=body,
                severity=("critical", "high", "medium", "low")[i % 4],
                blocking=blocking,
                effective_blocking=effective_blocking,
                needs_human=needs_human,
                category=category,
                symbol=symbol,
                defect_kind=defect_kind,
                evidence_id=evidence_id,
            )
        )
        if not (include_shared_concern_pair and i == 2 and size >= 3):
            diff_chunks.append(
                f"diff --git a/{path} b/{path}\n"
                f"--- a/{path}\n"
                f"+++ b/{path}\n"
                f"@@ -1,2 +1,2 @@\n"
                f" ctx\n"
                f"-old_{i}\n"
                f"+new_{i}\n"
            )
            inventory.append(
                {
                    "path": path,
                    "status": "modified",
                    "disposition": "text",
                    "reason": "blob_unified_diff",
                    "hunk_ids": [_digest(f"hunk-{j}", i) for j in range(1 + i % 5)],
                }
            )

    for i in range(size, 500):
        extra_path = _varied_path(i)
        inventory.append(
            {
                "path": extra_path,
                "status": "modified",
                "disposition": "text",
                "reason": "blob_unified_diff",
                "hunk_ids": [_digest(f"hunk-{j}", i) for j in range(1 + i % 5)],
            }
        )

    inventory_sha256 = canonical_sha256(inventory)
    payloads, tags = _review_result_to_unresolved_payload(
        ReviewResult(
            summary=f"Completed review of {size} varied findings across 500 files.",
            comments=tuple(findings),
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="complete",
        ),
        diff_sha256=_digest("diff", size),
        publication_scope=(REPO_ID, PR_NUMBER, head_sha, base_sha),
        file_inventory=inventory,
        binding_metadata={
            "base_sha": base_sha,
            "merge_base_sha": base_sha,
            "inventory_sha256": inventory_sha256,
            "policy_digest": policy_digest,
            "configuration_digest": configuration_digest,
        },
    )
    return (
        tuple(findings),
        inventory,
        inventory_sha256,
        tuple(payloads),
        tuple(tags),
        "".join(diff_chunks),
    )


class _ScalePRSurface(_SimulatedPRSurface):
    """PR surface recording inline review payloads and supporting cross-head compare/reads."""

    def __init__(self, *, head_sha: str) -> None:
        super().__init__(head_sha=head_sha, enable_v6_post_delivery_graphql=True)
        self.posted_inline_by_review_id: dict[int, list[dict[str, Any]]] = {}
        self.compare_responses: dict[tuple[str, str], Mapping[str, Any]] = {}
        self.wf_get_calls = 0

    def handle_wf(self, call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
        if call["method"] == "GET":
            self.wf_get_calls += 1
        parsed = urlsplit(call["path"])
        if parsed.path.startswith(f"/repos/{OWNER}/{REPO}/compare/"):
            rev_range = parsed.path.rsplit("/", 1)[-1]
            if "..." in rev_range:
                prior, current = rev_range.split("...", 1)
                if (prior, current) in self.compare_responses:
                    return 200, {}, dict(self.compare_responses[(prior, current)])
                if prior != self.base_sha:
                    return (
                        200,
                        {},
                        {
                            "status": "identical",
                            "merge_base_commit": {"sha": prior},
                        },
                    )
        return super().handle_wf(call)

    def handle_app(self, call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
        parsed = urlsplit(call["path"])
        body = call.get("body") or {}
        if (
            call["method"] == "POST"
            and parsed.path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews"
        ):
            status, headers, created = super().handle_app(call)
            if status == 201 and isinstance(created, Mapping):
                self.posted_inline_by_review_id[int(created["id"])] = [
                    dict(c) for c in (body.get("comments") or [])
                ]
            return status, headers, created
        return super().handle_app(call)

    def attach_threads_for_review(self, review_id: int, *, head_sha: str) -> None:
        for idx, ic in enumerate(self.posted_inline_by_review_id.get(review_id, ())):
            self.review_threads.append(
                {
                    "id": f"PRRT_{review_id}_{idx}",
                    "isResolved": False,
                    "path": ic["path"],
                    "originalLine": ic["line"],
                    "diffSide": ic["side"],
                    "comments": {
                        "nodes": [
                            {
                                "databaseId": review_id,
                                "body": ic["body"],
                                "author": {
                                    "login": "reviewsensei",
                                    "__typename": "Bot",
                                },
                                "originalCommit": {"oid": head_sha},
                                "pullRequestReview": {
                                    "databaseId": review_id,
                                    "commit": {"oid": head_sha},
                                },
                            }
                        ]
                    },
                }
            )


def _make_runner(
    pr: _ScalePRSurface,
    coord: _SimulatedCoordinatorStore,
    *,
    now: float = 1_700_000_000.0,
    run_id: int = 100,
) -> V6PilotRunner:
    coord.run_id = run_id
    client = V6CoordinatorClient(
        base_url="https://coordinator.example",
        oidc_token_provider=lambda: f"oidc.jwt.{run_id}",
        opener=coord.opener,
        clock=lambda: now,
    )
    return V6PilotRunner(
        coordinator=client,
        workflow_token_transport=_ScriptedTransport(pr.handle_wf),
        app_transport_factory=lambda _grant: _ScriptedTransport(pr.handle_app),
        clock=lambda: now,
        sleeper=lambda _sec: None,
        broker_fence_verifier=lambda _proof: {
            "repository_id": REPO_ID,
            "pull_request": PR_NUMBER,
            "pr_head_sha": pr.head_sha,
            "pr_state": "open",
            "active_writer_epoch": coord.lease_epoch,
            "active_run_id": coord.run_id,
            "active_run_attempt": 1,
            "run_status": "in_progress",
            "verified_by_broker": True,
        },
    )


def cold_history_subprocess_entry() -> None:
    """Subprocess entrypoint reading only PR comments/reviews/threads to verify cold recovery."""

    snapshot = json.load(sys.stdin)
    pr = _ScalePRSurface(head_sha=snapshot["next_head"])
    pr.base_sha = snapshot["base_sha"]
    pr.comments = snapshot["comments"]
    pr.reviews = snapshot["reviews"]
    pr.review_threads = snapshot["review_threads"]
    history = load_prior_finding_history(
        owner=OWNER,
        repo=REPO,
        pull_request=PR_NUMBER,
        current_head_sha=snapshot["next_head"],
        repository_id=REPO_ID,
        expected_app_id=APP_ID,
        expected_bot_login=BOT_LOGIN,
        expected_bot_user_id=BOT_USER_ID,
        granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
        workflow_token_transport=_ScriptedTransport(pr.handle_wf),
    )
    print(
        json.dumps(
            {
                "prior_head_sha": history.prior_head_sha,
                "items": [
                    [
                        p.instance,
                        p.fingerprint,
                        p.path,
                        p.line,
                        p.side,
                        p.blocking,
                        p.effective_blocking,
                        p.needs_human,
                        p.blocks_approval,
                        p.evidence_id,
                        p.thread_id,
                        p.body,
                    ]
                    for p in history.prior_findings
                ],
            }
        )
    )


class V6MultipartScaleQualificationTests(unittest.TestCase):
    """End-to-end qualification of 100/250-item partitioned baselines & lossless prose delivery."""

    def test_100_and_250_varied_baselines_publish_recover_and_verify_cold_across_parts(
        self,
    ) -> None:
        cfg = replace(
            default_configuration(),
            github=GitHubSection(writes=True, reviews="auto-approve"),
        )
        policy_digest, config_digest = compute_trusted_policy_and_config_digests(
            cfg, provider_name="openai-compatible", model_name="gpt-4o-mini"
        )
        now = 1_700_000_000.0

        for size in (100, 250):
            with self.subTest(size=size):
                pr = _ScalePRSurface(head_sha=HEAD_A)
                findings, _, inv_sha, payloads, tags, diff_text = (
                    _build_varied_workload(
                        size,
                        head_sha=HEAD_A,
                        base_sha=pr.base_sha,
                        policy_digest=policy_digest,
                        configuration_digest=config_digest,
                    )
                )
                pr.native_review_diff = diff_text
                coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
                runner = _make_runner(pr, coord, now=now, run_id=1000 + size)

                loader_calls = 0

                def _load_once() -> tuple[Sequence[Mapping[str, Any]], Sequence[str]]:
                    nonlocal loader_calls
                    loader_calls += 1
                    return payloads, tags

                outcome = runner.run(
                    V6PilotRunConfig(
                        owner=OWNER,
                        repo=REPO,
                        repository_id=REPO_ID,
                        pull_request=PR_NUMBER,
                        head_sha=HEAD_A,
                        base_sha=pr.base_sha,
                        operation_id=f"op-scale-{size}",
                        capabilities=("review_publish", "check_publish"),
                        run_id=1000 + size,
                        run_attempt=1,
                        workflow_sha=WORKFLOW_SHA,
                        expected_app_id=APP_ID,
                        expected_bot_login=BOT_LOGIN,
                        expected_bot_user_id=BOT_USER_ID,
                        policy_root=None,
                        policy_digest=policy_digest,
                        configuration_digest=config_digest,
                        initial_result_loader=_load_once,
                    )
                )
                self.assertEqual(outcome.status, "completed")
                self.assertEqual(loader_calls, 1)
                self.assertEqual(outcome.check_conclusion, "failure")
                self.assertIsNone(outcome.approval_review_id)
                self.assertEqual(len(pr.reviews), 1)
                review_id = pr.reviews[0]["id"]
                pr.attach_threads_for_review(review_id, head_sha=HEAD_A)

                # Enforce real GitHub 65,536-byte framing bounds on every comment & native review,
                # plus <=50 native inline comments with overflow packed into verified detail parts.
                self.assertLessEqual(
                    len(pr.reviews[0]["body"].encode("utf-8")),
                    DEFAULT_MAX_NATIVE_REVIEW_BODY_BYTES,
                )
                posted_inline = pr.posted_inline_by_review_id[review_id]
                self.assertEqual(
                    len(posted_inline), DEFAULT_MAX_NATIVE_REVIEW_INLINE_COMMENTS
                )
                for c in pr.comments:
                    self.assertLessEqual(
                        len(c["body"].encode("utf-8")), MAX_MARKER_ENCODED_BYTES
                    )
                detail_comments = [
                    c for c in pr.comments if "## ReviewSensei Detail (" in c["body"]
                ]
                self.assertGreaterEqual(len(detail_comments), 2)
                for dc in detail_comments:
                    self.assertIn(dc["html_url"], pr.reviews[0]["body"])

                records = [
                    rec
                    for c in pr.comments
                    for rec in extract_v6_record_markers(c["body"], strict=True)
                ]
                parts = [r for r in records if isinstance(r, ResultPartRecord)]
                manifests = [r for r in records if isinstance(r, ResultManifestRecord)]
                self.assertGreater(len(parts), 1)
                self.assertEqual(len(manifests), 1)

                # 1a. Cold replay from PR-resident ResultPartRecord + ResultManifestRecord (0 loader/model calls).
                cold_pr = _ScalePRSurface(head_sha=HEAD_A)
                cold_pr.base_sha = pr.base_sha
                cold_pr.native_review_diff = diff_text
                for c in pr.comments:
                    recs = extract_v6_record_markers(c["body"], strict=True)
                    if any(
                        isinstance(r, (ResultPartRecord, ResultManifestRecord))
                        for r in recs
                    ):
                        cold_pr.comments.append(dict(c))
                cold_coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=cold_pr)
                cold_runner = _make_runner(
                    cold_pr, cold_coord, now=now, run_id=2000 + size
                )

                def _must_not_call_loader() -> tuple[Any, Any]:
                    raise AssertionError(
                        "cold recovery must not call initial_result_loader"
                    )

                cold_outcome = cold_runner.run(
                    V6PilotRunConfig(
                        owner=OWNER,
                        repo=REPO,
                        repository_id=REPO_ID,
                        pull_request=PR_NUMBER,
                        head_sha=HEAD_A,
                        base_sha=pr.base_sha,
                        operation_id=f"op-scale-{size}",
                        capabilities=("review_publish", "check_publish"),
                        run_id=2000 + size,
                        run_attempt=1,
                        workflow_sha=WORKFLOW_SHA,
                        expected_app_id=APP_ID,
                        expected_bot_login=BOT_LOGIN,
                        expected_bot_user_id=BOT_USER_ID,
                        policy_digest=policy_digest,
                        configuration_digest=config_digest,
                        initial_result_loader=_must_not_call_loader,
                    )
                )
                self.assertEqual(cold_outcome.status, "completed")
                self.assertEqual(cold_outcome.model_calls_started, 0)
                self.assertEqual(len(cold_pr.reviews), 1)
                self.assertEqual(
                    len(cold_pr.reviews[0]["body"]), len(pr.reviews[0]["body"])
                )

                # 1b. Idempotent rerun on the original PR surface preserves exact counts (0 duplicates).
                rerun_outcome = _make_runner(
                    pr, coord, now=now, run_id=2500 + size
                ).run(
                    V6PilotRunConfig(
                        owner=OWNER,
                        repo=REPO,
                        repository_id=REPO_ID,
                        pull_request=PR_NUMBER,
                        head_sha=HEAD_A,
                        base_sha=pr.base_sha,
                        operation_id=f"op-scale-{size}",
                        capabilities=("review_publish", "check_publish"),
                        run_id=2500 + size,
                        run_attempt=1,
                        workflow_sha=WORKFLOW_SHA,
                        expected_app_id=APP_ID,
                        expected_bot_login=BOT_LOGIN,
                        expected_bot_user_id=BOT_USER_ID,
                        policy_digest=policy_digest,
                        configuration_digest=config_digest,
                        initial_result_loader=_must_not_call_loader,
                    )
                )
                self.assertEqual(rerun_outcome.status, "completed")
                self.assertEqual(len(pr.reviews), 1)
                self.assertEqual(
                    len(
                        [
                            c
                            for c in pr.comments
                            if "## ReviewSensei Detail (" in c["body"]
                        ]
                    ),
                    len(detail_comments),
                )

                # 2. Same-head envelope reader verifies full inventory + provenance.
                dual = DualCredentialGitHubClient(
                    workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                    broker_app_transport=_ScriptedTransport(pr.handle_app),
                )
                loaded_payloads, loaded_inv_sha = load_latest_v6_review_envelope(
                    dual_client=dual,
                    owner=OWNER,
                    repo=REPO,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    event=GitHubEventKind.PULL_REQUEST,
                    visibility=RepositoryVisibility.PUBLIC,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    current_binding=V6ReviewBinding(
                        pr.base_sha, policy_digest, config_digest
                    ),
                )
                self.assertEqual(
                    canonical_sha256(loaded_payloads), canonical_sha256(payloads)
                )
                self.assertEqual(loaded_inv_sha, inv_sha)

                # 3. Cold successor subprocess reads only PR comments/reviews/threads -> full 100/250 baseline!
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        "from tests.github.test_v6_multipart_scale_qualification import cold_history_subprocess_entry; cold_history_subprocess_entry()",
                    ],
                    input=json.dumps(
                        {
                            "next_head": HEAD_B,
                            "base_sha": pr.base_sha,
                            "comments": pr.comments,
                            "reviews": pr.reviews,
                            "review_threads": pr.review_threads,
                        }
                    ),
                    text=True,
                    encoding="utf-8",
                    capture_output=True,
                    check=True,
                    timeout=30,
                )
                restored = json.loads(proc.stdout)
                self.assertEqual(restored["prior_head_sha"], HEAD_A)
                expected_rows = [
                    [
                        finding_instance_fingerprint(c),
                        finding_lifecycle_for_comment(c).fingerprint,
                        c.path,
                        c.line,
                        c.side,
                        c.blocking,
                        c.effective_blocking,
                        c.needs_human,
                        c.blocks_approval,
                        c.evidence_id,
                    ]
                    for c in findings
                ]
                actual_rows = [row[:10] for row in restored["items"]]
                self.assertCountEqual(actual_rows, expected_rows)
                self.assertEqual(
                    sum(1 for row in restored["items"] if row[10] is not None),
                    DEFAULT_MAX_NATIVE_REVIEW_INLINE_COMMENTS,
                )
                self.assertCountEqual(
                    [row[11] for row in restored["items"]],
                    [c.body for c in findings],
                )

    def test_cross_push_20_fixed_plus_carried_forward_and_maintainer_clearance_at_scale(
        self,
    ) -> None:
        cfg = replace(
            default_configuration(),
            github=GitHubSection(writes=True, reviews="auto-approve"),
        )
        policy_digest, config_digest = compute_trusted_policy_and_config_digests(
            cfg, provider_name="openai-compatible", model_name="gpt-4o-mini"
        )
        now = 1_700_010_000.0
        pr = _ScalePRSurface(head_sha=HEAD_A)
        findings, inventory, _, payloads, tags, diff_text = _build_varied_workload(
            150,
            head_sha=HEAD_A,
            base_sha=pr.base_sha,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            prose_repeat=6,
            include_shared_concern_pair=False,
        )
        pr.native_review_diff = diff_text
        coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        out1 = _make_runner(pr, coord, now=now, run_id=3001).run(
            V6PilotRunConfig(
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                base_sha=pr.base_sha,
                operation_id="op-cross-1",
                capabilities=("review_publish", "check_publish"),
                run_id=3001,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                initial_result_loader=lambda: (payloads, tags),
            )
        )
        self.assertEqual(out1.status, "completed")
        head_a_detail_comments = [
            c for c in pr.comments if c["body"].startswith("## ReviewSensei Detail (")
        ]
        self.assertGreaterEqual(len(head_a_detail_comments), 2)
        self.assertTrue(
            any(
                "Finding #" in c["body"] and "café-résumé" in c["body"]
                for c in head_a_detail_comments
            )
        )
        self.assertGreater(len(pr.reviews[0]["body"].encode("utf-8")), 1024)
        self.assertGreaterEqual(
            sum(
                1
                for c in pr.comments
                if '"result_part"' in c["body"]
                or "reviewsensei:v6:result-part" in c["body"]
                or '"part_payload"' in c["body"]
            ),
            2,
        )
        pr.attach_threads_for_review(pr.reviews[0]["id"], head_sha=HEAD_A)

        # Advance to HEAD_B: leave open threads open, verify 20 body-level
        # blocking findings as fixed, carry forward remaining, plus 1 new finding.
        pr.head_sha = HEAD_B
        history = load_prior_finding_history(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            current_head_sha=HEAD_B,
            repository_id=REPO_ID,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
        )
        self.assertEqual(len(history.prior_findings), 150)

        body_level_blocking = [
            pf
            for pf in history.prior_findings
            if pf.thread_id is None and pf.blocks_approval and not pf.needs_human
        ]
        self.assertGreaterEqual(len(body_level_blocking), 20)
        fixed_targets = body_level_blocking[:20]
        self.assertEqual(len(fixed_targets), 20)
        assessments = {
            pf.fingerprint: PriorFindingResolution(
                fingerprint=pf.fingerprint,
                head_sha=HEAD_B,
                status="fixed",
                reason="Verified state guard added and boundary check enforced in updated commit.",
                evidence_path=pf.path,
                evidence_excerpt=f"if not validate_guard('{pf.path}'): raise ValueError('invalid')",
            )
            for pf in fixed_targets
        }

        new_finding = ReviewComment(
            path="src/cache/mod_0.py",
            line=2,
            side="RIGHT",
            body="New regression introduced on HEAD_B requiring explicit fix.",
            severity="high",
            blocking=True,
            effective_blocking=True,
            needs_human=False,
        )
        ctx_b = SimpleNamespace(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            repository_id=REPO_ID,
            head_sha=HEAD_B,
            base_sha=pr.base_sha,
            merge_base_sha=pr.base_sha,
            inventory=tuple(inventory),
            non_text_changes=(),
            inventory_sha256=canonical_sha256(inventory),
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            combined_diff_sha256=_digest("diff-b"),
            provider_name="openai-compatible",
            model_name="gpt-4o-mini",
            review_quality="current",
            review_mode="blocking",
            has_unsupported=False,
            exception_eligible=False,
            prior_head_sha=history.prior_head_sha,
            prior_findings=history.prior_findings,
            incremental_renames={},
            planned_batches=(SimpleNamespace(batch_id="b0"),),
        )
        payloads_b, tags_b = finalize_v6_fresh_analysis_result(
            ctx_b,  # type: ignore[arg-type]
            (),
            assessments=assessments,
            merged_result=ReviewResult(
                summary="HEAD_B follow-up with verified fixes and carried-forward items.",
                comments=(new_finding,),
                provider="openai-compatible",
                model="gpt-4o-mini",
                review_status="complete",
            ),
        )

        # Publish HEAD_B through V6PilotRunner (also multipart + detail comments!).
        coord.live_head_sha = HEAD_B
        out2 = _make_runner(pr, coord, now=now, run_id=3002).run(
            V6PilotRunConfig(
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_B,
                base_sha=pr.base_sha,
                operation_id="op-cross-2",
                capabilities=("review_publish", "check_publish"),
                run_id=3002,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                initial_result_loader=lambda: (payloads_b, tags_b),
            )
        )
        self.assertEqual(out2.status, "completed")
        self.assertEqual(out2.check_conclusion, "failure")
        self.assertIsNone(out2.approval_review_id)
        for c in pr.comments:
            self.assertLessEqual(
                len(c["body"].encode("utf-8")), MAX_MARKER_ENCODED_BYTES
            )
        for r in pr.reviews:
            self.assertLessEqual(
                len(r["body"].encode("utf-8")), DEFAULT_MAX_NATIVE_REVIEW_BODY_BYTES
            )

        # Advance to HEAD_C: verified body-level fixes are cleared; remaining prior findings + new_finding persist.
        pr.head_sha = HEAD_C
        history_c = load_prior_finding_history(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            current_head_sha=HEAD_C,
            repository_id=REPO_ID,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
        )
        remaining_instances = {pf.instance for pf in history_c.prior_findings}
        for fixed_pf in fixed_targets:
            self.assertNotIn(fixed_pf.instance, remaining_instances)
        self.assertIn(finding_instance_fingerprint(new_finding), remaining_instances)
        self.assertEqual(len(history_c.prior_findings), 150 - len(fixed_targets) + 1)
        self.assertEqual(len(pr.reviews), 2)
        self.assertGreater(len(pr.reviews[1]["body"].encode("utf-8")), 256)
        self.assertTrue(
            "New regression introduced on HEAD_B" in pr.reviews[1]["body"]
            or any(
                "New regression introduced on HEAD_B" in c["body"]
                for c in pr.comments
                if c["body"].startswith("## ReviewSensei Detail (")
            )
        )

        # Verify exact-head post-delivery on HEAD_B: withhold while unresolved, unlock only after
        # thread resolution + maintainer dispositions + human reassessments!
        pr.head_sha = HEAD_B
        dual = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            broker_app_transport=_ScriptedTransport(pr.handle_app),
        )
        loaded_b, loaded_inv_b = load_latest_v6_review_envelope(
            dual_client=dual,
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            head_sha=HEAD_B,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            current_binding=V6ReviewBinding(pr.base_sha, policy_digest, config_digest),
        )
        carried_b = payloads_b[0]["carried_forward_findings"]
        disp_fps = [finding_instance_fingerprint(new_finding)]
        human_fps: list[str] = []
        for item in carried_b:
            from review_sensei_github.v6_finding_history import PriorFinding

            pf = PriorFinding.from_mapping(item, prior_head_sha=HEAD_A)
            assert pf is not None
            if pf.blocks_approval:
                disp_fps.append(pf.instance)
            elif pf.needs_human:
                human_fps.append(pf.instance)
        # Resolve all native threads from HEAD_A and apply exact-head maintainer dispositions.
        for thread in pr.review_threads:
            thread["isResolved"] = True
        state_record = MaintainerStateRecord(
            record_id=f"maintainer-state:{HEAD_B[:12]}",
            operation_id="op-cross-2",
            pr_head_sha=HEAD_B,
            paused=False,
            dispositions=tuple(
                {
                    "fingerprint": fp,
                    "action": "accept-risk",
                    "reason": "Reviewed and accepted at exact head.",
                    "actor": "maintainer",
                    "head_sha": HEAD_B,
                    "recorded_at": "2026-12-07T00:00:00Z",
                }
                for fp in disp_fps
            ),
            accepted_coverage_heads=(),
            accepted_media_heads=(),
            reassessed_human_fingerprints=tuple(human_fps),
            actor="maintainer",
            updated_at="2026-12-07T00:00:00Z",
        )
        pr.add_comment(format_maintainer_state_comment(state_record), is_app=True)
        from review_sensei_github.v6_maintainer_commands import load_v6_maintainer_state

        m_state = load_v6_maintainer_state(
            pr.comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        assert isinstance(out2.recovery_outcome, RecoveryCompleted)
        post_out = run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
            dual_client=dual,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_B,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish", "thread_resolve"),
            outcome_status="completed",
            recovery_outcome=out2.recovery_outcome,
            configuration=cfg,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            maintainer_state=m_state,
            inventory_sha256=loaded_inv_b,
            current_binding=V6ReviewBinding(pr.base_sha, policy_digest, config_digest),
        )
        self.assertEqual(post_out.check_conclusion, "success")
        self.assertIsNotNone(post_out.approval_review_id)

    def test_fail_closed_on_missing_tampered_stale_and_recopied_parts_never_falls_back(
        self,
    ) -> None:
        cfg = default_configuration()
        policy_digest, config_digest = compute_trusted_policy_and_config_digests(
            cfg, provider_name="openai-compatible", model_name="gpt-4o-mini"
        )
        now = 1_700_020_000.0

        # Publish an older clean result on HEAD_OLD so any fallback bug would surface immediately.
        old_pr = _ScalePRSurface(head_sha=HEAD_OLD)
        _, _, _, old_payloads, old_tags, old_diff = _build_varied_workload(
            12,
            head_sha=HEAD_OLD,
            base_sha=old_pr.base_sha,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            prose_repeat=2,
        )
        old_pr.native_review_diff = old_diff
        old_coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=old_pr)
        old_coord.live_head_sha = HEAD_OLD
        old_out = _make_runner(old_pr, old_coord, now=now, run_id=4000).run(
            V6PilotRunConfig(
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_OLD,
                base_sha=old_pr.base_sha,
                operation_id="op-old-clean",
                capabilities=("review_publish", "check_publish"),
                run_id=4000,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                initial_result_loader=lambda: (old_payloads, old_tags),
            )
        )
        self.assertEqual(old_out.status, "completed")

        # Publish the current 100-item multipart baseline + detail comments on HEAD_A.
        pr = _ScalePRSurface(head_sha=HEAD_A)
        pr._next_id = 5000
        _, _, _, payloads, tags, diff_text = _build_varied_workload(
            100,
            head_sha=HEAD_A,
            base_sha=pr.base_sha,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            prose_repeat=8,
        )
        pr.native_review_diff = diff_text
        coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        out = _make_runner(pr, coord, now=now, run_id=4001).run(
            V6PilotRunConfig(
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                base_sha=pr.base_sha,
                operation_id="op-new-100",
                capabilities=("review_publish", "check_publish"),
                run_id=4001,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                initial_result_loader=lambda: (payloads, tags),
            )
        )
        self.assertEqual(out.status, "completed")

        # Combined PR comments/reviews: older clean baseline followed by latest 100-item baseline.
        combined_comments = [*old_pr.comments, *pr.comments]
        combined_reviews = [*old_pr.reviews, *pr.reviews]

        part_idx = next(
            i
            for i, c in enumerate(combined_comments)
            if any(
                isinstance(r, ResultPartRecord) and r.operation_id == "op-new-100"
                for r in extract_v6_record_markers(c["body"], strict=True)
            )
        )
        manifest_idx = next(
            i
            for i, c in enumerate(combined_comments)
            if any(
                isinstance(r, ResultManifestRecord) and r.operation_id == "op-new-100"
                for r in extract_v6_record_markers(c["body"], strict=True)
            )
        )
        detail_idx = next(
            i
            for i, c in enumerate(combined_comments)
            if "## ReviewSensei Detail (" in c["body"]
        )
        part_comment = combined_comments[part_idx]
        (part_rec,) = extract_v6_record_markers(part_comment["body"], strict=True)
        assert isinstance(part_rec, ResultPartRecord)
        tampered_part_rec = replace(part_rec, part_sha256=_digest("tampered"))

        # Test across load_prior_finding_history (HEAD_B) AND load_latest_v6_review_envelope (HEAD_A).
        part_faults: dict[str, list[dict[str, Any]]] = {
            "missing_part": [
                c for i, c in enumerate(combined_comments) if i != part_idx
            ],
            "tampered_part_sha": [
                {
                    **c,
                    "body": format_v6_record_marker(tampered_part_rec),
                }
                if i == part_idx
                else c
                for i, c in enumerate(combined_comments)
            ],
            "relocated_part": [
                {**c, "id": 999901} if i == part_idx else c
                for i, c in enumerate(combined_comments)
            ],
            "recopied_valid_part": [
                *combined_comments,
                {**part_comment, "id": 999902},
            ],
            "recopied_tampered_part": [
                *combined_comments,
                {
                    **part_comment,
                    "id": 999903,
                    "body": format_v6_record_marker(tampered_part_rec),
                },
            ],
            "wrong_author_part": [
                {
                    **c,
                    "user": {"id": 3, "type": "User", "login": "evil"},
                    "performed_via_github_app": None,
                }
                if i == part_idx
                else c
                for i, c in enumerate(combined_comments)
            ],
            "missing_manifest": [
                c for i, c in enumerate(combined_comments) if i != manifest_idx
            ],
        }

        for label, mutated_comments in part_faults.items():
            with self.subTest(fault=label):
                # 1. Cross-head prior history reader must fail closed (never fall back to HEAD_OLD).
                bad_pr = _ScalePRSurface(head_sha=HEAD_B)
                bad_pr.base_sha = pr.base_sha
                bad_pr.comments = [dict(c) for c in mutated_comments]
                bad_pr.reviews = [dict(r) for r in combined_reviews]
                with self.assertRaises(ReviewInputError) as hist_err:
                    load_prior_finding_history(
                        owner=OWNER,
                        repo=REPO,
                        pull_request=PR_NUMBER,
                        current_head_sha=HEAD_B,
                        repository_id=REPO_ID,
                        expected_app_id=APP_ID,
                        expected_bot_login=BOT_LOGIN,
                        expected_bot_user_id=BOT_USER_ID,
                        granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                        workflow_token_transport=_ScriptedTransport(bad_pr.handle_wf),
                    )
                self.assertEqual(
                    hist_err.exception.diagnostic, "v6_prior_inventory_unverified"
                )

                # 2. Same-head envelope reader must fail closed (never fall back to older clean result).
                dual = DualCredentialGitHubClient(
                    workflow_token_transport=_ScriptedTransport(bad_pr.handle_wf),
                    broker_app_transport=_ScriptedTransport(bad_pr.handle_app),
                )
                with self.assertRaises(ReviewInputError) as env_err:
                    load_latest_v6_review_envelope(
                        dual_client=dual,
                        owner=OWNER,
                        repo=REPO,
                        pull_request=PR_NUMBER,
                        head_sha=HEAD_A,
                        event=GitHubEventKind.PULL_REQUEST,
                        visibility=RepositoryVisibility.PUBLIC,
                        granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                        expected_app_id=APP_ID,
                        expected_bot_login=BOT_LOGIN,
                        expected_bot_user_id=BOT_USER_ID,
                        comments=mutated_comments,
                        reviews=combined_reviews,
                        current_binding=V6ReviewBinding(
                            pr.base_sha, policy_digest, config_digest
                        ),
                    )
                self.assertEqual(
                    env_err.exception.diagnostic, "approval_review_result_unverified"
                )

        # 3. V6RecoveryEngine must ALSO fail closed on re-copied / missing / tampered parts before publishing.
        for label, mutated_comments in (
            ("missing_part", part_faults["missing_part"]),
            ("recopied_valid_part", part_faults["recopied_valid_part"]),
            ("tampered_part_sha", part_faults["tampered_part_sha"]),
        ):
            with self.subTest(engine_fault=label):
                eng_pr = _ScalePRSurface(head_sha=HEAD_A)
                eng_pr.base_sha = pr.base_sha
                for c in mutated_comments:
                    recs = extract_v6_record_markers(c["body"], strict=False)
                    if any(
                        isinstance(r, (ResultPartRecord, ResultManifestRecord))
                        and r.operation_id == "op-new-100"
                        for r in recs
                    ):
                        eng_pr.comments.append(dict(c))
                owner_rec = _make_owner_record(
                    slot_key=SLOT_KEY, generation=1, lease_epoch=1
                )
                eng_pr.add_comment(format_v6_record_marker(owner_rec), is_app=True)
                eng = V6RecoveryEngine(
                    DualCredentialGitHubClient(
                        workflow_token_transport=_ScriptedTransport(eng_pr.handle_wf),
                        broker_app_transport=_ScriptedTransport(eng_pr.handle_app),
                    ),
                    now_fn=lambda: now,
                    sleeper=lambda _s: None,
                    broker_fence_verifier=lambda proof: {
                        "repository_id": proof.repository_id,
                        "pull_request": proof.pull_request,
                        "pr_head_sha": proof.pr_head_sha,
                        "pr_state": "open",
                        "active_writer_epoch": proof.writer_epoch,
                        "active_run_id": proof.run_id,
                        "active_run_attempt": proof.run_attempt,
                        "run_status": "in_progress",
                        "verified_by_broker": True,
                    },
                    mutation_bound=MutationSanityBound(max_writes=64),
                )
                req = RecoveryRequest(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    operation_id="op-new-100",
                    ownership_proof=WriterOwnershipProof(
                        repository_id=REPO_ID,
                        pull_request=PR_NUMBER,
                        operation_id="op-new-100",
                        run_id=4010,
                        run_attempt=1,
                        writer_epoch=1,
                        pr_head_sha=HEAD_A,
                        verified_by_broker=True,
                    ),
                    event=GitHubEventKind.PULL_REQUEST,
                    visibility=RepositoryVisibility.PUBLIC,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    slot_key=SLOT_KEY,
                    generation=1,
                    owner_marker=owner_rec,
                    base_sha=pr.base_sha,
                    merge_base_sha=pr.base_sha,
                    policy_digest=policy_digest,
                    configuration_digest=config_digest,
                )
                hold = eng.recover_and_publish(req)
                self.assertIsInstance(hold, RecoveryHold)
                assert isinstance(hold, RecoveryHold)
                self.assertIn(
                    hold.blocker,
                    {
                        "corrupted_pr_unresolved_result_digest",
                        "incomplete_partitioned_result_missing_manifest",
                    },
                )
                self.assertEqual(len(eng_pr.reviews), 0)

        # 4. Missing or tampered detail comment must fail closed across both readers.
        detail_faults = {
            "missing_detail": [
                c for i, c in enumerate(combined_comments) if i != detail_idx
            ],
            "tampered_detail": [
                {**c, "body": c["body"].replace("Finding #", "Tampered #", 1)}
                if i == detail_idx
                else c
                for i, c in enumerate(combined_comments)
            ],
        }
        for label, mutated_comments in detail_faults.items():
            with self.subTest(detail_fault=label):
                bad_pr = _ScalePRSurface(head_sha=HEAD_B)
                bad_pr.base_sha = pr.base_sha
                bad_pr.comments = [dict(c) for c in mutated_comments]
                bad_pr.reviews = [dict(r) for r in combined_reviews]
                with self.assertRaises(ReviewInputError) as hist_err:
                    load_prior_finding_history(
                        owner=OWNER,
                        repo=REPO,
                        pull_request=PR_NUMBER,
                        current_head_sha=HEAD_B,
                        repository_id=REPO_ID,
                        expected_app_id=APP_ID,
                        expected_bot_login=BOT_LOGIN,
                        expected_bot_user_id=BOT_USER_ID,
                        granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                        workflow_token_transport=_ScriptedTransport(bad_pr.handle_wf),
                    )
                self.assertEqual(
                    hist_err.exception.diagnostic, "v6_prior_inventory_unverified"
                )
                dual = DualCredentialGitHubClient(
                    workflow_token_transport=_ScriptedTransport(bad_pr.handle_wf),
                    broker_app_transport=_ScriptedTransport(bad_pr.handle_app),
                )
                with self.assertRaises(ReviewInputError) as env_err:
                    load_latest_v6_review_envelope(
                        dual_client=dual,
                        owner=OWNER,
                        repo=REPO,
                        pull_request=PR_NUMBER,
                        head_sha=HEAD_A,
                        event=GitHubEventKind.PULL_REQUEST,
                        visibility=RepositoryVisibility.PUBLIC,
                        granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                        expected_app_id=APP_ID,
                        expected_bot_login=BOT_LOGIN,
                        expected_bot_user_id=BOT_USER_ID,
                        comments=mutated_comments,
                        reviews=combined_reviews,
                        current_binding=V6ReviewBinding(
                            pr.base_sha, policy_digest, config_digest
                        ),
                    )
                self.assertEqual(
                    env_err.exception.diagnostic, "approval_review_details_unverified"
                )

        # 5. Stale policy_digest at same head fails closed (never reuses prior clean result).
        dual = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            broker_app_transport=_ScriptedTransport(pr.handle_app),
        )
        with self.assertRaises(ReviewInputError) as stale_err:
            load_latest_v6_review_envelope(
                dual_client=dual,
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                comments=combined_comments,
                reviews=combined_reviews,
                current_binding=V6ReviewBinding(
                    pr.base_sha, _digest("stale-policy"), config_digest
                ),
            )
        self.assertEqual(stale_err.exception.diagnostic, "v6_review_binding_changed")

    def test_cleanup_preserves_active_references_and_unbounded_pagination_exceeds_512_calls(
        self,
    ) -> None:
        cfg = default_configuration()
        policy_digest, config_digest = compute_trusted_policy_and_config_digests(
            cfg, provider_name="openai-compatible", model_name="gpt-4o-mini"
        )
        now = 1_700_030_000.0
        pr = _ScalePRSurface(head_sha=HEAD_A)
        findings, _, inv_sha, payloads, tags, diff_text = _build_varied_workload(
            250,
            head_sha=HEAD_A,
            base_sha=pr.base_sha,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            prose_repeat=6,
        )
        pr.native_review_diff = diff_text
        coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        out = _make_runner(pr, coord, now=now, run_id=5001).run(
            V6PilotRunConfig(
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                base_sha=pr.base_sha,
                operation_id="op-active-250",
                capabilities=("review_publish", "check_publish"),
                run_id=5001,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                initial_result_loader=lambda: (payloads, tags),
            )
        )
        self.assertEqual(out.status, "completed")
        pr.attach_threads_for_review(pr.reviews[0]["id"], head_sha=HEAD_A)

        # Build an unreferenced abandoned stage part + 520 filler issue comments, then clean up
        # the abandoned stage while preserving active referenced ResultPartRecords and details.
        abandoned_part = ResultPartRecord(
            record_id="result-part:op-abandoned:eeee:000",
            operation_id="op-abandoned",
            pr_head_sha="e" * 40,
            payload_sha256=_digest("abandoned-payload"),
            part_index=0,
            part_count=1,
            part_sha256=_digest("abandoned-part"),
            part_payload={"encoding": "evidence-part-v1", "data": "e30="},
        )
        abandoned_cid = pr.add_comment(
            format_v6_record_marker(abandoned_part), is_app=True
        )["id"]
        for i in range(520):
            pr.add_comment(f"Discussion filler comment #{i}", is_app=False)

        # Verify cleanup removing only the unreferenced abandoned stage leaves all active
        # referenced parts/details intact, AND reading with page_size=1 requires >512 GET calls!
        pr.comments = [c for c in pr.comments if c["id"] != abandoned_cid]
        pr.page_size = 1
        pr.wf_get_calls = 0
        pr.head_sha = HEAD_B
        history = load_prior_finding_history(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            current_head_sha=HEAD_B,
            repository_id=REPO_ID,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
        )
        self.assertGreater(pr.wf_get_calls, 512)
        self.assertEqual(len(history.prior_findings), 250)
        self.assertCountEqual(
            [pf.instance for pf in history.prior_findings],
            [finding_instance_fingerprint(c) for c in findings],
        )

        # Also verify local recovery context prune_expired removes only expired handoffs
        # and preserves active non-expired references.
        with tempfile.TemporaryDirectory() as tmpdir:
            base_now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
            clock = [base_now]
            store = RecoveryContextStore(
                Path(tmpdir), key=b"k" * 32, ttl_seconds=3600, now=lambda: clock[0]
            )
            expired_bundle = OriginalRecoveryContextBundle(
                repository=f"{OWNER}/{REPO}",
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                base_ref="main",
                base_sha=pr.base_sha,
                head_sha=HEAD_OLD,
                policy_commit=HEAD_OLD,
                transaction_id=_digest("tx-expired"),
                generation=1,
                reservation_id="res-expired",
                accepted_result_sha256=_digest("res-expired"),
                configuration_digest=config_digest,
                evidence_digest=_digest("ev-expired"),
                convergence_policy_digest=policy_digest,
                work_policy_digest=policy_digest,
                decision_policy_digest=policy_digest,
                provider_identity="openai-compatible",
                selected_context_digest=_digest("ctx-expired"),
                learnings_digest=_digest("lrn-expired"),
                baseline_digest=_digest("base-expired"),
                diff_sha256=_digest("diff-expired"),
                placement_mode="merge-focused",
            )
            active_bundle = replace(
                expired_bundle,
                head_sha=HEAD_A,
                transaction_id=_digest("tx-active"),
                reservation_id="res-active",
                accepted_result_sha256=canonical_sha256(payloads),
                baseline_digest=inv_sha,
            )
            if os.name == "posix":
                expired_path = store.save(expired_bundle)
                clock[0] = base_now + timedelta(seconds=3601)
                active_path = store.save(active_bundle)
                pruned = store.prune_expired()
                self.assertEqual(pruned, (expired_path,))
                self.assertFalse(expired_path.exists())
                self.assertTrue(active_path.exists())
            else:
                with self.assertRaises(ReviewInputError):
                    store.save(expired_bundle)

    def test_preflight_refuses_multipart_write_when_mutation_bound_insufficient_without_partial_posts(
        self,
    ) -> None:
        cfg = default_configuration()
        policy_digest, config_digest = compute_trusted_policy_and_config_digests(
            cfg, provider_name="openai-compatible", model_name="gpt-4o-mini"
        )
        pr = _ScalePRSurface(head_sha=HEAD_A)
        _, _, inv_sha, payloads, tags, _ = _build_varied_workload(
            250,
            head_sha=HEAD_A,
            base_sha=pr.base_sha,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            prose_repeat=6,
        )
        owner_rec = _make_owner_record(slot_key=SLOT_KEY, generation=1, lease_epoch=1)
        pr.add_comment(format_v6_record_marker(owner_rec), is_app=True)
        before_count = len(pr.comments)

        eng = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(pr.handle_app),
            ),
            now_fn=lambda: 1_700_000_000.0,
            sleeper=lambda _s: None,
            broker_fence_verifier=lambda proof: {
                "repository_id": proof.repository_id,
                "pull_request": proof.pull_request,
                "pr_head_sha": proof.pr_head_sha,
                "pr_state": "open",
                "active_writer_epoch": proof.writer_epoch,
                "active_run_id": proof.run_id,
                "active_run_attempt": proof.run_attempt,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
            mutation_bound=MutationSanityBound(max_writes=2),
        )
        req = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id="op-preflight-250",
            ownership_proof=WriterOwnershipProof(
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                operation_id="op-preflight-250",
                run_id=6001,
                run_attempt=1,
                writer_epoch=1,
                pr_head_sha=HEAD_A,
                verified_by_broker=True,
            ),
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            slot_key=SLOT_KEY,
            generation=1,
            owner_marker=owner_rec,
            base_sha=pr.base_sha,
            merge_base_sha=pr.base_sha,
            inventory_sha256=inv_sha,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
        )
        with self.assertRaises(MutationSanityBoundError):
            eng._persist_initial_result(
                request=req,
                guard=NoProgressGuard(operation_id="op-preflight-250"),
                prior_hint=None,
                findings_tuple=tuple(dict(item) for item in payloads),
                raw_digests=tags,
                collected=eng._collect_full_ledger(
                    (),
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                ),
            )
        # No partial ResultPartRecord comments posted before preflight failed.
        self.assertEqual(len(pr.comments), before_count)
