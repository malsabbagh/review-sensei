"""Tests for bounded diff-grounded verification of carried-forward v6 findings."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_finding_history import (
    MAX_PRIOR_VERIFICATION_DIFF_BYTES,
    PriorFinding,
    load_prior_finding_history,
    reconcile_prior_findings,
)
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6PlannedBatch,
    analyze_v6_context,
    compute_trusted_policy_and_config_digests,
    finalize_v6_fresh_analysis_result,
    prepare_v6_fresh_analysis_context,
)
from review_sensei_github.v6_prior_finding_verification import (
    MAX_VERIFICATION_RESPONSE_BYTES,
    verify_carried_forward_prior_findings,
)
from review_sensei_github.v6_recovery_engine import (
    MutationSanityBound,
    RecoveryCompleted,
    RecoveryRequest,
    V6RecoveryEngine,
)
from review_sensei_github.v6_recovery_ledger import (
    UnresolvedResultRecord,
    WriterOwnershipProof,
    canonical_sha256,
    extract_v6_record_markers,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient

from review_sensei.configuration import default_configuration
from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.errors import ProviderError
from review_sensei.models import (
    FindingLifecycleRecord,
    ProviderRequest,
    ProviderResponse,
    ReviewComment,
    ReviewResult,
)
from review_sensei.outcomes import RunOutcome
from tests.test_v6_finding_history import (
    APP_ID,
    OWNER,
    PR_NUMBER,
    REPO,
    _app_issue_comment,
    _export_transport,
    _git,
    _unresolved_record_for_comment,
)
from tests.test_v6_one_writer_runner import (
    APP_ID as OW_APP_ID,
)
from tests.test_v6_one_writer_runner import (
    BOT_LOGIN as OW_BOT_LOGIN,
)
from tests.test_v6_one_writer_runner import (
    BOT_USER_ID as OW_BOT_USER_ID,
)
from tests.test_v6_one_writer_runner import (
    HEAD_A,
    _make_owner_record,
    _ScriptedTransport,
    _SimulatedPRSurface,
)
from tests.test_v6_one_writer_runner import (
    OWNER as OW_OWNER,
)
from tests.test_v6_one_writer_runner import (
    PR_NUMBER as OW_PR_NUMBER,
)
from tests.test_v6_one_writer_runner import (
    REPO as OW_REPO,
)
from tests.test_v6_one_writer_runner import (
    REPO_ID as OW_REPO_ID,
)

BASE_SHA = "1" * 40
PRIOR_HEAD_SHA = "2" * 40
SLOT_V = f"v6-pr:github.com:{OW_APP_ID}:7780:{OW_REPO_ID}:{OW_PR_NUMBER}"


class _RecordingProvider:
    """Deterministic fake ReviewProvider recording received ProviderRequests."""

    name = "openai-compatible"

    def __init__(
        self,
        responses: list[ProviderResponse | Exception],
        *,
        max_output_tokens: int | None = 1024,
    ) -> None:
        self._responses = list(responses)
        self.max_output_tokens = max_output_tokens
        self.requests: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.requests.append(request)
        if not self._responses:
            raise AssertionError("unexpected extra provider call")
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _make_prior_finding(
    *,
    path: str = "src/v6_fresh_analysis.py",
    line: int | None = 2336,
    body: str = "Potential unhandled overflow when flushing pending batch",
    blocking: bool = True,
    severity: str | None = "high",
    needs_human: bool = False,
    symbol: str | None = "analyze_tail",
    defect_kind: str | None = "missing_validation",
    prior_head_sha: str = PRIOR_HEAD_SHA,
) -> PriorFinding:
    comment = ReviewComment(
        path=path,
        line=line,
        side="RIGHT" if line is not None else "FILE",
        body=body,
        blocking=blocking,
        severity=severity,
        category="correctness",
        symbol=symbol,
        defect_kind=defect_kind,
        needs_human=needs_human,
    )
    fp = finding_lifecycle_for_comment(comment).fingerprint
    return PriorFinding(
        fingerprint=fp,
        path=path,
        line=line,
        side="RIGHT" if line is not None else "FILE",
        body=body,
        severity=severity,
        blocking=blocking,
        category="correctness",
        prior_head_sha=prior_head_sha,
        symbol=symbol,
        defect_kind=defect_kind,
        needs_human=needs_human,
    )


def _clean_complete_result(
    *,
    comments: tuple[ReviewComment, ...] = (),
    review_status: str = "complete",
    finding_lifecycles: tuple[FindingLifecycleRecord, ...] = (),
) -> ReviewResult:
    return ReviewResult(
        summary="Clean complete review.",
        comments=comments,
        provider="openai-compatible",
        model="gpt-4o-mini",
        review_status=review_status,
        finding_lifecycles=finding_lifecycles,
    )


class V6PriorFindingVerificationTests(unittest.TestCase):
    """Verify explicit diff-grounded verification and all fail-closed invariants."""

    def test_same_file_cross_hunk_fix_verified_and_reconciled(self) -> None:
        prior = _make_prior_finding(
            path="src/flush.py",
            line=120,
            body="Missing max_items guard before flushing buffered items",
            symbol="flush_end",
            defect_kind="missing_validation",
        )
        inc_diff = (
            "diff --git a/src/flush.py b/src/flush.py\n"
            "--- a/src/flush.py\n"
            "+++ b/src/flush.py\n"
            "@@ -10,3 +10,5 @@ def _flush(items, max_items):\n"
            "     if not items:\n"
            "         return []\n"
            "+    if len(items) > max_items:\n"
            '+        raise ValueError("flush item limit exceeded")\n'
            "     return list(items)\n"
        )
        excerpt = '+    if len(items) > max_items:\n+        raise ValueError("flush item limit exceeded")'
        provider = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "assessments": [
                                {
                                    "fingerprint": prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/flush.py",
                                    "evidence_excerpt": excerpt,
                                    "rationale": "Added explicit max_items length guard inside _flush helper.",
                                }
                            ]
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )

        merged = _clean_complete_result()
        verified_fps, calls_used = verify_carried_forward_prior_findings(
            prior_head_sha=PRIOR_HEAD_SHA,
            prior_findings=(prior,),
            merged_result=merged,
            incremental_changed_paths=("src/flush.py",),
            incremental_changed_lines={"src/flush.py": frozenset({12, 13})},
            incremental_diff_text=inc_diff,
            provider=provider,
            model="gpt-4o-mini",
            remaining_provider_calls=2,
        )

        self.assertEqual(calls_used, 1)
        self.assertEqual(verified_fps, frozenset({prior.fingerprint}))
        self.assertEqual(len(provider.requests), 1)
        prompt = provider.requests[0].prompt
        self.assertIn("<untrusted-candidate-findings>", prompt)
        self.assertIn("</untrusted-candidate-findings>", prompt)
        self.assertIn("<untrusted-incremental-diff>", prompt)
        self.assertIn("</untrusted-incremental-diff>", prompt)

        reconciled = reconcile_prior_findings(
            prior_head_sha=PRIOR_HEAD_SHA,
            prior_findings=(prior,),
            merged_result=replace(
                merged,
                finding_lifecycles=tuple(
                    FindingLifecycleRecord(fingerprint=fp, state="fixed")
                    for fp in sorted(verified_fps)
                ),
            ),
            incremental_changed_paths=("src/flush.py",),
            incremental_changed_lines={"src/flush.py": frozenset({12, 13})},
        )
        self.assertEqual(reconciled.resolved_finding_fingerprints, (prior.fingerprint,))
        self.assertEqual(reconciled.carried_forward_findings, ())
        self.assertEqual(len(reconciled.resolutions), 1)
        self.assertEqual(reconciled.resolutions[0].reason, "explicit_verification")
        self.assertEqual(reconciled.resolutions[0].status, "resolved")
        self.assertEqual(reconciled.resolutions[0].lifecycle_state, "fixed")

    def test_cross_file_fix_verified_with_evidence_in_another_changed_file(
        self,
    ) -> None:
        prior = _make_prior_finding(
            path="src/caller.py",
            line=42,
            body="Unvalidated path passed to load_helper",
            symbol="run_caller",
        )
        inc_diff = (
            "diff --git a/src/helper.py b/src/helper.py\n"
            "--- a/src/helper.py\n"
            "+++ b/src/helper.py\n"
            "@@ -1,2 +1,4 @@\n"
            " def load_helper(path: str) -> str:\n"
            '+    if ".." in path or path.startswith("/"):\n'
            '+        raise ValueError("unsafe path")\n'
            "     return path\n"
        )
        excerpt = '+    if ".." in path or path.startswith("/"):\n+        raise ValueError("unsafe path")'
        provider = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "assessments": [
                                {
                                    "fingerprint": prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/helper.py",
                                    "evidence_excerpt": excerpt,
                                    "rationale": "Validation was added directly inside src/helper.py load_helper.",
                                }
                            ]
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )

        verified_fps, calls_used = verify_carried_forward_prior_findings(
            prior_head_sha=PRIOR_HEAD_SHA,
            prior_findings=(prior,),
            merged_result=_clean_complete_result(),
            incremental_changed_paths=("src/helper.py",),
            incremental_changed_lines={"src/helper.py": frozenset({2, 3})},
            incremental_diff_text=inc_diff,
            provider=provider,
            remaining_provider_calls=1,
        )
        self.assertEqual(calls_used, 1)
        self.assertEqual(verified_fps, frozenset({prior.fingerprint}))

    def test_fail_closed_on_spoofing_invalid_fields_errors_and_preconditions(
        self,
    ) -> None:
        prior = _make_prior_finding(path="src/mod.py", line=5)
        prior_2 = _make_prior_finding(
            path="src/mod.py",
            line=15,
            body="Second blocking finding missing timeout check",
            symbol="call_api",
        )
        inc_diff = (
            "diff --git a/src/other.py b/src/other.py\n"
            "--- a/src/other.py\n"
            "+++ b/src/other.py\n"
            "@@ -1,2 +1,3 @@\n"
            " def helper():\n"
            "+    validate_timeout_and_bounds()\n"
            "     return True\n"
            "diff --git a/src/mod.py b/src/mod.py\n"
            "--- a/src/mod.py\n"
            "+++ b/src/mod.py\n"
            "@@ -90,1 +90,2 @@\n"
            " tail = 1\n"
            "+tail = 2\n"
        )
        valid_mod_excerpt = "+tail = 2\n"
        other_excerpt = "+    validate_timeout_and_bounds()"

        # 1. Spoofed excerpt not in diff, cross-file quote spoofing, bad path, short excerpt,
        # short rationale, non-fixed status, and duplicate fingerprint.
        bad_payloads = [
            # Spoofed excerpt
            {
                "assessments": [
                    {
                        "fingerprint": prior.fingerprint,
                        "status": "fixed",
                        "evidence_path": "src/mod.py",
                        "evidence_excerpt": "+    completely_fabricated_guard()",
                        "rationale": "Fabricated excerpt should be rejected fail-closed.",
                    }
                ]
            },
            # Cross-file quote spoofing: excerpt is in src/other.py, but evidence_path says src/mod.py
            {
                "assessments": [
                    {
                        "fingerprint": prior.fingerprint,
                        "status": "fixed",
                        "evidence_path": "src/mod.py",
                        "evidence_excerpt": other_excerpt,
                        "rationale": "Attempted cross-file quote spoofing should be rejected.",
                    }
                ]
            },
            # Path not in incremental_changed_paths
            {
                "assessments": [
                    {
                        "fingerprint": prior.fingerprint,
                        "status": "fixed",
                        "evidence_path": "src/unmodified.py",
                        "evidence_excerpt": other_excerpt,
                        "rationale": "Path outside incremental_changed_paths must be rejected.",
                    }
                ]
            },
            # Traversal path fails validate_repository_path
            {
                "assessments": [
                    {
                        "fingerprint": prior.fingerprint,
                        "status": "fixed",
                        "evidence_path": "../src/other.py",
                        "evidence_excerpt": other_excerpt,
                        "rationale": "Traversal path must fail validate_repository_path.",
                    }
                ]
            },
            # Short excerpt (< 10 non-whitespace chars)
            {
                "assessments": [
                    {
                        "fingerprint": prior.fingerprint,
                        "status": "fixed",
                        "evidence_path": "src/mod.py",
                        "evidence_excerpt": valid_mod_excerpt,
                        "rationale": "Too short excerpt (+tail = 2 is 7 non-ws chars) must fail.",
                    }
                ]
            },
            # Short rationale (< 20 chars)
            {
                "assessments": [
                    {
                        "fingerprint": prior.fingerprint,
                        "status": "fixed",
                        "evidence_path": "src/other.py",
                        "evidence_excerpt": other_excerpt,
                        "rationale": "Fixed in other.py.",
                    }
                ]
            },
            # status == still_present / uncertain
            {
                "assessments": [
                    {
                        "fingerprint": prior.fingerprint,
                        "status": "still_present",
                        "evidence_path": "src/other.py",
                        "evidence_excerpt": other_excerpt,
                        "rationale": "The diff in src/other.py does not address the bug.",
                    },
                    {
                        "fingerprint": prior_2.fingerprint,
                        "status": "uncertain",
                        "evidence_path": "src/other.py",
                        "evidence_excerpt": other_excerpt,
                        "rationale": "Insufficient evidence in diff to confirm fix.",
                    },
                ]
            },
            # Duplicate fingerprint entries -> fail closed
            {
                "assessments": [
                    {
                        "fingerprint": prior.fingerprint,
                        "status": "fixed",
                        "evidence_path": "src/other.py",
                        "evidence_excerpt": other_excerpt,
                        "rationale": "First entry for duplicate fingerprint should fail closed.",
                    },
                    {
                        "fingerprint": prior.fingerprint,
                        "status": "still_present",
                        "evidence_path": "src/other.py",
                        "evidence_excerpt": other_excerpt,
                        "rationale": "Second entry creates conflict for same fingerprint.",
                    },
                ]
            },
        ]

        for payload in bad_payloads:
            provider = _RecordingProvider(
                [
                    ProviderResponse(
                        text=json.dumps(payload),
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                    )
                ]
            )
            verified, calls = verify_carried_forward_prior_findings(
                prior_head_sha=PRIOR_HEAD_SHA,
                prior_findings=(prior, prior_2),
                merged_result=_clean_complete_result(),
                incremental_changed_paths=("src/other.py", "src/mod.py"),
                incremental_changed_lines={
                    "src/other.py": frozenset({2}),
                    "src/mod.py": frozenset({91}),
                },
                incremental_diff_text=inc_diff,
                provider=provider,
                remaining_provider_calls=1,
            )
            self.assertEqual(calls, 1)
            self.assertEqual(verified, frozenset(), msg=f"Failed on payload: {payload}")

        # 2. Malformed JSON, oversized response, provider error -> fail closed with 1 call, never raises
        for bad_outcome in (
            ProviderResponse(
                text="not json {{{", provider="openai-compatible", model="gpt-4o-mini"
            ),
            ProviderResponse(
                text=json.dumps(
                    {"assessments": "x" * (MAX_VERIFICATION_RESPONSE_BYTES + 100)}
                ),
                provider="openai-compatible",
                model="gpt-4o-mini",
            ),
            ProviderError("upstream 503", transient=True),
            TimeoutError("timed out"),
        ):
            provider = _RecordingProvider([bad_outcome])
            verified, calls = verify_carried_forward_prior_findings(
                prior_head_sha=PRIOR_HEAD_SHA,
                prior_findings=(prior,),
                merged_result=_clean_complete_result(),
                incremental_changed_paths=("src/other.py", "src/mod.py"),
                incremental_changed_lines={
                    "src/other.py": frozenset({2}),
                    "src/mod.py": frozenset({91}),
                },
                incremental_diff_text=inc_diff,
                provider=provider,
                remaining_provider_calls=1,
            )
            self.assertEqual(calls, 1)
            self.assertEqual(verified, frozenset())

        # 3. Individually valid entry succeeds even when sibling entry is invalid
        mixed_provider = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "assessments": [
                                {
                                    "fingerprint": prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/other.py",
                                    "evidence_excerpt": other_excerpt,
                                    "rationale": "Added validate_timeout_and_bounds call in helper.",
                                },
                                {
                                    "fingerprint": prior_2.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/other.py",
                                    "evidence_excerpt": "+bogus()",
                                    "rationale": "Fabricated second entry must be ignored.",
                                },
                            ]
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )
        verified_mixed, calls_mixed = verify_carried_forward_prior_findings(
            prior_head_sha=PRIOR_HEAD_SHA,
            prior_findings=(prior, prior_2),
            merged_result=_clean_complete_result(),
            incremental_changed_paths=("src/other.py", "src/mod.py"),
            incremental_changed_lines={
                "src/other.py": frozenset({2}),
                "src/mod.py": frozenset({91}),
            },
            incremental_diff_text=inc_diff,
            provider=mixed_provider,
            remaining_provider_calls=1,
        )
        self.assertEqual(calls_mixed, 1)
        self.assertEqual(verified_mixed, frozenset({prior.fingerprint}))

        # 4. Preconditions yielding 0 provider calls:
        # needs_human=True, non-blocking, unsupported path, budget exhausted, empty diff, partial review
        human_only = _make_prior_finding(path="src/mod.py", line=5, needs_human=True)
        non_blocking = _make_prior_finding(
            path="src/mod.py", line=6, blocking=False, severity="low"
        )
        unsupported_pf = _make_prior_finding(path="src/unsupported.bin", line=None)
        sentinel_provider = _RecordingProvider([])

        zero_call_cases = [
            # needs_human excluded
            dict(
                prior_findings=(human_only,),
                merged_result=_clean_complete_result(),
                incremental_changed_paths=("src/other.py",),
                incremental_diff_text=inc_diff,
                remaining_provider_calls=1,
            ),
            # non-blocking excluded
            dict(
                prior_findings=(non_blocking,),
                merged_result=_clean_complete_result(),
                incremental_changed_paths=("src/other.py",),
                incremental_diff_text=inc_diff,
                remaining_provider_calls=1,
            ),
            # unsupported path excluded
            dict(
                prior_findings=(unsupported_pf,),
                merged_result=_clean_complete_result(),
                incremental_changed_paths=("src/other.py",),
                incremental_diff_text=inc_diff,
                unsupported_paths=("src/unsupported.bin",),
                remaining_provider_calls=1,
            ),
            # budget exhausted
            dict(
                prior_findings=(prior,),
                merged_result=_clean_complete_result(),
                incremental_changed_paths=("src/other.py",),
                incremental_diff_text=inc_diff,
                remaining_provider_calls=0,
            ),
            # empty incremental diff
            dict(
                prior_findings=(prior,),
                merged_result=_clean_complete_result(),
                incremental_changed_paths=("src/other.py",),
                incremental_diff_text="",
                remaining_provider_calls=1,
            ),
            # empty incremental changed paths
            dict(
                prior_findings=(prior,),
                merged_result=_clean_complete_result(),
                incremental_changed_paths=(),
                incremental_diff_text=inc_diff,
                remaining_provider_calls=1,
            ),
            # incomplete review
            dict(
                prior_findings=(prior,),
                merged_result=_clean_complete_result(review_status="partial"),
                incremental_changed_paths=("src/other.py",),
                incremental_diff_text=inc_diff,
                remaining_provider_calls=1,
            ),
        ]
        for kwargs in zero_call_cases:
            verified_z, calls_z = verify_carried_forward_prior_findings(
                prior_head_sha=PRIOR_HEAD_SHA,
                provider=sentinel_provider,
                **kwargs,
            )
            self.assertEqual(calls_z, 0)
            self.assertEqual(verified_z, frozenset())
        self.assertEqual(len(sentinel_provider.requests), 0)

    def test_compare_endpoint_captures_and_bounds_incremental_diff_text(self) -> None:
        large_patch = "@@ -1,1 +1,600 @@\n" + "".join(
            f"+line_{i:04d} = {'x' * 60}\n" for i in range(600)
        )

        class _CompareTransport:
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
                from urllib.parse import urlsplit

                url_path = urlsplit(path).path
                if url_path == f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments":
                    rec = _unresolved_record_for_comment(
                        head_sha=PRIOR_HEAD_SHA,
                        comment=ReviewComment(
                            path="src/mod.py",
                            line=10,
                            side="RIGHT",
                            body="Prior blocking issue",
                            blocking=True,
                            severity="high",
                        ),
                    )
                    return 200, {}, [_app_issue_comment(comment_id=1, record=rec)]
                if url_path in {
                    f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
                    f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/comments",
                }:
                    return 200, {}, []
                if url_path.startswith(f"/repos/{OWNER}/{REPO}/compare/"):
                    return (
                        200,
                        {},
                        {
                            "status": "ahead",
                            "merge_base_commit": {"sha": PRIOR_HEAD_SHA},
                            "files": [
                                {
                                    "filename": "src/big.py",
                                    "status": "modified",
                                    "patch": large_patch,
                                }
                            ],
                        },
                    )
                return 404, {}, {}

        history = load_prior_finding_history(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            current_head_sha=HEAD_A,
            workflow_token_transport=_CompareTransport(),
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
        )
        self.assertEqual(history.prior_head_sha, PRIOR_HEAD_SHA)
        self.assertEqual(history.incremental_changed_paths, ("src/big.py",))
        self.assertTrue(history.incremental_diff_text)
        self.assertLessEqual(
            len(history.incremental_diff_text.encode("utf-8")),
            MAX_PRIOR_VERIFICATION_DIFF_BYTES,
        )

    def test_finalize_explicit_fixed_skips_rereported_and_preserves_lifecycles(
        self,
    ) -> None:
        prior_fixed = _make_prior_finding(
            path="src/a.py", line=10, body="Fixed in other hunk"
        )
        prior_rereported = _make_prior_finding(
            path="src/b.py",
            line=20,
            body="Still broken in current review",
            symbol="b_fn",
        )
        prior_untouched = _make_prior_finding(
            path="src/c.py",
            line=30,
            body="Untouched prior finding remains carried forward",
            symbol="c_fn",
        )
        rereported_comment = ReviewComment(
            path="src/b.py",
            line=20,
            side="RIGHT",
            body="Still broken in current review",
            blocking=True,
            severity="high",
            category="correctness",
            symbol="b_fn",
            defect_kind="missing_validation",
        )
        unrelated_fp = "f" * 64
        batch_diff = (
            "diff --git a/src/b.py b/src/b.py\n"
            "--- a/src/b.py\n"
            "+++ b/src/b.py\n"
            "@@ -19,1 +19,2 @@\n"
            " x = 1\n"
            "+y = 2\n"
        )
        hunk_id = canonical_sha256({"path": "src/b.py", "idx": 0})[:16]
        planned_batch = V6PlannedBatch(
            batch_id="batch-000",
            diff_text=batch_diff,
            diff_sha256=canonical_sha256(batch_diff),
            prompt_bytes=256,
            paths=("src/a.py", "src/b.py"),
            primary_hunk_ids=(hunk_id,),
            parent_hunk_ids=(hunk_id,),
        )
        ctx = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            pr_title="Finalize test",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            head_sha=HEAD_A,
            inventory_sha256="a" * 64,
            inventory=(),
            non_text_changes=(),
            policy_digest="b" * 64,
            configuration_digest="c" * 64,
            max_provider_calls=4,
            planned_batches=(planned_batch,),
            all_expected_hunk_ids=(hunk_id,),
            sub_hunks_by_parent={},
            combined_diff_sha256="d" * 64,
            provider_name="openai-compatible",
            model_name="gpt-4o-mini",
            service=SimpleNamespace(),
            prior_head_sha=PRIOR_HEAD_SHA,
            prior_findings=(prior_fixed, prior_rereported, prior_untouched),
            incremental_changed_paths=("src/a.py",),
        )
        out_of_scope_comment = ReviewComment(
            path="src/outside.py",
            line=1,
            side="RIGHT",
            body="Spurious out-of-scope comment filtered by #571",
            blocking=True,
            severity="high",
        )
        batch_res = _clean_complete_result(
            comments=(rereported_comment, out_of_scope_comment),
            finding_lifecycles=(
                FindingLifecycleRecord(fingerprint=unrelated_fp, state="new"),
            ),
        )
        payloads, _ = finalize_v6_fresh_analysis_result(
            ctx,
            (batch_res,),
            explicitly_fixed_fingerprints=(
                prior_fixed.fingerprint,
                prior_rereported.fingerprint,
            ),
        )
        env = payloads[0]
        lifecycles = {
            item["fingerprint"]: item["state"] for item in env["finding_lifecycles"]
        }
        self.assertEqual(lifecycles[prior_fixed.fingerprint], "fixed")
        self.assertEqual(lifecycles[prior_rereported.fingerprint], "still-present")
        self.assertEqual(lifecycles[prior_untouched.fingerprint], "still-present")
        self.assertEqual(lifecycles[unrelated_fp], "new")
        self.assertEqual(
            env["resolved_finding_fingerprints"], [prior_fixed.fingerprint]
        )
        self.assertEqual(len(env.get("carried_forward_findings", [])), 1)
        self.assertEqual(
            env["carried_forward_findings"][0]["fingerprint"],
            prior_untouched.fingerprint,
        )

    def test_analyze_v6_context_end_to_end_cross_hunk_and_budget_and_error(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            _git(repo_dir, "init")
            base_lines = [f"line_{i} = {i}" for i in range(1, 35)]
            (repo_dir / "mod.py").write_text(
                "\n".join(base_lines) + "\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "base")
            base_sha = _git(repo_dir, "rev-parse", "HEAD")

            # Push 1 introduces blocking issue at line 30.
            p1_lines = list(base_lines)
            p1_lines[29] = "def flush_tail(x):\n    return x.value"
            (repo_dir / "mod.py").write_text(
                "\n".join(p1_lines) + "\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 1")
            head1_sha = _git(repo_dir, "rev-parse", "HEAD")

            prior_comment = ReviewComment(
                path="mod.py",
                line=31,
                side="RIGHT",
                body="Potential None dereference on x.value in flush_tail",
                blocking=True,
                severity="high",
                category="correctness",
                symbol="flush_tail",
                defect_kind="null_dereference",
            )
            prior_fp = finding_lifecycle_for_comment(prior_comment).fingerprint
            prior_rec = _unresolved_record_for_comment(
                head_sha=head1_sha, comment=prior_comment
            )

            # Push 2 fixes it at line 2 (distant hunk > 3 lines away from line 31).
            p2_lines = list(p1_lines)
            p2_lines[1] = (
                "def guard_input(x):\n    if x is None:\n        raise ValueError('x required')"
            )
            (repo_dir / "mod.py").write_text(
                "\n".join(p2_lines) + "\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 2 cross-hunk fix")
            head2_sha = _git(repo_dir, "rev-parse", "HEAD")

            transport = _export_transport(
                repo_dir,
                base_sha=base_sha,
                head_sha=head2_sha,
                issue_comments=[_app_issue_comment(comment_id=101, record=prior_rec)],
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

            self.assertTrue(ctx.incremental_diff_text)
            self.assertIn("guard_input", ctx.incremental_diff_text)

            class _SvcWithProvider:
                def __init__(self, provider: _RecordingProvider) -> None:
                    self.provider = provider

                def run(self, req: Any, budget: Any = None) -> SimpleNamespace:
                    del req, budget
                    return SimpleNamespace(
                        outcome=RunOutcome("reviewed", provider_calls=1),
                        result=_clean_complete_result(),
                    )

            # Case A: verified fixed -> +1 provider call, resolved_finding_fingerprints=[prior_fp]
            good_provider = _RecordingProvider(
                [
                    ProviderResponse(
                        text=json.dumps(
                            {
                                "assessments": [
                                    {
                                        "fingerprint": prior_fp,
                                        "status": "fixed",
                                        "evidence_path": "mod.py",
                                        "evidence_excerpt": "+def guard_input(x):\n+    if x is None:",
                                        "rationale": "Added guard_input None check in upper hunk of mod.py.",
                                    }
                                ]
                            }
                        ),
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                    )
                ]
            )
            payloads, _digests, calls = analyze_v6_context(
                replace(
                    ctx,
                    max_provider_calls=4,
                    service=_SvcWithProvider(good_provider),
                )
            )
            self.assertEqual(calls, 2)
            self.assertEqual(len(good_provider.requests), 1)
            env = payloads[0]
            self.assertEqual(env["resolved_finding_fingerprints"], [prior_fp])
            self.assertEqual(env.get("carried_forward_findings", []), [])
            self.assertEqual(
                env["finding_lifecycles"], [{"fingerprint": prior_fp, "state": "fixed"}]
            )

            # Case B: verification provider error -> +1 call, fails closed without raising
            err_provider = _RecordingProvider([ProviderError("502", transient=True)])
            payloads_err, _digests_err, calls_err = analyze_v6_context(
                replace(
                    ctx,
                    max_provider_calls=4,
                    service=_SvcWithProvider(err_provider),
                )
            )
            self.assertEqual(calls_err, 2)
            self.assertEqual(payloads_err[0]["resolved_finding_fingerprints"], [])
            self.assertEqual(len(payloads_err[0]["carried_forward_findings"]), 1)

            # Case C: budget exhausted by batch -> 0 verification calls
            exhausted_provider = _RecordingProvider([])
            payloads_budget, _digests_b, calls_budget = analyze_v6_context(
                replace(
                    ctx,
                    max_provider_calls=1,
                    service=_SvcWithProvider(exhausted_provider),
                )
            )
            self.assertEqual(calls_budget, 1)
            self.assertEqual(len(exhausted_provider.requests), 0)
            self.assertEqual(payloads_budget[0]["resolved_finding_fingerprints"], [])
            self.assertEqual(len(payloads_budget[0]["carried_forward_findings"]), 1)

    def test_v6_recovery_engine_end_to_end_verification_and_call_accounting(
        self,
    ) -> None:
        cfg = default_configuration()
        policy_digest, config_digest = compute_trusted_policy_and_config_digests(
            cfg, provider_name="openai-compatible", model_name="gpt-4o-mini"
        )
        prior = _make_prior_finding(
            path="src/caller.py",
            line=50,
            body="Unbounded allocation in caller",
            symbol="caller_fn",
        )
        batch_diff = (
            "diff --git a/src/helper.py b/src/helper.py\n"
            "--- a/src/helper.py\n"
            "+++ b/src/helper.py\n"
            "@@ -1,2 +1,4 @@\n"
            " def alloc_helper(n: int) -> list[int]:\n"
            "+    if n > 1000:\n"
            '+        raise ValueError("allocation too large")\n'
            "     return [0] * n\n"
        )
        hunk_id = canonical_sha256({"path": "src/helper.py", "idx": 0})[:16]
        batch = V6PlannedBatch(
            batch_id="batch-000",
            diff_text=batch_diff,
            diff_sha256=canonical_sha256(batch_diff),
            prompt_bytes=512,
            paths=("src/helper.py",),
            primary_hunk_ids=(hunk_id,),
            parent_hunk_ids=(hunk_id,),
        )
        inv_sha = canonical_sha256(["src/helper.py"])
        excerpt = '+    if n > 1000:\n+        raise ValueError("allocation too large")'

        def _fence_verifier(proof_arg: WriterOwnershipProof) -> dict[str, Any]:
            return {
                "repository_id": proof_arg.repository_id,
                "pull_request": proof_arg.pull_request,
                "pr_head_sha": proof_arg.pr_head_sha,
                "pr_state": "open",
                "active_writer_epoch": proof_arg.writer_epoch,
                "active_run_id": proof_arg.run_id,
                "active_run_attempt": proof_arg.run_attempt,
                "run_status": "in_progress",
                "verified_by_broker": True,
            }

        def _run_recovery(
            *,
            max_provider_calls: int,
            verify_provider: _RecordingProvider,
            operation_id: str,
        ) -> tuple[RecoveryCompleted, UnresolvedResultRecord]:
            pr = _SimulatedPRSurface(head_sha=HEAD_A)
            owner_rec = _make_owner_record(
                slot_key=SLOT_V, operation_id=operation_id, pr_head_sha=HEAD_A
            )
            proof = WriterOwnershipProof(
                repository_id=OW_REPO_ID,
                pull_request=OW_PR_NUMBER,
                operation_id=operation_id,
                run_id=5001,
                run_attempt=1,
                writer_epoch=1,
                pr_head_sha=HEAD_A,
                verified_by_broker=True,
            )
            client = DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(pr.handle_app),
            )
            engine = V6RecoveryEngine(
                client,
                now_fn=lambda: 1_700_000_000.0,
                sleeper=lambda _s: None,
                broker_fence_verifier=_fence_verifier,
                mutation_bound=MutationSanityBound(max_writes=32),
            )

            class _Svc:
                def __init__(self) -> None:
                    self.provider = verify_provider

                def review(self, req: Any) -> ReviewResult:
                    del req
                    return _clean_complete_result()

            def _make_ctx() -> V6FreshAnalysisContext:
                return V6FreshAnalysisContext(
                    owner=OW_OWNER,
                    repo=OW_REPO,
                    repository_id=OW_REPO_ID,
                    pull_request=OW_PR_NUMBER,
                    pr_title="Cross-file fix PR",
                    base_sha=BASE_SHA,
                    merge_base_sha=BASE_SHA,
                    head_sha=HEAD_A,
                    inventory_sha256=inv_sha,
                    inventory=(
                        {
                            "path": "src/helper.py",
                            "status": "modified",
                            "disposition": "text",
                            "hunk_ids": [hunk_id],
                        },
                    ),
                    non_text_changes=(),
                    policy_digest=policy_digest,
                    configuration_digest=config_digest,
                    max_provider_calls=max_provider_calls,
                    planned_batches=(batch,),
                    all_expected_hunk_ids=(hunk_id,),
                    sub_hunks_by_parent={},
                    combined_diff_sha256=canonical_sha256(batch_diff),
                    provider_name="openai-compatible",
                    model_name="gpt-4o-mini",
                    service=_Svc(),
                    prior_head_sha=PRIOR_HEAD_SHA,
                    prior_findings=(prior,),
                    incremental_changed_paths=("src/helper.py",),
                    incremental_changed_lines={"src/helper.py": frozenset({2, 3})},
                    incremental_diff_text=batch_diff,
                )

            req = RecoveryRequest(
                owner=OW_OWNER,
                repo=OW_REPO,
                repository_id=OW_REPO_ID,
                pull_request=OW_PR_NUMBER,
                operation_id=operation_id,
                ownership_proof=proof,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                expected_app_id=OW_APP_ID,
                expected_bot_login=OW_BOT_LOGIN,
                expected_bot_user_id=OW_BOT_USER_ID,
                slot_key=SLOT_V,
                generation=1,
                owner_marker=owner_rec,
                fresh_analysis_context_loader=_make_ctx,
            )
            outcome = engine.recover_and_publish(req)
            self.assertIsInstance(outcome, RecoveryCompleted)
            assert isinstance(outcome, RecoveryCompleted)

            saved_results = [
                rec
                for c in pr.comments
                for rec in extract_v6_record_markers(c["body"])
                if isinstance(rec, UnresolvedResultRecord)
                and rec.operation_id == operation_id
            ]
            self.assertEqual(len(saved_results), 1)
            return outcome, saved_results[0]

        # 1. Verified fixed -> 1 batch call + 1 verification call = 2
        good_vp = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "assessments": [
                                {
                                    "fingerprint": prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/helper.py",
                                    "evidence_excerpt": excerpt,
                                    "rationale": "Bounds check added in src/helper.py alloc_helper.",
                                }
                            ]
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )
        res_ok, saved_ok = _run_recovery(
            max_provider_calls=4,
            verify_provider=good_vp,
            operation_id="op-verify-ok",
        )
        self.assertEqual(res_ok.model_calls_started, 2)
        self.assertEqual(res_ok.operation_model_calls_total, 2)
        self.assertEqual(len(good_vp.requests), 1)
        env_ok = saved_ok.findings_payload[0]
        self.assertEqual(env_ok["resolved_finding_fingerprints"], [prior.fingerprint])
        self.assertEqual(env_ok.get("carried_forward_findings", []), [])
        self.assertEqual(
            env_ok["finding_lifecycles"],
            [{"fingerprint": prior.fingerprint, "state": "fixed"}],
        )

        # 2. Budget exhausted (max_provider_calls=1) -> 1 call total, no HOLD, carried forward
        budget_vp = _RecordingProvider([])
        res_budget, saved_budget = _run_recovery(
            max_provider_calls=1,
            verify_provider=budget_vp,
            operation_id="op-verify-budget",
        )
        self.assertEqual(res_budget.model_calls_started, 1)
        self.assertEqual(res_budget.operation_model_calls_total, 1)
        self.assertEqual(len(budget_vp.requests), 0)
        env_budget = saved_budget.findings_payload[0]
        self.assertEqual(env_budget["resolved_finding_fingerprints"], [])
        self.assertEqual(len(env_budget["carried_forward_findings"]), 1)

        # 3. Verification provider error -> fails closed without HOLD, 2 calls accounted, carried forward
        err_vp = _RecordingProvider([ProviderError("upstream down", transient=True)])
        res_err, saved_err = _run_recovery(
            max_provider_calls=4,
            verify_provider=err_vp,
            operation_id="op-verify-err",
        )
        self.assertEqual(res_err.model_calls_started, 2)
        self.assertEqual(res_err.operation_model_calls_total, 2)
        self.assertEqual(len(err_vp.requests), 1)
        env_err = saved_err.findings_payload[0]
        self.assertEqual(env_err["resolved_finding_fingerprints"], [])
        self.assertEqual(len(env_err["carried_forward_findings"]), 1)
