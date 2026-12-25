"""Tests for bounded diff-grounded verification of carried-forward v6 findings."""

from __future__ import annotations

import io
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
from urllib.parse import urlsplit

from review_sensei_github import v6_fresh_analysis as _v6_fresh_mod
from review_sensei_github.errors import GitHubHTTPTransientError
from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_finding_equivalence import (
    _current_excerpt,
    assess_associations,
)
from review_sensei_github.v6_finding_history import (
    MAX_PRIOR_VERIFICATION_DIFF_BYTES,
    PriorFinding,
    PriorFindingResolution,
    _bound_incremental_diff_with_paths,
    _format_fallback_unified_diff,
    exact_prior_thread_key,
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
    serialize_v6_finding,
)
from review_sensei_github.v6_prior_finding_verification import (
    MAX_VERIFICATION_RESPONSE_BYTES,
    MIN_EVIDENCE_EXCERPT_CHARS,
    _render_verification_prompt,
    verify_carried_forward_prior_findings,
)
from review_sensei_github.v6_recovery_engine import (
    MutationSanityBound,
    RecoveryCompleted,
    RecoveryHold,
    RecoveryRequest,
    V6RecoveryEngine,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    DurableHoldRecord,
    UnresolvedResultRecord,
    WriterOwnershipProof,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
    record_to_dict,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient

from review_sensei.configuration import default_configuration
from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.diff import analyze_diff
from review_sensei.errors import ProviderError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import (
    FindingLifecycleRecord,
    ProviderRequest,
    ProviderResponse,
    ReviewComment,
    ReviewResult,
)
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker, RunOutcome
from review_sensei.providers.decision import OllamaDecisionProvider
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.request_gateway import (
    BoundedInMemoryRequestCache,
    with_request_cache,
)
from review_sensei.review_decision_contract import (
    ReviewDecisionAnswer,
    ReviewDecisionRequest,
    ReviewDecisionResponse,
)
from tests.github.test_v6_finding_history import (
    APP_ID,
    OWNER,
    PR_NUMBER,
    REPO,
    _app_issue_comment,
    _export_transport,
    _git,
    _publication,
    _unresolved_record_for_comment,
)
from tests.github.test_v6_one_writer_runner import (
    APP_ID as OW_APP_ID,
)
from tests.github.test_v6_one_writer_runner import (
    BOT_LOGIN as OW_BOT_LOGIN,
)
from tests.github.test_v6_one_writer_runner import (
    BOT_USER_ID as OW_BOT_USER_ID,
)
from tests.github.test_v6_one_writer_runner import (
    HEAD_A,
    _make_owner_record,
    _ScriptedTransport,
    _SimulatedPRSurface,
)
from tests.github.test_v6_one_writer_runner import (
    OWNER as OW_OWNER,
)
from tests.github.test_v6_one_writer_runner import (
    PR_NUMBER as OW_PR_NUMBER,
)
from tests.github.test_v6_one_writer_runner import (
    REPO as OW_REPO,
)
from tests.github.test_v6_one_writer_runner import (
    REPO_ID as OW_REPO_ID,
)
from tests.support.provider_common_flow_contract import (
    assert_transport_admission,
    ollama_recording_opener,
)

BASE_SHA = "1" * 40
PRIOR_HEAD_SHA = "2" * 40
SLOT_V = f"v6-pr:github.com:{OW_APP_ID}:7780:{OW_REPO_ID}:{OW_PR_NUMBER}"

_TWO_FILE_INC_DIFF = (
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
_OTHER_EXCERPT = "+    validate_timeout_and_bounds()"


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


class V6PriorFindingVerificationTests(unittest.TestCase):
    """Verify explicit diff-grounded verification and all fail-closed invariants."""

    def test_current_window_splits_prior_claims_before_call_but_never_clears_without_proof(
        self,
    ):
        prior = tuple(
            _make_prior_finding(
                path="src/flush.py",
                line=120 + i,
                symbol=f"flush_{i}",
                body=f"Missing guard {i} for buffered values",
            )
            for i in range(2)
        )
        diff = (
            "diff --git a/src/flush.py b/src/flush.py\n"
            "--- a/src/flush.py\n+++ b/src/flush.py\n"
            "@@ -1 +1 @@\n-old\n+assert len(items) <= max_items\n"
        )
        bodies = []

        def opener(request, **kwargs):
            assert_transport_admission(request)
            bodies.append(request.data)
            return io.BytesIO(
                json.dumps(
                    {"response": json.dumps({"head_sha": HEAD_A, "assessments": []})}
                ).encode()
            )

        def run(claims, window, calls):
            bodies.clear()
            tracker = ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=4))
            tracker.request_window_bytes = window
            verified, charged = verify_carried_forward_prior_findings(
                head_sha=HEAD_A,
                prior_head_sha=PRIOR_HEAD_SHA,
                prior_findings=claims,
                merged_result=_clean_complete_result(),
                incremental_changed_paths=("src/flush.py",),
                incremental_diff_text=diff,
                provider=OllamaProvider(model="fixture", opener=opener),
                model="fixture",
                tracker=tracker,
                remaining_provider_calls=calls,
            )
            self.assertEqual(verified, {})
            self.assertEqual(charged, len(bodies))
            self.assertEqual(tracker.charged_input_bytes, sum(map(len, bodies)))

        run(prior[:1], 49_152, 2)
        [first] = bodies
        run(prior, len(first), 2)
        self.assertEqual(len(bodies), 2)
        for claim, body in zip(prior, bodies, strict=True):
            self.assertLessEqual(len(body), len(first))
            prompt = json.loads(body)["prompt"]
            self.assertIn(claim.body, prompt)
            self.assertIn(diff, prompt)
        run(prior, len(first), 1)
        self.assertEqual(bodies, [first])
        run(prior, len(first) - 1, 2)
        self.assertEqual(bodies, [])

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
        scripted = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "head_sha": HEAD_A,
                            "assessments": [
                                {
                                    "fingerprint": prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/flush.py",
                                    "evidence_excerpt": excerpt,
                                    "rationale": "Added explicit max_items length guard inside _flush helper.",
                                }
                            ],
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )

        provider = OllamaProvider(
            model="gpt-4o-mini", opener=ollama_recording_opener(scripted.complete)
        )
        merged = _clean_complete_result()
        verified_fps, calls_used = verify_carried_forward_prior_findings(
            head_sha=HEAD_A,
            prior_head_sha=PRIOR_HEAD_SHA,
            prior_findings=(prior,),
            merged_result=merged,
            incremental_changed_paths=("src/flush.py",),
            incremental_diff_text=inc_diff,
            provider=provider,
            model="gpt-4o-mini",
            remaining_provider_calls=2,
        )

        self.assertEqual(calls_used, 1)
        self.assertEqual(set(verified_fps), frozenset({prior.fingerprint}))
        self.assertEqual(len(scripted.requests), 1)
        prompt = scripted.requests[0].prompt
        self.assertIn("<untrusted-candidate-findings>", prompt)
        self.assertIn("</untrusted-candidate-findings>", prompt)
        self.assertIn("<untrusted-incremental-diff>", prompt)
        self.assertIn("</untrusted-incremental-diff>", prompt)

        reconciled = reconcile_prior_findings(
            head_sha=HEAD_A,
            prior_head_sha=PRIOR_HEAD_SHA,
            prior_findings=(prior,),
            assessments=verified_fps,
            merged_result=replace(
                merged,
                finding_lifecycles=tuple(
                    FindingLifecycleRecord(fingerprint=fp, state="fixed")
                    for fp in sorted(verified_fps)
                ),
            ),
        )
        self.assertEqual(reconciled.resolved_finding_fingerprints, (prior.fingerprint,))
        self.assertEqual(reconciled.carried_forward_findings, ())
        self.assertEqual(len(reconciled.resolutions), 1)
        self.assertEqual(
            reconciled.resolutions[0].reason, verified_fps[prior.fingerprint].reason
        )
        self.assertEqual(reconciled.resolutions[0].status, "fixed")

    def test_cross_file_fix_verified_and_reconciled_end_to_end(self) -> None:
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
                            "head_sha": HEAD_A,
                            "assessments": [
                                {
                                    "fingerprint": prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/helper.py",
                                    "evidence_excerpt": excerpt,
                                    "rationale": "Validation was added directly inside src/helper.py load_helper.",
                                }
                            ],
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )

        merged = _clean_complete_result()
        verified_fps, calls_used = verify_carried_forward_prior_findings(
            head_sha=HEAD_A,
            prior_head_sha=PRIOR_HEAD_SHA,
            prior_findings=(prior,),
            merged_result=merged,
            incremental_changed_paths=("src/helper.py",),
            incremental_diff_text=inc_diff,
            provider=provider,
            remaining_provider_calls=1,
        )
        self.assertEqual(calls_used, 1)
        self.assertEqual(set(verified_fps), frozenset({prior.fingerprint}))
        self.assertIn("src/caller.py", provider.requests[0].prompt)
        self.assertIn("unsafe path", provider.requests[0].prompt)

        reconciled = reconcile_prior_findings(
            head_sha=HEAD_A,
            prior_head_sha=PRIOR_HEAD_SHA,
            prior_findings=(prior,),
            merged_result=merged,
            assessments=verified_fps,
        )
        self.assertEqual(reconciled.resolved_finding_fingerprints, (prior.fingerprint,))
        self.assertEqual(reconciled.carried_forward_findings, ())
        self.assertEqual(len(reconciled.resolutions), 1)
        self.assertEqual(
            reconciled.resolutions[0].reason, verified_fps[prior.fingerprint].reason
        )
        self.assertEqual(reconciled.resolutions[0].status, "fixed")

    def test_spoofed_and_cross_file_excerpts_rejected(self) -> None:
        prior = _make_prior_finding(path="src/mod.py", line=5)
        for label, evidence_path, excerpt in (
            (
                "fabricated_excerpt",
                "src/mod.py",
                "+    completely_fabricated_guard()",
            ),
            (
                "cross_file_quote_spoofing",
                "src/mod.py",
                _OTHER_EXCERPT,
            ),
        ):
            provider = _RecordingProvider(
                [
                    ProviderResponse(
                        text=json.dumps(
                            {
                                "head_sha": HEAD_A,
                                "assessments": [
                                    {
                                        "fingerprint": prior.fingerprint,
                                        "status": "fixed",
                                        "evidence_path": evidence_path,
                                        "evidence_excerpt": excerpt,
                                        "rationale": f"Rejection check for {label} must fail closed.",
                                    }
                                ],
                            }
                        ),
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                    )
                ]
            )
            verified, calls = verify_carried_forward_prior_findings(
                head_sha=HEAD_A,
                prior_head_sha=PRIOR_HEAD_SHA,
                prior_findings=(prior,),
                merged_result=_clean_complete_result(),
                incremental_changed_paths=("src/other.py", "src/mod.py"),
                incremental_diff_text=_TWO_FILE_INC_DIFF,
                provider=provider,
                remaining_provider_calls=1,
            )
            self.assertEqual(calls, 1, msg=label)
            self.assertEqual(set(verified), frozenset(), msg=label)
            self.assertIn("single @@", provider.requests[0].prompt)
            reconciled_neg = reconcile_prior_findings(
                head_sha=HEAD_A,
                prior_head_sha=PRIOR_HEAD_SHA,
                prior_findings=(prior,),
                merged_result=_clean_complete_result(),
                assessments=verified,
            )
            self.assertEqual(
                reconciled_neg.resolved_finding_fingerprints, (), msg=label
            )
            self.assertEqual(
                reconciled_neg.carried_forward_findings, (prior,), msg=label
            )
            self.assertEqual(len(reconciled_neg.resolutions), 1, msg=label)
            self.assertEqual(
                reconciled_neg.resolutions[0].status, "uncertain", msg=label
            )
            self.assertNotEqual(
                reconciled_neg.resolutions[0].reason, "explicit_verification", msg=label
            )

        # Short generic token only (no specific anchor overlap) cross-file spoof -> rejected & carried forward
        weak_prior = _make_prior_finding(
            path="src/caller.py",
            line=15,
            body="Bug in return",
            symbol=None,
            defect_kind=None,
        )
        weak_diff = (
            "diff --git a/src/other.py b/src/other.py\n"
            "--- a/src/other.py\n"
            "+++ b/src/other.py\n"
            "@@ -1,2 +1,3 @@\n"
            " def unrelated_fn(val):\n"
            "+    return val + 1\n"
            "     return val\n"
        )
        weak_provider = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "head_sha": HEAD_A,
                            "assessments": [
                                {
                                    "fingerprint": weak_prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/other.py",
                                    "evidence_excerpt": "+    return val + 1",
                                    "rationale": "Generic short word overlap without specific cross-file anchor must fail closed.",
                                }
                            ],
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )
        verified_weak, calls_weak = verify_carried_forward_prior_findings(
            head_sha=HEAD_A,
            prior_head_sha=PRIOR_HEAD_SHA,
            prior_findings=(weak_prior,),
            merged_result=_clean_complete_result(),
            incremental_changed_paths=("src/other.py",),
            incremental_diff_text=weak_diff,
            provider=weak_provider,
            remaining_provider_calls=1,
        )
        self.assertEqual(calls_weak, 1)
        self.assertEqual(set(verified_weak), frozenset())

        # Symmetric positive case: matching excerpt from another changed file with anchor overlap succeeds.
        cross_prior = _make_prior_finding(
            path="src/caller.py",
            line=12,
            body="Missing validate_timeout_and_bounds check in caller",
            symbol="call_helper",
        )
        cross_provider = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "head_sha": HEAD_A,
                            "assessments": [
                                {
                                    "fingerprint": cross_prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/other.py",
                                    "evidence_excerpt": _OTHER_EXCERPT,
                                    "rationale": "Added validate_timeout_and_bounds directly inside src/other.py helper.",
                                }
                            ],
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )
        verified_pos, calls_pos = verify_carried_forward_prior_findings(
            head_sha=HEAD_A,
            prior_head_sha=PRIOR_HEAD_SHA,
            prior_findings=(cross_prior,),
            merged_result=_clean_complete_result(),
            incremental_changed_paths=("src/other.py", "src/mod.py"),
            incremental_diff_text=_TWO_FILE_INC_DIFF,
            provider=cross_provider,
            remaining_provider_calls=1,
        )
        self.assertEqual(calls_pos, 1)
        self.assertEqual(set(verified_pos), frozenset({cross_prior.fingerprint}))

    def test_cross_hunk_straddling_and_boilerplate_excerpts_rejected(self) -> None:
        prior = _make_prior_finding(
            path="src/auth.py",
            line=10,
            body="Potential None dereference on user.token in login_user",
            symbol="login_user",
        )
        two_hunk_with_multi_import = (
            "diff --git a/src/auth.py b/src/auth.py\n"
            "--- a/src/auth.py\n"
            "+++ b/src/auth.py\n"
            "@@ -1,2 +1,5 @@\n"
            " def first_hunk():\n"
            "+    import os\n"
            "+    import sys\n"
            "+    end_hunk_one(user_token)\n"
            "     return True\n"
            "@@ -40,2 +43,3 @@\n"
            " def second_hunk():\n"
            "+    start_hunk_two(login_user)\n"
            "     return False\n"
            "diff --git a/src/unrelated.py b/src/unrelated.py\n"
            "--- a/src/unrelated.py\n"
            "+++ b/src/unrelated.py\n"
            "@@ -1,1 +1,2 @@\n"
            " CONST_OLD = 1\n"
            "+CONST_UNRELATED = 12345\n"
        )
        bad_cases = (
            (
                "cross_hunk_straddle",
                "src/auth.py",
                "+    end_hunk_one(user_token)\n     return True\n+    start_hunk_two(login_user)",
            ),
            (
                "pure_import_boilerplate",
                "src/auth.py",
                "+    import os\n+    import sys",
            ),
            (
                "unrelated_constant_no_anchor",
                "src/unrelated.py",
                "+CONST_UNRELATED = 12345",
            ),
            (
                "same_hunk_skipped_line_newline_stitch",
                "src/auth.py",
                "def second_hunk():\n     return False",
            ),
            (
                "same_hunk_skipped_line_space_stitch",
                "src/auth.py",
                "def first_hunk(): +    end_hunk_one(user_token)",
            ),
        )
        for label, ev_path, ev_excerpt in bad_cases:
            provider = _RecordingProvider(
                [
                    ProviderResponse(
                        text=json.dumps(
                            {
                                "head_sha": HEAD_A,
                                "assessments": [
                                    {
                                        "fingerprint": prior.fingerprint,
                                        "status": "fixed",
                                        "evidence_path": ev_path,
                                        "evidence_excerpt": ev_excerpt,
                                        "rationale": f"Rejected case {label} must fail closed.",
                                    }
                                ],
                            }
                        ),
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                    )
                ]
            )
            verified, calls = verify_carried_forward_prior_findings(
                head_sha=HEAD_A,
                prior_head_sha=PRIOR_HEAD_SHA,
                prior_findings=(prior,),
                merged_result=_clean_complete_result(),
                incremental_changed_paths=("src/auth.py", "src/unrelated.py"),
                incremental_diff_text=two_hunk_with_multi_import,
                provider=provider,
                remaining_provider_calls=1,
            )
            self.assertEqual(calls, 1, msg=label)
            self.assertEqual(set(verified), frozenset(), msg=label)
            reconciled = reconcile_prior_findings(
                head_sha=HEAD_A,
                prior_head_sha=PRIOR_HEAD_SHA,
                prior_findings=(prior,),
                merged_result=_clean_complete_result(),
                assessments=verified,
            )
            self.assertEqual(reconciled.resolved_finding_fingerprints, (), msg=label)
            self.assertEqual(reconciled.carried_forward_findings, (prior,), msg=label)
            self.assertEqual(len(reconciled.resolutions), 1, msg=label)
            self.assertEqual(reconciled.resolutions[0].status, "uncertain", msg=label)
            self.assertNotEqual(
                reconciled.resolutions[0].reason, "explicit_verification", msg=label
            )

    def test_invalid_paths_short_fields_status_and_duplicates_rejected(self) -> None:
        prior = _make_prior_finding(path="src/mod.py", line=5)
        prior_2 = _make_prior_finding(
            path="src/mod.py",
            line=15,
            body="Second blocking finding missing timeout check",
            symbol="call_api",
        )
        short_excerpt = "+tail = 2"
        self.assertLess(
            sum(1 for ch in short_excerpt if not ch.isspace()),
            MIN_EVIDENCE_EXCERPT_CHARS,
        )

        cases: list[tuple[str, dict[str, Any]]] = [
            (
                "path_outside_incremental_changed_paths",
                {
                    "head_sha": HEAD_A,
                    "assessments": [
                        {
                            "fingerprint": prior.fingerprint,
                            "status": "fixed",
                            "evidence_path": "src/unmodified.py",
                            "evidence_excerpt": _OTHER_EXCERPT,
                            "rationale": "Path outside incremental_changed_paths must be rejected.",
                        }
                    ],
                },
            ),
            (
                "traversal_path_rejected",
                {
                    "head_sha": HEAD_A,
                    "assessments": [
                        {
                            "fingerprint": prior.fingerprint,
                            "status": "fixed",
                            "evidence_path": "../src/other.py",
                            "evidence_excerpt": _OTHER_EXCERPT,
                            "rationale": "Traversal path must fail validate_repository_path.",
                        }
                    ],
                },
            ),
            (
                "short_excerpt_below_threshold",
                {
                    "head_sha": HEAD_A,
                    "assessments": [
                        {
                            "fingerprint": prior.fingerprint,
                            "status": "fixed",
                            "evidence_path": "src/mod.py",
                            "evidence_excerpt": short_excerpt,
                            "rationale": "Excerpt shorter than MIN_EVIDENCE_EXCERPT_CHARS must fail.",
                        }
                    ],
                },
            ),
            (
                "short_rationale",
                {
                    "head_sha": HEAD_A,
                    "assessments": [
                        {
                            "fingerprint": prior.fingerprint,
                            "status": "fixed",
                            "evidence_path": "src/other.py",
                            "evidence_excerpt": _OTHER_EXCERPT,
                            "rationale": "Fixed in other.py.",
                        }
                    ],
                },
            ),
            (
                "non_fixed_statuses",
                {
                    "head_sha": HEAD_A,
                    "assessments": [
                        {
                            "fingerprint": prior.fingerprint,
                            "status": "still_present",
                            "evidence_path": "src/other.py",
                            "evidence_excerpt": _OTHER_EXCERPT,
                            "rationale": "The diff in src/other.py does not address the bug.",
                        },
                        {
                            "fingerprint": prior_2.fingerprint,
                            "status": "uncertain",
                            "evidence_path": "src/other.py",
                            "evidence_excerpt": _OTHER_EXCERPT,
                            "rationale": "Insufficient evidence in diff to confirm fix.",
                        },
                    ],
                },
            ),
            (
                "duplicate_fingerprint",
                {
                    "head_sha": HEAD_A,
                    "assessments": [
                        {
                            "fingerprint": prior.fingerprint,
                            "status": "fixed",
                            "evidence_path": "src/other.py",
                            "evidence_excerpt": _OTHER_EXCERPT,
                            "rationale": "First entry for duplicate fingerprint should fail closed.",
                        },
                        {
                            "fingerprint": prior.fingerprint,
                            "status": "still_present",
                            "evidence_path": "src/other.py",
                            "evidence_excerpt": _OTHER_EXCERPT,
                            "rationale": "Second entry creates conflict for same fingerprint.",
                        },
                    ],
                },
            ),
        ]

        for label, payload in cases:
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
                head_sha=HEAD_A,
                prior_head_sha=PRIOR_HEAD_SHA,
                prior_findings=(prior, prior_2),
                merged_result=_clean_complete_result(),
                incremental_changed_paths=("src/other.py", "src/mod.py"),
                incremental_diff_text=_TWO_FILE_INC_DIFF,
                provider=provider,
                remaining_provider_calls=1,
            )
            self.assertEqual(calls, 1, msg=label)
            self.assertEqual(set(verified), frozenset(), msg=label)
            reconciled = reconcile_prior_findings(
                head_sha=HEAD_A,
                prior_head_sha=PRIOR_HEAD_SHA,
                prior_findings=(prior,),
                merged_result=_clean_complete_result(),
                assessments=verified,
            )
            self.assertEqual(reconciled.resolved_finding_fingerprints, (), msg=label)
            self.assertEqual(reconciled.carried_forward_findings, (prior,), msg=label)
            self.assertEqual(len(reconciled.resolutions), 1, msg=label)
            self.assertEqual(reconciled.resolutions[0].status, "uncertain", msg=label)
            self.assertNotEqual(
                reconciled.resolutions[0].reason, "explicit_verification", msg=label
            )

    def test_malformed_json_oversized_and_provider_errors_fail_closed(self) -> None:
        prior = _make_prior_finding(path="src/mod.py", line=5)
        for bad_outcome in (
            ProviderResponse(
                text="not json {{{", provider="openai-compatible", model="gpt-4o-mini"
            ),
            ProviderResponse(
                text=json.dumps(
                    {
                        "head_sha": HEAD_A,
                        "assessments": "x" * (MAX_VERIFICATION_RESPONSE_BYTES + 100),
                    }
                ),
                provider="openai-compatible",
                model="gpt-4o-mini",
            ),
            ProviderError("upstream 503", transient=True),
            TimeoutError("timed out"),
        ):
            provider = _RecordingProvider([bad_outcome])
            verified, calls = verify_carried_forward_prior_findings(
                head_sha=HEAD_A,
                prior_head_sha=PRIOR_HEAD_SHA,
                prior_findings=(prior,),
                merged_result=_clean_complete_result(),
                incremental_changed_paths=("src/other.py", "src/mod.py"),
                incremental_diff_text=_TWO_FILE_INC_DIFF,
                provider=provider,
                remaining_provider_calls=1,
            )
            self.assertEqual(calls, 1)
            self.assertEqual(set(verified), frozenset())

        # Unexpected programming bugs (AttributeError, TypeError) are not swallowed.
        for bug_exc in (
            AttributeError("unexpected internal bug"),
            TypeError("internal signature bug"),
        ):
            buggy_provider = _RecordingProvider([bug_exc])
            with self.assertRaises(type(bug_exc)):
                verify_carried_forward_prior_findings(
                    head_sha=HEAD_A,
                    prior_head_sha=PRIOR_HEAD_SHA,
                    prior_findings=(prior,),
                    merged_result=_clean_complete_result(),
                    incremental_changed_paths=("src/other.py", "src/mod.py"),
                    incremental_diff_text=_TWO_FILE_INC_DIFF,
                    provider=buggy_provider,
                    remaining_provider_calls=1,
                )

        # Missing matching diff paths and tight prompt caps emit explicit skip reasons.
        with self.assertLogs(
            "review_sensei_github.v6_prior_finding_verification", level="INFO"
        ) as unmatched_log:
            v_unmatched, c_unmatched = verify_carried_forward_prior_findings(
                head_sha=HEAD_A,
                prior_head_sha=PRIOR_HEAD_SHA,
                prior_findings=(prior,),
                merged_result=_clean_complete_result(),
                incremental_changed_paths=("src/never_parsed.py",),
                incremental_diff_text=_TWO_FILE_INC_DIFF,
                provider=_RecordingProvider([]),
                remaining_provider_calls=1,
            )
        self.assertEqual((v_unmatched, c_unmatched), ({}, 0))
        self.assertTrue(
            any("reason=no_matching_diff_paths" in m for m in unmatched_log.output)
        )

        with self.assertLogs(
            "review_sensei_github.v6_prior_finding_verification", level="INFO"
        ) as cap_log:
            v_cap, c_cap = verify_carried_forward_prior_findings(
                head_sha=HEAD_A,
                prior_head_sha=PRIOR_HEAD_SHA,
                prior_findings=(prior,),
                merged_result=_clean_complete_result(),
                incremental_changed_paths=("src/other.py",),
                incremental_diff_text=_TWO_FILE_INC_DIFF,
                provider=_RecordingProvider([]),
                remaining_provider_calls=1,
                max_prompt_bytes=32,
            )
        self.assertEqual((v_cap, c_cap), ({}, 0))
        self.assertTrue(
            any("reason=prompt_budget_insufficient" in m for m in cap_log.output)
        )

    def test_mixed_assessments_accept_only_valid_entries(self) -> None:
        prior = _make_prior_finding(
            path="src/mod.py",
            line=5,
            body="Missing validate_timeout_and_bounds check in mod",
            symbol="mod_call",
        )
        prior_2 = _make_prior_finding(
            path="src/mod.py",
            line=15,
            body="Second blocking finding missing timeout check",
            symbol="call_api",
        )
        mixed_provider = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "head_sha": HEAD_A,
                            "assessments": [
                                {
                                    "fingerprint": prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/other.py",
                                    "evidence_excerpt": _OTHER_EXCERPT,
                                    "rationale": "Added validate_timeout_and_bounds call in helper.",
                                },
                                {
                                    "fingerprint": prior_2.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/other.py",
                                    "evidence_excerpt": "+bogus()",
                                    "rationale": "Fabricated second entry must be ignored.",
                                },
                            ],
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )
        verified_mixed, calls_mixed = verify_carried_forward_prior_findings(
            head_sha=HEAD_A,
            prior_head_sha=PRIOR_HEAD_SHA,
            prior_findings=(prior, prior_2),
            merged_result=_clean_complete_result(),
            incremental_changed_paths=("src/other.py", "src/mod.py"),
            incremental_diff_text=_TWO_FILE_INC_DIFF,
            provider=mixed_provider,
            remaining_provider_calls=1,
        )
        self.assertEqual(calls_mixed, 1)
        self.assertEqual(set(verified_mixed), frozenset({prior.fingerprint}))

    def test_zero_call_preconditions_skip_provider(self) -> None:
        prior = _make_prior_finding(path="src/mod.py", line=5)
        human_only = _make_prior_finding(path="src/mod.py", line=5, needs_human=True)
        unsupported_pf = _make_prior_finding(path="src/unsupported.bin", line=None)

        zero_call_cases: list[tuple[str, dict[str, Any]]] = [
            (
                "needs_human_excluded",
                dict(
                    prior_findings=(human_only,),
                    merged_result=_clean_complete_result(),
                    incremental_changed_paths=("src/other.py",),
                    incremental_diff_text=_TWO_FILE_INC_DIFF,
                    remaining_provider_calls=1,
                ),
            ),
            (
                "unsupported_path_excluded",
                dict(
                    prior_findings=(unsupported_pf,),
                    merged_result=_clean_complete_result(),
                    incremental_changed_paths=("src/other.py",),
                    incremental_diff_text=_TWO_FILE_INC_DIFF,
                    unsupported_paths=("src/unsupported.bin",),
                    remaining_provider_calls=1,
                ),
            ),
            (
                "budget_exhausted",
                dict(
                    prior_findings=(prior,),
                    merged_result=_clean_complete_result(),
                    incremental_changed_paths=("src/other.py",),
                    incremental_diff_text=_TWO_FILE_INC_DIFF,
                    remaining_provider_calls=0,
                ),
            ),
            (
                "empty_incremental_diff",
                dict(
                    prior_findings=(prior,),
                    merged_result=_clean_complete_result(),
                    incremental_changed_paths=("src/other.py",),
                    incremental_diff_text="",
                    remaining_provider_calls=1,
                ),
            ),
            (
                "empty_incremental_changed_paths",
                dict(
                    prior_findings=(prior,),
                    merged_result=_clean_complete_result(),
                    incremental_changed_paths=(),
                    incremental_diff_text=_TWO_FILE_INC_DIFF,
                    remaining_provider_calls=1,
                ),
            ),
            (
                "partial_review",
                dict(
                    prior_findings=(prior,),
                    merged_result=_clean_complete_result(review_status="partial"),
                    incremental_changed_paths=("src/other.py",),
                    incremental_diff_text=_TWO_FILE_INC_DIFF,
                    remaining_provider_calls=1,
                ),
            ),
        ]
        for label, kwargs in zero_call_cases:
            provider = _RecordingProvider([])
            verified_z, calls_z = verify_carried_forward_prior_findings(
                head_sha=HEAD_A,
                prior_head_sha=PRIOR_HEAD_SHA,
                provider=provider,
                **kwargs,
            )
            self.assertEqual(calls_z, 0, msg=label)
            self.assertEqual(set(verified_z), frozenset(), msg=label)
            self.assertEqual(len(provider.requests), 0, msg=label)

    def test_prompt_shrinking_excludes_omitted_diff_from_prompt_and_validation(
        self,
    ) -> None:
        prior = _make_prior_finding(
            path="src/caller.py",
            line=10,
            body="Missing validate_kept_bounds check in caller",
            symbol="call_kept",
        )
        kept_diff = (
            "diff --git a/src/kept.py b/src/kept.py\n"
            "--- a/src/kept.py\n"
            "+++ b/src/kept.py\n"
            "@@ -1,2 +1,3 @@\n"
            " def kept_guard():\n"
            "+    validate_kept_bounds()\n"
            "     return True\n"
        )
        omitted_lines = "\n".join(
            f"+omitted_line_{idx:03d} = {'z' * 40}" for idx in range(40)
        )
        omitted_diff = (
            "diff --git a/src/omitted.py b/src/omitted.py\n"
            "--- a/src/omitted.py\n"
            "+++ b/src/omitted.py\n"
            "@@ -1,1 +1,41 @@\n"
            " base_omitted = 0\n"
            f"{omitted_lines}\n"
        )
        combined_diff = kept_diff + omitted_diff

        # Compute tight_cap using BOTH paths already included in metadata so headroom is exact.
        baseline_rendered = _render_verification_prompt(
            head_sha=HEAD_A,
            prior_head_sha=PRIOR_HEAD_SHA,
            candidates=(prior,),
            incremental_changed_paths=("src/kept.py", "src/omitted.py"),
            incremental_diff_text=kept_diff,
            max_prompt_bytes=48 * 1024,
        )
        assert baseline_rendered is not None
        tight_cap = len(baseline_rendered[0].encode("utf-8")) + 64

        # Case 1: provider cites src/omitted.py (omitted after shrinking) -> rejected fail-closed!
        omitted_excerpt = f"+omitted_line_010 = {'z' * 40}"
        spoof_shrunk_provider = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "head_sha": HEAD_A,
                            "assessments": [
                                {
                                    "fingerprint": prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/omitted.py",
                                    "evidence_excerpt": omitted_excerpt,
                                    "rationale": "Citing omitted.py content shrunk out of the prompt must fail.",
                                }
                            ],
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )
        verified_omitted, calls_omitted = verify_carried_forward_prior_findings(
            head_sha=HEAD_A,
            prior_head_sha=PRIOR_HEAD_SHA,
            prior_findings=(prior,),
            merged_result=_clean_complete_result(),
            incremental_changed_paths=("src/kept.py", "src/omitted.py"),
            incremental_diff_text=combined_diff,
            provider=spoof_shrunk_provider,
            remaining_provider_calls=1,
            max_prompt_bytes=tight_cap,
        )
        self.assertEqual(calls_omitted, 1)
        self.assertEqual(set(verified_omitted), frozenset())
        prompt = spoof_shrunk_provider.requests[0].prompt
        self.assertLessEqual(len(prompt.encode("utf-8")), tight_cap)
        self.assertIn("src/kept.py", prompt)
        self.assertNotIn("src/omitted.py", prompt)

        # Case 2: provider cites src/kept.py (present in shrunk prompt) -> accepted!
        kept_provider = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "head_sha": HEAD_A,
                            "assessments": [
                                {
                                    "fingerprint": prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/kept.py",
                                    "evidence_excerpt": "+    validate_kept_bounds()",
                                    "rationale": "Citing kept_bounds present in the shrunk diff succeeds.",
                                }
                            ],
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )
        verified_kept, calls_kept = verify_carried_forward_prior_findings(
            head_sha=HEAD_A,
            prior_head_sha=PRIOR_HEAD_SHA,
            prior_findings=(prior,),
            merged_result=_clean_complete_result(),
            incremental_changed_paths=("src/kept.py", "src/omitted.py"),
            incremental_diff_text=combined_diff,
            provider=kept_provider,
            remaining_provider_calls=1,
            max_prompt_bytes=tight_cap,
        )
        self.assertEqual(calls_kept, 1)
        self.assertEqual(set(verified_kept), frozenset({prior.fingerprint}))

    def test_fallback_truncated_diff_gates_omitted_files_from_verification(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            _git(repo_dir, "init")
            (repo_dir / "src").mkdir()
            (repo_dir / "src" / "aaa_big.py").write_text("x = 0\n", encoding="utf-8")
            (repo_dir / "src" / "zzz_fix.py").write_text(
                "def fix_target(v):\n    return v\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "base")
            base_sha = _git(repo_dir, "rev-parse", "HEAD")

            # Push 1 adds a blocking issue in src/caller.py
            (repo_dir / "src" / "caller.py").write_text(
                "def call_it(v):\n    return v.strip()\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 1")
            head1_sha = _git(repo_dir, "rev-parse", "HEAD")

            prior_comment = ReviewComment(
                path="src/caller.py",
                line=2,
                side="RIGHT",
                body="Potential None dereference in call_it",
                blocking=True,
                severity="high",
                symbol="call_it",
                defect_kind="null_dereference",
            )
            prior_rec = _unresolved_record_for_comment(
                head_sha=head1_sha, comment=prior_comment
            )

            # Push 2 creates a multi-hunk > 24 KiB diff in src/aaa_big.py (hunk 1 small and
            # complete, hunk 2 overflowing 24 KiB) and a small fix in src/zzz_fix.py.
            # Tree+blob fallback visits sorted paths, so src/aaa_big.py hunk 2 is trimmed at
            # a complete hunk boundary and src/zzz_fix.py is omitted while incremental_changed_paths retains both.
            big_lines = [f"big_{i:04d} = {'a' * 50}" for i in range(520)]
            big_lines[0] = "big_0000 = 1"
            (repo_dir / "src" / "aaa_big.py").write_text(
                "\n".join(big_lines) + "\n", encoding="utf-8"
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 1b base big")
            # Re-base aaa_big so push 2 produces two distinct hunks (top + bottom)
            (repo_dir / "src" / "aaa_big.py").write_text(
                "x = 0\n"
                + "\n".join(f"keep_{i} = {i}" for i in range(1, 30))
                + "\n"
                + "\n".join(big_lines[30:])
                + "\n",
                encoding="utf-8",
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 1c")
            head1_sha = _git(repo_dir, "rev-parse", "HEAD")
            prior_rec = _unresolved_record_for_comment(
                head_sha=head1_sha, comment=prior_comment
            )

            # Push 2 edits top hunk (small) and bottom hunk (huge > 24 KiB) of src/aaa_big.py + src/zzz_fix.py.
            p2_big = (
                ["x = 1"]
                + [f"keep_{i} = {i}" for i in range(1, 30)]
                + [f"changed_{i:04d} = {'b' * 55}" for i in range(520)]
            )
            (repo_dir / "src" / "aaa_big.py").write_text(
                "\n".join(p2_big) + "\n", encoding="utf-8"
            )
            (repo_dir / "src" / "zzz_fix.py").write_text(
                "def fix_target(v):\n    if v is None:\n        raise ValueError('v required')\n    return v\n",
                encoding="utf-8",
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "push 2")
            head2_sha = _git(repo_dir, "rev-parse", "HEAD")

            transport = _export_transport(
                repo_dir,
                base_sha=base_sha,
                head_sha=head2_sha,
                issue_comments=[_app_issue_comment(comment_id=501, record=prior_rec)],
                confirmed=(prior_rec,),
            )
            history = load_prior_finding_history(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                current_head_sha=head2_sha,
                workflow_token_transport=transport,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                expected_app_id=APP_ID,
            )

            self.assertIn("src/aaa_big.py", history.incremental_changed_paths)
            self.assertIn("src/zzz_fix.py", history.incremental_changed_paths)
            self.assertEqual(history.incremental_diff_covered_paths, ())
            self.assertNotIn("src/zzz_fix.py", history.incremental_diff_text)
            parsed_fallback = analyze_diff(history.incremental_diff_text)
            self.assertEqual(len(parsed_fallback.hunk_records), 1)

            # Even if the provider tries to claim src/zzz_fix.py fixed it, it is gated out
            # of prompt paths and rejected fail-closed.
            provider = _RecordingProvider(
                [
                    ProviderResponse(
                        text=json.dumps(
                            {
                                "head_sha": head2_sha,
                                "assessments": [
                                    {
                                        "fingerprint": history.prior_findings[
                                            0
                                        ].fingerprint,
                                        "status": "fixed",
                                        "evidence_path": "src/zzz_fix.py",
                                        "evidence_excerpt": "+    if v is None:",
                                        "rationale": "Omitted file must not be accepted when truncated out.",
                                    }
                                ],
                            }
                        ),
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                    )
                ]
            )
            verified, calls = verify_carried_forward_prior_findings(
                head_sha=head2_sha,
                prior_head_sha=history.prior_head_sha,
                prior_findings=history.prior_findings,
                merged_result=_clean_complete_result(),
                incremental_changed_paths=history.incremental_changed_paths,
                incremental_diff_text=history.incremental_diff_text,
                incremental_diff_covered_paths=history.incremental_diff_covered_paths,
                provider=provider,
                remaining_provider_calls=1,
            )
            self.assertEqual(calls, 0)
            self.assertEqual(verified, {})
            self.assertEqual(provider.requests, [])

            # Untruncated diff ending with a mode-only / empty-hunk file header preserves valid earlier hunks.
            mode_tail_diff = (
                "diff --git a/src/a.py b/src/a.py\n"
                "--- a/src/a.py\n"
                "+++ b/src/a.py\n"
                "@@ -1,1 +1,2 @@\n"
                " keep = 1\n"
                "+added_guard = 2\n"
                "diff --git a/src/chmod.sh b/src/chmod.sh\n"
                "old mode 100644\n"
                "new mode 100755\n"
            )
            bounded_mode, cov_mode = _bound_incremental_diff_with_paths(
                mode_tail_diff, max_bytes=4096
            )
            self.assertEqual(cov_mode, ("src/a.py",))
            self.assertIn("+added_guard = 2", bounded_mode)

            # Truncation landing at a --- / +++ tail trims back cleanly to the preceding complete file.
            two_part_diff = (
                "diff --git a/src/a.py b/src/a.py\n"
                "--- a/src/a.py\n"
                "+++ b/src/a.py\n"
                "@@ -1,1 +1,2 @@\n"
                " keep = 1\n"
                "+added_guard = 2\n"
                "--- a/src/tail.py\n"
                "+++ b/src/tail.py\n"
                "@@ -1,1 +1,2 @@\n"
                " tail_keep = 0\n"
                "+tail_extra = " + ("x" * 100) + "\n"
            )
            head_len = len(two_part_diff.split("--- a/src/tail.py")[0].encode("utf-8"))
            tail_header_cap = head_len + len("--- a/src/tail.py\n+++ b/src/tail.py\n")
            bounded_tail, cov_tail = _bound_incremental_diff_with_paths(
                two_part_diff, max_bytes=tail_header_cap
            )
            self.assertEqual(cov_tail, ("src/a.py",))
            self.assertNotIn("tail.py", bounded_tail)

            # Fallback unified diff chunk always ends cleanly with a trailing newline even without source newline.
            chunk = _format_fallback_unified_diff(
                "src/no_nl.py",
                [
                    "--- a/src/no_nl.py",
                    "+++ b/src/no_nl.py",
                    "@@ -1 +1 @@",
                    "-old",
                    "+new",
                ],
            )
            self.assertTrue(chunk.endswith("\n"))
            self.assertEqual(len(analyze_diff(chunk).hunk_records), 1)

    def test_compare_endpoint_captures_and_bounds_incremental_diff_text(self) -> None:
        large_patch = (
            "@@ -1,1 +1,3 @@\n"
            " keep_head = 0\n"
            "+line_0000 = 'ok'\n"
            "+line_0001 = 'ok'\n"
            "@@ -50,1 +52,600 @@\n"
            " keep_tail = 0\n"
            + "".join(f"+tail_{i:04d} = {'x' * 60}\n" for i in range(600))
        )
        seen_paths: list[str] = []

        class _CompareTransport:
            review = {}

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
                url_path = urlsplit(path).path
                seen_paths.append(url_path)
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
                    markers, self.review = _publication(rec, 10)
                    return (
                        200,
                        {},
                        [_app_issue_comment(comment_id=1, record=rec), *markers],
                    )
                if url_path.endswith("/reviews"):
                    return 200, {}, [self.review]
                if url_path == "/graphql":
                    return (
                        200,
                        {},
                        {
                            "data": {
                                "repository": {
                                    "pullRequest": {
                                        "headRefOid": HEAD_A,
                                        "reviewThreads": {
                                            "nodes": [],
                                            "pageInfo": {"hasNextPage": False},
                                        },
                                    }
                                }
                            }
                        },
                    )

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
        self.assertTrue(any("/compare/" in p for p in seen_paths))
        self.assertEqual(history.prior_head_sha, PRIOR_HEAD_SHA)
        self.assertEqual(history.incremental_changed_paths, ("src/big.py",))
        self.assertEqual(history.incremental_diff_covered_paths, ())
        self.assertIn("@@ -1,1 +1,3 @@", history.incremental_diff_text)
        self.assertIn("+line_0000 = 'ok'", history.incremental_diff_text)
        self.assertNotIn("@@ -50,1 +52,600 @@", history.incremental_diff_text)
        parsed_bounded = analyze_diff(history.incremental_diff_text)
        self.assertEqual(len(parsed_bounded.hunk_records), 1)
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
        prior_cross_fixed = _make_prior_finding(
            path="src/helper.py",
            line=5,
            body="Fixed cross-file and untouched in current review",
            symbol="helper_fn",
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
        prior_needs_human = _make_prior_finding(
            path="src/human.py",
            line=8,
            body="Needs human assessment must never be auto-fixed",
            needs_human=True,
            symbol="human_fn",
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
            prior_findings=(
                prior_fixed,
                prior_cross_fixed,
                prior_rereported,
                prior_untouched,
                prior_needs_human,
            ),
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
        unknown_fp = "e" * 64
        payloads, _ = finalize_v6_fresh_analysis_result(
            ctx,
            (batch_res,),
            assessments={
                fp: PriorFindingResolution(
                    fp,
                    ctx.head_sha,
                    "fixed",
                    "The added guard handles the missing validation.",
                    "src/a.py",
                    "+validate_input(value)",
                )
                for fp in (
                    prior_fixed.fingerprint,
                    prior_cross_fixed.fingerprint,
                    prior_needs_human.fingerprint,
                    unknown_fp,
                )
            },
        )
        env = payloads[0]
        self.assertEqual([f["path"] for f in env["findings"]], ["src/b.py"])
        lifecycles = {
            item["fingerprint"]: item["state"] for item in env["finding_lifecycles"]
        }
        self.assertEqual(lifecycles[prior_fixed.fingerprint], "fixed")
        self.assertEqual(lifecycles[prior_cross_fixed.fingerprint], "fixed")
        self.assertEqual(lifecycles[prior_rereported.fingerprint], "still-present")
        self.assertEqual(lifecycles[prior_untouched.fingerprint], "still-present")
        self.assertEqual(lifecycles[prior_needs_human.fingerprint], "still-present")
        self.assertEqual(lifecycles[unrelated_fp], "new")
        self.assertNotIn(unknown_fp, lifecycles)
        self.assertEqual(
            set(env["resolved_finding_fingerprints"]),
            {prior_fixed.fingerprint, prior_cross_fixed.fingerprint},
        )
        self.assertEqual(
            {cf["fingerprint"] for cf in env.get("carried_forward_findings", [])},
            {
                prior_untouched.fingerprint,
                prior_needs_human.fingerprint,
                prior_rereported.fingerprint,
            },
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

            self.assertTrue(ctx.incremental_diff_text)
            self.assertIn("guard_input", ctx.incremental_diff_text)

            class _SvcWithProvider:
                def __init__(self, provider: _RecordingProvider) -> None:
                    self.provider = provider
                    self.requests: list[Any] = []

                def run(self, req: Any, budget: Any = None) -> SimpleNamespace:
                    del budget
                    self.requests.append(req)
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
                                "head_sha": head2_sha,
                                "assessments": [
                                    {
                                        "fingerprint": prior_fp,
                                        "status": "fixed",
                                        "evidence_path": "mod.py",
                                        "evidence_excerpt": "+def guard_input(x):\n+    if x is None:",
                                        "rationale": "Added guard_input None check in upper hunk of mod.py.",
                                    }
                                ],
                            }
                        ),
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                    )
                ]
            )
            svc_good = _SvcWithProvider(good_provider)
            with mock.patch.object(
                _v6_fresh_mod,
                "_merge_and_admit_batch_results",
                wraps=_v6_fresh_mod._merge_and_admit_batch_results,
            ) as merge_spy:
                payloads, _digests, calls = analyze_v6_context(
                    replace(ctx, max_provider_calls=4, service=svc_good)
                )
            self.assertEqual(merge_spy.call_count, 1)

            # verify_context_carried_forward_fixes itself never re-merges when merged_result is provided.
            reused_provider = _RecordingProvider(
                [
                    ProviderResponse(
                        text=json.dumps(
                            {
                                "head_sha": head2_sha,
                                "assessments": [
                                    {
                                        "fingerprint": prior_fp,
                                        "status": "fixed",
                                        "evidence_path": "mod.py",
                                        "evidence_excerpt": "+def guard_input(x):\n+    if x is None:",
                                        "rationale": "Added guard_input None check in upper hunk of mod.py.",
                                    }
                                ],
                            }
                        ),
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                    )
                ]
            )
            with mock.patch.object(
                _v6_fresh_mod,
                "_merge_and_admit_batch_results",
                side_effect=AssertionError("must not re-merge batch results"),
            ):
                reused_fixed, reused_calls = (
                    _v6_fresh_mod.verify_context_carried_forward_fixes(
                        replace(
                            ctx,
                            max_provider_calls=4,
                            service=_SvcWithProvider(reused_provider),
                        ),
                        merged_result=_clean_complete_result(),
                        remaining_provider_calls=1,
                    )
                )
            self.assertEqual(reused_calls, 1)
            self.assertEqual(set(reused_fixed), frozenset({prior_fp}))
            self.assertEqual(calls, 2)
            self.assertEqual(len(svc_good.requests), 1)
            self.assertEqual(len(good_provider.requests), 1)
            env = payloads[0]
            self.assertEqual(env["resolved_finding_fingerprints"], [prior_fp])
            self.assertEqual(env.get("carried_forward_findings", []), [])
            self.assertEqual(
                env["finding_lifecycles"], [{"fingerprint": prior_fp, "state": "fixed"}]
            )

            # Case B: verification provider error -> +1 call, fails closed without raising
            err_provider = _RecordingProvider([ProviderError("502", transient=True)])
            svc_err = _SvcWithProvider(err_provider)
            payloads_err, _digests_err, calls_err = analyze_v6_context(
                replace(ctx, max_provider_calls=4, service=svc_err)
            )
            self.assertEqual(calls_err, 2)
            self.assertEqual(len(svc_err.requests), 1)
            self.assertEqual(payloads_err[0]["resolved_finding_fingerprints"], [])
            self.assertEqual(len(payloads_err[0]["carried_forward_findings"]), 1)

            # Case C: budget exhausted by batch -> batch runs (1 call), 0 verification calls, reason logged
            exhausted_provider = _RecordingProvider([])
            svc_budget = _SvcWithProvider(exhausted_provider)
            with self.assertLogs(
                "review_sensei_github.v6_fresh_analysis", level="INFO"
            ) as log_cm:
                payloads_budget, _digests_b, calls_budget = analyze_v6_context(
                    replace(ctx, max_provider_calls=1, service=svc_budget)
                )
            self.assertEqual(calls_budget, 1)
            self.assertLessEqual(calls_budget, 1)
            self.assertEqual(len(svc_budget.requests), 1)
            self.assertEqual(len(exhausted_provider.requests), 0)
            self.assertTrue(
                any("reason=provider_budget_exhausted" in m for m in log_cm.output)
            )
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

        def _run_recovery(
            *,
            max_provider_calls: int,
            verify_provider: _RecordingProvider,
            operation_id: str,
        ) -> tuple[RecoveryCompleted, UnresolvedResultRecord, _SimulatedPRSurface]:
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

            svc_batches: list[str] = []

            class _Svc:
                def __init__(self) -> None:
                    self.provider = verify_provider

                def review(self, req: Any) -> ReviewResult:
                    svc_batches.append(
                        "batch-000" if "src/a.py" in req.diff else "batch-001"
                    )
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

            hold_recs = [
                rec
                for c in pr.comments
                for rec in extract_v6_record_markers(c["body"])
                if isinstance(rec, DurableHoldRecord)
            ]
            self.assertEqual(hold_recs, [])

            saved_results = [
                rec
                for c in pr.comments
                for rec in extract_v6_record_markers(c["body"])
                if isinstance(rec, UnresolvedResultRecord)
                and rec.operation_id == operation_id
            ]
            self.assertEqual(len(saved_results), 1)
            return outcome, saved_results[0], pr

        # 1. Verified fixed -> 1 batch call + 1 verification call = 2
        good_vp = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "head_sha": HEAD_A,
                            "assessments": [
                                {
                                    "fingerprint": prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/helper.py",
                                    "evidence_excerpt": excerpt,
                                    "rationale": "Bounds check added in src/helper.py alloc_helper.",
                                }
                            ],
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )
        res_ok, saved_ok, _ = _run_recovery(
            max_provider_calls=4,
            verify_provider=good_vp,
            operation_id="op-verify-ok",
        )
        self.assertEqual(res_ok.model_calls_started, 2)
        self.assertEqual(res_ok.operation_model_calls_total, 2)
        self.assertEqual(len(good_vp.requests), 1)
        self.assertIn("if n > 1000", good_vp.requests[0].prompt)
        env_ok = saved_ok.findings_payload[0]
        self.assertEqual(env_ok["resolved_finding_fingerprints"], [prior.fingerprint])
        self.assertEqual(env_ok.get("carried_forward_findings", []), [])
        self.assertEqual(
            env_ok["finding_lifecycles"],
            [{"fingerprint": prior.fingerprint, "state": "fixed"}],
        )

        # 2. Budget exhausted (max_provider_calls=1) -> 1 call total, no HOLD, carried forward
        budget_vp = _RecordingProvider([])
        res_budget, saved_budget, _ = _run_recovery(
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

        # 3. Verification provider error -> RecoveryCompleted (no HOLD), 2 calls accounted, carried forward
        err_vp = _RecordingProvider([ProviderError("upstream down", transient=True)])
        res_err, saved_err, _ = _run_recovery(
            max_provider_calls=4,
            verify_provider=err_vp,
            operation_id="op-verify-err",
        )
        self.assertIsInstance(res_err, RecoveryCompleted)
        self.assertEqual(res_err.model_calls_started, 2)
        self.assertEqual(res_err.operation_model_calls_total, 2)
        self.assertEqual(len(err_vp.requests), 1)
        env_err = saved_err.findings_payload[0]
        self.assertEqual(env_err["resolved_finding_fingerprints"], [])
        self.assertEqual(len(env_err["carried_forward_findings"]), 1)

    def test_v6_recovery_engine_budget_window_no_batches_and_unknown_calls_accounting(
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
        diff_b0 = (
            "diff --git a/src/a.py b/src/a.py\n"
            "--- a/src/a.py\n"
            "+++ b/src/a.py\n"
            "@@ -1,1 +1,2 @@\n"
            " a = 1\n"
            "+a = 2\n"
        )
        diff_b1 = (
            "diff --git a/src/helper.py b/src/helper.py\n"
            "--- a/src/helper.py\n"
            "+++ b/src/helper.py\n"
            "@@ -1,2 +1,4 @@\n"
            " def alloc_helper(n: int) -> list[int]:\n"
            "+    if n > 1000:\n"
            '+        raise ValueError("allocation too large")\n'
            "     return [0] * n\n"
        )
        hunk_0 = canonical_sha256({"path": "src/a.py", "idx": 0})[:16]
        hunk_1 = canonical_sha256({"path": "src/helper.py", "idx": 0})[:16]
        b0 = V6PlannedBatch(
            batch_id="batch-000",
            diff_text=diff_b0,
            diff_sha256=canonical_sha256(diff_b0),
            prompt_bytes=256,
            paths=("src/a.py",),
            primary_hunk_ids=(hunk_0,),
            parent_hunk_ids=(hunk_0,),
        )
        b1 = V6PlannedBatch(
            batch_id="batch-001",
            diff_text=diff_b1,
            diff_sha256=canonical_sha256(diff_b1),
            prompt_bytes=256,
            paths=("src/helper.py",),
            primary_hunk_ids=(hunk_1,),
            parent_hunk_ids=(hunk_1,),
        )
        inv_sha = canonical_sha256(["src/a.py", "src/helper.py"])
        excerpt = '+    if n > 1000:\n+        raise ValueError("allocation too large")'

        def _build_two_batch_pr(
            *,
            op_id: str,
            max_calls: int,
            verify_provider: _RecordingProvider | None,
        ) -> tuple[
            _SimulatedPRSurface,
            V6RecoveryEngine,
            RecoveryRequest,
        ]:
            pr = _SimulatedPRSurface(head_sha=HEAD_A)
            owner_rec = _make_owner_record(
                slot_key=SLOT_V, operation_id=op_id, pr_head_sha=HEAD_A
            )
            proof = WriterOwnershipProof(
                repository_id=OW_REPO_ID,
                pull_request=OW_PR_NUMBER,
                operation_id=op_id,
                run_id=5002,
                run_attempt=1,
                writer_epoch=1,
                pr_head_sha=HEAD_A,
                verified_by_broker=True,
            )
            in_dig = canonical_sha256(
                {
                    "base_sha": BASE_SHA,
                    "merge_base_sha": BASE_SHA,
                    "head_sha": HEAD_A,
                    "inventory_sha256": inv_sha,
                    "policy_digest": policy_digest,
                    "configuration_digest": config_digest,
                }
            )[:12]
            plan_rec = BatchPlanRecord(
                record_id=f"batch-plan:{op_id}:{HEAD_A[:12]}:{in_dig}",
                operation_id=op_id,
                base_sha=BASE_SHA,
                merge_base_sha=BASE_SHA,
                pr_head_sha=HEAD_A,
                inventory_sha256=inv_sha,
                policy_digest=policy_digest,
                configuration_digest=config_digest,
                max_provider_calls=max_calls,
                batches=tuple(b.to_plan_dict() for b in (b0, b1)),
                non_text_changes=(),
            )
            plan_sha = canonical_sha256(record_to_dict(plan_rec))
            pr.add_comment(format_v6_record_marker(owner_rec), is_app=True)
            pr.add_comment(format_v6_record_marker(plan_rec), is_app=True)
            pr.add_comment(
                format_v6_record_marker(
                    BatchDispatchRecord(
                        record_id=f"batch-dispatch:{op_id}:{HEAD_A[:12]}:{in_dig}:batch-000:1",
                        operation_id=op_id,
                        batch_id="batch-000",
                        attempt=1,
                        plan_sha256=plan_sha,
                        prompt_sha256=canonical_sha256(b0.to_plan_dict()),
                        generation=1,
                    )
                ),
                is_app=True,
            )
            pr.add_comment(
                format_v6_record_marker(
                    BatchOutputRecord(
                        record_id=f"batch-output:{op_id}:{HEAD_A[:12]}:{in_dig}:batch-000:1",
                        operation_id=op_id,
                        batch_id="batch-000",
                        plan_sha256=plan_sha,
                        hunk_ids_reviewed=(hunk_0,),
                        findings=(),
                        summary="Cached b0",
                        provider="openai-compatible",
                        model="gpt-4o-mini",
                        review_status="complete",
                        attempt=1,
                        provider_calls=1,
                    )
                ),
                is_app=True,
            )

            svc_batches: list[str] = []

            class _Svc:
                def __init__(self) -> None:
                    self.provider = verify_provider

                def review(self, req: Any) -> ReviewResult:
                    svc_batches.append(
                        "batch-000" if "src/a.py" in req.diff else "batch-001"
                    )
                    return _clean_complete_result()

            def _make_ctx() -> V6FreshAnalysisContext:
                return V6FreshAnalysisContext(
                    owner=OW_OWNER,
                    repo=OW_REPO,
                    repository_id=OW_REPO_ID,
                    pull_request=OW_PR_NUMBER,
                    pr_title="Two-batch window test",
                    base_sha=BASE_SHA,
                    merge_base_sha=BASE_SHA,
                    head_sha=HEAD_A,
                    inventory_sha256=inv_sha,
                    inventory=(
                        {
                            "path": "src/a.py",
                            "status": "modified",
                            "disposition": "text",
                            "hunk_ids": [hunk_0],
                        },
                        {
                            "path": "src/helper.py",
                            "status": "modified",
                            "disposition": "text",
                            "hunk_ids": [hunk_1],
                        },
                    ),
                    non_text_changes=(),
                    policy_digest=policy_digest,
                    configuration_digest=config_digest,
                    max_provider_calls=max_calls,
                    planned_batches=(b0, b1),
                    all_expected_hunk_ids=(hunk_0, hunk_1),
                    sub_hunks_by_parent={},
                    combined_diff_sha256=canonical_sha256(diff_b0 + diff_b1),
                    provider_name="openai-compatible",
                    model_name="gpt-4o-mini",
                    service=_Svc(),
                    prior_head_sha=PRIOR_HEAD_SHA,
                    prior_findings=(prior,),
                    incremental_changed_paths=("src/helper.py",),
                    incremental_changed_lines={"src/helper.py": frozenset({2, 3})},
                    incremental_diff_text=diff_b1,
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
            req = RecoveryRequest(
                owner=OW_OWNER,
                repo=OW_REPO,
                repository_id=OW_REPO_ID,
                pull_request=OW_PR_NUMBER,
                operation_id=op_id,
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
            return pr, engine, req, svc_batches

        # (a) Remaining window budget: b0 used 1 prior call, b1 uses 1 call -> max_calls=2 leaves 0 for verifier!
        vp_tight = _RecordingProvider([])
        pr_tight, eng_tight, req_tight, svc_tight = _build_two_batch_pr(
            op_id="op-window-tight", max_calls=2, verify_provider=vp_tight
        )
        with self.assertLogs(
            "review_sensei_github.v6_fresh_analysis", level="INFO"
        ) as tight_logs:
            res_tight = eng_tight.recover_and_publish(req_tight)
        self.assertIsInstance(res_tight, RecoveryCompleted)
        assert isinstance(res_tight, RecoveryCompleted)
        self.assertEqual(svc_tight, ["batch-001"])
        self.assertEqual(len(vp_tight.requests), 0)
        self.assertEqual(res_tight.model_calls_started, 1)
        self.assertEqual(res_tight.operation_model_calls_total, 2)
        self.assertTrue(
            any("reason=provider_budget_exhausted" in m for m in tight_logs.output)
        )
        tight_saved = [
            rec
            for c in pr_tight.comments
            for rec in extract_v6_record_markers(c["body"])
            if isinstance(rec, UnresolvedResultRecord)
            and rec.operation_id == "op-window-tight"
        ]
        self.assertEqual(len(tight_saved), 1)
        self.assertEqual(
            tight_saved[0].findings_payload[0]["resolved_finding_fingerprints"], []
        )
        self.assertEqual(
            len(tight_saved[0].findings_payload[0]["carried_forward_findings"]), 1
        )

        # With max_calls=3, remaining window budget = 1 -> verifier consumes 1 call!
        vp_room = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "head_sha": HEAD_A,
                            "assessments": [
                                {
                                    "fingerprint": prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/helper.py",
                                    "evidence_excerpt": excerpt,
                                    "rationale": "Bounds check added in src/helper.py alloc_helper.",
                                }
                            ],
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )
        _, eng_room, req_room, svc_room = _build_two_batch_pr(
            op_id="op-window-room", max_calls=3, verify_provider=vp_room
        )
        res_room = eng_room.recover_and_publish(req_room)
        self.assertIsInstance(res_room, RecoveryCompleted)
        assert isinstance(res_room, RecoveryCompleted)
        self.assertEqual(svc_room, ["batch-001"])
        self.assertEqual(len(vp_room.requests), 1)
        self.assertEqual(res_room.model_calls_started, 2)
        self.assertEqual(res_room.operation_model_calls_total, 3)

        # (b) Verifier call reflected in known_op_calls / calls_started_this_run on RecoveryHold after verification
        vp_hold = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "head_sha": HEAD_A,
                            "assessments": [
                                {
                                    "fingerprint": prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/helper.py",
                                    "evidence_excerpt": excerpt,
                                    "rationale": "Bounds check added in src/helper.py alloc_helper.",
                                }
                            ],
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )
        _, eng_hold, req_hold, svc_hold = _build_two_batch_pr(
            op_id="op-verify-hold-acct", max_calls=4, verify_provider=vp_hold
        )
        with mock.patch.object(
            eng_hold,
            "_persist_initial_result",
            side_effect=GitHubHTTPTransientError("lost write"),
        ):
            hold_res = eng_hold.recover_and_publish(req_hold)
        self.assertIsInstance(hold_res, RecoveryHold)
        assert isinstance(hold_res, RecoveryHold)
        self.assertEqual(svc_hold, ["batch-001"])
        self.assertEqual(hold_res.blocker, "ambiguous_write_outcome")
        self.assertEqual(hold_res.model_calls_started, 2)
        self.assertEqual(hold_res.operation_model_calls_total, 3)
        self.assertFalse(hold_res.operation_model_calls_unknown)

        # (c) & (d) No-planned-batches path: authentic RecoveryCompleted and authentic RecoveryHold
        # (via empty persistence returning missing_pr_unresolved_result) preserve exact totals and op_calls_unknown.
        def _run_no_batches(
            *,
            op_id: str,
            verify_provider: _RecordingProvider | None,
            orphan_dispatch: bool = False,
            empty_persist_result: bool = False,
            review_deadline_seconds: int | None = None,
        ) -> RecoveryCompleted | RecoveryHold:
            pr = _SimulatedPRSurface(head_sha=HEAD_A)
            owner_rec = _make_owner_record(
                slot_key=SLOT_V, operation_id=op_id, pr_head_sha=HEAD_A
            )
            proof = WriterOwnershipProof(
                repository_id=OW_REPO_ID,
                pull_request=OW_PR_NUMBER,
                operation_id=op_id,
                run_id=5003,
                run_attempt=1,
                writer_epoch=1,
                pr_head_sha=HEAD_A,
                verified_by_broker=True,
            )
            pr.add_comment(format_v6_record_marker(owner_rec), is_app=True)
            if orphan_dispatch:
                pr.add_comment(
                    format_v6_record_marker(
                        BatchDispatchRecord(
                            record_id=f"batch-dispatch:{op_id}:{HEAD_A[:12]}:orphan:batch-x:1",
                            operation_id=op_id,
                            batch_id="batch-x",
                            attempt=1,
                            plan_sha256="a" * 64,
                            prompt_sha256="b" * 64,
                            generation=1,
                        )
                    ),
                    is_app=True,
                )

            class _NoBatchSvc:
                def __init__(self) -> None:
                    self.provider = verify_provider

            def _make_no_batch_ctx() -> V6FreshAnalysisContext:
                return V6FreshAnalysisContext(
                    owner=OW_OWNER,
                    repo=OW_REPO,
                    repository_id=OW_REPO_ID,
                    pull_request=OW_PR_NUMBER,
                    pr_title="No-batches PR",
                    base_sha=BASE_SHA,
                    merge_base_sha=BASE_SHA,
                    head_sha=HEAD_A,
                    inventory_sha256=canonical_sha256([]),
                    inventory=(),
                    non_text_changes=(),
                    policy_digest=policy_digest,
                    configuration_digest=config_digest,
                    max_provider_calls=4,
                    planned_batches=(),
                    all_expected_hunk_ids=(),
                    sub_hunks_by_parent={},
                    combined_diff_sha256=canonical_sha256(""),
                    provider_name="openai-compatible",
                    model_name="gpt-4o-mini",
                    service=_NoBatchSvc(),
                    prior_head_sha=PRIOR_HEAD_SHA,
                    prior_findings=(prior,),
                    incremental_changed_paths=("src/helper.py",),
                    incremental_changed_lines={"src/helper.py": frozenset({2, 3})},
                    incremental_diff_text=diff_b1,
                    review_deadline_seconds=review_deadline_seconds,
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
            req = RecoveryRequest(
                owner=OW_OWNER,
                repo=OW_REPO,
                repository_id=OW_REPO_ID,
                pull_request=OW_PR_NUMBER,
                operation_id=op_id,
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
                fresh_analysis_context_loader=_make_no_batch_ctx,
            )
            if empty_persist_result:
                with mock.patch.object(
                    engine,
                    "_persist_initial_result",
                    return_value=((), (), (), {}),
                ):
                    out = engine.recover_and_publish(req)
            else:
                out = engine.recover_and_publish(req)
            assert isinstance(out, (RecoveryCompleted, RecoveryHold))
            return out

        # (c1) No-batches authentic RecoveryCompleted without verification -> 0 calls, total=0
        nb_completed_zero = _run_no_batches(
            op_id="op-nb-done-zero", verify_provider=None
        )
        self.assertIsInstance(nb_completed_zero, RecoveryCompleted)
        assert isinstance(nb_completed_zero, RecoveryCompleted)
        self.assertEqual(nb_completed_zero.model_calls_started, 0)
        self.assertEqual(nb_completed_zero.operation_model_calls_total, 0)

        # (c2) No-batches RecoveryHold (via real _validate_pr_resident_result) without verification -> total=0
        nb_zero = _run_no_batches(
            op_id="op-nb-zero", verify_provider=None, empty_persist_result=True
        )
        self.assertIsInstance(nb_zero, RecoveryHold)
        assert isinstance(nb_zero, RecoveryHold)
        self.assertEqual(nb_zero.blocker, "missing_pr_unresolved_result")
        self.assertEqual(nb_zero.model_calls_started, 0)
        self.assertEqual(nb_zero.operation_model_calls_total, 0)
        self.assertFalse(nb_zero.operation_model_calls_unknown)

        # (c3) No-batches with verification -> 1 call, total=1 on both RecoveryCompleted and RecoveryHold
        vp_nb_done = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "head_sha": HEAD_A,
                            "assessments": [
                                {
                                    "fingerprint": prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/helper.py",
                                    "evidence_excerpt": excerpt,
                                    "rationale": "Bounds check added in src/helper.py alloc_helper.",
                                }
                            ],
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )
        with mock.patch(
            "review_sensei_github.v6_recovery_engine.verify_context_carried_forward_fixes",
            wraps=_v6_fresh_mod.verify_context_carried_forward_fixes,
        ) as verify_spy:
            nb_completed_one = _run_no_batches(
                op_id="op-nb-done-one", verify_provider=vp_nb_done
            )
        self.assertEqual(verify_spy.call_count, 1)
        seen_timeout = verify_spy.call_args.kwargs.get("timeout_seconds")
        self.assertIsNotNone(seen_timeout)
        assert seen_timeout is not None
        self.assertGreater(seen_timeout, 0.0)
        self.assertLessEqual(seen_timeout, 3600.0)
        self.assertIsInstance(nb_completed_one, RecoveryCompleted)
        assert isinstance(nb_completed_one, RecoveryCompleted)
        self.assertEqual(len(vp_nb_done.requests), 1)
        self.assertEqual(nb_completed_one.model_calls_started, 1)
        self.assertEqual(nb_completed_one.operation_model_calls_total, 1)

        vp_nb = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "head_sha": HEAD_A,
                            "assessments": [
                                {
                                    "fingerprint": prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/helper.py",
                                    "evidence_excerpt": excerpt,
                                    "rationale": "Bounds check added in src/helper.py alloc_helper.",
                                }
                            ],
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )
        nb_one = _run_no_batches(
            op_id="op-nb-one", verify_provider=vp_nb, empty_persist_result=True
        )
        self.assertIsInstance(nb_one, RecoveryHold)
        assert isinstance(nb_one, RecoveryHold)
        self.assertEqual(nb_one.blocker, "missing_pr_unresolved_result")
        self.assertEqual(len(vp_nb.requests), 1)
        self.assertEqual(nb_one.model_calls_started, 1)
        self.assertEqual(nb_one.operation_model_calls_total, 1)
        self.assertFalse(nb_one.operation_model_calls_unknown)

        # (d) op_calls_unknown=True withholds verification even when candidate would be verified
        vp_unknown = _RecordingProvider([])
        nb_unknown = _run_no_batches(
            op_id="op-nb-unknown",
            verify_provider=vp_unknown,
            orphan_dispatch=True,
            empty_persist_result=True,
        )
        self.assertIsInstance(nb_unknown, RecoveryHold)
        assert isinstance(nb_unknown, RecoveryHold)
        self.assertEqual(nb_unknown.blocker, "missing_pr_unresolved_result")
        self.assertEqual(len(vp_unknown.requests), 0)
        self.assertEqual(nb_unknown.model_calls_started, 0)
        self.assertIsNone(nb_unknown.operation_model_calls_total)
        self.assertTrue(nb_unknown.operation_model_calls_unknown)

        # (e) Expired post-batch deadline withholds verification (0 verifier calls)
        vp_deadline = _RecordingProvider([])
        _, eng_dl, req_dl, svc_dl = _build_two_batch_pr(
            op_id="op-deadline-expired", max_calls=4, verify_provider=vp_deadline
        )
        # Advance clock past the 120s default deadline right after batch-001 review completes.
        clock_val = [1_700_000_000.0]

        def _advancing_clock() -> float:
            return clock_val[0]

        orig_review = req_dl.fresh_analysis_context_loader

        def _loader_with_clock_advance() -> V6FreshAnalysisContext:
            assert orig_review is not None
            c = orig_review()
            orig_svc = c.service

            class _ClockAdvancingSvc:
                def __init__(self) -> None:
                    self.provider = orig_svc.provider

                def review(self, r: Any) -> ReviewResult:
                    res = orig_svc.review(r)
                    clock_val[0] = 1_700_001_000.0
                    return res

            return replace(c, service=_ClockAdvancingSvc(), review_deadline_seconds=60)

        eng_dl = V6RecoveryEngine(
            eng_dl.client,
            now_fn=_advancing_clock,
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=32),
        )
        res_dl = eng_dl.recover_and_publish(
            replace(req_dl, fresh_analysis_context_loader=_loader_with_clock_advance)
        )
        self.assertIsInstance(res_dl, RecoveryCompleted)
        assert isinstance(res_dl, RecoveryCompleted)
        self.assertEqual(svc_dl, ["batch-001"])
        self.assertEqual(len(vp_deadline.requests), 0)
        self.assertEqual(res_dl.model_calls_started, 1)
        self.assertEqual(res_dl.operation_model_calls_total, 2)

        # (f) known_op_calls is None safely yields remaining_provider_calls=0 (0 verifier calls)
        vp_none = _RecordingProvider([])
        with mock.patch(
            "review_sensei_github.v6_recovery_engine._summarize_operation_provider_calls",
            return_value=(None, False, 0),
        ):
            nb_none = _run_no_batches(
                op_id="op-nb-none-calls",
                verify_provider=vp_none,
                empty_persist_result=True,
            )
        self.assertIsInstance(nb_none, RecoveryHold)
        self.assertEqual(len(vp_none.requests), 0)
        self.assertEqual(nb_none.model_calls_started, 0)
        self.assertIsNone(nb_none.operation_model_calls_total)

        # (g) Zero-batch run uses context.review_deadline_seconds for verification timeout
        vp_dl_zero = _RecordingProvider(
            [
                ProviderResponse(
                    text=json.dumps(
                        {
                            "head_sha": HEAD_A,
                            "assessments": [
                                {
                                    "fingerprint": prior.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": "src/helper.py",
                                    "evidence_excerpt": excerpt,
                                    "rationale": "Bounds check added in src/helper.py alloc_helper.",
                                }
                            ],
                        }
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                )
            ]
        )
        with mock.patch(
            "review_sensei_github.v6_recovery_engine.verify_context_carried_forward_fixes",
            wraps=_v6_fresh_mod.verify_context_carried_forward_fixes,
        ) as dl_spy:
            nb_dl = _run_no_batches(
                op_id="op-nb-custom-dl",
                verify_provider=vp_dl_zero,
                review_deadline_seconds=45,
            )
        self.assertIsInstance(nb_dl, RecoveryCompleted)
        self.assertEqual(dl_spy.call_count, 1)
        self.assertEqual(dl_spy.call_args.kwargs.get("timeout_seconds"), 45.0)
        self.assertEqual(nb_dl.model_calls_started, 1)
        self.assertEqual(nb_dl.operation_model_calls_total, 1)

    def test_verify_context_carried_forward_fixes_guards_and_finalize_empty_vs_none(
        self,
    ) -> None:
        prior = _make_prior_finding(path="src/mod.py", line=5)
        batch_diff = (
            "diff --git a/src/mod.py b/src/mod.py\n"
            "--- a/src/mod.py\n"
            "+++ b/src/mod.py\n"
            "@@ -1,2 +1,4 @@\n"
            " def work(x):\n"
            "+    if x is None:\n"
            "+        raise ValueError('x required')\n"
            "     return x\n"
        )
        hunk_id = canonical_sha256({"path": "src/mod.py", "idx": 0})[:16]
        batch = V6PlannedBatch(
            batch_id="batch-000",
            diff_text=batch_diff,
            diff_sha256=canonical_sha256(batch_diff),
            prompt_bytes=512,
            paths=("src/mod.py",),
            primary_hunk_ids=(hunk_id,),
            parent_hunk_ids=(hunk_id,),
        )
        provider = _RecordingProvider([])
        svc = SimpleNamespace(
            provider=provider,
            budget=ResourceBudget(max_provider_calls=4, timeout_ms=30_000),
        )
        ctx = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            pr_title=None,
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            head_sha=HEAD_A,
            inventory_sha256=canonical_sha256(["src/mod.py"]),
            inventory=({"path": "src/mod.py", "status": "modified"},),
            non_text_changes=(),
            policy_digest="a" * 64,
            configuration_digest="b" * 64,
            max_provider_calls=4,
            planned_batches=(batch,),
            all_expected_hunk_ids=(hunk_id,),
            sub_hunks_by_parent={hunk_id: (hunk_id,)},
            combined_diff_sha256=canonical_sha256(batch_diff),
            provider_name="openai-compatible",
            model_name="gpt-4o-mini",
            service=svc,
            repository_id=OW_REPO_ID,
            prior_head_sha=PRIOR_HEAD_SHA,
            prior_findings=(prior,),
            incremental_changed_paths=("src/mod.py",),
            incremental_diff_text=batch_diff,
            incremental_diff_covered_paths=("src/mod.py",),
        )
        partial = ReviewResult(
            summary="Partial",
            comments=(),
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="partial",
        )
        self.assertEqual(
            _v6_fresh_mod.verify_context_carried_forward_fixes(
                ctx, merged_result=partial, remaining_provider_calls=2
            ),
            ({}, 0),
        )
        complete = ReviewResult(
            summary="Clean",
            comments=(),
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="complete",
        )
        self.assertEqual(
            _v6_fresh_mod.verify_context_carried_forward_fixes(
                ctx, merged_result=complete, remaining_provider_calls=0
            ),
            ({}, 0),
        )
        self.assertEqual(
            _v6_fresh_mod.verify_context_carried_forward_fixes(
                ctx,
                merged_result=complete,
                remaining_provider_calls=2,
                timeout_seconds=0.0,
            ),
            ({}, 0),
        )
        self.assertEqual(
            _v6_fresh_mod.verify_context_carried_forward_fixes(
                ctx,
                merged_result=complete,
                remaining_provider_calls=2,
                timeout_seconds=-1.0,
            ),
            ({}, 0),
        )
        self.assertEqual(
            _v6_fresh_mod.verify_context_carried_forward_fixes(
                replace(ctx, incremental_diff_text="", incremental_changed_paths=()),
                merged_result=complete,
                remaining_provider_calls=2,
            ),
            ({}, 0),
        )
        self.assertEqual(provider.requests, [])

        payloads_none, _ = finalize_v6_fresh_analysis_result(
            ctx, (), assessments=None, merged_result=complete
        )
        payloads_empty, _ = finalize_v6_fresh_analysis_result(
            ctx, (), assessments={}, merged_result=complete
        )
        self.assertEqual(payloads_none, payloads_empty)
        self.assertEqual(
            payloads_empty[0]["prior_finding_dispositions"][0]["status"], "uncertain"
        )

    def test_assess_associations_handles_duplicate_prior_fps_file_comments_and_budget(
        self,
    ) -> None:
        batch_diff = (
            "diff --git a/src/mod.py b/src/mod.py\n"
            "--- a/src/mod.py\n"
            "+++ b/src/mod.py\n"
            "@@ -1,3 +1,4 @@\n"
            " def save(item):\n"
            "+    validate_record(item)\n"
            "     write_record(item)\n"
            "     return item\n"
        )
        hunk_id = canonical_sha256({"path": "src/mod.py", "idx": 0})[:16]
        batch = V6PlannedBatch(
            batch_id="batch-000",
            diff_text=batch_diff,
            diff_sha256=canonical_sha256(batch_diff),
            prompt_bytes=512,
            paths=("src/mod.py",),
            primary_hunk_ids=(hunk_id,),
            parent_hunk_ids=(hunk_id,),
        )
        # File-level comment (line=None) must never fabricate an excerpt from hunk.new_start.
        file_comment = ReviewComment(
            path="src/mod.py", line=None, side="FILE", body="Module warning"
        )
        self.assertEqual(_current_excerpt(file_comment, (batch,)), "")

        prior_unique = replace(
            _make_prior_finding(
                path="src/mod.py",
                line=3,
                body="write_record persists unchecked items",
                symbol="save",
            ),
            thread_id="PRRT_UNIQUE",
        )
        dup_a = replace(
            _make_prior_finding(
                path="src/other.py",
                line=10,
                body="Duplicate finding A",
                symbol="dup_fn",
            ),
            thread_id="PRRT_DUP_A",
        )
        dup_b = replace(
            dup_a, line=20, body="Duplicate finding B", thread_id="PRRT_DUP_B"
        )
        self.assertEqual(dup_a.fingerprint, dup_b.fingerprint)

        new_comment = ReviewComment(
            path="src/mod.py",
            line=3,
            side="RIGHT",
            body="Unchecked item still reaches write_record",
            blocking=True,
        )
        merged = ReviewResult(
            summary="Found 1 issue",
            comments=(new_comment,),
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="complete",
        )
        decision_cfg = DecisionConfiguration(
            enabled=True,
            provider="ollama",
            model="decision-model",
            max_calls=4,
        )

        class _StubDecisionProvider:
            name = "ollama"
            model = "decision-model"

            def __init__(self, choice_fn: Any) -> None:
                self._choice_fn = choice_fn
                self.calls = 0

            def evaluate(
                self, request: ReviewDecisionRequest, execution: Any
            ) -> ReviewDecisionResponse:
                self.calls += 1
                execution.calls += 1
                answers = tuple(
                    ReviewDecisionAnswer(q.name, self._choice_fn(q, request))
                    for q in request.questions
                )
                return ReviewDecisionResponse(
                    request_sha256=request.digest(),
                    provider=request.provider,
                    requested_model=request.model,
                    actual_model=request.model,
                    answers=answers,
                )

        def _make_ctx(
            prior: tuple[PriorFinding, ...], decision_provider: Any
        ) -> V6FreshAnalysisContext:
            return V6FreshAnalysisContext(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                pr_title=None,
                base_sha=BASE_SHA,
                merge_base_sha=BASE_SHA,
                head_sha=HEAD_A,
                inventory_sha256=canonical_sha256(["src/mod.py"]),
                inventory=({"path": "src/mod.py", "status": "modified"},),
                non_text_changes=(),
                policy_digest="a" * 64,
                configuration_digest="b" * 64,
                max_provider_calls=4,
                planned_batches=(batch,),
                all_expected_hunk_ids=(hunk_id,),
                sub_hunks_by_parent={hunk_id: (hunk_id,)},
                combined_diff_sha256=canonical_sha256(batch_diff),
                provider_name="openai-compatible",
                model_name="gpt-4o-mini",
                service=SimpleNamespace(
                    decision_configuration=decision_cfg,
                    decision_provider=decision_provider,
                    budget=ResourceBudget(max_provider_calls=4, timeout_ms=30_000),
                ),
                repository_id=OW_REPO_ID,
                prior_head_sha=PRIOR_HEAD_SHA,
                prior_findings=prior,
            )

        def _same_witness(q: Any, req: ReviewDecisionRequest) -> str:
            return next(c for c in q.choices if c.startswith("same_at_"))

        # Both same-digest publications are distinct from the new finding; the
        # separate, uniquely matching original remains a valid target.
        def decide(request, **_transport):
            assert_transport_admission(request)
            payload = json.loads(request.data)
            choices = payload["format"]["properties"]
            answers = {
                key: next(
                    choice for choice in prop["enum"] if choice.startswith("same_at_")
                )
                if key == "old0"
                else "distinct_operations"
                for key, prop in choices.items()
            }
            return io.BytesIO(
                json.dumps(
                    {
                        "model": payload["model"],
                        "done": True,
                        "done_reason": "stop",
                        "response": json.dumps(answers),
                    }
                ).encode()
            )

        dp_dup = OllamaDecisionProvider(decision_cfg, opener=decide)
        res_dup, calls_dup = assess_associations(
            replace(
                _make_ctx((prior_unique, dup_a, dup_b), dp_dup),
                request_window_bytes=49_152,
            ),
            merged,
            {},
            remaining_calls=4,
            timeout_seconds=10.0,
        )
        self.assertEqual(calls_dup, 1)
        self.assertEqual(res_dup[prior_unique.fingerprint].status, "still_present")
        self.assertEqual(
            res_dup[prior_unique.fingerprint].new_finding_id,
            finding_instance_fingerprint(new_comment),
        )
        self.assertEqual(res_dup[dup_a.fingerprint].status, "uncertain")

        # Association receipts require one admitted call per comparison even
        # when a surrounding consumer supplies a scoped request cache.
        repeated = _StubDecisionProvider(_same_witness)
        ctx = _make_ctx((prior_unique,), repeated)
        with with_request_cache(BoundedInMemoryRequestCache()):
            for _ in range(2):
                resolutions, calls = assess_associations(
                    ctx, merged, {}, remaining_calls=4, timeout_seconds=10.0
                )
                self.assertEqual(calls, 1)
                self.assertEqual(
                    resolutions[prior_unique.fingerprint].status, "still_present"
                )
        self.assertEqual(repeated.calls, 2)

        # "uncertain" choice keeps finding open as uncertain.
        dp_unc = _StubDecisionProvider(lambda q, req: "uncertain")
        res_unc, _ = assess_associations(
            _make_ctx((prior_unique,), dp_unc),
            merged,
            {},
            remaining_calls=4,
            timeout_seconds=10.0,
        )
        self.assertEqual(res_unc[prior_unique.fingerprint].status, "uncertain")

        # Ambiguous (two prior findings claim the same new finding) keeps both uncertain.
        other_prior = replace(
            _make_prior_finding(
                path="src/mod.py",
                line=4,
                body="Another claim on save",
                symbol="save_other",
            ),
            thread_id="PRRT_OTHER",
        )
        dp_ambig = _StubDecisionProvider(_same_witness)
        res_ambig, _ = assess_associations(
            _make_ctx((prior_unique, other_prior), dp_ambig),
            merged,
            {},
            remaining_calls=4,
            timeout_seconds=10.0,
        )
        self.assertEqual(res_ambig[prior_unique.fingerprint].status, "uncertain")
        self.assertEqual(res_ambig[other_prior.fingerprint].status, "uncertain")

        # Exhausted remaining_calls skips provider calls and retains uncertain.
        dp_zero = _StubDecisionProvider(_same_witness)
        res_zero, calls_zero = assess_associations(
            _make_ctx((prior_unique,), dp_zero),
            merged,
            {},
            remaining_calls=0,
            timeout_seconds=10.0,
        )
        self.assertEqual(calls_zero, 0)
        self.assertEqual(dp_zero.calls, 0)
        self.assertEqual(res_zero[prior_unique.fingerprint].status, "uncertain")

    def test_assess_associations_preserves_and_contradicts_exact_thread_keys(
        self,
    ) -> None:
        c1 = ReviewComment(
            path="src/mod.py",
            line=11,
            body="lookup_user missing validate_lookup_user authorization check.",
            blocking=True,
        )
        c2 = ReviewComment(
            path="src/mod.py",
            line=42,
            body="export_report missing validate_export_report authorization check.",
            blocking=True,
        )
        pf1 = replace(
            PriorFinding.from_mapping(
                serialize_v6_finding(c1), prior_head_sha=PRIOR_HEAD_SHA
            ),
            thread_id="PRRT_EAD1DD",
        )
        pf2 = replace(
            PriorFinding.from_mapping(
                serialize_v6_finding(c2), prior_head_sha=PRIOR_HEAD_SHA
            ),
            thread_id="PRRT_7E84B7",
        )
        self.assertEqual(pf1.fingerprint, pf2.fingerprint)
        exact_key = exact_prior_thread_key(pf1, HEAD_A)
        assert exact_key is not None
        exact_fix = PriorFindingResolution(
            pf1.fingerprint,
            HEAD_A,
            "fixed",
            "Added validate_lookup_user before load_user in lookup_user.",
            "src/mod.py",
            "+    validate_lookup_user(user_id)",
        )
        current_diff = (
            "diff --git a/src/mod.py b/src/mod.py\n"
            "index 1..2 100644\n--- a/src/mod.py\n+++ b/src/mod.py\n"
            "@@ -41,1 +41,2 @@\n"
            " def export_report(report_id):\n"
            "+    return build_report_unchecked(report_id)\n"
        )
        merged = ReviewResult(
            summary="One remaining",
            comments=(c2,),
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status="complete",
        )

        def _make_ctx(
            priors: tuple[PriorFinding, ...],
            decision_provider: _StubDecisionProvider | None,
            *,
            decision_max_calls: int = 4,
        ) -> V6FreshAnalysisContext:
            cfg = (
                DecisionConfiguration(
                    enabled=True,
                    provider="ollama",
                    model="decision-model",
                    max_calls=decision_max_calls,
                )
                if decision_provider is not None
                else None
            )
            svc = SimpleNamespace(
                provider=None,
                decision_configuration=cfg,
                decision_provider=decision_provider,
                budget=ResourceBudget(max_provider_calls=4, timeout_ms=30_000),
            )
            return V6FreshAnalysisContext(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                pr_title=None,
                base_sha=BASE_SHA,
                merge_base_sha=BASE_SHA,
                head_sha=HEAD_A,
                inventory_sha256=canonical_sha256(["src/mod.py"]),
                inventory=({"path": "src/mod.py", "disposition": "text"},),
                non_text_changes=(),
                policy_digest="a" * 64,
                configuration_digest="b" * 64,
                max_provider_calls=4,
                planned_batches=(
                    V6PlannedBatch(
                        "b0",
                        current_diff,
                        "c" * 64,
                        100,
                        ("src/mod.py",),
                        ("h0",),
                        ("h0",),
                    ),
                ),
                all_expected_hunk_ids=("h0",),
                sub_hunks_by_parent={"h0": ("h0",)},
                combined_diff_sha256="d" * 64,
                provider_name="openai-compatible",
                model_name="gpt-4o-mini",
                service=svc,
                repository_id=OW_REPO_ID,
                prior_head_sha=PRIOR_HEAD_SHA,
                prior_findings=priors,
            )

        class _StubDecisionProvider:
            name = "ollama"
            model = "decision-model"

            def __init__(self, choice_fn: Any) -> None:
                self._choice_fn = choice_fn
                self.calls = 0

            def evaluate(
                self, request: ReviewDecisionRequest, execution: Any
            ) -> ReviewDecisionResponse:
                self.calls += 1
                execution.calls += 1
                answers = tuple(
                    ReviewDecisionAnswer(q.name, self._choice_fn(q, request))
                    for q in request.questions
                )
                return ReviewDecisionResponse(
                    request_sha256=request.digest(),
                    provider=request.provider,
                    requested_model=request.model,
                    actual_model=request.model,
                    answers=answers,
                )

        # Disabled Decision API still preserves exact verified thread entries.
        res_off, calls_off = assess_associations(
            _make_ctx((pf1, pf2), None),
            merged,
            {exact_key: exact_fix},
            remaining_calls=4,
            timeout_seconds=10.0,
        )
        self.assertEqual(calls_off, 0)
        self.assertEqual(res_off[exact_key], exact_fix)

        # Unique prior colliding with current coarse fp: distinct preserves exact fix.
        dp_distinct = _StubDecisionProvider(lambda q, req: "distinct_operations")
        res_distinct, _ = assess_associations(
            _make_ctx((pf1,), dp_distinct),
            merged,
            {exact_key: exact_fix},
            remaining_calls=4,
            timeout_seconds=10.0,
        )
        self.assertEqual(res_distinct[exact_key], exact_fix)

        # Contradicting Decision API answer drops the exact fix (fail-closed).
        dp_same = _StubDecisionProvider(
            lambda q, req: next(opt for opt in q.choices if opt.startswith("same_at_"))
        )
        res_same, _ = assess_associations(
            _make_ctx((pf1,), dp_same),
            merged,
            {exact_key: exact_fix},
            remaining_calls=4,
            timeout_seconds=10.0,
        )
        self.assertNotIn(exact_key, res_same)

        # Early budget break after a contradicting answer still removes the key.
        c3 = ReviewComment(
            path="src/mod.py",
            line=42,
            body="export_report also skips validate_export_report for batch exports.",
            blocking=True,
        )
        two_comments = replace(merged, comments=(c2, c3))
        dp_early = _StubDecisionProvider(
            lambda q, req: next(opt for opt in q.choices if opt.startswith("same_at_"))
        )
        res_early, calls_early = assess_associations(
            _make_ctx((pf1,), dp_early, decision_max_calls=1),
            two_comments,
            {exact_key: exact_fix},
            remaining_calls=1,
            timeout_seconds=10.0,
        )
        self.assertEqual(calls_early, 1)
        self.assertEqual(dp_early.calls, 1)
        self.assertNotIn(exact_key, res_early)
