"""V6 cross-batch Decision evidence, deferred pass checkpoints, and 6-case #651 regressions."""

from __future__ import annotations

import hashlib
import io
import json
import unittest
from dataclasses import replace
from io import BytesIO
from typing import Any

from review_sensei_github.v6_batch_usage import BatchUsage
from review_sensei_github.v6_coordinator_client import build_v6_slot_key
from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_decision_evidence import (
    AuthenticatedBatchCoverage,
    AuthenticatedFileDiffEvidence,
    OriginalHunkEvidence,
    build_authenticated_file_evidence_index,
    verify_and_assemble_candidate_evidence,
)
from review_sensei_github.v6_deferred_decision import (
    _compute_initial_window,
    build_deferred_origin_record,
    deferred_decision_prefix,
    run_deferred_decision_pass,
)
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6PlannedBatch,
    _compute_hunk_id,
    merge_and_admit_v6_batch_results,
    serialize_v6_finding,
)
from review_sensei_github.v6_recovery_engine import (
    _POST_BATCH_CALLS,
    MutationSanityBound,
    RecoveryCompleted,
    RecoveryRequest,
    V6RecoveryEngine,
    _CollectedLedger,
    _summarize_operation_provider_calls,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    ReassessmentPartRecord,
    UnresolvedResultRecord,
    WriterOwnershipProof,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
    record_to_dict,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient

from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_provider import canonical
from review_sensei.decision_provider import digest as decision_digest
from review_sensei.diff import analyze_materialized_file_diff
from review_sensei.evidence import EvidenceSnapshot
from review_sensei.hunk_subdivision import subdivide_hunk
from review_sensei.models import (
    ProviderResponse,
    ReviewComment,
    ReviewRequest,
    ReviewResult,
)
from review_sensei.outcomes import ResourceBudget
from review_sensei.providers.base import ReviewProvider
from review_sensei.providers.decision import OllamaCloudDecisionProvider
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.request_packing import EncodedRequest, consume_transport
from review_sensei.review_decision_contract import (
    MAX_PACKET_BYTES,
    ReviewDecisionAnswer,
    ReviewDecisionRequest,
    ReviewDecisionResponse,
)
from review_sensei.service import ReviewService
from review_sensei.stages import Stage
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    BOT_LOGIN,
    BOT_USER_ID,
    HEAD_A,
    INSTALLATION_ID,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
    _make_owner_record,
    _ScriptedTransport,
    _SimulatedPRSurface,
)
from tests.support.provider_common_flow_contract import (
    assert_transport_admission,
    ollama_recording_opener,
)

BASE_SHA = "1" * 40
MERGE_BASE_SHA = "1" * 40


def _decision_settings(**overrides: Any) -> DecisionConfiguration:
    base = DecisionConfiguration(
        enabled=True,
        provider="cloud-ollama",
        model="clef",
        allow_remote=True,
        api_key_env="OLLAMA_API_KEY",
    )
    return replace(base, **overrides)


class _RecordingClefAdapter:
    name = "cloud-ollama"
    model = "clef"

    def __init__(
        self,
        settings: DecisionConfiguration,
        *,
        next_choice: str = "continue",
        evidence_choice: str = "supported",
    ) -> None:
        self._inner = OllamaCloudDecisionProvider(settings, key="offline-clef-key")
        self.next_choice = next_choice
        self.evidence_choice = evidence_choice
        self.requests: list[ReviewDecisionRequest] = []
        self.wire_bodies: list[str] = []

    def serialize_request(self, request: ReviewDecisionRequest) -> str:
        return self._inner.serialize_request(request)

    def evaluate(
        self, request: ReviewDecisionRequest, execution: Any
    ) -> ReviewDecisionResponse:
        raw = self.serialize_request(request)
        self.requests.append(request)
        self.wire_bodies.append(raw)
        execution.execute(raw, lambda _t, _m: '{"ok": true}')
        answers = []
        for q in request.questions:
            if q.name.endswith("_next"):
                choice = self.next_choice
            elif q.name.endswith("_evidence"):
                choice = self.evidence_choice
            elif q.name.endswith("_duplicate"):
                choice = "different_concern"
            else:
                choice = "behavioral_defect"
            answers.append(ReviewDecisionAnswer(q.name, choice))
        return ReviewDecisionResponse(
            request.digest(),
            self.name,
            self.model,
            self.model,
            tuple(answers),
            input_tokens=80,
            output_tokens=12,
        )


class _DummyReviewProvider(ReviewProvider):
    name = "cloud-ollama"
    model = "deepseek-v4.1-flash:cloud"
    allow_model_override = True

    def __init__(self, outcome: str = "supported") -> None:
        self.outcome = outcome
        self.calls: list[Any] = []

    def encode_request(self, request):
        return EncodedRequest(
            self.name,
            self.model,
            "https://fixture.example/verify",
            request.prompt.encode(),
        )

    def complete(self, request: Any) -> ProviderResponse:
        self.calls.append(request)
        payload = json.loads(request.prompt)
        return ProviderResponse(
            text=canonical(
                {
                    c["candidate_id"]: {
                        "outcome": self.outcome,
                        "evidence_sha256": [
                            e if isinstance(e, str) else e["sha256"]
                            for e in c["evidence"][:1]
                        ],
                    }
                    for c in payload["candidates"]
                }
            ),
            provider=self.name,
            model=self.model,
        )


def _fence_verifier(proof: WriterOwnershipProof) -> dict[str, Any]:
    return {
        "repository_id": proof.repository_id,
        "pull_request": proof.pull_request,
        "pr_head_sha": proof.pr_head_sha,
        "pr_state": "open",
        "active_writer_epoch": proof.writer_epoch,
        "active_run_id": proof.run_id,
        "active_run_attempt": proof.run_attempt,
        "run_status": "in_progress",
        "verified_by_broker": True,
    }


def _make_18_hunk_file_diff(
    path: str = "deploy/cloudflare/src/v6-pr-coordinator.ts",
    *,
    line_chars: int = 78,
) -> str:
    """Create a synthetic 18-hunk ~22.4 KiB diff resembling #651 v6-pr-coordinator.ts."""
    hunks: list[str] = []
    for idx in range(18):
        start = idx * 40 + 1
        lines = "\n".join(
            f'+  const seg_{idx}_{j} = "' + ("x" * line_chars) + '";' for j in range(12)
        )
        hunks.append(
            f"@@ -{start},1 +{start},12 @@ export function part{idx}()\n-  old();\n{lines}\n"
        )
    return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n" + "".join(
        hunks
    )


def _make_large_single_hunk_diff(
    path: str, line: int, *, payload_bytes: int = 16_200
) -> str:
    pad = "a" * payload_bytes
    return (
        f"diff --git a/{path} b/{path}\n"
        f"--- a/{path}\n+++ b/{path}\n"
        f"@@ -{line},1 +{line},2 @@\n"
        f"-old();\n"
        f"+first();\n"
        f'+const large = "{pad}";\n'
    )


def _build_two_batch_split_context(
    *,
    service: ReviewService,
    max_provider_calls: int = 64,
    review_deadline_seconds: int = 900,
    line_chars: int = 78,
) -> tuple[V6FreshAnalysisContext, str]:
    file_path = "deploy/cloudflare/src/v6-pr-coordinator.ts"
    file_diff = _make_18_hunk_file_diff(file_path, line_chars=line_chars)
    fa = analyze_materialized_file_diff(file_diff).file_records[0]
    ordered_ids = tuple(_compute_hunk_id(file_path, h) for h in fa.hunks)

    b0_ids = ordered_ids[:12]
    b1_ids = ordered_ids[12:]
    b0_diff = f"{fa.header}" + "".join(
        h.text if h.text.endswith("\n") else f"{h.text}\n" for h in fa.hunks[:12]
    )
    b1_diff = f"{fa.header}" + "".join(
        h.text if h.text.endswith("\n") else f"{h.text}\n" for h in fa.hunks[12:]
    )
    b0 = V6PlannedBatch(
        batch_id="batch-000-e6d6d305a31a",
        diff_text=b0_diff,
        diff_sha256=hashlib.sha256(b0_diff.encode("utf-8")).hexdigest(),
        prompt_bytes=len(b0_diff.encode("utf-8")),
        paths=(file_path,),
        primary_hunk_ids=b0_ids,
        parent_hunk_ids=b0_ids,
    )
    b1 = V6PlannedBatch(
        batch_id="batch-001-e34e10b856b6",
        diff_text=b1_diff,
        diff_sha256=hashlib.sha256(b1_diff.encode("utf-8")).hexdigest(),
        prompt_bytes=len(b1_diff.encode("utf-8")),
        paths=(file_path,),
        primary_hunk_ids=b1_ids,
        parent_hunk_ids=b1_ids,
    )
    inventory = (
        {
            "path": file_path,
            "status": "modified",
            "disposition": "text",
            "hunk_ids": list(ordered_ids),
        },
    )
    ev_index = build_authenticated_file_evidence_index(
        base_sha=MERGE_BASE_SHA,
        head_sha=HEAD_A,
        file_records=[(fa, ordered_ids)],
        inventory=inventory,
        fragment_units=(),
    )
    policy_digest, config_digest = "a" * 64, "b" * 64
    ctx = V6FreshAnalysisContext(
        owner=OWNER,
        repo=REPO,
        repository_id=REPO_ID,
        pull_request=PR_NUMBER,
        pr_title="Split file regression",
        base_sha=BASE_SHA,
        merge_base_sha=MERGE_BASE_SHA,
        head_sha=HEAD_A,
        inventory_sha256=canonical_sha256(inventory),
        inventory=inventory,
        non_text_changes=(),
        policy_digest=policy_digest,
        configuration_digest=config_digest,
        max_provider_calls=max_provider_calls,
        planned_batches=(b0, b1),
        all_expected_hunk_ids=ordered_ids,
        sub_hunks_by_parent={hid: (hid,) for hid in ordered_ids},
        combined_diff_sha256=hashlib.sha256(file_diff.encode("utf-8")).hexdigest(),
        provider_name="cloud-ollama",
        model_name="deepseek-v4.1-flash:cloud",
        service=service,
        review_deadline_seconds=review_deadline_seconds,
        decision_file_hunk_ids={file_path: ordered_ids},
        decision_file_evidence=ev_index,
    )
    plan_rec = BatchPlanRecord(
        record_id=f"batch-plan:op-split:{HEAD_A[:12]}",
        operation_id="op-split",
        base_sha=BASE_SHA,
        merge_base_sha=MERGE_BASE_SHA,
        pr_head_sha=HEAD_A,
        inventory_sha256=ctx.inventory_sha256,
        policy_digest=policy_digest,
        configuration_digest=config_digest,
        batches=tuple(b.to_plan_dict() for b in ctx.planned_batches),
        non_text_changes=(),
        max_provider_calls=max_provider_calls,
    )
    return ctx, canonical_sha256(record_to_dict(plan_rec))


def _make_sample_dp(
    comments: tuple[ReviewComment, ...],
    *,
    summary: str = "Summary",
    status: str = "incomplete",
    calls: int = 3,
    input_bytes: int = 43_122,
    output_bytes: int = 128,
    output_reserved: int = 3_988,
    elapsed_ms: int = 2_213,
    unprocessed_indices: tuple[int, ...] = (),
    unprocessed_reason: str = "analysis_incomplete",
) -> dict[str, Any]:
    from review_sensei.context import finding_lifecycle_for_comment

    unproc_set = set(unprocessed_indices)
    candidates = []
    for idx, c in enumerate(comments):
        fp = finding_lifecycle_for_comment(c, generation=0).fingerprint
        if idx in unproc_set:
            candidates.append(
                {
                    "candidate_id": f"c{idx:04d}",
                    "fingerprint": fp,
                    "action": "human_review",
                    "status": "unprocessed",
                    "assessments": {},
                    "suspected_duplicate": False,
                    "verification": "not_requested",
                }
            )
        else:
            candidates.append(
                {
                    "candidate_id": f"c{idx:04d}",
                    "fingerprint": fp,
                    "action": "continue",
                    "status": "assessed",
                    "assessments": {
                        "kind": "behavioral_defect",
                        "evidence": "supported",
                        "next": "continue",
                        "duplicate": "different_concern",
                    },
                    "suspected_duplicate": False,
                    "verification": "not_requested",
                }
            )
    doc: dict[str, Any] = {
        "schema_version": "1.1" if unproc_set else "1.0",
        "policy_digest": _decision_settings().digest(),
        "input_sha256": decision_digest(
            {"summary": summary, "comments": [c.to_dict() for c in comments]}
        ),
        "inventory_sha256": decision_digest([c.to_dict() for c in comments]),
        "status": status,
        "provider": "cloud-ollama",
        "model": "clef",
        "models": [],
        "candidates": candidates,
        "calls": calls,
        "input_bytes": input_bytes,
        "output_bytes": output_bytes,
        "output_reserved": output_reserved,
        "elapsed_ms": elapsed_ms,
        "verification_called": False,
    }
    if unproc_set:
        doc["unprocessed_reasons"] = {unprocessed_reason: len(unproc_set)}
    return doc


def _make_origin_provenance(
    comments: tuple[ReviewComment, ...],
    *,
    deadline_ms: int,
    unprocessed_reasons: dict[int, tuple[bool, str]] | None = None,
) -> dict[str, Any]:
    unproc = unprocessed_reasons or {}
    cands: dict[str, dict[str, Any]] = {}
    for idx in range(len(comments)):
        cid = f"c{idx:04d}"
        if idx in unproc:
            disp, reason = unproc[idx]
            cands[cid] = {"dispatched": disp, "reason": reason}
        else:
            cands[cid] = {"dispatched": True, "reason": None}
    return {
        "schema_version": "1.0",
        "absolute_deadline_ms": deadline_ms,
        "candidates": cands,
    }


class V6DecisionEvidenceAndDeferredPassTests(unittest.TestCase):
    def test_inline_decision_limit_pauses_only_unpaid_verification(self) -> None:
        from review_sensei_github.v6_deferred_decision import (
            replay_prior_deferred_checkpoints,
        )

        from review_sensei.outcomes import ResourceBudgetTracker
        from review_sensei.review_decision import run_decisions

        class Verifier(_DummyReviewProvider):
            def complete(self, request):
                consume_transport(self.encode_request(request), request.timeout_seconds)
                answer = super().complete(request)
                # The first verifier was paid, but returned invalid JSON.
                return replace(answer, text="bad") if len(self.calls) == 1 else answer

        # Two separate Decisions and one verifier fit within this batch.
        # The PR-wide allowance is not exhausted.
        settings = _decision_settings(max_calls=3)
        clef = _RecordingClefAdapter(settings, next_choice="verify_further")
        verifier = Verifier()
        service = ReviewService(
            verifier,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=64, max_prompt_bytes=4000),
            decision_provider=clef,
            decision_configuration=settings,
        )
        ctx, plan = _build_two_batch_split_context(service=service)
        batch = ctx.planned_batches[0]
        first = run_decisions(
            ReviewRequest(
                diff=batch.diff_text,
                repository="o/r",
                pull_request_number=699,
                base_sha=ctx.merge_base_sha,
                head_sha=ctx.head_sha,
                decision_whole_diff_paths=(),
            ),
            ReviewResult(
                "First",
                tuple(
                    ReviewComment(
                        path=batch.paths[0],
                        side="RIGHT",
                        line=line,
                        body=f"Check line {line}.",
                        blocking=False,
                    )
                    for line in (2, 42)
                ),
                "cloud-ollama",
                review_status="complete",
            ),
            provider=clef,
            review_provider=verifier,
            settings=settings,
            tracker=ResourceBudgetTracker(service.budget, monotonic=lambda: 1000.0),
            wall_clock_ms=lambda: 1_000_000,
            outer_deadline_ms=1_600_000,
        )
        self.assertEqual((len(clef.requests), len(verifier.calls)), (2, 1))
        self.assertEqual(first.decision_pass["calls"], 3)
        rows = first.decision_pass["candidates"]
        self.assertEqual([r["verification"] for r in rows], ["unavailable"] * 2)
        results = (
            first,
            ReviewResult("Second", (), "cloud-ollama", review_status="complete"),
        )
        outputs = {
            b.batch_id: BatchOutputRecord(
                record_id=f"out:{b.batch_id}",
                operation_id="op-inline",
                batch_id=b.batch_id,
                plan_sha256=plan,
                hunk_ids_reviewed=b.primary_hunk_ids,
                findings=tuple(serialize_v6_finding(c) for c in result.comments),
                summary=result.summary,
                provider=result.provider,
                review_status=result.review_status,
                decision_pass=result.decision_pass,
            )
            for b, result in zip(ctx.planned_batches, results, strict=True)
        }
        origin = build_deferred_origin_record(
            plan_sha256=plan,
            context=ctx,
            settings=settings,
            operation_id="op-inline",
            batch_id=batch.batch_id,
            batch_result=first,
            output_record=outputs[batch.batch_id],
        )
        self.assertIsNotNone(origin)
        parts = [origin]

        def run(op, source, records, *, reset=False):
            return run_deferred_decision_pass(
                context=ctx,
                plan_sha256=plan,
                operation_id=op,
                batch_results=source,
                outputs_by_id=outputs,
                remaining_review_calls=40,
                verify_deadline_ms=1_900_000,
                now_fn=lambda: 1002.0,
                existing_parts=records,
                persist_part=lambda p: records.append(p) or len(records),
                primary_usage=BatchUsage(provider_calls=5, decision_api_calls=2),
                reset_window_allowance=reset,
            )

        initial = run("op-inline", results, parts)
        self.assertEqual(initial.new_calls, 0)
        self.assertEqual([p.part_payload["kind"] for p in parts], ["origin", "window"])
        self.assertEqual(initial.hold_blocker, "v6_deferred_decision_budget_exhausted")
        self.assertEqual(initial.hold_missing_evidence, (parts[-1].record_id,))
        self.assertIsNone(run("op-inline", results, parts).hold_blocker)
        recovered = replay_prior_deferred_checkpoints(
            context=ctx,
            plan_sha256=plan,
            operation_id="op-inline",
            batch_results=results,
            outputs_by_id=outputs,
            existing_parts=parts,
            now_fn=lambda: 1002.0,
        )
        self.assertIsNone(recovered.hold_blocker)
        self.assertEqual(recovered.new_calls, 0)
        continued = run("op-grant", recovered.batch_results, [], reset=True)
        self.assertEqual((continued.new_calls, continued.primary_calls), (1, 1))
        self.assertEqual(len(clef.requests), 2)
        self.assertEqual(
            [
                [c["candidate_id"] for c in json.loads(r.prompt)["candidates"]]
                for r in verifier.calls
            ],
            [["c0000"], ["c0001"]],
        )
        receipt = continued.batch_results[0].decision_pass
        self.assertEqual(receipt["calls"], 4)
        self.assertEqual(
            [r["verification"] for r in receipt["candidates"]],
            ["unavailable", "supported"],
        )
        self.assertEqual(receipt["status"], "incomplete")
        self.assertIsNone(continued.hold_blocker)

    def test_pr651_cases_under_real_allowances_and_budgeted_deferred_dispatch(
        self,
    ) -> None:
        settings = _decision_settings()
        clef = _RecordingClefAdapter(settings)
        rev = _DummyReviewProvider()
        service = ReviewService(
            rev,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=64),
            decision_provider=clef,
            decision_configuration=settings,
        )
        ctx, plan_sha = _build_two_batch_split_context(service=service)
        b0, b1 = ctx.planned_batches
        coord_path = "deploy/cloudflare/src/v6-pr-coordinator.ts"
        c_ok = ReviewComment(
            path=coord_path, line=490, side="RIGHT", body="OK inline.", blocking=False
        )
        c2 = ReviewComment(
            path=coord_path,
            line=None,
            side="FILE",
            body="FILE finding c0002.",
            blocking=True,
        )
        c3 = ReviewComment(
            path=coord_path,
            line=None,
            side="FILE",
            body="FILE finding c0003.",
            blocking=False,
        )
        c4 = ReviewComment(
            path=coord_path,
            line=None,
            side="FILE",
            body="FILE finding c0004.",
            blocking=True,
        )
        b0_res = ReviewResult("B0", (), "cloud-ollama", review_status="complete")
        b1_comments = (c_ok, c2, c3, c4)
        b1_res = ReviewResult(
            "B1",
            b1_comments,
            "cloud-ollama",
            review_status="partial",
            decision_pass=_make_sample_dp(
                b1_comments,
                calls=3,
                input_bytes=43_122,
                unprocessed_indices=(1, 2, 3),
                unprocessed_reason="analysis_incomplete",
            ),
            decision_origin_provenance=_make_origin_provenance(
                b1_comments,
                deadline_ms=1_030_000,
                unprocessed_reasons={
                    1: (False, "analysis_incomplete"),
                    2: (False, "analysis_incomplete"),
                    3: (False, "analysis_incomplete"),
                },
            ),
        )

        # 1a) PR #651 batch-001 42s settlement gap -> deadline_exceeded with zero invented calls.
        parts_dl: list[ReassessmentPartRecord] = []
        outcome_dl = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-651-dl",
            batch_results=(b0_res, b1_res),
            outputs_by_id=None,
            remaining_review_calls=46,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_042.0,  # +42s later, past origin 1_030_000 ms deadline!
            existing_parts=parts_dl,
            persist_part=lambda r: parts_dl.append(r) or len(parts_dl),
        )
        self.assertEqual(outcome_dl.new_calls, 0)
        self.assertEqual(clef.requests, [])
        dp_dl = outcome_dl.batch_results[1].decision_pass
        self.assertEqual(dp_dl["unprocessed_reasons"], {"deadline_exceeded": 3})
        self.assertTrue(outcome_dl.batch_results[1].comments[1].blocks_approval)

        # 1b) Within clock, but only 22,414 B remaining in batch-001 -> budget_exhausted (not packet_too_large).
        parts_bg: list[ReassessmentPartRecord] = []
        outcome_bg = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-651-bg",
            batch_results=(b0_res, b1_res),
            outputs_by_id=None,
            remaining_review_calls=46,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_010.0,
            existing_parts=parts_bg,
            persist_part=lambda r: parts_bg.append(r) or len(parts_bg),
        )
        self.assertEqual(outcome_bg.new_calls, 0)
        dp_bg = outcome_bg.batch_results[1].decision_pass
        self.assertEqual(dp_bg["unprocessed_reasons"], {"budget_exhausted": 3})

        # 1c) With sufficient remaining allowance & unexpired clock, batch-001 c0002/c0003/c0004 assemble
        # all 18 cross-batch hunks and dispatch ONCE as a shared group!
        b1_room_res = replace(
            b1_res,
            decision_pass=_make_sample_dp(
                b1_comments,
                calls=1,
                input_bytes=12_000,
                output_bytes=64,
                output_reserved=512,
                elapsed_ms=500,
                unprocessed_indices=(1, 2, 3),
                unprocessed_reason="analysis_incomplete",
            ),
            decision_origin_provenance=_make_origin_provenance(
                b1_comments,
                deadline_ms=1_030_000,
                unprocessed_reasons={
                    1: (False, "analysis_incomplete"),
                    2: (False, "analysis_incomplete"),
                    3: (False, "analysis_incomplete"),
                },
            ),
        )
        parts_ok: list[ReassessmentPartRecord] = []
        outcome_ok = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-651-ok",
            batch_results=(b0_res, b1_room_res),
            outputs_by_id=None,
            remaining_review_calls=40,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_005.0,
            existing_parts=parts_ok,
            persist_part=lambda r: parts_ok.append(r) or len(parts_ok),
        )
        self.assertEqual(outcome_ok.new_calls, 1)
        self.assertEqual(len(clef.requests), 1)
        sent_state = json.loads(clef.requests[0].state)
        self.assertEqual(
            [c["candidate_id"] for c in sent_state["candidates"]],
            ["c0001", "c0002", "c0003"],
        )
        # Shared 18 hunks appear once in shared_reviewed_diff_hunks and nowhere dropped.
        self.assertEqual(len(sent_state["shared_reviewed_diff_hunks"]), 18)
        self.assertEqual(
            outcome_ok.batch_results[1].decision_pass["status"], "complete"
        )
        self.assertEqual(outcome_ok.batch_results[1].review_status, "complete")
        self.assertNotIn(
            "unprocessed_reasons", outcome_ok.batch_results[1].decision_pass
        )
        # Origin + Window + Intent + Outcome checkpoints were persisted cleanly.
        self.assertEqual(
            [p.part_payload["kind"] for p in parts_ok],
            ["origin", "window", "intent", "outcome"],
        )

    def test_deferred_verification_uses_remaining_decision_time_after_discovery(
        self,
    ) -> None:
        from review_sensei.outcomes import ResourceBudgetTracker
        from review_sensei.review_decision import run_decisions

        settings = _decision_settings(timeout_ms=30_000)
        now = [1_000.0]

        class SlowDecision(_RecordingClefAdapter):
            def evaluate(
                self, request: ReviewDecisionRequest, execution: Any
            ) -> ReviewDecisionResponse:
                answer = super().evaluate(request, execution)
                now[0] += 12
                return answer

        class ExactEvidenceVerifier(_DummyReviewProvider):
            def complete(self, request: Any) -> ProviderResponse:
                # The clock fixture also models an exact adapter: consume the
                # bound request before constructing the synthetic response.
                encoded = self.encode_request(request)
                body, timeout = consume_transport(encoded, request.timeout_seconds)
                assert body == request.prompt.encode("utf-8")
                response = super().complete(replace(request, timeout_seconds=timeout))
                answers = json.loads(response.text)
                for answer in answers.values():
                    answer["evidence_sha256"] = answer["evidence_sha256"][:1]
                return replace(response, text=canonical(answers))

        clef = SlowDecision(settings, next_choice="verify_further")
        verifier = ExactEvidenceVerifier()
        service = ReviewService(
            verifier,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=64),
            decision_provider=clef,
            decision_configuration=settings,
        )
        context, plan_sha = _build_two_batch_split_context(service=service)
        first, _ = context.planned_batches
        path = first.paths[0]
        originating = run_decisions(
            ReviewRequest(
                diff=first.diff_text,
                repository="o/r",
                pull_request_number=699,
                base_sha=context.merge_base_sha,
                head_sha=context.head_sha,
                decision_whole_diff_paths=(),
            ),
            ReviewResult(
                "First batch",
                (
                    ReviewComment(
                        path=path,
                        side="FILE",
                        line=None,
                        body="Check full file.",
                        blocking=False,
                    ),
                ),
                "cloud-ollama",
                review_status="complete",
            ),
            provider=clef,
            review_provider=verifier,
            settings=settings,
            tracker=ResourceBudgetTracker(service.budget, monotonic=lambda: now[0]),
            wall_clock_ms=lambda: int(now[0] * 1000),
            outer_deadline_ms=1_600_000,
        )
        self.assertEqual(clef.requests, [])
        self.assertEqual(verifier.calls, [])
        assert originating.decision_pass is not None
        self.assertEqual(originating.decision_pass["elapsed_ms"], 0)
        assert originating.decision_origin_provenance is not None
        self.assertEqual(
            originating.decision_origin_provenance["absolute_deadline_ms"], 1_030_000
        )
        self.assertEqual(
            originating.decision_origin_provenance["deferred_absolute_deadline_ms"],
            1_600_000,
        )
        now[0] = 1_042.0  # The original 30-second inline clock is already past.
        parts: list[ReassessmentPartRecord] = []

        def run(
            operation: str, original: ReviewResult, parts: list[ReassessmentPartRecord]
        ):
            return run_deferred_decision_pass(
                context=context,
                plan_sha256=plan_sha,
                operation_id=operation,
                batch_results=(
                    original,
                    ReviewResult(
                        "Second batch", (), "cloud-ollama", review_status="complete"
                    ),
                ),
                outputs_by_id=None,
                remaining_review_calls=2,
                verify_deadline_ms=1_600_000,
                now_fn=lambda: now[0],
                existing_parts=parts,
                persist_part=lambda record: parts.append(record) or len(parts),
            )

        outcome = run("op-deferred-verification", originating, parts)
        self.assertEqual(outcome.new_calls, 2)
        self.assertEqual(len(clef.requests), 1)
        self.assertEqual(len(verifier.calls), 1)
        window = next(p for p in parts if p.part_payload["kind"] == "window")
        self.assertEqual(
            window.part_payload["entitlement"]["orig_elapsed_ms"],
            originating.decision_pass["elapsed_ms"],
        )
        self.assertEqual(
            window.part_payload["absolute_deadline_ms"],
            1_042_000 + settings.timeout_ms - originating.decision_pass["elapsed_ms"],
        )
        # The deferred Decision call consumed 12 seconds after the window
        # opened, so only the remaining 18 can be given to verification.
        self.assertAlmostEqual(
            verifier.calls[0].timeout_seconds,
            (window.part_payload["absolute_deadline_ms"] - int(now[0] * 1000)) / 1000,
            places=2,
        )
        self.assertEqual(outcome.batch_results[0].decision_pass["status"], "complete")
        self.assertIs(
            outcome.batch_results[0].decision_pass["verification_called"], True
        )

        # Replay consumes no extra calls even after the saved window expires.
        now[0] = 1_080.0
        replay = run("op-deferred-verification", originating, parts)
        self.assertEqual((replay.new_calls, replay.replayed_calls), (0, 2))
        self.assertEqual(replay.batch_results[0].decision_pass["status"], "complete")
        self.assertIs(
            replay.batch_results[0].decision_pass["verification_called"], True
        )

        def read_pending():
            # Recover separate instances from the ledger, not references to the
            # original in-memory payloads.
            return [
                restored
                for p in parts
                if p.part_payload["kind"] in {"origin", "window"}
                for restored in extract_v6_record_markers(format_v6_record_marker(p))
            ]

        # Restart after a crash before dispatch cannot renew the saved window.
        pending = read_pending()
        resumed = run("op-deferred-verification", originating, pending)
        self.assertEqual(resumed.new_calls, 0)
        self.assertEqual(
            resumed.batch_results[0].decision_pass["unprocessed_reasons"],
            {"deadline_exceeded": 1},
        )
        self.assertEqual(
            [
                p.part_payload["absolute_deadline_ms"]
                for p in pending
                if p.part_payload["kind"] == "window"
            ],
            [1_072_000],
        )

        # No reset when the originating Decision work already spent its allowance.
        already_spent = replace(
            originating,
            decision_pass={**originating.decision_pass, "elapsed_ms": 30_000},
        )
        spent = run("op-spent", already_spent, [])
        self.assertEqual(spent.new_calls, 0)
        self.assertEqual(
            spent.batch_results[0].decision_pass["unprocessed_reasons"],
            {"deadline_exceeded": 1},
        )

        # Reopening the workflow cannot extend the original whole-review deadline.
        now[0] = 1_600.0
        expired = run("op-expired", originating, [])
        self.assertEqual(expired.new_calls, 0)
        self.assertEqual(
            expired.batch_results[0].decision_pass["unprocessed_reasons"],
            {"deadline_exceeded": 1},
        )
        self.assertEqual((len(clef.requests), len(verifier.calls)), (1, 1))

        # A fresh process that resumes while the checkpoint is still live
        # uses the remaining five seconds, not a newly opened 18-second window.
        now[0] = 1_055.0
        pending = read_pending()
        resumed_in_time = run("op-deferred-verification", originating, pending)
        self.assertEqual(resumed_in_time.new_calls, 2)
        self.assertAlmostEqual(verifier.calls[-1].timeout_seconds, 5.0, places=2)
        self.assertEqual(
            [p.part_payload["kind"] for p in pending],
            ["origin", "window", "intent", "outcome", "intent", "outcome"],
        )
        self.assertEqual(pending[1].part_payload["absolute_deadline_ms"], 1_072_000)

        # A widened deferred cutoff applies only to the never-sent candidate,
        # not an attempted failure or an already assessed neighbor.
        mixed_comments = (
            *originating.comments,
            replace(originating.comments[0], body="Previously attempted finding."),
            replace(originating.comments[0], body="Already assessed finding."),
        )
        mixed_provenance = _make_origin_provenance(
            mixed_comments,
            deadline_ms=1_030_000,
            unprocessed_reasons={
                0: (False, "analysis_incomplete"),
                1: (True, "invalid_response"),
            },
        )
        mixed_provenance["deferred_absolute_deadline_ms"] = 1_600_000
        mixed_receipt = _make_sample_dp(
            mixed_comments,
            calls=2,
            input_bytes=1_024,
            elapsed_ms=1_000,
            unprocessed_indices=(0, 1),
        )
        mixed_receipt["unprocessed_reasons"] = {
            "analysis_incomplete": 1,
            "invalid_response": 1,
        }
        mixed = replace(
            originating,
            comments=mixed_comments,
            decision_pass=mixed_receipt,
            decision_origin_provenance=mixed_provenance,
        )
        now[0] = 1_042.0
        mixed_parts: list[ReassessmentPartRecord] = []
        mixed_outcome = run("op-mixed", mixed, mixed_parts)
        self.assertEqual(mixed_outcome.new_calls, 2)
        origin = next(p for p in mixed_parts if p.part_payload["kind"] == "origin")
        self.assertEqual(origin.part_payload["absolute_deadline_ms"], 1_030_000)
        self.assertEqual(
            origin.part_payload["deferred_absolute_deadline_ms"], 1_600_000
        )
        intents = [p for p in mixed_parts if p.part_payload["kind"] == "intent"]
        self.assertEqual(
            [p.part_payload["candidate_ids"] for p in intents], [["c0000"], ["c0000"]]
        )
        receipt = mixed_outcome.batch_results[0].decision_pass
        assert receipt is not None
        self.assertEqual(receipt["unprocessed_reasons"], {"invalid_response": 1})
        self.assertEqual(receipt["candidates"][1:], mixed_receipt["candidates"][1:])
        now[0] = 1_080.0
        mixed_replay = run("op-mixed", mixed, mixed_parts)
        self.assertEqual((mixed_replay.new_calls, mixed_replay.replayed_calls), (0, 2))

    def test_deferred_verification_compacts_exact_body_and_replays_charges(
        self,
    ) -> None:
        settings = _decision_settings(timeout_ms=30_000)
        clef = _RecordingClefAdapter(settings, next_choice="verify_further")
        captured: list[bytes] = []
        model = "deepseek-v4.1-flash:cloud"
        path = "deploy/cloudflare/src/v6-pr-coordinator.ts"

        def opener(request, timeout, context):
            captured.append(request.data)
            prompt = json.loads(json.loads(request.data)["prompt"])
            shared = prompt["shared_reviewed_diff_hunks"]
            self.assertEqual(set(shared), {path})
            self.assertEqual(len(shared[path]), 18)
            expected = [
                decision_digest(h.text)
                for h in analyze_materialized_file_diff(
                    _make_18_hunk_file_diff(path, line_chars=62)
                )
                .file_records[0]
                .hunks
            ]
            self.assertTrue(
                all(c["evidence"] == expected for c in prompt["candidates"])
            )
            raw = canonical(
                {
                    c["candidate_id"]: {
                        "outcome": "supported",
                        "evidence_sha256": [expected[0]],
                    }
                    for c in prompt["candidates"]
                }
            )
            return BytesIO(
                canonical(
                    {
                        "response": raw,
                        "done": True,
                        "done_reason": "stop",
                        "eval_count": 71,
                        "model": model,
                    }
                ).encode("utf-8")
            )

        verifier = OllamaProvider(
            model=model,
            opener=opener,
            allow_model_override=False,
            require_completion_metadata=True,
            max_output_tokens=1024,
        )
        service = ReviewService(
            verifier,
            budget=ResourceBudget.create(max_provider_calls=64),
            decision_provider=clef,
            decision_configuration=settings,
        )
        context, plan_sha = _build_two_batch_split_context(
            service=service, line_chars=62
        )
        comments = tuple(
            ReviewComment(
                path=path,
                side="FILE",
                line=None,
                body=f"Review whole file concern {idx}.",
                blocking=True,
            )
            for idx in range(3)
        )
        original = ReviewResult(
            "Summary",
            comments,
            "cloud-ollama",
            review_status="partial",
            decision_pass=_make_sample_dp(
                comments,
                calls=0,
                input_bytes=0,
                output_bytes=0,
                output_reserved=0,
                elapsed_ms=0,
                unprocessed_indices=(0, 1, 2),
            ),
            decision_origin_provenance=_make_origin_provenance(
                comments,
                deadline_ms=1_030_000,
                unprocessed_reasons={
                    idx: (False, "analysis_incomplete") for idx in range(3)
                },
            ),
        )
        saved: list[str] = []

        def run(clock):
            return run_deferred_decision_pass(
                context=context,
                plan_sha256=plan_sha,
                operation_id="op-byte-exact-verify",
                batch_results=(
                    original,
                    ReviewResult(
                        "Second", (), "cloud-ollama", review_status="complete"
                    ),
                ),
                outputs_by_id=None,
                remaining_review_calls=2,
                verify_deadline_ms=1_600_000,
                now_fn=lambda: clock,
                existing_parts=[
                    part for body in saved for part in extract_v6_record_markers(body)
                ],
                persist_part=lambda part: (
                    saved.append(format_v6_record_marker(part)) or len(saved)
                ),
            )

        first = run(1_000.0)
        self.assertEqual((first.new_calls, first.replayed_calls), (2, 0))
        [body] = captured
        payloads = [
            part.part_payload
            for marker in saved
            for part in extract_v6_record_markers(marker)
            if part.part_payload.get("request_kind") == "verification"
        ]
        intent, outcome = payloads
        self.assertEqual(intent["charge_basis"], "encoded_request")
        self.assertEqual(intent["wire_sha256"], hashlib.sha256(body).hexdigest())
        self.assertEqual(intent["wire_bytes"], len(body))
        self.assertEqual(intent["budget_charge"]["input_bytes"], len(body))
        self.assertEqual(outcome["actual_charge"]["input_bytes"], len(body))
        self.assertEqual(intent["candidate_ids"], ["c0000", "c0001", "c0002"])
        self.assertEqual(outcome["status"], "verified")
        first_pass = first.batch_results[0].decision_pass
        self.assertEqual(first.batch_results[0].review_status, "complete")
        self.assertEqual(
            first_pass["input_bytes"],
            len(clef.wire_bodies[0].encode("utf-8")) + len(body),
        )
        count = len(saved)
        replay = run(1_040.0)
        self.assertEqual((replay.new_calls, replay.replayed_calls), (0, 2))
        self.assertEqual(len(saved), count)
        self.assertEqual(len(captured), 1)
        self.assertEqual(len(clef.wire_bodies), 1)
        replay_pass = replay.batch_results[0].decision_pass
        for identity in (
            "candidates",
            "calls",
            "input_bytes",
            "output_bytes",
            "output_reserved",
            "status",
        ):
            self.assertEqual(first_pass[identity], replay_pass[identity])

    def test_verification_intent_is_not_a_call_when_checkpoint_exhausts_deadline(
        self,
    ) -> None:
        settings = _decision_settings(timeout_ms=30_000)
        decision = _RecordingClefAdapter(settings, next_choice="verify_further")
        verifier = _DummyReviewProvider()
        service = ReviewService(
            verifier,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=64),
            decision_provider=decision,
            decision_configuration=settings,
        )
        context, plan_sha = _build_two_batch_split_context(service=service)
        comments = (
            ReviewComment(
                path=context.planned_batches[0].paths[0],
                side="FILE",
                line=None,
                body="Check the complete file.",
                blocking=True,
            ),
        )
        original = ReviewResult(
            "Summary",
            comments,
            "cloud-ollama",
            review_status="partial",
            decision_pass=_make_sample_dp(
                comments,
                calls=0,
                input_bytes=0,
                output_bytes=0,
                output_reserved=0,
                elapsed_ms=0,
                unprocessed_indices=(0,),
            ),
            decision_origin_provenance=_make_origin_provenance(
                comments,
                deadline_ms=1_030_000,
                unprocessed_reasons={0: (False, "analysis_incomplete")},
            ),
        )
        now = [1_000.0]
        saved: list[str] = []

        def save(record):
            saved.append(format_v6_record_marker(record))
            if (
                record.part_payload["kind"] == "intent"
                and record.part_payload["request_kind"] == "verification"
            ):
                # Admission happens *after* this durable write, as in PR #699.
                now[0] = 1_030.0
            return len(saved)

        def run():
            return run_deferred_decision_pass(
                context=context,
                plan_sha256=plan_sha,
                operation_id="op-zero-verify",
                batch_results=(
                    original,
                    ReviewResult(
                        "Second", (), "cloud-ollama", review_status="complete"
                    ),
                ),
                outputs_by_id=None,
                remaining_review_calls=2,
                verify_deadline_ms=1_600_000,
                now_fn=lambda: now[0],
                existing_parts=[
                    part for body in saved for part in extract_v6_record_markers(body)
                ],
                persist_part=save,
            )

        first = run()
        self.assertEqual((first.new_calls, first.replayed_calls), (1, 0))
        (outcome,) = extract_v6_record_markers(saved[-1])
        self.assertEqual(outcome.part_payload["request_kind"], "verification")
        self.assertEqual(outcome.part_payload["reason"], "deadline_exceeded")
        self.assertEqual(outcome.part_payload["actual_charge"]["calls"], 0)
        count = len(saved)
        replay = run()
        self.assertEqual((replay.new_calls, replay.replayed_calls), (0, 1))
        self.assertEqual(len(saved), count)
        self.assertEqual(len(decision.requests), 1)
        self.assertEqual(verifier.calls, [])
        for run_result in (first, replay):
            batch = run_result.batch_results[0]
            self.assertEqual(batch.review_status, "partial")
            self.assertEqual(batch.decision_pass["status"], "incomplete")
            self.assertEqual(
                batch.decision_pass["candidates"][0]["verification"], "unavailable"
            )
            self.assertIs(batch.decision_pass["verification_called"], False)

    def test_pr651_batch002_pair_and_batch004_singleton_dispatch(self) -> None:
        from review_sensei.outcomes import ResourceBudgetTracker
        from review_sensei.review_decision import run_decisions

        settings = _decision_settings()
        # Batch 002 pair (c0005/c0006 sharing ~16.5 KB hunk, >16_384 singletons, fits 35_525 remaining)
        b2_path = "deploy/cloudflare/test/v6-pr-coordinator.test.ts"
        b2_diff = _make_large_single_hunk_diff(b2_path, 6420, payload_bytes=16_000)
        b2_comments = (
            ReviewComment(
                path=b2_path, line=6420, side="RIGHT", body="Check 1.", blocking=True
            ),
            ReviewComment(
                path=b2_path, line=6421, side="RIGHT", body="Check 2.", blocking=False
            ),
        )
        clef_b2 = _RecordingClefAdapter(
            settings,
            next_choice="verify_further",
            evidence_choice="insufficient_evidence",
        )
        rev_b2 = _DummyReviewProvider()
        # Simulate only 1 remaining Decision call for verification exhaustion check (max_calls=4, pre_calls=3)
        b2_req = ReviewRequest(
            diff=b2_diff,
            repository="o/r",
            pull_request_number=651,
            base_sha=BASE_SHA,
            head_sha=HEAD_A,
        )
        b2_tracker = ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=64))
        b2_res = run_decisions(
            b2_req,
            ReviewResult("B2", b2_comments, "cloud-ollama", review_status="complete"),
            provider=clef_b2,
            review_provider=rev_b2,
            settings=replace(settings, max_calls=1, max_input_bytes=35_525),
            tracker=b2_tracker,
        )
        self.assertEqual(len(clef_b2.requests), 1)
        self.assertGreater(
            len(clef_b2.requests[0].state.encode("utf-8")), MAX_PACKET_BYTES
        )
        # Group used the 1 remaining Decision call; follow-up verification had 0 calls left and stayed unavailable without clearing blocker!
        self.assertEqual(b2_res.decision_pass["calls"], 1)
        self.assertEqual(rev_b2.calls, [])
        self.assertTrue(
            all(
                c["status"] == "assessed"
                and c["verification"] == "unavailable"
                and c["action"] == "human_review"
                for c in b2_res.decision_pass["candidates"]
            )
        )
        self.assertTrue(b2_res.comments[0].blocks_approval)

        # Batch 004 singleton (~18.3 KB, 0 prior calls -> fits 65,536 B)
        b4_path = "tests/test_v6_one_writer_runner.py"
        b4_diff = _make_large_single_hunk_diff(b4_path, 6310, payload_bytes=18_200)
        b4_c0 = ReviewComment(
            path=b4_path,
            line=6310,
            side="RIGHT",
            body="Singleton check.",
            blocking=False,
        )
        clef_b4 = _RecordingClefAdapter(settings)
        b4_res = run_decisions(
            ReviewRequest(
                diff=b4_diff,
                repository="o/r",
                pull_request_number=651,
                base_sha=BASE_SHA,
                head_sha=HEAD_A,
            ),
            ReviewResult("B4", (b4_c0,), "cloud-ollama", review_status="complete"),
            provider=clef_b4,
            review_provider=_DummyReviewProvider(),
            settings=settings,
            tracker=ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=64)),
        )
        self.assertEqual(b4_res.decision_pass["calls"], 1)
        self.assertEqual(b4_res.decision_pass["status"], "complete")
        self.assertGreater(
            len(clef_b4.requests[0].state.encode("utf-8")), MAX_PACKET_BYTES
        )

    def test_evidence_provenance_negatives_and_split_hunk_rules(self) -> None:
        settings = _decision_settings()
        service = ReviewService(
            _DummyReviewProvider(),
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            decision_provider=_RecordingClefAdapter(settings),
            decision_configuration=settings,
        )
        ctx, plan_sha = _build_two_batch_split_context(service=service)
        b0, b1 = ctx.planned_batches
        path = "deploy/cloudflare/src/v6-pr-coordinator.ts"
        c_file = ReviewComment(
            path=path, line=None, side="FILE", body="File.", blocking=True
        )

        cov0 = AuthenticatedBatchCoverage(
            b0.batch_id,
            plan_sha,
            MERGE_BASE_SHA,
            HEAD_A,
            b0.primary_hunk_ids,
            b0.primary_hunk_ids,
            b0.diff_text,
            True,
        )
        cov1 = AuthenticatedBatchCoverage(
            b1.batch_id,
            plan_sha,
            MERGE_BASE_SHA,
            HEAD_A,
            b1.primary_hunk_ids,
            b1.primary_hunk_ids,
            b1.diff_text,
            True,
        )

        # Positive across batches 0 + 1
        ok = verify_and_assemble_candidate_evidence(
            candidates=[("c0000", c_file)],
            evidence_index=ctx.decision_file_evidence,
            completed_batches=(cov0, cov1),
            expected_plan_sha256=plan_sha,
            expected_base_sha=MERGE_BASE_SHA,
            expected_head_sha=HEAD_A,
        )
        self.assertIsNone(ok["c0000"].provenance_reason)
        self.assertEqual(len(ok["c0000"].hunks), 18)

        # Negative: missing second batch (Git-only availability cannot prove reviewed)
        missing_b1 = verify_and_assemble_candidate_evidence(
            candidates=[("c0000", c_file)],
            evidence_index=ctx.decision_file_evidence,
            completed_batches=(cov0,),
            expected_plan_sha256=plan_sha,
            expected_base_sha=MERGE_BASE_SHA,
            expected_head_sha=HEAD_A,
        )
        self.assertEqual(missing_b1["c0000"].provenance_reason, "missing_reviewed_hunk")

        # Negative: stale head SHA
        stale = verify_and_assemble_candidate_evidence(
            candidates=[("c0000", c_file)],
            evidence_index=ctx.decision_file_evidence,
            completed_batches=(cov0, cov1),
            expected_plan_sha256=plan_sha,
            expected_base_sha=MERGE_BASE_SHA,
            expected_head_sha="9" * 40,
        )
        self.assertEqual(stale["c0000"].provenance_reason, "stale_sha_mismatch")

        # Negative: duplicated hunk across batches
        dup = verify_and_assemble_candidate_evidence(
            candidates=[("c0000", c_file)],
            evidence_index=ctx.decision_file_evidence,
            completed_batches=(
                cov0,
                replace(
                    cov1,
                    batch_id="b-dup",
                    primary_hunk_ids=(*b1.primary_hunk_ids, b0.primary_hunk_ids[0]),
                    hunk_ids_reviewed=(*b1.primary_hunk_ids, b0.primary_hunk_ids[0]),
                ),
            ),
            expected_plan_sha256=plan_sha,
            expected_base_sha=MERGE_BASE_SHA,
            expected_head_sha=HEAD_A,
        )
        self.assertEqual(dup["c0000"].provenance_reason, "duplicate_reviewed_hunk")

        # Negative: altered hunk text in batch diff
        altered = verify_and_assemble_candidate_evidence(
            candidates=[("c0000", c_file)],
            evidence_index=ctx.decision_file_evidence,
            completed_batches=(
                cov0,
                replace(
                    cov1,
                    diff_text=cov1.diff_text.replace("const seg_12_0", "const TAMPER"),
                ),
            ),
            expected_plan_sha256=plan_sha,
            expected_base_sha=MERGE_BASE_SHA,
            expected_head_sha=HEAD_A,
        )
        self.assertEqual(altered["c0000"].provenance_reason, "hunk_digest_mismatch")

        # Negative: misordered hunk IDs inside batch
        misordered = verify_and_assemble_candidate_evidence(
            candidates=[("c0000", c_file)],
            evidence_index=ctx.decision_file_evidence,
            completed_batches=(
                cov0,
                replace(
                    cov1, hunk_ids_reviewed=tuple(reversed(cov1.hunk_ids_reviewed))
                ),
            ),
            expected_plan_sha256=plan_sha,
            expected_base_sha=MERGE_BASE_SHA,
            expected_head_sha=HEAD_A,
        )
        self.assertEqual(misordered["c0000"].provenance_reason, "misordered_hunk_ids")

        # Split hunk tests: create a split hunk using subdivide_hunk, verify inline never upgrades to whole hunk!
        big_hunk_diff = (
            "diff --git a/src/split_mod.py b/src/split_mod.py\n"
            "--- a/src/split_mod.py\n+++ b/src/split_mod.py\n"
            "@@ -1,2 +1,10 @@\n"
            "-old1\n-old2\n" + "".join(f"+line_{i} = {i}\n" for i in range(10))
        )
        split_rec = analyze_materialized_file_diff(big_hunk_diff).file_records[0]
        parent_id = _compute_hunk_id("src/split_mod.py", split_rec.hunks[0])
        snap = EvidenceSnapshot("o/r", 1, MERGE_BASE_SHA, HEAD_A)
        parts = subdivide_hunk(
            split_rec,
            split_rec.hunks[0],
            snap,
            admit=lambda p: len(p.patch.encode()) <= 260,
        )
        self.assertGreaterEqual(len(parts), 2)
        frag_units = [
            (f"{parent_id}#s{idx}", parent_id, idx, len(parts), part.patch)
            for idx, part in enumerate(parts)
        ]
        split_inv = (
            {
                "path": "src/split_mod.py",
                "status": "modified",
                "disposition": "text",
                "hunk_ids": [parent_id],
            },
        )
        split_idx = build_authenticated_file_evidence_index(
            base_sha=MERGE_BASE_SHA,
            head_sha=HEAD_A,
            file_records=[(split_rec, (parent_id,))],
            inventory=split_inv,
            fragment_units=frag_units,
        )
        frag_covs = tuple(
            AuthenticatedBatchCoverage(
                f"fb-{idx}",
                "p" * 64,
                MERGE_BASE_SHA,
                HEAD_A,
                (frag_id,),
                (frag_id,),
                patch,
                True,
            )
            for idx, (frag_id, _p, _i, _n, patch) in enumerate(frag_units)
        )
        c_inline_split = ReviewComment(
            path="src/split_mod.py",
            line=2,
            side="RIGHT",
            body="Line 2 issue.",
            blocking=True,
        )
        res_split_ok = verify_and_assemble_candidate_evidence(
            candidates=[("c0000", c_inline_split)],
            evidence_index=split_idx,
            completed_batches=frag_covs,
            expected_plan_sha256="p" * 64,
            expected_base_sha=MERGE_BASE_SHA,
            expected_head_sha=HEAD_A,
        )
        self.assertIsNone(res_split_ok["c0000"].provenance_reason)
        self.assertEqual(len(res_split_ok["c0000"].hunks), 1)
        # Never upgraded fragment to whole hunk (line_9 is in later fragment, absent from line-2 fragment).
        self.assertNotIn("+line_9", res_split_ok["c0000"].hunks[0])

        # Removing one sibling fragment causes split_hunk_incomplete even for inline finding!
        res_split_missing = verify_and_assemble_candidate_evidence(
            candidates=[("c0000", c_inline_split)],
            evidence_index=split_idx,
            completed_batches=frag_covs[:-1],
            expected_plan_sha256="p" * 64,
            expected_base_sha=MERGE_BASE_SHA,
            expected_head_sha=HEAD_A,
        )
        self.assertEqual(
            res_split_missing["c0000"].provenance_reason, "split_hunk_incomplete"
        )

        # Tampering parent_hunk_id or patch bytes rejects fail-closed!
        orig_frag0 = split_idx["src/split_mod.py"].hunks_by_id[parent_id].fragments[0]
        bad_parent_frag = replace(
            orig_frag0, parent_hunk_id="src/split_mod.py#h0:wrong"
        )
        bad_parent_idx = {
            "src/split_mod.py": replace(
                split_idx["src/split_mod.py"],
                hunks_by_id={
                    parent_id: replace(
                        split_idx["src/split_mod.py"].hunks_by_id[parent_id],
                        fragments=(
                            bad_parent_frag,
                            *split_idx["src/split_mod.py"]
                            .hunks_by_id[parent_id]
                            .fragments[1:],
                        ),
                    )
                },
            )
        }
        res_bad_parent = verify_and_assemble_candidate_evidence(
            candidates=[("c0000", c_inline_split)],
            evidence_index=bad_parent_idx,
            completed_batches=frag_covs,
            expected_plan_sha256="p" * 64,
            expected_base_sha=MERGE_BASE_SHA,
            expected_head_sha=HEAD_A,
        )
        self.assertEqual(
            res_bad_parent["c0000"].provenance_reason, "split_hunk_parent_mismatch"
        )

        # Ambiguous line anchor: inline line present in two distinct hunks rejects fail-closed.
        ambig_diff = (
            "diff --git a/src/ambig.py b/src/ambig.py\n"
            "--- a/src/ambig.py\n+++ b/src/ambig.py\n"
            "@@ -1,2 +1,3 @@\n a\n+x\n b\n"
            "@@ -10,2 +11,3 @@\n c\n+y\n d\n"
        )
        ambig_rec = analyze_materialized_file_diff(ambig_diff).file_records[0]
        h_a_id = _compute_hunk_id("src/ambig.py", ambig_rec.hunks[0])
        h_b_id = _compute_hunk_id("src/ambig.py", ambig_rec.hunks[1])
        ambig_idx = {
            "src/ambig.py": AuthenticatedFileDiffEvidence(
                base_sha=MERGE_BASE_SHA,
                head_sha=HEAD_A,
                path="src/ambig.py",
                previous_path=None,
                disposition="text",
                ordered_hunk_ids=(h_a_id, h_b_id),
                hunks_by_id={
                    h_a_id: OriginalHunkEvidence(
                        h_a_id,
                        "src/ambig.py",
                        0,
                        1,
                        2,
                        1,
                        3,
                        frozenset({2}),
                        frozenset(),
                        ambig_rec.hunks[0].text,
                        decision_digest(ambig_rec.hunks[0].text),
                    ),
                    h_b_id: OriginalHunkEvidence(
                        h_b_id,
                        "src/ambig.py",
                        1,
                        10,
                        2,
                        11,
                        3,
                        frozenset({2}),
                        frozenset(),
                        ambig_rec.hunks[1].text,
                        decision_digest(ambig_rec.hunks[1].text),
                    ),
                },
            )
        }
        ambig_cov = AuthenticatedBatchCoverage(
            "b-ambig",
            "p" * 64,
            MERGE_BASE_SHA,
            HEAD_A,
            (h_a_id, h_b_id),
            (h_a_id, h_b_id),
            ambig_diff,
            True,
        )
        res_ambig = verify_and_assemble_candidate_evidence(
            candidates=[
                (
                    "c0000",
                    ReviewComment(
                        path="src/ambig.py",
                        line=2,
                        side="RIGHT",
                        body="Ambiguous.",
                        blocking=True,
                    ),
                )
            ],
            evidence_index=ambig_idx,
            completed_batches=(ambig_cov,),
            expected_plan_sha256="p" * 64,
            expected_base_sha=MERGE_BASE_SHA,
            expected_head_sha=HEAD_A,
        )
        self.assertEqual(res_ambig["c0000"].provenance_reason, "ambiguous_line_anchor")

        # Empty-diff file (#h0:0,0+0,0:...) in batch 0 does not poison text file in batch 1.
        empty_diff = (
            "diff --git a/empty_file.py b/empty_file.py\n"
            "new file mode 100644\nindex 0000000..e69de29\n"
        )
        empty_rec = analyze_materialized_file_diff(empty_diff).file_records[0]
        empty_uid = f"empty_file.py#h0:0,0+0,0:{hashlib.sha256(empty_rec.text.encode('utf-8')).hexdigest()[:16]}"
        mixed_idx = build_authenticated_file_evidence_index(
            base_sha=MERGE_BASE_SHA,
            head_sha=HEAD_A,
            file_records=[(empty_rec, ())],
            inventory=(
                {
                    "path": "empty_file.py",
                    "status": "added",
                    "disposition": "text",
                    "hunk_ids": [],
                },
            ),
            fragment_units=(),
        )
        # Re-use existing 2-batch coordinator index + empty_file index cleanly.
        merged_mixed_idx = {
            **ctx.decision_file_evidence,
            "empty_file.py": mixed_idx["empty_file.py"],
        }
        empty_cov = AuthenticatedBatchCoverage(
            "b-empty",
            plan_sha,
            MERGE_BASE_SHA,
            HEAD_A,
            (empty_uid, *b0.primary_hunk_ids),
            (empty_uid, *b0.primary_hunk_ids),
            empty_diff + b0.diff_text,
            True,
        )
        res_mixed = verify_and_assemble_candidate_evidence(
            candidates=[("c0000", c_file)],
            evidence_index=merged_mixed_idx,
            completed_batches=(empty_cov, cov1),
            expected_plan_sha256=plan_sha,
            expected_base_sha=MERGE_BASE_SHA,
            expected_head_sha=HEAD_A,
        )
        self.assertIsNone(res_mixed["c0000"].provenance_reason)
        self.assertEqual(len(res_mixed["c0000"].hunks), 18)

    def test_durable_restart_replay_and_unconfirmed_intent_hold_and_pure_merge(
        self,
    ) -> None:
        settings = _decision_settings()
        clef = _RecordingClefAdapter(settings)
        rev = _DummyReviewProvider()
        service = ReviewService(
            rev,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=64),
            decision_provider=clef,
            decision_configuration=settings,
        )
        ctx, plan_sha = _build_two_batch_split_context(service=service)
        b0, b1 = ctx.planned_batches
        coord_path = "deploy/cloudflare/src/v6-pr-coordinator.ts"
        b1_comments = (
            ReviewComment(
                path=coord_path, line=None, side="FILE", body="FILE c0.", blocking=True
            ),
            ReviewComment(
                path=coord_path, line=None, side="FILE", body="FILE c1.", blocking=False
            ),
        )
        b0_res = ReviewResult(
            "B0",
            (),
            "cloud-ollama",
            review_status="complete",
            decision_pass=_make_sample_dp(
                (),
                status="complete",
                calls=0,
                input_bytes=0,
                output_bytes=0,
                output_reserved=0,
                elapsed_ms=1,
            ),
        )
        b1_res = ReviewResult(
            "B1",
            b1_comments,
            "cloud-ollama",
            review_status="partial",
            decision_pass=_make_sample_dp(
                b1_comments,
                calls=1,
                input_bytes=12_000,
                output_bytes=64,
                output_reserved=512,
                elapsed_ms=500,
                unprocessed_indices=(0, 1),
                unprocessed_reason="analysis_incomplete",
            ),
            decision_origin_provenance=_make_origin_provenance(
                b1_comments,
                deadline_ms=1_030_500,
                unprocessed_reasons={
                    0: (False, "analysis_incomplete"),
                    1: (False, "analysis_incomplete"),
                },
            ),
        )

        # 1) Initial deferred run persists origin + window + intent + outcome and makes 1 provider call.
        recorded_parts: list[ReassessmentPartRecord] = []
        run1 = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-replay",
            batch_results=(b0_res, b1_res),
            outputs_by_id=None,
            remaining_review_calls=40,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_005.0,
            existing_parts=[],
            persist_part=lambda r: recorded_parts.append(r) or len(recorded_parts),
        )
        self.assertEqual(run1.new_calls, 1)
        self.assertEqual(len(recorded_parts), 4)

        # 2) Simulate restart/replay with confirmed checkpoints -> ZERO provider calls, exact result restored!
        clef.requests.clear()
        run2 = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-replay",
            batch_results=(b0_res, b1_res),
            outputs_by_id=None,
            remaining_review_calls=39,  # 1 already subtracted by _summarize_operation_provider_calls
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_008.0,
            existing_parts=recorded_parts,
            persist_part=lambda _r: (_ for _ in ()).throw(
                AssertionError("unexpected write on replay")
            ),
        )
        self.assertEqual(run2.new_calls, 0)
        self.assertEqual(run2.replayed_calls, 1)
        self.assertEqual(run2.total_calls, 1)
        self.assertEqual(clef.requests, [])
        self.assertEqual(run2.batch_results[1].decision_pass["calls"], 2)
        self.assertEqual(run2.batch_results[1].decision_pass["status"], "complete")

        # 3) Crash right after intent before outcome -> HOLD without redispatch!
        unconfirmed = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-replay",
            batch_results=(b0_res, b1_res),
            outputs_by_id=None,
            remaining_review_calls=39,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_008.0,
            existing_parts=recorded_parts[:3],  # origin + window + intent, NO outcome
            persist_part=lambda _r: (_ for _ in ()).throw(
                AssertionError("unexpected write on hold")
            ),
        )
        self.assertEqual(
            unconfirmed.hold_blocker, "ambiguous_deferred_decision_outcome"
        )
        self.assertEqual(
            unconfirmed.hold_missing_evidence, (recorded_parts[2].record_id,)
        )
        self.assertTrue(unconfirmed.hold_calls_unknown)
        self.assertEqual(clef.requests, [])

        # 4) Tampered binding fails closed!
        tampered_window = replace(recorded_parts[1], binding="0" * 64)
        tampered = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-replay",
            batch_results=(b0_res, b1_res),
            outputs_by_id=None,
            remaining_review_calls=40,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_008.0,
            existing_parts=[recorded_parts[0], tampered_window],
            persist_part=lambda _r: 1,
        )
        self.assertEqual(
            tampered.hold_blocker, "v6_deferred_decision_checkpoint_unverified"
        )
        self.assertEqual(clef.requests, [])

        # 5) Pure merge_and_admit_v6_batch_results makes zero provider calls even if providers raise!
        clef.evaluate = lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("merge must not call Clef")
        )  # type: ignore[method-assign]
        rev.complete = lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("merge must not call review provider")
        )  # type: ignore[method-assign]
        merged = merge_and_admit_v6_batch_results(ctx, run2.batch_results)
        self.assertEqual(merged.decision_pass["status"], "complete")
        self.assertEqual(len(merged.comments), 2)

    def test_v6_recovery_engine_end_to_end_deferred_pass_and_restart(self) -> None:
        """Full V6RecoveryEngine restart test preserving findings, reasons, and charges through publication."""
        self._exercise_deferred_restart(review_remaining=False)

    def test_review_remaining_reuses_retained_evidence_across_plan_ids(self) -> None:
        self._exercise_deferred_restart(review_remaining=True)

    def _exercise_deferred_restart(self, *, review_remaining: bool) -> None:
        settings = _decision_settings()
        clef = _RecordingClefAdapter(settings)
        rev = _DummyReviewProvider()
        service = ReviewService(
            rev,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=64),
            decision_provider=clef,
            decision_configuration=settings,
        )
        ctx, _ = _build_two_batch_split_context(service=service)
        b0, b1 = ctx.planned_batches
        coord_path = "deploy/cloudflare/src/v6-pr-coordinator.ts"
        b1_comments = (
            ReviewComment(
                path=coord_path,
                line=None,
                side="FILE",
                body="Split FILE blocker.",
                blocking=True,
            ),
            ReviewComment(
                path=coord_path,
                line=None,
                side="FILE",
                body="Independent issue in the split file.",
                blocking=True,
            ),
        )
        b0_res = ReviewResult(
            "B0",
            (),
            "cloud-ollama",
            review_status="complete",
            decision_pass=_make_sample_dp(
                (),
                status="complete",
                calls=0,
                input_bytes=0,
                output_bytes=0,
                output_reserved=0,
                elapsed_ms=1,
            ),
        )
        b1_res = ReviewResult(
            "B1",
            b1_comments,
            "cloud-ollama",
            review_status="partial",
            decision_pass=_make_sample_dp(
                b1_comments,
                calls=1,
                input_bytes=12_000,
                output_bytes=64,
                output_reserved=512,
                elapsed_ms=500,
                unprocessed_indices=(0, 1),
                unprocessed_reason="analysis_incomplete",
            ),
        )
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        op_id = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish"
        proof = WriterOwnershipProof(
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id=op_id,
            run_id=9001,
            run_attempt=1,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            verified_by_broker=True,
        )
        b1_res = replace(
            b1_res,
            decision_origin_provenance=_make_origin_provenance(
                b1_comments,
                deadline_ms=1796509458_000,  # 2026-12-05T22:24:18Z (+30s from 22:23:48Z)
                unprocessed_reasons={
                    0: (False, "analysis_incomplete"),
                    1: (False, "analysis_incomplete"),
                },
            ),
        )
        owner = replace(
            _make_owner_record(
                slot_key=slot_key,
                operation_id=op_id,
                generation=1,
                lease_epoch=1,
                pr_head_sha=HEAD_A,
            ),
            acquired_at="2026-12-05T22:23:00+00:00",
        )
        pr.add_comment(format_v6_record_marker(owner), is_app=True)
        plan_rec = BatchPlanRecord(
            record_id=f"batch-plan:{op_id}:{HEAD_A[:12]}",
            operation_id=op_id,
            base_sha=BASE_SHA,
            merge_base_sha=MERGE_BASE_SHA,
            pr_head_sha=HEAD_A,
            inventory_sha256=ctx.inventory_sha256,
            policy_digest=ctx.policy_digest,
            configuration_digest=ctx.configuration_digest,
            batches=tuple(b.to_plan_dict() for b in ctx.planned_batches),
            non_text_changes=(),
            max_provider_calls=64,
        )
        plan_sha = canonical_sha256(record_to_dict(plan_rec))
        pr.add_comment(format_v6_record_marker(plan_rec), is_app=True)
        for bid, res in ((b0.batch_id, b0_res), (b1.batch_id, b1_res)):
            b_dict = next(
                b.to_plan_dict() for b in ctx.planned_batches if b.batch_id == bid
            )
            pr.add_comment(
                format_v6_record_marker(
                    BatchDispatchRecord(
                        record_id=f"batch-dispatch:{op_id}:{bid}:1",
                        operation_id=op_id,
                        batch_id=bid,
                        attempt=1,
                        plan_sha256=plan_sha,
                        prompt_sha256=canonical_sha256(b_dict),
                        generation=1,
                    )
                ),
                is_app=True,
            )
            out_rec_1 = BatchOutputRecord(
                record_id=f"batch-output:{op_id}:{bid}:1",
                operation_id=op_id,
                batch_id=bid,
                plan_sha256=plan_sha,
                hunk_ids_reviewed=b0.primary_hunk_ids
                if bid == b0.batch_id
                else b1.primary_hunk_ids,
                findings=tuple(serialize_v6_finding(c) for c in res.comments),
                summary=res.summary,
                provider=res.provider,
                model=res.model,
                review_status=res.review_status,
                attempt=1,
                provider_calls=2 if bid == b1.batch_id else 1,
                decision_pass=res.decision_pass,
            )
            pr.add_comment(format_v6_record_marker(out_rec_1), is_app=True)
            if bid == b1.batch_id:
                orig_rec = build_deferred_origin_record(
                    plan_sha256=plan_sha,
                    context=ctx,
                    settings=settings,
                    operation_id=op_id,
                    batch_id=bid,
                    batch_result=b1_res,
                    output_record=out_rec_1,
                )
                assert orig_rec is not None
                pr.add_comment(format_v6_record_marker(orig_rec), is_app=True)

        client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            broker_app_transport=_ScriptedTransport(pr.handle_app),
        )
        engine = V6RecoveryEngine(
            client,
            now_fn=lambda: (
                1796509430.0
            ),  # 2026-12-05T22:23:50Z (within 22:24:18Z origin deadline!)
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=64),
        )
        req = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id=op_id,
            generation=1,
            ownership_proof=proof,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            effect_kind="pr_review",
            effect_path=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
            owner_marker=owner,
            base_sha=BASE_SHA,
            policy_digest=ctx.policy_digest,
            configuration_digest=ctx.configuration_digest,
            fresh_analysis_context_loader=lambda: ctx,
        )
        if review_remaining:
            # All primary outputs and the origin survived, but the writer
            # stopped before opening its deferred window. A new operation
            # has a different plan record ID for the very same partition.
            op_id = f"v6:{REPO_ID}:{PR_NUMBER}:remaining:9002"
            req = replace(
                req,
                operation_id=op_id,
                generation=2,
                event=GitHubEventKind.ISSUE_COMMENT,
                review_remaining=True,
                ownership_proof=replace(
                    proof, operation_id=op_id, writer_epoch=2, run_id=9002
                ),
                owner_marker=replace(
                    _make_owner_record(
                        slot_key=slot_key,
                        operation_id=op_id,
                        generation=2,
                        lease_epoch=2,
                        pr_head_sha=HEAD_A,
                    ),
                    acquired_at="2026-12-05T22:23:49+00:00",
                ),
            )
        outcome = engine.recover_and_publish(req)
        self.assertIsInstance(outcome, RecoveryCompleted)
        self.assertEqual(len(clef.requests), 1)
        self.assertEqual(len({q.subject for q in clef.requests[0].questions}), 2)
        usage = outcome.provider_usage
        assert usage is not None
        self.assertFalse(usage["dispatch_inventory_complete"])
        self.assertEqual(usage["dispatched_attempts"], 1)
        self.assertEqual(
            usage["by_stage"]["decision"]["tokens"]["prompt_tokens"]["known_subtotal"],
            80,
        )
        self.assertEqual(
            usage["by_stage"]["decision"]["tokens"]["completion_tokens"][
                "known_subtotal"
            ],
            12,
        )
        # The decision receipt includes the prior call plus the deferred call.
        unresolved = [
            rec
            for c in pr.comments
            for rec in extract_v6_record_markers(c["body"])
            if isinstance(rec, UnresolvedResultRecord) and rec.operation_id == op_id
        ]
        self.assertEqual(len(unresolved), 1)
        env = unresolved[0].findings_payload[0]
        self.assertEqual(env["decision_pass"]["status"], "complete")
        self.assertEqual(env["decision_pass"]["calls"], 2)
        self.assertEqual(len(pr.reviews), 1)
        # Engine-level idempotent rerun produces ZERO extra reviews or Clef calls!
        clef.requests.clear()
        outcome2 = engine.recover_and_publish(req)
        self.assertIsInstance(outcome2, RecoveryCompleted)
        self.assertEqual(clef.requests, [])
        self.assertEqual(outcome2.provider_usage, usage)
        self.assertEqual(len(pr.reviews), 1)

    def test_engine_preserves_unprocessed_reasons_and_deferred_call_accounting(
        self,
    ) -> None:
        settings = _decision_settings()
        clef = _RecordingClefAdapter(settings)
        rev = _DummyReviewProvider()
        service = ReviewService(
            rev,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=64),
            decision_provider=clef,
            decision_configuration=settings,
        )
        ctx, _ = _build_two_batch_split_context(service=service)
        b0, b1 = ctx.planned_batches
        coord_path = "deploy/cloudflare/src/v6-pr-coordinator.ts"
        b1_comments = (
            ReviewComment(
                path=coord_path,
                line=None,
                side="FILE",
                body="Split FILE blocker.",
                blocking=True,
            ),
        )
        b0_res = ReviewResult(
            "B0",
            (),
            "cloud-ollama",
            review_status="complete",
            decision_pass=_make_sample_dp(
                (),
                status="complete",
                calls=0,
                input_bytes=0,
                output_bytes=0,
                output_reserved=0,
                elapsed_ms=1,
            ),
        )
        b1_res = ReviewResult(
            "B1",
            b1_comments,
            "cloud-ollama",
            review_status="partial",
            decision_pass=_make_sample_dp(
                b1_comments,
                calls=1,
                input_bytes=12_000,
                output_bytes=64,
                output_reserved=512,
                elapsed_ms=500,
                unprocessed_indices=(0,),
                unprocessed_reason="analysis_incomplete",
            ),
        )
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        op_id = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish"
        proof = WriterOwnershipProof(
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id=op_id,
            run_id=9002,
            run_attempt=1,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            verified_by_broker=True,
        )
        b1_res = replace(
            b1_res,
            decision_origin_provenance=_make_origin_provenance(
                b1_comments,
                deadline_ms=1796509458_000,  # 2026-12-05T22:24:18Z (expired at 22:24:30Z)
                unprocessed_reasons={0: (False, "analysis_incomplete")},
            ),
        )
        owner = replace(
            _make_owner_record(
                slot_key=slot_key,
                operation_id=op_id,
                generation=1,
                lease_epoch=1,
                pr_head_sha=HEAD_A,
            ),
            acquired_at="2026-12-05T22:23:00+00:00",
        )
        pr.add_comment(format_v6_record_marker(owner), is_app=True)
        plan_rec = BatchPlanRecord(
            record_id=f"batch-plan:{op_id}:{HEAD_A[:12]}",
            operation_id=op_id,
            base_sha=BASE_SHA,
            merge_base_sha=MERGE_BASE_SHA,
            pr_head_sha=HEAD_A,
            inventory_sha256=ctx.inventory_sha256,
            policy_digest=ctx.policy_digest,
            configuration_digest=ctx.configuration_digest,
            batches=tuple(b.to_plan_dict() for b in ctx.planned_batches),
            non_text_changes=(),
            max_provider_calls=64,
        )
        plan_sha = canonical_sha256(record_to_dict(plan_rec))
        pr.add_comment(format_v6_record_marker(plan_rec), is_app=True)
        for bid, res in ((b0.batch_id, b0_res), (b1.batch_id, b1_res)):
            b_dict = next(
                b.to_plan_dict() for b in ctx.planned_batches if b.batch_id == bid
            )
            pr.add_comment(
                format_v6_record_marker(
                    BatchDispatchRecord(
                        record_id=f"batch-dispatch:{op_id}:{bid}:1",
                        operation_id=op_id,
                        batch_id=bid,
                        attempt=1,
                        plan_sha256=plan_sha,
                        prompt_sha256=canonical_sha256(b_dict),
                        generation=1,
                    )
                ),
                is_app=True,
            )
            out_rec_2 = BatchOutputRecord(
                record_id=f"batch-output:{op_id}:{bid}:1",
                operation_id=op_id,
                batch_id=bid,
                plan_sha256=plan_sha,
                hunk_ids_reviewed=b0.primary_hunk_ids
                if bid == b0.batch_id
                else b1.primary_hunk_ids,
                findings=tuple(serialize_v6_finding(c) for c in res.comments),
                summary=res.summary,
                provider=res.provider,
                model=res.model,
                review_status=res.review_status,
                attempt=1,
                provider_calls=2 if bid == b1.batch_id else 1,
                decision_pass=res.decision_pass,
            )
            c_item = pr.add_comment(format_v6_record_marker(out_rec_2), is_app=True)
            # Even late GitHub comment created_at cannot extend the persisted origin deadline!
            c_item["created_at"] = "2026-12-05T22:24:28Z"
            if bid == b1.batch_id:
                orig_rec = build_deferred_origin_record(
                    plan_sha256=plan_sha,
                    context=ctx,
                    settings=settings,
                    operation_id=op_id,
                    batch_id=bid,
                    batch_result=b1_res,
                    output_record=out_rec_2,
                )
                assert orig_rec is not None
                pr.add_comment(format_v6_record_marker(orig_rec), is_app=True)

        # 42s after origin started -> deadline_exceeded preserved in published UnresolvedResultRecord.
        client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            broker_app_transport=_ScriptedTransport(pr.handle_app),
        )
        engine = V6RecoveryEngine(
            client,
            now_fn=lambda: (
                1796509470.0
            ),  # 2026-12-05T22:24:30Z (past 22:24:18Z origin deadline)
            sleeper=lambda _s: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=64),
        )
        req = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id=op_id,
            generation=1,
            ownership_proof=proof,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            effect_kind="pr_review",
            effect_path=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
            owner_marker=owner,
            base_sha=BASE_SHA,
            policy_digest=ctx.policy_digest,
            configuration_digest=ctx.configuration_digest,
            fresh_analysis_context_loader=lambda: ctx,
        )
        outcome = engine.recover_and_publish(req)
        self.assertIsInstance(outcome, RecoveryCompleted)
        self.assertEqual(clef.requests, [])
        unresolved = [
            rec
            for c in pr.comments
            for rec in extract_v6_record_markers(c["body"])
            if isinstance(rec, UnresolvedResultRecord) and rec.operation_id == op_id
        ]
        self.assertEqual(len(unresolved), 1)
        env = unresolved[0].findings_payload[0]
        self.assertEqual(env["decision_pass"]["status"], "incomplete")
        self.assertEqual(
            env["decision_pass"].get("unprocessed_reasons"),
            {"deadline_exceeded": 1},
        )
        self.assertEqual(len(env["findings"]), 1)
        self.assertEqual(env["findings"][0]["body"], "Split FILE blocker.")
        self.assertIn("Split FILE blocker.", env["review_body"])

        # Call accounting with plan_sha256=None: counts unfinalized deferred calls, no double-count after finalization.
        pref = deferred_decision_prefix(op_id)
        d_intent = ReassessmentPartRecord(
            record_id=f"{pref}intent:{b1.batch_id}:000:{'a' * 12}",
            operation_id=op_id,
            pr_head_sha=HEAD_A,
            binding="b" * 64,
            part_payload={
                "kind": "intent",
                "originating_batch_id": b1.batch_id,
                "request_seq": 0,
                "request_digest": "a" * 64,
            },
        )
        d_outcome = ReassessmentPartRecord(
            record_id=f"{pref}outcome:{b1.batch_id}:000:{'a' * 12}",
            operation_id=op_id,
            pr_head_sha=HEAD_A,
            binding="b" * 64,
            part_payload={
                "kind": "outcome",
                "originating_batch_id": b1.batch_id,
                "request_seq": 0,
                "request_digest": "a" * 64,
                "actual_charge": {"calls": 1},
            },
        )
        unfinalized = _CollectedLedger(
            owners=(owner,),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=None,
            comment_ids_by_record_id={},
            owner_comment_ids_by_generation={},
            assessment_parts=(d_intent, d_outcome),
        )
        total_pre, unk_pre, _ = _summarize_operation_provider_calls(
            unfinalized, operation_id=op_id, plan_sha256=None
        )
        self.assertFalse(unk_pre)
        self.assertEqual(total_pre, 1)

        finalized_rec = replace(
            unresolved[0],
            required_evidence_digests=(f"{_POST_BATCH_CALLS}2",),
        )
        finalized = replace(unfinalized, unresolved_results=(finalized_rec,))
        total_post, unk_post, _ = _summarize_operation_provider_calls(
            finalized, operation_id=op_id, plan_sha256=None
        )
        self.assertFalse(unk_post)
        self.assertEqual(total_post, 2)

    def test_deferred_pass_fail_closed_on_missing_origin_extended_deadline_and_paid_failures(
        self,
    ) -> None:
        settings = _decision_settings()
        clef = _RecordingClefAdapter(settings)
        rev = _DummyReviewProvider()
        service = ReviewService(
            rev,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=64),
            decision_provider=clef,
            decision_configuration=settings,
        )
        ctx, plan_sha = _build_two_batch_split_context(service=service)
        b0, b1 = ctx.planned_batches
        coord_path = "deploy/cloudflare/src/v6-pr-coordinator.ts"
        b0_res = ReviewResult("B0", (), "cloud-ollama", review_status="complete")
        mixed_comments = (
            ReviewComment(
                path=coord_path,
                line=490,
                side="RIGHT",
                body="Paid failure inline.",
                blocking=True,
            ),
            ReviewComment(
                path=coord_path,
                line=None,
                side="FILE",
                body="Deferred split FILE.",
                blocking=True,
            ),
        )
        mixed_dp = {
            **_make_sample_dp(
                mixed_comments,
                calls=2,
                input_bytes=12_000,
                output_bytes=64,
                output_reserved=512,
                elapsed_ms=500,
                unprocessed_indices=(0, 1),
                unprocessed_reason="invalid_response",
            ),
            "unprocessed_reasons": {
                "invalid_response": 1,
                "analysis_incomplete": 1,
            },
        }

        # 1) Missing origin provenance/deadline -> refuse to dispatch (0 calls, 0 writes, receipt intact).
        res_no_origin = ReviewResult(
            "B1",
            mixed_comments,
            "cloud-ollama",
            review_status="partial",
            decision_pass=mixed_dp,
            decision_origin_provenance=None,
        )
        parts_none: list[ReassessmentPartRecord] = []
        out_none = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-no-origin",
            batch_results=(b0_res, res_no_origin),
            outputs_by_id=None,
            remaining_review_calls=40,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_005.0,
            existing_parts=parts_none,
            persist_part=lambda r: parts_none.append(r) or len(parts_none),
        )
        self.assertEqual(out_none.new_calls, 0)
        self.assertEqual(clef.requests, [])
        self.assertEqual(parts_none, [])
        self.assertEqual(
            out_none.batch_results[1].decision_pass["unprocessed_reasons"],
            {"invalid_response": 1, "analysis_incomplete": 1},
        )

        # 2) Origin deadline expired at T=1030s -> even if deferred pass starts at T=1031s (no estimation from now), 0 calls!
        res_expired = replace(
            res_no_origin,
            decision_origin_provenance=_make_origin_provenance(
                mixed_comments,
                deadline_ms=1_030_000,
                unprocessed_reasons={
                    0: (True, "invalid_response"),
                    1: (False, "analysis_incomplete"),
                },
            ),
        )
        parts_exp: list[ReassessmentPartRecord] = []
        out_exp = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-exp-origin",
            batch_results=(b0_res, res_expired),
            outputs_by_id=None,
            remaining_review_calls=40,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_031.0,
            existing_parts=parts_exp,
            persist_part=lambda r: parts_exp.append(r) or len(parts_exp),
        )
        self.assertEqual(out_exp.new_calls, 0)
        self.assertEqual(clef.requests, [])
        self.assertEqual(
            out_exp.batch_results[1].decision_pass["unprocessed_reasons"],
            {"invalid_response": 1, "deadline_exceeded": 1},
        )

        # 3) Mixed batch with remaining budget & active origin deadline -> defers ONLY c0001 (dispatched=False, analysis_incomplete),
        #    NEVER retries c0000 (dispatched=True, invalid_response), and preserves invalid_response reason!
        res_mixed = replace(
            res_no_origin,
            decision_origin_provenance=_make_origin_provenance(
                mixed_comments,
                deadline_ms=1_060_000,
                unprocessed_reasons={
                    0: (True, "invalid_response"),
                    1: (False, "analysis_incomplete"),
                },
            ),
        )
        parts_mix: list[ReassessmentPartRecord] = []
        out_mix = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-mixed",
            batch_results=(b0_res, res_mixed),
            outputs_by_id=None,
            remaining_review_calls=40,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_005.0,
            existing_parts=parts_mix,
            persist_part=lambda r: parts_mix.append(r) or len(parts_mix),
        )
        self.assertEqual(out_mix.new_calls, 1)
        self.assertEqual(len(clef.requests), 1)
        sent_cids = [
            c["candidate_id"] for c in json.loads(clef.requests[0].state)["candidates"]
        ]
        self.assertEqual(sent_cids, ["c0001"])
        dp_mix = out_mix.batch_results[1].decision_pass
        self.assertEqual(dp_mix["status"], "incomplete")
        self.assertEqual(dp_mix["candidates"][0]["status"], "unprocessed")
        self.assertEqual(dp_mix["candidates"][0]["action"], "human_review")
        self.assertEqual(dp_mix["candidates"][1]["status"], "assessed")
        self.assertEqual(dp_mix["unprocessed_reasons"], {"invalid_response": 1})

        # 4) Batch where all unprocessed candidates already reached the provider (dispatched=True) -> 0 calls, 0 writes.
        clef.requests.clear()
        only_paid_fail = ReviewResult(
            "B1",
            (mixed_comments[0],),
            "cloud-ollama",
            review_status="partial",
            decision_pass=_make_sample_dp(
                (mixed_comments[0],),
                calls=1,
                input_bytes=4_000,
                unprocessed_indices=(0,),
                unprocessed_reason="invalid_response",
            ),
            decision_origin_provenance=_make_origin_provenance(
                (mixed_comments[0],),
                deadline_ms=1_060_000,
                unprocessed_reasons={0: (True, "invalid_response")},
            ),
        )
        parts_paid: list[ReassessmentPartRecord] = []
        out_paid = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-paid-only",
            batch_results=(b0_res, only_paid_fail),
            outputs_by_id=None,
            remaining_review_calls=40,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_005.0,
            existing_parts=parts_paid,
            persist_part=lambda r: parts_paid.append(r) or len(parts_paid),
        )
        self.assertEqual(out_paid.new_calls, 0)
        self.assertEqual(clef.requests, [])
        self.assertEqual(parts_paid, [])
        self.assertEqual(
            out_paid.batch_results[1].decision_pass["unprocessed_reasons"],
            {"invalid_response": 1},
        )

    def test_malformed_split_fragment_and_deferred_window_hardening(self) -> None:
        """Unparseable fragments, invalid orig_dp, reservation subtraction, route_limit verify, and v_sha binding."""
        # 1) Unparseable split fragment surfaces explicit split_hunk_fragment_unparseable error.
        split_diff = (
            "diff --git a/src/split_mod.py b/src/split_mod.py\n"
            "--- a/src/split_mod.py\n+++ b/src/split_mod.py\n"
            "@@ -1,2 +1,10 @@\n"
            "-old1\n-old2\n" + "".join(f"+line_{i} = {i}\n" for i in range(10))
        )
        split_rec = analyze_materialized_file_diff(split_diff).file_records[0]
        parent_id = _compute_hunk_id("src/split_mod.py", split_rec.hunks[0])
        snap = EvidenceSnapshot("o/r", 1, MERGE_BASE_SHA, HEAD_A)
        parts = subdivide_hunk(
            split_rec,
            split_rec.hunks[0],
            snap,
            admit=lambda p: len(p.patch.encode()) <= 260,
        )
        self.assertGreaterEqual(len(parts), 2)
        malformed_units = [
            (f"{parent_id}#s0", parent_id, 0, len(parts), "not a unified diff"),
            *(
                (f"{parent_id}#s{idx}", parent_id, idx, len(parts), part.patch)
                for idx, part in enumerate(parts[1:], start=1)
            ),
        ]
        bad_idx = build_authenticated_file_evidence_index(
            base_sha=MERGE_BASE_SHA,
            head_sha=HEAD_A,
            file_records=[(split_rec, (parent_id,))],
            inventory=(
                {
                    "path": "src/split_mod.py",
                    "status": "modified",
                    "disposition": "text",
                    "hunk_ids": [parent_id],
                },
            ),
            fragment_units=malformed_units,
        )
        self.assertEqual(
            bad_idx["src/split_mod.py"].hunks_by_id[parent_id].malformed_fragment_ids,
            (f"{parent_id}#s0",),
        )
        bad_covs = tuple(
            AuthenticatedBatchCoverage(
                f"fb-{idx}",
                "p" * 64,
                MERGE_BASE_SHA,
                HEAD_A,
                (frag_id,),
                (frag_id,),
                patch,
                True,
            )
            for idx, (frag_id, _p, _i, _n, patch) in enumerate(malformed_units[1:])
        )
        bad_assembled = verify_and_assemble_candidate_evidence(
            candidates=[
                (
                    "c0000",
                    ReviewComment(
                        path="src/split_mod.py",
                        line=None,
                        side="FILE",
                        body="Split file finding.",
                        blocking=True,
                    ),
                )
            ],
            evidence_index=bad_idx,
            completed_batches=bad_covs,
            expected_plan_sha256="p" * 64,
            expected_base_sha=MERGE_BASE_SHA,
            expected_head_sha=HEAD_A,
        )
        self.assertEqual(
            bad_assembled["c0000"].provenance_reason,
            "split_hunk_fragment_unparseable",
        )

        # 2) Missing/non-int orig_dp accounting fails closed instead of silently opening full window.
        settings = _decision_settings()
        clef = _RecordingClefAdapter(settings)
        rev = _DummyReviewProvider()
        service = ReviewService(
            rev,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=64),
            decision_provider=clef,
            decision_configuration=settings,
        )
        ctx, plan_sha = _build_two_batch_split_context(service=service)
        coord_path = "deploy/cloudflare/src/v6-pr-coordinator.ts"
        b0_res = ReviewResult(
            "B0",
            (),
            "cloud-ollama",
            review_status="complete",
            decision_pass=_make_sample_dp((), status="complete"),
        )
        b1_comment = (
            ReviewComment(
                path=coord_path, line=None, side="FILE", body="FILE c0.", blocking=True
            ),
        )
        bad_dp = _make_sample_dp(
            b1_comment,
            calls=1,
            input_bytes=100,
            output_bytes=10,
            output_reserved=50,
            elapsed_ms=20,
            unprocessed_indices=(0,),
            unprocessed_reason="analysis_incomplete",
        )
        bad_dp["calls"] = "1"  # non-int must not coerce silently
        self.assertIsNone(
            _compute_initial_window(
                orig_dp=bad_dp,
                settings=settings,
                remaining_review_calls=40,
                verify_deadline_ms=1_900_000,
                origin_deadline_ms=1_060_000,
            )
        )
        bad_res = ReviewResult(
            "B1",
            b1_comment,
            "cloud-ollama",
            review_status="partial",
            decision_pass=_make_sample_dp(
                b1_comment,
                calls=1,
                input_bytes=100,
                output_bytes=10,
                output_reserved=50,
                elapsed_ms=20,
                unprocessed_indices=(0,),
                unprocessed_reason="analysis_incomplete",
            ),
            decision_origin_provenance=_make_origin_provenance(
                b1_comment,
                deadline_ms=1_060_000,
                unprocessed_reasons={0: (False, "analysis_incomplete")},
            ),
        )
        object.__setattr__(bad_res, "decision_pass", bad_dp)
        parts_invalid: list[ReassessmentPartRecord] = []
        out_invalid = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-invalid-orig-dp",
            batch_results=(b0_res, bad_res),
            outputs_by_id=None,
            remaining_review_calls=40,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_005.0,
            existing_parts=parts_invalid,
            persist_part=lambda r: parts_invalid.append(r) or len(parts_invalid),
        )
        self.assertEqual(
            out_invalid.hold_blocker, "v6_deferred_decision_checkpoint_unverified"
        )
        self.assertEqual(clef.requests, [])

        # 3) Output reservation subtraction: pre_output + (pre_reserved - pre_output) must not double-count.
        clef.requests.clear()
        clef.next_choice = "continue"
        clef.evidence_choice = "supported"
        valid_res = ReviewResult(
            "B1",
            b1_comment,
            "cloud-ollama",
            review_status="partial",
            decision_pass=_make_sample_dp(
                b1_comment,
                calls=1,
                input_bytes=500,
                output_bytes=8_000,
                output_reserved=12_000,
                elapsed_ms=100,
                unprocessed_indices=(0,),
                unprocessed_reason="analysis_incomplete",
            ),
            decision_origin_provenance=_make_origin_provenance(
                b1_comment,
                deadline_ms=1_060_000,
                unprocessed_reasons={0: (False, "analysis_incomplete")},
            ),
        )
        parts_res: list[ReassessmentPartRecord] = []
        # total_output_limit=16_000 allows 4_000 more unreserved bytes (8_000 + 4_000_reserved + 4_000_next = 16_000),
        # whereas double-counting would make 8_000 + 12_000 > 16_000 (0 remaining_response_bytes).
        out_res = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-no-double-reserve",
            batch_results=(b0_res, valid_res),
            outputs_by_id=None,
            remaining_review_calls=40,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_005.0,
            existing_parts=parts_res,
            persist_part=lambda r: parts_res.append(r) or len(parts_res),
            total_output_limit=16_000,
        )
        self.assertEqual(out_res.new_calls, 1)
        self.assertEqual(out_res.batch_results[1].decision_pass["status"], "complete")

        # 4) Verify-further replay and the real HTTP bindings for both lanes.
        decision_wires = []

        def decide(request, **_transport):
            assert_transport_admission(request)
            decision_wires.append(request.data)
            wire = json.loads(request.data)
            choices = {
                "kind": "behavioral_defect",
                "evidence": "insufficient_evidence",
                "next": "verify_further",
                "duplicate": "different_concern",
            }
            answers = {}
            for name, question in wire["questions"].items():
                chosen = choices[name.rsplit("_", 1)[1]]
                answers[name] = {
                    "type": "choice",
                    "choice": chosen,
                    "probabilities": {
                        choice: float(choice == chosen)
                        for choice in question["criteria"]
                    },
                    "confidence": 1.0,
                }
            return io.BytesIO(
                canonical(
                    {
                        "model": wire["model"],
                        "answers": answers,
                        "usage": {"input_tokens": 80, "output_tokens": 12},
                    }
                ).encode()
            )

        clef_vf = OllamaCloudDecisionProvider(
            settings, key="offline-clef-key", opener=decide
        )

        verification_requests = []

        def verify(request):
            verification_requests.append(request)
            payload = json.loads(request.prompt)
            return ProviderResponse(
                text=canonical(
                    {
                        c["candidate_id"]: {
                            "outcome": "supported",
                            "evidence_sha256": [e["sha256"] for e in c["evidence"][:8]],
                        }
                        for c in payload["candidates"]
                    }
                ),
                provider="ollama",
                model=request.model,
            )

        rev_vf = OllamaProvider(
            model="primary-verify",
            max_output_tokens=1024,
            allow_model_override=False,
            opener=ollama_recording_opener(verify),
        )
        svc_vf = ReviewService(
            rev_vf,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=64),
            decision_provider=clef_vf,
            decision_configuration=settings,
        )
        ctx_vf, plan_vf = _build_two_batch_split_context(service=svc_vf)
        parts_vf: list[ReassessmentPartRecord] = []
        out_vf = run_deferred_decision_pass(
            context=ctx_vf,
            plan_sha256=plan_vf,
            operation_id="op-verify-binding",
            batch_results=(b0_res, valid_res),
            outputs_by_id=None,
            remaining_review_calls=40,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_005.0,
            existing_parts=parts_vf,
            persist_part=lambda r: parts_vf.append(r) or len(parts_vf),
        )
        self.assertEqual(out_vf.new_calls, 2)
        self.assertEqual(len(verification_requests), 1)
        self.assertEqual(verification_requests[0].model, rev_vf.model)
        v_intents = [
            p
            for p in parts_vf
            if p.part_payload.get("kind") == "intent"
            and p.part_payload.get("request_kind") == "verification"
        ]
        self.assertEqual(len(v_intents), 1)
        self.assertEqual(v_intents[0].part_payload["model"], rev_vf.model)
        self.assertEqual(v_intents[0].part_payload["max_output_tokens"], 1024)

        # The live operation's primary spend is already charged before
        # deferred Decision considers either of its routes.
        primary_usage = BatchUsage(
            provider_calls=2, input_bytes=10_000, output_bytes=600, output_reserved=500
        )
        prior_decision_requests = len(decision_wires)
        new_parts: list[ReassessmentPartRecord] = []
        blocked = run_deferred_decision_pass(
            context=replace(ctx_vf, request_window_bytes=49_152),
            plan_sha256=plan_vf,
            operation_id="op-deferred-packed-input-exhausted",
            batch_results=(b0_res, valid_res),
            outputs_by_id=None,
            remaining_review_calls=40,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_005.0,
            existing_parts=new_parts,
            persist_part=lambda rec: new_parts.append(rec) or len(new_parts),
            total_input_limit=primary_usage.input_bytes,
            primary_usage=primary_usage,
        )
        self.assertEqual(blocked.total_calls, 0)
        self.assertEqual(len(decision_wires), prior_decision_requests)
        self.assertEqual(len(verification_requests), 1)
        self.assertFalse(any(rec.part_payload["kind"] == "intent" for rec in new_parts))

        # Replay decision outcome with verify_further when total_input_limit < evidence size
        # still verifies because verification packets use max(route_limit, prompt_cap).
        dec_parts_only = [
            p
            for p in parts_vf
            if p.part_payload.get("kind") in {"origin", "window"}
            or p.part_payload.get("request_kind") == "decision"
        ]
        # Replace verify provider with failing one to check candidate_updates == [] on failed verify.
        rev_fail = _DummyReviewProvider()
        rev_fail.allow_model_override = False
        rev_fail.complete = lambda _req: (_ for _ in ()).throw(
            ValueError("bad verification payload")
        )  # type: ignore[method-assign]
        svc_fail = ReviewService(
            rev_fail,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=64),
            decision_provider=clef_vf,
            decision_configuration=settings,
        )
        ctx_fail, plan_fail = _build_two_batch_split_context(service=svc_fail)
        # Re-run cleanly with failing verify provider to inspect failed v_outcome payload.
        parts_fail: list[ReassessmentPartRecord] = []
        out_vfail = run_deferred_decision_pass(
            context=ctx_fail,
            plan_sha256=plan_fail,
            operation_id="op-verify-fail-empty-updates",
            batch_results=(b0_res, valid_res),
            outputs_by_id=None,
            remaining_review_calls=40,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_005.0,
            existing_parts=parts_fail,
            persist_part=lambda r: parts_fail.append(r) or len(parts_fail),
        )
        v_outcomes_fail = [
            p
            for p in parts_fail
            if p.part_payload.get("kind") == "outcome"
            and p.part_payload.get("request_kind") == "verification"
        ]
        self.assertEqual(len(v_outcomes_fail), 1)
        self.assertEqual(v_outcomes_fail[0].part_payload["status"], "failed")
        self.assertEqual(v_outcomes_fail[0].part_payload["candidate_updates"], [])
        self.assertEqual(
            out_vfail.batch_results[1].decision_pass["candidates"][0]["action"],
            "human_review",
        )
        self.assertEqual(
            out_vfail.batch_results[1].decision_pass["candidates"][0]["verification"],
            "unavailable",
        )
        # Replay decision outcome with verify_further:
        # - If total_input_limit < evidence bytes, candidate must NOT be stranded as verify_further.
        too_tight_parts = list(dec_parts_only)
        verification_requests.clear()
        out_too_tight = run_deferred_decision_pass(
            context=ctx_vf,
            plan_sha256=plan_vf,
            operation_id="op-verify-binding",
            batch_results=(b0_res, valid_res),
            outputs_by_id=None,
            remaining_review_calls=39,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_006.0,
            existing_parts=too_tight_parts,
            persist_part=lambda r: too_tight_parts.append(r) or len(too_tight_parts),
            total_input_limit=10_000,
        )
        self.assertEqual(out_too_tight.new_calls, 0)
        self.assertEqual(
            out_too_tight.batch_results[1].decision_pass["candidates"][0]["action"],
            "human_review",
        )
        self.assertEqual(
            out_too_tight.batch_results[1].decision_pass["candidates"][0][
                "verification"
            ],
            "unavailable",
        )

        # - With enough total_input_limit for prompt, verify_further proceeds and completes cleanly.
        tight_replay_parts = list(dec_parts_only)
        verification_requests.clear()
        out_tight = run_deferred_decision_pass(
            context=ctx_vf,
            plan_sha256=plan_vf,
            operation_id="op-verify-binding",
            batch_results=(b0_res, valid_res),
            outputs_by_id=None,
            remaining_review_calls=39,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_006.0,
            existing_parts=tight_replay_parts,
            persist_part=lambda r: (
                tight_replay_parts.append(r) or len(tight_replay_parts)
            ),
            total_input_limit=60_000,
        )
        self.assertEqual(out_tight.new_calls, 1)
        self.assertEqual(len(verification_requests), 1)
        self.assertEqual(out_tight.batch_results[1].decision_pass["status"], "complete")

        # 5) total_input_limit=None never falsely starves Decision API due to primary prompt bytes.
        non_starved_parts = list(dec_parts_only)
        verification_requests.clear()
        out_non_starved = run_deferred_decision_pass(
            context=ctx_vf,
            plan_sha256=plan_vf,
            operation_id="op-verify-binding",
            batch_results=(b0_res, valid_res),
            outputs_by_id=None,
            remaining_review_calls=39,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_007.0,
            existing_parts=non_starved_parts,
            persist_part=lambda r: (
                non_starved_parts.append(r) or len(non_starved_parts)
            ),
            total_input_limit=None,
            primary_usage=BatchUsage(
                provider_calls=4,
                input_bytes=200_000,
                output_bytes=2_000,
                output_reserved=500,
            ),
        )
        self.assertEqual(out_non_starved.new_calls, 1)
        self.assertEqual(
            out_non_starved.batch_results[1].decision_pass["status"], "complete"
        )

        # 6) verification="unavailable" retries cleanly in a resumed deferred window
        # on the subsequent operation (with reset_window_allowance=True).
        retried_parts: list[ReassessmentPartRecord] = []
        verification_requests.clear()
        out_retried = run_deferred_decision_pass(
            context=ctx_vf,
            plan_sha256=plan_vf,
            operation_id="op-verify-retry-next",
            batch_results=out_vfail.batch_results,
            outputs_by_id=None,
            remaining_review_calls=39,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_008.0,
            existing_parts=retried_parts,
            persist_part=lambda r: retried_parts.append(r) or len(retried_parts),
            reset_window_allowance=True,
        )
        self.assertEqual(out_retried.new_calls, 1)
        self.assertEqual(
            out_retried.batch_results[1].decision_pass["status"], "complete"
        )

        # 7) Large PR resumable pause on Decision budget exhaustion + checkpoint replay.
        from review_sensei_github.v6_deferred_decision import (
            replay_prior_deferred_checkpoints,
        )

        one_call_svc = ReviewService(
            rev_vf,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=64),
            decision_provider=clef_vf,
            decision_configuration=replace(settings, max_calls=1),
        )
        ctx_pause, plan_pause = _build_two_batch_split_context(service=one_call_svc)
        outputs_map = {
            ctx_pause.planned_batches[0].batch_id: BatchOutputRecord(
                record_id="out:b0",
                operation_id="op-pause-prior",
                batch_id=ctx_pause.planned_batches[0].batch_id,
                plan_sha256=plan_pause,
                hunk_ids_reviewed=ctx_pause.planned_batches[0].primary_hunk_ids,
                findings=(),
                summary="b0",
                provider="ollama",
                review_status="complete",
                decision_pass=b0_res.decision_pass,
            ),
            ctx_pause.planned_batches[1].batch_id: BatchOutputRecord(
                record_id="out:b1",
                operation_id="op-pause-prior",
                batch_id=ctx_pause.planned_batches[1].batch_id,
                plan_sha256=plan_pause,
                hunk_ids_reviewed=ctx_pause.planned_batches[1].primary_hunk_ids,
                findings=(),
                summary="b1",
                provider="ollama",
                review_status="partial",
                decision_pass=valid_res.decision_pass,
            ),
        }
        pause_parts: list[ReassessmentPartRecord] = []
        for b, br in zip(ctx_pause.planned_batches, (b0_res, valid_res), strict=True):
            o_rec = build_deferred_origin_record(
                plan_sha256=plan_pause,
                context=ctx_pause,
                settings=replace(settings, max_calls=1),
                operation_id="op-pause-prior",
                batch_id=b.batch_id,
                batch_result=br,
                output_record=outputs_map[b.batch_id],
            )
            if o_rec is not None:
                pause_parts.append(o_rec)
        paused_out = run_deferred_decision_pass(
            context=ctx_pause,
            plan_sha256=plan_pause,
            operation_id="op-pause-prior",
            batch_results=(b0_res, valid_res),
            outputs_by_id=outputs_map,
            remaining_review_calls=0,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_009.0,
            existing_parts=pause_parts,
            persist_part=lambda r: pause_parts.append(r) or len(pause_parts),
        )
        self.assertEqual(
            paused_out.hold_blocker, "v6_deferred_decision_budget_exhausted"
        )
        self.assertEqual(paused_out.new_calls, 0)

        replayed = replay_prior_deferred_checkpoints(
            context=ctx_pause,
            plan_sha256=plan_pause,
            operation_id="op-pause-prior",
            batch_results=(b0_res, valid_res),
            outputs_by_id=outputs_map,
            existing_parts=pause_parts,
            now_fn=lambda: 1_009.5,
        )
        self.assertIsNone(replayed.hold_blocker)
        replayed_parts: list[ReassessmentPartRecord] = []
        resumed_out = run_deferred_decision_pass(
            context=ctx_vf,
            plan_sha256=plan_vf,
            operation_id="op-pause-resumed",
            batch_results=replayed.batch_results,
            outputs_by_id=outputs_map,
            remaining_review_calls=39,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_010.0,
            existing_parts=replayed_parts,
            persist_part=lambda r: replayed_parts.append(r) or len(replayed_parts),
            reset_window_allowance=True,
        )
        self.assertIsNone(resumed_out.hold_blocker)
        self.assertEqual(
            resumed_out.batch_results[1].decision_pass["status"], "complete"
        )

        # 8) Blocking #1: reset_window_allowance=True resets pre_calls even when orig_calls == max_calls.
        # Construct valid_res copy where orig_calls == 1 (== one_call_svc.decision_configuration.max_calls).
        orig_calls_eq_max_res = replace(
            valid_res,
            decision_pass={**valid_res.decision_pass, "calls": 1},
        )
        # Keep 40 review calls available in both runs. Without a fresh grant
        # the already spent Decision call must prevent another dispatch.
        no_reset_parts = [p for p in pause_parts if p.part_payload["kind"] == "origin"]
        no_reset = run_deferred_decision_pass(
            context=ctx_pause,
            plan_sha256=plan_pause,
            operation_id="op-pause-prior",
            batch_results=(b0_res, orig_calls_eq_max_res),
            outputs_by_id=outputs_map,
            remaining_review_calls=40,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_011.0,
            existing_parts=no_reset_parts,
            persist_part=lambda r: no_reset_parts.append(r) or len(no_reset_parts),
            reset_window_allowance=False,
        )
        self.assertEqual((no_reset.new_calls, no_reset.replayed_calls), (0, 0))
        self.assertEqual(no_reset.batch_results[1].decision_pass["calls"], 1)
        self.assertEqual(
            [p.part_payload["kind"] for p in no_reset_parts], ["origin", "window"]
        )
        reset_parts: list[ReassessmentPartRecord] = []
        reset_out = run_deferred_decision_pass(
            context=ctx_pause,
            plan_sha256=plan_pause,
            operation_id="op-reset-pre-calls",
            batch_results=(b0_res, orig_calls_eq_max_res),
            outputs_by_id=outputs_map,
            remaining_review_calls=40,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_011.0,
            existing_parts=reset_parts,
            persist_part=lambda r: reset_parts.append(r) or len(reset_parts),
            reset_window_allowance=True,
        )
        self.assertEqual((reset_out.new_calls, reset_out.replayed_calls), (1, 0))
        self.assertEqual(
            reset_out.hold_blocker, "v6_deferred_decision_budget_exhausted"
        )
        self.assertEqual(reset_out.batch_results[1].decision_pass["calls"], 2)

        # The receipt accumulates actual spend. A reset replenishes admission
        # only, never the history of paid calls, bytes, or elapsed time.
        def assert_charges(previous, result, parts):
            charges = [
                p.part_payload["actual_charge"]
                for p in parts
                if p.part_payload["kind"] == "outcome"
            ]
            for key in (
                "calls",
                "input_bytes",
                "output_bytes",
                "output_reserved",
                "elapsed_ms",
            ):
                self.assertEqual(
                    result.batch_results[1].decision_pass[key],
                    previous[1].decision_pass[key] + sum(c[key] for c in charges),
                    key,
                )

        original = (b0_res, orig_calls_eq_max_res)
        assert_charges(original, no_reset, no_reset_parts)
        assert_charges(original, reset_out, reset_parts)
        for markers, clock_used in ((no_reset_parts, 100), (reset_parts, 0)):
            window = next(
                p.part_payload["entitlement"]
                for p in markers
                if p.part_payload["kind"] == "window"
            )
            self.assertEqual(window["orig_elapsed_ms"], clock_used)
            self.assertEqual(window["review_remaining_calls_at_open"], 40)
        # Re-reading the same outcomes is neither fresh progress nor a new
        # reason to create another pause on the same operation.
        repeat = run_deferred_decision_pass(
            context=ctx_pause,
            plan_sha256=plan_pause,
            operation_id="op-reset-pre-calls",
            batch_results=original,
            outputs_by_id=outputs_map,
            remaining_review_calls=39,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_011.5,
            existing_parts=reset_parts,
            persist_part=lambda _: self.fail("unexpected replay write"),
            reset_window_allowance=True,
        )
        self.assertEqual((repeat.new_calls, repeat.replayed_calls), (0, 1))
        self.assertIsNone(repeat.hold_blocker)
        assert_charges(original, repeat, reset_parts)
        self.assertEqual(
            repeat.batch_results[1].decision_pass,
            reset_out.batch_results[1].decision_pass,
        )
        self.assertEqual(repeat.batch_results[1].decision_pass["status"], "incomplete")
        # Only verification is still due after a cold replay. Its own fresh
        # window must not dispatch the paid decision a second time.
        recovered = replay_prior_deferred_checkpoints(
            context=ctx_pause,
            plan_sha256=plan_pause,
            operation_id="op-reset-pre-calls",
            batch_results=original,
            outputs_by_id=outputs_map,
            existing_parts=reset_parts,
            now_fn=lambda: 1_011.5,
            allow_resumed_budget_or_deadline=True,
        )
        self.assertIsNone(recovered.hold_blocker)
        self.assertEqual(
            recovered.batch_results[1].decision_pass,
            reset_out.batch_results[1].decision_pass,
        )
        verify_parts: list[ReassessmentPartRecord] = []
        metered_usage = BatchUsage(provider_calls=2, decision_api_calls=0)
        verified = run_deferred_decision_pass(
            context=ctx_pause,
            plan_sha256=plan_pause,
            operation_id="op-next-verification",
            batch_results=recovered.batch_results,
            outputs_by_id=outputs_map,
            remaining_review_calls=39,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_011.8,
            existing_parts=verify_parts,
            persist_part=lambda r: verify_parts.append(r) or len(verify_parts),
            primary_usage=metered_usage,
            reset_window_allowance=True,
        )
        self.assertIsNone(verified.hold_blocker)
        self.assertEqual((verified.new_calls, verified.replayed_calls), (1, 0))
        self.assertEqual(verified.batch_results[1].decision_pass["status"], "complete")
        self.assertEqual(verified.batch_results[1].decision_pass["calls"], 3)
        assert_charges(recovered.batch_results, verified, verify_parts)
        # Restart the primary-metered operation with its paid verifier.
        # Earlier grants are in the receipt, not this grant's one-call cap.
        self.assertEqual(verified.primary_calls, 1)
        retry = run_deferred_decision_pass(
            context=ctx_pause,
            plan_sha256=plan_pause,
            operation_id="op-next-verification",
            batch_results=recovered.batch_results,
            outputs_by_id=outputs_map,
            remaining_review_calls=39,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_011.9,
            existing_parts=verify_parts,
            persist_part=lambda _: self.fail("unexpected metered replay write"),
            primary_usage=metered_usage,
            reset_window_allowance=True,
        )
        self.assertIsNone(retry.hold_blocker)
        self.assertEqual(
            (retry.new_calls, retry.replayed_calls, retry.primary_calls), (0, 1, 1)
        )
        self.assertEqual(retry.batch_results, verified.batch_results)
        # Marker order does not determine batch order or operation scope. The
        # second operation must only replay the verification, not the Decision.
        replayed_verification = replay_prior_deferred_checkpoints(
            context=ctx_pause,
            plan_sha256=plan_pause,
            operation_id="op-next-verification",
            batch_results=recovered.batch_results,
            outputs_by_id=outputs_map,
            existing_parts=list(reversed(reset_parts + verify_parts)),
            now_fn=lambda: 1_011.9,
            allow_resumed_budget_or_deadline=True,
        )
        self.assertIsNone(replayed_verification.hold_blocker)
        self.assertEqual(
            (replayed_verification.new_calls, replayed_verification.replayed_calls),
            (0, 1),
        )
        self.assertEqual(replayed_verification.batch_results, verified.batch_results)

        # A verifier that ran but missed its deadline is not a presend stop.
        # Keep the human-review result, without asking for a fresh grant.
        clock = [1_011.8]

        def late_verify(request):
            clock[0] += 60
            return verify(request)

        late_service = ReviewService(
            OllamaProvider(
                model="primary-verify",
                max_output_tokens=1024,
                allow_model_override=False,
                opener=ollama_recording_opener(late_verify),
            ),
            stages=one_call_svc.stages,
            budget=one_call_svc.budget,
            decision_provider=clef_vf,
            decision_configuration=one_call_svc.decision_configuration,
        )
        late_parts: list[ReassessmentPartRecord] = []
        late = run_deferred_decision_pass(
            context=replace(ctx_pause, service=late_service),
            plan_sha256=plan_pause,
            operation_id="op-paid-deadline",
            batch_results=recovered.batch_results,
            outputs_by_id=outputs_map,
            remaining_review_calls=39,
            verify_deadline_ms=1_020_000,
            now_fn=lambda: clock[0],
            existing_parts=late_parts,
            persist_part=lambda r: late_parts.append(r) or len(late_parts),
            reset_window_allowance=True,
        )
        self.assertEqual(late.new_calls, 1)
        self.assertEqual(late_parts[-1].part_payload["reason"], "deadline_exceeded")
        self.assertIsNone(late.hold_blocker)
        self.assertEqual(late.batch_results[1].review_status, "partial")
        self.assertEqual(
            late.batch_results[1].decision_pass["candidates"][0]["verification"],
            "unavailable",
        )

        # 9) Blocking #7: reset_window_allowance=True with remaining_review_calls=0 never infinite-loops.
        zero_budget_parts: list[ReassessmentPartRecord] = []
        zero_budget_out = run_deferred_decision_pass(
            context=ctx_pause,
            plan_sha256=plan_pause,
            operation_id="op-reset-zero-budget",
            batch_results=(b0_res, valid_res),
            outputs_by_id=outputs_map,
            remaining_review_calls=0,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_012.0,
            existing_parts=zero_budget_parts,
            persist_part=lambda r: (
                zero_budget_parts.append(r) or len(zero_budget_parts)
            ),
            reset_window_allowance=True,
        )
        self.assertIsNone(zero_budget_out.hold_blocker)
        self.assertEqual(zero_budget_out.new_calls, 0)

        # 10) Blocking #4: v2 enforce mode replay preserves budget_exhausted reason and resumes cleanly.
        from review_sensei.decision_provider import digest
        from review_sensei.human_assessment import finding_instance_fingerprint
        from review_sensei.review_decision_receipt import canonical_decision_receipt

        v2_settings = DecisionConfiguration(
            enabled=True,
            provider="cloud-ollama",
            model="clef",
            allow_remote=True,
            api_key_env="OLLAMA_API_KEY",
            verdict_mode="enforce",
            max_calls=1,
        )
        v2_clef = OllamaCloudDecisionProvider(
            v2_settings, key="offline-clef-key", opener=decide
        )
        v2_svc = ReviewService(
            rev_vf,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=64),
            decision_provider=v2_clef,
            decision_configuration=v2_settings,
        )
        ctx_v2, plan_v2 = _build_two_batch_split_context(service=v2_svc)
        b1_comment = valid_res.comments[0]
        v2_claim = finding_instance_fingerprint(b1_comment)
        v2_dp = canonical_decision_receipt(
            {
                "schema_version": "2.0",
                "policy_digest": v2_settings.digest(),
                "input_sha256": digest(
                    {
                        "summary": valid_res.summary,
                        "comments": [b1_comment.to_dict()],
                    }
                ),
                "inventory_sha256": digest([b1_comment.to_dict()]),
                "status": "incomplete",
                "head_sha": ctx_v2.head_sha,
                "primary_complete": True,
                "provider": "cloud-ollama",
                "model": "clef",
                "models": [],
                "candidates": [
                    {
                        "candidate_id": "c0000",
                        "fingerprint": v2_claim,
                        "claim_digest": v2_claim,
                        "status": "unprocessed",
                        "action": "human_review",
                        "reason": "budget_exhausted",
                        "settlement": "needs_human",
                        "settled_at_round": 0,
                        "attempt_ids": [],
                        "proof": None,
                        "dispatch_state": "never_sent",
                        "dispatch_reason": "budget_exhausted",
                        "open_thread_id": None,
                        "optional_by_policy": False,
                        "assessments": {},
                        "excerpts": [],
                        "suspected_duplicate": False,
                        "verification": "not_requested",
                    }
                ],
                "calls": 0,
                "input_bytes": 0,
                "output_bytes": 0,
                "output_reserved": 0,
                "elapsed_ms": 0,
                "verification_called": False,
                "evidence_fetch_calls": 0,
                "evidence_fetch_bytes": 0,
                "unprocessed_reasons": {"budget_exhausted": 1},
            }
        )
        v2_prov = {
            "schema_version": "2.0",
            "absolute_deadline_ms": 1_800_000,
            "deferred_absolute_deadline_ms": 1_900_000,
            "candidates": {
                "c0000": {
                    "dispatch_state": "never_sent",
                    "reason": "budget_exhausted",
                }
            },
        }
        v2_res = replace(
            valid_res,
            decision_pass=v2_dp,
            decision_origin_provenance=v2_prov,
        )
        v2_out_map = {
            ctx_v2.planned_batches[0].batch_id: BatchOutputRecord(
                record_id="out:v2-b0",
                operation_id="op-v2-prior",
                batch_id=ctx_v2.planned_batches[0].batch_id,
                plan_sha256=plan_v2,
                hunk_ids_reviewed=ctx_v2.planned_batches[0].primary_hunk_ids,
                findings=(),
                summary="b0",
                provider="ollama",
                review_status="complete",
                decision_pass=b0_res.decision_pass,
            ),
            ctx_v2.planned_batches[1].batch_id: BatchOutputRecord(
                record_id="out:v2-b1",
                operation_id="op-v2-prior",
                batch_id=ctx_v2.planned_batches[1].batch_id,
                plan_sha256=plan_v2,
                hunk_ids_reviewed=ctx_v2.planned_batches[1].primary_hunk_ids,
                findings=(),
                summary="b1",
                provider="ollama",
                review_status="partial",
                decision_pass=v2_dp,
            ),
        }
        v2_parts = []
        v2_origin = build_deferred_origin_record(
            plan_sha256=plan_v2,
            context=ctx_v2,
            settings=v2_settings,
            operation_id="op-v2-prior",
            batch_id=ctx_v2.planned_batches[1].batch_id,
            batch_result=v2_res,
            output_record=v2_out_map[ctx_v2.planned_batches[1].batch_id],
        )
        assert v2_origin is not None
        v2_parts.append(v2_origin)
        v2_replayed = replay_prior_deferred_checkpoints(
            context=ctx_v2,
            plan_sha256=plan_v2,
            operation_id="op-v2-prior",
            batch_results=(b0_res, v2_res),
            outputs_by_id=v2_out_map,
            existing_parts=v2_parts,
            now_fn=lambda: 1_013.0,
            allow_resumed_budget_or_deadline=True,
        )
        self.assertIsNone(v2_replayed.hold_blocker)
        self.assertEqual(
            v2_replayed.batch_results[1].decision_origin_provenance["candidates"][
                "c0000"
            ]["reason"],
            "budget_exhausted",
        )
        # A missing candidate is an incomplete origin, not an invitation
        # to assume that the candidate was never dispatched.
        incomplete_origin = replace(
            v2_origin, part_payload={**v2_origin.part_payload, "candidates": {}}
        )
        refused = replay_prior_deferred_checkpoints(
            context=ctx_v2,
            plan_sha256=plan_v2,
            operation_id="op-v2-prior",
            batch_results=(b0_res, v2_res),
            outputs_by_id=v2_out_map,
            existing_parts=[incomplete_origin],
            now_fn=lambda: 1_013.0,
            allow_resumed_budget_or_deadline=True,
        )
        self.assertEqual(
            refused.hold_blocker, "v6_deferred_decision_checkpoint_unverified"
        )
        self.assertEqual(refused.hold_missing_evidence, (v2_origin.record_id,))
        self.assertEqual((refused.new_calls, refused.replayed_calls), (0, 0))
        v2_resumed_parts: list[ReassessmentPartRecord] = []
        v2_resumed = run_deferred_decision_pass(
            context=ctx_v2,
            plan_sha256=plan_v2,
            operation_id="op-v2-resumed",
            batch_results=v2_replayed.batch_results,
            outputs_by_id=v2_out_map,
            remaining_review_calls=20,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_013.5,
            existing_parts=v2_resumed_parts,
            persist_part=lambda r: v2_resumed_parts.append(r) or len(v2_resumed_parts),
            reset_window_allowance=True,
        )
        self.assertIsNone(v2_resumed.hold_blocker)
        self.assertGreaterEqual(v2_resumed.new_calls, 1)
        self.assertEqual(
            v2_resumed.batch_results[1].decision_pass["candidates"][0]["status"],
            "assessed",
        )

        # A later review-remaining operation replays these markers against the
        # retained output, not the in-memory result of the resumed pass.
        restored_parts: list[ReassessmentPartRecord] = []
        for part in v2_resumed_parts:
            (restored,) = extract_v6_record_markers(format_v6_record_marker(part))
            assert isinstance(restored, ReassessmentPartRecord)
            restored_parts.append(restored)
        cold_replay = replay_prior_deferred_checkpoints(
            context=ctx_v2,
            plan_sha256=plan_v2,
            operation_id="op-v2-resumed",
            batch_results=v2_replayed.batch_results,
            outputs_by_id=v2_out_map,
            existing_parts=restored_parts,
            now_fn=lambda: 1_014.0,
            allow_resumed_budget_or_deadline=True,
        )
        self.assertIsNone(cold_replay.hold_blocker, cold_replay.hold_missing_evidence)
        self.assertEqual(cold_replay.new_calls, 0)
        self.assertEqual(cold_replay.replayed_calls, v2_resumed.new_calls)
        self.assertEqual(
            cold_replay.batch_results[1].decision_pass,
            v2_resumed.batch_results[1].decision_pass,
        )
        self.assertEqual(
            cold_replay.batch_results[1].decision_origin_provenance["candidates"][
                "c0000"
            ],
            {"dispatch_state": "completed", "reason": None},
        )

        # An admitted request with an invalid response must never become
        # eligible for an automatic retry just because it was replayed.
        def invalid_response(request, **_transport):
            assert_transport_admission(request)
            return io.BytesIO(b"{}")

        failed_provider = OllamaCloudDecisionProvider(
            v2_settings, key="offline-clef-key", opener=invalid_response
        )
        failure_ctx = replace(
            ctx_v2,
            service=ReviewService(
                rev_vf,
                decision_provider=failed_provider,
                decision_configuration=v2_settings,
            ),
        )
        failure_parts: list[ReassessmentPartRecord] = []
        failure_args = dict(
            context=failure_ctx,
            plan_sha256=plan_v2,
            operation_id="op-v2-invalid",
            batch_results=v2_replayed.batch_results,
            outputs_by_id=v2_out_map,
            existing_parts=failure_parts,
            now_fn=lambda: 1_015.0,
        )
        failed = run_deferred_decision_pass(
            **failure_args,
            remaining_review_calls=20,
            verify_deadline_ms=1_900_000,
            persist_part=lambda r: failure_parts.append(r) or len(failure_parts),
            reset_window_allowance=True,
        )
        self.assertEqual(failed.new_calls, 1)
        failed_replay = replay_prior_deferred_checkpoints(
            **failure_args, allow_resumed_budget_or_deadline=True
        )
        self.assertIsNone(failed_replay.hold_blocker)
        self.assertEqual(
            (failed_replay.new_calls, failed_replay.replayed_calls), (0, 1)
        )
        self.assertEqual(
            failed_replay.batch_results[1].decision_origin_provenance["candidates"][
                "c0000"
            ],
            {"dispatch_state": "possibly_accepted", "reason": "invalid_response"},
        )

    def test_retry_transient_verification_failure_and_legacy_missing_origin_on_fresh_grant(
        self,
    ) -> None:
        from review_sensei_github.v6_deferred_decision import (
            has_defer_eligible_candidates,
            replay_prior_deferred_checkpoints,
        )

        from review_sensei.review_decision_receipt import with_legacy_completeness

        def verify(request):
            payload = json.loads(request.prompt)
            return ProviderResponse(
                text=canonical(
                    {
                        c["candidate_id"]: {
                            "outcome": "supported",
                            "evidence_sha256": [
                                e if isinstance(e, str) else e["sha256"]
                                for e in c["evidence"][:1]
                            ],
                        }
                        for c in payload["candidates"]
                    }
                ),
                provider="ollama",
                model=request.model,
            )

        settings = _decision_settings()
        clef = _RecordingClefAdapter(settings)
        rev = OllamaProvider(
            model="primary-verify",
            max_output_tokens=1024,
            allow_model_override=False,
            opener=ollama_recording_opener(verify),
        )
        service = ReviewService(
            rev,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=64, max_prompt_bytes=4000),
            decision_provider=clef,
            decision_configuration=settings,
        )
        ctx, plan_sha = _build_two_batch_split_context(service=service)
        b0, b1 = ctx.planned_batches
        b0_res = ReviewResult("B0", (), "cloud-ollama", review_status="complete")
        c0 = ReviewComment(
            path=b1.paths[0],
            line=42,
            side="RIGHT",
            body="Check verification retry.",
            blocking=True,
        )
        dp_unavail = with_legacy_completeness(
            {
                **_make_sample_dp(
                    (c0,),
                    calls=1,
                    input_bytes=4_000,
                    unprocessed_indices=(),
                ),
                "status": "incomplete",
                "candidates": [
                    {
                        "candidate_id": "c0000",
                        "fingerprint": _make_sample_dp((c0,))["candidates"][0][
                            "fingerprint"
                        ],
                        "status": "assessed",
                        "action": "human_review",
                        "verification": "unavailable",
                        "suspected_duplicate": False,
                        "assessments": {
                            "duplicate": "different_concern",
                            "evidence": "supported",
                            "kind": "behavioral_defect",
                            "next": "verify_further",
                        },
                    }
                ],
            },
            head_sha=HEAD_A,
            primary_complete=True,
        )
        prov_transport = {
            "schema_version": "1.0",
            "absolute_deadline_ms": 1_800_000,
            "candidates": {"c0000": {"dispatched": True, "reason": "transport_error"}},
        }
        res_transport = ReviewResult(
            "B1",
            (c0,),
            "cloud-ollama",
            review_status="partial",
            decision_pass=dp_unavail,
            decision_origin_provenance=prov_transport,
        )
        self.assertTrue(has_defer_eligible_candidates(dp_unavail, prov_transport))

        # Automatic / non-reset pass must NOT retry transport_error verification.
        no_reset_parts: list[ReassessmentPartRecord] = []
        out_no_reset = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-no-reset",
            batch_results=(b0_res, res_transport),
            outputs_by_id=None,
            remaining_review_calls=20,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_005.0,
            existing_parts=no_reset_parts,
            persist_part=lambda r: no_reset_parts.append(r) or len(no_reset_parts),
            reset_window_allowance=False,
        )
        self.assertEqual(out_no_reset.new_calls, 0)
        self.assertEqual(no_reset_parts, [])

        # Fresh remaining grant retries transport_error verification and settles it.
        reset_parts: list[ReassessmentPartRecord] = []
        out_reset = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-reset-transport",
            batch_results=(b0_res, res_transport),
            outputs_by_id=None,
            remaining_review_calls=20,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_005.0,
            existing_parts=reset_parts,
            persist_part=lambda r: reset_parts.append(r) or len(reset_parts),
            reset_window_allowance=True,
        )
        self.assertEqual(out_reset.new_calls, 1)
        self.assertEqual(
            out_reset.batch_results[1].decision_pass["candidates"][0]["verification"],
            "supported",
        )
        self.assertEqual(out_reset.batch_results[1].decision_pass["status"], "complete")

        # Legacy BatchOutputRecord without origin record ALSO retries on fresh grant,
        # while staying blocked without reset_window_allowance.
        res_legacy_missing_origin = replace(
            res_transport, decision_origin_provenance=None
        )
        out_map = {
            b0.batch_id: BatchOutputRecord(
                record_id="out:b0",
                operation_id="op-old",
                batch_id=b0.batch_id,
                plan_sha256=plan_sha,
                hunk_ids_reviewed=b0.primary_hunk_ids,
                findings=(),
                summary="B0",
                provider="cloud-ollama",
                model="dummy",
                review_status="complete",
                decision_pass=b0_res.decision_pass,
            ),
            b1.batch_id: BatchOutputRecord(
                record_id="out:b1",
                operation_id="op-old",
                batch_id=b1.batch_id,
                plan_sha256=plan_sha,
                hunk_ids_reviewed=b1.primary_hunk_ids,
                findings=(serialize_v6_finding(c0),),
                summary="B1",
                provider="cloud-ollama",
                model="dummy",
                review_status="partial",
                decision_pass=dp_unavail,
            ),
        }
        legacy_no_reset = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-leg-no-reset",
            batch_results=(b0_res, res_legacy_missing_origin),
            outputs_by_id=out_map,
            verified_output_plans={"op-old": plan_sha},
            remaining_review_calls=20,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_006.0,
            existing_parts=[],
            persist_part=lambda r: 1,
            reset_window_allowance=False,
        )
        self.assertEqual(legacy_no_reset.new_calls, 0)

        legacy_reset_parts: list[ReassessmentPartRecord] = []
        legacy_reset = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-leg-reset",
            batch_results=(b0_res, res_legacy_missing_origin),
            outputs_by_id=out_map,
            verified_output_plans={"op-old": plan_sha},
            remaining_review_calls=20,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_006.0,
            existing_parts=legacy_reset_parts,
            persist_part=lambda r: (
                legacy_reset_parts.append(r) or len(legacy_reset_parts)
            ),
            reset_window_allowance=True,
        )
        self.assertEqual(legacy_reset.new_calls, 1)
        self.assertIn(
            "origin", [p.part_payload.get("kind") for p in legacy_reset_parts]
        )
        replayed_legacy = replay_prior_deferred_checkpoints(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-leg-reset",
            batch_results=(b0_res, res_legacy_missing_origin),
            outputs_by_id=out_map,
            existing_parts=legacy_reset_parts,
            now_fn=lambda: 1_006.0,
            allow_resumed_budget_or_deadline=True,
            verified_output_plans={"op-old": plan_sha, "op-leg-reset": plan_sha},
        )
        self.assertIsNone(replayed_legacy.hold_blocker)
        self.assertEqual(
            replayed_legacy.batch_results[1].decision_pass["candidates"][0][
                "verification"
            ],
            "supported",
        )
        self.assertEqual(
            legacy_reset.batch_results[1].decision_pass["candidates"][0][
                "verification"
            ],
            "supported",
        )
        self.assertEqual(
            legacy_reset.batch_results[1].decision_pass["status"], "complete"
        )

        # invalid_response verification failure must NEVER be retried even with reset=True.
        prov_invalid = {
            "schema_version": "1.0",
            "absolute_deadline_ms": 1_800_000,
            "candidates": {"c0000": {"dispatched": True, "reason": "invalid_response"}},
        }
        self.assertFalse(has_defer_eligible_candidates(dp_unavail, prov_invalid))
        out_invalid = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-invalid-verify",
            batch_results=(
                b0_res,
                replace(res_transport, decision_origin_provenance=prov_invalid),
            ),
            outputs_by_id=None,
            remaining_review_calls=20,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_007.0,
            existing_parts=[],
            persist_part=lambda r: 1,
            reset_window_allowance=True,
        )
        self.assertEqual(out_invalid.new_calls, 0)

    def test_replay_only_preserves_unattempted_eligible_origin_reasons_before_reset(
        self,
    ) -> None:
        from review_sensei.decision_diagnostics import DecisionReason
        from review_sensei.review_decision_receipt import (
            canonical_decision_receipt,
            with_legacy_completeness,
        )

        settings = _decision_settings()
        clef = _RecordingClefAdapter(settings)
        rev = OllamaProvider(
            model="primary-verify",
            max_output_tokens=1024,
            allow_model_override=False,
            opener=ollama_recording_opener(lambda req: ProviderResponse(text="{}")),
        )
        service = ReviewService(
            rev,
            stages=(Stage("review", "Review {diff}", ("summary", "comments")),),
            budget=ResourceBudget.create(max_provider_calls=64, max_prompt_bytes=4000),
            decision_provider=clef,
            decision_configuration=settings,
        )
        ctx, plan_sha = _build_two_batch_split_context(service=service)
        b0, b1 = ctx.planned_batches
        b0_res = ReviewResult("B0", (), "cloud-ollama", review_status="complete")
        comments = tuple(
            ReviewComment(
                path=b1.paths[0],
                line=42,
                side="RIGHT",
                body=f"Check item {i}.",
                blocking=True,
            )
            for i in range(4)
        )
        dp_mixed = with_legacy_completeness(
            {
                **_make_sample_dp(
                    comments,
                    calls=2,
                    input_bytes=8_000,
                    unprocessed_indices=(0, 1, 2, 3),
                ),
                "schema_version": "1.1",
                "status": "incomplete",
                "unprocessed_reasons": {
                    DecisionReason.TRANSPORT_TIMEOUT.value: 2,
                    DecisionReason.DEADLINE.value: 2,
                },
            },
            head_sha=HEAD_A,
            primary_complete=True,
        )
        origin_prov = {
            "schema_version": "1.0",
            "absolute_deadline_ms": 1_800_000,
            "candidates": {
                "c0000": {"dispatched": True, "reason": "transport_timeout"},
                "c0001": {"dispatched": True, "reason": "transport_timeout"},
                "c0002": {"dispatched": False, "reason": "deadline_exceeded"},
                "c0003": {"dispatched": False, "reason": "deadline_exceeded"},
            },
        }
        b1_res = ReviewResult(
            "B1",
            comments,
            "cloud-ollama",
            review_status="partial",
            decision_pass=dp_mixed,
            decision_origin_provenance=origin_prov,
        )
        out_map = {
            b0.batch_id: BatchOutputRecord(
                record_id="out:b0",
                operation_id="op-790",
                batch_id=b0.batch_id,
                plan_sha256=plan_sha,
                hunk_ids_reviewed=b0.primary_hunk_ids,
                findings=(),
                summary="B0",
                provider="cloud-ollama",
                model="dummy",
                review_status="complete",
                decision_pass=b0_res.decision_pass,
            ),
            b1.batch_id: BatchOutputRecord(
                record_id="out:b1",
                operation_id="op-790",
                batch_id=b1.batch_id,
                plan_sha256=plan_sha,
                hunk_ids_reviewed=b1.primary_hunk_ids,
                findings=tuple(serialize_v6_finding(c) for c in comments),
                summary="B1",
                provider="cloud-ollama",
                model="dummy",
                review_status="partial",
                decision_pass=dp_mixed,
            ),
        }
        origin_rec = build_deferred_origin_record(
            plan_sha256=plan_sha,
            context=ctx,
            settings=settings,
            operation_id="op-790",
            batch_id=b1.batch_id,
            batch_result=b1_res,
            output_record=out_map[b1.batch_id],
        )
        assert origin_rec is not None
        prior_parts: list[ReassessmentPartRecord] = [origin_rec]
        # Open the window without any intents/outcomes (exact #790 failure shape).
        from review_sensei_github.v6_deferred_decision import (
            _originating_output_proof,
            _window_binding,
            deferred_decision_prefix,
            replay_prior_deferred_checkpoints,
        )

        orig_out_id, orig_out_sha = _originating_output_proof(
            b1.batch_id, b1_res, out_map
        )
        win_rec = ReassessmentPartRecord(
            record_id=f"{deferred_decision_prefix('op-790')}window:{b1.batch_id}",
            operation_id="op-790",
            pr_head_sha=HEAD_A,
            binding=_window_binding(
                plan_sha256=plan_sha,
                context=ctx,
                settings=settings,
                batch_id=b1.batch_id,
                orig_output_record_id=orig_out_id,
                orig_output_sha256=orig_out_sha,
            ),
            part_payload={
                "kind": "window",
                "originating_batch_id": b1.batch_id,
                "originating_output_record_id": orig_out_id,
                "originating_output_sha256": orig_out_sha,
                "entitlement": {
                    "orig_calls": 2,
                    "orig_elapsed_ms": 60_000,
                    "orig_input_bytes": 8_000,
                    "orig_output_bytes": 1_000,
                    "orig_output_reserved": 8_000,
                    "remaining_calls": 6,
                    "remaining_input_bytes": 57_536,
                    "remaining_output_bytes": 24_768,
                    "review_remaining_calls_at_open": 62,
                },
                "absolute_deadline_ms": 1_800_000,
            },
        )
        prior_parts.append(win_rec)

        replayed = replay_prior_deferred_checkpoints(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-790",
            batch_results=(b0_res, b1_res),
            outputs_by_id=out_map,
            existing_parts=prior_parts,
            now_fn=lambda: 1_005.0,
            allow_resumed_budget_or_deadline=True,
            verified_output_plans={"op-790": plan_sha},
        )
        self.assertIsNone(replayed.hold_blocker)
        replayed_dp = canonical_decision_receipt(
            replayed.batch_results[1].decision_pass
        )
        self.assertEqual(
            replayed_dp["unprocessed_reasons"],
            {"transport_timeout": 2, "deadline_exceeded": 2},
        )
        self.assertEqual(replayed_dp["calls"], 2)

        # Continuing with a fresh grant assesses only the eligible deadline_exceeded rows.
        resumed_parts: list[ReassessmentPartRecord] = []
        resumed = run_deferred_decision_pass(
            context=ctx,
            plan_sha256=plan_sha,
            operation_id="op-790-resume",
            batch_results=replayed.batch_results,
            outputs_by_id=out_map,
            verified_output_plans={"op-790": plan_sha},
            remaining_review_calls=20,
            verify_deadline_ms=1_900_000,
            now_fn=lambda: 1_006.0,
            existing_parts=resumed_parts,
            persist_part=lambda r: resumed_parts.append(r) or len(resumed_parts),
            reset_window_allowance=True,
        )
        self.assertIsNone(resumed.hold_blocker)
        self.assertEqual(resumed.new_calls, 2)
        resumed_dp = resumed.batch_results[1].decision_pass
        self.assertEqual(
            [c["status"] for c in resumed_dp["candidates"]],
            ["unprocessed", "unprocessed", "assessed", "assessed"],
        )
        self.assertEqual(resumed_dp["unprocessed_reasons"], {"transport_timeout": 2})


if __name__ == "__main__":
    unittest.main()
