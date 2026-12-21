"""Hosted publication recovery when the entire aggregate write was lost."""

from dataclasses import replace
from unittest.mock import patch

import pytest
from review_sensei_github.v6_recovery_engine import V6RecoveryEngine
from review_sensei_github.v6_recovery_engine.models import _AmbiguousWriteOutcomeError
from review_sensei_github.v6_recovery_engine.result_persistence_rebuild import (
    result_persistence_witness,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchDispatchRecord,
    BatchOutputRecord,
    CompletionReceiptRecord,
    DurableHoldRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
)

from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.outcomes import RunOutcome
from review_sensei.service import ReviewRun, ReviewService
from tests.github import test_v6_result_persistence_workflow as workflow


@pytest.fixture
def hosted():
    harness = workflow.ResultPersistenceWorkflowTests()
    try:
        harness.setUp()
        yield harness
    finally:
        harness.doCleanups()


def _lose_entire_aggregate(harness):
    review = ReviewRun(
        RunOutcome(status="reviewed", provider_calls=1),
        ReviewResult(
            "The limit must stay positive.",
            (
                ReviewComment(
                    "limits.py",
                    1,
                    "Retain a positive limit.",
                    blocking=True,
                    effective_blocking=True,
                    severity="high",
                ),
            ),
            "fixture",
            review_status="complete",
        ),
    )
    attempts = []

    def lose_before_storage(_engine, *, request, findings_tuple, raw_digests, **_):
        attempts.append((request, findings_tuple, raw_digests))
        raise _AmbiguousWriteOutcomeError(
            "the original aggregate never reached storage"
        )

    with (
        patch.object(ReviewService, "run", return_value=review) as inference,
        patch.object(
            V6RecoveryEngine, "_persist_initial_result", new=lose_before_storage
        ),
    ):
        rc, result = harness._invoke_cli("pull_request", require_published_verdict=True)
    assert (rc, result.get("status"), result.get("diagnostic")) == (
        1,
        "hold",
        "ambiguous_write_outcome",
    ), result
    assert inference.call_count == 1
    assert len(harness.records(BatchDispatchRecord)) == 1
    (saved_batch,) = harness.records(BatchOutputRecord)
    assert saved_batch.provider_calls == 1
    assert saved_batch.review_status == "complete"
    assert saved_batch.findings[0]["effective_blocking"] is True
    assert not harness.records(UnresolvedResultRecord)
    assert not harness.records(ResultManifestRecord)
    assert not harness.records(ResultPartRecord)
    assert not [
        i
        for i in harness.records(WriteIntentRecord)
        if i.effect_kind == "pr_review_publish"
    ]
    assert not harness.pr.reviews
    (hold,) = harness.records(DurableHoldRecord)
    (attempt,) = attempts
    assert hold.missing_evidence == (
        f"result_persistence:{hold.operation_id}:{hold.pr_head_sha}",
        result_persistence_witness(*attempt),
    )
    return hold, attempt, saved_batch


def test_witnessed_missing_root_rebuilds_original_native_verdict_without_model(hosted):
    hold, (request, payload, raw_digests), saved_batch = _lose_entire_aggregate(hosted)
    check_id = hosted.pr.check_runs[0]["id"]
    with patch.object(
        ReviewService, "run", side_effect=AssertionError("unexpected inference")
    ) as inference:
        rc, result = hosted.dispatch(5003, remaining=True)
    assert (rc, result.get("status")) == (0, "completed"), result
    inference.assert_not_called()
    assert result["model_calls_started"] == 0
    assert hosted.records(BatchOutputRecord) == [saved_batch]
    (recovered,) = hosted.records(UnresolvedResultRecord)
    assert recovered.operation_id != hold.operation_id
    assert recovered.payload_sha256 == canonical_sha256(payload)
    assert result_persistence_witness(
        request, recovered.findings_payload, recovered.required_evidence_digests
    ) == result_persistence_witness(request, payload, raw_digests)
    (native_review,) = hosted.pr.reviews
    assert native_review["state"] == "CHANGES_REQUESTED"
    assert native_review["commit_id"] == hold.pr_head_sha
    assert "Retain a positive limit." in native_review["body"]
    assert result["check_run_id"] == check_id
    assert result["check_conclusion"] == "failure"
    assert (
        sum(
            receipt.operation_id == recovered.operation_id
            for receipt in hosted.records(CompletionReceiptRecord)
        )
        == 1
    )


def test_legacy_missing_root_without_parts_cannot_publish_or_restart_inference(hosted):
    hold, (request, _, _), saved_batch = _lose_entire_aggregate(hosted)
    legacy_hold = replace(hold, missing_evidence=hold.missing_evidence[:1])
    (original_comment,) = [
        comment
        for comment in hosted.pr.comments
        if hold in extract_v6_record_markers(comment["body"])
    ]
    original_comment["body"] = format_v6_record_marker(legacy_hold)
    with patch.object(
        ReviewService, "run", side_effect=AssertionError("unexpected inference")
    ) as inference:
        rc, result = hosted.dispatch(5003, remaining=True)
    assert (rc, result.get("status")) == (1, "hold"), result
    inference.assert_not_called()
    assert hosted.records(BatchOutputRecord) == [saved_batch]
    assert hosted.records(DurableHoldRecord) == [legacy_hold]
    assert not hosted.records(UnresolvedResultRecord)
    assert not [
        i
        for i in hosted.records(WriteIntentRecord)
        if i.effect_kind == "pr_review_publish"
    ]
    assert not [
        r
        for r in hosted.records(CompletionReceiptRecord)
        if r.operation_id
        in {
            hold.operation_id,
            f"v6:{request.repository_id}:{request.pull_request}:dispatch:5003",
        }
    ]
    assert not hosted.pr.reviews
    assert (hosted.store.state, hosted.store.generation) == ("HOLD", hold.generation)
