"""Only an independent new-head review can reconcile a verified pre-plan hold."""

import os
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from unittest.mock import patch

import pytest
from review_sensei_github.v6_coordinator_client import V6CoordinatorError
from review_sensei_github.v6_fresh_analysis import V6FreshAnalysisError
from review_sensei_github.v6_pilot_runner import V6PilotRunner
from review_sensei_github.v6_recovery_engine import V6RecoveryEngine
from review_sensei_github.v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanPartRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    DurableHoldRecord,
    MaintainerStateRecord,
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    ReassessmentPartRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_comment,
    record_to_dict,
)

from review_sensei.models import ReviewComment
from tests.github import test_v6_wave2b_integration as workflow

HELD = "d" * 40
NEW = "e" * 40
LATER = "9" * 40
SPLIT_AGGREGATE = (
    "review_sensei_github.v6_recovery_engine.engine_takeover.MAX_MARKER_ENCODED_BYTES"
)
FAILURE = "v6_diff_inventory_incomplete"
MISSING = f"failed to fetch git blob {'f' * 40}: GitHub HTTP request failed (RemoteDisconnected)"
PREPARE = "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context"
INTERRUPTED = (FAILURE, MISSING)
SETUP = ("v6_service_setup_rejected", "review_service_configuration")


@pytest.fixture
def hosted():
    harness = workflow.V6Wave2BIntegrationTests()
    try:
        harness.setUp()
        harness.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_recovery_engine.engine_takeover._utc_now_iso",
                return_value="2025-11-29T01:33:20Z",
            )
        )
        harness.sandbox.enter_context(
            patch.object(
                V6PilotRunner,
                "_analyze_read_only",
                side_effect=AssertionError("no fallback"),
            )
        )
        yield harness
    finally:
        harness.doCleanups()


def _run(
    h,
    head,
    *,
    failure=None,
    failure_calls=0,
    trigger="pull_request",
    remaining=False,
    blocking=False,
    needs_human=False,
):
    h.pull["head"]["sha"] = h.pr.head_sha = h.store.live_head_sha = head
    h.pr.run_id += 1
    event = h._event(trigger)
    if trigger == "pull_request":
        event["action"] = "synchronize"
    elif trigger == "workflow_dispatch":
        event["inputs"]["review_remaining"] = "true" if remaining else "false"
    context = replace(h._fresh_context(), head_sha=head, repository_id=workflow.REPO_ID)
    if blocking:
        context.service.review.return_value = replace(
            context.service.review.return_value,
            comments=(
                ReviewComment(
                    "src/a.py",
                    1,
                    "Retain the existing limit.",
                    severity="high",
                    blocking=True,
                    effective_blocking=True,
                    needs_human=needs_human,
                ),
            ),
        )
    error = (
        V6FreshAnalysisError(*failure, provider_calls=failure_calls)
        if failure
        else None
    )
    with (
        patch.dict(os.environ, {"GITHUB_RUN_ID": str(h.pr.run_id)}),
        patch(PREPARE, return_value=context, side_effect=error) as prepare,
    ):
        rc, result = h._invoke_cli(trigger, event, require_published_verdict=True)
    return rc, result, prepare.call_count, context.service.review.call_count


def _records(h, kind):
    return [
        (row, record)
        for row in h.pr.comments
        for record in extract_v6_record_markers(row["body"])
        if isinstance(record, kind)
    ]


def _held(h, failure=INTERRUPTED):
    rc, result, prepared, calls = _run(h, HELD, failure=failure)
    assert (rc, result["status"], result["diagnostic"], prepared, calls) == (
        1,
        "hold",
        failure[0],
        1,
        0,
    ), result
    assert result["operation_model_calls_total"] == 0
    assert result["check_conclusion"] == "action_required"
    assert h.store.state == "RECONCILING" and h.store.token_cleared
    h.store.calls.clear()
    return _records(h, DurableHoldRecord)[0][1]


def _assert_blocked(h, *, head=NEW, **kwargs):
    before = deepcopy((h.pr.comments, h.pr.check_runs, h.pr.reviews))
    generation = h.store.generation
    rc, result, prepared, calls = _run(h, head, **kwargs)
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    assert result["model_calls_started"] == 0
    assert h.store.generation == generation
    assert all(route.endswith("/status") for route, _ in h.store.calls)
    assert (h.pr.comments, h.pr.check_runs, h.pr.reviews) == before


@pytest.mark.parametrize("calls", [1, None])
def test_setup_without_zero_call_confirmation_stays_held(hosted, calls):
    h = hosted
    rc, result, prepared, reviews = _run(h, HELD, failure=SETUP, failure_calls=calls)
    assert (rc, result["status"], prepared, reviews) == (1, "hold", 1, 0)
    expected = "unknown" if calls is None else calls
    assert result["model_calls_started"] == expected
    assert result["operation_model_calls_total"] == expected
    hold = _records(h, DurableHoldRecord)[0][1]
    assert hold.missing_evidence == ("unverified_service_setup",)
    h.store.calls.clear()
    _assert_blocked(h)


@contextmanager
def _carried_work(h, generations):
    send = h.pr.handle_app

    def include_prior_claim(call):
        body = (call.get("body") or {}).get("body", "")
        if h.store.generation in generations and any(
            isinstance(rec, UnresolvedResultRecord)
            or (isinstance(rec, ResultPartRecord) and rec.part_index == 0)
            for rec in extract_v6_record_markers(body, strict=False)
        ):
            plan = _records(h, BatchPlanRecord)[-1][1]
            claim = {
                "kind": "packed-carried-finding-intent-v1",
                "input_digest": plan.record_id.rsplit(":", 1)[1],
                "plan_sha256": canonical_sha256(record_to_dict(plan)),
                "deadline_ms": int(h.now * 1000) + 60000,
                "remaining_calls": 1,
                "remaining_output_bytes": 1024,
            }
            digest = canonical_sha256(claim)
            h.pr.add_comment(
                format_v6_record_comment(
                    ReassessmentPartRecord(
                        f"carried-finding-intent:{plan.operation_id}:{digest[:24]}",
                        plan.operation_id,
                        plan.pr_head_sha,
                        digest,
                        claim,
                    )
                )
            )
        return send(call)

    with patch.object(h.pr, "handle_app", side_effect=include_prior_claim):
        yield


def _generation_four(h, failure=INTERRUPTED):
    # Three settled but blocking reviews. Generations 2/3 carry earlier
    # findings with a retained intent and final aggregate accounting.
    with _carried_work(h, (2, 3)):
        for sha in ("a", "5", "8"):
            assert _run(h, sha * 40, blocking=True)[0] == 0
    hold = _held(h, failure)
    assert hold.generation == 4
    assert len(_records(h, ReassessmentPartRecord)) == 2
    assert len(h.pr.comments) == 33
    assert (
        len(_records(h, WriteIntentRecord))
        == len(_records(h, CompletionReceiptRecord))
        == 7
    )
    return hold


@pytest.mark.parametrize(
    "change",
    ["missing_charge", "conflicting_charge", "renamed_claim", "distant_anchor"],
)
def test_earlier_carried_work_needs_a_bound_result_and_contiguous_owner(hosted, change):
    h = hosted
    _generation_four(h)
    if change == "renamed_claim":
        row, claim = _records(h, ReassessmentPartRecord)[-1]
        row["body"] = format_v6_record_comment(
            replace(claim, record_id=f"{claim.record_id}-other")
        )
    elif change == "distant_anchor":
        row, first = _records(h, OwnerMarkerRecord)[0]
        h.store.owner_comment_id = row["id"]
        h.store.owner_record_sha256 = canonical_sha256(record_to_dict(first))
    else:
        row, result = _records(h, UnresolvedResultRecord)[-1]
        tags = tuple(
            t
            for t in result.required_evidence_digests
            if not t.startswith("v6:post_batch_provider_calls:")
        )
        if change == "conflicting_charge":
            tags += ("v6:post_batch_provider_calls:0", "v6:post_batch_provider_calls:1")
        row["body"] = format_v6_record_comment(
            replace(result, required_evidence_digests=tags)
        )
    _assert_blocked(h)


@pytest.mark.parametrize("failure", [INTERRUPTED, SETUP], ids=["inventory", "setup"])
def test_inventory_failure_reconciles_confirmed_check_only_before_new_head_review(
    hosted,
    failure,
):
    h = hosted
    hold = _generation_four(h, failure)
    # Retain nonzero post-batch costs from the two earlier carried reviews.
    for row, result in _records(h, UnresolvedResultRecord)[1:]:
        tags = tuple(
            t
            for t in result.required_evidence_digests
            if not t.startswith("v6:post_batch_provider_calls:")
        ) + ("v6:post_batch_provider_calls:1",)
        row["body"] = format_v6_record_comment(
            replace(result, required_evidence_digests=tags)
        )
    old_ledger = deepcopy(h.pr.comments)
    old_checks = deepcopy(h.pr.check_runs)
    h.store.analysis_run_by_head[HELD] = "previous-summary-only"
    owner, intent, receipt = [
        _records(h, kind)[-1][0]["id"]
        for kind in (OwnerMarkerRecord, WriteIntentRecord, CompletionReceiptRecord)
    ]
    rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert result["generation"] == 5
    assert result["model_calls_started"] == result["operation_model_calls_total"] == 1
    assert h.pr.comments[: len(old_ledger)] == old_ledger
    assert h.pr.check_runs[: len(old_checks)] == old_checks
    assert [r for r in h.pr.reviews if r["commit_id"] == HELD] == []
    assert h.store.analysis_run_by_head == {HELD: "previous-summary-only"}
    assert [r.provider_calls for _, r in _records(h, BatchOutputRecord)] == [1] * 4
    writes = [(r, b) for r, b in h.store.calls if not r.endswith("/status")]
    assert writes[0][0].endswith("/complete-reconcile")
    assert writes[1][0].endswith("/acquire") and writes[1][1]["head_sha"] == NEW
    evidence = writes[0][1]
    assert evidence["reconciliation_outcome"] == "clean_receipts"
    assert evidence["head_sha"] == HELD
    assert evidence["reconciliation_evidence"] == {
        "old_generation": 4,
        "old_owner_comment_id": owner,
        "intent_resolutions": [
            {
                "operation_id": f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:{HELD}:check",
                "intent_comment_id": intent,
                "receipt_comment_id": receipt,
                "resolution": "receipt_present",
            }
        ],
    }
    # The historical marker remains. A subsequent review verifies the settled successor.
    assert _run(h, "9" * 40)[0] == 0
    assert _records(h, DurableHoldRecord)[0][1] == hold


def _published_split_successor(h):
    _generation_four(h)
    old_ledger, old_checks = deepcopy((h.pr.comments, h.pr.check_runs))
    h.store.analysis_run_by_head[HELD] = "previous-summary-only"
    # Force only the aggregate writer's choice of storage. The plan, batch,
    # part, manifest, review and check all go through their normal writers.
    with _carried_work(h, (5,)), patch(SPLIT_AGGREGATE, 1):
        rc, result, prepared, calls = _run(h, NEW, blocking=True, needs_human=True)
    # Reportable comment-only outcome completes the job with verdict 2 even
    # though the partial review cannot approve.
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert result["diagnostic"] is None
    assert result["check_conclusion"] == "failure"
    assert result["generation"] == 5
    assert result["lease_released"] and h.store.state == "IDLE"
    assert result["published_review_verdict"] == 2
    assert h.pr.comments[: len(old_ledger)] == old_ledger
    assert h.pr.check_runs[: len(old_checks)] == old_checks
    assert len(h.pr.comments) == 44
    [(root, manifest)] = _records(h, ResultManifestRecord)
    [(row, part)] = _records(h, ResultPartRecord)
    assert manifest.part_record_ids == (part.record_id,)
    assert manifest.part_comment_ids == (row["id"],)
    assert len(_records(h, UnresolvedResultRecord)) == 3
    assert len(_records(h, ReassessmentPartRecord)) == 3
    assert (
        len(_records(h, WriteIntentRecord))
        == len(_records(h, CompletionReceiptRecord))
        == 9
    )
    # Model a previously charged carried assessment, in addition to the
    # dispatch. Its cost belongs to this published review alone.
    tags = tuple(
        t
        for t in manifest.required_evidence_digests
        if not t.startswith("v6:post_batch_provider_calls:")
    ) + ("v6:post_batch_provider_calls:1",)
    root["body"] = format_v6_record_comment(
        replace(manifest, required_evidence_digests=tags)
    )
    h.store.calls.clear()


def _assert_denied_delivery(h):
    before = deepcopy((h.pr.comments, h.pr.check_runs, h.pr.reviews))
    rc, result, prepared, calls = _run(h, LATER)
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    assert result["generation"] == 6
    assert result["diagnostic"] == "unresolved_durable_hold"
    assert result["missing_evidence"] == ["inventory_hold_witness"]
    assert result["model_calls_started"] == 0
    assert not result["lease_released"]
    assert h.store.state == "RECONCILING" and h.store.token_cleared
    assert before == (h.pr.comments, h.pr.check_runs, h.pr.reviews)


def _deny_historical_check_read(h):
    # The check is temporarily absent from the reader's view. Leave the
    # resulting ownerless generation and coordinator state exactly as written.
    visible = [r for r in h.pr.check_runs if r["head_sha"] != HELD]
    assert len(visible) == len(h.pr.check_runs) - 1
    with patch.object(h.pr, "check_runs", visible):
        _assert_denied_delivery(h)
    assert _records(h, OwnerMarkerRecord)[-1][1].generation == 5
    h.store.calls.clear()


@pytest.mark.parametrize("after_denial", [False, True])
def test_later_review_verifies_a_published_split_successor(hosted, after_denial):
    h = hosted
    _published_split_successor(h)
    ledger, checks, reviews = deepcopy((h.pr.comments, h.pr.check_runs, h.pr.reviews))
    if after_denial:
        _deny_historical_check_read(h)
    else:
        # Reconstruct the historical result under the original plan's scope.
        h.pull["base"]["sha"] = h.pr.base_sha = "7" * 40
    rc, result, prepared, calls = _run(h, LATER)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert result["generation"] == (7 if after_denial else 6)
    assert result["lease_released"] and h.store.state == "IDLE"
    assert result["model_calls_started"] == result["operation_model_calls_total"] == 1
    assert h.pr.comments[: len(ledger)] == ledger
    assert h.pr.check_runs[: len(checks)] == checks
    assert h.pr.reviews[: len(reviews)] == reviews
    assert [(r["commit_id"], r["state"]) for r in h.pr.reviews[len(reviews) :]] == [
        (LATER, "COMMENTED"),
        (LATER, "APPROVED"),
    ]
    assert [r.provider_calls for _, r in _records(h, BatchOutputRecord)] == [1] * 5
    assert h.store.analysis_run_by_head == {HELD: "previous-summary-only"}
    if after_denial:
        writes = [(r, b) for r, b in h.store.calls if not r.endswith("/status")]
        assert writes[0][0].endswith("/complete-reconcile")
        assert writes[0][1]["reconciliation_outcome"] == "clean_receipts"
        assert writes[0][1]["reconciliation_evidence"] == {
            "old_generation": 6,
            "intent_resolutions": [],
        }
        assert writes[1][0].endswith("/acquire") and writes[1][1]["head_sha"] == LATER


def test_ownerless_reconciliation_cannot_bypass_coordinator_refusal(hosted):
    h = hosted
    _published_split_successor(h)
    _deny_historical_check_read(h)
    before = deepcopy((h.pr.comments, h.pr.check_runs, h.pr.reviews))
    with patch.object(
        h.store,
        "_verify_pr_reconciliation_evidence",
        return_value="v6_lease_reconciliation_evidence_invalid",
    ) as gate:
        rc, result, prepared, calls = _run(h, LATER)
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    gate.assert_called_once()
    assert not any(path.endswith(("/claim", "/acquire")) for path, _ in h.store.calls)
    assert before == (h.pr.comments, h.pr.check_runs, h.pr.reviews)


@pytest.mark.parametrize("tamper", [False, True])
def test_split_result_before_interrupted_inventory(hosted, tamper):
    h = hosted
    with patch(SPLIT_AGGREGATE, 1):
        assert _run(h, "a" * 40, blocking=True)[0] == 0
    assert len(_records(h, ResultManifestRecord)) == 1
    _held(h)
    if tamper:
        parts = _records(h, ResultPartRecord)
        assert parts
        part_id = parts[0][0]["id"]
        h.pr.comments = [c for c in h.pr.comments if c["id"] != part_id]
        _assert_blocked(h)
    else:
        rc, result, prepared, calls = _run(h, NEW)
        assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
        assert h.store.state == "IDLE" and result["lease_released"]


@pytest.mark.parametrize("swap", [False, True])
def test_later_aggregate_requires_all_parts_in_their_recorded_positions(hosted, swap):
    h = hosted
    _generation_four(h)
    # Shrink only the writer's chunk size so the real codec produces multiple parts.
    with (
        patch(SPLIT_AGGREGATE, 1),
        patch("review_sensei.bounded_evidence.PACKED_CHUNK_BYTES", 512),
    ):
        assert _run(h, NEW, blocking=True)[0] == 0
    parts = _records(h, ResultPartRecord)
    assert len(parts) > 1
    if swap:
        first, second = parts[0][0], parts[1][0]
        first["body"], second["body"] = second["body"], first["body"]
        _assert_denied_delivery(h)
    else:
        before = deepcopy(h.pr.comments)
        rc, result, prepared, calls = _run(h, LATER)
        assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1)
        assert h.pr.comments[: len(before)] == before


@pytest.mark.parametrize(
    "change",
    [
        "missing_part",
        "missing_manifest",
        "duplicate_part",
        "duplicate_manifest",
        "extra_part",
        "batch_part",
        "missing_batch_parts",
        "plan_part",
        "part_digest",
        "part_count",
        "part_comment",
        "part_order",
        "manifest_binding",
        "policy_binding",
        "missing_charge",
        "conflicting_charge",
        "missing_review_pair",
        "missing_check_pair",
        "missing_check_receipt",
        "review_order",
        "check_target",
        "check_pair_digest",
        "review_pair_digest",
        "receipt_effect",
        "receipt_digest",
    ],
)
def test_incomplete_split_successor_cannot_authorize_a_later_review(hosted, change):
    h = hosted
    _published_split_successor(h)
    [(root, manifest)] = _records(h, ResultManifestRecord)
    [(row, part)] = _records(h, ResultPartRecord)
    (review, review_op), (check, check_op) = _records(h, WriteIntentRecord)[-2:]
    (published, receipt), (checked, check_receipt) = _records(
        h, CompletionReceiptRecord
    )[-2:]
    assert (review_op.effect_kind, check_op.effect_kind) == (
        "pr_review_publish",
        "check_run",
    )
    drop = {
        "missing_part": (row,),
        "missing_manifest": (root,),
        "missing_review_pair": (review, published),
        "missing_check_pair": (check, checked),
        "missing_check_receipt": (checked,),
    }
    if change in drop:
        for marker in drop[change]:
            h.pr.comments.remove(marker)
    elif change in {"duplicate_part", "duplicate_manifest"}:
        h.pr.add_comment((row if change == "duplicate_part" else root)["body"])
    elif change in {"extra_part", "batch_part"}:
        prefix = "batch-part" if change == "batch_part" else "result-part"
        h.pr.add_comment(
            format_v6_record_comment(
                replace(part, record_id=f"{prefix}:{part.operation_id}:extra")
            )
        )
    elif change == "missing_batch_parts":
        batch, output = _records(h, BatchOutputRecord)[-1]
        batch["body"] = format_v6_record_comment(
            replace(output, findings=(), summary=f"__partitioned__:{'a' * 64}:1")
        )
    elif change == "plan_part":
        plan = _records(h, BatchPlanRecord)[-1][1]
        h.pr.add_comment(
            format_v6_record_comment(
                BatchPlanPartRecord(
                    f"batch-plan-part:{plan.operation_id}:000",
                    plan.operation_id,
                    plan.pr_head_sha,
                    canonical_sha256(record_to_dict(plan)),
                    0,
                    1,
                    canonical_sha256({}),
                    {},
                )
            )
        )
    elif change in {"part_count", "part_digest"}:
        update = (
            {"part_count": 2} if change == "part_count" else {"part_sha256": "0" * 64}
        )
        row["body"] = format_v6_record_comment(replace(part, **update))
    elif change == "part_comment":
        root["body"] = format_v6_record_comment(
            replace(manifest, part_comment_ids=(review["id"],))
        )
    elif change == "part_order":
        row["body"], root["body"] = root["body"], row["body"]
    elif change == "manifest_binding":
        binding = {**manifest.manifest["binding"], "head_sha": LATER}
        root["body"] = format_v6_record_comment(
            replace(manifest, manifest={**manifest.manifest, "binding": binding})
        )
    elif change == "policy_binding":
        tags = tuple(
            "v6:policy:" + "0" * 64 if t.startswith("v6:policy:") else t
            for t in manifest.required_evidence_digests
        )
        assert tags != manifest.required_evidence_digests
        root["body"] = format_v6_record_comment(
            replace(manifest, required_evidence_digests=tags)
        )
    elif change in {"missing_charge", "conflicting_charge"}:
        tags = tuple(
            t
            for t in manifest.required_evidence_digests
            if not t.startswith("v6:post_batch_provider_calls:")
        )
        if change == "conflicting_charge":
            tags += ("v6:post_batch_provider_calls:1", "v6:post_batch_provider_calls:0")
        root["body"] = format_v6_record_comment(
            replace(manifest, required_evidence_digests=tags)
        )
    elif change == "review_order":
        review["body"], published["body"] = published["body"], review["body"]
    elif change == "check_target":
        check["body"] = format_v6_record_comment(
            replace(check_op, target_location="/repos/other/repo/check-runs")
        )
    elif change in {"check_pair_digest", "review_pair_digest"}:
        # An internally matched pair must still bind the historical effect.
        pair = (
            ((review, review_op), (published, receipt))
            if change == "review_pair_digest"
            else ((check, check_op), (checked, check_receipt))
        )
        for marker, record in pair:
            marker["body"] = format_v6_record_comment(
                replace(record, payload_sha256="0" * 64)
            )
    elif change == "receipt_effect":
        checked["body"] = format_v6_record_comment(
            replace(check_receipt, github_effect_id="unknown")
        )
    else:
        published["body"] = format_v6_record_comment(
            replace(receipt, payload_sha256="0" * 64)
        )
    _assert_denied_delivery(h)


@pytest.mark.parametrize(
    "head,trigger,remaining",
    [
        (HELD, "pull_request", False),
        (HELD, "workflow_dispatch", False),
        (HELD, "workflow_dispatch", True),
        (NEW, "workflow_dispatch", False),
        (HELD[:12] + "1" * 28, "pull_request", False),
    ],
)
@pytest.mark.parametrize("failure", [INTERRUPTED, SETUP], ids=["inventory", "setup"])
def test_same_head_rescan_remaining_and_operation_collision_stay_held(
    hosted, head, trigger, remaining, failure
):
    _held(hosted, failure)
    _assert_blocked(hosted, head=head, trigger=trigger, remaining=remaining)


@pytest.mark.parametrize(
    "change",
    [
        "owner",
        "intent",
        "receipt",
        "hold",
        "native",
        "duplicate_native",
        "duplicate_hold",
        "login",
        "app",
        "target",
        "payload",
        "receipt_epoch",
        "receipt_effect",
        "generation",
        "evidence",
        "order",
        "slot_run",
        "slot_epoch",
        "slot_head",
        "slot_workflow",
        "success",
        "summary",
        "tag",
        "old_review",
        "dispatch",
        "dangling_receipt",
        "mixed_actor",
        "bad_time",
        "invalid_owner_anchor",
        "charged",
        "partial",
        "other_hold",
    ],
)
@pytest.mark.parametrize("failure", [INTERRUPTED, SETUP], ids=["inventory", "setup"])
def test_incomplete_or_inconsistent_inventory_proof_cannot_write_or_infer(
    hosted, change, failure
):
    h = hosted
    hold = _held(h, failure)
    row, owner, intent, receipt = h.pr.comments
    check = h.pr.check_runs[0]
    drop = {"hold": row, "owner": owner, "intent": intent, "receipt": receipt}
    if change in drop:
        h.pr.comments.remove(drop[change])
    elif change == "native":
        h.pr.check_runs.clear()
    elif change == "duplicate_native":
        h.pr.check_runs.append({**check, "id": 9876})
    elif change == "duplicate_hold":
        h.pr.add_comment(row["body"])
    elif change == "login":
        owner["user"]["type"] = "User"
    elif change == "app":
        intent["performed_via_github_app"]["id"] += 1
    elif change in {"target", "payload", "generation"}:
        attr = {
            "target": "target_digest",
            "payload": "payload_sha256",
            "generation": "generation",
        }[change]
        value = 2 if change == "generation" else "0" * 64
        intent["body"] = format_v6_record_comment(
            replace(_records(h, WriteIntentRecord)[0][1], **{attr: value})
        )
    elif change in {"receipt_epoch", "receipt_effect"}:
        attr = "writer_epoch" if change == "receipt_epoch" else "github_effect_id"
        receipt["body"] = format_v6_record_comment(
            replace(_records(h, CompletionReceiptRecord)[0][1], **{attr: 99})
        )
    elif change == "evidence":
        row["body"] = format_v6_record_comment(
            replace(hold, missing_evidence=("other",))
        )
    elif change == "order":
        row["body"], owner["body"] = owner["body"], row["body"]
    elif change == "slot_run":
        h.store.owner_run_id = "111"
    elif change == "slot_epoch":
        h.store.lease_epoch += 1
    elif change == "slot_head":
        h.store.owner_head_sha = "1" * 40
    elif change == "slot_workflow":
        h.store.workflow_sha = "2" * 40
    elif change == "success":
        check["conclusion"] = "success"
    elif change in {"summary", "tag"}:
        check["output"]["summary" if change == "summary" else "text"] = "other"
    elif change == "old_review":
        h.pr.add_review("unexpected", commit_id=HELD)
    elif change == "dangling_receipt":
        h.pr.add_comment(
            format_v6_record_comment(
                replace(
                    _records(h, CompletionReceiptRecord)[0][1],
                    record_id="extra",
                    operation_id="foreign",
                    writer_epoch=12,
                )
            )
        )
    elif change == "mixed_actor":
        receipt["user"]["id"] += 1
    elif change == "bad_time":
        row["body"] = format_v6_record_comment(
            replace(hold, held_at="2025-11-29T01:33:19Z")
        )
    elif change == "invalid_owner_anchor":
        h.store.owner_comment_id = intent["id"]
    elif change == "dispatch":
        h.pr.add_comment(
            format_v6_record_comment(
                BatchDispatchRecord(
                    "dispatch",
                    hold.operation_id,
                    "batch",
                    1,
                    "a" * 64,
                    "b" * 64,
                    hold.generation,
                )
            )
        )
    elif change == "charged":
        h.pr.add_comment(
            format_v6_record_comment(
                BatchAttemptRecord(
                    "charged",
                    hold.operation_id,
                    "batch",
                    1,
                    "a" * 64,
                    "failed",
                    2,
                    "provider_failed",
                )
            )
        )
    elif change == "partial":
        h.pr.add_comment(
            format_v6_record_comment(
                ReassessmentPartRecord(
                    "pending", hold.operation_id, HELD, "b" * 64, {"kind": "intent"}
                )
            )
        )
    else:
        h.pr.add_comment(
            format_v6_record_comment(
                replace(
                    hold, record_id="another", reason_code="ambiguous_write_outcome"
                )
            )
        )
    if change == "hold" and failure == INTERRUPTED:
        # _finalize_hold may drop hold:v1 on a transient write failure while the
        # App-authored check summary still proves an exact _INTERRUPTED_FETCH.
        # Setup holds and non-_INTERRUPTED_FETCH inventory summaries stay blocked.
        rc, result, prepared, calls = _run(h, NEW)
        assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
        assert h.store.state == "IDLE" and result["lease_released"]
        return
    _assert_blocked(h)


def test_idle_without_takeover_witness_cannot_restart_or_replace_a_check(hosted):
    h = hosted
    _held(h)
    before = deepcopy((h.pr.comments, h.pr.check_runs, h.pr.reviews))
    h.store.state = "IDLE"
    h.store.reservation_id = None
    rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    assert (h.pr.comments, h.pr.check_runs, h.pr.reviews) == before


def test_missing_earlier_dispatch_outcome_blocks_recovery(hosted):
    h = hosted
    assert _run(h, "a" * 40)[0] == 0
    _held(h)
    h.pr.comments.remove(_records(h, BatchOutputRecord)[0][0])
    _assert_blocked(h)


@pytest.mark.parametrize(
    ("initial", "revocation"),
    [("RECONCILING", "204"), ("DRAINING", "401_expired"), ("ACTIVE", "204")],
)
def test_inventory_drain_rechecks_the_cleared_slot_once(hosted, initial, revocation):
    h = hosted
    _held(h)
    old = deepcopy(h.pr.comments)
    h.store.state = initial
    h.store.token_cleared = False
    h.store.drain_revocation_outcome = revocation
    h.store.predecessor_terminal = True
    rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert h.pr.comments[: len(old)] == old
    paths = [path.rsplit("/", 1)[-1] for path, _ in h.store.calls]
    assert paths[:4] == ["status", "drain", "status", "complete-reconcile"]
    assert paths.count("drain") == 1


@pytest.mark.parametrize(
    "change",
    ["uncertain", "unavailable", "owner", "generation", "epoch", "state", "clearance"],
)
def test_drain_does_not_prove_identity_or_release_an_uncertain_writer(hosted, change):
    h = hosted
    _held(h)
    before = deepcopy((h.pr.comments, h.pr.check_runs, h.pr.reviews))
    h.store.token_cleared = False
    h.store.drain_revocation_outcome = "uncertain" if change == "uncertain" else "204"
    h.store.predecessor_terminal = True
    status = h.coordinator.status

    def observe(**kwargs):
        slot = status(**kwargs)
        if not slot.token_cleared:
            return slot
        if change == "unavailable":
            raise V6CoordinatorError("status unavailable")
        return replace(
            slot,
            **{
                "owner": {"owner_run_id": "78299"},
                "generation": {"generation": slot.generation + 1},
                "epoch": {"lease_epoch": slot.lease_epoch + 1},
                "state": {"state": "IDLE"},
                "clearance": {"token_cleared": False},
            }[change],
        )

    with patch.object(h.coordinator, "status", side_effect=observe) as reads:
        rc, result, prepared, calls = _run(h, NEW)
    assert reads.call_count == (1 if change == "uncertain" else 2)
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    assert before == (h.pr.comments, h.pr.check_runs, h.pr.reviews)
    assert all(path.endswith(("/status", "/drain")) for path, _ in h.store.calls)


@pytest.mark.parametrize("condition", ["lost_reply", "claimed_head"])
@pytest.mark.parametrize("failure", [INTERRUPTED, SETUP], ids=["inventory", "setup"])
def test_no_fresh_analysis_if_external_confirmation_is_lost(hosted, condition, failure):
    h = hosted
    _held(h, failure)
    before = deepcopy((h.pr.comments, h.pr.check_runs, h.pr.reviews))
    complete = h.coordinator.complete_reconcile

    def settle(**kwargs):
        reply = complete(**kwargs)
        if condition == "lost_reply":
            raise V6CoordinatorError(
                "reply unavailable", diagnostic="v6_lease_reconciling"
            )
        return reply

    def acquire(**kwargs):
        # The coordinator rejects an existing analysis claim before granting a writer.
        assert kwargs["head_sha"] in h.store.analysis_run_by_head
        raise V6CoordinatorError(
            "already started", diagnostic="v6_head_analysis_already_started"
        )

    if condition == "claimed_head":
        h.store.analysis_run_by_head[NEW] = "earlier-analysis"
    with (
        patch.object(h.coordinator, "complete_reconcile", side_effect=settle),
        patch.object(h.coordinator, "acquire", side_effect=acquire) as acquire_call,
    ):
        rc, result, prepared, calls = _run(h, NEW)
    assert acquire_call.call_count == int(condition == "claimed_head")
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    assert h.store.state == "IDLE"
    assert not any(path.endswith("/claim") for path, _ in h.store.calls)
    # An IDLE slot alone is not evidence of an accepted transition.
    rc, result, prepared, calls = _run(h, "7" * 40)
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    assert before == (h.pr.comments, h.pr.check_runs, h.pr.reviews)


def test_repeated_successor_does_not_republish_or_repeat_analysis(hosted):
    h = hosted
    _held(h)
    assert _run(h, NEW)[3] == 1
    before = deepcopy((h.pr.reviews, h.pr.check_runs))
    rc, result, _, calls = _run(h, NEW)
    assert calls == 0
    assert result["operation_model_calls_total"] == 1
    assert before == (h.pr.reviews, h.pr.check_runs)
    assert not any(r["commit_id"] == HELD for r in h.pr.reviews)


def test_failed_gate_two_never_falls_back_to_analysis(hosted):
    h = hosted
    _held(h)
    with patch.object(
        h.store,
        "_verify_pr_reconciliation_evidence",
        return_value="v6_lease_reconciliation_evidence_invalid",
    ) as gate:
        rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    gate.assert_called_once()
    assert not any(path.endswith(("/claim", "/acquire")) for path, _ in h.store.calls)


def test_event_must_still_bind_new_head_before_reconciliation(hosted):
    h = hosted
    _held(h)
    read = h.pr.handle_wf

    def changed(call):
        response = read(call)
        if f"/commits/{HELD}/check-runs" in call["path"]:
            h.pull["head"]["sha"] = "8" * 40
        return response

    with patch.object(h.pr, "handle_wf", side_effect=changed):
        _assert_blocked(h)


def test_token_clearance_is_required_even_with_valid_records(hosted):
    h = hosted
    _held(h)
    reconcile = V6RecoveryEngine.reconcile_takeover_read_only

    def uncleared(engine, **kwargs):
        kwargs["inventory_slot"] = replace(
            kwargs["inventory_slot"], token_cleared=False
        )
        return reconcile(engine, **kwargs)

    with patch.object(V6RecoveryEngine, "reconcile_takeover_read_only", new=uncleared):
        _assert_blocked(h)


@pytest.mark.parametrize(
    "change",
    ["receipt", "hold", "native", "calls", "owner", "witness", "review_comment"],
)
def test_delivery_requires_unchanged_proof_even_after_coordinator_accepts(
    hosted, change
):
    h = hosted
    hold = _held(h)
    original = V6RecoveryEngine.recover_and_publish

    def after_gate(engine, request, **kwargs):
        if change == "native":
            h.pr.check_runs[0]["conclusion"] = "success"
        elif change == "witness":
            request = replace(request, recovered_inventory_hold="a" * 64)
        elif change == "owner":
            h.pr.comments[1]["user"]["type"] = "User"
        elif change == "review_comment":
            bot_user = dict(_records(h, OwnerMarkerRecord)[0][0]["user"])
            app_id = _records(h, OwnerMarkerRecord)[0][0]["performed_via_github_app"][
                "id"
            ]
            h.pr.review_comments.append(
                {
                    "id": 999111,
                    "in_reply_to_id": 501,
                    "pull_request_review_id": 999110,
                    "commit_id": HELD,
                    "body": "Late unaccounted app review comment on held head.",
                    "user": bot_user,
                    "performed_via_github_app": {"id": app_id},
                }
            )
        elif change == "calls":
            h.pr.add_comment(
                format_v6_record_comment(
                    BatchAttemptRecord(
                        "late",
                        hold.operation_id,
                        "batch",
                        1,
                        "a" * 64,
                        "failed",
                        2,
                        "provider_failed",
                    )
                )
            )
        else:
            h.pr.comments.pop(0 if change == "hold" else -1)
        return original(engine, request, **kwargs)

    with patch.object(V6RecoveryEngine, "recover_and_publish", new=after_gate):
        rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    assert h.store.generation == 2
    assert len(h.pr.check_runs) == 1 and not h.pr.reviews
    assert len(_records(h, OwnerMarkerRecord)) == 1


def _append_owner_and_sync(h, *, op_id, head, gen, epoch):
    slot_key = h.store.slot_key
    run_id = str(h.pr.run_id + gen)
    owner = OwnerMarkerRecord(
        record_id=f"owner:{op_id}:{gen}:{epoch}",
        slot_key=slot_key,
        operation_id=op_id,
        pr_head_sha=head,
        generation=gen,
        lease_epoch=epoch,
        run_id=run_id,
        run_attempt=1,
        workflow_sha=workflow.WORKFLOW_SHA,
        reservation_id=f"res-{gen}-{epoch}",
        acquired_at="2025-11-29T01:33:20Z",
        expires_at="2025-11-29T02:33:20Z",
        coordinator_attestation_mac=_records(h, OwnerMarkerRecord)[-1][
            1
        ].coordinator_attestation_mac,
    )
    row = h.pr.add_comment(format_v6_record_comment(owner))
    h.store.generation = gen
    h.store.lease_epoch = epoch
    h.store.owner_comment_id = row["id"]
    h.store.owner_record_sha256 = canonical_sha256(record_to_dict(owner))
    h.store.owner_run_id = run_id
    h.store.owner_run_attempt = 1
    h.store.owner_head_sha = head
    h.store.owner_workflow_sha = workflow.WORKFLOW_SHA
    h.store.reservation_id = f"res-{gen}-{epoch}"
    return owner


def _seed_command_and_inline_reply(
    h,
    head,
    *,
    command_id,
    reply_source_id,
    root_id=501,
    wrapper_review_id=9001,
    reply_comment_id=None,
    provider_calls=1,
    include_state=True,
    include_receipt=True,
    include_wrapper_review=True,
    include_inline_comment=True,
):
    gen = h.store.generation + 1
    epoch = h.store.lease_epoch + 1
    cmd_op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:command:{command_id}"
    _append_owner_and_sync(h, op_id=cmd_op, head=head, gen=gen, epoch=epoch)
    bot_user = dict(_records(h, OwnerMarkerRecord)[0][0]["user"])
    app_id = _records(h, OwnerMarkerRecord)[0][0]["performed_via_github_app"]["id"]
    if include_state:
        state_rec = MaintainerStateRecord(
            record_id=f"maintainer-state:{cmd_op}:{'a' * 12}",
            operation_id=cmd_op,
            pr_head_sha=head,
            paused=False,
            dispositions=(),
            actor=bot_user["login"],
            updated_at="2025-11-29T01:33:20Z",
        )
        h.pr.add_comment(format_v6_record_comment(state_rec))

    gen += 1
    epoch += 1
    reply_op = (
        f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:inline_reply:{reply_source_id}"
    )
    _append_owner_and_sync(h, op_id=reply_op, head=head, gen=gen, epoch=epoch)
    payload = (
        {
            "schema": "reviewsensei:v6:mention-reply:v1",
            "kind": "inline_reply",
            "root_id": root_id,
            "source_id": reply_source_id,
            "body": "Verified fix against current head.",
            "provider_calls": provider_calls,
        },
    )
    digest = canonical_sha256(payload)
    result_rec = UnresolvedResultRecord(
        record_id=f"result:{reply_op}:{head[:12]}:{'b' * 12}",
        operation_id=reply_op,
        pr_head_sha=head,
        payload_sha256=digest,
        findings_payload=payload,
        required_evidence_digests=(f"v6:base:{h.pr.base_sha}",),
    )
    h.pr.add_comment(format_v6_record_comment(result_rec))
    target = f"/repos/{h.slug}/pulls/{workflow.PR_NUMBER}/comments/{root_id}/replies"
    reply_body = (
        "Verified fix against current head.\n\n"
        f"<!-- reviewsensei:v6:effect op={reply_op} sha256={digest} -->"
    )
    intent_rec = WriteIntentRecord(
        record_id=f"intent:{reply_op}:{epoch}",
        operation_id=reply_op,
        pr_head_sha=head,
        effect_kind="inline_reply",
        target_location=target,
        target_digest=canonical_sha256({"body": reply_body}),
        payload_sha256=digest,
        writer_epoch=epoch,
        generation=gen,
    )
    h.pr.add_comment(format_v6_record_comment(intent_rec))
    eff_id = reply_comment_id or (7000 + reply_source_id)
    if include_receipt:
        receipt_rec = CompletionReceiptRecord(
            record_id=f"receipt:{reply_op}:{epoch}",
            operation_id=reply_op,
            payload_sha256=digest,
            github_effect_id=eff_id,
            writer_epoch=epoch,
            completed_at="2025-11-29T01:33:20Z",
        )
        h.pr.add_comment(format_v6_record_comment(receipt_rec))
    if include_inline_comment:
        h.pr.review_comments.append(
            {
                "id": eff_id,
                "in_reply_to_id": root_id,
                "pull_request_review_id": wrapper_review_id,
                "commit_id": head,
                "pull_request_url": f"https://api.github.com/repos/{h.slug}/pulls/{workflow.PR_NUMBER}",
                "body": reply_body,
                "user": dict(bot_user),
                "performed_via_github_app": {"id": app_id},
            }
        )
    if include_wrapper_review:
        h.pr.reviews.append(
            {
                "id": wrapper_review_id,
                "commit_id": head,
                "state": "COMMENTED",
                "body": "",
                "user": dict(bot_user),
                "performed_via_github_app": {"id": app_id},
            }
        )
    return cmd_op, reply_op, eff_id


def test_preplan_hold_recovers_after_completed_command_and_inline_reply(hosted):
    h = hosted
    assert _run(h, "a" * 40, blocking=True)[0] == 0
    _seed_command_and_inline_reply(h, HELD, command_id=101, reply_source_id=102)
    hold = _held(h, SETUP)
    assert hold.generation == 4
    rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert result["generation"] == 5
    assert h.store.state == "IDLE" and result["lease_released"]


def test_later_review_succeeds_after_recovery_and_post_recovery_interactions(hosted):
    h = hosted
    assert _run(h, "a" * 40, blocking=True)[0] == 0
    _seed_command_and_inline_reply(
        h, HELD, command_id=201, reply_source_id=202, wrapper_review_id=9101
    )
    _held(h, SETUP)
    rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    _seed_command_and_inline_reply(
        h, NEW, command_id=203, reply_source_id=204, wrapper_review_id=9102
    )
    rc, result, prepared, calls = _run(h, LATER)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert result["generation"] == 8
    assert h.store.state == "IDLE" and result["lease_released"]


@pytest.mark.parametrize(
    "case",
    [
        "valid",
        "different_effect_id",
        "late_receipt_after_hold",
        "late_receipt_after_next_owner",
    ],
)
def test_preplan_hold_recovers_after_same_head_command_check_write(hosted, case):
    h = hosted
    assert _run(h, "a" * 40, blocking=True)[0] == 0
    gen = h.store.generation + 1
    epoch = h.store.lease_epoch + 1
    cmd_op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:command:401"
    _append_owner_and_sync(h, op_id=cmd_op, head=HELD, gen=gen, epoch=epoch)
    bot_user = dict(_records(h, OwnerMarkerRecord)[0][0]["user"])
    app_id = _records(h, OwnerMarkerRecord)[0][0]["performed_via_github_app"]["id"]
    state_rec = MaintainerStateRecord(
        record_id=f"maintainer-state:{cmd_op}:{'c' * 12}",
        operation_id=cmd_op,
        pr_head_sha=HELD,
        paused=False,
        dispositions=(),
        actor=bot_user["login"],
        updated_at="2025-11-29T01:33:20Z",
    )
    h.pr.add_comment(format_v6_record_comment(state_rec))
    from review_sensei_github.v6_post_delivery import _hold_check_outcome
    from review_sensei_github.v6_recovery_engine.models import RecoveryHold

    check_op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:{HELD}:check"
    check_identity = {
        "head_sha": HELD,
        "name": "ReviewSensei",
        "external_id": "reviewsensei-review-v1",
    }
    hold_digest = canonical_sha256(
        {"resource": check_identity, "operation_id": check_op}
    )
    target = f"/repos/{h.slug}/check-runs"
    chk_intent = WriteIntentRecord(
        record_id=f"intent:{check_op}:{epoch}",
        operation_id=check_op,
        pr_head_sha=HELD,
        effect_kind="check_run",
        target_location=target,
        target_digest=canonical_sha256({"target": target}),
        payload_sha256=hold_digest,
        writer_epoch=epoch,
        generation=gen,
    )
    cmd_chk_intent_row = h.pr.add_comment(format_v6_record_comment(chk_intent))
    chk_receipt = CompletionReceiptRecord(
        record_id=f"receipt:{check_op}:{epoch}",
        operation_id=check_op,
        payload_sha256=hold_digest,
        github_effect_id=88001 if case == "different_effect_id" else 88002,
        writer_epoch=epoch,
        completed_at="2025-11-29T01:33:20Z",
    )
    cmd_chk_receipt_row = None
    if case not in {"late_receipt_after_hold", "late_receipt_after_next_owner"}:
        cmd_chk_receipt_row = h.pr.add_comment(format_v6_record_comment(chk_receipt))

    if case == "late_receipt_after_next_owner":
        gen += 1
        epoch += 1
        cmd2_op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:command:402"
        _append_owner_and_sync(h, op_id=cmd2_op, head=HELD, gen=gen, epoch=epoch)
        cmd_chk_receipt_row = h.pr.add_comment(format_v6_record_comment(chk_receipt))
        state2_rec = MaintainerStateRecord(
            record_id=f"maintainer-state:{cmd2_op}:{'e' * 12}",
            operation_id=cmd2_op,
            pr_head_sha=HELD,
            paused=False,
            dispositions=(),
            actor=bot_user["login"],
            updated_at="2025-11-29T01:33:20Z",
        )
        h.pr.add_comment(format_v6_record_comment(state2_rec))

    # Build the settled pre-plan hold sharing the same NativeCheck identity
    # and effect ID as gen 2's completed command check refresh.
    gen += 1
    epoch += 1
    hold_op = (
        f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:{HELD[:12]}:pr_review_publish"
    )
    hold = DurableHoldRecord(
        record_id=f"hold:{hold_op}:{gen}:{epoch}",
        slot_key=h.store.slot_key,
        operation_id=hold_op,
        pr_head_sha=HELD,
        reason_code=SETUP[0],
        missing_evidence=(SETUP[1],),
        generation=gen,
        lease_epoch=epoch,
        held_at="2025-11-29T01:33:20Z",
    )
    hold_row = h.pr.add_comment(format_v6_record_comment(hold))
    if case == "late_receipt_after_hold":
        cmd_chk_receipt_row = h.pr.add_comment(format_v6_record_comment(chk_receipt))
    _append_owner_and_sync(h, op_id=hold_op, head=HELD, gen=gen, epoch=epoch)
    expected_check = _hold_check_outcome(
        RecoveryHold(hold_op, SETUP[0], (SETUP[1],)),
        policy="auto-approve",
        head_sha=HELD,
    )
    check_payload = {
        **check_identity,
        "status": "completed",
        "conclusion": "action_required",
        "output": {
            "title": expected_check.title,
            "summary": expected_check.summary,
            "text": f"<!-- reviewsensei:v6:effect op={check_op} sha256={hold_digest} -->",
        },
    }
    hold_intent = WriteIntentRecord(
        record_id=f"intent:{check_op}:{epoch}",
        operation_id=check_op,
        pr_head_sha=HELD,
        effect_kind="check_run",
        target_location=target,
        target_digest=canonical_sha256(check_payload),
        payload_sha256=hold_digest,
        writer_epoch=epoch,
        generation=gen,
    )
    hold_intent_row = h.pr.add_comment(format_v6_record_comment(hold_intent))
    hold_receipt = CompletionReceiptRecord(
        record_id=f"receipt:{check_op}:{epoch}",
        operation_id=check_op,
        payload_sha256=hold_digest,
        github_effect_id=88002,
        writer_epoch=epoch,
        completed_at="2025-11-29T01:33:20Z",
    )
    hold_receipt_row = h.pr.add_comment(format_v6_record_comment(hold_receipt))
    h.pr.check_runs.append(
        {
            "id": 88002,
            **check_payload,
            "app": {"id": app_id},
        }
    )
    h.store.state = "RECONCILING"
    h.store.token_cleared = True
    h.store.last_reason_code = SETUP[0]
    h.store.calls.clear()
    assert cmd_chk_receipt_row is not None
    assert cmd_chk_intent_row["id"] < cmd_chk_receipt_row["id"] < hold_intent_row["id"]
    assert hold_intent_row["id"] < hold_receipt_row["id"]
    if case == "late_receipt_after_hold":
        assert cmd_chk_receipt_row["id"] > hold_row["id"]

    if case != "valid":
        _assert_blocked(h)
        return
    rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert result["generation"] == 4
    assert h.store.state == "IDLE" and result["lease_released"]


@pytest.mark.parametrize(
    "case",
    [
        "missing_command_state",
        "missing_reply_receipt",
        "unknown_reply_calls",
        "wrapper_review_body",
        "wrapper_review_orphan",
        "missing_reply_and_wrapper",
        "wrapper_review_extra_comment",
        "stray_review_comment",
        "unverified_command_reply_wrapper",
    ],
)
def test_preplan_hold_rejects_invalid_command_or_inline_reply_history(hosted, case):
    h = hosted
    assert _run(h, "a" * 40, blocking=True)[0] == 0
    cmd_op, _reply_op, _eff_id = _seed_command_and_inline_reply(
        h,
        HELD,
        command_id=301,
        reply_source_id=302,
        wrapper_review_id=9201,
        provider_calls=0 if case == "unknown_reply_calls" else 1,
        include_state=case != "missing_command_state",
        include_receipt=case != "missing_reply_receipt",
        include_wrapper_review=case != "missing_reply_and_wrapper",
        include_inline_comment=case
        not in {"wrapper_review_orphan", "missing_reply_and_wrapper"},
    )
    bot_user = dict(_records(h, OwnerMarkerRecord)[0][0]["user"])
    app_id = _records(h, OwnerMarkerRecord)[0][0]["performed_via_github_app"]["id"]
    if case == "wrapper_review_body":
        h.pr.reviews[-1]["body"] = "Competing review text."
    elif case == "wrapper_review_extra_comment":
        h.pr.review_comments.append(
            {
                "id": 999001,
                "in_reply_to_id": 501,
                "pull_request_review_id": 9201,
                "commit_id": HELD,
                "body": "Unaccounted comment sharing wrapper review id.",
                "user": dict(bot_user),
                "performed_via_github_app": {"id": app_id},
            }
        )
    elif case == "stray_review_comment":
        h.pr.review_comments.append(
            {
                "id": 999002,
                "in_reply_to_id": 501,
                "pull_request_review_id": 9299,
                "commit_id": HELD,
                "body": "Stray app comment on held head.",
                "user": dict(bot_user),
                "performed_via_github_app": {"id": app_id},
            }
        )
    elif case == "unverified_command_reply_wrapper":
        h.pr.review_comments.append(
            {
                "id": 999003,
                "in_reply_to_id": 501,
                "pull_request_review_id": 9298,
                "commit_id": HELD,
                "body": f"Recorded.\n\n<!-- reviewsensei:command-reply op={cmd_op} -->",
                "user": dict(bot_user),
                "performed_via_github_app": {"id": app_id},
            }
        )
        h.pr.reviews.append(
            {
                "id": 9298,
                "commit_id": HELD,
                "state": "COMMENTED",
                "body": "",
                "user": dict(bot_user),
                "performed_via_github_app": {"id": app_id},
            }
        )
    _held(h, SETUP)
    _assert_blocked(h)


def _seed_issue_reply(
    h,
    head,
    *,
    reply_source_id,
    effect_id,
    provider_calls=1,
    include_comment=True,
    tamper_body=False,
    wrong_app_id=False,
):
    gen = h.store.generation + 1
    epoch = h.store.lease_epoch + 1
    reply_op = (
        f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:issue_reply:{reply_source_id}"
    )
    _append_owner_and_sync(h, op_id=reply_op, head=head, gen=gen, epoch=epoch)
    bot_user = dict(_records(h, OwnerMarkerRecord)[0][0]["user"])
    app_id = _records(h, OwnerMarkerRecord)[0][0]["performed_via_github_app"]["id"]
    payload = (
        {
            "schema": "reviewsensei:v6:mention-reply:v1",
            "kind": "issue_reply",
            "source_id": reply_source_id,
            "body": "Verified issue reply against current head.",
            "provider_calls": provider_calls,
        },
    )
    digest = canonical_sha256(payload)
    result_rec = UnresolvedResultRecord(
        record_id=f"result:{reply_op}:{head[:12]}:{'d' * 12}",
        operation_id=reply_op,
        pr_head_sha=head,
        payload_sha256=digest,
        findings_payload=payload,
        required_evidence_digests=(f"v6:base:{h.pr.base_sha}",),
    )
    h.pr.add_comment(format_v6_record_comment(result_rec))
    target = f"/repos/{h.slug}/issues/{workflow.PR_NUMBER}/comments"
    reply_body = (
        "Verified issue reply against current head.\n\n"
        f"<!-- reviewsensei:v6:effect op={reply_op} sha256={digest} -->"
    )
    intent_rec = WriteIntentRecord(
        record_id=f"intent:{reply_op}:{epoch}",
        operation_id=reply_op,
        pr_head_sha=head,
        effect_kind="issue_reply",
        target_location=target,
        target_digest=canonical_sha256({"body": reply_body}),
        payload_sha256=digest,
        writer_epoch=epoch,
        generation=gen,
    )
    h.pr.add_comment(format_v6_record_comment(intent_rec))
    receipt_rec = CompletionReceiptRecord(
        record_id=f"receipt:{reply_op}:{epoch}",
        operation_id=reply_op,
        payload_sha256=digest,
        github_effect_id=effect_id,
        writer_epoch=epoch,
        completed_at="2025-11-29T01:33:20Z",
    )
    h.pr.add_comment(format_v6_record_comment(receipt_rec))
    if include_comment:
        h.pr.comments.append(
            {
                "id": effect_id,
                "body": ("Tampered reply body." if tamper_body else reply_body),
                "html_url": f"https://github.com/{h.slug}/pull/{workflow.PR_NUMBER}#issuecomment-{effect_id}",
                "user": dict(bot_user),
                "performed_via_github_app": {
                    "id": app_id + 1 if wrong_app_id else app_id
                },
            }
        )
    return reply_op


@pytest.mark.parametrize(
    "case",
    ["valid", "missing_comment", "tampered_body", "wrong_app_id"],
)
def test_preplan_hold_issue_reply_native_readback(hosted, case):
    h = hosted
    assert _run(h, "a" * 40, blocking=True)[0] == 0
    _seed_issue_reply(
        h,
        HELD,
        reply_source_id=501,
        effect_id=7501,
        include_comment=case != "missing_comment",
        tamper_body=case == "tampered_body",
        wrong_app_id=case == "wrong_app_id",
    )
    _held(h, SETUP)
    if case == "valid":
        rc, result, prepared, calls = _run(h, NEW)
        assert (rc, result["status"], prepared, calls) == (
            0,
            "completed",
            1,
            1,
        ), result
        assert result["generation"] == 4
        assert h.store.state == "IDLE" and result["lease_released"]
    else:
        _assert_blocked(h)


@pytest.mark.parametrize("reply_kind", ["inline_reply", "issue_reply"])
def test_preplan_hold_rejects_duplicate_reply_effect_ids(hosted, reply_kind):
    h = hosted
    assert _run(h, "a" * 40, blocking=True)[0] == 0
    shared_effect_id = 7601
    if reply_kind == "inline_reply":
        _seed_command_and_inline_reply(
            h,
            HELD,
            command_id=601,
            reply_source_id=602,
            wrapper_review_id=9601,
            reply_comment_id=shared_effect_id,
            include_inline_comment=False,
            include_wrapper_review=False,
        )
        _seed_command_and_inline_reply(
            h,
            HELD,
            command_id=603,
            reply_source_id=604,
            wrapper_review_id=9602,
            reply_comment_id=shared_effect_id,
        )
    else:
        _seed_issue_reply(
            h,
            HELD,
            reply_source_id=601,
            effect_id=shared_effect_id,
            include_comment=False,
        )
        _seed_issue_reply(
            h,
            HELD,
            reply_source_id=602,
            effect_id=shared_effect_id,
            include_comment=True,
        )
    _held(h, SETUP)
    _assert_blocked(h)


@pytest.mark.parametrize("case", ["reply_and_wrapper", "reply_only", "wrapper_only"])
def test_preplan_hold_rejects_unreceipted_reply_on_older_thread(hosted, case):
    h = hosted
    old = "a" * 40
    assert _run(h, old, blocking=True)[0] == 0
    _held(h, SETUP)
    bot_user = dict(_records(h, OwnerMarkerRecord)[0][0]["user"])
    app_id = _records(h, OwnerMarkerRecord)[0][0]["performed_via_github_app"]["id"]
    if case in {"reply_and_wrapper", "reply_only"}:
        h.pr.review_comments.append(
            {
                "id": 9802,
                "in_reply_to_id": 501,
                "pull_request_review_id": 9801,
                "commit_id": old,
                "body": "Late unreceipted reply on older thread.",
                "user": dict(bot_user),
                "performed_via_github_app": {"id": app_id},
            }
        )
    if case in {"reply_and_wrapper", "wrapper_only"}:
        h.pr.reviews.append(
            {
                "id": 9801,
                "commit_id": old,
                "state": "COMMENTED",
                "body": "",
                "user": dict(bot_user),
                "performed_via_github_app": {"id": app_id},
            }
        )
    _assert_blocked(h)


@pytest.mark.parametrize("same_effect_id", [True, False])
def test_preplan_hold_rejects_mismatched_check_effect_id_on_other_head(
    hosted, same_effect_id
):
    h = hosted
    old = "a" * 40
    assert _run(h, old, blocking=True)[0] == 0
    check_op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:{old}:check"
    orig_receipt = next(
        rec
        for _row, rec in _records(h, CompletionReceiptRecord)
        if rec.operation_id == check_op
    )
    gen = h.store.generation + 1
    epoch = h.store.lease_epoch + 1
    cmd_op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:command:701"
    _append_owner_and_sync(h, op_id=cmd_op, head=old, gen=gen, epoch=epoch)
    bot_user = dict(_records(h, OwnerMarkerRecord)[0][0]["user"])
    state_rec = MaintainerStateRecord(
        record_id=f"maintainer-state:{cmd_op}:{'f' * 12}",
        operation_id=cmd_op,
        pr_head_sha=old,
        paused=False,
        dispositions=(),
        actor=bot_user["login"],
        updated_at="2025-11-29T01:33:20Z",
    )
    h.pr.add_comment(format_v6_record_comment(state_rec))
    target = f"/repos/{h.slug}/check-runs"
    chk_intent = WriteIntentRecord(
        record_id=f"intent:{check_op}:{epoch}",
        operation_id=check_op,
        pr_head_sha=old,
        effect_kind="check_run",
        target_location=target,
        target_digest=canonical_sha256({"target": target}),
        payload_sha256=orig_receipt.payload_sha256,
        writer_epoch=epoch,
        generation=gen,
    )
    h.pr.add_comment(format_v6_record_comment(chk_intent))
    chk_receipt = CompletionReceiptRecord(
        record_id=f"receipt:{check_op}:{epoch}",
        operation_id=check_op,
        payload_sha256=orig_receipt.payload_sha256,
        github_effect_id=(
            orig_receipt.github_effect_id
            if same_effect_id
            else orig_receipt.github_effect_id + 1
        ),
        writer_epoch=epoch,
        completed_at="2025-11-29T01:33:20Z",
    )
    h.pr.add_comment(format_v6_record_comment(chk_receipt))
    _held(h, SETUP)
    if same_effect_id:
        rc, result, prepared, calls = _run(h, NEW)
        assert (rc, result["status"], prepared, calls) == (
            0,
            "completed",
            1,
            1,
        ), result
        assert result["generation"] == 4
        assert h.store.state == "IDLE" and result["lease_released"]
    else:
        _assert_blocked(h)


@pytest.mark.parametrize("case", ["wrong_review_head", "missing_review"])
def test_preplan_hold_verifies_historical_review_head_and_presence(hosted, case):
    h = hosted
    old = "a" * 40
    assert _run(h, old, blocking=True)[0] == 0
    rev_id = h.pr.reviews[0]["id"]
    bot_user = dict(_records(h, OwnerMarkerRecord)[0][0]["user"])
    app_id = _records(h, OwnerMarkerRecord)[0][0]["performed_via_github_app"]["id"]
    h.pr.review_comments.append(
        {
            "id": 9810,
            "in_reply_to_id": None,
            "pull_request_review_id": rev_id,
            "commit_id": old,
            "body": "Inline comment on historical published review.",
            "user": dict(bot_user),
            "performed_via_github_app": {"id": app_id},
        }
    )
    if case == "wrong_review_head":
        h.pr.reviews[0]["commit_id"] = "b" * 40
    elif case == "missing_review":
        h.pr.reviews.pop(0)
    _held(h, SETUP)
    _assert_blocked(h)


def _seed_command_reply(
    h,
    head,
    *,
    command_id,
    effect_kind,
    effect_id,
    root_id=501,
    wrapper_review_id=9301,
    omit_app_on_inline=False,
    include_receipt=True,
    include_comment=True,
    tamper_body=False,
    wrong_parent_thread=False,
    wrong_target_location=False,
    wrong_app_id=False,
    wrong_bot_user=False,
    receipt_after_hold=False,
):
    gen = h.store.generation + 1
    epoch = h.store.lease_epoch + 1
    cmd_op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:command:{command_id}"
    _append_owner_and_sync(h, op_id=cmd_op, head=head, gen=gen, epoch=epoch)
    bot_user = dict(_records(h, OwnerMarkerRecord)[0][0]["user"])
    app_id = _records(h, OwnerMarkerRecord)[0][0]["performed_via_github_app"]["id"]
    state_rec = MaintainerStateRecord(
        record_id=f"maintainer-state:{cmd_op}:{'a' * 12}",
        operation_id=cmd_op,
        pr_head_sha=head,
        paused=False,
        dispositions=(),
        actor=bot_user["login"],
        updated_at="2025-11-29T01:33:20Z",
    )
    h.pr.add_comment(format_v6_record_comment(state_rec))
    reply_marker = f"<!-- reviewsensei:command-reply op={cmd_op} -->"
    raw_body = f"Recorded.\n\n{reply_marker}"
    if effect_kind == "inline_reply":
        target = (
            f"/repos/{h.slug}/pulls/{workflow.PR_NUMBER}/comments/{root_id + 99}/replies"
            if wrong_target_location
            else f"/repos/{h.slug}/pulls/{workflow.PR_NUMBER}/comments/{root_id}/replies"
        )
    else:
        target = (
            f"/repos/{h.slug}/issues/{workflow.PR_NUMBER + 1}/comments"
            if wrong_target_location
            else f"/repos/{h.slug}/issues/{workflow.PR_NUMBER}/comments"
        )
    payload = {
        "schema": "reviewsensei:v6:command-reply:v1",
        "kind": effect_kind,
        "source_id": command_id,
        "root_id": root_id if effect_kind == "inline_reply" else None,
        "pr_head_sha": head,
        "target_location": target,
        "body": raw_body,
    }
    digest = canonical_sha256(payload)
    reply_body = (
        f"{raw_body}\n\n<!-- reviewsensei:v6:effect op={cmd_op} sha256={digest} -->"
    )
    intent_rec = WriteIntentRecord(
        record_id=f"intent:{cmd_op}:{epoch}",
        operation_id=cmd_op,
        pr_head_sha=head,
        effect_kind=effect_kind,
        target_location=target,
        target_digest=canonical_sha256({"body": reply_body}),
        payload_sha256=digest,
        writer_epoch=epoch,
        generation=gen,
    )
    h.pr.add_comment(format_v6_record_comment(intent_rec))
    receipt_rec = CompletionReceiptRecord(
        record_id=f"receipt:{cmd_op}:{epoch}",
        operation_id=cmd_op,
        payload_sha256=digest,
        github_effect_id=effect_id,
        writer_epoch=epoch,
        completed_at="2025-11-29T01:33:20Z",
    )
    if include_receipt and not receipt_after_hold:
        h.pr.add_comment(format_v6_record_comment(receipt_rec))
    if include_comment:
        author = dict(bot_user)
        if wrong_bot_user:
            author["id"] = bot_user["id"] + 1
        comment_body = "Tampered command reply." if tamper_body else reply_body
        if effect_kind == "inline_reply":
            comment_row = {
                "id": effect_id,
                "in_reply_to_id": root_id + 1 if wrong_parent_thread else root_id,
                "pull_request_review_id": wrapper_review_id,
                "commit_id": head,
                "pull_request_url": f"https://api.github.com/repos/{h.slug}/pulls/{workflow.PR_NUMBER}",
                "body": comment_body,
                "user": author,
            }
            if not omit_app_on_inline:
                comment_row["performed_via_github_app"] = {
                    "id": app_id + 1 if wrong_app_id else app_id
                }
            h.pr.review_comments.append(comment_row)
            h.pr.reviews.append(
                {
                    "id": wrapper_review_id,
                    "commit_id": head,
                    "state": "COMMENTED",
                    "body": "",
                    "user": dict(bot_user),
                    "performed_via_github_app": {"id": app_id},
                }
            )
        else:
            h.pr.comments.append(
                {
                    "id": effect_id,
                    "body": comment_body,
                    "html_url": f"https://github.com/{h.slug}/pull/{workflow.PR_NUMBER}#issuecomment-{effect_id}",
                    "user": author,
                    "performed_via_github_app": {
                        "id": app_id + 1 if wrong_app_id else app_id
                    },
                }
            )
    return cmd_op, receipt_rec


@pytest.mark.parametrize(
    "effect_kind,omit_app_on_inline",
    [
        ("inline_reply", False),
        ("inline_reply", True),
        ("issue_reply", False),
    ],
)
def test_preplan_hold_recovers_after_receipted_command_reply(
    hosted, effect_kind, omit_app_on_inline
):
    h = hosted
    assert _run(h, "a" * 40, blocking=True)[0] == 0
    _seed_command_reply(
        h,
        HELD,
        command_id=801,
        effect_kind=effect_kind,
        effect_id=7801,
        omit_app_on_inline=omit_app_on_inline,
    )
    _held(h, SETUP)
    rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert result["generation"] == 4
    assert h.store.state == "IDLE" and result["lease_released"]


@pytest.mark.parametrize(
    "effect_kind,case",
    [
        ("inline_reply", "missing_receipt"),
        ("inline_reply", "missing_comment"),
        ("inline_reply", "tampered_body"),
        ("inline_reply", "wrong_parent_thread"),
        ("inline_reply", "wrong_target_location"),
        ("inline_reply", "wrong_bot_user"),
        ("inline_reply", "duplicate_effect_id"),
        ("inline_reply", "late_receipt_after_hold"),
        ("issue_reply", "missing_receipt"),
        ("issue_reply", "missing_comment"),
        ("issue_reply", "tampered_body"),
        ("issue_reply", "wrong_target_location"),
        ("issue_reply", "wrong_app_id"),
        ("issue_reply", "duplicate_effect_id"),
        ("issue_reply", "late_receipt_after_hold"),
    ],
)
def test_preplan_hold_rejects_invalid_receipted_command_reply(
    hosted, effect_kind, case
):
    h = hosted
    assert _run(h, "a" * 40, blocking=True)[0] == 0
    if case == "duplicate_effect_id":
        _seed_command_reply(
            h,
            HELD,
            command_id=810,
            effect_kind=effect_kind,
            effect_id=7810,
            wrapper_review_id=9810,
            include_comment=False,
        )
        _seed_command_reply(
            h,
            HELD,
            command_id=811,
            effect_kind=effect_kind,
            effect_id=7810,
            wrapper_review_id=9811,
            include_comment=True,
        )
        _held(h, SETUP)
        _assert_blocked(h)
        return
    _cmd_op, receipt_rec = _seed_command_reply(
        h,
        HELD,
        command_id=812,
        effect_kind=effect_kind,
        effect_id=7812,
        omit_app_on_inline=case == "wrong_bot_user",
        include_receipt=case != "missing_receipt",
        include_comment=case != "missing_comment",
        tamper_body=case == "tampered_body",
        wrong_parent_thread=case == "wrong_parent_thread",
        wrong_target_location=case == "wrong_target_location",
        wrong_app_id=case == "wrong_app_id",
        wrong_bot_user=case == "wrong_bot_user",
        receipt_after_hold=case == "late_receipt_after_hold",
    )
    _held(h, SETUP)
    if case == "late_receipt_after_hold":
        # Place the receipt after the hold comment so ordering fails closed.
        h.pr.add_comment(format_v6_record_comment(receipt_rec))
    _assert_blocked(h)


def test_preplan_hold_rejects_legacy_unreceipted_other_head_command_reply(hosted):
    h = hosted
    old = "a" * 40
    assert _run(h, old, blocking=True)[0] == 0
    gen = h.store.generation + 1
    epoch = h.store.lease_epoch + 1
    cmd_op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:command:820"
    _append_owner_and_sync(h, op_id=cmd_op, head=old, gen=gen, epoch=epoch)
    bot_user = dict(_records(h, OwnerMarkerRecord)[0][0]["user"])
    app_id = _records(h, OwnerMarkerRecord)[0][0]["performed_via_github_app"]["id"]
    state_rec = MaintainerStateRecord(
        record_id=f"maintainer-state:{cmd_op}:{'b' * 12}",
        operation_id=cmd_op,
        pr_head_sha=old,
        paused=False,
        dispositions=(),
        actor=bot_user["login"],
        updated_at="2025-11-29T01:33:20Z",
    )
    h.pr.add_comment(format_v6_record_comment(state_rec))
    # Human parent comment + legacy unreceipted command-reply ack and empty wrapper review.
    h.pr.review_comments.append(
        {
            "id": 820,
            "in_reply_to_id": 501,
            "pull_request_review_id": 1001,
            "commit_id": old,
            "body": "@reviewsensei override RS-14D99D acceptable risk",
            "user": {"id": 4242, "login": "maintainer", "type": "User"},
        }
    )
    h.pr.review_comments.append(
        {
            "id": 821,
            "in_reply_to_id": 501,
            "pull_request_review_id": 9821,
            "commit_id": old,
            "created_at": "2025-11-29T01:33:21Z",
            "body": f"Recorded.\n\n<!-- reviewsensei:command-reply op={cmd_op} -->",
            "user": dict(bot_user),
            "performed_via_github_app": {"id": app_id},
        }
    )
    h.pr.reviews.append(
        {
            "id": 9821,
            "commit_id": old,
            "state": "COMMENTED",
            "submitted_at": "2025-11-29T01:33:21Z",
            "body": "",
            "user": dict(bot_user),
            "performed_via_github_app": {"id": app_id},
        }
    )
    _held(h, SETUP)
    _assert_blocked(h)


@pytest.mark.parametrize("case", ["orphan_receipt", "extra_receipt_other_epoch"])
def test_preplan_hold_rejects_orphan_or_extra_command_receipt(hosted, case):
    h = hosted
    assert _run(h, "a" * 40, blocking=True)[0] == 0
    if case == "orphan_receipt":
        gen = h.store.generation + 1
        epoch = h.store.lease_epoch + 1
        cmd_op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:command:830"
        _append_owner_and_sync(h, op_id=cmd_op, head=HELD, gen=gen, epoch=epoch)
        bot_user = dict(_records(h, OwnerMarkerRecord)[0][0]["user"])
        state_rec = MaintainerStateRecord(
            record_id=f"maintainer-state:{cmd_op}:{'c' * 12}",
            operation_id=cmd_op,
            pr_head_sha=HELD,
            paused=False,
            dispositions=(),
            actor=bot_user["login"],
            updated_at="2025-11-29T01:33:20Z",
        )
        h.pr.add_comment(format_v6_record_comment(state_rec))
        h.pr.add_comment(
            format_v6_record_comment(
                CompletionReceiptRecord(
                    record_id=f"receipt:{cmd_op}:{epoch}",
                    operation_id=cmd_op,
                    payload_sha256="d" * 64,
                    github_effect_id=7830,
                    writer_epoch=epoch,
                    completed_at="2025-11-29T01:33:20Z",
                )
            )
        )
    else:
        cmd_op, receipt_rec = _seed_command_reply(
            h,
            HELD,
            command_id=831,
            effect_kind="issue_reply",
            effect_id=7831,
        )
        extra_epoch = receipt_rec.writer_epoch + 99
        h.pr.add_comment(
            format_v6_record_comment(
                CompletionReceiptRecord(
                    record_id=f"receipt:{cmd_op}:{extra_epoch}",
                    operation_id=cmd_op,
                    payload_sha256=receipt_rec.payload_sha256,
                    github_effect_id=7832,
                    writer_epoch=extra_epoch,
                    completed_at="2025-11-29T01:33:21Z",
                )
            )
        )
    _held(h, SETUP)
    _assert_blocked(h)


def _seed_aborted_check_only_gen(
    h,
    *,
    head=HELD,
    include_proof=True,
    proof_kind="pre_dispatch_terminal_abort",
    proof_payload_sha256=None,
    proof_generation=None,
    proof_head_sha=None,
    proof_operation_id=None,
    proof_slot_key=None,
    non_app_proof=False,
    include_receipt=False,
    include_native_check=False,
):
    assert _run(h, "a" * 40)[0] == 0
    gen = h.store.generation + 1
    epoch = h.store.lease_epoch + 1
    slot_key = h.store.slot_key
    owner_op = (
        f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:{head[:12]}:pr_review_publish"
    )
    check_op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:{head}:check"
    _append_owner_and_sync(h, op_id=owner_op, head=head, gen=gen, epoch=epoch)
    owner_row = _records(h, OwnerMarkerRecord)[-1][0]
    bot_user = dict(owner_row["user"])
    app_id = owner_row["performed_via_github_app"]["id"]
    payload_sha = "c" * 64
    tag = f"<!-- reviewsensei:v6:effect op={check_op} sha256={payload_sha} -->"
    check_projection = {
        "name": "ReviewSensei",
        "head_sha": head,
        "status": "completed",
        "conclusion": "action_required",
        "output": {
            "title": "ReviewSensei",
            "summary": "pre-dispatch aborted",
            "text": tag,
        },
    }
    intent_rec = WriteIntentRecord(
        record_id=f"intent:{check_op}:{epoch}",
        operation_id=check_op,
        pr_head_sha=head,
        effect_kind="check_run",
        target_location=f"/repos/{h.slug}/check-runs",
        target_digest=canonical_sha256(check_projection),
        payload_sha256=payload_sha,
        writer_epoch=epoch,
        generation=gen,
    )
    intent_row = h.pr.add_comment(format_v6_record_comment(intent_rec))
    proof_row = None
    if include_proof:
        proof_rec = NonSubmissionProofRecord(
            record_id=f"non-submission:{check_op}:{gen}:{epoch}",
            slot_key=proof_slot_key or slot_key,
            generation=gen if proof_generation is None else proof_generation,
            operation_id=proof_operation_id or check_op,
            pr_head_sha=proof_head_sha or head,
            proof_kind=proof_kind,
            payload_sha256=proof_payload_sha256 or payload_sha,
            recorded_at="2025-11-29T01:33:21Z",
            http_status=None if proof_kind == "pre_dispatch_terminal_abort" else 422,
            diagnostic="check_pre_dispatch_aborted",
        )
        proof_row = h.pr.add_comment(format_v6_record_comment(proof_rec))
        if non_app_proof:
            proof_row["user"] = {"login": "external-user", "id": 999999, "type": "User"}
            proof_row.pop("performed_via_github_app", None)
    if include_receipt:
        h.pr.add_comment(
            format_v6_record_comment(
                CompletionReceiptRecord(
                    record_id=f"receipt:{check_op}:{epoch}",
                    operation_id=check_op,
                    writer_epoch=epoch,
                    github_effect_id=5555,
                    payload_sha256=payload_sha,
                    completed_at="2025-11-29T01:33:22Z",
                )
            )
        )
    if include_native_check:
        h.pr.check_runs.append(
            {
                **check_projection,
                "id": 5555,
                "app": {"id": app_id},
            }
        )
    h.store.state = "RECONCILING"
    h.store.token_cleared = True
    h.store.last_reason_code = "v6_lease_hold"
    h.store.calls.clear()
    return gen, owner_row, intent_row, proof_row, bot_user, app_id, check_op


@contextmanager
def _serve_check_suites(
    h,
    *,
    head=HELD,
    app_id,
    suites=None,
    suite_runs_by_id=None,
    suites_response=None,
    runs_response_by_id=None,
    hide_commit_check_runs=False,
):
    send = h.pr.handle_wf
    requested_paths: list[str] = []
    if suites is None:
        suites = [
            {
                "id": 7001,
                "head_sha": head,
                "app": {"id": app_id},
            }
        ]
    if suite_runs_by_id is None:
        suite_runs_by_id = {
            7001: [
                {
                    **dict(cr),
                    "external_id": cr.get("external_id"),
                    "check_suite": {"id": 7001},
                }
                for cr in h.pr.check_runs
                if cr.get("head_sha") == head
            ]
        }

    def handle(call):
        path = call["path"]
        requested_paths.append(path)
        base = path.split("?", 1)[0]
        if (
            call["method"] == "GET"
            and base == f"/repos/{h.slug}/commits/{head}/check-suites"
        ):
            if suites_response is not None:
                return (
                    suites_response(path)
                    if callable(suites_response)
                    else suites_response
                )
            return (
                200,
                {"X-RateLimit-Remaining": "999"},
                {"total_count": len(suites), "check_suites": suites},
            )
        if (
            call["method"] == "GET"
            and base.startswith(f"/repos/{h.slug}/check-suites/")
            and base.endswith("/check-runs")
        ):
            sid = int(base.split("/")[-2])
            if runs_response_by_id and sid in runs_response_by_id:
                resp = runs_response_by_id[sid]
                return resp(path) if callable(resp) else resp
            runs = list(suite_runs_by_id.get(sid, ()))
            return (
                200,
                {"X-RateLimit-Remaining": "999"},
                {"total_count": len(runs), "check_runs": runs},
            )
        if (
            hide_commit_check_runs
            and call["method"] == "GET"
            and base == f"/repos/{h.slug}/commits/{head}/check-runs"
        ):
            return (
                200,
                {"X-RateLimit-Remaining": "999"},
                {"total_count": 0, "check_runs": []},
            )
        return send(call)

    with patch.object(h.pr, "handle_wf", side_effect=handle):
        yield requested_paths


@pytest.mark.parametrize("suite_count", [0, 1])
def test_proven_check_pre_dispatch_abort_bypasses_missing_inventory_hold(
    hosted, suite_count
):
    h = hosted
    gen, owner_row, intent_row, proof_row, _, app_id, check_op = (
        _seed_aborted_check_only_gen(h)
    )
    old_ledger = deepcopy(h.pr.comments)
    suites = (
        []
        if suite_count == 0
        else [{"id": 7001, "head_sha": HELD, "app": {"id": app_id}}]
    )
    with _serve_check_suites(h, app_id=app_id, suites=suites) as paths:
        rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert result["generation"] == gen + 1
    assert h.pr.comments[: len(old_ledger)] == old_ledger
    assert any(f"/commits/{HELD}/check-suites?app_id={app_id}" in p for p in paths)
    assert not any(f"/commits/{HELD}/check-runs" in p for p in paths)
    writes = [(r, b) for r, b in h.store.calls if not r.endswith("/status")]
    assert writes[0][0].endswith("/complete-reconcile")
    assert writes[0][1]["reconciliation_outcome"] == "proved_not_submitted"
    assert writes[0][1]["reconciliation_evidence"] == {
        "old_generation": gen,
        "old_owner_comment_id": owner_row["id"],
        "intent_resolutions": [
            {
                "operation_id": check_op,
                "intent_comment_id": intent_row["id"],
                "proof_comment_id": proof_row["id"],
                "resolution": "proved_not_submitted",
            }
        ],
    }
    assert writes[1][0].endswith("/acquire") and writes[1][1]["head_sha"] == NEW


@pytest.mark.parametrize(
    "case",
    [
        "missing_proof",
        "wrong_proof_kind",
        "payload_sha256_mismatch",
        "generation_mismatch",
        "pr_head_sha_mismatch",
        "operation_id_mismatch",
        "slot_key_mismatch",
        "non_app_authored",
        "receipt_exists",
        "native_check_exists",
        "proof_before_intent",
    ],
)
def test_missing_inventory_hold_preserved_without_strict_pre_dispatch_abort_proof(
    hosted, case
):
    h = hosted
    kwargs = {}
    if case == "missing_proof":
        kwargs["include_proof"] = False
    elif case == "wrong_proof_kind":
        kwargs["proof_kind"] = "definitive_github_rejection"
    elif case == "payload_sha256_mismatch":
        kwargs["proof_payload_sha256"] = "0" * 64
    elif case == "generation_mismatch":
        kwargs["proof_generation"] = 1
    elif case == "pr_head_sha_mismatch":
        kwargs["proof_head_sha"] = "1" * 40
    elif case == "operation_id_mismatch":
        kwargs["proof_operation_id"] = (
            f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:{HELD}:other"
        )
    elif case == "slot_key_mismatch":
        kwargs["proof_slot_key"] = (
            f"v6-pr:github.com:1:2:{workflow.REPO_ID}:{workflow.PR_NUMBER + 1}"
        )
    elif case == "non_app_authored":
        kwargs["non_app_proof"] = True
    elif case == "receipt_exists":
        kwargs["include_receipt"] = True
    elif case == "native_check_exists":
        kwargs["include_native_check"] = True

    gen, _, intent_row, proof_row, _, app_id, _ = _seed_aborted_check_only_gen(
        h, **kwargs
    )
    if case == "proof_before_intent":
        assert proof_row is not None
        intent_row["body"], proof_row["body"] = proof_row["body"], intent_row["body"]
    before = deepcopy((h.pr.comments, h.pr.check_runs, h.pr.reviews))
    observed = []
    orig = V6RecoveryEngine.reconcile_takeover_read_only

    def record_takeover(self, *args, **kw):
        res = orig(self, *args, **kw)
        observed.append(res)
        return res

    with (
        _serve_check_suites(h, app_id=app_id),
        patch.object(
            V6RecoveryEngine, "reconcile_takeover_read_only", new=record_takeover
        ),
    ):
        rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    assert result["diagnostic"] == "unresolved_durable_hold"
    assert len(observed) == 1
    assert observed[0].blocker == "unresolved_durable_hold"
    assert observed[0].missing_evidence == ("inventory_hold_witness",)
    assert h.store.generation == gen
    assert (h.pr.comments, h.pr.check_runs, h.pr.reviews) == before


@pytest.mark.parametrize(
    "case",
    [
        "suites_missing_key",
        "suites_non_object_entry",
        "runs_missing_key",
        "runs_non_object_entry",
        "runs_total_mismatch",
        "runs_bad_entry_shape",
        "runs_missing_output",
        "runs_missing_output_title",
        "runs_missing_output_text",
        "runs_missing_output_summary",
        "runs_missing_name",
        "runs_missing_status",
        "runs_missing_conclusion",
        "runs_missing_external_id",
        "runs_unknown_status",
        "runs_completed_null_conclusion",
        "runs_in_progress_with_conclusion",
        "runs_wrong_app_id",
        "runs_wrong_head_sha",
        "runs_missing_check_suite",
        "runs_wrong_suite_id",
        "suites_at_1000_bound",
        "suites_total_mismatch",
        "suites_http_error",
        "suite_contains_matching_run",
        "suite_wrong_app_id",
        "suite_wrong_head_sha",
        "suite_pagination_leaves_scope",
        "runs_pagination_extra_filter",
        "runs_pagination_duplicate_param",
    ],
)
def test_missing_inventory_hold_preserved_on_malformed_or_incomplete_suite_scan(
    hosted, case
):
    h = hosted
    gen, _, intent_row, _, _, app_id, check_op = _seed_aborted_check_only_gen(h)
    headers = {"X-RateLimit-Remaining": "999"}
    serve_kwargs: dict[str, object] = {"app_id": app_id}
    valid_run_stub = {
        "id": 1,
        "name": "OtherCheck",
        "external_id": None,
        "status": "completed",
        "conclusion": "success",
        "head_sha": HELD,
        "app": {"id": app_id},
        "check_suite": {"id": 7001},
        "output": {"title": "Other", "summary": "ok", "text": "ok"},
    }
    if case == "suites_missing_key":
        serve_kwargs["suites_response"] = (200, headers, {})
    elif case == "suites_non_object_entry":
        serve_kwargs["suites_response"] = (
            200,
            headers,
            {"total_count": 1, "check_suites": ["bad"]},
        )
    elif case == "runs_missing_key":
        serve_kwargs["runs_response_by_id"] = {7001: (200, headers, {"total_count": 0})}
    elif case == "runs_non_object_entry":
        serve_kwargs["runs_response_by_id"] = {
            7001: (200, headers, {"total_count": 1, "check_runs": [123]})
        }
    elif case == "runs_total_mismatch":
        serve_kwargs["runs_response_by_id"] = {
            7001: (200, headers, {"total_count": 1, "check_runs": []})
        }
    elif case == "runs_bad_entry_shape":
        serve_kwargs["runs_response_by_id"] = {
            7001: (
                200,
                headers,
                {"total_count": 1, "check_runs": [{**valid_run_stub, "output": "bad"}]},
            )
        }
    elif case == "runs_missing_output":
        bad_run = {k: v for k, v in valid_run_stub.items() if k != "output"}
        serve_kwargs["runs_response_by_id"] = {
            7001: (200, headers, {"total_count": 1, "check_runs": [bad_run]})
        }
    elif case == "runs_missing_output_title":
        serve_kwargs["runs_response_by_id"] = {
            7001: (
                200,
                headers,
                {
                    "total_count": 1,
                    "check_runs": [
                        {**valid_run_stub, "output": {"summary": "ok", "text": "ok"}}
                    ],
                },
            )
        }
    elif case == "runs_missing_output_text":
        serve_kwargs["runs_response_by_id"] = {
            7001: (
                200,
                headers,
                {
                    "total_count": 1,
                    "check_runs": [
                        {
                            **valid_run_stub,
                            "output": {"title": "Other", "summary": "ok"},
                        }
                    ],
                },
            )
        }
    elif case == "runs_missing_output_summary":
        serve_kwargs["runs_response_by_id"] = {
            7001: (
                200,
                headers,
                {
                    "total_count": 1,
                    "check_runs": [
                        {**valid_run_stub, "output": {"title": "Other", "text": "ok"}}
                    ],
                },
            )
        }
    elif case in {
        "runs_missing_name",
        "runs_missing_status",
        "runs_missing_conclusion",
        "runs_missing_external_id",
    }:
        missing_key = case.removeprefix("runs_missing_")
        bad_run = {k: v for k, v in valid_run_stub.items() if k != missing_key}
        serve_kwargs["runs_response_by_id"] = {
            7001: (200, headers, {"total_count": 1, "check_runs": [bad_run]})
        }
    elif case == "runs_unknown_status":
        serve_kwargs["runs_response_by_id"] = {
            7001: (
                200,
                headers,
                {
                    "total_count": 1,
                    "check_runs": [{**valid_run_stub, "status": "bogus"}],
                },
            )
        }
    elif case == "runs_completed_null_conclusion":
        serve_kwargs["runs_response_by_id"] = {
            7001: (
                200,
                headers,
                {
                    "total_count": 1,
                    "check_runs": [
                        {**valid_run_stub, "status": "completed", "conclusion": None}
                    ],
                },
            )
        }
    elif case == "runs_in_progress_with_conclusion":
        serve_kwargs["runs_response_by_id"] = {
            7001: (
                200,
                headers,
                {
                    "total_count": 1,
                    "check_runs": [
                        {
                            **valid_run_stub,
                            "status": "in_progress",
                            "conclusion": "success",
                        }
                    ],
                },
            )
        }
    elif case == "runs_wrong_app_id":
        serve_kwargs["runs_response_by_id"] = {
            7001: (
                200,
                headers,
                {
                    "total_count": 1,
                    "check_runs": [{**valid_run_stub, "app": {"id": app_id + 1}}],
                },
            )
        }
    elif case == "runs_wrong_head_sha":
        serve_kwargs["runs_response_by_id"] = {
            7001: (
                200,
                headers,
                {"total_count": 1, "check_runs": [{**valid_run_stub, "head_sha": NEW}]},
            )
        }
    elif case == "runs_missing_check_suite":
        bad_run = {k: v for k, v in valid_run_stub.items() if k != "check_suite"}
        serve_kwargs["runs_response_by_id"] = {
            7001: (200, headers, {"total_count": 1, "check_runs": [bad_run]})
        }
    elif case == "runs_wrong_suite_id":
        serve_kwargs["runs_response_by_id"] = {
            7001: (
                200,
                headers,
                {
                    "total_count": 1,
                    "check_runs": [{**valid_run_stub, "check_suite": {"id": 9999}}],
                },
            )
        }
    elif case == "suites_at_1000_bound":
        serve_kwargs["suites_response"] = (
            200,
            headers,
            {
                "total_count": 1000,
                "check_suites": [{"id": 7001, "head_sha": HELD, "app": {"id": app_id}}],
            },
        )
    elif case == "suites_total_mismatch":
        serve_kwargs["suites_response"] = (
            200,
            headers,
            {
                "total_count": 2,
                "check_suites": [{"id": 7001, "head_sha": HELD, "app": {"id": app_id}}],
            },
        )
    elif case == "suites_http_error":
        serve_kwargs["suites_response"] = (500, headers, {"message": "boom"})
    elif case == "suite_contains_matching_run":
        tag = f"<!-- reviewsensei:v6:effect op={check_op} sha256={'c' * 64} -->"
        serve_kwargs["hide_commit_check_runs"] = True
        serve_kwargs["suite_runs_by_id"] = {
            7001: [
                {
                    "id": 5555,
                    "name": "ReviewSensei",
                    "external_id": None,
                    "head_sha": HELD,
                    "status": "completed",
                    "conclusion": "action_required",
                    "app": {"id": app_id},
                    "check_suite": {"id": 7001},
                    "output": {
                        "title": "ReviewSensei",
                        "summary": "pre-dispatch aborted",
                        "text": tag,
                    },
                }
            ]
        }
        assert intent_row["id"] > 0
    elif case == "suite_wrong_app_id":
        serve_kwargs["suites"] = [
            {"id": 7001, "head_sha": HELD, "app": {"id": app_id + 1}}
        ]
    elif case == "suite_wrong_head_sha":
        serve_kwargs["suites"] = [{"id": 7001, "head_sha": NEW, "app": {"id": app_id}}]
    elif case == "suite_pagination_leaves_scope":
        serve_kwargs["suites_response"] = (
            200,
            {
                **headers,
                "Link": (
                    f"<https://api.github.com/repos/{h.slug}/commits/{HELD}"
                    '/check-suites?per_page=100&page=2>; rel="next"'
                ),
            },
            {
                "total_count": 2,
                "check_suites": [{"id": 7001, "head_sha": HELD, "app": {"id": app_id}}],
            },
        )
    elif case in {"runs_pagination_extra_filter", "runs_pagination_duplicate_param"}:
        bad_query = (
            "filter=all&check_name=other&per_page=100&page=2"
            if case == "runs_pagination_extra_filter"
            else "filter=all&filter=latest&per_page=100&page=2"
        )

        def _bad_continuation_runs(path: str, _q: str = bad_query):
            if "page=2" in path:
                return (
                    200,
                    headers,
                    {
                        "total_count": 2,
                        "check_runs": [{**valid_run_stub, "id": 2}],
                    },
                )
            return (
                200,
                {
                    **headers,
                    "Link": (
                        f"<https://api.github.com/repos/{h.slug}/check-suites/7001"
                        f'/check-runs?{_q}>; rel="next"'
                    ),
                },
                {
                    "total_count": 2,
                    "check_runs": [dict(valid_run_stub)],
                },
            )

        serve_kwargs["runs_response_by_id"] = {7001: _bad_continuation_runs}

    before = deepcopy((h.pr.comments, h.pr.check_runs, h.pr.reviews))
    observed = []
    orig = V6RecoveryEngine.reconcile_takeover_read_only

    def record_takeover(self, *args, **kw):
        res = orig(self, *args, **kw)
        observed.append(res)
        return res

    with (
        _serve_check_suites(h, **serve_kwargs) as paths,
        patch.object(
            V6RecoveryEngine, "reconcile_takeover_read_only", new=record_takeover
        ),
    ):
        rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    assert result["diagnostic"] == "unresolved_durable_hold"
    if case in {"runs_pagination_extra_filter", "runs_pagination_duplicate_param"}:
        assert not any("page=2" in p for p in paths)
    assert len(observed) == 1
    assert observed[0].blocker == "unresolved_durable_hold"
    assert observed[0].missing_evidence == ("inventory_hold_witness",)
    assert h.store.generation == gen
    assert (h.pr.comments, h.pr.check_runs, h.pr.reviews) == before


def test_missing_inventory_hold_preserved_when_check_runs_not_scanned(hosted):
    h = hosted
    gen, *_ = _seed_aborted_check_only_gen(h)
    before = deepcopy((h.pr.comments, h.pr.check_runs, h.pr.reviews))
    observed = []
    orig = V6RecoveryEngine.reconcile_takeover_read_only

    def without_check_scan(self, *args, **kwargs):
        kwargs["scan_check_runs"] = False
        res = orig(self, *args, **kwargs)
        observed.append(res)
        return res

    with patch.object(
        V6RecoveryEngine, "reconcile_takeover_read_only", new=without_check_scan
    ):
        rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    assert result["diagnostic"] == "unresolved_durable_hold"
    assert len(observed) == 1
    assert observed[0].blocker == "unresolved_durable_hold"
    assert observed[0].missing_evidence == ("inventory_hold_witness",)
    assert h.store.generation == gen
    assert (h.pr.comments, h.pr.check_runs, h.pr.reviews) == before


@pytest.mark.parametrize("match_on_page_2", [False, True])
def test_multipage_suite_runs_inventory(hosted, match_on_page_2):
    h = hosted
    gen, owner_row, intent_row, proof_row, _, app_id, check_op = (
        _seed_aborted_check_only_gen(h)
    )
    headers = {"X-RateLimit-Remaining": "999"}
    page1_run = {
        "id": 4001,
        "name": "OtherCheck",
        "external_id": None,
        "head_sha": HELD,
        "status": "completed",
        "conclusion": "success",
        "app": {"id": app_id},
        "check_suite": {"id": 7001},
        "output": {"title": "Other", "summary": "ok", "text": "unrelated"},
    }
    if match_on_page_2:
        tag = f"<!-- reviewsensei:v6:effect op={check_op} sha256={'c' * 64} -->"
        page2_run = {
            "id": 4002,
            "name": "ReviewSensei",
            "external_id": None,
            "head_sha": HELD,
            "status": "completed",
            "conclusion": "action_required",
            "app": {"id": app_id},
            "check_suite": {"id": 7001},
            "output": {
                "title": "ReviewSensei",
                "summary": "pre-dispatch aborted",
                "text": tag,
            },
        }
    else:
        page2_run = {
            "id": 4002,
            "name": "AnotherCheck",
            "external_id": None,
            "head_sha": HELD,
            "status": "completed",
            "conclusion": "success",
            "app": {"id": app_id},
            "check_suite": {"id": 7001},
            "output": {"title": "Another", "summary": None, "text": None},
        }

    def handle_suite_runs(path: str):
        if "page=2" in path:
            return 200, headers, {"total_count": 2, "check_runs": [page2_run]}
        return (
            200,
            {
                **headers,
                "Link": (
                    f"<https://api.github.com/repos/{h.slug}/check-suites/7001"
                    '/check-runs?filter=all&per_page=100&page=2>; rel="next"'
                ),
            },
            {"total_count": 2, "check_runs": [page1_run]},
        )

    observed = []
    orig = V6RecoveryEngine.reconcile_takeover_read_only

    def record_takeover(self, *args, **kw):
        res = orig(self, *args, **kw)
        observed.append(res)
        return res

    with (
        _serve_check_suites(
            h,
            app_id=app_id,
            runs_response_by_id={7001: handle_suite_runs},
            hide_commit_check_runs=True,
        ),
        patch.object(
            V6RecoveryEngine, "reconcile_takeover_read_only", new=record_takeover
        ),
    ):
        rc, result, prepared, calls = _run(h, NEW)

    if match_on_page_2:
        assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
        assert result["diagnostic"] == "unresolved_durable_hold"
        assert observed[0].blocker == "unresolved_durable_hold"
        assert observed[0].missing_evidence == ("inventory_hold_witness",)
        assert h.store.generation == gen
    else:
        assert (rc, result["status"], prepared, calls) == (
            0,
            "completed",
            1,
            1,
        ), result
        assert result["generation"] == gen + 1
        writes = [(r, b) for r, b in h.store.calls if not r.endswith("/status")]
        assert writes[0][0].endswith("/complete-reconcile")
        assert writes[0][1]["reconciliation_outcome"] == "proved_not_submitted"
        assert writes[0][1]["reconciliation_evidence"] == {
            "old_generation": gen,
            "old_owner_comment_id": owner_row["id"],
            "intent_resolutions": [
                {
                    "operation_id": check_op,
                    "intent_comment_id": intent_row["id"],
                    "proof_comment_id": proof_row["id"],
                    "resolution": "proved_not_submitted",
                }
            ],
        }


def test_missing_inventory_hold_preserved_when_suite_appears_during_readback(hosted):
    h = hosted
    gen, _, _, _, _, app_id, check_op = _seed_aborted_check_only_gen(h)
    headers = {"X-RateLimit-Remaining": "999"}
    suite_reads = 0
    tag = f"<!-- reviewsensei:v6:effect op={check_op} sha256={'c' * 64} -->"

    def changing_suites(_path: str):
        nonlocal suite_reads
        suite_reads += 1
        suites = [{"id": 7001, "head_sha": HELD, "app": {"id": app_id}}]
        if suite_reads >= 2:
            suites.append({"id": 7002, "head_sha": HELD, "app": {"id": app_id}})
        return 200, headers, {"total_count": len(suites), "check_suites": suites}

    observed = []
    orig = V6RecoveryEngine.reconcile_takeover_read_only

    def record_takeover(self, *args, **kw):
        res = orig(self, *args, **kw)
        observed.append(res)
        return res

    with (
        _serve_check_suites(
            h,
            app_id=app_id,
            suites_response=changing_suites,
            suite_runs_by_id={
                7001: [],
                7002: [
                    {
                        "id": 5556,
                        "name": "ReviewSensei",
                        "external_id": None,
                        "head_sha": HELD,
                        "status": "completed",
                        "conclusion": "action_required",
                        "app": {"id": app_id},
                        "check_suite": {"id": 7002},
                        "output": {
                            "title": "ReviewSensei",
                            "summary": "pre-dispatch aborted",
                            "text": tag,
                        },
                    }
                ],
            },
            hide_commit_check_runs=True,
        ),
        patch.object(
            V6RecoveryEngine, "reconcile_takeover_read_only", new=record_takeover
        ),
    ):
        rc, result, prepared, calls = _run(h, NEW)
    assert suite_reads == 2
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    assert result["diagnostic"] == "unresolved_durable_hold"
    assert len(observed) == 1
    assert observed[0].blocker == "unresolved_durable_hold"
    assert observed[0].missing_evidence == ("inventory_hold_witness",)
    assert h.store.generation == gen


def test_missing_inventory_hold_preserved_when_run_appears_in_existing_suite_on_close(
    hosted,
):
    h = hosted
    gen, _, _, _, _, app_id, check_op = _seed_aborted_check_only_gen(h)
    headers = {"X-RateLimit-Remaining": "999"}
    run_reads = 0
    tag = f"<!-- reviewsensei:v6:effect op={check_op} sha256={'c' * 64} -->"
    matching_run = {
        "id": 5557,
        "name": "ReviewSensei",
        "external_id": None,
        "head_sha": HELD,
        "status": "completed",
        "conclusion": "action_required",
        "app": {"id": app_id},
        "check_suite": {"id": 7001},
        "output": {
            "title": "ReviewSensei",
            "summary": "pre-dispatch aborted",
            "text": tag,
        },
    }

    def appearing_runs(_path: str):
        nonlocal run_reads
        run_reads += 1
        runs = [] if run_reads == 1 else [matching_run]
        return 200, headers, {"total_count": len(runs), "check_runs": runs}

    observed = []
    orig = V6RecoveryEngine.reconcile_takeover_read_only

    def record_takeover(self, *args, **kw):
        res = orig(self, *args, **kw)
        observed.append(res)
        return res

    with (
        _serve_check_suites(
            h,
            app_id=app_id,
            runs_response_by_id={7001: appearing_runs},
            hide_commit_check_runs=True,
        ),
        patch.object(
            V6RecoveryEngine, "reconcile_takeover_read_only", new=record_takeover
        ),
    ):
        rc, result, prepared, calls = _run(h, NEW)
    assert run_reads == 2
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    assert result["diagnostic"] == "unresolved_durable_hold"
    assert len(observed) == 1
    assert observed[0].blocker == "unresolved_durable_hold"
    assert observed[0].missing_evidence == ("inventory_hold_witness",)
    assert h.store.generation == gen


def test_general_reconciliation_rejects_proof_preceding_intent(hosted):
    h = hosted
    gen, _, intent_row, proof_row, _, app_id, _ = _seed_aborted_check_only_gen(h)
    assert proof_row is not None
    intent_row["body"], proof_row["body"] = proof_row["body"], intent_row["body"]
    observed = []
    orig = V6RecoveryEngine.reconcile_takeover_read_only

    def without_inventory_slot(self, *args, **kw):
        kw["inventory_slot"] = None
        # Keep head_sha equal to HELD so stale-head zero-effect cannot mask the order check.
        kw["current_head_sha"] = HELD
        res = orig(self, *args, **kw)
        observed.append(res)
        return res

    with (
        _serve_check_suites(h, app_id=app_id),
        patch.object(
            V6RecoveryEngine, "reconcile_takeover_read_only", new=without_inventory_slot
        ),
    ):
        rc, result, prepared, calls = _run(h, HELD)
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    assert len(observed) == 1
    assert observed[0].reconciliation_outcome == "ambiguous_hold"
    assert observed[0].blocker == "unproved_non_submission_after_intent"
    assert h.store.generation == gen


# ---------------------------------------------------------------------------
# Generic pre-plan hold persistence, multi-gen history, and check-only proof
# ---------------------------------------------------------------------------


def _run_rescan(
    h,
    head,
    *,
    comment_id=910001,
    failure=None,
    failure_exc=None,
):
    h.pull["head"]["sha"] = h.pr.head_sha = h.store.live_head_sha = head
    h.pr.run_id += 1
    comment = {
        **h.source_comment,
        "id": comment_id,
        "body": f"@reviewsensei rescan commit {head}",
        "user": dict(h.actor),
        "author_association": "OWNER",
        "created_at": "2025-11-29T01:40:00Z",
        "updated_at": "2025-11-29T01:40:00Z",
    }
    h.pr.comments.append(comment)
    h.source_comment = comment
    event = h._event("issue_comment")
    event["comment"] = dict(comment)
    context = replace(h._fresh_context(), head_sha=head, repository_id=workflow.REPO_ID)
    error = failure_exc or (V6FreshAnalysisError(*failure) if failure else None)
    with (
        patch.dict(os.environ, {"GITHUB_RUN_ID": str(h.pr.run_id)}),
        patch(PREPARE, return_value=context, side_effect=error) as prepare,
    ):
        rc, result = h._invoke_cli(
            "issue_comment", event, require_published_verdict=True
        )
    assert "status" in result, f"rc={rc} result={result}"
    return rc, result, prepare.call_count, context.service.review.call_count


def _seed_qa_sensei_110_topology(
    h,
    *,
    head_a="a" * 40,
    head_b=HELD,
    check_only_summary=(
        "Fail-closed review hold: `v6_runner_failed_closed`. "
        "Missing evidence: decision adapter requires explicit opt-in configuration."
    ),
    check_only_title="Review held — action required",
    check_only_status="completed",
    check_only_conclusion="action_required",
    check_only_app_id=None,
    check_only_receipt_effect_id=161269695978,
    include_gen2_rescan=True,
    gen1_missing_evidence=None,
    include_gen1_duplicate_hold=False,
    include_gen1_review=False,
    include_gen2_plan=False,
    include_gen2_intent=False,
    include_gen3_plan=False,
    include_gen3_dispatch=False,
    include_gen3_attempt=False,
    include_gen3_review=False,
    include_gen3_receipt=True,
    swap_gen3_intent_receipt=False,
    extra_marker_after_gen3=False,
    malformed_marker=False,
    throttle_marker=False,
    gen1_reason_code="v6_batch_unverified:provider_failed",
    gen1_is_preplan=False,
    gen1_intent_summary=None,
    gen1_live_summary=None,
):
    slot_key = h.store.slot_key
    prefix = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:"
    op1 = f"{prefix}{head_a[:12]}:pr_review_publish"
    check1_op = f"{prefix}{head_a}:check"

    owner1 = OwnerMarkerRecord(
        record_id=f"owner:{op1}:1:1",
        slot_key=slot_key,
        operation_id=op1,
        generation=1,
        lease_epoch=1,
        pr_head_sha=head_a,
        run_id=str(h.pr.run_id + 1),
        run_attempt=1,
        workflow_sha=workflow.WORKFLOW_SHA,
        reservation_id=f"res-{op1}-1",
        acquired_at="2025-11-29T01:33:20Z",
        expires_at="2025-11-29T02:33:20Z",
        coordinator_attestation_mac="a" * 64,
    )
    owner1_row = h.pr.add_comment(format_v6_record_comment(owner1))
    h.store.generation = 1
    h.store.lease_epoch = 1
    h.store.owner_run_id = owner1.run_id
    h.store.owner_run_attempt = 1
    h.store.owner_head_sha = head_a
    h.store.owner_workflow_sha = owner1.workflow_sha
    h.store.reservation_id = owner1.reservation_id
    h.store.owner_comment_id = owner1_row["id"]
    h.store.owner_record_sha256 = canonical_sha256(record_to_dict(owner1))
    bot_user = dict(owner1_row["user"])
    app_id = owner1_row["performed_via_github_app"]["id"]
    check1_digest = canonical_sha256(
        {
            "resource": {
                "head_sha": head_a,
                "name": "ReviewSensei",
                "external_id": "reviewsensei-review-v1",
            },
            "operation_id": check1_op,
        }
    )
    check1_tag = (
        f"<!-- reviewsensei:v6:effect op={check1_op} sha256={check1_digest} -->"
    )
    default_gen1_summary = (
        "Fail-closed review hold: `v6_pre_plan_failed_closed`. "
        "Missing evidence: pre_plan_execution_failed."
        if gen1_is_preplan
        else check_only_summary
    )
    check1_proj = {
        "name": "ReviewSensei",
        "external_id": "reviewsensei-review-v1",
        "head_sha": head_a,
        "status": "completed",
        "conclusion": "action_required",
        "output": {
            "title": "Review held — action required",
            "summary": (
                default_gen1_summary
                if gen1_intent_summary is None
                else gen1_intent_summary
            ),
            "text": check1_tag,
        },
    }

    if gen1_is_preplan:
        # Remove owner1 appended above so hold1 precedes owner1 cleanly
        h.pr.comments.pop()
        hold1 = DurableHoldRecord(
            record_id=f"hold:{op1}:1:1",
            slot_key=slot_key,
            generation=1,
            lease_epoch=1,
            operation_id=op1,
            pr_head_sha=head_a,
            reason_code="v6_pre_plan_failed_closed",
            missing_evidence=("pre_plan_execution_failed",),
            held_at=owner1.acquired_at,
            resolved_by_record_id=None,
        )
        h.pr.add_comment(format_v6_record_comment(hold1))
        h.pr.add_comment(format_v6_record_comment(owner1))
    else:
        batch_id = "batch-000-291895f125b3"
        batch_entry = {
            "batch_id": batch_id,
            "checkpoint_format": "hunks-v1",
            "diff_sha256": "2" * 64,
            "parent_hunk_ids": ["a.py#h1:1,1+1,1:" + "1" * 16],
            "paths": ["a.py"],
            "primary_hunk_ids": ["a.py#h1:1,1+1,1:" + "1" * 16],
            "prompt_bytes": 100,
        }
        plan1 = BatchPlanRecord(
            record_id=f"batch-plan:{op1}:{head_a[:12]}:b88a08c928d0",
            operation_id=op1,
            pr_head_sha=head_a,
            base_sha="0" * 40,
            merge_base_sha="0" * 40,
            inventory_sha256="b" * 64,
            policy_digest="8" * 64,
            configuration_digest="4" * 64,
            max_provider_calls=16,
            batches=(batch_entry,),
            non_text_changes=(),
        )
        plan1_sha = canonical_sha256(record_to_dict(plan1))
        prompt1_sha = canonical_sha256(batch_entry)
        h.pr.add_comment(format_v6_record_comment(plan1))
        h.pr.add_comment(
            format_v6_record_comment(
                BatchDispatchRecord(
                    record_id=f"batch-dispatch:{op1}:{head_a[:12]}:b88a08c928d0:{batch_id}:1",
                    operation_id=op1,
                    batch_id=batch_id,
                    attempt=1,
                    plan_sha256=plan1_sha,
                    prompt_sha256=prompt1_sha,
                    generation=1,
                )
            )
        )
        h.pr.add_comment(
            format_v6_record_comment(
                BatchAttemptRecord(
                    record_id=f"batch-attempt:{op1}:{head_a[:12]}:b88a08c928d0:{batch_id}:1",
                    operation_id=op1,
                    batch_id=batch_id,
                    attempt=1,
                    plan_sha256=plan1_sha,
                    status="partial",
                    provider_calls=1,
                    diagnostic=gen1_reason_code,
                )
            )
        )
        hold1 = DurableHoldRecord(
            record_id=f"hold:{op1}:1:1",
            slot_key=slot_key,
            generation=1,
            lease_epoch=1,
            operation_id=op1,
            pr_head_sha=head_a,
            reason_code=gen1_reason_code,
            missing_evidence=gen1_missing_evidence
            or (f"batch_attempt:{batch_id}:attempt:1:calls:1:status:partial",),
            held_at=owner1.acquired_at,
            resolved_by_record_id=None,
        )
        h.pr.add_comment(format_v6_record_comment(hold1))
        if include_gen1_duplicate_hold:
            dup_hold = replace(hold1, record_id=f"hold:{op1}:1:1:dup")
            h.pr.add_comment(format_v6_record_comment(dup_hold))

    intent1 = WriteIntentRecord(
        record_id=f"intent:{check1_op}:1",
        operation_id=check1_op,
        generation=1,
        writer_epoch=1,
        pr_head_sha=head_a,
        effect_kind="check_run",
        payload_sha256=check1_digest,
        target_digest=canonical_sha256(check1_proj),
        target_location=f"/repos/{h.slug}/check-runs",
    )
    receipt1 = CompletionReceiptRecord(
        record_id=f"receipt:{check1_op}:1",
        operation_id=check1_op,
        writer_epoch=1,
        github_effect_id=161222534127,
        payload_sha256=check1_digest,
        completed_at=owner1.acquired_at,
    )
    h.pr.add_comment(format_v6_record_comment(intent1))
    h.pr.add_comment(format_v6_record_comment(receipt1))
    live_check1_proj = (
        check1_proj
        if gen1_live_summary is None
        else {
            **check1_proj,
            "output": {**check1_proj["output"], "summary": gen1_live_summary},
        }
    )
    h.pr.check_runs.append(
        {**live_check1_proj, "id": 161222534127, "app": {"id": app_id}}
    )
    if include_gen1_review:
        h.pr.reviews.append(
            {
                "id": 777001,
                "commit_id": head_a,
                "state": "COMMENTED",
                "body": "unexpected review",
                "user": bot_user,
                "performed_via_github_app": {"id": app_id},
            }
        )

    next_gen = 2
    if include_gen2_rescan:
        rescan_op = f"{prefix}rescan:8126830459"
        _append_owner_and_sync(h, op_id=rescan_op, head=head_a, gen=2, epoch=2)
        if include_gen2_plan:
            h.pr.add_comment(
                format_v6_record_comment(
                    BatchPlanRecord(
                        record_id=f"batch-plan:{rescan_op}:bad",
                        operation_id=rescan_op,
                        pr_head_sha=head_a,
                        base_sha="0" * 40,
                        merge_base_sha="0" * 40,
                        inventory_sha256="b" * 64,
                        policy_digest="8" * 64,
                        configuration_digest="4" * 64,
                        max_provider_calls=4,
                        batches=(),
                        non_text_changes=(),
                    )
                )
            )
        if include_gen2_intent:
            h.pr.add_comment(
                format_v6_record_comment(
                    WriteIntentRecord(
                        record_id=f"intent:{rescan_op}:2",
                        operation_id=rescan_op,
                        generation=2,
                        writer_epoch=2,
                        pr_head_sha=head_a,
                        effect_kind="pr_review_publish",
                        payload_sha256="1" * 64,
                        target_digest="2" * 64,
                        target_location=f"/repos/{h.slug}/pulls/{workflow.PR_NUMBER}/reviews",
                    )
                )
            )
        next_gen = 3

    op3 = f"{prefix}{head_b[:12]}:pr_review_publish"
    check3_op = f"{prefix}{head_b}:check"
    owner3 = _append_owner_and_sync(
        h, op_id=op3, head=head_b, gen=next_gen, epoch=next_gen
    )
    if include_gen3_plan:
        h.pr.add_comment(
            format_v6_record_comment(
                BatchPlanRecord(
                    record_id=f"batch-plan:{op3}:bad",
                    operation_id=op3,
                    pr_head_sha=head_b,
                    base_sha="0" * 40,
                    merge_base_sha="0" * 40,
                    inventory_sha256="b" * 64,
                    policy_digest="8" * 64,
                    configuration_digest="4" * 64,
                    max_provider_calls=4,
                    batches=(),
                    non_text_changes=(),
                )
            )
        )
    if include_gen3_dispatch:
        h.pr.add_comment(
            format_v6_record_comment(
                BatchDispatchRecord(
                    record_id=f"batch-dispatch:{op3}:bad:1",
                    operation_id=op3,
                    batch_id="batch-bad",
                    attempt=1,
                    plan_sha256="3" * 64,
                    prompt_sha256="4" * 64,
                    generation=next_gen,
                )
            )
        )
    if include_gen3_attempt:
        h.pr.add_comment(
            format_v6_record_comment(
                BatchAttemptRecord(
                    record_id=f"batch-attempt:{op3}:bad:1",
                    operation_id=op3,
                    batch_id="batch-bad",
                    attempt=1,
                    plan_sha256="3" * 64,
                    status="partial",
                    provider_calls=1,
                    diagnostic="v6_batch_unverified:provider_failed",
                )
            )
        )
    check3_digest = canonical_sha256(
        {
            "resource": {
                "head_sha": head_b,
                "name": "ReviewSensei",
                "external_id": "reviewsensei-review-v1",
            },
            "operation_id": check3_op,
        }
    )
    check3_tag = (
        f"<!-- reviewsensei:v6:effect op={check3_op} sha256={check3_digest} -->"
    )
    check3_proj = {
        "name": "ReviewSensei",
        "external_id": "reviewsensei-review-v1",
        "head_sha": head_b,
        "status": check_only_status,
        "conclusion": check_only_conclusion,
        "output": {
            "title": check_only_title,
            "summary": check_only_summary,
            "text": check3_tag,
        },
    }
    intent3 = WriteIntentRecord(
        record_id=f"intent:{check3_op}:{next_gen}",
        operation_id=check3_op,
        generation=next_gen,
        writer_epoch=next_gen,
        pr_head_sha=head_b,
        effect_kind="check_run",
        payload_sha256=check3_digest,
        target_digest=canonical_sha256(check3_proj),
        target_location=f"/repos/{h.slug}/check-runs",
    )
    receipt3 = CompletionReceiptRecord(
        record_id=f"receipt:{check3_op}:{next_gen}",
        operation_id=check3_op,
        writer_epoch=next_gen,
        github_effect_id=check_only_receipt_effect_id,
        payload_sha256=check3_digest,
        completed_at=owner3.acquired_at,
    )
    if swap_gen3_intent_receipt:
        h.pr.add_comment(format_v6_record_comment(receipt3))
        h.pr.add_comment(format_v6_record_comment(intent3))
    else:
        h.pr.add_comment(format_v6_record_comment(intent3))
        if include_gen3_receipt:
            h.pr.add_comment(format_v6_record_comment(receipt3))
    if extra_marker_after_gen3:
        h.pr.add_comment(
            format_v6_record_comment(
                MaintainerStateRecord(
                    record_id=f"maintainer-state:{op3}:extra",
                    operation_id=op3,
                    pr_head_sha=head_b,
                    paused=False,
                    updated_at=owner3.acquired_at,
                )
            )
        )
    if malformed_marker:
        row = h.pr.add_comment(
            "<!-- reviewsensei:v6:record sha256=deadbeef payload={} -->"
        )
        row["user"] = bot_user
        row["performed_via_github_app"] = {"id": app_id}
    if throttle_marker:
        row = h.pr.add_comment("<!-- reviewsensei:github-throttle retry_after=60 -->")
        row["user"] = bot_user
        row["performed_via_github_app"] = {"id": app_id}
    h.pr.check_runs.append(
        {
            **check3_proj,
            "id": 161269695978,
            "app": {"id": app_id if check_only_app_id is None else check_only_app_id},
        }
    )
    if include_gen3_review:
        h.pr.reviews.append(
            {
                "id": 777003,
                "commit_id": head_b,
                "state": "COMMENTED",
                "body": "unexpected review on held head",
                "user": bot_user,
                "performed_via_github_app": {"id": app_id},
            }
        )
    h.store.state = "RECONCILING"
    h.store.token_cleared = True
    h.store.last_reason_code = "v6_lease_hold"
    h.store.calls.clear()
    return next_gen, owner3, bot_user, app_id


def test_generic_preplan_failure_persists_hold_and_recovers_on_new_head(hosted):
    from review_sensei.errors import ReviewInputError

    h = hosted
    h.pull["head"]["sha"] = h.pr.head_sha = h.store.live_head_sha = HELD
    h.pr.run_id += 1
    event = h._event("pull_request")
    event["action"] = "synchronize"
    with (
        patch.dict(os.environ, {"GITHUB_RUN_ID": str(h.pr.run_id)}),
        patch(
            PREPARE,
            side_effect=ReviewInputError(
                "decision adapter requires explicit opt-in configuration"
            ),
        ),
    ):
        rc, result = h._invoke_cli(
            "pull_request", event, require_published_verdict=True
        )
    assert (rc, result["status"], result["diagnostic"]) == (
        1,
        "hold",
        "v6_pre_plan_failed_closed",
    ), result
    holds = [rec for _, rec in _records(h, DurableHoldRecord)]
    assert len(holds) == 1
    assert holds[0].reason_code == "v6_pre_plan_failed_closed"
    assert holds[0].missing_evidence == ("pre_plan_execution_failed",)
    assert "decision adapter" not in str(holds[0].missing_evidence)
    assert h.store.state == "RECONCILING" and h.store.token_cleared
    h.store.calls.clear()

    rc2, result2, prepared2, calls2 = _run(h, NEW)
    assert (rc2, result2["status"], prepared2, calls2) == (0, "completed", 1, 1), (
        result2
    )
    assert h.store.generation == 2


def test_generic_preplan_failure_preserves_known_inventory_diagnostic(hosted):
    from review_sensei.errors import ReviewInputError

    h = hosted
    h.pull["head"]["sha"] = h.pr.head_sha = h.store.live_head_sha = HELD
    h.pr.run_id += 1
    event = h._event("pull_request")
    event["action"] = "synchronize"
    with (
        patch.dict(os.environ, {"GITHUB_RUN_ID": str(h.pr.run_id)}),
        patch(
            PREPARE,
            side_effect=ReviewInputError(MISSING, diagnostic=FAILURE),
        ),
    ):
        rc, result = h._invoke_cli(
            "pull_request", event, require_published_verdict=True
        )
    assert (rc, result["status"], result["diagnostic"]) == (1, "hold", FAILURE), result
    holds = [rec for _, rec in _records(h, DurableHoldRecord)]
    assert len(holds) == 1
    assert holds[0].reason_code == FAILURE
    assert holds[0].missing_evidence == (MISSING,)
    h.store.calls.clear()

    rc2, result2, prepared2, calls2 = _run(h, NEW)
    assert (rc2, result2["status"], prepared2, calls2) == (0, "completed", 1, 1), (
        result2
    )


@pytest.mark.parametrize("exc_name", ["URLError", "TimeoutError"])
def test_new_head_recovers_interrupted_blob_fetch_transient_errors(hosted, exc_name):
    from review_sensei.errors import ReviewInputError

    missing = (
        f"failed to fetch git blob {'f' * 40}: GitHub HTTP request failed ({exc_name})"
    )
    h = hosted
    h.pull["head"]["sha"] = h.pr.head_sha = h.store.live_head_sha = HELD
    h.pr.run_id += 1
    event = h._event("pull_request")
    event["action"] = "synchronize"
    with (
        patch.dict(os.environ, {"GITHUB_RUN_ID": str(h.pr.run_id)}),
        patch(
            PREPARE,
            side_effect=ReviewInputError(missing, diagnostic=FAILURE),
        ),
    ):
        rc, result = h._invoke_cli(
            "pull_request", event, require_published_verdict=True
        )
    assert (rc, result["status"], result["diagnostic"]) == (1, "hold", FAILURE), result
    holds = [rec for _, rec in _records(h, DurableHoldRecord)]
    assert len(holds) == 1
    assert holds[0].reason_code == FAILURE
    assert holds[0].missing_evidence == (missing,)
    h.store.calls.clear()

    rc2, result2, prepared2, calls2 = _run(h, NEW)
    assert (rc2, result2["status"], prepared2, calls2) == (0, "completed", 1, 1), (
        result2
    )


def test_generic_preplan_failure_does_not_forge_service_setup_hold(hosted):
    from review_sensei.errors import ReviewInputError

    h = hosted
    h.pull["head"]["sha"] = h.pr.head_sha = h.store.live_head_sha = HELD
    h.pr.run_id += 1
    event = h._event("pull_request")
    event["action"] = "synchronize"
    with (
        patch.dict(os.environ, {"GITHUB_RUN_ID": str(h.pr.run_id)}),
        patch(
            PREPARE,
            side_effect=ReviewInputError(
                "review_service_configuration", diagnostic=SETUP[0]
            ),
        ),
    ):
        rc, result = h._invoke_cli(
            "pull_request", event, require_published_verdict=True
        )
    assert (rc, result["status"], result["diagnostic"]) == (
        1,
        "hold",
        "v6_pre_plan_failed_closed",
    ), result
    holds = [rec for _, rec in _records(h, DurableHoldRecord)]
    assert len(holds) == 1
    assert holds[0].reason_code == "v6_pre_plan_failed_closed"
    assert holds[0].missing_evidence == ("pre_plan_execution_failed",)


def test_generic_preplan_failure_preserves_safe_diagnostic_code_and_recovers(hosted):
    from review_sensei.errors import ReviewInputError

    h = hosted
    h.pull["head"]["sha"] = h.pr.head_sha = h.store.live_head_sha = HELD
    h.pr.run_id += 1
    event = h._event("pull_request")
    event["action"] = "synchronize"
    with (
        patch.dict(os.environ, {"GITHUB_RUN_ID": str(h.pr.run_id)}),
        patch(
            PREPARE,
            side_effect=ReviewInputError(
                "environment variable OPENAI_API_KEY is unavailable",
                diagnostic="v6_missing_provider_credential",
            ),
        ),
    ):
        rc, result = h._invoke_cli(
            "pull_request", event, require_published_verdict=True
        )
    assert (rc, result["status"], result["diagnostic"]) == (
        1,
        "hold",
        "v6_pre_plan_failed_closed",
    ), result
    holds = [rec for _, rec in _records(h, DurableHoldRecord)]
    assert len(holds) == 1
    assert holds[0].reason_code == "v6_pre_plan_failed_closed"
    assert holds[0].missing_evidence == (
        "pre_plan_execution_failed",
        "v6_missing_provider_credential",
    )
    assert "OPENAI_API_KEY" not in str(holds[0].missing_evidence)
    h.store.calls.clear()

    rc2, result2, prepared2, calls2 = _run(h, NEW)
    assert (rc2, result2["status"], prepared2, calls2) == (0, "completed", 1, 1), (
        result2
    )


@pytest.mark.parametrize("kind", ["rate_limit", "throttle", "stale_writer"])
def test_context_loader_propagates_rate_limit_throttle_and_stale_writer(hosted, kind):
    from review_sensei_github.errors import GitHubHTTPRateLimitError
    from review_sensei_github.v6_recovery_engine.models import (
        RecoveryPaused,
        StaleWriterOwnershipError,
        _ThrottlePausedSignal,
    )
    from review_sensei_github.v6_recovery_ledger import AdvisoryProgressHint

    h = hosted
    h.pull["head"]["sha"] = h.pr.head_sha = h.store.live_head_sha = HELD
    h.pr.run_id += 1
    event = h._event("pull_request")
    event["action"] = "synchronize"
    if kind == "rate_limit":
        exc = GitHubHTTPRateLimitError("secondary limit", retry_after_seconds=60)
    elif kind == "throttle":
        exc = _ThrottlePausedSignal(
            RecoveryPaused(
                operation_id="op-throttle",
                resume_after_epoch=9999999999.0,
                checkpoint_state=AdvisoryProgressHint(
                    operation_id="op-throttle",
                    recovery_phase="context",
                    cursor_hint=None,
                    verified_prefix_count=0,
                    verified_prefix_digest="0" * 64,
                    last_verified_id=None,
                    stall_count=0,
                    last_progress_digest="0" * 64,
                    transient_error_count=0,
                ),
                reason="v6_throttle_wait_pending",
            )
        )
    else:
        exc = StaleWriterOwnershipError("lease lost", diagnostic="v6_stale_writer")

    with (
        patch.dict(os.environ, {"GITHUB_RUN_ID": str(h.pr.run_id)}),
        patch(PREPARE, side_effect=exc),
    ):
        rc, result = h._invoke_cli(
            "pull_request", event, require_published_verdict=True
        )
    if kind == "stale_writer":
        assert result["diagnostic"] == "v6_stale_writer", result
    elif kind == "throttle":
        assert result["status"] == "paused", result
    else:
        # GitHubHTTPRateLimitError must escape context_loader instead of being
        # converted into a v6_pre_plan_failed_closed DurableHoldRecord.
        assert result["diagnostic"] != "v6_pre_plan_failed_closed", result
    assert _records(h, DurableHoldRecord) == []


@pytest.mark.parametrize(
    "failure",
    [
        INTERRUPTED,
        SETUP,
        ("v6_pre_plan_failed_closed", "pre_plan_execution_failed"),
    ],
    ids=["inventory", "setup", "preplan"],
)
def test_preplan_hold_recovers_via_new_head_explicit_full_rescan(hosted, failure):
    h = hosted
    _held(h, failure)
    rc, result, prepared, calls = _run_rescan(h, NEW, comment_id=910010)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert h.store.generation == 2

    # Next automatic pull_request event must verify the published rescan successor.
    rc2, result2, prepared2, calls2 = _run(h, LATER)
    assert (rc2, result2["status"], prepared2, calls2) == (0, "completed", 1, 1), (
        result2
    )
    assert h.store.generation == 3


def test_legacy_check_only_recovery_followed_by_preplan_hold_and_new_head(hosted):
    from review_sensei.errors import ReviewInputError

    h = hosted
    gen, _, _, _ = _seed_qa_sensei_110_topology(h)
    assert gen == 3
    h.pull["head"]["sha"] = h.pr.head_sha = h.store.live_head_sha = NEW
    h.pr.run_id += 1
    event = h._event("pull_request")
    event["action"] = "synchronize"
    with (
        patch.dict(os.environ, {"GITHUB_RUN_ID": str(h.pr.run_id)}),
        patch(
            PREPARE,
            side_effect=ReviewInputError("pre-plan failure on head 4"),
        ),
    ):
        rc4, res4 = h._invoke_cli("pull_request", event, require_published_verdict=True)
    assert (rc4, res4["status"], res4["diagnostic"]) == (
        1,
        "hold",
        "v6_pre_plan_failed_closed",
    ), res4
    assert h.store.generation == 4
    h.store.calls.clear()

    # Negative check: tampering with gen 3's check-only check run keeps gen 5 blocked.
    gen3_check = next(c for c in h.pr.check_runs if c["head_sha"] == HELD)
    orig_summary = gen3_check["output"]["summary"]
    gen3_check["output"]["summary"] = "Fail-closed review hold: `tampered`."
    _assert_blocked(h, head=LATER)
    gen3_check["output"]["summary"] = orig_summary

    # Restored check-only history allows gen 5 to recover and publish on LATER.
    rc5, res5, prepared5, calls5 = _run(h, LATER)
    assert (rc5, res5["status"], prepared5, calls5) == (0, "completed", 1, 1), res5
    assert h.store.generation == 5
    assert any(r["commit_id"] == LATER for r in h.pr.reviews)


def test_generic_preplan_failure_never_leaks_exception_message_sentinel(hosted):
    from unittest.mock import MagicMock

    from review_sensei_github.v6_credential_matrix import (
        GitHubEventKind,
        RepositoryVisibility,
    )
    from review_sensei_github.v6_pagination import NoProgressGuard
    from review_sensei_github.v6_recovery_engine.models import RecoveryRequest
    from review_sensei_github.v6_recovery_ledger import WriterOwnershipProof
    from review_sensei_github.v6_transport import DualCredentialGitHubClient

    from review_sensei.errors import ReviewInputError

    sentinel = "SENTINEL_SECRET_LEAK_9f8e7d"
    h = hosted
    h.pull["head"]["sha"] = h.pr.head_sha = h.store.live_head_sha = HELD
    h.pr.run_id += 1
    event = h._event("pull_request")
    event["action"] = "synchronize"
    with (
        patch.dict(os.environ, {"GITHUB_RUN_ID": str(h.pr.run_id)}),
        patch(
            PREPARE,
            side_effect=ReviewInputError(sentinel, diagnostic=FAILURE),
        ),
    ):
        rc, result = h._invoke_cli(
            "pull_request", event, require_published_verdict=True
        )
    assert (rc, result["status"], result["diagnostic"]) == (
        1,
        "hold",
        "v6_pre_plan_failed_closed",
    ), result
    holds = [rec for _, rec in _records(h, DurableHoldRecord)]
    assert len(holds) == 1
    assert holds[0].missing_evidence == ("pre_plan_execution_failed",)
    assert sentinel not in str(result)
    assert all(sentinel not in c["body"] for c in h.pr.comments)
    assert all(sentinel not in str(cr.get("output", {})) for cr in h.pr.check_runs)

    # Also verify the charged/unknown-call branch never copies raw exception text.
    dual_client = DualCredentialGitHubClient(
        workflow_token_transport=workflow._ScriptedTransport(h.pr.handle_wf),
        broker_app_transport=workflow._ScriptedTransport(h.pr.handle_app),
    )
    engine = V6RecoveryEngine(dual_client)
    new_op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:{NEW[:12]}:pr_review_publish"
    req = RecoveryRequest(
        owner=workflow.OWNER,
        repo=workflow.REPO,
        repository_id=workflow.REPO_ID,
        pull_request=workflow.PR_NUMBER,
        operation_id=new_op,
        ownership_proof=WriterOwnershipProof(
            repository_id=workflow.REPO_ID,
            pull_request=workflow.PR_NUMBER,
            operation_id=new_op,
            run_id=h.pr.run_id + 1,
            run_attempt=1,
            writer_epoch=2,
            pr_head_sha=NEW,
            verified_by_broker=False,
        ),
        event=GitHubEventKind.PULL_REQUEST,
        visibility=RepositoryVisibility.PRIVATE,
        granted_scopes=(),
        slot_key=h.store.slot_key,
        has_active_write_lease=False,
        emit_durable_hold_on_pr=False,
        fresh_analysis_context_loader=MagicMock(
            side_effect=ReviewInputError(sentinel, diagnostic="v6_custom_error")
        ),
    )
    hold_res = engine._run_restartable_batch_analysis_impl(
        request=req,
        guard=NoProgressGuard(operation_id=req.operation_id),
        prior_hint=None,
        collected=engine._collect_full_ledger(
            (),
            expected_app_id=None,
            expected_bot_login=None,
            expected_bot_user_id=None,
        ),
        owners=(),
        owner_cid=None,
        unresolved_results=(),
        result_parts=(),
        result_manifests=(),
        comment_ids_by_record_id={},
        pause_accounting={"op_calls_total": 1, "op_calls_unknown": True},
    )[-1]
    assert hold_res is not None
    assert hold_res.missing_evidence == ("pre_plan_execution_failed",)
    assert sentinel not in str(hold_res)

    # A regex-matching sentinel in `diagnostic` (not allowlisted) must also be dropped.
    regex_sentinel = "v6_secret_sentinel_9f8e7d"
    hold_diag_res = engine._run_restartable_batch_analysis_impl(
        request=replace(
            req,
            fresh_analysis_context_loader=MagicMock(
                side_effect=ReviewInputError("msg", diagnostic=regex_sentinel)
            ),
        ),
        guard=NoProgressGuard(operation_id=req.operation_id),
        prior_hint=None,
        collected=engine._collect_full_ledger(
            (),
            expected_app_id=None,
            expected_bot_login=None,
            expected_bot_user_id=None,
        ),
        owners=(),
        owner_cid=None,
        unresolved_results=(),
        result_parts=(),
        result_manifests=(),
        comment_ids_by_record_id={},
        pause_accounting={"op_calls_total": 0, "op_calls_unknown": False},
    )[-1]
    assert hold_diag_res is not None
    assert hold_diag_res.missing_evidence == ("pre_plan_execution_failed",)
    assert regex_sentinel not in str(hold_diag_res)


def test_accounted_charged_hold_rejects_tampered_native_check(hosted):
    """RS-3FD821: tampering with an older charged hold's native check blocks recovery."""
    h = hosted
    _seed_qa_sensei_110_topology(h)
    gen1_check = next(c for c in h.pr.check_runs if c["head_sha"] == "a" * 40)
    gen1_check["conclusion"] = "success"
    _assert_blocked(h, head=NEW)


def test_durable_hold_then_check_only_then_review_allows_next_head(hosted):
    """RS-AD9016: durable hold A -> legacy check-only B -> review C -> next head D."""
    h = hosted
    head_d = "8" * 40
    _seed_qa_sensei_110_topology(h, gen1_is_preplan=True, include_gen2_rescan=False)

    # C: recover gen 2 check-only hold and publish review on NEW.
    rc_c, res_c, prep_c, calls_c = _run(h, NEW)
    assert (rc_c, res_c["status"], prep_c, calls_c) == (0, "completed", 1, 1), res_c
    assert h.store.generation == 3

    # D: next head falls back to proving durable hold A, with check-only B *after* A.
    rc_d, res_d, prep_d, calls_d = _run(h, head_d)
    assert (rc_d, res_d["status"], prep_d, calls_d) == (0, "completed", 1, 1), res_d
    assert h.store.generation == 4
    assert any(r["commit_id"] == head_d for r in h.pr.reviews)


def test_two_consecutive_durable_holds_then_review_allows_next_head(hosted):
    """RS-D26685: A (hold) -> B (hold) -> C (published review) -> D (new head)."""
    h = hosted
    head_d = "8" * 40
    _held(h, ("v6_pre_plan_failed_closed", "pre_plan_execution_failed"))
    rc_b, res_b, prep_b, calls_b = _run(
        h, NEW, failure=("v6_pre_plan_failed_closed", "pre_plan_execution_failed")
    )
    assert (rc_b, res_b["status"], res_b["diagnostic"], prep_b, calls_b) == (
        1,
        "hold",
        "v6_pre_plan_failed_closed",
        1,
        0,
    ), res_b
    assert h.store.generation == 2
    h.store.calls.clear()

    rc_c, res_c, prep_c, calls_c = _run(h, LATER)
    assert (rc_c, res_c["status"], prep_c, calls_c) == (0, "completed", 1, 1), res_c
    assert h.store.generation == 3

    rc_d, res_d, prep_d, calls_d = _run(h, head_d)
    assert (rc_d, res_d["status"], prep_d, calls_d) == (0, "completed", 1, 1), res_d
    assert h.store.generation == 4
    assert any(r["commit_id"] == head_d for r in h.pr.reviews)


def test_delivery_rejects_individually_valid_historical_check_change(hosted):
    """RS-E8A8B9: changing a historical check summary between takeover and delivery mismatches witness."""
    h = hosted
    _seed_qa_sensei_110_topology(h)
    original = V6RecoveryEngine.recover_and_publish

    def mutate_historical_check(engine, request, **kw):
        gen1_check = next(c for c in h.pr.check_runs if c["head_sha"] == "a" * 40)
        # Still a valid allowed prefix, but different from the admitted witness.
        gen1_check["output"]["summary"] = (
            "Fail-closed review hold: `v6_pre_plan_failed_closed`. "
            "Missing evidence: pre_plan_execution_failed."
        )
        return original(engine, request, **kw)

    with patch.object(
        V6RecoveryEngine, "recover_and_publish", new=mutate_historical_check
    ):
        rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
    assert result["diagnostic"] == "unresolved_durable_hold"
    assert not h.pr.reviews


def test_preplan_hold_recovers_with_prior_preplan_hold_and_clean_rescan(hosted):
    h = hosted
    _seed_qa_sensei_110_topology(h, gen1_is_preplan=True)
    # Replace gen 3 check-only failure with a full DurableHoldRecord(PREPLAN_FAILURE).
    h.pr.comments = h.pr.comments[:-3]
    h.pr.check_runs.pop()
    op3 = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:{HELD[:12]}:pr_review_publish"
    check3_op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:{HELD}:check"
    owner3 = OwnerMarkerRecord(
        record_id=f"owner:{op3}:3:3",
        slot_key=h.store.slot_key,
        operation_id=op3,
        generation=3,
        lease_epoch=3,
        pr_head_sha=HELD,
        run_id=str(h.pr.run_id + 3),
        run_attempt=1,
        workflow_sha=workflow.WORKFLOW_SHA,
        reservation_id=f"res-{op3}-3",
        acquired_at="2025-11-29T01:33:20Z",
        expires_at="2025-11-29T02:33:20Z",
        coordinator_attestation_mac="a" * 64,
    )
    hold3 = DurableHoldRecord(
        record_id=f"hold:{op3}:3:3",
        slot_key=h.store.slot_key,
        generation=3,
        lease_epoch=3,
        operation_id=op3,
        pr_head_sha=HELD,
        reason_code="v6_pre_plan_failed_closed",
        missing_evidence=("pre_plan_execution_failed",),
        held_at=owner3.acquired_at,
        resolved_by_record_id=None,
    )
    digest3 = canonical_sha256(
        {
            "resource": {
                "head_sha": HELD,
                "name": "ReviewSensei",
                "external_id": "reviewsensei-review-v1",
            },
            "operation_id": check3_op,
        }
    )
    proj3 = {
        "name": "ReviewSensei",
        "external_id": "reviewsensei-review-v1",
        "head_sha": HELD,
        "status": "completed",
        "conclusion": "action_required",
        "output": {
            "title": "Review held — action required",
            "summary": (
                "Fail-closed review hold: `v6_pre_plan_failed_closed`. "
                "Missing evidence: pre_plan_execution_failed."
            ),
            "text": f"<!-- reviewsensei:v6:effect op={check3_op} sha256={digest3} -->",
        },
    }
    intent3 = WriteIntentRecord(
        record_id=f"intent:{check3_op}:3",
        operation_id=check3_op,
        generation=3,
        writer_epoch=3,
        pr_head_sha=HELD,
        effect_kind="check_run",
        payload_sha256=digest3,
        target_digest=canonical_sha256(proj3),
        target_location=f"/repos/{h.slug}/check-runs",
    )
    receipt3 = CompletionReceiptRecord(
        record_id=f"receipt:{check3_op}:3",
        operation_id=check3_op,
        writer_epoch=3,
        github_effect_id=161269695978,
        payload_sha256=digest3,
        completed_at=owner3.acquired_at,
    )
    h.pr.add_comment(format_v6_record_comment(hold3))
    owner_row = h.pr.add_comment(format_v6_record_comment(owner3))
    h.pr.add_comment(format_v6_record_comment(intent3))
    h.pr.add_comment(format_v6_record_comment(receipt3))
    app_id = owner_row["performed_via_github_app"]["id"]
    h.pr.check_runs.append({**proj3, "id": 161269695978, "app": {"id": app_id}})
    h.store.generation = 3
    h.store.lease_epoch = 3
    h.store.owner_run_id = owner3.run_id
    h.store.owner_run_attempt = 1
    h.store.owner_head_sha = HELD
    h.store.owner_workflow_sha = owner3.workflow_sha
    h.store.reservation_id = owner3.reservation_id
    h.store.owner_comment_id = owner_row["id"]
    h.store.owner_record_sha256 = canonical_sha256(record_to_dict(owner3))
    h.store.state = "RECONCILING"
    h.store.token_cleared = True
    h.store.calls.clear()

    # Negative check (RS-6DA4CA): tampering only with gen 1's older check run keeps gen 4 blocked.
    gen1_check = next(c for c in h.pr.check_runs if c["head_sha"] == "a" * 40)
    orig_gen1_summary = gen1_check["output"]["summary"]
    gen1_check["output"]["summary"] = "Fail-closed review hold: `tampered`."
    _assert_blocked(h, head=NEW)
    gen1_check["output"]["summary"] = orig_gen1_summary

    rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert h.store.generation == 4


def test_rescan_preplan_hold_recovers_on_next_head(hosted):
    """RS-C2DBF7: an explicit rescan that persists a pre-plan hold is recoverable on a later head."""
    from review_sensei.errors import ReviewInputError

    h = hosted
    _held(h, ("v6_pre_plan_failed_closed", "pre_plan_execution_failed"))
    rc_r, res_r, prep_r, calls_r = _run_rescan(
        h,
        NEW,
        comment_id=910055,
        failure_exc=ReviewInputError("rescan pre-plan failure"),
    )
    assert (rc_r, res_r["status"], res_r["diagnostic"], prep_r, calls_r) == (
        1,
        "hold",
        "v6_pre_plan_failed_closed",
        1,
        0,
    ), res_r
    assert h.store.generation == 2
    holds = [rec for _, rec in _records(h, DurableHoldRecord)]
    assert len(holds) == 2
    assert ":rescan:910055" in holds[1].operation_id
    h.store.calls.clear()

    rc3, res3, prep3, calls3 = _run(h, LATER)
    assert (rc3, res3["status"], prep3, calls3) == (0, "completed", 1, 1), res3
    assert h.store.generation == 3
    assert any(r["commit_id"] == LATER for r in h.pr.reviews)


def test_completed_rescan_before_newer_preplan_hold_recovers(hosted):
    """RS-8E80D9: A (hold) -> B (published rescan) -> C (new pre-plan hold) -> D (new head)."""
    h = hosted
    head_d = "8" * 40
    _held(h, ("v6_pre_plan_failed_closed", "pre_plan_execution_failed"))

    # B: explicit rescan publishes cleanly on NEW.
    rc_b, res_b, prep_b, calls_b = _run_rescan(h, NEW, comment_id=910066)
    assert (rc_b, res_b["status"], prep_b, calls_b) == (0, "completed", 1, 1), res_b
    assert h.store.generation == 2

    # C: automatic pull_request hits a new pre-plan hold on LATER.
    rc_c, res_c, prep_c, calls_c = _run(
        h, LATER, failure=("v6_pre_plan_failed_closed", "pre_plan_execution_failed")
    )
    assert (rc_c, res_c["status"], res_c["diagnostic"], prep_c, calls_c) == (
        1,
        "hold",
        "v6_pre_plan_failed_closed",
        1,
        0,
    ), res_c
    assert h.store.generation == 3
    h.store.calls.clear()

    # D: new head recovers cleanly verifying B's published rescan.
    rc_d, res_d, prep_d, calls_d = _run(h, head_d)
    assert (rc_d, res_d["status"], prep_d, calls_d) == (0, "completed", 1, 1), res_d
    assert h.store.generation == 4
    assert any(r["commit_id"] == head_d for r in h.pr.reviews)


@pytest.mark.parametrize("trigger", ["pull_request", "full_rescan"])
def test_qa_sensei_110_three_gen_check_only_preplan_hold_recovery(hosted, trigger):
    h = hosted
    gen, _, _, _ = _seed_qa_sensei_110_topology(h)
    assert gen == 3
    if trigger == "pull_request":
        rc, result, prepared, calls = _run(h, NEW)
    else:
        rc, result, prepared, calls = _run_rescan(h, NEW, comment_id=910020)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert h.store.generation == 4
    assert any(r["commit_id"] == NEW for r in h.pr.reviews)


@pytest.mark.parametrize("trigger", ["pull_request", "full_rescan"])
def test_qa_sensei_110_same_head_patched_historical_check_recovers(hosted, trigger):
    """Gen 1 intent digest binds initial provider_failed check; gen 2 rescan PATCHes summary in-place."""
    h = hosted
    gen1_initial_summary = (
        "Fail-closed review hold: `v6_batch_unverified:provider_failed`. "
        "Missing evidence: batch_attempt:batch-000-291895f125b3:attempt:1:calls:1:status:partial."
    )
    gen2_patched_summary = (
        "Fail-closed review hold: `v6_runner_failed_closed`. "
        "Missing evidence: decision adapter requires explicit opt-in configuration."
    )
    gen, _, _, _ = _seed_qa_sensei_110_topology(
        h,
        gen1_intent_summary=gen1_initial_summary,
        gen1_live_summary=gen2_patched_summary,
    )
    assert gen == 3
    if trigger == "pull_request":
        rc, result, prepared, calls = _run(h, NEW)
    else:
        rc, result, prepared, calls = _run_rescan(h, NEW, comment_id=910021)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert h.store.generation == 4
    assert any(r["commit_id"] == NEW for r in h.pr.reviews)


def test_same_head_patched_historical_check_rejected_without_rescan_owner(hosted):
    h = hosted
    gen1_initial_summary = (
        "Fail-closed review hold: `v6_batch_unverified:provider_failed`. "
        "Missing evidence: batch_attempt:batch-000-291895f125b3:attempt:1:calls:1:status:partial."
    )
    gen2_patched_summary = (
        "Fail-closed review hold: `v6_runner_failed_closed`. "
        "Missing evidence: decision adapter requires explicit opt-in configuration."
    )
    _seed_qa_sensei_110_topology(
        h,
        include_gen2_rescan=False,
        gen1_intent_summary=gen1_initial_summary,
        gen1_live_summary=gen2_patched_summary,
    )
    _assert_blocked(h, head=NEW)


@pytest.mark.parametrize(
    "mutation",
    [
        "effect_tag",
        "head_sha",
        "name",
        "external_id",
        "app_id",
        "status",
        "conclusion",
        "title",
        "non_hold_summary",
    ],
)
def test_same_head_patched_historical_check_rejects_identity_or_state_mutation(
    hosted, mutation
):
    h = hosted
    gen1_initial_summary = (
        "Fail-closed review hold: `v6_batch_unverified:provider_failed`. "
        "Missing evidence: batch_attempt:batch-000-291895f125b3:attempt:1:calls:1:status:partial."
    )
    gen2_patched_summary = (
        "Fail-closed review hold: `v6_runner_failed_closed`. "
        "Missing evidence: decision adapter requires explicit opt-in configuration."
    )
    _seed_qa_sensei_110_topology(
        h,
        gen1_intent_summary=gen1_initial_summary,
        gen1_live_summary=gen2_patched_summary,
    )
    gen1_check = next(c for c in h.pr.check_runs if c["id"] == 161222534127)
    if mutation == "effect_tag":
        gen1_check["output"]["text"] = (
            gen1_check["output"]["text"].rsplit("sha256=", 1)[0]
            + f"sha256={'0' * 64} -->"
        )
    elif mutation == "head_sha":
        gen1_check["head_sha"] = "c" * 40
    elif mutation == "name":
        gen1_check["name"] = "OtherCheck"
    elif mutation == "external_id":
        gen1_check["external_id"] = "other-external-id"
    elif mutation == "app_id":
        gen1_check["app"]["id"] = gen1_check["app"]["id"] + 1
    elif mutation == "status":
        gen1_check["status"] = "in_progress"
    elif mutation == "conclusion":
        gen1_check["conclusion"] = "success"
    elif mutation == "title":
        gen1_check["output"]["title"] = "Tampered title"
    elif mutation == "non_hold_summary":
        gen1_check["output"]["summary"] = "Everything looks good."
    _assert_blocked(h, head=NEW)


@pytest.mark.parametrize("include_rescan", [True, False])
def test_prior_preplan_hold_same_head_patched_check_requires_rescan_owner(
    hosted, include_rescan
):
    h = hosted
    gen1_initial_summary = (
        "Fail-closed review hold: `v6_pre_plan_failed_closed`. "
        "Missing evidence: pre_plan_execution_failed."
    )
    gen2_patched_summary = (
        "Fail-closed review hold: `v6_runner_failed_closed`. "
        "Missing evidence: decision adapter requires explicit opt-in configuration."
    )
    _seed_qa_sensei_110_topology(
        h,
        gen1_is_preplan=True,
        include_gen2_rescan=include_rescan,
        gen1_intent_summary=gen1_initial_summary,
        gen1_live_summary=gen2_patched_summary,
    )
    if include_rescan:
        rc, result, prepared, calls = _run(h, NEW)
        assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
        assert h.store.generation == 4
        assert any(r["commit_id"] == NEW for r in h.pr.reviews)
    else:
        _assert_blocked(h, head=NEW)


@pytest.mark.parametrize(
    "reason_code,allowed",
    [
        ("v6_runner_failed_closed", True),
        ("v6_diff_inventory_incomplete", False),
        ("v6_service_setup_rejected", False),
        ("v6_pre_plan_failed_closed", False),
    ],
)
def test_check_only_preplan_hold_only_accepts_legacy_runner_failed_closed(
    hosted, reason_code, allowed
):
    h = hosted
    _seed_qa_sensei_110_topology(
        h,
        check_only_summary=f"Fail-closed review hold: `{reason_code}`. Missing evidence: none.",
    )
    if allowed:
        rc, result, prepared, calls = _run(h, NEW)
        assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    else:
        _assert_blocked(h, head=NEW)


@pytest.mark.parametrize(
    "case",
    [
        "same_head",
        "same_head_rescan",
        "bad_status",
        "bad_conclusion",
        "bad_title",
        "bad_summary",
        "wrong_app_id",
        "wrong_receipt_effect",
        "missing_receipt",
        "malformed_marker",
        "throttle_marker",
        "unaccounted_prior_hold",
        "duplicate_gen_hold",
        "check_only_has_plan",
        "check_only_has_dispatch",
        "check_only_has_attempt",
        "check_only_has_review",
        "wrong_comment_order",
        "extra_marker_after_gen3",
        "bad_rescan_has_plan",
        "bad_rescan_has_intent",
        "bad_gen1_has_review",
        "delivery_tamper",
    ],
)
def test_check_only_preplan_hold_negative_cases(hosted, case):
    h = hosted
    kwargs = {}
    if case == "bad_status":
        kwargs["check_only_status"] = "in_progress"
        kwargs["check_only_conclusion"] = None
    elif case == "bad_conclusion":
        kwargs["check_only_conclusion"] = "success"
    elif case == "bad_title":
        kwargs["check_only_title"] = "Review held"
    elif case == "bad_summary":
        kwargs["check_only_summary"] = (
            "Fail-closed review hold: `unlisted_reason`. Missing evidence: none."
        )
    elif case == "wrong_app_id":
        kwargs["check_only_app_id"] = 999999
    elif case == "wrong_receipt_effect":
        kwargs["check_only_receipt_effect_id"] = 999888777
    elif case == "missing_receipt":
        kwargs["include_gen3_receipt"] = False
    elif case == "malformed_marker":
        kwargs["malformed_marker"] = True
    elif case == "throttle_marker":
        kwargs["throttle_marker"] = True
    elif case == "unaccounted_prior_hold":
        kwargs["gen1_missing_evidence"] = ("wrong_evidence",)
    elif case == "duplicate_gen_hold":
        kwargs["include_gen1_duplicate_hold"] = True
    elif case == "check_only_has_plan":
        kwargs["include_gen3_plan"] = True
    elif case == "check_only_has_dispatch":
        kwargs["include_gen3_dispatch"] = True
    elif case == "check_only_has_attempt":
        kwargs["include_gen3_attempt"] = True
    elif case == "check_only_has_review":
        kwargs["include_gen3_review"] = True
    elif case == "wrong_comment_order":
        kwargs["swap_gen3_intent_receipt"] = True
    elif case == "extra_marker_after_gen3":
        kwargs["extra_marker_after_gen3"] = True
    elif case == "bad_rescan_has_plan":
        kwargs["include_gen2_plan"] = True
    elif case == "bad_rescan_has_intent":
        kwargs["include_gen2_intent"] = True
    elif case == "bad_gen1_has_review":
        kwargs["include_gen1_review"] = True

    gen, _, _, app_id = _seed_qa_sensei_110_topology(h, **kwargs)
    if case == "same_head":
        _assert_blocked(h, head=HELD)
        return
    if case == "same_head_rescan":
        before = deepcopy((h.pr.check_runs, h.pr.reviews))
        rc, result, prepared, calls = _run_rescan(h, HELD, comment_id=910099)
        assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
        assert h.store.generation == gen
        assert (h.pr.check_runs, h.pr.reviews) == before
        return
    if case == "check_only_has_plan":
        from review_sensei_github.v6_credential_matrix import (
            GitHubEventKind,
            RepositoryVisibility,
        )
        from review_sensei_github.v6_pagination import PaginatedRecord
        from review_sensei_github.v6_recovery_engine.inventory_hold_recovery import (
            prove_check_only_preplan_hold,
        )
        from review_sensei_github.v6_recovery_engine.models import RecoveryRequest
        from review_sensei_github.v6_recovery_ledger import WriterOwnershipProof
        from review_sensei_github.v6_transport import DualCredentialGitHubClient

        dual_client = DualCredentialGitHubClient(
            workflow_token_transport=workflow._ScriptedTransport(h.pr.handle_wf),
            broker_app_transport=workflow._ScriptedTransport(h.pr.handle_app),
        )
        entries = tuple(PaginatedRecord.from_payload(c["id"], c) for c in h.pr.comments)
        engine = V6RecoveryEngine(dual_client)
        collected = engine._collect_full_ledger(
            entries,
            expected_app_id=app_id,
            expected_bot_login="reviewsensei[bot]",
            expected_bot_user_id=None,
        )
        new_op = (
            f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:{NEW[:12]}:pr_review_publish"
        )
        req = RecoveryRequest(
            owner=workflow.OWNER,
            repo=workflow.REPO,
            repository_id=workflow.REPO_ID,
            pull_request=workflow.PR_NUMBER,
            operation_id=new_op,
            ownership_proof=WriterOwnershipProof(
                repository_id=workflow.REPO_ID,
                pull_request=workflow.PR_NUMBER,
                operation_id=new_op,
                run_id=h.pr.run_id + 1,
                run_attempt=1,
                writer_epoch=gen + 1,
                pr_head_sha=NEW,
                verified_by_broker=False,
            ),
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PRIVATE,
            granted_scopes=(),
            slot_key=h.store.slot_key,
            fresh_pull_request_review=True,
            expected_app_id=app_id,
            expected_bot_login="reviewsensei[bot]",
        )
        assert (
            prove_check_only_preplan_hold(
                collected,
                collected.owners[-1],
                request=req,
                owners=collected.owners,
                comments=entries,
                reviews=(),
                review_comments=(),
                client=dual_client,
                now=h.now,
                slot=h.coordinator.status(
                    pull_request=workflow.PR_NUMBER, slot_key=h.store.slot_key
                ),
            )
            is None
        )
        return
    if case == "delivery_tamper":
        original = V6RecoveryEngine.recover_and_publish

        def tamper(engine, request, **kw):
            h.pr.check_runs[-1]["output"]["summary"] = (
                "Fail-closed review hold: `tampered`."
            )
            return original(engine, request, **kw)

        with patch.object(V6RecoveryEngine, "recover_and_publish", new=tamper):
            rc, result, prepared, calls = _run(h, NEW)
        assert (rc, result["status"], prepared, calls) == (1, "hold", 0, 0), result
        assert h.store.generation == gen + 1
        assert not h.pr.reviews
        return
    _assert_blocked(h, head=NEW)


def _make_ownerless_preplan_hold(h, head=HELD, failure=INTERRUPTED):
    """Simulate a pre-plan hold where check_temporarily_unavailable left only hold:v1."""
    assert _run(h, "a" * 40, blocking=True)[0] == 0
    prev_owner_row, prev_owner = _records(h, OwnerMarkerRecord)[-1]
    gen = prev_owner.generation + 1
    epoch = prev_owner.lease_epoch + 1
    op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:{head[:12]}:pr_review_publish"
    hold_rec = DurableHoldRecord(
        record_id=f"hold:{op}:{gen}:{epoch}",
        slot_key=h.store.slot_key,
        generation=gen,
        lease_epoch=epoch,
        operation_id=op,
        pr_head_sha=head,
        reason_code=failure[0],
        missing_evidence=(failure[1],),
        held_at="2025-11-29T01:33:20Z",
        resolved_by_record_id=None,
    )
    h.pr.add_comment(format_v6_record_comment(hold_rec))
    h.store.state = "RECONCILING"
    h.store.token_cleared = True
    h.store.generation = gen
    h.store.lease_epoch = epoch
    h.store.owner_head_sha = head
    h.store.owner_comment_id = prev_owner_row["id"]
    h.store.owner_record_sha256 = canonical_sha256(record_to_dict(prev_owner))
    h.store.calls.clear()
    return hold_rec


@pytest.mark.parametrize("case", ["valid", "unreceipted_check"])
def test_ownerless_preplan_hold_recovery(hosted, case):
    h = hosted
    _make_ownerless_preplan_hold(h)
    if case == "unreceipted_check":
        app_id = _records(h, OwnerMarkerRecord)[0][0]["performed_via_github_app"]["id"]
        h.pr.check_runs.append(
            {
                "id": 999888,
                "name": "ReviewSensei",
                "external_id": "reviewsensei-review-v1",
                "head_sha": HELD,
                "status": "completed",
                "conclusion": "action_required",
                "app": {"id": app_id},
                "output": {"title": "Review held — action required", "summary": "x"},
            }
        )
        _assert_blocked(h, head=NEW)
        return
    rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert result["generation"] == 3
    assert h.store.state == "IDLE" and result["lease_released"]

    rc2, result2, prepared2, calls2 = _run(h, LATER)
    assert (rc2, result2["status"], prepared2, calls2) == (0, "completed", 1, 1), (
        result2
    )
    assert result2["generation"] == 4


def _seed_deferred_parts_for_review(
    h,
    *,
    op,
    head,
    batch_id,
    include_origin=True,
    include_window=True,
    include_outcome=True,
    corrupt_outcome=False,
    reverse_order=False,
    wrong_output_digest=False,
    before_result=False,
):
    from review_sensei_github.v6_deferred_decision import originating_output_digest

    out_rec = next(
        rec
        for _, rec in _records(h, BatchOutputRecord)
        if rec.operation_id == op and rec.batch_id == batch_id
    )
    out_sha = originating_output_digest(out_rec, out_rec.decision_pass)
    if wrong_output_digest:
        out_sha = "f" * 64
    prefix = f"deferred-decision:{op}:"
    scope = {
        "originating_batch_id": batch_id,
        "originating_output_record_id": out_rec.record_id,
        "originating_output_sha256": out_sha,
    }
    origin = ReassessmentPartRecord(
        record_id=f"{prefix}origin:{batch_id}",
        operation_id=op,
        pr_head_sha=head,
        part_payload={"kind": "origin", **scope},
        binding=canonical_sha256({"kind": "origin", **scope}),
    )
    window = ReassessmentPartRecord(
        record_id=f"{prefix}window:{batch_id}",
        operation_id=op,
        pr_head_sha=head,
        part_payload={"kind": "window", **scope},
        binding=canonical_sha256({"kind": "window", **scope}),
    )
    req_digest = "2" * 64
    intent_binding = canonical_sha256({"kind": "intent", **scope, "seq": 0})
    intent_id = f"{prefix}intent:{batch_id}:000:{req_digest[:12]}"
    intent = ReassessmentPartRecord(
        record_id=intent_id,
        operation_id=op,
        pr_head_sha=head,
        part_payload={
            "kind": "intent",
            **scope,
            "request_kind": "decision",
            "request_seq": 0,
            "request_digest": req_digest,
        },
        binding=intent_binding,
    )
    outcome_id = f"{prefix}outcome:{batch_id}:000:{req_digest[:12]}"
    outcome = ReassessmentPartRecord(
        record_id=outcome_id,
        operation_id=op,
        pr_head_sha=head,
        part_payload={
            "kind": "outcome",
            "intent_record_id": "wrong-intent" if corrupt_outcome else intent_id,
            "originating_batch_id": batch_id,
            "request_kind": "decision",
            "request_seq": 0,
            "request_digest": req_digest,
            "status": "complete",
            "actual_charge": {"calls": 1},
        },
        binding="3" * 64 if corrupt_outcome else intent_binding,
    )
    prefix_recs = ([origin] if include_origin else []) + (
        [window] if include_window else []
    )
    if reverse_order:
        recs = [*prefix_recs, outcome, intent]
    else:
        recs = [*prefix_recs, intent] + ([outcome] if include_outcome else [])
    if not before_result:
        for rec in recs:
            h.pr.add_comment(format_v6_record_comment(rec))
    else:
        # Insert deferred parts strictly after the originating batch output
        # and strictly before the published result/intent/receipt comments.
        out_idx = next(
            i
            for i, c in enumerate(h.pr.comments)
            if any(
                isinstance(r, BatchOutputRecord) and r.record_id == out_rec.record_id
                for r in extract_v6_record_markers(c["body"])
            )
        )
        tail = h.pr.comments[out_idx + 1 :]
        h.pr.comments = h.pr.comments[: out_idx + 1]
        for rec in recs:
            h.pr.add_comment(format_v6_record_comment(rec))
        for old_comment in tail:
            new_row = h.pr.add_comment(old_comment["body"])
            if h.store.owner_comment_id == old_comment["id"]:
                h.store.owner_comment_id = new_row["id"]
    return recs


@pytest.mark.parametrize(
    "case",
    [
        "valid",
        "missing_origin",
        "missing_window",
        "unconfirmed_intent",
        "orphan_outcome",
        "reversed_order",
        "wrong_output_digest",
    ],
)
def test_preplan_hold_after_review_with_deferred_decision_parts(hosted, case):
    h = hosted
    assert _run(h, "a" * 40, blocking=True)[0] == 0
    plan_row, plan = _records(h, BatchPlanRecord)[-1]
    batch_id = plan.batches[0]["batch_id"]
    _seed_deferred_parts_for_review(
        h,
        op=plan.operation_id,
        head=plan.pr_head_sha,
        batch_id=batch_id,
        include_origin=case != "missing_origin",
        include_window=case != "missing_window",
        include_outcome=case != "unconfirmed_intent",
        corrupt_outcome=case == "orphan_outcome",
        reverse_order=case == "reversed_order",
        wrong_output_digest=case == "wrong_output_digest",
        before_result=True,
    )
    _held(h)
    if case == "valid":
        rc, result, prepared, calls = _run(h, NEW)
        assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
        assert h.store.state == "IDLE" and result["lease_released"]
    else:
        _assert_blocked(h, head=NEW)


def test_prior_ownerless_hold_rejects_command_only_successor(hosted):
    """RS-788FD6: an older ownerless hold followed only by a command owner stays blocked."""
    h = hosted
    _make_ownerless_preplan_hold(h)
    # Seed a command owner as gen 3 (immediately after ownerless gen 2), then a
    # pre-plan hold on gen 4. Gen 2 has no automatic review successor.
    _seed_command_reply(
        h, HELD, command_id=901, effect_kind="issue_reply", effect_id=9901
    )
    prev_owner_row, prev_owner = _records(h, OwnerMarkerRecord)[-1]
    gen = prev_owner.generation + 1
    epoch = prev_owner.lease_epoch + 1
    head_c = "c" * 40
    op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:{head_c[:12]}:pr_review_publish"
    hold_rec = DurableHoldRecord(
        record_id=f"hold:{op}:{gen}:{epoch}",
        slot_key=h.store.slot_key,
        generation=gen,
        lease_epoch=epoch,
        operation_id=op,
        pr_head_sha=head_c,
        reason_code=INTERRUPTED[0],
        missing_evidence=(INTERRUPTED[1],),
        held_at="2025-11-29T01:33:20Z",
        resolved_by_record_id=None,
    )
    h.pr.add_comment(format_v6_record_comment(hold_rec))
    h.store.state = "RECONCILING"
    h.store.token_cleared = True
    h.store.generation = gen
    h.store.lease_epoch = epoch
    h.store.owner_head_sha = head_c
    h.store.owner_comment_id = prev_owner_row["id"]
    h.store.owner_record_sha256 = canonical_sha256(record_to_dict(prev_owner))
    h.store.calls.clear()
    _assert_blocked(h, head=NEW)


def test_prior_ownerless_hold_rejects_intervening_app_marker(hosted):
    """RS-852EF1: an intervening App marker between an older ownerless hold and successor stays blocked."""
    h = hosted
    hold2 = _make_ownerless_preplan_hold(h)
    rc3, res3, _, _ = _run(h, "b" * 40, blocking=True)
    assert (rc3, res3["status"]) == (0, "completed"), res3
    # Splice an intervening App marker comment directly between gen 2's hold and gen 3's owner.
    prev_owner = _records(h, OwnerMarkerRecord)[0][1]
    intervening = MaintainerStateRecord(
        record_id=f"maintainer-state:{prev_owner.operation_id}:{'b' * 12}",
        operation_id=prev_owner.operation_id,
        pr_head_sha=prev_owner.pr_head_sha,
        paused=False,
        dispositions=(),
        actor="reviewsensei[bot]",
        updated_at="2025-11-29T01:33:20Z",
    )
    hold2_idx = next(
        i
        for i, c in enumerate(h.pr.comments)
        if any(
            isinstance(r, DurableHoldRecord) and r.record_id == hold2.record_id
            for r in extract_v6_record_markers(c["body"])
        )
    )
    tail = h.pr.comments[hold2_idx + 1 :]
    h.pr.comments = h.pr.comments[: hold2_idx + 1]
    h.pr.add_comment(format_v6_record_comment(intervening))
    for old_comment in tail:
        new_row = h.pr.add_comment(old_comment["body"])
        if h.store.owner_comment_id == old_comment["id"]:
            h.store.owner_comment_id = new_row["id"]
    # Add gen 4's pre-plan hold so gen 2 is verified inside the older-history prefix.
    prev_owner_row, latest_owner = _records(h, OwnerMarkerRecord)[-1]
    gen = latest_owner.generation + 1
    epoch = latest_owner.lease_epoch + 1
    head_c = "c" * 40
    op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:{head_c[:12]}:pr_review_publish"
    hold4 = DurableHoldRecord(
        record_id=f"hold:{op}:{gen}:{epoch}",
        slot_key=h.store.slot_key,
        generation=gen,
        lease_epoch=epoch,
        operation_id=op,
        pr_head_sha=head_c,
        reason_code=INTERRUPTED[0],
        missing_evidence=(INTERRUPTED[1],),
        held_at="2025-11-29T01:33:20Z",
        resolved_by_record_id=None,
    )
    h.pr.add_comment(format_v6_record_comment(hold4))
    h.store.state = "RECONCILING"
    h.store.token_cleared = True
    h.store.generation = gen
    h.store.lease_epoch = epoch
    h.store.owner_head_sha = head_c
    h.store.owner_comment_id = prev_owner_row["id"]
    h.store.owner_record_sha256 = canonical_sha256(record_to_dict(latest_owner))
    h.store.calls.clear()
    _assert_blocked(h, head=NEW)


@pytest.mark.parametrize("case", ["valid", "tampered_check"])
def test_preplan_hold_after_superseded_deferred_decision_hold(hosted, case):
    h = hosted
    head_a = "a" * 40
    slot_key = h.store.slot_key
    prefix = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:"
    op1 = f"{prefix}{head_a[:12]}:pr_review_publish"
    check1_op = f"{prefix}{head_a}:check"

    assert _run(h, head_a, blocking=True)[0] == 0
    # Convert gen 1's completed review into a deferred-decision hold by removing
    # its review/result records and appending deferred parts + hold + check.
    plan_row, plan = _records(h, BatchPlanRecord)[-1]
    batch_id = plan.batches[0]["batch_id"]
    h.pr.comments = [
        c
        for c in h.pr.comments
        if not any(
            isinstance(
                rec,
                (
                    UnresolvedResultRecord,
                    ResultPartRecord,
                    ResultManifestRecord,
                    WriteIntentRecord,
                    CompletionReceiptRecord,
                ),
            )
            for rec in extract_v6_record_markers(c["body"])
        )
    ]
    h.pr.reviews.clear()
    h.pr.review_comments.clear()
    h.pr.check_runs.clear()
    parts = _seed_deferred_parts_for_review(h, op=op1, head=head_a, batch_id=batch_id)
    outcome_id = parts[-1].record_id
    hold1 = DurableHoldRecord(
        record_id=f"hold:{op1}:1:1",
        slot_key=slot_key,
        generation=1,
        lease_epoch=1,
        operation_id=op1,
        pr_head_sha=head_a,
        reason_code="v6_deferred_decision_deadline_exceeded",
        missing_evidence=(outcome_id,),
        held_at="2025-11-29T01:33:20Z",
        resolved_by_record_id=None,
    )
    h.pr.add_comment(format_v6_record_comment(hold1))
    check1_digest = canonical_sha256(
        {
            "resource": {
                "head_sha": head_a,
                "name": "ReviewSensei",
                "external_id": "reviewsensei-review-v1",
            },
            "operation_id": check1_op,
        }
    )
    check1_tag = (
        f"<!-- reviewsensei:v6:effect op={check1_op} sha256={check1_digest} -->"
    )
    check1_summary = (
        "Fail-closed review hold: `v6_deferred_decision_deadline_exceeded`. "
        f"Missing evidence: {outcome_id}."
    )
    check1_proj = {
        "name": "ReviewSensei",
        "external_id": "reviewsensei-review-v1",
        "head_sha": head_a,
        "status": "completed",
        "conclusion": "action_required",
        "output": {
            "title": "Review held — action required",
            "summary": check1_summary,
            "text": check1_tag,
        },
    }
    intent1 = WriteIntentRecord(
        record_id=f"intent:{check1_op}:1",
        operation_id=check1_op,
        pr_head_sha=head_a,
        effect_kind="check_run",
        target_location=f"/repos/{h.slug}/check-runs",
        target_digest=canonical_sha256(check1_proj),
        payload_sha256=check1_digest,
        writer_epoch=1,
        generation=1,
    )
    receipt1 = CompletionReceiptRecord(
        record_id=f"receipt:{check1_op}:1",
        operation_id=check1_op,
        writer_epoch=1,
        payload_sha256=check1_digest,
        github_effect_id=777001,
        completed_at="2025-11-29T01:33:20Z",
    )
    h.pr.add_comment(format_v6_record_comment(intent1))
    h.pr.add_comment(format_v6_record_comment(receipt1))
    app_id = _records(h, OwnerMarkerRecord)[0][0]["performed_via_github_app"]["id"]
    h.pr.check_runs.append(
        {
            "id": 777001,
            "app": {"id": app_id},
            **deepcopy(check1_proj),
        }
    )
    if case == "tampered_check":
        h.pr.check_runs[-1]["conclusion"] = "success"

    _held(h)
    if case == "valid":
        rc, result, prepared, calls = _run(h, NEW)
        assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
        assert h.store.state == "IDLE" and result["lease_released"]
    else:
        _assert_blocked(h, head=NEW)


@pytest.mark.parametrize(
    "case",
    ["valid", "missing_receipt", "missing_review", "wrong_effect_id", "tampered_body"],
)
def test_preplan_hold_after_command_owner_with_approval(hosted, case):
    h = hosted
    head_a = "a" * 40
    assert _run(h, head_a, blocking=True)[0] == 0
    _seed_command_reply(
        h, head_a, command_id=801, effect_kind="issue_reply", effect_id=8801
    )
    cmd_owner_row, cmd_owner = _records(h, OwnerMarkerRecord)[-1]
    bot_user = dict(cmd_owner_row["user"])
    app_id = cmd_owner_row["performed_via_github_app"]["id"]
    approval_op = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:{head_a}:approval"
    approval_digest = canonical_sha256(
        {"head_sha": head_a, "state": "APPROVED", "op": approval_op}
    )
    approval_body = (
        f"Approved `{head_a[:12]}`.\n\n"
        f"<!-- reviewsensei:v6:effect op={approval_op} sha256={approval_digest} -->"
    )
    approval_intent = WriteIntentRecord(
        record_id=f"intent:{approval_op}:{cmd_owner.lease_epoch}",
        operation_id=approval_op,
        pr_head_sha=head_a,
        effect_kind="pr_approval_publish",
        target_location=f"/repos/{h.slug}/pulls/{workflow.PR_NUMBER}/reviews",
        target_digest=canonical_sha256(
            {"event": "APPROVE", "commit_id": head_a, "body": approval_body}
        ),
        payload_sha256=approval_digest,
        writer_epoch=cmd_owner.lease_epoch,
        generation=cmd_owner.generation,
    )
    h.pr.add_comment(format_v6_record_comment(approval_intent))
    review_id = 995501
    if case != "missing_receipt":
        approval_receipt = CompletionReceiptRecord(
            record_id=f"receipt:{approval_op}:{cmd_owner.lease_epoch}",
            operation_id=approval_op,
            writer_epoch=cmd_owner.lease_epoch,
            payload_sha256=approval_digest,
            github_effect_id=review_id + 1 if case == "wrong_effect_id" else review_id,
            completed_at="2025-11-29T01:33:20Z",
        )
        h.pr.add_comment(format_v6_record_comment(approval_receipt))
    if case != "missing_review":
        h.pr.reviews.append(
            {
                "id": review_id,
                "user": bot_user,
                "performed_via_github_app": {"id": app_id},
                "commit_id": head_a,
                "state": "DISMISSED",
                "body": f"Tampered.\n\n{approval_body}"
                if case == "tampered_body"
                else approval_body,
            }
        )
    _held(h)
    if case == "valid":
        rc, result, prepared, calls = _run(h, NEW)
        assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
        assert h.store.state == "IDLE" and result["lease_released"]
    else:
        _assert_blocked(h, head=NEW)


@pytest.mark.parametrize("exc_name", ["URLError", "TimeoutError", "RemoteDisconnected"])
def test_check_only_preplan_hold_accepts_exact_interrupted_fetch_summary(
    hosted, exc_name
):
    h = hosted
    blob = "e" * 40
    _seed_qa_sensei_110_topology(
        h,
        check_only_summary=(
            "Fail-closed review hold: `v6_diff_inventory_incomplete`. "
            f"Missing evidence: failed to fetch git blob {blob}: "
            f"GitHub HTTP request failed ({exc_name})."
        ),
    )
    rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert h.store.state == "IDLE" and result["lease_released"]


@pytest.mark.parametrize(
    "anchor_mode", ["retained_gen1", "current_gen3", "bad_missing_hold_gap"]
)
def test_ownerless_preplan_hold_then_check_only_interrupted_fetch_then_next_heads(
    hosted, anchor_mode
):
    h = hosted
    blob = "e" * 40
    head_a = "a" * 40
    head_b = "b" * 40
    head_c = "c" * 40
    head_d = "d" * 40
    prefix = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:"

    # Gen 1: completed review on head_a
    assert _run(h, head_a, blocking=True)[0] == 0
    gen1_owner_row, gen1_owner = _records(h, OwnerMarkerRecord)[-1]

    # Gen 2: ownerless pre-plan hold on head_b
    hold2_op = f"{prefix}{head_b[:12]}:pr_review_publish"
    hold2 = DurableHoldRecord(
        record_id=f"hold:{hold2_op}:2:2",
        slot_key=h.store.slot_key,
        generation=2,
        lease_epoch=2,
        operation_id=hold2_op,
        pr_head_sha=head_b,
        reason_code=INTERRUPTED[0],
        missing_evidence=(INTERRUPTED[1],),
        held_at="2025-11-29T01:33:20Z",
        resolved_by_record_id=None,
    )
    if anchor_mode != "bad_missing_hold_gap":
        h.pr.add_comment(format_v6_record_comment(hold2))

    # Gen 3: check-only interrupted-fetch hold on head_c (no hold:v1)
    op3 = f"{prefix}{head_c[:12]}:pr_review_publish"
    check3_op = f"{prefix}{head_c}:check"
    owner3 = OwnerMarkerRecord(
        record_id=f"owner:{op3}:3:3",
        slot_key=h.store.slot_key,
        generation=3,
        lease_epoch=3,
        reservation_id="res-3",
        operation_id=op3,
        pr_head_sha=head_c,
        run_id="3003",
        run_attempt=1,
        workflow_sha=gen1_owner.workflow_sha,
        acquired_at="2025-11-29T01:33:10Z",
        expires_at="2025-11-29T02:33:10Z",
        coordinator_attestation_mac="c" * 64,
    )
    owner3_row = h.pr.add_comment(format_v6_record_comment(owner3))
    check3_digest = canonical_sha256(
        {
            "resource": {
                "head_sha": head_c,
                "name": "ReviewSensei",
                "external_id": "reviewsensei-review-v1",
            },
            "operation_id": check3_op,
        }
    )
    check3_tag = (
        f"<!-- reviewsensei:v6:effect op={check3_op} sha256={check3_digest} -->"
    )
    check3_summary = (
        "Fail-closed review hold: `v6_diff_inventory_incomplete`. "
        f"Missing evidence: failed to fetch git blob {blob}: "
        "GitHub HTTP request failed (URLError)."
    )
    check3_proj = {
        "name": "ReviewSensei",
        "external_id": "reviewsensei-review-v1",
        "head_sha": head_c,
        "status": "completed",
        "conclusion": "action_required",
        "output": {
            "title": "Review held — action required",
            "summary": check3_summary,
            "text": check3_tag,
        },
    }
    intent3 = WriteIntentRecord(
        record_id=f"intent:{check3_op}:3",
        operation_id=check3_op,
        pr_head_sha=head_c,
        effect_kind="check_run",
        target_location=f"/repos/{h.slug}/check-runs",
        target_digest=canonical_sha256(check3_proj),
        payload_sha256=check3_digest,
        writer_epoch=3,
        generation=3,
    )
    receipt3 = CompletionReceiptRecord(
        record_id=f"receipt:{check3_op}:3",
        operation_id=check3_op,
        writer_epoch=3,
        payload_sha256=check3_digest,
        github_effect_id=888003,
        completed_at="2025-11-29T01:33:25Z",
    )
    h.pr.add_comment(format_v6_record_comment(intent3))
    h.pr.add_comment(format_v6_record_comment(receipt3))
    app_id = gen1_owner_row["performed_via_github_app"]["id"]
    h.pr.check_runs.append(
        {"id": 888003, "app": {"id": app_id}, **deepcopy(check3_proj)}
    )
    h.store.state = "RECONCILING"
    h.store.token_cleared = True
    h.store.generation = 3
    h.store.lease_epoch = 3
    h.store.owner_head_sha = head_c
    h.store.owner_run_id = owner3.run_id
    h.store.owner_run_attempt = owner3.run_attempt
    h.store.owner_workflow_sha = owner3.workflow_sha
    h.store.reservation_id = (
        None if anchor_mode in {"retained_gen1", "bad_missing_hold_gap"} else "res-3"
    )
    if anchor_mode in {"retained_gen1", "bad_missing_hold_gap"}:
        h.store.owner_comment_id = gen1_owner_row["id"]
        h.store.owner_record_sha256 = canonical_sha256(record_to_dict(gen1_owner))
    else:
        h.store.owner_comment_id = owner3_row["id"]
        h.store.owner_record_sha256 = canonical_sha256(record_to_dict(owner3))
    h.store.calls.clear()

    if anchor_mode == "bad_missing_hold_gap":
        _assert_blocked(h, head=NEW)
        return

    # Gen 4 recovers gen 3 (with gen 2 ownerless hold in prefix) and publishes review
    rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert result["generation"] == 4
    assert h.store.state == "IDLE" and result["lease_released"]

    # Gen 5 verifies historical chain: gen 2 ownerless -> gen 3 check-only -> gen 4 review
    gen4_owner_row, gen4_owner = _records(h, OwnerMarkerRecord)[-1]
    hold5_op = f"{prefix}{head_d[:12]}:pr_review_publish"
    hold5 = DurableHoldRecord(
        record_id=f"hold:{hold5_op}:5:5",
        slot_key=h.store.slot_key,
        generation=5,
        lease_epoch=5,
        operation_id=hold5_op,
        pr_head_sha=head_d,
        reason_code=INTERRUPTED[0],
        missing_evidence=(INTERRUPTED[1],),
        held_at="2025-11-29T01:35:00Z",
        resolved_by_record_id=None,
    )
    h.pr.add_comment(format_v6_record_comment(hold5))
    h.store.state = "RECONCILING"
    h.store.token_cleared = True
    h.store.generation = 5
    h.store.lease_epoch = 5
    h.store.reservation_id = None
    h.store.owner_head_sha = head_d
    h.store.owner_comment_id = gen4_owner_row["id"]
    h.store.owner_record_sha256 = canonical_sha256(record_to_dict(gen4_owner))
    h.store.calls.clear()
    head_f = "f" * 40
    rc5, result5, prepared5, calls5 = _run(h, head_f)
    assert (rc5, result5["status"], prepared5, calls5) == (0, "completed", 1, 1), (
        result5
    )
    assert result5["generation"] == 6
    assert h.store.state == "IDLE" and result5["lease_released"]


def test_historical_check_only_owner_rejects_ownerless_hold_successor(hosted):
    """RS-B4C49A: a historical check-only hold followed only by an ownerless hold stays blocked."""
    h = hosted
    blob = "e" * 40
    head_a = "a" * 40
    head_b = "b" * 40
    head_c = "c" * 40
    prefix = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:"

    # Gen 1: completed review on head_a
    assert _run(h, head_a, blocking=True)[0] == 0
    gen1_owner_row, gen1_owner = _records(h, OwnerMarkerRecord)[-1]

    # Gen 2: check-only interrupted-fetch hold on head_b
    op2 = f"{prefix}{head_b[:12]}:pr_review_publish"
    check2_op = f"{prefix}{head_b}:check"
    owner2 = OwnerMarkerRecord(
        record_id=f"owner:{op2}:2:2",
        slot_key=h.store.slot_key,
        generation=2,
        lease_epoch=2,
        reservation_id="res-2",
        operation_id=op2,
        pr_head_sha=head_b,
        run_id="2002",
        run_attempt=1,
        workflow_sha=gen1_owner.workflow_sha,
        acquired_at="2025-11-29T01:33:10Z",
        expires_at="2025-11-29T02:33:10Z",
        coordinator_attestation_mac="b" * 64,
    )
    owner2_row = h.pr.add_comment(format_v6_record_comment(owner2))
    check2_digest = canonical_sha256(
        {
            "resource": {
                "head_sha": head_b,
                "name": "ReviewSensei",
                "external_id": "reviewsensei-review-v1",
            },
            "operation_id": check2_op,
        }
    )
    check2_tag = (
        f"<!-- reviewsensei:v6:effect op={check2_op} sha256={check2_digest} -->"
    )
    check2_proj = {
        "name": "ReviewSensei",
        "external_id": "reviewsensei-review-v1",
        "head_sha": head_b,
        "status": "completed",
        "conclusion": "action_required",
        "output": {
            "title": "Review held — action required",
            "summary": (
                "Fail-closed review hold: `v6_diff_inventory_incomplete`. "
                f"Missing evidence: failed to fetch git blob {blob}: "
                "GitHub HTTP request failed (URLError)."
            ),
            "text": check2_tag,
        },
    }
    intent2 = WriteIntentRecord(
        record_id=f"intent:{check2_op}:2",
        operation_id=check2_op,
        pr_head_sha=head_b,
        effect_kind="check_run",
        target_location=f"/repos/{h.slug}/check-runs",
        target_digest=canonical_sha256(check2_proj),
        payload_sha256=check2_digest,
        writer_epoch=2,
        generation=2,
    )
    receipt2 = CompletionReceiptRecord(
        record_id=f"receipt:{check2_op}:2",
        operation_id=check2_op,
        writer_epoch=2,
        payload_sha256=check2_digest,
        github_effect_id=888002,
        completed_at="2025-11-29T01:33:25Z",
    )
    h.pr.add_comment(format_v6_record_comment(intent2))
    h.pr.add_comment(format_v6_record_comment(receipt2))
    app_id = gen1_owner_row["performed_via_github_app"]["id"]
    h.pr.check_runs.append(
        {"id": 888002, "app": {"id": app_id}, **deepcopy(check2_proj)}
    )

    # Gen 3: ownerless pre-plan hold on head_c (no owner marker)
    hold3_op = f"{prefix}{head_c[:12]}:pr_review_publish"
    hold3 = DurableHoldRecord(
        record_id=f"hold:{hold3_op}:3:3",
        slot_key=h.store.slot_key,
        generation=3,
        lease_epoch=3,
        operation_id=hold3_op,
        pr_head_sha=head_c,
        reason_code=INTERRUPTED[0],
        missing_evidence=(INTERRUPTED[1],),
        held_at="2025-11-29T01:34:00Z",
        resolved_by_record_id=None,
    )
    h.pr.add_comment(format_v6_record_comment(hold3))
    h.store.state = "RECONCILING"
    h.store.token_cleared = True
    h.store.generation = 3
    h.store.lease_epoch = 3
    h.store.reservation_id = None
    h.store.owner_head_sha = head_c
    h.store.owner_comment_id = owner2_row["id"]
    h.store.owner_record_sha256 = canonical_sha256(record_to_dict(owner2))
    h.store.calls.clear()
    _assert_blocked(h, head=NEW)


@pytest.mark.parametrize(
    "summary,allowed",
    [
        (
            "Fail-closed review hold: `v6_pre_plan_failed_closed`. "
            "Missing evidence: pre_plan_execution_failed.",
            True,
        ),
        (
            "Fail-closed review hold: `v6_pre_plan_failed_closed`. "
            "Missing evidence: pre_plan_execution_failed, v6_missing_provider_credential.",
            True,
        ),
        (
            "Fail-closed review hold: `v6_pre_plan_failed_closed`. "
            "Missing evidence: other.",
            False,
        ),
    ],
)
def test_check_only_preplan_failed_closed_accepts_only_exact_evidence(
    hosted, summary, allowed
):
    h = hosted
    _seed_qa_sensei_110_topology(h, check_only_summary=summary)
    if allowed:
        rc, result, prepared, calls = _run(h, NEW)
        assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
        assert h.store.state == "IDLE" and result["lease_released"]
    else:
        _assert_blocked(h, head=NEW)


def test_ownerless_then_check_only_interrupted_then_check_only_preplan_chain(hosted):
    """Exact veraid#563 chain: review -> ownerless -> check-only interrupted -> check-only preplan -> review -> next head."""
    h = hosted
    blob = "e" * 40
    head_a = "a" * 40
    head_b = "b" * 40
    head_c = "c" * 40
    head_d = "d" * 40
    head_f = "f" * 40
    prefix = f"v6:{workflow.REPO_ID}:{workflow.PR_NUMBER}:"

    # Gen 1: completed review on head_a
    assert _run(h, head_a, blocking=True)[0] == 0
    gen1_owner_row, gen1_owner = _records(h, OwnerMarkerRecord)[-1]
    app_id = gen1_owner_row["performed_via_github_app"]["id"]

    # Gen 2: ownerless pre-plan hold on head_b
    hold2_op = f"{prefix}{head_b[:12]}:pr_review_publish"
    hold2 = DurableHoldRecord(
        record_id=f"hold:{hold2_op}:2:2",
        slot_key=h.store.slot_key,
        generation=2,
        lease_epoch=2,
        operation_id=hold2_op,
        pr_head_sha=head_b,
        reason_code=INTERRUPTED[0],
        missing_evidence=(INTERRUPTED[1],),
        held_at="2025-11-29T01:33:20Z",
        resolved_by_record_id=None,
    )
    h.pr.add_comment(format_v6_record_comment(hold2))

    def _add_check_only(gen, head, summary, effect_id):
        op = f"{prefix}{head[:12]}:pr_review_publish"
        check_op = f"{prefix}{head}:check"
        owner = OwnerMarkerRecord(
            record_id=f"owner:{op}:{gen}:{gen}",
            slot_key=h.store.slot_key,
            generation=gen,
            lease_epoch=gen,
            reservation_id=f"res-{gen}",
            operation_id=op,
            pr_head_sha=head,
            run_id=str(3000 + gen),
            run_attempt=1,
            workflow_sha=gen1_owner.workflow_sha,
            acquired_at="2025-11-29T01:33:10Z",
            expires_at="2025-11-29T02:33:10Z",
            coordinator_attestation_mac=hex(gen)[2:].zfill(64)[-64:],
        )
        owner_row = h.pr.add_comment(format_v6_record_comment(owner))
        digest = canonical_sha256(
            {
                "resource": {
                    "head_sha": head,
                    "name": "ReviewSensei",
                    "external_id": "reviewsensei-review-v1",
                },
                "operation_id": check_op,
            }
        )
        tag = f"<!-- reviewsensei:v6:effect op={check_op} sha256={digest} -->"
        proj = {
            "name": "ReviewSensei",
            "external_id": "reviewsensei-review-v1",
            "head_sha": head,
            "status": "completed",
            "conclusion": "action_required",
            "output": {
                "title": "Review held — action required",
                "summary": summary,
                "text": tag,
            },
        }
        intent = WriteIntentRecord(
            record_id=f"intent:{check_op}:{gen}",
            operation_id=check_op,
            pr_head_sha=head,
            effect_kind="check_run",
            target_location=f"/repos/{h.slug}/check-runs",
            target_digest=canonical_sha256(proj),
            payload_sha256=digest,
            writer_epoch=gen,
            generation=gen,
        )
        receipt = CompletionReceiptRecord(
            record_id=f"receipt:{check_op}:{gen}",
            operation_id=check_op,
            writer_epoch=gen,
            payload_sha256=digest,
            github_effect_id=effect_id,
            completed_at="2025-11-29T01:33:25Z",
        )
        h.pr.add_comment(format_v6_record_comment(intent))
        h.pr.add_comment(format_v6_record_comment(receipt))
        h.pr.check_runs.append({"id": effect_id, "app": {"id": app_id}, **proj})
        return owner_row, owner

    # Gen 3: check-only interrupted-fetch hold on head_c
    gen3_owner_row, gen3_owner = _add_check_only(
        3,
        head_c,
        (
            "Fail-closed review hold: `v6_diff_inventory_incomplete`. "
            f"Missing evidence: failed to fetch git blob {blob}: "
            "GitHub HTTP request failed (URLError)."
        ),
        888003,
    )
    # Gen 4: check-only pre-plan failed closed hold on head_d
    _gen4_owner_row, gen4_owner = _add_check_only(
        4,
        head_d,
        (
            "Fail-closed review hold: `v6_pre_plan_failed_closed`. "
            "Missing evidence: pre_plan_execution_failed."
        ),
        888004,
    )
    h.store.state = "RECONCILING"
    h.store.token_cleared = True
    h.store.generation = 4
    h.store.lease_epoch = 4
    h.store.reservation_id = None
    h.store.owner_head_sha = head_d
    h.store.owner_run_id = gen4_owner.run_id
    h.store.owner_run_attempt = gen4_owner.run_attempt
    h.store.owner_workflow_sha = gen4_owner.workflow_sha
    h.store.owner_comment_id = gen3_owner_row["id"]
    h.store.owner_record_sha256 = canonical_sha256(record_to_dict(gen3_owner))
    h.store.calls.clear()

    # Gen 5 recovers gen 4 and publishes review
    rc, result, prepared, calls = _run(h, NEW)
    assert (rc, result["status"], prepared, calls) == (0, "completed", 1, 1), result
    assert result["generation"] == 5
    assert h.store.state == "IDLE" and result["lease_released"]

    # Gen 6 verifies full historical chain (gen 2 -> gen 3 -> gen 4 -> gen 5)
    gen5_owner_row, gen5_owner = _records(h, OwnerMarkerRecord)[-1]
    hold6_head = "9" * 40
    hold6_op = f"{prefix}{hold6_head[:12]}:pr_review_publish"
    hold6 = DurableHoldRecord(
        record_id=f"hold:{hold6_op}:6:6",
        slot_key=h.store.slot_key,
        generation=6,
        lease_epoch=6,
        operation_id=hold6_op,
        pr_head_sha=hold6_head,
        reason_code=INTERRUPTED[0],
        missing_evidence=(INTERRUPTED[1],),
        held_at="2025-11-29T01:36:00Z",
        resolved_by_record_id=None,
    )
    h.pr.add_comment(format_v6_record_comment(hold6))
    h.store.state = "RECONCILING"
    h.store.token_cleared = True
    h.store.generation = 6
    h.store.lease_epoch = 6
    h.store.reservation_id = None
    h.store.owner_head_sha = hold6_head
    h.store.owner_comment_id = gen5_owner_row["id"]
    h.store.owner_record_sha256 = canonical_sha256(record_to_dict(gen5_owner))
    h.store.calls.clear()
    rc7, result7, prepared7, calls7 = _run(h, head_f)
    assert (rc7, result7["status"], prepared7, calls7) == (0, "completed", 1, 1), (
        result7
    )
    assert result7["generation"] == 7
    assert h.store.state == "IDLE" and result7["lease_released"]
