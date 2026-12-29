"""Synthetic reconstruction fixtures use the live finalizer and ledger parser."""

from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace

import pytest
from review_sensei_github.v6_batch_usage import BatchAccounting, BatchUsage
from review_sensei_github.v6_deferred_decision import deferred_decision_prefix
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    finalize_v6_fresh_analysis_result,
    serialize_v6_finding,
)
from review_sensei_github.v6_fresh_analysis.models import V6PlannedBatch
from review_sensei_github.v6_pagination import PaginatedRecord
from review_sensei_github.v6_provider_usage import (
    UsageJournal,
    UsageSubject,
    adoption_digest,
    source_digest,
)
from review_sensei_github.v6_reassessment_parts import PartJournal
from review_sensei_github.v6_recovery_engine import V6RecoveryEngine
from review_sensei_github.v6_recovery_engine.batch_planning import (
    _evidence_binding_for_request,
    _input_binding_tags,
    _partition_storage_id,
    _request_input_digest,
    _split_batch_plan_into_parts,
)
from review_sensei_github.v6_recovery_engine.ledger_usage import recovery_usage_summary
from review_sensei_github.v6_recovery_engine.ledger_window import (
    _POST_BATCH_CALLS,
    _POST_BATCH_PRIMARY_CALLS,
)
from review_sensei_github.v6_recovery_engine.result_persistence_rebuild import (
    rebuild_result_persistence,
    result_persistence_witness,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchOutputRecord,
    ReassessmentPartRecord,
    ResultPartRecord,
    canonical_sha256,
    format_v6_record_marker,
    record_to_dict,
)

from review_sensei.bounded_evidence import evidence_manifest, partition_evidence
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.provider_usage import ProviderUsageObservation, normalize_usage
from tests.github.test_v6_decision_partial_and_rescan import _sample_decision_pass
from tests.github.test_v6_one_writer_runner import HEAD_A, _SimulatedPRSurface
from tests.github.test_v6_result_persistence_recovery import scenario  # noqa: F401


@pytest.fixture
def source(scenario):  # noqa: F811
    return _source(scenario)


def _source(
    s,
    *,
    oversized=False,
    packed=False,
    ordinary=False,
    with_finding=False,
    prior_findings=(),
    prior_head_sha=None,
):
    suffix = f"{HEAD_A[:12]}:pr_review_publish" if ordinary else "rescan:7001"
    op = f"v6:{s.request.repository_id}:{s.request.pull_request}:{suffix}"
    request = replace(s.request, operation_id=op)
    owner = replace(s.owner, operation_id=op)
    source_hold = replace(
        s.hold,
        operation_id=op,
        missing_evidence=(f"result_persistence:{op}:{HEAD_A}",),
    )
    packed_bytes = 64 * 1024 if packed else None
    batches = tuple(
        V6PlannedBatch(
            batch_id=f"batch-{idx}",
            diff_text=f"Test diff {idx}.",
            diff_sha256=sha256(f"Test diff {idx}.".encode()).hexdigest(),
            prompt_bytes=123,
            paths=(f"test-{idx}.txt",),
            primary_hunk_ids=(f"h{idx}",),
            parent_hunk_ids=(f"h{idx}",),
            input_window_bytes=packed_bytes,
            sized_request_bytes=123 if packed else None,
        )
        for idx in range(2)
    )
    inventory = (
        tuple(
            {"path": f"example/{sha256(str(i).encode()).hexdigest()}.txt"}
            for i in range(1650)
        )
        if oversized
        else ()
    )
    request = replace(request, inventory_sha256=canonical_sha256(inventory))
    suffix = f"{request.operation_id}:{HEAD_A[:12]}:{_request_input_digest(request, pr_head_sha=HEAD_A)}"
    plan = replace(
        s.plan,
        record_id=f"batch-plan:{suffix}",
        batches=tuple(b.to_plan_dict() for b in batches),
        inventory_sha256=request.inventory_sha256,
        operation_id=op,
        primary_call_budget=packed,
    )
    context = V6FreshAnalysisContext(
        owner=request.owner,
        repo=request.repo,
        pull_request=request.pull_request,
        repository_id=request.repository_id,
        pr_title=None,
        base_sha=plan.base_sha,
        merge_base_sha=plan.merge_base_sha,
        head_sha=HEAD_A,
        inventory_sha256=plan.inventory_sha256,
        inventory=inventory,
        non_text_changes=(),
        policy_digest=plan.policy_digest,
        configuration_digest=plan.configuration_digest,
        max_provider_calls=plan.max_provider_calls,
        planned_batches=batches,
        all_expected_hunk_ids=tuple(f"h{idx}" for idx in range(2)),
        sub_hunks_by_parent={},
        combined_diff_sha256="9" * 64,
        provider_name="synthetic",
        model_name=None,
        service=SimpleNamespace(),
        request_window_bytes=packed_bytes,
        prior_head_sha=prior_head_sha,
        prior_findings=tuple(prior_findings),
    )
    plan_digest = canonical_sha256(record_to_dict(plan))
    records, batch_results = [], []
    for idx, b in enumerate(batches):
        comments = (
            (
                ReviewComment(
                    path=b.paths[0],
                    line=1,
                    body="A real retained finding.",
                    blocking=True,
                ),
            )
            if with_finding and idx == 0
            else ()
        )
        batch = ReviewResult(
            summary=f"Reviewed {b.paths[0]}",
            comments=comments,
            provider="synthetic",
            review_status="complete",
        )
        dispatch = replace(
            s.dispatch,
            record_id=f"batch-dispatch:{suffix}:{b.batch_id}:1",
            batch_id=b.batch_id,
            operation_id=op,
            plan_sha256=plan_digest,
            prompt_sha256=canonical_sha256(b.to_plan_dict()),
            accounting=BatchAccounting(
                8000,
                BatchUsage(
                    provider_calls=idx, input_bytes=100 * idx, decision_api_calls=0
                ),
            )
            if packed
            else None,
        )
        output = BatchOutputRecord(
            record_id=f"batch-output:{suffix}:{b.batch_id}:1",
            operation_id=request.operation_id,
            batch_id=b.batch_id,
            plan_sha256=plan_digest,
            hunk_ids_reviewed=b.primary_hunk_ids,
            summary=batch.summary,
            findings=tuple(serialize_v6_finding(c) for c in comments),
            provider=batch.provider,
            accounting=BatchAccounting(
                8000,
                BatchUsage(
                    provider_calls=idx + 1,
                    input_bytes=100 * (idx + 1),
                    decision_api_calls=0,
                ),
            )
            if packed
            else None,
        )
        records.extend((dispatch, output))
        batch_results.append(batch)
    raw_payload, raw_digests = finalize_v6_fresh_analysis_result(
        context,
        batch_results,
        assessments={},
        legacy_settlement_plan_sha256=plan_digest,
        legacy_settlement_covered_hunks=context.all_expected_hunk_ids,
    )
    raw_digests = (*raw_digests, f"{_POST_BATCH_CALLS}0")
    if packed:
        raw_digests = (*raw_digests, f"{_POST_BATCH_PRIMARY_CALLS}0")
    hold = replace(
        source_hold,
        missing_evidence=(
            *source_hold.missing_evidence,
            result_persistence_witness(request, raw_payload, raw_digests),
        ),
    )
    parts = ()
    if oversized:
        values = partition_evidence(
            {"findings_payload": list(raw_payload)},
            binding=_evidence_binding_for_request(request, pr_head_sha=HEAD_A),
            item_count=1,
        )
        parts = tuple(
            ResultPartRecord(
                record_id=f"result-part:{suffix}:{idx:03d}",
                operation_id=request.operation_id,
                pr_head_sha=HEAD_A,
                payload_sha256=canonical_sha256(raw_payload),
                part_index=idx,
                part_count=len(values),
                part_sha256=canonical_sha256(value),
                part_payload=value,
            )
            for idx, value in enumerate(values)
        )
    return SimpleNamespace(
        request=request,
        context=context,
        owner=owner,
        plan=plan,
        hold=hold,
        records=records,
        raw_payload=raw_payload,
        raw_digests=raw_digests,
        parts=parts,
    )


def _rebuild(s, *parts, records=None, hold=None, context=None, outsider=None):
    pr = _SimulatedPRSurface(head_sha=HEAD_A)
    hold = hold or s.hold
    evidence = (
        s.owner,
        s.plan,
        *(s.records if records is None else records),
        *parts,
        hold,
    )
    for record in evidence:
        pr.add_comment(format_v6_record_marker(record), is_app=record is not outsider)
    collected = V6RecoveryEngine._collect_full_ledger(
        SimpleNamespace(throttle_ledger=None),
        [PaginatedRecord(c["id"], canonical_sha256(c), c) for c in pr.comments],
        expected_app_id=s.request.expected_app_id,
        expected_bot_login=s.request.expected_bot_login,
        expected_bot_user_id=s.request.expected_bot_user_id,
    )
    return rebuild_result_persistence(
        collected,
        hold,
        source_request=s.request,
        source_plan=s.plan,
        context=context or s.context,
        owner_comment_id=pr.comments[0]["id"],
        hold_comment_id=pr.comments[-1]["id"],
    )


@pytest.mark.parametrize("packed", [False, True])
def test_witness_rebuilds_exact_zero_finding_result(scenario, packed):  # noqa: F811
    s = _source(scenario, packed=packed)
    result = _rebuild(s)
    assert result is not None
    assert result.payload_sha256 == canonical_sha256(s.raw_payload)
    assert result.findings_payload[0]["findings"] == []
    assert result.findings_payload[0]["event"] == "COMMENT"
    assert result.required_evidence_digests == (
        *s.raw_digests,
        *_input_binding_tags(s.request, pr_head_sha=HEAD_A),
    )


def test_legacy_partial_fragments_prove_only_a_complete_aggregate(scenario):  # noqa: F811
    s = _source(scenario, oversized=True)
    legacy_hold = replace(s.hold, missing_evidence=s.hold.missing_evidence[:1])
    assert len(s.parts) > 1
    result = _rebuild(s, s.parts[0], hold=legacy_hold)
    assert result is not None
    assert result.payload_sha256 == canonical_sha256(s.raw_payload)
    assert _rebuild(s, hold=legacy_hold) is None
    assert _rebuild(s, s.parts[0], hold=legacy_hold, records=s.records[:-1]) is None
    assert (
        _rebuild(s, replace(s.parts[0], payload_sha256="7" * 64), hold=legacy_hold)
        is None
    )
    assert (
        _rebuild(
            s,
            s.parts[0],
            replace(s.parts[1], payload_sha256="7" * 64),
            hold=legacy_hold,
        )
        is None
    )
    assert _rebuild(s, s.parts[0], hold=legacy_hold, outsider=s.parts[0]) is None


def test_rejects_conflicts_unknown_spend_missing_hunks_and_untrusted_output(source):
    s = source
    assert _rebuild(s, records=s.records[:-1]) is None
    assert _rebuild(s, records=(*s.records, s.records[-1])) is None
    assert _rebuild(s, outsider=s.records[-1]) is None
    assert (
        _rebuild(s, records=(*s.records[:-1], replace(s.records[-1], attempt=2)))
        is None
    )
    assert (
        _rebuild(
            s,
            records=(
                *s.records[:-1],
                replace(s.records[-1], hunk_ids_reviewed=("other",)),
            ),
        )
        is None
    )
    assert (
        _rebuild(
            s, context=replace(s.context, all_expected_hunk_ids=("h0", "h1", "h2"))
        )
        is None
    )
    assert _rebuild(s, context=replace(s.context, policy_digest="6" * 64)) is None
    assert (
        _rebuild(
            s,
            hold=replace(
                s.hold,
                missing_evidence=(
                    *s.hold.missing_evidence[:1],
                    "result_witness:v1:" + "0" * 64,
                ),
            ),
        )
        is None
    )


def test_ordinary_legacy_retains_real_blocking_finding(scenario):  # noqa: F811
    s = _source(scenario, oversized=True, ordinary=True, with_finding=True)
    legacy_hold = replace(s.hold, missing_evidence=s.hold.missing_evidence[:1])
    result = _rebuild(s, s.parts[0], hold=legacy_hold)
    assert result is not None
    assert result.payload_sha256 == canonical_sha256(s.raw_payload)
    assert result.findings_payload[0]["findings"][0]["blocking"] is True
    assert result.findings_payload[0]["event"] == "COMMENT"


def test_primary_accounting_cannot_be_reconstructed_from_calls_alone(scenario):  # noqa: F811
    s = _source(scenario, packed=True)
    invalid = replace(s.records[-1], accounting=None)
    assert _rebuild(s, records=(*s.records[:-1], invalid)) is None


def _partition_batch_output(s, output):
    binding = _evidence_binding_for_request(s.request, pr_head_sha=HEAD_A)
    batch_value = {
        "summary": output.summary,
        "findings": [dict(f) for f in output.findings],
    }
    if output.decision_pass is not None:
        batch_value["decision_pass"] = dict(output.decision_pass)
    digest = canonical_sha256(batch_value)
    partitions = partition_evidence(
        batch_value, binding=binding, item_count=len(output.findings)
    )
    prefix = output.record_id.removeprefix("batch-output:").removesuffix(":1")
    ids = tuple(f"batch-part:{prefix}:{i:03d}" for i in range(len(partitions)))
    manifest = evidence_manifest(
        batch_value,
        binding=binding,
        item_count=len(output.findings),
        parts=partitions,
        storage_ids=tuple(_partition_storage_id(i, rid) for i, rid in enumerate(ids)),
    )
    records = []
    for i, (rid, part) in enumerate(zip(ids, partitions, strict=True)):
        document = {**part, **({"_batch_manifest": manifest} if i == 0 else {})}
        records.append(
            ResultPartRecord(
                record_id=rid,
                operation_id=s.request.operation_id,
                pr_head_sha=HEAD_A,
                payload_sha256=digest,
                part_index=i,
                part_count=len(ids),
                part_sha256=canonical_sha256(document),
                part_payload=document,
            )
        )
    packed = replace(
        output,
        findings=(),
        decision_pass=None,
        summary=f"__partitioned__:{digest}:{len(ids)}",
    )
    return packed, records


def test_partitioned_batch_output_must_be_complete_and_authenticated(scenario):  # noqa: F811
    s = _source(scenario, packed=True, with_finding=True)
    dispatch, output, *remaining = s.records
    packed, records = _partition_batch_output(s, output)
    assert _rebuild(s, records=(dispatch, *records, packed, *remaining)) is not None
    assert _rebuild(s, records=(dispatch, packed, *remaining)) is None
    assert (
        _rebuild(
            s, records=(dispatch, *records, packed, *remaining), outsider=records[0]
        )
        is None
    )


@pytest.mark.parametrize(
    "case",
    [
        "complete",
        "same-run",
        "missing-part",
        "wrong-receipt",
        "wrong-batch",
        "different-packet",
        "dispatch-after-source",
        "displaced-dispatch",
        "plan-part-after-dispatch",
        "displaced-plan-parts",
        "outcome-precedes-intent",
        "same-operation-late-parts",
        "displaced-origin-parts",
        "conflicting-origin-id",
        "conflicting-adoption-origin-id",
        "exact-origin-copy",
        "same-operation-missing-window",
        "same-operation-conflicting-window",
        "wrong-window-binding",
        "wrong-intent-binding",
        "missing-decision-policy",
        "wrong-decision-policy",
        "window-after-intent",
        "unproven-adoption-window",
        "matching-annotation-for-later-output",
        "valid-partitioned-adoption",
        "missing-adoption-checkpoint",
        "late-adoption-checkpoint",
        "wrong-adoption-binding",
        "late-origin-parts",
        "valid-split-plan-adoption",
        "late-plan-parts",
        "valid-split-destination",
        "late-destination-plan-part",
        "unrelated-operation",
    ],
)
def test_deferred_usage_requires_the_partitioned_origin_proof(scenario, case):  # noqa: F811
    s = _source(scenario, packed=True)
    dispatch, output, *_ = s.records
    output = replace(
        output,
        review_status="partial",
        decision_pass=_sample_decision_pass(comments=(), summary=output.summary),
    )
    packed, parts = _partition_batch_output(s, output)
    op = output.operation_id
    plans = (s.plan,)
    adoption_cases = (
        "matching-annotation-for-later-output",
        "conflicting-adoption-origin-id",
        "valid-partitioned-adoption",
        "missing-adoption-checkpoint",
        "late-adoption-checkpoint",
        "wrong-adoption-binding",
        "late-origin-parts",
        "valid-split-plan-adoption",
        "late-plan-parts",
        "plan-part-after-dispatch",
        "displaced-plan-parts",
        "valid-split-destination",
        "late-destination-plan-part",
    )
    if case in (*adoption_cases, "unproven-adoption-window", "unrelated-operation"):
        op = op.removesuffix(":7001") + ":7002"
        plans = (*plans, replace(s.plan, operation_id=op, record_id=f"batch-plan:{op}"))
    prefix = deferred_decision_prefix(op)
    subject = UsageSubject(s.request.repository_id, s.request.pull_request, HEAD_A)
    journal = UsageJournal(subject, op)
    batch = s.records[2].batch_id if case == "wrong-batch" else packed.batch_id
    request_key = {
        "originating_batch_id": batch,
        "request_seq": 1,
        "request_digest": "e" * 64,
        "request_kind": "decision",
    }
    receipt = {} if case == "wrong-receipt" else dict(output.decision_pass)
    origin = {
        "originating_batch_id": batch,
        "originating_output_record_id": packed.record_id,
        "originating_output_sha256": canonical_sha256(
            {"output_record": record_to_dict(packed), "decision_pass": receipt}
        ),
    }
    destination = plans[-1]
    decision_policy = "a" * 64
    binding_scope = {
        **origin,
        "plan_sha256": canonical_sha256(record_to_dict(destination)),
        "base_sha": destination.base_sha,
        "merge_base_sha": destination.merge_base_sha,
        "head_sha": HEAD_A,
        "policy_digest": destination.policy_digest,
        "configuration_digest": destination.configuration_digest,
        "decision_policy_digest": decision_policy,
    }
    request_wire = {
        "candidate_ids": ["fixture-candidate"],
        "evidence_digests": {"fixture-candidate": "b" * 64},
        "wire_sha256": "c" * 64,
        "wire_bytes": 140,
    }
    adoption_checkpoints = ()
    late_adoption_checkpoints = ()
    if case in adoption_cases and case != "missing-adoption-checkpoint":
        adoption_checkpoint = ReassessmentPartRecord(
            record_id=f"{prefix}origin:{batch}",
            operation_id=op,
            pr_head_sha=HEAD_A,
            binding="f" * 64
            if case == "wrong-adoption-binding"
            else canonical_sha256(
                {"kind": "deferred-decision-origin-v1", **binding_scope}
            ),
            part_payload={
                **origin,
                "kind": "origin",
                "schema_version": "1.0",
                "absolute_deadline_ms": 1_000,
                "candidates": {},
            },
        )
        if case == "late-adoption-checkpoint":
            late_adoption_checkpoints = (adoption_checkpoint,)
        else:
            adoption_checkpoints = (adoption_checkpoint,)
    windows = ()
    if case not in ("same-operation-missing-window", "unrelated-operation"):
        windows = (
            ReassessmentPartRecord(
                record_id=f"{prefix}window:{batch}",
                operation_id=op,
                pr_head_sha=HEAD_A,
                binding="d" * 64
                if case == "wrong-window-binding"
                else canonical_sha256(
                    {"kind": "deferred-decision-window-v1", **binding_scope}
                ),
                part_payload={
                    **origin,
                    "kind": "window",
                    **(
                        {"originating_output_sha256": "c" * 64}
                        if case == "same-operation-conflicting-window"
                        else {}
                    ),
                },
            ),
        )
    intent = ReassessmentPartRecord(
        record_id=f"{prefix}intent:{batch}:001:eeeeeeeeeeee",
        operation_id=op,
        pr_head_sha=HEAD_A,
        binding="f" * 64
        if case == "wrong-intent-binding"
        else canonical_sha256(
            {
                "kind": "deferred-decision-request-v1",
                **binding_scope,
                **request_key,
                **request_wire,
            }
        ),
        part_payload={
            **request_key,
            **origin,
            **request_wire,
            "kind": "intent",
        },
    )
    outcome = ReassessmentPartRecord(
        record_id=f"{prefix}outcome:{batch}:001:eeeeeeeeeeee",
        operation_id=op,
        pr_head_sha=HEAD_A,
        binding=intent.binding,
        part_payload={
            **request_key,
            "candidate_ids": request_wire["candidate_ids"],
            **(
                {"request_digest": "e" * 12 + "d" * 52}
                if case == "different-packet"
                else {}
            ),
            "kind": "outcome",
            "intent_record_id": intent.record_id,
            "actual_charge": {"calls": 1},
        },
    )
    pr = _SimulatedPRSurface(head_sha=HEAD_A)
    late_destination_parts = ()
    if case in (
        "valid-partitioned-adoption",
        "missing-adoption-checkpoint",
        "late-adoption-checkpoint",
        "wrong-adoption-binding",
    ):
        primary = (plans[0], dispatch, *parts, packed, plans[1])
    elif case in ("conflicting-origin-id", "conflicting-adoption-origin-id"):
        other_dispatch, other_output = s.records[2:4]
        conflicting_output = replace(other_output, record_id=packed.record_id)
        primary = (
            plans[0],
            dispatch,
            *parts,
            other_dispatch,
            conflicting_output,
            packed,
            *plans[1:],
        )
    elif case == "exact-origin-copy":
        primary = (*plans, dispatch, *parts, packed, packed)
    elif case == "late-origin-parts":
        primary = (plans[0], dispatch, packed, plans[1], *parts)
    elif case in ("valid-split-destination", "late-destination-plan-part"):
        _, destination_parts, destination_manifest = _split_batch_plan_into_parts(
            plans[1], input_digest="a" * 64
        )
        primary = (plans[0], dispatch, *parts, packed)
        if case == "valid-split-destination":
            primary = (*primary, *destination_parts, destination_manifest)
        else:
            primary = (*primary, destination_manifest)
            late_destination_parts = destination_parts
    elif case in (
        "valid-split-plan-adoption",
        "late-plan-parts",
        "plan-part-after-dispatch",
        "displaced-plan-parts",
    ):
        plan_sha, plan_parts, manifest = _split_batch_plan_into_parts(
            plans[0], input_digest="a" * 64
        )
        assert plan_sha == dispatch.plan_sha256
        if case == "valid-split-plan-adoption":
            primary = (*plan_parts, manifest, dispatch, *parts, packed, plans[1])
        elif case == "plan-part-after-dispatch":
            primary = (manifest, dispatch, *plan_parts, *parts, packed, plans[1])
        elif case == "displaced-plan-parts":
            other_parts = tuple(replace(p, operation_id=op) for p in plan_parts)
            primary = (
                *other_parts,
                manifest,
                dispatch,
                *plan_parts,
                *parts,
                packed,
                plans[1],
            )
        else:
            primary = (manifest, dispatch, *parts, packed, plans[1], *plan_parts)
    elif case == "same-operation-late-parts":
        primary = (*plans, dispatch, packed)
    elif case == "displaced-origin-parts":
        other_parts = tuple(replace(p, pr_head_sha="b" * 40) for p in parts)
        primary = (*plans, dispatch, *other_parts, packed)
    elif case == "dispatch-after-source":
        primary = (*plans, *parts, packed, dispatch)
    elif case == "displaced-dispatch":
        other_dispatch = replace(dispatch, operation_id=f"{op}:other")
        primary = (*plans, other_dispatch, *parts, packed, dispatch)
    else:
        primary = (*plans, dispatch, *parts, packed)
    packet = (intent, outcome)
    if case == "outcome-precedes-intent":
        packet = (outcome, intent)
    elif case in ("same-operation-late-parts", "displaced-origin-parts"):
        packet = (intent, *parts, outcome)
    elif case == "window-after-intent":
        packet = (intent, *windows, outcome)
        windows = ()
    after_scan = set()
    for record in (
        *primary,
        *adoption_checkpoints,
        *windows,
        *packet,
        *late_adoption_checkpoints,
        *late_destination_parts,
    ):
        body = format_v6_record_marker(record)
        if record in (packed, outcome):
            row = ProviderUsageObservation(
                1,
                "primary" if record is packed else "decision",
                "initial",
                "response_received",
                "fixture",
                "m1",
                100,
                tokens=normalize_usage(prompt=7 if record is packed else 11),
            )
            adoption = (
                adoption_digest(outcome, packed)
                if record is outcome and case in adoption_cases
                else None
            )
            body += "\n" + "\n".join(
                subject.parts(
                    source_digest(record),
                    (row,),
                    adoption=adoption,
                    decision_policy=(
                        None
                        if record is not outcome or case == "missing-decision-policy"
                        else "b" * 64
                        if case == "wrong-decision-policy"
                        else decision_policy
                    ),
                )
            )
        if record in parts and case == "missing-part":
            continue
        comment = pr.add_comment(body, is_app=True)
        if record in parts and case in ("same-run", "displaced-origin-parts"):
            journal.confirm(record, body, comment_id=comment["id"])
            after_scan.add(comment["id"])
    collected = V6RecoveryEngine._collect_full_ledger(
        SimpleNamespace(throttle_ledger=None),
        [
            PaginatedRecord(c["id"], canonical_sha256(c), c)
            for c in pr.comments
            if c["id"] not in after_scan
        ],
        expected_app_id=s.request.expected_app_id,
        expected_bot_login=s.request.expected_bot_login,
        expected_bot_user_id=s.request.expected_bot_user_id,
    )
    result = recovery_usage_summary(
        journal,
        collected,
        None,
        operation=op,
        repository=f"{s.request.owner}/{s.request.repo}",
        expected_app_id=s.request.expected_app_id,
    )
    complete = case in (
        "complete",
        "same-run",
        "exact-origin-copy",
        "valid-partitioned-adoption",
        "valid-split-plan-adoption",
        "valid-split-destination",
    )
    assert result["dispatch_inventory_complete"] is complete
    if case in (
        "dispatch-after-source",
        "displaced-dispatch",
        "late-plan-parts",
        "plan-part-after-dispatch",
        "displaced-plan-parts",
    ):
        assert result["dispatched_attempts"] == 0
        assert result["tokens"]["prompt_tokens"]["known_subtotal"] is None
    else:
        assert result["dispatched_attempts"] == (2 if complete else 1)
        assert result["tokens"]["prompt_tokens"]["known_subtotal"] == (
            18 if complete else 7
        )


@pytest.mark.parametrize(
    "mode",
    [
        "confirmed",
        "same-run",
        "pending",
        "wrong-binding",
        "wrong-digest",
        "late-anchor",
        "negative-offset",
        "bad-witness",
        "bad-observation",
    ],
)
def test_mention_usage_requires_the_anchored_cursor_confirmation(scenario, mode):  # noqa: F811
    request = _source(scenario, packed=False).request
    op = f"v6:{request.repository_id}:{request.pull_request}:issue_reply:9001"
    subject = UsageSubject(request.repository_id, request.pull_request, HEAD_A)
    journal = UsageJournal(subject, op)
    pr = _SimulatedPRSurface(head_sha=HEAD_A)
    prefix = PartJournal.prefix(op)

    def record(suffix, payload, binding="a" * 64):
        return ReassessmentPartRecord(f"{prefix}{suffix}", op, HEAD_A, binding, payload)

    expires = 1_000
    cursor = record(
        "cursor", {"confirmed": [], "pending": "piece", "expires_ms": expires}
    )
    cursor_comment = pr.add_comment(format_v6_record_marker(cursor), is_app=True)
    cursor_id = cursor_comment["id"]
    anchor = record("anchor", {"cursor_id": cursor_id, "expires_ms": expires})
    if mode != "late-anchor":
        pr.add_comment(format_v6_record_marker(anchor), is_app=True)
    part = record(
        "0",
        {
            "piece": "piece",
            "offset": -1 if mode == "negative-offset" else 0,
            "length": 12,
            "witness": "invalid" if mode == "bad-witness" else "b" * 64,
            "observation": "invalid" if mode == "bad-observation" else "no_conflict",
            "response_bytes": 7,
        },
        binding="c" * 64 if mode == "wrong-binding" else "a" * 64,
    )
    row = ProviderUsageObservation(
        1,
        "mention",
        "initial",
        "response_received",
        "fixture",
        "m1",
        tokens=normalize_usage(prompt=13),
    )
    (marker,) = subject.parts(source_digest(part), (row,))
    part_body = format_v6_record_marker(part) + "\n" + marker
    part_comment = pr.add_comment(part_body, is_app=True)
    if mode == "late-anchor":
        pr.add_comment(format_v6_record_marker(anchor), is_app=True)
    proof = canonical_sha256(dict(part.part_payload))
    confirmed_cursor = record(
        "cursor",
        {
            "confirmed": [
                [part_comment["id"], "f" * 64 if mode == "wrong-digest" else proof]
            ],
            "pending": None,
            "expires_ms": expires,
        },
    )
    if mode == "same-run":
        journal.confirm(part, part_body, comment_id=part_comment["id"])
        journal.updated_mention_cursors[cursor.record_id] = (
            cursor_id,
            confirmed_cursor,
        )
    elif mode != "pending":
        cursor_comment["body"] = format_v6_record_marker(confirmed_cursor)
    collected = V6RecoveryEngine._collect_full_ledger(
        SimpleNamespace(throttle_ledger=None),
        [
            PaginatedRecord(c["id"], canonical_sha256(c), c)
            for c in pr.comments
            if mode != "same-run" or c["id"] != part_comment["id"]
        ],
        expected_app_id=request.expected_app_id,
        expected_bot_login=request.expected_bot_login,
        expected_bot_user_id=request.expected_bot_user_id,
    )
    result = recovery_usage_summary(
        journal,
        collected,
        None,
        operation=op,
        repository=f"{request.owner}/{request.repo}",
        expected_app_id=request.expected_app_id,
    )
    assert result["dispatched_attempts"] == int(mode in ("confirmed", "same-run"))
    assert result["tokens"]["prompt_tokens"]["known_subtotal"] == (
        13 if mode in ("confirmed", "same-run") else None
    )


def test_legacy_multipart_with_prior_findings_rebuilds_only_on_exact_match(scenario):  # noqa: F811
    from review_sensei_github.v6_finding_history import PriorFinding

    prior = PriorFinding(
        fingerprint="a" * 64,
        path="test-0.txt",
        line=1,
        side="RIGHT",
        body="Carried-forward required fix from earlier commit.",
        severity="high",
        blocking=True,
        effective_blocking=True,
        prior_head_sha="1" * 40,
    )
    s = _source(
        scenario,
        oversized=True,
        ordinary=True,
        prior_findings=(prior,),
        prior_head_sha="1" * 40,
    )
    legacy_hold = replace(s.hold, missing_evidence=s.hold.missing_evidence[:1])
    assert len(s.parts) > 1
    assert s.raw_payload[0]["carried_forward_findings"]

    result = _rebuild(s, s.parts[0], hold=legacy_hold)
    assert result is not None
    assert result.payload_sha256 == canonical_sha256(s.raw_payload)
    assert (
        result.findings_payload[0]["carried_forward_findings"]
        == (s.raw_payload[0]["carried_forward_findings"])
    )
    # Without authenticated result parts, pre-witness holds with priors still refuse.
    assert _rebuild(s, hold=legacy_hold) is None
    # Altered or dropped prior findings break the cryptographic part match.
    altered = replace(prior, body="Different explanation.")
    assert (
        _rebuild(
            s,
            s.parts[0],
            hold=legacy_hold,
            context=replace(s.context, prior_findings=(altered,)),
        )
        is None
    )
    assert (
        _rebuild(
            s,
            s.parts[0],
            hold=legacy_hold,
            context=replace(s.context, prior_findings=()),
        )
        is None
    )
