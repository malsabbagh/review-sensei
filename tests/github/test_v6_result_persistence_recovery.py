"""Evidence-only recovery of interrupted aggregate persistence."""

from dataclasses import replace
from types import SimpleNamespace

import pytest
from review_sensei_github.v6_coordinator_client import build_v6_slot_key
from review_sensei_github.v6_credential_matrix import (
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_fresh_analysis.decision_scoping import (
    _review_result_to_unresolved_payload,
)
from review_sensei_github.v6_pagination import PaginatedRecord
from review_sensei_github.v6_recovery_engine import V6RecoveryEngine
from review_sensei_github.v6_recovery_engine.batch_planning import (
    _evidence_binding_for_request,
    _input_binding_tags,
    _partition_storage_id,
    _request_input_digest,
)
from review_sensei_github.v6_recovery_engine.ledger_window import _POST_BATCH_CALLS
from review_sensei_github.v6_recovery_engine.models import RecoveryRequest
from review_sensei_github.v6_recovery_engine.result_persistence_recovery import (
    prove_result_persistence_recovery,
    prove_result_persistence_source,
    settled_publication_recovery,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchDispatchRecord,
    CompletionReceiptRecord,
    DurableHoldRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    WriterOwnershipProof,
    _to_json_compatible,
    canonical_sha256,
    format_v6_record_marker,
    record_to_dict,
)

from review_sensei.bounded_evidence import evidence_manifest, partition_evidence
from review_sensei.models import ReviewComment, ReviewResult
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    BOT_LOGIN,
    BOT_USER_ID,
    HEAD_A,
    HEAD_B,
    INSTALLATION_ID,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
    _make_owner_record,
    _SimulatedPRSurface,
)
from tests.github.test_v6_prior_analysis_hold_recovery import _build_batch_plan


@pytest.fixture
def scenario():
    operation = f"v6:101:1:{HEAD_A[:12]}:pr_review_publish"
    slot_key = build_v6_slot_key(
        host="github.com",
        app_id=APP_ID,
        installation_id=INSTALLATION_ID,
        base_repo_id=REPO_ID,
        pr_number=PR_NUMBER,
    )
    owner = _make_owner_record(
        slot_key=slot_key,
        operation_id=operation,
        generation=1,
        lease_epoch=1,
        pr_head_sha=HEAD_A,
    )
    request = RecoveryRequest(
        owner=OWNER,
        repo=REPO,
        repository_id=REPO_ID,
        pull_request=PR_NUMBER,
        operation_id="new-operation",
        event=GitHubEventKind.PULL_REQUEST,
        visibility=RepositoryVisibility.PUBLIC,
        granted_scopes=(),
        expected_app_id=APP_ID,
        expected_bot_login=BOT_LOGIN,
        expected_bot_user_id=BOT_USER_ID,
        slot_key=slot_key,
        ownership_proof=WriterOwnershipProof(
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id="new-operation",
            run_id=102,
            run_attempt=1,
            writer_epoch=2,
            pr_head_sha=HEAD_A,
            verified_by_broker=True,
        ),
    )
    plan, plan_sha, prompts = _build_batch_plan(operation_id=operation)
    scope = {
        field: getattr(plan, field)
        for field in (
            "base_sha",
            "merge_base_sha",
            "inventory_sha256",
            "policy_digest",
            "configuration_digest",
        )
    }
    request = replace(request, **scope)
    payload, raw_digests = _review_result_to_unresolved_payload(
        ReviewResult(
            summary="Retained review content",
            comments=(
                ReviewComment("src/example.py", 2, "Retained finding", blocking=False),
            ),
            provider="fixture-provider",
            review_status="complete",
        ),
        diff_sha256="a" * 64,
        publication_scope=(REPO_ID, PR_NUMBER, HEAD_A, plan.base_sha),
        file_inventory=({"path": "src/example.py"},),
        binding_metadata=scope,
    )
    digest = canonical_sha256(payload)
    suffix = f"{operation}:{HEAD_A[:12]}:{_request_input_digest(request, pr_head_sha=HEAD_A)}"
    result = UnresolvedResultRecord(
        record_id=f"result:{suffix}",
        operation_id=operation,
        pr_head_sha=HEAD_A,
        payload_sha256=digest,
        findings_payload=payload,
        required_evidence_digests=(
            *raw_digests,
            *_input_binding_tags(request, pr_head_sha=HEAD_A),
            f"{_POST_BATCH_CALLS}0",
        ),
    )
    hold = DurableHoldRecord(
        record_id=f"hold:{operation}:1:1",
        operation_id=operation,
        slot_key=slot_key,
        generation=1,
        lease_epoch=1,
        pr_head_sha=HEAD_A,
        held_at=owner.acquired_at,
        reason_code="ambiguous_write_outcome",
        missing_evidence=(f"result_persistence:{operation}:{HEAD_A}",),
    )
    bid, prompt = next(iter(prompts.items()))
    dispatch = BatchDispatchRecord(
        record_id=f"batch-dispatch:{operation}:{bid}:1",
        operation_id=operation,
        generation=1,
        batch_id=bid,
        attempt=1,
        plan_sha256=plan_sha,
        prompt_sha256=prompt,
    )
    return SimpleNamespace(
        request=request,
        owner=owner,
        plan=plan,
        result=result,
        hold=hold,
        suffix=suffix,
        dispatch=dispatch,
    )


def _prove(
    s,
    *records,
    request=None,
    owner_cid=100,
    verified_owner=None,
    hold=None,
    prover=prove_result_persistence_recovery,
):
    collected = _collect(s.owner, s.plan, *records, hold or s.hold)
    return prover(
        collected,
        hold or s.hold,
        request=request or s.request,
        owner_comment_id=owner_cid,
        verified_owner=verified_owner or s.owner,
    )


def _collect(*records):
    pr = _SimulatedPRSurface(head_sha=HEAD_A)
    for record in records:
        pr.add_comment(format_v6_record_marker(record))
    return V6RecoveryEngine._collect_full_ledger(
        SimpleNamespace(throttle_ledger=None),
        [PaginatedRecord(c["id"], canonical_sha256(c), c) for c in pr.comments],
        expected_app_id=APP_ID,
        expected_bot_login=BOT_LOGIN,
        expected_bot_user_id=BOT_USER_ID,
    )


def _parts(s):
    binding = _evidence_binding_for_request(s.request, pr_head_sha=HEAD_A)
    value = {"findings_payload": _to_json_compatible(s.result.findings_payload)}
    raws = partition_evidence(value, binding=binding, item_count=1)
    parts = tuple(
        ResultPartRecord(
            record_id=f"result-part:{s.suffix}:{index:03d}",
            operation_id=s.hold.operation_id,
            pr_head_sha=HEAD_A,
            payload_sha256=s.result.payload_sha256,
            part_index=index,
            part_count=len(raws),
            part_sha256=canonical_sha256(raw),
            part_payload=raw,
        )
        for index, raw in enumerate(raws)
    )
    manifest = ResultManifestRecord(
        record_id=f"result-manifest:{s.suffix}",
        operation_id=s.hold.operation_id,
        pr_head_sha=HEAD_A,
        payload_sha256=s.result.payload_sha256,
        part_record_ids=tuple(p.record_id for p in parts),
        part_comment_ids=tuple(range(102, 102 + len(parts))),
        required_evidence_digests=s.result.required_evidence_digests,
        manifest=evidence_manifest(
            value,
            binding=binding,
            item_count=1,
            parts=raws,
            storage_ids=tuple(
                _partition_storage_id(i, p.record_id) for i, p in enumerate(parts)
            ),
        ),
    )
    return parts, manifest


def test_complete_authenticated_inline_result_is_preserved(scenario):
    proof = _prove(scenario, scenario.result)
    assert proof is not None
    assert proof.result == scenario.result
    assert proof.source_plan == scenario.plan
    assert proof.source_provider_calls == 0


def test_complete_authenticated_multipart_result_is_preserved(scenario):
    parts, manifest = _parts(scenario)
    proof = _prove(scenario, *parts, manifest)
    assert proof is not None
    assert proof.result == replace(scenario.result, record_id=manifest.record_id)


def test_missing_and_incomplete_aggregate_refuse(scenario):
    parts, manifest = _parts(scenario)
    assert _prove(scenario) is None
    assert _prove(scenario, *parts) is None
    assert _prove(scenario, manifest) is None
    assert _prove(scenario, *parts, replace(manifest, part_comment_ids=(999,))) is None


def test_wrong_binding_or_untrusted_predecessor_refuses(scenario):
    s = scenario
    assert _prove(s, s.result, owner_cid=999) is None
    assert _prove(s, s.result, verified_owner=replace(s.owner, generation=2)) is None
    assert (
        _prove(s, s.result, request=replace(s.request, policy_digest="a" * 64)) is None
    )
    assert (
        _prove(
            s,
            s.result,
            request=replace(
                s.request,
                ownership_proof=replace(s.request.ownership_proof, pr_head_sha=HEAD_B),
            ),
        )
        is None
    )
    assert (
        _prove(
            s,
            s.result,
            hold=replace(
                s.hold,
                missing_evidence=("effect_verification:ambiguous",),
            ),
        )
        is None
    )


def test_conflicting_and_duplicate_records_refuse(scenario):
    s = scenario
    assert _prove(s, s.result, s.result) is None
    assert (
        _prove(s, s.result, replace(s.result, record_id="different-result-id")) is None
    )
    assert _prove(s, s.result, s.hold) is None
    bad_tags = (*s.result.required_evidence_digests, f"v6:policy:{'a' * 64}")
    assert _prove(s, replace(s.result, required_evidence_digests=bad_tags)) is None
    assert _prove(s, replace(s.result, payload_sha256="f" * 64)) is None


def test_possible_native_write_or_unknown_inference_refuses(scenario):
    s = scenario
    intent = WriteIntentRecord(
        record_id="native-intent",
        operation_id=f"{s.hold.operation_id}:detail:1",
        writer_epoch=1,
        generation=1,
        pr_head_sha=HEAD_A,
        effect_kind="add_detail_comment",
        payload_sha256="a" * 64,
        target_digest="b" * 64,
    )
    assert _prove(s, s.result, intent) is None
    assert _prove(s, s.dispatch, s.result) is None


def test_source_proof_allows_missing_result_but_not_pending_dispatch(scenario):
    s = scenario
    assert _prove(s, prover=prove_result_persistence_source) == s.plan
    assert _prove(s, s.dispatch, prover=prove_result_persistence_source) is None


def test_source_proof_recognizes_only_one_canonical_witness_suffix(scenario):
    s = scenario
    base = s.hold.missing_evidence
    witness = f"result_witness:v1:{'a' * 64}"
    assert (
        _prove(
            s,
            prover=prove_result_persistence_source,
            hold=replace(
                s.hold,
                missing_evidence=(*base, witness),
            ),
        )
        == s.plan
    )
    for evidence in (
        (*base, witness, "unknown"),
        (*base, witness.upper()),
        (witness, *base),
    ):
        assert (
            _prove(
                s,
                prover=prove_result_persistence_source,
                hold=replace(
                    s.hold,
                    missing_evidence=evidence,
                ),
            )
            is None
        )


def _successor(s, *, hold=None, lineage=None):
    hold = hold or s.hold
    op = f"v6:{REPO_ID}:{PR_NUMBER}:dispatch:192"
    successor = _make_owner_record(
        slot_key=hold.slot_key,
        operation_id=op,
        generation=2,
        lease_epoch=2,
        pr_head_sha=HEAD_A,
    )
    lineage = lineage or canonical_sha256(record_to_dict(hold))
    scoped = f"{op}:{HEAD_A[:12]}:recovered:{lineage}:"
    recovered = replace(
        s.result,
        operation_id=op,
        record_id=f"result:{scoped}{s.suffix.rsplit(':', 1)[-1]}",
    )
    target = f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews"
    intent = WriteIntentRecord(
        record_id=f"intent:{op}:2",
        operation_id=op,
        writer_epoch=2,
        generation=2,
        pr_head_sha=HEAD_A,
        effect_kind="pr_review_publish",
        payload_sha256=recovered.payload_sha256,
        target_digest="a" * 64,
        target_location=target,
    )
    receipt = CompletionReceiptRecord(
        record_id=f"receipt:{op}:2",
        operation_id=op,
        writer_epoch=2,
        github_effect_id=1234,
        payload_sha256=recovered.payload_sha256,
        completed_at=successor.acquired_at,
    )
    return successor, recovered, intent, receipt


def test_settled_result_requires_authenticated_successor_and_confirmed_publish(
    scenario,
):
    s = scenario
    successor, recovered, intent, receipt = _successor(s)
    request = replace(
        s.request,
        base_sha="1" * 40,
        ownership_proof=replace(s.request.ownership_proof, pr_head_sha=HEAD_B),
    )

    def settled(*tail, owners=(s.owner, successor)):
        return settled_publication_recovery(
            _collect(s.owner, s.plan, s.result, s.hold, successor, *tail),
            s.hold,
            request=request,
            validated_owners=owners,
        )

    assert settled(recovered, intent, receipt)
    assert not settled(recovered, intent)
    assert not settled(recovered, intent, receipt, owners=(s.owner,))
    assert not settled(recovered, intent, receipt, receipt)
    assert not settled(recovered, replace(intent, writer_epoch=3), receipt)
    assert not settled(recovered, intent, replace(receipt, payload_sha256="f" * 64))
    _, wrong_lineage, _, _ = _successor(s, lineage="b" * 64)
    assert not settled(wrong_lineage, intent, receipt)


def test_witness_binds_result_and_all_metadata_when_source_record_is_missing(scenario):
    from review_sensei_github.v6_recovery_engine.result_persistence_rebuild import (
        result_persistence_witness,
    )

    s = scenario
    source_request = replace(s.request, operation_id=s.hold.operation_id)
    witness = result_persistence_witness(
        source_request, s.result.findings_payload, s.result.required_evidence_digests
    )
    hold = replace(s.hold, missing_evidence=(*s.hold.missing_evidence, witness))
    assert _prove(s, s.result, hold=hold) is not None
    successor, recovered, intent, receipt = _successor(s, hold=hold)

    def settled(hold, recovered):
        return settled_publication_recovery(
            _collect(s.owner, s.plan, hold, successor, recovered, intent, receipt),
            hold,
            request=s.request,
            validated_owners=(s.owner, successor),
        )

    assert settled(hold, recovered)
    assert not settled(
        hold,
        replace(
            recovered,
            required_evidence_digests=(
                *recovered.required_evidence_digests,
                "unexpected",
            ),
        ),
    )
    legacy_successor, legacy_recovered, legacy_intent, legacy_receipt = _successor(s)
    assert not settled_publication_recovery(
        _collect(
            s.owner,
            s.plan,
            s.hold,
            legacy_successor,
            legacy_recovered,
            legacy_intent,
            legacy_receipt,
        ),
        s.hold,
        request=s.request,
        validated_owners=(s.owner, legacy_successor),
    )


def test_confirmed_post_hold_check_is_not_an_uncertain_native_effect(scenario):
    s = scenario
    op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A}:check"
    intent = WriteIntentRecord(
        record_id=f"intent:{op}:1",
        operation_id=op,
        writer_epoch=1,
        generation=1,
        pr_head_sha=HEAD_A,
        effect_kind="check_run",
        payload_sha256="1" * 64,
        target_digest="2" * 64,
        target_location=f"/repos/{OWNER}/{REPO}/check-runs",
    )
    receipt = CompletionReceiptRecord(
        record_id=f"receipt:{op}:1",
        operation_id=op,
        writer_epoch=1,
        github_effect_id=123,
        payload_sha256=intent.payload_sha256,
        completed_at=s.owner.acquired_at,
    )

    def prove(*tail):
        return prove_result_persistence_recovery(
            _collect(s.owner, s.plan, s.hold, s.result, *tail),
            s.hold,
            request=s.request,
            owner_comment_id=100,
            verified_owner=s.owner,
        )

    assert prove(intent, receipt) is not None
    assert prove(intent) is None
    assert prove(intent, replace(receipt, payload_sha256="3" * 64)) is None
    assert (
        prove(replace(intent, target_location="/wrong-check-target"), receipt) is None
    )


def test_result_recovery_never_copies_nonzero_or_unknown_post_batch_charges(scenario):
    from review_sensei_github.v6_recovery_engine.ledger_window import (
        _summarize_operation_provider_calls,
    )

    s = scenario
    no_charge_witness = tuple(
        tag
        for tag in s.result.required_evidence_digests
        if not tag.startswith(_POST_BATCH_CALLS)
    )
    for post_tags in (
        (),
        (f"{_POST_BATCH_CALLS}2",),
        (f"{_POST_BATCH_CALLS}0", f"{_POST_BATCH_CALLS}2"),
        (f"{_POST_BATCH_CALLS}unknown",),
    ):
        original = replace(
            s.result,
            required_evidence_digests=(*no_charge_witness, *post_tags),
        )
        assert _prove(s, original) is None

    charged = replace(
        s.result,
        required_evidence_digests=(*no_charge_witness, f"{_POST_BATCH_CALLS}2"),
    )
    ledger = _collect(s.owner, s.plan, charged, s.hold)
    assert _summarize_operation_provider_calls(
        ledger, operation_id=charged.operation_id
    ) == (2, False, 2)

    # A recovered-looking ID is never a way to waive charges or manufacture a
    # prior settlement without authenticated source evidence.
    successor, recovered, intent, receipt = _successor(s)
    recovered = replace(
        recovered, required_evidence_digests=charged.required_evidence_digests
    )
    ledger = _collect(s.owner, s.plan, s.hold, successor, recovered, intent, receipt)
    assert _summarize_operation_provider_calls(
        ledger, operation_id=recovered.operation_id
    ) == (2, False, 2)
    assert not settled_publication_recovery(
        ledger, s.hold, request=s.request, validated_owners=(s.owner, successor)
    )
    assert not settled_publication_recovery(
        _collect(
            s.owner, s.plan, charged, s.hold, successor, recovered, intent, receipt
        ),
        s.hold,
        request=s.request,
        validated_owners=(s.owner, successor),
    )


def test_superseded_unrecoverable_result_persistence_hold_rules(scenario):
    from review_sensei_github.v6_recovery_engine.result_persistence_rebuild import (
        result_persistence_witness,
    )
    from review_sensei_github.v6_recovery_engine.result_persistence_recovery import (
        superseded_unrecoverable_result_persistence_hold,
    )
    from review_sensei_github.v6_recovery_ledger import (
        BatchOutputRecord,
        ReassessmentPartRecord,
    )

    s = scenario
    source_request = replace(s.request, operation_id=s.hold.operation_id)
    witness = result_persistence_witness(
        source_request, s.result.findings_payload, s.result.required_evidence_digests
    )
    witnessed_hold = replace(
        s.hold, missing_evidence=(*s.hold.missing_evidence, witness)
    )
    batch_output = BatchOutputRecord(
        record_id=f"batch-output:{s.hold.operation_id}:{s.dispatch.batch_id}:1",
        operation_id=s.hold.operation_id,
        batch_id=s.dispatch.batch_id,
        plan_sha256=s.dispatch.plan_sha256,
        hunk_ids_reviewed=("h1",),
        summary="Batch complete.",
        findings=(),
        provider="fixture-provider",
        provider_calls=1,
    )

    def check(
        *extra,
        hold=s.hold,
        extra_owners=(),
        max_generation=1,
        current_head_sha=HEAD_A,
        operation_id="v6:101:1:rescan:9001",
        fresh_pull_request_review=False,
        allow_same_head_rescan=False,
        current_scope=None,
    ):
        collected = _collect(
            s.owner,
            s.plan,
            s.dispatch,
            batch_output,
            *extra,
            hold,
            *extra_owners,
        )
        return superseded_unrecoverable_result_persistence_hold(
            collected,
            hold,
            request=replace(s.request, operation_id=operation_id),
            validated_owners=(s.owner, *extra_owners),
            max_generation=max_generation,
            current_head_sha=current_head_sha,
            operation_id=operation_id,
            fresh_pull_request_review=fresh_pull_request_review,
            allow_same_head_rescan=allow_same_head_rescan,
            current_scope=current_scope,
        )

    # Unrecoverable pre-witness hold (no witness, no root, no manifest, no parts).
    assert check(allow_same_head_rescan=True) is not None
    # Non-rescan same-head operations (verify / override / review remaining) stay held.
    assert check(allow_same_head_rescan=False, fresh_pull_request_review=False) is None
    assert check(allow_same_head_rescan=False, fresh_pull_request_review=True) is None

    # Recoverable same-head holds on unchanged scope MUST remain held on rescan.
    assert check(s.result, allow_same_head_rescan=True) is None
    assert check(hold=witnessed_hold, allow_same_head_rescan=True) is None
    parts, _ = _parts(s)
    assert check(parts[0], allow_same_head_rescan=True) is None

    # Changed scope allows explicit same-head full rescan even when recoverable.
    for field in ("base_sha", "policy_digest", "configuration_digest"):
        changed = {field: "9" * (40 if field == "base_sha" else 64)}
        assert changed[field] != getattr(s.plan, field)
        assert (
            check(s.result, allow_same_head_rescan=True, current_scope=changed)
            is not None
        )
        assert (
            check(
                hold=witnessed_hold,
                allow_same_head_rescan=True,
                current_scope=changed,
            )
            is not None
        )
        assert (
            check(parts[0], allow_same_head_rescan=True, current_scope=changed)
            is not None
        )
        # Changed scope still refuses without explicit full rescan.
        assert (
            check(s.result, allow_same_head_rescan=False, current_scope=changed) is None
        )

    # New head push supersedes even a recoverable hold on the old head.
    assert (
        check(
            s.result,
            current_head_sha=HEAD_B,
            fresh_pull_request_review=True,
            allow_same_head_rescan=False,
        )
        is not None
    )
    assert (
        check(
            s.result,
            current_head_sha=HEAD_B,
            fresh_pull_request_review=False,
            allow_same_head_rescan=True,
        )
        is not None
    )
    assert (
        check(
            s.result,
            current_head_sha=HEAD_B,
            fresh_pull_request_review=False,
            allow_same_head_rescan=False,
        )
        is None
    )

    # _prove_source failures always hold (e.g., native pr_review_publish intent).
    native_intent = WriteIntentRecord(
        record_id=f"intent:{s.hold.operation_id}:1",
        operation_id=s.hold.operation_id,
        writer_epoch=1,
        generation=1,
        pr_head_sha=HEAD_A,
        effect_kind="pr_review_publish",
        payload_sha256="1" * 64,
        target_digest="2" * 64,
        target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
    )
    assert check(native_intent, allow_same_head_rescan=True) is None

    # Unconfirmed deferred decision intent keeps the hold in force.
    from review_sensei_github.v6_deferred_decision import deferred_decision_prefix

    deferred_intent = ReassessmentPartRecord(
        record_id=f"{deferred_decision_prefix(s.hold.operation_id)}0001",
        operation_id=s.hold.operation_id,
        pr_head_sha=HEAD_A,
        binding="3" * 64,
        part_payload={
            "kind": "intent",
            "originating_batch_id": s.dispatch.batch_id,
            "request_seq": 0,
            "request_digest": "4" * 64,
        },
    )
    assert check(deferred_intent, allow_same_head_rescan=True) is None

    # Already superseded in an earlier generation (gen N+2+ verify/override):
    # (a) later owner on a newer head clears the old hold.
    moved_owner = _make_owner_record(
        slot_key=s.owner.slot_key,
        operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_B[:12]}:pr_review_publish",
        generation=2,
        lease_epoch=2,
        pr_head_sha=HEAD_B,
    )
    assert (
        check(
            extra_owners=(moved_owner,),
            max_generation=2,
            current_head_sha=HEAD_B,
            operation_id="v6:101:1:command:9999",
            allow_same_head_rescan=False,
        )
        is not None
    )
    # (b) aborted same-head rescan owner with no plan/receipt does NOT clear it.
    aborted_rescan_owner = _make_owner_record(
        slot_key=s.owner.slot_key,
        operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:8001",
        generation=2,
        lease_epoch=2,
        pr_head_sha=HEAD_A,
    )
    assert (
        check(
            extra_owners=(aborted_rescan_owner,),
            max_generation=2,
            current_head_sha=HEAD_A,
            operation_id="v6:101:1:command:9999",
            allow_same_head_rescan=False,
        )
        is None
    )
    # (c) same-head rescan owner WITH its own verified batch plan DOES clear it.
    rescan_plan, _, _ = _build_batch_plan(
        operation_id=aborted_rescan_owner.operation_id
    )
    collected_with_plan = _collect(
        s.owner,
        s.plan,
        s.dispatch,
        batch_output,
        s.hold,
        aborted_rescan_owner,
        rescan_plan,
    )
    assert (
        superseded_unrecoverable_result_persistence_hold(
            collected_with_plan,
            s.hold,
            request=replace(s.request, operation_id="v6:101:1:command:9999"),
            validated_owners=(s.owner, aborted_rescan_owner),
            max_generation=2,
            current_head_sha=HEAD_A,
            operation_id="v6:101:1:command:9999",
            fresh_pull_request_review=False,
            allow_same_head_rescan=False,
        )
        is not None
    )

    # Fail-closed: absent or partial current_scope does NOT clear a witnessed hold.
    assert (
        check(
            hold=witnessed_hold,
            allow_same_head_rescan=True,
            current_scope=None,
        )
        is None
    )
    assert (
        check(
            hold=witnessed_hold,
            allow_same_head_rescan=True,
            current_scope={"base_sha": s.plan.base_sha},
        )
        is None
    )

    # A same-head rescan successor with a matching-scope plan must NOT clear a
    # recoverable witnessed hold; a verified plan with a different scope DOES.
    collected_witnessed_same_scope = _collect(
        s.owner,
        s.plan,
        s.dispatch,
        batch_output,
        witnessed_hold,
        aborted_rescan_owner,
        rescan_plan,
    )
    assert (
        superseded_unrecoverable_result_persistence_hold(
            collected_witnessed_same_scope,
            witnessed_hold,
            request=replace(s.request, operation_id="v6:101:1:command:9999"),
            validated_owners=(s.owner, aborted_rescan_owner),
            max_generation=2,
            current_head_sha=HEAD_A,
            operation_id="v6:101:1:command:9999",
            fresh_pull_request_review=False,
            allow_same_head_rescan=False,
        )
        is None
    )
    changed_rescan_plan = replace(rescan_plan, policy_digest="9" * 64)
    assert changed_rescan_plan.policy_digest != s.plan.policy_digest
    collected_witnessed_diff_scope = _collect(
        s.owner,
        s.plan,
        s.dispatch,
        batch_output,
        witnessed_hold,
        aborted_rescan_owner,
        changed_rescan_plan,
    )
    assert (
        superseded_unrecoverable_result_persistence_hold(
            collected_witnessed_diff_scope,
            witnessed_hold,
            request=replace(s.request, operation_id="v6:101:1:command:9999"),
            validated_owners=(s.owner, aborted_rescan_owner),
            max_generation=2,
            current_head_sha=HEAD_A,
            operation_id="v6:101:1:command:9999",
            fresh_pull_request_review=False,
            allow_same_head_rescan=False,
        )
        is not None
    )
