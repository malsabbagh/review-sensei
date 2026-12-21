"""Read-only proof of a complete result behind a historical persistence hold."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace

from review_sensei.bounded_evidence import partition_evidence
from review_sensei.errors import ReviewInputError

from ..v6_deferred_decision import (
    deferred_decision_call_summary,
    deferred_decision_prefix,
)
from ..v6_finding_markers import finding_publication_scope
from ..v6_fresh_analysis.decision_scoping import (
    require_classified_review_findings,
    v6_review_envelope_from_payloads,
)
from ..v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchOutputRecord,
    BatchPlanManifestRecord,
    BatchPlanRecord,
    DurableHoldRecord,
    OwnerMarkerRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    V6LedgerRecord,
    _to_json_compatible,
    canonical_sha256,
    record_to_dict,
)
from .batch_planning import (
    _evidence_binding_for_request,
    _input_binding_tags,
    _reconstruct_partitioned_result,
    _request_input_digest,
    _split_v6_binding_tags,
)
from .effects_and_fencing import _exact_ledger_marker_at
from .ledger_window import (
    _POST_BATCH_CALLS,
    _POST_BATCH_PRIMARY_CALLS,
    _CollectedLedger,
    _summarize_operation_provider_calls,
)
from .models import RecoveryRequest

_RESULT_WITNESS = re.compile(r"result_witness:v1:[0-9a-f]{64}")

_PLAN_SCOPE_FIELDS = (
    "base_sha",
    "merge_base_sha",
    "inventory_sha256",
    "policy_digest",
    "configuration_digest",
)


@dataclass(frozen=True)
class ProvedResultPersistence:
    hold_comment_id: int
    result_comment_id: int
    source_plan: BatchPlanRecord
    result: UnresolvedResultRecord
    source_provider_calls: int


def result_persistence_hold_matches(
    hold: DurableHoldRecord,
    *,
    slot_key: str | None,
    generation: int | None,
    lease_epoch: int | None,
    head_sha: str | None,
) -> bool:
    """Recognize only the exact unresolved historical persistence sentinel."""
    evidence = hold.missing_evidence
    return (
        slot_key is not None
        and generation is not None
        and lease_epoch is not None
        and head_sha is not None
        and hold.slot_key == slot_key
        and hold.generation == generation
        and hold.lease_epoch == lease_epoch
        and hold.pr_head_sha == head_sha
        and hold.resolved_by_record_id is None
        and hold.reason_code == "ambiguous_write_outcome"
        and evidence[:1] == (f"result_persistence:{hold.operation_id}:{head_sha}",)
        and (
            len(evidence) == 1
            or (
                len(evidence) == 2
                and _RESULT_WITNESS.fullmatch(evidence[1]) is not None
            )
        )
    )


def _comment_id(
    collected: _CollectedLedger, request: RecoveryRequest, record: V6LedgerRecord
) -> int | None:
    record_id = getattr(record, "record_id", None)
    if not isinstance(record_id, str):
        return None
    cid = collected.comment_ids_by_record_id.get(record_id)
    if (
        type(cid) is int
        and cid > 0
        and _exact_ledger_marker_at(
            collected.app_marker_comments,
            request=request,
            record=record,
            comment_id=cid,
        )
    ):
        return cid
    return None


def _prove_source(
    collected: _CollectedLedger,
    hold: DurableHoldRecord,
    *,
    request: RecoveryRequest,
    owner_comment_id: int,
    verified_owner: OwnerMarkerRecord,
) -> tuple[BatchPlanRecord, int] | None:
    """Prove retained evidence; do not mutate the slot, ledger, or PR.

    Call only after a complete PR scan and owner lineage attestation. Before
    publishing, call again with all current input bindings and the current head.
    Absent current bindings are for pre-fence screening only.
    """

    op = hold.operation_id
    head = request.ownership_proof.pr_head_sha
    if (
        request.expected_app_id is None
        or request.repository_id != request.ownership_proof.repository_id
        or request.pull_request != request.ownership_proof.pull_request
        or request.effect_kind != "pr_review_publish"
        or collected.malformed_app_markers
        or not result_persistence_hold_matches(
            hold,
            slot_key=request.slot_key,
            generation=verified_owner.generation,
            lease_epoch=verified_owner.lease_epoch,
            head_sha=head,
        )
        or verified_owner.operation_id != op
        or verified_owner.slot_key != hold.slot_key
        or verified_owner.pr_head_sha != head
        or [
            owner
            for owner in collected.owners
            if owner.slot_key == hold.slot_key and owner.generation == hold.generation
        ]
        != [verified_owner]
        or [h for h in collected.holds if h.record_id == hold.record_id] != [hold]
    ):
        return None

    def comment_id(record: V6LedgerRecord) -> int | None:
        return _comment_id(collected, request, record)

    hold_cid = comment_id(hold)
    owner_cid = comment_id(verified_owner)
    if (
        hold_cid is None
        or owner_cid is None
        or owner_cid != owner_comment_id
        or owner_cid >= hold_cid
    ):
        return None

    def belongs(operation_id: str) -> bool:
        return operation_id == op or operation_id.startswith(f"{op}:")

    # The hosted runner can publish one action-required status check after
    # writing the hold. A fully receipted exact check is not native publication.
    # Any other write, or uncertain check submission, belongs to ordinary
    # effect reconciliation and must not acquire a new writer through this route.
    intents = [
        i
        for i in collected.intents
        if belongs(i.operation_id)
        or i.generation == hold.generation
        or (i.pr_head_sha == head and i.writer_epoch == hold.lease_epoch)
    ]
    receipts = [
        r
        for r in collected.receipts
        if belongs(r.operation_id) or r.writer_epoch == hold.lease_epoch
    ]
    if any(
        belongs(p.operation_id)
        or (p.slot_key == hold.slot_key and p.generation == hold.generation)
        for p in collected.non_submissions
    ):
        return None
    if intents or receipts:
        if len(intents) != 1 or len(receipts) != 1:
            return None
        check, receipt = intents[0], receipts[0]
        check_cid, receipt_cid = comment_id(check), comment_id(receipt)
        check_op = f"v6:{request.repository_id}:{request.pull_request}:{head}:check"
        if (
            check_cid is None
            or receipt_cid is None
            or not hold_cid < check_cid < receipt_cid
            or check.operation_id != check_op
            or receipt.operation_id != check_op
            or check.pr_head_sha != head
            or check.generation != hold.generation
            or check.writer_epoch != hold.lease_epoch
            or receipt.writer_epoch != hold.lease_epoch
            or check.effect_kind != "check_run"
            or check.target_location
            != f"/repos/{request.owner}/{request.repo}/check-runs"
            or check.payload_sha256 != receipt.payload_sha256
            or re.fullmatch(r"[1-9][0-9]*", str(receipt.github_effect_id)) is None
        ):
            return None

    all_plans: tuple[BatchPlanRecord | BatchPlanManifestRecord, ...] = (
        *collected.batch_plans,
        *collected.batch_plan_manifests,
    )
    plans = tuple(p for p in all_plans if p.operation_id == op)
    plan_cid = comment_id(plans[0]) if len(plans) == 1 else None
    if (
        plan_cid is None
        or plans[0].pr_head_sha != head
        or not owner_cid < plan_cid < hold_cid
    ):
        return None
    if any(
        part.pr_head_sha != head
        or (cid := comment_id(part)) is None
        or not owner_cid < cid < plan_cid
        for part in collected.batch_plan_parts
        if part.operation_id == op
    ):
        return None
    verified_plan = collected.verified_plan_and_prompts(
        operation_id=op, pr_head_sha=head
    )
    if verified_plan is None:
        return None
    plan, plan_digest, prompts = verified_plan
    if any(
        getattr(request, field) not in (None, getattr(plan, field))
        for field in _PLAN_SCOPE_FIELDS
    ):
        return None

    dispatches = [d for d in collected.batch_dispatches if d.operation_id == op]
    all_outcomes: tuple[BatchAttemptRecord | BatchOutputRecord, ...] = (
        *collected.batch_attempts,
        *collected.batch_outputs,
    )
    outcomes = [o for o in all_outcomes if o.operation_id == op]
    dispatch_keys = {(d.batch_id, d.attempt) for d in dispatches}
    outcome_keys = {(o.batch_id, o.attempt) for o in outcomes}
    if (
        len(dispatch_keys) != len(dispatches)
        or len(outcome_keys) != len(outcomes)
        or outcome_keys != dispatch_keys
        or any(
            d.generation != hold.generation
            or d.plan_sha256 != plan_digest
            or d.prompt_sha256 != prompts.get(d.batch_id)
            or (cid := comment_id(d)) is None
            or not plan_cid < cid < hold_cid
            for d in dispatches
        )
        or any(
            o.plan_sha256 != plan_digest
            or (cid := comment_id(o)) is None
            or not plan_cid < cid < hold_cid
            for o in outcomes
        )
    ):
        return None

    return plan, hold_cid


def prove_result_persistence_source(
    collected: _CollectedLedger,
    hold: DurableHoldRecord,
    *,
    request: RecoveryRequest,
    owner_comment_id: int,
    verified_owner: OwnerMarkerRecord,
) -> BatchPlanRecord | None:
    """Verify the original held batch plan, not that its aggregate can be rebuilt."""
    proof = _prove_source(
        collected,
        hold,
        request=request,
        owner_comment_id=owner_comment_id,
        verified_owner=verified_owner,
    )
    return proof[0] if proof is not None else None


def _has_zero_post_batch_charge(
    collected: _CollectedLedger,
    source_plan: BatchPlanRecord,
    result: UnresolvedResultRecord,
) -> bool:
    """Only copy explicit zero spend until accounting recognizes authenticated aliases.

    The ordinary accounting reader is operation-scoped: storing a nonzero cost
    under both the historical writer and the successor would count both. Never
    infer zero from a recovery record ID or remove the original charge.
    """
    digests = result.required_evidence_digests
    provider_tags = tuple(tag for tag in digests if tag.startswith(_POST_BATCH_CALLS))
    primary_tags = tuple(
        tag for tag in digests if tag.startswith(_POST_BATCH_PRIMARY_CALLS)
    )
    deferred_prefix = deferred_decision_prefix(source_plan.operation_id)
    return (
        provider_tags == (f"{_POST_BATCH_CALLS}0",)
        and primary_tags
        == (
            (f"{_POST_BATCH_PRIMARY_CALLS}0",)
            if source_plan.primary_call_budget
            else ()
        )
        # An explicit zero aggregate cannot erase a potential provider request
        # witnessed by an original deferred intent or outcome.
        and not any(
            part.record_id.startswith(deferred_prefix)
            and part.part_payload.get("kind") in ("intent", "outcome")
            for part in collected.assessment_parts
        )
    )


def prove_result_persistence_recovery(
    collected: _CollectedLedger,
    hold: DurableHoldRecord,
    *,
    request: RecoveryRequest,
    owner_comment_id: int,
    verified_owner: OwnerMarkerRecord,
) -> ProvedResultPersistence | None:
    """Verify the exact inline or complete multipart aggregate, without writing."""
    source = _prove_source(
        collected,
        hold,
        request=request,
        owner_comment_id=owner_comment_id,
        verified_owner=verified_owner,
    )
    if source is None:
        return None
    plan, hold_cid = source
    source_request = replace(
        request,
        operation_id=hold.operation_id,
        **{field: getattr(plan, field) for field in _PLAN_SCOPE_FIELDS},
    )
    aggregate = _verified_aggregate(
        collected,
        request=source_request,
        plan=plan,
        owner_cid=owner_comment_id,
    )
    if aggregate is None:
        return None
    result, result_cid = aggregate
    if not _has_zero_post_batch_charge(
        collected, plan, result
    ) or not _matches_hold_witness(hold, source_request, result):
        return None
    known_calls, unknown_calls, _ = _summarize_operation_provider_calls(
        collected, operation_id=hold.operation_id
    )
    if unknown_calls or known_calls is None:
        return None
    return ProvedResultPersistence(hold_cid, result_cid, plan, result, known_calls)


def _matches_hold_witness(
    hold: DurableHoldRecord,
    source_request: RecoveryRequest,
    result: UnresolvedResultRecord,
) -> bool:
    if len(hold.missing_evidence) == 1:
        return True
    from .result_persistence_rebuild import result_persistence_witness

    return hold.missing_evidence[1] == result_persistence_witness(
        source_request, result.findings_payload, result.required_evidence_digests
    )


def _verified_aggregate(
    collected: _CollectedLedger,
    *,
    request: RecoveryRequest,
    plan: BatchPlanRecord,
    owner_cid: int,
    lineage: str = "",
) -> tuple[UnresolvedResultRecord, int] | None:
    op, head = request.operation_id, request.ownership_proof.pr_head_sha
    plan_scope = {field: getattr(plan, field) for field in _PLAN_SCOPE_FIELDS}

    def comment_id(record: V6LedgerRecord) -> int | None:
        return _comment_id(collected, request, record)

    inline = [r for r in collected.unresolved_results if r.operation_id == op]
    manifests = [m for m in collected.result_manifests if m.operation_id == op]
    parts = [
        p
        for p in collected.result_parts
        if p.operation_id == op and not p.record_id.startswith("batch-part:")
    ]
    candidates: list[UnresolvedResultRecord | ResultManifestRecord] = [
        *inline,
        *manifests,
    ]
    if len(candidates) != 1:
        return None
    record = candidates[0]
    result_cid = comment_id(record)
    suffix = (
        f"{op}:{head[:12]}:{lineage}{_request_input_digest(request, pr_head_sha=head)}"
    )
    prefix = "result" if inline else "result-manifest"
    if (
        result_cid is None
        or record.pr_head_sha != head
        or record.record_id != f"{prefix}:{suffix}"
        or owner_cid >= result_cid
    ):
        return None
    try:
        if inline:
            if parts:
                return None
            result = inline[0]
        else:
            manifest = manifests[0]
            if (
                len(parts) != len(manifest.part_record_ids)
                or set(manifest.part_record_ids) != {part.record_id for part in parts}
                or any(
                    part.record_id != f"result-part:{suffix}:{part.part_index:03d}"
                    or (cid := comment_id(part)) is None
                    or not owner_cid < cid < result_cid
                    for part in parts
                )
            ):
                return None
            result = _reconstruct_partitioned_result(
                request=request,
                manifest_rec=manifest,
                result_parts=parts,
                comment_ids_by_record_id=collected.comment_ids_by_record_id,
            )
        if canonical_sha256(result.findings_payload) != result.payload_sha256:
            return None
        tags, plain = _split_v6_binding_tags(result.required_evidence_digests)
        expected_tags = _input_binding_tags(request, pr_head_sha=head)
        if (
            len(tags) != len(expected_tags)
            or any(
                result.required_evidence_digests.count(tag) != 1
                or sum(
                    d.startswith(tag.rsplit(":", 1)[0] + ":")
                    for d in result.required_evidence_digests
                )
                != 1
                for tag in expected_tags
            )
            or any(
                result.required_evidence_digests.count(f"v6:{field}:{value}") != 1
                or sum(
                    d.startswith(f"v6:{field}:")
                    for d in result.required_evidence_digests
                )
                != 1
                for field, value in plan_scope.items()
            )
            or (
                request.observed_evidence_digests is not None
                and not set(plain).issubset(request.observed_evidence_digests)
            )
        ):
            return None
        envelope = v6_review_envelope_from_payloads(result.findings_payload)
        if (
            envelope is None
            or len(result.findings_payload) != 1
            or (envelope.get("inventory_sha256") != plan.inventory_sha256)
        ):
            return None
        require_classified_review_findings(envelope)
        comments = envelope.get("comments")
        if not isinstance(comments, list):
            return None
        for comment in comments:
            scope = finding_publication_scope(comment.get("body"))
            if scope is None or scope[:4] != (
                request.repository_id,
                request.pull_request,
                head,
                plan.base_sha,
            ):
                return None
    except (ReviewInputError, TypeError, ValueError, AttributeError):
        return None
    return result, result_cid


def settled_publication_recovery(
    collected: _CollectedLedger,
    hold: DurableHoldRecord,
    *,
    request: RecoveryRequest,
    validated_owners: Sequence[OwnerMarkerRecord],
) -> bool:
    """Recognize an independently receipted recovery, never a superseding owner alone."""

    lineage = f"recovered:{canonical_sha256(record_to_dict(hold))}:"
    historical_owners = [
        owner
        for owner in validated_owners
        if owner.operation_id == hold.operation_id
        and owner.slot_key == hold.slot_key
        and owner.generation == hold.generation
        and owner.lease_epoch == hold.lease_epoch
        and owner.pr_head_sha == hold.pr_head_sha
    ]
    roots: tuple[UnresolvedResultRecord | ResultManifestRecord, ...] = (
        *collected.unresolved_results,
        *collected.result_manifests,
    )
    recovered_roots = [root for root in roots if lineage in root.record_id]
    if len(historical_owners) != 1 or len(recovered_roots) != 1:
        return False
    old_owner = historical_owners[0]
    old_owner_cid = _comment_id(collected, request, old_owner)
    if old_owner_cid is None:
        return False

    root = recovered_roots[0]
    op, head = root.operation_id, hold.pr_head_sha
    namespace = re.escape(f"v6:{request.repository_id}:{request.pull_request}")
    if (
        op == hold.operation_id
        or root.pr_head_sha != head
        or re.fullmatch(rf"{namespace}:(?:rescan|dispatch):[1-9][0-9]*", op) is None
    ):
        return False

    historical_request = replace(
        request,
        operation_id=hold.operation_id,
        ownership_proof=replace(request.ownership_proof, pr_head_sha=head),
        observed_evidence_digests=None,
        effect_kind="pr_review_publish",
        base_sha=None,
        merge_base_sha=None,
        inventory_sha256=None,
        policy_digest=None,
        configuration_digest=None,
    )
    source = _prove_source(
        collected,
        hold,
        request=historical_request,
        owner_comment_id=old_owner_cid,
        verified_owner=old_owner,
    )
    if source is None:
        return False
    plan, hold_cid = source
    historical_request = replace(
        historical_request,
        **{field: getattr(plan, field) for field in _PLAN_SCOPE_FIELDS},
    )

    successors = [owner for owner in validated_owners if owner.operation_id == op]
    if len(successors) != 1:
        return False
    successor = successors[0]
    owner_cid = _comment_id(collected, request, successor)
    if (
        owner_cid is None
        or owner_cid <= hold_cid
        or successor.slot_key != hold.slot_key
        or successor.generation <= hold.generation
        or successor.lease_epoch <= hold.lease_epoch
        or successor.pr_head_sha != head
        or [
            owner
            for owner in collected.owners
            if owner.slot_key == hold.slot_key
            and owner.generation == successor.generation
        ]
        != [successor]
    ):
        return False
    aggregate = _verified_aggregate(
        collected,
        request=replace(historical_request, operation_id=op),
        plan=plan,
        owner_cid=owner_cid,
        lineage=lineage,
    )
    if aggregate is None:
        return False
    result, result_cid = aggregate
    if not _has_zero_post_batch_charge(
        collected, plan, result
    ) or not _matches_hold_witness(hold, historical_request, result):
        return False

    if not _matches_source_storage(
        collected,
        hold,
        historical_request,
        plan,
        result,
        old_owner_cid=old_owner_cid,
        hold_cid=hold_cid,
    ):
        return False

    intents = [intent for intent in collected.intents if intent.operation_id == op]
    receipts = [receipt for receipt in collected.receipts if receipt.operation_id == op]
    if len(intents) != 1 or len(receipts) != 1:
        return False
    intent, receipt = intents[0], receipts[0]
    intent_cid = _comment_id(collected, request, intent)
    receipt_cid = _comment_id(collected, request, receipt)
    effect_id = str(receipt.github_effect_id)
    return (
        intent_cid is not None
        and receipt_cid is not None
        and result_cid < intent_cid < receipt_cid
        and intent.pr_head_sha == head
        and intent.generation == successor.generation
        and intent.writer_epoch == receipt.writer_epoch == successor.lease_epoch
        and intent.effect_kind == "pr_review_publish"
        and intent.target_location
        == f"/repos/{request.owner}/{request.repo}/pulls/{request.pull_request}/reviews"
        and intent.payload_sha256 == receipt.payload_sha256 == result.payload_sha256
        and re.fullmatch(r"[0-9a-f]{64}", intent.target_digest) is not None
        and re.fullmatch(r"[1-9][0-9]*", effect_id) is not None
        and sum(str(r.github_effect_id) == effect_id for r in collected.receipts) == 1
        and not any(
            p.operation_id == op and p.generation == successor.generation
            for p in collected.non_submissions
        )
    )


def _matches_source_storage(
    collected: _CollectedLedger,
    hold: DurableHoldRecord,
    request: RecoveryRequest,
    plan: BatchPlanRecord,
    result: UnresolvedResultRecord,
    *,
    old_owner_cid: int,
    hold_cid: int,
) -> bool:
    op, head = hold.operation_id, hold.pr_head_sha
    if any(r.operation_id == op for r in collected.unresolved_results) or any(
        r.operation_id == op for r in collected.result_manifests
    ):
        source = _verified_aggregate(
            collected, request=request, plan=plan, owner_cid=old_owner_cid
        )
        return (
            source is not None
            and source[0].payload_sha256 == result.payload_sha256
            and source[0].required_evidence_digests == result.required_evidence_digests
        )
    orphan_parts = [
        p
        for p in collected.result_parts
        if p.operation_id == op and not p.record_id.startswith("batch-part:")
    ]
    if not orphan_parts:
        # A pre-witness record without any result bytes cannot settle this way.
        return len(hold.missing_evidence) == 2
    if len({part.part_index for part in orphan_parts}) != len(orphan_parts):
        return False
    try:
        expected_parts = partition_evidence(
            {"findings_payload": _to_json_compatible(result.findings_payload)},
            binding=_evidence_binding_for_request(request, pr_head_sha=head),
            item_count=len(result.findings_payload),
        )
        suffix = f"{op}:{head[:12]}:{_request_input_digest(request, pr_head_sha=head)}"
        for part in orphan_parts:
            cid = _comment_id(collected, request, part)
            if (
                cid is None
                or not old_owner_cid < cid < hold_cid
                or part.part_index >= len(expected_parts)
            ):
                return False
            expected = expected_parts[part.part_index]
            if part != ResultPartRecord(
                record_id=f"result-part:{suffix}:{part.part_index:03d}",
                operation_id=op,
                pr_head_sha=head,
                payload_sha256=result.payload_sha256,
                part_index=part.part_index,
                part_count=len(expected_parts),
                part_sha256=canonical_sha256(expected),
                part_payload=expected,
            ):
                return False
    except (ReviewInputError, TypeError, ValueError):
        return False
    return True


def superseded_unrecoverable_result_persistence_hold(
    collected: _CollectedLedger,
    hold: DurableHoldRecord,
    *,
    request: RecoveryRequest,
    validated_owners: Sequence[OwnerMarkerRecord],
    max_generation: int,
    current_head_sha: str | None,
    operation_id: str,
    fresh_pull_request_review: bool,
    allow_same_head_rescan: bool,
    current_scope: Mapping[str, str | None] | None = None,
) -> int | None:
    """Return hold comment ID when a proved pre-intent persistence hold may be superseded.

    Only holds verified by ``_prove_source`` (zero native ``pr_review_publish``
    intents/receipts, fully accounted batch dispatches, known provider calls,
    and zero unconfirmed deferred decision intents) are eligible. Same-head
    recovery remains held unless an explicit full rescan runs against changed
    scope or an unrecoverable pre-witness hold with no saved result/parts.
    """
    if (
        request.expected_app_id is None
        or hold.resolved_by_record_id is not None
        or request.slot_key is None
        or hold.slot_key != request.slot_key
        or hold.reason_code != "ambiguous_write_outcome"
        or hold.operation_id == operation_id
        or hold.generation > max_generation
    ):
        return None
    historical_owners = [
        owner
        for owner in validated_owners
        if owner.slot_key == hold.slot_key
        and owner.generation == hold.generation
        and owner.lease_epoch == hold.lease_epoch
        and owner.operation_id == hold.operation_id
        and owner.pr_head_sha == hold.pr_head_sha
    ]
    if len(historical_owners) != 1:
        return None
    historical_owner = historical_owners[0]
    owner_cid = _comment_id(collected, request, historical_owner)
    if owner_cid is None:
        return None
    historical_request = replace(
        request,
        operation_id=hold.operation_id,
        ownership_proof=replace(request.ownership_proof, pr_head_sha=hold.pr_head_sha),
        effect_kind="pr_review_publish",
        observed_evidence_digests=None,
        base_sha=None,
        merge_base_sha=None,
        inventory_sha256=None,
        policy_digest=None,
        configuration_digest=None,
    )
    source = _prove_source(
        collected,
        hold,
        request=historical_request,
        owner_comment_id=owner_cid,
        verified_owner=historical_owner,
    )
    if source is None:
        return None
    plan, hold_cid = source
    known_calls, unknown_calls, _ = _summarize_operation_provider_calls(
        collected, operation_id=hold.operation_id
    )
    if unknown_calls or known_calls is None:
        return None
    _, _, unconfirmed_deferred = deferred_decision_call_summary(
        collected.assessment_parts, hold.operation_id
    )
    if unconfirmed_deferred:
        return None

    namespace = re.escape(f"v6:{request.repository_id}:{request.pull_request}")
    rescan_or_dispatch_re = re.compile(rf"{namespace}:(?:rescan|dispatch):[1-9][0-9]*")
    if hold.generation < max_generation:
        for owner in validated_owners:
            if (
                owner.slot_key != hold.slot_key
                or not (hold.generation < owner.generation <= max_generation)
                or owner.operation_id in {hold.operation_id, operation_id}
            ):
                continue
            succ_cid = _comment_id(collected, request, owner)
            if succ_cid is None or succ_cid <= hold_cid:
                continue
            if owner.pr_head_sha != hold.pr_head_sha:
                return hold_cid
            if rescan_or_dispatch_re.fullmatch(owner.operation_id) is None:
                continue
            has_verified_plan = (
                collected.verified_plan_and_prompts(
                    operation_id=owner.operation_id,
                    pr_head_sha=owner.pr_head_sha,
                )
                is not None
            )
            has_publish_receipt = any(
                intent.operation_id == owner.operation_id
                and intent.effect_kind == "pr_review_publish"
                and any(
                    receipt.operation_id == owner.operation_id
                    and receipt.payload_sha256 == intent.payload_sha256
                    and receipt.writer_epoch == intent.writer_epoch
                    for receipt in collected.receipts
                )
                for intent in collected.intents
            )
            if has_verified_plan or has_publish_receipt:
                return hold_cid

    if current_head_sha is None:
        return None
    if hold.pr_head_sha != current_head_sha:
        return (
            hold_cid if (fresh_pull_request_review or allow_same_head_rescan) else None
        )

    if not allow_same_head_rescan:
        return None

    scope_changed = current_scope is not None and any(
        isinstance((val := current_scope.get(field)), str)
        and bool(val)
        and val != getattr(plan, field)
        for field in _PLAN_SCOPE_FIELDS
    )
    unrecoverable_legacy = (
        len(hold.missing_evidence) == 1
        and not any(
            r.operation_id == hold.operation_id for r in collected.unresolved_results
        )
        and not any(
            m.operation_id == hold.operation_id for m in collected.result_manifests
        )
        and not any(
            p.operation_id == hold.operation_id
            and not p.record_id.startswith("batch-part:")
            for p in collected.result_parts
        )
    )
    return hold_cid if (scope_changed or unrecoverable_legacy) else None
