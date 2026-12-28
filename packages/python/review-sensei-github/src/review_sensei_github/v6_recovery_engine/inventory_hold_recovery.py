"""Read-only evidence for a single interrupted fetch or rejected service setup."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime
from typing import TYPE_CHECKING

from review_sensei.bounded_evidence import MAX_PARTS
from review_sensei.errors import ReviewSenseiError

from ..v6_credential_matrix import GitHubEventKind
from ..v6_pagination import PaginatedRecord
from ..v6_recovery_ledger import (
    INVENTORY_FAILURE,
    SERVICE_SETUP_EVIDENCE,
    SERVICE_SETUP_FAILURE,
    THROTTLE_MARKER_PREFIX,
    BatchAttemptRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    DurableHoldRecord,
    OwnerMarkerRecord,
    ResultManifestRecord,
    UnresolvedResultRecord,
    canonical_sha256,
    parse_v6_slot_key,
    reconcile_immutable_records,
    record_to_dict,
    verify_app_authored_record,
)
from ..v6_transport import DualCredentialGitHubClient
from .effects_and_fencing import _match_check_run_payload
from .ledger_window import (
    _CARRIED_FINDING_PREFIX,
    _POST_BATCH_CALLS,
    _CollectedLedger,
    _summarize_operation_provider_calls,
)
from .models import RecoveryHold, RecoveryRequest
from .result_persistence_recovery import _comment_id, _verified_aggregate

if TYPE_CHECKING:
    from ..v6_coordinator_client import V6SlotStatus
    from ..v6_native_check import NativeCheck

_INTERRUPTED_FETCH = re.compile(
    r"failed to fetch git blob [a-f0-9]{40}: GitHub HTTP request failed \(RemoteDisconnected\)"
)


def _published_partition(
    ledger: _CollectedLedger,
    *,
    request: RecoveryRequest,
    owner: OwnerMarkerRecord,
    plan: BatchPlanRecord,
    manifest: ResultManifestRecord,
    check: NativeCheck,
) -> UnresolvedResultRecord | None:
    """Read a later automatic review under its own plan, without replaying it."""
    op, head = owner.operation_id, owner.pr_head_sha
    if (
        len(manifest.part_record_ids) > MAX_PARTS
        or op
        != f"v6:{request.repository_id}:{request.pull_request}:{head[:12]}:pr_review_publish"
    ):
        return None
    owner_id = _comment_id(ledger, request, owner)
    plan_id = _comment_id(ledger, request, plan)
    if owner_id is None or plan_id is None or owner_id >= plan_id:
        return None

    # The current event has a different head and may have a different base,
    # inventory, policy and configuration. Use only the historical plan here.
    historical = replace(
        request,
        operation_id=op,
        ownership_proof=replace(request.ownership_proof, pr_head_sha=head),
        has_active_write_lease=False,
        observed_evidence_digests=None,
        base_sha=plan.base_sha,
        merge_base_sha=plan.merge_base_sha,
        inventory_sha256=plan.inventory_sha256,
        policy_digest=plan.policy_digest,
        configuration_digest=plan.configuration_digest,
    )
    aggregate = _verified_aggregate(
        ledger, request=historical, plan=plan, owner_cid=owner_id
    )
    if aggregate is None:
        return None
    result, manifest_id = aggregate
    positions = (plan_id, *manifest.part_comment_ids, manifest_id)
    if any(a >= b for a, b in zip(positions, positions[1:])):
        return None

    # A verified manifest alone says nothing about delivery. Require the
    # published review and its check, in order, from this same writer.
    previous = manifest_id
    path = f"/repos/{request.owner}/{request.repo}/pulls/{request.pull_request}/reviews"
    for operation, kind, target, digest in (
        (op, "pr_review_publish", path, result.payload_sha256),
        (check.op, "check_run", check.path, check.digest),
    ):
        intents = [i for i in ledger.intents if i.operation_id == operation]
        receipts = [r for r in ledger.receipts if r.operation_id == operation]
        if len(intents) != 1 or len(receipts) != 1:
            return None
        intent, receipt = intents[0], receipts[0]
        intent_id = _comment_id(ledger, request, intent)
        receipt_id = _comment_id(ledger, request, receipt)
        if (
            intent_id is None
            or receipt_id is None
            or not previous < intent_id < receipt_id
            or intent.generation != owner.generation
            or intent.pr_head_sha != head
            or intent.effect_kind != kind
            or intent.target_location != target
            or intent.record_id != f"intent:{operation}:{owner.lease_epoch}"
            or receipt.record_id != f"receipt:{operation}:{owner.lease_epoch}"
            or not intent.writer_epoch == receipt.writer_epoch == owner.lease_epoch
            or not intent.payload_sha256 == receipt.payload_sha256 == digest
            or type(receipt.github_effect_id) is not int
        ):
            return None
        previous = receipt_id
    return result


def _published_history(
    ledger: _CollectedLedger,
    owners: Sequence[OwnerMarkerRecord],
    *,
    request: RecoveryRequest,
    hold: DurableHoldRecord,
    check: NativeCheck,
) -> bool:
    """Exclude unfinished work. Earlier receipted reviews retain their original costs and verdicts."""
    summary = reconcile_immutable_records(ledger.intents, ledger.receipts)
    if (
        summary.conflicting_records
        or summary.orphan_receipts
        or summary.unreconciled_intents
        or ledger.non_submissions
        or ledger.hints
        or any(p.record_id.startswith("batch-part:") for p in ledger.result_parts)
        or any(
            not output.findings and output.summary.startswith("__partitioned__:")
            for output in ledger.batch_outputs
        )
        or {p.operation_id for p in ledger.result_parts}
        != {m.operation_id for m in ledger.result_manifests}
        or ledger.batch_plan_parts
        or ledger.batch_plan_manifests
    ):
        return False
    # Each operation has exactly one result in one physical representation.
    # The original records stay intact for call and dispatch accounting.
    by_op = {o.operation_id: o for o in owners}
    roots: tuple[UnresolvedResultRecord | ResultManifestRecord, ...] = (
        *ledger.unresolved_results,
        *ledger.result_manifests,
    )
    results_by_op = {r.operation_id: r for r in roots}
    writers = {(o.generation, o.lease_epoch, o.pr_head_sha) for o in ledger.owners}
    if (
        any(
            (i.generation, i.writer_epoch, i.pr_head_sha) not in writers
            for i in ledger.intents
        )
        or len(by_op) != len(owners)
        or len(ledger.batch_plans) != len(owners)
        or len(roots) != len(owners)
        or results_by_op.keys() != by_op.keys()
        or len(ledger.intents) != len(summary.matched_receipts)
        or len(ledger.receipts) != len(summary.matched_receipts)
        or {(i.operation_id, i.writer_epoch) for i in ledger.intents}
        != {(r.operation_id, r.writer_epoch) for r in ledger.receipts}
    ):
        return False
    for op, owner in by_op.items():
        verified = ledger.verified_plan_and_prompts(
            operation_id=op, pr_head_sha=owner.pr_head_sha
        )
        if verified is None:
            return False
        plan, digest, prompts = verified
        root = results_by_op[op]
        if isinstance(root, ResultManifestRecord):
            if owner.generation <= hold.generation:
                return False
            result = _published_partition(
                ledger,
                request=request,
                owner=owner,
                plan=plan,
                manifest=root,
                check=replace(check, head=owner.pr_head_sha),
            )
        else:
            result = root
        if (
            result is None
            or result.pr_head_sha != owner.pr_head_sha
            or canonical_sha256(result.findings_payload) != result.payload_sha256
            or not any(
                i.operation_id == op
                and i.generation == owner.generation
                and i.writer_epoch == owner.lease_epoch
                and i.pr_head_sha == owner.pr_head_sha
                and i.payload_sha256 == result.payload_sha256
                and i.effect_kind == "pr_review_publish"
                for i in ledger.intents
            )
            or _summarize_operation_provider_calls(ledger, operation_id=op)[1]
        ):
            return False
        claims = [p for p in ledger.assessment_parts if p.operation_id == op]
        if len(claims) > 1:
            return False
        if claims:
            part = claims[0]
            # A persisted carried-finding intent precludes the legacy assumption
            # that a first review with no post-batch charge tag spent zero calls.
            # The normal accounting check above validates the counter's value.
            if (
                sum(
                    t.startswith(_POST_BATCH_CALLS)
                    for t in result.required_evidence_digests
                )
                != 1
                or part.record_id
                != f"{_CARRIED_FINDING_PREFIX}{op}:{part.binding[:24]}"
                or part.pr_head_sha != owner.pr_head_sha
                or part.part_payload.get("kind") != "packed-carried-finding-intent-v1"
                or part.binding != canonical_sha256(part.part_payload)
                or part.part_payload.get("plan_sha256") != digest
            ):
                return False
        if {
            d.batch_id for d in ledger.batch_dispatches if d.operation_id == op
        } != prompts.keys():
            return False
        if any(
            d.operation_id == op
            and (
                d.generation != owner.generation
                or d.plan_sha256 != digest
                or d.prompt_sha256 != prompts.get(d.batch_id)
            )
            for d in ledger.batch_dispatches
        ):
            return False
    if any(x.operation_id not in by_op for x in ledger.batch_dispatches) or any(
        x.operation_id not in by_op for x in ledger.assessment_parts
    ):
        return False
    dispatches = [
        (d.operation_id, d.batch_id, d.attempt, d.plan_sha256)
        for d in ledger.batch_dispatches
    ]
    charges: tuple[BatchAttemptRecord | BatchOutputRecord, ...] = (
        *ledger.batch_attempts,
        *ledger.batch_outputs,
    )
    outcomes = [(o.operation_id, o.batch_id, o.attempt, o.plan_sha256) for o in charges]
    return len(set(dispatches)) == len(dispatches) and sorted(dispatches) == sorted(
        outcomes
    )


def refresh_drained_slot(
    prior: V6SlotStatus,
    read_status: Callable[[], V6SlotStatus],
) -> V6SlotStatus | None:
    """A confirmed drain clears the token. Re-read the same owner before takeover."""
    from ..v6_coordinator_client import V6CoordinatorError

    try:
        current = read_status()
    except (V6CoordinatorError, OSError):
        return None
    if (
        current.state != "RECONCILING"
        or current.token_cleared is not True
        or current.slot_key != prior.slot_key
        or current.generation != prior.generation
        or current.lease_epoch != prior.lease_epoch
        or current.owner_run_id != prior.owner_run_id
        or current.owner_run_attempt != prior.owner_run_attempt
        or current.owner_job != prior.owner_job
        or current.owner_head_sha != prior.owner_head_sha
        or current.owner_workflow_sha != prior.owner_workflow_sha
        or current.reservation_id not in (None, prior.reservation_id)
    ):
        return None
    return current


def _slot_matches(
    slot: V6SlotStatus, owner: OwnerMarkerRecord, ledger: _CollectedLedger
) -> bool:
    # Revocation may have cleared the reservation and retained the preceding
    # owner as anchor. Gate 2 independently authenticates the current owner MAC.
    if slot.owner_comment_id is not None:
        anchors = [
            o
            for o in ledger.owners
            if ledger.owner_comment_ids_by_generation.get(o.generation)
            == slot.owner_comment_id
        ]
        if (
            len(anchors) != 1
            or anchors[0].generation not in (owner.generation - 1, owner.generation)
            or (
                slot.owner_record_sha256 is not None
                and slot.owner_record_sha256
                != canonical_sha256(record_to_dict(anchors[0]))
            )
        ):
            return False
    elif slot.owner_record_sha256 is not None:
        return False
    return (
        slot.state == "RECONCILING"
        and slot.token_cleared is True
        and slot.slot_key == owner.slot_key
        and slot.generation == owner.generation
        and slot.lease_epoch == owner.lease_epoch
        and slot.owner_head_sha == owner.pr_head_sha
        and slot.owner_run_id == owner.run_id
        and slot.owner_run_attempt == owner.run_attempt
        and slot.owner_workflow_sha == owner.workflow_sha
        and slot.reservation_id in (None, owner.reservation_id)
    )


def prove_inventory_hold(
    ledger: _CollectedLedger,
    hold: DurableHoldRecord,
    *,
    request: RecoveryRequest,
    owners: Sequence[OwnerMarkerRecord],
    comments: Sequence[PaginatedRecord],
    reviews: Sequence[PaginatedRecord],
    client: DualCredentialGitHubClient,
    now: float,
    slot: V6SlotStatus | None = None,
) -> str | None:
    """Prove the old check and ledger, never a review result or permission to retry."""
    from ..v6_native_check import NativeCheck
    from ..v6_post_delivery import _hold_check_outcome

    proof = request.ownership_proof
    head = hold.pr_head_sha
    prefix = f"v6:{request.repository_id}:{request.pull_request}:"
    op = f"{prefix}{head[:12]}:pr_review_publish"
    historical = len(owners) > hold.generation
    interrupted = (
        hold.reason_code == INVENTORY_FAILURE
        and len(hold.missing_evidence) == 1
        and _INTERRUPTED_FETCH.fullmatch(hold.missing_evidence[0]) is not None
    )
    rejected = hold.reason_code == SERVICE_SETUP_FAILURE and hold.missing_evidence == (
        SERVICE_SETUP_EVIDENCE,
    )
    if (
        not (interrupted or rejected)
        or hold.resolved_by_record_id is not None
        or hold.operation_id != op
        or hold.slot_key != request.slot_key
        or hold.record_id != f"hold:{op}:{hold.generation}:{hold.lease_epoch}"
        or parse_v6_slot_key(hold.slot_key)[1] != request.expected_app_id
        or proof.repository_id != request.repository_id
        or proof.pull_request != request.pull_request
        or proof.pr_head_sha == head
        or request.operation_id == op
        or request.graphql_query
        or request.known_records
        or (
            not historical
            and (
                request.event is not GitHubEventKind.PULL_REQUEST
                or not request.fresh_pull_request_review
                or request.review_remaining
                or request.full_rescan
                or request.targeted_reassessment
                or request.effect_kind != "pr_review_publish"
                or request.operation_id
                != f"{prefix}{proof.pr_head_sha[:12]}:pr_review_publish"
            )
        )
        or ledger.malformed_app_markers
        or not ledger._has_no_operation_analysis_writes(
            op, hold.generation, allow_check_run_intents=True
        )
        or ledger.holds != (hold,)
        or tuple(owners) != ledger.owners
        or len(owners) < hold.generation
        or _summarize_operation_provider_calls(ledger, operation_id=op) != (0, False, 0)
    ):
        return None
    owner = owners[hold.generation - 1]
    if (
        owner.slot_key != hold.slot_key
        or owner.generation != hold.generation
        or owner.lease_epoch != hold.lease_epoch
        or owner.pr_head_sha != head
        or owner.operation_id != op
        or owner.record_id != f"owner:{op}:{hold.generation}:{hold.lease_epoch}"
        or any(
            o.pr_head_sha in (head, proof.pr_head_sha)
            or o.operation_id in (op, request.operation_id)
            for o in owners[: hold.generation - 1]
        )
    ):
        return None
    if historical:
        successor = owners[hold.generation]
        # A subsequent owner alone cannot settle this hold. Its new-head result
        # and publication receipt must be present in the verified prefix, too.
        last_generation = slot.generation if slot else (request.generation or 0) - 1
        if (
            successor.generation != owner.generation + 1
            or successor.generation > last_generation
            or successor.pr_head_sha == head
            or successor.operation_id == op
            or successor.operation_id
            != f"{prefix}{successor.pr_head_sha[:12]}:pr_review_publish"
        ):
            return None
    elif slot is not None:
        if request.has_active_write_lease or not _slot_matches(slot, owner, ledger):
            return None
    else:
        current = request.owner_marker
        if (
            current is None
            or current.slot_key != request.slot_key
            or current.generation != request.generation
            or current.lease_epoch != proof.writer_epoch
            or current.run_id != str(proof.run_id)
            or current.run_attempt != proof.run_attempt
            or current.operation_id != request.operation_id
            or current.pr_head_sha != proof.pr_head_sha
            or not request.has_active_write_lease
            or not proof.verified_by_broker
            or request.generation != owner.generation + 1
            or proof.writer_epoch <= owner.lease_epoch
            or proof.operation_id != request.operation_id
            or request.recovered_inventory_hold is None
        ):
            return None

    check = NativeCheck(
        client=client,
        repository=f"{request.owner}/{request.repo}",
        repository_id=request.repository_id,
        pull_request=request.pull_request,
        head=head,
        event=request.event,
        visibility=request.visibility,
        scopes=request.granted_scopes,
        now=now,
        app_id=request.expected_app_id,
        bot_login=request.expected_bot_login,
        bot_user_id=request.expected_bot_user_id,
        ledger=lambda: (),
        writer=None,
    )
    if not _published_history(
        ledger,
        [o for o in owners if o != owner],
        request=request,
        hold=hold,
        check=check,
    ):
        return None
    intents = [
        i
        for i in ledger.intents
        if i.generation == owner.generation
        or i.writer_epoch == owner.lease_epoch
        or i.pr_head_sha == head
        or i.operation_id in (op, check.op)
    ]
    receipts = [
        r
        for r in ledger.receipts
        if r.writer_epoch == owner.lease_epoch or r.operation_id in (op, check.op)
    ]
    if len(intents) != 1 or len(receipts) != 1:
        return None
    intent, receipt = intents[0], receipts[0]
    if (
        intent.effect_kind != "check_run"
        or intent.target_location != check.path
        or intent.operation_id != check.op
        or intent.generation != owner.generation
        or intent.writer_epoch != owner.lease_epoch
        or intent.pr_head_sha != head
        or intent.record_id != f"intent:{check.op}:{owner.lease_epoch}"
        or intent.payload_sha256 != check.digest
        or receipt.payload_sha256 != check.digest
        or receipt.operation_id != check.op
        or receipt.writer_epoch != owner.lease_epoch
        or receipt.record_id != f"receipt:{check.op}:{owner.lease_epoch}"
        or type(receipt.github_effect_id) is not int
    ):
        return None

    # The runner persists the hold *before* its first owner marker only when
    # planning never started. Dispatch and publication both require that owner.
    records = (hold, owner, intent, receipt)
    ids = tuple(_comment_id(ledger, request, r) for r in records)
    marker_ids = tuple(item.payload.get("id") for item in ledger.app_marker_comments)
    if (
        None in ids
        or ids[0] not in marker_ids
        or len(set(ids)) != 4
        or list(ids) != sorted(x for x in ids if x is not None)
    ):
        return None
    start = marker_ids.index(ids[0])
    if (
        marker_ids[start : start + 4] != ids
        or (not historical and start + 4 != len(marker_ids))
        or historical
        and marker_ids[start + 4 : start + 5]
        != (ledger.owner_comment_ids_by_generation.get(hold.generation + 1),)
    ):
        return None
    actor = ledger.app_marker_comments[start + 1].payload.get("user")
    login = actor.get("login") if isinstance(actor, Mapping) else None
    if (
        not isinstance(login, str)
        or not login
        or not isinstance(actor, Mapping)
        or actor.get("type") != "Bot"
        or type(actor.get("id")) is not int
        or actor["id"] <= 0
        or any(
            not verify_app_authored_record(
                item.payload,
                expected_app_id=request.expected_app_id,
                expected_bot_login=login,
                expected_bot_user_id=actor["id"],
            )
            or str(item.payload.get("body", "")).count("<!-- reviewsensei:v6:record ")
            != 1
            for item in ledger.app_marker_comments
        )
        or any(
            THROTTLE_MARKER_PREFIX in str(item.payload.get("body", ""))
            and verify_app_authored_record(
                item.payload, expected_app_id=request.expected_app_id
            )
            for item in comments
        )
        or any(
            item.payload.get("commit_id") == head
            and (
                verify_app_authored_record(
                    item.payload, expected_app_id=request.expected_app_id
                )
                or verify_app_authored_record(item.payload, expected_bot_login=login)
            )
            for item in reviews
        )
    ):
        return None
    try:
        if (
            not datetime.fromisoformat(owner.acquired_at)
            <= datetime.fromisoformat(hold.held_at)
            <= datetime.fromisoformat(receipt.completed_at)
            < datetime.fromisoformat(owner.expires_at)
        ):
            return None
        row = check.scan()
    except (ReviewSenseiError, OSError, ValueError, TypeError):
        return None
    expected = _hold_check_outcome(
        RecoveryHold(op, hold.reason_code, hold.missing_evidence),
        policy="auto-approve",
        head_sha=head,
    )
    if (
        row is None
        or row["id"] != receipt.github_effect_id
        or _match_check_run_payload(
            row, intent=intent, expected_app_id=request.expected_app_id
        )
        != (True, False)
        or row.get("status") != "completed"
        or row.get("conclusion") != "action_required"
        or row["output"].get("title") != expected.title
        or row["output"].get("summary") != expected.summary
    ):
        return None
    return canonical_sha256(
        {
            "actor": [actor["id"], login, request.expected_app_id],
            "ids": ids,
            "records": [record_to_dict(r) for r in records],
            "prefix": [
                (r.payload.get("id"), r.payload.get("body"))
                for r in ledger.app_marker_comments[:start]
            ],
            "operation": request.operation_id,
            "head": proof.pr_head_sha,
        }
    )
