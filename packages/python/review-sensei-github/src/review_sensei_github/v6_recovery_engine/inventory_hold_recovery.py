"""Read-only evidence for a single interrupted fetch or rejected service setup."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from typing import TYPE_CHECKING, Any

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
    WriteIntentRecord,
    canonical_sha256,
    parse_v6_slot_key,
    reconcile_immutable_records,
    record_to_dict,
    verify_app_authored_record,
)
from ..v6_transport import DualCredentialGitHubClient
from .effects_and_fencing import (
    _inline_reply_matches_intent,
    _match_check_run_payload,
    _mention_effect_matches,
)
from .ledger_window import (
    _CARRIED_FINDING_PREFIX,
    _POST_BATCH_CALLS,
    _CollectedLedger,
    _summarize_operation_provider_calls,
)
from .models import (
    _COMMAND_OWNER_OPERATION_RE,
    _MENTION_EFFECT,
    RecoveryHold,
    RecoveryRequest,
)
from .result_persistence_recovery import _comment_id, _verified_aggregate

if TYPE_CHECKING:
    from ..v6_coordinator_client import V6SlotStatus
    from ..v6_native_check import NativeCheck

_INTERRUPTED_FETCH = re.compile(
    r"failed to fetch git blob [a-f0-9]{40}: GitHub HTTP request failed \(RemoteDisconnected\)"
)
_COMMAND_REPLY_TAG_RE = re.compile(r"<!-- reviewsensei:command-reply op=([^\s>]+) -->")
_REVIEW_EFFECT_KINDS = frozenset(
    {
        "pr_review_publish",
        "companion_prose_review_publish",
        "pr_approval_publish",
    }
)


@dataclass(frozen=True)
class _VerifiedHistory:
    inline_reply_intents_by_effect_id: dict[int, WriteIntentRecord]
    issue_reply_intents_by_effect_id: dict[int, WriteIntentRecord]
    published_review_heads: Mapping[int, str]
    prior_other_head_command_owners: Mapping[str, tuple[OwnerMarkerRecord, str]]
    prior_mention_ops: frozenset[str]
    prior_interaction_check_keys: frozenset[tuple[int, int, str]]
    prior_interaction_check_receipt_effects: Mapping[tuple[int, str], int]


def _is_app_record(
    payload: Mapping[str, Any],
    *,
    request: RecoveryRequest,
    login: str,
    bot_user_id: int,
) -> bool:
    if payload.get("performed_via_github_app") is None:
        return verify_app_authored_record(
            payload,
            expected_bot_login=login,
            expected_bot_user_id=bot_user_id,
        )
    return verify_app_authored_record(
        payload,
        expected_app_id=request.expected_app_id,
        expected_bot_login=login,
        expected_bot_user_id=bot_user_id,
    )


def _within_prior_command_window(
    ts_raw: object,
    *,
    cmd_owner: OwnerMarkerRecord,
    next_acquired_at: str,
    hold_owner_acquired: datetime,
    hold_at: datetime,
) -> bool:
    if not isinstance(ts_raw, str):
        return False
    try:
        ts = datetime.fromisoformat(ts_raw)
        cmd_acq = datetime.fromisoformat(cmd_owner.acquired_at)
        cmd_exp = datetime.fromisoformat(cmd_owner.expires_at)
        next_acq = datetime.fromisoformat(next_acquired_at)
    except (ValueError, TypeError):
        return False
    return (
        cmd_acq <= ts < cmd_exp
        and ts < next_acq
        and ts < hold_owner_acquired
        and ts < hold_at
    )


def _interaction_upper_bound_cid(
    ledger: _CollectedLedger,
    *,
    request: RecoveryRequest,
    hold: DurableHoldRecord,
    owner: OwnerMarkerRecord,
) -> tuple[bool, int | None]:
    """Return the ledger comment ID starting the generation immediately after ``owner``."""
    next_gen = owner.generation + 1
    if next_gen == hold.generation:
        hold_cid = _comment_id(ledger, request, hold)
        hold_owner_cid = ledger.owner_comment_ids_by_generation.get(hold.generation)
        if hold_cid is None or hold_owner_cid is None or not hold_cid < hold_owner_cid:
            return False, None
        return True, hold_cid
    if next_gen in ledger.owner_comment_ids_by_generation:
        return True, ledger.owner_comment_ids_by_generation[next_gen]
    if owner.generation < hold.generation:
        return False, None
    return True, None


def _verify_interaction_check_write(
    ledger: _CollectedLedger,
    *,
    request: RecoveryRequest,
    owner: OwnerMarkerRecord,
    owner_cid: int,
    check_op: str,
    extra_intents: Sequence[WriteIntentRecord],
    upper_bound_cid: int | None,
) -> tuple[bool, int | None]:
    """Verify at most one receipted ``check_run`` write on an interaction generation."""
    if not extra_intents:
        return True, None
    if len(extra_intents) != 1:
        return False, None
    chk = extra_intents[0]
    expected_path = f"/repos/{request.owner}/{request.repo}/check-runs"
    if (
        chk.effect_kind != "check_run"
        or chk.operation_id != check_op
        or chk.generation != owner.generation
        or chk.writer_epoch != owner.lease_epoch
        or chk.pr_head_sha != owner.pr_head_sha
        or chk.record_id != f"intent:{check_op}:{owner.lease_epoch}"
        or chk.target_location != expected_path
    ):
        return False, None
    chk_receipts = [
        r
        for r in ledger.receipts
        if r.operation_id == check_op and r.writer_epoch == owner.lease_epoch
    ]
    if len(chk_receipts) != 1:
        return False, None
    chk_receipt = chk_receipts[0]
    if (
        chk_receipt.payload_sha256 != chk.payload_sha256
        or chk_receipt.record_id != f"receipt:{check_op}:{owner.lease_epoch}"
        or type(chk_receipt.github_effect_id) is not int
        or chk_receipt.github_effect_id <= 0
    ):
        return False, None
    chk_intent_cid = _comment_id(ledger, request, chk)
    chk_receipt_cid = _comment_id(ledger, request, chk_receipt)
    if (
        chk_intent_cid is None
        or chk_receipt_cid is None
        or not 0 < owner_cid < chk_intent_cid < chk_receipt_cid
        or (upper_bound_cid is not None and not chk_receipt_cid < upper_bound_cid)
    ):
        return False, None
    return True, chk_receipt.github_effect_id


def _is_interaction_op(operation_id: str, *, prefix: str) -> bool:
    return operation_id.startswith(prefix) and (
        _COMMAND_OWNER_OPERATION_RE.fullmatch(operation_id) is not None
        or _MENTION_EFFECT.fullmatch(operation_id) is not None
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
) -> _VerifiedHistory | None:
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
        return None
    # Each operation has exactly one result in one physical representation.
    # The original records stay intact for call and dispatch accounting.
    prefix = f"v6:{request.repository_id}:{request.pull_request}:"
    by_op = {o.operation_id: o for o in owners}
    command_owners: dict[str, OwnerMarkerRecord] = {}
    mention_owners: dict[str, OwnerMarkerRecord] = {}
    review_owners: dict[str, OwnerMarkerRecord] = {}
    for op, owner in by_op.items():
        if (
            op.startswith(f"{prefix}command:")
            and _COMMAND_OWNER_OPERATION_RE.fullmatch(op) is not None
        ):
            command_owners[op] = owner
        elif op.startswith(prefix) and _MENTION_EFFECT.fullmatch(op) is not None:
            mention_owners[op] = owner
        else:
            review_owners[op] = owner
    roots: tuple[UnresolvedResultRecord | ResultManifestRecord, ...] = (
        *ledger.unresolved_results,
        *ledger.result_manifests,
    )
    results_by_op = {r.operation_id: r for r in roots}
    expected_result_ops = set(review_owners) | set(mention_owners)
    interaction_ops = set(command_owners) | set(mention_owners)
    writers = {(o.generation, o.lease_epoch, o.pr_head_sha) for o in ledger.owners}
    if (
        any(
            (i.generation, i.writer_epoch, i.pr_head_sha) not in writers
            for i in ledger.intents
        )
        or len(by_op) != len(owners)
        or len(ledger.batch_plans) != len(review_owners)
        or len(roots) != len(expected_result_ops)
        or results_by_op.keys() != expected_result_ops
        or len({(i.operation_id, i.writer_epoch) for i in ledger.intents})
        != len(ledger.intents)
        or len({(r.operation_id, r.writer_epoch) for r in ledger.receipts})
        != len(ledger.receipts)
        or {(i.operation_id, i.writer_epoch) for i in ledger.intents}
        != {(r.operation_id, r.writer_epoch) for r in ledger.receipts}
        or {(i.operation_id, i.writer_epoch, i.payload_sha256) for i in ledger.intents}
        != {(r.operation_id, r.writer_epoch, r.payload_sha256) for r in ledger.receipts}
        or len({(i.operation_id, i.payload_sha256) for i in ledger.intents})
        != len(summary.matched_receipts)
        or any(s.operation_id not in interaction_ops for s in ledger.maintainer_states)
    ):
        return None
    check_effect_ids_by_op: dict[str, int] = {}
    for rec in ledger.receipts:
        if rec.operation_id.endswith(":check"):
            if type(rec.github_effect_id) is not int or rec.github_effect_id <= 0:
                return None
            prev_effect = check_effect_ids_by_op.get(rec.operation_id)
            if prev_effect is not None and prev_effect != rec.github_effect_id:
                return None
            check_effect_ids_by_op[rec.operation_id] = rec.github_effect_id
    receipts_by_op_epoch = {
        (r.operation_id, r.writer_epoch): r for r in ledger.receipts
    }
    published_review_heads: dict[int, str] = {}
    for intent in ledger.intents:
        if (
            intent.effect_kind in _REVIEW_EFFECT_KINDS
            and intent.pr_head_sha != hold.pr_head_sha
        ):
            review_rec = receipts_by_op_epoch.get(
                (intent.operation_id, intent.writer_epoch)
            )
            if (
                review_rec is None
                or type(review_rec.github_effect_id) is not int
                or review_rec.github_effect_id <= 0
                or review_rec.github_effect_id in published_review_heads
            ):
                return None
            published_review_heads[review_rec.github_effect_id] = intent.pr_head_sha
    owners_by_gen = {o.generation: o for o in ledger.owners}
    for op, owner in review_owners.items():
        verified = ledger.verified_plan_and_prompts(
            operation_id=op, pr_head_sha=owner.pr_head_sha
        )
        if verified is None:
            return None
        plan, digest, prompts = verified
        root = results_by_op[op]
        if isinstance(root, ResultManifestRecord):
            if owner.generation <= hold.generation:
                return None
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
            return None
        claims = [p for p in ledger.assessment_parts if p.operation_id == op]
        if len(claims) > 1:
            return None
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
                return None
        if {
            d.batch_id for d in ledger.batch_dispatches if d.operation_id == op
        } != prompts.keys():
            return None
        if any(
            d.operation_id == op
            and (
                d.generation != owner.generation
                or d.plan_sha256 != digest
                or d.prompt_sha256 != prompts.get(d.batch_id)
            )
            for d in ledger.batch_dispatches
        ):
            return None
    prior_interaction_check_keys: set[tuple[int, int, str]] = set()
    prior_interaction_check_receipt_effects: dict[tuple[int, str], int] = {}
    prior_other_head_command_owners: dict[str, tuple[OwnerMarkerRecord, str]] = {}
    for op, owner in command_owners.items():
        if not ledger._has_no_operation_analysis_writes(
            op, owner.generation, allow_check_run_intents=True
        ):
            return None
        owner_cid = _comment_id(ledger, request, owner)
        bound_ok, upper_bound_cid = _interaction_upper_bound_cid(
            ledger, request=request, hold=hold, owner=owner
        )
        if not bound_ok:
            return None
        states = [s for s in ledger.maintainer_states if s.operation_id == op]
        if len(states) != 1 or owner_cid is None or owner_cid <= 0:
            return None
        state = states[0]
        state_cid = _comment_id(ledger, request, state)
        if (
            state.pr_head_sha != owner.pr_head_sha
            or not state.record_id.startswith(f"maintainer-state:{op}:")
            or state_cid is None
            or not 0 < owner_cid < state_cid
            or (upper_bound_cid is not None and not state_cid < upper_bound_cid)
        ):
            return None
        check_op = f"{prefix}{owner.pr_head_sha}:check"
        op_intents = [
            i
            for i in ledger.intents
            if i.generation == owner.generation
            or i.writer_epoch == owner.lease_epoch
            or i.operation_id == op
        ]
        chk_ok, chk_effect_id = _verify_interaction_check_write(
            ledger,
            request=request,
            owner=owner,
            owner_cid=owner_cid,
            check_op=check_op,
            extra_intents=op_intents,
            upper_bound_cid=upper_bound_cid,
        )
        if not chk_ok:
            return None
        if chk_effect_id is not None and owner.generation < hold.generation:
            prior_interaction_check_keys.add(
                (owner.generation, owner.lease_epoch, check_op)
            )
            prior_interaction_check_receipt_effects[(owner.lease_epoch, check_op)] = (
                chk_effect_id
            )
        if owner.generation < hold.generation and owner.pr_head_sha != hold.pr_head_sha:
            next_owner = owners_by_gen.get(owner.generation + 1)
            if next_owner is None:
                return None
            prior_other_head_command_owners[op] = (owner, next_owner.acquired_at)
    prior_mention_ops: set[str] = set()
    inline_reply_intents_by_effect_id: dict[int, WriteIntentRecord] = {}
    issue_reply_intents_by_effect_id: dict[int, WriteIntentRecord] = {}
    for op, owner in mention_owners.items():
        match = _MENTION_EFFECT.fullmatch(op)
        if match is None:
            return None
        reply_kind = match.group(1)
        root = results_by_op[op]
        if not isinstance(root, UnresolvedResultRecord):
            return None
        if (
            root.pr_head_sha != owner.pr_head_sha
            or canonical_sha256(root.findings_payload) != root.payload_sha256
            or len(root.findings_payload) != 1
        ):
            return None
        entry = root.findings_payload[0]
        if (
            not isinstance(entry, Mapping)
            or entry.get("schema") != "reviewsensei:v6:mention-reply:v1"
            or entry.get("kind") != reply_kind
        ):
            return None
        calls, unknown, _ = _summarize_operation_provider_calls(ledger, operation_id=op)
        if unknown or calls is None:
            return None
        if reply_kind == "issue_reply":
            expected_target = (
                f"/repos/{request.owner}/{request.repo}/issues/"
                f"{request.pull_request}/comments"
            )
        else:
            root_id = entry.get("root_id")
            if type(root_id) is not int or root_id <= 0:
                return None
            expected_target = (
                f"/repos/{request.owner}/{request.repo}/pulls/"
                f"{request.pull_request}/comments/{root_id}/replies"
            )
        check_op = f"{prefix}{owner.pr_head_sha}:check"
        op_intents = [
            i
            for i in ledger.intents
            if i.generation == owner.generation
            or i.writer_epoch == owner.lease_epoch
            or i.operation_id == op
        ]
        primary_intents = [
            i
            for i in op_intents
            if i.operation_id == op
            and i.generation == owner.generation
            and i.writer_epoch == owner.lease_epoch
            and i.pr_head_sha == owner.pr_head_sha
            and i.effect_kind == reply_kind
            and i.payload_sha256 == root.payload_sha256
            and i.record_id == f"intent:{op}:{owner.lease_epoch}"
            and i.target_location == expected_target
        ]
        if len(primary_intents) != 1:
            return None
        primary_intent = primary_intents[0]
        extra_intents = [i for i in op_intents if i != primary_intent]
        op_receipts = [
            r
            for r in ledger.receipts
            if r.operation_id == op and r.writer_epoch == owner.lease_epoch
        ]
        if len(op_receipts) != 1:
            return None
        receipt = op_receipts[0]
        if (
            receipt.payload_sha256 != root.payload_sha256
            or receipt.record_id != f"receipt:{op}:{owner.lease_epoch}"
            or type(receipt.github_effect_id) is not int
            or receipt.github_effect_id <= 0
        ):
            return None
        bound_ok, upper_bound_cid = _interaction_upper_bound_cid(
            ledger, request=request, hold=hold, owner=owner
        )
        if not bound_ok:
            return None
        owner_cid = _comment_id(ledger, request, owner)
        result_cid = _comment_id(ledger, request, root)
        intent_cid = _comment_id(ledger, request, primary_intent)
        receipt_cid = _comment_id(ledger, request, receipt)
        if (
            owner_cid is None
            or result_cid is None
            or intent_cid is None
            or receipt_cid is None
            or not 0 < owner_cid < result_cid < intent_cid < receipt_cid
            or (upper_bound_cid is not None and not receipt_cid < upper_bound_cid)
        ):
            return None
        chk_ok, chk_effect_id = _verify_interaction_check_write(
            ledger,
            request=request,
            owner=owner,
            owner_cid=owner_cid,
            check_op=check_op,
            extra_intents=extra_intents,
            upper_bound_cid=upper_bound_cid,
        )
        if not chk_ok:
            return None
        states = [s for s in ledger.maintainer_states if s.operation_id == op]
        if len(states) > 1:
            return None
        if states:
            state = states[0]
            state_cid = _comment_id(ledger, request, state)
            if (
                state.pr_head_sha != owner.pr_head_sha
                or not state.record_id.startswith(f"maintainer-state:{op}:")
                or state_cid is None
                or not owner_cid < state_cid
                or (upper_bound_cid is not None and not state_cid < upper_bound_cid)
            ):
                return None
        if reply_kind == "inline_reply":
            if receipt.github_effect_id in inline_reply_intents_by_effect_id:
                return None
            inline_reply_intents_by_effect_id[receipt.github_effect_id] = primary_intent
        else:
            if receipt.github_effect_id in issue_reply_intents_by_effect_id:
                return None
            issue_reply_intents_by_effect_id[receipt.github_effect_id] = primary_intent
        if owner.generation < hold.generation:
            prior_mention_ops.add(op)
            if chk_effect_id is not None:
                prior_interaction_check_keys.add(
                    (owner.generation, owner.lease_epoch, check_op)
                )
                prior_interaction_check_receipt_effects[
                    (owner.lease_epoch, check_op)
                ] = chk_effect_id
    if (
        any(x.operation_id not in review_owners for x in ledger.batch_dispatches)
        or any(x.operation_id not in review_owners for x in ledger.batch_attempts)
        or any(x.operation_id not in review_owners for x in ledger.batch_outputs)
        or any(x.operation_id not in review_owners for x in ledger.assessment_parts)
    ):
        return None
    dispatches = [
        (d.operation_id, d.batch_id, d.attempt, d.plan_sha256)
        for d in ledger.batch_dispatches
    ]
    charges: tuple[BatchAttemptRecord | BatchOutputRecord, ...] = (
        *ledger.batch_attempts,
        *ledger.batch_outputs,
    )
    outcomes = [(o.operation_id, o.batch_id, o.attempt, o.plan_sha256) for o in charges]
    if len(set(dispatches)) != len(dispatches) or sorted(dispatches) != sorted(
        outcomes
    ):
        return None
    return _VerifiedHistory(
        inline_reply_intents_by_effect_id=inline_reply_intents_by_effect_id,
        issue_reply_intents_by_effect_id=issue_reply_intents_by_effect_id,
        published_review_heads=published_review_heads,
        prior_other_head_command_owners=prior_other_head_command_owners,
        prior_mention_ops=frozenset(prior_mention_ops),
        prior_interaction_check_keys=frozenset(prior_interaction_check_keys),
        prior_interaction_check_receipt_effects=prior_interaction_check_receipt_effects,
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
    review_comments: Sequence[PaginatedRecord] = (),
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
            o.pr_head_sha == proof.pr_head_sha
            or o.operation_id in (op, request.operation_id)
            or (
                o.pr_head_sha == head
                and not _is_interaction_op(o.operation_id, prefix=prefix)
            )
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
    history = _published_history(
        ledger,
        [o for o in owners if o != owner],
        request=request,
        hold=hold,
        check=check,
    )
    if history is None:
        return None
    intents = [
        i
        for i in ledger.intents
        if i.generation == owner.generation
        or i.writer_epoch == owner.lease_epoch
        or i.operation_id == op
        or (
            i.operation_id == check.op
            and (i.generation, i.writer_epoch, i.operation_id)
            not in history.prior_interaction_check_keys
        )
        or (
            i.pr_head_sha == head
            and not (
                i.generation is not None
                and i.generation < owner.generation
                and i.operation_id in history.prior_mention_ops
                and i.effect_kind in {"inline_reply", "issue_reply"}
            )
            and (i.generation, i.writer_epoch, i.operation_id)
            not in history.prior_interaction_check_keys
        )
    ]
    receipts = [
        r
        for r in ledger.receipts
        if r.writer_epoch == owner.lease_epoch
        or r.operation_id == op
        or (
            r.operation_id == check.op
            and (r.writer_epoch, r.operation_id)
            not in history.prior_interaction_check_receipt_effects
        )
    ]
    if len(intents) != 1 or len(receipts) != 1:
        return None
    intent, receipt = intents[0], receipts[0]
    if any(
        effect_id != receipt.github_effect_id
        for (
            _epoch,
            op_id,
        ), effect_id in history.prior_interaction_check_receipt_effects.items()
        if op_id == check.op
    ):
        return None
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
    ):
        return None
    try:
        hold_owner_acquired = datetime.fromisoformat(owner.acquired_at)
        hold_at = datetime.fromisoformat(hold.held_at)
    except (ValueError, TypeError):
        return None
    verified_published_review_ids: set[int] = set()
    for item in reviews:
        payload = item.payload
        if not _is_app_record(
            payload,
            request=request,
            login=login,
            bot_user_id=actor["id"],
        ):
            continue
        rid = payload.get("id")
        if type(rid) is not int:
            continue
        expected_head = history.published_review_heads.get(rid)
        if (
            expected_head is not None
            and payload.get("commit_id") == expected_head
            and expected_head != head
        ):
            verified_published_review_ids.add(rid)
    if verified_published_review_ids != set(history.published_review_heads):
        return None
    review_comments_by_id: dict[int, Mapping[str, Any]] = {}
    for item in review_comments:
        rc_raw_id = item.payload.get("id")
        if type(rc_raw_id) is int:
            review_comments_by_id[rc_raw_id] = item.payload
    verified_reply_review_ids: set[int] = set()
    verified_prior_cmd_wrappers: dict[int, tuple[OwnerMarkerRecord, str]] = {}
    seen_prior_cmd_reply_ops: set[str] = set()
    unaccounted_review_ids: set[int] = set()
    seen_inline_reply_effect_ids: set[int] = set()
    for item in review_comments:
        payload = item.payload
        rc_review_id = payload.get("pull_request_review_id")
        is_app_comment = _is_app_record(
            payload,
            request=request,
            login=login,
            bot_user_id=actor["id"],
        )
        if not is_app_comment:
            if type(rc_review_id) is int and rc_review_id > 0:
                unaccounted_review_ids.add(rc_review_id)
            continue
        rc_id = payload.get("id")
        intent_for_reply = (
            history.inline_reply_intents_by_effect_id.get(rc_id)
            if type(rc_id) is int
            else None
        )
        if intent_for_reply is not None and _inline_reply_matches_intent(
            payload, intent_for_reply
        ):
            if type(rc_id) is int:
                seen_inline_reply_effect_ids.add(rc_id)
            if type(rc_review_id) is int and rc_review_id > 0:
                verified_reply_review_ids.add(rc_review_id)
            continue
        if type(rc_review_id) is int and rc_review_id in verified_published_review_ids:
            continue
        body = payload.get("body")
        if isinstance(body, str):
            tags = _COMMAND_REPLY_TAG_RE.findall(body)
            if (
                len(tags) == 1
                and body.rstrip().endswith(
                    f"<!-- reviewsensei:command-reply op={tags[0]} -->"
                )
                and tags[0] in history.prior_other_head_command_owners
                and tags[0] not in seen_prior_cmd_reply_ops
            ):
                cmd_op = tags[0]
                try:
                    src_id = int(cmd_op.rsplit(":", 1)[1])
                except (IndexError, ValueError):
                    return None
                src = review_comments_by_id.get(src_id)
                if src is None or _is_app_record(
                    src,
                    request=request,
                    login=login,
                    bot_user_id=actor["id"],
                ):
                    return None
                expected_root = (
                    src.get("in_reply_to_id")
                    if type(src.get("in_reply_to_id")) is int
                    else src.get("id")
                )
                cmd_owner, next_acq = history.prior_other_head_command_owners[cmd_op]
                if (
                    type(expected_root) is int
                    and expected_root > 0
                    and payload.get("in_reply_to_id") == expected_root
                    and _within_prior_command_window(
                        payload.get("created_at"),
                        cmd_owner=cmd_owner,
                        next_acquired_at=next_acq,
                        hold_owner_acquired=hold_owner_acquired,
                        hold_at=hold_at,
                    )
                ):
                    seen_prior_cmd_reply_ops.add(cmd_op)
                    if type(rc_review_id) is int and rc_review_id > 0:
                        if rc_review_id in verified_prior_cmd_wrappers:
                            return None
                        verified_prior_cmd_wrappers[rc_review_id] = (
                            cmd_owner,
                            next_acq,
                        )
                    continue
        return None
    if seen_inline_reply_effect_ids != set(history.inline_reply_intents_by_effect_id):
        return None
    seen_issue_reply_effect_ids: set[int] = set()
    if history.issue_reply_intents_by_effect_id:
        for item in comments:
            payload = item.payload
            cid = payload.get("id")
            if type(cid) is not int:
                continue
            intent_for_issue_reply = history.issue_reply_intents_by_effect_id.get(cid)
            if (
                intent_for_issue_reply is not None
                and verify_app_authored_record(
                    payload,
                    expected_app_id=request.expected_app_id,
                    expected_bot_login=login,
                    expected_bot_user_id=actor["id"],
                )
                and _mention_effect_matches(payload, intent_for_issue_reply)
            ):
                seen_issue_reply_effect_ids.add(cid)
    if seen_issue_reply_effect_ids != set(history.issue_reply_intents_by_effect_id):
        return None
    allowed_wrapper_review_ids = verified_reply_review_ids - unaccounted_review_ids
    for item in reviews:
        payload = item.payload
        if not _is_app_record(
            payload,
            request=request,
            login=login,
            bot_user_id=actor["id"],
        ):
            continue
        rid = payload.get("id")
        r_commit = payload.get("commit_id")
        if type(rid) is int and rid in verified_published_review_ids:
            continue
        if (
            payload.get("state") == "COMMENTED"
            and not str(payload.get("body") or "").strip()
            and type(rid) is int
            and rid in allowed_wrapper_review_ids
        ):
            continue
        if (
            payload.get("state") == "COMMENTED"
            and not str(payload.get("body") or "").strip()
            and type(rid) is int
            and rid in verified_prior_cmd_wrappers
            and rid not in unaccounted_review_ids
            and r_commit == verified_prior_cmd_wrappers[rid][0].pr_head_sha
            and r_commit != head
            and _within_prior_command_window(
                payload.get("submitted_at"),
                cmd_owner=verified_prior_cmd_wrappers[rid][0],
                next_acquired_at=verified_prior_cmd_wrappers[rid][1],
                hold_owner_acquired=hold_owner_acquired,
                hold_at=hold_at,
            )
        ):
            continue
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
