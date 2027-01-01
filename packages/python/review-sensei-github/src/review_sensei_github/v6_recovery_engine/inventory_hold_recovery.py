"""Read-only evidence for a single interrupted fetch or rejected service setup."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import TYPE_CHECKING, Any

from review_sensei.bounded_evidence import MAX_PARTS
from review_sensei.errors import ReviewSenseiError

from ..checks import REVIEW_CHECK_EXTERNAL_ID, REVIEW_CHECK_NAME
from ..v6_credential_matrix import GitHubEventKind
from ..v6_deferred_decision import (
    _request_key,
    deferred_decision_call_summary,
    deferred_decision_prefix,
    originating_output_digest,
)
from ..v6_pagination import PaginatedRecord
from ..v6_recovery_ledger import (
    INVENTORY_FAILURE,
    PREPLAN_FAILURE,
    PREPLAN_FAILURE_EVIDENCE,
    PREPLAN_HOLD_REASONS,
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
from ..v6_recovery_ledger import effect_tag as _effect_tag
from ..v6_transport import DualCredentialGitHubClient
from .effects_and_fencing import (
    _check_create_projection,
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
    _ACCOUNTED_UNVERIFIED_BATCH_HOLD_REASONS,
    _ALLOWED_PREPLAN_DIAGNOSTIC_EVIDENCE,
    _COMMAND_OWNER_OPERATION_RE,
    _DEFERRED_DECISION_HOLD_REASON_CODES,
    _INTERRUPTED_FETCH,
    _MENTION_EFFECT,
    _RESCAN_OWNER_OPERATION_RE,
    RecoveryHold,
    RecoveryRequest,
)
from .result_persistence_recovery import _comment_id, _verified_aggregate

if TYPE_CHECKING:
    from ..v6_coordinator_client import V6SlotStatus
    from ..v6_native_check import NativeCheck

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
    prior_reply_ops: frozenset[str]
    prior_interaction_check_keys: frozenset[tuple[int, int, str]]
    prior_interaction_check_receipt_effects: Mapping[tuple[int, str], int]
    approval_intents_by_effect_id: Mapping[int, WriteIntentRecord] = field(
        default_factory=dict
    )
    historical_check_runs: tuple[Mapping[str, Any], ...] = ()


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


_CHECK_ONLY_HOLD_TITLE = "Review held — action required"
# Legacy v6_runner_failed_closed lacked a hold:v1 producer. Exact
# _INTERRUPTED_FETCH and PREPLAN_FAILURE (pre_plan_execution_failed) check-only
# holds are also accepted because _finalize_hold can fail to persist hold:v1
# while v6_post_delivery still records the pre-plan (owner, intent, receipt)
# triplet and App-authored hold check. Deleting hold:v1 for any other
# PREPLAN_HOLD_REASONS code or non-matching missing_evidence stays fail-closed.
_CHECK_ONLY_HOLD_REASON_CODES = frozenset({"v6_runner_failed_closed"})
_CHECK_ONLY_HOLD_SUMMARY_PREFIXES = tuple(
    f"Fail-closed review hold: `{code}`."
    for code in sorted(_CHECK_ONLY_HOLD_REASON_CODES)
)
_CHECK_ONLY_INTERRUPTED_FETCH_SUMMARY_RE = re.compile(
    rf"^Fail-closed review hold: `{re.escape(INVENTORY_FAILURE)}`\. "
    rf"Missing evidence: {_INTERRUPTED_FETCH.pattern}\.\Z"
)
_CHECK_ONLY_PREPLAN_FAILED_SUMMARY_RE = re.compile(
    rf"^Fail-closed review hold: `{re.escape(PREPLAN_FAILURE)}`\. "
    rf"Missing evidence: {re.escape(PREPLAN_FAILURE_EVIDENCE)}"
    rf"(?:, (?:{'|'.join(re.escape(c) for c in sorted(_ALLOWED_PREPLAN_DIAGNOSTIC_EVIDENCE))}))?\.\Z"
)


def _is_valid_check_only_hold_summary(summary: str) -> bool:
    return (
        summary.startswith(_CHECK_ONLY_HOLD_SUMMARY_PREFIXES)
        or _CHECK_ONLY_INTERRUPTED_FETCH_SUMMARY_RE.fullmatch(summary) is not None
        or _CHECK_ONLY_PREPLAN_FAILED_SUMMARY_RE.fullmatch(summary) is not None
    )


def _matches_historical_check_run_intent(
    row: Mapping[str, Any],
    *,
    intent: WriteIntentRecord,
    expected_app_id: int | None,
    allow_same_head_update: bool,
) -> bool:
    """Match a historical check run, allowing in-place same-head PATCH updates only when requested."""
    if _match_check_run_payload(
        row, intent=intent, expected_app_id=expected_app_id
    ) == (True, False):
        return True
    if not allow_same_head_update:
        return False
    app_info = row.get("app")
    if (
        type(expected_app_id) is not int
        or expected_app_id <= 0
        or not isinstance(app_info, Mapping)
        or type(app_info.get("id")) is not int
        or app_info.get("id") != expected_app_id
        or not intent.operation_id.endswith(f":{intent.pr_head_sha}:check")
    ):
        return False
    projection = _check_create_projection(row)
    return (
        projection["head_sha"] == intent.pr_head_sha
        and projection["name"] == REVIEW_CHECK_NAME
        and projection["external_id"] == REVIEW_CHECK_EXTERNAL_ID
        and projection["output"].get("text")
        == _effect_tag(intent.operation_id, intent.payload_sha256)
    )


def _is_valid_preplan_hold_payload(hold: DurableHoldRecord) -> bool:
    interrupted = (
        hold.reason_code == INVENTORY_FAILURE
        and len(hold.missing_evidence) == 1
        and _INTERRUPTED_FETCH.fullmatch(hold.missing_evidence[0]) is not None
    )
    rejected = hold.reason_code == SERVICE_SETUP_FAILURE and hold.missing_evidence == (
        SERVICE_SETUP_EVIDENCE,
    )
    preplan_failed = hold.reason_code == PREPLAN_FAILURE and (
        hold.missing_evidence == (PREPLAN_FAILURE_EVIDENCE,)
        or (
            len(hold.missing_evidence) == 2
            and hold.missing_evidence[0] == PREPLAN_FAILURE_EVIDENCE
            and hold.missing_evidence[1] in _ALLOWED_PREPLAN_DIAGNOSTIC_EVIDENCE
        )
    )
    return interrupted or rejected or preplan_failed


def _is_valid_new_head_request(
    request: RecoveryRequest, *, prefix: str, old_head: str
) -> bool:
    proof = request.ownership_proof
    if (
        proof.pr_head_sha == old_head
        or request.review_remaining
        or request.targeted_reassessment
        or request.effect_kind != "pr_review_publish"
    ):
        return False
    is_new_head_pr = (
        request.event is GitHubEventKind.PULL_REQUEST
        and request.fresh_pull_request_review
        and not request.full_rescan
        and request.operation_id
        == f"{prefix}{proof.pr_head_sha[:12]}:pr_review_publish"
    )
    is_new_head_rescan = (
        request.event is GitHubEventKind.ISSUE_COMMENT
        and request.full_rescan
        and not request.fresh_pull_request_review
        and _RESCAN_OWNER_OPERATION_RE.fullmatch(request.operation_id) is not None
        and request.operation_id.startswith(f"{prefix}rescan:")
    )
    return is_new_head_pr or is_new_head_rescan


def _is_clean_rescan_op(operation_id: str, *, prefix: str) -> bool:
    return (
        operation_id.startswith(f"{prefix}rescan:")
        and _RESCAN_OWNER_OPERATION_RE.fullmatch(operation_id) is not None
    )


def _interaction_upper_bound_cid(
    ledger: _CollectedLedger,
    *,
    request: RecoveryRequest,
    target_generation: int,
    target_hold: DurableHoldRecord | None,
    owner: OwnerMarkerRecord,
    target_ownerless: bool = False,
    prior_ownerless_hold_cids: Mapping[int, int] | None = None,
) -> tuple[bool, int | None]:
    """Return the ledger comment ID starting the generation immediately after ``owner``."""
    next_gen = owner.generation + 1
    if next_gen == target_generation:
        if target_hold is not None:
            hold_cid = _comment_id(ledger, request, target_hold)
            hold_owner_cid = ledger.owner_comment_ids_by_generation.get(
                target_generation
            )
            if target_ownerless:
                if hold_cid is None or hold_owner_cid is not None:
                    return False, None
                return True, hold_cid
            if (
                hold_cid is None
                or hold_owner_cid is None
                or not hold_cid < hold_owner_cid
            ):
                return False, None
            return True, hold_cid
        target_owner_cid = ledger.owner_comment_ids_by_generation.get(target_generation)
        if target_owner_cid is None:
            return False, None
        return True, target_owner_cid
    if next_gen in ledger.owner_comment_ids_by_generation:
        return True, ledger.owner_comment_ids_by_generation[next_gen]
    if prior_ownerless_hold_cids and next_gen in prior_ownerless_hold_cids:
        return True, prior_ownerless_hold_cids[next_gen]
    if owner.generation < target_generation:
        return False, None
    return True, None


def _verify_deferred_decision_parts(
    ledger: _CollectedLedger,
    *,
    request: RecoveryRequest,
    op: str,
    owner: OwnerMarkerRecord,
    plan_cid: int | None,
    prompts: Mapping[str, str],
    upper_bound_cid: int | None,
) -> bool:
    """Verify deferred-decision reassessment parts are bounded, scoped, and settled."""
    if plan_cid is None:
        return False
    prefix = deferred_decision_prefix(op)
    deferred = [
        p
        for p in ledger.assessment_parts
        if p.operation_id == op and p.record_id.startswith(prefix)
    ]
    if not deferred:
        return True
    outputs_by_id = {
        o.record_id: o for o in ledger.batch_outputs if o.operation_id == op
    }
    intents_by_key: dict[tuple[str, int, str], tuple[int, Any]] = {}
    outcomes_by_key: dict[tuple[str, int, str], tuple[int, Any]] = {}
    seen_singleton_ids: set[str] = set()
    origin_by_batch: dict[str, tuple[int, str, str]] = {}
    window_by_batch: dict[str, tuple[int, str, str]] = {}
    part_outputs: list[tuple[str, str, str]] = []
    for part in deferred:
        payload = part.part_payload
        kind = payload.get("kind")
        batch_id = payload.get("originating_batch_id")
        if (
            part.pr_head_sha != owner.pr_head_sha
            or kind not in {"origin", "window", "intent", "outcome"}
            or not isinstance(batch_id, str)
            or batch_id not in prompts
        ):
            return False
        part_cid = _comment_id(ledger, request, part)
        if (
            part_cid is None
            or not 0 < plan_cid < part_cid
            or (upper_bound_cid is not None and not part_cid < upper_bound_cid)
        ):
            return False
        if kind in {"origin", "window", "intent"}:
            orig_out_id = payload.get("originating_output_record_id")
            orig_out_sha = payload.get("originating_output_sha256")
            if (
                not isinstance(orig_out_id, str)
                or not isinstance(orig_out_sha, str)
                or orig_out_id not in outputs_by_id
            ):
                return False
            out_rec = outputs_by_id[orig_out_id]
            out_cid = _comment_id(ledger, request, out_rec)
            if (
                out_rec.batch_id != batch_id
                or out_cid is None
                or not 0 < plan_cid < out_cid < part_cid
                or orig_out_sha
                != originating_output_digest(out_rec, out_rec.decision_pass)
            ):
                return False
            part_outputs.append((batch_id, orig_out_id, orig_out_sha))
        if kind in {"origin", "window"}:
            expected_id = f"{prefix}{kind}:{batch_id}"
            if part.record_id != expected_id or expected_id in seen_singleton_ids:
                return False
            seen_singleton_ids.add(expected_id)
            if kind == "origin":
                origin_by_batch[batch_id] = (
                    part_cid,
                    payload["originating_output_record_id"],
                    payload["originating_output_sha256"],
                )
            else:
                window_by_batch[batch_id] = (
                    part_cid,
                    payload["originating_output_record_id"],
                    payload["originating_output_sha256"],
                )
        elif kind == "intent":
            key = _request_key(payload)
            if key is None or key in intents_by_key:
                return False
            intents_by_key[key] = (part_cid, part)
        elif kind == "outcome":
            key = _request_key(payload)
            if key is None or key in outcomes_by_key:
                return False
            outcomes_by_key[key] = (part_cid, part)
    for batch_id, (window_cid, win_out_id, win_out_sha) in window_by_batch.items():
        origin_entry = origin_by_batch.get(batch_id)
        if origin_entry is None:
            return False
        origin_cid, orig_out_id, orig_out_sha = origin_entry
        if not origin_cid < window_cid or (win_out_id, win_out_sha) != (
            orig_out_id,
            orig_out_sha,
        ):
            return False
    for batch_id, orig_out_id, orig_out_sha in part_outputs:
        origin_entry = origin_by_batch.get(batch_id)
        if origin_entry is None or origin_entry[1:] != (orig_out_id, orig_out_sha):
            return False
    for key, (intent_cid, intent) in intents_by_key.items():
        batch_id = intent.part_payload["originating_batch_id"]
        origin_entry = origin_by_batch.get(batch_id)
        window_entry = window_by_batch.get(batch_id)
        if origin_entry is None or window_entry is None:
            return False
        intent_out = (
            intent.part_payload["originating_output_record_id"],
            intent.part_payload["originating_output_sha256"],
        )
        if (
            not origin_entry[0] < window_entry[0] < intent_cid
            or intent_out != origin_entry[1:]
            or intent_out != window_entry[1:]
        ):
            return False
    for key, (outcome_cid, outcome) in outcomes_by_key.items():
        intent_entry = intents_by_key.get(key)
        if intent_entry is None:
            return False
        intent_cid, intent = intent_entry
        if (
            not intent_cid < outcome_cid
            or outcome.binding != intent.binding
            or outcome.part_payload.get("intent_record_id") != intent.record_id
        ):
            return False
    _, deferred_unknown, _ = deferred_decision_call_summary(deferred, op)
    return not deferred_unknown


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
    """Read a later automatic or explicit rescan review under its own plan, without replaying it."""
    op, head = owner.operation_id, owner.pr_head_sha
    prefix = f"v6:{request.repository_id}:{request.pull_request}:"
    if len(manifest.part_record_ids) > MAX_PARTS or (
        op != f"{prefix}{head[:12]}:pr_review_publish"
        and not _is_clean_rescan_op(op, prefix=prefix)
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
        intents = [
            i
            for i in ledger.intents
            if i.operation_id == operation
            and i.generation == owner.generation
            and i.writer_epoch == owner.lease_epoch
        ]
        receipts = [
            r
            for r in ledger.receipts
            if r.operation_id == operation and r.writer_epoch == owner.lease_epoch
        ]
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
    target_generation: int,
    target_head: str,
    target_hold: DurableHoldRecord | None,
    check: NativeCheck,
    target_ownerless: bool = False,
) -> _VerifiedHistory | None:
    """Exclude unfinished work. Earlier receipted reviews retain their original costs and verdicts."""
    from ..v6_post_delivery import _hold_check_outcome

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
    clean_rescan_owners: dict[str, OwnerMarkerRecord] = {}
    accounted_hold_owners: dict[str, tuple[OwnerMarkerRecord, DurableHoldRecord]] = {}
    prior_preplan_hold_owners: dict[
        str, tuple[OwnerMarkerRecord, DurableHoldRecord]
    ] = {}
    prior_ownerless_preplan_holds: list[DurableHoldRecord] = []
    prior_ownerless_hold_cids: dict[int, int] = {}
    historical_check_only_owners: dict[str, OwnerMarkerRecord] = {}
    review_owners: dict[str, OwnerMarkerRecord] = {}
    holds_by_gen: dict[int, list[DurableHoldRecord]] = {}
    owner_gens = {o.generation for o in owners}
    for h in ledger.holds:
        holds_by_gen.setdefault(h.generation, []).append(h)
    expected_holds: list[DurableHoldRecord] = (
        [target_hold] if target_hold is not None else []
    )
    for gen, gen_holds in holds_by_gen.items():
        if (
            gen < target_generation
            and gen not in owner_gens
            and len(gen_holds) == 1
            and gen_holds[0].reason_code in PREPLAN_HOLD_REASONS
        ):
            gh = gen_holds[0]
            gh_cid = _comment_id(ledger, request, gh)
            if gh_cid is None or gh_cid <= 0:
                return None
            prior_ownerless_preplan_holds.append(gh)
            prior_ownerless_hold_cids[gen] = gh_cid
            expected_holds.append(gh)
    for op, owner in by_op.items():
        if (
            op.startswith(f"{prefix}command:")
            and _COMMAND_OWNER_OPERATION_RE.fullmatch(op) is not None
        ):
            command_owners[op] = owner
        elif op.startswith(prefix) and _MENTION_EFFECT.fullmatch(op) is not None:
            mention_owners[op] = owner
        elif (
            owner.generation < target_generation
            and _is_clean_rescan_op(op, prefix=prefix)
            and not holds_by_gen.get(owner.generation)
            and not any(p.operation_id == op for p in ledger.batch_plans)
            and not any(p.operation_id == op for p in ledger.batch_plan_manifests)
            and not any(
                d.operation_id == op or d.generation == owner.generation
                for d in ledger.batch_dispatches
            )
            and not any(a.operation_id == op for a in ledger.batch_attempts)
            and not any(o.operation_id == op for o in ledger.batch_outputs)
            and not any(p.operation_id == op for p in ledger.assessment_parts)
            and not any(r.operation_id == op for r in ledger.unresolved_results)
            and not any(m.operation_id == op for m in ledger.result_manifests)
            and not any(p.operation_id == op for p in ledger.result_parts)
            and not any(s.operation_id == op for s in ledger.maintainer_states)
            and not any(
                i.generation == owner.generation
                or i.writer_epoch == owner.lease_epoch
                or i.operation_id == op
                for i in ledger.intents
            )
            and not any(
                r.writer_epoch == owner.lease_epoch or r.operation_id == op
                for r in ledger.receipts
            )
        ):
            clean_rescan_owners[op] = owner
        elif (
            owner.generation < target_generation
            and (
                op == f"{prefix}{owner.pr_head_sha[:12]}:pr_review_publish"
                or _is_clean_rescan_op(op, prefix=prefix)
            )
            and len(holds_by_gen.get(owner.generation, ())) == 1
        ):
            gen_hold = holds_by_gen[owner.generation][0]
            if (
                gen_hold.operation_id == op
                and gen_hold.slot_key == request.slot_key
                and gen_hold.lease_epoch == owner.lease_epoch
                and gen_hold.pr_head_sha == owner.pr_head_sha
                and gen_hold.resolved_by_record_id is None
                and gen_hold.record_id
                == f"hold:{op}:{gen_hold.generation}:{gen_hold.lease_epoch}"
            ):
                if gen_hold.reason_code in (
                    _ACCOUNTED_UNVERIFIED_BATCH_HOLD_REASONS
                    | _DEFERRED_DECISION_HOLD_REASON_CODES
                ):
                    accounted_hold_owners[op] = (owner, gen_hold)
                    expected_holds.append(gen_hold)
                    continue
                if gen_hold.reason_code in PREPLAN_HOLD_REASONS:
                    prior_preplan_hold_owners[op] = (owner, gen_hold)
                    expected_holds.append(gen_hold)
                    continue
            review_owners[op] = owner
        elif (
            op == f"{prefix}{owner.pr_head_sha[:12]}:pr_review_publish"
            and not holds_by_gen.get(owner.generation)
            and not any(p.operation_id == op for p in ledger.batch_plans)
            and not any(p.operation_id == op for p in ledger.batch_plan_manifests)
            and not any(r.operation_id == op for r in ledger.unresolved_results)
            and not any(m.operation_id == op for m in ledger.result_manifests)
        ):
            historical_check_only_owners[op] = owner
        else:
            review_owners[op] = owner
    if {h.record_id for h in ledger.holds} != {
        h.record_id for h in expected_holds
    } or len(ledger.holds) != len(expected_holds):
        return None
    roots: tuple[UnresolvedResultRecord | ResultManifestRecord, ...] = (
        *ledger.unresolved_results,
        *ledger.result_manifests,
    )
    results_by_op = {r.operation_id: r for r in roots}
    expected_result_ops = set(review_owners) | set(mention_owners)
    interaction_ops = set(command_owners) | set(mention_owners)
    batch_owners = set(review_owners) | set(accounted_hold_owners)
    writers = {(o.generation, o.lease_epoch, o.pr_head_sha) for o in ledger.owners}
    if (
        any(
            (i.generation, i.writer_epoch, i.pr_head_sha) not in writers
            for i in ledger.intents
        )
        or len(by_op) != len(owners)
        or len(ledger.batch_plans) != len(batch_owners)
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
            and intent.pr_head_sha != target_head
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
    for op, owner in review_owners.items():
        verified = ledger.verified_plan_and_prompts(
            operation_id=op, pr_head_sha=owner.pr_head_sha
        )
        if verified is None:
            return None
        plan, digest, prompts = verified
        root = results_by_op[op]
        if isinstance(root, ResultManifestRecord):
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
        op_parts = [p for p in ledger.assessment_parts if p.operation_id == op]
        def_prefix = deferred_decision_prefix(op)
        carried_claims = [
            p for p in op_parts if p.record_id.startswith(_CARRIED_FINDING_PREFIX)
        ]
        deferred_parts = [p for p in op_parts if p.record_id.startswith(def_prefix)]
        if len(carried_claims) + len(deferred_parts) != len(op_parts):
            return None
        if len(carried_claims) > 1:
            return None
        if carried_claims:
            part = carried_claims[0]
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
        if deferred_parts:
            settlement_bound = (
                min(
                    (
                        cid
                        for cid in (
                            *root.part_comment_ids,
                            _comment_id(ledger, request, root),
                        )
                        if cid is not None
                    ),
                    default=None,
                )
                if isinstance(root, ResultManifestRecord)
                else _comment_id(ledger, request, root)
            )
            if settlement_bound is None or not _verify_deferred_decision_parts(
                ledger,
                request=request,
                op=op,
                owner=owner,
                plan_cid=_comment_id(ledger, request, plan),
                prompts=prompts,
                upper_bound_cid=settlement_bound,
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
    for op, owner in clean_rescan_owners.items():
        if (
            owner.pr_head_sha == request.ownership_proof.pr_head_sha
            or not ledger._has_no_operation_analysis_writes(
                op, owner.generation, allow_check_run_intents=False
            )
            or _summarize_operation_provider_calls(ledger, operation_id=op)
            != (0, False, 0)
            or any(
                i.generation == owner.generation
                or i.writer_epoch == owner.lease_epoch
                or i.operation_id == op
                for i in ledger.intents
            )
            or any(
                r.writer_epoch == owner.lease_epoch or r.operation_id == op
                for r in ledger.receipts
            )
            or any(
                h.generation == owner.generation or h.operation_id == op
                for h in ledger.holds
            )
        ):
            return None
        bound_ok, upper_bound_cid = _interaction_upper_bound_cid(
            ledger,
            request=request,
            target_generation=target_generation,
            target_hold=target_hold,
            owner=owner,
            target_ownerless=target_ownerless,
            prior_ownerless_hold_cids=prior_ownerless_hold_cids,
        )
        owner_cid = _comment_id(ledger, request, owner)
        if (
            not bound_ok
            or owner_cid is None
            or owner_cid <= 0
            or (upper_bound_cid is not None and not owner_cid < upper_bound_cid)
        ):
            return None
    historical_check_runs: list[Mapping[str, Any]] = []
    for op, (owner, prior_hold) in accounted_hold_owners.items():
        if (
            owner.pr_head_sha == request.ownership_proof.pr_head_sha
            or owner.pr_head_sha == target_head
            or _summarize_operation_provider_calls(ledger, operation_id=op)[1]
        ):
            return None
        verified = ledger.verified_plan_and_prompts(
            operation_id=op, pr_head_sha=owner.pr_head_sha
        )
        if verified is None:
            return None
        plan, digest, _prompts = verified
        owner_cid = _comment_id(ledger, request, owner)
        plan_cid = _comment_id(ledger, request, plan)
        hold_cid = _comment_id(ledger, request, prior_hold)
        bound_ok, upper_bound_cid = _interaction_upper_bound_cid(
            ledger,
            request=request,
            target_generation=target_generation,
            target_hold=target_hold,
            owner=owner,
            target_ownerless=target_ownerless,
            prior_ownerless_hold_cids=prior_ownerless_hold_cids,
        )
        if (
            not bound_ok
            or owner_cid is None
            or plan_cid is None
            or hold_cid is None
            or not 0 < owner_cid < plan_cid < hold_cid
            or (upper_bound_cid is not None and not hold_cid < upper_bound_cid)
        ):
            return None
        op_parts = [p for p in ledger.assessment_parts if p.operation_id == op]
        if prior_hold.reason_code in _ACCOUNTED_UNVERIFIED_BATCH_HOLD_REASONS:
            if op_parts or not ledger._accounted_unverified_batch_hold(prior_hold):
                return None
        else:
            def_prefix = deferred_decision_prefix(op)
            if (
                any(not p.record_id.startswith(def_prefix) for p in op_parts)
                or not ledger.prior_analysis_hold(
                    prior_hold,
                    slot_key=request.slot_key,
                    generation=target_generation - 1,
                    head_sha=target_head,
                    operation_id=request.operation_id,
                    fresh_pull_request_review=True,
                )
                or not _verify_deferred_decision_parts(
                    ledger,
                    request=request,
                    op=op,
                    owner=owner,
                    plan_cid=plan_cid,
                    prompts=_prompts,
                    upper_bound_cid=hold_cid,
                )
            ):
                return None
        if any(
            d.operation_id == op
            and (d.generation != owner.generation or d.plan_sha256 != digest)
            for d in ledger.batch_dispatches
        ):
            return None
        op_intents = [
            i
            for i in ledger.intents
            if i.generation == owner.generation
            or i.writer_epoch == owner.lease_epoch
            or i.operation_id == op
        ]
        check_for_gen = replace(check, head=owner.pr_head_sha)
        if (
            len(op_intents) != 1
            or op_intents[0].payload_sha256 != check_for_gen.digest
            or any(
                r.operation_id == op
                or (
                    r.writer_epoch == owner.lease_epoch
                    and r.operation_id != check_for_gen.op
                )
                for r in ledger.receipts
            )
        ):
            return None
        chk_ok, chk_effect_id = _verify_interaction_check_write(
            ledger,
            request=request,
            owner=owner,
            owner_cid=owner_cid,
            check_op=check_for_gen.op,
            extra_intents=op_intents,
            upper_bound_cid=upper_bound_cid,
        )
        chk_intent_cid = _comment_id(ledger, request, op_intents[0])
        if (
            not chk_ok
            or chk_effect_id is None
            or chk_intent_cid is None
            or not hold_cid < chk_intent_cid
        ):
            return None
        try:
            charged_row = check_for_gen.scan()
        except (ReviewSenseiError, OSError, ValueError, TypeError):
            return None
        charged_output = (
            charged_row.get("output") if isinstance(charged_row, Mapping) else None
        )
        charged_summary = (
            charged_output.get("summary")
            if isinstance(charged_output, Mapping)
            else None
        )
        has_later_same_head_rescan = any(
            r.pr_head_sha == owner.pr_head_sha and r.generation > owner.generation
            for r in clean_rescan_owners.values()
        )
        allowed_charged_prefixes = (
            (
                f"Fail-closed review hold: `{prior_hold.reason_code}`.",
                *_CHECK_ONLY_HOLD_SUMMARY_PREFIXES,
                *(
                    f"Fail-closed review hold: `{code}`."
                    for code in sorted(PREPLAN_HOLD_REASONS)
                ),
            )
            if has_later_same_head_rescan
            else (f"Fail-closed review hold: `{prior_hold.reason_code}`.",)
        )
        if (
            charged_row is None
            or charged_row["id"] != chk_effect_id
            or not _matches_historical_check_run_intent(
                charged_row,
                intent=op_intents[0],
                expected_app_id=request.expected_app_id,
                allow_same_head_update=has_later_same_head_rescan,
            )
            or charged_row.get("status") != "completed"
            or charged_row.get("conclusion") != "action_required"
            or not isinstance(charged_output, Mapping)
            or charged_output.get("title") != _CHECK_ONLY_HOLD_TITLE
            or not isinstance(charged_summary, str)
            or not charged_summary.startswith(allowed_charged_prefixes)
        ):
            return None
        historical_check_runs.append(
            {
                "kind": "accounted_hold",
                "operation_id": op,
                "generation": owner.generation,
                "id": charged_row["id"],
                "status": charged_row.get("status"),
                "conclusion": charged_row.get("conclusion"),
                "title": charged_output.get("title"),
                "summary": charged_summary,
            }
        )
    for op, (owner, prior_hold) in prior_preplan_hold_owners.items():
        if (
            owner.pr_head_sha == request.ownership_proof.pr_head_sha
            or owner.pr_head_sha == target_head
            or not _is_valid_preplan_hold_payload(prior_hold)
            or not ledger._has_no_operation_analysis_writes(
                op, owner.generation, allow_check_run_intents=True
            )
            or _summarize_operation_provider_calls(ledger, operation_id=op)
            != (0, False, 0)
        ):
            return None
        owner_cid = _comment_id(ledger, request, owner)
        hold_cid = _comment_id(ledger, request, prior_hold)
        bound_ok, upper_bound_cid = _interaction_upper_bound_cid(
            ledger,
            request=request,
            target_generation=target_generation,
            target_hold=target_hold,
            owner=owner,
            target_ownerless=target_ownerless,
            prior_ownerless_hold_cids=prior_ownerless_hold_cids,
        )
        if (
            not bound_ok
            or owner_cid is None
            or hold_cid is None
            or not 0 < hold_cid < owner_cid
            or (upper_bound_cid is not None and not owner_cid < upper_bound_cid)
        ):
            return None
        op_intents = [
            i
            for i in ledger.intents
            if i.generation == owner.generation
            or i.writer_epoch == owner.lease_epoch
            or i.operation_id == op
        ]
        check_for_gen = replace(check, head=owner.pr_head_sha)
        if (
            len(op_intents) != 1
            or op_intents[0].payload_sha256 != check_for_gen.digest
            or any(
                r.operation_id == op
                or (
                    r.writer_epoch == owner.lease_epoch
                    and r.operation_id != check_for_gen.op
                )
                for r in ledger.receipts
            )
        ):
            return None
        chk_ok, chk_effect_id = _verify_interaction_check_write(
            ledger,
            request=request,
            owner=owner,
            owner_cid=owner_cid,
            check_op=check_for_gen.op,
            extra_intents=op_intents,
            upper_bound_cid=upper_bound_cid,
        )
        chk_receipt = next(
            (
                r
                for r in ledger.receipts
                if r.operation_id == check_for_gen.op
                and r.writer_epoch == owner.lease_epoch
            ),
            None,
        )
        if not chk_ok or chk_effect_id is None or chk_receipt is None:
            return None
        try:
            if not (
                datetime.fromisoformat(owner.acquired_at)
                <= datetime.fromisoformat(prior_hold.held_at)
                <= datetime.fromisoformat(chk_receipt.completed_at)
                < datetime.fromisoformat(owner.expires_at)
            ):
                return None
            prior_row = check_for_gen.scan()
        except (ReviewSenseiError, OSError, ValueError, TypeError):
            return None
        prior_expected = _hold_check_outcome(
            RecoveryHold(op, prior_hold.reason_code, prior_hold.missing_evidence),
            policy="auto-approve",
            head_sha=owner.pr_head_sha,
        )
        prior_output = (
            prior_row.get("output") if isinstance(prior_row, Mapping) else None
        )
        has_later_same_head_rescan = any(
            r.pr_head_sha == owner.pr_head_sha and r.generation > owner.generation
            for r in clean_rescan_owners.values()
        )
        prior_summary = (
            prior_output.get("summary") if isinstance(prior_output, Mapping) else None
        )
        allowed_prior_prefixes = (
            prior_expected.summary,
            *_CHECK_ONLY_HOLD_SUMMARY_PREFIXES,
            *(
                f"Fail-closed review hold: `{code}`."
                for code in sorted(PREPLAN_HOLD_REASONS)
            ),
        )
        if (
            prior_row is None
            or prior_row["id"] != chk_effect_id
            or not _matches_historical_check_run_intent(
                prior_row,
                intent=op_intents[0],
                expected_app_id=request.expected_app_id,
                allow_same_head_update=has_later_same_head_rescan,
            )
            or prior_row.get("status") != "completed"
            or prior_row.get("conclusion") != "action_required"
            or not isinstance(prior_output, Mapping)
            or (
                prior_output.get("title")
                not in {prior_expected.title, _CHECK_ONLY_HOLD_TITLE}
                if has_later_same_head_rescan
                else prior_output.get("title") != prior_expected.title
            )
            or not isinstance(prior_summary, str)
            or (
                not prior_summary.startswith(allowed_prior_prefixes)
                if has_later_same_head_rescan
                else prior_summary != prior_expected.summary
            )
        ):
            return None
        historical_check_runs.append(
            {
                "kind": "prior_preplan_hold",
                "operation_id": op,
                "generation": owner.generation,
                "id": prior_row["id"],
                "status": prior_row.get("status"),
                "conclusion": prior_row.get("conclusion"),
                "title": prior_output.get("title"),
                "summary": prior_output.get("summary"),
            }
        )
    marker_ids = tuple(item.payload.get("id") for item in ledger.app_marker_comments)
    for op, owner in historical_check_only_owners.items():
        if (
            owner.pr_head_sha == request.ownership_proof.pr_head_sha
            or owner.pr_head_sha == target_head
            or owner.generation + 1 not in ledger.owner_comment_ids_by_generation
            or not ledger._has_no_operation_analysis_writes(
                op, owner.generation, allow_check_run_intents=True
            )
            or any(
                d.operation_id == op or d.generation == owner.generation
                for d in ledger.batch_dispatches
            )
            or any(a.operation_id == op for a in ledger.batch_attempts)
            or any(o.operation_id == op for o in ledger.batch_outputs)
            or any(p.operation_id == op for p in ledger.assessment_parts)
            or any(p.operation_id == op for p in ledger.result_parts)
            or any(s.operation_id == op for s in ledger.maintainer_states)
            or any(
                h.generation == owner.generation or h.operation_id == op
                for h in ledger.holds
            )
            or _summarize_operation_provider_calls(ledger, operation_id=op)
            != (0, False, 0)
        ):
            return None
        owner_cid = _comment_id(ledger, request, owner)
        bound_ok, upper_bound_cid = _interaction_upper_bound_cid(
            ledger,
            request=request,
            target_generation=target_generation,
            target_hold=target_hold,
            owner=owner,
            target_ownerless=target_ownerless,
            prior_ownerless_hold_cids=prior_ownerless_hold_cids,
        )
        if (
            not bound_ok
            or owner_cid is None
            or owner_cid <= 0
            or (upper_bound_cid is not None and not owner_cid < upper_bound_cid)
        ):
            return None
        op_intents = [
            i
            for i in ledger.intents
            if i.generation == owner.generation
            or i.writer_epoch == owner.lease_epoch
            or i.operation_id == op
        ]
        check_for_gen = replace(check, head=owner.pr_head_sha)
        if (
            len(op_intents) != 1
            or op_intents[0].payload_sha256 != check_for_gen.digest
            or any(
                r.operation_id == op
                or (
                    r.writer_epoch == owner.lease_epoch
                    and r.operation_id != check_for_gen.op
                )
                for r in ledger.receipts
            )
        ):
            return None
        chk_ok, chk_effect_id = _verify_interaction_check_write(
            ledger,
            request=request,
            owner=owner,
            owner_cid=owner_cid,
            check_op=check_for_gen.op,
            extra_intents=op_intents,
            upper_bound_cid=upper_bound_cid,
        )
        chk_receipt = next(
            (
                r
                for r in ledger.receipts
                if r.operation_id == check_for_gen.op
                and r.writer_epoch == owner.lease_epoch
            ),
            None,
        )
        if not chk_ok or chk_effect_id is None or chk_receipt is None:
            return None
        ids = tuple(
            _comment_id(ledger, request, rec)
            for rec in (owner, op_intents[0], chk_receipt)
        )
        if (
            None in ids
            or ids[0] not in marker_ids
            or len(set(ids)) != 3
            or list(ids) != sorted(x for x in ids if x is not None)
        ):
            return None
        start = marker_ids.index(ids[0])
        if marker_ids[start : start + 3] != ids:
            return None
        try:
            if not (
                datetime.fromisoformat(owner.acquired_at)
                <= datetime.fromisoformat(chk_receipt.completed_at)
                < datetime.fromisoformat(owner.expires_at)
            ):
                return None
            row = check_for_gen.scan()
        except (ReviewSenseiError, OSError, ValueError, TypeError):
            return None
        output = row.get("output") if isinstance(row, Mapping) else None
        summary_text = output.get("summary") if isinstance(output, Mapping) else None
        has_later_same_head_rescan = any(
            r.pr_head_sha == owner.pr_head_sha and r.generation > owner.generation
            for r in clean_rescan_owners.values()
        )
        allowed_check_only_prefixes = (
            (
                *_CHECK_ONLY_HOLD_SUMMARY_PREFIXES,
                *(
                    f"Fail-closed review hold: `{code}`."
                    for code in sorted(PREPLAN_HOLD_REASONS)
                ),
            )
            if has_later_same_head_rescan
            else _CHECK_ONLY_HOLD_SUMMARY_PREFIXES
        )
        if (
            row is None
            or row["id"] != chk_effect_id
            or not _matches_historical_check_run_intent(
                row,
                intent=op_intents[0],
                expected_app_id=request.expected_app_id,
                allow_same_head_update=has_later_same_head_rescan,
            )
            or row.get("status") != "completed"
            or row.get("conclusion") != "action_required"
            or not isinstance(output, Mapping)
            or output.get("title") != _CHECK_ONLY_HOLD_TITLE
            or not isinstance(summary_text, str)
            or (
                not summary_text.startswith(allowed_check_only_prefixes)
                if has_later_same_head_rescan
                else not _is_valid_check_only_hold_summary(summary_text)
            )
        ):
            return None
        historical_check_runs.append(
            {
                "kind": "historical_check_only",
                "operation_id": op,
                "generation": owner.generation,
                "id": row["id"],
                "status": row.get("status"),
                "conclusion": row.get("conclusion"),
                "title": output.get("title"),
                "summary": summary_text,
            }
        )
    prior_interaction_check_keys: set[tuple[int, int, str]] = set()
    prior_interaction_check_receipt_effects: dict[tuple[int, str], int] = {}
    prior_reply_ops: set[str] = set()
    inline_reply_intents_by_effect_id: dict[int, WriteIntentRecord] = {}
    issue_reply_intents_by_effect_id: dict[int, WriteIntentRecord] = {}
    approval_intents_by_effect_id: dict[int, WriteIntentRecord] = {}
    inline_target_re = re.compile(
        rf"/repos/{re.escape(request.owner)}/{re.escape(request.repo)}"
        rf"/pulls/{request.pull_request}/comments/[1-9][0-9]*/replies"
    )
    issue_target = (
        f"/repos/{request.owner}/{request.repo}/issues/{request.pull_request}/comments"
    )
    for op, owner in command_owners.items():
        if not ledger._has_no_operation_analysis_writes(
            op,
            owner.generation,
            allow_check_run_intents=True,
            allow_command_reply_intents=True,
            allow_approval_intents=True,
        ):
            return None
        owner_cid = _comment_id(ledger, request, owner)
        bound_ok, upper_bound_cid = _interaction_upper_bound_cid(
            ledger,
            request=request,
            target_generation=target_generation,
            target_hold=target_hold,
            owner=owner,
            target_ownerless=target_ownerless,
            prior_ownerless_hold_cids=prior_ownerless_hold_cids,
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
        approval_op = f"{prefix}{owner.pr_head_sha}:approval"
        op_intents = [
            i
            for i in ledger.intents
            if i.generation == owner.generation
            or i.writer_epoch == owner.lease_epoch
            or i.operation_id == op
        ]
        reply_intents = [i for i in op_intents if i.operation_id == op]
        op_receipts = [r for r in ledger.receipts if r.operation_id == op]
        extra_intents = [i for i in op_intents if i.operation_id != op]
        check_intents = [i for i in extra_intents if i.operation_id == check_op]
        approval_intents = [i for i in extra_intents if i.operation_id == approval_op]
        if (
            len(check_intents) + len(approval_intents) != len(extra_intents)
            or len(approval_intents) > 1
        ):
            return None
        if len(reply_intents) > 1:
            return None
        if not reply_intents:
            if op_receipts:
                return None
        else:
            reply_intent = reply_intents[0]
            if (
                reply_intent.generation != owner.generation
                or reply_intent.writer_epoch != owner.lease_epoch
                or reply_intent.pr_head_sha != owner.pr_head_sha
                or reply_intent.effect_kind not in {"inline_reply", "issue_reply"}
                or reply_intent.record_id
                not in {
                    f"intent:{op}:{owner.lease_epoch}",
                    f"intent:{op}:g{owner.generation}:{owner.lease_epoch}",
                }
            ):
                return None
            if reply_intent.effect_kind == "issue_reply":
                if reply_intent.target_location != issue_target:
                    return None
            elif inline_target_re.fullmatch(reply_intent.target_location or "") is None:
                return None
            if (
                len(op_receipts) != 1
                or op_receipts[0].writer_epoch != owner.lease_epoch
            ):
                return None
            reply_receipt = op_receipts[0]
            if (
                reply_receipt.payload_sha256 != reply_intent.payload_sha256
                or reply_receipt.record_id != f"receipt:{op}:{owner.lease_epoch}"
                or type(reply_receipt.github_effect_id) is not int
                or reply_receipt.github_effect_id <= 0
            ):
                return None
            intent_cid = _comment_id(ledger, request, reply_intent)
            receipt_cid = _comment_id(ledger, request, reply_receipt)
            if (
                intent_cid is None
                or receipt_cid is None
                or not 0 < owner_cid < intent_cid < receipt_cid
                or (upper_bound_cid is not None and not receipt_cid < upper_bound_cid)
            ):
                return None
            if reply_intent.effect_kind == "inline_reply":
                if reply_receipt.github_effect_id in inline_reply_intents_by_effect_id:
                    return None
                inline_reply_intents_by_effect_id[reply_receipt.github_effect_id] = (
                    reply_intent
                )
            else:
                if reply_receipt.github_effect_id in issue_reply_intents_by_effect_id:
                    return None
                issue_reply_intents_by_effect_id[reply_receipt.github_effect_id] = (
                    reply_intent
                )
            if owner.generation < target_generation:
                prior_reply_ops.add(op)
        chk_ok, chk_effect_id = _verify_interaction_check_write(
            ledger,
            request=request,
            owner=owner,
            owner_cid=owner_cid,
            check_op=check_op,
            extra_intents=check_intents,
            upper_bound_cid=upper_bound_cid,
        )
        if not chk_ok:
            return None
        if approval_intents:
            approval_intent = approval_intents[0]
            expected_review_path = (
                f"/repos/{request.owner}/{request.repo}/pulls/"
                f"{request.pull_request}/reviews"
            )
            if (
                approval_intent.effect_kind != "pr_approval_publish"
                or approval_intent.generation != owner.generation
                or approval_intent.writer_epoch != owner.lease_epoch
                or approval_intent.pr_head_sha != owner.pr_head_sha
                or approval_intent.record_id
                != f"intent:{approval_op}:{owner.lease_epoch}"
                or approval_intent.target_location != expected_review_path
            ):
                return None
            approval_receipts = [
                r
                for r in ledger.receipts
                if r.operation_id == approval_op and r.writer_epoch == owner.lease_epoch
            ]
            if len(approval_receipts) != 1:
                return None
            approval_receipt = approval_receipts[0]
            if (
                approval_receipt.payload_sha256 != approval_intent.payload_sha256
                or approval_receipt.record_id
                != f"receipt:{approval_op}:{owner.lease_epoch}"
                or type(approval_receipt.github_effect_id) is not int
                or approval_receipt.github_effect_id <= 0
            ):
                return None
            approval_intent_cid = _comment_id(ledger, request, approval_intent)
            approval_receipt_cid = _comment_id(ledger, request, approval_receipt)
            if (
                approval_intent_cid is None
                or approval_receipt_cid is None
                or not 0 < owner_cid < approval_intent_cid < approval_receipt_cid
                or (
                    upper_bound_cid is not None
                    and not approval_receipt_cid < upper_bound_cid
                )
                or approval_receipt.github_effect_id in approval_intents_by_effect_id
            ):
                return None
            approval_intents_by_effect_id[approval_receipt.github_effect_id] = (
                approval_intent
            )
        if chk_effect_id is not None and owner.generation < target_generation:
            prior_interaction_check_keys.add(
                (owner.generation, owner.lease_epoch, check_op)
            )
            prior_interaction_check_receipt_effects[(owner.lease_epoch, check_op)] = (
                chk_effect_id
            )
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
            ledger,
            request=request,
            target_generation=target_generation,
            target_hold=target_hold,
            owner=owner,
            target_ownerless=target_ownerless,
            prior_ownerless_hold_cids=prior_ownerless_hold_cids,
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
        if owner.generation < target_generation:
            prior_reply_ops.add(op)
            if chk_effect_id is not None:
                prior_interaction_check_keys.add(
                    (owner.generation, owner.lease_epoch, check_op)
                )
                prior_interaction_check_receipt_effects[
                    (owner.lease_epoch, check_op)
                ] = chk_effect_id
    for prior_hold in prior_ownerless_preplan_holds:
        prior_op = prior_hold.operation_id
        auto_prior_op = f"{prefix}{prior_hold.pr_head_sha[:12]}:pr_review_publish"
        next_gen = prior_hold.generation + 1
        prior_hold_cid = prior_ownerless_hold_cids.get(prior_hold.generation)
        next_start_cid: int | None = None
        next_lease_epoch: int | None = None
        next_head: str | None = None
        next_op: str | None = None
        if next_gen == target_generation:
            if target_hold is not None:
                next_start_cid = _comment_id(ledger, request, target_hold)
                next_lease_epoch = target_hold.lease_epoch
                next_head = target_hold.pr_head_sha
                next_op = target_hold.operation_id
            else:
                target_owner = next(
                    (o for o in ledger.owners if o.generation == target_generation),
                    None,
                )
                if target_owner is not None:
                    next_start_cid = _comment_id(ledger, request, target_owner)
                    next_lease_epoch = target_owner.lease_epoch
                    next_head = target_owner.pr_head_sha
                    next_op = target_owner.operation_id
        else:
            next_owner = next(
                (o for o in review_owners.values() if o.generation == next_gen), None
            )
            if next_owner is None:
                next_owner = next(
                    (
                        o
                        for o in historical_check_only_owners.values()
                        if o.generation == next_gen
                    ),
                    None,
                )
            if next_owner is not None:
                next_start_cid = _comment_id(ledger, request, next_owner)
                next_lease_epoch = next_owner.lease_epoch
                next_head = next_owner.pr_head_sha
                next_op = next_owner.operation_id
            else:
                next_dur = next(
                    (
                        h
                        for _o, h in prior_preplan_hold_owners.values()
                        if h.generation == next_gen
                    ),
                    None,
                )
                if next_dur is not None:
                    next_start_cid = _comment_id(ledger, request, next_dur)
                    next_lease_epoch = next_dur.lease_epoch
                    next_head = next_dur.pr_head_sha
                    next_op = next_dur.operation_id
                else:
                    next_ownerless = next(
                        (
                            h
                            for h in prior_ownerless_preplan_holds
                            if h.generation == next_gen
                        ),
                        None,
                    )
                    if next_ownerless is not None:
                        next_start_cid = prior_ownerless_hold_cids.get(next_gen)
                        next_lease_epoch = next_ownerless.lease_epoch
                        next_head = next_ownerless.pr_head_sha
                        next_op = next_ownerless.operation_id
        if (
            prior_hold.pr_head_sha == request.ownership_proof.pr_head_sha
            or prior_hold.pr_head_sha == target_head
            or prior_hold.slot_key != request.slot_key
            or prior_hold.resolved_by_record_id is not None
            or (
                prior_op != auto_prior_op
                and not _is_clean_rescan_op(prior_op, prefix=prefix)
            )
            or prior_hold.record_id
            != f"hold:{prior_op}:{prior_hold.generation}:{prior_hold.lease_epoch}"
            or not _is_valid_preplan_hold_payload(prior_hold)
            or not ledger._has_no_operation_analysis_writes(
                prior_op, prior_hold.generation, allow_check_run_intents=False
            )
            or _summarize_operation_provider_calls(ledger, operation_id=prior_op)
            != (0, False, 0)
            or any(
                i.generation == prior_hold.generation
                or i.writer_epoch == prior_hold.lease_epoch
                or i.operation_id == prior_op
                for i in ledger.intents
            )
            or any(
                r.writer_epoch == prior_hold.lease_epoch or r.operation_id == prior_op
                for r in ledger.receipts
            )
            or next_start_cid is None
            or next_lease_epoch is None
            or next_head is None
            or next_op is None
            or next_lease_epoch <= prior_hold.lease_epoch
            or next_head == prior_hold.pr_head_sha
            or next_op == prior_op
            or (
                next_op != f"{prefix}{next_head[:12]}:pr_review_publish"
                and not _is_clean_rescan_op(next_op, prefix=prefix)
            )
            or prior_hold_cid is None
            or not prior_hold_cid < next_start_cid
            or prior_hold_cid not in marker_ids
            or marker_ids[
                marker_ids.index(prior_hold_cid) + 1 : marker_ids.index(prior_hold_cid)
                + 2
            ]
            != (next_start_cid,)
        ):
            return None
        try:
            prior_row = replace(check, head=prior_hold.pr_head_sha).scan()
        except (ReviewSenseiError, OSError, ValueError, TypeError):
            return None
        if prior_row is not None and not any(
            op_id == f"{prefix}{prior_hold.pr_head_sha}:check"
            and effect_id == prior_row.get("id")
            for (_epoch, op_id), effect_id in (
                prior_interaction_check_receipt_effects.items()
            )
        ):
            return None
    if (
        any(x.operation_id not in batch_owners for x in ledger.batch_dispatches)
        or any(x.operation_id not in batch_owners for x in ledger.batch_attempts)
        or any(x.operation_id not in batch_owners for x in ledger.batch_outputs)
        or any(x.operation_id not in batch_owners for x in ledger.assessment_parts)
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
        prior_reply_ops=frozenset(prior_reply_ops),
        prior_interaction_check_keys=frozenset(prior_interaction_check_keys),
        prior_interaction_check_receipt_effects=prior_interaction_check_receipt_effects,
        approval_intents_by_effect_id=approval_intents_by_effect_id,
        historical_check_runs=tuple(
            sorted(
                historical_check_runs,
                key=lambda item: (item["generation"], item["operation_id"]),
            )
        ),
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


def _is_valid_retained_anchor_generation(
    anchor_gen: int,
    target_gen: int,
    ledger: _CollectedLedger,
    *,
    allow_self: bool,
) -> bool:
    if (allow_self and anchor_gen == target_gen) or anchor_gen == target_gen - 1:
        return True
    if not 0 < anchor_gen < target_gen - 1:
        return False
    owner_gens = {o.generation for o in ledger.owners}
    holds_by_gen: dict[int, list[DurableHoldRecord]] = {}
    for h in ledger.holds:
        holds_by_gen.setdefault(h.generation, []).append(h)
    for gen in range(anchor_gen + 1, target_gen):
        gen_holds = holds_by_gen.get(gen, ())
        if (
            gen in owner_gens
            or len(gen_holds) != 1
            or gen_holds[0].reason_code not in PREPLAN_HOLD_REASONS
            or not _is_valid_preplan_hold_payload(gen_holds[0])
        ):
            return False
    return True


def _ownerless_slot_matches(
    slot: V6SlotStatus,
    hold: DurableHoldRecord,
    ledger: _CollectedLedger,
    earlier_owners: Sequence[OwnerMarkerRecord],
) -> bool:
    if slot.owner_comment_id is not None:
        anchors = [
            o
            for o in earlier_owners
            if ledger.owner_comment_ids_by_generation.get(o.generation)
            == slot.owner_comment_id
        ]
        if (
            len(anchors) != 1
            or not _is_valid_retained_anchor_generation(
                anchors[0].generation,
                hold.generation,
                ledger,
                allow_self=False,
            )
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
        and slot.slot_key == hold.slot_key
        and slot.generation == hold.generation
        and slot.lease_epoch == hold.lease_epoch
        and slot.owner_head_sha == hold.pr_head_sha
    )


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
            or not _is_valid_retained_anchor_generation(
                anchors[0].generation,
                owner.generation,
                ledger,
                allow_self=True,
            )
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


def _verify_actor_and_native_effects(
    ledger: _CollectedLedger,
    *,
    request: RecoveryRequest,
    head: str,
    actor: Any,
    comments: Sequence[PaginatedRecord],
    reviews: Sequence[PaginatedRecord],
    review_comments: Sequence[PaginatedRecord],
    history: _VerifiedHistory,
) -> tuple[str, int] | None:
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
    bot_user_id = actor["id"]
    verified_published_review_ids: set[int] = set()
    verified_approval_review_ids: set[int] = set()
    for item in reviews:
        payload = item.payload
        if not _is_app_record(
            payload,
            request=request,
            login=login,
            bot_user_id=bot_user_id,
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
            approval_intent = history.approval_intents_by_effect_id.get(rid)
            if approval_intent is not None:
                body = payload.get("body")
                pr_url = payload.get("pull_request_url")
                if (
                    payload.get("state") not in {"APPROVED", "DISMISSED"}
                    or payload.get("commit_id") != approval_intent.pr_head_sha
                    or not isinstance(body, str)
                    or not body.endswith(
                        _effect_tag(
                            approval_intent.operation_id,
                            approval_intent.payload_sha256,
                        )
                    )
                    or canonical_sha256(
                        {
                            "event": "APPROVE",
                            "commit_id": approval_intent.pr_head_sha,
                            "body": body,
                        }
                    )
                    != approval_intent.target_digest
                    or (
                        isinstance(pr_url, str)
                        and not pr_url.endswith(
                            f"/repos/{request.owner}/{request.repo}/pulls/{request.pull_request}"
                        )
                    )
                ):
                    continue
                verified_approval_review_ids.add(rid)
            verified_published_review_ids.add(rid)
    if verified_published_review_ids != set(
        history.published_review_heads
    ) or verified_approval_review_ids != set(history.approval_intents_by_effect_id):
        return None
    verified_reply_review_ids: set[int] = set()
    unaccounted_review_ids: set[int] = set()
    seen_inline_reply_effect_ids: set[int] = set()
    for item in review_comments:
        payload = item.payload
        rc_review_id = payload.get("pull_request_review_id")
        is_app_comment = _is_app_record(
            payload,
            request=request,
            login=login,
            bot_user_id=bot_user_id,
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
                    expected_bot_user_id=bot_user_id,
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
            bot_user_id=bot_user_id,
        ):
            continue
        rid = payload.get("id")
        if type(rid) is int and rid in verified_published_review_ids:
            continue
        if (
            payload.get("state") == "COMMENTED"
            and not str(payload.get("body") or "").strip()
            and type(rid) is int
            and rid in allowed_wrapper_review_ids
        ):
            continue
        return None
    return login, bot_user_id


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
    auto_op = f"{prefix}{head[:12]}:pr_review_publish"
    op = hold.operation_id
    matching_owners = [o for o in owners if o.generation == hold.generation]
    earlier_owners = [o for o in owners if o.generation < hold.generation]
    later_owners = [o for o in owners if o.generation > hold.generation]
    historical = bool(later_owners)
    owner = matching_owners[0] if len(matching_owners) == 1 else None
    ownerless = owner is None
    if (
        len(matching_owners) > 1
        or len({o.generation for o in owners}) != len(owners)
        or not _is_valid_preplan_hold_payload(hold)
        or hold.resolved_by_record_id is not None
        or (op != auto_op and not _is_clean_rescan_op(op, prefix=prefix))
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
            and not _is_valid_new_head_request(request, prefix=prefix, old_head=head)
        )
        or ledger.malformed_app_markers
        or not ledger._has_no_operation_analysis_writes(
            op, hold.generation, allow_check_run_intents=not ownerless
        )
        or [h for h in ledger.holds if h.generation == hold.generation] != [hold]
        or any(h.generation > hold.generation for h in ledger.holds if h != hold)
        or tuple(owners) != ledger.owners
        or _summarize_operation_provider_calls(ledger, operation_id=op) != (0, False, 0)
        or any(
            o.pr_head_sha == proof.pr_head_sha
            or o.operation_id in (op, request.operation_id)
            or (
                o.pr_head_sha == head
                and not _is_interaction_op(o.operation_id, prefix=prefix)
            )
            for o in earlier_owners
        )
    ):
        return None
    if owner is not None and (
        owner.slot_key != hold.slot_key
        or owner.generation != hold.generation
        or owner.lease_epoch != hold.lease_epoch
        or owner.pr_head_sha != head
        or owner.operation_id != op
        or owner.record_id != f"owner:{op}:{hold.generation}:{hold.lease_epoch}"
    ):
        return None
    if historical:
        successor = later_owners[0]
        # A subsequent owner alone cannot settle this hold. Its new-head result
        # and publication receipt must be present in the verified prefix, too.
        last_generation = slot.generation if slot else (request.generation or 0) - 1
        if (
            successor.generation != hold.generation + 1
            or successor.lease_epoch <= hold.lease_epoch
            or successor.generation > last_generation
            or successor.pr_head_sha == head
            or successor.operation_id == op
            or (
                successor.operation_id
                != f"{prefix}{successor.pr_head_sha[:12]}:pr_review_publish"
                and not _is_clean_rescan_op(successor.operation_id, prefix=prefix)
            )
        ):
            return None
    elif slot is not None:
        if request.has_active_write_lease or (
            not _ownerless_slot_matches(slot, hold, ledger, earlier_owners)
            if owner is None
            else not _slot_matches(slot, owner, ledger)
        ):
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
            or request.generation != hold.generation + 1
            or proof.writer_epoch <= hold.lease_epoch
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
        target_generation=hold.generation,
        target_head=head,
        target_hold=hold,
        check=check,
        target_ownerless=ownerless,
    )
    if history is None:
        return None
    intents = [
        i
        for i in ledger.intents
        if i.generation == hold.generation
        or i.writer_epoch == hold.lease_epoch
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
                and i.generation < hold.generation
                and i.operation_id in history.prior_reply_ops
                and i.effect_kind in {"inline_reply", "issue_reply"}
            )
            and (i.generation, i.writer_epoch, i.operation_id)
            not in history.prior_interaction_check_keys
        )
    ]
    receipts = [
        r
        for r in ledger.receipts
        if r.writer_epoch == hold.lease_epoch
        or r.operation_id == op
        or (
            r.operation_id == check.op
            and (r.writer_epoch, r.operation_id)
            not in history.prior_interaction_check_receipt_effects
        )
    ]
    if owner is None:
        if intents or receipts:
            return None
        hold_cid = _comment_id(ledger, request, hold)
        marker_ids = tuple(
            item.payload.get("id") for item in ledger.app_marker_comments
        )
        if hold_cid is None or hold_cid not in marker_ids:
            return None
        start = marker_ids.index(hold_cid)
        if (not historical and start + 1 != len(marker_ids)) or (
            historical
            and marker_ids[start + 1 : start + 2]
            != (ledger.owner_comment_ids_by_generation.get(hold.generation + 1),)
        ):
            return None
        actor = ledger.app_marker_comments[start].payload.get("user")
        verified_actor = _verify_actor_and_native_effects(
            ledger,
            request=request,
            head=head,
            actor=actor,
            comments=comments,
            reviews=reviews,
            review_comments=review_comments,
            history=history,
        )
        if verified_actor is None:
            return None
        login, bot_user_id = verified_actor
        try:
            row = check.scan()
        except (ReviewSenseiError, OSError, ValueError, TypeError):
            return None
        if row is not None and not any(
            op_id == check.op and effect_id == row.get("id")
            for (
                _epoch,
                op_id,
            ), effect_id in history.prior_interaction_check_receipt_effects.items()
        ):
            return None
        return canonical_sha256(
            {
                "kind": "ownerless_preplan_hold",
                "actor": [bot_user_id, login, request.expected_app_id],
                "ids": (hold_cid,),
                "records": [record_to_dict(hold)],
                "prefix": [
                    (r.payload.get("id"), r.payload.get("body"))
                    for r in ledger.app_marker_comments[:start]
                ],
                "suffix": [
                    (r.payload.get("id"), r.payload.get("body"))
                    for r in ledger.app_marker_comments[start + 1 :]
                ],
                "historical_check_runs": history.historical_check_runs,
                "operation": request.operation_id,
                "head": proof.pr_head_sha,
            }
        )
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
    verified_actor = _verify_actor_and_native_effects(
        ledger,
        request=request,
        head=head,
        actor=actor,
        comments=comments,
        reviews=reviews,
        review_comments=review_comments,
        history=history,
    )
    if verified_actor is None:
        return None
    login, bot_user_id = verified_actor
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
            "actor": [bot_user_id, login, request.expected_app_id],
            "ids": ids,
            "records": [record_to_dict(r) for r in records],
            "prefix": [
                (r.payload.get("id"), r.payload.get("body"))
                for r in ledger.app_marker_comments[:start]
            ],
            "suffix": [
                (r.payload.get("id"), r.payload.get("body"))
                for r in ledger.app_marker_comments[start + len(records) :]
            ],
            "historical_check_runs": history.historical_check_runs,
            "operation": request.operation_id,
            "head": proof.pr_head_sha,
        }
    )


def prove_check_only_preplan_hold(
    ledger: _CollectedLedger,
    old_owner: OwnerMarkerRecord,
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
    """Prove a check-only pre-plan hold with zero hold:v1, plan, dispatch, or review."""
    from ..v6_native_check import NativeCheck

    proof = request.ownership_proof
    head = old_owner.pr_head_sha
    prefix = f"v6:{request.repository_id}:{request.pull_request}:"
    op = f"{prefix}{head[:12]}:pr_review_publish"
    if (
        old_owner.slot_key != request.slot_key
        or old_owner.operation_id != op
        or old_owner.record_id
        != f"owner:{op}:{old_owner.generation}:{old_owner.lease_epoch}"
        or parse_v6_slot_key(old_owner.slot_key)[1] != request.expected_app_id
        or proof.repository_id != request.repository_id
        or proof.pull_request != request.pull_request
        or request.operation_id == op
        or request.graphql_query
        or request.known_records
        or not _is_valid_new_head_request(request, prefix=prefix, old_head=head)
        or ledger.malformed_app_markers
        or any(h.generation >= old_owner.generation for h in ledger.holds)
        or tuple(owners) != ledger.owners
        or len({o.generation for o in owners}) != len(owners)
        or any(o.generation >= old_owner.generation for o in owners[:-1])
        or owners[-1] != old_owner
        or not ledger._has_no_operation_analysis_writes(
            op, old_owner.generation, allow_check_run_intents=True
        )
        or any(p.operation_id == op for p in ledger.batch_plans)
        or any(p.operation_id == op for p in ledger.batch_plan_manifests)
        or any(
            d.operation_id == op or d.generation == old_owner.generation
            for d in ledger.batch_dispatches
        )
        or any(a.operation_id == op for a in ledger.batch_attempts)
        or any(o.operation_id == op for o in ledger.batch_outputs)
        or any(p.operation_id == op for p in ledger.assessment_parts)
        or any(r.operation_id == op for r in ledger.unresolved_results)
        or any(m.operation_id == op for m in ledger.result_manifests)
        or any(p.operation_id == op for p in ledger.result_parts)
        or any(s.operation_id == op for s in ledger.maintainer_states)
        or _summarize_operation_provider_calls(ledger, operation_id=op) != (0, False, 0)
        or any(
            o.pr_head_sha == proof.pr_head_sha
            or o.operation_id in (op, request.operation_id)
            or (
                o.pr_head_sha == head
                and not _is_interaction_op(o.operation_id, prefix=prefix)
            )
            for o in owners[:-1]
        )
    ):
        return None
    if slot is not None:
        if request.has_active_write_lease or not _slot_matches(slot, old_owner, ledger):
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
            or request.generation != old_owner.generation + 1
            or proof.writer_epoch <= old_owner.lease_epoch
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
        [o for o in owners if o != old_owner],
        request=request,
        target_generation=old_owner.generation,
        target_head=head,
        target_hold=None,
        check=check,
    )
    if history is None:
        return None
    intents = [
        i
        for i in ledger.intents
        if i.generation == old_owner.generation
        or i.writer_epoch == old_owner.lease_epoch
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
                and i.generation < old_owner.generation
                and i.operation_id in history.prior_reply_ops
                and i.effect_kind in {"inline_reply", "issue_reply"}
            )
            and (i.generation, i.writer_epoch, i.operation_id)
            not in history.prior_interaction_check_keys
        )
    ]
    receipts = [
        r
        for r in ledger.receipts
        if r.writer_epoch == old_owner.lease_epoch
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
        or intent.generation != old_owner.generation
        or intent.writer_epoch != old_owner.lease_epoch
        or intent.pr_head_sha != head
        or intent.record_id != f"intent:{check.op}:{old_owner.lease_epoch}"
        or intent.payload_sha256 != check.digest
        or receipt.payload_sha256 != check.digest
        or receipt.operation_id != check.op
        or receipt.writer_epoch != old_owner.lease_epoch
        or receipt.record_id != f"receipt:{check.op}:{old_owner.lease_epoch}"
        or type(receipt.github_effect_id) is not int
        or receipt.github_effect_id <= 0
    ):
        return None

    records = (old_owner, intent, receipt)
    ids = tuple(_comment_id(ledger, request, r) for r in records)
    marker_ids = tuple(item.payload.get("id") for item in ledger.app_marker_comments)
    if (
        None in ids
        or ids[0] not in marker_ids
        or len(set(ids)) != 3
        or list(ids) != sorted(x for x in ids if x is not None)
    ):
        return None
    start = marker_ids.index(ids[0])
    if marker_ids[start : start + 3] != ids or start + 3 != len(marker_ids):
        return None
    actor = ledger.app_marker_comments[start].payload.get("user")
    verified_actor = _verify_actor_and_native_effects(
        ledger,
        request=request,
        head=head,
        actor=actor,
        comments=comments,
        reviews=reviews,
        review_comments=review_comments,
        history=history,
    )
    if verified_actor is None:
        return None
    login, bot_user_id = verified_actor
    try:
        if not (
            datetime.fromisoformat(old_owner.acquired_at)
            <= datetime.fromisoformat(receipt.completed_at)
            < datetime.fromisoformat(old_owner.expires_at)
        ):
            return None
        row = check.scan()
    except (ReviewSenseiError, OSError, ValueError, TypeError):
        return None
    output = row.get("output") if isinstance(row, Mapping) else None
    summary = output.get("summary") if isinstance(output, Mapping) else None
    if (
        row is None
        or row["id"] != receipt.github_effect_id
        or _match_check_run_payload(
            row, intent=intent, expected_app_id=request.expected_app_id
        )
        != (True, False)
        or row.get("status") != "completed"
        or row.get("conclusion") != "action_required"
        or not isinstance(output, Mapping)
        or output.get("title") != _CHECK_ONLY_HOLD_TITLE
        or not isinstance(summary, str)
        or not _is_valid_check_only_hold_summary(summary)
    ):
        return None
    return canonical_sha256(
        {
            "kind": "check_only_preplan_hold",
            "actor": [bot_user_id, login, request.expected_app_id],
            "ids": ids,
            "records": [record_to_dict(r) for r in records],
            "prefix": [
                (r.payload.get("id"), r.payload.get("body"))
                for r in ledger.app_marker_comments[:start]
            ],
            "suffix": [
                (r.payload.get("id"), r.payload.get("body"))
                for r in ledger.app_marker_comments[start + len(records) :]
            ],
            "historical_check_runs": history.historical_check_runs,
            "operation": request.operation_id,
            "head": proof.pr_head_sha,
            "check_run": {
                "id": row["id"],
                "status": row.get("status"),
                "conclusion": row.get("conclusion"),
                "title": output.get("title"),
                "summary": summary,
            },
        }
    )
