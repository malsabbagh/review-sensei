"""ReviewSensei v6 retained batch coverage inspection for bounded ``review_remaining``.

Scans verified App-authored PR ledger records across prior operations on the
exact same ``pr_head_sha`` (matching ``pr_head_sha``, ``policy_digest``,
``configuration_digest``, ``inventory_sha256``, and ``plan_sha256``) so
bounded ``review_remaining`` runs can adopt already-completed batch outputs
with zero duplicate provider calls and fail closed when no verified partial
plan exists.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from review_sensei.errors import ReviewInputError

from .v6_pagination import PaginatedRecord
from .v6_recovery_ledger import (
    BatchOutputRecord,
    BatchPlanManifestRecord,
    BatchPlanPartRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    UnresolvedResultRecord,
    V6LedgerRecord,
    WriteIntentRecord,
    _record_from_mapping,
    _reject_json_constant,
    _to_json_compatible,
    batch_output_has_complete_analysis_coverage,
    canonical_sha256,
    extract_v6_record_markers,
    iter_v6_ledger_lines,
    record_to_dict,
    verify_app_authored_record,
)


@dataclass(frozen=True)
class V6RetainedCoverageSummary:
    """Verified retained batch coverage across prior operations on a PR head."""

    has_retained_coverage: bool
    source_operation_id: str | None
    completed_batch_ids: tuple[str, ...]
    remaining_batch_ids: tuple[str, ...]
    adopted_outputs_by_batch: tuple[tuple[str, Mapping[str, Any]], ...]
    already_complete: bool


def compute_plan_content_sha256(
    *,
    base_sha: str,
    merge_base_sha: str,
    pr_head_sha: str,
    inventory_sha256: str,
    policy_digest: str,
    configuration_digest: str,
    batches: Sequence[Mapping[str, Any]],
    non_text_changes: Sequence[Mapping[str, Any]] = (),
) -> str:
    """Return canonical SHA-256 of plan inputs and partition independent of operation_id/budget."""

    return canonical_sha256(
        {
            "base_sha": base_sha,
            "merge_base_sha": merge_base_sha,
            "pr_head_sha": pr_head_sha,
            "inventory_sha256": inventory_sha256,
            "policy_digest": policy_digest,
            "configuration_digest": configuration_digest,
            "batches": _to_json_compatible([dict(batch) for batch in batches]),
            "non_text_changes": _to_json_compatible(
                [dict(entry) for entry in non_text_changes]
            ),
        }
    )


def reconstruct_split_batch_plan(
    *,
    manifest_rec: BatchPlanManifestRecord,
    plan_parts: Sequence[BatchPlanPartRecord],
) -> BatchPlanRecord:
    """Verify all referenced ``BatchPlanPartRecord``s and reconstruct ``BatchPlanRecord``."""

    expected_rids = set(manifest_rec.part_record_ids)
    parts_by_record_id: dict[str, BatchPlanPartRecord] = {}
    for part in plan_parts:
        if part.operation_id != manifest_rec.operation_id:
            continue
        if (
            part.pr_head_sha == manifest_rec.pr_head_sha
            and part.record_id not in expected_rids
        ):
            raise ReviewInputError(
                f"unexpected extra batch plan part {part.record_id!r} for operation {manifest_rec.operation_id!r}",
                diagnostic="corrupted_pr_batch_plan",
            )
        if part.record_id not in expected_rids:
            continue
        existing = parts_by_record_id.get(part.record_id)
        if existing is not None and existing != part:
            raise ReviewInputError(
                f"conflicting batch plan part {part.record_id!r}",
                diagnostic="corrupted_pr_batch_plan",
            )
        parts_by_record_id[part.record_id] = part

    chunks: list[str] = []
    for idx, (expected_rid, expected_sha) in enumerate(
        zip(manifest_rec.part_record_ids, manifest_rec.part_sha256s)
    ):
        part_rec = parts_by_record_id.get(expected_rid)
        if part_rec is None:
            raise ReviewInputError(
                f"missing batch plan part {expected_rid!r} referenced by manifest",
                diagnostic="incomplete_partitioned_batch_plan_missing_part",
            )
        if (
            part_rec.pr_head_sha != manifest_rec.pr_head_sha
            or part_rec.plan_sha256 != manifest_rec.plan_sha256
            or part_rec.part_index != idx
            or part_rec.total_parts != manifest_rec.total_parts
            or part_rec.part_sha256 != expected_sha
        ):
            raise ReviewInputError(
                f"batch plan part {expected_rid!r} metadata or digest mismatch",
                diagnostic="corrupted_pr_batch_plan",
            )
        part_payload_plain = _to_json_compatible(part_rec.part_payload)
        if canonical_sha256(part_payload_plain) != expected_sha:
            raise ReviewInputError(
                f"batch plan part {expected_rid!r} payload SHA-256 mismatch",
                diagnostic="corrupted_pr_batch_plan_digest",
            )
        chunk = part_rec.part_payload.get("chunk")
        if type(chunk) is not str or set(part_rec.part_payload.keys()) != {"chunk"}:
            raise ReviewInputError(
                f"batch plan part {expected_rid!r} has invalid chunk payload",
                diagnostic="corrupted_pr_batch_plan",
            )
        chunks.append(chunk)

    reassembled_json = "".join(chunks)
    try:
        parsed = json.loads(reassembled_json, parse_constant=_reject_json_constant)
    except ValueError as error:
        raise ReviewInputError(
            f"reassembled batch plan JSON is malformed: {error}",
            diagnostic="corrupted_pr_batch_plan",
        ) from error
    if not isinstance(parsed, Mapping):
        raise ReviewInputError(
            "reassembled batch plan must decode to a JSON object",
            diagnostic="corrupted_pr_batch_plan",
        )
    if canonical_sha256(parsed) != manifest_rec.plan_sha256:
        raise ReviewInputError(
            "reassembled batch plan SHA-256 mismatch",
            diagnostic="corrupted_pr_batch_plan_digest",
        )
    reconstructed = _record_from_mapping(parsed)
    if not isinstance(reconstructed, BatchPlanRecord):
        raise ReviewInputError(
            "reassembled batch plan decoded to unexpected record type",
            diagnostic="corrupted_pr_batch_plan",
        )
    if canonical_sha256(record_to_dict(reconstructed)) != manifest_rec.plan_sha256:
        raise ReviewInputError(
            "reconstructed BatchPlanRecord SHA-256 mismatch",
            diagnostic="corrupted_pr_batch_plan_digest",
        )
    if (
        reconstructed.operation_id != manifest_rec.operation_id
        or reconstructed.base_sha != manifest_rec.base_sha
        or reconstructed.merge_base_sha != manifest_rec.merge_base_sha
        or reconstructed.pr_head_sha != manifest_rec.pr_head_sha
        or reconstructed.inventory_sha256 != manifest_rec.inventory_sha256
        or reconstructed.policy_digest != manifest_rec.policy_digest
        or reconstructed.configuration_digest != manifest_rec.configuration_digest
        or reconstructed.max_provider_calls != manifest_rec.max_provider_calls
        or reconstructed.primary_call_budget != manifest_rec.primary_call_budget
        or reconstructed.provider_call_reserve != manifest_rec.provider_call_reserve
        or reconstructed.exclude_prior_findings != manifest_rec.exclude_prior_findings
        or len(reconstructed.batches) != manifest_rec.batch_count
    ):
        raise ReviewInputError(
            "reconstructed BatchPlanRecord does not match manifest bindings",
            diagnostic="corrupted_pr_batch_plan",
        )
    return reconstructed


def _normalize_planned_batches(
    planned_batches: Sequence[Any] | None,
) -> tuple[dict[str, Any], ...] | None:
    if planned_batches is None:
        return None
    normalized: list[dict[str, Any]] = []
    for item in planned_batches:
        if hasattr(item, "to_plan_dict") and callable(item.to_plan_dict):
            raw = item.to_plan_dict()
        elif isinstance(item, Mapping):
            raw = dict(item)
        else:
            raise TypeError(
                f"planned_batches entries must be mappings or expose to_plan_dict(), got {type(item).__name__}"
            )
        normalized.append(_to_json_compatible(raw))
    return tuple(normalized)


def _extract_app_records_from_comments(
    comment_records: Iterable[PaginatedRecord | Mapping[str, Any]],
    *,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
) -> tuple[
    tuple[BatchPlanRecord, ...],
    tuple[BatchPlanPartRecord, ...],
    tuple[BatchPlanManifestRecord, ...],
    tuple[BatchOutputRecord, ...],
    tuple[CompletionReceiptRecord, ...],
    tuple[WriteIntentRecord, ...],
]:
    plans: list[BatchPlanRecord] = []
    plan_parts: list[BatchPlanPartRecord] = []
    plan_manifests: list[BatchPlanManifestRecord] = []
    outputs: list[BatchOutputRecord] = []
    receipts: list[CompletionReceiptRecord] = []
    intents: list[WriteIntentRecord] = []

    for item in comment_records:
        payload = item.payload if isinstance(item, PaginatedRecord) else item
        if not isinstance(payload, Mapping):
            continue
        body = payload.get("body")
        if not isinstance(body, str) or "<!-- reviewsensei:v6:" not in body:
            continue
        if not verify_app_authored_record(
            payload,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        ):
            continue
        parsed_records: list[V6LedgerRecord] = []
        for raw_line in iter_v6_ledger_lines(body):
            stripped = raw_line.strip()
            if not (
                stripped.startswith("<!-- reviewsensei:v6:")
                or "<!-- reviewsensei:v6:record" in stripped
            ):
                continue
            try:
                parsed_records.extend(extract_v6_record_markers(stripped, strict=False))
            except ReviewInputError:
                continue
        for rec in parsed_records:
            if isinstance(rec, BatchPlanRecord):
                plans.append(rec)
            elif isinstance(rec, BatchPlanPartRecord):
                plan_parts.append(rec)
            elif isinstance(rec, BatchPlanManifestRecord):
                plan_manifests.append(rec)
            elif isinstance(rec, BatchOutputRecord):
                outputs.append(rec)
            elif isinstance(rec, CompletionReceiptRecord):
                receipts.append(rec)
            elif isinstance(rec, WriteIntentRecord):
                intents.append(rec)

    return (
        tuple(plans),
        tuple(plan_parts),
        tuple(plan_manifests),
        tuple(outputs),
        tuple(receipts),
        tuple(intents),
    )


def _dedupe_records(records: Iterable[Any]) -> tuple[Any, ...]:
    seen: list[Any] = []
    for rec in records:
        if rec not in seen:
            seen.append(rec)
    return tuple(seen)


def _plan_matches_inputs(
    plan: BatchPlanRecord,
    *,
    pr_head_sha: str,
    policy_digest: str,
    configuration_digest: str,
    inventory_sha256: str,
    base_sha: str | None,
    merge_base_sha: str | None,
    expected_batches: tuple[dict[str, Any], ...] | None,
    expected_non_text_changes: list[Any] | None,
    plan_sha256: str | None,
) -> tuple[bool, str, str]:
    record_plan_sha = canonical_sha256(record_to_dict(plan))
    content_plan_sha = compute_plan_content_sha256(
        base_sha=plan.base_sha,
        merge_base_sha=plan.merge_base_sha,
        pr_head_sha=plan.pr_head_sha,
        inventory_sha256=plan.inventory_sha256,
        policy_digest=plan.policy_digest,
        configuration_digest=plan.configuration_digest,
        batches=plan.batches,
        non_text_changes=plan.non_text_changes,
    )
    if (
        not plan.batches
        or plan.pr_head_sha != pr_head_sha
        or plan.policy_digest != policy_digest
        or plan.configuration_digest != configuration_digest
        or plan.inventory_sha256 != inventory_sha256
    ):
        return False, record_plan_sha, content_plan_sha
    if base_sha is not None and plan.base_sha != base_sha:
        return False, record_plan_sha, content_plan_sha
    if merge_base_sha is not None and plan.merge_base_sha != merge_base_sha:
        return False, record_plan_sha, content_plan_sha
    if expected_batches is not None and _to_json_compatible(
        list(plan.batches)
    ) != _to_json_compatible(list(expected_batches)):
        return False, record_plan_sha, content_plan_sha
    if (
        expected_non_text_changes is not None
        and _to_json_compatible(list(plan.non_text_changes))
        != expected_non_text_changes
    ):
        return False, record_plan_sha, content_plan_sha
    if plan_sha256 is not None and plan_sha256 not in (
        record_plan_sha,
        content_plan_sha,
    ):
        return False, record_plan_sha, content_plan_sha
    return True, record_plan_sha, content_plan_sha


def decision_pass_has_resumable_rows(decision_pass: Mapping[str, Any]) -> bool:
    """Whether a partial Decision pass has work that review remaining can resume."""

    candidates = decision_pass.get("candidates")
    if not isinstance(candidates, list):
        return False
    return any(
        isinstance(candidate, Mapping)
        and (
            candidate.get("status") == "unprocessed"
            or (
                candidate.get("status") == "assessed"
                and candidate.get("verification") == "unavailable"
            )
        )
        for candidate in candidates
    )


def _receipted_result_has_resumable_decision_incomplete(
    receipt: CompletionReceiptRecord,
    *,
    unresolved_results: Sequence[UnresolvedResultRecord],
    pr_head_sha: str,
) -> bool:
    """Return True only when a completed review published partial Decision triage with resumable rows."""

    matching = [
        rec
        for rec in unresolved_results
        if rec.operation_id == receipt.operation_id
        and rec.payload_sha256 == receipt.payload_sha256
        and rec.pr_head_sha == pr_head_sha
    ]
    if len(matching) != 1 or len(matching[0].findings_payload) != 1:
        return False
    envelope = matching[0].findings_payload[0]
    if not isinstance(envelope, Mapping) or envelope.get("review_status") != "partial":
        return False
    dp = envelope.get("decision_pass")
    if (
        not isinstance(dp, Mapping)
        or dp.get("status") != "incomplete"
        or dp.get("primary_complete") is not True
    ):
        return False
    return decision_pass_has_resumable_rows(dp)


def inspect_retained_batch_coverage(
    *,
    pr_head_sha: str,
    policy_digest: str,
    configuration_digest: str,
    inventory_sha256: str,
    plan_sha256: str | None = None,
    base_sha: str | None = None,
    merge_base_sha: str | None = None,
    planned_batches: Sequence[Any] | None = None,
    non_text_changes: Sequence[Mapping[str, Any]] | None = None,
    primary_coverage_only: bool = False,
    batch_plans: Sequence[BatchPlanRecord] = (),
    batch_plan_parts: Sequence[BatchPlanPartRecord] = (),
    batch_plan_manifests: Sequence[BatchPlanManifestRecord] = (),
    batch_outputs: Sequence[BatchOutputRecord] = (),
    completion_receipts: Sequence[CompletionReceiptRecord] = (),
    intents: Sequence[WriteIntentRecord] = (),
    unresolved_results: Sequence[UnresolvedResultRecord] = (),
    comment_records: Iterable[PaginatedRecord | Mapping[str, Any]] | None = None,
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
) -> V6RetainedCoverageSummary:
    """Scan verified App-authored ledger records across prior operations on ``pr_head_sha``."""

    if comment_records is not None:
        if (
            expected_app_id is None
            and not expected_bot_login
            and expected_bot_user_id is None
        ):
            raise ReviewInputError(
                "expected App identity is required when scanning comment_records",
                diagnostic="v6_remaining_unverified_identity",
            )
        (
            c_plans,
            c_parts,
            c_manifests,
            c_outputs,
            c_receipts,
            c_intents,
        ) = _extract_app_records_from_comments(
            comment_records,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        )
        all_plans: tuple[BatchPlanRecord, ...] = _dedupe_records(
            (*batch_plans, *c_plans)
        )
        all_parts: tuple[BatchPlanPartRecord, ...] = _dedupe_records(
            (*batch_plan_parts, *c_parts)
        )
        all_manifests: tuple[BatchPlanManifestRecord, ...] = _dedupe_records(
            (*batch_plan_manifests, *c_manifests)
        )
        all_outputs: tuple[BatchOutputRecord, ...] = _dedupe_records(
            (*batch_outputs, *c_outputs)
        )
        all_receipts: tuple[CompletionReceiptRecord, ...] = _dedupe_records(
            (*completion_receipts, *c_receipts)
        )
        all_intents: tuple[WriteIntentRecord, ...] = _dedupe_records(
            (*intents, *c_intents)
        )
    else:
        all_plans = _dedupe_records(batch_plans)
        all_parts = _dedupe_records(batch_plan_parts)
        all_manifests = _dedupe_records(batch_plan_manifests)
        all_outputs = _dedupe_records(batch_outputs)
        all_receipts = _dedupe_records(completion_receipts)
        all_intents = _dedupe_records(intents)

    expected_batches = _normalize_planned_batches(planned_batches)
    expected_non_text = (
        _to_json_compatible([dict(entry) for entry in non_text_changes])
        if non_text_changes is not None
        else None
    )

    candidate_plans: list[tuple[BatchPlanRecord, str, str]] = []
    for plan_rec in all_plans:
        matched, rec_sha, content_sha = _plan_matches_inputs(
            plan_rec,
            pr_head_sha=pr_head_sha,
            policy_digest=policy_digest,
            configuration_digest=configuration_digest,
            inventory_sha256=inventory_sha256,
            base_sha=base_sha,
            merge_base_sha=merge_base_sha,
            expected_batches=expected_batches,
            expected_non_text_changes=expected_non_text,
            plan_sha256=plan_sha256,
        )
        if matched:
            candidate_plans.append((plan_rec, rec_sha, content_sha))

    for manifest_rec in all_manifests:
        if (
            manifest_rec.pr_head_sha != pr_head_sha
            or manifest_rec.policy_digest != policy_digest
            or manifest_rec.configuration_digest != configuration_digest
            or manifest_rec.inventory_sha256 != inventory_sha256
        ):
            continue
        if base_sha is not None and manifest_rec.base_sha != base_sha:
            continue
        if merge_base_sha is not None and manifest_rec.merge_base_sha != merge_base_sha:
            continue
        try:
            reconstructed = reconstruct_split_batch_plan(
                manifest_rec=manifest_rec,
                plan_parts=all_parts,
            )
        except ReviewInputError:
            continue
        matched, rec_sha, content_sha = _plan_matches_inputs(
            reconstructed,
            pr_head_sha=pr_head_sha,
            policy_digest=policy_digest,
            configuration_digest=configuration_digest,
            inventory_sha256=inventory_sha256,
            base_sha=base_sha,
            merge_base_sha=merge_base_sha,
            expected_batches=expected_batches,
            expected_non_text_changes=expected_non_text,
            plan_sha256=plan_sha256,
        )
        if matched:
            candidate_plans.append((reconstructed, rec_sha, content_sha))

    if not candidate_plans:
        return V6RetainedCoverageSummary(
            has_retained_coverage=False,
            source_operation_id=None,
            completed_batch_ids=(),
            remaining_batch_ids=(),
            adopted_outputs_by_batch=(),
            already_complete=False,
        )

    # Reject any operation whose own plan records conflict on record_plan_sha.
    shas_by_op: dict[str, set[str]] = {}
    for plan_rec, rec_sha, _ in candidate_plans:
        shas_by_op.setdefault(plan_rec.operation_id, set()).add(rec_sha)
    valid_candidates = [
        entry
        for entry in candidate_plans
        if len(shas_by_op[entry[0].operation_id]) == 1
    ]
    if not valid_candidates:
        return V6RetainedCoverageSummary(
            has_retained_coverage=False,
            source_operation_id=None,
            completed_batch_ids=(),
            remaining_batch_ids=(),
            adopted_outputs_by_batch=(),
            already_complete=False,
        )

    # Anchor on the canonical plan structure of the latest verified matching plan.
    anchor_plan, _, anchor_content_sha = valid_candidates[-1]
    plans_by_op = {
        plan_rec.operation_id: (plan_rec, rec_sha)
        for plan_rec, rec_sha, content_sha in valid_candidates
        if content_sha == anchor_content_sha
    }
    ordered_ops = list(plans_by_op)

    ordered_batch_ids = tuple(str(b["batch_id"]) for b in anchor_plan.batches)
    expected_hunks_by_batch: dict[str, set[str]] = {
        str(b["batch_id"]): {str(hid) for hid in b["primary_hunk_ids"]}
        for b in anchor_plan.batches
    }

    # Check if any matching operation already completed publication via CompletionReceiptRecord.
    intents_by_op: dict[str, list[WriteIntentRecord]] = {}
    for intent in all_intents:
        intents_by_op.setdefault(intent.operation_id, []).append(intent)

    already_complete = False
    for receipt in all_receipts:
        if receipt.operation_id not in plans_by_op:
            continue
        op_intents = intents_by_op.get(receipt.operation_id)
        if op_intents:
            if not any(
                intent.payload_sha256 == receipt.payload_sha256
                and intent.pr_head_sha == pr_head_sha
                for intent in op_intents
            ):
                continue
        if _receipted_result_has_resumable_decision_incomplete(
            receipt,
            unresolved_results=unresolved_results,
            pr_head_sha=pr_head_sha,
        ):
            continue
        already_complete = True
        break

    # Collect valid completed BatchOutputRecords bound to each verified plan's (operation_id, plan_sha256).
    outputs_by_batch_attempt: dict[tuple[str, str, int], list[BatchOutputRecord]] = {}
    for out_rec in all_outputs:
        if out_rec.operation_id not in plans_by_op:
            continue
        source_plan, expected_op_plan_sha = plans_by_op[out_rec.operation_id]
        if out_rec.plan_sha256 != expected_op_plan_sha:
            continue
        # A later operation with the same partition cannot fund an earlier output.
        if source_plan.provider_call_reserve and out_rec.accounting is None:
            continue
        if out_rec.accounting is not None:
            usage = out_rec.accounting.usage
            if (
                (usage.decision_api_calls is not None)
                != source_plan.primary_call_budget
                or usage.metered_calls > source_plan.effective_provider_calls
            ):
                continue
        if out_rec.batch_id not in expected_hunks_by_batch:
            continue
        if primary_coverage_only:
            # A withheld Decision verdict is not an uncovered primary batch.
            if not batch_output_has_complete_analysis_coverage(out_rec):
                continue
        elif out_rec.review_status != "complete":
            continue
        if set(out_rec.hunk_ids_reviewed) != expected_hunks_by_batch[out_rec.batch_id]:
            continue
        outputs_by_batch_attempt.setdefault(
            (out_rec.operation_id, out_rec.batch_id, out_rec.attempt), []
        ).append(out_rec)

    adopted_by_batch: dict[str, BatchOutputRecord] = {}
    for (op_id, batch_id, _attempt), recs in outputs_by_batch_attempt.items():
        if len({canonical_sha256(record_to_dict(r)) for r in recs}) > 1:
            # Conflicting duplicate outputs for the same (operation_id, batch_id, attempt).
            continue
        chosen = recs[-1]
        prev = adopted_by_batch.get(batch_id)
        if prev is None or (
            ordered_ops.index(op_id),
            chosen.attempt,
        ) >= (
            ordered_ops.index(prev.operation_id),
            prev.attempt,
        ):
            adopted_by_batch[batch_id] = chosen

    completed_batch_ids = tuple(
        bid for bid in ordered_batch_ids if bid in adopted_by_batch
    )
    remaining_batch_ids = tuple(
        bid for bid in ordered_batch_ids if bid not in adopted_by_batch
    )
    adopted_outputs_by_batch = tuple(
        (bid, MappingProxyType(record_to_dict(adopted_by_batch[bid])))
        for bid in completed_batch_ids
    )

    return V6RetainedCoverageSummary(
        has_retained_coverage=True,
        source_operation_id=ordered_ops[-1],
        completed_batch_ids=completed_batch_ids,
        remaining_batch_ids=remaining_batch_ids,
        adopted_outputs_by_batch=adopted_outputs_by_batch,
        already_complete=already_complete,
    )


def verified_remaining_primary_batches(
    *,
    pr_head_sha: str,
    policy_digest: str,
    configuration_digest: str,
    inventory_sha256: str,
    plan_sha256: str,
    batch_plans: Sequence[BatchPlanRecord],
    batch_outputs: Sequence[BatchOutputRecord],
    batch_plan_parts: Sequence[BatchPlanPartRecord] = (),
    batch_plan_manifests: Sequence[BatchPlanManifestRecord] = (),
    completion_receipts: Sequence[CompletionReceiptRecord] = (),
    intents: Sequence[WriteIntentRecord] = (),
) -> tuple[str, ...]:
    """Only recommend continuation from an authenticated ledger on this exact plan.

    A proposed plan or an unconfirmed partial attempt alone isn't retained
    coverage. Under-report instead of advertising an ineligible command.
    Published outcomes and decision-only partials aren't primary continuations.
    """
    if not all(
        (
            pr_head_sha,
            policy_digest,
            configuration_digest,
            inventory_sha256,
            plan_sha256,
        )
    ):
        return ()
    summary = inspect_retained_batch_coverage(
        pr_head_sha=pr_head_sha,
        policy_digest=policy_digest,
        configuration_digest=configuration_digest,
        inventory_sha256=inventory_sha256,
        plan_sha256=plan_sha256,
        batch_plans=batch_plans,
        batch_outputs=batch_outputs,
        batch_plan_parts=batch_plan_parts,
        batch_plan_manifests=batch_plan_manifests,
        completion_receipts=completion_receipts,
        intents=intents,
        primary_coverage_only=True,
    )
    return (
        summary.remaining_batch_ids
        if summary.has_retained_coverage
        and summary.completed_batch_ids
        and not summary.already_complete
        else ()
    )


def require_retained_coverage(
    *,
    pr_head_sha: str,
    policy_digest: str,
    configuration_digest: str,
    inventory_sha256: str,
    plan_sha256: str | None = None,
    base_sha: str | None = None,
    merge_base_sha: str | None = None,
    planned_batches: Sequence[Any] | None = None,
    non_text_changes: Sequence[Mapping[str, Any]] | None = None,
    primary_coverage_only: bool = True,
    batch_plans: Sequence[BatchPlanRecord] = (),
    batch_plan_parts: Sequence[BatchPlanPartRecord] = (),
    batch_plan_manifests: Sequence[BatchPlanManifestRecord] = (),
    batch_outputs: Sequence[BatchOutputRecord] = (),
    completion_receipts: Sequence[CompletionReceiptRecord] = (),
    intents: Sequence[WriteIntentRecord] = (),
    unresolved_results: Sequence[UnresolvedResultRecord] = (),
    comment_records: Iterable[PaginatedRecord | Mapping[str, Any]] | None = None,
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
) -> V6RetainedCoverageSummary:
    """Require a verified prior partial/paused batch plan on ``pr_head_sha`` or fail closed."""

    summary = inspect_retained_batch_coverage(
        pr_head_sha=pr_head_sha,
        policy_digest=policy_digest,
        configuration_digest=configuration_digest,
        inventory_sha256=inventory_sha256,
        plan_sha256=plan_sha256,
        base_sha=base_sha,
        merge_base_sha=merge_base_sha,
        planned_batches=planned_batches,
        non_text_changes=non_text_changes,
        primary_coverage_only=primary_coverage_only,
        batch_plans=batch_plans,
        batch_plan_parts=batch_plan_parts,
        batch_plan_manifests=batch_plan_manifests,
        batch_outputs=batch_outputs,
        completion_receipts=completion_receipts,
        intents=intents,
        unresolved_results=unresolved_results,
        comment_records=comment_records,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
    )
    if not summary.has_retained_coverage or summary.already_complete:
        raise ReviewInputError(
            "bounded review_remaining requires a verified prior partial/paused batch plan on the exact PR head",
            diagnostic="v6_remaining_requires_retained_coverage",
        )
    return summary
