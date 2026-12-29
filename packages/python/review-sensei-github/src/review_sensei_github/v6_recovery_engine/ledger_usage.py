"""Bind reporting annotations to the authenticated recovery records for one head."""

from __future__ import annotations

from bisect import bisect_left
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import replace
from functools import partial
from typing import Any

from review_sensei.decision_provider import sha256
from review_sensei.errors import ReviewInputError
from review_sensei.review_decision_receipt import canonical_decision_receipt

from ..v6_deferred_decision import (
    deferred_decision_prefix,
    deferred_usage_bindings_match,
    originating_output_digest,
)
from ..v6_provider_pricing import ProviderRateTable
from ..v6_provider_usage import (
    UsageJournal,
    UsageSource,
    adoption_digest,
    source_digest,
    summarize_usage,
)
from ..v6_reassessment_parts import (
    PartJournal,
    part_confirmation_matches,
    reassessment_part_measurements,
    verified_part_confirmations,
)
from ..v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanManifestRecord,
    BatchPlanPartRecord,
    BatchPlanRecord,
    DurableHoldRecord,
    ReassessmentPartRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    V6LedgerRecord,
    record_to_dict,
)
from ..v6_remaining_review import inspect_retained_batch_coverage
from .batch_planning import _read_partitioned_batch_output_for_plan
from .ledger_window import (
    _CollectedLedger,
    _plan_content_sha256,
    _summarize_operation_provider_calls,
)
from .models import _MENTION_EFFECT

_RECORD_FIELDS = {
    BatchPlanRecord: "batch_plans",
    BatchPlanManifestRecord: "batch_plan_manifests",
    BatchPlanPartRecord: "batch_plan_parts",
    BatchDispatchRecord: "batch_dispatches",
    BatchAttemptRecord: "batch_attempts",
    BatchOutputRecord: "batch_outputs",
    ReassessmentPartRecord: "assessment_parts",
    ResultPartRecord: "result_parts",
    UnresolvedResultRecord: "unresolved_results",
    ResultManifestRecord: "result_manifests",
    DurableHoldRecord: "holds",
}


def _packet_key(record: ReassessmentPartRecord) -> tuple[str, int, str, str] | None:
    payload = record.part_payload
    batch = payload.get("originating_batch_id")
    sequence = payload.get("request_seq")
    request = payload.get("request_digest")
    request_kind = payload.get("request_kind")
    kind = payload.get("kind")
    if (
        not isinstance(batch, str)
        or not batch
        or type(sequence) is not int
        or sequence < 0
        or not isinstance(request, str)
        or not sha256(request)
        or request_kind not in ("decision", "verification")
        or kind not in ("intent", "outcome")
        or record.record_id
        != (
            f"{deferred_decision_prefix(record.operation_id)}{kind}:"
            f"{batch}:{sequence:03d}:{request[:12]}"
        )
    ):
        return None
    return batch, sequence, request, request_kind


def recovery_usage_summary(
    journal: UsageJournal,
    collected: _CollectedLedger | None,
    rates: ProviderRateTable | None,
    *,
    operation: str,
    repository: str,
    expected_app_id: int | None,
    reported_total: int | None = None,
    reported_unknown: bool = False,
) -> dict[str, Any]:
    try:
        return _read_usage_summary(
            journal,
            collected,
            rates,
            operation=operation,
            repository=repository,
            expected_app_id=expected_app_id,
            reported_total=reported_total,
            reported_unknown=reported_unknown,
        )
    except Exception:
        # Reporting cannot interrupt the authoritative recovery or delivery.
        empty = UsageJournal(journal.subject, journal.operation)
        return summarize_usage(empty, {}, {operation: (None, True)})


def _read_usage_summary(
    journal: UsageJournal,
    collected: _CollectedLedger | None,
    rates: ProviderRateTable | None,
    *,
    operation: str,
    repository: str,
    expected_app_id: int | None,
    reported_total: int | None = None,
    reported_unknown: bool = False,
) -> dict[str, Any]:
    if collected is None:
        return summarize_usage(
            journal, {}, {journal.operation: (None, True)}, rates=rates
        )

    for comment_id, body in collected.usage_comments:
        journal.read_body(body, comment_id=comment_id)
    additions: dict[str, list[Any]] = defaultdict(list)
    for record in journal.records:
        field = _RECORD_FIELDS.get(type(record))
        if field is not None:
            additions[field].append(record)
    changes: dict[str, Any] = {
        field: (*getattr(collected, field), *records)
        for field, records in additions.items()
    }
    collected = replace(collected, **changes)
    positions = dict(collected.usage_comment_ids_by_digest)
    for digest, comment_id in journal.comment_ids_by_digest.items():
        positions[digest] = min(comment_id, positions.get(digest, comment_id))

    def position_of(record: V6LedgerRecord) -> int:
        return positions.get(source_digest(record), 0)

    head = journal.subject.head
    plan_revisions: dict[str, set[int]] = defaultdict(set)
    plan_records: tuple[
        BatchPlanRecord | BatchPlanManifestRecord | BatchPlanPartRecord, ...
    ] = (
        *collected.batch_plans,
        *collected.batch_plan_manifests,
        *collected.batch_plan_parts,
    )
    for plan_record in plan_records:
        if position := position_of(plan_record):
            plan_revisions[plan_record.operation_id].add(position)
    plan_timeline = {op: sorted(ids) for op, ids in plan_revisions.items()}
    historical_plans: dict[
        tuple[str, int], tuple[BatchPlanRecord, str, dict[str, str]] | None
    ] = {}

    def plan_at(
        op: str, cutoff: int
    ) -> tuple[BatchPlanRecord, str, dict[str, str]] | None:
        # Cutoffs in the same interval see the same exact plan records.
        key = (op, bisect_left(plan_timeline.get(op, ()), cutoff))
        if key not in historical_plans:
            historical_plans[key] = collected.verified_plan_and_prompts(
                operation_id=op,
                pr_head_sha=head,
                before_comment_id=cutoff,
                comment_position=position_of,
            )
        return historical_plans[key]

    explicit_fields = (
        "owners",
        "holds",
        "batch_plans",
        "batch_plan_manifests",
        "assessment_parts",
        "unresolved_results",
        "result_manifests",
    )
    exact: dict[str, Any] = {
        field: tuple(
            record for record in getattr(collected, field) if record.pr_head_sha == head
        )
        for field in explicit_fields
    }
    operations = {
        operation,
        *(record.operation_id for records in exact.values() for record in records),
    }
    verified_plans = {
        op: plan
        for op in operations
        if (
            plan := collected.verified_plan_and_prompts(
                operation_id=op, pr_head_sha=head
            )
        )
        is not None
    }
    conflicted = {
        record.operation_id
        for field in ("batch_plans", "batch_plan_manifests")
        for record in exact[field]
        if record.operation_id not in verified_plans
    }

    def batch_key(
        record: BatchDispatchRecord | BatchOutputRecord | BatchAttemptRecord,
    ) -> tuple[str, str, str, int]:
        return (
            record.operation_id,
            record.plan_sha256,
            record.batch_id,
            record.attempt,
        )

    dispatches: dict[tuple[str, str, str, int], BatchDispatchRecord] = {}
    conflicting_dispatches: set[tuple[str, str, str, int]] = set()
    for dispatch in collected.batch_dispatches:
        plan = verified_plans.get(dispatch.operation_id)
        if plan is None:
            if dispatch.operation_id in operations:
                conflicted.add(dispatch.operation_id)
            continue
        if dispatch.plan_sha256 != plan[1]:
            continue
        historical_plan = plan_at(dispatch.operation_id, position_of(dispatch))
        if historical_plan is None or historical_plan[1] != dispatch.plan_sha256:
            conflicted.add(dispatch.operation_id)
            continue
        key = batch_key(dispatch)
        if plan[2].get(dispatch.batch_id) != dispatch.prompt_sha256 or (
            key in dispatches and dispatches[key] != dispatch
        ):
            conflicted.add(dispatch.operation_id)
            conflicting_dispatches.add(key)
        dispatches[key] = dispatch
    for key in conflicting_dispatches:
        dispatches.pop(key)
    exact["batch_dispatches"] = tuple(dispatches.values())
    sources: dict[str, UsageSource] = {}
    for field in ("batch_attempts", "batch_outputs"):
        records = []
        for record in getattr(collected, field):
            key = batch_key(record)
            paired_dispatch = dispatches.get(key)
            source_comment_id = position_of(record)
            if paired_dispatch is None or not (
                0 < position_of(paired_dispatch) < source_comment_id
            ):
                if (
                    record.operation_id in verified_plans
                    and record.plan_sha256 == verified_plans[record.operation_id][1]
                ):
                    conflicted.add(record.operation_id)
                continue
            records.append(record)
            digest = source_digest(record)
            sources[digest] = UsageSource(
                record.operation_id,
                ("batch", *key[1:]),
                record.provider_calls,
                comment_id=source_comment_id,
            )
        exact[field] = tuple(records)

    # Conflicting canonical identities cannot establish which physical attempt
    # owns the observation. Exact copies of the same marker still count once.
    source_keys: dict[UsageSource, list[str]] = defaultdict(list)
    for digest, source in sources.items():
        source_keys[source].append(digest)
    for source, digests in source_keys.items():
        if len(digests) > 1:
            conflicted.add(source.operation)
            for digest in digests:
                sources.pop(digest)

    def unique_records(field: str) -> dict[str, Any]:
        records: dict[str, Any] = {}
        conflicts = set()
        for record in exact[field]:
            previous = records.get(record.record_id)
            if previous is not None and previous != record:
                conflicts.add(record.record_id)
                conflicted.update((previous.operation_id, record.operation_id))
            records[record.record_id] = record
        return {key: record for key, record in records.items() if key not in conflicts}

    canonical_outputs: dict[str, BatchOutputRecord] = unique_records("batch_outputs")
    partitioned_origins: dict[
        tuple[str, int], tuple[str, Mapping[str, Any] | None] | None
    ] = {}

    def verify_origin(
        output: BatchOutputRecord, *, before: int
    ) -> tuple[str, Mapping[str, Any] | None] | None:
        if not output.summary.startswith("__partitioned__:"):
            return (
                originating_output_digest(output, output.decision_pass),
                output.decision_pass,
            )
        if output.findings or output.decision_pass is not None:
            return None
        key = (source_digest(output), before)
        if key not in partitioned_origins:
            commitment = None
            try:
                result_parts = tuple(
                    {
                        source_digest(part): part
                        for part in collected.result_parts
                        if part.operation_id == output.operation_id
                        and part.pr_head_sha == head
                        and 0 < position_of(part) < before
                    }.values()
                )
                restored = _read_partitioned_batch_output_for_plan(
                    output,
                    result_parts,
                    verified_plans[output.operation_id][0],
                    repository=repository,
                    repository_id=journal.subject.repository_id,
                    pull_request=journal.subject.pull_request,
                    expected_app_id=expected_app_id,
                )
                raw_receipt = restored.get("decision_pass")
                receipt = (
                    canonical_decision_receipt(raw_receipt)
                    if raw_receipt is not None
                    else None
                )
                if (
                    receipt is None
                    or receipt["status"] != "incomplete"
                    or output.review_status != "complete"
                ):
                    commitment = originating_output_digest(output, receipt), receipt
            except (ReviewInputError, TypeError, ValueError, KeyError, IndexError):
                # A failed proof excludes this packet and leaves other sources intact.
                pass
            partitioned_origins[key] = commitment
        return partitioned_origins[key]

    parts = unique_records("assessment_parts")
    mention_confirmations: dict[str, set[str]] = {}

    def confirmed_mention_parts(op: str) -> set[str]:
        prefix = PartJournal.prefix(op)
        anchor = parts.get(prefix + "anchor")
        cursor = parts.get(prefix + "cursor")
        cursor_id = position_of(cursor) if cursor is not None else 0
        updated = journal.updated_mention_cursors.get(prefix + "cursor")
        if updated is not None:
            cursor_id, cursor = updated
        confirmed: set[str] = set()
        if (
            anchor is None
            or cursor is None
            or anchor.operation_id != op
            or cursor.operation_id != op
            or cursor.pr_head_sha != head
            or cursor.binding != anchor.binding
            or not 0 < cursor_id < position_of(anchor)
        ):
            return confirmed
        try:
            _, confirmations = verified_part_confirmations(
                cursor_id, anchor.part_payload, cursor.part_payload
            )
        except ReviewInputError:
            return confirmed
        previous = position_of(anchor)
        for index, confirmation in enumerate(confirmations):
            part = parts.get(prefix + str(index))
            if part is None:
                break
            position = position_of(part)
            if (
                part.operation_id != op
                or part.binding != cursor.binding
                or position <= previous
                or reassessment_part_measurements(part.part_payload) is None
                or not part_confirmation_matches(
                    confirmation, position, part.part_payload
                )
            ):
                break
            confirmed.add(part.record_id)
            previous = position
        return confirmed

    plan_positions: dict[str, int] = {}
    for field in ("batch_plans", "batch_plan_manifests"):
        for plan in exact[field]:
            position = position_of(plan)
            if position:
                op = plan.operation_id
                plan_positions[op] = min(position, plan_positions.get(op, position))
    adopted_by_operation: dict[str, dict[str, Mapping[str, Any]]] = {}

    def verifies_adoption(
        op: str,
        origin: BatchOutputRecord,
        window_position: int,
        plan: BatchPlanRecord,
    ) -> bool:
        start = plan_positions.get(op, 0)
        if not 0 < position_of(origin) < start < window_position or any(
            dispatch.operation_id == op and dispatch.batch_id == origin.batch_id
            for dispatch in collected.batch_dispatches
        ):
            return False
        if op not in adopted_by_operation:
            earlier_plans = [
                earlier[0]
                for source, position in sorted(
                    plan_positions.items(), key=lambda item: item[1]
                )
                if position < start and (earlier := plan_at(source, start)) is not None
            ]
            coverage = inspect_retained_batch_coverage(
                pr_head_sha=head,
                policy_digest=plan.policy_digest,
                configuration_digest=plan.configuration_digest,
                inventory_sha256=plan.inventory_sha256,
                plan_sha256=_plan_content_sha256(plan),
                base_sha=plan.base_sha,
                merge_base_sha=plan.merge_base_sha,
                primary_coverage_only=True,
                batch_plans=earlier_plans,
                batch_outputs=tuple(
                    candidate
                    for candidate in canonical_outputs.values()
                    if 0 < position_of(candidate) < start
                ),
            )
            adopted_by_operation[op] = dict(coverage.adopted_outputs_by_batch)
        return adopted_by_operation[op].get(origin.batch_id) == record_to_dict(origin)

    for record in parts.values():
        payload = record.part_payload
        op = record.operation_id
        digest = source_digest(record)
        if (
            record.record_id.startswith(deferred_decision_prefix(op))
            and payload.get("kind") == "outcome"
        ):
            intent_id = payload.get("intent_record_id")
            intent = parts.get(intent_id) if isinstance(intent_id, str) else None
            if (
                not isinstance(intent, ReassessmentPartRecord)
                or intent.operation_id != op
                or intent.binding != record.binding
            ):
                conflicted.add(op)
                continue
            origin_id = intent.part_payload.get("originating_output_record_id")
            origin = (
                canonical_outputs.get(origin_id) if isinstance(origin_id, str) else None
            )
            charge = payload.get("actual_charge")
            calls = charge.get("calls") if isinstance(charge, Mapping) else None
            origin_sha = intent.part_payload.get("originating_output_sha256")
            packet = _packet_key(intent)
            window = (
                parts.get(f"{deferred_decision_prefix(op)}window:{origin.batch_id}")
                if origin is not None
                else None
            )
            origin_position = position_of(origin) if origin else 0
            window_position = position_of(window) if window else 0
            intent_position = position_of(intent)
            outcome_position = position_of(record)
            if (
                intent.part_payload.get("kind") != "intent"
                or packet is None
                or packet != _packet_key(record)
                or intent.part_payload.get("candidate_ids")
                != payload.get("candidate_ids")
                or origin is None
                or origin.batch_id != packet[0]
                or source_digest(origin) not in sources
                or not isinstance(origin_sha, str)
                or type(calls) is not int
                or calls < 0
                or window is None
                or window.operation_id != op
                or window.part_payload.get("kind") != "window"
                or window.part_payload.get("originating_batch_id") != origin.batch_id
                or window.part_payload.get("originating_output_record_id")
                != origin.record_id
                or window.part_payload.get("originating_output_sha256") != origin_sha
                or not (
                    0
                    < origin_position
                    < window_position
                    < intent_position
                    < outcome_position
                )
            ):
                conflicted.add(op)
                continue
            cross_operation = origin.operation_id != op
            origin_proof = verify_origin(
                origin,
                before=plan_positions.get(op, 0)
                if cross_operation
                else window_position,
            )
            if origin_proof is None or origin_sha != origin_proof[0]:
                conflicted.add(op)
                continue
            adoption_checkpoint = None
            plan_cutoff = window_position
            if cross_operation:
                adoption_checkpoint = parts.get(
                    f"{deferred_decision_prefix(op)}origin:{origin.batch_id}"
                )
                if (
                    adoption_checkpoint is None
                    or adoption_checkpoint.operation_id != op
                    or adoption_checkpoint.part_payload.get("kind") != "origin"
                    or adoption_checkpoint.part_payload.get("originating_batch_id")
                    != origin.batch_id
                    or adoption_checkpoint.part_payload.get(
                        "originating_output_record_id"
                    )
                    != origin.record_id
                    or adoption_checkpoint.part_payload.get("originating_output_sha256")
                    != origin_sha
                    or not plan_positions.get(op, 0)
                    < position_of(adoption_checkpoint)
                    < window_position
                ):
                    conflicted.add(op)
                    continue
                # Remaining-work recovery records this immutable origin only
                # after adopting the earlier batch into the destination plan.
                plan_cutoff = position_of(adoption_checkpoint)
            destination = plan_at(op, plan_cutoff)
            if (
                destination is None
                or destination != verified_plans.get(op)
                or (
                    cross_operation
                    and not verifies_adoption(
                        op, origin, window_position, destination[0]
                    )
                )
            ):
                conflicted.add(op)
                continue
            sources[digest] = UsageSource(
                op,
                ("packet", intent.record_id),
                calls,
                adoption=adoption_digest(record, origin) if cross_operation else None,
                comment_id=outcome_position,
                matches_decision_policy=partial(
                    deferred_usage_bindings_match,
                    plan=destination[0],
                    plan_sha256=destination[1],
                    window=window,
                    intent=intent,
                    adoption_checkpoint=adoption_checkpoint,
                    originating_receipt=origin_proof[1],
                ),
            )
        elif (
            record.record_id.startswith(PartJournal.prefix(op))
            and "response_bytes" in payload
        ):
            if op not in mention_confirmations:
                mention_confirmations[op] = confirmed_mention_parts(op)
            if record.record_id not in mention_confirmations[op]:
                conflicted.add(op)
                continue
            sources[digest] = UsageSource(
                op,
                ("mention-part", record.record_id),
                1,
                comment_id=position_of(record) or None,
            )

    for field in ("unresolved_results", "result_manifests"):
        for record in unique_records(field).values():
            sources[source_digest(record)] = UsageSource(
                record.operation_id,
                ("result", record.record_id.partition(":")[2]),
                None,
                comment_id=position_of(record) or None,
            )
    for record in unique_records("holds").values():
        if _MENTION_EFFECT.fullmatch(record.operation_id):
            sources[source_digest(record)] = UsageSource(
                record.operation_id,
                ("mention-hold", record.record_id),
                None,
                comment_id=position_of(record) or None,
            )

    exact_collected = replace(collected, **exact)
    expected = {}
    for op in operations:
        count, unknown, _ = _summarize_operation_provider_calls(
            exact_collected, operation_id=op
        )
        if op == operation and (
            reported_unknown
            or (reported_total is not None and reported_total > (count or 0))
        ):
            unknown = True
        expected[op] = count, unknown or op in conflicted
    journal.scanned = not collected.malformed_app_markers
    return summarize_usage(journal, sources, expected, rates=rates)
