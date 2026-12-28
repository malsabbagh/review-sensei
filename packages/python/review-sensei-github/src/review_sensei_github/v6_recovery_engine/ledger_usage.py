"""Bind reporting annotations to the authenticated recovery records for one head."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from review_sensei.decision_provider import sha256
from review_sensei.errors import ReviewInputError
from review_sensei.review_decision_receipt import canonical_decision_receipt

from ..v6_deferred_decision import deferred_decision_prefix, originating_output_digest
from ..v6_provider_pricing import ProviderRateTable
from ..v6_provider_usage import (
    UsageJournal,
    UsageSource,
    source_digest,
    summarize_usage,
)
from ..v6_reassessment_parts import PartJournal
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
)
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

    for body in collected.usage_comment_bodies:
        journal.read_body(body)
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
    head = journal.subject.head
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
    canonical_outputs: dict[str, BatchOutputRecord] = {}
    for field in ("batch_attempts", "batch_outputs"):
        records = []
        for record in getattr(collected, field):
            key = batch_key(record)
            if key not in dispatches:
                if (
                    record.operation_id in verified_plans
                    and record.plan_sha256 == verified_plans[record.operation_id][1]
                ):
                    conflicted.add(record.operation_id)
                continue
            records.append(record)
            digest = source_digest(record)
            sources[digest] = UsageSource(
                record.operation_id, ("batch", *key[1:]), record.provider_calls
            )
            if isinstance(record, BatchOutputRecord):
                canonical_outputs[record.record_id] = record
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
            if record.record_id in records and records[record.record_id] != record:
                conflicts.add(record.record_id)
                conflicted.add(record.operation_id)
            records[record.record_id] = record
        return {key: record for key, record in records.items() if key not in conflicts}

    partitioned_origins: dict[str, str | None] = {}

    def verify_origin(output: BatchOutputRecord) -> str | None:
        if not output.summary.startswith("__partitioned__:"):
            return originating_output_digest(output, output.decision_pass)
        if output.findings or output.decision_pass is not None:
            return None
        if output.record_id not in partitioned_origins:
            commitment = None
            try:
                result_parts = tuple(
                    {
                        source_digest(part): part
                        for part in collected.result_parts
                        if part.operation_id == output.operation_id
                        and part.pr_head_sha == head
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
                    commitment = originating_output_digest(output, receipt)
            except (ReviewInputError, TypeError, ValueError, KeyError, IndexError):
                # A failed proof excludes this packet and leaves other sources intact.
                pass
            partitioned_origins[output.record_id] = commitment
        return partitioned_origins[output.record_id]

    parts = unique_records("assessment_parts")
    output_batches = {
        (out.operation_id, out.batch_id) for out in canonical_outputs.values()
    }

    def eligible_origin(
        operation_id: str, output: BatchOutputRecord, commitment: str
    ) -> bool:
        if operation_id == output.operation_id:
            return True
        # Adoption requires a separate durable window for this same output and
        # an identical plan. A different operation's batch is not a fallback.
        window = parts.get(
            f"{deferred_decision_prefix(operation_id)}window:{output.batch_id}"
        )
        operation_plan = verified_plans.get(operation_id)
        return bool(
            window is not None
            and window.operation_id == operation_id
            and window.part_payload.get("kind") == "window"
            and window.part_payload.get("originating_batch_id") == output.batch_id
            and window.part_payload.get("originating_output_record_id")
            == output.record_id
            and window.part_payload.get("originating_output_sha256") == commitment
            and (operation_id, output.batch_id) not in output_batches
            and operation_plan is not None
            and _plan_content_sha256(operation_plan[0])
            == _plan_content_sha256(verified_plans[output.operation_id][0])
        )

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
                or origin_sha != verify_origin(origin)
                or not eligible_origin(op, origin, origin_sha)
            ):
                conflicted.add(op)
                continue
            sources[digest] = UsageSource(op, ("packet", intent.record_id), calls)
        elif (
            record.record_id.startswith(PartJournal.prefix(op))
            and "response_bytes" in payload
        ):
            sources[digest] = UsageSource(op, ("mention-part", record.record_id), 1)

    for field in ("unresolved_results", "result_manifests"):
        for record in unique_records(field).values():
            sources[source_digest(record)] = UsageSource(
                record.operation_id,
                ("result", record.record_id.partition(":")[2]),
                None,
            )
    for record in unique_records("holds").values():
        if _MENTION_EFFECT.fullmatch(record.operation_id):
            sources[source_digest(record)] = UsageSource(
                record.operation_id,
                ("mention-hold", record.record_id),
                None,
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
