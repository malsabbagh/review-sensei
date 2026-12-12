"""Store validated batch progress within the existing authenticated PR ledger."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import Any

from review_sensei.bounded_evidence import (
    AuthenticatedPart,
    EvidenceReadBudget,
    evidence_manifest,
    partition_evidence,
    read_partitioned_evidence,
)
from review_sensei.errors import ReviewInputError
from review_sensei.hunk_subdivision import MAX_HUNK_SEGMENTS
from review_sensei.review_decision_receipt import canonical_decision_receipt

from .v6_batch_progress import BatchProgress
from .v6_batch_usage import (
    BatchAccounting,
    BatchUsage,
    require_exception_charge,
    unverified_accounting,
)
from .v6_recovery_ledger import (
    BATCH_CHECKPOINT_ID_PREFIX,
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    ResultPartRecord,
    V6LedgerIntegrityError,
    canonical_sha256,
    format_v6_record_comment,
    record_to_dict,
)


def _require_batch_charge(
    terminal: BatchAttemptRecord | BatchOutputRecord,
    decision_calls: int,
    partitioned_outputs: Mapping[str, Mapping[str, Any]] | None,
) -> None:
    """Only the originating Decision pass can justify exempting calls."""
    receipt = None
    if isinstance(terminal, BatchOutputRecord):
        receipt = terminal.decision_pass
        if not terminal.findings and terminal.summary.startswith("__partitioned__:"):
            if not partitioned_outputs or terminal.record_id not in partitioned_outputs:
                raise unverified_accounting()
            raw = partitioned_outputs[terminal.record_id].get("decision_pass")
            receipt = canonical_decision_receipt(raw) if raw is not None else None
    if receipt is None:
        if decision_calls:
            raise unverified_accounting()
        return

    # The pass follows primary discovery and can itself include LLM calls.
    # Legacy verification may group several candidates in one request.
    verifier_calls = receipt["calls"] - decision_calls
    candidates = receipt["candidates"]
    successful_packets = len(receipt["models"])
    if (
        receipt["calls"] >= terminal.provider_calls
        or verifier_calls < 0
        or receipt["verification_called"] != (verifier_calls > 0)
        or decision_calls < successful_packets
    ):
        raise unverified_accounting()
    if receipt["schema_version"] == "2.0":
        require_exception_charge(
            candidates, decision_calls=decision_calls, verifier_calls=verifier_calls
        )
    else:
        # A successful packet records one model. Each additional failed
        # packet must account for at least one unprocessed candidate.
        unprocessed = sum(c["status"] == "unprocessed" for c in candidates)
        requested = sum(c["verification"] != "not_requested" for c in candidates)
        if (
            decision_calls > successful_packets + unprocessed
            or verifier_calls > requested
        ):
            raise unverified_accounting()


def restore_batch_accounting(
    dispatches: Sequence[BatchDispatchRecord],
    outcomes: Sequence[BatchAttemptRecord | BatchOutputRecord],
    positions: Mapping[str, int],
    batch_prompts: Mapping[str, str],
    *,
    primary_call_budget: bool = False,
    max_provider_calls: int = 64,
    partitioned_outputs: Mapping[str, Mapping[str, Any]] | None = None,
) -> BatchAccounting | None:
    """Reconstruct the original allowance from ordered, authenticated terminal pairs."""

    def key(
        record: BatchDispatchRecord | BatchAttemptRecord | BatchOutputRecord,
    ) -> tuple[str, str, str, int]:
        return record.operation_id, record.plan_sha256, record.batch_id, record.attempt

    terminals = {key(outcome): outcome for outcome in outcomes}
    if len(terminals) != len(outcomes) or len({key(d) for d in dispatches}) != len(
        dispatches
    ):
        raise unverified_accounting()
    if {key(d) for d in dispatches} != set(terminals):
        raise unverified_accounting()

    current: BatchAccounting | None = None
    initial_usage = BatchUsage(decision_api_calls=0 if primary_call_budget else None)
    previous_end = 0
    for dispatch in sorted(
        dispatches, key=lambda item: positions.get(item.record_id, 0)
    ):
        terminal = terminals[key(dispatch)]
        before, after = dispatch.accounting, terminal.accounting
        start = positions.get(dispatch.record_id, 0)
        end = positions.get(terminal.record_id, 0)
        if (
            before is None
            or after is None
            or not previous_end < start < end
            or dispatch.prompt_sha256 != batch_prompts.get(dispatch.batch_id)
            or (current is None and before.usage != initial_usage)
            or after.usage.metered_calls > max_provider_calls
            or (current is not None and before != current)
            or before.deadline_ms != after.deadline_ms
        ):
            raise unverified_accounting()
        before.usage.require_successor(after.usage, new_calls=terminal.provider_calls)
        if primary_call_budget:
            start_calls = before.usage.decision_api_calls
            end_calls = after.usage.decision_api_calls
            if start_calls is None or end_calls is None:
                raise unverified_accounting()
            _require_batch_charge(
                terminal, end_calls - start_calls, partitioned_outputs
            )
        previous_end = end
        current = after
    return current


def _checkpoint_id(
    attempt: BatchAttemptRecord, binding: dict[str, Any], document_sha256: str
) -> str:
    fields = record_to_dict(attempt)
    del fields["record_id"]
    return BATCH_CHECKPOINT_ID_PREFIX + canonical_sha256(
        {"attempt": fields, "binding": binding, "document_sha256": document_sha256}
    )


def prepare_checkpoint(
    record: BatchAttemptRecord, progress: BatchProgress, binding: dict[str, Any]
) -> tuple[BatchAttemptRecord, tuple[ResultPartRecord, ...]]:
    document = progress.to_document()
    digest = canonical_sha256(document)
    if record.status != "partial":
        raise ReviewInputError("only a partial attempt may activate a checkpoint")
    # Older v1 readers account for this incomplete attempt and hold. They
    # cannot resume a checkpoint whose findings and hunk coverage they cannot read.
    incomplete = replace(record, status="incomplete")
    attempt = replace(incomplete, record_id=_checkpoint_id(incomplete, binding, digest))
    format_v6_record_comment(attempt)
    prefix = f"batch-part:{attempt.record_id}:"

    def root(envelope: dict[str, Any]) -> ResultPartRecord:
        part = ResultPartRecord(
            record_id=prefix + "root",
            operation_id=attempt.operation_id,
            pr_head_sha=binding["head_sha"],
            payload_sha256=digest,
            part_index=0,
            part_count=1,
            part_sha256=canonical_sha256(envelope),
            part_payload=envelope,
        )
        format_v6_record_comment(part)
        return part

    try:
        return attempt, (root({"inline": document}),)
    except V6LedgerIntegrityError as exc:
        if exc.diagnostic != "v6_marker_too_large":
            raise
    # The immutable attempt activates these parts only after every write is
    # confirmed. A result manifest would incorrectly make this publishable.
    chunks = partition_evidence(document, binding=binding, item_count=1)
    parts = tuple(
        ResultPartRecord(
            record_id=f"{prefix}{index}",
            operation_id=record.operation_id,
            pr_head_sha=binding["head_sha"],
            payload_sha256=digest,
            part_index=index,
            part_count=len(chunks),
            part_sha256=canonical_sha256(chunk),
            part_payload=chunk,
        )
        for index, chunk in enumerate(chunks)
    )
    manifest = evidence_manifest(
        document,
        binding=binding,
        item_count=1,
        parts=chunks,
        storage_ids=tuple(f"part_{part.part_index}" for part in parts),
    )
    for part in parts:
        format_v6_record_comment(part)
    return attempt, (*parts, root({"manifest": manifest}))


def read_checkpoint(
    attempt: BatchAttemptRecord,
    parts: Sequence[ResultPartRecord],
    binding: dict[str, Any],
) -> BatchProgress:
    if not attempt.confirmed_analysis_stop or not attempt.has_checkpoint:
        raise ReviewInputError("missing authenticated partial attempt")
    prefix = f"batch-part:{attempt.record_id}:"
    roots = [part for part in parts if part.record_id == prefix + "root"]
    if len(roots) != 1:
        raise ReviewInputError("missing or duplicate batch checkpoint root")
    (root,) = roots
    envelope = root.part_payload
    digest = root.payload_sha256
    if (
        root.operation_id != attempt.operation_id
        or root.pr_head_sha != binding["head_sha"]
        or (root.part_index, root.part_count) != (0, 1)
        or root.part_sha256 != canonical_sha256(envelope)
        or _checkpoint_id(attempt, binding, digest) != attempt.record_id
    ):
        raise ReviewInputError("batch checkpoint root differs from its attempt")
    selected = [
        part for part in parts if part.record_id.startswith(prefix) and part != root
    ]
    if set(envelope) == {"inline"}:
        if selected:
            raise ReviewInputError("unexpected inline checkpoint parts")
        doc = envelope["inline"]
    elif set(envelope) == {"manifest"}:
        by_id = {}
        for part in selected:
            sid = f"part_{part.part_index}"
            if (
                sid in by_id
                or part.operation_id != attempt.operation_id
                or part.record_id != f"{prefix}{part.part_index}"
                or part.pr_head_sha != binding["head_sha"]
                or part.payload_sha256 != digest
                or part.part_count != len(selected)
                or part.part_sha256 != canonical_sha256(part.part_payload)
            ):
                raise ReviewInputError("conflicting batch checkpoint part")
            by_id[sid] = AuthenticatedPart(dict(part.part_payload), binding["producer"])

        def read_part(sid: str) -> AuthenticatedPart:
            if sid not in by_id:
                raise ReviewInputError("missing batch checkpoint part")
            return by_id.pop(sid)

        doc = read_partitioned_evidence(
            envelope["manifest"],
            reader=read_part,
            expected_binding=binding,
            budget=EvidenceReadBudget(),
        )
        if by_id:
            raise ReviewInputError(
                "batch checkpoint contains parts outside its manifest"
            )
    else:
        raise ReviewInputError("unrecognized batch checkpoint envelope")
    if not isinstance(doc, Mapping) or canonical_sha256(doc) != digest:
        raise ReviewInputError("invalid batch checkpoint document or digest")
    progress = BatchProgress.from_document(doc)
    if progress.counters.provider_calls < attempt.provider_calls:
        raise ReviewInputError("batch checkpoint omits the dispatch charge")
    accounting = attempt.accounting
    if accounting is not None and (
        accounting.deadline_ms != progress.deadline_ms
        or accounting.usage.input_bytes != progress.counters.request_body_bytes
        or accounting.usage.prompt_bytes != progress.counters.prompt_bytes
        or accounting.usage.output_bytes != progress.counters.response_bytes
        or accounting.usage.transport_retries != progress.counters.transport_retries
        or accounting.usage.structural_retries != progress.counters.structural_retries
        or progress.counters.discovery_subdivision_remaining
        != MAX_HUNK_SEGMENTS - 1 - accounting.usage.subdivisions
    ):
        raise unverified_accounting()
    return progress
