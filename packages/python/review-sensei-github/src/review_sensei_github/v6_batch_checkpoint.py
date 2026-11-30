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

from .v6_batch_progress import BatchProgress
from .v6_recovery_ledger import (
    BATCH_CHECKPOINT_ID_PREFIX,
    BatchAttemptRecord,
    ResultPartRecord,
    V6LedgerIntegrityError,
    canonical_sha256,
    format_v6_record_comment,
    record_to_dict,
)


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
    return progress
