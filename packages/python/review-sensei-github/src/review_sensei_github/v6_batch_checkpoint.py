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
    BatchAttemptRecord,
    ResultPartRecord,
    V6LedgerIntegrityError,
    canonical_sha256,
    format_v6_record_comment,
)


def prepare_checkpoint(
    record: BatchAttemptRecord, progress: BatchProgress, binding: dict[str, Any]
) -> tuple[BatchAttemptRecord, tuple[ResultPartRecord, ...]]:
    document = progress.to_document()
    inline = replace(record, progress={"inline": document})
    try:
        format_v6_record_comment(inline)
        return inline, ()
    except V6LedgerIntegrityError as exc:
        if exc.diagnostic != "v6_marker_too_large":
            raise
    # The immutable attempt activates these parts only after every write is
    # confirmed. A result manifest would incorrectly make this publishable.
    chunks = partition_evidence(document, binding=binding, item_count=1)
    digest = canonical_sha256(document)
    prefix = "batch-part:progress:" + canonical_sha256(record.record_id)
    parts = tuple(
        ResultPartRecord(
            record_id=f"{prefix}:{index}",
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
    checkpoint = replace(record, progress={"manifest": manifest, "sha256": digest})
    for part in parts:
        format_v6_record_comment(part)
    format_v6_record_comment(checkpoint)
    return checkpoint, parts


def read_checkpoint(
    attempt: BatchAttemptRecord,
    parts: Sequence[ResultPartRecord],
    binding: dict[str, Any],
) -> BatchProgress:
    envelope = attempt.progress
    if not attempt.confirmed_analysis_stop or not isinstance(envelope, Mapping):
        raise ReviewInputError("missing authenticated partial attempt")
    if set(envelope) == {"inline"}:
        doc = envelope["inline"]
    elif set(envelope) == {"manifest", "sha256"}:
        prefix = "batch-part:progress:" + canonical_sha256(attempt.record_id) + ":"
        selected = [part for part in parts if part.record_id.startswith(prefix)]
        by_id = {}
        for part in selected:
            sid = f"part_{part.part_index}"
            if (
                sid in by_id
                or part.operation_id != attempt.operation_id
                or part.record_id != f"{prefix}{part.part_index}"
                or part.pr_head_sha != binding["head_sha"]
                or part.payload_sha256 != envelope["sha256"]
                or part.part_count != len(selected)
                or part.part_sha256 != canonical_sha256(part.part_payload)
            ):
                raise ReviewInputError("conflicting batch checkpoint part")
            by_id[sid] = AuthenticatedPart(dict(part.part_payload), binding["producer"])

        def read_part(sid: str) -> AuthenticatedPart:
            if sid not in by_id:
                raise ReviewInputError("missing batch checkpoint part")
            return by_id[sid]

        doc = read_partitioned_evidence(
            envelope["manifest"],
            reader=read_part,
            expected_binding=binding,
            budget=EvidenceReadBudget(),
        )
        if canonical_sha256(doc) != envelope["sha256"]:
            raise ReviewInputError("batch checkpoint digest differs")
    else:
        raise ReviewInputError("unrecognized batch checkpoint envelope")
    if not isinstance(doc, Mapping):
        raise ReviewInputError("invalid batch checkpoint document")
    progress = BatchProgress.from_document(doc)
    if progress.counters.provider_calls < attempt.provider_calls:
        raise ReviewInputError("batch checkpoint omits the dispatch charge")
    return progress
