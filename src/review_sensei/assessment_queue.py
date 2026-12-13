"""Complete assessment queues and operation receipts for trusted persistence.

This module does not authenticate a document or provide a storage service. A
host must read the latest owned authority and conditionally fence every write by
its generation through the common evidence-partition adapter. Integrity digests
alone never authorize a source, a target, a resolution or a fresh allowance.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import TypeVar

from .bounded_evidence import (
    _operation_attempt_binding,
    canonical_bytes,
    decode_evidence,
    encode_evidence,
)
from .budgets import EffectiveWorkBudget
from .errors import ReviewInputError
from .evidence import EvidenceSnapshot, evidence_digest
from .execution import CheckpointMutation, CompletedBatch, WorkExecution
from .human_assessment import PendingHumanReview
from .outcomes import ResourceBudgetTracker
from .planning import ReviewWorkPlan, WorkBatch

T = TypeVar("T")
_HASH = re.compile(r"^[a-f0-9]{64}$")
MAX_QUEUE_FINDINGS = 250
MAX_OPERATION_RECEIPT_BYTES = 2 * 1024 * 1024
MAX_OPERATION_RETENTION_SECONDS = 24 * 60 * 60
MAX_RETAINED_ASSESSMENT_OPERATIONS = 32
QUEUE_INTERFACE_VERSION = "assessment-queue-v1"
FACTORED_JOURNAL_INTERFACE_VERSION = "assessment-history-v2"
# History does not increase concurrent in-flight attempts. The measured profile
# needs 64 sources for 250 four-decision batches plus a semantic rejection.
# 256 is a finite history ceiling, not provider/storage/control admission.
MAX_RETAINED_FACTORED_OPERATIONS = 256
MAX_FACTORED_STRINGS = 16384
MAX_FACTORED_DEPTH = 32
MAX_RECONSTRUCTED_HISTORY_BYTES = 8 * 1024 * 1024


def pack_queue_state(
    envelope: object, *, queue: AssessmentQueue | None = None
) -> dict[str, object]:
    """Lossless optional carrier for an already authenticated complete queue.

    Hosts may place this document in the existing inline manifest if it fits,
    otherwise retain the partitioned carrier. Compression confers no authority,
    changes no byte/read limit and never replaces source or root fencing.
    Passing ``queue`` explicitly selects v2: its immutable reference table must
    come from retained authenticated inventory, and is required again to decode.
    """
    document = _queue_state_envelope(envelope)
    original = canonical_bytes(document)
    reference: dict[str, object] = {}
    if queue is not None:
        journal = document["journal"]
        if (
            not isinstance(journal, dict)
            or journal.get("schema_version") != FACTORED_JOURNAL_INTERFACE_VERSION
        ):
            raise ReviewInputError("queue references require factored history")
        retained = AssessmentQueue.from_document(journal["queue"])
        if _queue_reference(retained) != _queue_reference(queue):
            raise ReviewInputError("queue reference inventory changed")
        reference = {
            "queue_reference": _queue_reference(queue),
            "original_bytes": len(original),
            "original_sha256": hashlib.sha256(original).hexdigest(),
        }
        indexes = {
            identity: index for index, identity in enumerate(queue.inventory_ids)
        }
        for name in ("inventory_ids", "pending_order", "resolved_ids"):
            journal["queue"][name] = [indexes[item] for item in journal["queue"][name]]
        journal["strings"] = [
            {"inventory_id": indexes[item]} if item in indexes else item
            for item in journal["strings"]
        ]
    packed: dict[str, object] = {
        "schema_version": "1.0",
        "kind": "assessment-queue-state-packed-v2"
        if queue is not None
        else "assessment-queue-state-packed-v1",
        **reference,
        "state": encode_evidence(
            document, max_decoded_bytes=MAX_OPERATION_RECEIPT_BYTES
        ),
    }
    if len(canonical_bytes(packed)) > MAX_OPERATION_RECEIPT_BYTES:
        raise ReviewInputError("packed assessment queue exceeds encoded bound")
    return packed


def unpack_queue_state(
    document: object, *, queue: AssessmentQueue | None = None
) -> dict[str, object]:
    """Decode bounded owned storage, then validate complete queue semantics.

    V2 requires the exact authenticated original inventory/snapshot; the queue
    argument is neither authentication of this document nor an attempt witness.
    """
    referenced = False
    if (
        isinstance(document, dict)
        and isinstance(document.get("kind"), str)
        and document["kind"]
        in {
            "assessment-queue-state-packed-v1",
            "assessment-queue-state-packed-v2",
        }
    ):
        referenced = document["kind"] == "assessment-queue-state-packed-v2"
        keys = {"schema_version", "kind", "state"}
        if referenced:
            keys |= {"queue_reference", "original_bytes", "original_sha256"}
        if set(document) != keys or document["schema_version"] != "1.0":
            raise ReviewInputError("packed assessment queue shape is invalid")
        if len(canonical_bytes(document)) > MAX_OPERATION_RECEIPT_BYTES:
            raise ReviewInputError("packed assessment queue exceeds encoded bound")
        if referenced and (
            queue is None
            or document["queue_reference"] != _queue_reference(queue)
            or type(document["original_bytes"]) is not int
            or not 0 < document["original_bytes"] <= MAX_OPERATION_RECEIPT_BYTES
            or not _hash(document["original_sha256"])
        ):
            raise ReviewInputError(
                "original authenticated queue reference is unavailable"
            )
        decoded = decode_evidence(
            document["state"],
            max_encoded_bytes=MAX_OPERATION_RECEIPT_BYTES,
            max_decoded_bytes=MAX_OPERATION_RECEIPT_BYTES,
        )
        if referenced:
            assert queue is not None
            decoded = _expand_queue_reference(
                decoded, queue, maximum=document["original_bytes"]
            )
            raw = canonical_bytes(decoded)
            if (
                len(raw) != document["original_bytes"]
                or len(raw) > MAX_OPERATION_RECEIPT_BYTES
                or hashlib.sha256(raw).hexdigest() != document["original_sha256"]
            ):
                raise ReviewInputError(
                    "reconstructed queue reference differs from original"
                )
        document = decoded
    validated = _queue_state_envelope(document)
    if referenced:
        assert queue is not None
        journal = validated["journal"]
        assert isinstance(journal, dict)
        retained = AssessmentQueue.from_document(journal["queue"])
        if _queue_reference(retained) != _queue_reference(queue):
            raise ReviewInputError("reconstructed queue reference inventory changed")
    return validated


def _queue_reference(queue: AssessmentQueue) -> dict[str, object]:
    if not isinstance(queue, AssessmentQueue):
        raise ReviewInputError("original authenticated queue is invalid")
    return {
        "snapshot": queue.snapshot.to_dict(),
        "inventory_digest": queue.inventory_digest,
        "inventory_ids_sha256": evidence_digest(list(queue.inventory_ids)),
    }


def _expand_queue_reference(
    document: object, queue: AssessmentQueue, *, maximum: int
) -> dict[str, object]:
    if not isinstance(document, dict) or set(document) != {
        "schema_version",
        "kind",
        "journal",
    }:
        raise ReviewInputError("referenced queue envelope is invalid")
    journal = document["journal"]
    if (
        not isinstance(journal, dict)
        or journal.get("schema_version") != FACTORED_JOURNAL_INTERFACE_VERSION
    ):
        raise ReviewInputError("referenced queue journal is invalid")
    state, strings = journal.get("queue"), journal.get("strings")
    if (
        not isinstance(state, dict)
        or not isinstance(strings, list)
        or len(strings) > MAX_FACTORED_STRINGS
    ):
        raise ReviewInputError("referenced queue fields are invalid")

    reconstructed_size = len(canonical_bytes(document))
    if reconstructed_size > min(maximum, MAX_OPERATION_RECEIPT_BYTES):
        raise ReviewInputError("reconstructed queue reference exceeds bound")

    def identity(index: object, encoded: object) -> str:
        nonlocal reconstructed_size
        if type(index) is not int or not 0 <= index < len(queue.inventory_ids):
            raise ReviewInputError("queue reference index is invalid")
        value = queue.inventory_ids[index]
        reconstructed_size += len(canonical_bytes(value)) - len(
            canonical_bytes(encoded)
        )
        if reconstructed_size > min(maximum, MAX_OPERATION_RECEIPT_BYTES):
            raise ReviewInputError("reconstructed queue reference exceeds bound")
        return value

    for name in ("inventory_ids", "pending_order", "resolved_ids"):
        indexes = state.get(name)
        if not isinstance(indexes, list) or len(indexes) > MAX_QUEUE_FINDINGS:
            raise ReviewInputError("queue reference index array is invalid")
        state[name] = [identity(index, index) for index in indexes]
    expanded = []
    for item in strings:
        if isinstance(item, str):
            expanded.append(item)
        elif isinstance(item, dict) and set(item) == {"inventory_id"}:
            expanded.append(identity(item["inventory_id"], item))
        else:
            raise ReviewInputError("queue reference string is invalid")
    journal["strings"] = expanded
    return document


def _queue_state_envelope(envelope: object) -> dict[str, object]:
    if (
        not isinstance(envelope, dict)
        or set(envelope) != {"schema_version", "kind", "journal"}
        or envelope["schema_version"] != "1.0"
        or envelope["kind"] != "assessment-queue-state"
        or len(canonical_bytes(envelope)) > MAX_OPERATION_RECEIPT_BYTES
    ):
        raise ReviewInputError("assessment queue carrier is invalid")
    journal = envelope["journal"]
    if (
        isinstance(journal, dict)
        and journal.get("schema_version") == QUEUE_INTERFACE_VERSION
    ):
        AssessmentJournal.from_document(journal)
    else:
        FactoredAssessmentJournal.from_document(journal)
    return json.loads(canonical_bytes(envelope))


def _hash(value: object) -> bool:
    return isinstance(value, str) and _HASH.fullmatch(value) is not None


def inventory_digest(pending: PendingHumanReview) -> str:
    """Bind all immutable instances/prose/groups, independently of resolutions."""
    document = getattr(pending, "inventory_document", None)
    if callable(document):
        return hashlib.sha256(canonical_bytes(document())).hexdigest()
    # Compatibility bridge for pre-B main. Matches B's frozen immutable domain
    # projection, including original ordering and every metadata field.
    value: dict[str, object] = {
        "base_sha": pending.base_sha,
        "findings": [item.to_dict() for item in pending.findings],
        "resolved": [],
    }
    if any(item.required_paths for item in pending.findings):
        value["schema_version"] = "2"
        value["findings"] = [
            {**item.to_dict(), "required_paths": list(item.evidence_paths)}
            for item in pending.findings
        ]
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


@dataclass(frozen=True)
class AssessmentQueue:
    snapshot: EvidenceSnapshot
    inventory_digest: str
    inventory_ids: tuple[str, ...]
    pending_order: tuple[str, ...]
    resolved_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if (
            not isinstance(self.snapshot, EvidenceSnapshot)
            or not self.snapshot.base_sha
            or not self.snapshot.head_sha
            or not _hash(self.inventory_digest)
            or not isinstance(self.inventory_ids, tuple)
            or not 1 <= len(self.inventory_ids) <= MAX_QUEUE_FINDINGS
            or not isinstance(self.pending_order, tuple)
            or not isinstance(self.resolved_ids, tuple)
        ):
            raise ReviewInputError("assessment queue identity is invalid")
        assigned = self.pending_order + self.resolved_ids
        if (
            any(not _hash(item) for item in self.inventory_ids + assigned)
            or len(set(self.inventory_ids)) != len(self.inventory_ids)
            or len(set(assigned)) != len(assigned)
            or set(assigned) != set(self.inventory_ids)
        ):
            raise ReviewInputError("assessment queue must retain every instance once")

    @classmethod
    def create(
        cls, pending: PendingHumanReview, snapshot: EvidenceSnapshot
    ) -> AssessmentQueue:
        if pending.base_sha != snapshot.base_sha:
            raise ReviewInputError("assessment queue snapshot is stale")
        return cls(
            snapshot,
            inventory_digest(pending),
            tuple(sorted(item.fingerprint for item in pending.findings)),
            tuple(sorted(item.fingerprint for item in pending.pending)),
            tuple(sorted(pending.resolved)),
        )

    def require_current(
        self, pending: PendingHumanReview, snapshot: EvidenceSnapshot
    ) -> None:
        if (
            self.snapshot != snapshot
            or self.inventory_digest != inventory_digest(pending)
            or set(self.resolved_ids) != set(pending.resolved)
        ):
            raise ReviewInputError("assessment queue authority is stale or foreign")

    def select(
        self, *, targets: tuple[str, ...] | None = None, limit: int = 32
    ) -> tuple[str, ...]:
        """Select exact full instance IDs; short/prose selectors are unsupported.

        The trusted host must authenticate explicit selectors against the same
        snapshot/inventory before calling this seam. No omitted ID is retired.
        """
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 0 <= limit <= 250
        ):
            raise ReviewInputError("assessment queue selection limit is invalid")
        if targets is None:
            return self.pending_order[:limit]
        if (
            not isinstance(targets, tuple)
            or not targets
            or len(targets) > MAX_QUEUE_FINDINGS
            or any(not _hash(item) for item in targets)
            or len(set(targets)) != len(targets)
            or not set(targets) <= set(self.pending_order)
        ):
            raise ReviewInputError("assessment targets are unknown, stale or ambiguous")
        return tuple(item for item in self.pending_order if item in targets)[:limit]

    def advance(
        self, *, visited: tuple[str, ...], resolved: tuple[str, ...]
    ) -> AssessmentQueue:
        if (
            not isinstance(visited, tuple)
            or not isinstance(resolved, tuple)
            or len(set(visited)) != len(visited)
            or len(set(resolved)) != len(resolved)
            or not set(visited) <= set(self.pending_order)
            or not set(resolved) <= set(self.inventory_ids)
            or not set(self.resolved_ids) <= set(resolved)
            or not (set(resolved) - set(self.resolved_ids)) <= set(visited)
        ):
            raise ReviewInputError("assessment queue progress loses authority")
        remaining = tuple(item for item in self.pending_order if item not in resolved)
        return replace(
            self,
            pending_order=tuple(item for item in remaining if item not in visited)
            + tuple(item for item in remaining if item in visited),
            resolved_ids=tuple(sorted(resolved)),
        )

    def reconcile(self, pending: PendingHumanReview) -> AssessmentQueue:
        """Join new inventory instances without allowing omission or reopening."""
        identities = {item.fingerprint for item in pending.findings}
        if (
            pending.base_sha != self.snapshot.base_sha
            or not set(self.inventory_ids) <= identities
            or not set(self.resolved_ids) <= set(pending.resolved)
        ):
            raise ReviewInputError(
                "assessment inventory reconciliation loses obligations"
            )
        new = identities - set(self.inventory_ids)
        resolved = set(pending.resolved)
        return replace(
            self,
            inventory_digest=inventory_digest(pending),
            inventory_ids=tuple(sorted(identities)),
            pending_order=tuple(
                item for item in self.pending_order if item not in resolved
            )
            + tuple(sorted(new - resolved)),
            resolved_ids=tuple(sorted(resolved)),
        )

    def to_document(self) -> dict[str, object]:
        return {
            "schema_version": QUEUE_INTERFACE_VERSION,
            "snapshot": self.snapshot.to_dict(),
            "inventory_digest": self.inventory_digest,
            "inventory_ids": list(self.inventory_ids),
            "pending_order": list(self.pending_order),
            "resolved_ids": list(self.resolved_ids),
        }

    @classmethod
    def from_document(cls, value: object) -> AssessmentQueue:
        if (
            not isinstance(value, dict)
            or set(value)
            != {
                "schema_version",
                "snapshot",
                "inventory_digest",
                "inventory_ids",
                "pending_order",
                "resolved_ids",
            }
            or value["schema_version"] != QUEUE_INTERFACE_VERSION
        ):
            raise ReviewInputError("assessment queue document is invalid")
        try:
            if (
                any(
                    not isinstance(value[name], list)
                    for name in ("inventory_ids", "pending_order", "resolved_ids")
                )
                or not isinstance(value["snapshot"], dict)
                or set(value["snapshot"])
                != {"repository", "pull_request", "base_sha", "head_sha"}
            ):
                raise ValueError("fields")
            return cls(
                EvidenceSnapshot(**value["snapshot"]),
                value["inventory_digest"],
                tuple(value["inventory_ids"]),
                tuple(value["pending_order"]),
                tuple(value["resolved_ids"]),
            )
        except (TypeError, ValueError, KeyError) as exc:
            raise ReviewInputError("assessment queue document is invalid") from exc


class AssessmentCheckpoint:
    """Normalized receipt codec over a host-authenticated, fenced document store.

    ``read`` must return the latest owned operation receipt or None on proven
    absence. ``write`` must stage/read back A's immutable parts and refuse stale
    authority/generation before activation. It must never do an unfenced update.
    Hosts must retain the operation ID/tombstone through expiry: deleting an
    existing receipt and treating it as new would mint another allowance.
    """

    def __init__(
        self,
        *,
        operation_id: str,
        read: Callable[[], object | None],
        write: Callable[[dict[str, object]], None],
        on_mutation: Callable[[dict[str, object], CheckpointMutation], None]
        | None = None,
        root_generation: Callable[[], int] | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        retention_seconds: int = 6 * 60 * 60,
        coalesce_admission_dispatch: bool = False,
    ) -> None:
        if (
            not _hash(operation_id)
            or isinstance(retention_seconds, bool)
            or not isinstance(retention_seconds, int)
            or not 1 <= retention_seconds <= MAX_OPERATION_RETENTION_SECONDS
            or type(coalesce_admission_dispatch) is not bool
        ):
            raise ReviewInputError(
                "assessment operation identity or retention is invalid"
            )
        self.operation_id = operation_id
        self.read = read
        self.write = write
        if (on_mutation is None) != (root_generation is None):
            raise ReviewInputError(
                "checkpoint mutation requires a fenced generation getter"
            )
        self.on_mutation = on_mutation
        self.root_generation = root_generation
        self.now = now
        self.retention_seconds = retention_seconds
        self.coalesce_admission_dispatch = coalesce_admission_dispatch
        self._origin: datetime | None = None
        self._expires: datetime | None = None
        self._deadline: datetime | None = None
        self._saved: datetime | None = None
        self._queue: AssessmentQueue | None = None
        self._restored_digests: dict[str, str | None] = {}
        self._prepared_read: tuple[object | None] | None = None
        self._clock_high_water: datetime | None = None

    def prepare_queue(
        self,
        queue: AssessmentQueue,
        pending: PendingHumanReview,
        snapshot: EvidenceSnapshot,
    ) -> AssessmentQueue:
        """Check receipts before rejecting targets resolved after admission.

        Mutable resolutions may grow. Receipt revalidation uses the original
        admitted view; the host unions accepted results into latest authority.
        """
        value = self.read()
        if value is None:
            queue.require_current(pending, snapshot)
            self._queue = queue
            self._prepared_read = (None,)
            return queue
        if (
            not isinstance(value, dict)
            or value.get("operation_id") != self.operation_id
        ):
            raise ReviewInputError("assessment operation receipt binding is invalid")
        original = AssessmentQueue.from_document(value.get("admitted_queue"))
        if (
            original.snapshot != snapshot
            or original.inventory_digest != inventory_digest(pending)
            or not set(original.resolved_ids) <= set(pending.resolved)
        ):
            raise ReviewInputError("assessment operation inventory authority is stale")
        self._queue = original
        raw = canonical_bytes(value)
        if len(raw) > MAX_OPERATION_RECEIPT_BYTES:
            raise ReviewInputError("assessment operation receipt exceeds storage bound")
        # Reuse this exact authenticated read once for full admission decoding.
        # Every subsequent mutation still fences its original root generation.
        self._prepared_read = (json.loads(raw),)
        return original

    def _clock(self) -> datetime:
        value = self.now()
        if (
            not isinstance(value, datetime)
            or value.tzinfo is None
            or value.utcoffset() is None
        ):
            raise ReviewInputError("assessment operation clock must be aware")
        value = value.astimezone(timezone.utc)
        if self._clock_high_water is not None and value < self._clock_high_water:
            raise ReviewInputError("assessment operation clock regressed")
        self._clock_high_water = value
        return value

    def save(
        self,
        execution: WorkExecution[T],
        tracker: ResourceBudgetTracker,
        encode: Callable[[T], object],
        request_digests: Mapping[str, str | None],
        *,
        mutation: CheckpointMutation | None = None,
    ) -> None:
        now = self._clock()
        if execution.tracker_identity != tracker.execution_identity:
            raise ReviewInputError("assessment operation tracker identity is invalid")
        if self._origin is None:
            self._origin = now - timedelta(milliseconds=tracker.elapsed_ms())
            self._deadline = self._origin + timedelta(
                milliseconds=tracker.budget.timeout_ms
            )
            self._expires = self._origin + timedelta(seconds=self.retention_seconds)
        assert self._expires is not None and self._deadline is not None
        if (
            now < self._origin
            or now >= self._expires
            or (self._saved is not None and now < self._saved)
        ):
            raise ReviewInputError(
                "assessment operation receipt expired or clock regressed"
            )
        document: dict[str, object] = {
            "schema_version": QUEUE_INTERFACE_VERSION,
            "operation_id": self.operation_id,
            "plan_id": execution.plan.plan_id,
            "execution_identity": tracker.execution_identity,
            "resource_budget": asdict(tracker.budget),
            "request_digests": dict(request_digests),
            "created_at": self._origin.isoformat(),
            "deadline_at": self._deadline.isoformat(),
            "expires_at": self._expires.isoformat(),
            "saved_at": now.isoformat(),
            "elapsed_ms": tracker.elapsed_ms(),
            "counters": {
                **{
                    name: getattr(tracker, name)
                    for name in (
                        "provider_calls",
                        "transport_retries",
                        "structural_retries",
                        "prompt_bytes",
                        "response_bytes",
                    )
                },
                **(
                    {"request_body_bytes": tracker.request_body_bytes}
                    if tracker.request_body_bytes is not None
                    else {}
                ),
            },
            "completed": [
                {
                    "batch_id": item.batch.batch_id,
                    "request_digest": item.request_digest,
                    "result": encode(item.value),
                }
                for item in execution.completed
            ],
            "pending": [list(item) for item in execution.pending],
            "attempted_ids": list(execution.attempted_ids),
            "response_bytes_reserved": execution.response_bytes_reserved,
            "admitted_queue": self._queue.to_document()
            if self._queue is not None
            else None,
        }
        if (
            len(
                json.dumps(document, ensure_ascii=False, allow_nan=False).encode(
                    "utf-8"
                )
            )
            > MAX_OPERATION_RECEIPT_BYTES
        ):
            raise ReviewInputError(
                "assessment operation receipt exceeds aggregate storage"
            )
        if self.on_mutation is not None:
            if mutation is None or self.root_generation is None:
                raise ReviewInputError("checkpoint mutation identity is required")
            context = replace(mutation, root_generation=self.root_generation())
            self.on_mutation(document, context)
        else:
            self.write(document)
        self._saved = now

    def load(
        self,
        plan: ReviewWorkPlan,
        tracker: ResourceBudgetTracker,
        budgets: EffectiveWorkBudget,
        decode: Callable[[object, WorkBatch], T],
        request_digests: Mapping[str, str | None],
    ) -> WorkExecution[T] | None:
        return self._load(plan, tracker, budgets, decode, request_digests)

    def load_admission(
        self,
        plan: ReviewWorkPlan,
        tracker: ResourceBudgetTracker,
        budgets: EffectiveWorkBudget,
        decode: Callable[[object, WorkBatch], T],
    ) -> tuple[WorkExecution[T], Mapping[str, str | None]] | None:
        """Restore authenticated original accounting before request rendering.

        The executor must compare freshly rendered digests before dispatch or
        receipt activation. Stored digests never substitute for current evidence.
        """
        result = self._load(plan, tracker, budgets, decode, None)
        return (result, dict(self._restored_digests)) if result is not None else None

    def _load(
        self,
        plan: ReviewWorkPlan,
        tracker: ResourceBudgetTracker,
        budgets: EffectiveWorkBudget,
        decode: Callable[[object, WorkBatch], T],
        request_digests: Mapping[str, str | None] | None,
    ) -> WorkExecution[T] | None:
        if self._prepared_read is None:
            value = self.read()
        else:
            value = self._prepared_read[0]
            self._prepared_read = None
        if value is None:
            return None
        try:
            if (
                not isinstance(value, dict)
                or set(value)
                != {
                    "schema_version",
                    "operation_id",
                    "plan_id",
                    "execution_identity",
                    "resource_budget",
                    "request_digests",
                    "created_at",
                    "deadline_at",
                    "expires_at",
                    "saved_at",
                    "elapsed_ms",
                    "counters",
                    "completed",
                    "pending",
                    "attempted_ids",
                    "response_bytes_reserved",
                    "admitted_queue",
                }
                or len(
                    json.dumps(value, ensure_ascii=False, allow_nan=False).encode(
                        "utf-8"
                    )
                )
                > MAX_OPERATION_RECEIPT_BYTES
            ):
                raise ValueError("fields")
            if (
                value["schema_version"] != QUEUE_INTERFACE_VERSION
                or value["operation_id"] != self.operation_id
                or value["plan_id"] != plan.plan_id
                or value["resource_budget"] != asdict(tracker.budget)
                or (
                    request_digests is not None
                    and value["request_digests"] != dict(request_digests)
                )
            ):
                raise ValueError("binding")
            stored_digests = value["request_digests"]
            if (
                not isinstance(stored_digests, dict)
                or set(stored_digests) != {batch.batch_id for batch in plan.batches}
                or any(
                    digest is not None and not _hash(digest)
                    for digest in stored_digests.values()
                )
            ):
                raise ValueError("request binding")
            request_digests = stored_digests
            origin, deadline, expires, saved = (
                datetime.fromisoformat(value[name])
                for name in ("created_at", "deadline_at", "expires_at", "saved_at")
            )
            now = self._clock()
            if any(
                item.tzinfo is None for item in (origin, deadline, expires, saved)
            ) or not (
                origin <= saved <= now < expires
                and 0
                < (expires - origin).total_seconds()
                <= MAX_OPERATION_RETENTION_SECONDS
                and deadline
                == origin + timedelta(milliseconds=tracker.budget.timeout_ms)
            ):
                raise ValueError("expiry")
            identity = value["execution_identity"]
            if (
                not isinstance(identity, str)
                or re.fullmatch(r"[a-f0-9]{32}", identity) is None
                or (tracker.provider_calls and tracker.execution_identity != identity)
            ):
                raise ValueError("tracker")
            counters = value["counters"]
            maxima = {
                "provider_calls": tracker.budget.max_provider_calls,
                "transport_retries": tracker.budget.max_retry_attempts,
                "structural_retries": tracker.budget.max_retry_attempts,
                "response_bytes": budgets.max_total_output_bytes,
            }
            unbounded_non_negative = ("prompt_bytes",) + (
                ("request_body_bytes",)
                if isinstance(counters, dict) and "request_body_bytes" in counters
                else ()
            )
            if (
                not isinstance(counters, dict)
                or set(counters) != set(maxima) | set(unbounded_non_negative)
                or any(
                    isinstance(counters[name], bool)
                    or not isinstance(counters[name], int)
                    or not 0 <= counters[name] <= maximum
                    for name, maximum in maxima.items()
                )
                or any(
                    isinstance(counters[name], bool)
                    or not isinstance(counters[name], int)
                    or counters[name] < 0
                    for name in unbounded_non_negative
                )
            ):
                raise ValueError("counters")
            elapsed = value["elapsed_ms"]
            if (
                isinstance(elapsed, bool)
                or not isinstance(elapsed, int)
                or not 0 <= elapsed <= MAX_OPERATION_RETENTION_SECONDS * 1000
            ):
                raise ValueError("elapsed")
            batches = {item.batch_id: item for item in plan.batches}
            completed = []
            if not isinstance(value["completed"], list) or len(
                value["completed"]
            ) > len(batches):
                raise ValueError("completed")
            for item in value["completed"]:
                if not isinstance(item, dict) or set(item) != {
                    "batch_id",
                    "request_digest",
                    "result",
                }:
                    raise ValueError("completed fields")
                batch = batches[item["batch_id"]]
                if item["request_digest"] != request_digests.get(batch.batch_id):
                    raise ValueError("request")
                completed.append(
                    CompletedBatch(
                        batch, decode(item["result"], batch), item["request_digest"]
                    )
                )
            pending = value["pending"]
            if (
                not isinstance(pending, list)
                or len(pending) > len(plan.requirements)
                or any(
                    not isinstance(item, list)
                    or len(item) != 2
                    or any(not isinstance(part, str) for part in item)
                    for item in pending
                )
            ):
                raise ValueError("pending")
            result = WorkExecution(
                plan,
                tuple(completed),
                tuple(tuple(item) for item in pending),
                identity,
                tuple(value["attempted_ids"]),
                value["response_bytes_reserved"],
            )
            if not isinstance(value["attempted_ids"], list) or (
                value["admitted_queue"]
                != (self._queue.to_document() if self._queue is not None else None)
            ):
                raise ValueError("queue binding")
            attempted = set(result.attempted_ids)
            attempted_batches = tuple(
                batch
                for batch in plan.batches
                if attempted.intersection(batch.requirement_ids)
            )
            if (
                any(
                    not set(item.batch.requirement_ids) <= attempted
                    for item in completed
                )
                or any(
                    not set(batch.requirement_ids) <= attempted
                    for batch in attempted_batches
                )
                or len(attempted_batches) > counters["provider_calls"]
            ):
                raise ValueError("uncharged receipt")
            if (
                result.response_bytes_reserved + counters["response_bytes"]
                > budgets.max_total_output_bytes
            ):
                raise ValueError("output reservation")
            self._origin, self._expires, self._deadline = origin, expires, deadline
            self._saved = saved
            tracker.execution_identity = identity
            for name, count in counters.items():
                setattr(tracker, name, max(getattr(tracker, name) or 0, count))
            restored = max(
                elapsed + int((now - saved).total_seconds() * 1000),
                int((now - origin).total_seconds() * 1000),
            )
            tick = tracker.monotonic()
            current_elapsed = max(0, int((tick - tracker.started) * 1000))
            tracker.started = tick - max(current_elapsed, restored) / 1000
            self._restored_digests = dict(stored_digests)
            return result
        except (
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            ReviewInputError,
            RecursionError,
        ):
            raise ReviewInputError(
                "assessment operation receipt is expired or incompatible"
            ) from None


class AssessmentJournal:
    """Bounded complete queue/receipt payload for A's owned queue manifest.

    Hosts retain this whole journal through source delivery/finalization and
    reload it before each guarded write. Exhausted retention refuses admission;
    no eviction/GC or random-source replacement creates another allowance.
    This codec cannot turn a non-atomic remote PATCH into a concurrent CAS.
    """

    max_retained_operations = MAX_RETAINED_ASSESSMENT_OPERATIONS

    def __init__(
        self, queue: AssessmentQueue, operations: tuple[dict[str, object], ...] = ()
    ) -> None:
        if (
            not isinstance(queue, AssessmentQueue)
            or not isinstance(operations, tuple)
            or len(operations) > self.max_retained_operations
        ):
            raise ReviewInputError(
                "assessment journal exceeds retained operation bounds"
            )
        sources = set()
        for item in operations:
            if (
                not isinstance(item, dict)
                or set(item) != {"source_digest", "operation_id", "receipt"}
                or not _hash(item["source_digest"])
                or not _hash(item["operation_id"])
                or item["source_digest"] in sources
                or not isinstance(item["receipt"], dict)
                or item["receipt"].get("operation_id") != item["operation_id"]
            ):
                raise ReviewInputError(
                    "assessment journal source/operation binding is invalid"
                )
            sources.add(item["source_digest"])
        document: dict[str, object] = {
            "schema_version": QUEUE_INTERFACE_VERSION,
            "queue": queue.to_document(),
            "operations": list(operations),
        }
        try:
            self._bytes = canonical_bytes(self._encode_document(document))
        except ReviewInputError:
            raise
        except (TypeError, ValueError, RecursionError) as exc:
            raise ReviewInputError("assessment journal document is invalid") from exc
        if len(self._bytes) > MAX_OPERATION_RECEIPT_BYTES:
            raise ReviewInputError("assessment journal exceeds aggregate storage")

    def _encode_document(self, document: dict[str, object]) -> dict[str, object]:
        return document

    def to_document(self) -> dict[str, object]:
        return json.loads(self._bytes)

    def _operations(self) -> tuple[dict[str, object], ...]:
        return tuple(json.loads(self._bytes)["operations"])

    @classmethod
    def from_document(cls, value: object) -> AssessmentJournal:
        if (
            not isinstance(value, dict)
            or set(value) != {"schema_version", "queue", "operations"}
            or value["schema_version"] != QUEUE_INTERFACE_VERSION
            or not isinstance(value["operations"], list)
        ):
            raise ReviewInputError("assessment journal document is invalid")
        return cls(
            AssessmentQueue.from_document(value["queue"]), tuple(value["operations"])
        )

    def receipt(self, *, source_digest: str, operation_id: str) -> object | None:
        if not _hash(source_digest) or not _hash(operation_id):
            raise ReviewInputError("assessment journal lookup identity is invalid")
        for item in self._operations():
            if item["source_digest"] == source_digest:
                if item["operation_id"] != operation_id:
                    raise ReviewInputError(
                        "existing assessment source authority changed"
                    )
                return item["receipt"]
        return None

    def record(
        self, *, queue: AssessmentQueue, source_digest: str, receipt: dict[str, object]
    ) -> AssessmentJournal:
        operation_id = receipt.get("operation_id")
        if not _hash(operation_id) or not _hash(source_digest):
            raise ReviewInputError("assessment journal receipt identity is invalid")
        assert isinstance(operation_id, str)
        previous = self.receipt(source_digest=source_digest, operation_id=operation_id)
        if previous is not None:
            if not isinstance(previous, dict) or any(
                previous.get(name) != receipt.get(name)
                for name in (
                    "schema_version",
                    "operation_id",
                    "plan_id",
                    "execution_identity",
                    "resource_budget",
                    "request_digests",
                    "created_at",
                    "deadline_at",
                    "expires_at",
                    "admitted_queue",
                )
            ):
                raise ReviewInputError(
                    "assessment journal update changed original admission"
                )
            old_counts, new_counts = previous.get("counters"), receipt.get("counters")
            added_wire_accounting = (
                isinstance(old_counts, dict)
                and isinstance(new_counts, dict)
                and "request_body_bytes" not in old_counts
                and "request_body_bytes" in new_counts
                and old_counts.get("provider_calls") == 0
            )
            if (
                not isinstance(old_counts, dict)
                or not isinstance(new_counts, dict)
                or (set(old_counts) != set(new_counts) and not added_wire_accounting)
                or any(
                    not isinstance(old_counts[name], int)
                    or isinstance(old_counts[name], bool)
                    or not isinstance(new_counts[name], int)
                    or isinstance(new_counts[name], bool)
                    or new_counts[name] < old_counts[name]
                    for name in old_counts
                )
            ):
                raise ReviewInputError(
                    "assessment journal update refunded charged resources"
                )
            old_completed, new_completed = (
                previous.get("completed"),
                receipt.get("completed"),
            )
            old_attempted, new_attempted = (
                previous.get("attempted_ids"),
                receipt.get("attempted_ids"),
            )
            if (
                not isinstance(old_completed, list)
                or not isinstance(new_completed, list)
                or not isinstance(old_attempted, list)
                or not isinstance(new_attempted, list)
                or any(item not in new_completed for item in old_completed)
                or not set(old_attempted) <= set(new_attempted)
            ):
                raise ReviewInputError(
                    "assessment journal update lost accepted receipts"
                )
        prior_queue = AssessmentQueue.from_document(self.to_document()["queue"])
        if (
            prior_queue.snapshot != queue.snapshot
            or not set(prior_queue.inventory_ids) <= set(queue.inventory_ids)
            or not set(prior_queue.resolved_ids) <= set(queue.resolved_ids)
        ):
            raise ReviewInputError("assessment journal update loses obligations")
        # The normalized accepted receipt and its queue progress activate in
        # one document. A crash after charge or acceptance cannot leave the
        # durable cursor/resolution behind its authenticated receipt.
        accepted: set[str] = set()
        completed, attempted = receipt.get("completed"), receipt.get("attempted_ids")
        if (
            not isinstance(completed, list)
            or not isinstance(attempted, list)
            or any(not _hash(item) for item in attempted)
        ):
            raise ReviewInputError("assessment journal progress receipt is invalid")
        for batch in completed:
            if not isinstance(batch, dict) or not isinstance(batch.get("result"), dict):
                raise ReviewInputError("assessment journal accepted batch is invalid")
            decisions = batch["result"].get("assessments")
            if not isinstance(decisions, list):
                raise ReviewInputError(
                    "assessment journal normalized decisions are missing"
                )
            for decision in decisions:
                if (
                    not isinstance(decision, dict)
                    or not _hash(decision.get("fingerprint"))
                    or decision.get("decision")
                    not in {"addressed", "dismissed", "unresolved"}
                ):
                    raise ReviewInputError(
                        "assessment journal normalized decision is invalid"
                    )
                if decision["decision"] != "unresolved":
                    accepted.add(decision["fingerprint"])
        queue = queue.advance(
            visited=tuple(item for item in attempted if item in queue.pending_order),
            resolved=tuple(sorted(set(queue.resolved_ids) | accepted)),
        )
        operations = tuple(
            item
            for item in self._operations()
            if item["source_digest"] != source_digest
        ) + (
            {
                "source_digest": source_digest,
                "operation_id": operation_id,
                "receipt": receipt,
            },
        )
        return type(self)(queue, operations)


class FactoredAssessmentJournal(AssessmentJournal):
    """Lossless retained history, with shared strings rather than copied IDs.

    This is an explicit new wire codec. Original receipt fields, accepted
    results, pending reasons, timestamps and source bindings all survive exact
    reconstruction. The real decoded factored JSON is still capped at 2MiB;
    full temporary reconstruction has a separate finite 8MiB memory bound.
    No receipt expiry, history eviction, or new original allowance is implied.
    """

    max_retained_operations = MAX_RETAINED_FACTORED_OPERATIONS

    @staticmethod
    def _settled(receipt: dict[str, object]) -> bool:
        counts, budget = receipt.get("counters"), receipt.get("resource_budget")
        completed, digests = receipt.get("completed"), receipt.get("request_digests")
        if (
            not isinstance(counts, dict)
            or not isinstance(budget, dict)
            or not isinstance(completed, list)
            or not isinstance(digests, dict)
            or receipt.get("response_bytes_reserved") != 0
        ):
            return False
        calls, maximum = counts.get("provider_calls"), budget.get("max_provider_calls")
        if (
            isinstance(calls, int)
            and not isinstance(calls, bool)
            and isinstance(maximum, int)
            and not isinstance(maximum, bool)
            and 0 < maximum <= calls
        ):
            return True
        return bool(digests) and {
            item.get("batch_id") for item in completed if isinstance(item, dict)
        } == set(digests)

    def _encode_document(self, document: dict[str, object]) -> dict[str, object]:
        operations = document["operations"]
        assert isinstance(operations, list)
        if (
            sum(not self._settled(item["receipt"]) for item in operations)
            > MAX_RETAINED_ASSESSMENT_OPERATIONS
        ):
            raise ReviewInputError("assessment journal exceeds active operation bounds")
        strings: list[str] = []
        indexes: dict[str, int] = {}
        sizes: dict[str, int] = {}
        total = 0
        row_total = 0

        def string_size(value: str) -> int:
            if value not in sizes:
                sizes[value] = len(canonical_bytes(value))
            return sizes[value]

        def charge(size: int) -> None:
            nonlocal total, row_total
            total += size
            row_total += size
            if (
                total > MAX_RECONSTRUCTED_HISTORY_BYTES
                or row_total > MAX_OPERATION_RECEIPT_BYTES
            ):
                raise ReviewInputError(
                    "assessment journal exceeds reconstruction bounds"
                )

        def encode(value: object, depth: int = 0) -> object:
            if depth > MAX_FACTORED_DEPTH:
                raise ReviewInputError("assessment history nesting exceeds bounds")
            if isinstance(value, str):
                charge(string_size(value))
                if value not in indexes:
                    if len(strings) == MAX_FACTORED_STRINGS:
                        raise ReviewInputError(
                            "assessment history string table exceeds bounds"
                        )
                    indexes[value] = len(strings)
                    strings.append(value)
                return indexes[value]
            if value is None or isinstance(value, bool):
                charge(len(canonical_bytes(value)))
                return value
            if isinstance(value, int):
                charge(len(canonical_bytes(value)))
                return {"integer": value}
            if isinstance(value, list):
                charge(2 + max(0, len(value) - 1))
                return [encode(item, depth + 1) for item in value]
            if isinstance(value, dict) and all(isinstance(key, str) for key in value):
                charge(
                    2
                    + max(0, len(value) - 1)
                    + sum(string_size(key) + 1 for key in value)
                )
                return {
                    "fields": {
                        key: encode(value[key], depth + 1) for key in sorted(value)
                    }
                }
            raise ReviewInputError("assessment history contains unsupported JSON")

        records = []
        for item in operations:
            row_total = 0
            records.append(encode(item))
        if len(strings) > MAX_FACTORED_STRINGS:
            raise ReviewInputError("assessment history string table exceeds bounds")
        return {
            "schema_version": FACTORED_JOURNAL_INTERFACE_VERSION,
            "queue": document["queue"],
            "strings": strings,
            "operations": records,
        }

    def _operations(self) -> tuple[dict[str, object], ...]:
        document = self.to_document()
        return self._decode_operations(document)

    @staticmethod
    def _decode_operations(
        document: dict[str, object],
    ) -> tuple[dict[str, object], ...]:
        strings, records = document.get("strings"), document.get("operations")
        if (
            not isinstance(strings, list)
            or len(strings) > MAX_FACTORED_STRINGS
            or any(not isinstance(item, str) for item in strings)
            or len(set(strings)) != len(strings)
            or not isinstance(records, list)
            or len(records) > MAX_RETAINED_FACTORED_OPERATIONS
        ):
            raise ReviewInputError("assessment history table is invalid")
        sizes = [len(canonical_bytes(item)) for item in strings]
        key_sizes: dict[str, int] = {}
        total = 0
        row_total = 0

        def charge(size: int) -> None:
            nonlocal total, row_total
            total += size
            row_total += size
            if (
                total > MAX_RECONSTRUCTED_HISTORY_BYTES
                or row_total > MAX_OPERATION_RECEIPT_BYTES
            ):
                raise ReviewInputError(
                    "assessment journal exceeds reconstruction bounds"
                )

        def key_size(key: str) -> int:
            if key not in key_sizes:
                key_sizes[key] = len(canonical_bytes(key))
            return key_sizes[key]

        def decode(value: object, depth: int = 0) -> object:
            if depth > MAX_FACTORED_DEPTH:
                raise ReviewInputError("assessment history nesting exceeds bounds")
            if value is None or isinstance(value, bool):
                charge(len(canonical_bytes(value)))
                return value
            if isinstance(value, int):
                if not 0 <= value < len(strings):
                    raise ReviewInputError("assessment history reference is invalid")
                charge(sizes[value])
                return strings[value]
            if isinstance(value, list):
                charge(2 + max(0, len(value) - 1))
                return [decode(item, depth + 1) for item in value]
            if isinstance(value, dict):
                if (
                    set(value) == {"integer"}
                    and isinstance(value["integer"], int)
                    and not isinstance(value["integer"], bool)
                ):
                    charge(len(canonical_bytes(value["integer"])))
                    return value["integer"]
                if set(value) == {"fields"} and isinstance(value["fields"], dict):
                    charge(
                        2
                        + max(0, len(value["fields"]) - 1)
                        + sum(key_size(key) + 1 for key in value["fields"])
                    )
                    return {
                        key: decode(item, depth + 1)
                        for key, item in value["fields"].items()
                    }
            raise ReviewInputError("assessment history encoded value is invalid")

        operations: list[dict[str, object]] = []
        for item in records:
            row_total = 0
            operation = decode(item)
            if not isinstance(operation, dict):
                raise ReviewInputError("assessment history operation is invalid")
            operations.append(operation)
        return tuple(operations)

    @classmethod
    def from_document(cls, value: object) -> FactoredAssessmentJournal:
        if (
            not isinstance(value, dict)
            or set(value) != {"schema_version", "queue", "strings", "operations"}
            or value["schema_version"] != FACTORED_JOURNAL_INTERFACE_VERSION
        ):
            raise ReviewInputError("assessment history document is invalid")
        try:
            if len(canonical_bytes(value)) > MAX_OPERATION_RECEIPT_BYTES:
                raise ReviewInputError("assessment journal exceeds aggregate storage")
            journal = cls(
                AssessmentQueue.from_document(value["queue"]),
                cls._decode_operations(value),
            )
            # No unused strings, alternate references or unbounded aliases.
            if journal.to_document() != value:
                raise ReviewInputError("assessment history encoding is noncanonical")
            return journal
        except ReviewInputError:
            raise
        except (TypeError, ValueError, RecursionError) as exc:
            raise ReviewInputError("assessment history document is invalid") from exc

    @classmethod
    def from_legacy(cls, journal: AssessmentJournal) -> FactoredAssessmentJournal:
        """Explicit migration preserves every old admission and source binding."""
        if type(journal) is not AssessmentJournal:
            raise ReviewInputError(
                "assessment history migration requires legacy journal"
            )
        document = journal.to_document()
        return cls(
            AssessmentQueue.from_document(document["queue"]), journal._operations()
        )


def _resolved_attempt_witness(witness: object) -> str | None:
    """Reservation id, or an operation-handle binding. Snapshots are absent."""

    binding = _operation_attempt_binding(witness)
    if binding is not None:
        return binding
    if isinstance(witness, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", witness):
        return witness
    return None


@dataclass(frozen=True)
class QueueHostState:
    """Result of the host's latest authenticated, source/head-fenced read.

    This type does not authenticate itself. The host supplies proven absence as
    envelope=None, manifest item_count=0; otherwise it verifies the owned queue
    manifest and returns its exact immutable binding/count. attempt_witness is
    the original reservation, or an OperationHandle whose binding is that
    reservation. A continuation grant or a snapshot is not a witness.
    """

    envelope: object | None
    root_generation: int
    binding: Mapping[str, object]
    item_count: int
    attempt_witness: object


@dataclass(frozen=True)
class QueueHostMutation:
    """Exact activation input; every call needs its own consuming broker grant.

    The host prepares A's draft root/parts, reserves the sealed prepaid tail,
    seals only original read_accounting and digest, then activates/readbacks.
    Any ambiguous write must reconcile before returning QueueHostState. This
    descriptor is not a capability and does not assert a remote atomic CAS.
    """

    envelope: dict[str, object]
    expected_generation: int
    binding: Mapping[str, object]
    item_count: int
    source_digest: str
    operation_id: str
    attempt_reservation_id: str
    mutation: CheckpointMutation
    request_identity: str


class AssessmentQueueHostAdapter:
    """Closed opt-in bridge from A's authenticated root to C checkpointing.

    read and activate are required trusted host callbacks. activate must refuse
    without an authenticated original-attempt witness (an OperationHandle
    binding or the same reservation id); issue a fresh exact
    consuming grant per mutation; source/head/root fence; charge/seal the whole
    activation tail under the original control allowance; and reconcile/read
    back ambiguous writes. The adapter validates their returned shape/binding,
    but cannot supply these external authority proofs or enable hosted writers.
    """

    def __init__(
        self,
        *,
        queue: AssessmentQueue,
        binding: Mapping[str, object],
        source_digest: str,
        operation_id: str,
        attempt_reservation_id: str,
        read: Callable[[], QueueHostState],
        activate: Callable[[QueueHostMutation], QueueHostState],
    ) -> None:
        if (
            not isinstance(queue, AssessmentQueue)
            or not _hash(source_digest)
            or not _hash(operation_id)
            or not isinstance(attempt_reservation_id, str)
            or re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", attempt_reservation_id) is None
        ):
            raise ReviewInputError("assessment host identity is invalid")
        try:
            self._binding = canonical_bytes(dict(binding))
        except (TypeError, ValueError, RecursionError) as exc:
            raise ReviewInputError("assessment host binding is invalid") from exc
        if len(self._binding) > 8192:
            raise ReviewInputError("assessment host binding exceeds bounds")
        self.queue = queue
        self.source_digest = source_digest
        self.operation_id = operation_id
        self.attempt_reservation_id = attempt_reservation_id
        self.read = read
        self.activate = activate
        self._state: QueueHostState | None = None
        self._journal: FactoredAssessmentJournal | None = None

    def _accept(self, state: QueueHostState) -> FactoredAssessmentJournal:
        if not isinstance(state, QueueHostState):
            raise ReviewInputError("assessment host read shape is invalid")
        try:
            binding_bytes = canonical_bytes(dict(state.binding))
            envelope_bytes = canonical_bytes(state.envelope)
        except (TypeError, ValueError, RecursionError) as exc:
            raise ReviewInputError("assessment host read document is invalid") from exc
        if (
            isinstance(state.root_generation, bool)
            or not isinstance(state.root_generation, int)
            or not 0 <= state.root_generation < 2147483647
            or binding_bytes != self._binding
            or isinstance(state.item_count, bool)
            or not isinstance(state.item_count, int)
            or (
                state.attempt_witness is not None
                and _resolved_attempt_witness(state.attempt_witness)
                != self.attempt_reservation_id
            )
        ):
            raise ReviewInputError("assessment host read binding is invalid")
        if state.envelope is None:
            if state.item_count != 0:
                raise ReviewInputError("assessment host absence count is invalid")
            return FactoredAssessmentJournal(self.queue)
        value = state.envelope
        if (
            not isinstance(value, dict)
            or set(value) != {"schema_version", "kind", "journal"}
            or value["schema_version"] != "1.0"
            or value["kind"] != "assessment-queue-state"
            or len(envelope_bytes) > MAX_OPERATION_RECEIPT_BYTES
        ):
            raise ReviewInputError("assessment host envelope is invalid")
        document = value["journal"]
        if (
            isinstance(document, dict)
            and document.get("schema_version") == QUEUE_INTERFACE_VERSION
        ):
            journal = FactoredAssessmentJournal.from_legacy(
                AssessmentJournal.from_document(document)
            )
        else:
            journal = FactoredAssessmentJournal.from_document(document)
        current = AssessmentQueue.from_document(journal.to_document()["queue"])
        if (
            current.snapshot != self.queue.snapshot
            or current.inventory_digest != self.queue.inventory_digest
            or current.inventory_ids != self.queue.inventory_ids
            or state.item_count != len(current.inventory_ids)
        ):
            raise ReviewInputError("assessment host inventory binding is invalid")
        return journal

    def _receipt(self) -> object | None:
        state = self.read()
        journal = self._accept(state)
        if (
            self._state is not None
            and state.root_generation < self._state.root_generation
        ):
            raise ReviewInputError("assessment host root generation regressed")
        if (
            self._state is not None
            and state.root_generation == self._state.root_generation
            and canonical_bytes(state.envelope) != canonical_bytes(self._state.envelope)
        ):
            raise ReviewInputError("assessment host root changed without generation")
        receipt = journal.receipt(
            source_digest=self.source_digest, operation_id=self.operation_id
        )
        self._state, self._journal = (
            replace(
                state,
                envelope=json.loads(canonical_bytes(state.envelope)),
                binding=json.loads(self._binding),
            ),
            journal,
        )
        return receipt

    def _generation(self) -> int:
        if self._state is None:
            raise ReviewInputError("assessment host mutation requires latest read")
        return self._state.root_generation

    def _mutation(
        self, document: dict[str, object], mutation: CheckpointMutation
    ) -> None:
        if (
            self._state is None
            or self._journal is None
            or mutation.root_generation != self._state.root_generation
            or _resolved_attempt_witness(self._state.attempt_witness)
            != self.attempt_reservation_id
        ):
            raise ReviewInputError(
                "assessment host mutation requires original attempt witness"
            )
        current = AssessmentQueue.from_document(self._journal.to_document()["queue"])
        journal = self._journal.record(
            queue=current, source_digest=self.source_digest, receipt=document
        )
        envelope: dict[str, object] = {
            "schema_version": "1.0",
            "kind": "assessment-queue-state",
            "journal": journal.to_document(),
        }
        if len(canonical_bytes(envelope)) > MAX_OPERATION_RECEIPT_BYTES:
            raise ReviewInputError("assessment host envelope exceeds aggregate storage")
        binding = json.loads(self._binding)
        identity = evidence_digest(
            {
                "domain": "assessment-host-mutation-v1",
                "envelope": envelope,
                "expected_generation": mutation.root_generation,
                "binding": binding,
                "source_digest": self.source_digest,
                "operation_id": self.operation_id,
                "attempt_reservation_id": self.attempt_reservation_id,
                "mutation": asdict(mutation),
            }
        )
        request = QueueHostMutation(
            envelope,
            self._state.root_generation,
            binding,
            len(current.inventory_ids),
            self.source_digest,
            self.operation_id,
            self.attempt_reservation_id,
            mutation,
            identity,
        )
        state = self.activate(request)
        accepted = self._accept(state)
        if (
            state.root_generation <= request.expected_generation
            or canonical_bytes(state.envelope) != canonical_bytes(envelope)
            or _resolved_attempt_witness(state.attempt_witness)
            != self.attempt_reservation_id
        ):
            raise ReviewInputError("assessment host activation readback is ambiguous")
        self._state, self._journal = (
            replace(
                state,
                envelope=json.loads(canonical_bytes(state.envelope)),
                binding=json.loads(self._binding),
            ),
            accepted,
        )

    def checkpoint(
        self,
        *,
        now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        retention_seconds: int = 6 * 60 * 60,
        coalesce_admission_dispatch: bool = False,
    ) -> AssessmentCheckpoint:
        def unfenced_write(_document: dict[str, object]) -> None:
            raise ReviewInputError("assessment host mutation cannot use unfenced write")

        return AssessmentCheckpoint(
            operation_id=self.operation_id,
            read=self._receipt,
            write=unfenced_write,
            on_mutation=self._mutation,
            root_generation=self._generation,
            now=now,
            retention_seconds=retention_seconds,
            coalesce_admission_dispatch=coalesce_admission_dispatch,
        )


def assessment_operation_id(
    *,
    snapshot: EvidenceSnapshot,
    inventory: str,
    authority: str,
    source: str,
    provider: str,
    policy: str,
    evidence: str,
    targets: tuple[str, ...] | None,
    inventory_generation: int = 0,
) -> str:
    """The host-supplied source digest includes complete actor/comment authority.

    A new source event is distinct; replay of the same event cannot mint a fresh
    operation. Text alone, random run IDs and conversation excerpts cannot be
    used as source authentication. All digests are revalidated by their owners.
    """
    if any(
        not _hash(item)
        for item in (inventory, authority, source, provider, policy, evidence)
    ):
        raise ReviewInputError("assessment operation binding is invalid")
    if (
        isinstance(inventory_generation, bool)
        or not isinstance(inventory_generation, int)
        or not 0 <= inventory_generation <= 2147483647
    ):
        raise ReviewInputError("assessment operation inventory generation is invalid")
    if targets is not None and (
        not isinstance(targets, tuple)
        or not targets
        or any(not _hash(item) for item in targets)
        or len(set(targets)) != len(targets)
        or len(targets) > MAX_QUEUE_FINDINGS
    ):
        raise ReviewInputError("assessment operation targets are invalid")
    return evidence_digest(
        {
            "domain": QUEUE_INTERFACE_VERSION,
            "snapshot": snapshot.to_dict(),
            "inventory": inventory,
            "inventory_generation": inventory_generation,
            "authority": authority,
            "source": source,
            "provider": provider,
            "policy": policy,
            "evidence": evidence,
            "targets": None if targets is None else sorted(targets),
        }
    )
