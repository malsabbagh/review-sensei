"""Purpose-bound finding evidence selected by the independently authenticated root.

The evidence transport supplies integrity and producer authentication; only a
current session ledger selects authority. This is not a new storage backend or
an inter-process fencing mechanism. Callers must preflight their native effect
and confirmation tail before activating a pending intent here.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .bounded_evidence import (
    INLINE_ENCODING,
    canonical_bytes,
    evidence_manifest,
    inline_manifest,
    partition_evidence,
    read_inline_evidence,
    validate_binding,
    validate_manifest,
)
from .errors import ReviewInputError

REFERENCE_VERSION = "finding-lifecycle-reference-v1"
HISTORY_REFERENCE_VERSION = "finding-lifecycle-reference-v2"
DOCUMENT_VERSION = "finding-lifecycle-evidence-v2"
LEGACY_DOCUMENT_VERSION = "finding-lifecycle-evidence-v1"
MAX_REFERENCE_BYTES = 8192
_SHA = re.compile(r"[a-f0-9]{64}")


def _sha(value: object, label: str) -> str:
    if not isinstance(value, str) or _SHA.fullmatch(value) is None:
        raise ReviewInputError(f"finding lifecycle {label} is invalid")
    return value


def normalize_reference(value: object) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ReviewInputError("finding lifecycle reference is unsupported")
    fields = {
        "schema_version",
        "operation_id",
        "previous_root_sha256",
        "previous_snapshot_sha256",
        "manifest",
    }
    if value.get("schema_version") == HISTORY_REFERENCE_VERSION:
        fields.add("accepted_semantic_history")
    elif value.get("schema_version") != REFERENCE_VERSION:
        raise ReviewInputError("finding lifecycle reference is unsupported")
    if set(value) != fields:
        raise ReviewInputError("finding lifecycle reference is unsupported")
    for name in ("operation_id", "previous_root_sha256"):
        _sha(value[name], name)
    if value["previous_snapshot_sha256"] is not None:
        _sha(value["previous_snapshot_sha256"], "predecessor")
    manifest = value["manifest"]
    if not isinstance(manifest, dict):
        raise ReviewInputError("finding lifecycle manifest is invalid")
    binding = validate_binding(manifest.get("binding"))
    if binding["purpose"] != "finding-lifecycle":
        raise ReviewInputError("finding lifecycle purpose conflicts")
    if "accepted_semantic_history" in value:
        _validate_accepted_history_metadata(value["accepted_semantic_history"], binding)
    if manifest.get("encoding") == INLINE_ENCODING:
        read_inline_evidence(manifest, expected_binding=binding)
    else:
        validate_manifest(manifest)
    if len(canonical_bytes(value)) > MAX_REFERENCE_BYTES:
        raise ReviewInputError("finding lifecycle reference capacity exceeded")
    return json.loads(canonical_bytes(value))


def require_reference_successor(before: object, after: object) -> None:
    old, new = normalize_reference(before), normalize_reference(after)
    if old is None:
        if new is not None and "accepted_semantic_history" in new:
            raise ReviewInputError(
                "finding lifecycle initial history lacks terminal proof"
            )
        if new is not None and new["previous_snapshot_sha256"] is not None:
            raise ReviewInputError("finding lifecycle initial predecessor conflicts")
        return
    if new is None:
        raise ReviewInputError("finding lifecycle authority cannot be removed")
    if old == new:
        return
    if old.get("accepted_semantic_history") != new.get("accepted_semantic_history"):
        raise ReviewInputError("finding lifecycle history requires terminal amendment")
    old_binding, new_binding = old["manifest"]["binding"], new["manifest"]["binding"]
    if (
        new["previous_snapshot_sha256"] != old["manifest"]["sha256"]
        or new_binding["generation"] <= old_binding["generation"]
        or any(
            new_binding[k] != old_binding[k]
            for k in ("repository", "repository_id", "pull_request", "producer")
        )
    ):
        raise ReviewInputError("finding lifecycle lineage conflicts")


def _selected(ledger: Any, record: Any) -> None:
    loaded = ledger.load(record.identity())
    if (
        loaded.status != "ok"
        or loaded.record is None
        or loaded.record.record_sha256 != record.record_sha256
    ):
        raise ReviewInputError("finding lifecycle current session authority conflicts")


def read_finding_lifecycle(
    ledger: Any, record: Any, *, _selected_load: Any = None
) -> dict[str, Any] | None:
    """Load only the reference selected by a freshly authenticated current root."""
    if _selected_load is None:
        _selected(ledger, record)
    elif (
        _selected_load.status not in {"ok", "migrated"}
        or _selected_load.record is None
        or _selected_load.record.identity() != record.identity()
        or _selected_load.record.record_sha256 != record.record_sha256
    ):
        raise ReviewInputError("finding lifecycle selected load conflicts")
    # A supplied load is only a claim until the independent final fresh fence.
    value = _decode_selected_lifecycle(ledger, record)
    _selected(ledger, record)
    return value


def select_finding_lifecycle(ledger: Any, identity: Any) -> tuple[Any, Any]:
    """Select a current root ourselves, then decode inline bytes without more I/O.

    Unlike the compatibility read API, callers cannot supply the selected root.
    Inline evidence is entirely inside that authenticated root; decoding it is
    pure. External partition reads retain a final fresh root fence.
    """
    selected = ledger.load(identity)
    if selected.status not in {"ok", "migrated", "missing"}:
        raise ReviewInputError(
            "finding lifecycle selected session is unavailable: " + selected.status
        )
    record = selected.record
    if record is None or record.finding_lifecycle is None:
        return selected, None
    value = _decode_selected_lifecycle(ledger, record)
    if record.finding_lifecycle["manifest"]["encoding"] != INLINE_ENCODING:
        _selected(ledger, record)
    return selected, value


def _decode_selected_lifecycle(ledger: Any, record: Any) -> dict[str, Any] | None:
    reference = normalize_reference(record.finding_lifecycle)
    if reference is None:
        return None  # Not proof of empty/new enrollment; admission decides that.
    manifest = reference["manifest"]
    binding = manifest["binding"]
    if (
        binding["producer"] != ledger.evidence_producer()
        or binding["repository"] != record.repository
        or binding["repository_id"] != record.repository_id
        or binding["pull_request"] != record.pull_request
        or binding["generation"] > record.generation
    ):
        raise ReviewInputError(
            "finding lifecycle independently selected scope conflicts"
        )
    value = (
        read_inline_evidence(manifest, expected_binding=binding)
        if manifest["encoding"] == INLINE_ENCODING
        else ledger.read_evidence(record.identity(), manifest, expected_binding=binding)
    )
    if not isinstance(value, dict):
        raise ReviewInputError("finding lifecycle evidence is unsupported")
    version = value.get("schema_version")
    lineage = {"operation_id", "previous_root_sha256", "previous_snapshot_sha256"}
    expected = {"schema_version", "lifecycle"}
    if version == LEGACY_DOCUMENT_VERSION:
        expected |= lineage
    elif version != DOCUMENT_VERSION:
        raise ReviewInputError("finding lifecycle evidence is unsupported")
    if set(value) != expected:
        raise ReviewInputError("finding lifecycle evidence is unsupported")
    if version == LEGACY_DOCUMENT_VERSION and any(
        value[k] != reference[k] for k in lineage
    ):
        raise ReviewInputError("finding lifecycle operation/lineage conflicts")
    # V2 omits duplicate metadata, not authority: the selected authenticated root
    # commits operation/lineage alongside the manifest digest. Root transitions
    # independently check admission and predecessors; evidence never selects them.
    if not isinstance(value["lifecycle"], dict):
        raise ReviewInputError("finding lifecycle document is invalid")
    return value["lifecycle"]


def _inline_local_commit_calls(ledger: Any, record: Any) -> int | None:
    """Exact post-mutator liability for the plain local, self-contained root.

    The dedicated inline path validates the selected snapshot without another
    initial load. With no external baseline, disposition or queue reads,
    its physical dispatches are: prewrite root fence (1), durable temp
    write including sync/cleanup (1), atomic activation/directory-sync fence (1),
    and persisted-root readback fence (1). Inline staging itself performs no I/O.

    Do not apply this count to hosted/wrapped/subclass adapters or roots requiring
    evidence reads. Their existing conservative preflight remains unchanged.
    All four are conservatively reserved as ordinary work, leaving the fixed four
    reconciliation calls untouched. This is not a native-effect tail allowance.
    """
    from .session import LocalSessionLedger

    if type(ledger) is not LocalSessionLedger:
        return None
    if record.assessment_queue is not None:
        return None
    history = record.convergence_history
    baseline = history.get("baseline") if isinstance(history, Mapping) else None
    if (
        isinstance(baseline, Mapping)
        and baseline.get("encoding") == "partitioned-json-v1"
    ):
        return None
    return 4


def _inline_checkpoint_read_free(record):
    """Closed prospective root shape whose inline writer has no evidence reads."""
    reference = record.finding_lifecycle
    if isinstance(reference, Mapping):
        manifest = reference.get("manifest")
        if (
            isinstance(manifest, Mapping)
            and manifest.get("encoding") == INLINE_ENCODING
        ):
            envelope = manifest.get("document")
            packed = (
                envelope.get("lifecycle") if isinstance(envelope, Mapping) else None
            )
            if (
                isinstance(packed, Mapping)
                and packed.get("schema_version") == "finding-lifecycle-packed-v4"
            ):
                # An inline outer carrier does not make its external dictionary
                # read-free. Only a separately qualified writer may price its
                # actual no-restore CAS path; generic restoration must pay reads.
                return False
    if record.assessment_queue is not None or record.historical_assessments is not None:
        return False
    history = record.convergence_history
    baseline = history.get("baseline") if isinstance(history, Mapping) else None
    if (
        isinstance(baseline, Mapping)
        and baseline.get("encoding") == "partitioned-json-v1"
    ):
        return False
    return True


def _inline_cas_pricing_eligible(record: Any) -> bool:
    """True when plain CAS root replacement itself performs zero evidence reads."""
    if (
        getattr(record, "assessment_queue", None) is not None
        or getattr(record, "historical_assessments", None) is not None
    ):
        return False
    history = getattr(record, "convergence_history", None)
    baseline = history.get("baseline") if isinstance(history, Mapping) else None
    if (
        isinstance(baseline, Mapping)
        and baseline.get("encoding") == "partitioned-json-v1"
    ):
        return False
    return True


def _caller_allocation_summary(
    ledger: Any,
    remaining: int,
    *,
    caller_allocation: Mapping[str, int] | None = None,
) -> dict[str, int | None]:
    if isinstance(caller_allocation, Mapping):
        limit = caller_allocation.get("limit")
        startup = caller_allocation.get("startup")
        first_work = caller_allocation.get("first_work")
        terminal = caller_allocation.get("terminal")
        successor = caller_allocation.get("successor")
    else:
        limit = startup = first_work = terminal = successor = None
        caller = getattr(ledger, "caller", None)
        accounting = getattr(caller, "accounting", None)
        if accounting is not None:
            config = getattr(accounting, "configuration", None)
            startup_plan = getattr(accounting, "startup", None)
            blocks = getattr(accounting, "blocks", ())
            if config is not None and startup_plan is not None:
                limit = config.limit
                startup = startup_plan.liability
                rem_after_startup = limit - startup
                successor = rem_after_startup // 2
                first_total = rem_after_startup - successor
                terminal_block = next(
                    (
                        b
                        for b in blocks
                        if getattr(b, "block_id", "").endswith("-terminal")
                    ),
                    None,
                )
                if terminal_block is not None and not getattr(
                    terminal_block, "pending", ()
                ):
                    terminal = terminal_block.undispatched
                    first_work = first_total - terminal
    spent_before_preflight = (
        first_work - remaining
        if type(first_work) is int and type(remaining) is int
        else None
    )
    return {
        "limit": limit,
        "startup": startup,
        "first_work": first_work,
        "terminal": terminal,
        "successor": successor,
        "spent_before_preflight": spent_before_preflight,
        "remaining": remaining,
    }


def _build_reserved_cost_breakdown(
    ledger: Any,
    *,
    budget: Any,
    checkpoints: Sequence[Mapping[str, Any]],
    has_projected_root: bool,
    calls: int,
    reserved_tail_calls: int,
    tail_breakdown: Mapping[str, Any] | None = None,
    caller_allocation: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    remaining = budget.ordinary_remaining()
    slots = _caller_allocation_summary(
        ledger, remaining, caller_allocation=caller_allocation
    )
    disposition_calls = (
        int(checkpoints[0]["conditional_calls"])
        if has_projected_root and checkpoints
        else 0
    )
    lc_cps = list(checkpoints[1:] if has_projected_root else checkpoints)
    per_checkpoint = [int(cp["conditional_calls"]) for cp in lc_cps]
    lifecycle_breakdown = {
        "count": len(lc_cps),
        "per_checkpoint": per_checkpoint,
        "total": sum(per_checkpoint),
    }
    if isinstance(tail_breakdown, Mapping):
        native_tail = dict(tail_breakdown.get("native_tail_calls") or {})
        receipt_calls = int(tail_breakdown.get("receipt_calls", 0))
    else:
        native_tail = {"total": reserved_tail_calls}
        receipt_calls = 0
    return {
        **slots,
        "disposition_checkpoint_calls": disposition_calls,
        "lifecycle_checkpoint_calls": lifecycle_breakdown,
        "native_tail_calls": native_tail,
        "receipt_calls": receipt_calls,
        "conditional_calls": calls,
        "reserved_tail_calls": reserved_tail_calls,
        "total_required": calls + reserved_tail_calls,
    }


def _format_reserved_cost_breakdown(breakdown: Mapping[str, Any]) -> str:
    lc = breakdown["lifecycle_checkpoint_calls"]
    nt = breakdown["native_tail_calls"]
    reads = nt.get("reads", {})
    reads_total = sum(reads.values()) if isinstance(reads, Mapping) else int(reads or 0)
    parts = []
    if breakdown.get("limit") is not None:
        parts.append(
            f"limit={breakdown['limit']} startup={breakdown['startup']} "
            f"first_work={breakdown['first_work']} terminal={breakdown['terminal']} "
            f"successor={breakdown['successor']} "
            f"spent_before_preflight={breakdown['spent_before_preflight']}"
        )
    parts.append(
        f"remaining={breakdown['remaining']} "
        f"total_required={breakdown['total_required']} "
        f"disposition_checkpoint_calls={breakdown['disposition_checkpoint_calls']} "
        f"lifecycle_checkpoint_calls={lc['total']}"
        f"(count={lc['count']},per={lc['per_checkpoint']}) "
        f"native_tail_calls={nt.get('total', 0)}("
        f"reads={reads_total},"
        f"capability_mints={nt.get('capability_mints', 0)},"
        f"review_update={nt.get('review_update', 0)},"
        f"cleanup_threads={nt.get('cleanup_threads', 0)},"
        f"check_run={nt.get('check_run', 0)},"
        f"approval={nt.get('approval', 0)},"
        f"other_writes={nt.get('other_writes', 0)},"
        f"restore_and_snapshot_reads={nt.get('restore_and_snapshot_reads', 0)},"
        f"body_receipt_calls={nt.get('body_receipt_calls', 0)}) "
        f"receipt_calls={breakdown['receipt_calls']}"
    )
    return " ".join(parts)


def _preflight_with_breakdown(
    budget: Any,
    *,
    ledger: Any,
    checkpoints: Sequence[Mapping[str, Any]],
    has_projected_root: bool,
    calls: int,
    reserved_tail_calls: int,
    tail_breakdown: Mapping[str, Any] | None = None,
    caller_allocation: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    breakdown = _build_reserved_cost_breakdown(
        ledger,
        budget=budget,
        checkpoints=checkpoints,
        has_projected_root=has_projected_root,
        calls=calls,
        reserved_tail_calls=reserved_tail_calls,
        tail_breakdown=tail_breakdown,
        caller_allocation=caller_allocation,
    )
    try:
        budget.preflight(calls + reserved_tail_calls)
    except ReviewInputError as error:
        error.reserved_cost_breakdown = breakdown  # type: ignore[attr-defined]
        if type(error).__name__ == "EvidenceBudgetExhausted":
            from .errors import EvidenceBudgetExhausted

            enriched = EvidenceBudgetExhausted(
                f"{error}; preflight caller-budget funding refusal "
                f"(not GitHub API quota exhaustion): "
                f"{_format_reserved_cost_breakdown(breakdown)}"
            )
            enriched.reserved_cost_breakdown = breakdown  # type: ignore[attr-defined]
            raise enriched from error
        raise
    return breakdown


def require_accepted_operation(
    record: Any,
    operation_id: str,
    *,
    base_sha: str,
    head_sha: str,
    policy_digest: str,
    configuration_digest: str,
) -> None:
    """Bind updates to existing transaction or head-bound reserved round authority."""
    previous = normalize_reference(record.finding_lifecycle)
    transaction = record.transaction
    if transaction is not None:
        if operation_id != transaction.transaction_id or (
            base_sha,
            head_sha,
            policy_digest,
            configuration_digest,
        ) != (
            transaction.base_sha,
            transaction.head_sha,
            transaction.policy_digest,
            transaction.configuration_digest,
        ):
            raise ReviewInputError("finding lifecycle accepted operation conflicts")
    elif record.reservation_id is not None:
        from .session import session_reservation_id

        owner = record.reservation_owner
        owner_head = owner.get("head_sha") if isinstance(owner, Mapping) else None
        standard = session_reservation_id(
            repository=record.repository,
            pull_request=record.pull_request,
            head_sha=head_sha,
            kind="publish",
        )
        if (
            operation_id != record.reservation_id
            or record.reserved_slot not in {"initial", "verification"}
            or record.failed_attempts_head_sha != head_sha
            or (owner_head != head_sha and record.reservation_id != standard)
        ):
            raise ReviewInputError(
                "finding lifecycle accepted reserved operation conflicts"
            )
    elif (
        previous is None
        or operation_id != previous["operation_id"]
        or any(
            previous["manifest"]["binding"][key] != value
            for key, value in (
                ("base_sha", base_sha),
                ("head_sha", head_sha),
                ("policy_digest", policy_digest),
                ("configuration_digest", configuration_digest),
            )
        )
    ):
        raise ReviewInputError("finding lifecycle accepted operation is missing")


def _source_semantic_history_width(binding):
    """Sizing only for the closed ApiRunAccounting action producer, not all imports.

    That producer emits SHA-256 operation keys, an ISO UTC timestamp with at
    most six fractional digits, and bounded semantic snapshot counters. Imported
    histories have a wider validator and keep their own exact capacity checks.
    No value returned here may be published or treated as an observation.
    """
    snapshot: dict[str, Any] = {
        key: "f" * 64
        for key in (
            "inventory_sha256",
            "unresolved_sha256",
            "enumerated_sha256",
            "reviewed_sha256",
            "uncertain_sha256",
            "pending_sha256",
            "receipts_sha256",
        )
    }
    snapshot.update(
        {
            key: 100000
            for key in (
                "unresolved_count",
                "reviewed_count",
                "uncertain_count",
                "pending_count",
            )
        }
    )
    snapshot.update(
        {
            key: False
            for key in (
                "review_complete",
                "enumeration_complete",
                "fully_reviewed",
                "unknown_trust_effect",
            )
        }
    )
    snapshot.update(base_sha="f" * 40, head_sha="f" * 40)
    rows = [
        {
            "operation_key": str(index) * 64,
            "purpose": "command",
            "source": {
                "kind": "review_comment",
                "id": (1 << 53) - 1,
                "updated_at": "9999-12-31T23:59:59.999999Z",
                "body_sha256": "f" * 64,
            },
            "snapshot": snapshot,
            "made_progress": False,
            "target_base_sha": "f" * 40,
            "target_head_sha": "f" * 40,
            "disposition_entry": True,
        }
        for index in (1, 2)
    ]
    prior = {
        "schema_version": "accepted-semantic-history-v1",
        "repository_id": binding["repository_id"],
        "pull_request": binding["pull_request"],
        "streak": 2,
        "records": rows,
    }
    # Source unavailability reasons are ASCII diagnostics. Retaining a full
    # prior pair is wider than either a qualified pair or absent-history hold.
    return {
        "schema_version": "accepted-semantic-history-v1",
        "qualification": "unavailable",
        "reason": "x" * 128,
        "prior": prior,
    }


@dataclass(frozen=True)
class JointPublicationProjection:
    """Copyable sizing data, never a writer, native permit or phase grant."""

    parent_root: str
    staging: bytes | None
    blocks: tuple[str, ...]
    accounting_upper: bytes | None


def project_joint_publication(record, *, after, blocks=()):
    """Preserve v3 liabilities and bound generic future receipt widths.

    Only the selected owner's existing two tranches are projected as pending;
    every old pending receipt, other block and frozen configuration is retained.
    Selection of those tranches is data, not authority to spend either of them.
    """
    from .api_work import (
        ACCOUNTING_VERSION,
        MAX_API_REQUEST_LIMIT,
        ApiRunAccounting,
        PendingApiRequest,
    )
    from .grouped_publication_declarations import GroupedDeclarations
    from .publication_staging import require_staging_successor

    if after is not None and type(after) is not GroupedDeclarations:
        raise ReviewInputError(
            "joint publication projection requires explicit declarations"
        )
    staging = None if after is None else after.to_document()
    require_staging_successor(record.publication_staging, staging)
    tx = record.transaction
    if tx is None or tx.phase not in {"publication_pending", "publication_failed"}:
        raise ReviewInputError(
            "joint publication projection transaction is unavailable"
        )
    if after is not None and (after.transaction_id, after.result_sha256) != (
        tx.transaction_id,
        tx.result_sha256,
    ):
        raise ReviewInputError("joint publication projection transaction changed")
    if type(blocks) is not tuple or any(type(key) is not str for key in blocks):
        raise ReviewInputError(
            "joint publication projection tranche selection is invalid"
        )
    upper = None
    if record.api_run_accounting is None:
        if blocks != ():
            raise ReviewInputError("joint publication projection has no accounting")
    else:
        state = ApiRunAccounting.from_document(record.api_run_accounting)
        if (
            state.version != ACCOUNTING_VERSION
            or type(blocks) is not tuple
            or len(blocks) != 2
            or any(type(key) is not str for key in blocks)
            or state.action is not None
            or len(set(blocks)) != 2
        ):
            raise ReviewInputError(
                "joint publication projection tranche selection is invalid"
            )
        selected = tuple(
            next((b for b in state.blocks if b.block_id == key), None) for key in blocks
        )
        if any(b is None or b.issued_by != state.owner for b in selected):
            raise ReviewInputError("joint publication projection tranche owner changed")
        from .session import MAX_SESSION_RECORD_BYTES

        # Pending IDs alone would overflow the uncompressed root. Refuse this
        # representation before constructing an unbounded diagnostic graph.
        if (
            sum(b.undispatched for b in selected if b is not None) * 128
            > MAX_SESSION_RECORD_BYTES
        ):
            raise ReviewInputError("joint publication projected root capacity exceeded")
        used = {p.request_id for p in state.completed}
        used.update(p.request_id for b in state.blocks for p in b.pending)
        projected, serial = state, 0
        for block in selected:
            assert block is not None
            for _ in range(block.undispatched):
                while True:
                    request_id = "p" + str(serial).zfill(127)
                    serial += 1
                    if len(request_id) != 128:
                        raise ReviewInputError(
                            "joint publication projection ID bound exceeded"
                        )
                    if request_id not in used:
                        break
                used.add(request_id)
                projected = projected.dispatch(
                    block.block_id, PendingApiRequest(request_id, MAX_API_REQUEST_LIMIT)
                )
        upper = canonical_bytes(projected.to_document())
    return JointPublicationProjection(
        record.record_sha256,
        None if staging is None else canonical_bytes(staging),
        blocks,
        upper,
    )


def _joint_projection_snapshot(projection):
    if projection is None:
        return None
    if (
        type(projection) is not JointPublicationProjection
        or type(projection.parent_root) is not str
        or projection.staging is not None
        and type(projection.staging) is not bytes
        or type(projection.blocks) is not tuple
        or any(type(key) is not str for key in projection.blocks)
        or projection.accounting_upper is not None
        and type(projection.accounting_upper) is not bytes
    ):
        raise ReviewInputError("joint publication projection field type changed")
    return JointPublicationProjection(
        projection.parent_root,
        projection.staging,
        projection.blocks,
        projection.accounting_upper,
    )


def _joint_projection_fields(record, projection):
    projection = _joint_projection_snapshot(projection)
    if projection is None:
        return {}
    from .grouped_publication_declarations import GroupedDeclarations

    if (
        type(projection) is not JointPublicationProjection
        or type(projection.parent_root) is not str
        or projection.parent_root != record.record_sha256
        or projection.staging is not None
        and type(projection.staging) is not bytes
        or projection.accounting_upper is not None
        and type(projection.accounting_upper) is not bytes
    ):
        raise ReviewInputError("joint publication projection parent changed")
    try:
        after = (
            None
            if projection.staging is None
            else GroupedDeclarations.from_document(json.loads(projection.staging))
        )
    except (ValueError, TypeError) as error:
        raise ReviewInputError("joint publication projection data changed") from error
    # Recompute from the original parent, so a copied/edited data value cannot
    # shrink old liabilities or choose narrower request IDs or deadlines.
    if (
        project_joint_publication(record, after=after, blocks=projection.blocks)
        != projection
    ):
        raise ReviewInputError("joint publication projection data changed")
    return {"publication_staging": None if after is None else after.to_document()}


def _require_joint_projection_root(candidate, projection):
    if projection is None:
        return
    from .models import TRANSACTION_PHASES
    from .session import MAX_GENERATION, MAX_SESSION_RECORD_BYTES

    # Sizing only: this deliberately over-wide terminal/pending combination is
    # never parsed as accounting or sent to the original writer.
    maximum = candidate.to_dict()
    if projection.accounting_upper is not None:
        maximum["api_run_accounting"] = json.loads(projection.accounting_upper)
        maximum["api_run_accounting"]["terminal_transaction"] = "f" * 64
    maximum["generation"] = MAX_GENERATION
    maximum["completed_initial_reviews"] += 1
    maximum["completed_verification_rounds"] += 1
    maximum["updated_at"] = max(
        maximum["updated_at"], "9999-12-31T23:59:59.999999Z", key=len
    )
    maximum["transaction"]["generation"] = MAX_GENERATION
    maximum["transaction"]["phase"] = max(TRANSACTION_PHASES, key=len)
    if len(canonical_bytes(maximum)) > MAX_SESSION_RECORD_BYTES:
        raise ReviewInputError("joint publication projected root capacity exceeded")


def _nonexact_maximum_inline(
    envelope: Mapping[str, object],
    *,
    binding: Mapping[str, object],
    item_count: int,
) -> dict[str, object] | None:
    lifecycle = envelope.get("lifecycle")
    journal_payload = lifecycle.get("journal") if isinstance(lifecycle, dict) else None
    skeleton_bytes = (
        journal_payload.get("decoded_bytes")
        if isinstance(journal_payload, dict)
        else None
    )
    if (
        envelope.get("schema_version") != DOCUMENT_VERSION
        or not isinstance(lifecycle, dict)
        or lifecycle.get("schema_version") != "finding-lifecycle-packed-v3"
        or not isinstance(journal_payload, dict)
        or journal_payload.get("encoding") != "zlib-json-v1"
        or type(skeleton_bytes) is not int
        or skeleton_bytes <= 0
    ):
        raise ReviewInputError(
            "current nonexact inline lifecycle root bound is unqualified"
        )
    packed_skeleton = (
        skeleton_bytes
        + (skeleton_bytes >> 12)
        + (skeleton_bytes >> 14)
        + (skeleton_bytes >> 25)
        + 13
    )
    maximum_envelope = {
        "schema_version": DOCUMENT_VERSION,
        "lifecycle": {
            "schema_version": "finding-lifecycle-packed-v3",
            "journal": {
                "encoding": "zlib-json-v1",
                "decoded_bytes": skeleton_bytes,
                "sha256": "f" * 64,
                "data": "A" * (4 * ((packed_skeleton + 2) // 3)),
            },
            "native_atoms": lifecycle["native_atoms"],
        },
    }
    return inline_manifest(maximum_envelope, binding=binding, item_count=item_count)


def _prepare_lifecycle(
    ledger: Any,
    record: Any,
    *,
    document: Mapping[str, object],
    operation_id: str,
    base_sha: str,
    head_sha: str,
    policy_digest: str,
    configuration_digest: str,
    item_count: int,
    reserved_tail_calls: int = 0,
    joint_projection: JointPublicationProjection | None = None,
    nonexact_packed_bound: bool = False,
) -> tuple[dict[str, Any], dict[str, Any], tuple[dict[str, object], ...], int, Any]:
    _sha(operation_id, "operation")
    if not isinstance(document, Mapping):
        raise ReviewInputError("finding lifecycle document is invalid")
    if type(reserved_tail_calls) is not int or reserved_tail_calls < 0:
        raise ReviewInputError("finding lifecycle tail is invalid")
    joint_fields = _joint_projection_fields(record, joint_projection)
    previous = normalize_reference(record.finding_lifecycle)
    require_accepted_operation(
        record,
        operation_id,
        base_sha=base_sha,
        head_sha=head_sha,
        policy_digest=policy_digest,
        configuration_digest=configuration_digest,
    )
    binding = validate_binding(
        {
            "repository": record.repository,
            "repository_id": record.repository_id,
            "pull_request": record.pull_request,
            "base_sha": base_sha,
            "head_sha": head_sha,
            "policy_digest": policy_digest,
            "configuration_digest": configuration_digest,
            "generation": record.generation + 1,
            "producer": ledger.evidence_producer(),
            "purpose": "finding-lifecycle",
            "schema_version": "1.0",
        }
    )
    reference: dict[str, Any] = {
        "schema_version": REFERENCE_VERSION,
        "operation_id": operation_id,
        "previous_root_sha256": record.record_sha256,
        "previous_snapshot_sha256": previous["manifest"]["sha256"]
        if previous
        else None,
    }
    if previous is not None and "accepted_semantic_history" in previous:
        reference["schema_version"] = HISTORY_REFERENCE_VERSION
        reference["accepted_semantic_history"] = previous["accepted_semantic_history"]
    envelope = {
        "schema_version": DOCUMENT_VERSION,
        "lifecycle": json.loads(canonical_bytes(document)),
    }
    parts = partition_evidence(envelope, binding=binding, item_count=item_count)
    prospective = evidence_manifest(
        envelope,
        binding=binding,
        item_count=item_count,
        parts=parts,
        storage_ids=tuple(f"{i:064d}" for i in range(len(parts))),
    )
    # The complete future root is measured before the first part write.
    record.evolve(
        generation=record.generation + 1,
        **joint_fields,
        finding_lifecycle={**reference, "manifest": prospective},
    )
    capacity_reference = reference
    caller = getattr(ledger, "caller", None)
    witness = getattr(caller, "_accepted_semantic_capacity", None)
    if witness is not None:
        from .api_work import ApiRunAccounting

        action = ApiRunAccounting.from_document(record.api_run_accounting).action
        owned = getattr(caller, "_effect_record", None)
        owned_action = (
            ApiRunAccounting.from_document(owned.api_run_accounting).action
            if owned is not None
            else None
        )
        if (
            not isinstance(witness, dict)
            or action is None
            or witness.get("intent_sha256")
            != hashlib.sha256(canonical_bytes(action["intent"])).hexdigest()
            or witness.get("operation_id") != operation_id
            or not isinstance(witness.get("initial_root"), str)
            or _SHA.fullmatch(witness["initial_root"]) is None
            or owned is None
            or owned_action is None
            or owned_action["intent"] != action["intent"]
            or owned.identity() != record.identity()
            or getattr(caller, "_root", None) != owned.record_sha256
        ):
            raise ReviewInputError(
                "finding lifecycle prospective history context changed"
            )
        capacity_reference = {
            **reference,
            "schema_version": HISTORY_REFERENCE_VERSION,
            "accepted_semantic_history": witness["history"],
        }
        normalize_reference({**capacity_reference, "manifest": prospective})
    metadata_widths = [
        len(canonical_bytes({**reference, "manifest": {}})),
        len(canonical_bytes({**capacity_reference, "manifest": {}})),
    ]
    if record.api_run_accounting is not None:
        from .api_work import ApiRunAccounting

        # Qualify the closed producer's root. This only narrows an inline
        # optimization; wider imported histories still retain exact checks.
        ApiRunAccounting.from_document(record.api_run_accounting)
        metadata_widths.append(
            len(
                canonical_bytes(
                    {
                        **reference,
                        "schema_version": HISTORY_REFERENCE_VERSION,
                        "accepted_semantic_history": _source_semantic_history_width(
                            binding
                        ),
                        "manifest": {},
                    }
                )
            )
        )
    allowance = MAX_REFERENCE_BYTES - max(metadata_widths) + 2

    inlined = inline_manifest(envelope, binding=binding, item_count=item_count)
    selected = (
        inlined
        if inlined is not None and len(canonical_bytes(inlined)) <= allowance
        else prospective
    )
    sizing_target = selected
    if nonexact_packed_bound and selected is inlined:
        assert inlined is not None
        max_inlined = _nonexact_maximum_inline(
            envelope, binding=binding, item_count=item_count
        )
        if max_inlined is None or len(canonical_bytes(max_inlined)) > allowance:
            partition_allowance = min(allowance, len(canonical_bytes(inlined)) - 1)
            if len(canonical_bytes(prospective)) > partition_allowance:
                raise ReviewInputError(
                    "finding lifecycle partition manifest exceeds joint capacity allowance"
                )
            selected = prospective
            sizing_target = prospective
            allowance = partition_allowance
        else:
            sizing_target = max_inlined

    def prepare_candidate(manifest):
        candidate = record.evolve(
            generation=record.generation + 1,
            **joint_fields,
            finding_lifecycle={**reference, "manifest": manifest},
        )
        _require_joint_projection_root(candidate, joint_projection)
        if capacity_reference is not reference:
            # Sizing data is never published as a semantic observation.
            from .session import MAX_SESSION_RECORD_BYTES

            normalize_reference({**capacity_reference, "manifest": manifest})
            raw = candidate.to_dict()
            raw["finding_lifecycle"] = {**capacity_reference, "manifest": manifest}
            require_prospective_terminal_history_capacity(raw)
            if len(canonical_bytes(raw)) > MAX_SESSION_RECORD_BYTES:
                raise ReviewInputError(
                    "finding lifecycle prospective history root capacity exceeded"
                )
        return candidate

    try:
        candidate = prepare_candidate(sizing_target)
    except ReviewInputError as error:
        # Inline is an optimization, not permission to consume the terminal
        # root's reserved space. The supported partition representation may
        # have a smaller root even when inline fits the reference's 8 KiB cap.
        capacity_errors = {
            "session record exceeds the configured size limit",
            "joint publication projected root capacity exceeded",
            "finding lifecycle prospective terminal history root capacity exceeded",
            "finding lifecycle prospective history root capacity exceeded",
            "finding lifecycle retained snapshot joint capacity exceeded",
        }
        if (
            inlined is None
            or selected is not inlined
            or str(error) not in capacity_errors
        ):
            raise
        partition_allowance = min(allowance, len(canonical_bytes(inlined)) - 1)
        if len(canonical_bytes(prospective)) > partition_allowance:
            raise
        candidate = prepare_candidate(prospective)
        # The ordinary stage must make the same choice, not opportunistically
        # inline again after the pure preflight priced real parts and readbacks.
        allowance = partition_allowance
    return reference, envelope, parts, allowance, candidate


def _prepare_lifecycle_mutation(
    ledger: Any,
    record: Any,
    *,
    document: Mapping[str, object],
    operation_id: str,
    base_sha: str,
    head_sha: str,
    policy_digest: str,
    configuration_digest: str,
    item_count: int,
    reserved_tail_calls: int = 0,
    joint_projection: JointPublicationProjection | None = None,
) -> Any:
    """Prepare the original writer closure, never an execution capability.

    Its mutation retains the exact parent check, complete staging price and
    original stage_evidence call. A joint writer must invoke this closure inside
    its existing owned CAS, not install the pure prospective record instead.
    """
    joint_fields = _joint_projection_fields(record, joint_projection)
    # Retain every immutable field that selected the original allowance. An
    # algebraically valid replacement projection is not this preparation.
    prepared_projection = _joint_projection_snapshot(joint_projection)
    reference, envelope, parts, allowance, prospective_record = _prepare_lifecycle(
        ledger,
        record,
        document=document,
        operation_id=operation_id,
        base_sha=base_sha,
        head_sha=head_sha,
        policy_digest=policy_digest,
        configuration_digest=configuration_digest,
        item_count=item_count,
        reserved_tail_calls=reserved_tail_calls,
        joint_projection=prepared_projection,
    )
    # The prepared envelope is bound independently to this next root generation.
    binding = validate_binding(
        {
            "repository": record.repository,
            "repository_id": record.repository_id,
            "pull_request": record.pull_request,
            "base_sha": base_sha,
            "head_sha": head_sha,
            "policy_digest": policy_digest,
            "configuration_digest": configuration_digest,
            "generation": record.generation + 1,
            "producer": ledger.evidence_producer(),
            "purpose": "finding-lifecycle",
            "schema_version": "1.0",
        }
    )

    def mutate(current: Any) -> Any:
        if current.record_sha256 != record.record_sha256:
            raise ReviewInputError("finding lifecycle session changed before staging")
        if _joint_projection_snapshot(joint_projection) != prepared_projection:
            raise ReviewInputError("joint publication prepared projection changed")
        if _joint_projection_fields(current, prepared_projection) != joint_fields:
            raise ReviewInputError("joint publication projection mutation changed")
        budget = getattr(ledger, "evidence_budget", None)
        if budget is not None:
            inlined = inline_manifest(envelope, binding=binding, item_count=item_count)
            part_calls = (
                0
                if inlined is not None and len(canonical_bytes(inlined)) <= allowance
                else 8 * len(parts)
            )
            local_calls = (
                _inline_local_commit_calls(ledger, current) if part_calls == 0 else None
            )
            commit_calls = 16 if local_calls is None else local_calls
            budget.preflight(part_calls + commit_calls + reserved_tail_calls)
        manifest = ledger.stage_evidence(
            current.identity(),
            binding=binding,
            document=envelope,
            item_count=item_count,
            max_manifest_bytes=allowance,
        )
        candidate = current.evolve(
            generation=current.generation + 1,
            **joint_fields,
            finding_lifecycle={**reference, "manifest": manifest},
        )
        _require_joint_projection_root(candidate, prepared_projection)
        return candidate

    return prospective_record, parts, mutate


def stage_finding_lifecycle(
    ledger: Any,
    record: Any,
    *,
    document: Mapping[str, object],
    operation_id: str,
    base_sha: str,
    head_sha: str,
    policy_digest: str,
    configuration_digest: str,
    item_count: int,
    reserved_tail_calls: int = 0,
) -> Any:
    """Stage/read back all bytes within the existing conditional owner boundary.

    Returns the new root. Never dispatches a native review, changes a reservation
    or resets accounting. Partial staging is nonauthoritative retained evidence.
    The caller retains ownership of full effect/tail funding and its admission.
    """
    prospective_record, parts, mutate = _prepare_lifecycle_mutation(
        ledger,
        record,
        document=document,
        operation_id=operation_id,
        base_sha=base_sha,
        head_sha=head_sha,
        policy_digest=policy_digest,
        configuration_digest=configuration_digest,
        item_count=item_count,
        reserved_tail_calls=reserved_tail_calls,
    )

    # stage_evidence already read back every part, and replace independently
    # fences and reads back the current root. Repeating both complete reads here
    # consumes another operation tail without adding an independent authority.
    if (
        prospective_record.finding_lifecycle["manifest"]["encoding"] == INLINE_ENCODING
        and _inline_local_commit_calls(ledger, record) is not None
    ):
        return ledger.replace_finding_lifecycle_inline(
            record.identity(), mutate, record=record
        )
    scoped_parts = getattr(ledger, "replace_finding_lifecycle_parts", None)
    if prospective_record.finding_lifecycle["manifest"][
        "encoding"
    ] != INLINE_ENCODING and callable(scoped_parts):
        return scoped_parts(
            record.identity(),
            mutate,
            record=record,
            parts=len(parts),
            retained_bytes=sum(len(canonical_bytes(part)) + 128 for part in parts),
        )
    return ledger.replace(record.identity(), mutate)


def _price_checkpoint_alternatives(
    ledger,
    record,
    measured,
    *,
    budget,
    branching,
    reserved_tail_calls,
    has_projected_root=False,
    tail_breakdown=None,
    caller_allocation=None,
):
    """Price detached checkpoint widths against one original frontier.

    This arithmetic seam returns DATA, never an exact-document proof, dispatch
    ticket or retention authority. The caller still authenticates source-owned
    alternatives and enforces complete retention before returning its quote.
    """
    from .bounded_evidence import MAX_STORED_PART_BYTES, MAX_STORED_PARTS

    # One observed frontier covers the independent maxima of all reachable
    # branches. The quoted vector must have exactly the maximum part count.
    checkpoints, added_parts, _, calls = max(
        measured, key=lambda measured: (measured[1], measured[3])
    )
    added_bytes = max(measured[2] for measured in measured)
    if added_parts > MAX_STORED_PARTS or added_bytes > MAX_STORED_PART_BYTES:
        raise ReviewInputError(
            "finding lifecycle whole future retention capacity exceeded"
        )
    remote_observed = None
    if branching:
        calls = max(
            sum(checkpoint["conditional_calls"] for checkpoint in sequence)
            for sequence, _, _, _ in measured
        )
    _preflight_with_breakdown(
        budget,
        ledger=ledger,
        checkpoints=checkpoints,
        has_projected_root=has_projected_root,
        calls=calls,
        reserved_tail_calls=reserved_tail_calls,
        tail_breakdown=tail_breakdown,
        caller_allocation=caller_allocation,
    )
    return checkpoints, added_parts, added_bytes, calls, remote_observed


def preflight_finding_lifecycle(
    ledger: Any,
    record: Any,
    *,
    document: Mapping[str, object],
    future_documents: tuple[Mapping[str, object], ...] = (),
    operation_id: str,
    base_sha: str,
    head_sha: str,
    policy_digest: str,
    configuration_digest: str,
    item_count: int,
    reserved_tail_calls: int = 0,
    exact_documents: object | None = None,
    projected_root: object | None = None,
    branch_documents: object | None = None,
    tail_breakdown: Mapping[str, Any] | None = None,
    caller_allocation: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Measure pending and worst-width future checkpoints before native dispatch.

    This read-only capacity plan is not authority, a dispatch ticket, or a new
    budget. The caller supplies normalized complete future-state upper bounds,
    including its typed native receipts, and must reject an actual state outside
    those bounds. The ordinary stage still rechecks current root and all bounds.
    Inline plans need no storage census. Partition plans charge an existing
    bounded local read-only census, or require the hosted adapter's explicit
    preflight seam; they never silently expand reader or storage limits.
    """
    from .bounded_evidence import (
        MAX_PARTITION_BYTES,
        MAX_PARTS,
        MAX_STORED_PART_BYTES,
        MAX_STORED_PARTS,
        PACKED_CHUNK_BYTES,
        PART_FRAMING_RESERVE,
    )
    from .session import LocalSessionLedger

    if (
        not isinstance(future_documents, tuple)
        or len(future_documents) > 63
        or any(not isinstance(value, Mapping) for value in future_documents)
    ):
        raise ReviewInputError("finding lifecycle future checkpoints are invalid")
    if type(reserved_tail_calls) is not int or reserved_tail_calls < 0:
        raise ReviewInputError("finding lifecycle tail is invalid")
    budget = getattr(ledger, "evidence_budget", None)
    if budget is None:
        raise ReviewInputError("finding lifecycle original evidence budget is required")
    documents = (document, *future_documents)
    if exact_documents is not None:
        raise ReviewInputError("finding lifecycle exact checkpoints are unissued")
    if branch_documents is not None:
        raise ReviewInputError("finding lifecycle branches are unissued")
    if projected_root is not None:
        raise ReviewInputError("finding lifecycle projected root is unissued")
    exact_indices: frozenset[int] = frozenset()
    alternatives = ((documents, exact_indices),)
    projected_record = record
    has_projected_root = False

    def measure(documents, exact_indices):
        checkpoints: list[dict[str, Any]] = []
        current = projected_record
        added_parts = added_bytes = calls = 0
        for checkpoint_index, value in enumerate(documents):
            reference, envelope, actual_parts, allowance, candidate = (
                _prepare_lifecycle(
                    ledger,
                    current,
                    document=value,
                    operation_id=operation_id,
                    base_sha=base_sha,
                    head_sha=head_sha,
                    policy_digest=policy_digest,
                    configuration_digest=configuration_digest,
                    item_count=item_count,
                    reserved_tail_calls=reserved_tail_calls,
                    nonexact_packed_bound=(
                        branch_documents is not None
                        and checkpoint_index not in exact_indices
                        and getattr(ledger, "_quarantine_required", False) is True
                    ),
                )
            )
            selected = candidate.finding_lifecycle["manifest"]
            is_inline = selected["encoding"] == INLINE_ENCODING
            envelope_bytes = len(canonical_bytes(envelope))
            count = retained_bytes = 0
            if not is_inline:
                # zlib's documented conservative compressBound, not optimistic
                # compression of repeated placeholder IDs. Every future part is
                # reserved as new; no deduplication or removable-history assumption.
                packed_bound = (
                    envelope_bytes
                    + (envelope_bytes >> 12)
                    + (envelope_bytes >> 14)
                    + (envelope_bytes >> 25)
                    + 13
                )
                count = (packed_bound + PACKED_CHUNK_BYTES - 1) // PACKED_CHUNK_BYTES
                if count > MAX_PARTS:
                    raise ReviewInputError(
                        "finding lifecycle future part capacity exceeded"
                    )
                binding = selected["binding"]
                maximum_parts = tuple(
                    {
                        "encoding": "evidence-part-v1",
                        "binding_sha256": "f" * 64,
                        "inventory_sha256": "f" * 64,
                        "index": index,
                        "count": count,
                        "data": "A"
                        * (
                            4
                            * (
                                (
                                    min(
                                        PACKED_CHUNK_BYTES,
                                        packed_bound - index * PACKED_CHUNK_BYTES,
                                    )
                                    + 2
                                )
                                // 3
                            )
                        ),
                    }
                    for index in range(count)
                )
                if checkpoint_index in exact_indices:
                    # Only the source-issued, sequence-enforced pending document is
                    # exact. The compressed envelope contains no binding, root,
                    # generation, clock or item_count. Part binding/inventory hashes
                    # remain fixed-width, so fresh authority does not change lengths.
                    # Unknown receipt and stop/final variants keep compressBound.
                    count = len(actual_parts)
                    sizes = [len(canonical_bytes(part)) for part in actual_parts]
                else:
                    sizes = [len(canonical_bytes(part)) for part in maximum_parts]
                retained_bytes = sum(size + PART_FRAMING_RESERVE for size in sizes)
                if retained_bytes > MAX_PARTITION_BYTES:
                    raise ReviewInputError(
                        "finding lifecycle future framed byte capacity exceeded"
                    )
                # Manifest sizing includes maximal storage IDs and real maximum
                # number of entries; checks complete prospective root allocation.
                maximum_manifest = {
                    "encoding": "partitioned-json-v1",
                    "binding": binding,
                    "item_count": item_count,
                    "decoded_bytes": envelope_bytes,
                    "sha256": "f" * 64,
                    "encoded_bytes": retained_bytes,
                    "parts": [
                        {
                            "storage_id": f"{index:064d}",
                            "bytes": size,
                            "sha256": "f" * 64,
                        }
                        for index, size in enumerate(sizes)
                    ],
                }
                if len(canonical_bytes(maximum_manifest)) > allowance:
                    raise ReviewInputError(
                        "finding lifecycle future reference capacity exceeded"
                    )
                candidate = current.evolve(
                    generation=current.generation + 1,
                    transaction=candidate.transaction,
                    finding_lifecycle={**reference, "manifest": maximum_manifest},
                )
                witness = getattr(
                    getattr(ledger, "caller", None), "_accepted_semantic_capacity", None
                )
                if witness is not None:
                    from .session import MAX_SESSION_RECORD_BYTES

                    prospective_reference = normalize_reference(
                        {
                            **reference,
                            "manifest": maximum_manifest,
                            "schema_version": HISTORY_REFERENCE_VERSION,
                            "accepted_semantic_history": witness["history"],
                        }
                    )
                    raw = candidate.to_dict()
                    raw["finding_lifecycle"] = prospective_reference
                    require_prospective_terminal_history_capacity(raw)
                    if len(canonical_bytes(raw)) > MAX_SESSION_RECORD_BYTES:
                        raise ReviewInputError(
                            "finding lifecycle future history root capacity exceeded"
                        )
            local_calls = (
                _inline_local_commit_calls(ledger, current) if is_inline else None
            )
            checkpoint_calls = 4 if local_calls is not None else 17 + 8 * count
            calls += checkpoint_calls
            added_parts += count
            added_bytes += retained_bytes
            checkpoints.append(
                {
                    "lifecycle_bytes": len(canonical_bytes(value)),
                    "envelope_bytes": envelope_bytes,
                    "reference_bytes": len(
                        canonical_bytes(candidate.finding_lifecycle)
                    ),
                    "root_bytes": len(canonical_bytes(candidate.to_dict())),
                    "inline": is_inline,
                    "parts": count,
                    "retained_bytes": retained_bytes,
                    "conditional_calls": checkpoint_calls,
                    "inline_source_plain": is_inline
                    and _inline_checkpoint_read_free(current),
                    "inline_source_cas": False,
                }
            )
            current = candidate
        return checkpoints, added_parts, added_bytes, calls

    measured = [measure(values, indices) for values, indices in alternatives]
    checkpoints, added_parts, added_bytes, calls, remote_observed = (
        _price_checkpoint_alternatives(
            ledger,
            record,
            measured,
            budget=budget,
            branching=branch_documents is not None,
            reserved_tail_calls=reserved_tail_calls,
            has_projected_root=has_projected_root,
            tail_breakdown=tail_breakdown,
            caller_allocation=caller_allocation,
        )
    )
    if added_parts:
        if type(ledger) is LocalSessionLedger:
            import os

            # Do not call _retained_evidence_parts: its creation of the part
            # directory is a write. This census performs no filesystem mutation.
            directory = ledger._part_directory(record.identity())
            budget.consume()  # bounded enumeration, including absent directory
            stored_count = stored_bytes = 0
            try:
                entries = os.scandir(directory)
            except FileNotFoundError:
                entries = None
            except OSError as exc:
                raise ReviewInputError(
                    "finding lifecycle retention census failed"
                ) from exc
            if entries is not None:
                try:
                    with entries:
                        for entry in entries:
                            budget.consume()  # actual metadata/stat work
                            if (
                                stored_count >= MAX_STORED_PARTS
                                or entry.is_symlink()
                                or not entry.is_file()
                                or not re.fullmatch(
                                    r"(?:[a-f0-9]{64}|\.staging-[A-Za-z0-9_-]{1,64})",
                                    entry.name,
                                )
                            ):
                                raise ReviewInputError(
                                    "finding lifecycle retention census is unsupported"
                                )
                            stored_count += 1
                            stored_bytes += entry.stat().st_size
                except OSError as exc:
                    raise ReviewInputError(
                        "finding lifecycle retention changed during census"
                    ) from exc
            if (
                stored_count + added_parts > MAX_STORED_PARTS
                or stored_bytes + added_bytes > MAX_STORED_PART_BYTES
            ):
                raise ReviewInputError(
                    "finding lifecycle whole future retention capacity exceeded"
                )
            # Each later partition stage re-enumerates retained metadata. Count
            # all existing and all conservatively newly retained earlier parts,
            # rather than hiding that work in the fixed per-checkpoint tail.
            preceding_parts = 0
            for checkpoint in checkpoints:
                if not checkpoint["inline"]:
                    extra_calls = stored_count + preceding_parts
                    checkpoint["conditional_calls"] += extra_calls
                    calls += extra_calls
                    preceding_parts += checkpoint["parts"]
        else:
            preflight = getattr(ledger, "preflight_finding_lifecycle_retention", None)
            if not callable(preflight):
                raise ReviewInputError(
                    "finding lifecycle hosted partition preflight is unsupported"
                )
            observed = remote_observed
            if observed is None:
                observed = preflight(
                    record.identity(),
                    added_parts=added_parts,
                    added_bytes=added_bytes,
                    checkpoint_parts=tuple(cp["parts"] for cp in checkpoints),
                )
            if (
                not isinstance(observed, Mapping)
                or set(observed)
                != {
                    "additional_calls",
                    "comment_allocations",
                    "retained_parts",
                    "retained_bytes",
                }
                or any(
                    type(value) is not int or value < 0 for value in observed.values()
                )
            ):
                raise ReviewInputError(
                    "finding lifecycle hosted capacity proof is invalid"
                )
            if (
                observed["comment_allocations"] > 200
                or observed["retained_parts"] > MAX_STORED_PARTS
                or observed["retained_bytes"] > MAX_STORED_PART_BYTES
            ):
                raise ReviewInputError("finding lifecycle hosted capacity exceeded")
            calls += observed["additional_calls"]
    breakdown = _preflight_with_breakdown(
        budget,
        ledger=ledger,
        checkpoints=checkpoints,
        has_projected_root=has_projected_root,
        calls=calls,
        reserved_tail_calls=reserved_tail_calls,
        tail_breakdown=tail_breakdown,
        caller_allocation=caller_allocation,
    )
    return {
        "schema_version": "finding-lifecycle-preflight-v1",
        "root_sha256": record.record_sha256,
        "checkpoints": checkpoints,
        "added_parts": added_parts,
        "added_bytes": added_bytes,
        "conditional_calls": calls,
        "reserved_tail_calls": reserved_tail_calls,
        "reserved_cost_breakdown": breakdown,
    }


def _validate_accepted_history_metadata(value, binding, *, depth=0):
    def invalid():
        raise ReviewInputError("finding lifecycle accepted history is invalid")

    if (
        depth > 1
        or not isinstance(value, dict)
        or value.get("schema_version") != "accepted-semantic-history-v1"
    ):
        invalid()
    if value.get("qualification") == "unavailable":
        if (
            set(value)
            not in (
                {"schema_version", "qualification", "reason"},
                {"schema_version", "qualification", "reason", "prior"},
            )
            or type(value["reason"]) is not str
            or not 1 <= len(value["reason"]) <= 128
        ):
            invalid()
        if value.get("prior") is not None:
            _validate_accepted_history_metadata(
                value["prior"], binding, depth=depth + 1
            )
        return
    if (
        set(value)
        != {"schema_version", "repository_id", "pull_request", "streak", "records"}
        or type(value["repository_id"]) is not int
        or type(value["pull_request"]) is not int
        or value["repository_id"] != binding["repository_id"]
        or value["pull_request"] != binding["pull_request"]
        or type(value["streak"]) is not int
        or not 0 <= value["streak"] <= 2
        or not isinstance(value["records"], list)
        or not 1 <= len(value["records"]) <= 2
    ):
        invalid()
    seen = set()
    hashes = {
        "inventory_sha256",
        "unresolved_sha256",
        "enumerated_sha256",
        "reviewed_sha256",
        "uncertain_sha256",
        "pending_sha256",
        "receipts_sha256",
    }
    counts = {"unresolved_count", "reviewed_count", "uncertain_count", "pending_count"}
    flags = {
        "review_complete",
        "enumeration_complete",
        "fully_reviewed",
        "unknown_trust_effect",
    }
    base_keys = {
        "operation_key",
        "purpose",
        "source",
        "snapshot",
        "made_progress",
        "target_base_sha",
        "target_head_sha",
    }
    for item in value["records"]:
        if (
            not isinstance(item, dict)
            or (
                set(item) != base_keys
                and set(item) != (base_keys | {"disposition_entry"})
            )
            or type(item["operation_key"]) is not str
            or not 1 <= len(item["operation_key"]) <= 256
            or item["operation_key"] in seen
            or item["purpose"] not in {"command", "reply"}
            or type(item["made_progress"]) is not bool
            or (
                "disposition_entry" in item
                and (
                    item["purpose"] != "command"
                    or item["disposition_entry"] is not True
                    or item["made_progress"] is not False
                )
            )
        ):
            invalid()
        seen.add(item["operation_key"])
        for key in ("target_base_sha", "target_head_sha"):
            if item[key] is not None and (
                type(item[key]) is not str
                or re.fullmatch(r"[a-f0-9]{40}", item[key]) is None
            ):
                invalid()
        source, snapshot = item["source"], item["snapshot"]
        if (
            not isinstance(source, dict)
            or set(source) != {"kind", "id", "updated_at", "body_sha256"}
            or source["kind"] not in {"issue_comment", "review_comment"}
            or type(source["id"]) is not int
            or not 0 < source["id"] <= (1 << 53) - 1
            or type(source["updated_at"]) is not str
            or not 1 <= len(source["updated_at"]) <= 128
            or type(source["body_sha256"]) is not str
            or _SHA.fullmatch(source["body_sha256"]) is None
        ):
            invalid()
        if not isinstance(snapshot, dict) or set(
            snapshot
        ) != hashes | counts | flags | {"base_sha", "head_sha"}:
            invalid()
        for key in hashes | {"base_sha", "head_sha"}:
            length = 40 if key in {"base_sha", "head_sha"} else 64
            if (
                type(snapshot[key]) is not str
                or re.fullmatch("[a-f0-9]{%d}" % length, snapshot[key]) is None
            ):
                invalid()
        if any(
            type(snapshot[key]) is not int or not 0 <= snapshot[key] <= 100000
            for key in counts
        ) or any(type(snapshot[key]) is not bool for key in flags):
            invalid()
    trailing = 0
    for item in reversed(value["records"]):
        if item["made_progress"]:
            break
        trailing += 1
    if value["streak"] != trailing:
        invalid()


def prospective_terminal_history_bytes(document):
    """Pure upper-width terminal projection; no projected data is an authority."""
    from .api_work import ACTION_NOOP_REASONS
    from .bounded_evidence import MAX_MANIFEST_BYTES

    raw = json.loads(canonical_bytes(document))
    action = raw.get("api_run_accounting", {}).get("action")
    if isinstance(action, dict):
        action.update(
            phase="terminal",
            execution_started=True,
            result="x" * (MAX_MANIFEST_BYTES - 2),
            outcome={
                "kind": "explicit_noop",
                "reason": max(ACTION_NOOP_REASONS, key=len),
            },
        )
    raw["generation"] += 1
    return len(canonical_bytes(raw))


def require_prospective_terminal_history_capacity(document):
    from .session import MAX_SESSION_RECORD_BYTES

    if prospective_terminal_history_bytes(document) > MAX_SESSION_RECORD_BYTES:
        raise ReviewInputError(
            "finding lifecycle prospective terminal history root capacity exceeded"
        )


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
