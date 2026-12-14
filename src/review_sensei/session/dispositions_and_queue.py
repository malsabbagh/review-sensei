"""Session ledger subpackage module."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from datetime import datetime
from typing import TYPE_CHECKING, Any, Callable, Mapping, Sequence, cast

from ..bounded_evidence import (
    INLINE_ENCODING,
    MAX_MANIFEST_BYTES,
    MAX_PART_READS,
    PARTITION_ENCODING,
    AuthenticatedPart,
    EvidenceReadBudget,
    canonical_bytes,
    read_inline_evidence,
    read_partitioned_evidence,
    validate_manifest,
)
from ..convergence import (
    DIAGNOSTIC_ROUND_CEILING,
    MAX_FAILED_ATTEMPTS,
)
from ..errors import ReviewInputError
from ..history_association import (
    _read_history_child,
    history_payload,
    indexed_document,
)
from ..models import ReviewResult, ReviewTransaction
from .record import (
    SessionIdentity,
    SessionRecord,
    _reserve_publication_staging,
    _trusted_evidence_resolver,
    assessment_queue_manifest_capacity,
    is_startup_crash_predecessor,
)
from .serialization import (
    MAX_GENERATION,
    SESSION_SHA256_PATTERN,
    _facade,
    _require_bounded_int,
    _reservation_id,
    _stored_dispositions,
)
from .transactions import (
    SessionLoadResult,
    load_session_status,
    mutate_abort,
    mutate_commit,
    mutate_reserved,
)

if TYPE_CHECKING:
    from ..rescan import AuthorizedRescan


class InMemorySessionLedger:
    """Test and single-process ledger. Not a hosted database."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, int], SessionRecord] = {}
        self._retained_results: dict[tuple[str, int, str, str, str], ReviewResult] = {}
        self._latest_retained_results: dict[tuple[str, int], ReviewResult] = {}

    def retain_checkpoint_result(self, result: ReviewResult) -> None:
        tx = result.transaction
        if tx is None:
            return
        digest = tx.result_sha256 or result.content_digest()
        key = (tx.repository, tx.pull_request, tx.head_sha, digest, tx.transaction_id)
        self._retained_results[key] = result
        self._latest_retained_results[(tx.repository, tx.pull_request)] = result

    def load_retained_checkpoint_result(
        self,
        identity: SessionIdentity,
        *,
        transaction: ReviewTransaction | None = None,
        head_sha: str | None = None,
    ) -> ReviewResult | None:
        if transaction is not None and transaction.result_sha256 is not None:
            exact = self._retained_results.get(
                (
                    identity.repository,
                    identity.pull_request,
                    transaction.head_sha,
                    transaction.result_sha256,
                    transaction.transaction_id,
                )
            )
            if exact is not None:
                return exact
        latest = self._latest_retained_results.get(
            (identity.repository, identity.pull_request)
        )
        if latest is None:
            return None
        if head_sha is not None and latest.transaction is not None:
            if latest.transaction.head_sha != head_sha:
                return None
        return latest

    def load(
        self, identity: SessionIdentity, *, now: datetime | None = None
    ) -> SessionLoadResult:
        record = self._records.get((identity.repository, identity.pull_request))
        if record is None:
            return SessionLoadResult(status="missing")
        if identity.repository_id is not None and record.repository_id not in {
            None,
            identity.repository_id,
        }:
            return SessionLoadResult(status="conflict")
        return load_session_status(record, now=now)

    def initialize(
        self,
        identity: SessionIdentity,
        *,
        now: datetime | None = None,
        expires_at: datetime | str | None = None,
    ) -> SessionRecord:
        current = self.load(identity, now=now)
        if current.status in {"ok", "migrated"}:
            raise ReviewInputError("session already exists")
        if current.status in {"integrity-failed", "conflict", "expired"}:
            raise ReviewInputError(f"session ledger load failed: {current.status}")
        record = _facade().SessionRecord.create(
            identity, now=now, expires_at=expires_at
        )
        self._records[(identity.repository, identity.pull_request)] = record
        return record

    def reenroll(
        self,
        identity: SessionIdentity,
        *,
        now: datetime | None = None,
    ) -> SessionRecord:
        """Recover an expired or absent in-memory session and enroll a fresh one."""

        loaded = self.load(identity, now=now)
        if loaded.status not in {"expired", "missing"}:
            raise ReviewInputError(
                "only an expired or witness-only session can be re-enrolled"
            )
        retained = self._records.get((identity.repository, identity.pull_request))
        if retained is not None and retained.quarantine_lineage is not None:
            raise ReviewInputError(
                "quarantine lineage requires retained authority and cannot be re-enrolled"
            )
        self._records.pop((identity.repository, identity.pull_request), None)
        return self.initialize(identity, now=now)

    def replace(
        self,
        identity: SessionIdentity,
        mutate: Callable[[SessionRecord], SessionRecord],
        *,
        now: datetime | None = None,
    ) -> SessionRecord:
        loaded = self.load(identity, now=now)
        if loaded.status != "ok" or loaded.record is None:
            raise ReviewInputError("session record is missing")
        updated = mutate(loaded.record)
        from ..quarantine_lineage import require_lineage_successor

        require_lineage_successor(
            loaded.record.quarantine_lineage, updated.quarantine_lineage
        )
        self._records[(identity.repository, identity.pull_request)] = updated
        return updated

    # Kept as a compatibility shim for older in-process callers. New code
    # must use the public CAS seam above.
    def _replace(
        self,
        identity: SessionIdentity,
        mutate: Callable[[SessionRecord], SessionRecord],
        *,
        now: datetime | None = None,
    ) -> SessionRecord:
        return self.replace(identity, mutate, now=now)

    def reserve(
        self,
        identity: SessionIdentity,
        *,
        slot: str,
        reservation_id: str,
        expected_generation: int,
        head_sha: str | None = None,
        rescan_request: AuthorizedRescan | None = None,
        now: datetime | None = None,
    ) -> SessionRecord:
        return self.replace(
            identity,
            lambda record: mutate_reserved(
                record,
                slot=slot,
                reservation_id=reservation_id,
                expected_generation=expected_generation,
                head_sha=head_sha,
                rescan_request=rescan_request,
                now=now,
            ),
            now=now,
        )

    def commit(
        self,
        identity: SessionIdentity,
        *,
        reservation_id: str,
        expected_generation: int,
        now: datetime | None = None,
    ) -> SessionRecord:
        return self.replace(
            identity,
            lambda record: mutate_commit(
                record,
                reservation_id=reservation_id,
                expected_generation=expected_generation,
                now=now,
            ),
            now=now,
        )

    def abort(
        self,
        identity: SessionIdentity,
        *,
        reservation_id: str,
        expected_generation: int,
        now: datetime | None = None,
    ) -> SessionRecord:
        return self.replace(
            identity,
            lambda record: mutate_abort(
                record,
                reservation_id=reservation_id,
                expected_generation=expected_generation,
                now=now,
            ),
            now=now,
        )


def authenticated_snapshot_preview_parts(
    identity: SessionIdentity,
    record: SessionRecord,
    *,
    producer: str,
    cached_part: Callable[[str], AuthenticatedPart | None],
) -> dict[str, AuthenticatedPart] | None:
    """Pure cached graph proof, never a physical read or mutation capability.

    Return detached parts referenced by this exact authenticated v1/v2 graph,
    or None if any part is not cached. Malformed cached evidence still raises.
    The adapter must supply only bytes authenticated in its normal read phase.
    """
    if (record.repository, record.pull_request, record.repository_id) != (
        identity.repository,
        identity.pull_request,
        identity.repository_id,
    ):
        raise ReviewInputError("snapshot preview identity does not match")
    parts: dict[str, AuthenticatedPart] = {}

    class CacheReader:
        def evidence_producer(self) -> str:
            return producer

        def check(self) -> None:
            # No physical operations: manifest/page decoders enforce byte bounds.
            if len(parts) > MAX_PART_READS:
                raise ReviewInputError("snapshot preview graph exceeds part bound")

        def read_evidence(
            self,
            requested: SessionIdentity,
            manifest: dict[str, object],
            *,
            expected_binding: Mapping[str, object],
        ) -> object:
            if (
                requested != identity
                or expected_binding.get("producer") != producer
                or expected_binding.get("repository") != identity.repository
                or expected_binding.get("repository_id") != identity.repository_id
                or expected_binding.get("pull_request") != identity.pull_request
            ):
                raise ReviewInputError("snapshot preview binding does not match")
            if manifest.get("encoding") == INLINE_ENCODING:
                return read_inline_evidence(manifest, expected_binding=expected_binding)

            def read(storage_id: str) -> AuthenticatedPart:
                part = cached_part(storage_id)
                if part is None:
                    raise ReviewInputError("snapshot preview part is unavailable")
                detached = AuthenticatedPart(
                    copy.deepcopy(part.document), part.producer
                )
                parts[storage_id] = detached
                return detached

            return read_partitioned_evidence(
                manifest,
                reader=read,
                expected_binding=expected_binding,
                budget=cast(EvidenceReadBudget, self),
            )

    from ..disposition_snapshot import (
        normalize_snapshot,
        read_paged_snapshot,
        snapshot_document,
    )

    try:
        root = normalize_snapshot(record.disposition_snapshot)
        if root is None:
            return {}
        manifest = root["state_manifest"]
        resolver = CacheReader()
        document = resolver.read_evidence(
            identity, manifest, expected_binding=manifest["binding"]
        )
        if root["schema_version"] == "2.0":
            read_paged_snapshot(
                document, root=root, reader=resolver.read_evidence, identity=identity
            )
        else:
            snapshot_document(
                document,
                result_digest=root["result_digest"],
                item_count=manifest["item_count"],
            )
    except ReviewInputError as exc:
        if str(exc) == "snapshot preview part is unavailable":
            return None
        raise
    return parts


def read_session_dispositions(
    ledger: object, record: SessionRecord
) -> tuple[Mapping[str, object], ...]:
    """Read exactly one authenticated decision authority; never fall back."""
    if record.disposition_snapshot is None:
        return record.dispositions
    from ..disposition_snapshot import (
        normalize_snapshot,
        read_paged_snapshot,
        snapshot_document,
    )

    root = normalize_snapshot(record.disposition_snapshot)
    assert root is not None
    manifest = root["state_manifest"]
    binding = manifest["binding"]
    producer, reader = _trusted_evidence_resolver(ledger)
    if binding["producer"] != producer():
        raise ReviewInputError("disposition snapshot producer does not match session")
    identity = SessionIdentity(
        record.repository, record.pull_request, record.repository_id
    )
    document = reader(identity, manifest, expected_binding=binding)
    if root["schema_version"] == "2.0":
        values = read_paged_snapshot(
            document, root=root, reader=reader, identity=identity
        )
        _remember_disposition_pages(ledger, root, document)
        return values
    return snapshot_document(
        document, result_digest=root["result_digest"], item_count=manifest["item_count"]
    )


def _page_storage_ids(root: Mapping[str, Any], document: object) -> tuple[str, ...]:
    from ..disposition_snapshot import validate_page_index

    return tuple(
        reference["storage_id"]
        for page in validate_page_index(document, root=root)
        if page["encoding"] == PARTITION_ENCODING
        for reference in page["parts"]
    )


def _remember_disposition_pages(
    ledger: object, root: Mapping[str, Any], document: object
) -> None:
    """Remember only a fully authenticated root's finite physical read order.

    This cache grants no mutation or content authority: final activation still
    re-reads every required carrier. Its key binds the complete index manifest,
    result and producer; another root, edited reference or generation cannot hit.
    """
    key = hashlib.sha256(canonical_bytes(root)).hexdigest()
    ids = _page_storage_ids(root, document)
    cache = getattr(ledger, "_disposition_page_cache", None)
    if cache is None:
        cache = {}
        setattr(ledger, "_disposition_page_cache", cache)
    if not isinstance(cache, dict) or (
        key not in cache and len(cache) >= MAX_PART_READS
    ):
        raise ReviewInputError("disposition page proof cache exceeds finite bound")
    cache[key] = ids


def _disposition_page_ids(ledger: object, record: SessionRecord) -> tuple[str, ...]:
    root = record.disposition_snapshot
    if root is None or root["schema_version"] != "2.0":
        return ()
    key = hashlib.sha256(canonical_bytes(root)).hexdigest()
    cache = getattr(ledger, "_disposition_page_cache", {})
    if key not in cache:
        read_session_dispositions(ledger, record)
        cache = getattr(ledger, "_disposition_page_cache", {})
    if key not in cache:
        raise ReviewInputError("complete disposition page inventory was not read")
    return cast(tuple[str, ...], cache[key])


def disposition_snapshot_capacity(record: SessionRecord) -> int:
    """Reserve a decision root beside retained evidence and lifecycle growth."""
    from ..baseline import MAX_HISTORY_ENVELOPE_RESERVE_BYTES
    from ..disposition_snapshot import MAX_DISPOSITION_SNAPSHOT_ROOT_BYTES

    shell = record.to_dict()
    _reserve_publication_staging(shell, record)
    shell.pop("disposition_snapshot", None)
    shell["dispositions"] = []
    shell.update(
        generation=MAX_GENERATION,
        completed_initial_reviews=DIAGNOSTIC_ROUND_CEILING,
        completed_verification_rounds=DIAGNOSTIC_ROUND_CEILING,
        failed_attempts=MAX_FAILED_ATTEMPTS,
        failed_attempts_head_sha="a" * 64,
        reservation_id="a" * 64,
        reserved_slot="failed-attempt",
        last_committed_reservation_id="b" * 64,
        reservation_owner={"run_id": "9" * 19, "head_sha": "a" * 40},
    )
    future = ReviewTransaction.create(
        repository=record.repository,
        pull_request=record.pull_request,
        base_sha="a" * 40,
        head_sha="b" * 40,
        policy_digest="c" * 64,
        configuration_digest="d" * 64,
        evidence_digest="e" * 64,
        reservation_id="f" * 64,
        generation=MAX_GENERATION,
    ).to_dict()
    future.update(phase="publication_suppressed", result_sha256="a" * 64)
    shell["transaction"] = future
    shell["updated_at"] = max(
        str(shell["updated_at"]), "9999-12-31T23:59:59.999999Z", key=len
    )
    if record.assessment_queue is not None:
        shell["assessment_queue"] = "q" * _facade().MAX_ASSESSMENT_QUEUE_ROOT_BYTES
    action = (
        record.api_run_accounting.get("action")
        if isinstance(record.api_run_accounting, Mapping)
        else None
    )
    shell_bytes = len(canonical_bytes(shell))
    if (
        record.finding_lifecycle is not None
        and isinstance(action, Mapping)
        and action.get("phase") in {"pending", "terminal"}
    ):
        from ..api_work import ACTION_NOOP_REASONS
        from ..finding_lifecycle_store import (
            HISTORY_REFERENCE_VERSION,
            _source_semantic_history_width,
        )

        rollover_shell = copy.deepcopy(shell)
        rollover_accounting = rollover_shell.get("api_run_accounting")
        if isinstance(rollover_accounting, dict):
            config = rollover_accounting.get("configuration")
            limit = (
                config.get("limit", 0)
                if isinstance(config, dict) and type(config.get("limit")) is int
                else 0
            )
            rollover_accounting["action"] = None
            rollover_accounting["completed"] = []
            rollover_accounting["prior_nonstartup_liability"] = limit
            blocks = rollover_accounting.get("blocks")
            if isinstance(blocks, list):
                rollover_accounting["blocks"] = [
                    {**block, "pending": [], "undispatched": 0}
                    if isinstance(block, dict)
                    else block
                    for block in blocks
                ]
        rollover_capacity = (
            _facade().MAX_SESSION_RECORD_BYTES
            - len(canonical_bytes(rollover_shell))
            - len(',"disposition_snapshot":')
            - MAX_HISTORY_ENVELOPE_RESERVE_BYTES
        )
        action_shell = copy.deepcopy(record.to_dict())
        action_shell.pop("disposition_snapshot", None)
        action_shell["dispositions"] = []
        action_shell["generation"] = MAX_GENERATION
        action_shell["updated_at"] = max(
            str(action_shell["updated_at"]), "9999-12-31T23:59:59.999999Z", key=len
        )
        if action.get("phase") == "pending":
            action_accounting = cast(dict[str, Any], action_shell["api_run_accounting"])
            action_accounting["action"].update(
                phase="terminal",
                execution_started=True,
                result="x" * (MAX_MANIFEST_BYTES - 2),
                outcome={
                    "kind": "explicit_noop",
                    "reason": max(ACTION_NOOP_REASONS, key=len),
                },
            )
            completed = action_accounting.get("completed")
            blocks = action_accounting.get("blocks")
            if isinstance(completed, list) and isinstance(blocks, list):
                total_slots = len(completed) + sum(
                    len(b.get("pending", ())) + b.get("undispatched", 0)
                    for b in blocks
                    if isinstance(b, dict)
                    and isinstance(b.get("pending", ()), list)
                    and type(b.get("undispatched")) is int
                )
                target_completed = min(total_slots, 168)
                if len(completed) < target_completed:
                    pair_receipts = all(
                        isinstance(item, list)
                        and len(item) == 2
                        and isinstance(item[0], str)
                        and type(item[1]) is int
                        for item in completed
                    )
                    id_width = max(
                        [
                            6,
                            *(
                                len(item[0])
                                for item in completed
                                if isinstance(item, list)
                                and len(item) == 2
                                and isinstance(item[0], str)
                            ),
                        ]
                    )
                    if pair_receipts:
                        remaining_to_consume = target_completed - len(completed)
                        action_accounting["completed"] = [
                            [f"{seq:0{id_width}d}", 9999999999999]
                            for seq in range(target_completed)
                        ]
                        updated_blocks = []
                        for b in blocks:
                            if not isinstance(b, dict):
                                updated_blocks.append(b)
                                continue
                            pending = b.get("pending", ())
                            undispatched = b.get("undispatched", 0)
                            if (
                                not isinstance(pending, list)
                                or type(undispatched) is not int
                            ):
                                updated_blocks.append(b)
                                continue
                            block_slots = len(pending) + undispatched
                            take = min(remaining_to_consume, block_slots)
                            remaining_to_consume -= take
                            updated_blocks.append(
                                {
                                    **b,
                                    "pending": [],
                                    "undispatched": block_slots - take,
                                }
                            )
                        action_accounting["blocks"] = updated_blocks
                    else:
                        completed.extend(
                            [f"{seq:0{id_width}d}", 9999999999999]
                            for seq in range(len(completed), target_completed)
                        )
            fl = action_shell.get("finding_lifecycle")
            if (
                isinstance(fl, dict)
                and isinstance(fl.get("manifest"), dict)
                and isinstance(fl["manifest"].get("binding"), dict)
            ):
                existing_hist = fl.get("accepted_semantic_history")
                has_two_records = isinstance(existing_hist, dict) and (
                    (
                        isinstance(existing_hist.get("records"), list)
                        and len(existing_hist["records"]) >= 2
                    )
                    or (
                        isinstance(existing_hist.get("prior"), dict)
                        and isinstance(existing_hist["prior"].get("records"), list)
                        and len(existing_hist["prior"]["records"]) >= 2
                    )
                )
                if not has_two_records:
                    max_fl = {
                        **fl,
                        "schema_version": HISTORY_REFERENCE_VERSION,
                        "accepted_semantic_history": _source_semantic_history_width(
                            fl["manifest"]["binding"]
                        ),
                    }
                    if len(canonical_bytes(max_fl)) > len(canonical_bytes(fl)):
                        action_shell["finding_lifecycle"] = max_fl
        action_capacity = (
            _facade().MAX_SESSION_RECORD_BYTES
            - len(canonical_bytes(action_shell))
            - len(',"disposition_snapshot":')
        )
        return max(
            0,
            min(
                MAX_DISPOSITION_SNAPSHOT_ROOT_BYTES,
                rollover_capacity,
                action_capacity,
            ),
        )
    return max(
        0,
        min(
            MAX_DISPOSITION_SNAPSHOT_ROOT_BYTES,
            _facade().MAX_SESSION_RECORD_BYTES
            - shell_bytes
            - len(',"disposition_snapshot":')
            - MAX_HISTORY_ENVELOPE_RESERVE_BYTES,
        ),
    )


def stage_session_dispositions(
    ledger: object,
    record: SessionRecord,
    decisions: Sequence[Mapping[str, object]],
    *,
    head_sha: str | None,
    now: datetime | None,
) -> SessionRecord:
    """Stage one lossless snapshot inside the serialized CAS mutation."""
    if getattr(ledger, "enable_disposition_snapshot_writes", False) is not True:
        raise ReviewInputError(
            "disposition snapshot writer is disabled; decisions retained"
        )
    transaction = record.transaction
    if (
        transaction is None
        or transaction.head_sha != head_sha
        or transaction.result_sha256 is None
    ):
        raise ReviewInputError(
            "disposition snapshot requires the current reviewed transaction"
        )
    values = _stored_dispositions(decisions, snapshot=True)
    producer, _reader = _trusted_evidence_resolver(ledger)
    stage = getattr(ledger, "stage_evidence", None)
    if not callable(stage):
        raise ReviewInputError("disposition snapshot staging is unavailable")
    binding: dict[str, object] = {
        "repository": record.repository,
        "repository_id": record.repository_id,
        "pull_request": record.pull_request,
        "base_sha": transaction.base_sha,
        "head_sha": transaction.head_sha,
        "policy_digest": transaction.policy_digest,
        "configuration_digest": transaction.configuration_digest,
        "generation": record.generation + 1,
        "producer": producer(),
        "purpose": "dispositions",
        "schema_version": "1.0",
    }
    identity = SessionIdentity(
        record.repository, record.pull_request, record.repository_id
    )
    paged = callable(getattr(ledger, "stage_disposition_snapshot_batch", None)) and (
        getattr(ledger, "supports_paged_disposition_snapshot_writes", True) is True
    )
    if (
        not paged
        and record.disposition_snapshot is not None
        and record.disposition_snapshot["schema_version"] == "2.0"
    ):
        raise ReviewInputError(
            "paged snapshot cannot downgrade without a qualified writer"
        )
    root = {
        "schema_version": "2.0" if paged else "1.0",
        "result_digest": transaction.result_sha256,
    }
    capacity = (
        _facade().disposition_snapshot_capacity(record)
        - len(canonical_bytes({**root, "state_manifest": {}}))
        + 2
    )
    if capacity <= 0:
        raise ReviewInputError("disposition snapshot has no future root capacity")
    from ..disposition_snapshot import stage_paged_snapshot

    if paged:
        manifest = stage_paged_snapshot(
            ledger,
            record,
            values,
            binding=binding,
            identity=identity,
            max_manifest_bytes=capacity,
        )
    else:
        # Existing adapters retain the qualified single-document writer until
        # they can preflight and authenticate an entire page/index/root batch.
        manifest = stage(
            identity,
            binding=binding,
            document={
                "schema_version": "1.0",
                "result_digest": transaction.result_sha256,
                "dispositions": list(values),
            },
            item_count=len(values),
            max_manifest_bytes=capacity,
        )
    updated = record.evolve(
        now=now,
        generation=record.generation + 1,
        dispositions=(),
        disposition_snapshot={**root, "state_manifest": manifest},
    )
    # A batch authenticates the complete inventory once, after every write and
    # before returning. Re-reading it here would require a second unplanned
    # physical traversal, especially on Windows where inode caching is disabled.
    if not paged and read_session_dispositions(ledger, updated) != values:
        raise ReviewInputError("disposition snapshot readback differs")
    return updated


def read_session_assessment_queue(
    ledger: object, record: SessionRecord
) -> object | None:
    """Reconstruct C's whole journal; C owns payload/count/receipt validation."""
    root = record.assessment_queue
    if root is None:
        return None
    manifest = root["state_manifest"]
    assert isinstance(manifest, dict)
    binding = manifest["binding"]
    assert isinstance(binding, dict)
    producer, reader = _trusted_evidence_resolver(ledger)
    if binding["producer"] != producer():
        raise ReviewInputError(
            "assessment queue producer does not match authenticated session"
        )
    identity = SessionIdentity(
        record.repository, record.pull_request, repository_id=record.repository_id
    )
    document = reader(identity, manifest, expected_binding=binding)
    if (
        not isinstance(document, dict)
        or document.get("schema_version") != binding["schema_version"]
    ):
        raise ReviewInputError("assessment journal schema is unsupported")
    cache = getattr(ledger, "_history_documents", None)
    if indexed_document(document):
        if not getattr(ledger, "enable_history_graph", False) or cache is None:
            raise ReviewInputError(
                "indexed history requires explicit reader enablement"
            )
        payload = history_payload(record, document)
        encoded = canonical_bytes(payload)
        key = _history_cache_key(record)
        prospective = {**cache, key: encoded}
        if (
            len(prospective) > 64
            or sum(len(value) for value in prospective.values()) > 2_097_152
        ):
            raise ReviewInputError("history reader cache exceeds finite bound")
        cache[key] = encoded
        if getattr(ledger, "_activation_ticket", None) is not None:
            for row in payload["sources"]:
                _read_history_child(ledger, identity, payload, row)
    elif cache is not None and getattr(ledger, "enable_history_graph", False):
        if len(cache) >= 64 and _history_cache_key(record) not in cache:
            raise ReviewInputError("history reader cache exceeds finite bound")
        cache[_history_cache_key(record)] = b""
    return document


def _history_cache_key(record: SessionRecord) -> str:
    if record.assessment_queue is None:
        return ""
    return hashlib.sha256(
        canonical_bytes(record.assessment_queue["state_manifest"])
    ).hexdigest()


def _history_cached(ledger: Any, record: SessionRecord) -> dict[str, Any] | None:
    key = _history_cache_key(record)
    if not key:
        return None
    if key not in ledger._history_documents:
        raise ReviewInputError("complete queue reference inventory was not read")
    value = ledger._history_documents[key]
    return json.loads(value) if value else None


def _history_extra_ids(ledger: Any, record: SessionRecord) -> tuple[str, ...]:
    if not ledger.enable_history_graph:
        return ()
    payload = _history_cached(ledger, record)
    return (
        tuple(row["reference"]["storage_id"] for row in payload["sources"])
        if payload is not None
        else ()
    )


def _history_legacy_write_guard(ledger: Any, record: SessionRecord) -> None:
    if ledger.enable_history_graph and _history_cached(ledger, record) is not None:
        raise ReviewInputError(
            "indexed history mutation requires a sealed activation tail"
        )


def _history_preserve_sources(
    ledger: Any, before: SessionRecord, after: SessionRecord
) -> None:
    if not ledger.enable_history_graph:
        return
    old, new = _history_cached(ledger, before), _history_cached(ledger, after)
    if old is None:
        if before.assessment_queue is not None and new is not None:
            raise ReviewInputError(
                "indexed legacy migration requires complete original source proof"
            )
        if new is not None and new["sources"]:
            raise ReviewInputError(
                "initial indexed root cannot invent archived original accounting"
            )
        return
    if new is None:
        raise ReviewInputError(
            "indexed history cannot discard its complete source inventory"
        )

    def identities(
        payload: dict[str, Any], record: SessionRecord
    ) -> dict[str, tuple[str, object]]:
        from ..assessment_history_index import IndexedAssessmentJournal

        journal = IndexedAssessmentJournal.from_document(payload["envelope"]["journal"])
        rows = {
            row["source_digest"]: (row["operation_id"], row["read_accounting"])
            for row in payload["sources"]
        }
        current = journal._current()
        if current is not None:
            active = cast(Mapping[str, Any], record.assessment_queue)[
                "active_operation"
            ]
            if (
                not isinstance(active, Mapping)
                or active["source_digest"] != current["source_digest"]
                or active["operation_id"] != current["operation_id"]
            ):
                raise ReviewInputError(
                    "indexed current original accounting carrier differs"
                )
            rows[current["source_digest"]] = (
                current["operation_id"],
                active["read_accounting"],
            )
        return rows

    previous, following = identities(old, before), identities(new, after)
    active = cast(Mapping[str, Any], after.assessment_queue)["active_operation"]
    changing = active["source_digest"] if isinstance(active, Mapping) else None
    for source, (operation, accounting) in previous.items():
        candidate = following.get(source)
        if candidate is None or candidate[0] != operation:
            raise ReviewInputError(
                "indexed history omitted or substituted an original source"
            )
        if source != changing and candidate[1] != accounting:
            raise ReviewInputError("indexed history changed original sealed accounting")
    old_archived = {row["source_digest"]: row for row in old["sources"]}
    new_archived = {row["source_digest"]: row for row in new["sources"]}
    for source, row in old_archived.items():
        if source != changing and new_archived.get(source) != row:
            raise ReviewInputError(
                "indexed history substituted a retained child reference"
            )
    for source, row in new_archived.items():
        if source in old_archived or source not in previous:
            continue
        manifest = cast(Mapping[str, Any], before.assessment_queue)["state_manifest"]
        if len(manifest["parts"]) != 1 or row["reference"] != {
            **manifest["parts"][0],
            "decoded_bytes": manifest["decoded_bytes"],
        }:
            raise ReviewInputError(
                "indexed archival requires exact prior owned current part"
            )


def _validate_queue_retention(
    before: SessionRecord,
    after: SessionRecord,
    *,
    prior_record: SessionRecord | None = None,
    skipped_failed_ancestors: tuple[SessionRecord, ...] = (),
) -> None:
    from ..historical_assessments import require_hold_successor

    require_hold_successor(before.historical_assessments, after.historical_assessments)
    from ..quarantine_lineage import require_lineage_successor

    require_lineage_successor(before.quarantine_lineage, after.quarantine_lineage)
    from ..publication_staging import require_staging_successor

    require_staging_successor(before.publication_staging, after.publication_staging)
    from ..finding_lifecycle_store import (
        is_history_metadata_amendment,
        require_reference_successor,
        require_terminal_history_amendment,
    )

    metadata_amendment = (
        before.finding_lifecycle != after.finding_lifecycle
        and is_history_metadata_amendment(
            before.finding_lifecycle, after.finding_lifecycle
        )
    )
    require_reference_successor(before.finding_lifecycle, after.finding_lifecycle)
    if metadata_amendment:
        require_terminal_history_amendment(before, after)
    if (
        before.finding_lifecycle != after.finding_lifecycle
        and after.finding_lifecycle is not None
        and not metadata_amendment
    ):
        if (
            after.finding_lifecycle["previous_root_sha256"] != before.record_sha256
            or cast(Mapping[str, Any], after.finding_lifecycle)["manifest"]["binding"][
                "generation"
            ]
            != after.generation
        ):
            raise ReviewInputError("finding lifecycle root predecessor conflicts")
        lifecycle_reference = cast(Mapping[str, Any], after.finding_lifecycle)
        binding = lifecycle_reference["manifest"]["binding"]
        from ..finding_lifecycle_store import require_accepted_operation

        require_accepted_operation(
            before,
            lifecycle_reference["operation_id"],
            base_sha=binding["base_sha"],
            head_sha=binding["head_sha"],
            policy_digest=binding["policy_digest"],
            configuration_digest=binding["configuration_digest"],
        )
    if before.api_run_accounting is not None:
        if after.api_run_accounting is None:
            raise ReviewInputError("API accounting cannot be silently discarded")
        from ..api_work import ApiRunAccounting

        previous = ApiRunAccounting.from_document(before.api_run_accounting)
        current = ApiRunAccounting.from_document(after.api_run_accounting)
        if previous.identity != current.identity:
            reference = current.previous_record
            is_pre_write_settled = (
                reference is not None
                and "completion" not in reference
                and previous.action is None
                and previous.analysis_abort is None
                and previous.terminal_transaction is None
                and before.reservation_id is None
                and before.reserved_slot is None
                and before.publication_staging is None
                and (
                    (
                        before.transaction is not None
                        and before.transaction.phase == "publication_failed"
                    )
                    or (
                        before.transaction is None
                        and before.failed_attempts > 0
                        and isinstance(before.failed_attempts_head_sha, str)
                        and re.fullmatch(
                            r"[a-f0-9]{40}", before.failed_attempts_head_sha
                        )
                        is not None
                    )
                    or is_startup_crash_predecessor(before, previous)
                )
                and after.transaction is None
            )
            if (
                reference is not None
                and reference.get("schema_version") == "caller-run-reference-v2"
            ):
                expected = before.rollover_historical_api_accounting(
                    after.api_run_accounting,
                    assessments=(after.historical_assessments or {}).get(
                        "assessments", ()
                    ),
                )
            elif is_pre_write_settled:
                expected = before.rollover_pre_write_settled_api_accounting(
                    after.api_run_accounting,
                    prior_record=prior_record,
                    skipped_failed_ancestors=skipped_failed_ancestors,
                )
            else:
                expected = before.rollover_api_accounting(after.api_run_accounting)
            if expected.record_sha256 != after.record_sha256:
                expected_document, actual_document = expected.to_dict(), after.to_dict()
                actual_document["finding_lifecycle"] = expected_document.get(
                    "finding_lifecycle"
                )
                expected_document.pop("record_sha256", None)
                actual_document.pop("record_sha256", None)
                if not metadata_amendment or actual_document != expected_document:
                    raise ReviewInputError(
                        "caller run rollover discarded session state"
                    )
        else:
            previous.require_successor(current)
    if before.disposition_snapshot is not None and after.disposition_snapshot is None:
        raise ReviewInputError("disposition snapshot cannot be silently discarded")
    if after.disposition_snapshot is not None and len(
        canonical_bytes(after.disposition_snapshot)
    ) > _facade().disposition_snapshot_capacity(after):
        raise ReviewInputError(
            "disposition snapshot exceeds future session growth allocation"
        )
    if before.assessment_queue is not None and after.assessment_queue is None:
        raise ReviewInputError(
            "assessment queue must retain an explicit tombstone, never absence"
        )
    if after.assessment_queue is not None:
        manifest = after.assessment_queue["state_manifest"]
        if len(canonical_bytes(manifest)) > assessment_queue_manifest_capacity(after):
            raise ReviewInputError(
                "assessment queue exceeds future session growth allocation"
            )


def _tail_operation_binding(value: Mapping[str, object]) -> dict[str, object]:
    fields = {
        "operation_id",
        "source_digest",
        "authority_digest",
        "execution_identity",
        "inventory_digest",
        "inventory_generation",
    }
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ReviewInputError("activation operation binding is invalid")
    for name in fields - {"execution_identity", "inventory_generation"}:
        digest = value[name]
        if (
            not isinstance(digest, str)
            or re.fullmatch(SESSION_SHA256_PATTERN, digest) is None
        ):
            raise ReviewInputError("activation operation digest is invalid")
    if (
        not isinstance(value["execution_identity"], str)
        or re.fullmatch(r"[a-f0-9]{32}", value["execution_identity"]) is None
    ):
        raise ReviewInputError("activation execution identity is invalid")
    _require_bounded_int(
        value["inventory_generation"],
        label="inventory_generation",
        minimum=0,
        maximum=MAX_GENERATION,
    )
    return dict(value)


def _tail_attempt_scope(
    identity: SessionIdentity, reservation_id: str, operation: Mapping[str, object]
) -> str:
    _reservation_id(reservation_id, label="reservation_id")
    return hashlib.sha256(
        canonical_bytes(
            {
                "repository": identity.repository,
                "repository_id": identity.repository_id,
                "pull_request": identity.pull_request,
                "reservation_id": reservation_id,
                "operation": _tail_operation_binding(operation),
            }
        )
    ).hexdigest()


def _tail_part_ids(
    record: SessionRecord,
    *,
    history_ids: tuple[str, ...] = (),
    disposition_page_ids: tuple[str, ...] | None = None,
) -> tuple[str, ...]:
    # This order must match baseline, dispositions, then assessment-queue reads.
    ids: list[str] = []

    def append_manifest(value: object) -> None:
        if isinstance(value, dict) and value.get("encoding") == PARTITION_ENCODING:
            manifest = validate_manifest(value)
            ids.extend(
                ref["storage_id"]
                for ref in cast(list[dict[str, Any]], manifest["parts"])
            )

    history = record.convergence_history
    baseline = history.get("baseline") if isinstance(history, Mapping) else None
    append_manifest(baseline)
    root = record.disposition_snapshot
    if root is not None:
        manifest = cast(dict[str, Any], root["state_manifest"])
        append_manifest(manifest)
        if root["schema_version"] == "2.0":
            if disposition_page_ids is None:
                if manifest["encoding"] != INLINE_ENCODING:
                    raise ReviewInputError(
                        "disposition page plan needs authenticated inventory"
                    )
                document = read_inline_evidence(
                    manifest, expected_binding=manifest["binding"]
                )
                disposition_page_ids = _page_storage_ids(root, document)
            ids.extend(disposition_page_ids)
    if record.assessment_queue is not None:
        append_manifest(record.assessment_queue["state_manifest"])
    return (*ids, *history_ids)


def _tail_record_shape(record: SessionRecord) -> bytes:
    document = json.loads(canonical_bytes(record.to_dict()))
    document.pop("record_sha256", None)
    root = document.get("assessment_queue")
    if not isinstance(root, dict) or not isinstance(root.get("active_operation"), dict):
        raise ReviewInputError(
            "activation requires a retained operation accounting carrier"
        )
    root["active_operation"].pop("read_accounting", None)
    return canonical_bytes(document)


def _validate_tail_draft(
    before: SessionRecord,
    draft: SessionRecord,
    *,
    operation: Mapping[str, object],
    reservation_id: str,
    budget: EvidenceReadBudget,
    initial_slot: str | None = None,
) -> None:
    _facade().SessionRecord.from_dict(draft.to_dict())
    if (
        (draft.repository, draft.repository_id, draft.pull_request)
        != (before.repository, before.repository_id, before.pull_request)
        or (
            before.reservation_id != reservation_id
            if initial_slot is None
            else before.reservation_id is not None
            or before.last_committed_reservation_id == reservation_id
            or draft.reserved_slot != initial_slot
        )
        or draft.reservation_id != reservation_id
        or draft.generation != before.generation + 1
    ):
        raise ReviewInputError(
            "activation draft identity, reservation or generation changed"
        )
    for record in (before, draft):
        root = record.assessment_queue
        if root is None and record is before:
            continue
        if root is None or not isinstance(root["active_operation"], Mapping):
            raise ReviewInputError(
                "activation requires a retained operation accounting carrier"
            )
        active = root["active_operation"]
        binding = {
            name: root[name] if name.startswith("inventory_") else active[name]
            for name in operation
        }
        if (
            binding != operation
            or active["read_accounting"]["deadline_at_ms"] != budget.wall_deadline_ms
            or active["read_accounting"]["calls"] > budget.calls
        ):
            raise ReviewInputError(
                "activation original operation or accounting does not match"
            )
    _validate_queue_retention(before, draft)


def _tail_plan_scope(
    adapter: str,
    before: SessionRecord,
    draft: SessionRecord,
    *,
    operation: Mapping[str, object],
    budget: EvidenceReadBudget,
    scan_pages: int = 0,
    head_sha: str | None = None,
    root_id: int | None = None,
    grant_sha256: str | None = None,
    old_history_ids: tuple[str, ...] = (),
    new_history_ids: tuple[str, ...] = (),
    old_disposition_page_ids: tuple[str, ...] | None = None,
    new_disposition_page_ids: tuple[str, ...] | None = None,
) -> str:
    return hashlib.sha256(
        canonical_bytes(
            {
                "adapter": adapter,
                "current_root": before.record_sha256,
                "draft_shape": hashlib.sha256(_tail_record_shape(draft)).hexdigest(),
                "old_parts": _tail_part_ids(
                    before,
                    history_ids=old_history_ids,
                    disposition_page_ids=old_disposition_page_ids,
                ),
                "new_parts": _tail_part_ids(
                    draft,
                    history_ids=new_history_ids,
                    disposition_page_ids=new_disposition_page_ids,
                ),
                "operation": dict(operation),
                "original_deadline_ms": budget.wall_deadline_ms,
                "scan_pages": scan_pages,
                "head_sha": head_sha,
                "root_id": root_id,
                "grant_sha256": grant_sha256,
            }
        )
    ).hexdigest()


def _seal_tail_accounting(
    draft: SessionRecord,
    seal_accounting: Callable[[SessionRecord, Mapping[str, int]], SessionRecord],
    budget: EvidenceReadBudget,
) -> SessionRecord:
    accounting = {"calls": budget.calls, "deadline_at_ms": budget.wall_deadline_ms}
    sealed = seal_accounting(draft, dict(accounting))
    if not isinstance(sealed, SessionRecord):
        raise ReviewInputError(
            "activation accounting callback returned invalid authority"
        )
    _facade().SessionRecord.from_dict(sealed.to_dict())
    root = cast(Mapping[str, Any], sealed.assessment_queue)
    if (
        _tail_record_shape(sealed) != _tail_record_shape(draft)
        or root["active_operation"]["read_accounting"] != accounting
    ):
        raise ReviewInputError(
            "activation accounting callback changed sealed authority"
        )
    return sealed


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
