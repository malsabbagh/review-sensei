"""Session ledger subpackage module."""

from __future__ import annotations

import hashlib
import json
import ntpath
import os
import re
import stat
import tempfile
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Mapping, Sequence, cast

from ..bounded_evidence import (
    INLINE_ENCODING,
    MAX_PART_BYTES,
    MAX_PART_READS,
    PARTITION_ENCODING,
    ActivationTailPlan,
    AuthenticatedPart,
    EvidenceReadBudget,
    EvidenceTailTicket,
    NonResumableActivationError,
    TailDispatch,
    _operation_witness_matches,
    canonical_bytes,
    partition_evidence,
    read_inline_evidence,
    read_partitioned_evidence,
    stage_partitioned_evidence,
)
from ..convergence import (
    MAX_FAILED_ATTEMPTS,
)
from ..errors import ReviewInputError
from ..history_association import (
    HistoryAssociation,
    associate_history,
    read_associated_history,
)
from ..models import ReviewResult, ReviewTransaction
from .dispositions_and_queue import (
    _disposition_page_ids,
    _history_extra_ids,
    _history_legacy_write_guard,
    _history_preserve_sources,
    _remember_disposition_pages,
    _seal_tail_accounting,
    _tail_attempt_scope,
    _tail_operation_binding,
    _tail_part_ids,
    _tail_plan_scope,
    _validate_queue_retention,
    _validate_tail_draft,
    authenticated_snapshot_preview_parts,
    read_session_assessment_queue,
    read_session_dispositions,
)
from .record import (
    SessionIdentity,
    SessionRecord,
    _safe_ledger_name,
    read_session_baseline,
)
from .serialization import (
    DEFAULT_SESSION_TTL,
    MAX_GENERATION,
    MAX_SESSION_TTL,
    MIN_SESSION_TTL,
    SESSION_LEDGER_ENV,
    _facade,
    _format_datetime,
    _parse_aware_datetime,
    _require_bounded_int,
    migrate_session_document,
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


class LocalSessionLedger:
    """Filesystem ledger under an operator-supplied directory.

    This adapter assumes a single writer per repository/pull-request identity.
    Its atomic file replacement protects individual writes, but it does not
    claim inter-process locking; concurrent hosted jobs should use the
    GitHub-backed adapter instead, whose hosted checks are also best-effort
    unless the deployment serializes writers. Canonical content-addressed part
    bytes may be reused within this instance, but every use freshly checks local
    containment and inode metadata. Mutable roots and transactions are never
    cached. This is the same trusted local operator profile, not a filesystem
    adversary or distributed locking guarantee.

    Recovery from an expired session is explicit: ``reenroll`` is the only
    operation that may retire an expired record and its enrollment witness, and
    it refuses every other load status. No admission path re-creates a session
    that merely expired.
    """

    SINGLE_WRITER_PER_IDENTITY = True

    def __init__(
        self,
        root: Path,
        *,
        evidence_budget: EvidenceReadBudget | None = None,
        enable_partition_writes: bool = False,
        enable_history_graph: bool = False,
        enable_disposition_snapshot_writes: bool = False,
        enable_finding_lifecycle_writes: bool = False,
    ) -> None:
        if not isinstance(root, Path):
            raise ReviewInputError("session ledger root is invalid")
        self.root = root
        self._analysis_phases: Any | None = None
        self._metadata_phase_closed = False
        self.evidence_budget = evidence_budget or EvidenceReadBudget()
        self._explicit_evidence_budget = evidence_budget is not None
        self.enable_partition_writes = enable_partition_writes
        self.enable_history_graph = enable_history_graph
        self.enable_disposition_snapshot_writes = enable_disposition_snapshot_writes
        self.enable_finding_lifecycle_writes = enable_finding_lifecycle_writes
        self._history_documents: dict[str, bytes] = {}
        self._history_associations: dict[object, Any] = {}
        self._shared_control_budget = evidence_budget is not None
        self._activation_ticket: EvidenceTailTicket | None = None
        self._activation_identity: SessionIdentity | None = None
        self._tail_preparing = False
        self._part_documents: dict[
            tuple[SessionIdentity, str], tuple[tuple[int, ...], bytes]
        ] = {}

    def _control_accounting_enabled(self) -> bool:
        if self._metadata_phase_closed:
            raise ReviewInputError("analysis metadata phase is closed")
        return (
            self._shared_control_budget
            or self.enable_partition_writes
            or self.enable_disposition_snapshot_writes
            or self.enable_finding_lifecycle_writes
        )

    def _dispatch_evidence(self, label: str, *, fence: bool = False) -> None:
        if self._activation_ticket is not None:
            self._activation_ticket.consume(label, fence=fence)
        else:
            self.evidence_budget.consume(fence=fence)

    def _consume_control_io(
        self, *, fence: bool = False, label: str = "unplanned"
    ) -> None:
        if self._control_accounting_enabled():
            self._dispatch_evidence(label, fence=fence)

    def _observe_control_document(self, document: Mapping[str, object]) -> None:
        history = document.get("convergence_history")
        baseline = history.get("baseline") if isinstance(history, Mapping) else None
        if (
            "finding_lifecycle" in document
            or "assessment_queue" in document
            or "disposition_snapshot" in document
            or (
                isinstance(baseline, Mapping)
                and baseline.get("encoding") == PARTITION_ENCODING
            )
        ):
            self._shared_control_budget = True

    def _reserve_local_io(self, calls: int, *, label: str = "unplanned") -> None:
        """Charge bounded physical work, including mandatory durable cleanup.

        One durable file-write dispatch includes its mandatory sync/cleanup;
        charges are never refunded after a fault. Metadata containment inspection
        is one bounded dispatch;
        enumeration and each enumerated stat are charged separately.
        """
        if not self._control_accounting_enabled():
            return
        if self._activation_ticket is None:
            self.evidence_budget.preflight(calls)
        for _ in range(calls):
            self._dispatch_evidence(label)

    @staticmethod
    def evidence_producer() -> str:
        return "local-ledger"

    def _history_load(
        self,
        identity: SessionIdentity,
        *,
        max_scan_pages: int | None,
        now: datetime | None,
    ) -> tuple[SessionRecord | None, object]:
        if max_scan_pages is not None:
            raise ReviewInputError(
                "local history reader does not accept remote scan scope"
            )
        # Read-only authority may outlive execution deadlines; it never admits a mutation.
        document = self._read_document(self._path(identity), fence=True)
        if document is None:
            raise ReviewInputError("history current root is missing")
        record = _facade().SessionRecord.from_dict(document)
        if (record.repository, record.repository_id, record.pull_request) != (
            identity.repository,
            identity.repository_id,
            identity.pull_request,
        ):
            raise ReviewInputError("history root identity differs")
        read_session_baseline(self, record)
        read_session_dispositions(self, record)
        return record, read_session_assessment_queue(self, record)

    @staticmethod
    def _history_head(identity: SessionIdentity, binding: Mapping[str, object]) -> None:
        # Local caller supplies the trusted immutable Git snapshot context.
        if (
            binding.get("repository") != identity.repository
            or binding.get("pull_request") != identity.pull_request
        ):
            raise ReviewInputError("history trusted local snapshot differs")

    def associate_assessment_history(
        self,
        identity: SessionIdentity,
        *,
        expected_binding: Mapping[str, object],
        expected_root_sha256: str,
        expected_generation: int,
        now: datetime | None = None,
    ) -> HistoryAssociation:
        return associate_history(
            self,
            identity,
            expected_binding=expected_binding,
            expected_root_sha256=expected_root_sha256,
            expected_generation=expected_generation,
            now=now,
        )

    def read_associated_history(
        self,
        proof: HistoryAssociation,
        *,
        source_digest: str,
        operation_id: str,
        now: datetime | None = None,
    ) -> object:
        return read_associated_history(
            self, proof, source_digest=source_digest, operation_id=operation_id, now=now
        )

    def snapshot_preview_parts(
        self, identity: SessionIdentity, record: SessionRecord
    ) -> dict[str, AuthenticatedPart] | None:
        """Authenticate only cached bytes; never stat/open or mutate this ledger."""

        def cached(storage_id: str) -> AuthenticatedPart | None:
            entry = self._part_documents.get((identity, storage_id))
            if entry is None:
                return None
            try:
                raw = entry[1]
                if (
                    len(raw) > MAX_PART_BYTES
                    or hashlib.sha256(raw).hexdigest() != storage_id
                ):
                    raise ValueError("invalid cached bytes")
                doc = json.loads(raw)
                if canonical_bytes(doc) != raw:
                    raise ValueError("noncanonical cached bytes")
            except (ValueError, UnicodeError) as exc:
                raise ReviewInputError("cached partition JSON is invalid") from exc
            return AuthenticatedPart(doc, self.evidence_producer())

        return authenticated_snapshot_preview_parts(
            identity, record, producer=self.evidence_producer(), cached_part=cached
        )

    def hydrate_snapshot_preview(
        self, identity: SessionIdentity, record: SessionRecord
    ) -> None:
        """Explicit normal read phase: authenticate full graph and charge physical I/O."""
        if (record.repository, record.pull_request, record.repository_id) != (
            identity.repository,
            identity.pull_request,
            identity.repository_id,
        ):
            raise ReviewInputError("snapshot preview identity does not match")
        read_session_dispositions(self, record)

    def _part_directory(
        self,
        identity: SessionIdentity,
        *,
        storage_id: str | None = None,
        inspection_charged: bool = False,
    ) -> Path:
        if (
            self._activation_ticket is not None
            and identity != self._activation_identity
        ):
            raise ReviewInputError("activation part identity changed")
        if not inspection_charged:
            self._dispatch_evidence(f"part:{storage_id}:directory")
        root = self.root.resolve()
        directory = (
            self.root
            / ".evidence"
            / _safe_ledger_name(identity.repository)
            / str(identity.pull_request)
        )
        for path in (self.root, self.root / ".evidence", directory.parent, directory):
            if path.is_symlink():
                raise ReviewInputError("partition directory must not be a symlink")
        resolved = directory.resolve()
        if root not in resolved.parents or (
            resolved.exists() and not resolved.is_dir()
        ):
            raise ReviewInputError("partition directory is outside ledger root")
        return resolved

    @staticmethod
    def _part_observation(value: os.stat_result) -> tuple[int, ...]:
        if not stat.S_ISREG(value.st_mode):
            raise ReviewInputError("local partition must be a regular file")
        return (
            value.st_dev,
            value.st_ino,
            value.st_mode,
            value.st_size,
            value.st_mtime_ns,
            value.st_ctime_ns,
        )

    def _read_part(
        self, identity: SessionIdentity, storage_id: str
    ) -> AuthenticatedPart:
        if not re.fullmatch(r"[a-f0-9]{64}", storage_id):
            raise ReviewInputError("local partition identity is invalid")
        key = (identity, storage_id)
        cached = self._part_documents.get(key)
        # Sealed activation plans retain their original exact dispatch labels
        # and liability. This optimization never discounts or rewrites a tail.
        if (
            cached is not None
            # Windows Python 3.11 exposes creation time as st_ctime. It cannot
            # authenticate a cache hit after a same-size edit restoring mtime.
            and _facade().os.name != "nt"
            and _facade().sys.platform != "win32"
            and self._activation_ticket is None
            and not self._tail_preparing
        ):
            self._dispatch_evidence(f"part:{storage_id}:cached-observation")
            path = (
                self._part_directory(
                    identity, storage_id=storage_id, inspection_charged=True
                )
                / storage_id
            )
            try:
                observation = self._part_observation(path.stat(follow_symlinks=False))
            except OSError as exc:
                raise ReviewInputError("local partition is missing or invalid") from exc
            if observation == cached[0]:
                self.evidence_budget.check()
                # Return a fresh document, never a mutable cached authority object.
                return AuthenticatedPart(
                    json.loads(cached[1]), self.evidence_producer()
                )
            # Metadata changed: the old proof grants nothing. Read, hash and
            # authenticate the current inode through the ordinary cold path.
            del self._part_documents[key]
        self._dispatch_evidence(f"part:{storage_id}:resolve")
        # The opt-in snapshot batch combines resolution and containment in
        # _part_directory's one bounded filesystem inspection. Ordinary reads
        # and sealed tails retain their existing three dispatches and liability.
        path = (
            self._part_directory(
                identity,
                storage_id=storage_id,
                inspection_charged=(
                    self.enable_disposition_snapshot_writes
                    and self._activation_ticket is None
                    and not self._tail_preparing
                ),
            )
            / storage_id
        )
        self._dispatch_evidence(f"part:{storage_id}:read")
        if path.is_symlink():
            raise ReviewInputError("local partition must not be a symlink")
        try:
            named_before = self._part_observation(path.stat(follow_symlinks=False))
            with path.open("rb") as handle:
                before = self._part_observation(_facade().os.fstat(handle.fileno()))
                raw = handle.read(MAX_PART_BYTES + 1)
                after = self._part_observation(_facade().os.fstat(handle.fileno()))
                current = self._part_observation(path.stat(follow_symlinks=False))
            # CPython 3.12 Windows fstat exposes change time, while pathname
            # stat preserves creation time in st_ctime. Compare complete
            # observations within each API; bridge them through common file
            # identity/mode/size/mtime fields. This never permits a cache hit
            # on Windows: every read still authenticates the complete bytes.
            same_file = (
                after[:-1] == current[:-1]
                if _facade().os.name == "nt" or _facade().sys.platform == "win32"
                else after == current
            )
            if (
                before != after
                or named_before != current
                or not same_file
                or len(raw) > MAX_PART_BYTES
                or hashlib.sha256(raw).hexdigest() != storage_id
            ):
                raise ValueError("invalid part")
            document = json.loads(raw)
            if canonical_bytes(document) != raw:
                raise ValueError("noncanonical part")
        except (OSError, ValueError, UnicodeError) as exc:
            raise ReviewInputError("local partition is missing or invalid") from exc
        self.evidence_budget.check()
        if key not in self._part_documents and (
            len(self._part_documents) >= MAX_PART_READS
            or sum(len(item[1]) for item in self._part_documents.values()) + len(raw)
            > MAX_PART_READS * MAX_PART_BYTES
        ):
            raise ReviewInputError("local partition cache exceeds finite capacity")
        self._part_documents[key] = (current, raw)
        return AuthenticatedPart(document, self.evidence_producer())

    def read_evidence(
        self,
        identity: SessionIdentity,
        manifest: dict[str, object],
        *,
        expected_binding: Mapping[str, object],
    ) -> object:
        if (
            expected_binding.get("repository") != identity.repository
            or expected_binding.get("pull_request") != identity.pull_request
            or expected_binding.get("repository_id") != identity.repository_id
            or expected_binding.get("producer") != self.evidence_producer()
        ):
            raise ReviewInputError("local partition binding does not match")
        if isinstance(manifest, dict) and manifest.get("encoding") == INLINE_ENCODING:
            return read_inline_evidence(manifest, expected_binding=expected_binding)
        return read_partitioned_evidence(
            manifest,
            reader=lambda storage_id: self._read_part(identity, storage_id),
            expected_binding=expected_binding,
            budget=self.evidence_budget,
        )

    def _retained_evidence_parts(
        self, identity: SessionIdentity
    ) -> tuple[Path, dict[str, int]]:
        directory = self._part_directory(identity)
        self._reserve_local_io(2)  # directory creation and bounded enumeration
        directory.mkdir(parents=True, exist_ok=True)
        sizes: dict[str, int] = {}
        with _facade().os.scandir(directory) as entries:
            for entry in entries:
                self.evidence_budget.consume()  # metadata/stat per retained entry
                if (
                    len(sizes) >= _facade().MAX_STORED_PARTS
                    or entry.is_symlink()
                    or not entry.is_file()
                    or not re.fullmatch(
                        r"(?:[a-f0-9]{64}|\.staging-[A-Za-z0-9_-]{1,64})", entry.name
                    )
                ):
                    raise ReviewInputError(
                        "partition retention scan exceeded finite bounds"
                    )
                sizes[entry.name] = entry.stat().st_size
        if sum(sizes.values()) > _facade().MAX_STORED_PART_BYTES:
            raise ReviewInputError("partition retention byte capacity exceeded")
        return directory, sizes

    def _write_evidence_part(
        self, directory: Path, sizes: dict[str, int], part: dict[str, object]
    ) -> str:
        raw = canonical_bytes(part)
        storage_id = hashlib.sha256(raw).hexdigest()
        if storage_id not in sizes:
            if (
                len(sizes) >= _facade().MAX_STORED_PARTS
                or sum(sizes.values()) + len(raw) > _facade().MAX_STORED_PART_BYTES
            ):
                raise ReviewInputError("partition retention capacity exceeded")
            # One durable immutable write includes temp write, mandatory
            # sync and cleanup. Charge before any physical write.
            self._reserve_local_io(1)
            path = directory / storage_id
            # Install a complete fsynced inode atomically without replacing
            # an existing immutable object. A crash leaves only .staging
            # debris charged to retention, never referenced as authority.
            temporary = tempfile.NamedTemporaryFile(
                dir=directory, prefix=".staging-", delete=False
            )
            try:
                temporary.write(raw)
                temporary.flush()
                _facade().os.fsync(temporary.fileno())
                temporary.close()
                self.evidence_budget.check()
                try:
                    _facade().os.link(temporary.name, path)
                except FileExistsError:
                    pass
                if _facade().os.name != "nt":
                    fd = _facade().os.open(directory, _facade().os.O_RDONLY)
                    try:
                        _facade().os.fsync(fd)
                    finally:
                        _facade().os.close(fd)
            finally:
                temporary.close()
                _facade().os.unlink(temporary.name)
            sizes[storage_id] = len(raw)
        return storage_id

    @property
    def supports_paged_disposition_snapshot_writes(self) -> bool:
        # Reader-first rollout: the batch implementation is exercised explicitly
        # in qualification, while existing callers retain their v1 writer until
        # complete platform/lifecycle qualification authorizes paged activation.
        return False

    def stage_disposition_snapshot_batch(
        self,
        identity: SessionIdentity,
        *,
        record: SessionRecord,
        binding: dict[str, object],
        pages: Sequence[Mapping[str, Any]],
        values: tuple[Mapping[str, object], ...],
        result_digest: str,
        max_manifest_bytes: int,
    ) -> dict[str, object]:
        """Stage one preflighted local batch, then authenticate its whole graph.

        Content hashes fix every local reference before physical writes. One
        retention census includes unknown/staging debris; one shared budget
        covers all immutable writes, a cold full readback on every platform,
        and the existing sixteen-call root/CAS tail. No receipt discounts old
        charges and no earlier immutable evidence is removed.
        """
        from ..disposition_snapshot import (
            prepare_local_paged_snapshot,
            read_paged_snapshot,
        )

        if not self.enable_disposition_snapshot_writes:
            raise ReviewInputError("disposition snapshot writer is disabled")
        if (
            binding.get("repository") != identity.repository
            or binding.get("pull_request") != identity.pull_request
            or binding.get("repository_id") != identity.repository_id
            or binding.get("producer") != self.evidence_producer()
            or binding.get("purpose") != "dispositions"
        ):
            raise ReviewInputError("local disposition batch binding does not match")
        prepared = prepare_local_paged_snapshot(
            binding=binding,
            pages=pages,
            values=values,
            result_digest=result_digest,
            max_manifest_bytes=max_manifest_bytes,
            allow_packed_index=getattr(record, "finding_lifecycle", None) is not None,
        )
        root = {
            "schema_version": "2.0",
            "result_digest": result_digest,
            "state_manifest": prepared.manifest,
        }
        cache = getattr(self, "_disposition_page_cache", {})
        cache_key = hashlib.sha256(canonical_bytes(root)).hexdigest()
        if not isinstance(cache, dict) or (
            cache_key not in cache and len(cache) >= MAX_PART_READS
        ):
            raise ReviewInputError("disposition page proof cache exceeds finite bound")
        future = record.evolve(
            generation=cast(int, binding["generation"]),
            dispositions=(),
            disposition_snapshot=root,
        )
        if not self._tail_preparing:
            _history_legacy_write_guard(self, record)
        history_ids = _history_extra_ids(self, record)
        page_ids = tuple(
            ref["storage_id"]
            for manifest in prepared.read_manifests[:-1]
            if manifest["encoding"] == PARTITION_ENCODING
            for ref in manifest["parts"]
        )
        activation_ids = _tail_part_ids(
            future, history_ids=history_ids, disposition_page_ids=page_ids
        )
        # The complete index/root capacity is now fixed. Discovery cannot leave
        # new immutable parts, even if a bounded census or funding check fails.
        directory, sizes = self._retained_evidence_parts(identity)
        missing = {
            key: part for key, part in prepared.parts.items() if key not in sizes
        }
        if (
            len(sizes) + len(missing) > _facade().MAX_STORED_PARTS
            or sum(sizes.values())
            + sum(len(canonical_bytes(part)) for part in missing.values())
            > _facade().MAX_STORED_PART_BYTES
        ):
            raise ReviewInputError(
                "partition whole retention capacity exceeded before staging"
            )
        read_parts = sum(
            len(manifest["parts"])
            for manifest in prepared.read_manifests
            if manifest["encoding"] == PARTITION_ENCODING
        )
        # Local replace independently revalidates the graph before activation.
        # Include that traversal plus its root control work, with cold Windows
        # reads; the existing minimum also reserves other bounded root work.
        cold_read_calls = 3 if self._tail_preparing else 2
        activation_reads = sum(
            cold_read_calls
            if _facade().os.name == "nt"
            or _facade().sys.platform == "win32"
            or self._tail_preparing
            or (
                (identity, part_id) not in self._part_documents
                and part_id not in prepared.parts
            )
            else 1
            for part_id in activation_ids
        )
        tail_calls = max(16, activation_reads + 6)
        self.evidence_budget.preflight(
            len(missing) + cold_read_calls * read_parts + tail_calls
        )
        for part in prepared.parts.values():
            self._write_evidence_part(directory, sizes, part)
        document = self.read_evidence(
            identity, prepared.manifest, expected_binding=binding
        )
        restored = read_paged_snapshot(
            document,
            root={
                "schema_version": "2.0",
                "result_digest": result_digest,
                "state_manifest": prepared.manifest,
            },
            reader=self.read_evidence,
            identity=identity,
        )
        if restored != values:
            raise ReviewInputError("disposition snapshot readback differs")
        _remember_disposition_pages(self, root, document)
        return prepared.manifest

    def stage_evidence(
        self,
        identity: SessionIdentity,
        *,
        binding: dict[str, object],
        document: object,
        item_count: int,
        max_manifest_bytes: int,
    ) -> dict[str, object]:
        if (
            not self.enable_partition_writes
            and not (
                self.enable_disposition_snapshot_writes
                and binding.get("purpose") == "dispositions"
            )
            and not (
                self.enable_finding_lifecycle_writes
                and binding.get("purpose") == "finding-lifecycle"
            )
        ):
            raise ReviewInputError(
                "partition writers require explicit reader-first enablement"
            )
        if (
            binding.get("repository") != identity.repository
            or binding.get("pull_request") != identity.pull_request
            or binding.get("repository_id") != identity.repository_id
            or binding.get("producer") != self.evidence_producer()
        ):
            raise ReviewInputError("local partition binding does not match")
        if binding.get("purpose") == "finding-lifecycle":
            from ..bounded_evidence import inline_manifest

            inlined = inline_manifest(document, binding=binding, item_count=item_count)
            if (
                inlined is not None
                and len(canonical_bytes(inlined)) <= max_manifest_bytes
            ):
                return inlined
        directory, sizes = self._retained_evidence_parts(identity)
        prospective_parts = partition_evidence(
            document, binding=binding, item_count=item_count
        )
        # Physical local writes include durable sync/cleanup; reads include
        # containment and object inspection. Reserve later root/fence work too.
        if not self._tail_preparing:
            self.evidence_budget.preflight(8 * len(prospective_parts) + 16)
        missing_sizes = [
            len(canonical_bytes(part))
            for part in prospective_parts
            if hashlib.sha256(canonical_bytes(part)).hexdigest() not in sizes
        ]
        if (
            len(sizes) + len(missing_sizes) > _facade().MAX_STORED_PARTS
            or sum(sizes.values()) + sum(missing_sizes)
            > _facade().MAX_STORED_PART_BYTES
        ):
            raise ReviewInputError(
                "partition whole retention capacity exceeded before staging"
            )

        return stage_partitioned_evidence(
            document,
            binding=binding,
            item_count=item_count,
            max_manifest_bytes=max_manifest_bytes,
            writer=lambda part: self._write_evidence_part(directory, sizes, part),
            reader=lambda storage_id: self._read_part(identity, storage_id),
            budget=self.evidence_budget,
            preflight_calls=(len(missing_sizes) + 3 * len(prospective_parts))
            if self._tail_preparing
            else None,
        )

    def _path(self, identity: SessionIdentity) -> Path:
        return (
            self.root
            / _safe_ledger_name(identity.repository)
            / f"{identity.pull_request}.json"
        )

    def _enrollment_path(self, identity: SessionIdentity) -> Path:
        """Independent local witness that this identity was initialized once."""

        digest = hashlib.sha256(
            f"reviewsensei-session-v1\0{identity.repository}\0{identity.pull_request}".encode(
                "utf-8"
            )
        ).hexdigest()
        # Keep the witness outside the mutable identity directory. Deleting
        # ``<repository>/<pr>.json`` (or that whole directory) must not turn
        # an established local session into a fresh enrollment.
        return self.root / ".enrollments" / f"{digest}.v1"

    def _enrollment_directory(self) -> Path:
        """Return the witness directory after containment and symlink checks.

        The witness is read on every load and written on every enrollment, so
        it gets the same discipline as the record path: a pre-existing symlink
        or a directory that resolves outside the operator-supplied root must
        never let that read or write escape the ledger.
        """

        self._consume_control_io()
        root = self.root.resolve()
        directory = self.root / ".enrollments"
        if directory.is_symlink():
            raise ReviewInputError("session enrollment directory is invalid")
        resolved = directory.resolve()
        if resolved != root and root not in resolved.parents:
            raise ReviewInputError(
                "session enrollment directory is outside the ledger root"
            )
        if resolved.exists() and not resolved.is_dir():
            raise ReviewInputError("session enrollment directory is invalid")
        return resolved

    def _validated_enrollment_path(self, identity: SessionIdentity) -> Path:
        """Return the witness path after rejecting symlinks and non-files."""

        path = self._enrollment_directory() / self._enrollment_path(identity).name
        self._consume_control_io()
        if path.is_symlink():
            raise ReviewInputError("session enrollment witness is invalid")
        if path.exists() and not path.is_file():
            raise ReviewInputError("session enrollment witness is invalid")
        return path

    @staticmethod
    def _enrollment_witness(identity: SessionIdentity) -> bytes:
        return (
            hashlib.sha256(
                f"reviewsensei-session-v1\0{identity.repository}\0{identity.pull_request}".encode(
                    "utf-8"
                )
            ).hexdigest()
            + "\n"
        ).encode("ascii")

    def _has_enrollment_witness(self, identity: SessionIdentity) -> bool:
        path = self._validated_enrollment_path(identity)
        self._consume_control_io()
        try:
            with path.open("rb") as handle:
                raw = handle.read(66)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise ReviewInputError(
                "session enrollment witness could not be read"
            ) from exc
        if self._control_accounting_enabled():
            self.evidence_budget.check()
        if raw != self._enrollment_witness(identity):
            raise ReviewInputError("session enrollment witness is invalid")
        return True

    def reenroll(
        self,
        identity: SessionIdentity,
        *,
        now: datetime | None = None,
    ) -> SessionRecord:
        """Recover this identity from an expired or witness-only session.

        Authenticated recovery covers exactly two states: a record that expired,
        and the enrollment witness without a record, which is the deleted-record
        state the witness exists to detect. Any other status -- a live session,
        an ambiguous marker, or a record that is present but unreadable -- needs
        investigation rather than a reset, and resetting one would trade a
        recoverable problem for a fresh session budget. The witness is removed
        first so an interrupted recovery leaves a loadable expired record
        instead of a witness with no record.
        """

        # An expired load deliberately withholds the record, so recovery keys
        # off the status and the on-disk record rather than off a record this
        # adapter refuses to hand back.
        loaded = self.load(identity, now=now)
        witness_only = (
            loaded.status == "integrity-failed" and not self._path(identity).exists()
        )
        if loaded.status != "expired" and not witness_only:
            raise ReviewInputError(
                "only an expired or witness-only session can be re-enrolled"
            )
        expired_document = self._read_document(self._path(identity))
        if expired_document is not None and "quarantine_lineage" in expired_document:
            raise ReviewInputError(
                "quarantine lineage requires retained authority and cannot be re-enrolled"
            )
        if expired_document is not None and "assessment_queue" in expired_document:
            raise ReviewInputError(
                "assessment queue requires retained tombstone authority before re-enrollment"
            )
        witness = self._validated_enrollment_path(identity)
        self._reserve_local_io(2)  # explicit witness and root retirement
        try:
            witness.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise ReviewInputError(
                "session enrollment witness could not be retired"
            ) from exc
        try:
            self._path(identity).unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise ReviewInputError(
                "expired session record could not be retired"
            ) from exc
        return self.initialize(identity, now=now)

    def _create_enrollment_witness(self, identity: SessionIdentity) -> None:
        path = self._validated_enrollment_path(identity)
        self._reserve_local_io(1)  # durable enrollment write including sync
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with path.open("xb") as handle:
                handle.write(self._enrollment_witness(identity))
                handle.flush()
                _facade().os.fsync(handle.fileno())
            if _facade().os.name != "nt":
                directory_fd = _facade().os.open(path.parent, _facade().os.O_RDONLY)
                try:
                    _facade().os.fsync(directory_fd)
                finally:
                    _facade().os.close(directory_fd)
        except FileExistsError as exc:
            if self._path(identity).exists():
                raise ReviewInputError(
                    "session already exists (concurrent initialization)"
                ) from exc
            # The witness is present but no record exists yet: another
            # initializer won the race before writing its record, or the
            # record was deleted after enrollment. Fail closed either way.
            raise ReviewInputError(
                "session enrollment witness already exists without a session "
                "record; concurrent initialization may be in progress"
            ) from exc
        except OSError as exc:
            raise ReviewInputError(
                "session enrollment witness could not be written"
            ) from exc

    def _read_document(
        self, path: Path, *, fence: bool = False, tail_label: str = "unplanned"
    ) -> Mapping[str, object] | None:
        accounted = self._control_accounting_enabled()
        if self._activation_ticket is not None and (
            self._activation_identity is None
            or path != self._path(self._activation_identity)
        ):
            raise ReviewInputError("activation root path changed")
        self._consume_control_io(fence=fence, label=tail_label)
        try:
            with path.open("rb") as handle:
                raw = handle.read(_facade().MAX_SESSION_RECORD_BYTES + 1)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ReviewInputError("session ledger could not be read") from exc
        if accounted:
            self.evidence_budget.check()
        if len(raw) > _facade().MAX_SESSION_RECORD_BYTES:
            raise ReviewInputError("session record exceeds the configured size limit")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise ReviewInputError("session record was not valid JSON") from exc
        if not isinstance(payload, dict):
            raise ReviewInputError("session record is invalid")
        self._observe_control_document(payload)
        if not accounted and self._control_accounting_enabled():
            # First richer-root read is retroactively charged before exposing
            # authority. Default inline-only callers retain legacy behavior.
            self._consume_control_io(fence=fence, label=tail_label)
        return payload

    def _write(
        self,
        identity: SessionIdentity,
        record: SessionRecord,
        *,
        exclusive: bool = False,
    ) -> None:
        self._observe_control_document(record.to_dict())
        if self._activation_ticket is not None and (
            identity != self._activation_identity
            or record.record_sha256 != self._activation_ticket._root_sha256
        ):
            raise ReviewInputError("activation root differs from sealed authority")
        path = self._path(identity)
        # One durable temporary-write dispatch includes directory creation,
        # file sync and unconditional cleanup. Activation is a separate fence.
        self._reserve_local_io(1, label="root:write")
        path.parent.mkdir(parents=True, exist_ok=True)
        encoded = json.dumps(
            record.to_dict(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        if len(encoded) > _facade().MAX_SESSION_RECORD_BYTES:
            raise ReviewInputError("session record exceeds the configured size limit")
        handle = tempfile.NamedTemporaryFile(
            mode="wb",
            delete=False,
            dir=path.parent,
            prefix=f".{identity.pull_request}.",
            suffix=".tmp",
        )
        installed = False
        temporary_removed = False
        handle_closed = False
        try:
            handle.write(encoded)
            handle.flush()
            _facade().os.fsync(handle.fileno())
            handle.close()
            handle_closed = True
            # Deadline/count is checked again immediately before authority
            # activation, after serialization, temp write and file sync.
            self._consume_control_io(fence=True, label="root:activate")
            if exclusive:
                # Link a fully fsynced temporary file into place without
                # replacing an existing destination. This is the filesystem
                # equivalent of O_CREAT|O_EXCL for initialization.
                _facade().os.link(handle.name, path)
                installed = True
                _facade().os.unlink(handle.name)
                temporary_removed = True
            else:
                _facade().os.replace(handle.name, path)
                installed = True
            if _facade().os.name != "nt":
                directory_fd = _facade().os.open(path.parent, _facade().os.O_RDONLY)
                try:
                    _facade().os.fsync(directory_fd)
                finally:
                    _facade().os.close(directory_fd)
            if self._control_accounting_enabled():
                self.evidence_budget.check()
        except (OSError, ReviewInputError) as exc:
            if not handle_closed:
                try:
                    handle.close()
                except (OSError, ValueError):
                    pass
            if not installed and not temporary_removed:
                try:
                    _facade().os.unlink(handle.name)
                except OSError:
                    pass
            if exclusive and isinstance(exc, FileExistsError):
                raise ReviewInputError(
                    "session already exists (concurrent initialization)"
                ) from exc
            if isinstance(exc, ReviewInputError):
                raise
            if installed:
                raise ReviewInputError(
                    "session ledger replaced but directory sync failed"
                ) from exc
            raise ReviewInputError("session ledger could not be written") from exc

    def _checkpoint_result_path(
        self, identity: SessionIdentity, transaction: ReviewTransaction | None = None
    ) -> Path:
        if transaction is not None and transaction.result_sha256 is not None:
            return (
                self.root
                / ".checkpoints"
                / _safe_ledger_name(identity.repository)
                / f"pr-{identity.pull_request}"
                / f"{transaction.transaction_id}-{transaction.result_sha256}.json"
            )
        return (
            self.root
            / ".checkpoints"
            / _safe_ledger_name(identity.repository)
            / f"pr-{identity.pull_request}.json"
        )

    def _retain_exact_checkpoint(
        self, identity: SessionIdentity, result: ReviewResult, encoded: bytes
    ) -> None:
        transaction = result.transaction
        if transaction is None or transaction.result_sha256 != result.content_digest():
            raise ReviewInputError("exact checkpoint lacks bound content")
        exact = self._checkpoint_result_path(identity, transaction)
        exact.parent.mkdir(parents=True, exist_ok=True)
        if exact.exists():
            prior = ReviewResult.from_dict(self._read_checkpoint_document(exact))
            if (
                prior.content_digest() != result.content_digest()
                or prior.transaction is None
                or not prior.transaction.logical_identity_matches(transaction)
            ):
                raise ReviewInputError("retained exact checkpoint differs")
            return
        temporary = exact.with_suffix(".tmp")
        temporary.write_bytes(encoded)
        _facade().os.replace(temporary, exact)
        if exact.read_bytes() != encoded:
            raise OSError("exact checkpoint readback differs")

    @staticmethod
    def _read_checkpoint_document(path: Path) -> Mapping[str, object]:
        from ..validation import DEFAULT_REVIEW_LIMITS

        with path.open("rb") as stream:
            payload = stream.read(DEFAULT_REVIEW_LIMITS.max_result_bytes + 1)
        if len(payload) > DEFAULT_REVIEW_LIMITS.max_result_bytes:
            raise ReviewInputError("retained checkpoint exceeds bounded result size")
        document = json.loads(payload)
        if not isinstance(document, dict):
            raise ReviewInputError("retained checkpoint is not an object")
        return document

    def retain_checkpoint_result(self, result: ReviewResult) -> None:
        tx = result.transaction
        if tx is None:
            return
        identity = SessionIdentity(
            repository=tx.repository, pull_request=tx.pull_request
        )
        target = self._checkpoint_result_path(identity)
        temp_path = target.with_suffix(".tmp")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            # Upgrade the legacy latest-only layout BEFORE it can be replaced.
            # Validate its identity and content; corruption preserves the file
            # and refuses instead of destroying the only parent authority.
            if target.exists():
                previous = ReviewResult.from_dict(
                    self._read_checkpoint_document(target)
                )
                previous_tx = previous.transaction
                if (
                    previous_tx is None
                    or previous_tx.repository != tx.repository
                    or previous_tx.pull_request != tx.pull_request
                ):
                    raise ReviewInputError(
                        "retained parent checkpoint identity differs"
                    )
                previous_bytes = json.dumps(
                    previous.to_dict(), sort_keys=True, separators=(",", ":")
                ).encode("utf-8")
                self._retain_exact_checkpoint(identity, previous, previous_bytes)
            encoded = json.dumps(
                result.to_dict(), sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            self._retain_exact_checkpoint(identity, result, encoded)
            temp_path.write_bytes(encoded)
            _facade().os.replace(temp_path, target)
            if target.read_bytes() != encoded:
                raise OSError("retained checkpoint result readback mismatch")
        except (OSError, ValueError, ReviewInputError) as exc:
            try:
                if temp_path.exists():
                    temp_path.unlink()
            except OSError:
                pass
            raise ReviewInputError(
                "local checkpoint result retention failed; prior evidence preserved"
            ) from exc

    def load_retained_checkpoint_result(
        self,
        identity: SessionIdentity,
        *,
        transaction: ReviewTransaction | None = None,
        head_sha: str | None = None,
    ) -> ReviewResult | None:
        exact = self._checkpoint_result_path(identity, transaction)
        target = exact if exact.is_file() else self._checkpoint_result_path(identity)
        try:
            if not target.is_file():
                return None
            loaded_result = ReviewResult.from_dict(
                self._read_checkpoint_document(target)
            )
        except (OSError, ValueError, TypeError, ReviewInputError):
            return None
        if loaded_result.transaction is None:
            return None
        if (
            loaded_result.transaction.repository != identity.repository
            or loaded_result.transaction.pull_request != identity.pull_request
        ):
            return None
        if transaction is not None and transaction.result_sha256 is not None:
            if loaded_result.transaction.head_sha != transaction.head_sha:
                return None
        if head_sha is not None and loaded_result.transaction.head_sha != head_sha:
            return None
        return loaded_result

    def load(
        self, identity: SessionIdentity, *, now: datetime | None = None
    ) -> SessionLoadResult:
        try:
            document = self._read_document(self._path(identity))
            if document is None:
                if self._has_enrollment_witness(identity):
                    return SessionLoadResult(
                        status="integrity-failed",
                        detail="session record is missing after enrollment",
                    )
                return SessionLoadResult(status="missing")
            if document.get("schema_version") == "0.1":
                migrated = migrate_session_document(document)
                created_at_value = migrated.get("created_at")
                if not isinstance(created_at_value, str) or not created_at_value:
                    raise ReviewInputError("legacy session record requires created_at")
                created_at = created_at_value
                created_time = _parse_aware_datetime(created_at, label="created_at")
                updated_at_value = migrated.get("updated_at")
                if not isinstance(updated_at_value, str) or not updated_at_value:
                    raise ReviewInputError("legacy session record requires updated_at")
                updated_time = _parse_aware_datetime(
                    updated_at_value, label="updated_at"
                )
                if updated_time < created_time:
                    raise ReviewInputError(
                        "legacy session updated_at precedes created_at"
                    )
                expires_value = migrated.get("expires_at")
                if expires_value is None:
                    expires_at = created_time + DEFAULT_SESSION_TTL
                else:
                    parsed_expires_at = _parse_aware_datetime(
                        expires_value, label="expires_at"
                    )
                    current = _facade()._aware_now(now)
                    if parsed_expires_at <= current:
                        raise ReviewInputError(
                            "legacy session expires_at is already expired"
                        )
                    maximum_expiry = created_time + MAX_SESSION_TTL
                    minimum_expiry = max(
                        created_time + MIN_SESSION_TTL,
                        current + MIN_SESSION_TTL,
                    )
                    if maximum_expiry < minimum_expiry:
                        raise ReviewInputError(
                            "legacy session expiry cannot satisfy the configured bounds"
                        )
                    expires_at = min(parsed_expires_at, maximum_expiry)
                    expires_at = max(expires_at, minimum_expiry)
                migrated_record = _facade().SessionRecord._construct(
                    repository=identity.repository,
                    pull_request=identity.pull_request,
                    repository_id=identity.repository_id,
                    completed_initial_reviews=_require_bounded_int(
                        migrated["completed_initial_reviews"],
                        label="completed_initial_reviews",
                        minimum=0,
                        maximum=MAX_FAILED_ATTEMPTS,
                    ),
                    completed_verification_rounds=_require_bounded_int(
                        migrated["completed_verification_rounds"],
                        label="completed_verification_rounds",
                        minimum=0,
                        maximum=MAX_FAILED_ATTEMPTS,
                    ),
                    failed_attempts=_require_bounded_int(
                        migrated["failed_attempts"],
                        label="failed_attempts",
                        minimum=0,
                        maximum=MAX_FAILED_ATTEMPTS,
                    ),
                    generation=_require_bounded_int(
                        migrated["generation"],
                        label="generation",
                        minimum=0,
                        maximum=MAX_GENERATION,
                    ),
                    reservation_id=migrated.get("reservation_id"),  # type: ignore[arg-type]
                    reserved_slot=migrated.get("reserved_slot"),  # type: ignore[arg-type]
                    last_committed_reservation_id=migrated.get(
                        "last_committed_reservation_id"
                    ),  # type: ignore[arg-type]
                    created_at=_format_datetime(created_time),
                    updated_at=_format_datetime(updated_time),
                    expires_at=_format_datetime(expires_at),
                )
                if migrated_record.expired(now=now):
                    return SessionLoadResult(status="expired")
                return SessionLoadResult(status="migrated", record=migrated_record)
            record = _facade().SessionRecord.from_dict(document)
            read_session_baseline(self, record)
            read_session_dispositions(self, record)
            read_session_assessment_queue(self, record)
        except ReviewInputError:
            return SessionLoadResult(status="integrity-failed")
        if (
            identity.repository != record.repository
            or identity.pull_request != record.pull_request
        ):
            return SessionLoadResult(status="conflict")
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
        loaded = self.load(identity, now=now)
        if loaded.status in {"ok", "migrated"}:
            raise ReviewInputError("session already exists")
        if loaded.status in {"integrity-failed", "conflict", "expired"}:
            raise ReviewInputError(f"session ledger load failed: {loaded.status}")
        record = _facade().SessionRecord.create(
            identity, now=now, expires_at=expires_at
        )
        # Install this conservative, separate witness before the mutable
        # record. A crash after the witness but before record creation may
        # require recovery for a first enrollment, but it cannot reset an
        # established identity after its sole record is deleted.
        self._create_enrollment_witness(identity)
        self._write(identity, record, exclusive=loaded.status == "missing")
        return record

    def persist_migrated(
        self, identity: SessionIdentity, record: SessionRecord
    ) -> None:
        self._write(identity, record)

    def replace(
        self,
        identity: SessionIdentity,
        mutate: Callable[[SessionRecord], SessionRecord],
        *,
        now: datetime | None = None,
    ) -> SessionRecord:
        loaded = self.load(identity, now=now)
        if loaded.status == "migrated" and loaded.record is not None:
            self._write(identity, loaded.record)
            loaded = SessionLoadResult(status="ok", record=loaded.record)
        if loaded.status != "ok" or loaded.record is None:
            raise ReviewInputError("session record is missing")
        updated = mutate(loaded.record)
        _history_legacy_write_guard(self, loaded.record)
        _validate_queue_retention(loaded.record, updated)
        read_session_baseline(self, updated)
        read_session_dispositions(self, updated)
        read_session_assessment_queue(self, updated)
        _history_legacy_write_guard(self, updated)
        current_document = self._read_document(self._path(identity), fence=True)
        if current_document is None:
            raise ReviewInputError("session generation conflict before activation")
        current = _facade().SessionRecord.from_dict(current_document)
        if (
            current.generation != loaded.record.generation
            or current.record_sha256 != loaded.record.record_sha256
        ):
            raise ReviewInputError("session generation conflict before activation")
        self._write(identity, updated)
        persisted = self._read_document(self._path(identity), fence=True)
        if (
            persisted is None
            or _facade().SessionRecord.from_dict(persisted).record_sha256
            != updated.record_sha256
        ):
            raise ReviewInputError(
                "session activation readback is ambiguous or conflicting"
            )
        return updated

    def replace_finding_lifecycle_inline(
        self,
        identity: SessionIdentity,
        mutate: Callable[[SessionRecord], SessionRecord],
        *,
        record: SessionRecord,
    ) -> SessionRecord:
        """Commit a selected inline lifecycle with one fresh prewrite fence.

        The supplied record is only a prospective mutation input, not authority.
        Its exact digest/generation must match a freshly parsed on-disk root
        immediately before activation. This omits the redundant initial load,
        not the CAS fence, durable write, or final readback. The adapter retains
        its documented single-writer requirement and claims no distributed lock.
        """
        from ..finding_lifecycle_store import _inline_local_commit_calls

        if (
            type(self) is not LocalSessionLedger
            or not self.enable_finding_lifecycle_writes
            or type(record) is not _facade().SessionRecord
            or record.identity() != identity
            or _inline_local_commit_calls(self, record) is None
        ):
            raise ReviewInputError("local inline lifecycle commit is unsupported")
        updated = mutate(record)
        if (
            type(updated) is not _facade().SessionRecord
            or updated.finding_lifecycle is None
        ):
            raise ReviewInputError("local inline lifecycle mutation is invalid")
        manifest = updated.finding_lifecycle.get("manifest")
        if (
            not isinstance(manifest, Mapping)
            or manifest.get("encoding") != INLINE_ENCODING
        ):
            raise ReviewInputError(
                "local inline lifecycle mutation requires inline evidence"
            )
        before, after = record.to_dict(), updated.to_dict()
        for name in ("generation", "record_sha256", "updated_at", "finding_lifecycle"):
            before.pop(name, None)
            after.pop(name, None)
        if before != after or updated.generation != record.generation + 1:
            raise ReviewInputError(
                "local inline lifecycle mutation changed unrelated authority"
            )
        _history_legacy_write_guard(self, record)
        _validate_queue_retention(record, updated)
        _history_legacy_write_guard(self, updated)
        current_document = self._read_document(self._path(identity), fence=True)
        if current_document is None:
            raise ReviewInputError("session generation conflict before activation")
        current = _facade().SessionRecord.from_dict(current_document)
        if current.expired():
            raise ReviewInputError("session record is expired")
        if (
            current.generation != record.generation
            or current.record_sha256 != record.record_sha256
        ):
            raise ReviewInputError("session generation conflict before activation")
        self._write(identity, updated)
        persisted = self._read_document(self._path(identity), fence=True)
        if (
            persisted is None
            or _facade().SessionRecord.from_dict(persisted).record_sha256
            != updated.record_sha256
        ):
            raise ReviewInputError(
                "session activation readback is ambiguous or conflicting"
            )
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

    def reserve_for_tail(
        self,
        identity: SessionIdentity,
        *,
        operation_binding: Mapping[str, object],
        slot: str,
        reservation_id: str,
        expected_generation: int,
        head_sha: str | None = None,
        now: datetime | None = None,
        witness: object = None,
    ) -> SessionRecord:
        """Create the existing reservation and retain its live owned-readback proof.

        A restored budget is admitted only when ``witness`` is an OperationHandle
        whose binding is ``reservation_id``. A snapshot or digest is not that
        witness. Loaded or duplicate reservations cannot mint another attempt.
        """
        if (
            not self.enable_partition_writes
            or not self._explicit_evidence_budget
            or not isinstance(self.evidence_budget, EvidenceReadBudget)
        ):
            raise ReviewInputError(
                "prepaid activation writers or original budget are unavailable"
            )
        budget = self.evidence_budget
        scope = _tail_attempt_scope(identity, reservation_id, operation_binding)
        witnessed = _operation_witness_matches(witness, reservation_id)
        if (
            scope in budget._live_attempts
            or scope in budget._failed_attempts
            or (budget.restored and not witnessed)
        ):
            raise NonResumableActivationError(
                "original activation attempt cannot be restarted"
            )

        def admit(record: SessionRecord) -> SessionRecord:
            if (
                record.reservation_id is not None
                or record.last_committed_reservation_id == reservation_id
            ):
                raise NonResumableActivationError(
                    "loaded reservation is not a live original attempt proof"
                )
            return mutate_reserved(
                record,
                slot=slot,
                reservation_id=reservation_id,
                expected_generation=expected_generation,
                head_sha=head_sha,
                now=now,
            )

        try:
            reserved = self.replace(identity, admit, now=now)
            budget._remember_live_attempt(
                scope,
                reserved.record_sha256,
                owner=self,
                witness=witness,
                reservation_id=reservation_id,
            )
            return reserved
        except BaseException:
            budget._burn_live_attempt(scope)
            raise

    def replace_with_tail(
        self,
        identity: SessionIdentity,
        prepare: Callable[[SessionRecord], SessionRecord],
        *,
        operation_binding: Mapping[str, object],
        attempt_reservation_id: str,
        seal_accounting: Callable[[SessionRecord, Mapping[str, int]], SessionRecord],
        now: datetime | None = None,
        witness: object = None,
    ) -> SessionRecord:
        """Stage, prepay a sealed exact tail, then conditionally activate/read back.

        Every failure burns the live attempt. A missing live attempt or a
        restored budget is admitted only when ``witness`` is an OperationHandle
        whose binding is the attempt reservation. A snapshot or grant refuses.
        """
        if (
            not self.enable_partition_writes
            or not self._explicit_evidence_budget
            or not isinstance(self.evidence_budget, EvidenceReadBudget)
        ):
            raise ReviewInputError(
                "prepaid activation writers or original budget are unavailable"
            )
        budget = self.evidence_budget
        operation = _tail_operation_binding(operation_binding)
        scope = _tail_attempt_scope(identity, attempt_reservation_id, operation)
        witnessed = _operation_witness_matches(witness, attempt_reservation_id)
        if scope in budget._failed_attempts or (
            not witnessed
            and (
                budget.restored
                or scope not in budget._live_attempts
                or budget._live_attempt_owners.get(scope) is not self
            )
        ):
            raise NonResumableActivationError(
                "original activation attempt witness is unavailable"
            )
        ticket: EvidenceTailTicket | None = None
        try:
            loaded = self.load(identity, now=now)
            if loaded.status != "ok" or loaded.record is None:
                raise ReviewInputError(
                    "prepaid activation current authority is unavailable"
                )
            before = loaded.record
            budget._require_live_attempt(
                scope,
                before.record_sha256,
                owner=self,
                witness=witness,
                reservation_id=attempt_reservation_id,
            )
            self._tail_preparing = True
            draft = prepare(before)
            self._tail_preparing = False
            _validate_tail_draft(
                before,
                draft,
                operation=operation,
                reservation_id=attempt_reservation_id,
                budget=budget,
            )
            if self.enable_history_graph:
                read_session_dispositions(self, draft)
                read_session_assessment_queue(self, draft)
                _history_preserve_sources(self, before, draft)
            old_ids = _history_extra_ids(self, before)
            new_ids = _history_extra_ids(self, draft)
            old_disposition_ids = _disposition_page_ids(self, before)
            new_disposition_ids = _disposition_page_ids(self, draft)
            plan_scope = _tail_plan_scope(
                "local",
                before,
                draft,
                operation=operation,
                budget=budget,
                old_history_ids=old_ids,
                new_history_ids=new_ids,
                old_disposition_page_ids=old_disposition_ids,
                new_disposition_page_ids=new_disposition_ids,
            )
            steps = tuple(
                TailDispatch(f"part:{part_id}:{unit}")
                for part_id in _tail_part_ids(
                    draft, history_ids=new_ids, disposition_page_ids=new_disposition_ids
                )
                for unit in ("resolve", "directory", "read")
            ) + (
                TailDispatch("root:reload", fence=True),
                TailDispatch("root:write"),
                TailDispatch("root:activate", fence=True),
                TailDispatch("root:readback", fence=True),
            )
            plan = ActivationTailPlan("local", plan_scope, steps)
            ticket = (
                budget.reserve_tail(plan)
                if witness is None
                else budget.reserve_tail(
                    plan, witness=witness, reservation_id=attempt_reservation_id
                )
            )
            sealed = _seal_tail_accounting(draft, seal_accounting, budget)
            _validate_queue_retention(before, sealed)
            ticket.seal(sealed.record_sha256)
            ticket.start(
                scope_sha256=_tail_plan_scope(
                    "local",
                    before,
                    sealed,
                    operation=operation,
                    budget=budget,
                    old_history_ids=old_ids,
                    new_history_ids=new_ids,
                    old_disposition_page_ids=old_disposition_ids,
                    new_disposition_page_ids=new_disposition_ids,
                ),
                root_sha256=sealed.record_sha256,
            )
            self._activation_ticket, self._activation_identity = ticket, identity
            read_session_baseline(self, sealed)
            read_session_dispositions(self, sealed)
            read_session_assessment_queue(self, sealed)
            current_document = self._read_document(
                self._path(identity), fence=True, tail_label="root:reload"
            )
            if (
                current_document is None
                or _facade().SessionRecord.from_dict(current_document).record_sha256
                != before.record_sha256
            ):
                raise ReviewInputError(
                    "session generation conflict before prepaid activation"
                )
            self._write(identity, sealed)
            persisted = self._read_document(
                self._path(identity), fence=True, tail_label="root:readback"
            )
            if (
                persisted is None
                or _facade().SessionRecord.from_dict(persisted).record_sha256
                != sealed.record_sha256
            ):
                raise ReviewInputError(
                    "prepaid activation readback is ambiguous or conflicting"
                )
            ticket.finish()
            budget._advance_live_attempt(scope, sealed.record_sha256)
            return sealed
        except BaseException:
            budget._burn_live_attempt(scope)
            raise
        finally:
            if ticket is not None:
                ticket.abort()
            self._activation_ticket = self._activation_identity = None
            self._tail_preparing = False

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


def default_local_session_root(
    environ: Mapping[str, str] | None = None,
) -> Path:
    """Return the per-user state directory that holds local sessions.

    The persistent-local-session command needs one documented location that
    does not require the caller to invent a ledger path.  Each platform's
    conventional per-user state directory is used, and no new dependency is
    introduced to find it.
    """

    environment = _facade().os.environ if environ is None else environ
    if _facade().sys.platform == "darwin":
        home = environment.get("HOME", "").strip() or _facade()._home_directory()
        if home:
            return (
                _facade().Path(home)
                / "Library"
                / "Application Support"
                / "review-sensei"
            )
    elif _facade().os.name == "nt":
        base = (
            environment.get("LOCALAPPDATA", "").strip()
            or environment.get("APPDATA", "").strip()
        )
        if base:
            return _facade().Path(base) / "review-sensei"
    else:
        state_home = environment.get("XDG_STATE_HOME", "").strip()
        if state_home:
            return _facade().Path(state_home) / "review-sensei"
        home = environment.get("HOME", "").strip() or _facade()._home_directory()
        if home:
            return _facade().Path(home) / ".local" / "state" / "review-sensei"
    raise ReviewInputError(
        "no per-user state directory is available; pass --session-ledger "
        "with an explicit directory"
    )


def _home_directory() -> str:
    try:
        return str(_facade().Path.home())
    except RuntimeError:  # pragma: no cover - no resolvable home directory
        return ""


def resolve_local_session_ledger(
    path: str | Path | None = None,
    *,
    trusted_root: str | Path | None = None,
) -> LocalSessionLedger | None:
    """Return a local ledger from ``--session-ledger`` or the ambient env.

    Callers with a trusted checkout boundary may pass ``trusted_root`` to
    contain the resolved ledger directory. ``~`` and shell-style environment
    variables are expanded before validation. Without that boundary the
    operator owns the explicitly supplied location, but traversal and Windows
    namespace paths are rejected and relative paths are canonicalized once.
    """

    raw = path if path is not None else _facade().os.getenv(SESSION_LEDGER_ENV)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None
    if not isinstance(raw, (str, Path)):
        raise ReviewInputError("session ledger path is invalid")
    raw_text = _facade().os.fspath(raw)
    if not isinstance(raw_text, str) or "\x00" in raw_text:
        raise ReviewInputError("session ledger path is invalid")
    raw_text = _facade().os.path.expandvars(_facade().os.path.expanduser(raw_text))
    if _facade().os.name == "nt":
        windows_path = raw_text.replace("/", "\\")
        if windows_path.startswith(("\\\\", "\\\\?\\", "\\\\.\\", "\\??\\")):
            raise ReviewInputError("session ledger path is invalid")
        if ntpath.splitdrive(windows_path)[0] and not ntpath.isabs(windows_path):
            raise ReviewInputError("session ledger path is invalid")
    try:
        root = _facade().Path(raw_text)
        if ".." in root.parts:
            raise ReviewInputError("session ledger path traversal is not allowed")
        root = root.resolve()
        if trusted_root is not None:
            if not isinstance(trusted_root, (str, Path)):
                raise ReviewInputError("session ledger trusted root is invalid")
            trusted_text = _facade().os.fspath(trusted_root)
            if not isinstance(trusted_text, str) or "\x00" in trusted_text:
                raise ReviewInputError("session ledger trusted root is invalid")
            trusted_text = _facade().os.path.expandvars(
                _facade().os.path.expanduser(trusted_text)
            )
            trusted = _facade().Path(trusted_text).resolve()
            try:
                root.relative_to(trusted)
            except ValueError as exc:
                raise ReviewInputError(
                    "session ledger path is outside the trusted root"
                ) from exc
    except ReviewInputError:
        raise
    except (OSError, TypeError, ValueError) as exc:
        raise ReviewInputError("session ledger path is invalid") from exc
    return LocalSessionLedger(root)


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
