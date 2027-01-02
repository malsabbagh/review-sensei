"""One-use primary transport claims for an explicitly configured local host."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import stat
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from sys import float_info
from threading import Event
from time import monotonic
from types import FunctionType, MethodType
from typing import TYPE_CHECKING, final
from urllib.request import urlopen
from uuid import uuid4

from .errors import ProviderError, ReviewInputError
from .execution_ledger import (
    record_journal_maintenance,
    record_unresolved_acknowledgement,
)
from .llm_routing import NativeTransportPolicy, RouteCompatibility, TransportRequest
from .provider_usage import DispatchUsage, ProviderUsageObservation, usage_receipt

if TYPE_CHECKING:
    from .models import ProviderRequest
    from .providers.base import ReviewProvider
    from .request_packing import EncodedRequest
    from .review_decision_contract import (
        ReviewDecisionProvider,
        ReviewDecisionRequest,
    )
    from .workspace_checkpoint.contract import NativeEvidenceBinding

_HEX = re.compile(r"[0-9a-f]{64}")
_NONCE = re.compile(r"[0-9a-f]{32}")
_STAGE = re.compile(r"[a-z][a-z0-9._-]{0,63}")
_MAX_CALLS = 64
_MAX_ATTEMPTS = 256
_MAX_BYTES = 128 * 1024 * 1024
_MAX_JOURNAL_DOCUMENT_BYTES = 4096
# A projected row can include both a receipt and checkpoint commitments.
# Leave room for both documents, the other fields and SQLite record headers.
_MAX_JOURNAL_ROW_BYTES = 16 * 1024
_JOURNAL_VERSION = 3
_CONTINUITY_INVALID = "transport_continuity_invalid"
_CHECKPOINT_HISTORY_UNVERIFIED = "transport_checkpoint_history_unverified"
_SETTLEMENT_HISTORY_UNVERIFIED = "transport_settlement_history_unverified"


def _require(value: object, code: str) -> None:
    if not value:
        raise ReviewInputError(code, diagnostic=code)


def digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
    ).hexdigest()


def _valid_limits(calls: object, input_bytes: object, output_bytes: object) -> bool:
    return all(
        type(value) is int and 0 <= value <= maximum
        for value, maximum in (
            (calls, _MAX_CALLS),
            (input_bytes, _MAX_BYTES),
            (output_bytes, _MAX_BYTES),
        )
    )


@dataclass(frozen=True)
class DispatchGrant:
    """Host-supplied identity and immutable bound from product planning."""

    journal: str
    task: str
    stage: str
    request: str
    attempt: int
    route_digest: str
    packet_digest: str
    response_bytes: int
    checkpoint: str | None = None

    def __post_init__(self) -> None:
        _require(
            all(
                isinstance(value, str) and _HEX.fullmatch(value)
                for value in (
                    self.journal,
                    self.task,
                    self.request,
                    self.route_digest,
                    self.packet_digest,
                )
            )
            and isinstance(self.stage, str)
            and _STAGE.fullmatch(self.stage)
            and type(self.attempt) is int
            and 1 <= self.attempt <= _MAX_CALLS
            and type(self.response_bytes) is int
            and 1 <= self.response_bytes <= _MAX_BYTES
            and (
                self.checkpoint is None
                or isinstance(self.checkpoint, str)
                and _HEX.fullmatch(self.checkpoint)
            ),
            "transport_grant_invalid",
        )

    @property
    def binding(self) -> str:
        return digest(asdict(self))


@final
@dataclass(frozen=True, slots=True, eq=False)
class DispatchGrantFence:
    """Host-owned, one-way local revocation of one exact grant."""

    grant: DispatchGrant
    _revoked: Event = field(default_factory=Event, init=False, repr=False)

    def __post_init__(self) -> None:
        _require(type(self.grant) is DispatchGrant, "transport_grant_invalid")

    def revoke(self) -> None:
        """Synchronously close authorization for every user of this fence."""
        self._revoked.set()

    def _require_current(self) -> None:
        _require(not self._revoked.is_set(), "transport_grant_changed")


def _private(
    path: Path, *, directory: bool, code: str = "transport_journal_unavailable"
) -> os.stat_result:
    st = path.lstat()
    _require(
        os.name == "posix"
        and st.st_uid == os.getuid()
        and not st.st_mode & 0o077
        and (
            stat.S_ISDIR(st.st_mode)
            if directory
            else stat.S_ISREG(st.st_mode) and st.st_nlink == 1
        )
        and path.resolve() == path.absolute(),
        code,
    )
    return st


def _bounded_text(column: str, max_bytes: int = 64) -> str:
    # Newer SQLite can get a column's byte length from metadata alone.
    size = (
        f"octet_length({column})"
        if sqlite3.sqlite_version_info >= (3, 43, 0)
        else f"length(CAST({column} AS BLOB))"
    )
    # Invalid values must fail text validation, including for nullable columns.
    return (
        f"CASE WHEN {column} IS NULL THEN NULL "
        f"WHEN typeof({column}) = 'text' AND {size} <= {max_bytes} "
        f"THEN {column} ELSE 0 END"
    )


def _integer_column(column: str) -> str:
    return f"CASE WHEN typeof({column}) = 'integer' THEN {column} END"


_CHECKPOINT_COMMITMENTS = f"""CASE WHEN typeof(c.commitments) = 'blob'
    AND length(c.commitments) <= {_MAX_JOURNAL_DOCUMENT_BYTES} THEN c.commitments END"""


@dataclass(frozen=True)
class _Debit:
    request: str
    attempt: int
    binding: str
    input_bytes: int
    output_bytes: int
    state: str
    receipt: str | None
    checkpoint_digest: str | None

    def commitment(self, *, legacy: bool = False) -> str:
        fields = asdict(self)
        if legacy:
            fields.pop("checkpoint_digest")
        return digest(
            [f"review-sensei.transport-debit/{1 if legacy else 2}", *fields.values()]
        )

    @classmethod
    def read(cls, row: tuple, *, legacy: bool) -> _Debit:
        debit = cls(*row[:8])
        accounting, checkpoint_binding, claimed, settlement, commitments = row[8:]
        code = (
            "transport_checkpoint_missing"
            if debit.checkpoint_digest is not None or checkpoint_binding is not None
            else "transport_accounting_invalid"
        )
        _require(
            isinstance(debit.request, str)
            and _HEX.fullmatch(debit.request)
            and type(debit.attempt) is int
            and 1 <= debit.attempt <= _MAX_CALLS
            and isinstance(debit.binding, str)
            and _HEX.fullmatch(debit.binding)
            and type(debit.input_bytes) is int
            and type(debit.output_bytes) is int
            and 0 <= debit.input_bytes <= _MAX_BYTES
            and 0 <= debit.output_bytes <= _MAX_BYTES
            and debit.state in ("pending", "not_sent", "response_received")
            and (debit.state == "not_sent") == (debit.input_bytes == 0)
            and (debit.state != "not_sent" or debit.output_bytes == 0)
            and (
                debit.receipt is None
                if debit.state == "pending"
                else isinstance(debit.receipt, str)
                and len(debit.receipt.encode()) <= _MAX_JOURNAL_DOCUMENT_BYTES
            ),
            code,
        )
        expected = debit.commitment(legacy=legacy)
        _require(accounting == expected, code)
        if not legacy:
            # Check independently retained presence and the digest of the exact bound bytes.
            _require(
                (debit.checkpoint_digest is None) == (checkpoint_binding is None)
                and (
                    checkpoint_binding is None
                    or isinstance(commitments, bytes)
                    and hashlib.sha256(commitments).hexdigest()
                    == debit.checkpoint_digest
                ),
                code,
            )
        if checkpoint_binding is not None:
            _require(
                checkpoint_binding == debit.binding
                and claimed == 1
                and settlement == (None if debit.state == "pending" else expected),
                code,
            )
        return debit


def _inventory_digest(debits: list[_Debit], *, version: int) -> str:
    if version == 0:
        claims = sorted((row.request, row.attempt, row.binding) for row in debits)
        return digest(["review-sensei.transport-inventory/1", claims])
    if version == 2:
        claims_with_checkpoints = sorted(
            (row.request, row.attempt, row.binding, row.checkpoint_digest)
            for row in debits
        )
        return digest(["review-sensei.transport-inventory/2", claims_with_checkpoints])
    return digest(
        [
            "review-sensei.transport-inventory/3",
            sorted(row.commitment() for row in debits),
        ]
    )


def _continuity_record(journal: str, inventory: str) -> bytes:
    return f"review-sensei.transport-continuity/1\n{journal}\n{inventory}\n".encode(
        "ascii"
    )


class DispatchJournal:
    """Private native sidecar with durable atomic claims and a fixed task budget.

    Keep the adjacent continuity witness independent of database restores.
    If a restore may have rolled both files back, suspend grant use until
    independent native reconciliation.
    """

    def __init__(self, path: Path) -> None:
        self.path = path.absolute()
        self._continuity_path = self.path.with_name(self.path.name + ".continuity")
        self._active_sender: tuple[DispatchGrant | None, object] | None = None

    @contextmanager
    def _dispatch_guard(
        self, *, grant: DispatchGrant | None = None
    ) -> Iterator[object]:
        """Exclude recovery while a native dispatch owns the original journal."""
        fd = None
        try:
            try:
                _private(self.path.parent, directory=True, code=_CONTINUITY_INVALID)
                _private(
                    self._continuity_path, directory=False, code=_CONTINUITY_INVALID
                )
                import fcntl

                # Use the existing witness inode, outside SQLite's locking protocol.
                fd = os.open(
                    self._continuity_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                )
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                witness = _private(
                    self._continuity_path, directory=False, code=_CONTINUITY_INVALID
                )
                _require(os.path.samestat(os.fstat(fd), witness), _CONTINUITY_INVALID)
            except BlockingIOError:
                raise ReviewInputError(
                    "transport_sender_active", diagnostic="transport_sender_active"
                ) from None
            except OSError:
                raise ReviewInputError(
                    _CONTINUITY_INVALID, diagnostic=_CONTINUITY_INVALID
                ) from None
            sender_token = object()
            self._active_sender = (grant, sender_token)
            try:
                yield sender_token
            finally:
                self._active_sender = None
        finally:
            if fd is not None:
                os.close(fd)

    @classmethod
    def create(
        cls,
        path: Path,
        *,
        task: str,
        max_calls: int,
        max_input_bytes: int,
        max_output_bytes: int,
    ) -> DispatchJournal:
        _require(
            isinstance(task, str) and _HEX.fullmatch(task), "transport_grant_invalid"
        )
        _require(
            _valid_limits(max_calls, max_input_bytes, max_output_bytes),
            "transport_budget_invalid",
        )
        journal = cls(path)
        _private(journal.path.parent, directory=True)
        fd = os.open(journal.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        created_witness = False
        try:
            with journal._connect() as db:
                db.executescript(
                    f"""
                    BEGIN IMMEDIATE;
                    PRAGMA user_version = {_JOURNAL_VERSION};
                    CREATE TABLE settings (nonce TEXT, task TEXT, calls INTEGER, input INTEGER, output INTEGER);
                    CREATE TABLE journal_state (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        settings_digest TEXT NOT NULL, inventory_digest TEXT NOT NULL
                    );
                    CREATE TABLE checkpoints (
                        binding TEXT PRIMARY KEY, commitments BLOB NOT NULL,
                        claimed INTEGER NOT NULL DEFAULT 0, receipt_digest TEXT
                    );
                    CREATE TABLE attempts (
                        request TEXT, attempt INTEGER, binding TEXT, input INTEGER,
                        output INTEGER, state TEXT, receipt TEXT, checkpoint_digest TEXT,
                        debit_digest TEXT NOT NULL,
                        PRIMARY KEY (request, attempt)
                    );
                    """
                )
                settings = (
                    uuid4().hex,
                    task,
                    max_calls,
                    max_input_bytes,
                    max_output_bytes,
                )
                db.execute("INSERT INTO settings VALUES (?, ?, ?, ?, ?)", settings)
                db.execute(
                    "INSERT INTO journal_state VALUES (1, ?, ?)",
                    (
                        digest(["review-sensei.transport-settings/1", settings]),
                        _inventory_digest([], version=_JOURNAL_VERSION),
                    ),
                )
                identity, _, _, _, _, inventory = journal._settings(db)
                fd = os.open(
                    journal._continuity_path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                )
                created_witness = True
                try:
                    record = _continuity_record(identity, inventory)
                    _require(os.write(fd, record) == len(record), _CONTINUITY_INVALID)
                    os.fsync(fd)
                finally:
                    os.close(fd)
            directory = os.open(journal.path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except BaseException:
            journal.path.unlink(missing_ok=True)
            if created_witness:
                journal._continuity_path.unlink(missing_ok=True)
            raise
        return journal

    @contextmanager
    def _connect(self, *, readonly: bool = False) -> Iterator[sqlite3.Connection]:
        try:
            _private(self.path.parent, directory=True)
            _private(self.path, directory=False)
            mode = "ro" if readonly else "rw"
            with closing(
                sqlite3.connect(
                    self.path.as_uri() + f"?mode={mode}", uri=True, timeout=1
                )
            ) as db:
                # Older SQLite must read a TEXT value to measure its byte
                # length. Bound the engine's value and row sizes first.
                db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _MAX_JOURNAL_ROW_BYTES)
                db.execute("PRAGMA trusted_schema = OFF")
                if not readonly:
                    db.execute("PRAGMA synchronous = FULL")
                with db:
                    yield db
        except (OSError, sqlite3.Error, RuntimeError):
            raise ReviewInputError(
                "transport_journal_unavailable",
                diagnostic="transport_journal_unavailable",
            ) from None

    def _settings(self, db: sqlite3.Connection) -> tuple[str, str, int, int, int, str]:
        row = db.execute(
            f"""
            SELECT {_bounded_text("nonce", 32)}, {_bounded_text("task")},
                   {_integer_column("calls")}, {_integer_column("input")},
                   {_integer_column("output")}
            FROM settings LIMIT 2
            """
        ).fetchall()
        _require(len(row) == 1, "transport_journal_unavailable")
        nonce, task, calls, maximum_in, maximum_out = row[0]
        _require(
            isinstance(nonce, str)
            and _NONCE.fullmatch(nonce)
            and isinstance(task, str)
            and _HEX.fullmatch(task)
            and _valid_limits(calls, maximum_in, maximum_out),
            "transport_journal_unavailable",
        )
        commitment = digest(["review-sensei.transport-settings/1", row[0]])
        state = db.execute(
            f"""
            SELECT {_bounded_text("settings_digest")}, {_bounded_text("inventory_digest")}
            FROM journal_state WHERE id = 1
            """
        ).fetchone()
        _require(
            state is not None
            and state[0] == commitment
            and isinstance(state[1], str)
            and _HEX.fullmatch(state[1]),
            "transport_journal_unavailable",
        )
        assert state is not None
        st = _private(self.path, directory=False)
        return (
            digest([commitment, st.st_dev, st.st_ino]),
            task,
            calls,
            maximum_in,
            maximum_out,
            state[1],
        )

    def _check_continuity(
        self, journal: str, inventory: str, *, next_inventory: str | None = None
    ) -> None:
        expected = _continuity_record(journal, inventory)
        flags = os.O_RDONLY if next_inventory is None else os.O_RDWR
        try:
            fd = os.open(self._continuity_path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                opened = os.fstat(fd)
                named = _private(
                    self._continuity_path, directory=False, code=_CONTINUITY_INVALID
                )
                _require(
                    os.path.samestat(opened, named)
                    and os.pread(fd, len(expected) + 1, 0) == expected,
                    _CONTINUITY_INVALID,
                )
                if next_inventory is not None:
                    record = _continuity_record(journal, next_inventory)
                    _require(
                        os.pwrite(fd, record, 0) == len(record), _CONTINUITY_INVALID
                    )
                    os.fsync(fd)
                    named = _private(
                        self._continuity_path, directory=False, code=_CONTINUITY_INVALID
                    )
                    _require(os.path.samestat(opened, named), _CONTINUITY_INVALID)
            finally:
                os.close(fd)
        except OSError:
            raise ReviewInputError(
                _CONTINUITY_INVALID, diagnostic=_CONTINUITY_INVALID
            ) from None

    @property
    def identity(self) -> str:
        with self._connect(readonly=True) as db:
            db.execute("BEGIN")
            journal, _, _, _, _, inventory = self._settings(db)
            self._check_continuity(journal, inventory)
            return journal

    @staticmethod
    def _format_version(db: sqlite3.Connection) -> int:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        _require(version in (0, 2, _JOURNAL_VERSION), "transport_journal_unavailable")
        return version

    @staticmethod
    def _require_current_format(version: int) -> None:
        if version == 0:
            raise ReviewInputError(
                _CHECKPOINT_HISTORY_UNVERIFIED,
                diagnostic=_CHECKPOINT_HISTORY_UNVERIFIED,
            )
        _require(version == _JOURNAL_VERSION, _SETTLEMENT_HISTORY_UNVERIFIED)

    @staticmethod
    def _update_inventory(db: sqlite3.Connection, next_inventory: str) -> None:
        updated = db.execute(
            "UPDATE journal_state SET inventory_digest = ? WHERE id = 1",
            (next_inventory,),
        )
        _require(updated.rowcount == 1, "transport_accounting_invalid")

    def bind_checkpoint(
        self, grant: DispatchGrant, evidence: NativeEvidenceBinding
    ) -> None:
        """Commit independently verified, digest-only evidence before the attempt."""
        from .workspace_checkpoint.contract import NativeEvidenceBinding

        _require(
            type(evidence) is NativeEvidenceBinding
            and grant.checkpoint == evidence.digest
            and grant.packet_digest == evidence.request_digest,
            "transport_checkpoint_changed",
        )
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            journal, task, _, _, _, inventory = self._settings(db)
            _require(
                (grant.journal, grant.task) == (journal, task),
                "transport_grant_changed",
            )
            self._check_continuity(journal, inventory)
            version = self._format_version(db)
            debits = self._read_debits(db, inventory, version=version)
            existing = db.execute(
                f"SELECT {_CHECKPOINT_COMMITMENTS} FROM checkpoints AS c WHERE c.binding = ?",
                (grant.binding,),
            ).fetchone()
            if existing is not None:
                _require(
                    existing[0] == evidence.canonical(), "transport_checkpoint_changed"
                )
                return
            self._require_current_format(version)
            _require(
                not any(
                    (row.request, row.attempt) == (grant.request, grant.attempt)
                    for row in debits
                ),
                "transport_checkpoint_missing",
            )
            count = db.execute("SELECT COUNT(*) FROM checkpoints").fetchone()[0]
            _require(count < _MAX_ATTEMPTS, "transport_budget_exhausted")
            db.execute(
                "INSERT INTO checkpoints (binding, commitments) VALUES (?, ?)",
                (grant.binding, evidence.canonical()),
            )

    @staticmethod
    def _verify_checkpoint(
        db: sqlite3.Connection, grant: DispatchGrant
    ) -> tuple[bool, str | None] | None:
        if grant.checkpoint is None:
            return None
        row = db.execute(
            f"""SELECT {_CHECKPOINT_COMMITMENTS}, {_integer_column("c.claimed")},
                       {_bounded_text("c.receipt_digest")}
                FROM checkpoints AS c WHERE c.binding = ?""",
            (grant.binding,),
        ).fetchone()
        _require(
            row is not None
            and isinstance(row[0], bytes)
            and len(row[0]) <= _MAX_JOURNAL_DOCUMENT_BYTES
            and hashlib.sha256(row[0]).hexdigest() == grant.checkpoint
            and type(row[1]) is int
            and row[1] in (0, 1)
            and (
                row[2] is None
                or row[1] == 1
                and isinstance(row[2], str)
                and _HEX.fullmatch(row[2])
            ),
            "transport_checkpoint_missing",
        )
        assert row is not None
        return bool(row[1]), row[2]

    def claim(
        self,
        grant: DispatchGrant,
        *,
        input_bytes: int,
    ) -> None:
        """Reserve a debit in the journal without authorizing transport."""
        with self._dispatch_guard(grant=grant):
            self._claim(grant, input_bytes=input_bytes)

    def _claim(
        self,
        grant: DispatchGrant,
        *,
        input_bytes: int,
        validate_admission: Callable[[], None] | None = None,
    ) -> None:
        _require(
            type(input_bytes) is int and 0 < input_bytes <= _MAX_BYTES,
            "transport_budget_invalid",
        )
        with self._connect() as db:
            db.execute("BEGIN EXCLUSIVE")
            journal, task, max_calls, max_input, max_output, inventory = self._settings(
                db
            )
            _require(
                (grant.journal, grant.task) == (journal, task),
                "transport_grant_changed",
            )
            self._check_continuity(journal, inventory)
            version = self._format_version(db)
            self._require_current_format(version)
            checkpoint = self._verify_checkpoint(db, grant)
            _require(
                checkpoint is None or not checkpoint[0], "transport_grant_consumed"
            )
            overlap = db.execute(
                """SELECT 1 FROM checkpoints AS c LEFT JOIN attempts AS a ON c.binding = a.binding
                   WHERE c.claimed = 1 AND a.binding IS NULL LIMIT 1"""
            ).fetchone()
            _require(overlap is None, "transport_checkpoint_missing")
            debits = self._read_debits(db, inventory, version=version)
            _require(len(debits) < _MAX_ATTEMPTS, "transport_budget_exhausted")
            previous = max(
                (row.attempt for row in debits if row.request == grant.request),
                default=0,
            )
            _require(grant.attempt == previous + 1, "transport_grant_consumed")
            _require(
                all(row.state != "pending" for row in debits),
                "transport_outcome_unsettled",
            )
            _require(
                sum(row.state != "not_sent" for row in debits) < max_calls
                and sum(row.input_bytes for row in debits) + input_bytes <= max_input
                and sum(row.output_bytes for row in debits) + grant.response_bytes
                <= max_output,
                "transport_budget_exhausted",
            )
            pending = _Debit(
                grant.request,
                grant.attempt,
                grant.binding,
                input_bytes,
                grant.response_bytes,
                "pending",
                None,
                grant.checkpoint,
            )
            reservation = db.execute(
                "INSERT INTO attempts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (*asdict(pending).values(), pending.commitment()),
            )
            _require(reservation.rowcount == 1, "transport_accounting_invalid")

            if grant.checkpoint is not None:
                marker = db.execute(
                    "UPDATE checkpoints SET claimed = 1 WHERE binding = ?",
                    (grant.binding,),
                )
                _require(marker.rowcount == 1, "transport_checkpoint_missing")
            next_inventory = _inventory_digest([*debits, pending], version=version)
            self._update_inventory(db, next_inventory)
            if validate_admission is not None:
                validate_admission()
            # Advance the witness before SQLite can commit or the adapter can send.
            # A crash between writes leaves a mismatch and holds the journal.
            self._check_continuity(journal, inventory, next_inventory=next_inventory)
            if validate_admission is not None:
                # If admission changed during the sync, roll back only SQLite.
                # Keeping the synced witness holds the journal on the mismatch.
                validate_admission()
        record_journal_maintenance(boundary="dispatch_journal", detail="claim")

    @staticmethod
    def _read_debits(
        db: sqlite3.Connection, inventory: str, *, version: int
    ) -> list[_Debit]:
        legacy = version == 0
        checkpoint = "NULL" if legacy else _bounded_text("a.checkpoint_digest")
        rows = db.execute(
            f"""
            SELECT {_bounded_text("a.request")}, {_integer_column("a.attempt")},
                   {_bounded_text("a.binding")}, {_integer_column("a.input")},
                   {_integer_column("a.output")}, {_bounded_text("a.state")},
                   {_bounded_text("a.receipt", _MAX_JOURNAL_DOCUMENT_BYTES)},
                   {checkpoint}, {_bounded_text("a.debit_digest")},
                   {_bounded_text("c.binding")}, {_integer_column("c.claimed")},
                   {_bounded_text("c.receipt_digest")}, {_CHECKPOINT_COMMITMENTS}
            FROM attempts AS a LEFT JOIN checkpoints AS c ON a.binding = c.binding
            LIMIT ?
            """,
            (_MAX_ATTEMPTS + 1,),
        ).fetchall()
        _require(len(rows) <= _MAX_ATTEMPTS, "transport_accounting_invalid")
        debits = [_Debit.read(row, legacy=legacy) for row in rows]
        _require(
            _inventory_digest(debits, version=version) == inventory,
            "transport_accounting_invalid",
        )
        return debits

    @staticmethod
    def _find_debit(debits: list[_Debit], grant: DispatchGrant) -> _Debit | None:
        for debit in debits:
            if (debit.request, debit.attempt) == (grant.request, grant.attempt):
                _require(debit.binding == grant.binding, "transport_grant_changed")
                return debit
        return None

    def observe(self, grant: DispatchGrant) -> tuple[str, str | None]:
        """Read a result or a crash hold. A missing grant in an intact journal is unclaimed."""
        with self._connect(readonly=True) as db:
            db.execute("BEGIN")
            journal, task, _, _, _, inventory = self._settings(db)
            _require(
                (grant.journal, grant.task) == (journal, task),
                "transport_grant_changed",
            )
            self._check_continuity(journal, inventory)
            checkpoint = self._verify_checkpoint(db, grant)
            debit = self._find_debit(
                self._read_debits(db, inventory, version=self._format_version(db)),
                grant,
            )
            if debit is None:
                _require(
                    checkpoint is None or not checkpoint[0],
                    "transport_checkpoint_missing",
                )
                record_journal_maintenance(
                    boundary="dispatch_journal", detail="observe_unclaimed"
                )
                return "unclaimed", None
            record_journal_maintenance(
                boundary="dispatch_journal", detail=f"observe_{debit.state}"
            )
            if debit.state == "pending":
                record_unresolved_acknowledgement(
                    boundary="dispatch_journal.observe", detail="pending"
                )
            return debit.state, debit.receipt

    def _settle(
        self, grant: DispatchGrant, receipt: DispatchUsage, *, output_bytes: int | None
    ) -> None:
        _require(self._active_sender is not None, "transport_sender_required")
        binding = grant.binding
        _require(
            (receipt.task, receipt.stage, receipt.request, receipt.attempt)
            == (grant.task, grant.stage, grant.request, grant.attempt)
            and receipt.grant_binding in (None, binding)
            and receipt.state in {"not_sent", "response_received"}
            and (
                output_bytes is None
                or type(output_bytes) is int
                and 0 <= output_bytes <= grant.response_bytes
            ),
            "transport_receipt_invalid",
        )
        serialized = receipt.to_json()
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            journal, task, _, _, _, inventory = self._settings(db)
            _require(
                (grant.journal, grant.task) == (journal, task),
                "transport_grant_changed",
            )
            self._check_continuity(journal, inventory)
            version = self._format_version(db)
            checkpoint = self._verify_checkpoint(db, grant)
            _require(
                checkpoint is None or checkpoint[0], "transport_checkpoint_missing"
            )
            debits = self._read_debits(db, inventory, version=version)
            debit = self._find_debit(debits, grant)
            _require(debit is not None, "transport_grant_changed")
            assert debit is not None
            sent = receipt.state != "not_sent"
            spent = (
                (output_bytes if output_bytes is not None else grant.response_bytes)
                if sent
                else 0
            )
            if debit.state != "pending":
                # The exact recorded receipt can replay, including a legacy receipt.
                _require(
                    (debit.state, debit.output_bytes) == (receipt.state, spent)
                    and (
                        debit.receipt == serialized
                        or debit.receipt
                        == replace(receipt, grant_binding=None).to_json()
                    ),
                    "transport_receipt_conflict",
                )
                return
            _require(receipt.grant_binding == binding, "transport_receipt_invalid")
            settled = _Debit(
                grant.request,
                grant.attempt,
                binding,
                debit.input_bytes if sent else 0,
                spent,
                receipt.state,
                serialized,
                debit.checkpoint_digest,
            )
            settled_commitment = settled.commitment(legacy=version == 0)
            updated = db.execute(
                "UPDATE attempts SET state = ?, input = ?, output = ?, receipt = ?, debit_digest = ? WHERE request = ? AND attempt = ?",
                (
                    settled.state,
                    settled.input_bytes,
                    settled.output_bytes,
                    settled.receipt,
                    settled_commitment,
                    grant.request,
                    grant.attempt,
                ),
            )
            _require(updated.rowcount == 1, "transport_accounting_invalid")

            if checkpoint is not None:
                marker = db.execute(
                    "UPDATE checkpoints SET receipt_digest = ? WHERE binding = ?",
                    (settled_commitment, grant.binding),
                )
                _require(marker.rowcount == 1, "transport_checkpoint_missing")

            if version == _JOURNAL_VERSION:
                next_inventory = _inventory_digest(
                    [settled if row is debit else row for row in debits],
                    version=version,
                )
                self._update_inventory(db, next_inventory)
                # Keep the old database held if settlement cannot commit after the sync.
                self._check_continuity(
                    journal, inventory, next_inventory=next_inventory
                )
        record_journal_maintenance(boundary="dispatch_journal", detail="settle")

    def reconcile(
        self,
        grant: DispatchGrant,
        receipt: DispatchUsage,
        *,
        output_bytes: int | None,
        verify_native_receipt: Callable[
            [DispatchGrant, DispatchUsage, int | None], bool
        ],
    ) -> None:
        """Settle the exact native receipt after the original sender has stopped."""
        # Keep the sender excluded from evidence sampling through the durable write.
        with self._dispatch_guard():
            _require(
                verify_native_receipt(grant, receipt, output_bytes) is True,
                "transport_receipt_unverified",
            )
            self._settle(grant, receipt, output_bytes=output_bytes)


def _wire_options(
    provider: ReviewProvider, wire: EncodedRequest, transport: str
) -> dict[str, str | int | bool]:
    """Observe only the route controls of a supported, concrete native adapter."""
    from .providers.gemini import GeminiProvider
    from .providers.native_cli import NativeCLIProvider
    from .providers.ollama import OllamaProvider
    from .providers.openai_compatible import OpenAICompatibleProvider
    from .providers.openrouter import OpenRouterProvider, OpenRouterRoutingPolicy
    from .review_decision_contract import strict_json

    denied = "transport_route_denied"
    _require(
        type(wire.body) is bytes
        and 0 < len(wire.body) <= _MAX_BYTES
        and getattr(provider, "name", None) == wire.provider,
        denied,
    )
    if type(provider) is NativeCLIProvider:
        effort = provider.reasoning_effort
        _require(
            transport == "native-cli"
            and wire.endpoint == provider.binding.route_identity(provider.name, effort)
            and wire.model == provider.model
            and wire.output_tokens is None,
            denied,
        )
        return {
            "json_mode": True,
            **({"reasoning_effort": effort} if effort is not None else {}),
        }
    _require(
        transport == "api"
        and type(provider)
        in (
            OllamaProvider,
            GeminiProvider,
            OpenAICompatibleProvider,
            OpenRouterProvider,
        ),
        denied,
    )
    # The encoded route only binds sends through the built-in HTTP transport.
    if isinstance(provider, (OllamaProvider, OpenAICompatibleProvider)):
        _require(provider._opener is urlopen, denied)
    if isinstance(provider, OpenRouterProvider):
        _require(provider._test_opener is None, denied)
    try:
        payload = strict_json(wire.body.decode("utf-8"))
    except (UnicodeError, ReviewInputError):
        raise ReviewInputError(denied, diagnostic=denied) from None
    _require(type(payload) is dict, denied)
    assert isinstance(payload, dict)
    effective: dict[str, str | int | bool] = {}
    if type(provider) is GeminiProvider:
        generation = payload.get("generationConfig")
        _require(
            set(payload) == {"contents", "generationConfig"}
            and type(generation) is dict
            and set(generation) <= {"responseMimeType", "maxOutputTokens"}
            and generation.get("responseMimeType") in (None, "application/json"),
            denied,
        )
        assert isinstance(generation, dict)
        output = generation.get("maxOutputTokens")
        effective["json_mode"] = (
            generation.get("responseMimeType") == "application/json"
        )
    else:
        _require(
            payload.get("model") == wire.model and payload.get("stream") is False,
            denied,
        )
        if type(provider) is OllamaProvider:
            options = payload.get("options", {})
            _require(
                set(payload)
                <= {"model", "prompt", "stream", "think", "format", "options"}
                and payload.get("think") is False
                and payload.get("format") in (None, "json")
                and type(options) is dict
                and set(options) <= {"num_predict"},
                denied,
            )
            assert isinstance(options, dict)
            output = options.get("num_predict")
            effective["json_mode"] = payload.get("format") == "json"
        else:
            fields = {"model", "messages", "stream", "response_format", "max_tokens"}
            if type(provider) is OpenRouterProvider:
                routing = provider.routing_policy
                _require(
                    type(routing) is OpenRouterRoutingPolicy
                    and payload.get("provider") == routing.to_request_provider(),
                    denied,
                )
                fields.add("provider")
                effective["upstream"] = routing.upstream_provider
            else:
                fields.update(("max_completion_tokens", "reasoning_effort"))
                effort = payload.get("reasoning_effort")
                if effort is not None:
                    _require(type(effort) is str, denied)
                    assert isinstance(effort, str)
                    effective["reasoning_effort"] = effort
            format_spec = payload.get("response_format")
            _require(
                set(payload) <= fields
                and (format_spec is None or format_spec == {"type": "json_object"})
                and not {"max_tokens", "max_completion_tokens"} <= payload.keys(),
                denied,
            )
            output = payload.get("max_completion_tokens", payload.get("max_tokens"))
            effective["json_mode"] = format_spec is not None
    _require(
        output == wire.output_tokens
        and (output is None or type(output) is int and output > 0),
        denied,
    )
    if output is not None:
        assert isinstance(output, int)
        effective["max_output_tokens"] = output
    return effective


def _wire_options_decision(
    provider: ReviewDecisionProvider, wire: EncodedRequest, transport: str
) -> dict[str, str | int | bool]:
    """Observe only the route controls of a supported, concrete HTTP Decision adapter."""
    from .providers.decision import (
        OllamaCloudDecisionProvider,
        OllamaDecisionProvider,
        OpenAIDecisionProvider,
        OpenRouterDecisionProvider,
        _DecisionHTTP,
    )
    from .providers.gemini_decision import GeminiDecisionProvider
    from .providers.openrouter import OpenRouterRoutingPolicy
    from .review_decision_contract import strict_json

    denied = "transport_route_denied"
    _require(
        transport == "api"
        and type(wire.body) is bytes
        and 0 < len(wire.body) <= _MAX_BYTES
        and getattr(provider, "name", None) == wire.provider
        and type(provider)
        in (
            OllamaDecisionProvider,
            GeminiDecisionProvider,
            OpenAIDecisionProvider,
            OpenRouterDecisionProvider,
            OllamaCloudDecisionProvider,
        ),
        denied,
    )
    if isinstance(provider, _DecisionHTTP):
        _require(provider._opener is None, denied)
    try:
        payload = strict_json(wire.body.decode("utf-8"))
    except (UnicodeError, ReviewInputError):
        raise ReviewInputError(denied, diagnostic=denied) from None
    _require(type(payload) is dict, denied)
    assert isinstance(payload, dict)
    _require(payload.get("model") == wire.model, denied)
    effective: dict[str, str | int | bool] = {"json_mode": True}
    if type(provider) is OllamaDecisionProvider:
        options = payload.get("options", {})
        _require(
            set(payload) == {"model", "stream", "format", "prompt", "options"}
            and payload.get("stream") is False
            and type(payload.get("format")) is dict
            and type(payload.get("prompt")) is str
            and type(options) is dict
            and set(options) <= {"temperature", "num_predict"},
            denied,
        )
    elif type(provider) is GeminiDecisionProvider:
        _require(
            set(payload) == {"model", "input", "questions"}
            and type(payload.get("input")) is str
            and type(payload.get("questions")) is dict,
            denied,
        )
    elif type(provider) is OpenAIDecisionProvider:
        _require(
            set(payload) == {"model", "input", "questions"}
            and type(payload.get("input")) is list
            and type(payload.get("questions")) is list,
            denied,
        )
    elif type(provider) is OpenRouterDecisionProvider:
        routing = OpenRouterRoutingPolicy(
            upstream_provider=provider.settings.upstream_provider or ""
        )
        _require(
            set(payload) == {"model", "state", "questions", "provider"}
            and payload.get("provider") == routing.to_request_provider()
            and type(payload.get("questions")) is dict,
            denied,
        )
        effective["upstream"] = routing.upstream_provider
    else:
        assert type(provider) is OllamaCloudDecisionProvider
        _require(
            set(payload) == {"model", "state", "questions"}
            and type(payload.get("questions")) is dict,
            denied,
        )
    return effective


@dataclass(frozen=True)
class AdaptedDispatch:
    """Explicit single-attempt context for a trusted embedding host.

    `grant_is_current` runs outside tracker locks and SQLite transactions. The host must
    revoke the local fence synchronously when it withdraws the grant.
    """

    policy: NativeTransportPolicy
    request: TransportRequest
    grant: DispatchGrant
    journal: DispatchJournal
    grant_is_current: Callable[[DispatchGrant], bool]
    adapter: RouteCompatibility | None = None
    fence: DispatchGrantFence = field(kw_only=True)

    def __post_init__(self) -> None:
        _require(
            type(self.fence) is DispatchGrantFence and self.fence.grant is self.grant,
            "transport_grant_invalid",
        )

    def _require_local(self, remaining_seconds: Callable[[], float]) -> None:
        from .request_packing import RequestHeld

        if remaining_seconds() <= 0:
            raise RequestHeld("deadline_exceeded")
        self.fence._require_current()

    def require_current(self, remaining_seconds: Callable[[], float]) -> None:
        self._require_local(remaining_seconds)
        try:
            current = self.grant_is_current(self.grant)
        except Exception:
            # Native admission treats an unavailable host grant as a refusal.
            current = False
        self._require_local(remaining_seconds)
        _require(current is True, "transport_grant_changed")

    def _preflight(self, remaining_seconds: Callable[[], float]) -> str:
        self._require_local(remaining_seconds)
        route_digest = self.policy.resolve(self.request, adapter=self.adapter)
        self.require_current(remaining_seconds)
        return route_digest

    @staticmethod
    def _bind_native_encoder(
        provider: ReviewProvider,
    ) -> Callable[[ProviderRequest], EncodedRequest]:
        """Pin the native encoder before acquiring the dispatch or journal lock."""
        from .providers.gemini import GeminiProvider
        from .providers.native_cli import NativeCLIProvider
        from .providers.ollama import OllamaProvider
        from .providers.openai_compatible import OpenAICompatibleProvider
        from .providers.openrouter import OpenRouterProvider, OpenRouterRoutingPolicy

        denied = "transport_route_denied"
        provider_type = type(provider)
        supported: dict[type, tuple[str, ...]] = {
            GeminiProvider: ("_effective_model", "_encode_request"),
            NativeCLIProvider: (),
            OllamaProvider: ("_require_completion_binding", "_encode_request"),
            OpenAICompatibleProvider: (),
            OpenRouterProvider: (),
        }
        _require(provider_type in supported, denied)
        if type(provider) is OpenRouterProvider:
            _require(type(provider.routing_policy) is OpenRouterRoutingPolicy, denied)
        encoder = provider_type.__dict__.get("encode_request")
        hooks = ("encode_request", *supported[provider_type])
        _require(
            type(encoder) is FunctionType
            and all(hook not in vars(provider) for hook in hooks),
            denied,
        )
        assert isinstance(encoder, FunctionType)

        def encode(request: ProviderRequest) -> EncodedRequest:
            _require(
                type(provider) is provider_type
                and provider_type.__dict__.get("encode_request") is encoder,
                denied,
            )
            # Snapshot current settings for each check. An instance hook
            # installed after this point cannot intercept native encoding.
            settings = vars(provider).copy()
            _require(all(hook not in settings for hook in hooks), denied)
            if provider_type is OpenRouterProvider:
                _require(
                    type(settings.get("routing_policy")) is OpenRouterRoutingPolicy,
                    denied,
                )
            native = object.__new__(provider_type)
            vars(native).update(settings)
            return MethodType(encoder, native)(request)

        return encode

    @staticmethod
    def _bind_native_decision_encoder(
        provider: ReviewDecisionProvider,
    ) -> Callable[[ReviewDecisionRequest], EncodedRequest]:
        """Pin the native HTTP Decision encoder before acquiring dispatch/journal locks."""
        from .providers.decision import (
            OllamaCloudDecisionProvider,
            OllamaDecisionProvider,
            OpenAIDecisionProvider,
            OpenRouterDecisionProvider,
            _DecisionHTTP,
        )
        from .providers.gemini_decision import GeminiDecisionProvider

        denied = "transport_route_denied"
        provider_type = type(provider)
        supported: dict[type, tuple[str, ...]] = {
            GeminiDecisionProvider: ("serialize_request",),
            OllamaDecisionProvider: ("serialize_request", "_payload", "_bind"),
            OpenAIDecisionProvider: ("serialize_request", "_payload", "_bind"),
            OpenRouterDecisionProvider: (
                "serialize_request",
                "_payload",
                "_routing",
                "_bind",
            ),
            OllamaCloudDecisionProvider: (
                "serialize_request",
                "_payload",
                "_routing",
                "_bind",
            ),
        }
        _require(provider_type in supported, denied)
        if isinstance(provider, _DecisionHTTP):
            _require(provider._opener is None, denied)
        encoder = getattr(provider_type, "encode_request", None)
        hooks = ("encode_request", *supported[provider_type])
        _require(
            type(encoder) is FunctionType
            and all(hook not in vars(provider) for hook in hooks),
            denied,
        )
        assert isinstance(encoder, FunctionType)

        def encode(request: ReviewDecisionRequest) -> EncodedRequest:
            _require(
                type(provider) is provider_type
                and getattr(provider_type, "encode_request", None) is encoder,
                denied,
            )
            settings = vars(provider).copy()
            _require(all(hook not in settings for hook in hooks), denied)
            if isinstance(provider, _DecisionHTTP):
                _require(settings.get("_opener") is None, denied)
            native = object.__new__(provider_type)
            vars(native).update(settings)
            return MethodType(encoder, native)(request)

        return encode

    def _claim_decision(
        self,
        wire: EncodedRequest,
        *,
        route_digest: str,
        provider: ReviewDecisionProvider,
        native_request: ReviewDecisionRequest,
        encode_native: Callable[[ReviewDecisionRequest], EncodedRequest],
        packet_digest: str,
        response_bytes: int,
        stage: str,
        remaining_seconds: Callable[[], float],
        original_body_sha256: str | None = None,
    ) -> None:
        _require(
            (
                self.grant.route_digest,
                self.grant.packet_digest,
                self.grant.response_bytes,
                self.grant.stage,
            )
            == (route_digest, packet_digest, response_bytes, stage)
            and (self.request.provider, self.request.model, self.policy.endpoint)
            == (wire.provider, wire.model, wire.endpoint),
            "transport_grant_changed",
        )

        self._require_local(remaining_seconds)
        effective = _wire_options_decision(provider, wire, self.request.transport)
        approved: dict[str, str | int | bool] = {
            "json_mode": True,
            **dict(self.request.options),
        }
        _require(
            effective.keys() == approved.keys()
            and all(
                type(value) is type(approved[key]) and value == approved[key]
                for key, value in effective.items()
            ),
            "transport_route_denied",
        )
        if self.policy.token_policy is not None:
            _require(
                self.policy.token_policy.fits(
                    wire.body.decode("utf-8"), output_tokens=wire.output_tokens
                ),
                "transport_budget_exhausted",
            )

        def validate_admission() -> None:
            self._require_local(remaining_seconds)
            try:
                observed = encode_native(native_request)
            except (ProviderError, ReviewInputError, ValueError, TypeError):
                raise ReviewInputError(
                    "transport_route_denied", diagnostic="transport_route_denied"
                ) from None
            _require(
                (observed.provider, observed.model, observed.endpoint)
                == (wire.provider, wire.model, wire.endpoint)
                and _wire_options_decision(provider, observed, self.request.transport)
                == effective,
                "transport_route_denied",
            )
            expected = (
                wire.digest if original_body_sha256 is None else original_body_sha256
            )
            _require(observed.digest == expected, "request_admission_mismatch")
            self._require_local(remaining_seconds)

        self.journal._claim(
            self.grant,
            input_bytes=len(wire.body),
            validate_admission=validate_admission,
        )

    def claim(
        self,
        wire: EncodedRequest,
        *,
        provider: ReviewProvider,
        native_request: ProviderRequest,
        packet_digest: str,
        response_bytes: int,
        stage: str,
        remaining_seconds: Callable[[], float],
    ) -> None:
        """Reserve an unprojected native request without dispatching it."""
        from .request_packing import (
            RequestHeld,
            _pack_primary_sanitized,
            _primary_payload_digest,
        )
        from .sanitization import SanitizationUnavailableError, sanitize_primary_request

        # Sample the host budget before admission. Only the local clock and
        # revocation fence may be consulted while the journal is locked.
        started = monotonic()
        seconds = remaining_seconds()
        if type(seconds) not in (int, float) or not 0 < seconds <= float_info.max:
            raise RequestHeld("deadline_exceeded")

        def remaining() -> float:
            return seconds - (monotonic() - started)

        route_digest = self._preflight(remaining)
        try:
            sanitized, _ = sanitize_primary_request(native_request)
        except SanitizationUnavailableError:
            raise RequestHeld("sanitization_unavailable") from None
        encode_native = self._bind_native_encoder(provider)
        plan = _pack_primary_sanitized(
            provider, sanitized, require_wire=True, encode_native=encode_native
        )
        _require(
            plan._privacy is None
            and response_bytes == sanitized.max_response_bytes
            and packet_digest
            == _primary_payload_digest(sanitized, plan, provider=provider),
            "transport_route_denied",
        )
        with self.journal._dispatch_guard(grant=self.grant):
            self._claim(
                wire,
                route_digest=route_digest,
                provider=provider,
                native_request=sanitized,
                encode_native=encode_native,
                packet_digest=packet_digest,
                response_bytes=response_bytes,
                stage=stage,
                remaining_seconds=remaining,
            )

    def _claim(
        self,
        wire: EncodedRequest,
        *,
        route_digest: str,
        provider: ReviewProvider,
        native_request: ProviderRequest,
        encode_native: Callable[[ProviderRequest], EncodedRequest],
        packet_digest: str,
        response_bytes: int,
        stage: str,
        remaining_seconds: Callable[[], float],
        original_body_sha256: str | None = None,
    ) -> None:
        _require(
            (
                self.grant.route_digest,
                self.grant.packet_digest,
                self.grant.response_bytes,
                self.grant.stage,
            )
            == (route_digest, packet_digest, response_bytes, stage)
            and (self.request.provider, self.request.model, self.policy.endpoint)
            == (wire.provider, wire.model, wire.endpoint),
            "transport_grant_changed",
        )

        self._require_local(remaining_seconds)
        effective = _wire_options(provider, wire, self.request.transport)
        approved: dict[str, str | int | bool] = {
            "json_mode": True,
            **dict(self.request.options),
        }
        _require(
            effective.keys() == approved.keys()
            and all(
                type(value) is type(approved[key]) and value == approved[key]
                for key, value in effective.items()
            ),
            "transport_route_denied",
        )
        if self.policy.token_policy is not None:
            _require(
                self.policy.token_policy.fits(
                    wire.body.decode("utf-8"), output_tokens=wire.output_tokens
                ),
                "transport_budget_exhausted",
            )

        def validate_admission() -> None:
            self._require_local(remaining_seconds)
            try:
                observed = encode_native(native_request)
            except (ProviderError, ReviewInputError, ValueError, TypeError):
                raise ReviewInputError(
                    "transport_route_denied", diagnostic="transport_route_denied"
                ) from None
            _require(
                (observed.provider, observed.model, observed.endpoint)
                == (wire.provider, wire.model, wire.endpoint)
                and _wire_options(provider, observed, self.request.transport)
                == effective,
                "transport_route_denied",
            )
            expected = (
                wire.digest if original_body_sha256 is None else original_body_sha256
            )
            _require(observed.digest == expected, "request_admission_mismatch")
            # The writer wait, encoder and witness sync can expire the local
            # admission. No host authorization runs in this transaction.
            self._require_local(remaining_seconds)

        self.journal._claim(
            self.grant,
            input_bytes=len(wire.body),
            validate_admission=validate_admission,
        )

    def record(
        self,
        observation: ProviderUsageObservation,
        *,
        output_bytes: int | None,
        _sender_token: object | None = None,
    ) -> None:
        """Settle an observation from the guarded sender of this exact grant."""
        sender = self.journal._active_sender
        _require(
            sender is not None
            and sender[0] is self.grant
            and sender[1] is _sender_token,
            "transport_sender_required",
        )
        if observation.state in ("response_received", "not_dispatched"):
            receipt = usage_receipt(
                observation,
                task=self.grant.task,
                request=self.grant.request,
                attempt=self.grant.attempt,
                stage=self.grant.stage,
                provider=self.request.provider,
                grant_binding=self.grant.binding,
            )
            self.journal._settle(self.grant, receipt, output_bytes=output_bytes)
