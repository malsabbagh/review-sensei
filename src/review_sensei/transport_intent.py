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
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import uuid4

from .errors import ReviewInputError
from .llm_routing import NativeTransportPolicy, RouteCompatibility, TransportRequest
from .provider_usage import DispatchUsage, ProviderUsageObservation, usage_receipt

if TYPE_CHECKING:
    from .request_packing import EncodedRequest
    from .workspace_checkpoint.contract import NativeEvidenceBinding

_HEX = re.compile(r"[0-9a-f]{64}")
_STAGE = re.compile(r"[a-z][a-z0-9._-]{0,63}")
_MAX_CALLS = 64
_MAX_ATTEMPTS = 256
_MAX_BYTES = 128 * 1024 * 1024


def _require(value: object, code: str) -> None:
    if not value:
        raise ReviewInputError(code, diagnostic=code)


def digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
    ).hexdigest()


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


def _private(path: Path, *, directory: bool) -> os.stat_result:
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
        "transport_journal_unavailable",
    )
    return st


class DispatchJournal:
    """Private native sidecar with durable atomic claims and a fixed task budget."""

    def __init__(self, path: Path) -> None:
        self.path = path.absolute()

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
        _require(_HEX.fullmatch(task), "transport_grant_invalid")
        for limit, maximum in (
            (max_calls, _MAX_CALLS),
            (max_input_bytes, _MAX_BYTES),
            (max_output_bytes, _MAX_BYTES),
        ):
            _require(
                type(limit) is int and 0 <= limit <= maximum, "transport_budget_invalid"
            )
        journal = cls(path)
        _private(journal.path.parent, directory=True)
        fd = os.open(journal.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        try:
            with journal._connect() as db:
                db.executescript(
                    """
                    CREATE TABLE settings (nonce TEXT, task TEXT, calls INTEGER, input INTEGER, output INTEGER);
                    CREATE TABLE checkpoints (
                        binding TEXT PRIMARY KEY, commitments BLOB NOT NULL,
                        claimed INTEGER NOT NULL DEFAULT 0, receipt_digest TEXT
                    );
                    CREATE TABLE attempts (
                        request TEXT, attempt INTEGER, binding TEXT, input INTEGER,
                        output INTEGER, state TEXT, receipt TEXT,
                        PRIMARY KEY (request, attempt)
                    );
                    """
                )
                db.execute(
                    "INSERT INTO settings VALUES (?, ?, ?, ?, ?)",
                    (uuid4().hex, task, max_calls, max_input_bytes, max_output_bytes),
                )
            directory = os.open(journal.path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except BaseException:
            journal.path.unlink(missing_ok=True)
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

    def _settings(self, db: sqlite3.Connection) -> tuple[str, str, int, int, int]:
        row = db.execute(
            "SELECT nonce, task, calls, input, output FROM settings LIMIT 2"
        ).fetchall()
        _require(len(row) == 1, "transport_journal_unavailable")
        nonce, task, calls, maximum_in, maximum_out = row[0]
        st = _private(self.path, directory=False)
        return (
            digest([nonce, st.st_dev, st.st_ino]),
            task,
            calls,
            maximum_in,
            maximum_out,
        )

    @property
    def identity(self) -> str:
        with self._connect(readonly=True) as db:
            return self._settings(db)[0]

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
            journal, task, *_ = self._settings(db)
            _require(
                (grant.journal, grant.task) == (journal, task),
                "transport_grant_changed",
            )
            existing = db.execute(
                "SELECT commitments FROM checkpoints WHERE binding = ?",
                (grant.binding,),
            ).fetchone()
            if existing is not None:
                _require(
                    existing[0] == evidence.canonical(), "transport_checkpoint_changed"
                )
                return
            attempt = db.execute(
                "SELECT 1 FROM attempts WHERE request = ? AND attempt = ?",
                (grant.request, grant.attempt),
            ).fetchone()
            _require(attempt is None, "transport_checkpoint_missing")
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
            "SELECT commitments, claimed, receipt_digest FROM checkpoints WHERE binding = ?",
            (grant.binding,),
        ).fetchone()
        _require(
            row is not None
            and isinstance(row[0], bytes)
            and len(row[0]) <= 4096
            and hashlib.sha256(row[0]).hexdigest() == grant.checkpoint,
            "transport_checkpoint_missing",
        )
        assert row is not None
        return bool(row[1]), row[2]

    def claim(self, grant: DispatchGrant, *, input_bytes: int) -> None:
        _require(
            type(input_bytes) is int and 0 < input_bytes <= _MAX_BYTES,
            "transport_budget_invalid",
        )
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            journal, task, max_calls, max_input, max_output = self._settings(db)
            _require(
                (grant.journal, grant.task) == (journal, task),
                "transport_grant_changed",
            )
            checkpoint = self._verify_checkpoint(db, grant)
            _require(
                checkpoint is None or not checkpoint[0], "transport_grant_consumed"
            )
            count, pending, calls, spent_in, spent_out = db.execute(
                """SELECT COUNT(*), COUNT(CASE WHEN state = 'pending' THEN 1 END),
                   COUNT(CASE WHEN state != 'not_sent' THEN 1 END),
                   COALESCE(SUM(input), 0), COALESCE(SUM(output), 0) FROM attempts"""
            ).fetchone()
            previous = db.execute(
                "SELECT MAX(attempt) FROM attempts WHERE request = ?", (grant.request,)
            ).fetchone()[0]
            _require(grant.attempt == (previous or 0) + 1, "transport_grant_consumed")
            _require(not pending, "transport_outcome_unsettled")
            _require(
                count < _MAX_ATTEMPTS
                and calls < max_calls
                and spent_in + input_bytes <= max_input
                and spent_out + grant.response_bytes <= max_output,
                "transport_budget_exhausted",
            )
            db.execute(
                "INSERT INTO attempts VALUES (?, ?, ?, ?, ?, 'pending', NULL)",
                (
                    grant.request,
                    grant.attempt,
                    grant.binding,
                    input_bytes,
                    grant.response_bytes,
                ),
            )

            if grant.checkpoint is not None:
                db.execute(
                    "UPDATE checkpoints SET claimed = 1 WHERE binding = ?",
                    (grant.binding,),
                )

    def observe(self, grant: DispatchGrant) -> tuple[str, str | None]:
        """Read a result or a crash hold. A missing grant in an intact journal is unclaimed."""
        with self._connect(readonly=True) as db:
            journal, task, *_ = self._settings(db)
            _require(
                (grant.journal, grant.task) == (journal, task),
                "transport_grant_changed",
            )
            checkpoint = self._verify_checkpoint(db, grant)
            row = db.execute(
                "SELECT binding, state, receipt FROM attempts WHERE request = ? AND attempt = ?",
                (grant.request, grant.attempt),
            ).fetchone()
            if row is None:
                _require(
                    checkpoint is None or not checkpoint[0],
                    "transport_checkpoint_missing",
                )
                return "unclaimed", None
            _require(row[0] == grant.binding, "transport_grant_changed")
            if checkpoint is not None:
                _require(checkpoint[0], "transport_checkpoint_missing")
                if row[1] != "pending":
                    _require(
                        isinstance(row[2], str)
                        and digest([row[1], row[2]]) == checkpoint[1],
                        "transport_checkpoint_missing",
                    )
            return row[1], row[2]

    def _settle(
        self, grant: DispatchGrant, receipt: DispatchUsage, *, output_bytes: int | None
    ) -> None:
        _require(
            (receipt.task, receipt.stage, receipt.request, receipt.attempt)
            == (grant.task, grant.stage, grant.request, grant.attempt)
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
            journal, task, *_ = self._settings(db)
            _require(
                (grant.journal, grant.task) == (journal, task),
                "transport_grant_changed",
            )
            checkpoint = self._verify_checkpoint(db, grant)
            _require(
                checkpoint is None or checkpoint[0], "transport_checkpoint_missing"
            )
            row = db.execute(
                "SELECT binding, state, input, output, receipt FROM attempts WHERE request = ? AND attempt = ?",
                (grant.request, grant.attempt),
            ).fetchone()
            _require(
                row is not None and row[0] == grant.binding, "transport_grant_changed"
            )
            assert row is not None
            sent = receipt.state != "not_sent"
            spent = (
                (output_bytes if output_bytes is not None else grant.response_bytes)
                if sent
                else 0
            )
            if row[1] != "pending":
                _require(
                    (row[1], row[3], row[4]) == (receipt.state, spent, serialized),
                    "transport_receipt_conflict",
                )
                _require(
                    checkpoint is None or digest([row[1], row[4]]) == checkpoint[1],
                    "transport_checkpoint_missing",
                )
                return
            db.execute(
                "UPDATE attempts SET state = ?, input = ?, output = ?, receipt = ? WHERE request = ? AND attempt = ?",
                (
                    receipt.state,
                    row[2] if sent else 0,
                    spent,
                    serialized,
                    grant.request,
                    grant.attempt,
                ),
            )

            if checkpoint is not None:
                db.execute(
                    "UPDATE checkpoints SET receipt_digest = ? WHERE binding = ?",
                    (digest([receipt.state, serialized]), grant.binding),
                )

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
        """Only a trusted native receipt can release an unsettled reservation."""
        _require(
            verify_native_receipt(grant, receipt, output_bytes) is True,
            "transport_receipt_unverified",
        )
        self._settle(grant, receipt, output_bytes=output_bytes)


@dataclass(frozen=True)
class AdaptedDispatch:
    """Explicit single-attempt context. Existing calls omit it."""

    policy: NativeTransportPolicy
    request: TransportRequest
    grant: DispatchGrant
    journal: DispatchJournal
    grant_is_current: Callable[[DispatchGrant], bool]
    adapter: RouteCompatibility | None = None

    def claim(
        self,
        wire: EncodedRequest,
        *,
        packet_digest: str,
        response_bytes: int,
        stage: str,
    ) -> None:
        route_digest = self.policy.resolve(self.request, adapter=self.adapter)
        _require(
            (
                self.grant.route_digest,
                self.grant.packet_digest,
                self.grant.response_bytes,
                self.grant.stage,
            )
            == (route_digest, packet_digest, response_bytes, stage)
            and (self.request.provider, self.request.model, self.policy.endpoint)
            == (wire.provider, wire.model, wire.endpoint)
            and self.grant_is_current(self.grant) is True,
            "transport_grant_changed",
        )
        if self.policy.token_policy is not None:
            _require(
                self.policy.token_policy.fits(
                    wire.body.decode("utf-8"), output_tokens=wire.output_tokens
                ),
                "transport_budget_exhausted",
            )
        self.journal.claim(self.grant, input_bytes=len(wire.body))

    def record(
        self, observation: ProviderUsageObservation, *, output_bytes: int | None
    ) -> None:
        if observation.state in ("response_received", "not_dispatched"):
            receipt = usage_receipt(
                observation,
                task=self.grant.task,
                request=self.grant.request,
                attempt=self.grant.attempt,
                stage=self.grant.stage,
                provider=self.request.provider,
            )
            self.journal._settle(self.grant, receipt, output_bytes=output_bytes)
