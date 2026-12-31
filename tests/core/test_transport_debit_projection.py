"""The native journal projects only bounded values into Python."""

import sqlite3
from contextlib import closing, contextmanager
from dataclasses import replace

import pytest

from review_sensei.errors import ReviewInputError
from review_sensei.workspace_checkpoint.contract import NativeEvidenceBinding
from tests.core.test_sensei_core_4 import (
    API,
    _native_journal,
    _native_ollama,
    _prepare,
    _send,
    requires_posix_journal,
)

pytestmark = requires_posix_journal


def _check_sql_projection(monkeypatch, journal):
    connect = journal._connect

    def bounded_row(_cursor, row):
        for value in row:
            if isinstance(value, str):
                assert len(value.encode()) <= 4096
            elif isinstance(value, bytes):
                assert len(value) <= 4096
        return row

    @contextmanager
    def connect_with_bounded_rows(*, readonly=False):
        with connect(readonly=readonly) as db:
            db.row_factory = bounded_row
            yield db

    monkeypatch.setattr(journal, "_connect", connect_with_bounded_rows)


@pytest.mark.parametrize(
    ("statement", "damaged_value"),
    [
        pytest.param("UPDATE settings SET nonce = ?", "x" * 4097, id="nonce-text"),
        pytest.param("UPDATE settings SET task = ?", b"x" * 4097, id="task-blob"),
        pytest.param("UPDATE settings SET calls = ?", "x" * 4097, id="calls-text"),
        pytest.param("UPDATE settings SET input = ?", b"x" * 4097, id="input-blob"),
        pytest.param("UPDATE settings SET output = ?", "x" * 4097, id="output-text"),
        pytest.param(
            "UPDATE journal_state SET settings_digest = ?",
            "é" * 2049,
            id="settings-digest-multibyte",
        ),
        pytest.param(
            "UPDATE journal_state SET inventory_digest = ?",
            b"\0" * 4097,
            id="inventory-digest-blob",
        ),
    ],
)
def test_sql_bounds_journal_settings_and_state(
    tmp_path, monkeypatch, statement, damaged_value
):
    provider = _native_ollama(monkeypatch, API())
    journal = _native_journal(tmp_path)
    _, _, adapted = _prepare(provider, journal)
    _check_sql_projection(monkeypatch, journal)
    assert journal.observe(adapted.grant) == ("unclaimed", None)

    with closing(sqlite3.connect(journal.path)) as db, db:
        assert db.execute(statement, (damaged_value,)).rowcount == 1
    before = journal.path.read_bytes()
    with pytest.raises(ReviewInputError, match="^transport_journal_unavailable$"):
        journal.observe(adapted.grant)
    with pytest.raises(ReviewInputError, match="^transport_journal_unavailable$"):
        journal.claim(adapted.grant, input_bytes=42)
    assert journal.path.read_bytes() == before


@pytest.mark.parametrize(
    ("settled", "damaged_receipt"),
    [
        pytest.param(False, "x" * 4097, id="pending-too-large"),
        pytest.param(False, b"{}", id="pending-nontext"),
        pytest.param(True, "é" * 2049, id="settled-multibyte"),
        pytest.param(True, "\0" + "x" * 4096, id="settled-nul"),
    ],
)
def test_receipt_projection_preserves_null_and_refuses_damaged_debits(
    tmp_path, monkeypatch, settled, damaged_receipt
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    _, _, followup = _prepare(provider, journal, attempt=2)
    _check_sql_projection(monkeypatch, journal)

    if settled:
        _send(provider, request, plan, adapted)
        state, receipt = journal.observe(adapted.grant)
        assert state == "response_received"
        assert receipt is not None
    else:
        journal.claim(adapted.grant, input_bytes=42)
        assert journal.observe(adapted.grant) == ("pending", None)

    with closing(sqlite3.connect(journal.path)) as db, db:
        db.execute("UPDATE attempts SET receipt = ?", (damaged_receipt,))
    before = journal.path.read_bytes()
    with pytest.raises(ReviewInputError, match="^transport_accounting_invalid$"):
        journal.observe(adapted.grant)
    with pytest.raises(ReviewInputError, match="^transport_accounting_invalid$"):
        journal.claim(followup.grant, input_bytes=42)
    assert journal.path.read_bytes() == before
    assert len(api.requests) == int(settled)


def test_older_sqlite_rejects_single_overlong_value_at_connection_limit(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(sqlite3, "sqlite_version_info", (3, 42, 0))
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    _, _, followup = _prepare(provider, journal, attempt=2)
    _send(provider, request, plan, adapted)
    assert journal.observe(adapted.grant)[0] == "response_received"

    with closing(sqlite3.connect(journal.path)) as db, db:
        changed = db.execute(
            "UPDATE attempts SET receipt = CAST(zeroblob(?) AS TEXT)", (256 * 1024,)
        )
        assert changed.rowcount == 1
    witness = journal.path.with_suffix(".sqlite.continuity")
    before = journal.path.read_bytes(), witness.read_bytes()

    # The connection rejects the fallback CAST with SQLITE_TOOBIG. A
    # Python-side field check would instead report invalid accounting.
    with pytest.raises(ReviewInputError, match="^transport_journal_unavailable$"):
        journal.observe(adapted.grant)
    with pytest.raises(ReviewInputError, match="^transport_journal_unavailable$"):
        journal.claim(followup.grant, input_bytes=42)

    assert (journal.path.read_bytes(), witness.read_bytes()) == before
    assert len(api.requests) == 1


@pytest.mark.parametrize("claimed", [False, True], ids=["direct", "joined"])
@pytest.mark.parametrize(
    "damaged_commitments",
    [
        pytest.param("\0" + "x" * 4096, id="oversized-text"),
        pytest.param(b"\0" * 4097, id="oversized-blob"),
    ],
)
def test_sql_bounds_checkpoint_commitments_on_direct_and_joined_reads(
    tmp_path, monkeypatch, claimed, damaged_commitments
):
    provider = _native_ollama(monkeypatch, API())
    journal = _native_journal(tmp_path)
    _, _, adapted = _prepare(provider, journal)
    evidence = NativeEvidenceBinding(
        grant_digest="1" * 64,
        scope_digest="2" * 64,
        policy_digest="3" * 64,
        snapshot_digest="4" * 64,
        selection_digest="5" * 64,
        revisions_digest="6" * 64,
        request_digest=adapted.grant.packet_digest,
    )
    grant = replace(adapted.grant, checkpoint=evidence.digest)
    journal.bind_checkpoint(grant, evidence)
    if claimed:
        journal.claim(grant, input_bytes=42)
        # A grant without its own checkpoint reaches the joined debit scan.
        observed = replace(adapted.grant, request="a" * 64)
    else:
        # A bound grant with no debit row can only load its checkpoint directly.
        observed = grant
    _check_sql_projection(monkeypatch, journal)
    assert journal.observe(observed) == ("unclaimed", None)

    with closing(sqlite3.connect(journal.path)) as db, db:
        changed = db.execute(
            "UPDATE checkpoints SET commitments = ? WHERE binding = ?",
            (damaged_commitments, grant.binding),
        )
        assert changed.rowcount == 1
    with pytest.raises(ReviewInputError, match="^transport_checkpoint_missing$"):
        journal.observe(observed)
