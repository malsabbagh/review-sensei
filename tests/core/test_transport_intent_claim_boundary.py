"""Final transport admission checks against the native journal and wire."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, nullcontext
from dataclasses import replace
from threading import Event

import pytest

from review_sensei.errors import ReviewInputError
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.request_packing import (
    encode_primary,
    pack_primary,
    primary_intent_digest,
)
from tests.core.test_sensei_core_3 import REFERENCE, PrivacyDouble
from tests.core.test_sensei_core_4 import (
    API,
    _native_journal,
    _prepare,
    _send,
    requires_posix_journal,
)

pytestmark = requires_posix_journal


def test_grant_that_expires_waiting_for_writer_keeps_unclaimed_journal(
    tmp_path, monkeypatch
):
    api = API()
    provider = OllamaProvider(model="synthetic:1", opener=api)
    journal = _native_journal(tmp_path)
    grant_live = Event()
    grant_live.set()
    request, plan, adapted = _prepare(
        provider, journal, current=lambda _: grant_live.is_set()
    )
    witness = journal.path.with_suffix(".sqlite.continuity")
    before = witness.read_bytes()
    reached_lock = Event()
    connect = journal._connect

    def mark_lock(sql):
        if sql == "BEGIN EXCLUSIVE":
            reached_lock.set()

    @contextmanager
    def observe_writer(*, readonly=False):
        with connect(readonly=readonly) as db:
            if not readonly:
                db.set_trace_callback(mark_lock)
            yield db

    monkeypatch.setattr(journal, "_connect", observe_writer)
    with (
        ThreadPoolExecutor(max_workers=1) as executor,
        closing(sqlite3.connect(journal.path)) as blocker,
    ):
        blocker.execute("BEGIN IMMEDIATE")
        try:
            sending = executor.submit(_send, provider, request, plan, adapted)
            assert reached_lock.wait(timeout=5)
            grant_live.clear()
        finally:
            blocker.rollback()
        with pytest.raises(ReviewInputError, match="^transport_grant_changed$"):
            sending.result(timeout=5)

    assert api.requests == []
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert witness.read_bytes() == before
    grant_live.set()
    _send(provider, request, plan, adapted)
    assert journal.observe(adapted.grant)[0] == "response_received"
    assert len(api.requests) == 1


@pytest.mark.parametrize("projected", [False, True])
def test_same_size_changed_original_body_does_not_consume_grant(
    tmp_path, projected, monkeypatch
):
    api = API()
    if projected:
        provider = OllamaProvider(model="synthetic:1")
        monkeypatch.setattr(provider._safe_opener, "open", api)
    else:
        provider = OllamaProvider(model="synthetic:1", opener=api)
    journal = _native_journal(tmp_path)
    request, _, adapted = _prepare(provider, journal)
    request = replace(request, prompt=f"Review first synthetic item {REFERENCE}")
    stale = replace(request, prompt=f"Review other synthetic item {REFERENCE}")
    original_wire = encode_primary(provider, request)
    stale_wire = encode_primary(provider, stale)
    assert original_wire is not None and stale_wire is not None
    assert original_wire.route_digest == stale_wire.route_digest
    assert len(original_wire.body) == len(stale_wire.body)
    assert original_wire.digest != stale_wire.digest
    witness = journal.path.with_suffix(".sqlite.continuity")
    before = witness.read_bytes()
    scope = PrivacyDouble().scope(provider.endpoint) if projected else nullcontext()
    with scope:
        plan = pack_primary(provider, request, require_wire=True)
        wire = plan.wire
        assert wire is not None
        assert (wire.digest != original_wire.digest) is projected
        adapted = replace(
            adapted,
            grant=replace(
                adapted.grant,
                packet_digest=primary_intent_digest(provider, request, plan),
            ),
        )
        with pytest.raises(ReviewInputError, match="^request_admission_mismatch$"):
            _send(provider, stale, plan, adapted)
        assert api.requests == []
        assert journal.observe(adapted.grant) == ("unclaimed", None)
        assert witness.read_bytes() == before
        _send(provider, request, plan, adapted)

    assert journal.observe(adapted.grant)[0] == "response_received"
    assert [sent.data for sent in api.requests] == [wire.body]
