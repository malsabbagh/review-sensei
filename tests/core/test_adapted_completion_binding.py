"""An adapted claim admits one concrete ReviewSensei-owned completion method."""

from dataclasses import replace
from functools import wraps

import pytest

from review_sensei.models import ProviderResponse
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.request_packing import RequestHeld, dispatch_primary
from tests.core.test_sensei_core_4 import (
    API,
    TEXT,
    _native_journal,
    _native_ollama,
    _prepare,
    _send,
    requires_posix_journal,
)

pytestmark = requires_posix_journal


def test_adapted_primary_refuses_wrapped_completion_before_claim(tmp_path, monkeypatch):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    witness = journal.path.with_suffix(".sqlite.continuity")
    before = witness.read_bytes()
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    native_complete = provider.complete
    entered = []

    @wraps(native_complete)
    def wrapped(bounded):
        entered.append(bounded)
        return native_complete(bounded)

    assert wrapped.observes_provider_transport
    monkeypatch.setattr(provider, "complete", wrapped)
    with pytest.raises(RequestHeld, match="transport_route_denied"):
        dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    assert entered == api.requests == []
    assert tracker.provider_calls == tracker.response_bytes_reserved == 0
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert witness.read_bytes() == before

    assert _send(provider, request, plan).text == TEXT
    assert len(entered) == len(api.requests) == 1
    assert journal.observe(adapted.grant) == ("unclaimed", None)


def test_adapted_primary_uses_validated_completion_after_claim_callback(
    tmp_path, monkeypatch
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    witness = journal.path.with_suffix(".sqlite.continuity")
    before = witness.read_bytes()
    replaced = False
    entered = []

    def replacement(bounded):
        entered.append(bounded)
        return ProviderResponse(text="Replacement", provider=provider.name)

    def current(grant):
        nonlocal replaced
        assert grant is adapted.grant
        if not replaced and witness.read_bytes() != before:
            monkeypatch.setattr(provider, "complete", replacement)
            replaced = True
        return True

    assert (
        _send(provider, request, plan, replace(adapted, grant_is_current=current)).text
        == TEXT
    )
    assert replaced and provider.complete is replacement
    assert entered == []
    assert len(api.requests) == 1
    assert journal.observe(adapted.grant)[0] == "response_received"
