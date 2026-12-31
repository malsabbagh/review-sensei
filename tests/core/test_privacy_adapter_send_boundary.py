"""Offline controls for composed send grants and protected wire encoders."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from review_sensei.decision_diagnostics import DecisionUnavailable
from review_sensei.decision_execution import DecisionExecution
from review_sensei.errors import ReviewInputError
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import capture_provider_usage
from review_sensei.providers import ollama
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.request_packing import (
    RequestHeld,
    dispatch,
    dispatch_decision,
    dispatch_primary,
    encode_decision,
    encode_primary,
    pack_decision,
    pack_primary,
)
from tests.core.test_sensei_core_3 import (
    HTTP,
    REFERENCE,
    PrivacyDouble,
    _ollama,
    _ollama_decision,
    request_for,
    response_for,
    settings,
)
from tests.core.test_sensei_core_4 import (
    TEXT,
    _native_journal,
    _prepare,
    requires_posix_journal,
)


def test_scoped_dispatch_refuses_generic_sender_with_native_adapter(monkeypatch):
    http = HTTP({"response": TEXT})
    provider = _ollama(http, monkeypatch)
    request = ProviderRequest(REFERENCE)
    remaining = Mock(return_value=1.0)
    send = Mock(return_value=None)

    with PrivacyDouble().scope(provider.endpoint):
        plan = pack_primary(provider, request)
        with pytest.raises(RequestHeld, match="sanitization_unavailable"):
            dispatch(plan, remaining, send, adapter=provider.complete)

        remaining.assert_not_called()
        send.assert_not_called()
        assert http.requests == []
        tracker = ResourceBudgetTracker(ResourceBudget.create())
        assert dispatch_primary(provider, request, tracker, plan=plan).text == TEXT

    assert len(http.requests) == 1


@requires_posix_journal
@pytest.mark.parametrize("combined_approval", [False, True])
def test_combined_send_authority_can_revoke_the_one_use_dispatch_grant(
    tmp_path, monkeypatch, combined_approval
):
    http = HTTP({"response": TEXT})
    provider = OllamaProvider(model="synthetic:1")
    monkeypatch.setattr(provider._safe_opener, "open", http)
    journal = _native_journal(tmp_path)
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    in_send = False
    send_checks = []
    authorize = ollama.authorize_http_send

    def final_send(outbound):
        nonlocal in_send
        in_send = True
        return authorize(outbound)

    def combined_send(endpoint, grant):
        assert in_send and endpoint == provider.endpoint
        adapted.fence.revoke()
        send_checks.append((grant, combined_approval))
        return combined_approval

    def current(_grant):
        assert not in_send
        return True

    monkeypatch.setattr(ollama, "authorize_http_send", final_send)
    with PrivacyDouble().scope(
        provider.endpoint, combined_send_is_current=combined_send
    ):
        request, plan, adapted = _prepare(provider, journal, current=current)
        with (
            capture_provider_usage() as usage,
            pytest.raises(
                ReviewInputError,
                match="transport_grant_changed"
                if combined_approval
                else "sanitization_unavailable",
            ),
        ):
            dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    assert send_checks == [(adapted.grant, combined_approval)]
    assert http.requests == []
    (observation,) = usage.snapshot()
    assert observation.state == "not_dispatched"
    assert observation.dispatched_at_ms is None
    assert journal.observe(adapted.grant)[0] == "not_sent"
    assert tracker.response_bytes_reserved == 0


@pytest.mark.parametrize("entrypoint", ["encode", "pack", "dispatch", "prepacked"])
def test_opaque_decision_encoder_is_refused_before_receiving_request(
    monkeypatch, entrypoint
):
    configuration = settings()
    http = HTTP(response_for(configuration))
    native = _ollama_decision(configuration, http, monkeypatch)
    provider = SimpleNamespace(
        name=native.name,
        model=native.model,
        endpoint=native.endpoint,
        encode_request=Mock(wraps=native.encode_request),
        evaluate=native.evaluate,
    )
    request = request_for(configuration)
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    work = DecisionExecution(tracker, configuration, 3)

    with PrivacyDouble().scope(native.endpoint):
        if entrypoint in {"dispatch", "prepacked"}:
            plan = (
                pack_decision(native, request, window=65_536)
                if entrypoint == "prepacked"
                else None
            )
            with pytest.raises(DecisionUnavailable, match="decision request held"):
                dispatch_decision(provider, request, work, plan=plan)
        else:
            with pytest.raises(RequestHeld, match="sanitization_unavailable"):
                if entrypoint == "encode":
                    encode_decision(provider, request)
                else:
                    pack_decision(provider, request, window=65_536)

    provider.encode_request.assert_not_called()
    assert http.requests == []
    assert work.calls == 0
    assert encode_decision(provider, request) is not None
    provider.encode_request.assert_called_once()


@pytest.mark.parametrize("entrypoint", ["encode", "pack", "dispatch"])
def test_opaque_primary_encoder_is_refused_before_receiving_request(
    monkeypatch, entrypoint
):
    http = HTTP({"response": TEXT})
    native = _ollama(http, monkeypatch)
    provider = SimpleNamespace(
        name=native.name,
        model=native.model,
        endpoint=native.endpoint,
        encode_request=Mock(wraps=native.encode_request),
        complete=native.complete,
    )
    request = ProviderRequest(REFERENCE)
    tracker = ResourceBudgetTracker(ResourceBudget.create())

    with (
        PrivacyDouble().scope(native.endpoint),
        pytest.raises(RequestHeld, match="sanitization_unavailable"),
    ):
        if entrypoint == "encode":
            encode_primary(provider, request)
        elif entrypoint == "pack":
            pack_primary(provider, request)
        else:
            dispatch_primary(provider, request, tracker)

    provider.encode_request.assert_not_called()
    assert http.requests == []
    assert tracker.provider_calls == 0
    assert encode_primary(provider, request) is not None
    provider.encode_request.assert_called_once()


def test_privacy_refuses_an_encoder_override_on_a_native_decision_adapter(monkeypatch):
    configuration = settings()
    http = HTTP(response_for(configuration))
    provider = _ollama_decision(configuration, http, monkeypatch)
    encoder = Mock(wraps=provider.encode_request)
    monkeypatch.setattr(provider, "encode_request", encoder)

    with (
        PrivacyDouble().scope(provider.endpoint),
        pytest.raises(RequestHeld, match="sanitization_unavailable"),
    ):
        pack_decision(provider, request_for(configuration), window=65_536)

    encoder.assert_not_called()
    assert http.requests == []
