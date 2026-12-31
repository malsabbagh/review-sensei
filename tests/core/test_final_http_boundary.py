"""Offline checks for combined privacy and send authorization."""

import io
import json
import os
from contextlib import ExitStack
from types import SimpleNamespace

import pytest

from review_sensei import request_packing
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import capture_provider_usage
from review_sensei.providers import ollama
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.request_packing import RequestHeld, dispatch_primary
from tests.core.test_sensei_core_3 import PrivacyDouble
from tests.core.test_sensei_core_4 import TEXT, _native_journal, _prepare

requires_posix = pytest.mark.skipif(
    os.name != "posix", reason="native dispatch journals require POSIX"
)


@pytest.fixture
def http(monkeypatch):
    provider = OllamaProvider(model="synthetic:1", timeout_seconds=6)
    assert provider._safe_opener is not None
    sent = []

    def open_response(request, *, timeout):
        sent.append((request, timeout))
        return io.BytesIO(json.dumps({"response": TEXT}).encode())

    monkeypatch.setattr(provider._safe_opener, "open", open_response)
    return provider, sent


@requires_posix
@pytest.mark.parametrize(
    ("change", "diagnostic"),
    [
        ("privacy_grant", "sanitization_unavailable"),
        ("privacy_scope", "sanitization_unavailable"),
        ("body", "request_admission_mismatch"),
        ("header", "request_admission_mismatch"),
        ("proxy", "request_admission_mismatch"),
        ("final_privacy_mutation", "request_admission_mismatch"),
        ("final_privacy_closure", "sanitization_unavailable"),
        ("opener", "sanitization_unavailable"),
        ("none", None),
    ],
)
def test_final_http_boundary_rechecks_privacy_and_sealed_request(
    tmp_path, monkeypatch, http, change, diagnostic
):
    provider, sent = http
    requests = []
    final_authorizations = []
    original_request = ollama.Request

    def capture_request(*args, **kwargs):
        request = original_request(*args, **kwargs)
        requests.append(request)
        return request

    def unexpected_opener(*args, **kwargs):
        pytest.fail("the send callback replaced the selected HTTP opener")

    monkeypatch.setattr(ollama, "Request", capture_request)
    with ExitStack() as scope:

        def current(_grant):
            if not requests:
                return True
            final_authorizations.append(True)
            request = requests[-1]
            if change == "privacy_scope":
                scope.close()
            elif change == "body":
                request.data = b'{"prompt":"changed after screening"}'
            elif change == "header":
                request.add_unredirected_header("X-Synthetic", "changed")
            elif change == "proxy":
                request._tunnel_host = "unapproved.synthetic.example"
            elif change == "opener":
                provider._opener = unexpected_opener
                provider._safe_opener = SimpleNamespace(open=unexpected_opener)
            return True

        def privacy_current(_endpoint):
            if not final_authorizations:
                return True
            if change == "final_privacy_mutation":
                requests[-1].method = "GET"
            elif change == "final_privacy_closure":
                scope.close()
            return change != "privacy_grant"

        privacy = PrivacyDouble()
        scope.enter_context(privacy.scope(provider.endpoint, grant=privacy_current))
        journal = _native_journal(tmp_path)
        request, plan, adapted = _prepare(provider, journal, current=current)
        tracker = ResourceBudgetTracker(ResourceBudget.create(timeout_ms=30_000))
        with capture_provider_usage() as usage:
            if diagnostic is None:
                response = dispatch_primary(
                    provider, request, tracker, plan=plan, adapted=adapted
                )
                assert response.text == TEXT
                assert len(sent) == 1
                assert journal.observe(adapted.grant)[0] == "response_received"
            else:
                with pytest.raises(RequestHeld) as error:
                    dispatch_primary(
                        provider, request, tracker, plan=plan, adapted=adapted
                    )
                assert error.value.diagnostic == diagnostic
                assert sent == []
                (observation,) = usage.snapshot()
                assert observation.state == "not_dispatched"
                assert observation.dispatched_at_ms is None
                assert journal.observe(adapted.grant)[0] == "not_sent"
        assert final_authorizations == [True]
        assert tracker.response_bytes_reserved == 0


@requires_posix
@pytest.mark.parametrize(
    ("screening", "adapted_grant", "privacy_grant", "remaining"),
    [(7, 0, 0, None), (2, 2, 2, None), (1, 2, 1, 2)],
)
def test_screening_and_both_grants_share_the_http_send_deadline(
    tmp_path, monkeypatch, http, screening, adapted_grant, privacy_grant, remaining
):
    provider, sent = http
    now = 100.0
    screened = False

    def verify(packet):
        nonlocal now, screened
        if packet["surface"] == "model_request":
            screened = True
            now += screening

    def current(_grant):
        nonlocal now
        if screened:
            now += adapted_grant
        return True

    def privacy_current(_endpoint):
        nonlocal now
        if screened:
            now += privacy_grant
        return True

    def clock():
        return now

    monkeypatch.setattr(request_packing, "monotonic", clock)
    tracker = ResourceBudgetTracker(
        ResourceBudget.create(timeout_ms=30_000), monotonic=clock
    )
    with PrivacyDouble(verify=verify).scope(provider.endpoint, grant=privacy_current):
        journal = _native_journal(tmp_path)
        request, plan, adapted = _prepare(provider, journal, current=current)
        if remaining is None:
            with pytest.raises(RequestHeld, match="deadline_exceeded"):
                dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)
            assert sent == []
            assert journal.observe(adapted.grant)[0] == "not_sent"
        else:
            response = dispatch_primary(
                provider, request, tracker, plan=plan, adapted=adapted
            )
            assert response.text == TEXT
            [(_, timeout)] = sent
            assert timeout == remaining
    assert screened


def test_privacy_only_debits_screening_from_the_provider_timeout(monkeypatch, http):
    provider, sent = http
    now = 100.0

    def verify(packet):
        nonlocal now
        if packet["surface"] == "model_request":
            now += 2

    monkeypatch.setattr(request_packing, "monotonic", lambda: now)
    with PrivacyDouble(verify=verify).scope(provider.endpoint):
        assert provider.complete(ProviderRequest("Synthetic review")).text == TEXT
    [(_, timeout)] = sent
    assert timeout == 4
