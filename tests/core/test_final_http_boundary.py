"""Offline checks for combined privacy and send authorization."""

import io
import json
import os
from contextlib import ExitStack, nullcontext
from contextvars import copy_context
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from review_sensei import request_packing
from review_sensei.models import ProviderRequest
from review_sensei.outbound_privacy import OutboundPrivacyRefused
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import capture_provider_usage
from review_sensei.providers import ollama, transport
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.providers.openrouter import (
    OpenRouterProvider,
    OpenRouterRoutingPolicy,
)
from review_sensei.request_packing import RequestHeld, dispatch_primary
from review_sensei.transport_intent import DispatchJournal
from tests.core.test_sensei_core_3 import AUTH, PrivacyDouble
from tests.core.test_sensei_core_4 import TEXT, _native_journal, _prepare
from tests.support.framed_response import framed_response

requires_posix = pytest.mark.skipif(
    os.name != "posix", reason="native dispatch journals require POSIX"
)


def _use_clock(monkeypatch, clock):
    monkeypatch.setattr(request_packing, "monotonic", clock)
    monkeypatch.setattr(transport, "monotonic", clock)


@pytest.fixture
def http(monkeypatch):
    provider = OllamaProvider(model="synthetic:1", timeout_seconds=6)
    assert provider._safe_opener is not None
    sent = []

    def open_response(request, *, timeout):
        sent.append((request, timeout, transport._RESPONSE_DEADLINE.get()))
        return io.BytesIO(json.dumps({"response": TEXT}).encode())

    monkeypatch.setattr(provider._safe_opener, "open", open_response)
    return provider, sent


@requires_posix
@pytest.mark.parametrize(
    ("change", "diagnostic"),
    [
        ("privacy_revokes_dispatch", "sanitization_unavailable"),
        ("dispatch_revokes_privacy", "sanitization_unavailable"),
        ("authority_unavailable", "sanitization_unavailable"),
        ("privacy_scope", "sanitization_unavailable"),
        ("body", "request_admission_mismatch"),
        ("header", "request_admission_mismatch"),
        ("proxy", "request_admission_mismatch"),
        ("method", "request_admission_mismatch"),
        ("opener", "sanitization_unavailable"),
        ("none", None),
    ],
)
def test_final_http_boundary_rechecks_privacy_and_sealed_request(
    tmp_path, monkeypatch, http, change, diagnostic
):
    provider, sent = http
    requests = []
    in_final_send = False
    checked = []
    exercised = set()
    live = {"privacy": True, "dispatch": True}
    original_request = ollama.Request
    authorize = ollama.authorize_http_send

    def capture_request(*args, **kwargs):
        request = original_request(*args, **kwargs)
        requests.append(request)
        return request

    def unexpected_opener(*args, **kwargs):
        pytest.fail("the send callback replaced the selected HTTP opener")

    def final_send(outbound):
        nonlocal in_final_send
        in_final_send = True
        try:
            return authorize(outbound)
        finally:
            in_final_send = False

    monkeypatch.setattr(ollama, "Request", capture_request)
    monkeypatch.setattr(ollama, "authorize_http_send", final_send)
    with ExitStack() as scope:

        def individual_grant(name):
            assert not in_final_send, "composed sends must use the combined authority"
            return live[name]

        def combined_send(endpoint, grant):
            assert in_final_send
            checked.append((endpoint, grant))
            if change == "none":
                return all(live.values())
            exercised.add(change)
            request = requests[-1]
            if change == "privacy_revokes_dispatch":
                live["dispatch"] = False
            elif change == "dispatch_revokes_privacy":
                live["privacy"] = False
            elif change == "authority_unavailable":
                raise RuntimeError("synthetic authority unavailable")
            elif change == "privacy_scope":
                scope.close()
            elif change == "body":
                request.data = b'{"prompt":"changed after screening"}'
            elif change == "header":
                request.add_unredirected_header("X-Synthetic", "changed")
            elif change == "proxy":
                request._tunnel_host = "unapproved.synthetic.example"
            elif change == "method":
                request.method = "GET"
            elif change == "opener":
                provider._opener = unexpected_opener
                provider._safe_opener = SimpleNamespace(open=unexpected_opener)
            return all(live.values())

        privacy = PrivacyDouble()
        scope.enter_context(
            privacy.scope(
                provider.endpoint,
                grant=lambda _: individual_grant("privacy"),
                combined_send_is_current=combined_send,
            )
        )
        journal = _native_journal(tmp_path)
        request, plan, adapted = _prepare(
            provider, journal, current=lambda _: individual_grant("dispatch")
        )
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
                assert exercised == {change}
        assert checked == [(provider.endpoint, adapted.grant)]
        assert live == {
            "privacy": change != "dispatch_revokes_privacy",
            "dispatch": change != "privacy_revokes_dispatch",
        }
        assert tracker.response_bytes_reserved == 0


@requires_posix
@pytest.mark.parametrize("route", ["openai-compatible", "openrouter"])
@pytest.mark.parametrize("allowed", [True, False], ids=["approved", "joint-refusal"])
def test_remote_final_http_boundary_requires_combined_authority(
    tmp_path, monkeypatch, route, allowed
):
    options = (("max_output_tokens", 64),)
    envelope = {"choices": [{"finish_reason": "stop", "message": {"content": TEXT}}]}
    if route == "openai-compatible":
        provider = OpenAICompatibleProvider(
            model="gpt-4o-mini", api_key=AUTH, max_output_tokens=64
        )
    else:
        provider = OpenRouterProvider(
            model="openai/gpt-4o-mini",
            api_key=AUTH,
            routing_policy=OpenRouterRoutingPolicy("openai"),
            max_output_tokens=64,
        )
        options += (("upstream", "openai"),)
        envelope["provider"] = "OpenAI"
    envelope["model"] = provider.model
    assert provider.name == route
    response_body = json.dumps(envelope).encode()
    opener = Mock(side_effect=lambda *_args, **_kwargs: framed_response(response_body))
    monkeypatch.setattr(provider._safe_opener, "open", opener)
    journal = _native_journal(tmp_path)
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    privacy = PrivacyDouble()
    destination_is_current = Mock(return_value=True)
    dispatch_is_current = Mock(return_value=True)

    def combined_send(endpoint, grant):
        assert journal.observe(grant) == ("pending", None)
        assert "model_request" in privacy.surfaces
        assert tracker.response_bytes_reserved == request.max_response_bytes
        opener.assert_not_called()
        return allowed

    combined = Mock(side_effect=combined_send)
    with (
        privacy.scope(
            provider.endpoint,
            grant=destination_is_current,
            combined_send_is_current=combined,
        ),
        capture_provider_usage() as usage,
    ):
        request, plan, adapted = _prepare(
            provider, journal, current=dispatch_is_current, options=options
        )
        if allowed:
            response = dispatch_primary(
                provider, request, tracker, plan=plan, adapted=adapted
            )
            assert response.text == TEXT
        else:
            with pytest.raises(RequestHeld, match="sanitization_unavailable"):
                dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    combined.assert_called_once_with(provider.endpoint, adapted.grant)
    destination_is_current.assert_called_with(provider.endpoint)
    dispatch_is_current.assert_called_with(adapted.grant)
    state, raw = DispatchJournal(journal.path).observe(adapted.grant)
    assert raw is not None
    receipt = json.loads(raw)
    assert receipt["grant_binding"] == adapted.grant.binding
    assert receipt["state"] == state
    (observation,) = usage.snapshot()
    if allowed:
        opener.assert_called_once()
        assert state == observation.state == "response_received"
        assert tracker.response_bytes == len(TEXT.encode())
    else:
        opener.assert_not_called()
        assert state == "not_sent"
        assert observation.state == "not_dispatched"
        assert observation.dispatched_at_ms is None
        assert tracker.response_bytes == 0
    assert tracker.response_bytes_reserved == 0


@requires_posix
@pytest.mark.parametrize("change", ["entered", "replaced", "exited"])
def test_privacy_proof_scope_mismatch_holds_before_claim(tmp_path, http, change):
    provider, sent = http
    journal = _native_journal(tmp_path)
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    checks = []

    def private_scope():
        return PrivacyDouble().scope(
            provider.endpoint, combined_send_is_current=lambda *_: True
        )

    def claim_grant_is_current(grant):
        checks.append(grant)
        return True

    with private_scope() if change != "entered" else nullcontext():
        request, plan, adapted = _prepare(
            provider, journal, current=claim_grant_is_current
        )

    with (
        private_scope() if change != "exited" else nullcontext(),
        capture_provider_usage() as usage,
        pytest.raises(RequestHeld, match="sanitization_unavailable"),
    ):
        dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    assert checks == []
    assert sent == []
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert usage.snapshot() == ()
    assert tracker.provider_calls == tracker.response_bytes_reserved == 0


@requires_posix
@pytest.mark.parametrize("close_on", [1, 2], ids=["before-claim", "after-claim"])
def test_privacy_proof_is_rechecked_after_authorization_callback(
    tmp_path, http, close_on
):
    provider, sent = http
    journal = _native_journal(tmp_path)
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    checks = []
    with ExitStack() as scope:
        scope.enter_context(
            PrivacyDouble().scope(
                provider.endpoint, combined_send_is_current=lambda *_: True
            )
        )

        def claim_grant_is_current(grant):
            checks.append(grant)
            if len(checks) == close_on:
                scope.close()
            return True

        request, plan, adapted = _prepare(
            provider, journal, current=claim_grant_is_current
        )
        with (
            capture_provider_usage() as usage,
            pytest.raises(RequestHeld, match="sanitization_unavailable"),
        ):
            dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    assert checks == [adapted.grant] * close_on
    assert sent == []
    if close_on == 1:
        assert journal.observe(adapted.grant) == ("unclaimed", None)
        assert usage.snapshot() == ()
    else:
        assert journal.observe(adapted.grant)[0] == "not_sent"
        (observation,) = usage.snapshot()
        assert observation.state == "not_dispatched"
        assert observation.dispatched_at_ms is None
    assert tracker.provider_calls == close_on - 1
    assert tracker.response_bytes_reserved == 0


@requires_posix
def test_retained_closed_privacy_scope_holds_before_claim(tmp_path, http):
    provider, sent = http
    journal = _native_journal(tmp_path)
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    with PrivacyDouble().scope(
        provider.endpoint, combined_send_is_current=lambda *_: True
    ):
        request, plan, adapted = _prepare(provider, journal)
        retained = copy_context()

    with pytest.raises(RequestHeld, match="sanitization_unavailable"):
        retained.run(
            dispatch_primary, provider, request, tracker, plan=plan, adapted=adapted
        )

    assert sent == []
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert tracker.provider_calls == tracker.response_bytes_reserved == 0


@requires_posix
def test_composed_send_without_combined_authority_holds_before_claim(tmp_path, http):
    provider, sent = http
    journal = _native_journal(tmp_path)
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    with PrivacyDouble().scope(provider.endpoint):
        request, plan, adapted = _prepare(provider, journal)
        with (
            capture_provider_usage() as usage,
            pytest.raises(RequestHeld, match="sanitization_unavailable"),
        ):
            dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)
    assert sent == []
    assert usage.snapshot() == ()
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert tracker.provider_calls == tracker.response_bytes_reserved == 0


@requires_posix
def test_composed_send_cannot_fall_back_when_privacy_closes_during_assembly(
    tmp_path, monkeypatch, http
):
    provider, sent = http
    journal = _native_journal(tmp_path)
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    request_type = ollama.Request

    with ExitStack() as scope:

        def close_during_assembly(*args, **kwargs):
            request = request_type(*args, **kwargs)
            scope.close()
            return request

        def unexpected_authorization(*_):
            pytest.fail("a closed privacy scope cannot authorize a send")

        monkeypatch.setattr(ollama, "Request", close_during_assembly)
        scope.enter_context(
            PrivacyDouble().scope(
                provider.endpoint, combined_send_is_current=unexpected_authorization
            )
        )
        request, plan, adapted = _prepare(provider, journal)
        with pytest.raises(RequestHeld, match="sanitization_unavailable"):
            dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    assert sent == []
    assert journal.observe(adapted.grant)[0] == "not_sent"
    assert tracker.response_bytes_reserved == 0


@requires_posix
@pytest.mark.parametrize(
    ("screening", "combined_grant", "remaining"),
    [(7, 0, None), (2, 4, None), (1, 3, 2)],
)
def test_screening_and_both_grants_share_the_http_send_deadline(
    tmp_path, monkeypatch, http, screening, combined_grant, remaining
):
    provider, sent = http
    start = now = 100.0
    screened = False
    checked = []

    def verify(packet):
        nonlocal now, screened
        if packet["surface"] == "model_request":
            screened = True
            now += screening

    def combined_send(endpoint, grant):
        nonlocal now
        assert screened
        checked.append((endpoint, grant))
        now += combined_grant
        return True

    def clock():
        return now

    _use_clock(monkeypatch, clock)
    tracker = ResourceBudgetTracker(
        ResourceBudget.create(timeout_ms=30_000), monotonic=clock
    )
    with PrivacyDouble(verify=verify).scope(
        provider.endpoint, combined_send_is_current=combined_send
    ):
        journal = _native_journal(tmp_path)
        request, plan, adapted = _prepare(provider, journal)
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
            [(_, timeout, deadline)] = sent
            assert timeout == remaining
            assert deadline == start + provider.timeout_seconds
    assert screened
    assert checked == (
        []
        if screening >= provider.timeout_seconds
        else [(provider.endpoint, adapted.grant)]
    )


def test_privacy_only_debits_screening_from_the_provider_timeout(monkeypatch, http):
    provider, sent = http
    start = now = 100.0

    def verify(packet):
        nonlocal now
        if packet["surface"] == "model_request":
            now += 2

    _use_clock(monkeypatch, lambda: now)
    with PrivacyDouble(verify=verify).scope(provider.endpoint):
        assert provider.complete(ProviderRequest("Synthetic review")).text == TEXT
    [(_, timeout, deadline)] = sent
    assert timeout == 4
    assert deadline == start + provider.timeout_seconds


@pytest.mark.parametrize(
    "journaled",
    (False, pytest.param(True, marks=requires_posix)),
    ids=("standalone", "journaled"),
)
@pytest.mark.parametrize(
    ("screening_seconds", "refuse", "error", "message"),
    [
        pytest.param(1, False, None, "", id="timely"),
        pytest.param(3, False, RequestHeld, "deadline_exceeded", id="late"),
        pytest.param(
            3,
            True,
            OutboundPrivacyRefused,
            "outbound privacy verification refused",
            id="late-refusal",
        ),
    ],
)
def test_response_verification_obeys_review_deadline(
    tmp_path, monkeypatch, http, journaled, screening_seconds, refuse, error, message
):
    provider, sent = http
    start = now = 100.0

    def clock():
        return now

    def verify(packet):
        nonlocal now
        if packet["surface"] == "review_response":
            assert len(sent) == 1
            assert tracker.remaining_seconds() == 2
            now += screening_seconds
            if refuse:
                raise ValueError("synthetic privacy refusal")

    _use_clock(monkeypatch, clock)
    tracker = ResourceBudgetTracker(
        ResourceBudget.create(timeout_ms=2000), monotonic=clock
    )
    with (
        PrivacyDouble(verify=verify).scope(
            provider.endpoint, combined_send_is_current=lambda *_: True
        ),
        capture_provider_usage() as usage,
    ):
        if journaled:
            journal = _native_journal(tmp_path)
            request, plan, adapted = _prepare(provider, journal)
        else:
            request, plan, adapted = ProviderRequest("Synthetic review"), None, None
        if error is None:
            result = dispatch_primary(
                provider, request, tracker, plan=plan, adapted=adapted
            )
            assert result.text == TEXT
        else:
            with pytest.raises(error, match=message):
                dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    [(outbound, _, _)] = sent
    assert now == start + screening_seconds
    (observation,) = usage.snapshot()
    assert observation.state == "response_received"
    assert tracker.provider_calls == 1
    assert tracker.charged_input_bytes == len(outbound.data)
    assert tracker.response_bytes == len(TEXT.encode())
    assert tracker.response_bytes_reserved == 0
    if adapted is not None:
        assert (
            DispatchJournal(adapted.journal.path).observe(adapted.grant)[0]
            == "response_received"
        )


@requires_posix
def test_accounted_response_is_withheld_if_settlement_exhausts_deadline(
    tmp_path, monkeypatch, http
):
    provider, sent = http
    journal = _native_journal(tmp_path)
    now = 100.0

    def clock():
        return now

    settle = journal._settle

    def settle_at_deadline(*args, **kwargs):
        nonlocal now
        settle(*args, **kwargs)
        now += 2

    _use_clock(monkeypatch, clock)
    monkeypatch.setattr(journal, "_settle", settle_at_deadline)
    tracker = ResourceBudgetTracker(
        ResourceBudget.create(timeout_ms=2000), monotonic=clock
    )
    request, plan, adapted = _prepare(provider, journal)

    with pytest.raises(RequestHeld, match="deadline_exceeded"):
        dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    assert len(sent) == tracker.provider_calls == 1
    assert tracker.response_bytes == len(TEXT.encode())
    assert tracker.response_bytes_reserved == 0
    assert (
        DispatchJournal(journal.path).observe(adapted.grant)[0] == "response_received"
    )


def test_privacy_check_rejects_scope_closed_during_verifier():
    from review_sensei.outbound_privacy import privacy_run, require_outbound_clean

    active_run = None

    def close_during_verify(packet):
        assert active_run is not None
        active_run.active = False

    with PrivacyDouble(verify=close_during_verify).scope("http://127.0.0.1:11434"):
        active_run = privacy_run()
        assert active_run is not None
        with pytest.raises(
            OutboundPrivacyRefused, match="outbound privacy verification refused"
        ):
            require_outbound_clean({"ok": True}, surface="report")


def test_authorize_http_send_rechecks_privacy_scope_inside_attempt_lock(
    monkeypatch, http
):
    provider, sent = http
    original_bound = request_packing.bound_send_timeout
    captured = []

    with ExitStack() as scope:
        scope.enter_context(PrivacyDouble().scope(provider.endpoint))

        def close_inside_lock(timeout):
            remaining = original_bound(timeout)
            attempt = request_packing._attempt.get()
            if attempt is not None and attempt.lock.locked():
                captured.append(attempt)
                scope.close()
            return remaining

        monkeypatch.setattr(request_packing, "bound_send_timeout", close_inside_lock)
        with pytest.raises(RequestHeld) as refused:
            provider.complete(ProviderRequest("Synthetic review"))

    assert refused.value.diagnostic == "sanitization_unavailable"
    assert len(captured) == 1
    assert captured[0].http_verified is False
    assert sent == []


def test_privacy_scope_close_while_grant_blocked_refuses_without_sanitize(http):
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import contextmanager
    from threading import Event

    from review_sensei.request_packing import pack_primary

    provider, sent = http
    entered, release, session_closed = Event(), Event(), Event()
    sanitize_calls = []

    class TrackingPrivacy(PrivacyDouble):
        @contextmanager
        def session(self):
            try:
                yield self
            finally:
                self.mapping.clear()
                session_closed.set()

        def sanitize(self, packet, *, native_action):
            sanitize_calls.append(packet)
            return super().sanitize(packet, native_action=native_action)

    def blocked_grant(_endpoint):
        entered.set()
        assert release.wait(timeout=5)
        return True

    backend = TrackingPrivacy()
    with ExitStack() as scope:
        scope.enter_context(backend.scope(provider.endpoint, grant=blocked_grant))
        ctx = copy_context()
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(
                ctx.run, pack_primary, provider, ProviderRequest("Synthetic review")
            )
            try:
                assert entered.wait(timeout=5)
                scope.close()
                assert session_closed.is_set()
            finally:
                release.set()
            with pytest.raises(RequestHeld) as refused:
                future.result(timeout=5)
            assert refused.value.diagnostic == "sanitization_unavailable"

    assert sanitize_calls == []
    assert sent == []


def test_privacy_scope_close_waits_for_in_flight_sanitize_before_teardown(http):
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import contextmanager
    from threading import Event

    from review_sensei.request_packing import pack_primary

    provider, sent = http
    ready, close_now = Event(), Event()
    in_sanitize, finish_sanitize, session_closed = Event(), Event(), Event()
    owner_ctx = []

    class BlockingSanitizePrivacy(PrivacyDouble):
        @contextmanager
        def session(self):
            try:
                yield self
            finally:
                self.mapping.clear()
                session_closed.set()

        def sanitize(self, packet, *, native_action):
            in_sanitize.set()
            assert finish_sanitize.wait(timeout=5)
            assert not session_closed.is_set()
            return super().sanitize(packet, native_action=native_action)

    backend = BlockingSanitizePrivacy()

    def run_scope_owner():
        with backend.scope(provider.endpoint):
            owner_ctx.append(copy_context())
            ready.set()
            assert close_now.wait(timeout=5)

    with ThreadPoolExecutor(max_workers=2) as executor:
        owner = executor.submit(run_scope_owner)
        projector = None
        try:
            assert ready.wait(timeout=5)
            projector = executor.submit(
                owner_ctx[0].run,
                pack_primary,
                provider,
                ProviderRequest("Synthetic review"),
            )
            assert in_sanitize.wait(timeout=5)
            close_now.set()
            assert not session_closed.wait(timeout=0.05)
            assert not owner.done()
        finally:
            close_now.set()
            finish_sanitize.set()
        owner.result(timeout=5)
        assert session_closed.is_set()
        assert projector is not None
        with pytest.raises(RequestHeld) as refused:
            projector.result(timeout=5)
        assert refused.value.diagnostic == "sanitization_unavailable"

    assert sent == []
