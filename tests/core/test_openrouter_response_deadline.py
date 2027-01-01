"""Absolute deadlines through built-in provider HTTP clients without network I/O."""

import io
import json
import socket
import ssl
from collections import deque
from urllib import request as urllib_request

import pytest

from review_sensei import request_packing
from review_sensei.decision_diagnostics import DecisionReason, DecisionUnavailable
from review_sensei.decision_execution import DecisionExecution
from review_sensei.errors import ProviderError
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import capture_provider_usage
from review_sensei.providers import openrouter, transport
from review_sensei.providers.decision import (
    OllamaDecisionProvider,
    OpenRouterDecisionProvider,
)
from review_sensei.providers.gemini import GeminiProvider
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.request_packing import RequestHeld, dispatch_primary
from tests.core.test_review_decision_adapters import request_for, response_for, settings


class _DripFeed(io.RawIOBase):
    def __init__(self, chunks, delay, clock):
        self.chunks = deque(chunks)
        self.delay = delay
        self.clock = clock
        self.timeout = 1.0
        self.received = 0

    def readable(self):
        return True

    def readinto(self, buffer):
        if not self.chunks:
            return 0
        if self.delay > self.timeout:
            self.clock[0] += self.timeout
            raise TimeoutError("synthetic socket timed out")
        chunk = self.chunks.popleft()
        assert len(chunk) <= len(buffer)
        self.clock[0] += self.delay
        self.received += 1
        buffer[: len(chunk)] = chunk
        return len(chunk)


class _Socket:
    def __init__(self, raw):
        self.raw = raw
        self.stream = io.BufferedReader(raw)
        self.closed = False

    def settimeout(self, timeout):
        self.raw.timeout = timeout

    def connect(self, _address):
        pass

    def setsockopt(self, *_args):
        pass

    def sendall(self, _data):
        pass

    def makefile(self, *_args):
        return self.stream

    def close(self):
        self.closed = True


def _drip_socket(monkeypatch, clock, body, delay, *, phase="headers"):
    status = b"HTTP/1.1 200 OK\r\n"
    headers = b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body)
    chunks = (
        (status, headers[:-2], b"\r\n" + body)
        if phase == "headers"
        else (status + headers, body[:4], body[4:])
    )
    raw = _DripFeed(chunks, delay, clock)
    sock = _Socket(raw)

    def create_connection(address, timeout, _source_address):
        sock.settimeout(timeout)
        sock.connect(address)
        return sock

    monkeypatch.setattr(urllib_request, "getproxies", dict)
    monkeypatch.setattr(request_packing, "monotonic", lambda: clock[0])
    monkeypatch.setattr(transport, "monotonic", lambda: clock[0])

    def no_dns(*_args, **_kwargs):
        pytest.fail("the synthetic socket must never reach system DNS")

    monkeypatch.setattr(socket, "getaddrinfo", no_dns)
    monkeypatch.setattr(socket, "create_connection", create_connection)
    monkeypatch.setattr(socket, "socket", lambda *_: sock)
    monkeypatch.setattr(
        transport,
        "_resolve_before",
        lambda *_: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.1", 443))],
    )
    monkeypatch.setattr(
        ssl.SSLContext, "wrap_socket", lambda _context, _socket, **_: sock
    )
    return sock


@pytest.mark.parametrize(
    ("phase", "delay", "authorization_delay", "expires"),
    [
        ("headers", 0.4, 0, True),
        ("body", 0.4, 0, True),
        ("body", 0.27, 0.25, True),
        ("body", 0.25, 0, False),
    ],
    ids=(
        "slow-headers",
        "slow-body",
        "authorization-consumes-budget",
        "before-deadline",
    ),
)
def test_builtin_openrouter_bounds_the_whole_response(
    monkeypatch, phase, delay, authorization_delay, expires
):
    clock = [0.0]
    body = b'{"choices":[{"finish_reason":"stop","message":{"content":"ok"}}]}'
    sock = _drip_socket(monkeypatch, clock, body, delay, phase=phase)
    raw = sock.raw

    authorize = openrouter.authorize_http_send

    def authorize_after_wait(outbound):
        clock[0] += authorization_delay
        return authorize(outbound)

    monkeypatch.setattr(openrouter, "authorize_http_send", authorize_after_wait)
    provider = openrouter.OpenRouterProvider(
        model="anthropic/claude-3.5-sonnet",
        api_key="synthetic-key",
        routing_policy=openrouter.OpenRouterRoutingPolicy("anthropic"),
        timeout_seconds=1,
    )

    if expires:
        with pytest.raises(
            ProviderError, match="OpenRouter request timed out"
        ) as error:
            provider.complete(ProviderRequest(prompt="synthetic review"))
        assert error.value.transient
        assert clock[0] == pytest.approx(1.0)
        assert raw.received == 2
    else:
        assert (
            provider.complete(ProviderRequest(prompt="synthetic review")).text == "ok"
        )
        assert clock[0] == pytest.approx(0.75)
        assert raw.received == 3
    assert sock.closed
    assert sock.stream.closed
    assert raw.closed


@pytest.mark.parametrize(
    ("review_seconds", "before_verify", "after_verify", "remaining"),
    [
        pytest.param(3, 2, 1, None, id="review-expired"),
        pytest.param(30, 0, 6, None, id="transport-expired"),
        pytest.param(3, 2, 0, 1, id="review-bounds-send"),
        pytest.param(30, 0, 2, 4, id="transport-bounds-send"),
    ],
)
def test_ordinary_http_send_rechecks_remaining_deadline(
    monkeypatch, review_seconds, before_verify, after_verify, remaining
):
    provider = openrouter.OpenRouterProvider(
        model="anthropic/claude-3.5-sonnet",
        api_key="synthetic-key",
        routing_policy=openrouter.OpenRouterRoutingPolicy("anthropic"),
        timeout_seconds=6,
    )
    sent = []
    start = now = 100.0

    def open_response(_request, *, timeout):
        sent.append((timeout, transport._RESPONSE_DEADLINE.get()))
        return io.BytesIO(
            b'{"choices":[{"finish_reason":"stop","message":{"content":"ok"}}]}'
        )

    def clock():
        return now

    monkeypatch.setattr(provider._safe_opener, "open", open_response)
    monkeypatch.setattr(request_packing, "monotonic", clock)
    monkeypatch.setattr(transport, "monotonic", clock)
    tracker = ResourceBudgetTracker(
        ResourceBudget.create(timeout_ms=review_seconds * 1000), monotonic=clock
    )
    verify = openrouter.verify_http_outbound

    def timed_verification(request, timeout):
        nonlocal now
        now += before_verify
        outbound = verify(request, timeout)
        now += after_verify
        return outbound

    monkeypatch.setattr(openrouter, "verify_http_outbound", timed_verification)
    request = ProviderRequest("Synthetic review")
    if remaining is None:
        with capture_provider_usage() as usage:
            with pytest.raises(RequestHeld, match="deadline_exceeded"):
                dispatch_primary(provider, request, tracker)
        assert sent == []
        (observation,) = usage.snapshot()
        assert observation.state == "not_dispatched"
        assert observation.dispatched_at_ms is None
    else:
        assert dispatch_primary(provider, request, tracker).text == "ok"
        assert sent == [
            (remaining, start + min(review_seconds, provider.timeout_seconds))
        ]


@pytest.mark.parametrize(
    ("provider_factory", "payload"),
    [
        (lambda: OllamaProvider(model="synthetic"), {"response": "ok"}),
        (
            lambda: GeminiProvider(model="gemini-3.8-flash", api_key="synthetic"),
            {
                "candidates": [
                    {"finishReason": "STOP", "content": {"parts": [{"text": "ok"}]}}
                ]
            },
        ),
        (
            lambda: OpenAICompatibleProvider(model="gpt-4o-mini", api_key="synthetic"),
            {"choices": [{"finish_reason": "stop", "message": {"content": "ok"}}]},
        ),
    ],
    ids=("ollama", "gemini", "openai-compatible"),
)
@pytest.mark.parametrize(
    ("delay", "expires"),
    [(0.4, True), (0.25, False)],
    ids=("slow-headers", "before-deadline"),
)
def test_peer_primary_built_in_http_deadline(
    monkeypatch, provider_factory, payload, delay, expires
):
    clock = [0.0]
    sock = _drip_socket(monkeypatch, clock, json.dumps(payload).encode(), delay)
    provider = provider_factory()
    request = ProviderRequest("synthetic review", timeout_seconds=1)

    if expires:
        with pytest.raises(ProviderError) as error:
            provider.complete(request)
        assert error.value.transient
        assert clock[0] == pytest.approx(1.0)
        assert sock.raw.received == 2
    else:
        assert provider.complete(request).text == "ok"
        assert clock[0] == pytest.approx(0.75)
    assert sock.closed and sock.stream.closed and sock.raw.closed


@pytest.mark.parametrize("route", ["ollama", "openrouter"])
@pytest.mark.parametrize(
    ("delay", "expires"),
    [(0.4, True), (0.25, False)],
    ids=("slow-headers", "before-deadline"),
)
def test_decision_built_in_http_deadline(monkeypatch, route, delay, expires):
    clock = [0.0]
    configuration = settings(route, timeout_ms=1000)
    response = json.dumps(response_for(configuration)).encode()
    sock = _drip_socket(monkeypatch, clock, response, delay)
    provider = (
        OllamaDecisionProvider(configuration)
        if route == "ollama"
        else OpenRouterDecisionProvider(configuration, key="synthetic")
    )
    tracker = ResourceBudgetTracker(ResourceBudget.create(), monotonic=lambda: clock[0])
    execution = DecisionExecution(tracker, configuration, 8)
    request = request_for(configuration)

    if expires:
        with pytest.raises(DecisionUnavailable) as error:
            provider.evaluate(request, execution)
        assert error.value.reason == DecisionReason.TRANSPORT_TIMEOUT
        assert clock[0] == pytest.approx(1.0)
        assert sock.raw.received == 2
    else:
        assert provider.evaluate(request, execution).answers[0].choice == "uncertain"
        assert clock[0] == pytest.approx(0.75)
    assert execution.calls == 1
    assert sock.closed and sock.stream.closed and sock.raw.closed


@pytest.mark.parametrize(
    ("review_seconds", "transport_seconds", "after_verify", "expected_timeout"),
    [
        pytest.param(1, 30, 0.0, 1.0, id="exact-review-timeout"),
        pytest.param(30, 6, 2.0, 4.0, id="transport-bounded-by-tracker-clock"),
        pytest.param(30, 6, 6.0, None, id="transport-expires-on-tracker-clock"),
    ],
)
def test_http_send_uses_tracker_clock_without_patching_request_packing(
    monkeypatch, review_seconds, transport_seconds, after_verify, expected_timeout
):
    provider = openrouter.OpenRouterProvider(
        model="anthropic/claude-3.5-sonnet",
        api_key="synthetic-key",
        routing_policy=openrouter.OpenRouterRoutingPolicy("anthropic"),
        timeout_seconds=transport_seconds,
    )
    now = 100.0
    sent = []

    def clock():
        return now

    def open_response(_request, *, timeout):
        sent.append(timeout)
        return io.BytesIO(
            b'{"choices":[{"finish_reason":"stop","message":{"content":"ok"}}]}'
        )

    verify = openrouter.verify_http_outbound

    def timed_verification(request, timeout):
        nonlocal now
        outbound = verify(request, timeout)
        now += after_verify
        return outbound

    monkeypatch.setattr(provider._safe_opener, "open", open_response)
    monkeypatch.setattr(openrouter, "verify_http_outbound", timed_verification)
    monkeypatch.setattr(transport, "monotonic", clock)
    tracker = ResourceBudgetTracker(
        ResourceBudget.create(timeout_ms=review_seconds * 1000), monotonic=clock
    )
    request = ProviderRequest("Synthetic review")
    if expected_timeout is None:
        with pytest.raises(RequestHeld, match="deadline_exceeded"):
            dispatch_primary(provider, request, tracker)
        assert sent == []
    else:
        assert dispatch_primary(provider, request, tracker).text == "ok"
        assert sent == [expected_timeout]


def test_authorize_http_send_clamps_float_rounding_to_initial_timeout(monkeypatch):
    from urllib.request import Request

    from review_sensei import request_packing

    t0 = 255.99999999999997
    assert (t0 + 2.0) - t0 > 2.0

    def clock():
        return t0

    monkeypatch.setattr(request_packing, "monotonic", clock)
    monkeypatch.setattr(
        request_packing, "require_provider_send_authorized", lambda: True
    )
    req = Request("https://example.invalid/v1/chat", data=b"{}", method="POST")
    outbound = request_packing.verify_http_outbound(req, 2.0)
    remaining = request_packing.authorize_http_send(outbound)
    assert 0 < remaining <= 2.0
    assert remaining == 2.0
