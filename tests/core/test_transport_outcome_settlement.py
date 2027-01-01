"""Durable primary dispatch outcomes from offline HTTP fixtures."""

import io
import json
from contextlib import nullcontext
from urllib.error import HTTPError

import pytest

from review_sensei.errors import ProviderError, ProviderHTTPRejected, ReviewInputError
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import capture_provider_usage
from review_sensei.providers.gemini import GeminiProvider
from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.providers.openrouter import (
    OpenRouterProvider,
    OpenRouterRoutingPolicy,
)
from review_sensei.request_packing import RequestHeld, dispatch_primary, pack_primary
from review_sensei.transport_intent import DispatchJournal
from tests.core.test_sensei_core_3 import PrivacyDouble
from tests.core.test_sensei_core_4 import (
    PROMPT,
    TASK,
    TEXT,
    _native_journal,
    _native_ollama,
    _prepare,
    _send,
    requires_posix_journal,
)
from tests.support.framed_response import framed_response


class _TimeoutAfterHeaders(io.BytesIO):
    def read(self, size=-1):
        raise TimeoutError("synthetic response body deadline")


@requires_posix_journal
@pytest.mark.parametrize(
    ("response", "error"),
    [
        (_TimeoutAfterHeaders, "timed out"),
        (lambda: io.BytesIO(b'{"response":"partial'), "invalid JSON"),
        (
            lambda: io.BytesIO(b'{"error":"synthetic upstream error"}'),
            "reported an error",
        ),
    ],
    ids=("body-timeout", "truncated-json", "unclassified-error"),
)
def test_uncertain_http_body_keeps_durable_dispatch_pending(
    tmp_path, monkeypatch, response, error
):
    requests = []

    def opener(request, *, timeout, context=None):
        requests.append(request)
        return response()

    provider = _native_ollama(monkeypatch, opener)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    tracker = ResourceBudgetTracker(ResourceBudget())
    with capture_provider_usage() as usage, pytest.raises(ProviderError, match=error):
        dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    (observation,) = usage.snapshot()
    assert observation.state == "response_received"
    assert tracker.response_bytes_reserved == request.max_response_bytes
    reopened = DispatchJournal(journal.path)
    assert reopened.observe(adapted.grant) == ("pending", None)
    next_request, next_plan, next_dispatch = _prepare(provider, reopened, attempt=2)
    with pytest.raises(ReviewInputError, match="^transport_outcome_unsettled$"):
        _send(provider, next_request, next_plan, next_dispatch)
    assert reopened.observe(next_dispatch.grant) == ("unclaimed", None)
    assert len(requests) == 1


@requires_posix_journal
@pytest.mark.parametrize(
    ("adapter", "status"),
    (
        ("chat-gateway", 429),
        ("chat-gateway", 503),
        ("chat-gateway", 504),
        ("chat-first-party", 408),
        ("ollama", 408),
        ("ollama", 429),
        ("ollama", 503),
        ("ollama", 504),
        ("openrouter", 408),
        ("openrouter", 429),
    ),
)
def test_uncertain_http_status_keeps_durable_dispatch_pending(
    tmp_path, monkeypatch, adapter, status
):
    requests = []

    def opener(request, *, timeout, context=None):
        requests.append(request)
        response = framed_response(b"synthetic gateway error", status=status)
        raise HTTPError(
            request.full_url,
            status,
            "Synthetic server failure",
            response.headers,
            response,
        )

    if adapter == "ollama":
        provider = _native_ollama(monkeypatch, opener)
        options = ()
    elif adapter == "openrouter":
        provider = OpenRouterProvider(
            model="anthropic/claude-3.5-sonnet",
            api_key="fixture-key",
            max_output_tokens=128,
            routing_policy=OpenRouterRoutingPolicy(upstream_provider="anthropic"),
        )
        options = (("max_output_tokens", 128), ("upstream", "anthropic"))
        monkeypatch.setattr(provider._safe_opener, "open", opener)
    else:
        gateway = adapter == "chat-gateway"
        options = (("max_output_tokens", 128),)
        provider = OpenAICompatibleProvider(
            base_url=(
                "https://gateway.example.invalid/v1"
                if gateway
                else "https://api.openai.com/v1"
            ),
            model="synthetic-model",
            api_key="fixture-key",
            max_output_tokens=128,
            allow_custom_endpoint=gateway,
            require_completion_metadata=gateway,
        )
        monkeypatch.setattr(provider._safe_opener, "open", opener)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal, options=options)
    tracker = ResourceBudgetTracker(ResourceBudget())
    with (
        capture_provider_usage() as usage,
        pytest.raises(ProviderError, match=f"HTTP {status}") as failure,
    ):
        dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    assert not isinstance(failure.value, ProviderHTTPRejected)
    assert not failure.value.transient
    (observation,) = usage.snapshot()
    assert observation.state == "response_received"
    assert tracker.provider_calls == 1
    assert tracker.charged_input_bytes == plan.input_bytes
    assert tracker.response_bytes_reserved == request.max_response_bytes
    reopened = DispatchJournal(journal.path)
    assert reopened.observe(adapted.grant) == ("pending", None)
    next_request, next_plan, next_dispatch = _prepare(
        provider, reopened, attempt=2, options=options
    )
    with pytest.raises(ReviewInputError, match="^transport_outcome_unsettled$"):
        _send(provider, next_request, next_plan, next_dispatch)
    assert reopened.observe(next_dispatch.grant) == ("unclaimed", None)
    (sent,) = requests
    assert sent.get_method() == "POST"


@requires_posix_journal
def test_first_party_chat_rate_limit_settles_durable_dispatch(tmp_path, monkeypatch):
    def rate_limit(request, *, timeout):
        response = framed_response(b"", status=429)
        raise HTTPError(
            request.full_url, 429, "Synthetic rate limit", response.headers, response
        )

    provider = OpenAICompatibleProvider(
        model="synthetic-model",
        api_key="fixture-key",
        max_output_tokens=128,
        require_completion_metadata=True,
    )
    monkeypatch.setattr(provider._safe_opener, "open", rate_limit)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(
        provider, journal, options=(("max_output_tokens", 128),)
    )
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    with pytest.raises(ProviderHTTPRejected, match="HTTP 429"):
        dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)
    assert (
        DispatchJournal(journal.path).observe(adapted.grant)[0] == "response_received"
    )
    assert tracker.provider_calls == 1
    assert tracker.charged_input_bytes == plan.input_bytes
    assert tracker.response_bytes == tracker.response_bytes_reserved == 0


@pytest.mark.parametrize("capture", (False, True), ids=("local-usage", "caller-usage"))
def test_scoped_final_refusal_releases_only_unused_output(monkeypatch, capture):
    requests = []
    assembled = allow = False

    def opener(request, *, timeout):
        requests.append(request)
        return framed_response(json.dumps({"response": TEXT}).encode())

    def verify(packet):
        nonlocal assembled
        if packet["surface"] == "model_request" and "headers" in packet:
            assembled = True

    provider = _native_ollama(monkeypatch, opener)
    request = ProviderRequest(PROMPT, max_response_bytes=1024)
    tracker = ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=2))
    ceiling = request.max_response_bytes
    with (
        PrivacyDouble(verify=verify).scope(
            provider.endpoint, grant=lambda _: allow or not assembled
        ),
        capture_provider_usage() if capture else nullcontext() as usage,
    ):
        plan = pack_primary(provider, request, require_wire=True)
        with pytest.raises(RequestHeld, match="sanitization_unavailable"):
            dispatch_primary(
                provider, request, tracker, plan=plan, max_total_output_bytes=ceiling
            )
        assert assembled
        assert requests == []
        assert tracker.provider_calls == 1
        assert tracker.charged_input_bytes == plan.input_bytes
        assert tracker.response_bytes == tracker.response_bytes_reserved == 0
        if usage is not None:
            (refusal,) = usage.snapshot()
            assert (refusal.state, refusal.dispatched_at_ms) == ("not_dispatched", None)

        allow = True
        result = dispatch_primary(
            provider, request, tracker, max_total_output_bytes=ceiling
        )

    assert result.text == TEXT
    assert len(requests) == 1
    assert tracker.provider_calls == 2
    assert tracker.charged_input_bytes == 2 * plan.input_bytes
    assert tracker.response_bytes == len(TEXT.encode())


@pytest.mark.parametrize("adapter", ("gemini", "openrouter"))
def test_gateway_timeout_does_not_prove_rejection(monkeypatch, adapter):
    requests = []

    def timeout_error(request, *args, **kwargs):
        requests.append(request)
        raise HTTPError(request.full_url, 504, "Gateway Timeout", {}, None)

    if adapter == "gemini":
        provider = GeminiProvider(model="gemini-2.5-flash", api_key="fixture")
        monkeypatch.setattr(provider._api._opener, "open", timeout_error)
    else:
        provider = OpenRouterProvider(
            model="anthropic/claude-3.5-sonnet",
            api_key="fixture",
            routing_policy=OpenRouterRoutingPolicy(upstream_provider="anthropic"),
            _test_opener=timeout_error,
        )
    with pytest.raises(ProviderError, match="HTTP 504") as failure:
        provider.complete(ProviderRequest(prompt=PROMPT))
    assert not isinstance(failure.value, ProviderHTTPRejected)
    assert not failure.value.transient
    assert len(requests) == 1


@pytest.fixture
def rejecting_provider(monkeypatch):
    requests = []
    provider = OpenAICompatibleProvider(
        model="synthetic-model",
        api_key="fixture-key",
        max_output_tokens=None,
        first_party_only=True,
        require_completion_metadata=True,
    )

    def opener(request, *, timeout):
        requests.append(request)
        if len(requests) == 1:
            response = framed_response(b"", status=429)
            raise HTTPError(
                request.full_url,
                429,
                "Synthetic rate limit",
                response.headers,
                response,
            )
        completion = {
            "model": provider.model,
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {"role": "assistant", "content": TEXT},
                }
            ],
            "usage": {"prompt_tokens": 16, "completion_tokens": 12, "total_tokens": 28},
        }
        return framed_response(json.dumps(completion).encode())

    monkeypatch.setattr(provider._safe_opener, "open", opener)
    return provider, requests


@requires_posix_journal
def test_definitive_http_rejection_settles_and_allows_another_claim(
    tmp_path, rejecting_provider
):
    provider, requests = rejecting_provider
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    tracker = ResourceBudgetTracker(
        ResourceBudget(
            max_provider_calls=2, max_output_bytes=request.max_response_bytes
        )
    )
    with pytest.raises(ProviderHTTPRejected, match="HTTP 429"):
        dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    reopened = DispatchJournal(journal.path)
    state, receipt = reopened.observe(adapted.grant)
    assert state == "response_received"
    assert receipt is not None and json.loads(receipt)["state"] == "response_received"
    assert len(requests) == tracker.provider_calls == 1
    assert tracker.charged_input_bytes == plan.input_bytes == len(requests[0].data)
    assert tracker.response_bytes == tracker.response_bytes_reserved == 0

    next_request, next_plan, next_dispatch = _prepare(provider, reopened, attempt=2)
    total_input_bytes = plan.input_bytes + next_plan.input_bytes
    with pytest.raises(RequestHeld, match="prompt_budget"):
        dispatch_primary(
            provider,
            next_request,
            tracker,
            plan=next_plan,
            adapted=next_dispatch,
            transport_retry=True,
            max_total_input_bytes=total_input_bytes - 1,
        )
    assert reopened.observe(next_dispatch.grant) == ("unclaimed", None)
    assert len(requests) == tracker.provider_calls == 1
    assert tracker.charged_input_bytes == plan.input_bytes

    response = dispatch_primary(
        provider,
        next_request,
        tracker,
        plan=next_plan,
        adapted=next_dispatch,
        transport_retry=True,
        max_total_input_bytes=total_input_bytes,
    )
    assert response.text == TEXT
    assert reopened.observe(next_dispatch.grant)[0] == "response_received"
    assert len(requests) == tracker.provider_calls == 2
    assert tracker.charged_input_bytes == total_input_bytes
    assert tracker.response_bytes == len(TEXT.encode())
    assert tracker.response_bytes_reserved == 0


@requires_posix_journal
@pytest.mark.parametrize(
    ("max_calls", "input_shortfall"),
    [(2, 1), (1, 0), (2, 0)],
    ids=("input-one-byte-short", "call-limit", "exact-fit"),
)
def test_reopened_http_rejection_releases_only_the_output_reservation(
    tmp_path, rejecting_provider, max_calls, input_shortfall
):
    provider, requests = rejecting_provider
    response_limit = 1024
    fixture_request = ProviderRequest(PROMPT, max_response_bytes=response_limit)
    input_bytes = pack_primary(provider, fixture_request, require_wire=True).input_bytes
    private = tmp_path / "native"
    private.mkdir(mode=0o700)
    journal = DispatchJournal.create(
        private / "dispatch.sqlite",
        task=TASK,
        max_calls=max_calls,
        max_input_bytes=2 * input_bytes - input_shortfall,
        max_output_bytes=response_limit,
    )
    request, plan, adapted = _prepare(provider, journal)
    assert (plan.input_bytes, request.max_response_bytes) == (
        input_bytes,
        response_limit,
    )
    with pytest.raises(ProviderHTTPRejected, match="HTTP 429"):
        _send(provider, request, plan, adapted)

    reopened = DispatchJournal(journal.path)
    assert reopened.observe(adapted.grant)[0] == "response_received"
    next_request, next_plan, next_dispatch = _prepare(provider, reopened, attempt=2)
    assert (next_plan.input_bytes, next_request.max_response_bytes) == (
        input_bytes,
        response_limit,
    )
    # A fresh tracker isolates the reopened journal's accounting. Only a zero
    # output debit leaves room to reserve the full response limit again.
    if input_shortfall or max_calls == 1:
        with pytest.raises(ReviewInputError, match="^transport_budget_exhausted$"):
            _send(provider, next_request, next_plan, next_dispatch)
        assert reopened.observe(next_dispatch.grant) == ("unclaimed", None)
        assert len(requests) == 1
    else:
        assert _send(provider, next_request, next_plan, next_dispatch).text == TEXT
        assert reopened.observe(next_dispatch.grant)[0] == "response_received"
        assert len(requests) == 2
