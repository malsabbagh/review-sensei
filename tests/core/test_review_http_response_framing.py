"""HTTP frame completeness at the native review and settlement boundary."""

import io
import json
from dataclasses import replace
from unittest.mock import Mock

import pytest

from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.llm_routing import NativeTransportPolicy, TransportRequest
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.providers.openrouter import (
    OpenRouterProvider,
    OpenRouterRoutingPolicy,
)
from review_sensei.request_packing import (
    dispatch_primary,
    pack_primary,
    primary_intent_digest,
)
from review_sensei.transport_intent import AdaptedDispatch, DispatchGrant
from tests.core.test_review_decision_adapters import http_response
from tests.core.test_sensei_core_4 import (
    REQUEST,
    TASK,
    TEXT,
    _native_journal,
    requires_posix_journal,
)


@requires_posix_journal
@pytest.mark.parametrize("name", ["ollama", "openrouter"])
@pytest.mark.parametrize(
    ("framing", "trailers", "failure"),
    [
        ("Content-Length: {size}\r\n", None, None),
        ("", None, None),
        ("Transfer-Encoding: chunked\r\n", b"\r\n", None),
        ("Transfer-Encoding: chunked\r\n", b"X-Fixture: complete\r\n\r\n", None),
        ("Transfer-Encoding: chunked\r\n", b"", "HTTP response was truncated"),
        (
            "Transfer-Encoding: chunked\r\n",
            b"X-Fixture: incomplete\r\n",
            "HTTP response was truncated",
        ),
        ("Transfer-Encoding: chunked\r\n", b"\n", "HTTP response was truncated"),
        ("Content-Length: {longer}\r\n", None, "HTTP response was truncated"),
        ("Content-Length: invalid\r\n", None, "invalid HTTP Content-Length"),
        (
            "Content-Length: {size}\r\nContent-Length: {longer}\r\n",
            None,
            "ambiguous HTTP framing",
        ),
        (
            "Transfer-Encoding: chunked\r\nContent-Length: {size}\r\n",
            None,
            "ambiguous HTTP framing",
        ),
    ],
    ids=[
        "complete",
        "unframed",
        "chunked",
        "complete-trailers",
        "missing-trailer-terminator",
        "unterminated-trailers",
        "lf-only-trailer-terminator",
        "premature-eof",
        "malformed",
        "duplicate",
        "mixed",
    ],
)
def test_adapted_review_requires_valid_response_framing(
    tmp_path, monkeypatch, name, framing, trailers, failure
):
    if name == "ollama":
        provider = OllamaProvider(model="synthetic:1")
        options = ()
        envelope = {
            "model": provider.model,
            "response": TEXT,
            "done": True,
            "done_reason": "stop",
        }
    else:
        provider = OpenRouterProvider(
            model="anthropic/synthetic",
            api_key="synthetic-key",
            routing_policy=OpenRouterRoutingPolicy("anthropic"),
            max_output_tokens=64,
        )
        options = (("max_output_tokens", 64), ("upstream", "anthropic"))
        envelope = {
            "model": provider.model,
            "provider": "Anthropic",
            "choices": [{"finish_reason": "stop", "message": {"content": TEXT}}],
        }
    body = json.dumps(envelope).encode()
    response_limit = len(body) if trailers is not None else 1024
    headers = (
        "HTTP/1.1 200 OK\r\n"
        + framing.format(size=len(body), longer=len(body) + 1)
        + "\r\n"
    )
    if trailers is not None:
        body = f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n" + trailers
    response = http_response(io.BytesIO(headers.encode() + body))
    read = Mock(wraps=response.read)
    monkeypatch.setattr(response, "read", read)
    opener = Mock(return_value=response)
    monkeypatch.setattr(provider._safe_opener, "open", opener)

    route = TransportRequest(
        name, provider.model, "api", "local-fixture", "operator", options=options
    )
    policy = NativeTransportPolicy(route, provider.endpoint)
    journal = _native_journal(tmp_path)
    request = ProviderRequest(
        "Review this synthetic change.", max_response_bytes=response_limit
    )
    plan = pack_primary(provider, request, require_wire=True)
    grant = DispatchGrant(
        journal.identity,
        TASK,
        "primary",
        REQUEST,
        1,
        policy.resolve(route),
        primary_intent_digest(provider, request, plan),
        request.max_response_bytes,
    )
    adapted = AdaptedDispatch(policy, route, grant, journal, lambda _: True)
    tracker = ResourceBudgetTracker(ResourceBudget.create())

    if failure:
        with pytest.raises(ProviderError, match=failure) as refused:
            dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)
        assert not refused.value.transient
        if failure != "HTTP response was truncated":
            read.assert_not_called()
        assert journal.observe(grant) == ("pending", None)
        assert tracker.response_bytes_reserved == request.max_response_bytes
        retry = replace(adapted, grant=replace(grant, attempt=2))
        with pytest.raises(ReviewInputError, match="transport_outcome_unsettled"):
            dispatch_primary(
                provider,
                request,
                tracker,
                plan=pack_primary(provider, request, require_wire=True),
                adapted=retry,
                transport_retry=True,
            )
        assert journal.observe(retry.grant) == ("unclaimed", None)
    else:
        assert (
            dispatch_primary(
                provider, request, tracker, plan=plan, adapted=adapted
            ).text
            == TEXT
        )
        assert journal.observe(grant)[0] == "response_received"
        assert tracker.response_bytes_reserved == 0
    opener.assert_called_once()
    assert response.isclosed()
