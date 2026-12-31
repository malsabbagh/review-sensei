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
from review_sensei.providers.transport import (
    _CancellationSafeHTTPResponse,
    has_request_deadline,
)
from review_sensei.request_packing import (
    dispatch_primary,
    pack_primary,
    primary_intent_digest,
)
from review_sensei.transport_intent import (
    AdaptedDispatch,
    DispatchGrant,
    DispatchGrantFence,
)
from tests.core.test_sensei_core_4 import (
    REQUEST,
    TASK,
    TEXT,
    _native_journal,
    requires_posix_journal,
)

_CRLF = b"\r\n"
_CHUNKED = "Transfer-Encoding: chunked\r\n"


class _ResponseStream(io.BytesIO):
    def __init__(self, head, body):
        super().__init__(head + body)
        self.head_bytes = len(head)
        self.body_bytes_read = 0

    def readinto1(self, buffer):
        head_remaining = self.head_bytes - self.tell()
        if head_remaining > 0:
            # Deliver the head separately so buffering cannot prefetch body bytes.
            return super().readinto1(memoryview(buffer)[:head_remaining])
        received = super().readinto1(buffer)
        self.body_bytes_read += received
        return received


@requires_posix_journal
@pytest.mark.parametrize("name", ["ollama", "openrouter"])
@pytest.mark.parametrize(
    ("framing", "trailers", "invalid_chunk", "failure", "reads_body"),
    [
        pytest.param(
            "Content-Length: {size}\r\n", None, None, None, True, id="complete"
        ),
        pytest.param("", None, None, None, True, id="unframed"),
        pytest.param(_CHUNKED, _CRLF, None, None, True, id="chunked"),
        pytest.param(
            _CHUNKED,
            b"X-Fixture: complete\r\n\r\n",
            None,
            None,
            True,
            id="complete-trailers",
        ),
        pytest.param(
            "Transfer-Encoding: \tChUnKeD \t\r\n",
            _CRLF,
            None,
            None,
            True,
            id="chunked-ows",
        ),
        pytest.param(
            _CHUNKED,
            b"",
            None,
            "HTTP response was truncated",
            True,
            id="missing-trailer-terminator",
        ),
        pytest.param(
            _CHUNKED,
            b"X-Fixture: incomplete\r\n",
            None,
            "HTTP response was truncated",
            True,
            id="unterminated-trailers",
        ),
        pytest.param(
            _CHUNKED,
            b"\n",
            None,
            "HTTP response was truncated",
            True,
            id="lf-only-trailer-terminator",
        ),
        pytest.param(
            _CHUNKED,
            _CRLF,
            0,
            "invalid HTTP chunk delimiter",
            True,
            id="invalid-first-chunk-delimiter",
        ),
        pytest.param(
            _CHUNKED,
            _CRLF,
            1,
            "invalid HTTP chunk delimiter",
            True,
            id="invalid-final-chunk-delimiter",
        ),
        pytest.param(
            "Content-Length: {longer}\r\n",
            None,
            None,
            "HTTP response was truncated",
            True,
            id="premature-eof",
        ),
        pytest.param(
            "Content-Length: invalid\r\n",
            None,
            None,
            "invalid HTTP Content-Length",
            False,
            id="malformed",
        ),
        pytest.param(
            "Content-Length: {size}\r\nContent-Length: {longer}\r\n",
            None,
            None,
            "ambiguous HTTP framing",
            False,
            id="duplicate",
        ),
        pytest.param(
            "Transfer-Encoding: chunked\r\nContent-Length: {size}\r\n",
            None,
            None,
            "ambiguous HTTP framing",
            False,
            id="mixed",
        ),
        pytest.param(
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
            _CRLF,
            None,
            "ambiguous HTTP framing",
            False,
            id="duplicate-transfer",
        ),
        pytest.param(
            "Transfer-Encoding: gzip\r\n",
            None,
            None,
            "unsupported HTTP Transfer-Encoding",
            False,
            id="unsupported-transfer",
        ),
        pytest.param(
            "Transfer-Encoding: gzip, chunked\r\n",
            None,
            None,
            "unsupported HTTP Transfer-Encoding",
            False,
            id="stacked-transfer",
        ),
    ],
)
def test_adapted_review_requires_valid_response_framing(
    tmp_path, monkeypatch, name, framing, trailers, invalid_chunk, failure, reads_body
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
        body = (
            b"".join(
                f"{len(chunk):x}\r\n".encode()
                + chunk
                + (b"XY" if index == invalid_chunk else _CRLF)
                for index, chunk in enumerate((body[:8], body[8:]))
            )
            + b"0\r\n"
            + trailers
        )

    responses = []
    stream = _ResponseStream(headers.encode(), body)

    def open_response(*args, **kwargs):
        sock = Mock()
        sock.makefile.return_value = stream
        response = _CancellationSafeHTTPResponse(sock)
        response.begin()
        assert has_request_deadline(response)
        responses.append(response)
        return response

    opener = Mock(side_effect=open_response)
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
    adapted = AdaptedDispatch(
        policy, route, grant, journal, lambda _: True, fence=DispatchGrantFence(grant)
    )
    tracker = ResourceBudgetTracker(ResourceBudget.create())

    if failure:
        with pytest.raises(ProviderError, match=failure) as refused:
            dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)
        assert not refused.value.transient
        assert journal.observe(grant) == ("pending", None)
        assert tracker.response_bytes_reserved == request.max_response_bytes
        retry_grant = replace(grant, attempt=2)
        retry = replace(
            adapted, grant=retry_grant, fence=DispatchGrantFence(retry_grant)
        )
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
    (response,) = responses
    assert response.isclosed()
    assert (stream.body_bytes_read > 0) == reads_body
