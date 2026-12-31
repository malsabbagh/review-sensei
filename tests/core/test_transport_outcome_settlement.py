"""Durable primary dispatch outcomes from offline HTTP fixtures."""

import io
import json
from urllib.error import HTTPError

import pytest

from review_sensei.errors import ProviderError, ProviderHTTPRejected, ReviewInputError
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import capture_provider_usage
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.request_packing import RequestHeld, dispatch_primary, pack_primary
from review_sensei.transport_intent import DispatchJournal
from tests.core.test_sensei_core_4 import (
    PROMPT,
    TASK,
    TEXT,
    _native_journal,
    _prepare,
    _send,
    requires_posix_journal,
)

pytestmark = requires_posix_journal


class _TimeoutAfterHeaders(io.BytesIO):
    def read(self, size=-1):
        raise TimeoutError("synthetic response body deadline")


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
def test_uncertain_http_body_keeps_durable_dispatch_pending(tmp_path, response, error):
    requests = []

    def opener(request, *, timeout, context=None):
        requests.append(request)
        return response()

    provider = OllamaProvider(model="synthetic:1", opener=opener)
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


@pytest.fixture
def rejecting_provider():
    requests = []

    def opener(request, *, timeout, context=None):
        requests.append(request)
        if len(requests) == 1:
            raise HTTPError(request.full_url, 429, "synthetic rate limit", {}, None)
        return io.BytesIO(json.dumps({"response": TEXT}).encode())

    return OllamaProvider(model="synthetic:1", opener=opener), requests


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


@pytest.mark.parametrize(
    ("input_shortfall", "output_shortfall"),
    [(1, 0), (0, 1), (0, 0)],
    ids=("input-one-byte-short", "output-one-byte-short", "exact-fit"),
)
def test_reopened_http_rejection_enforces_input_and_output_debits(
    tmp_path, rejecting_provider, input_shortfall, output_shortfall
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
        max_calls=2,
        max_input_bytes=2 * input_bytes - input_shortfall,
        max_output_bytes=2 * response_limit - output_shortfall,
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
    # The error body was unread, so the durable output debit is the full
    # reservation. The fresh tracker in _send has no previous byte charges.
    if input_shortfall or output_shortfall:
        with pytest.raises(ReviewInputError, match="^transport_budget_exhausted$"):
            _send(provider, next_request, next_plan, next_dispatch)
        assert reopened.observe(next_dispatch.grant) == ("unclaimed", None)
        assert len(requests) == 1
    else:
        assert _send(provider, next_request, next_plan, next_dispatch).text == TEXT
        assert reopened.observe(next_dispatch.grant)[0] == "response_received"
        assert len(requests) == 2
