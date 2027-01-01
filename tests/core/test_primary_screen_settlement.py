"""Accounting for screened primary responses through the native HTTP path."""

import json
import sqlite3
from contextlib import closing

import pytest

from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.outbound_privacy import OutboundPrivacyRefused
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import capture_provider_usage
from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.request_packing import dispatch_primary
from review_sensei.transport_intent import DispatchJournal
from tests.core.test_sensei_core_3 import PrivacyDouble
from tests.core.test_sensei_core_4 import (
    TEXT,
    _native_journal,
    _prepare,
    requires_posix_journal,
)
from tests.support.framed_response import framed_response

pytestmark = requires_posix_journal
OPTIONS = (("max_output_tokens", 128),)
WITHHELD = '{"summary": "synthetic withheld review é", "comments": []}'
REVISION = "withheld-synthetic-revision"


def _wire(text, *, revision=None):
    return json.dumps(
        {
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {"role": "assistant", "content": text},
                }
            ],
            "model": "gpt-4o-mini",
            "system_fingerprint": revision,
            "usage": {"prompt_tokens": 21, "completion_tokens": 8, "total_tokens": 29},
        }
    ).encode()


@pytest.fixture
def chat(monkeypatch):
    provider = OpenAICompatibleProvider(
        base_url="https://api.openai.com/v1",
        model="gpt-4o-mini",
        api_key="fixture-key",
        max_output_tokens=128,
        require_completion_metadata=True,
    )
    responses = []
    sends = []

    def open_response(request, *, timeout):
        sends.append(request)
        body = responses.pop(0)
        if body is None:
            raise TimeoutError("synthetic timeout before headers")
        return framed_response(body)

    monkeypatch.setattr(provider._safe_opener, "open", open_response)
    return provider, responses, sends


@pytest.mark.parametrize("surface", ("review_response", "review_response_metadata"))
def test_refused_complete_response_settles_exact_bounded_usage(tmp_path, chat, surface):
    provider, responses, sends = chat
    responses.extend((_wire(WITHHELD, revision=REVISION), _wire(TEXT)))
    journal = _native_journal(tmp_path)
    tracker = ResourceBudgetTracker(ResourceBudget())
    refused = []

    def verify(packet):
        if len(sends) == 1 and packet["surface"] == surface:
            refused.append(surface)
            raise ValueError("private fixture refusal")

    privacy = PrivacyDouble(verify=verify)
    with privacy.scope(provider.endpoint, combined_send_is_current=lambda *_: True):
        request, plan, dispatch = _prepare(provider, journal, options=OPTIONS)
        with (
            capture_provider_usage() as capture,
            pytest.raises(
                OutboundPrivacyRefused, match="^outbound privacy verification refused$"
            ),
        ):
            dispatch_primary(provider, request, tracker, plan=plan, adapted=dispatch)

        (observation,) = capture.snapshot()
        assert observation.token_counts()["completion_tokens"] == 8
        assert observation.observed_model == "gpt-4o-mini"
        assert observation.observed_provider == "openai"
        assert refused == [surface]
        assert len(sends) == tracker.provider_calls == 1
        assert tracker.charged_input_bytes == plan.input_bytes
        expected_output = len(WITHHELD.encode())
        assert tracker.response_bytes == expected_output
        assert tracker.response_bytes_reserved == 0
        reopened = DispatchJournal(journal.path)
        state, receipt = reopened.observe(dispatch.grant)
        assert state == "response_received"
        assert receipt is not None
        assert REVISION not in receipt and "synthetic withheld review" not in receipt
        assert json.loads(receipt)["tokens"]["completion_tokens"] == 8
        with closing(
            sqlite3.connect(journal.path.as_uri() + "?mode=ro", uri=True)
        ) as db:
            assert db.execute("SELECT input, output FROM attempts").fetchone() == (
                plan.input_bytes,
                expected_output,
            )

        request, plan, dispatch = _prepare(
            provider, reopened, attempt=2, options=OPTIONS
        )
        result = dispatch_primary(
            provider,
            request,
            tracker,
            plan=plan,
            adapted=dispatch,
            transport_retry=True,
        )
        assert result.text == TEXT
        assert len(sends) == tracker.provider_calls == 2
        assert tracker.response_bytes == expected_output + len(TEXT.encode())


@pytest.mark.parametrize(
    ("body", "refuse_raw", "error", "observation_state"),
    (
        (_wire(WITHHELD), True, OutboundPrivacyRefused, "response_received"),
        (b'{"choices":[', False, ProviderError, "response_received"),
        (None, False, ProviderError, "outcome_unknown"),
    ),
    ids=("raw-screen-refusal", "incomplete-provider-result", "headers-unobserved"),
)
def test_unconfirmed_provider_result_keeps_original_reservation(
    tmp_path, chat, body, refuse_raw, error, observation_state
):
    provider, responses, sends = chat
    responses.append(body)
    journal = _native_journal(tmp_path)
    tracker = ResourceBudgetTracker(ResourceBudget())

    def verify(packet):
        if refuse_raw and packet["surface"] == "model_response":
            raise ValueError("private fixture refusal")

    privacy = PrivacyDouble(verify=verify)
    with privacy.scope(provider.endpoint, combined_send_is_current=lambda *_: True):
        request, plan, dispatch = _prepare(provider, journal, options=OPTIONS)
        with capture_provider_usage() as capture, pytest.raises(error):
            dispatch_primary(provider, request, tracker, plan=plan, adapted=dispatch)

        (observation,) = capture.snapshot()
        assert observation.state == observation_state
        assert tracker.response_bytes == 0
        assert tracker.response_bytes_reserved == request.max_response_bytes
        reopened = DispatchJournal(journal.path)
        assert reopened.observe(dispatch.grant) == ("pending", None)
        request, plan, dispatch = _prepare(
            provider, reopened, attempt=2, options=OPTIONS
        )
        with pytest.raises(ReviewInputError, match="^transport_outcome_unsettled$"):
            dispatch_primary(
                provider,
                request,
                tracker,
                plan=plan,
                adapted=dispatch,
                transport_retry=True,
            )
        assert reopened.observe(dispatch.grant) == ("unclaimed", None)
        assert len(sends) == tracker.provider_calls == 1
