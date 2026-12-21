"""Evaluation tests for narrow ``InferenceTransport`` seam (#683)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from review_sensei.inference_transport_eval import (
    REVIEW_INTERNAL_RESPONSIBILITIES,
    InferenceTransport,
    ReviewProviderTransportAdapter,
    TransportEvalError,
    TransportRequest,
    TransportResponse,
    TransportUsage,
    build_evaluation_fixtures,
    evaluate_extraction_gate,
    invoke_once,
    validate_transport_response,
)
from review_sensei.models import ProviderRequest, ProviderResponse, ProviderTokenUsage
from review_sensei.providers.fixture import FixtureProvider


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class _FakeProvider:
    name = "fake-provider"
    model = "preferred-model"

    def __init__(self, response: ProviderResponse | Exception) -> None:
        self._response = response
        self.calls = 0

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls += 1
        if isinstance(self._response, Exception):
            raise self._response
        return self._response


class _StaticTransport:
    name = "static-eval"

    def __init__(self, outcome: TransportResponse | BaseException) -> None:
        self._outcome = outcome
        self.calls = 0

    def send(self, request: TransportRequest) -> TransportResponse:
        self.calls += 1
        if isinstance(self._outcome, BaseException):
            raise self._outcome
        return self._outcome


def test_positive_fixture_unknown_usage_preserved_as_null(tmp_path: Path) -> None:
    response_file = tmp_path / "resp.json"
    response_file.write_text('{"summary":"clean","candidates":[]}', encoding="utf-8")
    provider = FixtureProvider(response_file, model="model-alias-v1")
    adapter = ReviewProviderTransportAdapter(provider)
    assert isinstance(adapter, InferenceTransport)

    req = TransportRequest(
        request_id="req-pos-1",
        prompt="review this diff",
        requested_model="model-alias-v1",
    )
    resp = invoke_once(adapter, req)
    payload = resp.to_dict()
    assert payload["status"] == "completed"
    assert payload["requested_model"] == "model-alias-v1"
    assert payload["actual_model"] == "model-alias-v1"
    assert payload["usage"] == {
        "source": "unknown",
        "prompt_tokens": None,
        "completion_tokens": None,
        "total_tokens": None,
        "cost_usd": None,
    }
    assert payload["attempts"] == 1
    assert payload["fallback_used"] is False
    assert payload["delivery_authorized"] is False
    assert payload["publication"] is None
    assert payload["fabricated_passes"] == 0
    assert json.loads(json.dumps(payload))["usage"]["cost_usd"] is None


def test_positive_fixture_preserves_observed_model_and_partial_usage() -> None:
    provider = _FakeProvider(
        ProviderResponse(
            text='{"ok":true}',
            provider="fake-provider",
            model="preferred-model",
            observed_model="observed-snapshot-20261220",
            observed_upstream="upstream-a",
            token_usage=ProviderTokenUsage(
                prompt_tokens=120,
                completion_tokens=45,
                total_tokens=None,
            ),
        )
    )
    adapter = ReviewProviderTransportAdapter(provider)
    req = TransportRequest(
        request_id="req-pos-2",
        prompt="review prompt",
        requested_model="preferred-model",
    )
    resp = invoke_once(adapter, req)
    assert provider.calls == 1
    assert resp.requested_model == "preferred-model"
    assert resp.actual_model == "observed-snapshot-20261220"
    assert resp.observed_upstream == "upstream-a"
    assert resp.usage.to_dict() == {
        "source": "provider-reported",
        "prompt_tokens": 120,
        "completion_tokens": 45,
        "total_tokens": None,
        "cost_usd": None,
    }
    assert resp.effect_certainty == "confirmed"
    assert resp.response_sha256 == _sha256_text('{"ok":true}')


def test_adapter_dispatches_once_even_when_provider_raises() -> None:
    provider = _FakeProvider(TimeoutError("wire timeout"))
    adapter = ReviewProviderTransportAdapter(provider)
    req = TransportRequest(
        request_id="req-once-err",
        prompt="review prompt",
        requested_model="preferred-model",
    )
    resp = invoke_once(adapter, req)
    assert provider.calls == 1
    assert resp.status == "interrupted"
    assert resp.error_code == "transport-timeout"
    assert resp.effect_certainty == "unknown"
    assert resp.attempts == 1
    assert resp.fallback_used is False


@pytest.mark.parametrize(
    ("overrides", "expected_error"),
    [
        ({"attempts": 2}, "response-retry-forbidden"),
        ({"fallback_used": True}, "response-fallback-forbidden"),
        ({"delivery_authorized": True}, "response-authority-forbidden"),
        ({"publication": "published"}, "response-publication-forbidden"),
        ({"fabricated_passes": 1}, "response-fabricated-passes-forbidden"),
        ({"request_id": "wrong-id"}, "response-request-id-mismatch"),
        ({"requested_model": "other-model"}, "response-requested-model-mismatch"),
        ({"response_sha256": "0" * 64}, "response-completed-invalid"),
        ({"text": None, "response_sha256": None}, "response-completed-invalid"),
        ({"status": "bogus"}, "response-status-invalid"),
        ({"effect_certainty": "bogus"}, "response-effect-certainty-invalid"),
    ],
)
def test_negative_fixtures_rejected(
    overrides: dict[str, object],
    expected_error: str,
) -> None:
    req = TransportRequest(
        request_id="req-neg-1",
        prompt="prompt",
        requested_model="model-a",
    )
    valid = {
        "request_id": "req-neg-1",
        "status": "completed",
        "provider": "fake-provider",
        "text": "ok",
        "requested_model": "model-a",
        "actual_model": "model-a",
        "response_sha256": _sha256_text("ok"),
        "usage": TransportUsage(),
        "effect_certainty": "confirmed",
        "attempts": 1,
        "fallback_used": False,
        "delivery_authorized": False,
        "publication": None,
        "fabricated_passes": 0,
    }
    valid.update(overrides)
    bad = TransportResponse(**valid)  # type: ignore[arg-type]
    with pytest.raises(TransportEvalError, match=expected_error):
        validate_transport_response(bad, request=req)


def test_interruption_fixtures_and_no_secret_leak_or_retry() -> None:
    req = TransportRequest(
        request_id="req-int-1",
        prompt="prompt",
        requested_model="model-a",
    )

    before = TransportResponse(
        request_id="req-int-1",
        status="interrupted",
        provider="fake-provider",
        requested_model="model-a",
        actual_model=None,
        error_code="cancelled-before-send",
        interruption_stage="before_send",
        effect_certainty="none",
        attempts=0,
    )
    assert validate_transport_response(before, request=req) == before

    after = TransportResponse(
        request_id="req-int-1",
        status="interrupted",
        provider="fake-provider",
        requested_model="model-a",
        actual_model=None,
        error_code="after-response-drop",
        interruption_stage="after_response_before_return",
        effect_certainty="unknown",
        attempts=1,
    )
    assert validate_transport_response(after, request=req) == after

    # Timeout, ConnectionError, and secret-bearing generic errors never retry or leak.
    for exc, expected_code in (
        (TimeoutError("secret-token-123"), "transport-timeout"),
        (ConnectionError("sk-live-secret"), "transport-connection-interrupted"),
        (RuntimeError("internal secret path /tmp/key"), "transport-error"),
    ):
        transport = _StaticTransport(exc)
        resp = invoke_once(transport, req)
        assert transport.calls == 1
        assert resp.status == "interrupted"
        assert resp.error_code == expected_code
        assert resp.effect_certainty == "unknown"
        assert resp.attempts == 1
        assert resp.fallback_used is False
        assert resp.actual_model is None
        assert resp.usage.to_dict() == {
            "source": "unknown",
            "prompt_tokens": None,
            "completion_tokens": None,
            "total_tokens": None,
            "cost_usd": None,
        }
        serialized = json.dumps(resp.to_dict())
        assert "secret" not in serialized

    # BaseException subclasses (KeyboardInterrupt, asyncio.CancelledError) propagate.
    import asyncio

    for fatal in (KeyboardInterrupt(), asyncio.CancelledError()):
        transport = _StaticTransport(fatal)  # type: ignore[arg-type]
        with pytest.raises(type(fatal)):
            invoke_once(transport, req)
        assert transport.calls == 1


def test_request_and_usage_input_validation() -> None:
    with pytest.raises(TransportEvalError, match="request-id-invalid"):
        TransportRequest(request_id=" ", prompt="hi")
    with pytest.raises(TransportEvalError, match="request-prompt-invalid"):
        TransportRequest(request_id="r1", prompt="   ")
    with pytest.raises(TransportEvalError, match="request-timeout-invalid"):
        TransportRequest(request_id="r1", prompt="hi", timeout_seconds=-1)
    with pytest.raises(TransportEvalError, match="usage-prompt_tokens-invalid"):
        TransportUsage(source="provider-reported", prompt_tokens=True)  # type: ignore[arg-type]
    with pytest.raises(TransportEvalError, match="usage-cost-invalid"):
        TransportUsage(source="provider-reported", cost_usd=float("nan"))


def test_extraction_gate_defers_without_two_qualified_consumers() -> None:
    fixtures = build_evaluation_fixtures()
    assert set(fixtures) == {"positive", "negative", "interruption"}
    assert all(len(items) >= 2 for items in fixtures.values())

    deferred = evaluate_extraction_gate(
        {
            "review": {"positive": True, "negative": True, "interruption": True},
            "manager": {"positive": False, "negative": False, "interruption": False},
        }
    )
    assert deferred["decision"] == "defer_extraction"
    assert deferred["extracted"] is False
    assert deferred["two_consumer_equivalence_proven"] is False
    assert deferred["qualified_consumers"] == ["review"]
    assert deferred["retained_inside_review"] == list(REVIEW_INTERNAL_RESPONSIBILITIES)
    assert deferred["delivery_authorized"] is False
    assert deferred["publication"] is None
    assert deferred["fabricated_passes"] == 0

    ready = evaluate_extraction_gate(
        {
            "review": {"positive": True, "negative": True, "interruption": True},
            "code": {"positive": True, "negative": True, "interruption": True},
        }
    )
    assert ready["decision"] == "ready_for_extraction"
    assert ready["two_consumer_equivalence_proven"] is True
    assert ready["extracted"] is False
