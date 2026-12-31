"""Offline physical dispatch and provider usage fixtures."""

import json
from contextlib import nullcontext
from dataclasses import replace
from decimal import Decimal
from urllib.error import HTTPError

import pytest

from review_sensei.budgets import ReviewWorkBudgets
from review_sensei.decision_diagnostics import (
    DecisionAnswerError,
    DecisionReason,
    DecisionUnavailable,
)
from review_sensei.decision_execution import DecisionExecution
from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.execution import execute_call
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import (
    TOKEN_FIELDS,
    DispatchUsage,
    ProviderCharge,
    capture_provider_usage,
    reconcile_dispatch_usage,
)
from review_sensei.providers.decision import (
    OllamaDecisionProvider,
    OpenRouterDecisionProvider,
)
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.providers.openrouter import (
    OpenRouterProvider,
    OpenRouterRoutingPolicy,
)
from review_sensei.request_gateway import (
    BoundedInMemoryRequestCache,
    with_request_cache,
)
from review_sensei.request_packing import (
    RequestHeld,
    consume_transport,
    decision_adapter,
    dispatch_decision,
    dispatch_primary,
    primary_adapter,
    verify_primary,
)
from review_sensei.review_decision_contract import (
    ReviewDecisionAnswer,
    ReviewDecisionResponse,
)
from tests.core.test_review_decision_adapters import (
    Wire,
    request_for,
    response_for,
    settings,
)


def tracker(**kwargs):
    return ResourceBudgetTracker(ResourceBudget.create(**kwargs))


def ollama(model, wire):
    return OllamaProvider(
        model=model,
        opener=lambda request, timeout, context: wire(request, timeout=timeout),
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("stage", None),
        ("provider", None),
        ("stage", ""),
        ("provider", "invalid@fixture"),
        ("stage", "x" * 65),
        ("provider", "x" * 129),
        ("grant_binding", "invalid"),
    ],
)
def test_dispatch_receipt_requires_valid_identity(field, value):
    fields = dict(
        task="a" * 64,
        stage="primary",
        request="b" * 64,
        attempt=1,
        provider="fixture",
        state="response_received",
    )
    fields[field] = value
    with pytest.raises(ReviewInputError, match="transport_receipt_invalid") as refused:
        DispatchUsage(**fields)
    assert refused.value.diagnostic == "transport_receipt_invalid"


@pytest.mark.parametrize("state", ("not_sent", "response_received"))
def test_dispatch_receipt_keeps_unknown_telemetry(state):
    receipt = DispatchUsage("a" * 64, "primary", "b" * 64, 1, "fixture", state)
    row = json.loads(receipt.to_json())
    assert row["schema"] == "review-sensei.dispatch-usage/1"
    assert "grant_binding" not in row
    assert (row["stage"], row["provider"], row["state"]) == (
        "primary",
        "fixture",
        state,
    )
    assert all(
        row[field] is None
        for field in ("tokens", "token_basis", "charge", "estimate", "price_version")
    )


@pytest.fixture
def legacy_charged_receipt():
    return DispatchUsage(
        "a" * 64,
        "primary",
        "b" * 64,
        1,
        "fixture",
        "response_received",
        charge=ProviderCharge.from_report("0.01", "USD"),
    )


@pytest.mark.parametrize("legacy_first", [True, False], ids=["v1-first", "v2-first"])
def test_dispatch_receipt_reconciliation_rejects_ambiguous_versions(
    legacy_charged_receipt, legacy_first
):
    bound = replace(legacy_charged_receipt, grant_binding="c" * 64)
    receipts = (
        (legacy_charged_receipt, bound)
        if legacy_first
        else (bound, legacy_charged_receipt)
    )
    with pytest.raises(ReviewInputError, match="^transport_receipt_conflict$"):
        reconcile_dispatch_usage(iter(receipts))


def test_dispatch_receipt_reconciliation_preserves_replays_and_distinct_attempts(
    legacy_charged_receipt,
):
    bound = replace(legacy_charged_receipt, grant_binding="c" * 64)
    other_grant = replace(bound, grant_binding="d" * 64)
    unrelated = replace(legacy_charged_receipt, attempt=2)

    assert reconcile_dispatch_usage([legacy_charged_receipt] * 2) == (
        legacy_charged_receipt,
    )
    assert reconcile_dispatch_usage([bound, bound]) == (bound,)
    assert reconcile_dispatch_usage([other_grant, bound, unrelated, unrelated]) == (
        unrelated,
        bound,
        other_grant,
    )


@pytest.mark.parametrize("capture_enabled", [False, True])
def test_execute_call_reaches_provider_with_or_without_usage_capture(capture_enabled):
    wire = Wire({"model": "fixture:1", "response": "review"})
    request = ProviderRequest("synthetic")
    budget = tracker()
    with capture_provider_usage() if capture_enabled else nullcontext() as scope:
        result = execute_call(
            request,
            provider=ollama("fixture:1", wire),
            validate=lambda response: response.text,
            tracker=budget,
            budgets=ReviewWorkBudgets(mode="unified").effective(
                limits=request.limits, resource=budget.budget, mode="discovery"
            ),
        )
    assert result.value == "review"
    assert budget.provider_calls == len(wire.requests) == 1
    if scope is not None:
        (row,) = scope.snapshot()
        assert (row.ordinal, row.state) == (1, "response_received")


def test_verification_that_refuses_after_reservation_is_not_a_send(monkeypatch):
    class OpaqueVerifier:
        name = model = "fixture"
        max_wire_input_bytes = 1024

        def complete(self, request):
            pytest.fail("local refusal must happen before the provider is invoked")

    provider = OpaqueVerifier()
    work = DecisionExecution(tracker(), settings(), 8)
    original_reserve = work._reserve

    def reserve(payload, *, decision_api):
        limit = original_reserve(payload, decision_api=decision_api)
        provider.max_wire_input_bytes = 1
        return limit

    monkeypatch.setattr(work, "_reserve", reserve)
    with (
        capture_provider_usage() as scope,
        pytest.raises(RequestHeld, match="prompt_budget"),
    ):
        verify_primary(provider, ProviderRequest("synthetic evidence"), work)
    assert work.calls == 1
    (row,) = scope.snapshot()
    assert (row.stage, row.state, row.dispatched_at_ms) == (
        "verification",
        "not_dispatched",
        None,
    )


def test_opaque_primary_local_refusal_does_not_establish_dispatch():
    calls = []

    class OpaquePrimary:
        name = model = "fixture"

        def complete(self, request):
            calls.append(request)
            raise RequestHeld("request_encoding_unavailable")

    work = tracker()
    with capture_provider_usage() as scope, pytest.raises(RequestHeld):
        dispatch_primary(OpaquePrimary(), ProviderRequest("synthetic"), work)
    assert work.provider_calls == len(calls) == 1
    (row,) = scope.snapshot()
    assert (row.state, row.dispatched_at_ms) == ("not_dispatched", None)


def test_admission_wrappers_do_not_certify_unwitnessed_transport():
    sent = []

    def lose_response(encoded, timeout):
        body, _ = consume_transport(encoded, timeout)
        sent.append(body)
        raise ProviderError("fixture transport lost response")

    class PrimaryExtension(OllamaProvider):
        @primary_adapter
        def complete(self, request):
            return lose_response(self.encode_request(request), request.timeout_seconds)

    class DecisionExtension(OllamaDecisionProvider):
        @decision_adapter
        def evaluate(self, request, execution):
            encoded = self.encode_request(request)
            return execution.execute(
                encoded.body.decode("utf-8"),
                lambda timeout, _maximum: lose_response(encoded, timeout),
            )

    config = settings()
    with capture_provider_usage() as scope:
        with pytest.raises(ProviderError, match="fixture transport lost response"):
            dispatch_primary(
                PrimaryExtension(model="fixture:1"),
                ProviderRequest("synthetic"),
                tracker(),
            )
        with pytest.raises(ProviderError, match="fixture transport lost response"):
            dispatch_decision(
                DecisionExtension(config),
                request_for(config),
                DecisionExecution(tracker(), config, 8),
            )
    assert len(sent) == 2
    assert [(r.stage, r.state, r.dispatched_at_ms) for r in scope.snapshot()] == [
        ("primary", "dispatch_unobserved", None),
        ("decision", "dispatch_unobserved", None),
    ]


@pytest.mark.parametrize(
    ("failure", "reject_response", "state"),
    [
        (RequestHeld("request_encoding_unavailable"), False, "not_dispatched"),
        (ProviderError("offline transport"), False, "dispatch_unobserved"),
        (None, True, "response_received"),
        (None, False, "response_received"),
    ],
)
def test_opaque_decision_requires_evidence_to_establish_dispatch(
    failure, reject_response, state
):
    config = settings()

    class OpaqueDecision:
        name = config.provider
        model = config.model

        def serialize_request(self, request):
            return request.state

        def evaluate(self, request, execution):
            def send(_timeout, _limit):
                if failure is not None:
                    raise failure
                return "fixture response"

            execution.execute(request.state, send)
            if reject_response:
                raise ReviewInputError("fixture rejected raw response")
            return ReviewDecisionResponse(
                request.digest(),
                self.name,
                self.model,
                self.model,
                (ReviewDecisionAnswer("concern", "uncertain"),),
                input_tokens=1,
            )

    work = DecisionExecution(tracker(), config, 8)
    with capture_provider_usage() as scope:
        if failure is None and not reject_response:
            dispatch_decision(OpaqueDecision(), request_for(config), work)
        else:
            with pytest.raises((ProviderError, ReviewInputError)):
                dispatch_decision(OpaqueDecision(), request_for(config), work)
    assert work.calls == 1
    (row,) = scope.snapshot()
    assert (row.state, row.dispatched_at_ms) == (state, None)
    assert row.token_counts()["prompt_tokens"] == (
        1 if failure is None and not reject_response else None
    )


@pytest.mark.parametrize(
    ("outcome", "diagnostic"),
    [
        (
            b'"choices":[{"finish_reason":"length","message":{"content":"discard"}}]',
            "OpenRouter response was truncated",
        ),
        (
            b'"error":{"message":"fixture error body must stay private"}',
            "OpenRouter response reported an error",
        ),
    ],
)
def test_openrouter_reported_charge_survives_rejected_output(outcome, diagnostic):
    raw = (
        b"""{
        "model":"observed/model", "provider":"Fixture Upstream",
        "usage":{"prompt_tokens":40,"completion_tokens":10,"total_tokens":50,
          "prompt_tokens_details":{"cached_tokens":15},
          "completion_tokens_details":{"reasoning_tokens":6},
          "cost":0.000012345678901234567890,
          "cost_details":{"upstream_inference_cost":999}},
        """
        + outcome
        + b"}"
    )
    wire = Wire(raw=raw)
    provider = OpenRouterProvider(
        model="requested/model",
        api_key="offline",
        routing_policy=OpenRouterRoutingPolicy("morph"),
        _test_opener=lambda request, timeout, context: wire(request, timeout=timeout),
    )
    with (
        capture_provider_usage(clock=lambda: 123) as scope,
        pytest.raises(ProviderError, match=diagnostic),
    ):
        dispatch_primary(provider, ProviderRequest("synthetic"), tracker())
    (row,) = scope.snapshot()
    assert len(wire.requests) == 1
    assert (row.ordinal, row.dispatched_at_ms, row.state) == (
        1,
        123_000,
        "response_received",
    )
    assert (row.requested_provider, row.requested_model) == (
        "openrouter",
        "requested/model",
    )
    assert (row.observed_provider, row.observed_model) == (
        "Fixture Upstream",
        "observed/model",
    )
    assert row.token_counts() == dict(zip(TOKEN_FIELDS, (40, 10, 50, 15, 6)))
    assert row.tokens.reasoning_in_completion is True
    assert row.charge.amount == Decimal("0.000012345678901234567890")
    assert row.charge.currency == "USD"


@pytest.mark.parametrize(
    ("error", "timeout_after_headers", "reason", "state"),
    [
        (
            HTTPError("https://example.invalid", 429, "fixture", {}, None),
            False,
            DecisionReason.HTTP_ERROR,
            "response_received",
        ),
        (
            TimeoutError("fixture"),
            False,
            DecisionReason.TRANSPORT_TIMEOUT,
            "outcome_unknown",
        ),
        (None, True, DecisionReason.TRANSPORT_TIMEOUT, "response_received"),
    ],
)
def test_native_decision_distinguishes_http_rejection_from_timeout(
    error, timeout_after_headers, reason, state, monkeypatch
):
    config = settings()
    wire = Wire(error=error)

    def open_response(request, *, timeout):
        response = wire(request, timeout=timeout)
        if timeout_after_headers:

            def read(_size):
                raise TimeoutError("fixture body timed out")

            monkeypatch.setattr(response, "read", read)
        return response

    provider = OllamaDecisionProvider(config, opener=open_response)
    work = DecisionExecution(tracker(), config, 8)
    with (
        capture_provider_usage(clock=lambda: 123) as scope,
        pytest.raises(DecisionUnavailable) as rejected,
    ):
        dispatch_decision(provider, request_for(config), work)
    assert rejected.value.reason == reason
    assert len(wire.requests) == work.calls == 1
    (row,) = scope.snapshot()
    assert (row.state, row.dispatched_at_ms) == (state, 123_000)
    assert row.tokens is None and row.charge is None


@pytest.mark.parametrize(
    ("cost", "expected"),
    [
        (b"0.000012345678901234567890", Decimal("0.000012345678901234567890")),
        (b"1e999999999999999999999", None),
    ],
)
def test_openrouter_native_decision_keeps_system_one_usage_before_answer_validation(
    cost, expected
):
    config = settings("openrouter")
    wire = Wire(
        raw=b"""{
          "model":"fixture/observed", "provider":"Fixture Upstream",
          "usage":{"input_tokens":9,"input_tokens_details":{"cached_tokens":3},
            "output_tokens":0,"cost":COST,"cost_details":{"upstream_inference_cost":999}},
          "answers":null
        }""".replace(b"COST", cost),
    )
    provider = OpenRouterDecisionProvider(config, key="fixture", opener=wire)
    with capture_provider_usage() as scope, pytest.raises(DecisionAnswerError):
        dispatch_decision(
            provider, request_for(config), DecisionExecution(tracker(), config, 8)
        )
    ((request, _timeout),) = wire.requests
    assert request.full_url.endswith("/systemone")
    (row,) = scope.snapshot()
    assert row.state == "response_received"
    assert (row.observed_model, row.observed_provider) == (
        "fixture/observed",
        "Fixture Upstream",
    )
    assert row.token_counts() == dict(zip(TOKEN_FIELDS, (9, 0, None, 3, None)))
    assert row.charge == (
        ProviderCharge(expected, "USD") if expected is not None else None
    )


def test_ollama_error_envelope_keeps_reported_usage():
    wire = Wire(
        {
            "model": "fixture:1",
            "error": "fixture details",
            "prompt_eval_count": 11,
            "eval_count": 3,
        }
    )
    with (
        capture_provider_usage() as scope,
        pytest.raises(ProviderError, match="Ollama response reported an error"),
    ):
        dispatch_primary(
            ollama("fixture:1", wire), ProviderRequest("synthetic"), tracker()
        )
    (row,) = scope.snapshot()
    assert row.state == "response_received"
    assert row.token_counts()["prompt_tokens"] == 11
    assert row.token_counts()["completion_tokens"] == 3
    assert row.charge is None


@pytest.mark.parametrize(
    ("raw", "prompt_tokens"),
    [
        (b"{malformed", None),
        (b'{"error":"fixture","prompt_eval_count":12,"eval_count":4}', 12),
    ],
)
def test_native_decision_retains_receipt_when_outer_json_is_invalid(raw, prompt_tokens):
    config = settings()
    wire = Wire(raw=raw)
    provider = OllamaDecisionProvider(config, opener=wire)
    work = DecisionExecution(tracker(), config, 8)
    with (
        capture_provider_usage(clock=lambda: 123) as scope,
        pytest.raises((ReviewInputError, ProviderError)),
    ):
        dispatch_decision(provider, request_for(config), work)
    assert len(wire.requests) == work.calls == 1
    (row,) = scope.snapshot()
    assert (row.state, row.dispatched_at_ms) == ("response_received", 123_000)
    assert row.token_counts()["prompt_tokens"] == prompt_tokens
    assert row.charge is None


@pytest.mark.parametrize(
    ("cost", "charge"),
    [
        (b"1e999999999999999999999", None),
        (
            b"0.000012345678901234567890",
            ProviderCharge(Decimal("0.000012345678901234567890"), "USD"),
        ),
    ],
)
def test_openrouter_keeps_review_when_decimal_metadata_is_out_of_range(cost, charge):
    raw = b"""{
        "model":"observed/model", "provider":"Fixture Upstream",
        "ignored":1e999999999999999999999,
        "usage":{"prompt_tokens":40,"completion_tokens":10,"cost":COST},
        "choices":[{"finish_reason":"stop","message":{"content":"review"}}]
    }""".replace(b"COST", cost)
    wire = Wire(raw=raw)
    provider = OpenRouterProvider(
        model="requested/model",
        api_key="offline",
        routing_policy=OpenRouterRoutingPolicy("morph"),
        _test_opener=lambda request, timeout, context: wire(request, timeout=timeout),
    )
    with capture_provider_usage() as scope:
        result = dispatch_primary(provider, ProviderRequest("synthetic"), tracker())
    (row,) = scope.snapshot()
    assert result.text == "review"
    assert len(wire.requests) == 1
    assert row.state == "response_received"
    assert row.token_counts() == dict(zip(TOKEN_FIELDS, (40, 10, None, None, None)))
    assert row.charge == charge


@pytest.mark.parametrize(
    ("raw_counts", "expected"),
    [
        ({"prompt_eval_count": 0, "eval_count": 0}, (0, 0)),
        ({"prompt_eval_count": 31}, (31, None)),
        ({"prompt_eval_count": False, "eval_count": "invalid"}, (None, None)),
        ({}, (None, None)),
    ],
)
def test_ollama_primary_partial_counts_do_not_derive_totals(raw_counts, expected):
    wire = Wire({"model": "physical:1", "response": "result", **raw_counts})
    provider = ollama("requested:1", wire)
    with capture_provider_usage() as scope:
        if raw_counts.get("eval_count") == "invalid":
            with pytest.raises(
                ProviderError, match="output token accounting is invalid"
            ):
                dispatch_primary(provider, ProviderRequest("synthetic"), tracker())
        else:
            response = dispatch_primary(
                provider, ProviderRequest("synthetic"), tracker()
            )
            assert response.text == "result"
    (row,) = scope.snapshot()
    assert row.observed_model == "physical:1"
    assert row.token_counts() == dict(zip(TOKEN_FIELDS, (*expected, None, None, None)))


@pytest.mark.parametrize("abstain", [False, True])
def test_ollama_decision_and_primary_verifier_are_two_physical_dispatches(abstain):
    config = settings()
    document = response_for(config)
    if abstain:
        document["response"] = "unparseable"
    decision_wire = Wire(document)
    decider = OllamaDecisionProvider(config, opener=decision_wire)
    verify_wire = Wire(
        {
            "model": "verification:1",
            "response": "proof",
            "prompt_eval_count": 4,
            "eval_count": 2,
        }
    )
    verifier = ollama("verification:1", verify_wire)
    with (
        capture_provider_usage() as scope,
        with_request_cache(BoundedInMemoryRequestCache()),
    ):
        work = DecisionExecution(tracker(), config, 8)
        if abstain:
            with pytest.raises(ReviewInputError):
                dispatch_decision(decider, request_for(config), work, allow_cache=True)
        else:
            response = dispatch_decision(
                decider, request_for(config), work, allow_cache=True
            )
            assert (
                dispatch_decision(decider, request_for(config), work, allow_cache=True)
                == response
            )
        request = ProviderRequest("check synthetic evidence")
        assert verify_primary(verifier, request, work, allow_cache=True) == "proof"
        assert verify_primary(verifier, request, work, allow_cache=True) == "proof"
    assert len(decision_wire.requests) == len(verify_wire.requests) == 1
    first, second = scope.snapshot()
    assert (
        first.ordinal,
        first.stage,
        first.tokens.prompt_tokens,
        first.tokens.completion_tokens,
    ) == (1, "decision", 23, 7)
    assert (
        second.ordinal,
        second.stage,
        second.tokens.prompt_tokens,
        second.tokens.completion_tokens,
    ) == (2, "verification", 4, 2)


def test_timeout_cancellation_and_preflight_remain_distinct():
    request = ProviderRequest("synthetic")
    with capture_provider_usage() as scope:
        budget = tracker(max_provider_calls=1)
        timeout = ollama("ollama:1", Wire(error=TimeoutError()))
        with pytest.raises(ProviderError):
            dispatch_primary(timeout, request, budget)
        with pytest.raises(RequestHeld):
            dispatch_primary(timeout, request, budget)
        cancelled = ollama("ollama:1", Wire(error=KeyboardInterrupt()))
        with pytest.raises(KeyboardInterrupt):
            dispatch_primary(cancelled, request, tracker())
    assert [(r.ordinal, r.state, r.tokens) for r in scope.snapshot()] == [
        (1, "outcome_unknown", None),
        (2, "outcome_unknown", None),
    ]


def test_openai_compatible_statusless_body_timeout_marks_response_received():
    class _StatuslessTimeoutResponse:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, *_args):
            raise TimeoutError("body read timed out")

    provider = OpenAICompatibleProvider(
        base_url="https://api.example.invalid/v1",
        model="local:1",
        api_key="synthetic-key",
        allow_custom_endpoint=True,
        opener=lambda _req, timeout=None, context=None: _StatuslessTimeoutResponse(),
    )
    with capture_provider_usage() as scope:
        with pytest.raises(ProviderError):
            dispatch_primary(provider, ProviderRequest("synthetic"), tracker())
    (row,) = scope.snapshot()
    assert row.state == "response_received"
    assert row.tokens is None
