"""Verify per-stage charges survive durable hosted continuation."""

import json
from dataclasses import replace

import pytest
from review_sensei_github.v6_batch_usage import BatchAccounting, BatchUsage

from review_sensei.budgets import ReviewWorkBudgets
from review_sensei.errors import ReviewInputError
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget
from review_sensei.stage_limits import StageLimits
from review_sensei.validation import ReviewLimits


def test_default_hosted_primary_omits_wire_cap_and_preserves_explicit_caps(monkeypatch):
    import os

    from review_sensei_github.v6_fresh_analysis import v6_provider_settings
    from review_sensei_github.v6_hosted_routing import bind_routes
    from review_sensei_github.v6_workflow_event import _planning_environment

    from review_sensei.configuration import parse_configuration_text
    from review_sensei.providers.registry import default_registry

    config = parse_configuration_text("""schema: 1
inference:
  backend: openai-compatible
  model: gpt-6.2-sol
""")
    monkeypatch.setattr(
        os,
        "environ",
        {
            "OPENAI_API_KEY": "synthetic",
            "SENSEI_REVIEW_PRIMARY_REASONING": "medium",
        },
    )
    request = ProviderRequest("synthetic", max_response_bytes=4096)
    for configured, expected in (
        (None, None),
        ("provider_default", None),
        ("2048", 2048),
        ("32768", 32768),
    ):
        if configured is not None:
            monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_MAX_OUTPUT_TOKENS", configured)
        planned = bind_routes(config, stages=(), environ=_planning_environment())
        plan, settings = v6_provider_settings(config, stages=())
        assert planned.routing_digest == plan.routing_digest
        assert not config.decision.enabled
        wire = default_registry().create(settings).encode_request(request)
        payload = json.loads(wire.body)
        assert payload["reasoning_effort"] == "medium"
        assert payload["model"] == "gpt-6.2-sol"
        assert "max_tokens" not in payload
        assert ("max_completion_tokens" in payload) == (expected is not None)
        assert payload.get("max_completion_tokens") == expected
        assert (
            wire.output_tokens
            == plan.route("primary").limits.wire_output_tokens
            == expected
        )
        assert request.max_response_bytes == 4096


def test_aggregate_only_checkpoint_cannot_grant_calls_or_retries_on_resume():
    from review_sensei.outcomes import ResourceBudgetTracker

    tracker = ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=8))
    tracker.provider_calls = 3
    tracker.transport_retries = 1
    tracker.stage_usage = {"primary-api": (1, 0)}
    tracker.retain_unattributed_spend()
    tracker.retain_unattributed_spend()
    assert tracker.admit_stage(StageLimits(max_calls=2)) == "provider_call_limit"
    assert tracker.admit_stage(StageLimits(max_calls=3)) is None
    assert (
        tracker.admit_stage(StageLimits(max_retries=1), retry=True)
        == "transport_retry_exhausted"
    )
    assert (
        tracker.admit_stage(StageLimits(max_calls=3, scope="primary-api"))
        == "provider_call_limit"
    )
    assert tracker.stage_usage == {"primary-api": (1, 0)}
    assert tracker.provider_calls == 3


def test_ordinary_admission_counts_attempts_once_and_never_replenishes_on_resume():
    from review_sensei.execution import execute_call
    from review_sensei.models import ProviderResponse
    from review_sensei.outcomes import ResourceBudgetTracker

    calls = []

    class Synthetic:
        name = model = "fixture"
        stage_limits = StageLimits(max_calls=1, max_retries=0, scope="primary-check")

        def complete(self, request):
            calls.append(request)
            return ProviderResponse("ok", "fixture")

    provider = Synthetic()
    budget = ResourceBudget.create(max_provider_calls=8)
    tracker = ResourceBudgetTracker(budget)
    work = ReviewWorkBudgets(mode="unified").effective(
        limits=ReviewLimits(), resource=budget, mode="discovery"
    )

    def run(current):
        return execute_call(
            ProviderRequest("evidence"),
            provider=provider,
            validate=lambda r: r.text,
            tracker=current,
            budgets=work,
        )

    assert run(tracker).value == "ok"
    assert run(tracker).diagnostic == "provider_call_limit"
    cost = BatchUsage().after(tracker, new_calls=1)
    saved = BatchAccounting(10000, cost).to_document()
    restored = ResourceBudgetTracker(budget)
    BatchAccounting.from_document(json.loads(json.dumps(saved))).usage.apply(restored)
    assert run(restored).diagnostic == "provider_call_limit"
    provider.stage_limits = replace(provider.stage_limits, scope="primary-other")
    assert run(restored).value == "ok"
    assert len(calls) == 2
    assert restored.provider_calls == 1
    with pytest.raises(ReviewInputError):
        cost.require_successor(replace(cost, stage_usage=()), new_calls=0)


@pytest.mark.parametrize(
    "bad",
    [
        [],
        None,
        [["primary", True, 0]],
        [["primary", 1, 2]],
        [["primary", 2, 0]],
        [["primary", 1, 0], ["primary", 1, 0]],
        [["unknown stage", 1, 0]],
        [["primary", 1, 1]],
    ],
)
def test_accounting_refuses_malformed_or_overdrawn_stage_rows(bad):
    payload = BatchAccounting(10000, BatchUsage(provider_calls=1)).to_document()
    payload["usage"]["stage_usage"] = bad
    with pytest.raises(ReviewInputError):
        BatchAccounting.from_document(payload)
