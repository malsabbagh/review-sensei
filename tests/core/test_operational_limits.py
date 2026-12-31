"""Offline contract for provider allowances, stage settings and byte admission."""

import json
import os
from dataclasses import replace

import pytest

from review_sensei import cli
from review_sensei.budgets import ProviderCapabilities, ReviewWorkBudgets
from review_sensei.configuration import (
    ConfigurationError,
    load_configuration,
    parse_configuration_text,
    resolve_inference,
)
from review_sensei.errors import ReviewInputError
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget
from review_sensei.providers import ProviderSettings, default_registry
from review_sensei.providers.openrouter import OpenRouterRoutingPolicy
from review_sensei.stage_limits import StageLimits
from review_sensei.validation import ReviewLimits


@pytest.mark.parametrize(
    "name,model,key",
    [
        ("openai-compatible", "explicit", "max_completion_tokens"),
        ("openrouter", "vendor/model", "max_tokens"),
        ("gemini", "example", "maxOutputTokens"),
        ("ollama", "example", "num_predict"),
    ],
)
def test_wire_allowance_and_explicit_provider_default(name, model, key):
    settings = ProviderSettings(
        name=name,
        model=model,
        api_key="synthetic" if name != "ollama" else None,
        openrouter_policy=OpenRouterRoutingPolicy("morph")
        if name == "openrouter"
        else None,
    )
    registry = default_registry()
    adapter = registry.create(replace(settings, max_output_tokens=32768))
    request = ProviderRequest("synthetic request", max_response_bytes=100)
    kwargs = (
        {"routing_policy": settings.openrouter_policy} if name == "openrouter" else {}
    )
    direct = type(adapter)(model=model, api_key=settings.api_key, **kwargs)
    ordinary = direct.encode_request(request)
    default = None if name == "ollama" else 32768
    assert ordinary.output_tokens == default
    assert (key in json.dumps(json.loads(ordinary.body))) == (default is not None)
    for requested, expected in ((None, 32768), (20000, 20000), (46000, 32768)):
        encoded = adapter.encode_request(replace(request, max_output_tokens=requested))
        payload = json.loads(encoded.body)
        fields = payload.get("generationConfig", payload.get("options", payload))
        assert encoded.output_tokens == fields[key] == expected
    for base, expected in (
        (settings, default),
        (settings.with_limits(StageLimits(max_output_tokens="provider_default")), None),
    ):
        native = registry.create(base)
        encoded = native.encode_request(request)
        assert encoded.output_tokens == expected
        assert (key in json.dumps(json.loads(encoded.body))) == (expected is not None)
        bounded = native.encode_request(replace(request, max_output_tokens=8192))
        assert bounded.output_tokens == 8192
        assert request.max_response_bytes == 100


@pytest.mark.parametrize("bad", [True, 0, -1, 2.5, 2**53])
def test_invalid_token_counts_still_rejected(bad):
    with pytest.raises(ReviewInputError):
        ProviderRequest("synthetic", max_output_tokens=bad)
    with pytest.raises(ReviewInputError):
        StageLimits(max_output_tokens=bad)


def test_operational_fields_overlay_independently_and_explain(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.chdir(tmp_path)
    for key in tuple(os.environ):
        if key.startswith(("SENSEI_", "REVIEWSENSEI_")):
            monkeypatch.delenv(key)
    (tmp_path / ".sensei.yml").write_text("""schema: 1
llm:
  default:
    provider: openai-compatible
    model: synthetic
    max_output_tokens: 4096
    timeout_seconds: 34
    max_retries: 0
  tools:
    review:
      default:
        max_calls: 5
      stages:
        primary:
          max_output_tokens: 8192
""")
    config = load_configuration(include_shared_routing=True)
    env = {
        "SENSEI_MAX_OUTPUT_TOKENS": "12000",
        "SENSEI_REVIEW_MAX_OUTPUT_TOKENS": "18000",
        "SENSEI_REVIEW_PRIMARY_MAX_OUTPUT_TOKENS": "20000",
        "SENSEI_REVIEW_PRIMARY_MODEL": "new",
    }
    selected = resolve_inference(config, environ=env)
    assert selected.model == "new"
    assert selected.limits.max_output_tokens == 20000
    assert selected.limits.max_calls == 5
    assert selected.limits.max_retries == 0
    assert selected.timeout_seconds == 34
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    assert (
        cli.main(["config", "show", "--explain", "--max-output-tokens", "32768"]) == 0
    )
    out = capsys.readouterr().out
    assert "max_output_tokens: 32768 [--max-output-tokens]" in out
    assert "max_calls: 5 [.sensei.yml llm.tools.review.default.max_calls]" in out
    assert "max_retries: 0 [.sensei.yml llm.default.max_retries]" in out


def test_omitted_and_invalid_overrides_do_not_turn_into_free_calls(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    env = {"SENSEI_PROVIDER": "openai-compatible", "SENSEI_MODEL": "synthetic"}
    route = resolve_inference(environ=env)
    assert route.limits.max_output_tokens == 32768
    assert (
        route.limits.source("max_output_tokens")
        == "packaged generation_policy.default_output_tokens"
    )
    for key, value in (
        ("MAX_RETRIES", "-1"),
        ("MAX_CALLS", "0"),
        ("MAX_OUTPUT_TOKENS", "none"),
        ("TIMEOUT_SECONDS", "nan"),
    ):
        with pytest.raises(ConfigurationError, match="llm_route_invalid_config"):
            resolve_inference(environ={**env, "SENSEI_" + key: value})


def test_required_output_field_needs_an_explicit_integer(monkeypatch, tmp_path):
    from review_sensei import llm_routing

    monkeypatch.chdir(tmp_path)
    policy = llm_routing.GENERATION_POLICY
    monkeypatch.setattr(
        llm_routing,
        "GENERATION_POLICY",
        replace(
            policy,
            optional_output_field=policy.optional_output_field - {"openai-compatible"},
            bounded_by_default=policy.bounded_by_default - {"openai-compatible"},
        ),
    )
    env = {"SENSEI_PROVIDER": "openai-compatible", "SENSEI_MODEL": "synthetic"}
    for override in ({}, {"SENSEI_MAX_OUTPUT_TOKENS": "provider_default"}):
        with pytest.raises(ConfigurationError, match="llm_route_incompatible"):
            resolve_inference(environ={**env, **override})
    capped = resolve_inference(environ={**env, "SENSEI_MAX_OUTPUT_TOKENS": "32768"})
    assert capped.limits.wire_output_tokens == 32768


def test_platform_timeout_at_invocation_and_native_policy_limits_are_distinct(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.chdir(tmp_path)
    for key in tuple(os.environ):
        if key.startswith(("SENSEI_", "REVIEWSENSEI_")):
            monkeypatch.delenv(key)
    monkeypatch.setenv("SENSEI_PROVIDER", "local-ollama")
    monkeypatch.setenv("SENSEI_MODEL", "synthetic")
    argv = ["config", "show", "--explain", "--timeout-seconds"]
    assert cli.main([*argv, "3601"]) == 0
    assert "timeout_seconds: 3601.0 [--timeout-seconds]" in capsys.readouterr().out
    assert cli.main([*argv, "1e100"]) == 2
    assert "timeout_seconds" in capsys.readouterr().err
    with pytest.raises(ConfigurationError, match="timeout_seconds"):
        parse_configuration_text(
            "schema: 1\nadvanced:\n  resources:\n    timeout_seconds: 3601\n"
        )


def test_context_headroom_and_response_reservation_are_independent():
    caps = ProviderCapabilities(
        context_tokens=100000,
        max_output_tokens=40000,
        qualified=True,
        provider_name="fixture",
        model="test",
        endpoint="https://fixture.example/api",
        completion_contract="bounded-complete-text-v1",
    )
    work = ReviewWorkBudgets(mode="unified", max_total_output_bytes=4096).effective(
        limits=ReviewLimits(),
        resource=ResourceBudget.create(max_output_bytes=2048),
        capabilities=caps,
        mode="discovery",
        output_tokens=None,
        context_output_reserve_tokens=32000,
    )
    assert work.max_output_tokens is None
    assert work.effective_prompt_ceiling_bytes() == 100000 - 256 - 32000 - 5000
    assert (work.batch_output_bytes, work.max_total_output_bytes) == (2048, 4096)


def test_explicit_unified_prompt_target_can_use_the_public_window_without_changing_default():
    configured = parse_configuration_text("""schema: 1
inference:
  backend: local-ollama
  model: example
advanced:
  resources:
    max_provider_calls: 64
    max_output_tokens: 32768
    max_retries: 1
    max_calls: 4
    timeout_seconds: 40
  review_work:
    mode: unified
    batch_prompt_bytes: 3145728
    batch_diff_bytes: 524288
""")
    native = resolve_inference(configured, environ={})
    assert (
        native.limits.wire_output_tokens,
        native.limits.max_calls,
        native.limits.max_retries,
    ) == (32768, 4, 1)
    assert native.limits.source("max_calls") == "advanced.resources.max_calls"
    assert (
        native.limits.source("timeout_seconds") == "advanced.resources.timeout_seconds"
    )
    assert ResourceBudget.create().max_prompt_bytes == 1048576
    work = configured.advanced.review_work
    assert work.prompt_resource_limit(ReviewLimits()) == 3145728
    assert work.prompt_resource_limit(ReviewLimits(max_prompt_bytes=800000)) == 800000
    assert ReviewWorkBudgets().prompt_resource_limit(ReviewLimits()) == 1048576
    assert work.diff_resource_limit() == 524288
    assert work.diff_resource_limit(10000) == 10000
    assert work.diff_resource_limit(999999) == 524288


def test_smaller_inner_diff_target_preserves_outer_checkpoint_boundaries():
    work = ReviewWorkBudgets(mode="unified", batch_diff_bytes=75_000)
    assert work.diff_resource_limit() == 256 * 1024
    assert work.diff_resource_limit(64 * 1024) == 64 * 1024
    inner = work.effective(
        limits=ReviewLimits(), resource=ResourceBudget.create(), mode="discovery"
    )
    assert inner.batch_diff_bytes == 75_000


def test_adaptive_stage_allocation_preserves_room_for_unvisited_stages():
    from review_sensei.discovery_work import stage_batch_allowance
    from review_sensei.outcomes import ResourceBudgetTracker

    tracker = ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=12))
    assert stage_batch_allowance(tracker, remaining_stages=3) == 10
    tracker.provider_calls = 1
    assert stage_batch_allowance(tracker, remaining_stages=2) == 10
    tracker.provider_calls = 10
    assert stage_batch_allowance(tracker, remaining_stages=1) == 2
    tracker.provider_calls = 12
    assert stage_batch_allowance(tracker, remaining_stages=1) == 0


def test_shared_allowance_is_independent_for_registered_stages_on_the_same_route():
    from review_sensei.outcomes import ResourceBudgetTracker
    from review_sensei.providers.routing import bind_stage_providers
    from review_sensei.stages import Stage

    primary, mapping = bind_stage_providers(
        registry=default_registry(),
        settings=ProviderSettings(name="ollama", model="fixture").with_limits(
            StageLimits(max_calls=1)
        ),
        stages=tuple(
            Stage(name, "{diff}", ("summary",), id=name) for name in ("first", "second")
        ),
    )
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    tracker.charge_stage(mapping["first"].stage_limits)
    assert tracker.admit_stage(mapping["first"].stage_limits) == "provider_call_limit"
    assert tracker.admit_stage(mapping["second"].stage_limits) is None
    assert mapping["first"].model == mapping["second"].model == primary.model


@pytest.mark.parametrize(
    "allowance,expected",
    [(None, 32768), ("provider_default", None), (2048, 2048), (33000, 33000)],
)
def test_cli_stage_budget_only_override_freezes_exact_wire_and_effective_preview(
    tmp_path, monkeypatch, capsys, allowance, expected
):
    from functools import partial
    from io import BytesIO

    from review_sensei.providers import OpenAICompatibleProvider

    monkeypatch.chdir(tmp_path)
    for key in tuple(os.environ):
        if key.startswith(("SENSEI_", "REVIEWSENSEI_")):
            monkeypatch.delenv(key)
    stages = tmp_path / "stages"
    stages.mkdir()
    (stages / "stage.json").write_text(
        json.dumps(
            {
                "id": "api-check",
                "name": "Inspect",
                "prompt_template": "{diff}",
                "outputs": ["summary", "comments"],
            }
        )
    )
    diff = tmp_path / "change.patch"
    diff.write_text("--- a/file.py\n+++ b/file.py\n@@ -1 +1 @@\n-old\n+new\n")
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic")
    monkeypatch.setenv("SENSEI_PROVIDER", "openai-compatible")
    monkeypatch.setenv("SENSEI_MODEL", "synthetic")
    if allowance is not None:
        monkeypatch.setenv(
            "SENSEI_REVIEW_PRIMARY_API_CHECK_MAX_OUTPUT_TOKENS", str(allowance)
        )
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_API_CHECK_MAX_CALLS", "32")
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_API_CHECK_TIMEOUT_SECONDS", "13")
    argv = ["--stages-dir", str(stages)]
    assert cli.main(["config", "show", "--explain", *argv]) == 0
    preview = capsys.readouterr().out.split('discovery "Inspect":')[1]
    assert f"wire_output_tokens: {expected or 'omitted'}" in preview
    assert "effective_max_calls: 8" in preview
    if allowance is not None:
        assert "SENSEI_REVIEW_PRIMARY_API_CHECK_MAX_OUTPUT_TOKENS" in preview
    calls = []

    def offline(request, timeout, context):
        calls.append((json.loads(request.data), timeout))
        return BytesIO(
            json.dumps(
                {
                    "choices": [
                        {
                            "finish_reason": "stop",
                            "message": {
                                "content": json.dumps({"summary": "ok", "comments": []})
                            },
                        }
                    ]
                }
            ).encode()
        )

    monkeypatch.setattr(
        "review_sensei.providers.registry.OpenAICompatibleProvider",
        partial(OpenAICompatibleProvider, opener=offline),
    )
    # The offline exchange consumes no time from the configured stage timeout.
    monkeypatch.setattr("review_sensei.request_packing.monotonic", lambda: 0.0)
    assert cli.main(["--diff", str(diff), "--no-learning-proposals", *argv]) == 0, (
        capsys.readouterr().err
    )
    [(wire, timeout)] = calls
    assert wire["model"] == "synthetic"
    assert "max_tokens" not in wire
    assert ("max_completion_tokens" in wire) == (expected is not None)
    assert wire.get("max_completion_tokens") == expected
    assert timeout == 13


def test_named_profile_bound_matches_preview_and_rejects_omission(
    tmp_path, monkeypatch, capsys
):
    from review_sensei.providers.profiles import get_provider_profile

    monkeypatch.chdir(tmp_path)
    selected = get_provider_profile("local-private")
    argv = [
        "config",
        "show",
        "--explain",
        "--profile",
        selected.name,
        "--model",
        selected.model,
    ]
    assert cli.main(argv) == 0
    assert (
        f"max_output_tokens: {selected.max_output_tokens} [packaged profile {selected.name}]"
        in capsys.readouterr().out
    )
    assert (
        cli.main([*argv, "--max-output-tokens", str(selected.max_output_tokens)]) == 0
    )
    assert cli.main([*argv, "--max-output-tokens", "provider_default"]) == 2
    assert "llm_route_incompatible" in capsys.readouterr().err


def test_replay_identity_binds_stage_allowance_even_if_wire_value_is_unchanged():
    from review_sensei.execution import provider_work_identity
    from review_sensei.providers.ollama import OllamaProvider
    from review_sensei.service import ReviewService

    base = StageLimits(
        max_output_tokens=8192, max_calls=2, max_retries=0, scope="primary-api"
    )

    def identity(limits):
        provider = OllamaProvider(
            model="synthetic", max_output_tokens=8192, stage_limits=limits
        )
        return provider_work_identity(provider), ReviewService(
            provider
        ).work_policy_digest

    for changed in (
        replace(base, max_calls=1),
        replace(base, max_retries=1),
        replace(base, scope="primary-docs"),
        replace(base, context_output_reserve_tokens=10000),
        replace(base, sources=(("max_calls", "SENSEI_MAX_CALLS"),)),
    ):
        assert all(
            a != b for a, b in zip(identity(base), identity(changed), strict=True)
        )


@pytest.mark.parametrize("mode", ["transport", "correction"])
def test_explicit_zero_retries_refuses_transport_and_correction(mode):
    from review_sensei.errors import ProviderError, ReviewFormatError
    from review_sensei.execution import execute_call
    from review_sensei.models import ProviderResponse
    from review_sensei.outcomes import ResourceBudgetTracker

    calls = []

    class Synthetic:
        name = model = "fixture"
        stage_limits = StageLimits(max_retries=0)

        def complete(self, request):
            calls.append(request)
            if mode == "transport":
                raise ProviderError("offline", transient=True)
            return ProviderResponse("invalid", "fixture")

    def validate(response):
        raise ReviewFormatError("invalid fixture output")

    budget = ResourceBudget.create(max_provider_calls=8)
    tracker = ResourceBudgetTracker(budget)
    result = execute_call(
        ProviderRequest("evidence"),
        provider=Synthetic(),
        validate=validate,
        tracker=tracker,
        correction="fix output",
        primary_output_retries=True,
        budgets=ReviewWorkBudgets(mode="unified").effective(
            limits=ReviewLimits(), resource=budget, mode="discovery"
        ),
    )
    assert result.diagnostic == (
        "transport_retry_exhausted"
        if mode == "transport"
        else "invalid_provider_output"
    )
    assert tracker.provider_calls == len(calls) == 1
    assert tracker.transport_retries == tracker.structural_retries == 0
    if mode == "transport":
        assert tracker.response_bytes_reserved == calls[0].max_response_bytes


@pytest.mark.parametrize(
    "finish,content,expected",
    [
        ("stop", '{"summary":"No actionable findings.","comments":[]}', "stop"),
        ("length", '{"summary":"No actionable findings.","comments":[]}', "length"),
        (
            "incomplete",
            '{"summary":"No actionable findings.","comments":[]}',
            "incomplete",
        ),
        ("stop", "", "no_text"),
        ("stop", None, "no_text"),
    ],
)
def test_valid_empty_findings_require_a_completed_generation(finish, content, expected):
    from io import BytesIO

    from review_sensei.errors import ProviderError
    from review_sensei.outcomes import ResourceBudgetTracker
    from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
    from review_sensei.request_packing import (
        _serialize_primary_response,
        _validate_cached_primary_response,
        dispatch_primary,
    )

    calls = []

    def open_offline(request, timeout, context):
        calls.append(json.loads(request.data))
        envelope = {
            "choices": [
                {
                    "finish_reason": "stop" if finish == "incomplete" else finish,
                    "message": {"content": content},
                }
            ]
        }
        if finish == "incomplete":
            envelope["status"] = "incomplete"
        return BytesIO(json.dumps(envelope).encode())

    provider = OpenAICompatibleProvider(
        model="synthetic", api_key="mock", opener=open_offline, max_output_tokens=42000
    )
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    request = ProviderRequest("inspect", max_response_bytes=4096)
    if expected == "stop":
        completed = dispatch_primary(provider, request, tracker)
        assert json.loads(completed.text)["comments"] == []
        payload, _ = _serialize_primary_response(completed)
        replay = _validate_cached_primary_response(
            payload, expected_provider=provider.name, request=request
        )
        assert replay.finish_reason == "stop"
        with pytest.raises(ReviewInputError):
            _validate_cached_primary_response(
                {**payload, "finish_reason": "length"},
                expected_provider=provider.name,
                request=request,
            )
        assert tracker.response_bytes_reserved == 0
    else:
        with pytest.raises((ProviderError, ReviewInputError)) as error:
            dispatch_primary(provider, request, tracker)
        if expected == "no_text":
            assert isinstance(error.value, ProviderError)
        else:
            assert "complete" in str(error.value) or isinstance(
                error.value, ProviderError
            )
        assert not getattr(error.value, "transient", False)
        assert tracker.response_bytes_reserved == 4096
    assert tracker.provider_calls == len(calls) == 1
