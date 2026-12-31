import json
import os
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from review_sensei import cli
from review_sensei.budgets import COMPLETE_TEXT_CONTRACT, ProviderCapabilities
from review_sensei.configuration import (
    ConfigurationError,
    load_configuration,
    parse_configuration_text,
    resolve_inference,
    with_shared_routing,
)
from review_sensei.llm_routing import (
    LLMRouteError,
    NativeTransportPolicy,
    RouteLayer,
    RouteValue,
    TransportRequest,
    validate_stage_ids,
)

CORPUS = Path(__file__).parents[2] / "evaluation/v1/corpus.json"

NATIVE = """schema: 1
inference:
  backend: local-ollama
  model: native-model
"""
SHARED = """schema: 1
llm:
  default:
    provider: local-ollama
    model: shared-global
  tools:
    review:
      default:
        model: shared-review
      stages:
        primary:
          model: shared-primary
        primary-custom-stage:
          model: shared-stage
"""


def _native_transport_policy(provider, options):
    model, transport, endpoint = {
        "ollama": ("fixture:1", "api", "https://synthetic.example"),
        "openai": ("gpt-6.2-sol", "api", "https://api.openai.com/v1/chat/completions"),
        "openrouter": (
            "openai/fixture",
            "api",
            "https://openrouter.ai/api/v1/chat/completions",
        ),
        "codex": ("fixture", "native-cli", "native-cli://codex"),
    }[provider]
    route = TransportRequest(
        provider, model, transport, "synthetic", "operator", options=options
    )
    return NativeTransportPolicy(route, endpoint)


@pytest.mark.parametrize(
    "endpoint",
    [
        pytest.param("https://[::1", id="unclosed-bracket"),
        pytest.param("https://[fixture.invalid]/api", id="invalid-bracketed-host"),
        pytest.param("https://fixture.invalid:bad/api", id="nonnumeric-port"),
        pytest.param("https://fixture.invalid:65536/api", id="out-of-range-port"),
        pytest.param("https://fixture.invalid:/api", id="empty-port"),
        pytest.param("", id="empty-url"),
    ],
)
def test_native_transport_policy_refuses_malformed_endpoint_before_compatibility(
    endpoint,
):
    policy = replace(_native_transport_policy("ollama", ()), endpoint=endpoint)
    adapter = Mock()
    adapter.is_compatible.return_value = True

    with pytest.raises(
        LLMRouteError, match="^transport_route_denied: unsupported native destination$"
    ):
        policy.resolve(policy.selection, adapter=adapter)

    adapter.is_compatible.assert_not_called()


@pytest.mark.parametrize(
    ("provider", "endpoint"),
    [
        ("ollama", "http://[::1]:11434/api"),
        ("ollama", "https://fixture.invalid/api"),
        ("codex", "native-cli://codex"),
    ],
)
def test_native_transport_policy_preserves_supported_destinations(provider, endpoint):
    policy = replace(_native_transport_policy(provider, ()), endpoint=endpoint)
    adapter = Mock()
    adapter.is_compatible.return_value = True

    assert policy.resolve(policy.selection, adapter=adapter) == policy.resolve(
        policy.selection
    )
    adapter.is_compatible.assert_called_once_with(policy.selection)


@pytest.mark.parametrize(
    "token_policy",
    [None, ProviderCapabilities(context_tokens=4096, max_output_tokens=256)],
)
def test_native_transport_policy_requires_qualified_tokens_even_if_caller_omits_them(
    token_policy,
):
    base = _native_transport_policy("ollama", ())
    policy = replace(
        base,
        selection=replace(base.selection, required=("token-limit",)),
        capabilities=frozenset({"token-limit"}),
        token_policy=token_policy,
    )
    adapter = Mock()
    adapter.is_compatible.return_value = True

    with pytest.raises(
        LLMRouteError,
        match="^transport_route_denied: native token limit is unqualified$",
    ):
        policy.resolve(base.selection, adapter=adapter)
    adapter.is_compatible.assert_not_called()


def test_native_transport_policy_keeps_capability_minimums_and_adds_caller_requirements():
    base = replace(
        _native_transport_policy("ollama", ()),
        endpoint="https://synthetic.example/api/generate",
    )
    policy = replace(
        base,
        selection=replace(base.selection, required=("complete-text", "token-limit")),
        capabilities=frozenset({"complete-text", "json-mode", "token-limit"}),
        token_policy=ProviderCapabilities(
            context_tokens=4096,
            max_output_tokens=256,
            qualified=True,
            provider_name=base.selection.provider,
            model=base.selection.model,
            endpoint=base.endpoint,
            completion_contract=COMPLETE_TEXT_CONTRACT,
        ),
    )
    incoming = replace(base.selection, required=("json-mode",))
    effective = replace(
        incoming, required=("complete-text", "json-mode", "token-limit")
    )
    adapter = Mock()
    adapter.is_compatible.return_value = True

    digest = policy.resolve(incoming, adapter=adapter)
    adapter.is_compatible.assert_called_once_with(effective)
    assert digest == policy.resolve(effective)
    assert digest != policy.resolve(policy.selection)


def test_native_transport_policy_refuses_unavailable_minimum_capability():
    base = _native_transport_policy("ollama", ())
    policy = replace(
        base,
        selection=replace(base.selection, required=("complete-text",)),
        capabilities=frozenset({"json-mode"}),
    )
    incoming = replace(base.selection, required=("json-mode",))
    adapter = Mock()
    adapter.is_compatible.return_value = True

    with pytest.raises(
        LLMRouteError,
        match="^transport_route_denied: route or capability differs from native policy$",
    ):
        policy.resolve(incoming, adapter=adapter)
    adapter.is_compatible.assert_not_called()


@pytest.mark.parametrize(
    ("provider", "option"),
    [
        ("ollama", ("api_key", "synthetic-canary")),
        ("ollama", ("max_output_tokens", True)),
        ("ollama", ("reasoning_effort", "low")),
        ("ollama", ("json_mode", "true")),
        ("openai", ("reasoning_effort", "synthetic-canary")),
        ("openrouter", ("upstream", "https://synthetic.example")),
        ("codex", ("reasoning_effort", "synthetic-canary")),
        ("codex", ("max_output_tokens", 32)),
    ],
)
def test_native_transport_policy_refuses_undeclared_public_options(provider, option):
    policy = _native_transport_policy(provider, (option,))
    adapter = Mock()
    adapter.is_compatible.return_value = True

    with pytest.raises(LLMRouteError, match="transport_route_denied") as error:
        policy.resolve(policy.selection, adapter=adapter)

    adapter.is_compatible.assert_not_called()
    assert "synthetic-canary" not in str(error.value)


@pytest.mark.parametrize(
    ("provider", "options"),
    [
        ("ollama", (("json_mode", False), ("max_output_tokens", 32))),
        ("openai", (("reasoning_effort", "medium"),)),
        ("openrouter", (("upstream", "openai"),)),
    ],
)
def test_native_transport_policy_accepts_declared_public_options(provider, options):
    policy = _native_transport_policy(provider, options)
    route = policy.selection
    adapter = Mock()
    adapter.is_compatible.return_value = True

    assert policy.resolve(route, adapter=adapter) == policy.resolve(route)
    adapter.is_compatible.assert_called_once_with(route)


def configuration(tmp_path: Path, native: str | None, shared: str | None):
    native_path = tmp_path / ".reviewsensei.yml"
    if native is not None:
        native_path.write_text(native, encoding="utf-8")
    if shared is not None:
        (tmp_path / ".sensei.yml").write_text(shared, encoding="utf-8")
    return load_configuration(native_path, include_shared_routing=True)


def test_live_route_requires_explicit_provider_and_model(tmp_path):
    config = configuration(tmp_path, "schema: 1\n", None)
    with pytest.raises(ConfigurationError, match="llm_route_unconfigured.*provider"):
        resolve_inference(config, environ={})
    with pytest.raises(ConfigurationError, match="llm_route_unconfigured.*model"):
        resolve_inference(config, environ={"SENSEI_PROVIDER": "local-ollama"})


def test_shared_and_environment_precedence_by_review_stage(tmp_path):
    config = configuration(tmp_path, NATIVE, SHARED)
    assert resolve_inference(config, environ={}).model == "shared-primary"
    assert resolve_inference(config, environ={}, stage="reply").model == "shared-review"
    assert (
        resolve_inference(config, environ={}, stage="primary-custom-stage").model
        == "shared-stage"
    )
    env = {
        "SENSEI_MODEL": "global-env",
        "SENSEI_REVIEW_MODEL": "tool-env",
        "SENSEI_REVIEW_REPLY_MODEL": "reply-env",
        "SENSEI_REVIEW_PRIMARY_MODEL": "primary-env",
    }
    assert resolve_inference(config, environ=env, stage="reply").model == "reply-env"
    assert resolve_inference(config, environ=env, stage="decision").model == "tool-env"
    assert resolve_inference(config, environ=env).model == "primary-env"
    assert (
        resolve_inference(config, environ=env, cli_model="cli-model").model
        == "cli-model"
    )
    assert (
        resolve_inference(config, environ={"SENSEI_MODEL": " "}).model
        == "shared-primary"
    )


def test_primary_alias_is_not_reply_override_and_conflicts_fail(tmp_path):
    config = configuration(tmp_path, NATIVE, None)
    env = {"REVIEWSENSEI_MODEL": "legacy"}
    assert resolve_inference(config, environ=env).model == "legacy"
    assert resolve_inference(config, environ=env, stage="reply").model == "native-model"
    with pytest.raises(ConfigurationError, match="conflicting.*REVIEWSENSEI_MODEL"):
        resolve_inference(
            config, environ={**env, "SENSEI_REVIEW_PRIMARY_MODEL": "other"}
        )


def test_changed_provider_cannot_borrow_model_bound_to_native_backend(tmp_path):
    config = configuration(tmp_path, NATIVE, None)
    with pytest.raises(ConfigurationError, match="llm_route_incompatible"):
        resolve_inference(config, environ={"SENSEI_PROVIDER": "openai-compatible"})
    resolved = resolve_inference(
        config,
        environ={"SENSEI_PROVIDER": "openai-compatible", "SENSEI_MODEL": "gpt-4o-mini"},
        defer_credentials=True,
    )
    assert (resolved.backend, resolved.model) == ("openai-compatible", "gpt-4o-mini")
    assert resolved.source_of("backend").detail == "SENSEI_PROVIDER"


def test_shared_dynamic_stage_alias_collision_is_rejected(tmp_path):
    with pytest.raises(ConfigurationError, match="collid"):
        configuration(
            tmp_path,
            NATIVE,
            SHARED + "        primary_custom_stage:\n          model: duplicate\n",
        )


def test_explicit_fixture_stays_model_free(tmp_path):
    config = configuration(tmp_path, "schema: 1\n", None)
    resolved = resolve_inference(config, cli_provider="fixture", environ={})
    assert resolved.backend == "fixture"
    assert not resolved.credential_required


SHARED_VECTORS = json.loads(
    (
        Path(__file__).parents[1] / "fixtures/sensei-llm-route-conformance-v1.json"
    ).read_text(encoding="utf-8")
)["vectors"]


def _test_yaml(values, indent=0):
    lines = []
    for key, value in values.items():
        prefix = " " * indent + key + ":"
        if isinstance(value, dict):
            lines.append(prefix)
            lines.append(_test_yaml(value, indent + 2))
        else:
            lines.append(f"{prefix} {json.dumps(value)}")
    return "\n".join(lines)


def _layer(document, source):
    return RouteLayer(
        **{key: RouteValue(value, source, key) for key, value in document.items()}
    )


def _source(value):
    if value.source == "command line":
        return "invocation"
    if value.source == "configuration file":
        return "native.tool"
    if value.source == "native.stage":
        return value.source
    if value.source == "shared configuration file":
        return (
            "shared.stage"
            if ".stages." in value.detail
            else "shared.tool"
            if ".tools." in value.detail
            else "shared.global"
        )
    return (
        "env.stage"
        if value.detail.startswith("SENSEI_REVIEW_REPLY_")
        else "env.tool"
        if value.detail.startswith("SENSEI_REVIEW_")
        else "env.global"
    )


def _clear_route_env(monkeypatch):
    for key in tuple(os.environ):
        if key.startswith(
            ("SENSEI_", "REVIEWSENSEI_", "OLLAMA_", "OPENAI_", "GEMINI_", "OPENROUTER_")
        ):
            monkeypatch.delenv(key)


@pytest.mark.parametrize("vector", SHARED_VECTORS, ids=lambda vector: vector["id"])
def test_common_route_conformance(vector, monkeypatch, tmp_path, capsys):
    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    expected = vector["expect"]
    if vector["id"] == "replay_retains_original_identity":
        from tests.support.route_replay import assert_replayed_route

        assert_replayed_route(
            tmp_path,
            monkeypatch,
            vector["admitted"]["provider"],
            vector["admitted"]["model"],
            vector["env_after_admission"],
        )
        return
    fail_if_inference = Mock(side_effect=AssertionError("network dispatch"))
    monkeypatch.setattr(cli, "default_registry", fail_if_inference)
    if vector.get("live") is False:
        assert cli.main(["evaluate", "--corpus", str(CORPUS)]) == 0
        assert json.loads(capsys.readouterr().out)["passed"] is True
        fail_if_inference.assert_not_called()
        return
    if vector["id"] == "dynamic_id_collision":
        with pytest.raises(LLMRouteError, match="collide"):
            validate_stage_ids(vector["registeredStageIds"])
        fail_if_inference.assert_not_called()
        return
    env = {
        key.replace("_TOOL_STAGE_", "_REVIEW_REPLY_").replace(
            "_TOOL_", "_REVIEW_"
        ): value
        for key, value in vector.get("env", {}).items()
    }
    native = vector.get("native", {})
    native_document = {"schema": 1}
    if "tool" in native:
        native_document["inference"] = {
            "backend": native["tool"]["provider"],
            "model": native["tool"]["model"],
        }
    config = parse_configuration_text(_test_yaml(native_document), root=tmp_path)
    shared = vector.get("shared", {})
    if shared:
        doc = {"schema": 1, "llm": {}}
        if "global" in shared:
            doc["llm"]["default"] = shared["global"]
        if "tool" in shared or "stage" in shared:
            tool = {}
            if "tool" in shared:
                tool["default"] = shared["tool"]
            if "stage" in shared:
                tool["stages"] = {"reply": shared["stage"]}
            doc["llm"]["tools"] = {"review": tool}
        config = with_shared_routing(config, _test_yaml(doc))
    invoke = vector.get("invocation", {})
    options = {
        "cli_provider": invoke.get("provider"),
        "cli_model": invoke.get("model"),
        "native_stage_route": _layer(native.get("stage", {}), "native.stage"),
    }

    def resolve():
        return resolve_inference(
            config, environ=env, defer_credentials=True, stage="reply", **options
        )

    if "error" in expected:
        diagnostic = {
            "missing_provider": "llm_route_unconfigured",
            "missing_model": "llm_route_unconfigured",
            "llm_route_unconfigured": "llm_route_unconfigured",
            "missing_or_incompatible_model": "llm_route_incompatible",
            "incompatible_model": "llm_route_incompatible",
        }[expected["error"]]
        with pytest.raises(ConfigurationError) as captured:
            resolve()
        assert captured.value.diagnostic == diagnostic
        fail_if_inference.assert_not_called()
        return
    route = resolve()
    assert (route.backend, route.model) == (expected["provider"], expected["model"])
    assert _source(route.source_of("backend")) == expected.get(
        "provider_source", expected.get("source")
    )
    assert _source(route.source_of("model")) == expected.get(
        "model_source", expected.get("source")
    )
    fail_if_inference.assert_not_called()


def test_local_config_cli_uses_os_env_and_shared_file(monkeypatch, tmp_path, capsys):
    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".sensei.yml").write_text(SHARED, encoding="utf-8")
    (tmp_path / ".reviewsensei.yml").write_text(NATIVE, encoding="utf-8")
    args = [
        "config",
        "validate",
        "--stages-dir",
        _discovery_dir(tmp_path, "custom-stage"),
    ]
    assert cli.main(args) == 0
    assert "shared-primary" in capsys.readouterr().out
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_MODEL", "shell-primary")
    assert cli.main(args) == 0
    assert "shell-primary" in capsys.readouterr().out


def test_unconfigured_live_eval_exits_without_creating_provider(
    monkeypatch, tmp_path, capsys
):
    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    factory = Mock(side_effect=AssertionError("provider dispatch"))
    monkeypatch.setattr(cli, "default_registry", factory)
    assert (
        cli.main(
            [
                "evaluate",
                "--corpus",
                str(CORPUS),
                "--mode",
                "live",
                "--allow-live-model",
                "--provider-version",
                "mock",
            ]
        )
        != 0
    )
    assert "llm_route_unconfigured" in capsys.readouterr().err
    factory.assert_not_called()


def test_discovery_stage_uses_registered_custom_model_only(monkeypatch, tmp_path):
    from review_sensei.cli.inference_config import _plan_primary_stage_routes
    from review_sensei.stages import Stage

    _clear_route_env(monkeypatch)
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_CUSTOM_STAGE_MODEL", "custom-model")
    config = configuration(tmp_path, NATIVE, SHARED)
    stages = (
        Stage("custom", "{diff}", ("summary",), id="custom-stage"),
        Stage("prompt-only persona", "{diff}", ("summary",)),
    )
    routes = _plan_primary_stage_routes(
        config,
        stages=stages,
        backend="local-ollama",
        model="shared-primary",
        explicit_provider=None,
        explicit_model=None,
    )
    assert {name: route.model for name, route in routes.items()} == {
        "custom": "custom-model"
    }
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_CUSTOM_STAGE_MODEL", "later-model")
    assert {name: route.model for name, route in routes.items()} == {
        "custom": "custom-model"
    }


def test_unknown_dynamic_stage_is_refused_before_dispatch(monkeypatch, tmp_path):
    from review_sensei.cli.inference_config import _plan_primary_stage_routes

    _clear_route_env(monkeypatch)
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_UNKNOWN_MODEL", "nope")
    config = configuration(tmp_path, NATIVE, None)
    with pytest.raises(LLMRouteError, match="unknown.*stage"):
        _plan_primary_stage_routes(
            config,
            stages=(),
            backend="local-ollama",
            model="native-model",
            explicit_provider=None,
            explicit_model=None,
        )


def test_unqualified_cross_provider_custom_stage_does_not_bind(monkeypatch, tmp_path):
    from review_sensei.cli.inference_config import _plan_primary_stage_routes
    from review_sensei.stages import Stage

    _clear_route_env(monkeypatch)
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_CUSTOM_PROVIDER", "openai-compatible")
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_CUSTOM_MODEL", "gpt-4o-mini")
    config = configuration(tmp_path, NATIVE, None)
    with pytest.raises(LLMRouteError, match="cannot switch provider"):
        _plan_primary_stage_routes(
            config,
            stages=(Stage("custom", "{diff}", ("summary",), id="custom"),),
            backend="local-ollama",
            model="native-model",
            explicit_provider=None,
            explicit_model=None,
        )


def test_ambient_fixture_cannot_replace_live_route(tmp_path):
    config = configuration(tmp_path, NATIVE, None)
    with pytest.raises(ConfigurationError, match="fixture routes require explicit"):
        resolve_inference(config, environ={"SENSEI_PROVIDER": "fixture"})


def test_subdirectory_load_uses_repository_root_not_nested_override(
    monkeypatch, tmp_path
):
    _clear_route_env(monkeypatch)
    (tmp_path / ".git").mkdir()
    (tmp_path / ".sensei.yml").write_text(SHARED, encoding="utf-8")
    inner = tmp_path / "package"
    inner.mkdir()
    (inner / ".sensei.yml").write_text("schema: bogus\n", encoding="utf-8")
    monkeypatch.chdir(inner)
    route = resolve_inference(
        load_configuration(include_shared_routing=True), environ={}
    )
    assert route.model == "shared-primary"


def test_stage_binding_retains_admitted_model_and_transport():
    from review_sensei.providers.registry import ProviderSettings, default_registry
    from review_sensei.providers.routing import bind_stage_providers
    from review_sensei.stages import Stage

    primary, stages = bind_stage_providers(
        registry=default_registry(),
        settings=ProviderSettings(name="ollama", model="primary-model"),
        stages=(Stage("check", "{diff}", ("summary",), id="check"),),
        stage_models={"check": "admitted-discovery-model"},
    )
    stage = stages["check"]
    assert (primary.model, stage.model) == ("primary-model", "admitted-discovery-model")
    assert primary.base_url == stage.base_url
    assert not stage.allow_model_override


def test_default_registry_demands_explicit_live_model():
    from review_sensei.errors import ProviderError
    from review_sensei.providers.registry import ProviderSettings, default_registry

    with pytest.raises(ProviderError, match="llm_route_unconfigured"):
        default_registry().create(ProviderSettings(name="ollama"))


def test_decision_never_fills_an_implicit_profile_model():
    from review_sensei.errors import ReviewInputError

    text = """schema: 1
routing:
  default_profile: local-ollama
  review:
    model: review-only-model
decision:
  enabled: true
"""
    with pytest.raises(
        ReviewInputError, match="routing.decision.model or decision.model"
    ):
        parse_configuration_text(text)
    parsed = parse_configuration_text(text + "  model: explicitly-selected-decision\n")
    assert parsed.decision.model == "explicitly-selected-decision"


def test_reasoning_values_follow_stage_tool_and_global_precedence(tmp_path):
    config = configuration(
        tmp_path,
        NATIVE,
        """schema: 1
llm:
  default:
    provider: openai-compatible
    model: gpt-5.1
    reasoning: off
  tools:
    review:
      default:
        reasoning: low
      stages:
        primary:
          reasoning: medium
""",
    )
    assert resolve_inference(config, environ={}, stage="primary").reasoning == "medium"
    assert resolve_inference(config, environ={}, stage="evaluation").reasoning == "low"
    env = {
        "SENSEI_REASONING": "low",
        "SENSEI_REVIEW_REASONING": "medium",
        "SENSEI_REVIEW_PRIMARY_REASONING": "high",
    }
    selected = resolve_inference(config, environ=env, stage="primary")
    assert selected.reasoning == "high"
    assert selected.source_of("reasoning").detail == "SENSEI_REVIEW_PRIMARY_REASONING"
    assert (
        resolve_inference(
            config,
            environ=env,
            stage="primary",
            cli_reasoning="off",
        ).reasoning
        == "off"
    )


def test_incompatible_reasoning_stops_before_credentials_or_provider(
    monkeypatch, tmp_path, capsys
):
    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SENSEI_PROVIDER", "openai-compatible")
    monkeypatch.setenv("SENSEI_MODEL", "gpt-4o-mini")
    monkeypatch.setenv("SENSEI_REASONING", "high")
    factory = Mock(side_effect=AssertionError("provider dispatch"))
    monkeypatch.setattr(cli, "default_registry", factory)
    assert (
        cli.main(
            [
                "evaluate",
                "--corpus",
                str(CORPUS),
                "--mode",
                "live",
                "--allow-live-model",
                "--allow-data-egress",
                "--provider-version",
                "mock",
            ]
        )
        != 0
    )
    assert "llm_route_incompatible" in capsys.readouterr().err
    factory.assert_not_called()


@pytest.mark.parametrize("provider", ["openai", "openai-compatible"])
def test_provider_native_reasoning_is_exact_and_portable_intent_cannot_conflict(
    tmp_path, provider
):
    config = configuration(
        tmp_path,
        NATIVE,
        f"""schema: 1
llm:
  default:
    provider: {provider}
    model: gpt-6.3-astra
    provider_options:
      {provider}:
        reasoning_effort: xhigh
""",
    )
    route = resolve_inference(config, environ={})
    assert route.reasoning is None
    assert route.reasoning_effort == "xhigh"
    assert route.source_of("provider_options").detail.endswith(
        "llm.default.provider_options"
    )
    with pytest.raises(ConfigurationError, match="portable reasoning.*conflict"):
        resolve_inference(config, environ={"SENSEI_REASONING": "high"})
    changed_model = resolve_inference(config, cli_model="gpt-6.2-sol", environ={})
    assert (
        changed_model.reasoning_effort is None
        and changed_model.discarded_option_sources
    )
    other_chat = "openai-compatible" if provider == "openai" else "openai"
    for backend, model in (("local-ollama", "local-model"), (other_chat, route.model)):
        switched = resolve_inference(
            config, environ={}, cli_provider=backend, cli_model=model
        )
        assert switched.reasoning_effort is None
        assert "provider_options" not in switched.provenance


@pytest.mark.parametrize(
    ("previous", "selected"),
    [("openai-compatible", "openai"), ("openai", "openai-compatible")],
)
def test_config_explains_discarded_options_after_openai_provider_change(
    previous, selected, monkeypatch, tmp_path, capsys
):
    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".sensei.yml").write_text(
        f"""schema: 1
llm:
  default:
    provider: {previous}
    model: gpt-6.3-astra
    provider_options:
      {previous}:
        reasoning_effort: xhigh
"""
    )
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_PROVIDER", selected)
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_MODEL", "gpt-6.3-astra")
    assert cli.main(["config", "show", "--explain"]) == 0
    out = capsys.readouterr().out
    assert f"backend: {selected} [SENSEI_REVIEW_PRIMARY_PROVIDER]" in out
    assert "reasoning_effort:" not in out
    discarded = (
        "discarded options bound to a different route "
        "[.sensei.yml llm.default.provider_options]"
    )
    assert out.count(discarded) == 1


def test_primary_environment_requires_matching_openai_selectors(tmp_path):
    config = configuration(tmp_path, "schema: 1\n", None)
    env = {
        "SENSEI_REVIEW_PRIMARY_PROVIDER": "openai",
        "SENSEI_REVIEW_PRIMARY_MODEL": "explicit-model",
        "REVIEWSENSEI_PROVIDER": "openai-compatible",
    }
    with pytest.raises(ConfigurationError, match="conflicting.*REVIEWSENSEI_PROVIDER"):
        resolve_inference(config, environ=env)
    env["REVIEWSENSEI_PROVIDER"] = "openai"
    route = resolve_inference(config, environ=env)
    assert route.backend == "openai"
    assert route.base_url == "https://api.openai.com/v1"


def test_config_preview_accepts_scoped_invocation_options(
    monkeypatch, tmp_path, capsys
):
    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    assert (
        cli.main(
            [
                "config",
                "show",
                "--explain",
                "--provider",
                "openai-compatible",
                "--model",
                "gpt-5.1",
                "--reasoning",
                "off",
                "--provider-options",
                '{"openai-compatible":{"reasoning_effort":"none"}}',
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "reasoning: off [--reasoning]" in out
    assert "reasoning_effort: none [--provider-options]" in out


def test_reasoning_not_silently_ignored_by_hosted_plan():
    from review_sensei.hosted import plan_hosted_execution

    with pytest.raises(ConfigurationError, match="hosted admission does not support"):
        plan_hosted_execution(
            environ={
                "SENSEI_PROVIDER": "openai-compatible",
                "SENSEI_MODEL": "gpt-5.1",
                "SENSEI_REASONING": "off",
            }
        )


def test_yaml_off_is_distinct_from_omitted_and_boolean_false(tmp_path):
    base = """schema: 1
llm:
  default:
    provider: openai-compatible
    model: gpt-5.1
"""
    omitted = configuration(tmp_path, NATIVE, base)
    assert resolve_inference(omitted, environ={}).reasoning_effort is None
    explicit = configuration(tmp_path, NATIVE, base + "    reasoning: off\n")
    route = resolve_inference(explicit, environ={})
    assert route.reasoning == "off"
    assert route.reasoning_effort == "none"
    with pytest.raises(ConfigurationError, match="reasoning must be a nonempty string"):
        configuration(tmp_path, NATIVE, base + "    reasoning: false\n")
    quoted_false = configuration(tmp_path, NATIVE, base + '    reasoning: "false"\n')
    with pytest.raises(ConfigurationError, match="requested portable reasoning"):
        resolve_inference(quoted_false, environ={})


def test_live_evaluation_passes_the_admitted_stage_reasoning_to_adapter(
    monkeypatch, tmp_path
):
    from types import SimpleNamespace

    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    for name, value in {
        "SENSEI_PROVIDER": "openai-compatible",
        "SENSEI_MODEL": "gpt-5.1",
        "SENSEI_REASONING": "high",
        "SENSEI_REVIEW_EVALUATION_REASONING": "off",
        "OPENAI_API_KEY": "synthetic-test-key",
    }.items():
        monkeypatch.setenv(name, value)
    selected = Mock(return_value=SimpleNamespace(model="gpt-5.1"))
    monkeypatch.setattr(
        cli, "default_registry", lambda: SimpleNamespace(create=selected)
    )
    evaluation = Mock(return_value={"passed": True})
    monkeypatch.setattr("review_sensei.evaluation.evaluate_live", evaluation)

    assert (
        cli.main(
            [
                "evaluate",
                "--corpus",
                str(CORPUS),
                "--mode",
                "live",
                "--allow-live-model",
                "--allow-data-egress",
                "--provider-version",
                "mock",
            ]
        )
        == 0
    )
    settings = selected.call_args.args[0]
    assert (settings.name, settings.model, settings.reasoning_effort) == (
        "openai-compatible",
        "gpt-5.1",
        "none",
    )
    evaluation.assert_called_once()


def test_checkout_defaults_match_admitted_primary_and_decision_routes():
    root = Path(__file__).resolve().parents[2]
    config = load_configuration(root / ".reviewsensei.yml", include_shared_routing=True)
    primary = resolve_inference(config, environ={}, defer_credentials=True)
    decision = resolve_inference(
        config, environ={}, defer_credentials=True, stage="decision"
    )
    assert (primary.backend, primary.model) == (
        "cloud-ollama",
        "deepseek-v4.1-flash:cloud",
    )
    assert (decision.backend, decision.model) == ("openai-compatible", "gpt-6-luna")
    assert config.decision.enabled and config.decision.model == decision.model
    assert config.shared_routes.review_stages.keys() == {"decision"}
    assert not config.advanced.egress.allow_data_egress


def test_local_decision_takes_its_own_model_without_changing_bound_endpoint(tmp_path):
    from review_sensei.local_decision_route import resolve_local_decision_model

    config = configuration(
        tmp_path,
        NATIVE
        + """decision:
  enabled: true
  provider: ollama
  model: explicitly-selected-local-decision
""",
        None,
    )
    env = {"SENSEI_REVIEW_DECISION_MODEL": "custom-decision-model"}
    selected = resolve_local_decision_model(config, environ=env)
    assert selected.model == "custom-decision-model"
    assert (selected.provider, selected.endpoint, selected.api_key_env) == (
        config.decision.provider,
        config.decision.endpoint,
        None,
    )
    assert resolve_inference(config, environ=env).model == "native-model"


def test_decision_route_never_enables_a_role_or_changes_its_provider(tmp_path):
    from review_sensei.local_decision_route import resolve_local_decision_model

    disabled = configuration(tmp_path, NATIVE, None)
    env = {
        "SENSEI_REVIEW_DECISION_PROVIDER": "openai-compatible",
        "SENSEI_REVIEW_DECISION_MODEL": "gpt-5.1",
    }
    assert resolve_local_decision_model(disabled, environ=env) is disabled.decision
    config = configuration(
        tmp_path,
        NATIVE
        + """decision:
  enabled: true
  provider: ollama
  model: explicitly-selected-local-decision
""",
        None,
    )
    with pytest.raises(LLMRouteError, match="cannot switch"):
        resolve_local_decision_model(config, environ=env)


@pytest.mark.parametrize(
    "provider,model",
    [
        ("unknown-backend", "example"),
        ("openai-compatible", "other:cloud"),
        ("local-ollama", "vendor/model"),
    ],
)
def test_unsupported_route_has_machine_and_cli_diagnostics(
    provider, model, monkeypatch, tmp_path, capsys
):
    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    env = {"SENSEI_PROVIDER": provider, "SENSEI_MODEL": model}
    with pytest.raises(ConfigurationError) as error:
        resolve_inference(environ=env, defer_credentials=True)
    assert error.value.diagnostic == "llm_route_incompatible"
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert cli.main(["config", "validate"]) == 2
    assert "llm_route_incompatible" in capsys.readouterr().err


@pytest.mark.parametrize(
    "key,value,reason",
    [
        ("SENSEI_REVIEW_DECISION_MODEL", "other:cloud", "llm_route_incompatible"),
        ("SENSEI_REVIEW_PRIMARY_GHOST_MODEL", "other", "llm_route_invalid_stage"),
    ],
)
def test_config_and_review_refuse_the_same_invalid_role_before_dispatch(
    key, value, reason, tmp_path, monkeypatch, capsys
):
    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    configuration(
        tmp_path,
        NATIVE + "decision:\n  enabled: true\n  provider: ollama\n  model: first\n",
        None,
    )
    monkeypatch.setenv(key, value)
    diff = tmp_path / "input.patch"
    diff.write_text("--- a/file\n+++ b/file\n@@ -1 +1 @@\n-old\n+new\n")
    for registry in ("default_registry", "default_decision_registry"):
        monkeypatch.setattr(
            cli, registry, Mock(side_effect=AssertionError("unexpected dispatch"))
        )
    for args in (
        ["config", "validate"],
        ["config", "show", "--explain"],
        ["--diff", str(diff)],
    ):
        assert cli.main(args) == 2
        assert reason in capsys.readouterr().err


def test_config_explains_effective_enabled_decision(tmp_path, monkeypatch, capsys):
    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    configuration(
        tmp_path,
        NATIVE + "decision:\n  enabled: true\n  provider: ollama\n  model: first\n",
        None,
    )
    monkeypatch.setenv("SENSEI_REVIEW_DECISION_MODEL", "second")
    assert cli.main(["config", "show", "--explain"]) == 0
    out = capsys.readouterr().out
    assert '"model": "second"' in out
    assert "SENSEI_REVIEW_DECISION_MODEL" in out


def _discovery_dir(root, stage_id):
    directory = root / "stages"
    directory.mkdir()
    (directory / "stage.json").write_text(
        json.dumps(
            {
                "id": stage_id,
                "name": "Discovery",
                "prompt_template": "{diff}",
                "outputs": ["summary", "comments"],
            }
        )
    )
    return str(directory)


@pytest.mark.parametrize("size", [56, 57, 64])
def test_full_length_native_stage_ids_can_select_an_explicit_model(
    tmp_path, monkeypatch, capsys, size
):
    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    suffix = "a" * size
    directory = _discovery_dir(tmp_path, suffix)
    configuration(
        tmp_path,
        NATIVE,
        "schema: 1\nllm:\n  tools:\n    review:\n      stages:\n"
        f"        primary-{suffix}:\n          model: from-shared\n",
    )
    args = ["config", "show", "--explain", "--stages-dir", directory]
    assert cli.main(args) == 0
    assert "from-shared" in capsys.readouterr().out
    key = f"SENSEI_REVIEW_PRIMARY_{suffix.upper()}_MODEL"
    monkeypatch.setenv(key, "from-env")
    assert cli.main(args) == 0
    out = capsys.readouterr().out
    assert "from-env" in out and key in out


@pytest.mark.parametrize("provider", ["openai", "openai-compatible"])
@pytest.mark.parametrize(
    "stage_model,stage_reasoning,effort",
    [
        ("gpt-6.2-sol", "medium", "medium"),
        ("gpt-6.3-astra", "low", "low"),
        ("gpt-6.2-sol", None, None),
    ],
)
def test_cli_freezes_custom_discovery_reasoning_on_the_wire(
    provider, stage_model, stage_reasoning, effort, monkeypatch, tmp_path, capsys
):
    from functools import partial
    from io import BytesIO

    from review_sensei.providers import OpenAICompatibleProvider

    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    directory = _discovery_dir(tmp_path, "style")
    diff = tmp_path / "change.patch"
    diff.write_text("--- a/file.py\n+++ b/file.py\n@@ -1 +1 @@\n-old\n+new\n")
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic")
    monkeypatch.setenv("SENSEI_PROVIDER", provider)
    monkeypatch.setenv("SENSEI_MODEL", "gpt-6.3-astra")
    monkeypatch.setenv("SENSEI_REASONING", "high")
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_STYLE_MODEL", stage_model)
    if stage_reasoning:
        monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_STYLE_REASONING", stage_reasoning)
    assert cli.main(["config", "show", "--explain", "--stages-dir", directory]) == 0
    discovery = capsys.readouterr().out.split('discovery "Discovery":', 1)[1]
    if effort is None:
        assert "reasoning_effort:" not in discovery
        assert "discarded options bound to a different route" in discovery
        assert "SENSEI_REASONING" in discovery
    else:
        assert "SENSEI_REVIEW_PRIMARY_STYLE_REASONING" in discovery
        assert "capability profile: openai.chat.text.v1" in discovery
        assert "capability catalog sha256:" in discovery
    requests = []

    def opener(request, *, timeout, context):
        requests.append(json.loads(request.data))
        return BytesIO(
            json.dumps(
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps({"summary": "ok", "comments": []})
                            }
                        }
                    ]
                }
            ).encode()
        )

    monkeypatch.setattr(
        "review_sensei.providers.registry.OpenAICompatibleProvider",
        partial(OpenAICompatibleProvider, opener=opener),
    )
    assert (
        cli.main(
            ["--diff", str(diff), "--stages-dir", directory, "--no-learning-proposals"]
        )
        == 0
    ), capsys.readouterr().err
    [payload] = requests
    assert payload["model"] == stage_model
    if effort is None:
        assert "reasoning_effort" not in payload
    else:
        assert payload["reasoning_effort"] == effort


def test_cli_admits_only_the_explicit_local_model_for_named_narrowing(
    tmp_path, monkeypatch, capsys
):
    from functools import partial
    from io import BytesIO

    from review_sensei.providers import OllamaProvider

    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    directory = _discovery_dir(tmp_path, "style")
    path = Path(directory) / "stage.json"
    path.write_text(
        json.dumps(
            {**json.loads(path.read_text()), "provider_profile": "local-private"}
        )
    )
    diff = tmp_path / "change.patch"
    diff.write_text("--- a/file.py\n+++ b/file.py\n@@ -1 +1 @@\n-old\n+new\n")
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic")
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_MODEL", "gpt-4o-mini")
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_STYLE_PROVIDER", "local-ollama")
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_STYLE_MODEL", "unqualified")
    requests = []

    def opener(request, **kwargs):
        requests.append(json.loads(request.data))
        assert request.get_header("Authorization") is None
        return BytesIO(
            json.dumps(
                {"response": json.dumps({"summary": "ok", "comments": []})}
            ).encode()
        )

    monkeypatch.setattr(
        "review_sensei.providers.registry.OllamaProvider",
        partial(OllamaProvider, opener=opener),
    )
    args = [
        "--diff",
        str(diff),
        "--profile",
        "fast-triage",
        "--stages-dir",
        directory,
        "--no-learning-proposals",
    ]
    preview = [
        "config",
        "validate",
        "--profile",
        "fast-triage",
        "--stages-dir",
        directory,
    ]
    for command in (preview, args):
        assert cli.main(command) == 2
        assert "llm_route_incompatible" in capsys.readouterr().err
    assert not requests
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_STYLE_MODEL", "qwen3.5:4b")
    assert cli.main(preview) == 0
    assert not requests
    assert cli.main(args) == 0, capsys.readouterr().err
    [payload] = requests
    assert payload["model"] == "qwen3.5:4b"


def test_partial_discovery_route_uses_admitted_primary_as_last_resort(
    tmp_path, monkeypatch, capsys
):
    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    directory = _discovery_dir(tmp_path, "style")
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_PROVIDER", "openai-compatible")
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_MODEL", "gpt-6.2-sol")
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_STYLE_REASONING", "medium")
    args = ["config", "show", "--explain", "--stages-dir", directory]
    assert cli.main(args) == 0
    out = capsys.readouterr().out
    assert "gpt-6.2-sol [admitted primary model]" in out
    assert "reasoning_effort: medium" in out
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_STYLE_PROVIDER", "cloud-ollama")
    assert cli.main(args) == 2
    assert "llm_route_incompatible" in capsys.readouterr().err


def test_stage_route_never_enables_transaction_overrides(tmp_path, monkeypatch, capsys):
    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    directory = _discovery_dir(tmp_path, "style")
    configuration(tmp_path, NATIVE, None)
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_STYLE_MODEL", "changed")
    diff = tmp_path / "change.patch"
    diff.write_text("--- a/file.py\n+++ b/file.py\n@@ -1 +1 @@\n-old\n+new\n")
    factory = Mock(side_effect=AssertionError("unexpected dispatch"))
    monkeypatch.setattr(cli, "default_registry", factory)
    args = [
        "--diff",
        str(diff),
        "--stages-dir",
        directory,
        "--transaction",
        "--session-ledger",
        str(tmp_path / "ledger"),
        "--repository",
        "owner/repo",
        "--pull-request",
        "1",
        "--head-sha",
        "a" * 40,
        "--base-sha",
        "b" * 40,
        "--review-mode",
        "merge-focused",
    ]
    assert cli.main(args) == 2
    assert "llm_route_incompatible" in capsys.readouterr().err
    factory.assert_not_called()


@pytest.mark.parametrize(
    "profile,backend",
    [("local-private", "cloud-ollama"), ("deep-verification", "local-ollama")],
)
def test_explicit_provider_scope_must_match_named_profile(
    profile, backend, tmp_path, monkeypatch, capsys
):
    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    for command in (["config", "validate"], ["--diff", "unused.patch"]):
        assert cli.main([*command, "--profile", profile, "--provider", backend]) == 2
        assert "llm_route_incompatible" in capsys.readouterr().err


@pytest.mark.parametrize("provider", ["ollama", "local-ollama"])
def test_named_stage_keeps_the_explicit_primary_adapter_scope(
    provider, tmp_path, monkeypatch, capsys
):
    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    directory = _discovery_dir(tmp_path, "style")
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_STYLE_MODEL", "qwen3.5:4b")
    assert (
        cli.main(
            [
                "config",
                "show",
                "--explain",
                "--stages-dir",
                directory,
                "--profile",
                "local-private",
                "--provider",
                provider,
                "--model",
                "qwen3.5:4b",
            ]
        )
        == 0
    )
    assert 'discovery "Discovery": local-ollama / qwen3.5:4b' in capsys.readouterr().out


def test_first_party_decision_selector_keeps_legacy_protocol_and_exact_grant(tmp_path):
    from review_sensei.local_decision_route import resolve_local_decision_model

    policy = (
        NATIVE
        + """decision:
  enabled: true
  provider: openai
  model: gpt-6-luna
  api_key_env: OPENAI_API_KEY
  allow_remote: true
"""
    )
    config = configuration(tmp_path, policy, None)
    env = {"SENSEI_REVIEW_DECISION_MODEL": "gpt-6-luna"}
    for name in ("openai", "openai-compatible"):
        assert (
            resolve_local_decision_model(
                config, environ=env | {"SENSEI_REVIEW_DECISION_PROVIDER": name}
            )
            is config.decision
        )
    assert config.decision.endpoint == "https://api.openai.com/v1"
    with pytest.raises(LLMRouteError, match="cannot switch"):
        resolve_local_decision_model(
            config, environ=env | {"SENSEI_REVIEW_DECISION_PROVIDER": "codex"}
        )
    with pytest.raises(LLMRouteError, match="model overrides"):
        resolve_local_decision_model(
            config, environ={"SENSEI_REVIEW_DECISION_MODEL": "another"}
        )
    for name in ("openai", "openai-compatible"):
        configured_options = configuration(
            tmp_path,
            policy,
            f"""schema: 1
llm:
  tools:
    review:
      stages:
        decision:
          provider: {name}
          model: gpt-6-luna
          provider_options:
            {name}:
              reasoning_effort: high
""",
        )
        with pytest.raises(LLMRouteError, match="explicit reasoning is not qualified"):
            resolve_local_decision_model(configured_options, environ={})


@pytest.mark.parametrize(
    "review_model, decision_model, control",
    [
        ("deepseek-v4.1-flash:cloud", "clef", "native"),
        ("another-review-model:cloud", "clef", "native"),
        ("deepseek-v4.1-flash:cloud", "clef", "generative"),
        ("deepseek-v4.1-flash:cloud", "clef", "clean"),
    ],
)
def test_cloud_review_and_system_one_use_independently_selected_models(
    review_model, decision_model, control, tmp_path, monkeypatch, capsys
):
    from io import BytesIO
    from types import SimpleNamespace

    from review_sensei.providers.ollama import OllamaProvider

    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    config = tmp_path / ".reviewsensei.yml"
    config.write_text(
        f"""schema: 1
inference:
  backend: cloud-ollama
  model: {review_model}
decision:
  enabled: true
  provider: cloud-ollama
  model: {decision_model}
  allow_remote: true
  api_key_env: TEST_OLLAMA_DECISION_KEY
""",
        encoding="utf-8",
    )
    root = CORPUS.parents[2]
    diff = root / (
        "evaluation/v1/diffs/clean-guard.patch"
        if control == "clean"
        else "tests/fixtures/standalone-smoke/blocking-review.patch"
    )
    calls = []

    def response(document):
        return BytesIO(json.dumps(document).encode())

    def completion(document):
        return response(
            {
                "model": review_model,
                "done": True,
                "done_reason": "stop",
                "response": json.dumps(document),
                "prompt_eval_count": 25,
                "eval_count": 10,
            }
        )

    def review_wire(request, *, timeout, context):
        assert request.full_url == "https://ollama.com/api/generate"
        payload = json.loads(request.data)
        assert payload["model"] == review_model
        if payload["prompt"].startswith("{"):
            packet = json.loads(payload["prompt"])
            if "candidates" in packet and "instructions" in packet:
                calls.append("verification")
                return completion(
                    {
                        candidate["candidate_id"]: {
                            "outcome": "supported",
                            "evidence_sha256": [
                                evidence
                                if isinstance(evidence, str)
                                else evidence["sha256"]
                                for evidence in candidate["evidence"][:1]
                            ],
                        }
                        for candidate in packet["candidates"]
                    }
                )
        calls.append("primary")
        return completion(
            {
                "summary": "Reviewed pagination bounds.",
                "comments": []
                if control == "clean"
                else [
                    {
                        "path": "src/pagination.py",
                        "line": 3,
                        "body": "page_bounds(2, 10) returns (10, 18), omitting the last two entries.",
                        "severity": "high",
                        "category": "correctness",
                    }
                ],
                "learning_proposals": [],
            }
        )

    def decision_wire(request, *, timeout):
        assert request.full_url == "https://ollama.com/v1/systemone"
        assert request.get_header("Authorization") == "Bearer synthetic-decision-key"
        payload = json.loads(request.data)
        assert payload["model"] == decision_model
        calls.append("decision")
        expected = {
            "kind": "behavioral_defect",
            "evidence": "supported",
            "next": "verify_further",
            "duplicate": "different_concern",
        }
        questions = payload["questions"]
        choices = {name: expected[name.rsplit("_", 1)[1]] for name in questions}
        if control == "generative":
            return response(
                {
                    "model": decision_model,
                    "response": json.dumps(choices),
                    "done": True,
                    "done_reason": "stop",
                    "prompt_eval_count": 15,
                    "eval_count": 5,
                }
            )
        assert all(question["type"] == "choice" for question in questions.values())
        return response(
            {
                "model": decision_model,
                "answers": {
                    name: {
                        "type": "choice",
                        "choice": choice,
                        "probabilities": {
                            label: float(label == choice)
                            for label in questions[name]["criteria"]
                        },
                        "confidence": 1.0,
                    }
                    for name, choice in choices.items()
                },
                "usage": {"input_tokens": 15, "output_tokens": 0},
            }
        )

    monkeypatch.setattr(
        "review_sensei.providers.registry.OllamaProvider",
        lambda **settings: OllamaProvider(**settings, opener=review_wire),
    )
    monkeypatch.setattr(
        "review_sensei.providers.decision.build_opener",
        lambda *handlers: SimpleNamespace(open=decision_wire),
    )
    monkeypatch.setattr(
        "socket.socket.connect", Mock(side_effect=AssertionError("network forbidden"))
    )
    monkeypatch.setenv("OLLAMA_API_KEY", "synthetic-review-key")
    monkeypatch.setenv("TEST_OLLAMA_DECISION_KEY", "synthetic-decision-key")
    status = cli.main(["--diff", str(diff), "--format", "json"])
    output = capsys.readouterr()
    report = json.loads(output.out)
    if control == "clean":
        assert status == 0, output.err
        assert calls == ["primary"]
        assert not report["comments"]
        return
    receipt = report["decision_pass"]
    assert report["comments"][0]["line"] == 3
    if control == "generative":
        assert status != 0, output.err
        assert calls == ["primary", "decision"]
        assert receipt["status"] == "incomplete"
    else:
        assert status == 1, output.err
        assert calls == ["primary", "decision", "verification"]
        assert receipt["status"] == "complete"
        assert receipt["verification_called"] is True
        assert receipt["models"][0]["actual_model"] == decision_model
    assert receipt["provider"] == "cloud-ollama"


def test_ollama_cli_plan_explains_stage_models_without_resolving_executable(
    tmp_path, monkeypatch, capsys
):
    _clear_route_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    configuration(
        tmp_path,
        """schema: 1
routing:
  review:
    profile: ollama-cli
    model: explicit-review:cloud
  decision:
    profile: ollama-cli
    model: explicit-decision:cloud
decision:
  enabled: true
  allow_remote: true
""",
        None,
    )
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_DISCOVERY_MODEL", "explicit-stage:cloud")
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_MODEL", "replacement-review:cloud")
    never_dispatch = Mock(side_effect=AssertionError("provider dispatch forbidden"))
    monkeypatch.setattr(cli, "default_registry", never_dispatch)
    monkeypatch.setattr(cli, "default_decision_registry", never_dispatch)
    monkeypatch.setattr("subprocess.Popen", never_dispatch)
    monkeypatch.setattr("socket.socket.connect", never_dispatch)
    stages = _discovery_dir(tmp_path, "discovery")
    assert cli.main(["config", "show", "--explain", "--stages-dir", stages]) == 0
    explain = capsys.readouterr().out
    assert "replacement-review:cloud" in explain
    assert 'discovery "Discovery": ollama-cli / explicit-stage:cloud' in explain
    assert "decision model: explicit-decision:cloud" in explain
    diff = CORPUS.parents[2] / "tests/fixtures/standalone-smoke/blocking-review.patch"
    assert cli.main(["plan", "--diff", str(diff), "--json"]) == 0
    planned = json.loads(capsys.readouterr().out)["provider_configuration"]
    assert planned["provider"] == "ollama-cli"
    assert planned["executable"] == "ollama"
    assert planned["model"] == "replacement-review:cloud"
    assert planned["inference_location"] == "remote"
    assert planned["base_url"] == ""
    assert planned["credential_env"] is None
    assert planned["decision"]["provider"] == "ollama-cli"
    assert planned["decision"]["model"] == "explicit-decision:cloud"

    for extra in (
        ["--base-url", "http://127.0.0.1:11434/api"],
        ["--api-key-env", "OLLAMA_API_KEY"],
        ["--allow-custom-endpoint"],
    ):
        assert cli.main(["plan", "--diff", str(diff), *extra]) == 2
        assert "Ollama CLI uses daemon authentication" in capsys.readouterr().err
        assert cli.main(["--diff", str(diff), *extra]) == 2
        assert "Ollama CLI uses daemon authentication" in capsys.readouterr().err
    monkeypatch.setenv("SENSEI_REVIEW_DECISION_PROVIDER", "cloud-ollama")
    monkeypatch.setenv("SENSEI_REVIEW_DECISION_MODEL", "other-classifier")
    for command in (
        ["config", "show", "--explain"],
        ["plan", "--diff", str(diff)],
        ["--diff", str(diff)],
    ):
        assert cli.main(command) == 2
        assert "Decision cannot switch the admitted provider or endpoint" in (
            capsys.readouterr().err
        )
    never_dispatch.assert_not_called()


def test_ollama_cli_decision_does_not_grant_cloud_egress_or_inherit_api_settings():
    from review_sensei.decision_configuration import DecisionConfiguration
    from review_sensei.errors import ReviewInputError

    for forbidden in (
        {"base_url": "http://127.0.0.1:11434/api"},
        {"api_key_env": "OLLAMA_API_KEY"},
        {"upstream_provider": "synthetic"},
        {"verdict_mode": "shadow"},
    ):
        with pytest.raises(ReviewInputError, match="uses daemon authentication"):
            DecisionConfiguration(
                enabled=True, provider="ollama-cli", model="synthetic", **forbidden
            )
    for model in ("synthetic:cloud", "synthetic:rev-cloud"):
        with pytest.raises(ReviewInputError, match="requires allow_remote"):
            DecisionConfiguration(enabled=True, provider="ollama-cli", model=model)
