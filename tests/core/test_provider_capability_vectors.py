"""Consume byte-identical cross-CLI route cases at ReviewSensei's adapter seam."""

import io
import json
from functools import partial
from pathlib import Path
from unittest.mock import Mock

import pytest

from review_sensei.configuration import (
    ConfigurationError,
    default_configuration,
    load_configuration,
    parse_configuration_text,
    resolve_inference,
)
from review_sensei.llm_capability_data import CHAT_PROFILE, capability_catalog_sha256
from review_sensei.models import ProviderRequest
from review_sensei.provider_config import resolve_effective_provider_configuration
from review_sensei.providers.openai_compatible import OpenAICompatibleProvider

VECTORS = json.loads(
    (
        Path(__file__).parents[1]
        / "fixtures/sensei-provider-capability-vectors-v1.json"
    ).read_text(encoding="utf-8")
)


def _route(model, reasoning=None, native=None, base_url=None):
    if base_url is None:
        config = default_configuration()
    else:
        config = parse_configuration_text(
            "schema: 1\ninference:\n"
            "  backend: openai-compatible\n"
            + (f"  model: {model}\n" if model is not None else "")
            + f"advanced:\n  endpoint:\n    base_url: {base_url}\n"
            + "    allow_custom_endpoint: true\n"
        )
    return resolve_inference(
        config,
        cli_provider="openai-compatible",
        cli_model=model,
        cli_reasoning=reasoning,
        cli_provider_options=(
            {"openai-compatible": {"reasoning_effort": native}}
            if native is not None
            else None
        ),
        environ={},
        defer_credentials=True,
    )


@pytest.mark.parametrize("case", VECTORS["wire"], ids=lambda case: case["id"])
def test_common_wire_vector(case):
    invoked = []

    def opener(request, *, timeout, context):
        invoked.append(json.loads(request.data))
        return io.BytesIO(b'{"choices":[{"message":{"content":"ok"}}]}')

    expectation = case["expect"]
    model = case["model"]
    is_chat = case["profile"] == CHAT_PROFILE
    if not is_chat:
        # ReviewSensei ships Chat Completions only. Its qualified first-party
        # profile refuses the actual Responses endpoint rather than sending
        # Chat payloads to it or approximating that adapter's native levels.
        with pytest.raises(ConfigurationError) as error:
            _route(model, base_url="https://api.openai.com/v1/responses")
        assert error.value.diagnostic == (
            "llm_route_unconfigured" if model is None else "llm_route_incompatible"
        )
        assert invoked == []
        return

    origin = case.get("endpoint_origin")
    resolve = partial(
        _route,
        model,
        case.get("reasoning"),
        case.get("native_logical_effort"),
        origin + "/v1" if origin else None,
    )
    if "outcome" in expectation:
        with pytest.raises(ConfigurationError) as error:
            resolve()
        diagnostic = {
            "missing_route": "llm_route_unconfigured",
            "option_conflict": "llm_route_conflict",
        }.get(expectation["outcome"], "llm_route_incompatible")
        assert error.value.diagnostic == diagnostic
        assert invoked == []
        return
    route = resolve()
    adapter = OpenAICompatibleProvider(
        base_url=route.base_url,
        model=route.model,
        reasoning_effort=route.reasoning_effort,
        api_key="synthetic-test-only",
        opener=opener,
    )
    assert (
        adapter.complete(ProviderRequest("Review the synthetic example.")).text == "ok"
    )
    [wire] = invoked
    assert wire["model"] == model
    assert "max_completion_tokens" in wire
    for key in expectation.get("omit", ()):
        assert key not in wire
    if expectation.get("wire_path"):
        assert wire[expectation["wire_path"]] == expectation["wire_value"]
        assert route.capability_profile == case["profile"]
        assert route.capability_catalog_digest == capability_catalog_sha256()


def _review_provider(name):
    return "openai-compatible" if name == "openai" else name


def _block(value, level=0):
    lines = []
    for key, val in value.items():
        if isinstance(val, dict):
            lines.append(" " * level + key + ":")
            lines.append(_block(val, level + 2))
        else:
            lines.append(" " * level + key + ": " + json.dumps(val))
    return "\n".join(lines)


@pytest.mark.parametrize("case", VECTORS["resolution"], ids=lambda case: case["id"])
def test_common_resolution_vector(case, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    if case["id"] == "retained-operation":
        from tests.support.route_replay import assert_replayed_route

        assert_replayed_route(
            tmp_path,
            monkeypatch,
            "openai-compatible",
            "gpt-5.1",
            {"SENSEI_PROVIDER": "cloud-ollama", "SENSEI_MODEL": "future-model"},
        )
        return
    error_if_called = Mock(side_effect=AssertionError("no provider calls"))
    monkeypatch.setattr("review_sensei.cli.default_registry", error_if_called)
    env = {}
    shared = tmp_path / ".sensei.yml"
    if case["id"] == "off-string-vs-false":
        base = "schema: 1\nllm:\n  default:\n    provider: openai-compatible\n    model: gpt-5.1\n"
        for raw, expected in zip(case["inputs"], case["expect"], strict=True):
            shared.write_text(base + "    " + raw + "\n", encoding="utf-8")
            if expected == "typed_error_no_calls":
                with pytest.raises(ConfigurationError):
                    load_configuration(include_shared_routing=True)
            else:
                config = load_configuration(include_shared_routing=True)
                assert resolve_inference(config, environ=env).reasoning == expected
    else:
        for layer in case["layers_low_to_high"]:
            location = layer["source"]
            converted = {key: value for key, value in layer.items() if key != "source"}
            if "provider" in converted:
                converted["provider"] = _review_provider(converted["provider"])
            if "provider_options" in converted:
                converted["provider_options"] = {
                    _review_provider(key): val
                    for key, val in converted["provider_options"].items()
                }
            if location == "shared.global":
                shared.write_text(_block({"schema": 1, "llm": {"default": converted}}))
            else:
                namespace = (
                    "SENSEI_REVIEW_PRIMARY" if location == "env.stage" else "SENSEI"
                )
                env.update(
                    {
                        namespace + "_" + key.upper(): value
                        for key, value in converted.items()
                    }
                )
        route = resolve_inference(
            load_configuration(include_shared_routing=True),
            environ=env,
            defer_credentials=True,
        )
        expected = case["expect"]
        assert route.reasoning == expected.get("reasoning")
        if expected.get("forbid_native_effort"):
            assert route.reasoning_effort is None
            assert route.discarded_option_sources
            assert route.discarded_option_sources[0].detail.startswith(
                ".sensei.yml llm.default"
            )
        if expected.get("source"):
            assert route.source_of("reasoning").detail == "SENSEI_REASONING"
    error_if_called.assert_not_called()


@pytest.mark.parametrize(
    "provider",
    [None, "ollama", "cloud-ollama", "openai-compatible", "openrouter", "gemini"],
)
def test_legacy_readback_never_invents_live_provider_or_model(provider, monkeypatch):
    monkeypatch.delenv("REVIEWSENSEI_PROVIDER", raising=False)
    monkeypatch.delenv("REVIEWSENSEI_MODEL", raising=False)
    with pytest.raises(ValueError, match="configure an explicit") as error:
        resolve_effective_provider_configuration(
            provider=provider, defer_credentials=True
        )
    assert error.value.diagnostic == "llm_route_unconfigured"


def test_shared_conformance_evidence_matches_reviewed_bytes():
    from hashlib import sha256

    fixtures = Path(__file__).parents[1] / "fixtures"
    assert (
        capability_catalog_sha256()
        == "a7242fc947f456945a5566251934fd3379f4e5b0bea9aaaaadbe14203fbf416f"
    )
    for name, expected in (
        (
            "sensei-llm-route-conformance-v1.json",
            "321582be83102f85af8529f6d4454af630df27fae87c1228720a4206730f7f42",
        ),
        (
            "sensei-provider-capability-vectors-v1.json",
            "d49e6896b76b09d17744ce65bc9dd88f54b549d54516be0acd12f1e40cdc1935",
        ),
    ):
        assert sha256((fixtures / name).read_bytes()).hexdigest() == expected
