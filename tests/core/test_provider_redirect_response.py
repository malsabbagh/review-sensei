"""Reject native provider redirects and release their response streams."""

from contextlib import ExitStack
from unittest.mock import patch

import pytest

from review_sensei.decision_execution import DecisionExecution
from review_sensei.errors import ProviderError
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.providers.openrouter import (
    OpenRouterProvider,
    OpenRouterRoutingPolicy,
)
from tests.core import test_review_decision_adapters as decision_fixtures
from tests.core.test_sensei_core_3 import PrivacyDouble
from tests.support import provider_https_contract


def _assert_redirect_closes_stream(endpoint, send, provider_label):
    with ExitStack() as cleanup:
        fixture = provider_https_contract.ProviderHTTPSContractTests()
        sock, connect, _ = cleanup.enter_context(fixture.transport(redirect=True))
        streams = []
        makefile = sock.makefile

        def capture_stream(*args, **kwargs):
            stream = cleanup.enter_context(makefile(*args, **kwargs))
            streams.append(stream)
            return stream

        cleanup.enter_context(patch.object(sock, "makefile", capture_stream))
        with PrivacyDouble().scope(endpoint):
            with pytest.raises(
                ProviderError, match=f"^{provider_label} endpoint redirected$"
            ) as refusal:
                send()

        assert not refusal.value.transient
        connect.assert_called_once()
        assert sum(frame.startswith(b"POST ") for frame in sock.sent) == 1
        assert len(streams) == 1
        assert streams[0].closed


@pytest.mark.parametrize(
    ("provider_type", "kwargs", "label"),
    [
        (OllamaProvider, {"model": "synthetic:1"}, "Ollama"),
        (
            OpenAICompatibleProvider,
            {"model": "gpt-4o-mini", "api_key": "synthetic-key"},
            "OpenAI-compatible",
        ),
        (
            OpenRouterProvider,
            {
                "model": "test/model",
                "api_key": "synthetic-key",
                "routing_policy": OpenRouterRoutingPolicy("openai"),
            },
            "OpenRouter",
        ),
    ],
    ids=["ollama", "openai-compatible", "openrouter"],
)
def test_review_redirect_closes_stream(provider_type, kwargs, label):
    provider = provider_type(**kwargs)
    request = ProviderRequest(prompt="Review this synthetic change.")
    _assert_redirect_closes_stream(
        provider.encode_request(request).endpoint,
        lambda: provider.complete(request),
        label,
    )


@pytest.mark.parametrize(
    ("name", "model", "adapter"),
    decision_fixtures.HTTP_DECISION_ADAPTERS,
    ids=[case[0] for case in decision_fixtures.HTTP_DECISION_ADAPTERS],
)
def test_decision_redirect_closes_stream(name, model, adapter):
    remote = name != "ollama"
    configuration = decision_fixtures.settings(
        name,
        model=model,
        allow_remote=remote,
        api_key_env="DECISION_TEST_KEY" if remote else None,
    )
    provider = adapter(configuration, key="synthetic-key" if remote else None)
    request = decision_fixtures.request_for(configuration)
    execution = DecisionExecution(
        ResourceBudgetTracker(ResourceBudget.create()), configuration, 3
    )
    _assert_redirect_closes_stream(
        provider.encode_request(request).endpoint,
        lambda: provider.evaluate(request, execution),
        "decision",
    )
