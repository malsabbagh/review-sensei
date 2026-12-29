"""Select a model for an already configured local Decision role."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import TYPE_CHECKING

from .decision_configuration import (
    DEEPSEEK_CLOUD_CHOICE,
    DEEPSEEK_CLOUD_PIN,
    DecisionConfiguration,
)
from .errors import ReviewInputError
from .llm_routing import (
    LLMRouteError,
    RouteLayer,
    RouteValue,
    options_apply_to_route,
    resolve_route,
    review_environment_layers,
)

if TYPE_CHECKING:
    from .configuration import ProductConfiguration


def require_pinned_deep_verification(
    profile: str | None, model: str | None, admitted: DecisionConfiguration
) -> None:
    """The pinned full-review recipe never silently uses a different Decision."""
    if (
        profile == "deep-verification"
        and model == DEEPSEEK_CLOUD_PIN
        and (
            not admitted.enabled
            or admitted.provider != DEEPSEEK_CLOUD_CHOICE
            or admitted.model != model
        )
    ):
        raise LLMRouteError(
            "llm_route_incompatible",
            "pinned deep-verification requires the explicitly enabled "
            "cloud-ollama-deepseek-choice Decision on the same exact model",
        )


def resolve_local_decision_model(
    configuration: ProductConfiguration, *, environ: Mapping[str, str]
) -> DecisionConfiguration:
    """Resolve a same-adapter model without adding role authority or egress."""
    return resolve_local_decision_route(configuration, environ=environ)[0]


def resolve_local_decision_route(
    configuration: ProductConfiguration, *, environ: Mapping[str, str]
) -> tuple[DecisionConfiguration, RouteValue | None]:
    """Return the effective role and the origin of its explicit model."""
    admitted = configuration.decision
    if not admitted.enabled:
        return admitted, None
    assert admitted.provider is not None and admitted.model is not None
    backend = {"ollama": "local-ollama", "openai": "openai-compatible"}.get(
        admitted.provider, admitted.provider
    )
    shared = configuration.shared_routes
    decision_layers = (
        *review_environment_layers(environ, "decision"),
        *(shared.layers("decision") if shared is not None else ()),
    )
    # A stage-specific Chat budget cannot silently configure the independent
    # native Decision protocol. Broad defaults govern ordinary review only.
    if decision_layers[0].limits.sources or (
        shared and shared.layers("decision")[0].limits.sources
    ):
        raise LLMRouteError(
            "llm_route_incompatible",
            "native Decision uses its own operational controls",
        )
    if admitted.verdict_mode == "shadow":
        # The existing adapter and admission identity are shared by the real
        # Decision and isolated shadow. Do not collapse two configured routes
        # into one provider or modify the real Decision through a shadow scope.
        shadow_env = review_environment_layers(environ, "decision-shadow")[0]
        shadow_yaml = (
            shared.review_stages.get("decision-shadow", RouteLayer())
            if shared is not None
            else RouteLayer()
        )
        if any(layer != RouteLayer() for layer in (shadow_env, shadow_yaml)):
            raise LLMRouteError(
                "llm_route_incompatible",
                "Decision shadow does not support an independently bound route",
            )
    layers = (
        *decision_layers,
        RouteLayer(
            RouteValue(backend, "configuration file", "decision.provider"),
            RouteValue(admitted.model, "configuration file", "decision.model"),
        ),
    )
    selected, model = resolve_route(layers, stage="decision")
    selected_backend = selected.value.casefold()
    if any(
        (
            layer.reasoning is not None
            or backend in layer.provider_options
            or admitted.provider in layer.provider_options
        )
        and options_apply_to_route(
            layers, index, backend=selected_backend, model=model.value
        )
        for index, layer in enumerate(layers)
    ):
        raise LLMRouteError(
            "llm_route_incompatible",
            "explicit reasoning is not qualified for the admitted native Decision protocol",
        )
    if selected_backend not in {backend, admitted.provider}:
        raise LLMRouteError(
            "llm_route_incompatible",
            "Decision cannot switch the admitted provider or endpoint",
        )
    if model.value == admitted.model:
        return admitted, model
    if admitted.provider != "ollama" or admitted.verdict_mode == "shadow":
        raise LLMRouteError(
            "llm_route_incompatible",
            "Decision model overrides require the existing literal-loopback "
            "Ollama adapter and a separately bound, non-shadow role",
        )
    # The frozen configuration validates the selected model against
    # all existing Decision provider/endpoint requirements.
    try:
        return replace(admitted, model=model.value), model
    except ReviewInputError as exc:
        raise LLMRouteError(
            "llm_route_incompatible",
            "the selected model does not satisfy the admitted Decision adapter",
        ) from exc
