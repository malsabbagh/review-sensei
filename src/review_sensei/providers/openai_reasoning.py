"""Exact, opt-in reasoning capabilities for the first-party Chat adapter."""

from __future__ import annotations

from collections.abc import Mapping

from ..llm_routing import LLMRouteError

# Model capabilities, never a route selector. These exact IDs and the
# Chat-specific wire spelling are documented in OpenAI's model/API reference.
_CAPABILITIES = {
    "gpt-5": frozenset({"minimal", "low", "medium", "high"}),
    "gpt-5.1": frozenset({"none", "low", "medium", "high"}),
}


def openai_chat_reasoning_effort(
    *,
    model: str,
    first_party: bool,
    reasoning: str | None,
    provider_options: Mapping[str, object],
) -> str | None:
    if reasoning is None and not provider_options:
        return None
    if not first_party:
        raise LLMRouteError(
            "llm_route_incompatible",
            "selected provider and endpoint do not declare these reasoning capabilities",
        )
    if set(provider_options) - {"reasoning_effort"}:
        raise LLMRouteError(
            "llm_route_incompatible",
            "unknown provider option for first-party OpenAI Chat Completions",
        )
    levels = _CAPABILITIES.get(model, frozenset())
    portable = {"off": "none", "low": "low", "medium": "medium", "high": "high"}
    mapped = portable.get(reasoning) if reasoning is not None else None
    if reasoning is not None and (mapped is None or mapped not in levels):
        raise LLMRouteError(
            "llm_route_incompatible",
            "selected model does not declare the requested portable reasoning level",
        )
    if "reasoning_effort" not in provider_options:
        return mapped
    native = provider_options["reasoning_effort"]
    if not isinstance(native, str) or native not in levels:
        raise LLMRouteError(
            "llm_route_incompatible",
            "selected model does not support the requested native reasoning effort",
        )
    if mapped is not None and native != mapped:
        raise LLMRouteError(
            "llm_route_conflict",
            "portable reasoning and provider_options.reasoning_effort conflict",
        )
    return native
