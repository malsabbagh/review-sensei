"""Exact, opt-in reasoning capabilities for the first-party Chat adapter."""

from __future__ import annotations

from collections.abc import Mapping

from ..llm_capability_data import CHAT_PROFILE, adapter_reasoning_capabilities
from ..llm_routing import LLMRouteError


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
    capability = adapter_reasoning_capabilities(CHAT_PROFILE).get(model)
    levels = capability.native_efforts if capability is not None else frozenset()
    mapped = (
        capability.portable_to_native.get(reasoning)
        if reasoning is not None and capability is not None
        else None
    )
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
