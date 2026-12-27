"""Read shipped adapter evidence. These records never select a route."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from types import MappingProxyType
from typing import Any

from .errors import ReviewInputError

CHAT_PROFILE = "openai.chat.text.v1"
CAPABILITY_RESOURCE = "llm-adapter-capabilities-v1.json"
CAPABILITY_SCHEMA = "sensei.provider-capability-catalog/1"
PROFILE_RESOURCE = "review-provider-profiles-v1.json"
PROFILE_SCHEMA = "reviewsensei.provider-profiles/1"


@dataclass(frozen=True)
class ReasoningCapability:
    native_efforts: frozenset[str]
    portable_to_native: Mapping[str, str]


def _invalid() -> ReviewInputError:
    return ReviewInputError(
        "packaged LLM capability evidence is missing or invalid",
        diagnostic="llm_route_incompatible",
    )


@lru_cache(maxsize=2)
def _read_evidence(name: str, schema: str) -> tuple[Mapping[str, Any], str]:
    try:
        raw = files("review_sensei").joinpath("schemas", name).read_bytes()
        value = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise _invalid() from exc
    if not isinstance(value, dict) or value.get("schema") != schema:
        raise _invalid()
    return MappingProxyType(value), hashlib.sha256(raw).hexdigest()


def _read_document(name: str, schema: str) -> Mapping[str, Any]:
    return _read_evidence(name, schema)[0]


@dataclass(frozen=True)
class GenerationPolicy:
    optional_output_field: frozenset[str]
    bounded_by_default: frozenset[str]
    default_output_tokens: int
    assessment_planning_tokens: int
    assessment_framing_tokens: int
    assessment_tokens_per_finding: int

    def output_default(self, backend: str) -> int | None:
        """Return the packaged wire request, independent of model capacity."""
        return (
            self.default_output_tokens if backend in self.bounded_by_default else None
        )


def packaged_generation_policy() -> GenerationPolicy:
    """Adapter wire capabilities and planning policy, independent of model IDs."""
    row = _read_document(PROFILE_RESOURCE, PROFILE_SCHEMA).get("generation_policy")
    if not isinstance(row, dict) or set(row) != set(GenerationPolicy.__annotations__):
        raise _invalid()
    fields = dict(row)
    for name, value in row.items():
        if name in {"optional_output_field", "bounded_by_default"}:
            if not isinstance(value, list) or not all(
                type(item) is str and item for item in value
            ):
                raise _invalid()
            fields[name] = frozenset(value)
        elif type(value) is not int or not 1 <= value < 2**53:
            raise _invalid()
    return GenerationPolicy(**fields)


def packaged_profile_rows() -> Mapping[str, dict[str, Any]]:
    rows = _read_document(PROFILE_RESOURCE, PROFILE_SCHEMA).get("profiles")
    if not isinstance(rows, dict) or not all(
        isinstance(name, str) and isinstance(row, dict) for name, row in rows.items()
    ):
        raise _invalid()
    return MappingProxyType(rows)


@lru_cache(maxsize=4)
def adapter_reasoning_capabilities(profile: str) -> Mapping[str, ReasoningCapability]:
    document = _read_document(CAPABILITY_RESOURCE, CAPABILITY_SCHEMA)
    profiles = document.get("profiles")
    rows = document.get("models")
    if (
        not isinstance(profiles, dict)
        or profile not in profiles
        or not isinstance(rows, list)
    ):
        raise _invalid()
    selected: dict[str, ReasoningCapability] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise _invalid()
        if row.get("profile") != profile:
            continue
        name, native, portable = (
            row.get("model"),
            row.get("native_efforts"),
            row.get("portable_to_native"),
        )
        if (
            not isinstance(name, str)
            or name in selected
            or not isinstance(native, list)
            or not all(isinstance(level, str) for level in native)
            or not isinstance(portable, dict)
            or not set(portable) <= {"off", "low", "medium", "high"}
            or not all(
                isinstance(level, str) and level in native
                for level in portable.values()
            )
        ):
            raise _invalid()
        selected[name] = ReasoningCapability(
            frozenset(native), MappingProxyType(portable)
        )
    return MappingProxyType(selected)


@lru_cache(maxsize=1)
def known_first_party_chat_models() -> frozenset[str]:
    models = set(adapter_reasoning_capabilities(CHAT_PROFILE))
    for row in packaged_profile_rows().values():
        if row.get("provider") == "openai-compatible" and isinstance(
            model := row.get("model"), str
        ):
            models.add(model)
    return frozenset(models)


def hosted_openrouter_qualification() -> Mapping[str, str]:
    rows = _read_document(PROFILE_RESOURCE, PROFILE_SCHEMA).get(
        "openrouter_hosted_model_upstreams"
    )
    if not isinstance(rows, dict) or not all(
        isinstance(model, str) and isinstance(upstream, str)
        for model, upstream in rows.items()
    ):
        raise _invalid()
    return MappingProxyType(rows)


def capability_catalog_sha256() -> str:
    # The receipt binds the exact bytes from which the cached policy was parsed.
    return _read_evidence(CAPABILITY_RESOURCE, CAPABILITY_SCHEMA)[1]
