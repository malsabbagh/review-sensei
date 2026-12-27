"""Packaged adapter capability evidence; never selects a provider or model."""

from __future__ import annotations

import json
from collections.abc import Mapping
from functools import lru_cache
from importlib.resources import files
from types import MappingProxyType

from .errors import ReviewInputError

_SCHEMA = "sensei.llm-adapter-capabilities/1"
_RESOURCE = "llm-adapter-capabilities-v1.json"


@lru_cache(maxsize=1)
def _read_adapters() -> Mapping[str, object]:
    try:
        value = json.loads(
            files("review_sensei")
            .joinpath("schemas", _RESOURCE)
            .read_text(encoding="utf-8")
        )
    except (OSError, ValueError) as exc:
        raise ReviewInputError(
            "packaged LLM capability manifest is unavailable",
            diagnostic="llm_route_incompatible",
        ) from exc
    if (
        not isinstance(value, dict)
        or value.get("schema") != _SCHEMA
        or not isinstance(adapters := value.get("adapters"), dict)
    ):
        raise ReviewInputError(
            "packaged LLM capability manifest is invalid",
            diagnostic="llm_route_incompatible",
        )
    return MappingProxyType(adapters)


@lru_cache(maxsize=4)
def adapter_reasoning_capabilities(adapter: str) -> Mapping[str, frozenset[str]]:
    record = _read_adapters().get(adapter)
    if not isinstance(record, dict) or not isinstance(
        models := record.get("models"), dict
    ):
        raise ReviewInputError(
            "packaged LLM adapter capability rows are invalid",
            diagnostic="llm_route_incompatible",
        )
    result: dict[str, frozenset[str]] = {}
    for name, row in models.items():
        if (
            not isinstance(name, str)
            or not isinstance(row, dict)
            or not isinstance(levels := row.get("reasoning_effort"), list)
            or any(not isinstance(level, str) for level in levels)
        ):
            raise ReviewInputError(
                "packaged LLM model capability row is invalid",
                diagnostic="llm_route_incompatible",
            )
        result[name] = frozenset(levels)
    return MappingProxyType(result)
