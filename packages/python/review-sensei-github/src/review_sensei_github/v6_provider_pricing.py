"""Opt-in, offline pricing for exact observed provider routes."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, localcontext
from pathlib import Path
from typing import Any

from review_sensei.errors import ReviewInputError
from review_sensei.provider_usage import (
    ProviderUsageObservation,
    currency_code,
    decimal_amount,
    usage_identifier,
)

RATE_SCHEMA = "reviewsensei:provider-rates:v1"
# Enough precision for a bounded rate multiplied by a 64-bit token count.
MONEY_PRECISION = 96
_RATE_FIELDS = {
    "provider",
    "model",
    "currency",
    "effective_at_ms",
    "uncached_input_per_million",
    "cached_input_per_million",
    "output_per_million",
}


@dataclass(frozen=True)
class ProviderRate:
    provider: str
    model: str
    currency: str
    effective_at_ms: int
    uncached_input: Decimal
    cached_input: Decimal | None
    output: Decimal

    @classmethod
    def from_dict(cls, doc: object) -> ProviderRate:
        if not isinstance(doc, Mapping) or set(doc) != _RATE_FIELDS:
            raise ReviewInputError("invalid provider rate fields")
        provider = usage_identifier(doc["provider"], 128)
        model = usage_identifier(doc["model"])
        currency = currency_code(doc["currency"])
        starts = doc["effective_at_ms"]
        input_rate = decimal_amount(doc["uncached_input_per_million"])
        cached_rate = decimal_amount(doc["cached_input_per_million"])
        output_rate = decimal_amount(doc["output_per_million"])
        if (
            provider is None
            or model is None
            or currency is None
            or type(starts) is not int
            or not 0 <= starts < 2**53
            or input_rate is None
            or output_rate is None
            or (doc["cached_input_per_million"] is not None and cached_rate is None)
        ):
            raise ReviewInputError("invalid provider rate")
        return cls(
            provider, model, currency, starts, input_rate, cached_rate, output_rate
        )

    def estimate(self, row: ProviderUsageObservation) -> Decimal | None:
        tokens = row.tokens
        if (
            tokens is None
            or tokens.prompt_tokens is None
            or tokens.completion_tokens is None
        ):
            return None
        inputs, outputs = tokens.prompt_tokens, tokens.completion_tokens
        if tokens.reasoning_in_completion is False:
            if tokens.reasoning_tokens is None:
                return None
            outputs += tokens.reasoning_tokens
        cached = tokens.cached_prompt_tokens
        if cached is not None and cached > inputs:
            return None
        with localcontext() as context:
            context.prec = MONEY_PRECISION
            if inputs == 0 or self.uncached_input == self.cached_input:
                input_cost = inputs * self.uncached_input
            elif cached is None:
                return None
            elif cached == 0:
                input_cost = inputs * self.uncached_input
            elif self.cached_input is None:
                return None
            else:
                input_cost = (
                    inputs - cached
                ) * self.uncached_input + cached * self.cached_input
            return (input_cost + outputs * self.output).scaleb(-6)


@dataclass(frozen=True)
class ProviderRateTable:
    version: str
    rates: tuple[ProviderRate, ...]

    @classmethod
    def from_dict(cls, doc: object) -> ProviderRateTable:
        if (
            not isinstance(doc, dict)
            or set(doc) != {"schema", "version", "rates"}
            or doc["schema"] != RATE_SCHEMA
            or not isinstance(doc["rates"], list)
        ):
            raise ReviewInputError("invalid provider rate table")
        version = usage_identifier(doc["version"], 64)
        if version is None:
            raise ReviewInputError("invalid provider rate table version")
        rates = tuple(ProviderRate.from_dict(rate) for rate in doc["rates"])
        if len({(r.provider, r.model, r.effective_at_ms) for r in rates}) != len(rates):
            raise ReviewInputError("duplicate provider rate effective time")
        return cls(version, rates)

    @classmethod
    def read(cls, path: Path) -> ProviderRateTable:
        def unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, value in pairs:
                if key in result:
                    raise ReviewInputError("duplicate provider rate field")
                result[key] = value
            return result

        try:
            with path.open("rb") as file:
                contents = file.read(1_048_577)
            if len(contents) > 1_048_576:
                raise ReviewInputError("provider rate table exceeds 1 MiB")
            return cls.from_dict(
                json.loads(
                    contents, object_pairs_hook=unique_fields, parse_float=Decimal
                )
            )
        except (OSError, ValueError, RecursionError, InvalidOperation) as exc:
            raise ReviewInputError("could not read provider rate table") from exc

    def digest(self) -> str:
        contents = [
            [
                r.provider,
                r.model,
                r.currency,
                r.effective_at_ms,
                str(r.uncached_input),
                str(r.cached_input) if r.cached_input is not None else None,
                str(r.output),
            ]
            for r in sorted(
                self.rates, key=lambda r: (r.provider, r.model, r.effective_at_ms)
            )
        ]
        return hashlib.sha256(
            json.dumps(
                [RATE_SCHEMA, self.version, contents], separators=(",", ":")
            ).encode()
        ).hexdigest()

    def match(self, row: ProviderUsageObservation) -> ProviderRate | None:
        if row.dispatched_at_ms is None:
            return None
        return max(
            (
                r
                for r in self.rates
                if r.provider == row.observed_provider
                and r.model == row.observed_model
                and r.effective_at_ms <= row.dispatched_at_ms
            ),
            key=lambda rate: rate.effective_at_ms,
            default=None,
        )
