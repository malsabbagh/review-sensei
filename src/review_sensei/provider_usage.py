"""Observe physical provider dispatches without retaining their payloads."""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from threading import Lock
from typing import Literal

from .errors import ReviewInputError
from .models import (
    MAX_PROVIDER_TOKEN_COUNT,
    ProviderResponse,
    ProviderTokenUsage,
    _validate_observed_identifier,
)

RetryKind = Literal["initial", "structural", "transport"]
DispatchState = Literal[
    "not_dispatched", "dispatch_unobserved", "outcome_unknown", "response_received"
]
TOKEN_FIELDS = (
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "cached_prompt_tokens",
    "reasoning_tokens",
)
_CURRENCY = re.compile(r"[A-Z]{3}")


def usage_identifier(raw: object, maximum: int = 256) -> str | None:
    if not isinstance(raw, str):
        return None
    try:
        _validate_observed_identifier(raw, maximum, label="provider usage identity")
    except ReviewInputError:
        return None
    return raw


def usage_counter(raw: object) -> int | None:
    return raw if type(raw) is int and 0 <= raw <= MAX_PROVIDER_TOKEN_COUNT else None


def normalize_usage(
    *,
    prompt: object = None,
    output: object = None,
    total: object = None,
    cached: object = None,
    reasoning: object = None,
    reasoning_in_completion: bool | None = None,
) -> ProviderTokenUsage | None:
    p, o, t, c, r = map(usage_counter, (prompt, output, total, cached, reasoning))
    if c is not None and p is not None and c > p:
        c = None
    if reasoning_in_completion and r is not None and o is not None and r > o:
        r = None
    disjoint_counts = (p, o, r if reasoning_in_completion is False else None)
    if t is not None and t < sum(n for n in disjoint_counts if n is not None):
        t = None
    if all(n is None for n in (p, o, t, c, r)):
        return None
    return ProviderTokenUsage(
        p,
        o,
        t,
        c,
        r,
        reasoning_in_completion
        if r is not None or reasoning_in_completion is False
        else None,
    )


def inclusive_completion_tokens(tokens: ProviderTokenUsage | None) -> int | None:
    if tokens is None or tokens.completion_tokens is None:
        return None
    output = tokens.completion_tokens
    reasoning = tokens.reasoning_tokens
    if tokens.reasoning_in_completion is False:
        return output + reasoning if reasoning is not None else None
    if tokens.reasoning_in_completion is None and reasoning:
        return None
    return output


def _field(value: object, key: str) -> object:
    return value.get(key) if isinstance(value, dict) else None


def chat_token_usage(raw: object) -> ProviderTokenUsage | None:
    return normalize_usage(
        prompt=_field(raw, "prompt_tokens"),
        output=_field(raw, "completion_tokens"),
        total=_field(raw, "total_tokens"),
        cached=_field(_field(raw, "prompt_tokens_details"), "cached_tokens"),
        reasoning=_field(_field(raw, "completion_tokens_details"), "reasoning_tokens"),
        reasoning_in_completion=True,
    )


def ollama_token_usage(raw: object) -> ProviderTokenUsage | None:
    return normalize_usage(
        prompt=_field(raw, "prompt_eval_count"),
        output=_field(raw, "eval_count"),
        reasoning_in_completion=True,
    )


def currency_code(raw: object) -> str | None:
    return raw if isinstance(raw, str) and _CURRENCY.fullmatch(raw) else None


def decimal_amount(raw: object) -> Decimal | None:
    """Parse bounded exact decimals without accepting floats or special values."""
    if type(raw) is str:
        if len(raw) > 64 or not re.fullmatch(
            r"[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?", raw
        ):
            return None
    elif isinstance(raw, bool) or not isinstance(raw, (int, Decimal)):
        return None
    try:
        amount = Decimal(raw)
    except InvalidOperation:
        return None
    if not amount.is_finite() or amount.is_signed():
        return None
    # Bound the stored representation independently of the provider's spelling.
    exponent = amount.as_tuple().exponent
    if amount.adjusted() > 18 or not isinstance(exponent, int) or exponent < -24:
        return None
    return amount


@dataclass(frozen=True)
class ProviderCharge:
    amount: Decimal
    currency: str

    @classmethod
    def from_report(cls, amount: object, currency: object) -> ProviderCharge | None:
        parsed = decimal_amount(amount)
        code = currency_code(currency)
        return cls(parsed, code) if parsed is not None and code is not None else None


@dataclass(frozen=True)
class ProviderUsageObservation:
    ordinal: int
    stage: str
    retry: RetryKind
    state: DispatchState
    requested_provider: str | None
    requested_model: str | None
    dispatched_at_ms: int | None = None
    observed_provider: str | None = None
    observed_model: str | None = None
    tokens: ProviderTokenUsage | None = None
    charge: ProviderCharge | None = None

    def token_counts(self) -> dict[str, int | None]:
        return {key: getattr(self.tokens, key, None) for key in TOKEN_FIELDS}


@dataclass
class _Attempt:
    ordinal: int
    stage: str
    retry: RetryKind
    provider: str | None
    model: str | None
    state: DispatchState = "not_dispatched"
    dispatched_at_ms: int | None = None
    observed_provider: str | None = None
    observed_model: str | None = None
    tokens: ProviderTokenUsage | None = None
    charge: ProviderCharge | None = None

    def snapshot(self) -> ProviderUsageObservation:
        return ProviderUsageObservation(
            self.ordinal,
            self.stage,
            self.retry,
            self.state,
            self.provider,
            self.model,
            self.dispatched_at_ms,
            self.observed_provider,
            self.observed_model,
            self.tokens,
            self.charge,
        )


@dataclass
class UsageCapture:
    """One durable host scope, often containing several retries or evidence hops."""

    default_stage: str = "primary"
    clock: Callable[[], float] = time.time
    _attempts: list[_Attempt] = field(default_factory=list, init=False)
    _lock: Lock = field(default_factory=Lock, init=False)

    def snapshot(self) -> tuple[ProviderUsageObservation, ...]:
        with self._lock:
            return tuple(attempt.snapshot() for attempt in self._attempts)

    def take(self) -> tuple[ProviderUsageObservation, ...]:
        """Drain completed rows when the host commits a durable packet boundary."""
        with self._lock:
            rows = tuple(attempt.snapshot() for attempt in self._attempts)
            self._attempts.clear()
            return rows

    def _admit(self, route: _Route) -> _Attempt:
        with self._lock:
            attempt = _Attempt(
                len(self._attempts) + 1,
                route.stage,
                route.retry,
                route.provider,
                route.model,
            )
            self._attempts.append(attempt)
            return attempt


@dataclass
class _Route:
    capture: UsageCapture
    provider: str | None
    model: str | None
    stage: str
    retry: RetryKind
    observes_transport: bool
    attempt: _Attempt | None = None

    def admit(self) -> None:
        # The caller holds its normal dispatch lock.
        self.attempt = self.capture._admit(self)


_capture: ContextVar[UsageCapture | None] = ContextVar(
    "provider_usage_capture", default=None
)
_route: ContextVar[_Route | None] = ContextVar("provider_usage_route", default=None)


@contextmanager
def capture_provider_usage(
    stage: str = "primary", *, clock: Callable[[], float] = time.time
) -> Iterator[UsageCapture]:
    capture = UsageCapture(default_stage=stage, clock=clock)
    token = _capture.set(capture)
    try:
        yield capture
    finally:
        _capture.reset(token)


def take_provider_usage() -> tuple[ProviderUsageObservation, ...]:
    capture = _capture.get()
    return capture.take() if capture is not None else ()


def new_usage_route(
    provider: object,
    model: object,
    *,
    stage: str | None = None,
    retry: RetryKind = "initial",
    decision: bool = False,
) -> _Route | None:
    capture = _capture.get()
    if capture is None:
        return None
    method = getattr(provider, "evaluate" if decision else "complete", None)
    return _Route(
        capture,
        usage_identifier(
            getattr(provider, "usage_provider", None)
            or getattr(provider, "name", None),
            128,
        ),
        usage_identifier(model),
        stage or capture.default_stage,
        retry,
        getattr(method, "observes_provider_transport", False) is True,
    )


@contextmanager
def observe_usage_route(route: _Route | None) -> Iterator[None]:
    token = _route.set(route)
    try:
        yield
    finally:
        _route.reset(token)


def admit_provider_usage(route: _Route | None = None) -> None:
    route = route or _route.get()
    if route is not None:
        route.admit()


def mark_opaque_dispatch(*, preflight_refused: bool = False) -> None:
    route = _route.get()
    if route is not None and route.attempt is not None and not route.observes_transport:
        with route.capture._lock:
            before: DispatchState
            after: DispatchState
            before, after = (
                ("dispatch_unobserved", "not_dispatched")
                if preflight_refused
                else ("not_dispatched", "dispatch_unobserved")
            )
            if route.attempt.state == before:
                route.attempt.state = after


def mark_provider_response_received() -> None:
    route = _route.get()
    if route is not None and route.attempt is not None:
        with route.capture._lock:
            route.attempt.state = "response_received"


def mark_provider_sent() -> None:
    route = _route.get()
    if route is not None and route.attempt is not None:
        with route.capture._lock:
            attempt = route.attempt
            if attempt.state in ("not_dispatched", "dispatch_unobserved"):
                attempt.state = "outcome_unknown"
                attempt.dispatched_at_ms = int(route.capture.clock() * 1000)


def report_provider_usage(
    *,
    model: object = None,
    provider: object = None,
    tokens: ProviderTokenUsage | None = None,
    charge: ProviderCharge | None = None,
) -> None:
    route = _route.get()
    if route is None or route.attempt is None:
        return
    attempt = route.attempt
    with route.capture._lock:
        if attempt.state == "not_dispatched":
            attempt.dispatched_at_ms = int(route.capture.clock() * 1000)
        attempt.state = "response_received"
        attempt.observed_model = attempt.observed_model or usage_identifier(model)
        attempt.observed_provider = attempt.observed_provider or usage_identifier(
            provider, 128
        )
        attempt.tokens = attempt.tokens or tokens
        attempt.charge = attempt.charge or charge


def report_primary_response(response: object) -> None:
    if isinstance(response, ProviderResponse):
        tokens = response.token_usage
        report_provider_usage(
            model=response.observed_model,
            provider=response.observed_upstream,
            tokens=normalize_usage(
                prompt=tokens.prompt_tokens,
                output=tokens.completion_tokens,
                total=tokens.total_tokens,
                cached=tokens.cached_prompt_tokens,
                reasoning=tokens.reasoning_tokens,
                reasoning_in_completion=tokens.reasoning_in_completion,
            )
            if tokens is not None
            else None,
        )
