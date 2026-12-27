"""Operational budgets for a selected stage, independent of model selection."""

from __future__ import annotations

from dataclasses import dataclass, replace
from threading import TIMEOUT_MAX
from typing import Literal

from .errors import ReviewInputError
from .llm_capability_data import packaged_generation_policy
from .validation import TOTAL_WORK_MAX_PROVIDER_CALLS_CEILING

# Existing operators must opt in to a changed generation allowance. This
# compatibility policy is neither model capacity nor a context estimate.
GENERATION_POLICY = packaged_generation_policy()
COMPATIBILITY_OUTPUT_TOKENS = GENERATION_POLICY.compatibility_output_tokens
TIMEOUT_SECONDS_CEILING = 3_600.0
MAX_STAGE_RETRIES = 2
MAX_EXACT_INTEGER = (1 << 53) - 1
OutputAllowance = int | Literal["provider_default"]


def valid_tokens(value: object) -> bool:
    """Only enforce exact positive JSON integers at the portable boundary."""
    return type(value) is int and 1 <= value <= MAX_EXACT_INTEGER


def valid_stage_value(name: str, value: object) -> bool:
    if name == "max_output_tokens" and value == "provider_default":
        return True
    if name == "timeout_seconds":
        return (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and 0 < value <= TIMEOUT_MAX
        )
    if name == "max_retries":
        return type(value) is int and 0 <= value <= MAX_STAGE_RETRIES
    if name == "max_calls":
        return (
            type(value) is int and 1 <= value <= TOTAL_WORK_MAX_PROVIDER_CALLS_CEILING
        )
    return name in {
        "max_output_tokens",
        "context_output_reserve_tokens",
    } and valid_tokens(value)


def output_limit(configured: int | None, requested: int | None) -> int | None:
    """Intersect explicit bounds. None means no field on the wire."""
    if any(n is not None and not valid_tokens(n) for n in (configured, requested)):
        raise ReviewInputError("invalid provider output allowance")
    if configured is None:
        return requested
    return configured if requested is None else min(configured, requested)


def compatibility_output(backend: str) -> int | None:
    if backend in GENERATION_POLICY.compatibility_bounded:
        return COMPATIBILITY_OUTPUT_TOKENS
    return None


@dataclass(frozen=True)
class StageLimits:
    """Validated, field-wise overrides. An omitted field inherits its parent."""

    max_output_tokens: OutputAllowance | None = None
    timeout_seconds: float | None = None
    max_calls: int | None = None
    max_retries: int | None = None
    context_output_reserve_tokens: int | None = None
    sources: tuple[tuple[str, str], ...] = ()
    scope: str = "primary"

    def __post_init__(self) -> None:
        for name in LIMIT_FIELDS:
            value = getattr(self, name)
            if value is not None and not valid_stage_value(name, value):
                raise ReviewInputError(f"invalid stage {name}")

    @property
    def overridden(self) -> bool:
        return any(self.explicit(name) for name in LIMIT_FIELDS)

    @property
    def metered(self) -> bool:
        return self.max_calls is not None or self.max_retries is not None

    def for_stage(self, role: str) -> StageLimits:
        return replace(self, scope=role) if self.overridden else self

    @property
    def wire_output_tokens(self) -> int | None:
        value = self.max_output_tokens
        if value == "provider_default":
            return None
        if value is not None and not valid_tokens(value):
            raise ReviewInputError("invalid stage output allowance")
        return value

    def source(self, name: str) -> str:
        return dict(self.sources).get(name, "")

    def explicit(self, name: str) -> bool:
        return getattr(self, name) is not None and not self.source(name).startswith(
            "packaged "
        )

    def identity(self) -> dict[str, object]:
        return {
            "scope": self.scope,
            "max_output_tokens": self.max_output_tokens,
            "wire_output_tokens": self.wire_output_tokens,
            "timeout_seconds": self.timeout_seconds,
            "max_calls": self.max_calls,
            "max_retries": self.max_retries,
            "context_output_reserve_tokens": self.context_output_reserve_tokens,
            "sources": dict(self.sources),
        }


def provider_stage_limits(provider: object) -> StageLimits:
    limits = getattr(provider, "stage_limits", None)
    return limits if isinstance(limits, StageLimits) else StageLimits()


LIMIT_FIELDS = (
    "max_output_tokens",
    "timeout_seconds",
    "max_calls",
    "max_retries",
    "context_output_reserve_tokens",
)
