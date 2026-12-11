"""Versioned, payload-free accounting for one V6 inference allowance."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any

from review_sensei.errors import ReviewInputError
from review_sensei.hunk_subdivision import MAX_HUNK_SEGMENTS

if TYPE_CHECKING:
    from review_sensei.outcomes import ResourceBudgetTracker

ACCOUNTING_POLICY = "v6-packed-batch-usage-v1"


def unverified_accounting() -> ReviewInputError:
    return ReviewInputError(
        "Cannot verify the original packed batch allowance.",
        diagnostic="v6_batch_accounting_unverified",
    )


@dataclass(frozen=True)
class BatchUsage:
    provider_calls: int = 0
    prompt_bytes: int = 0
    input_bytes: int = 0
    output_bytes: int = 0
    output_reserved: int = 0
    transport_retries: int = 0
    structural_retries: int = 0
    subdivisions: int = 0

    def __post_init__(self) -> None:
        if (
            any(type(n) is not int or not 0 <= n < 2**32 for n in asdict(self).values())
            or self.provider_calls > 64
            or self.subdivisions >= MAX_HUNK_SEGMENTS
            or self.structural_retries > self.provider_calls
            or self.transport_retries > self.provider_calls
        ):
            raise unverified_accounting()

    @property
    def output_liability(self) -> int:
        return self.output_bytes + self.output_reserved

    def apply(self, tracker: ResourceBudgetTracker) -> None:
        """Install operation spend while the tracker keeps its batch-local calls."""
        tracker.prompt_bytes = self.prompt_bytes
        tracker.request_body_bytes = self.input_bytes
        tracker.response_bytes = self.output_bytes
        tracker.response_bytes_reserved = self.output_reserved
        tracker.transport_retries = self.transport_retries
        tracker.structural_retries = self.structural_retries
        tracker.discovery_subdivision_remaining = (
            MAX_HUNK_SEGMENTS - 1 - self.subdivisions
        )

    def after(self, tracker: ResourceBudgetTracker, *, new_calls: int) -> BatchUsage:
        remaining = tracker.discovery_subdivision_remaining
        successor = BatchUsage(
            provider_calls=self.provider_calls + new_calls,
            prompt_bytes=tracker.prompt_bytes,
            input_bytes=tracker.charged_input_bytes,
            output_bytes=tracker.response_bytes,
            output_reserved=tracker.response_bytes_reserved,
            transport_retries=tracker.transport_retries,
            structural_retries=tracker.structural_retries,
            subdivisions=(
                self.subdivisions
                if remaining is None
                else MAX_HUNK_SEGMENTS - 1 - remaining
            ),
        )
        self.require_successor(successor, new_calls=new_calls)
        return successor

    def require_successor(self, after: BatchUsage, *, new_calls: int) -> None:
        previous = asdict(self)
        if (
            after.provider_calls != self.provider_calls + new_calls
            or any(count < previous[name] for name, count in asdict(after).items())
            or (
                new_calls == 0
                and any(
                    getattr(self, name) != getattr(after, name)
                    for name in (
                        "prompt_bytes",
                        "input_bytes",
                        "output_bytes",
                        "output_reserved",
                    )
                )
            )
            or (new_calls > 0 and after.input_bytes <= self.input_bytes)
        ):
            raise unverified_accounting()


@dataclass(frozen=True)
class BatchAccounting:
    deadline_ms: int
    usage: BatchUsage

    def __post_init__(self) -> None:
        if (
            type(self.deadline_ms) is not int
            or not 0 < self.deadline_ms <= 2**53
            or not isinstance(self.usage, BatchUsage)
        ):
            raise unverified_accounting()

    def to_document(self) -> dict[str, Any]:
        return {
            "policy": ACCOUNTING_POLICY,
            "deadline_ms": self.deadline_ms,
            "usage": asdict(self.usage),
        }

    @classmethod
    def from_document(cls, document: object) -> BatchAccounting:
        if (
            not isinstance(document, Mapping)
            or set(document) != {"policy", "deadline_ms", "usage"}
            or document["policy"] != ACCOUNTING_POLICY
            or not isinstance(document["usage"], Mapping)
            or set(document["usage"]) != set(asdict(BatchUsage()))
        ):
            raise unverified_accounting()
        return cls(document["deadline_ms"], BatchUsage(**document["usage"]))
