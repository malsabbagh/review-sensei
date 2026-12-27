"""Versioned, payload-free accounting for one V6 inference allowance."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any

from review_sensei.decision_provider import sha256
from review_sensei.errors import ReviewInputError
from review_sensei.hunk_subdivision import MAX_HUNK_SEGMENTS
from review_sensei.llm_routing import STAGE_ID
from review_sensei.outcomes import RESOURCE_BUDGET_MAX_PROVIDER_CALLS_CEILING
from review_sensei.validation import MAX_PROVIDER_CALL_RESERVE

if TYPE_CHECKING:
    from review_sensei.outcomes import ResourceBudgetTracker

ACCOUNTING_POLICY = "v6-packed-batch-usage-v1"
PRIMARY_CALL_ACCOUNTING_POLICY = "v6-packed-primary-call-usage-v2"


def unverified_accounting() -> ReviewInputError:
    return ReviewInputError(
        "Cannot verify the original packed batch allowance.",
        diagnostic="v6_batch_accounting_unverified",
    )


def require_exception_charge(
    candidates: object,
    *,
    decision_calls: int,
    verifier_calls: int,
    request_digest: str | None = None,
) -> None:
    """Count each shared Decision packet once, including distinct evidence hops."""
    if not isinstance(candidates, list):
        raise unverified_accounting()
    attempts: set[str] = set()
    possible_verifiers = confirmed_verifiers = 0
    for row in candidates:
        if not isinstance(row, Mapping):
            raise unverified_accounting()
        ids = row.get("attempt_ids")
        if (
            not isinstance(ids, list)
            or len(ids) > 4
            or any(not sha256(item) for item in ids)
            or len(set(ids)) != len(ids)
            or (
                request_digest is not None
                and (decision_calls or verifier_calls)
                and (not ids or ids[0] != request_digest)
            )
        ):
            raise unverified_accounting()
        attempts.update(ids)
        # Each enforce-mode candidate can have a single verifier. A failed
        # admission and a failed response can both leave it unavailable.
        verification = row.get("verification")
        if verification == "not_requested":
            continue
        if verification not in (
            "unavailable",
            "supported",
            "contradicted",
            "insufficient_evidence",
        ):
            raise unverified_accounting()
        possible_verifiers += 1
        if verification != "unavailable":
            confirmed_verifiers += 1
    if len(attempts) != decision_calls or not (
        confirmed_verifiers <= verifier_calls <= possible_verifiers
    ):
        raise unverified_accounting()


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
    # None pins historical combined admission; zero means a witnessed initial
    # primary-only allowance. A missing field cannot invent unmetered calls.
    decision_api_calls: int | None = None
    # One row per explicitly metered review stage. Never include source or output.
    stage_usage: tuple[tuple[str, int, int], ...] = ()

    def __post_init__(self) -> None:
        # This is the representation ceiling. Replay also checks the immutable
        # plan's own allowance, which may have a smaller reserve or none at all.
        ceiling = RESOURCE_BUDGET_MAX_PROVIDER_CALLS_CEILING
        if self.decision_api_calls is not None:
            ceiling += MAX_PROVIDER_CALL_RESERVE
        if (
            any(
                type(n) is not int or not 0 <= n < 2**32
                for n in self._counters().values()
            )
            or not 0 <= self.metered_calls <= ceiling
            or self.subdivisions >= MAX_HUNK_SEGMENTS
            or self.structural_retries > self.metered_calls
            or self.transport_retries > self.metered_calls
        ):
            raise unverified_accounting()

        if (
            type(self.stage_usage) is not tuple
            or any(
                type(row) is not tuple
                or len(row) != 3
                or not isinstance(row[0], str)
                or not STAGE_ID.fullmatch(row[0])
                or type(row[1]) is not int
                or type(row[2]) is not int
                or not 0 <= row[2] <= row[1]
                or row[1] == 0
                for row in self.stage_usage
            )
            or [row[0] for row in self.stage_usage]
            != sorted({row[0] for row in self.stage_usage})
            or sum(row[1] for row in self.stage_usage) > self.metered_calls
            or sum(row[2] for row in self.stage_usage)
            > self.transport_retries + self.structural_retries
        ):
            raise unverified_accounting()

    def _counters(self) -> dict[str, int]:
        fields = asdict(self)
        del fields["stage_usage"]
        if self.decision_api_calls is None:
            del fields["decision_api_calls"]
        return fields

    def to_document(self) -> dict[str, Any]:
        document: dict[str, Any] = self._counters()
        if self.stage_usage:
            document["stage_usage"] = [list(row) for row in self.stage_usage]
        return document

    @property
    def metered_calls(self) -> int:
        return self.provider_calls - (self.decision_api_calls or 0)

    @property
    def output_liability(self) -> int:
        return self.output_bytes + self.output_reserved

    def apply(self, tracker: ResourceBudgetTracker) -> None:
        """Install operation spend while the tracker keeps its batch-local calls."""
        tracker.count_decision_api_against_call_limit = self.decision_api_calls is None
        tracker.stage_usage = {
            role: (calls, retries) for role, calls, retries in self.stage_usage
        }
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
        if tracker.count_decision_api_against_call_limit != (
            self.decision_api_calls is None
        ):
            raise unverified_accounting()
        successor = BatchUsage(
            provider_calls=self.provider_calls + new_calls,
            stage_usage=tuple(
                sorted((role, *counts) for role, counts in tracker.stage_usage.items())
            ),
            decision_api_calls=(
                self.decision_api_calls + tracker.decision_api_calls
                if self.decision_api_calls is not None
                else None
            ),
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
        previous = self._counters()
        successor = after._counters()
        prior = {role: (calls, retries) for role, calls, retries in self.stage_usage}
        current = {role: (calls, retries) for role, calls, retries in after.stage_usage}
        if prior.keys() - current.keys():
            raise unverified_accounting()
        added = 0
        for role, (calls, retries) in current.items():
            before_calls, before_retries = prior.get(role, (0, 0))
            added += calls - before_calls
            if not 0 <= retries - before_retries <= calls - before_calls:
                raise unverified_accounting()
        if added > after.metered_calls - self.metered_calls:
            raise unverified_accounting()
        if (
            set(previous) != set(successor)
            or after.provider_calls != self.provider_calls + new_calls
            or after.metered_calls < self.metered_calls
            or any(count < previous[name] for name, count in successor.items())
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
            "policy": (
                ACCOUNTING_POLICY
                if self.usage.decision_api_calls is None
                else PRIMARY_CALL_ACCOUNTING_POLICY
            ),
            "deadline_ms": self.deadline_ms,
            "usage": self.usage.to_document(),
        }

    @classmethod
    def from_document(cls, document: object) -> BatchAccounting:
        if (
            not isinstance(document, Mapping)
            or set(document) != {"policy", "deadline_ms", "usage"}
            or document["policy"]
            not in (ACCOUNTING_POLICY, PRIMARY_CALL_ACCOUNTING_POLICY)
            or not isinstance(document["usage"], Mapping)
        ):
            raise unverified_accounting()
        usage = document["usage"]
        primary_only = document["policy"] == PRIMARY_CALL_ACCOUNTING_POLICY
        keys = set(BatchUsage().to_document())
        if primary_only:
            keys.add("decision_api_calls")
        if "stage_usage" in usage:
            rows = usage["stage_usage"]
            if (
                not isinstance(rows, list)
                or not rows
                or len(rows)
                > RESOURCE_BUDGET_MAX_PROVIDER_CALLS_CEILING + MAX_PROVIDER_CALL_RESERVE
                or not all(isinstance(row, list) and len(row) == 3 for row in rows)
            ):
                raise unverified_accounting()
            usage = {**usage, "stage_usage": tuple(tuple(row) for row in rows)}
            keys.add("stage_usage")
        if set(usage) != keys or (
            primary_only and type(usage["decision_api_calls"]) is not int
        ):
            raise unverified_accounting()
        return cls(document["deadline_ms"], BatchUsage(**usage))
