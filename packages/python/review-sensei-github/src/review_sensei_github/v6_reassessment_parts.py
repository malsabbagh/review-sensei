"""PR-only continuation for one authenticated, exact targeted evidence group."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from review_sensei.decision_provider import sha256
from review_sensei.errors import ReviewInputError
from review_sensei.outcomes import ResourceBudgetTracker
from review_sensei.request_packing import PACKING_POLICY, PlannedRequest

from .v6_recovery_ledger import ReassessmentPartRecord, canonical_sha256

PART_DISPATCH_UNCONFIRMED = "v6_reassessment_part_dispatch_unconfirmed"
JOINT_DISPATCH_UNCONFIRMED = "v6_reassessment_joint_dispatch_unconfirmed"


def refused(code: str = "v6_reassessment_parts_unverified") -> ReviewInputError:
    return ReviewInputError(
        "Cannot prove exact reassessment continuation.", diagnostic=code
    )


def verified_part_confirmations(
    cursor_id: int,
    anchor: Mapping[str, Any],
    cursor: Mapping[str, Any],
) -> tuple[int, list[list[Any]]]:
    expires = anchor.get("expires_ms")
    entries = cursor.get("confirmed")
    if (
        set(anchor) != {"cursor_id", "expires_ms"}
        or type(anchor["cursor_id"]) is not int
        or anchor["cursor_id"] != cursor_id
        or type(expires) is not int
        or not 0 < expires <= 2**53
        or set(cursor) != {"confirmed", "pending", "expires_ms"}
        or type(cursor["expires_ms"]) is not int
        or cursor["expires_ms"] != expires
        or not isinstance(entries, list)
        or not all(
            isinstance(v, list)
            and len(v) == 2
            and type(v[0]) is int
            and v[0] > 0
            and isinstance(v[1], str)
            for v in entries
        )
        or len({v[0] for v in entries}) != len(entries)
    ):
        raise refused()
    return expires, entries


def part_confirmation_matches(
    confirmation: Sequence[Any], comment_id: int, proof: Mapping[str, Any]
) -> bool:
    return confirmation == [comment_id, canonical_sha256(dict(proof))]


def reassessment_part_measurements(
    proof: Mapping[str, Any],
) -> tuple[int, int, int] | None:
    """Verify the proof fields that are independent of the original excerpt."""
    offset, length, output = (
        proof.get(key) for key in ("offset", "length", "response_bytes")
    )
    if (
        set(proof)
        != {"piece", "offset", "length", "witness", "observation", "response_bytes"}
        or not isinstance(proof["piece"], str)
        or type(offset) is not int
        or offset < 0
        or type(length) is not int
        or not 0 <= length <= 160
        or type(output) is not int
        or output <= 0
        or not sha256(proof["witness"])
        or proof["observation"] not in ("no_conflict", "needs_joint")
    ):
        return None
    return offset, length, output


@dataclass
class PartJournal:
    operation: str
    head: str
    policy_binding: str
    records: Mapping[str, tuple[int, ReassessmentPartRecord]]
    create: Callable[[ReassessmentPartRecord], int]
    edit: Callable[[int, ReassessmentPartRecord], None]
    clock: Callable[[], float]
    restoring: bool
    authority: str = ""
    provider_plan: str = ""
    binding: str = ""
    prior_calls: int = 0
    uncertain: bool = False
    cursor_id: int = 0
    expires_ms: int = 0
    entries: list[list[Any]] = field(default_factory=list)

    @staticmethod
    def prefix(operation: str) -> str:
        return f"joint-parts:{operation}:"

    def make(self, key: str, data: dict[str, Any]) -> ReassessmentPartRecord:
        return ReassessmentPartRecord(
            self.prefix(self.operation) + key,
            self.operation,
            self.head,
            self.binding,
            data,
        )

    def data(self, key: str) -> tuple[int, Mapping[str, Any]]:
        item = self.records.get(self.prefix(self.operation) + key)
        if item is None or self.make(key, dict(item[1].part_payload)) != item[1]:
            raise refused()
        return item[0], item[1].part_payload

    def open(
        self,
        group: str,
        parts: Sequence[tuple[str, str, str]],
        final: str,
        tracker: ResourceBudgetTracker,
        *,
        pack_request: Callable[[str], PlannedRequest] | None = None,
    ) -> int:
        # Include the actual prompts (including schema/prompt version), model/policy,
        # exact Git evidence, current authority, selected comment and operation.
        wire_bindings = []
        input_charges = []
        for prompt in (*[text for _, text, _ in parts], final):
            planned = pack_request(prompt) if pack_request is not None else None
            if planned is None or planned.wire is None:
                input_charges.append(len(prompt.encode()))
            else:
                input_charges.append(planned.input_bytes)
                wire_bindings.append(
                    (
                        planned.wire.digest,
                        planned.wire.route_digest,
                        planned.input_bytes,
                        planned.window,
                    )
                )
        self.binding = canonical_sha256(
            [
                self.policy_binding,
                self.authority,
                self.provider_plan,
                group,
                [
                    (p, hashlib.sha256(prompt.encode()).hexdigest())
                    for p, prompt, _ in parts
                ],
                hashlib.sha256(final.encode()).hexdigest(),
                *([PACKING_POLICY, wire_bindings] if wire_bindings else []),
            ]
        )
        if not self.restoring:
            if self.records:
                raise refused()
            self.expires_ms = int((self.clock() + tracker.remaining_seconds()) * 1000)
            self.cursor_id = self.create(self.cursor([], None))
            self.create(
                self.make(
                    "anchor",
                    {"cursor_id": self.cursor_id, "expires_ms": self.expires_ms},
                )
            )
            return 0
        # A prior writer is never permission to repeat analysis. A physical cursor
        # pin and a contiguous sequence of separately authenticated proofs are.
        self.uncertain = True
        _, anchor = self.data("anchor")
        self.cursor_id, cursor = self.data("cursor")
        exp, ids = verified_part_confirmations(self.cursor_id, anchor, cursor)
        if len(ids) > len(parts):
            raise refused()
        self.expires_ms = exp
        response_bytes = 0
        for i, confirmation in enumerate(ids):
            ident, _, exact = parts[i]
            actual, proof = self.data(str(i))
            measurements = reassessment_part_measurements(proof)
            if measurements is None or not part_confirmation_matches(
                confirmation, actual, proof
            ):
                raise refused()
            pos, length, out = measurements
            if (
                proof["piece"] != ident
                or not min(10, len(exact)) <= length <= len(exact) - pos
                or out > tracker.budget.max_output_bytes
                or proof["witness"]
                != hashlib.sha256(exact[pos : pos + length].encode()).hexdigest()
            ):
                raise refused()
            response_bytes += out
        pending = cursor["pending"]
        if pending is not None:
            # A proof POST can survive its writer while the corresponding cursor
            # confirmation does not. It is not authority to skip or repeat a call.
            next_index = len(ids)
            has_next_part = next_index < len(parts)
            next_dispatch = parts[next_index][0] if has_next_part else group
            extra = len(self.records) - (2 + next_index)
            if pending != next_dispatch or extra not in (0, 1):
                raise refused()
            if extra:
                if not has_next_part:
                    raise refused()
                self.data(str(next_index))  # reject unrelated or misbound records
            raise refused(
                PART_DISPATCH_UNCONFIRMED
                if has_next_part
                else JOINT_DISPATCH_UNCONFIRMED
            )
        if len(self.records) != 2 + len(ids):
            raise refused()
        self.entries = list(ids)
        self.prior_calls = len(ids)
        self.uncertain = False
        tracker.provider_calls = self.prior_calls
        tracker.prompt_bytes = sum(
            len(prompt.encode()) for _, prompt, _ in parts[: self.prior_calls]
        )
        if wire_bindings:
            tracker.request_body_bytes = sum(input_charges[: self.prior_calls])
        tracker.response_bytes = response_bytes
        if (
            tracker.charged_input_bytes > tracker.budget.max_prompt_bytes
            or tracker.response_bytes > tracker.budget.max_output_bytes
        ):
            raise refused()
        remaining = min(tracker.remaining_seconds(), exp / 1000 - self.clock())
        if remaining <= 0:
            raise refused("deadline_exceeded")
        tracker.started = tracker.monotonic() - (
            tracker.budget.timeout_ms / 1000 - remaining
        )
        return self.prior_calls

    def cursor(
        self, entries: list[list[Any]], pending: str | None
    ) -> ReassessmentPartRecord:
        return self.make(
            "cursor",
            {"confirmed": entries, "pending": pending, "expires_ms": self.expires_ms},
        )

    def claim(self, identity: str) -> None:
        # A lost/in-flight model response never authorizes a second dispatch.
        self.edit(
            self.cursor_id,
            self.cursor(self.entries, identity),
        )

    def confirm(
        self, identity: str, exact: str, answer: Mapping[str, Any], output_bytes: int
    ) -> None:
        excerpt = answer.get("read_excerpt")
        # A receipt proves a read of this exact part, not selection of a unique
        # source-code location. Canonicalize repeat literals to their first offset.
        if (
            not isinstance(excerpt, str)
            or not min(10, len(exact)) <= len(excerpt) <= 160
        ):
            raise refused()
        offset = exact.find(excerpt)
        if offset < 0:
            raise refused()
        proof = self.make(
            str(len(self.entries)),
            {
                "piece": identity,
                "offset": offset,
                "length": len(excerpt),
                "witness": hashlib.sha256(excerpt.encode()).hexdigest(),
                "observation": answer["observation"],
                "response_bytes": output_bytes,
            },
        )
        cid = self.create(proof)
        entries = [*self.entries, [cid, canonical_sha256(dict(proof.part_payload))]]
        self.edit(self.cursor_id, self.cursor(entries, None))
        self.entries = entries
