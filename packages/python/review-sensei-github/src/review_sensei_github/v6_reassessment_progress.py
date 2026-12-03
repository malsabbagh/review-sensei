"""Fair turns for untargeted human feedback; a turn is not a dismissal."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from itertools import islice
from typing import Any

from review_sensei.errors import ReviewInputError
from review_sensei.human_assessment import MAX_HUMAN_FINDINGS

from .v6_recovery_ledger import canonical_sha256

_SCHEMA = "reviewsensei:v6:assessment-turn:v1"
LOCAL_REFUSALS = frozenset(
    {"v6_reassessment_diff_unverified", "v6_reassessment_diff_does_not_fit"}
)


@dataclass(frozen=True)
class AssessmentTurn:
    base_sha: str
    authority: str
    pending: tuple[str, ...]
    window: tuple[str, ...]

    @classmethod
    def select(
        cls,
        base_sha: str,
        authority: str,
        inventory: tuple[str, ...],
        pending: tuple[str, ...],
        after: str | None,
    ) -> AssessmentTurn:
        # Derive order from the immutable complete inventory. The last visited
        # finding may have been cleared; it is still a valid rotation point.
        pos = (
            inventory.index(after) + 1
            if after is not None and after in inventory
            else 0
        )
        open_ids = set(pending)
        # Finish a pass before wrapping. Otherwise a failing first item may
        # pollute the final short window of every pass.
        window = tuple(
            islice((i for i in inventory[pos:] if i in open_ids), MAX_HUMAN_FINDINGS)
        )
        if not window:
            window = tuple(
                islice(
                    (i for i in inventory[:pos] if i in open_ids), MAX_HUMAN_FINDINGS
                )
            )
        return cls(base_sha, authority, pending, window)

    def marker(self, visited: tuple[str, ...], deferred: bool) -> dict[str, Any]:
        if not visited or self.window[: len(visited)] != visited:
            raise ReviewInputError(
                "a turn must visit a nonempty prefix of its admitted window",
                diagnostic="v6_reassessment_queue_unverified",
            )
        return {
            "schema": _SCHEMA,
            "base_sha": self.base_sha,
            "authority_sha256": self.authority,
            "pending_sha256": canonical_sha256(list(self.pending)),
            "visited": list(visited),
            "deferred": deferred,
        }

    def agrees(self, entry: Mapping[str, Any]) -> bool:
        assessment = entry.get("reassessment")
        if not isinstance(assessment, Mapping) or "target" in assessment:
            return False
        marker = assessment.get("progress")
        if not isinstance(marker, Mapping):
            return False
        visited = _strings(marker.get("visited"))
        if not visited or visited != self.window[: len(visited)]:
            return False
        delay = marker.get("deferred")
        if type(delay) is not bool:
            return False
        if dict(marker) | {"visited": list(visited)} != self.marker(visited, delay):
            return False
        cleared = _strings(assessment.get("cleared_fingerprints"))
        resolved = _strings(entry.get("resolved_finding_fingerprints", ()))
        remaining = _strings(assessment.get("remaining_pending_fingerprints"))
        if cleared is None or resolved is None or remaining is None:
            return False
        if not set(resolved) <= set(cleared) <= set(visited) or len(
            set(cleared)
        ) != len(cleared):
            return False
        rows = assessment.get("assessments")
        if not isinstance(rows, (tuple, list)) or not all(
            isinstance(r, Mapping) for r in rows
        ):
            return False
        if tuple(r.get("fingerprint") for r in rows) != visited:
            return False
        allowed = {
            r["fingerprint"]
            for r in rows
            if r.get("disposition") in ("addressed", "dismissed")
        }
        addressed = {
            r["fingerprint"] for r in rows if r.get("disposition") == "addressed"
        }
        if set(cleared) != allowed or not set(resolved) <= addressed:
            return False
        expected = tuple(fp for fp in self.pending if fp not in cleared)
        if remaining != expected or assessment.get("all_pending_cleared") is not (
            not expected
        ):
            return False
        if delay:
            return is_zero_call_deferral(entry)
        calls = entry.get("provider_calls")
        return type(calls) is int and calls > 0


def _strings(value: Any) -> tuple[str, ...] | None:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        return None
    return tuple(value) if all(isinstance(v, str) for v in value) else None


def is_zero_call_deferral(entry: Mapping[str, Any]) -> bool:
    """Only separately proved local refusals can account for zero started calls."""
    assessment = entry.get("reassessment")
    if not isinstance(assessment, Mapping) or "target" in assessment:
        return False
    marker = assessment.get("progress")
    if not isinstance(marker, Mapping) or marker.get("schema") != _SCHEMA:
        return False
    reason = marker.get("deferred")
    visited = _strings(marker.get("visited"))
    rows = assessment.get("assessments")
    return (
        type(entry.get("provider_calls")) is int
        and entry["provider_calls"] == 0
        and reason is True
        and visited is not None
        and 0 < len(visited) <= MAX_HUMAN_FINDINGS
        and len(set(visited)) == len(visited)
        and isinstance(rows, (list, tuple))
        and len(rows) == len(visited)
        and all(
            isinstance(row, Mapping)
            and row.get("fingerprint") == fp
            and row.get("disposition") == "unresolved"
            and isinstance(row.get("diagnostic"), str)
            and row["diagnostic"] in LOCAL_REFUSALS
            for fp, row in zip(visited, rows, strict=True)
        )
        and _strings(assessment.get("cleared_fingerprints")) == ()
        and _strings(entry.get("resolved_finding_fingerprints", ())) == ()
        and assessment.get("all_pending_cleared") is False
    )
