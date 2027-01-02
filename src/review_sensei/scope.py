"""Bounded scope requests are data; only host-approved paths may widen work."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import TypeVar

from .errors import ReviewFormatError, ReviewInputError
from .validation import validate_bounded_text, validate_repository_path


class _InvalidScopeMetadata(ReviewInputError):
    """A kind or reason failed validation before selectors were verified."""


class ScopeValueInvalid(ReviewInputError):
    """Only scope metadata needs repair. All evidence selectors are pinned."""


class ScopeDenialDetail(StrEnum):
    """Diagnostic detail for the existing out-of-scope reason."""

    REFERENCE_OUT_OF_BATCH = "reference_out_of_batch"
    INVALID_REQUIRED_PATH = "invalid_required_path"
    REQUIRED_PATH_INELIGIBLE = "required_path_ineligible"


class ScopeRequestDenied(ReviewInputError):
    """A request supplied an unapproved path or reference. Never echo its contents."""

    def __init__(
        self,
        message: str = "scope request exceeds host-approved evidence",
        *,
        detail: ScopeDenialDetail | None = None,
    ) -> None:
        super().__init__(message)
        self.detail = detail


MAX_REQUESTED_HEAD_LINES = 32
T = TypeVar("T")


@dataclass(frozen=True, order=True)
class RequestedHeadRange:
    path: str
    start_line: int
    end_line: int

    @classmethod
    def from_pair(cls, path: str, pair: object) -> RequestedHeadRange | None:
        if (
            not isinstance(pair, list)
            or len(pair) != 2
            or any(type(n) is not int for n in pair)
            or not 1 <= pair[0] <= pair[1] < pair[0] + MAX_REQUESTED_HEAD_LINES
        ):
            return None
        return cls(path, pair[0], pair[1])


@dataclass(frozen=True)
class ContextRequest:
    reference: str
    kind: str
    required_paths: tuple[str, ...]
    reason: str
    head_ranges: tuple[RequestedHeadRange, ...] = ()

    def __post_init__(self) -> None:
        validate_bounded_text(
            self.reference, 512, label="scope reference", allow_empty=False
        )
        try:
            validate_bounded_text(
                self.reason, 512, label="scope reason", allow_empty=False
            )
        except ReviewInputError as exc:
            raise _InvalidScopeMetadata(str(exc)) from exc
        if self.kind not in ("joint", "discovery"):
            raise _InvalidScopeMetadata("scope request is invalid")
        if (
            not isinstance(self.required_paths, tuple)
            or not 1 <= len(self.required_paths) <= 8
        ):
            raise ReviewInputError("scope request is invalid")
        for path in self.required_paths:
            try:
                validate_repository_path(path, label="scope required path")
            except ReviewInputError as exc:
                raise ScopeRequestDenied() from exc
        if len(set(self.required_paths)) != len(self.required_paths):
            raise ReviewInputError("scope request paths conflict")
        sorted_required = tuple(sorted(self.required_paths))
        object.__setattr__(self, "required_paths", sorted_required)
        required_set = set(sorted_required)
        if not isinstance(self.head_ranges, tuple) or len(self.head_ranges) > len(
            sorted_required
        ):
            raise ReviewInputError("scope request head ranges are invalid")
        seen_range_paths: set[str] = set()
        for item in self.head_ranges:
            if (
                not isinstance(item, RequestedHeadRange)
                or type(item.start_line) is not int
                or type(item.end_line) is not int
                or not 1
                <= item.start_line
                <= item.end_line
                < item.start_line + MAX_REQUESTED_HEAD_LINES
            ):
                raise ReviewInputError("scope request head ranges are invalid")
            if item.path not in required_set or item.path == self.reference:
                raise ScopeRequestDenied()
            if item.path in seen_range_paths:
                raise ReviewInputError("scope request head ranges conflict")
            seen_range_paths.add(item.path)
        object.__setattr__(self, "head_ranges", tuple(sorted(self.head_ranges)))

    def to_dict(self) -> dict[str, object]:
        return {
            "reference": self.reference,
            "kind": self.kind,
            "required_paths": list(self.required_paths),
            "reason": self.reason,
            **(
                {
                    "head_ranges": {
                        r.path: [r.start_line, r.end_line] for r in self.head_ranges
                    }
                }
                if self.head_ranges
                else {}
            ),
        }


def parse_context_requests(
    value: object,
    *,
    references: set[str],
    allowed_paths: set[str],
    allow_self_reference: bool = False,
) -> tuple[ContextRequest, ...]:
    if not isinstance(value, list) or len(value) > 4:
        raise ReviewInputError("scope request array is invalid")
    # Reject malformed fields or duplicate identities anywhere in the list
    # before treating an earlier denied path as an eligible scope correction.
    requests = []
    seen_references: set[str] = set()
    invalid_path = False
    for item in value:
        if (
            not isinstance(item, dict)
            or set(item) != {"reference", "kind", "required_paths", "reason"}
            or not isinstance(item["required_paths"], list)
        ):
            raise ReviewInputError("scope request fields are invalid")
        try:
            requests.append(
                ContextRequest(
                    item["reference"],
                    item["kind"],
                    tuple(item["required_paths"]),
                    item["reason"],
                )
            )
        except ScopeRequestDenied:
            # The constructor already checked the reference fields before the
            # noncanonical path. Continue validation, but never admit this item.
            invalid_path = True
        if item["reference"] in seen_references:
            raise ReviewInputError("scope request identities conflict")
        seen_references.add(item["reference"])
    if invalid_path:
        raise ScopeRequestDenied(detail=ScopeDenialDetail.INVALID_REQUIRED_PATH)
    for request in requests:
        if request.reference not in references:
            raise ScopeRequestDenied(detail=ScopeDenialDetail.REFERENCE_OUT_OF_BATCH)
        eligible_paths = (
            allowed_paths | {request.reference}
            if allow_self_reference
            else allowed_paths
        )
        if not set(request.required_paths) <= eligible_paths:
            raise ScopeRequestDenied(detail=ScopeDenialDetail.REQUIRED_PATH_INELIGIBLE)
    return tuple(sorted(requests, key=lambda item: item.reference))


@dataclass
class _ScopeObligations:
    paths: set[str] = field(default_factory=set)
    ranges: dict[str, RequestedHeadRange | None] = field(default_factory=dict)
    kind: str | None = None


class TargetedScopeValidator:
    """A single stage's scope corrections retain each batch's original obligations."""

    def __init__(
        self,
        allowed_paths: set[str],
        range_available: Callable[[RequestedHeadRange], bool],
    ) -> None:
        self.allowed_paths = allowed_paths
        self.range_available = range_available
        self.denied: dict[str, tuple[int, dict[str, _ScopeObligations]]] = {}
        self._validated: dict[str, tuple[int, dict[str, _ScopeObligations]]] = {}
        self._last_denial_detail: dict[str, ScopeDenialDetail | None] = {}
        self._batch_references: dict[str, tuple[str, ...]] = {}

    def last_denial_detail(self, batch_id: str) -> ScopeDenialDetail | None:
        return self._last_denial_detail.get(batch_id)

    def batch_references(self, batch_id: str) -> tuple[str, ...]:
        return self._batch_references.get(batch_id, ())

    def parse_with_output_validation(
        self,
        value: object,
        batch_id: str,
        references: set[str],
        validate_output: Callable[[tuple[ContextRequest, ...]], T],
        *,
        live_response: bool = True,
    ) -> tuple[tuple[ContextRequest, ...], T]:
        """Keep parsed live scope if a different response field fails validation."""
        requests = self.parse(value, batch_id, references, live_response=live_response)
        try:
            return requests, validate_output(requests)
        except ReviewFormatError:
            # Only this authenticated parse may supply a validated witness.
            # Readback revalidates obligations but cannot create live state.
            if live_response and requests:
                self._retain(batch_id, requests)
            raise

    def _retain(
        self,
        batch_id: str,
        requests: tuple[ContextRequest, ...],
        unknown_kinds: set[str] | None = None,
    ) -> None:
        self._validated[batch_id] = (
            len(requests),
            {
                item.reference: _ScopeObligations(
                    paths=set(item.required_paths) - {r.path for r in item.head_ranges},
                    ranges={r.path: r for r in item.head_ranges},
                    kind=(
                        None
                        if unknown_kinds and item.reference in unknown_kinds
                        else item.kind
                    ),
                )
                for item in requests
            },
        )

    def _retain_selectors(
        self, value: list, batch_id: str, references: set[str]
    ) -> bool:
        """Check every selector independently of the rejected kind or reason."""
        _, previous = self._validated.get(batch_id, (0, {}))
        unknown_kinds = set()
        probe = []
        for item in value:
            if not (
                isinstance(item, dict)
                and isinstance(item.get("reference"), str)
                and isinstance(item.get("kind"), str)
                and isinstance(item.get("reason"), str)
            ):
                return False
            ref, kind = item["reference"], item["kind"]
            if kind not in ("joint", "discovery"):
                known = previous.get(ref)
                if known is None or known.kind is None:
                    unknown_kinds.add(ref)
                    # A type-correct placeholder for the selector check only.
                    kind = "joint"
                else:
                    kind = known.kind
            probe.append({**item, "kind": kind, "reason": "validation"})
        try:
            # Readback checks all paths, ranges, duplicates, and previous
            # obligations without updating live state or fetching evidence.
            requests = self.parse(probe, batch_id, references, live_response=False)
        except ReviewInputError:
            return False
        self._retain(batch_id, requests, unknown_kinds)
        return True

    def _requirements(
        self, batch_id: str
    ) -> tuple[tuple[int, dict[str, _ScopeObligations], bool], ...]:
        return tuple(
            (*record[batch_id], record is self._validated)
            for record in (self.denied, self._validated)
            if batch_id in record
        )

    def repair_witness(self, batch_id: str) -> dict[str, object] | None:
        """Expose only host-approved metadata, not unverified range selectors."""
        requirements = self._requirements(batch_id)
        if not requirements:
            return None
        combined: dict[str, _ScopeObligations] = {}
        for _, retained, _ in requirements:
            for reference, source in retained.items():
                item = combined.setdefault(reference, _ScopeObligations())
                item.paths.update(source.paths)
                item.ranges.update(
                    (path, selector)
                    for path, selector in source.ranges.items()
                    if selector is not None and self.range_available(selector)
                )
                if source.kind is not None:
                    item.kind = source.kind
        return {
            "minimum_requests": max(count for count, _, _ in requirements),
            "references": {
                ref: {
                    "full_paths": sorted(item.paths),
                    "head_ranges": {
                        path: [selector.start_line, selector.end_line]
                        for path, selector in item.ranges.items()
                        if selector is not None
                    },
                    **({"kind": item.kind} if item.kind is not None else {}),
                }
                for ref, item in combined.items()
            },
        }

    def _ranges(
        self, selectors: object, request: ContextRequest
    ) -> tuple[RequestedHeadRange, ...]:
        if (
            not isinstance(selectors, dict)
            or not selectors
            or not selectors.keys() <= set(request.required_paths)
        ):
            raise ScopeRequestDenied(
                "scope request head range exceeds host-approved evidence"
            )
        ranges = []
        for path, pair in selectors.items():
            selector = RequestedHeadRange.from_pair(path, pair)
            if (
                path == request.reference
                or selector is None
                or not self.range_available(selector)
            ):
                raise ScopeRequestDenied(
                    "scope request head range exceeds host-approved evidence"
                )
            ranges.append(selector)
        return tuple(sorted(ranges))

    def _obligations(
        self, value: list, references: set[str]
    ) -> dict[str, _ScopeObligations]:
        """Remember only host-known names and bounded numeric coordinates, without fetching."""
        retained: dict[str, _ScopeObligations] = {}
        for item in value:
            if not isinstance(item, dict):
                continue
            ref, paths = item.get("reference"), item.get("required_paths")
            if (
                not isinstance(ref, str)
                or ref not in references
                or not isinstance(paths, list)
            ):
                continue
            original = retained.setdefault(ref, _ScopeObligations())
            selectors = item.get("head_ranges")
            if selectors is None:
                selectors = {}
            for path in paths:
                if not isinstance(path, str) or (
                    path != ref and path not in self.allowed_paths
                ):
                    continue
                if path == ref:
                    original.paths.add(path)
                elif not isinstance(selectors, dict):
                    original.ranges[path] = None
                elif path in selectors:
                    original.ranges[path] = RequestedHeadRange.from_pair(
                        path, selectors[path]
                    )
                else:
                    original.paths.add(path)
        return retained

    def _preserves(
        self, original: _ScopeObligations, replacement: ContextRequest, *, exact: bool
    ) -> bool:
        new_ranges = {r.path: r for r in replacement.head_ranges}
        if original.kind is not None and replacement.kind != original.kind:
            return False
        if exact:
            return (
                original.paths == set(replacement.required_paths) - new_ranges.keys()
                and original.ranges == new_ranges
            )
        if not original.paths.issubset(replacement.required_paths):
            return False
        if not original.paths.isdisjoint(new_ranges):
            return False
        for path, prior in original.ranges.items():
            if prior is not None and self.range_available(prior):
                if new_ranges.get(path) != prior:
                    return False
            elif path in replacement.required_paths:
                # An unavailable range may be narrowed to available lines or
                # replaced with another permitted path, never widened or shifted.
                current = new_ranges.get(path)
                if (
                    prior is None
                    or current is None
                    or not (
                        prior.start_line
                        <= current.start_line
                        <= current.end_line
                        <= prior.end_line
                    )
                ):
                    return False
        return True

    def parse(
        self,
        value: object,
        batch_id: str,
        references: set[str],
        *,
        live_response: bool = True,
    ) -> tuple[ContextRequest, ...]:
        if not isinstance(value, list) or len(value) > 4:
            raise ReviewInputError("scope request array is invalid")
        try:
            # Validate every path before resolving any range. The original wire
            # contract stays closed in reassessment and when targeted lookup is off.
            basic = [
                {k: v for k, v in item.items() if k != "head_ranges"}
                if isinstance(item, dict)
                else item
                for item in value
            ]
            requests = parse_context_requests(
                basic,
                references=references,
                allowed_paths=self.allowed_paths,
                allow_self_reference=True,
            )
            ranges = {
                item["reference"]: item["head_ranges"]
                for item in value
                if isinstance(item, dict)
                and "head_ranges" in item
                and item["head_ranges"] not in (None, {})
            }
            requests = tuple(
                replace(item, head_ranges=self._ranges(ranges[item.reference], item))
                if item.reference in ranges
                else item
                for item in requests
            )
        except ScopeRequestDenied as exc:
            # Keep only approved identifiers. The denied selector and free-form
            # explanation never enter the correction or diagnostics. A
            # later denial cannot add obligations to an already exact scope.
            if live_response:
                self._last_denial_detail[batch_id] = exc.detail
                self._batch_references[batch_id] = tuple(sorted(references))
                if batch_id not in self._validated:
                    self.denied.setdefault(
                        batch_id, (len(value), self._obligations(value, references))
                    )
            raise ScopeRequestDenied(str(exc), detail=exc.detail) from None
        except _InvalidScopeMetadata:
            if live_response:
                self._last_denial_detail.pop(batch_id, None)
                if self._retain_selectors(value, batch_id, references):
                    raise ScopeValueInvalid("scope request is invalid") from None
            raise
        if live_response:
            self._last_denial_detail.pop(batch_id, None)
            self._batch_references[batch_id] = tuple(sorted(references))
        replacements = {item.reference: item for item in requests}
        for count, retained, exact in self._requirements(batch_id):
            if (
                len(requests) < count
                or (exact and len(requests) != count)
                or any(
                    ref not in replacements
                    or not self._preserves(original, replacements[ref], exact=exact)
                    for ref, original in retained.items()
                )
            ):
                raise ScopeRequestDenied(
                    "scope request retry did not preserve obligations"
                )
        return requests


CONTEXT_REQUEST_INSTRUCTION = (
    "You may optionally return context_requests (<=4, one per unique reference). "
    "Use exact keys only: reference (assigned finding fingerprint for reassessment, "
    "or exact path in this batch's diff for discovery), kind (joint or discovery), required_paths "
    "(1-8 canonical changed path strings), reason (<=512 UTF-8 bytes), plus "
    "head_ranges only when allowed. Request context for unresolved cross-file "
    "concerns; never resolve without evidence. Grants no permissions; one wave max.\n"
)
