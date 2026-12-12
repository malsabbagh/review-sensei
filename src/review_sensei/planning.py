"""Deterministic large-change planning with separate total-work budgets.

Per-request ``ReviewLimits`` stay fail-closed.  This module adds aggregate
ceilings so a change can be partitioned into bounded chunks without raising
those per-request limits or silently truncating work.

Planner roles across ``review_sensei``:
- ``review_sensei.primary_diff_planner``: partitions a whole verified diff into
  prompt-budgeted primary batches with stable IDs and uncovered-range tracking.
- ``plan_work`` (this module): schedules work inside an already-bounded batch or
  reassessment pass when unified ``budgeted_discovery`` applies.
- ``plan_change`` (this module): serves the existing CLI and legacy
  large-change chunking path.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Callable, Mapping, Sequence

from .budgets import EffectiveWorkBudget
from .context import PromptContextOverflow
from .coverage import (
    COVERAGE_OUTCOMES,
    CoverageManifest,
    FileCoverage,
    HunkCoverage,
    _validate_reason,
)
from .dependencies import lockfile_kind
from .diff import DiffAnalysis, DiffFileRecord, DiffHunk, analyze_diff
from .errors import ReviewInputError
from .evidence import (
    EvidenceBundle,
    EvidenceRecord,
    EvidenceSnapshot,
    evidence_digest,
    evidence_order,
)
from .request_packing import RequestHeld, pack_primary
from .validation import (
    DEFAULT_REVIEW_LIMITS,
    DEFAULT_TOTAL_WORK_BUDGET,
    TOTAL_WORK_MAX_CHUNKS_CEILING,
    ReviewLimits,
    TotalWorkBudget,
    utf8_size,
    validate_bounded_text,
    validate_repository_path,
)

if TYPE_CHECKING:
    from .providers.base import ReviewProvider


@dataclass(frozen=True)
class WorkRequirement:
    identity: str
    evidence_ids: tuple[str, ...]
    hunk_indexes: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        validate_bounded_text(
            self.identity, 4096, label="work requirement identity", allow_empty=False
        )
        if (
            not isinstance(self.evidence_ids, tuple)
            or not 1 <= len(self.evidence_ids) <= 64
        ):
            raise ReviewInputError("work requirement evidence is invalid")
        if any(
            not isinstance(item, str)
            or len(item) != 64
            or any(c not in "0123456789abcdef" for c in item)
            for item in self.evidence_ids
        ):
            raise ReviewInputError("work requirement evidence identity is invalid")
        if len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise ReviewInputError("work requirement evidence is duplicated")
        if (
            not isinstance(self.hunk_indexes, tuple)
            or len(self.hunk_indexes) > DEFAULT_TOTAL_WORK_BUDGET.max_total_hunks
            or any(
                isinstance(index, bool) or not isinstance(index, int) or index < 1
                for index in self.hunk_indexes
            )
        ):
            raise ReviewInputError("work requirement hunk identity is invalid")
        if len(set(self.hunk_indexes)) != len(self.hunk_indexes):
            raise ReviewInputError("work requirement hunk identities are duplicated")


@dataclass(frozen=True)
class WorkBatch:
    mode: str
    requirements: tuple[WorkRequirement, ...]
    records: tuple[EvidenceRecord, ...]

    def __post_init__(self) -> None:
        if (
            self.mode not in {"discovery", "reassessment"}
            or not isinstance(self.requirements, tuple)
            or not isinstance(self.records, tuple)
            or not self.requirements
        ):
            raise ReviewInputError("work batch is invalid")
        if any(
            not isinstance(item, WorkRequirement) for item in self.requirements
        ) or any(not isinstance(item, EvidenceRecord) for item in self.records):
            raise ReviewInputError("work batch types are invalid")
        if len(set(self.requirement_ids)) != len(self.requirements) or len(
            set(self.evidence_ids)
        ) != len(self.records):
            raise ReviewInputError("work batch identities conflict")
        if {key for item in self.requirements for key in item.evidence_ids} != set(
            self.evidence_ids
        ) or len({record.snapshot for record in self.records}) != 1:
            raise ReviewInputError("work batch evidence identity is invalid")

    @property
    def requirement_ids(self) -> tuple[str, ...]:
        return tuple(item.identity for item in self.requirements)

    @property
    def evidence_ids(self) -> tuple[str, ...]:
        return tuple(record.evidence_id for record in self.records)

    @property
    def paths(self) -> tuple[str, ...]:
        return tuple(sorted({record.path for record in self.records}))

    @property
    def hunk_indexes(self) -> tuple[int, ...]:
        return tuple(
            sorted({index for item in self.requirements for index in item.hunk_indexes})
        )

    @property
    def diff_context(self) -> str:
        if self.mode == "reassessment":
            return "\n".join(
                f"path={record.path}\n{record.patch}" for record in self.records
            )
        return "".join(record.diff for record in self.records)

    @property
    def batch_id(self) -> str:
        return evidence_digest(
            {
                "domain": "reviewsensei:work-batch:v1",
                "mode": self.mode,
                "requirements": self.requirement_ids,
                "evidence": self.evidence_ids,
                "hunks": self.hunk_indexes,
            }
        )


@dataclass(frozen=True)
class HunkLineRange:
    """Line span of one rejected diff hunk or canonical hunk segment."""

    path: str
    hunk_index: int
    old_start: int
    old_end: int
    new_start: int
    new_end: int

    def format_compact(self) -> str:
        return (
            f"{self.path} hunk #{self.hunk_index} "
            f"(-{self.old_start}..{self.old_end}/+{self.new_start}..{self.new_end})"
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "hunk_index": self.hunk_index,
            "old_start": self.old_start,
            "old_end": self.old_end,
            "new_start": self.new_start,
            "new_end": self.new_end,
        }


@dataclass(frozen=True)
class PromptOverflowDetail:
    """Structured prompt-admission failure telemetry for one requirement."""

    requirement_identity: str
    reason: str
    prompt_ceiling_bytes: int | None = None
    rendered_prompt_bytes: int | None = None
    over_budget_bytes: int | None = None
    mandatory_doc_bytes: int | None = None
    mandatory_doc_paths: tuple[str, ...] = ()
    evidence_bytes: int | None = None
    framing_bytes: int | None = None
    clamped_by_legacy_48k: bool = False
    rejected_paths: tuple[str, ...] = ()
    hunk_indexes: tuple[int, ...] = ()
    hunk_ranges: tuple[HunkLineRange, ...] = ()
    subdivision_stop_reason: str | None = None
    wire_bytes: int | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "requirement_identity": self.requirement_identity,
            "reason": self.reason,
            "prompt_ceiling_bytes": self.prompt_ceiling_bytes,
            "rendered_prompt_bytes": self.rendered_prompt_bytes,
            **({"wire_bytes": self.wire_bytes} if self.wire_bytes is not None else {}),
            "over_budget_bytes": self.over_budget_bytes,
            "mandatory_doc_bytes": self.mandatory_doc_bytes,
            "mandatory_doc_paths": list(self.mandatory_doc_paths),
            "evidence_bytes": self.evidence_bytes,
            "framing_bytes": self.framing_bytes,
            "clamped_by_legacy_48k": self.clamped_by_legacy_48k,
            "rejected_paths": list(self.rejected_paths),
            "hunk_indexes": list(self.hunk_indexes),
            "hunk_ranges": [item.to_dict() for item in self.hunk_ranges],
            "subdivision_stop_reason": self.subdivision_stop_reason,
        }


def _hunk_line_ranges_for_records(
    records: Sequence[EvidenceRecord],
) -> tuple[HunkLineRange, ...]:
    ranges: list[HunkLineRange] = []
    for rec in records:
        if rec.analysis is None:
            continue
        for hunk in rec.analysis.hunk_records:
            hunk_idx = (
                rec.fragment.source_hunk_index
                if rec.fragment is not None
                else hunk.index
            )
            old_end = hunk.old_start + max(0, hunk.old_count - 1)
            new_end = hunk.new_start + max(0, hunk.new_count - 1)
            ranges.append(
                HunkLineRange(
                    path=rec.path,
                    hunk_index=hunk_idx,
                    old_start=hunk.old_start,
                    old_end=old_end,
                    new_start=hunk.new_start,
                    new_end=new_end,
                )
            )
    return tuple(ranges)


@dataclass(frozen=True)
class ReviewWorkPlan:
    mode: str
    bundle: EvidenceBundle
    requirements: tuple[WorkRequirement, ...]
    batches: tuple[WorkBatch, ...]
    unprocessed: tuple[tuple[str, str], ...]
    authority_digest: str = ""
    budget_digest: str = ""
    unprocessed_diagnostics: tuple[PromptOverflowDetail, ...] = ()

    def __post_init__(self) -> None:
        if self.mode not in {"discovery", "reassessment"} or not isinstance(
            self.bundle, EvidenceBundle
        ):
            raise ReviewInputError("work plan is invalid")
        if (
            not isinstance(self.requirements, tuple)
            or len(self.requirements) > DEFAULT_TOTAL_WORK_BUDGET.max_total_hunks
            or any(not isinstance(item, WorkRequirement) for item in self.requirements)
        ):
            raise ReviewInputError("work plan requirements are invalid")
        expected = {item.identity: item for item in self.requirements}
        evidence = self.bundle.by_id()
        assigned: list[str] = []
        for batch in self.batches:
            if (
                batch.mode != self.mode
                or any(
                    expected.get(item.identity) != item for item in batch.requirements
                )
                or any(
                    evidence.get(record.evidence_id) != record
                    for record in batch.records
                )
            ):
                raise ReviewInputError("work plan batches are invalid")
            assigned.extend(batch.requirement_ids)
        assigned.extend(identity for identity, _ in self.unprocessed)
        if (
            len(expected) != len(self.requirements)
            or len(set(assigned)) != len(assigned)
            or set(assigned) != set(expected)
        ):
            raise ReviewInputError(
                "work plan does not account for every requirement exactly once"
            )

    @property
    def plan_id(self) -> str:
        return evidence_digest(
            {
                "domain": "reviewsensei:work-plan:v1",
                "mode": self.mode,
                "evidence": self.bundle.digest,
                "requirements": [
                    (item.identity, item.evidence_ids, item.hunk_indexes)
                    for item in self.requirements
                ],
                "batches": [batch.batch_id for batch in self.batches],
                "unprocessed": self.unprocessed,
                "authority": self.authority_digest,
                "budgets": self.budget_digest,
            }
        )


def plan_work(
    mode: str,
    bundle: EvidenceBundle,
    requirements: Sequence[WorkRequirement],
    *,
    budgets: EffectiveWorkBudget,
    render: Callable[[WorkBatch], object],
    max_batches: int = 8,
    correction: str = "",
    provider: ReviewProvider | None = None,
    window: int | None = None,
    authority_digest: str = "",
    subdivision_stop_reasons: Mapping[str, str] | None = None,
) -> ReviewWorkPlan:
    """Pack both modes with one deterministic, rendered-request admission loop.

    Each requirement is atomic: discovery may supply exhaustive hunk requirements;
    reassessment must supply complete file groups. Missing work stays represented.
    """
    from .models import ProviderRequest

    if mode not in {"discovery", "reassessment"} or not isinstance(
        bundle, EvidenceBundle
    ):
        raise ReviewInputError("work plan mode or evidence is invalid")
    if (
        isinstance(max_batches, bool)
        or not isinstance(max_batches, int)
        or not 1 <= max_batches <= TOTAL_WORK_MAX_CHUNKS_CEILING
    ):
        raise ReviewInputError("work plan batch budget is invalid")
    if budgets.resource_budget is not None:
        max_batches = min(max_batches, budgets.resource_budget.max_provider_calls)
    items = tuple(requirements)
    if any(not isinstance(item, WorkRequirement) for item in items) or len(
        {item.identity for item in items}
    ) != len(items):
        raise ReviewInputError("work requirement identities conflict")
    records = bundle.by_id()
    items = tuple(
        sorted(
            items,
            key=lambda item: (
                tuple(
                    sorted(
                        evidence_order(records[key])
                        if key in records
                        else (key, 0, 0, key)
                        for key in item.evidence_ids
                    )
                ),
                item.identity,
            ),
        )
    )
    batches: list[WorkBatch] = []
    unprocessed: list[tuple[str, str]] = []
    unprocessed_diagnostics: list[PromptOverflowDetail] = []
    current: tuple[WorkRequirement, ...] = ()
    failure_reason = "required-evidence-oversized"
    last_overflow: PromptContextOverflow | None = None
    planning_expired = False

    def batch_for(candidates: tuple[WorkRequirement, ...]) -> WorkBatch:
        ids = {key for item in candidates for key in item.evidence_ids}
        selected = tuple(
            sorted(
                (records[key] for key in ids),
                key=evidence_order,
            )
        )
        return WorkBatch(mode, candidates, selected)

    def fits(candidates: tuple[WorkRequirement, ...]) -> bool:
        nonlocal failure_reason, last_overflow, planning_expired
        last_overflow = None
        if planning_expired:
            failure_reason = "planning-deadline-exceeded"
            return False
        failure_reason = "required-evidence-oversized"
        batch = batch_for(candidates)
        if mode == "reassessment" and len(candidates) > budgets.max_findings_per_batch:
            return False
        if (
            utf8_size(batch.diff_context, label="batch evidence")
            > budgets.batch_diff_bytes
        ):
            return False
        try:
            request = render(batch)
        except ReviewInputError as exc:
            if isinstance(exc, PromptContextOverflow):
                failure_reason = "mandatory-context-and-evidence-oversized"
                last_overflow = exc
            elif exc.error_category == "mandatory_context_oversized":
                failure_reason = "mandatory-context-and-evidence-oversized"
            elif exc.error_category == "planning_deadline_exhausted":
                failure_reason = "planning-deadline-exceeded"
                planning_expired = True
            elif exc.error_category == "host_context_output_oversized":
                failure_reason = "host-context-output-oversized"
            elif exc.error_category == "host_context_diagnostics_oversized":
                failure_reason = "host-context-diagnostics-oversized"
            return False
        if not isinstance(request, ProviderRequest):
            raise ReviewInputError("work renderer must return a ProviderRequest")
        prompt = request.prompt + ("\n\n" + correction if correction else "")
        if not budgets.fits_prompt(prompt, output_tokens=request.max_output_tokens):
            return False
        if provider is not None:
            native_ceiling, _ = budgets.effective_prompt_ceiling_bytes(
                output_tokens=request.max_output_tokens
            )
            try:
                pack_primary(
                    provider,
                    replace(request, prompt=prompt),
                    window=min(native_ceiling, window)
                    if window is not None
                    else native_ceiling,
                )
            except RequestHeld:
                return False
        return True

    def _overflow_detail(
        item: WorkRequirement,
        reason: str,
        overflow: PromptContextOverflow | None,
    ) -> PromptOverflowDetail:
        item_records = tuple(
            records[key] for key in item.evidence_ids if key in records
        )
        default_ceiling, default_clamped = budgets.effective_prompt_ceiling_bytes(
            output_tokens=budgets.max_output_tokens
        )
        ceiling = (
            overflow.prompt_ceiling_bytes
            if overflow is not None and overflow.prompt_ceiling_bytes is not None
            else default_ceiling
        )
        rendered = overflow.rendered_prompt_bytes if overflow is not None else None
        over_budget = overflow.over_budget_bytes if overflow is not None else None
        if over_budget is None and rendered is not None:
            over_budget = max(0, rendered - ceiling)
        evidence_bytes = (
            overflow.evidence_bytes
            if overflow is not None and overflow.evidence_bytes is not None
            else sum(utf8_size(rec.diff, label="evidence diff") for rec in item_records)
        )
        mandatory_doc_bytes = (
            overflow.mandatory_doc_bytes if overflow is not None else None
        )
        mandatory_doc_paths = (
            overflow.mandatory_doc_paths if overflow is not None else ()
        )
        framing_bytes = overflow.framing_bytes if overflow is not None else None
        clamped = (
            overflow.clamped_by_legacy_48k if overflow is not None else default_clamped
        )
        stop_reason = None
        if subdivision_stop_reasons:
            for eid in item.evidence_ids:
                if eid in subdivision_stop_reasons:
                    stop_reason = subdivision_stop_reasons[eid]
                    break
        return PromptOverflowDetail(
            requirement_identity=item.identity,
            reason=reason,
            prompt_ceiling_bytes=ceiling,
            rendered_prompt_bytes=rendered,
            wire_bytes=overflow.wire_bytes if overflow is not None else None,
            over_budget_bytes=over_budget,
            mandatory_doc_bytes=mandatory_doc_bytes,
            mandatory_doc_paths=mandatory_doc_paths,
            evidence_bytes=evidence_bytes,
            framing_bytes=framing_bytes,
            clamped_by_legacy_48k=clamped,
            rejected_paths=tuple(dict.fromkeys(rec.path for rec in item_records)),
            hunk_indexes=item.hunk_indexes,
            hunk_ranges=_hunk_line_ranges_for_records(item_records),
            subdivision_stop_reason=stop_reason,
        )

    def flush() -> None:
        nonlocal current
        if current:
            if len(batches) < max_batches:
                batches.append(batch_for(current))
            else:
                unprocessed.extend(
                    (item.identity, "provider-call-budget") for item in current
                )
            current = ()

    for item in items:
        required = [records.get(key) for key in item.evidence_ids]
        if any(record is None for record in required) or (
            mode == "reassessment"
            and (
                not bundle.enumeration_complete
                or any(
                    record is not None and not record.complete for record in required
                )
            )
        ):
            unprocessed.append((item.identity, "required-evidence-missing"))
            continue
        if not fits((item,)):
            unprocessed.append((item.identity, failure_reason))
            if failure_reason == "mandatory-context-and-evidence-oversized":
                unprocessed_diagnostics.append(
                    _overflow_detail(item, failure_reason, last_overflow)
                )
            continue
        if current and not fits(current + (item,)):
            flush()
        current += (item,)
    flush()
    return ReviewWorkPlan(
        mode,
        bundle,
        items,
        tuple(batches),
        tuple(sorted(unprocessed)),
        authority_digest,
        budgets.digest,
        tuple(sorted(unprocessed_diagnostics, key=lambda d: d.requirement_identity)),
    )


def plan_continuation(
    previous: ReviewWorkPlan,
    bundle: EvidenceBundle,
    requirements: Sequence[WorkRequirement],
    *,
    reusable: Sequence[WorkBatch],
    budgets: EffectiveWorkBudget,
    render: Callable[[WorkBatch], object],
    correction: str = "",
    provider: ReviewProvider | None = None,
    window: int | None = None,
    deferred: dict[str, str] | None = None,
) -> ReviewWorkPlan:
    """Keep compatible receipts fixed and pack remaining work with plan_work."""
    if (
        bundle.snapshot != previous.bundle.snapshot
        or budgets.digest != previous.budget_digest
    ):
        raise ReviewInputError("continuation snapshot or budget changed")
    by_id = {item.identity: item for item in requirements}
    records = bundle.by_id()
    kept = tuple(
        batch
        for batch in reusable
        if batch in previous.batches
        and all(by_id.get(item.identity) == item for item in batch.requirements)
        and all(records.get(record.evidence_id) == record for record in batch.records)
    )
    deferred = deferred or {}
    if not set(deferred) <= set(by_id):
        raise ReviewInputError("continuation deferred identities are invalid")
    kept = tuple(
        batch for batch in kept if not set(batch.requirement_ids) & set(deferred)
    )
    assigned = {identity for batch in kept for identity in batch.requirement_ids}
    remaining = plan_work(
        previous.mode,
        bundle,
        tuple(
            item
            for item in requirements
            if item.identity not in assigned and item.identity not in deferred
        ),
        budgets=budgets,
        render=render,
        correction=correction,
        provider=provider,
        window=window,
        authority_digest=previous.authority_digest,
    )
    return ReviewWorkPlan(
        previous.mode,
        bundle,
        tuple(requirements),
        kept + remaining.batches,
        tuple(sorted((*remaining.unprocessed, *deferred.items()))),
        previous.authority_digest,
        budgets.digest,
        remaining.unprocessed_diagnostics,
    )


# Related names use the existing per-request metadata item ceiling. This is
# an admission policy, not a claim that every 64-path payload fits: the normal
# instruction/prompt limits and the durable byte-fit check still apply.
MAX_RELATED_PATHS = DEFAULT_REVIEW_LIMITS.max_metadata_items

GENERATED_SUFFIXES = (".min.js", ".min.css", ".min.map", ".map")
GENERATED_PATH_PREFIXES = ("dist/", "vendor/", "node_modules/", "generated/")


def is_generated_path(path: str) -> bool:
    """Return whether ``path`` matches the explicit generated-file policy."""

    lowered = path.lower()
    if any(lowered.endswith(suffix) for suffix in GENERATED_SUFFIXES):
        return True
    return any(
        lowered == prefix[:-1] or lowered.startswith(prefix)
        for prefix in GENERATED_PATH_PREFIXES
    )


@dataclass(frozen=True)
class ReviewChunk:
    """One per-request slice of a larger change."""

    index: int
    diff: str
    paths: tuple[str, ...]
    related_paths: tuple[str, ...] = ()
    hunk_indexes: tuple[int, ...] = ()


@dataclass(frozen=True)
class LargeChangePlan:
    """Deterministic coverage plan for one change, with optional review chunks."""

    analysis: DiffAnalysis
    coverage: CoverageManifest
    chunks: tuple[ReviewChunk, ...]
    work_budget: TotalWorkBudget = field(default_factory=TotalWorkBudget)
    orchestrated: bool = False

    @property
    def reviewable_chunks(self) -> tuple[ReviewChunk, ...]:
        return self.chunks


def _file_bytes(record: DiffFileRecord) -> int:
    return utf8_size(record.text, label="diff file")


def _fits(
    records: tuple[DiffFileRecord, ...],
    candidate: DiffFileRecord,
    *,
    limits: ReviewLimits,
) -> bool:
    combined = records + (candidate,)
    text = "".join(record.text for record in combined)
    try:
        utf8_size(text, label="chunk diff")
    except ReviewInputError:
        return False
    if len(text.encode("utf-8")) > limits.max_diff_bytes:
        return False
    if sum(record.text.count("\n") for record in combined) > limits.max_diff_lines:
        return False
    paths: set[str] = set()
    hunks = 0
    for record in combined:
        paths.update(record.coverage_paths)
        hunks += len(record.hunks)
    return len(paths) <= limits.max_diff_files and hunks <= limits.max_diff_hunks


def _hunk_record(
    file_record: DiffFileRecord,
    hunk: DiffHunk,
) -> DiffFileRecord:
    text = f"{file_record.header}{hunk.text}"
    return DiffFileRecord(
        old_path=file_record.old_path,
        new_path=file_record.new_path,
        text=text,
        header=file_record.header,
        added_lines=hunk.added_lines,
        deleted_lines=hunk.deleted_lines,
        hunks=(hunk,),
        binary=False,
    )


def _slice_record(
    file_record: DiffFileRecord,
    hunks: tuple[DiffHunk, ...],
) -> DiffFileRecord:
    text = file_record.header + "".join(hunk.text for hunk in hunks)
    added_lines: list[int] = []
    deleted_lines: list[int] = []
    for hunk in hunks:
        added_lines.extend(hunk.added_lines)
        deleted_lines.extend(hunk.deleted_lines)
    return DiffFileRecord(
        old_path=file_record.old_path,
        new_path=file_record.new_path,
        text=text,
        header=file_record.header,
        added_lines=frozenset(added_lines),
        deleted_lines=frozenset(deleted_lines),
        hunks=hunks,
        binary=False,
    )


def _classify_file(
    record: DiffFileRecord,
    *,
    analysis: DiffAnalysis,
    limits: ReviewLimits = DEFAULT_REVIEW_LIMITS,
) -> tuple[str, str | None]:
    paths = record.coverage_paths
    if record.binary or any(path in analysis.binary_paths for path in paths):
        return "unsupported", "binary"
    if not EvidenceRecord.from_diff_record(record, EvidenceSnapshot()).complete:
        return "unsupported", "incomplete-enumeration"
    if any(lockfile_kind(path) == "unsupported" for path in paths):
        return "unsupported", "lockfile-format"
    # npm lockfiles are material review input, even below a generated directory.
    # Keep the raw hunks rather than treating a derived summary as coverage.
    if any(lockfile_kind(path) == "npm" for path in paths):
        return "reviewable", None
    if any(is_generated_path(path) for path in paths):
        return "excluded-by-policy", "generated"
    # Hunkless records cannot be split further; oversized payloads fail closed here.
    # Multi-hunk files are classified as reviewable and handled by chunk packing.
    if not record.hunks and _file_bytes(record) > limits.max_diff_bytes:
        return "unsupported", "too-large-file"
    return "reviewable", None


def _related_paths(path: str, changed: tuple[str, ...]) -> tuple[str, ...]:
    parent = path.rsplit("/", 1)[0] if "/" in path else ""
    related: list[str] = []
    for candidate in changed:
        if candidate == path:
            continue
        candidate_parent = candidate.rsplit("/", 1)[0] if "/" in candidate else ""
        if candidate_parent == parent:
            related.append(candidate)
        if len(related) >= MAX_RELATED_PATHS:
            break
    return tuple(related)


def related_paths_for_change(changed_paths: Sequence[str]) -> tuple[str, ...]:
    """Return bounded same-directory siblings among the changed paths.

    Overflow truncates at ``MAX_RELATED_PATHS`` in changed-path order, matching
    the chunk helper's sibling heuristic: this is derived context, so a large
    change set narrows it instead of failing the review.

    Issue #136 C4 reuses this directory relationship as cross-file impact
    when a caller has not supplied symbol-aware related paths from #40.
    """

    if isinstance(changed_paths, (str, bytes)):
        raise ReviewInputError("changed paths must be a sequence of paths")
    changed = tuple(changed_paths)
    related: list[str] = []
    for path in changed:
        validate_repository_path(path, label="changed path")
    for path in changed:
        parent = path.rsplit("/", 1)[0] if "/" in path else ""
        for candidate in changed:
            if candidate == path:
                continue
            candidate_parent = candidate.rsplit("/", 1)[0] if "/" in candidate else ""
            if candidate_parent == parent and candidate not in related:
                related.append(candidate)
                if len(related) >= MAX_RELATED_PATHS:
                    break
        if len(related) >= MAX_RELATED_PATHS:
            break
    return tuple(related)


def _bounded_scope_manifest(
    paths: Sequence[str],
    *,
    max_paths: int = MAX_RELATED_PATHS,
    max_bytes: int = 8192,
    total_count: int | None = None,
) -> tuple[str, int]:
    """Format a deterministic path manifest capped by count and UTF-8 bytes."""
    unique = tuple(dict.fromkeys(paths))
    listed: list[str] = []
    used = 0
    for path in unique[:max_paths]:
        cost = len(path.encode("utf-8")) + (2 if listed else 0)
        if used + cost > max_bytes:
            break
        listed.append(path)
        used += cost
    total = max(len(unique), total_count if total_count is not None else len(unique))
    remaining = max(0, total - len(listed))
    manifest = ", ".join(listed)
    if remaining > 0:
        suffix = f" (+{remaining} more)" if manifest else f"(+{remaining} more)"
        if len((manifest + suffix).encode("utf-8")) <= max_bytes or not manifest:
            manifest += suffix
    return manifest, remaining


def _format_scope_label(
    prefix: str,
    index: int,
    total: int,
    items: Sequence[str],
    *,
    max_items: int = 3,
    max_bytes: int = 200,
) -> str:
    """Format a compact Markdown scope prefix for one batch or chunk summary."""
    unique: list[str] = []
    for item in items:
        if item and item not in unique:
            unique.append(item)
    shown: list[str] = []
    used = 0
    for item in unique[:max_items]:
        cost = len(item.encode("utf-8")) + (2 if shown else 0)
        if shown and used + cost > max_bytes:
            break
        shown.append(item)
        used += cost
    remaining = len(unique) - len(shown)
    scope = ", ".join(shown)
    if remaining > 0:
        scope = f"{scope}, +{remaining} more" if scope else f"+{remaining} more"
    if not scope:
        scope = "slice"
    return f"**{prefix} {index}/{total} ({scope}):**"


def _format_scoped_summary(summary: str | None, *, label: str | None) -> str | None:
    """Prefix a batch or chunk summary with its scope label cleanly."""
    if not summary:
        return None
    if not label:
        return summary
    stripped = summary.strip()
    if not stripped:
        return None
    if "\n" in stripped or stripped.startswith(("#", "-", "*", ">", "`")):
        return f"{label}\n{stripped}"
    return f"{label} {stripped}"


def _chunk_from_records(
    index: int,
    records: tuple[DiffFileRecord, ...],
    *,
    changed_paths: tuple[str, ...],
) -> ReviewChunk:
    diff = "".join(record.text for record in records)
    paths: list[str] = []
    hunk_indexes: list[int] = []
    for record in records:
        for path in record.coverage_paths:
            if path not in paths:
                paths.append(path)
        hunk_indexes.extend(hunk.index for hunk in record.hunks)
    related: list[str] = []
    for path in paths:
        for candidate in _related_paths(path, changed_paths):
            if candidate not in paths and candidate not in related:
                related.append(candidate)
            if len(related) >= MAX_RELATED_PATHS:
                break
        if len(related) >= MAX_RELATED_PATHS:
            break
    if len(related) < MAX_RELATED_PATHS:
        for candidate in changed_paths:
            if candidate not in paths and candidate not in related:
                related.append(candidate)
            if len(related) >= MAX_RELATED_PATHS:
                break
    return ReviewChunk(
        index=index,
        diff=diff,
        paths=tuple(paths),
        related_paths=tuple(related[:MAX_RELATED_PATHS]),
        hunk_indexes=tuple(hunk_indexes),
    )


def _pack_records(
    records: tuple[DiffFileRecord, ...],
    *,
    limits: ReviewLimits,
    work_budget: TotalWorkBudget,
    changed_paths: tuple[str, ...],
) -> tuple[tuple[ReviewChunk, ...], tuple[DiffFileRecord, ...], str | None]:
    """Pack reviewable records into bounded chunks.

    Returns packed chunks, records that could not be packed, and a static
    overflow reason when the total-work chunk budget is exhausted.
    """

    chunks: list[ReviewChunk] = []
    current: tuple[DiffFileRecord, ...] = ()
    overflow: list[DiffFileRecord] = []
    overflow_reason: str | None = None
    chunk_budget_exhausted = False

    def flush() -> None:
        nonlocal current, chunk_budget_exhausted, overflow_reason
        if not current:
            return
        if len(chunks) >= work_budget.max_chunks:
            overflow_reason = overflow_reason or "provider-call-budget"
            overflow.extend(current)
            current = ()
            chunk_budget_exhausted = True
            return
        chunks.append(
            _chunk_from_records(len(chunks) + 1, current, changed_paths=changed_paths)
        )
        current = ()

    for record in records:
        if chunk_budget_exhausted:
            overflow.append(record)
            continue
        pieces: tuple[DiffFileRecord, ...]
        if _fits((), record, limits=limits):
            pieces = (record,)
        elif record.hunks and not record.binary:
            pieces = tuple(_hunk_record(record, hunk) for hunk in record.hunks)
            if any(not _fits((), piece, limits=limits) for piece in pieces):
                overflow.append(record)
                continue
        else:
            overflow.append(record)
            continue
        for piece in pieces:
            if current and not _fits(current, piece, limits=limits):
                flush()
            if len(chunks) >= work_budget.max_chunks:
                overflow_reason = "provider-call-budget"
                overflow.append(piece)
                chunk_budget_exhausted = True
                break
            current = current + (piece,)
    flush()
    return tuple(chunks), tuple(overflow), overflow_reason


def _coverage_for(
    analysis: DiffAnalysis,
    *,
    file_outcomes: dict[str, tuple[str, str | None]],
    hunk_outcomes: dict[int, tuple[str, str | None]],
    limits: ReviewLimits,
) -> CoverageManifest:
    files = tuple(
        FileCoverage(path=path, outcome=outcome, reason=reason)
        for path, (outcome, reason) in sorted(file_outcomes.items())
    )
    enumerated = set(analysis.changed_paths)
    hunks: list[HunkCoverage] = []
    for hunk in analysis.hunk_records:
        path = None
        for candidate in (hunk.new_path, hunk.old_path):
            if candidate is not None and candidate in enumerated:
                path = candidate
                break
        if path is None:
            continue
        if hunk.index in hunk_outcomes:
            outcome, reason = hunk_outcomes[hunk.index]
        else:
            file_outcome = file_outcomes.get(path)
            if file_outcome is not None and file_outcome[0] != "reviewed":
                outcome, reason = file_outcome
            else:
                outcome, reason = ("unsupported", "incomplete-enumeration")
        hunks.append(
            HunkCoverage(index=hunk.index, path=path, outcome=outcome, reason=reason)
        )
    complete = analysis.enumeration_complete and enumerated == set(file_outcomes)
    if not complete:
        # Incomplete enumeration can never be reported as fully reviewed.
        pass
    return CoverageManifest(
        files=files,
        hunks=tuple(hunks),
        enumeration_complete=complete,
        enumerated_paths=analysis.changed_paths,
        limits=limits,
    )


def _reconcile_file_outcomes_from_hunks(
    analysis: DiffAnalysis,
    *,
    file_outcomes: dict[str, tuple[str, str | None]],
    hunk_outcomes: dict[int, tuple[str, str | None]],
) -> None:
    """Align file outcomes with mixed per-hunk coverage within one path."""

    for path in analysis.changed_paths:
        hunk_indexes = [
            hunk.index
            for hunk in analysis.hunk_records
            if path in (hunk.new_path, hunk.old_path)
        ]
        if not hunk_indexes:
            continue
        states = [
            hunk_outcomes.get(index, ("unsupported", "incomplete-enumeration"))[0]
            for index in hunk_indexes
        ]
        if any(state == "reviewed" for state in states) and any(
            state != "reviewed" for state in states
        ):
            reason = file_outcomes.get(path, (None, None))[1]
            file_outcomes[path] = ("partially-reviewed", reason)
        elif states and all(state == "reviewed" for state in states):
            file_outcomes[path] = ("reviewed", None)


def extract_prior_reviewed_coverage(
    analysis: DiffAnalysis,
    prior_partial: object | None,
    *,
    limits: ReviewLimits = DEFAULT_REVIEW_LIMITS,
) -> tuple[set[str], set[int]]:
    """Return validated already-reviewed file paths and hunk indexes from ``prior_partial``."""

    if prior_partial is None:
        return set(), set()
    status = getattr(prior_partial, "review_status", None)
    coverage = getattr(prior_partial, "coverage", None)
    if (
        status != "partial"
        or not isinstance(coverage, CoverageManifest)
        or not coverage.enumeration_complete
    ):
        return set(), set()
    if set(coverage.enumerated_paths) != set(analysis.changed_paths):
        raise ReviewInputError(
            "prior partial review coverage paths do not match current diff"
        )
    valid_paths = set(analysis.changed_paths)
    valid_hunks = {
        hunk.index for record in (analysis.file_records or ()) for hunk in record.hunks
    }
    reviewed_files = {
        entry.path
        for entry in coverage.files
        if entry.outcome == "reviewed" and entry.path in valid_paths
    }
    reviewed_hunks = {
        entry.index
        for entry in coverage.hunks
        if entry.outcome == "reviewed"
        and (not valid_hunks or entry.index in valid_hunks)
    }
    if not reviewed_files and not reviewed_hunks:
        return set(), set()
    has_unreviewed_reviewable = False
    for record in analysis.file_records or ():
        outcome, _reason = _classify_file(record, analysis=analysis, limits=limits)
        if outcome != "reviewable":
            continue
        paths_done = bool(record.coverage_paths) and all(
            path in reviewed_files for path in record.coverage_paths
        )
        hunks_done = all(hunk.index in reviewed_hunks for hunk in record.hunks)
        if not (paths_done and hunks_done):
            has_unreviewed_reviewable = True
            break
    if not has_unreviewed_reviewable:
        return set(), set()
    return reviewed_files, reviewed_hunks


def plan_change(
    diff: str,
    *,
    limits: ReviewLimits = DEFAULT_REVIEW_LIMITS,
    work_budget: TotalWorkBudget = DEFAULT_TOTAL_WORK_BUDGET,
    orchestrate: bool = False,
    prior_partial: object | None = None,
) -> LargeChangePlan:
    """Build a coverage plan, optionally partitioning into bounded chunks."""

    if not isinstance(work_budget, TotalWorkBudget):
        raise ReviewInputError("work budget must be a TotalWorkBudget value")
    if not isinstance(orchestrate, bool):
        raise ReviewInputError("orchestrate must be a boolean")
    if orchestrate:
        analysis = analyze_diff(
            diff,
            limits=limits,
            allow_incomplete=True,
            max_bytes=work_budget.max_total_diff_bytes,
            max_lines=work_budget.max_total_diff_lines,
            max_files=work_budget.max_total_files,
            max_hunks=work_budget.max_total_hunks,
        )
    else:
        analysis = analyze_diff(diff, limits=limits)

    prior_reviewed_files, prior_reviewed_hunks = (
        extract_prior_reviewed_coverage(analysis, prior_partial, limits=limits)
        if orchestrate
        else (set(), set())
    )

    file_outcomes: dict[str, tuple[str, str | None]] = {}
    hunk_outcomes: dict[int, tuple[str, str | None]] = {}
    reviewable: list[DiffFileRecord] = []
    records = analysis.file_records
    if not records and analysis.changed_paths:
        raise ReviewInputError("diff file records are incomplete")
    records = records or ()

    for record in records:
        outcome, reason = _classify_file(record, analysis=analysis, limits=limits)
        for path in record.coverage_paths or (
            (record.canonical_path,) if record.canonical_path else ()
        ):
            file_outcomes[path] = (
                (outcome, reason)
                if outcome != "reviewable"
                else (
                    "reviewed",
                    None,
                )
            )
        if outcome != "reviewable":
            for hunk in record.hunks:
                hunk_outcomes[hunk.index] = (outcome, reason)
            continue
        if prior_reviewed_files or prior_reviewed_hunks:
            paths_done = bool(record.coverage_paths) and all(
                path in prior_reviewed_files for path in record.coverage_paths
            )
            hunks_done = all(
                hunk.index in prior_reviewed_hunks for hunk in record.hunks
            )
            if paths_done and hunks_done:
                for hunk in record.hunks:
                    hunk_outcomes[hunk.index] = ("reviewed", None)
                continue
            remaining_hunks = tuple(
                hunk for hunk in record.hunks if hunk.index not in prior_reviewed_hunks
            )
            if record.hunks and len(remaining_hunks) < len(record.hunks):
                for hunk in record.hunks:
                    if hunk.index in prior_reviewed_hunks:
                        hunk_outcomes[hunk.index] = ("reviewed", None)
                record = _slice_record(record, remaining_hunks)
        reviewable.append(record)

    chunks: tuple[ReviewChunk, ...] = ()
    if orchestrate:
        packed, overflow, overflow_reason = _pack_records(
            tuple(reviewable),
            limits=limits,
            work_budget=work_budget,
            changed_paths=analysis.changed_paths,
        )
        chunks = packed
        packed_paths = {path for chunk in packed for path in chunk.paths}
        packed_hunks = {index for chunk in packed for index in chunk.hunk_indexes}
        overflow_paths = {path for record in overflow for path in record.coverage_paths}
        for record in overflow:
            reason = overflow_reason or (
                "too-large-hunk" if record.hunks else "too-large-file"
            )
            outcome = (
                "budget-exhausted"
                if overflow_reason == "provider-call-budget"
                else "unsupported"
            )
            for path in record.coverage_paths:
                if path in packed_paths:
                    file_outcomes[path] = ("partially-reviewed", reason)
                else:
                    file_outcomes[path] = (outcome, reason)
            for hunk in record.hunks:
                if hunk.index not in packed_hunks:
                    hunk_outcomes[hunk.index] = (outcome, reason)
        for record in reviewable:
            for path in record.coverage_paths:
                # A path can appear in both a packed chunk and an overflow
                # record when only some of its hunks fit the per-request budget.
                # Treat that as partial coverage rather than fully reviewed.
                if path in packed_paths and path not in overflow_paths:
                    file_outcomes[path] = ("reviewed", None)
            for hunk in record.hunks:
                if hunk.index in packed_hunks:
                    hunk_outcomes[hunk.index] = ("reviewed", None)
        _reconcile_file_outcomes_from_hunks(
            analysis,
            file_outcomes=file_outcomes,
            hunk_outcomes=hunk_outcomes,
        )
    else:
        if not analysis.enumeration_complete:
            if analysis.diff_bytes > limits.max_diff_bytes:
                raise ReviewInputError("diff exceeds the configured byte limit")
            if analysis.diff_lines > limits.max_diff_lines:
                raise ReviewInputError("diff exceeds the configured line limit")
            if analysis.diff_files > limits.max_diff_files:
                raise ReviewInputError("diff contains too many files")
            if analysis.diff_hunks > limits.max_diff_hunks:
                raise ReviewInputError("diff contains too many hunks")
            raise ReviewInputError("diff exceeds the configured byte limit")
        # Single-request reviews still emit coverage.  Files that fit the
        # per-request inventory are reviewed; the parser has already failed
        # closed when they would not fit.
        chunks = (
            ReviewChunk(
                index=1,
                diff=diff if diff.endswith("\n") else f"{diff}\n",
                paths=analysis.changed_paths,
                related_paths=(),
                hunk_indexes=tuple(hunk.index for hunk in analysis.hunk_records),
            ),
        )
        for hunk in analysis.hunk_records:
            hunk_path = hunk.new_path or hunk.old_path
            if hunk_path is None:
                continue
            if hunk_path not in file_outcomes:
                continue
            if file_outcomes[hunk_path][0] == "reviewed":
                hunk_outcomes[hunk.index] = ("reviewed", None)

    for path in analysis.changed_paths:
        file_outcomes.setdefault(
            path,
            (
                "budget-exhausted"
                if not analysis.enumeration_complete
                else "unsupported",
                "incomplete-enumeration",
            ),
        )

    coverage = _coverage_for(
        analysis,
        file_outcomes=file_outcomes,
        hunk_outcomes=hunk_outcomes,
        limits=limits,
    )
    return LargeChangePlan(
        analysis=analysis,
        coverage=coverage,
        chunks=chunks,
        work_budget=work_budget,
        orchestrated=orchestrate,
    )


_COVERAGE_OUTCOME_RANK = {
    "reviewed": 0,
    "excluded-by-policy": 1,
    "partially-reviewed": 2,
    "unsupported": 3,
    "budget-exhausted": 4,
}


def _worse_coverage_outcome(
    left: tuple[str, str | None],
    right: tuple[str, str | None],
) -> tuple[str, str | None]:
    left_rank = _COVERAGE_OUTCOME_RANK.get(left[0], len(_COVERAGE_OUTCOME_RANK))
    right_rank = _COVERAGE_OUTCOME_RANK.get(right[0], len(_COVERAGE_OUTCOME_RANK))
    if left_rank >= right_rank:
        return left
    return right


def merge_chunk_coverage(
    aggregate: CoverageManifest,
    chunk: CoverageManifest,
    *,
    paths: tuple[str, ...],
    hunk_indexes: tuple[int, ...],
    limits: ReviewLimits = DEFAULT_REVIEW_LIMITS,
) -> CoverageManifest:
    """Merge chunk-scoped coverage into an aggregate manifest conservatively."""

    path_set = set(paths)
    hunk_set = set(hunk_indexes)
    file_map = {entry.path: entry for entry in aggregate.files}
    for entry in chunk.files:
        if entry.path not in path_set:
            continue
        if entry.path in file_map:
            outcome, reason = _worse_coverage_outcome(
                (file_map[entry.path].outcome, file_map[entry.path].reason),
                (entry.outcome, entry.reason),
            )
            file_map[entry.path] = replace(
                file_map[entry.path], outcome=outcome, reason=reason
            )
        else:
            file_map[entry.path] = entry
    for path in aggregate.enumerated_paths:
        if path not in file_map:
            file_map[path] = FileCoverage(
                path=path,
                outcome="unsupported",
                reason="incomplete-enumeration",
            )
    files = tuple(sorted(file_map.values(), key=lambda entry: entry.path))
    hunk_map = {(entry.index, entry.path): entry for entry in aggregate.hunks}
    for chunk_hunk in chunk.hunks:
        if chunk_hunk.index not in hunk_set:
            continue
        key = (chunk_hunk.index, chunk_hunk.path)
        if key in hunk_map:
            outcome, reason = _worse_coverage_outcome(
                (hunk_map[key].outcome, hunk_map[key].reason),
                (chunk_hunk.outcome, chunk_hunk.reason),
            )
            hunk_map[key] = replace(hunk_map[key], outcome=outcome, reason=reason)
        else:
            hunk_map[key] = chunk_hunk
    hunks = tuple(sorted(hunk_map.values(), key=lambda hunk: (hunk.index, hunk.path)))
    return CoverageManifest(
        files=files,
        hunks=hunks,
        enumeration_complete=aggregate.enumeration_complete,
        enumerated_paths=aggregate.enumerated_paths,
        limits=limits,
    )


def apply_chunk_outcomes(
    coverage: CoverageManifest,
    *,
    paths: tuple[str, ...],
    hunk_indexes: tuple[int, ...],
    outcome: str,
    reason: str | None = None,
    limits: ReviewLimits = DEFAULT_REVIEW_LIMITS,
) -> CoverageManifest:
    """Return a copy of ``coverage`` with the selected files/hunks updated."""

    if outcome not in COVERAGE_OUTCOMES:
        raise ReviewInputError("coverage outcome is invalid")
    _validate_reason(reason)
    enumerated = set(coverage.enumerated_paths)
    unknown_paths = set(paths) - enumerated
    if unknown_paths:
        raise ReviewInputError("coverage paths are outside the enumerated set")
    known_hunk_indexes = {entry.index for entry in coverage.hunks}
    unknown_hunks = set(hunk_indexes) - known_hunk_indexes
    if unknown_hunks:
        raise ReviewInputError("coverage hunk indexes are outside the manifest")
    updated_paths = set(paths)
    files: list[FileCoverage] = []
    for file_entry in coverage.files:
        if file_entry.path in updated_paths:
            files.append(replace(file_entry, outcome=outcome, reason=reason))
            updated_paths.discard(file_entry.path)
        else:
            files.append(file_entry)
    for path in sorted(updated_paths):
        files.append(FileCoverage(path=path, outcome=outcome, reason=reason))
    hunks: list[HunkCoverage] = []
    for hunk_entry in coverage.hunks:
        if hunk_entry.index in hunk_indexes:
            hunks.append(replace(hunk_entry, outcome=outcome, reason=reason))
        else:
            hunks.append(hunk_entry)
    return CoverageManifest(
        files=tuple(files),
        hunks=tuple(hunks),
        enumeration_complete=coverage.enumeration_complete,
        enumerated_paths=coverage.enumerated_paths,
        limits=limits,
    )


__all__ = [
    "DEFAULT_TOTAL_WORK_BUDGET",
    "HunkLineRange",
    "LargeChangePlan",
    "PromptOverflowDetail",
    "ReviewWorkPlan",
    "WorkBatch",
    "WorkRequirement",
    "plan_work",
    "ReviewChunk",
    "TotalWorkBudget",
    "apply_chunk_outcomes",
    "is_generated_path",
    "merge_chunk_coverage",
    "plan_change",
    "related_paths_for_change",
]
