"""Pure, deterministic primary diff planner for whole-change batch partitioning.

Planner roles across ``review_sensei``:
- ``review_sensei.primary_diff_planner`` (this module, internal core API):
  Deterministically splits verified per-file unified diffs into hunk/sub-hunk
  units, groups source/test pairs, subdivides oversized hunks losslessly,
  discovers rename aliases, tracks explicit uncovered hunk gaps, and packs
  units into prompt-budgeted batches with stable IDs and strict 1x coverage.
  Contains zero GitHub I/O, PR ledger, or approval policy logic, so local and
  hosted callers share one primary diff partitioner.
- ``review_sensei.planning.plan_work``:
  Schedules work inside an already-bounded batch or reassessment step when
  unified ``budgeted_discovery`` applies.
- ``review_sensei.planning.plan_change``:
  Serves the existing CLI and legacy large-change chunking path.
- ``review_sensei.review_decision``:
  Execution-time Decision API and verification use the same atomic planner
  with live provider wire-byte budgets and their own evidence boundaries.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .budgets import MIN_PROMPT_BYTES
from .diff import DiffFileRecord, DiffHunk, analyze_diff, analyze_materialized_file_diff
from .errors import EvidenceBudgetExhausted, ReviewInputError, ReviewSenseiError
from .evidence import EvidenceSnapshot, HunkFragment
from .hunk_subdivision import subdivide_hunk
from .request_packing import plan_atomic_batches
from .validation import (
    DEFAULT_REVIEW_LIMITS,
    DEFAULT_TOTAL_WORK_BUDGET,
    validate_repository_path,
)

# The raw-diff cap matches the built-in prompt floor. A lower default would
# split a batch whose measured prompt still fits. Callers may pass a tighter cap.
DEFAULT_PRIMARY_BATCH_MAX_BYTES = MIN_PROMPT_BYTES
DEFAULT_PRIMARY_BATCH_MAX_FILES = 50
DEFAULT_PRIMARY_BATCH_MAX_HUNKS = 200


@dataclass(frozen=True)
class PrimaryDiffUnit:
    """Single hunk or subdivided sub-hunk unit ready for prompt-budgeted batching."""

    file_path: str
    hunk_id: str
    parent_hunk_id: str
    sub_hunk_index: int
    sub_hunk_count: int
    header: str
    hunk_body: str
    patch_text: str
    is_fragment: bool
    group_key: tuple[str, str, int, str, int, int]
    fragment: HunkFragment | None = None


@dataclass(frozen=True)
class UncoveredHunkRange:
    """Explicit unreviewable hunk or sub-hunk range that exceeded admission limits."""

    hunk_id: str
    parent_hunk_id: str
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Return compact JSON-compatible representation of this uncovered range."""

        return {
            "hunk_id": self.hunk_id,
            "parent_hunk_id": self.parent_hunk_id,
            "old_start": self.old_start,
            "old_count": self.old_count,
            "new_start": self.new_start,
            "new_count": self.new_count,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class PrimaryFileCoverageGap:
    """Per-file parent hunk IDs and uncovered ranges when admission leaves gaps."""

    parent_hunk_ids: tuple[str, ...]
    unsupported_hunks: tuple[UncoveredHunkRange, ...]


@dataclass(frozen=True)
class PlannedDiffBatch:
    """One deterministic, prompt-budgeted batch covering exact primary hunk IDs.

    ``prompt_bytes`` reflects the caller-supplied ``measure_prompt_fn`` at pack
    time; hosts that enrich per-batch instructions after seeing all batches
    finalize the post-pack byte count separately.
    """

    batch_id: str
    diff_text: str
    diff_sha256: str
    prompt_bytes: int
    paths: tuple[str, ...]
    primary_hunk_ids: tuple[str, ...]
    parent_hunk_ids: tuple[str, ...]
    alias_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class PrimaryDiffPlan:
    """Complete pure diff partition produced by ``plan_primary_diff``."""

    units: tuple[PrimaryDiffUnit, ...]
    batches: tuple[PlannedDiffBatch, ...]
    sub_hunks_by_parent: dict[str, tuple[str, ...]]
    unsupported_by_path: dict[str, PrimaryFileCoverageGap]
    all_expected_hunk_ids: tuple[str, ...]


def compute_hunk_id(path: str, hunk: DiffHunk) -> str:
    """Return deterministic stable identifier for one unified diff hunk."""

    payload = json.dumps(
        {
            "path": path,
            "index": hunk.index,
            "old_start": hunk.old_start,
            "old_count": hunk.old_count,
            "new_start": hunk.new_start,
            "new_count": hunk.new_count,
            "text": hunk.text,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()[:16]
    return (
        f"{path}#h{hunk.index}:"
        f"{hunk.old_start},{hunk.old_count}+{hunk.new_start},{hunk.new_count}:{digest}"
    )


def file_group_identity(path: str) -> tuple[str, str, int]:
    """Return ``(parent_dir, normalized_stem, is_test)`` for source/test pairing."""

    p = Path(path)
    parent = p.parent.as_posix()
    if parent == ".":
        parent = ""
    stem = p.stem
    is_test = 0
    if stem.startswith("test_") and len(stem) > 5:
        stem = stem[5:]
        is_test = 1
    elif stem.endswith("_test") and len(stem) > 5:
        stem = stem[:-5]
        is_test = 1
    elif stem.endswith(".test") and len(stem) > 5:
        stem = stem[:-5]
        is_test = 1
    elif stem.endswith(".spec") and len(stem) > 5:
        stem = stem[:-5]
        is_test = 1
    return parent, stem, is_test


_PACKAGE_SPLIT_FAMILIES: tuple[tuple[frozenset[str], frozenset[str]], ...] = (
    (frozenset({"__init__.py"}), frozenset({".py"})),
    (
        frozenset(
            {"index.ts", "index.tsx", "index.js", "index.jsx", "index.mjs", "index.cjs"}
        ),
        frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}),
    ),
    (frozenset({"mod.rs"}), frozenset({".rs"})),
)


def _split_family_for_entry(filename: str) -> frozenset[str] | None:
    for entry_names, extensions in _PACKAGE_SPLIT_FAMILIES:
        if filename in entry_names:
            return extensions
    return None


def detect_module_package_splits(paths: Sequence[str]) -> dict[str, tuple[str, str]]:
    """Map `<dir>/<name>.<ext>` and `<dir>/<name>/*` to `(dir, name)` when split."""

    path_set = {path for path in paths if isinstance(path, str) and path}
    split_packages: dict[tuple[str, str], frozenset[str]] = {}
    for path in sorted(path_set):
        p = Path(path)
        extensions = _split_family_for_entry(p.name)
        if extensions is None:
            continue
        pkg_dir = p.parent
        pkg_name = pkg_dir.name
        if not pkg_name:
            continue
        parent_dir = pkg_dir.parent.as_posix()
        if parent_dir == ".":
            parent_dir = ""
        for ext in sorted(extensions):
            monolith = (
                f"{parent_dir}/{pkg_name}{ext}" if parent_dir else f"{pkg_name}{ext}"
            )
            if monolith in path_set:
                key = (parent_dir, pkg_name)
                split_packages[key] = split_packages.get(key, frozenset()) | extensions

    if not split_packages:
        return {}

    mapping: dict[str, tuple[str, str]] = {}
    for path in sorted(path_set):
        p = Path(path)
        parent = p.parent.as_posix()
        if parent == ".":
            parent = ""
        monolith_key = (parent, p.stem)
        if monolith_key in split_packages and p.suffix in split_packages[monolith_key]:
            mapping[path] = monolith_key
            continue
        if parent:
            pkg_parent = p.parent.parent.as_posix()
            if pkg_parent == ".":
                pkg_parent = ""
            pkg_key = (pkg_parent, p.parent.name)
            if pkg_key in split_packages and p.suffix in split_packages[pkg_key]:
                mapping[path] = pkg_key
    return mapping


def build_group_keys(paths: Sequence[str]) -> dict[str, tuple[str, str, int]]:
    """Pair source + test files and cluster same-directory modules deterministically."""

    split_clusters = detect_module_package_splits(paths)
    source_dirs_by_stem: dict[str, str] = {}
    identities: dict[str, tuple[str, str, int]] = {}
    for path in sorted(set(paths)):
        parent, stem, is_test = file_group_identity(path)
        if is_test == 0 and path in split_clusters:
            parent, stem = split_clusters[path]
        identities[path] = (parent, stem, is_test)
        if is_test == 0 and stem not in source_dirs_by_stem:
            source_dirs_by_stem[stem] = parent

    group_keys: dict[str, tuple[str, str, int]] = {}
    for path, (parent, stem, is_test) in identities.items():
        cluster_dir = source_dirs_by_stem.get(stem, parent) if is_test else parent
        group_keys[path] = (cluster_dir, stem, is_test)
    return group_keys


def impact_diff_paths(raw: bytes) -> set[str]:
    """Inventory every name in a pinned NUL-delimited Git diff.

    Disabling rename detection at the source preserves both endpoints and
    avoids turning a similarity heuristic into a required coverage decision.
    """
    if not raw:
        return set()
    if not raw.endswith(b"\0"):
        raise ValueError("truncated diff inventory")
    names = raw[:-1].split(b"\0")
    if len(names) > DEFAULT_TOTAL_WORK_BUDGET.max_total_files:
        raise EvidenceBudgetExhausted("diff file inventory over budget")
    paths = {
        validate_repository_path(name.decode("utf-8"), allow_glob_chars=True)
        for name in names
    }
    if len(paths) != len(names):
        raise ValueError("duplicate diff path")
    return paths


def split_and_group_diff_units(
    text_diffs: Sequence[str],
    *,
    snapshot: EvidenceSnapshot | None = None,
    batch_max_bytes: int = DEFAULT_PRIMARY_BATCH_MAX_BYTES,
    batch_max_hunks: int = DEFAULT_PRIMARY_BATCH_MAX_HUNKS,
    prompt_ceiling_bytes: int,
    measure_prompt_fn: Callable[[str], int],
) -> tuple[
    list[PrimaryDiffUnit],
    dict[str, tuple[str, ...]],
    dict[str, PrimaryFileCoverageGap],
]:
    """Split file diffs into bounded hunk/sub-hunk units and attach grouping keys."""

    del batch_max_hunks
    resolved_snapshot = snapshot if snapshot is not None else EvidenceSnapshot()

    parsed_records: list[DiffFileRecord] = []
    for file_diff_text in text_diffs:
        analysis = analyze_materialized_file_diff(file_diff_text)
        parsed_records.extend(analysis.file_records)

    all_paths = [rec.canonical_path or rec.old_path or "" for rec in parsed_records]
    group_map = build_group_keys(all_paths)

    units: list[PrimaryDiffUnit] = []
    sub_hunks_by_parent: dict[str, tuple[str, ...]] = {}
    unsupported_by_path: dict[str, PrimaryFileCoverageGap] = {}

    def fits(patch: str) -> bool:
        return (
            len(patch.encode("utf-8"))
            <= min(batch_max_bytes, DEFAULT_REVIEW_LIMITS.max_diff_bytes)
            and measure_prompt_fn(patch) <= prompt_ceiling_bytes
        )

    for rec in parsed_records:
        file_key = rec.canonical_path or rec.old_path or ""
        cluster_dir, stem, is_test = group_map.get(file_key, ("", file_key, 0))

        if not rec.hunks:
            if fits(rec.text):
                synthetic_id = (
                    f"{file_key}#h0:0,0+0,0:"
                    f"{hashlib.sha256(rec.text.encode('utf-8')).hexdigest()[:16]}"
                )
                units.append(
                    PrimaryDiffUnit(
                        file_path=file_key,
                        hunk_id=synthetic_id,
                        parent_hunk_id=synthetic_id,
                        sub_hunk_index=0,
                        sub_hunk_count=1,
                        header=rec.header,
                        hunk_body="",
                        patch_text=rec.text,
                        is_fragment=False,
                        group_key=(cluster_dir, stem, is_test, file_key, 0, 0),
                    )
                )
                sub_hunks_by_parent[synthetic_id] = (synthetic_id,)
            else:
                unsupported_by_path[file_key] = PrimaryFileCoverageGap((), ())
            continue

        parent_ids: list[str] = []
        gaps: list[UncoveredHunkRange] = []
        for hunk in rec.hunks:
            parent_hunk_id = compute_hunk_id(file_key, hunk)
            parent_ids.append(parent_hunk_id)
            hunk_body = hunk.text if hunk.text.endswith("\n") else f"{hunk.text}\n"
            single_hunk_diff = f"{rec.header}{hunk_body}"
            if fits(single_hunk_diff):
                units.append(
                    PrimaryDiffUnit(
                        file_path=file_key,
                        hunk_id=parent_hunk_id,
                        parent_hunk_id=parent_hunk_id,
                        sub_hunk_index=0,
                        sub_hunk_count=1,
                        header=rec.header,
                        hunk_body=hunk_body,
                        patch_text=single_hunk_diff,
                        is_fragment=False,
                        group_key=(cluster_dir, stem, is_test, file_key, hunk.index, 0),
                    )
                )
                sub_hunks_by_parent[parent_hunk_id] = (parent_hunk_id,)
                continue

            unadmitted: dict[str, str] = {}
            parts = subdivide_hunk(
                rec,
                hunk,
                resolved_snapshot,
                admit=lambda part: fits(part.patch),
                unadmitted_reasons=unadmitted,
            )
            part_ids: list[str] = []
            for part_idx, part in enumerate(parts):
                sub_id = f"{parent_hunk_id}#s{part_idx}"
                if unadmitted and (reason := unadmitted.get(part.evidence_id)):
                    # subdivide_hunk verifies the exact partition and its old/new cursors.
                    assert part.analysis is not None
                    piece = part.analysis.hunk_records[0]
                    gaps.append(
                        UncoveredHunkRange(
                            hunk_id=sub_id,
                            parent_hunk_id=parent_hunk_id,
                            old_start=piece.old_start,
                            old_count=piece.old_count,
                            new_start=piece.new_start,
                            new_count=piece.new_count,
                            reason=reason,
                        )
                    )
                    continue
                part_ids.append(sub_id)
                units.append(
                    PrimaryDiffUnit(
                        file_path=file_key,
                        hunk_id=sub_id,
                        parent_hunk_id=parent_hunk_id,
                        sub_hunk_index=part_idx,
                        sub_hunk_count=len(parts),
                        header=rec.header,
                        hunk_body=part.patch,
                        patch_text=part.patch,
                        is_fragment=True,
                        fragment=part.fragment,
                        group_key=(
                            cluster_dir,
                            stem,
                            is_test,
                            file_key,
                            hunk.index,
                            part_idx,
                        ),
                    )
                )
            # Only a complete partition can stand in for its parent during verification.
            if not unadmitted:
                sub_hunks_by_parent[parent_hunk_id] = tuple(part_ids)
        if gaps:
            unsupported_by_path[file_key] = PrimaryFileCoverageGap(
                parent_hunk_ids=tuple(parent_ids),
                unsupported_hunks=tuple(gaps),
            )

    units.sort(key=lambda u: u.group_key)
    return units, sub_hunks_by_parent, unsupported_by_path


def render_batch_diff_text(batch_units: Sequence[PrimaryDiffUnit]) -> str:
    """Render grouped units cleanly, combining non-fragment hunks of the same file."""

    chunks: list[str] = []
    idx = 0
    while idx < len(batch_units):
        unit = batch_units[idx]
        if unit.is_fragment or not unit.hunk_body:
            chunks.append(unit.patch_text)
            idx += 1
            continue
        chunks.append(unit.header)
        chunks.append(unit.hunk_body)
        j = idx + 1
        while (
            j < len(batch_units)
            and not batch_units[j].is_fragment
            and batch_units[j].file_path == unit.file_path
            and batch_units[j].header == unit.header
            and batch_units[j].hunk_body
        ):
            chunks.append(batch_units[j].hunk_body)
            j += 1
        idx = j
    return "".join(chunks)


def pack_units_into_batches(
    units: Sequence[PrimaryDiffUnit],
    *,
    batch_max_bytes: int = DEFAULT_PRIMARY_BATCH_MAX_BYTES,
    batch_max_files: int = DEFAULT_PRIMARY_BATCH_MAX_FILES,
    batch_max_hunks: int = DEFAULT_PRIMARY_BATCH_MAX_HUNKS,
    prompt_ceiling_bytes: int,
    measure_prompt_fn: Callable[[str], int],
    measure_input_fn: Callable[[str], int] | None = None,
) -> tuple[PlannedDiffBatch, ...]:
    """Pack grouped units into prompt-budgeted batches with strict 1x hunk coverage."""

    if not units:
        return ()

    planned: list[PlannedDiffBatch] = []
    measure_input = measure_input_fn or measure_prompt_fn

    def _flush(cur_units: tuple[PrimaryDiffUnit, ...]) -> None:
        batch_idx = len(planned)
        diff_text = render_batch_diff_text(cur_units)
        prompt_bytes = measure_prompt_fn(diff_text)
        diff_sha = hashlib.sha256(diff_text.encode("utf-8")).hexdigest()
        paths = tuple(dict.fromkeys(u.file_path for u in cur_units))
        path_set = set(paths)
        alias_list: list[str] = []
        try:
            batch_analysis = analyze_diff(diff_text)
        except ReviewSenseiError:
            batch_analysis = None
        if batch_analysis is not None:
            for old_path, new_path in batch_analysis.renamed_paths:
                if new_path in path_set and old_path and old_path not in path_set:
                    alias_list.append(old_path)
        alias_paths = tuple(dict.fromkeys(alias_list))
        primary_hunk_ids = tuple(u.hunk_id for u in cur_units)
        parent_hunk_ids = tuple(dict.fromkeys(u.parent_hunk_id for u in cur_units))
        planned.append(
            PlannedDiffBatch(
                batch_id=f"batch-{batch_idx:03d}-{diff_sha[:12]}",
                diff_text=diff_text,
                diff_sha256=diff_sha,
                prompt_bytes=prompt_bytes,
                paths=paths,
                primary_hunk_ids=primary_hunk_ids,
                parent_hunk_ids=parent_hunk_ids,
                alias_paths=alias_paths,
            )
        )

    def admit(group: tuple[PrimaryDiffUnit, ...]) -> tuple[bool | None, str | None]:
        # Keep a fragment's tail separate from the next unrelated source/test group.
        if len(group) > 1 and (
            (
                group[-2].is_fragment
                and group[-2].group_key[:2] != group[-1].group_key[:2]
            )
            or len({u.file_path for u in group}) > batch_max_files
            or len(group) > batch_max_hunks
        ):
            return None, "group_boundary"
        diff = render_batch_diff_text(group)
        if (
            len(diff.encode("utf-8")) > batch_max_bytes
            or measure_input(diff) > prompt_ceiling_bytes
        ):
            return None, "v6_batch_partition_invalid"
        return True, None

    for group, admitted, reason in plan_atomic_batches(units, admit, live_budget=False):
        if admitted is None:
            raise ReviewInputError(
                "primary diff unit exceeds its admission limit", diagnostic=reason
            )
        _flush(group)

    # Assert strict partition invariant: every expected unit appears in exactly one batch.
    seen_ids: list[str] = []
    for batch in planned:
        seen_ids.extend(batch.primary_hunk_ids)
    expected_ids = [u.hunk_id for u in units]
    if len(seen_ids) != len(expected_ids) or set(seen_ids) != set(expected_ids):
        raise ReviewInputError(
            "planned batches failed strict 1x primary hunk partition invariant",
            diagnostic="v6_batch_partition_invalid",
        )
    return tuple(planned)


def plan_primary_diff(
    text_diffs: Sequence[str],
    *,
    snapshot: EvidenceSnapshot | None = None,
    batch_max_bytes: int = DEFAULT_PRIMARY_BATCH_MAX_BYTES,
    batch_max_files: int = DEFAULT_PRIMARY_BATCH_MAX_FILES,
    batch_max_hunks: int = DEFAULT_PRIMARY_BATCH_MAX_HUNKS,
    prompt_ceiling_bytes: int,
    measure_prompt_fn: Callable[[str], int],
    measure_input_fn: Callable[[str], int] | None = None,
) -> PrimaryDiffPlan:
    """Split, group, subdivide, and pack verified per-file diffs into batches."""

    units, sub_hunks_by_parent, unsupported_by_path = split_and_group_diff_units(
        text_diffs,
        snapshot=snapshot,
        batch_max_bytes=batch_max_bytes,
        batch_max_hunks=batch_max_hunks,
        prompt_ceiling_bytes=prompt_ceiling_bytes,
        measure_prompt_fn=measure_input_fn or measure_prompt_fn,
    )
    batches = pack_units_into_batches(
        units,
        batch_max_bytes=batch_max_bytes,
        batch_max_files=batch_max_files,
        batch_max_hunks=batch_max_hunks,
        prompt_ceiling_bytes=prompt_ceiling_bytes,
        measure_prompt_fn=measure_prompt_fn,
        measure_input_fn=measure_input_fn,
    )
    return PrimaryDiffPlan(
        units=tuple(units),
        batches=batches,
        sub_hunks_by_parent=sub_hunks_by_parent,
        unsupported_by_path=unsupported_by_path,
        all_expected_hunk_ids=tuple(u.hunk_id for u in units),
    )
