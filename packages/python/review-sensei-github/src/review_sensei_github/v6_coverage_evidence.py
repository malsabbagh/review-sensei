"""Build and restore file/hunk coverage from authenticated v6 review evidence.

Batch counts, file names, and finding counts are not proof that a hunk was
reviewed. A manifest is attached only from the changed-file inventory and the
hunk ids a completed batch actually accounted for.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from typing import Any

from review_sensei.coverage import CoverageManifest, FileCoverage, HunkCoverage
from review_sensei.errors import ReviewInputError

from .v6_recovery_ledger import (
    BatchOutputRecord,
    BatchPlanRecord,
    batch_output_has_complete_analysis_coverage,
    canonical_sha256,
    record_to_dict,
)

_WHOLE_FILE_REASONS = {
    "binary_blob": ("unsupported", "binary"),
    "file_exceeds_review_limit": ("unsupported", "too-large-file"),
    "blob_response_too_large": ("unsupported", "too-large-file"),
    "hunk_exceeds_review_limit": ("unsupported", "too-large-hunk"),
    "single-line-oversized": ("unsupported", "too-large-hunk"),
}


def build_authenticated_coverage_manifest(
    *,
    inventory: Sequence[Mapping[str, Any]],
    reviewed_unit_ids: Collection[str],
    sub_hunks_by_parent: Mapping[str, Sequence[str]] | None = None,
    non_text_changes: Sequence[Mapping[str, Any]] = (),
    batch_parent_hunk_ids: Sequence[str] | None = None,
) -> CoverageManifest | None:
    """Reconcile every inventory hunk, including split fragments, to a manifest.

    A parent hunk is reviewed only when every fragment recorded for it is in
    ``reviewed_unit_ids``. A parent that was not split is reviewed only when
    its own id is in that set. Gaps and unproven text stay unreviewed.

    Compare inventory ids number hunks across the whole diff. Batch parent ids
    number each file from its own first hunk. When ``batch_parent_hunk_ids``
    lists those per-file parents in file order, a file whose inventory and
    parent lists are the same length is proven in that batch id space. A
    different length is left on the inventory ids.
    """

    inventory = _inventory_in_batch_hunk_space(inventory, batch_parent_hunk_ids)
    if not inventory:
        return None
    reviewed = {unit for unit in reviewed_unit_ids if isinstance(unit, str) and unit}
    fragments = sub_hunks_by_parent or {}
    gap_ids, gap_parents = _gap_ids(inventory, non_text_changes)
    files: list[FileCoverage] = []
    hunks: list[HunkCoverage] = []
    paths: list[str] = []
    for entry in inventory:
        if not isinstance(entry, Mapping):
            return None
        path = entry.get("path")
        if not isinstance(path, str) or not path or path in paths:
            return None
        paths.append(path)
        file_entry, file_hunks = _coverage_for_entry(
            entry,
            reviewed=reviewed,
            fragments=fragments,
            gap_ids=gap_ids,
            gap_parents=gap_parents,
        )
        files.append(file_entry)
        hunks.extend(file_hunks)
    return CoverageManifest(
        files=tuple(files),
        hunks=tuple(hunks),
        enumeration_complete=True,
        enumerated_paths=tuple(paths),
    )


def restore_coverage_from_authenticated_records(
    *,
    file_inventory: Sequence[Mapping[str, Any]],
    inventory_sha256: str,
    plans: Sequence[BatchPlanRecord],
    outputs: Sequence[BatchOutputRecord],
    sub_hunks_by_parent: Mapping[str, Sequence[str]] | None = None,
) -> CoverageManifest | None:
    """Rebuild coverage when saved batch records prove this inventory.

    Returns ``None`` when the inventory digest, plan, or batch proof does not
    authenticate the review. A missing batch output, or a batch that omitted a
    hunk, still produces a manifest, and those hunks stay unreviewed. That
    manifest names the gap. It does not mark the missing hunks reviewed, so
    media confirmation cannot approve while any text hunk is unproven. Split
    fragments can be proven only when ``sub_hunks_by_parent`` is supplied;
    otherwise the parent stays unreviewed and approval stays withheld.
    """

    if len(plans) != 1 or not isinstance(inventory_sha256, str):
        return None
    plan = plans[0]
    if plan.inventory_sha256 != inventory_sha256:
        return None
    try:
        inventory_rows = tuple(dict(row) for row in file_inventory)
    except (TypeError, ValueError):
        return None
    if canonical_sha256(inventory_rows) != inventory_sha256:
        return None
    plan_sha = canonical_sha256(record_to_dict(plan))
    proven_by_batch: dict[str, tuple[str, ...]] = {}
    for output in outputs:
        if output.plan_sha256 != plan_sha or output.operation_id != plan.operation_id:
            continue
        if not batch_output_has_complete_analysis_coverage(output):
            continue
        expected = _batch_hunk_ids(plan, output.batch_id)
        if expected is None:
            return None
        proven = tuple(output.hunk_ids_reviewed)
        if len(set(proven)) != len(proven) or not set(proven).issubset(expected):
            return None
        previous = proven_by_batch.get(output.batch_id)
        if previous is not None and previous != proven:
            return None
        proven_by_batch[output.batch_id] = proven
    if not proven_by_batch:
        return None
    reviewed: list[str] = []
    for batch_id, proven in proven_by_batch.items():
        del batch_id
        reviewed.extend(proven)
    try:
        parent_ids: list[str] = []
        for batch in plan.batches:
            if not isinstance(batch, Mapping):
                continue
            for hunk_id in _id_sequence(batch.get("parent_hunk_ids")):
                if hunk_id not in parent_ids:
                    parent_ids.append(hunk_id)
        return build_authenticated_coverage_manifest(
            inventory=inventory_rows,
            reviewed_unit_ids=reviewed,
            sub_hunks_by_parent=sub_hunks_by_parent,
            non_text_changes=plan.non_text_changes,
            batch_parent_hunk_ids=parent_ids,
        )
    except ReviewInputError:
        return None


def _id_sequence(raw: object) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        raise ReviewInputError("invalid coverage hunk id sequence")
    items: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item:
            raise ReviewInputError("invalid coverage hunk id entry")
        items.append(item)
    return tuple(items)


def _inventory_in_batch_hunk_space(
    inventory: Sequence[Mapping[str, Any]],
    batch_parent_hunk_ids: Sequence[str] | None,
) -> Sequence[Mapping[str, Any]]:
    """Return inventory whose text hunk ids use the batch parent id space.

    Replacement is per file and only when the two lists have the same length.
    """

    if not batch_parent_hunk_ids:
        return inventory
    parents_by_path: dict[str, list[str]] = {}
    for hunk_id in batch_parent_hunk_ids:
        if not isinstance(hunk_id, str) or "#h" not in hunk_id:
            raise ReviewInputError("invalid batch parent hunk id")
        path = hunk_id.rpartition("#h")[0]
        if not path:
            raise ReviewInputError("invalid batch parent hunk id")
        bucket = parents_by_path.setdefault(path, [])
        if hunk_id not in bucket:
            bucket.append(hunk_id)
    if not parents_by_path:
        return inventory
    aligned: list[Mapping[str, Any]] = []
    for entry in inventory:
        if not isinstance(entry, Mapping):
            aligned.append(entry)
            continue
        entry_path = entry.get("path")
        current = _id_sequence(entry.get("hunk_ids"))
        parents = (
            parents_by_path.get(entry_path) if isinstance(entry_path, str) else None
        )
        if (
            parents
            and current
            and len(current) == len(parents)
            and current != tuple(parents)
        ):
            updated = dict(entry)
            updated["hunk_ids"] = list(parents)
            aligned.append(updated)
        else:
            aligned.append(entry)
    return tuple(aligned)


def _batch_hunk_ids(plan: BatchPlanRecord, batch_id: str) -> set[str] | None:
    matches = [
        batch
        for batch in plan.batches
        if isinstance(batch, Mapping) and batch.get("batch_id") == batch_id
    ]
    if len(matches) != 1:
        return None
    raw = matches[0].get("primary_hunk_ids")
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        return None
    if (
        not raw
        or any(not isinstance(item, str) or not item for item in raw)
        or len(set(raw)) != len(raw)
    ):
        return None
    return set(raw)


def _gap_ids(
    inventory: Sequence[Mapping[str, Any]],
    non_text_changes: Sequence[Mapping[str, Any]],
) -> tuple[set[str], set[str]]:
    ids: set[str] = set()
    parents: set[str] = set()
    for group in (inventory, non_text_changes):
        for entry in group:
            if not isinstance(entry, Mapping):
                continue
            raw = entry.get("unsupported_hunks")
            if not isinstance(raw, Sequence) or isinstance(
                raw, (str, bytes, bytearray)
            ):
                continue
            for gap in raw:
                if not isinstance(gap, Mapping):
                    continue
                hunk_id = gap.get("hunk_id")
                parent = gap.get("parent_hunk_id")
                if isinstance(hunk_id, str) and hunk_id:
                    ids.add(hunk_id)
                if isinstance(parent, str) and parent:
                    parents.add(parent)
    return ids, parents


def _parent_proven(
    parent: str,
    *,
    reviewed: set[str],
    fragments: Mapping[str, Sequence[str]],
    gap_ids: set[str],
    gap_parents: set[str],
) -> bool:
    if parent in gap_parents or parent in gap_ids:
        return False
    if parent in fragments:
        pieces = fragments[parent]
        if not isinstance(pieces, Sequence) or isinstance(
            pieces, (str, bytes, bytearray)
        ):
            return False
        if not pieces or any(not isinstance(unit, str) or not unit for unit in pieces):
            return False
        if any(unit in gap_ids for unit in pieces):
            return False
        return all(unit in reviewed for unit in pieces)
    return parent in reviewed


def _coverage_for_entry(
    entry: Mapping[str, Any],
    *,
    reviewed: set[str],
    fragments: Mapping[str, Sequence[str]],
    gap_ids: set[str],
    gap_parents: set[str],
) -> tuple[FileCoverage, list[HunkCoverage]]:
    path = entry["path"]
    assert isinstance(path, str)
    disposition_value = entry.get("disposition", entry.get("status"))
    disposition = disposition_value if isinstance(disposition_value, str) else ""
    reason_value = entry.get("reason")
    raw_reason = reason_value if isinstance(reason_value, str) else ""
    hunk_ids = list(_id_sequence(entry.get("hunk_ids")))
    if disposition == "binary" or raw_reason == "binary_blob":
        return FileCoverage(path, "unsupported", "binary"), []
    if disposition == "rename_only":
        return FileCoverage(path, "reviewed", "renamed"), []
    if disposition == "unsupported" and not hunk_ids:
        outcome, reason = _WHOLE_FILE_REASONS.get(
            raw_reason, ("unsupported", "no-review-stage")
        )
        return FileCoverage(path, outcome, reason), []

    hunks: list[HunkCoverage] = []
    states: list[str] = []
    for index, parent in enumerate(hunk_ids, start=1):
        if _parent_proven(
            parent,
            reviewed=reviewed,
            fragments=fragments,
            gap_ids=gap_ids,
            gap_parents=gap_parents,
        ):
            hunks.append(HunkCoverage(index, path, "reviewed"))
            states.append("reviewed")
            continue
        outcome, reason = _unreviewed_hunk(
            raw_reason,
            parent,
            gap_ids=gap_ids,
            gap_parents=gap_parents,
        )
        hunks.append(HunkCoverage(index, path, outcome, reason))
        states.append(reason)
    if not hunk_ids:
        return FileCoverage(path, "unsupported", "no-review-stage"), []
    if all(state == "reviewed" for state in states):
        return FileCoverage(path, "reviewed"), hunks
    if any(state == "incomplete-enumeration" for state in states):
        return FileCoverage(path, "partially-reviewed", "incomplete-enumeration"), hunks
    if all(state == "too-large-file" for state in states):
        return FileCoverage(path, "unsupported", "too-large-file"), hunks
    if any(state == "reviewed" for state in states):
        return FileCoverage(path, "partially-reviewed", "too-large-hunk"), hunks
    return FileCoverage(path, "unsupported", "too-large-hunk"), hunks


def _unreviewed_hunk(
    raw_reason: str,
    parent: str,
    *,
    gap_ids: set[str],
    gap_parents: set[str],
) -> tuple[str, str]:
    if (
        parent in gap_parents
        or parent in gap_ids
        or raw_reason in {"hunk_exceeds_review_limit", "single-line-oversized"}
    ):
        return "unsupported", "too-large-hunk"
    if raw_reason in {"file_exceeds_review_limit", "blob_response_too_large"}:
        return "unsupported", "too-large-file"
    return "partially-reviewed", "incomplete-enumeration"
