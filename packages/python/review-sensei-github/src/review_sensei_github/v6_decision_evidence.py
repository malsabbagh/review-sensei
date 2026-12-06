"""Authenticated cross-batch diff evidence verification and assembly for V6 Decision triage."""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from review_sensei.decision_provider import digest as decision_digest
from review_sensei.diff import DiffFileRecord, DiffHunk, analyze_diff
from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewComment

from .v6_recovery_ledger import canonical_sha256

_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class SplitHunkFragmentSpec:
    """Exact immutable specification of one reviewed fragment inside a split hunk."""

    fragment_id: str
    parent_hunk_id: str
    sub_hunk_index: int
    sub_hunk_count: int
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    added_lines: frozenset[int]
    deleted_lines: frozenset[int]
    hunk_text: str
    hunk_sha256: str
    patch_sha256: str
    patch_bytes: int


@dataclass(frozen=True)
class OriginalHunkEvidence:
    """Immutable inventory hunk specification (intact or partitioned into fragments)."""

    hunk_id: str
    path: str
    index: int
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    added_lines: frozenset[int]
    deleted_lines: frozenset[int]
    text: str
    sha256: str
    fragments: tuple[SplitHunkFragmentSpec, ...] = ()
    malformed_fragment_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuthenticatedFileDiffEvidence:
    """Immutable PR file diff evidence keyed by base, head, path, and ordered hunk IDs."""

    base_sha: str
    head_sha: str
    path: str
    previous_path: str | None
    disposition: str
    ordered_hunk_ids: tuple[str, ...]
    hunks_by_id: Mapping[str, OriginalHunkEvidence]
    unsupported_hunks: tuple[Mapping[str, Any], ...] = ()
    empty_diff_unit_id: str | None = None


@dataclass(frozen=True)
class AuthenticatedBatchCoverage:
    """One completed batch's authenticated coverage and exact reviewed diff payload."""

    batch_id: str
    plan_sha256: str
    base_sha: str
    head_sha: str
    primary_hunk_ids: tuple[str, ...]
    hunk_ids_reviewed: tuple[str, ...]
    diff_text: str
    complete_coverage: bool


@dataclass(frozen=True)
class AuthenticatedCandidateEvidence:
    """Verified evidence hunks for one finding, or a closed provenance failure reason."""

    candidate_id: str
    hunks: tuple[str, ...]
    evidence_sha256: str | None
    provenance_reason: str | None = None


@dataclass(frozen=True)
class _VerifiedBatchPool:
    """Authenticated reviewed hunks indexed from completed batches."""

    intact_by_id: dict[str, tuple[str, DiffHunk]]
    fragment_by_id: dict[str, tuple[str, DiffHunk, str, int]]
    failure_reason: str | None = None


def _compute_piece_sha256(text: str) -> str:
    return decision_digest(text)


def _split_fragment_parent(hunk_id: str) -> tuple[str, int] | None:
    parent, sep, raw_idx = hunk_id.rpartition("#s")
    if not sep or not parent or not raw_idx.isdigit():
        return None
    return parent, int(raw_idx)


def _hunk_path_prefix(hunk_id: str) -> str:
    base = hunk_id.rpartition("#s")[0] if "#s" in hunk_id else hunk_id
    return base.rpartition("#h")[0]


def _index_verified_batches(
    *,
    completed_batches: Sequence[AuthenticatedBatchCoverage],
    evidence_index: Mapping[str, AuthenticatedFileDiffEvidence],
    expected_plan_sha256: str,
    expected_base_sha: str,
    expected_head_sha: str,
) -> _VerifiedBatchPool:
    """Authenticate every completed batch's diff and hunk coverage against immutable specs."""
    intact_by_id: dict[str, tuple[str, DiffHunk]] = {}
    fragment_by_id: dict[str, tuple[str, DiffHunk, str, int]] = {}
    seen_batch_ids: set[str] = set()
    seen_unit_ids: set[str] = set()

    for batch in completed_batches:
        if batch.batch_id in seen_batch_ids:
            return _VerifiedBatchPool({}, {}, "duplicate_batch_coverage")
        seen_batch_ids.add(batch.batch_id)
        if not batch.complete_coverage:
            return _VerifiedBatchPool({}, {}, "batch_coverage_incomplete")
        if (
            batch.plan_sha256 != expected_plan_sha256
            or batch.base_sha != expected_base_sha
            or batch.head_sha != expected_head_sha
        ):
            return _VerifiedBatchPool({}, {}, "stale_sha_mismatch")
        if batch.hunk_ids_reviewed != batch.primary_hunk_ids:
            return _VerifiedBatchPool({}, {}, "misordered_hunk_ids")
        if not batch.diff_text:
            return _VerifiedBatchPool({}, {}, "missing_reviewed_hunk")

        parsed = analyze_diff(batch.diff_text, allow_incomplete=True)
        # Split into sections by file header so intact vs fragment patches retain exact patch bytes.
        used_record_hunks: set[tuple[int, int]] = set()
        indexed_hunks: list[tuple[int, int, DiffFileRecord, DiffHunk]] = []
        for rec_idx, rec in enumerate(parsed.file_records):
            for hunk_idx, hunk in enumerate(rec.hunks):
                indexed_hunks.append((rec_idx, hunk_idx, rec, hunk))

        for unit_id in batch.hunk_ids_reviewed:
            if unit_id in seen_unit_ids:
                return _VerifiedBatchPool({}, {}, "duplicate_reviewed_hunk")
            seen_unit_ids.add(unit_id)
            path = _hunk_path_prefix(unit_id)
            file_ev = evidence_index.get(path)
            if file_ev is None:
                return _VerifiedBatchPool({}, {}, "missing_file_inventory")
            if (
                file_ev.base_sha != expected_base_sha
                or file_ev.head_sha != expected_head_sha
            ):
                return _VerifiedBatchPool({}, {}, "stale_sha_mismatch")

            frag_info = _split_fragment_parent(unit_id)
            if frag_info is None:
                orig = file_ev.hunks_by_id.get(unit_id)
                if orig is None:
                    if file_ev.empty_diff_unit_id == unit_id:
                        expected_prefix = unit_id.rpartition(":")[2]
                        empty_matched = any(
                            not rec.hunks
                            and path in rec.coverage_paths
                            and hashlib.sha256(rec.text.encode("utf-8")).hexdigest()[
                                :16
                            ]
                            == expected_prefix
                            for rec in parsed.file_records
                        )
                        if not empty_matched:
                            return _VerifiedBatchPool({}, {}, "hunk_digest_mismatch")
                        continue
                    return _VerifiedBatchPool({}, {}, "missing_reviewed_hunk")
                matched = None
                for rec_idx, hunk_idx, rec, hunk in indexed_hunks:
                    if (rec_idx, hunk_idx) in used_record_hunks:
                        continue
                    if path not in rec.coverage_paths:
                        continue
                    if (
                        hunk.old_start == orig.old_start
                        and hunk.old_count == orig.old_count
                        and hunk.new_start == orig.new_start
                        and hunk.new_count == orig.new_count
                        and _compute_piece_sha256(hunk.text) == orig.sha256
                    ):
                        matched = (rec_idx, hunk_idx, rec, hunk)
                        break
                if matched is None:
                    return _VerifiedBatchPool({}, {}, "hunk_digest_mismatch")
                used_record_hunks.add((matched[0], matched[1]))
                intact_by_id[unit_id] = (file_ev.path, matched[3])
            else:
                parent_id, frag_idx = frag_info
                orig = file_ev.hunks_by_id.get(parent_id)
                if orig is None:
                    return _VerifiedBatchPool({}, {}, "split_hunk_parent_mismatch")
                if orig.malformed_fragment_ids:
                    return _VerifiedBatchPool({}, {}, "split_hunk_fragment_unparseable")
                if not orig.fragments:
                    return _VerifiedBatchPool({}, {}, "split_hunk_parent_mismatch")
                if not 0 <= frag_idx < len(orig.fragments):
                    return _VerifiedBatchPool({}, {}, "split_hunk_incomplete")
                spec = orig.fragments[frag_idx]
                if (
                    spec.fragment_id != unit_id
                    or spec.parent_hunk_id != parent_id
                    or spec.sub_hunk_index != frag_idx
                ):
                    return _VerifiedBatchPool({}, {}, "split_hunk_parent_mismatch")
                matched_frag = None
                for rec_idx, hunk_idx, rec, hunk in indexed_hunks:
                    if (rec_idx, hunk_idx) in used_record_hunks:
                        continue
                    if path not in rec.coverage_paths:
                        continue
                    patch_sha = hashlib.sha256(rec.text.encode("utf-8")).hexdigest()
                    patch_bytes = len(rec.text.encode("utf-8"))
                    if (
                        hunk.old_start == spec.old_start
                        and hunk.old_count == spec.old_count
                        and hunk.new_start == spec.new_start
                        and hunk.new_count == spec.new_count
                        and _compute_piece_sha256(hunk.text) == spec.hunk_sha256
                        and patch_sha == spec.patch_sha256
                        and patch_bytes == spec.patch_bytes
                    ):
                        matched_frag = (
                            rec_idx,
                            hunk_idx,
                            rec,
                            hunk,
                            patch_sha,
                            patch_bytes,
                        )
                        break
                if matched_frag is None:
                    return _VerifiedBatchPool({}, {}, "split_hunk_bytes_mismatch")
                used_record_hunks.add((matched_frag[0], matched_frag[1]))
                fragment_by_id[unit_id] = (
                    file_ev.path,
                    matched_frag[3],
                    matched_frag[4],
                    matched_frag[5],
                )

    return _VerifiedBatchPool(intact_by_id, fragment_by_id, None)


def _validate_split_hunk_partition(orig: OriginalHunkEvidence) -> str | None:
    """Verify exact parent identity, contiguous indices, ranges, and partition completeness."""
    if orig.malformed_fragment_ids:
        return "split_hunk_fragment_unparseable"
    frags = orig.fragments
    if not frags:
        return "split_hunk_incomplete"
    expected_count = frags[0].sub_hunk_count
    if expected_count <= 0 or len(frags) != expected_count:
        return "split_hunk_incomplete"
    old_offset = 0
    new_offset = 0
    for idx, frag in enumerate(frags):
        if (
            frag.parent_hunk_id != orig.hunk_id
            or frag.sub_hunk_index != idx
            or frag.sub_hunk_count != expected_count
        ):
            return "split_hunk_parent_mismatch"
        expected_old_start = orig.old_start + old_offset
        if frag.old_count == 0 and orig.old_count:
            expected_old_start -= 1
        expected_new_start = orig.new_start + new_offset
        if frag.new_count == 0 and orig.new_count:
            expected_new_start -= 1
        if (
            frag.old_start != expected_old_start
            or frag.new_start != expected_new_start
            or frag.old_count < 0
            or frag.new_count < 0
        ):
            return "split_hunk_range_mismatch"
        if (
            _compute_piece_sha256(frag.hunk_text) != frag.hunk_sha256
            or frag.patch_bytes <= 0
        ):
            return "split_hunk_bytes_mismatch"
        old_offset += frag.old_count
        new_offset += frag.new_count
    if old_offset != orig.old_count or new_offset != orig.new_count:
        return "split_hunk_range_mismatch"
    return None


def _verify_split_parent_fragments(
    orig: OriginalHunkEvidence,
    file_ev: AuthenticatedFileDiffEvidence,
    pool: _VerifiedBatchPool,
) -> tuple[list[tuple[SplitHunkFragmentSpec, str]], str | None]:
    """Verify complete, contiguous, byte-exact sibling coverage for one split parent hunk."""
    part_err = _validate_split_hunk_partition(orig)
    if part_err is not None:
        return [], part_err
    verified_list: list[tuple[SplitHunkFragmentSpec, str]] = []
    for frag in orig.fragments:
        verified_frag = pool.fragment_by_id.get(frag.fragment_id)
        if verified_frag is None:
            return [], "split_hunk_incomplete"
        v_path, v_hunk, v_patch_sha, v_patch_bytes = verified_frag
        if v_path != file_ev.path:
            return [], "path_mismatch"
        if (
            v_hunk.old_start != frag.old_start
            or v_hunk.old_count != frag.old_count
            or v_hunk.new_start != frag.new_start
            or v_hunk.new_count != frag.new_count
        ):
            return [], "split_hunk_range_mismatch"
        if (
            _compute_piece_sha256(v_hunk.text) != frag.hunk_sha256
            or v_patch_sha != frag.patch_sha256
            or v_patch_bytes != frag.patch_bytes
        ):
            return [], "split_hunk_bytes_mismatch"
        verified_list.append((frag, v_hunk.text))
    return verified_list, None


def _assemble_single_candidate(
    *,
    candidate_id: str,
    comment: ReviewComment,
    evidence_index: Mapping[str, AuthenticatedFileDiffEvidence],
    pool: _VerifiedBatchPool,
    expected_base_sha: str,
    expected_head_sha: str,
) -> AuthenticatedCandidateEvidence:
    if pool.failure_reason is not None:
        return AuthenticatedCandidateEvidence(
            candidate_id, (), None, pool.failure_reason
        )
    file_ev = evidence_index.get(comment.path)
    if file_ev is None:
        return AuthenticatedCandidateEvidence(
            candidate_id, (), None, "missing_file_inventory"
        )
    if file_ev.base_sha != expected_base_sha or file_ev.head_sha != expected_head_sha:
        return AuthenticatedCandidateEvidence(
            candidate_id, (), None, "stale_sha_mismatch"
        )
    if comment.path not in {file_ev.path, file_ev.previous_path}:
        return AuthenticatedCandidateEvidence(candidate_id, (), None, "path_mismatch")
    if file_ev.disposition != "text" or file_ev.unsupported_hunks:
        return AuthenticatedCandidateEvidence(
            candidate_id, (), None, "disposition_not_text"
        )
    if (
        not file_ev.ordered_hunk_ids
        or len(set(file_ev.ordered_hunk_ids)) != len(file_ev.ordered_hunk_ids)
        or tuple(file_ev.hunks_by_id.keys()) != file_ev.ordered_hunk_ids
    ):
        return AuthenticatedCandidateEvidence(
            candidate_id, (), None, "misordered_hunk_ids"
        )

    if comment.side == "FILE":
        assembled_texts: list[str] = []
        proof_items: list[tuple[str, str]] = []
        for hid in file_ev.ordered_hunk_ids:
            orig = file_ev.hunks_by_id[hid]
            if not orig.fragments:
                verified = pool.intact_by_id.get(hid)
                if verified is None:
                    return AuthenticatedCandidateEvidence(
                        candidate_id, (), None, "missing_reviewed_hunk"
                    )
                verified_path, verified_hunk = verified
                if verified_path != file_ev.path:
                    return AuthenticatedCandidateEvidence(
                        candidate_id, (), None, "path_mismatch"
                    )
                if (
                    verified_hunk.old_start != orig.old_start
                    or verified_hunk.old_count != orig.old_count
                    or verified_hunk.new_start != orig.new_start
                    or verified_hunk.new_count != orig.new_count
                    or _compute_piece_sha256(verified_hunk.text) != orig.sha256
                ):
                    return AuthenticatedCandidateEvidence(
                        candidate_id, (), None, "hunk_digest_mismatch"
                    )
                assembled_texts.append(verified_hunk.text)
                proof_items.append((hid, orig.sha256))
            else:
                verified_frags, split_err = _verify_split_parent_fragments(
                    orig, file_ev, pool
                )
                if split_err is not None:
                    return AuthenticatedCandidateEvidence(
                        candidate_id, (), None, split_err
                    )
                for frag, v_text in verified_frags:
                    # Keep exact verified fragments in order; never upgrade fragments to whole-hunk/whole-file.
                    assembled_texts.append(v_text)
                    proof_items.append((frag.fragment_id, frag.hunk_sha256))

        ev_digest = canonical_sha256(
            {
                "base_sha": expected_base_sha,
                "head_sha": expected_head_sha,
                "path": file_ev.path,
                "ordered_hunk_ids": list(file_ev.ordered_hunk_ids),
                "pieces": [list(item) for item in proof_items],
            }
        )
        return AuthenticatedCandidateEvidence(
            candidate_id, tuple(assembled_texts), ev_digest, None
        )

    # Inline finding (LEFT or RIGHT)
    if type(comment.line) is not int or comment.line < 1:
        return AuthenticatedCandidateEvidence(
            candidate_id, (), None, "missing_line_anchor"
        )
    is_left = comment.side == "LEFT"
    matched_pieces: list[tuple[str, str, str]] = []
    for hid in file_ev.ordered_hunk_ids:
        orig = file_ev.hunks_by_id[hid]
        if not orig.fragments:
            lines = orig.deleted_lines if is_left else orig.added_lines
            if comment.line not in lines:
                continue
            verified = pool.intact_by_id.get(hid)
            if verified is None:
                return AuthenticatedCandidateEvidence(
                    candidate_id, (), None, "missing_reviewed_hunk"
                )
            v_path, v_hunk = verified
            if (
                v_path != file_ev.path
                or v_hunk.old_start != orig.old_start
                or v_hunk.old_count != orig.old_count
                or v_hunk.new_start != orig.new_start
                or v_hunk.new_count != orig.new_count
                or _compute_piece_sha256(v_hunk.text) != orig.sha256
            ):
                return AuthenticatedCandidateEvidence(
                    candidate_id, (), None, "hunk_digest_mismatch"
                )
            matched_pieces.append((hid, v_hunk.text, orig.sha256))
        else:
            if not any(
                comment.line in (frag.deleted_lines if is_left else frag.added_lines)
                for frag in orig.fragments
            ):
                continue
            # Require complete sibling coverage & exact ranges for the split parent hunk.
            verified_frags, split_err = _verify_split_parent_fragments(
                orig, file_ev, pool
            )
            if split_err is not None:
                return AuthenticatedCandidateEvidence(candidate_id, (), None, split_err)
            for frag, v_text in verified_frags:
                lines = frag.deleted_lines if is_left else frag.added_lines
                if comment.line not in lines:
                    continue
                # Never upgrade a split fragment to whole-hunk or whole-file evidence.
                matched_pieces.append((frag.fragment_id, v_text, frag.hunk_sha256))

    if not matched_pieces:
        return AuthenticatedCandidateEvidence(
            candidate_id, (), None, "missing_line_anchor"
        )
    if len(matched_pieces) > 1:
        return AuthenticatedCandidateEvidence(
            candidate_id, (), None, "ambiguous_line_anchor"
        )
    piece_id, piece_text, piece_sha = matched_pieces[0]
    ev_digest = canonical_sha256(
        {
            "base_sha": expected_base_sha,
            "head_sha": expected_head_sha,
            "path": file_ev.path,
            "side": comment.side,
            "line": comment.line,
            "ordered_hunk_ids": list(file_ev.ordered_hunk_ids),
            "pieces": [[piece_id, piece_sha]],
        }
    )
    return AuthenticatedCandidateEvidence(candidate_id, (piece_text,), ev_digest, None)


def verify_and_assemble_candidate_evidence(
    *,
    candidates: Sequence[tuple[str, ReviewComment]],
    evidence_index: Mapping[str, AuthenticatedFileDiffEvidence],
    completed_batches: Sequence[AuthenticatedBatchCoverage],
    expected_plan_sha256: str,
    expected_base_sha: str,
    expected_head_sha: str,
) -> dict[str, AuthenticatedCandidateEvidence]:
    """Authenticate completed batch coverage and assemble exact candidate evidence."""
    pool = _index_verified_batches(
        completed_batches=completed_batches,
        evidence_index=evidence_index,
        expected_plan_sha256=expected_plan_sha256,
        expected_base_sha=expected_base_sha,
        expected_head_sha=expected_head_sha,
    )
    return {
        candidate_id: _assemble_single_candidate(
            candidate_id=candidate_id,
            comment=comment,
            evidence_index=evidence_index,
            pool=pool,
            expected_base_sha=expected_base_sha,
            expected_head_sha=expected_head_sha,
        )
        for candidate_id, comment in candidates
    }


def build_authenticated_file_evidence_index(
    *,
    base_sha: str,
    head_sha: str,
    file_records: Sequence[tuple[DiffFileRecord, tuple[str, ...]]],
    inventory: Sequence[Mapping[str, Any]],
    fragment_units: Sequence[tuple[str, str, int, int, str]],
) -> dict[str, AuthenticatedFileDiffEvidence]:
    """Construct immutable runtime file-evidence index from parsed diffs and inventory.

    ``file_records`` maps each parsed per-file ``DiffFileRecord`` to its ordered
    parent hunk IDs ``tuple[str, ...]``. ``fragment_units`` provides tuples of
    ``(fragment_id, parent_hunk_id, sub_hunk_index, sub_hunk_count, patch_text)``.
    """
    inv_by_path: dict[str, Mapping[str, Any]] = {}
    for entry in inventory:
        path = entry.get("path")
        if isinstance(path, str) and path:
            inv_by_path[path] = entry

    frags_by_parent: dict[str, list[SplitHunkFragmentSpec]] = {}
    malformed_by_parent: dict[str, list[str]] = {}
    for frag_id, parent_id, sub_idx, sub_count, patch_text in fragment_units:
        try:
            frag_analysis = analyze_diff(patch_text, allow_incomplete=True)
        except ReviewInputError as exc:
            _LOGGER.warning(
                "skipping unparseable split-hunk fragment %s for parent %s: %s",
                frag_id,
                parent_id,
                exc,
            )
            malformed_by_parent.setdefault(parent_id, []).append(frag_id)
            continue
        if (
            not frag_analysis.file_records
            or len(frag_analysis.file_records[0].hunks) != 1
        ):
            _LOGGER.warning(
                "skipping unparseable split-hunk fragment %s for parent %s",
                frag_id,
                parent_id,
            )
            malformed_by_parent.setdefault(parent_id, []).append(frag_id)
            continue
        frag_rec = frag_analysis.file_records[0]
        frag_hunk = frag_rec.hunks[0]
        frags_by_parent.setdefault(parent_id, []).append(
            SplitHunkFragmentSpec(
                fragment_id=frag_id,
                parent_hunk_id=parent_id,
                sub_hunk_index=sub_idx,
                sub_hunk_count=sub_count,
                old_start=frag_hunk.old_start,
                old_count=frag_hunk.old_count,
                new_start=frag_hunk.new_start,
                new_count=frag_hunk.new_count,
                added_lines=frag_hunk.added_lines,
                deleted_lines=frag_hunk.deleted_lines,
                hunk_text=frag_hunk.text,
                hunk_sha256=_compute_piece_sha256(frag_hunk.text),
                patch_sha256=hashlib.sha256(patch_text.encode("utf-8")).hexdigest(),
                patch_bytes=len(patch_text.encode("utf-8")),
            )
        )

    index: dict[str, AuthenticatedFileDiffEvidence] = {}
    for rec, ordered_ids in file_records:
        path = rec.canonical_path
        if not path:
            continue
        inv_entry = inv_by_path.get(path, {})
        disposition = str(inv_entry.get("disposition") or "text")
        prev_path = (
            inv_entry.get("previous_path")
            if isinstance(inv_entry.get("previous_path"), str)
            else None
        )
        raw_unsupported = inv_entry.get("unsupported_hunks") or ()
        unsupported_hunks = tuple(
            dict(item) for item in raw_unsupported if isinstance(item, Mapping)
        )
        hunks_by_id: dict[str, OriginalHunkEvidence] = {}
        for hid, hunk in zip(ordered_ids, rec.hunks, strict=True):
            raw_frags = frags_by_parent.get(hid, [])
            ordered_frags = tuple(sorted(raw_frags, key=lambda f: f.sub_hunk_index))
            hunks_by_id[hid] = OriginalHunkEvidence(
                hunk_id=hid,
                path=path,
                index=hunk.index,
                old_start=hunk.old_start,
                old_count=hunk.old_count,
                new_start=hunk.new_start,
                new_count=hunk.new_count,
                added_lines=hunk.added_lines,
                deleted_lines=hunk.deleted_lines,
                text=hunk.text,
                sha256=_compute_piece_sha256(hunk.text),
                fragments=ordered_frags,
                malformed_fragment_ids=tuple(malformed_by_parent.get(hid, ())),
            )
        empty_diff_unit_id: str | None = None
        if not rec.hunks:
            empty_diff_unit_id = (
                f"{path}#h0:0,0+0,0:"
                f"{hashlib.sha256(rec.text.encode('utf-8')).hexdigest()[:16]}"
            )
        ev = AuthenticatedFileDiffEvidence(
            base_sha=base_sha,
            head_sha=head_sha,
            path=path,
            previous_path=prev_path,
            disposition=disposition,
            ordered_hunk_ids=ordered_ids,
            hunks_by_id=hunks_by_id,
            unsupported_hunks=unsupported_hunks,
            empty_diff_unit_id=empty_diff_unit_id,
        )
        index[path] = ev
        if prev_path:
            index[prev_path] = ev
    return index
