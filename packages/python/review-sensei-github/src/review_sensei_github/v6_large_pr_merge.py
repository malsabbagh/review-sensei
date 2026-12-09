"""Large-PR (>=300-file) rename-hint pagination and bounded multi-batch merge helpers."""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.errors import ReviewInputError
from review_sensei.models import (
    FindingLifecycleRecord,
    LearningProposal,
    ReviewComment,
    ReviewResult,
)
from review_sensei.validation import DEFAULT_REVIEW_LIMITS, ReviewLimits

from .errors import (
    GitHubHTTPError,
    GitHubHTTPRateLimitError,
    GitHubResponseTooLargeError,
)
from .v6_credential_matrix import (
    CredentialKind,
    GitHubEventKind,
    RepositoryVisibility,
)
from .v6_pagination import (
    NoProgressGuard,
    PaginatedRecord,
    StabilityVerifiedPaginator,
)
from .v6_recovery_ledger import redact_secrets
from .v6_transport import DualCredentialGitHubClient

_LOGGER = logging.getLogger(__name__)
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _is_40_hex_sha(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 40
        and all(ch in _HEX_CHARS for ch in value)
    )


@dataclass(frozen=True)
class PrFileRenameHintsResult:
    """Outcome of fetching slim ``pr_files`` rename hints fenced to ``(base, head)``."""

    hints: Mapping[str, Mapping[str, Any]]
    status: Literal["verified", "ref_mismatch", "unavailable"]
    diagnostic: str | None = None


def _live_pr_refs_match(
    *,
    read_client: DualCredentialGitHubClient,
    owner: str,
    repo: str,
    pull_request: int,
    expected_base_sha: str,
    expected_head_sha: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    clock: Callable[[], float],
) -> bool:
    """Return True only when live PR base/head SHAs match expected 40-hex SHAs."""

    if not (_is_40_hex_sha(expected_base_sha) and _is_40_hex_sha(expected_head_sha)):
        return False
    resp = read_client.execute(
        "pr_metadata",
        method="GET",
        path=f"/repos/{owner}/{repo}/pulls/{pull_request}",
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
        now_epoch=clock(),
    )
    if resp.status != 200 or not isinstance(resp.body, Mapping):
        return False
    head = resp.body.get("head")
    base = resp.body.get("base")
    live_head = head.get("sha") if isinstance(head, Mapping) else None
    live_base = base.get("sha") if isinstance(base, Mapping) else None
    if not (
        isinstance(live_head, str)
        and isinstance(live_base, str)
        and _is_40_hex_sha(live_head)
        and _is_40_hex_sha(live_base)
    ):
        return False
    return (
        live_head.lower() == expected_head_sha.lower()
        and live_base.lower() == expected_base_sha.lower()
    )


def fetch_pr_file_rename_hints(
    *,
    read_client: DualCredentialGitHubClient,
    owner: str,
    repo: str,
    pull_request: int,
    expected_base_sha: str,
    expected_head_sha: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    clock: Callable[[], float],
) -> PrFileRenameHintsResult:
    """Fetch slim ``pr_files`` rename hints fenced once post-scan to ``(base, head)``."""

    if pull_request <= 0 or not (
        _is_40_hex_sha(expected_base_sha) and _is_40_hex_sha(expected_head_sha)
    ):
        return PrFileRenameHintsResult(
            hints={},
            status="unavailable",
            diagnostic="v6_pr_metadata_invalid",
        )

    def _record_extractor(body: Any) -> tuple[PaginatedRecord, ...]:
        if not isinstance(body, Sequence) or isinstance(body, (str, bytes, bytearray)):
            raise ReviewInputError(
                "expected JSON array body for pr_files page",
                diagnostic="v6_invalid_pagination_body",
            )
        records: list[PaginatedRecord] = []
        seen_in_page: set[str] = set()
        for item in body:
            if not isinstance(item, Mapping):
                raise ReviewInputError(
                    "expected mapping entries in pr_files page",
                    diagnostic="v6_invalid_pagination_body",
                )
            fname = item.get("filename")
            if not isinstance(fname, str) or fname == "":
                raise ReviewInputError(
                    "pr_files entry missing non-empty filename",
                    diagnostic="v6_invalid_pagination_body",
                )
            if fname in seen_in_page:
                raise ReviewInputError(
                    "duplicate filename in pr_files page",
                    diagnostic="v6_invalid_pagination_body",
                )
            seen_in_page.add(fname)
            try:
                encoded_name = fname.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ReviewInputError(
                    "pr_files filename is not valid UTF-8",
                    diagnostic="v6_invalid_pagination_body",
                ) from exc
            rec_id = hashlib.sha256(encoded_name).hexdigest()
            slim: dict[str, Any] = {
                "filename": fname,
                "status": item.get("status"),
            }
            prev = item.get("previous_filename")
            if isinstance(prev, str) and prev:
                slim["previous_filename"] = prev
            records.append(PaginatedRecord.from_payload(rec_id, slim))
        return tuple(records)

    try:
        page_res = StabilityVerifiedPaginator(read_client).scan_rest(
            endpoint_id="pr_files",
            path=f"/repos/{owner}/{repo}/pulls/{pull_request}/files?per_page=100",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            progress_guard=NoProgressGuard(
                operation_id=f"v6:pr_files:{pull_request}:{expected_head_sha[:12].lower()}",
                max_stall_steps=1,
            ),
            record_extractor=_record_extractor,
            phase_name="pr_files_scan",
            now_epoch=clock(),
        )
        # Single post-scan fence avoids spending an extra pr_metadata request pre-scan.
        refs_ok = _live_pr_refs_match(
            read_client=read_client,
            owner=owner,
            repo=repo,
            pull_request=pull_request,
            expected_base_sha=expected_base_sha,
            expected_head_sha=expected_head_sha,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            clock=clock,
        )
    except GitHubHTTPRateLimitError:
        raise
    except (GitHubResponseTooLargeError, GitHubHTTPError, ReviewInputError) as exc:
        raw_diag = getattr(exc, "diagnostic", None)
        safe_diag = (
            raw_diag
            if isinstance(raw_diag, str) and raw_diag.isidentifier()
            else "v6_pr_files_scan_failed"
        )
        _LOGGER.warning(
            "v6 pr_files rename hint scan unavailable (%s); falling back to tree comparison",
            redact_secrets(safe_diag),
        )
        return PrFileRenameHintsResult(
            hints={}, status="unavailable", diagnostic=safe_diag
        )

    all_fnames = [
        str(rec.payload["filename"])
        for rec in page_res.records
        if isinstance(rec.payload, Mapping) and "filename" in rec.payload
    ]
    if not refs_ok or len(set(all_fnames)) != len(page_res.records):
        _LOGGER.warning(
            "v6 pr_files rename hint scan discarded (v6_pr_files_ref_mismatch); falling back to tree comparison"
        )
        return PrFileRenameHintsResult(
            hints={},
            status="ref_mismatch",
            diagnostic="v6_pr_files_ref_mismatch",
        )

    hints: dict[str, Mapping[str, Any]] = {}
    for rec in page_res.records:
        payload = rec.payload
        fname_val = payload.get("filename") if isinstance(payload, Mapping) else None
        prev_val = (
            payload.get("previous_filename") if isinstance(payload, Mapping) else None
        )
        if (
            isinstance(payload, Mapping)
            and isinstance(fname_val, str)
            and fname_val
            and str(payload.get("status") or "") == "renamed"
            and isinstance(prev_val, str)
            and prev_val
        ):
            hints[fname_val] = payload
    return PrFileRenameHintsResult(hints=hints, status="verified", diagnostic=None)


def resolve_pr_file_edited_renames(
    *,
    read_client: DualCredentialGitHubClient,
    owner: str,
    repo: str,
    pull_request: int | None,
    expected_base_sha: str | None,
    head_sha: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    clock: Callable[[], float],
    base_blobs: Mapping[str, Any],
    head_blobs: Mapping[str, Any],
    pure_rename_pairs: Mapping[str, str],
    modified_rename_pairs: dict[str, str],
    suppressed_deleted: set[str],
    compare_files_by_path: Mapping[str, Mapping[str, Any]],
    required_paths: Collection[str] | None,
    allow_pr_files_rename_fallback: bool,
    fail_closed_on_pr_files_error: bool,
) -> Mapping[str, Mapping[str, Any]]:
    """Pair unpaired delete+add tree blobs via ``pr_files`` hints when truncated."""

    unpaired_deleted = {
        p
        for p, b in base_blobs.items()
        if p not in head_blobs
        and p not in suppressed_deleted
        and b.entry_type == "blob"
    }
    unpaired_added = {
        p
        for p, h in head_blobs.items()
        if p not in base_blobs
        and p not in pure_rename_pairs
        and p not in modified_rename_pairs
        and h.entry_type == "blob"
    }
    if not (
        allow_pr_files_rename_fallback
        and type(pull_request) is int
        and pull_request > 0
        and isinstance(expected_base_sha, str)
        and unpaired_deleted
        and unpaired_added
        and (
            required_paths is None
            or bool((unpaired_added | unpaired_deleted).intersection(required_paths))
        )
    ):
        return compare_files_by_path

    hint_res = fetch_pr_file_rename_hints(
        read_client=read_client,
        owner=owner,
        repo=repo,
        pull_request=pull_request,
        expected_base_sha=expected_base_sha,
        expected_head_sha=head_sha,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        clock=clock,
    )
    if hint_res.status == "unavailable" and fail_closed_on_pr_files_error:
        raise ReviewInputError(
            "v6 reassessment rename hints unavailable",
            diagnostic=hint_res.diagnostic or "v6_pr_files_scan_failed",
        )
    if hint_res.status == "verified" and hint_res.hints:
        effective = {**compare_files_by_path, **hint_res.hints}
        for new_p in sorted(hint_res.hints):
            prev = hint_res.hints[new_p].get("previous_filename")
            if (
                isinstance(prev, str)
                and prev in unpaired_deleted
                and new_p in unpaired_added
            ):
                modified_rename_pairs[new_p] = prev
                suppressed_deleted.add(prev)
                unpaired_deleted.remove(prev)
                unpaired_added.remove(new_p)
        return effective
    return compare_files_by_path


def utf8_prefix(text: str, max_bytes: int) -> str:
    """Return the longest valid UTF-8 prefix of ``text`` within ``max_bytes``."""

    if max_bytes <= 0 or not text:
        return ""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def bound_merged_summary(
    summaries: Sequence[str],
    *,
    max_bytes: int = DEFAULT_REVIEW_LIMITS.max_summary_bytes,
    capacity_note: str = "",
) -> str:
    """Bound merged batch summaries within a hard ``max_bytes`` UTF-8 ceiling.

    Any omission/truncation trailer is placed at the tail after ``capacity_note``.
    Downstream approval and baseline gates inspect structured fields
    (``ReviewResult.review_status``, ``persistence_status``, and ``ReviewVerdict``)
    rather than parsing summary prose.
    """

    if max_bytes <= 0:
        return ""

    clean = [s for s in summaries if s]
    note_block = f"\n\n{capacity_note}" if capacity_note else ""
    if note_block and len(note_block.encode("utf-8")) >= max_bytes:
        return utf8_prefix(capacity_note, max_bytes).rstrip()

    if not clean:
        base = "Review completed." + note_block
        if len(base.encode("utf-8")) <= max_bytes:
            return base
        return utf8_prefix(base, max_bytes).rstrip()

    if len(clean) == 1:
        single = clean[0] + note_block
        if len(single.encode("utf-8")) <= max_bytes:
            return single
    else:
        joined = "\n\n".join(clean) + note_block
        if len(joined.encode("utf-8")) <= max_bytes:
            return joined

    total = len(clean)
    kept: list[str] = []
    for candidate_summary in clean:
        candidate_kept = [*kept, candidate_summary]
        omitted = total - len(candidate_kept)
        omission_trailer = (
            f"\n\n... ({omitted} additional batch summary section(s) omitted "
            "to fit review summary budget.)"
            if omitted > 0
            else ""
        )
        candidate_text = "\n\n".join(candidate_kept) + note_block + omission_trailer
        if len(candidate_text.encode("utf-8")) <= max_bytes:
            kept = candidate_kept
        else:
            break
    if kept:
        omitted = total - len(kept)
        omission_trailer = (
            f"\n\n... ({omitted} additional batch summary section(s) omitted "
            "to fit review summary budget.)"
            if omitted > 0
            else ""
        )
        return "\n\n".join(kept) + note_block + omission_trailer

    trailer = (
        "\n\n... (summary truncated to fit review summary budget.)"
        if total == 1
        else f"\n\n... (first summary truncated; {total - 1} additional batch summary section(s) omitted "
        "to fit review summary budget.)"
    )
    reserved = len((note_block + trailer).encode("utf-8"))
    head = utf8_prefix(clean[0], max(0, max_bytes - reserved)).rstrip()
    if head:
        return utf8_prefix(head + note_block + trailer, max_bytes).rstrip()
    tail_fallback = f"{capacity_note}{trailer}" if capacity_note else trailer.lstrip()
    return utf8_prefix(tail_fallback, max_bytes).rstrip()


@dataclass(frozen=True)
class BoundedMergeSelection:
    """Bounded, deterministically ordered per-batch merge artifacts."""

    summaries: tuple[str, ...]
    all_complete: bool
    merged_comments: tuple[ReviewComment, ...]
    kept_decision_candidates: tuple[Mapping[str, Any], ...]
    all_decision_candidates: tuple[Mapping[str, Any], ...]
    merged_lifecycles: tuple[FindingLifecycleRecord, ...]
    kept_proposals: tuple[LearningProposal, ...]
    proposals_omitted: int
    omitted_blocking: bool
    omitted_needs_human: bool


def _comment_tier(
    comment: ReviewComment,
    dp_cand: Mapping[str, Any] | None,
    entry_is_v2: bool,
) -> int:
    is_v2_disproven = bool(
        entry_is_v2
        and isinstance(dp_cand, Mapping)
        and dp_cand.get("settlement") == "disproven_verified"
    )
    is_settled_v2_optional = bool(
        entry_is_v2
        and isinstance(dp_cand, Mapping)
        and not comment.blocks_approval
        and not comment.needs_human
        and comment.blocking is not None
        and dp_cand.get("optional_by_policy") is True
        and dp_cand.get("reason") in {"optional_abstention", "optional_supported"}
    )
    if comment.blocks_approval and not is_v2_disproven:
        return 0
    if comment.needs_human or (
        entry_is_v2 and not is_settled_v2_optional and not is_v2_disproven
    ):
        return 1
    return 2


def select_bounded_merge_entries(
    batch_results: Sequence[ReviewResult],
    *,
    limits: ReviewLimits,
    has_unsupported: bool,
) -> BoundedMergeSelection:
    """Deduplicate, prioritize, and bound comments, lifecycles, and proposals."""

    seen_keys: set[tuple[str, int | None, str, str]] = set()
    deduped_entries: list[tuple[ReviewComment, Mapping[str, Any] | None, bool]] = []
    seen_proposals: set[tuple[str, str, tuple[str, ...]]] = set()
    merged_proposals: list[LearningProposal] = []
    seen_lifecycles: set[str] = set()
    merged_lifecycles: list[FindingLifecycleRecord] = []
    summaries: list[str] = []
    all_complete = not has_unsupported

    for res in batch_results:
        if res.review_status != "complete":
            all_complete = False
        trimmed_summary = res.summary.strip()
        if trimmed_summary:
            summaries.append(trimmed_summary)
        dp_candidates: list[object] | None = None
        batch_is_v2 = False
        if isinstance(res.decision_pass, Mapping):
            batch_is_v2 = res.decision_pass.get("schema_version") == "2.0"
            raw_dp_candidates = res.decision_pass.get("candidates")
            if batch_is_v2:
                if (
                    not isinstance(raw_dp_candidates, list)
                    or len(raw_dp_candidates) != len(res.comments)
                    or not all(isinstance(item, Mapping) for item in raw_dp_candidates)
                ):
                    raise ReviewInputError(
                        "v2 batch decision_pass candidates do not match batch comments",
                        diagnostic="v6_batch_decision_inventory_conflict",
                    )
                dp_candidates = raw_dp_candidates
            elif isinstance(raw_dp_candidates, list) and len(raw_dp_candidates) == len(
                res.comments
            ):
                if any(not isinstance(item, Mapping) for item in raw_dp_candidates):
                    _LOGGER.warning(
                        "v6 legacy decision_pass candidate shape invalid (v6_legacy_decision_candidate_invalid)"
                    )
                else:
                    dp_candidates = raw_dp_candidates
        for idx, comment in enumerate(res.comments):
            key = (comment.path, comment.line, comment.side, comment.body.strip())
            if key not in seen_keys:
                seen_keys.add(key)
                cand: Mapping[str, Any] | None = None
                if dp_candidates is not None:
                    raw_cand = dp_candidates[idx]
                    if isinstance(raw_cand, Mapping):
                        cand = raw_cand
                deduped_entries.append((comment, cand, batch_is_v2))
        for proposal in res.learning_proposals:
            prop_key = (proposal.title.strip(), proposal.rule.strip(), proposal.scope)
            if prop_key not in seen_proposals:
                seen_proposals.add(prop_key)
                merged_proposals.append(proposal)
        for lifecycle in res.finding_lifecycles:
            if lifecycle.fingerprint not in seen_lifecycles:
                seen_lifecycles.add(lifecycle.fingerprint)
                merged_lifecycles.append(lifecycle)

    max_comments = limits.max_comments
    omitted_blocking = False
    omitted_needs_human = False
    selected_idx_set: set[int] = set(range(len(deduped_entries)))
    if len(deduped_entries) <= max_comments:
        selected_entries = deduped_entries
    else:
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        tier_of = [
            _comment_tier(c, cand, entry_is_v2)
            for c, cand, entry_is_v2 in deduped_entries
        ]
        ranked = sorted(
            range(len(deduped_entries)),
            key=lambda idx: (
                tier_of[idx],
                sev_order.get(
                    (deduped_entries[idx][0].severity or "").strip().lower(), 4
                ),
                idx,
            ),
        )
        selected_idx_set = set(ranked[:max_comments])
        selected_entries = [
            deduped_entries[i]
            for i in range(len(deduped_entries))
            if i in selected_idx_set
        ]
        omitted_blocking = any(
            tier_of[i] == 0
            for i in range(len(deduped_entries))
            if i not in selected_idx_set
        )
        omitted_needs_human = any(
            tier_of[i] == 1
            for i in range(len(deduped_entries))
            if i not in selected_idx_set
        )

    merged_comments = tuple(c for c, _, _ in selected_entries)
    kept_decision_candidates = tuple(
        cand for _, cand, _ in selected_entries if cand is not None
    )
    all_decision_candidates = tuple(
        cand for _, cand, _ in deduped_entries if cand is not None
    )

    selected_fps = {
        finding_lifecycle_for_comment(c).fingerprint for c in merged_comments
    }
    if len(deduped_entries) > len(selected_entries):
        omitted_only_fps = {
            finding_lifecycle_for_comment(deduped_entries[i][0]).fingerprint
            for i in range(len(deduped_entries))
            if i not in selected_idx_set
        } - selected_fps
        merged_lifecycles = [
            lc for lc in merged_lifecycles if lc.fingerprint not in omitted_only_fps
        ]
    if len(merged_lifecycles) > max_comments:
        # Retain published comment lifecycles ahead of extra carried-over entries.
        primary_lcs = [lc for lc in merged_lifecycles if lc.fingerprint in selected_fps]
        carryover_lcs = [
            lc for lc in merged_lifecycles if lc.fingerprint not in selected_fps
        ]
        merged_lifecycles = [*primary_lcs, *carryover_lcs][:max_comments]

    max_props = limits.max_learning_proposals
    max_prop_bytes = limits.max_learning_proposal_bytes
    max_props_total = limits.max_learning_proposals_total_bytes
    kept_proposals: list[LearningProposal] = []
    props_bytes = 2
    for proposal in merged_proposals:
        if len(kept_proposals) >= max_props:
            break
        encoded_size = len(
            json.dumps(
                proposal.to_dict(),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        )
        sep = 1 if kept_proposals else 0
        # Skip an oversized proposal without blocking subsequent smaller proposals;
        # stop admission once max_props or max_props_total is reached.
        if encoded_size > max_prop_bytes:
            continue
        if props_bytes + sep + encoded_size > max_props_total:
            break
        kept_proposals.append(proposal)
        props_bytes += sep + encoded_size

    return BoundedMergeSelection(
        summaries=tuple(summaries),
        all_complete=all_complete,
        merged_comments=merged_comments,
        kept_decision_candidates=kept_decision_candidates,
        all_decision_candidates=all_decision_candidates,
        merged_lifecycles=tuple(merged_lifecycles),
        kept_proposals=tuple(kept_proposals),
        proposals_omitted=len(merged_proposals) - len(kept_proposals),
        omitted_blocking=omitted_blocking,
        omitted_needs_human=omitted_needs_human,
    )
