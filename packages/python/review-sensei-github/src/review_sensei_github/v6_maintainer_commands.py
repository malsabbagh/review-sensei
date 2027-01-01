"""ReviewSensei v6 PR-resident maintainer commands, state loading, and overrides."""

from __future__ import annotations

import hashlib
import logging
import re
import time
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any

from review_sensei.diff import analyze_diff
from review_sensei.disposition import (
    AUTHORIZED_ASSOCIATIONS,
    DISPOSITION_ACTIONS,
    FINDING_ACTIONS,
    authorized_maintainer,
    parse_maintainer_command,
)
from review_sensei.errors import ReviewInputError, ReviewSenseiError
from review_sensei.human_file_review import coverage_only_binary
from review_sensei.models import DEFAULT_REVIEW_LIMITS, ReviewComment
from review_sensei.presentation import escape_markdown_text, sanitize_finding_markdown

from .review_guidance import unsupported_hunk_guidance
from .v6_coverage_evidence import restore_coverage_from_authenticated_records
from .v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    CredentialKind,
    GitHubEventKind,
    RepositoryVisibility,
)
from .v6_finding_history import (
    _reconstruct_partitioned_unresolved_record,
    paths_with_rename_sources,
)
from .v6_finding_targets import FindingTarget, FindingTargets
from .v6_pagination import NoProgressGuard, StabilityVerifiedPaginator
from .v6_recovery_ledger import (
    MAINTAINER_STATE_SCHEMA,
    AdvisoryProgressHint,
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanManifestRecord,
    BatchPlanPartRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    MaintainerStateRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    V6LedgerIntegrityError,
    V6LedgerRecord,
    WriteIntentRecord,
    _to_json_compatible,
    batch_output_has_complete_analysis_coverage,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_comment,
    format_v6_record_marker,
    record_to_dict,
    redact_secrets,
    verify_app_authored_record,
)
from .v6_remaining_review import (
    compute_plan_content_sha256,
    decision_pass_has_resumable_rows,
    reconstruct_split_batch_plan,
)
from .v6_transport import DualCredentialGitHubClient, DualCredentialResponse

_DEFAULT_APP_SLUG = "reviewsensei[bot]"
MAX_STATUS_REPLY_BYTES = 48_000
_MAX_STATUS_DISPOSITION_SUMMARIES = 20
_LOGGER = logging.getLogger(__name__)
_SHA1_40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX_16_64_RE = re.compile(r"^[0-9a-f]{16,64}$")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_ISSUE_URL_PR_RE = re.compile(
    r"^https?://(?P<host>[A-Za-z0-9.-]+(?::[0-9]+)?)(?:/api/v3)?/repos/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)/issues/(?P<pr>[1-9][0-9]*)(?:[/?#].*)?$"
)
_HTML_URL_PR_RE = re.compile(
    r"^https?://(?P<host>[A-Za-z0-9.-]+(?::[0-9]+)?)/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)/pull/(?P<pr>[1-9][0-9]*)(?:[/?#].*)?$"
)
_FINDING_DISPOSITION_ACTIONS = frozenset(FINDING_ACTIONS)
_ALL_V6_DISPOSITION_ACTIONS = frozenset(DISPOSITION_ACTIONS | {"approve-media"})


def _utc_iso(epoch_seconds: float | None = None) -> str:
    ts = time.time() if epoch_seconds is None else float(epoch_seconds)
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_epoch(timestamp: str) -> float:
    normalized = timestamp[:-1] + "+00:00" if timestamp.endswith("Z") else timestamp
    return datetime.fromisoformat(normalized).timestamp()


def _head_token_matches(
    token: str, head_sha: str, inventory_sha256: str | None
) -> bool:
    if inventory_sha256 is not None:
        return token == f"{head_sha}:{inventory_sha256}"
    return token == head_sha or token.startswith(f"{head_sha}:")


def _token_belongs_to_head(token: str, head_sha: str) -> bool:
    return token == head_sha or token.startswith(f"{head_sha}:")


def _head_binding_token(head_sha: str, inventory_sha256: str | None) -> str:
    if isinstance(inventory_sha256, str) and inventory_sha256.strip():
        return f"{head_sha}:{inventory_sha256.strip()}"
    return head_sha


@dataclass(frozen=True)
class V6MaintainerDisposition:
    """One verified App-persisted human disposition bound to an exact PR head SHA."""

    fingerprint: str
    action: str
    reason: str
    actor: str
    head_sha: str
    recorded_at: str
    finding_reference: str | None = None
    inventory_sha256: str | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.fingerprint, str)
            or _HEX_16_64_RE.fullmatch(self.fingerprint) is None
        ):
            raise ReviewInputError(
                "v6 disposition fingerprint is invalid",
                diagnostic="v6_invalid_ledger_field",
            )
        if self.action not in _ALL_V6_DISPOSITION_ACTIONS:
            raise ReviewInputError(
                f"v6 disposition action is unsupported: {self.action!r}",
                diagnostic="v6_invalid_ledger_field",
            )
        if not isinstance(self.reason, str) or not self.reason.strip():
            raise ReviewInputError(
                "v6 disposition requires a non-empty reason",
                diagnostic="v6_invalid_ledger_field",
            )
        if not isinstance(self.actor, str) or not self.actor.strip():
            raise ReviewInputError(
                "v6 disposition actor is invalid",
                diagnostic="v6_invalid_ledger_field",
            )
        if (
            not isinstance(self.head_sha, str)
            or _SHA1_40_RE.fullmatch(self.head_sha) is None
        ):
            raise ReviewInputError(
                "v6 disposition requires an exact 40-hex head_sha",
                diagnostic="v6_invalid_ledger_field",
            )
        if not isinstance(self.recorded_at, str) or not self.recorded_at.strip():
            raise ReviewInputError(
                "v6 disposition recorded_at is invalid",
                diagnostic="v6_invalid_ledger_field",
            )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "fingerprint": self.fingerprint,
            "action": self.action,
            "reason": self.reason,
            "actor": self.actor,
            "head_sha": self.head_sha,
            "recorded_at": self.recorded_at,
        }
        if self.finding_reference is not None:
            payload["finding_reference"] = self.finding_reference
        if self.inventory_sha256 is not None:
            payload["inventory_sha256"] = self.inventory_sha256
        return payload

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any],
        *,
        fallback_head_sha: str | None = None,
        fallback_actor: str | None = None,
        fallback_recorded_at: str | None = None,
    ) -> V6MaintainerDisposition | None:
        if not isinstance(raw, Mapping):
            return None
        fp = raw.get("fingerprint")
        action = raw.get("action")
        reason = raw.get("reason")
        actor = raw.get("actor") or fallback_actor
        head_sha = raw.get("head_sha") or fallback_head_sha
        recorded_at = raw.get("recorded_at") or fallback_recorded_at
        finding_ref = raw.get("finding_reference")
        inv_sha = raw.get("inventory_sha256")
        if (
            not isinstance(fp, str)
            or not isinstance(action, str)
            or not isinstance(reason, str)
            or not isinstance(actor, str)
            or not isinstance(head_sha, str)
            or not isinstance(recorded_at, str)
        ):
            return None
        try:
            return cls(
                fingerprint=fp.lower(),
                action=action,
                reason=reason,
                actor=actor,
                head_sha=head_sha,
                recorded_at=recorded_at,
                finding_reference=finding_ref if isinstance(finding_ref, str) else None,
                inventory_sha256=inv_sha if isinstance(inv_sha, str) else None,
            )
        except ReviewInputError:
            return None


@dataclass(frozen=True)
class V6MaintainerState:
    """Folded App-verified maintainer state for a PR (optionally filtered to one head)."""

    head_sha: str | None = None
    paused: bool = False
    dispositions: tuple[V6MaintainerDisposition, ...] = ()
    accepted_coverage: tuple[str, ...] = ()
    accepted_media: tuple[str, ...] = ()
    reassessed_human_fingerprints: tuple[str, ...] = ()
    reassessed_human_by_head: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    latest_record: MaintainerStateRecord | None = None
    # Transient evidence also covers earlier reviews of the same head.
    finding_targets_by_head: Mapping[str, tuple[FindingTarget, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def dispositions_for_head(
        self, head_sha: str
    ) -> tuple[V6MaintainerDisposition, ...]:
        if not isinstance(head_sha, str) or not head_sha:
            return ()
        return tuple(d for d in self.dispositions if d.head_sha == head_sha)

    def disposed_fingerprints_for_head(self, head_sha: str) -> frozenset[str]:
        return frozenset(
            d.fingerprint
            for d in self.dispositions_for_head(head_sha)
            if d.action in _FINDING_DISPOSITION_ACTIONS
        )

    def is_coverage_accepted(
        self, head_sha: str, *, inventory_sha256: str | None = None
    ) -> bool:
        if not isinstance(head_sha, str) or not head_sha:
            return False
        if any(
            _head_token_matches(token, head_sha, inventory_sha256)
            for token in self.accepted_coverage
        ):
            return True
        return any(
            d.action == "accept-coverage-uncertainty"
            and d.head_sha == head_sha
            and (inventory_sha256 is None or d.inventory_sha256 == inventory_sha256)
            for d in self.dispositions
        )

    def is_media_accepted(
        self, head_sha: str, *, inventory_sha256: str | None = None
    ) -> bool:
        if not isinstance(head_sha, str) or not head_sha:
            return False
        if any(
            _head_token_matches(token, head_sha, inventory_sha256)
            for token in self.accepted_media
        ):
            return True
        return any(
            d.action == "approve-media"
            and d.head_sha == head_sha
            and (inventory_sha256 is None or d.inventory_sha256 == inventory_sha256)
            for d in self.dispositions
        )

    def reassessed_fingerprints_for_head(self, head_sha: str) -> frozenset[str]:
        if not isinstance(head_sha, str) or not head_sha:
            return frozenset()
        if self.reassessed_human_by_head:
            return frozenset(self.reassessed_human_by_head.get(head_sha, ()))
        if self.head_sha is not None and self.head_sha != head_sha:
            return frozenset()
        return frozenset(self.reassessed_human_fingerprints)


@dataclass(frozen=True)
class V6MaintainerCommandResult:
    """Outcome of executing one v6 maintainer comment command."""

    action: str
    applied: bool
    paused: bool
    reply_body: str
    state_record: MaintainerStateRecord | None = None
    state_comment_body: str | None = None
    updated_state: V6MaintainerState | None = None
    should_trigger_review: bool = False
    should_refresh_check: bool = False
    should_recheck_approval: bool = False
    resolved_fingerprints: tuple[str, ...] = ()
    dispositions: tuple[V6MaintainerDisposition, ...] = ()
    diagnostic: str | None = None


def format_maintainer_state_comment(
    record: MaintainerStateRecord,
    *,
    summary: str | None = None,
) -> str:
    """Serialize a ``MaintainerStateRecord`` marker for durable App-authored persistence."""

    if not isinstance(record, MaintainerStateRecord):
        raise ReviewInputError(
            "format_maintainer_state_comment requires a MaintainerStateRecord",
            diagnostic="v6_invalid_ledger_field",
        )
    if isinstance(summary, str) and summary.strip():
        return f"{redact_secrets(summary.strip())}\n\n{format_v6_record_marker(record)}"
    return format_v6_record_comment(record)


def read_maintainer_surface(
    dual_client: DualCredentialGitHubClient,
    *,
    endpoint_id: str,
    path: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    now_epoch: float | None,
) -> list[Mapping[str, Any]]:
    """Read the complete PR collection before making a maintainer decision."""

    def checked_get(endpoint: str, **kwargs: Any) -> DualCredentialResponse:
        response = dual_client.execute(endpoint, **kwargs)
        if response.status != 200 or not isinstance(response.body, list):
            raise ReviewInputError(
                f"failed to read {endpoint} for v6 maintainer state",
                diagnostic="v6_maintainer_state_load_failed",
            )
        return response

    result = StabilityVerifiedPaginator(dual_client).scan_rest(
        endpoint_id=endpoint_id,
        path=path,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        progress_guard=NoProgressGuard(operation_id=path, recovery_phase=endpoint_id),
        phase_name=endpoint_id,
        now_epoch=now_epoch,
        execute_fn=checked_get,
    )
    return [record.payload for record in result.records]


def _extract_verified_records(
    comments: Sequence[Mapping[str, Any]],
    *,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
) -> list[tuple[int, int | None, V6LedgerRecord]]:
    """Extract all v6 ledger records strictly from verified App-authored comments."""

    extracted: list[tuple[int, int | None, V6LedgerRecord]] = []
    for idx, raw_item in enumerate(comments):
        payload = getattr(raw_item, "payload", raw_item)
        if not isinstance(payload, Mapping):
            continue
        body = payload.get("body")
        if not isinstance(body, str) or "<!-- reviewsensei:v6:" not in body:
            continue
        if not verify_app_authored_record(
            payload,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        ):
            # Never trust markers from human or non-App comments.
            continue
        cid = payload.get("id")
        comment_id = cid if type(cid) is int and cid > 0 else None
        try:
            markers = extract_v6_record_markers(body, strict=True)
        except ReviewInputError:
            markers = extract_v6_record_markers(body, strict=False)
        for rec in markers:
            extracted.append((idx, comment_id, rec))
    return extracted


def _accumulate_maintainer_record(
    record: MaintainerStateRecord,
    by_key: dict[tuple[str, str], V6MaintainerDisposition],
    coverage: list[str],
    media: list[str],
    reassessed: dict[str, list[str]],
) -> None:
    """Merge a legacy snapshot or incremental record into authenticated state."""

    for raw in record.dispositions:
        disposition = V6MaintainerDisposition.from_mapping(
            raw,
            fallback_head_sha=record.pr_head_sha,
            fallback_actor=record.actor,
            fallback_recorded_at=record.updated_at,
        )
        if disposition is not None:
            by_key[(disposition.fingerprint, disposition.head_sha)] = disposition
    for token in record.accepted_coverage_heads:
        if token not in coverage:
            coverage.append(token)
    for token in record.accepted_media_heads:
        if token not in media:
            media.append(token)
    if record.reassessed_human_fingerprints:
        bucket = reassessed.setdefault(record.pr_head_sha, [])
        for fingerprint in record.reassessed_human_fingerprints:
            if fingerprint not in bucket:
                bucket.append(fingerprint)


def _freeze_maintainer_state(
    *,
    by_key: Mapping[tuple[str, str], V6MaintainerDisposition],
    coverage: Sequence[str],
    media: Sequence[str],
    reassessed: Mapping[str, Sequence[str]],
    scope: str | None,
    paused: bool,
    latest_record: MaintainerStateRecord,
    finding_targets_by_head: Mapping[str, tuple[FindingTarget, ...]] | None = None,
) -> V6MaintainerState:
    if scope is not None:
        dispositions = tuple(d for d in by_key.values() if d.head_sha == scope)
        coverage = tuple(
            token for token in coverage if _token_belongs_to_head(token, scope)
        )
        media = tuple(token for token in media if _token_belongs_to_head(token, scope))
        active_reassessed = tuple(reassessed.get(scope, ()))
    else:
        dispositions = tuple(by_key.values())
        coverage = tuple(coverage)
        media = tuple(media)
        active_reassessed = ()
    return V6MaintainerState(
        head_sha=scope,
        paused=paused,
        dispositions=dispositions,
        accepted_coverage=coverage,
        accepted_media=media,
        reassessed_human_fingerprints=active_reassessed,
        reassessed_human_by_head=MappingProxyType(
            {head: tuple(fingerprints) for head, fingerprints in reassessed.items()}
        ),
        latest_record=latest_record,
        finding_targets_by_head=finding_targets_by_head or MappingProxyType({}),
    )


def _apply_maintainer_state_record(
    previous: V6MaintainerState, record: MaintainerStateRecord
) -> V6MaintainerState:
    """Apply one durable record to an already folded in-memory state."""

    if previous.head_sha is not None and previous.head_sha != record.pr_head_sha:
        raise ReviewInputError(
            "maintainer state record belongs to a different head",
            diagnostic="v6_invalid_head_sha",
        )
    by_key = {(d.fingerprint, d.head_sha): d for d in previous.dispositions}
    coverage = list(previous.accepted_coverage)
    media = list(previous.accepted_media)
    reassessed = {
        head: list(fingerprints)
        for head, fingerprints in previous.reassessed_human_by_head.items()
    }
    if previous.head_sha is not None and previous.reassessed_human_fingerprints:
        bucket = reassessed.setdefault(previous.head_sha, [])
        for fingerprint in previous.reassessed_human_fingerprints:
            if fingerprint not in bucket:
                bucket.append(fingerprint)
    _accumulate_maintainer_record(record, by_key, coverage, media, reassessed)
    return _freeze_maintainer_state(
        by_key=by_key,
        coverage=coverage,
        media=media,
        reassessed=reassessed,
        scope=previous.head_sha,
        paused=record.paused,
        latest_record=record,
        finding_targets_by_head=previous.finding_targets_by_head,
    )


def _fold_maintainer_state(
    records_with_meta: Sequence[tuple[int, int | None, V6LedgerRecord]],
    *,
    head_sha: str | None = None,
) -> V6MaintainerState:
    state_entries: list[tuple[float, int, int, MaintainerStateRecord]] = []
    for idx, comment_id, rec in records_with_meta:
        if isinstance(rec, MaintainerStateRecord):
            state_entries.append(
                (
                    _parse_iso_epoch(rec.updated_at),
                    comment_id if comment_id is not None else 0,
                    idx,
                    rec,
                )
            )
    if not state_entries:
        return V6MaintainerState(head_sha=head_sha)

    state_entries.sort(key=lambda item: (item[0], item[1], item[2]))
    # Fold all authenticated records once. A new delta never stands in for an
    # absent historical decision. Scan each comment once before freezing state.
    by_key: dict[tuple[str, str], V6MaintainerDisposition] = {}
    coverage: list[str] = []
    media: list[str] = []
    reassessed: dict[str, list[str]] = {}
    for _, _, _, rec in state_entries:
        _accumulate_maintainer_record(rec, by_key, coverage, media, reassessed)
    latest_record = state_entries[-1][3]
    return _freeze_maintainer_state(
        by_key=by_key,
        coverage=coverage,
        media=media,
        reassessed=reassessed,
        scope=head_sha,
        paused=latest_record.paused,
        latest_record=latest_record,
    )


def load_v6_maintainer_state(
    comments: Sequence[Mapping[str, Any]] | None = None,
    *,
    head_sha: str | None = None,
    include_head_history: bool = False,
    dual_client: DualCredentialGitHubClient | None = None,
    owner: str | None = None,
    repo: str | None = None,
    pull_request: int | None = None,
    event: GitHubEventKind = GitHubEventKind.ISSUE_COMMENT,
    visibility: RepositoryVisibility = RepositoryVisibility.PUBLIC,
    granted_scopes: Collection[str] = WORKFLOW_READ_ONLY_SCOPES,
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
    now_epoch: float | None = None,
) -> V6MaintainerState:
    """Fold verified maintainer records and their finding targets.

    Request the scoped head's history when preparing its first reassessment.
    """

    if head_sha is not None and _SHA1_40_RE.fullmatch(head_sha) is None:
        raise ReviewInputError(
            f"head_sha must be a 40-char lowercase hex SHA, got {head_sha!r}",
            diagnostic="v6_invalid_head_sha",
        )
    if comments is None:
        if (
            dual_client is None
            or not isinstance(owner, str)
            or not owner.strip()
            or not isinstance(repo, str)
            or not repo.strip()
            or type(pull_request) is not int
            or pull_request <= 0
        ):
            raise ReviewInputError(
                "load_v6_maintainer_state requires comments or dual_client + PR coordinates",
                diagnostic="v6_maintainer_state_load_failed",
            )
        resolved_comments: Sequence[Mapping[str, Any]] = read_maintainer_surface(
            dual_client,
            endpoint_id="pr_issue_comments",
            path=f"/repos/{owner}/{repo}/issues/{pull_request}/comments?per_page=100",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            now_epoch=now_epoch,
        )
    else:
        resolved_comments = comments

    records = _extract_verified_records(
        resolved_comments,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
    )
    state = _fold_maintainer_state(records, head_sha=head_sha)
    heads = {
        d.head_sha
        for d in state.dispositions
        if d.action in _FINDING_DISPOSITION_ACTIONS
    }
    heads.update(state.reassessed_human_by_head)
    if head_sha is not None:
        heads.intersection_update({head_sha})
        if include_head_history:
            heads.add(head_sha)
    if not heads:
        return state
    # A checkpoint has no head field. Route it through its App-authored plan before
    # the head-local reader verifies its batch and (for split plans) its parts.
    checkpoint_heads: dict[tuple[str, str], set[str]] = {}
    op_heads: dict[str, set[str]] = {}
    for _, _, rec in records:
        if (
            isinstance(rec, (BatchPlanRecord, BatchPlanManifestRecord))
            and rec.pr_head_sha in heads
        ):
            digest = (
                rec.plan_sha256
                if isinstance(rec, BatchPlanManifestRecord)
                else canonical_sha256(record_to_dict(rec))
            )
            checkpoint_heads.setdefault((rec.operation_id, digest), set()).add(
                rec.pr_head_sha
            )
            op_heads.setdefault(rec.operation_id, set()).add(rec.pr_head_sha)
        elif (
            isinstance(
                rec,
                (
                    UnresolvedResultRecord,
                    ResultManifestRecord,
                    WriteIntentRecord,
                ),
            )
            and rec.pr_head_sha in heads
        ):
            op_heads.setdefault(rec.operation_id, set()).add(rec.pr_head_sha)
    by_head: dict[str, list[tuple[int, int | None, V6LedgerRecord]]] = {
        head: [] for head in heads
    }
    for entry in records:
        rec = entry[2]
        if isinstance(
            rec, (BatchOutputRecord, BatchDispatchRecord, BatchAttemptRecord)
        ):
            for head in checkpoint_heads.get((rec.operation_id, rec.plan_sha256), ()):
                by_head[head].append(entry)
        elif isinstance(rec, WriteIntentRecord):
            target_heads = set(op_heads.get(rec.operation_id, ()))
            if rec.pr_head_sha in by_head:
                target_heads.add(rec.pr_head_sha)
            for head in target_heads:
                by_head[head].append(entry)
        elif isinstance(rec, CompletionReceiptRecord):
            for head in op_heads.get(rec.operation_id, ()):
                by_head[head].append(entry)
        elif (record_head := getattr(rec, "pr_head_sha", None)) in by_head:
            by_head[record_head].append(entry)
    coord_owner, coord_repo, coord_pr, allow_in_memory_binding = (
        _resolve_manifest_pr_coordinates(
            resolved_comments,
            owner=owner,
            repo=repo,
            pull_request=pull_request,
        )
    )
    targets_by_head = {}
    for head, entries in by_head.items():
        snapshot = _collect_ledger_snapshot(
            entries,
            head_sha=head,
            owner=coord_owner,
            repo=coord_repo,
            pull_request=coord_pr,
            allow_in_memory_binding=allow_in_memory_binding,
        )
        targets_by_head[head] = snapshot.target_history
    return replace(state, finding_targets_by_head=MappingProxyType(targets_by_head))


@dataclass(frozen=True)
class _VerifiedFinding:
    target: FindingTarget
    path: str
    line: int | None
    side: str
    blocking: bool
    needs_human: bool
    head_sha: str
    body: str


def _finding_from_mapping(
    raw: Mapping[str, Any], *, head_sha: str
) -> _VerifiedFinding | None:
    path = raw.get("path")
    body = raw.get("body")
    if not isinstance(path, str) or not path.strip():
        return None
    if not isinstance(body, str) or not body.strip():
        return None
    raw_line = raw.get("line")
    line = raw_line if type(raw_line) is int and raw_line >= 1 else None
    raw_side = raw.get("side")
    if isinstance(raw_side, str) and raw_side in {"LEFT", "RIGHT", "FILE"}:
        side = raw_side
    else:
        side = "RIGHT" if line is not None else "FILE"
    if side == "FILE":
        line = None
    elif line is None:
        side = "FILE"

    def _opt_str(key: str) -> str | None:
        val = raw.get(key)
        return val.strip() if isinstance(val, str) and val.strip() else None

    def _opt_bool(key: str) -> bool | None:
        val = raw.get(key)
        return val if type(val) is bool else None

    blocking_raw = _opt_bool("blocking")
    effective_blocking = _opt_bool("effective_blocking")
    needs_human = bool(_opt_bool("needs_human") or False)
    try:
        comment = ReviewComment(
            path=path,
            line=line,
            body=body,
            blocking=blocking_raw,
            severity=_opt_str("severity"),
            category=_opt_str("category"),
            symbol=_opt_str("symbol"),
            defect_kind=_opt_str("defect_kind"),
            evidence_id=_opt_str("evidence_id"),
            side=side,
            effective_blocking=effective_blocking,
            needs_human=needs_human,
        )
        target = FindingTarget.for_comment(comment, raw)
    except ReviewSenseiError:
        return None

    return _VerifiedFinding(
        target=target,
        path=comment.path,
        line=comment.line,
        side=comment.side,
        blocking=comment.blocks_approval,
        needs_human=comment.needs_human,
        head_sha=head_sha,
        body=comment.body,
    )


def _extract_comment_pr_coordinates(
    comments: Sequence[Mapping[str, Any]],
) -> tuple[tuple[str, str, int] | None, bool]:
    """Extract uniform ``(owner, repo, pull_request)`` from GitHub comment URLs if present."""
    found: set[tuple[str, str, int]] = set()
    issue_hosts: set[str] = set()
    html_hosts: set[str] = set()
    saw_url = False
    for raw_item in comments:
        payload = getattr(raw_item, "payload", raw_item)
        if not isinstance(payload, Mapping):
            continue
        for key, pattern, host_bucket in (
            ("issue_url", _ISSUE_URL_PR_RE, issue_hosts),
            ("html_url", _HTML_URL_PR_RE, html_hosts),
        ):
            raw_url = payload.get(key)
            if raw_url is None:
                continue
            saw_url = True
            if not isinstance(raw_url, str):
                return None, True
            match = pattern.fullmatch(raw_url.strip())
            if match is None:
                return None, True
            host_bucket.add(match.group("host").lower())
            found.add(
                (match.group("owner"), match.group("repo"), int(match.group("pr")))
            )
    if not saw_url:
        return None, False
    if len(found) != 1 or len(issue_hosts) > 1 or len(html_hosts) > 1:
        return None, True
    if issue_hosts and html_hosts:
        issue_host = next(iter(issue_hosts))
        html_host = next(iter(html_hosts))
        if not (
            (issue_host == "api.github.com" and html_host == "github.com")
            or issue_host == html_host
        ):
            return None, True
    return next(iter(found)), True


def _resolve_manifest_pr_coordinates(
    comments: Sequence[Mapping[str, Any]],
    *,
    owner: str | None,
    repo: str | None,
    pull_request: int | None,
) -> tuple[str | None, str | None, int | None, bool]:
    """Resolve PR coordinates for manifest validation, failing closed on partial/conflicting info."""
    if owner is not None or repo is not None or pull_request is not None:
        if (
            isinstance(owner, str)
            and bool(owner.strip())
            and isinstance(repo, str)
            and bool(repo.strip())
            and type(pull_request) is int
            and pull_request > 0
        ):
            return owner.strip(), repo.strip(), pull_request, False
        return None, None, None, False
    url_coords, saw_url = _extract_comment_pr_coordinates(comments)
    if saw_url:
        if url_coords is not None:
            return (*url_coords, False)
        return None, None, None, False
    # In-memory App-authenticated comments without URL metadata or PR coords:
    # allow binding extraction only when all same-head manifests agree on one PR.
    return None, None, None, True


def _restore_result_manifest(
    man: ResultManifestRecord,
    part_by_id: Mapping[str, ResultPartRecord],
    *,
    owner: str | None,
    repo: str | None,
    pull_request: int | None,
    allow_in_memory_binding: bool = False,
) -> UnresolvedResultRecord | None:
    if any(pid not in part_by_id for pid in man.part_record_ids):
        return None
    ordered = [part_by_id[pid] for pid in man.part_record_ids]
    if any(
        p.part_index != idx or p.part_count != len(ordered)
        for idx, p in enumerate(ordered)
    ):
        return None
    if "binding" in man.manifest:
        eff_owner, eff_repo, eff_pr = owner, repo, pull_request
        if eff_owner is None or eff_repo is None or eff_pr is None:
            if not allow_in_memory_binding:
                return None
            binding = man.manifest.get("binding")
            if not isinstance(binding, Mapping):
                return None
            raw_repo = binding.get("repository")
            raw_pr = binding.get("pull_request")
            if (
                not isinstance(raw_repo, str)
                or raw_repo.count("/") != 1
                or type(raw_pr) is not int
                or raw_pr <= 0
            ):
                return None
            eff_owner, eff_repo = raw_repo.split("/", 1)
            eff_pr = raw_pr
        return _reconstruct_partitioned_unresolved_record(
            owner=eff_owner,
            repo=eff_repo,
            pull_request=eff_pr,
            manifest_rec=man,
            result_parts=ordered,
        )
    # Historical unframed parts carry the finding rows directly.
    findings_list: list[Mapping[str, Any]] = []
    envelope_parts: dict[str, Any] | None = None
    for part in ordered:
        if canonical_sha256(_to_json_compatible(part.part_payload)) != part.part_sha256:
            return None
        payload = dict(part.part_payload)
        if "findings" in payload and isinstance(payload["findings"], (list, tuple)):
            if envelope_parts is None:
                envelope_parts = dict(payload)
            else:
                envelope_parts["findings"] = [
                    *envelope_parts["findings"],
                    *payload["findings"],
                ]
        elif "items" in payload and isinstance(payload["items"], (list, tuple)):
            for item in payload["items"]:
                if isinstance(item, Mapping):
                    findings_list.append(item)
        else:
            findings_list.append(payload)
    if envelope_parts is not None:
        findings_payload: tuple[Mapping[str, Any], ...] = (envelope_parts,)
    else:
        findings_payload = tuple(findings_list)
    if canonical_sha256(findings_payload) != man.payload_sha256:
        return None
    try:
        return UnresolvedResultRecord(
            record_id=man.record_id,
            operation_id=man.operation_id,
            pr_head_sha=man.pr_head_sha,
            payload_sha256=man.payload_sha256,
            findings_payload=findings_payload,
            required_evidence_digests=man.required_evidence_digests,
            artifact_cache_sha256=man.artifact_cache_sha256,
        )
    except ReviewInputError:
        return None


def _ordered_results(
    records: Sequence[V6LedgerRecord],
    *,
    head_sha: str,
    owner: str | None,
    repo: str | None,
    pull_request: int | None,
    allow_in_memory_binding: bool = False,
) -> tuple[list[UnresolvedResultRecord], int]:
    parts_by_op: dict[tuple[str, str, str], dict[str, ResultPartRecord]] = {}
    conflicting_part_ids: set[tuple[str, str, str, str]] = set()
    for rec in records:
        if isinstance(rec, ResultPartRecord):
            key = (rec.operation_id, rec.pr_head_sha, rec.payload_sha256)
            bucket = parts_by_op.setdefault(key, {})
            existing = bucket.get(rec.record_id)
            if existing is not None and existing != rec:
                conflicting_part_ids.add((*key, rec.record_id))
            else:
                bucket[rec.record_id] = rec
    for op_id, pr_head, payload_sha, rid in conflicting_part_ids:
        parts_by_op.get((op_id, pr_head, payload_sha), {}).pop(rid, None)

    eff_allow_in_memory = allow_in_memory_binding
    if eff_allow_in_memory and (owner is None or repo is None or pull_request is None):
        seen_bindings: set[tuple[Any, Any]] = set()
        for man in records:
            if isinstance(man, ResultManifestRecord) and "binding" in man.manifest:
                binding = man.manifest.get("binding")
                if isinstance(binding, Mapping):
                    seen_bindings.add(
                        (binding.get("repository"), binding.get("pull_request"))
                    )
        if len(seen_bindings) > 1:
            eff_allow_in_memory = False

    reconstructed: list[UnresolvedResultRecord] = []
    excluded_manifests = 0
    for man in records:
        if isinstance(man, UnresolvedResultRecord):
            reconstructed.append(man)
        if not isinstance(man, ResultManifestRecord):
            continue
        part_by_id = parts_by_op.get(
            (man.operation_id, man.pr_head_sha, man.payload_sha256), {}
        )
        restored = _restore_result_manifest(
            man,
            part_by_id,
            owner=owner,
            repo=repo,
            pull_request=pull_request,
            allow_in_memory_binding=eff_allow_in_memory,
        )
        if restored is not None:
            reconstructed.append(restored)
        elif man.pr_head_sha == head_sha:
            excluded_manifests += 1
    return reconstructed, excluded_manifests


def _batch_plans_newest_first(
    records: Sequence[V6LedgerRecord], head_sha: str
) -> Iterator[BatchPlanRecord | None]:
    """Raise for an unreadable latest plan. Yield None for an excluded older plan."""
    parts_by_op: dict[str, list[BatchPlanPartRecord]] = {}
    for part in records:
        if isinstance(part, BatchPlanPartRecord) and part.pr_head_sha == head_sha:
            parts_by_op.setdefault(part.operation_id, []).append(part)
    latest = True
    for record in reversed(records):
        if not isinstance(record, (BatchPlanRecord, BatchPlanManifestRecord)) or (
            record.pr_head_sha != head_sha
        ):
            continue
        if isinstance(record, BatchPlanRecord):
            yield record
        else:
            try:
                plan = reconstruct_split_batch_plan(
                    manifest_rec=record,
                    plan_parts=parts_by_op.get(record.operation_id, ()),
                )
            except ReviewInputError:
                if latest:
                    raise
                yield None
            else:
                yield plan
        latest = False


def latest_v6_batch_plan(
    records: Sequence[V6LedgerRecord], head_sha: str
) -> BatchPlanRecord | None:
    """Select the latest plan in PR order, validating its parts if partitioned."""
    return next(_batch_plans_newest_first(records, head_sha), None)


@dataclass(frozen=True)
class _LedgerHeadSnapshot:
    head_sha: str
    findings_on_head: tuple[_VerifiedFinding, ...]
    target_history: tuple[FindingTarget, ...]
    targets_other_heads: tuple[FindingTarget, ...]
    has_complete_review: bool
    inventory_sha256: str | None
    batch_plans: tuple[BatchPlanRecord, ...]
    completed_batch_ids: frozenset[str]
    non_text_changes: tuple[Mapping[str, Any], ...] | None
    batch_outputs: tuple[BatchOutputRecord, ...]
    progress_hints: tuple[AdvisoryProgressHint, ...]
    unresolved_records: tuple[UnresolvedResultRecord, ...]
    review_statuses: tuple[str, ...]
    excluded_manifests: int
    excluded_plan_manifests: int
    rename_lookup_failed: bool = False
    unverified_current_batch_scope: bool = False
    latest_decision_pass: Mapping[str, Any] | None = None
    checkpoint_decision_incomplete: bool = False

    @property
    def manifest_warning(self) -> str:
        exclusions = [
            f"{count} saved {kind} manifest{'s' if count != 1 else ''}"
            for kind, count in (
                ("result", self.excluded_manifests),
                ("batch plan", self.excluded_plan_manifests),
            )
            if count
        ]
        if not exclusions:
            return ""
        return f"Excluded {' and '.join(exclusions)} on this head because the saved parts could not be verified."


def _plan_content_sha256(plan: BatchPlanRecord) -> str:
    return compute_plan_content_sha256(
        base_sha=plan.base_sha,
        merge_base_sha=plan.merge_base_sha,
        pr_head_sha=plan.pr_head_sha,
        inventory_sha256=plan.inventory_sha256,
        policy_digest=plan.policy_digest,
        configuration_digest=plan.configuration_digest,
        batches=plan.batches,
        non_text_changes=plan.non_text_changes,
    )


def _select_outputs_on_head(
    *,
    all_records: Sequence[V6LedgerRecord],
    plan_history: Sequence[BatchPlanRecord | None],
    checkpoint_history: Sequence[BatchOutputRecord],
    unresolved_all: Sequence[UnresolvedResultRecord],
    unresolved_on_head: Sequence[UnresolvedResultRecord],
    head_sha: str,
) -> tuple[list[BatchOutputRecord], dict[str, BatchOutputRecord]]:
    """Collect active checkpoints for ``latest_plan``, adopting eligible prior same-head batches."""
    plans = [p for p in plan_history if p is not None]
    if not plans:
        return [], {}
    latest_plan = plans[0]
    latest_op_id = latest_plan.operation_id
    latest_plan_sha = canonical_sha256(record_to_dict(latest_plan))
    latest_content_sha = _plan_content_sha256(latest_plan)

    intents_by_op: dict[str, list[WriteIntentRecord]] = {}
    for rec in all_records:
        if isinstance(rec, WriteIntentRecord):
            intents_by_op.setdefault(rec.operation_id, []).append(rec)

    closed_ops: set[str] = set()
    for op_id, op_intents in intents_by_op.items():
        if any(
            intent.pr_head_sha == head_sha and intent.effect_kind == "pr_review_publish"
            for intent in op_intents
        ):
            closed_ops.add(op_id)

    unresolved_on_head_keys = {
        (u.operation_id, u.payload_sha256) for u in unresolved_on_head
    }
    plan_op_ids = {p.operation_id for p in plans}
    for rec in all_records:
        if not isinstance(rec, CompletionReceiptRecord):
            continue
        receipt_intents = intents_by_op.get(rec.operation_id)
        if receipt_intents:
            if any(
                intent.pr_head_sha == head_sha
                and intent.effect_kind == "pr_review_publish"
                and intent.payload_sha256 == rec.payload_sha256
                for intent in receipt_intents
            ):
                closed_ops.add(rec.operation_id)
        elif (rec.operation_id, rec.payload_sha256) in unresolved_on_head_keys or (
            rec.operation_id in plan_op_ids
            and not any(
                u.operation_id == rec.operation_id
                and u.payload_sha256 == rec.payload_sha256
                and u.pr_head_sha != head_sha
                for u in unresolved_all
            )
        ):
            closed_ops.add(rec.operation_id)

    for u in unresolved_on_head:
        if any(
            isinstance(entry, Mapping)
            and "_v6_review_envelope" in entry
            and entry.get("review_status") == "complete"
            for entry in u.findings_payload
        ):
            closed_ops.add(u.operation_id)

    touched_batches_by_plan: dict[tuple[str, str], set[str]] = {}
    for rec in all_records:
        if isinstance(
            rec, (BatchOutputRecord, BatchDispatchRecord, BatchAttemptRecord)
        ):
            touched_batches_by_plan.setdefault(
                (rec.operation_id, rec.plan_sha256), set()
            ).add(rec.batch_id)

    outputs_by_plan: dict[tuple[str, str], list[BatchOutputRecord]] = {}
    for out in checkpoint_history:
        outputs_by_plan.setdefault((out.operation_id, out.plan_sha256), []).append(out)

    selected_ids: set[int] = set()
    current_checkpoints: dict[str, BatchOutputRecord] = {}
    for out in outputs_by_plan.get((latest_op_id, latest_plan_sha), ()):
        selected_ids.add(id(out))
        previous = current_checkpoints.get(out.batch_id)
        if previous is None or out.attempt >= previous.attempt:
            current_checkpoints[out.batch_id] = out

    taken_batch_ids = set(
        touched_batches_by_plan.get((latest_op_id, latest_plan_sha), ())
    )

    for plan_entry in plan_history[1:]:
        if plan_entry is None:
            break
        prior_op_id = plan_entry.operation_id
        if prior_op_id == latest_op_id:
            continue
        if prior_op_id in closed_ops:
            break
        if _plan_content_sha256(plan_entry) != latest_content_sha:
            continue
        prior_plan_sha = canonical_sha256(record_to_dict(plan_entry))
        prior_outputs = outputs_by_plan.get((prior_op_id, prior_plan_sha), ())
        by_batch_attempt: dict[tuple[str, int], list[BatchOutputRecord]] = {}
        max_attempt_by_batch: dict[str, int] = {}
        for out in prior_outputs:
            by_batch_attempt.setdefault((out.batch_id, out.attempt), []).append(out)
            prev_att = max_attempt_by_batch.get(out.batch_id)
            if prev_att is None or out.attempt > prev_att:
                max_attempt_by_batch[out.batch_id] = out.attempt
        for batch in plan_entry.batches:
            bid = batch["batch_id"]
            if bid in taken_batch_ids:
                continue
            max_att = max_attempt_by_batch.get(bid)
            if max_att is None:
                continue
            recs = by_batch_attempt[(bid, max_att)]
            if len({canonical_sha256(record_to_dict(r)) for r in recs}) != 1:
                continue
            chosen = recs[-1]
            if chosen.review_status != "complete":
                continue
            selected_ids.add(id(chosen))
            current_checkpoints[bid] = chosen
            taken_batch_ids.add(bid)

    outputs_on_head = [out for out in checkpoint_history if id(out) in selected_ids]
    return outputs_on_head, current_checkpoints


def _collect_ledger_snapshot(
    records_with_meta: Sequence[tuple[int, int | None, V6LedgerRecord]],
    *,
    head_sha: str,
    owner: str | None = None,
    repo: str | None = None,
    pull_request: int | None = None,
    allow_in_memory_binding: bool = False,
    dual_client: DualCredentialGitHubClient | None = None,
    event: GitHubEventKind = GitHubEventKind.ISSUE_COMMENT,
    visibility: RepositoryVisibility = RepositoryVisibility.PUBLIC,
    granted_scopes: Collection[str] = WORKFLOW_READ_ONLY_SCOPES,
    now_epoch: float | None = None,
    reviews: Sequence[Mapping[str, Any]] = (),
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
) -> _LedgerHeadSnapshot:
    all_records = [rec for _, _, rec in records_with_meta]
    unresolved_all, excluded_manifests = _ordered_results(
        all_records,
        head_sha=head_sha,
        owner=owner,
        repo=repo,
        pull_request=pull_request,
        allow_in_memory_binding=allow_in_memory_binding,
    )

    progress_hints_all = [
        rec for rec in all_records if isinstance(rec, AdvisoryProgressHint)
    ]

    plan_history = list(_batch_plans_newest_first(all_records, head_sha))
    plans = [p for p in plan_history if p is not None]
    latest_plan = plans[0] if plans else None
    # Checkpoints have no head field. Bind each to its own verified plan,
    # including superseded operations that never wrote a final result.
    rename_memo: dict[str, Mapping[str, str]] = {}

    def comparison_renames(merge_base: str) -> tuple[Mapping[str, str], bool]:
        # Older and current plan payloads store canonical paths. Read the exact
        # comparison only when a retained row uses another spelling. Only cache
        # verified 200 responses so transient failures are not memoized.
        if merge_base in rename_memo:
            return rename_memo[merge_base], True
        if dual_client is None or owner is None or repo is None:
            return {}, False
        try:
            response = dual_client.execute(
                "pr_compare",
                method="GET",
                path=f"/repos/{owner}/{repo}/compare/{merge_base}...{head_sha}",
                headers={"Accept": "application/vnd.github.v3.diff"},
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
                now_epoch=now_epoch,
            )
        except (OSError, ReviewSenseiError) as exc:
            _LOGGER.warning(
                "v6 maintainer snapshot failed to fetch compare diff for merge_base=%s: %s",
                merge_base,
                redact_secrets(str(exc)),
            )
            return {}, False
        if response.status != 200 or not isinstance(response.body, str):
            _LOGGER.warning(
                "v6 maintainer snapshot compare diff returned status=%s for merge_base=%s",
                response.status,
                merge_base,
            )
            return {}, False
        if not response.body.strip():
            rename_memo[merge_base] = {}
            return {}, True
        if (
            len(response.body) > DEFAULT_REVIEW_LIMITS.max_diff_bytes
            or len(response.body.encode("utf-8")) > DEFAULT_REVIEW_LIMITS.max_diff_bytes
        ):
            _LOGGER.warning(
                "v6 maintainer snapshot compare diff exceeds byte cap for merge_base=%s",
                merge_base,
            )
            return {}, False
        try:
            analysis = analyze_diff(
                response.body,
                limits=DEFAULT_REVIEW_LIMITS,
            )
        except ReviewSenseiError as exc:
            _LOGGER.warning(
                "v6 maintainer snapshot failed to parse compare diff for merge_base=%s: %s",
                merge_base,
                redact_secrets(str(exc)),
            )
            return {}, False
        if not analysis.enumeration_complete:
            _LOGGER.warning(
                "v6 maintainer snapshot compare diff truncated for merge_base=%s",
                merge_base,
            )
            return {}, False
        renames = dict(analysis.renamed_paths)
        rename_memo[merge_base] = renames
        return renames, True

    planned_hunks = {}
    batch_paths_by_key: dict[tuple[str, str, str], frozenset[str]] = {}
    merge_base_by_key: dict[tuple[str, str, str], str] = {}
    for plan in plans:
        digest = canonical_sha256(record_to_dict(plan))
        for batch in plan.batches:
            bid = batch.get("batch_id")
            if not isinstance(bid, str):
                continue
            planned_hunks[plan.operation_id, digest, bid] = frozenset(
                batch["primary_hunk_ids"]
            )
            merge_base_by_key[plan.operation_id, digest, bid] = plan.merge_base_sha
            raw_paths = batch.get("paths")
            if isinstance(raw_paths, Sequence) and not isinstance(
                raw_paths, (str, bytes, bytearray)
            ):
                allowed = [p for p in raw_paths if isinstance(p, str)]
                raw_aliases = batch.get("alias_paths")
                if isinstance(raw_aliases, Sequence) and not isinstance(
                    raw_aliases, (str, bytes, bytearray)
                ):
                    allowed.extend(p for p in raw_aliases if isinstance(p, str))
                batch_paths_by_key[plan.operation_id, digest, bid] = frozenset(allowed)
    checkpoint_history = [
        rec
        for rec in all_records
        if isinstance(rec, BatchOutputRecord)
        and planned_hunks.get((rec.operation_id, rec.plan_sha256, rec.batch_id))
        == frozenset(rec.hunk_ids_reviewed)
    ]
    unresolved_on_head = [
        u
        for u in unresolved_all
        if u.pr_head_sha == head_sha
        and any(
            "_v6_review_envelope" in entry or ("path" in entry and "body" in entry)
            for entry in u.findings_payload
        )
    ]
    latest_op_id: str | None = None
    if latest_plan is not None:
        latest_op_id = latest_plan.operation_id
    elif unresolved_on_head:
        latest_op_id = unresolved_on_head[-1].operation_id
    outputs_on_head, current_checkpoints = _select_outputs_on_head(
        all_records=all_records,
        plan_history=plan_history,
        checkpoint_history=checkpoint_history,
        unresolved_all=unresolved_all,
        unresolved_on_head=unresolved_on_head,
        head_sha=head_sha,
    )
    unresolved_for_latest = [
        u for u in unresolved_on_head if u.operation_id == latest_op_id
    ]
    hints_on_head = [h for h in progress_hints_all if h.operation_id == latest_op_id]

    findings_on_head_map: dict[str, _VerifiedFinding] = {}
    target_history: dict[FindingTarget, None] = {}
    other_targets: dict[FindingTarget, None] = {}
    review_statuses: list[str] = []
    inventory_sha256: str | None = (
        latest_plan.inventory_sha256 if latest_plan is not None else None
    )
    non_text_changes = latest_plan.non_text_changes if latest_plan is not None else None

    def _add_finding_dict(
        raw_f: Mapping[str, Any],
        *,
        target_head: str,
        current: bool,
        carried: bool = False,
    ) -> None:
        parsed = _finding_from_mapping(raw_f, head_sha=target_head)
        if parsed is None:
            return
        if target_head == head_sha:
            target_history[parsed.target] = None
            if current:
                instance = parsed.target.instance
                existing = findings_on_head_map.get(instance)
                if existing is None:
                    findings_on_head_map[instance] = parsed
                elif not carried:
                    findings_on_head_map[instance] = replace(
                        parsed,
                        blocking=existing.blocking or parsed.blocking,
                        needs_human=existing.needs_human or parsed.needs_human,
                    )
        else:
            other_targets[parsed.target] = None

    latest_result = unresolved_for_latest[-1] if unresolved_for_latest else None
    rename_lookup_failed = False
    unverified_current_batch_scope = False
    for out in checkpoint_history:
        key = (out.operation_id, out.plan_sha256, out.batch_id)
        allowed_paths = batch_paths_by_key.get(key)
        is_current = (
            latest_result is None and current_checkpoints.get(out.batch_id) is out
        )
        if allowed_paths is None:
            # Fail closed when a BatchOutputRecord lacks an active plan path scope
            # so stale or out-of-batch findings are never surfaced unfiltered.
            # If the plan and paid hunk set matched a legacy pathless plan, retain
            # historical identity only to detect collisions.
            if key in planned_hunks:
                if is_current:
                    unverified_current_batch_scope = True
                for item in out.findings:
                    if not isinstance(item, Mapping):
                        continue
                    parsed = _finding_from_mapping(item, head_sha=head_sha)
                    if parsed is not None:
                        legacy_target = replace(parsed.target, aliases_verified=False)
                        target_history[legacy_target] = None
            _LOGGER.warning(
                "v6 maintainer snapshot skipping batch output %s for unknown or unscoped batch_id=%r",
                out.record_id,
                out.batch_id,
            )
            continue
        if any(
            isinstance(item, Mapping) and item.get("path") not in allowed_paths
            for item in out.findings
        ):
            merge_base = merge_base_by_key.get(key)
            if merge_base:
                renames, verified = comparison_renames(merge_base)
                if verified:
                    allowed_paths = frozenset(
                        paths_with_rename_sources(allowed_paths, renames)
                    )
                else:
                    rename_lookup_failed = True
                    if is_current:
                        unverified_current_batch_scope = True
            else:
                rename_lookup_failed = True
                if is_current:
                    unverified_current_batch_scope = True
        for item in out.findings:
            if not isinstance(item, Mapping):
                continue
            if item.get("path") not in allowed_paths:
                continue
            _add_finding_dict(
                item,
                target_head=head_sha,
                current=is_current,
            )

    latest_decision_pass: Mapping[str, Any] | None = None
    for u in unresolved_all:
        for entry in u.findings_payload:
            if not isinstance(entry, Mapping):
                continue
            if "_v6_review_envelope" in entry:
                if u is latest_result:
                    rs = entry.get("review_status")
                    if isinstance(rs, str) and rs.strip():
                        review_statuses.append(rs.strip())
                    raw_dp = entry.get("decision_pass")
                    if isinstance(raw_dp, Mapping):
                        latest_decision_pass = dict(raw_dp)
                    if inventory_sha256 is None and isinstance(
                        entry.get("inventory_sha256"), str
                    ):
                        inventory_sha256 = str(entry["inventory_sha256"])
                    # A review with no admitted batches saves its inventory in
                    # the result envelope without publishing a batch plan.
                    if latest_plan is None:
                        inventory = entry.get("file_inventory")
                        if (
                            isinstance(inventory, list)
                            and canonical_sha256(inventory) == inventory_sha256
                        ):
                            non_text_changes = tuple(
                                row
                                for row in inventory
                                if isinstance(row, Mapping)
                                and row.get("disposition") != "text"
                            )
                raw_findings = entry.get("findings")
                if not isinstance(raw_findings, Sequence) or isinstance(
                    raw_findings, (str, bytes, bytearray)
                ):
                    raw_findings = entry.get("comments")
                for rows, carried in (
                    (raw_findings, False),
                    (entry.get("carried_forward_findings"), True),
                ):
                    if isinstance(rows, (list, tuple)):
                        for item in rows:
                            if isinstance(item, Mapping):
                                _add_finding_dict(
                                    item,
                                    target_head=u.pr_head_sha,
                                    current=u is latest_result,
                                    carried=carried,
                                )
            else:
                _add_finding_dict(
                    entry, target_head=u.pr_head_sha, current=u is latest_result
                )

    for rev in reviews:
        if not isinstance(rev, Mapping):
            continue
        if not verify_app_authored_record(
            rev,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        ):
            continue
        commit_id = rev.get("commit_id")
        if not isinstance(commit_id, str) or _SHA1_40_RE.fullmatch(commit_id) is None:
            continue
        raw_findings = rev.get("findings")
        if isinstance(raw_findings, Sequence) and not isinstance(
            raw_findings, (str, bytes, bytearray)
        ):
            current_review = (
                commit_id == head_sha and latest_result is None and latest_plan is None
            )
            if current_review:
                findings_on_head_map.clear()
            for item in raw_findings:
                if isinstance(item, Mapping):
                    _add_finding_dict(
                        item, target_head=commit_id, current=current_review
                    )

    completed_ids = frozenset(
        out.batch_id
        for out in current_checkpoints.values()
        if batch_output_has_complete_analysis_coverage(out)
    )
    has_complete_review = bool(review_statuses) and review_statuses[-1] == "complete"
    if not review_statuses and latest_plan is not None and latest_result is not None:
        planned_ids = {
            str(b["batch_id"])
            for b in latest_plan.batches
            if isinstance(b, Mapping) and isinstance(b.get("batch_id"), str)
        }
        fully_complete_ids = {
            out.batch_id
            for out in current_checkpoints.values()
            if out.review_status == "complete"
        }
        has_complete_review = bool(planned_ids) and planned_ids.issubset(
            fully_complete_ids
        )
    if unverified_current_batch_scope:
        has_complete_review = False

    return _LedgerHeadSnapshot(
        head_sha=head_sha,
        findings_on_head=tuple(findings_on_head_map.values()),
        target_history=tuple(target_history),
        targets_other_heads=tuple(other_targets),
        has_complete_review=has_complete_review,
        inventory_sha256=inventory_sha256,
        batch_plans=(latest_plan,) if latest_plan is not None else (),
        completed_batch_ids=completed_ids,
        non_text_changes=non_text_changes,
        batch_outputs=tuple(outputs_on_head),
        progress_hints=tuple(hints_on_head),
        unresolved_records=tuple(unresolved_on_head),
        review_statuses=tuple(review_statuses),
        excluded_manifests=excluded_manifests,
        excluded_plan_manifests=plan_history.count(None),
        rename_lookup_failed=rename_lookup_failed,
        unverified_current_batch_scope=unverified_current_batch_scope,
        latest_decision_pass=latest_decision_pass,
        checkpoint_decision_incomplete=(
            latest_result is None
            and not unverified_current_batch_scope
            and any(
                isinstance(out.decision_pass, Mapping)
                and out.decision_pass.get("status") == "incomplete"
                for out in current_checkpoints.values()
            )
        ),
    )


def collect_workspace_snapshot(
    records: Sequence[V6LedgerRecord],
    *,
    repository: str,
    pull_request: int,
    operation_id: str,
    head_sha: str,
) -> _LedgerHeadSnapshot:
    """Resolve one authenticated operation in ledger order, without network reads.

    Pass the projected head, even if the live PR has advanced. Other heads
    cannot supply current findings. Callers supply PR-bound records, without
    comment IDs or transport metadata.
    Use the same manifest, checkpoint and finding rules as the command reader.
    """
    owner, repo = repository.split("/", 1)
    return _collect_ledger_snapshot(
        [(i, None, r) for i, r in enumerate(records) if r.operation_id == operation_id],
        head_sha=head_sha,
        owner=owner,
        repo=repo,
        pull_request=pull_request,
    )


def _latest_saved_envelope(
    snapshot: _LedgerHeadSnapshot,
) -> Mapping[str, Any] | None:
    for record in reversed(snapshot.unresolved_records):
        for entry in reversed(record.findings_payload):
            if isinstance(entry, Mapping) and entry.get("_v6_review_envelope"):
                return entry
    return None


def _approval_evidence_lines(
    snapshot: _LedgerHeadSnapshot,
    *,
    batches_finished: bool,
    remaining_files: Sequence[str],
    media_accepted: bool,
) -> list[str]:
    """Distinguish finished batches from approval eligibility."""

    if not batches_finished:
        return []
    if remaining_files:
        return [
            "- **Approval**: withheld. Finished batches do not establish approval while listed files remain."
        ]
    envelope = _latest_saved_envelope(snapshot)
    if (
        not media_accepted
        or not isinstance(envelope, Mapping)
        or envelope.get("review_status") != "partial"
        or envelope.get("coverage") is not None
        or envelope.get("persistence_status") is not None
    ):
        return []
    inventory = envelope.get("file_inventory")
    restored = None
    if (
        isinstance(inventory, list)
        and snapshot.inventory_sha256
        and snapshot.batch_plans
    ):
        restored = restore_coverage_from_authenticated_records(
            file_inventory=inventory,
            inventory_sha256=snapshot.inventory_sha256,
            plans=tuple(
                plan
                for plan in snapshot.batch_plans
                if plan.inventory_sha256 == snapshot.inventory_sha256
            ),
            outputs=snapshot.batch_outputs,
        )
    if restored is not None and coverage_only_binary(restored):
        return [
            "- **Approval**: withheld until replay. Authenticated batch records prove file and hunk coverage. Comment `@reviewsensei verify` to replay this head. That replay does not start a model call."
        ]
    if restored is not None:
        missing = [
            entry.path for entry in restored.files if entry.outcome != "reviewed"
        ]
        listed = ", ".join(f"`{escape_markdown_text(path)}`" for path in missing[:10])
        extra = f" (+{len(missing) - 10} more)" if len(missing) > 10 else ""
        return [
            "- **Approval**: All batches finished. Media confirmation recorded. "
            "Approval withheld because authenticated batch records do not prove "
            f"file and hunk coverage for {listed}{extra}. "
            "Comment `@reviewsensei rescan` for an authorized fresh review."
        ]
    return [
        "- **Approval**: All batches finished. Media confirmation recorded. Approval withheld because the saved review lacks file and hunk coverage evidence. Comment `@reviewsensei rescan` for an authorized fresh review. `@reviewsensei verify` only replays a review that already has file and hunk coverage."
    ]


def _truncate_utf8_bytes(text: str, max_bytes: int, suffix: str = "...") -> str:
    """Truncate text cleanly on UTF-8 byte boundaries without exceeding max_bytes."""

    if max_bytes <= 0:
        return ""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    suffix_raw = suffix.encode("utf-8")
    if len(suffix_raw) >= max_bytes:
        return suffix_raw[:max_bytes].decode("utf-8", errors="ignore")
    budget = max_bytes - len(suffix_raw)
    return raw[:budget].decode("utf-8", errors="ignore") + suffix


def _format_bounded_remaining_files_line(
    remaining_files: Sequence[str], max_bytes: int
) -> str:
    """Format Remaining files line within max_bytes while keeping backticks balanced."""

    prefix = "- **Remaining files**: "
    if not remaining_files:
        line = f"{prefix}none"
        return line if len(line.encode("utf-8")) <= max_bytes else ""
    full_text = ", ".join(
        f"`{escape_markdown_text(p)}`" for p in remaining_files[:10]
    ) + (f" (+{len(remaining_files) - 10} more)" if len(remaining_files) > 10 else "")
    full_line = f"{prefix}{full_text}"
    if len(full_line.encode("utf-8")) <= max_bytes:
        return full_line
    prefix_bytes = len(prefix.encode("utf-8"))
    if max_bytes <= prefix_bytes:
        return ""
    parts: list[str] = []
    used = prefix_bytes
    omitted_after = 0
    limit = min(len(remaining_files), 10)
    for idx in range(limit):
        escaped = escape_markdown_text(remaining_files[idx])
        remaining_after = len(remaining_files) - (idx + 1)
        more_suffix = f" (+{remaining_after} more)" if remaining_after > 0 else ""
        more_bytes = len(more_suffix.encode("utf-8"))
        sep = ", " if idx > 0 else ""
        candidate = f"{sep}`{escaped}`"
        cand_bytes = len(candidate.encode("utf-8"))
        if used + cand_bytes + more_bytes <= max_bytes:
            parts.append(candidate)
            used += cand_bytes
            omitted_after = remaining_after
            continue
        if idx == 0:
            path_budget = max_bytes - prefix_bytes - more_bytes - 2
            if path_budget > 0:
                bounded_path = _truncate_utf8_bytes(escaped, path_budget)
                parts.append(f"`{bounded_path}`")
                used += len(f"`{bounded_path}`".encode("utf-8"))
                omitted_after = remaining_after
            else:
                omitted_after = len(remaining_files)
        else:
            omitted_after = len(remaining_files) - idx
        break
    line = prefix + "".join(parts)
    if omitted_after > 0:
        more_suffix = f" (+{omitted_after} more)"
        if len((line + more_suffix).encode("utf-8")) <= max_bytes:
            line += more_suffix
    return line


def _format_status_reply(
    *,
    snapshot: _LedgerHeadSnapshot,
    state: V6MaintainerState,
) -> str:
    head_short = snapshot.head_sha[:12]
    targets = FindingTargets(snapshot.target_history)
    disposed_fps = targets.cleared_instances(
        state.disposed_fingerprints_for_head(snapshot.head_sha)
    )
    reassessed_fps = targets.cleared_instances(
        state.reassessed_fingerprints_for_head(snapshot.head_sha)
    )

    open_blocking = [
        f
        for f in snapshot.findings_on_head
        if f.blocking and f.target.instance not in disposed_fps
    ]
    open_human = [
        f
        for f in snapshot.findings_on_head
        if f.needs_human
        and f.target.instance not in disposed_fps
        and f.target.instance not in reassessed_fps
    ]

    total_batches = 0
    completed_batches = 0
    remaining_files: list[str] = []
    coverage_acc = state.is_coverage_accepted(
        snapshot.head_sha, inventory_sha256=snapshot.inventory_sha256
    )
    media_acc = state.is_media_accepted(
        snapshot.head_sha, inventory_sha256=snapshot.inventory_sha256
    )
    if snapshot.batch_plans:
        latest_plan = snapshot.batch_plans[-1]
        total_batches = len(latest_plan.batches)
        for batch in latest_plan.batches:
            bid = str(batch.get("batch_id", ""))
            if bid in snapshot.completed_batch_ids:
                completed_batches += 1
            else:
                for key in ("paths", "files"):
                    raw_paths = batch.get(key)
                    if isinstance(raw_paths, Sequence) and not isinstance(
                        raw_paths, (str, bytes, bytearray)
                    ):
                        for p in raw_paths:
                            if isinstance(p, str) and p not in remaining_files:
                                remaining_files.append(p)
                if (
                    isinstance(batch.get("path"), str)
                    and batch["path"] not in remaining_files
                ):
                    remaining_files.append(batch["path"])
    for change in snapshot.non_text_changes or ():
        disposition = change.get("disposition", change.get("status"))
        if disposition == "rename_only":
            continue
        accepted = media_acc if disposition == "binary" else coverage_acc
        path = change.get("path")
        if not accepted and isinstance(path, str) and path not in remaining_files:
            remaining_files.append(path)

    active_disps = state.dispositions_for_head(snapshot.head_sha)
    if active_disps:
        disp_summary = ", ".join(
            f"{d.finding_reference or d.fingerprint[:12]} ({d.action} by @{d.actor})"
            for d in active_disps[:_MAX_STATUS_DISPOSITION_SUMMARIES]
        )
        if len(active_disps) > _MAX_STATUS_DISPOSITION_SUMMARIES:
            disp_summary += (
                f" (+{len(active_disps) - _MAX_STATUS_DISPOSITION_SUMMARIES} more)"
            )
    else:
        disp_summary = "none"
    disp_summary_escaped = _truncate_utf8_bytes(
        escape_markdown_text(disp_summary), 2_000
    )

    latest_hint = snapshot.progress_hints[-1] if snapshot.progress_hints else None
    phase_text = latest_hint.recovery_phase if latest_hint is not None else "none"

    core_header_lines = [
        f"### ReviewSensei v6 Status (`{head_short}`)",
        f"- **Head SHA**: `{snapshot.head_sha}`",
        f"- **Paused**: `{'yes' if state.paused else 'no'}`",
        f"- **Open blocking findings**: {len(open_blocking)}",
        f"- **Open human-decision findings**: {len(open_human)}",
        f"- **Recorded dispositions**: {len(active_disps)} ({disp_summary_escaped})",
        f"- **Coverage accepted**: `{'yes' if coverage_acc else 'no'}` | **Media accepted**: `{'yes' if media_acc else 'no'}`",
    ]
    fixed_warning_lines: list[str] = []
    if snapshot.rename_lookup_failed:
        fixed_warning_lines.append(
            "- **Rename scope warning**: PR rename comparison could not be verified (`rename_lookup_failed`); out-of-scope batch paths remain excluded."
        )
    ambiguous = [
        d
        for d in active_disps
        if d.action in _FINDING_DISPOSITION_ACTIONS
        and len(targets.by_digest.get(d.fingerprint, ())) > 1
    ]
    if ambiguous:
        fixed_warning_lines.append(
            f"- **Ambiguous historical dispositions**: {len(ambiguous)} (no findings cleared by these decisions)"
        )
    identifiers = targets.identifiers()
    finding_lines: list[str] = []
    for finding in dict.fromkeys((*open_blocking, *open_human)):
        excerpt = " ".join(finding.body.split())
        location = (
            finding.path
            if finding.line is None
            else f"{finding.path}:{finding.line} ({finding.side})"
        )
        preview = sanitize_finding_markdown(
            escape_markdown_text(f"{location} — {excerpt}")
        )
        preview_bytes = preview.encode("utf-8")
        if len(preview_bytes) > 160:
            preview = preview_bytes[:157].decode("utf-8", errors="ignore") + "..."
        finding_lines.append(f"- `{identifiers[finding.target.instance]}` {preview}")

    batches_lines: list[str] = []
    if total_batches > 0:
        rem_batches = total_batches - completed_batches
        batches_lines.append(
            f"- **Batches**: {completed_batches}/{total_batches} complete, {rem_batches} remaining"
        )
    else:
        batches_lines.append("- **Batches**: 0 planned (remaining: 0)")

    approval_lines: list[str] = []
    if total_batches or snapshot.non_text_changes:
        approval_lines.extend(
            _approval_evidence_lines(
                snapshot,
                batches_finished=total_batches > 0
                and completed_batches == total_batches,
                remaining_files=remaining_files,
                media_accepted=media_acc,
            )
        )

    instruction_footer_lines: list[str] = []
    dp = snapshot.latest_decision_pass
    result_decision_incomplete = (
        bool(snapshot.review_statuses)
        and snapshot.review_statuses[-1] == "partial"
        and isinstance(dp, Mapping)
        and dp.get("status") == "incomplete"
    )
    if result_decision_incomplete or snapshot.checkpoint_decision_incomplete:
        primary_complete = (
            isinstance(dp, Mapping) and dp.get("primary_complete") is True
            if result_decision_incomplete
            else total_batches > 0 and completed_batches == total_batches
        )
        if primary_complete:
            instruction_footer_lines.append(
                "- **Decision triage**: incomplete (`primary_complete=true`; primary code review finished)"
            )
        else:
            instruction_footer_lines.append("- **Decision triage**: incomplete")
        if not coverage_acc:
            if not result_decision_incomplete or (
                isinstance(dp, Mapping) and decision_pass_has_resumable_rows(dp)
            ):
                instruction_footer_lines.append(
                    f"- **Next steps**: Comment `@reviewsensei review remaining commit {snapshot.head_sha}` "
                    "to resume remaining decision checks, or resolve/override open findings "
                    '(`@reviewsensei override <id> --reason "..."`) and '
                    '`@reviewsensei accept-coverage-uncertainty --reason "..."`.'
                )
            else:
                instruction_footer_lines.append(
                    "- **Next steps**: Resolve/override open findings "
                    '(`@reviewsensei override <id> --reason "..."`) and '
                    '`@reviewsensei accept-coverage-uncertainty --reason "..."`.'
                )
    if latest_hint is not None:
        instruction_footer_lines.append(
            f"- **Recovery phase**: `{escape_markdown_text(phase_text)}` "
            f"(stalls={latest_hint.stall_count})"
        )

    # Reserve UTF-8 budget for core status header and recovery instructions first.
    reserved_bytes = len(
        "\n".join(
            [
                *core_header_lines,
                *fixed_warning_lines,
                *batches_lines,
                *approval_lines,
                *instruction_footer_lines,
            ]
        ).encode("utf-8")
    )
    remaining_budget = max(0, MAX_STATUS_REPLY_BYTES - reserved_bytes)

    manifest_warning_lines: list[str] = []
    if snapshot.manifest_warning and remaining_budget > 1:
        max_warn_bytes = min(remaining_budget - 1, 4_000)
        bounded_warn = _truncate_utf8_bytes(
            f"- {snapshot.manifest_warning}",
            max_warn_bytes,
            suffix="...(truncated)",
        )
        if bounded_warn:
            manifest_warning_lines.append(bounded_warn)
            remaining_budget = max(
                0, remaining_budget - (len(bounded_warn.encode("utf-8")) + 1)
            )

    remaining_files_lines: list[str] = []
    if (total_batches or snapshot.non_text_changes) and remaining_budget > 1:
        max_rem_bytes = min(remaining_budget - 1, 4_000)
        rem_line = _format_bounded_remaining_files_line(remaining_files, max_rem_bytes)
        if rem_line:
            remaining_files_lines.append(rem_line)
            remaining_budget = max(
                0, remaining_budget - (len(rem_line.encode("utf-8")) + 1)
            )
    elif (
        snapshot.non_text_changes is None
        and snapshot.review_statuses
        and snapshot.review_statuses[-1] == "partial"
        and remaining_budget > 1
    ):
        unknown_line = "- **Remaining files**: unknown (no verified file inventory for this partial review)"
        if len(unknown_line.encode("utf-8")) + 1 <= remaining_budget:
            remaining_files_lines.append(unknown_line)
            remaining_budget = max(
                0, remaining_budget - (len(unknown_line.encode("utf-8")) + 1)
            )

    guidance_lines: list[str] = []
    if not coverage_acc and remaining_budget > 2:
        if guidance := unsupported_hunk_guidance(snapshot.non_text_changes):
            max_guidance_bytes = min(remaining_budget - 2, 8_000)
            bounded_guidance = _truncate_utf8_bytes(
                guidance,
                max_guidance_bytes,
                suffix="...(truncated)",
            )
            if bounded_guidance:
                guidance_lines.extend(["", bounded_guidance])
                remaining_budget = max(
                    0, remaining_budget - (len(bounded_guidance.encode("utf-8")) + 2)
                )

    def _omission_notice(omitted: int) -> str:
        return (
            f"- ... (+{omitted} more open findings omitted to fit comment size limit)"
        )

    included_findings: list[str] = []
    used_finding_bytes = 0
    for idx, line in enumerate(finding_lines):
        line_cost = len(line.encode("utf-8")) + 1
        remaining_after = len(finding_lines) - (idx + 1)
        reserve = (
            len(_omission_notice(remaining_after).encode("utf-8")) + 1
            if remaining_after > 0
            else 0
        )
        if used_finding_bytes + line_cost + reserve > remaining_budget:
            break
        included_findings.append(line)
        used_finding_bytes += line_cost
    omitted_count = len(finding_lines) - len(included_findings)
    if omitted_count > 0:
        notice = _omission_notice(omitted_count)
        if used_finding_bytes + len(notice.encode("utf-8")) + 1 <= remaining_budget:
            included_findings.append(notice)

    reply = "\n".join(
        [
            *core_header_lines,
            *manifest_warning_lines,
            *fixed_warning_lines,
            *included_findings,
            *batches_lines,
            *remaining_files_lines,
            *approval_lines,
            *guidance_lines,
            *instruction_footer_lines,
        ]
    )
    reply_bytes = reply.encode("utf-8")
    if len(reply_bytes) > MAX_STATUS_REPLY_BYTES:
        suffix = "\n\n...(truncated)"
        suffix_bytes = len(suffix.encode("utf-8"))
        budget = max(0, MAX_STATUS_REPLY_BYTES - suffix_bytes)
        reply = reply_bytes[:budget].decode("utf-8", errors="ignore") + suffix
    return reply


def _resolve_disposition_targets(
    *,
    references: Sequence[str],
    fingerprints: Sequence[str],
    snapshot: _LedgerHeadSnapshot,
) -> tuple[list[tuple[str, str | None]], str | None, str | None]:
    """Resolve target references/fingerprints strictly against exact-head findings."""

    history = FindingTargets(snapshot.target_history)
    current = {f.target.instance for f in snapshot.findings_on_head}
    earlier = FindingTargets(snapshot.targets_other_heads)
    labels = history.identifiers()
    resolved: list[tuple[str, str | None]] = []
    seen: set[str] = set()
    for token in (*references, *fingerprints):
        if not isinstance(token, str) or not token.strip():
            return [], "v6_disposition_target_invalid", "A finding target is required."
        prefix = token.strip().lower().removeprefix("rs-")
        minimum = 6 if token in references else 8
        if len(prefix) < minimum or re.fullmatch("[a-f0-9]{1,64}", prefix) is None:
            return [], "v6_disposition_target_invalid", "Invalid finding target."
        matches = history.matching_prefix(prefix, displayed=token in references)
        current_matches = matches & current
        if not current_matches:
            warning = snapshot.manifest_warning
            note = f"\n\n{warning}" if warning else ""
            if matches:
                return (
                    [],
                    "v6_disposition_target_superseded",
                    f"Finding target `{token.strip()}` appears only in superseded review evidence on head `{snapshot.head_sha[:12]}`. "
                    f"See review status for current findings.{note}",
                )
            if earlier.matching_prefix(prefix, displayed=token in references):
                return (
                    [],
                    "v6_disposition_target_earlier_head",
                    f"Finding `{token}` belongs to an earlier commit, not current head `{snapshot.head_sha[:12]}`.{note}",
                )
            available = ", ".join(labels[fp] for fp in sorted(current)) or "none"
            return (
                [],
                "v6_disposition_target_not_found",
                f"Finding `{token}` was not found among verified App-authored findings on head "
                f"`{snapshot.head_sha[:12]}` (available: {available}).{note}",
            )
        if len(matches) > 1:
            choices = ", ".join(labels[fp] for fp in sorted(current_matches))
            return (
                [],
                "v6_disposition_target_ambiguous",
                f"Finding target `{token}` matches multiple findings on head `{snapshot.head_sha[:12]}`. "
                f"Use an individual finding ID ({choices}).",
            )
        instance = matches.pop()
        if instance not in seen:
            seen.add(instance)
            resolved.append((instance, labels[instance]))

    if not resolved:
        return (
            [],
            "v6_disposition_target_not_found",
            f"No target finding was specified for disposition on head `{snapshot.head_sha[:12]}`.",
        )
    return resolved, None, None


def _build_next_state_record(
    *,
    previous_state: V6MaintainerState,
    operation_id: str,
    head_sha: str,
    paused: bool,
    extra_dispositions: Sequence[V6MaintainerDisposition] = (),
    extra_coverage_token: str | None = None,
    extra_media_token: str | None = None,
    extra_reassessed_fingerprints: Sequence[str] = (),
    actor: str,
    updated_at: str,
) -> MaintainerStateRecord:
    # This builder returns only the durable delta. The caller must apply it
    # through _apply_maintainer_state_record for its cumulative in-memory view.
    if previous_state.head_sha not in (None, head_sha):
        raise ReviewInputError(
            "previous maintainer state belongs to a different head",
            diagnostic="v6_invalid_head_sha",
        )
    new_dispositions: dict[tuple[str, str], V6MaintainerDisposition] = {}
    for disp in extra_dispositions:
        if disp.head_sha != head_sha:
            raise ReviewInputError(
                "maintainer disposition belongs to a different head",
                diagnostic="v6_invalid_head_sha",
            )
        new_dispositions[(disp.fingerprint, disp.head_sha)] = disp

    new_coverage: tuple[str, ...] = ()
    if (
        extra_coverage_token is not None
        and extra_coverage_token not in previous_state.accepted_coverage
    ):
        new_coverage = (extra_coverage_token,)

    new_media: tuple[str, ...] = ()
    if (
        extra_media_token is not None
        and extra_media_token not in previous_state.accepted_media
    ):
        new_media = (extra_media_token,)

    reassessed_seen = set(previous_state.reassessed_fingerprints_for_head(head_sha))
    new_reassessed: list[str] = []
    for fp in extra_reassessed_fingerprints:
        if isinstance(fp, str):
            normalized = fp.strip().lower()
            if (
                _HEX_16_64_RE.fullmatch(normalized) is not None
                and normalized not in reassessed_seen
            ):
                reassessed_seen.add(normalized)
                new_reassessed.append(normalized)
    record_seed = {
        "operation_id": operation_id,
        "pr_head_sha": head_sha,
        "paused": paused,
        "dispositions": [d.to_dict() for d in new_dispositions.values()],
        "accepted_coverage_heads": new_coverage,
        "accepted_media_heads": new_media,
        "reassessed_human_fingerprints": new_reassessed,
        "actor": actor,
        "updated_at": updated_at,
    }
    digest_suffix = canonical_sha256(record_seed)[:12]
    record = MaintainerStateRecord(
        schema=MAINTAINER_STATE_SCHEMA,
        record_id=f"maintainer-state:{operation_id}:{digest_suffix}",
        operation_id=operation_id,
        pr_head_sha=head_sha,
        paused=paused,
        dispositions=tuple(d.to_dict() for d in new_dispositions.values()),
        accepted_coverage_heads=new_coverage,
        accepted_media_heads=new_media,
        reassessed_human_fingerprints=tuple(new_reassessed),
        actor=actor,
        updated_at=updated_at,
    )

    return record


def execute_v6_maintainer_command(
    *,
    body: str,
    actor: str,
    head_sha: str,
    comments: Sequence[Mapping[str, Any]] | None = None,
    dual_client: DualCredentialGitHubClient | None = None,
    owner: str | None = None,
    repo: str | None = None,
    pull_request: int | None = None,
    event: GitHubEventKind = GitHubEventKind.ISSUE_COMMENT,
    visibility: RepositoryVisibility = RepositoryVisibility.PUBLIC,
    granted_scopes: Collection[str] = WORKFLOW_READ_ONLY_SCOPES,
    operation_id: str | None = None,
    inventory_sha256: str | None = None,
    reviews: Sequence[Mapping[str, Any]] = (),
    actor_association: str | None = None,
    actor_user_type: str | None = None,
    trusted_authorized: bool = False,
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
    has_complete_review: bool | None = None,
    now_epoch: float | None = None,
) -> V6MaintainerCommandResult:
    """Parse and execute a PR-resident v6 maintainer command comment."""

    if _SHA1_40_RE.fullmatch(head_sha) is None:
        raise ReviewInputError(
            f"head_sha must be a 40-char lowercase hex SHA, got {head_sha!r}",
            diagnostic="v6_invalid_head_sha",
        )
    if not isinstance(actor, str) or not actor.strip():
        raise ReviewInputError(
            "actor must be a non-empty string",
            diagnostic="v6_invalid_actor",
        )

    resolved_comments: Sequence[Mapping[str, Any]]
    if comments is None:
        if (
            dual_client is None
            or not isinstance(owner, str)
            or not owner.strip()
            or not isinstance(repo, str)
            or not repo.strip()
            or type(pull_request) is not int
            or pull_request <= 0
        ):
            raise ReviewInputError(
                "execute_v6_maintainer_command requires comments or dual_client + PR coordinates",
                diagnostic="v6_maintainer_state_load_failed",
            )
        resolved_comments = read_maintainer_surface(
            dual_client,
            endpoint_id="pr_issue_comments",
            path=f"/repos/{owner}/{repo}/issues/{pull_request}/comments?per_page=100",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            now_epoch=now_epoch,
        )
    else:
        resolved_comments = comments

    verified_records = _extract_verified_records(
        resolved_comments,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
    )
    current_state = _fold_maintainer_state(verified_records, head_sha=head_sha)

    app_slug = expected_bot_login or _DEFAULT_APP_SLUG
    if actor_association is not None:
        is_authorized = authorized_maintainer(
            login=actor,
            user_type=actor_user_type or "User",
            association=actor_association,
            app_slug=app_slug,
        )
    elif trusted_authorized is True:
        is_authorized = actor.casefold() != app_slug.casefold() and (
            actor_user_type is None or str(actor_user_type).lower() != "bot"
        )
    else:
        is_authorized = False

    if not is_authorized:
        return V6MaintainerCommandResult(
            action="unauthorized",
            applied=False,
            paused=current_state.paused,
            reply_body=f"@{escape_markdown_text(actor)} is not authorized to run ReviewSensei maintainer commands (requires OWNER, MEMBER, or COLLABORATOR).",
            updated_state=current_state,
            diagnostic="v6_unauthorized_maintainer_command",
        )

    try:
        command = parse_maintainer_command(body, actor=actor, head_sha=head_sha)
    except ReviewInputError as exc:
        return V6MaintainerCommandResult(
            action="invalid-command",
            applied=False,
            paused=current_state.paused,
            reply_body=f"Invalid maintainer command: {redact_secrets(str(exc))}",
            updated_state=current_state,
            diagnostic="v6_invalid_maintainer_command",
        )

    if command is None:
        return V6MaintainerCommandResult(
            action="not-a-command",
            applied=False,
            paused=current_state.paused,
            reply_body="",
            updated_state=current_state,
            diagnostic="not_a_command",
        )

    coord_owner, coord_repo, coord_pr, allow_in_memory_binding = (
        _resolve_manifest_pr_coordinates(
            resolved_comments,
            owner=owner,
            repo=repo,
            pull_request=pull_request,
        )
    )
    snapshot = _collect_ledger_snapshot(
        verified_records,
        head_sha=head_sha,
        dual_client=dual_client,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        now_epoch=now_epoch,
        reviews=reviews,
        owner=coord_owner,
        repo=coord_repo,
        pull_request=coord_pr,
        allow_in_memory_binding=allow_in_memory_binding,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
    )
    current_state = replace(
        current_state,
        finding_targets_by_head=MappingProxyType({head_sha: snapshot.target_history}),
    )
    effective_complete_review = (
        has_complete_review
        if has_complete_review is not None
        else snapshot.has_complete_review
    )
    effective_inventory_sha = (
        inventory_sha256
        if isinstance(inventory_sha256, str) and inventory_sha256.strip()
        else snapshot.inventory_sha256
    )
    effective_op_id = operation_id or f"v6:cmd:{head_sha[:12]}:{command.action}"
    now_iso = _utc_iso(now_epoch)
    scope_diag: str | None = (
        "v6_rename_lookup_unverified"
        if snapshot.rename_lookup_failed
        else (
            "v6_batch_scope_unverified"
            if snapshot.unverified_current_batch_scope
            else None
        )
    )
    allow_approval_recheck = (
        not snapshot.unverified_current_batch_scope
        and not snapshot.rename_lookup_failed
    )

    if command.action == "status":
        reply = _format_status_reply(snapshot=snapshot, state=current_state)
        return V6MaintainerCommandResult(
            action="status",
            applied=False,
            paused=current_state.paused,
            reply_body=reply,
            updated_state=current_state,
            diagnostic=scope_diag if snapshot.rename_lookup_failed else None,
        )

    if command.action == "pause":
        reply = (
            f"Automated ReviewSensei reviews are now **paused** (head `{head_sha[:12]}`). "
            "Comment `@reviewsensei review continue` to resume."
        )
        record = _build_next_state_record(
            previous_state=current_state,
            operation_id=effective_op_id,
            head_sha=head_sha,
            paused=True,
            actor=actor,
            updated_at=now_iso,
        )
        next_state = _apply_maintainer_state_record(current_state, record)
        return V6MaintainerCommandResult(
            action="pause",
            applied=True,
            paused=True,
            reply_body=reply,
            state_record=record,
            state_comment_body=format_maintainer_state_comment(record, summary=reply),
            updated_state=next_state,
        )

    if command.action == "continue":
        trigger_review = not effective_complete_review
        reply = (
            f"Automated ReviewSensei reviews **resumed** for `{head_sha[:12]}`; "
            + (
                "no complete review exists for this head, so a review will be triggered."
                if trigger_review
                else "the current head already has a complete review."
            )
        )
        record = _build_next_state_record(
            previous_state=current_state,
            operation_id=effective_op_id,
            head_sha=head_sha,
            paused=False,
            actor=actor,
            updated_at=now_iso,
        )
        next_state = _apply_maintainer_state_record(current_state, record)
        return V6MaintainerCommandResult(
            action="continue",
            applied=True,
            paused=False,
            reply_body=reply,
            state_record=record,
            state_comment_body=format_maintainer_state_comment(record, summary=reply),
            updated_state=next_state,
            should_trigger_review=trigger_review,
        )

    if command.action == "verify":
        if current_state.paused:
            return V6MaintainerCommandResult(
                action="verify",
                applied=False,
                paused=True,
                reply_body=(
                    f"Automated ReviewSensei reviews are currently **paused** on `{head_sha[:12]}`; "
                    "`@reviewsensei verify` cannot trigger a verification review while paused. "
                    "Comment `@reviewsensei review continue` first."
                ),
                updated_state=current_state,
                should_trigger_review=False,
                should_refresh_check=False,
                should_recheck_approval=False,
                diagnostic="v6_paused_by_maintainer",
            )
        active_disps = current_state.dispositions_for_head(head_sha)
        disp_note = (
            f" ({len(active_disps)} active head-bound disposition(s) loaded)"
            if active_disps
            else ""
        )
        reply = (
            f"Rechecking the recorded review of `{head_sha[:12]}`{disp_note} "
            "for check and native approval eligibility."
            if effective_complete_review
            else f"Requesting a fresh verification review for `{head_sha[:12]}`{disp_note}."
        )
        return V6MaintainerCommandResult(
            action="verify",
            applied=True,
            paused=False,
            reply_body=reply,
            updated_state=current_state,
            should_trigger_review=not effective_complete_review,
            should_refresh_check=True,
            should_recheck_approval=allow_approval_recheck,
            diagnostic=scope_diag if not allow_approval_recheck else None,
        )

    if command.action == "reenroll":
        trigger_review = not effective_complete_review
        reply = (
            f"Re-enrolled `{head_sha[:12]}` cleanly (v6 sessions have no round-count cap)"
            + ("; triggering review." if trigger_review else ".")
        )
        record = _build_next_state_record(
            previous_state=current_state,
            operation_id=effective_op_id,
            head_sha=head_sha,
            paused=False,
            actor=actor,
            updated_at=now_iso,
        )
        next_state = _apply_maintainer_state_record(current_state, record)
        return V6MaintainerCommandResult(
            action="reenroll",
            applied=True,
            paused=False,
            reply_body=reply,
            state_record=record,
            state_comment_body=format_maintainer_state_comment(record, summary=reply),
            updated_state=next_state,
            should_trigger_review=trigger_review,
        )

    if command.action in _FINDING_DISPOSITION_ACTIONS:
        references = command.finding_references or (
            (command.finding_reference,)
            if command.finding_reference is not None
            else ()
        )
        fingerprints = command.finding_fingerprints or (
            (command.finding_fingerprint,)
            if command.finding_fingerprint is not None and not references
            else ()
        )
        resolved_pairs, err_diag, err_reply = _resolve_disposition_targets(
            references=references,
            fingerprints=fingerprints,
            snapshot=snapshot,
        )
        if err_diag is not None or not resolved_pairs:
            return V6MaintainerCommandResult(
                action=command.action,
                applied=False,
                paused=current_state.paused,
                reply_body=err_reply
                or f"Could not resolve target finding on head `{head_sha[:12]}`.",
                updated_state=current_state,
                diagnostic=err_diag or "v6_disposition_target_not_found",
            )

        existing_for_head = current_state.dispositions_for_head(head_sha)
        existing_triples = {
            (d.head_sha, d.fingerprint, d.action): d for d in existing_for_head
        }
        new_disps = tuple(
            V6MaintainerDisposition(
                fingerprint=fp,
                action=command.action,
                reason=command.reason or "override",
                actor=actor,
                head_sha=head_sha,
                recorded_at=now_iso,
                finding_reference=ref_label,
            )
            for fp, ref_label in resolved_pairs
            if (head_sha, fp, command.action) not in existing_triples
        )
        resolved_fps = tuple(fp for fp, _ in resolved_pairs)
        target_labels = ", ".join(
            f"`{ref_label or fp[:12]}`" for fp, ref_label in resolved_pairs
        )
        if not new_disps:
            already_disps = tuple(
                existing_triples[(head_sha, fp, command.action)]
                for fp, _ in resolved_pairs
            )
            reply = (
                f"Human disposition (`{command.action}`) is already recorded for {target_labels} "
                f"on head `{head_sha[:12]}`. Refreshing check run and approval eligibility."
            )
            return V6MaintainerCommandResult(
                action=command.action,
                applied=True,
                paused=current_state.paused,
                reply_body=reply,
                state_record=None,
                state_comment_body=None,
                updated_state=current_state,
                should_refresh_check=True,
                should_recheck_approval=allow_approval_recheck,
                resolved_fingerprints=resolved_fps,
                dispositions=already_disps,
                diagnostic=scope_diag if not allow_approval_recheck else None,
            )
        reply = (
            f"Recorded human disposition (`{command.action}`) for {target_labels} "
            f"on head `{head_sha[:12]}` (human decision; not an independently verified fix). "
            "Refreshing check run and approval eligibility."
        )
        record = _build_next_state_record(
            previous_state=current_state,
            operation_id=effective_op_id,
            head_sha=head_sha,
            paused=current_state.paused,
            extra_dispositions=new_disps,
            actor=actor,
            updated_at=now_iso,
        )
        next_state = _apply_maintainer_state_record(current_state, record)
        return V6MaintainerCommandResult(
            action=command.action,
            applied=True,
            paused=current_state.paused,
            reply_body=reply,
            state_record=record,
            state_comment_body=format_maintainer_state_comment(record, summary=reply),
            updated_state=next_state,
            should_refresh_check=True,
            should_recheck_approval=allow_approval_recheck,
            resolved_fingerprints=resolved_fps,
            dispositions=new_disps,
            diagnostic=scope_diag if not allow_approval_recheck else None,
        )

    if command.action == "accept-coverage-uncertainty":
        token = _head_binding_token(head_sha, effective_inventory_sha)
        cov_fp = hashlib.sha256(
            f"coverage:{head_sha}:{effective_inventory_sha or ''}".encode("utf-8")
        ).hexdigest()
        cov_disp = V6MaintainerDisposition(
            fingerprint=cov_fp,
            action="accept-coverage-uncertainty",
            reason=command.reason or "coverage uncertainty accepted",
            actor=actor,
            head_sha=head_sha,
            recorded_at=now_iso,
            inventory_sha256=effective_inventory_sha,
        )
        inv_note = (
            f" (inventory `{effective_inventory_sha[:12]}`)"
            if effective_inventory_sha
            else ""
        )
        reply = (
            f"Accepted partial coverage uncertainty for head `{head_sha[:12]}`{inv_note}. "
            "Refreshing check run and approval eligibility."
        )
        record = _build_next_state_record(
            previous_state=current_state,
            operation_id=effective_op_id,
            head_sha=head_sha,
            paused=current_state.paused,
            extra_dispositions=(cov_disp,),
            extra_coverage_token=token,
            actor=actor,
            updated_at=now_iso,
        )
        next_state = _apply_maintainer_state_record(current_state, record)
        return V6MaintainerCommandResult(
            action="accept-coverage-uncertainty",
            applied=True,
            paused=current_state.paused,
            reply_body=reply,
            state_record=record,
            state_comment_body=format_maintainer_state_comment(record, summary=reply),
            updated_state=next_state,
            should_refresh_check=True,
            should_recheck_approval=allow_approval_recheck,
            dispositions=(cov_disp,),
            diagnostic=scope_diag if not allow_approval_recheck else None,
        )

    if command.action == "approve-media":
        token = _head_binding_token(head_sha, effective_inventory_sha)
        media_fp = hashlib.sha256(
            f"media:{head_sha}:{effective_inventory_sha or ''}".encode("utf-8")
        ).hexdigest()
        media_disp = V6MaintainerDisposition(
            fingerprint=media_fp,
            action="approve-media",
            reason=command.reason or "media files reviewed and approved",
            actor=actor,
            head_sha=head_sha,
            recorded_at=now_iso,
            inventory_sha256=effective_inventory_sha,
        )
        inv_note = (
            f" (inventory `{effective_inventory_sha[:12]}`)"
            if effective_inventory_sha
            else ""
        )
        reply = (
            f"Recorded media/binary file approval for head `{head_sha[:12]}`{inv_note}. "
            "Refreshing check run and approval eligibility."
        )
        record = _build_next_state_record(
            previous_state=current_state,
            operation_id=effective_op_id,
            head_sha=head_sha,
            paused=current_state.paused,
            extra_dispositions=(media_disp,),
            extra_media_token=token,
            actor=actor,
            updated_at=now_iso,
        )
        next_state = _apply_maintainer_state_record(current_state, record)
        return V6MaintainerCommandResult(
            action="approve-media",
            applied=True,
            paused=current_state.paused,
            reply_body=reply,
            state_record=record,
            state_comment_body=format_maintainer_state_comment(record, summary=reply),
            updated_state=next_state,
            should_refresh_check=True,
            should_recheck_approval=allow_approval_recheck,
            dispositions=(media_disp,),
            diagnostic=scope_diag if not allow_approval_recheck else None,
        )

    raise ReviewInputError(
        f"unsupported maintainer command action: {command.action!r}",
        diagnostic="v6_invalid_maintainer_command",
    )


def record_reassessed_human_fingerprints(
    *,
    previous_state: V6MaintainerState,
    operation_id: str,
    head_sha: str,
    cleared_fingerprints: Sequence[str],
    actor: str = _DEFAULT_APP_SLUG,
    updated_at: str | None = None,
) -> tuple[MaintainerStateRecord | None, V6MaintainerState]:
    """Append newly cleared ADR 0061 human-review fingerprints to ``MaintainerStateRecord``."""

    if _SHA1_40_RE.fullmatch(head_sha) is None:
        raise ReviewInputError(
            f"head_sha must be a 40-char lowercase hex SHA, got {head_sha!r}",
            diagnostic="v6_invalid_head_sha",
        )
    existing = previous_state.reassessed_fingerprints_for_head(head_sha)
    new_fps: list[str] = []
    for raw_fp in cleared_fingerprints:
        if not isinstance(raw_fp, str):
            continue
        normalized = raw_fp.strip().lower()
        if (
            _HEX_16_64_RE.fullmatch(normalized) is not None
            and normalized not in existing
            and normalized not in new_fps
        ):
            new_fps.append(normalized)
    if not new_fps:
        return None, previous_state
    record = _build_next_state_record(
        previous_state=previous_state,
        operation_id=operation_id,
        head_sha=head_sha,
        paused=previous_state.paused,
        extra_reassessed_fingerprints=new_fps,
        actor=actor,
        updated_at=updated_at or _utc_iso(),
    )
    return record, _apply_maintainer_state_record(previous_state, record)


__all__ = [
    "AUTHORIZED_ASSOCIATIONS",
    "MAINTAINER_STATE_SCHEMA",
    "V6MaintainerCommandResult",
    "V6MaintainerDisposition",
    "V6MaintainerState",
    "V6LedgerIntegrityError",
    "execute_v6_maintainer_command",
    "format_maintainer_state_comment",
    "load_v6_maintainer_state",
    "record_reassessed_human_fingerprints",
]
