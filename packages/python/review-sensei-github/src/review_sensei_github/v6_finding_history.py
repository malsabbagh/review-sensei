"""Cross-push finding history loading, trust verification, and reconciliation (Gap #8).

Loads prior PR findings read-only via ``WORKFLOW_GITHUB_TOKEN`` strictly from
verified App-authored v6 ledger markers (``UnresolvedResultRecord`` /
``ResultManifestRecord`` + ``ResultPartRecord``) or App-authored published
reviews on an earlier ``head_sha != current_head_sha``.

Critical invariant:
    Omission of a prior finding from a subsequent review NEVER automatically
    establishes a fix. A prior finding is marked ``"resolved"`` (with lifecycle
    state ``"fixed"`` and included in ``resolved_finding_fingerprints``) ONLY
    when explicit verification/lifecycle evidence confirms it fixed OR when the
    finding's file/hunk was modified between ``prior_head_sha`` and
    ``head_sha`` and the complete current review covering that file/hunk no
    longer reports it.
"""

from __future__ import annotations

import difflib
import re
import time
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property
from types import MappingProxyType
from typing import Any

from review_sensei.bounded_evidence import (
    AuthenticatedPart,
    EvidenceReadBudget,
    read_partitioned_evidence,
)
from review_sensei.context import (
    comment_defect_kind,
    finding_lifecycle_for_comment,
    stable_concern_identity,
    stable_finding_fingerprint,
)
from review_sensei.diff import DiffAnalysis, analyze_diff
from review_sensei.errors import ReviewInputError, ReviewSenseiError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import (
    FindingLifecycleRecord,
    ReviewComment,
    ReviewResult,
)
from review_sensei.presentation import (
    escape_markdown_label,
    escape_markdown_text,
    finding_identifier,
    humanize_lens,
)
from review_sensei.validation import DEFAULT_REVIEW_LIMITS

from .errors import GitHubHTTPError, GitHubResponseTooLargeError
from .publication import _FINDING_INSTANCE_RE, _FINDING_MARKER_RE, _FINDING_MARKER_V2_RE
from .v6_credential_matrix import (
    CredentialKind,
    GitHubEventKind,
    RepositoryVisibility,
)
from .v6_finding_targets import FindingTarget, FindingTargets
from .v6_pagination import NoProgressGuard, PaginatedRecord, StabilityVerifiedPaginator
from .v6_recovery_ledger import (
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    V6LedgerRecord,
    _to_json_compatible,
    canonical_sha256,
    extract_v6_record_markers,
    verify_app_authored_record,
)
from .v6_review_reads import RAW_BLOB_MEDIA, GitBlob, complete_tree_entries
from .v6_transport import DualCredentialGitHubClient, DualCredentialTransport

_HEX_40_RE = re.compile(r"^[0-9a-f]{40}$")
_WORD_RE = re.compile(r"[a-z0-9_]{3,}")
_COMPARE_MAX_FILES_THRESHOLD = 300
_MAX_PRIOR_INSTRUCTIONS_BYTES = 8192
_MAX_PRIOR_SNIPPET_CHARS = 200
_LINE_PROXIMITY_WINDOW = 3
MAX_PRIOR_VERIFICATION_DIFF_BYTES = 24 * 1024
_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "this",
        "that",
        "from",
        "when",
        "where",
        "which",
        "into",
        "not",
        "are",
        "was",
        "were",
        "will",
        "can",
        "may",
        "should",
        "could",
        "would",
        "line",
        "file",
        "code",
        "check",
    }
)


class _ReadOnlyAppTransport:
    """Fail-closed placeholder ensuring history reads never touch App credentials."""

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: dict[str, Any] | None = None,
        timeout_seconds: float | None = None,
    ) -> tuple[int, Mapping[str, str], Any]:
        raise ReviewInputError(
            f"refusing App broker call {method} {path} during read-only finding history fetch",
            diagnostic="v6_no_active_write_lease",
        )


def _is_40_hex(value: Any) -> bool:
    return isinstance(value, str) and _HEX_40_RE.fullmatch(value) is not None


@dataclass(frozen=True)
class PriorFinding:
    """Structured prior PR finding extracted from an App-authored source."""

    fingerprint: str
    path: str
    line: int | None
    side: str
    body: str
    severity: str | None = None
    blocking: bool | None = None
    category: str | None = None
    prior_head_sha: str = ""
    symbol: str | None = None
    defect_kind: str | None = None
    evidence_id: str | None = None
    concern: str | None = None
    effective_blocking: bool | None = None
    needs_human: bool = False

    @property
    def blocks_approval(self) -> bool:
        """Return whether this prior finding blocks approval."""

        return self.comment.blocks_approval

    @cached_property
    def comment(self) -> ReviewComment:
        return ReviewComment(
            path=self.path,
            line=self.line,
            side=self.side,
            body=self.body,
            severity=self.severity,
            blocking=self.blocking,
            effective_blocking=self.effective_blocking,
            needs_human=self.needs_human,
            category=self.category,
            symbol=self.symbol,
            defect_kind=self.defect_kind,
            evidence_id=self.evidence_id,
        )

    @cached_property
    def instance(self) -> str:
        return finding_instance_fingerprint(self.comment)

    def to_dict(self) -> dict[str, Any]:
        """Serialize into a JSON-compatible mapping for ledger carry-forward."""

        payload: dict[str, Any] = {
            "fingerprint": self.fingerprint,
            "path": self.path,
            "side": self.side,
            "body": self.body,
            "prior_head_sha": self.prior_head_sha,
        }
        if self.line is not None:
            payload["line"] = self.line
        if self.severity is not None:
            payload["severity"] = self.severity
        if self.blocking is not None:
            payload["blocking"] = self.blocking
        if self.category is not None:
            payload["category"] = self.category
        if self.symbol is not None:
            payload["symbol"] = self.symbol
        if self.defect_kind is not None:
            payload["defect_kind"] = self.defect_kind
        if self.evidence_id is not None:
            payload["evidence_id"] = self.evidence_id
        if self.concern is not None:
            payload["concern"] = self.concern
        if self.effective_blocking is not None:
            payload["effective_blocking"] = self.effective_blocking
        if self.needs_human:
            payload["needs_human"] = True
        return payload

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any],
        *,
        prior_head_sha: str,
    ) -> PriorFinding | None:
        """Build a validated ``PriorFinding`` from a raw dict, or ``None`` if invalid."""

        if not isinstance(raw, Mapping):
            return None
        path = raw.get("path")
        body = raw.get("body")
        if not isinstance(path, str) or not path.strip():
            return None
        if not isinstance(body, str) or not body.strip():
            return None

        raw_line = raw.get("line")
        line: int | None = raw_line if type(raw_line) is int and raw_line >= 1 else None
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

        severity = _opt_str("severity")
        category = _opt_str("category")
        symbol = _opt_str("symbol")
        defect_kind = _opt_str("defect_kind")
        evidence_id = _opt_str("evidence_id")
        blocking = _opt_bool("blocking")
        effective_blocking = _opt_bool("effective_blocking")
        needs_human = bool(_opt_bool("needs_human") or False)
        finding_head = _opt_str("prior_head_sha") or prior_head_sha

        try:
            comment = ReviewComment(
                path=path,
                line=line,
                body=body,
                blocking=blocking,
                severity=severity,
                category=category,
                symbol=symbol,
                defect_kind=defect_kind,
                evidence_id=evidence_id,
                side=side,
                effective_blocking=effective_blocking,
                needs_human=needs_human,
            )
            lifecycle = finding_lifecycle_for_comment(comment)
        except ReviewSenseiError:
            return None

        raw_fp = raw.get("fingerprint")
        if (
            isinstance(raw_fp, str)
            and len(raw_fp) == 64
            and all(ch in "0123456789abcdef" for ch in raw_fp)
        ):
            fingerprint = raw_fp
        else:
            fingerprint = lifecycle.fingerprint

        raw_concern = raw.get("concern")
        if (
            isinstance(raw_concern, str)
            and len(raw_concern) == 64
            and all(ch in "0123456789abcdef" for ch in raw_concern)
        ):
            concern: str | None = raw_concern
        else:
            concern = lifecycle.concern

        return cls(
            fingerprint=fingerprint,
            path=comment.path,
            line=comment.line,
            side=comment.side,
            body=comment.body,
            severity=comment.severity,
            blocking=comment.blocking,
            category=comment.category,
            prior_head_sha=finding_head,
            symbol=comment.symbol,
            defect_kind=comment.defect_kind,
            evidence_id=comment.evidence_id,
            concern=concern,
            effective_blocking=comment.effective_blocking,
            needs_human=comment.needs_human,
        )


@dataclass(frozen=True)
class PriorFindingHistory:
    """Verified App-authored finding history and incremental diff for an earlier PR head."""

    prior_head_sha: str | None = None
    prior_findings: tuple[PriorFinding, ...] = ()
    incremental_changed_paths: tuple[str, ...] = ()
    incremental_changed_lines: Mapping[str, frozenset[int]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    incremental_deleted_lines: Mapping[str, frozenset[int]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    incremental_removed_paths: tuple[str, ...] = ()
    incremental_diff_text: str = ""
    incremental_diff_covered_paths: tuple[str, ...] = ()
    source: str = "none"
    incremental_renames: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )


@dataclass(frozen=True)
class PriorFindingResolution:
    """Reconciliation status for one prior finding on the current push."""

    fingerprint: str
    path: str
    line: int | None
    side: str
    prior_head_sha: str
    status: str
    lifecycle_state: str
    reason: str


@dataclass(frozen=True)
class FindingHistoryReconciliation:
    """Complete cross-push reconciliation output for the current review."""

    prior_head_sha: str | None
    resolutions: tuple[PriorFindingResolution, ...]
    resolved_finding_fingerprints: tuple[str, ...]
    carried_forward_findings: tuple[PriorFinding, ...]
    finding_lifecycles: tuple[FindingLifecycleRecord, ...]


def _reconstruct_partitioned_unresolved_record(
    *,
    owner: str,
    repo: str,
    pull_request: int,
    manifest_rec: ResultManifestRecord,
    result_parts: Sequence[ResultPartRecord],
) -> UnresolvedResultRecord | None:
    """Safely reconstruct a partitioned ``ResultManifestRecord``, or return ``None``."""

    manifest_dict = _to_json_compatible(manifest_rec.manifest)
    if not isinstance(manifest_dict, Mapping):
        return None
    binding = manifest_dict.get("binding")
    if not isinstance(binding, Mapping):
        return None
    if (
        binding.get("repository") != f"{owner}/{repo}"
        or binding.get("pull_request") != pull_request
        or (binding.get("head_sha") or binding.get("pr_head_sha"))
        != manifest_rec.pr_head_sha
    ):
        return None
    producer = binding.get("producer")
    if not isinstance(producer, str) or not producer:
        return None

    parts_by_id = {
        part.record_id: part
        for part in result_parts
        if part.operation_id == manifest_rec.operation_id
        and part.pr_head_sha == manifest_rec.pr_head_sha
        and part.payload_sha256 == manifest_rec.payload_sha256
    }
    manifest_parts = manifest_dict.get("parts")
    if not isinstance(manifest_parts, list) or len(manifest_parts) != len(
        manifest_rec.part_record_ids
    ):
        return None

    storage_to_part: dict[str, ResultPartRecord] = {}
    for idx, (part_rec_id, manifest_ref) in enumerate(
        zip(manifest_rec.part_record_ids, manifest_parts)
    ):
        if not isinstance(manifest_ref, Mapping):
            return None
        storage_id = manifest_ref.get("storage_id")
        part_rec = parts_by_id.get(part_rec_id)
        if not isinstance(storage_id, str) or part_rec is None:
            return None
        if part_rec.part_index != idx or part_rec.part_count != len(
            manifest_rec.part_record_ids
        ):
            return None
        if (
            canonical_sha256(_to_json_compatible(part_rec.part_payload))
            != part_rec.part_sha256
        ):
            return None
        storage_to_part[storage_id] = part_rec

    def _read_part(sid: str) -> AuthenticatedPart:
        part_rec = storage_to_part.get(sid)
        if part_rec is None:
            raise ReviewInputError(f"missing result part {sid!r}")
        return AuthenticatedPart(
            document=_to_json_compatible(part_rec.part_payload),
            producer=producer,
        )

    try:
        restored = read_partitioned_evidence(
            manifest_dict,
            reader=_read_part,
            expected_binding=binding,
            budget=EvidenceReadBudget(),
        )
    except ReviewSenseiError:
        return None

    if not isinstance(restored, Mapping) or not isinstance(
        restored.get("findings_payload"), list
    ):
        return None
    raw_findings = restored["findings_payload"]
    if any(not isinstance(item, Mapping) for item in raw_findings):
        return None
    restored_findings = tuple(dict(item) for item in raw_findings)
    if canonical_sha256(restored_findings) != manifest_rec.payload_sha256:
        return None
    try:
        return UnresolvedResultRecord(
            record_id=manifest_rec.record_id,
            operation_id=manifest_rec.operation_id,
            pr_head_sha=manifest_rec.pr_head_sha,
            payload_sha256=manifest_rec.payload_sha256,
            findings_payload=restored_findings,
            required_evidence_digests=manifest_rec.required_evidence_digests,
            artifact_cache_sha256=manifest_rec.artifact_cache_sha256,
        )
    except ReviewSenseiError:
        return None


def _is_mention_reply_payload(findings_payload: Sequence[Mapping[str, Any]]) -> bool:
    return (
        len(findings_payload) == 1
        and findings_payload[0].get("schema") == "reviewsensei:v6:mention-reply:v1"
    )


def _extract_findings_from_unresolved_record(
    record: UnresolvedResultRecord,
) -> tuple[PriorFinding, ...]:
    """Extract active prior findings from a verified ``UnresolvedResultRecord``."""

    payloads = record.findings_payload
    if not payloads or _is_mention_reply_payload(payloads):
        return ()

    raw_items: list[Mapping[str, Any]] = []
    resolved_fps: set[str] = set()
    first = payloads[0]
    if first.get("_v6_review_envelope") == "reviewsensei:v6:review_envelope:v1":
        raw_resolved = first.get("resolved_finding_fingerprints")
        if isinstance(raw_resolved, Sequence) and not isinstance(
            raw_resolved, (str, bytes, bytearray)
        ):
            for fp in raw_resolved:
                if isinstance(fp, str):
                    resolved_fps.add(fp)
        raw_lifecycles = first.get("finding_lifecycles")
        if isinstance(raw_lifecycles, Sequence) and not isinstance(
            raw_lifecycles, (str, bytes, bytearray)
        ):
            for lc in raw_lifecycles:
                if (
                    isinstance(lc, Mapping)
                    and lc.get("state") in {"fixed", "outdated"}
                    and isinstance(lc.get("fingerprint"), str)
                ):
                    resolved_fps.add(lc["fingerprint"])

        findings_list = first.get("findings")
        if isinstance(findings_list, Sequence) and not isinstance(
            findings_list, (str, bytes, bytearray)
        ):
            raw_items.extend(
                item for item in findings_list if isinstance(item, Mapping)
            )
        else:
            comments_list = first.get("comments")
            if isinstance(comments_list, Sequence) and not isinstance(
                comments_list, (str, bytes, bytearray)
            ):
                raw_items.extend(
                    item for item in comments_list if isinstance(item, Mapping)
                )

        carried_list = first.get("carried_forward_findings")
        if isinstance(carried_list, Sequence) and not isinstance(
            carried_list, (str, bytes, bytearray)
        ):
            raw_items.extend(item for item in carried_list if isinstance(item, Mapping))
    else:
        raw_items.extend(item for item in payloads if isinstance(item, Mapping))

    rows = parse_carried_forward_findings(raw_items, prior_head_sha=record.pr_head_sha)
    resolved = FindingTargets(
        FindingTarget.for_comment(finding.comment, row) for finding, row in rows
    ).cleared_instances(resolved_fps)
    return tuple(finding for finding, _ in rows if finding.instance not in resolved)


def _distinct_prior_findings(
    findings: Iterable[PriorFinding],
) -> tuple[PriorFinding, ...]:
    rows: dict[str, PriorFinding] = {}
    for finding in findings:
        previous = rows.get(finding.instance)
        if previous is None or (finding.blocks_approval, finding.needs_human) > (
            previous.blocks_approval,
            previous.needs_human,
        ):
            rows[finding.instance] = finding
    return tuple(rows.values())


def _scan_rest_safely(
    paginator: StabilityVerifiedPaginator,
    *,
    endpoint_id: str,
    path: str,
    operation_id: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    now_epoch: float,
) -> tuple[PaginatedRecord, ...]:
    guard = NoProgressGuard(
        operation_id=operation_id,
        recovery_phase="history_scan",
    )
    try:
        result = paginator.scan_rest(
            endpoint_id=endpoint_id,
            path=path,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            progress_guard=guard,
            phase_name=f"history_{endpoint_id}",
            now_epoch=now_epoch,
        )
        return result.records
    except (ReviewSenseiError, ValueError, TypeError):
        return ()


def _format_compare_file_diff(entry: Mapping[str, Any]) -> str:
    filename = str(entry["filename"])
    patch = str(entry["patch"])
    patch_body = patch if patch.endswith("\n") else f"{patch}\n"
    if patch_body.startswith("diff --git "):
        return patch_body
    status = str(entry.get("status") or "modified")
    prev = entry.get("previous_filename")
    old_name = str(prev) if isinstance(prev, str) and prev.strip() else filename
    old_header = "/dev/null" if status == "added" else f"a/{old_name}"
    new_header = "/dev/null" if status == "removed" else f"b/{filename}"
    return (
        f"diff --git a/{old_name} b/{filename}\n"
        f"--- {old_header}\n"
        f"+++ {new_header}\n"
        f"{patch_body}"
    )


def _fetch_tree_blobs(
    *,
    read_client: DualCredentialGitHubClient,
    owner: str,
    repo: str,
    tree_ref: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    clock: Callable[[], float],
) -> dict[str, tuple[str, str, str]] | None:
    """Return ``{path: (sha, mode, type)}`` for ``tree_ref``, or ``None`` if unavailable."""

    try:
        resp = read_client.execute(
            "git_tree",
            method="GET",
            path=f"/repos/{owner}/{repo}/git/trees/{tree_ref}?recursive=1",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
            now_epoch=clock(),
        )
    except (ReviewSenseiError, ValueError, TypeError):
        return None
    if resp.status != 200 or not isinstance(resp.body, Mapping):
        return None
    try:
        return {
            path: (sha, mode, kind)
            for path, sha, mode, kind in complete_tree_entries(resp.body)
            if kind != "tree"
        }
    except ReviewInputError:
        return None


def _fetch_blob_text(
    *,
    read_client: DualCredentialGitHubClient,
    owner: str,
    repo: str,
    blob_sha: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    clock: Callable[[], float],
) -> str | None:
    import base64

    try:
        resp = read_client.execute(
            "git_blob",
            method="GET",
            path=f"/repos/{owner}/{repo}/git/blobs/{blob_sha}",
            headers={"Accept": RAW_BLOB_MEDIA},
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
            now_epoch=clock(),
        )
    except (ReviewSenseiError, ValueError, TypeError):
        return None
    if resp.status == 200 and isinstance(resp.body, GitBlob):
        return resp.body.text
    if resp.status != 200 or not isinstance(resp.body, Mapping):
        return None
    content = resp.body.get("content")
    encoding = str(resp.body.get("encoding") or "base64").lower()
    if not isinstance(content, str):
        return None
    try:
        if encoding == "base64":
            raw = base64.b64decode(content, validate=False)
        elif encoding == "utf-8":
            raw = content.encode("utf-8")
        else:
            return None
    except Exception:
        return None
    if b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def verified_diff_renames(diff_text: str | None) -> Mapping[str, str]:
    """Return only old-to-new path pairs established by the parsed diff."""
    if not diff_text:
        return {}
    try:
        return dict(analyze_diff(diff_text).renamed_paths)
    except ReviewSenseiError:
        return {}


def paths_with_rename_sources(
    paths: Collection[str], renames: Mapping[str, str]
) -> set[str]:
    assigned = set(paths)
    return assigned | {old for old, new in renames.items() if new in assigned}


def _parse_diff_into_line_maps(
    diff_text: str,
    *,
    changed_paths: list[str],
    changed_lines: dict[str, frozenset[int]],
    deleted_lines: dict[str, frozenset[int]],
    removed_paths: list[str],
    renames: dict[str, str],
) -> None:
    if not diff_text.strip():
        return
    try:
        analysis = analyze_diff(
            diff_text,
            limits=DEFAULT_REVIEW_LIMITS,
            allow_incomplete=True,
            max_bytes=max(
                DEFAULT_REVIEW_LIMITS.max_diff_bytes,
                len(diff_text.encode("utf-8")),
            ),
            max_lines=max(
                DEFAULT_REVIEW_LIMITS.max_diff_lines,
                diff_text.count("\n") + 1,
            ),
        )
    except ReviewSenseiError:
        return

    for path in analysis.changed_paths:
        if path not in changed_paths:
            changed_paths.append(path)
    renames.update(analysis.renamed_paths)
    for rec in analysis.file_records:
        if rec.new_path is None and rec.old_path:
            if rec.old_path not in removed_paths:
                removed_paths.append(rec.old_path)
            if rec.old_path not in changed_paths:
                changed_paths.append(rec.old_path)
    for path, lines in analysis.changed_lines.items():
        changed_lines[path] = changed_lines.get(path, frozenset()) | lines
    for path, lines in analysis.deleted_lines.items():
        deleted_lines[path] = deleted_lines.get(path, frozenset()) | lines


def _parse_bounded_diff_analysis(diff_text: str) -> DiffAnalysis | None:
    try:
        return analyze_diff(
            diff_text,
            limits=DEFAULT_REVIEW_LIMITS,
            allow_incomplete=True,
            max_bytes=max(
                DEFAULT_REVIEW_LIMITS.max_diff_bytes,
                len(diff_text.encode("utf-8")),
            ),
            max_lines=max(
                DEFAULT_REVIEW_LIMITS.max_diff_lines,
                diff_text.count("\n") + 1,
            ),
        )
    except ReviewSenseiError:
        return None


def _covered_paths_from_analysis(analysis: DiffAnalysis) -> tuple[str, ...]:
    paths: list[str] = []
    seen: set[str] = set()
    for rec in analysis.file_records:
        if rec.binary or not rec.hunks:
            continue
        for path in rec.coverage_paths:
            if path not in seen:
                seen.add(path)
                paths.append(path)
    return tuple(paths)


def _is_clean_complete_analysis(diff_text: str, analysis: DiffAnalysis) -> bool:
    """Return True iff every hunk header in ``diff_text`` closed cleanly with complete body."""

    if not analysis.hunk_records:
        return False
    hunk_headers = sum(1 for line in diff_text.splitlines() if line.startswith("@@ "))
    if len(analysis.hunk_records) != hunk_headers:
        return False
    return analysis.hunk_records[-1].text.endswith("\n")


def _truncated_tail_severs_file_header(
    all_lines: Sequence[str],
    kept_count: int,
    analysis: DiffAnalysis,
) -> bool:
    """Return True when truncation left a non-binary empty-hunk stub mid-header."""

    last_rec = analysis.file_records[-1] if analysis.file_records else None
    if last_rec is None or last_rec.binary or last_rec.hunks:
        return False
    if kept_count >= len(all_lines):
        return False
    return not all_lines[kept_count].startswith("diff --git ")


def _bound_incremental_diff_with_paths(
    diff_text: str,
    *,
    max_bytes: int = MAX_PRIOR_VERIFICATION_DIFF_BYTES,
) -> tuple[str, tuple[str, ...]]:
    """Bound unified diff text to ``max_bytes`` UTF-8 bytes at complete hunk boundaries."""

    if not isinstance(diff_text, str) or not diff_text.strip() or max_bytes <= 0:
        return "", ()
    if len(diff_text.encode("utf-8")) <= max_bytes:
        analysis = _parse_bounded_diff_analysis(diff_text)
        if analysis is None or not _is_clean_complete_analysis(diff_text, analysis):
            return "", ()
        return diff_text, _covered_paths_from_analysis(analysis)

    all_lines = diff_text.splitlines(keepends=True)
    kept: list[str] = []
    used_bytes = 0
    for line in all_lines:
        line_bytes = len(line.encode("utf-8"))
        if used_bytes + line_bytes > max_bytes:
            break
        kept.append(line)
        used_bytes += line_bytes
    if not kept:
        return "", ()

    candidate = "".join(kept)
    analysis = _parse_bounded_diff_analysis(candidate)
    if (
        analysis is not None
        and _is_clean_complete_analysis(candidate, analysis)
        and not _truncated_tail_severs_file_header(all_lines, len(kept), analysis)
    ):
        return candidate, _covered_paths_from_analysis(analysis)

    # Trim any incomplete trailing hunk or severed file header back to a complete boundary.
    for idx in range(len(kept) - 1, -1, -1):
        line = kept[idx]
        is_boundary = line.startswith(("@@ ", "diff --git ")) or (
            line.startswith("--- ")
            and any(nxt.startswith("+++ ") for nxt in kept[idx + 1 : idx + 2])
        )
        if not is_boundary:
            continue
        trimmed = "".join(kept[:idx])
        if not trimmed.strip():
            continue
        trimmed_analysis = _parse_bounded_diff_analysis(trimmed)
        if (
            trimmed_analysis is not None
            and _is_clean_complete_analysis(trimmed, trimmed_analysis)
            and not _truncated_tail_severs_file_header(all_lines, idx, trimmed_analysis)
        ):
            return trimmed, _covered_paths_from_analysis(trimmed_analysis)
    return "", ()


def _bound_incremental_diff_text(
    diff_text: str,
    *,
    max_bytes: int = MAX_PRIOR_VERIFICATION_DIFF_BYTES,
) -> str:
    """Bound unified diff text to ``max_bytes`` UTF-8 bytes at line boundaries."""

    bounded, _ = _bound_incremental_diff_with_paths(diff_text, max_bytes=max_bytes)
    return bounded


def _format_fallback_unified_diff(path: str, diff_lines: Sequence[str]) -> str:
    """Format ``difflib.unified_diff`` lines as a complete newline-terminated file chunk."""

    normalized_lines = [line.rstrip("\r\n") for line in diff_lines]
    body = "\n".join(normalized_lines)
    if not body.endswith("\n"):
        body += "\n"
    return f"diff --git a/{path} b/{path}\n{body}"


def _fetch_incremental_diff_changes(
    *,
    read_client: DualCredentialGitHubClient,
    owner: str,
    repo: str,
    prior_head_sha: str,
    current_head_sha: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    clock: Callable[[], float],
) -> tuple[
    tuple[str, ...],
    Mapping[str, frozenset[int]],
    Mapping[str, frozenset[int]],
    tuple[str, ...],
    str,
    tuple[str, ...],
    Mapping[str, str],
]:
    """Compute changed paths/lines and bounded diff text between ``prior_head_sha`` and ``current_head_sha``."""

    changed_paths: list[str] = []
    changed_lines: dict[str, frozenset[int]] = {}
    deleted_lines: dict[str, frozenset[int]] = {}
    removed_paths: list[str] = []
    renames: dict[str, str] = {}

    compare_path = (
        f"/repos/{owner}/{repo}/compare/{prior_head_sha}...{current_head_sha}"
    )
    try:
        cmp_resp = read_client.execute(
            "pr_compare",
            method="GET",
            path=compare_path,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
            now_epoch=clock(),
        )
        if cmp_resp.status == 200 and isinstance(cmp_resp.body, Mapping):
            status = cmp_resp.body.get("status")
            mb_info = cmp_resp.body.get("merge_base_commit")
            mb_sha = mb_info.get("sha") if isinstance(mb_info, Mapping) else None
            if status == "identical":
                return (
                    (),
                    MappingProxyType({}),
                    MappingProxyType({}),
                    (),
                    "",
                    (),
                    MappingProxyType({}),
                )
            if status == "ahead" or mb_sha == prior_head_sha:
                raw_files = cmp_resp.body.get("files")
                if (
                    isinstance(raw_files, list)
                    and raw_files
                    and len(raw_files) < _COMPARE_MAX_FILES_THRESHOLD
                ):
                    all_ok = True
                    diff_chunks: list[str] = []
                    for entry in raw_files:
                        if not isinstance(entry, Mapping):
                            all_ok = False
                            continue
                        fname = entry.get("filename")
                        if not isinstance(fname, str) or not fname.strip():
                            all_ok = False
                            continue
                        if fname not in changed_paths:
                            changed_paths.append(fname)
                        fstatus = str(entry.get("status") or "modified")
                        prev_name = entry.get("previous_filename")
                        if fstatus == "removed":
                            if fname not in removed_paths:
                                removed_paths.append(fname)
                        elif (
                            fstatus == "renamed"
                            and isinstance(prev_name, str)
                            and prev_name.strip()
                        ):
                            renames[prev_name] = fname
                            if prev_name not in changed_paths:
                                changed_paths.append(prev_name)
                        patch = entry.get("patch")
                        if isinstance(patch, str) and patch.strip():
                            diff_chunks.append(_format_compare_file_diff(entry))
                        elif fstatus not in {"removed", "renamed"}:
                            all_ok = False
                    if all_ok:
                        raw_diff_text = "".join(diff_chunks)
                        if raw_diff_text:
                            _parse_diff_into_line_maps(
                                raw_diff_text,
                                changed_paths=changed_paths,
                                changed_lines=changed_lines,
                                deleted_lines=deleted_lines,
                                removed_paths=removed_paths,
                                renames=renames,
                            )
                        bounded_diff, covered_paths = (
                            _bound_incremental_diff_with_paths(raw_diff_text)
                        )
                        return (
                            tuple(changed_paths),
                            MappingProxyType(changed_lines),
                            MappingProxyType(deleted_lines),
                            tuple(removed_paths),
                            bounded_diff,
                            covered_paths,
                            MappingProxyType(renames),
                        )

                # Try raw unified diff endpoint when compare files lacked patches.
                try:
                    diff_resp = read_client.execute(
                        "pr_compare",
                        method="GET",
                        path=compare_path,
                        headers={"Accept": "application/vnd.github.v3.diff"},
                        event=event,
                        visibility=visibility,
                        granted_scopes=granted_scopes,
                        credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
                        now_epoch=clock(),
                    )
                    if (
                        diff_resp.status == 200
                        and isinstance(diff_resp.body, str)
                        and diff_resp.body.strip()
                    ):
                        _parse_diff_into_line_maps(
                            diff_resp.body,
                            changed_paths=changed_paths,
                            changed_lines=changed_lines,
                            deleted_lines=deleted_lines,
                            removed_paths=removed_paths,
                            renames=renames,
                        )
                        bounded_diff, covered_paths = (
                            _bound_incremental_diff_with_paths(diff_resp.body)
                        )
                        return (
                            tuple(changed_paths),
                            MappingProxyType(changed_lines),
                            MappingProxyType(deleted_lines),
                            tuple(removed_paths),
                            bounded_diff,
                            covered_paths,
                            MappingProxyType(renames),
                        )
                except (
                    GitHubHTTPError,
                    GitHubResponseTooLargeError,
                    ReviewSenseiError,
                ):
                    pass
    except (GitHubHTTPError, GitHubResponseTooLargeError, ReviewSenseiError):
        pass

    # Fallback: direct immutable tree + blob diff between prior_head_sha and current_head_sha.
    changed_paths.clear()
    changed_lines.clear()
    deleted_lines.clear()
    removed_paths.clear()
    renames.clear()
    # Reset partial compare state before running the immutable tree/blob fallback.
    prior_blobs = _fetch_tree_blobs(
        read_client=read_client,
        owner=owner,
        repo=repo,
        tree_ref=prior_head_sha,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        clock=clock,
    )
    head_blobs = _fetch_tree_blobs(
        read_client=read_client,
        owner=owner,
        repo=repo,
        tree_ref=current_head_sha,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        clock=clock,
    )
    if prior_blobs is None or head_blobs is None:
        return (
            (),
            MappingProxyType({}),
            MappingProxyType({}),
            (),
            "",
            (),
            MappingProxyType({}),
        )

    fallback_diff_chunks: list[str] = []

    # Pair only identical, unique blobs disappearing and appearing in these two trees.
    # A duplicate blob or a possible copy is not evidence of a particular move.
    old_counts, new_counts = Counter(prior_blobs.values()), Counter(head_blobs.values())
    added_by_blob = {
        head_blobs[p]: p
        for p in sorted(head_blobs.keys() - prior_blobs.keys())
        if new_counts[head_blobs[p]] == 1
    }
    for old in sorted(prior_blobs.keys() - head_blobs.keys()):
        blob = prior_blobs[old]
        if old_counts[blob] == 1 and blob in added_by_blob:
            renames.setdefault(old, added_by_blob[blob])
    arriving = {new: old for old, new in renames.items()}
    all_paths = sorted(set(prior_blobs.keys()) | set(head_blobs.keys()))
    for path in all_paths:
        if path in renames:
            continue
        old_entry = prior_blobs.get(path)
        if path in arriving:
            # Use the old file as the comparison base for a verified rename.
            source = arriving[path]
            old_entry = prior_blobs.get(source)
        new_entry = head_blobs.get(path)
        if old_entry == new_entry:
            continue
        if path not in changed_paths:
            changed_paths.append(path)
        if old_entry is not None and new_entry is None:
            if path not in removed_paths:
                removed_paths.append(path)
            old_text = _fetch_blob_text(
                read_client=read_client,
                owner=owner,
                repo=repo,
                blob_sha=old_entry[0],
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                clock=clock,
            )
            if old_text is not None:
                deleted_lines[path] = frozenset(
                    range(1, len(old_text.splitlines()) + 1)
                )
                diff_lines = list(
                    difflib.unified_diff(
                        old_text.splitlines(),
                        [],
                        fromfile=f"a/{path}",
                        tofile="/dev/null",
                        lineterm="",
                    )
                )
                if diff_lines:
                    fallback_diff_chunks.append(
                        _format_fallback_unified_diff(path, diff_lines)
                    )
            continue
        if old_entry is None and new_entry is not None:
            new_text = _fetch_blob_text(
                read_client=read_client,
                owner=owner,
                repo=repo,
                blob_sha=new_entry[0],
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                clock=clock,
            )
            if new_text is not None:
                changed_lines[path] = frozenset(
                    range(1, len(new_text.splitlines()) + 1)
                )
                diff_lines = list(
                    difflib.unified_diff(
                        [],
                        new_text.splitlines(),
                        fromfile="/dev/null",
                        tofile=f"b/{path}",
                        lineterm="",
                    )
                )
                if diff_lines:
                    fallback_diff_chunks.append(
                        _format_fallback_unified_diff(path, diff_lines)
                    )
            continue
        assert old_entry is not None and new_entry is not None
        if old_entry[0] == new_entry[0]:
            continue
        old_text = _fetch_blob_text(
            read_client=read_client,
            owner=owner,
            repo=repo,
            blob_sha=old_entry[0],
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            clock=clock,
        )
        new_text = _fetch_blob_text(
            read_client=read_client,
            owner=owner,
            repo=repo,
            blob_sha=new_entry[0],
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            clock=clock,
        )
        if old_text is None or new_text is None:
            continue
        diff_lines = list(
            difflib.unified_diff(
                old_text.splitlines(),
                new_text.splitlines(),
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
                lineterm="",
            )
        )
        if diff_lines:
            file_diff = _format_fallback_unified_diff(path, diff_lines)
            fallback_diff_chunks.append(file_diff)
            _parse_diff_into_line_maps(
                file_diff,
                changed_paths=changed_paths,
                changed_lines=changed_lines,
                deleted_lines=deleted_lines,
                removed_paths=removed_paths,
                renames=renames,
            )

    bounded_diff, covered_paths = _bound_incremental_diff_with_paths(
        "".join(fallback_diff_chunks)
    )
    return (
        tuple(changed_paths),
        MappingProxyType(changed_lines),
        MappingProxyType(deleted_lines),
        tuple(removed_paths),
        bounded_diff,
        covered_paths,
        MappingProxyType(renames),
    )


_STYLED_INLINE_PREFIXES = (
    "🔧 **Required fix**",
    "💬 **Required decision**",
    "ℹ️ **Optional finding**",
)


def _published_body_candidates(explanation: str) -> tuple[str, ...]:
    """Return exact-prose candidates reversing styled inline framing for digest checks."""

    seeds = [explanation]
    if explanation.startswith(_STYLED_INLINE_PREFIXES):
        _, sep, body = explanation.partition("\n\n")
        if sep and body:
            bodies = [body]
            head_part, ev_sep, last_part = body.rpartition("\n\n")
            if ev_sep and last_part.startswith("**Evidence** · "):
                bodies.append(head_part)
            for item in bodies:
                seeds.append(item)
                first, first_sep, rest = item.partition("\n\n")
                if (
                    first.startswith("**")
                    and first.endswith("**")
                    and len(first) >= 4
                    and "\n" not in first
                ):
                    if first_sep and rest:
                        # Either ``first`` was a humanized defect_kind heading...
                        seeds.append(rest)
                        r_first, r_sep, r_rest = rest.partition("\n\n")
                        if (
                            r_first.startswith("**")
                            and r_first.endswith("**")
                            and len(r_first) >= 4
                            and "\n" not in r_first
                        ):
                            seeds.append(
                                f"{r_first[2:-2]}{r_sep}{r_rest}"
                                if r_sep
                                else r_first[2:-2]
                            )
                    # ...or ``first`` was the promoted plain opening paragraph.
                    seeds.append(
                        f"{first[2:-2]}{first_sep}{rest}" if first_sep else first[2:-2]
                    )

    candidates: list[str] = []
    seen: set[str] = set()
    for text in seeds:
        for variant in (
            text,
            text.replace("&lt;!-- reviewsensei:", "<!-- reviewsensei:"),
        ):
            if variant not in seen:
                seen.add(variant)
                candidates.append(variant)
    return tuple(candidates)


def _published_prior_finding(
    row: Mapping[str, Any], *, head: str, repository_id: int | None, pull_request: int
) -> PriorFinding | None:
    # GitHub can relocate a root after the review. Its original line belongs to
    # the reviewed commit and is part of the published instance identity.
    line = row.get("original_line")
    if type(line) is not int or line < 1:
        line = row.get("line")
    body = row.get("body")
    if not isinstance(body, str):
        return None
    fields: dict[str, Any] = {
        "path": row.get("path"),
        "side": row.get("side"),
        "line": line,
        "body": body,
        "needs_human": True,
        "effective_blocking": False,
    }
    # GitHub PR review comment payloads carry path/line/side/body and HTML markers;
    # forward optional metadata if a caller/fixture supplies it. Instance identity
    # (finding_instance_fingerprint) depends solely on (path, line, side, body).
    for key in ("severity", "category", "symbol", "defect_kind", "evidence_id"):
        if key in row:
            fields[key] = row[key]
    prose, _, tail = body.rstrip().rpartition("\n\n")
    marker = _FINDING_MARKER_V2_RE.fullmatch(tail) or _FINDING_MARKER_RE.fullmatch(tail)
    if marker is None:
        return PriorFinding.from_mapping(fields, prior_head_sha=head)
    if (
        marker["pull_request"] != str(pull_request)
        or marker["head_sha"] != head
        or (repository_id is not None and marker["repository_id"] != str(repository_id))
    ):
        return None
    blocking = marker["blocking"] == "true"
    human = marker.groupdict().get("human")
    marker_fp = marker.groupdict().get("fingerprint")
    fields.update(
        body=prose,
        effective_blocking=blocking,
        needs_human=not blocking and human != "false",
    )
    explanation, _, instance_line = prose.rpartition("\n\n")
    instance_marker = _FINDING_INSTANCE_RE.fullmatch(instance_line)
    if instance_marker is not None:
        if instance_marker["concern"] != marker_fp:
            return None
        # The publisher escaped reserved prefixes and may have applied styled
        # framing. Recover the exact bytes only when they reproduce the digest.
        for candidate in _published_body_candidates(explanation):
            finding = PriorFinding.from_mapping(
                {**fields, "fingerprint": marker_fp, "body": candidate},
                prior_head_sha=head,
            )
            if finding is not None and finding.instance == instance_marker["instance"]:
                # The v6 publisher emits human=true only for an adjudication.
                # A matching v2 instance binds that canonical representation.
                return replace(finding, needs_human=human == "true")
        # A legacy formatter may have wrapped the explanation. Its scoped
        # classification is still evidence, but never reuse an unverified ID.
        fields["body"] = explanation
    fields.pop("fingerprint", None)
    return PriorFinding.from_mapping(fields, prior_head_sha=head)


def load_prior_finding_history(
    *,
    owner: str,
    repo: str,
    pull_request: int,
    current_head_sha: str,
    repository_id: int | None = None,
    workflow_token_transport: DualCredentialTransport,
    event: GitHubEventKind = GitHubEventKind.PULL_REQUEST,
    visibility: RepositoryVisibility = RepositoryVisibility.PUBLIC,
    granted_scopes: Collection[str] = (),
    is_ghec: bool = False,
    clock: Callable[[], float] = time.time,
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
) -> PriorFindingHistory:
    """Load verified App-authored prior findings and incremental diff read-only.

    Strictly rejects human-authored or spoofed comments and any records on
    ``current_head_sha``. Degrades cleanly to empty history on missing,
    inaccessible, or corrupt data.
    """

    read_client = DualCredentialGitHubClient(
        workflow_token_transport=workflow_token_transport,
        broker_app_transport=_ReadOnlyAppTransport(),
        is_ghec=is_ghec,
    )
    paginator = StabilityVerifiedPaginator(read_client)
    now = clock()

    comment_records = _scan_rest_safely(
        paginator,
        endpoint_id="pr_issue_comments",
        path=f"/repos/{owner}/{repo}/issues/{pull_request}/comments?per_page=100",
        operation_id=f"history:{owner}/{repo}#{pull_request}:{current_head_sha}:comments",
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        now_epoch=now,
    )

    indexed_unresolved: list[tuple[int, str, UnresolvedResultRecord]] = []
    result_parts: list[ResultPartRecord] = []
    indexed_manifests: list[tuple[int, str, ResultManifestRecord]] = []

    for comment_idx, item in enumerate(comment_records):
        payload = item.payload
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
            continue

        created_at = str(payload.get("created_at") or "")
        parsed_records: list[V6LedgerRecord] = []
        for raw_line in body.splitlines():
            stripped = raw_line.strip()
            if not (
                stripped.startswith("<!-- reviewsensei:v6:")
                or "<!-- reviewsensei:v6:record" in stripped
            ):
                continue
            try:
                parsed_records.extend(extract_v6_record_markers(stripped, strict=True))
            except ReviewSenseiError:
                continue

        for rec in parsed_records:
            if isinstance(rec, UnresolvedResultRecord):
                if rec.pr_head_sha == current_head_sha:
                    continue
                if (
                    canonical_sha256(_to_json_compatible(rec.findings_payload))
                    != rec.payload_sha256
                ):
                    continue
                if _is_mention_reply_payload(rec.findings_payload):
                    continue
                indexed_unresolved.append((comment_idx, created_at, rec))
            elif isinstance(rec, ResultPartRecord):
                if rec.pr_head_sha == current_head_sha:
                    continue
                if (
                    canonical_sha256(_to_json_compatible(rec.part_payload))
                    != rec.part_sha256
                ):
                    continue
                result_parts.append(rec)
            elif isinstance(rec, ResultManifestRecord):
                if rec.pr_head_sha == current_head_sha:
                    continue
                indexed_manifests.append((comment_idx, created_at, rec))

    for comment_idx, created_at, manifest in indexed_manifests:
        reconstructed = _reconstruct_partitioned_unresolved_record(
            owner=owner,
            repo=repo,
            pull_request=pull_request,
            manifest_rec=manifest,
            result_parts=result_parts,
        )
        if reconstructed is not None and not _is_mention_reply_payload(
            reconstructed.findings_payload
        ):
            indexed_unresolved.append((comment_idx, created_at, reconstructed))

    indexed_unresolved.sort(key=lambda entry: entry[0])

    review_records = _scan_rest_safely(
        paginator,
        endpoint_id="pr_reviews",
        path=f"/repos/{owner}/{repo}/pulls/{pull_request}/reviews?per_page=100",
        operation_id=f"history:{owner}/{repo}#{pull_request}:{current_head_sha}:reviews",
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        now_epoch=now,
    )

    verified_reviews_by_id: dict[int, str] = {}
    ordered_review_heads: list[tuple[str, str]] = []
    for item in review_records:
        payload = item.payload
        if not isinstance(payload, Mapping):
            continue
        if not verify_app_authored_record(
            payload,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        ):
            continue
        commit_id = payload.get("commit_id")
        if not _is_40_hex(commit_id) or commit_id == current_head_sha:
            continue
        rid = payload.get("id", item.record_id)
        if type(rid) is int and rid > 0:
            verified_reviews_by_id[rid] = str(commit_id)
        submitted_at = str(payload.get("submitted_at") or "")
        ordered_review_heads.append((submitted_at, str(commit_id)))

    review_comment_records = _scan_rest_safely(
        paginator,
        endpoint_id="pr_review_comments",
        path=f"/repos/{owner}/{repo}/pulls/{pull_request}/comments?per_page=100",
        operation_id=f"history:{owner}/{repo}#{pull_request}:{current_head_sha}:review_comments",
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        now_epoch=now,
    )

    review_findings_by_head: dict[str, list[PriorFinding]] = {}
    for item in review_comment_records:
        payload = item.payload
        if not isinstance(payload, Mapping):
            continue
        if not verify_app_authored_record(
            payload,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        ):
            continue
        if payload.get("in_reply_to_id") is not None:
            continue
        review_id = payload.get("pull_request_review_id")
        if review_id is not None:
            if type(review_id) is not int or review_id not in verified_reviews_by_id:
                continue
            commit_id = verified_reviews_by_id[review_id]
        else:
            raw_commit = payload.get("original_commit_id") or payload.get("commit_id")
            if not _is_40_hex(raw_commit) or raw_commit == current_head_sha:
                continue
            commit_id = str(raw_commit)

        finding = _published_prior_finding(
            payload,
            head=commit_id,
            repository_id=repository_id,
            pull_request=pull_request,
        )
        if finding is not None:
            review_findings_by_head.setdefault(commit_id, []).append(finding)

    prior_head_sha: str | None = None
    prior_findings: tuple[PriorFinding, ...] = ()
    source = "none"

    if indexed_unresolved:
        _, latest_created_at, latest_record = indexed_unresolved[-1]
        ledger_heads = {rec.pr_head_sha for _, _, rec in indexed_unresolved}
        newer_review_head: str | None = None
        if ordered_review_heads:
            rev_submitted_at, rev_head = ordered_review_heads[-1]
            if (
                rev_head not in ledger_heads
                and rev_submitted_at
                and latest_created_at
                and rev_submitted_at > latest_created_at
            ):
                newer_review_head = rev_head
        if newer_review_head is not None:
            prior_head_sha = newer_review_head
            source = "published_review"
        else:
            prior_head_sha = latest_record.pr_head_sha
            prior_findings = _extract_findings_from_unresolved_record(latest_record)
            source = "ledger"
    elif ordered_review_heads or review_findings_by_head:
        if ordered_review_heads:
            prior_head_sha = ordered_review_heads[-1][1]
        else:
            prior_head_sha = list(review_findings_by_head.keys())[-1]
        source = "published_review"

    if prior_head_sha is None:
        return PriorFindingHistory()
    if source == "published_review":
        prior_findings = _distinct_prior_findings(
            review_findings_by_head.get(prior_head_sha, ())
        )

    (
        inc_paths,
        inc_changed_lines,
        inc_deleted_lines,
        inc_removed_paths,
        inc_diff_text,
        inc_diff_covered_paths,
        inc_renames,
    ) = _fetch_incremental_diff_changes(
        read_client=read_client,
        owner=owner,
        repo=repo,
        prior_head_sha=prior_head_sha,
        current_head_sha=current_head_sha,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        clock=clock,
    )

    return PriorFindingHistory(
        prior_head_sha=prior_head_sha,
        prior_findings=prior_findings,
        incremental_changed_paths=inc_paths,
        incremental_changed_lines=inc_changed_lines,
        incremental_deleted_lines=inc_deleted_lines,
        incremental_removed_paths=inc_removed_paths,
        incremental_diff_text=inc_diff_text,
        incremental_diff_covered_paths=inc_diff_covered_paths,
        incremental_renames=inc_renames,
        source=source,
    )


def _body_tokens(text: str) -> frozenset[str]:
    return frozenset(
        tok for tok in _WORD_RE.findall(text.lower()) if tok not in _STOPWORDS
    )


def _semantic_body_match(prior: PriorFinding, comment: ReviewComment) -> bool:
    if prior.path != comment.path:
        return False
    prior_kind = (prior.defect_kind or "").strip() or "unknown"
    curr_kind = comment_defect_kind(comment)
    if prior_kind != "unknown" and curr_kind != "unknown" and prior_kind != curr_kind:
        return False
    if (
        prior.symbol is not None
        and comment.symbol is not None
        and prior.symbol != comment.symbol
    ):
        return False

    norm_prior = " ".join(prior.body.lower().split())
    norm_curr = " ".join(comment.body.lower().split())
    if norm_prior == norm_curr:
        return True

    lines_close = (
        prior.line is None
        or comment.line is None
        or abs(prior.line - comment.line) <= 10
    )
    if not lines_close:
        return False

    if (
        prior.category is not None
        and comment.category is not None
        and prior.category == comment.category
        and (
            prior.line is None
            or comment.line is None
            or abs(prior.line - comment.line) <= 5
        )
    ):
        prior_tokens = _body_tokens(norm_prior)
        curr_tokens = _body_tokens(norm_curr)
        if prior_tokens and curr_tokens and (prior_tokens & curr_tokens):
            return True

    if (
        len(norm_prior) >= 20
        and len(norm_curr) >= 20
        and (norm_prior in norm_curr or norm_curr in norm_prior)
    ):
        return True

    prior_tokens = _body_tokens(norm_prior)
    curr_tokens = _body_tokens(norm_curr)
    if not prior_tokens or not curr_tokens:
        return False
    union = prior_tokens | curr_tokens
    overlap = prior_tokens & curr_tokens
    return (len(overlap) / len(union)) >= 0.5


def _match_prior_finding(
    comment: ReviewComment,
    *,
    prior_findings: Sequence[PriorFinding],
    available: Collection[str],
    group_sizes: Mapping[str, int],
) -> PriorFinding | None:
    """Find the best matching prior finding for a current ``ReviewComment``."""

    lifecycle = finding_lifecycle_for_comment(comment)
    curr_fp = lifecycle.fingerprint
    curr_concern = lifecycle.concern
    curr_kind = comment_defect_kind(comment)

    candidates = [
        pf
        for pf in prior_findings
        if pf.instance in available and pf.path == comment.path
    ]
    if not candidates:
        return None
    # Exact (path, side, body) uniqueness identifies a single shifted sibling
    # even inside a multi-instance lifecycle group.
    exact_prose = [
        pf for pf in candidates if pf.body == comment.body and pf.side == comment.side
    ]
    if len(exact_prose) == 1:
        return exact_prose[0]
    # Below this point only lifecycle/heuristic keys remain; a lifecycle is a
    # grouping key and cannot identify one of several sibling explanations,
    # even after some siblings have already matched.
    candidates = [
        pf
        for pf in candidates
        if group_sizes[pf.fingerprint] == 1
        and (pf.blocks_approval, pf.needs_human)
        == (comment.blocks_approval, comment.needs_human)
    ]

    for pf in candidates:
        if pf.fingerprint == curr_fp:
            return pf

    if curr_concern is not None:
        concern_matches = [pf for pf in candidates if pf.concern == curr_concern]
        if len(concern_matches) == 1:
            return concern_matches[0]

    if comment.symbol or curr_kind != "unknown":
        exact_matches = [
            pf
            for pf in candidates
            if pf.path == comment.path
            and (pf.symbol or "") == (comment.symbol or "")
            and ((pf.defect_kind or "").strip() or "unknown") == curr_kind
        ]
        if len(exact_matches) == 1:
            return exact_matches[0]

    if curr_kind != "unknown":
        kind_matches = [
            pf
            for pf in candidates
            if pf.path == comment.path
            and ((pf.defect_kind or "").strip() or "unknown") == curr_kind
        ]
        if len(kind_matches) == 1:
            return kind_matches[0]

    semantic_matches = [pf for pf in candidates if _semantic_body_match(pf, comment)]
    if len(semantic_matches) == 1:
        return semantic_matches[0]
    if len(semantic_matches) > 1 and comment.line is not None:
        target_line = comment.line
        with_dist = sorted(
            semantic_matches,
            key=lambda pf: (
                abs((pf.line if pf.line is not None else target_line) - target_line),
                pf.fingerprint,
            ),
        )
        return with_dist[0]
    return None


def _was_finding_modified(
    prior: PriorFinding,
    *,
    incremental_changed_paths: Collection[str],
    incremental_changed_lines: Mapping[str, frozenset[int]],
    incremental_deleted_lines: Mapping[str, frozenset[int]],
    incremental_removed_paths: Collection[str],
    renamed: bool,
) -> bool:
    """Return True iff the finding's file/hunk was modified in ``prior_head..head``."""

    path = prior.path
    if path in incremental_removed_paths:
        return True
    if path not in incremental_changed_paths:
        return False
    deleted = incremental_deleted_lines.get(path, frozenset())
    added = incremental_changed_lines.get(path, frozenset())
    if prior.line is None or prior.side == "FILE":
        return not renamed or bool(deleted or added)
    if not deleted and not added:
        return False
    if prior.line in deleted or prior.line in added:
        return True
    return any(
        abs(line - prior.line) <= _LINE_PROXIMITY_WINDOW for line in deleted
    ) or any(abs(line - prior.line) <= _LINE_PROXIMITY_WINDOW for line in added)


def reconcile_prior_findings(
    *,
    prior_head_sha: str | None,
    prior_findings: Sequence[PriorFinding],
    merged_result: ReviewResult,
    incremental_changed_paths: Collection[str] = (),
    incremental_changed_lines: Mapping[str, frozenset[int]] = MappingProxyType({}),
    incremental_deleted_lines: Mapping[str, frozenset[int]] = MappingProxyType({}),
    incremental_removed_paths: Collection[str] = (),
    unsupported_paths: Collection[str] = (),
    explicitly_fixed_fingerprints: Collection[str] = (),
    incremental_renames: Mapping[str, str] = MappingProxyType({}),
    review_renames: Mapping[str, str] = MappingProxyType({}),
) -> FindingHistoryReconciliation:
    """Reconcile prior findings against current review results without false fixes."""

    existing_states: dict[str, str] = {
        rec.fingerprint: rec.state for rec in merged_result.finding_lifecycles
    }
    explicit_fixed_set = {
        fp for fp in explicitly_fixed_fingerprints if isinstance(fp, str) and fp
    }
    review_complete = merged_result.review_status == "complete"
    unsupported_set = set(unsupported_paths)
    changed_paths_set = set(incremental_changed_paths)
    removed_paths_set = set(incremental_removed_paths)

    # Prefer verified incremental renames when both maps conflict on the same
    # source or target path; derive unverified_moves from the resolved map.
    incremental_targets = set(incremental_renames.values())
    renames = {
        old: new
        for old, new in review_renames.items()
        if old not in incremental_renames and new not in incremental_targets
    }
    renames.update(incremental_renames)
    # A PR-wide rename can bind the old finding to a current path. A whole-file
    # delete/add from a fallback comparison does not prove that its lines changed.
    unverified_moves = {
        new
        for old, new in renames.items()
        if old in removed_paths_set and old not in incremental_renames
    }
    prior_findings = _distinct_prior_findings(
        replace(pf, path=renames[pf.path]) if pf.path in renames else pf
        for pf in prior_findings
    )
    prior_by_instance = {pf.instance: pf for pf in prior_findings}
    group_sizes = Counter(pf.fingerprint for pf in prior_findings)
    normalized_comments = [
        replace(c, path=renames[c.path])
        if c.side in {"LEFT", "FILE"} and c.path in renames
        else c
        for c in merged_result.comments
    ]
    exact_instances = {finding_instance_fingerprint(c) for c in normalized_comments}
    available = set(prior_by_instance.keys() - exact_instances)
    matched_instances: set[str] = set()
    active_groups: set[str] = set()
    # Merge deleted lines and derive rename targets from the combined map so both
    # incremental and PR-wide renames keep line/FILE modification checks consistent.
    renamed_from = {new: old for old, new in renames.items()}
    deleted_lines = dict(incremental_deleted_lines)
    for old, new in renames.items():
        deleted_lines[new] = deleted_lines.get(new, frozenset()) | deleted_lines.get(
            old, frozenset()
        )
    comment_states: dict[str, str] = {}
    ordered_fps: list[str] = []
    resolutions: list[PriorFindingResolution] = []

    for original, comment in zip(
        merged_result.comments, normalized_comments, strict=True
    ):
        curr_fp = finding_lifecycle_for_comment(original).fingerprint
        matched = prior_by_instance.get(finding_instance_fingerprint(comment))
        if matched is None:
            matched = _match_prior_finding(
                comment,
                prior_findings=prior_findings,
                available=available,
                group_sizes=group_sizes,
            )
        if matched is not None:
            available.discard(matched.instance)
            matched_instances.add(matched.instance)
            active_groups.add(matched.fingerprint)
            comment_states[curr_fp] = "still-present"
            resolutions.append(
                PriorFindingResolution(
                    fingerprint=matched.fingerprint,
                    path=matched.path,
                    line=matched.line,
                    side=matched.side,
                    prior_head_sha=matched.prior_head_sha,
                    status="still-present",
                    lifecycle_state="still-present",
                    reason="re_reported",
                )
            )
        else:
            existing = existing_states.get(curr_fp)
            if existing in {"still-present", "uncertain"}:
                comment_states[curr_fp] = existing
            else:
                comment_states.setdefault(curr_fp, "new")
        if curr_fp not in ordered_fps:
            ordered_fps.append(curr_fp)

    resolved_fps: list[str] = []
    carried_forward: list[PriorFinding] = []
    prior_states: dict[str, str] = {}

    for pf in prior_findings:
        if pf.instance in matched_instances:
            continue

        existing_state = existing_states.get(pf.fingerprint)
        is_explicitly_fixed = (
            existing_state == "fixed" and group_sizes[pf.fingerprint] == 1
        ) or (
            pf.fingerprint in explicit_fixed_set
            and not pf.needs_human
            and pf.path not in unsupported_set
        )
        if review_complete and is_explicitly_fixed:
            prior_states[pf.fingerprint] = "fixed"
            resolved_fps.append(pf.fingerprint)
            resolutions.append(
                PriorFindingResolution(
                    fingerprint=pf.fingerprint,
                    path=pf.path,
                    line=pf.line,
                    side=pf.side,
                    prior_head_sha=pf.prior_head_sha,
                    status="resolved",
                    lifecycle_state="fixed",
                    reason="explicit_verification",
                )
            )
        elif not review_complete:
            prior_states[pf.fingerprint] = "still-present"
            carried_forward.append(pf)
            resolutions.append(
                PriorFindingResolution(
                    fingerprint=pf.fingerprint,
                    path=pf.path,
                    line=pf.line,
                    side=pf.side,
                    prior_head_sha=pf.prior_head_sha,
                    status="still-present",
                    lifecycle_state="still-present",
                    reason="partial_review",
                )
            )
        elif pf.path in unsupported_set:
            prior_states[pf.fingerprint] = "still-present"
            carried_forward.append(pf)
            resolutions.append(
                PriorFindingResolution(
                    fingerprint=pf.fingerprint,
                    path=pf.path,
                    line=pf.line,
                    side=pf.side,
                    prior_head_sha=pf.prior_head_sha,
                    status="still-present",
                    lifecycle_state="still-present",
                    reason="unsupported_path",
                )
            )
        elif pf.path not in unverified_moves and _was_finding_modified(
            pf,
            incremental_changed_paths=changed_paths_set,
            incremental_changed_lines=incremental_changed_lines,
            incremental_deleted_lines=deleted_lines,
            incremental_removed_paths=removed_paths_set,
            renamed=pf.path in renamed_from,
        ):
            prior_states[pf.fingerprint] = "fixed"
            resolved_fps.append(pf.fingerprint)
            resolutions.append(
                PriorFindingResolution(
                    fingerprint=pf.fingerprint,
                    path=pf.path,
                    line=pf.line,
                    side=pf.side,
                    prior_head_sha=pf.prior_head_sha,
                    status="resolved",
                    lifecycle_state="fixed",
                    reason="modified_and_clean",
                )
            )
        else:
            prior_states[pf.fingerprint] = "still-present"
            carried_forward.append(pf)
            resolutions.append(
                PriorFindingResolution(
                    fingerprint=pf.fingerprint,
                    path=pf.path,
                    line=pf.line,
                    side=pf.side,
                    prior_head_sha=pf.prior_head_sha,
                    status="still-present",
                    lifecycle_state="still-present",
                    reason="untouched",
                )
            )

        if pf.fingerprint not in ordered_fps:
            ordered_fps.append(pf.fingerprint)

    active_groups.update(pf.fingerprint for pf in carried_forward)
    for fp in active_groups:
        prior_states[fp] = "still-present"
        if fp in comment_states:
            comment_states[fp] = "still-present"

    # Preserve any unrelated existing lifecycle records (e.g., from decision pass).
    for fp, state in existing_states.items():
        if fp not in comment_states and fp not in prior_states:
            comment_states[fp] = state
            if fp not in ordered_fps:
                ordered_fps.append(fp)

    max_records = merged_result.limits.max_comments
    lifecycles: list[FindingLifecycleRecord] = []
    for fp in ordered_fps:
        if len(lifecycles) >= max_records:
            break
        state = comment_states.get(fp) or prior_states.get(fp) or "new"
        lifecycles.append(FindingLifecycleRecord(fingerprint=fp, state=state))

    return FindingHistoryReconciliation(
        prior_head_sha=prior_head_sha,
        resolutions=tuple(resolutions),
        resolved_finding_fingerprints=tuple(sorted(set(resolved_fps) - active_groups)),
        carried_forward_findings=tuple(carried_forward),
        finding_lifecycles=tuple(lifecycles),
    )


def _sanitize_snippet(text: str, *, limit: int = _MAX_PRIOR_SNIPPET_CHARS) -> str:
    collapsed = " ".join(text.split()).replace("<", "(").replace(">", ")")
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: limit - 3].rstrip() + "..."


def format_prior_findings_instructions(
    prior_findings: Sequence[PriorFinding],
    *,
    prior_head_sha: str | None,
    base_instructions: str | None = None,
    batch_paths: Collection[str] | None = None,
    max_total_bytes: int = DEFAULT_REVIEW_LIMITS.max_instructions_bytes,
) -> str | None:
    """Format bounded prior-finding context for ``ReviewRequest.instructions``.

    When ``batch_paths`` is provided, only prior findings targeting paths in that
    batch are included so a batch never re-emits findings for unrelated files
    outside its diff. Whole-PR reconciliation in ``reconcile_prior_findings``
    still accounts for all prior findings separately.
    """

    if not prior_findings:
        return base_instructions

    if batch_paths is not None:
        batch_set = set(batch_paths)
        scoped_findings: Sequence[PriorFinding] = [
            pf for pf in prior_findings if pf.path in batch_set
        ]
        if not scoped_findings:
            return base_instructions
    else:
        scoped_findings = prior_findings

    ordered = sorted(
        scoped_findings,
        key=lambda pf: (
            pf.path,
            pf.line or 0,
            pf.fingerprint,
        ),
    )

    base_bytes = len(base_instructions.encode("utf-8")) + 2 if base_instructions else 0
    budget = min(_MAX_PRIOR_INSTRUCTIONS_BYTES, max(0, max_total_bytes - base_bytes))
    header = (
        f'<prior-finding-history prior_head_sha="{prior_head_sha or "unknown"}">\n'
        "Prior App-authored findings exist from an earlier commit on this PR. "
        "Do NOT assume an omitted prior finding is fixed; report any still-present "
        "or newly introduced defects.\n"
    )
    footer = "</prior-finding-history>"
    overhead = len((header + footer).encode("utf-8"))
    if budget <= overhead:
        return base_instructions

    lines: list[str] = []
    used = overhead
    omitted = 0
    for pf in ordered:
        loc = f"{pf.path}:{pf.line}" if pf.line is not None else pf.path
        meta_parts = [f"fp={pf.fingerprint[:12]}"]
        if pf.severity:
            meta_parts.append(f"severity={pf.severity}")
        if pf.effective_blocking is not None or pf.blocking is not None:
            meta_parts.append(f"blocking={str(pf.blocks_approval).lower()}")
        if pf.needs_human:
            meta_parts.append("needs_human=true")
        if pf.category:
            meta_parts.append(f"category={pf.category}")
        entry_line = (
            f"- [{', '.join(meta_parts)}] {loc} ({pf.side}): "
            f"{_sanitize_snippet(pf.body)}\n"
        )
        entry_bytes = len(entry_line.encode("utf-8"))
        if used + entry_bytes > budget:
            omitted += 1
            continue
        lines.append(entry_line)
        used += entry_bytes

    if not lines:
        return base_instructions
    if omitted:
        omitted_line = f"- ... ({omitted} additional prior finding(s) omitted)\n"
        if used + len(omitted_line.encode("utf-8")) <= budget:
            lines.append(omitted_line)

    block = header + "".join(lines) + footer
    if base_instructions:
        return f"{base_instructions}\n\n{block}"
    return block


def build_prior_findings_metadata(
    prior_findings: Sequence[PriorFinding],
    *,
    prior_head_sha: str | None,
) -> dict[str, str]:
    """Build bounded ``ReviewRequest.metadata`` strings for prior finding history."""

    if prior_head_sha is None and not prior_findings:
        return {}
    metadata: dict[str, str] = {
        "prior_finding_count": str(len(prior_findings)),
    }
    if prior_head_sha is not None:
        metadata["prior_head_sha"] = prior_head_sha
    if prior_findings:
        max_val_bytes = DEFAULT_REVIEW_LIMITS.max_metadata_value_bytes
        fps: list[str] = []
        used = 0
        for pf in prior_findings:
            addition = len(pf.fingerprint) + (1 if fps else 0)
            if used + addition > max_val_bytes:
                break
            fps.append(pf.fingerprint)
            used += addition
        if fps:
            metadata["prior_finding_fingerprints"] = ",".join(fps)
    return metadata


_CARRIED_REQUIRED_HEADING = "### Carried-forward required fixes"
_CARRIED_DECISIONS_HEADING = "### Carried-forward required decisions"
_OPTIONAL_FINDINGS_HEADING = "### Optional findings"
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_RS_ID_RE = re.compile(r"^RS-[0-9A-F]{6,64}$")


def parse_carried_forward_findings(
    raw_items: Any,
    *,
    prior_head_sha: str = "",
) -> tuple[tuple[PriorFinding, Mapping[str, Any]], ...]:
    """Parse validated, deduplicated carried-forward findings from raw envelope items."""

    if not isinstance(raw_items, Sequence) or isinstance(
        raw_items, (str, bytes, bytearray)
    ):
        return ()
    rows: dict[str, tuple[PriorFinding, Mapping[str, Any]]] = {}
    for item in raw_items:
        if not isinstance(item, Mapping):
            continue
        finding = PriorFinding.from_mapping(item, prior_head_sha=prior_head_sha)
        if finding is None:
            continue
        previous = rows.get(finding.instance)
        if previous is None or (finding.blocks_approval, finding.needs_human) > (
            previous[0].blocks_approval,
            previous[0].needs_human,
        ):
            rows[finding.instance] = (finding, item)
    return tuple(rows.values())


def carried_forward_target(
    finding: PriorFinding, raw: Mapping[str, Any] | None = None
) -> FindingTarget:
    """Build the head-local ``FindingTarget`` for a carried-forward finding."""

    return FindingTarget.for_comment(finding.comment, raw)


def carried_forward_candidate_fingerprints(
    raw: Mapping[str, Any], finding: PriorFinding
) -> frozenset[str]:
    """Return all normalized candidate fingerprints for a carried-forward finding."""

    fps: set[str] = {finding.fingerprint.lower()}
    if finding.concern:
        fps.add(finding.concern.lower())
    try:
        fps.add(finding_lifecycle_for_comment(finding.comment).fingerprint.lower())
        fps.add(finding.instance.lower())
    except ReviewSenseiError:
        pass
    for key in ("fingerprint", "concern_fingerprint", "concern"):
        val = raw.get(key)
        if isinstance(val, str) and val.strip():
            fps.add(val.strip().lower())
    return frozenset(fps)


def _has_markdown_heading(body: str, heading: str) -> bool:
    return any(line.rstrip() == heading for line in body.splitlines())


def _carried_forward_location(finding: PriorFinding) -> str:
    if finding.side == "FILE" or finding.line is None:
        return finding.path
    return f"{finding.path}:{finding.line}"


def _carried_forward_labels(finding: PriorFinding) -> str:
    primary = "required fix" if finding.blocks_approval else "required decision"
    labels = [primary]
    if finding.severity is not None:
        labels.append(f"severity: {escape_markdown_label(finding.severity.lower())}")
    if finding.category is not None:
        labels.append(f"lens: {escape_markdown_label(humanize_lens(finding.category))}")
    if finding.needs_human:
        labels.append("needs human")
    if finding.prior_head_sha:
        short_sha = (
            finding.prior_head_sha[:7]
            if _HEX_40_RE.fullmatch(finding.prior_head_sha) is not None
            else escape_markdown_label(finding.prior_head_sha[:12])
        )
        labels.append(f"carried forward from `{short_sha}`")
    else:
        labels.append("carried forward")
    return " ".join(f"[{label}]" for label in labels)


def _insert_before_optional_findings(review_body: str, extra_section: str) -> str:
    cleaned_body = review_body.rstrip()
    cleaned_extra = extra_section.strip()
    if not cleaned_extra:
        return cleaned_body
    if not cleaned_body:
        return cleaned_extra
    lines = cleaned_body.splitlines()
    for idx, line in enumerate(lines):
        if line.rstrip() == _OPTIONAL_FINDINGS_HEADING:
            before = "\n".join(lines[:idx]).rstrip()
            after = "\n".join(lines[idx:]).lstrip()
            if before:
                return f"{before}\n\n{cleaned_extra}\n\n{after}"
            return f"{cleaned_extra}\n\n{after}"
    return f"{cleaned_body}\n\n{cleaned_extra}"


def _find_carried_section_bounds(
    review_body: str, prefix: str
) -> tuple[int, int, bool] | None:
    """Return ``(content_start, end, has_following)`` for a section heading at line boundary."""

    pattern = re.compile(rf"(?m)^{re.escape(prefix)}(?=\n|\Z)")
    for match in pattern.finditer(review_body):
        before = review_body[: match.start()]
        if len(re.findall(r"(?m)^```", before)) % 2 == 1:
            continue
        content_start = match.end()
        tail = review_body[content_start:]
        for heading in re.finditer(r"(?m)^#{1,3} ", tail):
            if len(re.findall(r"(?m)^```", tail[: heading.start()])) % 2 == 0:
                return content_start, content_start + heading.start(), True
        return content_start, len(review_body), False
    return None


def merge_carried_forward_into_review_body(
    review_body: str,
    carried_forward_findings: Sequence[Mapping[str, Any]],
    *,
    identifiers: Mapping[str, str] | None = None,
    current_targets: Iterable[FindingTarget] = (),
    current_fingerprints: Iterable[str] = (),
) -> str:
    """Surface blocking and needs-human carried-forward findings in the v6 review body."""

    parsed = parse_carried_forward_findings(carried_forward_findings)
    required = [(pf, raw_cf) for pf, raw_cf in parsed if pf.blocks_approval]
    decisions = [
        (pf, raw_cf)
        for pf, raw_cf in parsed
        if not pf.blocks_approval and pf.needs_human
    ]
    if not required and not decisions:
        return review_body

    if identifiers is None:
        all_targets: list[FindingTarget] = list(current_targets)
        for fp in current_fingerprints:
            if isinstance(fp, str):
                norm = fp.strip().lower()
                if _HEX_64_RE.fullmatch(norm) is not None:
                    all_targets.append(FindingTarget(norm, frozenset()))
        all_targets.extend(
            FindingTarget.for_comment(pf.comment, row) for pf, row in parsed
        )
        identifiers = FindingTargets(all_targets).identifiers() if all_targets else {}

    groups: list[tuple[str, str, list[tuple[PriorFinding, Mapping[str, Any]]]]] = []
    if required:
        groups.append(
            (
                _CARRIED_REQUIRED_HEADING,
                "Unresolved blocking findings carried forward from prior review(s):",
                required,
            )
        )
    if decisions:
        groups.append(
            (
                _CARRIED_DECISIONS_HEADING,
                "Unresolved required decisions carried forward from prior review(s):",
                decisions,
            )
        )

    new_sections = []
    for heading, intro, items in groups:
        prefix = f"{heading}\n\n{intro}"
        # Re-render older IDs and add omitted siblings in an already published
        # section. Only touch rows whose location, labels and full prose agree.
        bounds = _find_carried_section_bounds(review_body, prefix)
        section = ""
        has_following = False
        if bounds is not None:
            content_start, end, has_following = bounds
            section = review_body[content_start:end]
        missing = []
        for pf, raw_cf in items:
            target_id = FindingTarget.for_comment(pf.comment, raw_cf).instance
            raw_identifier = identifiers.get(target_id)
            identifier = (
                raw_identifier
                if isinstance(raw_identifier, str)
                and _RS_ID_RE.fullmatch(raw_identifier) is not None
                else finding_identifier(target_id)
            )
            location = escape_markdown_label(_carried_forward_location(pf))
            tail = f" — {location}**\n\n{_carried_forward_labels(pf)}\n\n{escape_markdown_text(pf.body)}"
            old_id = re.search(
                r"(?m)^\*\*RS-[0-9A-F]{6,64}(?=" + re.escape(tail) + r"(?:\n\n|\n?\Z))",
                section,
            )
            if old_id is None:
                missing.append(f"**{identifier}{tail}")
            else:
                section = (
                    section[: old_id.start()]
                    + f"**{identifier}"
                    + section[old_id.end() :]
                )
        additions = "".join(f"\n\n{row}" for row in missing)
        if bounds is None:
            new_sections.append(prefix + additions)
        else:
            if missing:
                body_part = section.rstrip("\n")
                trailing = section[len(body_part) :]
                if has_following and len(trailing) < 2:
                    trailing = "\n\n"
                section = f"{body_part}{additions}{trailing}"
            review_body = review_body[:content_start] + section + review_body[end:]
    if not new_sections:
        return review_body
    return _insert_before_optional_findings(review_body, "\n\n".join(new_sections))


__all__ = [
    "MAX_PRIOR_VERIFICATION_DIFF_BYTES",
    "FindingHistoryReconciliation",
    "PriorFinding",
    "PriorFindingHistory",
    "PriorFindingResolution",
    "build_prior_findings_metadata",
    "carried_forward_candidate_fingerprints",
    "carried_forward_target",
    "format_prior_findings_instructions",
    "load_prior_finding_history",
    "merge_carried_forward_into_review_body",
    "parse_carried_forward_findings",
    "reconcile_prior_findings",
    "stable_concern_identity",
    "stable_finding_fingerprint",
]
