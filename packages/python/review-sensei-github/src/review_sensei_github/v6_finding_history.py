"""Authenticated cross-push finding inventory and exact-head dispositions."""

from __future__ import annotations

import difflib
import re
import time
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from functools import cached_property
from types import MappingProxyType
from typing import Any

from review_sensei.bounded_evidence import (
    AuthenticatedPart,
    EvidenceReadBudget,
    read_partitioned_evidence,
)
from review_sensei.context import (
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
from review_sensei.review_decision_receipt import LEGACY_COMPLETENESS_SCHEMA
from review_sensei.validation import DEFAULT_REVIEW_LIMITS, validate_repository_path

from .errors import (
    GitHubHTTPError,
    GitHubHTTPRateLimitError,
    GitHubHTTPTransientError,
    GitHubResponseTooLargeError,
)
from .v6_credential_matrix import (
    CredentialKind,
    GitHubEventKind,
    RepositoryVisibility,
)
from .v6_finding_markers import (
    _FINDING_INSTANCE_RE,
    _FINDING_MARKER_RE,
    _FINDING_MARKER_V2_RE,
)
from .v6_finding_targets import FindingTarget, FindingTargets
from .v6_pagination import NoProgressGuard, PaginatedRecord, StabilityVerifiedPaginator
from .v6_recovery_ledger import (
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    _to_json_compatible,
    canonical_sha256,
)
from .v6_review_reads import RAW_BLOB_MEDIA, GitBlob, complete_tree_entries
from .v6_transport import DualCredentialGitHubClient, DualCredentialTransport

_HEX_40_RE = re.compile(r"^[0-9a-f]{40}$")
_COMPARE_MAX_FILES_THRESHOLD = 300
_MAX_PRIOR_INSTRUCTIONS_BYTES = 8192
_MAX_PRIOR_SNIPPET_CHARS = 200
MAX_PRIOR_VERIFICATION_DIFF_BYTES = 24 * 1024
MIN_RATIONALE_CHARS = 20
MAX_RATIONALE_BYTES = 1024
MIN_EVIDENCE_EXCERPT_CHARS = 10
MAX_EVIDENCE_EXCERPT_BYTES = 512
EXACT_PRIOR_THREAD_PROOF = "reviewsensei:v6:exact-prior-thread-fixes:v1"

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
    thread_id: str | None = None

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
        if self.thread_id is not None:
            payload["thread_id"] = self.thread_id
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
            thread_id=_opt_str("thread_id"),
        )


@dataclass(frozen=True)
class PriorFindingHistory:
    """Verified App-authored finding history and incremental diff for an earlier PR head."""

    prior_head_sha: str | None = None
    prior_findings: tuple[PriorFinding, ...] = ()
    resolved_prior_findings: tuple[PriorFinding, ...] = ()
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
    head_sha: str
    status: str
    reason: str
    evidence_path: str = ""
    evidence_excerpt: str = ""
    new_finding_id: str | None = None

    def ledger_row(self, prior: PriorFinding) -> dict[str, Any]:
        return {
            **asdict(self),
            "instance": prior.instance,
            "prior_head_sha": prior.prior_head_sha,
            "thread_id": prior.thread_id,
        }


def _is_trivial_boilerplate_excerpt(excerpt: str) -> bool:
    meaningful_lines: list[str] = []
    for raw_line in excerpt.splitlines():
        stripped = raw_line.lstrip("+- ").strip()
        if not stripped:
            continue
        meaningful_lines.append(stripped)
    if not meaningful_lines:
        return True
    for line in meaningful_lines:
        if line.startswith(("import ", "from ", "#", "//", "/*", "*")):
            continue
        return False
    return True


def read_prior_evidence(
    path: object, excerpt: object, reason: object
) -> tuple[str, str, str] | None:
    """Validate the same evidence fields before persistence and on readback."""
    if (
        not isinstance(path, str)
        or not isinstance(excerpt, str)
        or not isinstance(reason, str)
    ):
        return None
    try:
        validate_repository_path(
            path, label="verification evidence path", allow_glob_chars=True
        )
    except ReviewInputError:
        return None
    if (
        len(reason.strip()) < MIN_RATIONALE_CHARS
        or len(reason.encode()) > MAX_RATIONALE_BYTES
        or len(excerpt.encode()) > MAX_EVIDENCE_EXCERPT_BYTES
        or sum(not c.isspace() for c in excerpt) < MIN_EVIDENCE_EXCERPT_CHARS
        or "<!-- reviewsensei:" in excerpt
        or "<!-- reviewsensei:" in reason
        or _is_trivial_boilerplate_excerpt(excerpt)
    ):
        return None
    return path, excerpt, reason.strip()


def fixed_prior_rows(
    envelope: Mapping[str, Any], head_sha: str
) -> dict[str, Mapping[str, Any]]:
    """Admit only unique corroborated rows from the classified, complete review."""
    if envelope.get("review_status") != "complete" or not _is_40_hex(head_sha):
        return {}
    rows = envelope.get("prior_finding_dispositions")
    resolved = envelope.get("resolved_finding_fingerprints")
    if not isinstance(rows, (list, tuple)) or not isinstance(resolved, (list, tuple)):
        return {}
    carried = {
        pf.fingerprint
        for pf, _ in parse_carried_forward_findings(
            envelope.get("carried_forward_findings")
        )
    }
    ids = Counter(
        row["fingerprint"]
        for row in rows
        if isinstance(row, Mapping) and isinstance(row.get("fingerprint"), str)
    )
    return {
        fp: row
        for row in rows
        if isinstance(row, Mapping)
        and isinstance(fp := row.get("fingerprint"), str)
        and _HEX_64_RE.fullmatch(fp)
        and ids[fp] == 1
        and resolved.count(fp) == 1
        and fp not in carried
        and row.get("head_sha") == head_sha
        and _is_40_hex(row.get("prior_head_sha"))
        and row["prior_head_sha"] != head_sha
        and isinstance(row.get("instance"), str)
        and _HEX_64_RE.fullmatch(row["instance"])
        and (
            row.get("thread_id") is None
            or (isinstance(row.get("thread_id"), str) and row["thread_id"].strip())
        )
        and row.get("status") == "fixed"
        and row.get("new_finding_id") is None
        and read_prior_evidence(
            row.get("evidence_path"), row.get("evidence_excerpt"), row.get("reason")
        )
    }


def exact_prior_thread_key(prior: PriorFinding, head_sha: str) -> str | None:
    """An exact historical blocking thread, never a lifecycle alias."""
    if (
        not _is_40_hex(head_sha)
        or not _is_40_hex(prior.prior_head_sha)
        or prior.prior_head_sha == head_sha
        or not prior.thread_id
        or not prior.thread_id.strip()
        or not prior.blocks_approval
        or prior.needs_human
    ):
        return None
    return "thread:" + canonical_sha256(
        [prior.prior_head_sha, prior.instance, prior.thread_id]
    )


def _is_valid_legacy_completeness(decision: Mapping[str, Any], head_sha: str) -> bool:
    return (
        decision.get("schema_version") == LEGACY_COMPLETENESS_SCHEMA
        and decision.get("primary_complete") is True
        and decision.get("head_sha") == head_sha
    )


def exact_fixed_prior_threads(
    envelope: Mapping[str, Any], head_sha: str
) -> dict[str, Mapping[str, Any]]:
    """Read exact proof from an authenticated result without changing its hold."""
    proof = envelope.get("verified_prior_thread_fixes")
    decision = envelope.get("decision_pass")
    inventory = envelope.get("file_inventory")
    coverage = envelope.get("coverage")
    status = envelope.get("review_status")
    is_complete = status == "complete" and (
        decision is None
        or (
            isinstance(decision, Mapping)
            and (
                decision.get("schema_version") in ("1.0", "1.1", "2.0")
                or _is_valid_legacy_completeness(decision, head_sha)
            )
            and decision.get("status") == "complete"
        )
    )
    is_exact_partial = (
        status == "partial"
        and isinstance(decision, Mapping)
        and (
            decision.get("schema_version") in ("1.0", "1.1")
            or _is_valid_legacy_completeness(decision, head_sha)
        )
        and decision.get("status") == "incomplete"
    )
    if (
        not (is_complete or is_exact_partial)
        or envelope.get("persistence_status") is not None
        or envelope.get("coverage_only_partial", False) is not False
        or (
            coverage is not None
            and (
                not isinstance(coverage, Mapping)
                or coverage.get("fully_reviewed") is not True
                or coverage.get("enumeration_complete") is not True
            )
        )
        or not _is_40_hex(head_sha)
        or not isinstance(inventory, (list, tuple))
        or not inventory
        or not all(
            isinstance(item, Mapping)
            and isinstance(item.get("path"), str)
            and item.get("disposition") == "text"
            for item in inventory
        )
        or not isinstance(proof, Mapping)
        or set(proof) != {"schema", "rows"}
        or proof.get("schema") != EXACT_PRIOR_THREAD_PROOF
        or not isinstance(rows := proof.get("rows"), (list, tuple))
        or not 0 < len(rows) <= DEFAULT_REVIEW_LIMITS.max_comments
    ):
        return {}

    from .v6_fresh_analysis import (
        require_classified_review_findings,
        restore_v6_finding,
    )

    try:
        require_classified_review_findings(envelope)
        current = {
            finding_instance_fingerprint(restore_v6_finding(f))
            for f in envelope["findings"]
        }
    except (ReviewInputError, TypeError):
        return {}
    carried_threads = {
        prior.thread_id
        for prior, _ in parse_carried_forward_findings(
            envelope.get("carried_forward_findings")
        )
    }
    disp_rows = envelope.get("prior_finding_dispositions")
    if is_complete and not isinstance(disp_rows, (list, tuple)):
        return {}
    disp_keys: set[tuple[str, str, str, str]] = (
        {
            (
                r["thread_id"],
                r["instance"],
                r["fingerprint"],
                r["prior_head_sha"],
            )
            for r in disp_rows
            if isinstance(r, Mapping)
            and r.get("head_sha") == head_sha
            and r.get("status") == "fixed"
            and r.get("new_finding_id") is None
            and isinstance(r.get("thread_id"), str)
            and isinstance(r.get("instance"), str)
            and isinstance(r.get("fingerprint"), str)
            and isinstance(r.get("prior_head_sha"), str)
        }
        if is_complete and isinstance(disp_rows, (list, tuple))
        else set()
    )
    paths = {row["path"] for row in inventory}
    result: dict[str, Mapping[str, Any]] = {}
    seen_instances: set[str] = set()
    for row in rows:
        if (
            not isinstance(row, Mapping)
            or not isinstance(thread := row.get("thread_id"), str)
            or not thread.strip()
            or thread in result
            or thread in carried_threads
            or not isinstance(instance := row.get("instance"), str)
            or not _HEX_64_RE.fullmatch(instance)
            or instance in current
            or instance in seen_instances
            or not isinstance(fingerprint := row.get("fingerprint"), str)
            or not _HEX_64_RE.fullmatch(fingerprint)
            or row.get("head_sha") != head_sha
            or not _is_40_hex(row.get("prior_head_sha"))
            or (
                is_exact_partial
                and row["prior_head_sha"] != envelope.get("prior_head_sha")
            )
            or (
                is_complete
                and (thread, instance, fingerprint, row["prior_head_sha"])
                not in disp_keys
            )
            or row["prior_head_sha"] == head_sha
            or row.get("status") != "fixed"
            or row.get("new_finding_id") is not None
            or not isinstance(path := row.get("prior_path"), str)
            or path not in paths
            or row.get("evidence_path") != path
            or read_prior_evidence(path, row.get("evidence_excerpt"), row.get("reason"))
            is None
            or not any(
                line.startswith("+") for line in row["evidence_excerpt"].splitlines()
            )
        ):
            return {}
        result[thread] = row
        seen_instances.add(instance)
    return result


@dataclass(frozen=True)
class FindingHistoryReconciliation:
    """Complete cross-push reconciliation output for the current review."""

    prior_head_sha: str | None
    resolutions: tuple[PriorFindingResolution, ...]
    resolved_finding_fingerprints: tuple[str, ...]
    carried_forward_findings: tuple[PriorFinding, ...]
    finding_lifecycles: tuple[FindingLifecycleRecord, ...]
    exact_thread_fixes: tuple[Mapping[str, Any], ...] = ()


def _reconstruct_partitioned_unresolved_record(
    *,
    owner: str,
    repo: str,
    pull_request: int,
    manifest_rec: ResultManifestRecord,
    result_parts: Sequence[ResultPartRecord],
    physical_parts: Mapping[tuple[str, str, str], list[int]] | None = None,
    repository_id: int | None = None,
    expected_app_id: int | None = None,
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
        or (repository_id is not None and binding.get("repository_id") != repository_id)
        or (
            expected_app_id is not None
            and binding.get("producer") != f"github-bot:{expected_app_id}"
        )
        or binding.get("purpose") != "evidence"
        or (binding.get("head_sha") or binding.get("pr_head_sha"))
        != manifest_rec.pr_head_sha
    ):
        return None
    # Legacy records may lack input tags. Never accept a contradiction between
    # the manifest snapshot and an independent input tag on its result record.
    for name, alias in (
        ("base_sha", "base"),
        ("policy_digest", "policy"),
        ("configuration_digest", "config"),
    ):
        if any(
            tag.split(":", 2)[2] != binding.get(name)
            for tag in manifest_rec.required_evidence_digests
            if tag.startswith((f"v6:{name}:", f"v6:{alias}:"))
        ):
            return None
    producer = binding.get("producer")
    if not isinstance(producer, str) or not producer:
        return None

    matching_parts = [
        part
        for part in result_parts
        if part.operation_id == manifest_rec.operation_id
        and part.pr_head_sha == manifest_rec.pr_head_sha
        and part.payload_sha256 == manifest_rec.payload_sha256
    ]
    part_counts = Counter(part.record_id for part in matching_parts)
    parts_by_id = {part.record_id: part for part in matching_parts}
    manifest_parts = manifest_dict.get("parts")
    if not isinstance(manifest_parts, list) or len(manifest_parts) != len(
        manifest_rec.part_record_ids
    ):
        return None

    storage_to_part: dict[str, ResultPartRecord] = {}
    for idx, (part_rec_id, expected_cid, manifest_ref) in enumerate(
        zip(
            manifest_rec.part_record_ids,
            manifest_rec.part_comment_ids,
            manifest_parts,
            strict=True,
        )
    ):
        if physical_parts is not None and physical_parts.get(
            (manifest_rec.operation_id, manifest_rec.payload_sha256, part_rec_id)
        ) != [expected_cid]:
            return None
        if not isinstance(manifest_ref, Mapping):
            return None
        storage_id = manifest_ref.get("storage_id")
        part_rec = parts_by_id.get(part_rec_id)
        if (
            not isinstance(storage_id, str)
            or part_rec is None
            or part_counts.get(part_rec_id, 0) != 1
        ):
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


_HISTORY_TRANSIENT_MAX_ATTEMPTS = 4
_HISTORY_TRANSIENT_BASE_BACKOFF_SECONDS = 0.25


def _execute_history_read_with_retry(
    execute_fn: Callable[..., Any],
    *args: Any,
    max_attempts: int = _HISTORY_TRANSIENT_MAX_ATTEMPTS,
    sleep_fn: Callable[[float], None] | None = None,
    **kwargs: Any,
) -> Any:
    """Retry read-only history GETs on transient failures, never rate limits."""

    effective_sleep = time.sleep if sleep_fn is None else sleep_fn
    for attempt in range(max_attempts):
        try:
            return execute_fn(*args, **kwargs)
        except GitHubHTTPRateLimitError:
            raise
        except GitHubHTTPTransientError:
            if attempt + 1 >= max_attempts:
                raise
            effective_sleep(_HISTORY_TRANSIENT_BASE_BACKOFF_SECONDS * (2**attempt))
    raise AssertionError("unreachable")


def _scan_history_collection(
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
    return paginator.scan_rest(
        endpoint_id=endpoint_id,
        path=path,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        progress_guard=guard,
        phase_name=f"history_{endpoint_id}",
        now_epoch=now_epoch,
        execute_fn=lambda *args, **kwargs: _execute_history_read_with_retry(
            paginator.client.execute, *args, **kwargs
        ),
    ).records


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
        resp = _execute_history_read_with_retry(
            read_client.execute,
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
        resp = _execute_history_read_with_retry(
            read_client.execute,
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


def _complete_prefix_paths(
    diff_text: str, prefix: str, analysis: DiffAnalysis
) -> tuple[str, ...]:
    """Exclude a file when the bounded excerpt omitted any of its hunks."""
    paths = _covered_paths_from_analysis(analysis)
    start = len(prefix)
    if (
        prefix == diff_text
        or diff_text.startswith("diff --git ", start)
        or (
            diff_text.startswith("--- ", start)
            and diff_text.startswith("+++ ", diff_text.find("\n", start) + 1)
        )
    ):
        return paths
    last = analysis.file_records[-1]
    return tuple(path for path in paths if path not in last.coverage_paths)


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
        return candidate, _complete_prefix_paths(diff_text, candidate, analysis)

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
            return trimmed, _complete_prefix_paths(diff_text, trimmed, trimmed_analysis)
    return "", ()


def _bound_incremental_diff_text(
    diff_text: str,
    *,
    max_bytes: int = MAX_PRIOR_VERIFICATION_DIFF_BYTES,
) -> str:
    """Bound unified diff text to ``max_bytes`` UTF-8 bytes at line boundaries."""

    bounded, _ = _bound_incremental_diff_with_paths(diff_text, max_bytes=max_bytes)
    return bounded


def _bound_prior_finding_diff(
    diff_text: str, finding_paths: Collection[str]
) -> tuple[str, tuple[str, ...]]:
    """Prefer complete changed files named by carried findings within the existing cap."""
    prefix, covered = _bound_incremental_diff_with_paths(diff_text)
    requested = set(finding_paths)
    if not requested or prefix == diff_text:
        return prefix, covered

    analysis = _parse_bounded_diff_analysis(diff_text)
    if (
        analysis is None
        or not analysis.enumeration_complete
        or not _is_clean_complete_analysis(diff_text, analysis)
    ):
        # The omitted portion may contain another record for any prefix path.
        return prefix, ()

    occurrences = Counter(
        path for record in analysis.file_records for path in record.coverage_paths
    )
    unique_records = [
        record
        for record in analysis.file_records
        if all(occurrences[path] == 1 for path in record.coverage_paths)
    ]
    unique_paths = {path for record in unique_records for path in record.coverage_paths}
    # A file boundary can end the prefix before a later record claims the same path.
    covered = tuple(path for path in covered if path in unique_paths)
    previously_covered = set(covered)
    missing = requested - previously_covered
    if not missing:
        return prefix, covered

    files = [
        record
        for record in unique_records
        if not record.binary
        and record.hunks
        and (
            (
                record.new_path is not None
                and not requested.isdisjoint(record.coverage_paths)
            )
            or not previously_covered.isdisjoint(record.coverage_paths)
        )
    ]
    files.sort(
        key=lambda record: (
            record.new_path is None or requested.isdisjoint(record.coverage_paths)
        )
    )
    remaining = MAX_PRIOR_VERIFICATION_DIFF_BYTES
    selected: list[str] = []
    for record in files:
        size = len(record.text.encode("utf-8"))
        if size <= remaining:
            selected.append(record.text)
            remaining -= size

    evidence, paths = _bound_incremental_diff_with_paths("".join(selected))
    if missing.intersection(paths):
        return evidence, paths
    return prefix, covered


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
    finding_paths: Collection[str] = (),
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
        cmp_resp = _execute_history_read_with_retry(
            read_client.execute,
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
                        bounded_diff, covered_paths = _bound_prior_finding_diff(
                            raw_diff_text, finding_paths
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
                    diff_resp = _execute_history_read_with_retry(
                        read_client.execute,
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
                        bounded_diff, covered_paths = _bound_prior_finding_diff(
                            diff_resp.body, finding_paths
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

    bounded_diff, covered_paths = _bound_prior_finding_diff(
        "".join(fallback_diff_chunks), finding_paths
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
    """Load confirmed open publications from every earlier head of this PR."""
    # The reader shares the post-delivery receipt and thread authentication code.
    from .v6_published_findings import published_prior_findings

    read_client = DualCredentialGitHubClient(
        workflow_token_transport=workflow_token_transport,
        broker_app_transport=_ReadOnlyAppTransport(),
        is_ghec=is_ghec,
    )
    paginator = StabilityVerifiedPaginator(read_client)
    now = clock()

    def read_collection(endpoint: str, path: str) -> list[Mapping[str, Any]]:
        return [
            item.payload
            for item in _scan_history_collection(
                paginator,
                endpoint_id=endpoint,
                path=path + "?per_page=100",
                operation_id=f"history:{owner}/{repo}#{pull_request}:{current_head_sha}:{endpoint}",
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                now_epoch=now,
            )
        ]

    resolved_prior_findings: list[PriorFinding] = []
    prior_head_sha, prior_findings = published_prior_findings(
        owner=owner,
        repo=repo,
        repository_id=repository_id,
        pull_request=pull_request,
        head_sha=current_head_sha,
        read_client=read_client,
        read_collection=read_collection,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        now=now,
        app_id=expected_app_id,
        bot_login=expected_bot_login,
        bot_user_id=expected_bot_user_id,
        resolved_out=resolved_prior_findings,
    )
    if prior_head_sha is None:
        return PriorFindingHistory()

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
        finding_paths={finding.path for finding in prior_findings},
    )

    return PriorFindingHistory(
        prior_head_sha=prior_head_sha,
        prior_findings=prior_findings,
        resolved_prior_findings=tuple(resolved_prior_findings),
        incremental_changed_paths=inc_paths,
        incremental_changed_lines=inc_changed_lines,
        incremental_deleted_lines=inc_deleted_lines,
        incremental_removed_paths=inc_removed_paths,
        incremental_diff_text=inc_diff_text,
        incremental_diff_covered_paths=inc_diff_covered_paths,
        incremental_renames=inc_renames,
        source="ledger",
    )


def reconcile_prior_findings(
    *,
    prior_head_sha: str | None,
    prior_findings: Sequence[PriorFinding],
    merged_result: ReviewResult,
    head_sha: str = "",
    assessments: Mapping[str, PriorFindingResolution] | None = None,
    partial_link_only: bool = False,
    exact_partial_thread_fixes: bool = False,
    unsupported_paths: Collection[str] = (),
    incremental_renames: Mapping[str, str] = MappingProxyType({}),
    review_renames: Mapping[str, str] = MappingProxyType({}),
) -> FindingHistoryReconciliation:
    """Keep the original obligation unless its individual fix was verified."""
    incremental_targets = set(incremental_renames.values())
    renames = {
        old: new
        for old, new in review_renames.items()
        if old not in incremental_renames and new not in incremental_targets
    }
    renames.update(incremental_renames)
    from .v6_exception_policy import verified_open_link_claims

    partial_claims = (
        verified_open_link_claims(merged_result, head_sha)
        if partial_link_only and merged_result.review_status == "partial"
        else frozenset()
    )
    prior_threads = Counter(p.thread_id for p in prior_findings if p.thread_id)
    associated_claims = Counter(
        a.new_finding_id
        for a in (assessments or {}).values()
        if a.status == "still_present"
    )
    counts = Counter(pf.fingerprint for pf in prior_findings)
    resolutions: list[PriorFindingResolution] = []
    carried: list[PriorFinding] = []
    resolved: list[str] = []
    exact_fixes: list[Mapping[str, Any]] = []
    states = {
        record.fingerprint: record.state for record in merged_result.finding_lifecycles
    }
    current = {
        finding_lifecycle_for_comment(comment).fingerprint
        for comment in merged_result.comments
    }
    states.update(dict.fromkeys(current, "new"))
    current_instances = {
        finding_instance_fingerprint(c) for c in merged_result.comments
    }
    for prior in prior_findings:
        fp = prior.fingerprint
        target_path = renames.get(prior.path, prior.path)
        carried_prior = (
            replace(prior, path=target_path) if target_path != prior.path else prior
        )
        assessment = (assessments or {}).get(fp)
        is_exact_partial = (
            exact_partial_thread_fixes and merged_result.review_status == "partial"
        )
        key = (
            exact_prior_thread_key(prior, head_sha)
            if is_exact_partial or merged_result.review_status == "complete"
            else None
        )
        exact = (assessments or {}).get(key) if key is not None else None
        if (
            exact is not None
            and prior.thread_id is not None
            and prior_threads[prior.thread_id] == 1
            and (
                prior.prior_head_sha == prior_head_sha
                if is_exact_partial
                else prior.prior_head_sha != head_sha
            )
            and prior.instance not in current_instances
            and not prior.needs_human
            and exact.fingerprint == fp
            and exact.head_sha == head_sha
            and exact.status == "fixed"
            and exact.new_finding_id is None
            and exact.evidence_path == prior.path == target_path
            and prior.path not in unsupported_paths
            and read_prior_evidence(
                exact.evidence_path, exact.evidence_excerpt, exact.reason
            )
            and any(
                line.startswith("+") for line in exact.evidence_excerpt.splitlines()
            )
        ):
            resolutions.append(exact)
            exact_fixes.append({**exact.ledger_row(prior), "prior_path": prior.path})
            # Leave the lifecycle alias alone: a sibling or current finding may use it.
            continue
        reason = "No current-head assessment established the disposition."
        if counts[fp] != 1:
            reason = "Multiple published findings share this fingerprint."
        elif (
            (
                merged_result.review_status != "complete"
                and not (
                    assessment is not None
                    and assessment.status == "still_present"
                    and assessment.new_finding_id in partial_claims
                    and associated_claims[assessment.new_finding_id] == 1
                    and prior.thread_id
                    and prior_threads[prior.thread_id] == 1
                    and assessment.evidence_path not in unsupported_paths
                    and read_prior_evidence(
                        assessment.evidence_path,
                        assessment.evidence_excerpt,
                        assessment.reason,
                    )
                )
            )
            or prior.path in unsupported_paths
            or target_path in unsupported_paths
        ):
            reason = "Current coverage is partial or unsupported."
        elif (
            assessment is not None
            and assessment.fingerprint == fp
            and _is_40_hex(head_sha)
            and assessment.head_sha == head_sha
            and assessment.status in {"fixed", "still_present", "uncertain"}
            and (
                assessment.status != "fixed"
                or (
                    not prior.needs_human
                    and fp not in current
                    and assessment.evidence_path not in unsupported_paths
                    and read_prior_evidence(
                        assessment.evidence_path,
                        assessment.evidence_excerpt,
                        assessment.reason,
                    )
                    and assessment.new_finding_id is None
                )
            )
        ):
            resolutions.append(assessment)
            if assessment.status == "fixed":
                states[fp] = "fixed"
                resolved.append(fp)
                continue
            states[fp] = "still-present"
            carried.append(carried_prior)
            continue
        elif prior.needs_human:
            reason = "The finding requires human clearance."
        resolutions.append(PriorFindingResolution(fp, head_sha, "uncertain", reason))
        states[fp] = "still-present"
        carried.append(carried_prior)

    return FindingHistoryReconciliation(
        prior_head_sha,
        tuple(resolutions),
        tuple(sorted(resolved)),
        tuple(carried),
        tuple(FindingLifecycleRecord(fp, state) for fp, state in states.items())[
            : merged_result.limits.max_comments
        ],
        tuple(exact_fixes),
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
    rows: dict[tuple[str, str, str], tuple[PriorFinding, Mapping[str, Any]]] = {}
    for item in raw_items:
        if not isinstance(item, Mapping):
            continue
        finding = PriorFinding.from_mapping(item, prior_head_sha=prior_head_sha)
        if finding is None:
            continue
        key = (
            (finding.instance, "thread", finding.thread_id)
            if finding.thread_id is not None
            else (finding.instance, "fp", finding.fingerprint)
        )
        previous = rows.get(key)
        if previous is None or (finding.blocks_approval, finding.needs_human) > (
            previous[0].blocks_approval,
            previous[0].needs_human,
        ):
            rows[key] = (finding, item)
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


def carried_forward_origin(finding: PriorFinding) -> str:
    if finding.prior_head_sha:
        short_sha = (
            finding.prior_head_sha[:7]
            if _HEX_40_RE.fullmatch(finding.prior_head_sha) is not None
            else escape_markdown_label(finding.prior_head_sha[:12])
        )
        return f"carried forward from `{short_sha}`"
    return "carried forward"


def carried_forward_labels(finding: PriorFinding) -> str:
    primary = "required fix" if finding.blocks_approval else "required decision"
    labels = [primary]
    if finding.severity is not None:
        labels.append(f"severity: {escape_markdown_label(finding.severity.lower())}")
    if finding.category is not None:
        labels.append(f"lens: {escape_markdown_label(humanize_lens(finding.category))}")
    if finding.needs_human:
        labels.append("needs human")
    labels.append(carried_forward_origin(finding))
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
            tail = f" — {location}**\n\n{carried_forward_labels(pf)}\n\n{escape_markdown_text(pf.body)}"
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
