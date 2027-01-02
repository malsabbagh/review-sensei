"""ReviewSensei v6 post-delivery actions: checks, native approval, and thread resolution."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from functools import cached_property
from typing import Any
from urllib.parse import parse_qs

from review_sensei.configuration import ProductConfiguration, default_configuration
from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.coverage import CoverageManifest
from review_sensei.errors import ReviewInputError, ReviewSenseiError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.human_file_review import coverage_only_binary
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.outcomes import review_exit_code
from review_sensei.validation import DEFAULT_REVIEW_LIMITS, utf8_size

from .approval import (
    approval_facts_from_result,
    approval_withheld_diagnostic,
    evaluate_approval_facts,
    has_blocking_findings,
    has_human_adjudication_findings,
    has_uncertain_findings,
    qualification_state_for_publication,
)
from .checks import (
    MALFORMED_COVERAGE_EVIDENCE_SUMMARY,
    MAX_CHECK_SUMMARY_CHARS,
    MAX_CHECK_TITLE_CHARS,
    REVIEW_CHECK_EXTERNAL_ID,
    REVIEW_CHECK_NAME,
    REVIEW_POLICY_MODES,
    CheckOutcome,
    check_outcome_for_result,
    review_check_outcome,
)
from .errors import (
    GitHubHTTPError,
    GitHubHTTPPermissionError,
    GitHubHTTPRateLimitError,
    GitHubHTTPTransientError,
)
from .thread_resolution import graphql_app_author
from .v6_coverage_evidence import restore_coverage_from_authenticated_records
from .v6_credential_matrix import (
    CredentialKind,
    GitHubEventKind,
    RepositoryVisibility,
)
from .v6_finding_history import (
    PriorFinding,
    _reconstruct_partitioned_unresolved_record,
    exact_fixed_prior_threads,
    fixed_prior_rows,
    parse_carried_forward_findings,
)
from .v6_finding_markers import (
    _FINDING_MARKER_V2_RE,
    FINDING_INSTANCE_MARKER_PREFIX,
    FINDING_MARKER_PREFIX,
    FINDING_MARKER_PREFIX_V2,
    finding_fingerprint_from_body,
    finding_instance_from_body,
    finding_publication_scope,
)
from .v6_finding_targets import FindingTarget, FindingTargets, recorded_finding_aliases
from .v6_fresh_analysis import (
    V6_REVIEW_ENVELOPE_VERSION,
    require_classified_review_findings,
    require_saved_review_classification,
    v6_inline_comment_body,
    v6_review_envelope_from_payloads,
)
from .v6_legacy_settlement import (
    LEGACY_SETTLEMENT_BINDING,
    project_legacy_settlement,
    verify_legacy_settlement_binding,
)
from .v6_maintainer_commands import (
    V6MaintainerState,
    latest_v6_batch_plan,
    read_maintainer_surface,
)
from .v6_native_check import NativeCheck
from .v6_recovery_engine import (
    _RESCAN_OWNER_OPERATION_RE,
    RecoveryCompleted,
    RecoveryHold,
    RecoveryOutcome,
    RecoveryPaused,
    _AmbiguousWriteOutcomeError,
    _approval_effect_matches,
    _definitive_rejection_diagnostic,
    _effect_tag,
    _extract_detail_comment_url,
    _ThrottlePausedSignal,
    confirm_publication_record,
)
from .v6_recovery_ledger import (
    BatchOutputRecord,
    BatchPlanManifestRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    DurableHoldRecord,
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    V6LedgerRecord,
    WriteIntentRecord,
    _to_json_compatible,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_comment,
    format_v6_record_marker,
    iter_v6_ledger_lines,
    parse_v6_slot_key,
    record_to_dict,
    redact_secrets,
    verify_app_authored_record,
)
from .v6_review_details import detail_operation_index, verified_detail_count
from .v6_review_presentation import ReviewStyle
from .v6_throttle_resume import throttle_rerun_target, within_workflow_window
from .v6_transport import DualCredentialGitHubClient

_MENTION_REPLY_SCHEMA = "reviewsensei:v6:mention-reply:v1"
_DEFAULT_APP_SLUG = "reviewsensei[bot]"
_MAX_SCAN_PAGES = 10
_REVIEW_PAGE_SIZE = 100

_THREADS_QUERY = """query V6PostDeliveryThreads($owner: String!, $name: String!, $number: Int!, $after: String, $first: Int!) {
 repository(owner: $owner, name: $name) {
  pullRequest(number: $number) {
   headRefOid
   baseRefOid
   reviewThreads(first: $first, after: $after) {
    nodes {
     id
     isResolved
     path
     diffSide
     originalLine
     comments(first: 1) {
      nodes {
       databaseId
       body
       author { login __typename }
       originalCommit { oid }
       pullRequestReview { databaseId commit { oid } }
      }
     }
    }
    pageInfo { hasNextPage endCursor }
   }
  }
 }
}"""

_RESOLVE_THREAD_MUTATION = """mutation ResolveReviewThread($input: ResolveReviewThreadInput!) {
 resolveReviewThread(input: $input) {
  thread { id isResolved }
 }
}"""


@dataclass(frozen=True)
class V6PostDeliveryOutcome:
    """Bounded summary of post-delivery check, approval, and thread actions."""

    check_run_id: int | None = None
    check_conclusion: str | None = None
    approval_review_id: int | None = None
    resolved_thread_ids: tuple[str, ...] = ()
    diagnostics: tuple[str, ...] = ()
    throttle_pause: RecoveryPaused | None = None
    settled_decision_reusable: bool = False
    published_review_verdict: int | None = None
    delivery_integrity_verified: bool = False


@dataclass(frozen=True)
class _PreparedReview:
    result: ReviewResult
    targets: FindingTargets
    has_envelope: bool
    inventory_sha256: str | None
    cf_blocking: bool = False
    cf_needs_human: bool = False
    approval_evidence_diagnostic: str | None = None
    carried_instances: frozenset[str] = frozenset()
    carried_threads: frozenset[tuple[str, str, str]] = frozenset()
    cleared_fresh_instances: frozenset[str] = frozenset()
    cleared_fresh_review_id: int | None = None

    def review_exit_code(self) -> int:
        result = self.result
        verdict = result.review_verdict
        complete = (
            self.has_envelope
            and self.approval_evidence_diagnostic is None
            and result.review_status == "complete"
            and result.persistence_status is None
            and not result.coverage_only_partial
            and (result.coverage is None or result.coverage.fully_reviewed)
            and (
                result.decision_pass is None
                or result.decision_pass.get("status") == "complete"
            )
        )
        return review_exit_code(
            status="reviewed" if complete else "incomplete",
            required_fixes=has_blocking_findings(result)
            or self.cf_blocking
            or bool(verdict and verdict.unselected_blocking_defect),
            required_decisions=has_human_adjudication_findings(result)
            or self.cf_needs_human
            or has_uncertain_findings(result)
            or bool(verdict and verdict.unselected_human_decision),
        )


@dataclass
class V6ApprovalWriter:
    """Share the active writer fence and post-delivery evidence with the runner."""

    generation: int
    writer_epoch: int
    before_write: Callable[[str, str], None]
    unresolved_intent: bool = False
    resolution: dict[str, Any] | None = None
    slot_key: str | None = None
    check_unresolved: bool = False
    check_resolution: dict[str, Any] | None = None
    check_before_write: Callable[[str, str], None] | None = None
    thread_before_write: Callable[[], None] | None = None
    non_submission_before_write: Callable[[str, str], None] | None = None


@dataclass(frozen=True)
class V6ReviewBinding:
    """Inputs that must still match before a completed review can be reused."""

    base_sha: str | None
    policy_digest: str | None
    configuration_digest: str | None
    delivery_integrity_digest: Callable[[], str] | None = None

    def verify_delivery_integrity(self, result: UnresolvedResultRecord) -> None:
        if self.delivery_integrity_digest is None:
            return
        envelopes = result.findings_payload
        saved = (
            envelopes[0].get("delivery_integrity_inputs_sha256")
            if len(envelopes) == 1
            else None
        )
        if not isinstance(saved, str) or re.fullmatch(r"[0-9a-f]{64}", saved) is None:
            raise ReviewInputError(
                "The saved review has no usable delivery evidence binding",
                diagnostic="v6_delivery_integrity_inputs_missing",
            )
        if saved != self.delivery_integrity_digest():
            raise ReviewInputError(
                "The saved review does not cover the current delivery evidence",
                diagnostic="v6_delivery_integrity_inputs_changed",
            )

    def verify(
        self, result: UnresolvedResultRecord, plan: BatchPlanRecord | None
    ) -> None:
        # An exception proof can only be used with the *originating* plan:
        # head SHA alone is insufficient (unchanged head, retargeted base).
        for envelope in result.findings_payload:
            dp = envelope.get("decision_pass")
            if "exception_binding" not in envelope:
                if isinstance(dp, Mapping) and dp.get("schema_version") == "2.0":
                    raise ReviewInputError(
                        "Exception settlement inputs changed",
                        diagnostic="v6_review_binding_changed",
                    )
                continue
            b = envelope["exception_binding"]
            tags = set(result.required_evidence_digests)
            if (
                not isinstance(b, Mapping)
                or not isinstance(dp, Mapping)
                or dp.get("schema_version") != "2.0"
                or dp.get("head_sha") != result.pr_head_sha
                or b.get("decision_digest") != dp.get("policy_digest")
                or plan is None
                or plan.operation_id != result.operation_id
                or b.get("plan_sha256") != canonical_sha256(record_to_dict(plan))
                or b.get("head_sha") != result.pr_head_sha
                or plan.pr_head_sha != result.pr_head_sha
                or b.get("base_sha") != plan.base_sha
                or b.get("merge_base_sha") != plan.merge_base_sha
                or b.get("inventory_sha256") != plan.inventory_sha256
                or not isinstance(envelope.get("file_inventory"), (list, tuple))
                or canonical_sha256(envelope["file_inventory"]) != plan.inventory_sha256
                or b.get("policy_digest") != plan.policy_digest
                or b.get("configuration_digest") != plan.configuration_digest
                or "diff:sha256:" + str(b.get("diff_sha256")) not in tags
                or "v6:merge_base_sha:" + plan.merge_base_sha not in tags
                or "v6:inventory_sha256:" + plan.inventory_sha256 not in tags
            ):
                raise ReviewInputError(
                    "Exception settlement inputs changed",
                    diagnostic="v6_review_binding_changed",
                )
        fields = (
            ("base_sha", "base", self.base_sha, 40),
            ("policy_digest", "policy", self.policy_digest, 64),
            ("configuration_digest", "config", self.configuration_digest, 64),
        )
        for name, alias, current, size in fields:
            values = {
                tag.split(":", 2)[2]
                for tag in result.required_evidence_digests
                if tag.startswith((f"v6:{name}:", f"v6:{alias}:"))
            }
            if plan is not None:
                values.add(getattr(plan, name))
            if (
                current is None
                or re.fullmatch(rf"[0-9a-f]{{{size}}}", current) is None
                or len(values) != 1
                or not all(re.fullmatch(rf"[0-9a-f]{{{size}}}", v) for v in values)
            ):
                raise ReviewInputError(
                    "Review input binding is incomplete",
                    diagnostic="v6_review_binding_unverified",
                )
            if current not in values:
                raise ReviewInputError(
                    "Review inputs have changed", diagnostic="v6_review_binding_changed"
                )
        self.verify_delivery_integrity(result)


def _has_capability(
    capabilities: Sequence[str] | Mapping[str, str], cap_name: str
) -> bool:
    if isinstance(capabilities, Mapping):
        if cap_name == "check_publish":
            return capabilities.get("checks") == "write"
        if cap_name in {"review_publish", "thread_resolve"}:
            return capabilities.get("pull_requests") == "write"
        return False
    return cap_name in capabilities


def _review_policy(configuration: ProductConfiguration | Any) -> str:
    github_cfg = getattr(configuration, "github", None)
    policy = getattr(github_cfg, "reviews", "auto-approve")
    if isinstance(policy, str) and policy in REVIEW_POLICY_MODES:
        return policy
    return "blocking"


def _auto_approve_enabled(configuration: ProductConfiguration | Any) -> bool:
    github_cfg = getattr(configuration, "github", None)
    if github_cfg is None:
        return False
    approval_cfg = getattr(github_cfg, "approval", None)
    reviews_policy = getattr(github_cfg, "reviews", "auto-approve")
    if approval_cfg is not None and hasattr(approval_cfg, "auto_approve"):
        return bool(approval_cfg.auto_approve) and reviews_policy == "auto-approve"
    return reviews_policy == "auto-approve"


def _is_reply_effect(effect_kind: str, effect_endpoint_id: str) -> bool:
    return effect_kind in {"issue_reply", "inline_reply"} or effect_endpoint_id in {
        "issue_reply",
        "inline_reply",
    }


def _utc_iso(epoch_seconds: float) -> str:
    return datetime.fromtimestamp(float(epoch_seconds), tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


_COVERAGE_EVIDENCE_ERROR_PREFIXES = (
    "coverage ",
    "coverage-",
    "file coverage",
    "hunk coverage",
    "review coverage ",
    "review result coverage must",
)


def _is_malformed_coverage_evidence(exc: ReviewInputError) -> bool:
    """Return whether a parser error is about saved file and hunk coverage."""

    return str(exc).startswith(_COVERAGE_EVIDENCE_ERROR_PREFIXES)


def _reconstruct_review_envelope_details(
    published_payloads: Sequence[Mapping[str, Any]],
) -> tuple[ReviewResult, bool, list[dict[str, Any]], str | None]:
    """Reconstruct ``ReviewResult``, raw findings metadata, and inventory digest."""

    if len(published_payloads) == 1 and isinstance(published_payloads[0], Mapping):
        envelope = published_payloads[0]
        if envelope.get("_v6_review_envelope") == V6_REVIEW_ENVELOPE_VERSION:
            raw_inv_sha = envelope.get("inventory_sha256")
            envelope_inv_sha = (
                raw_inv_sha.strip()
                if isinstance(raw_inv_sha, str) and raw_inv_sha.strip()
                else None
            )
            raw_comments = envelope.get("findings")
            if not isinstance(raw_comments, Sequence) or isinstance(
                raw_comments, (str, bytes, bytearray)
            ):
                raw_comments = envelope.get("comments")
            comments_list = (
                [dict(c) for c in raw_comments if isinstance(c, Mapping)]
                if isinstance(raw_comments, Sequence)
                and not isinstance(raw_comments, (str, bytes, bytearray))
                else []
            )
            result_doc: dict[str, Any] = {
                "comments": comments_list,
                "provider": (
                    envelope.get("provider")
                    if isinstance(envelope.get("provider"), str)
                    and envelope["provider"].strip()
                    else "unknown"
                ),
                "model": (
                    envelope.get("model")
                    if isinstance(envelope.get("model"), str)
                    else None
                ),
                "review_status": (
                    envelope.get("review_status")
                    if isinstance(envelope.get("review_status"), str)
                    else "incomplete"
                ),
                "evidence_policy": (
                    envelope.get("evidence_policy")
                    if isinstance(envelope.get("evidence_policy"), str)
                    else "legacy"
                ),
                "coverage_mode": (
                    envelope.get("coverage_mode")
                    if isinstance(envelope.get("coverage_mode"), str)
                    else "full"
                ),
            }
            for opt_key in (
                "finding_lifecycles",
                "learning_proposals",
                "coverage",
                "review_verdict",
                "decision_pass",
                "persistence_status",
                "coverage_only_partial",
            ):
                if opt_key in envelope and envelope[opt_key] is not None:
                    result_doc[opt_key] = envelope[opt_key]
            try:
                body = envelope.get("review_body")
                body_bytes = utf8_size(body, label="saved review body")
                if not body_bytes:
                    raise ReviewInputError("saved review body must be non-empty")
                # Older envelopes saved rendered Markdown instead of the original
                # summary. Keep their full body in the authenticated record.
                # Eligibility comes from the structured findings and coverage.
                if "review_summary" in envelope:
                    result_doc["summary"] = envelope["review_summary"]
                elif body_bytes <= DEFAULT_REVIEW_LIMITS.max_summary_bytes:
                    result_doc["summary"] = body
                else:
                    result_doc["summary"] = "Previously published review."
                parsed = ReviewResult.from_dict(result_doc)
            except ReviewInputError as exc:
                summary = "Review incomplete."
                if _is_malformed_coverage_evidence(exc):
                    summary = MALFORMED_COVERAGE_EVIDENCE_SUMMARY
                return (
                    ReviewResult(
                        summary=summary,
                        comments=(),
                        provider="unknown",
                        review_status="incomplete",
                    ),
                    False,
                    [],
                    envelope_inv_sha,
                )
            # When review_verdict is absent, preserve explicit admission flags
            # carried on the App-authored PR-resident envelope.
            if "review_verdict" not in result_doc and len(parsed.comments) == len(
                comments_list
            ):
                restored_comments: list[ReviewComment] = []
                for comment, raw_c in zip(parsed.comments, comments_list):
                    eff_blk = raw_c.get("effective_blocking")
                    needs_human = raw_c.get("needs_human")
                    updates: dict[str, Any] = {}
                    if eff_blk is None or type(eff_blk) is bool:
                        if "effective_blocking" in raw_c:
                            updates["effective_blocking"] = eff_blk
                    if type(needs_human) is bool:
                        updates["needs_human"] = needs_human
                    restored_comments.append(
                        replace(comment, **updates) if updates else comment
                    )
                parsed = replace(parsed, comments=tuple(restored_comments))
            return parsed, True, comments_list, envelope_inv_sha

    return (
        ReviewResult(
            summary="Review incomplete.",
            comments=(),
            provider="unknown",
            review_status="incomplete",
        ),
        False,
        [],
        None,
    )


def _reconstruct_review_result(
    published_payloads: Sequence[Mapping[str, Any]],
) -> tuple[ReviewResult, bool]:
    """Reconstruct ``ReviewResult`` from delivered payloads.

    Returns ``(result, has_trusted_envelope)``. Without a complete
    ``reviewsensei:v6:review_envelope:v1`` envelope, returns an incomplete
    fail-closed ``ReviewResult`` so checks stay non-passing and auto-approval
    is withheld.
    """

    parsed, has_envelope, _, _ = _reconstruct_review_envelope_details(
        published_payloads
    )
    return parsed, has_envelope


def _carried_forward_gate_flags(
    envelope: Mapping[str, Any],
    carried: Sequence[tuple[PriorFinding, Mapping[str, Any]]],
    targets: FindingTargets,
    *,
    disposed_fps: frozenset[str] = frozenset(),
    cleared_human_fps: frozenset[str] = frozenset(),
) -> tuple[bool, bool]:
    """Apply only unambiguous decisions to retained instances on the reviewed head."""

    has_blocking = False
    has_needs_human = False
    cleared = targets.cleared_instances(disposed_fps)
    reassessed = targets.cleared_instances(cleared_human_fps)
    for pf, row in carried:
        target_instance = FindingTarget.for_comment(pf.comment, row).instance
        if pf.instance in cleared or target_instance in cleared:
            continue
        if pf.blocks_approval:
            has_blocking = True
        if (
            pf.needs_human
            and pf.instance not in reassessed
            and target_instance not in reassessed
        ):
            has_needs_human = True
    return has_blocking, has_needs_human


def _review_finding_targets(
    result: ReviewResult,
    raw_comments: Sequence[Mapping[str, Any]],
    maintainer_state: V6MaintainerState | None = None,
    head_sha: str | None = None,
    *,
    diagnostics: list[str] | None = None,
    carried: Sequence[tuple[PriorFinding, Mapping[str, Any]]] = (),
) -> FindingTargets:
    # Only attach a historical alias to the exact retained row, even if raw
    # rows were reordered or several findings share an anchor.
    targets = (
        list(maintainer_state.finding_targets_by_head.get(head_sha, ()))
        if maintainer_state is not None and head_sha is not None
        else []
    )
    instances = {}
    for comment in result.comments:
        target = FindingTarget.for_comment(comment)
        instances[comment.path, comment.line, comment.side, comment.body] = (
            target.instance
        )
        targets.append(target)
    for row in raw_comments:
        aliases = recorded_finding_aliases(row)
        if not aliases:
            continue
        path, line, side, body = (
            row.get("path"),
            row.get("line"),
            row.get("side", "RIGHT"),
            row.get("body"),
        )
        if (
            isinstance(path, str)
            and (line is None or type(line) is int)
            and isinstance(side, str)
            and isinstance(body, str)
        ):
            instance = instances.get((path, line, side, body))
            if instance is not None:
                targets.append(FindingTarget(instance, aliases))
                continue
        if diagnostics is not None and "v6_finding_alias_unmatched" not in diagnostics:
            diagnostics.append("v6_finding_alias_unmatched")
    targets.extend(FindingTarget.for_comment(pf.comment, row) for pf, row in carried)
    return FindingTargets(targets)


def _apply_maintainer_clearances(
    result: ReviewResult,
    raw_comments: Sequence[Mapping[str, Any]],
    *,
    disposed_fps: frozenset[str],
    cleared_human_fps: frozenset[str],
    targets: FindingTargets | None = None,
) -> ReviewResult:
    """Apply only decisions that identify one finding in the head's inventory."""

    if not disposed_fps and not cleared_human_fps:
        return result
    if targets is None:
        targets = _review_finding_targets(result, raw_comments)
    disposed = targets.cleared_instances(disposed_fps)
    reassessed = targets.cleared_instances(cleared_human_fps)
    updated_comments: list[ReviewComment] = []
    for comment in result.comments:
        instance = finding_instance_fingerprint(comment)
        if instance in disposed:
            comment = replace(comment, effective_blocking=False, needs_human=False)
        elif comment.needs_human and instance in reassessed:
            comment = replace(comment, needs_human=False)
        updated_comments.append(comment)

    updated_lifecycles = tuple(
        replace(lc, state="fixed")
        if lc.state == "uncertain"
        and (members := targets.by_digest.get(lc.fingerprint))
        and members.issubset(disposed)
        else lc
        for lc in result.finding_lifecycles
    )
    return replace(
        result,
        comments=tuple(updated_comments),
        finding_lifecycles=updated_lifecycles,
        review_verdict=result.review_verdict.with_verified_comments(
            tuple(updated_comments)
        )
        if result.review_verdict
        else None,
    )


def _thread_instance(
    node: Mapping[str, Any], body: object, targets: FindingTargets
) -> str | None:
    if not isinstance(body, str):
        return None
    if FINDING_INSTANCE_MARKER_PREFIX in body:
        return finding_instance_from_body(body)
    # Older v2 roots can carry only a group marker. Bind its original side,
    # line and exact explanation before applying a head-local human decision.
    prose, _, marker = body.rpartition("\n\n")
    match = _FINDING_MARKER_V2_RE.fullmatch(marker)
    if match is None:
        return None
    members = targets.by_digest.get(match["fingerprint"])
    if not members:
        return None
    path, line, side = node.get("path"), node.get("originalLine"), node.get("diffSide")
    if (
        not isinstance(path, str)
        or type(line) is not int
        or side not in ("LEFT", "RIGHT")
    ):
        return None
    try:
        instance = finding_instance_fingerprint(
            ReviewComment(path, line, prose, side=side)
        )
    except ReviewInputError:
        return None
    return instance if instance in members else None


def _effective_coverage_flags(
    result: ReviewResult,
    *,
    head_sha: str,
    maintainer_state: V6MaintainerState | None,
    inventory_sha256: str | None,
) -> tuple[bool, bool]:
    """Return ``(coverage_uncertainty_accepted, mixed_coverage_satisfied)`` for exact head."""

    if maintainer_state is None:
        return False, False
    if result.persistence_status == "capacity-exceeded":
        return False, False
    if result.review_status != "partial":
        return False, False
    decision = result.decision_pass
    decision_incomplete = False
    if isinstance(decision, Mapping) and decision.get("status") != "complete":
        decision_incomplete = True
        if decision.get("primary_complete") is not True:
            return False, False
    if result.coverage is not None and not result.coverage.enumeration_complete:
        return False, False

    cov_accepted = maintainer_state.is_coverage_accepted(
        head_sha, inventory_sha256=inventory_sha256
    )
    media_accepted = maintainer_state.is_media_accepted(
        head_sha, inventory_sha256=inventory_sha256
    )
    mixed_satisfied = bool(
        not decision_incomplete
        and media_accepted
        and result.coverage is not None
        and coverage_only_binary(result.coverage)
    )
    return cov_accepted, mixed_satisfied


def _scan_review_threads(
    dual_client: DualCredentialGitHubClient,
    *,
    owner: str,
    repo: str,
    pull_request: int,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    now_epoch: float | None,
    expected_head: str | None = None,
    expected_base: str | None = None,
) -> list[Mapping[str, Any]] | None:
    """Paginate PR review threads via read-only workflow token. Returns None on failure."""

    after: str | None = None
    seen_cursors: set[str] = set()
    seen_threads: set[str] = set()
    all_nodes: list[Mapping[str, Any]] = []
    for _ in range(_MAX_SCAN_PAGES):
        resp = dual_client.execute(
            "graphql_review_threads",
            method="POST",
            path="/graphql",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
            body={
                "operationName": "V6PostDeliveryThreads",
                "query": _THREADS_QUERY,
                "variables": {
                    "owner": owner,
                    "name": repo,
                    "number": pull_request,
                    "after": after,
                    "first": 100,
                },
            },
            is_graphql=True,
            now_epoch=now_epoch,
        )
        if resp.status != 200 or not isinstance(resp.body, Mapping):
            return None
        if resp.body.get("errors") not in (None, []):
            return None
        data = resp.body.get("data")
        if not isinstance(data, Mapping):
            return None
        repository_data = data.get("repository")
        if not isinstance(repository_data, Mapping):
            return None
        pr_data = repository_data.get("pullRequest")
        if (
            not isinstance(pr_data, Mapping)
            or (
                expected_head is not None and pr_data.get("headRefOid") != expected_head
            )
            or (
                expected_base is not None and pr_data.get("baseRefOid") != expected_base
            )
        ):
            return None
        threads_conn = pr_data.get("reviewThreads")
        if not isinstance(threads_conn, Mapping):
            return None
        nodes = threads_conn.get("nodes")
        page_info = threads_conn.get("pageInfo")
        if not isinstance(nodes, list) or not isinstance(page_info, Mapping):
            return None
        for node in nodes:
            if (
                not isinstance(node, Mapping)
                or type(node.get("isResolved")) is not bool
                or not isinstance(thread_id := node.get("id"), str)
                or not thread_id
                or thread_id in seen_threads
            ):
                return None
            seen_threads.add(thread_id)
            all_nodes.append(node)
        has_next = page_info.get("hasNextPage")
        if type(has_next) is not bool:
            return None
        if not has_next:
            return all_nodes
        end_cursor = page_info.get("endCursor")
        if (
            not isinstance(end_cursor, str)
            or not end_cursor
            or end_cursor in seen_cursors
        ):
            return None
        seen_cursors.add(end_cursor)
        after = end_cursor
    return None


def _normalized_fingerprints(values: Collection[object]) -> frozenset[str]:
    return frozenset(
        value.strip().lower()
        for value in values
        if isinstance(value, str) and value.strip()
    )


def _resolve_threads(
    *,
    dual_client: DualCredentialGitHubClient,
    owner: str,
    repo: str,
    evidence: _ReviewEvidence,
    pull_request: int,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    effect_kind: str,
    effect_endpoint_id: str,
    published_payloads: Sequence[Mapping[str, Any]],
    prior_fixes_confirmed: bool,
    app_slug: str,
    now_epoch: float | None,
    disposed_fps: frozenset[str] = frozenset(),
    cleared_human_fps: frozenset[str] = frozenset(),
    extra_resolved_fingerprints: Collection[str] = (),
    targets: FindingTargets,
    automatic_thread_before_write: Callable[[], None] | None,
    carried_threads: frozenset[tuple[str, str, str]] = frozenset(),
    exact_prior_base: str | None = None,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Resolve App-authored threads requested by inline reply or resolved fingerprints."""

    target_root_id: int | None = None
    # Command targets carry a whole-finding clearance only when backed by
    # the authorized disposition for this head.
    command_fps = _normalized_fingerprints(extra_resolved_fingerprints) & disposed_fps
    reply_human_fps: set[str] = set()
    fixed: dict[str, Mapping[str, Any]] = {}
    exact_fixed: dict[str, Mapping[str, Any]] = {}
    review_resolved_fps: set[str] = set()
    diagnostics: list[str] = []

    if len(published_payloads) == 1 and isinstance(published_payloads[0], Mapping):
        item = published_payloads[0]
        raw_fps = item.get("resolved_finding_fingerprints")
        fps = (
            _normalized_fingerprints(raw_fps)
            if isinstance(raw_fps, (list, tuple))
            else set()
        )
        if _is_reply_effect(effect_kind, effect_endpoint_id):
            if item.get("schema") == _MENTION_REPLY_SCHEMA:
                reply_human_fps.update(fps & cleared_human_fps)
                if (
                    "inline_reply" in (effect_kind, effect_endpoint_id)
                    and item.get("kind") == "inline_reply"
                    and "reassessment" not in item
                    and item.get("resolve") is True
                    and type(item.get("root_id")) is int
                    and item["root_id"] > 0
                ):
                    target_root_id = item["root_id"]
        else:
            if (
                fps
                and item.get("_v6_review_envelope") == V6_REVIEW_ENVELOPE_VERSION
                and item.get("review_status") == "complete"
            ):
                try:
                    require_classified_review_findings(item)
                except ReviewInputError:
                    diagnostics.append("thread_resolution_classification_unverified")
                else:
                    fixed = (
                        fixed_prior_rows(item, evidence.head_sha)
                        if prior_fixes_confirmed
                        else {}
                    )
                    if fps - fixed.keys():
                        diagnostics.append("prior_finding_verification_unconfirmed")
                    review_resolved_fps.update(
                        fp for fp, row in fixed.items() if row.get("thread_id")
                    )
            if (
                not _is_reply_effect(effect_kind, effect_endpoint_id)
                and exact_prior_base is not None
                and "verified_prior_thread_fixes" in item
            ):
                exact_fixed = exact_fixed_prior_threads(item, evidence.head_sha)
                if (
                    not exact_fixed
                    and "prior_finding_verification_unconfirmed" not in diagnostics
                ):
                    diagnostics.append("prior_finding_verification_unconfirmed")

    command_instances = targets.cleared_instances(command_fps)
    reply_instances = targets.cleared_instances(reply_human_fps)
    targeted_instances = command_instances | reply_instances
    fingerprint_targets = command_fps | reply_human_fps | review_resolved_fps
    if (
        target_root_id is None
        and not fingerprint_targets
        and not targeted_instances
        and not exact_fixed
    ):
        return (), tuple(diagnostics)

    resolved_ids: list[str] = []
    try:
        nodes = _scan_review_threads(
            dual_client,
            owner=owner,
            repo=repo,
            pull_request=pull_request,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            now_epoch=now_epoch,
            expected_head=evidence.head_sha
            if review_resolved_fps or exact_fixed
            else None,
            expected_base=exact_prior_base if exact_fixed else None,
        )
    except (GitHubHTTPError, ReviewSenseiError):
        return (), (*diagnostics, "thread_resolution_lookup_failed")
    if nodes is None:
        return (), (*diagnostics, "thread_resolution_lookup_failed")

    candidate_ids: list[str] = []
    verified_targets: dict[str, str] = {}
    verified_exact_targets: set[str] = set()
    ambiguous: set[str] = set()
    seen_review_fps: set[str] = set()
    for node in nodes:
        if node.get("isResolved") is not False:
            continue
        thread_id = node.get("id")
        if not isinstance(thread_id, str) or not thread_id:
            continue
        comments_obj = node.get("comments")
        root_nodes = (
            comments_obj.get("nodes") if isinstance(comments_obj, Mapping) else None
        )
        if not isinstance(root_nodes, list) or not root_nodes:
            continue
        root = root_nodes[0]
        if not isinstance(root, Mapping):
            continue
        try:
            is_app = graphql_app_author(root.get("author"), app_slug)
        except ReviewSenseiError:
            continue
        if not is_app:
            continue
        root_body = root.get("body")
        marker_fps = _marker_fingerprints(root_body)
        possible_instances = {
            inst for fp in marker_fps for inst in targets.by_digest.get(fp, ())
        }
        root_targeted = (
            target_root_id is not None and root.get("databaseId") == target_root_id
        )
        if not (
            root_targeted
            or thread_id in exact_fixed
            or (marker_fps & fingerprint_targets)
            or (possible_instances & targeted_instances)
            or (not marker_fps and (fingerprint_targets or targeted_instances))
        ):
            continue
        try:
            finding = evidence.classify_thread(node, root, targets=targets)
        except (GitHubHTTPError, ReviewSenseiError, OSError):
            return (), (*diagnostics, "thread_resolution_lookup_failed")

        effective_targets = (
            targets
            if finding.instance is None
            or finding.instance in targets.instances
            or finding.review_id is None
            else evidence.review_targets(finding.review_id)
        )
        disposed_instances = effective_targets.cleared_instances(disposed_fps)
        cleared_human_instances = effective_targets.cleared_instances(cleared_human_fps)
        authorized_human_clearances = disposed_instances | cleared_human_instances
        thread_cmd_instances = effective_targets.cleared_instances(command_fps)
        thread_reply_instances = effective_targets.cleared_instances(reply_human_fps)
        thread_targeted = thread_cmd_instances | thread_reply_instances

        original_commit = root.get("originalCommit")
        original_oid = (
            original_commit.get("oid") if isinstance(original_commit, Mapping) else None
        )
        exact = exact_fixed.get(thread_id)
        if (
            exact is not None
            and finding.classified
            and finding.receipted
            and not finding.instance_unverified
            and not finding.current_head
            and finding.blocking
            and not finding.needs_human
            and finding.instance == exact["instance"]
            and exact["fingerprint"] in finding.fingerprints
            and original_oid == exact["prior_head_sha"]
            and node.get("path") == exact["prior_path"]
        ):
            verified_exact_targets.add(thread_id)
            candidate_ids.append(thread_id)
            continue
        carried_targeted = (
            not finding.current_head
            and finding.classified
            and finding.receipted
            and finding.instance is not None
            and isinstance(original_oid, str)
            and (thread_id, finding.instance, original_oid) in carried_threads
            and finding.instance in thread_cmd_instances
        )
        instance_targeted = (
            (finding.current_head or carried_targeted)
            and finding.instance is not None
            and finding.instance in thread_targeted
        )
        matches = finding.fingerprints & review_resolved_fps
        ambiguous.update(matches & seen_review_fps)
        seen_review_fps.update(matches)
        review_resolved = False
        if len(matches) == 1 and finding.classified and finding.receipted:
            fp = next(iter(matches))
            row = fixed[fp]
            review_resolved = (
                row["thread_id"] == thread_id
                and row["instance"] == finding.instance
                and isinstance(original_commit, Mapping)
                and original_commit.get("oid") == row["prior_head_sha"]
                and not finding.current_head
            )
            if review_resolved and not (root_targeted or instance_targeted):
                verified_targets[thread_id] = fp

        if finding.instance_unverified:
            if (
                finding.current_head
                and finding.needs_human
                and "thread_resolution_instance_unverified" not in diagnostics
            ):
                requested = (
                    authorized_human_clearances
                    if review_resolved
                    else authorized_human_clearances & thread_targeted
                )
                if any(
                    requested.intersection(effective_targets.by_digest.get(fp, ()))
                    for fp in finding.fingerprints
                ):
                    diagnostics.append("thread_resolution_instance_unverified")
            continue

        if not (root_targeted or instance_targeted or review_resolved):
            continue

        if finding.needs_human:
            if not (
                (finding.current_head or carried_targeted)
                and finding.instance is not None
                and finding.instance in authorized_human_clearances
                and (instance_targeted or review_resolved)
            ):
                continue
        elif not finding.classified and not instance_targeted:
            if "thread_resolution_classification_unverified" not in diagnostics:
                diagnostics.append("thread_resolution_classification_unverified")
            continue

        # A human-only reassessment cannot close an independent merge blocker.
        if (
            root_targeted
            or (
                instance_targeted
                and (not finding.blocking or finding.instance in disposed_instances)
            )
            or (review_resolved and finding.classified and not finding.needs_human)
            or (
                review_resolved
                and finding.classified
                and finding.needs_human
                and not finding.blocking
                and finding.instance in cleared_human_instances
            )
        ):
            candidate_ids.append(thread_id)

    for thread_id in dict.fromkeys(candidate_ids):
        if verified_targets.get(thread_id) in ambiguous:
            continue
        if thread_id in verified_targets or thread_id in verified_exact_targets:
            # The scan and original-review authentication may predate a push.
            # GitHub's mutation accepts a thread ID, not an expected PR head.
            if automatic_thread_before_write is None:
                diagnostics.append("thread_resolution_write_fence_unverified")
                break
            try:
                automatic_thread_before_write()
            except (ReviewSenseiError, OSError):
                diagnostics.append("thread_resolution_write_fence_unverified")
                break
        if thread_id in verified_exact_targets:
            try:
                pr = dual_client.execute(
                    "pr_metadata",
                    method="GET",
                    path=f"/repos/{owner}/{repo}/pulls/{pull_request}",
                    event=event,
                    visibility=visibility,
                    granted_scopes=granted_scopes,
                    credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
                    now_epoch=now_epoch,
                )
            except (GitHubHTTPError, ReviewSenseiError, OSError):
                diagnostics.append("thread_resolution_write_fence_unverified")
                break
            if (
                pr.status != 200
                or not isinstance(pr.body, Mapping)
                or pr.body.get("state") != "open"
                or not isinstance(head := pr.body.get("head"), Mapping)
                or head.get("sha") != evidence.head_sha
                or not isinstance(base := pr.body.get("base"), Mapping)
                or base.get("sha") != exact_prior_base
            ):
                diagnostics.append("thread_resolution_write_fence_unverified")
                break
        try:
            mut_resp = dual_client.execute(
                "review_thread_mutation",
                method="POST",
                path="/graphql",
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                credential_kind=CredentialKind.APP_BROKER,
                body={
                    "operationName": "ResolveReviewThread",
                    "query": _RESOLVE_THREAD_MUTATION,
                    "variables": {"input": {"threadId": thread_id}},
                },
                is_graphql=True,
                now_epoch=now_epoch,
            )
        except GitHubHTTPPermissionError:
            diagnostics.append("thread_resolve_access_denied")
            break
        except (GitHubHTTPRateLimitError, GitHubHTTPTransientError):
            diagnostics.append("thread_resolve_temporarily_unavailable")
            break
        except (GitHubHTTPError, ReviewSenseiError):
            diagnostics.append("thread_resolve_failed")
            continue
        if (
            mut_resp.status == 200
            and isinstance(mut_resp.body, Mapping)
            and mut_resp.body.get("errors") in (None, [])
        ):
            thread_data = (
                mut_resp.body.get("data", {})
                .get("resolveReviewThread", {})
                .get("thread")
            )
            if (
                isinstance(thread_data, Mapping)
                and thread_data.get("id") == thread_id
                and thread_data.get("isResolved") is True
            ):
                resolved_ids.append(thread_id)
                continue
        diagnostics.append("thread_resolve_unconfirmed")

    return tuple(resolved_ids), tuple(diagnostics)


def _paused_check_outcome(
    paused: RecoveryPaused, *, policy: str, repository: str
) -> CheckOutcome:
    conclusion = "neutral" if policy == "advisory" else "action_required"
    reason = redact_secrets(paused.reason or "rate_limited")
    ticket = paused.workflow_checkpoint
    if ticket is not None and within_workflow_window(ticket):
        resume_iso = _utc_iso(paused.resume_after_epoch)
        summary = (
            f"GitHub throttled this review. The workflow will attempt one resume after {resume_iso}. "
            f"If the workflow stops, rerun it after that time."
        )
    elif (
        ticket is not None
        and (target := throttle_rerun_target(ticket, repository=repository)) is not None
    ):
        # Publication precedes release. The original run summary confirms the
        # rerun path only after release has been verified.
        summary = target.notice + " See the Actions run's summary for recovery status."
    elif paused.github_throttled:
        summary = f"GitHub throttled this review ({reason}). See the Actions run for recovery status."
    else:
        resume_iso = _utc_iso(paused.resume_after_epoch)
        rerun_cmd = redact_secrets(paused.rerun_command)
        summary = (
            f"Status: paused-rate-limited. Reason: {reason}. "
            f"Rerun command: `{rerun_cmd}`. "
            f"Resume window: after {resume_iso} (epoch {int(paused.resume_after_epoch)})."
        )
    if policy == "advisory":
        summary += " Advisory mode does not impose a merge gate."
    return CheckOutcome(
        conclusion=conclusion,
        title="Review paused (rate-limited)",
        summary=summary[:MAX_CHECK_SUMMARY_CHARS],
    )


def _hold_recovery_guidance(blocker: str, *, head_sha: str | None) -> str:
    validated_sha = (
        head_sha
        if isinstance(head_sha, str) and re.fullmatch(r"[0-9a-fA-F]{40}", head_sha)
        else None
    )
    commit_ref = f" commit {validated_sha}" if validated_sha is not None else ""
    if blocker in {
        "unproved_non_submission_after_intent",
        "lost_write_outcome_unverified",
    }:
        return (
            " Recovery: verify no duplicate review landed, then push an updated "
            "commit to advance the PR head and clear this hold."
        )
    if blocker in {
        "v6_remaining_requires_retained_coverage",
        "v6_remaining_prior_mode_unverified",
    }:
        return (
            f" Recovery: comment `@reviewsensei rescan{commit_ref}` to start a "
            "fresh review on this commit."
        )
    if blocker == "v6_lease_reconciling":
        return (
            f" Recovery: comment `@reviewsensei rescan{commit_ref}` or "
            f"`@reviewsensei review remaining{commit_ref}` to advance reconciliation."
        )
    if blocker.startswith("v6_batch_unverified:") or blocker in {
        "v6_batch_incomplete_coverage",
        "review_provider_call_budget_exhausted",
        "deadline_exceeded",
        "provider_failed",
        "invalid_provider_output",
        "v6_rescan_permission_unverified",
        "v6_pr_metadata_invalid",
    }:
        return (
            f" Recovery: comment `@reviewsensei review remaining{commit_ref}` to "
            f"resume unfinished work (or `@reviewsensei rescan{commit_ref}` to start fresh)."
        )
    return ""


def _hold_check_outcome(
    hold: RecoveryHold | None, *, policy: str, head_sha: str | None = None
) -> CheckOutcome:
    conclusion = "neutral" if policy == "advisory" else "action_required"
    blocker = redact_secrets(hold.blocker) if hold is not None else "v6_recovery_hold"
    missing = (
        ", ".join(redact_secrets(item) for item in hold.missing_evidence[:5])
        if hold is not None and hold.missing_evidence
        else "none"
    )
    summary = f"Fail-closed review hold: `{blocker}`. Missing evidence: {missing}."
    if policy == "advisory":
        summary += " Advisory mode does not impose a merge gate."
    elif hold is not None:
        summary += _hold_recovery_guidance(hold.blocker, head_sha=head_sha)
    return CheckOutcome(
        conclusion=conclusion,
        title="Review held — action required",
        summary=summary[:MAX_CHECK_SUMMARY_CHARS],
    )


def _publish_check_run(
    *,
    native: NativeCheck,
    head_sha: str,
    outcome_status: str,
    recovery_outcome: RecoveryOutcome | None,
    configuration: ProductConfiguration,
    review: _PreparedReview | None,
    maintainer_state: V6MaintainerState | None = None,
) -> tuple[int | None, str | None, tuple[str, ...]]:
    policy = _review_policy(configuration)
    if outcome_status == "completed" and review is not None:
        effective_result = review.result
        cov_accepted, mixed_satisfied = _effective_coverage_flags(
            effective_result,
            head_sha=head_sha,
            maintainer_state=maintainer_state,
            inventory_sha256=review.inventory_sha256,
        )
        required_fixes = has_blocking_findings(effective_result) or review.cf_blocking
        required_decisions = (
            has_human_adjudication_findings(effective_result) or review.cf_needs_human
        )
        if cov_accepted:
            check_outcome = review_check_outcome(
                policy=policy,
                review_status=effective_result.review_status,
                required_fixes=required_fixes,
                required_decisions=required_decisions,
                has_uncertain_findings=has_uncertain_findings(effective_result),
                mixed_coverage_satisfied=mixed_satisfied,
                coverage_uncertainty_accepted=True,
                review_verdict=effective_result.review_verdict,
            )
        else:
            check_outcome = check_outcome_for_result(
                effective_result,
                policy=policy,
                required_fixes=required_fixes,
                required_decisions=required_decisions,
                mixed_coverage_satisfied=mixed_satisfied,
            )

        def _append_summary_hint(outcome: CheckOutcome, hint: str) -> CheckOutcome:
            summary = outcome.summary
            if not summary:
                summary = hint.lstrip()
            elif len(summary) + len(hint) <= MAX_CHECK_SUMMARY_CHARS:
                summary = f"{summary}{hint}"
            else:
                avail = max(0, MAX_CHECK_SUMMARY_CHARS - len(hint))
                summary = (
                    f"{summary[:avail].rstrip()}{hint}" if avail else hint.lstrip()
                )
            return replace(outcome, summary=summary[:MAX_CHECK_SUMMARY_CHARS])

        if (
            review.approval_evidence_diagnostic == "v6_batch_findings_unverified"
            and check_outcome.conclusion in {"failure", "action_required"}
        ):
            check_outcome = _append_summary_hint(
                check_outcome,
                " Saved review evidence could not be verified "
                "(`v6_batch_findings_unverified`, for example from an older workflow version). "
                "Comment `@reviewsensei rescan` to run a fresh verified review on this head.",
            )
        dp = effective_result.decision_pass
        if (
            effective_result.review_status == "partial"
            and isinstance(dp, Mapping)
            and dp.get("status") == "incomplete"
            and dp.get("primary_complete") is True
            and not cov_accepted
            and check_outcome.conclusion in {"failure", "action_required"}
        ):
            raw_dp_cands = dp.get("candidates")
            has_non_resumable_only = (
                isinstance(raw_dp_cands, Sequence)
                and not isinstance(raw_dp_cands, (str, bytes))
                and bool(raw_dp_cands)
                and all(
                    isinstance(c, Mapping)
                    and c.get("status") == "assessed"
                    and c.get("verification") != "unavailable"
                    for c in raw_dp_cands
                )
            )
            if has_non_resumable_only:
                check_outcome = _append_summary_hint(
                    check_outcome,
                    f" Decision triage for `{head_sha[:12]}` is incomplete (`partial`; primary code review finished). "
                    'Resolve/override open findings (`@reviewsensei override <id> --reason "..."`) '
                    'and `@reviewsensei accept-coverage-uncertainty --reason "..."`.',
                )
            else:
                check_outcome = _append_summary_hint(
                    check_outcome,
                    f" Decision triage for `{head_sha[:12]}` is incomplete (`partial`; primary code review finished). "
                    f"Comment `@reviewsensei review remaining commit {head_sha}` to resume remaining decision checks, "
                    'or resolve/override open findings (`@reviewsensei override <id> --reason "..."`) '
                    'and `@reviewsensei accept-coverage-uncertainty --reason "..."`.',
                )
    elif outcome_status == "paused" and isinstance(recovery_outcome, RecoveryPaused):
        check_outcome = _paused_check_outcome(
            recovery_outcome, policy=policy, repository=native.repository
        )
    else:
        hold = recovery_outcome if isinstance(recovery_outcome, RecoveryHold) else None
        check_outcome = _hold_check_outcome(hold, policy=policy, head_sha=head_sha)

    payload: dict[str, Any] = {
        "name": REVIEW_CHECK_NAME,
        "head_sha": head_sha,
        "external_id": REVIEW_CHECK_EXTERNAL_ID,
        "status": "completed",
        "conclusion": check_outcome.conclusion,
        "output": {
            "title": check_outcome.title[:MAX_CHECK_TITLE_CHARS],
            "summary": check_outcome.summary[:MAX_CHECK_SUMMARY_CHARS],
        },
    }
    return native.reconcile(payload)


def _valid_pr_author(user: object) -> bool:
    """Apply the same author shape check before either native verdict."""
    return (
        isinstance(user, Mapping)
        and user.get("type") in ("User", "Bot")
        and isinstance(user.get("login"), str)
        and bool(user["login"].strip())
        and type(user.get("id")) is int
        and user["id"] > 0
    )


def _is_app_user(
    user: Any,
    *,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
) -> bool:
    if not isinstance(user, Mapping):
        return False
    user_type = user.get("type")
    if not isinstance(user_type, str) or user_type.lower() != "bot":
        return False
    if expected_bot_user_id is not None and user.get("id") == expected_bot_user_id:
        return True
    target_login = (expected_bot_login or _DEFAULT_APP_SLUG).casefold()
    login = user.get("login")
    return isinstance(login, str) and login.casefold() == target_login


def _scan_existing_reviews(
    dual_client: DualCredentialGitHubClient,
    *,
    owner: str,
    repo: str,
    repository_id: int,
    pull_request: int,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    now_epoch: float | None,
) -> list[Mapping[str, Any]] | None:
    reviews: list[Mapping[str, Any]] = []
    named = f"/repos/{owner}/{repo}/pulls/{pull_request}/reviews"
    numeric = f"/repositories/{repository_id}/pulls/{pull_request}/reviews"
    page_size = str(_REVIEW_PAGE_SIZE)
    first_page = f"{named}?per_page={page_size}"
    for page in range(1, _MAX_SCAN_PAGES + 1):
        resp = dual_client.execute(
            "pr_reviews",
            method="GET",
            path=first_page if page == 1 else f"{first_page}&page={page}",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
            now_epoch=now_epoch,
        )
        if resp.status != 200 or not isinstance(resp.body, list):
            return None
        for entry in resp.body:
            if not isinstance(entry, Mapping):
                return None
            reviews.append(entry)
        if resp.link_next_url is None:
            return reviews
        # GitHub can switch to a repository ID in Link. Confirm the next page
        # belongs to this PR, then issue the read using our original endpoint.
        api = getattr(
            dual_client.workflow_token_transport, "api_url", "https://api.github.com"
        )
        if not isinstance(api, str):
            return None
        api = api.rstrip("/")
        target, _, query = resp.link_next_url.partition("?")
        # A query-only reference inherits the current endpoint.
        if target and target not in (
            named,
            numeric,
            f"{api}{named}",
            f"{api}{numeric}",
        ):
            return None
        params = parse_qs(query, keep_blank_values=True)
        next_size = params.pop("per_page", None)
        if next_size is not None and next_size != [page_size]:
            return None
        if params != {"page": [str(page + 1)]}:
            return None
    return None


def _confirm_published_review_comment(
    reviews: Sequence[Mapping[str, Any]] | None,
    review_id: object,
    head_sha: str,
    app_id: int | None,
    bot_login: str | None,
    bot_id: int | None,
) -> bool:
    if type(review_id) is not int or review_id <= 0:
        return False
    return any(
        review.get("id") == review_id
        and review.get("state") == "COMMENTED"
        and review.get("commit_id") == head_sha
        and _owned_native_review(review, app_id, bot_login, bot_id)
        for review in reviews or ()
    )


_REPORTABLE_WITHHOLDING_DIAGNOSTICS = frozenset(
    {
        "required_fixes_open",
        "approval_blocking_thread_open",
        "human_adjudication_open",
        "approval_human_thread_open",
        "review_incomplete",
        "review_threads_incomplete",
        "baseline_capacity_exceeded",
        "app_authored",
        "qualification_unverified",
        "approval_withheld",
        "auto_approval_disabled",
    }
)


def _current_native_verdict(
    reviews: Sequence[Mapping[str, Any]] | None,
    review_id: int | None,
    state: str,
    head_sha: str,
    app_id: int | None,
    bot_login: str | None,
    bot_id: int | None,
    *,
    expected_body: str | None = None,
) -> bool:
    # GitHub lists reviews chronologically. An older approval may still have
    # state APPROVED after the App has requested changes on the same head.
    for review in reversed(reviews or ()):
        if review.get("state") in {
            "APPROVED",
            "CHANGES_REQUESTED",
            "DISMISSED",
        } and _owned_native_review(review, app_id, bot_login, bot_id):
            return (
                review.get("id") == review_id
                and review.get("commit_id") == head_sha
                and review.get("state") == state
                and (expected_body is None or review.get("body") == expected_body)
            )
    return False


def _owned_native_review(
    review: Mapping[str, Any],
    app_id: int | None,
    bot_login: str | None,
    bot_user_id: int | None,
) -> bool:
    # The native review REST surface may omit performed_via_github_app.
    user = review.get("user")
    if (
        not isinstance(user, Mapping)
        or user.get("type") != "Bot"
        or type(user.get("id")) is not int
        or user["id"] <= 0
    ):
        return False
    if bot_user_id is not None and user.get("id") != bot_user_id:
        return False
    if (
        str(user.get("login", "")).casefold()
        != (bot_login or _DEFAULT_APP_SLUG).casefold()
    ):
        return False
    if review.get("performed_via_github_app") is None:
        return bot_user_id is not None
    return (
        app_id is not None or bot_user_id is not None
    ) and verify_app_authored_record(
        review,
        expected_app_id=app_id,
        expected_bot_login=bot_login or _DEFAULT_APP_SLUG,
        expected_bot_user_id=bot_user_id,
    )


def _review_intent_bot_id(
    comments: Sequence[Mapping[str, Any]],
    *,
    app_id: int | None,
    bot_login: str,
    review_path: str,
    head_sha: str,
    intent: WriteIntentRecord | None = None,
) -> int | None:
    """Bind an unlabelled native review to a verified App writer on this PR."""
    if app_id is None:
        return None
    bot_ids: set[int] = set()
    for comment in comments:
        body = comment.get("body")
        if (
            not isinstance(body, str)
            or not body.startswith("<!-- reviewsensei:v6:record ")
            or comment.get("performed_via_github_app") is None
            or not _owned_native_review(comment, app_id, bot_login, None)
        ):
            continue
        for record in extract_v6_record_markers(body, strict=False):
            if (
                isinstance(record, WriteIntentRecord)
                and record.effect_kind
                in {
                    "pr_review_publish",
                    "companion_prose_review_publish",
                    "pr_approval_publish",
                    "pull_request_review",
                }
                and record.target_location == review_path
                and record.pr_head_sha == head_sha
                and (intent is None or record == intent)
                and body
                in (
                    format_v6_record_marker(record),
                    format_v6_record_comment(record),
                )
            ):
                bot_ids.add(comment["user"]["id"])
    return bot_ids.pop() if len(bot_ids) == 1 else None


_InlineAnchor = tuple[str, int, str, str]


def _proved_unsubmitted(
    records: Sequence[V6LedgerRecord],
    intent: WriteIntentRecord,
    slot_key: str | None = None,
) -> bool:
    if intent.generation is None:
        return False
    if slot_key is None:
        slots = {
            r.slot_key
            for r in records
            if isinstance(r, OwnerMarkerRecord)
            and r.operation_id == intent.operation_id
            and r.generation == intent.generation
            and r.lease_epoch == intent.writer_epoch
            and r.pr_head_sha == intent.pr_head_sha
        }
        if len(slots) != 1:
            return False
        slot_key = slots.pop()
    return any(
        isinstance(r, NonSubmissionProofRecord)
        and r.slot_key == slot_key
        and r.generation == intent.generation
        and r.operation_id == intent.operation_id
        and r.pr_head_sha == intent.pr_head_sha
        and r.payload_sha256 == intent.payload_sha256
        for r in records
    )


def _completed_review_id(
    records: Sequence[V6LedgerRecord], result: UnresolvedResultRecord, review_path: str
) -> int | None:
    completed = _completed_finding_review(records, result, review_path)
    return completed[0] if completed else None


def _completed_finding_review(
    records: Sequence[V6LedgerRecord], result: UnresolvedResultRecord, review_path: str
) -> tuple[int, WriteIntentRecord] | None:
    return _completed_effect(
        records,
        result.operation_id,
        result.pr_head_sha,
        result.payload_sha256,
        "pr_review_publish",
        review_path,
    )


def _completed_effect_id(
    records: Sequence[V6LedgerRecord],
    operation_id: str,
    head_sha: str,
    payload_sha256: str,
    effect_kind: str,
    target_path: str,
) -> int | None:
    completed = _completed_effect(
        records, operation_id, head_sha, payload_sha256, effect_kind, target_path
    )
    return completed[0] if completed else None


def _completed_effect(
    records: Sequence[V6LedgerRecord],
    operation_id: str,
    head_sha: str,
    payload_sha256: str,
    effect_kind: str,
    target_path: str,
) -> tuple[int, WriteIntentRecord] | None:
    matching = [r for r in records if getattr(r, "operation_id", None) == operation_id]
    intents = [r for r in matching if isinstance(r, WriteIntentRecord)]
    receipts = [r for r in matching if isinstance(r, CompletionReceiptRecord)]
    if len(receipts) != 1 or receipts[0].payload_sha256 != payload_sha256:
        return None
    receipt = receipts[0]
    completed = [i for i in intents if i.writer_epoch == receipt.writer_epoch]
    if len(completed) != 1 or any(
        i.payload_sha256 != payload_sha256
        or i.pr_head_sha != head_sha
        or i.effect_kind != effect_kind
        or i.target_location != target_path
        or (i != completed[0] and not _proved_unsubmitted(records, i))
        for i in intents
    ):
        return None
    intent = completed[0]
    if (
        _proved_unsubmitted(records, intent)
        or type(receipt.github_effect_id) is not int
        or receipt.github_effect_id <= 0
    ):
        return None
    return receipt.github_effect_id, intent


def _has_detail_records(records: Sequence[V6LedgerRecord], operation_id: str) -> bool:
    return any(
        isinstance(record, (WriteIntentRecord, CompletionReceiptRecord))
        and record.operation_id.startswith(f"{operation_id}:detail:")
        for record in records
    )


def _complete_visible_review_details(
    *,
    record: UnresolvedResultRecord,
    review: Mapping[str, Any],
    records: Sequence[V6LedgerRecord],
    comments: Sequence[Mapping[str, Any]],
    repository: str,
    pull_request: int,
    app_id: int | None,
    bot_login: str | None,
    bot_user_id: int | None,
) -> bool:
    """Verify continuation content after the caller matches the intent's native state.

    Findings can be delivered as COMMENT or REQUEST_CHANGES, never APPROVE.
    The body and continuation proof is identical for both authorized states.
    """
    body = review.get("body")
    if review.get("commit_id") != record.pr_head_sha or not isinstance(body, str):
        return False
    visible, separator, tag = body.rstrip().rpartition("\n\n")
    if not separator:
        visible, tag = "", body.rstrip()
    if tag != _effect_tag(record.operation_id, record.payload_sha256):
        return False
    _, has_footer, footer = ("\n\n" + visible).rpartition("\n\n### Detail Comments\n")
    detail_prefix = f"{record.operation_id}:detail:"
    child_records: dict[str, list[V6LedgerRecord]] = {}
    for item in records:
        if isinstance(
            item, (WriteIntentRecord, CompletionReceiptRecord)
        ) and item.operation_id.startswith(detail_prefix):
            child_records.setdefault(item.operation_id, []).append(item)
    if not child_records:
        return not has_footer

    comments_by_id: dict[int, list[Mapping[str, Any]]] = {}
    for comment in comments:
        cid = comment.get("id")
        if type(cid) is int:
            comments_by_id.setdefault(cid, []).append(comment)
    owner, repo = repository.split("/", 1)
    links: dict[int, str] = {}
    linked_ids: set[int] = set()
    for operation_id, group in child_records.items():
        target = detail_operation_index(operation_id)
        receipts = [item for item in group if isinstance(item, CompletionReceiptRecord)]
        if target is None or target[0] != record.operation_id or len(receipts) != 1:
            return False
        _, index = target
        payload_sha256 = receipts[0].payload_sha256
        cid = _completed_effect_id(
            records,
            operation_id,
            record.pr_head_sha,
            payload_sha256,
            "issue_comment",
            f"/repos/{repository}/issues/{pull_request}/comments",
        )
        if cid is None or cid in linked_ids:
            return False
        candidates = comments_by_id.get(cid, [])
        if len(candidates) != 1:
            return False
        comment = candidates[0]
        if not verify_app_authored_record(
            comment,
            expected_app_id=app_id,
            expected_bot_login=bot_login,
            expected_bot_user_id=bot_user_id,
        ) or verified_detail_count(
            comment.get("body"),
            operation_id=operation_id,
            head_sha=record.pr_head_sha,
            payload_sha256=payload_sha256,
        ) != len(child_records):
            return False
        linked_ids.add(cid)
        links[index] = _extract_detail_comment_url(
            comment, owner=owner, repo=repo, pull_request=pull_request, comment_id=cid
        )
    return (
        bool(has_footer)
        and set(links) == set(range(len(links)))
        and footer
        == "\n".join(
            f"- [Detail comment {idx + 1}/{len(links)}]({links[idx]})"
            for idx in range(len(links))
        )
    )


_REVIEW_SUBMITTED_AT_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z"
)


def _review_submitted_at(review: Mapping[str, Any] | None) -> datetime | None:
    if review is None:
        return None
    submitted = review.get("submitted_at")
    if (
        not isinstance(submitted, str)
        or _REVIEW_SUBMITTED_AT_RE.fullmatch(submitted) is None
    ):
        return None
    try:
        return datetime.fromisoformat(submitted[:-1] + "+00:00")
    except ValueError:
        return None


@dataclass(frozen=True)
class _ReceiptedReviewProof:
    inline_findings: dict[_InlineAnchor, ReviewComment | None]
    targets: FindingTargets
    classified: bool
    native_anchors: frozenset[_InlineAnchor] = frozenset()
    review_status: str | None = None
    carried_instances: frozenset[str] = frozenset()
    operation_id: str | None = None
    intent: WriteIntentRecord | None = None
    receipt: CompletionReceiptRecord | None = None
    base: str | None = None
    policy_digest: str | None = None
    configuration_digest: str | None = None
    full_review: bool = False

    @property
    def binding(self) -> tuple[str, str, str] | None:
        if (
            self.base is None
            or self.policy_digest is None
            or self.configuration_digest is None
        ):
            return None
        return (self.base, self.policy_digest, self.configuration_digest)


def _receipted_review_proof(
    *,
    repository: str,
    repository_id: int,
    pull_request: int,
    review: Mapping[str, Any],
    records: Sequence[V6LedgerRecord],
    comments: Sequence[Mapping[str, Any]] = (),
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
) -> _ReceiptedReviewProof:
    """Bind each native inline to a unique finding in its original receipted write."""
    empty = _ReceiptedReviewProof(
        inline_findings={}, targets=FindingTargets(()), classified=False
    )
    review_id, head, body = (
        review.get("id"),
        review.get("commit_id"),
        review.get("body"),
    )
    if type(review_id) is not int or not isinstance(body, str):
        return empty
    receipts = [
        r
        for r in records
        if isinstance(r, CompletionReceiptRecord) and r.github_effect_id == review_id
    ]
    if len(receipts) != 1:
        return empty
    receipt = receipts[0]
    matching = [
        r
        for r in records
        if getattr(r, "operation_id", None) == receipt.operation_id
        and getattr(r, "payload_sha256", None) == receipt.payload_sha256
    ]
    if not body.rstrip().endswith(
        _effect_tag(receipt.operation_id, receipt.payload_sha256)
    ):
        return empty
    results = [r for r in matching if isinstance(r, UnresolvedResultRecord)]
    for manifest in (r for r in matching if isinstance(r, ResultManifestRecord)):
        restored = _reconstruct_partitioned_review_result(
            repository=repository,
            pull_request=pull_request,
            manifest_rec=manifest,
            result_parts=[r for r in matching if isinstance(r, ResultPartRecord)],
        )
        if restored is not None:
            results.append(restored)
    if len(results) != 1:
        return empty
    record = results[0]
    completed = _completed_finding_review(
        records, record, f"/repos/{repository}/pulls/{pull_request}/reviews"
    )
    if (
        record.pr_head_sha != head
        or completed is None
        or completed[0] != review_id
        or completed[1].finding_review_state != review.get("state")
        or canonical_sha256(_to_json_compatible(record.findings_payload))
        != record.payload_sha256
    ):
        return empty
    if not _complete_visible_review_details(
        record=record,
        review=review,
        records=records,
        comments=comments,
        repository=repository,
        pull_request=pull_request,
        app_id=expected_app_id,
        bot_login=expected_bot_login,
        bot_user_id=expected_bot_user_id,
    ):
        return empty
    result, valid = _reconstruct_review_result(record.findings_payload)
    if not valid:
        return empty
    native_rows = record.findings_payload[0].get("comments")
    if not isinstance(native_rows, (list, tuple)):
        return empty
    # One publication uses one scope for all its inline bodies. Re-render from
    # the original findings so marker bits, escaped prose and both identities
    # must agree with the exact receipted native row at the original anchor.
    scopes = {
        scope[:4]
        for row in native_rows
        if isinstance(row, Mapping)
        and (scope := finding_publication_scope(row.get("body"))) is not None
    }
    if len(scopes) > 1:
        return empty
    publication_scope = next(iter(scopes), None)
    plans = [
        r
        for r in records
        if isinstance(r, (BatchPlanRecord, BatchPlanManifestRecord))
        and r.operation_id == receipt.operation_id
    ]
    envelope = record.findings_payload[0]
    env_inventory = envelope.get("inventory_sha256")
    review_binding = envelope.get("review_binding")
    exception_binding = envelope.get("exception_binding")
    inventory_tags = {
        tag.split(":", 2)[2]
        for tag in record.required_evidence_digests
        if tag.startswith(("v6:inventory_sha256:", "v6:inventory:"))
    }
    merge_bases = {
        tag.split(":", 2)[2]
        for tag in record.required_evidence_digests
        if tag.startswith(("v6:merge_base_sha:", "v6:merge_base:"))
    }

    def _plan_matches_result(plan: BatchPlanRecord | BatchPlanManifestRecord) -> bool:
        if plan.pr_head_sha != head:
            return False
        if isinstance(env_inventory, str) and plan.inventory_sha256 != env_inventory:
            return False
        if inventory_tags and inventory_tags != {plan.inventory_sha256}:
            return False
        if merge_bases and merge_bases != {plan.merge_base_sha}:
            return False
        if isinstance(exception_binding, Mapping):
            plan_sha = (
                plan.plan_sha256
                if isinstance(plan, BatchPlanManifestRecord)
                else canonical_sha256(record_to_dict(plan))
            )
            if exception_binding.get("plan_sha256") != plan_sha:
                return False
        return True

    def _binding_value(name: str, alias: str, size: int) -> str | None:
        # Only accept policy/config/base values committed inside the receipted
        # findings_payload (review_binding or exception_binding). Unreceipted
        # required_evidence_digests tags and replaceable plan comments cannot
        # establish historical binding on their own.
        receipted_values: set[str] = set()
        if isinstance(review_binding, Mapping):
            rb_val = review_binding.get(name)
            if not isinstance(rb_val, str):
                return None
            receipted_values.add(rb_val)
            rb_inv = review_binding.get("inventory_sha256")
            if isinstance(rb_inv, str) and isinstance(env_inventory, str):
                if rb_inv != env_inventory:
                    return None
            rb_mb = review_binding.get("merge_base_sha")
            if isinstance(rb_mb, str) and merge_bases and merge_bases != {rb_mb}:
                return None
        if isinstance(exception_binding, Mapping):
            eb_val = exception_binding.get(name)
            if exception_binding.get("head_sha") != head or not isinstance(eb_val, str):
                return None
            receipted_values.add(eb_val)
        if len(receipted_values) != 1:
            return None
        value = next(iter(receipted_values))
        if re.fullmatch(rf"[0-9a-f]{{{size}}}", value) is None:
            return None
        # Tags and any plans that are present must agree with the receipted value.
        values = {
            tag.split(":", 2)[2]
            for tag in record.required_evidence_digests
            if tag.startswith((f"v6:{name}:", f"v6:{alias}:"))
        }
        if values != {value}:
            return None
        if any(
            not _plan_matches_result(plan) or getattr(plan, name) != value
            for plan in plans
        ):
            return None
        return value

    bases = {
        digest.split(":", 2)[2]
        for digest in record.required_evidence_digests
        if digest.startswith(("v6:base_sha:", "v6:base:"))
    }
    base = _binding_value("base_sha", "base", 40)
    policy_digest = _binding_value("policy_digest", "policy", 64)
    configuration_digest = _binding_value("configuration_digest", "config", 64)
    if publication_scope is not None:
        if (
            publication_scope[:3] != (repository_id, pull_request, head)
            or (bases and bases != {publication_scope[3]})
            or (base is not None and publication_scope[3] != base)
        ):
            return empty
    # This earlier review can supply a thread's disposition even when a newer
    # review supplies the verdict. Its receipt only establishes publication.
    classified = True
    try:
        require_classified_review_findings(record.findings_payload[0])
    except ReviewInputError:
        classified = False
    native_anchors: set[_InlineAnchor] = set()
    published_anchors: list[_InlineAnchor] = []
    for row in native_rows:
        if not isinstance(row, Mapping):
            continue
        path, line, side, text = (row.get(k) for k in ("path", "line", "side", "body"))
        if (
            isinstance(path, str)
            and type(line) is int
            and isinstance(side, str)
            and isinstance(text, str)
        ):
            anchor = (path, line, side, text)
            native_anchors.add(anchor)
            published_anchors.append(anchor)
    if not classified:
        return _ReceiptedReviewProof(
            inline_findings={},
            targets=FindingTargets(()),
            classified=False,
            native_anchors=frozenset(native_anchors),
            review_status=result.review_status,
            operation_id=receipt.operation_id,
        )
    from_findings: dict[_InlineAnchor, ReviewComment | None] = {}
    style = ReviewStyle.from_envelope(record.findings_payload[0])
    for comment in result.comments:
        if comment.line is not None and comment.side in {"LEFT", "RIGHT"}:
            expected_body = v6_inline_comment_body(
                comment, result, publication_scope, style=style
            )
            anchor = (comment.path, comment.line, comment.side, expected_body)
            from_findings[anchor] = comment if anchor not in from_findings else None
    published: dict[_InlineAnchor, ReviewComment | None] = {}
    for anchor in published_anchors:
        published[anchor] = (
            from_findings.get(anchor) if anchor not in published else None
        )
    review_targets = _review_finding_targets(
        result,
        [row for row in native_rows if isinstance(row, Mapping)],
    )
    carried_rows = parse_carried_forward_findings(
        record.findings_payload[0].get("carried_forward_findings")
    )
    carried_instances = frozenset(
        inst
        for pf, row in carried_rows
        for inst in (pf.instance, FindingTarget.for_comment(pf.comment, row).instance)
        if inst
    )
    return _ReceiptedReviewProof(
        inline_findings=published,
        targets=review_targets,
        classified=True,
        native_anchors=frozenset(native_anchors),
        review_status=result.review_status,
        carried_instances=carried_instances,
        operation_id=receipt.operation_id,
        intent=completed[1],
        receipt=receipt,
        base=base,
        policy_digest=policy_digest,
        configuration_digest=configuration_digest,
        full_review="prior_head_sha" in record.findings_payload[0]
        and record.findings_payload[0]["prior_head_sha"] is None,
    )


def _receipted_inline_findings(
    *,
    repository: str,
    repository_id: int,
    pull_request: int,
    review: Mapping[str, Any],
    records: Sequence[V6LedgerRecord],
    comments: Sequence[Mapping[str, Any]] = (),
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
) -> dict[_InlineAnchor, ReviewComment | None]:
    """Bind each native inline to a unique classified finding in its original write."""
    proof = _receipted_review_proof(
        repository=repository,
        repository_id=repository_id,
        pull_request=pull_request,
        review=review,
        records=records,
        comments=comments,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
    )
    return proof.inline_findings if proof.classified else {}


def _marker_fingerprints(body: object) -> frozenset[str]:
    return frozenset(
        fp
        for fp in (
            finding_fingerprint_from_body(body),
            finding_instance_from_body(body),
        )
        if fp
    )


@dataclass(frozen=True)
class _ThreadFinding:
    fingerprints: frozenset[str] = frozenset()
    instance: str | None = None
    blocking: bool = False
    needs_human: bool = False
    classified: bool = False
    current_head: bool = False
    receipted: bool = False
    review_id: int | None = None
    instance_unverified: bool = False


@dataclass
class _ReviewEvidence:
    """Share original review proof between automatic resolution and native approval."""

    repository: str
    repository_id: int
    pull_request: int
    head_sha: str
    app_id: int | None
    app_slug: str
    configured_bot_id: int | None
    fetch_comments: Callable[[], Sequence[Mapping[str, Any]]]
    fetch_reviews: Callable[[], list[Mapping[str, Any]] | None]
    expected_bot_login: str | None = None
    by_review: dict[int, dict[_InlineAnchor, ReviewComment | None]] = field(
        default_factory=dict, init=False
    )
    by_review_proof: dict[int, _ReceiptedReviewProof] = field(
        default_factory=dict, init=False
    )
    by_rescan: dict[
        str, tuple[frozenset[int], tuple[str, str, str], frozenset[str]] | None
    ] = field(default_factory=dict, init=False)

    @cached_property
    def comments(self) -> Sequence[Mapping[str, Any]]:
        return self.fetch_comments()

    @cached_property
    def reviews(self) -> list[Mapping[str, Any]] | None:
        return self.fetch_reviews()

    @cached_property
    def bot_user_id(self) -> int | None:
        if self.configured_bot_id is None and any(
            rev.get("performed_via_github_app") is None
            and _is_app_user(
                rev.get("user"),
                expected_bot_login=self.app_slug,
                expected_bot_user_id=None,
            )
            for rev in self.reviews or ()
        ):
            return _review_intent_bot_id(
                self.comments,
                app_id=self.app_id,
                bot_login=self.app_slug,
                review_path=f"/repos/{self.repository}/pulls/{self.pull_request}/reviews",
                head_sha=self.head_sha,
            )
        return self.configured_bot_id

    @cached_property
    def owned_reviews(self) -> dict[int, Mapping[str, Any]]:
        return {
            rev["id"]: rev
            for rev in self.reviews or ()
            if type(rev.get("id")) is int
            and rev["id"] > 0
            and _owned_native_review(rev, self.app_id, self.app_slug, self.bot_user_id)
        }

    @cached_property
    def ledger(self) -> list[V6LedgerRecord]:
        records: list[V6LedgerRecord] = []
        for comment in self.comments:
            text = comment.get("body")
            if not isinstance(text, str):
                raise ReviewInputError("Unverified approval ledger comment")
            has_actor = (
                comment.get("user") is not None or comment.get("author") is not None
            )
            verified = verify_app_authored_record(
                comment,
                expected_app_id=self.app_id,
                expected_bot_login=(
                    self.app_slug if has_actor else self.expected_bot_login
                ),
                expected_bot_user_id=self.configured_bot_id,
                inferred_bot_user_id=self.bot_user_id,
            )
            for line in iter_v6_ledger_lines(text):
                if not line.strip().startswith("<!-- reviewsensei:v6:record "):
                    continue
                protected_record = (
                    f'{self.head_sha}:check"' in line
                    or '"effect_kind":"pr_approval_publish"' in line
                    or f'{self.head_sha}:approval"' in line
                )
                if verified:
                    records.extend(
                        extract_v6_record_markers(line, strict=protected_record)
                    )
                elif protected_record and (
                    _is_app_user(
                        comment.get("user"),
                        expected_bot_login=self.app_slug,
                        expected_bot_user_id=self.bot_user_id,
                    )
                    or (
                        (
                            self.expected_bot_login is not None
                            or self.configured_bot_id is not None
                        )
                        and self.app_id is not None
                        and verify_app_authored_record(
                            comment, expected_app_id=self.app_id
                        )
                    )
                ):
                    raise ReviewInputError("Unverified approval ledger writer")
        return records

    def _proof_for_review(self, review_id: int) -> _ReceiptedReviewProof:
        if review_id not in self.by_review_proof:
            proof = _receipted_review_proof(
                repository=self.repository,
                repository_id=self.repository_id,
                pull_request=self.pull_request,
                review=self.owned_reviews[review_id],
                records=self.ledger,
                comments=self.comments,
                expected_app_id=self.app_id,
                expected_bot_login=self.expected_bot_login,
                expected_bot_user_id=self.bot_user_id,
            )
            self.by_review_proof[review_id] = proof
            self.by_review[review_id] = (
                proof.inline_findings if proof.classified else {}
            )
        return self.by_review_proof[review_id]

    def review_targets(self, review_id: int) -> FindingTargets:
        return self._proof_for_review(review_id).targets

    @cached_property
    def _latest_complete_same_head_review(
        self,
    ) -> tuple[int, _ReceiptedReviewProof] | None:
        latest: tuple[int, _ReceiptedReviewProof] | None = None
        for other_id, other in self.owned_reviews.items():
            if other.get("commit_id") != self.head_sha:
                continue
            other_proof = self._proof_for_review(other_id)
            if (
                other_proof.classified
                and other_proof.review_status == "complete"
                and other_proof.operation_id is not None
                and (latest is None or other_id > latest[0])
            ):
                latest = (other_id, other_proof)
        return latest

    def is_superseded_same_head_review(
        self, review_id: int, *, instance: str | None = None
    ) -> bool:
        """Return True only when a newer complete receipted review supersedes ``review_id`` on ``head_sha``."""
        if instance is None:
            return False
        older = self.owned_reviews.get(review_id)
        if older is None or older.get("commit_id") != self.head_sha:
            return False
        older_proof = self._proof_for_review(review_id)
        if not older_proof.classified or older_proof.operation_id is None:
            return False
        latest = self._latest_complete_same_head_review
        if latest is None:
            return False
        latest_id, latest_proof = latest
        if (
            latest_id <= review_id
            or latest_proof.operation_id == older_proof.operation_id
        ):
            return False
        return (
            instance not in latest_proof.targets.instances
            and instance not in latest_proof.carried_instances
        )

    @cached_property
    def _historical_reviews(self) -> dict[str, list[tuple[datetime, int]]]:
        """Check attribution and ordering across the full native snapshot."""
        groups: dict[str, list[tuple[datetime, int]]] = {}
        ambiguous: set[str] = set()
        ids_in_snapshot = [review.get("id") for review in self.reviews or ()]
        if any(type(rid) is not int or rid <= 0 for rid in ids_in_snapshot) or len(
            set(ids_in_snapshot)
        ) != len(ids_in_snapshot):
            return {}
        for rid, review in self.owned_reviews.items():
            head = review.get("commit_id")
            # An unattributed verdict could supersede any historical pair.
            if not isinstance(head, str) or not re.fullmatch("[a-f0-9]{40}", head):
                return {}
            if head == self.head_sha:
                continue
            when = _review_submitted_at(review)
            if when is None:
                ambiguous.add(head)
                continue
            groups.setdefault(head, []).append((when, rid))
        return {
            head: rows
            for head, rows in groups.items()
            if head not in ambiguous and len(rows) >= 3
        }

    def _verified_rescan(
        self, head: str
    ) -> tuple[frozenset[int], tuple[str, str, str], frozenset[str]] | None:
        """Verify the publication, policy binding and superseded roots for one origin."""
        rows = self._historical_reviews.get(head)
        if rows is None:
            return None
        scope = f"v6:{self.repository_id}:{self.pull_request}"
        path = f"/repos/{self.repository}/pulls/{self.pull_request}/reviews"
        # A pending review can be created before another review but
        # submitted after it. IDs identify receipts, never chronology.
        rows.sort(key=lambda row: row[0])
        (published_at, last), (approved_at, approval) = rows[-2:]
        if rows[-3][0] >= published_at:
            return None
        # For a tied pair only the two distinct native roles select the
        # candidates. The approval intent must prove their causal order.
        tied = published_at == approved_at
        if tied and self.owned_reviews[last].get("state") == "APPROVED":
            last, approval = approval, last
        native = self.owned_reviews[approval]
        reviewed = self.owned_reviews[last]
        if native.get("state") != "APPROVED" or reviewed.get("state") != "COMMENTED":
            return None
        scan = self._proof_for_review(last)
        owner = _RESCAN_OWNER_OPERATION_RE.fullmatch(scan.operation_id or "")
        if (
            owner is None
            or owner[1] != scope
            or not scan.classified
            or not scan.full_review
            or scan.review_status != "complete"
            or scan.targets.instances
            or scan.carried_instances
            or scan.binding is None
            or scan.intent is None
            or scan.receipt is None
            or not scan.intent.generation
            or scan.native_anchors
            or scan.intent.target_digest
            != canonical_sha256(
                {
                    "commit_id": head,
                    "event": "COMMENT",
                    "body": reviewed.get("body"),
                    "comments": [],
                }
            )
        ):
            return None
        owners = [
            record
            for record in self.ledger
            if isinstance(record, OwnerMarkerRecord)
            and record.operation_id == scan.operation_id
            and record.generation == scan.intent.generation
        ]
        if (
            len(owners) != 1
            or owners[0].pr_head_sha != head
            or owners[0].lease_epoch != scan.intent.writer_epoch
        ):
            return None
        operation = f"{scope}:{head}:approval"
        approval_receipts = [
            record
            for record in self.ledger
            if isinstance(record, CompletionReceiptRecord)
            and record.operation_id == operation
        ]
        if len(approval_receipts) != 1:
            return None
        matching_intents = [
            record
            for record in self.ledger
            if isinstance(record, WriteIntentRecord)
            and record.operation_id == operation
            and record.writer_epoch == approval_receipts[0].writer_epoch
        ]
        if len(matching_intents) != 1:
            return None
        link = _parse_rescan_intent_link(
            matching_intents[0].record_id,
            operation,
            matching_intents[0].writer_epoch,
        )
        rescan_receipt_sha = canonical_sha256(record_to_dict(scan.receipt))
        if link is None or link[0] != rescan_receipt_sha:
            return None
        supersession_sha256 = _rescan_supersession_digest(link[0], link[1])
        digest, payload = _approval_payload(
            head, operation, supersession_sha256=supersession_sha256
        )
        effect = _completed_effect(
            self.ledger, operation, head, digest, "pr_approval_publish", path
        )
        if effect is None:
            return None
        if (
            effect[0] == approval
            and effect[1].generation == scan.intent.generation
            and effect[1].writer_epoch == scan.intent.writer_epoch
            and native.get("body") == payload["body"]
            and _approval_effect_matches(native, effect[1])
        ):
            return (
                frozenset(rid for _, rid in rows[:-2]),
                scan.binding,
                frozenset(link[1]),
            )
        return None

    def _clean_rescan_matches_origin(
        self,
        origin_id: int,
        origin_proof: _ReceiptedReviewProof,
        scan_id: int,
        scan: _ReceiptedReviewProof,
        *,
        approval_id: int | None = None,
    ) -> bool:
        """Use one predicate when recording and re-reading clean rescan supersession."""
        origin_review = self.owned_reviews.get(origin_id)
        reviewed = self.owned_reviews.get(scan_id)
        if reviewed is None or reviewed.get("state") != "COMMENTED":
            return False
        origin_at = _review_submitted_at(origin_review)
        scan_at = _review_submitted_at(reviewed)
        if origin_at is None or scan_at is None or origin_at >= scan_at:
            return False
        ids_in_snapshot = [review.get("id") for review in self.reviews or ()]
        if any(type(rid) is not int or rid <= 0 for rid in ids_in_snapshot) or len(
            set(ids_in_snapshot)
        ) != len(ids_in_snapshot):
            return False
        scan_head = scan.intent.pr_head_sha if scan.intent is not None else None
        for other_id, other in self.owned_reviews.items():
            other_head = other.get("commit_id")
            if not isinstance(other_head, str) or not re.fullmatch(
                "[a-f0-9]{40}", other_head
            ):
                return False
            if other_head != scan_head or other_id == scan_id:
                continue
            other_at = _review_submitted_at(other)
            if other_at is None:
                return False
            if other.get("state") == "APPROVED":
                if approval_id is None or other_id != approval_id or other_at < scan_at:
                    return False
                continue
            if other_at >= scan_at:
                return False
        scope = f"v6:{self.repository_id}:{self.pull_request}"
        owner = _RESCAN_OWNER_OPERATION_RE.fullmatch(scan.operation_id or "")
        if not (
            owner is not None
            and owner[1] == scope
            and scan.classified
            and scan.full_review
            and scan.review_status == "complete"
            and not scan.targets.instances
            and not scan.carried_instances
            and not scan.native_anchors
            and scan.intent is not None
            and scan.receipt is not None
            and bool(scan.intent.generation)
            and scan.binding is not None
            and origin_proof.binding is not None
            and origin_proof.binding == scan.binding
            and scan.intent.target_digest
            == canonical_sha256(
                {
                    "commit_id": scan.intent.pr_head_sha,
                    "event": "COMMENT",
                    "body": reviewed.get("body"),
                    "comments": [],
                }
            )
        ):
            return False
        owners = [
            record
            for record in self.ledger
            if isinstance(record, OwnerMarkerRecord)
            and record.operation_id == scan.operation_id
            and record.generation == scan.intent.generation
        ]
        return (
            len(owners) == 1
            and owners[0].pr_head_sha == scan.intent.pr_head_sha
            and owners[0].lease_epoch == scan.intent.writer_epoch
        )

    def has_authenticated_same_head_rescan_root(
        self,
        review_id: int,
        instance: str,
        *,
        thread_id: str,
    ) -> bool:
        """Verify an existing or in-flight approval on ``head_sha`` names ``thread_id``."""
        if not isinstance(thread_id, str) or not thread_id.strip():
            return False
        latest = self._latest_complete_same_head_review
        if latest is None:
            return False
        origin_proof = self._proof_for_review(review_id)
        if (
            not origin_proof.classified
            or origin_proof.review_status != "partial"
            or latest[1].intent is None
            or latest[1].receipt is None
        ):
            return False
        scope = f"v6:{self.repository_id}:{self.pull_request}"
        operation = f"{scope}:{self.head_sha}:approval"
        path = f"/repos/{self.repository}/pulls/{self.pull_request}/reviews"
        rescan_receipt_sha = canonical_sha256(record_to_dict(latest[1].receipt))
        target_root = _superseded_root_digest(review_id, instance, thread_id)
        receipts = [
            record
            for record in self.ledger
            if isinstance(record, CompletionReceiptRecord)
            and record.operation_id == operation
        ]
        if receipts:
            if len(receipts) != 1:
                return False
            matching_intents = [
                record
                for record in self.ledger
                if isinstance(record, WriteIntentRecord)
                and record.operation_id == operation
                and record.writer_epoch == receipts[0].writer_epoch
            ]
            if len(matching_intents) != 1:
                return False
            intent = matching_intents[0]
            link = _parse_rescan_intent_link(
                intent.record_id, operation, intent.writer_epoch
            )
            if (
                link is None
                or link[0] != rescan_receipt_sha
                or target_root not in link[1]
            ):
                return False
            digest, payload = _approval_payload(
                self.head_sha,
                operation,
                supersession_sha256=_rescan_supersession_digest(link[0], link[1]),
            )
            effect = _completed_effect(
                self.ledger,
                operation,
                self.head_sha,
                digest,
                "pr_approval_publish",
                path,
            )
            if effect is None:
                return False
            intent = effect[1]
            native = self.owned_reviews.get(effect[0])
            return (
                native is not None
                and self._clean_rescan_matches_origin(
                    review_id,
                    origin_proof,
                    latest[0],
                    latest[1],
                    approval_id=effect[0],
                )
                and intent.generation == latest[1].intent.generation
                and intent.writer_epoch == latest[1].intent.writer_epoch
                and native.get("state") == "APPROVED"
                and native.get("body") == payload["body"]
                and _approval_effect_matches(native, intent)
            )
        candidates = [
            record
            for record in self.ledger
            if isinstance(record, WriteIntentRecord)
            and record.operation_id == operation
            and record.pr_head_sha == self.head_sha
            and record.effect_kind == "pr_approval_publish"
        ]
        active = [i for i in candidates if not _proved_unsubmitted(self.ledger, i)]
        if len(active) != 1:
            return False
        intent = active[0]
        matching_native = [
            rev
            for rev in self.owned_reviews.values()
            if rev.get("state") == "APPROVED"
            and rev.get("commit_id") == self.head_sha
            and _approval_effect_matches(rev, intent)
        ]
        if len(matching_native) != 1:
            return False
        native = matching_native[0]
        native_id = native.get("id")
        if (
            type(native_id) is not int
            or intent.generation != latest[1].intent.generation
            or intent.writer_epoch != latest[1].intent.writer_epoch
            or not self._clean_rescan_matches_origin(
                review_id,
                origin_proof,
                latest[0],
                latest[1],
                approval_id=native_id,
            )
        ):
            return False
        link = _parse_rescan_intent_link(
            intent.record_id, operation, intent.writer_epoch
        )
        if link is None or link[0] != rescan_receipt_sha or target_root not in link[1]:
            return False
        digest, payload = _approval_payload(
            self.head_sha,
            operation,
            supersession_sha256=_rescan_supersession_digest(link[0], link[1]),
        )
        return (
            intent.payload_sha256 == digest
            and native.get("state") == "APPROVED"
            and native.get("body") == payload["body"]
            and _approval_effect_matches(native, intent)
        )

    def superseded_partial(
        self, review_id: int, instance: str, *, thread_id: str
    ) -> bool:
        """Never transfer a waiver, policy change or approval to the successor commit."""
        if (
            review_id not in self.owned_reviews
            or not isinstance(thread_id, str)
            or not thread_id.strip()
        ):
            return False
        original = self._proof_for_review(review_id)
        if (
            not original.classified
            or original.review_status != "partial"
            or original.binding is None
            or original.intent is None
        ):
            return False
        head = original.intent.pr_head_sha
        if head not in self.by_rescan:
            self.by_rescan[head] = self._verified_rescan(head)
        pair = self.by_rescan[head]
        return (
            pair is not None
            and review_id in pair[0]
            and original.binding == pair[1]
            and instance in original.targets.instances
            and _superseded_root_digest(review_id, instance, thread_id) in pair[2]
        )

    def _thread_anchor(
        self, node: Mapping[str, Any], root: Mapping[str, Any]
    ) -> tuple[int, _InlineAnchor] | None:
        parent, original = root.get("pullRequestReview"), root.get("originalCommit")
        if not isinstance(parent, Mapping) or not isinstance(original, Mapping):
            return None
        review_id, commit = parent.get("databaseId"), parent.get("commit")
        if (
            type(review_id) is not int
            or review_id not in self.owned_reviews
            or not isinstance(commit, Mapping)
        ):
            return None
        if (
            not isinstance(original.get("oid"), str)
            or original["oid"] != commit.get("oid")
            or original["oid"] != self.owned_reviews[review_id].get("commit_id")
        ):
            return None
        path, line, side, body = (
            node.get("path"),
            node.get("originalLine"),
            node.get("diffSide"),
            root.get("body"),
        )
        if (
            not isinstance(path, str)
            or type(line) is not int
            or side not in ("LEFT", "RIGHT")
            or not isinstance(body, str)
        ):
            return None
        return review_id, (path, line, side, body)

    def count_thread_roots(
        self, nodes: Sequence[Mapping[str, Any]]
    ) -> Counter[tuple[int, _InlineAnchor]]:
        """A rescan cannot decide which of two identical open roots it superseded."""
        counts: Counter[tuple[int, _InlineAnchor]] = Counter()
        for node in nodes:
            if node.get("isResolved") is not False:
                continue
            comments = node.get("comments")
            roots = comments.get("nodes") if isinstance(comments, Mapping) else None
            if isinstance(roots, list) and roots and isinstance(roots[0], Mapping):
                anchor = self._thread_anchor(node, roots[0])
                if anchor is not None:
                    counts[anchor] += 1
        return counts

    def original_finding(
        self, node: Mapping[str, Any], root: Mapping[str, Any]
    ) -> ReviewComment | None:
        matched = self._thread_anchor(node, root)
        if matched is None:
            return None
        review_id, anchor = matched
        proof = self._proof_for_review(review_id)
        return proof.inline_findings.get(anchor) if proof.classified else None

    def classify_thread(
        self,
        node: Mapping[str, Any],
        root: Mapping[str, Any],
        *,
        targets: FindingTargets,
    ) -> _ThreadFinding:
        body = root.get("body")
        scope = finding_publication_scope(body)
        original_commit = root.get("originalCommit")
        marker_fps: frozenset[str] = frozenset()
        if scope is not None:
            if (
                not isinstance(body, str)
                or scope[:2] != (self.repository_id, self.pull_request)
                or (
                    original_commit is not None
                    and (
                        not isinstance(original_commit, Mapping)
                        or original_commit.get("oid") != scope[2]
                    )
                )
                or body.count(FINDING_MARKER_PREFIX)
                + body.count(FINDING_MARKER_PREFIX_V2)
                != 1
            ):
                return _ThreadFinding()
            current_head = scope[2] == self.head_sha
            marker_fps = _marker_fingerprints(body)
            if (
                FINDING_INSTANCE_MARKER_PREFIX in body
                and finding_instance_from_body(body) is None
            ):
                return _ThreadFinding(
                    fingerprints=marker_fps,
                    blocking=bool(scope[4]),
                    needs_human=bool(scope[5]),
                    classified=False,
                    current_head=current_head,
                    instance_unverified=True,
                )
        else:
            current_head = (
                isinstance(original_commit, Mapping)
                and original_commit.get("oid") == self.head_sha
            )

        matched = self._thread_anchor(node, root)
        review_id = matched[0] if matched is not None else None
        proof = self._proof_for_review(review_id) if review_id is not None else None
        original = (
            proof.inline_findings.get(matched[1])
            if proof is not None and matched is not None and proof.classified
            else None
        )
        if original is not None:
            inst = finding_instance_fingerprint(original)
            lifecycle_fp = finding_lifecycle_for_comment(original).fingerprint
            return _ThreadFinding(
                fingerprints=marker_fps | {inst, lifecycle_fp},
                instance=inst,
                blocking=original.blocks_approval,
                needs_human=original.needs_human,
                classified=True,
                current_head=current_head,
                receipted=True,
                review_id=review_id,
            )
        if scope is None:
            return _ThreadFinding(current_head=current_head)
        receipted = (
            proof is not None
            and matched is not None
            and matched[1] in proof.native_anchors
        )
        fallback_inst = _thread_instance(node, body, targets) if current_head else None
        fps = marker_fps | ({fallback_inst} if fallback_inst is not None else set())
        # An old marker can identify an open requirement. An advisory
        # marker alone cannot establish either admission field.
        return _ThreadFinding(
            fingerprints=fps,
            instance=fallback_inst,
            blocking=bool(scope[4]),
            needs_human=bool(scope[5]),
            classified=False,
            current_head=current_head,
            receipted=receipted,
            review_id=review_id,
        )


def _evaluate_open_app_blocking_threads(
    dual_client: DualCredentialGitHubClient,
    *,
    owner: str,
    repo: str,
    pull_request: int,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    app_slug: str,
    now_epoch: float | None,
    disposed_fps: frozenset[str] = frozenset(),
    cleared_human_fps: frozenset[str] = frozenset(),
    current_disposed_instances: frozenset[str],
    targets: FindingTargets,
    evidence: _ReviewEvidence,
    cleared_fresh_instances: frozenset[str] = frozenset(),
    cleared_fresh_review_id: int | None = None,
    confirmed_rescan_id: int | None = None,
    superseded_roots: set[str] | None = None,
) -> str | None:
    """Return a bounded reason for an open or unverifiable gate."""

    nodes = _scan_review_threads(
        dual_client,
        owner=owner,
        repo=repo,
        pull_request=pull_request,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        now_epoch=now_epoch,
    )
    if nodes is None:
        return "approval_threads_unverified"
    disposed_instances = targets.cleared_instances(disposed_fps)
    cleared_human_instances = targets.cleared_instances(cleared_human_fps)
    origin_roots = None
    for node in nodes:
        if node.get("isResolved") is not False:
            continue
        comments_obj = node.get("comments")
        root_nodes = (
            comments_obj.get("nodes") if isinstance(comments_obj, Mapping) else None
        )
        if not isinstance(root_nodes, list) or not root_nodes:
            return "approval_threads_unverified"
        root = root_nodes[0]
        if not isinstance(root, Mapping):
            return "approval_threads_unverified"
        author = root.get("author")
        if (
            not isinstance(author, Mapping)
            or not isinstance(author.get("login"), str)
            or not author["login"].strip()
        ):
            return "approval_threads_unverified"
        try:
            is_app = graphql_app_author(author, app_slug)
        except ReviewSenseiError:
            return "approval_threads_unverified"
        if not is_app:
            continue
        finding = evidence.classify_thread(node, root, targets=targets)
        if finding.current_head:
            if (
                finding.receipted
                and finding.classified
                and cleared_fresh_review_id is not None
                and finding.review_id == cleared_fresh_review_id
                and finding.instance in cleared_fresh_instances
            ):
                continue
            if (
                finding.classified
                and finding.receipted
                and finding.review_id is not None
                and finding.instance is not None
                and evidence.is_superseded_same_head_review(
                    finding.review_id, instance=finding.instance
                )
            ):
                if origin_roots is None:
                    origin_roots = evidence.count_thread_roots(nodes)
                anchor = evidence._thread_anchor(node, root)
                if anchor is not None and origin_roots[anchor] == 1:
                    origin_proof = evidence._proof_for_review(finding.review_id)
                    latest = evidence._latest_complete_same_head_review
                    thread_id = node.get("id")
                    if confirmed_rescan_id is None:
                        if origin_proof.review_status != "partial":
                            continue
                        if (
                            isinstance(thread_id, str)
                            and thread_id.strip()
                            and evidence.has_authenticated_same_head_rescan_root(
                                finding.review_id,
                                finding.instance,
                                thread_id=thread_id,
                            )
                        ):
                            continue
                    elif (
                        latest is not None
                        and latest[0] == confirmed_rescan_id
                        and evidence._clean_rescan_matches_origin(
                            finding.review_id, origin_proof, latest[0], latest[1]
                        )
                    ):
                        if (
                            superseded_roots is not None
                            and not finding.needs_human
                            and origin_proof.review_status == "partial"
                            and isinstance(thread_id, str)
                            and thread_id.strip()
                        ):
                            superseded_roots.add(
                                _superseded_root_digest(
                                    finding.review_id, finding.instance, thread_id
                                )
                            )
                        continue
            if finding.instance is not None and finding.instance in disposed_instances:
                continue
            if finding.blocking:
                return "approval_blocking_thread_open"
            if finding.needs_human and (
                finding.instance is None
                or finding.instance not in cleared_human_instances
            ):
                return "approval_human_thread_open"
            if not finding.classified:
                return "approval_thread_classification_unverified"
        else:
            if finding.classified:
                thread_id = node.get("id")
                if (
                    finding.receipted
                    and not finding.needs_human
                    and finding.review_id is not None
                    and finding.instance is not None
                    and isinstance(thread_id, str)
                    and thread_id.strip()
                    and evidence.superseded_partial(
                        finding.review_id, finding.instance, thread_id=thread_id
                    )
                ):
                    if origin_roots is None:
                        origin_roots = evidence.count_thread_roots(nodes)
                    anchor = evidence._thread_anchor(node, root)
                    # Ambiguous roots cannot inherit the rescan proof. Each
                    # keeps its own verified classification and disposition.
                    if anchor is not None and origin_roots[anchor] == 1:
                        continue
                # A verified historical root can use an exact, head-local
                # disposition even when the newest review omits that finding.
                # Do not infer historical identity from a concern alias alone.
                if finding.instance is not None and (
                    finding.instance in current_disposed_instances
                    or (finding.receipted and finding.instance in disposed_fps)
                ):
                    continue
                if finding.blocking:
                    return "approval_blocking_thread_open"
                if finding.needs_human:
                    return "approval_human_thread_open"
            else:
                if (
                    finding.receipted
                    and finding.fingerprints & disposed_fps
                    and (
                        not finding.needs_human
                        or finding.fingerprints & cleared_human_fps
                    )
                ):
                    continue
                if finding.blocking:
                    return "approval_blocking_thread_open"
                if finding.needs_human:
                    return "approval_human_thread_open"
                return "approval_thread_classification_unverified"
    return None


def _maybe_publish_approval(
    *,
    dual_client: DualCredentialGitHubClient,
    owner: str,
    repo: str,
    repository_id: int,
    pull_request: int,
    head_sha: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    prepared: _PreparedReview,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    now_epoch: float | None,
    maintainer_state: V6MaintainerState | None = None,
    disposed_fps: frozenset[str] = frozenset(),
    cleared_human_fps: frozenset[str] = frozenset(),
    writer: V6ApprovalWriter | None = None,
    check_confirmed: bool = True,
    current_binding: V6ReviewBinding | None = None,
    evidence: _ReviewEvidence,
    confirmed_rescan: CompletionReceiptRecord | None = None,
) -> tuple[int | None, tuple[str, ...]]:
    if not prepared.has_envelope:
        return None, ("review_incomplete",)
    targets = prepared.targets
    effective_result = prepared.result
    cov_accepted, mixed_satisfied = _effective_coverage_flags(
        effective_result,
        head_sha=head_sha,
        maintainer_state=maintainer_state,
        inventory_sha256=prepared.inventory_sha256,
    )

    # Native reviews can supply a bot ID even with App-only configuration.
    configured_bot_user_id = evidence.configured_bot_id
    app_slug = expected_bot_login or _DEFAULT_APP_SLUG
    try:
        pr_resp = dual_client.execute(
            "pr_metadata",
            method="GET",
            path=f"/repos/{owner}/{repo}/pulls/{pull_request}",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
            now_epoch=now_epoch,
        )
    except (GitHubHTTPError, ReviewSenseiError):
        return None, ("approval_pr_metadata_unavailable",)

    if pr_resp.status != 200 or not isinstance(pr_resp.body, Mapping):
        return None, ("approval_pr_metadata_unavailable",)
    pr_head = pr_resp.body.get("head")
    pr_head_sha = pr_head.get("sha") if isinstance(pr_head, Mapping) else None
    if pr_resp.body.get("state") != "open" or pr_head_sha != head_sha:
        return None, ("approval_pr_head_mismatch",)
    if current_binding is not None:
        base = pr_resp.body.get("base")
        if (
            not current_binding.base_sha
            or not isinstance(base, Mapping)
            or base.get("sha") != current_binding.base_sha
        ):
            return None, ("v6_review_binding_unverified",)
    pr_user = pr_resp.body.get("user")
    if not _valid_pr_author(pr_user):
        return None, ("approval_pr_author_unverified",)
    try:
        reviews = evidence.reviews
    except (GitHubHTTPError, ReviewSenseiError):
        return None, ("approval_reviews_scan_failed",)
    if reviews is None:
        return None, ("approval_reviews_scan_failed",)

    if any(
        rev.get("state")
        not in ("PENDING", "COMMENTED", "APPROVED", "CHANGES_REQUESTED", "DISMISSED")
        or type(rev.get("id")) is not int
        or rev["id"] <= 0
        or not isinstance(rev.get("user"), Mapping)
        or (
            rev.get("state") == "APPROVED"
            and (
                not isinstance(rev.get("commit_id"), str)
                or re.fullmatch(r"[0-9a-f]{40}", rev["commit_id"]) is None
            )
        )
        for rev in reviews
    ):
        return None, ("approval_reviews_scan_failed",)
    try:
        expected_bot_user_id = evidence.bot_user_id
        owned_reviews = evidence.owned_reviews
    except (ReviewSenseiError, OSError):
        return None, ("approval_existing_writer_unverified",)
    for review in reviews:
        if (
            review["state"] != "APPROVED"
            or review["commit_id"] != head_sha
            or review["id"] in owned_reviews
        ):
            continue
        user = review["user"]
        app = review.get("performed_via_github_app")
        login = user.get("login")
        if (
            user.get("type") not in ("Bot", "User")
            or type(user.get("id")) is not int
            or user["id"] <= 0
            or not isinstance(login, str)
            or not login.strip()
            or login.casefold() == app_slug.casefold()
            or (expected_bot_user_id is not None and user["id"] == expected_bot_user_id)
            or (
                app is not None
                and (
                    not isinstance(app, Mapping)
                    or type(app.get("id")) is not int
                    or app["id"] == expected_app_id
                )
            )
        ):
            return None, ("approval_existing_writer_unverified",)

    try:
        disposed_instances = targets.cleared_instances(disposed_fps)
        # Carried-forward findings use the same canonical instance fingerprint as
        # finding_instance_fingerprint(comment), so an overridden carried blocker
        # whose prior-head thread stays open still clears the approval gate.
        current_disposed_instances = disposed_instances.intersection(
            {
                finding_instance_fingerprint(comment)
                for comment in effective_result.comments
            }
            | prepared.carried_instances
        )
        effective_confirmed_rescan_id = (
            confirmed_rescan.github_effect_id
            if confirmed_rescan is not None
            and type(confirmed_rescan.github_effect_id) is int
            else None
        )
        if effective_confirmed_rescan_id is not None and writer is not None:
            scan_proof = (
                evidence._proof_for_review(effective_confirmed_rescan_id)
                if effective_confirmed_rescan_id in evidence.owned_reviews
                else None
            )
            if (
                scan_proof is None
                or scan_proof.intent is None
                or scan_proof.intent.generation != writer.generation
                or scan_proof.intent.writer_epoch != writer.writer_epoch
            ):
                effective_confirmed_rescan_id = None
        if effective_confirmed_rescan_id is not None:
            approval_op = f"v6:{repository_id}:{pull_request}:{head_sha}:approval"
            try:
                all_ledger = evidence.ledger
            except (ReviewSenseiError, OSError):
                effective_confirmed_rescan_id = None
            else:
                if any(
                    (
                        isinstance(record, CompletionReceiptRecord)
                        and record.operation_id == approval_op
                    )
                    or (
                        isinstance(record, WriteIntentRecord)
                        and record.operation_id == approval_op
                        and not _proved_unsubmitted(all_ledger, record)
                    )
                    for record in all_ledger
                ):
                    # Reuse the existing approval intent/receipt root set rather
                    # than collecting newly reopened roots on retry.
                    effective_confirmed_rescan_id = None
        superseded_roots: set[str] = set()
        thread_diagnostic = _evaluate_open_app_blocking_threads(
            dual_client,
            owner=owner,
            repo=repo,
            pull_request=pull_request,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            app_slug=app_slug,
            now_epoch=now_epoch,
            disposed_fps=disposed_fps,
            current_disposed_instances=current_disposed_instances,
            cleared_fresh_instances=prepared.cleared_fresh_instances,
            cleared_fresh_review_id=prepared.cleared_fresh_review_id,
            cleared_human_fps=cleared_human_fps,
            targets=targets,
            evidence=evidence,
            confirmed_rescan_id=effective_confirmed_rescan_id,
            superseded_roots=superseded_roots,
        )
    except (GitHubHTTPError, ReviewSenseiError):
        thread_diagnostic = "approval_threads_unverified"

    qualification = qualification_state_for_publication(
        provider=effective_result.provider,
        model=effective_result.model,
    )
    facts = approval_facts_from_result(
        effective_result,
        enabled=True,
        app_authored=_is_app_user(
            pr_user,
            expected_bot_login=app_slug,
            expected_bot_user_id=expected_bot_user_id,
        ),
        qualification=qualification,
        has_open_review_threads=None
        if thread_diagnostic == "approval_threads_unverified"
        else bool(thread_diagnostic),
    )
    if prepared.cf_blocking or prepared.cf_needs_human:
        facts = replace(
            facts,
            has_blocking_findings=facts.has_blocking_findings or prepared.cf_blocking,
            has_human_adjudication_findings=(
                facts.has_human_adjudication_findings or prepared.cf_needs_human
            ),
        )
    decision = evaluate_approval_facts(
        facts,
        coverage_uncertainty_accepted=(cov_accepted or mixed_satisfied),
    )
    if not decision.approved:
        diagnostics: tuple[str, ...] = (approval_withheld_diagnostic(decision),)
        if thread_diagnostic is not None:
            diagnostics += (thread_diagnostic,)
        return None, diagnostics

    return _publish_eligible_approval(
        dual_client=dual_client,
        owner=owner,
        repo=repo,
        repository_id=repository_id,
        pull_request=pull_request,
        head_sha=head_sha,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=configured_bot_user_id,
        native_bot_user_id=expected_bot_user_id,
        now_epoch=now_epoch,
        evidence=evidence,
        owned_reviews=owned_reviews,
        writer=writer,
        check_confirmed=check_confirmed,
        confirmed_rescan=confirmed_rescan,
        superseded_roots=tuple(sorted(superseded_roots))
        if confirmed_rescan is not None and thread_diagnostic is None
        else (),
    )


def _superseded_root_digest(review_id: int, instance: str, thread_id: str) -> str:
    """Identify one exact historical inline root superseded by a rescan."""
    return canonical_sha256(
        {
            "review_id": review_id,
            "instance": instance,
            "thread_id": thread_id,
        }
    )


_MAX_APPROVAL_INTENT_ID_BYTES = 48_000


def _approval_intent_id(
    operation: str,
    epoch: int,
    rescan: CompletionReceiptRecord | None,
    superseded_roots: Collection[str] = (),
) -> str:
    """Bind a new approval intent to the exact rescan receipt and roots it superseded."""
    key = f"intent:{operation}:{epoch}"
    if rescan is not None:
        key += f":rescan:{canonical_sha256(record_to_dict(rescan))}"
        roots = sorted(set(superseded_roots))
        if roots:
            candidate = f"{key}:supersedes:{','.join(roots)}"
            # Leave ample room for the JSON wrapper inside the 64 KiB marker limit.
            if len(candidate.encode("utf-8")) > _MAX_APPROVAL_INTENT_ID_BYTES:
                raise ValueError("approval_supersession_capacity_exceeded")
            key = candidate
    return key


_RESCAN_SUPERSESSION_MARKER_RE = re.compile(
    r"<!-- reviewsensei:v6:rescan-supersession sha256=([0-9a-f]{64}) -->"
)


def _rescan_supersession_digest(
    rescan_receipt_sha256: str, superseded_roots: Collection[str]
) -> str:
    """Authenticate the exact rescan receipt hash and canonical root set."""
    return canonical_sha256(
        {
            "rescan_receipt_sha256": rescan_receipt_sha256,
            "superseded_roots": sorted(set(superseded_roots)),
        }
    )


def _parse_rescan_intent_link(
    record_id: str, operation: str, epoch: int
) -> tuple[str, tuple[str, ...]] | None:
    """Extract (rescan_receipt_sha256, sorted_roots) from a superseding approval intent ID."""
    prefix = f"intent:{operation}:{epoch}:rescan:"
    if not record_id.startswith(prefix):
        return None
    rest = record_id[len(prefix) :]
    sep = ":supersedes:"
    if sep not in rest:
        return None
    rescan_sha, encoded = rest.split(sep, 1)
    if re.fullmatch(r"[0-9a-f]{64}", rescan_sha) is None:
        return None
    parts = encoded.split(",")
    if (
        not parts
        or any(re.fullmatch(r"[0-9a-f]{64}", part) is None for part in parts)
        or parts != sorted(set(parts))
    ):
        return None
    return rescan_sha, tuple(parts)


def _approval_payload(
    head_sha: str,
    operation_id: str,
    *,
    legacy: bool = False,
    supersession_sha256: str | None = None,
) -> tuple[str, dict[str, str]]:
    # Approval can follow an explicit acceptance of partial coverage. Only
    # attest to the native approval of this commit in a newly issued review.
    # `digest` hashes the untagged payload because `_effect_tag` embeds `digest`
    # itself; receipt/readback checks compare `payload_sha256` against the tag
    # and compare `target_digest` (`canonical_sha256(returned_payload)`) against
    # the full published approval body.
    text = (
        f"ReviewSensei approved `{head_sha[:12]}`: review complete with no "
        "blocking findings or unresolved blocking threads."
        if legacy
        else f"✅ **ReviewSensei approved** commit `{head_sha[:12]}`."
    )
    if not legacy and supersession_sha256 is not None:
        text = (
            f"{text}\n\n"
            f"<!-- reviewsensei:v6:rescan-supersession sha256={supersession_sha256} -->"
        )
    payload = {"commit_id": head_sha, "event": "APPROVE", "body": text}
    digest = canonical_sha256(payload)
    return digest, {**payload, "body": f"{text}\n\n{_effect_tag(operation_id, digest)}"}


def _approval_body_head(
    body: object, repository_id: int, pull_request: int
) -> str | None:
    """Recover the original head from a canonical current or legacy body."""
    if not isinstance(body, str):
        return None
    match = re.search(r":([0-9a-f]{40}):approval sha256=[0-9a-f]{64} -->\Z", body)
    if match is None:
        return None
    original_head = match[1]
    operation_id = f"v6:{repository_id}:{pull_request}:{original_head}:approval"
    marker_matches = _RESCAN_SUPERSESSION_MARKER_RE.findall(body)
    if len(marker_matches) > 1:
        return None
    if marker_matches:
        _, payload = _approval_payload(
            original_head, operation_id, supersession_sha256=marker_matches[0]
        )
        return original_head if body == payload["body"] else None
    for legacy in (False, True):
        _, payload = _approval_payload(original_head, operation_id, legacy=legacy)
        if body == payload["body"]:
            return original_head
    return None


def _publish_eligible_approval(
    *,
    dual_client: DualCredentialGitHubClient,
    owner: str,
    repo: str,
    repository_id: int,
    pull_request: int,
    head_sha: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
    native_bot_user_id: int | None,
    now_epoch: float | None,
    evidence: _ReviewEvidence,
    owned_reviews: Mapping[int, Mapping[str, Any]],
    writer: V6ApprovalWriter | None,
    check_confirmed: bool,
    confirmed_rescan: CompletionReceiptRecord | None = None,
    superseded_roots: Collection[str] = (),
) -> tuple[int | None, tuple[str, ...]]:
    """Reserve the one per-head native write and reconcile its receipt before release."""
    existing_ids = []
    for existing_id, review in owned_reviews.items():
        if review.get("state") != "APPROVED":
            continue
        original_head = _approval_body_head(
            review.get("body"), repository_id, pull_request
        )
        if original_head is None:
            # A different REST commit alone cannot rule out a retargeted
            # approval originally written for this head.
            return None, ("approval_receipt_ambiguous",)
        if original_head == head_sha:
            if review.get("commit_id") != head_sha:
                return None, ("approval_receipt_ambiguous",)
            existing_ids.append(existing_id)
        # A proven earlier-head effect does not spend this head's slot,
        # even if GitHub has retargeted the REST commit to this head.
    if len(existing_ids) > 1:
        return None, ("approval_receipt_ambiguous",)
    supersession_sha256 = (
        _rescan_supersession_digest(
            canonical_sha256(record_to_dict(confirmed_rescan)), superseded_roots
        )
        if confirmed_rescan is not None and superseded_roots
        else None
    )
    operation_id = f"v6:{repository_id}:{pull_request}:{head_sha}:approval"
    digest, payload = _approval_payload(
        head_sha, operation_id, supersession_sha256=supersession_sha256
    )
    review_path = f"/repos/{owner}/{repo}/pulls/{pull_request}/reviews"
    comment_path = f"/repos/{owner}/{repo}/issues/{pull_request}/comments"
    try:
        records = evidence.ledger
        prior = [
            record
            for record in records
            if getattr(record, "operation_id", None) == operation_id
        ]
    except (ReviewSenseiError, OSError):
        return None, ("approval_intent_scan_failed",)
    predecessor: WriteIntentRecord | None = None
    if prior:
        intents = [r for r in prior if isinstance(r, WriteIntentRecord)]
        # A retry must reproduce the bytes of the originally reserved write.
        # The intent and receipt checks below still require one exact format.
        if intents and intents[0].payload_sha256 != digest:
            link = _parse_rescan_intent_link(
                intents[0].record_id, operation_id, intents[0].writer_epoch
            )
            if link is not None:
                candidate_digest, candidate_payload = _approval_payload(
                    head_sha,
                    operation_id,
                    supersession_sha256=_rescan_supersession_digest(link[0], link[1]),
                )
                if candidate_digest == intents[0].payload_sha256:
                    digest, payload = candidate_digest, candidate_payload
            if intents[0].payload_sha256 != digest:
                digest, payload = _approval_payload(head_sha, operation_id, legacy=True)
                if intents[0].payload_sha256 != digest:
                    digest, payload = _approval_payload(head_sha, operation_id)
        receipts = [r for r in prior if isinstance(r, CompletionReceiptRecord)]
        if (
            not intents
            or len(receipts) > 1
            or any(
                intent.pr_head_sha != head_sha
                or intent.effect_kind != "pr_approval_publish"
                or intent.payload_sha256 != digest
                or intent.target_digest != canonical_sha256(payload)
                or intent.target_location != review_path
                for intent in intents
            )
        ):
            return None, ("approval_receipt_ambiguous",)
        slot = writer.slot_key if writer is not None else None
        unsubmitted = [
            intent for intent in intents if _proved_unsubmitted(prior, intent, slot)
        ]
        active = [intent for intent in intents if intent not in unsubmitted]
        if receipts:
            if (
                len(active) != 1
                or not existing_ids
                or receipts[0].github_effect_id != existing_ids[0]
                or receipts[0].payload_sha256 != digest
                or receipts[0].writer_epoch != active[0].writer_epoch
                or not _approval_effect_matches(
                    owned_reviews[existing_ids[0]], active[0]
                )
            ):
                return None, ("approval_receipt_ambiguous",)
        elif active or existing_ids:
            if writer is None:
                return None, ("approval_write_outcome_unverified",)
            writer.unresolved_intent = True
            # Gate 2 can verify the old generation before its successor stores
            # the receipt. Carry that outstanding intent across another lease.
            if len(active) != 1 or len(existing_ids) != 1 or writer.slot_key is None:
                return None, ("approval_write_outcome_unverified",)
            previous = active[0]
            owners = [
                record
                for record in records
                if isinstance(record, OwnerMarkerRecord)
                and record.slot_key == writer.slot_key
                and record.generation == previous.generation
            ]
            if (
                previous.generation is None
                or previous.generation >= writer.generation
                or previous.writer_epoch >= writer.writer_epoch
                or len(owners) != 1
                or owners[0].lease_epoch != previous.writer_epoch
                or owners[0].pr_head_sha != head_sha
                or not _approval_effect_matches(
                    owned_reviews[existing_ids[0]], previous
                )
            ):
                return None, ("approval_write_outcome_unverified",)
            predecessor = previous
        elif writer is None or any(
            i.generation is None or i.generation >= writer.generation
            for i in unsubmitted
        ):
            return None, ("approval_write_rejected",)

    def reused_approval(
        review_id: int, bot_user_id: int | None
    ) -> tuple[int | None, tuple[str, ...]]:
        # A stored effect and a current verdict are separate facts. Re-read
        # once after ledger work before reporting the original effect as current.
        try:
            current_reviews = evidence.fetch_reviews()
        except (ReviewSenseiError, OSError):
            current_reviews = None
        if not _current_native_verdict(
            current_reviews,
            review_id,
            "APPROVED",
            head_sha,
            expected_app_id,
            expected_bot_login,
            bot_user_id,
            expected_body=owned_reviews[review_id]["body"],
        ):
            return None, ("v6_native_verdict_unconfirmed",)
        return review_id, ("approval_already_submitted",)

    if existing_ids and predecessor is None:
        return reused_approval(existing_ids[0], native_bot_user_id)
    if not check_confirmed:
        return None, ("approval_check_unconfirmed",)
    if writer is None:
        return None, ("approval_writer_unavailable",)

    if (
        predecessor is None
        and confirmed_rescan is not None
        and superseded_roots
        and writer is not None
    ):
        scan_effect_id = confirmed_rescan.github_effect_id
        scan_proof = (
            evidence._proof_for_review(scan_effect_id)
            if type(scan_effect_id) is int and scan_effect_id in evidence.owned_reviews
            else None
        )
        if (
            scan_proof is None
            or scan_proof.intent is None
            or scan_proof.intent.generation != writer.generation
            or scan_proof.intent.writer_epoch != writer.writer_epoch
        ):
            return None, ("approval_rescan_owner_mismatch",)
    if predecessor is None:
        try:
            approval_intent_id = _approval_intent_id(
                operation_id,
                writer.writer_epoch,
                confirmed_rescan,
                superseded_roots,
            )
        except ValueError:
            return None, ("approval_supersession_capacity_exceeded",)
        intent = WriteIntentRecord(
            record_id=approval_intent_id,
            operation_id=operation_id,
            writer_epoch=writer.writer_epoch,
            pr_head_sha=head_sha,
            effect_kind="pr_approval_publish",
            payload_sha256=digest,
            target_digest=canonical_sha256(payload),
            generation=writer.generation,
            target_location=review_path,
        )
    else:
        intent = predecessor

    bound_bot_id = native_bot_user_id

    def persist(
        endpoint: str,
        record: WriteIntentRecord | CompletionReceiptRecord | NonSubmissionProofRecord,
    ) -> int:
        nonlocal bound_bot_id
        if (
            isinstance(record, NonSubmissionProofRecord)
            and record.proof_kind == "pre_dispatch_terminal_abort"
            and record.diagnostic in ("v6_pr_head_mismatch", "v6_pr_base_mismatch")
            and writer.non_submission_before_write is not None
        ):
            writer.non_submission_before_write(endpoint, comment_path)
        else:
            writer.before_write(endpoint, comment_path)
        if isinstance(record, WriteIntentRecord):
            writer.unresolved_intent = True
        confirmed = confirm_publication_record(
            dual_client,
            post=lambda: dual_client.execute(
                endpoint,
                method="POST",
                path=comment_path,
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                credential_kind=CredentialKind.APP_BROKER,
                body={"body": format_v6_record_comment(record)},
                now_epoch=now_epoch,
                allow_checkpoint_reserve_override=isinstance(
                    record, (CompletionReceiptRecord, NonSubmissionProofRecord)
                ),
            ),
            record=record,
            comment_path=comment_path,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            now_epoch=now_epoch,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
            inferred_bot_user_id=native_bot_user_id,
        )
        if (
            isinstance(record, WriteIntentRecord)
            and expected_app_id is not None
            and confirmed.get("performed_via_github_app") is not None
            and _owned_native_review(
                confirmed, expected_app_id, expected_bot_login, native_bot_user_id
            )
        ):
            bound_bot_id = confirmed["user"]["id"]
        return int(confirmed["id"])

    def receipt_id(review: Any) -> int | None:
        if (
            isinstance(review, Mapping)
            and _approval_effect_matches(review, intent)
            and (
                review.get("performed_via_github_app") is not None
                or bound_bot_id is not None
            )
            and _owned_native_review(
                review, expected_app_id, expected_bot_login, bound_bot_id
            )
        ):
            rid = review.get("id")
            if type(rid) is int and rid > 0:
                return rid
        return None

    def confirm_native(candidate: int) -> bool:
        try:
            verified = dual_client.execute(
                "broker_effect_verification",
                method="GET",
                path=f"{review_path}/{candidate}",
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                credential_kind=CredentialKind.APP_BROKER,
                now_epoch=now_epoch,
            )
        except (ReviewSenseiError, OSError):
            return False
        return verified.status == 200 and receipt_id(verified.body) == candidate

    def persist_receipt(review_id: int) -> int:
        receipt = CompletionReceiptRecord(
            record_id=f"receipt:{operation_id}:{intent.writer_epoch}",
            operation_id=operation_id,
            writer_epoch=intent.writer_epoch,
            github_effect_id=review_id,
            payload_sha256=digest,
            completed_at=_utc_iso(
                now_epoch
                if now_epoch is not None
                else datetime.now(timezone.utc).timestamp()
            ),
        )
        return persist("completion_receipt_comment", receipt)

    if predecessor is not None:
        candidate = existing_ids[0]
        bound_bot_id = _review_intent_bot_id(
            evidence.comments,
            app_id=expected_app_id,
            bot_login=expected_bot_login or _DEFAULT_APP_SLUG,
            review_path=review_path,
            head_sha=head_sha,
            intent=predecessor,
        )
        if (
            bound_bot_id is None
            or owned_reviews[candidate]["user"]["id"] != bound_bot_id
            or (native_bot_user_id is not None and native_bot_user_id != bound_bot_id)
        ):
            return None, ("approval_existing_writer_unverified",)
        if not confirm_native(candidate):
            return None, ("approval_write_outcome_unverified",)
        try:
            persist_receipt(candidate)
        except (ReviewSenseiError, _AmbiguousWriteOutcomeError, OSError):
            return None, ("approval_ledger_receipt_unconfirmed",)
        # This receipt belongs to a predecessor. A clean successor release
        # must enumerate only intents created in its own generation.
        writer.unresolved_intent = False
        return reused_approval(candidate, bound_bot_id)

    try:
        intent_id = persist("write_intent_comment", intent)
    except (ReviewSenseiError, _AmbiguousWriteOutcomeError, OSError):
        return None, ("approval_intent_unconfirmed",)

    def record_non_submission(
        kind: str, diagnostic: str, status: int | None = None
    ) -> tuple[None, tuple[str, ...]]:
        if writer.slot_key is None:
            return None, (diagnostic, "approval_non_submission_unconfirmed")
        proof = NonSubmissionProofRecord(
            record_id=f"non-submission:{operation_id}:{writer.generation}:{writer.writer_epoch}",
            slot_key=writer.slot_key,
            generation=writer.generation,
            operation_id=operation_id,
            pr_head_sha=head_sha,
            proof_kind=kind,
            payload_sha256=digest,
            recorded_at=_utc_iso(
                now_epoch
                if now_epoch is not None
                else datetime.now(timezone.utc).timestamp()
            ),
            http_status=status,
            diagnostic=diagnostic,
        )
        try:
            proof_id = persist("write_intent_comment", proof)
        except (ReviewSenseiError, _AmbiguousWriteOutcomeError, OSError):
            return None, (diagnostic, "approval_non_submission_unconfirmed")
        writer.resolution = {
            "operation_id": operation_id,
            "intent_comment_id": intent_id,
            "resolution": "proved_not_submitted",
            "proof_comment_id": proof_id,
        }
        writer.unresolved_intent = False
        return None, (diagnostic,)

    try:
        writer.before_write("pr_approval_publish", review_path)
    except (ReviewSenseiError, OSError) as exc:
        reason = getattr(exc, "diagnostic", None)
        diagnostic = (
            reason
            if reason
            in ("v6_pr_base_mismatch", "v6_pr_head_mismatch", "v6_pr_not_open")
            else "approval_pre_dispatch_aborted"
        )
        return record_non_submission("pre_dispatch_terminal_abort", diagnostic)
    try:
        approve_resp = dual_client.execute(
            "pr_approval_publish",
            method="POST",
            path=review_path,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            credential_kind=CredentialKind.APP_BROKER,
            body=payload,
            now_epoch=now_epoch,
        )
        if approve_resp.status in {400, 404, 409, 410, 413, 422}:
            diagnostic = _definitive_rejection_diagnostic(
                approve_resp.status, approve_resp.body
            )
            return record_non_submission(
                "definitive_github_rejection", diagnostic, approve_resp.status
            )
        rid = (
            receipt_id(approve_resp.body) if approve_resp.status in (200, 201) else None
        )
    except GitHubHTTPPermissionError:
        return None, ("approval_access_denied",)
    except (ReviewSenseiError, OSError):
        rid = None
    if rid is None:
        # A lost response can follow a committed POST. Only read after uncertainty.
        try:
            readback = _scan_existing_reviews(
                dual_client,
                owner=owner,
                repo=repo,
                repository_id=repository_id,
                pull_request=pull_request,
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                now_epoch=now_epoch,
            )
        except (ReviewSenseiError, OSError):
            readback = None
        matched = [i for rev in readback or () if (i := receipt_id(rev)) is not None]
        if len(matched) != 1:
            return None, ("approval_write_outcome_unverified",)
        candidate = matched[0]
        if not confirm_native(candidate):
            return None, ("approval_write_outcome_unverified",)
        rid = candidate
    try:
        comment_id = persist_receipt(rid)
    except (ReviewSenseiError, _AmbiguousWriteOutcomeError, OSError):
        return rid, ("approval_ledger_receipt_unconfirmed",)
    writer.resolution = {
        "operation_id": operation_id,
        "intent_comment_id": intent_id,
        "resolution": "receipt_present",
        "receipt_comment_id": comment_id,
    }
    writer.unresolved_intent = False
    return rid, ()


def _reconstruct_partitioned_review_result(
    *,
    repository: str,
    pull_request: int,
    manifest_rec: ResultManifestRecord,
    result_parts: Sequence[ResultPartRecord],
    physical_parts: Mapping[tuple[str, str, str], list[int]] | None = None,
    expected_app_id: int | None = None,
) -> UnresolvedResultRecord | None:
    owner, repo = repository.split("/", 1)
    return _reconstruct_partitioned_unresolved_record(
        owner=owner,
        repo=repo,
        pull_request=pull_request,
        manifest_rec=manifest_rec,
        result_parts=result_parts,
        physical_parts=physical_parts,
        expected_app_id=expected_app_id,
    )


@dataclass(frozen=True)
class _VerifiedReviewEnvelope:
    payloads: tuple[Mapping[str, Any], ...]
    inventory_sha256: str | None
    native_review_id: int | None = None
    legacy_settlement_authenticated: bool = False
    native_review_state: str | None = None


def load_latest_v6_review_envelope(
    *,
    dual_client: DualCredentialGitHubClient,
    owner: str,
    repo: str,
    pull_request: int,
    head_sha: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
    now_epoch: float | None = None,
    comments: Sequence[Mapping[str, Any]] | None = None,
    reviews: Sequence[Mapping[str, Any]] | None = None,
    replayed_receipt: CompletionReceiptRecord | None = None,
    current_binding: V6ReviewBinding | None = None,
    repository_id: int | None = None,
) -> tuple[tuple[Mapping[str, Any], ...], str | None]:
    """Load the latest verified App-authored review envelope and its inventory digest."""
    verified = _load_verified_v6_review_envelope(
        dual_client=dual_client,
        owner=owner,
        repo=repo,
        pull_request=pull_request,
        head_sha=head_sha,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
        now_epoch=now_epoch,
        comments=comments,
        reviews=reviews,
        replayed_receipt=replayed_receipt,
        current_binding=current_binding,
        publication_recovery_repository_id=repository_id,
    )
    return verified.payloads, verified.inventory_sha256


def _verified_recovered_review_origin(
    dual_client: DualCredentialGitHubClient,
    *,
    comments: Sequence[Mapping[str, Any]],
    all_records: Sequence[V6LedgerRecord],
    result: UnresolvedResultRecord,
    plan: BatchPlanRecord,
    owner: str,
    repo: str,
    repository_id: int,
    pull_request: int,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    expected_app_id: int,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
) -> tuple[UnresolvedResultRecord, int] | None:
    """Authenticate the one exceptional plan/result operation relationship."""

    from .v6_pagination import PaginatedRecord
    from .v6_recovery_engine import RecoveryRequest, V6RecoveryEngine
    from .v6_recovery_engine.result_persistence_flow import publication_owner_login
    from .v6_recovery_engine.result_persistence_recovery import (
        settled_publication_recovery,
    )
    from .v6_recovery_ledger import WriterOwnershipProof, validate_owner_lineage

    match = re.search(r":recovered:([0-9a-f]{64}):[0-9a-f]{12}$", result.record_id)
    if match is None:
        return None
    sources = [
        (idx, record)
        for idx, record in enumerate(all_records)
        if isinstance(record, DurableHoldRecord)
        and record.pr_head_sha == result.pr_head_sha
        and record.operation_id == plan.operation_id
        and canonical_sha256(record_to_dict(record)) == match[1]
    ]
    if len(sources) != 1:
        return None
    position, hold = sources[0]
    try:
        _, slot_app_id, _, slot_repo_id, slot_pr = parse_v6_slot_key(hold.slot_key)
        if (slot_app_id, slot_repo_id, slot_pr) != (
            expected_app_id,
            repository_id,
            pull_request,
        ):
            return None
        entries = []
        comment_ids: set[int] = set()
        for comment in comments:
            cid = comment.get("id")
            if type(cid) is not int or cid <= 0 or cid in comment_ids:
                return None
            comment_ids.add(cid)
            entries.append(PaginatedRecord(cid, canonical_sha256(comment), comment))
        ledger = V6RecoveryEngine(dual_client)._collect_full_ledger(
            entries,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        )
        login = expected_bot_login or publication_owner_login(ledger, expected_app_id)
        if login is None:
            return None
        owners = validate_owner_lineage(
            ledger.app_marker_comments,
            slot_key=hold.slot_key,
            repository_id=repository_id,
            pull_request=pull_request,
            app_login=login,
        )
        successors = [row for row in owners if row.operation_id == result.operation_id]
        source_plan = ledger.verified_plan_and_prompts(
            operation_id=hold.operation_id,
            pr_head_sha=result.pr_head_sha,
        )
        if len(successors) != 1 or source_plan is None or source_plan[0] != plan:
            return None
        successor = successors[0]
        request = RecoveryRequest(
            owner=owner,
            repo=repo,
            repository_id=repository_id,
            pull_request=pull_request,
            operation_id=result.operation_id,
            ownership_proof=WriterOwnershipProof(
                repository_id=repository_id,
                pull_request=pull_request,
                operation_id=result.operation_id,
                run_id=int(successor.run_id),
                run_attempt=successor.run_attempt,
                writer_epoch=successor.lease_epoch,
                pr_head_sha=result.pr_head_sha,
                # This describes past evidence, not an active write grant.
                verified_by_broker=False,
            ),
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
            slot_key=hold.slot_key,
            has_active_write_lease=False,
        )
        if not settled_publication_recovery(
            ledger, hold, request=request, validated_owners=owners
        ):
            return None
        # Historical verdict and legacy proof validation refer to the original
        # operation. The real successor remains the authority for live receipt,
        # rendered text, native review state, and detailed finding evidence.
        return replace(result, operation_id=hold.operation_id), position
    except (ReviewInputError, TypeError, ValueError):
        return None


def _load_verified_v6_review_envelope(
    *,
    dual_client: DualCredentialGitHubClient,
    owner: str,
    repo: str,
    pull_request: int,
    head_sha: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
    now_epoch: float | None = None,
    comments: Sequence[Mapping[str, Any]] | None = None,
    reviews: Sequence[Mapping[str, Any]] | None = None,
    replayed_receipt: CompletionReceiptRecord | None = None,
    current_binding: V6ReviewBinding | None = None,
    legacy_settlement_repository_id: int | None = None,
    publication_recovery_repository_id: int | None = None,
    require_live_review: bool = False,
) -> _VerifiedReviewEnvelope:
    if comments is None:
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
        resolved_comments = [c for c in comments if isinstance(c, Mapping)]

    all_records: list[V6LedgerRecord] = []
    result_parts: list[ResultPartRecord] = []
    part_positions: dict[tuple[str, str, str], int] = {}
    physical_parts: dict[tuple[str, str, str], list[int]] = {}
    first_result_position: dict[tuple[str, str], int] = {}
    latest_plan_position = -1
    manifests: list[tuple[int, ResultManifestRecord]] = []
    candidates: list[tuple[int, UnresolvedResultRecord]] = []
    last_unverified_result = -1

    for comment in resolved_comments:
        body = comment.get("body")
        if not isinstance(body, str) or "<!-- reviewsensei:v6:" not in body:
            continue
        if not verify_app_authored_record(
            comment,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        ):
            continue
        for raw_line in iter_v6_ledger_lines(body):
            stripped = raw_line.strip()
            if not (
                stripped.startswith("<!-- reviewsensei:v6:")
                or "<!-- reviewsensei:v6:record" in stripped
            ):
                continue
            try:
                parsed = extract_v6_record_markers(stripped, strict=True)
            except ReviewSenseiError:
                continue
            for rec in parsed:
                idx = len(all_records)
                all_records.append(rec)
                if (
                    isinstance(rec, (BatchPlanRecord, BatchPlanManifestRecord))
                    and rec.pr_head_sha == head_sha
                ):
                    latest_plan_position = idx
                if (
                    isinstance(
                        rec,
                        (
                            ResultPartRecord,
                            ResultManifestRecord,
                            UnresolvedResultRecord,
                        ),
                    )
                    and rec.pr_head_sha == head_sha
                ):
                    first_result_position.setdefault(
                        (rec.operation_id, rec.payload_sha256), idx
                    )
                if isinstance(rec, ResultPartRecord) and rec.pr_head_sha == head_sha:
                    key = (rec.operation_id, rec.payload_sha256, rec.record_id)
                    part_positions[key] = idx
                    comment_id = comment.get("id")
                    if type(comment_id) is int and comment_id > 0:
                        physical_parts.setdefault(key, []).append(comment_id)
                        if (
                            canonical_sha256(_to_json_compatible(rec.part_payload))
                            == rec.part_sha256
                        ):
                            result_parts.append(rec)
                elif (
                    isinstance(rec, ResultManifestRecord)
                    and rec.pr_head_sha == head_sha
                ):
                    manifests.append((idx, rec))
                elif (
                    isinstance(rec, UnresolvedResultRecord)
                    and rec.pr_head_sha == head_sha
                ):
                    candidates.append((idx, rec))

    repository = f"{owner}/{repo}"
    for idx, manifest in manifests:
        for part_id in manifest.part_record_ids:
            part_positions.pop(
                (manifest.operation_id, manifest.payload_sha256, part_id), None
            )
        restored = _reconstruct_partitioned_review_result(
            repository=repository,
            pull_request=pull_request,
            manifest_rec=manifest,
            result_parts=result_parts,
            physical_parts=physical_parts,
            expected_app_id=expected_app_id,
        )
        if restored is None:
            last_unverified_result = max(last_unverified_result, idx)
        else:
            candidates.append((idx, restored))

    review_records: list[tuple[int, UnresolvedResultRecord]] = []
    for idx, candidate in candidates:
        payloads = candidate.findings_payload
        try:
            if v6_review_envelope_from_payloads(payloads) is None:
                continue
        except ReviewInputError:
            last_unverified_result = max(last_unverified_result, idx)
            continue
        if canonical_sha256(_to_json_compatible(payloads)) != candidate.payload_sha256:
            last_unverified_result = max(last_unverified_result, idx)
        else:
            review_records.append((idx, candidate))

    latest_plan = latest_v6_batch_plan(all_records, head_sha)
    latest_inv_sha = latest_plan.inventory_sha256 if latest_plan is not None else None
    review_records.sort(key=lambda item: item[0])
    last_unverified_result = max(
        last_unverified_result, max(part_positions.values(), default=-1)
    )
    if last_unverified_result > (review_records[-1][0] if review_records else -1):
        raise ReviewInputError(
            "The latest retained review result could not be reconstructed.",
            diagnostic="approval_review_result_unverified",
        )
    if not review_records:
        return _VerifiedReviewEnvelope((), latest_inv_sha)

    review_path = f"/repos/{repository}/pulls/{pull_request}/reviews"
    if replayed_receipt is not None and (
        replayed_receipt not in all_records
        or not any(
            result.operation_id == replayed_receipt.operation_id
            and result.payload_sha256 == replayed_receipt.payload_sha256
            and _completed_review_id(all_records, result, review_path)
            == replayed_receipt.github_effect_id
            for _, result in review_records
        )
    ):
        raise ReviewInputError(
            "The replayed review receipt could not be verified.",
            diagnostic="approval_review_receipt_unverified",
        )
    latest_result = review_records[-1][1]
    if require_live_review and latest_plan is None:
        raise ReviewInputError(
            "The hosted verdict has no verified batch plan.",
            diagnostic="v6_review_binding_unverified",
        )
    binding_result = latest_result
    publication_position = first_result_position[
        (latest_result.operation_id, latest_result.payload_sha256)
    ]
    source_position = publication_position
    if (
        latest_plan is not None
        and latest_result.operation_id != latest_plan.operation_id
    ):
        recovery_repo_id = (
            publication_recovery_repository_id
            if publication_recovery_repository_id is not None
            else legacy_settlement_repository_id
        )
        recovered = (
            _verified_recovered_review_origin(
                dual_client,
                comments=resolved_comments,
                all_records=all_records,
                result=latest_result,
                plan=latest_plan,
                owner=owner,
                repo=repo,
                repository_id=recovery_repo_id,
                pull_request=pull_request,
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                expected_app_id=expected_app_id,
                expected_bot_login=expected_bot_login,
                expected_bot_user_id=expected_bot_user_id,
            )
            if recovery_repo_id is not None and expected_app_id is not None
            else None
        )
        if recovered is None:
            raise ReviewInputError(
                "The latest review evidence does not match the latest batch plan.",
                diagnostic="v6_review_binding_unverified",
            )
        binding_result, hold_position = recovered
        source_position = min(
            hold_position,
            first_result_position.get(
                (binding_result.operation_id, binding_result.payload_sha256),
                hold_position,
            ),
        )
    completed = _completed_finding_review(all_records, latest_result, review_path)
    if completed is None:
        raise ReviewInputError(
            "The latest review has no verified publication receipt.",
            diagnostic="approval_review_receipt_unverified",
        )
    latest_review_id, intent = completed
    if require_live_review and replayed_receipt not in all_records:
        raise ReviewInputError(
            "The current operation's receipt is missing.",
            diagnostic="approval_review_receipt_unverified",
        )
    latest_payloads = tuple(latest_result.findings_payload)
    is_exception_review = _has_exception_receipt(latest_payloads)
    is_legacy_settlement_review = _has_legacy_settlement_binding(latest_payloads)
    has_thread_fix = _has_exact_prior_thread_proof(latest_payloads)
    if has_thread_fix and not exact_fixed_prior_threads(latest_payloads[0], head_sha):
        raise ReviewInputError(
            "The exact historical thread proof does not match the saved review.",
            diagnostic="prior_finding_verification_unconfirmed",
        )
    if (
        (is_exception_review or has_thread_fix or require_live_review)
        and replayed_receipt is not None
        and (
            latest_result.operation_id != replayed_receipt.operation_id
            or latest_result.payload_sha256 != replayed_receipt.payload_sha256
            or latest_review_id != replayed_receipt.github_effect_id
        )
    ):
        raise ReviewInputError(
            "The latest native review is not the replayed proof-bound review.",
            diagnostic="approval_review_receipt_unverified",
        )
    if (
        is_exception_review
        or is_legacy_settlement_review
        or has_thread_fix
        or require_live_review
        or _has_detail_records(all_records, latest_result.operation_id)
        or latest_result.record_id.startswith("result-manifest:")
    ):
        if reviews is None:
            reviews = read_maintainer_surface(
                dual_client,
                endpoint_id="pr_reviews",
                path=review_path,
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                now_epoch=now_epoch,
            )
        matches = [review for review in reviews if review.get("id") == latest_review_id]
        bot_id = expected_bot_user_id or _review_intent_bot_id(
            resolved_comments,
            app_id=expected_app_id,
            bot_login=expected_bot_login or _DEFAULT_APP_SLUG,
            review_path=review_path,
            head_sha=head_sha,
        )
        if (
            len(matches) != 1
            or matches[0].get("state") != intent.finding_review_state
            or not _owned_native_review(
                matches[0], expected_app_id, expected_bot_login, bot_id
            )
            or not _complete_visible_review_details(
                record=latest_result,
                review=matches[0],
                records=all_records,
                comments=resolved_comments,
                repository=repository,
                pull_request=pull_request,
                app_id=expected_app_id,
                bot_login=expected_bot_login,
                bot_user_id=bot_id,
            )
        ):
            raise ReviewInputError(
                "The latest review's visible continuation could not be verified.",
                diagnostic="approval_review_details_unverified",
            )
    if current_binding is not None:
        if latest_plan is not None and latest_plan_position > source_position:
            try:
                original_plan = latest_v6_batch_plan(
                    all_records[:source_position], head_sha
                )
            except ReviewInputError:
                original_plan = None
            if original_plan != latest_plan:
                # A later plan cannot supply missing provenance for old analysis.
                # A result with its own complete binding can still qualify.
                current_binding.verify(binding_result, None)
        current_binding.verify(binding_result, latest_plan)
    # A receipt can attest publication without attesting the batch inputs.
    require_saved_review_classification(latest_payloads)
    raw_inv = latest_payloads[0].get("inventory_sha256")
    if isinstance(raw_inv, str) and raw_inv.strip():
        latest_inv_sha = raw_inv.strip()
    legacy_settlement_authenticated = (
        is_legacy_settlement_review
        and current_binding is not None
        and legacy_settlement_repository_id is not None
        and latest_plan is not None
        and latest_plan_position < source_position
        and verify_legacy_settlement_binding(
            result=binding_result,
            plan=latest_plan,
            records=all_records[:source_position],
            repository_id=legacy_settlement_repository_id,
        )
    )
    return _VerifiedReviewEnvelope(
        latest_payloads,
        latest_inv_sha,
        latest_review_id,
        legacy_settlement_authenticated,
        intent.finding_review_state,
    )


def _has_legacy_settlement_binding(
    payloads: Sequence[Mapping[str, Any]] | None,
) -> bool:
    return bool(payloads and any(LEGACY_SETTLEMENT_BINDING in row for row in payloads))


def _has_exception_receipt(payloads: Sequence[Mapping[str, Any]] | None) -> bool:
    return bool(
        payloads
        and any(
            "exception_binding" in payload
            or (
                isinstance(dp := payload.get("decision_pass"), Mapping)
                and dp.get("schema_version") == "2.0"
            )
            for payload in payloads
        )
    )


def _has_exact_prior_thread_proof(
    payloads: Sequence[Mapping[str, Any]] | None,
) -> bool:
    return bool(
        payloads and any("verified_prior_thread_fixes" in row for row in payloads)
    )


def _live_settlement_scope(
    dual_client: DualCredentialGitHubClient,
    *,
    owner: str,
    repo: str,
    repository_id: int,
    pull_request: int,
    head_sha: str,
    base_sha: str,
    envelope: Mapping[str, Any],
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    now_epoch: float | None,
    legacy_settlement: bool = False,
) -> bool:
    from .v6_exception_policy import eligible_repository_change

    inventory = envelope.get("file_inventory")
    if not isinstance(inventory, list) or not all(
        isinstance(row, Mapping) for row in inventory
    ):
        return False
    try:
        response = dual_client.execute(
            "pr_metadata",
            method="GET",
            path=f"/repos/{owner}/{repo}/pulls/{pull_request}",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
            now_epoch=now_epoch,
        )
    except (ReviewSenseiError, OSError):
        return False
    meta = response.body
    return (
        response.status == 200
        and isinstance(meta, Mapping)
        and meta.get("state") == "open"
        and isinstance(meta.get("head"), Mapping)
        and meta["head"].get("sha") == head_sha
        and isinstance(meta.get("base"), Mapping)
        and meta["base"].get("sha") == base_sha
        and (
            eligible_repository_change(meta, inventory, repository_id)
            if not legacy_settlement
            else meta.get("draft") is False
            and all(
                isinstance(side.get("repo"), Mapping)
                and type(side["repo"].get("id")) is int
                and side["repo"]["id"] == repository_id
                for side in (meta["head"], meta["base"])
            )
        )
    )


def _apply_restored_coverage(
    result: ReviewResult,
    *,
    has_envelope: bool,
    restored_coverage: CoverageManifest | None,
) -> ReviewResult:
    """Use authenticated batch proof when a saved review omitted its manifest."""

    if (
        not has_envelope
        or result.coverage is not None
        or restored_coverage is None
        or result.persistence_status is not None
    ):
        return result
    flag = result.review_status == "partial" and coverage_only_binary(restored_coverage)
    try:
        return replace(result, coverage=restored_coverage, coverage_only_partial=flag)
    except ReviewInputError:
        return result


def _restored_coverage_for_payloads(
    payloads: Sequence[Mapping[str, Any]],
    *,
    evidence: _ReviewEvidence,
    inventory_sha256: str | None,
    head_sha: str,
) -> CoverageManifest | None:
    envelope = next(
        (
            item
            for item in payloads
            if isinstance(item, Mapping) and item.get("_v6_review_envelope")
        ),
        None,
    )
    if (
        envelope is None
        or envelope.get("coverage") is not None
        or envelope.get("persistence_status") is not None
        or not isinstance(inventory_sha256, str)
    ):
        return None
    inventory = envelope.get("file_inventory")
    if not isinstance(inventory, list) or not inventory:
        return None
    try:
        records = evidence.ledger
    except ReviewInputError:
        return None
    plans = [
        record
        for record in records
        if isinstance(record, BatchPlanRecord)
        and record.pr_head_sha == head_sha
        and record.inventory_sha256 == inventory_sha256
    ]
    outputs = [record for record in records if isinstance(record, BatchOutputRecord)]
    return restore_coverage_from_authenticated_records(
        file_inventory=inventory,
        inventory_sha256=inventory_sha256,
        plans=plans,
        outputs=outputs,
    )


def _prepare_review(
    payloads: Sequence[Mapping[str, Any]],
    *,
    head_sha: str,
    repository_id: int,
    configuration: ProductConfiguration,
    current_binding: V6ReviewBinding | None,
    maintainer_state: V6MaintainerState | None,
    disposed_fps: frozenset[str],
    cleared_human_fps: frozenset[str],
    diagnostics: list[str],
    prior_fixes_confirmed: bool,
    live_exception_scope: Callable[[Mapping[str, Any], str], bool],
    allow_exception_projection: bool,
    allow_legacy_settlement: bool = False,
    live_legacy_scope: Callable[[Mapping[str, Any]], bool] = lambda _: False,
    confirmed_native_review_id: int | None = None,
    claimed_exception: bool = False,
    approval_evidence_diagnostic: str | None = None,
    inventory_sha256: str | None = None,
    restored_coverage: CoverageManifest | None = None,
) -> _PreparedReview:
    """Apply the same verified obligations to native submission and check finalization."""
    result, has_envelope, rows, envelope_inventory = (
        _reconstruct_review_envelope_details(payloads)
    )
    result = _apply_restored_coverage(
        result,
        has_envelope=has_envelope,
        restored_coverage=restored_coverage,
    )
    envelope = payloads[0] if has_envelope and payloads else {}
    carried = parse_carried_forward_findings(envelope.get("carried_forward_findings"))
    targets = _review_finding_targets(
        result,
        rows,
        maintainer_state,
        head_sha,
        diagnostics=diagnostics,
        carried=carried,
    )
    cleared = _apply_maintainer_clearances(
        result,
        rows,
        disposed_fps=disposed_fps,
        cleared_human_fps=cleared_human_fps,
        targets=targets,
    )
    cf_blocking, cf_needs_human = _carried_forward_gate_flags(
        envelope,
        carried,
        targets,
        disposed_fps=disposed_fps,
        cleared_human_fps=cleared_human_fps,
    )
    if has_envelope and payloads:
        envelope = payloads[0]
        requested = envelope.get("resolved_finding_fingerprints", [])
        confirmed = (
            fixed_prior_rows(envelope, head_sha) if prior_fixes_confirmed else {}
        )
        if not isinstance(requested, (list, tuple)) or any(
            not isinstance(fp, str) or fp not in confirmed for fp in requested
        ):
            cf_blocking = True
            diagnostics.append("prior_finding_verification_unconfirmed")
    carried_instances = frozenset(
        inst
        for pf, row in carried
        for inst in (
            pf.instance,
            FindingTarget.for_comment(pf.comment, row).instance,
        )
        if inst
    )
    carried_threads = frozenset(
        (pf.thread_id, inst, pf.prior_head_sha)
        for pf, row in carried
        if isinstance(pf.thread_id, str) and pf.thread_id and pf.prior_head_sha
        for inst in (
            pf.instance,
            FindingTarget.for_comment(pf.comment, row).instance,
        )
        if inst
    )
    exception_instances: frozenset[str] = frozenset()
    exception_review_id = None
    dec = getattr(configuration, "decision", None)
    is_exception = claimed_exception or (
        result.decision_pass is not None
        and result.decision_pass.get("schema_version") == "2.0"
    )
    verified_exception_binding = False
    if (
        is_exception
        and has_envelope
        and allow_exception_projection
        and current_binding is not None
        and approval_evidence_diagnostic is None
        and dec is not None
        and dec.verdict_mode == "enforce"
        and current_binding.base_sha
        and current_binding.configuration_digest
        and live_exception_scope(envelope, current_binding.base_sha)
    ):
        from .v6_exception_policy import project_authenticated_result

        projection = project_authenticated_result(
            result,
            envelope=envelope,
            head_sha=head_sha,
            repository_id=repository_id,
            policy_digest=dec.digest(),
            base_sha=current_binding.base_sha,
            configuration_digest=current_binding.configuration_digest,
            carried_instances=carried_instances,
            has_carried_obligation=cf_blocking or cf_needs_human,
            resolved_instances=targets.cleared_instances(disposed_fps),
            cleared_human_instances=targets.cleared_instances(cleared_human_fps),
        )
        cleared = _apply_maintainer_clearances(
            projection.result,
            rows,
            disposed_fps=disposed_fps,
            cleared_human_fps=cleared_human_fps,
            targets=targets,
        )
        verified_exception_binding = projection.authenticated
        exception_instances = projection.cleared
        exception_review_id = confirmed_native_review_id
    if is_exception and not verified_exception_binding:
        # A v2 "complete" may contain abstentions; authenticate the exact
        # published operation and live refs before either native verdict.
        if approval_evidence_diagnostic is None:
            approval_evidence_diagnostic = "v6_review_binding_unverified"
            diagnostics.append(approval_evidence_diagnostic)
        cleared = replace(cleared, review_status="incomplete")
    if (
        allow_legacy_settlement
        and approval_evidence_diagnostic is None
        and maintainer_state is not None
        and live_legacy_scope(envelope)
    ):
        # Accept only separately recorded, exact-instance outcomes. The
        # legacy alias map and deferred maintainer actions aren't proof.
        settled = project_legacy_settlement(
            result,
            authenticated=True,
            head_sha=head_sha,
            accepted_instances=frozenset(
                d.fingerprint
                for d in maintainer_state.dispositions_for_head(head_sha)
                if d.action in {"accept-risk", "dismiss"}
            ),
            has_carried_obligation=cf_blocking or cf_needs_human,
        )
        if settled is not result:
            cleared = _apply_maintainer_clearances(
                settled,
                rows,
                disposed_fps=disposed_fps,
                cleared_human_fps=cleared_human_fps,
                targets=targets,
            )
    return _PreparedReview(
        cleared,
        targets,
        has_envelope,
        inventory_sha256 or envelope_inventory,
        cf_blocking=cf_blocking,
        cf_needs_human=cf_needs_human,
        approval_evidence_diagnostic=approval_evidence_diagnostic,
        carried_instances=carried_instances,
        carried_threads=carried_threads,
        cleared_fresh_instances=exception_instances,
        cleared_fresh_review_id=exception_review_id,
    )


def finding_review_requests_changes(
    result: UnresolvedResultRecord,
    plan: BatchPlanRecord | None,
    *,
    head_sha: str,
    repository_id: int,
    configuration: ProductConfiguration,
    current_binding: V6ReviewBinding,
    maintainer_state: V6MaintainerState | None,
    author: Mapping[str, Any] | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
    live_exception_scope: Callable[[Mapping[str, Any], str], bool],
) -> bool:
    """Select the event from the bound host result before the finding-bearing write."""
    if maintainer_state is None:
        raise ReviewInputError(
            "The review has no verified maintainer state.",
            diagnostic="v6_maintainer_state_load_failed",
        )
    if plan is None:
        raise ReviewInputError(
            "The review has no verified batch plan.",
            diagnostic="v6_review_binding_unverified",
        )
    if (
        not _auto_approve_enabled(configuration)
        or maintainer_state.paused
        or not _valid_pr_author(author)
        or _is_app_user(
            author,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        )
    ):
        current_binding.verify_delivery_integrity(result)
        return False
    current_binding.verify(result, plan)
    require_saved_review_classification(result.findings_payload)
    # The provisional event uses the bound analysis and its original plan.
    # Finalization additionally authenticates the submitted review and its receipt.
    diagnostics: list[str] = []
    prepared = _prepare_review(
        result.findings_payload,
        head_sha=head_sha,
        repository_id=repository_id,
        configuration=configuration,
        current_binding=current_binding,
        maintainer_state=maintainer_state,
        disposed_fps=maintainer_state.disposed_fingerprints_for_head(head_sha),
        cleared_human_fps=maintainer_state.reassessed_fingerprints_for_head(head_sha),
        diagnostics=diagnostics,
        prior_fixes_confirmed=True,
        live_exception_scope=live_exception_scope,
        allow_exception_projection=True,
        claimed_exception=_has_exception_receipt(result.findings_payload),
    )
    return not diagnostics and prepared.review_exit_code() == 1


def run_v6_post_delivery(
    *,
    dual_client: DualCredentialGitHubClient,
    owner: str,
    repo: str,
    repository_id: int,
    pull_request: int,
    head_sha: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    capabilities: Sequence[str] | Mapping[str, str],
    outcome_status: str,
    recovery_outcome: RecoveryOutcome | None,
    configuration: ProductConfiguration | None = None,
    effect_kind: str = "pr_review_publish",
    effect_endpoint_id: str = "pr_review_publish",
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
    now_epoch: float | None = None,
    maintainer_state: V6MaintainerState | None = None,
    reassessed_human_fingerprints: Collection[str] = (),
    inventory_sha256: str | None = None,
    review_published_payloads: Sequence[Mapping[str, Any]] | None = None,
    extra_resolved_fingerprints: Collection[str] = (),
    approval_writer: V6ApprovalWriter | None = None,
    current_binding: V6ReviewBinding | None = None,
    probe_settled_decision: bool = False,
    require_published_verdict: bool = False,
) -> V6PostDeliveryOutcome:
    """Execute v6 post-delivery actions, or only qualify saved evidence for reuse.

    The probe never writes. A positive result selects the normal finalizer,
    which must independently revalidate the evidence and every native gate.
    """

    effective_config = (
        configuration if configuration is not None else default_configuration()
    )
    app_slug = expected_bot_login or _DEFAULT_APP_SLUG
    diagnostics: list[str] = []
    resolved_thread_ids: tuple[str, ...] = ()
    check_run_id: int | None = None
    check_conclusion: str | None = None
    approval_review_id: int | None = None

    disposed_fps = (
        maintainer_state.disposed_fingerprints_for_head(head_sha)
        if maintainer_state is not None
        else frozenset()
    )
    param_reassessed = _normalized_fingerprints(reassessed_human_fingerprints)
    state_reassessed = (
        maintainer_state.reassessed_fingerprints_for_head(head_sha)
        if maintainer_state is not None
        else frozenset()
    )
    cleared_human_fps = param_reassessed | state_reassessed

    def read_comments() -> Sequence[Mapping[str, Any]]:
        return read_maintainer_surface(
            dual_client,
            endpoint_id="pr_issue_comments",
            path=f"/repos/{owner}/{repo}/issues/{pull_request}/comments",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            now_epoch=now_epoch,
        )

    def read_reviews() -> list[Mapping[str, Any]] | None:
        return _scan_existing_reviews(
            dual_client,
            owner=owner,
            repo=repo,
            repository_id=repository_id,
            pull_request=pull_request,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            now_epoch=now_epoch,
        )

    evidence = _ReviewEvidence(
        repository=f"{owner}/{repo}",
        repository_id=repository_id,
        pull_request=pull_request,
        head_sha=head_sha,
        app_id=expected_app_id,
        app_slug=app_slug,
        configured_bot_id=expected_bot_user_id,
        fetch_comments=read_comments,
        fetch_reviews=read_reviews,
        expected_bot_login=expected_bot_login,
    )

    effective_review_outcome = (
        recovery_outcome if isinstance(recovery_outcome, RecoveryCompleted) else None
    )
    delivered_payloads = (
        effective_review_outcome.published_payloads
        if effective_review_outcome is not None
        else None
    )
    reply_effect = _is_reply_effect(effect_kind, effect_endpoint_id)
    head_mismatch = (
        effective_review_outcome is not None
        and effective_review_outcome.pr_head_sha != head_sha
    )
    # An unreadable command surface cannot authorize new PR ledger records.
    # The workflow hold remains the protection signal in this case.
    allow_check_and_approval = (
        not reply_effect or review_published_payloads is not None
    ) and not (
        isinstance(recovery_outcome, RecoveryHold)
        and recovery_outcome.blocker == "v6_maintainer_state_load_failed"
    )
    effective_review_payloads: Sequence[Mapping[str, Any]] | None = (
        review_published_payloads
        if review_published_payloads is not None
        else delivered_payloads
    )

    check_delivery_integrity = (
        current_binding is not None
        and current_binding.delivery_integrity_digest is not None
    )
    delivery_integrity_verified = False
    confirmed_native_review_id = None
    confirmed_rescan = None
    exact_prior_base = None
    verified_finding_state = None
    claimed_exception = _has_exception_receipt(effective_review_payloads)
    claimed_legacy_settlement = _has_legacy_settlement_binding(
        effective_review_payloads
    )
    legacy_settlement_authenticated = False
    claimed_exact_prior = _has_exact_prior_thread_proof(effective_review_payloads)
    approval_evidence_diagnostic = None
    if head_mismatch:
        effective_review_payloads = ()
        approval_evidence_diagnostic = "approval_pr_head_mismatch"
        diagnostics.append(approval_evidence_diagnostic)
    elif (
        outcome_status == "completed"
        and allow_check_and_approval
        and (
            (require_published_verdict and effective_review_outcome is not None)
            or (
                check_delivery_integrity
                and (
                    effective_review_outcome is not None
                    or review_published_payloads is not None
                )
            )
            or (
                (claimed_exception or claimed_legacy_settlement)
                and current_binding is not None
            )
            or (
                claimed_exact_prior and current_binding is not None and not reply_effect
            )
            or (
                review_published_payloads is None
                and effective_review_outcome is not None
                and (
                    (
                        not effective_review_payloads
                        and effective_review_outcome.reconciled_from_existing_effect
                    )
                    or bool(effective_review_outcome.detail_comment_ids)
                    or (
                        current_binding is not None
                        and _auto_approve_enabled(effective_config)
                    )
                )
            )
        )
    ):
        try:
            verified = _load_verified_v6_review_envelope(
                dual_client=dual_client,
                owner=owner,
                repo=repo,
                pull_request=pull_request,
                head_sha=head_sha,
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                expected_app_id=expected_app_id,
                expected_bot_login=expected_bot_login,
                expected_bot_user_id=expected_bot_user_id,
                now_epoch=now_epoch,
                # Hosted verdicts bind both the returned payload and the exact
                # publishing receipt to the live App-authored review.
                replayed_receipt=(
                    effective_review_outcome.receipt
                    if effective_review_outcome is not None
                    and (require_published_verdict or review_published_payloads is None)
                    else None
                ),
                current_binding=current_binding,
                comments=evidence.comments,
                legacy_settlement_repository_id=repository_id,
                require_live_review=require_published_verdict,
            )
            if verified.payloads and (
                review_published_payloads is None
                or canonical_sha256(verified.payloads)
                == canonical_sha256(review_published_payloads)
            ):
                effective_review_payloads, inventory_sha256 = (
                    verified.payloads,
                    verified.inventory_sha256,
                )
                delivery_integrity_verified = check_delivery_integrity
                legacy_settlement_authenticated = (
                    verified.legacy_settlement_authenticated
                )
                if require_published_verdict and current_binding is not None:
                    verified_finding_state = verified.native_review_state
                if (
                    not reply_effect
                    and effective_review_outcome is not None
                    and _RESCAN_OWNER_OPERATION_RE.fullmatch(
                        effective_review_outcome.operation_id
                    )
                    and verified.native_review_id is not None
                    and verified.native_review_id
                    == effective_review_outcome.github_effect_id
                    and verified.native_review_id
                    == effective_review_outcome.receipt.github_effect_id
                    and effective_review_outcome.receipt.operation_id
                    == effective_review_outcome.operation_id
                    and effective_review_outcome.receipt.payload_sha256
                    == canonical_sha256(verified.payloads)
                ):
                    confirmed_rescan = effective_review_outcome.receipt
                if current_binding is not None and _has_exception_receipt(
                    verified.payloads
                ):
                    # The exact native review ID comes from its typed write intent,
                    # ledger receipt and visible App review, not a generic effect ID.
                    confirmed_native_review_id = verified.native_review_id
                if (
                    claimed_exact_prior
                    and not reply_effect
                    and current_binding is not None
                    and current_binding.base_sha
                    and effective_review_outcome is not None
                    and verified.native_review_id
                    == effective_review_outcome.github_effect_id
                    and effective_review_outcome.receipt.payload_sha256
                    == canonical_sha256(verified.payloads)
                ):
                    exact_prior_base = current_binding.base_sha
            else:
                approval_evidence_diagnostic = "approval_review_receipt_unverified"
        except (ReviewSenseiError, OSError) as exc:
            approval_evidence_diagnostic = getattr(exc, "diagnostic", None) or (
                "approval_review_details_unverified"
                if effective_review_outcome is not None
                and effective_review_outcome.detail_comment_ids
                else "approval_review_receipt_unverified"
            )
        if approval_evidence_diagnostic is not None:
            diagnostics.append(approval_evidence_diagnostic)
            if (
                require_published_verdict
                or check_delivery_integrity
                or claimed_exception
                or claimed_exact_prior
                or (
                    effective_review_outcome is not None
                    and effective_review_outcome.reconciled_from_existing_effect
                )
                or approval_evidence_diagnostic
                in {
                    "approval_review_result_unverified",
                    "approval_review_details_unverified",
                    "v6_review_binding_changed",
                    "v6_batch_findings_unverified",
                }
            ):
                effective_review_payloads = ()

    if effective_review_payloads and allow_check_and_approval:
        verdict_hold = None
        try:
            # A review delivery supplies its own findings. A reply can use a
            # separate review as the basis for a verdict.
            if (
                not reply_effect
                and delivered_payloads
                and delivered_payloads is not effective_review_payloads
            ):
                require_saved_review_classification(delivered_payloads)
                if review_published_payloads is not None and canonical_sha256(
                    _to_json_compatible(delivered_payloads)
                ) != canonical_sha256(_to_json_compatible(review_published_payloads)):
                    verdict_hold = "approval_review_result_unverified"
            require_saved_review_classification(effective_review_payloads)
        except ReviewInputError:
            verdict_hold = "v6_batch_findings_unverified"
        if verdict_hold is not None:
            approval_evidence_diagnostic = verdict_hold
            diagnostics.append(verdict_hold)
            effective_review_payloads = ()

    prepared: _PreparedReview | None = None
    prior_fixes_confirmed = False
    if outcome_status == "completed":
        receipt = effective_review_outcome.receipt if effective_review_outcome else None
        prior_fixes_confirmed = bool(
            not reply_effect
            and effective_review_outcome is not None
            and receipt is not None
            and effective_review_payloads
            and effective_review_payloads[0].get("resolved_finding_fingerprints")
            and approval_evidence_diagnostic is None
            and not head_mismatch
            and receipt.operation_id == effective_review_outcome.operation_id
            and receipt.github_effect_id == effective_review_outcome.github_effect_id
            and receipt.payload_sha256 == canonical_sha256(effective_review_payloads)
            and (
                not delivered_payloads
                or receipt.payload_sha256 == canonical_sha256(delivered_payloads)
            )
        )
        prepared = _prepare_review(
            effective_review_payloads or (),
            head_sha=head_sha,
            repository_id=repository_id,
            configuration=effective_config,
            current_binding=current_binding,
            maintainer_state=maintainer_state,
            disposed_fps=disposed_fps,
            cleared_human_fps=cleared_human_fps,
            diagnostics=diagnostics,
            prior_fixes_confirmed=prior_fixes_confirmed,
            live_exception_scope=lambda envelope, base: _live_settlement_scope(
                dual_client,
                owner=owner,
                repo=repo,
                repository_id=repository_id,
                pull_request=pull_request,
                head_sha=head_sha,
                base_sha=base,
                envelope=envelope,
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                now_epoch=now_epoch,
            ),
            allow_exception_projection=confirmed_native_review_id is not None
            and not head_mismatch,
            confirmed_native_review_id=confirmed_native_review_id,
            allow_legacy_settlement=(
                allow_check_and_approval
                and legacy_settlement_authenticated
                and current_binding is not None
                and bool(current_binding.base_sha)
                and not head_mismatch
            ),
            live_legacy_scope=lambda envelope: (
                bool(current_binding)
                and _live_settlement_scope(
                    dual_client,
                    owner=owner,
                    repo=repo,
                    repository_id=repository_id,
                    pull_request=pull_request,
                    head_sha=head_sha,
                    base_sha=(current_binding.base_sha or "")
                    if current_binding
                    else "",
                    envelope=envelope,
                    event=event,
                    visibility=visibility,
                    granted_scopes=granted_scopes,
                    now_epoch=now_epoch,
                    legacy_settlement=True,
                )
            ),
            claimed_exception=claimed_exception,
            approval_evidence_diagnostic=approval_evidence_diagnostic,
            inventory_sha256=inventory_sha256,
            restored_coverage=_restored_coverage_for_payloads(
                effective_review_payloads or (),
                evidence=evidence,
                inventory_sha256=inventory_sha256,
                head_sha=head_sha,
            ),
        )
        approval_evidence_diagnostic = prepared.approval_evidence_diagnostic

    if probe_settled_decision:
        result, _, _, _ = _reconstruct_review_envelope_details(
            effective_review_payloads or ()
        )
        # Routing is not verdict authority. Measure the actual authenticated
        # projection, without changing the saved partial review or its receipt.
        return V6PostDeliveryOutcome(
            settled_decision_reusable=(
                prepared is not None
                and prepared.has_envelope
                and prepared.approval_evidence_diagnostic is None
                and result.review_status == "partial"
                and result.decision_pass is not None
                and result.decision_pass.get("status") == "incomplete"
                and prepared.result.review_status == "complete"
                and prepared.result.decision_pass is None
            )
        )

    if (
        outcome_status == "completed"
        and not head_mismatch
        and (
            isinstance(recovery_outcome, RecoveryCompleted)
            or bool(extra_resolved_fingerprints)
        )
        and _has_capability(capabilities, "thread_resolve")
    ):
        assert prepared is not None
        resolved_thread_ids, thread_diags = _resolve_threads(
            dual_client=dual_client,
            owner=owner,
            repo=repo,
            # The approval decision takes a fresh snapshot after any mutations.
            evidence=replace(evidence),
            pull_request=pull_request,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            effect_kind=effect_kind,
            effect_endpoint_id=effect_endpoint_id,
            published_payloads=delivered_payloads
            or (() if reply_effect else effective_review_payloads or ()),
            prior_fixes_confirmed=prior_fixes_confirmed,
            app_slug=app_slug,
            now_epoch=now_epoch,
            disposed_fps=disposed_fps,
            cleared_human_fps=cleared_human_fps,
            extra_resolved_fingerprints=extra_resolved_fingerprints,
            targets=prepared.targets,
            automatic_thread_before_write=approval_writer.thread_before_write
            if approval_writer is not None
            else None,
            carried_threads=prepared.carried_threads,
            exact_prior_base=exact_prior_base
            if approval_evidence_diagnostic is None
            else None,
        )
        diagnostics.extend(thread_diags)

    if _has_capability(capabilities, "check_publish") and allow_check_and_approval:
        try:
            check_run_id, check_conclusion, check_diags = _publish_check_run(
                native=NativeCheck(
                    dual_client,
                    f"{owner}/{repo}",
                    repository_id,
                    pull_request,
                    head_sha,
                    event,
                    visibility,
                    granted_scopes,
                    now_epoch,
                    expected_app_id,
                    expected_bot_login,
                    expected_bot_user_id,
                    lambda: evidence.ledger,
                    approval_writer,
                ),
                head_sha=head_sha,
                outcome_status=outcome_status,
                recovery_outcome=recovery_outcome,
                configuration=effective_config,
                review=prepared
                if outcome_status == "completed"
                and effective_review_payloads is not None
                else None,
                maintainer_state=maintainer_state,
            )
        except _ThrottlePausedSignal as paused:
            return V6PostDeliveryOutcome(
                resolved_thread_ids=resolved_thread_ids,
                diagnostics=tuple(diagnostics),
                throttle_pause=paused.outcome,
            )
        diagnostics.extend(check_diags)

    evaluate_native_approval = (
        outcome_status == "completed"
        and (
            isinstance(recovery_outcome, RecoveryCompleted)
            or review_published_payloads is not None
        )
        and _auto_approve_enabled(effective_config)
        and allow_check_and_approval
    )
    if evaluate_native_approval and not _has_capability(capabilities, "review_publish"):
        diagnostics.append("approval_publish_capability_unavailable")
    elif evaluate_native_approval and approval_evidence_diagnostic is None:
        assert prepared is not None
        try:
            approval_review_id, approval_diags = _maybe_publish_approval(
                dual_client=dual_client,
                owner=owner,
                repo=repo,
                repository_id=repository_id,
                pull_request=pull_request,
                head_sha=head_sha,
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                prepared=prepared,
                expected_app_id=expected_app_id,
                expected_bot_login=expected_bot_login,
                now_epoch=now_epoch,
                maintainer_state=maintainer_state,
                disposed_fps=disposed_fps,
                cleared_human_fps=cleared_human_fps,
                writer=approval_writer,
                current_binding=current_binding,
                evidence=evidence,
                confirmed_rescan=confirmed_rescan,
                check_confirmed=not _has_capability(capabilities, "check_publish")
                or check_conclusion == "success",
            )
        except _ThrottlePausedSignal as paused:
            return V6PostDeliveryOutcome(
                check_run_id=check_run_id,
                check_conclusion=check_conclusion,
                resolved_thread_ids=resolved_thread_ids,
                diagnostics=tuple(diagnostics),
                throttle_pause=paused.outcome,
            )
        except Exception:
            # Preserve a completed review and its independent check on a finalizer failure.
            approval_diags = ("approval_evaluation_unavailable",)
        diagnostics.extend(approval_diags)

    published_verdict = None
    if (
        require_published_verdict
        and prepared is not None
        and check_run_id is not None
        and verified_finding_state is not None
        and effective_review_outcome is not None
        and effective_review_outcome.receipt.github_effect_id
        == effective_review_outcome.github_effect_id
        and approval_evidence_diagnostic is None
    ):
        verdict = prepared.review_exit_code()
        policy = _review_policy(effective_config)
        diag_set = set(diagnostics)
        withholding_diags = diag_set.intersection(_REPORTABLE_WITHHOLDING_DIAGNOSTICS)
        comment_only_withholding = withholding_diags.difference(
            {"required_fixes_open", "approval_blocking_thread_open"}
        )
        has_human_decision = (
            has_human_adjudication_findings(prepared.result) or prepared.cf_needs_human
        )
        allowed_reportable_diags = _REPORTABLE_WITHHOLDING_DIAGNOSTICS | {
            "approval_already_submitted"
        }
        non_advisory_reportable_check = check_conclusion in {
            "action_required",
            "failure",
        } or (
            check_conclusion == "success"
            and bool(
                withholding_diags.intersection(
                    {
                        "app_authored",
                        "qualification_unverified",
                        "auto_approval_disabled",
                    }
                )
            )
        )
        if (
            verdict == 1
            and verified_finding_state == "CHANGES_REQUESTED"
            and check_conclusion == "failure"
            and evaluate_native_approval
            and not diag_set.difference(
                {"required_fixes_open", "approval_blocking_thread_open"}
            )
        ) or (
            verdict == 0
            and verified_finding_state == "COMMENTED"
            and check_conclusion == ("neutral" if policy == "advisory" else "success")
            and (not evaluate_native_approval or approval_review_id is not None)
            and not diag_set.difference({"approval_already_submitted"})
        ):
            if verdict == 0 and not evaluate_native_approval:
                # Policies that do not issue APPROVE still require the verified
                # finding-bearing COMMENT and the policy-appropriate App check.
                published_verdict = verdict
            else:
                native_id = (
                    effective_review_outcome.github_effect_id
                    if verdict == 1
                    else approval_review_id
                )
                try:
                    current_reviews = read_reviews()
                    current_bot_id = evidence.bot_user_id
                except (ReviewSenseiError, OSError):
                    current_reviews = None
                    current_bot_id = None
                if type(native_id) is int and _current_native_verdict(
                    current_reviews,
                    native_id,
                    "CHANGES_REQUESTED" if verdict else "APPROVED",
                    head_sha,
                    expected_app_id,
                    expected_bot_login,
                    current_bot_id,
                ):
                    published_verdict = verdict
                else:
                    diagnostics.append("v6_native_verdict_unconfirmed")
        elif (
            verified_finding_state == "COMMENTED"
            and diag_set <= allowed_reportable_diags
            and (
                (
                    verdict == 2
                    and check_conclusion == "success"
                    and evaluate_native_approval
                    and approval_review_id is not None
                    and not diag_set.difference({"approval_already_submitted"})
                )
                or (
                    (
                        check_conclusion == "neutral"
                        if policy == "advisory"
                        else non_advisory_reportable_check
                    )
                    and (
                        verdict == 2
                        or (verdict == 1 and not evaluate_native_approval)
                        or (verdict == 1 and has_human_decision)
                        or bool(comment_only_withholding)
                    )
                )
            )
        ):
            try:
                current_reviews = read_reviews()
                current_bot_id = evidence.bot_user_id
            except (ReviewSenseiError, OSError):
                current_reviews = None
                current_bot_id = None
            if (
                verdict == 2
                and check_conclusion == "success"
                and evaluate_native_approval
                and approval_review_id is not None
                and not diag_set.difference({"approval_already_submitted"})
            ):
                if _current_native_verdict(
                    current_reviews,
                    approval_review_id,
                    "APPROVED",
                    head_sha,
                    expected_app_id,
                    expected_bot_login,
                    current_bot_id,
                ) and _confirm_published_review_comment(
                    current_reviews,
                    effective_review_outcome.github_effect_id,
                    head_sha,
                    expected_app_id,
                    expected_bot_login,
                    current_bot_id,
                ):
                    published_verdict = 2
                else:
                    diagnostics.append("v6_native_verdict_unconfirmed")
            elif _confirm_published_review_comment(
                current_reviews,
                effective_review_outcome.github_effect_id,
                head_sha,
                expected_app_id,
                expected_bot_login,
                current_bot_id,
            ):
                # Reportable comment-only outcome (partial/incomplete, human
                # decision, blocking/advisory comment, or withheld approval).
                # Uses verdict 2 so settled_publication() stays scoped to 0/1.
                published_verdict = 2
            else:
                diagnostics.append("v6_native_verdict_unconfirmed")
    return V6PostDeliveryOutcome(
        check_run_id=check_run_id,
        check_conclusion=check_conclusion,
        approval_review_id=approval_review_id,
        resolved_thread_ids=resolved_thread_ids,
        diagnostics=tuple(diagnostics),
        published_review_verdict=published_verdict,
        delivery_integrity_verified=delivery_integrity_verified,
    )
