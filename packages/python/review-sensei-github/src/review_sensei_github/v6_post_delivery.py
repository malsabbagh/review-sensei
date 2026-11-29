"""ReviewSensei v6 post-delivery actions: checks, native approval, and thread resolution."""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any

from review_sensei.bounded_evidence import (
    AuthenticatedPart,
    EvidenceReadBudget,
    read_partitioned_evidence,
)
from review_sensei.configuration import ProductConfiguration, default_configuration
from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.errors import ReviewInputError, ReviewSenseiError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.human_file_review import (
    is_human_confirmable_file,
    is_human_confirmable_hunk,
)
from review_sensei.models import ReviewComment, ReviewResult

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
from .publication import (
    finding_fingerprint_from_body,
    finding_instance_from_body,
    finding_publication_scope,
)
from .thread_resolution import graphql_app_author
from .v6_credential_matrix import (
    CredentialKind,
    GitHubEventKind,
    RepositoryVisibility,
)
from .v6_maintainer_commands import (
    V6MaintainerState,
    _reconstruct_batch_plan_manifests,
)
from .v6_recovery_engine import (
    RecoveryCompleted,
    RecoveryHold,
    RecoveryOutcome,
    RecoveryPaused,
)
from .v6_recovery_ledger import (
    BatchPlanRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    V6LedgerRecord,
    _to_json_compatible,
    canonical_sha256,
    extract_v6_record_markers,
    redact_secrets,
    verify_app_authored_record,
)
from .v6_transport import DualCredentialGitHubClient

_REVIEW_ENVELOPE_VERSION = "reviewsensei:v6:review_envelope:v1"
_MENTION_REPLY_SCHEMA = "reviewsensei:v6:mention-reply:v1"
_DEFAULT_APP_SLUG = "reviewsensei[bot]"
_MAX_SCAN_PAGES = 10

_THREADS_QUERY = """query V6PostDeliveryThreads($owner: String!, $name: String!, $number: Int!, $after: String, $first: Int!) {
 repository(owner: $owner, name: $name) {
  pullRequest(number: $number) {
   reviewThreads(first: $first, after: $after) {
    nodes {
     id
     isResolved
     comments(first: 1) {
      nodes {
       databaseId
       body
       author { login __typename }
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


def _reconstruct_review_envelope_details(
    published_payloads: Sequence[Mapping[str, Any]],
) -> tuple[ReviewResult, bool, list[dict[str, Any]], str | None]:
    """Reconstruct ``ReviewResult``, raw findings metadata, and inventory digest."""

    if len(published_payloads) == 1 and isinstance(published_payloads[0], Mapping):
        envelope = published_payloads[0]
        if envelope.get("_v6_review_envelope") == _REVIEW_ENVELOPE_VERSION:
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
                "summary": (
                    envelope.get("review_body")
                    if isinstance(envelope.get("review_body"), str)
                    else ""
                ),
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
                "persistence_status",
                "coverage_only_partial",
            ):
                if opt_key in envelope and envelope[opt_key] is not None:
                    result_doc[opt_key] = envelope[opt_key]
            try:
                parsed = ReviewResult.from_dict(result_doc)
            except ReviewInputError:
                return (
                    ReviewResult(
                        summary="Review incomplete.",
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


def _comment_candidate_fingerprints(
    comment: ReviewComment, raw_c: Mapping[str, Any] | None
) -> set[str]:
    fps: set[str] = set()
    try:
        fps.add(finding_lifecycle_for_comment(comment).fingerprint)
    except ReviewSenseiError:
        pass
    try:
        fps.add(finding_instance_fingerprint(comment))
    except ReviewSenseiError:
        pass
    if isinstance(raw_c, Mapping):
        for key in ("fingerprint", "concern_fingerprint", "concern"):
            raw_fp = raw_c.get(key)
            if isinstance(raw_fp, str) and raw_fp.strip():
                fps.add(raw_fp.strip().lower())
    return fps


def _raw_comment_identity(
    raw_c: Mapping[str, Any],
) -> tuple[str, int | None, str] | None:
    path = raw_c.get("path")
    body = raw_c.get("body")
    if not isinstance(path, str) or not isinstance(body, str):
        return None
    raw_line = raw_c.get("line")
    line = raw_line if type(raw_line) is int else None
    return (path, line, body)


def _apply_maintainer_clearances(
    result: ReviewResult,
    raw_comments: Sequence[Mapping[str, Any]],
    *,
    disposed_fps: frozenset[str],
    cleared_human_fps: frozenset[str],
) -> ReviewResult:
    """Filter head-bound disposed findings and reassessed human findings from result gates."""

    if not disposed_fps and not cleared_human_fps:
        return result

    aligned = len(raw_comments) == len(result.comments)
    raw_by_identity: dict[tuple[str, int | None, str], list[Mapping[str, Any]]] = {}
    for entry in raw_comments:
        if isinstance(entry, Mapping):
            key = _raw_comment_identity(entry)
            if key is not None:
                raw_by_identity.setdefault(key, []).append(entry)

    updated_comments: list[ReviewComment] = []
    for index, comment in enumerate(result.comments):
        comment_key = (comment.path, comment.line, comment.body)
        raw_c: Mapping[str, Any] | None = None
        if aligned and _raw_comment_identity(raw_comments[index]) == comment_key:
            raw_c = raw_comments[index]
        else:
            matches = raw_by_identity.get(comment_key, [])
            if len(matches) == 1:
                raw_c = matches[0]
        candidates = _comment_candidate_fingerprints(comment, raw_c)
        if candidates & disposed_fps:
            updated_comments.append(
                replace(comment, effective_blocking=False, needs_human=False)
            )
        elif comment.needs_human and (candidates & cleared_human_fps):
            updated_comments.append(replace(comment, needs_human=False))
        else:
            updated_comments.append(comment)

    updated_lifecycles = result.finding_lifecycles
    if result.finding_lifecycles and disposed_fps:
        updated_lifecycles = tuple(
            replace(lc, state="fixed")
            if lc.fingerprint in disposed_fps and lc.state == "uncertain"
            else lc
            for lc in result.finding_lifecycles
        )

    return replace(
        result,
        comments=tuple(updated_comments),
        finding_lifecycles=updated_lifecycles,
    )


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
    if result.coverage is not None and not result.coverage.enumeration_complete:
        return False, False

    cov_accepted = maintainer_state.is_coverage_accepted(
        head_sha, inventory_sha256=inventory_sha256
    )
    media_accepted = maintainer_state.is_media_accepted(
        head_sha, inventory_sha256=inventory_sha256
    )
    mixed_satisfied = False
    if media_accepted and result.coverage is not None:
        uncovered_files_ok = all(
            is_human_confirmable_file(entry)
            for entry in result.coverage.files
            if entry.outcome != "reviewed"
        )
        uncovered_hunks_ok = all(
            is_human_confirmable_hunk(entry)
            for entry in result.coverage.hunks
            if entry.outcome != "reviewed"
        )
        mixed_satisfied = uncovered_files_ok and uncovered_hunks_ok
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
) -> list[dict[str, Any]] | None:
    """Paginate PR review threads via read-only workflow token. Returns None on failure."""

    after: str | None = None
    seen_cursors: set[str] = set()
    all_nodes: list[dict[str, Any]] = []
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
        if not isinstance(pr_data, Mapping):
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
            ):
                return None
            all_nodes.append(dict(node))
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


def _resolve_threads(
    *,
    dual_client: DualCredentialGitHubClient,
    owner: str,
    repo: str,
    repository_id: int,
    pull_request: int,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    effect_kind: str,
    effect_endpoint_id: str,
    published_payloads: Sequence[Mapping[str, Any]],
    app_slug: str,
    now_epoch: float | None,
    disposed_fps: frozenset[str] = frozenset(),
    cleared_human_fps: frozenset[str] = frozenset(),
    extra_resolved_fingerprints: Collection[str] = (),
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Resolve App-authored threads requested by inline reply or resolved fingerprints."""

    target_root_id: int | None = None
    target_fingerprints: set[str] = {
        fp.strip().lower()
        for fp in extra_resolved_fingerprints
        if isinstance(fp, str) and fp.strip()
    }

    if effect_kind == "inline_reply" or effect_endpoint_id == "inline_reply":
        for item in published_payloads:
            if (
                isinstance(item, Mapping)
                and item.get("schema") == _MENTION_REPLY_SCHEMA
                and item.get("kind") == "inline_reply"
                and item.get("resolve") is True
                and type(item.get("root_id")) is int
                and item["root_id"] > 0
            ):
                target_root_id = item["root_id"]
                break

    for item in published_payloads:
        if not isinstance(item, Mapping):
            continue
        is_mention = item.get("schema") == _MENTION_REPLY_SCHEMA
        if _is_reply_effect(effect_kind, effect_endpoint_id) and not is_mention:
            continue
        raw_fps = item.get("resolved_finding_fingerprints")
        if isinstance(raw_fps, Sequence) and not isinstance(
            raw_fps, (str, bytes, bytearray)
        ):
            for fp in raw_fps:
                if isinstance(fp, str) and fp.strip():
                    target_fingerprints.add(fp.strip().lower())

    if target_root_id is None and not target_fingerprints:
        return (), ()

    diagnostics: list[str] = []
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
        )
    except (GitHubHTTPError, ReviewSenseiError):
        return (), ("thread_resolution_lookup_failed",)
    if nodes is None:
        return (), ("thread_resolution_lookup_failed",)

    authorized_human_clearances = cleared_human_fps | disposed_fps
    candidate_ids: list[str] = []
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
        scope = finding_publication_scope(root_body)
        requires_human_clearance = False
        if scope is not None:
            if scope[:2] != (repository_id, pull_request):
                continue
            requires_human_clearance = scope[5] is True
        candidate_fps = {
            fp.lower()
            for fp in (
                finding_fingerprint_from_body(root_body),
                finding_instance_from_body(root_body),
            )
            if isinstance(fp, str) and fp
        }
        if requires_human_clearance:
            # Never let ordinary inline_reply resolve=True bypass needs_human gates;
            # only resolve when verified ADR 0061 reassessment or maintainer disposition cleared it.
            if (
                target_fingerprints
                and (candidate_fps & target_fingerprints)
                and (candidate_fps & authorized_human_clearances)
            ):
                candidate_ids.append(thread_id)
            continue
        if target_root_id is not None and root.get("databaseId") == target_root_id:
            candidate_ids.append(thread_id)
            continue
        if target_fingerprints and (candidate_fps & target_fingerprints):
            candidate_ids.append(thread_id)

    for thread_id in candidate_ids:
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


def _paused_check_outcome(paused: RecoveryPaused, *, policy: str) -> CheckOutcome:
    conclusion = "neutral" if policy == "advisory" else "action_required"
    resume_iso = _utc_iso(paused.resume_after_epoch)
    reason = redact_secrets(paused.reason or "rate_limited")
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


def _hold_check_outcome(hold: RecoveryHold | None, *, policy: str) -> CheckOutcome:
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
    return CheckOutcome(
        conclusion=conclusion,
        title="Review held — action required",
        summary=summary[:MAX_CHECK_SUMMARY_CHARS],
    )


def _publish_check_run(
    *,
    dual_client: DualCredentialGitHubClient,
    owner: str,
    repo: str,
    head_sha: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    outcome_status: str,
    recovery_outcome: RecoveryOutcome | None,
    configuration: ProductConfiguration,
    now_epoch: float | None,
    maintainer_state: V6MaintainerState | None = None,
    disposed_fps: frozenset[str] = frozenset(),
    cleared_human_fps: frozenset[str] = frozenset(),
    inventory_sha256: str | None = None,
    published_payloads: Sequence[Mapping[str, Any]] | None = None,
) -> tuple[int | None, str | None, tuple[str, ...]]:
    policy = _review_policy(configuration)
    effective_payloads: Sequence[Mapping[str, Any]] | None = published_payloads
    if effective_payloads is None and isinstance(recovery_outcome, RecoveryCompleted):
        effective_payloads = recovery_outcome.published_payloads
    if outcome_status == "completed" and effective_payloads is not None:
        result, _, raw_comments, envelope_inv_sha = (
            _reconstruct_review_envelope_details(effective_payloads)
        )
        effective_result = _apply_maintainer_clearances(
            result,
            raw_comments,
            disposed_fps=disposed_fps,
            cleared_human_fps=cleared_human_fps,
        )
        effective_inv_sha = inventory_sha256 or envelope_inv_sha
        cov_accepted, mixed_satisfied = _effective_coverage_flags(
            effective_result,
            head_sha=head_sha,
            maintainer_state=maintainer_state,
            inventory_sha256=effective_inv_sha,
        )
        if cov_accepted:
            check_outcome = review_check_outcome(
                policy=policy,
                review_status=effective_result.review_status,
                required_fixes=has_blocking_findings(effective_result),
                required_decisions=has_human_adjudication_findings(effective_result),
                has_uncertain_findings=has_uncertain_findings(effective_result),
                mixed_coverage_satisfied=mixed_satisfied,
                coverage_uncertainty_accepted=True,
                review_verdict=effective_result.review_verdict,
            )
        else:
            check_outcome = check_outcome_for_result(
                effective_result,
                policy=policy,
                mixed_coverage_satisfied=mixed_satisfied,
            )
    elif outcome_status == "paused" and isinstance(recovery_outcome, RecoveryPaused):
        check_outcome = _paused_check_outcome(recovery_outcome, policy=policy)
    else:
        hold = recovery_outcome if isinstance(recovery_outcome, RecoveryHold) else None
        check_outcome = _hold_check_outcome(hold, policy=policy)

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
    try:
        resp = dual_client.execute(
            "check_run_write",
            method="POST",
            path=f"/repos/{owner}/{repo}/check-runs",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            credential_kind=CredentialKind.APP_BROKER,
            body=payload,
            now_epoch=now_epoch,
        )
    except GitHubHTTPPermissionError:
        return None, None, ("check_access_denied",)
    except (GitHubHTTPRateLimitError, GitHubHTTPTransientError):
        return None, None, ("check_temporarily_unavailable",)
    except (GitHubHTTPError, ReviewSenseiError):
        return None, None, ("check_publication_failed",)

    if resp.status in {200, 201} and isinstance(resp.body, Mapping):
        raw_id = resp.body.get("id")
        if type(raw_id) is int and raw_id > 0:
            return raw_id, check_outcome.conclusion, ()
    if resp.status in {401, 403}:
        return None, None, ("check_access_denied",)
    return None, None, ("check_publication_failed",)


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
    pull_request: int,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    now_epoch: float | None,
) -> list[Mapping[str, Any]] | None:
    reviews: list[Mapping[str, Any]] = []
    path: str | None = (
        f"/repos/{owner}/{repo}/pulls/{pull_request}/reviews?per_page=100"
    )
    seen_paths: set[str] = set()
    for _ in range(_MAX_SCAN_PAGES):
        if path is None or path in seen_paths:
            break
        seen_paths.add(path)
        resp = dual_client.execute(
            "pr_reviews",
            method="GET",
            path=path,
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
        next_url = resp.link_next_url
        if next_url.startswith("https://"):
            idx = next_url.find("/repos/")
            if idx < 0:
                return None
            path = next_url[idx:]
        else:
            path = next_url
    return None


def _evaluate_open_app_blocking_threads(
    dual_client: DualCredentialGitHubClient,
    *,
    owner: str,
    repo: str,
    repository_id: int,
    pull_request: int,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    app_slug: str,
    now_epoch: float | None,
    disposed_fps: frozenset[str] = frozenset(),
    cleared_human_fps: frozenset[str] = frozenset(),
) -> bool | None:
    """Return True if any unresolved blocking/human/unclassified App thread exists, False if none, None if scan failed."""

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
        return None
    for node in nodes:
        if node.get("isResolved") is not False:
            continue
        comments_obj = node.get("comments")
        root_nodes = (
            comments_obj.get("nodes") if isinstance(comments_obj, Mapping) else None
        )
        if not isinstance(root_nodes, list) or not root_nodes:
            return None
        root = root_nodes[0]
        if not isinstance(root, Mapping):
            return None
        try:
            is_app = graphql_app_author(root.get("author"), app_slug)
        except ReviewSenseiError:
            return None
        if not is_app:
            continue
        root_body = root.get("body")
        scope = finding_publication_scope(root_body)
        if scope is None:
            return True
        if scope[:2] != (repository_id, pull_request):
            continue
        candidate_fps = {
            fp.lower()
            for fp in (
                finding_fingerprint_from_body(root_body),
                finding_instance_from_body(root_body),
            )
            if isinstance(fp, str) and fp
        }
        if scope[4]:
            if candidate_fps & disposed_fps:
                continue
            return True
        if scope[5] is True:
            if candidate_fps & (disposed_fps | cleared_human_fps):
                continue
            return True
    return False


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
    recovery_outcome: RecoveryCompleted | None,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
    now_epoch: float | None,
    maintainer_state: V6MaintainerState | None = None,
    disposed_fps: frozenset[str] = frozenset(),
    cleared_human_fps: frozenset[str] = frozenset(),
    inventory_sha256: str | None = None,
    published_payloads: Sequence[Mapping[str, Any]] | None = None,
) -> tuple[int | None, tuple[str, ...]]:
    effective_payloads = (
        published_payloads
        if published_payloads is not None
        else (
            recovery_outcome.published_payloads if recovery_outcome is not None else ()
        )
    )
    result, has_envelope, raw_comments, envelope_inv_sha = (
        _reconstruct_review_envelope_details(effective_payloads)
    )
    if not has_envelope:
        return None, ("review_incomplete",)

    effective_result = _apply_maintainer_clearances(
        result,
        raw_comments,
        disposed_fps=disposed_fps,
        cleared_human_fps=cleared_human_fps,
    )
    effective_inv_sha = inventory_sha256 or envelope_inv_sha
    cov_accepted, mixed_satisfied = _effective_coverage_flags(
        effective_result,
        head_sha=head_sha,
        maintainer_state=maintainer_state,
        inventory_sha256=effective_inv_sha,
    )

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
    pr_user = pr_resp.body.get("user")
    if not isinstance(pr_user, Mapping):
        return None, ("approval_pr_author_unverified",)
    app_authored = _is_app_user(
        pr_user,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
    )

    try:
        reviews = _scan_existing_reviews(
            dual_client,
            owner=owner,
            repo=repo,
            pull_request=pull_request,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            now_epoch=now_epoch,
        )
    except (GitHubHTTPError, ReviewSenseiError):
        return None, ("approval_reviews_scan_failed",)
    if reviews is None:
        return None, ("approval_reviews_scan_failed",)

    for rev in reviews:
        if rev.get("state") != "APPROVED" or rev.get("commit_id") != head_sha:
            continue
        is_own_review = (
            verify_app_authored_record(
                rev,
                expected_app_id=expected_app_id,
                expected_bot_login=expected_bot_login or _DEFAULT_APP_SLUG,
                expected_bot_user_id=expected_bot_user_id,
            )
            if rev.get("performed_via_github_app") is not None
            else _is_app_user(
                rev.get("user"),
                expected_bot_login=expected_bot_login,
                expected_bot_user_id=expected_bot_user_id,
            )
        )
        if is_own_review:
            existing_id = rev.get("id")
            return (
                existing_id if type(existing_id) is int and existing_id > 0 else None,
                ("approval_already_submitted",),
            )

    try:
        has_open_threads = _evaluate_open_app_blocking_threads(
            dual_client,
            owner=owner,
            repo=repo,
            repository_id=repository_id,
            pull_request=pull_request,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            app_slug=app_slug,
            now_epoch=now_epoch,
            disposed_fps=disposed_fps,
            cleared_human_fps=cleared_human_fps,
        )
    except (GitHubHTTPError, ReviewSenseiError):
        has_open_threads = None

    qualification = qualification_state_for_publication(
        provider=effective_result.provider,
        model=effective_result.model,
    )
    facts = approval_facts_from_result(
        effective_result,
        enabled=True,
        app_authored=app_authored,
        qualification=qualification,
        has_open_review_threads=has_open_threads,
    )
    decision = evaluate_approval_facts(
        facts,
        coverage_uncertainty_accepted=(cov_accepted or mixed_satisfied),
    )
    if not decision.approved:
        return None, (approval_withheld_diagnostic(decision),)

    approval_body = (
        f"ReviewSensei approved `{head_sha[:12]}`: review complete with no "
        "blocking findings or unresolved blocking threads."
    )
    try:
        approve_resp = dual_client.execute(
            "pr_approval_publish",
            method="POST",
            path=f"/repos/{owner}/{repo}/pulls/{pull_request}/reviews",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            credential_kind=CredentialKind.APP_BROKER,
            body={
                "commit_id": head_sha,
                "event": "APPROVE",
                "body": approval_body,
            },
            now_epoch=now_epoch,
        )
    except GitHubHTTPPermissionError:
        return None, ("approval_access_denied",)
    except (GitHubHTTPRateLimitError, GitHubHTTPTransientError):
        return None, ("approval_temporarily_unavailable",)
    except (GitHubHTTPError, ReviewSenseiError):
        return None, ("approval_publication_failed",)

    if approve_resp.status in {200, 201} and isinstance(approve_resp.body, Mapping):
        raw_id = approve_resp.body.get("id")
        if type(raw_id) is int and raw_id > 0:
            return raw_id, ()
    return None, ("approval_publication_failed",)


def _reconstruct_partitioned_review_result(
    *,
    repository: str,
    pull_request: int,
    manifest_rec: ResultManifestRecord,
    result_parts: Sequence[ResultPartRecord],
) -> UnresolvedResultRecord | None:
    manifest_dict = _to_json_compatible(manifest_rec.manifest)
    if not isinstance(manifest_dict, Mapping):
        return None
    binding = manifest_dict.get("binding")
    if not isinstance(binding, Mapping):
        return None
    if (
        binding.get("repository") != repository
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
) -> tuple[tuple[Mapping[str, Any], ...], str | None]:
    """Load the latest verified App-authored review envelope and ``inventory_sha256`` on ``head_sha``."""

    resolved_comments: list[Mapping[str, Any]] = []
    if comments is not None:
        resolved_comments.extend(c for c in comments if isinstance(c, Mapping))
    else:
        path: str | None = (
            f"/repos/{owner}/{repo}/issues/{pull_request}/comments?per_page=100"
        )
        seen_paths: set[str] = set()
        for _ in range(_MAX_SCAN_PAGES):
            if path is None or path in seen_paths:
                break
            seen_paths.add(path)
            resp = dual_client.execute(
                "pr_issue_comments",
                method="GET",
                path=path,
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
                now_epoch=now_epoch,
            )
            if resp.status != 200 or not isinstance(resp.body, list):
                return (), None
            for entry in resp.body:
                if isinstance(entry, Mapping):
                    resolved_comments.append(entry)
            if resp.link_next_url is None:
                break
            next_url = resp.link_next_url
            if next_url.startswith("https://"):
                idx = next_url.find("/repos/")
                if idx < 0:
                    break
                path = next_url[idx:]
            else:
                path = next_url

    all_records: list[V6LedgerRecord] = []
    result_parts: list[ResultPartRecord] = []
    manifests: list[tuple[int, ResultManifestRecord]] = []
    review_records: list[tuple[int, UnresolvedResultRecord]] = []
    batch_plans: list[BatchPlanRecord] = []

    for idx, comment in enumerate(resolved_comments):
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
        for raw_line in body.splitlines():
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
                all_records.append(rec)
                if isinstance(rec, BatchPlanRecord) and rec.pr_head_sha == head_sha:
                    batch_plans.append(rec)
                elif isinstance(rec, ResultPartRecord) and rec.pr_head_sha == head_sha:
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
                    if (
                        canonical_sha256(_to_json_compatible(rec.findings_payload))
                        != rec.payload_sha256
                    ):
                        continue
                    if (
                        len(rec.findings_payload) == 1
                        and isinstance(rec.findings_payload[0], Mapping)
                        and rec.findings_payload[0].get("_v6_review_envelope")
                        == _REVIEW_ENVELOPE_VERSION
                    ):
                        review_records.append((idx, rec))

    repository = f"{owner}/{repo}"
    for idx, manifest in manifests:
        restored = _reconstruct_partitioned_review_result(
            repository=repository,
            pull_request=pull_request,
            manifest_rec=manifest,
            result_parts=result_parts,
        )
        if (
            restored is not None
            and len(restored.findings_payload) == 1
            and isinstance(restored.findings_payload[0], Mapping)
            and restored.findings_payload[0].get("_v6_review_envelope")
            == _REVIEW_ENVELOPE_VERSION
        ):
            review_records.append((idx, restored))

    batch_plans.extend(
        p
        for p in _reconstruct_batch_plan_manifests(all_records)
        if p.pr_head_sha == head_sha
    )
    latest_inv_sha: str | None = (
        batch_plans[-1].inventory_sha256 if batch_plans else None
    )
    if not review_records:
        return (), latest_inv_sha

    review_records.sort(key=lambda item: item[0])
    latest_payloads = tuple(review_records[-1][1].findings_payload)
    raw_inv = latest_payloads[0].get("inventory_sha256")
    if isinstance(raw_inv, str) and raw_inv.strip():
        latest_inv_sha = raw_inv.strip()
    return latest_payloads, latest_inv_sha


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
) -> V6PostDeliveryOutcome:
    """Execute v6 post-delivery thread resolution, check-run publishing, and auto-approval."""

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
    param_reassessed = frozenset(
        fp.strip().lower()
        for fp in reassessed_human_fingerprints
        if isinstance(fp, str) and fp.strip()
    )
    state_reassessed = (
        maintainer_state.reassessed_fingerprints_for_head(head_sha)
        if maintainer_state is not None
        else frozenset()
    )
    cleared_human_fps = param_reassessed | state_reassessed

    thread_payloads: Sequence[Mapping[str, Any]] = (
        recovery_outcome.published_payloads
        if isinstance(recovery_outcome, RecoveryCompleted)
        else ()
    )
    if (
        outcome_status == "completed"
        and (
            isinstance(recovery_outcome, RecoveryCompleted)
            or bool(extra_resolved_fingerprints)
        )
        and _has_capability(capabilities, "thread_resolve")
    ):
        resolved_thread_ids, thread_diags = _resolve_threads(
            dual_client=dual_client,
            owner=owner,
            repo=repo,
            repository_id=repository_id,
            pull_request=pull_request,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            effect_kind=effect_kind,
            effect_endpoint_id=effect_endpoint_id,
            published_payloads=thread_payloads,
            app_slug=app_slug,
            now_epoch=now_epoch,
            disposed_fps=disposed_fps,
            cleared_human_fps=cleared_human_fps,
            extra_resolved_fingerprints=extra_resolved_fingerprints,
        )
        diagnostics.extend(thread_diags)

    allow_check_and_approval = (
        not _is_reply_effect(effect_kind, effect_endpoint_id)
        or review_published_payloads is not None
    )
    effective_review_outcome: RecoveryCompleted | None = (
        recovery_outcome if isinstance(recovery_outcome, RecoveryCompleted) else None
    )
    effective_review_payloads: Sequence[Mapping[str, Any]] | None = (
        review_published_payloads
        if review_published_payloads is not None
        else (
            effective_review_outcome.published_payloads
            if effective_review_outcome is not None
            else None
        )
    )

    if _has_capability(capabilities, "check_publish") and allow_check_and_approval:
        check_run_id, check_conclusion, check_diags = _publish_check_run(
            dual_client=dual_client,
            owner=owner,
            repo=repo,
            head_sha=head_sha,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            outcome_status=outcome_status,
            recovery_outcome=recovery_outcome,
            configuration=effective_config,
            now_epoch=now_epoch,
            maintainer_state=maintainer_state,
            disposed_fps=disposed_fps,
            cleared_human_fps=cleared_human_fps,
            inventory_sha256=inventory_sha256,
            published_payloads=effective_review_payloads,
        )
        diagnostics.extend(check_diags)

    if (
        outcome_status == "completed"
        and (
            isinstance(recovery_outcome, RecoveryCompleted)
            or review_published_payloads is not None
        )
        and _auto_approve_enabled(effective_config)
        and allow_check_and_approval
        and _has_capability(capabilities, "review_publish")
    ):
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
            recovery_outcome=effective_review_outcome,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
            now_epoch=now_epoch,
            maintainer_state=maintainer_state,
            disposed_fps=disposed_fps,
            cleared_human_fps=cleared_human_fps,
            inventory_sha256=inventory_sha256,
            published_payloads=effective_review_payloads,
        )
        diagnostics.extend(approval_diags)

    return V6PostDeliveryOutcome(
        check_run_id=check_run_id,
        check_conclusion=check_conclusion,
        approval_review_id=approval_review_id,
        resolved_thread_ids=resolved_thread_ids,
        diagnostics=tuple(diagnostics),
    )
