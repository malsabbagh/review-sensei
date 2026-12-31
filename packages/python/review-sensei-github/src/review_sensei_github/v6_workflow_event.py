"""Bind the installed v6 callable to GitHub's event and live read-only PR evidence."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, TypeGuard
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from review_sensei.configuration import ProductConfiguration, ProviderEnvironment
from review_sensei.conversation import ConversationService
from review_sensei.disposition import parse_maintainer_command
from review_sensei.errors import ReviewInputError, ReviewSenseiError
from review_sensei.feedback import (
    FeedbackReference,
    FeedbackSelection,
    FeedbackSelector,
)
from review_sensei.outbound_privacy import (
    OutboundPrivacyRefused,
    refuse_opaque_outbound,
    require_outbound_clean,
)
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.presentation import escape_markdown_text
from review_sensei.providers.base import ReviewProvider
from review_sensei.providers.registry import default_registry

from .conversation import (
    ConversationPublisher,
    PreparedConversation,
    authorized_human_comment,
    has_standalone_sensei_mention,
)
from .errors import (
    GitHubConversationError,
    GitHubHTTPError,
    GitHubHTTPPermissionError,
    GitHubHTTPRateLimitError,
)
from .http import GitHubHttp
from .human_assessment import FeedbackBudgetHttp
from .trigger import issue_comment_requests_remaining, resolve_issue_comment
from .v6_autofix_ingress import AutofixHandler, refuse_reserved, route_autofix
from .v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    CredentialKind,
    GitHubEventKind,
    RepositoryVisibility,
)
from .v6_fresh_analysis import (
    V6FreshAnalysisError,
    _load_trusted_configuration,
    _resolve_trusted_v6_stages,
    compute_trusted_policy_and_config_digests,
    filtered_hosted_environ,
    materialize_v6_reassessment_diffs,
    v6_provider_settings,
)
from .v6_hosted_routing import (
    ROUTE_INPUTS,
    WORKFLOW_CREDENTIALS,
    bind_routes,
    verify_workflow_plan,
    workflow_plan_digest,
)
from .v6_reassessment_parts import PartJournal
from .v6_reassessment_progress import LOCAL_REFUSALS
from .v6_reassessment_target import V6ReassessmentTarget
from .v6_recovery_ledger import canonical_sha256
from .v6_reply_reassessment import (
    DEFAULT_APP_SLUG,
    V6ConcernAssessment,
    V6ReassessmentContext,
    V6ReassessmentOutcome,
    load_v6_reassessment_context,
    reassess_v6_human_reply,
)
from .v6_transport import DualCredentialTransport, classify_github_response

COMMENT_EVENTS = {
    GitHubEventKind.ISSUE_COMMENT,
    GitHubEventKind.PULL_REQUEST_REVIEW_COMMENT,
}
_SHA = re.compile("[0-9a-f]{40}")
_SHA256 = re.compile("[0-9a-f]{64}")
_REPO_SLUG = re.compile(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+")
_MAINTAINER_FORK_EVENTS = {
    GitHubEventKind.ISSUE_COMMENT,
    GitHubEventKind.WORKFLOW_DISPATCH,
}


def refuse(reason: str) -> ReviewInputError:
    return ReviewInputError(reason, diagnostic=reason)


def _positive(value: Any) -> TypeGuard[int]:
    return type(value) is int and value > 0


def _object(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise refuse("v6_event_binding_invalid")
    return value


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _WorkflowEventHttp(GitHubHttp):
    def _check_rate_limit(self, error: HTTPError, body: str) -> None:
        if error.code in (403, 429):
            try:
                classify_github_response(
                    error.code,
                    error.headers,
                    body,
                    credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
                    endpoint_id="workflow_event_read",
                )
            except GitHubHTTPPermissionError:
                # A genuine permission denial remains a status for the endpoint's own check.
                pass


def workflow_reader(api_url: str, repository: str) -> GitHubHttp:
    """Constrain all context preparation, including pagination, to same-repo GETs."""
    prefix = api_url.rstrip("/") + "/repos/" + repository + "/"
    opener = build_opener(_NoRedirect())

    def read(req: Request, *, timeout: float, **kwargs: Any):
        if req.get_method() != "GET" or not req.full_url.startswith(prefix):
            raise refuse("v6_untrusted_context_request")
        return opener.open(req, timeout=timeout)

    return _WorkflowEventHttp(api_url=api_url, opener=read)


@dataclass(frozen=True)
class WorkflowOperation:
    head_sha: str
    operation: str
    verify: Callable[[], None]
    source_id: int | None = None
    root_id: int | None = None
    source_digest: str | None = None
    conversation: Callable[[], PreparedConversation] | None = None
    reassessment_context: Callable[[], V6ReassessmentContext | None] | None = field(
        default=None, repr=False, compare=False
    )
    review_remaining: bool = False
    command_body: str | None = None
    command_actor: str | None = None
    command_actor_association: str | None = None
    command_actor_user_type: str | None = None
    command_kind: str | None = None
    base_sha: str | None = None
    full_rescan: bool = False
    targeted_reassessment: bool = False
    review_author: Mapping[str, Any] | None = field(
        default=None, repr=False, compare=False
    )
    targeted_feedback: (
        Callable[
            [str, ResourceBudgetTracker], tuple[FeedbackSelection, Callable[[], None]]
        ]
        | None
    ) = field(default=None, repr=False, compare=False)
    verify_targeted_result: Callable[[Mapping[str, Any]], None] | None = field(
        default=None, repr=False, compare=False
    )


_TRANSIENT_RETRY_SLEEP = time.sleep
_TRANSIENT_EVENT_HTTP_STATUSES = frozenset({500, 502, 503, 504})
EVENT_READ_ATTEMPTS = 3


def _request_with_transient_retry(
    http: GitHubHttp,
    method: str,
    path: str,
    *,
    token: str,
    max_attempts: int = EVENT_READ_ATTEMPTS,
) -> tuple[int, Any]:
    """Retry bounded transient 5xx responses without masking 403/429 rate-limit pauses."""

    last_status = 0
    last_data: Any = None
    for attempt in range(max_attempts):
        status, data = http.request(method, path, token=token)
        last_status, last_data = status, data
        if status not in _TRANSIENT_EVENT_HTTP_STATUSES or attempt + 1 >= max_attempts:
            return status, data
        _TRANSIENT_RETRY_SLEEP(0.5 * (attempt + 1))
    return last_status, last_data


def resolve_workflow_event(
    *,
    event: GitHubEventKind,
    payload: Mapping[str, Any],
    repository: str,
    repository_id: int,
    pull_request: int,
    expected_head: str,
    ref: str,
    http: GitHubHttp,
    token: str,
    workflow_token_transport: DualCredentialTransport | None = None,
    visibility: RepositoryVisibility = RepositoryVisibility.PUBLIC,
) -> WorkflowOperation:
    refuse_reserved(payload)
    repository_info = _object(payload.get("repository"))
    if (
        repository_info.get("full_name") != repository
        or type(repository_info.get("id")) is not int
        or repository_info["id"] != repository_id
        or repository_info.get("fork") is not False
    ):
        raise refuse("v6_event_binding_invalid")
    if event in {GitHubEventKind.ISSUE_COMMENT, GitHubEventKind.WORKFLOW_DISPATCH}:
        default_branch = repository_info.get("default_branch")
        if not default_branch or ref != f"refs/heads/{default_branch}":
            raise refuse("v6_untrusted_caller_ref")
    elif ref != f"refs/pull/{pull_request}/merge":
        raise refuse("v6_untrusted_caller_ref")

    def _is_fork_head(data: Mapping[str, Any]) -> bool:
        base_obj = data.get("base")
        base_repo = base_obj.get("repo") if isinstance(base_obj, dict) else None
        if (
            not isinstance(base_repo, dict)
            or base_repo.get("fork") is not False
            or type(base_repo.get("id")) is not int
            or base_repo["id"] != repository_id
            or base_repo.get("full_name") != repository
        ):
            raise refuse("v6_untrusted_head_repository")
        head_obj = data.get("head")
        head_repo = head_obj.get("repo") if isinstance(head_obj, dict) else None
        head_full_name = (
            head_repo.get("full_name") if isinstance(head_repo, dict) else None
        )
        if (
            not isinstance(head_repo, dict)
            or not isinstance(head_repo.get("fork"), bool)
            or not _positive(head_repo.get("id"))
            or not isinstance(head_full_name, str)
            or _REPO_SLUG.fullmatch(head_full_name) is None
        ):
            raise refuse("v6_untrusted_head_repository")
        return (
            head_repo["fork"] is not False
            or head_repo["id"] != repository_id
            or head_full_name != repository
        )

    def live_pr() -> dict[str, Any]:
        status, data = _request_with_transient_retry(
            http,
            "GET",
            http.repository_path(repository, f"/pulls/{pull_request}"),
            token=token,
        )
        if (
            status != 200
            or not isinstance(data, dict)
            or type(data.get("number")) is not int
            or data["number"] != pull_request
        ):
            raise refuse("v6_pr_metadata_invalid")
        if data.get("state") != "open" or data.get("draft") is not False:
            raise refuse("v6_pr_not_reviewable")
        if _is_fork_head(data):
            if event not in _MAINTAINER_FORK_EVENTS:
                raise refuse("v6_untrusted_head_repository")
            verify_maintainer()
        return data

    def verify_maintainer() -> None:
        sender = _object(payload.get("sender"))
        login = sender.get("login")
        if (
            sender.get("type") != "User"
            or not _positive(sender.get("id"))
            or not isinstance(login, str)
            or not re.fullmatch(r"[A-Za-z0-9-]{1,39}", login)
            or os.environ.get("GITHUB_ACTOR") != login
            or os.environ.get("GITHUB_ACTOR_ID") != str(sender["id"])
            or os.environ.get("GITHUB_TRIGGERING_ACTOR") != login
        ):
            raise refuse("v6_rescan_actor_invalid")
        status, permission = _request_with_transient_retry(
            http,
            "GET",
            http.repository_path(repository, f"/collaborators/{login}/permission"),
            token=token,
        )
        if (
            status != 200
            or not isinstance(permission, dict)
            or permission.get("permission") not in {"admin", "maintain", "write"}
            or _object(permission.get("user")).get("id") != sender["id"]
        ):
            raise refuse("v6_rescan_permission_unverified")

    raw_head_repo: Any = None
    if event is GitHubEventKind.WORKFLOW_DISPATCH:
        verify_maintainer()
        inputs = _object(payload.get("inputs"))
        raw_head_repo = inputs.get("head_repository")
        if (
            str(inputs.get("pull_request_number")) != str(pull_request)
            or inputs.get("operation", "review") != "review"
            or (
                raw_head_repo not in (None, "")
                and (
                    not isinstance(raw_head_repo, str)
                    or _REPO_SLUG.fullmatch(raw_head_repo) is None
                )
            )
        ):
            raise refuse("v6_dispatch_binding_invalid")
    elif event is GitHubEventKind.ISSUE_COMMENT:
        issue = _object(payload.get("issue"))
        if issue.get("number") != pull_request or not isinstance(
            issue.get("pull_request"), dict
        ):
            raise refuse("v6_comment_outside_pr")
    else:
        event_pr = _object(payload.get("pull_request"))
        event_head = _object(event_pr.get("head"))
        if (
            event_pr.get("number") != pull_request
            or event_head.get("sha") != expected_head
            or _object(event_head.get("repo")).get("id") != repository_id
        ):
            raise refuse("v6_event_binding_invalid")
        if event is GitHubEventKind.PULL_REQUEST and payload.get("action") not in {
            "opened",
            "reopened",
            "synchronize",
            "ready_for_review",
        }:
            raise refuse("v6_event_binding_invalid")
    pull = live_pr()
    is_fork_head = _is_fork_head(pull)
    if (
        event is GitHubEventKind.WORKFLOW_DISPATCH
        and raw_head_repo not in (None, "")
        and raw_head_repo
        != _object(_object(pull.get("head")).get("repo")).get("full_name")
    ):
        raise refuse("v6_dispatch_binding_invalid")
    allow_fork_head = event is GitHubEventKind.ISSUE_COMMENT and is_fork_head
    review_author = pull.get("user")
    if not isinstance(review_author, Mapping):
        review_author = None
    head = _object(pull.get("head")).get("sha")
    raw_base = _object(pull.get("base")).get("sha")
    base = raw_base if isinstance(raw_base, str) and _SHA.fullmatch(raw_base) else None
    if (
        not isinstance(head, str)
        or not _SHA.fullmatch(head)
        or (expected_head and expected_head != head)
    ):
        raise refuse("v6_pr_head_mismatch")

    def verify_head() -> None:
        current = live_pr()
        if current["head"]["sha"] != head:
            raise refuse("v6_pr_head_mismatch")
        if base is not None and _object(current.get("base")).get("sha") != base:
            raise refuse("v6_pr_base_mismatch")

    if event not in COMMENT_EVENTS:
        review_remaining = False
        if event is GitHubEventKind.WORKFLOW_DISPATCH:
            raw_remaining = inputs.get("review_remaining")
            if raw_remaining in (None, ""):
                review_remaining = False
            elif isinstance(raw_remaining, bool):
                review_remaining = raw_remaining
            elif isinstance(raw_remaining, str) and raw_remaining.strip().lower() in {
                "true",
                "false",
            }:
                review_remaining = raw_remaining.strip().lower() == "true"
            else:
                raise refuse("v6_dispatch_binding_invalid")

        def verify_review() -> None:
            verify_head()
            if event is GitHubEventKind.WORKFLOW_DISPATCH:
                verify_maintainer()

        return WorkflowOperation(
            head,
            "review",
            verify_review,
            review_author=review_author,
            review_remaining=review_remaining,
            base_sha=base,
            full_rescan=event is GitHubEventKind.WORKFLOW_DISPATCH
            and not review_remaining,
        )
    comment = _object(payload.get("comment"))
    author = _object(comment.get("user"))
    actor_id = author.get("id")
    source_id, updated_at, body = (
        comment.get("id"),
        comment.get("updated_at"),
        comment.get("body"),
    )
    if (
        payload.get("action") != "created"
        or not _positive(source_id)
        or not _positive(actor_id)
        or _object(payload.get("sender")).get("id") != actor_id
        or author.get("type") != "User"
        or not authorized_human_comment(comment, app_slug="reviewsensei[bot]")
        or not isinstance(updated_at, str)
        or not updated_at
        or not isinstance(body, str)
        or not has_standalone_sensei_mention(body)
    ):
        raise refuse("v6_mention_unauthorized")
    inline = event is GitHubEventKind.PULL_REQUEST_REVIEW_COMMENT
    raw_root = comment.get("in_reply_to_id") if inline else None
    root = source_id if raw_root is None else raw_root
    if not _positive(root):
        raise refuse("v6_invalid_thread_root")
    kind = "inline" if inline else "issue"
    body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    digest = canonical_sha256(
        [
            repository_id,
            pull_request,
            kind,
            source_id,
            root,
            actor_id,
            updated_at,
            body_hash,
        ]
    )
    publisher = ConversationPublisher(http=http)

    def prepare(*, defer: bool) -> PreparedConversation:
        try:
            result = publisher.prepare_context(
                token=token,
                repository=repository,
                repository_id=repository_id,
                pull_request=pull_request,
                source_kind=kind,
                source_comment_id=source_id,
                source_updated_at=updated_at,
                source_body_sha256=body_hash,
                source_actor_id=actor_id,
                root_comment_id=root,
                app_slug="reviewsensei[bot]",
                expected_head_sha=head,
                defer_evidence=defer,
                allow_fork_head=allow_fork_head,
            )
        except GitHubHTTPRateLimitError:
            raise
        except (GitHubConversationError, GitHubHTTPError) as exc:
            raise refuse("v6_mention_binding_invalid") from exc
        if not isinstance(result, PreparedConversation):
            raise refuse("v6_mention_" + result.status)
        return result

    def verify_source() -> None:
        verify_head()
        prepare(defer=True)

    prepare(defer=True)

    def verify_target_actor() -> None:
        try:
            verify_maintainer()
        except ReviewInputError:
            raise refuse("v6_reassessment_target_unauthorized") from None

    targeted = V6ReassessmentTarget.parse(body)
    target = targeted[0] if targeted is not None else None
    if target is not None:
        if target.head_sha != head or base is None:
            raise refuse("v6_reassessment_target_stale")
        verify_target_actor()
    is_command = False
    if not inline:
        try:
            route = resolve_issue_comment(body, pull).operation
        except ValueError as exc:
            raise refuse("v6_mention_review_target_invalid") from exc
        if route == "review":
            is_remaining = issue_comment_requests_remaining(body)
            if comment.get("created_at") != updated_at:
                raise refuse("v6_mention_edited_rescan")
            verify_maintainer()

            def verify_rescan() -> None:
                verify_source()
                verify_maintainer()

            return WorkflowOperation(
                head,
                route,
                verify_rescan,
                source_id,
                review_author=review_author,
                review_remaining=is_remaining,
                base_sha=base,
                full_rescan=not is_remaining,
            )
        if route == "command":
            is_command = True
            try:
                parse_maintainer_command(body, actor=author["login"], head_sha=head)
            except ReviewInputError:
                pass
    else:
        try:
            is_command = (
                parse_maintainer_command(body, actor=author["login"], head_sha=head)
                is not None
            )
        except ReviewInputError:
            is_command = True

    if is_command:
        if (
            comment.get("created_at") is not None
            and comment.get("created_at") != updated_at
        ):
            raise refuse("v6_mention_edited_rescan")
        verify_maintainer()

        def verify_command() -> None:
            verify_source()
            verify_maintainer()

        assoc = comment.get("author_association")
        user_type = author.get("type")
        return WorkflowOperation(
            head,
            "command",
            verify_command,
            source_id,
            root,
            digest,
            command_body=body,
            command_actor=author["login"],
            command_actor_association=assoc if isinstance(assoc, str) else None,
            command_actor_user_type=user_type if isinstance(user_type, str) else None,
            command_kind=kind,
            base_sha=base,
        )

    def materialize(
        live_base: str | None, required_paths: Sequence[str]
    ) -> Mapping[str, str]:
        if base is None or live_base != base:
            raise refuse("v6_pr_base_mismatch")
        if workflow_token_transport is None:
            raise refuse("v6_reassessment_diff_unverified")
        owner, repo = repository.split("/", 1)
        return materialize_v6_reassessment_diffs(
            workflow_token_transport=workflow_token_transport,
            owner=owner,
            repo=repo,
            base_sha=base,
            head_sha=head,
            required_paths=required_paths,
            event=event,
            visibility=visibility,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            pull_request=pull_request,
        )

    def load_reassessment() -> V6ReassessmentContext | None:
        return load_v6_reassessment_context(
            http=http,
            token=token,
            repository=repository,
            pull_request=pull_request,
            head_sha=head,
            human_reply=body,
            target=target,
            current_mention_digest=digest,
            app_slug=DEFAULT_APP_SLUG,
            include_published_reviews=False,
            materialize=materialize if workflow_token_transport is not None else None,
        )

    def selected_feedback(
        instance: str, tracker: ResourceBudgetTracker
    ) -> tuple[FeedbackSelection, Callable[[], None]]:
        from .v6_feedback_sources import V6FeedbackSourceReader

        if base is None:
            raise refuse("v6_reassessment_target_stale")
        trigger = FeedbackReference(kind, source_id, updated_at)
        selector = FeedbackSelector(
            repository, pull_request, base, head, trigger, (trigger,), (instance,)
        )
        reader = V6FeedbackSourceReader(
            http=FeedbackBudgetHttp(
                http=http, before_read=lambda: min(60.0, tracker.remaining_seconds())
            )
        )
        feedback = reader.load(
            token=token,
            repository_id=repository_id,
            operation=operation,
            selector=selector,
            allow_fork_head=allow_fork_head,
        )

        def revalidate() -> None:
            reader.revalidate(
                token=token,
                repository_id=repository_id,
                operation=operation,
                selector=selector,
                feedback=feedback,
                allow_fork_head=allow_fork_head,
            )

        return feedback, revalidate

    def verify_reply() -> None:
        verify_source()
        if target is not None:
            verify_target_actor()

    def verify_targeted_result(result: Mapping[str, Any]) -> None:
        if target is None:
            raise refuse("v6_reassessment_target_result_unverified")
        reassessment = result.get("reassessment")
        scope = (
            reassessment.get("target") if isinstance(reassessment, Mapping) else None
        )
        if (
            not isinstance(reassessment, Mapping)
            or not isinstance(scope, Mapping)
            or scope.get("base_sha") != base
            or reassessment.get("head_sha") != head
            or result.get("source") != digest
            or any(
                not isinstance(scope.get(key), str) or not _SHA256.fullmatch(scope[key])
                for key in (
                    "instance",
                    "authority_sha256",
                    "selection_sha256",
                    "file_evidence_sha256",
                )
            )
        ):
            raise refuse("v6_reassessment_target_result_unverified")
        checked = load_v6_reassessment_context(
            http=http,
            token=token,
            repository=repository,
            pull_request=pull_request,
            head_sha=head,
            target=target,
            current_mention_digest=digest,
            target_binding_only=True,
            include_published_reviews=False,
        ).targeted_inventory
        if checked is None or (
            checked.instance != scope.get("instance")
            or checked.authority_sha256 != scope.get("authority_sha256")
        ):
            raise refuse("v6_reassessment_target_result_unverified")
        cleared = reassessment.get("cleared_fingerprints")
        resolved = result.get("resolved_finding_fingerprints", [])
        if cleared not in ([], [checked.instance]) or resolved not in ([], cleared):
            raise refuse("v6_reassessment_target_result_unverified")
        remaining = [fp for fp in checked.pending_fingerprints if fp not in cleared]
        if reassessment.get(
            "remaining_pending_fingerprints"
        ) != remaining or reassessment.get("all_pending_cleared") is not (
            not remaining
        ):
            raise refuse("v6_reassessment_target_result_unverified")

    def verify_scoped_result(result: Mapping[str, Any]) -> None:
        if target is not None:
            verify_targeted_result(result)
            return
        assessment = result.get("reassessment")
        if (
            not isinstance(assessment, Mapping)
            or assessment.get("head_sha") != head
            or result.get("source") != digest
        ):
            raise refuse("v6_reassessment_queue_unverified")
        checked_ctx = load_v6_reassessment_context(
            http=http,
            token=token,
            repository=repository,
            pull_request=pull_request,
            head_sha=head,
            current_mention_digest=digest,
            fair_binding_only=True,
            include_published_reviews=False,
        )
        if "progress" not in assessment and "authority_sha256" in assessment:
            expected_authority = assessment.get("authority_sha256")
            if (
                not isinstance(expected_authority, str)
                or checked_ctx.authority_sha256 != expected_authority
            ):
                raise refuse("v6_reassessment_target_result_unverified")
            return
        checked = checked_ctx.fair_turn
        if checked is None or not checked.agrees(result):
            raise refuse("v6_reassessment_queue_unverified")

    operation = WorkflowOperation(
        head,
        kind + "_reply",
        verify_reply,
        source_id,
        root,
        digest,
        lambda: prepare(defer=target is not None),
        reassessment_context=load_reassessment,
        base_sha=base,
        targeted_reassessment=target is not None,
        targeted_feedback=selected_feedback if target is not None else None,
        verify_targeted_result=verify_scoped_result,
    )
    return operation


def _analyze_targeted_mention(
    operation: WorkflowOperation,
    *,
    create_provider: Callable[[], ReviewProvider],
    model: str | None,
    tracker: ResourceBudgetTracker,
    journal: PartJournal | None = None,
) -> tuple[tuple[dict[str, Any], ...], tuple[str, ...]]:
    assert operation.source_digest is not None
    try:
        assert operation.reassessment_context is not None
        assert operation.targeted_feedback is not None
        context = operation.reassessment_context()
        inventory = context.targeted_inventory if context is not None else None
        if (
            context is None
            or inventory is None
            or len(context.pending_findings) != 1
            or context.pending_findings[0].fingerprint != inventory.instance
        ):
            raise refuse("v6_reassessment_target_inventory_unverified")
        finding = context.pending_findings[0]
        patch = context.file_diffs.get(finding.path)
        if not patch:
            raise refuse("v6_reassessment_diff_unverified")
        feedback, revalidate = operation.targeted_feedback(inventory.instance, tracker)
        parsed = V6ReassessmentTarget.parse(feedback.sources[0].body)
        if parsed is None:
            raise refuse("v6_reassessment_target_request_invalid")
        if journal is not None:
            authority = canonical_sha256(
                [
                    inventory.instance,
                    inventory.authority_sha256,
                    feedback.digest,
                    operation.source_digest,
                ]
            )
            if journal.authority and journal.authority != authority:
                raise refuse("v6_reassessment_target_inventory_unverified")
            journal.authority = authority
        outcome = reassess_v6_human_reply(
            journal=journal,
            provider=create_provider(),
            context=context,
            human_reply=parsed[1],
            model=model,
            tracker=tracker,
        )
        if outcome.provider_calls == 0:
            raise refuse(
                (outcome.assessments[0].diagnostic if outcome.assessments else None)
                or "v6_reassessment_diff_unverified"
            )
        revalidate()
    except GitHubHTTPRateLimitError as exc:
        if tracker.provider_calls:
            raise V6FreshAnalysisError(
                "v6_reassessment_source_recheck_throttled",
                provider_calls=tracker.provider_calls,
            ) from exc
        raise
    except ReviewSenseiError as exc:
        raise V6FreshAnalysisError(
            getattr(exc, "diagnostic", None)
            or "v6_reassessment_target_result_unverified",
            provider_calls=tracker.provider_calls,
        ) from exc

    remaining = tuple(
        fp
        for fp in inventory.pending_fingerprints
        if fp not in outcome.cleared_fingerprints
    )
    selected = parsed[0].reference.upper()
    replied = "cleared" if outcome.cleared_fingerprints else "still pending"
    body = (
        f"Reassessed `{selected}` on `{operation.head_sha[:12]}`: {replied}. "
        f"{len(remaining)} human finding(s) remain pending on this commit. "
        "The other findings were not reassessed. All approval requirements still apply."
    )
    reassessment = {
        **outcome.to_reassessment_dict(),
        "remaining_pending_fingerprints": list(remaining),
        "all_pending_cleared": not remaining,
        "target": {
            "instance": inventory.instance,
            "base_sha": context.base_sha,
            "authority_sha256": inventory.authority_sha256,
            "selection_sha256": feedback.digest,
            "file_evidence_sha256": canonical_sha256([finding.path, patch]),
        },
    }
    payload: dict[str, Any] = {
        "schema": "reviewsensei:v6:mention-reply:v1",
        "kind": operation.operation,
        "source": operation.source_digest,
        "source_id": operation.source_id,
        "root_id": operation.root_id,
        "body": body,
        "resolve": False,
        "provider_calls": outcome.provider_calls,
        "reassessment": reassessment,
    }
    if outcome.resolved_inline_fingerprints:
        payload["resolved_finding_fingerprints"] = list(
            outcome.resolved_inline_fingerprints
        )
    # The existing reply intent/receipt uses the exact source digest. Scope
    # and selected evidence are additional protected fields in its payload.
    return (payload,), (operation.source_digest,)


def _assess_fair_turn(
    context: V6ReassessmentContext,
    provider: ReviewProvider,
    human_reply: str,
    model: str | None,
    tracker: ResourceBudgetTracker,
) -> tuple[V6ReassessmentOutcome, dict[str, Any]]:
    """Admit whole findings only. Shrinking a rejected window never repeats a paid call."""
    turn = context.fair_turn
    assert turn is not None
    window = context.pending_findings
    deferred: list[V6ConcernAssessment] = []
    outcome = V6ReassessmentOutcome(head_sha=context.head_sha)
    while window:
        group = window
        while True:
            try:
                candidate = reassess_v6_human_reply(
                    provider=provider,
                    context=replace(context, pending_findings=group),
                    human_reply=human_reply,
                    model=model,
                    tracker=tracker,
                )
                if candidate.provider_calls:
                    outcome = candidate
                    break
                diagnostics = [row.diagnostic for row in candidate.assessments]
                if len(diagnostics) != len(group) or any(
                    code not in LOCAL_REFUSALS for code in diagnostics
                ):
                    raise refuse("v6_reassessment_queue_unverified")
                reason = diagnostics[0]
            except ReviewInputError as exc:
                if tracker.provider_calls or exc.diagnostic not in LOCAL_REFUSALS:
                    raise
                reason = exc.diagnostic
            if reason not in LOCAL_REFUSALS:
                raise refuse("v6_reassessment_queue_unverified")
            if len(group) == 1:
                deferred.append(
                    V6ConcernAssessment(
                        group[0].fingerprint,
                        "unresolved",
                        "Complete current evidence was not admitted; the finding remains pending.",
                        "",
                        "",
                        diagnostic=reason,
                    )
                )
                break
            # No inference started. Isolate the first admissible whole group,
            # or prove a particular singleton cannot fit. Never clip a patch.
            group = group[: max(1, len(group) // 2)]
        if outcome.provider_calls:
            break
        window = window[len(group) :]
    rows = (*deferred, *outcome.assessments)
    visited = tuple(item.fingerprint for item in rows)
    remaining = tuple(i for i in turn.pending if i not in outcome.cleared_fingerprints)
    assessed = sum(row.diagnostic is None for row in outcome.assessments)
    body = (
        f"Reassessed {assessed} of {len(turn.pending)} pending findings on `{context.head_sha[:12]}`. "
        f"{len(outcome.cleared_fingerprints)} cleared; {len(remaining)} still pending. "
        + (
            f"{len(deferred)} could not be assessed with complete evidence and remain open. "
            if deferred
            else ""
        )
        + (
            "A new authorized reply continues with the next findings. "
            if len(visited) < len(turn.pending)
            else ""
        )
        + "All approval requirements still apply."
    )
    return replace(
        outcome,
        assessments=rows,
        remaining_pending_fingerprints=remaining,
        all_pending_cleared=not remaining,
        reply_body=body,
    ), turn.marker(visited, not outcome.provider_calls)


def _verify_mention_handoff(payload: object, tracker: ResourceBudgetTracker) -> None:
    try:
        require_outbound_clean(payload, surface="hosted_mention_handoff")
    except OutboundPrivacyRefused:
        raise V6FreshAnalysisError(
            "sanitization_unavailable", provider_calls=tracker.provider_calls
        ) from None


def analyze_mention(
    operation: WorkflowOperation,
    configuration: ProductConfiguration,
    *,
    provider: str | None = None,
    model: str | None = None,
    provider_base_url: str | None = None,
    allow_custom_endpoint: bool = False,
    expected_plan_sha: str | None = None,
    journal: PartJournal | None = None,
    reassessment_context: V6ReassessmentContext | None = None,
    http: GitHubHttp | None = None,
    token: str | None = None,
    repository: str | None = None,
    pull_request: int | None = None,
    human_reply: str | None = None,
    app_slug: str = DEFAULT_APP_SLUG,
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
) -> tuple[tuple[dict[str, Any], ...], tuple[str, ...]]:
    """Prepare authorized live context only when the PR ledger requests a fresh result."""
    if journal is not None:
        refuse_opaque_outbound()
    assert operation.conversation is not None and operation.source_digest is not None
    plan, settings = v6_provider_settings(
        configuration,
        provider=provider,
        model=model,
        provider_base_url=provider_base_url,
        allow_custom_endpoint=allow_custom_endpoint,
        expected_plan_sha=expected_plan_sha,
        journal_plan_sha=journal.provider_plan if journal else None,
    )
    if journal is not None:
        journal.provider_plan = verify_workflow_plan(
            replace(
                plan,
                base_url=settings.base_url
                if settings.base_url is not None
                else plan.base_url,
                # Match the exact legacy invocation identity verified before
                # selecting the credential, including its inert CLI flag.
                allow_custom_endpoint=bool(allow_custom_endpoint)
                or settings.allow_custom_endpoint,
            ),
            expected_plan_sha=expected_plan_sha,
            journal_plan_sha=journal.provider_plan,
        )
    prepared = None
    tracker = ResourceBudgetTracker(
        ResourceBudget.create(
            max_provider_calls=configuration.advanced.resources.max_provider_calls
            or ResourceBudget.create().max_provider_calls
        )
    )

    if operation.targeted_feedback is not None:
        settings = plan.settings_for("reassessment", settings)
        targeted_payload, digests = _analyze_targeted_mention(
            operation,
            journal=journal,
            create_provider=lambda: default_registry().create(settings),
            model=settings.model,
            tracker=tracker,
        )
        _verify_mention_handoff(targeted_payload, tracker)
        return targeted_payload, digests

    effective_reassessment_ctx: V6ReassessmentContext | None = None
    if operation.operation in {"issue_reply", "inline_reply"}:
        # Fail closed when pending needs_human state cannot be verified so
        # transient/API lookup errors never degrade reassessment into ordinary chat.
        try:
            if reassessment_context is not None:
                effective_reassessment_ctx = reassessment_context
            elif http is not None and token is not None and repository:
                if pull_request is None:
                    prepared = operation.conversation()
                effective_pr = (
                    pull_request
                    if prepared is None
                    else prepared.context.pull_request_number
                )
                if type(effective_pr) is int and effective_pr > 0:
                    effective_reassessment_ctx = load_v6_reassessment_context(
                        http=http,
                        token=token,
                        repository=repository,
                        pull_request=effective_pr,
                        head_sha=operation.head_sha,
                        human_reply=human_reply,
                        app_slug=app_slug,
                        expected_app_id=expected_app_id,
                        expected_bot_login=expected_bot_login,
                        expected_bot_user_id=expected_bot_user_id,
                        include_published_reviews=False,
                    )
            elif operation.reassessment_context is not None:
                effective_reassessment_ctx = operation.reassessment_context()
        except ReviewSenseiError as exc:
            raise V6FreshAnalysisError(
                getattr(exc, "diagnostic", None) or "v6_reassessment_context_failed",
                provider_calls=tracker.provider_calls,
            ) from exc

    if (
        effective_reassessment_ctx is not None
        and effective_reassessment_ctx.pending_findings
    ):
        effective_reply_text = (
            human_reply
            if human_reply is not None
            else effective_reassessment_ctx.human_reply
        )
        if (
            not isinstance(effective_reply_text, str)
            or not effective_reply_text.strip()
        ):
            raise V6FreshAnalysisError(
                "v6_reassessment_human_reply_missing",
                provider_calls=tracker.provider_calls,
            )
        try:
            # Recheck the live PR and source after materializing both Git blobs,
            # before paying for inference or saving its evidence.
            operation.verify()
            progress = None
            settings = plan.settings_for("reassessment", settings)
            reviewer = default_registry().create(settings)
            if effective_reassessment_ctx.fair_turn is not None:
                policy_digest, config_digest = (
                    compute_trusted_policy_and_config_digests(
                        configuration,
                        provider_name=provider,
                        model_name=model,
                        base_url=provider_base_url,
                        allow_custom_endpoint=allow_custom_endpoint,
                        environ=filtered_hosted_environ(),
                    )
                )
                digests = effective_reassessment_ctx.fair_review_digests
                if (
                    f"v6:policy_digest:{policy_digest}" not in digests
                    or f"v6:configuration_digest:{config_digest}" not in digests
                ):
                    raise refuse("v6_reassessment_queue_unverified")
                outcome, progress = _assess_fair_turn(
                    effective_reassessment_ctx,
                    reviewer,
                    effective_reply_text,
                    settings.model,
                    tracker,
                )
            else:
                outcome = reassess_v6_human_reply(
                    provider=reviewer,
                    context=effective_reassessment_ctx,
                    human_reply=effective_reply_text,
                    model=settings.model,
                    tracker=tracker,
                )
        except ReviewSenseiError as exc:
            raise V6FreshAnalysisError(
                getattr(exc, "diagnostic", None) or "v6_mention_analysis_failed",
                provider_calls=tracker.provider_calls,
            ) from exc
        if outcome.provider_calls == 0 and progress is None:
            diagnostic = (
                outcome.assessments[0].diagnostic if outcome.assessments else None
            )
            raise V6FreshAnalysisError(
                diagnostic or "v6_reassessment_diff_unverified", provider_calls=0
            )
        reassessment_text = escape_markdown_text(outcome.reply_body)
        reassessment_payload: dict[str, Any] = {
            "schema": "reviewsensei:v6:mention-reply:v1",
            "kind": operation.operation,
            "source": operation.source_digest,
            "source_id": operation.source_id,
            "root_id": operation.root_id,
            "body": reassessment_text,
            "resolve": False,
            "provider_calls": outcome.provider_calls,
            "reassessment": {
                **outcome.to_reassessment_dict(),
                **(
                    {"progress": progress}
                    if progress is not None
                    else (
                        {
                            "authority_sha256": effective_reassessment_ctx.authority_sha256
                        }
                        if effective_reassessment_ctx.authority_sha256 is not None
                        else {}
                    )
                ),
            },
        }
        if outcome.resolved_inline_fingerprints:
            reassessment_payload["resolved_finding_fingerprints"] = list(
                outcome.resolved_inline_fingerprints
            )
        _verify_mention_handoff(reassessment_payload, tracker)
        return (reassessment_payload,), (operation.source_digest,)

    try:
        if prepared is None:
            prepared = operation.conversation()
        settings = plan.settings_for("reply", settings)
        reply = ConversationService(default_registry().create(settings)).reply(
            prepared.context,
            model=settings.model,
            tracker=tracker,
        )
    except ReviewSenseiError as exc:
        raise V6FreshAnalysisError(
            getattr(exc, "diagnostic", None) or "v6_mention_analysis_failed",
            provider_calls=tracker.provider_calls,
        ) from exc
    text = escape_markdown_text(reply.body)
    payload = {
        "schema": "reviewsensei:v6:mention-reply:v1",
        "kind": operation.operation,
        "source": operation.source_digest,
        "source_id": operation.source_id,
        "root_id": operation.root_id,
        "body": text,
        "resolve": bool(reply.resolve),
        "provider_calls": tracker.provider_calls,
    }
    _verify_mention_handoff(payload, tracker)
    return (payload,), (operation.source_digest,)


def read_event_payload(path: Path) -> dict[str, Any]:
    """Bound the entire event and forbid duplicate keys hiding an earlier intent."""

    def unique_object(entries: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(entries)
        if len(entries) != len(result):
            raise ValueError
        return result

    try:
        if not path.is_file():
            raise OSError
        with path.open("rb") as source:
            data = source.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise OSError
        payload = _object(json.loads(data, object_pairs_hook=unique_object))
    except OSError:
        raise refuse("v6_event_unavailable_or_oversized") from None
    except (ValueError, RecursionError):
        raise refuse("v6_event_binding_invalid") from None
    # A PR edit can carry a prior description in the same changes field.
    if "comment" not in payload:
        return payload
    # Bound both spellings before scanning an edited comment for commands.
    changes = payload.get("changes")
    previous = changes.get("body") if isinstance(changes, dict) else None
    for item, name in ((payload.get("comment"), "body"), (previous, "from")):
        text = item.get(name) if isinstance(item, dict) else None
        if isinstance(text, str) and len(text) > 65_536:
            raise refuse("v6_event_unavailable_or_oversized")
    return payload


def read_workflow_event(
    path: Path,
    *,
    event: GitHubEventKind,
    repository: str,
    repository_id: int,
    pull_request: int,
    expected_head: str,
    api_url: str,
    token: str,
    workflow_token_transport: DualCredentialTransport | None = None,
    visibility: RepositoryVisibility = RepositoryVisibility.PUBLIC,
) -> WorkflowOperation:
    if (
        os.environ.get("GITHUB_EVENT_NAME") != event.value
        or os.environ.get("GITHUB_REPOSITORY") != repository
        or os.environ.get("GITHUB_REPOSITORY_ID") != str(repository_id)
    ):
        raise refuse("v6_actions_context_mismatch")
    return resolve_workflow_event(
        event=event,
        payload=read_event_payload(path),
        repository=repository,
        repository_id=repository_id,
        pull_request=pull_request,
        expected_head=expected_head,
        ref=os.environ.get("GITHUB_REF", ""),
        http=workflow_reader(api_url, repository),
        token=token,
        workflow_token_transport=workflow_token_transport,
        visibility=visibility,
    )


def _planning_environment() -> Mapping[str, str]:
    """Read declared route inputs only. No provider credential is visible."""
    return ProviderEnvironment(filtered_hosted_environ(), allowed=ROUTE_INPUTS)


def check_hosted_routes(arguments: Sequence[str]) -> int:
    """Inspect trusted role requirements without event, token or output-file access."""
    from .v6_hosted_roles import ISOLATED, RoleSetupError, inspect_hosted_roles

    usage = "usage: review-sensei-github check-hosted-routes --policy-root DIR --policy-sha256 HEX"
    if list(arguments) in (["--help"], ["-h"]):
        print(usage)
        return 0
    if (
        len(arguments) != 4
        or arguments[0] != "--policy-root"
        or not arguments[1]
        or arguments[2] != "--policy-sha256"
        or not _SHA256.fullmatch(arguments[3])
    ):
        print(usage, file=sys.stderr)
        return 2
    try:
        environment = _planning_environment()
        if any(environment.get(key, "").strip() for key in ROUTE_INPUTS):
            raise RoleSetupError("v6_role_overrides_forbidden")
        inspected = inspect_hosted_roles(Path(arguments[1]), arguments[3])
    except RoleSetupError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except (OSError, ValueError, ReviewSenseiError):
        print("v6_role_policy_invalid", file=sys.stderr)
        return 2
    print(json.dumps(inspected.report(), sort_keys=True))
    return 2 if ISOLATED in inspected.roles else 0


def plan_workflow(
    *,
    autofix_handler: AutofixHandler | None = None,
    autofix_apply_handler: AutofixHandler | None = None,
    autofix_direct_handler: AutofixHandler | None = None,
) -> None:
    """Bind the configured provider and runner kind to a verified PR head."""
    env = os.environ
    if route_autofix(
        read_event_payload(Path(env["GITHUB_EVENT_PATH"])),
        env,
        propose=autofix_handler,
        apply=autofix_apply_handler,
        direct=autofix_direct_handler,
    ):
        return
    event = GitHubEventKind(env["EVENT_KIND"])
    operation = read_workflow_event(
        Path(env["GITHUB_EVENT_PATH"]),
        event=event,
        repository=env["REPOSITORY"],
        repository_id=int(env["REPOSITORY_ID"]),
        pull_request=int(env["PULL_REQUEST"]),
        expected_head=env["HEAD_SHA"],
        api_url=env["GITHUB_API_URL"],
        token=env["GITHUB_TOKEN"],
    )
    config = _load_trusted_configuration(Path(env["POLICY_ROOT"]))
    plan = bind_routes(
        config,
        environ=_planning_environment(),
        stages=_resolve_trusted_v6_stages(config, policy_root=Path(env["POLICY_ROOT"])),
    )
    if plan.credential_required and plan.credential_env not in WORKFLOW_CREDENTIALS:
        raise refuse("v6_undeclared_provider_credential")
    if plan.runner_kind not in {"hosted", "local"}:
        raise refuse("v6_unsupported_runner_kind")
    enabled = (
        config.github.operation_entry == "enabled"
        and (event != GitHubEventKind.PULL_REQUEST or config.github.automatic_reviews)
        and (
            operation.operation not in {"issue_reply", "inline_reply"}
            or config.github.mentions
        )
    )
    with Path(env["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        print("head_sha=" + operation.head_sha, file=output)
        digest = workflow_plan_digest(
            plan, policy_commit=env.get("V6_EXPECTED_POLICY_COMMIT")
        )
        print("plan_sha=" + digest, file=output)
        print(
            "credential="
            + ((plan.credential_env or "") if plan.credential_required else ""),
            file=output,
        )
        print("runner_kind=" + plan.runner_kind, file=output)
        print("enabled=" + str(enabled).lower(), file=output)
        print("artifacts=" + config.github.artifacts, file=output)


def main(argv: Sequence[str] = ()) -> None:
    if argv:
        if argv[0] != "check-hosted-routes":
            raise SystemExit(2)
        raise SystemExit(check_hosted_routes(argv[1:]))
    plan_workflow()


if __name__ == "__main__":
    main(sys.argv[1:])
