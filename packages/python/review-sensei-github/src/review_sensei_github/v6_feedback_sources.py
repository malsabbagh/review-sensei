"""Read an explicit complete feedback selection under an authenticated v6 event."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from review_sensei.feedback import (
    MAX_FEEDBACK_BYTES,
    FeedbackAdmissionError,
    FeedbackSelection,
    FeedbackSelector,
    FeedbackSource,
)

from .errors import GitHubConversationError, GitHubHTTPError, GitHubHTTPRateLimitError
from .human_assessment import FeedbackBudgetHttp, HumanAssessmentPublisher
from .v6_recovery_ledger import canonical_sha256

if TYPE_CHECKING:
    from .v6_workflow_event import WorkflowOperation

_APP = "reviewsensei[bot]"
_LOGIN = re.compile(r"[A-Za-z0-9-]{1,39}")
_REPO_SLUG = re.compile(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+")
_CONTRIBUTOR_ROLES = ("admin", "maintain", "write")


class V6FeedbackSourceReader:
    """Opt-in trusted-host reader, not a workflow command or write capability.

    The caller must supply a resolved v6 mention, trusted selector, and the
    original budgeted workflow GET transport. This API does not read chat
    history, authorize targets, store receipts or activate assessment.
    """

    def __init__(self, *, http: FeedbackBudgetHttp) -> None:
        if not isinstance(http, FeedbackBudgetHttp):
            raise FeedbackAdmissionError("feedback_read_budget_exhausted")
        self._http = http
        self._publisher = HumanAssessmentPublisher(http=http)

    def _get(
        self, *, selector: FeedbackSelector, suffix: str, token: str
    ) -> tuple[int, dict[str, Any] | list[Any] | None]:
        return self._http.request(
            "GET",
            self._http.repository_path(selector.repository, suffix),
            token=token,
        )

    def _verify_snapshot(
        self,
        *,
        token: str,
        repository_id: int,
        selector: FeedbackSelector,
        allow_fork_head: bool = False,
    ) -> None:
        status, pr = self._get(
            selector=selector, suffix=f"/pulls/{selector.pull_request}", token=token
        )
        if (
            status != 200
            or not isinstance(pr, Mapping)
            or type(pr.get("number")) is not int
            or pr["number"] != selector.pull_request
            or pr.get("state") != "open"
            or pr.get("draft") is not False
        ):
            raise FeedbackAdmissionError("feedback_snapshot_invalid")
        permit_fork = allow_fork_head and selector.trigger.kind == "issue"
        for side, sha in (("head", selector.head_sha), ("base", selector.base_sha)):
            ref = pr.get(side)
            identity = ref.get("repo") if isinstance(ref, Mapping) else None
            if (
                not isinstance(ref, Mapping)
                or ref.get("sha") != sha
                or not isinstance(identity, Mapping)
                or type(identity.get("id")) is not int
                or identity["id"] < 1
                or not isinstance(identity.get("full_name"), str)
                or _REPO_SLUG.fullmatch(identity["full_name"]) is None
                or not isinstance(identity.get("fork"), bool)
            ):
                raise FeedbackAdmissionError("feedback_snapshot_invalid")
            if side == "base" or not permit_fork:
                if (
                    identity["id"] != repository_id
                    or identity["full_name"] != selector.repository
                    or identity["fork"] is not False
                ):
                    raise FeedbackAdmissionError("feedback_snapshot_invalid")

    def _verify_author(
        self, *, token: str, selector: FeedbackSelector, source: FeedbackSource
    ) -> None:
        if not _LOGIN.fullmatch(source.author):
            raise FeedbackAdmissionError("feedback_source_identity_invalid")
        status, record = self._get(
            selector=selector,
            suffix=f"/collaborators/{source.author}/permission",
            token=token,
        )
        user = record.get("user") if isinstance(record, Mapping) else None
        if (
            status != 200
            or not isinstance(record, Mapping)
            or record.get("permission") not in _CONTRIBUTOR_ROLES
            or not isinstance(user, Mapping)
            or user.get("type") != "User"
            or type(user.get("id")) is not int
            or user["id"] != source.author_id
            or user.get("login") != source.author
        ):
            raise FeedbackAdmissionError("feedback_source_unauthorized")

    def _verify_root(
        self, *, token: str, selector: FeedbackSelector, root_id: int
    ) -> None:
        status, root = self._get(
            selector=selector, suffix=f"/pulls/comments/{root_id}", token=token
        )
        if (
            status != 200
            or not isinstance(root, dict)
            or type(root.get("id")) is not int
            or root["id"] != root_id
            or root.get("in_reply_to_id") is not None
        ):
            raise FeedbackAdmissionError("feedback_source_association_invalid")
        try:
            self._publisher.conversation._require_comment_association(
                comment=root,
                repository=selector.repository,
                pull_request=selector.pull_request,
                source_kind="inline",
            )
        except GitHubConversationError as exc:
            raise FeedbackAdmissionError("feedback_source_association_invalid") from exc

    def load(
        self,
        *,
        token: str,
        repository_id: int,
        operation: WorkflowOperation,
        selector: FeedbackSelector,
        allow_fork_head: bool = False,
    ) -> FeedbackSelection:
        """Load all selected comments in host order, or return no selection."""
        if (
            type(repository_id) is not int
            or repository_id < 1
            or not isinstance(selector, FeedbackSelector)
            or selector.head_sha != operation.head_sha
            or selector.base_sha != operation.base_sha
            or operation.operation != selector.trigger.kind + "_reply"
            or operation.source_id != selector.trigger.comment_id
            or operation.source_digest is None
        ):
            raise FeedbackAdmissionError("feedback_snapshot_invalid")
        try:
            self._verify_snapshot(
                token=token,
                repository_id=repository_id,
                selector=selector,
                allow_fork_head=allow_fork_head,
            )
            sources: list[FeedbackSource] = []
            total_bytes = 0
            for reference in selector.references:
                source = self._publisher._feedback_source(
                    token=token,
                    repository=selector.repository,
                    pull_request=selector.pull_request,
                    reference=reference,
                    trigger=selector.trigger,
                    app_slug=_APP,
                    before_read=self._http.before_read,
                )
                if reference == selector.trigger:
                    root_id = source.root_comment_id or reference.comment_id
                    # Same binding as resolve_workflow_event. An exact timestamp
                    # alone cannot prove the original event's body or actor.
                    digest = canonical_sha256(
                        [
                            repository_id,
                            selector.pull_request,
                            reference.kind,
                            reference.comment_id,
                            root_id,
                            source.author_id,
                            reference.updated_at,
                            source.body_sha256,
                        ]
                    )
                    if (
                        root_id != operation.root_id
                        or digest != operation.source_digest
                    ):
                        raise FeedbackAdmissionError("feedback_source_changed")
                total_bytes += source.body_bytes
                if total_bytes > MAX_FEEDBACK_BYTES:
                    raise FeedbackAdmissionError("feedback_total_oversized")
                sources.append(source)

            selected_roots = {
                source.reference.comment_id
                for source in sources
                if source.reference.kind == "inline"
                and source.reference.comment_id == source.root_comment_id
            }
            for root in dict.fromkeys(source.root_comment_id for source in sources):
                if root is not None and root not in selected_roots:
                    self._verify_root(token=token, selector=selector, root_id=root)
            # Shares a permission observation per exact account within each
            # pass only. A final fence performs fresh reads for all accounts.
            authors: dict[tuple[int, str], FeedbackSource] = {}
            for source in sources:
                authors.setdefault((source.author_id, source.author), source)
            for source in authors.values():
                self._verify_author(token=token, selector=selector, source=source)
            self._verify_snapshot(
                token=token,
                repository_id=repository_id,
                selector=selector,
                allow_fork_head=allow_fork_head,
            )
        except GitHubHTTPRateLimitError:
            # A v6 host must retain the original throttle observation.
            raise
        except GitHubHTTPError:
            raise FeedbackAdmissionError("feedback_source_lookup_failed") from None
        return FeedbackSelection(
            repository=selector.repository,
            pull_request=selector.pull_request,
            base_sha=selector.base_sha,
            head_sha=selector.head_sha,
            trigger=selector.trigger,
            sources=tuple(sources),
            target_ids=selector.target_ids,
        )

    def revalidate(
        self,
        *,
        token: str,
        repository_id: int,
        operation: WorkflowOperation,
        selector: FeedbackSelector,
        feedback: FeedbackSelection,
        allow_fork_head: bool = False,
    ) -> None:
        """Recheck a previously loaded selection before using its result."""
        current = self.load(
            token=token,
            repository_id=repository_id,
            operation=operation,
            selector=selector,
            allow_fork_head=allow_fork_head,
        )
        if current != feedback:
            raise FeedbackAdmissionError("feedback_source_changed")
