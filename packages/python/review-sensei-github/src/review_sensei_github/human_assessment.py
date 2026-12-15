"""Bounded feedback read-budget adapter and source validator for V6."""

from __future__ import annotations

import math
import time
from collections.abc import Callable

from review_sensei.feedback import (
    FeedbackAdmissionError,
    FeedbackReference,
    FeedbackSource,
)

from .conversation import (
    ConversationPublisher,
    authorized_human_comment,
    has_standalone_sensei_mention,
)
from .errors import GitHubConversationError
from .http import GitHubHttp


class FeedbackBudgetHttp(GitHubHttp):
    """Operation-scoped transport: charge every request, including writes."""

    def __init__(self, *, http: GitHubHttp, before_read: Callable[[], float]) -> None:
        if isinstance(http, FeedbackBudgetHttp) or not callable(before_read):
            raise FeedbackAdmissionError("feedback_read_budget_exhausted")
        super().__init__(
            api_url=http.api_url,
            timeout=getattr(http, "timeout", 30),
            evidence_monotonic=getattr(http, "evidence_monotonic", time.monotonic),
        )
        self.transport = http
        self.before_read = before_read

    def request(
        self,
        method: str,
        path: str,
        *,
        token: str,
        body: dict[str, object] | None = None,
        timeout_seconds: float | None = None,
    ) -> tuple[int, dict[str, object] | list[object] | None]:
        remaining = self.before_read()
        _require_feedback_timeout(remaining)
        if timeout_seconds is not None:
            if (
                isinstance(timeout_seconds, bool)
                or not isinstance(timeout_seconds, (int, float))
                or not math.isfinite(timeout_seconds)
                or timeout_seconds <= 0
            ):
                raise FeedbackAdmissionError("feedback_read_budget_exhausted")
            remaining = min(remaining, timeout_seconds)
        started = time.monotonic()
        result = self.transport.request(
            method, path, token=token, body=body, timeout_seconds=remaining
        )
        if time.monotonic() - started >= remaining:
            # A late write may already exist remotely. Keep the original charge
            # and let the caller reconcile its exact marker; never retry fresh.
            raise FeedbackAdmissionError("feedback_read_budget_exhausted")
        return result


def _require_feedback_timeout(timeout: float) -> None:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or not 0 < timeout <= 60
    ):
        raise FeedbackAdmissionError("feedback_read_budget_exhausted")


class HumanAssessmentPublisher:
    """Validate and load individual feedback comment sources for V6."""

    def __init__(
        self,
        *,
        http: GitHubHttp,
        before_read: Callable[[], float] | None = None,
    ) -> None:
        if before_read is not None:
            http = FeedbackBudgetHttp(http=http, before_read=before_read)
        self.before_read = (
            http.before_read if isinstance(http, FeedbackBudgetHttp) else None
        )
        self.http = http
        self.conversation = ConversationPublisher(http=http)

    def _feedback_source(
        self,
        *,
        token: str,
        repository: str,
        pull_request: int,
        reference: FeedbackReference,
        trigger: FeedbackReference,
        app_slug: str,
        before_read: Callable[[], float],
    ) -> FeedbackSource:
        suffix = "pulls" if reference.kind == "inline" else "issues"
        if self.before_read is not None:
            if before_read is not self.before_read:
                raise FeedbackAdmissionError("feedback_read_budget_exhausted")
            timeout = None
        else:
            timeout = before_read()
            _require_feedback_timeout(timeout)
        started = time.monotonic()
        status, source = self.http.request(
            "GET",
            self.http.repository_path(
                repository, f"/{suffix}/comments/{reference.comment_id}"
            ),
            token=token,
            timeout_seconds=timeout,
        )
        if timeout is not None and time.monotonic() - started >= timeout:
            raise FeedbackAdmissionError("feedback_read_budget_exhausted")
        if status == 404:
            raise FeedbackAdmissionError("feedback_source_missing")
        if status != 200 or not isinstance(source, dict):
            raise FeedbackAdmissionError("feedback_source_lookup_failed")
        if type(source.get("id")) is not int or source["id"] != reference.comment_id:
            raise FeedbackAdmissionError("feedback_source_identity_invalid")
        try:
            self.conversation._require_comment_association(
                comment=source,
                repository=repository,
                pull_request=pull_request,
                source_kind=reference.kind,
            )
        except GitHubConversationError as exc:
            raise FeedbackAdmissionError("feedback_source_association_invalid") from exc
        user = source.get("user")
        if (
            not authorized_human_comment(source, app_slug=app_slug)
            or not isinstance(user, dict)
            or user.get("type") != "User"
        ):
            raise FeedbackAdmissionError("feedback_source_unauthorized")
        if source.get("updated_at") != reference.updated_at:
            raise FeedbackAdmissionError("feedback_source_changed")
        if reference == trigger and not has_standalone_sensei_mention(
            source.get("body")
        ):
            raise FeedbackAdmissionError("feedback_trigger_mention_missing")
        body = source.get("body")
        if not isinstance(body, str):
            raise FeedbackAdmissionError("feedback_source_invalid")
        parent = source.get("in_reply_to_id")
        if reference.kind == "inline" and parent == reference.comment_id:
            raise FeedbackAdmissionError("feedback_source_association_invalid")
        return FeedbackSource(
            reference=reference,
            author=source["user"]["login"],
            author_id=source["user"].get("id"),
            association=source["author_association"].upper(),
            body=body,
            root_comment_id=(reference.comment_id if parent is None else parent)
            if reference.kind == "inline"
            else None,
        )


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
