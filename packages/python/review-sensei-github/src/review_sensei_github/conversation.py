"""Authorized, bounded GitHub mention-reply publication."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Sequence
from urllib.parse import quote

from review_sensei.errors import LearningLoadError, ReviewInputError
from review_sensei.feedback import FeedbackSelector
from review_sensei.learnings import (
    MAX_LEARNING_FILE_BYTES,
    MAX_LEARNING_FILES,
    LearningStore,
)
from review_sensei.models import (
    ConversationContext,
    ConversationFinding,
    ConversationMessage,
    LearningEntry,
)
from review_sensei.validation import utf8_size, validate_repository_path

from .errors import (
    GitHubConversationError,
    GitHubConversationTransientError,
    GitHubHTTPError,
    GitHubHTTPTransientError,
)
from .http import HISTORY_PAGE_SIZES, GitHubHttp

MAX_THREAD_MESSAGES = 20
MAX_REPLY_BYTES = 16 * 1024
MAX_CONTEXT_MESSAGE_BYTES = 1024
MAX_CONTEXT_AUTHOR_BYTES = 128
MAX_CONTEXT_TIMESTAMP_BYTES = 128
MAX_CONTEXT_PR_TITLE_BYTES = 2 * 1024
MAX_CONTEXT_PR_BODY_BYTES = 4 * 1024
MAX_CONTEXT_DIFF_BYTES = 12 * 1024
MAX_CONTEXT_FINDING_BYTES = 512
MAX_CONTEXT_LEARNINGS_BYTES = 6 * 1024
CONVERSATION_COMMENT_PAGE_SIZES = HISTORY_PAGE_SIZES
MAX_REVIEW_THREAD_PAGES = 10
# Preserve Unicode whitespace as a conversation boundary for both handles.
# Only canonical letter matching is ASCII-scoped; commands use ASCII separators.
MENTION_PATTERN = re.compile(
    r"(?i)(?:^|\s)(?:@sensei|(?a:@reviewsensei))(?:$|\s|[.,!?])"
)
AUTHORIZED_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
GIT_SHA_HEX = re.compile(r"^[a-f0-9]{40}$")
_REPO_SLUG = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
DIFF_HUNK_HEADER = re.compile(
    r"^@@ -(?P<old_start>\d+)(?:,(?P<old_count>\d+))? "
    r"\+(?P<new_start>\d+)(?:,(?P<new_count>\d+))? @@"
)
MARKER_PREFIX = "<!-- reviewsensei:reply:v1"


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _bounded_text(value: object, maximum: int) -> str | None:
    """Return non-empty text whose UTF-8 encoding is at most ``maximum`` bytes."""

    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.encode("utf-8", errors="strict")
    if len(raw) <= maximum:
        return value
    suffix = b"\n[truncated]"
    if maximum <= len(suffix):
        clipped = raw[:maximum]
        while clipped:
            try:
                return clipped.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                clipped = clipped[:-1]
        return None
    clipped = raw[: maximum - len(suffix)]
    while clipped:
        try:
            return clipped.decode("utf-8", errors="strict") + suffix.decode("ascii")
        except UnicodeDecodeError:
            clipped = clipped[:-1]
    return suffix.decode("ascii").lstrip()


def _parse_diff_hunk_header(value: str) -> tuple[int, int, int, int] | None:
    """Parse the unified-diff header from a hunk block or header line."""

    first_line = value.splitlines()[0] if value else ""
    match = DIFF_HUNK_HEADER.match(first_line)
    if match is None:
        return None
    return (
        int(match.group("old_start")),
        int(match.group("old_count") or "1"),
        int(match.group("new_start")),
        int(match.group("new_count") or "1"),
    )


def _diff_ranges_overlap(
    left_start: int,
    left_count: int,
    right_start: int,
    right_count: int,
) -> bool:
    left_end = left_start + max(left_count, 1)
    right_end = right_start + max(right_count, 1)
    return left_start < right_end and right_start < left_end


def _diff_hunks_overlap(
    left: tuple[int, int, int, int], right: tuple[int, int, int, int]
) -> bool:
    return _diff_ranges_overlap(left[0], left[1], right[0], right[1]) or (
        _diff_ranges_overlap(left[2], left[3], right[2], right[3])
    )


def _remove_emitted_priority_hunks(
    patch: str, emitted: set[str], *, filename: str
) -> str:
    priority_ranges = [
        parsed
        for hunk in emitted
        if (parsed := _parse_diff_hunk_header(hunk)) is not None
    ]
    if not priority_ranges:
        return patch
    lines = patch.splitlines(keepends=True)
    patch_hunks: list[tuple[int, tuple[int, int, int, int]]] = []
    for index, line in enumerate(lines):
        parsed = _parse_diff_hunk_header(line)
        if parsed is not None:
            patch_hunks.append((index, parsed))
    if not patch_hunks:
        return patch
    preamble = lines[: patch_hunks[0][0]]
    kept_hunks: list[list[str]] = []
    removed = False
    for position, (start, patch_range) in enumerate(patch_hunks):
        end = (
            patch_hunks[position + 1][0]
            if position + 1 < len(patch_hunks)
            else len(lines)
        )
        if any(
            _diff_hunks_overlap(patch_range, priority) for priority in priority_ranges
        ):
            removed = True
            continue
        kept_hunks.append(lines[start:end])
    if not removed:
        return patch
    if not kept_hunks:
        return ""
    if not preamble:
        preamble = [f"--- a/{filename}\n", f"+++ b/{filename}\n"]
    return "".join(preamble + [line for hunk in kept_hunks for line in hunk])


def has_standalone_sensei_mention(body: object) -> bool:
    return isinstance(body, str) and MENTION_PATTERN.search(body) is not None


def authorized_human_comment(source: dict[str, Any], *, app_slug: str) -> bool:
    """Accept only human repository collaborators and never the App itself."""

    user = source.get("user")
    association = source.get("author_association")
    if not isinstance(user, dict) or not isinstance(association, str):
        return False
    login = user.get("login")
    user_type = user.get("type")
    return (
        isinstance(login, str)
        and login != app_slug
        and user_type != "Bot"
        and association.upper() in AUTHORIZED_ASSOCIATIONS
    )


def reply_marker(
    *,
    source_comment_id: int,
    source_updated_digest: str,
    pull_request: int,
    head_sha: str,
) -> str:
    return (
        f"{MARKER_PREFIX} comment={source_comment_id} "
        f"updated={source_updated_digest} pr={pull_request} head={head_sha} -->"
    )


@dataclass(frozen=True)
class ReplyResult:
    status: str
    comment_id: int | None = None
    resolved: bool = False
    # Source receipt and approval finalization are separate outcomes. Ordinary
    # conversations do not finalize approval and leave these fields unset.
    approval_status: str | None = None
    approval_diagnostic: str | None = None
    assessment_status: str | None = None
    assessment_diagnostic: str | None = None
    resolution_status: str | None = None
    finalization_completion: Any = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class HumanAssessmentDiffContext:
    """Whole current patches for every required path, or a safe diagnostic."""

    diff_context: str | None
    diagnostic: str | None = None

    def __post_init__(self) -> None:
        from review_sensei.human_assessment import HUMAN_ASSESSMENT_EVIDENCE_DIAGNOSTICS

        if self.diagnostic is not None and (
            self.diagnostic not in HUMAN_ASSESSMENT_EVIDENCE_DIAGNOSTICS
            or self.diff_context is not None
        ):
            raise GitHubConversationError(
                "human assessment evidence diagnostic is invalid"
            )


@dataclass(frozen=True)
class PreparedConversation:
    """Authorized, exact-head conversation data ready for provider execution."""

    context: ConversationContext
    source_kind: str
    source_comment_id: int
    source_updated_at: str
    head_sha: str
    root_comment_id: int


def _reply_base(base_sha: object, base_ref: object) -> tuple[str, str]:
    try:
        valid = (
            isinstance(base_sha, str)
            and GIT_SHA_HEX.fullmatch(base_sha) is not None
            and isinstance(base_ref, str)
            and bool(base_ref.strip())
            and utf8_size(base_ref, label="reply base ref") <= 512
        )
    except ReviewInputError:
        valid = False
    if not valid:
        raise GitHubConversationError("reply context base was invalid")
    assert isinstance(base_sha, str) and isinstance(base_ref, str)
    return base_sha, base_ref


@dataclass(frozen=True)
class ProcessingReaction:
    """One App-authored processing reaction that must be removed."""

    reaction_id: int


class ConversationPublisher:
    """Prepare bounded GitHub mention-reply context for an explicit @reviewsensei or @sensei mention."""

    def __init__(self, *, http: GitHubHttp) -> None:
        self.http = http

    @staticmethod
    def _reaction_path(*, source_kind: str, source_comment_id: int) -> str:
        if source_kind not in {"inline", "issue"}:
            raise GitHubConversationError("reply source kind is invalid")
        if (
            isinstance(source_comment_id, bool)
            or not isinstance(source_comment_id, int)
            or source_comment_id < 1
        ):
            raise GitHubConversationError("reply source comment id is invalid")
        resource = "pulls" if source_kind == "inline" else "issues"
        return f"/{resource}/comments/{source_comment_id}/reactions"

    def add_processing_reaction(
        self,
        *,
        token: str,
        repository: str,
        source_comment_id: int,
        source_kind: str,
    ) -> ProcessingReaction:
        """Add the ephemeral eyes reaction after mention authorization."""

        path = self._reaction_path(
            source_kind=source_kind,
            source_comment_id=source_comment_id,
        )
        try:
            status, payload = self.http.request(
                "POST",
                self.http.repository_path(repository, path),
                token=token,
                body={"content": "eyes"},
            )
        except GitHubHTTPTransientError as exc:
            raise GitHubConversationTransientError(
                "processing reaction failed temporarily"
            ) from exc
        if status in {200, 201} and isinstance(payload, dict):
            reaction_id = payload.get("id")
            if (
                isinstance(reaction_id, int)
                and not isinstance(reaction_id, bool)
                and reaction_id > 0
            ):
                return ProcessingReaction(reaction_id=reaction_id)
        if status == 404:
            raise GitHubConversationError("processing reaction target was not found")
        if status == 403:
            raise GitHubConversationError("processing reaction lacks permission")
        if status == 429 or status >= 500:
            raise GitHubConversationTransientError(
                "processing reaction failed temporarily"
            )
        raise GitHubConversationError("processing reaction was rejected")

    def remove_processing_reaction(
        self,
        *,
        token: str,
        repository: str,
        source_comment_id: int,
        source_kind: str,
        reaction_id: int,
    ) -> None:
        """Remove an App-authored processing reaction after a terminal outcome."""

        path = self._reaction_path(
            source_kind=source_kind,
            source_comment_id=source_comment_id,
        )
        if (
            isinstance(reaction_id, bool)
            or not isinstance(reaction_id, int)
            or reaction_id < 1
        ):
            raise GitHubConversationError("processing reaction id is invalid")
        try:
            status, _ = self.http.request(
                "DELETE",
                self.http.repository_path(repository, f"{path}/{reaction_id}"),
                token=token,
            )
        except GitHubHTTPTransientError as exc:
            raise GitHubConversationTransientError(
                "processing reaction cleanup failed temporarily"
            ) from exc
        if status in {204, 404}:
            return
        if status == 403:
            raise GitHubConversationError(
                "processing reaction cleanup lacks permission"
            )
        if status == 429 or status >= 500:
            raise GitHubConversationTransientError(
                "processing reaction cleanup failed temporarily"
            )
        raise GitHubConversationError("processing reaction cleanup was rejected")

    def _require_comment_association(
        self,
        *,
        comment: dict[str, Any],
        repository: str,
        pull_request: int,
        source_kind: str,
    ) -> None:
        field = "pull_request_url" if source_kind == "inline" else "issue_url"
        suffix = (
            f"/pulls/{pull_request}"
            if source_kind == "inline"
            else f"/issues/{pull_request}"
        )
        expected = self.http.api_url + self.http.repository_path(repository, suffix)
        if comment.get(field) != expected:
            raise GitHubConversationError("reply source association was invalid")

    @staticmethod
    def _validate_optional_source_binding(
        *,
        source_body_sha256: str | None = None,
        repository_id: int | None = None,
    ) -> None:
        if source_body_sha256 is not None and (
            not isinstance(source_body_sha256, str)
            or re.fullmatch(r"[a-f0-9]{64}", source_body_sha256) is None
        ):
            raise GitHubConversationError("reply source digest is invalid")
        if repository_id is not None and (
            type(repository_id) is not int or repository_id < 1
        ):
            raise GitHubConversationError("reply repository id is invalid")

    @staticmethod
    def _check_source_revision_and_auth(
        *,
        source: dict[str, Any],
        source_updated_at: str,
        source_body_sha256: str | None,
        app_slug: str,
    ) -> str | None:
        current_updated_at = source.get("updated_at")
        body = source.get("body")
        if (
            not isinstance(current_updated_at, str)
            or _digest(current_updated_at) != _digest(source_updated_at)
            or (
                source_body_sha256 is not None
                and (not isinstance(body, str) or _digest(body) != source_body_sha256)
            )
        ):
            return "skipped_edited_source"
        if not has_standalone_sensei_mention(body):
            return "skipped_no_mention"
        if not authorized_human_comment(source, app_slug=app_slug):
            return "skipped_unauthorized"
        return None

    def prepare_context(
        self,
        *,
        token: str,
        repository: str,
        pull_request: int,
        source_comment_id: int,
        source_updated_at: str,
        app_slug: str,
        root_comment_id: int | None = None,
        source_kind: str = "inline",
        expected_head_sha: str | None = None,
        defer_evidence: bool = False,
        source_body_sha256: str | None = None,
        repository_id: int | None = None,
        source_actor_id: int | None = None,
        allow_fork_head: bool = False,
    ) -> PreparedConversation | ReplyResult:
        """Authorize and bound a mention before any provider invocation."""
        return self._prepare_context(
            token=token,
            repository=repository,
            pull_request=pull_request,
            source_comment_id=source_comment_id,
            source_updated_at=source_updated_at,
            app_slug=app_slug,
            root_comment_id=root_comment_id,
            source_kind=source_kind,
            expected_head_sha=expected_head_sha,
            defer_evidence=defer_evidence,
            source_body_sha256=source_body_sha256,
            repository_id=repository_id,
            source_actor_id=source_actor_id,
            allow_fork_head=allow_fork_head,
        )

    def prepare_selected_assessment_context(
        self,
        *,
        token: str,
        selector: FeedbackSelector,
        app_slug: str,
        root_comment_id: int | None = None,
    ) -> PreparedConversation | ReplyResult:
        """Authorize the trigger for explicit selected-feedback preparation.

        This is not ordinary discussion context. The caller must subsequently
        use ``prepare_feedback`` with this exact selector: it obtains the full
        retained concern inventory, complete selected-source closure and current
        required review evidence. None of those are inferred from chat history.
        Generic conversation diff/learnings/history are not assessment inputs.
        Every request uses this publisher's original transport/budget.
        """
        if not isinstance(selector, FeedbackSelector) or not selector.target_ids:
            raise GitHubConversationError("selected assessment selector is required")
        return self._prepare_context(
            token=token,
            repository=selector.repository,
            pull_request=selector.pull_request,
            source_comment_id=selector.trigger.comment_id,
            source_updated_at=selector.trigger.updated_at,
            app_slug=app_slug,
            root_comment_id=root_comment_id,
            source_kind=selector.trigger.kind,
            expected_head_sha=selector.head_sha,
            assessment_selector=selector,
        )

    def _prepare_context(
        self,
        *,
        token: str,
        repository: str,
        pull_request: int,
        source_comment_id: int,
        source_updated_at: str,
        app_slug: str,
        root_comment_id: int | None = None,
        source_kind: str = "inline",
        expected_head_sha: str | None = None,
        assessment_selector: FeedbackSelector | None = None,
        defer_evidence: bool = False,
        source_body_sha256: str | None = None,
        repository_id: int | None = None,
        source_actor_id: int | None = None,
        allow_fork_head: bool = False,
    ) -> PreparedConversation | ReplyResult:
        """Authorize a mention, optionally deferring generic context evidence.

        The trusted caller must independently prepare human evidence or call
        this method again without deferral before ordinary provider inference.
        Source, live PR and inline-root association checks always run.
        """

        self._validate_optional_source_binding(
            source_body_sha256=source_body_sha256,
            repository_id=repository_id,
        )
        if not isinstance(defer_evidence, bool):
            raise GitHubConversationError(
                "deferred conversation evidence gate is invalid"
            )
        if source_kind not in {"inline", "issue"}:
            raise GitHubConversationError("reply source kind is invalid")
        if (
            isinstance(pull_request, bool)
            or not isinstance(pull_request, int)
            or pull_request < 1
            or isinstance(source_comment_id, bool)
            or not isinstance(source_comment_id, int)
            or source_comment_id < 1
        ):
            raise GitHubConversationError("conversation identifiers are invalid")
        if not isinstance(source_updated_at, str) or not source_updated_at.strip():
            raise GitHubConversationError("reply source update time is invalid")
        if expected_head_sha is not None and not GIT_SHA_HEX.fullmatch(
            expected_head_sha
        ):
            raise GitHubConversationError("reply head sha is invalid")

        source_path = (
            f"/pulls/comments/{source_comment_id}"
            if source_kind == "inline"
            else f"/issues/comments/{source_comment_id}"
        )
        status, source = self.http.request(
            "GET",
            self.http.repository_path(repository, source_path),
            token=token,
        )
        if status == 404:
            return ReplyResult(status="skipped_source_gone")
        if status < 200 or status >= 300 or not isinstance(source, dict):
            raise GitHubConversationError("reply source lookup failed")
        if source_actor_id is not None:
            author = source.get("user")
            if (
                not isinstance(author, dict)
                or author.get("type") != "User"
                or type(author.get("id")) is not int
                or author["id"] != source_actor_id
            ):
                return ReplyResult(status="skipped_unauthorized")
        if (assessment_selector is not None or source_actor_id is not None) and (
            type(source.get("id")) is not int or source["id"] != source_comment_id
        ):
            raise GitHubConversationError("selected assessment source identity changed")
        self._require_comment_association(
            comment=source,
            repository=repository,
            pull_request=pull_request,
            source_kind=source_kind,
        )
        skip_status = self._check_source_revision_and_auth(
            source=source,
            source_updated_at=source_updated_at,
            source_body_sha256=source_body_sha256,
            app_slug=app_slug,
        )
        if skip_status is not None:
            return ReplyResult(status=skip_status)

        status, pr = self.http.request(
            "GET",
            self.http.repository_path(repository, f"/pulls/{pull_request}"),
            token=token,
        )
        if status < 200 or status >= 300 or not isinstance(pr, dict):
            raise GitHubConversationError("reply PR preflight failed")
        if pr.get("state") != "open" or pr.get("draft") is True:
            return ReplyResult(status="skipped_pr_state")
        head = pr.get("head")
        if not isinstance(head, dict) or not isinstance(head.get("sha"), str):
            raise GitHubConversationError("reply preflight head was invalid")
        head_sha = head["sha"]
        if not GIT_SHA_HEX.fullmatch(head_sha):
            raise GitHubConversationError("reply preflight head was invalid")
        if expected_head_sha is not None and head_sha != expected_head_sha:
            return ReplyResult(status="skipped_stale_head")
        head_repo = head.get("repo")
        base = pr.get("base")
        if not isinstance(head_repo, dict) or not isinstance(base, dict):
            raise GitHubConversationError("reply preflight repository was invalid")
        base_repo = base.get("repo")
        if not isinstance(base_repo, dict):
            raise GitHubConversationError("reply preflight repository was invalid")
        head_fork = head_repo.get("fork")
        base_fork = base_repo.get("fork")
        head_repo_id = head_repo.get("id")
        head_full_name = head_repo.get("full_name")
        if (
            not isinstance(head_fork, bool)
            or not isinstance(base_fork, bool)
            or not isinstance(head_full_name, str)
            or _REPO_SLUG.fullmatch(head_full_name) is None
            or (
                (
                    repository_id is not None
                    or allow_fork_head
                    or head_repo_id is not None
                )
                and (type(head_repo_id) is not int or head_repo_id < 1)
            )
        ):
            raise GitHubConversationError("reply preflight repository was invalid")
        if base_fork or base_repo.get("full_name") != repository:
            return ReplyResult(status="skipped_fork")
        if repository_id is not None and (
            type(base_repo.get("id")) is not int or base_repo["id"] != repository_id
        ):
            raise GitHubConversationError("reply preflight repository id mismatched")
        is_fork_head = (
            head_fork
            or head_full_name != repository
            or (repository_id is not None and head_repo_id != repository_id)
        )
        if is_fork_head and not (allow_fork_head and source_kind == "issue"):
            return ReplyResult(status="skipped_fork")

        resolved_root = source_comment_id
        if source_kind == "inline":
            in_reply_to = source.get("in_reply_to_id")
            if in_reply_to is not None:
                if (
                    isinstance(in_reply_to, bool)
                    or not isinstance(in_reply_to, int)
                    or in_reply_to < 1
                ):
                    raise GitHubConversationError("reply root comment is invalid")
                resolved_root = in_reply_to
            if root_comment_id is not None and root_comment_id != resolved_root:
                raise GitHubConversationError(
                    "reply root comment does not match source"
                )
            if resolved_root != source_comment_id:
                status, root = self.http.request(
                    "GET",
                    self.http.repository_path(
                        repository,
                        f"/pulls/comments/{resolved_root}",
                    ),
                    token=token,
                )
                if status != 200 or not isinstance(root, dict):
                    raise GitHubConversationError(
                        "reply root comment could not be resolved"
                    )
                if root.get("in_reply_to_id") is not None or (
                    source_actor_id is not None
                    and (type(root.get("id")) is not int or root["id"] != resolved_root)
                ):
                    raise GitHubConversationError("reply root comment is not a root")
                self._require_comment_association(
                    comment=root,
                    repository=repository,
                    pull_request=pull_request,
                    source_kind="inline",
                )

        base_sha = base.get("sha")
        if not isinstance(base_sha, str) or not GIT_SHA_HEX.fullmatch(base_sha):
            raise GitHubConversationError("reply preflight base was invalid")
        base_sha, base_ref = _reply_base(base_sha, base.get("ref"))
        if assessment_selector is not None and base_sha != assessment_selector.base_sha:
            return ReplyResult(status="skipped_stale_base")
        if defer_evidence or assessment_selector is not None:
            messages = self._select_thread_messages(
                candidates=[source],
                source=source,
                source_comment_id=source_comment_id,
                root_comment_id=resolved_root,
                source_kind=source_kind,
            )
            prior_findings: tuple[ConversationFinding, ...] = ()
            diff_context: str | None = None
            learnings: tuple[LearningEntry, ...] = ()
        else:
            try:
                thread_candidates = self._load_comments(
                    token=token,
                    repository=repository,
                    pull_request=pull_request,
                    source_kind=source_kind,
                )
                messages = self._select_thread_messages(
                    candidates=thread_candidates,
                    source=source,
                    source_comment_id=source_comment_id,
                    root_comment_id=resolved_root,
                    source_kind=source_kind,
                )
                review_comments = (
                    thread_candidates
                    if source_kind == "inline"
                    else self._load_comments(
                        token=token,
                        repository=repository,
                        pull_request=pull_request,
                        source_kind="inline",
                    )
                )
                prior_findings = self._prior_findings(
                    comments=review_comments,
                    app_slug=app_slug,
                    head_sha=head_sha,
                )
                priority_hunks = (
                    self._prioritized_finding_hunks(
                        comments=review_comments,
                        app_slug=app_slug,
                        head_sha=head_sha,
                    )
                    if source_kind == "issue"
                    else ()
                )
                diff_context, changed_paths = self._load_diff_context(
                    token=token,
                    repository=repository,
                    pull_request=pull_request,
                    source=source,
                    source_kind=source_kind,
                    priority_hunks=priority_hunks,
                )
                learnings = self._load_base_learnings(
                    token=token,
                    repository=repository,
                    base_sha=base_sha,
                    changed_paths=changed_paths,
                )
            except (LearningLoadError, ReviewInputError, UnicodeError) as exc:
                raise GitHubConversationError(
                    "conversation context was invalid"
                ) from exc
        try:
            context = ConversationContext(
                messages=tuple(messages),
                pull_request_number=pull_request,
                head_sha=head_sha,
                pull_request_title=_bounded_text(
                    pr.get("title"), MAX_CONTEXT_PR_TITLE_BYTES
                ),
                pull_request_body=_bounded_text(
                    pr.get("body"), MAX_CONTEXT_PR_BODY_BYTES
                ),
                base_ref=base_ref,
                base_sha=base_sha,
                head_ref=_bounded_text(head.get("ref"), 512),
                diff_context=diff_context,
                prior_findings=prior_findings,
                learnings=learnings,
            )
        except ValueError as exc:
            raise GitHubConversationError("conversation context was invalid") from exc
        return PreparedConversation(
            context=context,
            source_kind=source_kind,
            source_comment_id=source_comment_id,
            source_updated_at=source["updated_at"],
            head_sha=head_sha,
            root_comment_id=resolved_root,
        )

    def _load_comments(
        self,
        *,
        token: str,
        repository: str,
        pull_request: int,
        source_kind: str,
    ) -> list[dict[str, Any]]:
        path = (
            f"/pulls/{pull_request}/comments"
            if source_kind == "inline"
            else f"/issues/{pull_request}/comments"
        )
        try:
            payload = self.http.paginate(
                path=self.http.repository_path(repository, path),
                token=token,
                page_sizes=CONVERSATION_COMMENT_PAGE_SIZES,
            )
        except GitHubHTTPError as exc:
            raise GitHubConversationError("conversation context lookup failed") from exc
        return [item for item in payload if isinstance(item, dict)]

    def _select_thread_messages(
        self,
        *,
        candidates: list[dict[str, Any]],
        source: dict[str, Any],
        source_comment_id: int,
        root_comment_id: int,
        source_kind: str,
    ) -> list[ConversationMessage]:
        if source_kind == "inline":
            by_id = {
                item["id"]: item
                for item in candidates
                if isinstance(item.get("id"), int)
            }
            wanted: set[int] = {root_comment_id}
            changed = True
            while changed:
                changed = False
                for item in candidates:
                    item_id = item.get("id")
                    parent_id = item.get("in_reply_to_id")
                    if (
                        isinstance(item_id, int)
                        and isinstance(parent_id, int)
                        and parent_id in wanted
                        and item_id not in wanted
                    ):
                        wanted.add(item_id)
                        changed = True
            selected = [
                item
                for item in candidates
                if isinstance(item.get("id"), int) and item["id"] in wanted
            ]
            if source_comment_id not in by_id:
                selected.append(source)
        else:
            selected = candidates
        if len(selected) > MAX_THREAD_MESSAGES:
            selected = selected[-MAX_THREAD_MESSAGES:]
        if not any(item.get("id") == source_comment_id for item in selected):
            selected = [source, *selected[: MAX_THREAD_MESSAGES - 1]]

        messages: list[ConversationMessage] = []
        for item in selected:
            body = item.get("body")
            user = item.get("user")
            author = user.get("login") if isinstance(user, dict) else None
            created_at = item.get("created_at")
            if not isinstance(body, str) or not body.strip():
                continue
            if not isinstance(author, str) or not author.strip():
                author = "unknown"
            if not isinstance(created_at, str) or not created_at.strip():
                created_at = "unknown"
            try:
                messages.append(
                    ConversationMessage(
                        author=_bounded_text(author, MAX_CONTEXT_AUTHOR_BYTES)
                        or "unknown",
                        body=_bounded_text(body, MAX_CONTEXT_MESSAGE_BYTES)
                        or "[empty]",
                        created_at=_bounded_text(
                            created_at, MAX_CONTEXT_TIMESTAMP_BYTES
                        )
                        or "unknown",
                    )
                )
            except ValueError as exc:
                raise GitHubConversationError(
                    "conversation context exceeded a configured limit"
                ) from exc
        if not messages:
            raise GitHubConversationError("conversation context was empty")
        return messages

    def load_human_assessment_diff(
        self,
        *,
        token: str,
        repository: str,
        pull_request: int,
        pending_paths: Sequence[str],
    ) -> HumanAssessmentDiffContext:
        """Admit required current file patches first, without truncating them.

        The inventory has no authoritative hunk locations, so a fragment of a
        required patch cannot represent complete evidence. Unrelated files may
        use only the remaining budget. This leaves ordinary conversations and
        their historical inline-hunk selection unchanged.
        """
        from review_sensei.human_assessment import MAX_HUMAN_FINDINGS

        if isinstance(pending_paths, str) or len(pending_paths) > MAX_HUMAN_FINDINGS:
            raise GitHubConversationError("human assessment paths are invalid")
        try:
            for path in pending_paths:
                validate_repository_path(
                    path, label="human assessment path", allow_glob_chars=True
                )
        except ReviewInputError as exc:
            raise GitHubConversationError("human assessment paths are invalid") from exc
        required = sorted(set(pending_paths))
        if not required:
            return HumanAssessmentDiffContext(None)
        try:
            files = self.http.paginate(
                path=self.http.repository_path(
                    repository, f"/pulls/{pull_request}/files"
                ),
                token=token,
            )
        except GitHubHTTPError as exc:
            raise GitHubConversationError(
                "human assessment diff lookup failed"
            ) from exc
        required_patches: dict[str, str | None] = {}
        optional: list[tuple[str, str]] = []
        for item in files:
            if not isinstance(item, dict) or not isinstance(item.get("filename"), str):
                continue
            filename = item["filename"]
            validate_repository_path(
                filename, label="conversation diff path", allow_glob_chars=True
            )
            raw_patch = item.get("patch")
            patch = (
                raw_patch if isinstance(raw_patch, str) and raw_patch.strip() else None
            )
            if filename in required:
                if filename in required_patches and required_patches[filename] != patch:
                    return HumanAssessmentDiffContext(
                        None, "human_assessment_evidence_conflicting_patch"
                    )
                required_patches[filename] = patch
            elif patch is not None:
                optional.append((filename, patch))
        if any(required_patches.get(path) is None for path in required):
            return HumanAssessmentDiffContext(
                None, "human_assessment_evidence_missing_patch"
            )
        parts: list[str] = []
        used = 0
        for path in required:
            part = f"path={path}\n{required_patches[path]}"
            size = len(part.encode("utf-8")) + bool(parts)
            if used + size > MAX_CONTEXT_DIFF_BYTES:
                return HumanAssessmentDiffContext(
                    None, "human_assessment_evidence_budget_exhausted"
                )
            parts.append(part)
            used += size
        for path, patch in optional:
            remaining = MAX_CONTEXT_DIFF_BYTES - used - 1
            if remaining < 1:
                break
            header = f"path={path}\n"
            if remaining <= len(header.encode("utf-8")):
                continue
            optional_part = _bounded_text(header + patch, remaining)
            if optional_part:
                parts.append(optional_part)
                used += len(optional_part.encode("utf-8")) + 1
        return HumanAssessmentDiffContext("\n".join(parts))

    def load_review_evidence(
        self,
        *,
        token: str,
        repository: str,
        pull_request: int,
        base_sha: str,
        head_sha: str,
        required_paths: Sequence[str],
        timeout_seconds: float = 120,
        include_all_changed: bool = False,
        before_read=None,
    ):
        """Load exact evidence with shared acquisition accounting and fences.

        The integrated host must pass its original before_read guard; partition,
        feedback and evidence phases must not replenish one another's allowance.
        Transport failures retain pending obligations without partial authority.
        """
        from review_sensei.evidence import EvidenceBundle, EvidenceSnapshot

        if isinstance(required_paths, str) or len(required_paths) > 64:
            raise GitHubConversationError("human assessment paths are invalid")
        for path in required_paths:
            validate_repository_path(
                path, label="human assessment path", allow_glob_chars=True
            )
        snapshot = EvidenceSnapshot(repository, pull_request, base_sha, head_sha)
        try:
            return self.http.load_review_evidence(
                token=token,
                snapshot=snapshot,
                required_paths=tuple(required_paths),
                include_all_changed=include_all_changed,
                timeout_seconds=min(60, timeout_seconds),
                before_read=before_read,
            )
        except GitHubHTTPError:
            return EvidenceBundle(snapshot, (), enumeration_complete=False)

    def _load_diff_context(
        self,
        *,
        token: str,
        repository: str,
        pull_request: int,
        source: dict[str, Any],
        source_kind: str,
        priority_hunks: Sequence[tuple[str, str]] = (),
    ) -> tuple[str | None, tuple[str, ...]]:
        source_path = source.get("path")
        source_hunk = source.get("diff_hunk")
        if source_kind == "inline" and isinstance(source_path, str):
            validate_repository_path(
                source_path, label="conversation diff path", allow_glob_chars=True
            )
            if isinstance(source_hunk, str) and source_hunk.strip():
                bounded = _bounded_text(
                    f"path={source_path}\n{source_hunk}", MAX_CONTEXT_DIFF_BYTES
                )
                return bounded, (source_path,)

        try:
            files = self.http.paginate(
                path=self.http.repository_path(
                    repository, f"/pulls/{pull_request}/files"
                ),
                token=token,
            )
        except GitHubHTTPError as exc:
            raise GitHubConversationError("conversation diff lookup failed") from exc
        parts: list[str] = []
        paths: list[str] = []
        file_patches: list[tuple[str, str]] = []
        used = 0

        def append_part(
            part: str, *, allow_truncation: bool
        ) -> tuple[str | None, bool]:
            nonlocal used
            separator_bytes = 1 if parts else 0
            remaining = MAX_CONTEXT_DIFF_BYTES - used - separator_bytes
            if remaining < 1:
                return None, True
            if not allow_truncation and len(part.encode("utf-8")) > remaining:
                return None, False
            bounded = _bounded_text(part, remaining)
            if bounded is None:
                return None, False
            bounded_bytes = len(bounded.encode("utf-8"))
            if bounded_bytes > remaining:
                return None, False
            parts.append(bounded)
            used += separator_bytes + bounded_bytes
            return bounded, False

        for item in files:
            if not isinstance(item, dict):
                continue
            filename = item.get("filename")
            patch = item.get("patch")
            if not isinstance(filename, str):
                continue
            validate_repository_path(
                filename, label="conversation diff path", allow_glob_chars=True
            )
            paths.append(filename)
            if not isinstance(patch, str) or not patch.strip():
                continue
            file_patches.append((filename, patch))

        emitted_priority_hunks: dict[str, set[str]] = {}
        seen_priority: set[tuple[str, str]] = set()
        for filename, diff_hunk in priority_hunks:
            try:
                validate_repository_path(
                    filename, label="conversation diff path", allow_glob_chars=True
                )
            except ReviewInputError:
                continue
            if not isinstance(diff_hunk, str) or not diff_hunk.strip():
                continue
            priority = (filename, diff_hunk)
            if priority in seen_priority:
                continue
            seen_priority.add(priority)
            part = f"path={filename}\n{diff_hunk}"
            bounded, budget_exhausted = append_part(part, allow_truncation=False)
            if budget_exhausted:
                break
            if bounded is None:
                continue
            if bounded == part:
                emitted_priority_hunks.setdefault(filename, set()).add(diff_hunk)

        for filename, patch in file_patches:
            remaining_patch = _remove_emitted_priority_hunks(
                patch,
                emitted_priority_hunks.get(filename, set()),
                filename=filename,
            )
            if not remaining_patch.strip():
                continue
            part = f"path={filename}\n{remaining_patch}"
            _, budget_exhausted = append_part(part, allow_truncation=True)
            if budget_exhausted:
                break
        return ("\n".join(parts) or None), tuple(dict.fromkeys(paths))

    @classmethod
    def _prioritized_finding_hunks(
        cls,
        *,
        comments: list[dict[str, Any]],
        app_slug: str,
        head_sha: str,
    ) -> tuple[tuple[str, str], ...]:
        """Return newest current-head App hunks for issue-level context first."""

        current = sorted(
            (
                item
                for item in comments
                if cls._is_current_app_finding(
                    item,
                    app_slug=app_slug,
                    head_sha=head_sha,
                )
            ),
            key=cls._comment_created_at,
        )[-20:]
        hunks: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for item in reversed(current):
            path = item.get("path")
            diff_hunk = item.get("diff_hunk")
            if not isinstance(path, str) or not path:
                continue
            try:
                validate_repository_path(
                    path, label="conversation finding path", allow_glob_chars=True
                )
            except ReviewInputError:
                continue
            if not isinstance(diff_hunk, str) or not diff_hunk.strip():
                continue
            value = (path, diff_hunk)
            if value in seen:
                continue
            seen.add(value)
            hunks.append(value)
        return tuple(hunks)

    @staticmethod
    def _comment_created_at(item: dict[str, Any]) -> str:
        created_at = item.get("created_at")
        return created_at if isinstance(created_at, str) else ""

    @staticmethod
    def _is_current_app_finding(
        item: dict[str, Any], *, app_slug: str, head_sha: str
    ) -> bool:
        user = item.get("user")
        return (
            isinstance(user, dict)
            and user.get("login") == app_slug
            and item.get("commit_id") == head_sha
        )

    @staticmethod
    def _prior_findings(
        *,
        comments: list[dict[str, Any]],
        app_slug: str,
        head_sha: str,
    ) -> tuple[ConversationFinding, ...]:
        findings: list[ConversationFinding] = []
        for item in comments:
            if not ConversationPublisher._is_current_app_finding(
                item,
                app_slug=app_slug,
                head_sha=head_sha,
            ):
                continue
            body = _bounded_text(item.get("body"), MAX_CONTEXT_FINDING_BYTES)
            if body is None:
                continue
            path = item.get("path")
            line = item.get("line")
            findings.append(
                ConversationFinding(
                    body=body,
                    path=path if isinstance(path, str) else None,
                    line=line
                    if isinstance(line, int) and not isinstance(line, bool)
                    else None,
                )
            )
        return tuple(findings[-20:])

    def _load_base_learnings(
        self,
        *,
        token: str,
        repository: str,
        base_sha: str,
        changed_paths: tuple[str, ...],
    ) -> tuple[LearningEntry, ...]:
        directory = validate_repository_path(
            ".github/review-sensei/learnings",
            label="conversation learning directory",
        )
        status, payload = self.http.request(
            "GET",
            self.http.repository_path(
                repository,
                f"/contents/{directory}?ref={quote(base_sha, safe='')}",
            ),
            token=token,
        )
        if status == 404:
            return ()
        if status < 200 or status >= 300 or not isinstance(payload, list):
            raise GitHubConversationError("conversation learning lookup failed")
        files = [item for item in payload if isinstance(item, dict)]
        directory_parts = tuple(directory.split("/"))
        learning_files: list[dict[str, Any]] = []
        for item in files:
            path = item.get("path")
            if item.get("type") != "file" or not isinstance(path, str):
                continue
            validate_repository_path(path, label="conversation learning path")
            path_parts = tuple(path.split("/"))
            if path_parts[: len(directory_parts)] != directory_parts:
                # Entries outside the configured directory are malformed Contents
                # responses; fail closed instead of treating them as docs.
                raise GitHubConversationError(
                    "conversation learning path was outside configured directory"
                )
            relative_parts = path_parts[len(directory_parts) :]
            if len(relative_parts) != 1:
                raise GitHubConversationError("conversation learning path was invalid")
            # Direct-child documentation is intentionally never fetched as learning content.
            if not path.endswith(".json"):
                continue
            learning_files.append(item)
        if len(learning_files) > MAX_LEARNING_FILES:
            raise GitHubConversationError("conversation contains too many learnings")
        entries: list[LearningEntry] = []
        for item in sorted(
            learning_files, key=lambda value: str(value.get("path", ""))
        ):
            path = item.get("path")
            if not isinstance(path, str):
                raise GitHubConversationError("conversation learning path was invalid")
            size = item.get("size")
            if isinstance(size, int) and size > MAX_LEARNING_FILE_BYTES:
                raise GitHubConversationError(
                    "conversation learning file was oversized"
                )
            file_status, file_payload = self.http.request(
                "GET",
                self.http.repository_path(
                    repository,
                    f"/contents/{quote(path, safe='/')}?ref={quote(base_sha, safe='')}",
                ),
                token=token,
            )
            if (
                file_status < 200
                or file_status >= 300
                or not isinstance(file_payload, dict)
                or file_payload.get("encoding") != "base64"
                or not isinstance(file_payload.get("content"), str)
            ):
                raise GitHubConversationError("conversation learning file was invalid")
            try:
                raw = base64.b64decode(
                    "".join(file_payload["content"].split()), validate=True
                )
                if len(raw) > MAX_LEARNING_FILE_BYTES:
                    raise ValueError("oversized")
                value = json.loads(raw.decode("utf-8", errors="strict"))
                if not isinstance(value, dict):
                    raise ValueError("invalid root")
                entry = LearningEntry.from_dict(value)
            except (
                binascii.Error,
                UnicodeDecodeError,
                json.JSONDecodeError,
                KeyError,
                TypeError,
                ValueError,
                ReviewInputError,
            ) as exc:
                raise GitHubConversationError(
                    "conversation learning file was invalid"
                ) from exc
            if entry.status == "active":
                entries.append(entry)
        applicable = LearningStore(entries).for_paths(changed_paths)
        selected: list[LearningEntry] = []
        used = 0
        for entry in applicable:
            size = len(
                json.dumps(
                    entry.to_prompt_dict(),
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            )
            if used + size > MAX_CONTEXT_LEARNINGS_BYTES:
                break
            selected.append(entry)
            used += size
        return tuple(selected)


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
