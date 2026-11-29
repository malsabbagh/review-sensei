"""Authorized, bounded GitHub mention-reply publication."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Sequence
from urllib.parse import quote

from review_sensei.bounded_evidence import EvidenceReadBudget
from review_sensei.errors import LearningLoadError, ReviewInputError
from review_sensei.feedback import FeedbackSelector
from review_sensei.human_assessment import PendingHumanReview
from review_sensei.learnings import (
    MAX_LEARNING_FILE_BYTES,
    MAX_LEARNING_FILES,
    LearningStore,
)
from review_sensei.models import (
    ConversationContext,
    ConversationFinding,
    ConversationMessage,
    ConversationReply,
    LearningEntry,
)
from review_sensei.presentation import append_response_instructions
from review_sensei.validation import utf8_size, validate_repository_path

from .action_completion import (
    ReplyFinalizationCompletion,
    _confirmed_finalization,
    _reply_unnecessary,
    rebind_reply_completion,
    reply_completion_from_finalization,
    reply_source,
)
from .approval import ReviewApprovalEligibility
from .errors import (
    GitHubConversationError,
    GitHubConversationTransientError,
    GitHubHTTPError,
    GitHubHTTPTransientError,
    GitHubPublicationError,
)
from .http import HISTORY_PAGE_SIZES, GitHubHttp
from .pending import MAX_PENDING_PAGES, PendingReplyPage, pending_reply_pages
from .publication import (
    ReviewApprovalFinalizer,
    finding_declares_blocking,
    finding_instance_from_body,
    finding_publication_scope,
)
from .qualification import TrustedOpenRouterQualification
from .reply_budget import bounded_reply_publication

if TYPE_CHECKING:
    from .default_human_inventory import HumanInventoryReference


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
DIFF_HUNK_HEADER = re.compile(
    r"^@@ -(?P<old_start>\d+)(?:,(?P<old_count>\d+))? "
    r"\+(?P<new_start>\d+)(?:,(?P<new_count>\d+))? @@"
)
MARKER_PREFIX = "<!-- reviewsensei:reply:v1"


@dataclass(frozen=True)
class _PendingPageStage:
    """Internal page admission after a strict same-report subset scan.

    This replaces only repeated receipt enumeration. Source authorization,
    root association and the live PR preflight still execute in ``publish``.
    The final whole-report scan must confirm every acknowledged ID and body.
    """

    owner: object
    scope: tuple[object, ...]
    page: PendingReplyPage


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
    finalization_completion: ReplyFinalizationCompletion | None = field(
        default=None, compare=False, repr=False
    )


def _carry_finalization(previous: ReplyResult, result: ReplyResult) -> ReplyResult:
    return replace(
        result, finalization_completion=rebind_reply_completion(previous, result)
    )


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
    """Publish an App reply to an authorized explicit @reviewsensei or @sensei mention."""

    def __init__(
        self,
        *,
        http: GitHubHttp,
        qualification_authority: TrustedOpenRouterQualification | None = None,
        human_inventory_reader: Callable[[HumanInventoryReference], PendingHumanReview]
        | None = None,
        human_inventory_reader_factory: Callable[
            ..., Callable[[HumanInventoryReference], PendingHumanReview]
        ]
        | None = None,
        evidence_budget: EvidenceReadBudget | None = None,
        human_inventory_read_token: str | None = None,
    ) -> None:
        self.http = http
        self.human_inventory_reader = human_inventory_reader
        self.finalizer = ReviewApprovalFinalizer(
            http=http,
            qualification_authority=qualification_authority,
            human_inventory_reader=human_inventory_reader,
            human_inventory_reader_factory=human_inventory_reader_factory,
            evidence_budget=evidence_budget,
            human_inventory_read_token=human_inventory_read_token,
        )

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

        if source_actor_id is not None:
            app = source.get("performed_via_github_app")
            if app is not None:
                if (
                    isinstance(app, dict)
                    and type(app.get("id")) is int
                    and app["id"] > 0
                ):
                    return ReplyResult(status="skipped_app_attributed")
                return ReplyResult(status="skipped_unauthorized")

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
        if not isinstance(head_fork, bool) or not isinstance(base_fork, bool):
            raise GitHubConversationError("reply preflight repository was invalid")
        if (
            head_fork
            or head_repo.get("full_name") != repository
            or base_fork
            or base_repo.get("full_name") != repository
        ):
            return ReplyResult(status="skipped_fork")
        if repository_id is not None and (
            type(base_repo.get("id")) is not int or base_repo["id"] != repository_id
        ):
            raise GitHubConversationError("reply preflight repository id mismatched")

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

    def _can_record_resolution(
        self,
        *,
        reply: ConversationReply,
        root_is_app_authored: bool,
        root_body: object,
        resolution_evidence: str | None,
    ) -> bool:
        return bool(
            reply.resolve
            and root_is_app_authored
            and finding_instance_from_body(root_body) is not None
            and isinstance(resolution_evidence, str)
            and re.fullmatch(r"[a-f0-9]{64}", resolution_evidence)
        )

    def publish(
        self,
        *,
        token: str,
        repository: str,
        pull_request: int,
        source_comment_id: int,
        source_updated_at: str,
        head_sha: str,
        reply: ConversationReply,
        app_slug: str,
        root_comment_id: int,
        source_kind: str = "inline",
        pending_page: PendingReplyPage | None = None,
        resolution_evidence: str | None = None,
        resolution_base_sha: str | None = None,
        resolution_token: str | None = None,
        _pending_stage: _PendingPageStage | None = None,
        context_base_sha: str | None = None,
        context_base_ref: str | None = None,
        source_body_sha256: str | None = None,
        repository_id: int | None = None,
    ) -> ReplyResult:
        return self._publish(
            token=token,
            repository=repository,
            pull_request=pull_request,
            source_comment_id=source_comment_id,
            source_updated_at=source_updated_at,
            head_sha=head_sha,
            reply=reply,
            app_slug=app_slug,
            root_comment_id=root_comment_id,
            source_kind=source_kind,
            pending_page=pending_page,
            resolution_evidence=resolution_evidence,
            resolution_base_sha=resolution_base_sha,
            resolution_token=resolution_token,
            _pending_stage=_pending_stage,
            context_base_sha=context_base_sha,
            context_base_ref=context_base_ref,
            source_body_sha256=source_body_sha256,
            repository_id=repository_id,
        )

    def _publish(
        self,
        *,
        token: str,
        repository: str,
        pull_request: int,
        source_comment_id: int,
        source_updated_at: str,
        head_sha: str,
        reply: ConversationReply,
        app_slug: str,
        root_comment_id: int,
        source_kind: str = "inline",
        pending_page: PendingReplyPage | None = None,
        resolution_evidence: str | None = None,
        resolution_base_sha: str | None = None,
        resolution_token: str | None = None,
        complete_report_readback: bool = False,
        _pending_stage: _PendingPageStage | None = None,
        context_base_sha: str | None = None,
        context_base_ref: str | None = None,
        source_body_sha256: str | None = None,
        repository_id: int | None = None,
    ) -> ReplyResult:
        self._validate_optional_source_binding(
            source_body_sha256=source_body_sha256,
            repository_id=repository_id,
        )
        if not GIT_SHA_HEX.fullmatch(head_sha):
            raise GitHubConversationError("reply head sha is invalid")
        if not isinstance(reply, ConversationReply):
            raise GitHubConversationError("reply is invalid")
        context_base = (
            _reply_base(context_base_sha, context_base_ref)
            if context_base_sha is not None or context_base_ref is not None
            else None
        )
        if _pending_stage is not None and (
            not isinstance(_pending_stage, _PendingPageStage)
            or _pending_stage.owner is not self
            or _pending_stage.page != pending_page
            or pending_page is None
            or reply.resolve
            or _pending_stage.scope
            != (
                repository,
                pull_request,
                source_comment_id,
                source_updated_at,
                head_sha,
                app_slug,
                root_comment_id,
                source_kind,
            )
        ):
            raise GitHubConversationError("pending reply stage is invalid")
        marker = reply_marker(
            source_comment_id=source_comment_id,
            source_updated_digest=_digest(source_updated_at),
            pull_request=pull_request,
            head_sha=head_sha,
        )
        if pending_page is not None:
            if not isinstance(pending_page, PendingReplyPage):
                raise GitHubConversationError("pending reply page is invalid")
            marker = marker[:-4] + (
                f" report={pending_page.report_digest} "
                f"part={pending_page.index + 1}/{pending_page.count} "
                f"content={_digest(append_response_instructions(pending_page.body))} -->"
            )
        body = (
            f"{append_response_instructions(pending_page.body if pending_page else reply.body)}"
            f"\n\n{marker}"
        )
        if len(body.encode("utf-8")) > MAX_REPLY_BYTES:
            raise GitHubConversationError("reply body exceeds the configured limit")
        if source_kind not in {"inline", "issue"}:
            raise GitHubConversationError("reply source kind is invalid")
        source_path = (
            f"/pulls/comments/{source_comment_id}"
            if source_kind == "inline"
            else f"/issues/comments/{source_comment_id}"
        )
        status, source = self.http.request(
            "GET",
            self.http.repository_path(
                repository,
                source_path,
            ),
            token=token,
        )
        if status == 404:
            return ReplyResult(status="skipped_source_gone")
        if status < 200 or status >= 300 or not isinstance(source, dict):
            raise GitHubConversationError("reply source lookup failed")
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
        in_reply_to = source.get("in_reply_to_id")
        if source_kind == "issue":
            resolved_root = None
        else:
            authoritative_root = (
                source_comment_id if not isinstance(in_reply_to, int) else in_reply_to
            )
            if root_comment_id != authoritative_root:
                raise GitHubConversationError(
                    "reply root comment does not match source"
                )
            resolved_root = authoritative_root
        root_is_app_authored = False
        root_is_blocking_finding = False
        root_body: object = None
        if source_kind == "inline" and resolved_root != source_comment_id:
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
            if root.get("in_reply_to_id") is not None:
                raise GitHubConversationError("reply root comment is not a root")
            self._require_comment_association(
                comment=root,
                repository=repository,
                pull_request=pull_request,
                source_kind="inline",
            )
            root_user = root.get("user")
            root_is_app_authored = (
                isinstance(root_user, dict)
                and isinstance(root_user.get("login"), str)
                and root_user["login"].casefold() == app_slug.casefold()
                and root_user.get("type") == "Bot"
            )
            root_body = root.get("body")
            root_is_blocking_finding = finding_declares_blocking(root_body)

        existing = (
            None
            if _pending_stage is not None
            else self._find_existing(
                token=token,
                repository=repository,
                pull_request=pull_request,
                marker=marker,
                app_slug=app_slug,
                source_kind=source_kind,
                expected_body=body if pending_page is not None else None,
            )
        )
        if existing is not None and context_base is not None:
            preflight = self.finalizer._preflight(
                token=token,
                repository=repository,
                pull_request=pull_request,
                head_sha=head_sha,
                app_slug=app_slug,
            )
            if preflight.result is not None:
                return ReplyResult(status=preflight.result.status)
            if _reply_base(preflight.base_sha, preflight.base_ref) != context_base:
                return ReplyResult(status="skipped_stale_base")

        if existing is not None:
            if self._can_record_resolution(
                reply=reply,
                root_is_app_authored=root_is_app_authored,
                root_body=root_body,
                resolution_evidence=resolution_evidence,
            ):
                resolution = self._resolve_and_finalize(
                    token=resolution_token,
                    repository=repository,
                    pull_request=pull_request,
                    root_comment_id=resolved_root,
                    head_sha=head_sha,
                    app_slug=app_slug,
                    root_is_blocking_finding=root_is_blocking_finding,
                    source_comment_id=source_comment_id,
                    source_updated_at=source_updated_at,
                    evidence_sha256=resolution_evidence,
                    base_sha=resolution_base_sha,
                )
                return _carry_finalization(
                    resolution,
                    ReplyResult(
                        status="already_replied_and_resolved"
                        if resolution.resolved
                        else "already_replied",
                        comment_id=existing,
                        resolved=resolution.resolved,
                        resolution_status=resolution.resolution_status,
                        approval_status=resolution.approval_status,
                        approval_diagnostic=resolution.approval_diagnostic,
                    ),
                )
            return ReplyResult(status="already_replied", comment_id=existing)

        status, pr = self.http.request(
            "GET",
            self.http.repository_path(repository, f"/pulls/{pull_request}"),
            token=token,
        )
        if status < 200 or status >= 300 or not isinstance(pr, dict):
            raise GitHubConversationError("reply PR preflight failed")
        if type(pr.get("draft")) is not bool:
            raise GitHubConversationError("reply PR preflight draft was invalid")
        if pr.get("state") != "open" or pr.get("draft") is True:
            return ReplyResult(status="skipped_pr_state")
        head = pr.get("head")
        if not isinstance(head, dict) or head.get("sha") != head_sha:
            return ReplyResult(status="skipped_stale_head")
        head_repo = head.get("repo")
        if not isinstance(head_repo, dict):
            raise GitHubConversationError("reply preflight head repository was invalid")
        base = pr.get("base")
        if not isinstance(base, dict):
            raise GitHubConversationError("reply preflight base was invalid")
        base_repo = base.get("repo")
        if not isinstance(base_repo, dict):
            raise GitHubConversationError("reply preflight repository was invalid")
        head_fork = head_repo.get("fork")
        base_fork = base_repo.get("fork")
        if not isinstance(head_fork, bool) or not isinstance(base_fork, bool):
            raise GitHubConversationError("reply preflight repository was invalid")
        if (
            head_fork
            or head_repo.get("full_name") != repository
            or base_fork
            or base_repo.get("full_name") != repository
        ):
            return ReplyResult(status="skipped_fork")
        if repository_id is not None and (
            type(base_repo.get("id")) is not int or base_repo["id"] != repository_id
        ):
            raise GitHubConversationError("reply preflight repository id mismatched")

        if (
            context_base is not None
            and _reply_base(base.get("sha"), base.get("ref")) != context_base
        ):
            return ReplyResult(status="skipped_stale_base")

        request_body: dict[str, object] = {"body": body}
        target = (
            f"/pulls/{pull_request}/comments/{resolved_root}/replies"
            if source_kind == "inline"
            else f"/issues/{pull_request}/comments"
        )
        try:
            status, created = self.http.request(
                "POST",
                self.http.repository_path(repository, target),
                token=token,
                body=request_body,
            )
        except GitHubHTTPTransientError as exc:
            if _pending_stage is not None:
                raise GitHubConversationTransientError(
                    "pending reply page acknowledgement is unknown"
                ) from exc
            existing_after = self._find_existing(
                token=token,
                repository=repository,
                pull_request=pull_request,
                marker=marker,
                app_slug=app_slug,
                source_kind=source_kind,
                expected_body=body if pending_page is not None else None,
            )
            if existing_after is not None:
                return ReplyResult(status="already_replied", comment_id=existing_after)
            raise GitHubConversationTransientError(
                "reply publication failed temporarily"
            ) from exc
        if status == 201 and isinstance(created, dict):
            comment_id = created.get("id")
            if type(comment_id) is int and comment_id > 0:
                if _pending_stage is not None:
                    return ReplyResult(
                        status="pending_page_staged", comment_id=comment_id
                    )
                if pending_page is not None:
                    confirmed = (
                        self._owned_pending_page(
                            token=token,
                            repository=repository,
                            pull_request=pull_request,
                            comment_id=comment_id,
                            app_slug=app_slug,
                            source_kind=source_kind,
                            expected_body=body,
                        )
                        if complete_report_readback
                        else self._find_existing(
                            token=token,
                            repository=repository,
                            pull_request=pull_request,
                            marker=marker,
                            app_slug=app_slug,
                            source_kind=source_kind,
                            expected_body=body,
                        )
                    )
                    if confirmed != comment_id:
                        raise GitHubConversationTransientError(
                            "pending reply page readback was not confirmed"
                        )
                if self._can_record_resolution(
                    reply=reply,
                    root_is_app_authored=root_is_app_authored,
                    root_body=root_body,
                    resolution_evidence=resolution_evidence,
                ):
                    resolution = self._resolve_and_finalize(
                        token=resolution_token,
                        repository=repository,
                        pull_request=pull_request,
                        root_comment_id=resolved_root,
                        head_sha=head_sha,
                        app_slug=app_slug,
                        root_is_blocking_finding=root_is_blocking_finding,
                        source_comment_id=source_comment_id,
                        source_updated_at=source_updated_at,
                        evidence_sha256=resolution_evidence,
                        base_sha=resolution_base_sha,
                    )
                    return _carry_finalization(
                        resolution,
                        ReplyResult(
                            status="replied_and_resolved"
                            if resolution.resolved
                            else "replied",
                            comment_id=comment_id,
                            resolved=resolution.resolved,
                            resolution_status=resolution.resolution_status,
                            approval_status=resolution.approval_status,
                            approval_diagnostic=resolution.approval_diagnostic,
                        ),
                    )
                return ReplyResult(status="replied", comment_id=comment_id)
        if _pending_stage is not None and (
            status == 201 or status in {409, 422, 429} or status >= 500
        ):
            raise GitHubConversationTransientError(
                "pending reply page acknowledgement is unknown"
            )
        if status == 422 or status == 409 or status == 429 or status >= 500:
            existing_after = self._find_existing(
                token=token,
                repository=repository,
                pull_request=pull_request,
                marker=marker,
                app_slug=app_slug,
                source_kind=source_kind,
                expected_body=body if pending_page is not None else None,
            )
            if existing_after is not None:
                if self._can_record_resolution(
                    reply=reply,
                    root_is_app_authored=root_is_app_authored,
                    root_body=root_body,
                    resolution_evidence=resolution_evidence,
                ):
                    resolution = self._resolve_and_finalize(
                        token=resolution_token,
                        repository=repository,
                        pull_request=pull_request,
                        root_comment_id=resolved_root,
                        head_sha=head_sha,
                        app_slug=app_slug,
                        root_is_blocking_finding=root_is_blocking_finding,
                        source_comment_id=source_comment_id,
                        source_updated_at=source_updated_at,
                        evidence_sha256=resolution_evidence,
                        base_sha=resolution_base_sha,
                    )
                    return _carry_finalization(
                        resolution,
                        ReplyResult(
                            status="already_replied_and_resolved"
                            if resolution.resolved
                            else "already_replied",
                            comment_id=existing_after,
                            resolved=resolution.resolved,
                            resolution_status=resolution.resolution_status,
                            approval_status=resolution.approval_status,
                            approval_diagnostic=resolution.approval_diagnostic,
                        ),
                    )
                return ReplyResult(status="already_replied", comment_id=existing_after)
            if status == 422:
                raise GitHubConversationError("reply publication was rejected")
            raise GitHubConversationTransientError(
                "reply publication failed temporarily"
            )
        if status == 404:
            raise GitHubConversationError("reply target was not found")
        if status == 403:
            raise GitHubConversationError("reply publication lacks permission")
        if status == 429 or status >= 500:
            raise GitHubConversationTransientError(
                "reply publication failed temporarily"
            )
        raise GitHubConversationError("reply publication was rejected")

    @bounded_reply_publication
    def publish_pending(
        self,
        *,
        eligibility,
        fence: Callable[[], str | None],
        authority_digest: str = "",
        diagnostic: str | None = None,
        decision_reasons=None,
        assessment_digest: str = "",
        layout: str = "legacy",
        **arguments,
    ) -> ReplyResult:
        """Confirm every bounded page before allowing caller authority updates.

        Use the same transport and caller fence for the entire report. A retry
        reconciles exact App-authored bodies under head/source/report-bound
        markers; neither another source nor a changed result can reuse pages.
        No per-page execution or feedback allowance is created here.
        """
        if not callable(fence):
            raise GitHubConversationError("pending reply fence is missing")
        reply = arguments.get("reply")
        if not isinstance(reply, ConversationReply):
            raise GitHubConversationError("reply is invalid")
        pages = pending_reply_pages(
            body=reply.body,
            head_sha=arguments["head_sha"],
            eligibility=eligibility,
            authority_digest=authority_digest,
            diagnostic=diagnostic,
            decision_reasons=decision_reasons,
            assessment_digest=assessment_digest,
            layout=layout,
        )
        reference_inventory = (
            isinstance(eligibility, ReviewApprovalEligibility)
            and eligibility.human_inventory_reference is not None
        )
        # Referenced/default reports retain their staged transaction. The
        # selected shared-guidance opt-in keeps its exact owned-page readback
        # plus final complete report scan under the original allowance.
        if reference_inventory or (len(pages) > 1 and layout != "shared-guidance-v1"):
            return self._stage_pending_report(
                pages=pages,
                fence=fence,
                arguments=arguments,
                require_association=reference_inventory,
            )
        # Receipt enumeration is read-only. Fence after that scan, immediately
        # before reusing a completed report or writing each missing page; an
        # extra pre-scan fence consumes the same original operation allowance
        # without protecting any additional mutation or authoritative return.
        previous = self._completed_pending_report(
            token=arguments["token"],
            repository=arguments["repository"],
            pull_request=arguments["pull_request"],
            source_kind=arguments.get("source_kind", "inline"),
            source_comment_id=arguments["source_comment_id"],
            source_updated_at=arguments["source_updated_at"],
            head_sha=arguments["head_sha"],
            report_digest=pages[0].report_digest,
            pages=pages,
            app_slug=arguments["app_slug"],
        )
        if previous is not None:
            failure = fence()
            return ReplyResult(
                status=failure or "already_replied",
                comment_id=previous,
                assessment_status="pending_delivery_incomplete" if failure else None,
            )
        # Resolution is a distinct operation. Never resolve/finalize during a
        # partial receipt, even when ordinary conversation inference asked to.
        page_arguments = {**arguments, "reply": ConversationReply(reply.body, False)}
        last = ReplyResult(status="pending_delivery_incomplete")
        created = False
        for page in pages:
            failure = fence()
            if failure is not None:
                return ReplyResult(
                    status=failure,
                    comment_id=last.comment_id,
                    assessment_status="pending_delivery_incomplete",
                )
            last = (
                self._publish(
                    **page_arguments, pending_page=page, complete_report_readback=True
                )
                if layout == "shared-guidance-v1"
                else self.publish(**page_arguments, pending_page=page)
            )
            if last.status not in {"replied", "already_replied"}:
                return ReplyResult(
                    status=last.status,
                    comment_id=last.comment_id,
                    assessment_status="pending_delivery_incomplete",
                )
            created = created or last.status == "replied"
        if layout == "shared-guidance-v1":
            # The compact opt-in report is accepted only as a complete owned
            # report. A later page POST cannot hide edits/removal of an earlier
            # page that already passed its individual readback.
            complete = self._completed_pending_report(
                token=arguments["token"],
                repository=arguments["repository"],
                pull_request=arguments["pull_request"],
                source_kind=arguments.get("source_kind", "inline"),
                source_comment_id=arguments["source_comment_id"],
                source_updated_at=arguments["source_updated_at"],
                head_sha=arguments["head_sha"],
                report_digest=pages[0].report_digest,
                pages=pages,
                app_slug=arguments["app_slug"],
            )
            if complete is None:
                raise GitHubConversationError("pending report readback is incomplete")
        failure = fence()
        if failure is not None:
            return ReplyResult(
                status=failure,
                comment_id=last.comment_id,
                assessment_status="pending_delivery_incomplete",
            )
        return ReplyResult(
            status="replied" if created else "already_replied",
            comment_id=last.comment_id,
        )

    def _stage_pending_report(
        self,
        *,
        pages: tuple[PendingReplyPage, ...],
        fence: Callable[[], str | None],
        arguments: dict[str, Any],
        require_association: bool,
    ) -> ReplyResult:
        """Stage multipage or v5 reports between two strict receipt scans.

        An uncertain write stops staging. Only a complete final remote proof
        can reconcile it; the next invocation may resume a validated subset.
        No partial receipt authorizes a resolution or approval transition.
        """
        scan_arguments = {
            key: arguments[key]
            for key in (
                "token",
                "repository",
                "pull_request",
                "source_comment_id",
                "source_updated_at",
                "head_sha",
                "app_slug",
            )
        }
        scan_arguments.update(
            source_kind=arguments.get("source_kind", "inline"),
            report_digest=pages[0].report_digest,
            pages=pages,
            strict_association=require_association,
            validate_present_association=True,
        )
        known = self._pending_report_parts(**scan_arguments)
        if len(known) == len(pages):
            failure = fence()
            return ReplyResult(
                status=failure or "already_replied",
                comment_id=known[len(pages)],
                assessment_status="pending_delivery_incomplete" if failure else None,
            )
        page_arguments = {
            **arguments,
            "reply": ConversationReply(arguments["reply"].body, False),
        }
        scope = tuple(
            arguments.get(key, "inline") if key == "source_kind" else arguments[key]
            for key in (
                "repository",
                "pull_request",
                "source_comment_id",
                "source_updated_at",
                "head_sha",
                "app_slug",
                "root_comment_id",
                "source_kind",
            )
        )
        acknowledged = dict(known)
        for page in pages:
            if page.index + 1 in known:
                continue
            failure = fence()
            if failure is not None:
                return ReplyResult(
                    status=failure,
                    assessment_status="pending_delivery_incomplete",
                )
            try:
                staged = self.publish(
                    **page_arguments,
                    pending_page=page,
                    _pending_stage=_PendingPageStage(self, scope, page),
                )
            except GitHubConversationTransientError:
                # Never issue a further POST when the last outcome is unknown.
                break
            if staged.status != "pending_page_staged":
                return ReplyResult(
                    status=staged.status,
                    comment_id=staged.comment_id,
                    assessment_status="pending_delivery_incomplete",
                )
            assert staged.comment_id is not None
            acknowledged[page.index + 1] = staged.comment_id
        confirmed = self._pending_report_parts(**scan_arguments)
        if len(confirmed) != len(pages) or any(
            confirmed.get(index) != comment_id
            for index, comment_id in acknowledged.items()
        ):
            raise GitHubConversationTransientError(
                "pending reply report readback is incomplete or changed; retry reconciliation"
            )
        failure = fence()
        return ReplyResult(
            status=failure or "replied",
            comment_id=confirmed[len(pages)],
            assessment_status="pending_delivery_incomplete" if failure else None,
        )

    def _owned_pending_page(
        self,
        *,
        token: str,
        repository: str,
        pull_request: int,
        comment_id: int,
        app_slug: str,
        source_kind: str,
        expected_body: str,
    ) -> int | None:
        """Read the known successful POST id before the final whole-report scan.

        This private path never replaces negative lookup or ambiguous-POST
        reconciliation. Only the enclosing compact report transaction uses it;
        that transaction still scans every report page/duplicate/conflict before
        its last live source/PR/latest-authority fence.
        """
        suffix = "pulls" if source_kind == "inline" else "issues"
        status, comment = self.http.request(
            "GET",
            self.http.repository_path(repository, f"/{suffix}/comments/{comment_id}"),
            token=token,
        )
        if status != 200 or not isinstance(comment, dict):
            raise GitHubConversationError("pending reply page readback unavailable")
        self._require_comment_association(
            comment=comment,
            repository=repository,
            pull_request=pull_request,
            source_kind=source_kind,
        )
        user = comment.get("user")
        if (
            type(comment.get("id")) is not int
            or comment["id"] != comment_id
            or comment.get("body") != expected_body
            or not isinstance(user, dict)
            or user.get("login") != app_slug
            or user.get("type") != "Bot"
        ):
            raise GitHubConversationError("pending reply page readback conflicts")
        return comment_id

    def _completed_pending_report(
        self,
        *,
        token: str,
        repository: str,
        pull_request: int,
        source_kind: str,
        source_comment_id: int,
        source_updated_at: str,
        head_sha: str,
        report_digest: str,
        pages: tuple[PendingReplyPage, ...],
        app_slug: str,
    ) -> int | None:
        """Reconcile complete earlier delivery for the same authoritative state."""
        found = self._pending_report_parts(
            token=token,
            repository=repository,
            pull_request=pull_request,
            source_kind=source_kind,
            source_comment_id=source_comment_id,
            source_updated_at=source_updated_at,
            head_sha=head_sha,
            report_digest=report_digest,
            pages=pages,
            app_slug=app_slug,
        )
        return found[len(pages)] if len(found) == len(pages) else None

    def _pending_report_parts(
        self,
        *,
        token: str,
        repository: str,
        pull_request: int,
        source_kind: str,
        source_comment_id: int,
        source_updated_at: str,
        head_sha: str,
        report_digest: str,
        pages: tuple[PendingReplyPage, ...],
        app_slug: str,
        strict_association: bool = False,
        validate_present_association: bool = False,
    ) -> dict[int, int]:
        """Validate every matching owned receipt, including incomplete subsets."""
        marker = (
            reply_marker(
                source_comment_id=source_comment_id,
                source_updated_digest=_digest(source_updated_at),
                pull_request=pull_request,
                head_sha=head_sha,
            )[:-4]
            + f" report={report_digest} part="
        )
        path = self.http.repository_path(
            repository,
            f"/pulls/{pull_request}/comments"
            if source_kind == "inline"
            else f"/issues/{pull_request}/comments",
        )
        comments = self.http.paginate(
            path=path, token=token, page_sizes=CONVERSATION_COMMENT_PAGE_SIZES
        )
        found: dict[int, int] = {}
        counts: set[int] = set()
        for comment in comments:
            if not isinstance(comment, dict):
                continue
            user, body = comment.get("user"), comment.get("body")
            if (
                not isinstance(user, dict)
                or user.get("login") != app_slug
                or not isinstance(body, str)
                or marker not in body
            ):
                continue
            content, separator, tail = body.rpartition("\n\n" + marker)
            parsed = re.fullmatch(r"(\d+)/(\d+) content=([a-f0-9]{64}) -->", tail)
            if (
                not separator
                or parsed is None
                or user.get("type") != "Bot"
                or len(body.encode("utf-8")) > MAX_REPLY_BYTES
                or type(comment.get("id")) is not int
                or comment["id"] < 1
            ):
                raise GitHubConversationError("pending reply receipt conflicts")
            association_field = (
                "pull_request_url" if source_kind == "inline" else "issue_url"
            )
            if strict_association or (
                validate_present_association and association_field in comment
            ):
                self._require_comment_association(
                    comment=comment,
                    repository=repository,
                    pull_request=pull_request,
                    source_kind=source_kind,
                )
            index, count = int(parsed[1]), int(parsed[2])
            if (
                not 1 <= index <= count == len(pages)
                or index in found
                or comment["id"] in found.values()
                or _digest(content) != parsed[3]
            ):
                raise GitHubConversationError("pending reply receipt conflicts")
            expected_content = append_response_instructions(pages[index - 1].body)
            if content != expected_content:
                raise GitHubConversationError("pending reply receipt conflicts")
            found[index] = comment["id"]
            counts.add(count)
        if len(counts) > 1:
            raise GitHubConversationError("pending reply receipt conflicts")
        return found

    @bounded_reply_publication
    def publish_current(self, **arguments) -> ReplyResult:
        """Ordinary replies also show trusted current-head pending state."""
        source_body_sha256 = arguments.get("source_body_sha256")
        repository_id = arguments.get("repository_id")
        self._validate_optional_source_binding(
            source_body_sha256=source_body_sha256,
            repository_id=repository_id,
        )
        eligibility = self.finalizer.load_eligibility(
            token=arguments["token"],
            repository=arguments["repository"],
            pull_request=arguments["pull_request"],
            head_sha=arguments["head_sha"],
            app_slug=arguments["app_slug"],
        )

        last_source: dict[str, Any] | None = None

        def fence() -> str | None:
            nonlocal last_source
            source_kind = arguments.get("source_kind", "inline")
            suffix = "pulls" if source_kind == "inline" else "issues"
            status, source = self.http.request(
                "GET",
                self.http.repository_path(
                    arguments["repository"],
                    f"/{suffix}/comments/{arguments['source_comment_id']}",
                ),
                token=arguments["token"],
            )
            if status == 404:
                return "skipped_source_gone"
            if status != 200 or not isinstance(source, dict):
                raise GitHubConversationError("reply source lookup failed")
            self._require_comment_association(
                comment=source,
                repository=arguments["repository"],
                pull_request=arguments["pull_request"],
                source_kind=source_kind,
            )
            skip_status = self._check_source_revision_and_auth(
                source=source,
                source_updated_at=arguments["source_updated_at"],
                source_body_sha256=source_body_sha256,
                app_slug=arguments["app_slug"],
            )
            if skip_status is not None:
                return skip_status
            current = self.finalizer.load_eligibility(
                token=arguments["token"],
                repository=arguments["repository"],
                pull_request=arguments["pull_request"],
                head_sha=arguments["head_sha"],
                app_slug=arguments["app_slug"],
            )
            if current != eligibility:
                return "skipped_stale_head"
            preflight = self.finalizer._preflight(
                token=arguments["token"],
                repository=arguments["repository"],
                pull_request=arguments["pull_request"],
                head_sha=arguments["head_sha"],
                app_slug=arguments["app_slug"],
            )
            if preflight.result is not None:
                return preflight.result.status
            if repository_id is not None and preflight.repository_id != repository_id:
                raise GitHubConversationError(
                    "reply preflight repository id mismatched"
                )
            if (
                arguments.get("context_base_sha") is not None
                or arguments.get("context_base_ref") is not None
            ) and _reply_base(preflight.base_sha, preflight.base_ref) != _reply_base(
                arguments.get("context_base_sha"), arguments.get("context_base_ref")
            ):
                return "skipped_stale_base"
            last_source = source
            return None

        outcome = self.publish_pending(
            eligibility=eligibility, fence=fence, **arguments
        )
        # Keep the existing resolver/finalizer, but enter only after a complete
        # pending receipt. Its own live head/thread/eligibility guards still run.
        if arguments["reply"].resolve and outcome.status in {
            "replied",
            "already_replied",
        }:
            consumer = getattr(self.finalizer, "_finding_lifecycle_consumer", None)
            if (
                consumer is not None
                and consumer.enrolled
                and arguments.get("source_kind", "inline") == "inline"
                and outcome.assessment_status is None
            ):
                # This call just authenticated the entire report and its final
                # source/head/authority fence. Do not publish/read that same
                # page a second time merely to reach resolution. The resolver
                # still freshly authenticates the source, root, exact finding,
                # eligibility and PR before any durable resolution or mutation.
                resolution = self._resolve_and_finalize(
                    token=arguments.get("resolution_token"),
                    repository=arguments["repository"],
                    pull_request=arguments["pull_request"],
                    root_comment_id=arguments["root_comment_id"],
                    head_sha=arguments["head_sha"],
                    app_slug=arguments["app_slug"],
                    root_is_blocking_finding=False,
                    source_comment_id=arguments["source_comment_id"],
                    source_updated_at=arguments["source_updated_at"],
                    evidence_sha256=arguments.get("resolution_evidence"),
                    base_sha=arguments.get("resolution_base_sha"),
                )
                return _carry_finalization(
                    resolution,
                    replace(
                        outcome,
                        resolved=resolution.resolved,
                        resolution_status=resolution.resolution_status,
                        approval_status=resolution.approval_status,
                        approval_diagnostic=resolution.approval_diagnostic,
                    ),
                )
            last_page = pending_reply_pages(
                body=arguments["reply"].body,
                head_sha=arguments["head_sha"],
                eligibility=eligibility,
            )[-1]
            resolved = self.publish(**arguments, pending_page=last_page)
            return resolved
        if (
            not arguments["reply"].resolve
            and outcome.status in {"replied", "already_replied"}
            and outcome.assessment_status is None
            and fence() is None
            and last_source is not None
            and isinstance(last_source.get("body"), str)
        ):
            source = reply_source(
                repository=arguments["repository"],
                pull_request=arguments["pull_request"],
                head_sha=arguments["head_sha"],
                kind=arguments.get("source_kind", "inline"),
                source_id=arguments["source_comment_id"],
                updated_at=arguments["source_updated_at"],
                body=last_source["body"],
            )
            return replace(
                outcome, finalization_completion=_reply_unnecessary(outcome, source)
            )
        return outcome

    def _resolve_and_finalize(self, **kwargs) -> ReplyResult:
        consumer = getattr(self.finalizer, "_finding_lifecycle_consumer", None)
        if consumer is not None:
            return consumer.run(lambda: self._resolve_and_finalize_current(**kwargs))
        return self._resolve_and_finalize_current(**kwargs)

    def _resolve_and_finalize_current(
        self,
        *,
        token: str | None,
        repository: str,
        pull_request: int,
        root_comment_id: int | None,
        head_sha: str,
        app_slug: str,
        root_is_blocking_finding: bool,
        source_comment_id: int | None = None,
        source_updated_at: str | None = None,
        evidence_sha256: str | None = None,
        base_sha: str | None = None,
    ) -> ReplyResult:
        """Confirm durable addressed authority before mutation; retain partial success."""
        from .thread_resolution import (
            FindingThreadResolver,
            digest,
            resolution_marker,
            resolution_records,
        )

        result = ReplyResult(
            status="replied",
            resolution_status="unconfirmed",
            approval_status="approval_withheld",
            approval_diagnostic="approval_withheld",
        )
        if not token:
            return result
        try:
            if (
                type(root_comment_id) is not int
                or type(source_comment_id) is not int
                or not isinstance(base_sha, str)
                or not GIT_SHA_HEX.fullmatch(base_sha)
                or not isinstance(evidence_sha256, str)
                or re.fullmatch(r"[a-f0-9]{64}", evidence_sha256) is None
            ):
                return result
            status, root = self.http.request(
                "GET",
                self.http.repository_path(
                    repository, f"/pulls/comments/{root_comment_id}"
                ),
                token=token,
            )
            if (
                status != 200
                or not isinstance(root, dict)
                or str(root.get("user", {}).get("login", "")).casefold()
                != app_slug.casefold()
                or root.get("user", {}).get("type") != "Bot"
                or root.get("id") != root_comment_id
                or root.get("in_reply_to_id") is not None
            ):
                return result
            self._require_comment_association(
                comment=root,
                repository=repository,
                pull_request=pull_request,
                source_kind="inline",
            )
            scope = finding_publication_scope(root.get("body"))
            instance = finding_instance_from_body(root.get("body"))
            if (
                scope is None
                or scope[1:4] != (pull_request, head_sha, base_sha)
                or instance is None
            ):
                return result
            status, source = self.http.request(
                "GET",
                self.http.repository_path(
                    repository, f"/pulls/comments/{source_comment_id}"
                ),
                token=token,
            )
            if (
                status != 200
                or not isinstance(source, dict)
                or source.get("updated_at") != source_updated_at
            ):
                return result
            reviews = self.finalizer._load_head_reviews(
                token=token, repository=repository, pull_request=pull_request
            )
            eligibility = self.finalizer._eligibility_from_reviews(
                reviews,
                head_sha=head_sha,
                app_slug=app_slug,
                require_valid=True,
                token=token,
                repository=repository,
                pull_request=pull_request,
            )
            if eligibility is None:
                return result
            index = self.finalizer.finding_index_from_reviews(
                reviews,
                repository_id=scope[0],
                pull_request=pull_request,
                head_sha=head_sha,
                app_slug=app_slug,
                eligibility=eligibility,
            )
            if (
                index is None
                or index.base_sha != base_sha
                or not any(
                    entry.instance == instance and not entry.body_placed
                    for entry in index.entries
                )
            ):
                return result
            record = {
                "repo": scope[0],
                "pr": pull_request,
                "head": head_sha,
                "base": base_sha,
                "result": eligibility.result_digest,
                "instance": instance,
                "root": root_comment_id,
                "source": source_comment_id,
                "updated": source_updated_at,
                "actor": source.get("user", {}).get("login"),
                "source_digest": digest(source.get("body", "")),
                "evidence": evidence_sha256,
            }
            resolver = FindingThreadResolver(self.http)
            if not resolver.source_valid(
                token=token, repository=repository, record=record, app_slug=app_slug
            ):
                return result
            current = self.finalizer.load_eligibility(
                token=token,
                repository=repository,
                pull_request=pull_request,
                head_sha=head_sha,
                app_slug=app_slug,
            )
            live = self.finalizer._preflight(
                token=token,
                repository=repository,
                pull_request=pull_request,
                head_sha=head_sha,
                app_slug=app_slug,
            )
            if (
                current != eligibility
                or live.result is not None
                or live.app_authored
                or live.repository_id != scope[0]
                or live.base_sha != base_sha
            ):
                return result
            if record not in resolution_records(reviews, app_slug):
                # The full record is independent of reply paging/size and is never omitted.
                body = (
                    "Recorded addressed finding; thread resolution and approval are checked separately.\n\n"
                    + resolution_marker(record)
                )
                try:
                    self.finalizer.http.request(
                        "POST",
                        self.http.repository_path(
                            repository, f"/pulls/{pull_request}/reviews"
                        ),
                        token=token,
                        body={"commit_id": head_sha, "event": "COMMENT", "body": body},
                    )
                except GitHubHTTPError:
                    pass  # Ambiguous writes grant nothing until the exact record reads back.
                reviews = self.finalizer._load_head_reviews(
                    token=token, repository=repository, pull_request=pull_request
                )
                if record not in resolution_records(reviews, app_slug):
                    return result
            apply_authenticated_finding_resolution(
                self.finalizer,
                repository_id=scope[0],
                pull_request=pull_request,
                head_sha=head_sha,
                instances=(instance,),
                evidence_sha256=evidence_sha256,
            )
            resolution = self.finalizer.reconcile_decided_threads(
                token=token,
                repository=repository,
                repository_id=scope[0],
                pull_request=pull_request,
                head_sha=head_sha,
                app_slug=app_slug,
                eligibility=eligibility,
                index=index,
                reviews=reviews,
            )
            resolved = (
                instance in resolution.resolved
                and instance not in resolution.unconfirmed
            )
            result = ReplyResult(
                status="replied",
                resolved=resolved,
                resolution_status="resolved" if resolved else "unconfirmed",
                approval_status="approval_withheld",
                approval_diagnostic="approval_withheld",
            )
            finalized = self.finalizer.finalize(
                token=token,
                repository=repository,
                pull_request=pull_request,
                head_sha=head_sha,
                app_slug=app_slug,
                eligibility=eligibility,
                require_persisted=True,
            )
            completed = ReplyResult(
                status="replied",
                resolved=resolved,
                resolution_status=result.resolution_status,
                approval_status=finalized.status,
                approval_diagnostic=finalized.diagnostic,
            )
            # This generic resolution route selects no check publication. Its
            # thread operation still has to establish every selected target.
            if not resolution.unconfirmed and resolved:
                native = replace(
                    finalized,
                    thread_resolution="resolved",
                    finalization_completion=None,
                )
                native = replace(
                    native,
                    finalization_completion=_confirmed_finalization(finalized, native),
                )
                if isinstance(source_updated_at, str) and isinstance(
                    source.get("body"), str
                ):
                    bound = reply_source(
                        repository=repository,
                        pull_request=pull_request,
                        head_sha=head_sha,
                        kind="inline",
                        source_id=source_comment_id,
                        updated_at=source_updated_at,
                        body=source["body"],
                    )
                    completed = replace(
                        completed,
                        finalization_completion=reply_completion_from_finalization(
                            native,
                            completed,
                            bound,
                            result_digest=eligibility.result_digest,
                        ),
                    )
            return completed
        except (
            GitHubHTTPError,
            GitHubPublicationError,
            GitHubConversationError,
            ReviewInputError,
            AttributeError,
            TypeError,
        ):
            return result

    def existing_replied(
        self,
        *,
        token: str,
        repository: str,
        pull_request: int,
        prepared: PreparedConversation,
        app_slug: str,
        producer_id: int | None = None,
    ) -> ReplyResult | None:
        """Bounded pre-inference receipt check, never a decision reconstruction.

        The caller first prepares/authenticates this exact source and live head.
        A legacy text receipt proves delivery only, not the provider's structured
        resolution decision. Return a held already-replied result rather than
        infer again or derive approval authority from natural language.
        """
        marker = reply_marker(
            source_comment_id=prepared.source_comment_id,
            source_updated_digest=_digest(prepared.source_updated_at),
            pull_request=pull_request,
            head_sha=prepared.head_sha,
        )
        if producer_id is None:
            status, producer = self.http.request(
                "GET",
                "/users/" + quote(app_slug, safe=""),
                token=token,
            )
            if (
                status != 200
                or not isinstance(producer, dict)
                or type(producer.get("id")) is not int
                or producer["id"] < 1
                or producer.get("type") != "Bot"
                or str(producer.get("login", "")).casefold() != app_slug.casefold()
            ):
                raise GitHubConversationError("reply receipt producer is unavailable")
            producer_id = producer["id"]
        elif type(producer_id) is not int or producer_id < 1:
            raise GitHubConversationError("reply receipt producer is invalid")
        path = self.http.repository_path(
            repository,
            f"/pulls/{pull_request}/comments"
            if prepared.source_kind == "inline"
            else f"/issues/{pull_request}/comments",
        )
        rows = self.http.paginate(
            path=path, token=token, page_sizes=CONVERSATION_COMMENT_PAGE_SIZES
        )
        found = []
        pages = {}
        prefix = marker[:-4]
        for comment in rows:
            if not isinstance(comment, dict):
                continue
            user, body = comment.get("user"), comment.get("body")
            if not isinstance(body, str) or prefix not in body:
                continue
            if (
                not isinstance(user, dict)
                or user.get("id") != producer_id
                or user.get("type") != "Bot"
                or str(user.get("login", "")).casefold() != app_slug.casefold()
            ):
                continue
            self._require_comment_association(
                comment=comment,
                repository=repository,
                pull_request=pull_request,
                source_kind=prepared.source_kind,
            )
            content, separator, tail = body.rpartition("\n\n" + prefix)
            page = re.fullmatch(
                r" report=([a-f0-9]{64}) part=([1-9][0-9]*)/([1-9][0-9]*) content=([a-f0-9]{64}) -->",
                tail,
            )
            if (
                not separator
                or body.count(prefix) != 1
                or (tail != " -->" and page is None)
                or len(body.encode()) > MAX_REPLY_BYTES
                or type(comment.get("id")) is not int
                or comment["id"] < 1
                or (
                    prepared.source_kind == "inline"
                    and comment.get("in_reply_to_id") != prepared.root_comment_id
                )
            ):
                raise GitHubConversationError("reply receipt conflicts")
            if page is not None:
                report, index, count, digest = page.groups()
                index, count = int(index), int(count)
                if (
                    not 1 <= index <= count <= MAX_PENDING_PAGES
                    or _digest(content) != digest
                ):
                    raise GitHubConversationError("pending reply receipt conflicts")
                key = (report, index)
                if key in pages:
                    raise GitHubConversationError("pending reply receipt is duplicated")
                pages[key] = (count, comment["id"])
            else:
                found.append(comment["id"])
        if len(found) > 1:
            raise GitHubConversationError("reply receipt is duplicated")
        if pages:
            reports = {report for report, _ in pages}
            counts = {count for count, _ in pages.values()}
            if found or len(reports) != 1 or len(counts) != 1:
                raise GitHubConversationError("pending reply receipt conflicts")
            count = next(iter(counts))
            if {index for _, index in pages} != set(range(1, count + 1)):
                return ReplyResult(
                    status="already_replied",
                    approval_status="approval_withheld",
                    approval_diagnostic="pending_reply_delivery_incomplete",
                    resolution_status="unconfirmed",
                )
            found.append(next(iter(pages.values()))[1])
        if not found:
            return None
        return ReplyResult(
            status="already_replied",
            comment_id=found[0],
            approval_status="approval_withheld",
            approval_diagnostic="retained_structured_decision_unavailable",
            resolution_status="unconfirmed",
        )

    def _find_existing(
        self,
        *,
        token: str,
        repository: str,
        pull_request: int,
        marker: str,
        app_slug: str,
        source_kind: str = "inline",
        expected_body: str | None = None,
    ) -> int | None:
        path = self.http.repository_path(
            repository,
            f"/pulls/{pull_request}/comments"
            if source_kind == "inline"
            else f"/issues/{pull_request}/comments",
        )
        # A failed reconciliation is not evidence that no reply exists. Let
        # the bounded transport error propagate so publication fails closed.
        try:
            payload = self.http.paginate(
                path=path,
                token=token,
                page_sizes=CONVERSATION_COMMENT_PAGE_SIZES,
            )
        except GitHubHTTPTransientError as exc:
            raise GitHubConversationTransientError(
                "reply reconciliation failed temporarily"
            ) from exc
        except GitHubHTTPError as exc:
            raise GitHubConversationError("reply reconciliation failed") from exc
        found: list[int] = []
        for comment in payload:
            if not isinstance(comment, dict):
                continue
            body = comment.get("body")
            user = comment.get("user")
            if (
                isinstance(body, str)
                and marker in body
                and isinstance(user, dict)
                and user.get("login") == app_slug
            ):
                if expected_body is not None and (
                    body != expected_body or user.get("type") != "Bot"
                ):
                    raise GitHubConversationError("pending reply page conflicts")
                number = comment.get("id")
                if type(number) is int and number > 0:
                    if expected_body is None:
                        return number
                    found.append(number)
        if len(found) > 1:
            raise GitHubConversationError("pending reply page is duplicated")
        return found[0] if found else None


def apply_authenticated_finding_resolution(
    finalizer, *, repository_id, pull_request, head_sha, instances, evidence_sha256
):
    """Project exact, freshly authenticated resolution authority into full state.

    This is not host-resolved inference or a maintainer override. Uncertain
    native bindings and ambiguous multi-target criteria cannot be discharged by
    a single-instance reply. Slots remain contingent until native confirmation.
    The consumer journal checkpoints this shared projection before its next
    native mutation and on exit.
    """
    import hashlib
    from dataclasses import replace

    from review_sensei.active_finding_window import apply_dispositions_to_window_state
    from review_sensei.bounded_evidence import canonical_bytes
    from review_sensei.finding_drift import apply_dispositions_to_drift_state
    from review_sensei.human_assessment import finding_instance_fingerprint

    if (
        not isinstance(evidence_sha256, str)
        or re.fullmatch(r"[a-f0-9]{64}", evidence_sha256) is None
    ):
        raise GitHubConversationError("finding resolution evidence is invalid")
    receipts: tuple[Mapping[str, Any], ...] = ()
    for carrier_name in ("_finding_lifecycle_journal", "_finding_lifecycle_consumer"):
        carrier = getattr(finalizer, carrier_name, None)
        reviewer = getattr(carrier, "reviewer", None) if carrier is not None else None
        reader = getattr(reviewer, "native_finding_receipts", None)
        if callable(reader):
            carrier_receipts = tuple(
                reader(repository_id=repository_id, pull_request=pull_request)
            )
            if carrier_receipts:
                receipts = carrier_receipts
                break
    native_reader = getattr(finalizer, "native_finding_receipts", None)
    if not receipts and callable(native_reader):
        receipts = tuple(
            native_reader(repository_id=repository_id, pull_request=pull_request)
        )
    if not receipts:
        receipts = tuple(
            (getattr(finalizer, "_native_finding_receipt_records", None) or {})
            .get((repository_id, pull_request), {})
            .values()
        )
    key = (repository_id, pull_request)
    for attr, apply, inventory_attr in (
        (
            "_active_window_states",
            apply_dispositions_to_window_state,
            "authoritative_decision_inventory",
        ),
        ("_drift_states", apply_dispositions_to_drift_state, "inventory"),
    ):
        states = getattr(finalizer, attr, {})
        state = states.get(key)
        if state is None or state.head_sha != head_sha:
            continue
        inventory = getattr(state, inventory_attr)
        # Existing instance matching handles projected moved anchors. Restrict
        # its selected candidates first so no ambiguous whole concern or uncertain
        # native slot is waived by a reply/assessment.
        held: set[str] = set()
        held_instances: set[str] = set()
        if attr == "_active_window_states":
            slot_states = {
                s.target: s.state for s in state.display_active_findings.slots
            }
            for item in inventory.obligations:
                uncertain = item.native_target is not None and (
                    slot_states.get(item.native_target, item.target_state)
                    == "uncertain"
                    or item.target_state == "uncertain"
                )
                if uncertain or item.lifecycle_state in {
                    "ambiguous-multi-target",
                    "ambiguous-identity",
                }:
                    held.add(item.obligation_id)
                    if item.comment is not None:
                        held_instances.add(finding_instance_fingerprint(item.comment))
                        projected = replace(
                            item.comment,
                            path=item.path or item.comment.path,
                            line=item.line
                            if item.line is not None
                            else item.comment.line,
                            side=item.side,
                            symbol=(
                                item.symbol
                                if item.symbol is not None
                                else item.comment.symbol
                            ),
                        )
                        held_instances.add(finding_instance_fingerprint(projected))
                    for r in receipts:
                        if r.get("obligation_id") == item.obligation_id or (
                            item.native_target is not None
                            and (
                                r.get("thread_id") == item.native_target
                                or r.get("target") == item.native_target
                            )
                        ):
                            inst = r.get("instance")
                            if isinstance(inst, str):
                                held_instances.add(inst)
        else:
            from review_sensei.finding_drift import project_drift_review_result
            from review_sensei.models import ReviewResult as _DriftProjResult

            projected_result = project_drift_review_result(
                _DriftProjResult(
                    summary="drift-projection",
                    comments=(),
                    provider="internal",
                    review_status="complete" if state.review_complete else "partial",
                ),
                state,
            )
            ob_ids = {item.obligation_id for item in inventory.obligations}
            projected_entries = tuple(
                entry for entry in state.active_entries if entry.obligation_id in ob_ids
            )
            projected_by_oid = {
                entry.obligation_id: p_comment
                for entry, p_comment in zip(
                    projected_entries, projected_result.comments, strict=True
                )
            }
            slot_states = {s.target: s.state for s in state.slots}
            for item in inventory.obligations:
                tb = item.thread_binding
                uncertain = tb is not None and (
                    tb.slot_state == "uncertain"
                    or slot_states.get(tb.thread_id) == "uncertain"
                )
                if uncertain or item.lifecycle_state in {
                    "ambiguous-multi-target",
                    "ambiguous-identity",
                }:
                    held.add(item.obligation_id)
                    held_instances.add(
                        finding_instance_fingerprint(
                            item.synthetic_comment_for_placement()
                        )
                    )
                    if item.latest_comment is not None:
                        held_instances.add(
                            finding_instance_fingerprint(item.latest_comment)
                        )
                    proj_c = projected_by_oid.get(item.obligation_id)
                    if proj_c is not None:
                        held_instances.add(finding_instance_fingerprint(proj_c))
                    for r in receipts:
                        if r.get("obligation_id") == item.obligation_id or (
                            tb is not None
                            and (
                                r.get("thread_id") == tb.thread_id
                                or r.get("target") == tb.thread_id
                            )
                        ):
                            inst = r.get("instance")
                            if isinstance(inst, str):
                                held_instances.add(inst)
        safe_instances = tuple(inst for inst in instances if inst not in held_instances)
        candidate = apply(
            state,
            honored_fingerprints=(),
            honored_instances=safe_instances,
            actor="authenticated-resolution",
            head_sha=head_sha,
            slot_released=False,
        )
        before = {item.obligation_id: item for item in inventory.obligations}
        updated = []
        for item in getattr(candidate, inventory_attr).obligations:
            old = before[item.obligation_id]
            if old.unresolved and not item.unresolved:
                if item.obligation_id in held:
                    # Defense in depth: never discharge an ambiguous or uncertain obligation.
                    return
                proof = hashlib.sha256(
                    canonical_bytes(
                        {
                            "kind": "authenticated-finding-resolution-v1",
                            "obligation_id": item.obligation_id,
                            "head_sha": head_sha,
                            "evidence_sha256": evidence_sha256,
                        }
                    )
                ).hexdigest()
                item = replace(
                    item,
                    lifecycle_state="verified-fixed",
                    resolution_proof_sha256=proof,
                )
            updated.append(item)
        states[key] = replace(
            candidate,
            **{
                inventory_attr: replace(
                    getattr(candidate, inventory_attr), obligations=tuple(updated)
                )
            },
        )


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
