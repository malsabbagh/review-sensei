"""Part of the ReviewSensei v6 GitHub-governed recovery engine."""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from datetime import datetime, timezone
from enum import Enum, auto
from typing import Any
from urllib.parse import urlsplit

from review_sensei.errors import ReviewInputError, ReviewSenseiError

from .. import v6_maintainer_commands
from ..errors import (
    GitHubHTTPTransientError,
)
from ..v6_credential_matrix import (
    GitHubEventKind,
    RepositoryVisibility,
)
from ..v6_pagination import (
    PaginatedRecord,
)
from ..v6_recovery_ledger import (
    CompletionReceiptRecord,
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    V6LedgerRecord,
    WriteIntentRecord,
    WriterOwnershipProof,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_comment,
    format_v6_record_marker,
    iter_v6_ledger_lines,
    verify_app_authored_record,
)
from ..v6_recovery_ledger import effect_tag as _effect_tag
from ..v6_review_details import (
    detail_operation_index,
    verified_detail_count,
)
from ..v6_transport import (
    DualCredentialGitHubClient,
    DualCredentialResponse,
)
from .models import (
    _COMMAND_OWNER_OPERATION_RE,
    _MENTION_EFFECT,
    _PR_SCOPED_PATH_RE,
    RecoveryRequest,
    StaleWriterOwnershipError,
    _AmbiguousWriteOutcomeError,
    _NativeReviewWriter,
    _UnconfirmedLedgerRecord,
)


def _assert_target_pr_binding(
    request: RecoveryRequest,
    *,
    path: str,
) -> None:
    """Refuse any cross-repository or cross-PR mutation despite repo-scoped tokens."""

    proof = request.ownership_proof
    if (
        proof.repository_id != request.repository_id
        or proof.pull_request != request.pull_request
    ):
        raise StaleWriterOwnershipError(
            "writer ownership proof target mismatch: "
            f"proof=({proof.repository_id},{proof.pull_request}) != "
            f"request=({request.repository_id},{request.pull_request})",
            diagnostic="v6_cross_pr_write_refused",
        )
    if request.owner_marker is not None and (
        request.owner_marker.pr_head_sha != proof.pr_head_sha
        or (
            request.slot_key is not None
            and request.owner_marker.slot_key != request.slot_key
        )
    ):
        raise StaleWriterOwnershipError(
            "owner_marker binding does not match active lease slot/head",
            diagnostic="v6_cross_pr_write_refused",
        )

    parsed_path = urlsplit(path).path
    if parsed_path == "/graphql":
        return
    expected_prefix = f"/repos/{request.owner}/{request.repo}/"
    if not parsed_path.startswith(expected_prefix):
        raise StaleWriterOwnershipError(
            f"refusing mutation outside leased repository {request.owner}/{request.repo}: {parsed_path!r}",
            diagnostic="v6_cross_pr_write_refused",
        )
    pr_match = _PR_SCOPED_PATH_RE.match(parsed_path)
    if pr_match is not None and int(pr_match.group(4)) != request.pull_request:
        raise StaleWriterOwnershipError(
            f"refusing cross-PR mutation targeting PR #{pr_match.group(4)} "
            f"under lease for PR #{request.pull_request}",
            diagnostic="v6_cross_pr_write_refused",
        )


def verify_writer_ownership(
    proof: WriterOwnershipProof,
    *,
    live_repository_id: int,
    live_pull_request: int,
    live_pr_head_sha: str,
    active_writer_epoch: int,
    pr_state: str = "open",
    active_run_id: int | None = None,
    active_run_attempt: int | None = None,
    run_status: str | None = None,
    allow_head_mismatch: bool = False,
) -> None:
    """Fail closed unless ``proof`` proves exclusive ownership against live PR state."""

    if not isinstance(proof, WriterOwnershipProof):
        raise TypeError("proof must be a WriterOwnershipProof")
    if not proof.verified_by_broker:
        raise StaleWriterOwnershipError(
            f"writer ownership proof for {proof.operation_id!r} was not verified by broker",
            diagnostic="v6_unverified_writer_proof",
        )
    if (
        proof.repository_id != live_repository_id
        or proof.pull_request != live_pull_request
    ):
        raise StaleWriterOwnershipError(
            "writer ownership proof target mismatch: expected "
            f"repo={live_repository_id}/pr={live_pull_request}, got "
            f"repo={proof.repository_id}/pr={proof.pull_request}",
            diagnostic="v6_writer_target_mismatch",
        )
    if pr_state.lower() != "open":
        raise StaleWriterOwnershipError(
            f"refusing write to non-open PR state {pr_state!r}",
            diagnostic="v6_pr_not_open",
        )
    if not allow_head_mismatch and proof.pr_head_sha != live_pr_head_sha:
        raise StaleWriterOwnershipError(
            f"stale writer head SHA {proof.pr_head_sha} != live {live_pr_head_sha}",
            diagnostic="v6_stale_writer_head",
        )
    if proof.writer_epoch != active_writer_epoch:
        raise StaleWriterOwnershipError(
            f"superseded writer epoch {proof.writer_epoch} != active {active_writer_epoch}",
            diagnostic="v6_superseded_writer_epoch",
        )
    if active_run_id is not None and proof.run_id != active_run_id:
        raise StaleWriterOwnershipError(
            f"superseded writer run_id {proof.run_id} != active {active_run_id}",
            diagnostic="v6_superseded_writer_run",
        )
    if active_run_attempt is not None and proof.run_attempt != active_run_attempt:
        raise StaleWriterOwnershipError(
            f"superseded writer run_attempt {proof.run_attempt} != active {active_run_attempt}",
            diagnostic="v6_superseded_writer_attempt",
        )
    if run_status is not None and run_status.lower() in {
        "completed",
        "cancelled",
        "failure",
        "timed_out",
    }:
        raise StaleWriterOwnershipError(
            f"writer run {proof.run_id} is already terminal ({run_status})",
            diagnostic="v6_terminal_writer_run",
        )


def _confirmed_immutable_comment(
    comments: Iterable[Mapping[str, Any]],
    record: V6LedgerRecord,
    *,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
    inferred_bot_user_id: int | None = None,
) -> Mapping[str, Any] | None:
    """Find the unique authenticated comment for the exact immutable record in a complete PR scan."""
    record_id = getattr(record, "record_id", None)
    if record_id is None:
        return None
    marker = format_v6_record_marker(record)
    found = None
    for comment in comments:
        body = comment.get("body")
        if not isinstance(body, str) or not verify_app_authored_record(
            comment,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
            inferred_bot_user_id=inferred_bot_user_id,
        ):
            continue
        try:
            records = extract_v6_record_markers(body, strict=True)
        except ReviewInputError:
            return None
        for candidate in records:
            if getattr(candidate, "record_id", None) != record_id:
                continue
            cid = comment.get("id")
            if (
                found is not None
                or candidate != record
                or marker not in iter_v6_ledger_lines(body)
                or type(cid) is not int
                or cid <= 0
            ):
                return None
            found = comment
    return found


def _exact_ledger_marker_at(
    comments: Sequence[PaginatedRecord],
    *,
    request: RecoveryRequest,
    record: V6LedgerRecord,
    comment_id: int,
) -> bool:
    found = _confirmed_immutable_comment(
        (item.payload for item in comments),
        record,
        expected_app_id=request.expected_app_id,
        expected_bot_login=request.expected_bot_login,
        expected_bot_user_id=request.expected_bot_user_id,
    )
    return found is not None and found["id"] == comment_id


def confirm_publication_record(
    client: DualCredentialGitHubClient,
    *,
    post: Callable[[], DualCredentialResponse],
    record: WriteIntentRecord
    | OwnerMarkerRecord
    | NonSubmissionProofRecord
    | CompletionReceiptRecord,
    comment_path: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    now_epoch: float | None,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
    inferred_bot_user_id: int | None = None,
) -> Mapping[str, Any]:
    """Submit once and require the intended authenticated ledger record before proceeding."""
    try:
        response = post()
        verify_write_response_readback(
            response,
            expected_marker=record,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
            inferred_bot_user_id=inferred_bot_user_id,
        )
        return response.body
    except (_AmbiguousWriteOutcomeError, GitHubHTTPTransientError, OSError):
        pass

    # A fresh complete PR read can confirm a write even if its response had no authorship.
    # The cached admission snapshot predates this submission.
    try:
        comments = v6_maintainer_commands.read_maintainer_surface(
            client,
            endpoint_id="pr_issue_comments",
            path=comment_path,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            now_epoch=now_epoch,
        )
    except (ReviewSenseiError, OSError) as exc:
        raise _UnconfirmedLedgerRecord(
            f"PR readback unavailable for {record.record_id}",
            diagnostic="v6_ledger_write_unconfirmed",
        ) from exc
    confirmed = _confirmed_immutable_comment(
        comments,
        record,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
        inferred_bot_user_id=inferred_bot_user_id,
    )
    if confirmed is None:
        raise _UnconfirmedLedgerRecord(
            f"expected one authenticated PR record for {record.record_id}",
            diagnostic="v6_ledger_write_unconfirmed",
        )
    if client.throttle_ledger is not None:
        client.throttle_ledger.confirm_writes(
            confirmed, submitted={(format_v6_record_marker(record), None)}
        )
    return confirmed


def verify_write_response_readback(
    response: DualCredentialResponse,
    *,
    expected_marker: V6LedgerRecord | None = None,
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
    inferred_bot_user_id: int | None = None,
    expected_operation_id: str | None = None,
    expected_payload_sha256: str | None = None,
) -> str | int:
    """Validate a ``200``/``201`` mutation response directly without a readback GET."""

    if response.status not in (200, 201):
        raise _AmbiguousWriteOutcomeError(
            f"unexpected mutation HTTP status {response.status}"
        )
    body = response.body
    if not isinstance(body, Mapping):
        raise _AmbiguousWriteOutcomeError(
            "mutation response body is not a JSON mapping"
        )

    effect_id = body.get("id")
    if type(effect_id) is int:
        if effect_id <= 0:
            raise _AmbiguousWriteOutcomeError(
                f"invalid numeric effect id in response: {effect_id!r}"
            )
    elif not isinstance(effect_id, str) or not effect_id.strip():
        raise _AmbiguousWriteOutcomeError(
            f"missing effect id in {response.status} mutation response"
        )

    resp_body_text = body.get("body")
    if expected_marker is not None:
        if type(effect_id) is not int or not verify_app_authored_record(
            body,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
            inferred_bot_user_id=inferred_bot_user_id,
        ):
            raise _AmbiguousWriteOutcomeError(
                "ledger write response has no authenticated comment ID"
            )
        if not isinstance(resp_body_text, str):
            raise _AmbiguousWriteOutcomeError(
                "mutation response missing body text for marker verification"
            )
        expected_marker_str = format_v6_record_marker(expected_marker)
        if expected_marker_str not in iter_v6_ledger_lines(resp_body_text):
            raise _AmbiguousWriteOutcomeError(
                "mutation response body does not match written v6 marker byte-for-byte"
            )
        parsed_markers = extract_v6_record_markers(resp_body_text, strict=True)
        if parsed_markers != (expected_marker,):
            raise _AmbiguousWriteOutcomeError(
                "mutation response did not contain the single submitted ledger record"
            )
    elif expected_operation_id is not None and isinstance(resp_body_text, str):
        if expected_operation_id not in resp_body_text or (
            expected_payload_sha256 is not None
            and expected_payload_sha256 not in resp_body_text
        ):
            raise _AmbiguousWriteOutcomeError(
                "mutation response body missing expected operation_id/payload_sha256 tag"
            )

    return effect_id


def _utc_now_iso() -> str:
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_LEDGER_MARKER_PREFIXES: tuple[str, ...] = (
    "<!-- reviewsensei:v6:record",
    "<!-- reviewsensei:v6:intent",
    "<!-- reviewsensei:v6:receipt",
    "<!-- reviewsensei:v6:owner",
    "<!-- reviewsensei:v6:hold",
    "<!-- reviewsensei:v6:result",
    "<!-- reviewsensei:v6:batch-",
    "<!-- reviewsensei:v6:non-submission",
    "<!-- reviewsensei:v6:hint",
)


def _matches_effect_payload(
    payload: Mapping[str, Any],
    *,
    operation_id: str,
    payload_sha256: str,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
    expected_head_sha: str | None = None,
) -> bool:
    if not verify_app_authored_record(
        payload,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
    ):
        return False
    if expected_head_sha is not None and not (
        _MENTION_EFFECT.fullmatch(operation_id)
        or _COMMAND_OWNER_OPERATION_RE.fullmatch(operation_id)
    ):
        commit_id = payload.get("commit_id")
        if isinstance(commit_id, str) and commit_id != expected_head_sha:
            return False
    body = payload.get("body")
    if not isinstance(body, str):
        return False
    if _effect_tag(operation_id, payload_sha256) in body:
        return True
    if any(prefix in body for prefix in _LEDGER_MARKER_PREFIXES):
        return False
    return operation_id in body and payload_sha256 in body


_EFFECT_OP_RE = re.compile(
    r"<!--\s*reviewsensei:v6:effect\s+op=([^\s]+)\s+sha256=([0-9a-f]{64})\s*-->"
)


def _has_contradictory_effect_marker(
    payload: Mapping[str, Any],
    *,
    operation_id: str,
    payload_sha256: str,
    expected_head_sha: str | None,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
) -> bool:
    if not verify_app_authored_record(
        payload,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
    ):
        return False
    body = payload.get("body")
    if not isinstance(body, str):
        return False
    match = _EFFECT_OP_RE.search(body)
    if match is None:
        return False
    if match.group(1) != operation_id:
        return False
    if match.group(2) != payload_sha256:
        return True
    if expected_head_sha is not None and not (
        _MENTION_EFFECT.fullmatch(operation_id)
        or _COMMAND_OWNER_OPERATION_RE.fullmatch(operation_id)
    ):
        commit_id = payload.get("commit_id")
        if isinstance(commit_id, str) and commit_id != expected_head_sha:
            return True
    return False


def _check_create_projection(row: Mapping[str, Any]) -> dict[str, Any]:
    """Only the fields originally sent on a native check create, not GitHub decoration."""
    output = row.get("output")
    return {
        **{
            k: row.get(k)
            for k in ("head_sha", "name", "external_id", "status", "conclusion")
        },
        "output": {k: output.get(k) for k in ("title", "summary", "text")}
        if isinstance(output, Mapping)
        else {},
    }


def _match_check_run_payload(
    payload: Mapping[str, Any],
    *,
    intent: WriteIntentRecord,
    expected_app_id: int | None,
) -> tuple[bool, bool]:
    """Return ``(matched, contradictory)`` for a GitHub check-run object."""

    app_info = payload.get("app")
    if expected_app_id is not None:
        if not isinstance(app_info, Mapping) or app_info.get("id") != expected_app_id:
            return False, False
    elif isinstance(app_info, Mapping):
        if type(app_info.get("id")) is not int or int(app_info["id"]) <= 0:
            return False, False
    else:
        return False, False

    if re.fullmatch(
        r"v6:[1-9][0-9]*:[1-9][0-9]*:[0-9a-f]{40}:check", intent.operation_id
    ):
        # Unlike older synthetic intents, a v6 post-delivery reservation binds
        # the entire initial projection, not text that happens to contain its ID.
        projection = _check_create_projection(payload)
        text = projection["output"].get("text")
        if not isinstance(text, str) or f"op={intent.operation_id} " not in text:
            return False, False
        verified = (
            type(expected_app_id) is int
            and expected_app_id > 0
            and isinstance(app_info, Mapping)
            and type(app_info.get("id")) is int
            and text == _effect_tag(intent.operation_id, intent.payload_sha256)
            and intent.operation_id.endswith(f":{intent.pr_head_sha}:check")
            and projection["head_sha"] == intent.pr_head_sha
            and canonical_sha256(projection) == intent.target_digest
        )
        return verified, not verified

    head_sha = payload.get("head_sha")
    output = payload.get("output")
    output_text = ""
    if isinstance(output, Mapping):
        summary = output.get("summary")
        text = output.get("text")
        output_text = "\n".join(
            part for part in (summary, text) if isinstance(part, str)
        )
    ext_id = payload.get("external_id")
    effect_tag = _effect_tag(intent.operation_id, intent.payload_sha256)
    has_op = ext_id == intent.operation_id or intent.operation_id in output_text
    has_sha = intent.payload_sha256 in output_text or effect_tag in output_text
    if has_op:
        if head_sha != intent.pr_head_sha:
            return False, True
        if has_sha or (ext_id == intent.operation_id and not output_text):
            return True, False
        if _EFFECT_OP_RE.search(output_text) is not None:
            return False, True
    return False, False


def _match_review_thread_node(
    payload: Mapping[str, Any],
    *,
    intent: WriteIntentRecord,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
) -> tuple[bool, bool]:
    """Return ``(matched, contradictory)`` for a GraphQL reviewThread node."""

    thread_id = payload.get("id")
    if not isinstance(thread_id, str) or not thread_id:
        return False, False
    candidate_digests = {
        thread_id,
        canonical_sha256({"thread_id": thread_id}),
        canonical_sha256({"thread_id": thread_id, "head": intent.pr_head_sha}),
    }
    comments_obj = payload.get("comments")
    comment_nodes: Sequence[Any] = (
        comments_obj.get("nodes", ())
        if isinstance(comments_obj, Mapping)
        and isinstance(comments_obj.get("nodes"), Sequence)
        else ()
    )
    for node in comment_nodes:
        if not isinstance(node, Mapping):
            continue
        if _has_contradictory_effect_marker(
            node,
            operation_id=intent.operation_id,
            payload_sha256=intent.payload_sha256,
            expected_head_sha=None,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        ):
            return False, True
        if _matches_effect_payload(
            node,
            operation_id=intent.operation_id,
            payload_sha256=intent.payload_sha256,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        ):
            return True, False

    if intent.target_digest in candidate_digests:
        expected_resolved = intent.effect_kind != "thread_unresolve"
        if payload.get("isResolved") is expected_resolved:
            return True, False
    return False, False


def _canonical_native_effect_kind(effect_kind: str) -> str:
    if effect_kind in {
        "pull_request_review",
        "pr_review_publish",
        "companion_prose_review_publish",
        "pr_approval_publish",
    }:
        return "pull_request_review"
    if effect_kind in {
        "pr_issue_comment",
        "issue_comment",
        "issue_comment_write",
        "command_reply",
        "issue_reply",
        "session_comment",
    }:
        return "issue_comment"
    if effect_kind in {
        "pull_request_review_comment",
        "pr_inline_reply",
        "inline_reply",
        "pr_review_comment",
    }:
        return "pull_request_review_comment"
    if effect_kind in {"check_run", "pr_check_run", "check_run_write", "check_publish"}:
        return "check_run"
    return effect_kind


def _is_command_reply_effect(operation_id: str, effect_kind: str) -> bool:
    return (
        effect_kind in {"inline_reply", "issue_reply"}
        and _COMMAND_OWNER_OPERATION_RE.fullmatch(operation_id) is not None
    )


def _is_inline_reply_effect(operation_id: str, effect_kind: str) -> bool:
    return _is_inline_mention(operation_id, effect_kind) or (
        effect_kind == "inline_reply"
        and _COMMAND_OWNER_OPERATION_RE.fullmatch(operation_id) is not None
    )


def _is_inline_mention(operation_id: str, effect_kind: str) -> bool:
    match = _MENTION_EFFECT.fullmatch(operation_id)
    return (
        effect_kind == "inline_reply" and match is not None and match[1] == effect_kind
    )


def _inline_reply_matches_intent(
    payload: Mapping[str, Any], intent: WriteIntentRecord
) -> bool:
    # Inline comments can be anchored to an older commit. Bind to the actual
    # PR and root comment instead of treating their commit_id as the run head.
    target = re.fullmatch(
        r"(/repos/[^/]+/[^/]+/pulls/[1-9][0-9]*)/comments/[1-9][0-9]*/replies",
        intent.target_location or "",
    )
    url = payload.get("pull_request_url")
    return (
        target is not None
        and type(payload.get("id")) is int
        and payload["id"] > 0
        and isinstance(url, str)
        and url.endswith(target[1])
        and _mention_effect_matches(payload, intent)
    )


def _mention_effect_matches(
    payload: Mapping[str, Any], intent: WriteIntentRecord
) -> bool:
    """Require the actual body and inline parent to match the durable native intent."""
    body = payload.get("body")
    path = intent.target_location or ""
    if (
        not isinstance(body, str)
        or not body.endswith(_effect_tag(intent.operation_id, intent.payload_sha256))
        or canonical_sha256({"body": body}) != intent.target_digest
    ):
        return False
    if intent.effect_kind == "inline_reply":
        root = payload.get("in_reply_to_id")
        return (
            type(root) is int
            and root > 0
            and path.endswith(f"/comments/{root}/replies")
        )
    return intent.effect_kind == "issue_reply"


def _approval_effect_matches(
    payload: Mapping[str, Any], intent: WriteIntentRecord
) -> bool:
    body = payload.get("body")
    return (
        payload.get("state") == "APPROVED"
        and payload.get("commit_id") == intent.pr_head_sha
        and type(payload.get("id")) is int
        and payload["id"] > 0
        and isinstance(body, str)
        and body.endswith(_effect_tag(intent.operation_id, intent.payload_sha256))
        and canonical_sha256(
            {"event": "APPROVE", "commit_id": intent.pr_head_sha, "body": body}
        )
        == intent.target_digest
    )


def _native_review_writer(
    intent: WriteIntentRecord,
    comment: Any,
    *,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
) -> _NativeReviewWriter | None:
    """Bind the effect writer to the App on the exact PR-resident write intent."""
    if (
        expected_app_id is None
        or (
            _canonical_native_effect_kind(intent.effect_kind) != "pull_request_review"
            and not _is_inline_reply_effect(intent.operation_id, intent.effect_kind)
        )
        or not isinstance(comment, Mapping)
        or comment.get("body")
        not in (
            format_v6_record_marker(intent),
            format_v6_record_comment(intent),
        )
        or not verify_app_authored_record(
            comment,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        )
    ):
        return None
    app = comment.get("performed_via_github_app")
    user = comment.get("user")
    if not isinstance(app, Mapping) or not isinstance(user, Mapping):
        return None
    slug = app.get("slug")
    uid, login = user.get("id"), user.get("login")
    if (
        not isinstance(slug, str)
        or not slug
        or type(uid) is not int
        or uid <= 0
        or user.get("type") != "Bot"
        or not isinstance(login, str)
        or login.casefold() != f"{slug}[bot]".casefold()
    ):
        return None
    return _NativeReviewWriter(expected_app_id, uid, login)


class _EffectMatch(Enum):
    UNRELATED = auto()
    MATCHED = auto()
    CONTRADICTORY = auto()


def _classify_submitted_review(
    payload: Mapping[str, Any],
    *,
    operation_id: str,
    payload_sha256: str,
    expected_head_sha: str | None,
    expected_state: str | None,
) -> _EffectMatch:
    """Check a bound bot's submitted review against the exact durable intent."""
    body = payload.get("body")
    if not isinstance(body, str):
        return _EffectMatch.UNRELATED
    markers = _EFFECT_OP_RE.findall(body)
    if not any(op == operation_id for op, _ in markers):
        return _EffectMatch.UNRELATED
    matched = (
        type(payload.get("id")) is int
        and payload["id"] > 0
        and expected_head_sha is not None
        and payload.get("commit_id") == expected_head_sha
        and payload.get("state")
        in ("COMMENTED", "APPROVED", "CHANGES_REQUESTED", "DISMISSED")
        and (expected_state is None or payload["state"] == expected_state)
        and markers == [(operation_id, payload_sha256)]
        and body.rstrip().endswith(_effect_tag(operation_id, payload_sha256))
    )
    if matched:
        return _EffectMatch.MATCHED
    # The bound writer names this exact operation. A different head, state or
    # marker conflicts with its durable intent and must hold recovery.
    return _EffectMatch.CONTRADICTORY


def _classify_effect(
    payload: Mapping[str, Any],
    *,
    operation_id: str,
    payload_sha256: str,
    expected_head_sha: str | None,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
    review_writer: _NativeReviewWriter | None,
    effect_kind: str,
    require_submitted_review: bool = False,
    intent: WriteIntentRecord | None = None,
) -> _EffectMatch:
    """Classify a listed effect or its targeted readback against the intent."""
    if _is_inline_reply_effect(operation_id, effect_kind):
        body = payload.get("body")
        if not isinstance(body, str):
            return _EffectMatch.UNRELATED
        markers = _EFFECT_OP_RE.findall(body)
        if not any(op == operation_id for op, _ in markers):
            return _EffectMatch.UNRELATED
        app = payload.get("performed_via_github_app")
        if app is None and expected_app_id is not None:
            # GitHub's inline-reply REST surface can omit App attribution. Only
            # an authenticated exact write intent can bind its immutable bot ID.
            authored = (
                review_writer is not None
                and review_writer.app_id == expected_app_id
                and verify_app_authored_record(
                    payload,
                    expected_bot_login=review_writer.login,
                    expected_bot_user_id=review_writer.user_id,
                )
            )
        else:
            authored = verify_app_authored_record(
                payload,
                expected_app_id=expected_app_id,
                expected_bot_login=expected_bot_login,
                expected_bot_user_id=expected_bot_user_id,
            )
        if not authored:
            return _EffectMatch.UNRELATED
        # An authenticated operation marker without its matching intent is
        # contradictory evidence, not permission to dispatch the reply again.
        if (
            intent is not None
            and intent.operation_id == operation_id
            and intent.effect_kind == effect_kind
            and intent.payload_sha256 == payload_sha256
            and (expected_head_sha is None or intent.pr_head_sha == expected_head_sha)
            and not require_submitted_review
            and markers == [(operation_id, payload_sha256)]
            and _inline_reply_matches_intent(payload, intent)
        ):
            return _EffectMatch.MATCHED
        return _EffectMatch.CONTRADICTORY
    if _is_command_reply_effect(operation_id, effect_kind):
        body = payload.get("body")
        if not isinstance(body, str):
            return _EffectMatch.UNRELATED
        markers = _EFFECT_OP_RE.findall(body)
        if not any(op == operation_id for op, _ in markers):
            return _EffectMatch.UNRELATED
        if not verify_app_authored_record(
            payload,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        ):
            return _EffectMatch.UNRELATED
        if (
            intent is not None
            and intent.operation_id == operation_id
            and intent.effect_kind == effect_kind
            and intent.payload_sha256 == payload_sha256
            and (expected_head_sha is None or intent.pr_head_sha == expected_head_sha)
            and not require_submitted_review
            and markers == [(operation_id, payload_sha256)]
            and _mention_effect_matches(payload, intent)
        ):
            return _EffectMatch.MATCHED
        return _EffectMatch.CONTRADICTORY
    expected_state = {
        "pr_review_publish": intent.finding_review_state
        if intent is not None
        else "COMMENTED",
        "companion_prose_review_publish": "COMMENTED",
        "pr_approval_publish": "APPROVED",
    }.get(effect_kind)
    if review_writer is not None:
        if review_writer.app_id != expected_app_id:
            return _EffectMatch.UNRELATED
        app = payload.get("performed_via_github_app")
        user = payload.get("user")
        bound_bot = isinstance(user, Mapping) and verify_app_authored_record(
            payload,
            expected_app_id=review_writer.app_id if app is not None else None,
            expected_bot_login=review_writer.login,
            expected_bot_user_id=review_writer.user_id,
        )
        if bound_bot and (
            expected_state is not None
            or app is None
            or require_submitted_review
            or payload.get("state") == "PENDING"
        ):
            return _classify_submitted_review(
                payload,
                operation_id=operation_id,
                payload_sha256=payload_sha256,
                expected_head_sha=expected_head_sha,
                expected_state=expected_state,
            )
        if not bound_bot:
            # Only the bound App or immutable bot ID can contradict its own
            # operation. Other reviews on the PR do not speak for this writer.
            app_id = app.get("id") if isinstance(app, Mapping) else None
            bot_id = user.get("id") if isinstance(user, Mapping) else None
            identifies_writer = (
                type(app_id) is int and app_id == review_writer.app_id
            ) or (type(bot_id) is int and bot_id == review_writer.user_id)
            body = payload.get("body")
            if (
                identifies_writer
                and isinstance(body, str)
                and any(op == operation_id for op, _ in _EFFECT_OP_RE.findall(body))
            ):
                return _EffectMatch.CONTRADICTORY
            return _EffectMatch.UNRELATED
    if effect_kind == "issue_comment" and detail_operation_index(operation_id):
        body = payload.get("body")
        if (
            not isinstance(body, str)
            or not verify_app_authored_record(
                payload,
                expected_app_id=expected_app_id,
                expected_bot_login=expected_bot_login,
                expected_bot_user_id=expected_bot_user_id,
            )
            or not any(op == operation_id for op, _ in _EFFECT_OP_RE.findall(body))
        ):
            return _EffectMatch.UNRELATED
        if (
            expected_head_sha is not None
            and verified_detail_count(
                body,
                operation_id=operation_id,
                head_sha=expected_head_sha,
                payload_sha256=payload_sha256,
            )
            is not None
        ):
            return _EffectMatch.MATCHED
        return _EffectMatch.CONTRADICTORY
    if _has_contradictory_effect_marker(
        payload,
        operation_id=operation_id,
        payload_sha256=payload_sha256,
        expected_head_sha=expected_head_sha,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
    ):
        return _EffectMatch.CONTRADICTORY
    matched = _matches_effect_payload(
        payload,
        operation_id=operation_id,
        payload_sha256=payload_sha256,
        expected_head_sha=expected_head_sha,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
    )
    if (
        matched
        and expected_state is not None
        and payload.get("state") != expected_state
    ):
        return _EffectMatch.CONTRADICTORY
    return _EffectMatch.MATCHED if matched else _EffectMatch.UNRELATED


def _match_native_effects_for_intent(
    intent: WriteIntentRecord,
    *,
    expected_app_id: int | None,
    expected_bot_login: str | None,
    expected_bot_user_id: int | None,
    review_writer: _NativeReviewWriter | None,
    reviews: Sequence[PaginatedRecord],
    issue_comments: Sequence[PaginatedRecord],
    review_comments: Sequence[PaginatedRecord],
    check_runs: Sequence[PaginatedRecord],
    review_threads: Sequence[PaginatedRecord],
) -> tuple[tuple[str | int, ...], bool]:
    """Match an unmatched intent against native PR surfaces using ``intent.pr_head_sha``."""

    kind = intent.effect_kind
    matched_ids: list[str | int] = []
    contradictory = False

    if kind in {
        "pull_request_review",
        "pr_review_publish",
        "companion_prose_review_publish",
        "pr_approval_publish",
    }:
        candidates = reviews
    elif kind in {
        "pr_issue_comment",
        "issue_comment",
        "issue_comment_write",
        "command_reply",
        "issue_reply",
        "session_comment",
    }:
        candidates = issue_comments
    elif kind in {
        "pull_request_review_comment",
        "pr_inline_reply",
        "inline_reply",
        "pr_review_comment",
    }:
        candidates = review_comments
    elif kind in {"check_run", "pr_check_run", "check_run_write", "check_publish"}:
        for rec in check_runs:
            if not isinstance(rec.payload, Mapping):
                continue
            matched, conflict = _match_check_run_payload(
                rec.payload, intent=intent, expected_app_id=expected_app_id
            )
            if conflict:
                contradictory = True
            elif matched:
                matched_ids.append(rec.payload.get("id", rec.record_id))
        return tuple(matched_ids), contradictory
    elif kind in {"review_thread_mutation", "thread_resolve", "thread_unresolve"}:
        for rec in review_threads:
            if not isinstance(rec.payload, Mapping):
                continue
            matched, conflict = _match_review_thread_node(
                rec.payload,
                intent=intent,
                expected_app_id=expected_app_id,
                expected_bot_login=expected_bot_login,
                expected_bot_user_id=expected_bot_user_id,
            )
            if conflict:
                contradictory = True
            elif matched:
                matched_ids.append(rec.payload.get("id", rec.record_id))
        return tuple(matched_ids), contradictory
    else:
        candidates = reviews

    for rec in candidates:
        if not isinstance(rec.payload, Mapping):
            continue
        body = rec.payload.get("body")
        if kind in {
            "pr_issue_comment",
            "issue_comment",
            "issue_comment_write",
            "command_reply",
            "issue_reply",
            "session_comment",
        } and isinstance(body, str):
            # Ignore pure v6 ledger markers when matching native issue comment effects.
            non_ledger_lines = [
                line
                for line in iter_v6_ledger_lines(body)
                if not line.strip().startswith("<!-- reviewsensei:v6:record ")
            ]
            if not any(line.strip() for line in non_ledger_lines):
                continue
        match = _classify_effect(
            rec.payload,
            operation_id=intent.operation_id,
            payload_sha256=intent.payload_sha256,
            expected_head_sha=intent.pr_head_sha,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
            review_writer=review_writer,
            effect_kind=intent.effect_kind,
            intent=intent,
        )
        if match is _EffectMatch.CONTRADICTORY:
            contradictory = True
            continue
        if match is _EffectMatch.MATCHED:
            if kind == "pr_approval_publish" and not _approval_effect_matches(
                rec.payload, intent
            ):
                contradictory = True
                continue
            if (
                _MENTION_EFFECT.fullmatch(intent.operation_id)
                or _is_command_reply_effect(intent.operation_id, intent.effect_kind)
            ) and not _mention_effect_matches(rec.payload, intent):
                contradictory = True
                continue
            matched_ids.append(rec.payload.get("id", rec.record_id))
    return tuple(matched_ids), contradictory
