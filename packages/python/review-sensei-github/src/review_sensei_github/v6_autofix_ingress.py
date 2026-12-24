"""Reserve hosted autofix before v6 review, with no CLI-selectable handler.

Only the trusted control plane may inject an action-specific handler. It must
independently prove the live comment, authority, current PR head, policy, and
finding before any operation. This module does not use a workflow credential.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, TypeGuard

from review_sensei.errors import ReviewInputError

from . import consumer_approval
from .conversation import AUTHORIZED_ASSOCIATIONS

# Reserve more than we accept. Quotes, aliases, markdown, mixed case and
# malformed options must not route an attempted command to paid conversation.
_RESERVED = re.compile(
    r"@(?:review)?sensei(?:\[bot\])?[\W_]*a[\W_]*u[\W_]*t[\W_]*o[\W_]*f[\W_]*i[\W_]*x",
    re.I,
)
_COMMAND = re.compile(
    r"@reviewsensei autofix "
    r"(?:(?P<propose>propose )?(?P<finding>RS-[0-9a-fA-F]{6,64})"
    r"|apply (?P<digest>[0-9a-f]{64}))"
)
_STATES = (
    "confirmed",
    "discrepant",
    "preview_ready",
    "disputed",
    "needs_planning",
    "unverified",
    "held",
    "refused",
)
_REASONS = (
    "publisher_not_ready",
    "fresh_gates_pending",
    "head_unconfirmed",
    "disabled",
    "invalid_command",
    "invalid_event",
    "incompatible_caller",
    "policy_denied",
    "authority_denied",
    "fork_unsupported",
    "stale_head",
    "evidence_unavailable",
    "route_unavailable",
    "code_unavailable",
    "verification_failed",
    "ownership_uncertain",
    "private_inspection_only",
    "unavailable",
)


@dataclass(frozen=True, repr=False)
class HostedAutofixCommand:
    """Event identity only. Neither an authority grant nor a selected PR head."""

    repository: str
    repository_id: int
    pull_request: int
    actor_id: int
    actor_login: str
    comment_id: int
    created_at: str
    action: str
    identifier: str

    @property
    def body(self) -> str:
        verb = "" if self.action == "direct" else f"{self.action} "
        return f"@reviewsensei autofix {verb}{self.identifier}"


@dataclass(frozen=True)
class HostedAutofixResult:
    state: str
    head_sha: str | None = None
    proposal_digest: str | None = None
    before: str | None = None
    after: str | None = None
    reason: str | None = None
    commit_sha: str | None = None
    receipt_digest: str | None = None
    observed_head_sha: str | None = None


AutofixHandler = Callable[[HostedAutofixCommand], HostedAutofixResult]


def reserved(payload: Mapping[str, Any]) -> bool:
    if "comment" not in payload:
        return False
    body = _object(payload.get("comment")).get("body")
    previous = _object(_object(payload.get("changes")).get("body")).get("from")
    return any(
        isinstance(text, str) and _RESERVED.search(text) for text in (body, previous)
    )


def refuse_reserved(payload: Mapping[str, Any]) -> None:
    """Block direct invocation of the ordinary review or discussion runner."""
    if reserved(payload):
        raise ReviewInputError("v6_autofix_reserved", diagnostic="v6_autofix_reserved")


def caller_compatible(root: Path, *, repository_id: int, workflow_ref: str) -> bool:
    """Check the pinned policy checkout without evaluating caller expressions."""
    channel = {
        f"{consumer_approval.REUSABLE_PATH}@refs/tags/{name}": name
        for name in ("v6", "v6-stable")
    }.get(workflow_ref)
    if channel is None or not _positive(repository_id):
        return False
    try:
        caller = root / consumer_approval.CALLER
        if (
            root.is_symlink()
            or caller.resolve(strict=True)
            != root.resolve(strict=True) / consumer_approval.CALLER
            or not caller.is_file()
            or caller.stat().st_size > 65536
        ):
            return False
        installed = re.sub(
            rb"\A# ReviewSensei v6 installation ID: [1-9][0-9]*\n"
            + f"# ReviewSensei v6 repository ID: {repository_id}\n".encode()
            + rb"# ReviewSensei v6 enrollment receipt: [A-Za-z0-9_-]{43}\n",
            b"",
            caller.read_bytes(),
            count=1,
        )
        source = Path(__file__).with_name("fixtures") / "v6-caller.yml"
        return installed in consumer_approval.caller_variants(
            source.read_bytes(), channel
        )
    except (OSError, RuntimeError, consumer_approval.Ineligible):
        return False


def _positive(value: Any) -> TypeGuard[int]:
    return type(value) is int and 0 < value <= 9007199254740991


def _object(value: Any) -> dict[str, Any]:
    return value if type(value) is dict else {}


def comment_timestamp(value: object) -> int | None:
    """Accept only GitHub's UTC, whole-second comment timestamps."""
    if type(value) is not str or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value
    ):
        return None
    try:
        return int(datetime.fromisoformat(value).timestamp())
    except (ValueError, OverflowError, OSError):
        return None


def _command(
    payload: Mapping[str, Any], env: Mapping[str, str], match: re.Match[str]
) -> HostedAutofixCommand | None:
    repo = _object(payload.get("repository"))
    slug, rid, branch = (
        repo.get("full_name"),
        repo.get("id"),
        repo.get("default_branch"),
    )
    issue = _object(payload.get("issue"))
    number = issue.get("number")
    comment = _object(payload.get("comment"))
    actor = _object(comment.get("user"))
    login, uid = actor.get("login"), actor.get("id")
    sender = _object(payload.get("sender"))
    created = comment.get("created_at")
    if (
        env.get("GITHUB_ACTIONS") != "true"
        or env.get("GITHUB_API_URL") != "https://api.github.com"
        or env.get("EVENT_KIND") != "issue_comment"
        or env.get("GITHUB_EVENT_NAME") != "issue_comment"
        or payload.get("action") != "created"
        or "changes" in payload
        or "pull_request" in payload
        or not isinstance(issue.get("pull_request"), dict)
        or any(
            key in comment
            for key in ("in_reply_to_id", "pull_request_review_id", "path")
        )
        or comment.get("performed_via_github_app") is not None
        or type(created) is not str
        or comment_timestamp(created) is None
        or comment.get("updated_at") != created
        or not _positive(comment.get("id"))
        or not _positive(number)
        or str(number) != env.get("PULL_REQUEST")
        or not _positive(rid)
        or str(rid) != env.get("REPOSITORY_ID")
        or str(rid) != env.get("GITHUB_REPOSITORY_ID")
        or repo.get("fork") is not False
        or type(slug) is not str
        or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}", slug
        )
        or slug.split("/")[1] in (".", "..")
        or slug != env.get("REPOSITORY")
        or slug != env.get("GITHUB_REPOSITORY")
        or type(branch) is not str
        or not branch
        or env.get("GITHUB_REF") != f"refs/heads/{branch}"
        or env.get("GITHUB_WORKFLOW_REF")
        != f"{slug}/{consumer_approval.CALLER}@refs/heads/{branch}"
        or actor.get("type") != "User"
        or sender.get("type") != "User"
        or type(login) is not str
        or not re.fullmatch(r"[A-Za-z0-9-]{1,39}", login)
        or sender.get("login") != login
        or env.get("GITHUB_ACTOR") != login
        or env.get("GITHUB_TRIGGERING_ACTOR") != login
        or not _positive(uid)
        or not _positive(sender.get("id"))
        or sender.get("id") != uid
        or env.get("GITHUB_ACTOR_ID") != str(uid)
        or type(comment.get("author_association")) is not str
        or comment["author_association"] not in AUTHORIZED_ASSOCIATIONS
    ):
        return None
    return HostedAutofixCommand(
        slug,
        rid,
        number,
        uid,
        login,
        comment["id"],
        created,
        "apply" if match["digest"] else "propose" if match["propose"] else "direct",
        match["digest"] or match["finding"],
    )


def _safe_result(result: HostedAutofixResult) -> HostedAutofixResult:
    if (
        type(result) is not HostedAutofixResult
        or type(result.state) is not str
        or result.state not in _STATES
        or any(
            value is not None
            and (type(value) is not str or not re.fullmatch(pattern, value))
            for value, pattern in (
                (result.head_sha, r"[0-9a-f]{40}"),
                (result.observed_head_sha, r"[0-9a-f]{40}"),
                (result.commit_sha, r"[0-9a-f]{40}"),
                (result.receipt_digest, r"[0-9a-f]{64}"),
                (result.proposal_digest, r"[0-9a-f]{64}"),
                (result.before, r"pass|fail|unknown"),
                (result.after, r"pass|fail|unknown"),
            )
        )
        or result.reason is not None
        and (type(result.reason) is not str or result.reason not in _REASONS)
        or "0" * 40 in (result.head_sha, result.commit_sha, result.observed_head_sha)
        or result.reason == "publisher_not_ready"
        and (result.state != "held" or result.observed_head_sha is not None)
        or result.state == "discrepant"
        and (
            not result.head_sha
            or not result.proposal_digest
            or result.reason != "ownership_uncertain"
        )
        or result.state == "confirmed"
        and (
            not result.commit_sha
            or result.commit_sha == result.head_sha
            or result.reason
            != (
                "fresh_gates_pending"
                if result.commit_sha == result.observed_head_sha
                else "head_unconfirmed"
            )
            or not result.receipt_digest
            or not result.head_sha
            or not result.proposal_digest
        )
        or result.state != "confirmed"
        and (result.commit_sha is not None or result.receipt_digest is not None)
        or result.state == "preview_ready"
        and (
            not result.head_sha
            or not result.proposal_digest
            or result.before != "fail"
            or result.after != "pass"
        )
    ):
        # Never classify an unknown outcome as safe to repeat.
        return HostedAutofixResult("held", reason="unavailable")
    return result


def _dispatch(
    payload: Mapping[str, Any],
    env: Mapping[str, str],
    handlers: Mapping[str, AutofixHandler | None],
) -> HostedAutofixResult:
    body = _object(payload.get("comment")).get("body")
    match = _COMMAND.fullmatch(body) if type(body) is str else None
    if not match:
        return HostedAutofixResult("refused", reason="invalid_command")
    command = _command(payload, env, match)
    if command is None:
        return HostedAutofixResult("refused", reason="invalid_event")
    # The source digest must bind the observed text, even if the grammar changes.
    if command.body != body:
        return HostedAutofixResult("refused", reason="invalid_command")
    handler = handlers[command.action]
    if handler is None:
        return HostedAutofixResult("refused", reason="disabled")
    if not env.get("POLICY_ROOT") or not caller_compatible(
        Path(env["POLICY_ROOT"]),
        repository_id=command.repository_id,
        workflow_ref=env.get("REVIEW_SENSEI_WORKFLOW_REF", ""),
    ):
        return HostedAutofixResult("refused", reason="incompatible_caller")
    try:
        result = _safe_result(handler(command))
        if (
            command.action == "propose"
            and result.state in ("confirmed", "discrepant")
            or command.action == "apply"
            and (
                result.state not in ("confirmed", "discrepant", "held", "refused")
                or result.proposal_digest is not None
                and result.proposal_digest != command.identifier
            )
        ):
            return HostedAutofixResult("held", reason="unavailable")
        return result
    except (Exception, SystemExit):
        # Errors may contain source, provider responses or paths. Do not echo,
        # retry, or hand off to an unrelated runner after an uncertain effect.
        return HostedAutofixResult("held", reason="ownership_uncertain")


def route_autofix(
    payload: Mapping[str, Any],
    env: Mapping[str, str],
    *,
    propose: AutofixHandler | None = None,
    apply: AutofixHandler | None = None,
    direct: AutofixHandler | None = None,
) -> bool:
    if not reserved(payload):
        return False
    # Establish an output channel before a handler can claim the operation.
    try:
        target = env.get("GITHUB_OUTPUT")
        if not target:
            raise ValueError
        stream = Path(target).open("a", encoding="utf-8")
    except (OSError, ValueError):
        raise ReviewInputError(
            "autofix_invalid_command", diagnostic="autofix_invalid_command"
        ) from None
    with stream as output:
        result = _dispatch(
            payload, env, {"propose": propose, "apply": apply, "direct": direct}
        )
        print("enabled=false\ncredential=\nrunner_kind=\nartifacts=none", file=output)
        print("autofix_state=" + result.state, file=output)
        print("autofix_reason=" + (result.reason or ""), file=output)
    if summary := env.get("GITHUB_STEP_SUMMARY"):
        with Path(summary).open("a", encoding="utf-8") as output:
            print("### ReviewSensei autofix", file=output)
            reason = f" ({result.reason.replace('_', ' ')})" if result.reason else ""
            print(f"**{result.state.replace('_', ' ')}**{reason}", file=output)
            if result.head_sha:
                print(f"\nOriginal PR head `{result.head_sha}`", file=output)
            if (
                result.state in ("preview_ready", "confirmed")
                and result.proposal_digest
            ):
                print(f"\nProposal digest `{result.proposal_digest}`", file=output)
            if result.before is not None or result.after is not None:
                print(
                    f"\nChecks before repair were `{result.before or 'unknown'}`. After repair they were `{result.after or 'unknown'}`.",
                    file=output,
                )
            if result.state == "confirmed":
                print(f"\nRecorded commit `{result.commit_sha}`", file=output)
                print(f"\nPublisher receipt `{result.receipt_digest}`", file=output)
                print(
                    f"\nObserved head `{result.observed_head_sha or 'unavailable'}`",
                    file=output,
                )
                print(
                    "\nFresh review and CI are pending. Native approval is unobserved.",
                    file=output,
                )
            if result.state == "discrepant":
                print(
                    f"\nObserved head `{result.observed_head_sha or 'unavailable'}`. "
                    "Reconcile the original publication with the operator. "
                    "No receipt is confirmed. Do not send a replacement.",
                    file=output,
                )
            if result.reason == "publisher_not_ready":
                print(
                    "\nAwait independent publisher evidence for the same confirmation.",
                    file=output,
                )
            if result.reason == "incompatible_caller":
                print(
                    "\nCheck the default branch against the installed v6 caller and its channel.",
                    file=output,
                )
            print(
                "\nOnly the enrolled private controller can show retained evidence. No approval or CI result is implied.",
                file=output,
            )
    return True
