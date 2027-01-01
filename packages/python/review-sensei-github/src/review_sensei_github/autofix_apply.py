"""Explicit confirmation for the exact retained preview, never a repair retry."""

from __future__ import annotations

import re
from dataclasses import asdict
from datetime import datetime
from functools import partial
from pathlib import Path

from review_sensei.autofix import private
from review_sensei.autofix.admission import Admission, refuse
from review_sensei.autofix.contract import Document, canonical, digest
from review_sensei.autofix.preview import preview
from review_sensei.autofix.publish import _AUTH, authorize_apply, valid_nonconfirmation

from .autofix_enrollment import clock, load_enrollment
from .autofix_hosted import hosted_session, source_for
from .autofix_publication import Attempt, publish, retained
from .autofix_publisher_control import (
    DELEGATED_SCHEMA,
    load_publisher,
    require_hosted_controller,
)
from .v6_autofix_ingress import HostedAutofixCommand, HostedAutofixResult


def observe_attempt(
    attempt: Attempt,
    *,
    hosted_fixture: bool = False,
    expected_qualification: str | None = None,
) -> Document:
    """Reuse the authenticated role of a previous send, even after disablement."""
    schema = attempt.authorization["body"].get("schema")
    if schema not in (_AUTH, DELEGATED_SCHEMA):
        refuse("publisher_confirmation_mismatch")
    if hosted_fixture and expected_qualification not in (None, "synthetic"):
        refuse("wrong_execution_environment")
    target_qualification = "synthetic" if hosted_fixture else expected_qualification
    hosted = (
        hosted_fixture
        or schema == DELEGATED_SCHEMA
        or expected_qualification is not None
    )
    if hosted:
        if target_qualification is None:
            refuse("wrong_execution_environment")
        verified = require_hosted_controller(
            attempt.root, expected_qualification=target_qualification
        )
        expected_pub_qual = "synthetic" if verified == "synthetic" else "live"
    owner = load_publisher(attempt.root, read_only=True)
    if hosted and (owner.route != "hosted" or owner.qualification != expected_pub_qual):
        refuse("wrong_execution_environment")
    if schema == DELEGATED_SCHEMA:
        try:
            from review_sensei.autofix.delegation import invoke_delegated

            from .autofix_delegation_control import load_delegation
        except (ImportError, AttributeError):
            refuse("delegation_control_unavailable")

        policy = load_delegation(attempt.root, enrollment=owner, read_only=True)
        # Readback needs the original instruction, even after new sends are disabled.
        try:
            proof = private.reopen(attempt.root / "delegated.json", owner.proposal_key)
        except OSError:
            refuse("delegation_control_unavailable")
        if digest(proof) != attempt.authorization["body"].get("delegation_sha256"):
            refuse("delegation_changed")
        return publish(
            attempt,
            owner,
            observe=True,
            invoke=partial(invoke_delegated, policy=policy),
        )
    return publish(attempt, owner, observe=True)


def apply_locked(
    root: Path,
    *,
    expected: str,
    head: str | None,
    push: bool,
    event: HostedAutofixCommand | None = None,
    reconcile: bool = False,
    expected_qualification: str | None = None,
) -> Document:
    """Both installed CLI and trusted handler hold the enrollment lock."""
    if (
        not re.fullmatch("[a-f0-9]{64}", expected)
        or event is None
        and (head is None or not re.fullmatch("[a-f0-9]{40}", head))
        or event is not None
        and (event.action != "apply" or event.identifier != expected)
        or (not reconcile and push is not True)
        or (reconcile and (event is not None or push))
    ):
        refuse("invalid_command")
    verified_qualification: str | None = None
    if event is not None:
        # Default direct hosted event callers to synthetic (least privilege).
        verified_qualification = require_hosted_controller(
            root, expected_qualification=expected_qualification or "synthetic"
        )
    trigger = (
        digest(asdict(event))
        if event
        else digest({"action": "apply", "proposal": expected, "head": head})
    )
    prior = retained(
        root,
        expected=expected,
        head=head,
        trigger=None if reconcile else trigger,
        expected_qualification=(
            verified_qualification if event is not None else expected_qualification
        ),
    )
    if prior and (prior.dispatched() or reconcile):
        observe_qualification = (
            verified_qualification if event is not None else expected_qualification
        )
        if (
            observe_qualification is None
            and reconcile
            and prior.authorization["body"].get("schema") == DELEGATED_SCHEMA
        ):
            observe_qualification = require_hosted_controller(root)
        return observe_attempt(
            prior,
            hosted_fixture=(
                event is not None and verified_qualification == "synthetic"
            ),
            expected_qualification=observe_qualification,
        )
    if reconcile:
        refuse("publisher_history_missing")
    if private.exists(root / "delegated.json"):
        refuse("publisher_confirmation_mismatch")

    en = load_enrollment(root, now=clock())
    s = en.scope
    if s.mode not in ("explicit", "apply"):
        refuse("disabled")
    if head is not None and head != s.head_sha:
        refuse("wrong_subject")
    if event and (
        en.grant.execution != "hosted" or en.qualification != verified_qualification
    ):
        refuse("wrong_execution_environment")
    owner = load_publisher(root)
    if event and (
        owner.route != "hosted"
        or owner.qualification
        != ("synthetic" if verified_qualification == "synthetic" else "live")
    ):
        refuse("wrong_execution_environment")
    source = source_for(en, event, "apply") if event else None
    session = (
        hosted_session(en, head=s.head_sha)
        if en.grant.execution == "hosted"
        else en.session(
            pr=f"{s.repository}#{s.pull_request}", head=s.head_sha, label=s.finding_id
        )
    )
    # Supplying the exact digest selects inspection. A lost phase, patch or
    # sealed preview must stop here, before a new authorization can be issued.
    result = preview(session, expected=expected)
    if result.proposal is None or result.previewed_at is None:
        refuse("unverified_proposal")
    proposal = result.proposal

    def confirmation() -> Admission:
        return en.reader(confirmation_id=source.comment_id if source else None).admit(
            scope=s,
            app=en.app,
            expected_head=s.head_sha,
            label=s.finding_id,
            now=clock(),
            source=source,
            action="apply",
            proposal_digest=expected,
        )

    first = confirmation()
    # On repeats reuse the original time and authorization. A later clock
    # cannot create a different publisher grant or revive an expired one.
    confirmed_at = (
        int(datetime.fromisoformat(event.created_at).timestamp())
        if event
        else prior.authorization["body"]["confirmed_at"]
        if prior
        else clock()
    )
    authorization = authorize_apply(
        enrollment=owner,
        proposal=proposal,
        admission=first,
        expected_digest=expected,
        expected_head=s.head_sha,
        previewed_at=result.previewed_at,
        confirmed_at=confirmed_at,
        now=clock(),
        push=push,
    )
    attempt = Attempt(root, proposal, authorization, trigger)
    if prior is not None and (
        attempt != prior or canonical(prior.authorization) != canonical(authorization)
    ):
        refuse("publisher_confirmation_mismatch")

    def current() -> None:
        session.recheck()
        if confirmation() != first or load_publisher(root) != owner:
            refuse("publisher_admission_changed")

    if prior is None:
        current()
        attempt.persist(owner)
    return publish(attempt, owner, observe=False, current=current)


def publication_summary(
    report: Document, *, expected: str | None = None, head: str | None = None
) -> HostedAutofixResult:
    """Validate the same bounded publication fields for the CLI and ingress."""
    from .v6_autofix_ingress import _safe_result

    status = report["state"]
    reason = report["reason"]
    observed = report["observed_head_sha"]
    if status == "confirmed":
        if reason is not None and (
            reason != "autofix_head_unavailable" or observed is not None
        ):
            refuse("publisher_unresolved")
    elif reason == "autofix_publisher_not_ready":
        if status != "held" or observed is not None:
            refuse("publisher_unresolved")
    elif not valid_nonconfirmation(status, reason) or (
        status == "refused" and observed is not None
    ):
        refuse("publisher_unresolved")
    result = HostedAutofixResult(
        state=status,
        head_sha=report["expected_head_sha"],
        proposal_digest=report["proposal_digest"],
        commit_sha=report["commit_sha"],
        receipt_digest=report["receipt_digest"],
        observed_head_sha=observed,
        reason=(
            "publisher_not_ready"
            if reason == "autofix_publisher_not_ready"
            else "fresh_gates_pending"
            if status == "confirmed" and report["current"]
            else "head_unconfirmed"
            if status == "confirmed"
            else "policy_denied"
            if status == "refused"
            else "ownership_uncertain"
        ),
    )
    if (
        _safe_result(result) is not result
        or status not in ("confirmed", "refused", "held", "discrepant")
        or not result.head_sha
        or not result.proposal_digest
        or (expected is not None and result.proposal_digest != expected)
        or (head is not None and result.head_sha != head)
        or report["current"]
        is not (status == "confirmed" and result.commit_sha == result.observed_head_sha)
    ):
        refuse("publisher_unresolved")
    return result


def publication_view(report: Document, *, expected: str, head: str) -> Document:
    """Only the checked result and selected authorization/receipt facts reach the CLI."""
    summary = publication_summary(report, expected=expected, head=head)
    confirmed = summary.state == "confirmed"
    current = confirmed and summary.commit_sha == summary.observed_head_sha
    view = {
        "schema": "sensei.autofix-publication-observation/1",
        "state": summary.state,
        "reason": report["reason"],
        "expected_head_sha": summary.head_sha,
        "observed_head_sha": summary.observed_head_sha,
        "proposal_digest": summary.proposal_digest,
        "receipt_digest": summary.receipt_digest,
        "commit_sha": summary.commit_sha,
        "current": current,
        "review": "pending" if confirmed else "unknown",
        "ci": "pending" if confirmed else "unknown",
        "native_approval": "unobserved",
        "merged": False,
        "next_action": (
            "Await the independent publisher grant and verified postimages. Resume this exact confirmation."
            if summary.reason == "publisher_not_ready"
            else "Check fresh review and required CI on the recorded commit."
            if current
            else "Compare the recorded commit to the current PR head. Preserve this receipt."
            if confirmed
            else "Reconcile the original publication and retained evidence. Do not send a replacement."
        ),
    }
    for key in (
        "repository",
        "pull_request",
        "head_ref",
        "operation_key",
        "authorization_sha256",
        "publisher_id",
        "committer_id",
        "actor_id",
        "signature",
        "dco",
        "coauthor_id",
        "qualification",
        "recovered",
    ):
        view[key] = report[key]
    if "first_observation" in report:
        first = report["first_observation"]
        if not valid_nonconfirmation(first["state"], first["reason"]):
            refuse("publisher_unresolved")
        view["first_observation"] = {"state": first["state"], "reason": first["reason"]}
    return view


def handle_apply(
    root: Path,
    command: HostedAutofixCommand,
    *,
    expected_qualification: str = "synthetic",
) -> HostedAutofixResult:
    with private.exclusive(root):
        return publication_summary(
            apply_locked(
                root,
                expected=command.identifier,
                head=None,
                event=command,
                push=True,
                expected_qualification=expected_qualification,
            ),
            expected=command.identifier,
        )
