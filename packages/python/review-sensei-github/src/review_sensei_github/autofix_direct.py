"""Explicitly enrolled one-command hosted workflow. No implicit consent."""

from __future__ import annotations

from dataclasses import asdict, replace
from functools import partial
from pathlib import Path

from review_sensei.autofix import private
from review_sensei.autofix.admission import Admission, refuse
from review_sensei.autofix.contract import canonical, digest
from review_sensei.autofix.delegation import (
    begin_delegation,
    bind_delegation,
    invoke_delegated,
)
from review_sensei.autofix.preview import preview

from .autofix_apply import observe_attempt, publication_summary
from .autofix_delegation_control import load_delegation
from .autofix_enrollment import clock, load_enrollment
from .autofix_hosted import _bind_source, _prepare_hosted, summary
from .autofix_publication import Attempt, publish, retained
from .autofix_publisher_control import load_publisher, require_hosted_controller
from .v6_autofix_ingress import (
    HostedAutofixCommand,
    HostedAutofixResult,
    comment_timestamp,
)


def direct_locked(
    root: Path,
    command: HostedAutofixCommand,
    *,
    expected_qualification: str = "synthetic",
) -> HostedAutofixResult:
    """Require one original event and the same durable lock as explicit apply."""
    confirmed_at = comment_timestamp(command.created_at)
    if command.action != "direct" or confirmed_at is None:
        refuse("invalid_command")
    verified_qualification = require_hosted_controller(
        root, expected_qualification=expected_qualification
    )
    expected_pub_qual = "synthetic" if verified_qualification == "synthetic" else "live"
    trigger = digest(asdict(command))
    prior = retained(
        root,
        expected=None,
        head=None,
        trigger=trigger,
        expected_qualification=verified_qualification,
    )
    if prior and prior.dispatched():
        return publication_summary(
            observe_attempt(
                prior,
                hosted_fixture=verified_qualification == "synthetic",
                expected_qualification=verified_qualification,
            )
        )

    en = load_enrollment(root, now=clock())
    if (
        en.qualification != verified_qualification
        or en.grant.execution != "hosted"
        or en.scope.mode != "apply"
    ):
        refuse("delegation_disabled")
    owner = load_publisher(root)
    if owner.route != "hosted" or owner.qualification != expected_pub_qual:
        refuse("wrong_execution_environment")
    policy = load_delegation(root, enrollment=owner)
    # GitHub event UTC precision is seconds. Simultaneous opt-in and request
    # cannot prove ordering. A pre-existing comment cannot acquire new rights.
    if (
        command.actor_id != policy.actor_id
        or not policy.opted_in_at < confirmed_at <= clock()
    ):
        refuse("delegation_ineligible")

    def active() -> None:
        # The loader reopens the publisher and checks the stop marker.
        if load_delegation(root, enrollment=owner) != policy:
            refuse("delegation_changed")

    original = _prepare_hosted(en, command, head=en.scope.head_sha, action="direct")
    active()
    delegation = begin_delegation(
        enrollment=owner,
        policy=policy,
        admission=original.subject,
        route=original.selection.identity,
        confirmed_at=confirmed_at,
        now=clock(),
    )
    proof = root / "delegated.json"
    active()
    _bind_source(
        en, command, original, create=prior is None and not private.exists(proof)
    )
    if not private.exists(proof):
        if (
            prior
            or private.exists(original.record)
            or any(
                private.exists(root / (original.record.name + suffix))
                for suffix in (".owner", ".sealed")
            )
        ):
            refuse("delegation_missing")
        original.recheck()
        active()
        private.record(proof, en.key, delegation)

    def current() -> Admission:
        admitted = original.current()
        active()
        if canonical(private.reopen(proof, en.key)) != canonical(delegation):
            refuse("delegation_changed")
        return admitted

    # This also guards Code's initial submission and every later phase.
    session = replace(original, current=current)
    result = preview(
        session, expected=prior.proposal["proposal_digest"] if prior else None
    )
    if result.proposal is None:
        return summary(result.report)
    authorization = bind_delegation(
        enrollment=owner,
        policy=policy,
        admission=current(),
        delegation=delegation,
        proposal=result.proposal,
        now=clock(),
    )
    attempt = Attempt(root, result.proposal, authorization, trigger)
    if prior is None:
        session.recheck()
        attempt.persist(owner)
    elif prior != attempt or canonical(prior.authorization) != canonical(authorization):
        refuse("publisher_confirmation_mismatch")

    return publication_summary(
        publish(
            attempt,
            owner,
            observe=False,
            current=session.recheck,
            invoke=partial(invoke_delegated, policy=policy),
        )
    )


def handle_direct(
    root: Path,
    command: HostedAutofixCommand,
    *,
    expected_qualification: str = "synthetic",
) -> HostedAutofixResult:
    with private.exclusive(root):
        return direct_locked(
            root, command, expected_qualification=expected_qualification
        )
