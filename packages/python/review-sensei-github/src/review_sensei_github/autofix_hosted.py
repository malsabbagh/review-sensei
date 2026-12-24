"""Trusted, explicitly selected v6 handler for the synthetic controller."""

from __future__ import annotations

import argparse
import os
from dataclasses import asdict, replace
from functools import partial
from pathlib import Path

from review_sensei.autofix import private
from review_sensei.autofix.admission import Admission, refuse
from review_sensei.autofix.contract import Document, digest
from review_sensei.autofix.preview import Session, preview
from review_sensei.errors import ReviewInputError

from .autofix_enrollment import Enrollment, clock, load_enrollment
from .autofix_host_runtime import HostRuntime
from .autofix_intake import CommentSource
from .v6_autofix_ingress import HostedAutofixCommand, HostedAutofixResult, route_autofix
from .v6_workflow_event import read_event_payload


def controller(en: Enrollment) -> HostRuntime:
    if not en.synthetic or en.grant.execution != "hosted":
        refuse("host_unqualified")
    doc = private.reopen(en.root / "host.json", en.key)
    if (
        set(doc)
        != {"schema", "controller", "service", "controller_id", "control_sha256"}
        or doc["schema"] != "sensei.autofix-host-enrollment/1"
        or doc["control_sha256"] != en.control_sha256
    ):
        refuse("host_unqualified")
    return HostRuntime(
        en.code, Path(doc["controller"]), Path(doc["service"]), doc["controller_id"]
    )


def source_for(
    en: Enrollment, command: HostedAutofixCommand, action: str
) -> CommentSource:
    s = en.scope
    if (
        command.repository != s.repository
        or command.repository_id != s.repository_id
        or command.pull_request != s.pull_request
        or command.action != action
    ):
        refuse("wrong_subject")
    return CommentSource(
        command.actor_id,
        command.actor_login,
        command.comment_id,
        command.body,
        command.created_at,
    )


def original(en: Enrollment) -> HostedAutofixCommand:
    record = private.reopen(en.root / "source.json", en.key)
    if (
        set(record) != {"schema", "command", "control_sha256"}
        or record["schema"] != "sensei.autofix-host-source/1"
        or record["control_sha256"] != en.control_sha256
    ):
        refuse("control_changed")
    return HostedAutofixCommand(**record["command"])


def hosted_session(
    en: Enrollment,
    *,
    head: str,
    event: HostedAutofixCommand | None = None,
    action: str = "propose",
) -> Session:
    """Retain only the canonical command fields after current admission.

    A private inspection reopens the initial comment and never creates a
    new binding. The operator holds the same subject lock in both paths.
    """
    command = event if event is not None else original(en)
    if event is None and command.action == "direct":
        # Inspection reads the original bound subject without granting delegation.
        action = "direct"
    # Only direct_locked may claim a new delegated command, after verifying
    # the current operator decision and preparing the signed delegation.
    if action not in ("propose", "direct") or (
        event is not None and action == "direct"
    ):
        refuse("invalid_command")
    session = _prepare_hosted(en, command, head=head, action=action)
    _bind_source(en, command, session, create=event is not None)
    return session


def _prepare_hosted(
    en: Enrollment, command: HostedAutofixCommand, *, head: str, action: str
) -> Session:
    """Admit without writing. The returned session still requires the saved source."""
    source = source_for(en, command, action)
    hosted = controller(en)
    session = en.session(
        pr=f"{command.repository}#{command.pull_request}",
        head=head,
        label=command.identifier,
        source=source,
        runtime=hosted,
        action=action,
    )

    def current() -> Admission:
        if controller(en) != hosted or original(en) != command:
            refuse("control_changed")
        return session.current()

    return replace(
        session,
        current=current,
        control_sha256=digest(
            {
                "control": en.control_sha256,
                "controller_id": hosted.controller_id,
                "controller": str(hosted.controller),
                "service": str(hosted.service),
            }
        ),
    )


def _bind_source(
    en: Enrollment, command: HostedAutofixCommand, session: Session, *, create: bool
) -> None:
    saved = en.root / "source.json"
    if not private.exists(saved):
        if (
            not create
            or private.exists(session.record)
            or any(
                private.exists(en.root / (session.record.name + suffix))
                for suffix in (".owner", ".sealed")
            )
        ):
            refuse("host_source_missing")
        private.record(
            saved,
            en.key,
            {
                "schema": "sensei.autofix-host-source/1",
                "command": asdict(command),
                "control_sha256": en.control_sha256,
            },
        )
    if original(en) != command:
        refuse("subject_already_bound")


def summary(report: Document) -> HostedAutofixResult:
    state = report["state"]
    verdict = {"failure": "fail", "pass": "pass", "inconclusive": "unknown"}
    if state not in (
        "preview_ready",
        "disputed",
        "unverified",
        "needs_planning",
        "held",
        "refused",
    ):
        state = "held"
    return HostedAutofixResult(
        state,
        report["head_sha"],
        report.get("proposal_digest") if state == "preview_ready" else None,
        verdict.get(report["before"]["verdict"], "unknown"),
        verdict.get((report.get("after") or {}).get("verdict", "")),
        {
            "preview_ready": "private_inspection_only",
            "unverified": "verification_failed",
            "held": "ownership_uncertain",
            "refused": "policy_denied",
        }.get(state),
    )


def handle(root: Path, command: HostedAutofixCommand) -> HostedAutofixResult:
    try:
        with private.exclusive(root):
            en = load_enrollment(root, now=clock())
            session = hosted_session(en, head=en.scope.head_sha, event=command)
            return summary(preview(session).report)
    except ReviewInputError as exc:
        reason = {
            "autofix_disabled": "disabled",
            "autofix_wrong_subject": "invalid_event",
            "autofix_comment_command_invalid": "invalid_command",
            "autofix_comment_changed": "authority_denied",
            "autofix_permission_denied": "authority_denied",
            "autofix_human_required": "authority_denied",
            "autofix_policy_changed": "policy_denied",
            "autofix_host_unqualified": "route_unavailable",
            "autofix_pr_ineligible_or_changed": "stale_head",
            "autofix_head_changed": "stale_head",
        }.get(exc.diagnostic or "")
        if reason:
            return HostedAutofixResult("refused", reason=reason)
        return HostedAutofixResult("held", reason="ownership_uncertain")


def plan_hosted(root: Path, *, fixture: bool = False) -> None:
    if fixture is not True:
        refuse("host_unqualified")
    from .autofix_apply import handle_apply
    from .autofix_direct import handle_direct

    # Route a single snapshot. The fixture has no ordinary review fallback.
    env = os.environ
    if not env.get("GITHUB_EVENT_PATH") or not env.get("GITHUB_OUTPUT"):
        refuse("invalid_command")
    payload = read_event_payload(Path(env["GITHUB_EVENT_PATH"]))
    if not route_autofix(
        payload,
        env,
        propose=partial(handle, root),
        apply=partial(handle_apply, root),
        direct=partial(handle_direct, root),
    ):
        refuse("invalid_command")


def main() -> int:
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--enrollment", type=Path, required=True)
    parser.add_argument("--fixture", action="store_true", required=True)
    args = parser.parse_args()
    try:
        plan_hosted(args.enrollment, fixture=args.fixture)
    except (Exception, SystemExit):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
