"""Explicit local entry for an enrolled, exact-head PR repair."""

from __future__ import annotations

import argparse
import json
import re
import zipfile
from pathlib import Path
from typing import NoReturn

from review_sensei.autofix import private
from review_sensei.autofix.admission import RepairScope, refuse
from review_sensei.autofix.contract import Document, _validate_ref
from review_sensei.autofix.preview import preview, read_patch
from review_sensei.errors import ReviewInputError, ReviewSenseiError

from .autofix_enrollment import clock, load_enrollment


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # Do not echo rejected command arguments.
        refuse("invalid_command")


def _arguments(argv: list[str]) -> argparse.Namespace:
    parser = _Parser(
        prog="review-sensei autofix",
        allow_abbrev=False,
        description="Operate on a trusted enrollment outside the PR checkout.",
    )
    subs = parser.add_subparsers(dest="action", required=True)
    for command in ("doctor", "propose", "inspect", "apply", "reconcile"):
        selected = subs.add_parser(command, allow_abbrev=False)
        selected.add_argument(
            "--enrollment", type=Path, required=True, metavar="DIRECTORY"
        )
        selected.add_argument("--json", action="store_true")
        if command == "propose":
            selected.add_argument("--pr", required=True, metavar="OWNER/REPO#NUMBER")
            selected.add_argument("--head", required=True, metavar="FULL_SHA")
            selected.add_argument("--finding", required=True, metavar="RS-ID")
        if command in ("inspect", "apply", "reconcile"):
            selected.add_argument("--proposal", required=True, metavar="SHA256")
            selected.add_argument("--expect-head", required=True, metavar="FULL_SHA")
        if command == "apply":
            selected.add_argument("--push", action="store_true", required=True)
        if command == "inspect":
            selected.add_argument(
                "--output", type=Path, required=True, metavar="NEW_PRIVATE_PATCH"
            )
    flags = [arg.split("=", 1)[0] for arg in argv if arg.startswith("--")]
    if len(set(flags)) != len(flags):
        refuse("invalid_command")
    return parser.parse_args(argv)


def _workload(scope: RepairScope) -> Document:
    size = len(scope.behavior.encode("utf-8"))
    if size > 4096:
        refuse("invalid_scope")
    warnings = []
    if len(scope.reads) >= 24 or size >= 3072:
        warnings.append(
            "Near the request limit. Check scope and provider limits before submission."
        )
    return {
        "read_paths": len(scope.reads),
        "behavior_bytes": size,
        "warnings": warnings,
    }


def _execute(args: argparse.Namespace) -> Document:
    root = args.enrollment
    with private.exclusive(root):
        if args.action in ("apply", "reconcile"):
            from .autofix_apply import apply_locked, publication_view

            report = apply_locked(
                root,
                expected=args.proposal,
                head=args.expect_head,
                push=getattr(args, "push", False),
                reconcile=args.action == "reconcile",
            )
            return publication_view(
                report, expected=args.proposal, head=args.expect_head
            )
        en = load_enrollment(root, now=clock())
        if args.action == "doctor":
            if en.grant.execution == "hosted":
                from .autofix_hosted import controller

                route = en.route(
                    now=clock(), runtime=controller(en), execution="hosted"
                )
            else:
                route = en.route(now=clock())
            return {
                "schema": "sensei.autofix-preflight/1",
                "state": "ready",
                "role": route.diagnostic(en.config),
                "workload": _workload(en.scope),
                "github_writes": 0,
            }
        if args.action == "propose":
            if en.grant.execution == "hosted":
                refuse("invalid_command")
            session = en.session(pr=args.pr, head=args.head, label=args.finding)
            workload = _workload(en.scope)
            return preview(session).report | {"workload": workload}
        if not re.fullmatch(r"[a-f0-9]{64}", args.proposal):
            refuse("wrong_proposal")
        output = args.output
        if not output.is_absolute() or private.exists(output):
            refuse("unsafe_output")
        protected = [
            en.root,
            en.code.repository,
            en.code.state,
            en.code.executable.parent.parent,
        ]
        if en.code.home is not None:
            protected.append(en.code.home)
        if en.grant.execution == "hosted":
            from .autofix_hosted import controller

            runtime = controller(en)
            protected.extend((runtime.controller, runtime.service))
        if any(output.is_relative_to(path) for path in protected):
            refuse("unsafe_output")
        private.directory(output.parent)
        private.separate(output, *protected)
        s = en.scope
        if en.grant.execution == "hosted":
            from .autofix_hosted import hosted_session

            session = hosted_session(en, head=args.expect_head)
        else:
            session = en.session(
                pr=f"{s.repository}#{s.pull_request}",
                head=args.expect_head,
                label=s.finding_id,
            )
        result = preview(session, expected=args.proposal)
        if result.proposal is None:
            refuse("unverified_proposal")
        _check_preview(result.report, head=args.expect_head, proposal=args.proposal)
        patch = read_patch(result.record, result.report["patch_sha256"])
        private.create(output, patch)
        return result.report | {"private_copy": True}


def _render(report: Document, *, as_json: bool) -> str:
    if as_json:
        return json.dumps(report, sort_keys=True, ensure_ascii=True)
    lines = ["Autofix " + report["state"]]
    if report.get("schema") == "sensei.autofix-publication-observation/1":
        lines.extend(
            [
                f"{report['repository']}#{report['pull_request']} on {report['head_ref']}",
                "Original head " + report["expected_head_sha"],
                "Proposal " + report["proposal_digest"],
                "Operation " + report["operation_key"],
                "Observed head " + (report["observed_head_sha"] or "unavailable"),
            ]
        )
        if report.get("commit_sha"):
            lines.extend(
                [
                    "Recorded commit " + report["commit_sha"],
                    "Receipt " + report["receipt_digest"],
                    "Fresh review and CI are pending. Native approval is unobserved.",
                ]
            )
        if first := report.get("first_observation"):
            lines.append(
                f"First publisher observation {first['state']} ({first['reason']})"
            )
        if report.get("reason"):
            lines.append(report["reason"])
        lines.append(report["next_action"])
        return "\n".join(lines)
    if "role" in report:
        lines.append(json.dumps(report["role"], sort_keys=True))
    if "workload" in report:
        lines.extend(report["workload"]["warnings"])
    if report.get("head_sha"):
        lines.extend(
            [
                f"{report['repository']}#{report['pull_request']} at {report['head_sha']}",
                "Target branch " + report.get("head_ref", "unavailable"),
                f"Review {report['review_id']} · finding {report['finding_id']}",
                "Checked paths " + ", ".join(report["paths"]),
                f"Before {report['before']['verdict']} · after {(report['after'] or {}).get('verdict', 'unverified')}",
            ]
        )
    if report.get("proposal_digest"):
        lines.append("Proposal " + report["proposal_digest"])
        lines.append(
            "Private copy verified."
            if report.get("private_copy")
            else "Use autofix inspect with this digest, the same enrollment, expected head and a new private output file."
        )
    if report.get("reason"):
        lines.append(report["reason"])
    if report.get("next_action"):
        lines.append(report["next_action"])
    if "limits" in report:
        lines.append(
            "Data-only JSON checks. No candidate execution, GitHub writes or approval."
        )
    return "\n".join(lines)


def _text_list(value: object) -> bool:
    return type(value) is list and all(type(item) is str and item for item in value)


def _check_preview(report: Document, *, head: str, proposal: str | None = None) -> None:
    """Check the public preview before exporting a patch or rendering either format."""
    ready = report["state"] == "preview_ready"
    if "head_ref" in report:
        if type(report["head_ref"]) is not str or len(report["head_ref"]) > 255:
            refuse("evidence_unavailable")
        _validate_ref(report["head_ref"])
    after = report["after"]
    if (
        report["schema"] != "sensei.autofix-preview/1"
        or report["state"]
        not in (
            "preview_ready",
            "disputed",
            "needs_planning",
            "unverified",
            "held",
            "refused",
        )
        or report["head_sha"] != head
        or not re.fullmatch(r"[0-9a-f]{40}", head)
        or not report["repository"]
        or not report["pull_request"]
        or not report["review_id"]
        or not report["finding_id"]
        or not report["paths"]
        or not _text_list(report["paths"])
        or (
            after is not None
            and (type(after) is not dict or type(after.get("verdict")) is not str)
        )
        or (report["reason"] is not None and type(report["reason"]) is not str)
        or not report["before"]["verdict"]
        or report["github_writes"] != 0
        or report["published"] is not False
        or report["approved"] is not False
        or (
            proposal is not None
            and (not ready or report["proposal_digest"] != proposal)
        )
    ):
        refuse("evidence_unavailable")
    if ready:
        if (
            report["before"]["verdict"] != "failure"
            or after is None
            or after["verdict"] != "pass"
            or not re.fullmatch(r"[0-9a-f]{64}", report["proposal_digest"])
            or not re.fullmatch(r"[0-9a-f]{64}", report["patch_sha256"])
        ):
            refuse("evidence_unavailable")
    elif report["proposal_digest"] is not None or report["patch_sha256"] is not None:
        refuse("evidence_unavailable")


def _output(args: argparse.Namespace, report: Document) -> tuple[str, int]:
    """Treat rendering failures as holds, including when JSON skips the human view."""
    if args.action == "doctor":
        if (
            report["schema"] != "sensei.autofix-preflight/1"
            or report["state"] != "ready"
            or report["role"]["role"] != "code"
            or report["github_writes"] != 0
        ):
            refuse("evidence_unavailable")
    elif args.action == "propose":
        _check_preview(report, head=args.head)
    elif args.action == "inspect":
        _check_preview(report, head=args.expect_head, proposal=args.proposal)
        if report["private_copy"] is not True:
            refuse("evidence_unavailable")
    elif report["schema"] != "sensei.autofix-publication-observation/1":
        refuse("publisher_unresolved")
    if args.action in ("doctor", "propose") and not _text_list(
        report["workload"]["warnings"]
    ):
        refuse("evidence_unavailable")
    ok = report["state"] in ("ready", "preview_ready", "confirmed")
    if not ok:
        report.setdefault(
            "next_action",
            {
                "disputed": "The original check already passed. Reassess the finding before proposing any change.",
                "needs_planning": "Review scope and expected behavior with the maintainer.",
                "unverified": "Inspect the frozen check and regression evidence before proceeding.",
                "refused": "Inspect the refusal reason and keep the original operation key.",
            }.get(
                report["state"],
                "Reconcile the retained operation. Do not dispatch a replacement.",
            ),
        )
    return _render(report, as_json=args.json), 0 if ok else 2


def run_autofix(argv: list[str]) -> int:
    args = None
    try:
        args = _arguments(argv)
        output, status = _output(args, _execute(args))
    except (
        ReviewSenseiError,
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        OSError,
        AttributeError,
        zipfile.BadZipFile,
    ) as exc:
        reason = exc.diagnostic if isinstance(exc, ReviewInputError) else None
        if not reason or not re.fullmatch(r"autofix_[a-z0-9_]{1,100}", reason):
            reason = "autofix_evidence_unavailable"
        report = {
            "schema": "sensei.autofix-observation/1",
            "state": "refused"
            if reason
            in {
                "autofix_invalid_command",
                "autofix_wrong_subject",
                "autofix_invalid_finding",
                "autofix_unsafe_output",
                "autofix_disabled",
                "autofix_wrong_proposal",
                "autofix_invalid_scope",
            }
            else "held",
            "reason": reason,
            "next_action": "Check the original enrollment, current head and retained evidence. Preserve any existing operation.",
        }
        # Only malformed commands lack a parsed output mode.
        output = _render(
            report, as_json=args.json if args is not None else "--json" in argv
        )
        status = 2
    print(output)
    return status
