"""Synthetic issue_comment events through the actual v6 planning and pilot entrypoints."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

import review_sensei_github
from review_sensei_github import (
    autofix_hosted,
    cli,
    consumer_approval,
    v6_pilot_runner,
    v6_workflow_event,
)
from review_sensei_github.v6_autofix_ingress import (
    HostedAutofixCommand,
    HostedAutofixResult,
    caller_compatible,
    reserved,
)
from review_sensei_github.v6_credential_matrix import GitHubEventKind

import review_sensei
from review_sensei.errors import ReviewInputError

PROPOSE = "@reviewsensei autofix propose RS-12ABCD"
APPLY = "@reviewsensei autofix apply " + "e" * 64
DIRECT = "@reviewsensei autofix RS-12ABCD"
READY = HostedAutofixResult("preview_ready", "a" * 40, "d" * 64, "fail", "pass")
PRIVATE = "never-print-this-source"
CALLER = Path(consumer_approval.__file__).with_name("fixtures") / "v6-caller.yml"


def hosted_event(
    root: Path,
    *,
    repository="octo/repo",
    repository_id=102,
    pull_request=37,
    actor_login="maintainer",
    actor_id=772,
    comment_id=738,
    created_at="2026-11-09T10:11:12Z",
    body=PROPOSE,
    branch="main",
):
    """Return a synthetic event and Actions environment with no secrets."""
    policy = root / "trusted-policy"
    caller = policy / consumer_approval.CALLER
    caller.parent.mkdir(parents=True, exist_ok=True)
    if not caller.exists():
        caller.write_bytes(CALLER.read_bytes())
    actor = {"type": "User", "id": actor_id, "login": actor_login}
    event = {
        "repository": {
            "full_name": repository,
            "id": repository_id,
            "fork": False,
            "default_branch": branch,
        },
        "issue": {"number": pull_request, "pull_request": {}, "title": PRIVATE},
        "action": "created",
        "sender": dict(actor),
        "comment": {
            "id": comment_id,
            "user": actor,
            "author_association": "COLLABORATOR",
            "created_at": created_at,
            "updated_at": created_at,
            "body": body,
        },
    }
    path = root / "event.json"
    path.write_text(json.dumps(event), encoding="utf-8")
    return event, {
        "EVENT_KIND": "issue_comment",
        "GITHUB_EVENT_NAME": "issue_comment",
        "GITHUB_ACTIONS": "true",
        "GITHUB_ACTOR": actor_login,
        "GITHUB_ACTOR_ID": str(actor_id),
        "GITHUB_TRIGGERING_ACTOR": actor_login,
        "GITHUB_REPOSITORY": repository,
        "GITHUB_REPOSITORY_ID": str(repository_id),
        "GITHUB_EVENT_PATH": str(path),
        "GITHUB_API_URL": "https://api.github.com",
        "GITHUB_REF": f"refs/heads/{branch}",
        "GITHUB_WORKFLOW_REF": f"{repository}/{consumer_approval.CALLER}@refs/heads/{branch}",
        "REVIEW_SENSEI_WORKFLOW_REF": f"{consumer_approval.REUSABLE_PATH}@refs/tags/v6",
        "REPOSITORY": repository,
        "REPOSITORY_ID": str(repository_id),
        "PULL_REQUEST": str(pull_request),
        "POLICY_ROOT": str(policy),
        "HEAD_SHA": "",
        "GITHUB_SHA": "f" * 40,
        "GITHUB_OUTPUT": str(root / "output"),
        "GITHUB_STEP_SUMMARY": str(root / "summary"),
    }


def pilot_args(env):
    return [
        "--repository",
        env["REPOSITORY"],
        "--repository-id",
        env["REPOSITORY_ID"],
        "--pull-request",
        env["PULL_REQUEST"],
        "--event",
        env["EVENT_KIND"],
        "--head-sha",
        env["HEAD_SHA"],
        "--analyze-fresh-pr",
        "--require-published-verdict",
        "--policy-root",
        env["POLICY_ROOT"],
        "--workflow-event-path",
        env["GITHUB_EVENT_PATH"],
    ]


class NoSecrets(dict):
    def __getitem__(self, key):
        if key.endswith(("_TOKEN", "_KEY", "_SECRET")):
            raise AssertionError(f"unexpected credential read for {key}")
        return super().__getitem__(key)

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default


class HostedAutofixIngressTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.event, env = hosted_event(self.root)
        self.env = NoSecrets(env)
        self.path = Path(self.env["GITHUB_EVENT_PATH"])
        self.output = Path(self.env["GITHUB_OUTPUT"])
        self.summary = Path(self.env["GITHUB_STEP_SUMMARY"])
        self.policy = Path(self.env["POLICY_ROOT"])
        self.caller = self.policy / consumer_approval.CALLER

    def blocked(self):
        stack = ExitStack()
        stack.enter_context(patch.object(os, "environ", self.env))
        for target in (
            "socket.socket.connect",
            "subprocess.Popen",
            *(
                f"{v6_workflow_event.__name__}.{name}"
                for name in (
                    "workflow_reader",
                    "_load_trusted_configuration",
                    "plan_hosted_execution",
                    "default_registry",
                    "ConversationPublisher",
                )
            ),
            *(
                f"{v6_pilot_runner.__name__}.{name}"
                for name in (
                    "UrllibGitHubTransport",
                    "run_v6_pilot",
                    "V6CoordinatorClient",
                )
            ),
        ):
            guard = stack.enter_context(
                patch(target, side_effect=AssertionError(target))
            )
            stack.callback(guard.assert_not_called)
        return stack

    def plan(self, **handlers):
        self.output.write_text("", encoding="utf-8")
        self.summary.write_text("", encoding="utf-8")
        self.path.write_text(json.dumps(self.event), encoding="utf-8")
        stream = io.StringIO()
        with self.blocked(), redirect_stdout(stream), redirect_stderr(stream):
            v6_workflow_event.plan_workflow(**handlers)
        self.assertEqual(stream.getvalue(), "")
        output = self.output.read_text(encoding="utf-8")
        summary = self.summary.read_text(encoding="utf-8")
        for sensitive in (
            PRIVATE,
            self.env["GITHUB_SHA"],
            self.env["GITHUB_ACTOR"],
            str(self.root),
            "@reviewsensei",
        ):
            self.assertNotIn(sensitive, output + summary)
        fields = dict(line.split("=", 1) for line in output.splitlines())
        self.assertEqual(fields["enabled"], "false")
        self.assertEqual(fields["runner_kind"], "")
        self.assertEqual(fields["credential"], "")
        self.assertEqual(fields["artifacts"], "none")
        return fields, summary

    def test_exact_commands_have_independent_disabled_handlers(self):
        for body, action, identifier, handler_name in (
            (PROPOSE, "propose", "RS-12ABCD", "autofix_handler"),
            (PROPOSE[:-6] + "aBcDeF", "propose", "RS-aBcDeF", "autofix_handler"),
            (DIRECT, "direct", "RS-12ABCD", "autofix_direct_handler"),
            (APPLY, "apply", "e" * 64, "autofix_apply_handler"),
            (PROPOSE[:-6] + "af" * 32, "propose", "RS-" + "af" * 32, "autofix_handler"),
        ):
            with self.subTest(action=action, length=len(identifier)):
                self.event["comment"]["body"] = body
                self.env["REVIEWSENSEI_AUTOFIX_ENABLED"] = "true"
                # A caller cannot select a handler or transfer another action's opt-in.
                other = Mock(return_value=READY)
                different = (
                    "autofix_apply_handler"
                    if action == "propose"
                    else "autofix_handler"
                )
                self.assertEqual(
                    self.plan(**{different: other})[0]["autofix_reason"], "disabled"
                )
                other.assert_not_called()
                waiting = HostedAutofixResult(
                    "held", "a" * 40, "e" * 64, reason="publisher_not_ready"
                )
                expected = waiting if action == "apply" else READY
                handler = Mock(return_value=expected)
                fields, summary = self.plan(**{handler_name: handler})
                handler.assert_called_once()
                command = handler.call_args.args[0]
                self.assertEqual(
                    (command.action, command.identifier, command.body),
                    (action, identifier, body),
                )
                self.assertEqual(
                    (command.repository_id, command.pull_request), (102, 37)
                )
                self.assertEqual((command.actor_id, command.comment_id), (772, 738))
                self.assertNotIn(body, repr(command))
                self.assertFalse(hasattr(command, "head_sha"))
                self.assertEqual(fields["autofix_state"], expected.state)
                self.assertIn(expected.head_sha, summary)
                if action == "apply":
                    self.assertIn("Await independent publisher evidence", summary)
                    continue
                self.assertIn(READY.proposal_digest, summary)
                self.assertIn("fail", summary)
                self.assertIn("pass", summary)

    def test_command_rendering_drift_cannot_change_the_authenticated_source(self):
        handler = Mock(return_value=READY)
        with patch.object(HostedAutofixCommand, "body", PROPOSE.lower()):
            fields, _ = self.plan(autofix_handler=handler)
        self.assertEqual(fields["autofix_reason"], "invalid_command")
        handler.assert_not_called()

    def test_malformed_namespace_cannot_become_a_discussion_or_review(self):
        handler = Mock(return_value=READY)
        for body in (
            "@reviewsensei autofix",
            "@reviewsensei autofixx",
            "@sensei autofix propose RS-12ABCD",
            "@reviewsensei [autofix] propose RS-12ABCD",
            "@reviewsensei auto-fix RS-12ABCD",
            "@reviewsensei aut\u200bofix propose RS-12ABCD",
            PROPOSE.upper(),
            PROPOSE.replace(" propose ", "\u2003propose\u2003"),
            PROPOSE.replace(" propose ", "  propose "),
            PROPOSE.replace(" ", "\u2003"),
            PROPOSE.replace(" ", "\t"),
            PROPOSE.replace(" ", "\u200b"),
            PROPOSE.replace(" ", "\r\n"),
            PROPOSE + "\n",
            PROPOSE + " --push",
            PROPOSE + " RS-012345",
            PROPOSE + " " + PRIVATE,
            PROPOSE + "\n@sensei review",
            "@sensei review remaining\n" + PROPOSE,
            "> " + PROPOSE,
            "```\n" + PROPOSE + "\n```",
            "x" * (65_536 - len(PROPOSE)) + PROPOSE,
            PROPOSE[:-1],
            PROPOSE[:-6] + "e" * 65,
            PROPOSE[:-6] + "１２ABCD",
            DIRECT.replace("autofix", "autofix fix"),
            APPLY + " --push",
            APPLY[:-1],
            APPLY[:-64] + "E" * 64,
            DIRECT + " --token " + PRIVATE,
        ):
            with self.subTest(case=body[:60]):
                self.event["comment"]["body"] = body
                fields, _ = self.plan(
                    autofix_handler=handler,
                    autofix_direct_handler=handler,
                    autofix_apply_handler=handler,
                )
                self.assertEqual(fields["autofix_reason"], "invalid_command")
        handler.assert_not_called()
        for body in (
            "@sensei review remaining",
            "@reviewsensei verify",
            "@reviewsensei explain the autofix policy",
        ):
            self.assertFalse(reserved({"comment": {"body": body}}))

    def test_edited_inline_bot_mismatch_or_issue_does_not_reach_handler(self):
        handler = Mock(return_value=READY)
        comment = self.event["comment"]
        for target, fields in (
            (self.event, {"action": "edited"}),
            (self.event, {"changes": {"body": {"from": PROPOSE}}}),
            (self.event, {"pull_request": {"number": 37}}),
            (self.event["issue"], {"number": True}),
            (self.event["issue"], {"pull_request": None}),
            (self.event["repository"], {"fork": True}),
            (self.event["repository"], {"id": 102.0}),
            (self.event["sender"], {"type": "Bot"}),
            (self.event["sender"], {"id": 772.0}),
            (self.event["sender"], {"login": "other"}),
            (comment, {"id": True}),
            (comment, {"id": 9007199254740992}),
            (comment, {"updated_at": "2026-12-22T08:09:10Z"}),
            (
                comment,
                {
                    "created_at": "2026-02-31T08:09:10Z",
                    "updated_at": "2026-02-31T08:09:10Z",
                },
            ),
            (comment, {"in_reply_to_id": 123}),
            (comment, {"performed_via_github_app": {"id": 122}}),
            (comment, {"author_association": "NONE"}),
            (comment, {"author_association": ["OWNER"]}),
            (comment["user"], {"type": "Bot"}),
            (
                self.env,
                {
                    "EVENT_KIND": "pull_request_review_comment",
                    "GITHUB_EVENT_NAME": "pull_request_review_comment",
                },
            ),
            (self.env, {"GITHUB_ACTOR_ID": "111"}),
            (self.env, {"GITHUB_TRIGGERING_ACTOR": "other"}),
            (self.env, {"GITHUB_API_URL": "https://invalid.example"}),
            (self.env, {"GITHUB_WORKFLOW_REF": "untrusted"}),
            (self.env, {"GITHUB_REF": "refs/pull/37/merge"}),
            (self.env, {"GITHUB_REPOSITORY_ID": "88"}),
            (self.env, {"GITHUB_ACTIONS": "false"}),
        ):
            with self.subTest(fields=fields), patch.dict(target, fields):
                self.assertEqual(
                    self.plan(autofix_handler=handler)[0]["autofix_reason"],
                    "invalid_event",
                )
        self.event.update(action="edited", changes={"body": {"from": PROPOSE}})
        comment["body"] = "@sensei review"
        self.assertEqual(
            self.plan(autofix_handler=handler)[0]["autofix_state"], "refused"
        )
        handler.assert_not_called()

    def test_canonical_callers_only_no_new_listener_or_grants(self):
        source = CALLER.read_bytes()
        header = (
            b"# ReviewSensei v6 installation ID: 15\n"
            b"# ReviewSensei v6 repository ID: 102\n"
            b"# ReviewSensei v6 enrollment receipt: " + b"e" * 43 + b"\n"
        )
        for channel in ("v6", "v6-stable"):
            ref = f"{consumer_approval.REUSABLE_PATH}@refs/tags/{channel}"
            for variant in consumer_approval.caller_variants(source, channel):
                for prefix in (b"", header):
                    self.caller.write_bytes(prefix + variant)
                    self.assertTrue(
                        caller_compatible(
                            self.policy, repository_id=102, workflow_ref=ref
                        )
                    )
        handler = Mock(return_value=READY)
        for caller in (
            header.replace(b"102", b"103") + source,
            source.replace(b"issue_comment:", b"issues:"),
            source.replace(b"[created]", b"[edited]"),
            source.replace(b"issues: read", b"issues: write"),
            source.replace(b"@v6\n", b"@v5\n"),
            source.replace(b"@reviewsensei", b"@another"),
            source + b"  other:\n",
        ):
            self.caller.write_bytes(caller)
            self.assertEqual(
                self.plan(autofix_handler=handler)[0]["autofix_reason"],
                "incompatible_caller",
            )
        self.caller.unlink()
        self.assertEqual(
            self.plan(autofix_handler=handler)[0]["autofix_reason"],
            "incompatible_caller",
        )
        if os.name != "nt":
            self.caller.symlink_to(CALLER)
            self.assertEqual(
                self.plan(autofix_handler=handler)[0]["autofix_reason"],
                "incompatible_caller",
            )
        handler.assert_not_called()

    def test_discrepancy_never_claims_a_commit_or_receipt_and_gives_guidance(self):
        self.event["comment"]["body"] = APPLY
        outcome = HostedAutofixResult(
            "discrepant", "a" * 40, "e" * 64, reason="ownership_uncertain"
        )
        for head in (None, "b" * 40):
            handler = Mock(return_value=replace(outcome, observed_head_sha=head))
            fields, summary = self.plan(autofix_apply_handler=handler)
            self.assertEqual(fields["autofix_state"], "discrepant")
            self.assertIn("Reconcile the original publication", summary)
            self.assertIn(head or "unavailable", summary)
            self.assertNotIn("Recorded commit", summary)
            self.assertNotIn("Fresh review", summary)
            handler.assert_called_once()
        for bad in (
            READY,
            replace(outcome, proposal_digest="f" * 64),
            replace(outcome, commit_sha="b" * 40),
            replace(outcome, receipt_digest="f" * 64),
            replace(outcome, head_sha=None),
            replace(outcome, reason="publisher_not_ready"),
            replace(outcome, observed_head_sha="0" * 40),
        ):
            fields, _ = self.plan(autofix_apply_handler=Mock(return_value=bad))
            self.assertEqual(fields["autofix_state"], "held")
            self.assertEqual(fields["autofix_reason"], "unavailable")
        self.event["comment"]["body"] = PROPOSE
        fields, _ = self.plan(autofix_handler=Mock(return_value=outcome))
        self.assertEqual(fields["autofix_state"], "held")

    def test_untrusted_output_and_uncertain_dispatch_are_held_without_retry(self):
        for bad in (
            replace(READY, state=PRIVATE),
            replace(READY, reason=PRIVATE),
            replace(READY, head_sha="a" * 40 + "\n" + PRIVATE),
            replace(READY, proposal_digest=None),
            replace(READY, after="fail"),
            replace(READY, before=None),
            {"state": "preview_ready", "source": PRIVATE},
        ):
            fields, _ = self.plan(autofix_handler=lambda command, value=bad: value)
            self.assertEqual(fields["autofix_state"], "held")
            self.assertEqual(fields["autofix_reason"], "unavailable")
        handler = Mock(side_effect=RuntimeError(PRIVATE))
        fields, _ = self.plan(autofix_handler=handler)
        self.assertEqual(fields["autofix_reason"], "ownership_uncertain")
        handler.assert_called_once()
        for reason in (
            "fork_unsupported",
            "stale_head",
            "route_unavailable",
            "code_unavailable",
        ):
            handler = Mock(return_value=HostedAutofixResult("refused", reason=reason))
            self.assertEqual(
                self.plan(autofix_handler=handler)[0]["autofix_reason"], reason
            )
            handler.assert_called_once()

    def test_direct_cli_and_resolver_refuse_before_token_or_read(self):
        with self.blocked():
            for alias in ("v6-run", "v6-pilot-run"):
                stream = io.StringIO()
                with redirect_stdout(stream), redirect_stderr(stream):
                    self.assertEqual(cli.main([alias, *pilot_args(self.env)]), 1)
                self.assertEqual(
                    stream.getvalue(), "review-sensei: v6_autofix_reserved\n"
                )
            http = Mock()
            with self.assertRaisesRegex(ReviewInputError, "v6_autofix_reserved"):
                v6_workflow_event.resolve_workflow_event(
                    event=GitHubEventKind.ISSUE_COMMENT,
                    payload=self.event,
                    repository="octo/repo",
                    repository_id=102,
                    pull_request=37,
                    expected_head="",
                    ref="refs/heads/main",
                    http=http,
                    token="",
                )
            self.assertFalse(http.mock_calls)
            with self.assertRaisesRegex(
                ReviewInputError, "v6_actions_context_mismatch"
            ):
                v6_pilot_runner.run_v6_pilot_cli(pilot_args(self.env)[:-2])

    def test_direct_comment_cli_needs_a_readable_comment_before_token_access(self):
        self.env.pop("GITHUB_ACTIONS")
        self.env.pop("GITHUB_EVENT_NAME")
        self.env["HEAD_SHA"] = "a" * 40
        for event in ("issue_comment", "pull_request_review_comment"):
            self.env["EVENT_KIND"] = event
            args = pilot_args(self.env)
            direct = args[: args.index("--analyze-fresh-pr")]
            for alias in ("v6-run", "v6-pilot-run"):
                for command in (direct, [*args[:-1], str(self.root / "missing")], args):
                    with (
                        self.subTest(alias=alias, event=event, command=command),
                        self.blocked(),
                    ):
                        stream = io.StringIO()
                        with redirect_stdout(stream), redirect_stderr(stream):
                            self.assertEqual(cli.main([alias, *command]), 1)
                        self.assertEqual(
                            stream.getvalue(), "review-sensei: v6_autofix_reserved\n"
                        )

    def test_reserved_route_needs_writable_output_before_dispatch(self):
        handler = Mock(return_value=READY)
        for output in (None, "", str(self.root), str(self.root / "absent" / "file")):
            with self.subTest(output=output), self.blocked(), patch.dict(self.env):
                if output is None:
                    self.env.pop("GITHUB_OUTPUT")
                else:
                    self.env["GITHUB_OUTPUT"] = output
                with self.assertRaisesRegex(
                    ReviewInputError, "autofix_invalid_command"
                ):
                    v6_workflow_event.plan_workflow(autofix_handler=handler)
                handler.assert_not_called()
                self.assertFalse(self.summary.exists())

    def test_comment_limit_preserves_other_event_fields_and_exact_boundary(self):
        for payload in (
            {"comment": {"body": "x" * 65_536}},
            {"comment": {"body": "ok"}, "changes": {"body": {"from": "x" * 65_536}}},
            {
                "pull_request": {"number": 12},
                "changes": {"body": {"from": "x" * 65_537}},
            },
        ):
            self.path.write_text(json.dumps(payload), encoding="utf-8")
            self.assertEqual(v6_workflow_event.read_event_payload(self.path), payload)

    def test_oversized_current_and_previous_comments_stop_before_scanning(self):
        handler = Mock(return_value=READY)
        for previous in (False, True):
            with self.subTest(previous=previous), self.blocked():
                large = "x" * 65_537
                payload = {"comment": {"body": large}}
                if previous:
                    payload = {
                        "comment": {"body": PROPOSE},
                        "changes": {"body": {"from": large}},
                    }
                self.path.write_text(json.dumps(payload), encoding="utf-8")
                with self.assertRaisesRegex(
                    ReviewInputError, "v6_event_unavailable_or_oversized"
                ):
                    v6_workflow_event.plan_workflow(autofix_handler=handler)
                with self.assertRaisesRegex(ReviewInputError, "v6_autofix_reserved"):
                    v6_pilot_runner.run_v6_pilot_cli(pilot_args(self.env))
                handler.assert_not_called()

    def test_pilot_requires_the_bound_readable_actions_comment_before_tokens(self):
        for name in ("issue_comment", "pull_request_review_comment"):
            with self.subTest(name=name), self.blocked():
                self.env["GITHUB_EVENT_NAME"] = name
                args = pilot_args(self.env)
                for file in (self.root / "missing", self.root):
                    self.env["GITHUB_EVENT_PATH"] = str(file)
                    with self.assertRaisesRegex(
                        ReviewInputError, "v6_autofix_reserved"
                    ):
                        v6_pilot_runner.run_v6_pilot_cli([*args[:-1], str(file)])
                del self.env["GITHUB_EVENT_PATH"]
                with self.assertRaisesRegex(
                    ReviewInputError, "v6_actions_context_mismatch"
                ):
                    v6_pilot_runner.run_v6_pilot_cli(args)
                self.env["GITHUB_EVENT_PATH"] = str(self.path)
                with self.assertRaisesRegex(
                    ReviewInputError, "v6_actions_context_mismatch"
                ):
                    v6_pilot_runner.run_v6_pilot_cli(
                        [*args[:-1], str(self.root / "other")]
                    )

    def test_declared_actions_comment_cannot_fall_back_to_direct_pilot(self):
        self.env["HEAD_SHA"] = "a" * 40
        for event in ("issue_comment", "pull_request_review_comment"):
            self.env["EVENT_KIND"] = event
            args = pilot_args(self.env)
            direct = args[: args.index("--analyze-fresh-pr")]
            for name in ("", "pull_request"):
                with self.subTest(event=event, name=name), self.blocked():
                    self.env["GITHUB_EVENT_NAME"] = name
                    for command in (direct, [*args[:-1], str(self.root / "other")]):
                        with self.assertRaisesRegex(
                            ReviewInputError, "v6_actions_context_mismatch"
                        ):
                            v6_pilot_runner.run_v6_pilot_cli(command)
                    with self.assertRaisesRegex(
                        ReviewInputError, "v6_autofix_reserved"
                    ):
                        v6_pilot_runner.run_v6_pilot_cli(args)

        self.env["EVENT_KIND"] = "issue_comment"
        self.env["GITHUB_EVENT_NAME"] = "pull_request"
        self.event["comment"]["body"] = "@reviewsensei verify"
        self.path.write_text(json.dumps(self.event), encoding="utf-8")
        with (
            self.blocked(),
            self.assertRaisesRegex(ReviewInputError, "v6_actions_context_mismatch"),
        ):
            v6_pilot_runner.run_v6_pilot_cli(pilot_args(self.env))

    def test_fixture_must_be_explicit_and_cannot_dispatch_ordinary_review(self):
        enrollment = ["--enrollment", str(self.root)]
        with self.blocked(), patch.object(autofix_hosted, "handle") as handler:
            with self.assertRaisesRegex(ReviewInputError, "autofix_host_unqualified"):
                autofix_hosted.plan_hosted(self.root)
            for flags in (enrollment, ["--fixture"], ["--operator"]):
                with (
                    patch.object(sys, "argv", ["hosted", *flags]),
                    redirect_stderr(io.StringIO()),
                ):
                    with self.assertRaises(SystemExit) as exc:
                        autofix_hosted.main()
                    self.assertEqual(exc.exception.code, 2)
            with (
                patch.object(
                    sys, "argv", ["hosted", "--fixture", "--operator", *enrollment]
                ),
                redirect_stderr(io.StringIO()),
            ):
                with self.assertRaises(SystemExit) as exc:
                    autofix_hosted.main()
                self.assertEqual(exc.exception.code, 2)
            for key in ("GITHUB_EVENT_PATH", "GITHUB_OUTPUT"):
                with patch.dict(self.env):
                    del self.env[key]
                    with self.assertRaisesRegex(
                        ReviewInputError, "autofix_invalid_command"
                    ):
                        autofix_hosted.plan_hosted(self.root, fixture=True)
            self.event["comment"]["body"] = "@reviewsensei review"
            self.path.write_text(json.dumps(self.event), encoding="utf-8")
            with self.assertRaisesRegex(ReviewInputError, "autofix_invalid_command"):
                autofix_hosted.plan_hosted(self.root, fixture=True)
            handler.assert_not_called()

    def test_fixture_only_routes_the_one_observed_comment(self):
        def observe(path):
            payload = v6_workflow_event.read_event_payload(path)
            self.event["comment"]["body"] = "@reviewsensei review"
            path.write_text(json.dumps(self.event), encoding="utf-8")
            return payload

        with (
            self.blocked(),
            patch.object(
                sys, "argv", ["hosted", "--fixture", "--enrollment", str(self.root)]
            ),
            patch.object(
                autofix_hosted, "read_event_payload", side_effect=observe
            ) as reader,
            patch.object(autofix_hosted, "handle", return_value=READY) as handler,
        ):
            self.assertEqual(autofix_hosted.main(), 0)
            reader.assert_called_once_with(self.path)
            handler.assert_called_once()
            self.assertEqual(handler.call_args.args[1].body, PROPOSE)
            self.assertIn("autofix_state=preview_ready", self.output.read_text())

    def test_ambiguous_or_unreadable_event_never_falls_back(self):
        for raw in (
            b"not-json",
            b"[" * 4096,
            b" " * (1024 * 1024 + 1),
            b'{"comment":{"body":"@reviewsensei autofix","body":"@sensei review"}}',
            b'{"comment":{"body":"@reviewsensei autofix"},"comment":{}}',
        ):
            self.path.write_bytes(raw)
            with self.blocked(), self.assertRaises(ReviewInputError):
                v6_workflow_event.plan_workflow()
            with (
                self.blocked(),
                self.assertRaisesRegex(ReviewInputError, "v6_autofix_reserved"),
            ):
                v6_pilot_runner.run_v6_pilot_cli(pilot_args(self.env))

    def test_pilot_requires_a_comment_body_to_exclude_autofix(self):
        for raw in (b"{}", b'{"comment":{"body":false}}'):
            self.path.write_bytes(raw)
            with (
                self.blocked(),
                self.assertRaisesRegex(ReviewInputError, "v6_autofix_reserved"),
            ):
                v6_pilot_runner.run_v6_pilot_cli(pilot_args(self.env))

    def test_installed_entrypoint_refuses_by_default(self):
        env = dict(self.env)
        # A wheel run uses isolated mode outside the checkout. In the normal
        # source suite point the child only at these same two source packages.
        command = [sys.executable]
        packages = [
            Path(module.__file__).resolve().parents[1]
            for module in (review_sensei, review_sensei_github)
        ]
        if all(path.is_relative_to(Path(sys.prefix).resolve()) for path in packages):
            command.append("-I")
        else:
            env["PYTHONPATH"] = os.pathsep.join(map(str, packages))
        for key in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP"):
            if os.environ.get(key):
                env[key] = os.environ[key]
        result = subprocess.run(
            [*command, "-m", "review_sensei_github.v6_workflow_event"],
            env=env,
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual((result.returncode, result.stdout), (0, ""))
        if result.stderr:
            # __init__ re-exports the pilot, which imports the workflow module.
            self.assertRegex(
                result.stderr,
                r"RuntimeWarning: 'review_sensei_github\.v6_workflow_event' found in sys.modules",
            )
        for sensitive in (PRIVATE, str(self.root), PROPOSE, env["GITHUB_ACTOR"]):
            self.assertNotIn(sensitive, result.stderr)
        self.assertIn("enabled=false", self.output.read_text(encoding="utf-8"))
        self.assertIn("disabled", self.summary.read_text(encoding="utf-8"))
        self.assertNotIn(PRIVATE, self.summary.read_text(encoding="utf-8"))
        pilot = subprocess.run(
            [*command, "-m", "review_sensei_github", "v6-pilot-run", *pilot_args(env)],
            env=env,
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(pilot.returncode, 1)
        self.assertEqual(pilot.stdout, "")
        self.assertEqual(pilot.stderr, "review-sensei: v6_autofix_reserved\n")
