"""Offline coverage for the installed caller's read-only and coordinated entry points."""

from __future__ import annotations

import copy
import io
import itertools
import json
import os
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from review_sensei_github.checks import required_check_identity
from review_sensei_github.http import GitHubHttp
from review_sensei_github.v6_coordinator_client import (
    V6CoordinatorClient,
    V6CoordinatorError,
)
from review_sensei_github.v6_credential_matrix import GitHubEventKind
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6FreshAnalysisError,
    V6PlannedBatch,
    _load_trusted_configuration,
    analyze_v6_context,
    compute_trusted_policy_and_config_digests,
    filtered_hosted_environ,
)
from review_sensei_github.v6_pilot_runner import (
    V6PilotRunConfig,
    V6PilotRunner,
    run_v6_pilot,
    run_v6_pilot_cli,
)
from review_sensei_github.v6_recovery_ledger import (
    extract_v6_record_markers,
    format_v6_record_marker,
)
from review_sensei_github.v6_workflow_event import main as run_planner
from review_sensei_github.v6_workflow_event import workflow_plan_digest

from review_sensei.errors import ReviewInputError
from review_sensei.hosted import plan_hosted_execution
from review_sensei.models import ProviderResponse, ReviewComment, ReviewResult
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    HEAD_A,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
    WORKFLOW_SHA,
    _app_meta,
    _make_owner_record,
    _ScriptedTransport,
    _SimulatedCoordinatorStore,
    _SimulatedPRSurface,
)


class ReadOnlyAnalysisTests(unittest.TestCase):
    def test_installed_writes_off_reviews_in_summary_without_a_writer(self):
        head = "a" * 40
        batch = V6PlannedBatch(
            "b0", "@@ -1 +1 @@\n-old\n+new", "b" * 64, 32, ("a.py",), ("h0",), ()
        )
        service = SimpleNamespace(
            review=Mock(
                return_value=ReviewResult(
                    summary="The return value changes",
                    comments=(),
                    provider="fixture",
                    model="fixture",
                    review_status="complete",
                )
            )
        )
        context = V6FreshAnalysisContext(
            owner="octo",
            repo="demo",
            pull_request=5,
            pr_title="Change return",
            base_sha="b" * 40,
            merge_base_sha="b" * 40,
            head_sha=head,
            inventory_sha256="c" * 64,
            inventory=(),
            non_text_changes=(),
            policy_digest="d" * 64,
            configuration_digest="e" * 64,
            max_provider_calls=1,
            planned_batches=(batch,),
            all_expected_hunk_ids=("h0",),
            sub_hunks_by_parent={},
            combined_diff_sha256="f" * 64,
            provider_name="fixture",
            model_name="fixture",
            service=service,
        )
        coordinator = Mock(spec=["status"])
        coordinator.status.return_value = SimpleNamespace(
            state="IDLE", slot_key="fixture"
        )
        workflow = Mock(
            spec=["request"],
            request=Mock(side_effect=AssertionError("unexpected transport")),
        )
        factory = Mock(side_effect=AssertionError("no writer credential"))
        runner = V6PilotRunner(
            coordinator=coordinator,
            workflow_token_transport=workflow,
            app_transport_factory=factory,
        )
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp)
            (policy / ".reviewsensei.yml").write_text(
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: false\n  automatic_reviews: true\n"
            )
            summary = []
            verify = Mock()
            config = V6PilotRunConfig(
                owner="octo",
                repo="demo",
                repository_id=1,
                pull_request=5,
                head_sha=head,
                operation_id="op",
                analyze_fresh_pr=True,
                policy_root=policy,
                fresh_analysis_context_loader=lambda: context,
                pre_publish_head_verifier=verify,
                step_summary_sink=summary.append,
            )
            outcome = runner.run(config)
            self.assertEqual(outcome.status, "analyzed")
            self.assertEqual(outcome.model_calls_started, 1)
            self.assertIn("The return value changes", "".join(summary))
            self.assertEqual(
                coordinator.status.call_args.kwargs["analysis_head_sha"], head
            )
            factory.assert_not_called()
            workflow.request.assert_not_called()
            self.assertEqual(verify.call_count, 2)
            (policy / ".reviewsensei.yml").write_text(
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: false\n  automatic_reviews: false\n"
            )
            self.assertEqual(
                runner.run(config).diagnostic, "v6_policy_automatic_reviews_disabled"
            )
            self.assertEqual(
                runner.run(
                    replace(config, event=GitHubEventKind.WORKFLOW_DISPATCH)
                ).status,
                "analyzed",
            )
            self.assertEqual(service.review.call_count, 2)
            coordinator.status.return_value.state = "HOLD"
            self.assertEqual(
                runner.run(
                    replace(config, event=GitHubEventKind.WORKFLOW_DISPATCH)
                ).status,
                "hold",
            )
            self.assertEqual(service.review.call_count, 2)


class InstalledWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.sandbox = ExitStack()
        self.addCleanup(self.sandbox.close)
        self.tmp = Path(self.sandbox.enter_context(tempfile.TemporaryDirectory()))
        self.slug = f"{OWNER}/{REPO}"
        self.repo = {
            "full_name": self.slug,
            "id": REPO_ID,
            "fork": False,
            "default_branch": "main",
        }
        self.pull = {
            "state": "open",
            "number": PR_NUMBER,
            "draft": False,
            "title": "Change return",
            "base": {"repo": self.repo, "sha": "b" * 40, "ref": "main"},
            "head": {"repo": self.repo, "sha": HEAD_A, "ref": "feature"},
        }
        self.actor = {"type": "User", "id": 42, "login": "maintainer"}
        self.source = {
            "id": 18,
            "updated_at": "2026-01-02T04:00:00Z",
            "created_at": "2026-01-02T04:00:00Z",
            "body": "@reviewsensei explain this return",
            "user": self.actor,
            "author_association": "MEMBER",
            "performed_via_github_app": None,
            "issue_url": f"https://api.github.com/repos/{self.slug}/issues/{PR_NUMBER}",
            "pull_request_url": f"https://api.github.com/repos/{self.slug}/pulls/{PR_NUMBER}",
            "diff_hunk": "@@ -1 +1 @@\n-old\n+new",
            "path": "file.py",
            "in_reply_to_id": 17,
        }
        self.root = {
            **self.source,
            "id": 17,
            "body": "What changed here?",
            "in_reply_to_id": None,
        }
        self.http = GitHubHttp(opener=Mock(side_effect=AssertionError("network")))
        self.http.request = Mock(side_effect=self.get)
        self.http.paginate = Mock(side_effect=self.paginate)
        self.pr = _SimulatedPRSurface()
        self.now = 1_764_200_000.0
        self.store = _SimulatedCoordinatorStore(clock=lambda: self.now, pr=self.pr)
        self.coordinator = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "fixture",
            opener=self.store.opener,
            clock=lambda: self.now,
        )
        self.writes = []
        self.lose_reply = False
        self.alter_reply = False
        self.inline_reply_overrides = {}
        self.inline_readback_overrides = {}
        self.provider = SimpleNamespace(
            name="fixture",
            model="fixture",
            complete=Mock(
                return_value=ProviderResponse(
                    text='{"body":"It returns the updated value.","resolve":false}',
                    provider="fixture",
                )
            ),
        )
        self.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_workflow_event.workflow_reader",
                return_value=self.http,
            )
        )
        self.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_pilot_runner.V6CoordinatorClient",
                return_value=self.coordinator,
            )
        )
        self.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_pilot_runner.run_v6_pilot",
                side_effect=lambda cfg, **kw: run_v6_pilot(
                    cfg,
                    coordinator=self.coordinator,
                    workflow_token_transport=_ScriptedTransport(self.pr.handle_wf),
                    app_transport_factory=lambda _: _ScriptedTransport(self.app),
                    clock=lambda: self.now,
                ),
            )
        )
        self.registry = self.sandbox.enter_context(
            patch("review_sensei_github.v6_workflow_event.default_registry")
        )
        self.registry.return_value.create.return_value = self.provider
        self.sandbox.enter_context(
            patch.dict(
                os.environ,
                {
                    "GITHUB_TOKEN": "fixture",
                    "GITHUB_ACTOR": "maintainer",
                    "GITHUB_TRIGGERING_ACTOR": "maintainer",
                    "GITHUB_ACTOR_ID": "42",
                    "GITHUB_REPOSITORY": self.slug,
                    "GITHUB_REPOSITORY_ID": str(REPO_ID),
                    "GITHUB_RUN_ID": "5002",
                    "GITHUB_RUN_ATTEMPT": "1",
                    "GITHUB_API_URL": "https://api.github.com",
                },
                clear=True,
            )
        )
        (self.tmp / ".reviewsensei.yml").write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: true\n",
            encoding="utf-8",
        )

    def get(self, method, path, *, token):
        self.assertEqual(method, "GET")
        self.assertEqual(token, "fixture")
        if path.endswith(f"/pulls/{PR_NUMBER}"):
            return 200, self.pull
        if path.endswith("/collaborators/maintainer/permission"):
            return 200, {"permission": "write", "user": self.actor}
        if path.endswith("/comments/18"):
            return (200, self.source) if self.source is not None else (404, None)
        if path.endswith("/comments/17"):
            return 200, self.root
        if "/contents/" in path:
            return 404, None
        self.fail(path)

    def paginate(self, *, path, token, **kwargs):
        if path.endswith("/files"):
            return [{"filename": "file.py", "patch": "@@ -1 +1 @@\n-old\n+new"}]
        if path.endswith("/comments"):
            return [self.root, self.source]
        self.fail(path)

    def app(self, call):
        path, method, data = call["path"], call["method"], call.get("body") or {}
        if method == "GET" and path.endswith("/pulls/comments/800"):
            return 200, {}, self.pr.review_comments[0] | self.inline_readback_overrides
        if (
            method == "POST"
            and not path.endswith("/reviews")
            and "<!-- reviewsensei:v6:effect " in data.get("body", "")
        ):
            self.assertEqual(set(data), {"body"})
            self.writes.append(path)
            if path.endswith("/comments/17/replies"):
                row = {
                    **_app_meta(),
                    "id": 800,
                    "in_reply_to_id": 17,
                    "body": data["body"],
                    "commit_id": "c" * 40,
                    "pull_request_url": self.source["pull_request_url"],
                    **self.inline_reply_overrides,
                }
                self.pr.review_comments.append(row)
            else:
                self.assertEqual(
                    path, f"/repos/{self.slug}/issues/{PR_NUMBER}/comments"
                )
                row = self.pr.add_comment(data["body"])
            if self.alter_reply:
                row["body"] = "changed\n" + row["body"]
            if self.lose_reply:
                raise TimeoutError("lost fixture response")
            return 201, {}, row
        return self.pr.handle_app(call)

    def event(self, kind):
        event = {"repository": self.repo, "sender": self.actor}
        if kind == "workflow_dispatch":
            event["inputs"] = {
                "operation": "review",
                "pull_request_number": str(PR_NUMBER),
                "review_remaining": "false",
            }
        elif kind == "issue_comment":
            event.update(
                action="created",
                comment=self.source,
                issue={"number": PR_NUMBER, "pull_request": {}},
            )
        elif kind == "pull_request_review_comment":
            event.update(action="created", comment=self.source, pull_request=self.pull)
        else:
            event.update(action="opened", pull_request=self.pull)
        return copy.deepcopy(event)

    def invoke(
        self,
        kind,
        payload=None,
        *,
        plan=False,
        extra_args=(),
        env_overrides=None,
    ):
        path = self.tmp / "event.json"
        path.write_text(
            json.dumps(payload if payload is not None else self.event(kind)),
            encoding="utf-8",
        )
        ref = (
            f"refs/pull/{PR_NUMBER}/merge"
            if kind in {"pull_request", "pull_request_review_comment"}
            else "refs/heads/main"
        )
        head = HEAD_A if ref.endswith("/merge") else ""
        env = {
            "GITHUB_EVENT_NAME": kind,
            "GITHUB_EVENT_PATH": str(path),
            "GITHUB_REF": ref,
            "GITHUB_OUTPUT": str(self.tmp / "output"),
            "EVENT_KIND": kind,
            "PULL_REQUEST": str(PR_NUMBER),
            "HEAD_SHA": head,
            "REPOSITORY": self.slug,
            "REPOSITORY_ID": str(REPO_ID),
            "POLICY_ROOT": str(self.tmp),
        }
        if env_overrides:
            env.update(env_overrides)
        with patch.dict(os.environ, env), redirect_stdout(io.StringIO()):
            if plan:
                run_planner()
                return (self.tmp / "output").read_text(encoding="utf-8")
            run_v6_pilot_cli(
                [
                    "--repository",
                    self.slug,
                    "--repository-id",
                    str(REPO_ID),
                    "--pull-request",
                    str(PR_NUMBER),
                    "--workflow-sha",
                    WORKFLOW_SHA,
                    "--event",
                    kind,
                    "--head-sha",
                    head,
                    "--analyze-fresh-pr",
                    "--workflow-event-path",
                    str(path),
                    "--policy-root",
                    str(self.tmp),
                    "--outcome",
                    str(self.tmp / "result.json"),
                    "--step-summary-path",
                    str(self.tmp / "summary"),
                    *extra_args,
                ]
            )
        return json.loads((self.tmp / "result.json").read_text(encoding="utf-8"))

    def check_mention(self, kind):
        result = self.invoke(kind)
        self.assertEqual(result["status"], "completed", result)
        self.assertEqual(result["coordinator_state"], "IDLE")
        self.assertTrue(result["lease_released"])
        self.assertEqual(result["model_calls_started"], 1)
        self.assertEqual(len(self.writes), 1)
        self.assertFalse(self.pr.reviews)
        self.assertEqual(self.provider.complete.call_count, 1)
        self.assertIn(
            "explain this return", self.provider.complete.call_args.args[0].prompt
        )
        schemas = [
            r.schema
            for row in self.pr.comments
            for r in extract_v6_record_markers(row["body"], strict=True)
        ]
        self.assertEqual(
            [s.split(":")[2] for s in schemas],
            ["owner", "unresolved", "intent", "receipt"],
        )
        rerun = self.invoke(kind)
        self.assertEqual(rerun["status"], "completed", rerun)
        self.assertEqual(rerun["model_calls_started"], 0)
        self.assertEqual(len(self.writes), 1)
        self.assertEqual(self.provider.complete.call_count, 1)

    def test_manual_review_and_explicit_rescan_each_have_one_writer(self):
        self.pr.native_review_diff = (
            "diff --git a/file.py b/file.py\n--- a/file.py\n+++ b/file.py\n"
            "@@ -1 +1 @@\n-old\n+new\n"
        )
        anchored = ReviewComment(
            "file.py",
            1,
            "Cover the changed return.",
            severity="medium",
            category="tests",
            fix_effort="small",
        )
        file_finding = replace(
            anchored, line=None, side="FILE", body="Cover the file's return contract."
        )
        batch = V6PlannedBatch(
            "batch-000",
            "@@ -1 +1 @@\n-old\n+new",
            "b" * 64,
            32,
            ("file.py",),
            ("h0",),
            ("h0",),
        )
        service = SimpleNamespace(
            review=Mock(
                return_value=ReviewResult(
                    summary="Check this return",
                    comments=(anchored, file_finding),
                    provider="fixture",
                    model="fixture",
                    review_status="complete",
                )
            )
        )
        policy, configuration = compute_trusted_policy_and_config_digests(
            _load_trusted_configuration(self.tmp), environ=filtered_hosted_environ()
        )
        context = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            pr_title="Change",
            base_sha="b" * 40,
            merge_base_sha="b" * 40,
            head_sha=HEAD_A,
            inventory_sha256="c" * 64,
            inventory=(
                {
                    "path": "file.py",
                    "status": "modified",
                    "disposition": "text",
                    "hunk_ids": ["h0"],
                },
            ),
            non_text_changes=(),
            policy_digest=policy,
            configuration_digest=configuration,
            max_provider_calls=2,
            planned_batches=(batch,),
            all_expected_hunk_ids=("h0",),
            sub_hunks_by_parent={},
            combined_diff_sha256="f" * 64,
            provider_name="fixture",
            model_name="fixture",
            service=service,
        )
        with patch(
            "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
            return_value=context,
        ):
            for kind in ("workflow_dispatch", "issue_comment"):
                with (
                    self.subTest(kind=kind),
                    patch.dict(self.source, {"body": "@sensei rescan"}),
                    patch.object(self, "app", wraps=self.app) as app,
                ):
                    before = len(self.pr.reviews)
                    result = self.invoke(kind)
                    self.assertEqual(result["status"], "completed", result)
                    self.assertEqual(result["coordinator_state"], "IDLE")
                    self.assertEqual(self.invoke(kind)["model_calls_started"], 0)
                    self.assertEqual(len(self.pr.reviews), before + 1)
                    (native,) = [
                        call.args[0]["body"]
                        for call in app.call_args_list
                        if call.args[0]["method"] == "POST"
                        and call.args[0]["path"].endswith("/reviews")
                    ]
                    self.assertIn(
                        "**file.py**\n\n[ℹ️ optional] [🟡 severity: medium] "
                        "[🧪 lens: Tests] [🔹 effort: small]\n\n"
                        "Cover the file's return contract.",
                        native["body"],
                    )
                    (inline,) = native["comments"]
                    self.assertEqual(
                        (inline["path"], inline["line"], inline["side"]),
                        ("file.py", 1, "RIGHT"),
                    )
                    self.assertEqual(
                        inline["body"].partition("\n\n<!-- reviewsensei:")[0],
                        "ℹ️ **Optional finding** · 🟡 medium severity · 🧪 lens: Tests "
                        "· 🔹 effort: small\n\n**Cover the changed return.**",
                    )
        self.assertEqual(service.review.call_count, 2)

        # A repository can require a context from one specific GitHub App.
        # Exercise the check runs left by the actual review above as well as
        # a successful same-name Actions job and a stale ReviewSensei check.
        context = required_check_identity(app_slug="reviewsensei[bot]")["name"]
        required = {"context": "ReviewSensei", "app_id": APP_ID}
        expected = (required["context"], required["app_id"], HEAD_A, "success")

        def identities(runs):
            return {
                (
                    r.get("name"),
                    r.get("app", {}).get("id"),
                    r.get("head_sha"),
                    r.get("conclusion"),
                )
                for r in runs
            }

        self.assertIn(expected, identities(self.pr.check_runs))
        good = {
            "name": context,
            "app": {"id": APP_ID},
            "head_sha": HEAD_A,
            "conclusion": "success",
        }
        self.assertIn(expected, identities([good]))
        self.assertNotIn(
            expected,
            identities(
                [
                    {**good, "app": {"id": APP_ID + 1}},
                    {**good, "head_sha": "9" * 40},
                    {**good, "name": "ReviewSensei / review"},
                    {**good, "conclusion": "failure"},
                ]
            ),
        )

    def test_manual_rescan_requires_current_maintainer_on_original_event(self):
        payload = self.event("workflow_dispatch")
        with (
            patch.dict(os.environ, {"GITHUB_TRIGGERING_ACTOR": "someone-else"}),
            self.assertRaisesRegex(ReviewInputError, "actor_invalid"),
        ):
            self.invoke("workflow_dispatch", payload)
        self.http.request.side_effect = lambda method, path, **kwargs: (
            (200, {"permission": "read", "user": self.actor})
            if path.endswith("/permission")
            else self.get(method, path, **kwargs)
        )
        with self.assertRaisesRegex(ReviewInputError, "permission_unverified"):
            self.invoke("workflow_dispatch", payload)
        self.assertEqual(self.pr.comments, [])

    def test_read_only_push_identifies_failed_preparation_stage_without_payload(self):
        (self.tmp / ".reviewsensei.yml").write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: false\n  automatic_reviews: true\n",
            encoding="utf-8",
        )
        bind_providers = self.sandbox.enter_context(
            patch("review_sensei_github.v6_fresh_analysis.bind_stage_providers")
        )
        handle_wf = self.pr.handle_wf
        private_detail = "synthetic private input"
        cases = (
            ("pr_metadata", "v6_read_only_analysis_failed:pr_metadata"),
            ("merge_base", "v6_read_only_analysis_failed:merge_base"),
            ("diff_inventory", "v6_read_only_analysis_failed:diff_inventory"),
            ("tree_forbidden", "v6_diff_inventory_incomplete"),
        )
        for stage, diagnostic in cases:
            with self.subTest(stage=stage):

                def read(call, *, failed_stage=stage):
                    if failed_stage == "pr_metadata":
                        self.assertTrue(call["path"].endswith(f"/pulls/{PR_NUMBER}"))
                        return 403, {}, {"message": private_detail}
                    if "/compare/" in call["path"]:
                        if failed_stage == "merge_base":
                            raise ReviewInputError(private_detail)
                        return 200, {}, {"merge_base_commit": {"sha": self.pr.base_sha}}
                    if "/git/trees/" in call["path"]:
                        if failed_stage == "tree_forbidden":
                            return 403, {}, {"message": private_detail}
                        raise ReviewInputError(private_detail)
                    return handle_wf(call)

                with patch.object(self.pr, "handle_wf", side_effect=read):
                    result = self.invoke("pull_request")
                self.assertEqual(result["status"], "hold")
                self.assertEqual(result["diagnostic"], diagnostic)
                self.assertEqual(result["model_calls_started"], 0)
                self.assertEqual(result["operation_model_calls_total"], 0)
                summary = (self.tmp / "summary").read_text(encoding="utf-8")
                self.assertIn(diagnostic, summary)
                self.assertNotIn(private_detail, summary + json.dumps(result))
        bind_providers.assert_not_called()
        self.assertEqual(self.pr.comments, [])
        self.assertEqual(self.pr.reviews, [])
        self.assertEqual(
            {route for route, _ in self.store.calls}, {"/github/v6/lease/status"}
        )

    def _hold_previous_writer(self):
        self.store.state = "HOLD"
        self.store.last_reason_code = "v6_lease_hold"
        self.store.generation = self.store.lease_epoch = 1
        self.store.owner_head_sha = "d" * 40
        owner = _make_owner_record(
            slot_key=self.store.slot_key, pr_head_sha=self.store.owner_head_sha
        )
        prior = self.pr.add_comment(format_v6_record_marker(owner))
        self.store.owner_comment_id = prior["id"]
        return prior

    def test_held_writer_reports_inconclusive_event_verification_on_push(self):
        prior = self._hold_previous_writer()
        private_detail = "synthetic unavailable event data"

        def read(method, path, *, token):
            if self.store.calls and path.endswith(f"/pulls/{PR_NUMBER}"):
                raise ReviewInputError(private_detail)
            return self.get(method, path, token=token)

        payload = self.event("pull_request")
        payload["action"] = "synchronize"
        with patch.object(self.http, "request", side_effect=read):
            result = self.invoke("pull_request", payload)
        diagnostic = "v6_read_only_analysis_failed:event_verification"
        self.assertEqual(result["status"], "hold")
        self.assertEqual(result["diagnostic"], diagnostic)
        self.assertEqual(result["coordinator_state"], "HOLD")
        self.assertEqual(result["model_calls_started"], 0)
        self.assertEqual(result["operation_model_calls_total"], 0)
        summary = (self.tmp / "summary").read_text(encoding="utf-8")
        self.assertIn(diagnostic, summary)
        self.assertNotIn(private_detail, summary + json.dumps(result))
        self.assertEqual(self.pr.comments, [prior])
        self.assertEqual(self.pr.reviews, [])
        self.assertEqual(
            [route for route, _ in self.store.calls], ["/github/v6/lease/status"]
        )

    def test_push_reports_reservation_failure_after_preparation(self):
        prior = self._hold_previous_writer()
        private_detail = "synthetic reservation detail"

        def prepare(*, on_stage, **_kwargs):
            on_stage("batch_planning")
            return object()

        event = self.event("pull_request")
        event["action"] = "synchronize"
        with (
            patch(
                "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
                side_effect=prepare,
            ) as prepare_context,
            patch.object(
                self.coordinator,
                "claim_read_only_analysis",
                side_effect=V6CoordinatorError(private_detail),
            ) as claim,
        ):
            result = self.invoke("pull_request", event)
        prepare_context.assert_called_once()
        claim.assert_called_once()
        diagnostic = "v6_read_only_analysis_failed:analysis_reservation"
        self.assertEqual(result["diagnostic"], diagnostic)
        self.assertEqual(
            (result["status"], result["coordinator_state"]), ("hold", "HOLD")
        )
        self.assertEqual(result["model_calls_started"], 0)
        self.assertEqual(result["operation_model_calls_total"], 0)
        summary = (self.tmp / "summary").read_text(encoding="utf-8")
        self.assertIn(diagnostic, summary)
        self.assertNotIn(private_detail, summary + json.dumps(result))
        self.assertEqual(self.pr.comments, [prior])
        self.assertEqual(self.pr.reviews, [])

    def test_same_head_rescan_can_analyze_when_write_reconciliation_fails(self):
        self.store.state = "RECONCILING"
        self.store.generation = self.store.lease_epoch = 4
        self.store.owner_head_sha = HEAD_A
        self.store.token_cleared = True
        prior = self.pr.add_comment(
            format_v6_record_marker(
                _make_owner_record(
                    slot_key=self.store.slot_key,
                    generation=3,
                    lease_epoch=3,
                    pr_head_sha=HEAD_A,
                )
            )
        )
        self.source.update(
            body=f"@reviewsensei rescan commit {HEAD_A}", author_association="OWNER"
        )
        service = SimpleNamespace(
            review=Mock(
                return_value=ReviewResult(
                    summary="Fresh diff only.",
                    comments=(),
                    provider="fixture",
                    model="fixture",
                    review_status="complete",
                )
            )
        )
        batch = V6PlannedBatch(
            "batch-000",
            "@@ -1 +1 @@\n-old\n+new",
            "b" * 64,
            32,
            ("file.py",),
            ("h0",),
            ("h0",),
        )
        context = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            pr_title="Change",
            base_sha="b" * 40,
            merge_base_sha="b" * 40,
            head_sha=HEAD_A,
            inventory_sha256="c" * 64,
            inventory=(),
            non_text_changes=(),
            policy_digest="d" * 64,
            configuration_digest="e" * 64,
            max_provider_calls=2,
            planned_batches=(batch,),
            all_expected_hunk_ids=("h0",),
            sub_hunks_by_parent={},
            combined_diff_sha256="f" * 64,
            provider_name="fixture",
            model_name="fixture",
            service=service,
        )
        with (
            patch.object(
                self.coordinator,
                "complete_reconcile",
                side_effect=V6CoordinatorError(
                    "fixture cannot establish old write receipt",
                    diagnostic="v6_lease_reconciliation_evidence_invalid",
                ),
            ) as reconcile,
            patch(
                "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
                return_value=context,
            ) as prepare,
        ):
            result = self.invoke("issue_comment")
            reconcile.assert_called_once()
            self.assertTrue(prepare.called, result)
            self.assertIs(prepare.call_args.kwargs["include_prior_findings"], False)
            service.review.assert_called_once()
            self.assertEqual(result["status"], "hold")
            self.assertEqual(
                result["diagnostic"], "v6_lease_reconciliation_evidence_invalid"
            )
            self.assertEqual(result["model_calls_started"], 1)
            self.assertEqual(result["analyzed_head_sha"], HEAD_A)
            self.assertIn(
                "Fresh diff only.",
                (self.tmp / "summary").read_text(encoding="utf-8"),
            )
            retry = self.invoke("issue_comment")
            self.assertEqual(retry["diagnostic"], "v6_head_analysis_already_started")
            service.review.assert_called_once()
        claims = [
            p for route, p in self.store.calls if route.endswith("/analysis/claim")
        ]
        self.assertEqual(len(claims), 2)
        self.assertTrue(
            all(p["rescan_comment_id"] == self.source["id"] for p in claims)
        )
        self.assertNotIn(
            "/github/v6/lease/acquire", [route for route, _ in self.store.calls]
        )
        self.assertFalse(self.writes)
        self.assertFalse(self.pr.reviews)
        self.assertEqual(self.pr.comments, [prior])
        self.assertEqual(self.store.state, "RECONCILING")

        # The second batch must not get a new wall-clock window.
        two_batches = replace(
            context,
            review_deadline_seconds=1,
            planned_batches=(batch, replace(batch, batch_id="batch-001")),
        )
        with (
            patch(
                "review_sensei_github.v6_fresh_analysis.time.time",
                side_effect=[100, 100, 101],
            ),
            patch(
                "review_sensei_github.v6_fresh_analysis.execute_v6_batch",
                return_value=(service.review.return_value, 1),
            ) as dispatch,
            self.assertRaises(V6FreshAnalysisError) as expired,
        ):
            analyze_v6_context(two_batches, enforce_whole_review_deadline=True)
        self.assertEqual(expired.exception.diagnostic, "deadline_exceeded")
        self.assertEqual(expired.exception.provider_calls, 1)
        self.assertEqual(dispatch.call_count, 1)
        self.assertEqual(dispatch.call_args.kwargs["outer_deadline_ms"], 101000)

        # A slow final batch must not start deferred calls or report success
        # after the absolute deadline, even if it returned a valid result.
        with (
            patch(
                "review_sensei_github.v6_fresh_analysis.time.time",
                side_effect=[100, 100, 101],
            ),
            patch(
                "review_sensei_github.v6_fresh_analysis.execute_v6_batch",
                return_value=(service.review.return_value, 1),
            ),
            patch(
                "review_sensei_github.v6_fresh_analysis.run_deferred_decision_pass"
            ) as deferred,
            self.assertRaises(V6FreshAnalysisError) as expired,
        ):
            analyze_v6_context(
                replace(two_batches, planned_batches=(batch,)),
                enforce_whole_review_deadline=True,
            )
        self.assertEqual(expired.exception.diagnostic, "deadline_exceeded")
        self.assertEqual(expired.exception.provider_calls, 1)
        deferred.assert_not_called()

    def test_writes_off_and_mentions_off_for_actual_comment_events(self):
        config = self.tmp / ".reviewsensei.yml"
        config.write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: false\n",
            encoding="utf-8",
        )
        status = SimpleNamespace(state="IDLE", slot_key="fixture")
        with (
            patch.object(self.coordinator, "status", return_value=status) as check,
            patch.object(
                self.coordinator, "acquire", side_effect=AssertionError("no lease")
            ),
        ):
            for event in ("issue_comment", "pull_request_review_comment"):
                result = self.invoke(event)
                self.assertEqual(result["status"], "analyzed", result)
                self.assertEqual(result["model_calls_started"], 1)
                self.assertEqual(check.call_args.kwargs["analysis_head_sha"], HEAD_A)
                self.assertEqual(self.pr.comments, [])
            self.assertIn(
                "updated value", (self.tmp / "summary").read_text(encoding="utf-8")
            )
            config.write_text(
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: true\n  mentions: false\n",
                encoding="utf-8",
            )
            self.assertEqual(
                self.invoke("issue_comment")["diagnostic"],
                "v6_policy_mentions_disabled",
            )
            self.assertEqual(self.provider.complete.call_count, 2)

    def test_verify_planner_accepts_direct_and_app_attributed_user_maintainer(self):
        self.source.update(body="@reviewsensei verify", author_association="OWNER")
        output = self.tmp / "output"
        app = {"id": 7, "slug": "fixture-app"}
        for kind in ("issue_comment", "pull_request_review_comment"):
            for case, payload_app, source_app in (
                ("direct-absent", ..., None),
                ("direct-none", None, None),
                ("source-only-app", None, app),
                ("payload-only-app", app, None),
                ("both-app", app, app),
            ):
                with self.subTest(kind=kind, case=case):
                    payload = self.event(kind)
                    if payload_app is ...:
                        payload["comment"].pop("performed_via_github_app", None)
                    else:
                        payload["comment"]["performed_via_github_app"] = payload_app
                    with patch.dict(
                        self.source,
                        {"performed_via_github_app": source_app},
                    ):
                        self.assertIn(
                            "enabled=true\n", self.invoke(kind, payload, plan=True)
                        )
                    output.unlink()
        self.registry.return_value.create.assert_not_called()
        self.assertEqual(self.writes, [])

    def test_verify_planner_keeps_unauthorized_and_tampered_sources_denied(self):
        self.source["body"] = "@reviewsensei verify"
        payload = self.event("issue_comment")
        app = {"id": 7}
        unauthorized = "v6_mention_skipped_unauthorized"
        for fields, reason in (
            (
                {
                    "user": {**self.actor, "type": "Bot"},
                    "performed_via_github_app": app,
                },
                unauthorized,
            ),
            (
                {"user": {**self.actor, "id": 43}, "performed_via_github_app": app},
                unauthorized,
            ),
            (
                {"author_association": "NONE", "performed_via_github_app": app},
                unauthorized,
            ),
            (
                {"body": "edited", "performed_via_github_app": app},
                "v6_mention_skipped_edited_source",
            ),
            (
                {"id": 999, "performed_via_github_app": app},
                "v6_mention_binding_invalid",
            ),
        ):
            with self.subTest(fields=fields), patch.dict(self.source, fields):
                with self.assertRaises(ReviewInputError) as failure:
                    self.invoke("issue_comment", payload, plan=True)
                self.assertEqual(failure.exception.diagnostic, reason)

        bot_payload = self.event("issue_comment")
        bot_payload["sender"] = {**self.actor, "type": "Bot"}
        bot_payload["comment"]["user"] = {**self.actor, "type": "Bot"}
        bot_payload["comment"]["performed_via_github_app"] = app
        with self.assertRaises(ReviewInputError) as failure:
            self.invoke("issue_comment", bot_payload, plan=True)
        self.assertEqual(failure.exception.diagnostic, "v6_mention_unauthorized")
        self.assertFalse((self.tmp / "output").exists())
        self.registry.return_value.create.assert_not_called()
        self.assertEqual(self.writes, [])

    def test_top_level_mention_and_replay(self):
        self.check_mention("issue_comment")
        self.assertEqual(self.pr.reactions, [])
        self.assertEqual(
            [(m, r, c) for m, r, c, _ in self.pr.reaction_log[:2]],
            [("POST", "issues", 18), ("DELETE", "issues", 18)],
        )

    def test_inline_reply_to_root_reconciles_lost_response_and_replay(self):
        self.lose_reply = True
        self.inline_reply_overrides = {"performed_via_github_app": None}
        self.check_mention("pull_request_review_comment")
        self.assertTrue(self.writes[0].endswith("/comments/17/replies"))
        self.assertEqual(self.pr.reactions, [])
        self.assertEqual(
            [(m, r, c) for m, r, c, _ in self.pr.reaction_log[:2]],
            [("POST", "pulls", 18), ("DELETE", "pulls", 18)],
        )

    def test_inline_reply_without_app_metadata_completes_and_replays(self):
        self.inline_reply_overrides = {"performed_via_github_app": None}
        self.check_mention("pull_request_review_comment")

    def test_inline_reply_without_bound_writer_stays_on_hold(self):
        self.inline_reply_overrides = {"performed_via_github_app": None}
        original = self.app

        def without_intent_bot_binding(call):
            response = original(call)
            status, _, row = response
            if (
                status == 201
                and isinstance(row, dict)
                and any(
                    ":intent:" in record.schema
                    for record in extract_v6_record_markers(row.get("body", ""))
                )
            ):
                # Keep App authentication intact but remove the metadata
                # needed to bind the exact intent to the GitHub bot account.
                row["performed_via_github_app"] = {"id": APP_ID}
            return response

        with patch.object(self, "app", side_effect=without_intent_bot_binding):
            result = self.invoke("pull_request_review_comment")
        self.assertEqual(result["blocker"], "lost_write_outcome_unverified", result)
        self.assertEqual(len(self.writes), 1)

    def test_inline_reply_list_match_requires_exact_broker_readback(self):
        self.lose_reply = True
        self.inline_reply_overrides = {"performed_via_github_app": None}
        self.inline_readback_overrides = {"in_reply_to_id": 42}
        result = self.invoke("pull_request_review_comment")
        self.assertEqual(result["blocker"], "lost_write_outcome_unverified", result)
        self.assertEqual(len(self.writes), 1)

    def test_inline_reply_with_wrong_provenance_holds_without_resend(self):
        for overrides in (
            {"user": {**_app_meta()["user"], "id": 42}},
            {"performed_via_github_app": {"id": 42}},
            {"in_reply_to_id": 42},
            {"pull_request_url": f"https://api.github.com/repos/{self.slug}/pulls/42"},
        ):
            with self.subTest(overrides=overrides):
                self._reset_pr_surface()
                self.writes.clear()
                self.inline_reply_overrides = {
                    "performed_via_github_app": None,
                    **overrides,
                }
                result = self.invoke("pull_request_review_comment")
                self.assertEqual(result["status"], "hold", result)
                self.assertEqual(len(self.writes), 1)
                self.assertFalse(
                    any(
                        ":receipt:" in record.schema
                        for row in self.pr.comments
                        for record in extract_v6_record_markers(
                            row["body"], strict=True
                        )
                    )
                )

    def test_mention_reaction_failures_never_block_or_hold_reply(self):
        for failure_mode in ("post_403", "post_500", "post_bad_body", "delete_500"):
            with self.subTest(failure_mode=failure_mode):
                self._reset_pr_surface()
                self.provider.complete.reset_mock()
                original_app = self.app

                def failing_app(call, _mode=failure_mode, _orig=original_app):
                    path = call["path"]
                    method = call["method"]
                    if path.endswith("/reactions") and method == "POST":
                        if _mode == "post_403":
                            return 403, {}, {"message": "Resource not accessible"}
                        if _mode == "post_500":
                            return 500, {}, {"message": "Internal Server Error"}
                        if _mode == "post_bad_body":
                            return 201, {}, {"id": "not-an-int"}
                    if (
                        "/reactions/" in path
                        and method == "DELETE"
                        and _mode == "delete_500"
                    ):
                        return 500, {}, {"message": "Internal Server Error"}
                    return _orig(call)

                with patch.object(self, "app", side_effect=failing_app):
                    result = self.invoke("issue_comment")
                self.assertEqual(result["status"], "completed", result)
                self.assertEqual(result["coordinator_state"], "IDLE")
                self.assertTrue(result["lease_released"])
                self.assertEqual(len(self.writes), 1)

    def test_plan_workflow_enforces_operation_entry_mentions_rescan_and_artifacts(self):
        config_path = self.tmp / ".reviewsensei.yml"
        output_path = self.tmp / "output"

        # 1. Default artifacts=none and enabled=true for reply.
        output_path.unlink(missing_ok=True)
        out = self.invoke("issue_comment", plan=True)
        self.assertIn("enabled=true\n", out)
        self.assertIn("artifacts=none\n", out)

        # 2. artifacts=diagnostics emitted cleanly.
        config_path.write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: true\n  artifacts: diagnostics\n",
            encoding="utf-8",
        )
        output_path.unlink(missing_ok=True)
        out = self.invoke("issue_comment", plan=True)
        self.assertIn("enabled=true\n", out)
        self.assertIn("artifacts=diagnostics\n", out)

        # 3. mentions=false disables reply events, but NOT explicit @sensei rescan.
        config_path.write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: true\n  mentions: false\n",
            encoding="utf-8",
        )
        for kind in ("issue_comment", "pull_request_review_comment"):
            output_path.unlink(missing_ok=True)
            out = self.invoke(kind, plan=True)
            self.assertIn("enabled=false\n", out)

        with patch.dict(self.source, {"body": "@sensei rescan"}):
            output_path.unlink(missing_ok=True)
            out = self.invoke("issue_comment", plan=True)
            self.assertIn("enabled=true\n", out)

        # 4. operation_entry=disabled sets enabled=false across all event routes.
        config_path.write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  operation_entry: disabled\n  writes: true\n  mentions: true\n  automatic_reviews: true\n",
            encoding="utf-8",
        )
        for kind in (
            "pull_request",
            "workflow_dispatch",
            "issue_comment",
            "pull_request_review_comment",
        ):
            output_path.unlink(missing_ok=True)
            out = self.invoke(kind, plan=True)
            self.assertIn("enabled=false\n", out)
        with patch.dict(self.source, {"body": "@sensei rescan"}):
            output_path.unlink(missing_ok=True)
            out = self.invoke("issue_comment", plan=True)
            self.assertIn("enabled=false\n", out)

    def test_runner_allows_explicit_rescan_when_mentions_false_and_skips_operation_entry_disabled(
        self,
    ):
        config_path = self.tmp / ".reviewsensei.yml"
        batch = V6PlannedBatch(
            "batch-000",
            "@@ -1 +1 @@\n-old\n+new",
            "b" * 64,
            32,
            ("file.py",),
            ("h0",),
            ("h0",),
        )
        service = SimpleNamespace(
            review=Mock(
                return_value=ReviewResult(
                    summary="Rescan check",
                    comments=(),
                    provider="fixture",
                    model="fixture",
                    review_status="complete",
                )
            )
        )
        context = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            pr_title="Change",
            base_sha="b" * 40,
            merge_base_sha="b" * 40,
            head_sha=HEAD_A,
            inventory_sha256="c" * 64,
            inventory=(
                {
                    "path": "file.py",
                    "status": "modified",
                    "disposition": "text",
                    "hunk_ids": ["h0"],
                },
            ),
            non_text_changes=(),
            policy_digest="d" * 64,
            configuration_digest="e" * 64,
            max_provider_calls=2,
            planned_batches=(batch,),
            all_expected_hunk_ids=("h0",),
            sub_hunks_by_parent={},
            combined_diff_sha256="f" * 64,
            provider_name="fixture",
            model_name="fixture",
            service=service,
        )
        config_path.write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: true\n  mentions: false\n",
            encoding="utf-8",
        )
        with (
            patch(
                "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
                return_value=context,
            ),
            patch.dict(self.source, {"body": "@sensei rescan"}),
        ):
            rescan = self.invoke("issue_comment")
        self.assertEqual(rescan["status"], "completed", rescan)
        self.assertEqual(len(self.pr.reviews), 1)
        self.assertEqual(self.pr.reaction_log, [])

        config_path.write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  operation_entry: disabled\n  writes: true\n",
            encoding="utf-8",
        )
        with patch.dict(self.source, {"body": "@sensei rescan"}):
            skipped = self.invoke("issue_comment")
        self.assertEqual(skipped["status"], "skipped")
        self.assertEqual(skipped["diagnostic"], "v6_policy_operation_entry_disabled")

    def test_edited_landed_inline_reply_is_held_without_resend(self):
        self.lose_reply = self.alter_reply = True
        result = self.invoke("pull_request_review_comment")
        self.assertEqual(result["status"], "hold", result)
        self.assertEqual(len(self.writes), 1)

    def test_fork_auto_inline_non_maintainer_and_deleted_fork_refused(self):
        same_repo_events = {
            kind: self.event(kind)
            for kind in ("pull_request", "pull_request_review_comment")
        }
        fork_repo = {
            **self.repo,
            "id": 99,
            "full_name": "external/widgets",
            "fork": True,
        }
        self.pull["head"]["repo"] = fork_repo
        for kind, event in same_repo_events.items():
            with (
                self.subTest(live_fork=kind),
                self.assertRaisesRegex(
                    ReviewInputError, "v6_untrusted_head_repository"
                ),
            ):
                self.invoke(kind, event)
        for kind in ("pull_request", "pull_request_review_comment"):
            with (
                self.subTest(payload_fork=kind),
                self.assertRaisesRegex(ReviewInputError, "v6_event_binding_invalid"),
            ):
                self.invoke(kind, self.event(kind))

        orig_get = self.get

        def read_only_get(method, path, *, token):
            if path.endswith("/collaborators/maintainer/permission"):
                return 200, {"permission": "read", "user": self.actor}
            return orig_get(method, path, token=token)

        self.http.request = Mock(side_effect=read_only_get)
        for kind in ("workflow_dispatch", "issue_comment"):
            with (
                self.subTest(non_maintainer=kind),
                self.assertRaisesRegex(
                    ReviewInputError, "v6_rescan_permission_unverified"
                ),
            ):
                self.invoke(kind, self.event(kind))

        self.http.request = Mock(side_effect=self.get)
        self.pull["head"]["repo"] = None
        for kind in ("workflow_dispatch", "issue_comment"):
            with (
                self.subTest(deleted_fork=kind),
                self.assertRaisesRegex(
                    ReviewInputError, "v6_untrusted_head_repository"
                ),
            ):
                self.invoke(kind, self.event(kind))
        self.provider.complete.assert_not_called()
        self.assertEqual(self.pr.comments, [])

    def test_fork_maintainer_issue_comment_mention_and_rescan_allowed(self):
        from review_sensei_github.v6_credential_matrix import GitHubEventKind
        from review_sensei_github.v6_workflow_event import resolve_workflow_event

        self.pull["head"]["repo"] = {
            **self.repo,
            "id": 99,
            "full_name": "external/widgets",
            "fork": True,
        }
        self.check_mention("issue_comment")

        rescan_comment = {
            **self.source,
            "id": 19,
            "body": f"@reviewsensei rescan commit {HEAD_A}",
            "created_at": "2026-01-02T05:00:00Z",
            "updated_at": "2026-01-02T05:00:00Z",
        }
        rescan_event = self.event("issue_comment")
        rescan_event["comment"] = rescan_comment
        orig_get = self.get

        def rescan_get(method, path, *, token):
            if path.endswith("/comments/19"):
                return 200, rescan_comment
            return orig_get(method, path, token=token)

        self.http.request = Mock(side_effect=rescan_get)
        output = self.invoke("issue_comment", rescan_event, plan=True)
        self.assertIn("enabled=true", output)
        self.assertIn(f"head_sha={HEAD_A}", output)

        op = resolve_workflow_event(
            event=GitHubEventKind.ISSUE_COMMENT,
            payload=rescan_event,
            repository=self.slug,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            expected_head="",
            ref="refs/heads/main",
            http=self.http,
            token="fixture",
        )
        self.assertEqual(op.operation, "review")
        self.assertTrue(op.full_rescan)
        self.assertEqual(op.head_sha, HEAD_A)

        edited_comment = {
            **rescan_comment,
            "updated_at": "2026-01-02T05:01:00Z",
        }
        edited_event = {**rescan_event, "comment": edited_comment}

        def edited_get(method, path, *, token):
            if path.endswith("/comments/19"):
                return 200, edited_comment
            return orig_get(method, path, token=token)

        self.http.request = Mock(side_effect=edited_get)
        with self.assertRaisesRegex(ReviewInputError, "v6_mention_edited_rescan"):
            self.invoke("issue_comment", edited_event, plan=True)

        def read_only_rescan_get(method, path, *, token):
            if path.endswith("/collaborators/maintainer/permission"):
                return 200, {"permission": "read", "user": self.actor}
            return rescan_get(method, path, token=token)

        self.http.request = Mock(side_effect=read_only_rescan_get)
        with self.assertRaisesRegex(
            ReviewInputError, "v6_rescan_permission_unverified"
        ):
            self.invoke("issue_comment", rescan_event, plan=True)

    def test_review_and_aliases_route_to_full_review_on_same_repo_and_fork(self):
        from review_sensei_github.v6_credential_matrix import GitHubEventKind
        from review_sensei_github.v6_workflow_event import resolve_workflow_event

        orig_get = self.get
        fork = {
            **self.repo,
            "id": 99,
            "full_name": "external/widgets",
            "fork": True,
        }
        for head_repo, command, selector in itertools.product(
            (self.repo, fork),
            ("review", "rescan", "re-scan", "re scan"),
            ("", f" commit {HEAD_A}"),
        ):
            body = f"@reviewsensei {command}{selector}"
            with self.subTest(repository=head_repo["full_name"], body=body):
                self.pull["head"]["repo"] = head_repo
                comment = {
                    **self.source,
                    "id": 23,
                    "body": body,
                    "created_at": "2026-01-02T05:00:00Z",
                    "updated_at": "2026-01-02T05:00:00Z",
                }
                event = self.event("issue_comment")
                event["comment"] = comment

                def get_comment(method, path, *, token, _comment=comment):
                    if path.endswith("/comments/23"):
                        return 200, _comment
                    return orig_get(method, path, token=token)

                self.http.request = Mock(side_effect=get_comment)
                output = self.invoke("issue_comment", event, plan=True)
                self.assertIn("enabled=true", output)
                self.assertIn(f"head_sha={HEAD_A}", output)

                op = resolve_workflow_event(
                    event=GitHubEventKind.ISSUE_COMMENT,
                    payload=event,
                    repository=self.slug,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    expected_head="",
                    ref="refs/heads/main",
                    http=self.http,
                    token="fixture",
                )
                self.assertEqual(op.operation, "review")
                self.assertTrue(op.full_rescan)
                self.assertFalse(op.review_remaining)
                self.assertEqual(op.head_sha, HEAD_A)

        # Reject edited comment, non-maintainer, and mismatched commit SHA on fork PR.
        self.pull["head"]["repo"] = fork
        review_comment = {
            **self.source,
            "id": 23,
            "body": "@reviewsensei review",
            "created_at": "2026-01-02T05:00:00Z",
            "updated_at": "2026-01-02T05:00:00Z",
        }
        review_event = self.event("issue_comment")
        review_event["comment"] = review_comment
        edited_comment = {**review_comment, "updated_at": "2026-01-02T05:01:00Z"}
        edited_event = {**review_event, "comment": edited_comment}

        def get_edited(method, path, *, token):
            if path.endswith("/comments/23"):
                return 200, edited_comment
            return orig_get(method, path, token=token)

        self.http.request = Mock(side_effect=get_edited)
        with self.assertRaisesRegex(ReviewInputError, "v6_mention_edited_rescan"):
            self.invoke("issue_comment", edited_event, plan=True)

        def get_read_only(method, path, *, token):
            if path.endswith("/comments/23"):
                return 200, review_comment
            if path.endswith("/collaborators/maintainer/permission"):
                return 200, {"permission": "read", "user": self.actor}
            return orig_get(method, path, token=token)

        self.http.request = Mock(side_effect=get_read_only)
        with self.assertRaisesRegex(
            ReviewInputError, "v6_rescan_permission_unverified"
        ):
            self.invoke("issue_comment", review_event, plan=True)

        mismatched_comment = {
            **review_comment,
            "body": f"@reviewsensei review commit {'0' * 40}",
        }
        mismatched_event = {**review_event, "comment": mismatched_comment}

        def get_mismatched(method, path, *, token):
            if path.endswith("/comments/23"):
                return 200, mismatched_comment
            return orig_get(method, path, token=token)

        self.http.request = Mock(side_effect=get_mismatched)
        with self.assertRaisesRegex(
            ReviewInputError, "v6_mention_review_target_invalid"
        ):
            self.invoke("issue_comment", mismatched_event, plan=True)

    def test_fork_maintainer_workflow_dispatch_head_repository_binding(self):
        self.pull["head"]["repo"] = {
            **self.repo,
            "id": 99,
            "full_name": "external/widgets",
            "fork": True,
        }
        for head_repo in ("", "external/widgets"):
            event = self.event("workflow_dispatch")
            event["inputs"]["head_repository"] = head_repo
            with self.subTest(head_repository=head_repo):
                output = self.invoke(
                    "workflow_dispatch",
                    event,
                    plan=True,
                    env_overrides={"HEAD_REPOSITORY": head_repo},
                )
                self.assertIn("enabled=true", output)
                self.assertIn(f"head_sha={HEAD_A}", output)

        mismatched = self.event("workflow_dispatch")
        mismatched["inputs"]["head_repository"] = "other/widgets"
        with self.assertRaisesRegex(ReviewInputError, "v6_dispatch_binding_invalid"):
            self.invoke(
                "workflow_dispatch",
                mismatched,
                plan=True,
                env_overrides={"HEAD_REPOSITORY": "other/widgets"},
            )

    def test_missing_edited_cross_pr_bot_and_wrong_root_fail_closed(self):
        for key, value in [
            ("updated_at", "2026-01-03T00:00:00Z"),
            ("body", "@sensei changed"),
            ("id", 99),
            ("user", {**self.actor, "id": 55}),
            ("user", {**self.actor, "type": "Bot"}),
            ("author_association", "NONE"),
            ("in_reply_to_id", 77),
            ("pull_request_url", "different"),
        ]:
            payload = self.event("pull_request_review_comment")
            with (
                self.subTest(key=key),
                patch.dict(self.source, {key: value}),
                self.assertRaises(ReviewInputError),
            ):
                self.invoke("pull_request_review_comment", payload)
        payload = self.event("issue_comment")
        self.source = None
        with self.assertRaisesRegex(ReviewInputError, "source_gone"):
            self.invoke("issue_comment", payload)
        self.provider.complete.assert_not_called()
        self.assertEqual(self.pr.comments, [])

    def test_source_edit_after_analysis_creates_no_native_write(self):
        def edit_source(_req):
            self.source["body"] = "@sensei revised request"
            return ProviderResponse(
                '{"body":"A reply","resolve":false}', provider="fixture"
            )

        self.provider.complete.side_effect = edit_source
        result = self.invoke("issue_comment")
        self.assertEqual(result["status"], "hold")
        self.assertEqual(self.writes, [])
        self.assertFalse(self.pr.reviews)

    def test_hosted_plan_pins_manual_head_and_preserves_local_backend(self):
        self.assertIn(f"head_sha={HEAD_A}", self.invoke("workflow_dispatch", plan=True))
        self.assertIn(
            "runner_kind=local",
            (self.tmp / "output").read_text(encoding="utf-8"),
        )
        batch = V6PlannedBatch(
            "batch-000",
            "@@ -1 +1 @@\n-old\n+new",
            "b" * 64,
            32,
            ("file.py",),
            ("h0",),
            ("h0",),
        )
        rem_context = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            pr_title="Change",
            base_sha="b" * 40,
            merge_base_sha="b" * 40,
            head_sha=HEAD_A,
            inventory_sha256="c" * 64,
            inventory=(
                {
                    "path": "file.py",
                    "status": "modified",
                    "disposition": "text",
                    "hunk_ids": ["h0"],
                },
            ),
            non_text_changes=(),
            policy_digest="d" * 64,
            configuration_digest="e" * 64,
            max_provider_calls=1,
            planned_batches=(batch,),
            all_expected_hunk_ids=("h0",),
            sub_hunks_by_parent={},
            combined_diff_sha256="f" * 64,
            provider_name="fixture",
            model_name="fixture",
            service=SimpleNamespace(review=Mock()),
        )
        payload = self.event("workflow_dispatch")
        payload["inputs"]["review_remaining"] = "true"
        with patch(
            "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
            return_value=rem_context,
        ):
            rem_result = self.invoke("workflow_dispatch", payload)
        self.assertEqual(rem_result["status"], "hold", rem_result)
        self.assertEqual(
            rem_result["diagnostic"], "v6_remaining_requires_retained_coverage"
        )
        self.assertEqual(rem_result["model_calls_started"], 0)
        for event, expected_write in (
            ("issue_comment", f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments"),
            (
                "pull_request_review_comment",
                f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/comments/17/replies",
            ),
        ):
            with (
                self.subTest(event=event),
                patch.dict(self.source, {"body": "@sensei review pause"}),
            ):
                self._reset_pr_surface()
                pause_result = self.invoke(event)
                self.assertEqual(pause_result["status"], "completed", pause_result)
                self.assertTrue(pause_result["lease_released"])
                self.assertEqual(self.writes, [expected_write])
        self.provider.complete.assert_not_called()

    def _reset_pr_surface(self):
        self.pr = _SimulatedPRSurface()
        self.store = _SimulatedCoordinatorStore(clock=lambda: self.now, pr=self.pr)
        self.coordinator = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "fixture",
            opener=self.store.opener,
            clock=lambda: self.now,
        )
        self.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_pilot_runner.V6CoordinatorClient",
                return_value=self.coordinator,
            )
        )
        self.writes.clear()

    def test_mention_uses_a_trusted_gateway_and_explicit_model_in_both_modes(self):
        config_path = self.tmp / ".reviewsensei.yml"
        overrides = (
            "--provider",
            "openai-compatible",
            "--model",
            "custom-model",
            "--provider-base-url",
            "https://custom.example/v1",
            "--allow-custom-endpoint",
        )
        for writes in (False, True):
            config_path.write_text(
                "schema: 1\ninference:\n  backend: openai-compatible\n  model: trusted-model\n"
                "advanced:\n  endpoint:\n    base_url: https://custom.example/v1\n"
                "    allow_custom_endpoint: true\n    credential_env: OPENAI_COMPATIBLE_API_KEY\n"
                f"github:\n  writes: {'true' if writes else 'false'}\n",
                encoding="utf-8",
            )
            for kind in ("issue_comment", "pull_request_review_comment"):
                with self.subTest(writes=writes, kind=kind):
                    self._reset_pr_surface()
                    self.registry.reset_mock()
                    self.provider.complete.reset_mock()
                    comment_id = 180 if writes else 18
                    source = {**self.source, "id": comment_id}
                    payload = self.event(kind)
                    payload["comment"] = source
                    status_cm = (
                        patch.object(
                            self.coordinator,
                            "status",
                            return_value=SimpleNamespace(
                                state="IDLE", slot_key="fixture"
                            ),
                        )
                        if not writes
                        else ExitStack()
                    )
                    with (
                        status_cm,
                        patch.object(
                            self.http,
                            "request",
                            side_effect=lambda method, path, *, token, _s=source: (
                                (200, _s)
                                if path.endswith(f"/comments/{comment_id}")
                                else self.get(method, path, token=token)
                            ),
                        ),
                        patch.object(
                            self.http,
                            "paginate",
                            side_effect=lambda *, path, token, _s=source, **kw: (
                                [self.root, _s]
                                if path.endswith("/comments")
                                else self.paginate(path=path, token=token, **kw)
                            ),
                        ),
                    ):
                        result = self.invoke(
                            kind,
                            payload,
                            extra_args=overrides,
                            env_overrides={
                                "OPENAI_COMPATIBLE_API_KEY": "synthetic-custom",
                                "OPENAI_API_KEY": "synthetic-unselected",
                            },
                        )
                    self.assertEqual(
                        result["status"],
                        "completed" if writes else "analyzed",
                        result,
                    )
                    settings = self.registry.return_value.create.call_args.args[0]
                    self.assertEqual(settings.name, "openai-compatible")
                    self.assertEqual(settings.model, "custom-model")
                    self.assertEqual(settings.base_url, "https://custom.example/v1")
                    self.assertEqual(settings.api_key, "synthetic-custom")
                    self.assertTrue(settings.allow_custom_endpoint)

    def test_mention_rejects_disallowed_endpoint_and_plan_drift_before_inference(self):
        config_path = self.tmp / ".reviewsensei.yml"
        for writes in (False, True):
            config_path.write_text(
                f"schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: {'true' if writes else 'false'}\n",
                encoding="utf-8",
            )
            with self.subTest(case="disallowed-endpoint", writes=writes):
                self._reset_pr_surface()
                self.provider.complete.reset_mock()
                self.registry.reset_mock()
                status_cm = (
                    patch.object(
                        self.coordinator,
                        "status",
                        return_value=SimpleNamespace(state="IDLE", slot_key="fixture"),
                    )
                    if not writes
                    else ExitStack()
                )
                with status_cm:
                    result = self.invoke(
                        "issue_comment",
                        extra_args=(
                            "--provider",
                            "openai-compatible",
                            "--model",
                            "custom-model",
                            "--provider-base-url",
                            "https://custom.example/v1",
                        ),
                        env_overrides={"OPENAI_API_KEY": "sk-test-custom"},
                    )
                self.assertEqual(result["status"], "hold", result)
                self.assertEqual(result["diagnostic"], "v6_invalid_provider_endpoint")
                self.registry.return_value.create.assert_not_called()
                self.provider.complete.assert_not_called()

        expected_sha = workflow_plan_digest(
            plan_hosted_execution(
                cli_provider="local-ollama", cli_model="qwen3.5:4b", environ={}
            )
        )
        for extra in (
            ("--model", "drifted-model"),
            (
                "--provider-base-url",
                "https://custom.example/v1",
                "--allow-custom-endpoint",
            ),
        ):
            with self.subTest(extra=extra), self.assertRaises(ReviewInputError) as ctx:
                self.invoke(
                    "issue_comment",
                    extra_args=extra,
                    env_overrides={"V6_EXPECTED_PLAN_SHA": expected_sha},
                )
            self.assertEqual(ctx.exception.diagnostic, "v6_workflow_plan_changed")
        self.registry.return_value.create.assert_not_called()
        self.provider.complete.assert_not_called()

    def test_root_inline_mention_uses_own_id_and_rejects_malformed_root(self):
        for case in ("omitted", "explicit-none"):
            with self.subTest(case=case):
                self._reset_pr_surface()
                self.provider.complete.reset_mock()
                root_comment = {**self.root, "body": "@reviewsensei explain this root"}
                if case == "omitted":
                    root_comment.pop("in_reply_to_id", None)
                payload = self.event("pull_request_review_comment")
                payload["comment"] = root_comment
                with (
                    patch.object(
                        self.http,
                        "request",
                        side_effect=lambda method, path, *, token, _rc=root_comment: (
                            (200, _rc)
                            if path.endswith("/comments/17")
                            else self.get(method, path, token=token)
                        ),
                    ),
                    patch.object(
                        self.http,
                        "paginate",
                        side_effect=lambda *, path, token, _rc=root_comment, **kw: (
                            [_rc]
                            if path.endswith("/comments")
                            else self.paginate(path=path, token=token, **kw)
                        ),
                    ),
                ):
                    result = self.invoke("pull_request_review_comment", payload)
                self.assertEqual(result["status"], "completed", result)
                self.assertEqual(len(self.writes), 1)
                self.assertTrue(self.writes[0].endswith("/comments/17/replies"))

        for bad_root in (0, -1, True, "17", {}):
            with self.subTest(bad_root=bad_root):
                self.provider.complete.reset_mock()
                bad_comment = {
                    **self.root,
                    "body": "@reviewsensei explain this root",
                    "in_reply_to_id": bad_root,
                }
                payload = self.event("pull_request_review_comment")
                payload["comment"] = bad_comment
                with self.assertRaisesRegex(ReviewInputError, "v6_invalid_thread_root"):
                    self.invoke("pull_request_review_comment", payload)
                self.provider.complete.assert_not_called()

    def test_workflow_event_cli_contract_rejects_invalid_combinations(self):
        event_path = self.tmp / "event.json"
        event_path.write_text(json.dumps(self.event("pull_request")), encoding="utf-8")
        base_argv = [
            "--repository",
            self.slug,
            "--repository-id",
            str(REPO_ID),
            "--pull-request",
            str(PR_NUMBER),
            "--workflow-sha",
            WORKFLOW_SHA,
            "--event",
            "pull_request",
            "--head-sha",
            HEAD_A,
            "--workflow-event-path",
            str(event_path),
            "--outcome",
            str(self.tmp / "bad.json"),
        ]
        for extra in (
            ["--analyze-fresh-pr"],  # missing --policy-root
            ["--policy-root", str(self.tmp)],  # missing --analyze-fresh-pr
            [
                "--analyze-fresh-pr",
                "--policy-root",
                str(self.tmp),
                "--initial-findings-json",
                str(self.tmp / "findings.json"),
            ],
            [
                "--analyze-fresh-pr",
                "--policy-root",
                str(self.tmp),
                "--affirmative-non-submission",
            ],
        ):
            with (
                self.subTest(extra=extra),
                self.assertRaisesRegex(
                    ReviewInputError, "trusted fresh-analysis configuration"
                ),
            ):
                run_v6_pilot_cli(base_argv + extra)

        with (
            patch.dict(
                os.environ,
                {
                    "GITHUB_EVENT_NAME": "pull_request",
                    "GITHUB_REF": f"refs/pull/{PR_NUMBER}/merge",
                },
            ),
            self.assertRaisesRegex(ReviewInputError, "derived from the event"),
        ):
            run_v6_pilot_cli(
                base_argv
                + [
                    "--analyze-fresh-pr",
                    "--policy-root",
                    str(self.tmp),
                    "--effect-kind",
                    "issue_reply",
                ]
            )

        with (
            patch.dict(
                os.environ,
                {
                    "GITHUB_EVENT_NAME": "pull_request",
                    "GITHUB_REF": f"refs/pull/{PR_NUMBER}/merge",
                },
            ),
            self.assertRaisesRegex(
                ReviewInputError, "operation identity differs from the event"
            ),
        ):
            run_v6_pilot_cli(
                base_argv
                + [
                    "--analyze-fresh-pr",
                    "--policy-root",
                    str(self.tmp),
                    "--operation-id",
                    "wrong-op-id",
                ]
            )
