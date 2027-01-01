"""Comprehensive positive/negative installed-package v6 provider & policy matrix (#117)."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import runpy
import ssl
import sys
import unittest
from collections import Counter
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from email.message import Message
from functools import partial
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.response import addinfourl

from review_sensei_github import v6_pilot_runner
from review_sensei_github.errors import (
    GitHubHTTPResponseTooLargeError,
    GitHubResponseTooLargeError,
)
from review_sensei_github.v6_pagination import NoProgressGuard
from review_sensei_github.v6_provider_usage import (
    USAGE_APPEND_PREFIX,
    USAGE_PREFIX,
    UsageSubject,
)
from review_sensei_github.v6_recovery_engine import V6RecoveryEngine
from review_sensei_github.v6_recovery_ledger import (
    MAX_MARKER_ENCODED_BYTES,
    AdvisoryProgressHint,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    OwnerMarkerRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    extract_v6_record_markers,
    format_v6_record_marker,
    record_to_dict,
)
from review_sensei_github.v6_workflow_event import plan_workflow

from review_sensei.configuration import ConfigurationError, parse_configuration_text
from review_sensei.errors import ReviewInputError
from review_sensei.hosted import plan_hosted_execution
from review_sensei.provider_usage import ProviderUsageObservation
from review_sensei.providers.gemini import GEMINI_BASE_URL
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.providers.openrouter import OpenRouterProvider
from review_sensei.providers.registry import default_registry
from tests.github.test_v6_operation_provider_routes import (
    EVENTS,
    KEYS,
    MENTIONS,
    ROUTES,
    Route,
)
from tests.github.test_v6_wave2b_integration import (
    HEAD_A,
    PR_NUMBER,
    REPO_ID,
    _Wave2BHarness,
)
from tests.support.framed_response import fixture_chat_adapter, framed_response

HEAD_B = "e" * 40

ALL_SENTINELS = {
    **KEYS,
    "GEMINI_API_KEY": "fixture-only-gemini-sentinel",
    "DECISION_GEMINI_KEY": "fixture-only-gemini-decision-sentinel",
    "CUSTOM_SECRET_KEY": "fixture-only-undeclared-sentinel",
}

APPROVED_LEARNING = {
    "id": "validate-len",
    "title": "Check input bounds",
    "rule": "Validate sequence lengths before processing data in src/a.py.",
    "scope": ["src/a.py"],
    "category": "correctness",
}

PROPOSED_LEARNING = {
    "title": "Validate auth tokens early",
    "rule": "Reject empty tokens at entrypoints in src/b.py.",
    "scope": ["src/b.py"],
    "rationale": "Prevents unauthenticated requests from progressing.",
    "category": "security",
}

GEMINI_MODEL = "gemini-3.6-flash"
GEMINI_REVIEW_URL = f"{GEMINI_BASE_URL}/models/{GEMINI_MODEL}:generateContent"


def _make_policy(
    route: Route,
    *,
    writes: bool = True,
    automatic_reviews: bool = True,
    reviews: str = "auto-approve",
    mentions: bool = True,
    learning: str = "disabled",
    artifacts: str = "none",
    operation_entry: str = "enabled",
    allow_data_egress: bool = True,
    extra_advanced: str = "",
) -> str:
    lines = [
        "schema: 1",
        "inference:",
        f"  backend: {route.backend}",
        f"  model: {route.model}",
        "github:",
        f"  writes: {str(writes).lower()}",
        f"  automatic_reviews: {str(automatic_reviews).lower()}",
        f"  reviews: {reviews}",
        f"  mentions: {str(mentions).lower()}",
        f"  learning: {learning}",
        f"  artifacts: {artifacts}",
        f"  operation_entry: {operation_entry}",
        "advanced:",
        "  egress:",
        f"    allow_data_egress: {str(allow_data_egress).lower()}",
    ]
    if route.backend == "openrouter":
        lines.extend(
            [
                "  routing:",
                "    upstream_provider: morph",
            ]
        )
    if extra_advanced:
        lines.append(extra_advanced.rstrip("\n"))
    return "\n".join(lines) + "\n"


class _MatrixHarnessMixin(unittest.TestCase):
    @contextmanager
    def matrix_fixture(
        self,
        route: Route = ROUTES[0],
        *,
        policy_text: str | None = None,
        review_answer: dict | None = None,
        mention_answer: dict | None = None,
        on_provider_prompt=None,
        step_summary_path: Path | None = None,
    ):
        h = _Wave2BHarness()
        try:
            h.setUp()
            h.source_comment["body"] = "@reviewsensei What does the validation change?"
            h.registry.side_effect = default_registry

            old_read = h.pr.handle_wf

            def workflow_read(call):
                if "/compare/" in call["path"] or "/git/" in call["path"]:
                    return v6_pilot_runner.UrllibGitHubTransport().request(**call)
                return old_read(call)

            h.pr.handle_wf = workflow_read
            attempted_connect = h.sandbox.enter_context(
                patch(
                    "socket.socket.connect",
                    side_effect=AssertionError("unexpected network"),
                )
            )
            h.sandbox.enter_context(patch.dict(os.environ, ALL_SENTINELS))
            h.cli_streams = []

            def capture(redirect):
                def opened(stream):
                    h.cli_streams.append(stream)
                    return redirect(stream)

                return opened

            for name, redirect in (
                ("redirect_stdout", redirect_stdout),
                ("redirect_stderr", redirect_stderr),
            ):
                h.sandbox.enter_context(
                    patch(
                        f"tests.github.test_v6_wave2b_integration.{name}",
                        capture(redirect),
                    )
                )

            if step_summary_path is not None:
                h.sandbox.enter_context(
                    patch.dict(
                        os.environ, {"GITHUB_STEP_SUMMARY": str(step_summary_path)}
                    )
                )

            (h.tmp / ".reviewsensei.yml").write_text(
                policy_text if policy_text is not None else _make_policy(route),
                encoding="utf-8",
                newline="\n",
            )
            requests: list[dict] = []

            def respond(request, **kwargs):
                body = json.loads(request.data)
                headers = {k.lower(): v for k, v in request.header_items()}
                prompt = body.get("prompt") or json.dumps(body["messages"])
                requests.append(
                    {
                        "url": request.full_url,
                        "method": request.method,
                        "model": body["model"],
                        "headers": headers,
                        "body": body,
                        "prompt": prompt,
                    }
                )
                for sentinel in ALL_SENTINELS.values():
                    self.assertNotIn(sentinel, request.data.decode("utf-8"))
                if on_provider_prompt is not None:
                    custom = on_provider_prompt(request, body, prompt)
                    if custom is not None:
                        return custom
                if "<pull-request-diff>" in prompt:
                    answer = (
                        review_answer
                        if review_answer is not None
                        else {
                            "summary": "Checked the matrix fixture.",
                            "comments": [],
                        }
                    )
                else:
                    answer = (
                        mention_answer
                        if mention_answer is not None
                        else {
                            "body": "The matrix fixture was checked.",
                            "resolve": False,
                        }
                    )
                encoded = json.dumps(answer)
                envelope = (
                    {
                        "model": body["model"],
                        "response": encoded,
                        "done": True,
                        "done_reason": "stop",
                        "eval_count": 1,
                    }
                    if request.full_url.endswith("/api/generate")
                    else {
                        "model": body["model"],
                        "usage": {
                            "prompt_tokens": 20,
                            "completion_tokens": 8,
                            "total_tokens": 28,
                        },
                        "choices": [
                            {
                                "finish_reason": "stop",
                                "message": {"role": "assistant", "content": encoded},
                            }
                        ],
                    }
                )
                return framed_response(json.dumps(envelope).encode("utf-8"))

            h.sandbox.enter_context(
                patch(
                    "review_sensei.providers.registry.OpenAICompatibleProvider",
                    partial(fixture_chat_adapter, OpenAICompatibleProvider, respond),
                )
            )
            for cls, seam in (
                (OllamaProvider, "opener"),
                (OpenRouterProvider, "_test_opener"),
            ):
                h.sandbox.enter_context(
                    patch(
                        f"review_sensei.providers.registry.{cls.__name__}",
                        partial(cls, **{seam: respond}),
                    )
                )
            yield h, requests
            attempted_connect.assert_not_called()
        finally:
            h.doCleanups()

    def plan_event(
        self,
        h: _Wave2BHarness,
        kind: str,
        *,
        payload: dict | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> dict[str, str]:
        event_path = h.tmp / "planning-event.json"
        event_path.write_text(
            json.dumps(payload if payload is not None else h._event(kind)),
            encoding="utf-8",
            newline="\n",
        )
        output = h.tmp / "planning-output"
        if output.exists():
            output.unlink()
        env = {
            "GITHUB_EVENT_NAME": kind,
            "EVENT_KIND": kind,
            "REPOSITORY": h.slug,
            "REPOSITORY_ID": str(REPO_ID),
            "PULL_REQUEST": str(PR_NUMBER),
            "HEAD_SHA": ""
            if kind in {"issue_comment", "workflow_dispatch"}
            else h.pull["head"]["sha"],
            "GITHUB_EVENT_PATH": str(event_path),
            "GITHUB_REF": "refs/heads/main"
            if kind in {"issue_comment", "workflow_dispatch"}
            else f"refs/pull/{PR_NUMBER}/merge",
            "POLICY_ROOT": str(h.tmp),
            "GITHUB_OUTPUT": str(output),
            **(extra_env or {}),
        }
        with patch.dict(os.environ, env):
            plan_workflow()
        return dict(
            line.split("=", 1)
            for line in output.read_text(encoding="utf-8").splitlines()
        )

    def invoke_v6(
        self,
        h: _Wave2BHarness,
        kind: str,
        *,
        payload: dict | None = None,
        plan_sha: str | None = None,
        extra_env: dict[str, str] | None = None,
        extra_args: list[str] | None = None,
        analyze_fresh_pr: bool = True,
        run_id: int | None = None,
        entry_point=None,
    ) -> tuple[int, dict]:
        if run_id is not None:
            h.pr.run_id = run_id
        event_path = h.tmp / "event.json"
        event_path.write_text(
            json.dumps(payload if payload is not None else h._event(kind)),
            encoding="utf-8",
            newline="\n",
        )
        ref = (
            f"refs/pull/{PR_NUMBER}/merge"
            if kind in {"pull_request", "pull_request_review_comment"}
            else "refs/heads/main"
        )
        head = h.pull["head"]["sha"] if ref.endswith("/merge") else ""
        h.invocations += 1
        outcome_path = h.tmp / f"outcome-{h.invocations}.json"
        summary_path = h.tmp / f"summary-{h.invocations}"
        env = {
            "GITHUB_EVENT_NAME": kind,
            "GITHUB_EVENT_PATH": str(event_path),
            "GITHUB_REF": ref,
            "EVENT_KIND": kind,
            "PULL_REQUEST": str(PR_NUMBER),
            "HEAD_SHA": head,
            "REPOSITORY": h.slug,
            "REPOSITORY_ID": str(REPO_ID),
            "POLICY_ROOT": str(h.tmp),
            "GITHUB_RUN_ID": str(h.pr.run_id),
            **(extra_env or {}),
        }
        if plan_sha is not None:
            env["V6_EXPECTED_PLAN_SHA"] = plan_sha
        cli_args = [
            "v6-run",
            "--repository",
            h.slug,
            "--repository-id",
            str(REPO_ID),
            "--pull-request",
            str(PR_NUMBER),
            "--workflow-sha",
            "c" * 40,
            "--event",
            kind,
            "--head-sha",
            head,
            "--workflow-event-path",
            str(event_path),
            "--policy-root",
            str(h.tmp),
            "--outcome",
            str(outcome_path),
            "--step-summary-path",
            str(summary_path),
        ]
        if analyze_fresh_pr:
            cli_args.append("--analyze-fresh-pr")
        if extra_args:
            cli_args.extend(extra_args)
        stderr = io.StringIO()
        stdout = io.StringIO()
        from review_sensei_github.cli import main as github_cli

        with (
            patch.dict(os.environ, env),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            command = github_cli if entry_point is None else entry_point
            rc = command(cli_args)
        h.cli_streams.extend([stdout, stderr])
        if not outcome_path.exists():
            return rc, {"stderr": stderr.getvalue(), "stdout": stdout.getvalue()}
        result = json.loads(outcome_path.read_text(encoding="utf-8"))
        result["_summary_path"] = str(summary_path)
        return rc, result

    def assert_no_secret_outputs(self, h: _Wave2BHarness, outcome: dict) -> None:
        retained = json.dumps(
            [
                outcome,
                h.pr.comments,
                h.pr.review_comments,
                h.pr.reviews,
                h.pr.check_runs,
                h.store.calls,
            ]
        )
        retained += "".join(stream.getvalue() for stream in h.cli_streams)
        for file in h.tmp.rglob("*"):
            if file.is_file():
                retained += file.read_text(encoding="utf-8", errors="replace")
        for secret in ALL_SENTINELS.values():
            self.assertNotIn(secret, retained)

    def assert_zero_github_writes(self, h: _Wave2BHarness) -> None:
        self.assertEqual(h.pr.comments, [])
        self.assertEqual(h.pr.review_comments, [])
        self.assertEqual(h.pr.reviews, [])
        self.assertEqual(h.pr.check_runs, [])
        self.assertEqual(h.pr.review_threads, [])


class InstalledProviderRouteAndCredentialMatrixTests(_MatrixHarnessMixin):
    def test_all_backends_automatic_manual_and_mentions_with_all_sentinels_present(
        self,
    ):
        for route in ROUTES:
            for op_name, kind, comment_body in (
                ("auto_review", "pull_request", None),
                ("manual_dispatch", "workflow_dispatch", None),
                ("manual_rescan_mention", "issue_comment", "@reviewsensei rescan"),
                (
                    "issue_mention",
                    "issue_comment",
                    "@reviewsensei What does the validation change?",
                ),
                (
                    "inline_mention",
                    "pull_request_review_comment",
                    "@sensei What does the validation change?",
                ),
            ):
                with (
                    self.subTest(backend=route.backend, operation=op_name),
                    self.matrix_fixture(route) as (h, requests),
                ):
                    if comment_body is not None:
                        h.source_comment["body"] = comment_body
                    plan = self.plan_event(h, kind)
                    self.assertEqual(plan["enabled"], "true")
                    self.assertEqual(plan["credential"], route.credential)
                    self.assertEqual(
                        plan["runner_kind"],
                        "local" if route.backend == "local-ollama" else "hosted",
                    )
                    self.assertEqual(plan["artifacts"], "none")
                    self.assertEqual(plan["head_sha"], HEAD_A)

                    rc, outcome = self.invoke_v6(h, kind, plan_sha=plan["plan_sha"])
                    self.assertEqual(rc, 0, outcome)
                    self.assertEqual(outcome["status"], "completed", outcome)
                    self.assertEqual([r["url"] for r in requests], [route.endpoint])
                    sent_auth = requests[0]["headers"].get("authorization")
                    expected_auth = (
                        f"Bearer {ALL_SENTINELS[route.credential]}"
                        if route.credential
                        else None
                    )
                    self.assertEqual(sent_auth, expected_auth)
                    if route.backend == "openrouter":
                        self.assertEqual(
                            requests[0]["body"]["provider"],
                            {
                                "order": ["morph"],
                                "allow_fallbacks": False,
                                "require_parameters": True,
                                "data_collection": "deny",
                                "zdr": True,
                            },
                        )
                    self.assertEqual(h.store.state, "IDLE")
                    self.assert_no_secret_outputs(h, outcome)

    def test_env_overrides_and_cross_backend_model_and_plan_tamper_refusals(self):
        # 1. Valid REV-env override switches local-ollama -> openrouter cleanly.
        with self.matrix_fixture(ROUTES[1]) as (h, requests):
            override_env = {
                "REVIEWSENSEI_PROVIDER": "openrouter",
                "REVIEWSENSEI_MODEL": "deepseek/deepseek-v4.1-flash",
            }
            plan = self.plan_event(h, "pull_request", extra_env=override_env)
            self.assertEqual(plan["credential"], "OPENROUTER_API_KEY")
            self.assertEqual(plan["runner_kind"], "hosted")
            rc, outcome = self.invoke_v6(
                h, "pull_request", plan_sha=plan["plan_sha"], extra_env=override_env
            )
            self.assertEqual(rc, 0, outcome)
            self.assertEqual([r["url"] for r in requests], [ROUTES[2].endpoint])
            self.assertEqual(
                requests[0]["headers"].get("authorization"),
                f"Bearer {ALL_SENTINELS['OPENROUTER_API_KEY']}",
            )
            self.assert_no_secret_outputs(h, outcome)

        # 2. Cross-backend model mismatch (openrouter slug forced onto cloud-ollama) fails closed.
        with self.matrix_fixture(ROUTES[2]) as (h, requests):
            bad_env = {"REVIEWSENSEI_PROVIDER": "cloud-ollama"}
            with self.assertRaises(ConfigurationError):
                self.plan_event(h, "pull_request", extra_env=bad_env)
            rc, outcome = self.invoke_v6(h, "pull_request", extra_env=bad_env)
            self.assertNotEqual(rc, 0)
            self.assertEqual(requests, [])
            self.assert_zero_github_writes(h)
            self.assert_no_secret_outputs(h, outcome)

        # 3. Undeclared custom credential_env is refused in both planner and v6-run.
        undeclared_policy = _make_policy(
            ROUTES[3],
            extra_advanced=(
                "  endpoint:\n"
                "    base_url: https://gateway.example.invalid/v1\n"
                "    allow_custom_endpoint: true\n"
                "    credential_env: CUSTOM_SECRET_KEY\n"
            ),
        )
        with self.matrix_fixture(ROUTES[3], policy_text=undeclared_policy) as (
            h,
            requests,
        ):
            with self.assertRaises(ReviewInputError) as caught:
                self.plan_event(h, "pull_request")
            self.assertEqual(
                caught.exception.diagnostic, "v6_undeclared_provider_credential"
            )
            rc, outcome = self.invoke_v6(h, "pull_request")
            self.assertNotEqual(rc, 0)
            self.assertEqual(requests, [])
            self.assertEqual(outcome["status"], "hold")
            self.assertEqual(outcome["diagnostic"], "v6_undeclared_provider_credential")
            # Route admission now precedes acquiring a writer or opening a check.
            self.assertNotIn("check_conclusion", outcome)
            self.assert_zero_github_writes(h)
            self.assertEqual(h.pr.reviews, [])
            self.assertEqual(h.pr.review_comments, [])
            self.assert_no_secret_outputs(h, outcome)

        # 4. Plan SHA tamper between planner and v6-run fails closed with zero provider/GitHub writes.
        with self.matrix_fixture(ROUTES[0]) as (h, requests):
            plan = self.plan_event(h, "pull_request")
            rc, outcome = self.invoke_v6(
                h,
                "pull_request",
                plan_sha=plan["plan_sha"],
                extra_env={"REVIEWSENSEI_MODEL": "deepseek-v4.1-pro:cloud"},
            )
            self.assertNotEqual(rc, 0)
            self.assertEqual(requests, [])
            self.assert_zero_github_writes(h)
            self.assert_no_secret_outputs(h, outcome)

    def test_missing_selected_credential_never_falls_back(self):
        for route in (r for r in ROUTES if r.credential):
            with (
                self.subTest(backend=route.backend),
                self.matrix_fixture(route) as (h, requests),
            ):
                del os.environ[route.credential]
                rc, outcome = self.invoke_v6(h, "pull_request")
                self.assertEqual(requests, [])
                self.assertIn("v6_missing_provider_credential", json.dumps(outcome))
                self.assertFalse(h.pr.reviews)
                self.assertFalse(h.pr.review_comments)
                self.assert_no_secret_outputs(h, outcome)

    def test_gemini_cli_only_succeeds_while_v6_hosted_refuses(self):
        gemini_cfg = (
            f"schema: 1\ninference:\n  backend: gemini\n  model: {GEMINI_MODEL}\n"
            "github:\n  writes: true\n  reviews: auto-approve\n"
        )
        # 1. Core CLI succeeds with GEMINI_API_KEY via x-goog-api-key and never leaks other sentinels.
        diff_text = (
            "diff --git a/src/a.py b/src/a.py\n"
            "--- a/src/a.py\n+++ b/src/a.py\n"
            "@@ -1 +1 @@\n-x = 0\n+x = 1\n"
        )
        seen_calls = []

        def intercept(handler, connection, request, *, context):
            self.assertTrue(context.check_hostname)
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
            payload = json.loads(request.data)
            seen_calls.append((request.full_url, dict(request.header_items()), payload))
            for sentinel in ALL_SENTINELS.values():
                self.assertNotIn(sentinel, request.data.decode("utf-8"))
            reply = {
                "modelVersion": GEMINI_MODEL,
                "candidates": [
                    {
                        "finishReason": "STOP",
                        "content": {
                            "role": "model",
                            "parts": [
                                {
                                    "text": json.dumps(
                                        {
                                            "summary": "Gemini CLI checked the diff.",
                                            "comments": [],
                                            "learning_proposals": [],
                                        }
                                    )
                                }
                            ],
                        },
                    }
                ],
            }
            resp = addinfourl(
                io.BytesIO(json.dumps(reply).encode("utf-8")),
                Message(),
                request.full_url,
                200,
            )
            resp.msg = "ok"
            return resp

        with self.matrix_fixture(ROUTES[0], policy_text=gemini_cfg) as (h, _):
            diff_file = h.tmp / "change.diff"
            diff_file.write_text(diff_text, encoding="utf-8", newline="\n")
            stdout, stderr = io.StringIO(), io.StringIO()
            with (
                patch("urllib.request.AbstractHTTPHandler.do_open", new=intercept),
                patch.object(
                    sys,
                    "argv",
                    [
                        "review-sensei",
                        "--config",
                        str(h.tmp / ".reviewsensei.yml"),
                        "--diff",
                        str(diff_file),
                        "--no-learning-proposals",
                        "--format",
                        "json",
                    ],
                ),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
                self.assertRaises(SystemExit) as exited,
            ):
                runpy.run_module("review_sensei", run_name="__main__")
            self.assertEqual(exited.exception.code, 0, stderr.getvalue())
            parsed = json.loads(stdout.getvalue())
            self.assertEqual(parsed["provider"], "gemini")
            self.assertEqual(parsed["summary"], "Gemini CLI checked the diff.")
            self.assertEqual([c[0] for c in seen_calls], [GEMINI_REVIEW_URL])
            headers = {k.lower(): v for k, v in seen_calls[0][1].items()}
            self.assertEqual(
                headers.get("x-goog-api-key"), ALL_SENTINELS["GEMINI_API_KEY"]
            )
            self.assertNotIn("authorization", headers)

        # 2. Hosted v6 refuses Gemini both for inference.backend and decision.provider.
        decision_gemini_cfg = (
            _make_policy(ROUTES[0])
            + "decision:\n"
            + "  enabled: true\n"
            + "  provider: gemini\n"
            + "  model: gemini-decision-1\n"
            + "  allow_remote: true\n"
            + "  api_key_env: DECISION_GEMINI_KEY\n"
        )
        for label, cfg_text in (
            ("inference_gemini", gemini_cfg),
            ("decision_gemini", decision_gemini_cfg),
        ):
            with (
                self.subTest(case=label),
                self.matrix_fixture(ROUTES[0], policy_text=cfg_text) as (h, requests),
            ):
                with self.assertRaises(ConfigurationError) as hosted_err:
                    plan_hosted_execution(
                        parse_configuration_text(cfg_text, source=".reviewsensei.yml")
                    )
                self.assertIn("core CLI", str(hosted_err.exception))
                with self.assertRaises(ConfigurationError):
                    self.plan_event(h, "pull_request")
                rc, outcome = self.invoke_v6(h, "pull_request")
                self.assertNotEqual(rc, 0)
                self.assertEqual(requests, [])
                self.assertFalse(h.pr.reviews)
                self.assert_no_secret_outputs(h, outcome)


class InstalledPolicyAndLearningMatrixTests(_MatrixHarnessMixin):
    def test_automatic_reviews_disabled_allows_manual_dispatch_and_rescan(self):
        policy = _make_policy(ROUTES[0], automatic_reviews=False)
        with self.matrix_fixture(ROUTES[0], policy_text=policy) as (h, requests):
            plan = self.plan_event(h, "pull_request")
            self.assertEqual(plan["enabled"], "false")
            rc, outcome = self.invoke_v6(h, "pull_request", plan_sha=plan["plan_sha"])
            self.assertEqual(rc, 0)
            self.assertEqual(outcome["status"], "skipped")
            self.assertEqual(
                outcome["diagnostic"], "v6_policy_automatic_reviews_disabled"
            )
            self.assertEqual(outcome["model_calls_started"], 0)
            self.assertEqual(requests, [])
            self.assert_zero_github_writes(h)
            self.assertEqual(h.store.calls, [])

        # Manual workflow_dispatch succeeds even with automatic_reviews: false.
        with self.matrix_fixture(ROUTES[0], policy_text=policy) as (h, requests):
            plan = self.plan_event(h, "workflow_dispatch")
            self.assertEqual(plan["enabled"], "true")
            rc, outcome = self.invoke_v6(
                h, "workflow_dispatch", plan_sha=plan["plan_sha"]
            )
            self.assertEqual(rc, 0, outcome)
            self.assertEqual(outcome["status"], "completed")
            self.assertEqual(len(requests), 1)
            self.assertEqual(
                [r["state"] for r in h.pr.reviews], ["COMMENTED", "APPROVED"]
            )

        # Manual @reviewsensei rescan mention succeeds even with automatic_reviews: false.
        with self.matrix_fixture(ROUTES[0], policy_text=policy) as (h, requests):
            h.source_comment["body"] = "@reviewsensei rescan"
            plan = self.plan_event(h, "issue_comment")
            self.assertEqual(plan["enabled"], "true")
            rc, outcome = self.invoke_v6(h, "issue_comment", plan_sha=plan["plan_sha"])
            self.assertEqual(rc, 0, outcome)
            self.assertEqual(outcome["status"], "completed")
            self.assertEqual(len(requests), 1)
            self.assertEqual(
                [r["state"] for r in h.pr.reviews], ["COMMENTED", "APPROVED"]
            )

    def test_operation_entry_disabled_and_mentions_disabled(self):
        entry_off = _make_policy(ROUTES[0], operation_entry="disabled")
        for kind, body in (
            ("pull_request", None),
            ("workflow_dispatch", None),
            ("issue_comment", "@reviewsensei hello"),
        ):
            with (
                self.subTest(case="operation_entry_disabled", kind=kind),
                self.matrix_fixture(ROUTES[0], policy_text=entry_off) as (h, requests),
            ):
                if body:
                    h.source_comment["body"] = body
                plan = self.plan_event(h, kind)
                self.assertEqual(plan["enabled"], "false")
                rc, outcome = self.invoke_v6(h, kind, plan_sha=plan["plan_sha"])
                self.assertEqual(rc, 0)
                self.assertEqual(outcome["status"], "skipped")
                self.assertEqual(
                    outcome["diagnostic"], "v6_policy_operation_entry_disabled"
                )
                self.assertEqual(requests, [])
                self.assert_zero_github_writes(h)

        mentions_off = _make_policy(ROUTES[0], mentions=False)
        for kind in MENTIONS:
            with (
                self.subTest(case="mentions_disabled", kind=kind),
                self.matrix_fixture(ROUTES[0], policy_text=mentions_off) as (
                    h,
                    requests,
                ),
            ):
                plan = self.plan_event(h, kind)
                self.assertEqual(plan["enabled"], "false")
                rc, outcome = self.invoke_v6(h, kind, plan_sha=plan["plan_sha"])
                self.assertEqual(rc, 0)
                self.assertEqual(outcome["status"], "skipped")
                self.assertEqual(outcome["diagnostic"], "v6_policy_mentions_disabled")
                self.assertEqual(requests, [])
                self.assert_zero_github_writes(h)

    def test_learning_modes_disabled_proposals_and_pull_requests(self):
        for mode in ("disabled", "proposals", "pull-requests"):
            policy = _make_policy(ROUTES[0], learning=mode)
            review_payload = {
                "summary": f"Learning mode {mode} review.",
                "comments": [],
                "learning_proposals": [PROPOSED_LEARNING],
            }
            with (
                self.subTest(learning=mode),
                self.matrix_fixture(
                    ROUTES[0], policy_text=policy, review_answer=review_payload
                ) as (h, requests),
            ):
                learnings_dir = h.tmp / ".github" / "review-sensei" / "learnings"
                learnings_dir.mkdir(parents=True)
                (learnings_dir / "auth.json").write_text(
                    json.dumps(APPROVED_LEARNING), encoding="utf-8", newline="\n"
                )
                plan = self.plan_event(h, "pull_request")
                rc, outcome = self.invoke_v6(
                    h, "pull_request", plan_sha=plan["plan_sha"]
                )
                self.assertEqual(rc, 0, outcome)
                self.assertEqual(outcome["status"], "completed", outcome)
                self.assertEqual(len(requests), 1)
                prompt = requests[0]["prompt"]
                # Approved repository learnings are always preserved even when learning=disabled.
                self.assertIn(APPROVED_LEARNING["rule"], prompt)
                if mode == "disabled":
                    self.assertIn("Do not propose repository learnings", prompt)
                else:
                    self.assertIn(
                        "return an empty learning_proposals array when there is nothing durable",
                        prompt,
                    )
                unresolved = [
                    rec
                    for c in h.pr.comments
                    for rec in extract_v6_record_markers(c["body"])
                    if isinstance(rec, UnresolvedResultRecord)
                ]
                self.assertEqual(len(unresolved), 1)
                envelope = unresolved[0].findings_payload[0]
                if mode == "disabled":
                    self.assertNotIn("learning_proposals", envelope)
                    self.assertNotIn(
                        PROPOSED_LEARNING["title"],
                        json.dumps(record_to_dict(unresolved[0])),
                    )
                else:
                    self.assertEqual(
                        [p["title"] for p in envelope["learning_proposals"]],
                        [PROPOSED_LEARNING["title"]],
                    )
                # v6 never requests learning_write or mutates repository branches/PRs.
                acquire_caps = [
                    payload["capabilities"]
                    for route_path, payload in h.store.calls
                    if route_path == "/github/v6/lease/acquire"
                ]
                self.assertEqual(len(acquire_caps), 1)
                self.assertNotIn("learning_write", acquire_caps[0])
                self.assert_no_secret_outputs(h, outcome)

    def test_review_policies_auto_approve_blocking_and_advisory(self):
        blocking_finding = {
            "path": "src/a.py",
            "line": 2,
            "body": "Missing bounds check before indexing.",
            "blocking": True,
            "severity": "high",
            "category": "correctness",
        }
        cases = (
            ("auto-approve", [], "success", ["COMMENTED", "APPROVED"]),
            ("blocking", [], "success", ["COMMENTED"]),
            ("blocking", [blocking_finding], "failure", ["COMMENTED"]),
            ("advisory", [blocking_finding], "neutral", ["COMMENTED"]),
        )
        for policy_mode, findings, expected_conclusion, expected_states in cases:
            policy = _make_policy(ROUTES[0], reviews=policy_mode)
            answer = {"summary": f"Policy {policy_mode}.", "comments": findings}
            with (
                self.subTest(reviews=policy_mode, findings=len(findings)),
                self.matrix_fixture(
                    ROUTES[0], policy_text=policy, review_answer=answer
                ) as (h, _),
            ):
                plan = self.plan_event(h, "pull_request")
                rc, outcome = self.invoke_v6(
                    h, "pull_request", plan_sha=plan["plan_sha"]
                )
                self.assertEqual(rc, 0, outcome)
                self.assertEqual(outcome["status"], "completed", outcome)
                self.assertEqual(outcome["check_conclusion"], expected_conclusion)
                self.assertEqual([r["state"] for r in h.pr.reviews], expected_states)
                self.assertEqual(
                    [c["conclusion"] for c in h.pr.check_runs], [expected_conclusion]
                )


class InstalledReadOnlyAndRefusalMatrixTests(_MatrixHarnessMixin):
    def test_github_writes_false_read_only_mode_across_operations(self):
        policy = _make_policy(ROUTES[0], writes=False)
        for kind in EVENTS:
            with (
                self.subTest(writes=False, event=kind),
                self.matrix_fixture(ROUTES[0], policy_text=policy) as (h, requests),
            ):
                plan = self.plan_event(h, kind)
                self.assertEqual(plan["enabled"], "true")
                rc, outcome = self.invoke_v6(
                    h, kind, plan_sha=plan["plan_sha"], analyze_fresh_pr=True
                )
                self.assertEqual(rc, 0, outcome)
                self.assertEqual(outcome["status"], "analyzed", outcome)
                self.assertEqual(outcome["model_calls_started"], 1)
                self.assertEqual(len(requests), 1)
                self.assert_zero_github_writes(h)
                # Read-only analysis never acquires or releases a writer lease.
                self.assertEqual(
                    [path for path, _ in h.store.calls],
                    ["/github/v6/lease/status"],
                )
                summary_text = Path(outcome["_summary_path"]).read_text(
                    encoding="utf-8"
                )
                self.assertIn("read-only", summary_text.lower())
                self.assert_no_secret_outputs(h, outcome)

        # Without --analyze-fresh-pr (no workflow-event-path) or for a maintainer command, writes: false skips cleanly.
        with self.matrix_fixture(ROUTES[0], policy_text=policy) as (h, requests):
            from review_sensei_github.cli import main as github_cli

            outcome_path = h.tmp / "outcome-no-fresh.json"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = github_cli(
                    [
                        "v6-run",
                        "--repository",
                        h.slug,
                        "--repository-id",
                        str(REPO_ID),
                        "--pull-request",
                        str(PR_NUMBER),
                        "--workflow-sha",
                        "c" * 40,
                        "--event",
                        "pull_request",
                        "--head-sha",
                        HEAD_A,
                        "--policy-root",
                        str(h.tmp),
                        "--outcome",
                        str(outcome_path),
                    ]
                )
            outcome = json.loads(outcome_path.read_text(encoding="utf-8"))
            self.assertEqual(rc, 0, outcome)
            self.assertEqual(outcome["status"], "skipped")
            self.assertEqual(outcome["diagnostic"], "v6_policy_writes_disabled")
            self.assertEqual(outcome["model_calls_started"], 0)
            self.assertEqual(requests, [])
            self.assert_zero_github_writes(h)

        with self.matrix_fixture(ROUTES[0], policy_text=policy) as (h, requests):
            h.source_comment["body"] = (
                "@reviewsensei dismiss 0123456789abcdef --reason already addressed"
            )
            rc, outcome = self.invoke_v6(h, "issue_comment", analyze_fresh_pr=True)
            self.assertEqual(rc, 0, outcome)
            self.assertEqual(outcome["status"], "skipped")
            self.assertEqual(outcome["diagnostic"], "v6_policy_writes_disabled")
            self.assertEqual(requests, [])
            self.assert_zero_github_writes(h)

    def test_draft_closed_fork_and_stale_head_refusals(self):
        scenarios = (
            (
                "draft_pr",
                lambda h: h.pull.__setitem__("draft", True),
                "v6_pr_not_reviewable",
            ),
            (
                "closed_pr",
                lambda h: h.pull.__setitem__("state", "closed"),
                "v6_pr_not_reviewable",
            ),
            (
                "fork_pr",
                lambda h: h.pull["head"].__setitem__(
                    "repo", {**h.repo_info, "fork": True}
                ),
                "v6_untrusted_head_repository",
            ),
        )
        for label, mutate, expected_diag in scenarios:
            with (
                self.subTest(scenario=label),
                self.matrix_fixture(ROUTES[0]) as (h, requests),
            ):
                mutate(h)
                with self.assertRaises(Exception) as caught:
                    self.plan_event(h, "pull_request")
                self.assertEqual(
                    getattr(caught.exception, "diagnostic", None), expected_diag
                )
                rc, outcome = self.invoke_v6(h, "pull_request")
                self.assertNotEqual(rc, 0)
                self.assertIn(expected_diag, json.dumps(outcome))
                self.assertEqual(requests, [])
                self.assert_zero_github_writes(h)
                self.assertEqual(h.store.calls, [])

        # Stale event head (event SHA != live PR head SHA) refuses before provider calls.
        with self.matrix_fixture(ROUTES[0]) as (h, requests):
            stale_event = copy.deepcopy(h._event("pull_request"))
            stale_event["pull_request"]["head"]["sha"] = HEAD_B
            with self.assertRaises(Exception) as caught:
                self.plan_event(h, "pull_request", payload=stale_event)
            self.assertEqual(
                getattr(caught.exception, "diagnostic", ""),
                "v6_event_binding_invalid",
            )
            rc, outcome = self.invoke_v6(h, "pull_request", payload=stale_event)
            self.assertNotEqual(rc, 0)
            self.assertEqual(requests, [])
            self.assert_zero_github_writes(h)

        # Mid-run head advance: live PR moves to HEAD_B after analysis, before publication.
        def _advance_head_mid_run(_req, _body, _prompt) -> None:
            h.pull["head"]["sha"] = HEAD_B
            h.pr.head_sha = HEAD_B
            h.store.live_head_sha = HEAD_B

        with self.matrix_fixture(
            ROUTES[0],
            on_provider_prompt=_advance_head_mid_run,
        ) as (h, requests):
            plan = self.plan_event(h, "pull_request")
            rc, outcome = self.invoke_v6(h, "pull_request", plan_sha=plan["plan_sha"])
            self.assertNotEqual(rc, 0)
            self.assertEqual(outcome["status"], "hold")
            self.assertEqual(h.pr.reviews, [])
            self.assertEqual(h.pr.check_runs, [])

    def test_unauthorized_actors_and_edited_rescan_refusals(self):
        # 1. Unauthorized mentions: NONE association, bot user, and non-standalone mention.
        for label, mutate, kind in (
            (
                "none_association",
                lambda h: h.source_comment.__setitem__("author_association", "NONE"),
                "issue_comment",
            ),
            (
                "bot_author",
                lambda h: h.source_comment["user"].__setitem__("type", "Bot"),
                "pull_request_review_comment",
            ),
            (
                "no_standalone_mention",
                lambda h: h.source_comment.__setitem__(
                    "body", "@reviewsensei_extra please review"
                ),
                "issue_comment",
            ),
        ):
            with (
                self.subTest(case=label),
                self.matrix_fixture(ROUTES[0]) as (h, requests),
            ):
                mutate(h)
                rc, outcome = self.invoke_v6(h, kind)
                self.assertNotEqual(rc, 0)
                diag = outcome.get("diagnostic") or outcome.get("stderr", "")
                self.assertIn("v6_mention_unauthorized", diag)
                self.assertEqual(requests, [])
                self.assert_zero_github_writes(h)
                self.assertEqual(h.store.calls, [])

        # 2. Unauthorized workflow_dispatch permission & actor mismatch.
        with self.matrix_fixture(ROUTES[0]) as (h, requests):
            h.actor_permission = "read"
            rc, outcome = self.invoke_v6(h, "workflow_dispatch")
            self.assertNotEqual(rc, 0)
            self.assertIn("v6_rescan_permission_unverified", json.dumps(outcome))
            self.assertEqual(requests, [])
            self.assert_zero_github_writes(h)

        with self.matrix_fixture(ROUTES[0]) as (h, requests):
            rc, outcome = self.invoke_v6(
                h, "workflow_dispatch", extra_env={"GITHUB_ACTOR": "impostor"}
            )
            self.assertNotEqual(rc, 0)
            self.assertIn("v6_rescan_actor_invalid", json.dumps(outcome))
            self.assertEqual(requests, [])
            self.assert_zero_github_writes(h)

        # 3. Edited @reviewsensei rescan mention is rejected.
        with self.matrix_fixture(ROUTES[0]) as (h, requests):
            h.source_comment["body"] = "@reviewsensei rescan"
            h.source_comment["updated_at"] = "2026-11-29T02:00:00Z"
            rc, outcome = self.invoke_v6(h, "issue_comment")
            self.assertNotEqual(rc, 0)
            self.assertIn("v6_mention_edited_rescan", json.dumps(outcome))
            self.assertEqual(requests, [])
            self.assert_zero_github_writes(h)


class InstalledRestartCoverageAndLedgerReconciliationTests(_MatrixHarnessMixin):
    def test_artifacts_none_persists_pr_ledger_and_recovers_multi_batch_restart(self):
        # Exact wire admission can subdivide either file. Crash at the second
        # persisted batch, regardless of its assigned file or fragment.
        policy = _make_policy(
            ROUTES[0],
            artifacts="none",
            extra_advanced="  review_work:\n    mode: unified\n    batch_prompt_bytes: 23500\n",
        )

        def usage_response(_request, body, prompt):
            is_first_file = "src/a.py" in prompt.split("<pull-request-diff>", 1)[-1]
            return framed_response(
                json.dumps(
                    {
                        "model": body["model"],
                        "response": '{"summary":"Checked the fixture.","comments":[]}',
                        "done": True,
                        "done_reason": "stop",
                        "prompt_eval_count": 11 if is_first_file else 23,
                        "eval_count": 2 if is_first_file else 3,
                    }
                ).encode()
            )

        with self.matrix_fixture(
            ROUTES[0], policy_text=policy, on_provider_prompt=usage_response
        ) as (h, requests):
            added_lines = 400
            pad_a = "\n".join(f"+    val_{i} = {i}" for i in range(added_lines))
            pad_b = "\n".join(f"+    tok_{i} = {i}" for i in range(added_lines))
            h.files = [
                {
                    "filename": "src/a.py",
                    "status": "modified",
                    "patch": f"@@ -1,2 +1,{added_lines + 2} @@\n def check(data):\n{pad_a}\n     return data\n",
                },
                {
                    "filename": "src/b.py",
                    "status": "modified",
                    "patch": f"@@ -1,2 +1,{added_lines + 2} @@\n def validate(token):\n{pad_b}\n     return token\n",
                },
            ]
            h.reassessment_head = {
                "src/a.py": f"def check(data):\n{pad_a.replace('+', '')}\n    return data\n",
                "src/b.py": f"def validate(token):\n{pad_b.replace('+', '')}\n    return token\n",
            }
            plan = self.plan_event(h, "pull_request")
            self.assertEqual(plan["artifacts"], "none")

            # Crash Run 1 right before batch-001 dispatch (after batch-000 output is persisted).
            crash_once = True
            real_handle_app = h.pr.handle_app
            real_release = h.coordinator.release

            class SimulatedCrash(BaseException):
                pass

            def crash_before_second_batch(call):
                nonlocal crash_once
                body_str = str((call.get("body") or {}).get("body", ""))
                if (
                    crash_once
                    and call["method"] == "POST"
                    and any(
                        isinstance(record, BatchDispatchRecord)
                        and record.batch_id.startswith("batch-001")
                        for record in extract_v6_record_markers(body_str)
                    )
                ):
                    crash_once = False
                    raise SimulatedCrash("simulated runner crash after batch-000")
                return real_handle_app(call)

            h.pr.handle_app = crash_before_second_batch
            with (
                patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_post_delivery",
                    side_effect=AssertionError("hard crash skips post_delivery"),
                ),
                patch.object(
                    h.coordinator,
                    "release",
                    side_effect=SimulatedCrash("simulated sudden death before release"),
                ),
                self.assertRaises(SimulatedCrash),
            ):
                self.invoke_v6(
                    h, "pull_request", plan_sha=plan["plan_sha"], run_id=5002
                )

            self.assertFalse(crash_once)
            self.assertEqual(len(requests), 1)
            self.assertIn("src/a.py", requests[0]["prompt"])
            self.assertEqual(h.store.state, "ACTIVE")
            self.assertEqual(h.pr.reviews, [])
            batch_outputs_after_crash = [
                r
                for c in h.pr.comments
                for r in extract_v6_record_markers(c["body"])
                if isinstance(r, BatchOutputRecord)
            ]
            self.assertEqual(len(batch_outputs_after_crash), 1)
            [usage_line] = [
                line
                for comment in h.pr.comments
                for line in comment["body"].split("\n")
                if line.startswith(USAGE_PREFIX)
            ]
            # Independently append the same usage part. Its App provenance is
            # valid but the physical dispatch has already been recorded.
            h.pr.add_comment(usage_line, is_app=True)
            self.assertTrue(
                batch_outputs_after_crash[0].batch_id.startswith("batch-000")
            )
            [persisted_plan] = [
                r
                for c in h.pr.comments
                for r in extract_v6_record_markers(c["body"])
                if isinstance(r, BatchPlanRecord)
            ]
            self.assertGreaterEqual(len(persisted_plan.batches), 2)
            first = persisted_plan.batches[0]
            self.assertEqual(
                batch_outputs_after_crash[0].hunk_ids_reviewed,
                tuple(first["primary_hunk_ids"]),
            )

            def reviewed_lines(provider_requests):
                return Counter(
                    line
                    for request in provider_requests
                    for line in request["prompt"]
                    .split("<pull-request-diff>", 1)[1]
                    .split("</pull-request-diff>", 1)[0]
                    .splitlines()
                    if line.startswith(("+    val_", "+    tok_"))
                )

            paid_lines = reviewed_lines(requests)
            self.assertTrue(paid_lines)
            paid_calls = len(requests)

            # Run 2 (fresh runner job, zero local artifacts, run_id=5003) restarts from PR ledger.
            requests.clear()
            h.pr.handle_app = real_handle_app
            h.coordinator.release = real_release
            h.pr.run_status = "completed"
            rc, outcome = self.invoke_v6(
                h, "pull_request", plan_sha=plan["plan_sha"], run_id=5003
            )
            self.assertEqual(rc, 0, outcome)
            self.assertEqual(outcome["status"], "completed", outcome)
            self.assertTrue(outcome["lease_released"])
            self.assertEqual(h.store.state, "IDLE")
            # The first persisted range is never redispatched, even when
            # the remaining batch contains more hunks from that same path.
            resumed_lines = reviewed_lines(requests)
            self.assertTrue(resumed_lines)
            self.assertFalse(paid_lines & resumed_lines)
            self.assertEqual(
                paid_lines + resumed_lines,
                Counter(pad_a.splitlines() + pad_b.splitlines()),
            )
            self.assertEqual(outcome["model_calls_started"], len(requests))
            a_calls = 1 + sum(
                "src/a.py" in r["prompt"].split("<pull-request-diff>", 1)[-1]
                for r in requests
            )
            b_calls = len(requests) + 1 - a_calls
            usage = outcome["provider_usage"]
            self.assertTrue(usage["dispatch_inventory_complete"], usage)
            self.assertEqual(usage["dispatched_attempts"], len(requests) + 1)
            self.assertEqual(
                usage["tokens"]["prompt_tokens"]["complete_total"],
                11 * a_calls + 23 * b_calls,
            )
            self.assertEqual(
                usage["tokens"]["inclusive_output_tokens"]["complete_total"],
                2 * a_calls + 3 * b_calls,
            )
            self.assertIsNone(usage["tokens"]["total_tokens"]["complete_total"])
            self.assertEqual(
                outcome["operation_model_calls_total"], paid_calls + len(requests)
            )
            self.assertEqual(
                [r["state"] for r in h.pr.reviews], ["COMMENTED", "APPROVED"]
            )
            self.assertEqual([c["conclusion"] for c in h.pr.check_runs], ["success"])
            records = [
                r for c in h.pr.comments for r in extract_v6_record_markers(c["body"])
            ]
            [plan] = [r for r in records if isinstance(r, BatchPlanRecord)]
            self.assertEqual(plan, persisted_plan)
            self.assertTrue(any(isinstance(r, BatchDispatchRecord) for r in records))
            outputs = [r for r in records if isinstance(r, BatchOutputRecord)]
            self.assertEqual(len(outputs), len(plan.batches))
            self.assertEqual(
                {r.batch_id: r.hunk_ids_reviewed for r in outputs},
                {
                    batch["batch_id"]: tuple(batch["primary_hunk_ids"])
                    for batch in plan.batches
                },
            )
            self.assertEqual(
                sum(r.provider_calls for r in outputs),
                outcome["operation_model_calls_total"],
            )

    def test_usage_overflow_follows_publication_and_replays_without_new_spend(self):
        def with_usage(_request, body, _prompt):
            return framed_response(
                json.dumps(
                    {
                        "model": body["model"],
                        "response": '{"summary":"Fixture","comments":[]}',
                        "done": True,
                        "done_reason": "stop",
                        "prompt_eval_count": 23,
                        "eval_count": 7,
                    }
                ).encode()
            )

        for mode in (
            "retained",
            "summary_exceeds_limit",
            "refused",
            "flush_failure",
            "lost_response",
            "lost_response_readback_unavailable",
            "usage_not_committed",
            "lost_intent_response",
            "oversized_append_responses",
            "lost_intent_exhausted_read_budget",
            "intent_not_committed",
            "unbound_part",
            "capacity_exhausted",
            "legacy_capacity_exhausted",
            "adaptive_read_budget_exhausted",
            "inline_growth_reserved",
        ):
            with (
                self.subTest(mode=mode),
                self.matrix_fixture(on_provider_prompt=with_usage) as (h, requests),
            ):
                if mode == "lost_response":
                    hint = AdvisoryProgressHint(
                        operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish",
                        recovery_phase="fixture_resume",
                        cursor_hint=None,
                        verified_prefix_count=0,
                        verified_prefix_digest="",
                        last_verified_id=None,
                        stall_count=0,
                        last_progress_digest="",
                        transient_error_count=1,
                    )
                    h.pr.add_comment(format_v6_record_marker(hint), is_app=True)
                if mode in ("capacity_exhausted", "legacy_capacity_exhausted"):
                    prior = UsageSubject(REPO_ID, PR_NUMBER, HEAD_B)
                    (part,) = prior.parts(
                        "f" * 64,
                        (
                            ProviderUsageObservation(
                                1,
                                "primary",
                                "initial",
                                "response_received",
                                "fixture",
                                "m1",
                                100,
                            ),
                        ),
                    )
                    previous_comments = prior.append_comments(part)
                    self.assertIsNotNone(previous_comments)
                    for body in previous_comments:
                        if mode == "legacy_capacity_exhausted":
                            body = body.partition(" --> ")[0] + " -->"
                        h.pr.add_comment(body, is_app=True)
                original = h.pr.handle_app
                original_read = h.pr.handle_wf
                original_restore = NoProgressGuard.from_advisory_hint
                original_flush = V6RecoveryEngine._flush_usage_overflow
                restored_guards = []
                flushed_guards = []
                state_on_usage_write = []
                intent_attempts = []
                intent_readbacks = []
                usage_attempts = []
                usage_readbacks = []
                readback_unavailable = False
                readback_budget_drained = False
                unavailable_reads = []
                replay_small_pages = False
                replay_page_sizes = set()
                read_limit = {
                    "adaptive_read_budget_exhausted": "4",
                    "inline_growth_reserved": "100",
                }.get(mode)

                def restore_guard(*args, **kwargs):
                    guard = original_restore(*args, **kwargs)
                    restored_guards.append(guard)
                    return guard

                def flush_usage(engine, request, guard, journal, **kwargs):
                    flushed_guards.append(guard)
                    if mode == "flush_failure":
                        raise RuntimeError("fixture ancillary flush failure")
                    if mode == "summary_exceeds_limit":
                        (marker,) = journal.overflow
                        with patch(
                            "review_sensei_github.v6_recovery_engine.engine_delivery.MAX_MARKER_ENCODED_BYTES",
                            len(marker.encode("utf-8")),
                        ):
                            return original_flush(
                                engine, request, guard, journal, **kwargs
                            )
                    return original_flush(engine, request, guard, journal, **kwargs)

                def handle_read(call):
                    issue_comments = (
                        call["method"] == "GET"
                        and f"/issues/{PR_NUMBER}/comments" in call["path"]
                    )
                    if issue_comments and readback_unavailable:
                        unavailable_reads.append(call["path"])
                        raise TimeoutError("fixture cannot read back the usage part")
                    if issue_comments and replay_small_pages:
                        query = parse_qs(urlsplit(call["path"]).query)
                        size = int(query.get("per_page", ["100"])[0])
                        replay_page_sizes.add(size)
                        if size > 1:
                            raise GitHubResponseTooLargeError("fixture oversized page")
                    status, headers, payload = original_read(call)
                    if issue_comments and status == 200 and isinstance(payload, list):
                        owned = {
                            c["body"]
                            for c in payload
                            if (c.get("performed_via_github_app") or {}).get("slug")
                            == "reviewsensei"
                        }
                        if intent_attempts and not usage_attempts:
                            intent_readbacks.append(intent_attempts[-1] in owned)
                        if usage_attempts:
                            usage_readbacks.append(usage_attempts[-1] in owned)
                        if read_limit is not None and not replay_small_pages:
                            headers = {
                                **headers,
                                "X-RateLimit-Limit": read_limit,
                                "X-RateLimit-Remaining": read_limit,
                            }
                        if readback_budget_drained:
                            headers = {**headers, "X-RateLimit-Remaining": "3"}
                    return status, headers, payload

                def handle_app(call):
                    nonlocal readback_unavailable, readback_budget_drained
                    body = str((call.get("body") or {}).get("body", ""))
                    if call["method"] == "POST" and body.startswith(
                        USAGE_APPEND_PREFIX
                    ):
                        intent_attempts.append(body)
                        if mode in (
                            "lost_intent_response",
                            "lost_intent_exhausted_read_budget",
                        ):
                            original(call)
                            readback_budget_drained = (
                                mode == "lost_intent_exhausted_read_budget"
                            )
                            raise TimeoutError("fixture lost intent response")
                        if mode == "intent_not_committed":
                            raise TimeoutError(
                                "fixture failed before storing the intent"
                            )
                        if mode == "oversized_append_responses":
                            original(call)
                            raise GitHubHTTPResponseTooLargeError(
                                "fixture oversized intent transport response"
                            )
                    if call["method"] == "POST" and body.startswith(USAGE_PREFIX):
                        usage_attempts.append(body)
                        state_on_usage_write.append([r["state"] for r in h.pr.reviews])
                        self.assertEqual(
                            sum(
                                c["body"].startswith(USAGE_APPEND_PREFIX)
                                for c in h.pr.comments
                            ),
                            1,
                        )
                        if mode in (
                            "lost_intent_response",
                            "oversized_append_responses",
                        ):
                            self.assertTrue(any(intent_readbacks))
                        if mode == "oversized_append_responses":
                            original(call)
                            raise GitHubResponseTooLargeError(
                                "fixture oversized usage client response"
                            )
                        if mode in (
                            "lost_response",
                            "lost_response_readback_unavailable",
                        ):
                            original(call)
                            readback_unavailable = (
                                mode == "lost_response_readback_unavailable"
                            )
                            raise TimeoutError("fixture lost usage response")
                        if mode == "usage_not_committed":
                            raise TimeoutError(
                                "fixture failed before storing the usage part"
                            )
                        if mode == "refused":
                            return (
                                403,
                                {},
                                {"message": "fixture reporting write refused"},
                            )
                    return original(call)

                h.pr.handle_app = handle_app
                h.pr.handle_wf = handle_read
                plan = self.plan_event(h, "pull_request")
                # Exercise ancillary storage while keeping the canonical GitHub
                # comment bound and ordinary publication flow intact.
                with (
                    patch.object(
                        NoProgressGuard, "from_advisory_hint", side_effect=restore_guard
                    ),
                    patch.object(
                        V6RecoveryEngine, "_flush_usage_overflow", new=flush_usage
                    ),
                    patch(
                        "review_sensei_github.v6_provider_usage.MAX_MARKER_ENCODED_BYTES",
                        MAX_MARKER_ENCODED_BYTES if read_limit is not None else 900,
                    ),
                    patch(
                        "review_sensei_github.v6_recovery_engine.engine_delivery.REST_PAGE_SIZE",
                        2,
                    ),
                ):
                    rc, first = self.invoke_v6(
                        h, "pull_request", run_id=5002, plan_sha=plan["plan_sha"]
                    )
                self.assertEqual(rc, 0, first)
                admitted = mode not in (
                    "capacity_exhausted",
                    "legacy_capacity_exhausted",
                    "adaptive_read_budget_exhausted",
                    "flush_failure",
                )
                expected_posts = int(
                    admitted
                    and mode
                    not in ("intent_not_committed", "lost_intent_exhausted_read_budget")
                )
                expected_intents = int(admitted)
                self.assertEqual(
                    [r["state"] for r in h.pr.reviews], ["COMMENTED", "APPROVED"]
                )
                self.assertEqual(
                    state_on_usage_write, [["COMMENTED", "APPROVED"]] * expected_posts
                )
                self.assertEqual(len(intent_attempts), expected_intents)
                # This is the retention predicate from the rollback writer.
                for body in intent_attempts + usage_attempts:
                    self.assertTrue(
                        body.startswith((USAGE_PREFIX, USAGE_APPEND_PREFIX))
                    )
                    self.assertNotIn("\n", body)
                if intent_attempts:
                    _, _, intent_summary = intent_attempts[0].partition(" --> ")
                    self.assertIn(
                        "<strong>ReviewSensei usage tracking</strong>", intent_summary
                    )
                    self.assertIn(
                        f"<code>{HEAD_A[:12]}</code> (part 1 of 1)", intent_summary
                    )
                if mode == "summary_exceeds_limit":
                    (part_body,) = usage_attempts
                    self.assertTrue(part_body.endswith(" -->"))
                elif usage_attempts:
                    _, _, part_summary = usage_attempts[0].partition(" --> ")
                    self.assertIn(
                        "<strong>ReviewSensei provider usage</strong>", part_summary
                    )
                    self.assertIn(
                        f"<code>{HEAD_A[:12]}</code> (part 1 of 1)", part_summary
                    )
                    self.assertIn("23 reported prompt tokens", part_summary)
                    self.assertIn("7 reported completion tokens", part_summary)
                if mode == "intent_not_committed":
                    self.assertTrue(intent_readbacks)
                    self.assertFalse(any(intent_readbacks))
                if mode == "lost_intent_exhausted_read_budget":
                    self.assertTrue(any(intent_readbacks))
                    self.assertEqual(usage_attempts, [])
                if mode in ("lost_response", "usage_not_committed"):
                    self.assertTrue(usage_readbacks)
                    self.assertIs(any(usage_readbacks), mode == "lost_response")
                if mode == "oversized_append_responses":
                    self.assertTrue(any(usage_readbacks))
                if mode == "lost_response":
                    (effective_guard,) = flushed_guards
                    self.assertTrue(
                        any(guard is effective_guard for guard in restored_guards)
                    )
                if mode == "flush_failure":
                    self.assertEqual(len(flushed_guards), 1)
                    self.assertTrue(first["lease_released"])
                    self.assertEqual(first["coordinator_state"], "IDLE")
                self.assertEqual(len(requests), 1)
                retained = mode in (
                    "retained",
                    "summary_exceeds_limit",
                    "lost_response",
                    "lost_intent_response",
                    "oversized_append_responses",
                    "unbound_part",
                    "inline_growth_reserved",
                )
                first_usage = first["provider_usage"]
                self.assertIs(first_usage["dispatch_inventory_complete"], retained)
                self.assertEqual(first_usage["dispatched_attempts"], int(retained))
                for field, count in (("prompt_tokens", 23), ("completion_tokens", 7)):
                    self.assertEqual(
                        first_usage["tokens"][field]["complete_total"],
                        count if retained else None,
                    )
                    self.assertEqual(
                        first_usage["tokens"][field]["known_subtotal"],
                        count if retained else None,
                    )

                if mode == "unbound_part":
                    (line,) = usage_attempts
                    self.assertEqual(
                        [c["body"] for c in h.pr.comments if line in c["body"]],
                        [line],
                    )
                    h.pr.comments[:] = [
                        c for c in h.pr.comments if c["body"] not in intent_attempts
                    ]
                if mode == "lost_response_readback_unavailable":
                    self.assertTrue(unavailable_reads)
                    self.assertFalse(usage_readbacks)
                    (line,) = usage_attempts
                    self.assertEqual(
                        [c["body"] for c in h.pr.comments if line in c["body"]], [line]
                    )
                    readback_unavailable = False
                replay_small_pages = read_limit is not None
                readback_budget_drained = False
                rc, replay = self.invoke_v6(
                    h, "pull_request", run_id=5003, plan_sha=plan["plan_sha"]
                )
                self.assertEqual(rc, 0, replay)
                self.assertEqual(len(requests), 1)
                if mode == "unbound_part":
                    usage = replay["provider_usage"]
                    self.assertFalse(usage["dispatch_inventory_complete"])
                    self.assertEqual(usage["dispatched_attempts"], 0)
                    for field in ("prompt_tokens", "completion_tokens"):
                        self.assertIsNone(usage["tokens"][field]["known_subtotal"])
                        self.assertIsNone(usage["tokens"][field]["complete_total"])
                elif mode == "lost_response_readback_unavailable":
                    usage = replay["provider_usage"]
                    self.assertTrue(usage["dispatch_inventory_complete"])
                    self.assertEqual(usage["dispatched_attempts"], 1)
                    self.assertEqual(
                        usage["tokens"]["prompt_tokens"]["complete_total"], 23
                    )
                    self.assertEqual(
                        usage["tokens"]["completion_tokens"]["complete_total"], 7
                    )
                else:
                    self.assertEqual(replay["provider_usage"], first_usage)
                self.assertEqual(len(state_on_usage_write), expected_posts)
                self.assertEqual(len(intent_attempts), expected_intents)
                if replay_small_pages:
                    self.assertEqual(replay_page_sizes, {100, 12, 5, 1})

    def test_usage_keeps_the_unknown_first_transport_attempt(self):
        for rejected in (True, False):
            attempts = 0

            def retry_once(request, body, _prompt):
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    if rejected:
                        raise HTTPError(request.full_url, 503, "fixture", {}, None)
                    raise TimeoutError("fixture")
                return framed_response(
                    json.dumps(
                        {
                            "model": body["model"],
                            "response": '{"summary":"Retried the fixture.","comments":[]}',
                            "done": True,
                            "done_reason": "stop",
                            "prompt_eval_count": 17,
                            "eval_count": 4,
                        }
                    ).encode()
                )

            with (
                self.subTest(rejected=rejected),
                self.matrix_fixture(ROUTES[0], on_provider_prompt=retry_once) as (
                    h,
                    requests,
                ),
            ):
                plan = self.plan_event(h, "pull_request")
                rc, outcome = self.invoke_v6(
                    h, "pull_request", run_id=5002, plan_sha=plan["plan_sha"]
                )
                usage = outcome["provider_usage"]
                self.assertTrue(usage["dispatch_inventory_complete"], usage)
                self.assertEqual(usage["unknown_response_attempts"], int(not rejected))
                self.assertEqual(len(requests), 2 if rejected else 1)
                self.assertEqual(usage["dispatched_attempts"], len(requests))
                if not rejected:
                    self.assertEqual(rc, 1, outcome)
                    self.assertEqual(outcome["blocker"], "output_budget")
                    self.assertIsNone(
                        usage["tokens"]["prompt_tokens"]["known_subtotal"]
                    )
                    h.pr.run_status = "completed"
                    _, replay = self.invoke_v6(
                        h, "pull_request", run_id=5003, plan_sha=plan["plan_sha"]
                    )
                    self.assertEqual(len(requests), 1)
                    self.assertEqual(replay["provider_usage"], usage)
                    continue
                self.assertEqual(rc, 0, outcome)
                self.assertEqual(
                    usage["by_retry"]["transport"]["tokens"]["prompt_tokens"][
                        "complete_total"
                    ],
                    17,
                )
                self.assertEqual(usage["tokens"]["prompt_tokens"]["known_subtotal"], 17)
                self.assertIsNone(usage["tokens"]["prompt_tokens"]["complete_total"])

    def test_usage_survives_replay_and_distinct_same_head_rescan(self):
        def response(request, body, _prompt):
            answer = '{"summary":"Checked usage fixture.","comments":[]}'
            if request.full_url.endswith("/generate"):
                doc = {
                    "model": body["model"],
                    "response": answer,
                    "done": True,
                    "done_reason": "stop",
                    "prompt_eval_count": 30,
                    "eval_count": 10,
                }
            else:
                doc = {
                    "model": body["model"],
                    "provider": "Morph",
                    "usage": {
                        "prompt_tokens": 50,
                        "completion_tokens": 12,
                        "total_tokens": 62,
                        "prompt_tokens_details": {"cached_tokens": 5},
                        "completion_tokens_details": {"reasoning_tokens": 4},
                        "cost": 0.003,
                    },
                    "choices": [
                        {"finish_reason": "stop", "message": {"content": answer}}
                    ],
                }
            return framed_response(json.dumps(doc).encode())

        with self.matrix_fixture(ROUTES[0], on_provider_prompt=response) as (
            h,
            requests,
        ):
            rate_path = h.tmp / "fixture-rates.json"
            rate_path.write_text(
                json.dumps(
                    {
                        "schema": "reviewsensei:provider-rates:v1",
                        "version": "offline",
                        "rates": [
                            {
                                "provider": "cloud-ollama",
                                "model": ROUTES[0].model,
                                "effective_at_ms": 0,
                                "currency": "USD",
                                "uncached_input_per_million": "2",
                                "cached_input_per_million": "2",
                                "output_per_million": "5",
                            }
                        ],
                    }
                )
            )
            args = ["--provider-rates", str(rate_path)]
            plan = self.plan_event(h, "pull_request")
            rc, first = self.invoke_v6(
                h,
                "pull_request",
                run_id=5002,
                plan_sha=plan["plan_sha"],
                extra_args=args,
            )
            self.assertEqual(rc, 0, first)
            self.assertEqual(len(requests), 1)
            usage = first["provider_usage"]
            self.assertTrue(usage["dispatch_inventory_complete"], usage)
            self.assertEqual(
                usage["cost"]["estimated_complete_totals"], {"USD": "0.000110"}
            )
            self.assertEqual(usage["rate_table_version"], "offline")

            rc, replay = self.invoke_v6(
                h,
                "pull_request",
                run_id=5003,
                plan_sha=plan["plan_sha"],
                extra_args=args,
            )
            self.assertEqual(rc, 0, replay)
            self.assertEqual(len(requests), 1)
            self.assertEqual(replay["provider_usage"], usage)

            (h.tmp / ".reviewsensei.yml").write_text(
                _make_policy(ROUTES[2]), encoding="utf-8"
            )
            h.source_comment["body"] = "@reviewsensei rescan"
            plan = self.plan_event(h, "issue_comment")
            rc, second = self.invoke_v6(
                h,
                "issue_comment",
                run_id=5004,
                plan_sha=plan["plan_sha"],
                extra_args=args,
            )
            self.assertEqual(rc, 0, second)
            self.assertEqual(len(requests), 2)
            rescan = second["provider_usage"]
            self.assertTrue(rescan["dispatch_inventory_complete"], rescan)
            self.assertEqual(rescan["head_sha"], HEAD_A)
            self.assertEqual(rescan["dispatched_attempts"], 2)
            self.assertEqual(rescan["tokens"]["prompt_tokens"]["complete_total"], 80)
            self.assertEqual(
                rescan["tokens"]["inclusive_output_tokens"]["complete_total"], 22
            )
            self.assertEqual(rescan["tokens"]["total_tokens"]["known_subtotal"], 62)
            self.assertEqual(
                rescan["cost"]["estimated_known_subtotals"], {"USD": "0.000110"}
            )
            self.assertEqual(rescan["cost"]["actual_known_subtotals"], {"USD": "0.003"})
            self.assertEqual(len(rescan["by_operation"]), 2)

    def test_partial_coverage_withholds_approval_and_requires_attention(self):
        policy = _make_policy(ROUTES[0], artifacts="none", reviews="auto-approve")
        with self.matrix_fixture(ROUTES[0], policy_text=policy) as (h, requests):
            # Include a binary blob (NUL byte) without patch so fresh analysis coverage is partial.
            h.files.append(
                {
                    "filename": "assets/logo.png",
                    "status": "added",
                    "changes": 0,
                }
            )
            h.reassessment_head["assets/logo.png"] = "\x00PNG\x0d\x0a"
            plan = self.plan_event(h, "pull_request")
            rc, outcome = self.invoke_v6(
                h, "pull_request", plan_sha=plan["plan_sha"], run_id=5002
            )
            self.assertEqual(rc, 0, outcome)
            self.assertEqual(outcome["status"], "completed", outcome)
            self.assertEqual(outcome["check_conclusion"], "action_required")
            self.assertIsNone(outcome.get("approval_review_id"))
            self.assertEqual([r["state"] for r in h.pr.reviews], ["COMMENTED"])
            self.assertEqual(
                [c["conclusion"] for c in h.pr.check_runs], ["action_required"]
            )

    def test_lost_write_reconciles_native_review_without_artifacts_or_reinference(self):
        policy = _make_policy(ROUTES[0], artifacts="none", reviews="auto-approve")
        with self.matrix_fixture(ROUTES[0], policy_text=policy) as (h, requests):
            plan = self.plan_event(h, "pull_request")
            real_handle_app = h.pr.handle_app
            crashed_after_review = False

            def crash_after_native_review(call):
                nonlocal crashed_after_review
                resp = real_handle_app(call)
                if (
                    not crashed_after_review
                    and call["method"] == "POST"
                    and call["path"].endswith(f"/pulls/{PR_NUMBER}/reviews")
                    and resp[0] in (200, 201)
                ):
                    crashed_after_review = True
                    raise RuntimeError(
                        "simulated crash after native review before receipt"
                    )
                return resp

            h.pr.handle_app = crash_after_native_review
            with (
                patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_post_delivery",
                    side_effect=AssertionError("hard crash skips post_delivery"),
                ),
                patch.object(
                    h.coordinator,
                    "release",
                    side_effect=RuntimeError("simulated sudden death before release"),
                ),
                self.assertRaises(RuntimeError),
            ):
                self.invoke_v6(
                    h, "pull_request", plan_sha=plan["plan_sha"], run_id=5002
                )

            self.assertEqual(len(requests), 1)
            self.assertEqual(len(h.pr.reviews), 1)
            self.assertEqual(h.pr.reviews[0]["state"], "COMMENTED")
            self.assertEqual(h.store.state, "ACTIVE")
            records_before = [
                r for c in h.pr.comments for r in extract_v6_record_markers(c["body"])
            ]
            self.assertTrue(
                any(isinstance(r, OwnerMarkerRecord) for r in records_before)
            )
            self.assertTrue(
                any(
                    isinstance(r, WriteIntentRecord)
                    and r.effect_kind == "pr_review_publish"
                    for r in records_before
                )
            )
            self.assertFalse(
                any(isinstance(r, CompletionReceiptRecord) for r in records_before)
            )

            # Restart job (run_id=5003, artifacts=none): reconciles native review, 0 re-inference!
            requests.clear()
            h.pr.handle_app = real_handle_app
            h.pr.run_status = "completed"
            rc, outcome = self.invoke_v6(
                h, "pull_request", plan_sha=plan["plan_sha"], run_id=5003
            )
            self.assertEqual(rc, 0, outcome)
            self.assertEqual(outcome["status"], "completed", outcome)
            self.assertEqual(outcome["model_calls_started"], 0)
            self.assertEqual(requests, [])
            self.assertTrue(outcome["lease_released"])
            self.assertEqual(h.store.state, "IDLE")
            self.assertIn("/github/v6/lease/drain", [p for p, _ in h.store.calls])
            self.assertIn(
                "/github/v6/lease/complete-reconcile", [p for p, _ in h.store.calls]
            )
            self.assertEqual(
                [r["state"] for r in h.pr.reviews], ["COMMENTED", "APPROVED"]
            )
            self.assertEqual([c["conclusion"] for c in h.pr.check_runs], ["success"])
            records_after = [
                r for c in h.pr.comments for r in extract_v6_record_markers(c["body"])
            ]
            self.assertTrue(
                any(
                    isinstance(r, CompletionReceiptRecord)
                    and r.github_effect_id == h.pr.reviews[0]["id"]
                    for r in records_after
                )
            )

            # Unchanged-head replay (run_id=5004): zero calls and zero duplicate native writes.
            reviews_snapshot = copy.deepcopy(h.pr.reviews)
            checks_snapshot = copy.deepcopy(h.pr.check_runs)
            comments_snapshot = copy.deepcopy(h.pr.comments)
            rc_replay, outcome_replay = self.invoke_v6(
                h, "pull_request", plan_sha=plan["plan_sha"], run_id=5004
            )
            self.assertEqual(rc_replay, 0, outcome_replay)
            self.assertEqual(outcome_replay["model_calls_started"], 0)
            self.assertEqual(requests, [])
            self.assertEqual(h.pr.reviews, reviews_snapshot)
            self.assertEqual(h.pr.check_runs, checks_snapshot)
            self.assertEqual(h.pr.comments, comments_snapshot)

    def test_artifacts_diagnostics_and_mention_lost_write_reconciliation(self):
        policy = _make_policy(ROUTES[0], artifacts="diagnostics")
        with self.matrix_fixture(ROUTES[0], policy_text=policy) as (h, requests):
            plan = self.plan_event(h, "issue_comment")
            self.assertEqual(plan["artifacts"], "diagnostics")

            real_handle_app = h.pr.handle_app
            crashed_after_reply = False

            def crash_after_native_reply(call):
                nonlocal crashed_after_reply
                resp = real_handle_app(call)
                body = str((call.get("body") or {}).get("body", ""))
                if (
                    not crashed_after_reply
                    and call["method"] == "POST"
                    and call["path"].endswith(f"/issues/{PR_NUMBER}/comments")
                    and "<!-- reviewsensei:v6:effect " in body
                    and resp[0] in (200, 201)
                ):
                    crashed_after_reply = True
                    raise RuntimeError("simulated crash after native mention reply")
                return resp

            h.pr.handle_app = crash_after_native_reply
            with (
                patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_post_delivery",
                    side_effect=AssertionError("hard crash skips post_delivery"),
                ),
                patch.object(
                    h.coordinator,
                    "release",
                    side_effect=RuntimeError("simulated sudden death before release"),
                ),
                self.assertRaises(RuntimeError),
            ):
                self.invoke_v6(
                    h, "issue_comment", plan_sha=plan["plan_sha"], run_id=5002
                )

            self.assertEqual(len(requests), 1)
            self.assertEqual(h.store.state, "ACTIVE")
            native_replies_before = [
                c
                for c in h.pr.comments
                if c["body"].startswith("The matrix fixture was checked.")
            ]
            self.assertEqual(len(native_replies_before), 1)

            # Restart job (run_id=5003): adopts native reply, 0 re-inference, 0 duplicate reply.
            requests.clear()
            h.pr.handle_app = real_handle_app
            h.pr.run_status = "completed"
            rc, outcome = self.invoke_v6(
                h, "issue_comment", plan_sha=plan["plan_sha"], run_id=5003
            )
            self.assertEqual(rc, 0, outcome)
            self.assertEqual(outcome["status"], "completed", outcome)
            self.assertEqual(outcome["model_calls_started"], 0)
            self.assertEqual(requests, [])
            self.assertTrue(outcome["lease_released"])
            self.assertEqual(h.store.state, "IDLE")
            native_replies_after = [
                c
                for c in h.pr.comments
                if c["body"].startswith("The matrix fixture was checked.")
            ]
            self.assertEqual(len(native_replies_after), 1)
            receipts = [
                r
                for c in h.pr.comments
                for r in extract_v6_record_markers(c["body"])
                if isinstance(rec_or_r := r, CompletionReceiptRecord)
                and rec_or_r.github_effect_id == native_replies_before[0]["id"]
            ]
            self.assertEqual(len(receipts), 1)

    def test_record_ledger_marker_does_not_match_legacy_effect_without_tag(self):
        from review_sensei_github.v6_recovery_engine import (
            _effect_tag,
            _matches_effect_payload,
        )

        from tests.github.test_v6_wave2b_integration import APP_ID

        op_id = "v6:17:42:issue_reply:9001"
        payload_sha = "f" * 64
        record_comment = {
            "user": {"type": "Bot", "login": "reviewsensei[bot]"},
            "performed_via_github_app": {"id": APP_ID},
            "body": (
                f"<!-- reviewsensei:v6:record sha256={'0' * 64} "
                f'payload={{"operation_id":"{op_id}","payload_sha256":"{payload_sha}"}} -->\n'
                "ReviewSensei saved a ledger record."
            ),
        }
        self.assertFalse(
            _matches_effect_payload(
                record_comment,
                operation_id=op_id,
                payload_sha256=payload_sha,
                expected_app_id=APP_ID,
                expected_bot_login=None,
                expected_bot_user_id=None,
            )
        )
        tagged_comment = {
            **record_comment,
            "body": f"Reply.\n\n{_effect_tag(op_id, payload_sha)}",
        }
        self.assertTrue(
            _matches_effect_payload(
                tagged_comment,
                operation_id=op_id,
                payload_sha256=payload_sha,
                expected_app_id=APP_ID,
                expected_bot_login=None,
                expected_bot_user_id=None,
            )
        )


if __name__ == "__main__":
    if len(sys.argv) == 4:
        import review_sensei_github

        import review_sensei
        from tests.qualification.v6_qualification_transport import (
            _qualification_artifacts,
        )

        source, core_wheel, hosted_wheel = sys.argv[1:]
        for package in (review_sensei, review_sensei_github):
            if (
                not Path(package.__file__)
                .resolve()
                .is_relative_to(Path(sys.prefix).resolve())
            ):
                raise RuntimeError(
                    "Provider matrix qualification must import the candidate wheels"
                )
        _qualification_artifacts(
            {
                "review-sensei": hashlib.sha256(
                    Path(core_wheel).read_bytes()
                ).hexdigest(),
                "review-sensei-github": hashlib.sha256(
                    Path(hosted_wheel).read_bytes()
                ).hexdigest(),
            },
            source,
        )
        unittest.main(argv=[sys.argv[0]], verbosity=2)
    else:
        unittest.main(verbosity=2)
