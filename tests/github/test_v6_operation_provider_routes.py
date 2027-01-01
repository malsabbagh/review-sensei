"""Offline v6 workflow plan → operation → provider wire → PR-effect qualification."""

import hashlib
import json
import os
import sys
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from unittest.mock import patch

from review_sensei_github import v6_pilot_runner
from review_sensei_github.v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchOutputRecord,
    extract_v6_record_markers,
)
from review_sensei_github.v6_workflow_event import plan_workflow

from review_sensei.providers.ollama import OllamaProvider
from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.providers.openrouter import OpenRouterProvider
from review_sensei.providers.registry import ProviderSettings, default_registry
from tests.github.test_v6_wave2b_integration import (
    HEAD_A,
    PR_NUMBER,
    REPO_ID,
    _Wave2BHarness,
)
from tests.support.framed_response import fixture_chat_adapter, framed_response


@dataclass(frozen=True)
class Route:
    backend: str
    model: str
    endpoint: str
    credential: str


ROUTES = (
    Route(
        "cloud-ollama",
        "deepseek-v4.1-flash:cloud",
        "https://ollama.com/api/generate",
        "OLLAMA_API_KEY",
    ),
    Route("local-ollama", "qwen3.5:4b", "http://127.0.0.1:11434/api/generate", ""),
    Route(
        "openrouter",
        "deepseek/deepseek-v4.1-flash",
        "https://openrouter.ai/api/v1/chat/completions",
        "OPENROUTER_API_KEY",
    ),
    Route(
        "openai-compatible",
        "gpt-4o-mini",
        "https://api.openai.com/v1/chat/completions",
        "OPENAI_API_KEY",
    ),
)
REVIEWS = ("pull_request", "workflow_dispatch")
MENTIONS = ("issue_comment", "pull_request_review_comment")
EVENTS = REVIEWS + MENTIONS
KEYS = {
    route.credential: f"fixture-only-{route.backend}-sentinel"
    for route in ROUTES
    if route.credential
}
KEYS["OPENAI_COMPATIBLE_API_KEY"] = "fixture-only-gateway-sentinel"


class InstalledOperationProviderRoutesTest(unittest.TestCase):
    @contextmanager
    def fixture(
        self, route, kind, *, edit_response=None, http_status=200, content_type=None
    ):
        h = _Wave2BHarness()
        try:
            h.setUp()
            question = "@sensei What does the validation change?"
            h.source_comment["body"] = question
            # Re-enable the real registry for conversations; the shared harness
            # otherwise supplies a stub provider. Only replace HTTP at the wire.
            h.registry.side_effect = default_registry
            # The fixture already supplies immutable blobs to the CLI entry. Use
            # that same snapshot for the coordinator's subsequent workflow reads.
            git_transport = v6_pilot_runner.UrllibGitHubTransport()
            old_read = h.pr.handle_wf

            def workflow_read(call):
                if "/compare/" in call["path"] or "/git/" in call["path"]:
                    return git_transport.request(**call)
                return old_read(call)

            h.pr.handle_wf = workflow_read
            # The remote simulator defaults an omitted commit_id to its
            # current head. Capture the actual request before that default.
            h.approval_targets = []
            handle_app = h.pr.handle_app

            def record_approval(call):
                body = call.get("body") or {}
                if (
                    call["method"] == "POST"
                    and call["path"].endswith(f"/pulls/{PR_NUMBER}/reviews")
                    and body.get("event") == "APPROVE"
                ):
                    h.approval_targets.append(body.get("commit_id"))
                return handle_app(call)

            h.pr.handle_app = record_approval
            h.sandbox.enter_context(
                patch(
                    "socket.socket.connect",
                    side_effect=AssertionError("unexpected network"),
                )
            )
            h.sandbox.enter_context(patch.dict(os.environ, KEYS))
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
            policy = (
                f"schema: 1\ninference:\n  backend: {route.backend}\n  model: {route.model}\n"
                "github:\n  writes: true\n  automatic_reviews: true\n  reviews: auto-approve\n  mentions: true\n"
                "advanced:\n  egress:\n    allow_data_egress: true\n"
            )
            if route.backend == "openrouter":
                policy += "  routing:\n    upstream_provider: morph\n"
            if route.credential == "OPENAI_COMPATIBLE_API_KEY":
                policy += (
                    "  endpoint:\n    base_url: https://gateway.example.invalid/v1\n"
                    "    allow_custom_endpoint: true\n"
                    "    credential_env: OPENAI_COMPATIBLE_API_KEY\n"
                )
            (h.tmp / ".reviewsensei.yml").write_text(policy, encoding="utf-8")
            requests = []
            h.wire_efforts = []
            h.wire_caps = []

            def respond(request, **kwargs):
                body = json.loads(request.data)
                requests.append(request.full_url)
                h.wire_efforts.append(body.get("reasoning_effort"))
                h.wire_caps.append(
                    {
                        key: body[key]
                        for key in ("max_completion_tokens", "max_tokens")
                        if key in body
                    }
                )
                self.assertEqual(request.full_url, route.endpoint)
                self.assertEqual(request.method, "POST")
                self.assertEqual(body["model"], route.model)
                self.assertEqual(
                    request.get_header("Authorization"),
                    f"Bearer {KEYS[route.credential]}" if route.credential else None,
                )
                for sentinel in KEYS.values():
                    self.assertNotIn(sentinel, request.data.decode())
                if route.backend == "openrouter":
                    self.assertEqual(
                        body["provider"],
                        {
                            "order": ["morph"],
                            "allow_fallbacks": False,
                            "require_parameters": True,
                            "data_collection": "deny",
                            "zdr": True,
                        },
                    )
                prompt = body.get("prompt") or json.dumps(body["messages"])
                if kind in REVIEWS:
                    self.assertIn("src/a.py", prompt)
                    answer = {"summary": "Checked the route fixture.", "comments": []}
                else:
                    self.assertIn("What does the validation change?", prompt)
                    answer = {
                        "body": "The route fixture was checked.",
                        "resolve": False,
                    }
                encoded = json.dumps(answer)
                envelope = (
                    {
                        "model": route.model,
                        "response": encoded,
                        "done": True,
                        "done_reason": "stop",
                        "eval_count": 1,
                    }
                    if route.backend in {"cloud-ollama", "local-ollama"}
                    else {
                        "model": route.model,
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
                if edit_response is not None:
                    edit_response(envelope)
                response = framed_response(
                    json.dumps(envelope).encode(),
                    200 if http_status is None else http_status,
                )
                if http_status is None:
                    response.status = None
                if content_type is not None:
                    response.headers["Content-Type"] = content_type
                return response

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
        finally:
            h.doCleanups()

    def plan(self, h, kind):
        event = h.tmp / "planning-event.json"
        event.write_text(json.dumps(h._event(kind)), encoding="utf-8")
        output = h.tmp / "planning-output"
        env = {
            "GITHUB_EVENT_NAME": kind,
            "EVENT_KIND": kind,
            "REPOSITORY": h.slug,
            "REPOSITORY_ID": str(REPO_ID),
            "PULL_REQUEST": str(PR_NUMBER),
            "HEAD_SHA": ""
            if kind in {"issue_comment", "workflow_dispatch"}
            else HEAD_A,
            "GITHUB_EVENT_PATH": str(event),
            "GITHUB_REF": "refs/heads/main"
            if kind in {"issue_comment", "workflow_dispatch"}
            else f"refs/pull/{PR_NUMBER}/merge",
            "POLICY_ROOT": str(h.tmp),
            "GITHUB_OUTPUT": str(output),
        }
        with patch.dict(os.environ, env):
            plan_workflow()
        return dict(line.split("=", 1) for line in output.read_text().splitlines())

    def test_first_party_empty_findings_require_a_complete_generation(self):
        # Use the exact snapshot in the installation guide. A response that
        # silently resolves an alias is not proof of the requested route.
        route = Route(
            "openai",
            "gpt-5.4-mini-2026-03-17",
            "https://api.openai.com/v1/chat/completions",
            "OPENAI_API_KEY",
        )

        def large_completion(reply):
            reply["usage"].update(completion_tokens=20000, total_tokens=20020)

        def details(**counts):
            return lambda r: r["usage"].update(completion_tokens_details=counts)

        def prompt(**counts):
            return lambda r: r["usage"].update(prompt_tokens_details=counts)

        def filters(**categories):
            return lambda r: r["choices"][0].update(content_filter_results=categories)

        def choice(index):
            return lambda r: r["choices"][0].update(index=index)

        def prompt_flag(value):
            return lambda r: r.update(
                prompt_filter_results=[
                    {
                        "prompt_index": 0,
                        "filtered": value,
                        "content_filter_results": {"hate": {"filtered": False}},
                    }
                ]
            )

        def indexed(*indexes):
            return lambda r: r.update(
                prompt_filter_results=[
                    {
                        "prompt_index": index,
                        "content_filter_results": {"hate": {"filtered": False}},
                    }
                    for index in indexes
                ]
            )

        default_cap = ProviderSettings(name=route.backend).wire_output_tokens
        self.assertIsInstance(default_cap, int)

        def at_default_cap(extra):
            def edit(reply):
                usage = reply["usage"]
                usage["completion_tokens"] = default_cap + extra
                usage["total_tokens"] = (
                    usage["prompt_tokens"] + usage["completion_tokens"]
                )

            return edit

        for case, edit in (
            ("complete", lambda r: r.update(model="gpt-5.4-mini-2026-03-17")),
            ("explicit reasoning", None),
            (
                "alias resolved to snapshot",
                lambda r: r.update(model="gpt-5.1-2025-11-13"),
            ),
            ("event stream", None),
            ("requested choice", choice(0)),
            ("another choice", choice(1)),
            ("negative choice", choice(-1)),
            ("boolean choice", choice(False)),
            ("float choice", choice(0.0)),
            ("null choice", choice(None)),
            ("string choice", choice("0")),
            ("completion object", lambda r: r.update(object="chat.completion")),
            ("chunk", lambda r: r.update(object="chat.completion.chunk")),
            ("wrong object", lambda r: r.update(object="response")),
            ("streaming", lambda r: r.update(stream=True)),
            ("delta", lambda r: r["choices"][0].update(delta={})),
            ("null delta", lambda r: r["choices"][0].update(delta=None)),
            ("unfiltered", filters(hate={"filtered": False, "severity": "safe"})),
            ("unknown extension", filters(vendor_tag=True, another_field="value")),
            ("scalar category", filters(hate=True)),
            ("null category", filters(sexual=None)),
            ("list category", filters(self_harm=[])),
            ("missing flag", filters(violence={"severity": "safe"})),
            (
                "invalid detection",
                filters(jailbreak={"detected": "no", "filtered": False}),
            ),
            ("invalid blocklist", filters(custom_blocklists=[False])),
            (
                "filtered blocklist",
                filters(custom_blocklists=[{"filtered": True, "id": "x"}]),
            ),
            (
                "allowed blocklist",
                filters(custom_blocklists=[{"filtered": False, "id": "x"}]),
            ),
            ("invalid prompt entry", lambda r: r.update(prompt_filter_results=[False])),
            ("different prompt", indexed(1)),
            ("unfiltered prompt wrapper", prompt_flag(False)),
            ("filtered prompt wrapper", prompt_flag(True)),
            ("null prompt flag", prompt_flag(None)),
            ("numeric prompt flag", prompt_flag(0)),
            ("text prompt flag", prompt_flag("false")),
            ("filtered response wrapper", lambda r: r.update(filtered=True)),
            (
                "filtered choice wrapper",
                lambda r: r["choices"][0].update(filtered=True),
            ),
            (
                "filtered message wrapper",
                lambda r: r["choices"][0]["message"].update(filtered=True),
            ),
            ("negative prompt index", indexed(-1)),
            ("duplicate prompt", indexed(0, 0)),
            ("boolean prompt index", indexed(False)),
            ("float prompt index", indexed(0.0)),
            ("null prompt index", indexed(None)),
            ("text prompt index", indexed("0")),
            (
                "clear unindexed prompt",
                lambda r: r.update(
                    prompt_filter_results=[
                        {"content_filter_results": {"hate": {"filtered": False}}}
                    ]
                ),
            ),
            (
                "missing prompt result",
                lambda r: r.update(prompt_filter_results=[{"prompt_index": 0}]),
            ),
            (
                "empty prompt entry",
                lambda r: r.update(prompt_filter_results=[{}]),
            ),
            (
                "null prompt result",
                lambda r: r.update(
                    prompt_filter_results=[{"content_filter_results": None}]
                ),
            ),
            (
                "mixed prompt results",
                lambda r: r.update(
                    prompt_filter_results=[
                        {"content_filter_results": {"hate": {"filtered": False}}},
                        {"prompt_index": 1},
                    ]
                ),
            ),
            (
                "clear prompt result",
                lambda r: r.update(
                    prompt_filter_results=[
                        {
                            "prompt_index": 0,
                            "content_filter_results": {"hate": {"filtered": False}},
                        }
                    ]
                ),
            ),
            (
                "invalid prompt filter",
                lambda r: r.update(
                    prompt_filter_results=[{"content_filter_results": {"hate": "safe"}}]
                ),
            ),
            (
                "filtered",
                filters(hate={"filtered": False}, violence={"filtered": True}),
            ),
            ("invalid flag", filters(hate={"filtered": "false"})),
            (
                "malformed filters",
                lambda r: r["choices"][0].update(content_filter_results=True),
            ),
            ("blocklist", filters(custom_blocklists={"details": [{"filtered": True}]})),
            (
                "prompt filtered",
                lambda r: r.update(
                    prompt_filter_results=[
                        {"content_filter_results": {"hate": {"filtered": True}}}
                    ]
                ),
            ),
            ("cached prompt", prompt(cached_tokens=20, text_tokens=20)),
            (
                "invalid prompt details",
                lambda r: r["usage"].update(prompt_tokens_details=[]),
            ),
            ("cached too many", prompt(cached_tokens=21)),
            ("negative audio", prompt(audio_tokens=-1)),
            ("boolean write", prompt(cache_write_tokens=True)),
            ("text too many", prompt(text_tokens=21)),
            ("invalid image", prompt(image_tokens="1")),
            ("modality total", prompt(text_tokens=20, image_tokens=1)),
            ("non-JSON NaN", lambda r: r.update(extra={"ignored": float("nan")})),
            ("non-JSON infinity", lambda r: r.update(extra=[float("inf")])),
            ("non-JSON negative infinity", lambda r: r.update(extra=-float("inf"))),
            ("partial HTTP", None),
            ("missing HTTP status", None),
            ("missing role", lambda r: r["choices"][0]["message"].pop("role")),
            ("tool role", lambda r: r["choices"][0]["message"].update(role="tool")),
            ("user role", lambda r: r["choices"][0]["message"].update(role="user")),
            (
                "zero completion",
                lambda r: r["usage"].update(completion_tokens=0, total_tokens=20),
            ),
            (
                "zero prompt",
                lambda r: r["usage"].update(prompt_tokens=0, total_tokens=8),
            ),
            (
                "no calls",
                lambda r: r["choices"][0]["message"].update(
                    refusal=None, tool_calls=[], function_call=None
                ),
            ),
            (
                "false refusal",
                lambda r: r["choices"][0]["message"].update(refusal=False),
            ),
            (
                "filtered completion",
                lambda r: r["choices"][0].update(finish_reason="content_filter"),
            ),
            (
                "explicit refusal",
                lambda r: r["choices"][0]["message"].update(refusal="Declined"),
            ),
            (
                "function tool call",
                lambda r: r["choices"][0]["message"].update(
                    tool_calls=[
                        {
                            "id": "call_fixture",
                            "type": "function",
                            "function": {"name": "lookup", "arguments": "{}"},
                        }
                    ]
                ),
            ),
            (
                "false tools",
                lambda r: r["choices"][0]["message"].update(tool_calls=False),
            ),
            (
                "empty function",
                lambda r: r["choices"][0]["message"].update(function_call={}),
            ),
            (
                "no incomplete details",
                lambda r: (
                    r.update(incomplete_details=None),
                    r["choices"][0].update(incomplete_details=None),
                    r["choices"][0]["message"].update(incomplete_details=None),
                ),
            ),
            ("incomplete envelope", lambda r: r.update(incomplete_details={})),
            (
                "incomplete choice",
                lambda r: r["choices"][0].update(
                    incomplete_details={"reason": "length"}
                ),
            ),
            (
                "incomplete message",
                lambda r: r["choices"][0]["message"].update(incomplete_details={}),
            ),
            (
                "false incomplete message",
                lambda r: r["choices"][0]["message"].update(incomplete_details=False),
            ),
            ("length", lambda r: r["choices"][0].update(finish_reason="length")),
            ("missing finish", lambda r: r["choices"][0].pop("finish_reason")),
            ("missing model", lambda r: r.pop("model")),
            ("other model", lambda r: r.update(model="unexpected-model")),
            ("missing usage", lambda r: r.pop("usage")),
            ("partial usage", lambda r: r["usage"].pop("total_tokens")),
            ("bool usage", lambda r: r["usage"].update(prompt_tokens=True)),
            ("too large", lambda r: r["usage"].update(total_tokens=2**64)),
            ("inconsistent", lambda r: r["usage"].update(total_tokens=29)),
            ("one visible token", details(reasoning_tokens=7)),
            (
                "one accepted text token",
                details(
                    reasoning_tokens=6,
                    rejected_prediction_tokens=1,
                    text_tokens=1,
                    accepted_prediction_tokens=1,
                ),
            ),
            ("only hidden", details(reasoning_tokens=7, rejected_prediction_tokens=1)),
            ("only rejected", details(rejected_prediction_tokens=8)),
            ("negative rejected", details(rejected_prediction_tokens=-1)),
            ("boolean rejected", details(rejected_prediction_tokens=True)),
            ("only audio", details(audio_tokens=8)),
            ("zero text", details(text_tokens=0)),
            ("too much text", details(text_tokens=2, reasoning_tokens=7)),
            ("too many accepted", details(text_tokens=1, accepted_prediction_tokens=2)),
            (
                "all reasoning",
                lambda r: r["usage"].update(
                    completion_tokens_details={"reasoning_tokens": 8}
                ),
            ),
            (
                "impossible reasoning count",
                lambda r: r["usage"].update(
                    completion_tokens_details={"reasoning_tokens": 9}
                ),
            ),
            ("at implicit cap", at_default_cap(0)),
            ("over implicit cap", at_default_cap(1)),
            ("over cap", large_completion),
            ("higher cap", large_completion),
            ("provider default", large_completion),
            (
                "provider default truncated",
                lambda r: r["choices"][0].update(finish_reason="length"),
            ),
        ):
            selected = route
            if case == "alias resolved to snapshot":
                selected = replace(route, model="gpt-5.1")
            elif case == "explicit reasoning":
                selected = replace(route, model="gpt-6.2-sol")
            effort = "medium" if selected is not route else None
            environment = {"SENSEI_REVIEW_PRIMARY_REASONING": effort} if effort else {}
            cap = {
                "over cap": "2048",
                "higher cap": "32768",
                "provider default": "provider_default",
                "provider default truncated": "provider_default",
            }.get(case)
            if cap is not None:
                environment["SENSEI_REVIEW_PRIMARY_MAX_OUTPUT_TOKENS"] = cap
            with (
                self.subTest(case=case),
                self.fixture(
                    selected,
                    "pull_request",
                    edit_response=edit,
                    http_status={"partial HTTP": 206, "missing HTTP status": None}.get(
                        case, 200
                    ),
                    content_type="text/event-stream"
                    if case == "event stream"
                    else "application/json",
                ) as (
                    h,
                    requests,
                ),
                patch.dict(os.environ, environment),
            ):
                if cap is None:
                    os.environ.pop("SENSEI_REVIEW_PRIMARY_MAX_OUTPUT_TOKENS", None)
                plan = self.plan(h, "pull_request")
                self.assertEqual(plan["credential"], route.credential)
                with patch.dict(os.environ, {"V6_EXPECTED_PLAN_SHA": plan["plan_sha"]}):
                    rc, outcome = h._invoke_cli("pull_request")
                self.assertEqual(requests, [route.endpoint])
                self.assertEqual(h.wire_efforts, [effort])
                expected = {"max_completion_tokens": default_cap}
                if cap is not None:
                    expected = (
                        {}
                        if cap == "provider_default"
                        else {"max_completion_tokens": int(cap)}
                    )
                self.assertEqual(h.wire_caps, [expected])
                states = [r["state"] for r in h.pr.reviews]
                (check,) = h.pr.check_runs
                self.assertEqual(check["name"], "ReviewSensei")
                self.assertEqual(check["head_sha"], HEAD_A)
                self.assertEqual(check["id"], outcome["check_run_id"])
                self.assertEqual(check["status"], "completed")
                self.assertEqual(check["conclusion"], outcome["check_conclusion"])
                batches = [
                    record
                    for comment in h.pr.comments
                    for record in extract_v6_record_markers(
                        comment["body"], strict=True
                    )
                    if isinstance(record, (BatchAttemptRecord, BatchOutputRecord))
                ]
                self.assertEqual(len(batches), 1, case)
                self.assertEqual(batches[0].provider_calls, 1)
                self.assertEqual(outcome["operation_model_calls_total"], 1)
                if case in {
                    "complete",
                    "explicit reasoning",
                    "requested choice",
                    "completion object",
                    "unfiltered",
                    "unknown extension",
                    "allowed blocklist",
                    "clear prompt result",
                    "clear unindexed prompt",
                    "unfiltered prompt wrapper",
                    "cached prompt",
                    "no calls",
                    "no incomplete details",
                    "at implicit cap",
                    "higher cap",
                    "provider default",
                    "one visible token",
                    "one accepted text token",
                }:
                    self.assertEqual(rc, 0, outcome)
                    self.assertEqual(states, ["COMMENTED", "APPROVED"])
                    self.assertEqual(h.approval_targets, [HEAD_A])
                    self.assertEqual(outcome["check_conclusion"], "success")
                    self.assertIsInstance(batches[0], BatchOutputRecord)
                else:
                    self.assertNotEqual(rc, 0, outcome)
                    self.assertEqual(states, [], case)
                    self.assertEqual(h.approval_targets, [])
                    self.assertEqual(check["conclusion"], "action_required")
                    self.assertEqual(outcome["model_calls_started"], 1)
                    self.assertIsInstance(batches[0], BatchAttemptRecord)

    def test_gateway_truncated_empty_review_charges_attempt_without_verdict(self):
        for finish in ("stop", "length"):
            with self.subTest(finish=finish):
                self._check_gateway_completion(finish)

    def _check_gateway_completion(self, finish):
        route = Route(
            "openai-compatible",
            "gateway-model",
            "https://gateway.example.invalid/v1/chat/completions",
            "OPENAI_COMPATIBLE_API_KEY",
        )
        with self.fixture(
            route,
            "pull_request",
            edit_response=lambda reply: reply["choices"][0].update(
                finish_reason=finish
            ),
        ) as (h, requests):
            plan = self.plan(h, "pull_request")
            self.assertEqual(plan["credential"], route.credential)
            with patch.dict(os.environ, {"V6_EXPECTED_PLAN_SHA": plan["plan_sha"]}):
                rc, outcome = h._invoke_cli("pull_request")
            self.assertEqual(requests, [route.endpoint])
            (check,) = h.pr.check_runs
            self.assertEqual(check["name"], "ReviewSensei")
            self.assertEqual(check["head_sha"], HEAD_A)
            self.assertEqual(check["id"], outcome["check_run_id"])
            self.assertEqual(check["status"], "completed")
            self.assertEqual(check["conclusion"], outcome["check_conclusion"])
            self.assertEqual(outcome["operation_model_calls_total"], 1)
            (attempt,) = [
                record
                for comment in h.pr.comments
                for record in extract_v6_record_markers(comment["body"], strict=True)
                if isinstance(record, (BatchAttemptRecord, BatchOutputRecord))
            ]
            self.assertEqual(attempt.provider_calls, 1)
            if finish == "stop":
                self.assertEqual(rc, 0, outcome)
                self.assertEqual(h.approval_targets, [HEAD_A])
                self.assertEqual(check["conclusion"], "success")
                self.assertIsInstance(attempt, BatchOutputRecord)
                self.assertEqual(
                    [r["state"] for r in h.pr.reviews], ["COMMENTED", "APPROVED"]
                )
            else:
                self.assertNotEqual(rc, 0, outcome)
                self.assertEqual(check["conclusion"], "action_required")
                self.assertIsInstance(attempt, BatchAttemptRecord)
                self.assertEqual(h.pr.reviews, [])
                self.assertEqual(h.approval_targets, [])

    def test_reviews_and_mentions_use_only_the_selected_route(self):
        for route in ROUTES:
            for kind in EVENTS:
                with (
                    self.subTest(backend=route.backend, event=kind),
                    self.fixture(route, kind) as (h, requests),
                ):
                    plan = self.plan(h, kind)
                    self.assertEqual(plan["enabled"], "true")
                    self.assertEqual(plan["credential"], route.credential)
                    self.assertEqual(plan["head_sha"], HEAD_A)
                    with patch.dict(
                        os.environ, {"V6_EXPECTED_PLAN_SHA": plan["plan_sha"]}
                    ):
                        rc, outcome = h._invoke_cli(kind)
                    self.assertEqual(rc, 0, outcome)
                    self.assertEqual(outcome["status"], "completed", outcome)
                    self.assertEqual(requests, [route.endpoint], outcome)
                    effects = (
                        h.pr.comments
                        if kind == "issue_comment"
                        else h.pr.review_comments
                    )
                    if kind in REVIEWS:
                        self.assertIn(
                            "Checked the route fixture.", h.pr.reviews[0]["body"]
                        )
                        # Routing is not live qualification: never mint OpenRouter approval here.
                        if route.backend == "openrouter":
                            self.assertEqual(
                                [r["state"] for r in h.pr.reviews], ["COMMENTED"]
                            )
                            self.assertIn(
                                "qualification_unverified",
                                outcome["post_delivery_diagnostics"],
                            )
                        else:
                            self.assertEqual(
                                [r["state"] for r in h.pr.reviews],
                                ["COMMENTED", "APPROVED"],
                            )
                    else:
                        self.assertTrue(
                            any(
                                c["body"].startswith("The route fixture was checked.")
                                for c in effects
                            ),
                            outcome,
                        )
                    self.assert_no_secret_outputs(h, outcome)

    def test_missing_selected_key_never_falls_back(self):
        for route in (route for route in ROUTES if route.credential):
            for kind in EVENTS:
                with (
                    self.subTest(backend=route.backend, event=kind),
                    self.fixture(route, kind) as (h, requests),
                ):
                    # Leave all unrelated credentials in the process.
                    del os.environ[route.credential]
                    self.assertTrue(set(KEYS) - {route.credential} <= set(os.environ))
                    _, outcome = h._invoke_cli(kind)
                    self.assertEqual(requests, [])
                    self.assertIn("v6_missing_provider_credential", json.dumps(outcome))
                    self.assertFalse(h.pr.reviews)
                    self.assertFalse(h.pr.review_comments)
                    self.assert_no_secret_outputs(h, outcome)

    def test_unauthorized_mentions_have_no_provider_or_write(self):
        for kind in MENTIONS:
            with (
                self.subTest(event=kind),
                self.fixture(ROUTES[0], kind) as (h, requests),
            ):
                h.source_comment["author_association"] = "NONE"
                rc, outcome = h._invoke_cli(kind)
                self.assertNotEqual(rc, 0)
                self.assertIn("v6_mention_unauthorized", outcome["stderr"])
                self.assertEqual(requests, [])
                self.assertEqual(h.store.calls, [])
                self.assertEqual(
                    (h.pr.comments, h.pr.review_comments, h.pr.reviews), ([], [], [])
                )

    def assert_no_secret_outputs(self, h, outcome):
        retained = json.dumps(
            [outcome, h.pr.comments, h.pr.review_comments, h.pr.reviews, h.store.calls]
        )
        retained += "".join(stream.getvalue() for stream in h.cli_streams)
        for file in h.tmp.rglob("*"):
            if file.is_file():
                retained += file.read_text(encoding="utf-8", errors="replace")
        for secret in KEYS.values():
            self.assertNotIn(secret, retained)


if __name__ == "__main__":
    # The CI entry point must exercise these exact non-editable wheels, not an
    # editable checkout or whichever release happens to be installed.
    import review_sensei_github

    import review_sensei
    from tests.qualification.v6_qualification_transport import _qualification_artifacts

    source, core_wheel, hosted_wheel = sys.argv[1:]
    for package in (review_sensei, review_sensei_github):
        if (
            not Path(package.__file__)
            .resolve()
            .is_relative_to(Path(sys.prefix).resolve())
        ):
            raise RuntimeError(
                "Provider qualification must import the candidate wheels"
            )
    _qualification_artifacts(
        {
            "review-sensei": hashlib.sha256(Path(core_wheel).read_bytes()).hexdigest(),
            "review-sensei-github": hashlib.sha256(
                Path(hosted_wheel).read_bytes()
            ).hexdigest(),
        },
        source,
    )
    unittest.main(argv=[sys.argv[0]], verbosity=2)
