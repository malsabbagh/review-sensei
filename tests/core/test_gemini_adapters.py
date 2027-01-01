"""Gemini wire bounds, choice validation, and configuration boundaries."""

from __future__ import annotations

import io
import json
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from review_sensei.configuration import parse_configuration_text, resolve_inference
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_execution import DecisionExecution
from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.hosted import plan_hosted_execution
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import capture_provider_usage
from review_sensei.providers.decision import default_decision_registry
from review_sensei.providers.gemini import GEMINI_BASE_URL, GeminiProvider
from review_sensei.providers.registry import ProviderSettings, default_registry
from review_sensei.request_gateway import (
    BoundedInMemoryRequestCache,
    with_request_cache,
)
from review_sensei.request_packing import (
    RequestHeld,
    dispatch_decision,
    dispatch_primary,
)
from review_sensei.review_decision_contract import (
    ReviewDecisionQuestion,
    ReviewDecisionRequest,
)
from tests.core.test_review_decision_adapters import http_response
from tests.support.provider_common_flow_contract import assert_transport_admission


class GeminiAdapterTests(unittest.TestCase):
    def setUp(self):
        self.settings = DecisionConfiguration(
            enabled=True,
            provider="gemini",
            model="gemini-decision-1",
            allow_remote=True,
            api_key_env="DECISION_GEMINI_KEY",
            timeout_ms=5000,
        )
        self.adapter = default_decision_registry().create(
            self.settings, {"DECISION_GEMINI_KEY": "synthetic-key"}
        )
        self.request = ReviewDecisionRequest(
            '{"new_finding":{"witnesses":{"line_2":"count = step"}}}',
            (
                ReviewDecisionQuestion(
                    "prior_1",
                    "prior_1",
                    "Select a supplied witness or abstain.",
                    ("line_2", "distinct_operations", "uncertain"),
                ),
            ),
            self.settings.provider,
            self.settings.model,
        )
        self.choice = {
            "type": "choice",
            "choice": "uncertain",
            "probabilities": {
                "line_2": 0.1,
                "distinct_operations": 0.3,
                "uncertain": 0.6,
            },
            "confidence": 0.6,
        }

    def work(self, *, tracker=None, settings=None):
        return DecisionExecution(
            tracker or ResourceBudgetTracker(ResourceBudget.create()),
            settings or self.settings,
            8,
        )

    def test_decision_usage_distinguishes_reported_total_from_absence(self):
        for total in (None, 0):
            usage = {"total_input_tokens": 0, "total_output_tokens": 0}
            if total is not None:
                usage["total_tokens"] = total
            with (
                self.subTest(total=total),
                capture_provider_usage() as scope,
                patch(
                    "review_sensei.providers.gemini.GeminiAPI.post",
                    return_value=json.dumps(
                        {"answers": {"prior_1": self.choice}, "usage": usage}
                    ),
                ),
            ):
                dispatch_decision(self.adapter, self.request, self.work())
                (row,) = scope.snapshot()
                self.assertEqual(row.token_counts()["total_tokens"], total)

    def test_decision_usage_reports_cache_and_separate_thoughts(self):
        raw = json.dumps(
            {
                "answers": {"prior_1": self.choice},
                "usage": {
                    "total_input_tokens": 10,
                    "total_cached_tokens": 3,
                    "total_output_tokens": 0,
                    "total_thought_tokens": 4,
                    "total_tokens": 14,
                },
            }
        )
        with (
            capture_provider_usage() as scope,
            patch("review_sensei.providers.gemini.GeminiAPI.post", return_value=raw),
        ):
            dispatch_decision(self.adapter, self.request, self.work())
        (row,) = scope.snapshot()
        self.assertEqual(row.tokens.cached_prompt_tokens, 3)
        self.assertEqual(row.tokens.reasoning_tokens, 4)
        self.assertEqual(row.tokens.completion_tokens, 0)
        self.assertIs(row.tokens.reasoning_in_completion, False)
        self.assertEqual(row.tokens.total_tokens, 14)

    def test_primary_and_decision_post_the_admitted_wire_on_their_bound_routes(self):
        posts = []

        def respond(request, *, timeout):
            assert_transport_admission(request)
            posts.append((request.full_url, len(request.data)))
            self.assertGreater(timeout, 0)
            if request.full_url.endswith("/decisions"):
                result = {"answers": {"prior_1": self.choice}}
            else:
                result = {
                    "candidates": [
                        {
                            "finishReason": "STOP",
                            "content": {"parts": [{"text": "Synthetic review"}]},
                        }
                    ]
                }
            response = io.BytesIO(json.dumps(result).encode())
            response.status = 200
            return response

        primary = GeminiProvider(model="gemini-2.5-flash", api_key="synthetic-key")
        request = ProviderRequest(prompt='é 🐙 quoted "value" ' + chr(92))
        tracker = ResourceBudgetTracker(ResourceBudget.create())
        wire = primary.encode_request(request)
        tracker.request_window_bytes = len(wire.body) - 1
        with (
            patch.object(primary._api, "_opener", SimpleNamespace(open=respond)),
            patch.object(self.adapter._api, "_opener", SimpleNamespace(open=respond)),
        ):
            with self.assertRaisesRegex(RequestHeld, "prompt_budget"):
                dispatch_primary(primary, request, tracker)
            self.assertEqual(posts, [])
            tracker.request_window_bytes += 1
            dispatch_primary(primary, request, tracker)
            work = self.work()
            self.adapter.evaluate(self.request, work)
        self.assertEqual(
            posts,
            [
                (wire.endpoint, len(wire.body)),
                (f"{GEMINI_BASE_URL}/decisions", work.input_bytes),
            ],
        )
        self.assertEqual((tracker.provider_calls, work.calls), (1, 1))

    def test_native_witness_and_abstention_are_bound_to_the_requested_options(self):
        for choice in ("line_2", "distinct_operations", "uncertain"):
            with self.subTest(choice=choice):
                answer = {
                    **self.choice,
                    "choice": choice,
                    "confidence": 1,
                    "probabilities": {
                        c: int(c == choice) for c in self.request.questions[0].choices
                    },
                }
                with patch(
                    "review_sensei.providers.gemini.GeminiAPI.post",
                    return_value=json.dumps({"answers": {"prior_1": answer}}),
                ) as post:
                    prepared = self.adapter.serialize_request(self.request)
                    post.assert_not_called()
                    work = self.work()
                    result = self.adapter.evaluate(self.request, work)
                path, body, _, _ = post.call_args.args
                self.assertEqual(body, prepared.encode("utf-8"))
                self.assertEqual(work.input_bytes, len(prepared.encode("utf-8")))
                wire = json.loads(body)
                self.assertEqual(path, "decisions")
                self.assertEqual(wire["input"], self.request.state)
                instruction = wire["questions"]["prior_1"]["instructions"]
                self.assertIn("subject prior_1", instruction)
                self.assertIn("line_2", instruction)
                self.assertEqual(
                    set(wire["questions"]["prior_1"]["criteria"]),
                    set(self.request.questions[0].choices),
                )
                self.assertEqual(result.request_sha256, self.request.digest())
                self.assertEqual(result.answers[0].choice, choice)
                self.assertIsNone(result.input_tokens)
                self.assertIsNone(result.output_tokens)

    def test_pure_gemini_encoding_matches_real_post_bytes_for_both_routes(self):
        prompt = 'review café 🐇\n+text = "a\\b"'
        provider = GeminiProvider(
            model="gemini-3.8-flash", api_key="synthetic-key", max_output_tokens=100
        )
        primary_request = ProviderRequest(
            prompt, timeout_seconds=2, max_output_tokens=19
        )
        decision_request = replace(
            self.request,
            state=json.dumps({"diff": prompt}, ensure_ascii=False),
        )
        outputs = (
            {
                "candidates": [
                    {"finishReason": "STOP", "content": {"parts": [{"text": "ok"}]}}
                ]
            },
            {"answers": {"prior_1": self.choice}},
        )
        with patch("urllib.request.OpenerDirector.open") as transport:
            primary = provider.encode_request(primary_request)
            decision = self.adapter.encode_request(decision_request)
            transport.assert_not_called()
            fixtures = [io.BytesIO(json.dumps(output).encode()) for output in outputs]
            for fixture in fixtures:
                fixture.status = 200
            transport.side_effect = fixtures
            self.assertEqual(provider.complete(primary_request).text, "ok")
            work = self.work()
            self.assertEqual(
                self.adapter.evaluate(decision_request, work).answers[0].choice,
                "uncertain",
            )
        for encoded, call in zip(
            (primary, decision), transport.call_args_list, strict=True
        ):
            sent = call.args[0]
            self.assertEqual(sent.full_url, encoded.endpoint)
            self.assertEqual(sent.data, encoded.body)
            self.assertNotIn(b"synthetic-key", encoded.body)
            self.assertNotIn(encoded.endpoint, repr(encoded))
        self.assertEqual(primary.output_tokens, 19)
        self.assertEqual(
            json.loads(primary.body)["contents"][0]["parts"][0]["text"], prompt
        )
        self.assertEqual(json.loads(decision.body)["input"], decision_request.state)
        self.assertEqual(work.input_bytes, len(decision.body))

    def test_builtin_gemini_requires_a_complete_chunk_trailer(self):
        primary = GeminiProvider(model="gemini-2.5-flash", api_key="synthetic-key")
        primary_request = ProviderRequest(
            prompt="synthetic review", max_response_bytes=8192
        )
        primary_output = {
            "candidates": [
                {
                    "finishReason": "STOP",
                    "content": {"parts": [{"text": "Synthetic review"}]},
                }
            ]
        }
        decision_output = {"answers": {"prior_1": self.choice}}

        for route, output in (
            ("review", primary_output),
            ("decision", decision_output),
        ):
            body = json.dumps(output).encode()
            chunked = (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                + f"{len(body):x}\r\n".encode()
                + body
                + b"\r\n0\r\nX-Fixture: complete\r\n"
            )
            for terminator in (b"\r\n", b""):
                tracker = ResourceBudgetTracker(ResourceBudget.create())
                work = self.work(tracker=tracker)

                def execute():
                    if route == "review":
                        return dispatch_primary(primary, primary_request, tracker).text
                    return (
                        dispatch_decision(self.adapter, self.request, work)
                        .answers[0]
                        .choice
                    )

                with (
                    self.subTest(route=route, complete=bool(terminator)),
                    patch(
                        "urllib.request.OpenerDirector.open",
                        return_value=http_response(io.BytesIO(chunked + terminator)),
                    ) as opener,
                    capture_provider_usage() as usage,
                ):
                    if terminator:
                        self.assertEqual(
                            execute(),
                            "Synthetic review" if route == "review" else "uncertain",
                        )
                    else:
                        with self.assertRaisesRegex(
                            ProviderError, "Gemini HTTP response was truncated"
                        ):
                            execute()
                        self.assertEqual(tracker.response_bytes_reserved, 8192)
                    opener.assert_called_once()
                    self.assertEqual(tracker.provider_calls, 1)
                    self.assertEqual(tracker.transport_retries, 0)
                    (observation,) = usage.snapshot()
                    self.assertEqual(observation.state, "response_received")

    def test_malformed_calibrated_choices_do_not_resolve_a_finding(self):
        for update in (
            {"type": "noul"},
            {"choice": "line_99"},
            {"confidence": True},
            {"probabilities": None},
            {"probabilities": {"uncertain": 1}},
            {"choice": "line_2"},
            {"confidence": 0.99},
        ):
            with self.subTest(update=update):
                raw = json.dumps({"answers": {"prior_1": {**self.choice, **update}}})
                work = self.work()
                with (
                    patch(
                        "review_sensei.providers.gemini.GeminiAPI.post",
                        return_value=raw,
                    ),
                    self.assertRaises(ReviewInputError),
                ):
                    self.adapter.evaluate(self.request, work)
                self.assertEqual(work.calls, 1)
                self.assertEqual(work.output_bytes, len(raw))

    def test_model_mismatch_and_expired_deadlines_block_dispatch(self):
        clock = [0.0]
        tracker = ResourceBudgetTracker(
            ResourceBudget(timeout_ms=1000), monotonic=lambda: clock[0]
        )
        work = self.work(tracker=tracker)
        with patch("review_sensei.providers.gemini.GeminiAPI.post") as post:
            with self.assertRaises(ReviewInputError):
                self.adapter.evaluate(replace(self.request, model="other"), work)
            clock[0] = 1.1
            with self.assertRaises(ProviderError):
                self.adapter.evaluate(self.request, work)
        post.assert_not_called()
        self.assertEqual(tracker.provider_calls, 0)

    def test_late_response_keeps_one_charge_and_uses_original_deadline(self):
        clock = [0.0]
        tracker = ResourceBudgetTracker(
            ResourceBudget(timeout_ms=1000), monotonic=lambda: clock[0]
        )
        work = self.work(tracker=tracker)
        clock[0] = 0.8

        def late(path, body, timeout, maximum):
            self.assertAlmostEqual(timeout, 0.2)
            self.assertEqual(maximum, 8192)
            clock[0] = 1.1
            return json.dumps({"answers": {"prior_1": self.choice}})

        with (
            patch("review_sensei.providers.gemini.GeminiAPI.post", side_effect=late),
            self.assertRaises(ProviderError),
        ):
            self.adapter.evaluate(self.request, work)
        self.assertEqual(tracker.provider_calls, 1)

    def test_input_admission_and_unknown_output_reservation_cover_wire_bytes(self):
        with patch("urllib.request.OpenerDirector.open") as opener:
            with self.assertRaises(ProviderError):
                self.adapter.evaluate(
                    self.request,
                    self.work(settings=replace(self.settings, max_input_bytes=1)),
                )
            opener.assert_not_called()
            raw = io.BytesIO(b"x" * 65)
            raw.status = 200
            opener.return_value = raw
            work = self.work(settings=replace(self.settings, max_output_bytes=64))
            with self.assertRaises(ProviderError):
                self.adapter.evaluate(self.request, work)
            self.assertEqual(work.calls, 1)
            self.assertEqual(work.output_reserved, 64)
            self.assertEqual(work.tracker.response_bytes_reserved, 64)
            self.assertEqual(work.input_bytes, len(opener.call_args.args[0].data))

    def test_remote_permission_endpoint_model_and_key_are_explicit(self):
        for update in (
            {"allow_remote": False},
            {"api_key_env": None},
            {"api_key_env": "not a variable"},
            {"upstream_provider": "unexpected"},
            {"model": "models/other"},
            {"base_url": "http://127.0.0.1/v1beta"},
            {"base_url": GEMINI_BASE_URL + "?key=x"},
        ):
            with self.subTest(update=update), self.assertRaises(ReviewInputError):
                replace(self.settings, **update)
        for base in (
            "http://127.0.0.1/v1beta",
            GEMINI_BASE_URL + "/elsewhere",
            "https://example.invalid/v1beta",
        ):
            for custom in (True, False):
                with (
                    self.subTest(base=base, custom=custom),
                    self.assertRaises((ReviewInputError, ProviderError)),
                ):
                    default_registry().create(
                        ProviderSettings(
                            model="gemini-3.8-flash",
                            name="gemini",
                            base_url=base,
                            api_key="synthetic",
                            allow_custom_endpoint=custom,
                        )
                    )
        for kwargs in (
            {"model": "../secret"},
            {"max_output_tokens": 0},
            {"api_key": "bad\nheader"},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ReviewInputError):
                GeminiProvider(
                    **{"api_key": "synthetic", "model": "gemini-3.8-flash", **kwargs}
                )

    def test_hosted_plan_refuses_gemini_for_either_role(self):
        for config in (
            "schema: 1\ninference:\n  backend: gemini\n  model: gemini-3.8-flash\n",
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ndecision:\n  provider: gemini\n  enabled: true\n  allow_remote: true\n  model: gemini-decision-1\n  api_key_env: DECISION_GEMINI_KEY\n",
        ):
            with (
                self.subTest(config=config),
                self.assertRaisesRegex(ReviewInputError, "hosted workflow"),
            ):
                plan_hosted_execution(parse_configuration_text(config), environ={})

    def test_canonical_file_cannot_move_the_review_destination(self):
        cfg = parse_configuration_text(
            "schema: 1\ninference:\n  backend: gemini\n  model: gemini-3.8-flash\nadvanced:\n  endpoint:\n    allow_custom_endpoint: true\n    base_url: https://example.invalid/v1beta\n"
        )
        with self.assertRaisesRegex(ReviewInputError, "fixed HTTPS endpoint"):
            resolve_inference(cfg, environ={})

    def test_output_cap_includes_separately_reported_thoughts(self):
        value = {
            "candidates": [
                {"finishReason": "STOP", "content": {"parts": [{"text": "review"}]}}
            ],
            "usageMetadata": {
                "promptTokenCount": 10,
                "candidatesTokenCount": 5,
                "thoughtsTokenCount": 4,
                "totalTokenCount": 19,
            },
        }
        for limit, reported_thoughts, error in (
            (6, 4, "output token bound"),
            (9, 4, None),
            (6, "4", "response is invalid"),
            (6, None, "response is invalid"),
        ):
            value["usageMetadata"]["thoughtsTokenCount"] = reported_thoughts
            provider = GeminiProvider(
                model="gemini-3.8-flash", api_key="synthetic", max_output_tokens=limit
            )
            with (
                self.subTest(limit=limit, thoughts=reported_thoughts),
                capture_provider_usage() as scope,
                patch(
                    "review_sensei.providers.gemini.GeminiAPI.post",
                    return_value=json.dumps(value),
                ),
            ):
                request = ProviderRequest("input")
                tracker = ResourceBudgetTracker(ResourceBudget.create())
                if error is not None:
                    with self.assertRaisesRegex(ProviderError, error):
                        dispatch_primary(provider, request, tracker)
                else:
                    self.assertEqual(
                        dispatch_primary(provider, request, tracker).text, "review"
                    )
                (attempt,) = scope.snapshot()
                self.assertEqual(attempt.tokens.completion_tokens, 5)
                self.assertEqual(
                    attempt.tokens.reasoning_tokens,
                    4 if reported_thoughts == 4 else None,
                )

    def test_review_total_must_include_separately_reported_thoughts(self):
        provider = GeminiProvider(model="gemini-3.8-flash", api_key="synthetic")
        for reported, expected in ((15, None), (19, 19)):
            value = {
                "candidates": [
                    {"finishReason": "STOP", "content": {"parts": [{"text": "review"}]}}
                ],
                "usageMetadata": {
                    "promptTokenCount": 10,
                    "candidatesTokenCount": 5,
                    "cachedContentTokenCount": 3,
                    "thoughtsTokenCount": 4,
                    "totalTokenCount": reported,
                },
            }
            with (
                self.subTest(reported=reported),
                capture_provider_usage() as scope,
                with_request_cache(BoundedInMemoryRequestCache()),
                patch(
                    "review_sensei.providers.gemini.GeminiAPI.post",
                    return_value=json.dumps(value),
                ) as post,
            ):
                response = dispatch_primary(
                    provider,
                    ProviderRequest("input"),
                    ResourceBudgetTracker(ResourceBudget.create()),
                )
                cached = dispatch_primary(
                    provider,
                    ProviderRequest("input"),
                    ResourceBudgetTracker(ResourceBudget.create()),
                )
                post.assert_called_once()
                (attempt,) = scope.snapshot()
                self.assertIsNone(attempt.dispatched_at_ms)
                usage = attempt.tokens
                self.assertEqual(response.token_usage, usage)
                self.assertEqual(cached.token_usage, usage)
                self.assertEqual(usage.cached_prompt_tokens, 3)
                self.assertIs(usage.reasoning_in_completion, False)
                self.assertEqual(
                    (usage.completion_tokens, usage.reasoning_tokens), (5, 4)
                )
                self.assertEqual(usage.total_tokens, expected)

    def test_review_receipt_survives_body_and_decode_failures(self):
        class TimedOutBody(io.BytesIO):
            def read(self, _size=-1):
                raise TimeoutError("fixture body read timed out")

        provider = GeminiProvider(model="gemini-3.8-flash", api_key="synthetic")
        for raw in (b"{invalid", b"\xff", None):
            response = TimedOutBody() if raw is None else io.BytesIO(raw)
            response.status = 200
            opener = SimpleNamespace(open=lambda *_args, **_kwargs: response)
            with (
                self.subTest(raw=raw),
                patch.object(provider._api, "_opener", opener),
                capture_provider_usage(clock=lambda: 123) as scope,
                self.assertRaises(ProviderError),
            ):
                dispatch_primary(
                    provider,
                    ProviderRequest("input"),
                    ResourceBudgetTracker(ResourceBudget.create()),
                )
            (row,) = scope.snapshot()
            self.assertEqual(
                (row.state, row.dispatched_at_ms), ("response_received", 123_000)
            )
            self.assertIsNone(row.tokens)
            self.assertIsNone(row.charge)

    def test_review_reads_visible_text_only_and_honors_per_call_limits(self):
        provider = GeminiProvider(
            model="gemini-3.8-flash",
            api_key="synthetic",
            timeout_seconds=9,
            max_output_tokens=100,
        )
        value = {
            "candidates": [
                {
                    "finishReason": "STOP",
                    "content": {
                        "parts": [
                            {"thought": True, "text": "private"},
                            {"text": "a"},
                            {"text": "b", "thoughtSignature": "opaque"},
                        ]
                    },
                }
            ],
            "usageMetadata": {
                "promptTokenCount": 10,
                "candidatesTokenCount": 3,
                "totalTokenCount": 14,
            },
        }
        with patch(
            "review_sensei.providers.gemini.GeminiAPI.post",
            return_value=json.dumps(value),
        ) as post:
            response = provider.complete(
                ProviderRequest(
                    "input",
                    json_mode=False,
                    max_output_tokens=7,
                    max_response_bytes=512,
                    timeout_seconds=2.5,
                )
            )
        _, body, timeout, maximum = post.call_args.args
        self.assertEqual(json.loads(body)["generationConfig"], {"maxOutputTokens": 7})
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 2.5)
        self.assertEqual(maximum, 512)
        self.assertEqual(response.text, "ab")
        self.assertIsNone(response.revision)
        self.assertEqual(response.token_usage.total_tokens, 14)
        self.assertEqual(response.token_usage.completion_tokens, 3)
