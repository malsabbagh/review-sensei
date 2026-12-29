"""Decision wire contracts through synthetic transports; no provider access."""

import io
import json
import socket
import unittest
from dataclasses import replace
from http.client import HTTPResponse, IncompleteRead
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler

from review_sensei.decision_configuration import (
    DEEPSEEK_CLOUD_CHOICE,
    DEEPSEEK_CLOUD_PIN,
    DecisionConfiguration,
)
from review_sensei.decision_diagnostics import DecisionAnswerError, DecisionReason
from review_sensei.decision_execution import DecisionExecution
from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import (
    capture_provider_usage,
    inclusive_completion_tokens,
)
from review_sensei.providers import decision
from review_sensei.providers.decision import (
    OllamaDecisionProvider,
    OpenRouterDecisionProvider,
    default_decision_registry,
)
from review_sensei.request_gateway import (
    BoundedInMemoryRequestCache,
    with_request_cache,
)
from review_sensei.request_packing import _attempt
from review_sensei.review_decision_contract import (
    ReviewDecisionQuestion,
    ReviewDecisionRequest,
)


def settings(provider="ollama", **overrides):
    values = {"enabled": True, "provider": provider, "model": "local-small:1"}
    if provider == "openrouter":
        values.update(
            model="typesafe/jev-1.13",
            allow_remote=True,
            api_key_env="DECISION_TEST_KEY",
            upstream_provider="typesafe",
        )
    values.update(overrides)
    return DecisionConfiguration(**values)


def request_for(configuration):
    return ReviewDecisionRequest(
        state=json.dumps({"candidate_id": "c1", "claim": "synthetic evidence"}),
        questions=(
            ReviewDecisionQuestion(
                "concern",
                "c1",
                "Classify the supplied concern.",
                ("behavioral_defect", "uncertain"),
            ),
        ),
        provider=configuration.provider,
        model=configuration.model,
    )


def response_for(configuration):
    if configuration.provider == "ollama":
        return {
            "model": configuration.model,
            "done": True,
            "done_reason": "stop",
            "response": json.dumps({"concern": "uncertain"}),
            "prompt_eval_count": 23,
            "eval_count": 7,
        }
    return {
        "model": "typesafe/jev-1.13-20260917",
        "provider": "TypeSafe",
        "answers": {
            "concern": {
                "type": "choice",
                "choice": "uncertain",
                "probabilities": {"behavioral_defect": 0.25, "uncertain": 0.75},
                "confidence": 0.6,
            }
        },
        "usage": {"input_tokens": 23, "output_tokens": 7},
    }


class Wire:
    def __init__(self, document=None, *, raw=None, error=None, after_open=None):
        self.raw = raw if raw is not None else json.dumps(document).encode()
        self.error = error
        self.after_open = after_open
        self.requests = []

    def __call__(self, request, *, timeout):
        attempt = _attempt.get()
        assert (
            attempt is not None and attempt.consumed and attempt.plan.wire is not None
        )
        assert request.data == attempt.plan.wire.body
        assert request.full_url == attempt.plan.wire.endpoint
        self.requests.append((request, timeout))
        if self.after_open:
            self.after_open()
        if self.error is not None:
            raise self.error
        response = io.BytesIO(self.raw)
        response.status = 200
        return response


def http_response(stream):
    sock = Mock()
    sock.makefile.return_value = stream
    response = HTTPResponse(sock)
    response.begin()
    return response


class ReviewDecisionAdapterTests(unittest.TestCase):
    def test_wall_deadline_and_clock_must_be_set_together(self):
        tracker = ResourceBudgetTracker(ResourceBudget.create())
        for fields in ({"wall_deadline_ms": 100}, {"wall_clock_ms": lambda: 0}):
            with self.subTest(fields=fields), self.assertRaises(ReviewInputError):
                DecisionExecution(tracker, settings(), 8, **fields)
        execution = DecisionExecution(
            tracker, settings(), 8, wall_deadline_ms=100, wall_clock_ms=lambda: 0
        )
        self.assertAlmostEqual(execution.remaining_seconds(), 0.1)

    def test_positional_execution_limits_keep_their_original_meaning(self):
        tracker = ResourceBudgetTracker(ResourceBudget.create())
        execution = DecisionExecution(tracker, settings(), 8, 0, 0, 0, 0, 0, 2, 7)
        dispatches = []

        def send(timeout, maximum):
            dispatches.append(maximum)
            return "1234567"

        with self.assertRaises(ProviderError):
            execution.execute("abc", send)
        self.assertEqual(dispatches, [])
        self.assertEqual(execution.execute("a", send), "1234567")
        with self.assertRaises(ProviderError):
            execution.execute("a", send)
        self.assertEqual(dispatches, [7])
        self.assertEqual(tracker.provider_calls, 1)

    def test_preflight_serializer_matches_metered_wire_on_every_builtin_http_route(
        self,
    ):
        for name, model, cls in (
            ("ollama", "local-small:1", decision.OllamaDecisionProvider),
            ("cloud-ollama", "clef", decision.OllamaCloudDecisionProvider),
            ("openrouter", "typesafe/jev-1.13", decision.OpenRouterDecisionProvider),
            ("openai", "gpt-6-luna", decision.OpenAIDecisionProvider),
        ):
            with self.subTest(provider=name):
                remote = (
                    {"allow_remote": True, "api_key_env": "DECISION_TEST_KEY"}
                    if name != "ollama"
                    else {}
                )
                config = settings(name, model=model, **remote)
                wire = Wire(raw=b"{}")
                kwargs = {"key": "synthetic-secret"} if remote else {}
                provider = cls(config, opener=wire, **kwargs)
                request = replace(
                    request_for(config),
                    state=json.dumps({"text": "é\\quoted\n"}, ensure_ascii=False),
                )
                encoded = provider.encode_request(request)
                payload = encoded.body
                self.assertEqual(
                    payload, provider.serialize_request(request).encode("utf-8")
                )
                self.assertEqual((encoded.provider, encoded.model), (name, model))
                self.assertFalse(wire.requests)
                self.assertNotIn(b"synthetic-secret", payload)
                self.assertNotIn(encoded.endpoint, repr(encoded))
                self.assertGreater(len(payload), len(request.state.encode("utf-8")))
                envelope = json.loads(payload)
                if name == "ollama":
                    self.assertEqual(
                        json.loads(envelope["prompt"])["untrusted_state"], request.state
                    )
                elif name == "openai":
                    self.assertEqual(
                        envelope["input"][0]["content"][0]["data"],
                        json.loads(request.state),
                    )
                else:
                    self.assertEqual(envelope["state"], json.loads(request.state))
                work = self.execution(config)
                with self.assertRaises((ProviderError, ReviewInputError)):
                    provider.evaluate(request, work)
                [(sent, _timeout)] = wire.requests
                self.assertEqual(sent.full_url, encoded.endpoint)
                self.assertEqual(sent.data, payload)
                self.assertEqual(work.input_bytes, len(payload))

    def test_tls_setup_failure_is_bounded_unavailable_work(self):
        configuration = settings("openrouter")
        tracker = ResourceBudgetTracker(ResourceBudget.create())
        execution = DecisionExecution(tracker, configuration, 8)
        provider = OpenRouterDecisionProvider(configuration, key="synthetic-key")
        with (
            patch.object(
                decision.ssl,
                "create_default_context",
                side_effect=FileNotFoundError("synthetic private path"),
            ),
            patch.object(decision, "build_opener") as opener,
        ):
            with self.assertRaisesRegex(
                ProviderError, "TLS trust store unavailable"
            ) as caught:
                provider.evaluate(request_for(configuration), execution)
        opener.assert_not_called()
        self.assertNotIn("private path", str(caught.exception))
        self.assertEqual(tracker.provider_calls, 1)
        self.assertGreater(execution.output_reserved, 0)

    def setUp(self):
        self.enterContext(
            patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("live network forbidden"),
            )
        )

    def execution(self, configuration, *, tracker=None, total_call_limit=8):
        return DecisionExecution(
            tracker if tracker is not None else ResourceBudgetTracker(ResourceBudget()),
            configuration,
            total_call_limit,
        )

    def adapter(self, configuration, wire):
        if configuration.provider == "ollama":
            return OllamaDecisionProvider(configuration, opener=wire)
        return OpenRouterDecisionProvider(
            configuration, key="synthetic-key", opener=wire
        )

    def test_direct_evaluation_remains_metered_inside_a_cache_scope(self):
        configuration = settings()
        request = request_for(configuration)
        wire = Wire(response_for(configuration))
        execution = self.execution(configuration)
        provider = self.adapter(configuration, wire)
        with with_request_cache(BoundedInMemoryRequestCache()):
            for _ in range(2):
                provider.evaluate(request, execution).validate(request)
        self.assertEqual((len(wire.requests), execution.calls), (2, 2))

    def test_ollama_uses_local_generate_and_exact_choice_schema(self):
        configuration = settings()
        request = request_for(configuration)
        wire = Wire(response_for(configuration))
        execution = self.execution(configuration)
        result = self.adapter(configuration, wire).evaluate(request, execution)
        sent, timeout = wire.requests[0]
        self.assertEqual(sent.full_url, "http://127.0.0.1:11434/api/generate")
        self.assertEqual(sent.get_method(), "POST")
        self.assertIsNone(sent.get_header("Authorization"))
        payload = json.loads(sent.data)
        self.assertEqual(payload["model"], configuration.model)
        self.assertIs(payload["stream"], False)
        self.assertEqual(
            payload["format"],
            {
                "type": "object",
                "properties": {
                    "concern": {
                        "type": "string",
                        "enum": ["behavioral_defect", "uncertain"],
                    }
                },
                "required": ["concern"],
                "additionalProperties": False,
            },
        )
        prompt = json.loads(payload["prompt"])
        self.assertEqual(prompt["untrusted_state"], request.state)
        self.assertEqual(prompt["questions"], [q.to_dict() for q in request.questions])
        self.assertEqual(payload["options"]["temperature"], 0)
        self.assertGreater(payload["options"]["num_predict"], 0)
        self.assertLessEqual(payload["options"]["num_predict"], 1024)
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, configuration.timeout_ms / 1000)
        result.validate(request)
        self.assertEqual((result.input_tokens, result.output_tokens), (23, 7))
        self.assertIsNone(result.answers[0].probabilities)
        self.assertIsNone(result.answers[0].confidence)
        self.assertEqual(execution.tracker.provider_calls, 1)

    def test_systemone_native_questions_routing_and_observed_identity(self):
        configuration = settings("openrouter")
        request = request_for(configuration)
        wire = Wire(response_for(configuration))
        result = self.adapter(configuration, wire).evaluate(
            request, self.execution(configuration)
        )
        sent, _ = wire.requests[0]
        self.assertEqual(sent.full_url, "https://openrouter.ai/api/v1/systemone")
        self.assertEqual(sent.get_method(), "POST")
        self.assertEqual(sent.get_header("Authorization"), "Bearer synthetic-key")
        payload = json.loads(sent.data)
        self.assertEqual(set(payload), {"model", "state", "questions", "provider"})
        self.assertEqual(payload["state"], json.loads(request.state))
        question = payload["questions"]["concern"]
        self.assertEqual(question["type"], "choice")
        self.assertIn(request.questions[0].description, question["instructions"])
        self.assertEqual(set(question["criteria"]), set(request.questions[0].choices))
        self.assertTrue(
            all(isinstance(v, str) and v for v in question["criteria"].values())
        )
        self.assertEqual(
            payload["provider"],
            {
                "order": ["typesafe"],
                "allow_fallbacks": False,
                "require_parameters": True,
                "data_collection": "deny",
                "zdr": True,
            },
        )
        result.validate(request)
        self.assertEqual(result.request_sha256, request.digest())
        self.assertEqual(result.requested_model, "typesafe/jev-1.13")
        self.assertEqual(result.actual_model, "typesafe/jev-1.13-20260917")
        self.assertEqual(result.actual_provider, "TypeSafe")
        self.assertEqual(
            dict(result.answers[0].probabilities),
            {"behavioral_defect": 0.25, "uncertain": 0.75},
        )
        self.assertEqual(result.answers[0].confidence, 0.6)
        self.assertEqual((result.input_tokens, result.output_tokens), (23, 7))

    def test_optional_metadata_remains_unknown_without_invented_probabilities(self):
        for provider in ("ollama", "openrouter"):
            with self.subTest(provider=provider):
                configuration = settings(provider)
                document = response_for(configuration)
                if provider == "ollama":
                    del document["prompt_eval_count"]
                    del document["eval_count"]
                    expected_usage = (None, None)
                else:
                    document["answers"]["concern"] = {
                        "type": "choice",
                        "choice": "uncertain",
                    }
                    document["usage"] = {"input_tokens": 0, "output_tokens": 0}
                    expected_usage = (0, 0)
                    del document["provider"]
                result = self.adapter(configuration, Wire(document)).evaluate(
                    request_for(configuration), self.execution(configuration)
                )
                self.assertEqual(
                    (result.input_tokens, result.output_tokens), expected_usage
                )
                self.assertIsNone(result.answers[0].probabilities)
                self.assertIsNone(result.answers[0].confidence)

    def test_systemone_requires_both_native_usage_counts(self):
        configuration = settings("openrouter")
        for key in ("input_tokens", "output_tokens"):
            for present in (False, True):
                with self.subTest(key=key, present=present):
                    document = response_for(configuration)
                    if present:
                        document["usage"][key] = None
                    else:
                        del document["usage"][key]
                    wire = Wire(document)
                    execution = self.execution(configuration)
                    with self.assertRaises(ReviewInputError):
                        self.adapter(configuration, wire).evaluate(
                            request_for(configuration), execution
                        )
                    self.assertEqual(len(wire.requests), 1)
                    self.assertEqual(execution.tracker.provider_calls, 1)

    def test_request_binding_refuses_before_dispatch(self):
        for provider in ("ollama", "openrouter"):
            configuration = settings(provider)
            for changes in ({"provider": "other"}, {"model": "other-model"}):
                with self.subTest(provider=provider, changes=changes):
                    wire = Wire(response_for(configuration))
                    execution = self.execution(configuration)
                    with self.assertRaises(ReviewInputError):
                        self.adapter(configuration, wire).evaluate(
                            replace(request_for(configuration), **changes), execution
                        )
                    self.assertEqual(wire.requests, [])
                    self.assertEqual(execution.tracker.provider_calls, 0)

    def test_systemone_only_a_declared_refusal_is_bound_to_a_subject(self):
        configuration = settings("openrouter")
        for name, reason, subject in (
            ("concern", DecisionReason.REFUSAL, "c1"),
            ("unknown", DecisionReason.INVALID_RESPONSE, None),
        ):
            with self.subTest(name=name):
                document = response_for(configuration)
                document["answers"] = {name: {"type": "refusal"}}
                wire = Wire(document)
                execution = self.execution(configuration)
                with self.assertRaises(DecisionAnswerError) as caught:
                    self.adapter(configuration, wire).evaluate(
                        request_for(configuration), execution
                    )
                self.assertEqual(caught.exception.reason, reason)
                self.assertEqual(caught.exception.refused_subject, subject)
                self.assertEqual(len(wire.requests), 1)

    def test_systemone_invalid_answers_and_distributions_remain_charged(self):
        configuration = settings("openrouter")
        answers = [
            {},
            {"unknown": {"type": "choice", "choice": "uncertain"}},
            {"concern": {"type": "refusal"}},
            {"concern": {"type": "choice", "choice": "unsupported"}},
        ]
        for probabilities in (
            {"behavioral_defect": 10**400, "uncertain": 0.5},
            [],
            {"uncertain": 1},
            {"other": 0.5, "uncertain": 0.5},
            {"behavioral_defect": 0.25, "uncertain": 0.25},
            {"behavioral_defect": True, "uncertain": 0},
            {"behavioral_defect": -0.1, "uncertain": 1.1},
            {"behavioral_defect": float("nan"), "uncertain": 0.5},
            {"behavioral_defect": float("inf"), "uncertain": 0.5},
        ):
            answers.append(
                {
                    "concern": {
                        "type": "choice",
                        "choice": "uncertain",
                        "probabilities": probabilities,
                    }
                }
            )
        for confidence in (True, -0.1, 1.1, "0.5", 10**400):
            answers.append(
                {
                    "concern": {
                        "type": "choice",
                        "choice": "uncertain",
                        "confidence": confidence,
                    }
                }
            )
        for index, answer in enumerate(answers):
            with self.subTest(case=index):
                document = response_for(configuration)
                document["answers"] = answer
                wire = Wire(document)
                execution = self.execution(configuration)
                with self.assertRaises((ReviewInputError, ProviderError)):
                    self.adapter(configuration, wire).evaluate(
                        request_for(configuration), execution
                    )
                self.assertEqual(len(wire.requests), 1)
                self.assertEqual(execution.tracker.provider_calls, 1)

    def test_invalid_usage_never_becomes_zero(self):
        for provider, keys in (
            ("ollama", ("prompt_eval_count", "eval_count")),
            ("openrouter", ("input_tokens", "output_tokens")),
        ):
            configuration = settings(provider)
            for key in keys:
                for invalid in (False, True, -1, 1.5, "0", "7", 9_007_199_254_740_992):
                    with self.subTest(provider=provider, key=key, invalid=invalid):
                        document = response_for(configuration)
                        usage = document if provider == "ollama" else document["usage"]
                        usage[key] = invalid
                        execution = self.execution(configuration)
                        with self.assertRaises(ReviewInputError):
                            self.adapter(configuration, Wire(document)).evaluate(
                                request_for(configuration), execution
                            )
                        self.assertEqual(execution.tracker.provider_calls, 1)

    def test_ollama_incomplete_or_wrong_model_and_inner_answers_refuse(self):
        configuration = settings()
        for changes in (
            {"done": False},
            {"done_reason": "length"},
            {"model": "other-model"},
            {"response": "{}"},
            {"response": '{"concern":"unsupported"}'},
            {"response": '{"concern":"uncertain","extra":"uncertain"}'},
            {"response": '{"concern":"uncertain","concern":"behavioral_defect"}'},
            {"response": "not json"},
            {"eval_count": 1025},
        ):
            with self.subTest(changes=changes):
                document = response_for(configuration)
                document.update(changes)
                execution = self.execution(configuration)
                with self.assertRaises((ReviewInputError, ProviderError)):
                    self.adapter(configuration, Wire(document)).evaluate(
                        request_for(configuration), execution
                    )
                self.assertEqual(execution.tracker.provider_calls, 1)

    def test_response_cannot_be_rebound_to_another_packet(self):
        configuration = settings("openrouter")
        request = request_for(configuration)
        result = self.adapter(
            configuration, Wire(response_for(configuration))
        ).evaluate(request, self.execution(configuration))
        for changed in (
            replace(request, state='{"candidate_id":"c2"}'),
            replace(request, model="other-model"),
        ):
            with self.subTest(changed=changed):
                with self.assertRaises(ReviewInputError):
                    result.validate(changed)

    def test_invalid_outer_json_and_utf8_remain_single_attempt(self):
        configuration = settings("openrouter")
        for raw in (
            b"not json",
            b"\xff",
            b'{"answers":{},"answers":{}}',
            b'{"model":NaN}',
        ):
            with self.subTest(raw=raw):
                wire = Wire(raw=raw)
                execution = self.execution(configuration)
                with self.assertRaises((ReviewInputError, ProviderError)):
                    self.adapter(configuration, wire).evaluate(
                        request_for(configuration), execution
                    )
                self.assertEqual(len(wire.requests), 1)
                self.assertEqual(execution.tracker.provider_calls, 1)

    def test_configuration_rejects_egress_credentials_and_unknown_controls(self):
        for overrides in (
            {"base_url": "http://localhost:11434/api"},
            {"base_url": "https://ollama.com/api"},
            {"base_url": "http://192.0.2.1:11434/api"},
            {"base_url": "http://127.0.0.1:11434/api?target=remote"},
            {"api_key_env": "UNRELATED_KEY"},
            {"model": "model:cloud"},
            {"model": "gpt-oss:120b-cloud"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ReviewInputError):
                settings(**overrides)
        for overrides in (
            {"allow_remote": False},
            {"api_key_env": None},
            {"upstream_provider": None},
            {"base_url": "https://other.example/api/v1"},
            {"base_url": "http://openrouter.ai/api/v1"},
            {"base_url": "https://openrouter.ai:444/api/v1"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ReviewInputError):
                settings("openrouter", **overrides)
        with self.assertRaises(ReviewInputError):
            DecisionConfiguration.from_dict(
                {
                    **settings("openrouter").to_dict(),
                    "required_privacy_control": "unsupported",
                }
            )

    def test_adapter_constructor_preserves_provider_and_local_credential_scope(self):
        for factory in (
            lambda: OllamaDecisionProvider(settings("openrouter"), opener=Wire()),
            lambda: OpenRouterDecisionProvider(
                settings(), key="synthetic-key", opener=Wire()
            ),
            lambda: OllamaDecisionProvider(
                settings(), key="synthetic-key", opener=Wire()
            ),
        ):
            with (
                self.subTest(factory=factory),
                self.assertRaises((ReviewInputError, TypeError)),
            ):
                factory()

    def test_openrouter_uses_only_explicit_decision_credential(self):
        configuration = settings("openrouter")
        for key in (None, "", "has space", "line\nbreak", "é", "x" * 4097):
            with (
                self.subTest(key_length=len(key) if key else 0),
                self.assertRaises(ReviewInputError),
            ):
                OpenRouterDecisionProvider(configuration, key=key, opener=Wire())
        registry = default_decision_registry()
        with self.assertRaises(ReviewInputError):
            registry.create(
                configuration,
                {"OPENROUTER_API_KEY": "unrelated", "OLLAMA_API_KEY": "unrelated"},
            )
        self.assertIsNone(registry.create(DecisionConfiguration(), {}))

    def test_default_local_transport_disables_environment_proxies(self):
        configuration = settings()
        wire = Wire(response_for(configuration))
        captured = []

        def build(*handlers):
            captured.extend(handlers)
            return SimpleNamespace(open=wire)

        with patch.object(decision, "build_opener", side_effect=build):
            OllamaDecisionProvider(configuration).evaluate(
                request_for(configuration), self.execution(configuration)
            )
        proxies = [h for h in captured if isinstance(h, ProxyHandler)]
        self.assertEqual(len(proxies), 1)
        self.assertEqual(proxies[0].proxies, {})
        self.assertEqual(len(wire.requests), 1)

    def test_default_transport_redirect_refusal_retains_attempt(self):
        configuration = settings()
        dispatches = []

        def build(*handlers):
            redirect = next(h for h in handlers if isinstance(h, decision._NoRedirect))

            def send(request, *, timeout):
                dispatches.append(request.full_url)
                return redirect.redirect_request(
                    request, None, 302, "redirect", {}, "https://remote.example/"
                )

            return SimpleNamespace(open=send)

        execution = self.execution(configuration)
        with (
            patch.object(decision, "build_opener", side_effect=build),
            self.assertRaises(ProviderError),
        ):
            OllamaDecisionProvider(configuration).evaluate(
                request_for(configuration), execution
            )
        self.assertEqual(dispatches, ["http://127.0.0.1:11434/api/generate"])
        self.assertEqual(execution.tracker.provider_calls, 1)
        self.assertEqual(execution.output_reserved, 8192)

    def test_transport_failures_never_retry_or_refund_unknown_output(self):
        configuration = settings("openrouter", max_output_bytes=8192)
        for error in (
            TimeoutError("synthetic timeout"),
            URLError("synthetic failure"),
            HTTPError(
                "https://openrouter.ai/api/v1/systemone", 429, "synthetic", {}, None
            ),
        ):
            with self.subTest(error=type(error).__name__):
                wire = Wire(error=error)
                execution = self.execution(configuration)
                adapter = self.adapter(configuration, wire)
                with self.assertRaises(ProviderError):
                    adapter.evaluate(request_for(configuration), execution)
                self.assertEqual(execution.output_reserved, 8192)
                with self.assertRaises(ProviderError):
                    adapter.evaluate(request_for(configuration), execution)
                self.assertEqual(len(wire.requests), 1)
                self.assertEqual(execution.tracker.provider_calls, 1)
                self.assertEqual(execution.tracker.transport_retries, 0)

    def test_truncated_chunked_body_is_a_single_charged_transport_failure(self):
        for provider in ("ollama", "openrouter"):
            with self.subTest(provider=provider):
                configuration = settings(provider)
                wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nf\r\n{}"
                opener = Mock(return_value=http_response(io.BytesIO(wire)))
                execution = self.execution(configuration)
                with self.assertRaises(ProviderError):
                    self.adapter(configuration, opener).evaluate(
                        request_for(configuration), execution
                    )
                opener.assert_called_once()
                self.assertEqual(execution.tracker.provider_calls, 1)
                self.assertEqual(execution.output_reserved, 8192)

    def test_fixed_length_read_interrupted_after_partial_body_keeps_reservation(self):
        for provider in ("ollama", "openrouter"):
            with self.subTest(provider=provider):
                configuration = settings(provider)
                stream = Mock(
                    wraps=io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
                )
                interruption = IncompleteRead(b'"', 3)
                stream.read.side_effect = [b"{", interruption]
                response = http_response(stream)
                opener = Mock(return_value=response)
                execution = self.execution(configuration)
                with self.assertRaises(ProviderError) as raised:
                    self.adapter(configuration, opener).evaluate(
                        request_for(configuration), execution
                    )
                self.assertIs(raised.exception.__cause__, interruption)
                opener.assert_called_once()
                self.assertEqual(execution.tracker.provider_calls, 1)
                self.assertEqual(execution.output_reserved, 8192)
                self.assertEqual(execution.tracker.response_bytes_reserved, 8192)

    def test_complete_json_requires_complete_http_framing(self):
        for provider in ("ollama", "openrouter"):
            configuration = settings(provider)
            body = json.dumps(response_for(configuration)).encode()
            for framing, headers, content in (
                ("premature_eof", f"Content-Length: {len(body) + 1}\r\n", body),
                ("exact_length", f"Content-Length: {len(body)}\r\n", body),
                ("close_delimited", "", body),
                (
                    "chunked",
                    "Transfer-Encoding: chunked\r\n",
                    f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n",
                ),
                (
                    "missing_final_chunk",
                    "Transfer-Encoding: chunked\r\n",
                    f"{len(body):x}\r\n".encode() + body + b"\r\n",
                ),
            ):
                with self.subTest(provider=provider, framing=framing):
                    wire = f"HTTP/1.1 200 OK\r\n{headers}\r\n".encode() + content
                    opener = Mock(return_value=http_response(io.BytesIO(wire)))
                    adapter = self.adapter(configuration, opener)
                    execution = self.execution(configuration)
                    if framing in {"premature_eof", "missing_final_chunk"}:
                        with self.assertRaises(ProviderError) as raised:
                            adapter.evaluate(request_for(configuration), execution)
                        if framing == "premature_eof":
                            self.assertEqual(
                                str(raised.exception),
                                "decision HTTP response was truncated",
                            )
                            self.assertIsNone(raised.exception.__cause__)
                        else:
                            self.assertIsInstance(
                                raised.exception.__cause__, IncompleteRead
                            )
                        self.assertEqual(execution.output_reserved, 8192)
                        self.assertEqual(
                            execution.tracker.response_bytes_reserved, 8192
                        )
                    else:
                        answer = adapter.evaluate(request_for(configuration), execution)
                        self.assertEqual(answer.answers[0].choice, "uncertain")
                        self.assertEqual(execution.output_reserved, len(body))
                    opener.assert_called_once()
                    self.assertEqual(execution.tracker.provider_calls, 1)

    def test_response_byte_limit_accepts_exact_and_rejects_one_extra(self):
        configuration = settings()
        raw = json.dumps(response_for(configuration)).encode()
        for extra in (b"", b" "):
            with self.subTest(extra=extra):
                bounded = replace(configuration, max_output_bytes=len(raw))
                execution = self.execution(bounded)
                adapter = self.adapter(bounded, Wire(raw=raw + extra))
                if extra:
                    with self.assertRaises(ProviderError):
                        adapter.evaluate(request_for(bounded), execution)
                else:
                    adapter.evaluate(request_for(bounded), execution)
                    self.assertEqual(execution.output_bytes, len(raw))
                self.assertEqual(execution.tracker.provider_calls, 1)

    def test_decision_calls_share_original_review_call_allowance(self):
        configuration = settings()
        tracker = ResourceBudgetTracker(ResourceBudget(max_provider_calls=4))
        tracker.record_call("already performed review work")
        execution = self.execution(configuration, tracker=tracker, total_call_limit=2)
        wire = Wire(response_for(configuration))
        adapter = self.adapter(configuration, wire)
        adapter.evaluate(request_for(configuration), execution)
        with self.assertRaises(ProviderError):
            adapter.evaluate(request_for(configuration), execution)
        self.assertIs(execution.tracker, tracker)
        self.assertEqual(tracker.provider_calls, 2)
        self.assertEqual(len(wire.requests), 1)

    def test_original_tracker_and_subordinate_call_limits_both_apply(self):
        for original_limit, decision_limit in ((1, 4), (4, 1)):
            with self.subTest(original=original_limit, decision=decision_limit):
                configuration = settings(max_calls=decision_limit)
                tracker = ResourceBudgetTracker(
                    ResourceBudget(max_provider_calls=original_limit)
                )
                execution = self.execution(configuration, tracker=tracker)
                wire = Wire(response_for(configuration))
                adapter = self.adapter(configuration, wire)
                adapter.evaluate(request_for(configuration), execution)
                with self.assertRaises(ProviderError):
                    adapter.evaluate(request_for(configuration), execution)
                self.assertEqual(len(wire.requests), 1)

    def test_input_and_output_limits_accumulate_across_decision_batches(self):
        configuration = settings()
        probe = Wire(response_for(configuration))
        self.adapter(configuration, probe).evaluate(
            request_for(configuration), self.execution(configuration)
        )
        payload_bytes = len(probe.requests[0][0].data)
        output_bytes = len(probe.raw)
        for changes in (
            {"max_input_bytes": payload_bytes * 2},
            {"max_output_bytes": output_bytes * 2},
        ):
            with self.subTest(changes=changes):
                bounded = replace(configuration, **changes)
                wire = Wire(response_for(bounded))
                execution = self.execution(bounded)
                adapter = self.adapter(bounded, wire)
                for _ in range(2):
                    adapter.evaluate(request_for(bounded), execution)
                with self.assertRaises(ProviderError):
                    adapter.evaluate(request_for(bounded), execution)
                self.assertEqual(len(wire.requests), 2)
                self.assertEqual(execution.tracker.provider_calls, 2)

    def test_original_deadline_caps_transport_and_late_response_cannot_succeed(self):
        for late in (False, True):
            with self.subTest(late=late):
                clock = [0.0]
                configuration = settings(timeout_ms=5000)
                tracker = ResourceBudgetTracker(
                    ResourceBudget(timeout_ms=1000), monotonic=lambda: clock[0]
                )
                execution = self.execution(configuration, tracker=tracker)
                clock[0] = 0.8
                wire = Wire(
                    response_for(configuration),
                    after_open=(lambda: clock.__setitem__(0, 1.1)) if late else None,
                )
                if late:
                    with self.assertRaises(ProviderError):
                        self.adapter(configuration, wire).evaluate(
                            request_for(configuration), execution
                        )
                else:
                    self.adapter(configuration, wire).evaluate(
                        request_for(configuration), execution
                    )
                self.assertAlmostEqual(wire.requests[0][1], 0.2)
                self.assertEqual(tracker.provider_calls, 1)
                clock[0] = 2
                with self.assertRaises(ProviderError):
                    self.adapter(configuration, wire).evaluate(
                        request_for(configuration), execution
                    )
                self.assertEqual(len(wire.requests), 1)


def test_explicit_native_openai_decision_does_not_inherit_chat_effort():
    from review_sensei.configuration import parse_configuration_text
    from review_sensei.llm_routing import LLMRouteError
    from review_sensei.local_decision_route import resolve_local_decision_model

    cfg = parse_configuration_text("""schema: 1
inference:
  backend: openai-compatible
  model: gpt-6.2-sol
decision:
  enabled: true
  provider: openai
  model: gpt-6-luna
  allow_remote: true
  api_key_env: OPENAI_API_KEY
""")
    inherited = {
        "SENSEI_PROVIDER": "openai-compatible",
        "SENSEI_MODEL": "gpt-6.2-sol",
        "SENSEI_REASONING": "medium",
    }
    wire = Wire(
        {
            "model": "gpt-6-luna",
            "answers": [
                {
                    "type": "choice",
                    "name": "concern",
                    "choice": "uncertain",
                    "confidence": 0.6,
                    "probabilities": [
                        {"value": "behavioral_defect", "probability": 0.25},
                        {"value": "uncertain", "probability": 0.75},
                    ],
                }
            ],
            "usage": {
                "input_tokens": 23,
                "input_tokens_details": {"cached_tokens": 8},
                "output_tokens": 7,
                "output_tokens_details": {"reasoning_tokens": 4},
                "total_tokens": 30,
            },
        }
    )
    with unittest.TestCase().assertRaisesRegex(
        LLMRouteError, "native Decision protocol"
    ):
        resolve_local_decision_model(cfg, environ=inherited)
    assert wire.requests == []
    with unittest.TestCase().assertRaisesRegex(
        LLMRouteError, "native Decision protocol"
    ):
        resolve_local_decision_model(cfg, environ={"SENSEI_REASONING": "medium"})
    assert wire.requests == []

    selected = resolve_local_decision_model(
        cfg,
        environ=inherited
        | {
            "SENSEI_REVIEW_DECISION_PROVIDER": "openai-compatible",
            "SENSEI_REVIEW_DECISION_MODEL": "gpt-6-luna",
        },
    )
    assert selected is cfg.decision
    adapter = decision.OpenAIDecisionProvider(selected, key="synthetic", opener=wire)
    request = request_for(selected)
    execution = DecisionExecution(
        ResourceBudgetTracker(ResourceBudget.create()), selected, 16
    )
    with capture_provider_usage() as scope:
        result = adapter.evaluate(request, execution)
        (attempt,) = scope.snapshot()
    assert attempt.tokens is not None
    assert attempt.tokens.cached_prompt_tokens == 8
    assert attempt.tokens.reasoning_tokens == 4
    assert inclusive_completion_tokens(attempt.tokens) == 7
    assert result.request_sha256 == request.digest()
    assert result.answers[0].choice == "uncertain"
    [(sent, _)] = wire.requests
    assert sent.full_url == "https://api.openai.com/v1/decisions"
    payload = json.loads(sent.data)
    assert set(payload) == {"model", "input", "questions"}
    assert payload["model"] == selected.model
    assert payload["input"][0]["content"][0]["type"] == "input_json"


def deepseek_settings(**overrides):
    return settings(
        DEEPSEEK_CLOUD_CHOICE,
        model=DEEPSEEK_CLOUD_PIN,
        allow_remote=True,
        api_key_env="OLLAMA_API_KEY",
        **overrides,
    )


def deepseek_envelope(**overrides):
    return {
        "model": DEEPSEEK_CLOUD_PIN,
        "done": True,
        "done_reason": "stop",
        "response": '{"concern":"uncertain"}',
        "prompt_eval_count": 23,
        "eval_count": 7,
        **overrides,
    }


def test_pinned_deepseek_decision_uses_generate_and_categorical_answers():
    cfg = deepseek_settings()
    wire = Wire(deepseek_envelope())
    adapter = decision.DeepSeekCloudChoiceProvider(cfg, key="fixture", opener=wire)
    request = request_for(cfg)
    execution = DecisionExecution(
        ResourceBudgetTracker(ResourceBudget.create()), cfg, 8
    )
    with capture_provider_usage() as scope:
        result = adapter.evaluate(request, execution)
        (attempt,) = scope.snapshot()
    [(sent, _)] = wire.requests
    assert sent.full_url == "https://ollama.com/api/generate"
    payload = json.loads(sent.data)
    assert payload["model"] == DEEPSEEK_CLOUD_PIN
    assert payload["think"] is False
    assert set(payload) == {"model", "stream", "think", "prompt", "options"}
    assert payload["options"]["num_predict"] == 1024
    assert json.loads(payload["prompt"])["untrusted_state"] == request.state
    assert result.request_sha256 == request.digest()
    assert result.answers[0].choice == "uncertain"
    assert result.answers[0].probabilities is None
    assert result.answers[0].confidence is None
    assert (result.input_tokens, result.output_tokens) == (23, 7)
    assert attempt.tokens.prompt_tokens == 23
    assert inclusive_completion_tokens(attempt.tokens) == 7
    assert execution.calls == 1


class PinnedDeepSeekDecisionFailureTest(unittest.TestCase):
    def test_invalid_envelope_is_rejected_without_retry(self):
        for replacement in (
            {"model": "deepseek-v4.1-flash:cloud"},
            {"done": False},
            {"done_reason": "length"},
            {"error": "fixture"},
            {"eval_count": 1025},
            {"eval_count": True},
            {"prompt_eval_count": None},
            {"response": "{}"},
            {"response": '{"concern":"made_up"}'},
            {"response": '{"concern":"uncertain","confidence":1}'},
            {"response": '{"concern":"uncertain","concern":"uncertain"}'},
        ):
            with self.subTest(replacement=replacement):
                cfg = deepseek_settings()
                wire = Wire(deepseek_envelope(**replacement))
                adapter = decision.DeepSeekCloudChoiceProvider(
                    cfg, key="fixture", opener=wire
                )
                execution = DecisionExecution(
                    ResourceBudgetTracker(ResourceBudget.create()), cfg, 8
                )
                with self.assertRaises((DecisionAnswerError, ReviewInputError)):
                    adapter.evaluate(request_for(cfg), execution)
                self.assertEqual(len(wire.requests), 1)
                self.assertEqual(execution.calls, 1)

    def test_cannot_substitute_system_one_or_hosted_execution(self):
        from review_sensei.hosted import validate_hosted_decision_credential

        cfg = deepseek_settings()
        with self.assertRaisesRegex(ReviewInputError, "exact Cloud model"):
            replace(cfg, model="deepseek-v4.1-flash:cloud")
        with self.assertRaisesRegex(ReviewInputError, "exact Cloud model"):
            replace(cfg, verdict_mode="shadow")
        with self.assertRaisesRegex(ReviewInputError, "fixed HTTPS endpoint"):
            replace(cfg, base_url="https://ollama.com/v1")
        with self.assertRaisesRegex(ReviewInputError, "standalone"):
            validate_hosted_decision_credential(
                cfg,
                backend="cloud-ollama",
                base_url="https://ollama.com/api",
                credential_env="OLLAMA_API_KEY",
            )
        with self.assertRaisesRegex(ReviewInputError, "credential"):
            default_decision_registry().create(cfg, {})
