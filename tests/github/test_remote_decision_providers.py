"""Network-denied contracts for the opt-in direct decision routes."""

import json
import socket
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from test_review_decision_adapters import Wire, request_for, settings

from review_sensei.decision_execution import DecisionExecution
from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.providers import decision
from review_sensei.providers.transport import DestinationBoundHTTPSHandler

_ROUTES = {
    "cloud-ollama": ("clef", "https://ollama.com/v1/systemone"),
    "openai": ("gpt-6-luna", "https://api.openai.com/v1/decisions"),
}
_KEY_ENV = "DECISION_TEST_KEY"
_ENV = {_KEY_ENV: "synthetic-decision-key"}
_PROBABILITIES = {"behavioral_defect": 0.25, "uncertain": 0.75}


def _configuration(provider, **overrides):
    defaults = {
        "model": _ROUTES[provider][0],
        "allow_remote": True,
        "api_key_env": _KEY_ENV,
    }
    return settings(provider, **(defaults | overrides))


def _response(provider):
    row = dict(
        type="choice",
        choice="uncertain",
        confidence=0.6,
        probabilities=dict(_PROBABILITIES),
    )
    if provider == "openai":
        row["name"] = "concern"
        row["probabilities"] = [
            {"value": name, "probability": probability}
            for name, probability in _PROBABILITIES.items()
        ]
    answers = [row] if provider == "openai" else {"concern": row}
    usage = {"input_tokens": 23, "output_tokens": 0}
    return dict(model=_ROUTES[provider][0], answers=answers, usage=usage), row


class RemoteDecisionProviderTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(
            patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("network forbidden"),
            )
        )
        self.registry = decision.default_decision_registry()

    def evaluate(self, configuration, wire, execution=None):
        adapter = self.registry.create(configuration, _ENV)
        if execution is None:
            execution = DecisionExecution(
                ResourceBudgetTracker(ResourceBudget()), configuration, 8
            )
        with patch.object(
            decision, "build_opener", return_value=SimpleNamespace(open=wire)
        ) as opener:
            result = adapter.evaluate(request_for(configuration), execution)
        return result, opener.call_args.args

    def assert_rejected(self, provider, wire):
        configuration = _configuration(provider)
        tracker = ResourceBudgetTracker(ResourceBudget())
        execution = DecisionExecution(tracker, configuration, 8)
        with self.assertRaises((ProviderError, ReviewInputError)):
            self.evaluate(configuration, wire, execution)
        self.assertEqual(len(wire.requests), 1)
        self.assertEqual(wire.requests[0][0].full_url, _ROUTES[provider][1])
        self.assertEqual((tracker.provider_calls, tracker.transport_retries), (1, 0))

    def test_native_requests_and_bound_closed_choice(self):
        for provider, (model, url) in _ROUTES.items():
            with self.subTest(provider=provider):
                configuration = _configuration(provider)
                request = request_for(configuration)
                question = request.questions[0]
                wire = Wire(_response(provider)[0])
                result, handlers = self.evaluate(configuration, wire)
                [(sent, _)] = wire.requests
                self.assertEqual((sent.full_url, sent.get_method()), (url, "POST"))
                self.assertEqual(
                    sent.get_header("Authorization"), f"Bearer {_ENV[_KEY_ENV]}"
                )
                https = next(
                    h for h in handlers if isinstance(h, DestinationBoundHTTPSHandler)
                )
                self.assertEqual(https._authority(url), https._destination)
                self.assertTrue(
                    any(isinstance(h, decision._NoRedirect) for h in handlers)
                )
                payload = json.loads(sent.data)
                self.assertEqual(payload["model"], model)
                if provider == "openai":
                    self.assertEqual(set(payload), {"model", "input", "questions"})
                    [message] = payload["input"]
                    self.assertEqual(message["role"], "user")
                    [part] = message["content"]
                    self.assertEqual(
                        part, dict(type="input_json", data=json.loads(request.state))
                    )
                    [native] = payload["questions"]
                    self.assertEqual(native["name"], question.name)
                    self.assertEqual(
                        [c["value"] for c in native["choices"]], list(question.choices)
                    )
                    self.assertTrue(all(c["description"] for c in native["choices"]))
                else:
                    self.assertEqual(set(payload), {"model", "state", "questions"})
                    self.assertEqual(payload["state"], json.loads(request.state))
                    native = payload["questions"][question.name]
                    self.assertEqual(set(native["criteria"]), set(question.choices))
                self.assertEqual(native["type"], "choice")
                self.assertIn(question.description, native["instructions"])
                self.assertIn("untrusted evidence", native["instructions"])
                result.validate(request)
                self.assertEqual(result.actual_model, model)
                self.assertEqual((result.input_tokens, result.output_tokens), (23, 0))
                [answer] = result.answers
                self.assertEqual(answer.name, question.name)
                self.assertEqual(answer.choice, "uncertain")
                self.assertEqual(dict(answer.probabilities), _PROBABILITIES)
                self.assertEqual(answer.confidence, 0.6)

    def test_clef_accepts_documented_rounding_without_changing_confidence(self):
        configuration = _configuration("cloud-ollama")
        for total in (0.9999, 1.0001):
            with self.subTest(total=total):
                response, row = _response("cloud-ollama")
                row["probabilities"] = {
                    "behavioral_defect": 0.25,
                    "uncertain": round(total - 0.25, 4),
                }
                result, _ = self.evaluate(configuration, Wire(response))
                [answer] = result.answers
                self.assertEqual(answer.choice, "uncertain")
                self.assertEqual(answer.confidence, 0.6)
                self.assertAlmostEqual(sum(dict(answer.probabilities).values()), 1.0)
                self.assertAlmostEqual(
                    dict(answer.probabilities)["behavioral_defect"], 0.25 / total
                )

    def test_clef_does_not_repair_invalid_distributions(self):
        for distribution in (
            {"behavioral_defect": 0.25, "uncertain": 0.7498},
            {"behavioral_defect": 0.25, "uncertain": 0.74991},
            {"unknown": 0.25, "uncertain": 0.7499},
            {"behavioral_defect": -0.0001, "uncertain": 1.0},
            {"behavioral_defect": False, "uncertain": 0.9999},
        ):
            with self.subTest(distribution=distribution):
                response, row = _response("cloud-ollama")
                row["probabilities"] = distribution
                self.assert_rejected("cloud-ollama", Wire(response))

    def test_openai_does_not_inherit_clef_rounding(self):
        response, row = _response("openai")
        row["probabilities"][1]["probability"] = 0.7499
        self.assert_rejected("openai", Wire(response))

    def test_fixed_direct_endpoint_and_explicit_remote_opt_in(self):
        for provider, (_, url) in _ROUTES.items():
            base = url.rsplit("/", 1)[0]
            bad_urls = [
                "https://alternate.example/v1",
                base.replace("https", "http"),
                base.replace("/v1", ":444/v1"),
                f"{base}/other",
                f"{base}?",
                f"{base}#",
                f"\x00{base}",
                f"{base}\x7f",
                base.replace("://", "://\r\n"),
            ]
            for overrides in (
                {"allow_remote": False},
                {"api_key_env": None},
                {"upstream_provider": "unqualified"},
                *({"base_url": value} for value in bad_urls),
            ):
                with (
                    self.subTest(provider=provider, overrides=overrides),
                    self.assertRaises(ReviewInputError),
                ):
                    _configuration(provider, **overrides)

    def test_credentials_are_explicit_and_disabled_routes_do_not_read_them(self):
        class UnreadableEnvironment(dict):
            def get(self, *args, **kwargs):
                raise AssertionError("disabled route read credentials")

        for provider in _ROUTES:
            configuration = _configuration(provider)
            self.assertIsNone(
                self.registry.create(
                    replace(configuration, enabled=False), UnreadableEnvironment()
                )
            )
            unrelated = {"OLLAMA_API_KEY": "unrelated", "OPENAI_API_KEY": "unrelated"}
            bad_keys = ("", "has space", "line\nbreak", "nonascii-é", "x" * 4097)
            for credentials in ({}, *({_KEY_ENV: key} for key in bad_keys)):
                with (
                    self.subTest(provider=provider, credential=repr(credentials)[:36]),
                    self.assertRaises(ReviewInputError),
                ):
                    self.registry.create(configuration, unrelated | credentials)

    def test_rejects_refusal_malformed_distribution_model_or_usage(self):
        for provider in _ROUTES:
            probabilities = _response(provider)[1]["probabilities"]
            if provider == "openai":
                bad = [probabilities[0], probabilities[0]]
            else:
                bad = {"uncertain": 1}
            for target, key, value in (
                ("answer", "type", "refusal"),
                ("answer", "choice", "open-ended answer"),
                ("answer", "confidence", None),
                ("answer", "confidence", float("inf")),
                ("answer", "probabilities", None),
                ("answer", "probabilities", bad),
                ("response", "model", "unconfigured-model"),
                ("usage", "input_tokens", None),
                ("usage", "input_tokens", True),
                ("usage", "output_tokens", -1),
                ("usage", "output_tokens", 9_007_199_254_740_992),
            ):
                with self.subTest(
                    provider=provider, target=target, key=key, value=value
                ):
                    response, answer = _response(provider)
                    row = {
                        "answer": answer,
                        "response": response,
                        "usage": response["usage"],
                    }[target]
                    row[key] = value
                    self.assert_rejected(provider, Wire(response))
            response, _ = _response(provider)
            del response["usage"]["output_tokens"]
            self.assert_rejected(provider, Wire(response))

    def test_rejects_wrong_missing_extra_or_duplicate_answer_ids(self):
        for provider in _ROUTES:
            response, row = _response(provider)
            if provider == "openai":
                wrong = dict(row, name="wrong")
                inventories = ([], [wrong], [row, wrong], [row, row])
            else:
                inventories = ({}, {"wrong": row}, {"concern": row, "wrong": row})
                raw = json.dumps(response).replace(
                    '"concern":', f'"concern": {json.dumps(row)}, "concern":'
                )
                self.assert_rejected(provider, Wire(raw=raw.encode()))
            for answers in inventories:
                with self.subTest(provider=provider, answers=answers):
                    self.assert_rejected(
                        provider, Wire(dict(response, answers=answers))
                    )

    def test_attempted_failure_and_shared_deadline_do_not_retry(self):
        for provider in _ROUTES:
            clock = [0.0]

            def monotonic():
                return clock[0]

            tracker = ResourceBudgetTracker(
                ResourceBudget(timeout_ms=1000), monotonic=monotonic
            )
            configuration = _configuration(provider)
            execution = DecisionExecution(tracker, configuration, 8)
            clock[0] = 0.8
            wire = Wire(
                _response(provider)[0], after_open=lambda: clock.__setitem__(0, 1.1)
            )
            with (
                patch("review_sensei.request_packing.monotonic", monotonic),
                patch("review_sensei.providers.transport.monotonic", monotonic),
            ):
                for _ in range(2):
                    with (
                        self.subTest(provider=provider),
                        self.assertRaises(ProviderError),
                    ):
                        self.evaluate(configuration, wire, execution)
            [(_, timeout)] = wire.requests
            self.assertAlmostEqual(timeout, 0.2)
            self.assertEqual(tracker.provider_calls, 1)
            self.assertGreater(execution.output_reserved, 0)
