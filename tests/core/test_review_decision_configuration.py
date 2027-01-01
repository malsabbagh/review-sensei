"""Public configuration and CLI activation of the opt-in review decision pass."""

from __future__ import annotations

import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from isolated_working_directory import IsolatedWorkingDirectoryMixin
from test_review_decision_adapters import Wire

from review_sensei.cli import main
from review_sensei.configuration import default_configuration, parse_configuration_text
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.errors import ReviewInputError
from review_sensei.hosted import plan_hosted_execution, render_hosted_plan
from review_sensei.models import ReviewResult
from review_sensei.providers.decision import DecisionRegistry, default_decision_registry
from review_sensei.review_decision_contract import (
    ReviewDecisionAnswer,
    ReviewDecisionResponse,
)
from review_sensei.schemas import validate_public_document

DIFF = """diff --git a/src/app.py b/src/app.py
--- a/src/app.py
+++ b/src/app.py
@@ -1 +1,2 @@
 keep
+change
"""
LOCAL = {"enabled": True, "provider": "ollama", "model": "decision-model"}
REMOTE = {
    "enabled": True,
    "provider": "openrouter",
    "model": "decision/model",
    "base_url": "https://openrouter.ai/api/v1",
    "api_key_env": "DECISION_TEST_KEY",
    "allow_remote": True,
    "upstream_provider": "morph",
}


def configuration_text(decision=None):
    text = "schema: 1\ninference:\n  backend: local-ollama\n  model: review-model\n"
    if decision is not None:
        text += "decision:\n" + "".join(
            f"  {key}: {json.dumps(value)}\n" for key, value in decision.items()
        )
    return text


def parse(decision=None):
    return parse_configuration_text(configuration_text(decision))


class ReviewDecisionConfigurationTests(unittest.TestCase):
    def test_existing_configuration_keeps_decisions_disabled(self):
        for configuration in (
            default_configuration(),
            parse(),
            parse({"enabled": False}),
        ):
            with self.subTest(source=configuration.source):
                self.assertEqual(configuration.decision, DecisionConfiguration())
                self.assertIsNone(
                    default_decision_registry().create(configuration.decision, {})
                )

    def test_canonical_yaml_loads_separate_local_model_endpoint_and_bounds(self):
        values = {
            **LOCAL,
            "base_url": "http://127.0.0.1:11435/api",
            "max_calls": 2,
            "max_input_bytes": 16384,
            "max_output_bytes": 8192,
            "timeout_ms": 5000,
        }
        configuration = parse(values)
        self.assertEqual(configuration.inference.model, "review-model")
        self.assertEqual(configuration.decision.model, "decision-model")
        self.assertEqual(configuration.decision.endpoint, values["base_url"])
        self.assertIsNone(configuration.decision.api_key_env)
        self.assertFalse(configuration.decision.allow_remote)
        for name in ("max_calls", "max_input_bytes", "max_output_bytes", "timeout_ms"):
            self.assertEqual(getattr(configuration.decision, name), values[name])
        self.assertTrue(configuration.is_declared("decision.model"))

    def test_decision_defaults_follow_the_effective_review_budget(self):
        for mode, calls, deadline, expected in (
            ("legacy", 64, 600, (4, 30_000)),
            ("unified", 1, 600, (1, 7_500)),
            ("unified", 6, 600, (3, 22_500)),
            ("unified", 8, 600, (4, 30_000)),
            ("unified", 16, 600, (8, 60_000)),
            ("unified", 64, 600, (8, 60_000)),
            ("unified", 64, 10, (8, 10_000)),
        ):
            with self.subTest(mode=mode, calls=calls, deadline=deadline):
                configuration = parse_configuration_text(
                    configuration_text(LOCAL)
                    + f"advanced:\n  review_work:\n    mode: {mode}\n  resources:\n"
                    + f"    max_provider_calls: {calls}\n    review_deadline_seconds: {deadline}\n"
                )
                settings = configuration.decision
                self.assertEqual((settings.max_calls, settings.timeout_ms), expected)
                self.assertEqual(
                    plan_hosted_execution(configuration, environ={}).decision, settings
                )

    def test_explicit_decision_limits_override_the_derived_defaults(self):
        values = {**LOCAL, "max_calls": 2, "timeout_ms": 5000}
        configuration = parse_configuration_text(
            configuration_text(values)
            + "advanced:\n  review_work:\n    mode: unified\n  resources:\n"
            + "    max_provider_calls: 64\n"
        )
        self.assertEqual(configuration.decision, parse(values).decision)

    def test_explicit_256kib_decision_input_limit_parses_with_unified_mode(self):
        values = {**LOCAL, "max_input_bytes": 262_144}
        configuration = parse_configuration_text(
            configuration_text(values)
            + "advanced:\n  review_work:\n    mode: unified\n  resources:\n"
            + "    max_provider_calls: 64\n"
        )
        self.assertEqual(configuration.decision.max_input_bytes, 262_144)
        self.assertEqual(configuration.decision.max_calls, 8)
        self.assertEqual(configuration.decision.timeout_ms, 60_000)

    def test_remote_configuration_requires_independent_explicit_route(self):
        configuration = parse(REMOTE)
        self.assertEqual(configuration.decision.model, "decision/model")
        self.assertEqual(configuration.decision.api_key_env, "DECISION_TEST_KEY")
        self.assertEqual(configuration.decision.upstream_provider, "morph")
        registry = default_decision_registry()
        with self.assertRaises(ReviewInputError):
            registry.create(
                configuration.decision,
                {"OPENROUTER_API_KEY": "synthetic-review-key"},
            )
        adapter = registry.create(
            configuration.decision,
            {
                "OPENROUTER_API_KEY": "synthetic-review-key",
                "DECISION_TEST_KEY": "synthetic-decision-key",
            },
        )
        self.assertEqual(adapter.key, "synthetic-decision-key")

    def test_remote_cannot_inherit_model_credential_or_privacy_permission(self):
        for omitted in ("model", "api_key_env", "allow_remote", "upstream_provider"):
            with self.subTest(omitted=omitted), self.assertRaises(ReviewInputError):
                parse({key: value for key, value in REMOTE.items() if key != omitted})

    def test_local_only_configuration_refuses_cloud_models_and_nonloopback_routes(self):
        for changes in (
            {"base_url": "https://ollama.com/api"},
            {"base_url": "http://localhost:11434/api"},
            {"base_url": "http://192.0.2.1:11434/api"},
            {"model": "review-model:cloud"},
            {"api_key_env": "OPENROUTER_API_KEY"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ReviewInputError):
                parse({**LOCAL, **changes})
        with self.assertRaises(ReviewInputError):
            parse({**REMOTE, "allow_remote": False})

    def test_unknown_fields_and_unsupported_provider_do_not_silently_disable(self):
        for changes in (
            {"provider": "unsupported"},
            {"fallback_model": "other-model"},
            {"api_key": "synthetic-inline-secret"},
            {"data_collection": "allow"},
            {"required_privacy_control": "unsupported"},
            {"enabled": "true"},
            {"max_calls": True},
            {"max_calls": 0},
            {"timeout_ms": 120001},
        ):
            with self.subTest(changes=changes), self.assertRaises(ReviewInputError):
                parse({**LOCAL, **changes})

    def test_hosted_plan_displays_explicit_local_decision_and_disabled_default(self):
        for settings in (None, LOCAL):
            with self.subTest(settings=settings):
                configuration = parse(settings)
                plan = plan_hosted_execution(configuration, environ={})
                document = json.loads(render_hosted_plan(plan, as_json=True))
                self.assertEqual(document["model"], "review-model")
                self.assertEqual(document["decision"], configuration.decision.to_dict())
                self.assertEqual(document["decision"]["enabled"], settings is not None)

    def test_hosted_plan_refuses_decision_route_unavailable_on_selected_runner(self):
        # A local review runner does not silently inherit credentials for remote triage.
        with self.assertRaises(ReviewInputError):
            plan_hosted_execution(
                parse(REMOTE), environ={"DECISION_TEST_KEY": "synthetic-decision-key"}
            )
        configuration = parse_configuration_text(
            configuration_text(LOCAL).replace("local-ollama", "cloud-ollama")
        )
        with self.assertRaises(ReviewInputError):
            plan_hosted_execution(configuration, environ={})

    def test_hosted_remote_decisions_share_only_their_own_named_credential(self):
        cases = (
            ("cloud-ollama", "clef", "cloud-ollama", "OLLAMA_API_KEY", {}),
            ("openai", "gpt-6-luna", "openai-compatible", "OPENAI_API_KEY", {}),
            (
                "openrouter",
                "typesafe/jev",
                "openrouter",
                "OPENROUTER_API_KEY",
                {"upstream_provider": "typesafe"},
            ),
        )
        for provider, model, backend, key, extra in cases:
            with self.subTest(provider=provider):
                settings = {
                    "enabled": True,
                    "provider": provider,
                    "model": model,
                    "api_key_env": key,
                    "allow_remote": True,
                    **extra,
                }
                review_model = (
                    "fixture/review" if backend == "openrouter" else "review-model"
                )

                def policy(options):
                    return (
                        configuration_text(options)
                        .replace("local-ollama", backend)
                        .replace("model: review-model", f"model: {review_model}")
                    )

                plan = plan_hosted_execution(
                    parse_configuration_text(policy(settings)), environ={}
                )
                self.assertEqual(
                    (plan.backend, plan.model, plan.credential_env),
                    (backend, review_model, key),
                )
                self.assertEqual(plan.decision.model, model)
                for text in (
                    configuration_text(settings),
                    policy({**settings, "api_key_env": "ANOTHER_KEY"}),
                    policy(settings)
                    + "advanced:\n  endpoint:\n    allow_custom_endpoint: true\n    base_url: https://example.invalid/v1\n",
                ):
                    with self.assertRaises(ReviewInputError):
                        plan_hosted_execution(
                            parse_configuration_text(text), environ={}
                        )


class FakeDecisionProvider:
    name = "ollama"
    model = "decision-model"

    def __init__(self):
        self.requests = []

    def evaluate(self, request, execution):
        self.requests.append(request)
        execution.execute(request.state, lambda timeout, maximum: "{}")
        choices = {
            "kind": "behavioral_defect",
            "evidence": "supported",
            "next": "continue",
            "duplicate": "different_concern",
        }
        return ReviewDecisionResponse(
            request.digest(),
            self.name,
            self.model,
            self.model,
            tuple(
                ReviewDecisionAnswer(
                    question.name, choices[question.name.rsplit("_", 1)[1]]
                )
                for question in request.questions
            ),
        )


class ReviewDecisionCliTests(IsolatedWorkingDirectoryMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.diff = Path("review.patch")
        self.diff.write_bytes(DIFF.encode("utf-8"))
        self.config = Path(".reviewsensei.yml")
        self.fixture = Path("response.json")
        self.fixture.write_text(
            json.dumps(
                {
                    "summary": "Synthetic regression found.",
                    "comments": [
                        {
                            "path": "src/app.py",
                            "line": 2,
                            "body": "The changed behavior requires a regression fix.",
                            "severity": "high",
                            "category": "correctness",
                        }
                    ],
                    "learning_proposals": [],
                }
            ),
            encoding="utf-8",
        )

    def invoke(self, arguments, *, environment=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch.dict(os.environ, environment or {}, clear=True),
            patch(
                "socket.socket.connect", side_effect=AssertionError("network forbidden")
            ),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            status = main(arguments)
        return status, stdout.getvalue(), stderr.getvalue()

    def review(self, *, environment=None):
        return self.invoke(
            [
                "--config",
                str(self.config),
                "--provider",
                "fixture",
                "--fixture-response",
                str(self.fixture),
                "--diff",
                str(self.diff),
                "--no-learning-proposals",
                "--format",
                "json",
            ],
            environment=environment,
        )

    def test_real_cli_route_dispatches_decision_adapter_and_preserves_blocker(self):
        adapter = FakeDecisionProvider()
        registry = DecisionRegistry()
        registry.register("ollama", lambda settings, environment: adapter)
        self.config.write_text(configuration_text(LOCAL), encoding="utf-8")
        with patch(
            "review_sensei.cli.default_decision_registry", return_value=registry
        ):
            status, stdout, stderr = self.review()
        self.assertEqual(status, 1, stderr)
        document = json.loads(stdout)
        self.assertEqual(len(adapter.requests), 1)
        receipt = document["decision_pass"]
        self.assertEqual(receipt["status"], "complete")
        self.assertEqual(receipt["provider"], "ollama")
        self.assertEqual(receipt["model"], "decision-model")
        self.assertEqual(receipt["calls"], 1)
        self.assertEqual(receipt["candidates"][0]["action"], "continue")
        self.assertEqual(document["comments"][0]["severity"], "high")
        self.assertEqual(document["comments"][0]["path"], "src/app.py")

    def test_unified_local_review_uses_the_relative_decision_allowance(self):
        self.diff.write_text(
            "diff --git a/src/app.py b/src/app.py\n--- a/src/app.py\n+++ b/src/app.py\n"
            "@@ -1 +1,18 @@\n keep\n"
            + "".join(f"+setting_{index} = None\n" for index in range(17)),
            encoding="utf-8",
            newline="\n",
        )
        self.fixture.write_text(
            json.dumps(
                {
                    "summary": "The synthetic settings need validation.",
                    "comments": [
                        {
                            "path": "src/app.py",
                            "line": index + 2,
                            "body": f"The caller uses setting_{index} before validating it.",
                            "severity": "high",
                            "category": "correctness",
                        }
                        for index in range(17)
                    ],
                }
            ),
            encoding="utf-8",
        )
        for budget, expected_exit, expected_calls in ((8, 2, 4), (16, 1, 5)):
            with self.subTest(budget=budget):
                adapter = FakeDecisionProvider()
                registry = DecisionRegistry()
                registry.register("ollama", lambda settings, environment: adapter)
                self.config.write_text(
                    configuration_text(LOCAL)
                    + "advanced:\n  review_work:\n    mode: unified\n  resources:\n"
                    + f"    max_provider_calls: {budget}\n",
                    encoding="utf-8",
                )
                with patch(
                    "review_sensei.cli.default_decision_registry", return_value=registry
                ):
                    status, stdout, stderr = self.review()
                self.assertEqual(status, expected_exit, stderr)
                self.assertEqual(len(adapter.requests), expected_calls)
                result = ReviewResult.from_dict(json.loads(stdout))
                self.assertEqual(len(result.comments), 17)
                self.assertEqual(
                    result.review_status,
                    "complete" if expected_exit == 1 else "partial",
                )

    def test_cli_reports_only_observed_clef_failure_and_keeps_candidate(self):
        sentinel = "DO_NOT_RECORD_PRIVATE_PROVIDER_TEXT"
        self.config.write_text(
            configuration_text(
                {
                    "enabled": True,
                    "provider": "cloud-ollama",
                    "model": "clef",
                    "allow_remote": True,
                    "api_key_env": "DECISION_TEST_KEY",
                }
            ),
            encoding="utf-8",
        )
        cases = (
            (Wire(error=TimeoutError(sentinel)), "transport_timeout"),
            (Wire(error=URLError(TimeoutError(sentinel))), "transport_timeout"),
            (Wire(error=URLError(sentinel + " timeout")), "transport_error"),
            (
                Wire(
                    error=HTTPError(
                        "https://synthetic.invalid",
                        503,
                        sentinel,
                        {},
                        io.BytesIO(sentinel.encode()),
                    )
                ),
                "http_error",
            ),
            (
                Wire(
                    {
                        "model": "clef",
                        "answers": {
                            "c0000_kind": {"type": "refusal", "message": sentinel}
                        },
                    }
                ),
                "refusal",
            ),
            (
                Wire(
                    {
                        "model": "clef",
                        "answers": {
                            "other_id": {"type": "refusal", "message": sentinel}
                        },
                    }
                ),
                "invalid_response",
            ),
            (
                Wire(
                    {
                        "model": "clef",
                        "answers": {
                            "c0000_kind": {"type": "unknown", "message": sentinel}
                        },
                    }
                ),
                "invalid_response",
            ),
            (
                Wire(
                    {
                        "model": "other-model",
                        "answers": {"c0000_kind": {"type": "refusal"}},
                    }
                ),
                "invalid_response",
            ),
            (Wire(raw=sentinel.encode()), "invalid_response"),
            (Wire(raw=b"\xff"), "invalid_response"),
        )
        for wire, expected in cases:
            with (
                self.subTest(expected=expected),
                patch(
                    "review_sensei.providers.decision.build_opener",
                    return_value=SimpleNamespace(open=wire),
                ),
            ):
                status, stdout, stderr = self.review(
                    environment={"DECISION_TEST_KEY": sentinel}
                )
                self.assertEqual(status, 2, stderr)
                self.assertNotIn(sentinel, stdout + stderr)
                result = json.loads(stdout)
                self.assertEqual(result["review_status"], "partial")
                self.assertEqual(result["comments"][0]["severity"], "high")
                receipt = result["decision_pass"]
                self.assertEqual(receipt["unprocessed_reasons"], {expected: 1})
                self.assertEqual(
                    (receipt["schema_version"], receipt["provider"], receipt["model"]),
                    ("1.1", "cloud-ollama", "clef"),
                )
                self.assertEqual(
                    (
                        receipt["status"],
                        receipt["models"],
                        receipt["verification_called"],
                    ),
                    ("incomplete", [], False),
                )
                self.assertEqual((len(wire.requests), receipt["calls"]), (1, 1))
                self.assertEqual(receipt["candidates"][0]["action"], "human_review")
                validate_public_document(result, "review-result")
                self.assertEqual(
                    ReviewResult.from_dict(result).to_dict()["decision_pass"], receipt
                )
                for bad in ({"arbitrary_message": 1}, {expected: True}, {expected: 2}):
                    with self.assertRaises(ReviewInputError):
                        ReviewResult.from_dict(
                            {
                                **result,
                                "decision_pass": {
                                    **receipt,
                                    "unprocessed_reasons": bad,
                                },
                            }
                        )
                legacy = dict(receipt, schema_version="1.0")
                legacy.pop("unprocessed_reasons")
                self.assertEqual(
                    ReviewResult.from_dict(
                        {**result, "decision_pass": legacy}
                    ).decision_pass,
                    legacy,
                )

    def test_disabled_cli_never_constructs_or_dispatches_decision_adapter(self):
        registry = DecisionRegistry()
        factory = unittest.mock.Mock(side_effect=AssertionError("disabled adapter"))
        registry.register("ollama", factory)
        self.config.write_text(configuration_text(), encoding="utf-8")
        with patch(
            "review_sensei.cli.default_decision_registry", return_value=registry
        ):
            status, stdout, stderr = self.review()
        self.assertEqual(status, 1, stderr)
        factory.assert_not_called()
        self.assertNotIn("decision_pass", json.loads(stdout))

    def test_missing_decision_credential_refuses_cli_before_review_dispatch(self):
        self.config.write_text(configuration_text(REMOTE), encoding="utf-8")
        with patch(
            "review_sensei.providers.fixture.FixtureProvider.complete",
            side_effect=AssertionError(
                "review must not start with invalid decision configuration"
            ),
        ) as complete:
            status, stdout, stderr = self.review()
        self.assertEqual(status, 2, stderr)
        self.assertEqual(stdout, "")
        self.assertIn("credential", stderr)
        complete.assert_not_called()

    def test_plan_and_doctor_report_decision_configuration_without_secrets_or_dispatch(
        self,
    ):
        self.config.write_text(configuration_text(REMOTE), encoding="utf-8")
        for command in ("plan", "doctor"):
            with self.subTest(command=command):
                arguments = [command, "--config", str(self.config), "--json"]
                if command == "plan":
                    arguments += ["--diff", str(self.diff)]
                with patch(
                    "review_sensei.cli.default_decision_registry",
                    side_effect=AssertionError("display must not construct an adapter"),
                ):
                    status, stdout, stderr = self.invoke(
                        arguments,
                        environment={"DECISION_TEST_KEY": "synthetic-display-secret"},
                    )
                document = json.loads(stdout)
                if command == "doctor":
                    # Default doctor reports local workstation readiness.
                    self.assertEqual(status, 0, stderr)
                    self.assertEqual(document["status"], "pass")
                    self.assertNotIn(
                        "automation-admission",
                        [check["name"] for check in document["checks"]],
                    )
                    with patch(
                        "review_sensei.cli.default_decision_registry",
                        side_effect=AssertionError(
                            "display must not construct an adapter"
                        ),
                    ):
                        session_status, session_out, session_err = self.invoke(
                            [*arguments, "--session"],
                            environment={
                                "DECISION_TEST_KEY": "synthetic-display-secret"
                            },
                        )
                    self.assertEqual(session_status, 2, session_err)
                    session_doc = json.loads(session_out)
                    self.assertIn(
                        "automation-admission",
                        [
                            check["name"]
                            for check in session_doc["checks"]
                            if check["status"] == "action"
                        ],
                    )
                else:
                    self.assertEqual(status, 0, stderr)
                    self.assertEqual(document["operations"]["provider_calls"], 0)
                decision = document["provider_configuration"]["decision"]
                self.assertTrue(decision["enabled"])
                self.assertEqual(decision["model"], "decision/model")
                self.assertEqual(decision["api_key_env"], "DECISION_TEST_KEY")
                self.assertTrue(decision["allow_remote"])
                self.assertNotIn("synthetic-display-secret", stdout + stderr)
