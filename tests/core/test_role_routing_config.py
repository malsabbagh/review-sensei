"""Public configuration contract; no credentials, GitHub mutations or network calls."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from review_sensei.cli.inference_config import _review_environ
from review_sensei.configuration import parse_configuration_text, resolve_inference
from review_sensei.errors import ReviewInputError
from review_sensei.hosted import plan_hosted_execution
from review_sensei.providers.decision import default_decision_registry

SHARED = """schema: 1
routing:
  default_profile: cloud-ollama
decision:
  enabled: true
  allow_remote: true
"""


class RoleRoutingTests(unittest.TestCase):
    def test_one_provider_has_distinct_role_models_and_equal_legacy_identity(self):
        config = parse_configuration_text(SHARED)
        legacy = parse_configuration_text("""schema: 1
inference:
  backend: cloud-ollama
decision:
  enabled: true
  provider: cloud-ollama
  model: clef
  allow_remote: true
  api_key_env: OLLAMA_API_KEY
""")
        for c in (config, legacy):
            plan = plan_hosted_execution(c, environ={})
            self.assertEqual(
                (plan.backend, plan.model),
                ("cloud-ollama", "deepseek-v4.1-flash:cloud"),
            )
            self.assertEqual(
                (plan.decision.provider, plan.decision.model), ("cloud-ollama", "clef")
            )
        self.assertEqual(config.decision.digest(), legacy.decision.digest())
        self.assertIn(
            "routing.default_profile",
            resolve_inference(config, environ={}).provenance["backend"].detail,
        )

    def test_off_is_off_and_no_secret_is_read_for_config(self):
        config = parse_configuration_text(
            "schema: 1\nrouting:\n  default_profile: cloud-ollama\n"
        )
        self.assertFalse(config.decision.enabled)
        self.assertIsNone(config.decision.api_key_env)

    def test_enabled_decision_on_loopback_needs_no_cloud_credential(self):
        config = parse_configuration_text(
            SHARED.replace("cloud-ollama", "local-ollama").replace(
                "  allow_remote: true\n", ""
            )
        )
        self.assertEqual(
            (
                config.decision.provider,
                config.decision.model,
                config.decision.api_key_env,
            ),
            ("ollama", "qwen3.5:4b", None),
        )

    def test_explicit_model_only_changes_that_role(self):
        c = parse_configuration_text(
            SHARED.replace(
                "decision:\n",
                "  review:\n    model: edited-review:cloud\n  decision:\n    model: edited-decision\ndecision:\n",
            )
        )
        r = resolve_inference(c, environ={})
        self.assertEqual(r.model, "edited-review:cloud")
        self.assertIn("routing.review.model", r.provenance["model"].detail)
        self.assertEqual(c.decision.model, "edited-decision")

    def test_independent_core_decision_leaves_review_and_hosted_denial_intact(self):
        c = parse_configuration_text(
            SHARED.replace(
                "decision:\n",
                "  decision:\n    profile: openrouter\n    model: typesafe/jev-1.13\ndecision:\n  upstream_provider: typesafe\n",
            )
        )
        r = resolve_inference(c, environ={})
        self.assertEqual(
            (r.backend, r.credential_env), ("cloud-ollama", "OLLAMA_API_KEY")
        )
        self.assertEqual(
            (c.decision.provider, c.decision.model, c.decision.api_key_env),
            ("openrouter", "typesafe/jev-1.13", "OPENROUTER_API_KEY"),
        )
        with self.assertRaisesRegex(ReviewInputError, "same provider's HTTPS origin"):
            plan_hosted_execution(c, environ={})
        other = parse_configuration_text(SHARED)
        self.assertNotEqual(c.decision.digest(), other.decision.digest())

    def test_independent_roles_read_only_their_credential_name(self):
        class RoleEnvironment(dict):
            def __init__(self, allowed):
                super().__init__(
                    OLLAMA_API_KEY="synthetic-review",
                    OPENROUTER_API_KEY="synthetic-decision",
                )
                self.allowed = allowed
                self.reads = []

            def __getitem__(self, name):
                if name.endswith("_API_KEY"):
                    self.reads.append(name)
                    if name != self.allowed:
                        raise AssertionError("another role's credential was accessed")
                return super().__getitem__(name)

            def get(self, name, default=None):
                try:
                    return self[name]
                except KeyError:
                    return default

        c = parse_configuration_text(
            SHARED.replace(
                "decision:\n",
                "  decision:\n    profile: openrouter\n    model: typesafe/jev-1.13\ndecision:\n  upstream_provider: typesafe\n",
            )
        )
        review = RoleEnvironment("OLLAMA_API_KEY")
        with patch("review_sensei.cli.inference_config.os.environ", review):
            self.assertTrue(
                resolve_inference(c, environ=_review_environ()).credential_present
            )
        self.assertEqual(review.reads, ["OLLAMA_API_KEY"])
        decision = RoleEnvironment("OPENROUTER_API_KEY")
        adapter = default_decision_registry().create(c.decision, decision)
        self.assertIsNotNone(adapter)
        self.assertEqual(decision.reads, ["OPENROUTER_API_KEY"])

    def test_review_specific_override_does_not_replace_shared_decision_selection(self):
        config = parse_configuration_text(
            SHARED.replace(
                "decision:\n",
                "  review:\n    profile: openai-compatible\n    model: review-model\ndecision:\n",
            )
        )
        r = resolve_inference(config, environ={})
        self.assertEqual(
            (r.backend, r.model, r.credential_env),
            ("openai-compatible", "review-model", "OPENAI_API_KEY"),
        )
        self.assertEqual(config.decision.provider, "cloud-ollama")

    def test_mislabeled_decision_key_is_refused_even_on_the_core_route(self):
        c = parse_configuration_text(
            SHARED.replace(
                "decision:\n",
                "  decision:\n    profile: openrouter\n    model: typesafe/jev-1.13\ndecision:\n  upstream_provider: typesafe\n  api_key_env: OLLAMA_API_KEY\n",
            )
        )
        with self.assertRaisesRegex(ReviewInputError, "origin"):
            resolve_inference(c, environ={})

    def test_custom_gateway_needs_its_own_key_not_a_public_vendor_key(self):
        c = parse_configuration_text(
            SHARED.replace(
                "decision:\n",
                "  review:\n    profile: openai-compatible\n    model: chosen-review\ndecision:\n",
            )
            + "advanced:\n  endpoint:\n    base_url: https://example.test/v1\n    allow_custom_endpoint: true\n"
        )
        with self.assertRaisesRegex(ReviewInputError, "origin"):
            resolve_inference(c, environ={})

    def test_missing_routes_models_permissions_and_conflicts_refuse_without_inference(
        self,
    ):
        for text in (
            SHARED.replace("cloud-ollama", "unknown"),
            SHARED.replace("cloud-ollama", "openai-compatible"),
            SHARED.replace("  allow_remote: true\n", ""),
            SHARED.replace(
                "decision:\n",
                "  review:\n    profile: openai-compatible\ninference:\n  backend: cloud-ollama\ndecision:\n",
            ),
            SHARED.replace("decision:\n", "  decision:\n    model: null\ndecision:\n"),
            SHARED.replace(
                "decision:\n", "  code:\n    model: not-enabled\ndecision:\n"
            ),
            SHARED.replace(
                "decision:\n",
                "  decision:\n    profile: openai-compatible\ndecision:\n  provider: cloud-ollama\n",
            ),
            SHARED.replace(
                "decision:\n", "  decision:\n    model: clef\ndecision:\n"
            ).replace("enabled: true", "enabled: false"),
        ):
            with self.subTest(text=text), self.assertRaises(ReviewInputError):
                parse_configuration_text(text)
