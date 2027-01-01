"""Public configuration contract; no credentials, GitHub mutations or network calls."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from review_sensei.cli.inference_config import _review_environ
from review_sensei.configuration import parse_configuration_text, resolve_inference
from review_sensei.errors import ReviewInputError
from review_sensei.hosted import plan_hosted_execution
from review_sensei.providers.decision import default_decision_registry
from review_sensei.role_routing import expand_role_routing

SHARED = """schema: 1
routing:
  default_profile: cloud-ollama
decision:
  enabled: true
  allow_remote: true
"""


class RoleRoutingTests(unittest.TestCase):
    def test_named_profile_requires_an_explicit_model_for_every_backend(self):
        for profile, review_model in (
            ("local-ollama", "qwen3.5:4b"),
            ("cloud-ollama", "deepseek-v4.1-flash:cloud"),
            ("openrouter", "deepseek/deepseek-v4.1-flash"),
            ("openai", "gpt-4o-mini"),
            ("openai-compatible", "gpt-4o-mini"),
            ("gemini", "gemini-3.8-flash"),
        ):
            with self.subTest(profile=profile):
                text = f"schema: 1\nrouting:\n  default_profile: {profile}\n"
                cfg = parse_configuration_text(text)
                with self.assertRaises(ReviewInputError) as error:
                    resolve_inference(cfg, environ={})
                self.assertEqual(error.exception.diagnostic, "llm_route_unconfigured")
                parsed = parse_configuration_text(
                    text + f"  review:\n    model: {review_model}\n"
                )
                self.assertEqual(
                    resolve_inference(parsed, environ={}).model, review_model
                )
                self.assertFalse(parsed.decision.enabled)
                with self.assertRaisesRegex(ReviewInputError, "routing.decision.model"):
                    parse_configuration_text(
                        text + "decision:\n  enabled: true\n  allow_remote: true\n"
                    )

    def test_derived_decision_credential_keeps_the_selector_provenance(self):
        for route, line in (
            ("  default_profile: cloud-ollama", 3),
            ("  decision:\n    profile: cloud-ollama", 4),
        ):
            with self.subTest(route=route):
                cfg = parse_configuration_text(
                    f"schema: 1\nrouting:\n{route}\ndecision:\n  enabled: true\n  allow_remote: true\n  model: selected\n"
                )
                self.assertFalse(cfg.is_declared("decision.api_key_env"))
                self.assertEqual(cfg.line_of("decision.api_key_env"), line)
                self.assertTrue(cfg.is_declared("decision.model"))
        explicit = parse_configuration_text(
            SHARED + "  model: chosen\n  api_key_env: KEY\n"
        )
        self.assertEqual(explicit.line_of("decision.model"), 7)
        self.assertEqual(explicit.line_of("decision.api_key_env"), 8)

    def test_explicit_decision_model_can_come_from_either_spelling(self):
        for profile, model, extra in (
            ("openrouter", "typesafe/jev", "  upstream_provider: typesafe\n"),
            ("gemini", "gemini-3.8-flash", ""),
            ("openai-compatible", "gpt-4o-mini", ""),
        ):
            for shared in (True, False):
                with self.subTest(profile=profile, shared=shared):
                    selector = (
                        f"  default_profile: {profile}\n"
                        if shared
                        else f"  decision:\n    profile: {profile}\n"
                    )
                    routing = "schema: 1\nrouting:\n" + selector
                    legacy = (
                        "decision:\n  enabled: true\n  allow_remote: true\n" + extra
                    )
                    with self.assertRaises(ReviewInputError) as error:
                        parse_configuration_text(routing + legacy, source="routes.yml")
                    self.assertIn(
                        "routes.yml:3:" if shared else "routes.yml:4:",
                        str(error.exception),
                    )
                    self.assertIn(
                        "routing.decision.model or decision.model", str(error.exception)
                    )
                    for text in (
                        routing + legacy + f"  model: {model}\n",
                        routing
                        + ("  decision:\n" if shared else "")
                        + f"    model: {model}\n"
                        + legacy,
                    ):
                        self.assertEqual(
                            parse_configuration_text(text).decision.model, model
                        )

    def test_decision_route_without_enablement_is_rejected(self):
        with self.assertRaisesRegex(
            ReviewInputError, "requires decision.enabled: true"
        ):
            parse_configuration_text(
                "schema: 1\nrouting:\n  decision:\n    profile: cloud-ollama\n"
            )

    def test_review_model_override_cannot_supply_the_local_decision_model(self):
        with self.assertRaisesRegex(ReviewInputError, "routing.decision.model"):
            parse_configuration_text("""schema: 1
routing:
  default_profile: local-ollama
  review:
    model: selected-review
decision:
  enabled: true
""")

    def test_null_legacy_selectors_are_omitted_and_explicit_values_win(self):
        for absent in ("", "null"):
            with self.subTest(absent=absent):
                cfg = parse_configuration_text(f"""schema: 1
routing:
  default_profile: cloud-ollama
  review:
    model: selected:cloud
  decision:
    model: clef
inference:
  backend: {absent}
  model: {absent}
decision:
  enabled: true
  allow_remote: true
  provider: {absent}
  model: {absent}
""")
                r = resolve_inference(cfg, environ={})
                self.assertEqual(
                    (r.backend, r.model), ("cloud-ollama", "selected:cloud")
                )
                self.assertEqual(
                    (cfg.decision.provider, cfg.decision.model),
                    ("cloud-ollama", "clef"),
                )
                self.assertEqual(cfg.line_of("inference.backend"), 3)
        cfg = parse_configuration_text(
            SHARED
            + "  provider: ollama\n  model: custom\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\n"
        )
        self.assertEqual(resolve_inference(cfg, environ={}).backend, "local-ollama")
        self.assertEqual(
            (cfg.decision.provider, cfg.decision.model), ("ollama", "custom")
        )
        self.assertIsNone(cfg.decision.api_key_env)

    def test_declared_leaves_keep_their_source_lines(self):
        cfg = parse_configuration_text("""schema: 1
routing:
  review:
    profile: local-ollama
    model: selected
  decision:
    profile: cloud-ollama
    model: clef
decision:
  enabled: true
  allow_remote: true
""")
        for legacy, route, line in (
            ("inference.backend", "routing.review.profile", 4),
            ("inference.model", "routing.review.model", 5),
            ("decision.provider", "routing.decision.profile", 7),
            ("decision.model", "routing.decision.model", 8),
        ):
            with self.subTest(route=route):
                self.assertEqual(cfg.line_of(route), line)
                self.assertEqual(cfg.line_of(legacy), line)
        with self.assertRaisesRegex(ReviewInputError, "missing source position"):
            expand_role_routing(
                {"routing": {"review": {"model": "unbound"}}},
                {"routing": 2, "routing.review": 3},
                source="routes.yml",
            )

    def test_disabled_decision_and_conflict_errors_identify_the_requested_route(self):
        for profile, legacy, expected in (
            (
                "unknown",
                "enabled: false",
                "4: routing.decision.profile: requires a supported",
            ),
            (
                "openrouter",
                "enabled: false",
                "3: routing.decision: requires decision.enabled",
            ),
            (
                "openrouter",
                "enabled: true\n  provider: cloud-ollama",
                "4: routing.decision.profile: conflicts with decision.provider",
            ),
        ):
            with self.subTest(profile=profile, legacy=legacy):
                with self.assertRaises(ReviewInputError) as caught:
                    parse_configuration_text(
                        f"schema: 1\nrouting:\n  decision:\n    profile: {profile}\ndecision:\n  {legacy}\n",
                        source="routes.yml",
                    )
                self.assertIn(f"routes.yml:{expected}", str(caught.exception))

    def test_review_only_selection_does_not_supply_missing_legacy_decision_fields(self):
        with self.assertRaisesRegex(ReviewInputError, "explicit provider and model"):
            parse_configuration_text("""schema: 1
routing:
  review:
    profile: cloud-ollama
decision:
  enabled: true
  allow_remote: true
  provider: cloud-ollama
""")

    def test_unrelated_decision_route_preserves_legacy_review_gateway(self):
        for route in (
            "  decision:\n    profile: local-ollama",
            "  default_profile: local-ollama",
        ):
            with self.subTest(route=route):
                cfg = parse_configuration_text(f"""schema: 1
routing:
{route}
inference:
  backend: openai-compatible
  model: gpt-4o-mini
advanced:
  endpoint:
    base_url: https://gateway.example.test/v1
    allow_custom_endpoint: true
decision:
  enabled: true
  model: qwen3.5:4b
""")
                r = resolve_inference(cfg, environ={})
                self.assertEqual(r.base_url, "https://gateway.example.test/v1")
                self.assertEqual(r.credential_env, "OPENAI_API_KEY")
                self.assertEqual(cfg.decision.provider, "ollama")

    def test_legacy_review_cannot_share_a_custom_key_with_another_origin(self):
        cfg = parse_configuration_text("""schema: 1
routing:
  decision:
    profile: cloud-ollama
inference:
  backend: openai-compatible
  model: gpt-4o-mini
advanced:
  endpoint:
    base_url: https://gateway.example.test/v1
    allow_custom_endpoint: true
    credential_env: FIXTURE_KEY
decision:
  enabled: true
  allow_remote: true
  api_key_env: FIXTURE_KEY
  model: clef
""")
        with self.assertRaisesRegex(ReviewInputError, "different role origins"):
            resolve_inference(cfg, environ={})

    def test_one_provider_has_distinct_role_models_and_equal_legacy_identity(self):
        config = parse_configuration_text(
            SHARED + "  model: clef\ninference:\n  model: deepseek-v4.1-flash:cloud\n"
        )
        legacy = parse_configuration_text("""schema: 1
inference:
  backend: cloud-ollama
  model: deepseek-v4.1-flash:cloud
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
                "  allow_remote: true\n", "  model: qwen3.5:4b\n"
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
        self.assertEqual(c.line_of("decision.model"), 7)
        self.assertEqual(c.line_of("routing.decision.model"), 7)

    def test_independent_core_decision_leaves_review_and_hosted_denial_intact(self):
        c = parse_configuration_text(
            SHARED.replace(
                "decision:\n",
                "  decision:\n    profile: openrouter\n    model: typesafe/jev-1.13\ndecision:\n  upstream_provider: typesafe\n",
            )
            + "inference:\n  model: deepseek-v4.1-flash:cloud\n"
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
        other = parse_configuration_text(
            SHARED + "  model: clef\ninference:\n  model: deepseek-v4.1-flash:cloud\n"
        )
        self.assertNotEqual(c.decision.digest(), other.decision.digest())

    def test_independent_roles_read_only_their_credential_name(self):
        class RoleEnvironment(dict):
            def __init__(self, allowed):
                super().__init__(
                    OLLAMA_API_KEY="synthetic-ollama",
                    OPENROUTER_API_KEY="synthetic-openrouter",
                    OPENAI_API_KEY="synthetic-openai",
                    GEMINI_API_KEY="synthetic-gemini",
                )
                self.allowed = allowed
                self.reads = []

            def __getitem__(self, name):
                if name.endswith("_KEY"):
                    self.reads.append(name)
                    if name != self.allowed:
                        raise AssertionError("another role's credential was accessed")
                return super().__getitem__(name)

            def get(self, name, default=None):
                try:
                    return self[name]
                except KeyError:
                    return default

        independent = parse_configuration_text(
            SHARED.replace(
                "decision:\n",
                "  decision:\n    profile: openrouter\n    model: typesafe/jev-1.13\ndecision:\n  upstream_provider: typesafe\n",
            )
            + "inference:\n  model: deepseek-v4.1-flash:cloud\n"
        )
        routes = [(independent, "OLLAMA_API_KEY", "OPENROUTER_API_KEY")]
        for profile, model, review_key in (
            ("openrouter", "deepseek/deepseek-v4.1-flash", "OPENROUTER_API_KEY"),
            ("openai-compatible", "gpt-4o-mini", "OPENAI_API_KEY"),
            ("gemini", "gemini-3.8-flash", "GEMINI_API_KEY"),
        ):
            cfg = parse_configuration_text(
                SHARED.replace(
                    "decision:\n",
                    f"  review:\n    profile: {profile}\n    model: {model}\ndecision:\n",
                )
                + "  model: clef\n"
            )
            routes.append((cfg, review_key, "OLLAMA_API_KEY"))
        for cfg, review_key, decision_key in routes:
            with self.subTest(review=review_key, decision=decision_key):
                review = RoleEnvironment(review_key)
                with patch("review_sensei.cli.inference_config.os.environ", review):
                    self.assertTrue(
                        resolve_inference(
                            cfg, environ=_review_environ()
                        ).credential_present
                    )
                self.assertEqual(review.reads, [review_key])
                decision = RoleEnvironment(decision_key)
                adapter = default_decision_registry().create(cfg.decision, decision)
                self.assertIsNotNone(adapter)
                self.assertEqual(decision.reads, [decision_key])

    def test_review_specific_override_does_not_replace_shared_decision_selection(self):
        config = parse_configuration_text(
            SHARED.replace(
                "decision:\n",
                "  review:\n    profile: openai-compatible\n    model: review-model\ndecision:\n",
            )
            + "  model: clef\n"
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
            + "inference:\n  model: deepseek-v4.1-flash:cloud\n"
        )
        with self.assertRaisesRegex(
            ReviewInputError, "Decision credential.*origin https://ollama.com"
        ):
            resolve_inference(c, environ={})

    def test_custom_gateway_needs_its_own_key_not_a_public_vendor_key(self):
        c = parse_configuration_text(
            SHARED.replace(
                "decision:\n",
                "  review:\n    profile: openai-compatible\n    model: chosen-review\ndecision:\n",
            )
            + "  model: clef\nadvanced:\n  endpoint:\n    base_url: https://example.test/v1\n    allow_custom_endpoint: true\n"
        )
        with self.assertRaisesRegex(
            ReviewInputError, "Review credential.*origin https://api.openai.com"
        ):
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
