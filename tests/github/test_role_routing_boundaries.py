"""Offline credential-access checks for diagnostic previews and hosted execution."""

from __future__ import annotations

import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path
from unittest.mock import patch

from review_sensei_github.v6_fresh_analysis import (
    filtered_hosted_environ,
    v6_provider_settings,
)

from review_sensei.configuration import parse_configuration_text
from review_sensei.diagnostics import build_plan, run_doctor
from review_sensei.errors import ReviewInputError
from review_sensei.hosted import plan_hosted_execution

ROUTED = "schema: 1\nrouting:\n  default_profile: openai-compatible\n  review:\n    model: gpt-4o-mini\n"
GATEWAY = "https://example.test/v1"


class _Environment(Mapping):
    """Record lookups, including values copied by eager environment snapshots."""

    def __init__(self):
        self.values_by_name = {
            "OLLAMA_API_KEY": "synthetic-ollama",
            "OPENAI_API_KEY": "synthetic-openai",
            "OPENROUTER_API_KEY": "synthetic-router",
            "GATEWAY_KEY": "synthetic-gateway",
        }
        self.reads = []

    def __getitem__(self, name):
        if name.endswith("_KEY"):
            self.reads.append(name)
        return self.values_by_name[name]

    def __iter__(self):
        return iter(self.values_by_name)

    def __len__(self):
        return len(self.values_by_name)


class RoleRoutingBoundaries(unittest.TestCase):
    def setUp(self):
        self.config = (
            Path(self.enterContext(tempfile.TemporaryDirectory())) / "config.yml"
        )
        self.config.write_text(ROUTED)
        self.env = _Environment()
        self.enterContext(patch("os.environ", self.env))

    def test_diagnostics_validate_final_overrides_before_reading_a_key(self):
        for options in (
            {"base_url": GATEWAY, "allow_custom_endpoint": True},
            {"api_key_env": "OLLAMA_API_KEY"},
        ):
            with self.subTest(options=options):
                with self.assertRaisesRegex(ReviewInputError, "origin"):
                    build_plan(config=self.config, **options)
                doctor = run_doctor(config=self.config, **options)
                self.assertNotIn("provider_configuration", doctor)
                self.assertEqual(doctor["status"], "action")
                self.assertEqual(self.env.reads, [])

    def test_gateway_preview_reads_only_the_explicit_key(self):
        self.config.write_text(
            ROUTED
            + f"advanced:\n  endpoint:\n    base_url: {GATEWAY}\n    allow_custom_endpoint: true\n"
        )
        plan = build_plan(config=self.config, api_key_env="GATEWAY_KEY")
        self.assertTrue(plan["provider_configuration"]["credential_present"])
        self.assertEqual(self.env.reads, ["GATEWAY_KEY"])
        self.assertNotIn("synthetic-", str(plan))

    def test_profile_checks_decision_binding_before_credential_lookup(self):
        self.config.write_text(
            ROUTED
            + "decision:\n  enabled: true\n  provider: cloud-ollama\n  model: clef\n"
            "  allow_remote: true\n  api_key_env: OPENROUTER_API_KEY\n"
        )
        with self.assertRaisesRegex(ReviewInputError, "origin"):
            build_plan(
                config=self.config,
                profile="openrouter-sonnet",
                model="anthropic/claude-3.5-sonnet",
            )
        self.assertEqual(self.env.reads, [])

    def test_hosted_rejects_a_different_origin_even_with_decisions_off(self):
        with self.assertRaisesRegex(ReviewInputError, "origin"):
            v6_provider_settings(
                parse_configuration_text(ROUTED),
                provider_base_url=GATEWAY,
                allow_custom_endpoint=True,
            )
        self.assertEqual(self.env.reads, [])

    def test_decision_only_route_keeps_legacy_review_but_refuses_shared_key(self):
        text = (
            "schema: 1\ninference:\n  backend: openai-compatible\n  model: gpt-4o-mini\n"
            "routing:\n  decision:\n    profile: cloud-ollama\n"
            "decision:\n  enabled: true\n  allow_remote: true\n  model: clef\n  api_key_env: GATEWAY_KEY\n"
        )
        self.config.write_text(text)
        with self.assertRaisesRegex(ReviewInputError, "different role origins"):
            build_plan(config=self.config, api_key_env="GATEWAY_KEY")
        with self.assertRaisesRegex(ReviewInputError, "same provider"):
            v6_provider_settings(parse_configuration_text(text))
        self.assertEqual(self.env.reads, [])
        plan = build_plan(config=self.config)
        self.assertEqual(
            plan["provider_configuration"]["credential_env"], "OPENAI_API_KEY"
        )
        self.assertEqual(self.env.reads, ["OPENAI_API_KEY"])

    def test_hosted_planning_filters_names_before_any_key_read(self):
        env = filtered_hosted_environ(self.env)
        self.assertNotIn("GATEWAY_KEY", set(env))
        rejected = ROUTED + (
            "decision:\n  enabled: true\n  provider: cloud-ollama\n  model: clef\n  allow_remote: true\n"
        )
        with self.assertRaisesRegex(ReviewInputError, "same provider"):
            plan_hosted_execution(parse_configuration_text(rejected), environ=env)
        self.assertEqual(self.env.reads, [])
        plan = plan_hosted_execution(parse_configuration_text(ROUTED), environ=env)
        self.assertTrue(plan.credential_present)
        self.assertEqual(self.env.reads, ["OPENAI_API_KEY"])

    def test_hosted_selects_one_key_and_reports_presence(self):
        plan, settings = v6_provider_settings(parse_configuration_text(ROUTED))
        self.assertEqual(self.env.reads, ["OPENAI_API_KEY"])
        self.assertEqual(settings.api_key, "synthetic-openai")
        self.assertTrue(plan.credential_present)
        self.assertNotIn("synthetic-", str(plan.to_dict()))

    def test_local_preview_and_hosted_ollama_leave_cloud_keys_untouched(self):
        config = ROUTED.replace("openai-compatible", "local-ollama").replace(
            "gpt-4o-mini", "qwen3.5:4b"
        )
        self.config.write_text(config)
        plan = build_plan(config=self.config)
        self.assertFalse(plan["provider_configuration"]["credential_present"])
        hosted, settings = v6_provider_settings(parse_configuration_text(config))
        self.assertIsNone(settings.api_key)
        self.assertFalse(hosted.credential_present)
        self.assertEqual(self.env.reads, [])
