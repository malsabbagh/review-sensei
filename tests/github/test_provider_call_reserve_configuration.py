"""Opt-in call reserve configuration, without any inference or transport."""

import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from review_sensei_github.v6_fresh_analysis import (
    compute_trusted_policy_and_config_digests,
)

from review_sensei.cli import main
from review_sensei.configuration import (
    ConfigurationError,
    default_configuration,
    parse_configuration_text,
)
from review_sensei.outcomes import ResourceBudget

BASE = """schema: 1
advanced:
  review_work:
    mode: unified
  resources:
    max_provider_calls: 2
"""
DECISION = """decision:
  enabled: true
  provider: ollama
  model: fixture
"""


class ProviderCallReserveConfigurationTests(unittest.TestCase):
    def test_reserve_changes_only_the_opted_in_hosted_configuration_identity(self):
        self.assertEqual(
            default_configuration().advanced.resources.provider_call_reserve, 0
        )

        def identity(text):
            return compute_trusted_policy_and_config_digests(
                parse_configuration_text(text),
                provider_name="ollama",
                model_name="fixture",
            )

        policy, original = identity(BASE)
        for value in ("null", "0"):
            self.assertEqual(
                identity(BASE + f"    provider_call_reserve: {value}\n"),
                (policy, original),
            )
        identities = {original}
        for reserve in (1, 31, 32):
            text = BASE + f"    provider_call_reserve: {reserve}\n"
            opted_in_policy, digest = identity(text)
            self.assertEqual(opted_in_policy, policy)
            self.assertNotIn(digest, identities)
            identities.add(digest)
        legacy = BASE.replace("mode: unified", "mode: legacy")
        self.assertEqual(
            identity(legacy), identity(legacy + "    provider_call_reserve: 32\n")
        )

    def test_reserve_keeps_the_base_limit_and_decision_defaults(self):
        baseline = parse_configuration_text(BASE + DECISION)
        for reserve in (0, 1, 32):
            with self.subTest(reserve=reserve):
                config = parse_configuration_text(
                    BASE + f"    provider_call_reserve: {reserve}\n" + DECISION
                )
                self.assertEqual(
                    config.advanced.resources.provider_call_reserve, reserve
                )
                self.assertEqual(config.advanced.resources.max_provider_calls, 2)
                self.assertEqual(
                    config.advanced.apply_review_budget(
                        ResourceBudget.create()
                    ).max_provider_calls,
                    2,
                )
                self.assertEqual(config.decision, baseline.decision)
                self.assertEqual(config.decision.max_calls, 1)

    def test_reserve_rejects_invalid_values_at_the_declared_field(self):
        for value in ("true", "false", '"32"', "-1", "33", "1.5"):
            with (
                self.subTest(value=value),
                self.assertRaises(ConfigurationError) as err,
            ):
                parse_configuration_text(BASE + f"    provider_call_reserve: {value}\n")
            self.assertEqual(
                err.exception.field, "advanced.resources.provider_call_reserve"
            )
            self.assertEqual(err.exception.line, 7)

    def test_cli_reports_configured_and_default_reserve_and_rejects_overflow(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=True),
        ):
            path = Path(tmp) / "config.yml"
            for value, expected in (
                ("", "advanced.resources.provider_call_reserve: 0 [packaged default]"),
                (
                    "    provider_call_reserve: 0\n",
                    "resources.provider_call_reserve: 0",
                ),
                (
                    "    provider_call_reserve: 32\n",
                    "resources.provider_call_reserve: 32",
                ),
            ):
                path.write_text(BASE + value, encoding="utf-8")
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(
                        main(
                            [
                                "config",
                                "show",
                                "--explain",
                                "--config",
                                str(path),
                                "--provider",
                                "local-ollama",
                                "--model",
                                "fixture",
                            ]
                        ),
                        0,
                    )
                self.assertIn("  " + expected, output.getvalue().splitlines())

            path.write_text(BASE + "    provider_call_reserve: 33\n", encoding="utf-8")
            error = io.StringIO()
            with redirect_stderr(error):
                self.assertEqual(main(["config", "validate", "--config", str(path)]), 2)
            self.assertIn("advanced.resources.provider_call_reserve", error.getvalue())
