"""Exercise credential selection through the actual Review CLI without inference."""

from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path
from unittest.mock import patch

from review_sensei.cli import _parser, resolve_review_inference
from review_sensei.configuration import (
    BACKEND_DEFAULTS,
    ConfigurationError,
    parse_configuration_text,
    resolve_inference,
)
from review_sensei.errors import ReviewInputError
from review_sensei.models import ProviderRequest
from review_sensei.providers import ProviderSettings, default_registry

OPENAI = "schema: 1\nrouting:\n  default_profile: openai-compatible\n  review:\n    model: gpt-4o-mini\n"
MODELS = {
    "cloud-ollama": "deepseek-v4.1-flash:cloud",
    "openai": "gpt-4o-mini",
    "openai-compatible": "gpt-4o-mini",
    "openrouter": "deepseek/deepseek-v4.1-flash",
    "gemini": "gemini-3.8-flash",
}
LOCAL = """schema: 1
routing:
  default_profile: cloud-ollama
  review:
    profile: local-ollama
    model: qwen3.5:4b
decision:
  enabled: true
  allow_remote: true
  model: clef
"""
CUSTOM = """advanced:
  endpoint:
    base_url: https://gateway.example.test/v1
    allow_custom_endpoint: true
"""


class _SyntheticEnvironment(Mapping):
    def __init__(self):
        self.keys_by_name = {
            name: f"synthetic-{name}"
            for name in (
                "OPENAI_API_KEY",
                "GEMINI_API_KEY",
                "OPENROUTER_API_KEY",
                "OLLAMA_API_KEY",
                "GATEWAY_KEY",
            )
        }
        self.reads = []

    def __getitem__(self, name):
        if name.endswith("_KEY"):
            self.reads.append(name)
        return self.keys_by_name[name]

    def __iter__(self):
        return iter(self.keys_by_name)

    def __len__(self):
        return len(self.keys_by_name)


class ReviewRoutingTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "route.yml"
        self.env = _SyntheticEnvironment()
        self.enterContext(patch("os.environ", self.env))

    def review(self, config, *options):
        self.path.write_text(config, encoding="utf-8")
        argv = ["--config", str(self.path), "--diff", "example.patch", *options]
        return resolve_review_inference(_parser().parse_args(argv), argv)

    def test_every_remote_review_profile_reads_just_the_selected_key(self):
        for backend, defaults in BACKEND_DEFAULTS.items():
            if not defaults.credential_required:
                continue
            with self.subTest(backend=backend):
                self.env.reads.clear()
                settings, key = self.review(
                    OPENAI.replace("openai-compatible", backend).replace(
                        "gpt-4o-mini", MODELS[backend]
                    )
                )
                self.assertEqual(self.env.reads, [defaults.credential_env])
                self.assertEqual(key, self.env.keys_by_name[defaults.credential_env])
                self.assertEqual(settings.model, MODELS[backend])

    def test_local_review_never_probes_the_cloud_decision_key(self):
        self.assertFalse(
            resolve_inference(
                parse_configuration_text(LOCAL), environ=self.env
            ).credential_present
        )
        self.assertIsNone(self.review(LOCAL)[1])
        self.assertEqual(self.env.reads, [])

    def test_primary_openai_keeps_identity_and_uses_first_party_chat(self):
        self.env.keys_by_name.update(
            SENSEI_REVIEW_PRIMARY_PROVIDER="openai",
            SENSEI_REVIEW_PRIMARY_MODEL="gpt-6.2-sol",
            SENSEI_REVIEW_PRIMARY_REASONING="medium",
            OPENAI_BASE_URL="https://ignored.example.test/v1",
        )
        settings, _ = self.review("schema: 1\n")
        self.assertEqual(self.env.reads, ["OPENAI_API_KEY"])
        self.assertEqual(settings.name, "openai")
        adapter = default_registry().create(settings)
        request = adapter.encode_request(ProviderRequest("synthetic review"))
        self.assertEqual(adapter.name, "openai")
        self.assertEqual(request.provider, "openai")
        self.assertEqual(request.endpoint, "https://api.openai.com/v1/chat/completions")
        body = json.loads(request.body)
        self.assertEqual(body["model"], "gpt-6.2-sol")
        self.assertEqual(body["reasoning_effort"], "medium")
        self.assertIn("max_completion_tokens", body)
        self.assertNotIn("max_tokens", body)
        self.assertNotIn("temperature", body)

    def test_compatible_default_and_custom_chat_keep_their_wire_contracts(self):
        for config, url, cap in (
            (OPENAI, "https://api.openai.com/v1", "max_completion_tokens"),
            (
                OPENAI + CUSTOM + "    credential_env: GATEWAY_KEY\n",
                "https://gateway.example.test/v1",
                "max_tokens",
            ),
        ):
            with self.subTest(url=url):
                settings, _ = self.review(config)
                adapter = default_registry().create(settings)
                request = adapter.encode_request(ProviderRequest("synthetic review"))
                self.assertEqual(request.provider, "openai-compatible")
                self.assertEqual(request.endpoint, url + "/chat/completions")
                payload = json.loads(request.body)
                self.assertEqual(
                    set(payload) & {"max_tokens", "max_completion_tokens"}, {cap}
                )
                self.assertNotIn("reasoning_effort", payload)

    def test_direct_registry_cannot_use_a_custom_service_as_openai(self):
        with self.assertRaisesRegex(ReviewInputError, "llm_route_incompatible"):
            default_registry().create(
                ProviderSettings(
                    name="openai",
                    model="explicit-model",
                    base_url="https://gateway.example.test/v1",
                    allow_custom_endpoint=True,
                    api_key="synthetic",
                )
            )

    def test_openai_rejects_custom_transport_before_key_lookup(self):
        first_party = OPENAI.replace("openai-compatible", "openai")
        for config, options in (
            (first_party + CUSTOM, []),
            (
                first_party,
                [
                    "--base-url",
                    "https://gateway.example.test/v1",
                    "--allow-custom-endpoint",
                    "--api-key-env",
                    "GATEWAY_KEY",
                ],
            ),
            (first_party, ["--base-url", "https://api.openai.com/v1/responses"]),
        ):
            with (
                self.subTest(options=options),
                self.assertRaises(ReviewInputError) as error,
            ):
                self.review(config, *options)
            self.assertEqual(error.exception.diagnostic, "llm_route_incompatible")
            self.assertEqual(self.env.reads, [])

    def test_only_the_final_gateway_key_is_read(self):
        for config, options in (
            (OPENAI + CUSTOM, ["--api-key-env", "GATEWAY_KEY"]),
            (OPENAI + CUSTOM + "    credential_env: GATEWAY_KEY\n", []),
            (LOCAL, ["--api-key-env", "GATEWAY_KEY"]),
        ):
            with self.subTest(config=config, options=options):
                self.env.reads.clear()
                _, key = self.review(config, *options)
                self.assertEqual(key, "synthetic-GATEWAY_KEY")
                self.assertEqual(self.env.reads, ["GATEWAY_KEY"])

    def test_cli_and_preset_reject_cross_origin_overrides_before_key_lookup(self):
        for extra in ([], ["--profile", "fast-triage"]):
            with self.subTest(extra=extra):
                with self.assertRaisesRegex(ReviewInputError, "origin"):
                    self.review(
                        OPENAI, *extra, "--base-url", "https://gateway.example.test/v1"
                    )
                self.assertEqual(self.env.reads, [])

    def test_legacy_review_endpoint_survives_decision_only_selection(self):
        config = (
            """schema: 1
inference:
  backend: openai-compatible
  model: gpt-4o-mini
routing:
  default_profile: cloud-ollama
decision:
  enabled: true
  allow_remote: true
  model: clef
"""
            + CUSTOM
        )
        settings, key = self.review(config)
        self.assertEqual(settings.base_url, "https://gateway.example.test/v1")
        self.assertEqual(key, "synthetic-OPENAI_API_KEY")
        self.assertEqual(self.env.reads, ["OPENAI_API_KEY"])

    def test_error_names_the_routed_model_and_source_line(self):
        config = "schema: 1\nrouting:\n  review:\n    profile: local-ollama\n    model: nope:cloud\n"
        with self.assertRaises(ConfigurationError) as error:
            self.review(config)
        self.assertEqual(error.exception.line, 5)
        self.assertEqual(error.exception.field, "routing.review.model")
        self.assertIn("Update routing.review.model", str(error.exception))
        self.assertEqual(self.env.reads, [])
