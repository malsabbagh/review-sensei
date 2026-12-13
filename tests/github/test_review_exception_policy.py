"""Pin the pre-exception policy identity and exercise all three public plan commands."""

from __future__ import annotations

import io
import json
import os
import socket
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from isolated_working_directory import IsolatedWorkingDirectoryMixin
from review_sensei_github.cli import main as hosted_cli

from review_sensei.cli import main
from review_sensei.configuration import parse_configuration_text
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.errors import ReviewInputError

LOCAL = {"enabled": True, "provider": "ollama", "model": "clef"}
CLOUD = {
    "enabled": True,
    "provider": "cloud-ollama",
    "model": "clef",
    "api_key_env": "OLLAMA_API_KEY",
    "allow_remote": True,
}
BOUNDS = {
    "max_evidence_fetch_rounds": (2, 3),
    "max_evidence_fetch_files": (4, 6),
    "max_evidence_fetch_bytes": (24_576, 65_536),
    "max_total_evidence_fetch_calls": (8, 32),
    "max_total_evidence_fetch_bytes": (65_536, 262_144),
}
SHADOW_BOUNDS = {
    "shadow_max_calls": (4, 8),
    "shadow_max_input_bytes": (65_536, 262_144),
    "shadow_max_output_bytes": (32_768, 65_536),
    "shadow_timeout_ms": (30_000, 120_000),
}


def policy_text(data):
    return (
        "schema: 1\ninference:\n  backend: cloud-ollama\n  model: review-model\ndecision:\n"
        + "".join(f"  {k}: {json.dumps(v)}\n" for k, v in data.items())
    )


class ReviewExceptionPolicyTests(unittest.TestCase):
    def test_omitted_and_null_pin_historical_shapes_and_digests(self):
        # Captured from main d22dd78c before adding any exception settings.
        vectors = (
            ({}, "c42614a37cfe6ba9ad6134ba0c517c0f0afae926e9da529746b613fb736e4877"),
            (LOCAL, "a06f15f1320f6d0b21bcefbf3ea1a359d65e472961656dcb7c83e443af712fbf"),
            (
                {**CLOUD, "max_calls": 6, "max_input_bytes": 77777},
                "779dd6ef3299729379757d086968f72b80dc44bc749d1e0808e5dbe40a85b2a5",
            ),
        )
        for old, digest in vectors:
            for settings in (old, {**old, "verdict_mode": None}):
                with self.subTest(settings=settings):
                    configuration = DecisionConfiguration.from_dict(settings)
                    self.assertEqual(configuration.digest(), digest)
                    self.assertEqual(
                        set(configuration.to_dict()),
                        {
                            "enabled",
                            "provider",
                            "model",
                            "base_url",
                            "api_key_env",
                            "allow_remote",
                            "upstream_provider",
                            "max_calls",
                            "max_input_bytes",
                            "max_output_bytes",
                            "timeout_ms",
                        },
                    )
        cfg = parse_configuration_text(policy_text({**CLOUD, "verdict_mode": None}))
        self.assertIsNone(cfg.decision.verdict_mode)
        self.assertEqual(
            cfg.decision.digest(), DecisionConfiguration.from_dict(CLOUD).digest()
        )

    def test_explicit_modes_bind_all_active_fields_and_round_trip(self):
        legacy = DecisionConfiguration.from_dict(LOCAL)
        identities = {legacy.digest()}
        for mode in ("shadow", "enforce"):
            cfg = DecisionConfiguration.from_dict({**LOCAL, "verdict_mode": mode})
            self.assertEqual(cfg.to_dict()["verdict_mode"], mode)
            self.assertNotIn(cfg.digest(), identities)
            identities.add(cfg.digest())
            self.assertEqual(cfg.legacy_configuration(), legacy)
            self.assertEqual(DecisionConfiguration.from_dict(cfg.to_dict()), cfg)
            for name, (default, upper) in {
                **BOUNDS,
                **(SHADOW_BOUNDS if mode == "shadow" else {}),
            }.items():
                with self.subTest(mode=mode, field=name):
                    self.assertEqual(cfg.to_dict()[name], default)
                    self.assertNotEqual(
                        replace(cfg, **{name: upper}).digest(), cfg.digest()
                    )

    def test_bounds_are_finite_typed_and_explicit(self):
        with self.assertRaises(ReviewInputError):
            DecisionConfiguration(verdict_mode="enforce")
        for mode in ("ENFORCE", "off", "", True, 0, [], {}):
            with self.subTest(mode=mode), self.assertRaises(ReviewInputError):
                DecisionConfiguration.from_dict({**LOCAL, "verdict_mode": mode})
        for name, (default, upper) in {**BOUNDS, **SHADOW_BOUNDS}.items():
            for bad in (-1, upper + 1, True, str(default), 1.0):
                with (
                    self.subTest(field=name, bad=bad),
                    self.assertRaises(ReviewInputError),
                ):
                    DecisionConfiguration.from_dict(
                        {**LOCAL, "verdict_mode": "shadow", name: bad}
                    )
            with self.assertRaises(ReviewInputError):
                DecisionConfiguration.from_dict({**LOCAL, name: default})
            if name in SHADOW_BOUNDS:
                with self.assertRaises(ReviewInputError):
                    DecisionConfiguration.from_dict(
                        {**LOCAL, "verdict_mode": "enforce", name: default}
                    )
                with self.assertRaises(ReviewInputError):
                    DecisionConfiguration.from_dict(
                        {**LOCAL, "verdict_mode": "shadow", name: 0}
                    )
            else:
                cfg = DecisionConfiguration.from_dict(
                    {**LOCAL, "verdict_mode": "enforce", name: 0}
                )
                self.assertEqual(getattr(cfg, name), 0)

    def test_shadow_bounds_are_separate_and_never_expand_real_limits(self):
        cfg = DecisionConfiguration.from_dict(
            {
                **CLOUD,
                "verdict_mode": "shadow",
                "max_calls": 8,
                "shadow_max_calls": 2,
                "max_input_bytes": 10,
                "shadow_max_input_bytes": 500,
                "max_output_bytes": 600,
                "shadow_max_output_bytes": 300,
                "timeout_ms": 500,
                "shadow_timeout_ms": 5_000,
            }
        )
        isolated = cfg.shadow_configuration()
        self.assertIsNot(isolated, cfg)
        self.assertEqual(
            (
                isolated.max_calls,
                isolated.max_input_bytes,
                isolated.max_output_bytes,
                isolated.timeout_ms,
            ),
            (2, 10, 300, 500),
        )
        self.assertEqual((cfg.max_calls, cfg.max_output_bytes), (8, 600))
        self.assertEqual(
            (isolated.endpoint, isolated.model, isolated.api_key_env),
            (cfg.endpoint, cfg.model, cfg.api_key_env),
        )
        with self.assertRaises(ReviewInputError):
            cfg.legacy_configuration().shadow_configuration()


class PublicPlanCommands(IsolatedWorkingDirectoryMixin, unittest.TestCase):
    def test_cli_plan_doctor_and_host_plan_project_bounds_without_network_or_secret(
        self,
    ):
        diff = Path("change.diff")
        # Git patch framing uses LF even on a Windows checkout.
        diff.write_bytes(
            b"diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n-old\n+new\n"
        )
        cfg = Path(".reviewsensei.yml")
        for mode in ("enforce", "shadow"):
            cfg.write_text(
                policy_text(
                    {**CLOUD, "verdict_mode": mode, "max_total_evidence_fetch_calls": 3}
                ),
                encoding="utf-8",
            )
            for cmd, run in (
                ("plan", main),
                ("doctor", main),
                ("host-plan", hosted_cli),
            ):
                with self.subTest(mode=mode, command=cmd):
                    out, err = io.StringIO(), io.StringIO()
                    args = [cmd, "--config", str(cfg), "--json"]
                    if cmd == "plan":
                        args += ["--diff", str(diff)]
                    with (
                        patch.dict(
                            os.environ,
                            {"OLLAMA_API_KEY": "synthetic-never-print"},
                            clear=True,
                        ),
                        patch.object(
                            socket.socket,
                            "connect",
                            side_effect=AssertionError("network call"),
                        ) as connect,
                        patch(
                            "review_sensei.cli.default_decision_registry",
                            side_effect=AssertionError("adapter built"),
                        ),
                        redirect_stdout(out),
                        redirect_stderr(err),
                    ):
                        status = run(args)
                    self.assertNotIn(
                        "synthetic-never-print", out.getvalue() + err.getvalue()
                    )
                    self.assertIn(
                        status, (0, 2, 3) if cmd == "doctor" else (0,), err.getvalue()
                    )
                    doc = json.loads(out.getvalue())
                    decision = doc.get("provider_configuration", doc)["decision"]
                    self.assertEqual(decision["verdict_mode"], mode)
                    self.assertEqual(decision["max_total_evidence_fetch_calls"], 3)
                    for name in BOUNDS:
                        self.assertIn(name, decision)
                    if mode == "shadow":
                        self.assertEqual(decision["shadow_timeout_ms"], 30_000)
                    self.assertEqual(decision["api_key_env"], "OLLAMA_API_KEY")
                    if cmd == "plan":
                        self.assertEqual(doc["operations"]["provider_calls"], 0)
                    connect.assert_not_called()
