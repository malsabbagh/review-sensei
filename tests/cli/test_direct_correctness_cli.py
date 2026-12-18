"""CLI opt-in, exit status, replay and immutable review identity."""

import argparse
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from review_sensei.cli import main
from review_sensei.cli.replay_and_session import _local_session_replay_context
from review_sensei.configuration import parse_configuration_text
from review_sensei.direct_correctness import STAGE
from review_sensei.errors import ReviewInputError
from review_sensei.outcomes import RecoveryArtifact
from tests.core.test_direct_correctness import BLOCK, CLEAR, PATCH, Provider


class DirectCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.temp)
        self.enterContext(patch.dict(os.environ, {"HOME": self.temp}, clear=True))
        self.review = self.root / "review.json"
        self.outcome = self.root / "outcome.json"
        self.config = self.root / "policy.yml"
        self.config.write_text("schema: 1\n")
        (self.root / "input.patch").write_text(PATCH)
        (self.root / "fixture.json").write_text(CLEAR)

    def run_cli(self, *args, answers=(CLEAR, BLOCK)):
        provider = Provider(*answers)
        with patch(
            "review_sensei.cli.bind_stage_providers", return_value=(provider, {})
        ):
            code = main(
                [
                    "--config",
                    str(self.config),
                    "--diff",
                    str(self.root / "input.patch"),
                    "--provider",
                    "fixture",
                    "--model",
                    "fixture-v1",
                    "--fixture-response",
                    str(self.root / "fixture.json"),
                    "--no-learning-proposals",
                    "--output",
                    str(self.review),
                    "--outcome",
                    str(self.outcome),
                    "--format",
                    "json",
                    "--exit-semantics",
                    "review",
                    *args,
                ]
            )
        return code, provider

    def test_exact_head_recovery_uses_combined_native_result(self):
        path = self.root / "artifact.json"
        code, provider = self.run_cli(
            "--direct-correctness",
            "--repository",
            "org/project",
            "--pull-request",
            "4",
            "--base-sha",
            "a" * 40,
            "--head-sha",
            "b" * 40,
            "--recovery-artifact",
            str(path),
        )
        self.assertEqual(code, 1)
        self.assertEqual(len(provider.calls), 2)
        raw = json.loads(path.read_text())
        raw.pop("schema_version")
        artifact = RecoveryArtifact(**raw)
        self.assertEqual(artifact.result, json.loads(self.review.read_text()))
        self.assertTrue(artifact.result["comments"][0]["blocking"])
        self.assertEqual(
            json.loads(self.outcome.read_text())["stage_summary"][STAGE],
            "added=1 overlap=0",
        )
        identity = dict(
            repository="org/project",
            pull_request_number=4,
            base_sha="a" * 40,
            head_sha="b" * 40,
        )
        artifact.validate(**identity)
        with self.assertRaises(ReviewInputError):
            artifact.validate(**(identity | dict(head_sha="c" * 40)))
        self.assertEqual(len(provider.calls), 2)

    def test_cli_disabled_default_and_budget(self):
        code, p = self.run_cli()
        self.assertEqual((code, len(p.calls)), (0, 1))
        self.assertNotIn(STAGE, json.loads(self.outcome.read_text())["stage_summary"])
        for mode in ["legacy", "unified"]:
            self.config.write_text(
                "schema: 1\nadvanced:\n  direct_correctness: true\n  review_work:\n    mode: "
                + mode
                + "\n  resources:\n    max_provider_calls: 1\n"
            )
            code, p = self.run_cli()
            self.assertEqual((code, len(p.calls)), (0, 1))
            self.assertEqual(
                json.loads(self.outcome.read_text())["stage_summary"][STAGE], "budget"
            )

    def test_config_enables_supplement_but_cannot_clear_a_lens(self):
        self.config.write_text(
            "schema: 1\nadvanced:\n  direct_correctness: true\n  review_work:\n    mode: unified\n"
        )
        code, p = self.run_cli(answers=(BLOCK, CLEAR))
        self.assertEqual((code, len(p.calls)), (1, 2))
        self.assertTrue(json.loads(self.review.read_text())["comments"][0]["blocking"])

    def test_replay_key_preserves_disabled_behavior(self):
        original = _local_session_replay_context(argparse.Namespace(config=self.config))
        disabled = _local_session_replay_context(
            argparse.Namespace(config=self.config, direct_correctness=False)
        )
        enabled = _local_session_replay_context(
            argparse.Namespace(config=self.config, direct_correctness=True)
        )
        self.assertEqual(original, disabled)
        self.assertNotEqual(original, enabled)

    def test_config_must_explicitly_enable(self):
        with self.assertRaises(ReviewInputError):
            parse_configuration_text(
                "schema: 1\nadvanced:\n  direct_correctness: maybe\n",
                source="fixture",
                root=self.root,
            )

    def test_closed_single_call_evidence_route_rejects_the_extra_flag(self):
        dest = self.root / "evidence.json"
        code, p = self.run_cli(
            "--direct-correctness",
            "--review-evidence",
            str(dest),
            "--evidence-request",
            str(self.root / "fixture.json"),
            "--base-sha",
            "a" * 40,
            "--head-sha",
            "b" * 40,
        )
        self.assertNotEqual(code, 0)
        self.assertEqual(p.calls, [])
        self.assertFalse(dest.exists())
        self.assertFalse(self.review.exists())

    def test_same_head_local_session_skips_both_calls_on_replay(self):
        args = (
            "--direct-correctness",
            "--repository",
            "org/project",
            "--pull-request",
            "4",
            "--base-sha",
            "a" * 40,
            "--head-sha",
            "b" * 40,
            "--session-ledger",
            str(self.root / "ledger"),
            "--review-mode",
            "merge-focused",
            "--local-session",
        )
        first, provider = self.run_cli(*args)
        self.assertEqual((first, len(provider.calls)), (1, 2))
        saved = self.review.read_bytes()
        tx = json.loads(saved)["transaction"]
        self.assertEqual((tx["base_sha"], tx["head_sha"]), ("a" * 40, "b" * 40))
        second, replay = self.run_cli(*args)
        self.assertEqual((second, len(replay.calls)), (2, 0))
        self.assertEqual(self.review.read_bytes(), saved)
        self.assertEqual(
            json.loads(self.outcome.read_text())["diagnostic"], "already_published"
        )

    def test_high_signal_policy_still_adjudicates_a_direct_candidate(self):
        self.config.write_text(
            "schema: 1\nreview:\n  quality: high-signal\nadvanced:\n  direct_correctness: true\n  review_work:\n    mode: unified\n"
        )
        args = (
            "--repository",
            "org/project",
            "--pull-request",
            "4",
            "--base-sha",
            "a" * 40,
            "--head-sha",
            "b" * 40,
            "--session-ledger",
            str(self.root / "ledger"),
            "--review-mode",
            "merge-focused",
            "--transaction",
        )
        code, p = self.run_cli(*args)
        self.assertEqual((code, len(p.calls)), (2, 2))
        result = json.loads(self.review.read_text())
        self.assertEqual(len(result["comments"]), 1)
        self.assertEqual(result["review_verdict"]["selected_admission"], "H")
        self.assertEqual(
            result["review_verdict"]["policy_digest"],
            result["transaction"]["policy_digest"],
        )
        self.assertEqual(result["transaction"]["head_sha"], "b" * 40)
        second, replay = self.run_cli(*args)
        self.assertEqual((second, len(replay.calls)), (2, 0))
        self.assertEqual(
            json.loads(self.outcome.read_text())["diagnostic"],
            "publication_recovery_required",
        )
