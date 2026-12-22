"""Only the pinned checker's two positive observations qualify the reader."""

import json
import subprocess
import unittest
from contextlib import redirect_stderr
from io import StringIO
from unittest.mock import patch

from tests.qualification import check_v6_installed_feedback_reader_qa as reader


class FeedbackReaderQualification(unittest.TestCase):
    def run_checker(self, output, stderr=""):
        source = "a" * 40
        child = subprocess.CompletedProcess([], 0, stdout=output, stderr=stderr)
        with (
            patch.object(subprocess, "check_output", return_value=source),
            patch.object(subprocess, "run", return_value=child) as launch,
            redirect_stderr(StringIO()),
        ):
            result = reader.check([source, "b" * 64, "c" * 64])
            launch.assert_called_once()
            return result

    def test_pass_requires_exact_positive_observations(self):
        evidence = {
            "verified_installed_targeted_reply": True,
            "missing_old_blob_held": True,
        }
        for observed, expected in (
            (evidence, "passed"),
            ({}, "blocked"),
            (evidence | {"missing_old_blob_held": False}, "blocked"),
            (evidence | {"verified_installed_targeted_reply": 1}, "blocked"),
            (evidence | {"extra": True}, "blocked"),
        ):
            output = json.dumps({"status": "passed", "observed": observed})
            with self.subTest(observed=observed):
                self.assertEqual(self.run_checker(output)[0], expected)

    def test_malformed_output_blocks_and_negative_verdicts_survive(self):
        for output in ("", "{", "[]", '{"status":"passed"}', "{}\n{}"):
            with self.subTest(output=output):
                self.assertEqual(self.run_checker(output)[0], "blocked")
        observed = {"reason": "fixture diagnostic"}
        for status in ("blocked", "failed"):
            output = json.dumps({"status": status, "observed": observed})
            self.assertEqual(self.run_checker(output), (status, observed))
        failed = json.dumps({"status": "failed", "observed": observed})
        self.assertEqual(
            self.run_checker(failed, "unrelated log: " + reader.ERROR),
            ("failed", observed),
        )
        self.assertEqual(
            self.run_checker(failed, reader.ERROR),
            (
                "failed",
                {"reason": "budgeted feedback GET rejected the read-only body keyword"},
            ),
        )

    def test_missing_observation_and_incidental_stderr(self):
        missing = {
            "reason": "[Errno 2] No such file or directory: 'target-http-observed.jsonl'"
        }
        self.assertEqual(
            self.run_checker(json.dumps({"status": "blocked", "observed": missing})),
            ("blocked", {"reason": "workflow ended without observation evidence"}),
        )
        passed = json.dumps({"status": "passed", "observed": reader.EXPECTED})
        self.assertEqual(self.run_checker(passed, reader.ERROR)[0], "passed")
