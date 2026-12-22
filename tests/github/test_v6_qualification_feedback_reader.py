"""Only the pinned checker's two positive observations qualify the reader."""

import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

from review_sensei_github.http import GitHubHttp
from review_sensei_github.human_assessment import FeedbackBudgetHttp

from tests.qualification import check_v6_installed_feedback_reader_qa as reader
from tests.qualification import check_v6_installed_targeted_transport_qa as oracle
from tests.qualification.v6_qualification_transport import _budgeted_fixture_read


class FeedbackReaderQualification(unittest.TestCase):
    def run_checker(self, output, stderr="", *, returncode=0):
        source = "a" * 40
        child = subprocess.CompletedProcess(
            [], returncode, stdout=output, stderr=stderr
        )
        with (
            patch.object(subprocess, "run", return_value=child) as launch,
            redirect_stderr(StringIO()),
        ):
            result = reader.check([source, "b" * 64, "c" * 64])
            launch.assert_called_once()
            self.assertEqual(
                launch.call_args.args[0][-3:], [source, "b" * 64, "c" * 64]
            )
            return result

    def test_budgeted_read_passes_remaining_timeout_to_fixture(self):
        original = Mock(return_value=(200, {}))
        transport = GitHubHttp()
        budgeted = FeedbackBudgetHttp(http=transport, before_read=lambda: 5.0)
        with patch.object(
            transport, "request", side_effect=_budgeted_fixture_read(original)
        ) as read:
            for requested, expected in ((None, 5.0), (2.0, 2.0), (9.0, 5.0)):
                with self.subTest(timeout=requested):
                    budgeted.request(
                        "GET", "/feedback", token="fixture", timeout_seconds=requested
                    )
                    read.assert_called_with(
                        "GET",
                        "/feedback",
                        token="fixture",
                        body=None,
                        timeout_seconds=expected,
                    )
                    original.assert_called_with("GET", "/feedback", token="fixture")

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

    def test_checker_crash_cannot_attest_a_product_result(self):
        for status in ("failed", "passed"):
            output = json.dumps({"status": status, "observed": reader.EXPECTED})
            with self.subTest(status=status):
                self.assertEqual(
                    self.run_checker(output, reader.ERROR, returncode=1),
                    (
                        "blocked",
                        {"reason": "independent checker exited unsuccessfully"},
                    ),
                )
        passed = json.dumps({"status": "passed", "observed": reader.EXPECTED})
        self.assertEqual(self.run_checker(passed, reader.ERROR)[0], "passed")

    def test_fixture_and_unexpected_exceptions_do_not_report_product_failures(self):
        private = "private fixture bytes or paths"
        for exc in (TypeError(private), ValueError(private), OSError(private)):
            with (
                self.subTest(kind=type(exc)),
                patch.object(oracle, "check", side_effect=exc),
            ):
                status, observed = oracle.verdict([])
                self.assertEqual(status, "blocked")
                self.assertNotIn(private, json.dumps(observed))
        for assertion, expected in (
            (oracle.require_fixture, "blocked"),
            (oracle.require, "failed"),
        ):
            with patch.object(oracle, "check", side_effect=assertion):
                self.assertEqual(
                    oracle.verdict([False, "fixed reason"]),
                    (expected, {"reason": "fixed reason"}),
                )

    def test_missing_trace_blocks_and_preserves_the_workflow_exit(self):
        with tempfile.TemporaryDirectory() as root:
            env = {
                "V6_EXPECTED_PLAN_SHA": "a" * 40,
                "GITHUB_EVENT_NAME": "issue_comment",
                "HEAD_SHA": "b" * 40,
                "RUNNER_TEMP": root,
                "FIXTURE_REQUEST": str(Path(root) / "request.json"),
            }

            def check():
                with oracle.observe_run(env["HEAD_SHA"]):
                    subprocess.run(
                        ["bash", "-c", "--require-published-verdict"], env=env
                    )

            stderr = StringIO()
            with (
                patch.object(
                    subprocess, "run", return_value=subprocess.CompletedProcess([], 7)
                ),
                patch.object(oracle, "check", side_effect=check),
                redirect_stderr(stderr),
            ):
                verdict = oracle.verdict([])
            self.assertEqual(
                verdict,
                ("blocked", {"reason": "workflow ended without observation evidence"}),
            )
            self.assertEqual(json.loads(stderr.getvalue()), {"workflow_exit": 7})
