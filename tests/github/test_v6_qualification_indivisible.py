"""Offline negative controls for the installed indivisible-evidence oracle."""

import copy
import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from tests.qualification import qualify_v6_installed_indivisible as proof


class IndivisibleControls(unittest.TestCase):
    def test_partial_coverage_cannot_be_promoted_with_the_small_finding(self):
        valid = {
            "outcome": {
                "status": "completed",
                "check_run_id": 101,
                "check_conclusion": "action_required",
            },
            "pr": {
                "reviews": [{"state": "COMMENTED"}],
                "check_runs": [
                    {
                        "id": 101,
                        "head_sha": "head",
                        "status": "completed",
                        "conclusion": "action_required",
                    }
                ],
            },
        }
        proof.require_partial_check(valid, "head")
        for field in (
            "approval",
            "wrong head",
            "success",
            "duplicate check",
            "wrong outcome",
        ):
            with self.subTest(field=field):
                run = copy.deepcopy(valid)
                checks = run["pr"]["check_runs"]
                if field == "approval":
                    run["pr"]["reviews"].append({"state": "APPROVED"})
                elif field == "wrong head":
                    checks[0]["head_sha"] = "stale"
                elif field == "success":
                    checks[0]["conclusion"] = "success"
                elif field == "duplicate check":
                    checks.append(dict(checks[0]))
                else:
                    run["outcome"]["check_conclusion"] = "success"
                with self.assertRaisesRegex(ValueError, "incomplete review coverage"):
                    proof.require_partial_check(run, "head")

    def test_reactions_participate_in_replay_comparison(self):
        pr = dict(
            reviews=[],
            comments=[],
            review_comments=[],
            review_threads=[],
            check_runs=[],
            reactions=[{"id": 1}],
        )
        before = proof.durable(pr)
        pr["reactions"][0]["id"] = 2
        self.assertNotEqual(before, proof.durable(pr))

    def test_unverified_job_installation_is_blocked(self):
        job = {
            "pid": 123456789,
            "imports": [sys.prefix, sys.prefix],
            "artifacts": {"core": {"sha256": "a"}, "hosted": {"sha256": "b"}},
        }
        pins = {"core": "a", "hosted": "b"}
        proof.verify_installation(job, pins)
        for changed in (
            dict(job, artifacts={}),
            dict(job, imports=[sys.prefix]),
            dict(
                job,
                imports=[sys.prefix, Path(sys.prefix).resolve().parent / "outside.py"],
            ),
            dict(job, artifacts={"core": {}}),
        ):
            with self.subTest(changed=changed), self.assertRaises(proof.Blocked):
                proof.verify_installation(changed, pins)

    def test_replay_uses_the_recorded_reaction_id(self):
        before = {"reaction_log": []}
        after = {
            "reaction_log": [["POST", "issues", 12, 43], ["DELETE", "issues", 12, 43]]
        }
        self.assertEqual(proof.replay_reaction(before, after, 12), 43)
        after["reaction_log"][-1][-1] = 42
        with self.assertRaisesRegex(ValueError, "its own reaction"):
            proof.replay_reaction(before, after, 12)

    def test_synthetic_fixture_mismatch_is_a_failed_scenario(self):
        argv = [
            "proof",
            "--source",
            "a" * 40,
            "--core-sha256",
            "b" * 64,
            "--hosted-sha256",
            "c" * 64,
        ]

        def mismatch(*args):
            proof.require(False, "indivisible Git evidence changed")

        with (
            patch("sys.argv", argv),
            patch.object(proof, "bind"),
            patch.object(proof.subprocess, "check_output", return_value=b""),
            patch.object(proof, "qualify", side_effect=mismatch),
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(proof.main(), 1)
        self.assertEqual(json.loads(output.getvalue())["status"], "failed")

    def test_source_read_failure_blocks_before_execution(self):
        argv = [
            "proof",
            "--source",
            "a" * 40,
            "--core-sha256",
            "b" * 64,
            "--hosted-sha256",
            "c" * 64,
        ]
        with (
            patch("sys.argv", argv),
            patch.object(
                proof, "bind", side_effect=subprocess.CalledProcessError(128, "git")
            ),
            patch.object(proof, "qualify") as run,
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(proof.main(), 2)
        run.assert_not_called()
        self.assertEqual(json.loads(output.getvalue())["status"], "blocked")
