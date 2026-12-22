"""Offline negative controls for the installed indivisible-evidence oracle."""

import copy
import io
import json
import subprocess
import unittest
from contextlib import redirect_stdout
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
