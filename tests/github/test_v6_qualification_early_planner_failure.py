"""A child failure before event creation must remain the original failure."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.qualification.check_v6_cold_issue_comment_qa import observe_jobs


class EarlyPlannerFailure(unittest.TestCase):
    def run_with_no_event(self, root, exit_status, jobs):
        # Only the checked-in workflow lookup is stubbed. The planning child is
        # an actual process that exits before it creates the fixture event.
        # Keep the sibling identity check, but start the real executable so
        # Windows finds the Python DLL beside it instead of in the temp dir.
        (root / "python").symlink_to(sys.executable)
        launcher = root / "review-sensei"
        launcher.write_bytes(b"plan-only launcher binding")
        request = root / "request.json"
        request.write_text(json.dumps({"launcher": str(launcher)}))
        env = {
            "FIXTURE_REQUEST": str(request),
            "GITHUB_EVENT_NAME": "issue_comment",
            "EVENT_KIND": "issue_comment",
            "GITHUB_REF": "refs/heads/main",
            "HEAD_SHA": "",
            "GITHUB_EVENT_PATH": str(root / "missing-event.json"),
        }
        if sys.platform == "win32":
            env["SystemRoot"] = os.environ["SystemRoot"]
        workflow = (
            "      - name: Run ReviewSensei v6 review\n"
            "        run: |\n          unused --require-published-verdict\n"
        )
        with (
            patch.object(subprocess, "check_output", return_value=workflow),
            observe_jobs(jobs, launcher, "0" * 40, "0" * 40),
        ):
            subprocess.run(
                [sys.executable, "-Ic", f"raise SystemExit({exit_status})"],
                env=env,
                check=True,
            )

    def test_failed_child_preserves_its_exit_and_is_not_a_permission_refusal(self):
        jobs = []
        with (
            tempfile.TemporaryDirectory() as tmp,
            self.assertRaises(subprocess.CalledProcessError) as err,
        ):
            self.run_with_no_event(Path(tmp), 7, jobs)
        self.assertEqual(err.exception.returncode, 7)
        self.assertEqual(len(jobs), 1)
        self.assertFalse(jobs[0]["permission_refused"])

    def test_success_still_requires_the_actual_event(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(FileNotFoundError):
            self.run_with_no_event(Path(tmp), 0, [])
