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


class _PlannerLauncher(os.PathLike[str]):
    """Model the fixture's launcher and its selected interpreter, not a filesystem link."""

    def __init__(self, path: Path):
        self.path = path

    def __fspath__(self) -> str:
        return os.fspath(self.path)

    def with_name(self, name: str) -> Path:
        if name != "python":
            raise AssertionError(f"unexpected fixture sibling {name!r}")
        return Path(sys.executable)


class EarlyPlannerFailure(unittest.TestCase):
    def run_with_no_event(self, root, exit_status, jobs):
        # Stub the workflow lookup; use a real launcher file and real Python
        # child without requiring filesystem link privileges or a shared volume.
        launcher_file = root / "review-sensei"
        launcher_file.write_bytes(b"plan-only launcher binding")
        launcher = _PlannerLauncher(launcher_file)
        request = root / "request.json"
        request.write_text(json.dumps({"launcher": os.fspath(launcher)}))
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
        jobs = []
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing-event.json"
            with self.assertRaises(FileNotFoundError) as err:
                self.run_with_no_event(Path(tmp), 0, jobs)
            self.assertEqual(Path(err.exception.filename), missing)
            self.assertFalse(missing.exists())
            self.assertEqual([job["phase"] for job in jobs], ["plan"])
            self.assertFalse(jobs[0]["permission_refused"])
