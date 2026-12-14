"""Execute the actual approval workflow step against offline GitHub readbacks."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

WORKFLOW = (
    Path(__file__).resolve().parents[1]
    / ".github/workflows/review-sensei-app-approval.yml"
)

HEAD = "a" * 40
OLD = "b" * 40
BOT = {"id": 317764649, "login": "reviewsensei[bot]", "type": "Bot"}
APP = {"id": 4619866}
APPROVAL = {"id": 22, "commit_id": HEAD, "state": "APPROVED", "user": BOT}
CHECK = {
    "name": "ReviewSensei",
    "head_sha": HEAD,
    "app": APP,
    "status": "completed",
    "conclusion": "success",
}


class AppApprovalWorkflowTest(unittest.TestCase):
    def test_read_only_approval_trigger(self):
        workflow = yaml.load(
            WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader
        )
        self.assertEqual(
            workflow["on"], {"pull_request_review": {"types": ["submitted"]}}
        )
        self.assertEqual(
            workflow["permissions"], {"checks": "read", "pull-requests": "read"}
        )
        job = workflow["jobs"]["verify"]
        self.assertIn("github.event.review.state == 'approved'", job["if"])
        self.assertIn("github.event.review.user.id == 317764649", job["if"])
        self.assertEqual(len(job["steps"]), 1)
        self.assertNotIn("uses", job["steps"][0])

    @unittest.skipUnless(
        shutil.which("bash") and shutil.which("jq"), "requires bash and jq"
    )
    def test_workflow_readback(self):
        workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        run = workflow["jobs"]["verify"]["steps"][0]["run"]
        for name, checks, reviews, head, check_read_fails, expected in [
            ("exact approval", [CHECK], [APPROVAL], HEAD, False, True),
            (
                "later comment",
                [CHECK],
                [APPROVAL, dict(APPROVAL, id=23, state="COMMENTED")],
                HEAD,
                False,
                True,
            ),
            ("stale approved commit", [CHECK], [APPROVAL], OLD, False, False),
            (
                "review on another commit",
                [CHECK],
                [dict(APPROVAL, commit_id=OLD)],
                HEAD,
                False,
                False,
            ),
            (
                "dismissed approval",
                [CHECK],
                [dict(APPROVAL, state="DISMISSED")],
                HEAD,
                False,
                False,
            ),
            (
                "superseded",
                [CHECK],
                [APPROVAL, dict(APPROVAL, id=23, state="CHANGES_REQUESTED")],
                HEAD,
                False,
                False,
            ),
            ("wrong review id", [CHECK], [dict(APPROVAL, id=23)], HEAD, False, False),
            (
                "wrong reviewer",
                [CHECK],
                [dict(APPROVAL, user=dict(BOT, id=23))],
                HEAD,
                False,
                False,
            ),
            (
                "wrong check producer",
                [dict(CHECK, app={"id": 23})],
                [APPROVAL],
                HEAD,
                False,
                False,
            ),
            (
                "wrong check commit",
                [dict(CHECK, head_sha=OLD)],
                [APPROVAL],
                HEAD,
                False,
                False,
            ),
            ("ambiguous check", [CHECK, CHECK], [APPROVAL], HEAD, False, False),
            (
                "check still on hold",
                [dict(CHECK, conclusion="action_required")],
                [APPROVAL],
                HEAD,
                False,
                False,
            ),
            ("readback failure", [CHECK], [APPROVAL], HEAD, True, False),
        ]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                gh = root / "gh"
                gh.write_text(
                    """#!/usr/bin/env bash
set -eu
case "$*" in
  'api --paginate --slurp repos/example/project/commits/'*'/check-runs?'*)
    cat "$FIXTURE/checks"
    exit "$CHECK_RC";;
  'api --paginate --slurp repos/example/project/pulls/5/reviews?per_page=100')
    cat "$FIXTURE/reviews";;
  'api repos/example/project/pulls/5 --jq .head.sha')
    cat "$FIXTURE/head";;
  *) exit 64;;
esac
""",
                    encoding="utf-8",
                )
                gh.chmod(0o700)
                (root / "checks").write_text(json.dumps([{"check_runs": checks}]))
                (root / "reviews").write_text(json.dumps([[], reviews]))
                (root / "head").write_text(head)
                summary = root / "summary"
                result = subprocess.run(
                    ["bash", "-c", run],
                    env={
                        **os.environ,
                        "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                        "FIXTURE": tmp,
                        "CHECK_RC": "1" if check_read_fails else "0",
                        "GH_REPO": "example/project",
                        "PR_NUMBER": "5",
                        "REVIEW_ID": "22",
                        "REVIEW_SHA": HEAD,
                        "GITHUB_STEP_SUMMARY": str(summary),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    result.returncode == 0, expected, result.stdout + result.stderr
                )
                self.assertEqual(summary.exists(), expected)
                if expected:
                    self.assertIn(HEAD, summary.read_text(encoding="utf-8"))
