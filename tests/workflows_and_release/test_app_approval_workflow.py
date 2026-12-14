"""Exercise the actual approval listener with offline GitHub responses."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

WORKFLOW = (
    Path(__file__).resolve().parents[2]
    / ".github/workflows/review-sensei-app-approval.yml"
)
HEAD = "a" * 40
OLD = "b" * 40
APPROVAL = {
    "id": 22,
    "commit_id": HEAD,
    "state": "APPROVED",
    "submitted_at": "2026-12-14T02:17:56Z",
    "user": {"id": 317764649, "login": "reviewsensei[bot]", "type": "Bot"},
}
CHECK = {
    "name": "ReviewSensei",
    "head_sha": HEAD,
    "app": {"id": 4619866},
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
        self.assertEqual(job["steps"][0]["shell"], "python")
        self.assertNotIn("uses", job["steps"][0])

    def test_workflow_readbacks(self):
        workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        script = compile(
            workflow["jobs"]["verify"]["steps"][0]["run"], str(WORKFLOW), "exec"
        )
        older = dict(
            APPROVAL, id=21, state="DISMISSED", submitted_at="2026-12-14T02:09:33Z"
        )
        newer = dict(
            APPROVAL,
            id=23,
            state="CHANGES_REQUESTED",
            submitted_at="2026-12-14T02:18:00Z",
        )
        cases = [
            (
                "later verdict on another commit does not supersede this head",
                {"reviews": [[APPROVAL], [dict(newer, commit_id=OLD)]]},
            ),
            (
                "later approval on another commit cannot bless stale head",
                {
                    "head": OLD,
                    "reviews": [
                        [APPROVAL],
                        [dict(newer, commit_id=OLD, state="APPROVED")],
                    ],
                    "ok": False,
                },
            ),
            ("single page", {}),
            ("latest on page two", {"reviews": [[older], [], [APPROVAL]]}),
            ("out of order", {"reviews": [[APPROVAL], [older]]}),
            (
                "latest by time not ID",
                {"reviews": [[APPROVAL], [dict(newer, id=20)]], "ok": False},
            ),
            (
                "same time uses ID",
                {
                    "reviews": [
                        [dict(newer, submitted_at=APPROVAL["submitted_at"])],
                        [APPROVAL],
                    ],
                    "ok": False,
                },
            ),
            (
                "later comment ignored",
                {"reviews": [[APPROVAL], [dict(newer, state="COMMENTED")]]},
            ),
            ("later change request", {"reviews": [[newer], [APPROVAL]], "ok": False}),
            (
                "dismissal",
                {"reviews": [[dict(APPROVAL, state="DISMISSED")]], "ok": False},
            ),
            ("no app verdict", {"reviews": [[]], "ok": False}),
            (
                "missing submission time",
                {"reviews": [[dict(APPROVAL, submitted_at=None)]], "ok": False},
            ),
            (
                "wrong reviewer",
                {
                    "reviews": [[dict(APPROVAL, user=dict(APPROVAL["user"], id=23))]],
                    "ok": False,
                },
            ),
            ("wrong review id", {"reviews": [[dict(APPROVAL, id=23)]], "ok": False}),
            (
                "wrong review commit",
                {"reviews": [[dict(APPROVAL, commit_id=OLD)]], "ok": False},
            ),
            ("head moved", {"head": OLD, "ok": False}),
            (
                "wrong check producer",
                {"checks": [dict(CHECK, app={"id": 23})], "ok": False},
            ),
            (
                "wrong check commit",
                {"checks": [dict(CHECK, head_sha=OLD)], "ok": False},
            ),
            ("ambiguous check", {"checks": [CHECK, CHECK], "ok": False}),
            (
                "check still on hold",
                {"checks": [dict(CHECK, conclusion="action_required")], "ok": False},
            ),
            ("checks request failed", {"error": "checks", "ok": False}),
            ("review pagination failed", {"error": "reviews", "ok": False}),
            ("head request failed", {"error": "head", "ok": False}),
        ]
        for name, case in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                summary = Path(tmp) / "summary"

                def api(args, *, check, capture_output, text, timeout):
                    self.assertTrue(check and capture_output and text)
                    self.assertEqual(timeout, 45)
                    path = args[-1]
                    if "/check-runs?" in path:
                        key = "checks"
                        value = [{"check_runs": case.get(key, [CHECK])}]
                    elif path.endswith("/reviews?per_page=100"):
                        key = "reviews"
                        value = case.get(key, [[APPROVAL]])
                    else:
                        self.assertEqual(path, "repos/example/project/pulls/5")
                        key = "head"
                        value = {"head": {"sha": case.get(key, HEAD)}}
                    self.assertEqual(args[:2], ["gh", "api"])
                    self.assertEqual(
                        args[2:-1], [] if key == "head" else ["--paginate", "--slurp"]
                    )
                    if key == case.get("error"):
                        raise subprocess.CalledProcessError(
                            1, args, output=json.dumps(value)
                        )
                    return subprocess.CompletedProcess(args, 0, json.dumps(value))

                with (
                    patch("subprocess.run", side_effect=api),
                    patch.dict(
                        os.environ,
                        GH_REPO="example/project",
                        PR_NUMBER="5",
                        REVIEW_ID="22",
                        REVIEW_SHA=HEAD,
                        GITHUB_STEP_SUMMARY=str(summary),
                    ),
                ):
                    if case.get("ok", True):
                        exec(script, {})
                        self.assertIn(HEAD, summary.read_text(encoding="utf-8"))
                    else:
                        with self.assertRaises(SystemExit):
                            exec(script, {})
                        self.assertFalse(summary.exists())
