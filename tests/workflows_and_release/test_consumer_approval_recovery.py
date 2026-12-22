"""Downstream approval recovery: substitute GitHub reads, never a provider or writer."""

import importlib.util
import json
import os
import shutil
import subprocess
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from .test_approval_retry import (
    APP,
    BASE,
    BOT,
    CALLER,
    HEAD,
    REPO,
    ROOT,
    TAG,
    GitHub,
    workflow,
)

SPEC = importlib.util.spec_from_file_location(
    "consumer_retry_test", ROOT / "scripts/ci/retry_approved_review.py"
)
policy = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(policy)
SLUG, RID, WORKFLOW = "example/consumer", 109, 37
USER = {"login": "maintainer", "type": "User", "id": 87}
TIME = "2026-12-15T00:00:00Z"
SUMMARY = "2026-12-15T00:00:00.1234567Z "


def downstream(value):
    if isinstance(value, dict):
        return {k: downstream(v) for k, v in value.items()}
    if isinstance(value, list):
        return [downstream(v) for v in value]
    return {1336322077: RID, 357112209: WORKFLOW, "main": "master"}.get(value, value)


def terminal(data):
    lines = [
        *json.dumps(data, sort_keys=True, indent=2).splitlines(),
        "##[error]Process completed with exit code 1.",
    ]
    return b"\n".join((SUMMARY + line).encode() for line in lines)


class ConsumerApprovalTest(unittest.TestCase):
    def setUp(self):
        self.t = Path(self.enterContext(TemporaryDirectory()))
        g = GitHub("verify")
        self.original = downstream(g.run)
        self.current = downstream(g.current)
        self.current["triggering_actor"] = USER
        self.jobs = downstream(g.jobs)
        self.job = self.jobs["jobs"][1]
        self.job["steps"][6].update(started_at=TIME, completed_at=TIME)
        self.approval = g.approval
        self.live, self.checks, self.tag = (
            downstream(g.live),
            downstream(g.checks),
            g.tag,
        )
        self.file = g.file
        self.base_file = self.file
        self.review = "pulls/7/reviews?per_page=100"
        self.later = None
        self.env = {
            "GITHUB_REPOSITORY": SLUG,
            "GITHUB_REPOSITORY_ID": str(RID),
            "PR_NUMBER": "7",
            "PR_HEAD": HEAD,
            "PR_BASE": BASE,
            "GITHUB_RUN_ID": "21",
            "GITHUB_RUN_ATTEMPT": "2",
            "TRIGGERING_ACTOR": "maintainer",
            "APPROVAL_OUTCOME": str(self.t / "outcome"),
            "GITHUB_STEP_SUMMARY": str(self.t / "summary"),
        }
        self.enterContext(patch.dict(os.environ, self.env, clear=True))
        self.outcome = {
            "protocol": "v6",
            "status": "completed",
            "diagnostic": None,
            "lease_released": True,
            "approval_review_id": 83,
        }
        self.store_outcome()
        self.reads = []
        self.enterContext(patch.object(policy, "api", side_effect=self.read))
        self.log = self.enterContext(
            patch.object(
                policy,
                "read_log_tail",
                side_effect=AssertionError("unexpected historical log"),
            )
        )
        self.enterContext(
            patch("subprocess.run", side_effect=AssertionError("unexpected execution"))
        )
        self.enterContext(
            patch(
                "socket.socket.connect",
                side_effect=AssertionError("unexpected network"),
            )
        )
        self.history = {
            "protocol": "v6",
            "status": "hold",
            "coordinator_state": "IDLE",
            "lease_released": True,
            "diagnostic": "v6_published_verdict_unverified",
            "github_effect_id": 42,
            "receipt_record_id": "receipt:1",
        }
        self.tag["object"]["sha"] = "d" * 40

    def store_outcome(self):
        (self.t / "outcome").write_text(json.dumps(self.outcome))

    def read(self, path, *, repository=REPO, pages=False):
        self.reads.append((path, repository))
        if path == "git/tags/" + TAG:
            self.assertEqual(repository, REPO)
            return self.tag
        self.assertEqual(repository, SLUG)
        return {
            "": {"id": RID, "full_name": SLUG, "default_branch": "master"},
            "actions/workflows/review-sensei-review.yml": {
                "path": CALLER,
                "id": WORKFLOW,
            },
            "actions/runs/21": self.current,
            "actions/runs/21/attempts/1": self.original,
            f"actions/workflows/{WORKFLOW}/runs?event=pull_request&head_sha={HEAD}&per_page=100": {
                "total_count": 1,
                "workflow_runs": [self.original],
            },
            "actions/runs/21/attempts/1/jobs?per_page=100": self.jobs,
            f"contents/{CALLER}?ref={HEAD}": self.file,
            f"contents/{CALLER}?ref={BASE}": self.base_file,
            f"commits/{HEAD}/check-runs?app_id=4619866&check_name=ReviewSensei&filter=latest&per_page=100": self.checks,
            self.review: [[self.approval], [self.later] if self.later else []],
            "pulls/7": self.live,
        }[path]

    def test_native_command_then_original_run_verifies_same_head_without_inference(
        self,
    ):
        self.assertEqual(policy.consumer_recovery(), "eligible")
        self.assertIn("has not been retried", (self.t / "summary").read_text())
        self.assertEqual(policy.consumer_recovery(verify=True), "approved")
        self.assertIn("No model call", (self.t / "summary").read_text())
        self.assertIn(("actions/runs/21/attempts/1", SLUG), self.reads)
        self.assertEqual({repo for _, repo in self.reads}, {SLUG, REPO})
        self.log.assert_not_called()

    def legacy(self):
        self.job["steps"] = [
            s
            for s in self.job["steps"]
            if s["name"]
            not in (
                policy.CONSUMER_MARKER,
                "Report recovery for a later native App approval",
            )
        ]
        self.tag["object"]["sha"] = next(iter(policy.LEGACY_DEFERRED_SOURCES))
        self.log.side_effect = None
        self.log.return_value = terminal(self.history)

    def test_theres_no_event_or_permission_change_and_historical_rerun_all_is_distinct(
        self,
    ):
        self.legacy()
        import base64

        raw = base64.b64decode(self.file["content"])
        self.file["content"] = base64.b64encode(
            raw.replace(b"    with:\n", b"    with:\n" + policy.HOSTED_SWITCH, 1)
        ).decode()
        self.job["labels"] = ["ubicloud-standard-2"]
        self.assertEqual(policy.consumer_recovery(), "eligible")
        self.assertIn("Re-run all jobs", (self.t / "summary").read_text())
        report = json.loads(policy.consumer_recovery(inspect=True))
        self.assertEqual(
            (report["method"], report["model_calls"], report["writes"]),
            ("rerun-all-after-channel-update", 0, 0),
        )
        self.assertEqual(policy.consumer_recovery(verify=True), "approved")
        self.log.assert_called_with(SLUG, 32)

    def test_historical_step_text_is_not_proof(self):
        self.legacy()
        for evidence in (
            b"v6_published_verdict_unverified",
            terminal(dict(self.history, lease_released=False)),
            terminal(dict(self.history, diagnostic="provider_failed")),
            terminal(self.history) + b"\n" + terminal(self.history),
            terminal(self.history).replace(b"{\n", b"garbage\n"),
            terminal(self.history).replace(b".1234567Z ", b".1234567Z bogus "),
        ):
            self.log.return_value = evidence
            with (
                self.subTest(case=evidence[:60]),
                self.assertRaises((policy.Ineligible, ValueError)),
            ):
                policy.consumer_recovery(verify=True)

    def test_unqualified_historical_source_never_reads_logs_or_requests_inference(self):
        self.legacy()
        self.tag["object"]["sha"] = "e" * 40
        with self.assertRaises(policy.Ineligible):
            policy.consumer_recovery(verify=True)
        self.log.assert_not_called()

    def test_current_native_and_app_evidence_must_still_match(self):
        for update in (
            "dismissed",
            "human",
            "stale",
            "wrong_app",
            "old",
            "no_check",
            "base",
            "draft",
            "wrong_run",
            "arbitrary_runner",
            "drift",
            "unsigned",
            "missing_method",
        ):
            with self.subTest(update=update):
                with (
                    patch.object(self, "checks", deepcopy(self.checks)),
                    patch.object(self, "live", deepcopy(self.live)),
                    patch.object(self, "tag", deepcopy(self.tag)),
                    patch.object(self, "approval", deepcopy(self.approval)),
                    patch.object(self, "current", deepcopy(self.current)),
                    patch.dict(self.job),
                    patch.object(self, "base_file", self.base_file),
                ):
                    if update == "dismissed":
                        self.approval["state"] = "DISMISSED"
                    elif update == "human":
                        self.approval["user"] = USER
                    elif update == "stale":
                        self.approval["commit_id"] = "0" * 40
                    elif update == "wrong_app":
                        self.checks["check_runs"][0]["app"]["id"] = 2
                    elif update == "old":
                        self.approval["submitted_at"] = "2026-12-10T00:00:00Z"
                    elif update == "no_check":
                        self.checks["total_count"] = 0
                    elif update == "base":
                        self.live["base"]["sha"] = "e" * 40
                    elif update == "draft":
                        self.live["draft"] = True
                    elif update == "wrong_run":
                        self.current["workflow_id"] = 987
                    elif update == "arbitrary_runner":
                        self.job["labels"] = ["self-hosted"]
                    elif update == "drift":
                        self.base_file = dict(self.file, content="aGk=")
                    elif update == "unsigned":
                        self.tag["verification"]["verified"] = False
                    elif update == "missing_method":
                        self.job["steps"] = [
                            s for s in self.job["steps"] if s["name"] != policy.MARKER
                        ]
                    with self.assertRaises(policy.Ineligible):
                        policy.consumer_recovery(verify=True)

    def test_unknown_automation_or_later_changes_cannot_clear(self):
        self.current["triggering_actor"] = dict(APP, id=777)
        with self.assertRaises(policy.Ineligible):
            policy.consumer_recovery(verify=True)
        self.current["triggering_actor"] = USER
        self.later = dict(self.approval, id=84, state="CHANGES_REQUESTED")
        with self.assertRaises(policy.Ineligible):
            policy.consumer_recovery(verify=True)

    def test_ordinary_authorized_retry_of_unrelated_failure_is_not_an_approval(self):
        next(s for s in self.job["steps"] if s["name"] == policy.CONSUMER_MARKER)[
            "conclusion"
        ] = "skipped"
        self.assertEqual(policy.consumer_recovery(verify=True), "review")
        self.current["triggering_actor"] = BOT
        with (
            patch.dict(os.environ, TRIGGERING_ACTOR=BOT["login"]),
            self.assertRaises(policy.Ineligible),
        ):
            policy.consumer_recovery(verify=True)
        self.assertFalse((self.t / "summary").exists())

    def test_missing_command_approval_does_not_use_another_native_review(self):
        self.outcome["approval_review_id"] = 82
        self.store_outcome()
        with self.assertRaises(policy.Ineligible):
            policy.consumer_recovery()

    def test_runner_and_enrollment_header_variants_are_narrow(self):
        import base64

        original = base64.b64decode(self.file["content"])
        header = f"# ReviewSensei v6 installation ID: 55\n# ReviewSensei v6 repository ID: {RID}\n# ReviewSensei v6 enrollment receipt: {'a' * 43}\n".encode()
        for content, expected in [
            (header + original, True),
            (header.replace(b"109\n", b"110\n") + original, False),
            (
                original.replace(
                    b"    with:\n",
                    b"    with:\n"
                    + policy.HOSTED_SWITCH.replace(
                        b"ubicloud-standard-2", b"self-hosted"
                    ),
                ),
                False,
            ),
        ]:
            self.file["content"] = base64.b64encode(content).decode()
            with self.subTest(eligible=expected):
                if expected:
                    self.assertEqual(policy.consumer_recovery(verify=True), "approved")
                else:
                    with self.assertRaises(policy.Ineligible):
                        policy.consumer_recovery(verify=True)


class FirstAttemptWorkflowTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("jq") and os.name != "nt", "Linux Actions shell")
    def test_the_real_review_step_marks_only_a_confirmed_released_verdict_hold(self):
        step = next(
            s
            for s in workflow("v6")["jobs"]["v6"]["steps"]
            if s["name"] == policy.REVIEW
        )
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            mock = root / "review-sensei-v6-venv/bin/review-sensei-github"
            mock.parent.mkdir(parents=True)
            mock.write_text(
                '#!/bin/sh\ncp "$RUNNER_TEMP/input.json" "$RUNNER_TEMP/v6-outcome.json" || exit 3\nexit "$RETURN_CODE"\n'
            )
            mock.chmod(0o755)
            base = {
                "PATH": os.environ["PATH"],
                "RUNNER_TEMP": tmp,
                "REPOSITORY": SLUG,
                "REPOSITORY_ID": str(RID),
                "PULL_REQUEST": "7",
                "HEAD_SHA": HEAD,
                "EVENT_KIND": "pull_request",
                "EFFECT_KIND": "pr_review_publish",
                "REVIEW_SENSEI_WORKFLOW_SHA": TAG,
                "GITHUB_EVENT_PATH": str(root / "event"),
                "GITHUB_WORKSPACE": tmp,
                "OPERATION_ID": "",
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_OUTPUT": str(root / "out"),
            }
            hold = {
                "protocol": "v6",
                "status": "hold",
                "lease_released": True,
                "coordinator_state": "IDLE",
                "diagnostic": "v6_published_verdict_unverified",
            }
            for outcome, env, rc, eligible in (
                (hold, {}, 1, True),
                (dict(hold, diagnostic="v6_provider_error"), {}, 1, False),
                (dict(hold, lease_released=False), {}, 1, False),
                (dict(hold, coordinator_state="ACTIVE"), {}, 1, False),
                (dict(hold, published_review_verdict=0), {}, 1, False),
                (hold, {"EVENT_KIND": "issue_comment"}, 1, False),
                (hold, {"GITHUB_RUN_ATTEMPT": "2"}, 1, False),
                (hold, {}, 3, False),
                (hold, {}, 0, False),
            ):
                (root / "input.json").write_text(json.dumps(outcome))
                (root / "out").write_text("")
                with self.subTest(outcome=outcome, env=env, code=rc):
                    result = subprocess.run(
                        ["bash", "-c", step["run"]],
                        env={**base, **env, "RETURN_CODE": str(rc)},
                        cwd=tmp,
                        capture_output=True,
                    )
                    self.assertEqual(result.returncode, rc)
                    self.assertEqual(
                        (root / "out").read_text(),
                        "deferred_verdict=true\n" if eligible else "",
                    )
