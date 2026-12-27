"""Exercise downstream recovery offline, including a synthetic two-run publication."""

import hashlib
import http.client
import io
import json
import os
import shutil
import subprocess
import sys
import tomllib
import unittest
import zipfile
from contextlib import redirect_stdout
from copy import deepcopy
from dataclasses import replace
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

import yaml
from review_sensei_github import consumer_approval as policy
from review_sensei_github import v6_pilot_runner as runner
from review_sensei_github.v6_recovery_ledger import CompletionReceiptRecord, effect_tag
from review_sensei_github.v6_workflow_event import WorkflowOperation

from review_sensei.errors import ReviewInputError

from .test_approval_retry import (
    APP,
    BASE,
    BOT,
    CALLER,
    HEAD,
    REPO,
    TAG,
    GitHub,
)

SLUG, RID, WORKFLOW = "example/consumer", 109, 37
WORKFLOW_FIXTURE = "fixture-only"
USER = {"login": "maintainer", "type": "User", "id": 87}
TIME = "2026-12-15T00:00:00Z"
SLOT = f"v6-pr:github.com:4619866:123:{RID}:7"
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


class ConsumerWorkflowContractTest(unittest.TestCase):
    def test_actual_reusable_step_propagates_cli_exit_without_a_second_verdict_gate(
        self,
    ):
        root = Path(__file__).resolve().parents[2]
        workflow = yaml.load(
            (root / ".github/workflows/review-sensei-v6.yml").read_text(),
            Loader=yaml.BaseLoader,
        )
        steps = workflow["jobs"]["v6"]["steps"]
        i = next(i for i, s in enumerate(steps) if s.get("name") == policy.REVIEW)
        with TemporaryDirectory() as tmp:
            cli = Path(tmp) / "review-sensei-v6-venv/bin/review-sensei-github"
            cli.parent.mkdir(parents=True)
            cli.write_bytes(
                b"#!/bin/sh\n"
                b"""printf '%s\\n' '{"status":"skipped","reason":"existing_native_approval_verified"}'\n"""
                b"""exit "$EXPECTED_RC"\n"""
            )
            cli.chmod(0o700)
            env = {
                name: "fixture"
                for name in (
                    "REPOSITORY",
                    "REPOSITORY_ID",
                    "PULL_REQUEST",
                    "HEAD_SHA",
                    "EVENT_KIND",
                    "EFFECT_KIND",
                    "REVIEW_SENSEI_WORKFLOW_SHA",
                    "GITHUB_EVENT_PATH",
                    "GITHUB_WORKSPACE",
                )
            }
            # This is a Linux Actions Bash envelope; Git for Windows provides a
            # compatible shell on Windows CI. Do not launch the unrelated WSL
            # system shim or rely on native drive syntax in the guest shell.
            if os.name == "nt":
                git = shutil.which("git")
                self.assertIsNotNone(
                    git, "Git for Windows is required for this shell contract"
                )
                candidates = (
                    parent / "bin/bash.exe"
                    for parent in Path(git or "").resolve().parents
                )
                shell = next((str(path) for path in candidates if path.is_file()), None)
            else:
                shell = shutil.which("bash")
            self.assertIsNotNone(shell, "The hosted-shell contract needs Bash")
            env.update(
                {
                    k: os.environ[k]
                    for k in (
                        "PATH",
                        "SYSTEMROOT",
                        "WINDIR",
                        "SYSTEMDRIVE",
                        "TEMP",
                        "TMP",
                        "COMSPEC",
                        "PATHEXT",
                        "USERPROFILE",
                        "HOME",
                    )
                    if k in os.environ
                }
            )
            env.update(RUNNER_TEMP=".", OPERATION_ID="")
            for rc in (0, 1):
                run = subprocess.run(
                    [str(shell), "--noprofile", "--norc", "-c", steps[i]["run"]],
                    cwd=tmp,
                    env=dict(env, EXPECTED_RC=str(rc)),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(run.returncode, rc, msg=run.stderr)
                self.assertEqual(
                    json.loads(run.stdout)["reason"],
                    "existing_native_approval_verified",
                )
        self.assertTrue(
            all(
                s.get("uses", "").startswith("actions/upload-artifact@")
                for s in steps[i + 1 :]
            )
        )

    def test_wheel_declares_the_canonical_caller_used_by_the_installed_entrypoint(self):
        root = Path(__file__).resolve().parents[2]
        config = tomllib.loads(
            (root / "packages/python/review-sensei-github/pyproject.toml").read_text()
        )
        self.assertIn(
            "fixtures/*.yml",
            config["tool"]["setuptools"]["package-data"]["review_sensei_github"],
        )
        self.assertTrue(
            (Path(policy.__file__).with_name("fixtures") / "v6-caller.yml").is_file()
        )


class ConsumerApprovalTest(unittest.TestCase):
    def setUp(self):
        self.t = Path(self.enterContext(TemporaryDirectory()))
        g = GitHub("verify")
        self.original = downstream(g.run)
        self.current = downstream(g.current)
        self.list_running_attempt = True
        self.current["triggering_actor"] = USER
        self.jobs = downstream(g.jobs)
        self.runs = {"total_count": 1, "workflow_runs": [self.original]}
        self.skipped = downstream(g.skipped)
        self.rescans = {"total_count": 0, "workflow_runs": []}
        self.job = self.jobs["jobs"][1]
        self.job["started_at"] = TIME
        self.job["steps"][6].update(
            started_at=TIME, completed_at=TIME, status="completed", number=8
        )
        self.approval = g.approval
        self.live, self.checks, self.tag = (
            downstream(g.live),
            downstream(g.checks),
            g.tag,
        )
        self.file = g.file
        self.checks["check_runs"][0]["id"] = 71
        self.base_file = self.file
        self.review = "pulls/7/reviews?per_page=100"
        self.later = None
        self.other_publications = []
        self.command_retries = {}
        self.env = {
            "GITHUB_TOKEN": WORKFLOW_FIXTURE,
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
        self.reads = []
        self.live_api = policy.api
        self.enterContext(patch.object(policy, "api", side_effect=self.read))
        self.read_outcome = policy.read_job_outcome
        self.log = self.enterContext(
            patch.object(
                policy,
                "read_job_outcome",
                side_effect=self.recorded_outcome,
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
        self.log_bytes = terminal(
            dict(
                self.history,
                consumer_retry_binding=policy.attestation(RID, 7, HEAD, BASE, 21),
            )
        )

    def recorded_outcome(self, repo, job):
        self.assertEqual(repo, getattr(self, "log_repository", SLUG))
        if job["run_id"] == 21:
            raw = self.log_bytes
        elif job["run_id"] == 41:
            raw = self.rescan_log
        else:
            self.assertEqual(job["run_id"], 45)
            raw = self.rescan_bytes(self.other_result, at="00:04:00")
        archive = self.attempt_archive(raw, getattr(self, "post_step_log", b""))
        return policy.review_step_outcome(archive, job)

    def probe(self, verify=False, inspect=False, *, attempt=2, **options):
        # The live run is still on attempt one at inspection time. The
        # archived attempt stays unchanged when a retry starts.
        with (
            patch.object(
                self, "current", self.current if verify else deepcopy(self.original)
            ),
            patch.object(self, "list_running_attempt", verify),
        ):
            evidence = policy.probe(
                SLUG,
                RID,
                7,
                HEAD,
                retry=(21, attempt, os.environ["TRIGGERING_ACTOR"], BASE)
                if verify
                else None,
                approval_id=None
                if verify or inspect
                else self.outcome["approval_review_id"],
                **options,
            )
        if inspect:
            return json.dumps(evidence)
        if evidence["mode"] != "review":
            (self.t / "summary").write_text(policy.describe(evidence))
        return evidence["mode"]

    def store_outcome(self):
        (self.t / "outcome").write_text(json.dumps(self.outcome))

    def read(self, path, *, repository=REPO, timeout=30):
        self.reads.append((path, repository))
        if path == "git/tags/" + self.tag["sha"]:
            self.assertEqual(repository, REPO)
            return self.tag
        self.assertEqual(repository, SLUG)
        if path.startswith(f"actions/workflows/{WORKFLOW}/runs?head_sha={BASE}&"):
            event = parse_qs(urlsplit(path).query)["event"][0]
            all_runs = self.rescans["workflow_runs"]
            runs = [r for r in all_runs if r["event"] == event]
            return {
                "total_count": len(runs) + self.rescans["total_count"] - len(all_runs),
                "workflow_runs": runs[:100],
            }
        if path.startswith(self.review):
            page = int(parse_qs(urlsplit(path).query)["page"][0])
            rows = [
                self.approval,
                *([self.later] if self.later else []),
                *self.other_publications,
            ]
            # Each GitHub read returns its own snapshot. A later dismissal
            # must be detected by a new read, never by aliased fixture state.
            return deepcopy(rows[100 * (page - 1) : 100 * page])
        for review in (self.approval, self.later, *self.other_publications):
            if review and path == f"pulls/7/reviews/{review['id']}":
                return review
        if path.startswith("actions/jobs/"):
            return dict(self.job, id=32)
        if path == "actions/runs/41/attempts/1/jobs?per_page=100":
            return self.rescan_jobs
        if path == "actions/runs/45/attempts/1/jobs?per_page=100":
            return self.other_jobs
        if path in self.command_retries:
            return deepcopy(self.command_retries[path])
        if path == "actions/runs/41/attempts/1":
            return self.rescan
        if path == "actions/runs/45/attempts/1":
            if hasattr(self, "other_first"):
                return self.other_first
            return next(r for r in self.rescans["workflow_runs"] if r["id"] == 45)
        if (
            path
            == f"actions/workflows/{WORKFLOW}/runs?event=pull_request&head_sha={HEAD}&per_page=100"
        ):
            # The workflow listing contains the running attempt. The
            # attempts/1 endpoint continues to return the original failure.
            return dict(
                self.runs,
                workflow_runs=[
                    dict(
                        item,
                        run_attempt=self.current["run_attempt"],
                        status=self.current["status"],
                        conclusion=self.current["conclusion"],
                    )
                    if item is self.original and self.list_running_attempt
                    else item
                    for item in self.runs["workflow_runs"]
                ],
            )
        return {
            "": {"id": RID, "full_name": SLUG, "default_branch": "master"},
            "actions/workflows/review-sensei-review.yml": {
                "path": CALLER,
                "id": WORKFLOW,
            },
            "actions/runs/21": self.current,
            "actions/runs/21/attempts/1": self.original,
            "actions/runs/20/attempts/1/jobs?per_page=100": self.skipped,
            "actions/runs/21/attempts/1/jobs?per_page=100": self.jobs,
            f"contents/{CALLER}?ref={HEAD}": self.file,
            f"contents/{CALLER}?ref={BASE}": self.base_file,
            f"commits/{HEAD}/check-runs?app_id=4619866&check_name=ReviewSensei&filter=all&per_page=100": self.checks,
            "pulls/7": self.live,
        }[path]

    def test_native_command_then_original_run_verifies_same_head_without_inference(
        self,
    ):
        self.assertEqual(self.probe(), "eligible")
        self.assertIn("has not been retried", (self.t / "summary").read_text())
        self.assertEqual(self.probe(verify=True), "approved")
        self.assertIn("No model", (self.t / "summary").read_text())
        self.assertIn(("actions/runs/21/attempts/1", SLUG), self.reads)
        self.assertEqual({repo for _, repo in self.reads}, {SLUG, REPO})
        self.log.assert_called_with(SLUG, self.job)

    def legacy(self):
        source, annotated_tag = next(iter(policy.LEGACY_DEFERRED_SOURCES.items()))
        self.tag["object"]["sha"] = source
        self.tag["sha"] = annotated_tag
        self.original["referenced_workflows"][0]["sha"] = annotated_tag
        self.log_bytes = terminal(self.history)

    def add_skipped_draft(self):
        self.runs["workflow_runs"].insert(
            0, dict(deepcopy(self.original), id=20, conclusion="skipped")
        )
        self.runs["total_count"] += 1

    def test_draft_with_one_proven_zero_step_caller_does_not_compete(self):
        self.add_skipped_draft()
        draft = self.runs["workflow_runs"][0]
        for conclusion in ("skipped", "success"):
            with (
                self.subTest(conclusion=conclusion),
                patch.dict(draft, conclusion=conclusion),
            ):
                self.assertEqual(self.probe(), "eligible")
                self.reads.clear()
                self.assertEqual(self.probe(verify=True), "approved")
                self.assertIn(
                    ("actions/runs/20/attempts/1/jobs?per_page=100", SLUG), self.reads
                )

    def test_successful_pr_run_must_prove_its_only_job_was_skipped(self):
        self.add_skipped_draft()
        draft = self.runs["workflow_runs"][0]
        draft["conclusion"] = "success"
        job = self.skipped["jobs"][0]
        for record, changes in (
            (draft, {"status": "in_progress"}),
            (draft, {"run_attempt": 2}),
            (draft, {"run_attempt": True}),
            (job, {"conclusion": "success"}),
            (job, {"steps": [{"name": "review"}]}),
            (job, {"head_sha": BASE}),
            (self.skipped, {"total_count": 2}),
            (self.skipped, {"jobs": [job, dict(job, name="other")], "total_count": 2}),
        ):
            with self.subTest(changes=changes), patch.dict(record, changes):
                for verify in (False, True):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=verify)

    def test_only_unambiguous_other_pr_runs_can_share_the_head(self):
        other = dict(deepcopy(self.original), id=20)
        other["pull_requests"][0]["number"] = 9
        self.runs = {"total_count": 2, "workflow_runs": [other, self.original]}
        for verify in (False, True):
            self.assertEqual(
                self.probe(verify=verify), "approved" if verify else "eligible"
            )
            for changes in (
                {"id": self.original["id"]},
                {"head_sha": TAG},
                {"pull_requests": []},
                {
                    "pull_requests": other["pull_requests"]
                    + self.original["pull_requests"]
                },
                {"pull_requests": self.original["pull_requests"]},
            ):
                with (
                    self.subTest(verify=verify, change=next(iter(changes))),
                    patch.dict(other, changes),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify)

    def test_stacked_neighbor_must_be_a_distinct_authenticated_pr(self):
        self.provider_failure()
        other = dict(deepcopy(self.original), id=29)
        neighbor = other["pull_requests"][0]
        neighbor["number"] = 9
        neighbor["base"].update(ref="stack-parent", sha=TAG)
        self.runs["workflow_runs"].append(other)
        self.runs["total_count"] += 1
        for verify in (False, True):
            self.assertEqual(
                self.probe(verify=verify), "approved" if verify else "eligible"
            )
            for record, changes in (
                (neighbor, {"number": 7}),
                (neighbor, {"number": True}),
                (neighbor["base"], {"ref": ""}),
                (neighbor["base"], {"sha": "invalid"}),
                (neighbor["head"], {"sha": TAG}),
                (neighbor["head"]["repo"], {"id": RID + 1}),
                (other, {"workflow_id": WORKFLOW + 1}),
                (other, {"head_sha": TAG}),
                (other, {"pull_requests": []}),
            ):
                with (
                    self.subTest(verify=verify, changes=changes),
                    patch.dict(record, changes),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)

    def test_skip_is_checked_again_and_real_competitors_hold(self):
        self.add_skipped_draft()
        for record, changes in (
            (self.skipped["jobs"][0], {"steps": [{"name": "review"}]}),
            (self.skipped["jobs"][0], {"head_sha": TAG}),
            (self.skipped["jobs"][0], {"name": "review / v6"}),
            (self.skipped["jobs"][0], {"run_id": 21}),
            (self.skipped, {"total_count": 2}),
            (self.runs, {"total_count": 3}),
            (self.runs["workflow_runs"][0], {"run_attempt": 2}),
            (self.runs["workflow_runs"][0], {"status": "in_progress"}),
            (self.runs["workflow_runs"][0], {"conclusion": "failure"}),
            (self.runs["workflow_runs"][0]["pull_requests"][0], {"number": 0}),
            (self.runs["workflow_runs"][0]["pull_requests"][0]["base"], {"sha": TAG}),
        ):
            for verify in (False, True):
                with (
                    self.subTest(changes=changes, verify=verify),
                    patch.dict(record, changes),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify)

    def provider_failure(self, diagnostic="v6_batch_partial:provider_failed"):
        self._configure_rescan_runs()
        self.original_outcome = {
            "protocol": "v6",
            "status": "hold",
            "diagnostic": diagnostic,
            "blocker": diagnostic,
            "check_run_id": 71,
            "check_conclusion": "action_required",
            "coordinator_state": "RECONCILING",
            "lease_released": False,
            "generation": 1,
            "lease_epoch": 1,
            "consumer_retry_binding": policy.attestation(RID, 7, HEAD, BASE, 21),
            "consumer_provider_retry_version": 1,
            "slot_key": SLOT,
        }
        self.log_bytes = terminal(self.original_outcome)
        self.rescan_outcome = dict(
            self.outcome,
            coordinator_state="IDLE",
            check_run_id=71,
            check_conclusion="success",
            github_effect_id=82,
            receipt_record_id="receipt:2",
            consumer_marker_sha256=hashlib.sha256(
                effect_tag("rescan", "a" * 64).encode()
            ).hexdigest(),
            slot_key=SLOT,
            published_review_verdict=0,
            generation=2,
            lease_epoch=2,
            consumer_command_scope=dict(
                policy.attestation(RID, 7, HEAD, BASE, 41),
                event="issue_comment",
            ),
        )
        self.add_intent(self.rescan_outcome)
        self.approval_effect = dict(
            self.approval,
            id=82,
            state="COMMENTED",
            submitted_at="2026-12-15T00:03:30Z",
            body=effect_tag("rescan", "a" * 64),
        )
        self.later = self.approval_effect
        self.other_result = deepcopy(self.rescan_outcome)
        self.other_result["consumer_command_scope"]["run_id"] = 45
        self.add_intent(self.other_result)
        self.save_rescan()

    @staticmethod
    def add_intent(receipt):
        receipt["consumer_rescan_intent"] = policy.rescan_intent(
            receipt["consumer_command_scope"], receipt
        )

    def _configure_rescan_runs(self):
        self.add_skipped_draft()
        self.rescan = dict(
            deepcopy(self.original),
            id=41,
            event="issue_comment",
            head_sha=BASE,
            head_branch="master",
            pull_requests=[],
            conclusion="success",
            created_at="2026-12-15T00:01:00Z",
            updated_at="2026-12-15T00:05:00Z",
        )
        self.rescans = {"total_count": 1, "workflow_runs": [self.rescan]}
        self.rescan_jobs = deepcopy(self.jobs)
        for job in self.rescan_jobs["jobs"]:
            job.update(
                id=job["id"] + 20,
                run_id=41,
                head_sha=BASE,
                conclusion="success",
                started_at=self.rescan["created_at"],
                completed_at=self.rescan["updated_at"],
            )
        self.rescan_jobs["jobs"][1]["steps"][6].update(
            number=8,
            status="completed",
            started_at=self.rescan["created_at"],
            completed_at=self.rescan["updated_at"],
            conclusion="success",
        )
        self.other_jobs = deepcopy(self.rescan_jobs)
        for job in self.other_jobs["jobs"]:
            job.update(id=job["id"] + 10, run_id=45)

    def save_rescan(self):
        self.rescan_log = self.rescan_bytes(self.rescan_outcome)

    @staticmethod
    def rescan_bytes(result, at="00:04:30"):
        return b"\n".join(
            (f"2026-12-15T{at}.1234567Z " + line).encode()
            for line in json.dumps(result, sort_keys=True, indent=2).splitlines()
        )

    def test_original_review_stays_unique_through_rescan_archive_reads(self):
        self.provider_failure()
        initial = self.runs
        for verify in (False, True):
            for change in ("competing", "replacement", "retargeted"):
                self.runs = initial

                def during_read(repo, job, change=change):
                    result = self.recorded_outcome(repo, job)
                    if job["run_id"] == 41:
                        # The designated App verdict and publication are unchanged.
                        newer = deepcopy(self.original)
                        if change == "retargeted":
                            newer["pull_requests"][0]["base"]["sha"] = TAG
                        else:
                            newer.update(id=98, status="in_progress", conclusion=None)
                        runs = (
                            [self.original, newer] if change == "competing" else [newer]
                        )
                        self.runs = {"total_count": len(runs), "workflow_runs": runs}
                    return result

                with (
                    self.subTest(verify=verify, change=change),
                    patch.object(policy, "read_job_outcome", during_read),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertIsNot(self.runs, initial)

    def test_command_inventory_stays_unique_during_archive_reads(self):
        self.provider_failure()
        for verify, event in product((False, True), sorted(policy.RESCAN_EVENTS)):

            def add_competitor(repo, job):
                result = self.recorded_outcome(repo, job)
                if job["run_id"] == 41:
                    competitor = dict(self.rescan, id=45, event=event)
                    self.rescans.update(
                        total_count=2, workflow_runs=[self.rescan, competitor]
                    )
                return result

            with (
                self.subTest(verify=verify, event=event),
                patch.dict(self.rescans, {}),
                patch.object(policy, "read_job_outcome", add_competitor),
            ):
                with self.assertRaisesRegex(
                    policy.Ineligible, "Command history changed"
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(self.rescans["total_count"], 2)

    def test_inspection_cannot_advertise_a_retry_that_has_already_started(self):
        self.provider_failure()
        initial = self.runs
        for change in (
            dict(run_attempt=2, status="in_progress", conclusion=None),
            dict(run_attempt=2),
            dict(run_attempt=True),
            dict(status="in_progress"),
            dict(conclusion="cancelled"),
        ):
            self.runs = initial

            def during_read(repo, job, change=change):
                record = self.recorded_outcome(repo, job)
                if job["run_id"] == 41:
                    # The original first-attempt record is immutable. Only the
                    # list of current runs reflects the retry of that same ID.
                    self.runs = dict(
                        initial,
                        workflow_runs=[
                            dict(run, **change) if run["id"] == 21 else run
                            for run in initial["workflow_runs"]
                        ],
                    )
                return record

            with (
                self.subTest(change=change),
                patch.object(policy, "read_job_outcome", during_read),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(inspect=True)
            self.assertIsNot(self.runs, initial)

        # Attempt two itself is expected to be active during verification.
        self.runs = {
            "total_count": 1,
            "workflow_runs": [
                dict(
                    self.original, run_attempt=2, status="in_progress", conclusion=None
                )
            ],
        }
        self.assertEqual(self.probe(verify=True), "approved")

    def test_deferred_inspection_rechecks_the_attempt_after_the_original_log(self):
        def during_read(repo, job):
            record = self.recorded_outcome(repo, job)
            self.runs = {
                "total_count": 1,
                "workflow_runs": [
                    dict(
                        self.original,
                        run_attempt=2,
                        status="in_progress",
                        conclusion=None,
                    )
                ],
            }
            return record

        with (
            patch.object(policy, "read_job_outcome", during_read),
            self.assertRaisesRegex(policy.Ineligible, "No failed first attempt"),
        ):
            self.probe(inspect=True)

    def test_stacked_target_is_ineligible_before_searching_commands(self):
        self.provider_failure()
        # Downstream approval-only recovery requires the default branch even
        # when a stack's parent currently points at the same commit.
        for run in [self.current, *self.runs["workflow_runs"]]:
            run["pull_requests"][0]["base"]["ref"] = "stack-parent"
        self.live["base"]["ref"] = "stack-parent"
        for verify in (False, True):
            with self.assertRaisesRegex(policy.Ineligible, "Untrusted PR"):
                self.probe(verify=verify, inspect=not verify)
        self.log.assert_not_called()
        self.assertFalse(any(f"runs?head_sha={BASE}" in p for p, _ in self.reads))

    def test_overlapping_cleanup_does_not_compete_with_the_approving_review(self):
        self.provider_failure()
        self.rescans = {
            "total_count": 2,
            "workflow_runs": [dict(self.rescan, id=45), self.rescan],
        }
        # Both workflows finish at 00:05. Only run 41 is still reviewing
        # when the App approves at 00:04.
        step = self.other_jobs["jobs"][1]["steps"][6]
        step["completed_at"] = "2026-12-15T00:03:59Z"
        evidence = json.loads(self.probe(inspect=True))
        self.assertEqual((evidence["mode"], evidence["rescan_run"]), ("eligible", 41))
        self.assertEqual(self.probe(verify=True), "approved")
        self.assertEqual(
            [call.args[1]["run_id"] for call in self.log.call_args_list],
            [21, 41, 21, 41],
        )
        # A second review covering the approval instant still blocks both paths.
        step["completed_at"] = self.approval["submitted_at"]
        for verify in (False, True):
            with self.assertRaisesRegex(
                policy.Ineligible, "No unique successful rescan"
            ):
                self.probe(verify=verify)

    def test_older_job_layout_requires_proof_it_could_not_have_approved(self):
        self.provider_failure()
        other = dict(self.rescan, id=45)
        self.rescans = {"total_count": 2, "workflow_runs": [other, self.rescan]}
        job = self.other_jobs["jobs"][1]
        job["steps"] = [{"name": "Earlier review step", "conclusion": "success"}]
        for changes in (
            {"completed_at": "2026-12-15T00:03:59Z"},
            {"started_at": "2026-12-15T00:04:01Z"},
        ):
            with self.subTest(changes=changes), patch.dict(job, changes):
                self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
                self.assertEqual(self.probe(verify=True), "approved")
        self.assertTrue(all(c.args[1]["run_id"] != 45 for c in self.log.call_args_list))
        for changes in (
            {"completed_at": self.approval["submitted_at"]},
            {"started_at": self.approval["submitted_at"]},
            {"started_at": None, "completed_at": "2026-12-15T00:03:59Z"},
            {"started_at": "2026-12-15T00:04:01Z", "completed_at": None},
            {"started_at": "2026-12-15T00:06:00Z"},
            {"completed_at": TIME},
            {"completed_at": "2026-12-15T00:03:59Z", "head_sha": HEAD},
        ):
            with self.subTest(changes=changes), patch.dict(job, changes):
                for verify in (False, True):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=verify)

    def test_skipped_or_finished_command_does_not_need_a_rescan_contract(self):
        self.provider_failure()
        self.rescans = {
            "total_count": 2,
            "workflow_runs": [dict(self.rescan, id=45), self.rescan],
        }
        other = self.other_jobs["jobs"][1]
        other["labels"] = ["unsupported-runner"]
        step = other["steps"][6]
        for changes in (
            {"conclusion": "skipped", "started_at": None, "completed_at": None},
            {"completed_at": "2026-12-15T00:03:59Z"},
            {"started_at": "2026-12-15T00:04:01Z"},
        ):
            with self.subTest(changes=changes), patch.dict(step, changes):
                self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
                self.assertEqual(self.probe(verify=True), "approved")
        with patch.dict(other, conclusion="skipped", steps=[]):
            self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
            self.assertEqual(self.probe(verify=True), "approved")
        self.assertTrue(all(c.args[1]["run_id"] != 45 for c in self.log.call_args_list))
        for obj, changes in (
            (other, {"steps": []}),
            (other, {"steps": [step, step]}),
            (other, {"labels": ["unsupported-runner"]}),
            (self.other_jobs, {"total_count": 3}),
            (other, {"head_sha": TAG}),
            (other, {"run_attempt": True}),
            (step, {"started_at": "2026-12-15T00:05:30Z"}),
        ):
            with self.subTest(changes=changes), patch.dict(obj, changes):
                for verify in (False, True):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=verify)

    def test_excluding_an_inactive_job_requires_the_whole_signed_layout(self):
        self.provider_failure()
        other = deepcopy(dict(self.rescan, id=45))
        self.rescans = {"total_count": 2, "workflow_runs": [other, self.rescan]}
        plan, review = self.other_jobs["jobs"]
        unknown = dict(review, id=65, name="another publisher")
        for verify, changes in product(
            (False, True),
            (
                {"conclusion": "skipped", "steps": []},
                {"completed_at": "2026-12-15T00:03:59Z"},
            ),
        ):
            with patch.dict(review, changes):
                for jobs in (
                    [plan, review, unknown],
                    [unknown, review],
                    [review],
                    [plan, review, dict(plan, id=65)],
                    [dict(plan, steps=[{"name": policy.REVIEW}]), review],
                ):
                    with (
                        self.subTest(
                            verify=verify,
                            change=changes,
                            names=[j["name"] for j in jobs],
                        ),
                        patch.dict(self.other_jobs, total_count=len(jobs), jobs=jobs),
                        self.assertRaises(policy.Ineligible),
                    ):
                        self.probe(verify=verify, inspect=not verify)
                with (
                    self.subTest(verify=verify, change=changes, signed=False),
                    patch.dict(other, referenced_workflows=[]),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
        self.assertNotIn(45, [c.args[1]["run_id"] for c in self.log.call_args_list])

    def test_skipped_command_caller_with_no_steps_cannot_publish_an_approval(self):
        self.provider_failure()
        other = dict(self.rescan, id=45)
        self.rescans = {"total_count": 2, "workflow_runs": [other, self.rescan]}
        skipped = dict(self.skipped["jobs"][0], run_id=45, head_sha=BASE)
        self.other_jobs = {"total_count": 1, "jobs": [skipped]}
        self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
        self.assertEqual(self.probe(verify=True), "approved")
        self.assertTrue(all(c.args[1]["run_id"] != 45 for c in self.log.call_args_list))
        for obj, changes in (
            (skipped, {"steps": [{"name": policy.REVIEW}]}),
            (skipped, {"conclusion": "success"}),
            (skipped, {"name": "unrelated"}),
            (skipped, {"head_sha": HEAD}),
            (skipped, {"status": "in_progress"}),
            (self.other_jobs, {"total_count": 2}),
            (self.other_jobs, {"total_count": True}),
            (self.rescans, {"total_count": 1, "workflow_runs": [other]}),
        ):
            with self.subTest(changes=changes), patch.dict(obj, changes):
                for verify in (False, True):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=verify)

    def test_confirmed_plan_only_command_cannot_publish_an_approval(self):
        self.provider_failure()
        other = dict(self.rescan, id=45, conclusion="cancelled")
        self.rescans = {"total_count": 2, "workflow_runs": [other, self.rescan]}
        plan = self.other_jobs["jobs"][0]
        self.other_jobs = {"total_count": 1, "jobs": [plan]}
        for verify in (False, True):
            self.assertEqual(
                self.probe(verify=verify), "approved" if verify else "eligible"
            )
            self.assertNotIn(45, [c.args[1]["run_id"] for c in self.log.call_args_list])
            for obj, change in (
                (self.other_jobs, {"total_count": 2}),
                (plan, {"run_attempt": 2}),
                (plan, {"head_sha": HEAD}),
                (plan, {"status": "in_progress"}),
                (plan, {"name": "unrecognized"}),
                (plan, {"steps": [{}]}),
                (plan, {"steps": [{"name": policy.REVIEW}]}),
                (self.rescans, {"total_count": 1, "workflow_runs": [other]}),
            ):
                with (
                    self.subTest(verify=verify, change=change),
                    patch.dict(obj, change),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify)

    def test_cancelled_command_with_a_complete_empty_job_list_cannot_publish(self):
        self.provider_failure()
        other = dict(self.rescan, id=45, conclusion="cancelled")
        self.rescans = {"total_count": 2, "workflow_runs": [other, self.rescan]}
        self.other_jobs = {"total_count": 0, "jobs": []}
        for verify in (False, True):
            with self.subTest(verify=verify):
                self.assertEqual(
                    self.probe(verify=verify), "approved" if verify else "eligible"
                )
                self.assertNotIn(
                    45, [call.args[1]["run_id"] for call in self.log.call_args_list]
                )
            for obj, change in (
                (self.other_jobs, {"total_count": 1}),
                (self.other_jobs, {"total_count": False}),
                (self.other_jobs, {"jobs": {}}),
                (other, {"status": "in_progress", "conclusion": None}),
                (self.rescans, {"total_count": 1, "workflow_runs": [other]}),
            ):
                with (
                    self.subTest(change=change, verify=verify),
                    patch.dict(obj, change),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify)

    def test_review_running_at_failure_must_be_disambiguated_but_cannot_qualify(self):
        self.provider_failure()
        before = "2026-12-14T23:59:00Z"
        other = dict(self.rescan, id=45, created_at=before)
        self.rescans = {"total_count": 2, "workflow_runs": [other, self.rescan]}
        self.other_jobs["jobs"][1]["started_at"] = before
        step = self.other_jobs["jobs"][1]["steps"][6]
        unrelated = dict(
            self.other_result,
            consumer_command_scope=dict(
                policy.attestation(RID, 8, HEAD, BASE, 45), event=other["event"]
            ),
            slot_key=SLOT.removesuffix(":7") + ":8",
            approval_review_id=93,
            github_effect_id=92,
            check_run_id=72,
        )
        del unrelated["consumer_rescan_intent"]
        for start in (before, TIME):
            for verify in (False, True):
                with (
                    self.subTest(start=start, verify=verify),
                    patch.dict(step, started_at=start),
                ):
                    for receipt in ({}, self.other_result.copy()):
                        with patch.dict(self.other_result, receipt, clear=True):
                            with self.assertRaises(policy.Ineligible):
                                self.probe(verify=verify, inspect=not verify)
                    # Even a matching receipt cannot qualify an early start.
                    with (
                        patch.dict(self.rescans, total_count=1, workflow_runs=[other]),
                        self.assertRaisesRegex(policy.Ineligible, "started too early"),
                    ):
                        self.probe(verify=verify, inspect=not verify)
                    # A signed, different PR can be excluded after reading its log.
                    self.log.reset_mock()
                    with patch.dict(self.other_result, unrelated, clear=True):
                        self.assertEqual(
                            self.probe(verify=verify),
                            "approved" if verify else "eligible",
                        )
                    self.assertIn(
                        45, [call.args[1]["run_id"] for call in self.log.call_args_list]
                    )

    def test_inspector_cannot_offer_a_retry_started_during_the_final_census(self):
        self.provider_failure()
        pages = []

        def start_retry(path, **kwargs):
            response = self.read(path, **kwargs)
            if path.startswith(self.review):
                pages.append(path)
                if len(pages) == 2:
                    self.current.update(
                        run_attempt=2, status="in_progress", conclusion=None
                    )
            return response

        with (
            patch.object(policy, "api", start_retry),
            self.assertRaises(policy.Ineligible),
        ):
            self.probe(inspect=True)
        self.assertEqual(len(pages), 4)
        self.assertEqual(self.original["run_attempt"], 1)

    def test_another_run_can_appear_during_the_final_review_page(self):
        self.provider_failure()
        original = self.runs
        for verify, boundary in (
            (False, 2),
            (True, 2),
            (False, 3),
            (True, 3),
            (False, 4),
            (True, 4),
        ):
            self.runs = original
            pages = []

            def insert_competitor(path, **kwargs):
                response = self.read(path, **kwargs)
                if path.startswith(self.review):
                    pages.append(path)
                    if len(pages) == boundary:
                        competitor = dict(
                            self.original, id=98, status="in_progress", conclusion=None
                        )
                        self.runs = {
                            "total_count": original["total_count"] + 1,
                            "workflow_runs": [*original["workflow_runs"], competitor],
                        }
                return response

            with (
                self.subTest(verify=verify, boundary=boundary),
                patch.object(policy, "api", insert_competitor),
                self.assertRaisesRegex(
                    policy.Ineligible, "No unique original|PR history changed"
                ),
            ):
                self.probe(verify=verify, inspect=not verify)
            self.assertEqual(len(pages), boundary)

    def test_check_must_still_pass_after_the_final_review_page(self):
        self.provider_failure()
        check = self.checks["check_runs"][0]
        for verify in (False, True):
            for change in (
                {"conclusion": "failure"},
                {"conclusion": "action_required"},
                {"id": 999},
            ):
                pages = []

                def change_during_review(path, **kwargs):
                    response = self.read(path, **kwargs)
                    if path.startswith(self.review):
                        pages.append(path)
                        if len(pages) == 2:
                            check.update(change)
                    return response

                with (
                    self.subTest(change=change, verify=verify),
                    patch.dict(check, {}),
                    patch.object(policy, "api", change_during_review),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(len(pages), 2)

    def test_rescan_may_start_after_failure_during_original_job_cleanup(self):
        self.provider_failure()
        # Review failed at 00:00. The rescan started at 00:01 and published
        # approval at 00:04. Its receipt was bound at 00:04:30, after the
        # original job finished in each case.
        for end in ("00:02:00", "00:04:00", "00:04:15"):
            with self.subTest(cleanup=end):
                self.job["completed_at"] = f"2026-12-15T{end}Z"
                self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
                self.assertEqual(self.probe(verify=True), "approved")
        for obj, changes in (
            (self.job, {"status": "in_progress"}),
            (self.job, {"completed_at": "2026-12-14T23:59:59Z"}),
            (self.job["steps"][-1], {"conclusion": "failure"}),
            (self.job["steps"][6], {"completed_at": self.rescan["created_at"]}),
            (self.job["steps"][6], {"completed_at": self.approval["submitted_at"]}),
            (self.job["steps"][6], {"status": "in_progress"}),
        ):
            for verify in (False, True):
                with patch.dict(obj, changes), self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify, inspect=not verify)

    def test_run_discovery_deadline_spans_both_listings_attempt_and_jobs(self):
        self.provider_failure()
        now, timeouts = [0.0], []

        def delayed(path, **kwargs):
            if f"runs?head_sha={BASE}" in path or path.startswith("actions/runs/41/"):
                timeouts.append(kwargs.get("timeout"))
                now[0] += 2.0
            return self.read(path, **kwargs)

        with (
            patch.object(policy, "DISCOVERY_SECONDS", 7),
            patch.object(policy, "time") as clock,
            patch.object(policy, "api", delayed),
            self.assertRaises(policy.Ineligible),
        ):
            clock.monotonic.side_effect = lambda: now[0]
            self.probe(verify=True)
        self.assertEqual(timeouts, [7, 5, 3, 1])
        self.assertEqual([c.args[1]["run_id"] for c in self.log.call_args_list], [21])

    def test_final_workflow_search_cannot_hide_a_superseding_verdict(self):
        self.provider_failure()
        # Keep the original approval, check and run unchanged. A newer
        # verdict can land on a different page during the skipped-job read.
        others = [
            dict(self.approval_effect, id=1000 + i, commit_id=TAG) for i in range(98)
        ]
        for verify in (False, True):
            for state in ("APPROVED", "CHANGES_REQUESTED"):
                skipped_reads = []
                self.other_publications = others.copy()

                def supersede(path, **kwargs):
                    result = self.read(path, **kwargs)
                    if path == "actions/runs/20/attempts/1/jobs?per_page=100":
                        skipped_reads.append(path)
                        if len(skipped_reads) == 3:
                            self.other_publications.append(
                                dict(
                                    self.approval,
                                    id=3000,
                                    state=state,
                                    submitted_at="2026-12-15T00:04:30Z",
                                )
                            )
                    return result

                with (
                    self.subTest(verify=verify, state=state),
                    patch.object(policy, "api", supersede),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(len(skipped_reads), 3)
                self.assertEqual(self.approval["state"], "APPROVED")
                self.assertEqual(self.checks["check_runs"][0]["conclusion"], "success")

    def test_new_approval_during_the_final_listing_cannot_reuse_an_old_receipt(self):
        self.provider_failure()
        for verify, boundary in product((False, True), (4, 5, 6)):
            for count in (0, 98):
                listings = []
                self.other_publications = [
                    dict(self.approval_effect, id=1000 + i, commit_id=TAG)
                    for i in range(count)
                ]

                def approve_during_listing(path, **kwargs):
                    response = self.read(path, **kwargs)
                    if "runs?event=pull_request" in path:
                        listings.append(path)
                        if len(listings) == boundary:
                            self.other_publications.append(
                                dict(
                                    self.approval,
                                    id=3000,
                                    submitted_at="2026-12-15T00:04:40Z",
                                )
                            )
                    return response

                with (
                    self.subTest(verify=verify, count=count, boundary=boundary),
                    patch.object(policy, "api", approve_during_listing),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(len(listings), boundary)
                self.assertEqual(self.approval["state"], "APPROVED")
                self.assertEqual(self.checks["check_runs"][0]["id"], 71)

    def test_new_verdict_during_final_live_reads_invalidates_the_selected_receipt(self):
        self.provider_failure()
        for verify, boundary in product((False, True), (5, 6)):
            paths = ["pulls/7", f"commits/{HEAD}/check-runs?"]
            if not verify and boundary == 5:
                paths.append("actions/runs/21")
            for at in paths:
                for state in ("APPROVED", "COMMENTED"):
                    self.other_publications = []
                    listings = []

                    def supersede(path, **kwargs):
                        response = self.read(path, **kwargs)
                        if "runs?event=pull_request" in path:
                            listings.append(path)
                        if len(listings) == boundary and (
                            path == at or (at.endswith("?") and path.startswith(at))
                        ):
                            self.other_publications.append(
                                dict(
                                    self.approval,
                                    id=3001,
                                    state=state,
                                    body=effect_tag("new", "b" * 64),
                                    submitted_at="2026-12-15T00:04:50Z",
                                )
                            )
                        return response

                    with (
                        self.subTest(
                            verify=verify, at=at, boundary=boundary, state=state
                        ),
                        patch.object(policy, "api", supersede),
                        self.assertRaisesRegex(
                            policy.Ineligible, "Review history changed"
                        ),
                    ):
                        self.probe(verify=verify, inspect=not verify)
                    self.assertEqual(len(self.other_publications), 1)
                    self.assertEqual(self.approval["state"], "APPROVED")
                    self.assertEqual(
                        self.checks["check_runs"][0]["conclusion"], "success"
                    )

    def test_closing_review_reads_cannot_hide_new_publications_or_changed_targets(self):
        self.provider_failure()
        for verify, review_id, event in product(
            (False, True), (82, 83), ("check", "publication", "pr", "workflow")
        ):
            reads = []
            review_path = f"pulls/7/reviews/{review_id}"

            def change(path, **kwargs):
                response = self.read(path, **kwargs)
                if path == review_path:
                    reads.append(path)
                    if event == "check":
                        self.checks["check_runs"][0]["conclusion"] = "failure"
                    elif event == "workflow":
                        competitor = dict(
                            self.original, id=99, status="in_progress", conclusion=None
                        )
                        self.runs.update(
                            total_count=self.runs["total_count"] + 1,
                            workflow_runs=[*self.runs["workflow_runs"], competitor],
                        )
                    elif event == "publication":
                        self.other_publications.append(
                            dict(
                                self.approval_effect,
                                id=88,
                                submitted_at="2026-12-15T00:05:00Z",
                                body=effect_tag("later", "c" * 64),
                            )
                        )
                    else:
                        self.live["state"] = "closed"
                return response

            with (
                self.subTest(verify=verify, review_id=review_id, event=event),
                patch.dict(self.checks["check_runs"][0], {}),
                patch.dict(self.live, {}),
                patch.dict(self.runs, {}),
                patch.object(self, "other_publications", []),
                patch.object(policy, "api", change),
            ):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(reads, [review_path])
                self.assertEqual(self.approval["state"], "APPROVED")

    def test_closing_live_checks_detect_changes_during_the_preceding_page(self):
        self.provider_failure()
        competitor = dict(self.original, id=99, status="in_progress", conclusion=None)
        for verify in (False, True):
            for record, change in (
                (self.live, {"state": "closed"}),
                (self.checks["check_runs"][0], {"conclusion": "failure"}),
                (
                    self.runs,
                    {
                        "total_count": self.runs["total_count"] + 1,
                        "workflow_runs": [*self.runs["workflow_runs"], competitor],
                    },
                ),
            ):
                pages = []

                def change_during_tail(path, **kwargs):
                    response = self.read(path, **kwargs)
                    if path.startswith(self.review):
                        pages.append(path)
                        if len(pages) == 5:
                            record.update(change)
                    return response

                with (
                    self.subTest(verify=verify, field=next(iter(change))),
                    patch.dict(record, {}),
                    patch.object(policy, "api", change_during_tail),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(len(pages), 5)

    def test_tail_identity_includes_the_author_and_publication_marker(self):
        self.provider_failure()
        marked = effect_tag("later", "b" * 64)
        for verify in (False, True):
            for initial in ({"body": "Discussion"}, {"user": USER, "body": marked}):
                comment = dict(
                    self.approval_effect,
                    id=94,
                    submitted_at="2026-12-15T00:04:30Z",
                    **initial,
                )
                self.other_publications = [comment]
                pages = []

                def edit(path, **kwargs):
                    if path.startswith(self.review):
                        pages.append(path)
                        if len(pages) == 5:
                            comment.update(user=self.approval["user"], body=marked)
                    return self.read(path, **kwargs)

                with (
                    self.subTest(verify=verify, edit="user" in initial),
                    patch.object(policy, "api", edit),
                    self.assertRaisesRegex(policy.Ineligible, "Review history changed"),
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(len(pages), 5)

    def test_deferred_same_second_requires_the_approving_commands_exact_receipt(self):
        self.provider_failure()
        self.log_bytes = terminal(
            dict(
                self.history,
                generation=1,
                lease_epoch=1,
                slot_key=SLOT,
                check_run_id=71,
                consumer_retry_binding=policy.attestation(RID, 7, HEAD, BASE, 21),
            )
        )
        self.approval_effect.update(
            submitted_at=self.approval["submitted_at"],
            body=effect_tag("rescan", "a" * 64),
        )
        receipt = self.rescan_outcome
        del receipt["consumer_rescan_intent"]
        scope = dict(policy.attestation(RID, 7, HEAD, BASE, 41), event="issue_comment")
        receipt["consumer_command_scope"] = scope
        for verify in (False, True):
            self.save_rescan()
            self.assertEqual(
                self.probe(verify=verify), "approved" if verify else "eligible"
            )
            # Accounting for a signed publication is not selection of
            # a provider-failure rescan. Setup alone cannot order writes.
            job = self.rescan_jobs["jobs"][1]
            with (
                patch.dict(self.rescan, created_at=TIME),
                patch.dict(job, started_at=TIME),
                patch.dict(job["steps"][6], started_at=TIME),
            ):
                self.assertEqual(
                    self.probe(verify=verify), "approved" if verify else "eligible"
                )
            for obj, change in (
                (scope, {"pr": 8}),
                (scope, {"head": TAG}),
                (scope, {"run_id": 45}),
                (receipt, {"generation": 1}),
                (receipt, {"lease_epoch": 1}),
                (receipt, {"github_effect_id": 91}),
                (receipt, {"approval_review_id": 92}),
                (receipt, {"check_run_id": 72}),
                (receipt, {"slot_key": "other"}),
                (receipt, {"lease_released": False}),
                (receipt, {"receipt_record_id": ""}),
                (receipt, {"consumer_command_scope": None}),
                (self.rescan, {"conclusion": "failure"}),
            ):
                with (
                    self.subTest(verify=verify, change=change),
                    patch.dict(obj, change),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.save_rescan()
                    self.probe(verify=verify, inspect=not verify)
            self.save_rescan()
            with (
                patch.object(
                    self, "other_publications", [dict(self.approval_effect, id=97)]
                ),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=verify, inspect=not verify)

    def test_deferred_verdict_cannot_order_coincident_marked_publications(self):
        comment = dict(self.approval, id=92, state="COMMENTED", body="Discussion")
        self.other_publications = [comment]
        for verify in (False, True):
            self.assertEqual(
                self.probe(verify=verify), "approved" if verify else "eligible"
            )
            with (
                self.subTest(verify=verify),
                patch.dict(comment, body=effect_tag("later", "a" * 64)),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=verify, inspect=not verify)

    def test_later_app_publication_is_distinct_from_an_ordinary_comment(self):
        self.provider_failure()
        when = "2026-12-15T00:06:00Z"
        receipt = CompletionReceiptRecord("receipt:3", "later", 3, 92, "a" * 64, when)
        later = dict(
            self.approval_effect, id=receipt.github_effect_id, submitted_at=when
        )
        marker = effect_tag(receipt.operation_id, receipt.payload_sha256)
        # A successful, non-approving publication can reuse the same check.
        result = dict(
            self.rescan_outcome,
            generation=3,
            lease_epoch=3,
            github_effect_id=receipt.github_effect_id,
            receipt_record_id=receipt.record_id,
        )
        del result["approval_review_id"], result["consumer_rescan_intent"]
        self.assertTrue(policy.settled_publication(result))
        self.assertEqual(result["check_run_id"], self.checks["check_runs"][0]["id"])
        for verify in (False, True):
            for changes in (
                {"body": "Ordinary conversation"},
                {"body": marker, "commit_id": TAG},
                {"body": marker, "user": USER},
            ):
                self.other_publications = [dict(later, **changes)]
                self.assertEqual(
                    self.probe(verify=verify), "approved" if verify else "eligible"
                )
            for submitted in (when, self.approval["submitted_at"]):
                self.other_publications = [
                    dict(
                        later,
                        body="A later review\n\n" + marker,
                        submitted_at=submitted,
                    )
                ]
                with (
                    self.subTest(verify=verify, submitted=submitted),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)

    def test_first_page_dismissal_during_the_last_page_read_blocks_both_paths(self):
        self.provider_failure()
        self.other_publications = [
            dict(self.approval_effect, id=1000 + i, commit_id=TAG) for i in range(99)
        ]
        for verify, boundary in product((False, True), (4, 5, 6, 7)):
            tail_reads = []

            def dismiss_during_tail(path, **kwargs):
                response = self.read(path, **kwargs)
                if path == self.review + "&page=2":
                    tail_reads.append(path)
                    if len(tail_reads) == boundary:
                        self.approval["state"] = "DISMISSED"
                return response

            with (
                self.subTest(verify=verify, boundary=boundary),
                patch.dict(self.approval, {}),
                patch.object(policy, "api", dismiss_during_tail),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=verify, inspect=not verify)
            self.assertEqual(len(tail_reads), 7)
            self.assertEqual(
                self.reads[-1][0], f"pulls/7/reviews/{self.approval['id']}"
            )

    def test_final_history_read_cannot_hide_lost_approval(self):
        self.provider_failure()
        for verify in (False, True):
            for obj, change, during, expected_reads in (
                (self.approval, {"state": "DISMISSED"}, 2, 2),
                (self.checks["check_runs"][0], {"conclusion": "failure"}, 2, 2),
                (self.live, {"state": "closed"}, 2, 2),
                (self.approval, {"state": "DISMISSED"}, 3, 3),
                (self.checks["check_runs"][0], {"conclusion": "failure"}, 3, 3),
                (self.live, {"state": "closed"}, 3, 3),
            ):
                calls = []

                def live_read(path, *, repository=REPO, timeout=30):
                    result = self.read(path, repository=repository, timeout=timeout)
                    if path == "actions/runs/20/attempts/1/jobs?per_page=100":
                        calls.append(path)
                        if len(calls) == during:
                            obj.update(change)
                    return result

                with (
                    self.subTest(verify=verify, change=change, during=during),
                    patch.dict(obj, {}),
                    patch.object(policy, "api", live_read),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(len(calls), expected_reads)

    def test_only_authenticated_late_start_excludes_an_unfinished_command(self):
        self.provider_failure()
        other = dict(
            self.rescan,
            id=45,
            status="in_progress",
            conclusion=None,
            run_started_at="2026-12-15T00:04:01Z",
        )
        self.rescans = {"total_count": 2, "workflow_runs": [other, self.rescan]}
        self.other_first = deepcopy(other)
        self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
        self.assertEqual(self.probe(verify=True), "approved")
        self.assertNotIn(
            ("actions/runs/45/attempts/1/jobs?per_page=100", SLUG), self.reads
        )
        for changes in (
            {"run_started_at": None},
            {"run_started_at": self.approval["submitted_at"]},
            {"run_started_at": "2026-12-15T00:03:50Z"},
            {"run_started_at": "2026-12-15T00:05:01Z"},
            {"head_sha": TAG},
            {"run_attempt": 2},
            {"workflow_id": WORKFLOW + 1},
        ):
            for verify in (False, True):
                with (
                    self.subTest(verify=verify, changes=changes),
                    patch.dict(self.other_first, changes),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)

    def test_queued_rescan_is_ordered_by_review_start_and_not_creation(self):
        self.provider_failure()
        self.rescan["created_at"] = "2026-12-14T23:59:00Z"
        self.rescan_jobs["jobs"][1]["started_at"] = self.rescan["created_at"]
        self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
        self.assertEqual(self.probe(verify=True), "approved")
        listings = [p for p, _ in self.reads if f"runs?head_sha={BASE}" in p]
        # Inspector and retry each use discovery plus three closing reads
        # of the same two bounded command-event listings.
        self.assertEqual(len(listings), 2 * 4 * 2)
        self.assertEqual(
            [parse_qs(urlsplit(p).query)["event"][0] for p in listings],
            ["issue_comment", "workflow_dispatch"] * (2 * 4),
        )
        for path in listings:
            query = parse_qs(urlsplit(path).query)
            self.assertEqual(query["per_page"], ["100"])
            self.assertEqual(query.get("branch"), ["master"])
            self.assertEqual(query.get("created"), ["<=2026-12-15T00:04:00+00:00"])
        step = self.rescan_jobs["jobs"][1]["steps"][6]
        for start in (self.rescan["created_at"], TIME):
            with self.subTest(start=start), patch.dict(step, started_at=start):
                for verify in (False, True):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=verify)

    def test_command_discovery_shares_one_budget_across_event_types(self):
        self.provider_failure()
        unrelated = [
            dict(self.rescan, id=1000 + i, event="pull_request") for i in range(100)
        ]
        self.rescans = {"total_count": 101, "workflow_runs": [self.rescan, *unrelated]}
        self.assertEqual(self.probe(verify=True), "approved")
        # Neither filtered response exceeds 100, but the two together do.
        for i, row in enumerate(unrelated):
            row.update(
                event="workflow_dispatch" if i % 2 else "issue_comment",
                updated_at="2026-12-15T00:02:00Z",
            )
        with self.assertRaises(policy.Ineligible):
            self.probe(verify=True)

    def test_all_review_censuses_share_page_and_elapsed_time_limits(self):
        self.provider_failure()
        self.other_publications = [
            dict(self.approval_effect, id=1000 + i, commit_id=TAG) for i in range(100)
        ]
        # Three two-page searches and five tail reads, including the
        # closing read after approval verification, share one page budget.
        with patch.object(policy, "REVIEW_PAGE_LIMIT", 11):
            self.assertEqual(self.probe(verify=True), "approved")
        # A later page can conflict with page one's apparent approval.
        with (
            patch.dict(self.other_publications[-1], id=83),
            self.assertRaisesRegex(policy.Ineligible, "Overlapping App review pages"),
        ):
            self.probe(verify=True)
        with (
            patch.dict(
                self.other_publications[-1],
                commit_id=HEAD,
                state="CHANGES_REQUESTED",
                submitted_at="2026-12-15T00:04:30Z",
            ),
            self.assertRaises(policy.Ineligible),
        ):
            self.probe(verify=True)
        # Page one contains the approval but is full. A census that cannot
        # fetch the final page cannot establish the current verdict.
        for verify in (False, True):
            for limit in range(3, 11):
                with (
                    self.subTest(verify=verify, limit=limit),
                    patch.object(policy, "REVIEW_PAGE_LIMIT", limit),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)

        now, timeouts = [0.0], []

        def delayed(path, *, repository=REPO, **kwargs):
            if path.startswith(self.review):
                timeouts.append(kwargs.get("timeout"))
                now[0] += 2.0
            return self.read(path, repository=repository, **kwargs)

        with (
            patch.object(policy, "REVIEW_READ_SECONDS", 7),
            patch.object(policy, "time") as clock,
            patch.object(policy, "api", delayed),
            self.assertRaises(policy.Ineligible),
        ):
            clock.monotonic.side_effect = lambda: now[0]
            self.probe(verify=True)
        self.assertEqual(timeouts, [7, 5, 3, 1])

    def test_log_deadline_kills_and_reaps_stalled_partial_downloads(self):
        self.provider_failure()
        # The child stalls until stdin closes, with a bounded fallback. Simulate
        # an interval timer firing while the monotonic clock is still one tick
        # short of the nominal deadline, as can happen on a Windows runner.
        for job in (self.rescan_jobs["jobs"][1], self.job):
            with (
                self.subTest(conclusion=job["conclusion"]),
                subprocess.Popen(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        "-c",
                        "import sys,threading,os; threading.Timer(5, os._exit, (2,)).start(); "
                        "sys.stdout.buffer.write(b'!partial'); sys.stdout.flush(); sys.stdin.buffer.read(1)",
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                ) as child,
            ):
                try:
                    self.assertEqual(child.stdout.read(1), b"!")
                    with (
                        patch.object(policy, "LOG_TIMEOUT", 0.1),
                        patch.object(policy, "time") as clock,
                        patch.object(subprocess, "Popen", return_value=child),
                        self.assertRaisesRegex(policy.Ineligible, "timed out"),
                    ):
                        clock.monotonic.return_value = 42.0
                        self.read_outcome(SLUG, job)
                    self.assertIsNotNone(child.returncode)
                    self.assertNotEqual(child.returncode, 0)
                    self.assertTrue(child.stdout.closed)
                finally:
                    if child.poll() is None:
                        child.kill()
                    child.wait()

    def test_numbered_success_step_allows_only_one_exact_runner_finish_line(self):
        self.provider_failure()
        job = self.rescan_jobs["jobs"][1]
        stamp = b"\n2026-12-15T00:04:31.1234567Z "
        finish = stamp + b"##[debug]Finishing: Run ReviewSensei v6 review"
        log = self.rescan_log
        self.rescan_log = log + finish
        self.assertEqual(self.probe(verify=True), "approved")
        self.assertEqual(self.probe(), "eligible")
        with self.assertRaises(policy.Ineligible):
            policy.review_step_outcome(
                self.attempt_archive(finish.lstrip() + b"\n" + log), job
            )
        for trailer in (
            stamp + b"##[debug]Finishing: different step",
            stamp + b"##[debug]Finishing: Run ReviewSensei v6 review extra",
            finish + finish,
            finish + stamp + b"trailing output",
            stamp + b"trailing output" + finish,
            finish.replace(b"00:04:31", b"00:06:00"),
            finish + b"\n" + log,
        ):
            with (
                self.subTest(trailer=trailer[:48]),
                self.assertRaises(policy.Ineligible),
            ):
                policy.review_step_outcome(self.attempt_archive(log + trailer), job)

    def test_whole_job_log_cannot_authenticate_an_upload_boundary(self):
        self.provider_failure()
        job = self.rescan_jobs["jobs"][1]
        job["steps"][8].update(
            status="completed",
            conclusion="success",
            started_at=job["steps"][6]["completed_at"],
        )
        header = (
            b"\n2026-12-15T00:05:00.1234567Z ##[group]Run actions/upload-artifact@"
            + b"a" * 40
        )
        for count in (1, 2):
            with self.subTest(headers=count), self.assertRaises(policy.Ineligible):
                policy.terminal_outcome(self.rescan_log + header * count, job)

    @staticmethod
    def attempt_archive(raw, following=b"", *, index=8, duplicate=False):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
            name = f"review _ v6/{index}_Run ReviewSensei v6 review.txt"
            archive.writestr(name, raw)
            if duplicate:
                archive.writestr(name, raw)
            archive.writestr(
                "review _ v6/10_Upload diagnostics artifact.txt", following
            )
            archive.writestr("0_review _ v6.txt", raw + b"\n" + following)
        return buf.getvalue()

    def test_original_hold_must_come_from_the_numbered_failed_step(self):
        self.provider_failure()
        hold = self.log_bytes
        unrelated = b"2026-12-15T00:00:00.1234567Z unrelated output"
        path = f"repos/{SLUG}/actions/runs/21/attempts/1/logs"

        def download(command, **kwargs):
            data = archive if command[-1] == path else combined
            child = MagicMock()
            child.__enter__.return_value = child
            child.stdout = io.BytesIO(data)
            child.wait.return_value = 0
            return child

        for valid in (False, True):
            failed, adjacent = (hold, unrelated) if valid else (unrelated, hold)
            archive = self.attempt_archive(failed, adjacent)
            combined = failed + b"\n" + adjacent
            with (
                self.subTest(valid=valid),
                patch.object(subprocess, "Popen", side_effect=download) as popen,
            ):
                if valid:
                    self.assertEqual(
                        self.read_outcome(SLUG, self.job)["diagnostic"],
                        "v6_batch_partial:provider_failed",
                    )
                else:
                    with self.assertRaises(policy.Ineligible):
                        self.read_outcome(SLUG, self.job)
                self.assertEqual(popen.call_args.args[0][-1], path)

    def test_only_the_numbered_step_can_supply_the_terminal_receipt(self):
        self.provider_failure()
        job = self.rescan_jobs["jobs"][1]
        job["steps"][8].update(
            status="completed",
            conclusion="success",
            started_at=job["steps"][6]["completed_at"],
        )
        receipt = self.rescan_bytes(self.rescan_outcome, at="00:05:00")
        header = (
            b"2026-12-15T00:05:00.1234567Z ##[group]Run actions/upload-artifact@"
            + b"a" * 40
        )
        self.rescan_log = receipt
        self.post_step_log = header + b"\n" + receipt
        self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
        self.assertEqual(self.probe(verify=True), "approved")
        valid = self.attempt_archive(receipt, self.post_step_log)
        with patch.object(subprocess, "Popen") as popen:
            process = popen.return_value.__enter__.return_value
            process.stdout = io.BytesIO(valid)
            process.wait.return_value = 0
            self.assertEqual(self.read_outcome(SLUG, job), self.rescan_outcome)
            self.assertEqual(
                popen.call_args.args[0][-1],
                f"repos/{SLUG}/actions/runs/41/attempts/1/logs",
            )
        with self.assertWarns(UserWarning):
            duplicate = self.attempt_archive(receipt, duplicate=True)
        for archive in (
            b"",
            b"not a zip",
            valid[:-16],
            duplicate,
            self.attempt_archive(receipt, index=9),
            self.attempt_archive(b"other output", receipt),
            self.attempt_archive(receipt + b"\n" + header, header),
            self.attempt_archive(receipt + b"\nnot timestamped"),
            self.attempt_archive(
                receipt + b"\n2026-12-15T00:05:01.0000000Z later output"
            ),
            self.attempt_archive(receipt + b"\n" + receipt),
        ):
            with self.subTest(size=len(archive)), self.assertRaises(policy.Ineligible):
                policy.review_step_outcome(archive, job)
        for limit in ("MAX_ATTEMPT_ARCHIVE", "MAX_REVIEW_STEP"):
            with patch.object(policy, limit, 32), self.assertRaises(policy.Ineligible):
                policy.review_step_outcome(valid, job)
        for changes in ({"number": False}, {"number": 1}, {"status": "in_progress"}):
            with (
                patch.dict(job["steps"][6], changes),
                self.assertRaises(policy.Ineligible),
            ):
                policy.review_step_outcome(valid, job)
        with (
            patch.dict(job["steps"][8], number=8),
            self.assertRaises(policy.Ineligible),
        ):
            policy.review_step_outcome(valid, job)

    def test_late_upload_failure_cannot_hide_an_overlapping_publication(self):
        self.provider_failure()
        other = dict(self.rescan, id=45)
        self.rescans = {"total_count": 2, "workflow_runs": [self.rescan, other]}
        job = self.other_jobs["jobs"][1]
        review, upload = job["steps"][6], job["steps"][8]
        self.assertEqual(review["conclusion"], "success")
        for conclusion in ("failure", "cancelled", "timed_out"):
            other["conclusion"] = job["conclusion"] = upload["conclusion"] = conclusion
            for verify in (False, True):
                with (
                    self.subTest(conclusion=conclusion, verify=verify),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
            with patch.dict(review, completed_at="2026-12-15T00:03:59Z"):
                self.assertEqual(self.probe(verify=True), "approved")

    def test_successful_rerun_cannot_identify_the_approving_rescan(self):
        self.provider_failure()
        other = dict(
            self.rescan, id=45, run_attempt=2, run_started_at="2026-12-15T00:04:30Z"
        )
        self.command_retries["actions/runs/45/attempts/2"] = deepcopy(other)
        self.rescans = {"total_count": 2, "workflow_runs": [other, self.rescan]}
        # The query reports the last attempt's success. Its failed first
        # attempt cannot be the successful first-attempt publication.
        self.other_first = dict(self.rescan, id=45, run_attempt=1, conclusion="failure")
        self.other_jobs["jobs"][1]["conclusion"] = "failure"
        self.other_jobs["jobs"][1]["steps"][6].update(
            conclusion="failure", completed_at="2026-12-15T00:03:59Z"
        )
        self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
        self.assertEqual(self.probe(verify=True), "approved")
        self.assertIn(("actions/runs/45/attempts/1", SLUG), self.reads)
        self.assertIn(
            ("actions/runs/45/attempts/1/jobs?per_page=100", SLUG), self.reads
        )
        for attempt in (None, 0, True, "2", 1):
            with self.subTest(attempt=attempt), patch.dict(other, run_attempt=attempt):
                for verify in (False, True):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=verify)

    def test_successful_first_rescan_survives_later_attempts(self):
        self.provider_failure()
        for status, latest in (
            ("completed", "failure"),
            ("completed", "success"),
            ("in_progress", None),
        ):
            rerun = dict(
                self.rescan,
                run_attempt=2,
                status=status,
                conclusion=latest,
                run_started_at="2026-12-15T00:06:00Z",
                updated_at="2026-12-15T00:07:00Z",
            )
            self.command_retries["actions/runs/41/attempts/2"] = deepcopy(rerun)
            self.rescans = {"total_count": 1, "workflow_runs": [rerun]}
            with self.subTest(latest=latest):
                self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
                self.assertEqual(self.probe(verify=True), "approved")
        queries = [
            parse_qs(urlsplit(p).query)
            for p, _ in self.reads
            if f"runs?head_sha={BASE}" in p
        ]
        self.assertTrue(queries)
        self.assertTrue(all("status" not in query for query in queries))
        self.assertIn(("actions/runs/41/attempts/1", SLUG), self.reads)
        self.assertNotIn(("actions/runs/41", SLUG), self.reads)
        for changes in (
            {"run_attempt": 2},
            {"head_sha": TAG},
            {"conclusion": "failure"},
            {"status": "in_progress"},
        ):
            with self.subTest(changes=changes), patch.dict(self.rescan, changes):
                for verify in (False, True):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=verify)

    def test_only_attempt_one_may_publish_at_the_approval_instant(self):
        self.provider_failure()
        # Another command finished before approval and was then retried twice.
        # The workflow listing only shows attempt three, which started later.
        earlier = "2026-12-15T00:03:00Z"
        self.other_first = dict(self.rescan, id=45, updated_at=earlier)
        latest = dict(
            self.rescan,
            id=45,
            run_attempt=3,
            run_started_at="2026-12-15T00:06:00Z",
            updated_at="2026-12-15T00:07:00Z",
        )
        second = dict(self.rescan, id=45, run_attempt=2, run_started_at=earlier)
        self.rescans = {"total_count": 2, "workflow_runs": [latest, self.rescan]}
        jobs = deepcopy(self.other_jobs)
        for job in jobs["jobs"]:
            job.update(run_attempt=2, started_at=earlier)
        step = jobs["jobs"][1]["steps"][6]
        step.update(started_at=earlier)
        self.command_retries.update(
            {
                "actions/runs/45/attempts/2": second,
                "actions/runs/45/attempts/2/jobs?per_page=100": jobs,
                "actions/runs/45/attempts/3": deepcopy(latest),
            }
        )
        for verify in (False, True):
            for change in (
                {},
                {"run_started_at": None},
                {"run_attempt": 1},
                {"head_sha": TAG},
            ):
                with (
                    self.subTest(verify=verify, change=change),
                    patch.dict(second, change),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
            with patch.dict(step, completed_at="2026-12-15T00:03:59Z"):
                # Only the cleanup overlaps. Do not charge an archive for it.
                self.log.reset_mock()
                self.probe(verify=verify, inspect=not verify)
                self.assertEqual(
                    [c.args[1]["run_id"] for c in self.log.call_args_list], [21, 41]
                )
                self.assertIn(("actions/runs/45/attempts/3", SLUG), self.reads)

    def test_matching_receipt_disambiguates_overlapping_pr_commands(self):
        self.provider_failure()
        other = dict(self.rescan, id=45)
        self.rescans = {"total_count": 2, "workflow_runs": [other, self.rescan]}
        ref = self.other_result["consumer_command_scope"]
        ref.update(pr=8, head=TAG)
        self.other_result.update(
            slot_key=SLOT.removesuffix(":7") + ":8",
            approval_review_id=93,
            github_effect_id=92,
            check_run_id=72,
        )
        self.add_intent(self.other_result)
        for order in ([other, self.rescan], [self.rescan, other]):
            with (
                self.subTest(first=order[0]["id"]),
                patch.dict(self.rescans, workflow_runs=order),
            ):
                self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
                self.assertEqual(self.probe(verify=True), "approved")
        # Keep scope, intent and slot consistent. A bad identity must fail
        # independently of the mismatch controls below.
        for changes in (
            {"pr": True},
            {"pr": "8"},
            {"run_id": 41},
            {"repository_id": RID + 1},
            {"attempt": 2},
        ):
            with self.subTest(mirrored=changes), patch.dict(self.other_result, {}):
                invalid = dict(ref, **changes)
                self.other_result.update(
                    consumer_command_scope=invalid,
                    slot_key=SLOT.rsplit(":", 1)[0] + f":{int(invalid['pr'])}",
                )
                self.add_intent(self.other_result)
                for verify in (False, True):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=verify)
        for obj, changes in (
            (ref, {"run_id": 41}),
            (ref, {"pr": True}),
            (ref, {"repository_id": RID + 1}),
            (ref, {"base": TAG}),
            (ref, {"attempt": 2}),
            (ref, {"original_run": 21}),
            (self.other_result, {"consumer_rescan_binding": None}),
            (self.other_result, {"slot_key": SLOT}),
            (self.other_result, {"approval_review_id": 83}),
            (self.other_result, {"check_run_id": 71}),
            (self.other_result, {"check_run_id": "72"}),
            (self.other_result, {"github_effect_id": 82}),
            (self.other_result, {"published_review_verdict": False}),
            (self.other_result, {"diagnostic": "unconfirmed"}),
            (self.other_result, {"receipt_record_id": ""}),
            (self.other_result, {"lease_released": False}),
            (other, {"head_branch": "different"}),
        ):
            with self.subTest(changes=changes), patch.dict(obj, changes):
                for verify in (False, True):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=verify)

    def test_previous_head_only_excludes_a_settled_distinct_publication(self):
        self.provider_failure()
        older = dict(self.rescan, id=45)
        self.rescans = {"total_count": 2, "workflow_runs": [older, self.rescan]}
        scope = dict(policy.attestation(RID, 7, TAG, BASE, 45), event=older["event"])
        self.other_result.pop("consumer_rescan_intent")
        self.other_result.update(
            consumer_command_scope=scope,
            approval_review_id=93,
            github_effect_id=92,
            check_run_id=72,
        )
        for recovery in (False, True):
            if recovery:
                self.add_intent(self.other_result)
            with self.subTest(recovery=recovery):
                self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
                self.assertEqual(self.probe(verify=True), "approved")
            for obj, changes in (
                (scope, {"head": HEAD}),
                (scope, {"head": "bad"}),
                (scope, {"base": TAG}),
                (self.other_result, {"slot_key": "wrong"}),
                (self.other_result, {"lease_released": False}),
                (self.other_result, {"approval_review_id": 83}),
                (self.other_result, {"github_effect_id": 82}),
                (self.other_result, {"check_run_id": 71}),
            ):
                with (
                    self.subTest(recovery=recovery, changes=changes),
                    patch.dict(obj, changes),
                ):
                    for verify in (False, True):
                        with self.assertRaises(policy.Ineligible):
                            self.probe(verify=verify)
        # Even a settled older approval cannot authorize the current retry.
        self.rescans = {"total_count": 1, "workflow_runs": [older]}
        for verify in (False, True):
            with self.assertRaisesRegex(
                policy.Ineligible, "No unique successful rescan"
            ):
                self.probe(verify=verify)

    def test_prior_approval_needs_both_live_ids_and_strict_receipt_order(self):
        self.provider_failure()
        self.rescan_outcome.update(generation=3, lease_epoch=3)
        self.save_rescan()
        self.rescans = {
            "total_count": 2,
            "workflow_runs": [self.rescan, dict(self.rescan, id=45)],
        }
        prior = self.other_result
        prior.update(
            receipt_record_id="receipt:prior",
            github_effect_id=80,
            approval_review_id=81,
            consumer_command_scope=dict(
                policy.attestation(RID, 7, HEAD, BASE, 45), event="issue_comment"
            ),
        )
        effect = dict(self.approval_effect, id=80, submitted_at="2026-12-15T00:02:40Z")
        approved = dict(self.approval, id=81, submitted_at="2026-12-15T00:03:00Z")
        self.other_publications = [effect, approved]
        prior.pop("consumer_rescan_intent")
        for verify, bound in product((False, True), repeat=2):
            with self.subTest(verify=verify, bound=bound), patch.dict(prior, {}):
                if bound:
                    self.add_intent(prior)
                self.assertEqual(
                    self.probe(verify=verify), "approved" if verify else "eligible"
                )
                for record, edit in (
                    (prior, {"approval_review_id": 83}),
                    (prior, {"check_run_id": 72}),
                    (prior, {"generation": 3}),
                    (prior, {"lease_epoch": 3}),
                    (prior, {"receipt_record_id": "receipt:2"}),
                    (approved, {"state": "DISMISSED"}),
                    (approved, {"user": USER}),
                    (approved, {"commit_id": TAG}),
                    (approved, {"submitted_at": "2026-12-15T00:03:59Z"}),
                    (effect, {"submitted_at": "2026-12-15T00:03:10Z"}),
                    (effect, {"id": 90}),
                    (
                        self.rescans,
                        {"total_count": 1, "workflow_runs": [dict(self.rescan, id=45)]},
                    ),
                ):
                    with self.subTest(edit=edit), patch.dict(record, edit):
                        with self.assertRaises(policy.Ineligible):
                            self.probe(verify=verify, inspect=not verify)

        self.other_publications.extend(
            dict(self.approval_effect, id=1200 + i, commit_id=TAG) for i in range(98)
        )
        for verify in (False, True):

            def dismiss_prior(path, **kwargs):
                row = self.read(path, **kwargs)
                if path == "pulls/7/reviews/83":
                    approved["state"] = "DISMISSED"
                return row

            with patch.dict(approved, {}), patch.object(policy, "api", dismiss_prior):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(approved["state"], "DISMISSED")
                self.assertEqual(self.approval["state"], "APPROVED")

    def test_selected_approval_on_an_earlier_page_can_change_during_witness_read(self):
        self.provider_failure()
        self.other_publications = [
            dict(self.approval_effect, id=1200 + i, commit_id=TAG) for i in range(100)
        ]
        for verify in (False, True):
            order = []

            def dismiss_selected(path, **kwargs):
                row = deepcopy(self.read(path, **kwargs))
                if path in ("pulls/7/reviews/82", "pulls/7/reviews/83"):
                    order.append(row["id"])
                    if order == [82, 83, 82]:
                        self.approval["state"] = "DISMISSED"
                return row

            with (
                patch.dict(self.approval, {}),
                patch.object(policy, "api", dismiss_selected),
            ):
                with self.assertRaisesRegex(
                    policy.Ineligible, "App publication changed"
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(order, [82, 83, 82, 83])

    def test_deferred_approval_dismissed_after_lookup_off_the_last_page(self):
        # Deferred verdicts need no separate command witnesses here.
        self.other_publications = [
            dict(self.approval, id=1200 + i, commit_id=TAG) for i in range(100)
        ]
        for verify in (False, True):
            lookups = []

            def dismiss_after_lookup(path, **kwargs):
                row = deepcopy(self.read(path, **kwargs))
                if path == f"pulls/7/reviews/{self.approval['id']}":
                    lookups.append(row["state"])
                    self.approval["state"] = "DISMISSED"
                return row

            with (
                self.subTest(verify=verify),
                patch.dict(self.approval, {}),
                patch.object(policy, "api", dismiss_after_lookup),
                self.assertRaisesRegex(policy.Ineligible, "App publication changed"),
            ):
                self.probe(verify=verify, inspect=not verify)
            self.assertEqual(lookups, ["APPROVED", "DISMISSED"])

    def test_rescan_needs_its_publication_marker_from_the_first_read(self):
        self.provider_failure()
        for verify, body in product(
            (False, True),
            (
                None,
                "ordinary comment",
                effect_tag("rescan", "a" * 64) + " edited",
                effect_tag("other", "a" * 64),
                effect_tag("rescan", "b" * 64),
            ),
        ):
            with (
                self.subTest(verify=verify, body=body),
                patch.dict(self.approval_effect, body=body),
                self.assertRaisesRegex(policy.Ineligible, "publication receipt"),
            ):
                self.probe(verify=verify, inspect=not verify)

    def test_publication_recheck_binds_the_operation_and_payload_marker(self):
        self.provider_failure()
        self.other_publications = [
            dict(self.approval_effect, id=1200 + i, commit_id=TAG) for i in range(100)
        ]
        original = effect_tag("rescan", "a" * 64)
        for verify, replacement in product(
            (False, True),
            (effect_tag("other", "a" * 64), effect_tag("rescan", "b" * 64)),
        ):
            changed = []

            def replace_marker(path, **kwargs):
                row = deepcopy(self.read(path, **kwargs))
                if path == "pulls/7/reviews/83" and not changed:
                    self.approval_effect["body"] = replacement
                    changed.append(True)
                return row

            with (
                self.subTest(verify=verify, replacement=replacement),
                patch.dict(self.approval_effect, body=original),
                patch.object(policy, "api", replace_marker),
            ):
                with self.assertRaisesRegex(
                    policy.Ineligible, "App publication changed"
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertTrue(changed)

    def test_retry_binds_the_live_attempt_and_actor_through_closing_reads(self):
        for change in (
            "listed_attempt",
            "current_attempt",
            "actor_id",
            "actor_login",
            "actor_type",
        ):
            injected = []
            selected = False

            def mutate(path, **kwargs):
                nonlocal selected
                row = self.read(path, **kwargs)
                if (
                    selected
                    and change == "listed_attempt"
                    and "runs?event=pull_request" in path
                ):
                    row = deepcopy(row)
                    next(r for r in row["workflow_runs"] if r["id"] == 21)[
                        "run_attempt"
                    ] = 3
                    injected.append(change)
                if path == "pulls/7/reviews/83":
                    selected = True
                    if change == "current_attempt":
                        self.current["run_attempt"] = 3
                        injected.append(change)
                    elif change.startswith("actor_"):
                        field = change.removeprefix("actor_")
                        self.current["triggering_actor"] = dict(
                            USER, **{field: 987 if field == "id" else "Bot"}
                        )
                        injected.append(change)
                return row

            with (
                self.subTest(change=change),
                patch.dict(self.current, {}),
                patch.object(policy, "api", mutate),
            ):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=True)
                self.assertEqual(injected, [change])

    def test_dismissed_tied_request_on_an_earlier_page_cannot_order_receipts(self):
        self.provider_failure()
        self.rescan_outcome.update(generation=3, lease_epoch=3)
        self.save_rescan()
        self.rescans = {
            "total_count": 2,
            "workflow_runs": [self.rescan, dict(self.rescan, id=45)],
        }
        prior = self.other_result
        del prior["consumer_rescan_intent"], prior["approval_review_id"]
        prior.update(
            consumer_command_scope=dict(
                policy.attestation(RID, 7, HEAD, BASE, 45), event="issue_comment"
            ),
            check_conclusion="failure",
            published_review_verdict=1,
            github_effect_id=92,
            receipt_record_id="receipt:prior",
        )
        self.approval_effect["submitted_at"] = self.approval["submitted_at"]
        change = dict(
            self.approval,
            id=92,
            state="CHANGES_REQUESTED",
            body=effect_tag("rescan", "a" * 64),
        )
        self.other_publications = [change] + [
            dict(self.approval_effect, id=1000 + i, commit_id=TAG) for i in range(98)
        ]
        for verify in (False, True):
            self.assertEqual(
                self.probe(verify=verify), "approved" if verify else "eligible"
            )
            tails = []

            def withdraw(path, **kwargs):
                rows = self.read(path, **kwargs)
                if path == self.review + "&page=2":
                    tails.append(path)
                    if len(tails) == 6:
                        change["state"] = "DISMISSED"
                return rows

            with patch.dict(change, {}), patch.object(policy, "api", withdraw):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(len(tails), 6)

            def withdraw_at_approval(path, **kwargs):
                response = self.read(path, **kwargs)
                if path == "pulls/7/reviews/83":
                    change["state"] = "DISMISSED"
                return response

            with (
                patch.dict(change, {}),
                patch.object(policy, "api", withdraw_at_approval),
            ):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(change["state"], "DISMISSED")
                self.assertEqual(self.approval["state"], "APPROVED")

    def test_same_revision_requires_a_distinct_prior_nonapproving_publication(self):
        self.provider_failure()
        other = dict(self.rescan, id=45)
        self.rescans = {"total_count": 2, "workflow_runs": [other, self.rescan]}
        self.rescan_outcome.update(generation=3, lease_epoch=3)
        self.save_rescan()
        scope = dict(policy.attestation(RID, 7, HEAD, BASE, 45), event=other["event"])
        prior = self.other_result
        del prior["consumer_rescan_intent"], prior["approval_review_id"]
        prior.update(
            consumer_command_scope=scope,
            check_conclusion="neutral",
            github_effect_id=92,
            receipt_record_id="receipt:prior",
            consumer_marker_sha256=hashlib.sha256(
                effect_tag("earlier", "b" * 64).encode()
            ).hexdigest(),
        )
        publication = dict(
            self.approval_effect,
            id=92,
            submitted_at="2026-12-15T00:03:15Z",
            body=effect_tag("earlier", "b" * 64),
        )
        self.other_publications = [publication]
        # A change request in the same second is safe only when its own
        # receipt proves that it came from an earlier generation and lease.
        with (
            patch.dict(prior, check_conclusion="failure", published_review_verdict=1),
            patch.dict(
                publication,
                state="CHANGES_REQUESTED",
                submitted_at=self.approval["submitted_at"],
            ),
            patch.dict(
                self.approval_effect,
                submitted_at=self.approval["submitted_at"],
                body=effect_tag("rescan", "a" * 64),
            ),
        ):
            for verify in (False, True):
                # Its review ID is larger than the approval ID. That cannot
                # establish event order in either direction.
                with self.subTest(verify=verify, earlier=True):
                    self.assertEqual(
                        self.probe(verify=verify), "approved" if verify else "eligible"
                    )
                for obj, edit in (
                    (prior, {"generation": 3}),
                    (prior, {"lease_epoch": 3}),
                    (prior, {"github_effect_id": 93}),
                    (prior, {"consumer_marker_sha256": None}),
                    (publication, {"body": effect_tag("earlier", "c" * 64)}),
                    (self.approval_effect, {"submitted_at": "2026-12-15T00:03:59Z"}),
                    (publication, {"state": "DISMISSED"}),
                    (publication, {"submitted_at": "2026-12-15T00:04:01Z"}),
                    (self.rescans, {"total_count": 1, "workflow_runs": [self.rescan]}),
                ):
                    with (
                        self.subTest(verify=verify, edit=edit),
                        patch.dict(obj, edit),
                        self.assertRaises(policy.Ineligible),
                    ):
                        self.probe(verify=verify)
        # The same head legitimately reuses check 71, even when the two
        # publications land in one second or arrive in reverse list order.
        for check, verdict, state in (
            ("neutral", 0, "COMMENTED"),
            ("success", 0, "COMMENTED"),
            ("failure", 1, "CHANGES_REQUESTED"),
        ):
            with (
                self.subTest(check=check),
                patch.dict(
                    prior, check_conclusion=check, published_review_verdict=verdict
                ),
                patch.dict(publication, state=state),
            ):
                self.rescans["workflow_runs"].reverse()
                self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
                self.assertEqual(self.probe(verify=True), "approved")
        with (
            patch.dict(
                publication,
                submitted_at=self.approval["submitted_at"],
            ),
            patch.dict(
                self.approval_effect,
                submitted_at=self.approval["submitted_at"],
                body=effect_tag("rescan", "a" * 64),
            ),
        ):
            self.assertEqual(self.probe(verify=True), "approved")
        for obj, changes in (
            (scope, {"run_id": 41}),
            (scope, {"base": TAG}),
            (prior, {"check_run_id": 72}),
            (prior, {"approval_review_id": None}),
            (prior, {"approval_review_id": 83}),
            (prior, {"slot_key": "wrong"}),
            (prior, {"consumer_rescan_binding": None}),
            (prior, {"github_effect_id": 82}),
            (prior, {"github_effect_id": 83}),
            (prior, {"receipt_record_id": "receipt:2"}),
            (prior, {"consumer_marker_sha256": None}),
            (publication, {"body": effect_tag("substituted", "b" * 64)}),
            # A failed check and a COMMENTED review cannot establish the
            # signed runner's confirmed blocking verdict.
            (prior, {"published_review_verdict": 1, "check_conclusion": "failure"}),
            (prior, {"generation": 3}),
            (prior, {"lease_epoch": 4}),
            (prior, {"lease_released": False}),
            (prior, {"diagnostic": "unknown"}),
            (publication, {"id": 99}),
            (publication, {"state": "CHANGES_REQUESTED"}),
            (publication, {"submitted_at": TIME}),
            (publication, {"submitted_at": "2026-12-15T00:03:59Z"}),
            (self.rescans, {"workflow_runs": [other], "total_count": 1}),
        ):
            for verify in (False, True):
                with (
                    self.subTest(changes=changes, verify=verify),
                    patch.dict(obj, changes),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify)

    def test_one_request_limit_covers_every_search_archive_and_closing_read(self):
        self.provider_failure()
        for verify in (False, True):
            self.reads.clear()
            self.log.reset_mock()
            self.probe(verify=verify, inspect=not verify)
            self.assertEqual(self.log.call_count, 2)
            # Each log endpoint returns a redirect to the download.
            cost = len(self.reads) + 2 * self.log.call_count
            for limit in (1, cost // 2, cost - 1, cost):
                with self.subTest(verify=verify, limit=limit):
                    self.reads.clear()
                    self.log.reset_mock()
                    if limit == cost:
                        self.probe(
                            verify=verify, inspect=not verify, request_limit=limit
                        )
                    else:
                        with self.assertRaisesRegex(policy.Ineligible, "request limit"):
                            self.probe(
                                verify=verify, inspect=not verify, request_limit=limit
                            )
                    self.assertLessEqual(
                        len(self.reads) + 2 * self.log.call_count, limit
                    )
        for bad in (True, 0, -1, None, 5.5):
            self.reads.clear()
            with self.subTest(bad=bad), self.assertRaises(policy.Ineligible):
                self.probe(verify=True, request_limit=bad)
            self.assertFalse(self.reads)

    def test_installed_metadata_uses_one_get_and_refuses_redirects(self):
        sent = []

        def connect(connection):
            sock = connection.sock = MagicMock()
            sock.sendall.side_effect = lambda data: sent.append((connection.host, data))
            sock.makefile.return_value = io.BytesIO(response)

        def download(command, **kwargs):
            self.assertEqual(
                command[:5], [sys.executable, "-I", "-B", policy.__file__, "--metadata"]
            )
            self.assertEqual(command[-1], f"repos/{SLUG}")
            sink = io.BytesIO()
            code = 0
            try:
                with patch.dict(os.environ, kwargs["env"], clear=True):
                    policy.download_metadata(command[-1], sink)
            except policy.Ineligible:
                code = 1
            if response.endswith(b"\r\n\r\n{}"):
                # Valid JSON is still a partial response when the child rejects
                # the declared length. The parent must check the exit code.
                self.assertEqual(sink.getvalue(), b"{}")
                self.assertEqual(code, 1)
            child = MagicMock()
            child.__enter__.return_value = child
            child.stdout = io.BytesIO(sink.getvalue())
            child.wait.return_value = code
            return child

        for response, ok in (
            (
                b"HTTP/1.1 301 Moved\r\nLocation: https://api.github.com/repos/other/name\r\n\r\n",
                False,
            ),
            (b"HTTP/1.1 503 Busy\r\n\r\n", False),
            (b'HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{"id":1} ', False),
            (b'HTTP/1.1 200 OK\r\n\r\n{"id":1} ', False),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n{}", False),
            (
                b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n{"id":1}\r\n1\r\n \r\n0\r\n\r\n',
                False,
            ),
            (b'HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n{"id":1}', True),
        ):
            sent.clear()
            requests = policy.RecoveryRequests(1)
            with (
                self.subTest(status=response[:12]),
                patch.dict(os.environ, GITHUB_TOKEN="fixture-only"),
                patch.object(policy, "api", self.live_api),
                patch.object(policy, "MAX_METADATA_BYTES", 8),
                patch.object(policy, "CHUNK_BYTES", 4),
                patch.object(subprocess, "Popen", side_effect=download),
                patch.object(http.client.HTTPSConnection, "connect", connect),
            ):
                if ok:
                    self.assertEqual(requests.read("", repository=SLUG), {"id": 1})
                else:
                    with self.assertRaisesRegex(
                        policy.Ineligible, "Metadata could not be read"
                    ):
                        requests.read("", repository=SLUG)
                with self.assertRaisesRegex(policy.Ineligible, "request limit"):
                    requests.read("", repository=SLUG)
                self.assertEqual(requests.spent, 1)
                self.assertEqual([host for host, _ in sent], ["api.github.com"])
                self.assertTrue(
                    sent[0][1].startswith(f"GET /repos/{SLUG} HTTP/1.1".encode())
                )

    def test_inspection_without_a_bounded_transport_stops_before_dispatch(self):
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(subprocess, "Popen") as child,
        ):
            with self.assertRaisesRegex(policy.Ineligible, "bounded"):
                self.live_api("", repository=SLUG)
            with self.assertRaisesRegex(policy.Ineligible, "bounded"):
                self.read_outcome(SLUG, self.job)
            child.assert_not_called()

    def test_metadata_pipe_is_bounded_before_decoding_in_both_modes(self):
        for env in ({"GH_TOKEN": WORKFLOW_FIXTURE}, {"GITHUB_TOKEN": WORKFLOW_FIXTURE}):
            child = MagicMock()
            child.__enter__.return_value = child
            child.stdout.read.side_effect = io.BytesIO(b'{"id":1}' + b" " * 50).read
            child.poll.return_value = None
            with (
                self.subTest(installed=bool(env)),
                patch.dict(os.environ, env, clear=True),
                patch.object(policy, "MAX_METADATA_BYTES", 8),
                patch.object(subprocess, "Popen", return_value=child) as start,
                patch.object(
                    policy.json, "loads", side_effect=AssertionError("oversized JSON")
                ),
                self.assertRaisesRegex(policy.Ineligible, "size limit"),
            ):
                self.live_api("", repository=SLUG)
            self.assertEqual(start.call_args.args[0][0], sys.executable)
            child.stdout.read.assert_called_once_with(9)
            child.kill.assert_called_once()
            child.wait.assert_called_once()

    def test_archive_transport_cannot_spend_a_third_request_on_retry(self):
        self.provider_failure()
        operation = WorkflowOperation(HEAD, "review", lambda: None, base_sha=BASE)
        config = self.t / ".reviewsensei.yml"
        sent, connections = [], []
        location = b"https://logs.blob.core.windows.net/run/archive?fixture=only"
        redirect = b"HTTP/1.1 302 Found\r\nLocation: " + location + b"\r\n\r\n"

        def connect(connection):
            # Count even a connection whose response fixture is exhausted.
            connections.append(connection.host)
            sock = connection.sock = MagicMock()
            sock.sendall.side_effect = lambda data: sent.append((connection.host, data))
            sock.makefile.return_value = io.BytesIO(responses.pop(0))

        def download(command, **kwargs):
            self.assertEqual(command[:4], [sys.executable, "-I", "-B", policy.__file__])
            self.assertEqual(
                command[-1], f"repos/{SLUG}/actions/runs/21/attempts/1/logs"
            )
            child = MagicMock()
            child.__enter__.return_value = child
            child.stdout = io.BytesIO()
            with patch.dict(os.environ, kwargs["env"], clear=True):
                try:
                    policy.download_log(command[-1], child.stdout)
                except policy.Ineligible:
                    child.wait.return_value = 1
                else:
                    child.wait.return_value = 0
            child.stdout.seek(0)
            return child

        # Find the exact share required to reach the first archive.
        before = []

        def stop(*_):
            before.append(len(self.reads))
            raise policy.Ineligible("boundary")

        with (
            patch.object(policy, "read_job_outcome", stop),
            self.assertRaisesRegex(ReviewInputError, "boundary"),
        ):
            self.cli("pull_request", operation)
        reserved = 2 * runner.EVENT_READ_ATTEMPTS + before[0]
        for extra, response in (
            (1, redirect),
            (2, redirect),
            (2, b"HTTP/1.1 503 Busy\r\n\r\n"),
        ):
            responses = [redirect, response]
            sent.clear()
            connections.clear()
            self.reads.clear()
            config.write_text(f"schema: 1\napi_request_limit: {reserved + extra}\n")
            with (
                self.subTest(extra=extra, response=response[:12]),
                patch.object(policy, "read_job_outcome", self.read_outcome),
                patch.object(subprocess, "Popen", side_effect=download),
                patch.object(http.client.HTTPSConnection, "connect", connect),
                patch.object(
                    runner, "run_v6_pilot", side_effect=AssertionError("model")
                ),
                patch.object(
                    runner, "V6CoordinatorClient", side_effect=AssertionError("lease")
                ),
                self.assertRaises(ReviewInputError),
            ):
                self.cli("pull_request", operation)
            self.assertEqual(len(self.reads), before[0])
            self.assertEqual(
                connections,
                [] if extra == 1 else ["api.github.com", "logs.blob.core.windows.net"],
            )
            if extra == 1:
                self.assertEqual(sent, [])
                continue
            self.assertEqual(
                [host for host, _ in sent],
                ["api.github.com", "logs.blob.core.windows.net"],
            )
            self.assertIn(
                b"Authorization: Bearer " + WORKFLOW_FIXTURE.encode(), sent[0][1]
            )
            self.assertNotIn(b"Authorization:", sent[1][1])
            self.assertTrue(
                sent[1][1].startswith(b"GET /run/archive?fixture=only HTTP/1.1")
            )
            self.assertFalse((self.t / "cli.json").exists())

        # A successful pair returns exactly the archived review step. The
        # same path rejects an incomplete stream or an unrelated destination.
        archive = self.attempt_archive(self.log_bytes)
        body = (
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(archive)}\r\n\r\n".encode()
            + archive
        )
        with (
            patch.dict(os.environ, GITHUB_TOKEN="fixture-only"),
            patch.object(subprocess, "Popen", side_effect=download),
            patch.object(http.client.HTTPSConnection, "connect", connect),
        ):
            for first, second, count in (
                (redirect, body, 2),
                (redirect, body[:-1], 2),
                (redirect.replace(b".windows.net/", b".windows.net.invalid/"), body, 1),
            ):
                responses = [first, second]
                sent.clear()
                connections.clear()
                if first == redirect and second == body:
                    self.assertEqual(
                        self.read_outcome(SLUG, self.job), self.original_outcome
                    )
                else:
                    with self.assertRaises(policy.Ineligible):
                        self.read_outcome(SLUG, self.job)
                self.assertEqual(len(sent), count)
                self.assertEqual(len(connections), count)

    def test_original_job_discovery_does_not_charge_archive_time(self):
        self.provider_failure()
        other = dict(self.rescan, id=45)
        self.rescans = {"total_count": 2, "workflow_runs": [other, self.rescan]}
        del self.other_result["consumer_rescan_intent"]
        self.other_result.update(
            slot_key=SLOT.removesuffix(":7") + ":8",
            approval_review_id=93,
            github_effect_id=92,
            check_run_id=72,
            consumer_command_scope=dict(
                policy.attestation(RID, 8, TAG, BASE, 45), event=other["event"]
            ),
        )
        for verify in (False, True):
            events = []
            now = [0.0]

            def read(path, **kwargs):
                if (
                    path.startswith(
                        f"actions/workflows/{WORKFLOW}/runs?head_sha={BASE}&"
                    )
                    and "event=issue_comment" in path
                ):
                    now[0] += 11
                if path == "actions/jobs/32":
                    events.append(("job", now[0]))
                return self.read(path, **kwargs)

            def archive(repo, job):
                if job["run_id"] != 21:
                    events.append(("archive", now[0]))
                    now[0] += 25
                return self.recorded_outcome(repo, job)

            with (
                self.subTest(verify=verify),
                patch.object(policy, "api", read),
                patch.object(policy, "time") as clock,
                patch.object(policy, "read_job_outcome", archive),
            ):
                clock.monotonic.side_effect = lambda: now[0]
                self.probe(verify=verify, inspect=not verify)
                self.assertEqual(
                    events, [("job", 11), ("archive", 11), ("archive", 36)]
                )
                # Discovery and the two archive downloads still end at 61.
                # Three closing inventories each charge the same 11 seconds.
                self.assertEqual(now[0], 61 + 3 * 11)

    def test_command_scope_excludes_only_a_distinct_settled_publication(self):
        self.provider_failure()
        other = dict(self.rescan, id=45, event="workflow_dispatch")
        self.rescans = {"total_count": 2, "workflow_runs": [other, self.rescan]}
        scope = dict(policy.attestation(RID, 8, TAG, BASE, 45), event=other["event"])
        del self.other_result["consumer_rescan_intent"]
        self.other_result.update(
            slot_key=SLOT.removesuffix(":7") + ":8",
            approval_review_id=93,
            github_effect_id=92,
            check_run_id=72,
            consumer_command_scope=scope,
        )
        for verdict, check, native in (
            (0, "success", 93),
            (0, "neutral", None),
            (1, "failure", None),
        ):
            with (
                self.subTest(check=check),
                patch.dict(
                    self.other_result,
                    published_review_verdict=verdict,
                    check_conclusion=check,
                ),
            ):
                if native is None:
                    self.other_result.pop("approval_review_id")
                self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
                self.assertEqual(self.probe(verify=True), "approved")
        for obj, changes in (
            (scope, {"repository_id": RID + 1}),
            (scope, {"event": "issue_comment"}),
            (scope, {"pr": 7}),
            (scope, {"attempt": True}),
            (scope, {"head": "bad"}),
            (scope, {"base": "invalid"}),
            (scope, {"run_id": 41}),
            (self.other_result, {"consumer_rescan_binding": None}),
            (
                self.other_result,
                {
                    "consumer_rescan_intent": self.rescan_outcome[
                        "consumer_rescan_intent"
                    ]
                },
            ),
            (self.other_result, {"slot_key": SLOT}),
            (self.other_result, {"check_run_id": 71}),
            (self.other_result, {"github_effect_id": 82}),
            (self.other_result, {"approval_review_id": 83}),
            (self.other_result, {"coordinator_state": "RECONCILING"}),
            (self.other_result, {"lease_released": False}),
        ):
            with self.subTest(changes=changes), patch.dict(obj, changes):
                for verify in (False, True):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=verify)
        self.rescans = {"total_count": 1, "workflow_runs": [self.rescan]}
        self.rescan_outcome["consumer_command_scope"] = scope
        self.save_rescan()
        for verify in (False, True):
            with self.assertRaises(policy.Ineligible):
                self.probe(verify=verify)
        self.rescan_outcome["consumer_command_scope"] = dict(
            policy.attestation(RID, 7, HEAD, BASE, 41), event="issue_comment"
        )
        del self.rescan_outcome["consumer_rescan_intent"]
        self.save_rescan()
        for verify in (False, True):
            with self.assertRaises(policy.Ineligible):
                self.probe(verify=verify)

    def test_other_command_can_be_for_a_stacked_pr_on_a_different_base(self):
        self.provider_failure()
        other = dict(self.rescan, id=45)
        self.rescans = {"total_count": 2, "workflow_runs": [self.rescan, other]}
        scope = dict(policy.attestation(RID, 8, HEAD, TAG, 45), event=other["event"])
        self.other_result.pop("consumer_rescan_intent")
        self.other_result.update(
            consumer_command_scope=scope,
            slot_key=SLOT.removesuffix(":7") + ":8",
            approval_review_id=93,
            github_effect_id=92,
            check_run_id=72,
        )
        for recovery in (False, True):
            if recovery:
                self.add_intent(self.other_result)
            with self.subTest(recovery=recovery):
                self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
                self.assertEqual(self.probe(verify=True), "approved")
            for base in (False, "", "x" * 40, None):
                with self.subTest(base=base), patch.dict(scope, base=base):
                    for verify in (False, True):
                        with self.assertRaises(policy.Ineligible):
                            self.probe(verify=verify)
        with patch.dict(scope, base=BASE):
            for verify in (False, True):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify)
        self.rescan_outcome["consumer_rescan_intent"]["base"] = TAG
        self.rescan_outcome["consumer_command_scope"] = dict(
            policy.attestation(RID, 7, HEAD, TAG, 41), event=self.rescan["event"]
        )
        self.save_rescan()
        for verify in (False, True):
            with self.assertRaises(policy.Ineligible):
                self.probe(verify=verify)

    def test_verified_nonpublication_can_only_exclude_an_overlapping_command(self):
        self.provider_failure()
        self.rescans = {
            "total_count": 2,
            "workflow_runs": [self.rescan, dict(self.rescan, id=45)],
        }
        unused = runner.V6PilotRunOutcome(
            status="skipped", diagnostic="v6_policy_writes_disabled"
        )
        command = WorkflowOperation(
            HEAD,
            "review",
            lambda: None,
            base_sha=BASE,
            source_id=99,
            command_body="@reviewsensei review",
        )
        with patch.object(runner, "run_v6_pilot", return_value=unused):
            rc, self.other_result = self.cli(
                "issue_comment", command, attempt=1, run_id=45
            )
        self.assertEqual(rc, 0)
        self.assertNotIn("consumer_rescan_binding", self.other_result)
        for trial in (
            replace(
                unused,
                status="analyzed",
                slot_key=SLOT,
                diagnostic=None,
                model_calls_started=1,
                operation_model_calls_total=1,
            ),
            replace(unused, status="paused", diagnostic="uncertain"),
        ):
            with (
                self.subTest(status=trial.status),
                patch.object(runner, "run_v6_pilot", return_value=trial),
            ):
                _, record = self.cli("issue_comment", command, attempt=1, run_id=45)
                if trial.status == "paused":
                    self.assertNotIn("consumer_nonpublication_scope", record)
                else:
                    with patch.object(self, "other_result", record):
                        self.assertEqual(self.probe(verify=True), "approved")
        self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
        self.assertEqual(self.probe(verify=True), "approved")
        scope = self.other_result["consumer_nonpublication_scope"]
        with patch.dict(scope, head=TAG):
            self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
            self.assertEqual(self.probe(verify=True), "approved")
        for obj, changes in (
            (scope, {"head": "bad"}),
            (scope, {"run_id": 41}),
            (scope, {"base": TAG}),
            (scope, {"attempt": True}),
            (scope, {"event": "workflow_dispatch"}),
            (self.other_result, {"consumer_command_scope": scope}),
            (self.other_result, {"consumer_rescan_binding": scope}),
            (self.other_result, {"approval_review_id": 83}),
            (self.other_result, {"github_effect_id": 82}),
            (self.other_result, {"check_run_id": 71}),
            (self.other_result, {"slot_key": "different"}),
            (self.other_result, {"coordinator_state": "RECONCILING"}),
            (self.other_result, {"status": "paused"}),
            (self.other_result, {"diagnostic": "v6_paused_by_maintainer"}),
            (self.other_result, {"model_calls_started": 1}),
        ):
            with self.subTest(changes=changes), patch.dict(obj, changes):
                for verify in (False, True):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=verify)
        self.rescans = {"total_count": 1, "workflow_runs": [dict(self.rescan, id=45)]}
        for verify in (False, True):
            with self.assertRaisesRegex(
                policy.Ineligible, "No unique successful rescan"
            ):
                self.probe(verify=verify)

    def test_overlap_limit_holds_before_reading_candidate_logs(self):
        self.provider_failure()
        self.rescans = {
            "total_count": 2,
            "workflow_runs": [self.rescan, dict(self.rescan, id=45)],
        }
        with patch.object(policy, "MAX_RESCAN_RECEIPTS", 1):
            for verify in (False, True):
                with self.assertRaisesRegex(policy.Ineligible, "Too many overlapping"):
                    self.probe(verify=verify)
        self.assertEqual(
            [c.args[1]["run_id"] for c in self.log.call_args_list], [21, 21]
        )

    def test_provider_failure_uses_only_fresh_completed_rescan_on_retry(self):
        self.provider_failure()
        with (
            patch.object(
                runner, "V6CoordinatorClient", side_effect=AssertionError("lease")
            ),
            patch.object(
                runner,
                "run_v6_pilot",
                side_effect=AssertionError("provider or publication"),
            ),
        ):
            for diagnosis in (
                "provider_failed",
                "v6_batch_partial:provider_failed",
                "v6_batch_unverified:provider_failed",
            ):
                self.log_bytes = terminal(
                    dict(self.original_outcome, diagnostic=diagnosis, blocker=diagnosis)
                )
                self.assertEqual(self.probe(), "eligible")
                rc, receipt = self.cli(
                    "pull_request",
                    WorkflowOperation(HEAD, "review", lambda: None, base_sha=BASE),
                )
                self.assertEqual(rc, 0)
                self.assertEqual(receipt["approval_review_id"], 83)
                self.assertEqual(receipt["original_run"], 21)
                self.assertEqual(receipt["model_calls_started"], 0)
                self.assertEqual(receipt["publication_writes"], 0)
                self.assertEqual(receipt["rescan_run"], 41)

    def test_provider_failure_never_falls_back_to_inference_on_incomplete_proof(self):
        self.provider_failure()
        for record, changes in (
            (self.original_outcome, {"consumer_provider_retry_version": None}),
            (self.original_outcome, {"check_run_id": 100}),
            (self.original_outcome, {"check_conclusion": "failure"}),
            (self.checks["check_runs"][0], {"id": 81}),
            (self.approval, {"state": "DISMISSED"}),
            (self.approval, {"commit_id": TAG}),
            (self.approval, {"user": USER}),
            (self.approval_effect, {"commit_id": TAG}),
            (self.live["base"], {"sha": TAG}),
            (self.rescans, {"total_count": 0, "workflow_runs": []}),
            (
                self.rescans,
                {
                    "total_count": 2,
                    "workflow_runs": [self.rescan, dict(self.rescan, id=45)],
                },
            ),
            (self.rescan, {"conclusion": "failure"}),
            (self.rescan, {"head_sha": HEAD}),
            (self.rescan, {"event": "pull_request"}),
            (self.rescan, {"run_attempt": 2}),
            (self.rescan, {"created_at": "2026-12-15T00:02:00Z"}),
            (self.rescan_jobs["jobs"][1], {"conclusion": "failure"}),
            (self.rescan_jobs["jobs"][1], {"labels": ["self-hosted"]}),
            (self.rescan_jobs["jobs"][1]["steps"][6], {"conclusion": "skipped"}),
            (self.rescan_outcome, {"check_run_id": 100}),
            (self.rescan_outcome, {"approval_review_id": 99}),
            (self.rescan_outcome, {"published_review_verdict": 1}),
            (self.rescan_outcome, {"github_effect_id": 86}),
            (self.rescan_outcome, {"lease_released": False}),
            (self.rescan_outcome, {"coordinator_state": "RECONCILING"}),
            (self.rescan_outcome, {"receipt_record_id": ""}),
            (self.rescan_outcome, {"generation": 1}),
            (self.rescan_outcome, {"slot_key": SLOT + "1"}),
            (self.rescan_outcome, {"lease_epoch": 1}),
            (self.rescan_outcome, {"published_review_verdict": False}),
            (self.rescan_outcome, {"consumer_rescan_binding": None}),
            (self.rescan_outcome, {"diagnostic": "provider_failed"}),
            (self.rescan_outcome["consumer_rescan_intent"], {"base": TAG}),
            (self.rescan_outcome["consumer_rescan_intent"], {"pr": 8}),
            (self.rescan_outcome["consumer_rescan_intent"], {"original_job": 22}),
            (self.rescan_outcome["consumer_rescan_intent"], {"run_id": 44}),
            (self.rescan_outcome["consumer_rescan_intent"], {"attempt": True}),
        ):
            with self.subTest(changes=changes), patch.dict(record, changes):
                self.log_bytes = terminal(self.original_outcome)
                self.save_rescan()
                for verify in (False, True):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=verify)

    def test_attempt_two_rejects_lost_approval_before_coordinator_or_inference(self):
        self.provider_failure()
        operation = WorkflowOperation(HEAD, "review", lambda: None, base_sha=BASE)
        for record, changes in (
            (self.approval, {"state": "DISMISSED"}),
            (self.checks["check_runs"][0], {"id": 81}),
            (self.approval_effect, {"body": None}),
            (self.rescan_outcome["consumer_rescan_intent"], {"pr": 8}),
            (
                self.rescans,
                {
                    "total_count": 2,
                    "workflow_runs": [self.rescan, dict(self.rescan, id=45)],
                },
            ),
        ):
            with (
                self.subTest(changes=changes),
                patch.dict(record, changes),
                patch.object(
                    runner, "run_v6_pilot", side_effect=AssertionError("inference")
                ) as pilot,
                patch.object(
                    runner,
                    "V6CoordinatorClient",
                    side_effect=AssertionError("coordinator"),
                ) as lease,
                self.assertRaises(ReviewInputError) as caught,
            ):
                self.save_rescan()
                self.cli("pull_request", operation, attempt=2)
            self.assertEqual(
                caught.exception.diagnostic, "v6_retry_approval_unverified"
            )
            pilot.assert_not_called()
            lease.assert_not_called()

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
        self.assertEqual(self.probe(), "eligible")
        self.assertIn("Re-run all jobs", (self.t / "summary").read_text())
        report = json.loads(self.probe(inspect=True))
        self.assertEqual(
            (report["method"], report["model_calls"], report["writes"]),
            ("rerun-all-after-channel-update", 0, 0),
        )
        self.assertEqual(self.probe(verify=True), "approved")
        self.log.assert_called_with(SLUG, self.job)

    def test_historical_step_text_is_not_proof(self):
        self.legacy()
        for evidence in (
            b"v6_published_verdict_unverified",
            terminal(dict(self.history, lease_released=False)),
            terminal(self.history) + b"\n" + terminal(self.history),
            terminal(self.history).replace(b"{\n", b"garbage\n"),
            terminal(self.history).replace(b".1234567Z ", b".1234567Z bogus "),
        ):
            self.log_bytes = evidence
            with (
                self.subTest(case=evidence),
                self.assertRaises((policy.Ineligible, ValueError)),
            ):
                self.probe(verify=True)

    def test_terminal_recorder_boundaries_nested_json_and_ambiguous_roots(self):
        nested = dict(self.history, details=[{"a": [1, {"b": 2}]}])
        self.assertEqual(
            policy.terminal_outcome(terminal(nested), self.job, step_scoped=True),
            nested,
        )
        for label, raw, job in (
            ("oversize", terminal(dict(self.history, details="x" * 17000)), self.job),
            (
                "trailing garbage",
                terminal(nested).replace(
                    b"##[error]", b"more\n" + SUMMARY.encode() + b"##[error]"
                ),
                self.job,
            ),
            ("missing step", terminal(nested), {"steps": [{"name": "_input"}]}),
        ):
            with (
                self.subTest(case=label),
                self.assertRaises((policy.Ineligible, ValueError)),
            ):
                policy.terminal_outcome(raw, job, step_scoped=True)

    def test_only_explicit_signed_channels_and_consistent_caller_are_eligible(self):
        import base64

        canonical = (
            Path(policy.__file__).with_name("fixtures") / "v6-caller.yml"
        ).read_bytes()
        self.assertEqual(canonical, base64.b64decode(self.file["content"]))
        self.assertEqual(canonical.count(b"review-sensei-v6.yml@v6\n"), 1)
        self.assertEqual(canonical.count(b"    with:\n"), 1)
        original = deepcopy(self.original["referenced_workflows"][0])
        for ref, path in (
            ("refs/tags/experimental", "v6"),
            ("refs/tags/v6", "v6-stable"),
            ("refs/tags/v6-stable", "v6"),
            ("refs/tags/v6-stable", "v6-stable"),
        ):
            self.original["referenced_workflows"][0] = dict(
                original, ref=ref, path=f"{policy.REUSABLE_PATH}@{path}"
            )
            with self.subTest(ref=ref, path=path), self.assertRaises(policy.Ineligible):
                self.probe(verify=True)
        raw = base64.b64decode(self.file["content"]).replace(
            b"review-sensei-v6.yml@v6\n", b"review-sensei-v6.yml@v6-stable\n"
        )
        self.file["content"] = base64.b64encode(raw).decode()
        self.tag["tag"] = "v6-stable"
        self.assertEqual(self.probe(verify=True), "approved")

    def test_fixture_anchors_exactly_one_job_for_both_channels_and_runner_options(self):
        import base64

        raw = base64.b64decode(self.file["content"])
        for channel in ("v6", "v6-stable"):
            canonical, hosted = policy.caller_variants(raw, channel)
            anchor = f"    uses: {policy.REUSABLE_PATH}@{channel}\n    with:\n".encode()
            self.assertEqual(canonical.count(anchor), 1)
            self.assertEqual(hosted.count(anchor + policy.HOSTED_SWITCH), 1)
        for broken in (
            raw.replace(b"    with:\n", b"     with:\n"),
            raw + b"    with:\n",
            raw.replace(b"@v6\n", b"@unknown\n"),
        ):
            with self.assertRaises(policy.Ineligible):
                policy.caller_variants(broken, "v6")

    def test_parser_requires_one_complete_v6_result_immediately_adjacent_to_exit(self):
        exit_line = (SUMMARY + "##[error]Process completed with exit code 1.").encode()
        unrelated = terminal(
            {"fixture": "old or stray JSON, not the terminal result"}
        ).removesuffix(exit_line)
        valid = terminal(self.history)
        for prefix in (unrelated, (SUMMARY + "{\n").encode()):
            self.assertEqual(
                policy.terminal_outcome(prefix + valid, self.job, step_scoped=True),
                self.history,
            )
        with self.assertRaises(policy.Ineligible):
            policy.terminal_outcome(
                valid.removesuffix(exit_line) + valid, self.job, step_scoped=True
            )

    def test_recovery_cannot_mark_a_third_attempt_green_for_bots_or_humans(self):
        for user in (USER, BOT):
            self.current.update(triggering_actor=user, run_attempt=3)
            with (
                patch.dict(os.environ, TRIGGERING_ACTOR=user["login"]),
                self.assertRaisesRegex(policy.Ineligible, "attempt two"),
            ):
                self.probe(verify=True, attempt=3)

    def test_missing_pr_base_holds_before_a_lease_or_model(self):
        operation = WorkflowOperation(HEAD, "review", lambda: None)
        with (
            patch.object(
                runner,
                "V6CoordinatorClient",
                side_effect=AssertionError("acquired a lease"),
            ),
            self.assertRaisesRegex(ReviewInputError, "PR base"),
        ):
            self.cli("pull_request", operation, attempt=1)

    def test_same_legacy_commit_under_a_different_tag_is_not_offline_proof(self):
        self.legacy()
        self.tag["sha"] = "f" * 40
        self.original["referenced_workflows"][0]["sha"] = self.tag["sha"]
        with self.assertRaises(policy.Ineligible):
            self.probe(verify=True)

    def test_unrelated_long_log_and_long_post_job_cleanup_do_not_hide_verdict(self):
        import itertools

        outside = b"2026-12-15T01:00:00.1234567Z "
        large = outside + b"x" * (9 * 1024 * 1024) + b"\n"
        lines = itertools.chain(
            policy.job_lines(io.BytesIO(large)),
            policy.job_lines(io.BytesIO(terminal(self.history) + b"\n")),
            policy.job_lines(io.BytesIO(large)),
        )
        self.assertEqual(
            policy.terminal_outcome(lines, self.job, step_scoped=True), self.history
        )
        raw = (
            terminal(dict(self.history, details="x" * (2 * policy.CHUNK_BYTES))) + b"\n"
        )
        with self.assertRaises((policy.Ineligible, ValueError)):
            policy.terminal_outcome(
                policy.job_lines(io.BytesIO(raw)), self.job, step_scoped=True
            )

    def test_unqualified_historical_source_cannot_restart_inference(self):
        self.legacy()
        self.tag["object"]["sha"] = "e" * 40
        with self.assertRaises(policy.Ineligible):
            self.probe(verify=True)
        self.log.assert_called_with(SLUG, self.job)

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
                        self.probe(verify=True)

    def test_unknown_automation_or_later_changes_cannot_clear(self):
        self.current["triggering_actor"] = dict(APP, id=777)
        with self.assertRaises(policy.Ineligible):
            self.probe(verify=True)
        self.current["triggering_actor"] = USER
        self.later = dict(self.approval, id=84, state="CHANGES_REQUESTED")
        with self.assertRaises(policy.Ineligible):
            self.probe(verify=True)

    def test_approval_must_be_strictly_later_than_the_failure(self):
        self.approval["submitted_at"] = self.job["completed_at"]
        for verify in (False, True):
            with self.subTest(verify=verify), self.assertRaises(policy.Ineligible):
                self.probe(verify=verify)

    def test_live_check_requires_a_positive_integer_id_even_for_deferred_recovery(self):
        for provider in (False, True):
            if provider:
                self.provider_failure()
            check = self.checks["check_runs"][0]
            for verify, value in product(
                (False, True), (None, False, True, 0, -1, "71", 71.0)
            ):
                with (
                    self.subTest(provider=provider, verify=verify, value=value),
                    patch.dict(check, id=value),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
            with patch.dict(check, {}):
                del check["id"]
                for verify in (False, True):
                    with (
                        self.subTest(provider=provider, verify=verify, missing=True),
                        self.assertRaises(policy.Ineligible),
                    ):
                        self.probe(verify=verify, inspect=not verify)

    def test_duplicate_app_checks_are_ambiguous_even_if_both_pass(self):
        self.checks["check_runs"].append(dict(self.checks["check_runs"][0], id=999))
        self.checks["total_count"] = 2
        for verify in (False, True):
            with self.subTest(verify=verify), self.assertRaises(policy.Ineligible):
                self.probe(verify=verify)

    def test_tied_native_approval_without_a_publication_receipt_stops_recovery(self):
        self.provider_failure()
        for verify, other_id in product((False, True), (81, 84)):
            self.other_publications = [dict(self.approval, id=other_id)]
            with self.subTest(verify=verify, other=other_id):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify, inspect=not verify)

    def test_command_cannot_supply_job_identity_in_place_of_independent_verification(
        self,
    ):
        self.provider_failure()
        old = deepcopy(self.rescan_outcome)
        del old["consumer_rescan_intent"]
        old["consumer_rescan_binding"] = dict(
            old["consumer_command_scope"], original_run=21, original_job=32
        )
        with patch.object(self, "rescan_log", self.rescan_bytes(old)):
            for verify in (False, True):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify, inspect=not verify)

    def test_conflicting_simultaneous_verdicts_do_not_use_review_id_as_time(self):
        for state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            self.later = dict(self.approval, id=82, state=state)
            for verify in (False, True):
                with (
                    self.subTest(state=state, verify=verify),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify)
        self.later["submitted_at"] = "2026-12-15T00:03:59Z"
        self.assertEqual(self.probe(verify=True), "approved")

    def test_expanded_step_limit_also_preserves_only_a_bound_ordinary_retry(self):
        self._large_log_human_retry(expanded=True)

    def test_large_archive_only_allows_a_bound_ordinary_human_retry(self):
        self._large_log_human_retry(expanded=False)

    def _large_log_human_retry(self, *, expanded):
        archive_path = f"repos/{SLUG}/actions/runs/21/attempts/1/logs"
        job_path = f"repos/{SLUG}/actions/jobs/32/logs"
        earlier = "2026-12-14T23:59:59Z"
        for step in self.job["steps"][:6]:
            step.update(started_at=earlier, completed_at=earlier, status="completed")
        binding = policy.attestation(RID, 7, HEAD, BASE, 21)
        ordinary = dict(
            self.history,
            diagnostic="credential_unavailable",
            consumer_retry_binding=binding,
        )
        paths = []

        job_exit = 0

        def download(command, **kwargs):
            paths.append(command[-1])
            child = MagicMock()
            child.__enter__.return_value = child
            child.stdout = io.BytesIO(
                archive if command[-1] == archive_path else job_log
            )
            child.wait.return_value = job_exit if command[-1] == job_path else 0
            return child

        limit = len(self.attempt_archive(terminal(ordinary)))
        prefix = b"unrelated output\n" * 2048
        if expanded:
            job_log = prefix + terminal(ordinary)
            archive = self.attempt_archive(job_log)
            limit_name = "MAX_REVIEW_STEP"
            self.assertLess(len(archive), policy.MAX_ATTEMPT_ARCHIVE)
            self.assertGreater(len(job_log), limit)
        else:
            job_log = terminal(ordinary)
            archive = self.attempt_archive(job_log, prefix)
            limit_name = "MAX_ATTEMPT_ARCHIVE"
            self.assertGreater(len(archive), limit)
        with (
            patch.object(policy, limit_name, limit),
            patch.object(policy, "read_job_outcome", self.read_outcome),
            patch.object(subprocess, "Popen", side_effect=download),
        ):
            self.reads.clear()
            self.assertEqual(self.probe(verify=True), "review")
            self.assertEqual(paths, [archive_path, job_path])
            full_cost = len(self.reads) + 4
            paths.clear()
            # One request short prevents the final live attempt and actor
            # check. Two short cannot reserve the whole-job download pair.
            with self.assertRaisesRegex(policy.Ineligible, "request limit"):
                self.probe(verify=True, request_limit=full_cost - 1)
            self.assertEqual(paths, [archive_path, job_path])
            paths.clear()
            with self.assertRaisesRegex(policy.Ineligible, "request limit"):
                self.probe(verify=True, request_limit=full_cost - 2)
            self.assertEqual(paths, [archive_path])
            job_exit = 1
            with self.assertRaisesRegex(policy.Ineligible, "could not be read"):
                self.probe(verify=True)
            self.assertEqual(paths[-2:], [archive_path, job_path])
            job_exit = 0
            # A complete record from an earlier step cannot classify this
            # review. The review interval itself has no terminal record.
            job_log = (
                terminal(ordinary).replace(
                    SUMMARY.encode(), b"2026-12-14T23:59:59.1234567Z "
                )
                + b"\n"
                + SUMMARY.encode()
                + b"review step has no result"
            )
            with self.assertRaises(policy.Ineligible):
                self.probe(verify=True)
            self.assertEqual(paths[-2:], [archive_path, job_path])
            for rejected in (
                dict(self.history, consumer_retry_binding=binding),
                dict(ordinary, diagnostic="provider_failed"),
                dict(ordinary, blocker="v6_batch_unverified:provider_failed"),
                dict(ordinary, coordinator_state="RECONCILING", lease_released=False),
                dict(ordinary, approval_review_id=83),
                dict(ordinary, diagnostic=""),
                dict(ordinary, consumer_retry_binding=dict(binding, pr=99)),
                dict(ordinary, consumer_provider_retry_version=1),
            ):
                job_log = terminal(rejected)
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=True)
            job_log = terminal(ordinary)
            with (
                patch.dict(self.job["steps"][5], status="in_progress"),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=True)
            with (
                patch.dict(self.job["steps"][5], completed_at=TIME),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=True)
            paths.clear()
            with self.assertRaises(policy.Ineligible):
                self.probe(inspect=True)
            with (
                patch.dict(self.current, triggering_actor=BOT),
                patch.dict(os.environ, TRIGGERING_ACTOR=BOT["login"]),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=True)
            self.assertEqual(paths, [archive_path, archive_path])

    def test_ordinary_authorized_retry_of_unrelated_failure_is_not_an_approval(self):
        self.log_bytes = terminal(
            dict(
                self.history,
                diagnostic="credential_unavailable",
                consumer_retry_binding=policy.attestation(RID, 7, HEAD, BASE, 21),
            )
        )
        self.assertEqual(self.probe(verify=True), "review")
        self.current["triggering_actor"] = BOT
        with (
            patch.dict(os.environ, TRIGGERING_ACTOR=BOT["login"]),
            self.assertRaises(policy.Ineligible),
        ):
            self.probe(verify=True)
        self.assertFalse((self.t / "summary").exists())

    def test_ordinary_human_retry_classifies_selected_run_before_listing_history(self):
        for history in (
            [self.original],
            [self.original, dict(self.original, id=22)],
        ):
            self.runs = {"total_count": 2, "workflow_runs": history}
            with self.subTest(listed=len(history)):
                self.reads.clear()
                with patch.dict(self.original, conclusion="success"):
                    self.assertEqual(self.probe(verify=True), "review")
                with patch.dict(self.job["steps"][6], conclusion="skipped"):
                    self.assertEqual(self.probe(verify=True), "review")
                with patch.object(
                    self,
                    "log_bytes",
                    terminal(
                        dict(
                            self.history,
                            diagnostic="credential_unavailable",
                            consumer_retry_binding=policy.attestation(
                                RID, 7, HEAD, BASE, 21
                            ),
                        )
                    ),
                ):
                    self.assertEqual(self.probe(verify=True), "review")
                self.assertFalse(
                    any("runs?event=pull_request" in p for p, _ in self.reads)
                )
                # The same histories still cannot authorize approval-only success.
                for verify in (False, True):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=verify)
                with (
                    patch.dict(self.current, head_sha=TAG),
                    patch.dict(self.original, conclusion="success"),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=True)

    def test_missing_command_approval_does_not_use_another_native_review(self):
        self.outcome["approval_review_id"] = 82
        self.store_outcome()
        with self.assertRaises(policy.Ineligible):
            self.probe()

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
                    self.assertEqual(self.probe(verify=True), "approved")
                else:
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=True)

    def cli(self, event, operation, *, attempt=2, run_id=21):
        # The pilot checks the real Actions event before the mocked GitHub reads.
        event_path = self.t / "event.json"
        payload = {
            "repository": {
                "id": RID,
                "full_name": SLUG,
                "default_branch": "master",
                "fork": False,
            },
            "sender": USER,
        }
        if event == "issue_comment":
            payload.update(
                action="created",
                issue={"number": 7, "pull_request": {}},
                comment={
                    "id": operation.source_id,
                    "body": operation.command_body,
                    "user": USER,
                    "author_association": "MEMBER",
                    "created_at": TIME,
                    "updated_at": TIME,
                },
            )
        else:
            payload.update(action="synchronize", pull_request=self.live)
        event_path.write_text(json.dumps(payload), encoding="utf-8")
        nonce = dict(
            GITHUB_ACTIONS="true",
            GITHUB_TRIGGERING_ACTOR="maintainer",
            GITHUB_REPOSITORY=SLUG,
            GITHUB_REPOSITORY_ID=str(RID),
            GITHUB_EVENT_NAME=event,
            GITHUB_EVENT_PATH=str(event_path),
            GITHUB_RUN_ID=str(run_id),
            GITHUB_RUN_ATTEMPT=str(attempt),
            GITHUB_TOKEN=WORKFLOW_FIXTURE,
            GITHUB_WORKFLOW_SHA=TAG,
        )
        with (
            patch.dict(os.environ, nonce),
            patch.object(runner, "read_workflow_event", return_value=operation),
            redirect_stdout(io.StringIO()) as output,
        ):
            rc = runner.run_v6_pilot_cli(
                [
                    "--repository",
                    SLUG,
                    "--repository-id",
                    str(RID),
                    "--pull-request",
                    "7",
                    "--head-sha",
                    HEAD,
                    "--event",
                    event,
                    "--workflow-event-path",
                    nonce["GITHUB_EVENT_PATH"],
                    "--policy-root",
                    str(self.t),
                    "--workflow-sha",
                    TAG,
                    "--analyze-fresh-pr",
                    "--require-published-verdict",
                    "--outcome",
                    str(self.t / "cli.json"),
                ]
            )
        return rc, json.loads(output.getvalue())

    def test_ordinary_retry_carries_probe_spend_into_both_github_transports(self):
        # The original review step succeeded. A human retry must classify
        # the actual first attempt before entering ordinary review.
        review = WorkflowOperation(HEAD, "review", MagicMock(), base_sha=BASE)
        config = self.t / ".reviewsensei.yml"
        limit = 16
        config.write_text(f"schema: 1\napi_request_limit: {limit}\n")
        reads = []

        def open_fixture(request, **_):
            reads.append(request.full_url)
            return io.BytesIO(b"{}")

        def exercise(
            config, *, workflow_token_transport, app_transport_factory=None, **_
        ):
            self.assertIsNotNone(app_transport_factory)
            app = app_transport_factory(MagicMock(token="synthetic-app"))
            config.workflow_operation.verify()
            for _ in range(limit):
                workflow_token_transport.request("GET", "/user")
                app.request("GET", "/installation")
            self.fail("an ordinary review reset the request allowance")

        with (
            patch.dict(self.original, conclusion="success"),
            patch.object(runner, "run_v6_pilot", side_effect=exercise),
            patch("urllib.request.OpenerDirector.open", side_effect=open_fixture),
            self.assertRaisesRegex(ReviewInputError, "request limit"),
        ):
            self.cli("pull_request", review)
        review.verify.assert_called_once_with()
        self.assertGreaterEqual(len(reads), 2)
        self.assertEqual(
            len(reads) + len(self.reads) + 2 * runner.EVENT_READ_ATTEMPTS, limit
        )

    def test_retry_charges_coordinator_and_keeps_one_release_in_budget(self):
        limit = 24
        (self.t / ".reviewsensei.yml").write_text(
            f"schema: 1\napi_request_limit: {limit}\n"
        )
        review = WorkflowOperation(HEAD, "review", lambda: None, base_sha=BASE)
        calls = []
        identity = dict(slot_key=SLOT, generation=1, lease_epoch=1)

        def answer(request, **_):
            endpoint = urlsplit(request.full_url).path.rsplit("/", 1)[-1]
            calls.append(endpoint)
            if endpoint == "identity":
                return io.BytesIO(b'{"value":"synthetic"}')
            if endpoint == "acquire":
                data = dict(
                    identity,
                    state="ACTIVE",
                    reservation_id="fixture",
                    token="synthetic",
                    token_expires_at_ms=10,
                    app_id=4619866,
                    installation_id=123,
                    base_repo_id=RID,
                    pull_request=7,
                    head_sha=HEAD,
                    coordinator_attestation_mac="a" * 64,
                )
            elif endpoint == "release":
                data = dict(
                    identity,
                    state="IDLE",
                    revocation_status="confirmed",
                    token_cleared=True,
                )
            else:
                self.assertEqual(endpoint, "user")
                data = {}
            return io.BytesIO(json.dumps(data).encode())

        def exercise(config, *, coordinator, workflow_token_transport, **_):
            config.workflow_operation.verify()
            allowance = limit - len(self.reads) - 2 * runner.EVENT_READ_ATTEMPTS
            self.assertGreater(allowance, available)
            for _ in range(allowance - available):
                workflow_token_transport.request("GET", "/user")
            expected = ["user"] * (allowance - available)
            if available == 4:
                grant = coordinator.acquire(
                    pull_request=7, head_sha=HEAD, capabilities=("review_publish",)
                )
                expected += ["identity", "acquire"]
                with self.assertRaisesRegex(ReviewInputError, "request limit"):
                    workflow_token_transport.request("GET", "/user")
                coordinator.release(**identity, reservation_id=grant.reservation_id)
                expected += ["identity", "release"]
                with self.assertRaises(runner.V6CoordinatorError) as rejected:
                    coordinator.status(pull_request=7)
            else:
                with self.assertRaises(runner.V6CoordinatorError) as rejected:
                    coordinator.acquire(
                        pull_request=7, head_sha=HEAD, capabilities=("review_publish",)
                    )
            self.assertEqual(rejected.exception.diagnostic, "v6_retry_request_limit")
            self.assertEqual(calls, expected)
            return runner.V6PilotRunOutcome(
                status="hold", slot_key=SLOT, diagnostic=rejected.exception.diagnostic
            )

        for available in (1, 3, 4):
            self.reads.clear()
            calls.clear()
            with (
                self.subTest(available=available),
                patch.dict(self.original, conclusion="success"),
                patch.dict(
                    os.environ,
                    ACTIONS_ID_TOKEN_REQUEST_URL="https://fixture.invalid/identity",
                    ACTIONS_ID_TOKEN_REQUEST_TOKEN="synthetic",
                ),
                patch.object(runner, "run_v6_pilot", side_effect=exercise),
                patch("urllib.request.OpenerDirector.open", side_effect=answer),
            ):
                rc, outcome = self.cli("pull_request", review)
                self.assertEqual(rc, 1)
                self.assertEqual(outcome["diagnostic"], "v6_retry_request_limit")

    def test_retry_enforces_the_trusted_request_limit_before_new_effects(self):
        self.provider_failure()
        review = WorkflowOperation(HEAD, "review", lambda: None, base_sha=BASE)
        config = self.t / ".reviewsensei.yml"
        for limit in (1, 7, 20):
            config.write_text(f"schema: 1\napi_request_limit: {limit}\n")
            self.reads.clear()
            self.log.reset_mock()
            with (
                self.subTest(limit=limit),
                patch.object(
                    runner, "run_v6_pilot", side_effect=AssertionError("model")
                ),
                patch.object(
                    runner, "V6CoordinatorClient", side_effect=AssertionError("lease")
                ),
                self.assertRaisesRegex(ReviewInputError, "request limit"),
            ):
                self.cli("pull_request", review)
            self.assertLessEqual(
                len(self.reads) + 2 * self.log.call_count, max(0, limit - 6)
            )

    def test_signed_runner_binds_full_rescan_then_verifies_without_another_call(self):
        self.provider_failure()
        review = WorkflowOperation(HEAD, "review", lambda: None, base_sha=BASE)
        failure = self.original_outcome["diagnostic"]
        hold = runner.V6PilotRunOutcome(
            status="hold",
            coordinator_state="RECONCILING",
            generation=1,
            lease_epoch=1,
            slot_key=SLOT,
            check_run_id=71,
            check_conclusion="action_required",
            diagnostic=failure,
            recovery_outcome=runner.RecoveryHold("first", failure, ("batch",)),
        )
        with patch.object(runner, "run_v6_pilot", return_value=hold):
            rc, original = self.cli("pull_request", review, attempt=1)
        self.assertEqual(rc, 1)
        self.assertEqual(original["consumer_provider_retry_version"], 1)
        self.log_bytes = terminal(original)
        rescan = WorkflowOperation(
            HEAD,
            "review",
            lambda: None,
            base_sha=BASE,
            full_rescan=True,
            source_id=99,
            command_body="@reviewsensei rescan",
        )
        success = runner.V6PilotRunOutcome(
            status="completed",
            coordinator_state="IDLE",
            generation=2,
            lease_epoch=2,
            slot_key=SLOT,
            check_run_id=71,
            check_conclusion="success",
            lease_released=True,
            approval_review_id=83,
            published_review_verdict=0,
            recovery_outcome=runner.RecoveryCompleted(
                "rescan",
                HEAD,
                CompletionReceiptRecord("receipt:2", "rescan", 2, 82, "a" * 64, TIME),
                82,
                False,
                False,
            ),
        )
        expected_scope = dict(
            policy.attestation(RID, 7, HEAD, BASE, 41), event="issue_comment"
        )
        blocking = replace(
            success,
            approval_review_id=None,
            published_review_verdict=1,
            check_conclusion="failure",
        )
        with patch.object(runner, "run_v6_pilot", return_value=blocking):
            rc, published = self.cli("pull_request", review, attempt=1)
        self.assertEqual(rc, 0)
        self.assertIsNone(published["diagnostic"])
        self.assertEqual(published["published_review_verdict"], 1)
        self.assertEqual(published["check_conclusion"], "failure")
        with patch.dict(self.original, conclusion="success"):
            self.assertEqual(self.probe(verify=True), "review")
        # A reported failure paired with this zero-exit payload is contradictory.
        with patch.object(self, "log_bytes", terminal(published)):
            with self.assertRaises(policy.Ineligible):
                self.probe(verify=True)
        ordinary_review = replace(
            rescan, full_rescan=False, command_body="@reviewsensei review"
        )
        with (
            patch.object(runner, "run_v6_pilot", return_value=success),
            patch.object(
                policy, "probe", side_effect=AssertionError("post-verdict probe")
            ),
        ):
            rc, ordinary = self.cli(
                "issue_comment", ordinary_review, attempt=1, run_id=41
            )
            self.assertEqual(rc, 0)
            self.assertEqual(ordinary["consumer_command_scope"], expected_scope)
            self.assertNotIn("consumer_rescan_binding", ordinary)
            self.assertNotIn("consumer_rescan_intent", ordinary)
        # Only a deferred verdict can account for the command's concurrent
        # publication this way. A provider failure still needs a full rescan.
        deferred = terminal(
            dict(
                self.history,
                slot_key=SLOT,
                generation=1,
                lease_epoch=1,
                check_run_id=71,
                consumer_retry_binding=original["consumer_retry_binding"],
            )
        )
        with (
            patch.object(self, "rescan_log", self.rescan_bytes(ordinary)),
            patch.dict(
                self.approval_effect,
                submitted_at=self.approval["submitted_at"],
                body=effect_tag("rescan", "a" * 64),
            ),
        ):
            for verify in (False, True):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify)
                with patch.object(self, "log_bytes", deferred):
                    self.assertEqual(
                        self.probe(verify=verify), "approved" if verify else "eligible"
                    )
        for command, scoped in (
            (
                replace(success, approval_review_id=None, check_conclusion="neutral"),
                True,
            ),
            (
                replace(
                    success,
                    approval_review_id=None,
                    published_review_verdict=1,
                    check_conclusion="failure",
                ),
                True,
            ),
            (hold, False),
        ):
            with (
                self.subTest(check=command.check_conclusion),
                patch.object(runner, "run_v6_pilot", return_value=command),
            ):
                _, record = self.cli(
                    "issue_comment", ordinary_review, attempt=1, run_id=41
                )
                self.assertEqual(
                    record.get("consumer_command_scope"),
                    expected_scope if scoped else None,
                )
                self.assertNotIn("consumer_rescan_binding", record)
        # The full rescan can finish before the original uploads complete.
        # It records just its own settled identities without spending more
        # of the caller's GitHub budget, even if the original is still active.
        with (
            patch.dict(self.original, status="in_progress", conclusion=None),
            patch.dict(
                self.job, status="in_progress", conclusion=None, completed_at=None
            ),
            patch.object(runner, "run_v6_pilot", return_value=success),
        ):
            with (
                patch.object(policy, "api", side_effect=AssertionError("GitHub read")),
                patch.object(
                    policy,
                    "read_job_outcome",
                    side_effect=AssertionError("archive read"),
                ),
            ):
                rc, early = self.cli("issue_comment", rescan, attempt=1, run_id=41)
            self.assertEqual(rc, 0)
            self.assertNotIn("consumer_rescan_binding", early)
            self.assertEqual(
                early["consumer_marker_sha256"],
                hashlib.sha256(self.approval_effect["body"].encode()).hexdigest(),
            )
            self.assertEqual(
                early.get("consumer_rescan_intent"),
                dict(
                    expected_scope,
                    full_rescan=True,
                    check_run_id=71,
                    approval_review_id=83,
                ),
            )
            with self.assertRaises(policy.Ineligible):
                self.probe(inspect=True)
            for command in (ordinary_review, replace(rescan, review_remaining=True)):
                _, other = self.cli("issue_comment", command, attempt=1, run_id=41)
                self.assertNotIn("consumer_rescan_intent", other)
                self.assertNotIn("consumer_rescan_binding", other)
            with patch.dict(self.jobs, total_count=3):
                _, incomplete = self.cli("issue_comment", rescan, attempt=1, run_id=41)
                self.assertEqual(incomplete, early)
                self.assertNotIn("consumer_rescan_binding", incomplete)
        # Both ordinary-command histories above were checked for inspection
        # and retry. Each looked up the original job before opening any logs.
        self.assertEqual(self.reads.count(("actions/jobs/32", SLUG)), 4)
        start = len(self.reads)
        with (
            patch.dict(self.job, completed_at="2026-12-15T00:06:00Z"),
            patch.object(self, "rescan_log", self.rescan_bytes(early)),
            patch.object(runner, "run_v6_pilot", side_effect=AssertionError("model")),
            patch.object(
                runner, "V6CoordinatorClient", side_effect=AssertionError("coordinator")
            ),
        ):
            self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
            rc, receipt = self.cli("pull_request", review)
            self.assertEqual(
                (rc, receipt["original_job"], receipt["rescan_run"]), (0, 32, 41)
            )
            self.assertEqual(self.reads[start:].count(("actions/jobs/32", SLUG)), 2)
            for job in (None, {}, dict(self.job, run_id=99), dict(self.job, id=33)):

                def missing_job(path, **kwargs):
                    return (
                        job if path == "actions/jobs/32" else self.read(path, **kwargs)
                    )

                with self.subTest(job=job), patch.object(policy, "api", missing_job):
                    for verify in (False, True):
                        with self.assertRaises(policy.Ineligible):
                            self.probe(verify=verify, inspect=not verify)
            self.assertEqual(
                (receipt["model_calls_started"], receipt["publication_writes"]), (0, 0)
            )
            for record, change in (
                (self.rescan, {"conclusion": "failure"}),
                (self.job["steps"][-1], {"conclusion": "failure"}),
                (self.job["steps"][6], {"completed_at": self.rescan["created_at"]}),
                (self.job, {"id": 36}),
                (self.jobs, {"total_count": 3}),
            ):
                with self.subTest(change=change), patch.dict(record, change):
                    for verify in (False, True):
                        with self.assertRaises(policy.Ineligible):
                            self.probe(verify=verify, inspect=not verify)
            for edit in (
                {"consumer_marker_sha256": None},
                {"consumer_marker_sha256": "0" * 64},
                {"consumer_rescan_intent": None},
                {
                    "consumer_rescan_intent": dict(
                        early["consumer_rescan_intent"], full_rescan=1
                    )
                },
                {
                    "consumer_rescan_intent": dict(
                        early["consumer_rescan_intent"], check_run_id=72
                    )
                },
                {
                    "consumer_rescan_intent": dict(
                        early["consumer_rescan_intent"], approval_review_id=82
                    )
                },
                {
                    "consumer_rescan_intent": dict(
                        early["consumer_rescan_intent"], base=TAG
                    )
                },
                {
                    "consumer_rescan_intent": dict(
                        early["consumer_rescan_intent"], original_job=33
                    )
                },
                {"consumer_rescan_binding": early["consumer_rescan_intent"]},
                {"consumer_command_scope": None},
                {"generation": 1},
                {"lease_released": False},
            ):
                with (
                    self.subTest(edit=edit),
                    patch.object(
                        self, "rescan_log", self.rescan_bytes(dict(early, **edit))
                    ),
                ):
                    for verify in (False, True):
                        with self.assertRaises(policy.Ineligible):
                            self.probe(verify=verify, inspect=not verify)
        # The App approved at 00:04. The original job finished uploading
        # artifacts before this rescan wrote its outcome at 00:04:30.
        self.job["completed_at"] = "2026-12-15T00:04:15Z"
        with (
            patch.object(runner, "run_v6_pilot", return_value=success),
            patch.object(policy, "api", side_effect=AssertionError("GitHub read")),
            patch.object(
                policy, "read_job_outcome", side_effect=AssertionError("archive read")
            ),
        ):
            rc, result = self.cli("issue_comment", rescan, attempt=1, run_id=41)
        self.assertEqual(rc, 0)
        self.assertEqual(result["consumer_command_scope"], expected_scope)
        self.assertEqual(result, early)
        self.assertIn("inspect-consumer", (self.t / "summary").read_text())
        self.assertNotIn("Re-run failed jobs", (self.t / "summary").read_text())
        self.rescan_outcome = result
        self.save_rescan()
        self.rescan_jobs["jobs"][1]["steps"].append(
            {
                "name": "Post Set up Python",
                "status": "completed",
                "conclusion": "success",
                "started_at": "2026-12-15T00:05:00Z",
            }
        )
        self.post_step_log = b"2026-12-15T00:05:00.0000000Z Post job cleanup."
        with (
            patch.object(runner, "run_v6_pilot", side_effect=AssertionError("model")),
            patch.object(
                runner, "V6CoordinatorClient", side_effect=AssertionError("coordinator")
            ),
        ):
            rc, receipt = self.cli("pull_request", review)
            self.assertEqual(
                (rc, receipt["original_job"], receipt["rescan_run"]), (0, 32, 41)
            )
            self.assertEqual(
                (receipt["model_calls_started"], receipt["publication_writes"]), (0, 0)
            )
            for bad in (b"", self.rescan_log + b"\n" + self.rescan_log):
                with (
                    patch.object(self, "rescan_log", bad),
                    self.assertRaises(ReviewInputError),
                ):
                    self.cli("pull_request", review)
            del original["consumer_provider_retry_version"]
            self.log_bytes = terminal(original)
            with self.assertRaisesRegex(ReviewInputError, "predates provider-failure"):
                self.cli("pull_request", review)

    def test_real_provider_hold_and_rescan_share_the_check_before_zero_call_retry(self):
        self._exercise_provider_recovery("provider_failed")

    def test_partial_batch_hold_and_rescan_before_zero_call_retry(self):
        self._exercise_provider_recovery("v6_batch_partial:provider_failed")

    def test_unverified_batch_hold_and_rescan_before_zero_call_retry(self):
        self._exercise_provider_recovery("v6_batch_unverified:provider_failed")

    def _exercise_provider_recovery(self, diagnostic):
        from functools import partial
        from urllib.error import HTTPError

        from review_sensei_github.v6_recovery_ledger import (
            BatchAttemptRecord,
            DurableHoldRecord,
            extract_v6_record_markers,
        )

        from review_sensei.providers.ollama import OllamaProvider
        from tests.github.test_v6_wave2b_integration import _Wave2BHarness
        from tests.support.v6_fixture_identity import (
            APP_ID,
            BOT_LOGIN,
            BOT_USER_ID,
            PR_NUMBER,
            REPO_ID,
        )

        # Keep one simulated GitHub, ledger and coordinator across all three
        # CLI invocations. The harness delegates to the real run_v6_pilot.
        self._configure_rescan_runs()
        self.enterContext(
            patch(
                "socket.socket.connect",
                side_effect=AssertionError("unexpected network"),
            )
        )
        h = _Wave2BHarness()
        self.addCleanup(h.doCleanups)
        h.setUp()
        if diagnostic != "provider_failed":
            with (h.tmp / ".reviewsensei.yml").open(
                "a", encoding="utf-8"
            ) as policy_file:
                policy_file.write("advanced:\n  review_work:\n    mode: unified\n")
                if diagnostic == "v6_batch_unverified:provider_failed":
                    policy_file.write(
                        "decision:\n  enabled: true\n  provider: ollama\n  model: fixture-decisions\n"
                    )
        self.enterContext(patch.object(policy, "APP_ID", APP_ID))
        self.enterContext(patch.object(policy, "APP", (BOT_LOGIN, BOT_USER_ID, "Bot")))
        for run in [self.current, self.rescan, *self.runs["workflow_runs"]]:
            run.update(repository=h.repo_info, head_repository=h.repo_info)
            if run["event"] == "pull_request":
                run["pull_requests"] = [deepcopy(h.pull)]
        self.rescan["head_branch"] = h.repo_info["default_branch"]
        self.log_repository = h.slug
        self.current["triggering_actor"] = h.actor

        def read(path, *, repository=REPO, timeout=30):
            if repository == REPO:
                return self.read(path)
            self.assertEqual(repository, h.slug)
            if not path:
                return h.repo_info
            if path == f"pulls/{PR_NUMBER}":
                return h.pull
            # Simulate the GitHub read-side associations and timestamps
            # omitted by the in-memory writer. IDs and states come from it.
            for review in h.pr.reviews:
                if path == f"pulls/{PR_NUMBER}/reviews/{review['id']}":
                    return dict(review, submitted_at=self.approval["submitted_at"])
            if path == f"pulls/{PR_NUMBER}/reviews?per_page=100&page=1":
                return [
                    dict(r, submitted_at=self.approval["submitted_at"])
                    for r in h.pr.reviews
                ]
            if path.startswith(f"commits/{HEAD}/check-runs?app_id={APP_ID}&"):
                checks = [dict(c, pull_requests=[h.pull]) for c in h.pr.check_runs]
                return {"total_count": len(checks), "check_runs": checks}
            return self.read(path, repository=SLUG, timeout=timeout)

        self.enterContext(patch.object(policy, "api", side_effect=read))
        blobs, actions = runner.UrllibGitHubTransport(), h.pr.handle_wf

        def workflow_read(call):
            if "/compare/" in call["path"] or "/git/" in call["path"]:
                return blobs.request(**call)
            return actions(call)

        h.pr.handle_wf = workflow_read
        calls = []

        def wire(request, **kwargs):
            calls.append(h.pr.run_id)
            if len(calls) == 1:
                raise HTTPError(request.full_url, 400, "fixture", {}, None)
            return io.BytesIO(
                json.dumps(
                    {
                        "model": json.loads(request.data)["model"],
                        "done": True,
                        "done_reason": "stop",
                        "eval_count": 1,
                        "response": '{"summary":"Checked the fixture.","comments":[]}',
                    }
                ).encode()
            )

        self.enterContext(
            patch(
                "review_sensei.providers.registry.OllamaProvider",
                partial(OllamaProvider, opener=wire),
            )
        )

        def invoke(kind, run_id, attempt=1):
            h.pr.run_id, h.pr.run_attempt = run_id, attempt
            output = io.StringIO()
            with (
                patch.dict(
                    os.environ,
                    GITHUB_ACTIONS="true",
                    GITHUB_RUN_ID=str(run_id),
                    GITHUB_RUN_ATTEMPT=str(attempt),
                ),
                patch(
                    "tests.github.test_v6_wave2b_integration.redirect_stdout",
                    return_value=redirect_stdout(output),
                ),
            ):
                rc, _ = h._invoke_cli(kind, require_published_verdict=True)
            return rc, json.loads(output.getvalue())

        rc, first = invoke("pull_request", 21)
        self.assertEqual(
            (rc, first["diagnostic"], h.store.state),
            (1, diagnostic, "RECONCILING"),
        )
        self.assertEqual(first["blocker"], diagnostic)
        self.assertEqual(first["coordinator_state"], "RECONCILING")
        self.assertIs(first["lease_released"], False)
        self.assertEqual(calls, [21])
        self.assertFalse(h.pr.reviews)

        def ledger_entries():
            return [
                (comment["id"], comment["body"], record)
                for comment in h.pr.comments
                for record in extract_v6_record_markers(comment["body"])
            ]

        original_entries = ledger_entries()
        records = [record for _, _, record in original_entries]
        original_ids = {record.record_id for record in records}
        self.assertTrue(original_ids)
        holds = [r.reason_code for r in records if isinstance(r, DurableHoldRecord)]
        checkpointed = diagnostic == "v6_batch_partial:provider_failed"
        self.assertEqual(holds, [] if checkpointed else [diagnostic])
        if diagnostic != "provider_failed":
            (attempt,) = [r for r in records if isinstance(r, BatchAttemptRecord)]
            self.assertEqual(
                (attempt.diagnostic, attempt.provider_calls, attempt.status),
                (diagnostic, 1, "incomplete" if checkpointed else "partial"),
            )
            self.assertIs(attempt.has_checkpoint, checkpointed)
        self.assertEqual(first["check_conclusion"], "action_required")
        self.assertEqual(first.get("consumer_provider_retry_version"), 1)
        self.log_bytes = terminal(first)
        h.source_comment.update(id=99, body="@reviewsensei rescan")
        rc, self.rescan_outcome = invoke("issue_comment", 41)
        self.assertEqual((rc, h.store.state), (0, "IDLE"))
        self.assertIs(self.rescan_outcome["lease_released"], True)
        self.assertEqual(self.rescan_outcome["coordinator_state"], "IDLE")
        self.assertEqual(calls, [21, 41])
        # Keep every original ledger comment byte for byte, including
        # dispatches, charges, holds and the first check's intent and receipt.
        self.assertCountEqual(
            [entry for entry in ledger_entries() if entry[2].record_id in original_ids],
            original_entries,
        )
        self.assertEqual(self.rescan_outcome["check_run_id"], first["check_run_id"])
        self.assertNotIn("consumer_rescan_binding", self.rescan_outcome)
        self.assertEqual(
            self.rescan_outcome["consumer_rescan_intent"],
            dict(
                policy.attestation(REPO_ID, PR_NUMBER, HEAD, BASE, 41),
                event="issue_comment",
                full_rescan=True,
                check_run_id=first["check_run_id"],
                approval_review_id=self.rescan_outcome["approval_review_id"],
            ),
        )
        self.assertEqual(
            [(c["id"], c["conclusion"]) for c in h.pr.check_runs],
            [(first["check_run_id"], "success")],
        )
        self.save_rescan()
        before = deepcopy((h.store.calls, h.pr.comments, h.pr.reviews, h.pr.check_runs))
        missing_intent = dict(self.rescan_outcome)
        del missing_intent["consumer_rescan_intent"]
        with (
            patch.object(self, "current", deepcopy(self.original)),
            patch.object(self, "rescan_log", self.rescan_bytes(missing_intent)),
            self.assertRaisesRegex(policy.Ineligible, "ordinary command"),
        ):
            policy.probe(h.slug, REPO_ID, PR_NUMBER, HEAD)
        with patch.object(self, "current", deepcopy(self.original)):
            evidence = policy.probe(h.slug, REPO_ID, PR_NUMBER, HEAD)
        self.assertEqual((evidence["mode"], evidence["rescan_run"]), ("eligible", 41))
        with patch.object(
            h.pr, "handle_app", side_effect=AssertionError("unexpected App call")
        ):
            rc, retry = invoke("pull_request", 21, 2)
        self.assertEqual((rc, retry["original_job"], retry["rescan_run"]), (0, 32, 41))
        self.assertEqual(
            retry["approval_review_id"], self.rescan_outcome["approval_review_id"]
        )
        self.assertEqual(
            (retry["model_calls_started"], retry["publication_writes"]), (0, 0)
        )
        self.assertEqual(calls, [21, 41])
        self.assertEqual(
            before, (h.store.calls, h.pr.comments, h.pr.reviews, h.pr.check_runs)
        )
        # Earlier runners did not declare support, even for this exact failure.
        del first["consumer_provider_retry_version"]
        self.log_bytes = terminal(first)
        with self.assertRaisesRegex(policy.Ineligible, "predates provider-failure"):
            policy.probe(
                h.slug, REPO_ID, PR_NUMBER, HEAD, retry=(21, 2, "maintainer", BASE)
            )

    def test_rescan_receipt_cannot_be_reused_after_a_live_approval_change(self):
        self.provider_failure()
        self.assertEqual(self.probe(verify=True), "approved")
        read = self.log.side_effect
        withdrawals = []

        def withdraw(repo, job):
            result = read(repo, job)
            if job["run_id"] == 41:
                withdrawals.append(self.approval["id"])
                self.approval["state"] = "DISMISSED"
            return result

        self.log.side_effect = withdraw
        with self.assertRaisesRegex(policy.Ineligible, "No current App approval"):
            self.probe(verify=True)
        self.assertEqual(withdrawals, [self.approval["id"]])
        self.assertEqual(self.approval["state"], "DISMISSED")

    def test_actual_hosted_cli_receipt_never_constructs_a_coordinator_or_starts_analysis(
        self,
    ):
        self.legacy()
        operation = WorkflowOperation(HEAD, "review", lambda: None, base_sha=BASE)
        with (
            patch.object(
                runner,
                "V6CoordinatorClient",
                side_effect=AssertionError("lease not allowed"),
            ),
            patch.object(
                runner,
                "run_v6_pilot",
                side_effect=AssertionError("provider not allowed"),
            ),
        ):
            rc, receipt = self.cli("pull_request", operation)
            self.assertEqual(rc, 0)
            self.assertEqual(
                (
                    receipt["approval_review_id"],
                    receipt["model_calls_started"],
                    receipt["publication_writes"],
                ),
                (83, 0, 0),
            )
            self.assertEqual(receipt["reason"], "existing_native_approval_verified")
            self.assertEqual(json.loads((self.t / "cli.json").read_text()), receipt)
            self.approval["state"] = "DISMISSED"
            with self.assertRaises(ReviewInputError):
                self.cli("pull_request", operation)

    def test_first_attempt_preserves_red_and_commands_never_advertise_a_retry(
        self,
    ):
        operation = WorkflowOperation(HEAD, "review", lambda: None, base_sha=BASE)
        result = runner.V6PilotRunOutcome(
            status="hold",
            lease_released=True,
            coordinator_state="IDLE",
            diagnostic="v6_published_verdict_unverified",
        )
        with patch.object(runner, "run_v6_pilot", return_value=result):
            rc, data = self.cli("pull_request", operation, attempt=1)
            self.assertEqual(rc, 1)
            self.assertEqual(
                data["consumer_retry_binding"],
                policy.attestation(RID, 7, HEAD, BASE, 21),
            )
        command = WorkflowOperation(
            HEAD,
            "command",
            lambda: None,
            base_sha=BASE,
            source_id=99,
            command_body="@reviewsensei verify",
            command_kind="issue",
        )
        result = runner.V6PilotRunOutcome(
            status="completed", lease_released=True, approval_review_id=83
        )
        summary = self.t / "summary"
        self.assertEqual(self.probe(), "eligible")
        self.assertIn("Re-run failed jobs", summary.read_text())
        for current in (self.original, self.current):
            summary.write_text("")
            with (
                self.subTest(attempt=current["run_attempt"]),
                patch.object(self, "current", current),
                patch.object(runner, "run_v6_pilot", return_value=result),
                patch.object(policy, "api", side_effect=AssertionError("GitHub read")),
                patch.object(
                    policy,
                    "read_job_outcome",
                    side_effect=AssertionError("archive read"),
                ),
            ):
                rc, data = self.cli("issue_comment", command, attempt=1)
                self.assertEqual((rc, data["approval_review_id"]), (0, 83))
                notice = summary.read_text()
                self.assertIn("inspect-consumer", notice)
                self.assertNotIn("Re-run failed jobs", notice)
                self.assertNotIn("Re-run all jobs", notice)
                self.assertNotIn("has not been retried", notice)

    def test_bound_record_cannot_be_reused_for_another_pr_run_or_base(self):
        for field, wrong in (
            ("schema", True),
            ("attempt", True),
            ("pr", 9),
            ("base", TAG),
            ("head", TAG),
            ("run_id", 42),
            ("repository_id", 22),
        ):
            with self.subTest(field=field):
                binding = policy.attestation(RID, 7, HEAD, BASE, 21)
                binding[field] = wrong
                self.log_bytes = terminal(
                    dict(self.history, consumer_retry_binding=binding)
                )
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=True)

    def test_gh_subprocess_does_not_receive_provider_or_oidc_credentials(self):
        with patch.dict(
            os.environ,
            {
                "GITHUB_TOKEN": "test-read",
                "OPENAI_API_KEY": "not-forwarded",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "not-forwarded",
                "GH_DEBUG": "api",
            },
        ):
            env = policy.gh_env()
            self.assertEqual(env["GH_TOKEN"], "test-read")
            self.assertFalse(
                set(env)
                & {"OPENAI_API_KEY", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "GH_DEBUG"}
            )
