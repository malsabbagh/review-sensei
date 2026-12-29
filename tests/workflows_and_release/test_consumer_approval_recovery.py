"""Exercise downstream recovery offline, including a synthetic two-run publication."""

import hashlib
import io
import json
import os
import shutil
import subprocess
import tomllib
import unittest
from contextlib import contextmanager, redirect_stdout
from copy import deepcopy
from dataclasses import replace
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch
from urllib.parse import urlsplit

import yaml
from review_sensei_github import consumer_approval as policy
from review_sensei_github import v6_pilot_runner as runner
from review_sensei_github.v6_recovery_ledger import CompletionReceiptRecord, effect_tag
from review_sensei_github.v6_workflow_event import WorkflowOperation

from review_sensei.errors import ReviewInputError

from .consumer_approval_fixture import (
    RID,
    SLOT,
    SLUG,
    TIME,
    USER,
    ConsumerApprovalFixture,
    terminal,
)
from .test_approval_retry import (
    BASE,
    BOT,
    HEAD,
    REPO,
    TAG,
)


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
        self.assertTrue(policy.known_plan(workflow["jobs"]["plan"]["steps"]))
        self.assertTrue(policy.known_step_layout(steps, policy.DECLARED_STEPS))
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


class ConsumerApprovalTest(ConsumerApprovalFixture):
    def nonpublishing_success(self):
        outcome = runner.V6PilotRunOutcome(
            status="skipped", slot_key=SLOT, diagnostic="v6_policy_writes_disabled"
        ).to_dict()
        outcome["consumer_retry_binding"] = policy.attestation(RID, 7, HEAD, BASE, 21)
        return outcome

    @contextmanager
    def successful_review(self):
        with (
            patch.dict(self.original, conclusion="success"),
            patch.dict(self.job, conclusion="success"),
            patch.dict(self.job["steps"][6], conclusion="success"),
            patch.object(
                self,
                "log_bytes",
                self.rescan_bytes(self.nonpublishing_success(), at="00:00:00"),
            ),
        ):
            yield

    def test_native_command_then_original_run_verifies_same_head_without_inference(
        self,
    ):
        self.assertEqual(self.probe(), "conditional")
        self.assertIn("has not been retried", (self.t / "summary").read_text())
        self.assertEqual(self.probe(verify=True), "approved")
        self.assertIn("No model", (self.t / "summary").read_text())
        self.assertIn(("actions/runs/21/attempts/1", SLUG), self.reads)
        self.assertEqual({repo for _, repo in self.reads}, {SLUG, REPO})
        self.log.assert_called_with(SLUG, self.job)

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
                self.assertEqual(self.probe(), "conditional")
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

    def test_approval_must_be_strictly_later_than_the_failure(self):
        self.provider_failure()
        self.approval["submitted_at"] = self.job["completed_at"]
        self.approval_effect["submitted_at"] = self.job["completed_at"]
        for verify in (False, True):
            with (
                self.subTest(verify=verify),
                self.assertRaisesRegex(
                    policy.Ineligible, "No current App approval after the failure"
                ),
            ):
                self.probe(verify=verify, inspect=not verify)

    def test_ambiguous_checks_and_tied_verdicts_are_rejected_by_inspect_and_retry(self):
        self.provider_failure()
        check = self.checks["check_runs"][0]
        with self.subTest(case="two_passing_checks"):
            with patch.dict(
                self.checks, total_count=2, check_runs=[check, dict(check, id=72)]
            ):
                for verify in (False, True):
                    with self.assertRaisesRegex(
                        policy.Ineligible, "Missing or ambiguous App check"
                    ):
                        self.probe(verify=verify, inspect=not verify)
        for state, tied_id in (
            ("DISMISSED", self.approval["id"] - 1),
            ("DISMISSED", self.approval["id"] + 1),
            ("CHANGES_REQUESTED", self.approval["id"] - 1),
            ("CHANGES_REQUESTED", self.approval["id"] + 1),
        ):
            tied = dict(
                self.approval,
                id=tied_id,
                state=state,
                submitted_at=self.approval["submitted_at"],
            )
            with (
                self.subTest(case="tied_verdict", state=state, tied_id=tied_id),
                patch.object(self, "other_publications", [tied]),
            ):
                for verify in (False, True):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=verify, inspect=not verify)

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

    def test_interrupted_upload_cannot_reclassify_a_failed_review_as_ordinary(self):
        self.provider_failure()
        operation = WorkflowOperation(HEAD, "review", lambda: None, base_sha=BASE)
        for conclusion in ("cancelled", "timed_out"):
            self.reads.clear()
            with (
                self.subTest(conclusion=conclusion),
                patch.dict(self.original, conclusion=conclusion),
                patch.dict(self.job, conclusion=conclusion),
                patch.dict(self.job["steps"][-1], conclusion="cancelled"),
                patch.object(
                    runner, "run_v6_pilot", side_effect=AssertionError("inference")
                ) as pilot,
                patch.object(
                    runner, "V6CoordinatorClient", side_effect=AssertionError("lease")
                ) as lease,
            ):
                self.assertEqual(self.job["steps"][6]["name"], policy.REVIEW)
                self.assertEqual(self.job["steps"][6]["conclusion"], "failure")
                with self.assertRaises(ReviewInputError) as error:
                    self.cli("pull_request", operation)
                self.assertEqual(
                    error.exception.diagnostic, "v6_retry_approval_unverified"
                )
                self.assertIn(
                    ("actions/runs/21/attempts/1/jobs?per_page=100", SLUG), self.reads
                )
                pilot.assert_not_called()
                lease.assert_not_called()
                # Success alone cannot replace the actual provider hold.
                with patch.dict(self.job["steps"][6], conclusion="success"):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=True)
                    self.log_bytes = self.rescan_bytes(
                        self.nonpublishing_success(), at="00:00:00"
                    )
                    self.assertEqual(self.probe(verify=True), "review")
                    self.log_bytes = terminal(self.original_outcome)

    def test_human_success_retry_requires_an_unspent_bound_nonpublication(self):
        skipped = self.nonpublishing_success()
        for change in (
            {"consumer_retry_binding": policy.attestation(RID, 7, HEAD, BASE, 22)},
            {
                "status": "analyzed",
                "diagnostic": None,
                "model_calls_started": 1,
                "operation_model_calls_total": 1,
            },
            {"receipt_record_id": "receipt:2"},
            {"operation_model_calls_total": "unknown"},
            {"generation": 1, "coordinator_state": "RECONCILING"},
            {"diagnostic": "unknown"},
        ):
            with self.subTest(change=change), self.successful_review():
                self.log_bytes = self.rescan_bytes(
                    dict(skipped, **change), at="00:00:00"
                )
                # A clean record elsewhere in the archive cannot replace it.
                self.post_step_log = self.rescan_bytes(skipped, at="00:00:00")
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=True)
        with self.successful_review():
            self.log_bytes = b""
            with self.assertRaises(policy.Ineligible):
                self.probe(verify=True)

    def test_only_a_verified_human_can_restart_an_interrupted_plan_only_run(self):
        plan = self.jobs["jobs"][0]
        self.jobs = {"total_count": 1, "jobs": [plan]}
        for conclusion, plan_result in product(
            ("cancelled", "timed_out"), ("success", "cancelled", "timed_out")
        ):
            with (
                self.subTest(conclusion=conclusion, plan=plan_result),
                patch.dict(self.original, conclusion=conclusion),
                patch.dict(plan, conclusion=plan_result),
            ):
                self.assertEqual(self.probe(verify=True), "review")
                with self.assertRaises(policy.Ineligible):
                    self.probe(inspect=True)
                with (
                    patch.dict(self.current, triggering_actor=BOT),
                    patch.dict(os.environ, TRIGGERING_ACTOR=BOT["login"]),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=True)
        with patch.dict(self.original, conclusion="cancelled"):
            for row, changes in (
                (self.jobs, {"total_count": 2}),
                (plan, {"name": "review / v6"}),
                (plan, {"name": "unknown"}),
                (plan, {"head_sha": TAG}),
                (plan, {"run_id": 45}),
                (plan, {"run_attempt": 2}),
                (plan, {"status": "in_progress"}),
                (plan, {"conclusion": "failure"}),
                (plan, {"conclusion": "skipped"}),
                (plan, {"conclusion": None}),
                (plan, {"steps": [{"name": policy.REVIEW}]}),
                (self.tag, {"verification": {"verified": False}}),
                (self.file, {"content": "bm90LXRoZS1jYWxsZXI="}),
                (self.current, {"referenced_workflows": []}),
            ):
                with (
                    self.subTest(changes=changes),
                    patch.dict(row, changes),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=True)
            for prefix in (
                [{"name": "Set up job"}],
                [{"name": "Set up job"}, {"name": policy.PLAN_STEPS[0]}],
                [
                    {"name": "Set up job"},
                    {"name": policy.PLAN_STEPS[0]},
                    {"name": policy.PLAN_STEPS[1]},
                    {"name": f"Post {policy.PLAN_STEPS[1]}"},
                    {"name": "Complete job"},
                ],
                [
                    {"name": "Set up job"},
                    {"name": policy.PLAN_STEPS[0]},
                    {"name": policy.PLAN_STEPS[1]},
                    {"name": policy.PLAN_STEPS[2]},
                    {"name": f"Post {policy.PLAN_STEPS[2]}"},
                    {"name": f"Post {policy.PLAN_STEPS[1]}"},
                    {"name": "Complete job"},
                ],
            ):
                for plan_result in ("cancelled", "timed_out"):
                    with (
                        self.subTest(prefix=prefix, plan=plan_result),
                        patch.dict(plan, conclusion=plan_result, steps=prefix),
                    ):
                        self.assertEqual(self.probe(verify=True), "review")
                        with self.assertRaises(policy.Ineligible):
                            self.probe(inspect=True)
                with (
                    self.subTest(prefix=prefix, plan="success"),
                    patch.dict(plan, conclusion="success", steps=prefix),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=True)
            for invalid in (
                [
                    {"name": "Set up job"},
                    {"name": policy.PLAN_STEPS[0]},
                    {"name": f"Post {policy.PLAN_STEPS[1]}"},
                ],
                [
                    {"name": "Set up job"},
                    {"name": policy.PLAN_STEPS[0]},
                    {"name": policy.PLAN_STEPS[2]},
                ],
                [
                    {"name": "Set up job"},
                    {"name": policy.PLAN_STEPS[0]},
                    {"name": f"Post {policy.PLAN_STEPS[0]}"},
                ],
                [
                    {"name": "Set up job"},
                    {"name": policy.PLAN_STEPS[0]},
                    {"name": policy.PLAN_STEPS[1]},
                    {"name": policy.PLAN_STEPS[2]},
                    {"name": f"Post {policy.PLAN_STEPS[1]}"},
                    {"name": f"Post {policy.PLAN_STEPS[2]}"},
                ],
            ):
                with (
                    self.subTest(invalid=invalid),
                    patch.dict(plan, conclusion="cancelled", steps=invalid),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=True)
        self.log.assert_not_called()

    def test_interrupted_before_scheduling_requires_verified_empty_history(self):
        self.jobs = {"total_count": 0, "jobs": []}
        for conclusion in ("cancelled", "timed_out"):
            with (
                self.subTest(conclusion=conclusion),
                patch.dict(self.original, conclusion=conclusion),
            ):
                self.assertEqual(self.probe(verify=True), "review")
                with self.assertRaises(policy.Ineligible):
                    self.probe(inspect=True)
                with (
                    patch.dict(self.current, triggering_actor=BOT),
                    patch.dict(os.environ, TRIGGERING_ACTOR=BOT["login"]),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=True)
                for row, changes in (
                    (self.jobs, {"total_count": 1}),
                    (self.jobs, {"total_count": False}),
                    (self.current, {"referenced_workflows": []}),
                    (self.tag, {"verification": {"verified": False}}),
                    (self.file, {"content": "bm90LXRoZS1jYWxsZXI="}),
                    (self.original, {"conclusion": "failure"}),
                ):
                    with (
                        self.subTest(changes=changes),
                        patch.dict(row, changes),
                        self.assertRaises(policy.Ineligible),
                    ):
                        self.probe(verify=True)
        self.log.assert_not_called()

    def test_ordinary_step_outcomes_require_the_signed_workflow(self):
        for outcome in ("success", "skipped", "skipped job"):
            changes = (
                {"conclusion": "skipped", "steps": []}
                if outcome == "skipped job"
                else {}
            )
            with (
                self.subTest(outcome=outcome),
                patch.object(
                    self,
                    "log_bytes",
                    self.rescan_bytes(self.nonpublishing_success(), at="00:00:00"),
                ),
                patch.dict(self.job["steps"][6], conclusion=outcome),
                patch.dict(self.job, changes),
            ):
                self.assertEqual(self.probe(verify=True), "review")
                if outcome == "success":
                    self.log.assert_called_once_with(
                        SLUG, self.job, nonpublishing_success=True
                    )
                    self.log.reset_mock()
                for row, invalid in (
                    (self.file, {"content": "bm90LXRoZS1jYWxsZXI="}),
                    (self.tag, {"verification": {"verified": False}}),
                    (self.original, {"referenced_workflows": []}),
                ):
                    with (
                        self.subTest(invalid=invalid),
                        patch.dict(row, invalid),
                        self.assertRaises(policy.Ineligible),
                    ):
                        self.probe(verify=True)
        self.log.assert_not_called()

    def test_only_confirmed_pre_review_setup_failure_can_restart_without_a_review_step(
        self,
    ):
        setup = [
            dict(s, status="completed", number=i)
            for i, s in enumerate(self.job["steps"][:6], start=2)
        ]
        setup[-1]["conclusion"] = "failure"
        setup[1]["conclusion"] = "skipped"
        start = dict(
            name="Set up job", status="completed", number=1, conclusion="success"
        )
        finish = dict(
            name="Complete job", status="completed", number=8, conclusion="success"
        )
        with patch.dict(self.job, steps=[start, *setup, finish]):
            self.assertEqual(self.probe(verify=True), "review")
            self.assertIn(("actions/jobs/32", SLUG), self.reads)
            with patch.dict(
                self.job,
                steps=[
                    start,
                    *setup,
                    dict(finish, name=f"Post {setup[4]['name']}"),
                    dict(finish, number=9, name=f"Post {setup[3]['name']}"),
                    dict(finish, number=10),
                ],
            ):
                self.assertEqual(self.probe(verify=True), "review")
            with patch.dict(
                self.job,
                steps=[
                    *setup[:4],
                    dict(setup[4], conclusion="failure"),
                    dict(setup[5], conclusion="skipped"),
                ],
            ):
                self.assertEqual(self.probe(verify=True), "review")
            with (
                patch.dict(self.jobs["jobs"][0], conclusion="failure"),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=True)

            def conflicting_job(path, **kwargs):
                row = self.read(path, **kwargs)
                if path == "actions/jobs/32":
                    return dict(
                        row,
                        steps=[
                            *row["steps"],
                            dict(finish, name=policy.REVIEW, conclusion="failure"),
                        ],
                    )
                return row

            with (
                patch.object(policy, "api", conflicting_job),
                self.assertRaisesRegex(
                    policy.Ineligible, "Original review job changed"
                ),
            ):
                self.probe(verify=True)
            with self.assertRaises(policy.Ineligible):
                self.probe(inspect=True)
            with (
                patch.dict(self.current, triggering_actor=BOT),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=True)
            with (
                patch.dict(self.tag, verification={"verified": False}),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=True)
            for name, invalid in (
                ("no failure", [start, *setup[:-1]]),
                (
                    "incomplete",
                    [start, *setup[:-1], dict(setup[-1], status="in_progress")],
                ),
                (
                    "unrecognized failure",
                    [start, *setup[:-1], dict(setup[-1], name="unknown")],
                ),
                ("missing step", [start, *setup[1:]]),
                ("duplicate failure", [start, *setup, setup[-1]]),
                (
                    "two failures",
                    [start, *setup[:4], dict(setup[4], conclusion="failure"), setup[5]],
                ),
                (
                    "missing validation",
                    [start, dict(setup[0], conclusion="skipped"), *setup[1:]],
                ),
                (
                    "later execution",
                    [start, *setup, dict(finish, name=policy.DECLARED_STEPS[-1])],
                ),
                (
                    "failed review",
                    [
                        start,
                        *setup,
                        dict(finish, name=policy.REVIEW, conclusion="failure"),
                    ],
                ),
            ):
                with (
                    self.subTest(case=name),
                    patch.dict(self.job, steps=invalid),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=True)
        self.log.assert_not_called()

    def test_job_start_must_match_the_inventory_before_accepting_a_rescan(self):
        self.provider_failure()

        def conflicting_job(path, **kwargs):
            row = self.read(path, **kwargs)
            if path == "actions/jobs/32":
                return dict(row, started_at="2026-12-15T00:00:01Z")
            return row

        with patch.object(policy, "api", conflicting_job):
            for verify in (False, True):
                with (
                    self.subTest(verify=verify),
                    self.assertRaisesRegex(
                        policy.Ineligible, "Original review job changed"
                    ),
                ):
                    self.probe(verify=verify, inspect=not verify)

    def test_interrupted_attempt_needs_an_unambiguous_review_step(self):
        self.provider_failure()
        steps = self.job["steps"]
        with patch.dict(self.original, conclusion="cancelled"):
            for case, changes in (
                ("missing", {"steps": steps[:6] + steps[7:]}),
                ("incomplete", {"status": "in_progress"}),
                (
                    "duplicate",
                    {"steps": [*steps, dict(steps[6], conclusion="success")]},
                ),
                (
                    "cancelled review",
                    {"steps": [dict(steps[6], conclusion="cancelled")]},
                ),
            ):
                with (
                    self.subTest(case=case),
                    patch.dict(self.job, changes),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=True)
            with patch.dict(self.job, conclusion="skipped", steps=[]):
                self.assertEqual(self.probe(verify=True), "review")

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
        self.assertEqual(self.probe(), "conditional")
        self.assertIn(
            "conditional on the trusted retry budget", (self.t / "summary").read_text()
        )
        report = json.loads(self.probe(inspect=True))
        self.assertEqual(
            (report["candidate_method"], report["model_calls"], report["writes"]),
            ("rerun-all-after-channel-update", 0, 0),
        )
        self.assertEqual(self.probe(verify=True), "approved")
        self.log.assert_called_with(SLUG, self.job)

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

    def test_recovery_cannot_mark_a_third_attempt_green_for_bots_or_humans(self):
        for user in (USER, BOT):
            self.current.update(triggering_actor=user, run_attempt=3)
            with (
                patch.dict(os.environ, TRIGGERING_ACTOR=user["login"]),
                self.assertRaisesRegex(policy.Ineligible, "attempt two"),
            ):
                self.probe(verify=True, attempt=3)

    def test_ordinary_review_from_attempt_one_is_limited_to_attempt_two(self):
        plan = self.jobs["jobs"][0]
        self.jobs = {"total_count": 1, "jobs": [plan]}
        with (
            patch.dict(self.original, conclusion="cancelled"),
            patch.dict(plan, conclusion="cancelled", steps=[{"name": "Set up job"}]),
        ):
            self.assertEqual(self.probe(verify=True, attempt=2), "review")
            with (
                patch.dict(self.current, triggering_actor=USER, run_attempt=3),
                patch.dict(os.environ, TRIGGERING_ACTOR=USER["login"]),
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

    def test_unqualified_historical_source_cannot_restart_inference(self):
        self.legacy()
        self.tag["object"]["sha"] = "e" * 40
        with self.assertRaises(policy.Ineligible):
            self.probe(verify=True)
        self.log.assert_called_with(SLUG, self.job)

    def test_small_archive_requires_a_settled_nonpublishing_ordinary_retry(self):
        original = self.ordinary_failure()
        for changes in (
            {"lease_released": False},
            {"coordinator_state": "RECONCILING"},
            {"approval_review_id": 83},
            {"published_review_verdict": 1},
            {"diagnostic": "   "},
            {"status": "paused"},
            {"receipt_record_id": "receipt:1"},
            {"github_effect_id": 42},
            {"missing_evidence": ["publication"]},
            {"post_delivery_diagnostics": ["write_unconfirmed"]},
            {"model_calls_started": "unknown"},
            {"operation_model_calls_total": 1},
        ):
            with self.subTest(changes=changes):
                self.log_bytes = terminal(dict(original, **changes))
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=True)
        self.assertFalse((self.t / "summary").exists())

    def test_ordinary_authorized_retry_of_unrelated_failure_is_not_an_approval(self):
        self.log_bytes = terminal(self.ordinary_failure())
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
                with self.successful_review():
                    self.assertEqual(self.probe(verify=True), "review")
                with patch.dict(self.job["steps"][6], conclusion="skipped"):
                    self.assertEqual(self.probe(verify=True), "review")
                with patch.object(
                    self,
                    "log_bytes",
                    terminal(self.ordinary_failure()),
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
                    self.successful_review(),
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

    def test_ordinary_retry_carries_probe_spend_into_both_github_transports(self):
        # The original review step succeeded. A human retry must classify
        # the actual first attempt before entering ordinary review.
        review = WorkflowOperation(HEAD, "review", MagicMock(), base_sha=BASE)
        config = self.t / ".reviewsensei.yml"
        # Retain four transport reads after authentication, a job read and
        # the two requests for the first attempt's numbered step archive.
        limit = 19 + 1 + 2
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
            self.successful_review(),
            patch.object(runner, "run_v6_pilot", side_effect=exercise),
            patch("urllib.request.OpenerDirector.open", side_effect=open_fixture),
            self.assertRaisesRegex(ReviewInputError, "request limit"),
        ):
            self.cli("pull_request", review)
        review.verify.assert_called_once_with()
        for revision in (HEAD, BASE):
            self.assertEqual(
                self.reads.count((f"contents/{policy.CALLER}?ref={revision}", SLUG)), 1
            )
        self.assertEqual(self.reads.count(("git/tags/" + self.tag["sha"], REPO)), 1)
        self.assertEqual(
            [urlsplit(url).path for url in reads], ["/user", "/installation"] * 2
        )
        self.log.assert_called_once_with(SLUG, self.job, nonpublishing_success=True)
        self.assertEqual(
            len(reads)
            + len(self.reads)
            + 2 * self.log.call_count
            + 2 * runner.EVENT_READ_ATTEMPTS,
            limit,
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
            self.log.assert_called_once_with(SLUG, self.job, nonpublishing_success=True)
            allowance = (
                limit
                - len(self.reads)
                - 2 * self.log.call_count
                - 2 * runner.EVENT_READ_ATTEMPTS
            )
            self.assertGreater(allowance, available)
            for _ in range(allowance - available):
                workflow_token_transport.request("GET", "/user")
            self.assertIsNotNone(config.usage_caller_allowance)
            self.assertEqual(
                config.usage_caller_allowance(), available - runner.EVENT_READ_ATTEMPTS
            )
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
            self.log.reset_mock()
            calls.clear()
            with (
                self.subTest(available=available),
                self.successful_review(),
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

    def test_inspection_cannot_promise_an_unknown_installed_request_budget(self):
        self.provider_failure()
        (self.t / ".reviewsensei.yml").write_text("schema: 1\napi_request_limit: 20\n")
        report = json.loads(self.probe(inspect=True))
        self.assertEqual(report["mode"], "conditional")
        self.assertEqual(report["condition"], "trusted-retry-budget-unverified")
        self.assertNotIn("method", report)
        self.assertEqual(report["candidate_method"], "rerun-failed-job")
        self.assertGreater(report["inspection_requests"], 20 - 6)
        self.assertEqual((report["model_calls"], report["writes"]), (0, 0))
        self.assertNotIn("Re-run failed jobs", policy.describe(report))
        with (
            patch.object(
                runner, "V6CoordinatorClient", side_effect=AssertionError("lease")
            ),
            patch.object(runner, "run_v6_pilot", side_effect=AssertionError("model")),
            self.assertRaisesRegex(ReviewInputError, "request limit"),
        ):
            self.cli(
                "pull_request",
                WorkflowOperation(HEAD, "review", lambda: None, base_sha=BASE),
            )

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
        # The runner returned zero and actually published a blocking verdict.
        # Interrupted diagnostics must not turn that write into new inference.
        for conclusion in ("success", "failure", "cancelled", "timed_out"):
            with (
                self.subTest(cleanup=conclusion),
                self.successful_review(),
                patch.dict(self.original, conclusion=conclusion),
                patch.dict(self.job, conclusion=conclusion),
                patch.dict(self.job["steps"][-1], conclusion=conclusion),
                patch.object(
                    self, "log_bytes", self.rescan_bytes(published, at="00:00:00")
                ),
                patch.object(
                    runner, "run_v6_pilot", side_effect=AssertionError("inference")
                ) as pilot,
                patch.object(
                    runner, "V6CoordinatorClient", side_effect=AssertionError("lease")
                ) as lease,
            ):
                with self.assertRaises(ReviewInputError) as rejected:
                    self.cli("pull_request", review)
                self.assertEqual(
                    rejected.exception.diagnostic, "v6_retry_approval_unverified"
                )
                pilot.assert_not_called()
                lease.assert_not_called()
        self.assertEqual(self.reads.count(("actions/jobs/32", SLUG)), 4)
        command_start = len(self.reads)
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
                        self.probe(verify=verify),
                        "approved" if verify else "conditional",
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
        self.assertEqual(self.reads[command_start:].count(("actions/jobs/32", SLUG)), 4)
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
            if (
                path
                == f"pulls/{PR_NUMBER}/reviews?per_page=1&page={len(h.pr.reviews) + 1}"
            ):
                return []
            if path.startswith(f"commits/{HEAD}/check-runs?app_id={APP_ID}&"):
                checks = [dict(c, pull_requests=[h.pull]) for c in h.pr.check_runs]
                return {"total_count": len(checks), "check_runs": checks}
            for check in h.pr.check_runs:
                if path == f"check-runs/{check['id']}":
                    return dict(check, pull_requests=[deepcopy(h.pull)])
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
        self.assertEqual(
            (evidence["mode"], evidence["rescan_run"]), ("conditional", 41)
        )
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
        self.assertEqual(self.probe(), "conditional")
        self.assertIn("conditional on the trusted retry budget", summary.read_text())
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
