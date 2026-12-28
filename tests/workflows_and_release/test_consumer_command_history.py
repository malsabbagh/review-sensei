"""Check which workflow attempts and overlapping commands can supply recovery evidence."""

import json
from copy import deepcopy
from dataclasses import replace
from itertools import product
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from review_sensei_github import consumer_approval as policy
from review_sensei_github import v6_pilot_runner as runner
from review_sensei_github.v6_workflow_event import WorkflowOperation

from .consumer_approval_fixture import (
    RID,
    SLOT,
    SLUG,
    TIME,
    USER,
    WORKFLOW,
    ConsumerApprovalFixture,
)
from .test_approval_retry import (
    BASE,
    HEAD,
    TAG,
)


class ConsumerCommandHistoryTest(ConsumerApprovalFixture):
    def test_draft_with_one_proven_zero_step_caller_does_not_compete(self):
        self.add_skipped_draft()
        draft = self.runs["workflow_runs"][0]
        for conclusion in ("skipped", "success"):
            with (
                self.subTest(conclusion=conclusion),
                patch.dict(draft, conclusion=conclusion),
            ):
                self.assertEqual(self.probe(), "conditional")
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
                self.probe(verify=verify), "approved" if verify else "conditional"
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
                self.probe(verify=verify), "approved" if verify else "conditional"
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
        self.assertEqual(
            (evidence["mode"], evidence["rescan_run"]), ("conditional", 41)
        )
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

    def test_step_timing_requires_the_complete_declared_writer_layout(self):
        self.provider_failure()
        self.rescans = {
            "total_count": 2,
            "workflow_runs": [dict(self.rescan, id=45), self.rescan],
        }
        plan, review = self.other_jobs["jobs"]
        steps = review["steps"]
        extra = dict(steps[6], name="Publish another result")
        wrapped = [
            {"name": "Set up job", "conclusion": "success"},
            *steps,
            {"name": "Post Set up Python", "conclusion": "skipped"},
            {
                "name": "Post Check out the same trusted policy as the planner",
                "conclusion": "success",
            },
            {"name": "Complete job", "conclusion": "success"},
        ]
        for verify, changes in product(
            (False, True),
            ({"completed_at": "2026-12-15T00:03:59Z"}, {"conclusion": "skipped"}),
        ):
            with patch.dict(steps[6], changes), patch.dict(review, steps=wrapped):
                self.assertEqual(
                    self.probe(verify=verify), "approved" if verify else "conditional"
                )
                for job, altered in (
                    (review, [extra, *steps]),
                    (review, [*steps, extra]),
                    (review, [*steps[:3], extra, *steps[3:]]),
                    (review, [*steps, dict(extra, name="Post another action")]),
                    (review, [*wrapped, wrapped[-1]]),
                    (review, [*steps[1:]]),
                    (plan, [extra]),
                ):
                    with (
                        self.subTest(
                            verify=verify,
                            changes=changes,
                            job=job["name"],
                            steps=[s["name"] for s in altered],
                        ),
                        patch.dict(job, steps=altered),
                        self.assertRaises(policy.Ineligible),
                    ):
                        self.probe(verify=verify)
        self.assertNotIn(
            45, [call.args[1]["run_id"] for call in self.log.call_args_list]
        )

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
        # A possible writer on an unsupported runner must still stop recovery.
        for verify in (False, True):
            with self.assertRaises(policy.Ineligible):
                self.probe(verify=verify, inspect=not verify)

        # Now exclude the writer by timing. Each malformed case changes
        # exactly one property of that independently accepted inventory.
        with patch.dict(step, completed_at="2026-12-15T00:03:59Z"):
            for verify in (False, True):
                self.assertEqual(
                    self.probe(verify=verify), "approved" if verify else "conditional"
                )
                for obj, changes in (
                    (other, {"steps": []}),
                    (other, {"steps": [step, step]}),
                    (self.other_jobs, {"total_count": 3}),
                    (other, {"head_sha": TAG}),
                    (other, {"run_attempt": True}),
                    (step, {"started_at": "2026-12-15T00:05:30Z"}),
                ):
                    with (
                        self.subTest(verify=verify, changes=changes),
                        patch.dict(obj, changes),
                        self.assertRaises(policy.Ineligible),
                    ):
                        self.probe(verify=verify, inspect=not verify)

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
                self.probe(verify=verify), "approved" if verify else "conditional"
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
            ):
                with (
                    self.subTest(verify=verify, prefix=prefix),
                    patch.dict(plan, conclusion="cancelled", steps=prefix),
                ):
                    self.assertEqual(
                        self.probe(verify=verify),
                        "approved" if verify else "conditional",
                    )
                    self.assertNotIn(
                        45, [c.args[1]["run_id"] for c in self.log.call_args_list]
                    )
                with (
                    self.subTest(verify=verify, prefix=prefix, plan="success"),
                    patch.dict(plan, conclusion="success", steps=prefix),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify)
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
            ):
                with (
                    self.subTest(verify=verify, invalid=invalid),
                    patch.dict(plan, conclusion="cancelled", steps=invalid),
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
                    self.probe(verify=verify), "approved" if verify else "conditional"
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
                            "approved" if verify else "conditional",
                        )
                    self.assertIn(
                        45, [call.args[1]["run_id"] for call in self.log.call_args_list]
                    )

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

    def test_filters_apply_before_the_command_history_page_limit(self):
        self.provider_failure()
        later = [
            dict(self.rescan, id=1000 + i, created_at="2026-12-15T00:04:01Z")
            for i in range(101)
        ]
        elsewhere = [
            dict(self.rescan, id=2000 + i, head_branch="unrelated") for i in range(101)
        ]
        rows = [*later, *elsewhere, self.rescan]
        self.rescans = {"total_count": len(rows), "workflow_runs": rows}
        self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
        self.assertEqual(self.probe(verify=True), "approved")
        # The cutoff is inclusive. A hundred other commands at exactly
        # that second exceed the shared allowance with the eligible run.
        for row in later[:100]:
            row["created_at"] = self.approval["submitted_at"]
        with self.assertRaisesRegex(policy.Ineligible, "Incomplete rescan history"):
            self.probe(verify=True)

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
        self.reads.clear()
        self.log.reset_mock()
        with self.assertRaisesRegex(policy.Ineligible, "Incomplete rescan history"):
            self.probe(verify=True)
        self.assertEqual(
            [
                parse_qs(urlsplit(path).query)["event"][0]
                for path, _ in self.reads
                if f"runs?head_sha={BASE}" in path
            ],
            ["issue_comment", "workflow_dispatch"],
        )
        candidates = {str(row["id"]) for row in self.rescans["workflow_runs"]}
        self.assertFalse(
            any(
                path.startswith("actions/jobs/")
                or (
                    path.startswith("actions/runs/")
                    and urlsplit(path).path.split("/")[2] in candidates
                )
                for path, _ in self.reads
            )
        )
        self.log.assert_called_once_with(SLUG, self.job)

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
        ):
            with self.subTest(changes=changes), patch.dict(obj, changes):
                for verify in (False, True):
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=verify)

        # Even a filtered response must be checked independently. Model
        # an inconsistent server response after applying its branch filter.
        def wrong_branch(path, **kwargs):
            result = deepcopy(self.read(path, **kwargs))
            if "event=issue_comment" in path:
                for row in result["workflow_runs"]:
                    if row["id"] == other["id"]:
                        row["head_branch"] = "different"
            return result

        with patch.object(policy, "api", wrong_branch):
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
                    self.probe(verify=verify), "approved" if verify else "conditional"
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
            prior_reads = []

            def dismiss_prior(path, **kwargs):
                row = deepcopy(self.read(path, **kwargs))
                if path == "pulls/7/reviews/81":
                    prior_reads.append(row)
                if path == "pulls/7/reviews/83":
                    approved["state"] = "DISMISSED"
                return row

            with patch.dict(approved, {}), patch.object(policy, "api", dismiss_prior):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(prior_reads[0]["state"], "APPROVED")
                self.assertEqual(prior_reads[-1]["state"], "DISMISSED")
                self.assertEqual(approved["state"], "DISMISSED")
                self.assertEqual(self.approval["state"], "APPROVED")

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
