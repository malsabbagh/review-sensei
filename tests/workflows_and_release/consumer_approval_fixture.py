"""Shared offline GitHub state, signed outcomes and CLI entry points for recovery tests."""

import hashlib
import io
import json
import os
import unittest
import zipfile
from contextlib import redirect_stdout
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from review_sensei_github import consumer_approval as policy
from review_sensei_github import v6_pilot_runner as runner
from review_sensei_github.v6_recovery_ledger import effect_tag

from .test_approval_retry import (
    BASE,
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


class ConsumerApprovalFixture(unittest.TestCase):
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

    def recorded_outcome(self, repo, job, *, nonpublishing_success=False):
        self.assertEqual(repo, getattr(self, "log_repository", SLUG))
        if job["run_id"] == 21:
            raw = self.log_bytes
        elif job["run_id"] == 41:
            raw = self.rescan_log
        else:
            self.assertEqual(job["run_id"], 45)
            raw = self.rescan_bytes(self.other_result, at="00:04:00")
        archive = self.attempt_archive(raw, getattr(self, "post_step_log", b""))
        return policy.review_step_outcome(
            archive, job, nonpublishing_success=nonpublishing_success
        )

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
            query = parse_qs(urlsplit(path).query, strict_parsing=True)
            self.assertEqual(query["per_page"], ["100"])
            (event,) = query["event"]
            (branch,) = query["branch"]
            (created,) = query["created"]
            self.assertIn(event, {"issue_comment", "workflow_dispatch"})
            self.assertTrue(branch)
            self.assertTrue(created.startswith("<="))
            until = datetime.fromisoformat(created[2:])
            self.assertIsNotNone(until.tzinfo)
            all_runs = self.rescans["workflow_runs"]
            runs = [
                r
                for r in all_runs
                if r["event"] == event
                and r["head_branch"] == branch
                and datetime.fromisoformat(r["created_at"].replace("Z", "+00:00"))
                <= until
            ]
            return {
                "total_count": len(runs) + self.rescans["total_count"] - len(all_runs),
                "workflow_runs": runs[:100],
            }
        if path.startswith("pulls/7/reviews?"):
            query = parse_qs(urlsplit(path).query)
            page = int(query["page"][0])
            size = int(query["per_page"][0])
            self.assertIn(size, (1, 100))
            rows = [
                self.approval,
                *([self.later] if self.later else []),
                *self.other_publications,
            ]
            # Each GitHub read returns its own snapshot. A later dismissal
            # must be detected by a new read, never by aliased fixture state.
            return deepcopy(rows[size * (page - 1) : size * page])
        for review in (self.approval, self.later, *self.other_publications):
            if review and path == f"pulls/7/reviews/{review['id']}":
                return deepcopy(review)
        if path.startswith("check-runs/"):
            for check in self.checks["check_runs"]:
                if path == f"check-runs/{check['id']}":
                    return deepcopy(check)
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

    def ordinary_failure(self):
        # A pre-publication failure has no effect or receipt. Keep the
        # deferred-verdict fixture separate so its evidence cannot leak in.
        outcome = runner.V6PilotRunOutcome(
            status="hold",
            slot_key=SLOT,
            coordinator_state="IDLE",
            generation=1,
            lease_epoch=1,
            lease_released=True,
            diagnostic="credential_unavailable",
        ).to_dict()
        outcome["consumer_retry_binding"] = policy.attestation(RID, 7, HEAD, BASE, 21)
        return outcome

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
