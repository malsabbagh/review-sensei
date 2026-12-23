"""Run the actual approval-only entry points without network, credentials or inference."""

import base64
import contextlib
import io
import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/retry_approved_review.py"
CALLER = ".github/workflows/review-sensei-review.yml"
HEAD, BASE, TAG = "a" * 40, "b" * 40, "c" * 40
REPO = "malsabbagh/review-sensei"
REPOSITORY = {"id": 1336322077}
APP = {"login": "reviewsensei[bot]", "id": 317764649, "type": "Bot"}
BOT = {"login": "github-actions[bot]", "id": 41898282, "type": "Bot"}
MARKER = "Route ReviewSensei approval-only retry v1"


def workflow(name):
    return yaml.load(
        (ROOT / f".github/workflows/review-sensei-{name}.yml").read_text(),
        Loader=yaml.BaseLoader,
    )


class GitHub:
    def __init__(self, mode, base_ref="main"):
        self.mode = mode
        self.posts = []
        pr = {
            "number": 7,
            "head": {"sha": HEAD, "repo": REPOSITORY},
            "base": {"sha": BASE, "repo": REPOSITORY, "ref": base_ref},
        }
        self.live = dict(deepcopy(pr), state="open", draft=False)
        common = {
            "repository": REPOSITORY,
            "head_repository": REPOSITORY,
            "head_sha": HEAD,
            "status": "completed",
            "run_attempt": 1,
            "pull_requests": [pr],
        }
        self.listener = dict(
            deepcopy(common),
            id=11,
            workflow_id=452939005,
            path=".github/workflows/review-sensei-app-approval.yml",
            event="pull_request_review",
            actor=APP,
            triggering_actor=APP,
            display_title="ReviewSensei App PR 7 review 83",
            conclusion="success",
        )
        self.run = dict(
            deepcopy(common),
            id=21,
            workflow_id=357112209,
            event="pull_request",
            path=CALLER,
            conclusion="failure",
            referenced_workflows=[
                {
                    "path": f"{REPO}/.github/workflows/review-sensei-v6.yml@v6",
                    "ref": "refs/tags/v6",
                    "sha": TAG,
                }
            ],
        )
        self.runs = {"total_count": 1, "workflow_runs": [self.run]}
        self.next_runs = None
        self.current = deepcopy(self.run)
        if mode == "verify":
            self.current.update(
                run_attempt=2,
                triggering_actor=BOT,
                status="in_progress",
                conclusion=None,
            )
        self.job = {
            "id": 32,
            "run_id": 21,
            "head_sha": HEAD,
            "run_attempt": 1,
            "labels": ["ubuntu-latest"],
            "name": "review / v6",
            "conclusion": "failure",
            "status": "completed",
            "completed_at": "2026-12-15T00:00:00Z",
            "steps": [
                {"name": s["name"], "conclusion": outcome}
                for s, outcome in zip(
                    workflow("v6")["jobs"]["v6"]["steps"],
                    ["success"] * 6 + ["failure", "skipped", "skipped"],
                    strict=True,
                )
            ],
        }
        plan = dict(
            self.job, id=31, name="review / plan", conclusion="success", steps=[]
        )
        self.jobs = {"total_count": 2, "jobs": [plan, self.job]}
        self.tag = {
            "sha": TAG,
            "tag": "v6",
            "object": {"type": "commit", "sha": "d" * 40},
            "verification": {"verified": True},
        }
        self.file = {
            "type": "file",
            "encoding": "base64",
            "content": base64.b64encode((ROOT / CALLER).read_bytes()).decode(),
        }
        self.verifier = dict(
            self.file, content=base64.encodebytes(SCRIPT.read_bytes()).decode()
        )
        self.skipped = {
            "total_count": 1,
            "jobs": [
                dict(plan, run_id=20, name="review", conclusion="skipped", steps=[])
            ],
        }
        self.approval = {
            "id": 83,
            "user": APP,
            "state": "APPROVED",
            "commit_id": HEAD,
            "submitted_at": "2026-12-15T00:04:00Z",
        }
        self.reviews = [
            [dict(self.approval, id=82, state="CHANGES_REQUESTED")],
            [self.approval],
        ]
        self.check = {
            "name": "ReviewSensei",
            "app": {"id": 4619866},
            "head_sha": HEAD,
            "status": "completed",
            "conclusion": "success",
            "pull_requests": [deepcopy(pr)],
            "external_id": "reviewsensei-review-v1",
        }
        self.checks = {"total_count": 1, "check_runs": [self.check]}
        self.env = {
            "GITHUB_RUN_ATTEMPT": "2" if mode == "verify" else "1",
            "GITHUB_RUN_ID": "21",
            "APPROVAL_RUN_ID": "11",
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_REPOSITORY_ID": "1336322077",
            "GITHUB_EVENT_NAME": "pull_request" if mode == "verify" else "workflow_run",
            "TRIGGERING_ACTOR": BOT["login"],
            "PR_NUMBER": "7",
            "PR_HEAD": HEAD,
            "PR_BASE": BASE,
            "GITHUB_BASE_REF": base_ref,
        }

    def add_run(self, **updates):
        other = dict(deepcopy(self.run), id=20, **updates)
        self.runs["workflow_runs"].insert(0, other)
        self.runs["total_count"] += 1
        return other

    def gh(self, args, **kwargs):
        assert (
            args[:2] == ["gh", "api"] and kwargs["check"] and kwargs["capture_output"]
        )
        path = args[-1].removeprefix(f"repos/{REPO}/")
        if "POST" in args:
            self.posts.append(path)
            return subprocess.CompletedProcess(args, 0)
        if path.endswith("/reviews?per_page=100"):
            assert args[2:-1] == ["--paginate", "--slurp"]
        else:
            assert not args[2:-1]
        value = {
            "actions/runs/11": self.listener,
            "actions/runs/21": self.current,
            f"actions/workflows/357112209/runs?event=pull_request&head_sha={HEAD}&per_page=100": self.runs,
            "actions/runs/21/attempts/1/jobs?per_page=100": self.jobs,
            "actions/runs/20/attempts/1/jobs?per_page=100": self.skipped,
            f"contents/scripts/ci/retry_approved_review.py?ref={'d' * 40}": self.verifier,
            f"contents/{CALLER}?ref={HEAD}": self.file,
            f"contents/{CALLER}?ref={BASE}": self.file,
            f"git/tags/{TAG}": self.tag,
            "pulls/7": self.live,
            "pulls/7/reviews?per_page=100": self.reviews,
            f"commits/{HEAD}/check-runs?app_id=4619866&check_name=ReviewSensei&filter=latest&per_page=100": self.checks,
        }[path]
        if value is self.runs and self.next_runs is not None:
            self.runs = self.next_runs
        if isinstance(value, Exception):
            raise value
        return subprocess.CompletedProcess(args, 0, json.dumps(value))

    def execute(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary"
            with (
                patch.dict(
                    os.environ, self.env, clear=True, GITHUB_STEP_SUMMARY=str(summary)
                ),
                patch.object(sys, "argv", [str(SCRIPT), self.mode]),
                patch("subprocess.run", side_effect=self.gh),
                contextlib.redirect_stdout(io.StringIO()) as output,
            ):
                runpy.run_path(str(SCRIPT), run_name="__main__")
            return (
                output.getvalue().strip(),
                summary.read_text() if summary.exists() else "",
            )


class ApprovalRetryTest(unittest.TestCase):
    def test_stacked_and_release_bases_retry_only_the_original_job(self):
        for ref in ("codex/autofix-820-hosted-preview", "release/6.2"):
            with self.subTest(ref=ref):
                request = GitHub("request", ref)
                self.assertIn("Requested approval-only retry", request.execute()[0])
                self.assertEqual(request.posts, ["actions/jobs/32/rerun"])
                retry = GitHub("verify", ref)
                self.assertEqual(retry.execute()[0], "approved")
                self.assertFalse(retry.posts)

    def test_old_pinned_verifier_supports_only_main(self):
        for ref in ("main", "stack/parent"):
            github = GitHub("request", ref)
            github.verifier["content"] = base64.b64encode(b"old verifier").decode()
            github.execute()
            self.assertEqual(
                github.posts, ["actions/jobs/32/rerun"] if ref == "main" else []
            )
        for change in (
            lambda g: g.tag["object"].update(sha="main"),
            lambda g: g.verifier.update(type="symlink"),
            lambda g: g.verifier.update(encoding="other"),
            lambda g: g.file.update(content=""),
        ):
            github = GitHub("request", "stack/parent")
            change(github)
            self.assertIn("No retry", github.execute()[0])
            self.assertFalse(github.posts)

    def test_retarget_at_same_commit_invalidates_each_binding(self):
        for mode in ("request", "verify"):
            for source in ("live", "check", "current", "listener", "run", "event"):
                if (mode == "request" and source == "event") or (
                    mode == "verify" and source == "listener"
                ):
                    continue
                with self.subTest(mode=mode, source=source):
                    github = GitHub(mode, "stack/parent")
                    if source == "event":
                        github.env["GITHUB_BASE_REF"] = "main"
                    elif source == "live":
                        github.live["base"]["ref"] = "main"
                    else:
                        getattr(github, source)["pull_requests"][0]["base"]["ref"] = (
                            "main"
                        )
                    if mode == "request":
                        self.assertIn("No retry", github.execute()[0])
                    else:
                        with self.assertRaises(SystemExit):
                            github.execute()
                    self.assertFalse(github.posts)

    def test_completed_prior_base_and_skipped_draft_do_not_mask_current_run(self):
        for mode in ("request", "verify"):
            for prior in ("prior-ref", "prior-sha", "draft"):
                with self.subTest(mode=mode, prior=prior):
                    github = GitHub(mode, "stack/parent")
                    old = github.add_run()
                    if prior == "draft":
                        old.update(conclusion="skipped")
                    elif prior == "prior-ref":
                        old["pull_requests"][0]["base"]["ref"] = "stack/earlier"
                    else:
                        old["pull_requests"][0]["base"]["sha"] = TAG
                    output, _ = github.execute()
                    if mode == "request":
                        self.assertEqual(github.posts, ["actions/jobs/32/rerun"])
                    else:
                        self.assertEqual(output, "approved")
                        self.assertFalse(github.posts)

    def test_ambiguous_active_or_unproven_skips_fail_closed(self):
        for change in (
            lambda g: g.add_run(),
            lambda g: g.add_run(conclusion="success"),
            lambda g: g.add_run(status="queued", conclusion=None),
            lambda g: g.add_run(status="in_progress", conclusion=None)["pull_requests"][
                0
            ]["base"].update(ref="main"),
            lambda g: g.add_run(pull_requests=[]),
            lambda g: g.add_run(conclusion="skipped", run_attempt=2),
            lambda g: (
                g.add_run(conclusion="skipped"),
                g.skipped["jobs"][0].update(steps=[{}]),
            ),
            lambda g: (
                g.add_run(conclusion="skipped"),
                g.skipped["jobs"][0].update(run_id=33),
            ),
        ):
            for mode in ("request", "verify"):
                with self.subTest(mode=mode, line=change.__code__.co_firstlineno):
                    github = GitHub(mode, "stack/parent")
                    change(github)
                    if mode == "request":
                        self.assertIn("No retry", github.execute()[0])
                    else:
                        with self.assertRaises(SystemExit):
                            github.execute()
                    self.assertFalse(github.posts)

    def test_new_run_during_approval_lookup_blocks_post(self):
        github = GitHub("request")
        github.next_runs = {
            "total_count": 2,
            "workflow_runs": [github.run, dict(github.run, id=22, status="queued")],
        }
        self.assertIn("No retry", github.execute()[0])
        self.assertFalse(github.posts)

    def test_one_request_to_original_job_then_read_only_retry(self):
        original = GitHub("request")
        self.assertIn("Requested approval-only retry", original.execute()[0])
        self.assertEqual(original.posts, ["actions/jobs/32/rerun"])
        original.current.update(run_attempt=2, status="queued")
        self.assertIn("No retry", original.execute()[0])
        self.assertEqual(original.posts, ["actions/jobs/32/rerun"])
        retry = GitHub("verify")
        mode, summary = retry.execute()
        self.assertEqual(mode, "approved")
        self.assertIn(HEAD, summary)
        self.assertFalse(retry.posts)

    def test_request_rejects_unrelated_or_unenrolled_jobs(self):
        for change in (
            lambda g: g.listener.update(workflow_id=1),
            lambda g: g.listener.update(path="another.yml"),
            lambda g: g.listener.update(actor=BOT),
            lambda g: g.listener.update(conclusion="skipped"),
            lambda g: g.listener.update(
                display_title="ReviewSensei App PR 7 review 81"
            ),
            lambda g: g.listener.update(head_repository={"id": 1}),
            lambda g: g.listener["pull_requests"][0].update(number=8),
            lambda g: g.run.update(event="issue_comment"),
            lambda g: g.run.update(path="another.yml"),
            lambda g: g.run.update(workflow_id=1),
            lambda g: g.run.update(run_attempt=2),
            lambda g: g.run.update(conclusion="success"),
            lambda g: g.run["referenced_workflows"][0].update(path="other@v6"),
            lambda g: g.runs.update(total_count=2),
            lambda g: g.file.update(content=""),
            lambda g: g.tag["verification"].update(verified=False),
            lambda g: g.jobs.update(total_count=3),
            lambda g: g.job.update(run_id=1),
            lambda g: g.job.update(name="some-other-job"),
            lambda g: g.job.update(labels=["self-hosted"]),
            lambda g: g.job["steps"].pop(0),
            lambda g: g.job["steps"][2].update(conclusion="skipped"),
            lambda g: g.job["steps"][6].update(name="Another review"),
            lambda g: g.job["steps"][6].update(conclusion="cancelled"),
            lambda g: g.job["steps"].append(dict(g.job["steps"][2])),
            lambda g: g.job["steps"].append(
                dict(g.job["steps"][6], conclusion="success")
            ),
            lambda g: g.job["steps"].reverse(),
            lambda g: g.job["steps"].insert(
                3, {"name": "Unknown step", "conclusion": "success"}
            ),
        ):
            with self.subTest(line=change.__code__.co_firstlineno):
                github = GitHub("request")
                change(github)
                self.assertIn("No retry", github.execute()[0])
                self.assertFalse(github.posts)

    def test_both_sides_require_live_unique_exact_head_and_base(self):
        for change in (
            lambda g: g.current["pull_requests"].append(g.live),
            lambda g: g.approval.update(state="DISMISSED"),
            lambda g: g.approval.update(user=BOT),
            lambda g: g.approval.update(commit_id=TAG),
            lambda g: g.approval.update(submitted_at="2026-12-14T23:59:00Z"),
            lambda g: g.reviews.append(
                [dict(g.approval, id=84, state="CHANGES_REQUESTED")]
            ),
            lambda g: g.live["head"].update(sha=TAG),
            lambda g: g.live["base"].update(sha=TAG),
            lambda g: g.live["head"].update(repo={"id": 1}),
            lambda g: g.live["base"].update(repo={"id": 1}),
            lambda g: g.live["base"].update(ref=""),
            lambda g: g.live.update(draft=True),
            lambda g: g.check.update(conclusion="failure"),
            lambda g: g.check.update(status="queued"),
            lambda g: g.check.update(app={"id": 1}),
            lambda g: g.check.update(head_sha=TAG),
            lambda g: g.check["pull_requests"].append(dict(g.live, number=8)),
            lambda g: g.checks.update(total_count=2),
        ):
            with self.subTest(line=change.__code__.co_firstlineno):
                for mode in ["request", "verify"]:
                    github = GitHub(mode)
                    change(github)
                    if mode == "request":
                        self.assertIn("No retry", github.execute()[0])
                    else:
                        with self.assertRaises(SystemExit):
                            github.execute()
                    self.assertFalse(github.posts)

    def test_unknown_automation_or_failed_read_cannot_restart_inference(self):
        for change in (
            lambda g: g.current.update(triggering_actor=APP),
            lambda g: g.current.update(triggering_actor=dict(BOT, id=1)),
            lambda g: g.current.update(triggering_actor=dict(BOT, type="User")),
            lambda g: g.env.update(TRIGGERING_ACTOR="maintainer"),
            lambda g: g.env.update(PR_HEAD=TAG),
            lambda g: g.env.update(PR_BASE=TAG),
            lambda g: g.env.update(PR_NUMBER="42"),
            lambda g: (
                g.env.update(GITHUB_RUN_ATTEMPT="3"),
                g.current.update(run_attempt=3),
            ),
            lambda g: setattr(g, "checks", subprocess.CalledProcessError(1, "gh")),
            lambda g: setattr(g, "current", subprocess.TimeoutExpired("gh", 30)),
        ):
            with self.subTest(line=change.__code__.co_firstlineno):
                github = GitHub("verify")
                change(github)
                with self.assertRaises(SystemExit):
                    github.execute()
                self.assertFalse(github.posts)
        human = GitHub("verify")
        human.env.update(TRIGGERING_ACTOR="maintainer")
        human.current.update(
            triggering_actor={"login": "maintainer", "type": "User", "id": 1}
        )
        self.assertEqual(human.execute(), ("review", ""))
        self.assertFalse(human.posts)

    def test_privilege_and_execution_boundaries(self):
        writer = workflow("approval-retry")
        self.assertEqual(
            writer["on"],
            {
                "workflow_run": {
                    "workflows": ["ReviewSensei App approval"],
                    "types": ["completed"],
                }
            },
        )
        self.assertEqual(writer["permissions"], {})
        job = writer["jobs"]["retry"]
        self.assertEqual(
            job["permissions"],
            {
                "actions": "write",
                "contents": "read",
                "checks": "read",
                "pull-requests": "read",
            },
        )
        # Require the complete conjunction before admitting an Actions writer.
        # The Python request handler independently validates live API data.
        guard = " ".join(job["if"].split()).split(" && ")
        self.assertCountEqual(
            guard,
            [
                "github.repository == 'malsabbagh/review-sensei'",
                "github.repository_id == '1336322077'",
                "github.ref == 'refs/heads/main'",
                "github.run_attempt == '1'",
                "github.event.workflow_run.workflow_id == 452939005",
                "github.event.workflow_run.path == "
                "'.github/workflows/review-sensei-app-approval.yml'",
                "github.event.workflow_run.event == 'pull_request_review'",
                "github.event.workflow_run.head_repository.id == 1336322077",
                "github.event.workflow_run.actor.id == 317764649",
                "github.event.workflow_run.run_attempt == 1",
                "github.event.workflow_run.conclusion == 'success'",
            ],
        )
        self.assertEqual(job["concurrency"]["cancel-in-progress"], "false")
        checkout, request = job["steps"]
        self.assertEqual(checkout["with"]["ref"], "${{ github.sha }}")
        self.assertEqual(checkout["with"]["persist-credentials"], "false")
        self.assertEqual(
            request["run"], "python3 -I scripts/ci/retry_approved_review.py request"
        )
        callee = workflow("v6")["jobs"]["v6"]
        self.assertEqual(callee["permissions"]["actions"], "read")
        steps = callee["steps"]
        route = next(i for i, s in enumerate(steps) if s["name"] == MARKER)
        self.assertEqual(steps[route - 1]["with"]["ref"], "${{ job.workflow_sha }}")
        self.assertEqual(
            steps[route]["env"]["TRIGGERING_ACTOR"], "${{ github.triggering_actor }}"
        )
        for step in steps[route + 1 :]:
            self.assertIn(
                "steps.retry.outputs.mode == 'review'", step["if"], step["name"]
            )
        self.assertNotIn("secrets.", str(steps[: route + 1]))

    @unittest.skipIf(os.name == "nt", "Actions runs this script on Linux")
    def test_shell_never_falls_through_to_review_on_verifier_error(self):
        script = next(
            s["run"]
            for s in workflow("v6")["jobs"]["v6"]["steps"]
            if s["name"] == MARKER
        )
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "output"
            env = dict(
                GitHub("verify").env, PATH=os.environ["PATH"], GITHUB_OUTPUT=str(output)
            )
            verifier = Path(tmp) / "retry-source/scripts/ci/retry_approved_review.py"
            verifier.parent.mkdir(parents=True)
            for code, route in [
                ("raise SystemExit(1)", ""),
                ("pass", ""),
                ("print('unknown')", ""),
                ("print('approved')", "mode=approved\n"),
            ]:
                verifier.write_text(code)
                output.write_text("")
                proc = subprocess.run(
                    ["bash", "-c", script], cwd=tmp, env=env, capture_output=True
                )
                self.assertEqual(proc.returncode == 0, bool(route))
                self.assertEqual(output.read_text(), route)
            verifier.write_text("raise SystemExit(1)")
            for patch_env in (
                {"GITHUB_RUN_ATTEMPT": "1"},
                {"GITHUB_REPOSITORY": "org/consumer"},
                {"GITHUB_EVENT_NAME": "issue_comment"},
            ):
                output.write_text("")
                subprocess.run(
                    ["bash", "-c", script],
                    cwd=tmp,
                    env=dict(env, **patch_env),
                    check=True,
                )
                self.assertEqual(output.read_text(), "mode=review\n")
