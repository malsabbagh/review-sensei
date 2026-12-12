"""Signed workflow promotions and before-move leases against synthetic GitHub data."""

import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import major_tag_gate as gate
    import major_tag_surface as surface
    import qualify_v6_candidate as candidate
    from qualify_published_cli import CALLED_SOURCE, SIGNED_V6_BASELINE
    from qualify_v6_source import (
        REVIEW_RESOURCE_PROFILE,
        SIGNED_V6_BASELINE_SOURCE_SHA,
        WorkflowSource,
    )
finally:
    sys.path.pop(0)

OBJECT, SOURCE, OLD = "a" * 40, "b" * 40, "c" * 40
CALLER = ".github/workflows/review-sensei-review.yml"
CALLEE = ".github/workflows/review-sensei-v6.yml"


class V6ChannelTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.tag_object, self.target = OBJECT, SOURCE
        self.owner = "malsabbagh"
        self.verified = True
        self.ancestry = "ahead"
        self.kind = "tag"
        self.reads = []
        self.files = {
            p: (ROOT / p).read_bytes()
            for p in (CALLER, CALLEE, "pyproject.toml", gate.HOSTED_MANIFEST)
        }
        # Relative to the published source, only the called workflow changed.
        self.files[CALLEE] += b"\n# reviewed workflow-only change\n"
        self.enterContext(patch.object(gate.docs, "api", side_effect=self.api))
        self.enterContext(patch.object(gate.docs, "gh_run", side_effect=self.graphql))
        self.enterContext(
            patch.object(
                gate.pypi,
                "qualify",
                side_effect=AssertionError("unexpected PyPI lookup"),
            )
        )
        self.enterContext(
            patch.object(
                gate.pypi,
                "assert_current",
                side_effect=AssertionError("unexpected PyPI recheck"),
            )
        )
        self.selected = {
            "mode": "object-bound-dispatch",
            "channel": "v6",
            "tag_object": OBJECT,
            "source_sha": SOURCE,
            "event_sha": OLD,
        }

    def api(self, path):
        self.reads.append(path)
        if path == "git/ref/tags/v6":
            return {
                "ref": "refs/tags/v6",
                "object": {"sha": self.tag_object, "type": self.kind},
            }
        if path == "git/tags/" + self.tag_object:
            return {
                "tag": "v6",
                "sha": self.tag_object,
                "object": {"type": "commit", "sha": self.target},
                "verification": {"verified": self.verified},
            }
        if path == f"compare/{SOURCE}...main":
            return {"status": self.ancestry}
        if path.startswith("contents/") and path.endswith("?ref=" + SOURCE):
            raw = self.files[path[9:].split("?")[0]]
            return {
                "type": "file",
                "encoding": "base64",
                "size": len(raw),
                "content": base64.b64encode(raw).decode(),
            }
        raise AssertionError(f"unexpected release or mutable source lookup: {path}")

    def graphql(self, cmd, *args, **kwargs):
        self.assertEqual(cmd[:5], ["gh", "api", "graphql", "--hostname", "github.com"])
        self.assertIn("oid=" + self.tag_object, cmd)
        result = {"oid": self.tag_object, "tagger": {"user": {"login": self.owner}}}
        return subprocess.CompletedProcess(
            cmd, 0, stdout=json.dumps({"data": {"repository": {"object": result}}})
        )

    def invoke(self, output, extra_args=(), **env):
        event = self.root / "event.json"
        event.write_text(
            json.dumps(
                {
                    "repository": {
                        "full_name": gate.docs.REPOSITORY,
                        "default_branch": "main",
                    },
                    "inputs": {
                        "channel": "v6",
                        "tag_object": OBJECT,
                        "source_sha": SOURCE,
                    },
                }
            )
        )
        with (
            patch.dict(
                os.environ,
                {
                    "GITHUB_REPOSITORY": gate.docs.REPOSITORY,
                    "GITHUB_REF": "refs/heads/main",
                    "GITHUB_SHA": OLD,
                    "GITHUB_EVENT_NAME": "workflow_dispatch",
                    "GITHUB_EVENT_PATH": str(event),
                    "GITHUB_OUTPUT": str(self.root / output),
                    **env,
                },
                clear=True,
            ),
            patch.object(
                sys,
                "argv",
                [
                    "major_tag_gate",
                    "--output",
                    str(self.root / (output + "-evidence")),
                    *extra_args,
                ],
            ),
            redirect_stdout(io.StringIO()),
        ):
            code = gate.main()
        receipt = self.root / (output + "-evidence") / "gate.json"
        return code, json.loads(receipt.read_text()), receipt

    def test_object_bound_dispatch_admits_workflow_only_source_and_rechecks_after_installed_lanes(
        self,
    ):
        code, receipt, path = self.invoke("gate")
        self.assertEqual(code, 0)
        self.assertEqual(
            (receipt["qualification"], receipt["tag_object"], receipt["source_sha"]),
            ("workflow-source", OBJECT, SOURCE),
        )
        self.assertEqual(
            receipt["source_data_sha256"][CALLEE],
            hashlib.sha256(self.files[CALLEE]).hexdigest(),
        )
        self.assertNotIn("pypi_publication", receipt)
        self.assertNotIn("wheel_sha256=", (self.root / "gate").read_text())
        self.assertIn("eligible=true", (self.root / "gate").read_text())
        recheck = ["--recheck", str(path)]
        self.assertTrue(
            self.invoke("current", recheck, CLI_RESULT="success")[1][
                "current_identity_rechecked"
            ]
        )
        for result in ("failure", "cancelled", "skipped"):
            self.assertNotEqual(self.invoke(result, recheck, CLI_RESULT=result)[0], 0)
        with patch.object(self, "ancestry", "behind"):
            self.assertNotEqual(
                self.invoke("off-main", recheck, CLI_RESULT="success")[0], 0
            )
        self.tag_object = "d" * 40  # Same source re-signed while the four lanes ran.
        self.assertNotEqual(self.invoke("stale", recheck, CLI_RESULT="success")[0], 0)
        self.assertNotEqual(self.invoke("stale-dispatch")[0], 0)

    def test_unverified_untrusted_unreviewed_or_mismatched_source_fails_admission(self):
        for field, bad in (
            ("verified", False),
            ("owner", "other"),
            ("kind", "commit"),
            ("ancestry", "diverged"),
            ("target", OLD),
        ):
            with self.subTest(field=field), patch.object(self, field, bad):
                self.assertNotEqual(self.invoke(field)[0], 0)
                self.assertEqual((self.root / field).read_text(), "eligible=false\n")

    def test_wrong_plan_runner_or_caller_source_fails_surface(self):
        for i, (file, old, new) in enumerate(
            (
                (CALLEE, "ref: ${{ job.workflow_sha }}", "ref: ${{ github.sha }}"),
                (
                    CALLEE,
                    "REVIEW_SENSEI_WORKFLOW_SHA: ${{ job.workflow_sha }}",
                    "REVIEW_SENSEI_WORKFLOW_SHA: ${{ github.sha }}",
                ),
                (
                    CALLEE,
                    '"$src_checkout/packages/python/review-sensei-github"',
                    '"review-sensei-github"',
                ),
                (CALLEE, "-m review_sensei_github.v6_workflow_event", "-m other"),
                (
                    CALLER,
                    "review-sensei-v6.yml@v6",
                    "review-sensei-v6.yml@" + OLD + " # v6",
                ),
            )
        ):
            raw = self.files[file].replace(old.encode(), new.encode())
            self.assertNotEqual(raw, self.files[file])
            with self.subTest(old=old), patch.dict(self.files, {file: raw}):
                self.assertEqual(self.invoke(f"surface-{i}")[1]["status"], "ERROR")

    def test_before_move_requires_exact_ci_smoke_and_cannot_prove_the_promoted_tag(
        self,
    ):
        self.target = OLD
        run = {
            "id": 17,
            "run_attempt": 2,
            "status": "completed",
            "conclusion": "success",
        }
        step = {
            "name": "Smoke the installed v6 workflow entry points",
            "status": "completed",
            "conclusion": "success",
        }
        job = {
            **run,
            "name": "Verify distributions outside checkout",
            "id": 21,
            "run_id": 17,
            "head_sha": SOURCE,
            "steps": [step],
        }
        with (
            patch.object(candidate, "ci_once", return_value=run) as ci,
            patch.object(candidate, "latest_jobs", return_value=[job]),
        ):
            receipt = candidate.qualify(SOURCE, OBJECT, self.root / "candidate")
            self.assertEqual(receipt["previous_source_sha"], OLD)
            self.assertEqual(receipt["installed_ci"]["job_id"], 21)
            with self.assertRaisesRegex(ValueError, "pre-move"):
                gate.workflow_outputs(receipt)
            with self.assertRaisesRegex(ValueError, "pre-move"):
                gate.assert_current(receipt)
            for field, value in (
                ("head_sha", OLD),
                ("steps", []),
                ("steps", [{**step, "conclusion": "failure"}]),
            ):
                with (
                    self.subTest(field=field, value=value),
                    patch.dict(job, {field: value}),
                    self.assertRaises(ValueError),
                ):
                    candidate.qualify(
                        SOURCE, OBJECT, self.root / f"failed-{ci.call_count}"
                    )
            ci.side_effect = [run, {**run, "run_attempt": 3}]
            with self.assertRaisesRegex(ValueError, "CI changed"):
                candidate.qualify(SOURCE, OBJECT, self.root / "retry")
            with self.assertRaisesRegex(ValueError, "lease"):
                candidate.qualify(SOURCE, OLD, self.root / "moved")
        with self.assertRaisesRegex(ValueError, "pre-move"):
            gate.assert_current({**receipt, "mode": "v5-candidate"}, before_move=True)

    def test_workflow_routes_the_same_matrix_and_rechecks_its_aggregate(self):
        jobs = surface.workflow_data(
            (ROOT / ".github/workflows/major-tag-validation.yml").read_text()
        )["jobs"]
        steps = jobs["qualify"]["steps"]
        checkout = next(
            s
            for s in steps
            if "v6-source" in s.get("run", "") and "major_tag_checkout.sh" in s["run"]
        )
        source = next(s for s in steps if "qualify_v6_source.py" in s.get("run", ""))
        pypi = next(s for s in steps if "qualify_published_cli.py" in s.get("run", ""))
        self.assertEqual(source["if"], checkout["if"])
        self.assertEqual(source["if"], "needs.gate.outputs.channel == 'v6'")
        self.assertEqual(pypi["if"], "needs.gate.outputs.channel != 'v6'")
        self.assertLess(steps.index(checkout), steps.index(source))
        self.assertEqual(checkout["env"]["SOURCE_SHA"], source["env"]["SOURCE_SHA"])
        self.assertEqual(
            checkout["env"]["SOURCE_SHA"], "${{ needs.gate.outputs.source_sha }}"
        )
        self.assertIn('"$SOURCE_SHA" "$RUNNER_TEMP/v6-source"', checkout["run"])
        self.assertIn(
            '--checkout "$RUNNER_TEMP/v6-source" --source-sha "$SOURCE_SHA"',
            source["run"],
        )
        self.assertEqual(
            jobs["qualify"]["strategy"]["matrix"],
            {"os": ["ubuntu-latest", "macos-latest"], "python": ["3.11", "3.14"]},
        )
        self.assertEqual(jobs["current"]["needs"], ["gate", "qualify"])
        final = next(
            s for s in jobs["current"]["steps"] if "--recheck" in s.get("run", "")
        )
        self.assertEqual(final["env"]["CLI_RESULT"], "${{ needs.qualify.result }}")
        ci = surface.workflow_data((ROOT / ".github/workflows/ci.yml").read_text())
        smoke = next(
            s
            for s in ci["jobs"]["package-verify"]["steps"]
            if s.get("name") == "Smoke the installed v6 workflow entry points"
        )
        self.assertEqual(smoke["env"]["SOURCE_SHA"], "${{ github.sha }}")
        self.assertIn('v6_workflow_smoke.py" "$SOURCE_SHA"', smoke["run"])
        self.assertIn(
            '"$GITHUB_WORKSPACE"/dist/*.whl "$GITHUB_WORKSPACE"/dist/github/*.whl',
            smoke["run"],
        )

    def test_workflow_identity_cannot_select_an_immutable_python_or_pages_release(self):
        with self.assertRaises(ValueError):
            gate.docs.tag_identity("v6")
        for tag in ("v6", "github-v6"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                gate.pypi.signed_release(tag)
        self.assertEqual(self.reads, [])


class SourceWheelTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Major-channel lanes run on Linux and macOS")
    def test_local_checkout_selects_only_exact_commits_in_protected_main(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            checkout = root / "validator"
            checkout.mkdir()

            def git(*args, cwd=checkout):
                return subprocess.check_output(
                    [
                        "git",
                        "-c",
                        "user.name=Fixture",
                        "-c",
                        "user.email=fixture@example.invalid",
                        "-c",
                        "commit.gpgsign=false",
                        *args,
                    ],
                    cwd=cwd,
                    text=True,
                ).strip()

            def select(*args):
                return subprocess.run(
                    ["bash", ROOT / "scripts/major_tag_checkout.sh", *args],
                    cwd=checkout,
                    capture_output=True,
                    text=True,
                )

            git("init", "--quiet", "-b", "main")
            git("commit", "--quiet", "--allow-empty", "-m", "reviewed validator")
            validator = git("rev-parse", "HEAD")
            git("commit", "--quiet", "--allow-empty", "-m", "reviewed workflow")
            source = git("rev-parse", "HEAD")
            git("update-ref", "refs/remotes/origin/main", source)
            git("switch", "--quiet", "-c", "unreviewed")
            # Copying a recognized marker cannot admit an off-main source.
            marker = checkout / REVIEW_RESOURCE_PROFILE
            marker.parent.mkdir(parents=True)
            marker.write_bytes((ROOT / REVIEW_RESOURCE_PROFILE).read_bytes())
            git("add", REVIEW_RESOURCE_PROFILE)
            git("commit", "--quiet", "-m", "outside reviewed main")
            off_main = git("rev-parse", "HEAD")

            for invalid in (
                off_main,
                "refs/heads/main",
                source[:12],
                git("rev-parse", "HEAD^{tree}"),
            ):
                with self.subTest(invalid=invalid):
                    self.assertNotEqual(select(invalid).returncode, 0)
                    self.assertNotEqual(
                        select(invalid, root / "unselected").returncode, 0
                    )
                    self.assertFalse((root / "unselected").exists())
                    self.assertEqual(git("rev-parse", "HEAD"), off_main)

            self.assertEqual(select(validator).returncode, 0)
            worktree = root / "source"
            self.assertEqual(select(source, worktree).returncode, 0)
            self.assertEqual(git("rev-parse", "HEAD"), validator)
            self.assertEqual(git("rev-parse", "HEAD", cwd=worktree), source)

    def test_review_resource_profile_resolves_only_the_selected_commit(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))

        def git(*args):
            return subprocess.check_output(
                [
                    "git",
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=fixture@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    *args,
                ],
                cwd=root,
                text=True,
            ).strip()

        git("init", "-q")
        git("commit", "-qm", "no profile", "--allow-empty")
        missing = git("rev-parse", "HEAD")
        marker = root / REVIEW_RESOURCE_PROFILE
        marker.parent.mkdir(parents=True)
        approved = (ROOT / REVIEW_RESOURCE_PROFILE).read_bytes()
        marker.write_bytes(approved)
        with self.assertRaisesRegex(ValueError, "lacks a review resource profile"):
            WorkflowSource(root, missing).review_resource_wheel_source(os.environ)

        marker.write_text("unrecognized profile\n")
        git("add", REVIEW_RESOURCE_PROFILE)
        git("commit", "-qm", "unrecognized profile")
        unknown = git("rev-parse", "HEAD")
        marker.write_bytes(approved)
        with self.assertRaisesRegex(ValueError, "unknown review resource profile"):
            WorkflowSource(root, unknown).review_resource_wheel_source(os.environ)

        git("add", REVIEW_RESOURCE_PROFILE)
        git("commit", "-qm", "recognized profile")
        recognized = git("rev-parse", "HEAD")
        marker.unlink()
        self.assertEqual(
            WorkflowSource(root, recognized).review_resource_wheel_source(os.environ),
            CALLED_SOURCE,
        )
        with self.assertRaisesRegex(ValueError, "checkout differs"):
            WorkflowSource(root, unknown).review_resource_wheel_source(os.environ)

    def test_signed_legacy_source_uses_its_exact_immutable_identity(self):
        legacy = WorkflowSource(Path("fixture"), SIGNED_V6_BASELINE_SOURCE_SHA)
        with (
            patch.object(
                subprocess, "check_output", return_value=SIGNED_V6_BASELINE_SOURCE_SHA
            ),
            patch.object(subprocess, "run") as marker,
        ):
            self.assertEqual(
                legacy.review_resource_wheel_source({}), SIGNED_V6_BASELINE
            )
            marker.assert_not_called()

    def test_smoke_rejects_a_failed_process_or_another_commits_receipt(self):
        work = Path("fixture")
        source = WorkflowSource(work, SOURCE)
        with (
            patch.object(subprocess, "run"),
            patch.object(subprocess, "check_output") as run,
        ):
            run.side_effect = subprocess.CalledProcessError(1, "v6-run")
            with self.assertRaises(subprocess.CalledProcessError):
                source.smoke(
                    sys.executable, work, {}, work / "core.whl", work / "hosted.whl"
                )
            run.side_effect = None
            run.return_value = json.dumps(
                {"source_sha": OLD, "planner": "PASS", "v6-run": "PASS"}
            )
            with self.assertRaisesRegex(ValueError, "smoke receipt"):
                source.smoke(
                    sys.executable, work, {}, work / "core.whl", work / "hosted.whl"
                )

    def test_build_uses_only_the_requested_git_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            git = ["git", "-C", str(root)]
            subprocess.run([*git, "init", "-q"], check=True)
            (root / "tracked").write_text("reviewed")
            subprocess.run([*git, "add", "tracked"], check=True)
            subprocess.run(
                [
                    *git,
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=fixture@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-qm",
                    "fixture",
                ],
                check=True,
            )
            commit = subprocess.check_output(
                [*git, "rev-parse", "HEAD"], text=True
            ).strip()
            (root / "tracked").write_text("edited")
            (root / "untracked").touch()
            original = subprocess.run
            built = []

            def build(cmd, **kwargs):
                if cmd[0] == "fixture-python":
                    source = Path(cmd[-2])
                    self.assertEqual((source / "tracked").read_text(), "reviewed")
                    self.assertFalse((source / "untracked").exists())
                    self.assertEqual(
                        Path(cmd[-1]), source / "packages/python/review-sensei-github"
                    )
                    self.assertIn("--no-deps", cmd)
                    built.append(source)
                    return subprocess.CompletedProcess(cmd, 0)
                return original(cmd, **kwargs)

            with patch.object(subprocess, "run", side_effect=build):
                WorkflowSource(root, commit).build_wheels(
                    "fixture-python", root, os.environ
                )
                with self.assertRaisesRegex(ValueError, "checkout differs"):
                    WorkflowSource(root, SOURCE).build_wheels(
                        "fixture-python", root, os.environ
                    )
            self.assertEqual(len(built), 1)
