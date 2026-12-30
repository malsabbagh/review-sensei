"""Exercise the Marshal entry point without a key, network, provider or tag mutation."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stderr
from dataclasses import replace
from pathlib import Path
from unittest.mock import call, patch
from urllib.error import HTTPError

from tests.support.stable_canary import approval

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import promote_v6_stable as marshal
finally:
    sys.path.pop(0)

MAIN, SOURCE, CORE, HOSTED, PREVIOUS, PRIOR, OBJECT = (c * 40 for c in "1234567")
CORE_HASH, HOSTED_HASH = "a" * 64, "b" * 64
RELEASE = "v1.2.3"
PREPARED = {
    "version": "1.2.3",
    "github_version": "0.3.1",
    "engine_tag": RELEASE,
    "github_tag": "github-v0.3.1",
}
CONTEXT = {
    "GITHUB_REPOSITORY": marshal.docs.REPOSITORY,
    "GITHUB_REPOSITORY_ID": "1336322077",
    "GITHUB_WORKFLOW_REF": marshal.WORKFLOW,
    "GITHUB_WORKFLOW_SHA": MAIN,
    "GITHUB_REF": "refs/heads/main",
    "GITHUB_SHA": MAIN,
    "GITHUB_ACTOR": "malsabbagh",
    "GITHUB_TRIGGERING_ACTOR": "malsabbagh",
    "GITHUB_EVENT_NAME": "workflow_dispatch",
    "GITHUB_RUN_ATTEMPT": "1",
    "RELEASE_TAG": RELEASE,
    "RELEASE_SOURCE": SOURCE,
    "OLD_STABLE_OBJECT": PREVIOUS,
    "CLEAN_PR": "12",
    "REQUIRED_PR": "13",
    "CLEAN_RUN": "31",
    "REQUIRED_RUN": "32",
    "PATH": "/usr/bin",
    "RELEASE_DOCS_APP_ID": "100",
    "RELEASE_DOCS_APP_SLUG": "fixture",
    "PROMOTE": "true",
    "GH_TOKEN": "read-only",
}


def fixtures(stable=False):
    tag = marshal.TAG if stable else RELEASE
    repo = {"id": marshal.canary.REPOSITORY_ID}
    records = {}
    for i, (state, factor) in enumerate(zip(marshal.FIXTURES, (3600, 60), strict=True)):
        pr, run = 12 + i, 31 + i + (2 if stable else 0)
        head = ("89ab"[i + (2 if stable else 0)]) * 40
        base = ("d" if stable else "c") * 40
        prefix = "2030-01-01" if stable else "2026-12-01"
        records[f"pulls/{pr}"] = {
            "head": {"sha": head, "repo": repo},
            "base": {"repo": repo, "ref": "main", "sha": base},
            "draft": False,
            "state": "open",
        }
        records[f"pulls/{pr}/files?per_page=2"] = [
            {
                "filename": "duration.py",
                "deletions": 0,
                "patch": '@@ -1 +1,4 @@\n+def hours_to_seconds(hours: int) -> int:\n+    """Convert whole hours to seconds."""\n+    return hours * '
                + str(factor),
            }
        ]
        records[f"pulls/{pr}/reviews?per_page=100"] = [
            {
                **approval(run + 100, head, pr=pr, submitted=prefix + "T09:02:00Z"),
                "state": state,
            }
        ]
        row = {
            "id": run,
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "success",
            "event": "pull_request",
            "path": marshal.canary.WORKFLOW,
            "head_sha": head,
            "repository": repo,
            "head_repository": repo,
            "pull_requests": [
                {"number": pr, "head": {"sha": head}, "base": {"sha": base}}
            ],
            "created_at": prefix + "T09:00:00Z",
            "run_started_at": prefix + "T09:01:00Z",
            "updated_at": prefix + "T09:03:00Z",
            "referenced_workflows": [
                {
                    "path": marshal.canary.CALLEE + "@" + tag,
                    "ref": "refs/tags/" + tag,
                    "sha": OBJECT if stable else CORE,
                }
            ],
        }
        records[f"actions/runs/{run}"] = row
        records[
            f"actions/workflows/review-sensei-review.yml/runs?event=pull_request&head_sha={head}&per_page=100"
        ] = {"total_count": 1, "workflow_runs": [row]}
        name = f"v6-stable-canary-packages-{run}-1"
        records[f"actions/runs/{run}/artifacts?name={name}&per_page=2"] = {
            "total_count": 1,
            "artifacts": [
                {
                    "id": run + 200,
                    "name": name,
                    "digest": "sha256:" + CORE_HASH,
                    "expired": False,
                }
            ],
        }
    return records


class StablePromotionTests(unittest.TestCase):
    def mocked(self, target, attribute, **kwargs):
        return self.enterContext(patch.object(target, attribute, **kwargs))

    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, CONTEXT, clear=True))
        self.main = MAIN
        self.latest = SOURCE
        self.prepared = PREPARED.copy()
        self.previous = (PREVIOUS, PRIOR)
        self.publish_status = {
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "success",
        }
        self.data = fixtures()
        self.bad_summary = {}
        self.candidate = (ROOT / marshal.STABLE_CALLEE).read_bytes()
        self.contract = json.loads((ROOT / marshal.SETUP_CONTRACT).read_bytes())
        self.mismatch = False
        self.pushed = []
        self.mocked(marshal, "git", side_effect=self.git)
        self.mocked(marshal.prep, "receipt_record", return_value=self.prepared)
        self.mocked(marshal.prep, "verify_commit", return_value=PREPARED)
        self.ci = self.mocked(
            marshal.prep, "ci_once", return_value={"id": 4, "run_attempt": 2}
        )
        self.live_api = marshal.docs.api
        self.mocked(marshal.docs, "api", side_effect=self.github)
        self.mocked(
            marshal.publication,
            "signed_release",
            side_effect=lambda tag: (CORE if tag == RELEASE else HOSTED, SOURCE),
        )
        self.publication_run = marshal.publication.publication_run
        self.distribution_metadata = marshal.publication.distribution_metadata
        self.mocked(
            marshal.publication,
            "publication_run",
            side_effect=lambda source, tag, workflow, *_, **_options: {
                "run_id": 1 if tag == RELEASE else 2,
                "run_attempt": 1,
                "workflow": workflow,
                "publication_job_id": 7,
                "publication_attempt": 1,
            },
        )
        self.mocked(
            marshal.publication,
            "distribution_metadata",
            side_effect=lambda project, version: {
                f"{project.replace('-', '_')}-{version}-py3-none-any.whl": {
                    "sha256": CORE_HASH if project == "review-sensei" else HOSTED_HASH
                }
            },
        )
        self.mocked(marshal.canary, "api", side_effect=self.canary_api)
        self.plan = marshal.intent(os.environ)
        self.receipt = marshal.publication_identity(self.plan)
        self.artifact = self.mocked(
            marshal.canary, "read_run_receipt", return_value=self.receipt
        )
        self.mocked(marshal.bot, "check")
        self.mocked(
            marshal.signer,
            "signing_identity",
            return_value=("F" * 40, "fixture@example.invalid"),
        )
        self.mocked(marshal.signer, "registered_identity")
        self.signer = self.mocked(
            marshal.signer, "local_signed_tags", side_effect=self.mock_sign
        )
        self.process = self.mocked(subprocess, "run", side_effect=self.intercept)

    def git(self, root, *args):
        if args[0] == "rev-parse":
            if args[-1] == "FETCH_HEAD^{commit}":
                self.assertTrue(root.name.startswith("stable-signing-"))
                return SOURCE
            return MAIN if root == marshal.ROOT else SOURCE
        if args[0] == "rev-list":
            self.assertIn("--first-parent", args)
            return self.latest
        if args[0] == "merge-base":
            return PRIOR
        self.assertEqual(args, ("remote", "get-url", "origin"))
        return marshal.ORIGIN

    def canary_api(self, path):
        self.assertEqual(os.environ["GH_TOKEN"], "read-only")
        for name in (
            "MARSHAL_WRITE_TOKEN",
            "RELEASE_SIGNING_PRIVATE_KEY",
            "RELEASE_SIGNING_PASSPHRASE",
        ):
            self.assertNotIn(name, os.environ)
        return self.data[path]

    def github(self, path):
        if path.startswith("contents/"):
            name, ref = path.removeprefix("contents/").split("?ref=")
            self.assertEqual(ref, PRIOR)
            blob = {
                marshal.STABLE_CALLEE: self.candidate,
                marshal.SETUP_CONTRACT: json.dumps(self.contract).encode(),
            }[name]
            return {
                "type": "file",
                "path": name,
                "size": len(blob),
                "sha": hashlib.sha1(f"blob {len(blob)}\0".encode() + blob).hexdigest(),
                "content": base64.b64encode(blob).decode(),
                "encoding": "base64",
            }
        if path == "branches/main":
            return {"protected": True, "commit": {"sha": self.main}}
        if path.startswith("actions/runs/"):
            return self.publish_status
        obj, source = self.previous
        if path == "git/ref/tags/v6-stable":
            return {"ref": marshal.REF, "object": {"sha": obj, "type": "tag"}}
        self.assertEqual(path, "git/tags/" + obj)
        return {
            "sha": obj,
            "tag": marshal.TAG,
            "object": {"sha": source, "type": "commit"},
            "verification": {"verified": True},
        }

    @contextmanager
    def mock_sign(self, checkout, source, selected, *identity, signing_secrets):
        for name in signing_secrets:
            self.assertNotIn(name, os.environ)
        self.assertTrue(checkout.name.startswith("stable-signing-"))
        self.assertEqual(source, SOURCE)
        self.assertEqual([tag for tag, _ in selected], ["v6-stable"])
        yield {}, [(marshal.TAG, OBJECT)]

    def intercept(self, args, **kwargs):
        if args[0] == "git" and "worktree" in args:
            self.assertEqual(
                args[1:7],
                [
                    "-C",
                    str(marshal.ROOT),
                    "-c",
                    "core.hooksPath=/dev/null",
                    "worktree",
                    "add",
                ],
            )
            self.assertEqual(args[-1], SOURCE)
            self.assertEqual(Path(args[-2]).name, "release-source")
            workflow = Path(args[-2]) / marshal.STABLE_CALLEE
            workflow.parent.mkdir(parents=True, exist_ok=True)
            workflow.write_bytes(self.candidate)
            contract = Path(args[-2]) / marshal.SETUP_CONTRACT
            contract.parent.mkdir(parents=True, exist_ok=True)
            contract.write_text(json.dumps(self.contract))
        elif args[:2] == ["git", "init"]:
            self.assertEqual(args[2:4], ["--bare", "--template="])
        elif args[0] == "git" and "fetch" in args:
            self.assertEqual(
                args[-5:],
                [
                    "fetch",
                    "--no-tags",
                    "--no-recurse-submodules",
                    str(marshal.ROOT),
                    SOURCE,
                ],
            )
        elif args[0] == "bash":
            destination = Path(args[-1])
            destination.mkdir()
            (destination / "publication.json").write_text(json.dumps(self.receipt))
        elif Path(args[0]).name == "review-sensei-github":
            self.assertEqual(
                Path(args[0]), kwargs["cwd"] / "runtime/bin/review-sensei-github"
            )
            self.assertEqual(args[1:], ["v6-run", "--help"])
        elif "--stable-published" in args:
            self.assertEqual(
                args[3],
                str(kwargs["cwd"] / "scripts/qualify_published_cli.py"),
            )
            self.assertEqual(args[args.index("--expected-wheel-sha256") + 1], CORE_HASH)
            self.assertEqual(
                args[args.index("--expected-github-wheel-sha256") + 1], HOSTED_HASH
            )
            self.assertNotIn("GH_TOKEN", kwargs["env"])
            out = Path(args[-1])
            out.mkdir()
            summary = {
                "status": "PASS",
                "wheel": {"sha256": CORE_HASH},
                "github_wheel": {"sha256": HOSTED_HASH},
                "expected_wheel_sha256": CORE_HASH,
                "expected_github_wheel_sha256": HOSTED_HASH,
                "requested_version": "1.2.3",
                "requested_github_version": "0.3.1",
                "excluded_suites": [],
                **self.bad_summary,
            }
            (out / "summary.json").write_text(json.dumps(summary))
        elif "push" in args:
            if args[-3].endswith(PREVIOUS):
                self.assertEqual(kwargs["env"]["GH_TOKEN"], "write-only")
            self.pushed.append(args)
            if not self.mismatch:
                self.previous = (OBJECT, SOURCE)
            raise subprocess.TimeoutExpired(args, 60)
        else:
            self.fail("unexpected command")
        return subprocess.CompletedProcess(args, 0)

    def command(self, operation, expected=0, **values):
        directory = self.temp / operation
        directory.mkdir()
        output = directory / "outputs"
        if operation == "promote":
            values.update(
                MARSHAL_WRITE_TOKEN="write-only",
                RELEASE_SIGNING_PRIVATE_KEY="fake-key",
                RELEASE_SIGNING_PASSPHRASE="fake-password",
            )
        with (
            patch.dict(
                os.environ,
                {"RUNNER_TEMP": str(directory), "GITHUB_OUTPUT": str(output), **values},
            ),
            patch.object(sys, "argv", ["promote_v6_stable.py", operation]),
        ):
            self.assertEqual(marshal.main(), expected)
        if expected:
            self.assertFalse(output.exists())
            return None
        return dict(line.split("=", 1) for line in output.read_text().splitlines())

    def test_entry_point_lease_exact_signed_readback_and_both_fresh_cases(self):
        gate = self.command("preflight")
        self.assertEqual(self.artifact.call_count, 2)
        self.signer.assert_not_called()
        move = self.command("promote", ADMISSION=gate["admission"])
        self.assertEqual(self.artifact.call_count, 2)
        self.assertEqual(move["object"], OBJECT)
        self.assertEqual(len(self.pushed), 1)
        self.assertEqual(
            self.pushed[0][-3:],
            [
                f"--force-with-lease=refs/tags/v6-stable:{PREVIOUS}",
                marshal.ORIGIN,
                OBJECT + ":refs/tags/v6-stable",
            ],
        )
        self.data = fixtures(True)
        self.command(
            "smoke",
            CONFIRMED=move["confirmed"],
            PAIR=gate["pair"],
            STABLE_OBJECT=OBJECT,
        )
        self.assertEqual(self.artifact.call_count, 4)
        self.assertEqual(len(self.pushed), 1)

    def test_gate_requires_owner_dispatch_fresh_attempt_exact_main_and_distinct_cases(
        self,
    ):
        for key, value in (
            ("GITHUB_EVENT_NAME", "workflow_run"),
            ("GITHUB_ACTOR", "other"),
            ("GITHUB_TRIGGERING_ACTOR", "other"),
            ("GITHUB_REF", "refs/heads/topic"),
            ("GITHUB_REPOSITORY_ID", "1"),
            ("GITHUB_WORKFLOW_SHA", SOURCE),
            ("GITHUB_RUN_ATTEMPT", "2"),
            ("REQUIRED_PR", "12"),
            ("CLEAN_RUN", "32"),
            ("RELEASE_TAG", "v6"),
            ("OLD_STABLE_OBJECT", ""),
        ):
            with (
                self.subTest(key=key),
                patch.dict(os.environ, {key: value}),
                self.assertRaises(ValueError),
            ):
                marshal.intent(os.environ)

    def test_superseded_preparation_split_source_changed_publisher_and_old_lease_hold(
        self,
    ):
        self.latest = MAIN
        with self.assertRaises(marshal.Hold):
            marshal.resolve(self.plan)
        self.latest = SOURCE
        self.prepared["github_tag"] = ""
        with self.assertRaises(marshal.Hold):
            marshal.resolve(self.plan)
        self.prepared.update(PREPARED)
        with (
            patch.object(
                marshal.publication, "signed_release", return_value=(CORE, MAIN)
            ),
            self.assertRaises(marshal.Hold),
        ):
            marshal.resolve(self.plan)
        self.publish_status["run_attempt"] = 2
        with self.assertRaises(marshal.Hold):
            marshal.publication_identity(self.plan)
        for previous in ((PREVIOUS, SOURCE), (CORE, PRIOR), (PREVIOUS, MAIN)):
            self.previous = previous
            with self.assertRaises(marshal.Hold):
                marshal.lease(self.plan)
        self.assertFalse(self.pushed)

    def test_first_stable_publication_requires_absence_and_empty_lease(self):
        plan = replace(self.plan, previous="absent")
        with patch.object(marshal.prep, "absent_github") as absent:
            self.assertIsNone(marshal.lease(plan))
            absent.assert_called_once_with("git/ref/tags/v6-stable")
            absent.side_effect = ValueError("not absent")
            with self.assertRaises(ValueError):
                marshal.lease(plan)
        marshal.push_once(self.temp, OBJECT, plan.previous, {})
        self.assertEqual(self.pushed[0][-3], "--force-with-lease=refs/tags/v6-stable:")

    def test_unqualified_release_never_materializes_or_runs_release_files(self):
        self.latest = MAIN
        self.command("preflight", 1)
        self.process.assert_not_called()
        self.signer.assert_not_called()

    def test_signing_rejects_prepared_source_as_its_working_tree(self):
        binding = marshal.digest(marshal.snapshot(self.plan, self.plan.runs))
        with self.assertRaisesRegex(marshal.Hold, "protected main checkout"):
            marshal.promote(
                self.plan, self.temp, binding, token="write-only", signing={}
            )
        self.signer.assert_not_called()

    def test_preflight_rejects_incompatible_signed_candidate_before_install(self):
        self.candidate = self.candidate.replace(
            b"      repository_id:", b"      changed_id:", 1
        )
        self.contract["workflow_sha256"] = hashlib.sha256(self.candidate).hexdigest()
        self.command("preflight", 1)
        self.assertEqual(self.process.call_count, 1)
        self.signer.assert_not_called()

    def test_preflight_preserves_optional_field_only_on_signed_current_target(self):
        previous = self.candidate.replace(
            b"    inputs:",
            b"    inputs:\n      public_option:\n        type: boolean",
            1,
        )
        self.assertNotEqual(previous, self.candidate)
        with patch.object(marshal.docs, "release_file", return_value=previous) as read:
            self.command("preflight", 1)
            read.assert_called_once_with(PRIOR, marshal.STABLE_CALLEE)
        self.assertEqual(self.process.call_count, 1)
        self.signer.assert_not_called()

    def test_public_upgrade_compares_effective_optional_defaults(self):
        for kind, implicit, changed in (
            ("string", "''", "different"),
            ("number", "0.0", "1"),
            ("boolean", "false", "true"),
        ):
            with self.subTest(kind=kind):
                old = f"on:\n  workflow_call:\n    inputs:\n      option:\n        type: {kind}\n".encode()
                equivalent = old + f"        default: {implicit}\n".encode()
                other = old + f"        default: {changed}\n".encode()
                marshal.verify_public_upgrade(old, equivalent)
                marshal.verify_public_upgrade(equivalent, old)
                for before, after in ((old, other), (other, old), (other, equivalent)):
                    with self.assertRaisesRegex(marshal.Hold, "default"):
                        marshal.verify_public_upgrade(before, after)

    def test_published_rollback_compares_omitted_defaults_and_outputs_against_current(
        self,
    ):
        rollback = self.candidate
        metadata = json.dumps(self.contract).encode()
        marshal.verify_published_rollback(rollback, rollback, metadata)

        # Equivalent explicit default on an optional input passes rollback verification.
        with_implicit = self.candidate.replace(
            b"    inputs:\n",
            b"    inputs:\n      optional_flag:\n        type: boolean\n",
            1,
        )
        with_explicit = with_implicit.replace(
            b"        type: boolean\n",
            b"        type: boolean\n        default: false\n",
            1,
        )
        with_changed = with_implicit.replace(
            b"        type: boolean\n",
            b"        type: boolean\n        default: true\n",
            1,
        )
        self.assertNotEqual(with_implicit, self.candidate)
        for current, target in (
            (with_implicit, with_explicit),
            (with_explicit, with_implicit),
        ):
            target_meta = json.dumps(
                {**self.contract, "workflow_sha256": hashlib.sha256(target).hexdigest()}
            ).encode()
            marshal.verify_published_rollback(current, target, target_meta)
        for current, target in (
            (with_implicit, with_changed),
            (with_changed, with_implicit),
            (with_changed, with_explicit),
        ):
            target_meta = json.dumps(
                {**self.contract, "workflow_sha256": hashlib.sha256(target).hexdigest()}
            ).encode()
            with self.assertRaisesRegex(marshal.Hold, "default"):
                marshal.verify_published_rollback(current, target, target_meta)

        # Dropping an output or optional input present on current holds rollback.
        with_extra_input = self.candidate.replace(
            b"    inputs:\n",
            b"    inputs:\n      extra_input:\n        type: string\n",
            1,
        )
        with self.assertRaisesRegex(marshal.Hold, "removed public stable parameter"):
            marshal.verify_published_rollback(with_extra_input, rollback, metadata)

        with_extra_output = self.candidate.replace(
            b"\npermissions:\n",
            b"\n    outputs:\n      extra_output:\n        value: ok\n\npermissions:\n",
            1,
        )
        self.assertNotEqual(with_extra_output, self.candidate)
        with self.assertRaisesRegex(marshal.Hold, "removed public stable parameter"):
            marshal.verify_published_rollback(with_extra_output, rollback, metadata)

        # Contract mismatch still holds rollback.
        bad_metadata = json.dumps(
            {**self.contract, "workflow_sha256": "0" * 64}
        ).encode()
        with self.assertRaisesRegex(marshal.Hold, "contract mismatch"):
            marshal.verify_published_rollback(rollback, rollback, bad_metadata)

    def test_public_upgrade_allows_additions_but_retains_old_callers(self):
        previous = b"on:\n  workflow_call:\n    inputs:\n      mode:\n        type: boolean\n    secrets:\n      KEY:\n        required: false\n    outputs:\n      url:\n        value: ok\n"
        extended = previous.replace(
            b"    inputs:", b"    inputs:\n      extra:\n        type: string"
        )
        marshal.verify_public_upgrade(previous, extended)
        for updated in (
            extended.replace(b"boolean", b"string"),
            extended.replace(b"required: false", b"required: true"),
            extended.replace(b"KEY:", b"OTHER:"),
            extended.replace(b"url:", b"new_url:"),
        ):
            with self.assertRaises(marshal.Hold):
                marshal.verify_public_upgrade(previous, updated)

    def test_worker_deployment_checks_exact_stable_and_detects_a_moving_tag(self):
        self.assertEqual(marshal.check_worker_deployment(), PRIOR)
        self.process.assert_not_called()
        # Keep the production signed_identity and docs.api. Simulate a
        # promotion at the gh subprocess boundary after the first tag read.
        reads = []
        prefix = f"repos/{marshal.docs.REPOSITORY}/"

        def moving_release(args, **kwargs):
            self.assertEqual(args[:2], ["gh", "api"])
            self.assertEqual(args[3:], ["--hostname", "github.com"])
            self.assertTrue(args[2].startswith(prefix))
            path = args[2][len(prefix) :]
            reads.append(path)
            response = self.github(path)
            if path == "git/tags/" + PREVIOUS:
                self.previous = (OBJECT, SOURCE)
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps(response))

        with (
            patch.object(marshal.docs, "api", self.live_api),
            patch.object(self.process, "side_effect", moving_release),
            self.assertRaisesRegex(marshal.Hold, "stable changed"),
        ):
            marshal.check_worker_deployment()
        self.assertEqual(
            reads,
            [
                "git/ref/tags/v6-stable",
                "git/tags/" + PREVIOUS,
                f"contents/{marshal.STABLE_CALLEE}?ref={PRIOR}",
                f"contents/{marshal.SETUP_CONTRACT}?ref={PRIOR}",
                "git/ref/tags/v6-stable",
                "git/tags/" + OBJECT,
            ],
        )
        self.previous = (PREVIOUS, PRIOR)
        for field, invalid in (
            ("stable_installation", "source-build"),
            ("workflow_sha256", "a" * 64),
            ("workflow_path", "other.yml"),
        ):
            with self.subTest(field=field), patch.dict(self.contract, {field: invalid}):
                with self.assertRaisesRegex(marshal.Hold, "published workflow"):
                    marshal.check_worker_deployment()
        self.candidate = self.candidate.replace(
            b"      repository_id:", b"      changed_id:", 1
        )
        self.contract["workflow_sha256"] = hashlib.sha256(self.candidate).hexdigest()
        with self.assertRaisesRegex(marshal.Hold, "incompatible"):
            marshal.check_worker_deployment()

    def test_missing_or_malformed_callable_sections_hold_promotion(self):
        import yaml

        for section in ("inputs", "secrets"):
            for invalid in (None, [], "invalid", {"example": "invalid"}):
                with self.subTest(section=section, invalid=invalid):
                    candidate = yaml.load(self.candidate, Loader=yaml.BaseLoader)
                    contract = candidate["on"]["workflow_call"]
                    if invalid is None:
                        del contract[section]
                    else:
                        contract[section] = invalid
                    with self.assertRaises(marshal.Hold):
                        marshal.verify_worker_contract(
                            yaml.safe_dump(candidate).encode()
                        )

    def test_job_permissions_override_or_replace_caller_defaults(self):
        import yaml

        caller = self.temp / marshal.WORKER_CALLER
        caller.parent.mkdir(parents=True)
        workflow = yaml.load(
            (ROOT / marshal.WORKER_CALLER).read_bytes(), Loader=yaml.BaseLoader
        )
        permissions = workflow.pop("permissions")
        job = workflow["jobs"]["review"]
        for empty in (False, True):
            if empty:
                workflow["permissions"] = permissions
            job["permissions"] = {} if empty else permissions
            data = yaml.safe_dump(workflow).encode()
            caller.write_bytes(data)
            with (
                patch.object(marshal, "ROOT", self.temp),
                patch.object(
                    marshal, "WORKER_CALLER_SHA256", hashlib.sha256(data).hexdigest()
                ),
            ):
                if empty:
                    with self.assertRaisesRegex(marshal.Hold, "permissions"):
                        marshal.verify_worker_contract(self.candidate)
                else:
                    marshal.verify_worker_contract(self.candidate)

    def test_callee_may_inherit_but_not_malformed_permissions(self):
        import yaml

        candidate = yaml.load(self.candidate, Loader=yaml.BaseLoader)
        candidate.pop("permissions", None)
        for job in candidate["jobs"].values():
            job.pop("permissions", None)
        marshal.verify_worker_contract(yaml.safe_dump(candidate).encode())
        candidate["jobs"]["v6"]["permissions"] = None
        with self.assertRaisesRegex(marshal.Hold, "permissions"):
            marshal.verify_worker_contract(yaml.safe_dump(candidate).encode())

    def test_job_permissions_cannot_exceed_installed_caller(self):
        elevated = self.candidate.replace(
            b"      checks: read", b"      checks: write", 1
        )
        with self.assertRaisesRegex(marshal.Hold, "permissions"):
            marshal.verify_worker_contract(elevated)
        caller = self.temp / marshal.WORKER_CALLER
        caller.parent.mkdir(parents=True)
        updated = (
            (ROOT / marshal.WORKER_CALLER)
            .read_bytes()
            .replace(b"checks: read", b"checks: write")
        )
        caller.write_bytes(updated)
        with (
            patch.object(marshal, "ROOT", self.temp),
            patch.object(
                marshal, "WORKER_CALLER_SHA256", hashlib.sha256(updated).hexdigest()
            ),
        ):
            with self.assertRaisesRegex(marshal.Hold, "permissions"):
                marshal.verify_worker_contract(elevated)
            with patch.object(marshal, "SHIPPED_CALLERS", {}):
                marshal.verify_worker_contract(elevated)

    def test_retained_caller_still_gates_a_changed_worker_fixture(self):
        path = self.temp / marshal.STABLE_CALLEE
        path.parent.mkdir(parents=True)
        path.write_bytes(
            self.candidate.replace(b"OPENAI_API_KEY:", b"REPLACEMENT_KEY:", 1)
        )
        caller = self.temp / marshal.WORKER_CALLER
        caller.parent.mkdir(parents=True)
        updated = (
            (ROOT / marshal.WORKER_CALLER)
            .read_bytes()
            .replace(b"OPENAI_API_KEY", b"REPLACEMENT_KEY")
        )
        caller.write_bytes(updated)
        with (
            patch.object(marshal, "ROOT", self.temp),
            patch.object(
                marshal, "WORKER_CALLER_SHA256", hashlib.sha256(updated).hexdigest()
            ),
        ):
            with self.assertRaisesRegex(marshal.Hold, "incompatible"):
                marshal.verify_worker_contract(path.read_bytes())
            with patch.object(marshal, "SHIPPED_CALLERS", {}):
                marshal.verify_worker_contract(path.read_bytes())

    def test_public_stable_callers_keep_optional_inputs_and_secrets(self):
        import yaml

        for section, key, change in (
            ("inputs", "operation_id", "remove"),
            ("inputs", "effect_kind", "remove"),
            ("inputs", "hosted_runner", "remove"),
            ("inputs", "hosted_runner", "type"),
            ("inputs", "event", "require"),
            ("secrets", "OPENAI_API_KEY", "require"),
        ):
            with self.subTest(key=key, change=change):
                candidate = yaml.load(self.candidate, Loader=yaml.BaseLoader)
                fields = candidate["on"]["workflow_call"][section]
                if change == "remove":
                    del fields[key]
                elif change == "type":
                    fields[key]["type"] = "number"
                else:
                    fields[key]["required"] = "true"
                with self.assertRaises(marshal.Hold):
                    marshal.verify_worker_contract(yaml.safe_dump(candidate).encode())

    def test_worker_caller_rejects_changed_input_types_and_secret_contracts(self):
        path = self.temp / marshal.STABLE_CALLEE
        path.parent.mkdir(parents=True)
        for old, new in (
            (b"type: string", b"type: number"),
            (b"OLLAMA_API_KEY:", b"OTHER_KEY:"),
            (b"    secrets:", b"    secrets:\n      EXTRA:\n        required: true"),
            (
                b"    inputs:",
                b"    inputs:\n      extra:\n        type: string\n        required: true",
            ),
        ):
            with self.subTest(new=new):
                path.write_bytes(self.candidate.replace(old, new, 1))
                with self.assertRaises(marshal.Hold):
                    marshal.verify_worker_contract(path.read_bytes())

    def test_incomplete_installed_suite_is_not_an_admission(self):
        self.bad_summary["excluded_suites"] = ["lifecycle"]
        self.command("preflight", 1)
        self.signer.assert_not_called()

    def test_mismatched_pair_and_wrong_native_or_later_run_stop_preflight(self):
        altered = {**self.receipt, "source": MAIN}
        for changed in (
            "pair",
            "verdict",
            "head",
            "newer",
            "artifact",
            "wrong_base",
            "receipt",
        ):
            self.data = fixtures()
            rows = self.data
            if changed == "verdict":
                rows["pulls/13/reviews?per_page=100"][0]["state"] = "APPROVED"
            elif changed == "head":
                rows["pulls/12"]["head"]["sha"] = MAIN
            elif changed == "newer":
                inventory = next(v for k, v in rows.items() if "workflows/" in k)
                inventory["workflow_runs"] = [{"id": 101, "run_attempt": 1}]
            elif changed == "artifact":
                next(v for k, v in rows.items() if "artifacts?" in k)["artifacts"][0][
                    "expired"
                ] = True
            elif changed == "wrong_base":
                rows["pulls/13"]["base"]["sha"] = MAIN
            self.artifact.return_value = (
                altered if changed == "receipt" else self.receipt
            )
            with (
                self.subTest(changed=changed),
                self.assertRaises((ValueError, KeyError)),
            ):
                marshal.verify_live(
                    self.plan,
                    self.plan.runs,
                    altered if changed == "pair" else self.receipt,
                )
        self.assertFalse(self.pushed)

    def test_empty_or_drifted_admission_never_pushes(self):
        binding = marshal.digest(marshal.snapshot(self.plan, self.plan.runs))
        with (
            patch.dict(os.environ, {"PROMOTE": "false"}),
            self.assertRaises(marshal.Hold),
        ):
            marshal.promote(
                self.plan, marshal.ROOT, binding, token="write-only", signing={}
            )
        with self.assertRaises(marshal.Hold):
            marshal.promote(self.plan, self.temp, "", token="write-only", signing={})
        self.signer.assert_not_called()
        self.ci.side_effect = [{"id": 4, "run_attempt": 2}, {"id": 4, "run_attempt": 3}]
        with self.assertRaises(marshal.Hold):
            marshal.promote(
                self.plan, marshal.ROOT, binding, token="write-only", signing={}
            )
        self.signer.assert_called_once()
        self.assertFalse(self.pushed)

    def test_changed_artifact_no_download_no_write(self):
        binding = marshal.digest(marshal.snapshot(self.plan, self.plan.runs))
        next(v for k, v in self.data.items() if "artifacts?" in k)["artifacts"][0][
            "id"
        ] += 1
        with self.assertRaises(marshal.Hold):
            marshal.promote(
                self.plan, marshal.ROOT, binding, token="write-only", signing={}
            )
        self.artifact.assert_not_called()
        self.signer.assert_not_called()
        self.assertFalse(self.pushed)

    def test_lost_response_cannot_repush_or_ignore_wrong_remote_object(self):
        self.mismatch = True
        gate = self.command("preflight")
        self.command("promote", 1, ADMISSION=gate["admission"])
        self.assertEqual(len(self.pushed), 1)

    def test_smoke_rejects_pre_move_or_superseded_evidence(self):
        for tag, records, when in (
            ((OBJECT, SOURCE), fixtures(), "2026-11-01T11:00:00Z"),
            ((OBJECT, SOURCE), fixtures(True), "2030-02-01T10:00:00Z"),
            ((PREVIOUS, SOURCE), fixtures(True), "2026-12-01T11:00:00Z"),
        ):
            self.previous = tag
            self.data = records
            with self.assertRaises(marshal.Hold):
                marshal.smoke(
                    self.plan, OBJECT, when, marshal.digest(self.receipt), polls=1
                )
        self.assertFalse(self.pushed)

    def test_secret_failure_is_redacted(self):
        message = io.StringIO()
        with (
            patch.object(marshal, "promote", side_effect=ValueError("do-not-print")),
            redirect_stderr(message),
        ):
            self.command("promote", 1, ADMISSION="a" * 64)
        self.assertNotIn("do-not-print", message.getvalue())

    def test_resolve_manual_explicit_runs_and_partial_rejection(self):
        resolved = marshal.resolve_run(os.environ)
        self.assertEqual(resolved["eligible"], "true")
        self.assertEqual(resolved["drive_canary"], "false")
        self.assertEqual(resolved["should_promote"], "true")
        self.assertEqual(resolved["clean_run"], "31")
        self.assertEqual(resolved["required_run"], "32")

        with (
            patch.dict(os.environ, {"REQUIRED_RUN": ""}),
            self.assertRaises(marshal.Hold),
        ):
            marshal.resolve_run(os.environ)

    def test_resolve_one_click_dispatch_and_workflow_run(self):
        # Discover unique clean (3600) and required-fix (60) open PRs.
        repo = {"id": marshal.canary.REPOSITORY_ID}
        pulls = [
            {
                "number": 12,
                "head": {"sha": "8" * 40, "repo": repo},
                "base": {"repo": repo, "ref": "main", "sha": "c" * 40},
                "draft": False,
                "state": "open",
            },
            {
                "number": 13,
                "head": {"sha": "9" * 40, "repo": repo},
                "base": {"repo": repo, "ref": "main", "sha": "c" * 40},
                "draft": False,
                "state": "open",
            },
        ]
        self.data["pulls?state=open&base=main&per_page=100"] = pulls

        one_click_env = {
            **os.environ,
            "RELEASE_TAG": "",
            "RELEASE_SOURCE": "",
            "OLD_STABLE_OBJECT": "",
            "CLEAN_PR": "",
            "REQUIRED_PR": "",
            "CLEAN_RUN": "",
            "REQUIRED_RUN": "",
            "PROMOTE": "false",
        }
        resolved = marshal.resolve_run(one_click_env)
        self.assertEqual(resolved["eligible"], "true")
        self.assertEqual(resolved["drive_canary"], "true")
        self.assertEqual(resolved["should_promote"], "false")
        self.assertEqual(resolved["release_tag"], RELEASE)
        self.assertEqual(resolved["source_sha"], SOURCE)
        self.assertEqual(resolved["old_stable_object"], PREVIOUS)
        self.assertEqual(resolved["clean_pr"], "12")
        self.assertEqual(resolved["required_pr"], "13")

        event_file = self.temp / "event.json"
        event_payload = {
            "action": "completed",
            "repository": {
                "full_name": marshal.docs.REPOSITORY,
                "id": 1336322077,
            },
            "workflow_run": {
                "repository": {
                    "full_name": marshal.docs.REPOSITORY,
                    "id": 1336322077,
                },
                "head_repository": {
                    "full_name": marshal.docs.REPOSITORY,
                    "id": 1336322077,
                },
                "event": "push",
                "status": "completed",
                "conclusion": "success",
                "path": ".github/workflows/release.yml",
                "workflow_id": 337032351,
                "head_branch": RELEASE,
                "head_sha": SOURCE,
            },
            "workflow": {
                "id": 337032351,
                "path": ".github/workflows/release.yml",
            },
        }
        event_file.write_text(json.dumps(event_payload), encoding="utf-8")
        auto_env = {
            **one_click_env,
            "GITHUB_EVENT_NAME": "workflow_run",
            "GITHUB_EVENT_PATH": str(event_file),
            "GITHUB_ACTOR": "other",
            "GITHUB_TRIGGERING_ACTOR": "other",
            "V6_STABLE_AUTO_PROMOTION": "true",
        }
        auto_resolved = marshal.resolve_run(auto_env)
        self.assertEqual(auto_resolved["eligible"], "true")
        self.assertEqual(auto_resolved["drive_canary"], "true")
        self.assertEqual(auto_resolved["should_promote"], "true")

        # Already-current stable tag exits ineligible cleanly.
        self.previous = (PREVIOUS, SOURCE)
        current = marshal.resolve_run(auto_env)
        self.assertEqual(current["eligible"], "false")
        self.assertEqual(current["reason"], "already-current")

        # Older tag workflow_run exits ineligible cleanly.
        self.previous = (PREVIOUS, PRIOR)
        self.latest = MAIN
        stale = marshal.resolve_run(auto_env)
        self.assertEqual(stale["eligible"], "false")
        self.assertEqual(stale["reason"], "not-latest-pair")

        # Mismatched workflow_id fails closed even when display path matches.
        self.latest = SOURCE
        bad_event = json.loads(json.dumps(event_payload))
        bad_event["workflow_run"]["workflow_id"] = 999999
        event_file.write_text(json.dumps(bad_event), encoding="utf-8")
        with self.assertRaises(marshal.Hold):
            marshal.resolve_run(auto_env)

    def resolve_pair(self):
        env = dict(
            os.environ,
            GITHUB_EVENT_NAME="workflow_run",
            V6_STABLE_AUTO_PROMOTION="true",
        )
        with (
            patch.object(
                marshal,
                "validate_workflow_context",
                return_value=(MAIN, (RELEASE, SOURCE)),
            ),
            patch.object(marshal, "discover_canary_prs", return_value=(12, 13)),
        ):
            return marshal.resolve_run(env, publication_attempts=3)

    def test_workflow_run_waits_only_for_the_canonical_companion(self):
        repo = {"full_name": marshal.docs.REPOSITORY}
        running = dict(
            id=2,
            run_attempt=1,
            status="in_progress",
            conclusion=None,
            event="push",
            head_branch=PREPARED["github_tag"],
            head_sha=SOURCE,
            repository=repo,
            head_repository=repo,
            path=".github/workflows/release-github.yml",
        )
        original = marshal.publication.publication_run.side_effect

        def observe(source, tag, *args, **kwargs):
            if tag == RELEASE:
                return original(source, tag, *args, **kwargs)
            return self.publication_run(source, tag, *args, **kwargs)

        with (
            patch.object(marshal.publication, "publication_run", side_effect=observe),
            patch.object(marshal.docs, "api_pages") as pages,
            patch.object(marshal.time, "sleep") as sleep,
        ):
            for runs in ([], [running]):
                with self.subTest(runs=runs):
                    pages.return_value = runs
                    sleep.reset_mock()
                    waiting = self.resolve_pair()
                    self.assertEqual(waiting["reason"], "awaiting-paired-publication")
                    self.assertEqual(waiting["eligible"], "false")
                    self.assertEqual(waiting["drive_canary"], "false")
                    self.assertEqual(waiting["should_promote"], "false")
                    self.assertEqual(waiting["clean_pr"], "")
                    self.assertEqual(waiting["required_pr"], "")
                    self.assertEqual(sleep.call_args_list, [call(15), call(15)])
            for run in (
                {},
                running | {"head_branch": "github-v0.3.2"},
                running | {"head_sha": MAIN},
                running | {"run_attempt": 0},
                running | {"status": "completed", "conclusion": "failure"},
            ):
                with self.subTest(run=run):
                    pages.return_value = [run]
                    sleep.reset_mock()
                    with self.assertRaises(ValueError):
                        self.resolve_pair()
                    sleep.assert_not_called()

        # The triggering workflow already completed. Its absence is inconsistent.
        with (
            patch.object(marshal.publication, "publication_run", self.publication_run),
            patch.object(marshal.docs, "api_pages", return_value=[]),
            patch.object(marshal.time, "sleep") as sleep,
            self.assertRaisesRegex(ValueError, "no source-bound"),
        ):
            self.resolve_pair()
        sleep.assert_not_called()

    def test_automatic_resolution_retries_pypi_version_not_found_only(self):
        url = "https://pypi.org/pypi/review-sensei/1.2.3/json"
        read = marshal.publication.distribution_metadata.side_effect

        def metadata(project, version):
            if project == "review-sensei":
                return self.distribution_metadata(project, version)
            return read(project, version)

        class Response(io.BytesIO):
            status = 200
            headers = {}

        info = {"name": "review-sensei", "version": "1.2.3"}
        urls = [
            dict(
                filename="review_sensei-1.2.3" + suffix,
                packagetype=kind,
                yanked=False,
                size=1,
                digests={"sha256": CORE_HASH},
                url="https://files.pythonhosted.org/packages/fixture",
            )
            for suffix, kind in (
                ("-py3-none-any.whl", "bdist_wheel"),
                (".tar.gz", "sdist"),
            )
        ]
        with (
            patch.object(
                marshal.publication, "distribution_metadata", side_effect=metadata
            ),
            patch.object(marshal.publication, "build_opener") as opener,
            patch.object(marshal.time, "sleep") as sleep,
        ):
            request = opener.return_value.open
            request.side_effect = [
                HTTPError(url, 404, "not found", {}, None),
                HTTPError(url, 404, "not found", {}, None),
                Response(json.dumps(dict(info=info, urls=urls)).encode()),
            ]
            resolved = self.resolve_pair()
            self.assertEqual(resolved["should_promote"], "true")
            self.assertEqual(request.call_count, 3)
            self.assertEqual(sleep.call_args_list, [call(15), call(15)])
            for failure in (
                HTTPError(url + "/other", 404, "not found", {}, None),
                HTTPError(url, 403, "forbidden", {}, None),
                HTTPError(url, 500, "unavailable", {}, None),
                OSError("transport failure"),
                Response(b"malformed"),
                Response(json.dumps(dict(info=info, urls=[])).encode()),
            ):
                with self.subTest(failure=failure):
                    request.side_effect = [failure]
                    sleep.reset_mock()
                    with self.assertRaises(ValueError):
                        self.resolve_pair()
                    sleep.assert_not_called()

    def test_workflow_run_never_retries_unexpected_publication_errors(self):
        for error in (
            marshal.Hold("publisher attempt changed"),
            ValueError("malformed receipt"),
            KeyError("missing field"),
            subprocess.CalledProcessError(1, "gh"),
        ):
            with (
                self.subTest(error=error),
                patch.object(
                    marshal, "publication_identity", side_effect=error
                ) as observe,
                patch.object(marshal.time, "sleep") as sleep,
            ):
                with self.assertRaises(type(error)) as caught:
                    self.resolve_pair()
                self.assertIs(caught.exception, error)
                observe.assert_called_once()
                sleep.assert_not_called()
        self.publish_status["run_attempt"] = 2
        with (
            patch.object(marshal.time, "sleep") as sleep,
            self.assertRaises(marshal.Hold),
        ):
            self.resolve_pair()
        sleep.assert_not_called()

    def test_manual_resolution_does_not_wait_for_publication(self):
        with (
            patch.dict(os.environ, {"CLEAN_RUN": "", "REQUIRED_RUN": ""}),
            patch.object(
                marshal.publication,
                "distribution_metadata",
                side_effect=marshal.publication.PublicationPending("not visible"),
            ) as metadata,
            patch.object(marshal.time, "sleep") as sleep,
            self.assertRaises(marshal.publication.PublicationPending),
        ):
            marshal.resolve_run(os.environ, publication_attempts=3)
        metadata.assert_called_once()
        sleep.assert_not_called()

    def test_current_main_allows_docs_only_advance_and_rejects_code_changes(self):
        live = "f" * 40
        compare = {
            "status": "ahead",
            "behind_by": 0,
            "files": [{"filename": "docs/releases.md"}, {"filename": "CHANGELOG.md"}],
        }

        def docs_github(path):
            if path == "branches/main":
                return {"protected": True, "commit": {"sha": live}}
            if path == f"compare/{MAIN}...{live}":
                return compare
            return self.github(path)

        with patch.object(marshal.docs, "api", side_effect=docs_github):
            marshal.current_main(self.plan)
            compare["files"] = [{"filename": ".publication/release-preparation.json"}]
            with self.assertRaises(marshal.Hold):
                marshal.current_main(self.plan)
            compare["files"] = [{"filename": "scripts/promote_v6_stable.py"}]
            with self.assertRaises(marshal.Hold):
                marshal.current_main(self.plan)
            compare["files"] = [{"filename": f"docs/page-{i}.md"} for i in range(299)]
            compare["truncated"] = True
            with self.assertRaises(marshal.Hold):
                marshal.current_main(self.plan)
            compare.pop("truncated")
            compare["files"] = [{"filename": f"docs/page-{i}.md"} for i in range(300)]
            with self.assertRaises(marshal.Hold):
                marshal.current_main(self.plan)

    def test_discover_canary_prs_rejects_ambiguous_or_missing_fixtures(self):
        repo = {"id": marshal.canary.REPOSITORY_ID}
        self.data["pulls?state=open&base=main&per_page=100"] = [
            {
                "number": 12,
                "head": {"sha": "8" * 40, "repo": repo},
                "base": {"repo": repo, "ref": "main", "sha": "c" * 40},
                "draft": False,
                "state": "open",
            }
        ]
        with self.assertRaises(marshal.Hold):
            marshal.discover_canary_prs()

    def test_current_case_accepts_paginated_reviews_over_100(self):
        pr, run_id = self.plan.prs[0], self.plan.runs[0]
        latest_review = self.data[f"pulls/{pr}/reviews?per_page=100"][0]
        filler = [
            {
                "id": i,
                "user": {"login": "other", "type": "User"},
                "commit_id": "0" * 40,
                "submitted_at": "2026-12-01T00:00:00Z",
                "state": "COMMENTED",
            }
            for i in range(1, 101)
        ]
        self.data[f"pulls/{pr}/reviews?per_page=100"] = filler
        self.data[f"pulls/{pr}/reviews?per_page=100&page=2"] = [latest_review]
        with patch.object(
            marshal.canary,
            "list_pr_reviews",
            wraps=marshal.canary.list_pr_reviews,
        ) as list_reviews:
            obs = marshal.current_case(
                pr,
                run_id,
                "APPROVED",
                SOURCE,
                RELEASE,
                CORE,
            )
        list_reviews.assert_called_once_with(pr)
        self.assertEqual(obs["case"]["review_id"], latest_review["id"])

    def test_current_case_refuses_incomplete_review_pages_despite_an_approval(self):
        pr, run_id = self.plan.prs[0], self.plan.runs[0]
        path = f"pulls/{pr}/reviews?per_page=100"
        self.data[path] += [{"id": i} for i in range(1, 100)]
        for page in range(2, marshal.canary.MAX_REVIEW_PAGES + 1):
            self.data[f"{path}&page={page}"] = [
                {"id": i} for i in range(100 * page, 100 * (page + 1))
            ]
        for case, last_page in (
            ("exhausted", marshal.canary.MAX_REVIEW_PAGES),
            ("malformed", 2),
        ):
            if case == "malformed":
                self.data[f"{path}&page=2"] = {"unexpected": True}
            marshal.canary.api.reset_mock()
            with (
                self.subTest(case=case),
                self.assertRaisesRegex(ValueError, "evidence is incomplete"),
            ):
                marshal.current_case(pr, run_id, "APPROVED", SOURCE, RELEASE, CORE)
            self.assertEqual(
                marshal.canary.api.call_args, call(f"{path}&page={last_page}")
            )

    def test_workflow_isolates_canary_driver_and_signing_credentials(self):
        text = (ROOT / ".github/workflows/promote-v6-stable.yml").read_text()
        resolve_part, rest = text.split("  canary-pre:\n")
        canary_pre, rest = rest.split("  preflight:\n")
        preflight, rest = rest.split("  sign:\n")
        sign, rest = rest.split("  canary-post:\n")
        canary_post, smoke = rest.split("  smoke:\n")

        self.assertIn("cache-mode: none", text)
        self.assertIn("workflow_run:", resolve_part)
        self.assertIn("workflow_dispatch:", resolve_part)
        self.assertIn("default: false", resolve_part)
        self.assertNotIn("secrets.", resolve_part + preflight + smoke)
        self.assertNotIn("RELEASE_DOCS_", canary_pre + canary_post)
        self.assertNotIn("RELEASE_SIGNING_", canary_pre + canary_post)
        self.assertIn("environment: stable-canary-driver", canary_pre)
        self.assertIn("environment: stable-canary-driver", canary_post)
        self.assertIn("repositories: review-sensei-stable-canary", canary_pre)
        self.assertIn("repositories: review-sensei-stable-canary", canary_post)
        self.assertNotIn("STABLE_CANARY_", sign)
        self.assertIn("environment: release-docs-main", sign)
        self.assertIn("vars.V6_STABLE_AUTO_PROMOTION == 'true'", sign)
        self.assertIn("inputs.promote", sign)
        self.assertIn("needs.preflight.result == 'success'", sign)
        self.assertEqual(sign.count("uses: actions/checkout@"), 1)
        self.assertIn("ref: ${{ github.sha }}", sign)
        self.assertIn("--no-cache-dir", preflight)
        self.assertIn("PyYAML==6.0.5", preflight)
        self.assertNotIn("PyYAML", sign)
        self.assertNotIn("actions/cache", text)
        self.assertNotIn("download-artifact", sign)
        self.assertNotIn("pip install", sign)
        self.assertNotIn("ref: ${{ inputs.source_sha }}", text)
        self.assertNotIn("actions: write", text)
        self.assertNotIn("V6_STABLE_ENABLED", text)
        self.assertNotIn("id-token: write", text)


if __name__ == "__main__":
    unittest.main()
