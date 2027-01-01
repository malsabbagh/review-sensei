"""Offline admission for generated V6 callers and the called-source entry points."""

import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from string import Template
from unittest.mock import patch

from review_sensei_github.cli import main as cli
from review_sensei_github.errors import GitHubSetupError
from review_sensei_github.http import GitHubHttp
from review_sensei_github.setup import SetupPlanBuilder
from review_sensei_github.v6_workflow_event import main as planner

from review_sensei.errors import ReviewInputError

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import major_tag_surface as surface
finally:
    sys.path.pop(0)

SKILL = ROOT / ".agents/skills/migrate-reviewsensei-v6/resources"
CALLER = ".github/workflows/review-sensei-review.yml"
CALLEE = ".github/workflows/review-sensei-v6.yml"
PREDECESSOR = ROOT / "examples/github-actions/review-sensei-review.yml"
OPERATOR_POLICY = ROOT / "tests/fixtures/setup-v6/operator-policy.yml"


class V6SetupContractTests(unittest.TestCase):
    def setUp(self):
        self.repo = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.caller = self.repo / CALLER
        self.caller.parent.mkdir(parents=True)
        self.callee = self.repo / CALLEE
        self.callee.write_bytes((ROOT / CALLEE).read_bytes())
        self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(
            patch(
                "socket.socket.connect",
                side_effect=AssertionError("unexpected network"),
            )
        )

    def migrate(self):
        return cli(
            [
                "setup",
                "--context-root",
                str(self.repo),
                "--public-workflow-tag",
                "v6",
                "--migrate",
                "--write",
            ]
        )

    def test_managed_cli_and_worker_callers_match_the_same_source_runner(self):
        contract = json.loads((SKILL / "v6-setup-contract.json").read_bytes())
        package = (
            ROOT
            / "packages/python/review-sensei-github/src/review_sensei_github/fixtures"
        )
        self.assertEqual(
            json.loads((package / "v6-setup-contract.json").read_bytes()), contract
        )
        self.assertEqual(
            hashlib.sha256((package / "v6-caller.yml").read_bytes()).hexdigest(),
            contract["caller_sha256"],
        )
        worker = ROOT / "deploy/cloudflare/fixtures"
        self.assertEqual(contract["workflow_path"], CALLEE)
        self.assertEqual(
            hashlib.sha256(self.callee.read_bytes()).hexdigest(),
            contract["workflow_sha256"],
        )
        policy = self.repo / ".reviewsensei.yml"
        configured = OPERATOR_POLICY.read_bytes()
        policy.write_bytes(configured)
        uninstall = self.caller.with_name("review-sensei-uninstall.yml")
        uninstall.write_bytes(b"# Fixture cleanup workflow stays untouched\n")
        for name, digest in contract["managed_predecessors"].items():
            with self.subTest(predecessor=name):
                old = (
                    PREDECESSOR if name == PREDECESSOR.name else worker / name
                ).read_bytes()
                self.assertEqual(hashlib.sha256(old).hexdigest(), digest)
                self.caller.write_bytes(old)
                self.assertEqual(self.migrate(), 0)
                current = self.caller.read_bytes()
                self.assertEqual(
                    current, (worker / "v6-new-install-caller.yml").read_bytes()
                )
                self.assertEqual(
                    current, (SKILL / "review-sensei-review-v6.yml").read_bytes()
                )
                self.assertEqual(current, (ROOT / CALLER).read_bytes())
                self.assertEqual(
                    hashlib.sha256(current).hexdigest(), contract["caller_sha256"]
                )
                self.assertEqual(
                    surface.validate_v6_source_surface(self.repo)["status"], "PASS"
                )
                # A second CLI migration and an ordinary check both recognize v6.
                with patch.object(
                    Path,
                    "write_bytes",
                    side_effect=AssertionError("unexpected rewrite"),
                ):
                    self.assertEqual(self.migrate(), 0)
                    self.assertEqual(
                        cli(["setup", "--check", "--context-root", str(self.repo)]), 0
                    )
                self.assertEqual(policy.read_bytes(), configured)
                self.assertEqual(
                    uninstall.read_bytes(),
                    b"# Fixture cleanup workflow stays untouched\n",
                )
        for event_kind in ("pull_request", "issue_comment"):
            with self.subTest(event_kind=event_kind):
                self.run_generated_invocation(event_kind)

    def test_stable_migration_uses_published_channel_without_rewriting_existing_v6(
        self,
    ):
        from review_sensei_github.setup import (
            inspect_installed_caller_drift,
            migrate_caller_preserving_customizations,
        )

        bare = (ROOT / CALLER).read_text()
        old = PREDECESSOR.read_text()
        stable, diff = migrate_caller_preserving_customizations(
            old, public_workflow_tag="v6-stable"
        )
        self.assertEqual(stable, bare.replace("@v6\n", "@v6-stable\n", 1))
        self.assertTrue(diff)
        for caller in (stable, bare):
            self.assertTrue(inspect_installed_caller_drift(caller).is_current)
            self.assertEqual(
                migrate_caller_preserving_customizations(
                    caller, public_workflow_tag="v6-stable"
                ),
                (caller, ""),
            )

    def run_generated_invocation(self, event_kind):
        # Bind the generated call for a same-repo PR or a trusted maintainer mention.
        # Unexpected bindings do not acquire a synthetic value.
        slug, head = "fixture/widgets", "a" * 40
        repo = {"full_name": slug, "id": 17, "fork": False, "default_branch": "main"}
        is_mention = event_kind == "issue_comment"
        actor = {"id": 81, "login": "fixture-maintainer", "type": "User"}
        comment = {
            "id": 27,
            "body": "@reviewsensei verify",
            "user": actor,
            "author_association": "OWNER",
            "issue_url": f"https://github.invalid/repos/{slug}/issues/2",
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        }
        pull = {
            "number": 2,
            "state": "open",
            "draft": False,
            "head": {"sha": head, "ref": "fixture-branch", "repo": repo},
            "base": {"repo": repo, "sha": "b" * 40, "ref": "main"},
        }
        event = self.repo / f"{event_kind}.json"
        payload = (
            {
                "action": "created",
                "repository": repo,
                "issue": {"number": 2, "pull_request": {}},
                "comment": comment,
                "sender": actor,
            }
            if is_mention
            else {"action": "opened", "repository": repo, "pull_request": pull}
        )
        event.write_text(json.dumps(payload))
        values = {
            "${{ github.repository }}": slug,
            "${{ github.repository_id }}": "17",
            "${{ format('{0}', github.event.pull_request.number || github.event.issue.number || inputs.pull_request_number) }}": "2",
            "${{ github.event.pull_request.head.sha }}": "" if is_mention else head,
            "${{ github.event.pull_request.head.repo.full_name || inputs.head_repository }}": ""
            if is_mention
            else slug,
            "${{ github.event_name }}": event_kind,
        }
        with_inputs = surface.workflow_data(self.caller.read_text())["jobs"]["review"][
            "with"
        ]
        context = {
            f"${{{{ inputs.{name} }}}}": values[expr]
            for name, expr in with_inputs.items()
        }
        workflow = surface.workflow_data(self.callee.read_text())
        plan_step = next(
            s for s in workflow["jobs"]["plan"]["steps"] if s.get("id") == "entry"
        )
        env = {
            name: context[expr]
            for name, expr in plan_step["env"].items()
            if expr.startswith("${{ inputs.")
        }
        workspace = self.repo / event_kind
        workspace.mkdir()
        output, outcome = workspace / "outputs", workspace / "v6-outcome.json"
        policy_root = workspace / "trusted-policy"
        policy_root.mkdir()
        (policy_root / ".reviewsensei.yml").write_bytes(
            (self.repo / ".reviewsensei.yml").read_bytes()
        )
        try:
            revision = subprocess.check_output(
                ["git", "-C", str(ROOT), "rev-parse", "HEAD^{commit}"], text=True
            ).strip()
        except (OSError, subprocess.CalledProcessError):
            revision = os.environ.get("GITHUB_SHA", "").strip()
            if not re.fullmatch(r"[0-9a-f]{40}", revision):
                self.skipTest("git checkout revision unavailable")
        env.update(
            {
                "GITHUB_EVENT_NAME": event_kind,
                "GITHUB_REF": "refs/heads/main" if is_mention else "refs/pull/2/merge",
                "GITHUB_ACTOR": actor["login"],
                "GITHUB_ACTOR_ID": str(actor["id"]),
                "GITHUB_TRIGGERING_ACTOR": actor["login"],
                "GITHUB_TOKEN": "fixture",
                "GITHUB_API_URL": "https://github.invalid",
                "GITHUB_REPOSITORY": slug,
                "GITHUB_REPOSITORY_ID": "17",
                "GITHUB_EVENT_PATH": str(event),
                "GITHUB_OUTPUT": str(output),
                "POLICY_ROOT": str(policy_root),
                "GITHUB_WORKSPACE": str(workspace),
                "RUNNER_TEMP": str(workspace),
            }
        )

        paths = {f"/repos/{slug}/pulls/2": pull}
        if is_mention:
            paths[f"/repos/{slug}/issues/comments/27"] = comment
            paths[f"/repos/{slug}/collaborators/{actor['login']}/permission"] = {
                "permission": "admin",
                "user": actor,
            }
        read_paths: set[str] = set()

        def get(method, path, *, token):
            self.assertEqual((method, token), ("GET", "fixture"))
            self.assertIn(path, paths)
            read_paths.add(path)
            return 200, paths[path]

        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(GitHubHttp, "request", side_effect=get),
        ):
            planner()
            plan = dict(line.split("=", 1) for line in output.read_text().splitlines())
            self.assertEqual(
                (
                    plan["enabled"],
                    plan["runner_kind"],
                    plan["credential"],
                    plan["artifacts"],
                ),
                (
                    "true" if is_mention else "false",
                    "hosted",
                    "OPENAI_COMPATIBLE_API_KEY",
                    "diagnostics",
                ),
            )
            self.assertEqual(plan["head_sha"], head)
            self.assertEqual(
                plan["plan_sha"],
                hashlib.sha256(
                    json.dumps(
                        [
                            "openai-compatible",
                            "fixture-review-model",
                            "hosted",
                            "https://gateway.example.invalid/v1",
                            True,
                            "OPENAI_COMPATIBLE_API_KEY",
                            None,
                        ],
                        separators=(",", ":"),
                    ).encode()
                ).hexdigest(),
            )
            os.environ["V6_EXPECTED_PLAN_SHA"] = plan["plan_sha"]
            # Expand the canonical run step's actual argument array for this event.
            run = next(
                step
                for step in workflow["jobs"]["v6"]["steps"]
                if step["name"] == "Run ReviewSensei v6 review"
            )
            declarations = workflow["on"]["workflow_call"]["inputs"]
            for name, spec in declarations.items():
                context.setdefault(f"${{{{ inputs.{name} }}}}", spec.get("default", ""))
            context["${{ job.workflow_sha }}"] = revision
            context["${{ needs.plan.outputs.head }}"] = plan["head_sha"]
            context["${{ needs.plan.outputs.policy }}"] = revision
            args_env = {
                **env,
                **{
                    key: context[value]
                    for key, value in run["env"].items()
                    if value in context
                },
            }
            self.assertEqual(args_env["V6_EXPECTED_POLICY_COMMIT"], revision)
            args = re.search(r"(?ms)^args=\(\n(.*?)^\)$", run["run"])
            self.assertIsNotNone(args)
            invocation = [
                Template(arg).substitute(args_env) for arg in shlex.split(args[1])
            ]
            policy = policy_root / ".reviewsensei.yml"
            original = policy.read_bytes()
            if not is_mention:
                with (
                    patch.dict(os.environ, {"REVIEWSENSEI_MODEL": "different-model"}),
                    redirect_stderr(io.StringIO()) as err,
                ):
                    self.assertNotEqual(cli(invocation), 0)
                    self.assertIn("trusted inference plan changed", err.getvalue())
                    self.assertFalse(outcome.exists())
                policy.write_bytes(
                    original.replace(
                        b"gateway.example.invalid", b"other.example.invalid"
                    )
                )
                with redirect_stderr(io.StringIO()) as err:
                    self.assertNotEqual(cli(invocation), 0)
                    self.assertIn("trusted inference plan changed", err.getvalue())
                    self.assertFalse(outcome.exists())
                policy.write_bytes(
                    original.replace(
                        b"OPENAI_COMPATIBLE_API_KEY", b"UNDECLARED_GATEWAY_KEY"
                    )
                )
                planner_before = output.read_bytes()
                with self.assertRaises(ReviewInputError) as undeclared:
                    planner()
                self.assertEqual(
                    undeclared.exception.diagnostic, "v6_undeclared_provider_credential"
                )
                self.assertEqual(output.read_bytes(), planner_before)
                policy.write_bytes(original)
            else:
                unauthorized = {**comment, "author_association": "NONE"}
                event.write_text(json.dumps({**payload, "comment": unauthorized}))
                with self.assertRaises(ReviewInputError) as refused:
                    planner()
                self.assertEqual(
                    refused.exception.diagnostic, "v6_mention_unauthorized"
                )
                event.write_text(json.dumps(payload))
            self.assertEqual(cli(invocation), 0)
            result = json.loads(outcome.read_bytes())
            self.assertEqual(
                (result["status"], result["diagnostic"], result["model_calls_started"]),
                (
                    "skipped",
                    "v6_policy_writes_disabled"
                    if is_mention
                    else "v6_policy_automatic_reviews_disabled",
                    0,
                ),
            )
            self.assertEqual(read_paths, set(paths))

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires Bash")
    def test_explicit_v6_hosted_runner_uses_the_actual_bootstrap(self):
        workflow = surface.workflow_data(self.callee.read_text())
        inputs = workflow["on"]["workflow_call"]["inputs"]
        plan = workflow["jobs"]["plan"]
        self.assertEqual(
            plan["runs-on"], "${{ inputs.hosted_runner || 'ubuntu-latest' }}"
        )
        self.assertEqual(
            plan["outputs"]["hosted_runner"], "${{ steps.hosted-runner.outputs.label }}"
        )
        write_runner = workflow["jobs"]["v6"]["runs-on"]
        self.assertIn('["self-hosted","linux","x64","ollama"]', write_runner)
        self.assertIn("needs.plan.outputs.hosted_runner", write_runner)
        step = next(step for step in plan["steps"] if step.get("id") == "hosted-runner")
        self.assertEqual(step["env"]["HOSTED_RUNNER"], "${{ inputs.hosted_runner }}")
        # GitHub evaluates a caller's optional flag/fallback expression before this step.
        # Execute the real reusable shell boundary against both resulting values.
        for supplied, label in (
            ("example-linux", "example-linux"),
            ("ubuntu-latest", "ubuntu-latest"),
            ("", "ubuntu-latest"),
            (inputs["hosted_runner"]["default"], "ubuntu-latest"),
            ("[example-linux,ubuntu-latest]", None),
        ):
            with self.subTest(supplied=supplied):
                output = self.repo / "runner-label"
                output.write_bytes(b"")
                result = subprocess.run(
                    [shutil.which("bash"), "-c", step["run"]],
                    env={"GITHUB_OUTPUT": str(output), "HOSTED_RUNNER": supplied},
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, int(label is None))
                self.assertEqual(
                    output.read_text(), f"label={label}\n" if label else ""
                )

    def test_runner_choice_requires_an_explicit_v6_migration(self):
        predecessor = PREDECESSOR.read_text()
        current = (ROOT / CALLER).read_text()
        manual = json.loads((SKILL / "v6-setup-contract.json").read_bytes())[
            "manual_runner_predecessors"
        ]
        name = "released-v4-resolve-trigger-runner-switch.yml"
        fixture = (ROOT / "deploy/cloudflare/fixtures" / name).read_bytes()
        self.assertEqual(hashlib.sha256(fixture).hexdigest(), manual[name])
        released_switch = fixture.decode("utf-8")
        for label, content, diagnostic in (
            (
                "literal",
                predecessor.replace(
                    "\n    with:\n",
                    "\n    with:\n      hosted_runner: example-linux\n",
                    1,
                ),
                "unrecognized caller",
            ),
            (
                "configured flag",
                current.replace(
                    "\n    with:\n",
                    "\n    with:\n      hosted_runner: "
                    "${{ vars.USE_ALTERNATE_RUNNER == 'true' && 'example-linux' || 'ubuntu-latest' }}\n",
                    1,
                ),
                "unrecognized caller",
            ),
            (
                "released switch",
                released_switch,
                "v6_setup_runner_selection_requires_manual_migration",
            ),
            (
                "released switch on another tag",
                released_switch.replace(
                    "review-sensei-run.yml@v4", "review-sensei-run.yml@example-tag"
                ),
                "v6_setup_runner_selection_requires_manual_migration",
            ),
            (
                "malformed tag",
                released_switch.replace(
                    "review-sensei-run.yml@v4", "review-sensei-run.yml@bad..tag"
                ),
                "unrecognized caller",
            ),
        ):
            jobs = surface.workflow_data(content)["jobs"]
            if label in {"literal", "configured flag"}:
                review_job = next(
                    job
                    for job in jobs.values()
                    if "/.github/workflows/review-sensei-" in job.get("uses", "")
                )
                self.assertIn("example-linux", review_job["with"]["hosted_runner"])
            else:
                self.assertIn(" || 'ubuntu-latest'", jobs["resolve-trigger"]["runs-on"])
                self.assertTrue(
                    all(
                        "hosted_runner" not in job.get("with", {})
                        for job in jobs.values()
                    )
                )
            caller_bytes = content.encode("utf-8")
            policy = self.repo / ".reviewsensei.yml"
            policy_bytes = b"schema: 1\ngithub:\n  writes: false\n"
            policy.write_bytes(policy_bytes)
            self.caller.write_bytes(caller_bytes)
            with self.subTest(label=label), redirect_stderr(io.StringIO()) as err:
                self.assertNotEqual(self.migrate(), 0)
                self.assertIn(diagnostic, err.getvalue())
                self.assertEqual(self.caller.read_bytes(), caller_bytes)
                self.assertEqual(policy.read_bytes(), policy_bytes)

    def test_unmanaged_and_incompatible_caller_bytes_never_get_replaced(self):
        current = (ROOT / CALLER).read_text()
        mutated_id = current.replace("repository_id:", "model:")
        mutated_provider_ref = current.replace(
            "secrets.OPENAI_API_KEY", "secrets.OTHER"
        )
        mutated_runner = current.replace(
            "      event: ${{ github.event_name }}\n",
            "      event: ${{ github.event_name }}\n      hosted_runner: self-hosted\n",
        )
        for mutated in (mutated_id, mutated_provider_ref, mutated_runner):
            self.assertNotEqual(mutated, current)
        unrelated = "name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
        for content in (
            PREDECESSOR.read_text() + "# customization\n",
            (
                ROOT
                / "deploy/cloudflare/fixtures/released-v5-pre-override-reason-caller.yml"
            ).read_text()
            + "# customization\n",
            "name: future\n",
            unrelated,
            mutated_id,
            mutated_provider_ref,
            mutated_runner,
        ):
            with self.subTest(content=content[:35]), redirect_stderr(io.StringIO()):
                self.caller.write_text(content)
                self.assertNotEqual(self.migrate(), 0)
                self.assertEqual(self.caller.read_text(), content)

    def test_v6_drift_and_cli_written_flag_boundaries(self):
        from review_sensei_github.setup import (
            _v6_caller,
            inspect_installed_caller_drift,
            migrate_caller_preserving_customizations,
        )

        unrelated = "name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
        unrelated_drift = inspect_installed_caller_drift(
            unrelated, public_workflow_tag="v6"
        )
        self.assertNotEqual(unrelated_drift.target_contract_version, "v6")
        self.assertNotIn("v6_caller", unrelated_drift.stale_sections)
        with self.assertRaisesRegex(GitHubSetupError, "unrecognized caller"):
            migrate_caller_preserving_customizations(
                unrelated, public_workflow_tag="v6"
            )

        current = (ROOT / CALLER).read_bytes().decode("utf-8")
        customized_v6 = current.replace(
            "secrets.OPENAI_API_KEY", "secrets.CUSTOM_PINNED_SECRET"
        ).replace(
            "      event: ${{ github.event_name }}\n",
            "      event: ${{ github.event_name }}\n      hosted_runner: self-hosted\n",
        )
        custom_drift = inspect_installed_caller_drift(
            customized_v6, public_workflow_tag="v6"
        )
        self.assertEqual(custom_drift.target_contract_version, "v6")
        self.assertFalse(custom_drift.is_current)
        with self.assertRaisesRegex(GitHubSetupError, "unrecognized caller"):
            migrate_caller_preserving_customizations(
                customized_v6, public_workflow_tag="v6"
            )

        # CLI --write --json reports written=True on upgrade and written=False when already current.
        self.caller.write_bytes(PREDECESSOR.read_bytes())
        first_out = io.StringIO()
        with redirect_stdout(first_out):
            self.assertEqual(
                cli(
                    [
                        "setup",
                        "--context-root",
                        str(self.repo),
                        "--public-workflow-tag",
                        "v6",
                        "--migrate",
                        "--write",
                        "--json",
                    ]
                ),
                0,
            )
        self.assertTrue(json.loads(first_out.getvalue())["written"])
        second_out = io.StringIO()
        with redirect_stdout(second_out):
            self.assertEqual(
                cli(
                    [
                        "setup",
                        "--context-root",
                        str(self.repo),
                        "--public-workflow-tag",
                        "v6",
                        "--migrate",
                        "--write",
                        "--json",
                    ]
                ),
                0,
            )
        second_payload = json.loads(second_out.getvalue())
        self.assertFalse(second_payload["written"])
        self.assertEqual(second_payload["diff"], "")
        self.assertTrue(second_payload["drift"]["is_current"])

        diff_out = io.StringIO()
        with redirect_stdout(diff_out):
            self.assertEqual(
                cli(
                    [
                        "setup",
                        "--context-root",
                        str(self.repo),
                        "--public-workflow-tag",
                        "v6",
                        "--diff",
                    ]
                ),
                0,
            )
        self.assertEqual(diff_out.getvalue(), "")

        # Receipt-headed v6 caller is also recognized as already current without writes.
        receipt_caller = (
            "# ReviewSensei v6 installation ID: 12\n"
            "# ReviewSensei v6 repository ID: 34\n"
            f"# ReviewSensei v6 enrollment receipt: {'a' * 43}\n" + current
        )
        self.caller.write_bytes(receipt_caller.encode("utf-8"))
        receipt_out = io.StringIO()
        with redirect_stdout(receipt_out):
            self.assertEqual(
                cli(
                    [
                        "setup",
                        "--context-root",
                        str(self.repo),
                        "--public-workflow-tag",
                        "v6",
                        "--migrate",
                        "--write",
                        "--json",
                    ]
                ),
                0,
            )
        receipt_payload = json.loads(receipt_out.getvalue())
        self.assertFalse(receipt_payload["written"])
        self.assertEqual(receipt_payload["diff"], "")
        self.assertTrue(receipt_payload["drift"]["is_current"])

        # Tampered bundled v6-caller.yml or contract fails closed in _v6_caller().
        with tempfile.TemporaryDirectory() as tmp:
            fake_pkg = Path(tmp)
            fixtures_dir = fake_pkg / "fixtures"
            fixtures_dir.mkdir()
            contract_bytes = (
                ROOT
                / "packages/python/review-sensei-github/src/review_sensei_github/fixtures/v6-setup-contract.json"
            ).read_bytes()
            (fixtures_dir / "v6-setup-contract.json").write_bytes(contract_bytes)
            (fixtures_dir / "v6-caller.yml").write_bytes(b"tampered\n")
            with patch(
                "review_sensei_github.setup.package_files", return_value=fake_pkg
            ):
                with self.assertRaisesRegex(
                    GitHubSetupError, "v6_setup_caller_contract_mismatch"
                ):
                    _v6_caller()

            # Valid caller bytes with a mismatched contract workflow_path also fail closed.
            (fixtures_dir / "v6-caller.yml").write_bytes(current.encode("utf-8"))
            mismatched_contract = json.loads(contract_bytes)
            mismatched_contract["workflow_path"] = ".github/workflows/other-v6.yml"
            (fixtures_dir / "v6-setup-contract.json").write_bytes(
                json.dumps(mismatched_contract).encode("utf-8")
            )
            with patch(
                "review_sensei_github.setup.package_files", return_value=fake_pkg
            ):
                with self.assertRaisesRegex(
                    GitHubSetupError, "v6_setup_caller_contract_mismatch"
                ):
                    _v6_caller()

    def test_legacy_setup_service_cannot_retag_its_v5_caller_as_v6(self):
        with self.assertRaisesRegex(GitHubSetupError, "v6 migration CLI"):
            SetupPlanBuilder(public_workflow_tag="v6")
        with self.assertRaisesRegex(GitHubSetupError, "valid single-segment git tag"):
            SetupPlanBuilder(public_workflow_tag=" v6")

    def test_v5_caller_with_v6_comment_marker_still_uses_v5_drift_and_migration(self):
        from review_sensei_github.setup import (
            inspect_installed_caller_drift,
            migrate_caller_preserving_customizations,
        )

        v5_with_comment = (
            PREDECESSOR.read_bytes().decode("utf-8")
            + "# ReviewSensei new-install channel: v6\n"
        )
        drift = inspect_installed_caller_drift(v5_with_comment)
        self.assertNotEqual(drift.target_contract_version, "v6")
        migrated, _diff = migrate_caller_preserving_customizations(v5_with_comment)
        self.assertTrue(inspect_installed_caller_drift(migrated).is_current)

    def test_both_release_paths_require_the_managed_three_key_caller(self):
        source = (ROOT / CALLER).read_text()
        original = "      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}\n"
        gateway = "      OPENAI_COMPATIBLE_API_KEY: ${{ secrets.OPENAI_COMPATIBLE_API_KEY }}\n"
        self.assertEqual(source.count(original), 1)
        for case, replacement in (
            ("gateway", original + gateway),
            ("missing", ""),
            ("remapped", original.replace("secrets.OPENAI", "secrets.OLLAMA")),
        ):
            with self.subTest(case=case):
                self.caller.write_text(source.replace(original, replacement))
                caller = surface.workflow_data(self.caller.read_text())
                with self.assertRaisesRegex(ValueError, "forward each named provider"):
                    surface._validate_v6_surface(self.repo, caller)
                with self.assertRaisesRegex(ValueError, "forward each named provider"):
                    surface.validate_v6_source_surface(self.repo)

    def test_shared_review_environment_is_rejected_during_yaml_loading(self):
        self.caller.write_bytes((ROOT / CALLER).read_bytes())
        source = self.callee.read_text()
        prefix, review = source.split("      - name: Run ReviewSensei v6 review\n")
        self.assertIn("        env:\n", review)
        self.callee.write_text(
            prefix
            + "      - name: Run ReviewSensei v6 review\n"
            + review.replace("        env:\n", "        env: &review_env\n", 1)
            + "\n      - name: Synthetic second consumer\n"
            + "        env: *review_env\n"
            + "        run: echo fixture\n"
        )
        caller = surface.workflow_data(self.caller.read_text())
        with self.assertRaisesRegex(ValueError, "workflow aliases are unsupported"):
            surface._validate_v6_surface(self.repo, caller)
        with self.assertRaisesRegex(ValueError, "workflow aliases are unsupported"):
            surface.validate_v6_source_surface(self.repo)

    def test_previous_three_key_workflow_is_still_a_valid_rollback_target(self):
        self.caller.write_bytes((ROOT / CALLER).read_bytes())
        caller = surface.workflow_data(self.caller.read_text())
        self.assertTrue(surface._validate_v6_surface(self.repo, caller))
        source = self.callee.read_text()
        declaration = "      OPENAI_COMPATIBLE_API_KEY:\n        required: false\n"
        binding = "          OPENAI_COMPATIBLE_API_KEY: ${{ needs.plan.outputs.credential == 'OPENAI_COMPATIBLE_API_KEY' && secrets.OPENAI_COMPATIBLE_API_KEY || '' }}\n"
        self.assertIn(declaration, source)
        self.assertIn(binding, source)
        for part in (declaration, binding):
            self.callee.write_text(source.replace(part, ""))
            with self.assertRaises(ValueError):
                surface.validate_v6_source_surface(self.repo)
            with self.assertRaises(ValueError):
                surface._validate_v6_surface(self.repo, caller)
        rollback = source.replace(declaration, "").replace(binding, "")
        self.callee.write_text(rollback)
        self.assertTrue(surface._validate_v6_surface(self.repo, caller))
        self.assertEqual(
            surface.validate_v6_source_surface(self.repo)["status"], "PASS"
        )
        review = rollback.index("      - name: Run ReviewSensei v6 review\n")
        pos = rollback.index("        env:\n", review) + len("        env:\n")
        self.callee.write_text(
            rollback[:pos] + "          BASH_ENV: fixture\n" + rollback[pos:]
        )
        for mode in (False, True):
            with (
                self.subTest(workflow_source=mode),
                self.assertRaisesRegex(ValueError, "approved.*environment"),
            ):
                surface._validate_v6_surface(self.repo, caller, workflow_source=mode)

    def test_rejects_changes_to_actual_v6_binding_type_default_or_secret(self):
        self.caller.write_bytes((ROOT / CALLER).read_bytes())
        for path, old, new in (
            (self.caller, "github.repository_id }}", "github.repository }}"),
            (self.caller, "      event:", "      operation:"),
            (self.caller, "secrets.OPENAI_API_KEY", "secrets.OLLAMA_API_KEY"),
            (self.caller, "      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}\n", ""),
            (self.callee, "type: string", "type: number"),
            (
                self.callee,
                "secrets.OPENAI_COMPATIBLE_API_KEY",
                "secrets.OPENAI_API_KEY",
            ),
            (
                self.callee,
                "      OPENAI_COMPATIBLE_API_KEY:\n        required: false",
                "      OPENAI_COMPATIBLE_API_KEY:\n        required: true",
            ),
            (
                self.caller,
                "    secrets:\n",
                "    secrets:\n      OPENAI_COMPATIBLE_API_KEY: ${{ secrets.OPENAI_COMPATIBLE_API_KEY }}\n",
            ),
            (self.callee, "default: pr_review_publish", "default: issue_reply"),
            (
                self.callee,
                "      head_sha:\n        required: true",
                "      head_sha:\n        required: false",
            ),
        ):
            with self.subTest(old=old):
                raw = path.read_text()
                self.assertIn(old, raw)
                path.write_text(raw.replace(old, new, 1))
                with self.assertRaises(ValueError):
                    surface.validate_v6_source_surface(self.repo)
                path.write_text(raw)

    def test_historical_input_incidents_are_negative_contract_fixtures(self):
        pairs = json.loads(
            (
                ROOT / "tests/fixtures/setup-legacy/incompatible-caller-pairs.json"
            ).read_bytes()
        )
        for row, retired in zip(pairs, ("model", "review_mode"), strict=True):
            caller, runner = row["caller"], row["runner"]
            with (
                self.subTest(caller=caller["commit"], runner=runner["commit"]),
                self.assertRaisesRegex(
                    ValueError, rf"undeclared workflow input\(s\): {retired}$"
                ),
            ):
                surface._validate_caller_jobs(
                    {
                        "jobs": {
                            "review": {
                                "uses": caller["uses"],
                                "with": dict.fromkeys(caller["inputs"]),
                                "secrets": dict.fromkeys(caller["secrets"]),
                            }
                        }
                    },
                    workflow_fragment="/.github/workflows/review-sensei-run.yml@",
                    inputs=dict.fromkeys(runner["inputs"]),
                    required_inputs=set(runner["required"]),
                    secrets=dict.fromkeys(runner["secrets"]),
                )

    def test_windows_checkout_keeps_package_caller_fixtures_lf(self):
        fixtures_dir = (
            ROOT
            / "packages/python/review-sensei-github/src/review_sensei_github/fixtures"
        )
        caller_paths = sorted(fixtures_dir.glob("*caller.yml"))
        self.assertTrue(
            any(
                p.name == "released-v5-pre-override-reason-caller.yml"
                for p in caller_paths
            )
        )
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            (temporary / ".gitattributes").write_bytes(
                (ROOT / ".gitattributes").read_bytes()
            )
            relatives: list[tuple[str, bytes]] = []
            for path in caller_paths:
                relative = path.relative_to(ROOT).as_posix()
                target = temporary / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                raw = path.read_bytes()
                target.write_bytes(raw)
                relatives.append((relative, raw))
            git = ["git", "-C", directory, "-c", "core.autocrlf=true"]
            for args in (
                ["init", "--quiet"],
                ["add", "."],
                [
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=fixture@example.test",
                    "commit",
                    "--quiet",
                    "-m",
                    "fixture",
                ],
            ):
                subprocess.run(git + args, check=True, capture_output=True, timeout=10)
            for relative, raw in relatives:
                filtered = subprocess.check_output(
                    git + ["cat-file", "--filters", f"HEAD:{relative}"], timeout=10
                )
                self.assertEqual(filtered, raw, relative)
