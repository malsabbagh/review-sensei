"""Offline admission for generated V6 callers and the called-source entry points."""

import hashlib
import io
import json
import os
import re
import shlex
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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import major_tag_surface as surface
finally:
    sys.path.pop(0)

SKILL = ROOT / ".agents/skills/migrate-reviewsensei-v6/resources"
CALLER = ".github/workflows/review-sensei-review.yml"
CALLEE = ".github/workflows/review-sensei-v6.yml"
PREDECESSOR = ROOT / "examples/github-actions/review-sensei-review.yml"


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
        configured = b"schema: 1\ninference:\n  backend: openrouter\n  model: fixture/model\ngithub:\n  automatic_reviews: false\n  writes: false\n"
        policy.write_bytes(configured)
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
        self.run_generated_invocation()

    def run_generated_invocation(self):
        # Evaluate the six expressions in the generated call for one same-repo PR.
        # Unexpected bindings do not acquire a synthetic value.
        slug, head = "fixture/widgets", "a" * 40
        repo = {"full_name": slug, "id": 17, "fork": False, "default_branch": "main"}
        pull = {
            "number": 2,
            "state": "open",
            "draft": False,
            "head": {"sha": head, "repo": repo},
            "base": {"repo": repo},
        }
        event = self.repo / "event.json"
        event.write_text(
            json.dumps({"action": "opened", "repository": repo, "pull_request": pull})
        )
        values = {
            "${{ github.repository }}": slug,
            "${{ github.repository_id }}": "17",
            "${{ format('{0}', github.event.pull_request.number || github.event.issue.number || inputs.pull_request_number) }}": "2",
            "${{ github.event.pull_request.head.sha }}": head,
            "${{ github.event.pull_request.head.repo.full_name || inputs.head_repository }}": slug,
            "${{ github.event_name }}": "pull_request",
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
        output, outcome = self.repo / "outputs", self.repo / "v6-outcome.json"
        policy_root = self.repo / "trusted-policy"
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
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_REF": "refs/pull/2/merge",
                "GITHUB_TOKEN": "fixture",
                "GITHUB_API_URL": "https://github.invalid",
                "GITHUB_REPOSITORY": slug,
                "GITHUB_REPOSITORY_ID": "17",
                "GITHUB_EVENT_PATH": str(event),
                "GITHUB_OUTPUT": str(output),
                "POLICY_ROOT": str(policy_root),
                "GITHUB_WORKSPACE": str(self.repo),
                "RUNNER_TEMP": str(self.repo),
            }
        )

        calls: list[tuple[str, str, str]] = []

        def get(method, path, *, token):
            calls.append((method, path, token))
            self.assertEqual(
                (method, path, token), ("GET", f"/repos/{slug}/pulls/2", "fixture")
            )
            return 200, pull

        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(GitHubHttp, "request", side_effect=get),
        ):
            planner()
            plan = dict(line.split("=", 1) for line in output.read_text().splitlines())
            self.assertEqual(
                (plan["enabled"], plan["runner_kind"], plan["credential"]),
                ("false", "hosted", "OPENROUTER_API_KEY"),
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
            args_env = {
                **env,
                **{
                    key: context[value]
                    for key, value in run["env"].items()
                    if value in context
                },
            }
            args = re.search(r"(?ms)^args=\(\n(.*?)^\)$", run["run"])
            self.assertIsNotNone(args)
            invocation = [
                Template(arg).substitute(args_env) for arg in shlex.split(args[1])
            ]
            with (
                patch.dict(os.environ, {"REVIEWSENSEI_MODEL": "different/model"}),
                redirect_stderr(io.StringIO()),
            ):
                self.assertNotEqual(cli(invocation), 0)
                self.assertFalse(outcome.exists())
            self.assertEqual(cli(invocation), 0)
            result = json.loads(outcome.read_bytes())
            self.assertEqual(
                (result["status"], result["diagnostic"], result["model_calls_started"]),
                ("skipped", "v6_policy_automatic_reviews_disabled", 0),
            )
            self.assertEqual(
                calls,
                [("GET", f"/repos/{slug}/pulls/2", "fixture")] * len(calls),
            )
            self.assertGreaterEqual(len(calls), 1)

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

    def test_rejects_changes_to_actual_v6_binding_type_default_or_secret(self):
        self.caller.write_bytes((ROOT / CALLER).read_bytes())
        for path, old, new in (
            (self.caller, "github.repository_id }}", "github.repository }}"),
            (self.caller, "      event:", "      operation:"),
            (self.caller, "secrets.OPENAI_API_KEY", "secrets.OLLAMA_API_KEY"),
            (self.callee, "type: string", "type: number"),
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
