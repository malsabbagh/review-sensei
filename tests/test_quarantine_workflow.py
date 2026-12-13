"""Local workflow/registration source contracts; never dispatch Actions."""

import hashlib
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def script():
    spec = importlib.util.spec_from_file_location(
        "quarantine_registry_gate", ROOT / "scripts/check_quarantine_registry.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class QuarantineWorkflowTests(unittest.TestCase):
    def test_inactive_v3_intent_passes_append_only_gate_without_reassignment(self):
        from test_quarantine_activation import registration

        gate = script()
        original = registration()
        v3 = {
            **original,
            "schema_version": "quarantine-published-activation-v3",
            "run_number": 2,
            "predecessor_comment_id": 42,
            "base_sha": "publication-source-v1",
            "publication": {"core_version": "0.8.17", "hosted_version": "0.3.24"},
        }

        def raw(rows):
            return json.dumps(
                {
                    "schema_version": "quarantine-activation-registry-v1",
                    "registrations": rows,
                }
            ).encode()

        # The stdlib pre-install gate validates immutable slots, not runtime
        # provenance/complete profile authority. Issuance remains separately closed.
        self.assertEqual(
            gate.require_registry_successor(raw([original]), raw([original, v3])),
            [original, v3],
        )
        for candidate in (
            [v3],
            [original, {**v3, "run_number": 1}],
            [original, {**v3, "run_number": 0}],
        ):
            with (
                self.subTest(candidate=candidate),
                self.assertRaises(gate.RegistryCheckError),
            ):
                gate.require_registry_successor(raw([original]), raw(candidate))

    def test_disabled_caller_retains_read_scopes_shared_lane_and_four_installer_contracts(
        self,
    ):
        text = (ROOT / ".github/workflows/review-sensei-quarantine.yml").read_text()
        self.assertIn("if: ${{ false }}", text)
        self.assertIn("      issues: read", text)
        self.assertNotIn("contents: write", text)
        self.assertNotIn("actions: write", text)
        self.assertIn(
            "quarantine_predecessor_comment_id: ${{ inputs.predecessor_comment_id }}",
            text,
        )
        runner = (ROOT / ".github/workflows/review-sensei-run.yml").read_text()
        self.assertEqual(
            runner.count("# reviewsensei-core-installation: pypi-exact-v1"), 1
        )
        self.assertEqual(
            runner.count("Install ReviewSensei package (PyPI first, GitHub fallback)"),
            4,
        )
        self.assertEqual(
            runner.count(
                'lifecycle_args+=(--quarantine-predecessor-comment-id "$QUARANTINE_PREDECESSOR_COMMENT_ID")'
            ),
            2,
        )
        from tests.workflows_and_release.test_ci_policy import _job_section

        for job in ("command", "hosted", "local"):
            self.assertIn("concurrency:", _job_section(runner, job))
        policy = (ROOT / "scripts/python_release_sources.py").read_text()
        self.assertIn(hashlib.sha256(runner.encode()).hexdigest(), policy)
        registry = json.loads((ROOT / script().REGISTRY).read_text())
        self.assertEqual(registry["registrations"], [])

    def test_real_git_registry_gate_preserves_prefix_and_rejects_noncommit_baselines(
        self,
    ):
        from test_quarantine_activation import registration

        gate = script()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args):
                return (
                    subprocess.check_output(
                        [
                            "git",
                            "-C",
                            str(root),
                            "-c",
                            "core.hooksPath=",
                            "-c",
                            "commit.gpgsign=false",
                            "-c",
                            "user.name=Fixture",
                            "-c",
                            "user.email=fixture@example.invalid",
                            *args,
                        ],
                        stderr=subprocess.DEVNULL,
                    )
                    .decode()
                    .strip()
                )

            git("init")
            target = root / gate.REGISTRY
            target.parent.mkdir(parents=True)
            initial = {
                "schema_version": "quarantine-activation-registry-v1",
                "registrations": [registration()],
            }
            target.write_text(json.dumps(initial))
            git("add", "--", gate.REGISTRY)
            git("commit", "-m", "registered original slot")
            base = git("rev-parse", "HEAD")
            self.assertEqual(gate.check(root, base), initial["registrations"])
            second = {
                **registration(),
                "schema_version": "quarantine-activation-v2",
                "pull_request": 8,
                "predecessor_comment_id": 42,
                "run_number": 2,
            }
            target.write_text(
                json.dumps({**initial, "registrations": [registration(), second]})
            )
            self.assertEqual(len(gate.check(root, base)), 2)
            for rows in (
                [],
                [second],
                [second, registration()],
                [registration(), {**second, "run_number": 1}],
            ):
                target.write_text(json.dumps({**initial, "registrations": rows}))
                with self.assertRaises(gate.RegistryCheckError):
                    gate.check(root, base)
            with self.assertRaises(gate.RegistryCheckError):
                gate.check(root, "HEAD")
            with self.assertRaises(gate.RegistryCheckError):
                gate.check(root, git("rev-parse", "HEAD:" + gate.REGISTRY))
