"""Unit tests for the migrate-reviewsensei-v6 skill script."""

from __future__ import annotations

import base64
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = (
    ROOT
    / ".agents"
    / "skills"
    / "migrate-reviewsensei-v6"
    / "scripts"
    / "migrate_repo_to_v6.py"
)


def _load_module():
    spec = importlib.util.spec_from_file_location("migrate_repo_to_v6", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _proc(
    args: list[str], *, returncode: int = 0, stdout: str = "", stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=args, returncode=returncode, stdout=stdout, stderr=stderr
    )


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


@unittest.skipUnless(SCRIPT_PATH.is_file(), "checkout-only skill script")
class MigrateRepoToV6Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_module()
        self.target = self.mod.RepoTarget(slug="acme/widgets", default_branch="main")

    def test_inspect_repo_handles_404_vs_api_errors_and_statuses(self) -> None:
        # 1. HTTP 404 -> no_workflow
        with mock.patch.object(
            self.mod,
            "_run",
            return_value=_proc(["gh"], returncode=1, stderr="gh: Not Found (HTTP 404)"),
        ):
            res = self.mod.inspect_repo(self.target, branch="chore/migrate")
        self.assertEqual(res.status, "no_workflow")

        # 2. HTTP 500 -> inspect_error (never misclassified as no_workflow)
        with mock.patch.object(
            self.mod,
            "_run",
            return_value=_proc(["gh"], returncode=1, stderr="HTTP 500 Server Error"),
        ):
            err = self.mod.inspect_repo(self.target, branch="chore/migrate")
        self.assertEqual(err.status, "inspect_error")
        self.assertIn("HTTP 500", err.note or "")

        # 3. Already on v6
        v6_wf = f"jobs:\n  review:\n    uses: {self.mod.V6_REUSABLE_REF}\n"
        with mock.patch.object(
            self.mod,
            "_run",
            side_effect=[
                _proc(["gh"], stdout=_b64(v6_wf)),
                _proc(["gh"], stdout=_b64("schema: 1\n")),
                _proc(["gh"], returncode=1, stderr="Not Found (HTTP 404)"),
            ],
        ):
            v6_res = self.mod.inspect_repo(self.target, branch="chore/migrate")
        self.assertEqual(v6_res.status, "already_v6")
        self.assertTrue(v6_res.has_config)
        self.assertFalse(v6_res.has_uninstall)

        # 4. Open PR already exists -> open_pr_exists
        v5_wf = (
            "# uses: attacker/fake@v1\n"
            "jobs:\n"
            "  review:\n"
            "    uses: malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@v5\n"
            "    with:\n"
            "      hosted_runner: ubicloud-standard-2\n"
        )
        with mock.patch.object(
            self.mod,
            "_run",
            side_effect=[
                _proc(["gh"], stdout=_b64(v5_wf)),
                _proc(["gh"], stdout=_b64("schema: 1\n")),
                _proc(["gh"], stdout=_b64("name: Remove\n")),
                _proc(["gh"], stdout="https://github.com/acme/widgets/pull/9\n"),
            ],
        ):
            pr_res = self.mod.inspect_repo(self.target, branch="chore/migrate")
        self.assertEqual(pr_res.status, "open_pr_exists")
        self.assertEqual(pr_res.pr_url, "https://github.com/acme/widgets/pull/9")
        self.assertEqual(
            pr_res.current_uses,
            ["malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@v5"],
        )

        # 5. Ready to migrate
        with mock.patch.object(
            self.mod,
            "_run",
            side_effect=[
                _proc(["gh"], stdout=_b64(v5_wf)),
                _proc(["gh"], stdout=_b64("schema: 1\n")),
                _proc(["gh"], returncode=1, stderr="Not Found (HTTP 404)"),
                _proc(["gh"], stdout=""),
            ],
        ):
            ready = self.mod.inspect_repo(self.target, branch="chore/migrate")
        self.assertEqual(ready.status, "ready_to_migrate")
        self.assertIn("hosted_runner input", ready.custom_overrides)

    def test_comment_lines_ignored_in_uses_and_override_detection(self) -> None:
        text = (
            "# uses: malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@v4\n"
            "# do not use ENABLE_UBICLOUD_HOSTED or hosted_runner: here\n"
            "jobs:\n"
            "  review:\n"
            "    uses: malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@v5  # ubicloud note\n"
        )
        self.assertEqual(
            self.mod._extract_review_sensei_uses(text),
            ["malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@v5"],
        )
        self.assertEqual(self.mod._detect_custom_overrides(text), [])

    def test_apply_migration_handles_identity_push_race_and_pr_url_fallback(
        self,
    ) -> None:
        ready = self.mod.RepoInspection(
            repo="acme/widgets",
            default_branch="main",
            status="ready_to_migrate",
            current_uses=[
                "malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@v5"
            ],
            has_config=True,
            has_uninstall=False,
            custom_overrides=["hosted_runner input"],
        )

        # Pre-existing remote branch skips safely
        with mock.patch.object(
            self.mod, "_run", return_value=_proc(["gh"], returncode=0)
        ):
            existing = self.mod.apply_migration(
                ready, branch="chore/v6", caller_text="v6\n"
            )
        self.assertEqual(existing.status, "branch_exists_without_pr")

        # Push rejection race converts to branch_exists_without_pr and sets git identity
        recorded: list[list[str]] = []

        def fake_race(args: list[str], *, cwd: Path | None = None, check: bool = True):
            recorded.append(args)
            if args[:2] == ["gh", "api"]:
                return _proc(args, returncode=1, stderr="Not Found (HTTP 404)")
            if args[:2] == ["git", "config"] and len(args) == 3:
                return _proc(args, returncode=1, stdout="")
            if args[:2] == ["git", "push"]:
                return _proc(args, returncode=1, stderr="non-fast-forward")
            return _proc(args, returncode=0)

        with mock.patch.object(self.mod, "_run", side_effect=fake_race):
            race_res = self.mod.apply_migration(
                ready, branch="chore/v6", caller_text="v6\n"
            )
        self.assertEqual(race_res.status, "branch_exists_without_pr")
        self.assertIn(
            ["git", "config", "user.name", "ReviewSensei Migration"], recorded
        )
        self.assertIn(
            [
                "git",
                "config",
                "user.email",
                "reviewsensei-migration@users.noreply.github.com",
            ],
            recorded,
        )

        # Empty gh pr create stdout falls back to _open_pr_url
        def fake_empty_stdout(
            args: list[str], *, cwd: Path | None = None, check: bool = True
        ):
            if args[:2] == ["gh", "api"]:
                return _proc(args, returncode=1, stderr="Not Found (HTTP 404)")
            if args[:2] == ["git", "add"]:
                assert cwd is not None
                emitted = (cwd / self.mod.WORKFLOW_PATH).read_text(encoding="utf-8")
                self.assertEqual(
                    emitted, self.mod.RESOURCE_CALLER.read_text(encoding="utf-8")
                )
            if args[:3] == ["gh", "pr", "create"]:
                self.assertIn(
                    "ENABLE_UBICLOUD_HOSTED=true", args[args.index("--body") + 1]
                )
                return _proc(args, returncode=0, stdout="")
            if args[:3] == ["gh", "pr", "list"]:
                return _proc(
                    args,
                    returncode=0,
                    stdout="https://github.com/acme/widgets/pull/12\n",
                )
            return _proc(args, returncode=0, stdout="configured")

        with mock.patch.object(self.mod, "_run", side_effect=fake_empty_stdout):
            canonical = self.mod.RESOURCE_CALLER.read_text(encoding="utf-8")
            created = self.mod.apply_migration(
                ready, branch="chore/v6", caller_text=canonical
            )
        self.assertEqual(created.status, "pr_created")
        self.assertEqual(created.pr_url, "https://github.com/acme/widgets/pull/12")

    def test_discover_owner_repos_and_argparse_default(self) -> None:
        args = self.mod.parse_args(["--scan-owner", "acme"])
        self.assertFalse(args.apply)

        payload = json.dumps(
            [
                {
                    "nameWithOwner": self.mod.SELF_REPOSITORY,
                    "defaultBranchRef": {"name": "main"},
                    "isArchived": False,
                    "isFork": False,
                },
                {
                    "nameWithOwner": "acme/archived",
                    "defaultBranchRef": {"name": "main"},
                    "isArchived": True,
                    "isFork": False,
                },
                {
                    "nameWithOwner": "acme/forked",
                    "defaultBranchRef": {"name": "main"},
                    "isArchived": False,
                    "isFork": True,
                },
                {
                    "nameWithOwner": "acme/active",
                    "defaultBranchRef": {"name": "master"},
                    "isArchived": False,
                    "isFork": False,
                },
            ]
        )
        with mock.patch.object(
            self.mod, "_run", return_value=_proc(["gh"], stdout=payload)
        ):
            excluded = self.mod._discover_owner_repos("acme", include_self=False)
            included = self.mod._discover_owner_repos("acme", include_self=True)
        self.assertEqual([t.slug for t in excluded], ["acme/active"])
        self.assertEqual(
            [t.slug for t in included],
            [self.mod.SELF_REPOSITORY, "acme/active"],
        )


if __name__ == "__main__":
    unittest.main()
