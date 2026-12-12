"""Unit tests for the migrate-reviewsensei-v6 skill script."""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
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
        v6_wf = self.mod.RESOURCE_CALLER.read_bytes().decode("utf-8")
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

        # 5. A custom caller stays operator-owned.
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
            custom = self.mod.inspect_repo(self.target, branch="chore/migrate")
        self.assertEqual(custom.status, "unmanaged_workflow")
        self.assertIn("hosted_runner input", custom.custom_overrides)

        # 6. An exact managed v5 predecessor -> ready_to_migrate.
        managed_v5 = (
            (ROOT / "examples/github-actions/review-sensei-review.yml")
            .read_bytes()
            .decode("utf-8")
        )
        with mock.patch.object(
            self.mod,
            "_run",
            side_effect=[
                _proc(["gh"], stdout=_b64(managed_v5)),
                _proc(["gh"], stdout=_b64("schema: 1\n")),
                _proc(["gh"], returncode=1, stderr="Not Found (HTTP 404)"),
                _proc(["gh"], stdout=""),
            ],
        ):
            ready = self.mod.inspect_repo(self.target, branch="chore/migrate")
        self.assertEqual(ready.status, "ready_to_migrate")
        self.assertEqual(ready.custom_overrides, [])

        # 7. A receipt-headed v6 caller with an edited body -> unmanaged_workflow.
        edited_receipt_v6 = (
            "# ReviewSensei v6 installation ID: 12\n"
            "# ReviewSensei v6 repository ID: 34\n"
            f"# ReviewSensei v6 enrollment receipt: {'a' * 43}\n"
            + v6_wf
            + "# edited body\n"
        )
        with mock.patch.object(
            self.mod,
            "_run",
            side_effect=[
                _proc(["gh"], stdout=_b64(edited_receipt_v6)),
                _proc(["gh"], stdout=_b64("schema: 1\n")),
                _proc(["gh"], returncode=1, stderr="Not Found (HTTP 404)"),
            ],
        ):
            tampered_v6 = self.mod.inspect_repo(self.target, branch="chore/migrate")
        self.assertEqual(tampered_v6.status, "unmanaged_workflow")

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
            custom_overrides=[],
        )

        # The signed-source contract has its own full CLI tests below.
        self.enterContext(mock.patch.object(self.mod, "_require_v6_contract"))

        def clone(_repo, _base, directory):
            workflow = directory / self.mod.WORKFLOW_PATH
            workflow.parent.mkdir(parents=True)
            workflow.write_bytes(
                (ROOT / "examples/github-actions/review-sensei-review.yml").read_bytes()
            )

        self.enterContext(mock.patch.object(self.mod, "_clone_repo", side_effect=clone))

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
            if args[:3] == ["gh", "pr", "create"]:
                return _proc(args, returncode=0, stdout="")
            if args[:3] == ["gh", "pr", "list"]:
                return _proc(
                    args,
                    returncode=0,
                    stdout="https://github.com/acme/widgets/pull/12\n",
                )
            return _proc(args, returncode=0, stdout="configured")

        with mock.patch.object(self.mod, "_run", side_effect=fake_empty_stdout):
            created = self.mod.apply_migration(
                ready, branch="chore/v6", caller_text="v6\n"
            )
        self.assertEqual(created.status, "pr_created")
        self.assertEqual(created.pr_url, "https://github.com/acme/widgets/pull/12")

    def test_apply_entry_checks_actual_pair_before_push_and_preserves_operator_files(
        self,
    ):
        canonical = self.mod.RESOURCE_CALLER.read_bytes().decode("utf-8")
        predecessor = (
            (ROOT / "examples/github-actions/review-sensei-review.yml")
            .read_bytes()
            .decode("utf-8")
        )
        callee = (
            (ROOT / self.mod.CONTRACT["workflow_path"]).read_bytes().decode("utf-8")
        )
        tag, source = "a" * 40, "b" * 40
        operator = (ROOT / "tests/fixtures/setup-v6/operator-policy.yml").read_text()
        bad_template = (
            Path(self.enterContext(tempfile.TemporaryDirectory())) / "caller.yml"
        )
        bad_template.write_bytes(
            canonical.replace("      repository_id:", "      model:").encode("utf-8")
        )
        receipt_header = (
            "# ReviewSensei v6 installation ID: 12\n"
            "# ReviewSensei v6 repository ID: 34\n"
            f"# ReviewSensei v6 enrollment receipt: {'a' * 43}\n"
        )
        released_switch = (
            ROOT
            / "deploy/cloudflare/fixtures/released-v4-resolve-trigger-runner-switch.yml"
        ).read_text()
        generic_runner = predecessor.replace(
            "\n    with:\n", "\n    with:\n      hosted_runner: example-linux\n", 1
        )
        for case, expected in (
            ("managed", "pr_created"),
            ("released_switch", "manual_runner_migration"),
            ("runner_switch_during_clone", "manual_runner_migration"),
            ("generic_runner", "unmanaged_workflow"),
            ("current", "already_v6"),
            ("migrated_during_clone", "already_v6"),
            ("receipt_migrated_during_clone", "already_v6"),
            ("receipt_edited_during_clone", "unmanaged_workflow"),
            ("midfile_receipt_during_clone", "unmanaged_workflow"),
            ("custom", "unmanaged_workflow"),
            ("future", "unmanaged_workflow"),
            ("edited_during_clone", "unmanaged_workflow"),
            ("unsigned", "apply_error"),
            ("wrong_source", "apply_error"),
            ("wrong_caller", "apply_error"),
            ("wrong_callee", "apply_error"),
            ("missing_callee", "apply_error"),
        ):
            workflow = {
                "custom": predecessor + "# operator edit\n",
                "released_switch": released_switch,
                "generic_runner": generic_runner,
                "future": predecessor.replace("setup version: 5", "setup version: 9"),
                "current": canonical,
            }.get(case, predecessor)
            cloned_workflow = {
                "edited_during_clone": workflow + "# changed\n",
                "runner_switch_during_clone": released_switch,
                "migrated_during_clone": canonical,
                "receipt_migrated_during_clone": receipt_header + canonical,
                "receipt_edited_during_clone": receipt_header
                + canonical
                + "# edited\n",
                "midfile_receipt_during_clone": canonical + receipt_header,
            }.get(case, workflow)
            mutations = []

            def clone(_repo, _base, directory):
                path = directory / self.mod.WORKFLOW_PATH
                path.parent.mkdir(parents=True)
                path.write_bytes(cloned_workflow.encode("utf-8"))
                (directory / self.mod.CONFIG_PATH).write_bytes(operator.encode("utf-8"))
                (directory / self.mod.UNINSTALL_PATH).write_bytes(
                    b"# operator cleanup\n"
                )

            def run(args, *, cwd=None, check=True):
                if args[:3] == ["gh", "repo", "view"]:
                    return _proc(
                        args,
                        stdout=json.dumps(
                            {
                                "nameWithOwner": "acme/widgets",
                                "defaultBranchRef": {"name": "main"},
                            }
                        ),
                    )
                if args[:2] == ["gh", "api"]:
                    path = args[2]
                    if path == "repos/malsabbagh/review-sensei/git/ref/tags/v6-stable":
                        return _proc(
                            args,
                            stdout=json.dumps(
                                {
                                    "ref": "refs/tags/v6-stable",
                                    "object": {"type": "tag", "sha": tag},
                                }
                            ),
                        )
                    if path == "repos/malsabbagh/review-sensei/git/tags/" + tag:
                        return _proc(
                            args,
                            stdout=json.dumps(
                                {
                                    "sha": tag,
                                    "tag": "v6-stable",
                                    "verification": {"verified": case != "unsigned"},
                                    "object": {
                                        "type": "commit",
                                        "sha": "main"
                                        if case == "wrong_source"
                                        else source,
                                    },
                                }
                            ),
                        )
                    if (
                        path
                        == "repos/malsabbagh/review-sensei/contents/"
                        + self.mod.CONTRACT["workflow_path"]
                        + "?ref="
                        + source
                    ):
                        if case != "missing_callee":
                            return _proc(
                                args,
                                stdout=_b64(
                                    callee.replace("type: string", "type: number", 1)
                                    if case == "wrong_callee"
                                    else callee
                                ),
                            )
                    elif (
                        path
                        == "repos/acme/widgets/contents/"
                        + self.mod.WORKFLOW_PATH
                        + "?ref=main"
                    ):
                        return _proc(args, stdout=_b64(workflow))
                    elif (
                        path
                        == "repos/acme/widgets/contents/"
                        + self.mod.CONFIG_PATH
                        + "?ref=main"
                    ):
                        return _proc(args, stdout=_b64(operator))
                    elif (
                        path
                        != "repos/acme/widgets/contents/"
                        + self.mod.UNINSTALL_PATH
                        + "?ref=main"
                        and path
                        != "repos/acme/widgets/git/ref/heads/" + self.mod.DEFAULT_BRANCH
                    ):
                        self.fail(f"unexpected API read: {path}")
                    return _proc(args, returncode=1, stderr="Not Found (HTTP 404)")
                if args[:3] == ["gh", "pr", "list"]:
                    return _proc(args, stdout="")
                if args[:2] == ["git", "config"]:
                    return _proc(args, stdout="fixture")
                if args[:2] in (
                    ["git", "checkout"],
                    ["git", "add"],
                    ["git", "commit"],
                    ["git", "push"],
                ) or args[:3] == ["gh", "pr", "create"]:
                    mutations.append(args)
                    if args[:2] == ["git", "push"]:
                        self.assertEqual(
                            (cwd / self.mod.WORKFLOW_PATH).read_bytes(),
                            self.mod._stable_caller(canonical).encode("utf-8"),
                        )
                        self.assertEqual(
                            (cwd / self.mod.CONFIG_PATH).read_bytes(),
                            operator.encode("utf-8"),
                        )
                        self.assertEqual(
                            (cwd / self.mod.UNINSTALL_PATH).read_bytes(),
                            b"# operator cleanup\n",
                        )
                    return _proc(args, stdout="https://github.com/acme/widgets/pull/8")
                self.fail(f"unexpected command: {args}")

            with (
                self.subTest(case=case),
                mock.patch.object(
                    self.mod,
                    "RESOURCE_CALLER",
                    bad_template
                    if case == "wrong_caller"
                    else self.mod.RESOURCE_CALLER,
                ),
                mock.patch.object(self.mod, "_run", side_effect=run),
                mock.patch.object(self.mod, "_clone_repo", side_effect=clone),
                redirect_stdout(io.StringIO()) as out,
            ):
                code = self.mod.main(["--repo", "acme/widgets", "--apply", "--json"])
                item = json.loads(out.getvalue())[0]
                self.assertEqual(item["status"], expected)
                if expected == "manual_runner_migration":
                    self.assertIn("with.hosted_runner", item["note"])
                self.assertEqual(code, int(expected == "apply_error"))
                self.assertEqual(bool(mutations), expected == "pr_created")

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

    def test_clone_disables_autocrlf_and_apply_preserves_lf_under_crlf_defaults(
        self,
    ) -> None:
        recorded: list[list[str]] = []

        def fake_clone_run(
            args: list[str], *, cwd: Path | None = None, check: bool = True
        ):
            recorded.append(args)
            return _proc(args, returncode=0)

        with mock.patch.object(self.mod, "_run", side_effect=fake_clone_run):
            self.mod._clone_repo(
                "acme/widgets",
                "main",
                Path(self.enterContext(tempfile.TemporaryDirectory())) / "dest",
            )
        self.assertEqual(len(recorded), 1)
        self.assertEqual(
            recorded[0][:8],
            [
                "git",
                "clone",
                "-c",
                "core.autocrlf=false",
                "-c",
                "core.eol=lf",
                "--depth=1",
                "--branch",
            ],
        )

        # Simulate Windows Path.write_text default newline translation.
        orig_write_text = Path.write_text

        def windows_write_text(
            path: Path, data: str, encoding=None, errors=None, newline=None
        ):
            if newline is None:
                newline = "\r\n"
            return orig_write_text(
                path, data, encoding=encoding, errors=errors, newline=newline
            )

        with mock.patch.object(Path, "write_text", windows_write_text):
            self.test_apply_entry_checks_actual_pair_before_push_and_preserves_operator_files()

        # CRLF bytes on disk must remain unmanaged without rewriting.
        ready = self.mod.RepoInspection(
            repo="acme/widgets",
            default_branch="main",
            status="ready_to_migrate",
            current_uses=[
                "malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@v5"
            ],
            has_config=True,
            has_uninstall=False,
            custom_overrides=[],
        )
        crlf_predecessor = (
            (ROOT / "examples/github-actions/review-sensei-review.yml")
            .read_bytes()
            .replace(b"\n", b"\r\n")
        )
        canonical = self.mod.RESOURCE_CALLER.read_bytes().decode("utf-8")

        def clone_crlf(_repo, _base, directory):
            wf = directory / self.mod.WORKFLOW_PATH
            wf.parent.mkdir(parents=True)
            wf.write_bytes(crlf_predecessor)

        with (
            mock.patch.object(self.mod, "_require_v6_contract"),
            mock.patch.object(self.mod, "_clone_repo", side_effect=clone_crlf),
            mock.patch.object(
                self.mod,
                "_run",
                return_value=_proc(["gh"], returncode=1, stderr="Not Found (HTTP 404)"),
            ),
        ):
            res = self.mod.apply_migration(
                ready, branch="chore/v6", caller_text=canonical
            )
        self.assertEqual(res.status, "unmanaged_workflow")

    def test_non_v6_and_customized_v6_workflows_never_overwrite_and_cli_written_flag(
        self,
    ) -> None:
        from review_sensei_github.cli import main as setup_cli
        from review_sensei_github.errors import GitHubSetupError
        from review_sensei_github.setup import (
            inspect_installed_caller_drift,
            migrate_caller_preserving_customizations,
        )

        # (a) Unrelated non-V6 workflow inspected with tag v6 must not be marked migratable to v6.
        unrelated = "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
        unrelated_drift = inspect_installed_caller_drift(
            unrelated, public_workflow_tag="v6"
        )
        self.assertNotEqual(unrelated_drift.target_contract_version, "v6")
        self.assertNotIn("v6_caller", unrelated_drift.stale_sections)
        with self.assertRaisesRegex(GitHubSetupError, "unrecognized caller"):
            migrate_caller_preserving_customizations(
                unrelated, public_workflow_tag="v6"
            )

        # (b) Customized V6 caller with pinned secrets / runner labels must not be overwritten.
        canonical = self.mod.RESOURCE_CALLER.read_bytes().decode("utf-8")
        customized_v6 = canonical.replace(
            "secrets.OPENAI_API_KEY", "secrets.CUSTOM_PINNED_KEY"
        ).replace(
            "      event: ${{ github.event_name }}\n",
            "      event: ${{ github.event_name }}\n      hosted_runner: custom-runner\n",
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            wf = repo / self.mod.WORKFLOW_PATH
            wf.parent.mkdir(parents=True)
            wf.write_bytes(customized_v6.encode("utf-8"))
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = setup_cli(
                    [
                        "setup",
                        "--context-root",
                        str(repo),
                        "--public-workflow-tag",
                        "v6",
                        "--migrate",
                        "--write",
                    ]
                )
            self.assertNotEqual(rc, 0)
            self.assertEqual(wf.read_bytes(), customized_v6.encode("utf-8"))

            # (c) cli --write --json against an already-current v6 caller reports written=False.
            wf.write_bytes(canonical.encode("utf-8"))
            out = io.StringIO()
            with redirect_stdout(out):
                rc_current = setup_cli(
                    [
                        "setup",
                        "--context-root",
                        str(repo),
                        "--public-workflow-tag",
                        "v6",
                        "--migrate",
                        "--write",
                        "--json",
                    ]
                )
            self.assertEqual(rc_current, 0)
            payload = json.loads(out.getvalue())
            self.assertFalse(payload["written"])
            self.assertEqual(payload["diff"], "")
            self.assertTrue(payload["drift"]["is_current"])


if __name__ == "__main__":
    unittest.main()
