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

ROOT = Path(__file__).resolve().parents[2]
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

            preview_path = (
                Path(self.enterContext(tempfile.TemporaryDirectory())) / "preview.json"
            )

            def run(args, *, cwd=None, check=True):
                if args[:3] == ["gh", "repo", "view"]:
                    return _proc(
                        args,
                        stdout=json.dumps(
                            {
                                "nameWithOwner": "acme/widgets",
                                "defaultBranchRef": {"name": "main"},
                                "databaseId": 34,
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
                redirect_stdout(io.StringIO()) as preview_out,
            ):
                preview_code = self.mod.main(
                    [
                        "--repo",
                        "acme/widgets",
                        "--dry-run",
                        "--preview-output",
                        str(preview_path),
                        "--json",
                    ]
                )
                self.assertEqual(preview_code, 0)
                preview_item = json.loads(preview_out.getvalue())[0]
                self.assertEqual(preview_item["repo_id"], 34)
                self.assertEqual(mutations, [])

                with redirect_stdout(io.StringIO()) as out:
                    code = self.mod.main(
                        [
                            "--repo",
                            "acme/widgets",
                            "--apply",
                            "--from-preview",
                            str(preview_path),
                            "--json",
                        ]
                    )
                item = json.loads(out.getvalue())[0]
                self.assertEqual(item["status"], expected)
                if expected == "manual_runner_migration":
                    self.assertIn("with.hosted_runner", item["note"])
                if case in ("unsigned", "wrong_source"):
                    self.assertEqual(
                        item["note"], "v6_setup_runner_identity_unverified"
                    )
                elif case in ("wrong_callee", "missing_callee"):
                    self.assertEqual(item["note"], "v6_setup_runner_contract_mismatch")
                elif case == "wrong_caller":
                    self.assertEqual(item["note"], "v6_setup_caller_contract_mismatch")
                self.assertEqual(code, int(expected == "apply_error"))
                self.assertEqual(bool(mutations), expected == "pr_created")

    def test_discover_owner_repos_and_argparse_default(self) -> None:
        args = self.mod.parse_args(["--scan-owner", "acme"])
        self.assertFalse(args.apply)

        payload = json.dumps(
            [
                {
                    "id": 1,
                    "full_name": self.mod.SELF_REPOSITORY,
                    "default_branch": "main",
                    "archived": False,
                    "fork": False,
                },
                {
                    "id": 2,
                    "full_name": "acme/archived",
                    "default_branch": "main",
                    "archived": True,
                    "fork": False,
                },
                {
                    "id": 3,
                    "full_name": "acme/forked",
                    "default_branch": "main",
                    "archived": False,
                    "fork": True,
                },
                {
                    "id": 4,
                    "full_name": "acme/active",
                    "default_branch": "master",
                    "archived": False,
                    "fork": False,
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

    def test_paginated_discovery_0_100_101_multipage_dedup_and_page_failure(
        self,
    ) -> None:
        def make_row(
            idx: int,
            *,
            archived: bool = False,
            fork: bool = False,
            branch: str = "main",
            slug: str | None = None,
        ) -> dict:
            return {
                "id": idx,
                "full_name": slug or f"acme/repo-{idx:03d}",
                "default_branch": branch,
                "archived": archived,
                "fork": fork,
            }

        for total in (0, 100, 101, 205):
            with self.subTest(total=total):
                rows = [make_row(i) for i in range(1, total + 1)]

                def fake_pages(args, *, cwd=None, check=True, _rows=rows):
                    self.assertEqual(args[:2], ["gh", "api"])
                    path = args[2]
                    page = int(path.split("&page=")[1].split("&")[0])
                    start = (page - 1) * 100
                    chunk = _rows[start : start + 100]
                    return _proc(args, stdout=json.dumps(chunk))

                with mock.patch.object(self.mod, "_run", side_effect=fake_pages):
                    summary = self.mod._discover_owner_repos_paginated(
                        "acme", include_self=False
                    )
                self.assertEqual(len(summary.targets), total)
                self.assertEqual(summary.total_visible, total)

        # Filtered entries on page 1 + repeated entry across pages + missing branch + org->user fallback.
        page1 = (
            [make_row(1, archived=True), make_row(2, fork=True)]
            + [make_row(3, slug=self.mod.SELF_REPOSITORY)]
            + [make_row(4, branch="")]
            + [make_row(i) for i in range(5, 101)]
        )
        page2 = [make_row(5), make_row(101)]  # id=5 repeated from page 1

        def fake_user_fallback(args, *, cwd=None, check=True):
            path = args[2]
            if path.startswith("orgs/"):
                return _proc(args, returncode=1, stderr="Not Found (HTTP 404)")
            if "page=1&" in path:
                return _proc(args, stdout=json.dumps(page1))
            if "page=2&" in path:
                return _proc(args, stdout=json.dumps(page2))
            self.fail(f"unexpected page: {path}")

        with mock.patch.object(self.mod, "_run", side_effect=fake_user_fallback):
            summary = self.mod._discover_owner_repos_paginated(
                "alice", include_self=False
            )
        self.assertEqual(summary.pages_fetched, 2)
        self.assertEqual(summary.duplicates_removed, 1)
        self.assertEqual(summary.excluded_archived, 1)
        self.assertEqual(summary.excluded_forks, 1)
        self.assertEqual(summary.excluded_self, 1)
        self.assertEqual(summary.excluded_missing_branch, 1)
        self.assertEqual(len(summary.targets), 97)  # 5..100 (96) + 101 (1)

        # Page 2 failure must abort discovery and exit 1 without writing preview or applying.
        def fake_page2_fail(args, *, cwd=None, check=True):
            if "&page=1&" in args[2]:
                return _proc(
                    args, stdout=json.dumps([make_row(i) for i in range(1, 101)])
                )
            return _proc(args, returncode=1, stderr="HTTP 500 Server Error")

        with tempfile.TemporaryDirectory() as tmp:
            bad_preview_out = Path(tmp) / "should-not-exist.json"
            valid_preview = Path(tmp) / "preview.json"
            valid_preview.write_text(
                json.dumps(
                    {
                        "schema_version": self.mod.PREVIEW_SCHEMA_VERSION,
                        "branch": self.mod.DEFAULT_BRANCH,
                        "target_caller_ref": self.mod.V6_REUSABLE_REF,
                        "target_caller_sha256": self.mod._digest(
                            self.mod._stable_caller(
                                self.mod.RESOURCE_CALLER.read_bytes().decode("utf-8")
                            )
                        ),
                        "discovery": None,
                        "targets": [],
                    }
                ),
                encoding="utf-8",
            )
            with (
                mock.patch.object(self.mod, "_run", side_effect=fake_page2_fail),
                redirect_stderr(io.StringIO()) as err,
            ):
                rc_dry = self.mod.main(
                    [
                        "--scan-owner",
                        "acme",
                        "--dry-run",
                        "--preview-output",
                        str(bad_preview_out),
                        "--json",
                    ]
                )
            self.assertEqual(rc_dry, 1)
            self.assertFalse(bad_preview_out.exists())
            self.assertIn("incomplete discovery", err.getvalue())

            with (
                mock.patch.object(self.mod, "_run", side_effect=fake_page2_fail),
                mock.patch.object(self.mod, "apply_migration") as mock_apply,
                redirect_stderr(io.StringIO()) as err_apply,
            ):
                rc_apply = self.mod.main(
                    [
                        "--scan-owner",
                        "acme",
                        "--apply",
                        "--from-preview",
                        str(valid_preview),
                        "--json",
                    ]
                )
            self.assertEqual(rc_apply, 1)
            self.assertIn("incomplete discovery", err_apply.getvalue())
            mock_apply.assert_not_called()

        # Conflicting duplicate entries in discovery must fail closed.
        def fake_conflicting_dup(args, *, cwd=None, check=True):
            return _proc(
                args,
                stdout=json.dumps(
                    [
                        make_row(42, slug="acme/alpha", branch="main"),
                        make_row(42, slug="acme/alpha", branch="develop"),
                    ]
                ),
            )

        with mock.patch.object(self.mod, "_run", side_effect=fake_conflicting_dup):
            with self.assertRaisesRegex(
                self.mod.DiscoveryIncompleteError, "conflicting duplicate"
            ):
                self.mod._discover_owner_repos_paginated("acme", include_self=False)

        # Same slug with differing repo_id must also fail closed.
        def fake_conflicting_slug(args, *, cwd=None, check=True):
            return _proc(
                args,
                stdout=json.dumps(
                    [
                        make_row(42, slug="acme/alpha", branch="main"),
                        make_row(99, slug="acme/alpha", branch="main"),
                    ]
                ),
            )

        with mock.patch.object(self.mod, "_run", side_effect=fake_conflicting_slug):
            with self.assertRaisesRegex(
                self.mod.DiscoveryIncompleteError, "conflicting duplicate"
            ):
                self.mod._discover_owner_repos_paginated("acme", include_self=False)

    def test_preview_bound_apply_blocks_new_repo_changed_branch_and_existing_pr(
        self,
    ) -> None:
        predecessor = (
            (ROOT / "examples/github-actions/review-sensei-review.yml")
            .read_bytes()
            .decode("utf-8")
        )
        callee = (
            (ROOT / self.mod.CONTRACT["workflow_path"]).read_bytes().decode("utf-8")
        )
        tag, source = "a" * 40, "b" * 40

        with tempfile.TemporaryDirectory() as tmp:
            preview_path = Path(tmp) / "preview.json"

            # Phase 1: dry-run preview sees acme/ok (main), acme/moved (main), acme/has-pr (main).
            phase = {"mode": "preview"}
            mutations: list[str] = []

            def fake_run(args, *, cwd=None, check=True):
                if args[:2] == ["gh", "api"]:
                    path = args[2]
                    if path.startswith("orgs/acme/repos"):
                        if "page=1" not in path:
                            return _proc(args, stdout="[]")
                        rows = [
                            {
                                "id": 10,
                                "full_name": "acme/ok",
                                "default_branch": "main",
                                "archived": False,
                                "fork": False,
                            },
                            {
                                "id": 11,
                                "full_name": "acme/moved",
                                "default_branch": (
                                    "main" if phase["mode"] == "preview" else "trunk"
                                ),
                                "archived": False,
                                "fork": False,
                            },
                            {
                                "id": 12,
                                "full_name": "acme/has-pr",
                                "default_branch": "main",
                                "archived": False,
                                "fork": False,
                            },
                        ]
                        if phase["mode"] == "apply":
                            rows.append(
                                {
                                    "id": 13,
                                    "full_name": "acme/new-repo",
                                    "default_branch": "main",
                                    "archived": False,
                                    "fork": False,
                                }
                            )
                        return _proc(args, stdout=json.dumps(rows))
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
                                    "verification": {"verified": True},
                                    "object": {"type": "commit", "sha": source},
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
                        return _proc(args, stdout=_b64(callee))
                    if f"/contents/{self.mod.WORKFLOW_PATH}" in path:
                        return _proc(args, stdout=_b64(predecessor))
                    if f"/contents/{self.mod.CONFIG_PATH}" in path:
                        return _proc(args, stdout=_b64("schema: 1\n"))
                    return _proc(args, returncode=1, stderr="Not Found (HTTP 404)")
                if args[:3] == ["gh", "pr", "list"]:
                    repo = args[args.index("--repo") + 1]
                    if repo == "acme/has-pr" and phase["mode"] == "apply":
                        return _proc(
                            args, stdout="https://github.com/acme/has-pr/pull/5\n"
                        )
                    return _proc(args, stdout="")
                if args[:2] == ["git", "config"]:
                    return _proc(args, stdout="fixture")
                if args[:2] in (
                    ["git", "checkout"],
                    ["git", "add"],
                    ["git", "commit"],
                    ["git", "push"],
                ):
                    return _proc(args, stdout="")
                if args[:3] == ["gh", "pr", "create"]:
                    repo = args[args.index("--repo") + 1]
                    mutations.append(repo)
                    return _proc(args, stdout=f"https://github.com/{repo}/pull/1\n")
                self.fail(f"unexpected command: {args}")

            def fake_clone(_repo, _base, directory):
                wf = directory / self.mod.WORKFLOW_PATH
                wf.parent.mkdir(parents=True)
                wf.write_bytes(predecessor.encode("utf-8"))

            with (
                mock.patch.object(self.mod, "_run", side_effect=fake_run),
                mock.patch.object(self.mod, "_clone_repo", side_effect=fake_clone),
                redirect_stdout(io.StringIO()) as out1,
            ):
                rc1 = self.mod.main(
                    [
                        "--scan-owner",
                        "acme",
                        "--dry-run",
                        "--preview-output",
                        str(preview_path),
                        "--json",
                    ]
                )
            self.assertEqual(rc1, 0)
            self.assertEqual(mutations, [])
            self.assertTrue(preview_path.is_file())
            self.assertEqual(len(json.loads(out1.getvalue())), 3)

            # Phase 2: apply --from-preview only mutates acme/ok.
            phase["mode"] = "apply"
            with (
                mock.patch.object(self.mod, "_run", side_effect=fake_run),
                mock.patch.object(self.mod, "_clone_repo", side_effect=fake_clone),
                redirect_stdout(io.StringIO()) as out2,
            ):
                rc2 = self.mod.main(
                    [
                        "--scan-owner",
                        "acme",
                        "--apply",
                        "--from-preview",
                        str(preview_path),
                        "--json",
                    ]
                )
            self.assertEqual(rc2, 0)
            by_repo = {
                item["repo"]: item["status"] for item in json.loads(out2.getvalue())
            }
            self.assertEqual(
                by_repo,
                {
                    "acme/ok": "pr_created",
                    "acme/moved": "stale_preview",
                    "acme/has-pr": "open_pr_exists",
                    "acme/new-repo": "unapproved_target",
                },
            )
            self.assertEqual(mutations, ["acme/ok"])

    def test_copied_skill_runs_isolated_outside_checkout_with_recording_fake_gh(
        self,
    ) -> None:
        import os
        import shutil
        import stat

        import yaml

        skill_src = ROOT / ".agents" / "skills" / "migrate-reviewsensei-v6"
        raw_skill = (skill_src / "SKILL.md").read_text(encoding="utf-8")
        _, fm_text, _ = raw_skill.split("---\n", 2)
        fm = yaml.safe_load(fm_text)
        self.assertEqual(fm["name"], "migrate-reviewsensei-v6")
        self.assertNotIn("disable-model-invocation", fm)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "unrelated-project"
            home = base / "clean-home"
            fake_bin = base / "bin"
            project.mkdir()
            home.mkdir()
            fake_bin.mkdir()

            copied = project / ".agents" / "skills" / "migrate-reviewsensei-v6"
            shutil.copytree(skill_src, copied)
            log_file = base / "gh-calls.jsonl"
            preview_file = base / "preview.json"

            # Recording fake gh executable (101 repos across 2 pages, all no_workflow).
            fake_gh_source = (
                "import json, os, sys\n"
                "log = os.environ['FAKE_GH_LOG']\n"
                "with open(log, 'a', encoding='utf-8') as f:\n"
                "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                "args = sys.argv[1:]\n"
                "if args[:2] == ['api', 'orgs/acme/repos?per_page=100&page=1&type=all']:\n"
                "    rows = [{'id': i, 'full_name': f'acme/r{i:03d}', 'default_branch': 'main', 'archived': False, 'fork': False} for i in range(1, 101)]\n"
                "    print(json.dumps(rows))\n"
                "    sys.exit(0)\n"
                "if args[:2] == ['api', 'orgs/acme/repos?per_page=100&page=2&type=all']:\n"
                "    print(json.dumps([{'id': 101, 'full_name': 'acme/r101', 'default_branch': 'main', 'archived': False, 'fork': False}]))\n"
                "    sys.exit(0)\n"
                "sys.stderr.write('gh: Not Found (HTTP 404)\\n')\n"
                "sys.exit(1)\n"
            )
            env = {
                "HOME": str(home),
                "FAKE_GH_LOG": str(log_file),
            }
            if os.name == "nt":
                # Windows CreateProcessW ignores extensionless and .cmd shims when
                # args[0] is bare "gh", and cmd.exe splits unquoted "&" in API
                # query strings. Intercept "gh" via a test-only sitecustomize shim
                # and drop the real PATH so gh.exe can never be invoked.
                fake_gh_script = fake_bin / "fake_gh.py"
                fake_gh_script.write_text(fake_gh_source, encoding="utf-8")
                pyshim = base / "pyshim"
                pyshim.mkdir()
                (pyshim / "sitecustomize.py").write_text(
                    "import os, subprocess, sys\n"
                    "_orig_run = subprocess.run\n"
                    "_fake_gh = os.environ['FAKE_GH_SCRIPT']\n"
                    "def _patched_run(args, *popenargs, **kwargs):\n"
                    "    if isinstance(args, (list, tuple)) and args and args[0] == 'gh':\n"
                    "        args = [sys.executable, _fake_gh, *args[1:]]\n"
                    "        child_env = dict(os.environ if kwargs.get('env') is None else kwargs['env'])\n"
                    "        child_env.pop('PYTHONPATH', None)\n"
                    "        child_env.pop('FAKE_GH_SCRIPT', None)\n"
                    "        kwargs['env'] = child_env\n"
                    "    return _orig_run(args, *popenargs, **kwargs)\n"
                    "subprocess.run = _patched_run\n",
                    encoding="utf-8",
                )
                for key in (
                    "SYSTEMROOT",
                    "WINDIR",
                    "COMSPEC",
                    "PATHEXT",
                    "TEMP",
                    "TMP",
                ):
                    if key in os.environ:
                        env[key] = os.environ[key]
                env["USERPROFILE"] = str(home)
                env["APPDATA"] = str(home)
                env["LOCALAPPDATA"] = str(home)
                env["PATH"] = str(fake_bin)
                env["FAKE_GH_SCRIPT"] = str(fake_gh_script)
                env["PYTHONPATH"] = str(pyshim)
            else:
                fake_gh = fake_bin / "gh"
                fake_gh.write_text(
                    f"#!{sys.executable}\n{fake_gh_source}",
                    encoding="utf-8",
                )
                fake_gh.chmod(fake_gh.stat().st_mode | stat.S_IXUSR)
                env["PATH"] = f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(copied / "scripts" / "migrate_repo_to_v6.py"),
                    "--scan-owner",
                    "acme",
                    "--dry-run",
                    "--preview-output",
                    str(preview_file),
                ],
                cwd=project,
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("pages=2 visible=101 eligible=101", proc.stdout)
            self.assertIn("# summary total=101 no_workflow=101", proc.stdout)
            self.assertIn(
                "# omitted 101 no_workflow repositories (use --json for full per-repository list)",
                proc.stdout,
            )
            calls = [
                json.loads(line)
                for line in log_file.read_text(encoding="utf-8").splitlines()
            ]
            # 2 discovery page calls + 101 workflow content checks; zero PR or push calls.
            self.assertEqual(len(calls), 103)
            self.assertFalse(any("pr" in c for c in calls))
            preview_doc = json.loads(preview_file.read_text(encoding="utf-8"))
            self.assertEqual(len(preview_doc["targets"]), 101)

            # Copied skill must also refuse --apply without --from-preview with zero gh calls.
            log_file.write_text("", encoding="utf-8")
            for argv in (
                ["--repo", "acme/r001", "--apply"],
                ["--scan-owner", "acme", "--apply"],
            ):
                refused = subprocess.run(
                    [
                        sys.executable,
                        str(copied / "scripts" / "migrate_repo_to_v6.py"),
                        *argv,
                    ],
                    cwd=project,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                self.assertEqual(refused.returncode, 2)
                self.assertIn("--apply requires --from-preview", refused.stderr)
            self.assertEqual(log_file.read_text(encoding="utf-8"), "")

            # Copied skill apply with approved preview containing only no_workflow makes zero mutations.
            applied = subprocess.run(
                [
                    sys.executable,
                    str(copied / "scripts" / "migrate_repo_to_v6.py"),
                    "--scan-owner",
                    "acme",
                    "--apply",
                    "--from-preview",
                    str(preview_file),
                    "--json",
                ],
                cwd=project,
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(applied.returncode, 0, applied.stderr)
            apply_calls = [
                json.loads(line)
                for line in log_file.read_text(encoding="utf-8").splitlines()
            ]
            self.assertFalse(any("pr" in c for c in apply_calls))
            self.assertFalse(any("tags" in " ".join(c) for c in apply_calls))

    def test_apply_requires_from_preview_for_explicit_and_owner_modes(self) -> None:
        for argv in (
            ["--repo", "acme/app", "--apply"],
            ["--scan-owner", "acme", "--apply"],
            ["--repo", "acme/app", "--scan-owner", "acme", "--apply"],
        ):
            with (
                self.subTest(argv=argv),
                mock.patch.object(self.mod, "apply_migration") as mock_apply,
                mock.patch.object(self.mod, "_run") as mock_run,
                mock.patch.object(self.mod, "_clone_repo") as mock_clone,
                redirect_stderr(io.StringIO()) as err,
                self.assertRaises(SystemExit) as ctx,
            ):
                self.mod.main(argv)
            self.assertNotEqual(ctx.exception.code, 0)
            self.assertIn("--apply requires --from-preview", err.getvalue())
            mock_apply.assert_not_called()
            mock_run.assert_not_called()
            mock_clone.assert_not_called()

    def test_resolve_explicit_repo_uses_database_id_and_api_fallback(self) -> None:
        with mock.patch.object(
            self.mod,
            "_run",
            return_value=_proc(
                ["gh"],
                stdout=json.dumps(
                    {
                        "nameWithOwner": "acme/app",
                        "defaultBranchRef": {"name": "main"},
                        "databaseId": 777,
                    }
                ),
            ),
        ) as mock_run:
            target = self.mod._resolve_explicit_repo("acme/app")
        self.assertEqual(target.repo_id, 777)
        self.assertEqual(
            mock_run.call_args[0][0],
            [
                "gh",
                "repo",
                "view",
                "acme/app",
                "--json",
                "nameWithOwner,defaultBranchRef,databaseId",
            ],
        )

        # Fallback to gh api repos/{slug} when databaseId is omitted
        with mock.patch.object(
            self.mod,
            "_run",
            side_effect=[
                _proc(
                    ["gh"],
                    stdout=json.dumps(
                        {
                            "nameWithOwner": "acme/app",
                            "defaultBranchRef": {"name": "main"},
                        }
                    ),
                ),
                _proc(["gh"], stdout=json.dumps({"id": 888})),
            ],
        ) as mock_fallback:
            fallback_target = self.mod._resolve_explicit_repo("acme/app")
        self.assertEqual(fallback_target.repo_id, 888)
        self.assertEqual(
            mock_fallback.call_args_list[1][0][0], ["gh", "api", "repos/acme/app"]
        )

    def test_load_preview_file_rejects_malformed_and_conflicting_previews(self) -> None:
        target_sha = self.mod._digest(
            self.mod._stable_caller(
                self.mod.RESOURCE_CALLER.read_bytes().decode("utf-8")
            )
        )
        caller_sha = "1" * 64
        good_entry = {
            "repo": "acme/app",
            "default_branch": "main",
            "status": "ready_to_migrate",
            "repo_id": 10,
            "caller_sha256": caller_sha,
            "target_caller_sha256": target_sha,
        }
        good_doc = {
            "schema_version": self.mod.PREVIEW_SCHEMA_VERSION,
            "branch": self.mod.DEFAULT_BRANCH,
            "target_caller_ref": self.mod.V6_REUSABLE_REF,
            "target_caller_sha256": target_sha,
            "discovery": None,
            "targets": [good_entry],
        }

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            # Missing file and directory (unreadable)
            with redirect_stderr(io.StringIO()):
                rc_missing = self.mod.main(
                    [
                        "--repo",
                        "acme/app",
                        "--apply",
                        "--from-preview",
                        str(base / "missing.json"),
                    ]
                )
            self.assertEqual(rc_missing, 1)

            with redirect_stderr(io.StringIO()):
                rc_dir = self.mod.main(
                    [
                        "--repo",
                        "acme/app",
                        "--apply",
                        "--from-preview",
                        str(base),
                    ]
                )
            self.assertEqual(rc_dir, 1)

            # Invalid JSON
            bad_json = base / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            with self.assertRaises(json.JSONDecodeError):
                self.mod._load_preview_file(bad_json)

            # Wrong branch / mismatched target_caller_sha256 rejected by main()
            wrong_branch_file = base / "wrong-branch.json"
            wrong_branch_file.write_text(
                json.dumps({**good_doc, "branch": "other/branch"}), encoding="utf-8"
            )
            with (
                mock.patch.object(self.mod, "apply_migration") as mock_apply,
                redirect_stderr(io.StringIO()) as err_branch,
            ):
                rc_branch = self.mod.main(
                    [
                        "--repo",
                        "acme/app",
                        "--apply",
                        "--from-preview",
                        str(wrong_branch_file),
                    ]
                )
            self.assertEqual(rc_branch, 1)
            self.assertIn("does not match --branch", err_branch.getvalue())
            mock_apply.assert_not_called()

            wrong_sha_file = base / "wrong-sha.json"
            wrong_sha_file.write_text(
                json.dumps(
                    {
                        **good_doc,
                        "target_caller_sha256": "f" * 64,
                        "targets": [{**good_entry, "target_caller_sha256": "f" * 64}],
                    }
                ),
                encoding="utf-8",
            )
            with (
                mock.patch.object(self.mod, "apply_migration") as mock_apply,
                redirect_stderr(io.StringIO()) as err_sha,
            ):
                rc_sha = self.mod.main(
                    [
                        "--repo",
                        "acme/app",
                        "--apply",
                        "--from-preview",
                        str(wrong_sha_file),
                    ]
                )
            self.assertEqual(rc_sha, 1)
            self.assertIn("target_caller_sha256", err_sha.getvalue())
            mock_apply.assert_not_called()

            invalid_docs: list[tuple[str, object]] = [
                ("non_dict", []),
                ("wrong_schema", {**good_doc, "schema_version": "2.0"}),
                (
                    "missing_branch",
                    {k: v for k, v in good_doc.items() if k != "branch"},
                ),
                ("empty_branch", {**good_doc, "branch": "   "}),
                (
                    "missing_target_sha",
                    {k: v for k, v in good_doc.items() if k != "target_caller_sha256"},
                ),
                ("bad_target_sha", {**good_doc, "target_caller_sha256": "short"}),
                ("non_list_targets", {**good_doc, "targets": {}}),
                ("non_dict_entry", {**good_doc, "targets": ["bad"]}),
                (
                    "bad_repo_slug",
                    {**good_doc, "targets": [{**good_entry, "repo": "bad"}]},
                ),
                (
                    "missing_status",
                    {**good_doc, "targets": [{**good_entry, "status": ""}]},
                ),
                (
                    "bool_repo_id",
                    {**good_doc, "targets": [{**good_entry, "repo_id": True}]},
                ),
                (
                    "neg_repo_id",
                    {**good_doc, "targets": [{**good_entry, "repo_id": -1}]},
                ),
                (
                    "ready_missing_caller_sha",
                    {**good_doc, "targets": [{**good_entry, "caller_sha256": None}]},
                ),
                (
                    "ready_missing_branch",
                    {**good_doc, "targets": [{**good_entry, "default_branch": ""}]},
                ),
                (
                    "entry_target_sha_mismatch",
                    {
                        **good_doc,
                        "targets": [{**good_entry, "target_caller_sha256": "2" * 64}],
                    },
                ),
                (
                    "dup_conflict_repo_id",
                    {
                        **good_doc,
                        "targets": [good_entry, {**good_entry, "repo_id": 99}],
                    },
                ),
                (
                    "dup_conflict_branch",
                    {
                        **good_doc,
                        "targets": [
                            good_entry,
                            {**good_entry, "default_branch": "dev"},
                        ],
                    },
                ),
                (
                    "dup_conflict_caller_sha",
                    {
                        **good_doc,
                        "targets": [
                            good_entry,
                            {**good_entry, "caller_sha256": "3" * 64},
                        ],
                    },
                ),
                (
                    "dup_conflict_status",
                    {
                        **good_doc,
                        "targets": [
                            good_entry,
                            {**good_entry, "status": "no_workflow"},
                        ],
                    },
                ),
                (
                    "dup_conflict_id_diff_slug",
                    {
                        **good_doc,
                        "targets": [good_entry, {**good_entry, "repo": "acme/other"}],
                    },
                ),
            ]
            for label, doc in invalid_docs:
                with self.subTest(case=label):
                    p = base / f"{label}.json"
                    p.write_text(json.dumps(doc), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        self.mod._load_preview_file(p)

            # Identical duplicate collapses cleanly.
            dup_ok = base / "dup-ok.json"
            dup_ok.write_text(
                json.dumps({**good_doc, "targets": [good_entry, good_entry]}),
                encoding="utf-8",
            )
            loaded = self.mod._load_preview_file(dup_ok)
            self.assertEqual(len(loaded["targets"]), 1)

    def test_preview_entry_matches_fails_closed_on_identity_branch_and_hashes(
        self,
    ) -> None:
        caller_sha = "1" * 64
        target_sha = "2" * 64
        approved = {
            "repo": "acme/app",
            "repo_id": 10,
            "default_branch": "main",
            "status": "ready_to_migrate",
            "caller_sha256": caller_sha,
            "target_caller_sha256": target_sha,
        }
        live = self.mod.RepoInspection(
            repo="acme/app",
            repo_id=10,
            default_branch="main",
            status="ready_to_migrate",
            current_uses=[],
            has_config=True,
            has_uninstall=False,
            custom_overrides=[],
            caller_sha256=caller_sha,
            target_caller_sha256=target_sha,
        )
        self.assertIsNone(
            self.mod._preview_entry_matches(
                approved,
                live,
                target_caller_sha256=target_sha,
                preview_target_caller_sha256=target_sha,
            )
        )
        # Transferred/recreated repo (different repo_id)
        self.assertIsNotNone(
            self.mod._preview_entry_matches(
                approved,
                self.mod.replace(live, repo_id=99),
                target_caller_sha256=target_sha,
            )
        )
        # Missing live repo_id when preview recorded repo_id
        self.assertIsNotNone(
            self.mod._preview_entry_matches(
                approved,
                self.mod.replace(live, repo_id=None),
                target_caller_sha256=target_sha,
            )
        )
        # Stale default branch
        self.assertIsNotNone(
            self.mod._preview_entry_matches(
                approved,
                self.mod.replace(live, default_branch="trunk"),
                target_caller_sha256=target_sha,
            )
        )
        # Moved caller bytes
        self.assertIsNotNone(
            self.mod._preview_entry_matches(
                approved,
                self.mod.replace(live, caller_sha256="a" * 64),
                target_caller_sha256=target_sha,
            )
        )
        # Missing caller_sha256 in preview
        self.assertIsNotNone(
            self.mod._preview_entry_matches(
                {**approved, "caller_sha256": None},
                live,
                target_caller_sha256=target_sha,
            )
        )
        # Changed target_caller_sha256
        self.assertIsNotNone(
            self.mod._preview_entry_matches(
                approved,
                live,
                target_caller_sha256="b" * 64,
                preview_target_caller_sha256=target_sha,
            )
        )
        # Changed top-level preview_target_caller_sha256
        self.assertIsNotNone(
            self.mod._preview_entry_matches(
                {**approved, "target_caller_sha256": None},
                live,
                target_caller_sha256=target_sha,
                preview_target_caller_sha256="c" * 64,
            )
        )
        # Not approved as ready_to_migrate
        self.assertIsNotNone(
            self.mod._preview_entry_matches(
                {**approved, "status": "unmanaged_workflow"},
                live,
                target_caller_sha256=target_sha,
            )
        )

    def test_mixed_selectors_cannot_expand_preview_subset(self) -> None:
        predecessor = (
            (ROOT / "examples/github-actions/review-sensei-review.yml")
            .read_bytes()
            .decode("utf-8")
        )
        target_sha = self.mod._digest(
            self.mod._stable_caller(
                self.mod.RESOURCE_CALLER.read_bytes().decode("utf-8")
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            preview_path = Path(tmp) / "preview.json"
            preview_path.write_text(
                json.dumps(
                    {
                        "schema_version": self.mod.PREVIEW_SCHEMA_VERSION,
                        "branch": self.mod.DEFAULT_BRANCH,
                        "target_caller_ref": self.mod.V6_REUSABLE_REF,
                        "target_caller_sha256": target_sha,
                        "discovery": None,
                        "targets": [
                            {
                                "repo": "acme/ok",
                                "repo_id": 10,
                                "default_branch": "main",
                                "status": "ready_to_migrate",
                                "caller_sha256": self.mod._digest(predecessor),
                                "target_caller_sha256": target_sha,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            apply_calls: list[str] = []
            inspect_calls: list[str] = []

            def fake_run(args, *, cwd=None, check=True):
                if args[:2] == ["gh", "api"] and args[2].startswith("orgs/acme/repos"):
                    return _proc(
                        args,
                        stdout=json.dumps(
                            [
                                {
                                    "id": 10,
                                    "full_name": "acme/ok",
                                    "default_branch": "main",
                                    "archived": False,
                                    "fork": False,
                                },
                                {
                                    "id": 11,
                                    "full_name": "acme/new",
                                    "default_branch": "main",
                                    "archived": False,
                                    "fork": False,
                                },
                            ]
                        ),
                    )
                if args[:3] == ["gh", "repo", "view"]:
                    return _proc(
                        args,
                        stdout=json.dumps(
                            {
                                "nameWithOwner": "other/extra",
                                "defaultBranchRef": {"name": "main"},
                                "databaseId": 99,
                            }
                        ),
                    )
                if (
                    args[:2] == ["gh", "api"]
                    and f"/contents/{self.mod.WORKFLOW_PATH}" in args[2]
                ):
                    repo = args[2].split("/")[1] + "/" + args[2].split("/")[2]
                    inspect_calls.append(repo)
                    return _proc(args, stdout=_b64(predecessor))
                if (
                    args[:2] == ["gh", "api"]
                    and f"/contents/{self.mod.CONFIG_PATH}" in args[2]
                ):
                    return _proc(args, stdout=_b64("schema: 1\n"))
                if args[:3] == ["gh", "pr", "list"]:
                    return _proc(args, stdout="")
                return _proc(args, returncode=1, stderr="Not Found (HTTP 404)")

            def fake_apply(info, *, branch, caller_text):
                apply_calls.append(info.repo)
                return self.mod.replace(
                    info,
                    status="pr_created",
                    pr_url=f"https://github.com/{info.repo}/pull/1",
                )

            with (
                mock.patch.object(self.mod, "_run", side_effect=fake_run),
                mock.patch.object(self.mod, "apply_migration", side_effect=fake_apply),
                redirect_stdout(io.StringIO()) as out,
            ):
                rc = self.mod.main(
                    [
                        "--scan-owner",
                        "acme",
                        "--repo",
                        "other/extra",
                        "--apply",
                        "--from-preview",
                        str(preview_path),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            by_repo = {
                item["repo"]: item["status"] for item in json.loads(out.getvalue())
            }
            self.assertEqual(
                by_repo,
                {
                    "acme/ok": "pr_created",
                    "acme/new": "unapproved_target",
                    "other/extra": "unapproved_target",
                },
            )
            self.assertEqual(apply_calls, ["acme/ok"])
            self.assertEqual(inspect_calls, ["acme/ok"])

    def test_human_and_json_summary_consistency(self) -> None:
        predecessor = (
            (ROOT / "examples/github-actions/review-sensei-review.yml")
            .read_bytes()
            .decode("utf-8")
        )
        canonical = self.mod.RESOURCE_CALLER.read_bytes().decode("utf-8")
        released_switch = (
            ROOT
            / "deploy/cloudflare/fixtures/released-v4-resolve-trigger-runner-switch.yml"
        ).read_text()
        rows = [
            {
                "id": 1,
                "full_name": "acme/none",
                "default_branch": "main",
                "archived": False,
                "fork": False,
            },
            {
                "id": 2,
                "full_name": "acme/ready",
                "default_branch": "main",
                "archived": False,
                "fork": False,
            },
            {
                "id": 3,
                "full_name": "acme/v6",
                "default_branch": "main",
                "archived": False,
                "fork": False,
            },
            {
                "id": 4,
                "full_name": "acme/manual",
                "default_branch": "main",
                "archived": False,
                "fork": False,
            },
            {
                "id": 5,
                "full_name": "acme/custom",
                "default_branch": "main",
                "archived": False,
                "fork": False,
            },
        ]
        workflows = {
            "acme/ready": predecessor,
            "acme/v6": canonical,
            "acme/manual": released_switch,
            "acme/custom": predecessor + "# custom\n",
        }

        def fake_run(args, *, cwd=None, check=True):
            if args[:2] == ["gh", "api"]:
                path = args[2]
                if path.startswith("orgs/acme/repos"):
                    return _proc(args, stdout=json.dumps(rows))
                for slug, wf in workflows.items():
                    if (
                        path
                        == f"repos/{slug}/contents/{self.mod.WORKFLOW_PATH}?ref=main"
                    ):
                        return _proc(args, stdout=_b64(wf))
                return _proc(args, returncode=1, stderr="Not Found (HTTP 404)")
            if args[:3] == ["gh", "pr", "list"]:
                return _proc(args, stdout="")
            self.fail(f"unexpected command: {args}")

        with (
            mock.patch.object(self.mod, "_run", side_effect=fake_run),
            redirect_stdout(io.StringIO()) as json_out,
        ):
            rc_json = self.mod.main(["--scan-owner", "acme", "--dry-run", "--json"])
        with (
            mock.patch.object(self.mod, "_run", side_effect=fake_run),
            redirect_stdout(io.StringIO()) as human_out,
        ):
            rc_human = self.mod.main(["--scan-owner", "acme", "--dry-run"])
        self.assertEqual(rc_json, 0)
        self.assertEqual(rc_human, 0)
        parsed = json.loads(json_out.getvalue())
        self.assertEqual(len(parsed), 5)
        human = human_out.getvalue()
        self.assertIn(
            "# summary total=5 already_v6=1 manual_runner_migration=1 no_workflow=1 ready_to_migrate=1 unmanaged_workflow=1",
            human,
        )
        self.assertIn(
            "# omitted 1 no_workflow repository (use --json for full per-repository list)",
            human,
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
