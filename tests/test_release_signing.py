from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import setup_release_signing as SETUP
    import sign_release as SIGN
finally:
    sys.path.pop(0)

FINGERPRINT = "A" * 40
EMAIL = "fixture@example.invalid"
SHA = "b" * 40
TAG_OBJECT = "c" * 40
VERSION = "1.2.3"
DATE = "2026-10-08"
IDENTITY = {
    "RELEASE_SIGNING_FINGERPRINT": FINGERPRINT,
    "RELEASE_SIGNING_EMAIL": EMAIL,
    "RELEASE_SIGNING_PRIVATE_KEY": "synthetic-private-placeholder",
    "RELEASE_SIGNING_PASSPHRASE": "synthetic-passphrase-placeholder",
    "RELEASE_DOCS_APP_ID": "12345",
    "RELEASE_DOCS_APP_SLUG": "fixture-release-app",
}


def environment(name):
    return {
        "name": name,
        "protection_rules": [
            {
                "type": "required_reviewers",
                "reviewers": [
                    {
                        "type": "User",
                        "reviewer": {"id": 13791232, "login": "malsabbagh"},
                    }
                ],
            }
        ],
    }


def registered_key():
    return {
        "key_id": FINGERPRINT[-16:],
        "can_sign": True,
        "revoked": False,
        "emails": [{"email": EMAIL, "verified": True}],
    }


class SigningAuthorityTests(unittest.TestCase):
    def test_missing_or_malformed_identity_stops(self):
        for changes in (
            {"RELEASE_SIGNING_FINGERPRINT": ""},
            {"RELEASE_SIGNING_FINGERPRINT": "abc"},
            {"RELEASE_SIGNING_EMAIL": "a\nb@example.invalid"},
        ):
            with (
                patch.dict(os.environ, {**IDENTITY, **changes}),
                self.assertRaises(ValueError),
            ):
                SIGN.signing_identity()

    def test_public_registration_requires_exact_signing_key_verified_email(self):
        with patch.object(SIGN.bot, "api", return_value=[registered_key()]):
            SIGN.registered_identity(FINGERPRINT, EMAIL)
        for field, value in (
            ("can_sign", False),
            ("revoked", True),
            ("key_id", "D" * 16),
            ("emails", [{"email": EMAIL, "verified": False}]),
        ):
            invalid = {**registered_key(), field: value}
            with (
                patch.object(SIGN.bot, "api", return_value=[invalid]),
                self.assertRaises(ValueError),
            ):
                SIGN.registered_identity(FINGERPRINT, EMAIL)

    def test_publication_gate_checks_only_its_channel_and_requires_mo_as_only_reviewer(
        self,
    ):
        with patch.object(
            SIGN.docs, "api", side_effect=lambda path: environment(path.split("/")[-1])
        ) as lookup:
            for channel in ("pypi", "pypi-github", "npm"):
                SIGN.publication_gates(channel)
                lookup.assert_called_once_with(f"environments/{channel}")
                lookup.reset_mock()
        for mutation in ("missing", "wrong_owner", "extra_reviewer", "wrong_name"):
            invalid = environment("npm")
            if mutation == "missing":
                invalid["protection_rules"] = []
            elif mutation == "wrong_owner":
                invalid["protection_rules"][0]["reviewers"][0]["reviewer"]["id"] = 999
            elif mutation == "extra_reviewer":
                invalid["protection_rules"][0]["reviewers"].append({"type": "Team"})
            else:
                invalid["name"] = "unprotected"
            with (
                patch.object(SIGN.docs, "api", return_value=invalid),
                self.assertRaises(ValueError),
            ):
                SIGN.publication_gates("npm")

    def test_qualification_stops_stale_head_failed_ci_or_changed_receipt(self):
        for main, ci, version in (
            ("d" * 40, {}, VERSION),
            (SHA, None, VERSION),
            (SHA, {}, "1.2.4"),
        ):
            with (
                patch.object(SIGN.prep, "remote_main", return_value=main),
                patch.object(SIGN.prep, "ci_once", return_value=ci),
                patch.object(
                    SIGN.prep,
                    "verify_commit",
                    return_value={"version": version, "release_date": DATE},
                ),
                patch.object(SIGN, "publication_gates") as gates,
                self.assertRaises(ValueError),
            ):
                SIGN.qualify(ROOT, SHA, VERSION, DATE)
            gates.assert_not_called()

    def test_signature_status_requires_single_pinned_key_and_no_expiry_or_revocation(
        self,
    ):
        valid = f"[GNUPG:] VALIDSIG {FINGERPRINT} 2026-10-08 0 0 4 0 1 10 00 {FINGERPRINT}\n"
        SIGN.valid_signature(valid, FINGERPRINT)
        for status in (
            "",
            valid.replace(FINGERPRINT, "D" * 40),
            valid * 2,
            valid + "[GNUPG:] EXPKEYSIG ABC expired\n",
            valid + "[GNUPG:] REVKEYSIG ABC revoked\n",
        ):
            with self.assertRaises(ValueError):
                SIGN.valid_signature(status, FINGERPRINT)

    def test_command_failure_cannot_print_private_diagnostics(self):
        failure = subprocess.CompletedProcess(
            [], 23, "synthetic-private-placeholder", "synthetic-passphrase-placeholder"
        )
        with (
            patch.object(SIGN.subprocess, "run", return_value=failure),
            self.assertRaises(ValueError) as exc,
        ):
            SIGN.run(
                ["synthetic-private-program", "synthetic-private-argument"],
                operation=SIGN.Operation.IMPORT_KEY,
                env={},
            )
        self.assertIn(
            "gpg import dedicated key failed with exit code 23", str(exc.exception)
        )
        self.assertNotIn("placeholder", str(exc.exception))
        self.assertNotIn("synthetic-private", str(exc.exception))

    def test_command_launch_failure_has_safe_operation_without_os_diagnostics(self):
        with (
            patch.object(
                SIGN.subprocess,
                "run",
                side_effect=FileNotFoundError("synthetic-private-path"),
            ),
            self.assertRaises(SIGN.SigningCommandError) as exc,
        ):
            SIGN.run(
                ["synthetic-private-program"], operation=SIGN.Operation.SIGN_TAG, env={}
            )
        self.assertIn(
            "git sign release tag failed (FileNotFoundError)", str(exc.exception)
        )
        self.assertNotIn("synthetic-private", str(exc.exception))


class SigningCleanupTests(unittest.TestCase):
    def test_cleanup_preserves_original_exception_and_attempts_every_action(self):
        original = ValueError("original qualification failure")
        first = Mock(
            side_effect=SIGN.SigningCommandError(
                "gpgconf stop signing agent failed with exit code 9; private diagnostics withheld"
            )
        )
        second = Mock(side_effect=RuntimeError("synthetic-private-diagnostics"))
        errors = io.StringIO()
        with redirect_stderr(errors), self.assertRaises(ValueError) as exc:
            try:
                raise original
            finally:
                SIGN.cleanup(
                    [
                        ("stop signing agent", first),
                        ("delete local release tag", second),
                    ]
                )
        self.assertIs(exc.exception, original)
        first.assert_called_once_with()
        second.assert_called_once_with()
        self.assertIn("exit code 9", errors.getvalue())
        self.assertIn(
            "delete local release tag failed (RuntimeError)", errors.getvalue()
        )
        self.assertNotIn("synthetic-private", errors.getvalue())

    def test_cleanup_failure_after_success_still_fails_and_attempts_every_action(self):
        first = Mock(side_effect=OSError("synthetic-private-diagnostics"))
        second = Mock()
        with self.assertRaisesRegex(
            ValueError, "release signing cleanup failed"
        ) as exc:
            SIGN.cleanup(
                [("stop signing agent", first), ("delete local release tag", second)]
            )
        first.assert_called_once_with()
        second.assert_called_once_with()
        self.assertNotIn("synthetic-private", str(exc.exception))

    def test_temporary_directory_cleanup_preserves_primary_or_fails_success(self):
        for primary in (None, ValueError("original signing failure")):
            with self.subTest(primary=primary):
                temporary = Mock(name="synthetic-temporary-directory")
                temporary.name = str(ROOT)
                temporary.cleanup.side_effect = OSError("synthetic-private-path")
                errors = io.StringIO()
                with (
                    patch.object(
                        SIGN.tempfile, "TemporaryDirectory", return_value=temporary
                    ),
                    redirect_stderr(errors),
                    self.assertRaises(ValueError) as exc,
                ):
                    with SIGN.signing_home() as home:
                        self.assertEqual(home, ROOT)
                        if primary is not None:
                            raise primary
                temporary.cleanup.assert_called_once_with()
                if primary is not None:
                    self.assertIs(exc.exception, primary)
                else:
                    self.assertIn(
                        "remove temporary signing directory failed (OSError)",
                        str(exc.exception),
                    )
                self.assertNotIn(
                    "synthetic-private", errors.getvalue() + str(exc.exception)
                )


class SigningOperationTests(unittest.TestCase):
    def exercise(
        self,
        *,
        fail_verify=False,
        bad_remote=False,
        existing=False,
        bad_key=False,
        fail_push=False,
        late_main=False,
        fail_agent=False,
        fail_delete=False,
        github_version=None,
        sign_engine=True,
        sign_hosted=True,
    ):
        calls = []
        secret_locations = []

        def safe_run(args, *, operation, env, cwd=None, stdin_text=None, pass_fds=()):
            calls.append(args)
            self.assertIsInstance(operation, SIGN.Operation)
            self.assertNotIn("RELEASE_SIGNING_PRIVATE_KEY", env)
            self.assertNotIn("RELEASE_SIGNING_PASSPHRASE", env)
            self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
            home = Path(env["GNUPGHOME"])
            secret_locations.append(home)
            self.assertFalse((home / "key.asc").exists())
            self.assertFalse((home / "passphrase").exists())
            if operation is SIGN.Operation.IMPORT_KEY:
                self.assertEqual(stdin_text, IDENTITY["RELEASE_SIGNING_PRIVATE_KEY"])
            else:
                self.assertIsNone(stdin_text)
            if operation is SIGN.Operation.SIGN_TAG:
                self.assertEqual(len(pass_fds), 1)
                self.assertEqual(env["RS_GPG_SIGN_PIPE_FD"], str(pass_fds[0]))
                self.assertEqual(
                    os.read(pass_fds[0], 513),
                    (IDENTITY["RELEASE_SIGNING_PASSPHRASE"] + "\n").encode(),
                )
            else:
                self.assertFalse(pass_fds)
                self.assertNotIn("RS_GPG_SIGN_PIPE_FD", env)
            self.assertNotIn(IDENTITY["RELEASE_SIGNING_PASSPHRASE"], " ".join(args))
            if (operation is SIGN.Operation.STOP_AGENT and fail_agent) or (
                operation is SIGN.Operation.DELETE_TAG and fail_delete
            ):
                raise SIGN.SigningCommandError(
                    f"{operation.value} failed with exit code 9; private diagnostics withheld"
                )
            if operation is SIGN.Operation.READ_TAG:
                self.assertIn("--verify", args)
                self.assertTrue(args[-1].endswith("^{tag}"))
                return TAG_OBJECT + "\n"
            if "--list-secret-keys" in args:
                fingerprint = "D" * 40 if bad_key else FINGERPRINT
                return f"fpr:::::::::{fingerprint}:\nuid:::::::::ReviewSensei Release Marshal <{EMAIL}>:\n"
            return ""

        def subprocess_run(args, **kwargs):
            calls.append(args)
            if "verify-tag" in args:
                return subprocess.CompletedProcess(
                    args,
                    1 if fail_verify else 0,
                    "",
                    f"[GNUPG:] VALIDSIG {FINGERPRINT} date remaining\n",
                )
            return subprocess.CompletedProcess(
                args, 1 if "push" in args and fail_push else 0, "", ""
            )

        def local_git(root, *args):
            calls.append(list(args))
            if args == ("remote", "get-url", "origin"):
                return "https://github.com/malsabbagh/review-sensei.git"
            return TAG_OBJECT

        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, IDENTITY))
            stack.enter_context(patch.object(SIGN.prep, "workflow_context"))
            stack.enter_context(patch.object(SIGN.bot, "check"))
            stack.enter_context(patch.object(SIGN, "registered_identity"))
            stack.enter_context(patch.object(SIGN, "qualify"))
            unused = stack.enter_context(
                patch.object(
                    SIGN.prep,
                    "unused",
                    side_effect=ValueError("tag exists") if existing else None,
                )
            )
            stack.enter_context(
                patch.object(
                    SIGN.prep,
                    "remote_main",
                    return_value="d" * 40 if late_main else SHA,
                )
            )
            stack.enter_context(
                patch.object(SIGN.prep, "ci_once", return_value={"id": 1})
            )
            stack.enter_context(patch.object(SIGN, "git", side_effect=local_git))
            stack.enter_context(patch.object(SIGN, "run", side_effect=safe_run))
            stack.enter_context(
                patch.object(SIGN.subprocess, "run", side_effect=subprocess_run)
            )

            def remote_api(path):
                object_sha = "d" * 40 if bad_remote else TAG_OBJECT
                if path.startswith("git/ref/tags/"):
                    return {
                        "ref": "refs/tags/" + path.removeprefix("git/ref/tags/"),
                        "object": {"type": "tag", "sha": object_sha},
                    }
                self.assertEqual(path, "git/tags/" + object_sha)
                pushed = [args[-1] for args in calls if "push" in args][-1]
                return {
                    "tag": pushed.split(":refs/tags/", 1)[1],
                    "object": {"type": "commit", "sha": SHA},
                    "verification": {"verified": True},
                }

            # Exercise the real canonical tag parser, not a mocked identity.
            stack.enter_context(patch.object(SIGN.docs, "api", side_effect=remote_api))
            if github_version is not None:
                stack.enter_context(patch.object(SIGN, "publication_gates"))
                stack.enter_context(patch.object(SIGN.prep, "unused_github"))
                stack.enter_context(
                    patch.object(
                        SIGN.prep,
                        "receipt_record",
                        return_value={
                            "version": VERSION,
                            "release_date": DATE,
                            "github_version": github_version,
                            "engine_tag": f"v{VERSION}" if sign_engine else "",
                            "github_tag": (
                                f"github-v{github_version}" if sign_hosted else ""
                            ),
                        },
                    )
                )

            def sign():
                return SIGN.sign(ROOT, SHA, VERSION, DATE, github_version)

            if any(
                (
                    fail_verify,
                    bad_remote,
                    existing,
                    bad_key,
                    late_main,
                    fail_agent,
                    fail_delete,
                )
            ):
                with self.assertRaises(ValueError) as exc:
                    sign()
                if late_main:
                    self.assertEqual(
                        str(exc.exception), "main/CI advanced before immutable tag push"
                    )
                elif fail_verify:
                    self.assertIn(
                        "git verify release tag failed with exit code 1",
                        str(exc.exception),
                    )
                elif fail_agent or fail_delete:
                    self.assertIn("release signing cleanup failed", str(exc.exception))
            else:
                result = sign()
                self.assertEqual(result["tag_object_sha"], TAG_OBJECT)
                if github_version is not None and sign_engine and sign_hosted:
                    self.assertEqual(result["github_tag"], f"github-v{github_version}")
            if github_version is None or sign_engine:
                self.assertGreaterEqual(unused.call_count, 1)
            else:
                self.assertEqual(unused.call_count, 0)
        self.assertTrue(all(not path.exists() for path in secret_locations))
        return calls

    def test_success_signs_exact_sha_and_pushes_only_new_tag_object_then_cleans_keyring(
        self,
    ):
        calls = self.exercise()
        signing = next(args for args in calls if "--sign" in args)
        self.assertIn(SHA, signing)
        self.assertIn(f"user.signingkey={FINGERPRINT}!", signing)
        push = next(args for args in calls if "push" in args)
        self.assertEqual(push[-1], f"{TAG_OBJECT}:refs/tags/v{VERSION}")
        self.assertFalse(
            any("--force" in arg or "refs/heads/main" in arg for arg in push)
        )
        self.assertTrue(any(args[0] == "gpgconf" for args in calls))

    def test_changed_versions_sign_engine_and_hosted_tags(self):
        calls = self.exercise(github_version="0.1.1")
        signed = [args for args in calls if "--sign" in args]
        self.assertEqual(
            [args[args.index("--sign") + 1] for args in signed],
            [f"v{VERSION}", "github-v0.1.1"],
        )
        pushes = [args[-1] for args in calls if "push" in args]
        self.assertEqual(
            pushes,
            [
                f"{TAG_OBJECT}:refs/tags/v{VERSION}",
                f"{TAG_OBJECT}:refs/tags/github-v0.1.1",
            ],
        )

    def test_current_hosted_version_signs_only_the_engine_tag(self):
        calls = self.exercise(github_version="0.1.0", sign_hosted=False)
        signed = [args for args in calls if "--sign" in args]
        self.assertEqual(
            [args[args.index("--sign") + 1] for args in signed], [f"v{VERSION}"]
        )
        self.assertEqual(
            [args[-1] for args in calls if "push" in args],
            [f"{TAG_OBJECT}:refs/tags/v{VERSION}"],
        )

    def test_current_engine_version_signs_only_the_hosted_tag(self):
        calls = self.exercise(github_version="0.1.1", sign_engine=False)
        signed = [args for args in calls if "--sign" in args]
        self.assertEqual(
            [args[args.index("--sign") + 1] for args in signed], ["github-v0.1.1"]
        )
        self.assertEqual(
            [args[-1] for args in calls if "push" in args],
            [f"{TAG_OBJECT}:refs/tags/github-v0.1.1"],
        )

    def test_invalid_local_signature_or_wrong_imported_key_never_pushes(self):
        for options in ({"fail_verify": True}, {"bad_key": True}):
            calls = self.exercise(**options)
            self.assertFalse(any("push" in args for args in calls))

    def test_existing_tag_is_not_resigned_or_updated(self):
        calls = self.exercise(existing=True)
        self.assertFalse(any("--sign" in args or "push" in args for args in calls))

    def test_main_advance_after_local_signing_stops_before_remote_write(self):
        calls = self.exercise(late_main=True)
        self.assertTrue(any("--sign" in args for args in calls))
        self.assertFalse(any("push" in args for args in calls))

    def test_wrong_remote_object_fails_without_remote_deletion(self):
        calls = self.exercise(bad_remote=True)
        self.assertFalse(any("--delete" in args and "push" in args for args in calls))

    def test_dropped_push_response_reconciles_only_exact_github_verified_object(self):
        self.exercise(fail_push=True)
        self.exercise(fail_push=True, bad_remote=True)

    def test_cleanup_failure_preserves_signing_failure_and_removes_secret_directory(
        self,
    ):
        errors = io.StringIO()
        with redirect_stderr(errors):
            calls = self.exercise(late_main=True, fail_agent=True, fail_delete=True)
        self.assertTrue(any("--kill" in args for args in calls))
        self.assertTrue(any("--delete" in args for args in calls))
        self.assertFalse(any("push" in args for args in calls))
        self.assertIn("exit code 9", errors.getvalue())
        self.assertNotIn("placeholder", errors.getvalue())

    def test_successful_signing_with_cleanup_failure_is_not_reported_as_success(self):
        calls = self.exercise(fail_agent=True)
        self.assertTrue(any("push" in args for args in calls))
        self.assertTrue(any("--delete" in args for args in calls))


@unittest.skipUnless(os.name == "posix", "secure local key setup targets macOS/Linux")
class UserSetupTests(unittest.TestCase):
    def test_backup_refuses_repository_symlinks_and_incomplete_or_public_storage(self):
        with self.assertRaises(ValueError):
            SETUP.safe_backup(ROOT / "signing-backup")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            linked = root / "linked"
            linked.symlink_to(root, target_is_directory=True)
            with self.assertRaises(ValueError):
                SETUP.safe_backup(linked / "backup")
            insecure = root / "insecure"
            insecure.mkdir(mode=0o755)
            with self.assertRaises(ValueError):
                SETUP.safe_backup(insecure)

    def test_setup_checks_main_only_policy_and_both_publication_reviewers(self):
        def response(path):
            if path.endswith("deployment-branch-policies"):
                return {
                    "total_count": 1,
                    "branch_policies": [{"name": "main", "type": "branch"}],
                }
            if path.endswith("release-docs-main"):
                return {
                    "deployment_branch_policy": {
                        "protected_branches": False,
                        "custom_branch_policies": True,
                    }
                }
            return environment(path.rsplit("/", 1)[-1])

        with patch.object(SETUP, "api", side_effect=response) as lookup:
            SETUP.check_gates()
            self.assertFalse(
                any(call.args[0].endswith("/npm") for call in lookup.call_args_list)
            )
            lookup.reset_mock()
            SETUP.check_gates(setup=True)
            self.assertTrue(
                any(call.args[0].endswith("/npm") for call in lookup.call_args_list)
            )
        for policy in (
            {"name": "*", "type": "branch"},
            {"name": "main", "type": "tag"},
        ):

            def invalid(path):
                if path.endswith("deployment-branch-policies"):
                    return {"total_count": 1, "branch_policies": [policy]}
                return response(path)

            with (
                patch.object(SETUP, "api", side_effect=invalid),
                self.assertRaises(ValueError),
            ):
                SETUP.check_gates()

    def test_verify_only_reads_public_metadata_and_secret_names_without_key_files(self):
        def response(path):
            if "/actions/variables?" in path:
                return {
                    "variables": [
                        {"name": name, "value": value}
                        for name, value in zip(
                            SETUP.PUBLIC_VARIABLES, (FINGERPRINT, EMAIL)
                        )
                    ]
                }
            if "/secrets?" in path:
                return {"secrets": [{"name": name} for name in SETUP.SECRET_NAMES]}
            if path.startswith("users/"):
                return [registered_key()]
            raise AssertionError(path)

        with (
            patch.object(SETUP, "check_gates"),
            patch.object(SETUP, "api", side_effect=response),
            patch.object(
                Path,
                "open",
                side_effect=AssertionError("private files must not be read"),
            ),
        ):
            self.assertEqual(SETUP.verify_configuration()["fingerprint"], FINGERPRINT)

    def test_secret_upload_uses_stdin_file_and_captured_errors(self):
        with tempfile.TemporaryDirectory() as temporary:
            private = Path(temporary) / "private"
            private.write_text("synthetic-private-placeholder")
            with patch.object(
                SETUP.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(
                    [], 1, b"secret stdout", b"secret stderr"
                ),
            ) as invocation:
                with self.assertRaises(ValueError) as exc:
                    SETUP.command(["gh", "secret", "set", "NAME"], stdin=private)
                self.assertNotIn("secret stdout", str(exc.exception))
                self.assertTrue(invocation.call_args.kwargs["capture_output"])
                self.assertNotIn("placeholder", str(invocation.call_args.args))

    def test_wrong_account_or_unverified_email_stops_before_generation(self):
        for user, emails in (
            ({"login": "other", "id": 42}, []),
            (
                {"login": "malsabbagh", "id": 13791232},
                [[{"email": EMAIL, "verified": False}]],
            ),
        ):
            with (
                patch.object(SETUP.shutil, "which", return_value="/fixture/bin"),
                patch.object(SETUP, "api", return_value=user),
                patch.object(
                    SETUP, "command", return_value=json.dumps(emails)
                ) as execute,
                self.assertRaises(ValueError),
            ):
                SETUP.setup(Path("/fixture/backup"), EMAIL)
            self.assertFalse(
                any(
                    "--quick-generate-key" in call.args[0]
                    for call in execute.call_args_list
                )
            )

    def test_idempotent_setup_uses_one_key_registers_public_only_and_never_prints_private_bytes(
        self,
    ):
        commands = []
        variables = {}
        secret_names = set()
        registered = []
        interrupt_upload = [True]

        def api(path):
            if path == "user":
                return {"login": "malsabbagh", "id": 13791232}
            if "/actions/variables?" in path:
                return {
                    "total_count": len(variables),
                    "variables": [
                        {"name": k, "value": v} for k, v in variables.items()
                    ],
                }
            if "/secrets?" in path:
                return {
                    "total_count": len(secret_names),
                    "secrets": [{"name": k} for k in secret_names],
                }
            raise AssertionError(path)

        def execute(args, *, stdin=None, env=None):
            commands.append((args, stdin))
            if "user/emails" in args:
                return json.dumps(
                    [[{"email": EMAIL, "verified": True, "primary": True}]]
                )
            if "user/gpg_keys" in args:
                return json.dumps([registered])
            if "--list-secret-keys" in args:
                return f"fpr:::::::::{FINGERPRINT}:\n"
            if "--output" in args:
                Path(args[args.index("--output") + 1]).write_text(
                    "synthetic-export-placeholder"
                )
            if args[:3] == ["gh", "gpg-key", "add"]:
                self.assertEqual(Path(args[3]).name, "public.asc")
                registered.append(registered_key())
            if args[:3] == ["gh", "variable", "set"]:
                variables[args[3]] = args[-1]
            if args[:3] == ["gh", "secret", "set"]:
                self.assertIsNotNone(stdin)
                self.assertNotIn("synthetic-export-placeholder", " ".join(args))
                if interrupt_upload[0]:
                    interrupt_upload[0] = False
                    raise ValueError("synthetic interrupted upload")
                secret_names.add(args[3])
            return ""

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(SETUP.shutil, "which", return_value="/fixture/bin"),
            patch.object(SETUP, "api", side_effect=api),
            patch.object(SETUP, "command", side_effect=execute),
            patch.object(SETUP, "check_gates"),
        ):
            backup = Path(temporary).resolve() / "backup"
            old_mask = os.umask(0o077)
            try:
                with self.assertRaisesRegex(ValueError, "interrupted upload"):
                    SETUP.setup(backup, None)
                first = SETUP.setup(backup, None)
                second = SETUP.setup(backup, EMAIL)
            finally:
                os.umask(old_mask)
            self.assertEqual(first, second)
            self.assertEqual(
                sum("--quick-generate-key" in args for args, _ in commands), 1
            )
            self.assertEqual(
                sum(args[:3] == ["gh", "gpg-key", "add"] for args, _ in commands), 1
            )
            self.assertEqual(secret_names, set(SETUP.SECRET_NAMES))
            self.assertEqual((backup / "private.asc").stat().st_mode & 0o777, 0o600)
            self.assertNotIn("private-placeholder", json.dumps(first))
            (backup / "private.asc").write_text("changed-synthetic-export")
            before = len(commands)
            with self.assertRaisesRegex(ValueError, "backup bytes changed"):
                SETUP.setup(backup, EMAIL)
            self.assertFalse(
                any(
                    args[:3] == ["gh", "secret", "set"] for args, _ in commands[before:]
                )
            )
            (backup / "private.asc").write_text("synthetic-export-placeholder")
            variables[SETUP.PUBLIC_VARIABLES[0]] = "D" * 40
            before = len(commands)
            with self.assertRaises(ValueError):
                SETUP.setup(backup, EMAIL)
            self.assertFalse(
                any(
                    args[:3] == ["gh", "secret", "set"] for args, _ in commands[before:]
                )
            )


class SigningWorkflowTests(unittest.TestCase):
    def test_secret_is_available_only_in_owner_main_tag_job_after_generated_ci(self):
        text = (ROOT / ".github/workflows/prepare-release.yml").read_text()
        before, job = text.split("  sign-tag:\n", 1)
        self.assertNotIn("secrets.RELEASE_SIGNING", before)
        self.assertIn("needs: [prepare, qualify-prepared]", job)
        self.assertIn("inputs.sign_tag &&", job)
        self.assertIn("github.triggering_actor == 'malsabbagh'", job)
        self.assertIn("environment: release-docs-main", job)
        self.assertIn("ref: ${{ needs.prepare.outputs.source_sha }}", job)
        self.assertNotIn("permission-workflows", job)
        self.assertNotIn("permission-administration", job)
        self.assertNotIn("id-token: write", job)
        self.assertIn("skip-token-revoke: false", job)

    def test_release_keeps_both_protected_publishers_with_pypi_only_github_finalization(
        self,
    ):
        text = (ROOT / ".github/workflows/release.yml").read_text()
        self.assertIn("sign_release.py --check-publication-gates", text)
        self.assertIn(
            "needs: [qualify-source, build, draft-release, publish]",
            text.split("  github-release:\n", 1)[1],
        )
        npm = (ROOT / ".github/workflows/publish-npm.yml").read_text()
        self.assertIn("name: npm", npm)
        self.assertNotIn("RELEASE_SIGNING_PRIVATE_KEY", npm)
        self.assertIn("name: pypi", text)
        self.assertNotIn("RELEASE_SIGNING_PRIVATE_KEY", text)


if __name__ == "__main__":
    unittest.main()
