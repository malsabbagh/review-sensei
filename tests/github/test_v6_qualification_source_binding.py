"""Installed candidate evidence must name the commit that supplied its runtime bytes."""

import contextlib
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from tests.qualification import qualify_v6_installed_candidate as candidate_runner
from tests.qualification.qualify_v6_installed_candidate import main as qualify_installed
from tests.qualification.v6_qualification_transport import (
    _git,
    _verify_candidate_source,
    run_installed,
)


def archive(members):
    payload = io.BytesIO()
    with ZipFile(payload, "w") as wheel:
        for name, data in members.items():
            wheel.writestr(name, data)
    return ZipFile(io.BytesIO(payload.getvalue()))


class V6QualificationSourceBinding(unittest.TestCase):
    def setUp(self):
        self.repo = Path(self.enterContext(tempfile.TemporaryDirectory()))
        _git(self.repo, "init", "-q")
        self.leaf = "review_sensei/one.py"
        self.meta = "review_sensei-0.9.1.dist-info/METADATA"
        self.body = b"def new_code(): pass\n"
        path = self.repo / "src" / self.leaf
        path.parent.mkdir(parents=True)
        path.write_bytes(self.body)
        _git(self.repo, "add", "src")
        self.sha = self.commit("Candidate")

    def commit(self, subject):
        _git(
            self.repo,
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=f@example.invalid",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "--allow-empty",
            "-qam",
            subject,
        )
        return _git(self.repo, "rev-parse", "HEAD").decode().strip()

    def selected_cases(self, repo, source, *scope):
        # Run the real CLI, checkout checks and suite selection. Stop before
        # launching the installed-wheel fixtures.
        with (
            patch.object(candidate_runner, "_SOURCE_ROOT", repo),
            patch.object(unittest.TextTestRunner, "run") as run,
        ):
            run.return_value.wasSuccessful.return_value = True
            self.assertFalse(
                qualify_installed(
                    [
                        "--source",
                        source,
                        "--core-sha256",
                        "b" * 64,
                        "--hosted-sha256",
                        "c" * 64,
                        "--check-contract",
                        "ledger",
                        *scope,
                    ]
                )
            )
            run.assert_called_once()
            return list(run.call_args.args[0])

    def test_scopes_with_a_fixed_contract_do_not_probe_history_during_selection(self):
        # The installed jobs still verify the exact source/workflow and wheel
        # bytes. Suite selection does not itself need Git for these profiles.
        for contract, scope, expected in (
            ("release-0.9.1", None, False),
            ("ledger", "--changed-head-only", True),
            ("ledger", "--workflow-verdict-only", False),
            ("ledger", "--finding-lifecycle-only", False),
            ("ledger", "--cold-write-recovery-only", False),
        ):
            with (
                self.subTest(contract=contract, scope=scope),
                patch.object(candidate_runner, "_git") as lookup,
                patch.object(unittest.TextTestRunner, "run") as run,
            ):
                run.return_value.wasSuccessful.return_value = True
                args = [
                    "--source",
                    self.sha,
                    "--core-sha256",
                    "b" * 64,
                    "--hosted-sha256",
                    "c" * 64,
                    "--check-contract",
                    contract,
                ]
                if scope:
                    args.append(scope)
                self.assertFalse(qualify_installed(args))
                lookup.assert_not_called()
                cases = list(run.call_args.args[0])
                self.assertTrue(cases)
                self.assertEqual(
                    {case.expect_packed_changed_head for case in cases}, {expected}
                )
                self.assertTrue(all(case.workflow_sha == self.sha for case in cases))
                self.assertTrue(
                    all(
                        case.candidate_archives["review-sensei"] == "b" * 64
                        for case in cases
                    )
                )

    def test_runner_rejects_unavailable_checkout_or_source_before_suite(self):
        def refused(repo, source, diagnostic):
            message = io.StringIO()
            with (
                contextlib.redirect_stderr(message),
                self.assertRaises(SystemExit) as ex,
            ):
                self.selected_cases(repo, source)
            self.assertEqual(ex.exception.code, 2)
            self.assertIn(diagnostic, message.getvalue())

        outside = Path(self.enterContext(tempfile.TemporaryDirectory()))
        refused(outside / "missing", self.sha, "readable source checkout")
        refused(outside, self.sha, "readable source checkout")
        refused(self.repo / "src", self.sha, "Git checkout root")
        refused(self.repo, "a" * 40, "--source must name a commit")
        with patch.object(candidate_runner, "_git", side_effect=FileNotFoundError):
            refused(self.repo, self.sha, "requires Git")

        def fail_ancestry(repo, *args):
            if args[0] == "merge-base":
                raise subprocess.CalledProcessError(128, args)
            return _git(repo, *args)

        with (
            patch.object(candidate_runner, "LAST_PRE_PACKED_MAIN", self.sha),
            patch.object(candidate_runner, "_git", side_effect=fail_ancestry),
        ):
            refused(self.repo, self.sha, "readable source checkout")

    def test_unknown_head_advance_fault_fails_before_execution(self):
        with self.assertRaisesRegex(ValueError, "known interruption"):
            run_installed(
                launcher=self.repo / "not-installed",
                repo=self.repo,
                state_dir=self.repo,
                head=self.sha,
                base="c" * 40,
                run_id=1,
                scenario={},
                workflow_sha=self.sha,
                fault={"advance_after_thread_scam": "d" * 40},
            )

    def test_ledger_qualifications_cannot_claim_a_historical_contract(self):
        for scope in (
            "--finding-lifecycle-only",
            "--cold-write-recovery-only",
            "--changed-head-only",
        ):
            with self.subTest(scope=scope):
                message = io.StringIO()
                with (
                    contextlib.redirect_stderr(message),
                    self.assertRaises(SystemExit) as caught,
                ):
                    qualify_installed(
                        [
                            "--source",
                            self.sha,
                            "--core-sha256",
                            "b" * 64,
                            "--hosted-sha256",
                            "c" * 64,
                            "--check-contract",
                            "release-0.9.1",
                            scope,
                        ]
                    )
                self.assertEqual(caught.exception.code, 2)
                self.assertIn("requires --check-contract ledger", message.getvalue())

    def test_changed_head_contract_comes_from_source_not_missing_output_or_history(
        self,
    ):
        def packed(sha, scope=None, profile="ledger", repo=None):
            return candidate_runner._expects_packed_head(
                sha, check_contract=profile, scope=scope, repo=repo or self.repo
            )

        self.assertTrue(
            packed(self.sha), "a repository without pre-#722 history is not legacy"
        )
        for documented in candidate_runner.PRE_PACKED_LEDGER_CANDIDATES:
            with self.subTest(documented=documented):
                self.assertFalse(packed(documented))
        with patch.object(candidate_runner, "LAST_PRE_PACKED_MAIN", self.sha):
            self.assertFalse(
                packed(self.sha), "positively identified historical ledger"
            )
            self.assertTrue(
                packed(self.sha, "changed-head-only"),
                "the expressly selected modern check cannot downgrade",
            )
            historical = self.selected_cases(self.repo, self.sha)
            self.assertTrue(historical)
            self.assertFalse(any(c.expect_packed_changed_head for c in historical))
            focused = self.selected_cases(self.repo, self.sha, "--changed-head-only")
            self.assertEqual(len(focused), 2)
            self.assertEqual(
                {type(c) for c in focused},
                {candidate_runner.InstalledPriorFindingNegatives},
            )
            self.assertTrue(all(c.expect_packed_changed_head for c in focused))
            after = self.commit("After checkpoint")
            self.assertTrue(packed(after))
            self.assertFalse(packed(after, profile="release-0.9.1"))
            shallow = (
                Path(self.enterContext(tempfile.TemporaryDirectory())) / "readback"
            )
            _git(self.repo, "clone", "--depth=1", self.repo.as_uri(), str(shallow))
            self.assertEqual(
                _git(shallow, "rev-parse", "--is-shallow-repository").strip(), b"true"
            )
            with contextlib.redirect_stderr(io.StringIO()) as warning:
                cases = self.selected_cases(shallow, after)
            self.assertIn(
                "historical boundary commit is unavailable", warning.getvalue()
            )
            self.assertIn(
                candidate_runner.InstalledConvergence, {type(c) for c in cases}
            )
            self.assertTrue(all(c.expect_packed_changed_head for c in cases))

    def test_local_replacements_cannot_change_declared_source_bytes(self):
        later = b"def later_version(): pass\n"
        (self.repo / "src" / self.leaf).write_bytes(later)
        after = self.commit("Change package")
        _git(self.repo, "replace", self.sha, after)
        self.assertEqual(
            _git(self.repo, "rev-parse", f"refs/replace/{self.sha}").strip(),
            after.encode(),
        )
        with archive({self.leaf: self.body}) as original:
            _verify_candidate_source(original, "review-sensei", self.sha, self.repo)
        with archive({self.leaf: later}) as changed:
            _verify_candidate_source(changed, "review-sensei", after, self.repo)
            with self.assertRaisesRegex(ValueError, "differs from candidate source"):
                _verify_candidate_source(changed, "review-sensei", self.sha, self.repo)

    def test_all_runtime_members_must_match_the_immutable_commit(self):
        base = {self.leaf: self.body, self.meta: b"test metadata"}
        with archive(base) as wheel:
            _verify_candidate_source(wheel, "review-sensei", self.sha, self.repo)
        for label, candidate in (
            ("old bytes", {**base, self.leaf: b"def old_code(): pass\n"}),
            ("missing", {self.meta: b"test metadata"}),
            ("extra", {**base, "review_sensei/untracked.py": self.body}),
            (
                "nested metadata lookalike",
                {**base, "review_sensei/x.dist-info/file": self.body},
            ),
        ):
            with self.subTest(label=label), archive(candidate) as wheel:
                with self.assertRaisesRegex(ValueError, "candidate source"):
                    _verify_candidate_source(
                        wheel, "review-sensei", self.sha, self.repo
                    )

    def test_rejects_a_branch_name_and_a_tree_sha(self):
        tree = _git(self.repo, "rev-parse", "HEAD^{tree}").decode().strip()
        with archive({self.leaf: self.body}) as wheel:
            for ref in ("HEAD", tree):
                with (
                    self.subTest(ref=ref),
                    self.assertRaisesRegex(ValueError, "commit"),
                ):
                    _verify_candidate_source(wheel, "review-sensei", ref, self.repo)


if __name__ == "__main__":
    unittest.main()
