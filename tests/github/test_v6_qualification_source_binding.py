"""Installed candidate evidence must name the commit that supplied its runtime bytes."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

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
        _git(
            self.repo,
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=f@example.invalid",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "-qm",
            "Candidate",
        )
        self.sha = _git(self.repo, "rev-parse", "HEAD").decode().strip()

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
        for scope in ("--finding-lifecycle-only", "--cold-write-recovery-only"):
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
