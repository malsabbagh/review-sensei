from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import prepare_release as PREP
finally:
    sys.path.pop(0)

CURRENT = PREP.versions.project_version(ROOT)
PARTS = PREP.docs.version_tuple("v" + CURRENT)
VERSION = ".".join(str(value) for value in (*PARTS[:2], PARTS[2] + 1))
HOSTED_CURRENT = tomllib.loads((ROOT / PREP.HOSTED_PROJECT).read_text())["project"][
    "version"
]
HOSTED_PARTS = PREP.docs.version_tuple("v" + HOSTED_CURRENT)
HOSTED_NEXT = ".".join(str(value) for value in (*HOSTED_PARTS[:2], HOSTED_PARTS[2] + 1))
DATE = "2026-10-08"
SHA = "a" * 40


class PreparationRenderingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture_dir = tempfile.TemporaryDirectory()
        cls.fixture = Path(cls.fixture_dir.name) / "source"
        shutil.copytree(
            ROOT,
            cls.fixture,
            ignore=shutil.ignore_patterns(
                ".git",
                ".venv",
                "node_modules",
                "build",
                "dist",
                ".project-ai",
                "__pycache__",
                "*.egg-info",
            ),
        )
        # Release-source CI also runs these tests after preparation has consumed
        # Unreleased. This synthetic fixture always has reviewed next-release notes.
        changelog = cls.fixture / "CHANGELOG.md"
        prefix, _, rest = PREP.changelog_parts(changelog.read_text())
        changelog.write_text(
            prefix + "\n\n- Synthetic reviewed release notes.\n\n" + rest
        )
        # Build one complete, normalized reviewed Git snapshot per worker.
        # Every test still gets an independent checkout/object store; repeatedly
        # copying, hashing and committing this same tree dominates Windows CI.
        for relative in PREP.ALLOWED_PATHS:
            path = cls.fixture / relative
            if path.is_file():
                path.write_text(
                    path.read_text(encoding="utf-8"), encoding="utf-8", newline="\n"
                )
        for args in (
            ("init", "-q"),
            ("config", "maintenance.auto", "false"),
            ("config", "gc.auto", "0"),
            ("config", "core.autocrlf", "false"),
            ("add", "."),
            ("commit", "-qm", "Reviewed source"),
        ):
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(cls.fixture),
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=fixture@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    *args,
                ],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

    @classmethod
    def tearDownClass(cls):
        cls.fixture_dir.cleanup()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "source"
        subprocess.run(
            [
                "git",
                "clone",
                "--quiet",
                "--no-hardlinks",
                "--config",
                "core.autocrlf=false",
                "--origin",
                "fixture-seed",
                str(self.fixture),
                str(self.root),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.run_git("remote", "remove", "fixture-seed")
        # Background Git maintenance can recreate .git entries while the
        # temporary fixture is being removed, especially with docs snapshots.
        self.run_git("config", "maintenance.auto", "false")
        self.run_git("config", "gc.auto", "0")
        # Model production's Linux checkout even when ROOT is checked out with
        # Windows CRLF. The explicit filter test still rejects changed blobs.
        self.run_git("config", "core.autocrlf", "false")
        self.base = self.run_git("rev-parse", "HEAD")

    def test_fixture_clone_preserves_source_and_isolates_git_mutations(self):
        source_head = subprocess.check_output(
            ["git", "-C", str(self.fixture), "rev-parse", "HEAD"], text=True
        ).strip()
        self.assertEqual(self.base, source_head)
        self.assertEqual(self.run_git("status", "--porcelain"), "")
        self.assertEqual(self.run_git("remote"), "")
        self.assertFalse((self.root / ".git/objects/info/alternates").exists())
        objects = list((self.fixture / ".git/objects").glob("*/*"))
        shared_objects = [path for path in objects if path.is_file()]
        self.assertTrue(shared_objects)
        for path in shared_objects:
            clone = self.root / path.relative_to(self.fixture)
            self.assertTrue(clone.is_file())
            self.assertFalse(os.path.samefile(path, clone))
        for relative in self.run_git("ls-files").splitlines():
            self.assertEqual(
                (self.root / relative).read_bytes(),
                (self.fixture / relative).read_bytes(),
            )
        self.generated()
        self.assertNotEqual(self.commit_generated(), source_head)
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(self.fixture), "rev-parse", "HEAD"], text=True
            ).strip(),
            source_head,
        )
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(self.fixture), "status", "--porcelain"], text=True
            ).strip(),
            "",
        )

    def run_git(self, *args):
        return subprocess.check_output(
            [
                "git",
                "-C",
                str(self.root),
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
                *args,
            ],
            text=True,
            stderr=subprocess.PIPE,
        ).strip()

    def generated(self):
        return PREP.generate(self.root, VERSION, DATE, self.base)

    def commit_generated(self):
        self.run_git("add", ".")
        PREP.validate_index(self.root)
        self.run_git("commit", "-qm", "Generated preparation")
        return self.run_git("rev-parse", "HEAD")

    def test_renderer_aligns_every_package_and_docs_without_changing_historical_or_provider_facts(
        self,
    ):
        old_site = json.loads(
            (self.root / "docs/site/data/site-manifest.json").read_text(
                encoding="utf-8"
            )
        )
        installation = self.root / "docs/installation.md"
        installation_marker_end = "<!-- release-installation:package-npm-1:end -->"
        historical = installation.read_text(encoding="utf-8").split(
            installation_marker_end, 1
        )[1]
        changelog = (self.root / "CHANGELOG.md").read_text(encoding="utf-8")
        _, _, history = PREP.changelog_parts(changelog)
        before = {
            p.relative_to(self.root).as_posix(): p.read_bytes()
            for p in self.root.rglob("*")
            if p.is_file() and ".git" not in p.parts
        }
        receipt = self.generated()
        PREP.versions.validate_release_tag("v" + VERSION, self.root)
        new_site = json.loads(
            (self.root / "docs/site/data/site-manifest.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(new_site["providers"], old_site["providers"])
        self.assertEqual(new_site["release_facts"]["version"], VERSION)
        self.assertEqual(new_site["last_updated"], DATE)
        self.assertIn(history, (self.root / "CHANGELOG.md").read_text(encoding="utf-8"))
        self.assertEqual(
            installation.read_text(encoding="utf-8").split(installation_marker_end, 1)[
                1
            ],
            historical,
        )
        self.assertIn(
            "@reviewsensei/cli@" + VERSION, installation.read_text(encoding="utf-8")
        )
        changed = {
            name
            for name, value in before.items()
            if (self.root / name).read_bytes() != value
        }
        self.assertTrue(changed.issubset(PREP.ALLOWED_PATHS))
        self.assertEqual(set(receipt["files"]), PREP.PAYLOAD_PATHS)
        self.assertEqual(PREP.validate_payload(self.root), receipt)

    def test_receipt_binds_actual_parent_and_allowlisted_commit(self):
        self.generated()
        sha = self.commit_generated()
        self.assertEqual(PREP.verify_commit(self.root, sha)["base_sha"], self.base)
        self.run_git("commit", "--allow-empty", "-qm", "Different source")
        with self.assertRaisesRegex(ValueError, "exact reviewed parent"):
            PREP.verify_commit(self.root, self.run_git("rev-parse", "HEAD"))

    def test_native_newline_defaults_generate_identical_lf_payload(self):
        write_text = Path.write_text

        def windows_write_text(path, text, *args, **kwargs):
            if kwargs.get("newline") is None:
                kwargs["newline"] = "\r\n"
            return write_text(path, text, *args, **kwargs)

        with patch.object(Path, "write_text", new=windows_write_text):
            receipt = self.generated()
        for relative in PREP.ALLOWED_PATHS:
            with self.subTest(path=relative):
                self.assertNotIn(b"\r\n", (self.root / relative).read_bytes())
        sha = self.commit_generated()
        self.run_git("checkout-index", "--force", "--all")
        self.assertEqual(PREP.verify_commit(self.root, sha), receipt)

    def test_same_generated_intent_is_deterministic_and_refreshed_reviewed_notes_are_admitted(
        self,
    ):
        receipt = self.generated()
        self.assertEqual(PREP.generate(self.root, VERSION, DATE, self.base), receipt)
        with self.assertRaisesRegex(ValueError, "intent differs"):
            PREP.generate(self.root, VERSION, "2026-10-09", self.base)
        sha = self.commit_generated()
        path = self.root / "CHANGELOG.md"
        path.write_text(
            path.read_text().replace(
                "## Unreleased\n", "## Unreleased\n\n- Additional reviewed note.\n", 1
            )
        )
        self.run_git("add", "CHANGELOG.md")
        self.run_git("commit", "-qm", "Reviewed pending note")
        new_base = self.run_git("rev-parse", "HEAD")
        self.assertNotEqual(new_base, sha)
        refreshed = PREP.generate(self.root, VERSION, DATE, new_base)
        self.assertEqual(refreshed["base_sha"], new_base)
        self.assertIn(
            "Additional reviewed note.",
            PREP.released_notes(path.read_text(), VERSION, DATE),
        )
        self.assertEqual(
            PREP.verify_commit(self.root, self.commit_generated())["base_sha"], new_base
        )

    def hosted_state(self) -> tuple[str, str]:
        project = tomllib.loads((self.root / PREP.HOSTED_PROJECT).read_text())
        version = project["project"]["version"]
        pin = next(
            item.removeprefix("review-sensei==")
            for item in project["project"]["dependencies"]
            if item.startswith("review-sensei==")
        )
        return version, pin

    def test_new_engine_and_hosted_versions_prepare_both_packages(self):
        hosted_before = (self.root / PREP.HOSTED_PROJECT).read_bytes()
        receipt = PREP.generate(
            self.root, VERSION, DATE, self.base, github_version=HOSTED_NEXT
        )
        version, pin = self.hosted_state()
        changelog = (self.root / "CHANGELOG.md").read_text()
        engine_notes = PREP.released_notes(changelog, VERSION, DATE)
        hosted_notes = PREP.hosted_released_notes(changelog, HOSTED_NEXT, DATE)
        self.assertEqual(PREP.versions.project_version(self.root), VERSION)
        self.assertEqual(version, HOSTED_NEXT)
        self.assertEqual(pin, VERSION)
        self.assertIn("Synthetic reviewed release notes.", engine_notes)
        self.assertNotIn("Synthetic reviewed release notes.", hosted_notes)
        self.assertIn(f"review-sensei=={VERSION}", hosted_notes)
        self.assertEqual(receipt["engine_tag"], "v" + VERSION)
        self.assertEqual(receipt["github_version"], HOSTED_NEXT)
        self.assertEqual(receipt["github_tag"], "github-v" + HOSTED_NEXT)
        self.assertNotEqual(
            (self.root / PREP.HOSTED_PROJECT).read_bytes(), hosted_before
        )
        self.assertEqual(PREP.validate_payload(self.root), receipt)

    def test_current_hosted_version_leaves_that_package_untagged(self):
        before = (self.root / PREP.HOSTED_PROJECT).read_bytes()
        receipt = PREP.generate(
            self.root, VERSION, DATE, self.base, github_version=HOSTED_CURRENT
        )
        changelog = (self.root / "CHANGELOG.md").read_text()
        self.assertEqual((self.root / PREP.HOSTED_PROJECT).read_bytes(), before)
        self.assertNotIn(
            f"## review-sensei-github {HOSTED_CURRENT} - {DATE}", changelog
        )
        self.assertIn(f"## {VERSION} - {DATE}", changelog)
        self.assertEqual(receipt["engine_tag"], "v" + VERSION)
        self.assertEqual(receipt["github_version"], HOSTED_CURRENT)
        self.assertEqual(receipt["github_tag"], "")
        self.assertEqual(PREP.validate_payload(self.root), receipt)

    def test_current_engine_version_cannot_publish_the_pre_seam_pin(self):
        before = (self.root / "CHANGELOG.md").read_bytes()
        hosted = (self.root / PREP.HOSTED_PROJECT).read_bytes()
        unchanged_core = (self.root / "pyproject.toml").read_bytes()
        unchanged_npm = {
            str(path.relative_to(self.root)): path.read_bytes()
            for path in (self.root / "packages/npm").rglob("package.json")
        }
        pre_seam = PREP.docs.version_tuple("v" + CURRENT) <= PREP.docs.version_tuple(
            "v" + PREP.versions.PRE_SEAM_ENGINE
        )
        if pre_seam:
            with self.assertRaisesRegex(ValueError, "hosted_hooks"):
                PREP.generate(
                    self.root, CURRENT, DATE, self.base, github_version=HOSTED_NEXT
                )
            self.assertEqual((self.root / "CHANGELOG.md").read_bytes(), before)
            self.assertEqual((self.root / PREP.HOSTED_PROJECT).read_bytes(), hosted)
            return
        receipt = PREP.generate(
            self.root, CURRENT, DATE, self.base, github_version=HOSTED_NEXT
        )
        self.assertEqual(receipt["version"], CURRENT)
        self.assertEqual(receipt["engine_tag"], "")
        self.assertEqual(receipt["github_tag"], "github-v" + HOSTED_NEXT)
        self.assertEqual((self.root / "pyproject.toml").read_bytes(), unchanged_core)
        self.assertEqual(
            {name: (self.root / name).read_bytes() for name in unchanged_npm},
            unchanged_npm,
        )
        # A failed later signing/publication job reuses the prepared receipt;
        # it does not render another release or create another core/npm tag.
        self.assertEqual(PREP.validate_payload(self.root), receipt)
        self.assertEqual(PREP.validate_payload(self.root), receipt)

    def test_hosted_only_prepared_ci_handoff_verifies_real_commit_without_core_absence(
        self,
    ):
        receipt = PREP.generate(
            self.root, CURRENT, DATE, self.base, github_version=HOSTED_NEXT
        )
        sha = self.commit_generated()
        self.run_git("branch", "-M", "main")
        self.run_git("remote", "add", "origin", str(self.root))
        with (
            patch.object(PREP, "remote_main", return_value=sha),
            patch.object(
                PREP, "ci_once", return_value={**ci_run(), "head_sha": sha}
            ) as ci,
            patch.object(
                PREP,
                "unused",
                side_effect=ValueError("existing core must not be probed"),
            ) as core,
            patch.object(PREP, "unused_github") as hosted,
        ):
            result = PREP.wait_ci(self.root, sha, 1, CURRENT, DATE)
        self.assertEqual(result["head_sha"], sha)
        core.assert_not_called()
        hosted.assert_called_once_with(HOSTED_NEXT)
        self.assertEqual(ci.call_count, 2)
        self.assertEqual(PREP.verify_commit(self.root, sha), receipt)

    def test_current_engine_and_hosted_versions_prepare_nothing(self):
        before = (self.root / "CHANGELOG.md").read_bytes()
        receipt = (self.root / PREP.RECEIPT).read_bytes()
        with self.assertRaisesRegex(ValueError, "current version skips that package"):
            PREP.generate(
                self.root, CURRENT, DATE, self.base, github_version=HOSTED_CURRENT
            )
        self.assertEqual((self.root / "CHANGELOG.md").read_bytes(), before)
        self.assertEqual((self.root / PREP.RECEIPT).read_bytes(), receipt)

    def test_hosted_decrease_stops_before_writing(self):
        before = (self.root / "CHANGELOG.md").read_bytes()
        receipt = (self.root / PREP.RECEIPT).read_bytes()
        with self.assertRaisesRegex(ValueError, "hosted release cannot decrease"):
            PREP.generate(self.root, VERSION, DATE, self.base, github_version="0.0.1")
        self.assertEqual((self.root / "CHANGELOG.md").read_bytes(), before)
        self.assertEqual((self.root / PREP.RECEIPT).read_bytes(), receipt)

    def test_changed_payload_outside_allowlist_and_git_filters_are_rejected(self):
        self.generated()
        path = self.root / "src/review_sensei/cli/__init__.py"
        path.write_text(path.read_text() + "\n# Unreviewed source\n")
        self.run_git("add", ".")
        with self.assertRaisesRegex(ValueError, "non-generated"):
            PREP.validate_index(self.root)
        self.run_git("reset", "--", "src/review_sensei/cli/__init__.py")
        attributes = self.root / ".git/info/attributes"
        attributes.write_text("README.md text eol=crlf\n")
        readme = self.root / "README.md"
        readme.write_bytes(readme.read_bytes().replace(b"\n", b"\r\n"))
        self.run_git("add", "README.md")
        with self.assertRaisesRegex(ValueError, "storage filters"):
            PREP.validate_index(self.root)

    def test_symlink_missing_marker_tampering_and_downgrade_are_rejected(self):
        path = self.root / "README.md"
        original = path.read_bytes()
        path.unlink()
        path.symlink_to(self.root / "CHANGELOG.md")
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.generated()
        path.unlink()
        path.write_bytes(original)
        path.write_text(
            path.read_text().replace(
                "release-installation:package-npm-1:start",
                "release-installation:other:start",
            )
        )
        with self.assertRaisesRegex(ValueError, "unknown current installation"):
            self.generated()
        path.write_bytes(original)
        self.generated()
        path.write_text(path.read_text() + "\nTampered\n")
        with self.assertRaisesRegex(ValueError, "payload bytes"):
            PREP.validate_payload(self.root)
        with self.assertRaisesRegex(ValueError, "decrease"):
            PREP.generate(self.root, CURRENT, DATE, self.base)

    def test_empty_notes_and_invalid_inputs_fail_before_writing(self):
        for version, date, sha in (
            ("v0.6.17", DATE, self.base),
            (VERSION, "2026-02-30", self.base),
            (VERSION, DATE, "main"),
        ):
            with (
                self.subTest(version=version, date=date, sha=sha),
                self.assertRaises(ValueError),
            ):
                PREP.generate(self.root, version, date, sha)
        self.assertEqual(self.run_git("status", "--porcelain"), "")
        path = self.root / "CHANGELOG.md"
        prefix, _, rest = PREP.changelog_parts(path.read_text())
        path.write_text(prefix + "\n\n" + rest)
        with self.assertRaisesRegex(ValueError, "previous release tag"):
            self.generated()

    def automatic_fixture(self, subject="Preserve complete findings (#232)"):
        path = self.root / "CHANGELOG.md"
        prefix, _, rest = PREP.changelog_parts(path.read_text())
        path.write_text(prefix + "\n\n" + rest)
        self.run_git("add", "CHANGELOG.md")
        self.run_git("commit", "-qm", "Previous released source")
        previous = self.run_git("rev-parse", "HEAD")
        self.run_git(
            "-c",
            "tag.gpgsign=false",
            "tag",
            "-a",
            "v" + CURRENT,
            "-m",
            "Previous release",
        )
        tag_object = self.run_git("rev-parse", "refs/tags/v" + CURRENT)
        self.run_git("commit", "--allow-empty", "-qm", subject)
        self.base = self.run_git("rev-parse", "HEAD")
        return tag_object, previous

    def test_empty_unreleased_generates_exact_history_and_provenance_with_no_provider(
        self,
    ):
        tag_object, previous = self.automatic_fixture(
            "Fix [label](url) <script> `code` (#232)"
        )
        receipt = self.generated()
        notes = PREP.released_notes(
            (self.root / "CHANGELOG.md").read_text(), VERSION, DATE
        )
        self.assertIn(f"`{tag_object}`", notes)
        for sha in (previous, self.base):
            self.assertIn(f"/commit/{sha}", notes)
        self.assertIn(r"Fix \[label\]\(url\) &lt;script&gt; \`code\` \(\#232\)", notes)
        self.assertNotIn("<script>", notes)
        self.assertEqual(
            receipt["notes_sha256"], hashlib.sha256(notes.encode()).hexdigest()
        )
        self.assertEqual(self.generated(), receipt)
        self.assertEqual(
            PREP.verify_commit(self.root, self.commit_generated()), receipt
        )

    def test_automatic_notes_reject_empty_or_ambiguous_previous_range_before_writing(
        self,
    ):
        tag_object, previous = self.automatic_fixture()
        original = (self.root / "CHANGELOG.md").read_bytes()
        self.run_git("tag", "-d", "v" + CURRENT)
        self.run_git("-c", "tag.gpgsign=false", "tag", "v" + CURRENT, previous)
        with self.assertRaisesRegex(ValueError, "annotated previous"):
            self.generated()
        self.assertEqual((self.root / "CHANGELOG.md").read_bytes(), original)
        self.run_git("update-ref", "refs/tags/v" + CURRENT, tag_object)
        with self.assertRaisesRegex(ValueError, "changes after"):
            PREP.history_notes(self.root, CURRENT, previous)
        with (
            patch.object(PREP, "MAX_NOTE_COMMITS", 0),
            self.assertRaisesRegex(ValueError, "bounded main history"),
        ):
            self.generated()
        self.assertEqual((self.root / "CHANGELOG.md").read_bytes(), original)

    def test_history_uses_first_parent_merge_titles_without_repeating_branch_commits(
        self,
    ):
        _, previous = self.automatic_fixture()
        self.run_git("switch", "-qc", "feature")
        self.run_git("commit", "--allow-empty", "-qm", "Internal branch detail")
        self.run_git("switch", "--detach", self.base)
        self.run_git("merge", "--no-ff", "-qm", "Reviewed feature (#234)", "feature")
        self.base = self.run_git("rev-parse", "HEAD")
        notes, _, start = PREP.history_notes(self.root, CURRENT, self.base)
        self.assertEqual(start, previous)
        self.assertIn("Reviewed feature", notes)
        self.assertNotIn("Internal branch detail", notes)
        self.assertLess(
            notes.index("Preserve complete"), notes.index("Reviewed feature")
        )

    def test_previous_tag_on_a_side_branch_is_not_a_release_cutoff(self):
        _, previous = self.automatic_fixture()
        self.run_git("switch", "-qc", "unmerged", previous)
        self.run_git("commit", "--allow-empty", "-qm", "Unmerged source")
        self.run_git("tag", "-d", "v" + CURRENT)
        self.run_git(
            "-c", "tag.gpgsign=false", "tag", "-a", "v" + CURRENT, "-m", "Side tag"
        )
        self.run_git("switch", "--detach", self.base)
        with self.assertRaisesRegex(ValueError, "bounded main history"):
            self.generated()
        self.assertEqual(self.run_git("status", "--porcelain"), "")

    def test_oversized_or_control_character_subjects_and_notes_stop_before_generation(
        self,
    ):
        self.automatic_fixture()
        for subject in ("x" * 2049, "Unsafe\tcontrol"):
            with self.subTest(subject_size=len(subject)):
                self.run_git("commit", "--allow-empty", "-qm", subject)
                self.base = self.run_git("rev-parse", "HEAD")
                with self.assertRaisesRegex(ValueError, "single-line commit subjects"):
                    self.generated()
                self.assertEqual(self.run_git("status", "--porcelain"), "")
                self.run_git("reset", "--hard", "HEAD~1")
        self.base = self.run_git("rev-parse", "HEAD")
        with (
            patch.object(PREP, "MAX_NOTE_BYTES", 10),
            self.assertRaisesRegex(ValueError, "bounded history allowance"),
        ):
            self.generated()
        self.assertEqual(self.run_git("status", "--porcelain"), "")

    def test_forged_note_and_receipt_digest_cannot_replace_exact_generated_history(
        self,
    ):
        self.automatic_fixture()
        receipt = self.generated()
        path = self.root / "CHANGELOG.md"
        path.write_text(
            path.read_text().replace(
                "Preserve complete findings", "Invented release claim"
            )
        )
        notes = PREP.released_notes(path.read_text(), VERSION, DATE)
        receipt["notes_sha256"] = hashlib.sha256(notes.encode()).hexdigest()
        receipt["files"] = PREP.file_hashes(self.root)
        (self.root / PREP.RECEIPT).write_text(json.dumps(receipt))
        self.run_git("add", ".")
        self.run_git("commit", "-qm", "Forged generated notes")
        with self.assertRaisesRegex(ValueError, "exact source history"):
            PREP.verify_commit(self.root, self.run_git("rev-parse", "HEAD"))

    def test_existing_authored_notes_do_not_require_a_previous_tag(self):
        with patch.object(
            PREP, "history_notes", side_effect=AssertionError("unexpected history")
        ):
            self.generated()
            PREP.qualify_notes_origin(self.root, VERSION, self.base)

    def test_verified_previous_tag_required_and_rechecked_before_direct_main_push(self):
        identity = self.automatic_fixture()
        remote_main = self.remote_fixture()
        with (
            patch.object(PREP, "unused"),
            patch.object(PREP.docs, "tag_identity", return_value=identity) as tags,
        ):
            sha = PREP.prepare(self.root, VERSION, DATE, self.base)
        self.assertEqual(tags.call_count, 2)
        self.assertEqual(remote_main(), sha)
        self.run_git("fetch", "origin", "refs/heads/main")
        self.run_git("checkout", "--detach", sha)
        PREP.verify_commit(self.root, sha)
        self.assertIn(
            "Preserve complete findings", (self.root / "CHANGELOG.md").read_text()
        )

    def test_previous_tag_race_withholds_push_and_preserves_reviewed_main(self):
        identity = self.automatic_fixture()
        remote_main = self.remote_fixture()
        with (
            patch.object(PREP, "unused"),
            patch.object(
                PREP.docs,
                "tag_identity",
                side_effect=[identity, ("c" * 40, identity[1])],
            ),
            self.assertRaisesRegex(ValueError, "tag identity changed"),
        ):
            PREP.prepare(self.root, VERSION, DATE, self.base)
        self.assertEqual(remote_main(), self.base)
        self.assertEqual(self.run_git("status", "--porcelain"), "")

    def remote_fixture(self):
        remote = Path(self.temporary.name) / "remote.git"
        subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)
        self.run_git("remote", "add", "origin", str(remote))
        self.run_git("push", "-q", "origin", "HEAD:refs/heads/main")
        real_git = PREP.git

        def local_git(root, *args):
            if args == ("remote", "get-url", "origin"):
                return "https://github.com/" + PREP.docs.REPOSITORY
            return real_git(root, *args)

        def remote_main():
            return subprocess.check_output(
                ["git", "--git-dir", str(remote), "rev-parse", "refs/heads/main"],
                text=True,
            ).strip()

        self.enterContext(patch.object(PREP, "git", side_effect=local_git))
        self.enterContext(patch.object(PREP, "remote_main", side_effect=remote_main))
        self.enterContext(patch.object(PREP, "workflow_context"))
        self.enterContext(
            patch.object(
                PREP.bot,
                "check",
                return_value={
                    "name": "release-fixture[bot]",
                    "email": "fixture@example.invalid",
                },
            )
        )
        self.enterContext(patch.object(PREP, "ci_once", return_value=ci_run()))
        return remote_main

    def test_real_git_nonforce_prepare_and_same_intent_retry_do_not_duplicate_commits(
        self,
    ):
        remote_main = self.remote_fixture()
        with patch.object(PREP, "unused"):
            sha = PREP.prepare(self.root, VERSION, DATE, self.base)
            self.assertEqual(remote_main(), sha)
            self.assertNotEqual(sha, self.base)
            self.assertEqual(PREP.prepare(self.root, VERSION, DATE, sha), sha)
            self.assertEqual(PREP.prepare(self.root, VERSION, DATE, self.base), sha)
            with self.assertRaisesRegex(ValueError, "intent differs"):
                PREP.prepare(self.root, VERSION, "2026-10-09", sha)
        self.assertEqual(remote_main(), sha)
        self.assertEqual(self.run_git("status", "--porcelain"), "")

    def prepared_pair_remote(self):
        remote_main = self.remote_fixture()
        with patch.object(PREP, "unused"), patch.object(PREP, "unused_github"):
            sha = PREP.prepare(self.root, VERSION, DATE, self.base, HOSTED_NEXT)
        self.run_git("fetch", "origin", "refs/heads/main")
        self.run_git("checkout", "--detach", sha)
        return remote_main, sha

    def advance_prepared_source(self):
        path = self.root / "README.md"
        path.write_text(path.read_text() + "\nReviewed source documentation.\n")
        notes = self.root / "CHANGELOG.md"
        notes.write_text(
            notes.read_text().replace(
                "## Unreleased\n", "## Unreleased\n\n- Additional reviewed note.\n", 1
            )
        )
        self.run_git("add", "README.md", "CHANGELOG.md")
        self.run_git("commit", "-qm", "Reviewed source after preparation")
        self.run_git("push", "-q", "origin", "HEAD:refs/heads/main")
        return self.run_git("rev-parse", "HEAD")

    def test_paired_same_intent_retry_checks_absence_without_duplicate_commit(self):
        remote_main, sha = self.prepared_pair_remote()
        with (
            patch.object(PREP, "unused") as core,
            patch.object(PREP, "unused_github") as hosted,
        ):
            self.assertEqual(
                PREP.prepare(self.root, VERSION, DATE, sha, HOSTED_NEXT), sha
            )
        core.assert_called_once_with(VERSION)
        hosted.assert_called_once_with(HOSTED_NEXT)
        self.assertEqual(remote_main(), sha)

    def test_unpublished_pair_refreshes_reviewed_source_and_retains_both_tags(self):
        remote_main, old_sha = self.prepared_pair_remote()
        base = self.advance_prepared_source()
        with (
            patch.object(PREP, "unused") as core,
            patch.object(PREP, "unused_github") as hosted,
        ):
            sha = PREP.prepare(self.root, VERSION, DATE, base, HOSTED_NEXT)
        self.assertEqual(core.call_count, 2)
        self.assertEqual(hosted.call_count, 2)
        self.assertEqual(remote_main(), sha)
        self.assertNotIn(sha, {old_sha, base})
        self.run_git("fetch", "origin", "refs/heads/main")
        self.run_git("checkout", "--detach", sha)
        receipt = PREP.verify_commit(self.root, sha)
        self.assertEqual(receipt["base_sha"], base)
        self.assertEqual(receipt["engine_tag"], "v" + VERSION)
        self.assertEqual(receipt["github_tag"], "github-v" + HOSTED_NEXT)
        notes = (self.root / "CHANGELOG.md").read_text()
        self.assertEqual(notes.count(f"## {VERSION} - {DATE}"), 1)
        self.assertEqual(
            notes.count(f"## review-sensei-github {HOSTED_NEXT} - {DATE}"), 1
        )
        self.assertIn(
            "Additional reviewed note.", PREP.released_notes(notes, VERSION, DATE)
        )
        self.assertEqual(self.hosted_state(), (HOSTED_NEXT, VERSION))

    def test_prepared_pair_refuses_partial_publication_or_unknown_absence(self):
        remote_main, sha = self.prepared_pair_remote()
        for refresh in (False, True):
            if refresh:
                sha = self.advance_prepared_source()
            for channel in ("unused", "unused_github"):
                with (
                    self.subTest(refresh=refresh, channel=channel),
                    patch.object(PREP, "unused"),
                    patch.object(PREP, "unused_github"),
                    patch.object(
                        PREP,
                        channel,
                        side_effect=ValueError("publication exists or absence unknown"),
                    ),
                    self.assertRaisesRegex(ValueError, "absence unknown"),
                ):
                    PREP.prepare(self.root, VERSION, DATE, sha, HOSTED_NEXT)
                self.assertEqual(remote_main(), sha)

    def test_resume_rejects_modified_receipt_and_missing_reviewed_ci(self):
        remote_main, _ = self.prepared_pair_remote()
        base = self.advance_prepared_source()
        with (
            patch.object(PREP, "unused"),
            patch.object(PREP, "unused_github"),
            patch.object(PREP, "ci_once", return_value=None),
            self.assertRaisesRegex(ValueError, "CI is not terminal success"),
        ):
            PREP.prepare(self.root, VERSION, DATE, base, HOSTED_NEXT)
        self.assertEqual(remote_main(), base)
        path = self.root / PREP.RECEIPT
        record = json.loads(path.read_text())
        record["notes_sha256"] = "0" * 64
        path.write_text(json.dumps(record))
        self.run_git("add", PREP.RECEIPT)
        self.run_git("commit", "-qm", "Alter inherited receipt")
        self.run_git("push", "-q", "origin", "HEAD:refs/heads/main")
        base = self.run_git("rev-parse", "HEAD")
        with (
            patch.object(PREP, "unused") as core,
            patch.object(PREP, "unused_github") as hosted,
            self.assertRaises(ValueError),
        ):
            PREP.prepare(self.root, VERSION, DATE, base, HOSTED_NEXT)
        core.assert_not_called()
        hosted.assert_not_called()
        self.assertEqual(remote_main(), base)

    def test_resume_retains_exact_date_and_publication_selection(self):
        remote_main, sha = self.prepared_pair_remote()
        for date, hosted in (
            ("2026-10-09", HOSTED_NEXT),
            (DATE, None),
            (DATE, HOSTED_CURRENT),
        ):
            with (
                self.subTest(date=date, hosted=hosted),
                patch.object(PREP, "unused"),
                patch.object(PREP, "unused_github"),
                self.assertRaisesRegex(ValueError, "intent differs"),
            ):
                PREP.prepare(self.root, VERSION, date, sha, hosted)
            self.assertEqual(remote_main(), sha)

    def test_hosted_only_resume_never_selects_existing_engine(self):
        remote_main = self.remote_fixture()
        with patch.object(PREP, "unused") as core, patch.object(PREP, "unused_github"):
            sha = PREP.prepare(self.root, CURRENT, DATE, self.base, HOSTED_NEXT)
        core.assert_not_called()
        self.run_git("fetch", "origin", "refs/heads/main")
        self.run_git("checkout", "--detach", sha)
        base = self.advance_prepared_source()
        with (
            patch.object(PREP, "unused") as core,
            patch.object(PREP, "unused_github") as hosted,
        ):
            sha = PREP.prepare(self.root, CURRENT, DATE, base, HOSTED_NEXT)
        core.assert_not_called()
        self.assertEqual(hosted.call_count, 2)
        self.assertEqual(remote_main(), sha)
        self.run_git("fetch", "origin", "refs/heads/main")
        self.run_git("checkout", "--detach", sha)
        receipt = PREP.verify_commit(self.root, sha)
        self.assertEqual(receipt["engine_tag"], "")
        self.assertEqual(receipt["github_tag"], "github-v" + HOSTED_NEXT)
        self.assertEqual(receipt["base_sha"], base)
        self.assertEqual(self.hosted_state(), (HOSTED_NEXT, CURRENT))
        self.assertIn(
            "Additional reviewed note.",
            PREP.hosted_released_notes(
                (self.root / "CHANGELOG.md").read_text(), HOSTED_NEXT, DATE
            ),
        )

    def test_resume_preserves_concurrent_main_fence(self):
        remote_main, _ = self.prepared_pair_remote()
        base = self.advance_prepared_source()
        calls = []

        def race(_version):
            calls.append(True)
            if len(calls) == 2:
                self.run_git(
                    "commit", "--allow-empty", "-qm", "Concurrent reviewed source"
                )
                self.run_git("push", "-q", "origin", "HEAD:refs/heads/main")

        with (
            patch.object(PREP, "unused", side_effect=race),
            patch.object(PREP, "unused_github"),
            self.assertRaisesRegex(ValueError, "advanced before push"),
        ):
            PREP.prepare(self.root, VERSION, DATE, base, HOSTED_NEXT)
        self.assertEqual(remote_main(), self.run_git("rev-parse", "HEAD"))
        self.assertEqual(self.run_git("status", "--porcelain"), "")

    def test_same_version_render_refuses_changed_reviewed_notes_or_digest(self):
        for engine in (True, False):
            for target in ("notes", "digest"):
                with self.subTest(engine=engine, target=target):
                    self.run_git("reset", "--hard", self.base)
                    receipt = PREP.generate(
                        self.root,
                        VERSION if engine else CURRENT,
                        DATE,
                        self.base,
                        HOSTED_NEXT,
                    )
                    if target == "digest":
                        receipt["notes_sha256"] = "0" * 64
                        (self.root / PREP.RECEIPT).write_text(json.dumps(receipt))
                    else:
                        path = self.root / "CHANGELOG.md"
                        heading = (
                            f"## {VERSION} - {DATE}"
                            if engine
                            else f"## review-sensei-github {HOSTED_NEXT} - {DATE}"
                        )
                        path.write_text(
                            path.read_text().replace(
                                heading + "\n",
                                heading + "\n\n- Replaced reviewed release claim.\n",
                                1,
                            )
                        )
                    with self.assertRaisesRegex(ValueError, "reviewed notes differ"):
                        PREP.generate(
                            self.root,
                            VERSION if engine else CURRENT,
                            DATE,
                            self.base,
                            HOSTED_NEXT,
                        )

    def test_malformed_hosted_identity_or_empty_selection_cannot_resume(self):
        PREP.generate(self.root, CURRENT, DATE, self.base, HOSTED_NEXT)
        original = json.loads((self.root / PREP.RECEIPT).read_text())
        for changes in (
            {"github_version": None},
            {"github_version": ""},
            {"engine_tag": "", "github_tag": ""},
        ):
            with self.subTest(changes=changes):
                (self.root / PREP.RECEIPT).write_text(
                    json.dumps({**original, **changes})
                )
                with self.assertRaises((ValueError, TypeError)):
                    PREP.same_version_intent(self.root, CURRENT, DATE, HOSTED_NEXT)
        (self.root / PREP.RECEIPT).write_text(json.dumps(original))
        with self.assertRaisesRegex(ValueError, "intent differs"):
            PREP.same_version_intent(self.root, CURRENT, DATE, None)

    def test_remote_advance_during_ancestor_validation_does_not_move_detached_source(
        self,
    ):
        remote_main, _ = self.prepared_pair_remote()
        base = self.advance_prepared_source()
        verify = PREP.verify_commit
        observations = []

        def advance_remote(checkout, sha):
            receipt = verify(checkout, sha)
            if not observations:
                observations.append(sha)
                self.run_git(
                    "commit",
                    "--allow-empty",
                    "-qm",
                    "Concurrent source during receipt check",
                )
                self.run_git("push", "-q", "origin", "HEAD:refs/heads/main")
                self.assertEqual(PREP.git(checkout, "rev-parse", "HEAD"), sha)
                self.assertEqual(PREP.receipt_record(checkout), receipt)
            return receipt

        with (
            patch.object(PREP, "unused"),
            patch.object(PREP, "unused_github"),
            patch.object(PREP, "verify_commit", side_effect=advance_remote),
            self.assertRaisesRegex(ValueError, "advanced before push"),
        ):
            PREP.prepare(self.root, VERSION, DATE, base, HOSTED_NEXT)
        self.assertTrue(observations)
        self.assertEqual(remote_main(), self.run_git("rev-parse", "HEAD"))
        self.assertEqual(self.run_git("status", "--porcelain"), "")

    def test_inherited_preparation_history_window_is_inclusive_and_bounded(self):
        _, sha = self.prepared_pair_remote()
        receipt = PREP.receipt_record(self.root)
        base = self.advance_prepared_source()
        with patch.object(PREP, "MAX_NOTE_COMMITS", 2):
            PREP.verify_previous_preparation(self.root, base, receipt)
        with (
            patch.object(PREP, "MAX_NOTE_COMMITS", 1),
            self.assertRaisesRegex(ValueError, "outside bounded main history"),
        ):
            PREP.verify_previous_preparation(self.root, base, receipt)
        self.assertEqual(PREP.git(self.root, "rev-parse", "HEAD^"), sha)

    def test_real_git_concurrent_main_advance_is_preserved_without_release_push(self):
        remote_main = self.remote_fixture()
        calls = []

        def unused(_version):
            calls.append(True)
            if len(calls) == 2:
                self.run_git(
                    "commit", "--allow-empty", "-qm", "Concurrent reviewed source"
                )
                self.run_git("push", "-q", "origin", "HEAD:refs/heads/main")

        with (
            patch.object(PREP, "unused", side_effect=unused),
            self.assertRaisesRegex(ValueError, "advanced before push"),
        ):
            PREP.prepare(self.root, VERSION, DATE, self.base)
        self.assertEqual(remote_main(), self.run_git("rev-parse", "HEAD"))
        # A previously prepared release can already have a tracked receipt.
        # Losing the main race must preserve every original checkout byte.
        self.assertEqual(self.run_git("status", "--porcelain"), "")


def ci_run(identity=42, status="completed", conclusion="success", attempt=1):
    return {
        "id": identity,
        "head_sha": SHA,
        "head_branch": "main",
        "path": ".github/workflows/ci.yml",
        "event": "push",
        "status": status,
        "conclusion": conclusion,
        "run_attempt": attempt,
        "repository": {"full_name": PREP.docs.REPOSITORY},
        "head_repository": {"full_name": PREP.docs.REPOSITORY},
        "pull_requests": [],
    }


def ci_jobs(attempt=1):
    return [
        {
            "name": name,
            "run_attempt": attempt,
            "status": "completed",
            "conclusion": "success",
        }
        for name in PREP.CI_JOBS
    ]


class PreparationQualificationTests(unittest.TestCase):
    def qualify(self, runs, jobs, fresh=None, *, npm=False, effective=None):
        def pages(path, key):
            if effective is not None and "filter=latest" in path:
                return effective
            return runs if key == "workflow_runs" else jobs

        with (
            patch.object(PREP.docs, "api_pages", side_effect=pages),
            patch.object(
                PREP.docs, "api", return_value=fresh or (runs[-1] if runs else {})
            ),
        ):
            return PREP.ci_once(SHA, npm=npm)

    def test_exact_ci_all_jobs_and_failed_only_retry_acceptance(self):
        self.assertEqual(self.qualify([ci_run()], ci_jobs())["id"], 42)
        old = ci_jobs()
        old[0]["conclusion"] = "failure"
        new = {**old[0], "run_attempt": 2, "conclusion": "success"}
        self.assertEqual(
            self.qualify([ci_run(attempt=2)], [*old, new])["run_attempt"], 2
        )

    def test_latest_run_and_each_latest_attempt_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "CI failed"):
            self.qualify([ci_run(), ci_run(43, conclusion="cancelled")], ci_jobs())
        for change in ("missing", "skipped", "failure", "duplicate", "invalid-attempt"):
            jobs = ci_jobs()
            if change == "missing":
                jobs.pop()
            elif change == "duplicate":
                jobs.append(copy.deepcopy(jobs[0]))
            elif change == "invalid-attempt":
                jobs[0]["run_attempt"] = 2
            else:
                jobs[0]["conclusion"] = change
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.qualify([ci_run()], jobs)
        self.assertIsNone(self.qualify([], []))
        self.assertIsNone(
            self.qualify([ci_run(status="in_progress", conclusion=None)], [])
        )

    def test_python_admission_with_absent_pending_or_failed_npm_and_aggregate(self):
        python_jobs = ci_jobs()
        for status, conclusion, state in [
            ("completed", "success", "absent"),
            ("in_progress", None, "pending"),
            ("completed", "failure", "failure"),
        ]:
            job = ci_run(status=status, conclusion=conclusion)
            jobs = python_jobs + [
                {
                    **python_jobs[0],
                    "name": name,
                    "status": "queued" if state == "pending" else "completed",
                    "conclusion": None if state == "pending" else state,
                }
                for name in PREP.NPM_CI_JOBS | {"Required checks"}
                if state != "absent"
            ]
            with self.subTest(state=state):
                self.assertEqual(self.qualify([job], jobs), job)
                if state == "pending":
                    self.assertIsNone(self.qualify([job], jobs, npm=True))
                else:
                    with self.assertRaises(ValueError):
                        self.qualify([job], jobs, npm=True)

    def test_ci_finishing_during_admission_rechecks_terminal_jobs(self):
        active = ci_run(status="in_progress", conclusion=None)
        finished = ci_run(conclusion="failure")
        first = ci_jobs()
        for name in ("New required admission check", *sorted(PREP.NPM_CI_JOBS)[:1]):
            jobs = [*first, {**first[0], "name": name, "conclusion": "failure"}]
            inventories = iter([first, jobs])

            def pages(path, key):
                return [active] if key == "workflow_runs" else next(inventories)

            with (
                self.subTest(name=name),
                patch.object(PREP.docs, "api_pages", side_effect=pages),
                patch.object(PREP.docs, "api", return_value=finished),
            ):
                if name in PREP.NPM_CI_JOBS:
                    self.assertEqual(PREP.ci_once(SHA), finished)
                else:
                    with self.assertRaisesRegex(ValueError, "did not succeed"):
                        PREP.ci_once(SHA)

    def test_full_npm_ci_requires_all_five_native_candidates_and_consumers(self):
        jobs = ci_jobs()
        jobs.extend(
            {**jobs[0], "name": name} for name in PREP.NPM_CI_JOBS | {"Required checks"}
        )
        self.assertEqual(self.qualify([ci_run()], jobs, npm=True)["id"], 42)
        for name in PREP.NPM_CI_JOBS:
            with (
                self.subTest(missing=name),
                self.assertRaisesRegex(ValueError, "missing"),
            ):
                self.qualify(
                    [ci_run()], [j for j in jobs if j["name"] != name], npm=True
                )

    def test_current_python_job_and_every_platform_shard_remain_mandatory(self):
        run = ci_run(attempt=2, status="in_progress", conclusion=None)
        old = ci_jobs()
        scheduled = {
            **old[0],
            "name": "Required checks",
            "status": "in_progress",
            "conclusion": None,
            "run_attempt": 2,
        }
        self.assertIsNone(self.qualify([run], old))
        self.assertEqual(
            self.qualify([run], [*old, scheduled], effective=[*old, scheduled]), run
        )
        for stale in ("queued", "completed"):
            new = {
                **old[0],
                "run_attempt": 2,
                "status": stale,
                "conclusion": None if stale == "queued" else "failure",
            }
            if stale == "queued":
                self.assertIsNone(self.qualify([run], [*old, new]))
            else:
                with self.assertRaises(ValueError):
                    self.qualify([run], [*old, new])
        for required in PREP.CI_JOBS:
            with self.subTest(required=required), self.assertRaises(ValueError):
                self.qualify([ci_run()], [j for j in old if j["name"] != required])
        unexpected = {
            **old[0],
            "name": "New required admission check",
            "conclusion": "failure",
        }
        with self.assertRaises(ValueError):
            self.qualify([ci_run()], [*old, unexpected])

    def test_preparation_absence_probes_only_selected_python_registry(self):
        with (
            patch.object(PREP, "absent_github"),
            patch.object(PREP, "absent_registry") as registry,
        ):
            PREP.unused(VERSION)
            registry.assert_called_once_with(
                f"https://pypi.org/pypi/review-sensei/{VERSION}/json"
            )
            registry.reset_mock()
            PREP.unused_github(VERSION)
            registry.assert_called_once_with(
                f"https://pypi.org/pypi/review-sensei-github/{VERSION}/json"
            )

    def test_wrong_run_identity_and_racing_ci_retry_are_rejected(self):
        for field, value in (
            ("head_sha", "b" * 40),
            ("event", "pull_request"),
            ("head_branch", "feature"),
            ("path", ".github/workflows/other.yml"),
            ("pull_requests", [{"number": 1}]),
        ):
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(ValueError, "exact main push"),
            ):
                self.qualify([{**ci_run(), field: value}], ci_jobs())
        with self.assertRaisesRegex(ValueError, "advanced"):
            self.qualify([ci_run()], ci_jobs(), ci_run(status="in_progress", attempt=2))

    def test_ci_wait_stops_on_main_advance_or_terminal_failure(self):
        with (
            patch.object(PREP, "remote_main", return_value="b" * 40),
            patch.object(PREP, "ci_once") as ci,
            self.assertRaisesRegex(ValueError, "main advanced"),
        ):
            PREP.wait_ci(ROOT, SHA, 1, None, None)
        ci.assert_not_called()
        with (
            patch.object(PREP, "remote_main", return_value=SHA),
            patch.object(PREP, "ci_once", side_effect=ValueError("CI failed")),
            self.assertRaisesRegex(ValueError, "CI failed"),
        ):
            PREP.wait_ci(ROOT, SHA, 1, None, None)

    def prepared_wait(
        self,
        receipt,
        *,
        verify_error=None,
        core_error=None,
        hosted_error=None,
        final_main=SHA,
        final_ci=True,
    ):
        with (
            patch.object(PREP, "remote_main", side_effect=[SHA, final_main]),
            patch.object(
                PREP, "ci_once", side_effect=[ci_run(), ci_run() if final_ci else None]
            ),
            patch.object(
                PREP,
                "git",
                side_effect=lambda root, *args: (
                    SHA if args == ("rev-parse", "FETCH_HEAD") else ""
                ),
            ),
            patch.object(
                PREP, "verify_commit", return_value=receipt, side_effect=verify_error
            ) as verifier,
            patch.object(PREP, "qualify_notes_origin"),
            patch.object(PREP, "unused", side_effect=core_error) as core,
            patch.object(PREP, "unused_github", side_effect=hosted_error) as hosted,
        ):
            self.wait_core, self.wait_hosted, self.wait_verifier = (
                core,
                hosted,
                verifier,
            )
            return PREP.wait_ci(ROOT, SHA, 1, VERSION, DATE)

    def handoff_receipt(self, **changes):
        return {
            "version": VERSION,
            "release_date": DATE,
            "base_sha": "b" * 40,
            "engine_tag": "v" + VERSION,
            "github_tag": "github-v" + HOSTED_NEXT,
            "github_version": HOSTED_NEXT,
            **changes,
        }

    def test_prepared_ci_handoff_checks_only_verified_selected_publications(self):
        for engine, hosted in ((True, True), (True, False), (False, True)):
            with self.subTest(engine=engine, hosted=hosted):
                receipt = self.handoff_receipt(
                    engine_tag="v" + VERSION if engine else "",
                    github_tag="github-v" + HOSTED_NEXT if hosted else "",
                )
                self.prepared_wait(receipt)
                self.assertEqual(
                    self.wait_core.call_args_list, [((VERSION,), {})] if engine else []
                )
                self.assertEqual(
                    self.wait_hosted.call_args_list,
                    [((HOSTED_NEXT,), {})] if hosted else [],
                )
                self.wait_verifier.assert_called_once()

    def test_prepared_ci_handoff_refuses_unverified_or_mismatched_intent_before_absence(
        self,
    ):
        for changes, error in (
            ({"version": "9.9.9"}, None),
            ({"release_date": "2020-01-01"}, None),
            ({"engine_tag": "", "github_tag": ""}, None),
            ({}, ValueError("invalid generated commit")),
        ):
            with (
                self.subTest(changes=changes, error=error),
                self.assertRaises(ValueError),
            ):
                try:
                    self.prepared_wait(
                        self.handoff_receipt(**changes), verify_error=error
                    )
                finally:
                    self.wait_core.assert_not_called()
                    self.wait_hosted.assert_not_called()

    def test_prepared_ci_handoff_preserves_selected_registry_refusals(self):
        for channel in ("engine", "hosted"):
            with (
                self.subTest(channel=channel),
                self.assertRaisesRegex(ValueError, "selected publication held"),
            ):
                self.prepared_wait(
                    self.handoff_receipt(),
                    core_error=ValueError("selected publication held")
                    if channel == "engine"
                    else None,
                    hosted_error=ValueError("selected publication held")
                    if channel == "hosted"
                    else None,
                )

    def test_prepared_ci_handoff_preserves_final_main_and_ci_fences(self):
        for kwargs in ({"final_main": "e" * 40}, {"final_ci": False}):
            with (
                self.subTest(kwargs=kwargs),
                self.assertRaisesRegex(ValueError, "advanced before signed-tag"),
            ):
                self.prepared_wait(self.handoff_receipt(engine_tag=""), **kwargs)
            self.wait_core.assert_not_called()
            self.wait_hosted.assert_called_once_with(HOSTED_NEXT)

    def test_initial_ci_wait_does_not_probe_any_package_version(self):
        with (
            patch.object(PREP, "remote_main", return_value=SHA),
            patch.object(PREP, "ci_once", return_value=ci_run()),
            patch.object(PREP, "unused") as core,
            patch.object(PREP, "unused_github") as hosted,
        ):
            PREP.wait_ci(ROOT, SHA, 1, None, None)
        core.assert_not_called()
        hosted.assert_not_called()

    def test_github_absence_requires_actual_404_not_auth_error(self):
        for status in (200, 401, 403, 404, 429, 500):
            response = subprocess.CompletedProcess(
                [], 0 if status == 200 else 1, f"HTTP/2.0 {status}\n\n{{}}", ""
            )
            with (
                self.subTest(status=status),
                patch.object(PREP.subprocess, "run", return_value=response),
            ):
                if status == 404:
                    PREP.absent_github("git/ref/tags/v" + VERSION)
                else:
                    with self.assertRaises(ValueError):
                        PREP.absent_github("git/ref/tags/v" + VERSION)

    def test_dispatch_context_does_not_allow_forks_tags_pushes_or_other_rerunners(self):
        env = {
            "GITHUB_REPOSITORY": PREP.docs.REPOSITORY,
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_ACTOR": "malsabbagh",
            "GITHUB_TRIGGERING_ACTOR": "malsabbagh",
        }
        with patch.dict(os.environ, env):
            PREP.workflow_context()
        for key, value in (
            ("GITHUB_REPOSITORY", "fork/repo"),
            ("GITHUB_REF", "refs/tags/v0.6.17"),
            ("GITHUB_EVENT_NAME", "push"),
            ("GITHUB_TRIGGERING_ACTOR", "other"),
        ):
            with (
                self.subTest(key=key),
                patch.dict(os.environ, {**env, key: value}),
                self.assertRaises(ValueError),
            ):
                PREP.workflow_context()

    def test_tag_guard_binds_signed_object_receipt_ci_and_main_ancestry(self):
        with (
            patch.object(PREP.docs, "tag_identity", return_value=("b" * 40, SHA)),
            patch.object(PREP, "git", side_effect=[SHA, "b" * 40]),
            patch.object(PREP, "verify_commit", return_value={"tag": "v" + VERSION}),
            patch.object(PREP.docs, "api", return_value={"status": "identical"}),
            patch.object(PREP, "ci_once", return_value=ci_run()),
            patch.dict(os.environ, {"GITHUB_SHA": SHA}),
        ):
            PREP.qualify_tag(ROOT, "v" + VERSION)
        with (
            patch.object(PREP.docs, "tag_identity", return_value=("b" * 40, SHA)),
            patch.object(PREP, "git", return_value="c" * 40),
            self.assertRaisesRegex(ValueError, "identities differ"),
        ):
            PREP.qualify_tag(ROOT, "v" + VERSION)

    def test_npm_waits_for_independent_candidate_after_the_tag_arrives(self):
        tag = "v" + VERSION
        identity = ("b" * 40, SHA)
        with (
            patch.dict(os.environ, {"GITHUB_SHA": SHA}),
            patch.object(PREP.docs, "tag_identity", return_value=identity),
            patch.object(PREP, "git", side_effect=[SHA, identity[0]]),
            patch.object(PREP, "verify_commit", return_value={"tag": tag}),
            patch.object(PREP.docs, "api", return_value={"status": "ahead"}),
            patch.object(PREP, "ci_once", side_effect=[None, ci_run()]) as ci,
            patch.object(PREP.time, "sleep") as sleep,
        ):
            PREP.qualify_tag(ROOT, tag, npm=True)
        sleep.assert_called_once()
        self.assertEqual(
            [call.kwargs for call in ci.call_args_list], [{"npm": True}, {"npm": True}]
        )


class PreparationWorkflowTests(unittest.TestCase):
    def test_branch_protection_keeps_full_python_and_npm_candidate_graph(self):
        import yaml

        jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
        aggregate = jobs["required-checks"]
        families = {
            "compatibility",
            "coverage-shard",
            "quality",
            "static-quality",
            "schemas",
            "package",
            "package-build",
            "package-verify",
            "workers-qualification",
            "workers",
            "codeql",
            "npm",
            "linux-standalone",
            "intel-standalone",
            "native-candidate",
            "candidate-npm",
            "candidate-consumer",
        }
        self.assertEqual(set(jobs), families | {"required-checks"})
        self.assertEqual(set(aggregate["needs"]), families)
        for family in families:
            self.assertIn("needs." + family + ".result", aggregate["steps"][0]["run"])

    def test_rendered_python_jobs_match_release_admission(self):
        import yaml

        jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
        expr = re.compile(r"\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}")
        rendered: set[str] = set()
        for job_id in (
            "compatibility",
            "coverage-shard",
            "quality",
            "static-quality",
            "schemas",
            "package-build",
            "package-verify",
            "package",
            "workers-qualification",
            "workers",
            "codeql",
        ):
            job = jobs[job_id]
            matrix = (job.get("strategy") or {}).get("matrix") or {}
            axes = {
                key: value
                for key, value in matrix.items()
                if key not in {"include", "exclude"}
            }
            if axes:
                combos: list[dict[str, object]] = [{}]
                for key, values in axes.items():
                    combos = [
                        {**combo, key: value} for combo in combos for value in values
                    ]
            elif matrix.get("include"):
                combos = [dict(item) for item in matrix["include"]]
            else:
                combos = [{}]
            for combo in combos:
                name = expr.sub(
                    lambda match, combo=combo: str(combo[match.group(1)]),
                    job["name"],
                )
                self.assertNotRegex(name, r"\$\{\{")
                rendered.add(name)
        self.assertEqual(rendered, PREP.CI_JOBS)

    def test_preparation_is_manual_owner_main_and_uses_only_existing_narrow_token(self):
        text = (ROOT / ".github/workflows/prepare-release.yml").read_text()
        self.assertIn("workflow_dispatch:", text)
        self.assertNotIn("  push:", text)
        self.assertNotIn("workflow_run:", text)
        self.assertIn("github.triggering_actor == 'malsabbagh'", text)
        self.assertIn("github.ref == 'refs/heads/main'", text)
        self.assertIn("environment: release-docs-main", text)
        self.assertIn("needs: qualify-base", text)
        self.assertIn("needs: prepare", text)
        self.assertIn("group: release-docs-main", text)
        self.assertNotRegex(
            text, re.compile(r"^\s+contents:\s+write\s*$", re.MULTILINE)
        )
        self.assertIn("permission-contents: write", text)
        for forbidden in (
            "permission-workflows",
            "permission-administration",
            "git tag",
            "npm publish",
            "gh release",
        ):
            self.assertNotIn(forbidden, text)
        for key in (
            "RELEASE_VERSION",
            "GITHUB_VERSION",
            "RELEASE_DATE",
            "SOURCE_SHA",
            "PREPARED_SHA",
        ):
            self.assertIn(f'"${key}"', text)

    def test_all_release_build_lanes_depend_on_prepared_source_gate(self):
        text = (ROOT / ".github/workflows/release.yml").read_text()
        for job in ("docs-build", "build"):
            body = re.split(
                r"\n  [a-z][a-z0-9-]*:\n", text.split(f"  {job}:\n", 1)[1], maxsplit=1
            )[0]
            self.assertIn("needs: qualify-source", body)
        self.assertIn("release_channels.py qualify --channel python", text)
        npm = (ROOT / ".github/workflows/publish-npm.yml").read_text()
        self.assertIn("release_channels.py qualify --channel npm", npm)
        self.assertIn(
            "needs: qualify-source",
            npm.split("  native-build:\n", 1)[1].split("  assemble-npm:\n", 1)[0],
        )
        self.assertNotIn("ref: ${{ github.ref }}", text)
        self.assertGreaterEqual(text.count("ref: ${{ github.sha }}"), 6)
