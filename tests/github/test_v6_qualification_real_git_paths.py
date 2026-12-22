"""Regression tests for real Git path transport in the v6 qualification harness."""

import base64
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.qualification.v6_qualification_transport import (
    _changed_files,
    _git,
    _git_reader,
)

RENAME_OLD = "docs/répertoire/ancien-é.py"
RENAME_NEW = "docs/répertoire/nouveau-é.py"
DELETED = "docs/répertoire/supprimé-é.py"
BRACKET = "pkg/part[1].py"
SIBLING = "pkg/part1.py"
PLAIN = "src/plain.py"

RENAME_OLD_TEXT = (
    "title = 'rename-old'\n"
    + "".join(f"stable_{index} = {index}\n" for index in range(1, 9))
    + "footer = 'rename-old'\n"
)
RENAME_NEW_TEXT = RENAME_OLD_TEXT.replace("rename-old", "rename-new", 1)
DELETED_TEXT = "delete_me = 'gone'\n"


def _separated(prefix):
    return (
        f"{prefix} = 'before-first'\n"
        + "".join(f"middle_{index} = {index}\n" for index in range(1, 9))
        + f"{prefix}_tail = 'before-last'\n"
    )


BRACKET_BASE = _separated("target")
BRACKET_HEAD = BRACKET_BASE.replace("before-first", "after-first").replace(
    "before-last", "after-last"
)
PLAIN_BASE = _separated("plain")
PLAIN_HEAD = PLAIN_BASE.replace("before-first", "after-first").replace(
    "before-last", "after-last"
)
SIBLING_BASE = "sibling = 'before'\n"
SIBLING_HEAD = "sibling = 'after'\n"


def _write(repo, name, text):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


def _commit(repo, message):
    _git(repo, "add", "-A")
    _git(
        repo,
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=f@example.invalid",
        "-c",
        "core.hooksPath=/dev/null",
        "commit",
        "-qm",
        message,
    )
    return _git(repo, "rev-parse", "HEAD").decode().strip()


class V6QualificationRealGitPaths(unittest.TestCase):
    def setUp(self):
        self.repo = Path(self.enterContext(tempfile.TemporaryDirectory()))
        _git(self.repo, "init", "-q")
        for name, text in {
            RENAME_OLD: RENAME_OLD_TEXT,
            DELETED: DELETED_TEXT,
            BRACKET: BRACKET_BASE,
            SIBLING: SIBLING_BASE,
            PLAIN: PLAIN_BASE,
        }.items():
            _write(self.repo, name, text)
        self.base = _commit(self.repo, "base")
        (self.repo / RENAME_OLD).unlink()
        _write(self.repo, RENAME_NEW, RENAME_NEW_TEXT)
        (self.repo / DELETED).unlink()
        _write(self.repo, BRACKET, BRACKET_HEAD)
        _write(self.repo, SIBLING, SIBLING_HEAD)
        _write(self.repo, PLAIN, PLAIN_HEAD)
        self.head = _commit(self.repo, "head")

    def _files(self):
        return _changed_files(self.repo, self.base, self.head)

    def _read(self, call):
        def original(unhandled):
            raise AssertionError(f"unexpected non-Git read: {unhandled}")

        return _git_reader(self.repo, original)(call)

    def _tree(self, sha):
        status, headers, body = self._read({"path": f"/git/trees/{sha}", "headers": {}})
        self.assertEqual((status, headers), (200, {}))
        return {entry["path"]: entry for entry in body["tree"]}

    def test_compare_metadata_keeps_utf8_rename_destination(self):
        renamed = [item for item in self._files() if item["status"] == "renamed"]
        self.assertEqual([item["filename"] for item in renamed], [RENAME_NEW])

    def test_compare_metadata_keeps_utf8_rename_source(self):
        renamed = [item for item in self._files() if item["status"] == "renamed"]
        self.assertEqual(
            [item.get("previous_filename") for item in renamed], [RENAME_OLD]
        )

    def test_compare_metadata_keeps_utf8_deletion(self):
        removed = [item for item in self._files() if item["status"] == "removed"]
        self.assertEqual([item["filename"] for item in removed], [DELETED])

    def test_compare_patch_for_edited_rename_keeps_both_sides(self):
        renamed = next(item for item in self._files() if item["status"] == "renamed")
        self.assertIn("title = 'rename-old'", renamed["patch"])
        self.assertIn("title = 'rename-new'", renamed["patch"])

    def test_compare_patch_is_scoped_to_literal_pathspec_sibling(self):
        files = {item["filename"]: item for item in self._files()}
        target, sibling = files[BRACKET], files[SIBLING]
        self.assertIn("target = 'after-first'", target["patch"])
        self.assertIn("target_tail = 'after-last'", target["patch"])
        self.assertNotIn("sibling = 'after'", target["patch"])
        self.assertIn("sibling = 'after'", sibling["patch"])
        self.assertNotIn("target = 'after-first'", sibling["patch"])

    def test_recursive_tree_keeps_utf8_paths_and_hides_deleted_paths(self):
        head_paths = self._tree(self.head)
        self.assertIn(RENAME_NEW, head_paths)
        self.assertNotIn(RENAME_OLD, head_paths)
        self.assertNotIn(DELETED, head_paths)
        base_paths = self._tree(self.base)
        self.assertIn(RENAME_OLD, base_paths)
        self.assertIn(DELETED, base_paths)
        self.assertNotIn(RENAME_NEW, base_paths)

    def test_compare_patch_keeps_separated_hunks(self):
        plain = {item["filename"]: item for item in self._files()}[PLAIN]
        patch = plain["patch"]
        hunks = [line for line in patch.splitlines() if line.startswith("@@ ")]
        self.assertEqual(len(hunks), 2)
        self.assertIn("plain = 'after-first'", patch)
        self.assertIn("plain_tail = 'after-last'", patch)

    def test_committed_tree_blob_and_diff_ignore_uncommitted_files(self):
        blob = _git(self.repo, "rev-parse", f"{self.head}:{PLAIN}").decode().strip()
        committed = (self.repo / PLAIN).read_bytes()
        (self.repo / PLAIN).write_bytes(b"plain = 'dirty'\n")
        _write(self.repo, "untracked/only.py", "untracked = True\n")
        head_paths = self._tree(self.head)
        self.assertIn(PLAIN, head_paths)
        self.assertNotIn("untracked/only.py", head_paths)
        status, _, body = self._read({"path": f"/git/blobs/{blob}", "headers": {}})
        self.assertEqual(status, 200)
        self.assertEqual(base64.b64decode(body["content"]), committed)
        files = {item["filename"]: item for item in self._files()}
        self.assertNotIn("untracked/only.py", files)
        self.assertIn("plain = 'after-first'", files[PLAIN]["patch"])


class V6QualificationChangedFilesValidation(unittest.TestCase):
    def _reject(self, output, message):
        with (
            patch(
                "tests.qualification.v6_qualification_transport._git",
                return_value=output,
            ),
            self.assertRaisesRegex(ValueError, message),
        ):
            _changed_files(Path("repo"), "a" * 40, "b" * 40)

    def test_truncated_name_status_record_is_rejected(self):
        for output in (b"M", b"M\0", b"R100\0old.py", b"R100\0old.py\0"):
            with self.subTest(output=output):
                self._reject(output, "truncated name-status record")

    def test_unsupported_name_status_is_rejected(self):
        for output in (b"T\0file.py\0", b"C75\0old.py\0new.py\0"):
            with self.subTest(output=output):
                self._reject(output, "unsupported status")

    def test_non_utf8_name_status_path_is_rejected(self):
        self._reject(b"M\0\xff.py\0", "non-UTF8 path")


if __name__ == "__main__":
    unittest.main()
