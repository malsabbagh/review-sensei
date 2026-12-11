"""Exact native inventory through the real offline plan CLI."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from review_sensei.cli import main
from review_sensei.schemas import validate_public_document
from review_sensei.validation import DEFAULT_REVIEW_LIMITS

FIXTURES = Path(__file__).parent / "fixtures"
ORIGINAL = FIXTURES / "diff-inventory" / "ordinary-text.json"
GOLDEN = FIXTURES / "schemas" / "golden" / "diff-inventory.json"
ONE = """\
diff --git a/notes.txt b/notes.txt
--- a/notes.txt
+++ b/notes.txt
@@ -1 +1 @@
-red
+green
"""


class PlanDiffInventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        workspace = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(workspace)
        self.diff = self.root / "candidate.patch"
        source = json.loads(ORIGINAL.read_text(encoding="utf-8"))["diff_utf8"]
        self.diff.write_bytes(source.encode("utf-8"))
        self.config = self.root / "approved.yml"
        self.config.write_bytes(b"schema: 1\n")
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.enterContext(patch("socket.socket.connect", side_effect=AssertionError))
        self.enterContext(patch("socket.getaddrinfo", side_effect=AssertionError))
        registry_probe = patch(
            "review_sensei.cli.default_registry", side_effect=AssertionError
        )
        registry_probe.start()
        self.stop_registry_probe = registry_probe.stop
        self.addCleanup(self.stop_registry_probe)

    def run_cli(self, *args: str) -> tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = main(list(args))
        return rc, stdout.getvalue(), stderr.getvalue()

    def plan(self, *, inventory: bool = True) -> tuple[int, str, str]:
        args = ["plan", "--diff", str(self.diff), "--json"]
        if inventory:
            args.append("--diff-inventory-only")
        return self.run_cli(*args)

    def test_opt_in_returns_only_original_hunks_without_provider_or_ledger_settings(
        self,
    ) -> None:
        with (
            patch.dict(
                os.environ,
                {
                    "REVIEWSENSEI_PROVIDER_MODE": "invalid",
                    "REVIEWSENSEI_SESSION_LEDGER": "/fixture-unavailable",
                },
            ),
            patch("review_sensei.diagnostics.build_plan", side_effect=AssertionError),
        ):
            rc, out, err = self.plan()
        self.assertEqual((rc, err), (0, ""))
        inventory = json.loads(out)
        validate_public_document(inventory, "diff-inventory")
        self.assertEqual(inventory, json.loads(GOLDEN.read_text(encoding="utf-8")))
        self.assertEqual(
            inventory["diff_sha256"], hashlib.sha256(self.diff.read_bytes()).hexdigest()
        )
        self.assertNotIn("kept line", out)
        rc, plain, err = self.plan(inventory=False)
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(
            json.loads(plain)["diff"],
            {"supplied": True, "status": "ready", "files": 5, "changed_lines": 5},
        )

    def test_inventory_hashes_raw_bytes_not_newline_or_line_separator_normalization(
        self,
    ) -> None:
        before = json.loads(self.plan()[1])
        raw = self.diff.read_bytes()
        changed = raw.replace(b"separator\r\n", b"separator\n")
        self.assertNotEqual(raw, changed)
        self.diff.write_bytes(changed)
        rc, out, err = self.plan()
        self.assertEqual((rc, err), (0, ""))
        after = json.loads(out)
        self.assertEqual(before["hunks"], after["hunks"])
        self.assertNotEqual(before["diff_sha256"], after["diff_sha256"])
        self.assertEqual(after["diff_sha256"], hashlib.sha256(changed).hexdigest())

    def test_inventory_matches_native_fixture_review_path_and_hunk_identity(
        self,
    ) -> None:
        planned = json.loads(self.plan()[1])
        fixture = self.root / "response.json"
        fixture.write_bytes(b'{"summary":"Synthetic review","comments":[]}\n')
        # Restore the registry for the fixture backend only; network stays disabled.
        self.stop_registry_probe()
        rc, out, err = self.run_cli(
            "--diff",
            str(self.diff),
            "--config",
            str(self.config),
            "--provider",
            "fixture",
            "--model",
            "fixture-v1",
            "--fixture-response",
            str(fixture),
            "--format",
            "json",
            "--exit-semantics",
            "review",
            "--no-learning-proposals",
        )
        self.assertEqual((rc, err), (0, ""))
        coverage = json.loads(out)["coverage"]
        self.assertTrue(coverage["fully_reviewed"])
        self.assertEqual(planned["paths"], coverage["enumerated_paths"])
        self.assertEqual(
            planned["hunks"],
            [{"index": row["index"], "path": row["path"]} for row in coverage["hunks"]],
        )

    def test_ambiguous_or_opaque_diff_never_returns_a_partial_inventory(self) -> None:
        for problem, diff, diagnostic in (
            (
                "binary",
                "diff --git a/blob.bin b/blob.bin\n"
                "Binary files a/blob.bin and b/blob.bin differ\n",
                "binary",
            ),
            (
                "rename",
                "diff --git a/old.txt b/new.txt\n"
                "similarity index 100%\nrename from old.txt\nrename to new.txt\n",
                "rename or copy",
            ),
            (
                "metadata-only",
                "diff --git a/tool b/tool\nold mode 100644\nnew mode 100755\n",
                "text hunks",
            ),
            (
                "mixed mode plus text",
                ONE.replace(
                    "--- a/notes.txt",
                    "old mode 100644\nnew mode 100755\n--- a/notes.txt",
                ),
                "mode changes",
            ),
            (
                "symlink",
                ONE.replace(
                    "--- a/notes.txt", "index 1111111..2222222 120000\n--- a/notes.txt"
                ),
                "regular files",
            ),
            ("duplicate", ONE + ONE, "unique file records"),
            ("truncated", ONE.removesuffix("+green\n"), "diff"),
        ):
            with self.subTest(problem=problem):
                # A supported sibling must not turn an unreadable diff into
                # an apparently complete inventory.
                self.diff.write_bytes(
                    diff.encode()
                    if problem == "duplicate"
                    else (ONE.replace("notes.txt", "other.txt") + diff).encode()
                )
                rc, out, err = self.plan()
                self.assertEqual((rc, out), (2, ""))
                self.assertIn(diagnostic, err)

    def test_opt_in_requires_diff_and_json_and_is_bounded_before_writing(self) -> None:
        for args in (["--json"], ["--diff", str(self.diff)]):
            with self.subTest(args=args):
                rc, out, err = self.run_cli("plan", "--diff-inventory-only", *args)
                self.assertEqual((rc, out), (2, ""))
                self.assertIn("requires --diff and --json", err)

        for extra in (
            ["--config", str(self.config)],
            ["--provider", "fixture"],
            ["--session-ledger", str(self.root / "ledger")],
            ["--head-sha", "a" * 40],
        ):
            with self.subTest(extra=extra):
                rc, out, err = self.run_cli(
                    "plan",
                    "--diff-inventory-only",
                    "--diff",
                    str(self.diff),
                    "--json",
                    *extra,
                )
                self.assertEqual((rc, out), (2, ""))
                self.assertIn("accepts only --diff and --json", err)

        published = self.plan(inventory=False)
        small = replace(DEFAULT_REVIEW_LIMITS, max_result_bytes=1)
        with patch("review_sensei.cli.DEFAULT_REVIEW_LIMITS", small):
            rc, out, err = self.plan()
            self.assertEqual((rc, out), (2, ""))
            self.assertIn("exceeds the result size limit", err)
            self.assertEqual(self.plan(inventory=False), published)

    def test_inventory_refuses_invalid_utf8_or_more_than_one_mebibyte(self) -> None:
        for raw in (self.diff.read_bytes() + b"\xff", b"x" * (1048576 + 1)):
            self.diff.write_bytes(raw)
            rc, out, err = self.plan()
            self.assertEqual((rc, out), (2, ""))
            self.assertIn("diff", err)
