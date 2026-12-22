"""Fast controls for the opt-in installed oracle. Actual wheel runs are separately pinned."""

import copy
import io
import tempfile
import unittest
from contextlib import chdir, redirect_stderr
from pathlib import Path
from unittest.mock import patch

from tests.qualification import qualify_v6_installed_reassessment_edges as edges
from tests.qualification.qualify_v6_installed_candidate import main


class NativeEdgeObservationControls(unittest.TestCase):
    def setUp(self):
        self.left = "--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@ context may differ\n old\n-before\n+after\n@@ -19 +19 @@ z\n-old19\n+new19"
        self.deleted = "@@ -1,2 +0,0 @@\n-first\n-retired"
        self.expected = {
            "f": edges._hunks(self.left),
            "gone": edges._hunks(self.deleted),
        }
        self.packet = {
            "base_sha": "a",
            "head_sha": "b",
            "literal_patches": {"f": self.left, "gone": self.deleted},
        }

    def test_complete_current_inputs_only(self):
        def verify(p):
            return edges._verify_native_hunks(
                p, "literal_patches", "a", "b", self.expected
            )

        verify(self.packet)
        cases = [
            ("wrong subject", dict(self.packet, head_sha="old")),
            (
                "single schema presented as a group",
                {
                    "base_sha": "a",
                    "head_sha": "b",
                    "current_file_diffs": self.packet["literal_patches"],
                },
            ),
            ("missing deletion", dict(self.packet, literal_patches={"f": self.left})),
            (
                "hunk with changed coordinate",
                dict(
                    self.packet,
                    literal_patches={
                        "f": self.left.replace("+19 @@", "+18 @@"),
                        "gone": self.deleted,
                    },
                ),
            ),
            (
                "prefix only",
                dict(
                    self.packet,
                    literal_patches={
                        "f": self.left.partition("@@ -19")[0],
                        "gone": self.deleted,
                    },
                ),
            ),
            (
                "deleted line omitted",
                dict(
                    self.packet,
                    literal_patches={
                        "f": self.left,
                        "gone": self.deleted.partition("\n-retired")[0],
                    },
                ),
            ),
        ]
        for name, packet in cases:
            with self.subTest(name=name), self.assertRaises(ValueError):
                verify(packet)

    def test_inert_replay_evidence_is_not_an_empty_event_list(self):
        base = {
            "pid": 7,
            "pr": {
                "head_sha": "b",
                "review_threads": [{"id": 4, "isResolved": True}],
                "reactions": [],
                "check_runs": [],
                "reaction_log": [],
                "_next_id": 20,
            },
        }
        correct = {
            "pid": 8,
            "rc": 0,
            "outcome": {"model_calls_started": 0},
            "events": [
                {
                    "kind": "other",
                    "method": "POST",
                    "status": 201,
                    "path": "/repos/octo/repo/issues/comments/12/reactions",
                },
                {
                    "kind": "other",
                    "method": "DELETE",
                    "status": 204,
                    "path": "/repos/octo/repo/issues/comments/12/reactions/20",
                },
            ],
            "pr": dict(
                base["pr"],
                _next_id=21,
                reaction_log=[["POST", "issues", 12, 20], ["DELETE", "issues", 12, 20]],
            ),
        }
        edges._verify_replay(base, correct, 12)
        for role in (
            "model",
            "durable",
            "other reaction",
            "id hole",
            "drop physical events",
            "previous process",
        ):
            bad = copy.deepcopy(correct)
            if role == "model":
                bad["outcome"]["model_calls_started"] = 1
            elif role == "durable":
                bad["pr"]["check_runs"].append({"id": 1})
            elif role == "other reaction":
                bad["pr"]["reaction_log"][1][-1] = 21
            elif role == "id hole":
                bad["pr"]["_next_id"] = 23
            elif role == "drop physical events":
                bad["events"] = []
            else:
                bad["pid"] = 7
            with self.subTest(role=role), self.assertRaises(ValueError):
                edges._verify_replay(base, bad, 12)

    def test_exports_resolve_relative_paths_from_the_caller(self):
        with tempfile.TemporaryDirectory() as tmp, chdir(tmp):
            case = edges.InstalledHumanFinding()
            case.repo = Path.cwd() / "consumer"
            case.repo.mkdir()
            case.git("init", "-q", "-b", "main")
            case.git("commit", "--allow-empty", "-qm", "Exported fixture")
            case.first = case.git("rev-parse", "HEAD")
            destination = Path("proof files")
            destination.mkdir()
            for name in ("repo", "rule-repo"):
                with self.subTest(name=name):
                    export = destination / name
                    edges._export_fixture(case, export)
                    self.assertEqual(edges._git(export, "remote"), b"")
                    self.assertEqual(
                        edges._git(export, "rev-parse", "HEAD").decode().strip(),
                        case.first,
                    )
                    self.assertFalse((case.repo / export).exists())
                    self.assertFalse((export / ".git/logs/HEAD").exists())

    def test_selector_is_opt_in_and_new_directory_is_exclusive(self):
        args = [
            "--source",
            "a" * 40,
            "--core-sha256",
            "b" * 64,
            "--hosted-sha256",
            "c" * 64,
        ]
        for rest in (
            ["--check-contract", "ledger", "--edge-proof-dir", "unused"],
            ["--check-contract", "release-0.9.1", "--reassessment-edges-only"],
            [
                "--check-contract",
                "ledger",
                "--reassessment-edges-only",
                "--workflow-verdict-only",
            ],
        ):
            with (
                self.subTest(rest=rest),
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit),
            ):
                main([*args, *rest])
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(edges, "bind"),
            patch.object(edges, "_qualification_artifacts", return_value={}),
        ):
            existing = Path(d)
            keep = existing / "do-not-touch"
            keep.write_text("owner")
            with self.assertRaisesRegex(edges.Blocked, "new writable directory"):
                edges.qualify("a" * 40, {}, existing)
            self.assertEqual(keep.read_text(), "owner")
