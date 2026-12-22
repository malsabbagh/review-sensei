"""Compare ordinary scripted findings with Git's actual quoted filename output."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]


def patch_between(before, after, *, executable_after=()):
    """Use bare object trees so even non-UTF-8 names are portable test inputs."""
    from tests.qualification.check_v6_reassessment_capture_qa import Blocked

    with tempfile.TemporaryDirectory() as directory:

        def git(*args, data=None):
            try:
                return subprocess.run(
                    ["git", "-c", "core.quotePath=true", *args],
                    input=data,
                    cwd=directory,
                    capture_output=True,
                    check=True,
                ).stdout
            except (OSError, subprocess.SubprocessError) as exc:
                raise Blocked("unable to prepare the Git path fixture") from exc

        git("init", "--bare", "--quiet")

        def tree(files, executable=()):
            entries = []
            for name, body in files.items():
                oid = git("hash-object", "-w", "--stdin", data=body).strip()
                mode = b"100755" if name in executable else b"100644"
                entries.append(mode + b" blob " + oid + b"\t" + name + b"\0")
            return git("mktree", "-z", data=b"".join(entries)).strip().decode("ascii")

        return git(
            "diff",
            "--no-renames",
            "--no-textconv",
            "--no-ext-diff",
            tree(before),
            tree(after, executable_after),
        ).decode("utf-8")


def selected(prompt, paths):
    from tests.qualification.check_v6_reassessment_capture_qa import send

    event, reply, _ = send(
        "Ordinary changed files:\n" + prompt,
        {
            "findings": [
                {"path": name, "body": "Compare Git's own membership."}
                for name in paths
            ]
        },
    )
    if event["kind"] != "infer_review":
        raise AssertionError("not an ordinary review")
    return [row["path"] for row in reply["comments"]]


class OrdinaryGitFixturePaths(unittest.TestCase):
    def test_keep_utf8_name_without_selecting_unsupported_octets(self):
        ok = "café.txt"
        legacy = b"caf\xe9.txt"
        legacy_surrogate = legacy.decode("utf-8", "surrogateescape")
        raw = patch_between(
            {ok.encode(): b"keep this real name\n", legacy: b"old register\n"}, {}
        )
        self.assertIn(r"\351", raw)
        self.assertIn(r"\303\251", raw)
        self.assertEqual(selected(raw, [ok, legacy_surrogate, "caf?.txt"]), [ok])

    def test_changed_and_deleted_example_lines_do_not_name_files(self):
        lines = b"diff --git a/example.py b/example.py\n--- a/example.py\n+++ b/example.py\n"
        raw = patch_between(
            {b"guide.txt": b"before\n", b"old-guide.txt": lines}, {b"guide.txt": lines}
        )
        self.assertIn("+diff --git a/example.py b/example.py", raw)
        self.assertIn("-diff --git a/example.py b/example.py", raw)
        self.assertNotIn("\ndiff --git a/example.py b/example.py\n", raw)
        self.assertEqual(
            set(selected(raw, ["example.py", "guide.txt", "old-guide.txt"])),
            {"guide.txt", "old-guide.txt"},
        )

    def test_mode_only_section_and_header_shaped_hunk_content(self):
        raw = patch_between(
            {
                b"mode.sh": b"echo ok\n",
                b"notes": b"-- context\n-- a/decoy\n",
                b"old": b"gone\n",
            },
            {b"mode.sh": b"echo ok\n", b"notes": b"-- context\n++ b/decoy\n"},
            executable_after={b"mode.sh"},
        )
        self.assertIn("old mode 100644\nnew mode 100755\n", raw)
        self.assertIn("\n -- context\n--- a/decoy\n+++ b/decoy\n", raw)
        self.assertIn("--- a/old\n+++ /dev/null\n", raw)
        headerless = "\n".join(
            line for line in raw.split("\n") if not line.startswith("diff --git ")
        )
        for diff in (raw, headerless):
            self.assertEqual(
                selected(diff, ["mode.sh", "notes", "decoy", "old"]), ["notes", "old"]
            )


class OrdinaryGitQualificationStatus(unittest.TestCase):
    def test_git_unavailable_during_binding_or_fixture_is_blocked(self):
        from tests.qualification import check_v6_reassessment_capture_qa as capture

        for error in (
            FileNotFoundError("git"),
            subprocess.CalledProcessError(1, ["git"]),
        ):
            with (
                self.subTest(phase="bind", error=error),
                patch.object(capture, "bind", side_effect=error),
            ):
                self.assertEqual(
                    qualification("source", "core", "hosted")[0], "blocked"
                )
            with (
                self.subTest(phase="fixture", error=error),
                patch.object(capture, "bind"),
                patch.object(subprocess, "run", side_effect=error),
            ):
                self.assertEqual(
                    qualification("source", "core", "hosted")[0], "blocked"
                )

    def test_wrong_membership_after_fixture_setup_is_failed(self):
        from tests.qualification import check_v6_reassessment_capture_qa as capture

        with (
            patch.object(capture, "bind"),
            patch.object(
                capture,
                "send",
                return_value=({"kind": "infer_review"}, {"comments": []}, ""),
            ),
        ):
            self.assertEqual(qualification("source", "core", "hosted")[0], "failed")


def qualification(source, core, hosted):
    from tests.qualification.check_v6_reassessment_capture_qa import Blocked, bind

    try:
        bind(source, core, hosted)
    except (Blocked, OSError, ValueError, subprocess.SubprocessError) as exc:
        return "blocked", {"reason": str(exc)}
    case = OrdinaryGitFixturePaths()
    for check, reason in (
        (
            case.test_changed_and_deleted_example_lines_do_not_name_files,
            "ordinary diff examples did not retain their actual file membership",
        ),
        (
            case.test_keep_utf8_name_without_selecting_unsupported_octets,
            "ordinary Git fixture selected an unsupported non-UTF-8 spelling",
        ),
        (
            case.test_mode_only_section_and_header_shaped_hunk_content,
            "mode-only or hunk content changed the selected paths",
        ),
    ):
        try:
            check()
        except Blocked as exc:
            return "blocked", {"reason": str(exc)}
        except AssertionError:
            return "failed", {"reason": reason}
    return "passed", {"literal_utf8_and_document_membership": True}


if __name__ == "__main__" and len(sys.argv) == 4 and len(sys.argv[1]) == 40:
    sys.path.insert(0, str(ROOT))
    sys.dont_write_bytecode = True
    status, observed = qualification(*sys.argv[1:])
    print(
        json.dumps(
            {"version": 1, "status": status, "observed": observed, "effects": []}
        )
    )
elif __name__ == "__main__":
    unittest.main()
