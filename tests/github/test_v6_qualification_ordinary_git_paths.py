"""Compare ordinary scripted findings with Git's actual quoted filename output."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def patch_between(before, after):
    """Use bare object trees so even non-UTF-8 names are portable test inputs."""
    with tempfile.TemporaryDirectory() as directory:

        def git(*args, data=None):
            return subprocess.run(
                ["git", "-c", "core.quotePath=true", *args],
                input=data,
                cwd=directory,
                capture_output=True,
                check=True,
            ).stdout

        git("init", "--bare", "--quiet")

        def tree(files):
            entries = []
            for name, body in files.items():
                oid = git("hash-object", "-w", "--stdin", data=body).strip()
                entries.append(b"100644 blob " + oid + b"\t" + name + b"\0")
            return git("mktree", "-z", data=b"".join(entries)).strip().decode("ascii")

        return git(
            "diff",
            "--no-renames",
            "--no-textconv",
            "--no-ext-diff",
            tree(before),
            tree(after),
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


def qualification(source, core, hosted):
    from tests.qualification.check_v6_reassessment_capture_qa import Blocked, bind

    try:
        bind(source, core, hosted)
    except (Blocked, OSError, ValueError) as exc:
        return "blocked", {"reason": str(exc)}
    case = OrdinaryGitFixturePaths()
    try:
        case.test_changed_and_deleted_example_lines_do_not_name_files()
    except AssertionError:
        return "failed", {
            "reason": "ordinary diff examples did not retain their actual file membership"
        }
    try:
        case.test_keep_utf8_name_without_selecting_unsupported_octets()
    except AssertionError:
        return "failed", {
            "reason": "ordinary Git fixture selected an unsupported non-UTF-8 spelling"
        }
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
