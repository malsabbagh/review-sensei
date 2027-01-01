"""Check ordinary fixture finding selection against names emitted by real Git.

Run from the public candidate with the pinned QA Python and source, core wheel
and hosted wheel digests. Uses Git objects, not OS-dependent worktree names.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class Blocked(Exception):
    """Required inputs or the independent Git fixture are unavailable."""


def changed_paths(directory):
    """Render the real ordinary patch, including Git's own quoting/delimiters."""

    def git(*args, data=None):
        return subprocess.run(
            ["git", "-c", "core.quotePath=true", "-c", "color.ui=false", *args],
            check=True,
            cwd=directory,
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout

    git("init", "--bare", "--quiet")

    def tree(files):
        rows = []
        for path, contents in files.items():
            oid = git("hash-object", "-w", "--stdin", data=contents.encode()).strip()
            rows.append(b"100644 blob " + oid + b"\t" + path.encode() + b"\0")
        return git("mktree", "-z", data=b"".join(rows)).decode("ascii").strip()

    old_name, new_name = "old retail prices.txt", "monthly retail prices.txt"
    deleted = "superseded bill rate.txt"
    trailing = "rate with space.txt "
    quoted = 'actual "day".txt'
    tab = "staff\tlist.txt"
    unicode_name = "reçu.txt"
    other = "ordinary.txt"
    base = {
        old_name: "the distinct genuine rename payload\n",
        deleted: "only this file had the retired invoice rate\n",
        trailing: "the previous overtime rate\n",
        quoted: "the old promised date\n",
        unicode_name: "discontinued register\n",
        other: "unchanged anchor\n",
    }
    head = {
        new_name: base[old_name] + "effective today\n",
        trailing: "the updated overtime rate\n",
        quoted: "the updated promised date\n",
        tab: "a new register of staff\n",
        other: base[other],
    }
    patch = git(
        "diff", "--no-ext-diff", "--no-textconv", "-M", tree(base), tree(head)
    ).decode()
    expected = {new_name, deleted, trailing, quoted, tab, unicode_name}
    decoys = {old_name, other, trailing.rstrip(" "), deleted + "\t", "ghost.txt"}
    return patch, expected, decoys


def run(source, core, hosted):
    sys.path.insert(0, str(ROOT))
    from tests.qualification.check_v6_reassessment_capture_qa import (
        Blocked as BindingUnavailable,
    )
    from tests.qualification.check_v6_reassessment_capture_qa import bind, send

    try:
        bind(source, core, hosted)
        with tempfile.TemporaryDirectory(
            prefix="review-qualification-names-"
        ) as directory:
            patch, expected, decoys = changed_paths(directory)
    except BindingUnavailable as exc:
        raise Blocked(str(exc)) from exc
    except subprocess.CalledProcessError as exc:
        raise Blocked("unable to prepare the independent Git object fixture") from exc
    findings = [
        {"path": p, "body": "Synthetic path membership."}
        for p in sorted(expected | decoys)
    ]
    event, result, _ = send(
        "Review the following change.\n" + patch, {"findings": findings}
    )
    comments = result.get("comments", [])
    names = [item.get("path") for item in comments]
    if (
        event.get("kind") != "infer_review"
        or set(names) != expected
        or len(names) != len(expected)
    ):
        raise ValueError("ordinary fixture did not select the exact Git path spellings")
    return {"exact_git_path_membership": True}


def offline(event, _args):
    """Allow local hostname lookup, not sockets or network I/O, in this offline check."""
    if event.startswith("socket.") and event != "socket.gethostname":
        raise ValueError("socket operations are not an allowed qualification effect")


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.addaudithook(offline)
    try:
        if len(sys.argv) != 4:
            raise Blocked("expected SOURCE_SHA CORE_WHEEL_SHA HOSTED_WHEEL_SHA")
        result = run(*sys.argv[1:])
    except (Blocked, ImportError, FileNotFoundError) as exc:
        status, observed = "blocked", {"reason": str(exc)}
    except (AssertionError, ValueError) as exc:
        status, observed = "failed", {"reason": str(exc)}
    except Exception as exc:
        status, observed = "failed", {"reason": f"unexpected {type(exc).__name__}"}
    else:
        status, observed = "passed", result
    print(
        json.dumps(
            {"version": 1, "status": status, "observed": observed, "effects": []}
        )
    )
