"""Reconstruct v1 public synthetic Git histories in a new directory (stdlib + Git)."""

import os
import subprocess
import sys
from pathlib import Path

POLICY = (
    b"# Layer rules\nKeep concrete SDKs out of core. Match the published contract.\n"
)
CLEAN = {
    "core/service.py": b"import sdk_tools\n",
    "docs/rule.md": POLICY,
    "api.txt": b"v1\n",
}


def run(repo, *args):
    return (
        subprocess.check_output(
            [
                "git",
                "-C",
                str(repo),
                "-c",
                "core.autocrlf=false",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
                *args,
            ],
            env={
                **os.environ,
                **{
                    "GIT_" + role + "_" + key: value
                    for role in ("AUTHOR", "COMMITTER")
                    for key, value in (
                        ("NAME", "Fixture"),
                        ("EMAIL", "fixture@example.invalid"),
                        ("DATE", "2025-01-01T00:00:00Z"),
                    )
                },
            },
        )
        .decode()
        .strip()
    )


def commit(repo, files, name):
    if not repo.exists():
        repo.mkdir(parents=True)
        run(repo, "init", "-q", "-b", "main", "--object-format=sha1")
    for path, data in files.items():
        target = repo / path
        target.parent.mkdir(exist_ok=True, parents=True)
        if data is None:
            target.unlink()
        else:
            target.write_bytes(data)
    run(repo, "add", "-f", "-A")
    run(repo, "commit", "-qm", name)
    return dict(
        repo_id=repo.name,
        commit=run(repo, "rev-parse", "HEAD"),
        tree=run(repo, "rev-parse", "HEAD^{tree}"),
    )


def build(root):
    root.mkdir()
    app = root / "app"
    return {
        "clean": commit(app, CLEAN, "clean"),
        "drift": commit(app, {"core/service.py": b"import sdk\n"}, "drift"),
        "renamed": commit(
            app, {"core/service.py": None, "core/new.py": b"import sdk\n"}, "rename"
        ),
        "peer": commit(root / "peer", {"public/api.txt": b"v2\n"}, "peer"),
    }


if __name__ == "__main__":
    print(build(Path(sys.argv[1])))
