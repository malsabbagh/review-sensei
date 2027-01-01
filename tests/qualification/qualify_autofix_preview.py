"""Installed synthetic cross-CLI check. Run in the isolated Review environment."""

from __future__ import annotations

import argparse
import json
import os
import runpy
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, replace
from importlib.metadata import version
from pathlib import Path

from review_sensei.autofix import private
from review_sensei.autofix.contract import canonical
from review_sensei.autofix.installed import sha
from review_sensei.autofix.routing import CodeGrant

# Read only the trusted fixture support from this specific qualification tree.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "support"))
from autofix_github import APP, CONFIG, History  # noqa: E402

PINS = {
    "host_fixture.py": "290609b0e25445ab691fcca879658f46e1a6ad89089df62d3e641718fe443021",
    "host_provider.py": "0251af5890917197bce192cb4c398ca7bf76d2bfbfe3dc49a7932f3c73d41776",
    "request.json": "4f8c25512cc76c3d64ad7e39b9adc185eb466a7f75e1462c5e91d76feed41cc9",
}


def pinned_fixture(temp: Path, source: Path):
    # Never execute directly from a caller-supplied path.
    stage = temp / "fixture"
    stage.mkdir(mode=0o700)
    for name, expected in PINS.items():
        data = private.read(source / name, private=False)
        if sha(data) != expected:
            raise ValueError("CodeSensei synthetic fixture changed")
        private.create(stage / name, data)
    return runpy.run_path(str(stage / "host_fixture.py"))["prepare"]


def artifacts():
    p = argparse.ArgumentParser(description=__doc__)
    for option in (
        "code-cli",
        "code-wheel",
        "code-fixtures",
        "review-wheel",
        "github-wheel",
    ):
        p.add_argument(
            "--" + option,
            required=True,
            type=lambda name: Path(name).resolve(strict=True),
        )
    if not sys.flags.isolated or not __debug__ or sys.prefix == sys.base_prefix:
        p.error("Use a dedicated installed virtual environment with python -IB")
    return p


def setup(temp, args, *, hosted=False, mode="propose", dispute=False, direct=False):
    root = temp / "review"
    root.mkdir(mode=0o700)
    (root / "records").mkdir(mode=0o700)
    code = args.code_cli
    prepare = pinned_fixture(temp, args.code_fixtures)
    paths = prepare(temp / "code", code)
    d = paths["document"]
    if dispute:
        doc = json.loads(paths["oracle"].read_bytes())
        doc["checks"][0].update(before=2, expected=1)
        paths["oracle"].write_bytes(canonical(doc))
    policy = CONFIG.replace(b"mode: propose", b"mode: " + mode.encode())
    gh = History(
        head=d["head_sha"],
        base=d["base_sha"],
        tree=d["tree_sha"],
        blob=d["files"][0]["blob_sha"],
        oracle=sha(paths["oracle"].read_bytes()),
        diff=d["diff_sha256"],
        policy=policy,
    )
    gh.scope = replace(gh.scope, mode=mode, expires_at=d["expires_at"])
    if direct:
        assert hosted and mode == "apply"
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        gh.comment.update(
            body="@reviewsensei autofix " + gh.label, created_at=stamp, updated_at=stamp
        )
        gh.source = replace(gh.source, body=gh.comment["body"], created_at=stamp)
    fixture = canonical(gh.routes)
    reviews = args.review_wheel
    github = args.github_wheel
    cwheel = args.code_wheel
    en = {
        "schema": "sensei.autofix-enrollment/1",
        "scope": asdict(gh.scope) | {"reads": []},
        "app": asdict(APP),
        "qualification": "synthetic",
        "fixture_sha256": sha(fixture),
        "review_wheel": str(reviews),
        "review_build_sha256": sha(reviews.read_bytes()),
        "github_wheel": str(github),
        "github_build_sha256": sha(github.read_bytes()),
        "grant": asdict(
            CodeGrant(
                d["configuration_sha256"],
                sys.platform,
                "hosted" if hosted else "local",
                "synthetic",
                "local",
                "native-only",
                False,
                True,
                d["expires_at"],
                60,
                65536,
            )
        ),
        "code": {
            "executable": str(code),
            "executable_sha256": sha(code.read_bytes()),
            "version": "0.1.0a1",
            "wheel": str(cwheel),
            "build_sha256": sha(cwheel.read_bytes()),
            "state": str(paths["state"]),
            "repository": str(paths["repository"]),
            "home": None,
        },
    }
    for name, raw in (
        ("seal.key", os.urandom(32)),
        ("policy.yml", policy),
        ("oracle.json", paths["oracle"].read_bytes()),
        ("github-fixture.json", fixture),
        ("enrollment.json", canonical(en)),
    ):
        private.create(root / name, raw)
    return root, gh, paths, en


def invoke(root, *args, status=0):
    cli = Path(sys.executable).with_name("review-sensei")
    proc = subprocess.run(
        [cli, "autofix", *args, "--enrollment", root, "--json"],
        capture_output=True,
        cwd=root.parent,
        env={
            "PATH": os.defpath,
            "GITHUB_TOKEN": "synthetic-canary",
            "OPENAI_API_KEY": "synthetic-canary",
            "REVIEWSENSEI_AUTOFIX_READ_TOKEN": "synthetic-read-canary",
            "SYNTHETIC_CANARY": "never-forward",
        },
        timeout=120,
    )
    assert not proc.stderr and proc.returncode == status, (args[0], proc.returncode)
    assert b"canary" not in proc.stdout and os.fsencode(root.parent) not in proc.stdout
    return json.loads(proc.stdout)


def git(repo, *argv):
    return subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", *argv],
        cwd=repo,
        check=True,
        env={
            "PATH": os.defpath,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        },
        timeout=20,
        capture_output=True,
    ).stdout


def qualify(args, temp, *, dispute):
    root, gh, paths, en = setup(temp, args, dispute=dispute)
    repo = paths["repository"]
    before = git(repo, "show-ref")
    command = [
        "propose",
        "--pr",
        "example/rules#42",
        "--head",
        gh.head,
        "--finding",
        gh.label,
    ]
    route = invoke(root, "doctor")
    assert route["state"] == "ready" and route["role"]["controller_submissions"] == 0
    assert (
        invoke(
            root,
            "propose",
            "--pr",
            "example/rules#42",
            "--head",
            "0" * 40,
            "--finding",
            gh.label,
            status=2,
        )["state"]
        == "refused"
    )
    calls = temp / "code/calls"
    assert not calls.exists() and not list((root / "records").iterdir())
    expected = 2 if dispute else 0
    first = invoke(root, *command, status=expected)
    assert first == invoke(root, *command, status=expected)
    assert first["qualification"] == "synthetic" and first["github_writes"] == 0
    if dispute:
        assert (
            first["state"] == "disputed"
            and not calls.exists()
            and not first["proposal_digest"]
        )
    else:
        assert first["state"] == "preview_ready"
        assert (
            first["before"]["verdict"] == "failure"
            and first["after"]["verdict"] == "pass"
        )
        target = temp / "inspected.patch"
        inspect = [
            "inspect",
            "--proposal",
            first["proposal_digest"],
            "--expect-head",
            gh.head,
            "--output",
            target,
        ]
        later = invoke(root, *inspect)
        assert (
            later.get("private_copy") is True
            and sha(private.read(target)) == first["patch_sha256"]
        )
        assert invoke(root, *inspect, status=2)["state"] == "refused"
        assert calls.read_text() == "one\n"
    assert git(repo, "status", "--porcelain") == b"" and git(repo, "show-ref") == before
    return {
        "state": first["state"],
        "head_sha": gh.head,
        "before": first["before"]["verdict"],
        "after": (first["after"] or {}).get("verdict"),
        "proposal_digest": first["proposal_digest"],
        "identical_replay": True,
        "fixture_submissions": int(not dispute),
        "checkout_and_refs_unchanged": True,
        "review_version": version("review-sensei"),
        "github_version": version("review-sensei-github"),
        "code_version": route["role"]["version"],
        "review_build_sha256": en["review_build_sha256"],
        "github_build_sha256": en["github_build_sha256"],
        "code_build_sha256": en["code"]["build_sha256"],
        "live_qualified": False,
    }


def main():
    args = artifacts().parse_args()
    for dispute in (False, True):
        with tempfile.TemporaryDirectory() as work:
            print(
                json.dumps(
                    qualify(args, Path(work).resolve(), dispute=dispute), sort_keys=True
                ),
                flush=True,
            )


if __name__ == "__main__":
    main()
