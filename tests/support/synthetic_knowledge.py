"""Build original, offline snapshot vectors from disposable Git histories."""

import hashlib
import json
import os
import subprocess
from pathlib import Path


def wire_digest(row, *, omit=None):
    raw = json.dumps(
        {key: val for key, val in row.items() if key != omit},
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def _git_bytes(root: Path, *args: str) -> bytes:
    # Hooks and Git-driven test runners can export repository and index overrides.
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.upper().startswith("GIT_")
    }
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_ATTR_NOSYSTEM="1",
    )
    return subprocess.check_output(
        [
            "git",
            "-C",
            str(root),
            "-c",
            f"core.excludesFile={os.devnull}",
            "-c",
            f"core.attributesFile={os.devnull}",
            *args,
        ],
        stderr=subprocess.DEVNULL,
        env=env,
    )


def git(root: Path, *args: str) -> str:
    return _git_bytes(root, *args).decode("utf-8").strip()


def init(root: Path) -> Path:
    root.mkdir()
    git(root, "init", "--template=", "-b", "main")
    git(root, "config", "user.name", "Synthetic fixture")
    git(root, "config", "user.email", "synthetic@example.invalid")
    git(root, "config", "commit.gpgSign", "false")
    return root


def pin(root: Path) -> dict[str, str]:
    return dict(
        id=root.name,
        commit=git(root, "rev-parse", "HEAD"),
        tree=git(root, "rev-parse", "HEAD^{tree}"),
    )


def commit(root: Path, sources: dict[str, str]) -> dict[str, str]:
    for name, source in sources.items():
        file = root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(source.encode("utf-8"))
    git(root, "add", "--all")
    git(root, "commit", "-m", "Synthetic fixture revision")
    return pin(root)


def fact(root: Path, path: str, kind: str, subject: str, **kwargs):
    origin, confidence = {
        "hint": ("generated", "advisory"),
        "rule": ("declared", "exact"),
    }.get(kind, ("observed", "exact"))
    oid = git(root, "rev-parse", f"HEAD:{path}")
    row = dict(
        repo=root.name,
        path=path,
        blob=oid,
        start=1,
        end=1,
        kind=kind,
        subject=subject,
        target="",
        origin=origin,
        confidence=confidence,
        evidence_digest=hashlib.sha256(
            _git_bytes(root, "cat-file", "blob", oid)
        ).hexdigest(),
    )
    row.update(kwargs)
    row["id"] = wire_digest(row)
    return row


def projection(pins, facts, paths, *, policy_digest="2" * 64):
    trust = dict(
        producer="sensei-core",
        extractor="python-ast.v1",
        scope_digest="1" * 64,
        policy_digest=policy_digest,
        repositories=sorted(pins, key=lambda p: p["id"]),
    )
    manifest = dict(
        schema="sensei.knowledge/1",
        redaction="passed",
        coverage="complete",
        omissions=0,
        facts=sorted(facts, key=lambda f: f["id"]),
        **trust,
    )
    manifest["digest"] = wire_digest(manifest)
    grant = dict(**trust, paths=paths, snapshot_digest=manifest["digest"])
    return manifest, grant


def encode(manifest):
    return json.dumps(manifest, ensure_ascii=True).encode("ascii")
