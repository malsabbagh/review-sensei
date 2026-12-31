"""Read-only CLI for a host-supplied snapshot, grant and local repository bindings."""

from __future__ import annotations

import argparse
import json
import os
import stat
from pathlib import Path

from ..architecture_audit.contract import Record, parse
from ..core_snapshot import MAX_ARTIFACT_BYTES, verify_snapshot


def read_regular(path: Path) -> bytes:
    flags = os.O_RDONLY
    for flag in ("O_BINARY", "O_NOFOLLOW", "O_NONBLOCK"):
        flags |= getattr(os, flag, 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("expected regular file")
        raw = stream.read(MAX_ARTIFACT_BYTES + 1)
        if len(raw) > MAX_ARTIFACT_BYTES:
            raise ValueError("input exceeds byte limit")
        return raw


def read_grant(path: Path) -> Record:
    return parse(read_regular(path).decode("utf-8"))


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="review-sensei knowledge-snapshot", allow_abbrev=False
    )
    commands = parser.add_subparsers(dest="command", required=True)
    preview = commands.add_parser(
        "preview",
        description="Verify a scope-limited snapshot against local Git objects.",
        allow_abbrev=False,
    )
    preview.add_argument("--snapshot", type=Path, required=True)
    preview.add_argument("--grant", type=Path, required=True)
    preview.add_argument("--repo", action="append", default=[], metavar="ID=DIR")
    args = parser.parse_args(argv)
    try:
        roots: dict[str, Path | str] = {}
        for binding in args.repo:
            repo, separator, directory = binding.partition("=")
            if not repo or not separator or not directory or repo in roots:
                raise ValueError("invalid root binding")
            roots[repo] = Path(directory)
        result = verify_snapshot(
            read_regular(args.snapshot),
            grant=read_grant(args.grant),
            roots=roots,
        )
    except (ValueError, OSError, RecursionError):
        result = dict(
            status="invalid", reason="preview_input", verified_facts=0, omissions=0
        )
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "verified" else 2
