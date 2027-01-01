"""Read-only CLI for a host-supplied snapshot, grant and local repository bindings."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from ..core_snapshot import read_snapshot_file, read_snapshot_grant, verify_snapshot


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
            read_snapshot_file(args.snapshot),
            grant=read_snapshot_grant(args.grant),
            roots=roots,
        )
    except (ValueError, OSError, RecursionError):
        result = dict(
            status="invalid", reason="preview_input", verified_facts=0, omissions=0
        )
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "verified" else 2
