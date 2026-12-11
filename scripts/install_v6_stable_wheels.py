#!/usr/bin/env python3
"""Stage exact, cryptographically verified public wheels for the stable runner."""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

from pypi_channel_publication import qualify

VERSION = re.compile(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\Z")
PACKAGES = {
    "review-sensei": Path("pyproject.toml"),
    "review-sensei-github": Path("packages/python/review-sensei-github/pyproject.toml"),
}


def stage(source: str, checkout: Path, output: Path) -> None:
    versions = {}
    for name, relative in PACKAGES.items():
        with (checkout / relative).open("rb") as config:
            project = tomllib.load(config)["project"]
        version = project["version"]
        if project["name"] != name or not VERSION.fullmatch(version):
            raise ValueError("stable workflow package declaration is invalid")
        versions[name] = version
    receipt = qualify(
        source,
        versions["review-sensei"],
        versions["review-sensei-github"],
        output,
        require_exact_pair=True,
        wheels_only=True,
    )
    wheels = {
        f"{name.replace('-', '_')}-{versions[name]}-py3-none-any.whl"
        for name in PACKAGES
    }
    if {path.name for path in output.glob("*.whl")} != wheels:
        raise ValueError("verified stable wheel pair is missing or unexpected")
    (output / "publication.json").write_text(
        json.dumps(receipt, indent=2, sort_keys=True), encoding="utf-8"
    )
    print(f"review_sensei_channel=v6-stable workflow_commit={source}")
    for name, record in receipt["projects"].items():
        filename = f"{name.replace('-', '_')}-{versions[name]}-py3-none-any.whl"
        digest = record["artifacts"][filename]["sha256"]
        print(f"review_sensei_v6_wheel_sha256 {filename} {digest}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        stage(args.source, args.checkout, args.output)
    except (KeyError, OSError, TypeError, ValueError):
        print(
            "Stable wheel admission failed. No source build or review will run.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
