"""CI verification helpers for installed core wheel isolation and version metadata."""

from __future__ import annotations

import argparse
import importlib.resources
import importlib.util
import pathlib
import subprocess
import sys
import tomllib

CORE_SCHEMA_NAMES = (
    "review-category.schema.json",
    "review-stage.schema.json",
    "learning-entry.schema.json",
    "evaluation-corpus.schema.json",
    "evaluation-report.schema.json",
    "promotion-record.schema.json",
)


def check_engine_wheel() -> None:
    """Assert the core wheel is installed under sys.prefix without hosted commands."""

    import review_sensei

    package_path = pathlib.Path(review_sensei.__file__).resolve()
    prefix = pathlib.Path(sys.prefix).resolve()
    if prefix not in package_path.parents:
        raise SystemExit(
            f"review_sensei is not installed under sys.prefix: {package_path} vs {prefix}"
        )

    schemas_root = importlib.resources.files("review_sensei").joinpath("schemas")
    for name in CORE_SCHEMA_NAMES:
        if not schemas_root.joinpath(name).is_file():
            raise SystemExit(f"missing bundled schema in core wheel: {name}")

    if importlib.util.find_spec("review_sensei_github") is not None:
        raise SystemExit("core wheel environment must not expose review_sensei_github")

    help_text = subprocess.check_output(
        [sys.executable, "-m", "review_sensei", "--help"], text=True
    )
    if (
        "--github-session-ledger" in help_text
        or " resolve-hosted-openrouter" in help_text
    ):
        raise SystemExit("engine help still exposes hosted commands")


def print_project_version(pyproject_path: pathlib.Path) -> str:
    """Read and print `[project].version` from the given pyproject.toml."""

    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    version = str(data["project"]["version"])
    print(version)
    return version


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--check-engine-wheel",
        action="store_true",
        help="Verify installed core wheel isolation and bundled schema resources.",
    )
    group.add_argument(
        "--print-project-version",
        type=pathlib.Path,
        metavar="PYPROJECT",
        help="Print [project].version from pyproject.toml.",
    )
    args = parser.parse_args(argv)
    if args.check_engine_wheel:
        check_engine_wheel()
        return 0
    print_project_version(args.print_project_version)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
