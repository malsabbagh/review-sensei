"""CI verification helpers for installed core wheel isolation and version metadata."""

from __future__ import annotations

import argparse
import hashlib
import importlib.resources
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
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


def check_standalone_cli() -> None:
    """Exercise the installed console before the optional companion is installed."""
    from review_sensei.schemas import validate_public_document

    # The qa-sensei wheel exposes both a CLI module and a contracts package.
    for peer in ("manager_sensei", "code_sensei", "qasensei", "qasensei_contracts"):
        if importlib.util.find_spec(peer) is not None:
            raise SystemExit(
                f"standalone wheel environment unexpectedly exposes {peer}"
            )

    # CI uses this checkout's driver and fixtures with a separate wheel venv.
    fixtures = pathlib.Path(__file__).resolve().parents[2] / "tests" / "fixtures"
    source = fixtures / "diff-inventory/ordinary-text.json"
    expected = fixtures / "schemas/golden/diff-inventory.json"
    for fixture in (source, expected):
        if not fixture.is_file():
            raise SystemExit(
                f"missing standalone fixture in the source checkout: {fixture.name}"
            )
    patch = json.loads(source.read_bytes())["diff_utf8"].encode("utf-8")
    golden = json.loads(expected.read_bytes())
    if golden["diff_sha256"] != hashlib.sha256(patch).hexdigest():
        raise SystemExit("inventory fixture and golden digest disagree")
    # Preserve both hunks on item.txt and the exact path spellings, including
    # spaces and Unicode, even if the patch and golden are regenerated together.
    validate_public_document(golden, "diff-inventory")
    expected_hunks = [
        (1, "item.txt"),
        (2, "item.txt"),
        (3, "new-test.txt"),
        (4, "old-note.txt"),
        (5, "release notes.txt"),
        (6, "café.txt"),
    ]
    if (
        golden["paths"] != list(dict.fromkeys(path for _, path in expected_hunks))
        or [(h["index"], h["path"]) for h in golden["hunks"]] != expected_hunks
    ):
        raise SystemExit(
            "expected five paths and six ordered hunks with the original names in ordinary-text.json"
        )

    name = "review-sensei.exe" if os.name == "nt" else "review-sensei"
    console = pathlib.Path(sys.executable).with_name(name)
    with tempfile.TemporaryDirectory() as tmp:
        # Keep the read-only input directory separate from home and temp files.
        root = pathlib.Path(tmp) / "workspace"
        root.mkdir()
        diff = root / "candidate.patch"
        diff.write_bytes(patch)
        env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR") if k in os.environ}
        env.update(
            HOME=tmp,
            USERPROFILE=tmp,
            TMPDIR=tmp,
            TMP=tmp,
            TEMP=tmp,
            PATH=str(console.parent),
            PYTHONNOUSERSITE="1",
            PYTHONSAFEPATH="1",
            PYTHONDONTWRITEBYTECODE="1",
        )

        def run(*args: str) -> subprocess.CompletedProcess[bytes]:
            proc = subprocess.run(
                [console, *args], cwd=root, env=env, capture_output=True, timeout=30
            )
            if set(root.iterdir()) != {diff} or diff.read_bytes() != patch:
                raise SystemExit(f"{args[0]} changed the standalone workspace")
            return proc

        # Help alone selects the moved command without contacting a service.
        missing = run("github", "--help")
        if (
            missing.returncode != 1
            or missing.stdout
            or b"moved to review-sensei-github" not in missing.stderr
            or b"review_sensei_github" not in missing.stderr
        ):
            raise SystemExit("missing optional GitHub command was not clearly refused")

        plan = run("plan", "--diff", diff.name, "--json", "--diff-inventory-only")
        if plan.returncode:
            raise SystemExit(f"standalone inventory exited {plan.returncode}")
        # Preserve list order and distinguish integer hunk indices from booleans.
        actual = json.loads(plan.stdout)
        if json.dumps(actual, sort_keys=True) != json.dumps(golden, sort_keys=True):
            raise SystemExit("standalone inventory did not match the ordered golden")
        print(
            "Core-only console refused the missing helper and matched the exact inventory"
        )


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
        help="Check the installed core wheel, schemas and standalone console "
        "using this checkout's fixtures.",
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
        check_standalone_cli()
        return 0
    print_project_version(args.print_project_version)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
