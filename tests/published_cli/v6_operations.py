#!/usr/bin/env python3
"""Exercise v6 operations against the isolated consumer's installed wheels."""

import argparse
import importlib.metadata
import json
import runpy
import sys
import traceback
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from lifecycle import assert_installed, execute_suite, test_ids, validate_execution
from v6_workflow_smoke import installed_digest


def verified_product_files(project, wheel):
    """Bind the selected archive to pip's install and compare each product file."""
    installed_digest(project, wheel)
    dist = importlib.metadata.distribution(project)
    prefix = project.replace("-", "_") + "/"
    count = 0
    with ZipFile(wheel) as archive:
        for member in archive.infolist():
            name = member.filename
            if member.is_dir() or (
                name.count("/") == 1 and name.endswith(".dist-info/RECORD")
            ):
                continue  # pip rewrites RECORD when it installs the console scripts.
            path = Path(dist.locate_file(name)).resolve()
            if not path.is_relative_to(Path(sys.prefix).resolve()) or (
                path.read_bytes() != archive.read(member)
            ):
                raise ValueError(f"installed file differs from wheel: {name}")
            count += int(name.startswith(prefix))
    if not count:
        raise ValueError(f"no product files for {project}")
    return count


@contextmanager
def offline():
    attempted = False

    def deny(*args, **kwargs):
        nonlocal attempted
        attempted = True
        raise AssertionError("unexpected network")

    with (
        patch("socket.create_connection", deny),
        patch("socket.socket.connect", deny),
        patch("socket.socket.connect_ex", deny),
    ):
        yield
    if attempted:
        raise AssertionError("network attempted during installed operations")


def run(name):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--expected-github-version", required=True)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--wheels", type=Path, default=Path("wheels"))
    args = parser.parse_args()
    args.report.mkdir(parents=True, exist_ok=False)
    report = {
        "version": args.expected_version,
        "github_version": args.expected_github_version,
        "suite": name,
        "execution_complete": False,
    }
    root = Path(__file__).resolve().parents[2]
    try:
        with offline():
            assert_installed(
                root / "tests", args.expected_version, args.expected_github_version
            )
            # Only the checkout test package is needed. Never add either src tree.
            sys.path.insert(0, str(root))
            driver = runpy.run_path(str(root / "scripts/qualify_published_cli.py"))
            expected = driver["operation_inventory"](name)
            report["verified_product_files"] = {
                project: verified_product_files(
                    project,
                    driver["wheel_for"](args.wheels.glob("*.whl"), project, version),
                )
                for project, version in (
                    ("review-sensei", args.expected_version),
                    ("review-sensei-github", args.expected_github_version),
                )
            }
            loader = unittest.TestLoader()
            suite = loader.loadTestsFromNames(
                [
                    f"tests.github.{module}.{contract}"
                    for module, contract in driver["OPERATION_CONTRACTS"][name]
                ]
            )
            if loader.errors:
                raise ImportError("\n".join(loader.errors))
            if test_ids(suite) != expected:
                raise ValueError(
                    "installed operation discovery differs from its manifest"
                )
            result = execute_suite(suite)
        sys.stderr.write(result.pop("log"))
        passed = validate_execution(result, expected)
        rows = result["rows"]
        report.update(result)
        report.update(
            {
                "execution_complete": True,
                "total": len(rows),
                "pass": sum(row["status"] == "PASS" for row in rows),
                "fail": sum(row["status"] == "FAIL" for row in rows),
            }
        )
        return 0 if passed else 1
    except Exception as error:
        # A bootstrap failure is not an executed test. Preserve its traceback
        # and leave counts absent so this cannot serve as a passing receipt.
        report["error_type"] = type(error).__name__
        traceback.print_exc()
        return 1
    finally:
        (args.report / "results.json").write_text(json.dumps(report, indent=2) + "\n")
