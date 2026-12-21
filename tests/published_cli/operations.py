#!/usr/bin/env python3
"""Exercise v6 operations against the isolated consumer's installed wheels."""

import argparse
import json
import runpy
import sys
import traceback
import unittest
from pathlib import Path
from unittest.mock import patch

from lifecycle import assert_installed, execute_suite, test_ids, validate_execution


def run(name):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--expected-github-version", required=True)
    parser.add_argument("--report", required=True, type=Path)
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
        assert_installed(
            root / "tests", args.expected_version, args.expected_github_version
        )
        # Only the checkout test package is needed. Never add either src tree.
        sys.path.insert(0, str(root))
        driver = runpy.run_path(str(root / "scripts/qualify_published_cli.py"))
        expected = driver["operation_inventory"](name)
        with patch(
            "socket.socket.connect", side_effect=AssertionError("unexpected network")
        ):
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


if __name__ == "__main__":
    sys.exit(run("operations"))
