"""Unit tests for CI wheel surface verification script."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci" / "verify_installed_wheel_surface.py"


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "verify_installed_wheel_surface", SCRIPT
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class VerifyInstalledWheelSurfaceTests(unittest.TestCase):
    def test_print_project_version_reads_pyproject(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as directory:
            pyproject = Path(directory) / "pyproject.toml"
            pyproject.write_text(
                '[project]\nname = "demo"\nversion = "1.2.3"\n', encoding="utf-8"
            )
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                rc = mod.main(["--print-project-version", str(pyproject)])
            self.assertEqual(rc, 0)
            self.assertEqual(stdout.getvalue().strip(), "1.2.3")

    def test_check_engine_wheel_rejects_hosted_and_non_prefix_package(self) -> None:
        mod = _load_module()
        fake_pkg = Path(mod.__file__).resolve()
        with mock.patch("review_sensei.__file__", str(fake_pkg)):
            with mock.patch.object(sys, "prefix", str(ROOT / "nonexistent-prefix")):
                with self.assertRaises(SystemExit) as raised:
                    mod.check_engine_wheel()
                self.assertIn("not installed under sys.prefix", str(raised.exception))

        fake_prefix = fake_pkg.parents[1]
        with mock.patch.object(sys, "prefix", str(fake_prefix)):
            with mock.patch(
                "review_sensei.__file__",
                str(fake_prefix / "review_sensei" / "__init__.py"),
            ):
                with mock.patch("importlib.util.find_spec", return_value=object()):
                    with self.assertRaises(SystemExit) as raised:
                        mod.check_engine_wheel()
                    self.assertIn("review_sensei_github", str(raised.exception))

    def test_check_engine_wheel_rejects_leaked_hosted_help_flags(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory)
            pkg = prefix / "review_sensei"
            schemas = pkg / "schemas"
            schemas.mkdir(parents=True)
            for name in mod.CORE_SCHEMA_NAMES:
                (schemas / name).write_text(
                    json.dumps({"type": "object"}), encoding="utf-8"
                )
            with mock.patch.object(sys, "prefix", str(prefix)):
                with mock.patch("review_sensei.__file__", str(pkg / "__init__.py")):
                    with mock.patch("importlib.util.find_spec", return_value=None):
                        with mock.patch("importlib.resources.files", return_value=pkg):
                            with mock.patch(
                                "subprocess.check_output",
                                return_value="usage: review-sensei --github-session-ledger",
                            ):
                                with self.assertRaises(SystemExit) as raised:
                                    mod.check_engine_wheel()
                                self.assertIn("hosted commands", str(raised.exception))
                            with mock.patch(
                                "subprocess.check_output",
                                return_value="usage: review-sensei",
                            ):
                                mod.check_engine_wheel()
