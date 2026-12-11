from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts" / "install_v6_stable_runner.sh"
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import install_v6_stable_wheels as stable
finally:
    sys.path.pop(0)


class StableWheelTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.output = Path(workspace.name)
        self.projects = {}
        self.versions = ("1.2.3", "4.5.6")
        for project, version in zip(stable.PACKAGES, self.versions, strict=True):
            file = ROOT / stable.PACKAGES[project]
            path = self.output / file.relative_to(ROOT)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f'[project]\nname = "{project}"\nversion = "{version}"\n')
        self.staging = self.output / "staging"
        self.staging.mkdir()
        for project, version in zip(stable.PACKAGES, self.versions, strict=True):
            filename = f"{project.replace('-', '_')}-{version}-py3-none-any.whl"
            payload = project.encode()
            (self.staging / filename).write_bytes(payload)
            self.projects[project] = {
                "version": version,
                "artifacts": {
                    filename: {"sha256": hashlib.sha256(payload).hexdigest()},
                    f"{project}-{version}.tar.gz": {},
                },
            }

    def stage(self):
        with patch.object(stable, "qualify", return_value={"projects": self.projects}):
            stable.stage("a" * 40, self.output, self.staging)

    def test_exact_wheels_are_passed_to_pip_with_verified_hashes(self):
        self.stage()
        urls = (self.staging / "verified-wheel-urls.txt").read_text().splitlines()
        self.assertEqual(len(urls), 2)
        for url, record in zip(urls, self.projects.values(), strict=True):
            name, metadata = next(iter(record["artifacts"].items()))
            path = (self.staging / name).resolve().as_uri()
            self.assertEqual(url, f"{path}#sha256={metadata['sha256']}")

    def test_rejects_modified_bytes_or_unexpected_wheels(self):
        (self.staging / "extra.whl").touch()
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.stage()
        (self.staging / "extra.whl").unlink()
        next(self.staging.glob("*.whl")).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "verified digest"):
            self.stage()
        self.assertFalse((self.staging / "verified-wheel-urls.txt").exists())


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires Bash")
class StableRunnerTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.directory = Path(workspace.name)
        self.staging = self.directory / "staging"
        self.verifier = self.directory / "staging-verifier"
        self.runtime = self.directory / "runtime"
        self.trace = self.directory / "commands"
        self.urls = [f"file:///fixture-{n}.whl#sha256={str(n) * 64}" for n in (1, 2)]
        fake_python = self.directory / "python"
        fake_python.write_text(
            """#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$TRACE"
if [ "$3" = venv ]; then
  # A venv creation in an existing nonempty path is not isolated.
  [ -d "$4" ] && [ -z "$(ls -A "$4")" ] || exit 42
  mkdir "$4/bin"
  cp "$0" "$4/bin/python"
elif [ "$1" = -E ]; then
  mkdir "$STAGING"
  printf '%s\n' "$URL1" "$URL2" > "$STAGING/verified-wheel-urls.txt"
fi
""",
            encoding="utf-8",
        )
        fake_python.chmod(0o700)
        self.env = {
            "PATH": os.pathsep.join((str(self.directory), os.defpath)),
            "TRACE": str(self.trace),
            "STAGING": str(self.staging),
            "URL1": self.urls[0],
            "URL2": self.urls[1],
        }

    def run_installer(self):
        return subprocess.run(
            [
                "bash",
                str(RUNNER),
                "a" * 40,
                str(self.directory),
                str(self.runtime),
                str(self.staging),
            ],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def test_fresh_venvs_install_both_exact_verified_urls(self):
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        commands = self.trace.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(commands), 6)
        self.assertEqual(commands[0], f"-I -m venv {self.verifier}")
        self.assertEqual(commands[3], f"-I -m venv {self.runtime}")
        self.assertIn("--only-binary=:all:", commands[4])
        self.assertTrue(commands[4].endswith(" ".join(self.urls)))
        self.assertEqual(commands[5], "-I -m pip check")

    def test_existing_workspace_paths_refuse_before_using_python(self):
        for path in (self.staging, self.verifier, self.runtime):
            with self.subTest(path=path.name):
                path.mkdir()
                marker = path / "retained"
                marker.write_text("prior job", encoding="utf-8")
                result = self.run_installer()
                self.assertEqual(result.returncode, 1)
                self.assertIn("requires fresh staging", result.stderr)
                self.assertFalse(self.trace.exists())
                self.assertEqual(marker.read_text(encoding="utf-8"), "prior job")
                marker.unlink()
                path.rmdir()
        self.runtime.symlink_to(self.directory / "missing")
        result = self.run_installer()
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.trace.exists())
        self.assertTrue(self.runtime.is_symlink())
