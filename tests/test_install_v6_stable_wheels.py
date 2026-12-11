from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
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
