#!/usr/bin/env python3
"""Qualify the v6 workflow's two locally built wheels at one exact commit."""

import argparse
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

from qualify_published_cli import (
    CALLED_SOURCE,
    HOSTED_MANIFEST,
    SIGNED_V6_BASELINE,
    exact_version,
    hosted_version,
    qualify_installed,
)

# This append-only compatibility catalog selects an independent test oracle.
# It does not admit a commit to a channel or change how its wheels are built.
# The verified v6 tag object c0d4110ce8d4241e4d82e3c8343309f3f95365d5
# peeled to this source before the profile marker existed.
SIGNED_V6_BASELINE_SOURCE_SHA = "fbfb7e628b76a972d50f289207fb1f43bdce1010"
REVIEW_RESOURCE_PROFILE = "tests/published_cli/source-resource-profile.txt"
REVIEW_RESOURCE_PROFILE_BLOBS = {
    "9ec5ce6672b620e2984a55d2829b02b1f16a7257": CALLED_SOURCE,
}


@dataclass(frozen=True)
class WorkflowSource:
    checkout: Path
    sha: str

    def __post_init__(self):
        if not re.fullmatch(r"[0-9a-f]{40}", self.sha):
            raise ValueError("v6 source must be an exact commit SHA")

    @property
    def git(self):
        return ["git", "--no-replace-objects", "-C", str(self.checkout)]

    def _require_selected_checkout(self, env):
        head = subprocess.check_output(
            [*self.git, "rev-parse", "--verify", "HEAD^{commit}"],
            env=env,
            text=True,
            timeout=15,
        ).strip()
        if head != self.sha:
            raise ValueError("v6 checkout differs from the selected workflow commit")

    def review_resource_wheel_source(self, env):
        self._require_selected_checkout(env)
        if self.sha == SIGNED_V6_BASELINE_SOURCE_SHA:
            return SIGNED_V6_BASELINE

        # Resolve the committed profile, not the working tree, tag, or wheel.
        identity = subprocess.run(
            [
                *self.git,
                "rev-parse",
                "--verify",
                "--quiet",
                f"{self.sha}:{REVIEW_RESOURCE_PROFILE}",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if identity.returncode != 0:
            raise ValueError("selected v6 source lacks a review resource profile")
        try:
            return REVIEW_RESOURCE_PROFILE_BLOBS[identity.stdout.strip()]
        except KeyError:
            raise ValueError(
                "selected v6 source has an unknown review resource profile"
            ) from None

    def versions(self, env):
        def manifest(path):
            return subprocess.check_output(
                [*self.git, "show", f"{self.sha}:{path}"],
                env=env,
                text=True,
                timeout=15,
            )

        project = tomllib.loads(manifest("pyproject.toml"))["project"]
        if project.get("name") != "review-sensei":
            raise ValueError("v6 source names a different engine distribution")
        version = exact_version(project["version"])
        return version, hosted_version(manifest(HOSTED_MANIFEST), version)

    def build_wheels(self, python, wheels, env):
        self._require_selected_checkout(env)
        # As in the runner, build the committed archive. Untracked, ignored or
        # locally edited files in the checkout cannot become build inputs.
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as archive:
            source = Path(tmp)
            subprocess.run(
                [*self.git, "archive", "--format=tar", self.sha],
                env=env,
                stdout=archive,
                check=True,
                timeout=60,
            )
            archive.seek(0)
            with tarfile.open(fileobj=archive, mode="r:") as contents:
                contents.extractall(source, filter="data")
            subprocess.run(
                [
                    str(python),
                    "-I",
                    "-m",
                    "pip",
                    "--isolated",
                    "--disable-pip-version-check",
                    "wheel",
                    "--no-cache-dir",
                    "--no-deps",
                    "--index-url",
                    "https://pypi.org/simple",
                    "--wheel-dir",
                    str(wheels),
                    str(source),
                    str(source / "packages/python/review-sensei-github"),
                ],
                cwd=source,
                env=env,
                check=True,
                timeout=180,
            )

    def smoke(self, python, root, env, wheel, github_wheel):
        subprocess.run(
            [str(python), "-I", "-m", "pip", "check"],
            cwd=root,
            env=env,
            check=True,
            timeout=30,
        )
        fixture = (
            Path(__file__).resolve().parents[1]
            / "tests/published_cli/v6_workflow_smoke.py"
        )
        result = subprocess.check_output(
            [str(python), "-I", str(fixture), self.sha, str(wheel), str(github_wheel)],
            cwd=root,
            env=env,
            text=True,
            timeout=60,
        )
        receipt = json.loads(result)
        if (
            receipt.get("source_sha") != self.sha
            or receipt.get("planner") != "PASS"
            or receipt.get("v6-run") != "PASS"
        ):
            raise ValueError(
                "installed v6 smoke receipt differs from the selected source or entry points"
            )
        return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("output must be a new directory to prevent stale receipts")
    source = WorkflowSource(args.checkout.resolve(), args.source_sha)
    return qualify_installed(
        args.output,
        suites=("qualify", "transports", "seam_boundaries", "lifecycle"),
        mode="v6-workflow-source",
        workflow_source=source,
    )


if __name__ == "__main__":
    sys.exit(main())
