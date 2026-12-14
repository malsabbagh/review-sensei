"""Test two exact v6 installations against one persistent, simulated PR per direction."""

import argparse
import re
import unittest
from dataclasses import dataclass
from pathlib import Path

from tests.qualification import qualify_v6_cold_recovery as cold


@dataclass(frozen=True)
class Installation:
    launcher: Path
    sha: str
    core: str
    hosted: str

    @classmethod
    def parse(cls, fields):
        launcher, sha, core, hosted = fields
        launcher = Path(launcher).resolve(strict=True)
        if not launcher.is_file() or launcher.name != "review-sensei-github":
            raise ValueError("expected an installed review-sensei-github script")
        if not re.fullmatch("[a-f0-9]{40}", sha) or any(
            not re.fullmatch("[a-f0-9]{64}", digest) for digest in (core, hosted)
        ):
            raise ValueError("supply the full source SHA and both wheel SHA-256s")
        return cls(launcher, sha, core, hosted)


def channel_handoff(before, successor):
    """Run only the selected scenario, not inherited cold-recovery tests."""

    class ChannelHandoff(cold.InstalledColdRecovery):
        def setUp(self):
            super().setUp()
            self.remaining = [before, successor, before]

        def shortDescription(self):
            return f"{before.sha[:8]} -> {successor.sha[:8]} -> {before.sha[:8]}"

        def job(self, head, **kwargs):
            installation = self.remaining.pop(0)
            self.launcher = installation.launcher
            self.workflow_sha = installation.sha
            self.candidate_archives = {
                "review-sensei": installation.core,
                "review-sensei-github": installation.hosted,
            }
            return super().job(head, **kwargs)

        def check_channel_handoff(self):
            self.assert_pr_recovery("APPROVE")
            self.assertEqual(self.remaining, [])

    return ChannelHandoff("check_channel_handoff")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("prior", "candidate"):
        parser.add_argument(
            f"--{name}",
            nargs=4,
            required=True,
            metavar=("LAUNCHER", "SOURCE_SHA", "CORE_SHA256", "HOSTED_SHA256"),
        )
    args = parser.parse_args(argv)
    try:
        prior, candidate = (Installation.parse(v) for v in (args.prior, args.candidate))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if prior.sha == candidate.sha or prior.launcher == candidate.launcher:
        parser.error(
            "two distinct source commits and two separate installations required"
        )

    suite = unittest.TestSuite(
        channel_handoff(a, b) for a, b in ((prior, candidate), (candidate, prior))
    )
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return not result.wasSuccessful() or bool(result.skipped)


if __name__ == "__main__":
    raise SystemExit(main())
