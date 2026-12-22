"""Replay a separately built and pinned installed candidate, never the checkout product."""

import argparse
import re
import subprocess
import unittest
from pathlib import Path

from tests.qualification.qualify_v6_cold_recovery import InstalledColdRecovery
from tests.qualification.qualify_v6_installed_convergence import InstalledConvergence
from tests.qualification.qualify_v6_installed_dispositions import (
    InstalledPriorFindingNegatives,
)
from tests.qualification.qualify_v6_installed_finding_lifecycle import (
    InstalledFindingLifecycle,
    InstalledHumanFinding,
)
from tests.qualification.qualify_v6_installed_verdicts import (
    InstalledWorkflowVerdicts,
)
from tests.qualification.v6_qualification_transport import _git

# These immutable pre-#722 check-ledger candidates are documented and can be
# selected even in a shallow checkout. Otherwise require positive Git ancestry;
# missing history, unknown source or a failed lookup must never waive the marker.
PRE_PACKED_LEDGER_CANDIDATES = frozenset(
    {
        "f63ae2d5910fa54fa1a7fce8e48d1adea5ac6dd1",
        "4a1404d82bce3646a8941540b6160418170ea541",
    }
)
LAST_PRE_PACKED_MAIN = "45aa92fbdfd12d5ac632028496c82b4055f5bffc"


def _expects_packed_head(source, *, check_contract, scope, repo):
    if check_contract != "ledger" or scope not in (None, "changed-head-only"):
        return False
    if scope == "changed-head-only":
        return True
    if source in PRE_PACKED_LEDGER_CANDIDATES:
        return False
    try:
        _git(
            repo,
            "--no-replace-objects",
            "merge-base",
            "--is-ancestor",
            source,
            LAST_PRE_PACKED_MAIN,
        )
    except subprocess.CalledProcessError:
        return True
    return False


def _digest(length):
    def parse(value):
        if not re.fullmatch(r"[a-f0-9]{%d}" % length, value):
            raise argparse.ArgumentTypeError(
                f"expected {length} lowercase hexadecimal digits"
            )
        return value

    return parse


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=_digest(40), required=True)
    parser.add_argument("--core-sha256", type=_digest(64), required=True)
    parser.add_argument("--hosted-sha256", type=_digest(64), required=True)
    parser.add_argument(
        "--check-contract",
        choices=("release-0.9.1", "ledger"),
        required=True,
        help="Expected first-publication records; neither profile permits duplicate checks",
    )
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument(
        "--workflow-verdict-only",
        dest="scope",
        action="store_const",
        const="workflow-verdict-only",
    )
    selection.add_argument(
        "--finding-lifecycle-only",
        dest="scope",
        action="store_const",
        const="finding-lifecycle-only",
        help="Run only the contemporary three-head finding qualification (#557)",
    )
    selection.add_argument(
        "--cold-write-recovery-only",
        dest="scope",
        action="store_const",
        const="cold-write-recovery-only",
        help="Run only the process-interrupted PR publication qualification (#245)",
    )
    selection.add_argument(
        "--changed-head-only",
        dest="scope",
        action="store_const",
        const="changed-head-only",
        help="Qualify the contemporary packed carried-intent contract on both changed heads (#801)",
    )
    args = parser.parse_args(argv)
    if args.scope and args.check_contract != "ledger":
        parser.error(f"--{args.scope} requires --check-contract ledger")
    packed = _expects_packed_head(
        args.source,
        check_contract=args.check_contract,
        scope=args.scope,
        repo=Path(__file__).resolve().parents[2],
    )
    tests = unittest.TestSuite()
    if args.scope == "changed-head-only":
        checks = [InstalledPriorFindingNegatives]
    elif args.scope == "workflow-verdict-only":
        checks = [InstalledWorkflowVerdicts]
    elif args.scope == "finding-lifecycle-only":
        checks = [InstalledFindingLifecycle, InstalledHumanFinding]
    elif args.scope == "cold-write-recovery-only":
        checks = [InstalledColdRecovery]
    else:
        checks = [InstalledPriorFindingNegatives, InstalledConvergence]
        if args.check_contract == "ledger":
            checks.append(InstalledColdRecovery)
    for check in checks:
        for case in unittest.defaultTestLoader.loadTestsFromTestCase(check):
            case.expect_packed_changed_head = packed
            case.workflow_sha = args.source
            case.expect_check_ledger = args.check_contract == "ledger"
            case.candidate_archives = {
                "review-sensei": args.core_sha256,
                "review-sensei-github": args.hosted_sha256,
            }
            tests.addTest(case)
    return not unittest.TextTestRunner(verbosity=2).run(tests).wasSuccessful()


if __name__ == "__main__":
    raise SystemExit(main())
