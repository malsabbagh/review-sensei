"""Replay a separately built and pinned installed candidate, never the checkout product."""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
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
from tests.qualification.v6_qualification_transport import _SOURCE_ROOT, _git

# These immutable pre-#722 check-ledger candidates are documented and can be
# selected even in a shallow checkout. Otherwise require positive Git ancestry;
# missing history must never waive the marker.
PRE_PACKED_LEDGER_CANDIDATES = frozenset(
    {
        "f63ae2d5910fa54fa1a7fce8e48d1adea5ac6dd1",
        "4a1404d82bce3646a8941540b6160418170ea541",
    }
)
LAST_PRE_PACKED_MAIN = "45aa92fbdfd12d5ac632028496c82b4055f5bffc"


def _require_checkout(repo, source):
    # Do not accidentally accept a parent checkout around a copied harness.
    top = _git(repo, "rev-parse", "--show-toplevel").rstrip(b"\r\n")
    if not repo.samefile(os.fsdecode(top)):
        raise ValueError("the qualification harness must be in the Git checkout root")
    try:
        is_commit = _git(repo, "cat-file", "-t", source).strip() == b"commit"
    except subprocess.CalledProcessError:
        is_commit = False
    if not is_commit:
        raise ValueError("--source must name a commit in the qualification checkout")


def _git_test(repo, *args):
    """Only exit 1 is a negative answer for these Git predicates."""
    try:
        _git(repo, *args)
    except subprocess.CalledProcessError as exc:
        if exc.returncode != 1:
            raise
        return False
    return True


def _expects_packed_head(source, *, check_contract, scope, repo):
    if check_contract != "ledger" or scope not in (None, "changed-head-only"):
        return False
    if scope == "changed-head-only":
        return True
    if source in PRE_PACKED_LEDGER_CANDIDATES:
        return False
    if not _git_test(
        repo, "rev-parse", "--verify", "--quiet", f"{LAST_PRE_PACKED_MAIN}^{{commit}}"
    ):
        reason = "the historical boundary commit is unavailable"
    elif _git_test(repo, "merge-base", "--is-ancestor", source, LAST_PRE_PACKED_MAIN):
        return False
    elif _git(repo, "rev-parse", "--is-shallow-repository").strip() == b"true":
        reason = "the shallow checkout does not establish historical ancestry"
    else:
        return True
    print(
        f"Requiring packed changed-head evidence because {reason}. "
        "Use a complete checkout to qualify historical ancestry.",
        file=sys.stderr,
    )
    return True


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
    selection.add_argument(
        "--reassessment-edges-only",
        dest="scope",
        action="store_const",
        const="reassessment-edges-only",
        help="Qualify installed renamed, deleted, missing and non-text evidence (#801)",
    )
    parser.add_argument(
        "--edge-proof-dir",
        type=Path,
        help="New destination for local synthetic Git and native observations; valid only with --reassessment-edges-only",
    )
    parser.add_argument(
        "--check-workspace",
        action="store_true",
        help="Observe each cold job in a new disposable workspace (#867).",
    )
    args = parser.parse_args(argv)
    if args.check_workspace and args.scope != "cold-write-recovery-only":
        parser.error("--check-workspace requires --cold-write-recovery-only")
    if args.scope and args.check_contract != "ledger":
        parser.error(f"--{args.scope} requires --check-contract ledger")
    if args.edge_proof_dir is not None and args.scope != "reassessment-edges-only":
        parser.error("--edge-proof-dir requires --reassessment-edges-only")
    if args.scope == "reassessment-edges-only":
        from tests.qualification.check_v6_cold_issue_comment_qa import Blocked
        from tests.qualification.qualify_v6_installed_reassessment_edges import qualify
        from tests.qualification.qualify_v6_installed_rule_bytes import (
            qualify_rule_bytes,
        )

        pins = {
            "review-sensei": args.core_sha256,
            "review-sensei-github": args.hosted_sha256,
        }

        def run_all(destination):
            result = qualify(args.source, pins, destination)
            # Both workflows use independently seeded PRs. Keep the two sets of native
            # observations separate; never infer a pass from the other fixture.
            result["rule_provider_calls"] = qualify_rule_bytes(
                args.source, pins, destination
            )
            return result

        try:
            if args.edge_proof_dir is not None:
                result = run_all(args.edge_proof_dir)
            else:
                with tempfile.TemporaryDirectory() as scratch:
                    result = run_all(Path(scratch) / "proof")
        except Blocked as exc:
            print(
                json.dumps({"status": "blocked", "reason": str(exc)}), file=sys.stderr
            )
            return True
        except (AssertionError, ValueError) as exc:
            print(json.dumps({"status": "failed", "reason": str(exc)}), file=sys.stderr)
            return True
        print(json.dumps(result))
        return False
    # Only the unfocused ledger suite needs to discover which publication
    # contract its source implements. Explicit/new and historical profiles
    # carry their own fixed expectation. Every installed run independently
    # verifies its workflow source and installed wheel bytes.
    packed = args.scope == "changed-head-only"
    if args.check_contract == "ledger" and args.scope is None:
        try:
            _require_checkout(_SOURCE_ROOT, args.source)
            packed = _expects_packed_head(
                args.source, check_contract="ledger", scope=None, repo=_SOURCE_ROOT
            )
        except (OSError, subprocess.CalledProcessError):
            parser.error("qualification requires Git and a readable source checkout")
        except ValueError as exc:
            parser.error(str(exc))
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
    # The selected source declares the reporting feature independently of the
    # outcome. Historical candidates still exercise their original contract.
    expects_usage = packed and bool(
        _git(
            _SOURCE_ROOT,
            "ls-tree",
            args.source,
            "--",
            "packages/python/review-sensei-github/src/review_sensei_github/v6_provider_usage.py",
        )
    )
    for check in checks:
        for case in unittest.defaultTestLoader.loadTestsFromTestCase(check):
            case.expect_packed_changed_head = packed
            case.expect_provider_usage = expects_usage
            if args.check_workspace:
                case.check_workspace = True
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
