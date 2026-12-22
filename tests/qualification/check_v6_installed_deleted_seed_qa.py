"""Qualification-only: a real installed review opens both renamed and deleted file threads."""

import contextlib
import io
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DISTRIBUTIONS = ("review-sensei", "review-sensei-github")


class Blocked(Exception):
    """The installed product, source, or immutable archive was not available."""


def require(test, reason):
    if not test:
        raise ValueError(reason)


def require_fixture(test, reason):
    """Stop before reviewing an invalid synthetic Git subject."""
    if not test:
        raise Blocked(reason)


def check(source, core, hosted):
    import review_sensei_github

    import review_sensei

    if (
        Path.cwd().resolve() != ROOT
        or not re.fullmatch("[0-9a-f]{40}", source)
        or subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True
        ).strip()
        != source
        or any(not re.fullmatch("[0-9a-f]{64}", arg) for arg in (core, hosted))
        or any(
            not Path(m.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
            for m in (review_sensei, review_sensei_github)
        )
    ):
        raise Blocked(
            "source, installed modules or pins do not match the requested checkout"
        )
    sys.path.insert(0, str(ROOT))
    from review_sensei_github.v6_recovery_ledger import (
        OwnerMarkerRecord,
        extract_v6_record_markers,
        verify_app_authored_record,
    )

    from tests.qualification.qualify_v6_installed_convergence import (
        APP_ID,
        A,
        B,
        C,
        D,
        finding,
    )
    from tests.qualification.qualify_v6_installed_finding_lifecycle import (
        InstalledHumanFinding,
    )
    from tests.qualification.v6_qualification_transport import _qualification_artifacts

    pins = dict(zip(DISTRIBUTIONS, (core, hosted), strict=True))
    try:
        _qualification_artifacts(pins, source)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        raise Blocked(
            "installed archives are unavailable or do not match the pinned source"
        ) from exc
    c = InstalledHumanFinding()
    try:
        c.setUp()
        c.workflow_sha, c.candidate_archives = source, pins
        c.expect_check_ledger = True
        original, current, removed, unchanged = (
            "original_rates.py",
            "current_rates.py",
            "obsolete_units.py",
            "standby_policy.py",
        )
        lines = ["def total_price(price, quantity):", "    return price * quantity"] + [
            f"RATE_{i:02d} = {10 + i}" for i in range(40)
        ]
        (c.repo / original).write_text("\n".join(lines) + "\n", encoding="utf-8")
        (c.repo / removed).write_text(
            "def remaining_stock(stock, quantity):\n    return stock - quantity\n",
            encoding="utf-8",
        )
        (c.repo / unchanged).write_text("REQUIRED = True\n", encoding="utf-8")
        c.git("add", "--", original, removed, unchanged)
        c.git("commit", "-qm", "Add public rates and units")
        c.base = c.git("rev-parse", "HEAD")
        c.git("mv", original, current)
        lines[1], lines[-2] = "    return price + quantity", "RATE_38 = 99"
        (c.repo / current).write_text("\n".join(lines) + "\n", encoding="utf-8")
        c.git("rm", "--", removed)
        c.git("add", "--", current)
        c.git("commit", "-qm", "Edit two renamed rates hunks and retire units")
        c.first = c.git("rev-parse", "HEAD")
        rows = c.git("diff", "--name-status", "-M", c.base, c.first).splitlines()
        require_fixture(
            len(rows) == 2
            and any(
                re.fullmatch(r"R\d+\t" + original + r"\t" + current, r) for r in rows
            )
            and f"D\t{removed}" in rows
            and len(
                [
                    line
                    for line in c.git(
                        "diff", "-M", c.base, c.first, "--", original, current
                    ).splitlines()
                    if line.startswith("@@ ")
                ]
            )
            == 2,
            "synthetic Git did not contain the expected two-hunk rename and deletion",
        )
        scenario = {
            "findings": [
                {**finding(A, 2), "path": current, "side": "RIGHT"},
                {**finding(B, 2), "path": removed, "side": "LEFT"},
                {**finding(C, 1, blocking=False), "path": unchanged, "side": "RIGHT"},
                {**finding(D, 2), "path": original, "side": "RIGHT"},
            ]
        }
        run_id = 84421
        run, envelope = c.run_head(
            "seed two real inline issues",
            c.first,
            scenario,
            run_id=run_id,
            expect_hold=True,
        )
        recorded = [
            item
            for item in c.evidence
            if item.get("run_id") == run_id
            and item.get("pid") == run["pid"]
            and item.get("head") == c.first
            and item.get("base") == c.base
            and item.get("step") == "seed two real inline issues"
        ]
        # Missing proof after the product ran is a failure, not a setup blocker.
        require(
            len(recorded) == 1
            and recorded[0].get("effect_id")
            and recorded[0].get("receipt"),
            "no unique native review receipt for the seed",
        )
        native_receipt = recorded[0]
        # The helper records the requested run ID. Compare it to what the actual
        # installed invocation wrote for this operation, not just its input.
        owners = [
            marker
            for comment in run["pr"]["comments"]
            if verify_app_authored_record(comment, expected_app_id=APP_ID)
            for marker in extract_v6_record_markers(comment["body"])
            if isinstance(marker, OwnerMarkerRecord)
            and marker.operation_id == native_receipt["operation"]
        ]
        require(
            len(owners) == 1
            and owners[0].run_id == str(run_id)
            and owners[0].run_attempt == 1
            and owners[0].pr_head_sha == c.first
            and owners[0].workflow_sha == source,
            "installed review owner does not belong to this source, head and run",
        )
        # run_head independently checked the original App intent/completion receipt
        # and actual native review ID for this frozen public-synthetic Git head.
        native = run["pr"]["review_threads"]
        observed = {(t["path"], t["diffSide"], t["originalLine"]) for t in native}
        require(
            (current, "RIGHT", 2) in observed,
            "installed review did not publish the required renamed RIGHT finding",
        )
        require(
            (removed, "LEFT", 2) in observed,
            "installed review did not publish the required deleted LEFT finding",
        )
        require(
            len(native) == 2
            and observed == {(current, "RIGHT", 2), (removed, "LEFT", 2)},
            "installed review published an unrelated or duplicate inline thread",
        )
        require(
            all(
                t["isResolved"] is False
                and t["comments"]["nodes"][0]["originalCommit"]["oid"] == c.first
                and t["comments"]["nodes"][0]["pullRequestReview"]["databaseId"]
                == native_receipt["effect_id"]
                for t in native
            ),
            "seeded threads were not tied to the actual review receipt and head",
        )
        findings = envelope["findings"]
        require(
            len(findings) == 2
            and all(f.get("needs_human") is True for f in findings)
            and {f["path"] for f in findings} == {current, removed},
            "two actual pending human-review findings were not recorded",
        )
        print(
            json.dumps(
                {
                    "base": c.base,
                    "head": c.first,
                    "name_status": rows,
                    "check_id": run["outcome"]["check_run_id"],
                    "review_id": native_receipt["effect_id"],
                    "completion_receipt": native_receipt["receipt"],
                    "native_threads": sorted(
                        [t["id"], t["path"], t["diffSide"], t["originalLine"]]
                        for t in native
                    ),
                },
                sort_keys=True,
            ),
            file=sys.stderr,
        )
    finally:
        with contextlib.redirect_stdout(io.StringIO()):
            c.doCleanups()


def offline(event, _args):
    """Allow local hostname lookup, not sockets or network I/O, in this offline check."""
    if event.startswith("socket.") and event != "socket.gethostname":
        raise ValueError("socket operations are not an allowed qualification effect")


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.addaudithook(offline)
    try:
        if len(sys.argv) != 4:
            raise Blocked("expected SOURCE_SHA CORE_WHEEL_SHA HOSTED_WHEEL_SHA")
        check(*sys.argv[1:])
    except (Blocked, ImportError, FileNotFoundError) as exc:
        status, observed = "blocked", {"reason": str(exc)}
    except (AssertionError, ValueError) as exc:
        status, observed = "failed", {"reason": str(exc)}
    except Exception as exc:
        status, observed = (
            "failed",
            {"reason": f"unhandled qualification result: {type(exc).__name__}"},
        )
    else:
        status, observed = "passed", {"two_real_seeded_threads": True}
    print(
        json.dumps(
            {"version": 1, "status": status, "observed": observed, "effects": []}
        )
    )
