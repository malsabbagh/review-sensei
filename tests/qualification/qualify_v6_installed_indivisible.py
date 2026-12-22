"""Qualify an installed reassessment: small target, and the same target plus indivisible evidence."""

import argparse
import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from tests.qualification.check_v6_cold_issue_comment_qa import (
    Blocked,
    attested_reads,
    bind,
)
from tests.qualification.v6_qualification_transport import (
    _git,
    _qualification_artifacts,
)

TARGET, EXTRA = "inventory.py", "warehouse_snapshot.py"
QUESTION = "Please confirm that selling more units than available leaves zero stock rather than a negative number."
REPLY = "The new nonnegative floor returns zero when the sale exceeds available stock."
WITNESS = "+    return max(0, stock - quantity)"
BEFORE = "def sell(stock, quantity):\n    return stock - quantity\n"
AFTER = "def sell(stock, quantity):\n" + WITNESS[1:] + "\n"
# Fixture data, not a product limit: one source line exceeds the installed evidence window.
LARGE = "SNAPSHOT = '" + "x" * 300_000 + "'\n"


def require(predicate, reason):
    if not predicate:
        raise ValueError(reason)


def state_hash(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def durable(pr):
    # Do not confuse GitHub check writes with transient processing reactions.
    return {
        key: state_hash(pr[key])
        for key in (
            "reviews",
            "comments",
            "review_comments",
            "review_threads",
            "check_runs",
            "reactions",
        )
    }


def prepare(case):
    (case.repo / TARGET).write_text(BEFORE)
    (case.repo / EXTRA).write_text("SNAPSHOT = 'old'\n")
    case.git("add", "--", TARGET, EXTRA)
    case.git("commit", "-qm", "Original stock inputs")
    base = case.base = case.git("rev-parse", "HEAD")
    (case.repo / TARGET).write_text(AFTER)
    (case.repo / EXTRA).write_bytes(LARGE.encode("utf-8"))
    case.git("add", "--", TARGET, EXTRA)
    case.git("commit", "-qm", "Floor remaining stock")
    head = case.first = case.git("rev-parse", "HEAD")
    paths = case.git("diff", "--name-only", base, head).splitlines()
    require(
        set(paths) == {TARGET, EXTRA},
        "incorrect changed Git inventory",
    )
    blobs = {
        p: [case.git("rev-parse", f"{rev}:{p}") for rev in (base, head)] for p in paths
    }
    require(
        all(old != new for old, new in blobs.values()),
        "Git did not change the required blob",
    )
    oid = blobs[EXTRA][1]
    require(
        _git(case.repo, "cat-file", "blob", oid) == LARGE.encode("utf-8"),
        "indivisible Git evidence changed",
    )
    return base, head, blobs


def seed(case, head):
    from review_sensei.human_assessment import finding_instance_fingerprint
    from review_sensei.models import ReviewComment

    anchor = dict(path=TARGET, side="RIGHT", line=2, body=QUESTION)
    scenario = {
        "findings": [
            dict(
                anchor,
                symbol="sell",
                defect_kind="calculation",
                severity="high",
                blocking=True,
            )
        ]
    }
    run, envelope = case.run_head(
        "Real initial review", head, scenario, run_id=87310, expect_hold=True
    )
    # The hold concerns final verdict verification. Publication has already
    # happened and must have a matching receipt and unresolved thread.
    require(
        run["outcome"]["status"] == "hold"
        and run["outcome"]["diagnostic"] == "v6_published_verdict_unverified",
        "seed did not stop at the published verdict hold",
    )
    (finding,) = envelope["findings"]
    (thread,) = run["pr"]["review_threads"]
    root = thread["comments"]["nodes"][0]
    review_id = root["pullRequestReview"]["databaseId"]
    require(
        finding["needs_human"] is True
        and all(finding[k] == v for k, v in anchor.items()),
        "wrong pending finding",
    )
    require(
        thread["isResolved"] is False
        and (thread["path"], thread["originalLine"], thread["diffSide"])
        == (TARGET, 2, "RIGHT")
        and root["originalCommit"]["oid"] == head
        and review_id == case.evidence[-1]["effect_id"]
        and any(
            e["kind"] == "inline_comment" and e["thread_id"] == thread["id"]
            for e in run["events"]
        ),
        "no matching thread published by the native review",
    )
    return finding_instance_fingerprint(ReviewComment(**anchor)), thread["id"], run


def response(fp):
    return {
        "reassessment_response": {
            "reply_body": "Checked the stock floor.",
            "assessments": [
                {
                    "fingerprint": fp,
                    "disposition": "addressed",
                    "rationale": "The updated calculation floors stock at zero.",
                    "reply_excerpt": REPLY,
                    "diff_excerpt": WITNESS,
                }
            ],
        }
    }


def verify_installation(result, pins):
    try:
        matches = (
            result["pid"] != os.getpid()
            and len(result["imports"]) == 2
            and all(
                Path(m).resolve().is_relative_to(Path(sys.prefix).resolve())
                for m in result["imports"]
            )
            and {k: v["sha256"] for k, v in result["artifacts"].items()} == pins
        )
    except (KeyError, TypeError, ValueError, OSError) as exc:
        raise Blocked("invalid installed candidate evidence") from exc
    if not matches:
        raise Blocked("expected the pinned installation in a separate process")


def replay_reaction(before, after, comment_id):
    # Read the actual creation from the host log, independently of ID allocation.
    previous = before["reaction_log"]
    current = after["reaction_log"]
    require(
        len(current) == len(previous) + 2 and current[: len(previous)] == previous,
        "unexpected replay reaction history",
    )
    created, removed = current[-2:]
    require(
        len(created) == 4
        and created[:3] == ["POST", "issues", comment_id]
        and type(created[3]) is int
        and created[3] > 0
        and removed == ["DELETE", "issues", comment_id, created[3]],
        "replay did not remove its own reaction",
    )
    return created[3]


def execute(case, base, head, comment, scenario, run_id):
    from tests.qualification.v6_qualification_transport import run_installed

    # Use the stock launcher harness directly. Independent observers can attach
    # to the actual child; this test does not replace their instrumentation.
    result = run_installed(
        launcher=case.launcher,
        repo=case.repo,
        state_dir=case.state,
        head=head,
        base=base,
        workflow_sha=case.workflow_sha,
        candidate_archives=case.candidate_archives,
        run_id=run_id,
        issue_comment=comment,
        scenario=scenario,
    )
    verify_installation(result, case.candidate_archives)
    # The worker checks both wheels before running. Re-read the local
    # installation after it exits, before accepting its reported identities.
    try:
        current = _qualification_artifacts(case.candidate_archives, case.workflow_sha)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise Blocked("cannot revalidate the installed archives") from exc
    if result["artifacts"] != current:
        raise Blocked("worker and local archive identities differ")
    infer = [e for e in result["events"] if e["kind"].startswith("infer")]
    require(
        len(infer) == result["outcome"]["model_calls_started"],
        "inference observations disagree",
    )
    return result, infer


def require_partial_check(run, head):
    outcome = run["outcome"]
    checks = [c for c in run["pr"]["check_runs"] if c["id"] == outcome["check_run_id"]]
    require(
        outcome["status"] == "completed"
        and outcome["check_conclusion"] == "action_required"
        and len(checks) == 1
        and checks[0]["head_sha"] == head
        and checks[0]["status"] == "completed"
        and checks[0]["conclusion"] == "action_required"
        and not any(r["state"] == "APPROVED" for r in run["pr"]["reviews"]),
        "target resolution must leave incomplete review coverage unapproved",
    )


def assess(case, base, head, blobs, fp, thread, large):
    from review_sensei_github.v6_maintainer_commands import load_v6_maintainer_state

    from tests.qualification.qualify_v6_installed_convergence import APP_ID

    comment = {
        "id": 96817,
        "permission": "write",
        "body": f"@reviewsensei reassess finding {fp} commit {head}\n{REPLY}",
    }
    if large:
        comment["body"] += "\nEvidence paths: " + json.dumps([EXTRA])
    scenario = response(fp)
    run, calls = execute(case, base, head, comment, scenario, 87311)
    for path in (TARGET, EXTRA) if large else (TARGET,):
        attested_reads(run["git_reads"], base, head, *blobs[path])
    (t,) = run["pr"]["review_threads"]
    require(t["id"] == thread, "target thread was replaced")
    resolved = [e["thread_id"] for e in run["events"] if e["kind"] == "resolve_thread"]
    assessed = load_v6_maintainer_state(
        run["pr"]["comments"], head_sha=head, expected_app_id=APP_ID
    ).reassessed_fingerprints_for_head(head)
    if large:
        require(
            not assessed,
            "the native ledger recorded clearance on an indivisible group",
        )
        require(
            run["rc"] != 0
            and run["outcome"]["diagnostic"] == "v6_reassessment_diff_does_not_fit"
            and not calls
            and t["isResolved"] is False
            and not resolved
            and not any(r["state"] == "APPROVED" for r in run["pr"]["reviews"]),
            "indivisible joint evidence did not hold before inference and clearance",
        )
    else:
        require(
            run["rc"] == 0
            and len(calls) == 1
            and calls[0]["kind"] == "infer_reassessment"
            and t["isResolved"] is True
            and resolved == [thread],
            "complete evidence did not resolve its own thread",
        )
        require(
            assessed == {fp},
            "the native ledger did not clear exactly the intended finding",
        )
        require_partial_check(run, head)
        packet = calls[0]["packet"]
        require(
            (packet["base_sha"], packet["head_sha"]) == (base, head)
            and set(packet["current_file_diffs"]) == {TARGET}
            and WITNESS in packet["current_file_diffs"][TARGET].splitlines(),
            "small request lost its bound literal change",
        )
        # Compare every context/deleted/added line, not only the witness.
        expected = case.git(
            "diff", "--no-ext-diff", "--no-textconv", base, head, "--", TARGET
        ).splitlines()
        actual = packet["current_file_diffs"][TARGET].splitlines()

        def hunk_body(lines):
            start = next(i for i, line in enumerate(lines) if line.startswith("@@ "))
            return lines[start:]

        require(
            hunk_body(actual) == hunk_body(expected),
            "the complete small Git hunk did not reach the native provider",
        )
        again, repeated = execute(case, base, head, comment, scenario, 87312)
        require(
            again["rc"] == 0
            and again["pid"] != run["pid"]
            and not repeated
            and durable(run["pr"]) == durable(again["pr"]),
            "replayed durable effect",
        )
        events = again["events"]
        reaction_id = replay_reaction(run["pr"], again["pr"], comment["id"])
        path = f"/repos/octo/repo/issues/comments/{comment['id']}/reactions"
        require(
            [(e["kind"], e["method"], e["path"], e["status"]) for e in events]
            == [
                ("other", "POST", path, 201),
                ("other", "DELETE", f"{path}/{reaction_id}", 204),
            ],
            "unexpected replay reactions or publication",
        )
    return {
        "terminal": {
            k: run["outcome"][k]
            for k in (
                "status",
                "head_sha",
                "base_sha",
                "diagnostic",
                "model_calls_started",
                "check_run_id",
                "check_conclusion",
                "approval_review_id",
                "published_review_verdict",
            )
            if k in run["outcome"]
        },
        "native_clearance": sorted(assessed),
        "model_calls": len(calls),
        "diagnostic": run["outcome"].get("diagnostic"),
        "resolved": t["isResolved"],
        "durable_after": durable(run["pr"]),
        "events": [e["kind"] for e in run["events"]],
        **(
            {}
            if large
            else {
                "replay_calls": len(repeated),
                "replay_reactions": [
                    {k: e[k] for k in ("method", "path", "status")} for e in events
                ],
            }
        ),
    }


def check_subject(case, base, head):
    require(
        case.git("rev-parse", "HEAD", "HEAD^").splitlines() == [head, base]
        and not case.git("status", "--porcelain=v1", "--untracked-files=all"),
        "the synthetic Git subject changed",
    )


def qualify(source, pins):
    from tests.qualification.qualify_v6_installed_finding_lifecycle import (
        InstalledHumanFinding,
    )

    case = InstalledHumanFinding()
    case.setUp()
    try:
        case.workflow_sha, case.candidate_archives, case.expect_check_ledger = (
            source,
            pins,
            True,
        )
        base, head, blobs = prepare(case)
        fp, thread, first = seed(case, head)
        seed_dir = case.state
        original = (seed_dir / "host.json").read_bytes()
        # Clone the actual PR + coordinator checkpoint, never hand-construct a
        # pending finding, approval, prior receipt or alternate source revision.
        dirs = [
            seed_dir.with_name(name) for name in ("small-evidence", "joint-evidence")
        ]
        for dest in dirs:
            shutil.copytree(seed_dir, dest)
        reports = []
        for large, dest in enumerate(dirs):
            require(
                (dest / "host.json").read_bytes() == original,
                "test arm did not start from the same persisted state",
            )
            case.state = dest
            check_subject(case, base, head)
            reports.append(assess(case, base, head, blobs, fp, thread, bool(large)))
            check_subject(case, base, head)
        require((seed_dir / "host.json").read_bytes() == original, "seed state changed")
        subject = {
            "base": base,
            "head": head,
            "blobs": blobs,
            "fingerprint": fp,
            "thread": thread,
            "seed_checkpoint_sha256": hashlib.sha256(original).hexdigest(),
            "seed_calls": first["outcome"]["model_calls_started"],
            "seed_diagnostic": first["outcome"]["diagnostic"],
            "review_id": case.evidence[-1]["effect_id"],
            "receipt": case.evidence[-1]["receipt"],
            "operation": case.evidence[-1]["operation"],
        }
        return subject, *reports
    finally:
        with contextlib.redirect_stdout(io.StringIO()):
            case.doCleanups()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("source", "core-sha256", "hosted-sha256"):
        parser.add_argument("--" + arg, required=True)
    args = parser.parse_args()
    pins = {
        "review-sensei": args.core_sha256,
        "review-sensei-github": args.hosted_sha256,
    }
    try:
        try:
            bind(args.source, pins)
            # The wheels bind the product. Also check the harness and test transports.
            dirty = subprocess.check_output(
                [
                    "git",
                    "status",
                    "--porcelain=v1",
                    "--untracked-files=all",
                    "--",
                    "tests",
                    "src",
                    "packages/python/review-sensei-github/src",
                ],
                stderr=subprocess.PIPE,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise Blocked("cannot verify the qualification source checkout") from exc
        if dirty:
            raise Blocked(
                "qualification requires clean test helpers and package source roots"
            )
        subject, small, joint = qualify(args.source, pins)
    except (Blocked, ImportError, FileNotFoundError) as exc:
        print(json.dumps({"status": "blocked", "reason": str(exc)}))
        return 2
    except (AssertionError, ValueError, KeyError, StopIteration) as exc:
        print(json.dumps({"status": "failed", "reason": str(exc)}))
        return 1
    print(
        json.dumps(
            {
                "status": "passed",
                "source": args.source,
                "archives": pins,
                "subject": subject,
                "small": small,
                "joint": joint,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    sys.dont_write_bytecode = True

    def offline(event, args):
        if event.startswith("socket."):
            raise RuntimeError("this installed qualification is offline")

    sys.addaudithook(offline)
    raise SystemExit(main())
