"""Offline acceptance: one real targeted maintainer reply exercises installed Git & Ollama plumbing.

Run using the installed QA interpreter, source commit, core and hosted wheel hashes.
No prewritten finding, review thread, operation marker, or fake production verdict.
"""

import contextlib
import io
import json
import os
import re
import runpy
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
CHECKER = Path(__file__).resolve()
ORIGINAL, CURRENT = "reserve_old.py", "reserve_current.py"
EVIDENCE = "+    return max(0, stock - sold)"
HUMAN = "The renamed function now explicitly floors the remaining units at zero."
QUESTION = "Please verify the renamed stock calculation never returns negative units when a sale exceeds available stock."
SUCCESS = {"verified_installed_targeted_reply": True, "missing_old_blob_held": True}


class QualificationBlocked(Exception):
    """A fixture or observer prerequisite was unavailable."""


class ProductFailure(Exception):
    """The installed operation contradicted an explicit acceptance criterion."""


def require_fixture(condition, reason):
    if not condition:
        raise QualificationBlocked(reason)


def require(condition, reason):
    if not condition:
        raise ProductFailure(reason)


def observe_child():
    # The signed Bash step enters the original installed launcher through its unchanged driver.
    request = Path(sys.argv[1]).resolve()
    job = Path(os.environ["RUNNER_TEMP"]).resolve()
    require_fixture(
        request == job / "request.json" and sys.argv[2:4] == ["run", "v6-run"],
        "unexpected child",
    )
    launcher = str(Path(sys.executable).parent / "review-sensei-github")
    driver = str(ROOT / "tests/qualification/v6_qualification_transport.py")
    provider_entry = "/review_sensei/providers/ollama.py"
    with (job / "target-http-observed.jsonl").open("x", encoding="utf8") as dest:

        def trace(frame, event, value):
            co = frame.f_code
            row = None
            if (
                event == "call"
                and co.co_filename == launcher
                and co.co_name == "<module>"
            ):
                row = {
                    "entry": sys.argv[1],
                    "event": sys.argv[sys.argv.index("--event") + 1],
                    "head": sys.argv[sys.argv.index("--head-sha") + 1],
                    "pid": os.getpid(),
                }
            elif (
                event == "call"
                and co.co_filename.endswith(provider_entry)
                and co.co_name == "complete"
                and Path(co.co_filename).is_relative_to(Path(sys.prefix))
            ):
                row = {"provider": "installed-ollama-complete"}
            elif (
                event == "return"
                and co.co_name == "request"
                and isinstance(value, tuple)
                and len(value) == 3
            ):
                path, method = frame.f_locals.get("path"), frame.f_locals.get("method")
                if isinstance(path, str) and method == "GET":
                    path = urlsplit(path).path
                    if re.fullmatch(
                        r"/repos/octo/repo/(?:compare/[a-f0-9]{40}\.\.\.[a-f0-9]{40}|git/(?:blobs|trees)/[a-f0-9]{40})",
                        path,
                    ):
                        row = {"method": method, "path": path, "status": value[0]}
            if row is not None:
                print(json.dumps(row), file=dest)

        sys.argv[0] = driver
        sys.setprofile(trace)
        try:
            runpy.run_path(driver, run_name="__main__")
        finally:
            sys.setprofile(None)


@contextlib.contextmanager
def observe_run(head):
    real = subprocess.run
    rows = []

    def capture(cmd, *args, **kw):
        env = kw.get("env") or {}
        if not env.get("V6_EXPECTED_PLAN_SHA"):
            return real(cmd, *args, **kw)
        require_fixture(
            env.get("GITHUB_EVENT_NAME") == "issue_comment"
            and env.get("HEAD_SHA") == head,
            "not the real issue-comment runner",
        )
        require_fixture(
            Path(cmd[0]).name == "bash"
            and cmd[1] == "-c"
            and "--require-published-verdict" in cmd[2],
            "not the signed workflow step",
        )
        req = Path(env["FIXTURE_REQUEST"]).resolve()
        require_fixture(
            req == Path(env["RUNNER_TEMP"]).resolve() / "request.json",
            "wrong fixture request",
        )
        kw = dict(kw, env=dict(env, FIXTURE_DRIVER=str(CHECKER)))
        result = real(cmd, *args, **kw)
        try:
            with (req.parent / "target-http-observed.jsonl").open(encoding="utf8") as f:
                rows.extend(json.loads(line) for line in f)
        except FileNotFoundError:
            # Preserve the workflow exit without exposing the scratch path.
            print(json.dumps({"workflow_exit": result.returncode}), file=sys.stderr)
            raise QualificationBlocked(
                "workflow ended without observation evidence"
            ) from None
        require_fixture(rows, "workflow produced no observation records")
        return result

    with patch.object(subprocess, "run", capture):
        yield rows


def check(source, core, hosted):
    sys.path.insert(0, str(ROOT))
    from review_sensei.human_assessment import finding_instance_fingerprint
    from review_sensei.models import ReviewComment
    from tests.qualification.check_v6_cold_issue_comment_qa import (
        Blocked as BindingBlocked,
    )
    from tests.qualification.check_v6_cold_issue_comment_qa import (
        attested_reads,
        bind,
    )
    from tests.qualification.qualify_v6_installed_finding_lifecycle import (
        InstalledHumanFinding,
    )
    from tests.qualification.v6_qualification_transport import run_installed

    pins = {"review-sensei": core, "review-sensei-github": hosted}
    try:
        bind(source, pins)
    except BindingBlocked:
        raise QualificationBlocked(
            "installed source or wheel binding unavailable"
        ) from None
    case = InstalledHumanFinding()
    with contextlib.redirect_stdout(io.StringIO()):
        case.setUp()
    try:
        case.workflow_sha, case.candidate_archives, case.expect_check_ledger = (
            source,
            pins,
            True,
        )
        lines = ["def remaining_stock(stock, sold):", "    return stock - sold", ""] + [
            f"KEEP_{i} = {i}" for i in range(38)
        ]
        (case.repo / ORIGINAL).write_text("\n".join(lines) + "\n", encoding="utf8")
        case.git("add", "--", ORIGINAL)
        case.git("commit", "-qm", "Existing reserve calculation")
        case.base = case.git("rev-parse", "HEAD")
        case.git("mv", ORIGINAL, CURRENT)
        lines[1] = EVIDENCE[1:]
        lines[-2] = "KEEP_36 = 136"
        (case.repo / CURRENT).write_text("\n".join(lines) + "\n", encoding="utf8")
        case.git("add", "--", CURRENT)
        case.git("commit", "-qm", "Rename reserve, enforce floor and revise constant")
        head = case.first = case.git("rev-parse", "HEAD")
        base = case.base
        old, new = [
            case.git("rev-parse", spec)
            for spec in (f"{base}:{ORIGINAL}", f"{head}:{CURRENT}")
        ]
        require_fixture(
            old != new
            and re.fullmatch(
                r"R\d+\t" + ORIGINAL + r"\t" + CURRENT,
                case.git("diff", "--name-status", "-M", base, head),
            ),
            "fixture failed to create edited rename",
        )
        rooted = case.state.parent
        seed = {
            "findings": [
                {
                    "path": CURRENT,
                    "line": 2,
                    "side": "RIGHT",
                    "symbol": "remaining_stock",
                    "body": QUESTION,
                    "defect_kind": "calculation",
                    "severity": "high",
                    "blocking": True,
                }
            ]
        }
        for i, negative in enumerate((False, True)):
            case.state = rooted / (
                "separate-pending" if negative else "initial-pending"
            )
            case.state.mkdir()
            result, envelope = case.run_head(
                "Fresh native review",
                head,
                seed,
                run_id=83542 + i * 3,
                expect_hold=True,
            )
            (thread,) = result["pr"]["review_threads"]
            (finding,) = envelope["findings"]
            require_fixture(
                finding["needs_human"] is True
                and finding["body"] == QUESTION
                and thread["path"] == CURRENT
                and not thread["isResolved"]
                and thread["comments"]["nodes"][0]["pullRequestReview"]["databaseId"]
                == case.evidence[-1]["effect_id"],
                "initial review did not organically publish the expected pending question",
            )
            ident = finding_instance_fingerprint(
                ReviewComment(
                    path=finding["path"],
                    line=finding["line"],
                    side=finding["side"],
                    body=finding["body"],
                )
            )
            scenario = {
                "reassessment_response": {
                    "reply_body": "Verified the nonnegative floor in the revised function.",
                    "assessments": [
                        {
                            "fingerprint": ident,
                            "disposition": "addressed",
                            "rationale": "The current max(0, ...) expression floors this calculation at zero.",
                            "reply_excerpt": HUMAN,
                            "diff_excerpt": EVIDENCE,
                        }
                    ],
                }
            }
            args = dict(
                launcher=case.launcher,
                repo=case.repo,
                state_dir=case.state,
                base=base,
                head=head,
                workflow_sha=source,
                run_id=83543 + i * 3,
                candidate_archives=pins,
                scenario=scenario,
                issue_comment={
                    "id": 96821 + i,
                    "body": f"@reviewsensei reassess finding {ident} commit {head}\n{HUMAN}",
                    "permission": "write",
                },
            )
            with observe_run(head) as raw:
                try:
                    r = run_installed(
                        **args, **({"fault": {"missing_blob": old}} if negative else {})
                    )
                except subprocess.CalledProcessError:
                    # A planner failure has no observed installed console entry.
                    require_fixture(
                        any(row.get("entry") == "v6-run" for row in raw),
                        "workflow did not reach the installed entry",
                    )
                    raise ProductFailure(
                        "installed targeted workflow exited without a result"
                    ) from None
            require_fixture(
                sum(
                    1
                    for x in raw
                    if x.get("entry") == "v6-run"
                    and x.get("event") == "issue_comment"
                    and x.get("head") == head
                    and x.get("pid") == r["pid"]
                )
                == 1,
                "physical installed event entry not bound",
            )
            observations = [x for x in raw if x.get("method") == "GET"]
            transport = r.get("git_reads") or []
            packets = [
                ev["packet"]
                for ev in r["events"]
                if ev.get("kind") == "infer_reassessment"
            ]
            traces = [x for x in raw if x.get("provider")]
            print(
                json.dumps(
                    {
                        "negative": negative,
                        "rc": r["rc"],
                        "diagnostic": r["outcome"].get("diagnostic"),
                        "pending_id": ident,
                        "root": thread["id"],
                        "raw_requests": len(observations),
                        "actual_provider_entries": len(traces),
                        "attempts": r["outcome"].get("model_calls_started"),
                        "event_kinds": [z["kind"] for z in r["events"]],
                        "candidate": source,
                    }
                ),
                file=sys.stderr,
            )
            if not negative:
                require(
                    packets and traces,
                    "installed targeted reply never reached the qualified provider",
                )
                require(
                    len(packets) == len(traces) == 1
                    and r["rc"] == 0
                    and r["outcome"].get("model_calls_started") == 1,
                    "unexpected targeted operation or provider count",
                )
                try:
                    attested_reads(transport, base, head, old, new)
                    attested_reads(observations, base, head, old, new)
                except ValueError:
                    raise ProductFailure(
                        "installed immutable Git reads did not match the subject"
                    ) from None
                packet = packets[0]
                require(
                    packet["base_sha"] == base
                    and packet["head_sha"] == head
                    and set(packet["current_file_diffs"]) == {CURRENT},
                    "normalized native input lost its frozen subject",
                )
                diff = packet["current_file_diffs"][CURRENT]
                require(
                    EVIDENCE in diff.splitlines()
                    and "+KEEP_36 = 136" in diff.splitlines()
                    and "-    return stock - sold" in diff.splitlines()
                    and len([x for x in diff.splitlines() if x.startswith("@@")]) == 2,
                    "normalized native input missing genuine changed lines/hunks",
                )
                require(
                    [
                        e["thread_id"]
                        for e in r["events"]
                        if e["kind"] == "resolve_thread"
                    ]
                    == [thread["id"]]
                    and any(
                        t["id"] == thread["id"] and t["isResolved"]
                        for t in r["pr"]["review_threads"]
                    ),
                    "the matching organically generated thread was not resolved",
                )
            else:
                expected_get = {
                    "method": "GET",
                    "path": f"/repos/octo/repo/git/blobs/{old}",
                    "status": 404,
                }
                require(
                    expected_get in transport and expected_get in observations,
                    "unavailable old immutable blob did not return an observable 404",
                )
                require(
                    r["rc"] != 0
                    and r["outcome"].get("diagnostic")
                    in {
                        "v6_diff_inventory_incomplete",
                        "v6_reassessment_diff_unverified",
                    }
                    and r["outcome"].get("model_calls_started") == 0
                    and not traces
                    and not packets
                    and all(
                        e["kind"] != "resolve_thread"
                        and not e["kind"].startswith("infer")
                        for e in r["events"]
                    )
                    and len(r["pr"]["review_threads"]) == 1
                    and not r["pr"]["review_threads"][0]["isResolved"],
                    "missing Git could infer, resolve, or fail for another reason",
                )
    finally:
        with contextlib.redirect_stdout(io.StringIO()):
            case.doCleanups()


def verdict(args):
    try:
        check(*args)
    except QualificationBlocked as exc:
        return "blocked", {"reason": exc.args[0]}
    except ProductFailure as exc:
        return "failed", {"reason": exc.args[0]}
    except Exception:
        # Never use a traceback, scratch path or fixture bytes as public evidence.
        return "blocked", {"reason": "targeted qualification could not be completed"}
    return "passed", SUCCESS


if __name__ == "__main__":
    sys.dont_write_bytecode = True

    def offline(event, args):
        if event.startswith("socket."):
            raise RuntimeError("network is disabled for this offline fixture")

    sys.addaudithook(offline)
    if len(sys.argv) > 3 and sys.argv[2:4] == ["run", "v6-run"]:
        observe_child()
    else:
        status, obs = verdict(sys.argv[1:])
        print(
            json.dumps({"version": 1, "status": status, "observed": obs, "effects": []})
        )
