"""Native QA oracle for a cold issue-comment rescan against an offline synthetic PR.

From the product checkout, use the installed QA interpreter with SOURCE_SHA CORE_SHA
HOSTED_SHA. Only positive evidence from an actual PR write counts, not an event label.
"""

import contextlib
import hashlib
import io
import json
import os
import re
import runpy
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
SOURCE_ID, BODY = 80311, "@reviewsensei rescan"
API = "/repos/octo/repo"
OID = "[0-9a-f]{40}"


class Blocked(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def traced_driver():
    """Trace the original child: observe real Git replies and the installed console's entry."""
    driver = Path(os.environ["COLD_QA_DRIVER"]).resolve()
    require(
        driver.is_relative_to(ROOT / "tests" / "qualification"),
        "unexpected fixture driver",
    )
    launcher = str(Path(sys.executable).parent / "review-sensei-github")
    reader = str(ROOT / "tests/qualification/v6_qualification_transport.py")
    with Path(os.environ["COLD_QA_TRACE"]).open("a", encoding="utf-8") as dest:

        def observe(frame, event, value):
            code = frame.f_code
            if (
                event == "call"
                and code.co_filename == launcher
                and code.co_name == "<module>"
            ):
                argv = sys.argv
                fields = {
                    flag: argv[argv.index(flag) + 1]
                    for flag in ("--event", "--head-sha")
                }
                require(
                    "--require-published-verdict" in argv and argv[1] == "v6-run",
                    "not the pinned v6 entry",
                )
                print(
                    json.dumps(
                        {
                            "entry": fields,
                            "pid": os.getpid(),
                            "sha": sha(Path(launcher).read_bytes()),
                        }
                    ),
                    file=dest,
                )
            elif (
                event == "return"
                and code.co_filename == reader
                and code.co_qualname == "_git_reader.<locals>.read"
                and isinstance(value, tuple)
            ):
                call = frame.f_locals["call"]
                path = urlsplit(call["path"]).path
                if "/compare/" in path or "/git/" in path:
                    # Never copy request headers, body, user text, query parameters or credentials.
                    print(
                        json.dumps(
                            {"method": call["method"], "path": path, "status": value[0]}
                        ),
                        file=dest,
                    )

        sys.argv[0] = str(driver)
        sys.setprofile(observe)
        try:
            runpy.run_path(str(driver), run_name="__main__")
        finally:
            sys.setprofile(None)


def bind(source, pins):
    import review_sensei_github

    import review_sensei

    if (
        Path.cwd().resolve() != ROOT
        or subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True
        ).strip()
        != source
    ):
        raise Blocked("checkout differs from requested source")
    if not all(
        Path(m.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
        for m in (review_sensei, review_sensei_github)
    ):
        raise Blocked("expected installed product packages")
    sys.path.insert(0, str(ROOT))
    from tests.qualification.v6_qualification_transport import _qualification_artifacts

    try:
        _qualification_artifacts(pins, source)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise Blocked("installed wheel or exact candidate source mismatch") from exc


@contextlib.contextmanager
def observe_jobs(jobs, launcher, head, source):
    """Attach an observer to the real child without replacing any product code or responses."""
    real = subprocess.run
    workflow = subprocess.check_output(
        ["git", "show", f"{source}:.github/workflows/review-sensei-v6.yml"],
        cwd=ROOT,
        text=True,
    )
    step = workflow.partition("      - name: Run ReviewSensei v6 review\n")[2]
    expected_sh = textwrap.dedent(
        step.partition("        run: |\n")[2].split("\n      - name:", 1)[0]
    )
    require(
        "--require-published-verdict" in expected_sh,
        "pinned workflow review step absent",
    )

    def observe(argv, *args, **kw):
        env = kw.get("env") or {}
        if "FIXTURE_REQUEST" not in env:
            return real(argv, *args, **kw)
        phase = "run" if env.get("V6_EXPECTED_PLAN_SHA") else "plan"
        if phase == "run":
            require(
                Path(argv[0]).name == "bash" and argv[1:] == ["-c", expected_sh],
                "runner did not execute the pinned workflow review step",
            )
        else:
            require(
                Path(argv[0]).samefile(launcher.with_name("python")),
                "planner did not start in the selected installed interpreter",
            )
        require(
            env.get("GITHUB_EVENT_NAME") == env.get("EVENT_KIND") == "issue_comment"
            and env.get("GITHUB_REF") == "refs/heads/main",
            "cold job was not given the issue-comment default-branch context",
        )
        require(
            env.get("HEAD_SHA") == (head if phase == "run" else ""),
            "caller supplied a head or runner lost its verified head",
        )
        requested = json.loads(Path(env["FIXTURE_REQUEST"]).read_text())["launcher"]
        require(
            Path(requested).samefile(launcher), "different installed launcher selected"
        )
        job = {"phase": phase, "launcher_sha256": sha(Path(requested).read_bytes())}
        jobs.append(job)

        def event():
            raw = Path(env["GITHUB_EVENT_PATH"]).read_bytes()
            payload = json.loads(raw)
            comment = payload.get("comment", {})
            require(
                payload.get("action") == "created"
                and payload.get("issue", {}).get("number") == 12
                and isinstance(payload["issue"].get("pull_request"), dict)
                and comment.get("id") == SOURCE_ID
                and comment.get("body") == BODY,
                "raw GitHub event did not bind the selected new PR comment",
            )
            job["event_sha256"] = sha(raw)

        if phase == "run":
            event()
            with tempfile.TemporaryDirectory() as scratch:
                path = Path(scratch) / "trace.jsonl"
                observed_env = dict(
                    env,
                    FIXTURE_DRIVER=str(Path(__file__).resolve()),
                    COLD_QA_DRIVER=env["FIXTURE_DRIVER"],
                    COLD_QA_TRACE=str(path),
                )
                result = real(argv, *args, **{**kw, "env": observed_env})
                require(path.is_file(), "no observations from the cold runner")
                rows = [json.loads(s) for s in path.read_text().splitlines()]
                entries = [r for r in rows if "entry" in r]
                require(
                    len(entries) == 1
                    and entries[0]["entry"]
                    == {"--event": "issue_comment", "--head-sha": head}
                    and entries[0]["sha"] == job["launcher_sha256"],
                    "physical console entry or argv did not match",
                )
                job["entry_pid"] = entries[0]["pid"]
                job["wire_reads"] = [r for r in rows if "entry" not in r]
                return result
        # The stock planner writes its public reason to stderr on a refusal.
        with tempfile.TemporaryFile() as stderr:
            try:
                return real(argv, *args, **{**kw, "stderr": stderr})
            finally:
                event()
                stderr.seek(0)
                job["permission_refused"] = (
                    b"v6_rescan_permission_unverified" in stderr.read()
                )

    with patch.object(subprocess, "run", observe):
        yield


def attested_reads(rows, base, head, base_blob, head_blob):
    require(isinstance(rows, list) and bool(rows), "no immutable Git request evidence")
    route = re.compile(rf"{API}/(?:compare/{OID}\.\.\.{OID}|git/(?:blobs|trees)/{OID})")
    for r in rows:
        require(
            isinstance(r, dict)
            and set(r) == {"method", "path", "status"}
            and r["method"] == "GET"
            and isinstance(r["path"], str)
            and route.fullmatch(r["path"])
            and type(r["status"]) is int,
            "immutable trace retained an unexpected route, body, header or query",
        )
    observed = {(r["path"], r["status"]) for r in rows}
    required = [
        f"compare/{base}...{head}",
        f"git/trees/{base}",
        f"git/trees/{head}",
        f"git/blobs/{base_blob}",
        f"git/blobs/{head_blob}",
    ]
    require(
        all((f"{API}/{path}", 200) in observed for path in required),
        "raw Git reads missed the pinned compare, a tree, or an independently derived blob",
    )
    return sorted(observed)


def native_effect(output, head):
    from review_sensei_github.v6_recovery_ledger import (
        CompletionReceiptRecord,
        WriteIntentRecord,
        extract_v6_record_markers,
        verify_app_authored_record,
    )

    from tests.github.test_v6_one_writer_runner import APP_ID

    op = f"v6:101:12:rescan:{SOURCE_ID}"
    pr, outcome = output["pr"], output["outcome"]
    require(
        output["pid"] != os.getpid()
        and output["rc"] == 0
        and output["plan"]["head_sha"] == head
        and output["plan"]["enabled"] == "true"
        and outcome["status"] == "completed"
        and outcome.get("published_review_verdict") == 0,
        "installed run did not complete with the verified clean verdict",
    )
    require(
        any(e.get("kind") == "infer_review" for e in output["events"]),
        "fixture did not see the installed client issue an ordinary review request",
    )
    records = [
        r
        for c in pr["comments"]
        if verify_app_authored_record(c, expected_app_id=APP_ID)
        for r in extract_v6_record_markers(c["body"], strict=False)
        if r.operation_id == op
    ]
    intents = [
        r
        for r in records
        if isinstance(r, WriteIntentRecord)
        and r.effect_kind == "pr_review_publish"
        and r.pr_head_sha == head
    ]
    require(
        len(intents) == 1,
        "no unique native write intent for the rescan source ID and head",
    )
    linked = [
        r
        for r in records
        if isinstance(r, CompletionReceiptRecord)
        and r.payload_sha256 == intents[0].payload_sha256
        and r.writer_epoch == intents[0].writer_epoch
    ]
    require(len(linked) == 1, "rescan write has no unique matching App receipt")
    native = [
        r
        for r in pr["reviews"]
        if verify_app_authored_record(r, expected_app_id=APP_ID)
        and r.get("commit_id") == head
    ]
    require(
        any(
            r["id"] == linked[0].github_effect_id and r["state"] == "COMMENTED"
            for r in native
        )
        and any(
            r["id"] == outcome.get("approval_review_id") and r["state"] == "APPROVED"
            for r in native
        ),
        "rescan receipt and native reviews do not match the frozen commit",
    )
    require(
        any(
            c["id"] == outcome.get("check_run_id")
            and c["name"] == "ReviewSensei"
            and c["head_sha"] == head
            and c["conclusion"] == "success"
            for c in pr["check_runs"]
        ),
        "no matching successful native check",
    )
    return {
        "operation": op,
        "comment_review_id": linked[0].github_effect_id,
        "approval_id": outcome["approval_review_id"],
        "check_id": outcome["check_run_id"],
    }


def check(source, pins):
    from tests.qualification.qualify_v6_installed_convergence import (
        BASE,
        FILE,
        InstalledPRCase,
    )

    try:
        from tests.qualification.v6_qualification_issue_comment import run_issue_comment
    except ModuleNotFoundError as exc:
        if exc.name != "tests.qualification.v6_qualification_issue_comment":
            raise
        from tests.qualification.v6_qualification_transport import (
            run_installed as run_issue_comment,
        )

    c = InstalledPRCase()
    c.setUp()
    try:
        clean = (
            BASE
            + "\n\ndef total_price(unit_price, quantity):\n    return unit_price * quantity\n"
        )
        head = c.commit(clean, "QA regular-price snapshot")
        # A snapshot is immutable even when a different working copy is on disk.
        oids = [c.git("rev-parse", f"{rev}:{FILE}") for rev in (c.base, head)]
        (c.repo / FILE).write_text(
            "Uncommitted text is outside both requested trees.\n"
        )
        evidence = {
            "base": c.base,
            "head": head,
            "source_id": SOURCE_ID,
            "wheels": pins,
        }
        for role in ("write", "read"):
            jobs = []
            remote = c.state / role
            with observe_jobs(jobs, c.launcher, head, source):
                try:
                    out = run_issue_comment(
                        launcher=c.launcher,
                        repo=c.repo,
                        state_dir=remote,
                        head=head,
                        base=c.base,
                        run_id=80561,
                        scenario={},
                        workflow_sha=source,
                        candidate_archives=pins,
                        issue_comment={
                            "id": SOURCE_ID,
                            "body": BODY,
                            "permission": role,
                        },
                    )
                except TypeError as exc:
                    if "unexpected keyword argument 'issue_comment'" in str(exc):
                        raise ValueError(
                            "installed cold issue-comment input is absent"
                        ) from None
                    raise
                except subprocess.CalledProcessError:
                    if role == "write":
                        raise ValueError(
                            "authorized installed workflow process failed"
                        ) from None
            if role == "read":
                require(
                    len(jobs) == 1
                    and jobs[0]["phase"] == "plan"
                    and jobs[0]["permission_refused"],
                    "read-only rescan was not refused by the real planner before execution",
                )
                if (ledger := remote / "host.json").is_file():
                    denied = json.loads(ledger.read_text())["pr"]
                    require(
                        not any(
                            denied[k] for k in ("reviews", "check_runs", "comments")
                        ),
                        "read-only rescan changed the synthetic remote",
                    )
            else:
                require(
                    [j["phase"] for j in jobs] == ["plan", "run"]
                    and jobs[0]["event_sha256"] == jobs[1]["event_sha256"],
                    "fresh planner and runner did not receive the same raw event",
                )
                evidence["git_reads"] = attested_reads(
                    out.get("git_reads"), c.base, head, *oids
                )
                require(
                    out["pid"] == jobs[1]["entry_pid"]
                    and evidence["git_reads"]
                    == attested_reads(jobs[1].pop("wire_reads"), c.base, head, *oids),
                    "reported reads or process did not match the observed installed console",
                )
                evidence["native"] = native_effect(out, head)
            evidence[role + "_jobs"] = jobs
        # Native QA retains stderr as a digest-bound artifact. Never dump argv, environment,
        # headers, payloads, human text or bearer values from the underlying fixtures.
        print(json.dumps(evidence, sort_keys=True), file=sys.stderr)
    finally:
        with contextlib.redirect_stdout(io.StringIO()):
            c.doCleanups()


if __name__ == "__main__":
    sys.dont_write_bytecode = True

    def offline(name, _args):
        if name.startswith("socket."):
            raise ValueError("no network is permitted for this qualification")

    sys.addaudithook(offline)
    if sys.argv[2:3] == ["run"] and "COLD_QA_DRIVER" in os.environ:
        traced_driver()
        raise SystemExit(0)
    try:
        source, core, hosted = sys.argv[1:]
        pins = {"review-sensei": core, "review-sensei-github": hosted}
        bind(source, pins)
        check(source, pins)
    except (Blocked, ImportError, FileNotFoundError) as exc:
        status, observed = "blocked", {"reason": str(exc)}
    except (ValueError, AssertionError) as exc:
        status, observed = "failed", {"reason": str(exc)}
    except Exception as exc:
        status, observed = "failed", {"reason": f"unexpected {type(exc).__name__}"}
    else:
        status, observed = "passed", {"cold_issue_comment_verified": True}
    print(
        json.dumps(
            {"version": 1, "status": status, "observed": observed, "effects": []}
        )
    )
