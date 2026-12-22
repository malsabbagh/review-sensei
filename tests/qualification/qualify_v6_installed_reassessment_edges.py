"""Qualify two real inline findings against a complete, jointly required rename and deletion.

The actual installed workflow and modules run offline. GitHub and inference responses
are synthetic. Evidence comes from the stock signed workflow's installed subprocess
and its Git / provider transport receipts; independent profiling remains available.
"""

from __future__ import annotations

import contextlib
import io
import json
import re
import shutil
from pathlib import Path

from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment
from tests.qualification.check_v6_cold_issue_comment_qa import Blocked, bind
from tests.qualification.check_v6_installed_targeted_transport_qa import (
    CURRENT,
    EVIDENCE,
    HUMAN,
    ORIGINAL,
    QUESTION,
)
from tests.qualification.qualify_v6_installed_finding_lifecycle import (
    InstalledHumanFinding,
)
from tests.qualification.v6_qualification_transport import (
    _changed_files,
    _git,
    _qualification_artifacts,
    run_installed,
)

DELETED = "obsolete_stock.rule"
LEFT_WITNESS = "-allow_negative = true"
LEFT_QUESTION = "Please confirm the removed stock override no longer permits negative inventory when a sale exceeds the reserve."
ANSWER = "The deprecated exception permitting negative stock is deleted. The renamed reserve now explicitly floors the remainder at zero."


def require(value, message):
    if not value:
        raise ValueError(message)


def _hunks(rendered):
    """Compare Git's immutable hunk coordinates and every line, not optional function labels."""
    result = []
    for line in rendered.splitlines():
        header = re.fullmatch(r"(@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@).*", line)
        if header:
            result.append([header[1]])
        elif result:
            result[-1].append(line)
    return result


def _subjects(case):
    lines = ["def remaining_stock(stock, sold):", "    return stock - sold", ""] + [
        f"RESERVE_KEY_{i:02d} = {i}" for i in range(42)
    ]
    (case.repo / ORIGINAL).write_text("\n".join(lines) + "\n", encoding="utf-8")
    (case.repo / DELETED).write_text(
        "policy_version = obsolete\nallow_negative = true\n", encoding="utf-8"
    )
    case.git("add", "--", ORIGINAL, DELETED)
    case.git("commit", "-qm", "Record original reserve and exception")
    case.base = case.git("rev-parse", "HEAD")
    case.git("mv", ORIGINAL, CURRENT)
    case.git("rm", "--", DELETED)
    lines[1], lines[-2] = EVIDENCE[1:], "RESERVE_KEY_40 = 140"
    (case.repo / CURRENT).write_text("\n".join(lines) + "\n", encoding="utf-8")
    case.git("add", "--", CURRENT)
    case.git("commit", "-qm", "Strengthen renamed reserve and retire exception")
    case.first = case.git("rev-parse", "HEAD")
    base, head = case.base, case.first
    blobs = {
        path: case.git("rev-parse", f"{which}:{path}")
        for which, path in ((base, ORIGINAL), (head, CURRENT), (base, DELETED))
    }
    expected = {}
    for name, paths in ((CURRENT, [ORIGINAL, CURRENT]), (DELETED, [DELETED])):
        rendered = _git(
            case.repo,
            "diff",
            "--no-ext-diff",
            "--text",
            "--no-color",
            "-M",
            base,
            head,
            "--",
            *paths,
        )
        expected[name] = _hunks(rendered.decode("utf-8"))
    require(
        len(expected[CURRENT]) == 2 and len(expected[DELETED]) == 1,
        "fixture did not produce distinct rename and deletion hunks",
    )
    return blobs, expected


def _seed(case):
    wanted = {CURRENT: ("RIGHT", QUESTION), DELETED: ("LEFT", LEFT_QUESTION)}
    findings = [
        {
            "path": path,
            "line": 2,
            "side": side,
            "body": question,
            "symbol": "remaining_stock" if path == CURRENT else "allow_negative",
            "defect_kind": "calculation",
            "severity": "high",
            "blocking": True,
        }
        for path, (side, question) in wanted.items()
    ]
    initial, envelope = case.run_head(
        "seed both genuine inline review threads",
        case.first,
        {"findings": findings},
        run_id=90501,
        expect_hold=True,
    )
    threads = {t["path"]: t for t in initial["pr"]["review_threads"]}
    rows = {f["path"]: f for f in envelope["findings"]}
    require(
        len(initial["pr"]["review_threads"]) == len(envelope["findings"]) == len(wanted)
        and set(threads) == set(rows) == set(wanted),
        "ordinary review failed to publish both native inline roots",
    )
    ids = {}
    original_review = case.evidence[-1]["effect_id"]
    for path, (side, question) in wanted.items():
        t, f = threads[path], rows[path]
        (root,) = t["comments"]["nodes"]
        require(
            not t["isResolved"]
            and f["needs_human"]
            and f["side"] == side
            and f["line"] == 2
            and f["body"] == question,
            "unexpected original finding",
        )
        require(
            root["pullRequestReview"]["databaseId"] == original_review
            and root["originalCommit"]["oid"] == case.first,
            "finding is not backed by the original review",
        )
        fp = finding_instance_fingerprint(
            ReviewComment(path=path, line=f["line"], side=side, body=question)
        )
        ids[path] = {"thread": t["id"], "fingerprint": fp}
    require(
        len({v["thread"] for v in ids.values()}) == 2,
        "two different native threads required",
    )
    return initial, ids, original_review


def _reply(case, target, roots, comment_id, *, grouped):
    text = (
        ANSWER
        if grouped
        else (
            HUMAN
            if target == CURRENT
            else "The retired rule that explicitly permitted negative stock has been deleted."
        )
    )
    body = f"@reviewsensei reassess finding {roots[target]['fingerprint']} commit {case.first}\n{text}"
    if grouped:
        other = DELETED if target == CURRENT else CURRENT
        body += f"\nEvidence paths: {json.dumps([other])}"
    return {"id": comment_id, "permission": "write", "body": body}, text


def _run(case, state, comment, scenario, fault=None):
    # Do not wrap the process or replace its Python profiler/driver: external
    # QASensei observers must be able to see the real installed entry.
    return run_installed(
        launcher=case.launcher,
        repo=case.repo,
        state_dir=state,
        base=case.base,
        head=case.first,
        run_id=90502,
        scenario=scenario,
        workflow_sha=case.workflow_sha,
        candidate_archives=case.candidate_archives,
        issue_comment=comment,
        fault=fault,
    )


def _packets(result):
    return [x["packet"] for x in result["events"] if x["kind"] == "infer_reassessment"]


def _read(result, blob, status):
    wanted = {
        "method": "GET",
        "path": f"/repos/octo/repo/git/blobs/{blob}",
        "status": status,
    }
    return wanted in result.get("git_reads", [])


def _states(result):
    threads = result["pr"]["review_threads"]
    states = {x["id"]: x["isResolved"] for x in threads}
    require(len(states) == len(threads), "duplicated native review-thread identity")
    return states


def _durable(pr):
    # The operation has a transient processing reaction that consumes an ID.
    return {k: v for k, v in pr.items() if k not in {"_next_id", "reaction_log"}}


def _verify_native_hunks(packet, key, base, head, expected):
    require(
        packet.get("base_sha") == base and packet.get("head_sha") == head,
        "wrong native packet subject",
    )
    evidence = packet.get(key)
    require(
        isinstance(evidence, dict) and set(evidence) == set(expected),
        "native packet lacks the required literal files",
    )
    require(
        all(
            isinstance(d, str) and _hunks(d) == expected[p] for p, d in evidence.items()
        ),
        "inferred evidence omitted or changed a required hunk",
    )


def _verify_replay(first, replay, comment_id):
    require(
        replay["rc"] == 0
        and replay["pid"] != first["pid"]
        and len(_packets(replay)) == replay["outcome"]["model_calls_started"] == 0
        and _durable(first["pr"]) == _durable(replay["pr"]),
        "duplicate inference or durable effect on replay",
    )
    # These counters/log entries are the only expected mutable values.
    before, after = first["pr"], replay["pr"]
    new_id = before["_next_id"]
    expected_log = [
        ["POST", "issues", comment_id, new_id],
        ["DELETE", "issues", comment_id, new_id],
    ]
    require(
        after["reaction_log"] == before["reaction_log"] + expected_log
        and after["_next_id"] == new_id + 1,
        "replay reactions or allocated IDs did not match",
    )
    end = f"/repos/octo/repo/issues/comments/{comment_id}/reactions"
    actions = [
        (e.get("method"), e.get("status"), e.get("path")) for e in replay["events"]
    ]
    require(
        actions == [("POST", 201, end), ("DELETE", 204, f"{end}/{new_id}")],
        "unexpected replay effect",
    )


def _control(case, paths, blobs, expected, roots, native_review, index, *, grouped):
    target = paths[0]
    ident = roots[target]
    opened = {roots[p]["thread"]: False for p in paths}
    final = {**opened, ident["thread"]: True}
    comment, answer = _reply(case, target, roots, 98321 + index, grouped=grouped)

    def snapshot(name):
        return shutil.copytree(case.state, case.state.parent / f"{index}-{name}")

    # Single-path and joint assessments expose distinct native packet shapes.
    # Never invent one field by copying the other; compare each to real Git.
    key = "literal_patches" if grouped else "current_file_diffs"
    required_paths = set(paths) if grouped else {target}
    blob_names = (
        set(blobs)
        if grouped
        else ({ORIGINAL, CURRENT} if target == CURRENT else {DELETED})
    )
    witnesses = {CURRENT: EVIDENCE, DELETED: LEFT_WITNESS}
    assessment = {
        "fingerprint": ident["fingerprint"],
        "disposition": "addressed",
        "rationale": answer,
        "reply_excerpt": answer,
        "diff_excerpt": witnesses[target],
    }
    response = {
        "reply_body": "The immutable diff confirms the explanation.",
        "assessments": [assessment],
    }
    prior = None
    if grouped:
        dry = _run(case, snapshot("unmatched"), comment, {})
        require(
            _states(dry) == opened
            and [r["id"] for r in dry["pr"]["reviews"]] == [native_review]
            and len(_packets(dry)) == dry["outcome"]["model_calls_started"] == 1,
            "an unmatched group changed a thread or skipped real reassessment",
        )
        (prior,) = _packets(dry)
        response["group_sha256"] = prior["group_sha256"]
        assessment["path_witnesses"] = witnesses
    scenario = {"reassessment_response": response}
    state = snapshot("positive")
    good = _run(case, state, comment, scenario)
    (pkt,) = _packets(good)
    require(
        good["rc"] == 0
        and len(_packets(good)) == good["outcome"]["model_calls_started"] == 1,
        "positive did not use exactly one installed inference",
    )
    require(prior is None or prior == pkt, "configured and unconfigured groups differ")
    _verify_native_hunks(
        pkt, key, case.base, case.first, {p: expected[p] for p in required_paths}
    )
    require(
        all(_read(good, blobs[p], 200) for p in blob_names),
        "not every indispensable immutable side was actually read",
    )
    require(
        _states(good) == final
        and [e["thread_id"] for e in good["events"] if e["kind"] == "resolve_thread"]
        == [ident["thread"]],
        "verification cleared the wrong native root",
    )
    require(
        [r["id"] for r in good["pr"]["reviews"]] == [native_review],
        "partial clearance cannot add an approval or replace original review",
    )
    replay = _run(case, state, comment, scenario)
    _verify_replay(good, replay, comment["id"])
    old_blob = blobs[DELETED if grouped or target == DELETED else ORIGINAL]
    lost = _run(
        case, snapshot("unavailable"), comment, scenario, {"missing_blob": old_blob}
    )
    require(
        _read(lost, old_blob, 404),
        "missing deleted source not physically observed",
    )
    require(
        lost["rc"] != 0
        and lost["outcome"]["diagnostic"]
        in {"v6_diff_inventory_incomplete", "v6_reassessment_diff_unverified"}
        and len(_packets(lost)) == lost["outcome"]["model_calls_started"] == 0
        and _states(lost) == opened,
        "unverified evidence was assessed or cleared",
    )
    require(
        [r["id"] for r in lost["pr"]["reviews"]] == [native_review]
        and not any(e["kind"] == "resolve_thread" for e in lost["events"]),
        "blocked arm changed the native review",
    )
    lost["missing_gets"] = [x for x in lost["git_reads"] if x["status"] == 404]
    return good, replay, lost


def _export_fixture(case, destination: Path):
    # case.git runs in the disposable consumer. Resolve relative destinations
    # against the caller before invoking Git and keep local paths out of reflogs.
    export = destination.absolute()
    case.git(
        "clone",
        "--quiet",
        "--no-local",
        "--no-hardlinks",
        "--no-recurse-submodules",
        "--config",
        "core.logAllRefUpdates=false",
        "--",
        str(case.repo),
        str(export),
    )
    _git(export, "remote", "remove", "origin")
    require(
        _git(export, "rev-parse", "HEAD").decode().strip() == case.first,
        "exported checkout points to the wrong head",
    )


def qualify(source, pins, destination: Path):
    # bind() verifies HEAD and both installed module origins. Its transport also
    # checks every wheel's enabled runtime member against its immutable source.
    bind(source, pins)
    artifacts = _qualification_artifacts(pins, source)
    try:
        destination.mkdir(exist_ok=False)
    except OSError as exc:
        raise Blocked("proof destination must be a new writable directory") from exc
    case = InstalledHumanFinding()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            case.setUp()
        case.workflow_sha, case.candidate_archives, case.expect_check_ledger = (
            source,
            pins,
            True,
        )
        blobs, expected = _subjects(case)
        before = {
            x["filename"]: x for x in _changed_files(case.repo, case.base, case.first)
        }
        require(
            before[CURRENT].get("previous_filename") == ORIGINAL
            and before[CURRENT]["status"] == "renamed"
            and before[DELETED]["status"] == "removed"
            and LEFT_WITNESS in before[DELETED]["patch"].splitlines(),
            "fixture does not expose an ordinary inline LEFT anchor",
        )
        seed, roots, native_review = _seed(case)
        # GitHub can omit the per-file REST patch on a later read of the same
        # immutable endpoints. Change only this disposable fixture's rendering
        # attribute after the real ordinary review; do not change any object or
        # synthesize a thread. The model must recover the omitted deletion.
        attributes = case.repo / ".git" / "info" / "attributes"
        with attributes.open("x", encoding="utf-8") as attr:
            print(f"{DELETED} -diff", file=attr)
        after = {
            x["filename"]: x for x in _changed_files(case.repo, case.base, case.first)
        }
        require(
            after[DELETED]["patch"] == ""
            and case.git("rev-parse", "HEAD") == case.first
            and all(
                case.git(
                    "rev-parse", f"{case.first if p == CURRENT else case.base}:{p}"
                )
                == b
                for p, b in blobs.items()
            ),
            "REST rendering changed an immutable fixture subject",
        )
        records = {
            "source": source,
            "artifacts": artifacts,
            "base": case.base,
            "head": case.first,
            "seed": seed,
            "original_review": native_review,
            "roots": roots,
            "blobs": blobs,
            "expected_hunks": expected,
            "rest_deleted_patch": {
                "during_seed": before[DELETED]["patch"],
                "during_reassessment": after[DELETED]["patch"],
            },
        }
        for grouped in (False, True):
            rows = [
                _control(
                    case,
                    paths,
                    blobs,
                    expected,
                    roots,
                    native_review,
                    2 * int(grouped) + i,
                    grouped=grouped,
                )
                for i, paths in enumerate(((CURRENT, DELETED), (DELETED, CURRENT)))
            ]
            positive, replay, missing = map(list, zip(*rows, strict=True))
            prefix = "grouped_" if grouped else ""
            records[prefix + "positive"] = positive
            records[prefix + "replay"] = replay
            records[prefix + "missing_by_target"] = missing
            if not grouped:
                records["missing"] = missing[1]  # the original deletion's actual 404
        # Export only the immutable Git fixture, not the test endpoint's local
        # rendering override. Plain Git readback must expose every committed
        # hunk; retain the before/after REST values explicitly in the receipt.
        export = destination / "repo"
        _export_fixture(case, export)
        require(
            _hunks(
                _git(
                    export,
                    "diff",
                    "--no-ext-diff",
                    "--no-color",
                    "-M",
                    case.base,
                    case.first,
                    "--",
                    DELETED,
                ).decode("utf-8")
            )
            == expected[DELETED],
            "exported repository hides the immutable deletion hunk",
        )
        with (destination / "evidence.json").open("x", encoding="utf-8") as out:
            json.dump(records, out, indent=2, ensure_ascii=False)
            out.write("\n")
        return {
            "status": "passed",
            "source": source,
            "targeted_positive_threads": len(records["positive"]),
            "grouped_positive_threads": len(records["grouped_positive"]),
            "replay_provider_calls": sum(
                r["outcome"]["model_calls_started"]
                for n in ("replay", "grouped_replay")
                for r in records[n]
            ),
            "missing_blob_provider_calls": sum(
                r["outcome"]["model_calls_started"]
                for n in ("missing_by_target", "grouped_missing_by_target")
                for r in records[n]
            ),
            "retired_blob": blobs[DELETED],
            "native_reviews_at_seed": len(seed["pr"]["reviews"]),
        }
    finally:
        with contextlib.redirect_stdout(io.StringIO()):
            case.doCleanups()
