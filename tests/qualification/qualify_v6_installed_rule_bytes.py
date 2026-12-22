"""Matched installed reassessments of three immutable rule representations."""

import contextlib
import io
import json
import shutil

from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment
from tests.qualification.qualify_v6_installed_finding_lifecycle import (
    InstalledHumanFinding,
)
from tests.qualification.qualify_v6_installed_reassessment_edges import (
    _hunks,
    _packets,
    _read,
    _run,
    _states,
    _verify_native_hunks,
    _verify_replay,
    require,
)
from tests.qualification.v6_qualification_transport import _changed_files, _git

ANCHOR = "stock_gate.py"
OLD_RULE = b"enabled_zero_inventory_floor=false\n"
RULE = "enabled_zero_inventory_floor=true"
REPRESENTATIONS = {
    "rules/text.rule": RULE.encode() + b"\n",
    "rules/nul.rule": RULE.encode() + b"\x00\n",
    "rules/invalid.rule": RULE.encode() + b"\xff\n",
}
QUESTION = "Please verify that the new committed stock rule actually enables the nonnegative floor for negative availability."
CLAIM = "The code will clamp negative stock only when the chosen committed rule enables it; please check the rule as well."
CODE = '    return max(0, available) if rule == b"enabled_zero_inventory_floor=true\\n" else available'


def _subject(case):
    # Make all three REST patches empty even for valid text. The caller must
    # classify what the actual immutable blobs contain, not their extension or
    # whether GitHub happened to include a patch.
    (case.repo / "rules").mkdir()
    (case.repo / ".gitattributes").write_text("rules/*.rule -diff\n", encoding="utf-8")
    for path in REPRESENTATIONS:
        (case.repo / path).write_bytes(OLD_RULE)

    def stock(stmt):
        (case.repo / ANCHOR).write_text(
            "def delivered(available, rule):\n" + stmt + "\n", encoding="utf-8"
        )

    def commit(message):
        case.git("add", "--", ".gitattributes", ANCHOR, "rules")
        case.git("commit", "-qm", message)
        return case.git("rev-parse", "HEAD")

    stock("    return available")
    case.base = commit("Store original stock rules")
    stock(CODE)
    for path, value in REPRESENTATIONS.items():
        (case.repo / path).write_bytes(value)
    case.first = commit("Install three stock rule representations")
    rendered = {
        row["filename"]: row for row in _changed_files(case.repo, case.base, case.first)
    }
    require(
        all(rendered[path]["patch"] == "" for path in REPRESENTATIONS),
        "a rule is visible in the REST patch",
    )


def _seed(case):
    finding = dict(path=ANCHOR, side="RIGHT", line=2, body=QUESTION)
    initial, env = case.run_head(
        "Create original stock-rule review",
        case.first,
        {
            "findings": [
                dict(
                    finding,
                    defect_kind="calculation",
                    severity="high",
                    blocking=True,
                    symbol="delivered",
                )
            ]
        },
        run_id=90601,
        expect_hold=True,
    )
    (root,) = initial["pr"]["review_threads"]
    (row,) = env["findings"]
    (original,) = initial["pr"]["reviews"]
    (comment,) = root["comments"]["nodes"]
    require(
        not root["isResolved"]
        and row["needs_human"]
        and all(row.get(k) == v for k, v in finding.items())
        and root["path"] == ANCHOR
        and comment["originalCommit"]["oid"] == case.first
        and comment["pullRequestReview"]["databaseId"] == original["id"],
        "wrong original rule question",
    )
    return root["id"], finding_instance_fingerprint(ReviewComment(**finding)), original


def qualify_rule_bytes(source, pins, destination):
    case = InstalledHumanFinding()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            case.setUp()
        case.workflow_sha, case.candidate_archives, case.expect_check_ledger = (
            source,
            pins,
            True,
        )
        _subject(case)
        root, fingerprint, original = _seed(case)
        base, head = case.base, case.first
        receipt = {
            "base": base,
            "head": head,
            "original_review": original,
            "root": root,
            "arms": {},
        }

        def snapshot(name):
            return shutil.copytree(case.state, case.state.parent / name)

        scenario = {}
        for n, (path, value) in enumerate(REPRESENTATIONS.items()):
            text = value == RULE.encode() + b"\n"
            # Each arm starts at the same native root, event ID and snapshot.
            comment = {
                "id": 98801,
                "permission": "write",
                "body": f"@reviewsensei reassess finding {fingerprint} commit {head}\n{CLAIM}\nEvidence paths: "
                + json.dumps([path]),
            }
            old, new = tuple(
                case.git("rev-parse", f"{rev}:{path}") for rev in (base, head)
            )
            require(
                _git(case.repo, "cat-file", "blob", old) == OLD_RULE
                and _git(case.repo, "cat-file", "blob", new) == value,
                "unexpected Git rule bytes",
            )
            if text:
                probe = _run(case, snapshot("unmatched"), comment, {})
                (packet,) = _packets(probe)
                require(
                    _states(probe) == {root: False}
                    and probe["outcome"]["model_calls_started"] == 1,
                    "unconfigured provider improperly cleared a rule",
                )
                scenario = {
                    "reassessment_response": {
                        "group_sha256": packet["group_sha256"],
                        "reply_body": "The selected rule and current stock logic agree.",
                        "assessments": [
                            {
                                "fingerprint": fingerprint,
                                "disposition": "addressed",
                                "rationale": CLAIM,
                                "reply_excerpt": CLAIM,
                                "diff_excerpt": "+" + CODE,
                                "path_witnesses": {
                                    ANCHOR: "+" + CODE,
                                    path: "+" + RULE,
                                },
                            }
                        ],
                    }
                }
            st = snapshot(f"rule-{n}")
            result = _run(case, st, comment, scenario)
            require(
                _read(result, old, 200) and _read(result, new, 200),
                "required Git rule was not available at both revisions",
            )
            require(
                result["pr"]["reviews"] == [original],
                "reassessment changed the original native verdict",
            )
            if text:
                require(
                    result["rc"] == 0
                    and result["outcome"]["model_calls_started"] == 1
                    and _states(result) == {root: True},
                    "text witness did not verify the original finding",
                )
                (packet,) = _packets(result)
                expected = {
                    p: _hunks(
                        _git(
                            case.repo,
                            "diff",
                            "--no-color",
                            "--no-ext-diff",
                            "--text",
                            base,
                            head,
                            "--",
                            p,
                        ).decode("utf-8")
                    )
                    for p in (ANCHOR, path)
                }
                _verify_native_hunks(packet, "literal_patches", base, head, expected)
                require(
                    [
                        e["thread_id"]
                        for e in result["events"]
                        if e["kind"] == "resolve_thread"
                    ]
                    == [root],
                    "wrong native resolution",
                )
                again = _run(case, st, comment, scenario)
                _verify_replay(result, again, comment["id"])
                receipt["text_replay"] = again
            else:
                require(
                    result["rc"] != 0
                    and result["outcome"]["status"] == "hold"
                    and result["outcome"]["diagnostic"]
                    == "v6_reassessment_diff_unverified"
                    and len(_packets(result))
                    == result["outcome"]["model_calls_started"]
                    == 0
                    and _states(result) == {root: False}
                    and not any(
                        e["kind"] == "resolve_thread" for e in result["events"]
                    ),
                    "nontext evidence was inferred, cleared, or held for the wrong reason",
                )
            receipt["arms"][path] = {"old_blob": old, "new_blob": new, "result": result}
        # A clean, local-only auxiliary checkout makes rule bytes inspectable
        # with standard Git, without disclosing any original working directory.
        repo = destination / "rule-repo"
        case.git(
            "clone",
            "--quiet",
            "--no-local",
            "--no-hardlinks",
            "--no-recurse-submodules",
            str(case.repo),
            str(repo),
        )
        _git(repo, "remote", "remove", "origin")
        with (destination / "rule-evidence.json").open("x", encoding="utf-8") as out:
            json.dump(receipt, out, indent=2, ensure_ascii=False)
            out.write("\n")
        return {
            path: row["result"]["outcome"]["model_calls_started"]
            for path, row in receipt["arms"].items()
        }
    finally:
        with contextlib.redirect_stdout(io.StringIO()):
            case.doCleanups()
