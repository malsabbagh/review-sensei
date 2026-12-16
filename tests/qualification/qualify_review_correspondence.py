"""Compare a pinned local CLI capture and a separate V6 App capture, offline.

This source-only pilot check consumes authenticated observations. It cannot
authenticate a GitHub actor, discover newer reviews or publish an approval.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from review_sensei_github.checks import REVIEW_CHECK_NAME
from review_sensei_github.v6_blob_diff import BlobLineEvidence
from review_sensei_github.v6_recovery_ledger import canonical_sha256

from review_sensei.diff import analyze_diff, analyze_materialized_file_diff
from review_sensei.diff_inventory import build_diff_inventory
from review_sensei.models import ReviewResult
from review_sensei.outcomes import RunOutcome
from review_sensei.primary_diff_planner import compute_hunk_id
from review_sensei.review_decision_contract import strict_json
from review_sensei.schemas import validate_public_document

LIMIT = 1 << 20


class Hold(ValueError):
    """A fixed diagnostic, never a path or evidence payload."""


def require(ok, reason):
    if not ok:
        raise Hold(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, expected=None):
    require(path.is_file() and not path.is_symlink(), "missing-artifact")
    with path.open("rb") as file:
        raw = file.read(LIMIT + 1)
    require(0 < len(raw) <= LIMIT, "artifact-size")
    if expected is not None:
        require(digest(raw) == expected, "artifact-digest")
    return raw


def document(raw):
    data = strict_json(raw.decode("utf-8"))
    require(type(data) is dict, "document")
    return data


def exact(actual, expected, reason):
    # Distinguish JSON booleans, integers and floating-point numbers.
    require(canonical_sha256(actual) == canonical_sha256(expected), reason)


def binding(raw):
    pins = document(raw)
    ids = {"app_id", "bot_user_id", "review_id", "check_id", "run_id"}
    hashes = {
        "cli_policy_sha256",
        "hosted_policy_sha256",
        "request_sha256",
        "receipt_sha256",
        "wheel_sha256",
        "hosted_sha256",
        "context_sha256",
    }
    require(
        set(pins)
        == ids
        | hashes
        | {
            "schema",
            "subject",
            "provider",
            "model",
            "candidate_repository",
            "profile",
            "categories",
            "budget",
            "evidence_policy",
        }
        and pins["schema"] == "review-correspondence/1"
        and pins["evidence_policy"] in ("confirmed", "legacy"),
        "binding",
    )
    s = pins["subject"]
    refs = {"base_sha", "merge_base_sha", "head_sha", "tree_sha"}
    require(
        type(s) is dict
        and set(s)
        == refs
        | {"repository", "repository_id", "pull_request_number", "candidate_sha256"}
        and re.fullmatch(
            r"[A-Za-z0-9_-]{1,39}/(?!\.\.?$)[A-Za-z0-9_.-]{1,100}", s["repository"]
        )
        and all(re.fullmatch("[0-9a-f]{40}", s[k]) for k in refs),
        "subject",
    )
    require(
        all(
            type(v) is int and v > 0
            for v in [
                s["repository_id"],
                s["pull_request_number"],
                *(pins[k] for k in ids),
            ]
        )
        and all(
            re.fullmatch("[0-9a-f]{64}", h)
            for h in [s["candidate_sha256"], *(pins[k] for k in hashes)]
        )
        and all(
            type(pins[k]) is str and pins[k].strip()
            for k in ("provider", "model", "candidate_repository")
        ),
        "binding",
    )
    return pins


def git(repo, *args):
    # Only immutable object IDs and fixed switches; never check out or apply a patch.
    env = {
        k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TMPDIR") if k in os.environ
    }
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_NO_LAZY_FETCH="1",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_ALLOW_PROTOCOL="",
        GIT_TERMINAL_PROMPT="0",
    )
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(
            [
                "git",
                "--no-optional-locks",
                "-c",
                "core.hooksPath=" + os.devnull,
                "-c",
                "core.fsmonitor=false",
                "-C",
                str(repo),
                *args,
            ],
            env=env,
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdout=output,
            timeout=10,
            check=False,
        )
        # Do not parse Git stderr: it can include arbitrary paths or source.
        if result.returncode:
            raise Hold(
                {
                    "cat-file": "git-blob",
                    "diff-tree": "git-tree",
                    "merge-base": "git-merge-base",
                    "rev-parse": "git-repository",
                }[args[0]]
            )
        require(output.tell() <= LIMIT, "git-output-limit")
        output.seek(0)
        return output.read()


def verify_source(repo, subject, local, hosted):
    """Reconcile each serialization against every changed blob, not patch-id."""
    base, merge, head = (subject[k] for k in ("base_sha", "merge_base_sha", "head_sha"))
    require(
        git(repo, "rev-parse", "--is-shallow-repository").strip() == b"false"
        and git(repo, "merge-base", "--all", base, head).splitlines()
        == [merge.encode()]
        and git(repo, "rev-parse", "--verify", head + "^{tree}").strip().decode()
        == subject["tree_sha"],
        "git-subject",
    )
    metadata = (
        git(
            repo,
            "diff-tree",
            "-r",
            "-z",
            "--raw",
            "--no-commit-id",
            "--no-abbrev",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=none",
            "-M",
            "-l32",
            merge,
            head,
            "--",
        )
        .decode()
        .split("\0")
    )
    require(
        3 <= len(metadata) <= 65 and metadata[-1] == "" and len(metadata) % 2 == 1,
        "change-limit",
    )
    remaining = LIMIT * 8

    def blob(oid):
        nonlocal remaining
        if oid == "0" * 40:
            return None
        size = int(git(repo, "cat-file", "-s", oid))
        require(0 <= size <= min(remaining, LIMIT), "blob-limit")
        remaining -= size
        data = git(repo, "cat-file", "blob", oid)
        require(
            len(data) == size
            and b"\0" not in data
            and hashlib.sha1(
                f"blob {size}\0".encode() + data, usedforsecurity=False
            ).hexdigest()
            == oid,
            "blob",
        )
        return data.decode()

    seen = set()
    for i in range(0, len(metadata) - 1, 2):
        before, after, old, new, kind = metadata[i].removeprefix(":").split()
        path = metadata[i + 1]
        require(
            kind in ("A", "D", "M")
            and path not in seen
            and path in local
            and path in hosted,
            "changed-path",
        )
        seen.add(path)
        mode = after if kind != "D" else before
        require(
            mode in ("100644", "100755") and (kind != "M" or before == after), "mode"
        )
        witness = BlobLineEvidence(blob(old), blob(new))
        a, b = local[path], hosted[path]
        for record in (a, b):
            require(
                record.old_path == (None if kind == "A" else path)
                and record.new_path == (None if kind == "D" else path)
                and witness.matches(record),
                "blob-mismatch",
            )
            # Compare may use abbreviated IDs. Blob reconstruction omits mode
            # and index lines; in that case the tree above supplies both.
            lines = record.header.rstrip("\n").split("\n")
            require(
                len(lines) >= 3
                and lines[-2].startswith("--- ")
                and lines[-1].startswith("+++ "),
                "metadata",
            )
            extra = lines[1:-2]
            if extra or record is a:
                if kind != "M":
                    prefix = "new" if kind == "A" else "deleted"
                    require(
                        extra and extra.pop(0) == f"{prefix} file mode {mode}", "mode"
                    )
                require(len(extra) == 1, "metadata")
                match = re.fullmatch(
                    r"index ([0-9a-f]{4,40})\.\.([0-9a-f]{4,40})"
                    + (" " + mode if kind == "M" else ""),
                    extra[0],
                )
                require(
                    match and old.startswith(match[1]) and new.startswith(match[2]),
                    "blob-id",
                )
        # Ambiguous alignments of repeated lines and extra no-op edits hold.
        require(
            a.added_lines == b.added_lines and a.deleted_lines == b.deleted_lines,
            "edit-map",
        )
    # The two coverage captures each bind their own ordered paths. Git can
    # enumerate them in a third order: match across sources by exact path.
    require(seen == local.keys() == hosted.keys(), "changed-path")


def records(text):
    # Both V6 materialization routes preserve the Git section header. Only
    # blob_unified_diff omits index/mode metadata; bare unified bodies hold.
    analysis = analyze_diff(text)
    rows = {r.canonical_path: r for r in analysis.file_records}
    require(
        analysis.enumeration_complete
        and not analysis.binary_paths
        and not analysis.renamed_paths
        and len(rows) == len(analysis.file_records)
        and "".join(r.text for r in rows.values()) == text
        and all(
            r.hunks
            and r.header.startswith("diff --git ")
            and all(h.added_lines or h.deleted_lines for h in r.hunks)
            for r in rows.values()
        ),
        "unsupported-diff",
    )
    return rows


def cli_facts(root, pins, local):
    subject = pins["subject"]
    raw = {
        name: read(root / (name + ".json"))
        for name in ("result", "inventory", "outcome")
    }
    request = document(read(root / "request.json", pins["request_sha256"]))
    budget = request["budget"]
    require(
        (request["profile"], pins["provider"])
        in (
            ("fixture", "fixture"),
            ("local-ollama", "ollama"),
            ("deep-verification", "ollama"),
        )
        and re.fullmatch("[0-9a-f]{64}", request["context_sha256"])
        and type(request["categories"]) is list
        and request["categories"]
        and all(type(c) is str and c.strip() for c in request["categories"])
        and len(request["categories"]) == len(set(request["categories"]))
        and type(budget) is dict
        and set(budget) == {"max_provider_calls", "max_input_bytes", "deadline_seconds"}
        and all(type(n) is int and n > 0 for n in budget.values()),
        "cli-route",
    )
    exact(
        request,
        {
            "schema": "review-sensei.qualification.request/1",
            **{
                k: subject[k]
                for k in (
                    "base_sha",
                    "merge_base_sha",
                    "head_sha",
                    "tree_sha",
                    "candidate_sha256",
                )
            },
            **{k: pins[k] for k in ("wheel_sha256", "provider", "model")},
            **{
                k: pins[k]
                for k in ("profile", "categories", "context_sha256", "budget")
            },
            "generation_profile": "git-diff-binary-v1",
            "diff_sha256": digest(local.encode()),
            "inventory_sha256": digest(raw["inventory"]),
            "policy_sha256": pins["cli_policy_sha256"],
        },
        "cli-request",
    )
    receipt = document(read(root / "receipt.json", pins["receipt_sha256"]))
    exact(
        receipt,
        {
            "schema": "review-sensei.qualification.receipt/1",
            "request_sha256": pins["request_sha256"],
            "result_sha256": digest(raw["result"]),
            "outcome_sha256": digest(raw["outcome"]),
            "exit_code": 0,
            "recovery": "none",
            "obligations": [],
            "effect": "not_requested",
            "publication": None,
        },
        "cli-receipt",
    )
    inventory = document(raw["inventory"])
    validate_public_document(inventory, "diff-inventory")
    exact(inventory, build_diff_inventory(local), "cli-inventory")
    outcome = document(raw["outcome"])
    validate_public_document(outcome, "run-outcome")
    native = RunOutcome(**{k: v for k, v in outcome.items() if k != "schema_version"})
    require(
        native.status == "reviewed"
        and native.provider_calls <= budget["max_provider_calls"]
        and native.prompt_bytes <= budget["max_input_bytes"]
        and native.elapsed_ms <= 1000 * budget["deadline_seconds"]
        and outcome["diagnostic"] is None
        and outcome["stage_summary"]
        and set(outcome["stage_summary"].values()) == {"complete"}
        and native.base_sha == subject["merge_base_sha"]
        and native.head_sha == subject["head_sha"]
        and all(
            outcome.get(k) in (None, subject[k])
            for k in ("repository", "pull_request_number")
        ),
        "cli-outcome",
    )
    data = document(raw["result"])
    validate_public_document(data, "review-result")
    result = ReviewResult.from_dict(data)
    verdict = result.review_verdict
    require(
        result.review_status == "complete"
        and result.coverage_mode == "full"
        and result.provider == pins["provider"]
        and result.model == pins["model"]
        and not result.comments
        and not result.finding_lifecycles
        and not result.decision_pass
        and data.get("evidence_policy") == pins["evidence_policy"]
        and not result.bounded_work_receipt
        and result.persistence_status is None
        and not result.transaction
        and verdict is not None
        and verdict.policy_digest == pins["cli_policy_sha256"]
        and not verdict.unselected_human_decision
        and not verdict.unselected_blocking_defect,
        "cli-result",
    )
    coverage = result.coverage
    require(
        coverage
        and coverage.fully_reviewed
        and all(row.reason is None for row in (*coverage.files, *coverage.hunks))
        and list(coverage.enumerated_paths) == inventory["paths"]
        and [f.path for f in coverage.files] == inventory["paths"]
        and [{"index": h.index, "path": h.path} for h in coverage.hunks]
        == inventory["hunks"],
        "cli-coverage",
    )
    return {
        "receipt": receipt,
        "request": request,
        "review_verdict": verdict.to_dict(),
        "finding_verification": "not-applicable-empty",
        "evidence_policy": result.evidence_policy,
        "outcome": native.status,
        "provider_calls": native.provider_calls,
        "review_status": result.review_status,
        "inventory": inventory,
        "coverage": coverage.to_dict(),
        "unresolved_findings": 0,
    }


def app_facts(root, pins, hosted, rows):
    app = document(read(root / "hosted.json", pins["hosted_sha256"]))
    subject = pins["subject"]
    repo, pr, head = (
        subject["repository"],
        subject["pull_request_number"],
        subject["head_sha"],
    )
    review, check, run = pins["review_id"], pins["check_id"], pins["run_id"]
    inventory = app["inventory"]
    require(type(inventory) is list and len(rows) == len(inventory), "hosted-inventory")
    reviewed = []
    for (path, record), item in zip(rows.items(), inventory, strict=True):
        file_hunks = analyze_materialized_file_diff(record.text).hunk_records
        reviewed.extend(compute_hunk_id(path, h) for h in file_hunks)
        reason = item["reason"]
        require(reason in ("compare_reconciled", "blob_unified_diff"), "hosted-source")
        hunks = record.hunks if reason == "compare_reconciled" else file_hunks
        status = (
            "added"
            if record.old_path is None
            else "removed"
            if record.new_path is None
            else "modified"
        )
        exact(
            item,
            {
                "path": path,
                "status": status,
                "disposition": "text",
                "reason": reason,
                "hunk_ids": [compute_hunk_id(path, h) for h in hunks],
            },
            "hosted-inventory",
        )
    exact(
        app,
        {
            "subject": subject,
            "generation_profile": "v6-materialized-v1",
            "policy_sha256": pins["hosted_policy_sha256"],
            "combined_diff_sha256": digest(hosted),
            "inventory": inventory,
            "inventory_sha256": canonical_sha256(inventory),
            "reviewed_hunk_ids": reviewed,
            "coverage_complete": True,
            "unresolved_findings": 0,
            "review": {
                "id": review,
                "app_id": pins["app_id"],
                "bot_user_id": pins["bot_user_id"],
                "commit_id": head,
                "state": "APPROVED",
                "html_url": f"https://github.com/{repo}/pull/{pr}#pullrequestreview-{review}",
            },
            "check": {
                "id": check,
                "app_id": pins["app_id"],
                "name": REVIEW_CHECK_NAME,
                "head_sha": head,
                "conclusion": "success",
                "url": f"https://api.github.com/repos/{repo}/check-runs/{check}",
            },
            "run": {
                "id": run,
                "head_sha": head,
                "html_url": f"https://github.com/{repo}/actions/runs/{run}",
            },
        },
        "hosted-capture",
    )
    return app


def compare(repo, trusted, evidence):
    raw = read(trusted)
    pins = binding(raw)
    subject = pins["subject"]
    candidate = document(read(evidence / "candidate.json", subject["candidate_sha256"]))
    local = read(evidence / "candidate.patch")
    hosted = read(evidence / "hosted.patch")
    require(
        all(
            re.fullmatch("[0-9a-f]{64}", candidate[k])
            for k in ("fixture_sha256", "environment_sha256")
        ),
        "candidate",
    )
    exact(
        candidate,
        {
            "schema": "sensei.candidate/1.0",
            "repository": pins["candidate_repository"],
            "base_commit": subject["merge_base_sha"],
            "commit": subject["head_sha"],
            "tree": subject["tree_sha"],
            "dirty": False,
            "untracked_sha256": digest(b"[]"),
            "diff_sha256": digest(local),
            "fixture_sha256": candidate["fixture_sha256"],
            "environment_sha256": candidate["environment_sha256"],
        },
        "candidate",
    )
    local_text = local.decode()
    cli = cli_facts(evidence, pins, local_text)
    rows = records(hosted.decode())
    app = app_facts(evidence, pins, hosted, rows)
    verify_source(repo, subject, records(local_text), rows)
    return {
        "schema": pins["schema"],
        "binding_sha256": digest(raw),
        "subject": subject,
        "mapping": "identical" if local == hosted else "same-blob-edits",
        "cli": cli,
        "hosted": app,
        "status": "corresponds",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "trusted", "evidence"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        report = json.dumps(
            compare(args.repo, args.trusted, args.evidence),
            sort_keys=True,
            allow_nan=False,
        )
        require(len(report) <= 4 * LIMIT, "report-size")
    except (
        OSError,
        OverflowError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        RecursionError,
        subprocess.SubprocessError,
    ) as exc:
        print(
            json.dumps(
                {
                    "status": "held",
                    "reason": str(exc) if isinstance(exc, Hold) else "invalid-evidence",
                }
            )
        )
        return 2
    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
