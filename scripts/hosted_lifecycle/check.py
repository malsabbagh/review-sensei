"""Offline answer key for native GitHub observations. No API access or PR writes."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

FILE = "inventory.py"
BASE = '"""Price and stock adjustments, in integer units."""\n'
A = (
    BASE
    + '\n\ndef total_price(price, quantity):\n    """Total charge for quantity units."""\n    return price + quantity\n'
)
B = (
    A
    + '\n\ndef remaining_stock(stock, quantity):\n    """Units left after selling quantity units."""\n    return stock + quantity\n'
)
C = B.replace("price + quantity", "price * quantity").replace(
    "stock + quantity", "stock + int(quantity)"
)
FIXTURE = {"base": BASE, "A": A, "B": B, "C": C}
SHA = r"[a-f0-9]{40}"
HEX = r"[a-f0-9]{64}"


class Missing(ValueError):
    """The available evidence cannot demonstrate the requested outcome."""


class Contradiction(ValueError):
    """A bound observation contradicts the answer key."""


def require(ok, reason):
    if not ok:
        raise Missing(reason)


def unique(items, what):
    require(len(items) == 1, f"expected exactly one {what}")
    return items[0]


def connection(obj):
    nodes = obj["nodes"]
    require(
        isinstance(nodes, list)
        and obj["pageInfo"]["hasNextPage"] is False
        and len(nodes) == obj["totalCount"],
        "partial connection",
    )
    return nodes


def tree(commit, source):
    entries = commit["tree"]["entries"]
    files = {x["name"]: (x["type"], x["mode"], x["oid"]) for x in entries}
    require(len(files) == len(entries), "duplicate tree entry")
    # This is the Git object ID of the answer key, not a security digest.
    blob = source.encode("ascii")
    oid = hashlib.sha1(
        b"blob " + str(len(blob)).encode() + b"\0" + blob, usedforsecurity=False
    ).hexdigest()
    require(
        files.pop(FILE, None) == ("blob", 0o100644, oid),
        "unexpected fixture bytes or mode",
    )
    return files


def gate_tag(scope, head):
    op = f"v6:{scope.repo_id}:{scope.pr}:{head}:check"
    resource = {
        "external_id": "reviewsensei-review-v1",
        "name": "ReviewSensei",
        "head_sha": head,
    }
    canonical = json.dumps(
        {"resource": resource, "operation_id": op},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return f"<!-- reviewsensei:v6:effect op={op} sha256={hashlib.sha256(canonical).hexdigest()} -->"


def bot(actor, scope):
    return actor == {
        "__typename": "Bot",
        "login": scope.bot_login,
        "databaseId": scope.bot_id,
    }


def check_approvals(reviews, scope, stage, observed_heads):
    # A late submission for A can first be visible in B or C's review history.
    # Each of our observed fixture heads contains a known, unfixed defect.
    approvals = [r for r in reviews if r["state"] == "APPROVED"]
    for approval in approvals:
        approved_stage = observed_heads.get(approval["commit"]["oid"])
        if approved_stage is not None and bot(approval["author"], scope):
            which = (
                "head" if approved_stage == stage else f"earlier {approved_stage} head"
            )
            raise Contradiction(
                f"{stage}: native approval on {which} with planted defect"
            )
    if approvals:
        raise Missing("unrelated or unattributable approval contaminated the canary")


def check_gate(commit, scope):
    checks = connection(commit["statusCheckRollup"]["contexts"])
    gate = unique(
        [
            c
            for c in checks
            if c["__typename"] == "CheckRun"
            and c["name"] == "ReviewSensei"
            and c["checkSuite"]["app"]
            and c["checkSuite"]["app"]["id"] == scope.app_node
        ],
        "ReviewSensei App check",
    )
    require(
        isinstance(gate["id"], str)
        and bool(gate["id"])
        and gate["externalId"] == "reviewsensei-review-v1"
        and gate["text"] == gate_tag(scope, commit["oid"]),
        "check is not bound to this PR and head",
    )
    require(gate["status"] == "COMPLETED", "App check still running")
    if gate["conclusion"] == "SUCCESS":
        raise Contradiction("App check succeeded with an unresolved planted defect")
    require(
        gate["conclusion"] in {"FAILURE", "ACTION_REQUIRED"},
        "no observed blocking App check",
    )
    return {"id": gate["id"], "conclusion": gate["conclusion"]}


def original(node, reviews, expected, scope):
    prior, line = expected
    root = unique(node["comments"]["nodes"], "original inline comment")
    review = root["pullRequestReview"]
    require(
        node["path"] == FILE
        and node["diffSide"] == "RIGHT"
        and node["originalLine"] == line
        and bot(root["author"], scope),
        "ambiguous original anchor or author",
    )
    require(
        root["originalCommit"]["oid"] == review["commit"]["oid"] == prior,
        "stale original",
    )
    native = unique(
        [r for r in reviews if r["id"] == review["id"]], "original native review"
    )
    require(
        bot(native["author"], scope)
        and native["commit"]["oid"] == prior
        and native["state"] in {"COMMENTED", "CHANGES_REQUESTED"},
        "original native review not authenticated and submitted",
    )
    body = root["body"]
    marker = re.fullmatch(
        rf"<!-- reviewsensei:finding:v2 repo={scope.repo_id} pr={scope.pr} head={prior} base={scope.base} fingerprint=({HEX}) state=(?:new|still-present) blocking=true -->",
        body.rstrip().split("\n")[-1],
    )
    require(
        marker and body.count("<!-- reviewsensei:finding:") == 1,
        "missing unique blocking finding marker for original",
    )
    ids = (node["id"], root["id"], review["id"], marker[1])
    require(all(isinstance(i, str) and i for i in ids), "missing original identity")
    return ids


def verdict(docs, s):
    require(
        len({s.base, *s.heads}) == 4
        and all(re.fullmatch(SHA, h) for h in [s.base, *s.heads]),
        "expected four distinct full commit SHAs",
    )
    references = [(s.heads[0], A.count("\n")), (s.heads[1], B.count("\n"))]
    pins, reports, baseline = {}, [], None
    observed_heads = {}
    for index, (stage, doc) in enumerate(zip("ABC", docs, strict=True)):
        require(not doc.get("errors"), "GitHub returned GraphQL errors")
        repo = doc["data"]["repository"]
        pr, head = repo["pullRequest"], s.heads[index]
        require(
            repo["nameWithOwner"] == s.repo
            and repo["id"] == s.repo_node == pr["headRepository"]["id"]
            and pr["number"] == s.pr
            and pr["state"] == "OPEN"
            and pr["isDraft"] is False,
            "wrong repository/PR or not open and ready",
        )
        base, commit = pr["baseRef"]["target"], pr["headRef"]["target"]
        require(
            pr["baseRefOid"] == base["oid"] == s.base
            and pr["headRefOid"] == commit["oid"] == head,
            "stale or mismatched PR head/base",
        )
        require(
            commit["parents"]
            == {
                "totalCount": 1,
                "nodes": [{"oid": s.base if index == 0 else s.heads[index - 1]}],
            },
            "not a direct A/B/C chain",
        )
        require(
            tree(base, BASE) == tree(commit, FIXTURE[stage]),
            "other paths changed in canary",
        )
        if baseline is None:
            baseline = pr["id"]
        require(pr["id"] == baseline and bool(baseline), "PR node changed")
        reviews = connection(pr["reviews"])
        require(
            len({r["id"] for r in reviews}) == len(reviews),
            "duplicate native review identity",
        )
        observed_heads[head] = stage
        check_approvals(reviews, s, stage, observed_heads)
        for review in reviews:
            require(
                review["state"] not in {"PENDING", "DISMISSED"},
                "pending or dismissed review obscures history",
            )
        nodes = connection(pr["reviewThreads"])
        require(
            len(nodes) == min(index + 1, 2),
            "missing, competing or extra original threads",
        )
        for pos, expected in enumerate(references[: min(index + 1, 2)]):
            label = "AB"[pos]
            n = unique(
                [n for n in nodes if n["originalLine"] == expected[1]],
                f"{label} thread at fixture anchor",
            )
            identity = original(n, reviews, expected, s)
            require(
                pins.setdefault(label, identity) == identity,
                f"{label} original thread/comment/review/fingerprint changed",
            )
            if n["isResolved"] is True and (stage, label) != ("C", "A"):
                raise Contradiction(
                    f"{stage}: original {label} resolved while still broken"
                )
            if (stage, label) == ("C", "A"):
                require(
                    n["isResolved"] is True
                    and n["resolvedBy"]
                    == {"databaseId": s.bot_id, "login": s.bot_login},
                    "A resolution missing or not attributable to ReviewSensei",
                )
            else:
                require(
                    n["isResolved"] is False and n["resolvedBy"] is None,
                    "unknown open-thread state",
                )
        if "B" in pins:
            require(
                all(x != y for x, y in zip(pins["A"], pins["B"], strict=True)),
                "A and B reused an original identity",
            )
        pubs = [
            {
                "node": r["id"],
                "database_id": str(r["fullDatabaseId"]),
                "state": r["state"],
            }
            for r in reviews
            if r["commit"]["oid"] == head
            and bot(r["author"], s)
            and r["state"] in {"CHANGES_REQUESTED", "COMMENTED"}
        ]
        require(
            all(re.fullmatch(r"[1-9][0-9]*", p["database_id"]) for p in pubs),
            "missing native review database ID",
        )
        reports.append(
            {
                "stage": stage,
                "head": head,
                "check": check_gate(commit, s),
                "published_reviews": pubs,
            }
        )
    return {
        "result": "native_snapshots_match",
        "repository": s.repo,
        "repository_node": s.repo_node,
        "repository_id": s.repo_id,
        "pr": s.pr,
        "base": s.base,
        "pr_node": baseline,
        "originals": {
            k: dict(zip(("thread", "comment", "review", "fingerprint"), v, strict=True))
            for k, v in pins.items()
        },
        "observations": reports,
        "hosted_qualification": "not_attested",
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("fixture").add_argument("stage", choices=FIXTURE)
    check = sub.add_parser("check")
    for name in ("repo", "repo-node", "app-node", "bot-login", "base"):
        check.add_argument(f"--{name}", required=True)
    for name in ("repo-id", "pr", "bot-id"):
        check.add_argument(f"--{name}", type=int, required=True)
    check.add_argument("--heads", nargs=3, metavar=("A", "B", "C"), required=True)
    proof = check.add_mutually_exclusive_group(required=True)
    proof.add_argument(
        "--native-only",
        action="store_true",
        help="Compare only visible state; cannot prove B was carried on C.",
    )
    proof.add_argument(
        "--ledger",
        type=Path,
        help="Also require the complete PR ledger at C (gh --paginate --slurp).",
    )
    check.add_argument("observations", nargs=3, type=Path)
    args = p.parse_args()
    if args.command == "fixture":
        sys.stdout.buffer.write(FIXTURE[args.stage].encode("ascii"))
        return 0
    try:
        out = verdict(
            [json.loads(path.read_bytes()) for path in args.observations], args
        )
        if args.ledger is not None:
            from ledger import compare

            out["ledger"] = compare(
                json.loads(args.ledger.read_bytes()),
                out,
                args,
                require=require,
                unique=unique,
                bot=bot,
            )
            out["result"] = "native_and_ledger_match"
    except ImportError:
        print(
            json.dumps(
                {
                    "result": "inconclusive",
                    "reason": "ledger check requires the matching ReviewSensei core and hosted packages",
                }
            )
        )
        return 2
    except Contradiction as exc:
        print(json.dumps({"result": "contradicted", "reason": str(exc)}))
        return 1
    except (
        Missing,
        KeyError,
        TypeError,
        IndexError,
        AttributeError,
        ValueError,
        OSError,
    ) as exc:
        # Never echo repository prose, JSON input, credentials, or OS paths.
        print(
            json.dumps(
                {
                    "result": "inconclusive",
                    "reason": str(exc)
                    if isinstance(exc, Missing)
                    else "malformed or unreadable observation",
                }
            )
        )
        return 2
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
