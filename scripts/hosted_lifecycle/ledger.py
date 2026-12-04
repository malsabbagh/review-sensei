"""Check native publication receipts and the retained C decision, not review prose."""

from review_sensei_github.v6_finding_history import (
    fixed_prior_rows,
    parse_carried_forward_findings,
)
from review_sensei_github.v6_recovery_ledger import (
    CompletionReceiptRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    extract_v6_record_markers,
)


def compare(pages, observed, scope, *, require, unique, bot):
    records, seen, cursors, counts = [], set(), set(), set()
    require(isinstance(pages, list) and pages, "missing ledger pages")
    for i, page in enumerate(pages):
        require(not page.get("errors"), "partial GitHub ledger response")
        repo = page["data"]["repository"]
        pr = repo["pullRequest"]
        require(
            repo["id"] == scope.repo_node
            and pr["id"] == observed["pr_node"]
            and pr["number"] == scope.pr
            and pr["headRefOid"] == scope.heads[2]
            and pr["baseRefOid"] == scope.base,
            "ledger read across different PR or commit",
        )
        connection = pr["comments"]
        info = connection["pageInfo"]
        counts.add(connection["totalCount"])
        require(
            info["hasNextPage"] is (i + 1 < len(pages))
            and info["endCursor"]
            and info["endCursor"] not in cursors,
            "incomplete or repeated ledger page",
        )
        cursors.add(info["endCursor"])
        for c in connection["nodes"]:
            require(c["id"] and c["id"] not in seen, "duplicate ledger comment")
            seen.add(c["id"])
            if bot(c["author"], scope):
                records.extend(
                    (c["id"], r) for r in extract_v6_record_markers(c["body"])
                )
    require(counts == {len(seen)}, "incomplete or unstable ledger inventory")
    pubs = []
    for stage, obs in zip("ABC", observed["observations"], strict=True):
        head = obs["head"]
        result_id, result = unique(
            [
                (n, r)
                for n, r in records
                if isinstance(r, UnresolvedResultRecord) and r.pr_head_sha == head
            ],
            f"{stage} retained result",
        )
        same = [
            (n, r)
            for n, r in records
            if isinstance(r, (WriteIntentRecord, CompletionReceiptRecord))
            and r.operation_id == result.operation_id
        ]
        intent_id, intent = unique(
            [
                (n, r)
                for n, r in same
                if isinstance(r, WriteIntentRecord)
                and r.pr_head_sha == head
                and r.effect_kind == "pr_review_publish"
                and r.payload_sha256 == result.payload_sha256
            ],
            f"{stage} bound review intent",
        )
        receipt_id, receipt = unique(
            [
                (n, r)
                for n, r in same
                if isinstance(r, CompletionReceiptRecord)
                and r.payload_sha256 == intent.payload_sha256
            ],
            f"{stage} publication receipt",
        )
        native = unique(
            [
                r["node"]
                for r in obs["published_reviews"]
                if r["database_id"] == str(receipt.github_effect_id)
            ],
            f"{stage} receipted exact-head native review",
        )
        require(
            native
            == (
                unique(
                    [
                        r["node"]
                        for r in obs["published_reviews"]
                        if r["state"] == "COMMENTED"
                    ],
                    "C target publication review",
                )
                if stage == "C"
                else observed["originals"][stage]["review"]
            ),
            f"{stage} original not the receipted review",
        )
        pubs.append(
            {
                "stage": stage,
                "result_comment": result_id,
                "intent_comment": intent_id,
                "receipt_comment": receipt_id,
                "native_review": native,
            }
        )
    envelope = unique(result.findings_payload, "C result envelope")
    a, b = (observed["originals"][k] for k in "AB")
    fixed = fixed_prior_rows(envelope, scope.heads[2])
    require(
        set(fixed) == {a["fingerprint"]}
        and list(envelope["resolved_finding_fingerprints"]) == [a["fingerprint"]],
        "C did not uniquely verify only A",
    )
    row = fixed[a["fingerprint"]]
    require(
        row["thread_id"] == a["thread"]
        and row["prior_head_sha"] == scope.heads[0]
        and row["evidence_path"] == "inventory.py"
        and any(
            line.strip().removeprefix("+").strip() == "return price * quantity"
            for line in row["evidence_excerpt"].splitlines()
        ),
        "C verified wrong A target or witness",
    )
    carried = unique(
        [
            pf
            for pf, _ in parse_carried_forward_findings(
                envelope["carried_forward_findings"]
            )
            if pf.fingerprint == b["fingerprint"]
        ],
        "C carried B",
    )
    require(
        carried.blocks_approval
        and carried.thread_id == b["thread"]
        and carried.path == "inventory.py"
        and carried.prior_head_sha == scope.heads[1],
        "C lost the original B blocker",
    )
    rows = [
        r
        for r in envelope["prior_finding_dispositions"]
        if r["fingerprint"] == b["fingerprint"]
    ]
    state = "no_disposition_row"
    if rows:
        row = unique(rows, "C disposition for B")
        require(
            row["head_sha"] == scope.heads[2]
            and row["prior_head_sha"] == scope.heads[1]
            and row["thread_id"] == b["thread"]
            and row["status"] in {"uncertain", "still_present"},
            "B disposition conflicts with its original blocker",
        )
        state = row["status"]
    return {
        "publications": pubs,
        "a": "fixed_with_current_witness",
        "b": "original_carried_blocking",
        "b_disposition": state,
    }
