"""Physical publication oracle for current installed, single-batch finding fixtures."""

import json

from review_sensei_github.v6_finding_markers import finding_instance_from_body
from review_sensei_github.v6_recovery_ledger import (
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    OwnerMarkerRecord,
    ReassessmentPartRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    canonical_sha256,
    effect_tag,
    extract_v6_record_markers,
    format_v6_record_comment,
    record_to_dict,
    verify_app_authored_record,
)

from review_sensei.budgets import MAX_TOTAL_OUTPUT_BYTES
from tests.support.v6_fixture_identity import (
    APP_ID,
    BOT_LOGIN,
    BOT_USER_ID,
    INSTALLATION_ID,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
)

_USAGE_PREFIX = "<!-- reviewsensei:usage:v1 sha256="


def _standalone_marker(case, body):
    case.assertNotIn("\n", body)
    marker, terminator, summary = body.partition(" -->")
    case.assertEqual(terminator, " -->", "standalone usage marker did not close")
    if summary:
        case.assertTrue(summary.startswith(" <strong>"))
        case.assertNotIn("<!--", summary)
    return marker + terminator


def _usage_part(case, line, head):
    digest, separator, payload = line.removeprefix(_USAGE_PREFIX).partition(" payload=")
    case.assertTrue(separator and payload.endswith(" -->"))
    doc = json.loads(payload.removesuffix(" -->"))
    case.assertEqual(canonical_sha256(doc), digest)
    case.assertEqual(
        (doc["repository_id"], doc["pull_request"], doc["head"]),
        (REPO_ID, PR_NUMBER, head),
    )
    case.assertEqual((doc["part"], doc["parts"]), (0, 1))
    case.assertEqual(doc["digest"], canonical_sha256(doc["rows"]))
    case.assertEqual(doc["count"], len(doc["rows"]))
    return doc


def assert_packed_publication(case, result, *, head, run_id, status):
    """Two negative fixtures share one independently seeded prior finding."""
    return assert_packed_head(
        case,
        result,
        initial_comments=case.initial_comments,
        head=head,
        previous_head=case.first,
        run_id=run_id,
        dispositions=[(case.fingerprint, case.thread, case.first, status)],
    )


def assert_packed_head(
    case,
    result,
    *,
    initial_comments,
    head,
    previous_head,
    run_id,
    dispositions,
    approval=False,
):
    """Prove every fresh issue comment; return only the physically bound carried intent ID."""

    pr, events = result["pr"], result["events"]
    case.assertEqual((pr["head_sha"], pr["base_sha"]), (head, case.base))
    old = initial_comments
    comments = pr["comments"]
    case.assertEqual(comments[: len(old)], old, "previous comments changed")
    case.assertEqual(
        len({c["id"] for c in comments}), len(comments), "reused comment ID"
    )
    fresh = comments[len(old) :]
    posted = [e for e in events if e["kind"] == "issue_comment"]
    case.assertEqual([e["id"] for e in posted], [c["id"] for c in fresh])
    records = []
    detached_usage = []
    usage_intents = []
    for e, c in zip(posted, fresh, strict=True):
        case.assertEqual(
            (e["method"], e["status"], e["path"]),
            ("POST", 201, f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments"),
        )
        case.assertTrue(
            verify_app_authored_record(
                c,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
            ),
            "wrong App or bot on a new comment",
        )
        body = c["body"]
        if body.startswith("<!-- reviewsensei:usage-append:v1 "):
            usage_intents.append((e, _standalone_marker(case, body)))
            continue
        if body.startswith(_USAGE_PREFIX):
            detached_usage.append(
                (e, _usage_part(case, _standalone_marker(case, body), head))
            )
            continue
        markers = extract_v6_record_markers(body)
        case.assertEqual(
            len(markers), 1, "each normal ledger comment must contain one typed record"
        )
        records.append(markers[0])
    expected = [
        OwnerMarkerRecord,
        BatchPlanRecord,
        BatchDispatchRecord,
        BatchOutputRecord,
    ]
    if dispositions:
        expected.append(ReassessmentPartRecord)
    expected += [
        UnresolvedResultRecord,
        WriteIntentRecord,
        CompletionReceiptRecord,
        WriteIntentRecord,
        CompletionReceiptRecord,
    ]
    if approval:
        expected += [WriteIntentRecord, CompletionReceiptRecord]
    case.assertEqual(
        [type(record) for record in records],
        expected,
        "unexpected changed-head record sequence",
    )
    owner, plan, dispatch, output = records[:4]
    saved_at = 4 + int(bool(dispositions))
    saved, intent, receipt, check, checked = records[saved_at : saved_at + 5]
    usage = result["outcome"].get("provider_usage")
    if case.expect_provider_usage:
        case.assertIsInstance(usage, dict)
        case.assertEqual(usage["head_sha"], head)
        inline = [
            line
            for line in fresh[3]["body"].splitlines()
            if line.startswith(_USAGE_PREFIX)
        ]
        case.assertEqual(len(inline), 1)
        primary = _usage_part(case, inline[0], head)
        case.assertEqual(primary["source"], canonical_sha256(record_to_dict(output)))
        rows = list(primary["rows"])
        case.assertEqual(len(detached_usage), int(bool(dispositions)))
        case.assertEqual(len(usage_intents), len(detached_usage))
        if dispositions:
            [(event, doc)] = detached_usage
            [(intent_event, intent_body)] = usage_intents
            case.assertEqual(doc["source"], canonical_sha256(record_to_dict(saved)))
            case.assertIn("carried-verification", {row["stage"] for row in doc["rows"]})
            rows.extend(doc["rows"])
            case.assertEqual(fresh[saved_at]["body"], format_v6_record_comment(saved))
            case.assertEqual(posted[-2], intent_event)
            case.assertEqual(posted[-1], event)
            part_marker = _standalone_marker(case, fresh[-1]["body"])
            case.assertEqual(
                intent_body,
                f"<!-- reviewsensei:usage-append:v1 repo={REPO_ID} pr={PR_NUMBER} head={head} "
                f"source={doc['source']} part=0/1 sha256={canonical_sha256(part_marker)} -->",
            )
        dispatched = [
            row
            for row in rows
            if row["state"] in ("outcome_unknown", "response_received")
        ]
        calls = sum(
            e["kind"] in ("infer_review", "infer_decision", "infer_verify")
            for e in events
        )
        case.assertEqual(len(dispatched), calls)
        case.assertEqual(usage["dispatched_attempts"], calls)
        case.assertTrue(usage["dispatch_inventory_complete"])
        for token in (
            "prompt_tokens",
            "completion_tokens",
            "total_tokens",
            "cached_prompt_tokens",
            "reasoning_tokens",
        ):
            counts = [
                row["tokens"][token]
                for row in dispatched
                if row["tokens"] is not None and row["tokens"][token] is not None
            ]
            case.assertEqual(
                usage["tokens"][token]["known_subtotal"],
                sum(counts) if counts else None,
            )
            case.assertEqual(
                usage["tokens"][token]["complete_total"],
                sum(counts) if len(counts) == calls else None,
            )
            case.assertEqual(usage["tokens"][token]["measured_attempts"], len(counts))
    else:
        case.assertIsNone(usage)
        case.assertEqual(detached_usage, [])
        case.assertEqual(usage_intents, [])
    operation = f"v6:{REPO_ID}:{PR_NUMBER}:{head[:12]}:pr_review_publish"
    effect_prefix = f"v6:{REPO_ID}:{PR_NUMBER}:{head}"
    ops = [operation] * (saved_at + 3) + [f"{effect_prefix}:check"] * 2
    if approval:
        ops += [f"{effect_prefix}:approval"] * 2
        reserved, confirmed = records[-2:]
        case.assertEqual(
            (reserved.effect_kind, reserved.payload_sha256),
            ("pr_approval_publish", confirmed.payload_sha256),
        )
        case.assertEqual(
            confirmed.github_effect_id, result["outcome"]["approval_review_id"]
        )
    case.assertEqual([r.operation_id for r in records], ops)
    case.assertEqual(
        (
            owner.slot_key,
            owner.run_id,
            owner.run_attempt,
            owner.workflow_sha,
            owner.pr_head_sha,
        ),
        (
            f"v6-pr:github.com:{APP_ID}:{INSTALLATION_ID}:{REPO_ID}:{PR_NUMBER}",
            str(run_id),
            1,
            case.workflow_sha,
            head,
        ),
    )
    case.assertEqual(
        (owner.generation, owner.lease_epoch),
        (result["outcome"]["generation"], result["outcome"]["lease_epoch"]),
    )
    case.assertEqual(dispatch.generation, owner.generation)
    for record in records[saved_at + 1 :]:
        case.assertEqual(record.writer_epoch, owner.lease_epoch)
        if isinstance(record, WriteIntentRecord):
            case.assertEqual(record.generation, owner.generation)
            case.assertEqual(record.pr_head_sha, head)
    case.assertEqual(
        (
            plan.base_sha,
            plan.merge_base_sha,
            plan.pr_head_sha,
            saved.pr_head_sha,
        ),
        (case.base, case.base, head, head),
    )
    inputs = dict(
        base_sha=plan.base_sha,
        merge_base_sha=plan.merge_base_sha,
        inventory_sha256=plan.inventory_sha256,
        policy_digest=plan.policy_digest,
        configuration_digest=plan.configuration_digest,
    )
    input_id = canonical_sha256({**inputs, "head_sha": head})[:12]
    suffix = f"{operation}:{head[:12]}:{input_id}"
    case.assertEqual(
        (plan.record_id, saved.record_id), (f"batch-plan:{suffix}", f"result:{suffix}")
    )
    # Dispatches and the carried intent name this *physical plan*, including
    # the operation and budget. A content-only partition digest is not enough.
    plan_sha = canonical_sha256(record_to_dict(plan))
    case.assertEqual(len(plan.batches), 1)
    case.assertEqual(
        (dispatch.batch_id, output.batch_id), (plan.batches[0]["batch_id"],) * 2
    )
    case.assertEqual((dispatch.plan_sha256, output.plan_sha256), (plan_sha, plan_sha))
    case.assertTrue(plan.primary_call_budget)
    case.assertIsNotNone(dispatch.accounting)
    case.assertIsNotNone(output.accounting)
    case.assertEqual(dispatch.accounting.deadline_ms, output.accounting.deadline_ms)
    case.assertEqual(
        (intent.effect_kind, check.effect_kind), ("pr_review_publish", "check_run")
    )
    case.assertEqual(
        (receipt.payload_sha256, checked.payload_sha256),
        (saved.payload_sha256, check.payload_sha256),
    )
    case.assertEqual(
        (receipt.github_effect_id, checked.github_effect_id),
        (result["outcome"]["github_effect_id"], result["outcome"]["check_run_id"]),
    )

    case.assertEqual(canonical_sha256(saved.findings_payload), saved.payload_sha256)
    case.assertEqual(intent.payload_sha256, saved.payload_sha256)
    case.assertEqual(
        intent.target_location, f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews"
    )
    review_events = [
        e
        for e in events
        if e["kind"] == "review" and e["id"] == receipt.github_effect_id
    ]
    case.assertEqual(len(review_events), 1)
    review_at = events.index(review_events[0])
    case.assertLess(events.index(posted[saved_at + 1]), review_at)
    case.assertLess(review_at, events.index(posted[saved_at + 2]))
    (native,) = [
        review for review in pr["reviews"] if review["id"] == receipt.github_effect_id
    ]
    case.assertEqual(native["commit_id"], head)
    case.assertEqual(
        native["body"].splitlines()[-1], effect_tag(operation, saved.payload_sha256)
    )
    case.assertTrue(
        verify_app_authored_record(
            native,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
    )
    (envelope,) = saved.findings_payload
    case.assertEqual(envelope["inventory_sha256"], plan.inventory_sha256)
    case.assertEqual(envelope.get("prior_head_sha"), previous_head)
    verified = [e for e in events if e["kind"] == "infer_verify"]
    rows = envelope.get("prior_finding_dispositions", [])
    case.assertEqual(
        [
            (r["fingerprint"], r["thread_id"], r["prior_head_sha"], r["status"])
            for r in rows
        ],
        dispositions,
    )
    if not dispositions:
        case.assertEqual(verified, [])
        return None
    case.assertTrue(all(r["head_sha"] == head for r in rows))
    roots = {t["id"]: t["comments"]["nodes"][0] for t in pr["review_threads"]}
    for row in rows:
        root = roots[row["thread_id"]]
        case.assertEqual(root["originalCommit"]["oid"], row["prior_head_sha"])
        instance = finding_instance_from_body(root["body"])
        case.assertIsNotNone(instance)
        case.assertEqual(row["instance"], instance)
    carried = records[4]
    case.assertEqual(carried.pr_head_sha, head)
    claim = {
        "kind": "packed-carried-finding-intent-v1",
        "input_digest": input_id,
        "plan_sha256": plan_sha,
        "deadline_ms": dispatch.accounting.deadline_ms,
        "remaining_calls": plan.effective_provider_calls
        - output.accounting.usage.metered_calls,
        "primary_call_budget": True,
        "remaining_output_bytes": MAX_TOTAL_OUTPUT_BYTES
        - output.accounting.usage.output_liability,
    }
    binding = canonical_sha256(claim)
    case.assertEqual(canonical_sha256(dict(carried.part_payload)), binding)
    case.assertEqual(dict(carried.part_payload), claim)
    case.assertEqual(carried.binding, binding)
    case.assertEqual(
        carried.record_id, f"carried-finding-intent:{operation}:{binding[:24]}"
    )
    # The intent reserves work; it is not the separately verified disposition.
    (verify,) = verified
    case.assertEqual(
        (verify["head"], verify["candidates"]),
        (head, [fp for fp, _, _, _ in dispositions]),
    )
    case.assertLess(events.index(posted[4]), events.index(verify))
    case.assertLess(events.index(verify), events.index(posted[saved_at]))
    return posted[4]["id"]
