"""Fault controls on copies of an installed changed-head readback; no calls or writes."""

from copy import deepcopy
from dataclasses import replace

from review_sensei_github.v6_recovery_ledger import (
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
    record_to_dict,
)

from tests.qualification.v6_changed_head_oracle import assert_packed_publication


def assert_controls(case, original, *, marker_id, head, run_id, status):
    def rebound(part, **fields):
        claim = dict(part.part_payload, **fields)
        binding = canonical_sha256(claim)
        return replace(
            part,
            part_payload=claim,
            binding=binding,
            record_id=f"carried-finding-intent:{part.operation_id}:{binding[:24]}",
        )

    # Re-serialize internally valid records for link controls. A refusal due
    # only to a broken outer marker checksum would not test these bindings.
    variants = (
        "wrong head",
        "wrong operation",
        "wrong App",
        "wrong bot",
        "missing",
        "duplicate",
        "untyped",
        "wrong kind",
        "wrong input",
        "wrong physical plan",
        "wrong binding",
        "wrong verifier candidate",
        "wrong disposition",
    )
    for variant in variants:
        with case.subTest(changed_head_control=variant):
            changed = deepcopy(original)
            events, comments = changed["events"], changed["pr"]["comments"]
            event = next(
                e
                for e in events
                if (e["kind"], e.get("id")) == ("issue_comment", marker_id)
            )
            comment = next(c for c in comments if c["id"] == marker_id)
            (part,) = extract_v6_record_markers(comment["body"])
            if variant == "missing":
                comments.remove(comment)
                events.remove(event)
            elif variant == "duplicate":
                # A *new* physical ID and a matching real-shaped event, not
                # two list references to the same existing comment.
                new_id = max(c["id"] for c in comments) + 1
                comments.insert(comments.index(comment) + 1, dict(comment, id=new_id))
                events.insert(events.index(event) + 1, dict(event, id=new_id))
            elif variant == "untyped":
                comment["body"] = "carried-finding-intent: not a ledger record"
            elif variant == "wrong App":
                comment["performed_via_github_app"]["id"] += 1
            elif variant == "wrong bot":
                comment["user"]["id"] += 1
            elif variant == "wrong disposition":
                saved_comment = comments[comments.index(comment) + 1]
                (saved,) = extract_v6_record_markers(saved_comment["body"])
                rows = record_to_dict(saved)["findings_payload"]
                rows[0]["prior_finding_dispositions"][0]["prior_head_sha"] = head
                saved_comment["body"] = format_v6_record_marker(
                    replace(saved, findings_payload=rows)
                )
            elif variant == "wrong verifier candidate":
                # A valid verification event for a different prior cannot
                # account for this published disposition.
                verify = next(e for e in events if e["kind"] == "infer_verify")
                verify["candidates"] = ["0" * 64]
            else:
                if variant == "wrong head":
                    # Same short operation prefix, different full Git SHA.
                    part = replace(
                        part, pr_head_sha=head[:-1] + ("0" if head[-1] != "0" else "1")
                    )
                elif variant == "wrong operation":
                    part = replace(part, operation_id=part.operation_id + ":other")
                elif variant == "wrong binding":
                    part = replace(part, binding="0" * 64)
                elif variant == "wrong kind":
                    part = rebound(part, kind="other")
                elif variant == "wrong input":
                    part = rebound(part, input_digest="0" * 12)
                elif variant == "wrong physical plan":
                    part = rebound(part, plan_sha256="0" * 64)
                comment["body"] = format_v6_record_marker(part)
            with case.assertRaises(AssertionError):
                assert_packed_publication(
                    case, changed, head=head, run_id=run_id, status=status
                )
