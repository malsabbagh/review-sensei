"""A receipt settles exactly one intent for its original write and PR head."""

from dataclasses import replace

import pytest
from autofix_github import API, APP, BOT, DATE, History
from review_sensei_github.v6_coordinator_client import build_v6_slot_key
from review_sensei_github.v6_recovery_ledger import (
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    format_v6_record_marker,
)

from review_sensei.errors import ReviewInputError


def _earlier(*, legacy=False):
    prior = History(head="a" * 40)
    slot = build_v6_slot_key(
        host="github.com",
        app_id=APP.app_id,
        installation_id=4,
        base_repo_id=prior.scope.repository_id,
        pr_number=prior.scope.pull_request,
    )
    source = (
        replace(prior.records[0], record_id="prior-result")
        if legacy
        else OwnerMarkerRecord(
            record_id="prior-owner",
            slot_key=slot,
            operation_id=prior.op,
            reservation_id="prior-reservation",
            generation=4,
            lease_epoch=8,
            run_id="111",
            run_attempt=1,
            pr_head_sha=prior.head,
            workflow_sha="1" * 40,
            acquired_at="2026-12-22T20:57:00Z",
            expires_at=DATE,
            coordinator_attestation_mac="2" * 64,
        )
    )
    intent = replace(
        prior.records[1],
        record_id="prior-intent",
        writer_epoch=8,
        generation=None if legacy else 4,
    )
    receipt = replace(
        prior.records[2], record_id="prior-receipt", writer_epoch=8, github_effect_id=81
    )
    return source, intent, receipt


def _admit(*records):
    gh = History()
    for i, record in enumerate(records):
        gh.comments.insert(
            i, dict(id=20 + i, body=format_v6_record_marker(record), **BOT)
        )
    return gh.admit()


@pytest.mark.parametrize("legacy", [True, False])
def test_prior_write_with_exact_head_evidence_can_be_settled(legacy):
    assert _admit(*_earlier(legacy=legacy)).scope.head_sha == "2" * 40


@pytest.mark.parametrize("legacy", [True, False])
@pytest.mark.parametrize(
    "change",
    [
        {},
        {"pr_head_sha": "b" * 40},
        {"target_digest": "b" * 64},
        {"payload_sha256": "b" * 64},
        {"generation": 5},
        {"target_location": API + "/pulls/43/reviews"},
    ],
)
def test_one_receipt_never_clears_two_intents(legacy, change):
    source, intent, receipt = _earlier(legacy=legacy)
    other = replace(intent, record_id="other-intent", **change)
    with pytest.raises(ReviewInputError, match="autofix_uncertain_review_effect"):
        _admit(source, intent, receipt, other)


@pytest.mark.parametrize("legacy", [True, False])
@pytest.mark.parametrize(
    "change", ["no_source", "no_intent", "head", "payload", "epoch", "operation"]
)
def test_settlement_requires_matching_independent_head_and_exact_receipt(
    legacy, change
):
    source, intent, receipt = _earlier(legacy=legacy)
    if change == "head":
        # Keep the abbreviated operation prefix identical.
        intent = replace(intent, pr_head_sha="a" * 39 + "b")
    if change == "payload":
        receipt = replace(receipt, payload_sha256="b" * 64)
    if change == "epoch":
        receipt = replace(receipt, writer_epoch=5)
    if change == "operation":
        receipt = replace(receipt, operation_id="another")
    records = {"no_source": (intent, receipt), "no_intent": (source, receipt)}.get(
        change, (source, intent, receipt)
    )
    with pytest.raises(ReviewInputError, match="autofix_uncertain_review_effect"):
        _admit(*records)


@pytest.mark.parametrize("change", ["generation", "epoch", "head", "duplicate"])
def test_a_different_owner_cannot_clear_a_prior_intent(change):
    owner, intent, receipt = _earlier()
    if change == "generation":
        owner = replace(owner, generation=5)
    if change == "epoch":
        owner = replace(owner, lease_epoch=6)
    if change == "head":
        owner = replace(owner, pr_head_sha="9" * 40)
    extra = (replace(owner, record_id="other-owner"),) if change == "duplicate" else ()
    with pytest.raises(ReviewInputError, match="autofix_uncertain_review_effect"):
        _admit(owner, intent, receipt, *extra)


def test_check_write_shares_the_pr_lease_and_has_its_own_operation():
    owner, intent, receipt = _earlier()
    op = f"v6:101:42:{owner.pr_head_sha}:check"
    check = replace(
        intent,
        operation_id=op,
        record_id="check",
        effect_kind="check_run",
        target_location=API + "/check-runs",
        payload_sha256="f" * 64,
    )
    proof = NonSubmissionProofRecord(
        record_id="check-not-sent",
        slot_key=owner.slot_key,
        operation_id=op,
        generation=owner.generation,
        pr_head_sha=owner.pr_head_sha,
        proof_kind="pre_dispatch_terminal_abort",
        payload_sha256=check.payload_sha256,
        recorded_at=DATE,
    )
    with pytest.raises(ReviewInputError, match="autofix_uncertain_review_effect"):
        _admit(owner, intent, receipt, check)
    assert _admit(owner, intent, receipt, check, proof).scope.head_sha == "2" * 40
    with pytest.raises(ReviewInputError, match="autofix_uncertain_review_effect"):
        _admit(
            owner,
            intent,
            receipt,
            check,
            replace(proof, operation_id=intent.operation_id),
        )
