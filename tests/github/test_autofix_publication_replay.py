"""Publication replay at the installed and hosted entry points with synthetic peers."""

import sys

import pytest
from review_sensei_github import autofix_apply as apply
from review_sensei_github import autofix_publication as publication
from test_autofix_apply import ready, setup_case
from test_autofix_cli import invoke
from test_autofix_preview import NOW

from review_sensei.autofix import private
from review_sensei.errors import ReviewInputError
from tests.support import autofix_publisher_fixture as peer

pytestmark = pytest.mark.skipif(
    sys.platform not in ("linux", "darwin"), reason="POSIX operator store"
)


@pytest.fixture
def box(tmp_path, monkeypatch, capsys):
    return setup_case(tmp_path.resolve(), monkeypatch, capsys)


def installed(box, capsys):
    invoke(capsys, box.apply, status=2)
    ready(box)
    return invoke(capsys, box.apply)


def test_replay_revalidates_the_entire_saved_result_before_contact(box, capsys):
    good = installed(box, capsys)
    path = box.root / "publication/result.json"
    key = box.owner.proposal_key
    saved = private.reopen(path, key)
    for mutation in (
        dict(schema="other"),
        dict(status="held"),
        dict(reason="autofix_write_unresolved"),
        dict(operation_key="d" * 64),
        dict(expected_head_sha="f" * 40),
        dict(proposal_digest="c" * 64),
        dict(current=1),
        dict(observed_head_sha=good["expected_head_sha"]),
        dict(observed_head_sha="SENSITIVE_SENTINEL", current=False),
        dict(receipt=saved["receipt"] | {"receipt_digest": "f" * 64}),
        dict(unrecognized=True),
    ):
        path.unlink()
        private.record(path, key, saved | mutation)
        for argv in (box.observe, box.apply):
            report = invoke(capsys, argv, status=2)
            assert report["reason"] == "autofix_publisher_history_changed"
        assert private.reopen(path, key) == saved | mutation
        assert box.calls == ["apply"]


@pytest.mark.parametrize("head", [None, "1" * 40])
def test_saved_confirmation_outlives_a_fresh_head_observation(
    box, capsys, monkeypatch, head
):
    first = installed(box, capsys)
    path = box.root / "publication/result.json"
    saved = private.read(path)
    respond = peer.response

    def moved(*args):
        envelope = respond(*args)
        envelope["data"].update(
            current=False,
            observed_head_sha=head,
            reason="autofix_head_unavailable" if head is None else None,
        )
        return envelope

    monkeypatch.setattr(peer, "response", moved)
    report = invoke(capsys, box.observe)
    assert report["state"] == "confirmed" and not report["current"]
    assert report["observed_head_sha"] == head
    assert report["receipt_digest"] == first["receipt_digest"]
    assert private.read(path) == saved and box.calls == ["apply", "read"]


@pytest.mark.parametrize(
    "path",
    [
        ".confirmation",
        "publication/claim.json",
        "publication/proposal.json",
        "publication/authorization.json",
        ".publication-attempt",
        "publication/dispatch.json",
        "publication/result.json",
    ],
)
def test_unreadable_journal_entries_have_one_bounded_reason(box, capsys, path):
    installed(box, capsys)
    item = box.root / path
    item.unlink()
    private.create(item, b'{"body":{},"mac_sha256":"SENSITIVE_SENTINEL"}')
    for args in (box.observe, box.apply):
        assert (
            invoke(capsys, args, status=2)["reason"]
            == "autofix_publisher_history_changed"
        )
    assert box.calls == ["apply"]


def test_installed_inner_claim_is_not_a_replacement_for_a_lost_witness(box, capsys):
    installed(box, capsys)
    (box.root / ".confirmation").unlink()
    assert (box.root / "publication/claim.json").is_file()
    for args in (box.observe, box.apply):
        assert (
            invoke(capsys, args, status=2)["reason"]
            == "autofix_publisher_history_changed"
        )
    assert not (box.root / ".confirmation").exists()
    assert box.calls == ["apply"]


def test_one_marker_without_a_response_reads_and_preserves_unobserved(
    box, capsys, monkeypatch
):
    invoke(capsys, box.apply, status=2)
    ready(box)
    record = private.record
    folder = box.root / "publication"

    def interrupt(path, key, body):
        if path == folder / "dispatch.json":
            raise OSError("SENSITIVE_SENTINEL")
        record(path, key, body)

    with monkeypatch.context() as changes:
        changes.setattr(private, "record", interrupt)
        assert invoke(capsys, box.apply, status=2)["state"] == "held"
    assert not box.calls
    assert (box.root / ".publication-attempt").is_file()
    assert not (folder / "dispatch.json").exists()
    respond = peer.response

    def unknown(*args):
        envelope = respond(*args)
        envelope["data"].update(
            status="held",
            current=False,
            receipt=None,
            observed_head_sha=None,
            reason="autofix_publication_unobserved",
        )
        return envelope

    monkeypatch.setattr(peer, "response", unknown)
    for args in (box.apply, box.observe):
        report = invoke(capsys, args, status=2)
        assert report["reason"] == "autofix_publication_unobserved"
        assert report["first_observation"]["reason"] == report["reason"]
    assert box.calls == ["read", "read"]
    assert not (folder / "result.json").exists()
    assert not (folder / "dispatch.json").exists()


def test_preview_inspection_never_restarts_a_lost_proposal(box, capsys):
    (ready_file,) = box.root.rglob("ready.json")
    ready_file.unlink()
    assert invoke(capsys, box.apply, status=2)["state"] == "held"
    assert not ready_file.exists() and not (box.root / ".confirmation").exists()
    assert box.ledger.effects == ["baseline", "propose", "verify"] and not box.calls


def test_advancing_clock_does_not_mint_a_new_confirmation(box, capsys, monkeypatch):
    times = []

    def advancing():
        times.append(NOW + len(times))
        return times[-1]

    monkeypatch.setattr(apply, "clock", advancing)
    initial = invoke(capsys, box.apply, status=2)
    auth = ready(box, checked_at=NOW + 10)
    monkeypatch.setattr(peer, "NOW", NOW + 30)
    monkeypatch.setattr(publication, "clock", lambda: NOW + 31)
    report = invoke(capsys, box.apply)
    assert len(times) > 5
    assert report["authorization_sha256"] == initial["authorization_sha256"]
    assert auth["body"]["confirmed_at"] in times
    assert box.ledger.effects == ["baseline", "propose", "verify"]
    assert box.calls == ["apply"]


def test_summary_rejects_publication_state_reason_conflicts(box, capsys):
    waiting = invoke(capsys, box.apply, status=2)
    assert apply.publication_summary(waiting).reason == "publisher_not_ready"
    ready(box)
    confirmed = invoke(capsys, box.apply)
    for bad in (
        confirmed | dict(reason=waiting["reason"]),
        confirmed | dict(reason="autofix_head_unavailable"),
        confirmed | dict(reason="SENSITIVE_SENTINEL"),
        waiting | dict(observed_head_sha="1" * 40),
        waiting | dict(state="refused"),
        waiting | dict(state="discrepant"),
        waiting
        | dict(
            state="refused", reason="autofix_grant_revoked", observed_head_sha="1" * 40
        ),
    ):
        with pytest.raises(ReviewInputError, match="publisher_unresolved"):
            apply.publication_summary(bad)
        with pytest.raises(ReviewInputError, match="publisher_unresolved"):
            apply.publication_view(bad, expected=box.selected, head=box.history.head)


def test_admission_expiring_during_confirmation_cannot_be_frozen(
    box, capsys, monkeypatch
):
    original = apply.authorize_apply
    expired = False

    def authorize(**kwargs):
        nonlocal expired
        authorization = original(**kwargs)
        expired = True
        return authorization

    monkeypatch.setattr(apply, "authorize_apply", authorize)
    monkeypatch.setattr(
        apply, "clock", lambda: box.history.scope.expires_at if expired else NOW
    )
    held = invoke(capsys, box.apply, status=2)
    assert expired and held["state"] == "held"
    assert not (box.root / ".confirmation").exists()
    assert not (box.root / ".publication-attempt").exists()
    assert not box.calls and box.ledger.effects == ["baseline", "propose", "verify"]


@pytest.mark.parametrize(
    "state,reason",
    [
        ("refused", "autofix_grant_revoked"),
        ("discrepant", "autofix_commit_mismatch"),
    ],
)
def test_cli_holds_inconsistent_nonconfirmation_before_rendering(
    box, capsys, monkeypatch, state, reason
):
    waiting = invoke(capsys, box.apply, status=2)
    declined = waiting | dict(state=state, reason=reason)
    for change in (
        {"receipt_digest": "d" * 64},
        {"commit_sha": peer.COMMIT},
        {"observed_head_sha": "1" * 40 if state == "refused" else "invalid"},
        {"current": True},
        {"observed_head_sha": "0" * 40},
    ):
        monkeypatch.setattr(
            apply, "apply_locked", lambda *_args, **_kwargs: declined | change
        )
        for argv in (box.apply, box.observe):
            held = invoke(capsys, argv, status=2)
            assert held["reason"] == "autofix_publisher_unresolved"
            assert "commit_sha" not in held and "receipt_digest" not in held
            assert "Recorded commit" not in invoke(capsys, argv, status=2, human=True)
    assert not box.calls


def test_replay_after_confirmation_cannot_append_a_first_refusal(
    box, capsys, monkeypatch
):
    installed(box, capsys)
    folder = box.root / "publication"
    response = peer.response
    saved = private.read(folder / "result.json")

    def decline(*args):
        frame = response(*args)
        frame["data"].update(
            status="refused",
            reason="autofix_grant_revoked",
            current=False,
            observed_head_sha=None,
            receipt=None,
        )
        return frame

    monkeypatch.setattr(peer, "response", decline)
    for argv in (box.apply, box.observe):
        assert (
            invoke(capsys, argv, status=2)["reason"]
            == "autofix_publisher_receipt_mismatch"
        )
        assert private.read(folder / "result.json") == saved
        assert not (folder / "first-observation.json").exists()
    assert box.calls == ["apply", "read", "read"]


def test_reconciliation_and_post_dispatch_repeats_bypass_preview(
    box, capsys, monkeypatch
):
    held = invoke(capsys, box.apply, status=2)
    assert box.ledger.effects == ["baseline", "propose", "verify"]
    with monkeypatch.context() as changes:
        changes.setattr(
            apply,
            "preview",
            lambda *a, **kw: pytest.fail("preview during reconciliation"),
        )
        assert (
            invoke(capsys, box.observe, status=2)["operation_key"]
            == held["operation_key"]
        )
    ready(box)
    assert invoke(capsys, box.apply)["operation_key"] == held["operation_key"]
    monkeypatch.setattr(
        apply, "preview", lambda *a, **kw: pytest.fail("preview after dispatch")
    )
    for argv in (box.apply, box.observe):
        assert invoke(capsys, argv)["operation_key"] == held["operation_key"]
    assert box.ledger.effects == ["baseline", "propose", "verify"]
    assert box.calls == ["apply", "read", "read"]
