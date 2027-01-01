"""Exercise delegated workflow ingress against the same preview and publication stores."""

from __future__ import annotations

import sys
from dataclasses import replace
from datetime import UTC, datetime

import pytest
from review_sensei_github import autofix_apply as apply
from review_sensei_github import autofix_delegation_control as control
from review_sensei_github import autofix_direct as direct
from review_sensei_github import autofix_hosted as hosted
from review_sensei_github import autofix_publication as publication
from review_sensei_github.autofix_direct import handle_direct
from review_sensei_github.autofix_publisher_control import (
    load_publisher,
    publication_ready,
)
from test_autofix_apply import ready, setup_case
from test_autofix_cli import invoke
from test_autofix_delegation_control import install_synthetic_delegation
from test_autofix_preview import NOW, stop_at
from test_autofix_publisher_control import register

from review_sensei.autofix import private
from review_sensei.autofix.contract import canonical, digest, parse_document
from review_sensei.errors import ReviewInputError
from tests.support import autofix_publisher_fixture as peer

pytestmark = pytest.mark.skipif(
    sys.platform not in ("linux", "darwin"), reason="POSIX operator store"
)


@pytest.fixture
def box(tmp_path, monkeypatch, capsys):
    return setup_case(tmp_path.resolve(), monkeypatch, capsys, remote=True, direct=True)


def enroll(box):
    install_synthetic_delegation(
        box.root,
        enrollment=box.owner,
        actor_id=box.command.actor_id,
        key=b"d" * 32,
        now=NOW,
    )


def prepare(box):
    enroll(box)
    outcome = handle_direct(box.root, box.command)
    assert outcome.state == "held" and outcome.reason == "publisher_not_ready"
    assert outcome.proposal_digest and not box.calls
    box.selected = box.observe[-1] = box.apply[-2] = outcome.proposal_digest
    return ready(box)


@pytest.mark.parametrize(
    "created",
    [
        None,
        1234,
        "2026-11-09T10:11:12",
        "2026-11-09T10:11:12.000Z",
        "2026-11-09T10:11:12+00:00",
        "2026-11-09T11:11:12+01:00",
        "2026-11-09 10:11:12Z",
        "2026-11-09T10:11:12z",
        "2026-11-9T10:11:12Z",
        "2026-02-29T10:11:12Z",
        "2026-11-09T10:11:60Z",
    ],
)
def test_bad_delegation_time_refuses_without_binding(box, created):
    enroll(box)
    with pytest.raises(ReviewInputError, match="^autofix_invalid_command$") as caught:
        handle_direct(box.root, replace(box.command, created_at=created))
    assert caught.value.__context__ is None
    assert not box.ledger.calls and not box.calls
    assert not (box.root / "source.json").exists()
    assert not (box.root / "delegated.json").exists()


def test_hosted_publisher_exists_before_delegation_and_never_recurses(box, monkeypatch):
    owner = load_publisher(box.root)
    assert (owner.route, owner.qualification) == ("hosted", "synthetic")
    assert box.selected is None and not (box.root / "delegation").exists()
    reads = []

    def counted(root):
        reads.append((root / "delegation").exists())
        assert len(reads) <= 2
        return load_publisher(root)

    monkeypatch.setattr(control, "load_publisher", counted)
    with pytest.raises(
        ReviewInputError, match="^autofix_delegation_control_unavailable$"
    ):
        control.load_delegation(box.root, enrollment=owner)
    assert not reads
    enroll(box)
    assert reads == [False, True]
    assert not box.calls and not box.ledger.calls


def test_delegation_reuses_the_publisher_pins_and_review_seal(box):
    prepare(box)
    control = parse_document(private.read(box.root / "publisher/control.json"))
    for read_only in (False, True):
        owner = load_publisher(box.root, read_only=read_only)
        assert owner.proposal_key == box.load().key
        assert owner.authorization_key_sha256 == control["authorization_key_sha256"]
        assert owner.receipt_key_sha256 == control["receipt_key_sha256"]
        for name in ("delegation/control.json", "delegated.json"):
            assert private.reopen(
                box.root / name, owner.proposal_key
            ) == private.reopen(box.root / name, box.load().key)
    assert not box.calls


@pytest.mark.parametrize("lost", [False, True])
def test_original_proof_allows_only_bound_reads_after_revocation(
    box, lost, monkeypatch
):
    prepare(box)
    box.lose = lost
    if lost:
        with pytest.raises(ReviewInputError):
            handle_direct(box.root, box.command)
    else:
        assert handle_direct(box.root, box.command).commit_sha == peer.COMMIT
    private.create(box.root / "delegation/disabled", b"")
    proof = private.read(box.root / "delegated.json")
    # Observation must not re-enter active readiness after disablement.
    monkeypatch.setattr(
        publication,
        "publication_ready",
        lambda *a, **kw: pytest.fail("active readiness on read"),
    )
    with private.exclusive(box.root):
        with pytest.raises(ReviewInputError, match="publisher_confirmation_mismatch"):
            publication.retained(box.root, expected=None, head=None, trigger=None)
        report = apply.apply_locked(
            box.root,
            expected=box.selected,
            head=box.history.head,
            push=False,
            reconcile=True,
        )
    assert report["commit_sha"] == peer.COMMIT
    assert private.read(box.root / "delegated.json") == proof
    assert box.calls == ["apply", "read"]
    assert box.ledger.effects == ["baseline", "propose", "verify"]


def test_reconciliation_rechecks_hosted_route_without_an_event(box, monkeypatch):
    prepare(box)
    assert handle_direct(box.root, box.command).state == "confirmed"
    prior = publication.retained(
        box.root, expected=box.selected, head=box.history.head, trigger=None
    )
    original = parse_document(private.read(box.root / "publisher/control.json"))
    box.write("publisher/control.json", canonical(original | {"route": "local"}))

    read = private.read

    def guarded(path, **kwargs):
        if path.parent == box.root / "publisher" and path.name.endswith(".key"):
            pytest.fail("reader opened a local role key")
        return read(path, **kwargs)

    monkeypatch.setattr(private, "read", guarded)
    with private.exclusive(box.root):
        with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
            apply.observe_attempt(prior)
        with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
            apply.apply_locked(
                box.root,
                expected=box.selected,
                head=box.history.head,
                push=False,
                reconcile=True,
            )
    assert box.calls == ["apply"]


def test_delegated_readiness_authenticates_the_role_before_dispatch(box):
    authorization = prepare(box)
    proposal = parse_document(private.read(box.root / "publication/proposal.json"))
    options = dict(proposal=proposal, authorization=authorization, now=NOW)
    assert publication_ready(box.owner, **options)
    bad = authorization | {"mac_sha256": digest("different delegated MAC")}
    assert bad["mac_sha256"] != authorization["mac_sha256"]
    changed = options | {"authorization": bad}
    marker = register(box.root, changed, checked_at=NOW, expires_at=NOW + 40)
    assert marker["body"]["authorization_sha256"] == digest(bad)
    assert not publication_ready(box.owner, **changed)
    policy = direct.load_delegation(box.root, enrollment=box.owner)
    with pytest.raises(ReviewInputError):
        direct.invoke_delegated(
            enrollment=box.owner, policy=policy, read_only=False, **changed
        )
    private.create(box.root / "delegation/disabled", b"")
    assert not publication_ready(box.owner, **options)
    assert not box.calls
    assert not (box.root / ".publication-attempt").exists()
    assert not (box.root / "publication/dispatch.json").exists()


@pytest.mark.parametrize("replay", [False, True])
def test_direct_fixture_checks_the_publisher_route_before_reading_keys(
    box, monkeypatch, replay
):
    if replay:
        prepare(box)
        assert handle_direct(box.root, box.command).state == "confirmed"
    else:
        enroll(box)
    control = box.root / "publisher" / "control.json"
    doc = parse_document(private.read(control))
    box.write("publisher/control.json", canonical(doc | {"route": "local"}))
    read = private.read

    def guarded(path, **kwargs):
        if path.parent == control.parent and path.name.endswith(".key"):
            pytest.fail("fixture opened a local publisher key")
        return read(path, **kwargs)

    monkeypatch.setattr(private, "read", guarded)
    with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
        handle_direct(box.root, box.command)
    assert box.calls == (["apply"] if replay else [])
    assert box.ledger.effects.count("propose") == int(replay)


def test_one_human_command_one_submission_one_publication_then_read_only(box, capsys):
    authorization = prepare(box)
    request = box.ledger.request
    auth = authorization["body"]
    delegation = private.reopen(box.root / "delegated.json", box.owner.proposal_key)
    assert delegation["body"]["request"] == request
    assert auth["delegation_sha256"] == digest(delegation)
    assert auth["source_kind"] == "delegated_issue_comment"
    assert auth["source_id"] == request["source_id"] == box.command.comment_id
    assert auth["confirmed_at"] == NOW - 1 and "previewed_at" not in auth
    assert invoke(capsys, box.apply, status=2)["state"] == "held"
    assert not box.calls
    report = handle_direct(box.root, box.command)
    assert report.state == "confirmed" and report.commit_sha == peer.COMMIT
    assert report.reason == "fresh_gates_pending"
    private.create(box.root / "delegation/disabled", b"")
    assert handle_direct(box.root, box.command) == report
    assert invoke(capsys, box.observe)["commit_sha"] == peer.COMMIT
    assert box.calls == ["apply", "read", "read"]
    assert box.ledger.effects == ["baseline", "propose", "verify"]


@pytest.mark.parametrize(
    "change",
    [
        dict(actor_id=100),
        dict(comment_id=806),
        dict(identifier="RS-AAAAAA"),
        dict(action="propose"),
    ],
)
def test_another_command_cannot_rebind_or_observe_the_held_attempt(box, change):
    prepare(box)
    with pytest.raises(ReviewInputError):
        handle_direct(box.root, replace(box.command, **change))
    assert not box.calls and box.ledger.effects.count("propose") == 1


@pytest.mark.parametrize("offset", [-6, -5, 1])
def test_comment_must_follow_opt_in(box, offset):
    enroll(box)
    stamp = datetime.fromtimestamp(NOW + offset, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    with pytest.raises(ReviewInputError, match="delegation_ineligible"):
        handle_direct(box.root, replace(box.command, created_at=stamp))
    assert not box.ledger.calls and not (box.root / "source.json").exists()


def test_no_grant_or_wrong_actor_cannot_claim_the_subject(box):
    with pytest.raises(ReviewInputError):
        handle_direct(box.root, box.command)
    enroll(box)
    with pytest.raises(ReviewInputError):
        handle_direct(box.root, replace(box.command, actor_id=88))
    assert not box.ledger.calls and not (box.root / "source.json").exists()


def test_ordinary_hosted_session_cannot_store_a_fresh_direct_command(box):
    en = box.load()
    with pytest.raises(ReviewInputError):
        hosted.hosted_session(
            en, head=en.scope.head_sha, event=box.command, action="direct"
        )
    assert not (box.root / "source.json").exists()
    assert not box.calls and not box.ledger.calls


@pytest.mark.parametrize("when", ["installation", "before_source", "after_source"])
def test_delegation_must_be_current_before_either_initial_record(
    box, monkeypatch, when
):
    enroll(box)
    source = box.root / "source.json"
    proof = box.root / "delegated.json"
    stop = box.root / "delegation/disabled"
    begin = direct.begin_delegation
    record = private.record

    def validate(**kwargs):
        if when == "installation":
            raise ReviewInputError("autofix_delegation_publisher_unavailable")
        result = begin(**kwargs)
        if when == "before_source":
            private.create(stop, b"")
        return result

    def save(path, key, body):
        record(path, key, body)
        if path == source and when == "after_source":
            private.create(stop, b"")

    monkeypatch.setattr(direct, "begin_delegation", validate)
    monkeypatch.setattr(private, "record", save)
    with pytest.raises(ReviewInputError, match="delegation_"):
        handle_direct(box.root, box.command)
    assert source.exists() == (when == "after_source")
    assert not proof.exists() and not list((box.root / "records").iterdir())
    assert not box.calls and not box.ledger.calls
    if source.exists():
        retained = source.read_bytes()
        with pytest.raises(ReviewInputError):
            handle_direct(box.root, box.command)
        assert source.read_bytes() == retained


@pytest.mark.parametrize("artifact", ["proposal", "authorization"])
@pytest.mark.parametrize("sent", [False, True])
def test_same_trigger_cannot_reopen_substituted_publication_evidence(
    box, artifact, sent
):
    prepare(box)
    if sent:
        assert handle_direct(box.root, box.command).state == "confirmed"
        private.create(box.root / "delegation/disabled", b"")
    path = box.root / "publication" / (artifact + ".json")
    stored = parse_document(private.read(path))
    if artifact == "proposal":
        stored["proposal_digest"] = digest("changed proposal")
    else:
        stored["body"]["qualification_sha256"] = digest("changed qualification")
    path.chmod(0o600)
    path.write_bytes(canonical(stored))
    calls = list(box.ledger.calls)
    with pytest.raises(ReviewInputError, match="publisher_history_changed"):
        handle_direct(box.root, box.command)
    assert box.calls == (["apply"] if sent else []) and box.ledger.calls == calls
    assert (box.root / ".publication-attempt").exists() == sent


def test_direct_requires_an_issue_comment_and_apply_mode(box):
    with pytest.raises(ReviewInputError):
        box.history.admit(action="direct")
    with pytest.raises(ReviewInputError):
        box.history.admit(action="propose", hosted=True)
    with pytest.raises(ReviewInputError):
        box.history.admit(
            action="direct",
            hosted=True,
            scope=replace(box.history.scope, mode="explicit"),
        )
    assert not box.ledger.calls


@pytest.mark.parametrize("phase", ["baseline", "propose", "verify", "export"])
def test_disable_during_generation_stops_the_next_effect(box, monkeypatch, phase):
    enroll(box)
    previous = box.ledger.invoke

    def run(*args, **kwargs):
        assert (box.root / "delegated.json").is_file()
        output = previous(*args, **kwargs)
        if box.ledger.calls[-1] == phase:
            private.create(box.root / "delegation/disabled", b"")
        return output

    monkeypatch.setattr(box.ledger, "invoke", run)
    with pytest.raises(ReviewInputError):
        handle_direct(box.root, box.command)
    assert box.ledger.calls[-1] == phase
    assert not box.calls and not (box.root / ".publication-attempt").exists()


@pytest.mark.parametrize(
    "file", ["delegated.json", "delegation/owner-opt-in.json", "publisher/control.json"]
)
def test_lost_proof_cannot_create_a_new_delegation_or_dispatch(box, file):
    authorization = prepare(box)
    proposal = parse_document(private.read(box.root / "publication/proposal.json"))
    (box.root / file).unlink()
    assert not publication_ready(
        box.owner, authorization=authorization, proposal=proposal, now=NOW
    )
    with pytest.raises((OSError, ReviewInputError)):
        handle_direct(box.root, box.command)
    assert not box.calls and box.ledger.effects.count("propose") == 1


@pytest.mark.parametrize(
    "phase,reason,outcome",
    [
        ("baseline", "disputed", "disputed"),
        ("propose", "needs_planning", "needs_planning"),
        ("verify", "failed", "unverified"),
    ],
)
def test_failure_or_dispute_has_no_publication(box, phase, reason, outcome):
    enroll(box)
    stop_at(box.ledger, phase, reason)
    first = handle_direct(box.root, box.command)
    assert first.state == outcome
    assert handle_direct(box.root, box.command) == first
    assert not box.calls and not (box.root / "publication").exists()
    assert box.ledger.effects.count("propose") == (phase != "baseline")


def test_an_uncertain_implementation_is_read_and_never_resubmitted(box):
    enroll(box)
    box.ledger.interrupt = "propose"
    with pytest.raises(TimeoutError):
        handle_direct(box.root, box.command)
    assert handle_direct(box.root, box.command).reason == "publisher_not_ready"
    assert box.ledger.effects.count("propose") == 1 and "read" in box.ledger.calls
    assert not box.calls


def test_lost_publication_reply_cannot_repeat_the_send(box, monkeypatch, capsys):
    prepare(box)
    box.lose = True
    with pytest.raises(ReviewInputError):
        handle_direct(box.root, box.command)
    private.create(box.root / "delegation/disabled", b"")
    marker = box.root / ".publication-attempt"
    witness = private.read(marker)
    calls = list(box.ledger.calls)
    for module in (
        "review_sensei.autofix.delegation",
        "review_sensei_github.autofix_delegation_control",
    ):
        with monkeypatch.context() as missing:
            missing.setitem(sys.modules, module, None)
            report = invoke(capsys, box.observe, status=2)
        assert report["state"] == "held"
        assert report["reason"] == "autofix_delegation_control_unavailable"
        assert box.calls == ["apply"] and box.ledger.calls == calls
        assert private.read(marker) == witness
        assert not (box.root / "publication/result.json").exists()
    assert handle_direct(box.root, box.command).commit_sha == peer.COMMIT
    assert box.calls == ["apply", "read"]
    assert box.ledger.effects.count("propose") == 1


@pytest.mark.parametrize("lost_reply", [False, True])
@pytest.mark.parametrize("drift", ["missing", "replaced"])
def test_reconciliation_requires_original_delegation(box, capsys, lost_reply, drift):
    prepare(box)
    box.lose = lost_reply
    if lost_reply:
        with pytest.raises(ReviewInputError):
            handle_direct(box.root, box.command)
    else:
        assert handle_direct(box.root, box.command).state == "confirmed"
    private.create(box.root / "delegation/disabled", b"")
    marker = box.root / ".publication-attempt"
    witness = private.read(marker)
    calls = list(box.ledger.calls)
    path = box.root / "delegated.json"
    original = private.read(path)
    proof = private.reopen(path, box.owner.proposal_key)
    path.unlink()
    if drift == "replaced":
        other = peer.signed(
            proof["body"] | {"qualification_sha256": digest("different")},
            b"d" * 32,
            b"reviewsensei:autofix-delegation:v1\0",
        )
        private.record(path, box.owner.proposal_key, other)
    with pytest.raises(ReviewInputError, match="delegation_"):
        handle_direct(box.root, box.command)
    assert invoke(capsys, box.observe, status=2)["state"] == "held"
    assert box.calls == ["apply"] and box.ledger.calls == calls
    assert private.read(marker) == witness
    assert (box.root / "publication/result.json").exists() != lost_reply

    # Restoring the exact proof allows readback, never a second send.
    path.unlink(missing_ok=True)
    private.create(path, original)
    assert invoke(capsys, box.observe)["commit_sha"] == peer.COMMIT
    assert box.calls == ["apply", "read"] and box.ledger.calls == calls


def test_a_propose_only_delivery_never_selects_the_delegated_path(box):
    enroll(box)
    assert hosted.handle(box.root, box.command).state == "refused"
    assert not box.calls and not box.ledger.calls


def _install_operator_delegation(box, *, key=b"d" * 32, live_qualified=True):
    from datetime import timezone

    from review_sensei.autofix.publish import (
        _AUTH,
        _AUTH_DOMAIN,
        _RECEIPT_DOMAIN,
        _RECEIPT_FIELDS,
        _seal,
    )

    owner = box.owner
    now = NOW
    scope = parse_document(private.read(box.root / "enrollment.json"))["scope"]
    binding = control._active_binding(box.root, owner, box.command.actor_id, now)
    expires_at = min(scope["expires_at"], owner.expires_at)
    design = {
        "schema": "sensei.autofix-design-acceptance/1",
        "binding_sha256": digest(binding),
        "decision": "accepted",
        "design_sha256": digest("operator delegation design"),
        "reviewer_id": 106,
        "accepted_at": now - 30,
    }
    qual_name = "live" if live_qualified else "synthetic"
    proposal = digest("prior explicit operator proposal")
    auth = {
        "schema": _AUTH,
        "push": True,
        "repository": scope["repository"],
        "repository_id": scope["repository_id"],
        "pull_request": 43,
        "head_ref": "prior-explicit",
        "policy_sha256": digest("prior policy"),
        "actor_id": binding["actor_id"],
        "source_kind": "issue_comment",
        "source_id": 501,
        "source_sha256": digest("prior confirmation"),
        "operation_key": digest({"schema": _AUTH, "proposal_digest": proposal}),
        "proposal_digest": proposal,
        "request_sha256": digest("prior request"),
        "verification_digest": digest("prior verification"),
        "expected_head_sha": "1" * 40,
        "tree_sha": "2" * 40,
        "changed_paths": [scope["path"]],
        "route": "hosted",
        "confirmed_at": now - 40,
        "expires_at": now - 10,
    }
    authorization = _seal(auth, owner.authorization_key, _AUTH_DOMAIN)
    identities = {
        "publisher_id": owner.publisher_id,
        "author_id": owner.publisher_id,
        "committer_id": owner.committer_id,
        "coauthor_id": owner.coauthor_id,
        "signature": "unsigned",
        "dco": "absent",
        "tree_sha": auth["tree_sha"],
    }
    pub = {
        **{k: auth[k] for k in _RECEIPT_FIELDS},
        **identities,
        "schema": "sensei.autofix-publication/1",
        "authorization_sha256": digest(authorization),
        "qualification": qual_name,
        "code_role": "implementation",
        "commit_sha": "3" * 40,
        "recorded_at": now - 35,
    }
    receipt = _seal(pub, owner.receipt_key, _RECEIPT_DOMAIN)
    receipt["receipt_digest"] = digest(pub)

    def observed(reason, **metadata):
        return {"state": "observed", "reason": reason, **metadata}

    repo_root = "https://github.com/" + auth["repository"]
    pr_url = f"{repo_root}/pull/{auth['pull_request']}"
    report = {
        "schema": "reviewsensei.autofix-observation/1",
        "qualification": qual_name,
        "canary_qualified": False,
        "authorized_effects": [],
        "receipt_digest": receipt["receipt_digest"],
        "source_kind": "issue_comment",
        "source_id": auth["source_id"],
        "confirmation_actor_id": auth["actor_id"],
        "reader_id": 707,
        "original_review_id": 61,
        "proposal_digest": proposal,
        "repository": auth["repository"],
        "pull_request": auth["pull_request"],
        "original_head": auth["expected_head_sha"],
        "head": pub["commit_sha"],
        "base": "4" * 40,
        "state": "observed",
        "reason": "independent_gates_observed",
        "links": {
            "pull_request": pr_url,
            "commit": f"{repo_root}/commit/{pub['commit_sha']}",
            "event_inventory": f"https://api.github.com/repos/{auth['repository']}/events",
        },
        "gates": {
            "publication": observed("commit_verified", **identities),
            "trigger": observed(
                "push_verified",
                push_id=51,
                event_id="50",
                pushed_at=datetime.fromtimestamp(now - 36, timezone.utc).isoformat(),
            ),
            "native_review": observed(
                "approved", review_id=62, review_url=f"{pr_url}#pullrequestreview-62"
            ),
            "threads": observed(
                "threads_resolved", open_count=0, total=0, inventory_sha256=digest({})
            ),
            "protections": observed("github_reports_clean"),
            "review_workflow": observed(
                "workflow_success",
                run_id=55,
                workflow_id=81,
                suite_id=82,
                run_url=f"{repo_root}/actions/runs/55",
            ),
            "app_check": observed(
                "check_success",
                check_id=56,
                check_url=f"{repo_root}/runs/56",
            ),
            "owner": observed("approved", review_ids=[63]),
            "code_owners": {"state": "not_required", "reason": "not_required"},
            "last_push": {"state": "not_required", "reason": "not_required"},
            "ci_0": observed(
                "check_success",
                name="required ci",
                run_id=57,
                check_id=58,
                target="head",
                workflow_id=83,
                suite_id=84,
                tested_sha=pub["commit_sha"],
                run_url=f"{repo_root}/actions/runs/57",
                check_url=f"{repo_root}/runs/58",
            ),
        },
    }
    qualification = {
        "schema": "sensei.autofix-explicit-qualification/1",
        "binding_sha256": digest(binding),
        "live_qualified": live_qualified,
        "observed_at": now - 20,
        "authorization": authorization,
        "receipt": receipt,
        "observation": report,
    }
    opt = {
        "schema": "sensei.autofix-owner-opt-in/1",
        "binding_sha256": digest(binding),
        "owner_id": 107,
        "confirmed_at": now - 5,
        "expires_at": expires_at,
        "effects": ["propose", "publish"],
        "accepted_design_sha256": digest(design),
        "qualification_sha256": digest(qualification),
    }
    folder = box.root / "delegation"
    folder.mkdir(mode=0o700)
    for name, value in (
        ("owner-opt-in.json", opt),
        ("accepted-design.json", design),
        ("explicit-qualification.json", qualification),
    ):
        private.create(folder / name, canonical(value))
    private.create(folder / "delegation.key", key)
    from review_sensei.autofix.installed import sha as sha256_hex

    settings = {
        "schema": "sensei.autofix-delegation-control/1",
        "enabled": True,
        "binding": binding,
        "expires_at": expires_at,
        "delegation_key_sha256": sha256_hex(key),
        "owner_opt_in_sha256": digest(opt),
        "accepted_design_sha256": digest(design),
        "qualification_sha256": digest(qualification),
    }
    private.record(folder / "control.json", owner.proposal_key, settings)


def test_operator_hosted_direct_requires_opt_in_and_live_qualification(
    tmp_path, monkeypatch
):
    from test_autofix_apply import setup_operator_case

    base = tmp_path.resolve()
    box = setup_operator_case(base, monkeypatch, direct=True)

    # Default (synthetic) handle_direct refuses operator enrollment without reading keys.
    real_read = private.read

    def guard_keys(path, **kwargs):
        if path.parent == box.root / "publisher" and path.name.endswith(".key"):
            pytest.fail("default handle_direct opened operator publisher key")
        return real_read(path, **kwargs)

    with monkeypatch.context() as guarded:
        guarded.setattr(private, "read", guard_keys)
        with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
            handle_direct(box.root, box.command)

    # No delegation opt-in -> refused.
    with pytest.raises(ReviewInputError, match="delegation_control_unavailable"):
        handle_direct(box.root, box.command, expected_qualification="operator")
    assert not box.calls and not box.ledger.calls

    # Synthetic explicit-qualification evidence cannot qualify live operator delegation.
    _install_operator_delegation(box, live_qualified=False)
    with pytest.raises(ReviewInputError, match="delegation_control_unavailable"):
        handle_direct(box.root, box.command, expected_qualification="operator")
    assert not box.calls and not box.ledger.calls


def test_operator_hosted_direct_succeeds_and_reconciles_under_same_lock(
    tmp_path, monkeypatch, capsys
):
    from pathlib import Path
    from types import SimpleNamespace

    from test_autofix_apply import _ready_operator, setup_operator_case
    from test_v6_autofix_ingress import NoSecrets, hosted_event

    base = tmp_path.resolve()
    box = setup_operator_case(base, monkeypatch, direct=True)
    _install_operator_delegation(box, live_qualified=True)

    # First run via plan_hosted(fixture=False) prepares delegated preview and holds at ready.
    _, env = hosted_event(
        base,
        repository=box.command.repository,
        repository_id=box.command.repository_id,
        pull_request=box.command.pull_request,
        actor_login=box.command.actor_login,
        actor_id=box.command.actor_id,
        comment_id=box.command.comment_id,
        created_at=box.command.created_at,
        body=box.command.body,
    )
    monkeypatch.setattr(hosted, "os", SimpleNamespace(environ=NoSecrets(env)))
    hosted.plan_hosted(box.root, fixture=False)
    output = Path(env["GITHUB_OUTPUT"]).read_text()
    assert "autofix_reason=publisher_not_ready" in output
    assert not box.calls

    # Extract proposal digest from retained publication folder.
    proposal = parse_document(private.read(box.root / "publication/proposal.json"))
    box.selected = box.observe[-1] = proposal["proposal_digest"]
    box.observe[2] = str(box.root)
    box.observe[4] = box.history.head
    _ready_operator(box)

    # Confirm once, then revoke delegation and verify read-only replay.
    hosted.plan_hosted(box.root, fixture=False)
    output = Path(env["GITHUB_OUTPUT"]).read_text()
    assert (
        "autofix_state=confirmed" in output
        and "autofix_reason=fresh_gates_pending" in output
    )
    assert peer.COMMIT in Path(env["GITHUB_STEP_SUMMARY"]).read_text()
    private.create(box.root / "delegation/disabled", b"")
    replayed = handle_direct(box.root, box.command, expected_qualification="operator")
    assert replayed.state == "confirmed" and replayed.commit_sha == peer.COMMIT
    assert invoke(capsys, box.observe)["commit_sha"] == peer.COMMIT
    assert box.calls == ["apply", "read", "read"]
    assert box.ledger.effects == ["baseline", "propose", "verify"]


def test_retained_refuses_mismatched_qualification_on_replay(
    tmp_path, monkeypatch, capsys
):
    from dataclasses import asdict

    from test_autofix_apply import _ready_operator, setup_operator_case

    # 1) Operator retained delegated attempt cannot be reopened with synthetic expectation.
    base = tmp_path.resolve()
    box = setup_operator_case(base, monkeypatch, direct=True)
    _install_operator_delegation(box, live_qualified=True)
    held = handle_direct(box.root, box.command, expected_qualification="operator")
    assert held.state == "held" and held.reason == "publisher_not_ready"
    proposal = parse_document(private.read(box.root / "publication/proposal.json"))
    box.selected = proposal["proposal_digest"]
    _ready_operator(box)
    confirmed = handle_direct(box.root, box.command, expected_qualification="operator")
    assert confirmed.state == "confirmed" and confirmed.commit_sha == peer.COMMIT
    trigger = digest(asdict(box.command))

    real_read = private.read

    def guard_keys(path, **kwargs):
        if path.parent.name == "publisher" and path.name.endswith(".key"):
            pytest.fail("retained opened a publisher key on mismatched qualification")
        return real_read(path, **kwargs)

    with monkeypatch.context() as guarded:
        guarded.setattr(private, "read", guard_keys)
        with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
            publication.retained(
                box.root,
                expected=None,
                head=None,
                trigger=trigger,
                expected_qualification="synthetic",
            )
        with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
            handle_direct(box.root, box.command, expected_qualification="synthetic")
        with private.exclusive(box.root):
            with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
                apply.apply_locked(
                    box.root,
                    expected=box.selected,
                    head=box.history.head,
                    push=False,
                    reconcile=True,
                    expected_qualification="synthetic",
                )

    matched = publication.retained(
        box.root,
        expected=None,
        head=None,
        trigger=trigger,
        expected_qualification="operator",
    )
    assert matched is not None and matched.dispatched()
    # Ambiguous expected_qualification=None on hosted/delegated observe_attempt fails closed.
    with monkeypatch.context() as guarded:
        guarded.setattr(private, "read", guard_keys)
        with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
            apply.observe_attempt(matched)
    assert box.calls == ["apply"]

    # 2) Synthetic retained delegated attempt cannot be reopened with operator expectation.
    syn_dir = base / "syn"
    syn_dir.mkdir(mode=0o700)
    syn_box = setup_case(syn_dir, monkeypatch, capsys, remote=True, direct=True)
    prepare(syn_box)
    assert handle_direct(syn_box.root, syn_box.command).state == "confirmed"
    syn_trigger = digest(asdict(syn_box.command))
    with monkeypatch.context() as guarded:
        guarded.setattr(private, "read", guard_keys)
        with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
            publication.retained(
                syn_box.root,
                expected=None,
                head=None,
                trigger=syn_trigger,
                expected_qualification="operator",
            )
        with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
            handle_direct(
                syn_box.root, syn_box.command, expected_qualification="operator"
            )
    assert syn_box.calls == ["apply"]
