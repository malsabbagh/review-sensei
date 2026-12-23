"""Synthetic Code ledger and operator admission. No provider, GitHub or checkout."""

import hashlib
import os
from copy import deepcopy
from dataclasses import replace

import pytest
from test_autofix_contract import arguments, redigest

from review_sensei.autofix import private
from review_sensei.autofix.admission import Admission, CodeIdentity, RepairScope
from review_sensei.autofix.contract import canonical, digest, parse_document
from review_sensei.autofix.preview import Session, preview
from review_sensei.autofix.routing import CodeGrant, CodeSelection
from review_sensei.errors import ReviewInputError

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX operator store")
PATCH = (
    b"diff --git a/rules.json b/rules.json\n"
    b"--- a/rules.json\n+++ b/rules.json\n"
    b'@@ -1 +1 @@\n-{"attempts":1}\n+{"attempts":2}\n'
)
NOW = 1_800_000_000


class CodeLedger:
    """Observe immutable phase receipts. A second effect is always a test failure."""

    def __init__(self, subject, selection, fixtures):
        self.live = subject
        self.clock = NOW
        self.calls = []
        self.effects = []
        self.interrupt = None
        self.move_head = None
        self.export_changed = False
        self.request = subject.request(selection.identity, now=NOW)
        self.documents = {
            "baseline": fixtures["baseline"],
            "propose": fixtures["result"],
            "verify": fixtures["verification"],
        }
        for phase, receipt in self.documents.items():
            receipt.update(
                request_sha256=digest(self.request),
                operation_key=self.request["operation_key"],
            )
            if phase != "baseline":
                receipt["patch_sha256"] = hashlib.sha256(PATCH).hexdigest()
            if phase == "verify":
                receipt["candidate_files"][0]["path"] = subject.scope.path
            if phase == "propose":
                receipt["provenance"]["backend"] = None
            else:
                redigest(receipt)

    def invoke(self, action, *, root, request_path, key, read_only=False, output=None):
        assert request_path.parent.parent == root / "records"
        assert private.read(request_path) == canonical(self.request)
        assert key == self.request["operation_key"]
        phase = "propose" if action == "read" else action
        assert phase in self.documents
        assert not (read_only and action in ("read", "propose"))
        label = "export" if output else action + ("-only" if read_only else "")
        self.calls.append(label)
        assert (request_path.parent / (phase + ".intent")).is_file()
        if read_only or action == "read":
            if phase not in self.effects:
                raise ReviewInputError("original_effect_unknown")
        else:
            assert phase not in self.effects, "attempted another effect"
            self.effects.append(phase)
        result = deepcopy(self.documents[phase])
        if output:
            assert action == "read" and output == request_path.parent / "proposal.patch"
            private.create(output, PATCH)
            if self.export_changed:
                result["proposal_sha256"] = digest("different export")
        if label == self.move_head:
            self.live = replace(
                self.live, scope=replace(self.live.scope, head_sha="f" * 40)
            )
        if label == self.interrupt:
            self.interrupt = None
            raise TimeoutError("lost acknowledgement")
        return result


@pytest.fixture
def session(tmp_path):
    root = tmp_path.resolve() / "operator"
    root.mkdir(mode=0o700)
    (root / "records").mkdir(mode=0o700)
    fixtures = arguments()
    request = fixtures["request"]
    scope = RepairScope(
        repository=request["repository"],
        repository_id=request["repository_id"],
        pull_request=request["pull_request"],
        head_sha=request["head_sha"],
        review_id=request["review_id"],
        result_sha256=request["result_sha256"],
        finding_id=request["finding_id"],
        path="rules.json",
        reads=(),
        behavior="Allow exactly two attempts.",
        oracle_sha256=request["oracle_sha256"],
        expires_at=request["expires_at"],
        diff_sha256=request["diff_sha256"],
        policy_commit_sha=request["base_sha"],
        policy_file_sha256=digest("policy"),
        review_policy_sha256=digest("review policy"),
        review_configuration_sha256=digest("review profile"),
        enabled=True,
    )
    subject = Admission(
        scope=scope,
        head_ref=request["head_ref"],
        base_sha=request["base_sha"],
        merge_base_sha=request["merge_base_sha"],
        tree_sha=request["tree_sha"],
        evidence_sha256=request["evidence_sha256"],
        actor_id=request["actor_id"],
        source_id=None,
        source_sha256=request["source_sha256"],
        files=((scope.path, "100644", request["files"][0]["blob_sha"]),),
    )
    identity = CodeIdentity("codex", "synthetic-model", request["configuration_sha256"])
    grant = CodeGrant(
        configuration_sha256=identity.configuration_sha256,
        platform="linux",
        execution="local",
        authentication="synthetic",
        inference="local",
        context="native-only",
        egress_allowed=False,
        qualified=True,
        expires_at=NOW + 1000,
        attempt_seconds=120,
        max_proposal_bytes=65536,
    )
    selection = CodeSelection(identity, None, "high", "0.1.0a1", "code-default", grant)
    code = CodeLedger(subject, selection, fixtures)
    return Session(
        root=root,
        subject=subject,
        selection=selection,
        runtime=code,
        key=fixtures["key"],
        control_sha256=digest("independent controls"),
        review_build_sha256=fixtures["review_build_sha256"],
        code_build_sha256=fixtures["code_build_sha256"],
        now=lambda: code.clock,
        current=lambda: code.live,
    )


def run(session, expected=None):
    with private.exclusive(session.root):
        return preview(session, expected=expected)


def snapshot(session):
    return {
        path.relative_to(session.root): (path.stat().st_ino, path.read_bytes())
        for path in session.root.rglob("*")
        if path.is_file()
    }


def with_subject(session, subject):
    return replace(session, subject=subject, current=lambda: subject)


def test_preview_and_read_back_are_identical_without_refresh_or_new_effects(session):
    first = run(session)
    code = session.runtime
    report = first.report
    assert code.calls == ["baseline", "propose", "verify", "export"]
    assert first.previewed_at == NOW
    assert report["state"] == "preview_ready" and report["qualification"] == "synthetic"
    assert (
        report["github_writes"] == 0
        and not report["approved"]
        and not report["published"]
    )
    assert (
        report["before"]["verdict"] == "failure"
        and report["after"]["verdict"] == "pass"
    )
    assert report["tested_tree"] == code.documents["verify"]["tree_sha"]
    assert report["verification_digest"] == code.documents["verify"]["digest"]
    assert report["code"]["independently_verified_model"] is None
    assert (
        report["code"]["cost"] is None
        and report["code"]["observed"]["controller_submissions"] == 1
    )
    assert (
        report["paths"] == ["rules.json"]
        and report["finding_id"] == session.subject.scope.finding_id
    )
    assert report["proposal_digest"] == first.proposal["proposal_digest"]
    assert private.read(first.record / "proposal.patch") == PATCH
    assert (
        parse_document(private.read(first.record / "proposal.json")) == first.proposal
    )
    assert b"attempts" not in canonical(report) and str(session.root) not in str(report)
    assert repr(session.key) not in repr(session)
    retained = snapshot(session)
    code.clock += 600
    assert run(replace(session)) == first
    assert run(replace(session), report["proposal_digest"]) == first
    assert code.calls[4:] == ["baseline-only", "read", "verify-only"] * 2
    assert snapshot(session) == retained


@pytest.mark.parametrize("phase", ["baseline", "propose", "verify", "export"])
def test_lost_ack_observes_original_phase_only(session, phase):
    code = session.runtime
    code.interrupt = phase
    with pytest.raises(TimeoutError):
        run(session)
    calls = len(code.calls)
    assert run(replace(session)).report["state"] == "preview_ready"
    assert code.effects == ["baseline", "propose", "verify"]
    assert code.calls.count("export") == 1
    assert (
        code.calls[calls:]
        == {
            "baseline": ["baseline-only", "propose", "verify", "export"],
            "propose": ["baseline-only", "read", "verify", "export"],
            "verify": ["baseline-only", "read", "verify-only", "export"],
            "export": ["baseline-only", "read", "verify-only"],
        }[phase]
    )


@pytest.mark.parametrize("phase", ["baseline", "propose", "verify"])
def test_uncertain_original_effect_cannot_authorize_another_attempt(session, phase):
    code = session.runtime
    code.interrupt = phase
    with pytest.raises(TimeoutError):
        run(session)
    code.effects.remove(phase)
    retained = snapshot(session)
    for _ in range(2):
        with pytest.raises(ReviewInputError, match="original_effect_unknown"):
            run(session)
    assert code.calls.count(phase) == 1
    assert snapshot(session) == retained


@pytest.mark.parametrize("phase", ["baseline", "propose", "verify", "export"])
def test_changed_admission_stops_before_the_next_effect(session, phase):
    session.runtime.move_head = phase
    with pytest.raises(ReviewInputError, match="admission_changed"):
        run(session)
    calls = ["baseline", "propose", "verify", "export"]
    assert session.runtime.calls == calls[: calls.index(phase) + 1]
    assert not (session.root / (session.record.name + ".sealed")).exists()
    assert not (session.record / "proposal.json").exists()
    assert not (session.record / "ready.json").exists()


def test_admission_change_during_export_preflight_leaves_no_patch(session, monkeypatch):
    code = session.runtime
    exists = private.exists

    def inspect(path):
        found = exists(path)
        if path == session.record / "ready.json" and code.calls[-1:] == ["verify"]:
            code.live = replace(session.subject, actor_id=101)
        return found

    with monkeypatch.context() as scoped:
        scoped.setattr(private, "exists", inspect)
        with pytest.raises(ReviewInputError, match="admission_changed"):
            run(session)
    assert code.calls == ["baseline", "propose", "verify"]
    for name in ("proposal.patch", "proposal.json", "ready.json"):
        assert not (session.record / name).exists()
    assert not (session.root / (session.record.name + ".sealed")).exists()

    code.live = session.subject
    assert run(session).report["state"] == "preview_ready"
    assert code.calls[3:] == ["baseline-only", "read", "verify-only", "export"]
    assert code.effects == ["baseline", "propose", "verify"]


@pytest.mark.parametrize("expected", ["", True, "a" * 63, "a" * 64 + "\n", "A" * 64])
def test_bad_inspection_cannot_finish_an_interrupted_preview(session, expected):
    code = session.runtime
    code.interrupt = "verify"
    with pytest.raises(TimeoutError):
        run(session)
    retained = snapshot(session)
    with pytest.raises(ReviewInputError, match="wrong_proposal"):
        run(session, expected)
    assert code.calls == ["baseline", "propose", "verify"]
    assert snapshot(session) == retained


def test_observation_never_creates_or_replaces_a_proposal(session):
    expected = "e" * 64
    with pytest.raises(ReviewInputError, match="preview_missing"):
        run(session, expected)
    assert not session.runtime.calls and not snapshot(session)
    run(session)
    retained = snapshot(session)
    with pytest.raises(ReviewInputError, match="wrong_proposal"):
        run(session, expected)
    assert snapshot(session) == retained


@pytest.mark.parametrize(
    "change",
    [
        {"enabled": False},
        {"enabled": 1},
        {"mode": "unknown"},
        {"head_sha": "not-a-commit"},
        {"repository": "a/.."},
        {"review_id": True},
        {"behavior": " "},
        {"path": ""},
        {"reads": ("rules.json",)},
        {"reads": ("missing.json",)},
        {"expires_at": NOW},
    ],
)
def test_bad_enrollment_never_starts_code(session, change):
    altered = replace(session.subject, scope=replace(session.subject.scope, **change))
    with pytest.raises(ReviewInputError):
        run(with_subject(session, altered))
    assert not session.runtime.calls and not snapshot(session)


def test_expired_code_grant_and_stale_observation_stop_before_dispatch(session):
    session.runtime.clock = session.selection.grant.expires_at
    with pytest.raises(ReviewInputError, match="expired"):
        run(session)
    session.runtime.clock = NOW
    session.runtime.live = replace(session.subject, actor_id=101)
    with pytest.raises(ReviewInputError, match="admission_changed"):
        run(session)
    assert not session.runtime.calls and not snapshot(session)


@pytest.mark.parametrize(
    "field",
    ["actor", "comment", "evidence", "policy", "expiry", "profile", "controls", "key"],
)
def test_changed_request_cannot_claim_same_subject(session, field):
    run(session)
    retained = snapshot(session)
    subject = session.subject
    if field == "actor":
        alternate = with_subject(session, replace(subject, actor_id=100))
    elif field == "comment":
        alternate = with_subject(
            session, replace(subject, source_id=11, source_sha256=digest("command"))
        )
    elif field == "evidence":
        alternate = with_subject(
            session, replace(subject, evidence_sha256=digest("other finding bytes"))
        )
    elif field in ("expiry", "policy"):
        scope = replace(
            subject.scope,
            **(
                {"expires_at": subject.scope.expires_at + 1}
                if field == "expiry"
                else {"policy_file_sha256": digest("new policy")}
            ),
        )
        alternate = with_subject(session, replace(subject, scope=scope))
    elif field == "profile":
        identity = replace(
            session.selection.identity, configuration_sha256=digest("other route")
        )
        alternate = replace(
            session, selection=replace(session.selection, identity=identity)
        )
    elif field == "controls":
        alternate = replace(session, control_sha256=digest("new controls"))
    else:
        alternate = replace(session, key=b"x" * 32)
    assert alternate.record == session.record
    with pytest.raises(ReviewInputError):
        run(alternate)
    assert session.runtime.calls == ["baseline", "propose", "verify", "export"]
    assert snapshot(session) == retained


def test_mismatched_stored_request_is_held_before_any_observation(session):
    first = run(session)
    path = first.record / "request.json"
    request = parse_document(private.read(path))
    path.unlink()
    private.create(path, canonical(request | {"schema": "sensei.autofix-request/2"}))
    retained = snapshot(session)
    for expected in (None, first.report["proposal_digest"]):
        with pytest.raises(ReviewInputError, match="^autofix_request_changed$"):
            run(session, expected)
        assert session.runtime.calls == ["baseline", "propose", "verify", "export"]
        assert snapshot(session) == retained


@pytest.mark.parametrize("phase", ["baseline", "propose", "verify"])
@pytest.mark.parametrize("field", ["phase", "request_sha256"])
def test_authenticated_marker_still_requires_the_original_phase_and_request(
    session, phase, field
):
    first = run(session)
    marker = first.record / (phase + ".intent")
    intent = private.reopen(marker, session.key)
    intent[field] = (
        digest("other request")
        if field == "request_sha256"
        else ("verify" if phase == "baseline" else "baseline")
    )
    marker.unlink()
    private.record(marker, session.key, intent)
    retained = snapshot(session)
    prior = {
        "baseline": [],
        "propose": ["baseline-only"],
        "verify": ["baseline-only", "read"],
    }
    for expected in (None, first.report["proposal_digest"]):
        start = len(session.runtime.calls)
        with pytest.raises(ReviewInputError, match="^autofix_intent_changed$"):
            run(session, expected)
        assert session.runtime.calls[start:] == prior[phase]
        assert session.runtime.effects == ["baseline", "propose", "verify"]
        assert snapshot(session) == retained


def stop_at(code, phase, state):
    receipt = code.documents[phase]
    if phase == "propose":
        receipt.update(
            state=state,
            reason="uncertain_effect" if state == "held" else "unsupported_scope",
            proposal_sha256=None,
            patch_sha256=None,
        )
    else:
        receipt["status"] = state
        observed = receipt["baseline" if phase == "baseline" else "candidate"]
        if state == "disputed":
            observed.update(verdict="pass", reason="expected_behavior")
        elif state == "failed":
            observed.update(verdict="failure", reason="regression")
        else:
            receipt["evidence"] = "incomplete"
            observed.update(verdict="inconclusive", reason="unqualified_subject")
        redigest(receipt)


@pytest.mark.parametrize(
    "phase,state,expected",
    [
        ("baseline", "disputed", "disputed"),
        ("baseline", "inconclusive", "unverified"),
        ("propose", "held", "held"),
        ("propose", "needs_planning", "needs_planning"),
        ("propose", "disputed", "disputed"),
        ("propose", "refused", "refused"),
        ("verify", "failed", "unverified"),
        ("verify", "inconclusive", "unverified"),
    ],
)
def test_non_ready_phases_stop_before_next_effect_and_replay(
    session, phase, state, expected
):
    code = session.runtime
    stop_at(code, phase, state)
    first = run(session)
    assert first.report["state"] == expected and first.report["reason"]
    assert first.proposal is None and first.previewed_at is None
    assert (
        first.report["proposal_digest"] is None and first.report["patch_sha256"] is None
    )
    assert not (session.record / "proposal.patch").exists()
    assert run(session) == first
    phases = ["baseline", "propose", "verify"]
    end = phases.index(phase) + 1
    assert code.calls == phases[:end] + ["baseline-only", "read", "verify-only"][:end]


@pytest.mark.parametrize(
    "phase,state,reason",
    [
        ("baseline", "disputed", "baseline_changed"),
        ("propose", "held", "native_evidence_changed"),
        ("verify", "failed", "verification_changed"),
    ],
)
def test_native_evidence_cannot_regress_after_sealing(session, phase, state, reason):
    run(session)
    retained = snapshot(session)
    stop_at(session.runtime, phase, state)
    with pytest.raises(ReviewInputError, match=reason):
        run(session)
    assert snapshot(session) == retained


@pytest.mark.parametrize(
    "field,value",
    [
        ("version", "different"),
        ("backend", "native-chatgpt"),
        ("effort", "low"),
        ("effective_effort", "low"),
        ("reported_model", "unknown-model"),
    ],
)
def test_observed_route_must_match_before_verification(session, field, value):
    code = session.runtime
    code.documents["propose"]["provenance"][field] = value
    with pytest.raises(ReviewInputError, match="observed_route_changed"):
        run(session)
    assert code.calls == ["baseline", "propose"]


@pytest.mark.parametrize("state", ["verified", "failed", "inconclusive"])
@pytest.mark.parametrize(
    "field", ["environment_sha256", "baseline", "run_id", "patch_sha256"]
)
def test_every_verification_must_correspond_to_the_actual_run(session, field, state):
    code = session.runtime
    if state != "verified":
        stop_at(code, "verify", state)
    receipt = code.documents["verify"]
    if field == "baseline":
        receipt["baseline"]["observation_sha256"] = digest("other observation")
    elif field == "run_id":
        receipt[field] = "beadbead-bead-4ead-bead-beadbeadbead"
    else:
        receipt[field] = digest("different")
    redigest(receipt)
    with pytest.raises(ReviewInputError, match="verification_changed"):
        run(session)
    assert code.calls == ["baseline", "propose", "verify"]
    assert not (session.record / "proposal.patch").exists()


@pytest.mark.parametrize(
    "phase,wrong", [("baseline", "verify"), ("verify", "baseline")]
)
def test_receipt_from_wrong_verification_phase_is_rejected(session, phase, wrong):
    code = session.runtime
    code.documents[phase] = deepcopy(code.documents[wrong])
    with pytest.raises(ReviewInputError, match="verification_phase_changed"):
        run(session)
    assert "export" not in code.calls


def test_export_response_must_be_identical_before_sealing(session):
    session.runtime.export_changed = True
    with pytest.raises(ReviewInputError, match="export_changed"):
        run(session)
    assert not (session.record / "proposal.json").exists()
    assert not (session.record / "ready.json").exists()


@pytest.mark.parametrize(
    "missing",
    [
        "whole-record",
        ".owner",
        ".sealed",
        "intent.json",
        "request.json",
        "baseline.intent",
        "propose.intent",
        "verify.intent",
        "proposal.patch",
        "proposal.json",
        "ready.json",
        "both-confirmations",
    ],
)
def test_missing_evidence_never_reopens_an_authorization_window(session, missing):
    first = run(session)
    record = first.record
    if missing == "whole-record":
        record.rename(session.root / "unavailable")
    elif missing.startswith("."):
        (session.root / (record.name + missing)).unlink()
    elif missing == "both-confirmations":
        (record / "proposal.json").unlink()
        (record / "ready.json").unlink()
    else:
        (record / missing).unlink()
    retained = snapshot(session)
    session.runtime.clock += 500
    for expected in (None, first.report["proposal_digest"]):
        with pytest.raises((ReviewInputError, FileNotFoundError)):
            run(session, expected)
        assert snapshot(session) == retained
    assert session.runtime.effects == ["baseline", "propose", "verify"]
    assert session.runtime.calls.count("export") == 1


@pytest.mark.parametrize(
    "name",
    [
        "proposal.patch",
        "proposal.json",
        "ready.json",
        "request.json",
        "intent.json",
        "baseline.intent",
        "propose.intent",
        "verify.intent",
        ".owner",
        ".sealed",
    ],
)
def test_replaced_record_is_never_repaired_or_trusted(session, name):
    first = run(session)
    record = first.record
    path = (
        session.root / (record.name + name) if name.startswith(".") else record / name
    )
    if name == "proposal.patch":
        changed = PATCH.replace(b"attempts", b"overlaps")
    elif name == "proposal.json":
        obj = parse_document(path.read_bytes())
        obj["body"]["result"]["provenance"]["input_tokens"] = 99
        changed = canonical(obj)
    elif name == "request.json":
        changed = path.read_bytes() + b"\n"
    else:
        # Authenticated local records are still not interchangeable.
        changed = (
            record
            / ("propose.intent" if name == "baseline.intent" else "baseline.intent")
        ).read_bytes()
    path.unlink()
    private.create(path, changed)
    retained = snapshot(session)
    with pytest.raises(ReviewInputError):
        run(session, first.report["proposal_digest"])
    assert snapshot(session) == retained
    assert session.runtime.effects == ["baseline", "propose", "verify"]


@pytest.mark.parametrize("cut", ["proposal.json", "ready.json"])
def test_crash_during_sealing_cannot_mint_a_later_timestamp(session, monkeypatch, cut):
    create = private.create

    def interruption(path, data):
        if path == session.record / cut:
            raise OSError("interrupted seal")
        create(path, data)

    with monkeypatch.context() as scoped:
        scoped.setattr(private, "create", interruption)
        with pytest.raises(OSError, match="interrupted seal"):
            run(session)
    retained = snapshot(session)
    session.runtime.clock += 500
    with pytest.raises(ReviewInputError, match="preview_unconfirmed"):
        run(session)
    assert snapshot(session) == retained


def test_native_provenance_and_build_pins_cannot_be_replaced(session):
    first = run(session)
    for field in ("review_build_sha256", "code_build_sha256"):
        with pytest.raises(ReviewInputError, match="proposal_mismatch"):
            run(
                replace(session, **{field: digest("other wheel")}),
                first.report["proposal_digest"],
            )
    session.runtime.documents["propose"]["provenance"]["input_tokens"] = 42
    with pytest.raises(ReviewInputError, match="proposal_mismatch"):
        run(session)
    assert session.runtime.calls.count("propose") == 1


@pytest.mark.parametrize("cut", ["baseline", "propose", "verify", "export"])
def test_inspect_never_runs_a_missing_phase(session, cut):
    session.runtime.interrupt = cut
    with pytest.raises(TimeoutError):
        run(session)
    retained = snapshot(session)
    with pytest.raises(
        ReviewInputError, match="intent_missing|patch_missing|preview_unconfirmed"
    ):
        run(session, "9" * 64)
    assert snapshot(session) == retained
    assert session.runtime.calls.count("export") == (1 if cut == "export" else 0)
