"""Native checkpoint holds and read-only inspection using original offline data."""

import hashlib
import json
import os
import sqlite3
from contextlib import closing
from dataclasses import asdict, replace

import pytest

from review_sensei.cli import main
from review_sensei.core_snapshot import MAX_ARTIFACT_BYTES
from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.llm_routing import LLMRouteError
from review_sensei.models import ProviderRequest
from review_sensei.outbound_privacy import OutboundPrivacyRefused
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import DispatchUsage
from review_sensei.request_packing import (
    RequestHeld,
    dispatch_primary,
    pack_primary,
    primary_intent_digest,
)
from review_sensei.transport_intent import DispatchGrantFence, DispatchJournal, digest
from review_sensei.workspace_checkpoint import local_session
from review_sensei.workspace_checkpoint.local_session import (
    prepare_native_evidence_binding,
)
from review_sensei.workspace_checkpoint.timeline import inspect_native_dispatch
from tests.core.test_sensei_core_3 import PrivacyDouble
from tests.core.test_sensei_core_4 import (
    API,
    TEXT,
    _native_journal,
    _native_ollama,
    _prepare,
    _send,
)
from tests.support.framed_response import framed_response
from tests.support.synthetic_knowledge import commit, encode, fact, init, projection

pytestmark = pytest.mark.skipif(
    os.name != "posix",
    reason="native dispatch checkpoints require a POSIX journal",
)


@pytest.mark.parametrize(
    "surface", ("review_response", "review_response_metadata", "model_response", None)
)
def test_standalone_withheld_response_accounts_only_complete_output(
    monkeypatch, surface
):
    withheld = '{"summary":"Synthetic café review","comments":[]}'
    first = json.dumps({"response": withheld}).encode() if surface else b'{"response":'
    bodies = iter((first, json.dumps({"response": TEXT}).encode()))
    requests = []

    def open_response(request, *, timeout):
        requests.append(request)
        return framed_response(next(bodies))

    provider = _native_ollama(monkeypatch, open_response)
    request = ProviderRequest("Review the synthetic change", max_response_bytes=1024)
    output_bytes = len(withheld.encode("utf-8"))
    ceiling = request.max_response_bytes + output_bytes
    tracker = ResourceBudgetTracker(ResourceBudget.create(max_output_bytes=ceiling))
    refused = []

    def verify(packet):
        if len(requests) == 1 and packet["surface"] == surface:
            refused.append(surface)
            raise ValueError("synthetic privacy refusal")

    expected_error = OutboundPrivacyRefused if surface else ProviderError
    expected_message = (
        "outbound privacy verification refused" if surface else "invalid JSON"
    )
    with PrivacyDouble(verify=verify).scope(provider.endpoint):
        with pytest.raises(expected_error, match=expected_message):
            dispatch_primary(provider, request, tracker, max_total_output_bytes=ceiling)
        assert refused == ([surface] if surface else [])
        assert len(requests) == tracker.provider_calls == 1
        if surface in {"review_response", "review_response_metadata"}:
            assert tracker.response_bytes == output_bytes
            assert tracker.response_bytes_reserved == 0
            result = dispatch_primary(
                provider, request, tracker, max_total_output_bytes=ceiling
            )
            assert result.text == TEXT
            assert len(requests) == tracker.provider_calls == 2
            assert tracker.response_bytes == output_bytes + len(TEXT.encode())
        else:
            assert tracker.response_bytes == 0
            assert tracker.response_bytes_reserved == request.max_response_bytes
            with pytest.raises(RequestHeld, match="output_budget"):
                dispatch_primary(
                    provider, request, tracker, max_total_output_bytes=ceiling
                )
            assert len(requests) == tracker.provider_calls == 1


@pytest.fixture
def checkpoint(tmp_path, monkeypatch):
    app = init(tmp_path / "app")
    pin = commit(app, {"app/worker.py": "def job(): return 1\n"})
    manifest, grant = projection(
        [pin],
        [fact(app, "app/worker.py", "symbol", "job")],
        {"app": ["app/worker.py", "app/unused.py"]},
    )
    selection = b'{"selection":"only-the-original-commit"}'
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    inputs = dict(
        snapshot=encode(manifest),
        snapshot_grant=grant,
        roots={"app": app},
        selection=selection,
        selection_digest=hashlib.sha256(selection).hexdigest(),
        approved_policy=grant["policy_digest"],
        request_digest=adapted.grant.packet_digest,
    )
    evidence = prepare_native_evidence_binding(**inputs)
    checkpoint_grant = replace(adapted.grant, checkpoint=evidence.digest)
    adapted = replace(
        adapted, grant=checkpoint_grant, fence=DispatchGrantFence(checkpoint_grant)
    )
    return api, provider, request, plan, adapted, inputs, evidence


def _inspect_args(tmp_path, adapted, inputs):
    data = (
        ("dispatch-grant", encode(asdict(adapted.grant))),
        ("snapshot", inputs["snapshot"]),
        ("snapshot-grant", encode(inputs["snapshot_grant"])),
        ("selection", inputs["selection"]),
    )
    files = []
    for name, raw in data:
        path = tmp_path / name
        path.write_bytes(raw)
        files.extend((f"--{name}", str(path)))
    return [
        "workspace",
        "inspect-transport",
        "--journal",
        str(adapted.journal.path),
        "--selection-digest",
        inputs["selection_digest"],
        "--approved-policy",
        inputs["approved_policy"],
        "--repo",
        f"app={inputs['roots']['app']}",
        *files,
    ]


def test_checkpoint_dispatch_and_read_only_terminal_inspection(
    tmp_path, capsys, checkpoint
):
    api, provider, request, plan, adapted, inputs, evidence = checkpoint
    with pytest.raises(ReviewInputError, match="checkpoint_missing"):
        _send(provider, request, plan, adapted)
    assert not api.requests
    adapted.journal.bind_checkpoint(adapted.grant, evidence)
    _send(provider, request, plan, adapted)
    assert len(api.requests) == 1
    launch_bytes = adapted.journal.path.read_bytes()
    args = _inspect_args(tmp_path, adapted, inputs)
    for _ in range(2):
        assert main(args) == 0
        result = json.loads(capsys.readouterr().out)
        assert result == {
            "schema": "review-sensei.private-dispatch-status/1",
            "state": "response_received",
            "next_action": "inspect",
            "authority": "inspect_only",
        }
        assert adapted.journal.path.read_bytes() == launch_bytes
    assert len(api.requests) == 1
    assert b"app/worker.py" not in launch_bytes
    assert b"only-the-original-commit" not in launch_bytes


@pytest.mark.parametrize("state", ("response_received", "not_sent"))
def test_pre_settlement_database_restore_holds_original_witness(
    tmp_path, capsys, checkpoint, state
):
    api, provider, request, plan, adapted, inputs, evidence = checkpoint
    journal, grant = adapted.journal, adapted.grant
    journal.bind_checkpoint(grant, evidence)
    if state == "response_received":
        api.lose = True
        with pytest.raises(ProviderError):
            _send(provider, request, plan, adapted)
    else:
        journal.claim(grant, input_bytes=plan.input_bytes)
    assert journal.observe(grant) == ("pending", None)
    sends = len(api.requests)
    assert sends == int(state == "response_received")
    pending_database = journal.path.read_bytes()
    database_inode = journal.path.stat()
    witness = journal.path.with_name(f"{journal.path.name}.continuity")
    pending_witness = witness.read_bytes()
    witness_inode = witness.stat()

    receipt = DispatchUsage(
        grant.task,
        grant.stage,
        grant.request,
        grant.attempt,
        "ollama",
        state,
        grant_binding=grant.binding,
    )
    output_bytes = 51 if state == "response_received" else 0
    journal.reconcile(
        grant, receipt, output_bytes=output_bytes, verify_native_receipt=lambda *_: True
    )
    assert journal.observe(grant) == (state, receipt.to_json())
    settled_files = (journal.path.read_bytes(), witness.read_bytes())
    assert os.path.samestat(witness_inode, witness.stat())

    journal.reconcile(
        grant, receipt, output_bytes=output_bytes, verify_native_receipt=lambda *_: True
    )
    conflicting = replace(
        receipt,
        state="not_sent" if state == "response_received" else "response_received",
    )
    with pytest.raises(ReviewInputError, match="^transport_receipt_conflict$"):
        journal.reconcile(
            grant, conflicting, output_bytes=0, verify_native_receipt=lambda *_: True
        )
    assert (journal.path.read_bytes(), witness.read_bytes()) == settled_files

    journal.path.write_bytes(pending_database)
    assert os.path.samestat(database_inode, journal.path.stat())
    assert os.path.samestat(witness_inode, witness.stat())
    reopened = DispatchJournal(journal.path)
    with pytest.raises(ReviewInputError, match="^transport_continuity_invalid$"):
        reopened.observe(grant)
    assert settled_files[1] != pending_witness
    with pytest.raises(ReviewInputError, match="^transport_continuity_invalid$"):
        reopened.reconcile(
            grant,
            receipt,
            output_bytes=output_bytes,
            verify_native_receipt=lambda *_: True,
        )
    assert main(_inspect_args(tmp_path, adapted, inputs)) == 2
    assert json.loads(capsys.readouterr().out)["state"] == "unverified"

    api.lose = False
    followup_grant = replace(grant, attempt=2)
    followup = replace(
        adapted,
        journal=reopened,
        grant=followup_grant,
        fence=DispatchGrantFence(followup_grant),
    )
    with pytest.raises(ReviewInputError, match="^transport_continuity_invalid$"):
        _send(
            provider,
            request,
            pack_primary(provider, request, require_wire=True),
            followup,
        )
    assert len(api.requests) == sends
    assert (journal.path.read_bytes(), witness.read_bytes()) == (
        pending_database,
        settled_files[1],
    )


def test_settlement_sync_failure_preserves_continuity_hold(checkpoint, monkeypatch):
    api, _, _, plan, adapted, _, evidence = checkpoint
    journal, grant = adapted.journal, adapted.grant
    journal.bind_checkpoint(grant, evidence)
    journal.claim(grant, input_bytes=plan.input_bytes)
    pending = journal.path.read_bytes()
    witness = journal.path.with_name(f"{journal.path.name}.continuity")
    pending_witness = witness.read_bytes()
    sync = os.fsync

    def fail_after_witness_sync(fd):
        sync(fd)
        if os.path.samestat(os.fstat(fd), witness.stat()):
            raise OSError("synthetic interruption after witness sync")

    receipt = DispatchUsage(
        grant.task,
        grant.stage,
        grant.request,
        grant.attempt,
        "ollama",
        "not_sent",
        grant_binding=grant.binding,
    )
    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_after_witness_sync)
        with pytest.raises(ReviewInputError, match="^transport_continuity_invalid$"):
            journal.reconcile(
                grant, receipt, output_bytes=0, verify_native_receipt=lambda *_: True
            )

    assert journal.path.read_bytes() == pending
    advanced_witness = witness.read_bytes()
    assert advanced_witness != pending_witness
    reopened = DispatchJournal(journal.path)
    with pytest.raises(ReviewInputError, match="^transport_continuity_invalid$"):
        reopened.observe(grant)
    with pytest.raises(ReviewInputError, match="^transport_continuity_invalid$"):
        reopened.reconcile(
            grant, receipt, output_bytes=0, verify_native_receipt=lambda *_: True
        )
    assert (journal.path.read_bytes(), witness.read_bytes()) == (
        pending,
        advanced_witness,
    )
    assert api.requests == []


@pytest.mark.parametrize(
    ("version", "diagnostic"),
    [
        (0, "transport_checkpoint_history_unverified"),
        (2, "transport_settlement_history_unverified"),
    ],
)
def test_legacy_journal_recovers_pending_without_new_admission(
    checkpoint, version, diagnostic
):
    api, provider, request, plan, adapted, _, evidence = checkpoint
    journal = adapted.journal
    grant = replace(adapted.grant, checkpoint=None)
    journal.claim(grant, input_bytes=plan.input_bytes)
    claim = (grant.request, grant.attempt, grant.binding)
    with closing(sqlite3.connect(journal.path)) as db, db:
        db.execute(f"PRAGMA user_version = {version}")
        if version == 0:
            db.execute("ALTER TABLE attempts DROP COLUMN checkpoint_digest")
            db.execute(
                "UPDATE attempts SET debit_digest = ?",
                (
                    digest(
                        [
                            "review-sensei.transport-debit/1",
                            *claim,
                            plan.input_bytes,
                            grant.response_bytes,
                            "pending",
                            None,
                        ]
                    ),
                ),
            )
            inventory = digest(["review-sensei.transport-inventory/1", [claim]])
        else:
            inventory = digest(
                ["review-sensei.transport-inventory/2", [(*claim, None)]]
            )
        db.execute("UPDATE journal_state SET inventory_digest = ?", (inventory,))
    witness = journal.path.with_name(f"{journal.path.name}.continuity")
    old_witness = (
        f"review-sensei.transport-continuity/1\n{grant.journal}\n{inventory}\n".encode()
    )
    witness.write_bytes(old_witness)

    reopened = DispatchJournal(journal.path)
    assert reopened.observe(grant) == ("pending", None)
    receipt = DispatchUsage(
        grant.task,
        grant.stage,
        grant.request,
        grant.attempt,
        "ollama",
        "not_sent",
        grant_binding=grant.binding,
    )
    reopened.reconcile(
        grant, receipt, output_bytes=0, verify_native_receipt=lambda *_: True
    )
    assert reopened.observe(grant) == ("not_sent", receipt.to_json())
    settled_database = journal.path.read_bytes()
    reopened.reconcile(
        grant, receipt, output_bytes=0, verify_native_receipt=lambda *_: True
    )

    _, followup_plan, followup = _prepare(provider, reopened, attempt=2)
    with pytest.raises(ReviewInputError, match=f"^{diagnostic}$"):
        _send(provider, request, followup_plan, followup)
    with pytest.raises(ReviewInputError, match=f"^{diagnostic}$"):
        reopened.bind_checkpoint(adapted.grant, evidence)
    assert (journal.path.read_bytes(), witness.read_bytes()) == (
        settled_database,
        old_witness,
    )
    with closing(sqlite3.connect(journal.path)) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (version,)
    assert api.requests == []


@pytest.mark.parametrize(
    ("state", "action", "exit_code"),
    [
        pytest.param("pending", "hold", 2, id="pending"),
        pytest.param("response_received", "inspect", 0, id="reconciled"),
    ],
)
def test_inspector_checks_checkpoint_evidence_without_writes(
    tmp_path, capsys, checkpoint, state, action, exit_code
):
    api, provider, request, plan, adapted, inputs, evidence = checkpoint
    journal, grant = adapted.journal, adapted.grant
    journal.bind_checkpoint(grant, evidence)
    api.lose = True
    with pytest.raises(ProviderError):
        _send(provider, request, plan, adapted)
    assert journal.observe(grant) == ("pending", None)

    if state == "response_received":
        receipt = DispatchUsage(
            grant.task,
            grant.stage,
            grant.request,
            grant.attempt,
            "ollama",
            state,
            grant_binding=grant.binding,
        )
        journal.reconcile(
            grant, receipt, output_bytes=51, verify_native_receipt=lambda *_: True
        )
        assert journal.observe(grant) == (state, receipt.to_json())
    witness = journal.path.with_name(f"{journal.path.name}.continuity")
    saved = {
        path: (path.read_bytes(), path.stat().st_mtime_ns)
        for path in (journal.path, witness)
    }

    other_selection = b'{"selection":"changed-after-dispatch"}'
    changed_selection = {
        **inputs,
        "selection": other_selection,
        "selection_digest": hashlib.sha256(other_selection).hexdigest(),
    }
    assert (
        prepare_native_evidence_binding(**changed_selection).digest != evidence.digest
    )
    changed_policy = {**inputs, "approved_policy": "3" * 64}
    for current, expected_code, expected_state, expected_action in (
        (inputs, exit_code, state, action),
        (changed_selection, 2, "unverified", "hold"),
        (changed_policy, 2, "unverified", "hold"),
    ):
        assert main(_inspect_args(tmp_path, adapted, current)) == expected_code
        output = capsys.readouterr()
        assert output.err == ""
        assert json.loads(output.out) == {
            "schema": "review-sensei.private-dispatch-status/1",
            "state": expected_state,
            "next_action": expected_action,
            "authority": "inspect_only",
        }
        for path, original in saved.items():
            assert (path.read_bytes(), path.stat().st_mtime_ns) == original
        assert len(api.requests) == 1


def test_changed_tree_scope_policy_or_selection_holds(tmp_path, capsys, checkpoint):
    api, provider, request, plan, adapted, inputs, evidence = checkpoint
    adapted.journal.bind_checkpoint(adapted.grant, evidence)
    _send(provider, request, plan, adapted)
    current = inputs["snapshot_grant"]
    scoped = {**current, "paths": {"app": ["app/worker.py"]}}
    args = _inspect_args(tmp_path, adapted, {**inputs, "snapshot_grant": scoped})
    assert main(args) == 2
    assert json.loads(capsys.readouterr().out)["next_action"] == "hold"
    with pytest.raises(ReviewInputError, match="policy has changed"):
        prepare_native_evidence_binding(**{**inputs, "approved_policy": "3" * 64})
    with pytest.raises(ReviewInputError, match="selection is unavailable"):
        prepare_native_evidence_binding(**{**inputs, "selection": b"different"})
    new_pin = commit(inputs["roots"]["app"], {"app/worker.py": "def job(): return 2\n"})
    manifest, changed_grant = projection(
        [new_pin],
        [fact(inputs["roots"]["app"], "app/worker.py", "symbol", "job")],
        current["paths"],
    )
    changed = prepare_native_evidence_binding(
        **{**inputs, "snapshot": encode(manifest), "snapshot_grant": changed_grant},
    )
    with pytest.raises(ReviewInputError, match="checkpoint has changed"):
        inspect_native_dispatch(adapted.journal, adapted.grant, changed)
    assert len(api.requests) == 1


def test_checkpoint_binding_uses_the_grant_verified_before_caller_mutation(
    checkpoint, monkeypatch
):
    api, _, _, _, _, inputs, original = checkpoint
    caller_grant = inputs["snapshot_grant"]
    verify = local_session.verify_snapshot

    def mutate_after_verification(*args, **kwargs):
        result = verify(*args, **kwargs)
        assert result["status"] == "verified"
        caller_grant["paths"]["app"].remove("app/worker.py")
        caller_grant["repositories"][0]["tree"] = "f" * 40
        return result

    monkeypatch.setattr(local_session, "verify_snapshot", mutate_after_verification)
    assert prepare_native_evidence_binding(**inputs) == original
    assert (
        verify(inputs["snapshot"], grant=caller_grant, roots=inputs["roots"])["status"]
        != "verified"
    )
    assert not api.requests


@pytest.mark.parametrize("bad_grant", ["oversized", "non_json_paths"])
def test_checkpoint_holds_invalid_grant_before_source_verification(
    checkpoint, monkeypatch, bad_grant
):
    api, _, _, _, _, inputs, _ = checkpoint
    paths = inputs["snapshot_grant"]["paths"]
    if bad_grant == "oversized":
        prefix = "/".join(["x" * 118] * 4)
        paths["app"].extend(
            f"{prefix}/{index}"
            for index in range(MAX_ARTIFACT_BYTES // len(prefix) + 1)
        )
    else:
        paths["app"] = tuple(paths["app"])

    def unexpected_verification(*args, **kwargs):
        pytest.fail("the malformed grant reached snapshot verification")

    monkeypatch.setattr(local_session, "verify_snapshot", unexpected_verification)
    with pytest.raises(ReviewInputError, match="snapshot grant") as caught:
        prepare_native_evidence_binding(**inputs)
    assert caught.value.diagnostic == "transport_checkpoint_unverified"
    assert not api.requests


def test_lost_ack_and_damaged_binding_cannot_dispatch_again(
    tmp_path, capsys, checkpoint
):
    api, provider, request, plan, adapted, inputs, evidence = checkpoint
    adapted.journal.bind_checkpoint(adapted.grant, evidence)
    api.lose = True
    with pytest.raises(ProviderError):
        _send(provider, request, plan, adapted)
    original = adapted.journal.path.read_bytes()
    args = _inspect_args(tmp_path, adapted, inputs)
    assert main(args) == 2
    assert json.loads(capsys.readouterr().out)["state"] == "pending"
    assert adapted.journal.path.read_bytes() == original
    retry_plan = pack_primary(provider, request, require_wire=True)
    with pytest.raises(ReviewInputError, match="consumed"):
        _send(provider, request, retry_plan, adapted)
    assert len(api.requests) == 1

    # Lose the attempt row deliberately while retaining the checkpoint marker.
    journal_path = adapted.journal.path
    with closing(sqlite3.connect(journal_path)) as db, db:
        assert db.execute("DELETE FROM attempts").rowcount == 1
        assert db.execute(
            "SELECT claimed FROM checkpoints WHERE binding = ?",
            (adapted.grant.binding,),
        ).fetchone() == (1,)
    damaged = journal_path.read_bytes()
    assert main(args) == 2
    assert json.loads(capsys.readouterr().out) == {
        "schema": "review-sensei.private-dispatch-status/1",
        "state": "unverified",
        "next_action": "hold",
        "authority": "inspect_only",
    }
    reopened = replace(
        adapted,
        journal=DispatchJournal(journal_path),
        fence=DispatchGrantFence(adapted.grant),
    )
    fresh_plan = pack_primary(provider, request, require_wire=True)
    with pytest.raises(ReviewInputError, match="^transport_grant_consumed$") as caught:
        _send(provider, request, fresh_plan, reopened)
    assert caught.value.diagnostic == "transport_grant_consumed"
    assert len(api.requests) == 1
    assert journal_path.read_bytes() == damaged


def test_derived_inputs_can_be_restored_but_native_journal_cannot_be_substituted(
    tmp_path,
    capsys,
    checkpoint,
    monkeypatch,
):
    api, provider, request, plan, adapted, inputs, evidence = checkpoint
    adapted.journal.bind_checkpoint(adapted.grant, evidence)
    _send(provider, request, plan, adapted)
    args = _inspect_args(tmp_path, adapted, inputs)
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "response_received"

    def unexpected_journal_read(*_args, **_kwargs):
        raise AssertionError("Unverified checkpoint inputs reached the journal.")

    with monkeypatch.context() as guard:
        guard.setattr(DispatchJournal, "_connect", unexpected_journal_read)
        for name, replacement in (
            ("snapshot", None),
            ("selection", None),
            ("selection", b'{"selection":"changed-after-inspection"}'),
        ):
            path = tmp_path / name
            original = path.read_bytes()
            current_args = list(args)
            if replacement is None:
                path.unlink()
            else:
                path.write_bytes(replacement)
                digest_index = current_args.index("--selection-digest") + 1
                current_args[digest_index] = hashlib.sha256(replacement).hexdigest()

            assert main(current_args) == 2
            assert json.loads(capsys.readouterr().out) == {
                "schema": "review-sensei.private-dispatch-status/1",
                "state": "unverified",
                "next_action": "hold",
                "authority": "inspect_only",
            }
            path.write_bytes(original)

    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["next_action"] == "inspect"

    with closing(sqlite3.connect(adapted.journal.path)) as db, db:
        db.execute("UPDATE attempts SET receipt = '{}' ")
    assert main(args) == 2
    assert json.loads(capsys.readouterr().out)["state"] == "unverified"

    journal_path = adapted.journal.path
    saved = journal_path.with_name("original.sqlite")
    journal_path.rename(saved)
    journal_path.write_bytes(saved.read_bytes())
    journal_path.chmod(0o600)
    with pytest.raises(ReviewInputError, match="grant_changed"):
        DispatchJournal(journal_path).observe(adapted.grant)
    assert len(api.requests) == 1


@pytest.mark.parametrize(
    "damage",
    [
        pytest.param(None, id="undamaged"),
        "input",
        "output",
        "checkpoint-missing",
        "checkpoint-malformed",
        "checkpoint-changed",
        "checkpoint-transplanted",
    ],
)
def test_terminal_debits_are_bound_before_inspection_and_new_admission(
    tmp_path, capsys, checkpoint, damage
):
    api, provider, request, plan, adapted, inputs, evidence = checkpoint
    adapted.journal.bind_checkpoint(adapted.grant, evidence)
    _send(provider, request, plan, adapted)
    args = _inspect_args(tmp_path, adapted, inputs)
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["next_action"] == "inspect"

    journal = adapted.journal
    new_request = replace(request, prompt="Check the synthetic worker's return value.")
    new_plan = pack_primary(provider, new_request, require_wire=True)
    new_digest = primary_intent_digest(provider, new_request, new_plan)
    assert new_digest != adapted.grant.packet_digest
    new_selection = b'{"selection":"check-worker-return-value"}'
    new_evidence = prepare_native_evidence_binding(
        **{
            **inputs,
            "selection": new_selection,
            "selection_digest": hashlib.sha256(new_selection).hexdigest(),
            "request_digest": new_digest,
        }
    )
    assert new_evidence.digest != evidence.digest
    new_grant = replace(
        adapted.grant,
        request="d" * 64,
        packet_digest=new_digest,
        checkpoint=new_evidence.digest,
    )

    retry_request, retry_plan, retry = _prepare(provider, journal, attempt=2)
    assert retry.grant.packet_digest == adapted.grant.packet_digest
    retry_grant = replace(retry.grant, checkpoint=evidence.digest)
    retry = replace(retry, grant=retry_grant, fence=DispatchGrantFence(retry_grant))
    next_attempt = replace(
        adapted, grant=new_grant, fence=DispatchGrantFence(new_grant)
    )
    followups = (
        (new_request, new_plan, next_attempt, new_evidence),
        (retry_request, retry_plan, retry, evidence),
    )
    for _, _, followup, binding in followups:
        journal.bind_checkpoint(followup.grant, binding)
        assert journal.observe(followup.grant) == ("unclaimed", None)

    if damage is None:
        for request, plan, followup, _ in followups:
            _send(provider, request, plan, followup)
            assert journal.observe(followup.grant)[0] == "response_received"
        assert len(api.requests) == 3
        assert api.requests[1].data != api.requests[0].data
        assert api.requests[2].data == api.requests[0].data
        return

    with closing(sqlite3.connect(journal.path)) as db, db:
        before = db.execute("SELECT input, output FROM attempts").fetchone()
        assert min(before) > 1
        if damage == "checkpoint-missing":
            assert (
                db.execute(
                    "DELETE FROM checkpoints WHERE binding = ?",
                    (adapted.grant.binding,),
                ).rowcount
                == 1
            )
        elif damage in (
            "checkpoint-malformed",
            "checkpoint-changed",
            "checkpoint-transplanted",
        ):
            if damage == "checkpoint-changed":
                alternate = prepare_native_evidence_binding(
                    **{
                        **inputs,
                        "selection": new_selection,
                        "selection_digest": new_evidence.selection_digest,
                    }
                )
                assert alternate.request_digest == evidence.request_digest
                assert alternate.selection_digest != evidence.selection_digest
                assert alternate.digest != evidence.digest
                commitments = alternate.canonical()
            elif damage == "checkpoint-transplanted":
                (commitments,) = db.execute(
                    "SELECT commitments FROM checkpoints WHERE binding = ?",
                    (new_grant.binding,),
                ).fetchone()
                assert commitments == new_evidence.canonical()
            else:
                commitments = b"{}"
            assert (
                db.execute(
                    "UPDATE checkpoints SET commitments = ? WHERE binding = ?",
                    (commitments, adapted.grant.binding),
                ).rowcount
                == 1
            )
        else:
            # Reduce a valid debit without touching the terminal receipt or commitment.
            db.execute(
                "UPDATE attempts SET input = input - ?, output = output - ?",
                (int(damage == "input"), int(damage == "output")),
            )

    saved = journal.path.read_bytes()
    witness = journal.path.with_suffix(".sqlite.continuity")
    saved_witness = witness.read_bytes()
    assert main(args) == 2
    assert json.loads(capsys.readouterr().out)["state"] == "unverified"
    for request, plan, followup, _ in followups:
        with pytest.raises(ReviewInputError, match="^transport_checkpoint_missing$"):
            _send(provider, request, plan, followup)
    assert journal.path.read_bytes() == saved
    assert witness.read_bytes() == saved_witness
    assert len(api.requests) == 1


def test_noncheckpointed_debit_damage_also_blocks_later_accounting(
    tmp_path, monkeypatch
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    _send(provider, request, plan, adapted)
    with closing(sqlite3.connect(journal.path)) as db, db:
        db.execute("UPDATE attempts SET input = input - 1")

    with pytest.raises(ReviewInputError, match="transport_accounting_invalid"):
        journal.observe(adapted.grant)
    request, plan, retry = _prepare(provider, journal, attempt=2)
    with pytest.raises(ReviewInputError, match="transport_accounting_invalid"):
        _send(provider, request, plan, retry)
    assert len(api.requests) == 1


@pytest.mark.parametrize(
    ("statement", "changed"),
    [
        ("UPDATE settings SET calls = ?", 1),
        ("UPDATE settings SET input = ?", 32769),
        ("UPDATE settings SET output = ?", 32769),
        ("UPDATE settings SET task = ?", "c" * 64),
        ("UPDATE settings SET calls = ?", "unbounded"),
        ("UPDATE settings SET input = ?", -1),
        ("UPDATE settings SET output = ?", 128 * 1024 * 1024 + 1),
    ],
)
def test_existing_grant_holds_when_original_journal_settings_change(
    tmp_path, monkeypatch, statement, changed
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path, calls=0)
    request, plan, adapted = _prepare(provider, journal)
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    with pytest.raises(ReviewInputError, match="transport_budget_exhausted"):
        _send(provider, request, plan, adapted)
    with closing(sqlite3.connect(journal.path)) as db, db:
        db.execute(statement, (changed,))

    damaged = journal.path.read_bytes()
    reopened = DispatchJournal(journal.path)
    with pytest.raises(ReviewInputError, match="transport_journal_unavailable"):
        reopened.observe(adapted.grant)
    with pytest.raises(ReviewInputError, match="transport_journal_unavailable"):
        _send(provider, request, plan, replace(adapted, journal=reopened))
    with pytest.raises(ReviewInputError, match="transport_journal_unavailable"):
        _prepare(provider, reopened)
    assert api.requests == []
    assert journal.path.read_bytes() == damaged


@pytest.mark.parametrize("state", ["pending", "response_received"])
def test_missing_uncheckpointed_claim_never_reopens_dispatch_budget(
    tmp_path, monkeypatch, state
):
    api = API()
    api.lose = state == "pending"
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    grant = adapted.grant
    assert grant.checkpoint is None
    assert journal.observe(grant) == ("unclaimed", None)
    if api.lose:
        with pytest.raises(ProviderError):
            _send(provider, request, plan, adapted)
    else:
        _send(provider, request, plan, adapted)
    assert journal.observe(grant)[0] == state
    with closing(sqlite3.connect(journal.path)) as db, db:
        assert db.execute("DELETE FROM attempts").rowcount == 1

    damaged = journal.path.read_bytes()
    reopened = DispatchJournal(journal.path)
    adapted = replace(adapted, journal=reopened)
    new_grant = replace(grant, request="d" * 64)
    new_claim = replace(adapted, grant=new_grant, fence=DispatchGrantFence(new_grant))
    retry_plan = pack_primary(provider, request, require_wire=True)
    for context in (adapted, new_claim):
        with pytest.raises(ReviewInputError, match="transport_accounting_invalid"):
            reopened.observe(context.grant)
        with pytest.raises(ReviewInputError, match="transport_accounting_invalid"):
            _send(provider, request, retry_plan, context)
    receipt = DispatchUsage(
        grant.task, grant.stage, grant.request, grant.attempt, "ollama", "not_sent"
    )
    with pytest.raises(ReviewInputError, match="transport_accounting_invalid"):
        reopened.reconcile(
            grant, receipt, output_bytes=0, verify_native_receipt=lambda *_: True
        )
    assert len(api.requests) == 1
    assert journal.path.read_bytes() == damaged


@pytest.mark.parametrize(
    ("action", "diagnostic"),
    [
        (
            "RAISE(ABORT, 'fixture inventory write failure')",
            "transport_journal_unavailable",
        ),
        ("RAISE(IGNORE)", "transport_accounting_invalid"),
    ],
)
def test_claim_inventory_and_checkpoint_marker_roll_back_together(
    checkpoint, action, diagnostic
):
    api, provider, request, plan, adapted, _, evidence = checkpoint
    journal, grant = adapted.journal, adapted.grant
    journal.bind_checkpoint(grant, evidence)
    with closing(sqlite3.connect(journal.path)) as db, db:
        db.execute(
            f"""CREATE TRIGGER fixture_abort_inventory BEFORE UPDATE ON journal_state
                BEGIN SELECT {action}; END"""
        )
    with pytest.raises(ReviewInputError, match=diagnostic):
        _send(provider, request, plan, adapted)
    assert api.requests == []
    assert journal.observe(grant) == ("unclaimed", None)
    with closing(sqlite3.connect(journal.path)) as db, db:
        assert db.execute("SELECT COUNT(*) FROM attempts").fetchone() == (0,)
        assert db.execute("SELECT claimed FROM checkpoints").fetchone() == (0,)
        db.execute("DROP TRIGGER fixture_abort_inventory")
    _send(provider, request, plan, adapted)
    assert journal.observe(grant)[0] == "response_received"
    assert len(api.requests) == 1


def test_journal_without_inventory_cannot_recover_an_old_grant(tmp_path, monkeypatch):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    with closing(sqlite3.connect(journal.path)) as db, db:
        db.execute("DROP TABLE journal_state")
    with pytest.raises(ReviewInputError, match="transport_journal_unavailable"):
        journal.observe(adapted.grant)
    with pytest.raises(ReviewInputError, match="transport_journal_unavailable"):
        _send(provider, request, plan, adapted)
    assert api.requests == []


def _approve_options(adapted, options, *, checker=None):
    route = replace(adapted.request, options=options)
    policy = replace(adapted.policy, selection=route)
    grant = replace(adapted.grant, route_digest=policy.resolve(route))
    return replace(
        adapted,
        request=route,
        policy=policy,
        adapter=checker,
        grant=grant,
        fence=DispatchGrantFence(grant),
    )


def test_checker_cannot_approve_options_different_from_final_http_wire(
    tmp_path, monkeypatch
):
    api = API()
    provider = _native_ollama(monkeypatch, api, max_output_tokens=128)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)

    class Approve:
        def __init__(self):
            self.selections = []

        def is_compatible(self, selection):
            self.selections.append(selection.options)
            return True

    checker = Approve()
    unsupported = replace(
        adapted.request, options=(("max_output_tokens", 128), ("unrecognized", True))
    )
    with pytest.raises(LLMRouteError, match="unsupported native transport options"):
        replace(adapted.policy, selection=unsupported).resolve(
            unsupported, adapter=checker
        )
    assert checker.selections == []

    mismatches = (
        (),
        (("max_output_tokens", 64),),
        (("json_mode", False), ("max_output_tokens", 128)),
    )
    for options in mismatches:
        different = _approve_options(adapted, options, checker=checker)
        with pytest.raises(ReviewInputError, match="^transport_route_denied$"):
            _send(provider, request, plan, different)
        assert journal.observe(different.grant) == ("unclaimed", None)
    assert api.requests == []
    assert checker.selections == list(mismatches)
    exact = _approve_options(adapted, (("max_output_tokens", 128),), checker=checker)
    _send(provider, request, plan, exact)
    assert len(api.requests) == 1
    assert json.loads(api.requests[0].data)["options"] == {"num_predict": 128}
    assert journal.observe(exact.grant)[0] == "response_received"


def test_adapter_option_changed_after_packing_cannot_consume_grant(
    tmp_path, monkeypatch
):
    api = API()
    provider = _native_ollama(monkeypatch, api, max_output_tokens=128)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    exact = _approve_options(adapted, (("max_output_tokens", 128),))

    def changed_after_approval(_grant):
        provider.max_output_tokens = 64
        return True

    with pytest.raises(ReviewInputError, match="transport_route_denied"):
        _send(
            provider,
            request,
            plan,
            replace(exact, grant_is_current=changed_after_approval),
        )
    assert journal.observe(exact.grant) == ("unclaimed", None)
    assert api.requests == []


def test_native_cli_effective_reasoning_is_rechecked_before_claim(
    tmp_path, monkeypatch
):
    from review_sensei.providers.native_cli import NativeCLIProvider
    from tests.core.test_native_cli_provider import _binding

    binding, calls, model, effort = _binding(tmp_path, monkeypatch, "codex")
    provider = NativeCLIProvider(
        name="codex",
        model=model,
        reasoning_effort=effort,
        binding=binding,
        timeout_seconds=25,
    )
    journal = _native_journal(tmp_path)
    request, plan, exact = _prepare(provider, journal)
    other_effort = "low" if effort != "low" else "high"
    different = _approve_options(exact, (("reasoning_effort", other_effort),))
    with pytest.raises(ReviewInputError, match="^transport_route_denied$"):
        _send(provider, request, plan, different)
    assert journal.observe(different.grant) == ("unclaimed", None)
    approved_identity = provider.endpoint
    provider.reasoning_effort = other_effort
    assert provider.endpoint == approved_identity
    with pytest.raises(ReviewInputError, match="^transport_route_denied$"):
        _send(provider, request, plan, exact)
    assert journal.observe(exact.grant) == ("unclaimed", None)
    assert not calls.exists()
