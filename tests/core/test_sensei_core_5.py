"""Native checkpoint holds and read-only replay using original offline data."""

import hashlib
import json
import os
import sqlite3
from dataclasses import asdict, replace

import pytest

from review_sensei.cli import main
from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.transport_intent import DispatchJournal
from review_sensei.workspace_checkpoint.local_session import (
    prepare_native_evidence_binding,
)
from review_sensei.workspace_checkpoint.timeline import inspect_native_dispatch
from tests.core.test_sensei_core_4 import API, _native_journal, _prepare, _send
from tests.support.synthetic_knowledge import commit, encode, fact, init, projection

pytestmark = pytest.mark.skipif(
    os.name != "posix",
    reason="native dispatch checkpoint replay requires a POSIX journal",
)


@pytest.fixture
def checkpoint(tmp_path):
    app = init(tmp_path / "app")
    pin = commit(app, {"app/worker.py": "def job(): return 1\n"})
    manifest, grant = projection(
        [pin],
        [fact(app, "app/worker.py", "symbol", "job")],
        {"app": ["app/worker.py", "app/unused.py"]},
    )
    selection = b'{"selection":"only-the-original-commit"}'
    api = API()
    provider = OllamaProvider(model="synthetic:1", opener=api)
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
    adapted = replace(adapted, grant=replace(adapted.grant, checkpoint=evidence.digest))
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


def test_checkpoint_dispatch_and_read_only_terminal_replay(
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
    replay = _inspect_args(tmp_path, adapted, inputs)
    for _ in range(2):
        assert main(replay) == 0
        result = json.loads(capsys.readouterr().out)
        assert result == {
            "schema": "review-sensei.private-dispatch-status/1",
            "state": "response_received",
            "next_action": "replay",
            "authority": "inspect_only",
        }
        assert adapted.journal.path.read_bytes() == launch_bytes
    assert len(api.requests) == 1
    assert b"app/worker.py" not in launch_bytes
    assert b"only-the-original-commit" not in launch_bytes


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
    with pytest.raises(ReviewInputError, match="consumed"):
        _send(provider, request, plan, adapted)
    assert len(api.requests) == 1

    # Lose the attempt row deliberately while retaining the checkpoint marker.
    with sqlite3.connect(adapted.journal.path) as db:
        db.execute("DELETE FROM attempts")
    assert main(args) == 2
    assert json.loads(capsys.readouterr().out)["state"] == "unverified"
    with pytest.raises(ReviewInputError, match="consumed"):
        _send(provider, request, plan, adapted)
    assert len(api.requests) == 1


def test_derived_inputs_can_be_restored_but_native_journal_cannot_be_substituted(
    tmp_path,
    capsys,
    checkpoint,
):
    api, provider, request, plan, adapted, inputs, evidence = checkpoint
    adapted.journal.bind_checkpoint(adapted.grant, evidence)
    _send(provider, request, plan, adapted)
    args = _inspect_args(tmp_path, adapted, inputs)
    snapshot = tmp_path / "snapshot"
    snapshot.unlink()
    assert main(args) == 2
    assert json.loads(capsys.readouterr().out)["state"] == "unverified"
    snapshot.write_bytes(inputs["snapshot"])
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["next_action"] == "replay"

    with sqlite3.connect(adapted.journal.path) as db:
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
