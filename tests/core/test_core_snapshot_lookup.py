"""Verify bounded snapshot input and exact cited Git entry reads."""

import errno
import hashlib
import json
import os

import pytest

from review_sensei import core_snapshot
from review_sensei.architecture_audit import git as audit_git
from review_sensei.cli.knowledge_snapshot import main as snapshot_preview
from tests.support.synthetic_knowledge import (
    commit,
    encode,
    fact,
    git,
    init,
    projection,
    wire_digest,
)


def _assert_descriptor_closed(fd):
    try:
        os.fstat(fd)
    except OSError as exc:
        assert exc.errno == errno.EBADF
    else:
        os.close(fd)
        pytest.fail("snapshot file descriptor remained open")


@pytest.mark.skipif(os.name != "posix", reason="POSIX supports opening directories")
def test_snapshot_preview_closes_directory_descriptor(tmp_path, monkeypatch, capsys):
    original_open = os.open
    opened = []

    def track_open(path, flags):
        fd = original_open(path, flags)
        opened.append(fd)
        return fd

    try:
        with monkeypatch.context() as patch:
            patch.setattr(core_snapshot.os, "open", track_open)
            result = snapshot_preview(
                [
                    "preview",
                    "--snapshot",
                    str(tmp_path),
                    "--grant",
                    str(tmp_path / "grant.json"),
                ]
            )
    finally:
        for fd in opened:
            _assert_descriptor_closed(fd)
    assert len(opened) == 1
    assert result == 2
    assert json.loads(capsys.readouterr().out) == {
        "status": "invalid",
        "reason": "preview_input",
        "verified_facts": 0,
        "omissions": 0,
    }


def test_snapshot_read_closes_descriptor_when_fdopen_raises(tmp_path, monkeypatch):
    source = tmp_path / "snapshot.json"
    source.write_bytes(b"{}")
    opened = []

    def fail_fdopen(fd, *args, **kwargs):
        opened.append(fd)
        raise OSError(errno.EIO, "synthetic fdopen failure")

    try:
        monkeypatch.setattr(core_snapshot.os, "fdopen", fail_fdopen)
        with pytest.raises(OSError, match="synthetic fdopen failure"):
            core_snapshot.read_snapshot_file(source)
    finally:
        for fd in opened:
            _assert_descriptor_closed(fd)
    assert len(opened) == 1


def test_snapshot_read_enforces_byte_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(core_snapshot, "MAX_ARTIFACT_BYTES", 4)
    source = tmp_path / "snapshot.json"
    source.write_bytes(b"1234")
    assert core_snapshot.read_snapshot_file(source) == b"1234"
    source.write_bytes(b"12345")
    with pytest.raises(ValueError, match="input exceeds byte limit"):
        core_snapshot.read_snapshot_file(source)


@pytest.mark.parametrize(
    ("rule_file", "rule"),
    [("ignore", "fixture.py\n"), ("attributes", "fixture.py text\n")],
    ids=["ignore", "attributes"],
)
def test_synthetic_snapshot_preserves_fixture_bytes_with_user_git_rules(
    tmp_path, monkeypatch, rule_file, rule
):
    config = tmp_path / "config"
    git_config = config / "git"
    git_config.mkdir(parents=True)
    (git_config / rule_file).write_text(rule, encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))

    source = "value = 1\r\n"
    root = init(tmp_path / "app")
    pin = commit(root, {"anchor.py": "pass\n", "fixture.py": source})

    assert git(root, "ls-tree", "--name-only", pin["tree"]).splitlines() == [
        "anchor.py",
        "fixture.py",
    ]
    citation = fact(root, "fixture.py", "symbol", "value")
    original_digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    assert citation["evidence_digest"] == original_digest


def test_directory_and_nested_citation_do_not_list_ungranted_descendants(
    tmp_path, monkeypatch
):
    root = init(tmp_path / "app")
    cited = "pkg/inner/cited.py"
    ungranted = "pkg/inner/ungranted.py"
    pin = commit(root, {cited: "value = 1\n", ungranted: "value = 2\n"})
    cited_fact = fact(root, cited, "symbol", "value")
    directory_fact = {
        **cited_fact,
        "path": "pkg",
        "blob": git(root, "rev-parse", "HEAD:pkg"),
    }
    directory_fact["id"] = wire_digest(directory_fact, omit="id")
    manifest, grant = projection(
        [pin], [directory_fact, cited_fact], {"app": ["pkg", cited]}
    )
    run_git = audit_git.git
    listed = set()
    listing_limits = []
    blob_reads = []

    def observe_git(root, *args, **kwargs):
        raw = run_git(root, *args, **kwargs)
        if args[0] == "ls-tree":
            listed.update(
                row.split(b"\t", 1)[1].decode() for row in raw.split(b"\0") if row
            )
            listing_limits.append(kwargs.get("limit"))
        elif args[:2] in (("cat-file", "--batch"), ("cat-file", "--batch-check")):
            blob_reads.append(args)
        return raw

    monkeypatch.setattr(audit_git, "git", observe_git)
    monkeypatch.setattr(core_snapshot, "git", observe_git)
    result = core_snapshot.verify_snapshot(
        encode(manifest), grant=grant, roots={"app": root}
    )
    assert listed <= {"pkg", cited}
    assert "pkg" in listed
    assert all(limit is not None and 0 < limit <= 1024 for limit in listing_limits)
    assert (result["status"], result["reason"], result["verified_facts"]) == (
        "denied",
        "restricted_object",
        0,
    )
    assert blob_reads == []

    listed.clear()
    manifest, grant = projection([pin], [cited_fact], {"app": [cited, "pkg"]})
    result = core_snapshot.verify_snapshot(
        encode(manifest), grant=grant, roots={"app": root}
    )
    assert (result["status"], result["verified_facts"]) == ("verified", 1)
    assert listed == {cited}
