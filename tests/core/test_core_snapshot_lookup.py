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


def _multi_repo_fixture(tmp_path):
    alpha = init(tmp_path / "alpha")
    beta = init(tmp_path / "beta")
    gamma = init(tmp_path / "gamma")
    alpha_pin = commit(alpha, {"alpha_mod.py": "def alpha():\n    return 'a'\n"})
    beta_pin = commit(
        beta,
        {
            "beta_mod.py": "def beta():\n    return 'b'\n",
            "pkg/nested.py": "def nested():\n    return 'n'\n",
        },
    )
    gamma_pin = commit(gamma, {"gamma_mod.py": "def gamma():\n    return 'g'\n"})
    facts = [
        fact(alpha, "alpha_mod.py", "symbol", "alpha", end=2),
        fact(beta, "beta_mod.py", "symbol", "beta", end=2),
        fact(beta, "pkg/nested.py", "symbol", "nested", end=2),
        fact(gamma, "gamma_mod.py", "symbol", "gamma", end=2),
    ]
    paths = {
        "alpha": ["alpha_mod.py"],
        "beta": ["beta_mod.py", "pkg/nested.py"],
        "gamma": ["gamma_mod.py"],
    }
    manifest, grant = projection([alpha_pin, beta_pin, gamma_pin], facts, paths)
    roots = {"alpha": alpha, "beta": beta, "gamma": gamma}
    return manifest, grant, roots


def test_multi_repo_verify_source_rejects_wrong_tree_non_commit_and_bad_roots(
    tmp_path,
):
    manifest, grant, roots = _multi_repo_fixture(tmp_path)
    ok = core_snapshot.verify_snapshot(encode(manifest), grant=grant, roots=roots)
    assert ok == {
        "status": "verified",
        "reason": "source_pins_verified",
        "verified_facts": 4,
        "omissions": 0,
    }

    # Wrong tree pin on beta
    bad_tree_m = json.loads(encode(manifest))
    bad_tree_g = json.loads(encode(grant))
    bad_tree_m["repositories"][1]["tree"] = "0" * 40
    bad_tree_g["repositories"][1]["tree"] = "0" * 40
    bad_tree_m["digest"] = bad_tree_g["snapshot_digest"] = wire_digest(
        bad_tree_m, omit="digest"
    )
    res = core_snapshot.verify_snapshot(
        encode(bad_tree_m), grant=bad_tree_g, roots=roots
    )
    assert (res["status"], res["reason"]) == ("stale", "local_pin_unavailable")

    # Non-commit object as commit pin on beta: tree, blob, and annotated tag pointing to commit
    beta = roots["beta"]
    git(beta, "tag", "-a", "v1", "-m", "annotated tag")
    non_commits = [
        git(beta, "rev-parse", "HEAD^{tree}"),
        git(beta, "rev-parse", "HEAD:beta_mod.py"),
        git(beta, "rev-parse", "v1"),
    ]
    for bad_oid in non_commits:
        m = json.loads(encode(manifest))
        g = json.loads(encode(grant))
        m["repositories"][1]["commit"] = bad_oid
        g["repositories"][1]["commit"] = bad_oid
        m["digest"] = g["snapshot_digest"] = wire_digest(m, omit="digest")
        res = core_snapshot.verify_snapshot(encode(m), grant=g, roots=roots)
        assert (res["status"], res["reason"]) == ("stale", "local_pin_unavailable")

    # Subdirectory and .git bindings must fail root verification.
    for bad_root in (beta / "pkg", beta / ".git"):
        res = core_snapshot.verify_snapshot(
            encode(manifest), grant=grant, roots={**roots, "beta": bad_root}
        )
        assert (res["status"], res["reason"]) == ("stale", "local_pin_unavailable")


def test_multi_repo_verify_source_enforces_blob_and_total_limits_deterministically(
    tmp_path, monkeypatch
):
    alpha = init(tmp_path / "alpha")
    beta = init(tmp_path / "beta")
    content_a = "x = '" + ("a" * 50) + "'\n"  # 57 bytes
    content_b = "y = '" + ("b" * 50) + "'\n"  # 57 bytes
    pin_a = commit(alpha, {"a.py": content_a})
    pin_b = commit(beta, {"b.py": content_b})
    manifest, grant = projection(
        [pin_a, pin_b],
        [
            fact(alpha, "a.py", "symbol", "x", end=1),
            fact(beta, "b.py", "symbol", "y", end=1),
        ],
        {"alpha": ["a.py"], "beta": ["b.py"]},
    )
    roots = {"alpha": alpha, "beta": beta}
    raw = encode(manifest)

    batch_calls = []
    real_git = audit_git.git

    def observe_git(root, *args, **kwargs):
        if args[:2] == ("cat-file", "--batch"):
            batch_calls.append((root.name, args))
        return real_git(root, *args, **kwargs)

    monkeypatch.setattr(audit_git, "git", observe_git)
    monkeypatch.setattr(core_snapshot, "git", observe_git)

    # 1. Single blob exceeds MAX_BLOB -> refused before reading any blob bytes.
    with monkeypatch.context() as patch:
        patch.setattr(core_snapshot, "MAX_BLOB", len(content_a) - 1)
        res = core_snapshot.verify_snapshot(raw, grant=grant, roots=roots)
        assert (res["status"], res["reason"], res["verified_facts"]) == (
            "incomplete",
            "source_limit_or_missing",
            0,
        )
        assert batch_calls == []

    # 2. Cumulative cross-repo size exceeds MAX_TOTAL -> refused before reading any blob bytes.
    with monkeypatch.context() as patch:
        patch.setattr(core_snapshot, "MAX_TOTAL", len(content_a) + len(content_b) - 1)
        res = core_snapshot.verify_snapshot(raw, grant=grant, roots=roots)
        assert (res["status"], res["reason"], res["verified_facts"]) == (
            "incomplete",
            "source_limit_or_missing",
            0,
        )
        assert batch_calls == []

    # 3. Exact boundary passes.
    with monkeypatch.context() as patch:
        patch.setattr(core_snapshot, "MAX_TOTAL", len(content_a) + len(content_b))
        res = core_snapshot.verify_snapshot(raw, grant=grant, roots=roots)
        assert (res["status"], res["reason"], res["verified_facts"]) == (
            "verified",
            "source_pins_verified",
            2,
        )
        assert len(batch_calls) == 2


def test_multi_repo_verify_source_missing_mismatch_symlink_and_restricted_path(
    tmp_path, monkeypatch
):
    manifest, grant, roots = _multi_repo_fixture(tmp_path)
    beta = roots["beta"]

    # Disjoint paths at different depths (beta_mod.py and pkg/nested.py) fit in one ls-tree batch.
    ls_tree_calls = []
    real_git = audit_git.git

    def count_ls_tree(root, *args, **kwargs):
        if args[0] == "ls-tree":
            ls_tree_calls.append((root.name, args))
        return real_git(root, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(audit_git, "git", count_ls_tree)
        patch.setattr(core_snapshot, "git", count_ls_tree)
        res = core_snapshot.verify_snapshot(encode(manifest), grant=grant, roots=roots)
        assert res["status"] == "verified"
        assert sum(1 for name, _ in ls_tree_calls if name == "beta") == 1

    # Missing cited path in beta -> stale / source_unavailable
    m = json.loads(encode(manifest))
    g = json.loads(encode(grant))
    beta_fact = next(f for f in m["facts"] if f["repo"] == "beta")
    beta_fact["path"] = "pkg/missing.py"
    beta_fact["id"] = wire_digest(beta_fact, omit="id")
    m["facts"].sort(key=lambda item: item["id"])
    g["paths"]["beta"].append("pkg/missing.py")
    m["digest"] = g["snapshot_digest"] = wire_digest(m, omit="digest")
    res = core_snapshot.verify_snapshot(encode(m), grant=g, roots=roots)
    assert (res["status"], res["reason"]) == ("stale", "source_unavailable")

    # Blob pin mismatch in beta -> stale / blob_pin_mismatch
    m = json.loads(encode(manifest))
    g = json.loads(encode(grant))
    beta_fact = next(f for f in m["facts"] if f["repo"] == "beta")
    beta_fact["blob"] = "1" * 40
    beta_fact["id"] = wire_digest(beta_fact, omit="id")
    m["facts"].sort(key=lambda item: item["id"])
    m["digest"] = g["snapshot_digest"] = wire_digest(m, omit="digest")
    res = core_snapshot.verify_snapshot(encode(m), grant=g, roots=roots)
    assert (res["status"], res["reason"]) == ("stale", "blob_pin_mismatch")

    # Restricted path (.pem) in beta -> denied / restricted_path (before Git)
    commit(beta, {"pkg/secret.pem": "synthetic\n"})
    pin_a = {"id": "alpha", **manifest["repositories"][0]}
    pin_b = {
        "id": "beta",
        "commit": git(beta, "rev-parse", "HEAD"),
        "tree": git(beta, "rev-parse", "HEAD^{tree}"),
    }
    m_sec, g_sec = projection(
        [pin_a, pin_b],
        [
            fact(roots["alpha"], "alpha_mod.py", "symbol", "alpha", end=2),
            fact(beta, "pkg/secret.pem", "symbol", "secret"),
        ],
        {"alpha": ["alpha_mod.py"], "beta": ["pkg/secret.pem"]},
    )
    res = core_snapshot.verify_snapshot(
        encode(m_sec), grant=g_sec, roots={"alpha": roots["alpha"], "beta": beta}
    )
    assert (res["status"], res["reason"]) == ("denied", "restricted_path")

    # Symlink (mode 120000) in beta -> denied / restricted_object
    link = "pkg/link.py"
    git(beta, "config", "core.symlinks", "false")
    (beta / link).write_bytes(b"nested.py")
    link_oid = git(beta, "hash-object", "-w", "--no-filters", "--", link)
    git(beta, "update-index", "--add", "--cacheinfo", f"120000,{link_oid},{link}")
    git(beta, "commit", "-m", "synthetic symlink")
    pin_b_sym = {
        "id": "beta",
        "commit": git(beta, "rev-parse", "HEAD"),
        "tree": git(beta, "rev-parse", "HEAD^{tree}"),
    }
    m_sym, g_sym = projection(
        [pin_a, pin_b_sym],
        [
            fact(roots["alpha"], "alpha_mod.py", "symbol", "alpha", end=2),
            fact(beta, link, "symbol", "nested"),
        ],
        {"alpha": ["alpha_mod.py"], "beta": [link]},
    )
    res = core_snapshot.verify_snapshot(
        encode(m_sym), grant=g_sym, roots={"alpha": roots["alpha"], "beta": beta}
    )
    assert (res["status"], res["reason"]) == ("denied", "restricted_object")

    # Deterministic precedence: bad tree on alpha beats symlink on beta.
    m_both = json.loads(encode(m_sym))
    g_both = json.loads(encode(g_sym))
    m_both["repositories"][0]["tree"] = "0" * 40
    g_both["repositories"][0]["tree"] = "0" * 40
    m_both["digest"] = g_both["snapshot_digest"] = wire_digest(m_both, omit="digest")
    res = core_snapshot.verify_snapshot(
        encode(m_both), grant=g_both, roots={"alpha": roots["alpha"], "beta": beta}
    )
    assert (res["status"], res["reason"]) == ("stale", "local_pin_unavailable")


def test_verify_source_fallback_blob_read_refuses_ancestor_repo_when_git_removed(
    tmp_path, monkeypatch
):
    import shutil

    # Parent repo contains the same committed file/blob as nested child repo.
    parent = init(tmp_path / "parent")
    commit(parent, {"mod.py": "def fn():\n    return 1\n"})
    child = init(parent / "child")
    child_pin = commit(child, {"mod.py": "def fn():\n    return 1\n"})
    manifest, grant = projection(
        [child_pin],
        [fact(child, "mod.py", "symbol", "fn", end=2)],
        {"child": ["mod.py"]},
    )

    real_git = audit_git.git
    removed = False

    def remove_git_after_ls_tree(root, *args, **kwargs):
        nonlocal removed
        raw = real_git(root, *args, **kwargs)
        if args[0] == "ls-tree" and not removed:
            removed = True
            shutil.rmtree(child / ".git")
        return raw

    # Patching git forces the _read_blob_chunks fallback path; ceiling must
    # block fallback from discovering the parent repository after .git removal.
    monkeypatch.setattr(audit_git, "git", remove_git_after_ls_tree)
    monkeypatch.setattr(core_snapshot, "git", remove_git_after_ls_tree)
    res = core_snapshot.verify_snapshot(
        encode(manifest), grant=grant, roots={"child": child}
    )
    assert removed
    assert (res["status"], res["reason"], res["verified_facts"]) == (
        "stale",
        "local_pin_unavailable",
        0,
    )
