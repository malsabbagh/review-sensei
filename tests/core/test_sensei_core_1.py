"""Standalone admission through the public reader and normal CLI."""

import json
from copy import deepcopy
from hashlib import sha256

import pytest

from review_sensei import core_snapshot
from review_sensei.cli import main
from tests.support import synthetic_knowledge
from tests.support.synthetic_knowledge import (
    commit,
    encode,
    fact,
    git,
    init,
    pin,
    projection,
    wire_digest,
)


@pytest.fixture
def example(tmp_path):
    app = init(tmp_path / "app")
    peer = init(tmp_path / "peer")
    manifest, grant = projection(
        [
            commit(app, {"app/service.py": "def fetch():\n    return 'fresh'\n"}),
            commit(peer, {"peer/spec.py": "def contract():\n    return 'stable'\n"}),
        ],
        [
            fact(app, "app/service.py", "symbol", "fetch", end=2),
            fact(peer, "peer/spec.py", "rule", "ApprovedByProducer"),
        ],
        {"app": ["app/service.py"], "peer": ["peer/spec.py"]},
    )
    return manifest, grant, {"app": app, "peer": peer}


def test_fixture_git_init_disables_default_templates(tmp_path, monkeypatch):
    calls = []

    def record(root, *args):
        calls.append((root, args))

    monkeypatch.setattr(synthetic_knowledge, "git", record)
    root = init(tmp_path / "fixture")
    assert calls[0] == (root, ("init", "--template=", "-b", "main"))


def test_fixture_git_ignores_inherited_repository_and_index(tmp_path, monkeypatch):
    caller = init(tmp_path / "caller")
    original = commit(caller, {"caller.py": "def original(): pass\n"})
    index = caller / ".git" / "index"
    original_index = index.read_bytes()

    with monkeypatch.context() as git_overrides:
        git_overrides.setenv("GIT_DIR", str(caller / ".git"))
        git_overrides.setenv("GIT_WORK_TREE", str(caller))
        git_overrides.setenv("GIT_INDEX_FILE", str(index))
        fixture = init(tmp_path / "fixture")
        fixture_pin = commit(fixture, {"fixture.py": "def fixture(): pass\n"})

    assert pin(fixture) == fixture_pin
    assert git(fixture, "ls-files") == "fixture.py"
    assert pin(caller) == original
    assert index.read_bytes() == original_index


def test_fixture_fact_hashes_committed_blob_after_line_ending_normalization(tmp_path):
    root = init(tmp_path / "app")
    git(root, "config", "core.autocrlf", "true")
    path = "fixture.py"
    committed = b"def fixture():\n    return 'original'\n"
    worktree = committed.replace(b"\n", b"\r\n")
    repository = commit(root, {path: worktree.decode("utf-8")})
    assert (root / path).read_bytes() == worktree

    row = fact(root, path, "symbol", "fixture", end=2)
    assert row["evidence_digest"] == sha256(committed).hexdigest()
    (root / path).write_bytes(b"# Dirty working-tree override\n")
    assert fact(root, path, "symbol", "fixture", end=2) == row

    manifest, grant = projection([repository], [row], {"app": [path]})
    result = core_snapshot.verify_snapshot(
        encode(manifest), grant=grant, roots={"app": root}
    )
    assert result["status"] == "verified"


def test_reader_pins_immutable_contents_and_cli_is_read_only(example, tmp_path, capsys):
    manifest, grant, roots = example
    dirty_file = roots["app"] / "app/service.py"
    dirty_bytes = b"# Dirty local override\n"
    dirty_file.write_bytes(dirty_bytes)
    before = {key: git(path, "status", "--porcelain") for key, path in roots.items()}
    assert core_snapshot.verify_snapshot(
        encode(manifest), grant=grant, roots=roots
    ) == {
        "status": "verified",
        "reason": "source_pins_verified",
        "verified_facts": 2,
        "omissions": 0,
    }
    artifact, authority = tmp_path / "snapshot.json", tmp_path / "grant.json"
    artifact.write_bytes(encode(manifest))
    authority.write_bytes(encode(grant))
    flags = [
        "knowledge-snapshot",
        "preview",
        "--snapshot",
        str(artifact),
        "--grant",
        str(authority),
        "--repo",
        f"app={roots['app']}",
        "--repo",
        f"peer={roots['peer']}",
    ]
    assert main(flags) == 0
    out = capsys.readouterr()
    assert '"status": "verified"' in out.out
    assert "peer/spec.py" not in out.out and "ApprovedByProducer" not in out.out
    assert not out.err
    artifact.unlink()
    assert main(flags) == 2
    assert '"status": "invalid"' in capsys.readouterr().out
    assert before == {
        key: git(path, "status", "--porcelain") for key, path in roots.items()
    }
    assert dirty_file.read_bytes() == dirty_bytes


@pytest.mark.parametrize(
    "case, expected",
    [
        ("producer", "denied"),
        ("schema", "incompatible"),
        ("tree", "stale"),
        ("grant", "denied"),
        ("scope", "denied"),
        ("policy", "stale"),
        ("extractor", "incompatible"),
        ("kind", "incompatible"),
        ("unknown", "invalid"),
        ("fact_digest", "invalid"),
        ("snapshot_digest", "invalid"),
        ("grant_digest", "invalid"),
        ("oversized", "invalid"),
        ("invalid_encoding", "invalid"),
        ("duplicate", "invalid"),
        ("boolean", "invalid"),
        ("float", "invalid"),
        ("bom", "invalid"),
        ("redaction", "denied"),
    ],
)
def test_preflight_refuses_without_touching_repositories(
    example, monkeypatch, case, expected
):
    manifest, grant, roots = example
    manifest, grant = deepcopy(manifest), deepcopy(grant)
    replacements = {
        "producer": ("producer", "impostor"),
        "schema": ("schema", "sensei.knowledge/2"),
        "scope": ("scope_digest", "9" * 64),
        "policy": ("policy_digest", "4" * 64),
        "extractor": ("extractor", "python-ast.v9"),
        "unknown": ("required_edges", ["uncertified"]),
        "boolean": ("omissions", False),
        "float": ("omissions", 0.0),
        "redaction": ("redaction", "unknown"),
    }
    if case in replacements:
        key, val = replacements[case]
        manifest[key] = val
    elif case == "tree":
        manifest["repositories"][0]["tree"] = "0" * 40
    elif case == "grant":
        grant["paths"]["peer"] = []
    elif case == "kind":
        manifest["facts"][0]["kind"] = "unsupported_required"
    elif case == "fact_digest":
        manifest["facts"][0]["evidence_digest"] = "0" * 64
    if case in {"unknown", "boolean", "float", "fact_digest"}:
        manifest["digest"] = grant["snapshot_digest"] = wire_digest(
            manifest, omit="digest"
        )
    elif case == "snapshot_digest":
        manifest["digest"] = grant["snapshot_digest"] = "0" * 64
    elif case == "grant_digest":
        grant["snapshot_digest"] = "0" * 64

    raw = encode(manifest)
    if case == "oversized":
        raw = raw.ljust(core_snapshot.MAX_ARTIFACT_BYTES + 1)
        assert json.loads(raw) == manifest
    elif case == "duplicate":
        schema = encode({"schema": manifest["schema"]})
        raw = schema[:-1] + b"," + raw[1:]
        assert json.loads(raw) == manifest
    elif case == "invalid_encoding":
        raw = b"\xff"
    elif case == "bom":
        raw = b"\xef\xbb\xbf" + raw

    def unexpected(*args, **kwargs):
        pytest.fail("the rejected snapshot reached Git")

    monkeypatch.setattr(core_snapshot, "validate_roots", unexpected)
    result = core_snapshot.verify_snapshot(raw, grant=grant, roots=roots)
    assert result["status"] == expected
    expected_reasons = {
        "unknown": "manifest_fields",
        "boolean": "coverage",
        "float": "artifact_encoding",
        "fact_digest": "fact_digest",
        "snapshot_digest": "snapshot_digest",
        "grant_digest": "snapshot_digest",
        "oversized": "artifact_size",
        "duplicate": "artifact_encoding",
    }
    if case in expected_reasons:
        assert result["reason"] == expected_reasons[case]
    assert set(result) == {"status", "reason", "verified_facts", "omissions"}
    assert result["verified_facts"] == 0


@pytest.mark.parametrize(
    "case, expected",
    [
        ("incomplete", "incomplete"),
        ("tree", "stale"),
        ("wrong_blob", "stale"),
        ("evidence", "invalid"),
        ("span", "invalid"),
        ("missing_peer", "stale"),
    ],
)
def test_independent_git_verification(example, tmp_path, case, expected):
    manifest, grant, roots = example
    grant = deepcopy(grant)
    if case == "incomplete":
        manifest.update(coverage="incomplete", omissions=3)
    elif case == "tree":
        manifest["repositories"][0]["tree"] = "0" * 40
        grant["repositories"][0]["tree"] = "0" * 40
    elif case == "missing_peer":
        roots["peer"] = tmp_path / "missing"
    else:
        key, val = {
            "wrong_blob": ("blob", "1" * 40),
            "evidence": ("evidence_digest", "1" * 64),
            "span": ("end", 99),
        }[case]
        row = manifest["facts"][0]
        row[key] = val
        row["id"] = wire_digest(row, omit="id")
        manifest["facts"].sort(key=lambda item: item["id"])
    manifest["digest"] = grant["snapshot_digest"] = wire_digest(manifest, omit="digest")
    result = core_snapshot.verify_snapshot(encode(manifest), grant=grant, roots=roots)
    assert result["status"] == expected


def test_refuses_sensitive_and_symlink_paths(tmp_path):
    root = init(tmp_path / "app")
    commit(root, {"pkg/tool.py": "def tool(): pass\n", "pkg/key.pem": "synthetic\n"})
    link = "pkg/link.py"
    git(root, "config", "core.symlinks", "false")
    (root / link).write_bytes(b"tool.py")
    link_oid = git(root, "hash-object", "-w", "--no-filters", "--", link)
    git(root, "update-index", "--add", "--cacheinfo", f"120000,{link_oid},{link}")
    git(root, "commit", "-m", "Synthetic symlink")
    assert git(root, "ls-tree", "HEAD", "--", link) == f"120000 blob {link_oid}\t{link}"

    for path, reason in [
        ("pkg/key.pem", "restricted_path"),
        (link, "restricted_object"),
    ]:
        manifest, grant = projection(
            [pin(root)],
            [fact(root, path, "symbol", "tool")],
            {"app": [path]},
        )
        result = core_snapshot.verify_snapshot(
            encode(manifest), grant=grant, roots={"app": root}
        )
        assert result["status"] == "denied"
        assert result["reason"] == reason
        assert path not in encode(result).decode()


def test_cli_help_and_existing_cli_start_without_snapshot():
    with pytest.raises(SystemExit) as exit_info:
        main(["--help"])
    assert exit_info.value.code == 0
    assert main(["--version"]) == 0
