"""Verify that snapshot evidence reads stay within exact cited Git entries."""

from review_sensei import core_snapshot
from review_sensei.architecture_audit import git as audit_git
from tests.support.synthetic_knowledge import (
    commit,
    encode,
    fact,
    git,
    init,
    projection,
    wire_digest,
)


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
