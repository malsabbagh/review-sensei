"""Tests for portable candidate v2 (``sensei.candidate/2.0``) and diff correspondence (#683)."""

from __future__ import annotations

import copy
import difflib
import json
import subprocess
from io import StringIO
from pathlib import Path

import pytest

from review_sensei.diff import analyze_diff, analyze_materialized_file_diff
from review_sensei.diff_inventory import build_diff_inventory
from review_sensei.errors import ReviewInputError
from review_sensei.portable_v2 import (
    CANDIDATE_V2_SCHEMA,
    EXECUTION_BINDING_SCHEMA,
    SOURCE_SUBJECT_SCHEMA,
    VERIFICATION_CONTRACT_SCHEMA,
    PortableV2Error,
    build_candidate_v2,
    build_execution_binding,
    build_source_subject,
    build_verification_contract,
    bytes_sha256,
    canonical_json,
    canonical_sha256,
    compare_portable_v2_correspondence,
    compute_portable_identity_sha256,
    project_v1_candidate_digest,
    validate_candidate_v2,
    validate_execution_binding,
    validate_repository_id,
    validate_source_subject,
    verify_shared_portable_identity,
)
from review_sensei.primary_diff_planner import compute_hunk_id

_FIXTURE_V1_DIR = Path(__file__).parent / "fixtures" / "review-correspondence" / "v1"


def _git(repo: Path, *args: str) -> bytes:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        check=True,
        env={
            "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
            "GIT_AUTHOR_NAME": "Portable Test",
            "GIT_AUTHOR_EMAIL": "portable@example.invalid",
            "GIT_COMMITTER_NAME": "Portable Test",
            "GIT_COMMITTER_EMAIL": "portable@example.invalid",
            "GIT_AUTHOR_DATE": "2026-12-20T00:00:00+00:00",
            "GIT_COMMITTER_DATE": "2026-12-20T00:00:00+00:00",
        },
    )
    return proc.stdout


def _make_git_repo(tmp_path: Path) -> dict[str, object]:
    """Create a deterministic Git repo with add, modify (two edits), and delete."""
    repo = tmp_path / "mirror"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "keep.py").write_text(
        "\n".join([f"line_{i} = {i}" for i in range(1, 21)]) + "\n",
        encoding="utf-8",
    )
    (repo / "old.txt").write_text("obsolete\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD").decode("ascii").strip()

    updated_lines = [f"line_{i} = {i}" for i in range(1, 21)]
    updated_lines[1] = "line_2 = 200  # café \u2028"
    updated_lines[14] = "line_15 = 1500"
    (repo / "keep.py").write_text("\n".join(updated_lines) + "\n", encoding="utf-8")
    (repo / "dir with space").mkdir()
    (repo / "dir with space" / "new file.py").write_text("ok = True", encoding="utf-8")
    (repo / "old.txt").unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "head")
    head = _git(repo, "rev-parse", "HEAD").decode("ascii").strip()
    tree = _git(repo, "rev-parse", f"{head}^{{tree}}").decode("ascii").strip()
    merge_base = _git(repo, "merge-base", base, head).decode("ascii").strip()
    diff_bytes = _git(
        repo,
        "diff",
        "--binary",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        merge_base,
        head,
        "--",
    )
    return {
        "repo": repo,
        "base": base,
        "merge_base": merge_base,
        "head": head,
        "tree": tree,
        "diff": diff_bytes,
    }


def _reconstruct_hosted_diff(
    repo: Path,
    local_diff: bytes,
    *,
    reverse_order: bool = False,
) -> bytes:
    """Reconstruct a hosted blob diff independently using stdlib difflib."""
    analysis = analyze_diff(local_diff.decode("utf-8"))
    parts: list[str] = []
    records = list(analysis.file_records)
    if reverse_order:
        records.reverse()
    for rec in records:
        path = rec.canonical_path
        assert path is not None
        if rec.old_path is None:
            old_lines: list[str] = []
            fromfile = "/dev/null"
        else:
            old_text = _git(repo, "show", f"HEAD~1:{path}").decode("utf-8")
            old_lines = list(StringIO(old_text, newline="\n"))
            fromfile = f"a/{path}"
        if rec.new_path is None:
            new_lines: list[str] = []
            tofile = "/dev/null"
        else:
            new_text = _git(repo, "show", f"HEAD:{path}").decode("utf-8")
            new_lines = list(StringIO(new_text, newline="\n"))
            tofile = f"b/{path}"
        body = "".join(
            row if row.endswith("\n") else f"{row}\n\\ No newline at end of file\n"
            for row in difflib.unified_diff(
                old_lines, new_lines, fromfile=fromfile, tofile=tofile
            )
        )
        parts.append(f"diff --git a/{path} b/{path}\n{body}")
    return "".join(parts).encode("utf-8")


def _sample_contract(
    *,
    roles: list[str] | None = None,
    suite_id: str = "portable-v2-suite",
) -> dict[str, object]:
    return build_verification_contract(
        policy_sha256=bytes_sha256(b"policy-v2"),
        suite_id=suite_id,
        oracle_sha256=bytes_sha256(b"oracle-v2"),
        fixture_sha256=bytes_sha256(b"fixture-v2"),
        required_roles=roles
        if roles is not None
        else ["code", "manager", "qa", "review"],
    )


def _sample_binding(
    *,
    component: str = "review",
    execution_id: str = "exec-local-1",
    workspace: str = "workspace-alpha",
    environment: str = "env-linux-py311",
    tool_version: str = "review-sensei/0.9.5",
    generation_profile: str = "git-diff-binary-v1",
) -> dict[str, object]:
    return build_execution_binding(
        component=component,
        execution_id=execution_id,
        workspace_digest=bytes_sha256(workspace.encode("utf-8")),
        environment_sha256=bytes_sha256(environment.encode("utf-8")),
        tool_version=tool_version,
        generation_profile=generation_profile,
    )


def _sample_subject(
    git_info: dict[str, object],
    *,
    repository_id: str = "malsabbagh/review-sensei",
    diff_sha256: str | None = None,
) -> dict[str, object]:
    diff_bytes = git_info["diff"]
    assert isinstance(diff_bytes, bytes)
    return build_source_subject(
        repository_id=repository_id,
        base_commit=str(git_info["base"]),
        merge_base_commit=str(git_info["merge_base"]),
        commit=str(git_info["head"]),
        tree=str(git_info["tree"]),
        diff_sha256=bytes_sha256(diff_bytes) if diff_sha256 is None else diff_sha256,
        dirty=False,
    )


def _hosted_hunk_ids(hosted_diff: bytes) -> list[str]:
    analysis = analyze_diff(hosted_diff.decode("utf-8"))
    ids: list[str] = []
    for rec in analysis.file_records:
        assert rec.canonical_path is not None
        file_hunks = analyze_materialized_file_diff(rec.text).hunk_records
        ids.extend(compute_hunk_id(rec.canonical_path, h) for h in file_hunks)
    return ids


def test_canonical_json_and_envelope_schema_match_shared_contract(
    tmp_path: Path,
) -> None:
    git_info = _make_git_repo(tmp_path)
    subject = _sample_subject(git_info)
    contract = _sample_contract()
    binding = _sample_binding()
    envelope = build_candidate_v2(
        source_subject=subject,
        verification_contract=contract,
        execution_binding=binding,
    )

    assert set(envelope) == {
        "schema",
        "source_subject",
        "source_subject_sha256",
        "verification_contract",
        "verification_contract_sha256",
        "portable_identity_sha256",
        "execution_binding",
        "execution_binding_sha256",
        "v1_projection_sha256",
    }
    assert envelope["schema"] == CANDIDATE_V2_SCHEMA
    assert subject["schema"] == SOURCE_SUBJECT_SCHEMA
    assert contract["schema"] == VERIFICATION_CONTRACT_SCHEMA
    assert binding["schema"] == EXECUTION_BINDING_SCHEMA
    assert envelope["v1_projection_sha256"] is None

    expected_canonical = json.dumps(
        subject, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    assert canonical_json(subject) == expected_canonical
    assert envelope["source_subject_sha256"] == bytes_sha256(expected_canonical)
    assert envelope["verification_contract_sha256"] == canonical_sha256(contract)
    assert envelope["execution_binding_sha256"] == canonical_sha256(binding)
    assert envelope["portable_identity_sha256"] == compute_portable_identity_sha256(
        envelope["source_subject_sha256"],
        envelope["verification_contract_sha256"],
    )
    assert validate_candidate_v2(envelope) == envelope


@pytest.mark.parametrize(
    "repo_id",
    [
        "malsabbagh/review-sensei",
        "https://github.com/malsabbagh/review-sensei",
        "https://github.com/malsabbagh/review-sensei.git",
        "ssh://github.com/malsabbagh/review-sensei.git",
        "git@github.com:malsabbagh/review-sensei.git",
    ],
)
def test_valid_logical_repository_ids_accepted(repo_id: str) -> None:
    assert validate_repository_id(repo_id) == repo_id


@pytest.mark.parametrize(
    "bad_repo_id",
    [
        "",
        " ",
        "/fixture/example-demo",
        "/tmp/local-checkout",
        "./relative/repo",
        "../parent/repo",
        "~/repo",
        "C:\\work\\repo",
        "C:/work/repo",
        "file:///tmp/repo",
        "https://user:secret@github.com/org/repo",
        "https://github.com/org/repo?token=1",
        "https://github.com/org/../repo",
        "org/repo with space",
        "just-a-name",
        "org/repo\n",
    ],
)
def test_local_paths_and_invalid_repository_ids_rejected(bad_repo_id: str) -> None:
    with pytest.raises(PortableV2Error):
        validate_repository_id(bad_repo_id)


def test_two_workspaces_share_portable_identity_with_distinct_runtime_evidence(
    tmp_path: Path,
) -> None:
    git_info = _make_git_repo(tmp_path)
    subject = _sample_subject(git_info)
    contract = _sample_contract()
    env_a = build_candidate_v2(
        source_subject=subject,
        verification_contract=contract,
        execution_binding=_sample_binding(
            execution_id="exec-ws-a",
            workspace="ws-a",
            environment="macos-py314",
            tool_version="review-sensei/0.9.5",
            generation_profile="git-diff-binary-v1",
        ),
    )
    env_b = build_candidate_v2(
        source_subject=subject,
        verification_contract=contract,
        execution_binding=_sample_binding(
            execution_id="exec-ws-b",
            workspace="ws-b",
            environment="linux-py311",
            tool_version="review-sensei/0.9.5",
            generation_profile="v6-materialized-v1",
        ),
    )
    assert env_a["portable_identity_sha256"] == env_b["portable_identity_sha256"]
    assert env_a["execution_binding_sha256"] != env_b["execution_binding_sha256"]

    report = verify_shared_portable_identity(env_a, env_b)
    assert report["distinct_workspace"] is True
    assert report["distinct_execution"] is True
    assert report["delivery_authorized"] is False
    assert report["publication"] is None
    assert report["fabricated_passes"] == 0

    diff_bytes = git_info["diff"]
    assert isinstance(diff_bytes, bytes)
    corr = compare_portable_v2_correspondence(
        Path(git_info["repo"]),  # type: ignore[arg-type]
        local_candidate=env_a,
        hosted_candidate=env_b,
        local_diff=diff_bytes,
        hosted_diff=diff_bytes,
    )
    assert corr["status"] == "corresponds"
    assert corr["mapping"] == "identical"
    assert corr["portable_identity_equal"] is True
    assert corr["local"]["generation_profile"] == "git-diff-binary-v1"
    assert corr["hosted"]["generation_profile"] == "v6-materialized-v1"
    assert corr["local"]["workspace_digest"] != corr["hosted"]["workspace_digest"]
    assert corr["delivery_authorized"] is False
    assert corr["publication"] is None
    assert corr["fabricated_passes"] == 0


def test_reconstructed_hosted_diff_retains_both_digests_and_profiles(
    tmp_path: Path,
) -> None:
    git_info = _make_git_repo(tmp_path)
    repo = Path(git_info["repo"])  # type: ignore[arg-type]
    local_diff = git_info["diff"]
    assert isinstance(local_diff, bytes)
    hosted_diff = _reconstruct_hosted_diff(repo, local_diff, reverse_order=True)
    assert hosted_diff != local_diff

    local_inv = build_diff_inventory(local_diff.decode("utf-8"))
    hosted_ids = _hosted_hunk_ids(hosted_diff)

    contract = _sample_contract()
    local_env = build_candidate_v2(
        source_subject=_sample_subject(git_info),
        verification_contract=contract,
        execution_binding=_sample_binding(
            execution_id="local-cli-run",
            workspace="local-dev-ws",
            generation_profile="git-diff-binary-v1",
        ),
    )
    hosted_env = build_candidate_v2(
        source_subject=_sample_subject(
            git_info,
            diff_sha256=bytes_sha256(hosted_diff),
        ),
        verification_contract=contract,
        execution_binding=_sample_binding(
            execution_id="hosted-v6-run",
            workspace="hosted-runner-ws",
            generation_profile="v6-materialized-v1",
        ),
    )
    report = compare_portable_v2_correspondence(
        repo,
        local_candidate=local_env,
        hosted_candidate=hosted_env,
        local_diff=local_diff,
        hosted_diff=hosted_diff,
        local_covered_paths=local_inv["paths"],  # type: ignore[arg-type]
        local_covered_hunks=local_inv["hunks"],  # type: ignore[arg-type]
        hosted_covered_hunk_ids=hosted_ids,
    )
    assert report["status"] == "corresponds"
    assert report["mapping"] == "same-blob-edits"
    assert report["portable_identity_equal"] is False
    assert report["local"]["diff_sha256"] == bytes_sha256(local_diff)
    assert report["hosted"]["diff_sha256"] == bytes_sha256(hosted_diff)
    assert report["local"]["generation_profile"] == "git-diff-binary-v1"
    assert report["hosted"]["generation_profile"] == "v6-materialized-v1"
    assert report["changed_paths"] == [
        "dir with space/new file.py",
        "keep.py",
        "old.txt",
    ]
    assert report["delivery_authorized"] is False
    assert report["publication"] is None
    assert report["fabricated_passes"] == 0


def test_rejects_dirty_subject_bad_roles_tampered_digests_and_extra_keys(
    tmp_path: Path,
) -> None:
    git_info = _make_git_repo(tmp_path)
    subject = _sample_subject(git_info)
    contract = _sample_contract()
    binding = _sample_binding()
    envelope = build_candidate_v2(
        source_subject=subject,
        verification_contract=contract,
        execution_binding=binding,
    )

    dirty_subject = {**subject, "dirty": True}
    with pytest.raises(PortableV2Error, match="source-subject-dirty"):
        validate_source_subject(dirty_subject)
    with pytest.raises(PortableV2Error, match="source-subject-dirty"):
        validate_source_subject({**subject, "dirty": 0})
    with pytest.raises(PortableV2Error, match="source-subject-keys"):
        validate_source_subject({**subject, "workspace_path": "/tmp/ws"})

    with pytest.raises(PortableV2Error, match="verification-contract-roles"):
        build_verification_contract(
            policy_sha256=bytes_sha256(b"p"),
            suite_id="s",
            oracle_sha256=bytes_sha256(b"o"),
            fixture_sha256=bytes_sha256(b"f"),
            required_roles=["review", "code"],
        )
    with pytest.raises(PortableV2Error, match="verification-contract-roles"):
        build_verification_contract(
            policy_sha256=bytes_sha256(b"p"),
            suite_id="s",
            oracle_sha256=bytes_sha256(b"o"),
            fixture_sha256=bytes_sha256(b"f"),
            required_roles=["review", "review"],
        )
    with pytest.raises(PortableV2Error, match="verification-contract-roles"):
        build_verification_contract(
            policy_sha256=bytes_sha256(b"p"),
            suite_id="s",
            oracle_sha256=bytes_sha256(b"o"),
            fixture_sha256=bytes_sha256(b"f"),
            required_roles=[],
        )
    with pytest.raises(PortableV2Error, match="execution-binding-component"):
        build_execution_binding(
            component="unknown",
            execution_id="e1",
            workspace_digest=bytes_sha256(b"w"),
            environment_sha256=bytes_sha256(b"env"),
            tool_version="0.9.5",
            generation_profile="git-diff-binary-v1",
        )
    with pytest.raises(PortableV2Error, match="execution-binding-keys"):
        validate_execution_binding({**binding, "extra": "nope"})

    tampered = copy.deepcopy(envelope)
    tampered["portable_identity_sha256"] = "0" * 64
    with pytest.raises(PortableV2Error, match="candidate-v2-portable-digest"):
        validate_candidate_v2(tampered)

    tampered_source = copy.deepcopy(envelope)
    tampered_source["source_subject_sha256"] = "0" * 64
    with pytest.raises(PortableV2Error, match="candidate-v2-source-digest"):
        validate_candidate_v2(tampered_source)

    tampered_contract = copy.deepcopy(envelope)
    tampered_contract["verification_contract_sha256"] = "0" * 64
    with pytest.raises(PortableV2Error, match="candidate-v2-contract-digest"):
        validate_candidate_v2(tampered_contract)

    tampered_exec = copy.deepcopy(envelope)
    tampered_exec["execution_binding_sha256"] = "0" * 64
    with pytest.raises(PortableV2Error, match="candidate-v2-execution-digest"):
        validate_candidate_v2(tampered_exec)

    with pytest.raises(PortableV2Error, match="candidate-v2-v1-projection"):
        build_candidate_v2(
            source_subject=subject,
            verification_contract=contract,
            execution_binding=binding,
            v1_projection_sha256="not-a-digest",
        )


def test_rejects_missing_extra_ambiguous_changes_subjects_and_coverage(
    tmp_path: Path,
) -> None:
    git_info = _make_git_repo(tmp_path)
    repo = Path(git_info["repo"])  # type: ignore[arg-type]
    local_diff = git_info["diff"]
    assert isinstance(local_diff, bytes)
    contract = _sample_contract()
    local_env = build_candidate_v2(
        source_subject=_sample_subject(git_info),
        verification_contract=contract,
        execution_binding=_sample_binding(execution_id="local-1"),
    )
    hosted_env = build_candidate_v2(
        source_subject=_sample_subject(git_info),
        verification_contract=contract,
        execution_binding=_sample_binding(
            execution_id="hosted-1",
            workspace="hosted-ws",
            generation_profile="v6-materialized-v1",
        ),
    )

    # Missing file change in hosted diff.
    records = analyze_diff(local_diff.decode("utf-8")).file_records
    missing_file_hosted = "".join(r.text for r in records[:-1]).encode("utf-8")
    with pytest.raises(PortableV2Error, match="changed-path-mismatch"):
        compare_portable_v2_correspondence(
            repo,
            local_candidate=local_env,
            hosted_candidate=build_candidate_v2(
                source_subject=_sample_subject(
                    git_info, diff_sha256=bytes_sha256(missing_file_hosted)
                ),
                verification_contract=contract,
                execution_binding=_sample_binding(execution_id="hosted-missing"),
            ),
            local_diff=local_diff,
            hosted_diff=missing_file_hosted,
        )

    # Extra file change in hosted diff.
    extra_file = (
        "diff --git a/extra.py b/extra.py\n"
        "new file mode 100644\n"
        "index 0000000..1111111\n"
        "--- /dev/null\n"
        "+++ b/extra.py\n"
        "@@ -0,0 +1 @@\n"
        "+x = 1\n"
    ).encode("utf-8")
    extra_hosted = local_diff + extra_file
    with pytest.raises(PortableV2Error, match="changed-path-mismatch"):
        compare_portable_v2_correspondence(
            repo,
            local_candidate=local_env,
            hosted_candidate=build_candidate_v2(
                source_subject=_sample_subject(
                    git_info, diff_sha256=bytes_sha256(extra_hosted)
                ),
                verification_contract=contract,
                execution_binding=_sample_binding(execution_id="hosted-extra"),
            ),
            local_diff=local_diff,
            hosted_diff=extra_hosted,
        )

    # Mismatched hosted diff digest (claims local digest while hosted bytes differ).
    reconstructed_hosted = _reconstruct_hosted_diff(repo, local_diff)
    assert reconstructed_hosted != local_diff
    with pytest.raises(PortableV2Error, match="hosted-diff-digest-mismatch"):
        compare_portable_v2_correspondence(
            repo,
            local_candidate=local_env,
            hosted_candidate=hosted_env,
            local_diff=local_diff,
            hosted_diff=reconstructed_hosted,
        )

    # Ambiguous / tampered edit content in hosted diff (even with matching digest).
    tampered_hosted = local_diff.replace(b"line_15 = 1500", b"line_15 = 9999")
    with pytest.raises(PortableV2Error, match="blob-mismatch"):
        compare_portable_v2_correspondence(
            repo,
            local_candidate=local_env,
            hosted_candidate=build_candidate_v2(
                source_subject=_sample_subject(
                    git_info, diff_sha256=bytes_sha256(tampered_hosted)
                ),
                verification_contract=contract,
                execution_binding=_sample_binding(execution_id="hosted-tampered"),
            ),
            local_diff=local_diff,
            hosted_diff=tampered_hosted,
        )

    # Different repository_id.
    diff_repo_env = build_candidate_v2(
        source_subject=_sample_subject(git_info, repository_id="other-org/other-repo"),
        verification_contract=contract,
        execution_binding=_sample_binding(execution_id="hosted-other-repo"),
    )
    with pytest.raises(PortableV2Error, match="subject-mismatch-repository_id"):
        compare_portable_v2_correspondence(
            repo,
            local_candidate=local_env,
            hosted_candidate=diff_repo_env,
            local_diff=local_diff,
            hosted_diff=local_diff,
        )

    # Different verification contract.
    diff_contract_env = build_candidate_v2(
        source_subject=_sample_subject(git_info),
        verification_contract=_sample_contract(suite_id="other-suite"),
        execution_binding=_sample_binding(execution_id="hosted-other-contract"),
    )
    with pytest.raises(PortableV2Error, match="verification-contract-mismatch"):
        compare_portable_v2_correspondence(
            repo,
            local_candidate=local_env,
            hosted_candidate=diff_contract_env,
            local_diff=local_diff,
            hosted_diff=local_diff,
        )

    # Non-review component rejected.
    qa_env = build_candidate_v2(
        source_subject=_sample_subject(git_info),
        verification_contract=contract,
        execution_binding=_sample_binding(component="qa", execution_id="qa-1"),
    )
    with pytest.raises(PortableV2Error, match="hosted-component-not-review"):
        compare_portable_v2_correspondence(
            repo,
            local_candidate=local_env,
            hosted_candidate=qa_env,
            local_diff=local_diff,
            hosted_diff=local_diff,
        )

    # Mismatched local coverage.
    local_inv = build_diff_inventory(local_diff.decode("utf-8"))
    with pytest.raises(PortableV2Error, match="local-coverage-mismatch"):
        compare_portable_v2_correspondence(
            repo,
            local_candidate=local_env,
            hosted_candidate=hosted_env,
            local_diff=local_diff,
            hosted_diff=local_diff,
            local_covered_paths=local_inv["paths"][:-1],  # type: ignore[index]
        )
    with pytest.raises(PortableV2Error, match="local-coverage-hunks"):
        compare_portable_v2_correspondence(
            repo,
            local_candidate=local_env,
            hosted_candidate=hosted_env,
            local_diff=local_diff,
            hosted_diff=local_diff,
            local_covered_paths=local_inv["paths"],  # type: ignore[arg-type]
            local_covered_hunks=1,
        )

    # Mismatched hosted coverage hunk IDs.
    hosted_ids = _hosted_hunk_ids(local_diff)
    with pytest.raises(PortableV2Error, match="hosted-coverage-mismatch"):
        compare_portable_v2_correspondence(
            repo,
            local_candidate=local_env,
            hosted_candidate=hosted_env,
            local_diff=local_diff,
            hosted_diff=local_diff,
            hosted_covered_hunk_ids=hosted_ids[:-1],
        )
    with pytest.raises(PortableV2Error, match="hosted-coverage-mismatch"):
        compare_portable_v2_correspondence(
            repo,
            local_candidate=local_env,
            hosted_candidate=hosted_env,
            local_diff=local_diff,
            hosted_diff=local_diff,
            hosted_covered_hunk_ids=[*hosted_ids, hosted_ids[0]],
        )


def test_archived_v1_candidate_still_projects_and_verifies_unmodified(
    tmp_path: Path,
) -> None:
    raw_v1 = (_FIXTURE_V1_DIR / "candidate.json").read_bytes()
    v1_doc = json.loads(raw_v1.decode("utf-8"))
    v1_before = copy.deepcopy(v1_doc)

    # Archived v1 record projects cleanly into v2 without altering its bytes or fields.
    projection_sha = project_v1_candidate_digest(v1_doc)
    assert v1_doc == v1_before
    assert projection_sha == canonical_sha256(v1_before)

    # Archived v1 diff inventory still matches its frozen inventory.json unmodified.
    v1_patch = (_FIXTURE_V1_DIR / "candidate.patch").read_text(encoding="utf-8")
    v1_inventory = json.loads(
        (_FIXTURE_V1_DIR / "inventory.json").read_text(encoding="utf-8")
    )
    assert build_diff_inventory(v1_patch) == v1_inventory
    assert v1_doc["diff_sha256"] == bytes_sha256(v1_patch.encode("utf-8"))

    git_info = _make_git_repo(tmp_path)
    envelope = build_candidate_v2(
        source_subject=_sample_subject(git_info),
        verification_contract=_sample_contract(),
        execution_binding=_sample_binding(),
        v1_projection_sha256=projection_sha,
    )
    assert envelope["v1_projection_sha256"] == projection_sha

    with pytest.raises(PortableV2Error, match="invalid-v1-projection"):
        project_v1_candidate_digest({**v1_doc, "dirty": True})
    with pytest.raises(PortableV2Error, match="invalid-v1-projection"):
        project_v1_candidate_digest({**v1_doc, "schema": "sensei.candidate/2.0"})


def test_rejects_bad_git_state_and_unsupported_diffs(tmp_path: Path) -> None:
    git_info = _make_git_repo(tmp_path)
    repo = Path(git_info["repo"])  # type: ignore[arg-type]
    local_diff = git_info["diff"]
    assert isinstance(local_diff, bytes)
    contract = _sample_contract()
    local_env = build_candidate_v2(
        source_subject=_sample_subject(git_info),
        verification_contract=contract,
        execution_binding=_sample_binding(execution_id="local-1"),
    )

    # Wrong tree SHA in subject.
    bad_tree_subject = {**local_env["source_subject"], "tree": "f" * 40}
    bad_tree_env = build_candidate_v2(
        source_subject=bad_tree_subject,
        verification_contract=contract,
        execution_binding=_sample_binding(execution_id="local-bad-tree"),
    )
    with pytest.raises(PortableV2Error, match="git-tree-mismatch"):
        compare_portable_v2_correspondence(
            repo,
            local_candidate=bad_tree_env,
            hosted_candidate=bad_tree_env,
            local_diff=local_diff,
            hosted_diff=local_diff,
        )

    # Local diff digest mismatch against source_subject.
    wrong_diff = local_diff + b"\n"
    with pytest.raises(PortableV2Error, match="local-diff-digest-mismatch"):
        compare_portable_v2_correspondence(
            repo,
            local_candidate=local_env,
            hosted_candidate=local_env,
            local_diff=wrong_diff,
            hosted_diff=local_diff,
        )

    # Hosted diff digest mismatch (neither local nor hosted bytes match).
    hosted_bad_digest = build_candidate_v2(
        source_subject=_sample_subject(git_info, diff_sha256="a" * 64),
        verification_contract=contract,
        execution_binding=_sample_binding(execution_id="hosted-bad-digest"),
    )
    with pytest.raises(PortableV2Error, match="hosted-diff-digest-mismatch"):
        compare_portable_v2_correspondence(
            repo,
            local_candidate=local_env,
            hosted_candidate=hosted_bad_digest,
            local_diff=local_diff,
            hosted_diff=local_diff,
        )

    # Missing repo directory.
    with pytest.raises(PortableV2Error, match="git-repository-missing"):
        compare_portable_v2_correspondence(
            tmp_path / "does-not-exist",
            local_candidate=local_env,
            hosted_candidate=local_env,
            local_diff=local_diff,
            hosted_diff=local_diff,
        )

    # Binary diff rejected.
    binary_diff = (
        b"diff --git a/bin.dat b/bin.dat\n"
        b"new file mode 100644\n"
        b"index 0000000..1111111\n"
        b"Binary files /dev/null and b/bin.dat differ\n"
    )
    binary_env = build_candidate_v2(
        source_subject=_sample_subject(git_info, diff_sha256=bytes_sha256(binary_diff)),
        verification_contract=contract,
        execution_binding=_sample_binding(execution_id="local-bin"),
    )
    with pytest.raises(PortableV2Error, match="unsupported-diff"):
        compare_portable_v2_correspondence(
            repo,
            local_candidate=binary_env,
            hosted_candidate=binary_env,
            local_diff=binary_diff,
            hosted_diff=binary_diff,
        )


def test_trailing_newline_transitions_correspond(tmp_path: Path) -> None:
    repo = tmp_path / "nl-repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "add_nl.txt").write_text("alpha\nbeta", encoding="utf-8")
    (repo / "drop_nl.txt").write_text("gamma\ndelta\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD").decode("ascii").strip()

    (repo / "add_nl.txt").write_text("alpha\nbeta\n", encoding="utf-8")
    (repo / "drop_nl.txt").write_text("gamma\ndelta", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "head")
    head = _git(repo, "rev-parse", "HEAD").decode("ascii").strip()
    tree = _git(repo, "rev-parse", f"{head}^{{tree}}").decode("ascii").strip()
    diff_bytes = _git(
        repo,
        "diff",
        "--binary",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        base,
        head,
        "--",
    )
    hosted_diff = _reconstruct_hosted_diff(repo, diff_bytes)
    git_info = {
        "repo": repo,
        "base": base,
        "merge_base": base,
        "head": head,
        "tree": tree,
        "diff": diff_bytes,
    }
    contract = _sample_contract()
    local_env = build_candidate_v2(
        source_subject=_sample_subject(git_info),
        verification_contract=contract,
        execution_binding=_sample_binding(execution_id="nl-local"),
    )
    hosted_env = build_candidate_v2(
        source_subject=_sample_subject(git_info, diff_sha256=bytes_sha256(hosted_diff)),
        verification_contract=contract,
        execution_binding=_sample_binding(
            execution_id="nl-hosted",
            workspace="hosted-nl",
            generation_profile="v6-materialized-v1",
        ),
    )
    report = compare_portable_v2_correspondence(
        repo,
        local_candidate=local_env,
        hosted_candidate=hosted_env,
        local_diff=diff_bytes,
        hosted_diff=hosted_diff,
    )
    assert report["status"] == "corresponds"
    assert report["changed_paths"] == ["add_nl.txt", "drop_nl.txt"]


def test_rejects_more_than_32_changed_files(tmp_path: Path) -> None:
    many_repo = tmp_path / "many"
    many_repo.mkdir()
    _git(many_repo, "init", "-b", "main")
    (many_repo / "seed.txt").write_text("seed\n", encoding="utf-8")
    _git(many_repo, "add", ".")
    _git(many_repo, "commit", "-m", "base")
    base = _git(many_repo, "rev-parse", "HEAD").decode("ascii").strip()
    for i in range(33):
        (many_repo / f"f{i:02d}.txt").write_text(f"{i}\n", encoding="utf-8")
    _git(many_repo, "add", ".")
    _git(many_repo, "commit", "-m", "head")
    head = _git(many_repo, "rev-parse", "HEAD").decode("ascii").strip()
    tree = _git(many_repo, "rev-parse", f"{head}^{{tree}}").decode("ascii").strip()
    many_diff = _git(
        many_repo, "diff", "--no-ext-diff", "--no-textconv", "--no-renames", base, head
    )
    many_info = {
        "repo": many_repo,
        "base": base,
        "merge_base": base,
        "head": head,
        "tree": tree,
        "diff": many_diff,
    }
    many_env = build_candidate_v2(
        source_subject=_sample_subject(many_info),
        verification_contract=_sample_contract(),
        execution_binding=_sample_binding(execution_id="many-1"),
    )
    with pytest.raises(PortableV2Error, match="git-change-limit"):
        compare_portable_v2_correspondence(
            many_repo,
            local_candidate=many_env,
            hosted_candidate=many_env,
            local_diff=many_diff,
            hosted_diff=many_diff,
        )


def test_rejects_blob_exceeding_1mib(tmp_path: Path) -> None:
    big_repo = tmp_path / "big"
    big_repo.mkdir()
    _git(big_repo, "init", "-b", "main")
    (big_repo / "big.txt").write_text("a\n", encoding="utf-8")
    _git(big_repo, "add", ".")
    _git(big_repo, "commit", "-m", "base")
    b_base = _git(big_repo, "rev-parse", "HEAD").decode("ascii").strip()
    (big_repo / "big.txt").write_text("x" * ((1 << 20) + 10) + "\n", encoding="utf-8")
    _git(big_repo, "add", ".")
    _git(big_repo, "commit", "-m", "head")
    b_head = _git(big_repo, "rev-parse", "HEAD").decode("ascii").strip()
    b_tree = _git(big_repo, "rev-parse", f"{b_head}^{{tree}}").decode("ascii").strip()
    big_diff = (
        "diff --git a/big.txt b/big.txt\n"
        "index 7898192..1111111 100644\n"
        "--- a/big.txt\n"
        "+++ b/big.txt\n"
        "@@ -1 +1 @@\n"
        "-a\n"
        "+x\n"
    ).encode("utf-8")
    big_info = {
        "repo": big_repo,
        "base": b_base,
        "merge_base": b_base,
        "head": b_head,
        "tree": b_tree,
        "diff": big_diff,
    }
    big_env = build_candidate_v2(
        source_subject=_sample_subject(big_info),
        verification_contract=_sample_contract(),
        execution_binding=_sample_binding(execution_id="big-1"),
    )
    with pytest.raises(PortableV2Error, match="git-blob-limit"):
        compare_portable_v2_correspondence(
            big_repo,
            local_candidate=big_env,
            hosted_candidate=big_env,
            local_diff=big_diff,
            hosted_diff=big_diff,
        )


def test_rejects_mode_change_cross_platform(tmp_path: Path) -> None:
    mode_repo = tmp_path / "mode"
    mode_repo.mkdir()
    _git(mode_repo, "init", "-b", "main")
    target = mode_repo / "script.sh"
    target.write_text("#!/bin/sh\necho one\n", encoding="utf-8")
    _git(mode_repo, "add", ".")
    _git(mode_repo, "commit", "-m", "base")
    m_base = _git(mode_repo, "rev-parse", "HEAD").decode("ascii").strip()
    target.write_text("#!/bin/sh\necho two\n", encoding="utf-8")
    _git(mode_repo, "add", "script.sh")
    # Use git update-index so executable mode bit is recorded on Windows too.
    _git(mode_repo, "update-index", "--chmod=+x", "script.sh")
    _git(mode_repo, "commit", "-m", "head")
    m_head = _git(mode_repo, "rev-parse", "HEAD").decode("ascii").strip()
    m_tree = _git(mode_repo, "rev-parse", f"{m_head}^{{tree}}").decode("ascii").strip()
    mode_diff = _git(
        mode_repo,
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        m_base,
        m_head,
    )
    assert b"old mode 100644" in mode_diff and b"new mode 100755" in mode_diff
    mode_info = {
        "repo": mode_repo,
        "base": m_base,
        "merge_base": m_base,
        "head": m_head,
        "tree": m_tree,
        "diff": mode_diff,
    }
    mode_env = build_candidate_v2(
        source_subject=_sample_subject(mode_info),
        verification_contract=_sample_contract(),
        execution_binding=_sample_binding(execution_id="mode-1"),
    )
    with pytest.raises(ReviewInputError, match="mode changes"):
        compare_portable_v2_correspondence(
            mode_repo,
            local_candidate=mode_env,
            hosted_candidate=mode_env,
            local_diff=mode_diff,
            hosted_diff=mode_diff,
        )
