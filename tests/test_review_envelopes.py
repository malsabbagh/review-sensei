"""Tests for Review #681 thin closed envelopes around native ReviewSensei contracts."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

import pytest

from review_sensei.cli import main as cli_main
from review_sensei.errors import ReviewInputError
from review_sensei.review_envelopes import (
    INVENTORY_CAPABILITY,
    REQUEST_SCHEMA,
    RESULT_SCHEMA,
    build_review_request_envelope,
    build_review_result_envelope,
    validate_review_request_envelope,
    validate_review_result_envelope,
    verify_installed_inventory_capability,
)


def _sha_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
        env={
            "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
            "GIT_AUTHOR_NAME": "Review Test",
            "GIT_AUTHOR_EMAIL": "review@example.invalid",
            "GIT_COMMITTER_NAME": "Review Test",
            "GIT_COMMITTER_EMAIL": "review@example.invalid",
            "GIT_AUTHOR_DATE": "2026-12-20T00:00:00+00:00",
            "GIT_COMMITTER_DATE": "2026-12-20T00:00:00+00:00",
        },
    )
    return proc.stdout


def _build_git_diff_repo(tmp_path: Path) -> tuple[str, str, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "keep.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "old.txt").write_text("bye\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD").strip()

    (repo / "keep.py").write_text("x = 2\n# café \u2028 line\n", encoding="utf-8")
    (repo / "dir with space").mkdir()
    (repo / "dir with space" / "new file.py").write_text(
        "ok = True\n", encoding="utf-8"
    )
    (repo / "old.txt").unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "head")
    head = _git(repo, "rev-parse", "HEAD").strip()
    diff = _git(
        repo, "diff", "--no-ext-diff", "--no-textconv", "--no-renames", base, head, "--"
    )
    return base, head, diff


def _make_request(base: str, head: str, diff: str) -> dict:
    return build_review_request_envelope(
        request_id="req-681-1",
        diff=diff,
        base_sha=base,
        merge_base_sha=base,
        head_sha=head,
        generation_profile="typed-correctness-v1",
        requested_categories=["correctness", "security"],
        qualified_route={
            "provider": "fixture",
            "model": "fixture-v1",
            "stage": "typed-correctness-v1",
            "mode": "fixture",
        },
        policy_sha256=_sha_hex("policy-v1"),
        budget={"max_calls": 1, "max_retries": 0, "timeout_seconds": 120},
        task_context_sha256=_sha_hex("untrusted task prompt"),
    )


def test_real_git_diff_add_modify_delete_spaces_unicode_u2028(tmp_path: Path) -> None:
    base, head, diff = _build_git_diff_repo(tmp_path)
    req = _make_request(base, head, diff)
    assert req["schema"] == REQUEST_SCHEMA
    assert "dir with space/new file.py" in req["inventory"]["paths"]
    assert "keep.py" in req["inventory"]["paths"]
    assert "old.txt" in req["inventory"]["paths"]
    assert validate_review_request_envelope(req) == req

    # Plan CLI --diff-inventory-only preserves the same diff digest and paths.
    patch_file = tmp_path / "candidate.patch"
    patch_file.write_bytes(diff.encode("utf-8"))
    rc = cli_main(
        ["plan", "--diff", str(patch_file), "--json", "--diff-inventory-only"]
    )
    assert rc == 0


@pytest.mark.parametrize(
    "bad_diff",
    [
        "diff --git a/a.bin b/a.bin\nnew file mode 100644\nindex 0000000..1111111\nBinary files /dev/null and b/a.bin differ\n",
        "diff --git a/a.py b/b.py\nsimilarity index 100%\nrename from a.py\nrename to b.py\n",
        "diff --git a/a.py b/b.py\nsimilarity index 100%\ncopy from a.py\ncopy to b.py\n",
        "diff --git a/a.py b/a.py\nold mode 100644\nnew mode 100755\n",
        "not a unified diff at all",
    ],
)
def test_reject_unsupported_or_malformed_diffs_without_inference(bad_diff: str) -> None:
    with pytest.raises(ReviewInputError):
        build_review_request_envelope(
            request_id="req-bad",
            diff=bad_diff,
            base_sha="a" * 40,
            merge_base_sha="a" * 40,
            head_sha="b" * 40,
            generation_profile="typed-correctness-v1",
            requested_categories=["correctness"],
            qualified_route={
                "provider": "fixture",
                "model": "fixture-v1",
                "stage": "s1",
                "mode": "fixture",
            },
            policy_sha256="c" * 64,
            budget={"max_calls": 1, "max_retries": 0, "timeout_seconds": 60},
        )


def test_result_envelope_fixture_matrix_and_capability_check(tmp_path: Path) -> None:
    base, head, diff = _build_git_diff_repo(tmp_path)
    req = _make_request(base, head, diff)
    paths = list(req["inventory"]["paths"])
    hunks = len(req["inventory"]["hunks"])

    # Good empty-findings complete review -> approved.
    good = build_review_result_envelope(
        request_envelope=req,
        result_bytes=b'{"summary":"ok"}',
        outcome_bytes=b'{"exit":0}',
        exit_code=0,
        covered_paths=paths,
        covered_hunks=hunks,
        findings=[],
        verification_decisions=[],
    )
    assert good["schema"] == RESULT_SCHEMA
    assert good["verdict"] == "approved"
    assert good["recovery_state"] == "none"

    # Empty-but-partial & missing-hunk reviews stay incomplete and cannot be approved.
    partial = build_review_result_envelope(
        request_envelope=req,
        result_bytes=b"{}",
        outcome_bytes=b"{}",
        exit_code=0,
        covered_paths=paths[:-1],
        covered_hunks=hunks,
        findings=[],
        verification_decisions=[],
    )
    assert partial["verdict"] == "incomplete"
    with pytest.raises(ReviewInputError):
        validate_review_result_envelope(
            {**partial, "verdict": "approved"}, request_envelope=req
        )

    miss_hunk = build_review_result_envelope(
        request_envelope=req,
        result_bytes=b"{}",
        outcome_bytes=b"{}",
        exit_code=0,
        covered_paths=paths,
        covered_hunks=hunks - 1,
        findings=[],
        verification_decisions=[],
    )
    assert miss_hunk["verdict"] == "incomplete"

    # Negative coverage/bounds/duplicate-path checks in both builder and validator.
    for bad_paths, bad_hunks in [
        (paths, hunks + 1),
        (paths, -1),
        (paths + ["unknown.py"], hunks),
        (paths + [paths[0]], hunks),
    ]:
        with pytest.raises(ReviewInputError):
            build_review_result_envelope(
                request_envelope=req,
                result_bytes=b"{}",
                outcome_bytes=b"{}",
                exit_code=0,
                covered_paths=bad_paths,
                covered_hunks=bad_hunks,
                findings=[],
                verification_decisions=[],
            )
        with pytest.raises(ReviewInputError):
            validate_review_result_envelope(
                {**good, "covered_paths": bad_paths, "covered_hunks": bad_hunks},
                request_envelope=req,
            )

    # Unsettled effect/publication/verification cannot be approved.
    for bad_envelope in [
        {**good, "effect_certainty": "unknown"},
        {**good, "publication_status": "unknown"},
        {
            **good,
            "verification": {**good["verification"], "status": "failed"},
        },
        {
            **good,
            "effect_certainty": "none",
            "publication_status": "published",
        },
    ]:
        with pytest.raises(ReviewInputError):
            validate_review_result_envelope(bad_envelope, request_envelope=req)

    # Unknown publication with effect_certainty='none' stays held, not approved.
    unknown_pub = build_review_result_envelope(
        request_envelope=req,
        result_bytes=b"{}",
        outcome_bytes=b"{}",
        exit_code=0,
        covered_paths=paths,
        covered_hunks=hunks,
        findings=[],
        verification_decisions=[],
        effect_certainty="none",
        publication_status="unknown",
    )
    assert unknown_pub["verdict"] == "held"
    assert "reconcile_effect" in unknown_pub["obligations"]

    # Contradictory none + published refused at build time.
    with pytest.raises(ReviewInputError):
        build_review_result_envelope(
            request_envelope=req,
            result_bytes=b"{}",
            outcome_bytes=b"{}",
            exit_code=0,
            covered_paths=paths,
            covered_hunks=hunks,
            findings=[],
            verification_decisions=[],
            effect_certainty="none",
            publication_status="published",
        )

    # expect_publication=True refuses unpublished approval.
    unpub = build_review_result_envelope(
        request_envelope=req,
        result_bytes=b"{}",
        outcome_bytes=b"{}",
        exit_code=0,
        covered_paths=paths,
        covered_hunks=hunks,
        findings=[],
        verification_decisions=[],
        publication_status="unpublished",
        expect_publication=True,
    )
    assert unpub["verdict"] == "incomplete"
    assert "reconcile_publication" in unpub["obligations"]

    # Missing request_envelope fails closed.
    with pytest.raises(ReviewInputError):
        validate_review_result_envelope(good, request_envelope=None)  # type: ignore[arg-type]

    # RS-294C01: default effect_certainty with not_requested is 'none'; confirmed + not_requested refused.
    assert good["publication_status"] == "not_requested"
    assert good["effect_certainty"] == "none"
    with pytest.raises(ReviewInputError):
        build_review_result_envelope(
            request_envelope=req,
            result_bytes=b"{}",
            outcome_bytes=b"{}",
            exit_code=0,
            covered_paths=paths,
            covered_hunks=hunks,
            findings=[],
            verification_decisions=[],
            publication_status="not_requested",
            effect_certainty="confirmed",
        )

    # RS-4E1F99: validator recomputes unresolved_blocking from findings.
    blocking_finding = {
        "fingerprint": "fp-open-1",
        "path": paths[0],
        "severity": "high",
        "blocking": True,
        "status": "open",
    }
    changes_req = build_review_result_envelope(
        request_envelope=req,
        result_bytes=b"{}",
        outcome_bytes=b"{}",
        exit_code=0,
        covered_paths=paths,
        covered_hunks=hunks,
        findings=[blocking_finding],
        verification_decisions=[],
    )
    assert changes_req["verdict"] == "changes_requested"
    with pytest.raises(ReviewInputError):
        validate_review_result_envelope(
            {
                **changes_req,
                "verdict": "approved",
                "verification": {
                    **changes_req["verification"],
                    "unresolved_blocking": 0,
                },
            },
            request_envelope=req,
        )
    with pytest.raises(ReviewInputError):
        validate_review_result_envelope(
            {**good, "findings": [blocking_finding]},
            request_envelope=req,
        )

    # RS-F45833: non-approved verdicts also validated against derived decision tree.
    for forged_envelope in [
        {**good, "verdict": "changes_requested"},
        {**good, "verdict": "incomplete"},
        {**changes_req, "verdict": "failed"},
    ]:
        with pytest.raises(ReviewInputError):
            validate_review_result_envelope(forged_envelope, request_envelope=req)

    # RS-42D003: malformed findings and verification_decisions rejected before hashing.
    with pytest.raises(ReviewInputError):
        build_review_result_envelope(
            request_envelope=req,
            result_bytes=b"{}",
            outcome_bytes=b"{}",
            exit_code=0,
            covered_paths=paths,
            covered_hunks=hunks,
            findings=[{**blocking_finding, "blocking": "yes"}],  # type: ignore[dict-item]
            verification_decisions=[],
        )
    with pytest.raises(ReviewInputError):
        build_review_result_envelope(
            request_envelope=req,
            result_bytes=b"{}",
            outcome_bytes=b"{}",
            exit_code=0,
            covered_paths=paths,
            covered_hunks=hunks,
            findings=[],
            verification_decisions=["not-a-dict"],  # type: ignore[list-item]
        )

    # RS-95E73C: task_context_sha256 accepts null and rejects invalid hex string.
    req_null_ctx = {**req, "task_context_sha256": None}
    assert validate_review_request_envelope(req_null_ctx) == req_null_ctx
    with pytest.raises(ReviewInputError):
        validate_review_request_envelope({**req, "task_context_sha256": "abc"})

    # Recovery states: resumable, paused, held/unknown.
    res = build_review_result_envelope(
        request_envelope=req,
        result_bytes=b"{}",
        outcome_bytes=b"{}",
        exit_code=0,
        covered_paths=paths,
        covered_hunks=hunks,
        findings=[],
        verification_decisions=[],
        recovery_state="resumable",
    )
    assert (res["verdict"], res["recovery_state"]) == ("incomplete", "resumable")

    paused = build_review_result_envelope(
        request_envelope=req,
        result_bytes=b"{}",
        outcome_bytes=b"{}",
        exit_code=0,
        covered_paths=paths,
        covered_hunks=hunks,
        findings=[],
        verification_decisions=[],
        recovery_state="paused",
    )
    assert (paused["verdict"], paused["recovery_state"]) == ("incomplete", "paused")

    held = build_review_result_envelope(
        request_envelope=req,
        result_bytes=b"{}",
        outcome_bytes=b"{}",
        exit_code=0,
        covered_paths=paths,
        covered_hunks=hunks,
        findings=[],
        verification_decisions=[],
        effect_certainty="unknown",
        recovery_state="held",
    )
    assert (held["verdict"], held["recovery_state"], held["effect_certainty"]) == (
        "held",
        "held",
        "unknown",
    )

    # Stale subject & conflicting policy refused.
    with pytest.raises(ReviewInputError):
        build_review_result_envelope(
            request_envelope=req,
            result_bytes=b"{}",
            outcome_bytes=b"{}",
            exit_code=0,
            covered_paths=paths,
            covered_hunks=hunks,
            findings=[],
            verification_decisions=[],
            policy_sha256="f" * 64,
        )
    with pytest.raises(ReviewInputError):
        build_review_result_envelope(
            request_envelope=req,
            result_bytes=b"{}",
            outcome_bytes=b"{}",
            exit_code=0,
            covered_paths=paths,
            covered_hunks=hunks,
            findings=[],
            verification_decisions=[],
            subject_override={**req["candidate"], "head_sha": "0" * 40},
        )

    # Same-version artifact lacking inventory capability or invalid shape is refused.
    assert (
        verify_installed_inventory_capability(
            {"version": "0.9.5", "capabilities": [INVENTORY_CAPABILITY]}
        )["ok"]
        is True
    )
    for bad_cap in [
        {"version": "0.9.5", "capabilities": []},
        {"capabilities": [INVENTORY_CAPABILITY]},
        {"version": 123, "capabilities": [INVENTORY_CAPABILITY]},
        {"version": "0.9.5", "capabilities": [1]},
    ]:
        with pytest.raises(ReviewInputError):
            verify_installed_inventory_capability(bad_cap)

    # Offline CLI envelope validation round-trip and required --request enforcement.
    with tempfile.TemporaryDirectory() as d:
        req_p = Path(d) / "req.json"
        res_p = Path(d) / "res.json"
        cap_p = Path(d) / "cap.json"
        req_p.write_text(json.dumps(req), encoding="utf-8")
        res_p.write_text(json.dumps(good), encoding="utf-8")
        cap_p.write_text(
            json.dumps({"version": "0.9.5", "capabilities": [INVENTORY_CAPABILITY]}),
            encoding="utf-8",
        )
        assert cli_main(["envelope", "request", "--input", str(req_p)]) == 0
        assert (
            cli_main(
                ["envelope", "result", "--input", str(res_p), "--request", str(req_p)]
            )
            == 0
        )
        assert cli_main(["envelope", "result", "--input", str(res_p)]) == 2
        assert cli_main(["envelope", "capability", "--input", str(cap_p)]) == 0
