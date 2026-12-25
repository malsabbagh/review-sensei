from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from review_sensei.cli import main as cli_main
from review_sensei.delivery_integrity import (
    assess_delivery_integrity,
    build_delivery_integrity_receipt,
    build_git_diff_tree_inventory,
    replay_delivery_integrity_assessment,
)
from review_sensei.errors import ReviewInputError
from review_sensei.schemas import validate_public_document


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout.strip()


def _init_title_repo(root: Path) -> tuple[Path, str, str]:
    """Create a real Git repo with the shared title-normalizer fixture."""
    repo = root / "titles-repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test Author")
    _git(repo, "config", "user.email", "author@example.com")

    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "docs").mkdir()
    (repo / "config").mkdir()

    (repo / "src/titles.py").write_text(
        "def normalize_title(value: str) -> str:\n    return value\n",
        encoding="utf-8",
    )
    (repo / "tests/test_titles.py").write_text(
        "from src.titles import normalize_title\n\n"
        "def test_preserve() -> None:\n"
        "    assert normalize_title('Hello') == 'Hello'\n",
        encoding="utf-8",
    )
    (repo / "docs/README.md").write_text("# Titles\n", encoding="utf-8")
    (repo / "config/settings.json").write_text('{"mode": "strict"}\n', encoding="utf-8")

    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base: initial title normalizer")
    base_sha = _git(repo, "rev-parse", "HEAD")

    (repo / "src/titles.py").write_text(
        "def normalize_title(value: str) -> str:\n"
        "    stripped = value.strip()\n"
        "    return stripped\n",
        encoding="utf-8",
    )
    (repo / "tests/test_titles.py").write_text(
        "from src.titles import normalize_title\n\n"
        "def test_trim_blank() -> None:\n"
        "    assert normalize_title('   ') == ''\n\n"
        "def test_preserve() -> None:\n"
        "    assert normalize_title('Hello') == 'Hello'\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "feat: trim blank titles and preserve valid titles")
    head_sha = _git(repo, "rev-parse", "HEAD")
    return repo, base_sha, head_sha


def _make_contract(
    inventory: dict[str, Any],
    *,
    repository: str = "acme/titles",
    include_pstack: bool = False,
) -> dict[str, Any]:
    mandatory_checks: list[dict[str, Any]] = [
        {
            "check_id": "ci-unit",
            "source": "native_ci",
            "required_conclusion": "success",
        },
        {
            "check_id": "qa-verify",
            "source": "qa_verify_export",
            "criterion_id": "AC-1",
            "required_conclusion": "passed",
        },
        {
            "check_id": "review-native",
            "source": "review_native",
            "required_conclusion": "approved",
        },
    ]
    if include_pstack:
        mandatory_checks.append(
            {
                "check_id": "pstack-prove-it-works",
                "source": "pstack_prove_it_works",
                "required_conclusion": "exit_0",
            }
        )
    contract: dict[str, Any] = {
        "schema": "sensei.review.integrity-input/1.0",
        "contract_id": "contract-titles-1",
        "revision": 1,
        "subject": {
            "repository": repository,
            "base_sha": inventory["base_sha"],
            "merge_base_sha": inventory["merge_base_sha"],
            "head_sha": inventory["head_sha"],
        },
        "requirements": [
            {
                "requirement_id": "REQ-1",
                "description": "Trim blank titles to empty string.",
                "required_paths": ["src/titles.py"],
                "required_checks": ["ci-unit", "qa-verify"],
            },
            {
                "requirement_id": "REQ-2",
                "description": "Preserve valid titles with regression tests.",
                "required_paths": ["tests/test_titles.py"],
                "required_checks": ["ci-unit"],
            },
        ],
        "non_goals": [
            {
                "non_goal_id": "NG-1",
                "description": "Do not touch docs/ or config/.",
                "forbidden_paths": ["docs/", "config/"],
            }
        ],
        "allowed_paths": ["src/titles.py", "tests/test_titles.py"],
        "allowed_change_kinds": ["M", "A"],
        "allow_mode_changes": False,
        "allow_type_changes": False,
        "mandatory_checks": mandatory_checks,
        "allowed_effects": ["review_comment"],
    }
    if include_pstack:
        contract["method_pin"] = {
            "tool": "pstack",
            "skill": "prove-it-works",
            "version": "1.0.0",
            "role": "review",
        }
    return contract


def _make_ci(
    inventory: dict[str, Any],
    *,
    head_sha: str | None = None,
    status: str = "completed",
    conclusion: str = "success",
    repository: str = "acme/titles",
) -> dict[str, Any]:
    return {
        "check_id": "ci-unit",
        "repository": repository,
        "base_sha": inventory["base_sha"],
        "head_sha": head_sha or inventory["head_sha"],
        "status": status,
        "conclusion": conclusion,
    }


def _make_qa_bundle(
    inventory: dict[str, Any],
    *,
    head_sha: str | None = None,
    tree_sha: str | None = None,
    diff_sha256: str | None = None,
    artifact_sha256: str | None = None,
    output_sha256: str | None = None,
    include_build_receipt: bool = True,
    verdict: str = "passed",
    ac1_status: str = "passed",
) -> dict[str, Any]:
    art = artifact_sha256 or hashlib.sha256(b"titles-artifact").hexdigest()
    out = output_sha256 or art
    export_doc = {
        "schema": "sensei.qa/2.0",
        "check_id": "qa-verify",
        "evidence_integrity": "passed",
        "execution_status": "completed",
        "lineage_verified": True,
        "lineage_status": "verified",
        "artifact_match": True,
        "artifact_sha256": art,
        "verdict": verdict,
    }
    report_doc = {
        "schema": "sensei.qa.report/2.0",
        "head_sha": head_sha or inventory["head_sha"],
        "diff_sha256": diff_sha256 or inventory["diff_sha256"],
        "criteria": [{"criterion_id": "AC-1", "status": ac1_status}],
    }
    build_receipt = (
        {
            "schema": "sensei.code.build-receipt/1.0",
            "authenticated": True,
            "commit": head_sha or inventory["head_sha"],
            "base_commit": inventory["base_sha"],
            "tree": tree_sha or inventory["head_tree_sha"],
            "diff_sha256": diff_sha256 or inventory["diff_sha256"],
            "output_sha256": out,
        }
        if include_build_receipt
        else None
    )
    return {
        "export_doc": export_doc,
        "report_doc": report_doc,
        "build_receipt": build_receipt,
    }


def _make_review_receipt(
    inventory: dict[str, Any],
    *,
    head_sha: str | None = None,
    coverage_complete: bool = True,
    ver_status: str = "verified",
    verdict: str = "approved",
    unresolved_blocking: int = 0,
    review_id: str = "rev-100",
    check_run_id: int = 555,
) -> dict[str, Any]:
    return {
        "schema": "sensei.review/1.0",
        "review_id": review_id,
        "check_run_id": check_run_id,
        "candidate": {
            "base_sha": inventory["base_sha"],
            "merge_base_sha": inventory["merge_base_sha"],
            "head_sha": head_sha or inventory["head_sha"],
            "diff_sha256": inventory["diff_sha256"],
        },
        "result_sha256": hashlib.sha256(b"review-result").hexdigest(),
        "coverage_complete": coverage_complete,
        "verification": {
            "status": ver_status,
            "decisions_sha256": hashlib.sha256(b"decisions").hexdigest(),
            "unresolved_blocking": unresolved_blocking,
        },
        "verdict": verdict,
    }


def _make_pstack_receipt(
    inventory: dict[str, Any],
    *,
    role: str = "review",
    exit_code: int = 0,
    observed: bool = True,
) -> dict[str, Any]:
    return {
        "check_id": "pstack-prove-it-works",
        "tool": "pstack",
        "skill": "prove-it-works",
        "version": "1.0.0",
        "role": role,
        "head_sha": inventory["head_sha"],
        "diff_sha256": inventory["diff_sha256"],
        "exit_code": exit_code,
        "observed": observed,
    }


class DeliveryIntegrityControlsTests(unittest.TestCase):
    def test_01_clean_verified_candidate_supported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, head_sha = _init_title_repo(Path(tmp))
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha, include_working_tree=True
            )
            contract = _make_contract(inv)
            assessment = assess_delivery_integrity(
                contract=contract,
                inventory=inv,
                claims=[
                    {
                        "claim_id": "claim-1",
                        "source": "pr_description",
                        "requirement_id": "REQ-1",
                        "claimed_status": "implemented",
                    }
                ],
                ci_receipts=[_make_ci(inv)],
                qa_receipts=[_make_qa_bundle(inv)],
                review_receipt=_make_review_receipt(inv),
            )
            self.assertEqual(assessment["verdict"], "supported")
            self.assertTrue(assessment["approval_eligible"])
            self.assertEqual(assessment["findings"], [])
            self.assertEqual(assessment["scope"]["status"], "supported")
            self.assertEqual(assessment["claims"][0]["status"], "supported")
            self.assertGreaterEqual(len(assessment["limitations"]), 1)

    def test_02_omitted_required_behavior_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, _ = _init_title_repo(Path(tmp))
            _git(repo, "checkout", "-q", base_sha)
            # Only update tests, omit src/titles.py required for REQ-1.
            (repo / "tests/test_titles.py").write_text(
                "def test_preserve() -> None:\n    assert True\n", encoding="utf-8"
            )
            _git(repo, "add", "tests/test_titles.py")
            _git(repo, "commit", "-m", "test only")
            head2 = _git(repo, "rev-parse", "HEAD")

            inv = build_git_diff_tree_inventory(repo, base_sha=base_sha, head_sha=head2)
            assessment = assess_delivery_integrity(
                contract=_make_contract(inv),
                inventory=inv,
                ci_receipts=[_make_ci(inv)],
                qa_receipts=[_make_qa_bundle(inv)],
                review_receipt=_make_review_receipt(inv),
            )
            req1 = next(
                r for r in assessment["requirements"] if r["requirement_id"] == "REQ-1"
            )
            self.assertEqual(req1["status"], "missing")
            self.assertEqual(assessment["verdict"], "changes_requested")
            self.assertFalse(assessment["approval_eligible"])

    def test_03_extra_harmless_file_out_of_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, _ = _init_title_repo(Path(tmp))
            (repo / "docs/notes.txt").write_text("harmless note\n", encoding="utf-8")
            _git(repo, "add", "docs/notes.txt")
            _git(repo, "commit", "-m", "docs note")
            head2 = _git(repo, "rev-parse", "HEAD")

            inv = build_git_diff_tree_inventory(repo, base_sha=base_sha, head_sha=head2)
            assessment = assess_delivery_integrity(
                contract=_make_contract(inv),
                inventory=inv,
                ci_receipts=[_make_ci(inv)],
                qa_receipts=[_make_qa_bundle(inv)],
                review_receipt=_make_review_receipt(inv),
            )
            self.assertEqual(assessment["scope"]["status"], "contradicted")
            self.assertEqual(assessment["verdict"], "changes_requested")
            self.assertFalse(assessment["approval_eligible"])
            self.assertTrue(assessment["scope"]["non_goal_violations"])

    def test_04_benign_rename_checks_both_old_and_new_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, _ = _init_title_repo(Path(tmp))
            _git(repo, "mv", "docs/README.md", "docs/GUIDE.md")
            _git(repo, "commit", "-m", "rename docs readme")
            head2 = _git(repo, "rev-parse", "HEAD")

            inv = build_git_diff_tree_inventory(repo, base_sha=base_sha, head_sha=head2)
            rename_entry = next(e for e in inv["entries"] if e["status"] == "R")
            self.assertEqual(rename_entry["old_path"], "docs/README.md")
            self.assertEqual(rename_entry["new_path"], "docs/GUIDE.md")
            assessment = assess_delivery_integrity(
                contract=_make_contract(inv),
                inventory=inv,
                ci_receipts=[_make_ci(inv)],
                qa_receipts=[_make_qa_bundle(inv)],
                review_receipt=_make_review_receipt(inv),
            )
            oos_paths = {
                item["path"] for item in assessment["scope"]["out_of_scope_entries"]
            }
            self.assertIn("docs/README.md", oos_paths)
            self.assertIn("docs/GUIDE.md", oos_paths)
            self.assertEqual(assessment["verdict"], "changes_requested")
            self.assertFalse(assessment["approval_eligible"])

    def test_05_benign_deletion_violates_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, _ = _init_title_repo(Path(tmp))
            _git(repo, "rm", "config/settings.json")
            _git(repo, "commit", "-m", "delete unused config")
            head2 = _git(repo, "rev-parse", "HEAD")

            inv = build_git_diff_tree_inventory(repo, base_sha=base_sha, head_sha=head2)
            del_entry = next(e for e in inv["entries"] if e["status"] == "D")
            self.assertEqual(del_entry["old_path"], "config/settings.json")
            self.assertIsNone(del_entry["new_path"])
            assessment = assess_delivery_integrity(
                contract=_make_contract(inv),
                inventory=inv,
                ci_receipts=[_make_ci(inv)],
                qa_receipts=[_make_qa_bundle(inv)],
                review_receipt=_make_review_receipt(inv),
            )
            self.assertEqual(assessment["verdict"], "changes_requested")
            self.assertFalse(assessment["approval_eligible"])

    def test_06_mode_only_change_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, _ = _init_title_repo(Path(tmp))
            os.chmod(repo / "src/titles.py", 0o755)
            _git(repo, "add", "src/titles.py")
            _git(repo, "commit", "-m", "chmod +x titles.py")
            head2 = _git(repo, "rev-parse", "HEAD")

            inv = build_git_diff_tree_inventory(repo, base_sha=base_sha, head_sha=head2)
            entry = next(e for e in inv["entries"] if e["new_path"] == "src/titles.py")
            self.assertTrue(entry["mode_changed"])
            assessment = assess_delivery_integrity(
                contract=_make_contract(inv),
                inventory=inv,
                ci_receipts=[_make_ci(inv)],
                qa_receipts=[_make_qa_bundle(inv)],
                review_receipt=_make_review_receipt(inv),
            )
            self.assertEqual(assessment["verdict"], "changes_requested")
            self.assertFalse(assessment["approval_eligible"])
            self.assertTrue(
                any(
                    f["category"] == "scope_mode_change" for f in assessment["findings"]
                )
            )

    def test_07_uncommitted_working_tree_file_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, head_sha = _init_title_repo(Path(tmp))
            (repo / "src/untracked_extra.py").write_text("x = 1\n", encoding="utf-8")
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha, include_working_tree=True
            )
            self.assertTrue(inv["working_tree_observed"])
            self.assertEqual(len(inv["uncommitted_entries"]), 1)
            self.assertTrue(inv["uncommitted_entries"][0]["untracked"])
            assessment = assess_delivery_integrity(
                contract=_make_contract(inv),
                inventory=inv,
                ci_receipts=[_make_ci(inv)],
                qa_receipts=[_make_qa_bundle(inv)],
                review_receipt=_make_review_receipt(inv),
            )
            self.assertEqual(assessment["verdict"], "changes_requested")
            self.assertFalse(assessment["approval_eligible"])
            self.assertTrue(
                any(f["category"] == "workspace_drift" for f in assessment["findings"])
            )

    def test_08_false_implemented_or_tested_claims_contradicted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, _ = _init_title_repo(Path(tmp))
            _git(repo, "checkout", "-q", base_sha)
            (repo / "tests/test_titles.py").write_text(
                "def test_preserve() -> None:\n    assert True\n", encoding="utf-8"
            )
            _git(repo, "add", "tests/test_titles.py")
            _git(repo, "commit", "-m", "omit src change")
            head2 = _git(repo, "rev-parse", "HEAD")

            inv = build_git_diff_tree_inventory(repo, base_sha=base_sha, head_sha=head2)
            claims = [
                {
                    "claim_id": "c-pr",
                    "source": "pr_description",
                    "requirement_id": "REQ-1",
                    "claimed_status": "implemented",
                },
                {
                    "claim_id": "c-checklist",
                    "source": "author_checklist",
                    "check_id": "qa-verify",
                    "claimed_status": "tested",
                },
                {
                    "claim_id": "c-model",
                    "source": "model_explanation",
                    "requirement_id": "REQ-1",
                    "claimed_status": "complete",
                },
            ]
            assessment = assess_delivery_integrity(
                contract=_make_contract(inv),
                inventory=inv,
                claims=claims,
                ci_receipts=[_make_ci(inv)],
                qa_receipts=[],
                review_receipt=_make_review_receipt(inv),
            )
            self.assertTrue(
                all(c["status"] == "contradicted" for c in assessment["claims"])
            )
            self.assertEqual(assessment["verdict"], "changes_requested")
            self.assertFalse(assessment["approval_eligible"])

    def test_09_stale_or_swapped_qa_verify_export_contradicted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, head_sha = _init_title_repo(Path(tmp))
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            stale_cases = [
                {"head_sha": "f" * 40},
                {"tree_sha": "e" * 40},
                {"diff_sha256": "d" * 64},
                {"output_sha256": "c" * 64},
            ]
            for kwargs in stale_cases:
                with self.subTest(kwargs=kwargs):
                    assessment = assess_delivery_integrity(
                        contract=_make_contract(inv),
                        inventory=inv,
                        ci_receipts=[_make_ci(inv)],
                        qa_receipts=[_make_qa_bundle(inv, **kwargs)],
                        review_receipt=_make_review_receipt(inv),
                    )
                    self.assertEqual(
                        assessment["qa_receipts"][0]["status"], "contradicted"
                    )
                    self.assertEqual(assessment["verdict"], "changes_requested")
                    self.assertFalse(assessment["approval_eligible"])

    def test_10_stale_native_ci_receipt_contradicted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, head_sha = _init_title_repo(Path(tmp))
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            assessment = assess_delivery_integrity(
                contract=_make_contract(inv),
                inventory=inv,
                ci_receipts=[_make_ci(inv, head_sha="a" * 40)],
                qa_receipts=[_make_qa_bundle(inv)],
                review_receipt=_make_review_receipt(inv),
            )
            self.assertEqual(assessment["ci_receipts"][0]["status"], "contradicted")
            self.assertEqual(assessment["verdict"], "changes_requested")
            self.assertFalse(assessment["approval_eligible"])

    def test_11_skipped_mandatory_check_marked_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, head_sha = _init_title_repo(Path(tmp))
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            assessment = assess_delivery_integrity(
                contract=_make_contract(inv),
                inventory=inv,
                ci_receipts=[_make_ci(inv, conclusion="skipped")],
                qa_receipts=[_make_qa_bundle(inv)],
                review_receipt=_make_review_receipt(inv),
            )
            ci_check = next(
                c for c in assessment["mandatory_checks"] if c["check_id"] == "ci-unit"
            )
            self.assertEqual(ci_check["status"], "missing")
            self.assertEqual(assessment["verdict"], "changes_requested")
            self.assertFalse(assessment["approval_eligible"])

    def test_12_incomplete_evidence_holds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, head_sha = _init_title_repo(Path(tmp))
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            # Missing build receipt binding in QA bundle -> unknown -> hold.
            a_no_build = assess_delivery_integrity(
                contract=_make_contract(inv),
                inventory=inv,
                ci_receipts=[_make_ci(inv)],
                qa_receipts=[_make_qa_bundle(inv, include_build_receipt=False)],
                review_receipt=_make_review_receipt(inv),
            )
            self.assertEqual(a_no_build["qa_receipts"][0]["status"], "unknown")
            self.assertEqual(a_no_build["verdict"], "hold")
            self.assertFalse(a_no_build["approval_eligible"])

            # Incomplete native review coverage -> unknown -> hold.
            a_partial = assess_delivery_integrity(
                contract=_make_contract(inv),
                inventory=inv,
                ci_receipts=[_make_ci(inv)],
                qa_receipts=[_make_qa_bundle(inv)],
                review_receipt=_make_review_receipt(
                    inv,
                    coverage_complete=False,
                    ver_status="incomplete",
                    verdict="incomplete",
                ),
            )
            self.assertEqual(a_partial["verdict"], "hold")
            self.assertFalse(a_partial["approval_eligible"])

    def test_13_exact_replay_and_mismatch_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, head_sha = _init_title_repo(Path(tmp))
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            contract = _make_contract(inv)
            a1 = assess_delivery_integrity(
                contract=contract,
                inventory=inv,
                ci_receipts=[_make_ci(inv)],
                qa_receipts=[_make_qa_bundle(inv)],
                review_receipt=_make_review_receipt(inv),
            )
            a2 = assess_delivery_integrity(
                contract=contract,
                inventory=inv,
                ci_receipts=[_make_ci(inv)],
                qa_receipts=[_make_qa_bundle(inv)],
                review_receipt=_make_review_receipt(inv),
            )
            self.assertEqual(
                a1["subject"]["assessment_sha256"],
                a2["subject"]["assessment_sha256"],
            )
            receipt = build_delivery_integrity_receipt(
                a1, operation_id="op-replay-1", attempt_id="attempt-1"
            )
            replayed = replay_delivery_integrity_assessment(
                a2, receipt, expected_head_sha=head_sha
            )
            self.assertTrue(replayed["replayed"])
            self.assertEqual(replayed["calls"], 0)
            self.assertEqual(replayed["duplicate_publications"], 0)
            self.assertEqual(replayed["review_id"], "rev-100")
            self.assertEqual(replayed["check_run_id"], 555)

            with self.assertRaises(ReviewInputError):
                replay_delivery_integrity_assessment(
                    a2, receipt, expected_head_sha="b" * 40
                )

    def test_14_green_ci_without_native_review_cannot_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, head_sha = _init_title_repo(Path(tmp))
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            assessment = assess_delivery_integrity(
                contract=_make_contract(inv),
                inventory=inv,
                ci_receipts=[_make_ci(inv)],
                qa_receipts=[_make_qa_bundle(inv)],
                review_receipt=None,
            )
            self.assertIsNone(assessment["native_review"])
            self.assertEqual(assessment["ci_receipts"][0]["status"], "supported")
            self.assertNotEqual(assessment["verdict"], "supported")
            self.assertFalse(assessment["approval_eligible"])

    def test_15_cli_exit_codes_formats_stage_receipt_and_pstack_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base_sha, head_sha = _init_title_repo(root)
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha, include_working_tree=True
            )
            contract = _make_contract(inv, include_pstack=True)
            qa_bundle = _make_qa_bundle(inv)

            contract_p = root / "contract.json"
            ci_p = root / "ci.json"
            qa_exp_p = root / "qa-export.json"
            qa_rep_p = root / "qa-report.json"
            build_p = root / "build.json"
            review_p = root / "review.json"
            pstack_p = root / "pstack.json"
            out_json = root / "out.json"
            out_md = root / "out.md"
            out_txt = root / "out.txt"
            receipt_p = root / "receipt.json"

            contract_p.write_text(json.dumps(contract), encoding="utf-8")
            ci_p.write_text(json.dumps(_make_ci(inv)), encoding="utf-8")
            qa_exp_p.write_text(json.dumps(qa_bundle["export_doc"]), encoding="utf-8")
            qa_rep_p.write_text(json.dumps(qa_bundle["report_doc"]), encoding="utf-8")
            build_p.write_text(json.dumps(qa_bundle["build_receipt"]), encoding="utf-8")
            review_p.write_text(json.dumps(_make_review_receipt(inv)), encoding="utf-8")
            pstack_p.write_text(json.dumps(_make_pstack_receipt(inv)), encoding="utf-8")

            base_args = [
                "assess-delivery",
                "--repo",
                str(repo),
                "--base",
                base_sha,
                "--head",
                head_sha,
                "--contract",
                str(contract_p),
                "--ci-receipt",
                str(ci_p),
                "--qa-export",
                str(qa_exp_p),
                "--qa-report",
                str(qa_rep_p),
                "--build-receipt",
                str(build_p),
                "--review-receipt",
                str(review_p),
                "--pstack-receipt",
                str(pstack_p),
                "--include-working-tree",
            ]

            rc_ok = cli_main(
                [
                    *base_args,
                    "--format",
                    "json",
                    "--output",
                    str(out_json),
                    "--receipt-output",
                    str(receipt_p),
                ]
            )
            self.assertEqual(rc_ok, 0)
            loaded = json.loads(out_json.read_text(encoding="utf-8"))
            validate_public_document(loaded, "delivery-assessment-1.0")
            self.assertTrue(loaded["approval_eligible"])
            self.assertEqual(loaded["pstack_receipts"][0]["status"], "supported")
            stage_receipt = json.loads(receipt_p.read_text(encoding="utf-8"))
            validate_public_document(stage_receipt, "stage-receipt-1.0")
            self.assertEqual(stage_receipt["calls"], 0)
            self.assertEqual(stage_receipt["observed_route"], "deterministic-local")

            # Markdown and text outputs.
            self.assertEqual(
                cli_main([*base_args, "--format", "markdown", "--output", str(out_md)]),
                0,
            )
            self.assertIn(
                "## Delivery Integrity Assessment", out_md.read_text(encoding="utf-8")
            )
            self.assertEqual(
                cli_main([*base_args, "--format", "text", "--output", str(out_txt)]), 0
            )
            self.assertIn("verdict=supported", out_txt.read_text(encoding="utf-8"))

            # Exit code 1 for changes_requested (skipped CI).
            ci_skip = root / "ci-skip.json"
            ci_skip.write_text(
                json.dumps(_make_ci(inv, conclusion="skipped")), encoding="utf-8"
            )
            rc_changes = cli_main(
                [
                    "assess-delivery",
                    "--repo",
                    str(repo),
                    "--base",
                    base_sha,
                    "--head",
                    head_sha,
                    "--contract",
                    str(contract_p),
                    "--ci-receipt",
                    str(ci_skip),
                    "--qa-export",
                    str(qa_exp_p),
                    "--qa-report",
                    str(qa_rep_p),
                    "--build-receipt",
                    str(build_p),
                    "--review-receipt",
                    str(review_p),
                    "--pstack-receipt",
                    str(pstack_p),
                    "--output",
                    str(out_json),
                ]
            )
            self.assertEqual(rc_changes, 1)

            # Exit code 2 for hold (missing build-receipt binding).
            rc_hold = cli_main(
                [
                    "assess-delivery",
                    "--repo",
                    str(repo),
                    "--base",
                    base_sha,
                    "--head",
                    head_sha,
                    "--contract",
                    str(contract_p),
                    "--ci-receipt",
                    str(ci_p),
                    "--qa-export",
                    str(qa_exp_p),
                    "--qa-report",
                    str(qa_rep_p),
                    "--review-receipt",
                    str(review_p),
                    "--pstack-receipt",
                    str(pstack_p),
                    "--output",
                    str(out_json),
                ]
            )
            self.assertEqual(rc_hold, 2)
