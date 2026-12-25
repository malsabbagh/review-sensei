from __future__ import annotations

import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from review_sensei_github.v6_delivery_integrity import (
    V6DeliveryIntegrityCoordinator,
    run_v6_delivery_integrity,
)

from review_sensei.delivery_integrity import build_git_diff_tree_inventory
from review_sensei.errors import ReviewInputError


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _make_repo(root: Path) -> tuple[Path, str, str]:
    repo = root / "v6-repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / "src").mkdir()
    (repo / "src/titles.py").write_text("def norm(s): return s\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")
    (repo / "src/titles.py").write_text(
        "def norm(s): return s.strip()\n", encoding="utf-8"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "head")
    head_sha = _git(repo, "rev-parse", "HEAD")
    return repo, base_sha, head_sha


def _contract_for(inv: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": "sensei.review.integrity-input/1.0",
        "contract_id": "v6-contract-1",
        "revision": 1,
        "subject": {
            "repository": "acme/titles",
            "base_sha": inv["base_sha"],
            "merge_base_sha": inv["merge_base_sha"],
            "head_sha": inv["head_sha"],
        },
        "requirements": [
            {
                "requirement_id": "REQ-1",
                "description": "Trim titles",
                "required_paths": ["src/titles.py"],
                "required_checks": ["ci-unit"],
            }
        ],
        "non_goals": [],
        "allowed_paths": ["src/titles.py"],
        "allowed_change_kinds": ["M"],
        "allow_mode_changes": False,
        "allow_type_changes": False,
        "mandatory_checks": [
            {
                "check_id": "ci-unit",
                "source": "native_ci",
                "required_conclusion": "success",
            },
            {
                "check_id": "review-native",
                "source": "review_native",
                "required_conclusion": "approved",
            },
        ],
        "allowed_effects": ["review_comment"],
    }


def _review_receipt(inv: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": "sensei.review/1.0",
        "review_id": "v6-rev-1",
        "check_run_id": 9001,
        "candidate": {
            "base_sha": inv["base_sha"],
            "merge_base_sha": inv["merge_base_sha"],
            "head_sha": inv["head_sha"],
            "diff_sha256": inv["diff_sha256"],
        },
        "result_sha256": hashlib.sha256(b"v6-result").hexdigest(),
        "coverage_complete": True,
        "verification": {
            "status": "verified",
            "decisions_sha256": hashlib.sha256(b"v6-decisions").hexdigest(),
            "unresolved_blocking": 0,
        },
        "verdict": "approved",
    }


class V6DeliveryIntegrityTests(unittest.TestCase):
    def test_disabled_without_contract_leaves_default_v6_unchanged(self) -> None:
        calls = 0

        def _publish(_assessment: dict[str, Any]) -> dict[str, Any]:
            nonlocal calls
            calls += 1
            return {"review_id": "r", "check_run_id": 1}

        result = run_v6_delivery_integrity(
            repository="acme/titles",
            pr_number=12,
            base_sha="1" * 40,
            head_sha="2" * 40,
            contract=None,
            publish_fn=_publish,
        )
        self.assertFalse(result["enabled"])
        self.assertFalse(result["published"])
        self.assertEqual(calls, 0)

    def test_exact_head_binding_and_idempotent_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, head_sha = _make_repo(Path(tmp))
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            contract = _contract_for(inv)
            coordinator = V6DeliveryIntegrityCoordinator()
            pub_calls = 0

            def _publish(_assessment: dict[str, Any]) -> dict[str, Any]:
                nonlocal pub_calls
                pub_calls += 1
                return {"review_id": "v6-rev-1", "check_run_id": 9001}

            first = coordinator.assess_and_publish(
                repository="acme/titles",
                pr_number=7,
                base_sha=base_sha,
                head_sha=head_sha,
                repo_path=repo,
                contract=contract,
                ci_receipts=[
                    {
                        "check_id": "ci-unit",
                        "repository": "acme/titles",
                        "head_sha": head_sha,
                        "status": "completed",
                        "conclusion": "success",
                    }
                ],
                review_receipt=_review_receipt(inv),
                publish_fn=_publish,
            )
            self.assertTrue(first["enabled"])
            self.assertTrue(first["published"])
            self.assertFalse(first["replayed"])
            self.assertEqual(first["assessment"]["verdict"], "supported")
            self.assertTrue(first["assessment"]["approval_eligible"])
            self.assertEqual(pub_calls, 1)

            second = coordinator.assess_and_publish(
                repository="acme/titles",
                pr_number=7,
                base_sha=base_sha,
                head_sha=head_sha,
                repo_path=repo,
                contract=contract,
                ci_receipts=[
                    {
                        "check_id": "ci-unit",
                        "repository": "acme/titles",
                        "head_sha": head_sha,
                        "status": "completed",
                        "conclusion": "success",
                    }
                ],
                review_receipt=_review_receipt(inv),
                publish_fn=_publish,
            )
            self.assertTrue(second["replayed"])
            self.assertFalse(second["published"])
            self.assertEqual(second["duplicate_publications"], 0)
            self.assertEqual(second["calls"], 0)
            self.assertEqual(pub_calls, 1)
            self.assertEqual(second["publication"]["review_id"], "v6-rev-1")
            self.assertEqual(second["publication"]["check_run_id"], 9001)

    def test_distinct_review_vs_ci_and_mismatched_head_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, head_sha = _make_repo(Path(tmp))
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            contract = _contract_for(inv)

            no_review = run_v6_delivery_integrity(
                repository="acme/titles",
                pr_number=8,
                base_sha=base_sha,
                head_sha=head_sha,
                repo_path=repo,
                inventory=inv,
                contract=contract,
                ci_receipts=[
                    {
                        "check_id": "ci-unit",
                        "head_sha": head_sha,
                        "status": "completed",
                        "conclusion": "success",
                    }
                ],
                review_receipt=None,
            )
            self.assertIsNone(no_review["assessment"]["native_review"])
            self.assertFalse(no_review["assessment"]["approval_eligible"])
            self.assertNotEqual(no_review["assessment"]["verdict"], "supported")

            with self.assertRaises(ReviewInputError):
                run_v6_delivery_integrity(
                    repository="acme/titles",
                    pr_number=8,
                    base_sha=base_sha,
                    head_sha="9" * 40,
                    repo_path=repo,
                    inventory=inv,
                    contract=contract,
                )

    def test_unpublished_replay_caches_without_recomputation_and_publishes_once(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, head_sha = _make_repo(Path(tmp))
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            contract = _contract_for(inv)
            coordinator = V6DeliveryIntegrityCoordinator()
            ci = [
                {
                    "check_id": "ci-unit",
                    "repository": "acme/titles",
                    "head_sha": head_sha,
                    "status": "completed",
                    "conclusion": "success",
                }
            ]
            review = _review_receipt(inv)
            pub_calls = 0

            def _publish(_assessment: dict[str, Any]) -> dict[str, Any]:
                nonlocal pub_calls
                pub_calls += 1
                return {"review_id": "v6-rev-1", "check_run_id": 9001}

            with patch(
                "review_sensei_github.v6_delivery_integrity.assess_delivery_integrity",
                wraps=__import__(
                    "review_sensei.delivery_integrity",
                    fromlist=["assess_delivery_integrity"],
                ).assess_delivery_integrity,
            ) as mock_assess:
                first = coordinator.assess_and_publish(
                    repository="acme/titles",
                    pr_number=9,
                    base_sha=base_sha,
                    head_sha=head_sha,
                    repo_path=repo,
                    inventory=inv,
                    contract=contract,
                    ci_receipts=ci,
                    review_receipt=review,
                    publish_fn=None,
                )
                second = coordinator.assess_and_publish(
                    repository="acme/titles",
                    pr_number=9,
                    base_sha=base_sha,
                    head_sha=head_sha,
                    repo_path=repo,
                    inventory=inv,
                    contract=contract,
                    ci_receipts=ci,
                    review_receipt=review,
                    publish_fn=None,
                )
                published = coordinator.assess_and_publish(
                    repository="acme/titles",
                    pr_number=9,
                    base_sha=base_sha,
                    head_sha=head_sha,
                    repo_path=repo,
                    inventory=inv,
                    contract=contract,
                    ci_receipts=ci,
                    review_receipt=review,
                    publish_fn=_publish,
                )
                after_pub = coordinator.assess_and_publish(
                    repository="acme/titles",
                    pr_number=9,
                    base_sha=base_sha,
                    head_sha=head_sha,
                    repo_path=repo,
                    inventory=inv,
                    contract=contract,
                    ci_receipts=ci,
                    review_receipt=review,
                    publish_fn=_publish,
                )

            self.assertEqual(mock_assess.call_count, 1)
            self.assertFalse(first["replayed"])
            self.assertFalse(first["published"])
            self.assertTrue(second["replayed"])
            self.assertEqual(second["calls"], 0)
            self.assertFalse(second["published"])
            self.assertTrue(published["published"])
            self.assertFalse(published["replayed"])
            self.assertTrue(after_pub["replayed"])
            self.assertFalse(after_pub["published"])
            self.assertEqual(pub_calls, 1)
            self.assertEqual(after_pub["publication"]["review_id"], "v6-rev-1")

    def test_forged_inventory_rejected_with_and_without_repo_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, head_sha = _make_repo(Path(tmp))
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            contract = _contract_for(inv)

            # Even a self-consistent inventory without repo_path MUST fail closed.
            with self.assertRaises(ReviewInputError):
                run_v6_delivery_integrity(
                    repository="acme/titles",
                    pr_number=10,
                    base_sha=base_sha,
                    head_sha=head_sha,
                    repo_path=None,
                    inventory=inv,
                    contract=contract,
                )

            # Forged inventory fields (even with recomputed digest) rejected when repo_path is given.
            import json

            for field, bad_value in (
                ("head_tree_sha", "e" * 40),
                ("diff_sha256", "d" * 64),
                ("entries", []),
            ):
                with self.subTest(field=field):
                    forged = dict(inv)
                    forged[field] = bad_value
                    body = {k: v for k, v in forged.items() if k != "inventory_sha256"}
                    forged["inventory_sha256"] = hashlib.sha256(
                        json.dumps(
                            body,
                            sort_keys=True,
                            separators=(",", ":"),
                            ensure_ascii=False,
                            allow_nan=False,
                        ).encode("utf-8")
                    ).hexdigest()
                    with self.assertRaises(ReviewInputError):
                        run_v6_delivery_integrity(
                            repository="acme/titles",
                            pr_number=10,
                            base_sha=base_sha,
                            head_sha=head_sha,
                            repo_path=repo,
                            inventory=forged,
                            contract=contract,
                        )
