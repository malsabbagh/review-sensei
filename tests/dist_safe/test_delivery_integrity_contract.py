from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


class DeliveryIntegrityWheelContractTests(unittest.TestCase):
    def test_installed_cli_assess_delivery_clean_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Wheel Test")
            _git(repo, "config", "user.email", "wheel@example.com")
            (repo / "src").mkdir()
            (repo / "src/titles.py").write_text(
                "def norm(x): return x\n", encoding="utf-8"
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            (repo / "src/titles.py").write_text(
                "def norm(x): return x.strip()\n", encoding="utf-8"
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "head")
            head_sha = _git(repo, "rev-parse", "HEAD")
            merge_base = _git(repo, "merge-base", base_sha, head_sha)
            diff_bytes = subprocess.run(
                ["git", "-C", str(repo), "diff", "--binary", base_sha, head_sha],
                capture_output=True,
                check=True,
            ).stdout
            diff_sha = hashlib.sha256(diff_bytes).hexdigest()

            contract = {
                "schema": "sensei.review.integrity-input/1.0",
                "contract_id": "wheel-contract-1",
                "revision": 1,
                "subject": {
                    "repository": "acme/titles",
                    "base_sha": base_sha,
                    "merge_base_sha": merge_base,
                    "head_sha": head_sha,
                },
                "requirements": [
                    {
                        "requirement_id": "REQ-1",
                        "description": "Trim blank titles.",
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
                "allowed_effects": [],
            }
            ci_ok = {
                "check_id": "ci-unit",
                "head_sha": head_sha,
                "status": "completed",
                "conclusion": "success",
            }
            ci_skip = {
                "check_id": "ci-unit",
                "head_sha": head_sha,
                "status": "completed",
                "conclusion": "skipped",
            }
            review_ok = {
                "schema": "sensei.review/1.0",
                "review_id": "wheel-rev-1",
                "check_run_id": 101,
                "candidate": {
                    "base_sha": base_sha,
                    "merge_base_sha": merge_base,
                    "head_sha": head_sha,
                    "diff_sha256": diff_sha,
                },
                "result_sha256": hashlib.sha256(b"wheel-result").hexdigest(),
                "coverage_complete": True,
                "verification": {
                    "status": "verified",
                    "decisions_sha256": hashlib.sha256(b"wheel-decisions").hexdigest(),
                    "unresolved_blocking": 0,
                },
                "verdict": "approved",
            }

            contract_p = root / "contract.json"
            ci_ok_p = root / "ci-ok.json"
            ci_skip_p = root / "ci-skip.json"
            review_p = root / "review.json"
            receipt_p = root / "receipt.json"
            contract_p.write_text(json.dumps(contract), encoding="utf-8")
            ci_ok_p.write_text(json.dumps(ci_ok), encoding="utf-8")
            ci_skip_p.write_text(json.dumps(ci_skip), encoding="utf-8")
            review_p.write_text(json.dumps(review_ok), encoding="utf-8")

            clean = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-m",
                    "review_sensei",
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
                    str(ci_ok_p),
                    "--review-receipt",
                    str(review_p),
                    "--receipt-output",
                    str(receipt_p),
                    "--format",
                    "json",
                ],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(clean.returncode, 0, clean.stderr)
            payload = json.loads(clean.stdout)
            self.assertEqual(payload["verdict"], "supported")
            self.assertTrue(payload["approval_eligible"])
            receipt = json.loads(receipt_p.read_text(encoding="utf-8"))
            self.assertEqual(receipt["schema"], "sensei.review.stage-receipt/1.0")

            negative = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-m",
                    "review_sensei",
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
                    str(ci_skip_p),
                    "--review-receipt",
                    str(review_p),
                    "--format",
                    "json",
                ],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(negative.returncode, 1, negative.stderr)
            neg_payload = json.loads(negative.stdout)
            self.assertEqual(neg_payload["verdict"], "changes_requested")
            self.assertFalse(neg_payload["approval_eligible"])
