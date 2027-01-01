"""Hosted V6PilotRunner qualification for opt-in delivery integrity (#864)."""

from __future__ import annotations

import hashlib
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import patch

from review_sensei_github.v6_coordinator_client import V6CoordinatorClient
from review_sensei_github.v6_delivery_integrity import (
    _native_review_receipt_from_result,
    apply_v6_delivery_integrity_to_review,
    extract_v6_delivery_integrity_summary,
)
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6PlannedBatch,
)
from review_sensei_github.v6_pilot_runner import (
    V6PilotRunConfig,
    V6PilotRunner,
)
from review_sensei_github.v6_recovery_engine import RecoveryCompleted, RecoveryHold
from review_sensei_github.v6_recovery_ledger import canonical_sha256
from review_sensei_github.v6_workflow_event import WorkflowOperation

from review_sensei.coverage import (
    CoverageManifest,
    FileCoverage,
    HunkCoverage,
)
from review_sensei.delivery_integrity import build_git_diff_tree_inventory
from review_sensei.diff import analyze_diff
from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.outcomes import RunOutcome
from review_sensei.service import ReviewRun
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    BOT_LOGIN,
    BOT_USER_ID,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
    WORKFLOW_SHA,
    _ScriptedTransport,
    _SimulatedCoordinatorStore,
    _SimulatedPRSurface,
)

REPOSITORY = f"{OWNER}/{REPO}"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _make_git_repo(
    root: Path,
    *,
    extra_out_of_scope: bool = False,
    omit_requirement: bool = False,
) -> tuple[Path, str, str, str]:
    repo = root / "hosted-repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / "src").mkdir()
    (repo / "src/titles.py").write_text(
        "def normalize_title(s: str) -> str:\n    return s\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")

    if not omit_requirement:
        (repo / "src/titles.py").write_text(
            "def normalize_title(s: str) -> str:\n    return s.strip()\n",
            encoding="utf-8",
        )
    if extra_out_of_scope:
        (repo / "docs").mkdir(exist_ok=True)
        (repo / "docs/notes.md").write_text("unrelated note\n", encoding="utf-8")
    if omit_requirement and not extra_out_of_scope:
        (repo / "README.md").write_text("touched only readme\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "head")
    head_sha = _git(repo, "rev-parse", "HEAD")
    diff_text = subprocess.run(
        ["git", "-C", str(repo), "diff", base_sha, head_sha],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return repo, base_sha, head_sha, diff_text


def _contract(
    inv: dict[str, Any],
    *,
    repository: str = REPOSITORY,
) -> dict[str, Any]:
    return {
        "schema": "sensei.review.integrity-input/1.0",
        "contract_id": "hosted-v6-contract-1",
        "revision": 1,
        "subject": {
            "repository": repository,
            "base_sha": inv["base_sha"],
            "merge_base_sha": inv["merge_base_sha"],
            "head_sha": inv["head_sha"],
        },
        "requirements": [
            {
                "requirement_id": "REQ-1",
                "description": "Trim leading/trailing whitespace from titles.",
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


def _ci_receipt(
    head_sha: str,
    base_sha: str,
    *,
    conclusion: str = "success",
    repository: str = REPOSITORY,
) -> dict[str, Any]:
    return {
        "check_id": "ci-unit",
        "name": "ci-unit",
        "repository": repository,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "status": "completed",
        "conclusion": conclusion,
        "receipt_ref": f"ci:unit:{head_sha[:8]}",
    }


class _CountingPrimaryService:
    def __init__(
        self,
        *,
        review_status: str = "complete",
        changed_paths: tuple[str, ...] = (),
        hunk_ids: tuple[str, ...] = (),
    ) -> None:
        self.calls = 0
        self.review_status = review_status
        self.changed_paths = changed_paths
        self.hunk_ids = hunk_ids
        self.budget = None
        self.decision_configuration = None
        self.decision_provider = None

    def run(self, _request: Any, **_kwargs: Any) -> Any:
        self.calls += 1
        fully_reviewed = self.review_status == "complete"
        cov = CoverageManifest(
            files=tuple(
                FileCoverage(
                    path=p,
                    outcome="reviewed" if fully_reviewed else "partial",
                    reason=None if fully_reviewed else "incomplete",
                )
                for p in self.changed_paths
            ),
            hunks=tuple(
                HunkCoverage(
                    index=idx,
                    path=hid.split("#", 1)[0],
                    outcome="reviewed" if fully_reviewed else "partial",
                )
                for idx, hid in enumerate(self.hunk_ids, start=1)
            ),
            enumeration_complete=fully_reviewed,
            enumerated_paths=self.changed_paths,
        )
        result = ReviewResult(
            summary="Primary review complete.",
            comments=(),
            model="fake-primary",
            provider="fake",
            review_status=self.review_status,
            coverage=cov,
        )
        return ReviewRun(
            result=result,
            outcome=RunOutcome(
                status="reviewed" if fully_reviewed else "incomplete",
                stage_summary={},
                provider_calls=1,
            ),
        )


def _auto_approve_config_root(root: Path) -> Path:
    cfg = root / "policy"
    cfg.mkdir(exist_ok=True)
    (cfg / ".reviewsensei.yml").write_text(
        "schema: 1\n"
        "inference:\n"
        "  backend: cloud-ollama\n"
        "  model: deepseek-v4.1-flash:cloud\n"
        "github:\n"
        "  automatic_reviews: true\n"
        "  writes: true\n"
        "  reviews: auto-approve\n"
        "  mentions: false\n"
        "  learning: disabled\n"
        "  artifacts: none\n",
        encoding="utf-8",
    )
    return cfg


class V6HostedDeliveryIntegrityTests(unittest.TestCase):
    def _run_hosted(
        self,
        *,
        omit_requirement: bool = False,
        extra_out_of_scope: bool = False,
        claims: tuple[dict[str, Any], ...] = (),
        ci_override: list[dict[str, Any]] | None = None,
        review_status: str = "complete",
        include_contract: bool = True,
        replay: bool = False,
        pass_base_sha: bool = True,
        pass_repo_path: bool = True,
        replay_revision: int | None = None,
        stop_before_publish: bool = False,
        replay_without_author: bool = False,
        replay_ci_failure: bool = False,
    ) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base_sha, head_sha, diff_text = _make_git_repo(
                root,
                extra_out_of_scope=extra_out_of_scope,
                omit_requirement=omit_requirement,
            )
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            policy_root = _auto_approve_config_root(root)
            policy_sha = hashlib.sha256(
                (policy_root / ".reviewsensei.yml").read_bytes()
            ).hexdigest()
            config_sha = canonical_sha256({"reviews": "auto-approve"})

            diff_bytes_sha = hashlib.sha256(diff_text.encode("utf-8")).hexdigest()
            changed_paths = tuple(
                sorted(
                    {
                        entry["new_path"]
                        for entry in inv["entries"]
                        if isinstance(entry.get("new_path"), str)
                    }
                )
            )
            analyzed = analyze_diff(diff_text)
            batch_hunks = tuple(
                f"{h.new_path or h.old_path}#h{h.index}" for h in analyzed.hunk_records
            )
            batch = V6PlannedBatch(
                batch_id=f"batch-000-{diff_bytes_sha[:12]}",
                diff_text=diff_text,
                diff_sha256=diff_bytes_sha,
                prompt_bytes=len(diff_text.encode("utf-8")),
                paths=changed_paths,
                primary_hunk_ids=batch_hunks,
                parent_hunk_ids=batch_hunks,
            )
            service = _CountingPrimaryService(
                review_status=review_status,
                changed_paths=changed_paths,
                hunk_ids=batch_hunks,
            )
            file_inventory = [
                {
                    "path": p,
                    "status": "modified",
                    "hunk_ids": [h for h in batch_hunks if h.startswith(f"{p}#")],
                }
                for p in changed_paths
            ]
            context = V6FreshAnalysisContext(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                pr_title="Normalize titles",
                base_sha=base_sha,
                merge_base_sha=base_sha,
                head_sha=head_sha,
                inventory_sha256=canonical_sha256(file_inventory),
                inventory=tuple(file_inventory),
                non_text_changes=(),
                policy_digest=policy_sha,
                configuration_digest=config_sha,
                max_provider_calls=8,
                planned_batches=(batch,),
                all_expected_hunk_ids=batch_hunks,
                sub_hunks_by_parent={},
                combined_diff_sha256=diff_bytes_sha,
                provider_name="fake",
                model_name="fake-primary",
                service=service,
                repository_id=REPO_ID,
            )

            now = 1_764_200_000.0
            pr = _SimulatedPRSurface(
                head_sha=head_sha,
                enable_v6_post_delivery_graphql=True,
            )
            pr.base_sha = base_sha
            pr.native_review_diff = diff_text
            coord_store = _SimulatedCoordinatorStore(
                clock=lambda: now,
                pr=pr,
            )
            coord_store.live_head_sha = head_sha
            coord_client = V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "oidc-jwt-token",
                opener=coord_store.opener,
                clock=lambda: now,
            )
            runner = V6PilotRunner(
                coordinator=coord_client,
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
                clock=lambda: now,
                sleeper=lambda _s: None,
                broker_fence_verifier=lambda proof: {
                    "repository_id": REPO_ID,
                    "pull_request": PR_NUMBER,
                    "pr_head_sha": head_sha,
                    "pr_state": "open",
                    "active_writer_epoch": coord_store.lease_epoch,
                    "active_run_id": proof.run_id,
                    "active_run_attempt": proof.run_attempt,
                    "run_status": "in_progress",
                    "verified_by_broker": True,
                },
            )
            ci_receipts = (
                ci_override
                if ci_override is not None
                else [_ci_receipt(head_sha, base_sha)]
            )
            op_id = f"v6:{REPO_ID}:{PR_NUMBER}:{head_sha[:12]}:pr_review_publish"
            run_cfg = V6PilotRunConfig(
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=head_sha,
                operation_id=op_id,
                capabilities=("review_publish", "check_publish", "thread_resolve"),
                run_id=7001,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                analyze_fresh_pr=True,
                require_published_verdict=True,
                base_sha=base_sha if pass_base_sha else None,
                workflow_operation=WorkflowOperation(
                    head_sha=head_sha,
                    operation="review",
                    verify=lambda: None,
                    base_sha=base_sha if pass_base_sha else None,
                    review_author={"login": "alice", "id": 9001, "type": "User"},
                ),
                policy_root=policy_root,
                policy_digest=policy_sha,
                configuration_digest=config_sha,
                fresh_analysis_context_loader=lambda: context,
                delivery_integrity_contract=(
                    _contract(inv) if include_contract else None
                ),
                delivery_integrity_repo_path=repo if pass_repo_path else None,
                delivery_integrity_claims=claims,
                delivery_integrity_ci_receipts=ci_receipts,
            )
            if stop_before_publish:
                with patch(
                    "review_sensei_github.v6_recovery_engine.engine_delivery._plan_review_and_detail_comments",
                    side_effect=ReviewInputError(
                        "Synthetic interruption after saving the result",
                        diagnostic="fixture_prepublication_hold",
                    ),
                ):
                    outcome = runner.run(run_cfg)
            else:
                outcome = runner.run(run_cfg)
            reviews_after_first = len(pr.reviews)
            checks_after_first = len(pr.check_runs)
            calls_after_first = service.calls

            replay_outcome = None
            if replay:
                replay_cfg = replace(run_cfg, run_id=7002)
                if replay_without_author:
                    replay_cfg = replace(
                        replay_cfg,
                        workflow_operation=replace(
                            run_cfg.workflow_operation, review_author=None
                        ),
                    )
                if replay_ci_failure:
                    replay_cfg = replace(
                        replay_cfg,
                        delivery_integrity_ci_receipts=(
                            _ci_receipt(head_sha, base_sha, conclusion="failure"),
                        ),
                    )
                if replay_revision is not None:
                    replay_cfg = replace(
                        replay_cfg,
                        delivery_integrity_contract={
                            **_contract(inv),
                            "revision": replay_revision,
                        },
                    )
                replay_outcome = runner.run(replay_cfg)
            return {
                "outcome": outcome,
                "replay_outcome": replay_outcome,
                "pr": pr,
                "calls_first": calls_after_first,
                "calls_total": service.calls,
                "reviews_first": reviews_after_first,
                "checks_first": checks_after_first,
                "head_sha": head_sha,
                "base_sha": base_sha,
            }

    def test_01_clean_candidate_approves_and_replays_without_duplicates(self) -> None:
        res = self._run_hosted(replay=True)
        outcome = res["outcome"]
        replay = res["replay_outcome"]
        pr = res["pr"]
        self.assertEqual(outcome.status, "completed")
        self.assertEqual(outcome.check_conclusion, "success")
        self.assertIsNotNone(outcome.approval_review_id)
        self.assertIsNotNone(outcome.delivery_integrity)
        assert outcome.delivery_integrity is not None
        self.assertEqual(outcome.delivery_integrity["verdict"], "supported")
        self.assertTrue(outcome.delivery_integrity["approval_eligible"])
        self.assertIn(
            outcome.delivery_integrity["assessment_sha256"],
            pr.reviews[0]["body"],
        )
        self.assertTrue(any(r["state"] == "APPROVED" for r in pr.reviews))
        # Replay produces zero duplicate model calls and zero duplicate GitHub writes.
        self.assertEqual(replay.status, "completed")
        assert isinstance(replay.recovery_outcome, RecoveryCompleted)
        self.assertTrue(replay.recovery_outcome.reconciled_from_existing_effect)
        self.assertEqual(replay.delivery_integrity, outcome.delivery_integrity)
        self.assertEqual(res["calls_total"], res["calls_first"])
        self.assertEqual(len(pr.reviews), res["reviews_first"])
        self.assertEqual(len(pr.check_runs), res["checks_first"])

    def test_saved_assessment_published_after_interruption_restores_summary(
        self,
    ) -> None:
        res = self._run_hosted(replay=True, stop_before_publish=True)
        self.assertEqual(res["outcome"].status, "hold")
        self.assertEqual(res["reviews_first"], 0)
        self.assertEqual(res["calls_first"], 1)
        replay = res["replay_outcome"]
        self.assertEqual(replay.status, "completed")
        self.assertEqual(replay.published_review_verdict, 0)
        self.assertEqual(replay.model_calls_started, 0)
        self.assertEqual(replay.operation_model_calls_total, 1)
        self.assertEqual(res["calls_total"], 1)
        self.assertIsNotNone(replay.delivery_integrity)
        self.assertEqual(replay.delivery_integrity["verdict"], "supported")
        self.assertIn(
            replay.delivery_integrity["assessment_sha256"], res["pr"].reviews[0]["body"]
        )

    def test_interrupted_result_revalidates_ci_before_publication(self) -> None:
        # The no-author branch cannot auto-approve, but it still needs a
        # matching assessment before publishing even a COMMENT.
        for without_author in (True, False):
            with self.subTest(without_author=without_author):
                res = self._run_hosted(
                    replay=True,
                    stop_before_publish=True,
                    replay_ci_failure=True,
                    replay_without_author=without_author,
                )
                self.assertEqual(res["outcome"].status, "hold")
                self.assertEqual(res["reviews_first"], 0)
                replay = res["replay_outcome"]
                self.assertEqual(replay.status, "hold")
                self.assertEqual(
                    replay.diagnostic, "v6_delivery_integrity_inputs_changed"
                )
                self.assertIsNone(replay.delivery_integrity)
                self.assertIsNone(replay.published_review_verdict)
                self.assertIsNone(replay.approval_review_id)
                self.assertEqual(replay.model_calls_started, 0)
                self.assertEqual(res["calls_total"], 1)
                self.assertEqual(res["pr"].reviews, [])

    def test_local_replay_holds_when_the_contract_changes(self) -> None:
        res = self._run_hosted(replay=True, replay_revision=2)
        self.assertEqual(res["outcome"].status, "completed")
        replay = res["replay_outcome"]
        self.assertEqual(replay.status, "hold")
        self.assertEqual(replay.diagnostic, "v6_delivery_integrity_inputs_changed")
        self.assertIsNone(replay.delivery_integrity)
        self.assertEqual(res["calls_total"], res["calls_first"])
        self.assertEqual(len(res["pr"].reviews), res["reviews_first"])

    def test_02_missing_criterion_requests_changes_without_approval(self) -> None:
        res = self._run_hosted(omit_requirement=True)
        outcome = res["outcome"]
        pr = res["pr"]
        self.assertEqual(outcome.check_conclusion, "failure")
        self.assertIsNone(outcome.approval_review_id)
        self.assertFalse(any(r["state"] == "APPROVED" for r in pr.reviews))
        self.assertEqual(pr.reviews[0]["state"], "CHANGES_REQUESTED")
        self.assertIn(r"Delivery integrity \[missing\]", pr.reviews[0]["body"])
        self.assertIn("lens: Delivery Integrity", pr.reviews[0]["body"])
        assert outcome.delivery_integrity is not None
        self.assertEqual(outcome.delivery_integrity["verdict"], "changes_requested")
        self.assertFalse(outcome.delivery_integrity["approval_eligible"])

    def test_03_out_of_scope_change_requests_changes_without_approval(self) -> None:
        res = self._run_hosted(extra_out_of_scope=True)
        outcome = res["outcome"]
        pr = res["pr"]
        self.assertEqual(outcome.check_conclusion, "failure")
        self.assertIsNone(outcome.approval_review_id)
        self.assertEqual(pr.reviews[0]["state"], "CHANGES_REQUESTED")
        assert outcome.delivery_integrity is not None
        self.assertEqual(outcome.delivery_integrity["verdict"], "changes_requested")

    def test_04_false_completion_claim_requests_changes(self) -> None:
        res = self._run_hosted(
            omit_requirement=True,
            claims=(
                {
                    "claim_id": "CLM-1",
                    "source": "pr_body",
                    "requirement_id": "REQ-1",
                    "text": "Implemented title trimming and verified tests pass.",
                    "asserted_status": "implemented",
                },
            ),
        )
        outcome = res["outcome"]
        pr = res["pr"]
        self.assertEqual(outcome.check_conclusion, "failure")
        self.assertIsNone(outcome.approval_review_id)
        self.assertEqual(pr.reviews[0]["state"], "CHANGES_REQUESTED")
        self.assertIn("CLM-1", pr.reviews[0]["body"])

    def test_05_wrong_subject_swapped_receipt_requests_changes(self) -> None:
        res = self._run_hosted(
            ci_override=[_ci_receipt("deadbeef" * 5, "0" * 40)],
        )
        outcome = res["outcome"]
        pr = res["pr"]
        self.assertEqual(outcome.check_conclusion, "failure")
        self.assertIsNone(outcome.approval_review_id)
        self.assertEqual(pr.reviews[0]["state"], "CHANGES_REQUESTED")

    def test_06_skipped_mandatory_check_requests_changes(self) -> None:
        res = self._run_hosted(
            ci_override=[
                {
                    "check_id": "ci-unit",
                    "name": "ci-unit",
                    "repository": REPOSITORY,
                    "status": "completed",
                    "conclusion": "skipped",
                    "receipt_ref": "ci:unit:skipped",
                }
            ],
        )
        outcome = res["outcome"]
        pr = res["pr"]
        self.assertEqual(outcome.check_conclusion, "failure")
        self.assertIsNone(outcome.approval_review_id)
        self.assertEqual(pr.reviews[0]["state"], "CHANGES_REQUESTED")

    def test_07_incomplete_primary_coverage_fails_closed(self) -> None:
        res = self._run_hosted(review_status="partial")
        outcome = res["outcome"]
        pr = res["pr"]
        self.assertNotEqual(outcome.check_conclusion, "success")
        self.assertIsNone(outcome.approval_review_id)
        self.assertIsNone(outcome.delivery_integrity)
        self.assertEqual(pr.reviews, [])
        self.assertFalse(any(r["state"] == "APPROVED" for r in pr.reviews))
        self.assertEqual(outcome.status, "hold")
        self.assertFalse(outcome.lease_released)

    def test_08_missing_repo_path_fails_closed(self) -> None:
        res = self._run_hosted(pass_repo_path=False)
        outcome = res["outcome"]
        self.assertEqual(outcome.status, "hold")
        self.assertIsInstance(outcome.recovery_outcome, RecoveryHold)
        self.assertFalse(outcome.lease_released)
        self.assertEqual(outcome.diagnostic, "v6_delivery_integrity_inputs_missing")
        self.assertIsNone(outcome.approval_review_id)

    def test_09_disabled_without_contract_leaves_default_unchanged(self) -> None:
        res = self._run_hosted(include_contract=False)
        outcome = res["outcome"]
        self.assertEqual(outcome.status, "completed")
        self.assertIsNone(outcome.delivery_integrity)

    def test_10_deletion_only_out_of_scope_change_anchors_to_old_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "hosted-del-repo"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Test")
            _git(repo, "config", "user.email", "test@example.com")
            (repo / "src").mkdir()
            (repo / "src/obsolete.py").write_text("VALUE = 1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            (repo / "src/obsolete.py").unlink()
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "delete obsolete")
            head_sha = _git(repo, "rev-parse", "HEAD")
            diff_text = subprocess.run(
                ["git", "-C", str(repo), "diff", base_sha, head_sha],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            policy_root = _auto_approve_config_root(root)
            policy_sha = hashlib.sha256(
                (policy_root / ".reviewsensei.yml").read_bytes()
            ).hexdigest()
            config_sha = canonical_sha256({"reviews": "auto-approve"})
            diff_bytes_sha = hashlib.sha256(diff_text.encode("utf-8")).hexdigest()
            analyzed = analyze_diff(diff_text)
            batch_hunks = tuple(
                f"{h.new_path or h.old_path}#h{h.index}" for h in analyzed.hunk_records
            )
            file_inventory = [
                {
                    "path": "src/obsolete.py",
                    "status": "removed",
                    "hunk_ids": list(batch_hunks),
                }
            ]
            batch = V6PlannedBatch(
                batch_id=f"batch-000-{diff_bytes_sha[:12]}",
                diff_text=diff_text,
                diff_sha256=diff_bytes_sha,
                prompt_bytes=len(diff_text.encode("utf-8")),
                paths=("src/obsolete.py",),
                primary_hunk_ids=batch_hunks,
                parent_hunk_ids=batch_hunks,
            )
            service = _CountingPrimaryService(
                review_status="complete",
                changed_paths=("src/obsolete.py",),
                hunk_ids=batch_hunks,
            )
            context = V6FreshAnalysisContext(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                pr_title="Delete obsolete module",
                base_sha=base_sha,
                merge_base_sha=base_sha,
                head_sha=head_sha,
                inventory_sha256=canonical_sha256(file_inventory),
                inventory=tuple(file_inventory),
                non_text_changes=(),
                policy_digest=policy_sha,
                configuration_digest=config_sha,
                max_provider_calls=8,
                planned_batches=(batch,),
                all_expected_hunk_ids=batch_hunks,
                sub_hunks_by_parent={},
                combined_diff_sha256=diff_bytes_sha,
                provider_name="fake",
                model_name="fake-primary",
                service=service,
                repository_id=REPO_ID,
            )
            now = 1_764_200_000.0
            pr = _SimulatedPRSurface(
                head_sha=head_sha,
                enable_v6_post_delivery_graphql=True,
            )
            pr.base_sha = base_sha
            pr.native_review_diff = diff_text
            coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
            coord_store.live_head_sha = head_sha
            runner = V6PilotRunner(
                coordinator=V6CoordinatorClient(
                    base_url="https://coordinator.invalid",
                    oidc_token_provider=lambda: "oidc-jwt-token",
                    opener=coord_store.opener,
                    clock=lambda: now,
                ),
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
                clock=lambda: now,
                sleeper=lambda _s: None,
                broker_fence_verifier=lambda proof: {
                    "repository_id": REPO_ID,
                    "pull_request": PR_NUMBER,
                    "pr_head_sha": head_sha,
                    "pr_state": "open",
                    "active_writer_epoch": coord_store.lease_epoch,
                    "active_run_id": proof.run_id,
                    "active_run_attempt": proof.run_attempt,
                    "run_status": "in_progress",
                    "verified_by_broker": True,
                },
            )
            outcome = runner.run(
                V6PilotRunConfig(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=head_sha,
                    operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{head_sha[:12]}:pr_review_publish",
                    capabilities=("review_publish", "check_publish", "thread_resolve"),
                    run_id=7001,
                    run_attempt=1,
                    workflow_sha=WORKFLOW_SHA,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    analyze_fresh_pr=True,
                    require_published_verdict=True,
                    base_sha=base_sha,
                    workflow_operation=WorkflowOperation(
                        head_sha=head_sha,
                        operation="review",
                        verify=lambda: None,
                        base_sha=base_sha,
                        review_author={"login": "alice", "id": 9001, "type": "User"},
                    ),
                    policy_root=policy_root,
                    policy_digest=policy_sha,
                    configuration_digest=config_sha,
                    fresh_analysis_context_loader=lambda: context,
                    delivery_integrity_contract=_contract(inv),
                    delivery_integrity_repo_path=repo,
                    delivery_integrity_ci_receipts=[_ci_receipt(head_sha, base_sha)],
                )
            )
            self.assertEqual(outcome.check_conclusion, "failure")
            self.assertIsNone(outcome.approval_review_id)
            self.assertEqual(pr.reviews[0]["state"], "CHANGES_REQUESTED")
            assert outcome.delivery_integrity is not None
            self.assertEqual(outcome.delivery_integrity["verdict"], "changes_requested")
            self.assertFalse(outcome.delivery_integrity["approval_eligible"])

    def test_11_native_receipt_blocks_on_primary_finding_and_corrupt_decision_pass(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha, head_sha, _ = _make_git_repo(Path(tmp))
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            blocked_result = ReviewResult(
                summary="Found defect.",
                comments=(
                    ReviewComment(
                        path="src/titles.py",
                        line=2,
                        body="Blocking defect.",
                        blocking=True,
                        severity="high",
                        category="correctness",
                        side="RIGHT",
                        effective_blocking=True,
                    ),
                ),
                model="fake-primary",
                provider="fake",
                review_status="complete",
            )
            receipt, cov_ok, blocking = _native_review_receipt_from_result(
                blocked_result,
                inventory=inv,
                operation_id="op-blocked",
            )
            self.assertTrue(cov_ok)
            self.assertEqual(blocking, 1)
            self.assertEqual(receipt["verdict"], "changes_requested")
            self.assertEqual(receipt["verification"]["status"], "failed")
            _, summary = apply_v6_delivery_integrity_to_review(
                blocked_result,
                repository=REPOSITORY,
                base_sha=base_sha,
                head_sha=head_sha,
                repo_path=repo,
                contract=_contract(inv),
                operation_id="op-blocked",
                ci_receipts=[_ci_receipt(head_sha, base_sha)],
            )
            self.assertFalse(summary["approval_eligible"])

            corrupt_result = ReviewResult(
                summary="Corrupt decision pass.",
                comments=(),
                model="fake-primary",
                provider="fake",
                review_status="complete",
            )
            object.__setattr__(corrupt_result, "decision_pass", "not-a-mapping")
            corrupt_receipt, corrupt_cov_ok, _ = _native_review_receipt_from_result(
                corrupt_result,
                inventory=inv,
                operation_id="op-corrupt",
            )
            self.assertFalse(corrupt_cov_ok)
            self.assertEqual(corrupt_receipt["verification"]["status"], "incomplete")
            self.assertIsNone(corrupt_receipt["verification"]["decisions_sha256"])

    def test_12_replay_extraction_rejects_unanchored_mismatched_and_conflicting_bodies(
        self,
    ) -> None:
        sha_a = "a" * 64
        sha_b = "b" * 64
        head = "1" * 40
        op = "v6:101:12:111111111111:pr_review_publish"
        line = (
            f"Delivery integrity: supported "
            f"(assessment_sha256={sha_a}, receipt=sensei.review.stage-receipt/1.0, "
            f"receipt_sha256={sha_a}, blocking=0, coverage_complete=true, approval_eligible=true)."
        )
        trailer = f"\n\n<!-- reviewsensei:v6:effect op={op} sha256={sha_a} -->"
        valid = {"commit_id": head, "body": line + trailer}

        parsed = extract_v6_delivery_integrity_summary(
            [valid], expected_operation_id=op, expected_head_sha=head
        )
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["verdict"], "supported")
        self.assertTrue(parsed["approval_eligible"])

        # Missing effect trailer (e.g., human-crafted text) -> rejected.
        self.assertIsNone(
            extract_v6_delivery_integrity_summary(
                [{"commit_id": head, "body": line}],
                expected_operation_id=op,
                expected_head_sha=head,
            )
        )
        # Mismatched commit_id -> rejected.
        self.assertIsNone(
            extract_v6_delivery_integrity_summary(
                [{"commit_id": "2" * 40, "body": line + trailer}],
                expected_operation_id=op,
                expected_head_sha=head,
            )
        )
        # Mismatched operation_id -> rejected.
        self.assertIsNone(
            extract_v6_delivery_integrity_summary(
                [valid],
                expected_operation_id="v6:101:12:other:pr_review_publish",
                expected_head_sha=head,
            )
        )
        # Unknown verdict token -> rejected.
        bad_verdict = line.replace("supported", "fabricated")
        self.assertIsNone(
            extract_v6_delivery_integrity_summary(
                [{"commit_id": head, "body": bad_verdict + trailer}],
                expected_operation_id=op,
                expected_head_sha=head,
            )
        )
        # Multiple conflicting lines in one body -> rejected.
        alt_line = (
            f"Delivery integrity: changes_requested — 1 blocking finding(s) "
            f"(assessment_sha256={sha_b}, receipt=sensei.review.stage-receipt/1.0, "
            f"receipt_sha256={sha_b}, blocking=1, coverage_complete=true, approval_eligible=false)."
        )
        self.assertIsNone(
            extract_v6_delivery_integrity_summary(
                [{"commit_id": head, "body": line + "\n" + alt_line + trailer}],
                expected_operation_id=op,
                expected_head_sha=head,
            )
        )
        # Conflicting payloads -> rejected.
        self.assertIsNone(
            extract_v6_delivery_integrity_summary(
                [valid, {"commit_id": head, "body": alt_line + trailer}],
                expected_operation_id=op,
                expected_head_sha=head,
            )
        )

    def test_13_v6_pilot_cli_wires_delivery_integrity_flags_and_rejects_bad_json(
        self,
    ) -> None:
        import json
        import os
        from unittest.mock import patch

        from review_sensei_github.v6_pilot_runner import run_v6_pilot_cli

        from review_sensei.errors import ReviewInputError

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base_sha, head_sha, _ = _make_git_repo(root)
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            contract_path = root / "contract.json"
            contract_path.write_text(json.dumps(_contract(inv)), encoding="utf-8")
            claims_path = root / "claims.json"
            claims_path.write_text("[]", encoding="utf-8")
            ci_path = root / "ci.json"
            ci_path.write_text(
                json.dumps([_ci_receipt(head_sha, base_sha)]), encoding="utf-8"
            )
            captured: dict[str, Any] = {}

            def _fake_run(config: Any, **_kwargs: Any) -> Any:
                captured["config"] = config
                from review_sensei_github.v6_pilot_runner import V6PilotRunOutcome

                return V6PilotRunOutcome(
                    status="completed",
                    slot_key="slot",
                    coordinator_state="IDLE",
                    generation=1,
                    lease_epoch=1,
                    recovery_outcome=None,
                    takeover_reconciliation=None,
                    diagnostic=None,
                    lease_released=True,
                )

            argv = [
                "--repository",
                REPOSITORY,
                "--repository-id",
                str(REPO_ID),
                "--pull-request",
                str(PR_NUMBER),
                "--head-sha",
                head_sha,
                "--delivery-integrity-contract",
                str(contract_path),
                "--delivery-integrity-repo-path",
                str(repo),
                "--delivery-integrity-claims",
                str(claims_path),
                "--delivery-integrity-ci-receipts",
                str(ci_path),
            ]
            with (
                patch.dict(os.environ, {"GITHUB_TOKEN": "tok"}, clear=False),
                patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_pilot",
                    side_effect=_fake_run,
                ),
            ):
                rc = run_v6_pilot_cli(argv)
            self.assertEqual(rc, 0)
            cfg = captured["config"]
            self.assertEqual(
                cfg.delivery_integrity_contract["contract_id"], "hosted-v6-contract-1"
            )
            self.assertEqual(cfg.delivery_integrity_repo_path, repo)
            self.assertEqual(len(cfg.delivery_integrity_ci_receipts), 1)
            self.assertEqual(cfg.delivery_integrity_claims, ())

            bad_contract = root / "bad.json"
            bad_contract.write_text('["not-an-object"]', encoding="utf-8")
            with (
                patch.dict(os.environ, {"GITHUB_TOKEN": "tok"}, clear=False),
                self.assertRaises(ReviewInputError) as ctx,
            ):
                run_v6_pilot_cli(
                    [
                        "--repository",
                        REPOSITORY,
                        "--repository-id",
                        str(REPO_ID),
                        "--pull-request",
                        str(PR_NUMBER),
                        "--head-sha",
                        head_sha,
                        "--delivery-integrity-contract",
                        str(bad_contract),
                    ]
                )
            self.assertEqual(
                ctx.exception.diagnostic, "v6_delivery_integrity_invalid_cli_input"
            )


class V6HostedGitHubAPIDeliveryIntegrityTests(unittest.TestCase):
    """End-to-end hosted workflow path without PR-head checkout (#864)."""

    def _run_api_hosted(
        self,
        *,
        omit_requirement: bool = False,
        extra_out_of_scope: bool = False,
        claims: tuple[dict[str, Any], ...] = (),
        caller_ci_receipts: tuple[dict[str, Any], ...] = (),
        check_runs: list[dict[str, Any]] | None = None,
        check_runs_total: int | None = None,
        live_head_override: str | None = None,
        changed_files_override: int | None = None,
        extra_compare_files: int = 0,
        replay: bool = False,
        enable_on_replay: bool = False,
        stale_contract: bool = False,
        throttle_first_check_read: bool = False,
        interrupt_first_finalization: bool = False,
        fail_ci_after_review: bool = False,
        replay_checks: Callable[[list[dict[str, Any]]], None] | None = None,
        replay_inputs: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base_sha, head_sha, diff_text = _make_git_repo(
                root,
                extra_out_of_scope=extra_out_of_scope,
                omit_requirement=omit_requirement,
            )
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            policy_root = _auto_approve_config_root(root)
            policy_sha = hashlib.sha256(
                (policy_root / ".reviewsensei.yml").read_bytes()
            ).hexdigest()
            config_sha = canonical_sha256({"reviews": "auto-approve"})
            diff_bytes_sha = hashlib.sha256(diff_text.encode("utf-8")).hexdigest()
            changed_paths = tuple(
                sorted(
                    {
                        entry["new_path"]
                        for entry in inv["entries"]
                        if isinstance(entry.get("new_path"), str)
                    }
                )
            )
            analyzed = analyze_diff(diff_text)
            batch_hunks = tuple(
                f"{h.new_path or h.old_path}#h{h.index}" for h in analyzed.hunk_records
            )
            batch = V6PlannedBatch(
                batch_id=f"batch-000-{diff_bytes_sha[:12]}",
                diff_text=diff_text,
                diff_sha256=diff_bytes_sha,
                prompt_bytes=len(diff_text.encode("utf-8")),
                paths=changed_paths,
                primary_hunk_ids=batch_hunks,
                parent_hunk_ids=batch_hunks,
            )
            service = _CountingPrimaryService(
                review_status="complete",
                changed_paths=changed_paths,
                hunk_ids=batch_hunks,
            )
            file_inventory = [
                {
                    "path": p,
                    "status": "modified",
                    "hunk_ids": [h for h in batch_hunks if h.startswith(f"{p}#")],
                }
                for p in changed_paths
            ]
            context = V6FreshAnalysisContext(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                pr_title="Normalize titles",
                base_sha=base_sha,
                merge_base_sha=base_sha,
                head_sha=head_sha,
                inventory_sha256=canonical_sha256(file_inventory),
                inventory=tuple(file_inventory),
                non_text_changes=(),
                policy_digest=policy_sha,
                configuration_digest=config_sha,
                max_provider_calls=8,
                planned_batches=(batch,),
                all_expected_hunk_ids=batch_hunks,
                sub_hunks_by_parent={},
                combined_diff_sha256=diff_bytes_sha,
                provider_name="fake",
                model_name="fake-primary",
                service=service,
                repository_id=REPO_ID,
            )
            now = 1_764_200_000.0
            pr = _SimulatedPRSurface(
                head_sha=head_sha,
                enable_v6_post_delivery_graphql=True,
            )
            pr.base_sha = base_sha
            pr.native_review_diff = diff_text

            compare_files: list[dict[str, Any]] = []
            for entry in inv["entries"]:
                path = entry["new_path"] or entry["old_path"]
                status_map = {
                    "A": "added",
                    "M": "modified",
                    "D": "removed",
                    "R": "renamed",
                    "C": "copied",
                }
                item: dict[str, Any] = {
                    "filename": path,
                    "status": status_map.get(entry["status"], "modified"),
                    "sha": entry["new_oid"]
                    if entry["status"] != "D"
                    else entry["old_oid"],
                    "changes": 1 if entry["content_changed"] else 0,
                    "patch": "@@ -1 +1 @@\n-a\n+b"
                    if entry["content_changed"]
                    else None,
                }
                if entry["status"] in {"R", "C"} and entry["old_path"]:
                    item["previous_filename"] = entry["old_path"]
                compare_files.append(item)
            for idx in range(extra_compare_files):
                compare_files.append(
                    {
                        "filename": f"extra/file_{idx}.py",
                        "status": "added",
                        "sha": f"{idx:040x}",
                        "changes": 1,
                        "patch": "@@ -0,0 +1 @@\n+x",
                    }
                )

            effective_check_runs = (
                check_runs
                if check_runs is not None
                else [
                    {
                        "id": 9001,
                        "name": "ci-unit",
                        "head_sha": head_sha,
                        "status": "completed",
                        "conclusion": "success",
                        "app": {"id": 15368, "slug": "github-actions"},
                    },
                    {
                        "id": 9002,
                        "name": "ReviewSensei",
                        "head_sha": head_sha,
                        "status": "completed",
                        "conclusion": "success",
                        "app": {"id": APP_ID, "slug": "reviewsensei"},
                    },
                    {
                        "id": 9004,
                        "name": "ci-lint",
                        "head_sha": head_sha,
                        "status": "completed",
                        "conclusion": "success",
                        "app": {"id": 15368, "slug": "github-actions"},
                    },
                ]
            )
            effective_total = (
                check_runs_total
                if check_runs_total is not None
                else len(effective_check_runs)
            )
            base_handle_wf = pr.handle_wf

            base_tree_sha = _git(repo, "rev-parse", f"{inv['merge_base_sha']}^{{tree}}")
            base_tree_entries: list[dict[str, str]] = []
            head_tree_entries: list[dict[str, str]] = []
            for entry in inv["entries"]:
                if entry["old_path"] is not None:
                    base_tree_entries.append(
                        {
                            "path": entry["old_path"],
                            "mode": entry["old_mode"],
                            "type": "blob",
                            "sha": entry["old_oid"],
                        }
                    )
                if entry["new_path"] is not None:
                    head_tree_entries.append(
                        {
                            "path": entry["new_path"],
                            "mode": entry["new_mode"],
                            "type": "blob",
                            "sha": entry["new_oid"],
                        }
                    )

            evidence_reads = 0

            def _handle_wf(call: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
                method = call["method"]
                path = call["path"]
                headers = call.get("headers") or {}
                if (
                    method == "GET"
                    and path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}"
                ):
                    base_status, base_headers, base_body = base_handle_wf(call)
                    merged = dict(base_body) if isinstance(base_body, dict) else {}
                    merged["number"] = PR_NUMBER
                    merged["state"] = "open"
                    base_obj = dict(merged.get("base") or {})
                    base_obj["sha"] = base_sha
                    merged["base"] = base_obj
                    head_obj = dict(merged.get("head") or {})
                    head_obj["sha"] = live_head_override or head_sha
                    merged["head"] = head_obj
                    merged["changed_files"] = (
                        changed_files_override
                        if changed_files_override is not None
                        else len(inv["entries"])
                    )
                    return (base_status, base_headers, merged)
                if (
                    method == "GET"
                    and path
                    == f"/repos/{OWNER}/{REPO}/git/commits/{inv['merge_base_sha']}"
                ):
                    return (
                        200,
                        {},
                        {"sha": inv["merge_base_sha"], "tree": {"sha": base_tree_sha}},
                    )
                if (
                    method == "GET"
                    and path == f"/repos/{OWNER}/{REPO}/git/commits/{head_sha}"
                ):
                    return (
                        200,
                        {},
                        {"sha": head_sha, "tree": {"sha": inv["head_tree_sha"]}},
                    )
                if (
                    method == "GET"
                    and path
                    == f"/repos/{OWNER}/{REPO}/git/trees/{base_tree_sha}?recursive=1"
                ):
                    return (
                        200,
                        {},
                        {
                            "sha": base_tree_sha,
                            "truncated": False,
                            "tree": base_tree_entries,
                        },
                    )
                if (
                    method == "GET"
                    and path
                    == f"/repos/{OWNER}/{REPO}/git/trees/{inv['head_tree_sha']}?recursive=1"
                ):
                    return (
                        200,
                        {},
                        {
                            "sha": inv["head_tree_sha"],
                            "truncated": False,
                            "tree": head_tree_entries,
                        },
                    )
                if (
                    method == "GET"
                    and path == f"/repos/{OWNER}/{REPO}/compare/{base_sha}...{head_sha}"
                ):
                    accept = headers.get("Accept", "")
                    if "diff" in accept:
                        return (200, {}, diff_text)
                    return (
                        200,
                        {},
                        {
                            "merge_base_commit": {"sha": inv["merge_base_sha"]},
                            "files": compare_files,
                        },
                    )
                if method == "GET" and path.startswith(
                    f"/repos/{OWNER}/{REPO}/commits/{head_sha}/check-runs"
                ):
                    nonlocal throttle_first_check_read, evidence_reads
                    # Native check reconciliation uses a separate query
                    # restricted to the App and check name.
                    reading_evidence = (
                        "filter=all" in path and "check_name=" not in path
                    )
                    if reading_evidence:
                        evidence_reads += 1
                    if fail_ci_after_review and pr.reviews and reading_evidence:
                        effective_check_runs[0]["conclusion"] = "failure"
                    if throttle_first_check_read and reading_evidence:
                        throttle_first_check_read = False
                        return (
                            429,
                            {"Retry-After": "300"},
                            {"message": "rate limit exceeded"},
                        )
                    if check_runs_total is not None:
                        return (
                            200,
                            {},
                            {
                                "total_count": effective_total,
                                "check_runs": effective_check_runs,
                            },
                        )
                    base_status, base_headers, base_body = base_handle_wf(call)
                    published_runs = (
                        list(base_body.get("check_runs", []))
                        if isinstance(base_body, dict)
                        else []
                    )
                    seen_ids = {
                        r.get("id")
                        for r in published_runs
                        if isinstance(r, dict) and r.get("id") is not None
                    }
                    combined = list(published_runs) + [
                        r for r in effective_check_runs if r.get("id") not in seen_ids
                    ]
                    return (
                        base_status,
                        base_headers,
                        {
                            "total_count": len(combined),
                            "check_runs": combined,
                        },
                    )
                return base_handle_wf(call)

            coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
            coord_store.live_head_sha = head_sha
            coord_client = V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "oidc-jwt-token",
                opener=coord_store.opener,
                clock=lambda: now,
            )
            runner = V6PilotRunner(
                coordinator=coord_client,
                workflow_token_transport=_ScriptedTransport(_handle_wf),
                app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
                clock=lambda: now,
                sleeper=lambda _s: None,
                broker_fence_verifier=lambda proof: {
                    "repository_id": REPO_ID,
                    "pull_request": PR_NUMBER,
                    "pr_head_sha": head_sha,
                    "pr_state": "open",
                    "active_writer_epoch": coord_store.lease_epoch,
                    "active_run_id": proof.run_id,
                    "active_run_attempt": proof.run_attempt,
                    "run_status": "in_progress",
                    "verified_by_broker": True,
                },
            )
            op_id = f"v6:{REPO_ID}:{PR_NUMBER}:{head_sha[:12]}:pr_review_publish"
            run_cfg = V6PilotRunConfig(
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=head_sha,
                operation_id=op_id,
                capabilities=("review_publish", "check_publish", "thread_resolve"),
                run_id=7001,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                analyze_fresh_pr=True,
                require_published_verdict=True,
                base_sha=base_sha,
                workflow_operation=WorkflowOperation(
                    head_sha=head_sha,
                    operation="review",
                    verify=lambda: None,
                    base_sha=base_sha,
                    review_author={"login": "alice", "id": 9001, "type": "User"},
                ),
                policy_root=policy_root,
                policy_digest=policy_sha,
                configuration_digest=config_sha,
                fresh_analysis_context_loader=lambda: context,
                delivery_integrity_contract=_contract(
                    {**inv, "head_sha": base_sha} if stale_contract else inv
                ),
                delivery_integrity_repo_path=None,
                delivery_integrity_use_github_api=True,
                delivery_integrity_claims=claims,
                delivery_integrity_ci_receipts=caller_ci_receipts,
            )
            first_config = (
                replace(run_cfg, delivery_integrity_contract=None)
                if enable_on_replay
                else run_cfg
            )
            if interrupt_first_finalization:
                with patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_post_delivery",
                    side_effect=OSError("Synthetic finalization failure"),
                ):
                    outcome = runner.run(first_config)
            else:
                outcome = runner.run(first_config)
            reviews_after_first = len(pr.reviews)
            checks_after_first = len(pr.check_runs)
            calls_after_first = service.calls
            replay_outcome = None
            if replay:
                if replay_checks is not None:
                    replay_checks(effective_check_runs)
                replay_cfg = replace(run_cfg, run_id=7002, **(replay_inputs or {}))
                replay_outcome = runner.run(replay_cfg)
            return {
                "outcome": outcome,
                "replay_outcome": replay_outcome,
                "pr": pr,
                "head_sha": head_sha,
                "reviews_after_first": reviews_after_first,
                "checks_after_first": checks_after_first,
                "evidence_reads": evidence_reads,
                "calls_after_first": calls_after_first,
                "total_calls": service.calls,
            }

    def test_api_clean_candidate_approves_and_replays_without_duplicates(self) -> None:
        res = self._run_api_hosted(replay=True)
        outcome = res["outcome"]
        self.assertEqual(outcome.status, "completed")
        self.assertIsNotNone(outcome.delivery_integrity)
        self.assertEqual(outcome.delivery_integrity["verdict"], "supported")
        self.assertTrue(outcome.delivery_integrity["approval_eligible"])
        self.assertEqual(outcome.check_conclusion, "success")
        self.assertTrue(any(r["state"] == "APPROVED" for r in res["pr"].reviews))
        self.assertEqual(len(res["pr"].reviews), res["reviews_after_first"])
        self.assertEqual(len(res["pr"].check_runs), res["checks_after_first"])
        self.assertEqual(res["total_calls"], res["calls_after_first"])
        self.assertEqual(res["replay_outcome"].status, "completed")
        self.assertIsInstance(res["replay_outcome"].recovery_outcome, RecoveryCompleted)
        self.assertTrue(
            res["replay_outcome"].recovery_outcome.reconciled_from_existing_effect
        )

    def _assert_replay_held(
        self,
        res: dict[str, Any],
        diagnostic: str = "v6_delivery_integrity_inputs_changed",
    ) -> None:
        first = res["outcome"]
        replay = res["replay_outcome"]
        self.assertEqual(first.status, "completed")
        self.assertEqual(first.check_conclusion, "success")
        self.assertIsNotNone(first.approval_review_id)
        self.assertEqual(replay.status, "hold")
        self.assertEqual(replay.diagnostic, diagnostic)
        self.assertIn(diagnostic, replay.post_delivery_diagnostics)
        self.assertIsNone(replay.delivery_integrity)
        self.assertIsNone(replay.published_review_verdict)
        self.assertIsNone(replay.approval_review_id)
        self.assertEqual(replay.check_conclusion, "action_required")
        self.assertEqual(replay.check_run_id, first.check_run_id)
        self.assertEqual(len(res["pr"].check_runs), res["checks_after_first"])
        self.assertEqual(res["pr"].check_runs[0]["conclusion"], "action_required")
        self.assertEqual(replay.model_calls_started, 0)
        self.assertEqual(
            replay.operation_model_calls_total, first.operation_model_calls_total
        )
        self.assertEqual(res["total_calls"], res["calls_after_first"])
        self.assertEqual(len(res["pr"].reviews), res["reviews_after_first"])
        self.assertTrue(replay.lease_released)

    def test_api_replay_rechecks_independent_ci_before_verdict(self) -> None:
        for update in (
            {"conclusion": "failure"},
            {"conclusion": "skipped"},
            {"head_sha": "e" * 40},
            {"id": 9003},
            {"status": "in_progress", "conclusion": None},
        ):
            with self.subTest(update=update):

                def change_check(rows: list[dict[str, Any]]) -> None:
                    rows[0].update(update)

                self._assert_replay_held(
                    self._run_api_hosted(replay=True, replay_checks=change_check)
                )
        self._assert_replay_held(
            self._run_api_hosted(replay=True, replay_checks=list.clear)
        )

    def test_api_replay_rejects_unreadable_evidence_without_strict_verdict(
        self,
    ) -> None:
        def omit_name(rows: list[dict[str, Any]]) -> None:
            del rows[0]["name"]

        self._assert_replay_held(
            self._run_api_hosted(
                replay=True,
                replay_checks=omit_name,
                replay_inputs={"require_published_verdict": False},
            ),
            "v6_delivery_integrity_incomplete_ci_receipts",
        )

    def test_api_replay_ignores_order_and_the_apps_own_run(self) -> None:
        def reorder(rows: list[dict[str, Any]]) -> None:
            rows[1]["conclusion"] = "failure"
            rows.reverse()

        res = self._run_api_hosted(replay=True, replay_checks=reorder)
        first, replay = res["outcome"], res["replay_outcome"]
        self.assertEqual(replay.status, "completed")
        self.assertEqual(replay.approval_review_id, first.approval_review_id)
        self.assertEqual(replay.delivery_integrity, first.delivery_integrity)
        self.assertEqual(res["total_calls"], res["calls_after_first"])
        self.assertEqual(len(res["pr"].reviews), res["reviews_after_first"])

    def test_api_replay_needs_delivery_evidence_even_on_first_opt_in(self) -> None:
        self._assert_replay_held(
            self._run_api_hosted(replay=True, enable_on_replay=True),
            "v6_delivery_integrity_inputs_missing",
        )

    def test_non_opt_in_replay_can_read_an_integrity_bound_result(self) -> None:
        res = self._run_api_hosted(
            replay=True,
            replay_checks=list.clear,
            replay_inputs={"delivery_integrity_contract": None},
        )
        first, replay = res["outcome"], res["replay_outcome"]
        self.assertIsNotNone(first.delivery_integrity)
        self.assertEqual(replay.status, "completed")
        self.assertIsNone(replay.delivery_integrity)
        self.assertEqual(replay.check_run_id, first.check_run_id)
        self.assertIsNotNone(first.approval_review_id)
        self.assertEqual(replay.approval_review_id, first.approval_review_id)
        self.assertEqual(replay.model_calls_started, 0)
        self.assertEqual(res["total_calls"], 1)
        self.assertEqual(len(res["pr"].reviews), res["reviews_after_first"])
        self.assertEqual(len(res["pr"].check_runs), res["checks_after_first"])

    def test_api_replay_binds_current_claims_and_external_receipts(self) -> None:
        for name in ("claims", "qa_receipts", "pstack_receipts"):
            with self.subTest(name=name):
                self._assert_replay_held(
                    self._run_api_hosted(
                        replay=True,
                        replay_inputs={
                            f"delivery_integrity_{name}": ({"changed": True},)
                        },
                    )
                )

    def test_api_missing_requirement_blocks(self) -> None:
        res = self._run_api_hosted(omit_requirement=True)
        self.assertEqual(res["outcome"].status, "completed")
        self.assertEqual(
            res["outcome"].delivery_integrity["verdict"], "changes_requested"
        )
        self.assertFalse(res["outcome"].delivery_integrity["approval_eligible"])
        self.assertEqual(res["pr"].reviews[0]["state"], "CHANGES_REQUESTED")
        self.assertIn(r"Delivery integrity \[missing\]", res["pr"].reviews[0]["body"])

    def test_api_benign_out_of_scope_file_blocks(self) -> None:
        res = self._run_api_hosted(extra_out_of_scope=True)
        self.assertEqual(res["outcome"].status, "completed")
        self.assertEqual(
            res["outcome"].delivery_integrity["verdict"], "changes_requested"
        )
        self.assertFalse(res["outcome"].delivery_integrity["approval_eligible"])
        self.assertEqual(res["pr"].reviews[0]["state"], "CHANGES_REQUESTED")

    def test_api_contradicted_claim_blocks(self) -> None:
        res = self._run_api_hosted(
            omit_requirement=True,
            claims=(
                {
                    "claim_id": "CLM-1",
                    "kind": "requirement",
                    "requirement_id": "REQ-1",
                    "claimed_status": "implemented",
                    "statement": "Trimmed titles in src/titles.py.",
                },
            ),
        )
        self.assertEqual(res["outcome"].status, "completed")
        self.assertEqual(
            res["outcome"].delivery_integrity["verdict"], "changes_requested"
        )
        self.assertFalse(res["outcome"].delivery_integrity["approval_eligible"])
        self.assertEqual(res["pr"].reviews[0]["state"], "CHANGES_REQUESTED")
        self.assertIn(
            r"Delivery integrity \[contradicted\]", res["pr"].reviews[0]["body"]
        )

    def test_api_excludes_reviewsensei_own_check_run_from_ci(self) -> None:
        res = self._run_api_hosted(
            check_runs=[
                {
                    "id": 9002,
                    "name": "ReviewSensei",
                    "head_sha": "0" * 40,  # irrelevant; excluded by app id/name too
                    "status": "completed",
                    "conclusion": "success",
                    "app": {"id": APP_ID, "slug": "reviewsensei"},
                },
                {
                    "id": 9003,
                    "name": "ci-unit",
                    "head_sha": "0" * 40,  # stale head -> excluded
                    "status": "completed",
                    "conclusion": "success",
                    "app": {"id": 15368, "slug": "github-actions"},
                },
            ]
        )
        self.assertEqual(res["outcome"].status, "completed")
        self.assertFalse(res["outcome"].delivery_integrity["approval_eligible"])
        self.assertEqual(
            res["outcome"].delivery_integrity["verdict"], "changes_requested"
        )
        self.assertEqual(res["pr"].reviews[0]["state"], "CHANGES_REQUESTED")
        self.assertIn("ci-unit", res["pr"].reviews[0]["body"])

    def test_api_ignores_caller_supplied_ci_receipts(self) -> None:
        res = self._run_api_hosted(
            check_runs=[],
            caller_ci_receipts=(
                {
                    "check_id": "ci-unit",
                    "head_sha": "ignored",
                    "status": "completed",
                    "conclusion": "success",
                },
            ),
        )
        self.assertEqual(res["outcome"].status, "completed")
        self.assertFalse(res["outcome"].delivery_integrity["approval_eligible"])
        self.assertEqual(
            res["outcome"].delivery_integrity["verdict"], "changes_requested"
        )
        self.assertEqual(res["pr"].reviews[0]["state"], "CHANGES_REQUESTED")

    def test_changed_ci_between_review_and_approval_withholds_the_verdict(self) -> None:
        res = self._run_api_hosted(fail_ci_after_review=True)
        self.assertEqual(res["evidence_reads"], 2)
        out = res["outcome"]
        self.assertEqual([r["state"] for r in res["pr"].reviews], ["COMMENTED"])
        self.assertEqual(out.status, "hold")
        self.assertEqual(out.diagnostic, "v6_delivery_integrity_inputs_changed")
        self.assertIsNone(out.delivery_integrity)
        self.assertIsNone(out.published_review_verdict)
        self.assertIsNone(out.approval_review_id)
        self.assertEqual(out.check_conclusion, "action_required")
        self.assertEqual(res["total_calls"], 1)
        self.assertEqual(out.model_calls_started, 1)
        self.assertEqual(out.operation_model_calls_total, 1)
        self.assertTrue(out.lease_released)

    def test_same_runner_rechecks_evidence_after_failed_finalization(self) -> None:
        res = self._run_api_hosted(
            replay=True,
            interrupt_first_finalization=True,
            replay_checks=list.clear,
        )
        first, replay = res["outcome"], res["replay_outcome"]
        self.assertEqual(first.status, "hold")
        self.assertIn("post_delivery_unavailable", first.post_delivery_diagnostics)
        self.assertIsNone(first.delivery_integrity)
        self.assertIsNone(first.published_review_verdict)
        self.assertEqual(res["reviews_after_first"], 1)
        self.assertEqual(res["evidence_reads"], 2)
        self.assertEqual(replay.status, "hold")
        self.assertEqual(replay.diagnostic, "v6_delivery_integrity_inputs_changed")
        self.assertIsNone(replay.delivery_integrity)
        self.assertIsNone(replay.published_review_verdict)
        self.assertIsNone(replay.approval_review_id)
        self.assertEqual(replay.check_conclusion, "action_required")
        self.assertEqual(replay.model_calls_started, 0)
        self.assertEqual(res["total_calls"], 1)
        self.assertEqual([row["state"] for row in res["pr"].reviews], ["COMMENTED"])

    def test_throttled_evidence_read_preserves_provider_usage(self) -> None:
        res = self._run_api_hosted(throttle_first_check_read=True)
        self.assertEqual(res["evidence_reads"], 1)
        out = res["outcome"]
        self.assertEqual(res["total_calls"], 1)
        self.assertEqual(out.model_calls_started, 1)
        self.assertEqual(out.operation_model_calls_total, 1)
        self.assertEqual(out.status, "paused")
        self.assertTrue(out.recovery_outcome.github_throttled)
        self.assertIsNone(out.delivery_integrity)
        self.assertFalse(res["pr"].reviews)

    def test_stale_contract_stops_before_analysis(self) -> None:
        res = self._run_api_hosted(stale_contract=True)
        self.assertEqual(res["outcome"].status, "hold")
        self.assertEqual(
            res["outcome"].diagnostic, "v6_delivery_integrity_subject_mismatch"
        )
        self.assertEqual(res["total_calls"], 0)
        self.assertEqual(res["outcome"].model_calls_started, 0)
        self.assertEqual(res["outcome"].check_conclusion, "action_required")
        self.assertFalse(res["pr"].reviews)

    def test_api_head_mismatch_and_truncated_inventory_hold_fail_closed(self) -> None:
        mismatch = self._run_api_hosted(live_head_override="f" * 40)
        self.assertIsInstance(mismatch["outcome"].recovery_outcome, RecoveryHold)
        self.assertEqual(
            mismatch["outcome"].diagnostic, "v6_delivery_integrity_head_mismatch"
        )

        count_mismatch = self._run_api_hosted(changed_files_override=99)
        self.assertIsInstance(count_mismatch["outcome"].recovery_outcome, RecoveryHold)
        self.assertEqual(
            count_mismatch["outcome"].diagnostic,
            "v6_delivery_integrity_incomplete_inventory",
        )

        cap_hit = self._run_api_hosted(
            extra_compare_files=300, changed_files_override=301
        )
        self.assertIsInstance(cap_hit["outcome"].recovery_outcome, RecoveryHold)
        self.assertEqual(
            cap_hit["outcome"].diagnostic,
            "v6_delivery_integrity_incomplete_inventory",
        )

        ci_truncated = self._run_api_hosted(check_runs_total=250)
        self.assertIsInstance(ci_truncated["outcome"].recovery_outcome, RecoveryHold)
        self.assertEqual(
            ci_truncated["outcome"].diagnostic,
            "v6_delivery_integrity_incomplete_ci_receipts",
        )
        for res in (mismatch, count_mismatch, cap_hit, ci_truncated):
            out = res["outcome"]
            with self.subTest(diagnostic=out.diagnostic):
                self.assertEqual(res["total_calls"], 1)
                self.assertEqual(out.model_calls_started, res["total_calls"])
                self.assertEqual(out.operation_model_calls_total, res["total_calls"])
                self.assertFalse(out.recovery_outcome.zero_model_calls_started)
                self.assertFalse(res["pr"].reviews)

    def test_older_and_unauthenticated_receipt_formats_fail_closed(self) -> None:
        from review_sensei.delivery_integrity import (
            verify_native_ci_receipt,
            verify_native_review_receipt,
            verify_qa_verify_export_receipt,
        )

        head = "1" * 40
        base = "2" * 40
        tree = "3" * 40
        diff_sha = "4" * 64

        unauth_ci = verify_native_ci_receipt(
            {
                "check_id": "ci-unit",
                "head_sha": head,
                "status": "completed",
                "conclusion": "success",
                "authenticated": False,
            },
            expected_head_sha=head,
        )
        self.assertEqual(unauth_ci["status"], "contradicted")

        for non_bool in ("false", "true", 1, 0):
            bad_auth_ci = verify_native_ci_receipt(
                {
                    "check_id": "ci-unit",
                    "head_sha": head,
                    "status": "completed",
                    "conclusion": "success",
                    "authenticated": non_bool,
                },
                expected_head_sha=head,
            )
            self.assertEqual(bad_auth_ci["status"], "contradicted")

        legacy_ci_missing_status = verify_native_ci_receipt(
            {"check_id": "ci-unit", "head_sha": head, "conclusion": "success"},
            expected_head_sha=head,
        )
        self.assertEqual(legacy_ci_missing_status["status"], "unknown")

        legacy_qa = verify_qa_verify_export_receipt(
            {"schema": "sensei.qa/2.0", "verdict": "passed", "head_sha": head},
            build_receipt=None,
            expected_head_sha=head,
            expected_base_sha=base,
            expected_tree_sha=tree,
            expected_diff_sha256=diff_sha,
        )
        self.assertEqual(legacy_qa["status"], "unknown")

        legacy_review = verify_native_review_receipt(
            {"schema": "sensei.review/1.0", "verdict": "approved"},
            expected_base_sha=base,
            expected_merge_base_sha=base,
            expected_head_sha=head,
            expected_diff_sha256=diff_sha,
        )
        self.assertEqual(legacy_review["status"], "unknown")

    def test_stock_v6_workflow_wires_opt_in_delivery_integrity_safely(self) -> None:
        import yaml

        wf_path = (
            Path(__file__).resolve().parents[2]
            / ".github/workflows/review-sensei-v6.yml"
        )
        wf_text = wf_path.read_text(encoding="utf-8")
        data = yaml.safe_load(wf_text)
        on_section = data.get("on") if "on" in data else data[True]
        inputs = on_section["workflow_call"]["inputs"]
        for key in (
            "delivery_integrity_contract",
            "delivery_integrity_claims",
            "delivery_integrity_qa_receipts",
            "delivery_integrity_pstack_receipts",
        ):
            self.assertIn(key, inputs)
            self.assertIs(inputs[key]["required"], False)
            self.assertEqual(inputs[key]["default"], "")

        v6_job = data["jobs"]["v6"]
        for step in v6_job["steps"]:
            uses = step.get("uses", "")
            if "actions/checkout" in uses:
                ref = step.get("with", {}).get("ref", "")
                self.assertNotIn("head", ref)
                self.assertIn(
                    ref,
                    {"${{ job.workflow_sha }}", "${{ needs.plan.outputs.policy }}"},
                )
            run_script = step.get("run", "")
            self.assertNotIn("${{ inputs.delivery_integrity_", run_script)

        run_step = next(
            s for s in v6_job["steps"] if s.get("name") == "Run ReviewSensei v6 review"
        )
        self.assertIn("--delivery-integrity-github-api", run_step["run"])
        self.assertIn("DELIVERY_INTEGRITY_CONTRACT", run_step["env"])
        self.assertIn("is_symlink()", run_step["run"])
        self.assertIn("relative_to(policy_root)", run_step["run"])

    def test_v6_pilot_cli_wires_github_api_flag(self) -> None:
        import json
        import os
        from unittest.mock import patch

        from review_sensei_github.v6_pilot_runner import (
            V6PilotRunOutcome,
            run_v6_pilot_cli,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, base_sha, head_sha, _ = _make_git_repo(root)
            inv = build_git_diff_tree_inventory(
                repo, base_sha=base_sha, head_sha=head_sha
            )
            contract_path = root / "contract.json"
            contract_path.write_text(json.dumps(_contract(inv)), encoding="utf-8")
            captured: dict[str, Any] = {}

            def _fake_run(config: Any, **_kwargs: Any) -> Any:
                captured["config"] = config
                return V6PilotRunOutcome(
                    status="completed",
                    slot_key="slot",
                    coordinator_state="IDLE",
                    generation=1,
                    lease_epoch=1,
                    recovery_outcome=None,
                    takeover_reconciliation=None,
                    diagnostic=None,
                    lease_released=True,
                )

            with (
                patch.dict(os.environ, {"GITHUB_TOKEN": "tok"}, clear=False),
                patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_pilot",
                    side_effect=_fake_run,
                ),
            ):
                rc = run_v6_pilot_cli(
                    [
                        "--repository",
                        REPOSITORY,
                        "--repository-id",
                        str(REPO_ID),
                        "--pull-request",
                        str(PR_NUMBER),
                        "--head-sha",
                        head_sha,
                        "--delivery-integrity-contract",
                        str(contract_path),
                        "--delivery-integrity-github-api",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(captured["config"].delivery_integrity_use_github_api)
            self.assertIsNone(captured["config"].delivery_integrity_repo_path)

            # Symlink is rejected even when policy_root is omitted.
            sym_contract = root / "sym-contract.json"
            sym_contract.symlink_to(contract_path)
            from review_sensei.errors import ReviewInputError

            with (
                patch.dict(os.environ, {"GITHUB_TOKEN": "tok"}, clear=False),
                self.assertRaises(ReviewInputError) as sym_ctx,
            ):
                run_v6_pilot_cli(
                    [
                        "--repository",
                        REPOSITORY,
                        "--repository-id",
                        str(REPO_ID),
                        "--pull-request",
                        str(PR_NUMBER),
                        "--head-sha",
                        head_sha,
                        "--delivery-integrity-contract",
                        str(sym_contract),
                        "--delivery-integrity-github-api",
                    ]
                )
            self.assertEqual(
                sym_ctx.exception.diagnostic, "v6_delivery_integrity_invalid_cli_input"
            )

    def test_api_inventory_preserves_modes_types_and_rejects_unchanged_or_truncated_tree(
        self,
    ) -> None:
        from review_sensei_github.v6_credential_matrix import (
            GitHubEventKind,
            RepositoryVisibility,
        )
        from review_sensei_github.v6_delivery_integrity import (
            build_github_api_diff_tree_inventory,
            fetch_github_ci_receipts,
        )
        from review_sensei_github.v6_transport import DualCredentialGitHubClient

        from review_sensei.errors import ReviewInputError

        base_sha = "1" * 40
        head_sha = "2" * 40
        base_tree = "3" * 40
        head_tree = "4" * 40
        oid_a = "a" * 40
        oid_b = "b" * 40
        scopes = frozenset({"contents: read", "pull-requests: read", "checks: read"})

        def _client(
            *,
            compare_status: str = "modified",
            head_mode: str = "100755",
            truncated: bool = False,
            head_oid: str = oid_a,
            changed_files: int = 1,
            compare_files_override: list[dict[str, Any]] | None = None,
            check_runs: list[dict[str, Any]] | None = None,
        ) -> DualCredentialGitHubClient:
            def _wf(call: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
                path = call["path"]
                headers = call.get("headers") or {}
                if path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}":
                    return (
                        200,
                        {},
                        {
                            "base": {"sha": base_sha},
                            "head": {"sha": head_sha},
                            "changed_files": changed_files,
                        },
                    )
                if path == f"/repos/{OWNER}/{REPO}/compare/{base_sha}...{head_sha}":
                    if "diff" in headers.get("Accept", ""):
                        return (200, {}, "diff --git a/run.sh b/run.sh\n")
                    return (
                        200,
                        {},
                        {
                            "merge_base_commit": {"sha": base_sha},
                            "files": (
                                compare_files_override
                                if compare_files_override is not None
                                else [
                                    {
                                        "filename": "run.sh",
                                        "status": compare_status,
                                        "sha": head_oid,
                                        "changes": 0,
                                    }
                                ]
                            ),
                        },
                    )
                if path == f"/repos/{OWNER}/{REPO}/git/commits/{base_sha}":
                    return (200, {}, {"tree": {"sha": base_tree}})
                if path == f"/repos/{OWNER}/{REPO}/git/commits/{head_sha}":
                    return (200, {}, {"tree": {"sha": head_tree}})
                if path == f"/repos/{OWNER}/{REPO}/git/trees/{base_tree}?recursive=1":
                    return (
                        200,
                        {},
                        {
                            "truncated": False,
                            "tree": [
                                {
                                    "path": "run.sh",
                                    "mode": "100644",
                                    "type": "blob",
                                    "sha": oid_a,
                                }
                            ],
                        },
                    )
                if path == f"/repos/{OWNER}/{REPO}/git/trees/{head_tree}?recursive=1":
                    return (
                        200,
                        {},
                        {
                            "truncated": truncated,
                            "tree": [
                                {
                                    "path": "run.sh",
                                    "mode": head_mode,
                                    "type": "blob",
                                    "sha": head_oid,
                                }
                            ],
                        },
                    )
                if path.startswith(
                    f"/repos/{OWNER}/{REPO}/commits/{head_sha}/check-runs"
                ):
                    runs = check_runs or []
                    return (200, {}, {"total_count": len(runs), "check_runs": runs})
                raise AssertionError(f"unexpected path: {path}")

            transport = _ScriptedTransport(_wf)
            return DualCredentialGitHubClient(
                workflow_token_transport=transport,
                broker_app_transport=transport,
            )

        # (a) Mode-only change (100644 -> 100755)
        mode_inv = build_github_api_diff_tree_inventory(
            dual_client=_client(head_mode="100755", head_oid=oid_a),
            owner=OWNER,
            repo=REPO,
            pull_number=PR_NUMBER,
            base_sha=base_sha,
            head_sha=head_sha,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PRIVATE,
            granted_scopes=scopes,
        )
        self.assertTrue(mode_inv["entries"][0]["mode_changed"])
        self.assertFalse(mode_inv["entries"][0]["type_changed"])
        self.assertFalse(mode_inv["entries"][0]["content_changed"])
        self.assertEqual(mode_inv["entries"][0]["old_mode"], "100644")
        self.assertEqual(mode_inv["entries"][0]["new_mode"], "100755")

        # (b) Type change (regular file -> symlink)
        type_inv = build_github_api_diff_tree_inventory(
            dual_client=_client(head_mode="120000", head_oid=oid_b),
            owner=OWNER,
            repo=REPO,
            pull_number=PR_NUMBER,
            base_sha=base_sha,
            head_sha=head_sha,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PRIVATE,
            granted_scopes=scopes,
        )
        self.assertEqual(type_inv["entries"][0]["status"], "T")
        self.assertTrue(type_inv["entries"][0]["type_changed"])
        self.assertTrue(type_inv["entries"][0]["mode_changed"])
        self.assertTrue(type_inv["entries"][0]["content_changed"])

        # (c) Compare API "unchanged" status rejected fail-closed
        with self.assertRaises(ReviewInputError) as ctx_unchanged:
            build_github_api_diff_tree_inventory(
                dual_client=_client(compare_status="unchanged"),
                owner=OWNER,
                repo=REPO,
                pull_number=PR_NUMBER,
                base_sha=base_sha,
                head_sha=head_sha,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PRIVATE,
                granted_scopes=scopes,
            )
        self.assertEqual(
            ctx_unchanged.exception.diagnostic,
            "v6_delivery_integrity_incomplete_inventory",
        )

        # (d) Truncated recursive git tree rejected fail-closed
        with self.assertRaises(ReviewInputError) as ctx_trunc:
            build_github_api_diff_tree_inventory(
                dual_client=_client(truncated=True),
                owner=OWNER,
                repo=REPO,
                pull_number=PR_NUMBER,
                base_sha=base_sha,
                head_sha=head_sha,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PRIVATE,
                granted_scopes=scopes,
            )
        self.assertEqual(
            ctx_trunc.exception.diagnostic,
            "v6_delivery_integrity_incomplete_inventory",
        )

        # (e) Conservative cap: changed_files == 300 fails closed.
        files_300 = [
            {"filename": f"f{i}.py", "status": "added", "sha": oid_a, "changes": 1}
            for i in range(300)
        ]
        with self.assertRaises(ReviewInputError) as ctx_300:
            build_github_api_diff_tree_inventory(
                dual_client=_client(
                    changed_files=300, compare_files_override=files_300
                ),
                owner=OWNER,
                repo=REPO,
                pull_number=PR_NUMBER,
                base_sha=base_sha,
                head_sha=head_sha,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PRIVATE,
                granted_scopes=scopes,
            )
        self.assertEqual(
            ctx_300.exception.diagnostic,
            "v6_delivery_integrity_incomplete_inventory",
        )

        # (f) expected_app_id=None fails closed in fetch_github_ci_receipts.
        with self.assertRaises(ReviewInputError) as ctx_app:
            fetch_github_ci_receipts(
                dual_client=_client(check_runs=[]),
                owner=OWNER,
                repo=REPO,
                head_sha=head_sha,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PRIVATE,
                granted_scopes=scopes,
                expected_app_id=None,
            )
        self.assertEqual(
            ctx_app.exception.diagnostic, "v6_delivery_integrity_inputs_missing"
        )

        # (g) Foreign app slug containing "reviewsensei" NOT excluded when expected_app_id is set;
        # fetched receipt carries no self-asserted authenticated flag.
        fetched = fetch_github_ci_receipts(
            dual_client=_client(
                check_runs=[
                    {
                        "id": 42,
                        "name": "ci-unit",
                        "head_sha": head_sha,
                        "status": "completed",
                        "conclusion": "failure",
                        "app": {"id": 99999, "slug": "reviewsensei-fork"},
                    },
                    {
                        "id": 43,
                        "name": "ReviewSensei",
                        "head_sha": head_sha,
                        "status": "completed",
                        "conclusion": "success",
                        "app": {"id": APP_ID, "slug": "reviewsensei"},
                    },
                ]
            ),
            owner=OWNER,
            repo=REPO,
            head_sha=head_sha,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PRIVATE,
            granted_scopes=scopes,
            expected_app_id=APP_ID,
        )
        self.assertEqual(len(fetched), 1)
        self.assertEqual(fetched[0]["check_run_id"], 42)
        self.assertNotIn("authenticated", fetched[0])


if __name__ == "__main__":
    unittest.main()
