"""Core lifecycle, causal defect verification, and local CLI replay tests."""

from __future__ import annotations

import argparse
import hashlib
import tempfile
import unittest
from pathlib import Path

from review_sensei.cli import _prepare_local_session
from review_sensei.convergence import (
    ReviewConvergencePolicy,
)
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.outcomes import REVIEW_EXIT_INCOMPLETE, review_exit_code
from review_sensei.presentation import build_finding_view, render_finding
from review_sensei.verifier import (
    CandidateFinding,
    EvidenceReference,
    _snapshot_digest,
    prepare_publishable_review,
)


class Phase1BlockerAdmissionAndTaxonomyJourneyTests(unittest.TestCase):
    """Phase 1 contract tests: causal blocker verification, premise checking, and 3-tier taxonomy."""

    def test_required_decision_never_renders_as_optional_improvement(self) -> None:
        """A needs_human finding must render as 'Required decision', never 'Optional improvement'."""
        comment = ReviewComment(
            path="src/auth.py",
            line=14,
            body="Verify whether external callers can pass an unvalidated tenant_id.",
            severity="high",
            category="security",
            blocking=False,
            effective_blocking=False,
            needs_human=True,
        )
        view = build_finding_view(
            comment,
            fingerprint=hashlib.sha256(b"finding-1").hexdigest(),
        )
        rendered = render_finding(view)
        self.assertIn("Required decision", rendered)
        self.assertNotIn("Optional improvement", rendered)
        self.assertNotIn("This is not required for this PR", rendered)

    def test_source_grounded_causal_defect_admits_as_required_fix_without_manual_candidate_injection(
        self,
    ) -> None:
        """A candidate with verified excerpt + structured severity/remedy + unguarded dereference admits as Required fix."""
        snapshot = {
            "src/auth.py": "def load_token(user):\n    return user.token.strip()\n    return None\n"
        }
        snapshot_sha256 = _snapshot_digest(snapshot)
        candidate = CandidateFinding(
            claim="load_token dereferences user.token without guarding against None.",
            triggering_conditions="Call load_token(user) when user.token is None.",
            impacted_path="src/auth.py",
            severity_rationale="Raises AttributeError during authentication when user.token is None.",
            evidence=(
                EvidenceReference(
                    path="src/auth.py",
                    line=2,
                    snapshot_sha256=snapshot_sha256,
                    excerpt="return user.token.strip()",
                ),
            ),
            severity="high",
            remedy="Return an empty string when user is None or user.token is None.",
        )
        result = ReviewResult(
            summary="Found null dereference.",
            comments=(),
            provider="ollama",
            review_status="complete",
        )
        prepared = prepare_publishable_review(
            result,
            candidates=(candidate,),
            snapshot=snapshot,
            snapshot_sha256=snapshot_sha256,
            evidence_policy="confirmed",
            changed_lines={"src/auth.py": frozenset({2})},
            changed_paths=("src/auth.py",),
            convergence_policy=ReviewConvergencePolicy(mode="merge-focused"),
        )
        self.assertEqual(len(prepared.result.comments), 1)
        admitted = prepared.result.comments[0]
        self.assertTrue(
            admitted.effective_blocking,
            "Well-grounded source-based causal evidence should admit as Required fix (effective_blocking=True).",
        )
        self.assertFalse(
            admitted.needs_human,
            "Well-grounded source-based causal defect must not be demoted to needs_human=True.",
        )
        # Prose severity words alone without structured severity/remedy must NOT admit as blocker
        prose_only = CandidateFinding(
            claim="load_token dereferences user.token without guarding against None.",
            triggering_conditions="Call load_token(user) when user.token is None.",
            impacted_path="src/auth.py",
            severity_rationale="High-severity correctness defect: raises AttributeError.",
            evidence=candidate.evidence,
        )
        prose_prepared = prepare_publishable_review(
            result,
            candidates=(prose_only,),
            snapshot=snapshot,
            snapshot_sha256=snapshot_sha256,
            evidence_policy="confirmed",
            changed_lines={"src/auth.py": frozenset({2})},
            changed_paths=("src/auth.py",),
            convergence_policy=ReviewConvergencePolicy(mode="merge-focused"),
        )
        self.assertFalse(prose_prepared.result.comments[0].effective_blocking)

    def test_fabricated_blocker_on_harmless_code_is_rejected_or_demoted(self) -> None:
        """A candidate with a matching excerpt, empty assumptions, and high severity on harmless code must not become a blocker."""
        snapshot = {"src/config.py": "DEFAULT_TIMEOUT = 30\n"}
        snapshot_sha256 = _snapshot_digest(snapshot)
        fabricated = CandidateFinding(
            claim="DEFAULT_TIMEOUT dereferences None and crashes the process.",
            triggering_conditions="Import src.config when user is None.",
            impacted_path="src/config.py",
            severity_rationale="High severity crash.",
            evidence=(
                EvidenceReference(
                    path="src/config.py",
                    line=1,
                    snapshot_sha256=snapshot_sha256,
                    excerpt="DEFAULT_TIMEOUT = 30",
                ),
            ),
            severity="high",
            remedy="Guard DEFAULT_TIMEOUT against None.",
        )
        prepared = prepare_publishable_review(
            ReviewResult(
                summary="Review.",
                comments=(),
                provider="ollama",
                review_status="complete",
            ),
            candidates=(fabricated,),
            snapshot=snapshot,
            snapshot_sha256=snapshot_sha256,
            evidence_policy="confirmed",
            changed_lines={"src/config.py": frozenset({1})},
            changed_paths=("src/config.py",),
            convergence_policy=ReviewConvergencePolicy(mode="merge-focused"),
        )
        comment = prepared.result.comments[0]
        self.assertFalse(comment.effective_blocking)
        self.assertFalse(comment.needs_human)

    def test_contrary_evidence_in_same_function_prevents_blocker_admission(
        self,
    ) -> None:
        """A candidate alleging null dereference when the same function already guards against None must not admit as a blocker."""
        snapshot = {
            "src/auth.py": (
                "def load_token(user):\n"
                "    if user is None or user.token is None:\n"
                "        return ''\n"
                "    return user.token.strip()\n"
            )
        }
        snapshot_sha256 = _snapshot_digest(snapshot)
        guarded_claim = CandidateFinding(
            claim="load_token dereferences user.token without guarding against None.",
            triggering_conditions="Call load_token(user) when user.token is None.",
            impacted_path="src/auth.py",
            severity_rationale="Raises AttributeError when user.token is None.",
            evidence=(
                EvidenceReference(
                    path="src/auth.py",
                    line=4,
                    snapshot_sha256=snapshot_sha256,
                    excerpt="return user.token.strip()",
                ),
            ),
            severity="high",
            remedy="Check whether user.token is None before calling strip().",
        )
        prepared = prepare_publishable_review(
            ReviewResult(
                summary="Review.",
                comments=(),
                provider="ollama",
                review_status="complete",
            ),
            candidates=(guarded_claim,),
            snapshot=snapshot,
            snapshot_sha256=snapshot_sha256,
            evidence_policy="confirmed",
            changed_lines={"src/auth.py": frozenset({4})},
            changed_paths=("src/auth.py",),
            convergence_policy=ReviewConvergencePolicy(mode="merge-focused"),
        )
        self.assertTrue(prepared.verifications[0].contrary_evidence)
        comment = prepared.result.comments[0]
        self.assertFalse(comment.effective_blocking)
        self.assertFalse(comment.needs_human)

    def test_ambiguous_high_impact_concern_with_external_assumption_becomes_required_decision(
        self,
    ) -> None:
        """A plausible high-impact concern that depends on an unverified assumption becomes Required decision, action_required, and exit 2."""
        snapshot = {
            "src/auth.py": "def load_token(user):\n    return user.token.strip()\n"
        }
        snapshot_sha256 = _snapshot_digest(snapshot)
        ambiguous = CandidateFinding(
            claim="load_token may raise AttributeError if upstream middleware passes an anonymous user with token=None.",
            triggering_conditions="Anonymous request reaches load_token without token initialization.",
            impacted_path="src/auth.py",
            severity_rationale="Authentication handler fails with 500 error.",
            assumptions=(
                "Upstream auth middleware can invoke load_token with user.token=None.",
            ),
            evidence=(
                EvidenceReference(
                    path="src/auth.py",
                    line=2,
                    snapshot_sha256=snapshot_sha256,
                    excerpt="return user.token.strip()",
                ),
            ),
            severity="high",
            remedy="Verify middleware contract or guard user.token against None.",
        )
        prepared = prepare_publishable_review(
            ReviewResult(
                summary="Review.",
                comments=(),
                provider="ollama",
                review_status="complete",
            ),
            candidates=(ambiguous,),
            snapshot=snapshot,
            snapshot_sha256=snapshot_sha256,
            evidence_policy="confirmed",
            changed_lines={"src/auth.py": frozenset({2})},
            changed_paths=("src/auth.py",),
            convergence_policy=ReviewConvergencePolicy(mode="merge-focused"),
        )
        comment = prepared.result.comments[0]
        self.assertFalse(comment.effective_blocking)
        self.assertTrue(comment.needs_human)
        exit_code = review_exit_code(
            status="reviewed",
            required_fixes=any(c.effective_blocking for c in prepared.result.comments),
            required_decisions=any(c.needs_human for c in prepared.result.comments),
        )
        self.assertEqual(exit_code, REVIEW_EXIT_INCOMPLETE)

    def test_verifier_rejects_ungrounded_causal_premises_and_partial_or_invalidated_guards(
        self,
    ) -> None:
        """Items 2 & 3: Verifier must not synthesize causal premises from model labels or treat non-terminating/partial/reassigned guards as contrary evidence."""
        # 1. Safe subprocess list call with shell-injection claim -> contrary_evidence=True, not blocking
        snap_subproc = {
            "src/runner.py": "import subprocess\ndef status():\n    return subprocess.run(['git', 'status'], check=True)\n"
        }
        sha_subproc = _snapshot_digest(snap_subproc)
        cand_subproc = CandidateFinding(
            claim="Command injection via subprocess.run in status().",
            triggering_conditions="User triggers status().",
            impacted_path="src/runner.py",
            severity_rationale="High severity remote command injection.",
            evidence=(
                EvidenceReference(
                    path="src/runner.py",
                    line=3,
                    snapshot_sha256=sha_subproc,
                    excerpt="return subprocess.run(['git', 'status'], check=True)",
                ),
            ),
            severity="high",
            remedy="Avoid shell execution in subprocess.run.",
        )
        prep_subproc = prepare_publishable_review(
            ReviewResult(
                summary="Review.",
                comments=(),
                provider="ollama",
                review_status="complete",
            ),
            candidates=(cand_subproc,),
            snapshot=snap_subproc,
            snapshot_sha256=sha_subproc,
            evidence_policy="confirmed",
            changed_lines={"src/runner.py": frozenset({3})},
            changed_paths=("src/runner.py",),
            convergence_policy=ReviewConvergencePolicy(mode="merge-focused"),
        )
        self.assertTrue(prep_subproc.verifications[0].contrary_evidence)
        self.assertFalse(prep_subproc.result.comments[0].effective_blocking)
        self.assertFalse(prep_subproc.result.comments[0].needs_human)

        # 2. Unverified required_contract / named_mandatory_rule on harmless assignment -> not blocking
        snap_simple = {"src/const.py": "DEFAULT_TIMEOUT = 1\n"}
        sha_simple = _snapshot_digest(snap_simple)
        cand_contract = CandidateFinding(
            claim="DEFAULT_TIMEOUT violates contract.",
            triggering_conditions="Importing src/const.py.",
            impacted_path="src/const.py",
            severity_rationale="High severity contract mismatch.",
            evidence=(
                EvidenceReference(
                    path="src/const.py",
                    line=1,
                    snapshot_sha256=sha_simple,
                    excerpt="DEFAULT_TIMEOUT = 1",
                ),
            ),
            severity="high",
            remedy="Update DEFAULT_TIMEOUT.",
            required_contract="api-contract",
            named_mandatory_rule="R1",
        )
        prep_contract = prepare_publishable_review(
            ReviewResult(
                summary="Review.",
                comments=(),
                provider="ollama",
                review_status="complete",
            ),
            candidates=(cand_contract,),
            snapshot=snap_simple,
            snapshot_sha256=sha_simple,
            evidence_policy="confirmed",
            changed_lines={"src/const.py": frozenset({1})},
            changed_paths=("src/const.py",),
            convergence_policy=ReviewConvergencePolicy(mode="merge-focused"),
        )
        self.assertFalse(prep_contract.result.comments[0].effective_blocking)

        # 3. Generic filler remedy on an unguarded dereference -> actionable-remedy not supported, stays Required decision
        snap_deref = {
            "src/auth.py": "def load_token(user):\n    return user.token.strip()\n"
        }
        sha_deref = _snapshot_digest(snap_deref)
        cand_generic_remedy = CandidateFinding(
            claim="load_token dereferences user.token when None.",
            triggering_conditions="Call load_token(user) with user.token=None.",
            impacted_path="src/auth.py",
            severity_rationale="Raises AttributeError on None dereference.",
            evidence=(
                EvidenceReference(
                    path="src/auth.py",
                    line=2,
                    snapshot_sha256=sha_deref,
                    excerpt="return user.token.strip()",
                ),
            ),
            severity="high",
            remedy="Consider refactoring this module for maintainability.",
        )
        prep_generic = prepare_publishable_review(
            ReviewResult(
                summary="Review.",
                comments=(),
                provider="ollama",
                review_status="complete",
            ),
            candidates=(cand_generic_remedy,),
            snapshot=snap_deref,
            snapshot_sha256=sha_deref,
            evidence_policy="confirmed",
            changed_lines={"src/auth.py": frozenset({2})},
            changed_paths=("src/auth.py",),
            convergence_policy=ReviewConvergencePolicy(mode="merge-focused"),
        )
        self.assertNotIn(
            "actionable-remedy", prep_generic.verifications[0].supported_premises
        )
        self.assertFalse(prep_generic.result.comments[0].effective_blocking)
        self.assertTrue(prep_generic.result.comments[0].needs_human)

        # 4. Non-terminating guard (`if user is None: log(...)`), partial guard (`if user is None: return None` before `user.profile.token`),
        # and reassigned guard (`user = maybe_clear(user)`) must NOT set contrary_evidence=True
        for case_name, code, line_no, excerpt, claim_text, remedy_text in (
            (
                "non_terminating_if",
                "def load_token(user):\n    if user is None:\n        log('missing')\n    return user.token.strip()\n",
                4,
                "return user.token.strip()",
                "load_token dereferences user when user is None after logging.",
                "Return early when user is None before accessing user.token.",
            ),
            (
                "partial_guard_on_root_only",
                "def load_token(user):\n    if user is None:\n        return None\n    return user.profile.token.strip()\n",
                4,
                "return user.profile.token.strip()",
                "load_token dereferences user.profile.token when user.profile is None.",
                "Guard user.profile against None before accessing token.",
            ),
            (
                "reassigned_after_guard",
                "def load_token(user):\n    if user is not None:\n        user = maybe_clear(user)\n        return user.token.strip()\n    return ''\n",
                4,
                "return user.token.strip()",
                "load_token dereferences user.token after maybe_clear(user) can return None.",
                "Check whether user is None after maybe_clear(user) before accessing user.token.",
            ),
        ):
            with self.subTest(case=case_name):
                snap = {"src/auth.py": code}
                sha = _snapshot_digest(snap)
                cand = CandidateFinding(
                    claim=claim_text,
                    triggering_conditions="Call load_token(user) when target expression evaluates to None.",
                    impacted_path="src/auth.py",
                    severity_rationale="Raises AttributeError at runtime.",
                    evidence=(
                        EvidenceReference(
                            path="src/auth.py",
                            line=line_no,
                            snapshot_sha256=sha,
                            excerpt=excerpt,
                        ),
                    ),
                    severity="high",
                    remedy=remedy_text,
                )
                prep = prepare_publishable_review(
                    ReviewResult(
                        summary="Review.",
                        comments=(),
                        provider="ollama",
                        review_status="complete",
                    ),
                    candidates=(cand,),
                    snapshot=snap,
                    snapshot_sha256=sha,
                    evidence_policy="confirmed",
                    changed_lines={"src/auth.py": frozenset({line_no})},
                    changed_paths=("src/auth.py",),
                    convergence_policy=ReviewConvergencePolicy(mode="merge-focused"),
                )
                self.assertFalse(prep.verifications[0].contrary_evidence)
                self.assertTrue(prep.result.comments[0].effective_blocking)


class Phase3LocalLifecycleAndReplayIdentityJourneyTests(unittest.TestCase):
    """Phase 3 contract tests: local replay identity binding and local resolution lifecycle."""

    def test_local_session_revision_binds_config_model_base_and_context_not_only_diff(
        self,
    ) -> None:
        """Changing model, policy, implicit/explicit config, or context files on the same diff must produce a distinct local session identity."""
        import os

        diff_text = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-old\n+new\n"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            diff_path = tmp_path / "change.diff"
            diff_path.write_text(diff_text, encoding="utf-8", newline="\n")
            cfg_path = tmp_path / ".reviewsensei.yml"
            cfg_path.write_text("review:\n  mode: enforced\n", encoding="utf-8")
            ctx_dir = tmp_path / "context"
            ctx_dir.mkdir()
            (ctx_dir / "module.py").write_text("x = 1\n", encoding="utf-8")

            def make_args(
                *,
                model: str = "qwen2.5-coder:7b",
                review_mode: str = "enforced",
                config: Path | None = None,
                context_root: Path | None = None,
            ) -> tuple[str, str]:
                ns = argparse.Namespace(
                    session_ledger=tmp_path / "ledger",
                    repository="local/workspace",
                    pull_request=1,
                    head_sha=None,
                    base_sha=None,
                    diff=diff_path,
                    model=model,
                    review_mode=review_mode,
                    config=config,
                    context_root=context_root,
                )
                _prepare_local_session(ns, hosted_session_ledger=False)
                return (ns.base_sha, ns.head_sha)

            old_cwd = Path.cwd()
            try:
                os.chdir(tmp_path)
                baseline = make_args()
                self.assertEqual(baseline, make_args())
                self.assertNotEqual(baseline, make_args(model="deepseek-r1:70b"))
                self.assertNotEqual(baseline, make_args(review_mode="shadow"))
                # Editing implicit .reviewsensei.yml in cwd (without --config) must invalidate replay!
                cfg_path.write_text("review:\n  mode: advisory\n", encoding="utf-8")
                after_implicit_cfg_edit = make_args()
                self.assertNotEqual(baseline, after_implicit_cfg_edit)
                # Editing context_root files must invalidate replay!
                with_ctx_1 = make_args(context_root=ctx_dir)
                (ctx_dir / "module.py").write_text("x = 2\n", encoding="utf-8")
                with_ctx_2 = make_args(context_root=ctx_dir)
                self.assertNotEqual(with_ctx_1, with_ctx_2)
            finally:
                os.chdir(old_cwd)

    def test_local_session_revision_hashes_past_64_files_64kb_and_ignores_unused_context_config(
        self,
    ) -> None:
        """Item 4: Local replay identity must detect same-size edits beyond 64 files / 64 KB and ignore unused context_root/.reviewsensei.yml."""
        import os

        diff_text = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-old\n+new\n"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            diff_path = tmp_path / "change.diff"
            diff_path.write_text(diff_text, encoding="utf-8", newline="\n")
            (tmp_path / ".reviewsensei.yml").write_text(
                "review:\n  mode: enforced\n", encoding="utf-8"
            )
            ctx_dir = tmp_path / "context"
            ctx_dir.mkdir()
            for idx in range(65):
                (ctx_dir / f"file_{idx:03d}.py").write_text(
                    ("a" * 1200) + f"\n# {idx:03d}\n", encoding="utf-8"
                )

            def make_args() -> tuple[str, str]:
                ns = argparse.Namespace(
                    session_ledger=tmp_path / "ledger",
                    repository="local/workspace",
                    pull_request=1,
                    head_sha=None,
                    base_sha=None,
                    diff=diff_path,
                    model="qwen2.5-coder:7b",
                    review_mode="enforced",
                    config=None,
                    context_root=ctx_dir,
                )
                _prepare_local_session(ns, hosted_session_ledger=False)
                return (ns.base_sha, ns.head_sha)

            old_cwd = Path.cwd()
            try:
                os.chdir(tmp_path)
                before_65th = make_args()
                # Same-size edit on the 65th file (beyond 64 files and >64 KB into the tree)
                (ctx_dir / "file_064.py").write_text(
                    ("b" * 1200) + "\n# 064\n", encoding="utf-8"
                )
                after_65th = make_args()
                self.assertNotEqual(before_65th, after_65th)

                # Adding or editing an unused context_root/.reviewsensei.yml must NOT alter replay identity
                (ctx_dir / ".reviewsensei.yml").write_text(
                    "review:\n  mode: shadow\n", encoding="utf-8"
                )
                with_unused_ctx_cfg = make_args()
                self.assertEqual(after_65th, with_unused_ctx_cfg)
            finally:
                os.chdir(old_cwd)
