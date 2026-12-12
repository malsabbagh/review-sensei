"""Tests for v6 lens-targeted architectural rule references (#270)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from review_sensei_github.v6_credential_matrix import WORKFLOW_READ_ONLY_SCOPES
from review_sensei_github.v6_fresh_analysis import (
    _resolve_trusted_v6_stages,
    compute_trusted_policy_and_config_digests,
    prepare_v6_fresh_analysis_context,
)

from review_sensei.budgets import ReviewWorkBudgets
from review_sensei.configuration import default_configuration, load_configuration
from review_sensei.context import (
    MAX_CONTEXT_FILE_BYTES,
    PromptContextOverflow,
    RepositoryContextStore,
    admit_prompt_context,
    build_review_context_selection,
)
from review_sensei.diff import analyze_diff
from review_sensei.errors import ContextLoadError, ReviewInputError
from review_sensei.models import ProviderResponse, ReviewRequest
from review_sensei.outcomes import ResourceBudget
from review_sensei.schemas import validate_public_document
from review_sensei.scope import CONTEXT_REQUEST_INSTRUCTION
from review_sensei.service import (
    _PROVIDER_OUTPUT_CORRECTION,
    DEFAULT_CATEGORY_CATALOG,
    DEFAULT_STAGES,
    SHARED_DOCUMENT_PROMPT_FORMAT,
    ReviewService,
)
from review_sensei.stages import (
    load_review_categories_from_dir,
    load_stages_from_dir,
)

PROMPT_CEILING_BYTES = 49_152
ROOT = Path(__file__).resolve().parents[1]
CATEGORIES_DIR = ROOT / ".reviewsensei" / "categories"
STAGES_DIR = ROOT / ".reviewsensei" / "stages"
RULES_DIR = ROOT / "docs" / "architecture" / "rules"


class _RecordingProvider:
    name = "fixture"
    model = "fixture-model"
    endpoint = "https://fixture.example/api"
    completion_contract = "bounded-complete-text-v1"

    def __init__(self) -> None:
        self.requests = []

    def complete(self, request):
        self.requests.append(request)
        return ProviderResponse(
            json.dumps({"summary": "Reviewed the current diff.", "comments": []}),
            self.name,
            self.model,
        )


def _realistic_diff(path: str, *, line_count: int = 120) -> str:
    added = "\n".join(
        f"+    value_{idx} = compute_step(item_{idx}, limit={idx})"
        for idx in range(1, line_count + 1)
    )
    return (
        f"diff --git a/{path} b/{path}\n"
        "new file mode 100644\n"
        "index 0000000..1111111\n"
        "--- /dev/null\n"
        f"+++ b/{path}\n"
        f"@@ -0,0 +1,{line_count} @@\n"
        f"{added}\n"
    )


def _rendered_complete_frame(
    service: ReviewService, request: ReviewRequest, *, reviewed_paths: tuple[str, ...]
) -> str:
    budgets = service.work_budgets.effective(
        limits=request.limits,
        resource=service.budget,
        mode="discovery",
        capabilities=None,
        output_tokens=None,
    )
    suffix = "\n" + CONTEXT_REQUEST_INSTRUCTION
    frame_bytes = len(suffix.encode("utf-8")) + len(
        ("\n\n" + _PROVIDER_OUTPUT_CORRECTION).encode("utf-8")
    )
    stage = service.stages[0]
    active_categories = tuple(
        cat for cat in stage.categories if cat.id in set(request.active_category_ids)
    )
    rendered = (
        service._format_prompt(
            stage,
            request,
            active_categories=active_categories,
            coverage_mode="full",
            reviewed_paths=reviewed_paths,
            related_paths=(),
            max_prompt_bytes=max(0, budgets.batch_prompt_bytes - frame_bytes),
            analysis=analyze_diff(request.diff, limits=request.limits),
        )
        + suffix
    )
    return rendered + "\n\n" + _PROVIDER_OUTPUT_CORRECTION


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


class _V6GitTransport:
    def __init__(self, repo: Path, *, base_sha: str, head_sha: str) -> None:
        self.base_sha = base_sha
        self.head_sha = head_sha
        self.commits: dict[str, dict[str, object]] = {}
        self.trees: dict[str, dict[str, object]] = {}
        self.blobs: dict[str, bytes] = {}
        for sha in _git(repo, "rev-list", "--all").splitlines():
            tree_sha = _git(repo, "rev-parse", f"{sha}^{{tree}}")
            c_date = _git(repo, "show", "-s", "--format=%cI", sha)
            parents_line = _git(repo, "show", "-s", "--format=%P", sha)
            self.commits[sha] = {
                "sha": sha,
                "tree": {"sha": tree_sha},
                "committer": {"date": c_date},
                "parents": [{"sha": p} for p in parents_line.split() if p],
            }
            entries: list[dict[str, object]] = []
            for line in _git(repo, "ls-tree", "-r", tree_sha).splitlines():
                meta, path = line.split("\t", 1)
                mode, obj_type, obj_sha = meta.split(" ")
                entries.append(
                    {"path": path, "type": obj_type, "sha": obj_sha, "mode": mode}
                )
                if obj_type == "blob" and obj_sha not in self.blobs:
                    self.blobs[obj_sha] = subprocess.check_output(
                        ["git", "cat-file", "blob", obj_sha], cwd=str(repo)
                    )
            tree_payload = {"sha": tree_sha, "tree": entries, "truncated": False}
            self.trees[tree_sha] = tree_payload
            self.trees[sha] = tree_payload

    def request(
        self,
        method: str,
        path: str,
        *,
        headers=None,
        body=None,
        timeout_seconds=None,
    ):
        del method, headers, body, timeout_seconds
        parsed = urlsplit(path)
        _ = parse_qs(parsed.query)
        if parsed.path == "/repos/octo-org/widget/pulls/42":
            return (
                200,
                {},
                {
                    "number": 42,
                    "state": "open",
                    "draft": False,
                    "title": "Test PR",
                    "body": "",
                    "base": {"sha": self.base_sha, "repo": {"id": 9001}},
                    "head": {"sha": self.head_sha},
                },
            )
        if parsed.path == "/repos/octo-org/widget/issues/42/comments":
            return 200, {}, []
        if parsed.path.startswith("/repos/octo-org/widget/compare/"):
            return 200, {}, {"merge_base_commit": {"sha": self.base_sha}}
        if parsed.path.startswith("/repos/octo-org/widget/git/commits/"):
            sha = parsed.path.rsplit("/", 1)[-1]
            return 200, {}, dict(self.commits[sha])
        if parsed.path.startswith("/repos/octo-org/widget/git/trees/"):
            sha = parsed.path.rsplit("/", 1)[-1]
            return 200, {}, dict(self.trees[sha])
        if parsed.path.startswith("/repos/octo-org/widget/git/blobs/"):
            sha = parsed.path.rsplit("/", 1)[-1]
            blob = self.blobs[sha]
            return (
                200,
                {},
                {
                    "sha": sha,
                    "size": len(blob),
                    "encoding": "base64",
                    "content": base64.b64encode(blob).decode("ascii"),
                },
            )
        return 404, {}, {"message": "Not Found"}


class LensArchitectureRulesTests(unittest.TestCase):
    def test_repo_categories_and_stages_validate_against_public_schemas(self) -> None:
        self.assertTrue(CATEGORIES_DIR.is_dir())
        self.assertTrue(STAGES_DIR.is_dir())
        for category_file in sorted(CATEGORIES_DIR.glob("*.json")):
            with self.subTest(category=category_file.name):
                validate_public_document(
                    json.loads(category_file.read_text(encoding="utf-8")),
                    "review-category",
                )
        for stage_file in sorted(STAGES_DIR.glob("*.json")):
            with self.subTest(stage=stage_file.name):
                validate_public_document(
                    json.loads(stage_file.read_text(encoding="utf-8")),
                    "stage",
                )
        catalog = load_review_categories_from_dir(CATEGORIES_DIR)
        stages = load_stages_from_dir(STAGES_DIR, category_catalog=catalog)
        self.assertEqual(len(stages), 1)
        self.assertEqual(
            [cat.id for cat in stages[0].categories],
            [
                "correctness",
                "security",
                "architecture",
                "maintainability",
                "tests",
                "hosting-recovery",
            ],
        )

    def test_packaged_defaults_remain_safe_without_rules_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            third_party_root = Path(directory)
            (third_party_root / "src").mkdir()
            (third_party_root / "src" / "app.py").write_text(
                "x = 1\n", encoding="utf-8"
            )
            selection = build_review_context_selection(
                DEFAULT_CATEGORY_CATALOG.categories,
                changed_paths=("src/app.py",),
                context_store=RepositoryContextStore(third_party_root),
            )
            self.assertEqual(
                selection.active_category_ids,
                ("architecture", "correctness", "maintainability", "security", "tests"),
            )
            arch = next(
                lc for lc in selection.lens_contexts if lc.category_id == "architecture"
            )
            self.assertEqual(arch.documents, ())

    def test_exact_provenance_lens_targeting_and_supplemental_exclusions(self) -> None:
        catalog = load_review_categories_from_dir(CATEGORIES_DIR)
        stages = load_stages_from_dir(STAGES_DIR, category_catalog=catalog)
        store = RepositoryContextStore(ROOT)

        core_selection = build_review_context_selection(
            stages[0].categories,
            changed_paths=("src/review_sensei/diff.py",),
            context_store=store,
        )
        self.assertNotIn("hosting-recovery", core_selection.active_category_ids)
        self.assertEqual(
            core_selection.active_category_ids,
            ("correctness", "security", "architecture", "maintainability", "tests"),
        )

        hosting_selection = build_review_context_selection(
            stages[0].categories,
            changed_paths=(
                "packages/python/review-sensei-github/src/review_sensei_github/v6_fresh_analysis.py",
            ),
            context_store=store,
        )
        self.assertIn("hosting-recovery", hosting_selection.active_category_ids)

        expected_required = {
            "correctness": "docs/architecture/rules/core-boundaries-and-contracts.md",
            "security": "docs/architecture/rules/security-credentials-and-broker.md",
            "architecture": "docs/architecture/rules/core-boundaries-and-contracts.md",
            "maintainability": "docs/architecture/rules/core-boundaries-and-contracts.md",
            "tests": "docs/architecture/rules/testing-ci-and-release.md",
            "hosting-recovery": "docs/architecture/rules/hosting-ledger-and-recovery.md",
        }
        by_lens = {lc.category_id: lc for lc in hosting_selection.lens_contexts}
        for lens_id, expected_rel in expected_required.items():
            with self.subTest(lens=lens_id):
                lc = by_lens[lens_id]
                docs_by_path = {doc.path: doc for doc in lc.documents}
                self.assertIn(expected_rel, docs_by_path)
                expected_sha = hashlib.sha256(
                    (ROOT / expected_rel).read_bytes()
                ).hexdigest()
                self.assertEqual(docs_by_path[expected_rel].sha256, expected_sha)
                decisions = {dec.path: dec for dec in lc.document_selection.decisions}
                dec = decisions[expected_rel]
                self.assertEqual(dec.status, "selected")
                self.assertEqual(dec.reason, "pinned")
                self.assertEqual(dec.source_sha256, expected_sha)
                self.assertEqual(dec.payload_sha256, expected_sha)

        arch_decisions = {
            dec.path: dec
            for dec in by_lens["architecture"].document_selection.decisions
        }
        self.assertNotIn("docs/architecture/mandatory-rules.md", arch_decisions)
        self.assertIn("docs/architecture.md", arch_decisions)
        self.assertNotEqual(arch_decisions["docs/architecture.md"].reason, "pinned")
        self.assertTrue(
            any(
                path.startswith("docs/adr/") and dec.reason != "pinned"
                for path, dec in arch_decisions.items()
            )
        )

    def test_compact_admission_with_realistic_diff_fits_unqualified_frame(self) -> None:
        catalog = load_review_categories_from_dir(CATEGORIES_DIR)
        stages = load_stages_from_dir(STAGES_DIR, category_catalog=catalog)
        changed_path = "packages/python/review-sensei-github/src/review_sensei_github/v6_fresh_analysis.py"
        diff = _realistic_diff(changed_path, line_count=160)
        self.assertGreater(len(diff.encode("utf-8")), 8_000)

        selection = build_review_context_selection(
            stages[0].categories,
            changed_paths=(changed_path,),
            context_store=RepositoryContextStore(ROOT),
        )
        provider = _RecordingProvider()
        service = ReviewService(
            provider,
            stages=stages,
            budget=ResourceBudget.create(max_provider_calls=4),
            work_budgets=ReviewWorkBudgets(
                mode="unified", batch_prompt_bytes=PROMPT_CEILING_BYTES
            ),
        )
        request = ReviewRequest(
            diff=diff,
            repository="malsabbagh/review-sensei",
            pull_request_number=270,
            base_sha="a" * 40,
            head_sha="b" * 40,
            active_category_ids=selection.active_category_ids,
            lens_contexts=selection.lens_contexts,
        )
        budgets = service.work_budgets.effective(
            limits=request.limits,
            resource=service.budget,
            mode="discovery",
            capabilities=None,
            output_tokens=None,
        )
        admission = admit_prompt_context(
            request,
            active_category_ids=selection.active_category_ids,
            changed_paths=(changed_path,),
            render=lambda selected: _rendered_complete_frame(
                service, selected, reviewed_paths=(changed_path,)
            ).removesuffix("\n\n" + _PROVIDER_OUTPUT_CORRECTION),
            fits=lambda prompt: budgets.fits_prompt(
                prompt + "\n\n" + _PROVIDER_OUTPUT_CORRECTION
            ),
        )
        complete_frame = (
            admission.prompt + "\n\n" + _PROVIDER_OUTPUT_CORRECTION
        ).encode("utf-8")
        self.assertLessEqual(len(complete_frame), PROMPT_CEILING_BYTES)
        self.assertIn(SHARED_DOCUMENT_PROMPT_FORMAT, admission.prompt)
        core_rule_text = (
            (RULES_DIR / "core-boundaries-and-contracts.md")
            .read_bytes()
            .decode("utf-8")
        )
        self.assertEqual(
            admission.prompt.count(
                json.dumps(core_rule_text, ensure_ascii=False)[1:-1]
            ),
            1,
        )
        for required_doc in (
            "docs/architecture/rules/core-boundaries-and-contracts.md",
            "docs/architecture/rules/security-credentials-and-broker.md",
            "docs/architecture/rules/testing-ci-and-release.md",
            "docs/architecture/rules/hosting-ledger-and-recovery.md",
        ):
            self.assertIn(required_doc, admission.prompt)

        run = service.run(request)
        self.assertEqual(len(provider.requests), 1)
        self.assertEqual(run.result.review_status, "complete")

    def test_missing_or_oversized_required_rule_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(ROOT / ".reviewsensei", root / ".reviewsensei")
            shutil.copytree(RULES_DIR, root / "docs" / "architecture" / "rules")
            (root / "AGENTS.md").write_text(
                "# Agents\nRules.\n", encoding="utf-8", newline="\n"
            )

            catalog = load_review_categories_from_dir(
                root / ".reviewsensei" / "categories"
            )
            stages = load_stages_from_dir(
                root / ".reviewsensei" / "stages", category_catalog=catalog
            )

            # 1. Missing required rule file fails closed with ContextLoadError.
            target = (
                root
                / "docs"
                / "architecture"
                / "rules"
                / "security-credentials-and-broker.md"
            )
            saved_bytes = target.read_bytes()
            try:
                target.unlink()
                with self.assertRaises(ContextLoadError):
                    build_review_context_selection(
                        stages[0].categories,
                        changed_paths=("src/review_sensei/diff.py",),
                        context_store=RepositoryContextStore(root),
                    )

                # 2. Required file exceeding MAX_CONTEXT_FILE_BYTES fails closed with ContextLoadError.
                target.write_bytes(b"x" * (MAX_CONTEXT_FILE_BYTES + 1))
                with self.assertRaises(ContextLoadError):
                    build_review_context_selection(
                        stages[0].categories,
                        changed_paths=("src/review_sensei/diff.py",),
                        context_store=RepositoryContextStore(root),
                    )

                # 3. Required file fitting MAX_CONTEXT_FILE_BYTES but overflowing 49,152-byte frame
                # raises PromptContextOverflow and makes zero provider calls.
                target.write_bytes(b"rule " + (b"x" * 44_000))
                selection = build_review_context_selection(
                    stages[0].categories,
                    changed_paths=("src/review_sensei/diff.py",),
                    context_store=RepositoryContextStore(root),
                )
                provider = _RecordingProvider()
                service = ReviewService(
                    provider,
                    stages=stages,
                    budget=ResourceBudget.create(max_provider_calls=4),
                    work_budgets=ReviewWorkBudgets(
                        mode="unified", batch_prompt_bytes=PROMPT_CEILING_BYTES
                    ),
                )
                diff = _realistic_diff("src/review_sensei/diff.py", line_count=40)
                request = ReviewRequest(
                    diff=diff,
                    active_category_ids=selection.active_category_ids,
                    lens_contexts=selection.lens_contexts,
                )
                budgets = service.work_budgets.effective(
                    limits=request.limits,
                    resource=service.budget,
                    mode="discovery",
                    capabilities=None,
                    output_tokens=None,
                )
                with self.assertRaises(PromptContextOverflow):
                    admit_prompt_context(
                        request,
                        active_category_ids=selection.active_category_ids,
                        changed_paths=("src/review_sensei/diff.py",),
                        render=lambda selected: _rendered_complete_frame(
                            service,
                            selected,
                            reviewed_paths=("src/review_sensei/diff.py",),
                        ).removesuffix("\n\n" + _PROVIDER_OUTPUT_CORRECTION),
                        fits=lambda prompt: budgets.fits_prompt(
                            prompt + "\n\n" + _PROVIDER_OUTPUT_CORRECTION
                        ),
                    )
                run = service.run(request)
                self.assertEqual(len(provider.requests), 0)
                self.assertEqual(run.result.review_status, "partial")
                self.assertIn(
                    "mandatory-context-and-evidence-oversized", run.result.summary
                )
            finally:
                target.write_bytes(saved_bytes)

    def test_v6_fresh_analysis_resolves_trusted_categories_and_fails_closed(
        self,
    ) -> None:
        self.assertEqual(
            _resolve_trusted_v6_stages(default_configuration(), policy_root=None),
            DEFAULT_STAGES,
        )
        _, default_cfg_digest = compute_trusted_policy_and_config_digests(
            default_configuration(),
            provider_name="openai-compatible",
            model_name="gpt-4o-mini",
        )
        repo_cfg = load_configuration(ROOT / ".reviewsensei.yml")
        _, repo_cfg_digest = compute_trusted_policy_and_config_digests(
            repo_cfg,
            provider_name="openai-compatible",
            model_name="gpt-4o-mini",
            policy_root=ROOT,
        )
        self.assertNotEqual(repo_cfg_digest, default_cfg_digest)

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            policy_root = tmp / "policy"
            policy_root.mkdir()
            (policy_root / ".reviewsensei.yml").write_text(
                "schema: 1\ninference:\n  backend: openai-compatible\n  model: gpt-4o-mini\n"
                "advanced:\n  endpoint:\n    base_url: https://api.openai.com/v1\n"
                "    allow_custom_endpoint: true\n",
                encoding="utf-8",
                newline="\n",
            )
            shutil.copytree(ROOT / ".reviewsensei", policy_root / ".reviewsensei")
            shutil.copytree(RULES_DIR, policy_root / "docs" / "architecture" / "rules")
            (policy_root / "AGENTS.md").write_text(
                "# Policy\n", encoding="utf-8", newline="\n"
            )

            repo = tmp / "repo"
            repo.mkdir()
            _git(repo, "init")
            _git(repo, "config", "core.autocrlf", "false")
            (repo / "src" / "review_sensei").mkdir(parents=True)
            (repo / "src" / "review_sensei" / "diff.py").write_text(
                "def parse():\n    return 1\n", encoding="utf-8", newline="\n"
            )
            _git(repo, "add", ".")
            _git(
                repo,
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "-m",
                "base",
            )
            base_sha = _git(repo, "rev-parse", "HEAD")
            (repo / "src" / "review_sensei" / "diff.py").write_text(
                "def parse():\n    return 2\n", encoding="utf-8", newline="\n"
            )
            _git(repo, "add", ".")
            _git(
                repo,
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "-m",
                "head",
            )
            head_sha = _git(repo, "rev-parse", "HEAD")

            transport = _V6GitTransport(repo, base_sha=base_sha, head_sha=head_sha)
            policy_cfg = load_configuration(policy_root / ".reviewsensei.yml")
            _, expected_policy_cfg_digest = compute_trusted_policy_and_config_digests(
                policy_cfg,
                environ={"OPENAI_API_KEY": "sk-test"},
                policy_root=policy_root,
            )
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}):
                ctx = prepare_v6_fresh_analysis_context(
                    owner="octo-org",
                    repo="widget",
                    pull_request=42,
                    head_sha=head_sha,
                    workflow_token_transport=transport,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    policy_root=policy_root,
                )
            self.assertEqual(ctx.configuration_digest, expected_policy_cfg_digest)
            arch_lens = next(
                lc for lc in ctx.lens_contexts if lc.category_id == "architecture"
            )
            self.assertIn(
                "docs/architecture/rules/core-boundaries-and-contracts.md",
                {doc.path for doc in arch_lens.documents},
            )
            expected_sha = hashlib.sha256(
                (
                    policy_root
                    / "docs"
                    / "architecture"
                    / "rules"
                    / "core-boundaries-and-contracts.md"
                ).read_bytes()
            ).hexdigest()
            arch_decisions = {
                dec.path: dec for dec in arch_lens.document_selection.decisions
            }
            self.assertEqual(
                arch_decisions[
                    "docs/architecture/rules/core-boundaries-and-contracts.md"
                ].source_sha256,
                expected_sha,
            )

            # Removing a required rule file in policy_root fails closed before inference.
            (
                policy_root
                / "docs"
                / "architecture"
                / "rules"
                / "core-boundaries-and-contracts.md"
            ).unlink()
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}):
                with self.assertRaises(ContextLoadError):
                    prepare_v6_fresh_analysis_context(
                        owner="octo-org",
                        repo="widget",
                        pull_request=42,
                        head_sha=head_sha,
                        workflow_token_transport=transport,
                        granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                        policy_root=policy_root,
                    )

            # Internal symlink under policy_root (even targeting another subdir inside
            # policy_root) is rejected by _resolve_trusted_v6_subdir.
            symlink_target = policy_root / "alt_categories"
            symlink_target.mkdir()
            (symlink_target / "01-correctness.json").write_bytes(
                (
                    policy_root / ".reviewsensei" / "categories" / "01-correctness.json"
                ).read_bytes()
            )
            from review_sensei_github.v6_fresh_analysis import (
                _resolve_trusted_v6_subdir,
            )

            internal_link = policy_root / ".reviewsensei" / "categories_link"
            try:
                internal_link.symlink_to(symlink_target, target_is_directory=True)
            except OSError as exc:
                self.skipTest(f"symlink creation unavailable: {exc}")
            with self.assertRaisesRegex(ReviewInputError, "symbolic links"):
                _resolve_trusted_v6_subdir(
                    policy_root, internal_link, label="categories"
                )


if __name__ == "__main__":
    unittest.main()
