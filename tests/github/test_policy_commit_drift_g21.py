"""G21: Default-branch policy commit drift fail-closed guard and fresh-admission recovery."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from review_sensei import cli as core_cli
from review_sensei.budgets import MIN_PROMPT_BYTES
from review_sensei.configuration import load_configuration
from review_sensei.context import RepositoryContextStore, admit_prompt_context
from review_sensei.diff import analyze_diff
from review_sensei.document_context import DocumentDecision, DocumentSelectionReport
from review_sensei.errors import ReviewInputError
from review_sensei.models import (
    ProviderResponse,
    ReviewLensContext,
    ReviewLimits,
    ReviewRequest,
)
from review_sensei.outcomes import ResourceBudget
from review_sensei.service import DEFAULT_STAGES, ReviewService
from review_sensei.stages import ContextDocumentSource, ReviewCategory, Stage


def _disable_crlf_conversion(repo_root: Any) -> None:
    """Prevent Windows autocrlf from making the working copy look dirty."""
    subprocess.run(
        ["git", "-C", str(repo_root), "config", "core.autocrlf", "false"],
        check=True,
        capture_output=True,
    )


def _checked_out_head(repo_root: Any) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        text=True,
        stderr=subprocess.PIPE,
    ).strip()


def _advance_remote_default_branch(
    repo_root: Any,
    *,
    frozen_commit: str,
    filename: str,
    content: bytes,
    message: str,
) -> str:
    """Advance remote main to P' while keeping the runner's frozen checkout at P.

    ``review_run.bootstrap`` authenticates both the local Git checkout in
    ``repo_root`` (``git rev-parse HEAD`` and ``git show <P>:.reviewsensei.yml``)
    and the remote HTTP ``/git/ref/heads/main`` endpoint. Creating ``P'`` in the
    fixture repository and detaching back to ``P`` exercises both boundaries.
    """
    _disable_crlf_conversion(repo_root)
    target = repo_root / filename
    target.write_bytes(content)
    subprocess.run(
        ["git", "-C", str(repo_root), "add", filename],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(repo_root),
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-m",
            message,
        ],
        check=True,
        capture_output=True,
    )
    live_sha = _checked_out_head(repo_root)
    subprocess.run(
        [
            "git",
            "-C",
            str(repo_root),
            "checkout",
            "--force",
            "--quiet",
            "--detach",
            frozen_commit,
        ],
        check=True,
        capture_output=True,
    )
    return live_sha


def _checkout_fresh_policy(repo_root: Any, policy_commit: str) -> None:
    _disable_crlf_conversion(repo_root)
    subprocess.run(
        [
            "git",
            "-C",
            str(repo_root),
            "checkout",
            "--force",
            "--quiet",
            "--detach",
            policy_commit,
        ],
        check=True,
        capture_output=True,
    )


BASE = "a" * 40
HEAD = "b" * 40


class PolicyCommitDriftG21Tests(unittest.TestCase):
    def test_engine_context_document_and_configuration_drift_on_real_core_entry_points(
        self,
    ) -> None:
        """Exercise RepositoryContextStore, load_configuration, admit_prompt_context, ReviewService, and CLI across P0 -> P1 -> P2."""

        class _RecordingProvider:
            name = "fixture"
            model: str | None = "fixture-model"
            endpoint: str | None = "https://fixture.example/api"
            completion_contract = "bounded-complete-text-v1"

            def __init__(self) -> None:
                self.requests: list[Any] = []

            def complete(self, req: Any) -> ProviderResponse:
                self.requests.append(req)
                return ProviderResponse(
                    json.dumps({"summary": "Reviewed diff.", "comments": []}),
                    self.name,
                    self.model,
                )

        multi_file_diff = (
            "diff --git a/src/first.py b/src/first.py\n"
            "--- /dev/null\n"
            "+++ b/src/first.py\n"
            "@@ -0,0 +1,2 @@\n"
            "+first = 1\n"
            "+first_b = 2\n"
            "diff --git a/src/second.py b/src/second.py\n"
            "--- /dev/null\n"
            "+++ b/src/second.py\n"
            "@@ -0,0 +1,2 @@\n"
            "+second = 1\n"
            "+second_b = 2\n"
        )
        rules_rel = "docs/architecture/mandatory-rules.md"
        sources = (ContextDocumentSource(path=rules_rel, required=True),)

        def _build_request_from_checkout(repo_dir: Path) -> ReviewRequest:
            docs = RepositoryContextStore(repo_dir).for_sources(sources)
            self.assertEqual(len(docs), 1)
            doc = docs[0]
            decision = DocumentDecision(
                doc.path,
                "selected",
                "pinned",
                doc.sha256,
                doc.sha256,
                len(doc.content.encode("utf-8")),
            )
            lens = ReviewLensContext(
                "architecture",
                documents=(doc,),
                document_selection=DocumentSelectionReport((decision,)),
            )
            return ReviewRequest(
                diff=multi_file_diff,
                repository="owner/repo",
                pull_request_number=7,
                base_sha=BASE,
                head_sha=HEAD,
                active_category_ids=("architecture",),
                lens_contexts=(lens,),
                limits=ReviewLimits(max_diff_files=1),
                orchestrate_large_changes=True,
            )

        with tempfile.TemporaryDirectory() as directory:
            repo_dir = Path(directory) / "repo"
            repo_dir.mkdir()
            subprocess.run(
                ["git", "-C", str(repo_dir), "init"],
                check=True,
                capture_output=True,
            )
            _disable_crlf_conversion(repo_dir)
            (repo_dir / ".reviewsensei.yml").write_bytes(
                b"schema: 1\ninference:\n  backend: local-ollama\n"
            )
            (repo_dir / "docs" / "architecture").mkdir(parents=True)
            (repo_dir / rules_rel).write_bytes(
                b"# Architecture Rules v1\nAll adapters MUST validate inputs.\n"
            )
            subprocess.run(
                ["git", "-C", str(repo_dir), "add", "."],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo_dir),
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=fixture@example.invalid",
                    "commit",
                    "-m",
                    "init P0",
                ],
                check=True,
                capture_output=True,
            )
            p0 = _checked_out_head(repo_dir)
            cfg_p0 = load_configuration(repo_dir / ".reviewsensei.yml")
            req_p0 = _build_request_from_checkout(repo_dir)

            category = ReviewCategory.from_dict(
                json.loads(
                    (
                        Path(__file__).resolve().parents[2]
                        / "src/review_sensei/default_categories/03-architecture.json"
                    ).read_text(encoding="utf-8")
                )
            )
            stage = Stage(
                name="review",
                prompt_template=DEFAULT_STAGES[0].prompt_template,
                outputs=("summary", "comments"),
                categories=(category,),
            )

            provider = _RecordingProvider()
            partial_service = ReviewService(
                provider,
                stages=(stage,),
                budget=ResourceBudget.create(max_provider_calls=1),
            )
            run_p0 = partial_service.run(req_p0)
            assert run_p0.result is not None
            self.assertEqual(run_p0.result.review_status, "partial")
            self.assertEqual(len(provider.requests), 1)
            self.assertIn("Architecture Rules v1", provider.requests[0].prompt)

            # Advance to P1 with unrelated README edit; policy & context bytes are identical:
            p1 = _advance_remote_default_branch(
                repo_dir,
                frozen_commit=p0,
                filename="README.md",
                content=b"# Unrelated README on P1\n",
                message="docs: P1",
            )
            _checkout_fresh_policy(repo_dir, p1)
            cfg_p1 = load_configuration(repo_dir / ".reviewsensei.yml")
            req_p1 = _build_request_from_checkout(repo_dir)
            self.assertEqual(cfg_p0, cfg_p1)
            self.assertEqual(
                partial_service.context_cache_key(req_p0),
                partial_service.context_cache_key(req_p1),
            )

            # Advance to P2 modifying BOTH mandatory-rules.md and .reviewsensei.yml:
            (repo_dir / rules_rel).write_bytes(
                b"# Architecture Rules v2\nAll adapters MUST fail closed on policy drift.\n"
            )
            subprocess.run(
                ["git", "-C", str(repo_dir), "add", rules_rel],
                check=True,
                capture_output=True,
            )
            p2 = _advance_remote_default_branch(
                repo_dir,
                frozen_commit=p1,
                filename=".reviewsensei.yml",
                content=b"schema: 1\ninference:\n  backend: cloud-ollama\n",
                message="chore: update rules and backend on P2",
            )
            _checkout_fresh_policy(repo_dir, p2)
            cfg_p2 = load_configuration(repo_dir / ".reviewsensei.yml")
            req_p2 = _build_request_from_checkout(repo_dir)
            self.assertNotEqual(cfg_p0, cfg_p2)
            self.assertNotEqual(
                partial_service.context_cache_key(req_p0),
                partial_service.context_cache_key(req_p2),
            )

            # Stale partial continuation from P0 MUST be refused at P2 before provider calls:
            with self.assertRaisesRegex(
                ReviewInputError,
                "prior partial review continuation scope is missing or does not match current request",
            ):
                partial_service.run(req_p2, prior_partial=run_p0.result)
            self.assertEqual(len(provider.requests), 1)

            # Prompt context admission at P2 stays strictly inside MIN_PROMPT_BYTES:
            admitted_ctx = admit_prompt_context(
                req_p2,
                active_category_ids=("architecture",),
                changed_paths=("src/first.py", "src/second.py"),
                render=lambda selected: partial_service._format_prompt(
                    stage,
                    selected,
                    active_categories=(category,),
                    coverage_mode="full",
                    reviewed_paths=("src/first.py", "src/second.py"),
                    related_paths=(),
                    max_prompt_bytes=MIN_PROMPT_BYTES,
                    analysis=analyze_diff(selected.diff),
                ),
                fits=lambda prompt: len(prompt.encode("utf-8")) <= MIN_PROMPT_BYTES,
            )
            self.assertNotIsInstance(admitted_ctx, Exception)

            # Fresh ReviewService run and real review_sensei.cli.main at P2 evaluate v2 cleanly:
            full_service = ReviewService(
                provider,
                stages=(stage,),
                budget=ResourceBudget.create(max_provider_calls=4),
            )
            run_p2 = full_service.run(req_p2)
            assert run_p2.result is not None
            self.assertEqual(run_p2.result.review_status, "complete")
            self.assertIn("Architecture Rules v2", provider.requests[-1].prompt)

            diff_file = Path(directory) / "change.patch"
            fixture_resp = Path(directory) / "fixture.json"
            out_json = Path(directory) / "out.json"
            diff_file.write_text(multi_file_diff, encoding="utf-8", newline="\n")
            self.assertEqual(diff_file.read_bytes(), multi_file_diff.encode("utf-8"))
            fixture_resp.write_text(
                json.dumps({"summary": "CLI P2 review.", "comments": []}),
                encoding="utf-8",
                newline="\n",
            )
            with patch.dict(
                os.environ,
                {"HOME": directory, "PATH": os.environ.get("PATH", "")},
                clear=True,
            ):
                rc_cli = core_cli.main(
                    [
                        "--diff",
                        str(diff_file),
                        "--context-root",
                        str(repo_dir),
                        "--config",
                        str(repo_dir / ".reviewsensei.yml"),
                        "--provider",
                        "fixture",
                        "--fixture-response",
                        str(fixture_resp),
                        "--format",
                        "json",
                        "--output",
                        str(out_json),
                    ]
                )
            self.assertEqual(rc_cli, 0)
            cli_payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(cli_payload["review_status"], "complete")


if __name__ == "__main__":
    unittest.main()
