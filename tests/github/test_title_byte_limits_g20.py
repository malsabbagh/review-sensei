"""G20: PR title UTF-8 byte limits across core CLI, ReviewRequest, and ConversationContext (4,096B)."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from review_sensei import cli as core_cli
from review_sensei.errors import ReviewInputError
from review_sensei.models import (
    ConversationContext,
    ProviderRequest,
    ProviderResponse,
    ReviewRequest,
)
from review_sensei.service import ReviewService
from review_sensei.stages import Stage
from review_sensei.validation import DEFAULT_REVIEW_LIMITS, ReviewLimits

BASE = "a" * 40
HEAD = "b" * 40


class _RecordingProvider:
    name = "fixture"
    model: str | None = "fixture-model"
    endpoint = "https://fixture.example/api"
    completion_contract = "bounded-complete-text-v1"

    def __init__(self) -> None:
        self.requests: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.requests.append(request)
        return ProviderResponse(
            text=json.dumps({"summary": "Reviewed cleanly.", "comments": []}),
            provider=self.name,
            model=self.model,
        )


class _Registry:
    def __init__(self, provider: _RecordingProvider) -> None:
        self._provider = provider

    def create(self, _settings: Any) -> _RecordingProvider:
        return self._provider


class TitleByteLimitsG20Tests(unittest.TestCase):
    def test_utf8_multibyte_boundaries_at_4095_4096_4097(
        self,
    ) -> None:
        self.assertEqual(DEFAULT_REVIEW_LIMITS.max_title_bytes, 4096)

        core_cases: list[tuple[str, str, int, bool]] = [
            ("ascii-4095", "a" * 4095, 4095, True),
            ("ascii-4096", "a" * 4096, 4096, True),
            ("ascii-4097", "a" * 4097, 4097, False),
            ("latin2b-4095", ("é" * 2047) + "a", 4095, True),
            ("latin2b-4096", "é" * 2048, 4096, True),
            ("latin2b-4097", ("é" * 2048) + "a", 4097, False),
            ("cjk3b-4095", "漢" * 1365, 4095, True),
            ("cjk3b-4096", ("漢" * 1365) + "a", 4096, True),
            ("cjk3b-4097", ("漢" * 1365) + "é", 4097, False),
            ("emoji4b-4095", ("🧪" * 1023) + "abc", 4095, True),
            ("emoji4b-4096", "🧪" * 1024, 4096, True),
            ("emoji4b-4097", ("🧪" * 1024) + "a", 4097, False),
        ]
        diff = (
            "diff --git a/src/app.py b/src/app.py\n"
            "--- a/src/app.py\n"
            "+++ b/src/app.py\n"
            "@@ -1 +1,2 @@\n"
            " x = 1\n"
            "+y = 2\n"
        )
        provider = _RecordingProvider()
        service = ReviewService(
            provider,
            stages=(
                Stage(
                    "review",
                    "Context:\n{context_text}\nDiff:\n{diff}",
                    ("summary", "comments"),
                ),
            ),
        )
        for label, sample, expected_bytes, expected_admitted in core_cases:
            self.assertEqual(len(sample.encode("utf-8")), expected_bytes)
            with self.subTest(label=label):
                core_limits = ReviewLimits(max_title_bytes=4096)
                common_req_kwargs: dict[str, Any] = {
                    "diff": diff,
                    "repository": "owner/repo",
                    "pull_request_number": 7,
                    "title": sample,
                    "base_sha": BASE,
                    "head_sha": HEAD,
                    "limits": core_limits,
                }
                if expected_admitted:
                    req = ReviewRequest(**common_req_kwargs)
                    self.assertEqual(req.title, sample)
                else:
                    calls_before = len(provider.requests)
                    with self.assertRaisesRegex(
                        ReviewInputError,
                        "review title exceeds the configured size limit",
                    ):
                        ReviewRequest(**common_req_kwargs)
                    self.assertEqual(len(provider.requests), calls_before)

        # Direct core recovery once shortened from 4,097 bytes to 4,096 bytes:
        recovered_title = "🧪" * 1024
        run = service.run(
            ReviewRequest(
                diff=diff,
                repository="owner/repo",
                pull_request_number=7,
                title=recovered_title,
                base_sha=BASE,
                head_sha=HEAD,
            )
        )
        assert run.result is not None
        self.assertEqual(run.result.review_status, "complete")
        self.assertIn(recovered_title, provider.requests[-1].prompt)

    def test_custom_core_title_limit_rejects_above_512_bytes(self) -> None:
        narrow_limits = ReviewLimits(max_title_bytes=512)
        with self.assertRaises(ReviewInputError):
            ReviewRequest(
                diff="diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n-a\n+b\n",
                title="x" * 513,
                limits=narrow_limits,
            )

    def test_real_core_entry_point_utf8_limit_minus_1_exact_limit_plus_1_and_multibyte_straddles(
        self,
    ) -> None:
        """Exercise real core CLI (`review_sensei.cli.main`) and ConversationContext at exact byte boundaries."""
        core_entry_matrix: list[tuple[str, str, int, bool]] = [
            ("core-limit-minus-1-4095", ("🧪" * 1023) + "abc", 4095, True),
            ("core-exact-limit-4096", ("漢" * 1364) + "🧪", 4096, True),
            ("core-limit-plus-1-ascii-4097", "a" * 4097, 4097, False),
            ("core-straddle-2b-4095-to-4097", ("a" * 4095) + "é", 4097, False),
            ("core-straddle-3b-4095-to-4098", ("a" * 4095) + "漢", 4098, False),
            ("core-straddle-4b-4095-to-4099", ("a" * 4095) + "🧪", 4099, False),
        ]
        with tempfile.TemporaryDirectory() as cli_dir:
            diff_path = Path(cli_dir) / "change.patch"
            config_path = Path(cli_dir) / ".reviewsensei.yml"
            config_path.write_text(
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\n",
                encoding="utf-8",
                newline="\n",
            )
            diff_path.write_text(
                "diff --git a/src/app.py b/src/app.py\n"
                "--- a/src/app.py\n"
                "+++ b/src/app.py\n"
                "@@ -1 +1,2 @@\n"
                " x = 1\n"
                "+y = 2\n",
                encoding="utf-8",
                newline="\n",
            )
            for label, sample, byte_count, should_admit in core_entry_matrix:
                self.assertEqual(len(sample.encode("utf-8")), byte_count)
                with self.subTest(surface="core-cli-and-conversation", label=label):
                    if should_admit:
                        ctx = ConversationContext(
                            pull_request_number=7,
                            base_sha=BASE,
                            head_sha=HEAD,
                            pull_request_title=sample,
                        )
                        self.assertEqual(ctx.pull_request_title, sample)
                    else:
                        with self.assertRaisesRegex(
                            ReviewInputError,
                            "conversation pull request title exceeds the configured size limit",
                        ):
                            ConversationContext(
                                pull_request_number=7,
                                base_sha=BASE,
                                head_sha=HEAD,
                                pull_request_title=sample,
                            )

                    cli_provider = _RecordingProvider()
                    err_buf = io.StringIO()
                    with (
                        patch.dict(os.environ, {}, clear=True),
                        patch(
                            "review_sensei.cli.default_registry",
                            return_value=_Registry(cli_provider),
                        ),
                        redirect_stdout(io.StringIO()),
                        redirect_stderr(err_buf),
                    ):
                        rc = core_cli.main(
                            [
                                "--diff",
                                str(diff_path),
                                "--config",
                                str(config_path),
                                "--repository",
                                "owner/repo",
                                "--pull-request",
                                "7",
                                "--base-sha",
                                BASE,
                                "--head-sha",
                                HEAD,
                                "--no-learning-proposals",
                                f"--title={sample}",
                            ]
                        )
                    if should_admit:
                        self.assertEqual(rc, 0, err_buf.getvalue())
                        self.assertEqual(len(cli_provider.requests), 1)
                        self.assertIn(sample, cli_provider.requests[0].prompt)
                    else:
                        self.assertNotEqual(rc, 0)
                        self.assertEqual(len(cli_provider.requests), 0)
                        self.assertIn(
                            "review title exceeds the configured size limit",
                            err_buf.getvalue(),
                        )


if __name__ == "__main__":
    unittest.main()
