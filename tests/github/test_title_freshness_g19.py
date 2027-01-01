"""G19: Core CLI pull-request title freshness binding."""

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
from review_sensei.models import ProviderRequest, ProviderResponse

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
            text=json.dumps({"summary": "Clean review pass.", "comments": []}),
            provider=self.name,
            model=self.model,
        )


class _Registry:
    def __init__(self, provider: _RecordingProvider) -> None:
        self._provider = provider

    def create(self, _settings: Any) -> _RecordingProvider:
        return self._provider


class TitleFreshnessG19Tests(unittest.TestCase):
    def test_core_cli_binds_exact_multibyte_title_without_truncation(self) -> None:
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
            cli_provider = _RecordingProvider()
            exact_cli_title = ("🧪" * 1023) + "é" + "a"  # 4092 + 2 + 1 = 4095B
            with (
                patch.dict(os.environ, {}, clear=True),
                patch(
                    "review_sensei.cli.default_registry",
                    return_value=_Registry(cli_provider),
                ),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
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
                        f"--title={exact_cli_title}",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(len(cli_provider.requests), 1)
            self.assertIn(exact_cli_title, cli_provider.requests[0].prompt)


if __name__ == "__main__":
    unittest.main()
