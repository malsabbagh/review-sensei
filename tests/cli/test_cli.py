import importlib.metadata
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from review_sensei import ProviderResponse
from review_sensei.cli import (
    _cli_option_set,
    _doctor_parser,
    _explicit_cli_options,
    _learnings_parser,
    _parser,
    _plan_parser,
    _review_exit_status,
    main,
    resolve_review_inference,
)
from review_sensei.errors import ReviewInputError
from review_sensei.outcomes import RunOutcome

try:
    from isolated_working_directory import IsolatedWorkingDirectoryMixin
except ModuleNotFoundError:
    from tests.support.isolated_working_directory import IsolatedWorkingDirectoryMixin

DIFF = """diff --git a/src/app.py b/src/app.py
--- a/src/app.py
+++ b/src/app.py
@@ -1 +1,2 @@
 keep
+change
"""


class FakeProvider:
    name = "fake"
    model = "fake-model"

    def __init__(self):
        self.requests = []

    def complete(self, request):
        self.requests.append(request)
        return ProviderResponse(
            text='{"summary":"Architecture reviewed."}',
            provider=self.name,
            model=self.model,
        )


class SymbolContextProvider(FakeProvider):
    def complete(self, request):
        self.requests.append(request)
        return ProviderResponse(
            text=(
                '{"summary":"Architecture reviewed.","comments":[],'
                '"learning_proposals":[]}'
            ),
            provider=self.name,
            model=self.model,
        )


class FakeRegistry:
    def __init__(self, provider):
        self.provider = provider

    def create(self, settings):
        return self.provider


class CliTests(IsolatedWorkingDirectoryMixin, unittest.TestCase):
    def test_interrupted_response_closes_file_before_exception_is_released(self):
        from review_sensei._cancellation import request_interrupt
        from review_sensei.providers.transport import _CancellationSafeHTTPResponse

        stream = io.BytesIO()
        self.addCleanup(stream.close)

        class InterruptedSocket:
            def makefile(self, mode):
                request_interrupt()
                return stream

        try:
            _CancellationSafeHTTPResponse(InterruptedSocket())
        except KeyboardInterrupt as exc:
            # The traceback still owns the unfinished response. Finalization
            # cannot be responsible for releasing the socket file.
            self.assertIsNotNone(exc.__traceback__)
            self.assertTrue(stream.closed)
        else:
            self.fail("the deferred interrupt was lost")

    def test_cli_defers_cancellation_only_until_response_construction_finishes(self):
        import signal

        from review_sensei._cancellation import defer_interrupt
        from review_sensei.cli import _sigterm_as_keyboard_interrupt

        original_int = signal.getsignal(signal.SIGINT)
        original_term = signal.getsignal(signal.SIGTERM)
        self.addCleanup(signal.signal, signal.SIGINT, original_int)
        signal.signal(signal.SIGINT, signal.default_int_handler)
        with _sigterm_as_keyboard_interrupt():
            for name in (signal.SIGINT, signal.SIGTERM):
                handler = signal.getsignal(name)
                completed = []
                with self.subTest(name=name), self.assertRaises(KeyboardInterrupt):
                    with defer_interrupt():
                        with defer_interrupt():
                            handler(name, None)
                        completed.append(True)
                self.assertEqual(completed, [True])
                with self.assertRaises(KeyboardInterrupt):
                    handler(name, None)
        self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)
        self.assertIs(signal.getsignal(signal.SIGTERM), original_term)
        for custom in (signal.SIG_IGN, lambda *_: None):
            signal.signal(signal.SIGINT, custom)
            with _sigterm_as_keyboard_interrupt():
                self.assertIs(signal.getsignal(signal.SIGINT), custom)
            self.assertIs(signal.getsignal(signal.SIGINT), custom)

    @unittest.skipUnless(
        os.name == "posix",
        "SIGTERM delivery to a Python handler is POSIX; Windows job "
        "termination does not deliver it to the process",
    )
    def test_sigterm_is_normalized_to_cancellation_cleanup(self):
        # GitHub cancellation escalates to SIGTERM. It must unwind through
        # the same KeyboardInterrupt cleanup as SIGINT (exit 130) instead
        # of killing the process before its reservation abort can run.
        import signal

        def _terminate(argv=None, *, hosted_hooks=None):
            os.kill(os.getpid(), signal.SIGTERM)
            return 0

        with (
            patch("review_sensei.cli._main", side_effect=_terminate),
            redirect_stderr(io.StringIO()),
        ):
            status = main([])
        self.assertEqual(status, 130)

    @unittest.skipUnless(
        os.name == "posix",
        "SIGTERM delivery to a Python handler is POSIX; Windows job "
        "termination does not deliver it to the process",
    )
    def test_sigterm_mid_run_unwinds_through_cleanup_in_a_subprocess(self):
        # Real delivery, not a synchronous mock: SIGTERM arrives from a
        # timer while the command sleeps, and must still unwind through
        # the KeyboardInterrupt cleanup (exit 130), which is where a
        # review releases its reservation.
        child = (
            "import os, signal, sys, threading, time\n"
            "import review_sensei.cli as cli\n"
            "def fake(argv=None, *, hosted_hooks=None):\n"
            "    threading.Timer(0.3, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()\n"
            "    try:\n"
            "        time.sleep(30)\n"
            "    except KeyboardInterrupt:\n"
            "        print('cleanup-ran', flush=True)\n"
            "        raise\n"
            "    return 0\n"
            "cli._main = fake\n"
            "sys.exit(cli.main([]))\n"
        )
        completed = subprocess.run(
            [sys.executable, "-c", child],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(completed.returncode, 130)
        self.assertIn("cleanup-ran", completed.stdout)

    def test_unified_cli_receipts_restart_without_provider_calls_and_require_policy(
        self,
    ):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            config = root / "config.yml"
            config.write_text(
                "schema: 1\ngithub:\n  artifacts: diagnostics\nadvanced:\n  review_work:\n    mode: unified\n"
            )
            diff = root / "change.patch"
            diff.write_text(DIFF, encoding="utf-8", newline="\n")
            key = root / "authentication-key"
            key.write_bytes(b"k" * 32)
            key.chmod(0o600)
            arguments = [
                "--provider",
                "local-ollama",
                "--model",
                "qwen3.5:4b",
                "--config",
                str(config),
                "--diff",
                str(diff),
                "--work-recovery-dir",
                str(root / "receipts"),
                "--work-recovery-key-file",
                str(key),
            ]
            for expected_calls in (1, 0):
                provider = SymbolContextProvider()
                with (
                    patch(
                        "review_sensei.cli.default_registry",
                        return_value=FakeRegistry(provider),
                    ),
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(io.StringIO()),
                ):
                    status = main(arguments)
                self.assertEqual(status, 0)
                self.assertEqual(len(provider.requests), expected_calls)
            config.write_text(
                "schema: 1\nadvanced:\n  review_work:\n    mode: unified\n"
            )
            provider = SymbolContextProvider()
            with (
                patch(
                    "review_sensei.cli.default_registry",
                    return_value=FakeRegistry(provider),
                ),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                status = main(arguments)
            self.assertEqual(status, 2)
            self.assertFalse(provider.requests)

    def test_retired_provider_mode_does_not_select_a_review_backend(self):
        with patch.dict(
            "os.environ",
            {"REVIEWSENSEI_PROVIDER_MODE": "cloud", "OLLAMA_API_KEY": "secret"},
            clear=True,
        ):
            argv = [
                "--provider",
                "local-ollama",
                "--model",
                "qwen3.5:4b",
                "--diff",
                "review.patch",
            ]
            args = _parser().parse_args(argv)
            settings, api_key = resolve_review_inference(args, argv)
        self.assertEqual(settings.name, "ollama")
        self.assertEqual(settings.base_url, "http://127.0.0.1:11434/api")
        self.assertEqual(settings.model, "qwen3.5:4b")
        self.assertIsNone(api_key)

        with patch.dict(
            "os.environ",
            {"REVIEWSENSEI_PROVIDER_MODE": "local", "OLLAMA_API_KEY": "secret"},
            clear=True,
        ):
            argv = [
                "--model",
                "deepseek-v4.1-flash:cloud",
                "--diff",
                "review.patch",
                "--provider",
                "cloud-ollama",
            ]
            args = _parser().parse_args(argv)
            settings, api_key = resolve_review_inference(args, argv)
        self.assertEqual(settings.name, "ollama")
        self.assertEqual(settings.base_url, "https://ollama.com/api")
        self.assertEqual(settings.model, "deepseek-v4.1-flash:cloud")
        self.assertEqual(api_key, "secret")

    def test_parser_does_not_invent_an_openai_route(self):
        args = _parser().parse_args(["--provider", "openai-compatible"])
        self.assertIsNone(args.base_url)
        self.assertIsNone(args.model)
        self.assertIsNone(args.api_key_env)

    def test_parser_does_not_invent_a_fixture_model(self):
        args = _parser().parse_args(["--provider", "fixture"])
        self.assertIsNone(args.model)
        self.assertIsNone(args.api_key_env)

    def test_cli_option_set_detects_space_separated_values(self):
        self.assertTrue(_cli_option_set(["--model", "gpt-4o"], "--model"))
        self.assertFalse(
            _cli_option_set(["--provider", "openai-compatible"], "--model")
        )
        self.assertTrue(_cli_option_set(["--model=gpt-4o"], "--model"))

    def test_openai_timeout_warns_about_retired_environment_value(self):
        with patch.dict("os.environ", {"OPENAI_TIMEOUT_SECONDS": "abc"}, clear=True):
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                status = main(
                    [
                        "--model",
                        "gpt-4o-mini",
                        "--diff",
                        "review.patch",
                        "--provider",
                        "openai-compatible",
                    ]
                )
        self.assertEqual(status, 2)
        self.assertIn("reason=invalid-input", stderr.getvalue())
        self.assertIn(
            "OPENAI_TIMEOUT_SECONDS has no effect on a review", stderr.getvalue()
        )

    def test_operational_help_matches_partial_and_skipped_exit_statuses(self):
        with patch.dict("os.environ", {}, clear=True):
            parser = _parser()
            args = parser.parse_args(["--exit-semantics", "operational"])
            help_text = " ".join(parser.format_help().split())
        self.assertIn("0 for non-failure outcomes", help_text)
        self.assertIn("including partial and skipped runs", help_text)
        self.assertIn(
            "neither code establishes full review coverage or approval", help_text
        )
        self.assertNotIn("1 for a failed or skipped one", help_text)
        for status in ("partial", "skipped_policy", "skipped_stale"):
            with self.subTest(status=status):
                self.assertEqual(_review_exit_status(args, RunOutcome(status)), 0)
        self.assertEqual(_review_exit_status(args, RunOutcome("action_required")), 1)

    def test_operational_semantics_classify_spellings_after_a_route_error(self):
        for spelling in (
            ["--exit-semantics", "operational"],
            ["--exit-semantics=operational"],
            ["--exit-seman", "operational"],
        ):
            with self.subTest(spelling=spelling):
                with patch.dict(
                    "os.environ", {"OPENAI_TIMEOUT_SECONDS": "abc"}, clear=True
                ):
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        status = main(
                            [
                                "--model=-bad-model",
                                "--diff",
                                "review.patch",
                                "--provider",
                                "openai-compatible",
                                *spelling,
                            ]
                        )
                error_text = stderr.getvalue()
            self.assertEqual(status, 1)
            self.assertNotIn("reason=invalid-input", error_text)
            self.assertIn("model must not start", error_text)

    def test_review_timeout_ignores_the_retired_provider_environment(self):
        with patch.dict(
            "os.environ",
            {
                "OPENAI_API_KEY": "openai-secret",
                "REVIEWSENSEI_OPENAI_TIMEOUT_SECONDS": "45",
                "OPENAI_TIMEOUT_SECONDS": "9",
            },
            clear=True,
        ):
            argv = [
                "--model",
                "gpt-4o-mini",
                "--diff",
                "review.patch",
                "--provider",
                "openai-compatible",
            ]
            args = _parser().parse_args(argv)
            settings, _ = resolve_review_inference(args, argv)
            self.assertEqual(settings.timeout_seconds, 900.0)

            explicit = [*argv, "--timeout-seconds", "45"]
            args = _parser().parse_args(explicit)
            settings, _ = resolve_review_inference(args, explicit)
        self.assertEqual(settings.timeout_seconds, 45.0)

    def test_cli_option_set_ignores_empty_space_separated_values(self):
        self.assertFalse(_cli_option_set(["--model", ""], "--model"))
        self.assertFalse(_cli_option_set(["--model"], "--model"))

    def test_cli_option_set_detects_equals_form_and_rejects_empty_values(self):
        self.assertTrue(
            _cli_option_set(["--api-key-env=OPENAI_API_KEY"], "--api-key-env")
        )
        self.assertFalse(_cli_option_set(["--api-key-env="], "--api-key-env"))

    def test_explicit_cli_options_treat_unknown_hyphen_values_as_set(self):
        argv = ["--model", "--looks-like-flag"]
        explicit = _explicit_cli_options(_parser(), argv)
        self.assertIn("--model", explicit)
        equals_argv = ["--model=--looks-like-flag"]
        self.assertEqual(_explicit_cli_options(_parser(), equals_argv), {"--model"})
        args = _parser().parse_args(equals_argv)
        self.assertEqual(args.model, "--looks-like-flag")

    def test_explicit_cli_options_ignore_option_tokens_without_values(self):
        argv = ["--model", "--provider", "ollama"]
        explicit = _explicit_cli_options(_parser(), argv)
        self.assertNotIn("--model", explicit)
        self.assertNotIn("--provider", explicit)

    def test_explicit_cli_options_ignore_chained_option_tokens(self):
        argv = ["--provider", "--model", "ollama"]
        explicit = _explicit_cli_options(_parser(), argv)
        self.assertNotIn("--provider", explicit)
        self.assertNotIn("--model", explicit)

    def test_profile_missing_api_key_env_is_rejected_at_cli_boundary(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            stderr = io.StringIO()
            with patch.dict("os.environ", {}, clear=True):
                with redirect_stderr(stderr):
                    status = main(
                        [
                            "--model",
                            "gpt-4o-mini",
                            "--diff",
                            str(diff_path),
                            "--profile",
                            "fast-triage",
                            "--provider",
                            "openai-compatible",
                            "--no-learning-proposals",
                        ]
                    )
        self.assertEqual(status, 2)
        self.assertIn("OPENAI_API_KEY is unavailable", stderr.getvalue())

    def test_profile_rejects_allow_custom_endpoint(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main(
                [
                    "--diff",
                    "review.patch",
                    "--profile",
                    "fast-triage",
                    "--provider",
                    "openai-compatible",
                    "--allow-custom-endpoint",
                ]
            )
        self.assertEqual(status, 2)
        self.assertIn(
            "--allow-custom-endpoint cannot be combined with --profile",
            stderr.getvalue(),
        )

    def test_profile_rejects_mismatched_api_key_env(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main(
                [
                    "--diff",
                    "review.patch",
                    "--profile",
                    "fast-triage",
                    "--provider",
                    "openai-compatible",
                    "--api-key-env",
                    "OLLAMA_API_KEY",
                ]
            )
        self.assertEqual(status, 2)
        self.assertIn(
            "--api-key-env OLLAMA_API_KEY does not match profile 'fast-triage' "
            "(requires OPENAI_API_KEY)",
            stderr.getvalue(),
        )

    def test_local_profile_rejects_api_key_env(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main(
                [
                    "--diff",
                    "review.patch",
                    "--profile",
                    "local-private",
                    "--provider",
                    "ollama",
                    "--api-key-env",
                    "OLLAMA_API_KEY",
                ]
            )
        self.assertEqual(status, 2)
        self.assertIn(
            "--api-key-env cannot be combined with profile 'local-private'",
            stderr.getvalue(),
        )

    def test_profile_accepts_matching_explicit_api_key_env(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            created = []

            class Registry:
                def create(self, settings):
                    created.append(settings)
                    return FakeProvider()

            with patch.dict(
                "os.environ", {"OPENAI_API_KEY": "openai-secret"}, clear=True
            ):
                with patch(
                    "review_sensei.cli.default_registry", return_value=Registry()
                ):
                    status = main(
                        [
                            "--model",
                            "gpt-4o-mini",
                            "--diff",
                            str(diff_path),
                            "--profile",
                            "fast-triage",
                            "--provider",
                            "openai-compatible",
                            "--api-key-env",
                            "OPENAI_API_KEY",
                            "--no-learning-proposals",
                        ]
                    )

        self.assertEqual(status, 0)
        self.assertEqual(created[0].api_key, "openai-secret")

    def test_evaluate_warns_about_retired_openai_timeout_environment_value(self):
        with patch.dict("os.environ", {"OPENAI_TIMEOUT_SECONDS": "abc"}, clear=True):
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                status = main(
                    [
                        "evaluate",
                        "--model",
                        "gpt-4o-mini",
                        "--mode",
                        "live",
                        "--provider",
                        "openai-compatible",
                        "--allow-live-model",
                        "--allow-data-egress",
                        "--provider-version",
                        "test",
                    ]
                )
        self.assertEqual(status, 1)
        self.assertIn(
            "OPENAI_TIMEOUT_SECONDS has no effect on a review", stderr.getvalue()
        )

    def test_profile_supplies_its_provider_without_an_explicit_selection(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            created = []

            class Registry:
                def create(self, settings):
                    created.append(settings)
                    return FakeProvider()

            with patch.dict(
                "os.environ", {"OPENAI_API_KEY": "openai-secret"}, clear=True
            ):
                with patch(
                    "review_sensei.cli.default_registry", return_value=Registry()
                ):
                    status = main(
                        [
                            "--model",
                            "gpt-4o-mini",
                            "--diff",
                            str(diff_path),
                            "--profile",
                            "fast-triage",
                            "--no-learning-proposals",
                        ]
                    )

        self.assertEqual(status, 0)
        # A bare --profile is a complete invocation: the preset selects its own
        # provider, so --provider is only needed to assert agreement with it.
        self.assertEqual(created[0].name, "openai-compatible")
        self.assertEqual(created[0].profile, "fast-triage")
        self.assertEqual(created[0].api_key, "openai-secret")

    def test_profile_fast_triage_omits_conflicting_defaults(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            created = []

            class Registry:
                def create(self, settings):
                    created.append(settings)
                    return FakeProvider()

            with patch.dict(
                "os.environ", {"OPENAI_API_KEY": "openai-secret"}, clear=True
            ):
                with patch(
                    "review_sensei.cli.default_registry", return_value=Registry()
                ):
                    status = main(
                        [
                            "--model",
                            "gpt-4o-mini",
                            "--diff",
                            str(diff_path),
                            "--profile",
                            "fast-triage",
                            "--provider",
                            "openai-compatible",
                            "--no-learning-proposals",
                        ]
                    )

        self.assertEqual(status, 0)
        self.assertEqual(created[0].profile, "fast-triage")
        self.assertEqual(created[0].model, "gpt-4o-mini")
        self.assertIsNone(created[0].base_url)
        self.assertIsNone(created[0].timeout_seconds)
        self.assertEqual(created[0].api_key, "openai-secret")

    def test_profile_rejects_a_mismatching_explicit_provider(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main(
                [
                    "--diff",
                    "review.patch",
                    "--profile",
                    "fast-triage",
                    "--provider",
                    "local-ollama",
                ]
            )
        self.assertEqual(status, 2)
        self.assertIn("does not match profile", stderr.getvalue())
        self.assertIn("requires openai-compatible", stderr.getvalue())

    def test_profile_deep_verification_uses_profile_api_key_env(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            created = []

            class Registry:
                def create(self, settings):
                    created.append(settings)
                    return FakeProvider()

            with patch.dict(
                "os.environ",
                {
                    "OPENAI_API_KEY": "openai-secret",
                    "OLLAMA_API_KEY": "ollama-secret",
                },
                clear=True,
            ):
                with patch(
                    "review_sensei.cli.default_registry", return_value=Registry()
                ):
                    status = main(
                        [
                            "--model",
                            "deepseek-v4.1-flash:cloud",
                            "--diff",
                            str(diff_path),
                            "--profile",
                            "deep-verification",
                            "--provider",
                            "ollama",
                            "--no-learning-proposals",
                        ]
                    )

        self.assertEqual(status, 0)
        self.assertEqual(created[0].api_key, "ollama-secret")

    def test_profile_rejects_fixture_provider(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main(
                [
                    "--diff",
                    "review.patch",
                    "--profile",
                    "local-private",
                    "--provider",
                    "fixture",
                    "--fixture-response",
                    "response.json",
                ]
            )
        self.assertEqual(status, 2)
        self.assertIn("fixture cannot be combined with --profile", stderr.getvalue())

    def test_openai_compatible_explicit_flags_override_environment(self):
        with patch.dict(
            "os.environ",
            {
                "OPENAI_BASE_URL": "https://api.openai.com/v1",
                "OPENAI_MODEL": "env-model",
                "OPENAI_TIMEOUT_SECONDS": "30",
            },
            clear=True,
        ):
            args = _parser().parse_args(
                [
                    "--provider",
                    "openai-compatible",
                    "--base-url",
                    "https://api.openai.com/v1",
                    "--model",
                    "cli-model",
                    "--timeout-seconds",
                    "9",
                ]
            )
        self.assertEqual(args.base_url, "https://api.openai.com/v1")
        self.assertEqual(args.model, "cli-model")
        self.assertEqual(args.timeout_seconds, 9.0)

    def test_prepare_diff_parser_does_not_receive_provider_defaults(self):
        from review_sensei.cli import _prepare_diff_parser

        args = _prepare_diff_parser().parse_args(
            ["--base-ref", "main", "--head-ref", "feature"]
        )
        self.assertFalse(hasattr(args, "provider"))
        self.assertFalse(hasattr(args, "base_url"))
        self.assertFalse(hasattr(args, "model"))
        self.assertFalse(hasattr(args, "api_key_env"))

    def test_openai_provider_ignores_the_retired_environment_endpoint(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            created = []

            class Registry:
                def create(self, settings):
                    created.append(settings)
                    return FakeProvider()

            with patch.dict(
                "os.environ",
                {
                    "OPENAI_API_KEY": "openai-secret",
                    "OPENAI_BASE_URL": "https://attacker.example/v1",
                },
                clear=True,
            ):
                with patch(
                    "review_sensei.cli.default_registry", return_value=Registry()
                ):
                    status = main(
                        [
                            "--model",
                            "gpt-4o-mini",
                            "--diff",
                            str(diff_path),
                            "--provider",
                            "openai-compatible",
                            "--no-learning-proposals",
                        ]
                    )

        self.assertEqual(status, 0)
        self.assertEqual(created[0].base_url, "https://api.openai.com/v1")

    def test_openai_provider_rejects_a_non_allowlisted_explicit_endpoint(self):
        stderr = io.StringIO()
        with (
            patch.dict("os.environ", {"OPENAI_API_KEY": "openai-secret"}, clear=True),
            redirect_stderr(stderr),
        ):
            status = main(
                [
                    "--model",
                    "gpt-4o-mini",
                    "--diff",
                    "review.patch",
                    "--provider",
                    "openai-compatible",
                    "--base-url",
                    "https://attacker.example/v1",
                ]
            )
        self.assertEqual(status, 2)
        self.assertIn("not allowlisted", stderr.getvalue())

    def test_openai_provider_accepts_explicit_custom_endpoint_opt_in(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            created = []

            class Registry:
                def create(self, settings):
                    created.append(settings)
                    return FakeProvider()

            with patch.dict(
                "os.environ", {"OPENAI_API_KEY": "openai-secret"}, clear=True
            ):
                with patch(
                    "review_sensei.cli.default_registry", return_value=Registry()
                ):
                    status = main(
                        [
                            "--model",
                            "gpt-4o-mini",
                            "--diff",
                            str(diff_path),
                            "--provider",
                            "openai-compatible",
                            "--base-url",
                            "https://llm.internal/v1",
                            "--allow-custom-endpoint",
                            "--no-learning-proposals",
                        ]
                    )

        self.assertEqual(status, 0)
        self.assertEqual(created[0].base_url, "https://llm.internal/v1")
        self.assertTrue(created[0].allow_custom_endpoint)

    def test_openai_provider_uses_openai_credential_environment(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            created = []

            class Registry:
                def create(self, settings):
                    created.append(settings)
                    return FakeProvider()

            with patch.dict(
                "os.environ",
                {"OPENAI_API_KEY": "openai-secret", "OLLAMA_API_KEY": "ollama-secret"},
                clear=True,
            ):
                with patch(
                    "review_sensei.cli.default_registry", return_value=Registry()
                ):
                    status = main(
                        [
                            "--model",
                            "gpt-4o-mini",
                            "--diff",
                            str(diff_path),
                            "--provider",
                            "openai-compatible",
                            "--no-learning-proposals",
                        ]
                    )

        self.assertEqual(status, 0)
        self.assertEqual(created[0].api_key, "openai-secret")
        self.assertEqual(created[0].base_url, "https://api.openai.com/v1")
        self.assertEqual(created[0].model, "gpt-4o-mini")

    def test_parser_accepts_version_flag(self):
        args = _parser().parse_args(["--version"])
        self.assertTrue(args.version)

    def test_parser_accepts_prepare_diff_flags(self):
        from review_sensei.cli import _prepare_diff_parser

        args = _prepare_diff_parser().parse_args(
            [
                "--base-ref",
                "main",
                "--head-ref",
                "feature",
                "--head-repository",
                "owner/repo",
                "--repository",
                "repo",
                "--output",
                "pr.patch",
                "--max-diff-bytes",
                "1024",
                "--max-diff-lines",
                "10",
                "--max-diff-files",
                "2",
                "--max-diff-hunks",
                "3",
            ]
        )
        self.assertEqual(args.base_ref, "main")
        self.assertEqual(args.head_ref, "feature")
        self.assertEqual(args.head_repository, "owner/repo")
        self.assertEqual(args.repository, Path("repo"))
        self.assertEqual(args.output, Path("pr.patch"))
        self.assertEqual(args.max_diff_bytes, 1024)
        self.assertEqual(args.max_diff_lines, 10)
        self.assertEqual(args.max_diff_files, 2)
        self.assertEqual(args.max_diff_hunks, 3)

    def test_github_commands_require_allow_write(self):
        stderr = io.StringIO()
        with (
            redirect_stderr(stderr),
            patch(
                "review_sensei.cli.subprocess.run",
                return_value=subprocess.CompletedProcess([], 1),
            ) as spawned,
        ):
            status = main(
                [
                    "github",
                    "publish",
                    "--result",
                    "result.json",
                    "--diff",
                    "pr.patch",
                    "--repository",
                    "owner/repo",
                    "--repository-id",
                    "1",
                    "--pull-request",
                    "2",
                    "--head-sha",
                    "b" * 40,
                ]
            )
        self.assertEqual(status, 1)
        self.assertIn("moved to review-sensei-github", stderr.getvalue())
        self.assertEqual(
            spawned.call_args.args[0][:3],
            [sys.executable, "-m", "review_sensei_github"],
        )

    def test_cli_version_returns_metadata_version(self):
        expected = importlib.metadata.version("review-sensei")
        stdout = io.StringIO()
        with redirect_stderr(io.StringIO()):
            with patch("sys.stdout", stdout):
                status = main(["--version"])
        self.assertEqual(status, 0)
        self.assertEqual(stdout.getvalue().strip(), expected)

    def test_cli_prepare_diff_version_returns_metadata_version(self):
        expected = importlib.metadata.version("review-sensei")
        stdout = io.StringIO()
        with redirect_stderr(io.StringIO()):
            with patch("sys.stdout", stdout):
                status = main(["prepare-diff", "--version"])
        self.assertEqual(status, 0)
        self.assertEqual(stdout.getvalue().strip(), expected)

    def test_cli_prepare_diff_requires_refs(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main(["prepare-diff", "--base-ref", "main"])
        self.assertEqual(status, 1)
        self.assertIn("--base-ref and --head-ref are required", stderr.getvalue())

    def test_cli_requires_diff_for_review(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main([])
        self.assertEqual(status, 2)
        self.assertIn("--diff is required", stderr.getvalue())

    def test_parser_accepts_category_and_stage_directories(self):
        args = _parser().parse_args(
            [
                "--diff",
                "review.patch",
                "--categories-dir",
                "categories",
                "--stages-dir",
                "stages",
                "--context-root",
                "target-checkout",
            ]
        )

        self.assertEqual(args.categories_dir, Path("categories"))
        self.assertEqual(args.stages_dir, Path("stages"))
        self.assertEqual(args.context_root, Path("target-checkout"))
        self.assertFalse(args.enable_symbol_context)

    def test_parser_accepts_symbol_context_opt_in_flags(self):
        args = _parser().parse_args(
            [
                "--diff",
                "review.patch",
                "--enable-symbol-context",
                "--base-sha",
                "a" * 40,
                "--head-sha",
                "b" * 40,
                "--symbol-context-allowed-path",
                "src/**",
                "--symbol-context-max-files",
                "8",
                "--symbol-context-max-bytes",
                "4096",
                "--symbol-context-max-depth",
                "2",
            ]
        )
        self.assertTrue(args.enable_symbol_context)
        self.assertEqual(args.base_sha, "a" * 40)
        self.assertEqual(args.head_sha, "b" * 40)
        self.assertEqual(args.symbol_context_allowed_path, ["src/**"])
        self.assertEqual(args.symbol_context_max_files, 8)
        self.assertEqual(args.symbol_context_max_bytes, 4096)
        self.assertEqual(args.symbol_context_max_depth, 2)

    def test_parser_accepts_fixture_response(self):
        args = _parser().parse_args(
            ["--diff", "review.patch", "--fixture-response", "response.json"]
        )

        self.assertEqual(args.fixture_response, Path("response.json"))

    def test_parser_accepts_orchestrate_large_changes(self):
        args = _parser().parse_args(
            ["--diff", "review.patch", "--orchestrate-large-changes"]
        )

        self.assertTrue(args.orchestrate_large_changes)

    def test_fixture_response_is_rejected_for_non_fixture_provider(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main(
                [
                    "--model",
                    "qwen3.5:4b",
                    "--diff",
                    "review.patch",
                    "--fixture-response",
                    "response.json",
                    "--provider",
                    "local-ollama",
                ]
            )

        self.assertEqual(status, 2)
        self.assertIn(
            "--fixture-response is only valid with --provider fixture",
            stderr.getvalue(),
        )

    def test_fixture_provider_requires_fixture_response(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main(["--diff", "review.patch", "--provider", "fixture"])

        self.assertEqual(status, 2)
        self.assertIn(
            "--provider fixture requires --fixture-response", stderr.getvalue()
        )

    def test_retired_provider_variables_warn_without_moving_the_backend(self):
        argv = [
            "--provider",
            "local-ollama",
            "--model",
            "qwen3.5:4b",
            "--diff",
            "review.patch",
        ]
        stderr = io.StringIO()
        with (
            patch.dict(
                "os.environ",
                {
                    "REVIEWSENSEI_PROVIDER_MODE": "cloud",
                    "OLLAMA_MODEL": "qwen3.5:4b",
                    "OLLAMA_BASE_URL": "https://ollama.com/api",
                },
                clear=True,
            ),
            redirect_stderr(stderr),
        ):
            settings, api_key = resolve_review_inference(
                _parser().parse_args(argv), argv
            )

        # The historical provider-mode aliasing must not select a backend, and
        # the caller must be told instead of being silently redirected.
        self.assertEqual(settings.base_url, "http://127.0.0.1:11434/api")
        self.assertIsNone(api_key)
        self.assertIn(
            "REVIEWSENSEI_PROVIDER_MODE has no effect on a review", stderr.getvalue()
        )
        self.assertIn("OLLAMA_MODEL has no effect on a review", stderr.getvalue())
        self.assertIn("OLLAMA_BASE_URL has no effect on a review", stderr.getvalue())

    def test_review_inference_stays_quiet_without_retired_variables(self):
        argv = [
            "--provider",
            "local-ollama",
            "--model",
            "qwen3.5:4b",
            "--diff",
            "review.patch",
        ]
        stderr = io.StringIO()
        with (
            patch.dict("os.environ", {"HOME": str(Path.home())}, clear=True),
            redirect_stderr(stderr),
        ):
            resolve_review_inference(_parser().parse_args(argv), argv)

        self.assertNotIn("warning:", stderr.getvalue())

    def test_empty_inference_options_fail_closed(self):
        # An explicitly passed empty value must not fall back to a resolved
        # default: the caller asked for something the review cannot honor.
        for option in ("--provider", "--model", "--base-url", "--api-key-env"):
            with self.subTest(option=option):
                argv = ["--diff", "review.patch", option, ""]
                with self.assertRaisesRegex(
                    ReviewInputError, f"{option} requires a non-empty value"
                ):
                    resolve_review_inference(_parser().parse_args(argv), argv)

    def test_profile_invocations_reject_empty_options_too(self):
        for option in ("--provider", "--base-url"):
            with self.subTest(option=option):
                argv = [
                    "--diff",
                    "review.patch",
                    "--profile",
                    "fast-triage",
                    option,
                    "",
                ]
                with self.assertRaisesRegex(
                    ReviewInputError, f"{option} requires a non-empty value"
                ):
                    resolve_review_inference(_parser().parse_args(argv), argv)

    def test_fixture_cli_does_not_lookup_api_key_environment(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            diff_path = root / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            response_path = root / "response.json"
            response_path.write_text('{"summary":"ok","comments":[]}', encoding="utf-8")
            output_path = root / "review.json"

            class Registry:
                def __init__(self):
                    self.created = []

                def create(self, settings):
                    self.created.append(settings)
                    return FakeProvider()

            registry = Registry()
            with patch.dict("os.environ", {"OLLAMA_API_KEY": "secret-key"}):
                with patch("review_sensei.cli.default_registry", return_value=registry):
                    status = main(
                        [
                            "--diff",
                            str(diff_path),
                            "--provider",
                            "fixture",
                            "--fixture-response",
                            str(response_path),
                            "--model",
                            "fixture-v1",
                            "--no-learning-proposals",
                            "--output",
                            str(output_path),
                        ]
                    )

        self.assertEqual(status, 0)
        self.assertEqual(registry.created[0].api_key, None)
        self.assertEqual(registry.created[0].fixture_response, response_path)

    def test_evaluate_live_requires_allow_live_model_before_provider_creation(self):
        created = []

        class Registry:
            def create(self, settings):
                created.append(settings)
                return FakeProvider()

        stderr = io.StringIO()
        with patch("review_sensei.cli.default_registry", return_value=Registry()):
            with redirect_stderr(stderr):
                status = main(
                    [
                        "evaluate",
                        "--mode",
                        "live",
                        "--corpus",
                        "missing.json",
                        "--provider-version",
                        "1.0",
                    ]
                )

        self.assertEqual(status, 1)
        self.assertEqual(created, [])
        self.assertIn("--mode live requires --allow-live-model", stderr.getvalue())

    def test_evaluate_live_remote_requires_data_egress_before_provider_creation(self):
        created = []

        class Registry:
            def create(self, settings):
                created.append(settings)
                return FakeProvider()

        stderr = io.StringIO()
        with patch("review_sensei.cli.default_registry", return_value=Registry()):
            with redirect_stderr(stderr):
                status = main(
                    [
                        "evaluate",
                        "--provider",
                        "cloud-ollama",
                        "--model",
                        "deepseek-v4.1-flash:cloud",
                        "--mode",
                        "live",
                        "--corpus",
                        "missing.json",
                        "--provider-version",
                        "1.0",
                        "--allow-live-model",
                        "--base-url",
                        "https://ollama.example.com/api",
                    ]
                )

        self.assertEqual(status, 1)
        self.assertEqual(created, [])
        self.assertIn("--allow-data-egress", stderr.getvalue())

    def test_evaluate_live_named_remote_profile_requires_data_egress(self):
        created = []

        class Registry:
            def create(self, settings):
                created.append(settings)
                return FakeProvider()

        stderr = io.StringIO()
        with patch("review_sensei.cli.default_registry", return_value=Registry()):
            with redirect_stderr(stderr):
                status = main(
                    [
                        "evaluate",
                        "--model",
                        "gpt-4o-mini",
                        "--mode",
                        "live",
                        "--corpus",
                        "missing.json",
                        "--provider-version",
                        "1.0",
                        "--allow-live-model",
                        "--profile",
                        "fast-triage",
                        "--provider",
                        "openai-compatible",
                    ]
                )

        self.assertEqual(status, 1)
        self.assertEqual(created, [])
        self.assertIn("--allow-data-egress", stderr.getvalue())

    def test_evaluate_live_local_private_profile_does_not_require_data_egress(self):
        created = []

        class Registry:
            def create(self, settings):
                created.append(settings)
                return FakeProvider()

        stderr = io.StringIO()
        with patch("review_sensei.cli.default_registry", return_value=Registry()):
            with patch("review_sensei.evaluation.load_corpus", return_value=object()):
                with patch(
                    "review_sensei.evaluation.evaluate_live",
                    return_value={"passed": True},
                ):
                    with redirect_stderr(stderr):
                        status = main(
                            [
                                "evaluate",
                                "--model",
                                "qwen3.5:4b",
                                "--mode",
                                "live",
                                "--corpus",
                                "missing.json",
                                "--provider-version",
                                "1.0",
                                "--allow-live-model",
                                "--profile",
                                "local-private",
                                "--provider",
                                "ollama",
                            ]
                        )

        self.assertEqual(status, 0)
        self.assertEqual(len(created), 1)
        self.assertNotIn("--allow-data-egress", stderr.getvalue())

    def test_evaluate_live_deep_verification_profile_requires_data_egress(self):
        created = []

        class Registry:
            def create(self, settings):
                created.append(settings)
                return FakeProvider()

        stderr = io.StringIO()
        with patch("review_sensei.cli.default_registry", return_value=Registry()):
            with redirect_stderr(stderr):
                status = main(
                    [
                        "evaluate",
                        "--model",
                        "deepseek-v4.1-flash:cloud",
                        "--mode",
                        "live",
                        "--corpus",
                        "missing.json",
                        "--provider-version",
                        "1.0",
                        "--allow-live-model",
                        "--profile",
                        "deep-verification",
                        "--provider",
                        "ollama",
                    ]
                )

        self.assertEqual(status, 1)
        self.assertEqual(created, [])
        self.assertIn("--allow-data-egress", stderr.getvalue())

    def test_evaluate_fixture_rejects_live_acknowledgement_flags(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main(
                [
                    "evaluate",
                    "--mode",
                    "fixture",
                    "--corpus",
                    "missing.json",
                    "--allow-live-model",
                ]
            )

        self.assertEqual(status, 1)
        self.assertIn(
            "--allow-live-model is only valid with --mode live",
            stderr.getvalue(),
        )

    def test_cli_loads_lens_documents_and_learnings_from_the_trusted_root(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            diff_path = root / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            output_path = root / "review.json"
            categories_dir = root / "categories"
            stages_dir = root / "stages"
            learnings_dir = root / ".github" / "review-sensei" / "learnings"
            categories_dir.mkdir()
            stages_dir.mkdir()
            learnings_dir.mkdir(parents=True)
            (root / "architecture.md").write_text(
                "Dependencies point inward.",
                encoding="utf-8",
            )
            (categories_dir / "architecture.json").write_text(
                json.dumps(
                    {
                        "id": "architecture",
                        "title": "Architecture",
                        "focus": ["Dependency direction"],
                        "context": {
                            "learnings": {"categories": ["architecture"]},
                            "documents": [
                                {"path": "architecture.md", "required": True}
                            ],
                        },
                    }
                ),
                encoding="utf-8",
            )
            (stages_dir / "review.json").write_text(
                json.dumps(
                    {
                        "name": "Architecture review",
                        "category_ids": ["architecture"],
                        "outputs": ["summary", "comments"],
                        "prompt_template": (
                            "{review_categories}\n{review_context}\n{diff}"
                        ),
                    }
                ),
                encoding="utf-8",
            )
            (learnings_dir / "architecture.json").write_text(
                json.dumps(
                    {
                        "id": "architecture-rule",
                        "title": "Architecture rule",
                        "rule": "Dependencies point inward.",
                        "category": "architecture",
                    }
                ),
                encoding="utf-8",
            )
            provider = FakeProvider()
            with patch(
                "review_sensei.cli.default_registry",
                return_value=FakeRegistry(provider),
            ):
                status = main(
                    [
                        "--provider",
                        "local-ollama",
                        "--model",
                        "qwen3.5:4b",
                        "--diff",
                        str(diff_path),
                        "--learning-root",
                        str(root),
                        "--categories-dir",
                        str(categories_dir),
                        "--stages-dir",
                        str(stages_dir),
                        "--output",
                        str(output_path),
                    ]
                )

        self.assertEqual(status, 0)
        self.assertIn("architecture.md", provider.requests[0].prompt)
        self.assertIn("architecture-rule", provider.requests[0].prompt)
        self.assertEqual(provider.requests[0].prompt.count("architecture-rule"), 1)
        self.assertNotIn("symbol-aware-source-context", provider.requests[0].prompt)

    def test_cli_symbol_context_default_stays_on_document_learning_boundary(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            src = root / "src"
            src.mkdir()
            (src / "app.py").write_text("import helper\nkeep\n")
            (src / "helper.py").write_text("VALUE = 1\n")
            diff_path = root / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            output_path = root / "review.json"
            provider = SymbolContextProvider()
            with patch(
                "review_sensei.cli.default_registry",
                return_value=FakeRegistry(provider),
            ):
                status = main(
                    [
                        "--provider",
                        "local-ollama",
                        "--model",
                        "qwen3.5:4b",
                        "--diff",
                        str(diff_path),
                        "--learning-root",
                        str(root),
                        "--format",
                        "json",
                        "--output",
                        str(output_path),
                    ]
                )

            self.assertEqual(status, 0)
            self.assertNotIn("helper.py", provider.requests[0].prompt)
            payload = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertNotIn("source_context", payload)

    def test_cli_symbol_context_opt_in_uses_trusted_base_and_records_coverage(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            src = root / "src"
            src.mkdir()
            (src / "app.py").write_text("import helper\nkeep\nchange\n")
            (src / "helper.py").write_text("VALUE = 1\n")
            diff_path = root / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            output_path = root / "review.json"
            provider = SymbolContextProvider()
            with patch(
                "review_sensei.cli.default_registry",
                return_value=FakeRegistry(provider),
            ):
                status = main(
                    [
                        "--provider",
                        "local-ollama",
                        "--model",
                        "qwen3.5:4b",
                        "--diff",
                        str(diff_path),
                        "--learning-root",
                        str(root),
                        "--enable-symbol-context",
                        "--base-sha",
                        "a" * 40,
                        "--head-sha",
                        "b" * 40,
                        "--format",
                        "json",
                        "--output",
                        str(output_path),
                    ]
                )

            self.assertEqual(status, 0)
            prompt = provider.requests[0].prompt
            self.assertIn("symbol-aware-source-context", prompt)
            self.assertIn("helper.py", prompt)
            self.assertIn("trusted-base", prompt)
            self.assertIn("a" * 40, prompt)
            payload = json.loads(output_path.read_text(encoding="utf-8"))
            coverage = payload["source_context"]
            self.assertTrue(coverage["enabled"])
            self.assertEqual(coverage["snapshot"]["kind"], "base")
            self.assertEqual(coverage["snapshot"]["revision"], "a" * 40)
            self.assertEqual(coverage["untrusted_head_sha"], "b" * 40)
            self.assertEqual(coverage["languages"], ["python"])
            self.assertNotIn("content", coverage)

    def test_cli_symbol_context_requires_base_sha(self):
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            with redirect_stderr(stderr):
                status = main(
                    [
                        "--provider",
                        "local-ollama",
                        "--model",
                        "qwen3.5:4b",
                        "--diff",
                        str(diff_path),
                        "--enable-symbol-context",
                    ]
                )

        self.assertEqual(status, 2)
        self.assertIn("--base-sha", stderr.getvalue())

    def test_cli_symbol_context_rejects_malformed_base_sha(self):
        for value in ("a" * 39, "a" * 41, "z" * 40, "not-a-sha"):
            with self.subTest(base_sha=value):
                stderr = io.StringIO()
                with tempfile.TemporaryDirectory() as temp_dir:
                    root = Path(temp_dir)
                    diff_path = root / "review.patch"
                    diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
                    with redirect_stderr(stderr):
                        status = main(
                            [
                                "--provider",
                                "local-ollama",
                                "--model",
                                "qwen3.5:4b",
                                "--diff",
                                str(diff_path),
                                "--learning-root",
                                str(root),
                                "--enable-symbol-context",
                                "--base-sha",
                                value,
                            ]
                        )

                self.assertEqual(status, 2)
                message = stderr.getvalue()
                self.assertIn("context snapshot revision must be a commit SHA", message)
                # The sanitized boundary names the offending input without a
                # traceback.
                self.assertNotIn("Traceback", message)

    def test_cli_symbol_context_rejects_malformed_head_sha(self):
        for value in ("b" * 39, "b" * 41, "z" * 40, "not-a-sha"):
            with self.subTest(head_sha=value):
                stderr = io.StringIO()
                with tempfile.TemporaryDirectory() as temp_dir:
                    root = Path(temp_dir)
                    src = root / "src"
                    src.mkdir()
                    (src / "app.py").write_text("import helper\nkeep\nchange\n")
                    (src / "helper.py").write_text("VALUE = 1\n")
                    diff_path = root / "review.patch"
                    diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
                    provider = SymbolContextProvider()
                    with patch(
                        "review_sensei.cli.default_registry",
                        return_value=FakeRegistry(provider),
                    ):
                        with redirect_stderr(stderr):
                            status = main(
                                [
                                    "--provider",
                                    "local-ollama",
                                    "--model",
                                    "qwen3.5:4b",
                                    "--diff",
                                    str(diff_path),
                                    "--learning-root",
                                    str(root),
                                    "--enable-symbol-context",
                                    "--base-sha",
                                    "a" * 40,
                                    "--head-sha",
                                    value,
                                ]
                            )

                self.assertEqual(status, 2)
                message = stderr.getvalue()
                self.assertIn("untrusted_head_sha must be a commit SHA", message)
                self.assertNotIn("Traceback", message)
                self.assertEqual(provider.requests, [])

    def test_cli_symbol_context_normalizes_uppercase_shas(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            src = root / "src"
            src.mkdir()
            (src / "app.py").write_text("import helper\nkeep\nchange\n")
            (src / "helper.py").write_text("VALUE = 1\n")
            diff_path = root / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            output_path = root / "review.json"
            provider = SymbolContextProvider()
            with patch(
                "review_sensei.cli.default_registry",
                return_value=FakeRegistry(provider),
            ):
                status = main(
                    [
                        "--provider",
                        "local-ollama",
                        "--model",
                        "qwen3.5:4b",
                        "--diff",
                        str(diff_path),
                        "--learning-root",
                        str(root),
                        "--enable-symbol-context",
                        "--base-sha",
                        "A" * 40,
                        "--head-sha",
                        "B" * 40,
                        "--format",
                        "json",
                        "--output",
                        str(output_path),
                    ]
                )

            self.assertEqual(status, 0)
            # Uppercase input is normalized rather than rejected, so the
            # recorded identity stays canonical lowercase hex.
            coverage = json.loads(output_path.read_text(encoding="utf-8"))[
                "source_context"
            ]
            self.assertEqual(coverage["snapshot"]["revision"], "a" * 40)
            self.assertEqual(coverage["untrusted_head_sha"], "b" * 40)

    def test_cli_symbol_context_rejects_malicious_allowed_path(self):
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            diff_path = root / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            with redirect_stderr(stderr):
                status = main(
                    [
                        "--provider",
                        "local-ollama",
                        "--model",
                        "qwen3.5:4b",
                        "--diff",
                        str(diff_path),
                        "--learning-root",
                        str(root),
                        "--enable-symbol-context",
                        "--base-sha",
                        "a" * 40,
                        "--symbol-context-allowed-path",
                        "../secret/**",
                    ]
                )

        self.assertEqual(status, 2)
        self.assertIn(
            "source context allowed path pattern is invalid", stderr.getvalue()
        )

    def test_categories_directory_requires_a_stages_directory(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main(
                [
                    "--provider",
                    "local-ollama",
                    "--model",
                    "qwen3.5:4b",
                    "--diff",
                    "unused.patch",
                    "--categories-dir",
                    "categories",
                ]
            )

        self.assertEqual(status, 2)
        self.assertIn("--categories-dir requires --stages-dir", stderr.getvalue())

    def test_cli_rejects_oversized_diff_before_provider_creation(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "oversized.patch"
            path.write_bytes(b"x" * (1_048_576 + 1))
            created = []

            class Registry:
                def create(self, settings):
                    created.append(settings)
                    return FakeProvider()

            stderr = io.StringIO()
            with patch("review_sensei.cli.default_registry", return_value=Registry()):
                with redirect_stderr(stderr):
                    status = main(["--diff", str(path)])
            self.assertEqual(status, 2)
            self.assertEqual(created, [])
            self.assertNotIn("x" * 20, stderr.getvalue())


class DoctorPlanCliTests(IsolatedWorkingDirectoryMixin, unittest.TestCase):
    def test_doctor_parser_accepts_configuration_flags(self):
        args = _doctor_parser().parse_args(
            [
                "--stages-dir",
                "stages",
                "--categories-dir",
                "categories",
                "--context-root",
                "context",
                "--network",
                "--json",
            ]
        )
        self.assertEqual(args.stages_dir, Path("stages"))
        self.assertEqual(args.categories_dir, Path("categories"))
        self.assertEqual(args.context_root, Path("context"))
        self.assertTrue(args.network)
        self.assertTrue(args.as_json)
        self.assertIsNone(args.review_mode)
        self.assertFalse(args.include_session)
        self.assertTrue(_doctor_parser().parse_args(["--session"]).include_session)
        self.assertTrue(_doctor_parser().parse_args(["--ci"]).include_session)
        mode = _doctor_parser().parse_args(["--review-mode", "merge-focused"])
        self.assertEqual(mode.review_mode, "merge-focused")
        networked = _doctor_parser().parse_args(
            [
                "--network",
                "--repository",
                "owner/repo",
                "--allow-data-egress",
                "--compatibility-manifest",
                "manifest.json",
            ]
        )
        self.assertEqual(networked.repository, "owner/repo")
        self.assertTrue(networked.allow_data_egress)

    def test_plan_parser_accepts_preview_flags(self):
        args = _plan_parser().parse_args(
            [
                "--diff",
                "review.patch",
                "--repository",
                "owner/repo",
                "--pull-request",
                "3",
                "--session-ledger",
                "ledger",
                "--title",
                "Preview",
                "--stage",
                "review",
                "--provider-mode",
                "local",
                "--review-mode",
                "advisory",
                "--base-sha",
                "a" * 40,
                "--head-sha",
                "b" * 40,
                "--json",
            ]
        )
        self.assertEqual(args.diff, Path("review.patch"))
        self.assertEqual(args.repository, "owner/repo")
        self.assertEqual(args.pull_request, 3)
        self.assertEqual(args.session_ledger, Path("ledger"))
        self.assertEqual(args.stage, ["review"])
        self.assertEqual(args.base_sha, "a" * 40)
        self.assertEqual(args.head_sha, "b" * 40)
        self.assertEqual(args.review_mode, "advisory")
        self.assertTrue(args.as_json)

    def test_doctor_cli_renders_json_and_exit_code(self):
        with patch.dict("os.environ", {}, clear=True):
            stdout = io.StringIO()
            with redirect_stderr(io.StringIO()):
                with patch("sys.stdout", stdout):
                    status = main(
                        [
                            "doctor",
                            "--provider",
                            "local-ollama",
                            "--model",
                            "qwen3.5:4b",
                            "--json",
                        ]
                    )
            self.assertEqual(status, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["schema_version"], "v1")
            self.assertIn("checks", payload)
            self.assertEqual(payload["status"], "pass")
            self.assertNotIn(
                "automation-admission",
                {check["name"] for check in payload["checks"]},
            )
            self.assertEqual(payload["review_convergence"]["mode"], "merge-focused")
            self.assertEqual(
                payload["review_convergence"]["enforcement"], "publication"
            )
            for flag in ("--session", "--ci"):
                with self.subTest(flag=flag):
                    session_stdout = io.StringIO()
                    with redirect_stderr(io.StringIO()):
                        with patch("sys.stdout", session_stdout):
                            session_status = main(
                                [
                                    "doctor",
                                    "--provider",
                                    "local-ollama",
                                    "--model",
                                    "qwen3.5:4b",
                                    flag,
                                    "--json",
                                ]
                            )
                    self.assertEqual(session_status, 2)
                    session_payload = json.loads(session_stdout.getvalue())
                    self.assertEqual(session_payload["status"], "action")
                    self.assertIn(
                        ("automation-admission", "action"),
                        {
                            (check["name"], check["status"])
                            for check in session_payload["checks"]
                        },
                    )
        with (
            tempfile.TemporaryDirectory() as ledger_dir,
            patch.dict(
                "os.environ",
                {"REVIEWSENSEI_SESSION_LEDGER": ledger_dir},
                clear=True,
            ),
        ):
            env_stdout = io.StringIO()
            with redirect_stderr(io.StringIO()):
                with patch("sys.stdout", env_stdout):
                    env_status = main(
                        [
                            "doctor",
                            "--provider",
                            "local-ollama",
                            "--model",
                            "qwen3.5:4b",
                            "--json",
                        ]
                    )
            self.assertEqual(env_status, 2)
            env_payload = json.loads(env_stdout.getvalue())
            self.assertEqual(env_payload["status"], "action")
            self.assertIn(
                ("automation-admission", "action"),
                {(check["name"], check["status"]) for check in env_payload["checks"]},
            )

    def test_doctor_cli_network_flag_reports_unreachable_endpoint(self):
        stdout = io.StringIO()
        with redirect_stderr(io.StringIO()):
            with patch("sys.stdout", stdout):
                with patch.dict("os.environ", {"REVIEWSENSEI_PROVIDER_MODE": "local"}):
                    with patch(
                        "review_sensei.diagnostics._bounded_probe_get",
                        side_effect=ReviewInputError("unreachable endpoint: URLError"),
                    ):
                        status = main(
                            [
                                "doctor",
                                "--provider",
                                "local-ollama",
                                "--model",
                                "qwen3.5:4b",
                                "--network",
                                "--json",
                                "--base-url",
                                "http://127.0.0.1:11434/api",
                            ]
                        )
        self.assertEqual(status, 2)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["status"], "action")
        self.assertTrue(
            any(
                check["name"] == "endpoint" and "unreachable" in check["detail"]
                for check in payload["checks"]
            )
        )

    def test_plan_cli_renders_ready_plan_from_diff(self):
        with tempfile.TemporaryDirectory() as temporary:
            diff_path = Path(temporary) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            stdout = io.StringIO()
            with redirect_stderr(io.StringIO()):
                with patch("sys.stdout", stdout):
                    status = main(
                        [
                            "plan",
                            "--provider",
                            "local-ollama",
                            "--model",
                            "qwen3.5:4b",
                            "--diff",
                            str(diff_path),
                            "--repository",
                            "owner/repo",
                            "--base-sha",
                            "a" * 40,
                            "--head-sha",
                            "b" * 40,
                            "--json",
                        ]
                    )
        self.assertEqual(status, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["status"], "ready")
        self.assertEqual(payload["operations"]["provider_calls"], 0)
        self.assertEqual(payload["identity"]["base_sha"], "a" * 40)
        self.assertEqual(payload["identity"]["head_sha"], "b" * 40)

    def test_plan_cli_without_diff_exits_incomplete(self):
        stdout = io.StringIO()
        with redirect_stderr(io.StringIO()):
            with patch("sys.stdout", stdout):
                status = main(
                    ["plan", "--provider", "local-ollama", "--model", "qwen3.5:4b"]
                )
        self.assertEqual(status, 3)
        self.assertIn("incomplete", stdout.getvalue())

    def test_plan_cli_unexpected_analyze_diff_failure_exits_without_traceback(self):
        with tempfile.TemporaryDirectory() as temporary:
            diff_path = Path(temporary) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                with patch(
                    "review_sensei.diagnostics.analyze_diff",
                    side_effect=TypeError("boom"),
                ):
                    status = main(["plan", "--diff", str(diff_path)])
        self.assertEqual(status, 2)
        self.assertIn("boom", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_learnings_parser_accepts_diagnose_and_feedback(self):
        diagnose = _learnings_parser().parse_args(
            ["diagnose", "--learning-root", ".", "--json"]
        )
        self.assertEqual(diagnose.command, "diagnose")
        self.assertTrue(diagnose.as_json)
        feedback = _learnings_parser().parse_args(
            ["feedback", "--file", "feedback.json", "--json"]
        )
        self.assertEqual(feedback.command, "feedback")
        self.assertEqual(str(feedback.file), "feedback.json")

    def test_learnings_diagnose_requires_an_explicit_trusted_root(self):
        # ADR 0005 forbids implicitly scanning the current working directory.
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                _learnings_parser().parse_args(["diagnose", "--json"])

    def test_learnings_diagnose_cli_is_advisory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / ".github" / "review-sensei" / "learnings"
            directory.mkdir(parents=True)
            (directory / "rule.json").write_text(
                json.dumps(
                    {
                        "id": "stale-rule",
                        "title": "Stale",
                        "rule": "Replace me.",
                        "scope": ["*"],
                        "reviewed_at": "2020-01-01T00:00:00Z",
                    }
                ),
                encoding="utf-8",
            )
            stdout = io.StringIO()
            with patch("sys.stdout", stdout):
                status = main(
                    [
                        "learnings",
                        "diagnose",
                        "--learning-root",
                        str(root),
                        "--json",
                    ]
                )
        self.assertEqual(status, 0)
        report = json.loads(stdout.getvalue())
        self.assertFalse(report["automatic_mutation"])
        self.assertTrue(report["human_decision_required"])

    def test_learnings_feedback_cli_states_absence_is_not_approval(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "feedback.json"
            path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "records": [
                            {
                                "learning_id": "provider-boundary",
                                "finding_id": "finding-1",
                                "outcome": "unverified",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            stdout = io.StringIO()
            with patch("sys.stdout", stdout):
                status = main(["learnings", "feedback", "--file", str(path)])
        self.assertEqual(status, 0)
        self.assertIn("Absence of feedback is not approval.", stdout.getvalue())
        self.assertIn("unverified 1", stdout.getvalue())
        # Text mode must distinguish "no store loaded" from "all have feedback".
        self.assertIn("not enumerated: no approved store loaded", stdout.getvalue())

    def test_learnings_feedback_cli_text_lists_learnings_without_feedback(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / ".github" / "review-sensei" / "learnings"
            directory.mkdir(parents=True)
            (directory / "rule.json").write_text(
                json.dumps(
                    {
                        "id": "unused-rule",
                        "title": "Unused",
                        "rule": "Keep adapters isolated.",
                        "scope": ["*"],
                    }
                ),
                encoding="utf-8",
            )
            path = root / "feedback.json"
            path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "records": [
                            {
                                "learning_id": "provider-boundary",
                                "finding_id": "finding-1",
                                "outcome": "useful",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            stdout = io.StringIO()
            with patch("sys.stdout", stdout):
                status = main(
                    [
                        "learnings",
                        "feedback",
                        "--file",
                        str(path),
                        "--learning-root",
                        str(root),
                    ]
                )
        self.assertEqual(status, 0)
        self.assertIn("known learnings without feedback unused-rule", stdout.getvalue())

    def test_learnings_feedback_cli_marks_known_id_scope_unset(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "feedback.json"
            path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "records": [
                            {
                                "learning_id": "provider-boundary",
                                "finding_id": "finding-1",
                                "outcome": "useful",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            stdout = io.StringIO()
            with patch("sys.stdout", stdout):
                status = main(["learnings", "feedback", "--file", str(path), "--json"])
        self.assertEqual(status, 0)
        summary = json.loads(stdout.getvalue())
        self.assertEqual(summary["known_learning_ids_scope"], "unset")
        self.assertEqual(summary["known_learning_ids_without_feedback"], [])

    def _run_compare_learnings(self, *, passed: bool) -> tuple[int, str]:
        # The corpus and comparison are stubbed so this exercises only the exit
        # code contract, with no dependency on the working directory.
        report = {"schema_version": "1.0", "with_learnings_passed": passed}
        stdout = io.StringIO()
        with patch("review_sensei.evaluation.load_corpus", return_value=object()):
            with patch(
                "review_sensei.evaluation.compare_learning_effect",
                return_value=report,
            ):
                with redirect_stderr(io.StringIO()):
                    with patch("sys.stdout", stdout):
                        status = main(
                            ["evaluate", "--mode", "fixture", "--compare-learnings"]
                        )
        return status, stdout.getvalue()

    def test_evaluate_compare_learnings_preserves_fixture_pass_fail(self):
        status, rendered = self._run_compare_learnings(passed=True)
        self.assertEqual(status, 0)
        self.assertTrue(json.loads(rendered)["with_learnings_passed"])

        # Adding the flag must not mask failing fixture cases with exit 0.
        status, rendered = self._run_compare_learnings(passed=False)
        self.assertEqual(status, 1)
        self.assertFalse(json.loads(rendered)["with_learnings_passed"])

    def test_evaluate_compare_learnings_is_fixture_only(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main(
                [
                    "evaluate",
                    "--mode",
                    "live",
                    "--compare-learnings",
                    "--allow-live-model",
                    "--provider-version",
                    "local",
                ]
            )
        self.assertEqual(status, 1)
        self.assertIn(
            "--compare-learnings is only valid with --mode fixture",
            stderr.getvalue(),
        )


class PromotionCliTests(IsolatedWorkingDirectoryMixin, unittest.TestCase):
    def _make_report(self, **kwargs):
        path = (
            Path(__file__).resolve().parents[1]
            / "workflows_and_release"
            / "test_promotion_release.py"
        )
        spec = importlib.util.spec_from_file_location("promotion_release_helpers", path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module._make_report(**kwargs)

    def test_promotion_cli_emits_supported_record_from_live_reports(self):

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            reports = []
            for index in (1, 2, 3):
                path = root / f"live-{index}.json"
                path.write_text(
                    json.dumps(self._make_report(elapsed_total_ms=index)),
                    encoding="utf-8",
                )
                reports.append(path)
            output = root / "promotion.json"
            status = main(
                [
                    "promotion",
                    "emit",
                    "--report",
                    str(reports[0]),
                    "--report",
                    str(reports[1]),
                    "--report",
                    str(reports[2]),
                    "--observed-revision",
                    "local-ollama-1",
                    "--evaluated-at",
                    "2026-09-16T00:00:00Z",
                    "--reproducibility-json",
                    '{"seed":"fixed"}',
                    "--output",
                    str(output),
                ]
            )
            self.assertEqual(status, 0)
            record = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(record["status"], "supported")
            validate_status = main(
                [
                    "promotion",
                    "validate",
                    "--require-supported",
                    "--record",
                    str(output),
                    "--report",
                    str(reports[0]),
                    "--report",
                    str(reports[1]),
                    "--report",
                    str(reports[2]),
                ]
            )
            self.assertEqual(validate_status, 0)

    def test_promotion_cli_emits_from_reproducibility_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            reports = []
            for index in (1, 2, 3):
                path = root / f"live-{index}.json"
                path.write_text(
                    json.dumps(self._make_report(elapsed_total_ms=index)),
                    encoding="utf-8",
                )
                reports.append(path)
            settings = root / "reproducibility.json"
            settings.write_text('{"seed":"file"}\n', encoding="utf-8")
            output = root / "promotion.json"
            status = main(
                [
                    "promotion",
                    "emit",
                    "--report",
                    str(reports[0]),
                    "--report",
                    str(reports[1]),
                    "--report",
                    str(reports[2]),
                    "--observed-revision",
                    "local-ollama-1",
                    "--evaluated-at",
                    "2026-09-16T00:00:00Z",
                    "--reproducibility-file",
                    str(settings),
                    "--output",
                    str(output),
                ]
            )
            self.assertEqual(status, 0)
            record = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(record["reproducibility"], {"seed": "file"})

    def test_promotion_cli_rejects_fixture_reports_for_supported_status(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            reports = []
            for index in (1, 2, 3):
                path = root / f"fixture-{index}.json"
                path.write_text(
                    json.dumps(
                        self._make_report(
                            mode="fixture",
                            provider="fixture",
                            model="fixture-v1",
                            provider_version=None,
                            endpoint_scope="none",
                            elapsed_total_ms=index,
                        )
                    ),
                    encoding="utf-8",
                )
                reports.append(path)
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                status = main(
                    [
                        "promotion",
                        "emit",
                        "--report",
                        str(reports[0]),
                        "--report",
                        str(reports[1]),
                        "--report",
                        str(reports[2]),
                        "--observed-revision",
                        "fixture-v1",
                        "--evaluated-at",
                        "2026-01-01T00:00:00Z",
                        "--reproducibility-json",
                        '{"seed":"fixed"}',
                        "--status",
                        "supported",
                    ]
                )
            self.assertEqual(status, 1)
            self.assertIn("supported promotion requires", stderr.getvalue())

    def test_openrouter_provider_requires_api_key_at_cli_boundary(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            stderr = io.StringIO()
            with patch.dict("os.environ", {}, clear=True):
                with redirect_stderr(stderr):
                    status = main(
                        [
                            "--model",
                            "deepseek/deepseek-v4.1-flash",
                            "--diff",
                            str(diff_path),
                            "--provider",
                            "openrouter",
                            "--no-learning-proposals",
                        ]
                    )
        self.assertEqual(status, 2)
        self.assertIn(
            "environment variable OPENROUTER_API_KEY is unavailable",
            stderr.getvalue(),
        )

    def test_openrouter_rejects_non_allowlisted_base_url(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            stderr = io.StringIO()
            with patch.dict(
                "os.environ", {"OPENROUTER_API_KEY": "router-secret"}, clear=True
            ):
                with redirect_stderr(stderr):
                    status = main(
                        [
                            "--model",
                            "deepseek/deepseek-v4.1-flash",
                            "--diff",
                            str(diff_path),
                            "--provider",
                            "openrouter",
                            "--base-url",
                            "https://evil.example/api/v1",
                            "--no-learning-proposals",
                        ]
                    )
        self.assertEqual(status, 2)
        self.assertIn("openrouter endpoint is not allowlisted", stderr.getvalue())

    def test_openrouter_ignores_the_retired_environment_base_url(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            created = []

            class Registry:
                def create(self, settings):
                    created.append(settings)
                    return FakeProvider()

            with patch.dict(
                "os.environ",
                {
                    "OPENROUTER_API_KEY": "router-secret",
                    "OPENROUTER_BASE_URL": "https://evil.example/api/v1",
                },
                clear=True,
            ):
                with patch(
                    "review_sensei.cli.default_registry", return_value=Registry()
                ):
                    status = main(
                        [
                            "--model",
                            "deepseek/deepseek-v4.1-flash",
                            "--diff",
                            str(diff_path),
                            "--provider",
                            "openrouter",
                            "--no-learning-proposals",
                        ]
                    )
        self.assertEqual(status, 0)
        self.assertEqual(created[0].base_url, "https://openrouter.ai/api/v1")

    def test_openrouter_review_ignores_retired_upstream_environment(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            created = []

            class Registry:
                def create(self, settings):
                    created.append(settings)
                    return FakeProvider()

            with patch.dict(
                "os.environ",
                {
                    "OPENROUTER_API_KEY": "router-secret",
                    "OPENROUTER_UPSTREAM_PROVIDER": "openai",
                },
                clear=True,
            ):
                with patch(
                    "review_sensei.cli.default_registry", return_value=Registry()
                ):
                    status = main(
                        [
                            "--model",
                            "deepseek/deepseek-v4.1-flash",
                            "--diff",
                            str(diff_path),
                            "--provider",
                            "openrouter",
                            "--no-learning-proposals",
                        ]
                    )
        self.assertEqual(status, 0)
        self.assertEqual(created[0].openrouter_policy.upstream_provider, "morph")

    def test_review_timeout_ignores_the_retired_openrouter_environment(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            created = []

            class Registry:
                def create(self, settings):
                    created.append(settings)
                    return FakeProvider()

            with patch.dict(
                "os.environ",
                {
                    "OPENROUTER_API_KEY": "router-secret",
                    "REVIEWSENSEI_OPENROUTER_TIMEOUT_SECONDS": "300",
                    "OPENROUTER_TIMEOUT_SECONDS": "300",
                },
                clear=True,
            ):
                with patch(
                    "review_sensei.cli.default_registry", return_value=Registry()
                ):
                    status = main(
                        [
                            "--model",
                            "deepseek/deepseek-v4.1-flash",
                            "--diff",
                            str(diff_path),
                            "--provider",
                            "openrouter",
                            "--no-learning-proposals",
                        ]
                    )
                    self.assertEqual(status, 0)
                    self.assertEqual(created[0].timeout_seconds, 120.0)

                    explicit = [
                        "--model",
                        "deepseek/deepseek-v4.1-flash",
                        "--diff",
                        str(diff_path),
                        "--provider",
                        "openrouter",
                        "--timeout-seconds",
                        "300",
                        "--no-learning-proposals",
                    ]
                    status = main(explicit)
        self.assertEqual(status, 0)
        self.assertEqual(created[1].timeout_seconds, 300.0)

    def test_openrouter_api_key_env_override(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            created = []

            class Registry:
                def create(self, settings):
                    created.append(settings)
                    return FakeProvider()

            with patch.dict(
                "os.environ",
                {"CUSTOM_ROUTER_KEY": "router-secret"},
                clear=True,
            ):
                with patch(
                    "review_sensei.cli.default_registry", return_value=Registry()
                ):
                    status = main(
                        [
                            "--model",
                            "deepseek/deepseek-v4.1-flash",
                            "--diff",
                            str(diff_path),
                            "--provider",
                            "openrouter",
                            "--api-key-env",
                            "CUSTOM_ROUTER_KEY",
                            "--no-learning-proposals",
                        ]
                    )
        self.assertEqual(status, 0)
        self.assertEqual(created[0].api_key, "router-secret")

    def test_openrouter_profile_wires_policy_and_credential(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            created = []

            class Registry:
                def create(self, settings):
                    created.append(settings)
                    return FakeProvider()

            with patch.dict(
                "os.environ", {"OPENROUTER_API_KEY": "router-secret"}, clear=True
            ):
                with patch(
                    "review_sensei.cli.default_registry", return_value=Registry()
                ):
                    status = main(
                        [
                            "--model",
                            "anthropic/claude-3.5-sonnet",
                            "--diff",
                            str(diff_path),
                            "--profile",
                            "openrouter-sonnet",
                            "--provider",
                            "openrouter",
                            "--allow-unqualified-profile",
                            "--no-learning-proposals",
                        ]
                    )

        self.assertEqual(status, 0)
        self.assertEqual(created[0].profile, "openrouter-sonnet")
        self.assertEqual(created[0].api_key, "router-secret")
        self.assertEqual(
            created[0].openrouter_policy.upstream_provider,
            "anthropic",
        )

    def test_openrouter_profile_rejects_mismatched_explicit_provider(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main(
                [
                    "--diff",
                    "review.patch",
                    "--profile",
                    "openrouter-sonnet",
                    "--provider",
                    "ollama",
                ]
            )
        self.assertEqual(status, 2)
        self.assertIn("does not match profile", stderr.getvalue())

    def test_openrouter_profile_requires_unqualified_opt_in(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "review.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            stderr = io.StringIO()
            with patch.dict(
                "os.environ", {"OPENROUTER_API_KEY": "router-secret"}, clear=True
            ):
                with redirect_stderr(stderr):
                    status = main(
                        [
                            "--diff",
                            str(diff_path),
                            "--profile",
                            "openrouter-sonnet",
                            "--provider",
                            "openrouter",
                            "--no-learning-proposals",
                        ]
                    )
        self.assertEqual(status, 2)
        self.assertIn("is unqualified", stderr.getvalue())

    def test_promotion_cli_does_not_accept_live_model_flags(self):
        stderr = io.StringIO()
        with self.assertRaises(SystemExit):
            with redirect_stderr(stderr):
                main(
                    [
                        "promotion",
                        "emit",
                        "--allow-live-model",
                        "--report",
                        "missing.json",
                        "--observed-revision",
                        "r1",
                        "--evaluated-at",
                        "2026-01-01",
                        "--reproducibility-json",
                        '{"seed":"fixed"}',
                    ]
                )
        self.assertIn("unrecognized arguments", stderr.getvalue())


class HostedSessionLedgerFlagTests(IsolatedWorkingDirectoryMixin, unittest.TestCase):
    """Analysis-side hosted flags cannot be mixed with local invocation."""

    def _run(self, extra: list[str]) -> tuple[int, str]:
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            diff_path = root / "diff.patch"
            diff_path.write_text(DIFF, encoding="utf-8", newline="\n")
            with redirect_stderr(stderr):
                status = main(
                    [
                        "--diff",
                        str(diff_path),
                        "--provider",
                        "fixture",
                        "--repository",
                        "owner/repo",
                        "--pull-request",
                        "2",
                        "--base-sha",
                        "b" * 40,
                        "--head-sha",
                        "a" * 40,
                        "--review-mode",
                        "merge-focused",
                        "--no-learning-proposals",
                        *extra,
                    ],
                    hosted_hooks=object(),
                )
        return status, stderr.getvalue()

    def test_rejects_oidc_token_without_a_hosted_ledger(self):
        status, stderr = self._run(
            ["--session-ledger", "ledger", "--oidc-token", "token"]
        )
        self.assertEqual(status, 2)
        self.assertIn("--oidc-token requires --github-session-ledger", stderr)

    def test_rejects_a_hosted_ledger_without_a_transaction(self):
        status, stderr = self._run(["--github-session-ledger", "--repository-id", "1"])
        self.assertEqual(status, 2)
        self.assertIn(
            "--github-session-ledger requires an identity-bound transaction", stderr
        )

    def test_rejects_a_transaction_without_an_attributable_ledger(self):
        # The local file ledger is deliberately absent, so the hosted ledger
        # must carry the repository id the comment marker is scoped to.
        status, stderr = self._run(
            [
                "--transaction",
                "--configuration-context-output",
                "configuration.json",
            ]
        )
        self.assertEqual(status, 2)
        self.assertIn("--transaction requires a session ledger", stderr)

    def test_rejects_a_hosted_transaction_without_a_repository_id(self):
        status, stderr = self._run(["--transaction", "--github-session-ledger"])
        self.assertEqual(status, 2)
        self.assertIn("--transaction requires a session ledger", stderr)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
