"""Native CLI adapter behavior with a bounded, counted executable double."""

import io
import json
import os
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from select import select
from time import monotonic
from unittest.mock import Mock, patch

from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_diagnostics import DecisionAnswerError
from review_sensei.decision_execution import DecisionExecution
from review_sensei.errors import ProviderError
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import capture_provider_usage
from review_sensei.providers.ollama_cli import (
    OllamaCLIDecisionProvider,
    OllamaCLIProvider,
    _OllamaCLI,
)
from review_sensei.review_decision_contract import (
    ReviewDecisionQuestion,
    ReviewDecisionRequest,
)


@unittest.skipUnless(os.name == "posix", "fake native CLI uses an executable script")
class OllamaCLIAdapterTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.executable = self.directory / "ollama"
        self.calls = self.directory / "calls.jsonl"
        environment = patch.dict(
            os.environ, {"PATH": temporary.name, "OLLAMA_HOST": "127.0.0.1:11445"}
        )
        environment.start()
        self.addCleanup(environment.stop)

    def fake_cli(
        self,
        *,
        model="review-example:latest",
        capability="completion",
        remote_model=None,
        installed=True,
        version="0.40.26",
        client_version=None,
        client_version_stream="stderr",
        thinking=True,
        response=None,
        run="print(response)",
        patch_inventory=True,
        show_alias=None,
    ):
        model_row = {"name": model, "model": model}
        if remote_model is not None:
            model_row.update(
                remote_model=remote_model, remote_host="https://ollama.com"
            )
        if patch_inventory:
            inventory = patch.object(
                _OllamaCLI,
                "_inventory",
                return_value={"models": [model_row] if installed else []},
            )
            inventory.start()
            self.addCleanup(inventory.stop)

        # A real `ollama show` can lack cloud identity in its formatted text.
        info = f"  Model\n\n  Capabilities\n    {capability}\n"
        if thinking:
            info += "    thinking\n      levels    low, medium, high\n"
        if response is None:
            response = '{"findings": []}'
        self.executable.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys, time\n"
            f"response = {response!r}\n"
            "args = sys.argv[1:]\n"
            "stdin = sys.stdin.read() if args[0] == 'run' else None\n"
            f"with open({str(self.calls)!r}, 'a') as out:\n"
            "    print(json.dumps({'argv': args, 'stdin': stdin, 'pid': os.getpid(), 'host': os.environ['OLLAMA_HOST']}), file=out, flush=True)\n"
            "if args == ['--version']:\n"
            f"    print('ollama version is {version}')\n"
            f"    if {client_version is not None!r}:\n"
            f"        print('Warning: client version is', {client_version!r}, file=sys.{client_version_stream})\n"
            f"elif args in (['show', {model!r}], ['show', {show_alias!r}]):\n"
            f"    print({info!r})\n"
            "elif args[0] == 'run':\n"
            f"    {run}\n"
            "else:\n"
            "    raise SystemExit(2)\n",
            encoding="utf-8",
        )
        self.executable.chmod(0o755)

    def observed(self):
        if not self.calls.exists():
            return []
        return [json.loads(line) for line in self.calls.read_text().splitlines()]

    def decision(self, model):
        config = DecisionConfiguration(
            enabled=True,
            provider="ollama-cli",
            model=model,
            allow_remote=model.endswith((":cloud", "-cloud")),
        )
        request = ReviewDecisionRequest(
            '{"subject":"synthetic evidence"}',
            (
                ReviewDecisionQuestion(
                    "finding",
                    "c1",
                    "Classify the evidence.",
                    ("supported", "unsupported"),
                ),
                ReviewDecisionQuestion(
                    "scope", "c2", "Classify the scope.", ("in_scope", "out_of_scope")
                ),
            ),
            "ollama-cli",
            model,
        )
        return (
            OllamaCLIDecisionProvider(config),
            request,
            DecisionExecution(
                ResourceBudgetTracker(ResourceBudget.create()), config, 8
            ),
        )

    def test_review_uses_pinned_executable_model_stdin_and_effort(self):
        self.fake_cli()
        provider = OllamaCLIProvider(
            model="review-example:latest", reasoning_effort="medium"
        )
        request = ProviderRequest(
            prompt="synthetic prompt", model="inherited-default:latest"
        )
        binding = provider.encode_request(request)
        self.assertEqual(provider.executable, str(self.executable.resolve()))
        self.assertEqual(provider.transport_identity, binding.endpoint)
        self.assertNotIn(str(self.directory), binding.endpoint)
        self.assertFalse(self.observed())

        result = provider.complete(request)
        self.assertEqual(json.loads(result.text), {"findings": []})
        self.assertEqual(
            (result.provider, result.model), ("ollama-cli", "review-example:latest")
        )
        self.assertIsNone(result.observed_model)
        self.assertIsNone(result.token_usage)
        self.assertIsNone(result.finish_reason)
        version, capability, run = self.observed()
        self.assertEqual(version["argv"], ["--version"])
        self.assertEqual(capability["argv"], ["show", "review-example:latest"])
        self.assertEqual(
            run["argv"],
            [
                "run",
                "review-example:latest",
                "--format",
                "json",
                "--hidethinking",
                "--think=medium",
            ],
        )
        self.assertEqual(run["stdin"], request.prompt)
        self.assertEqual(run["host"], "http://127.0.0.1:11445")

    def test_inventory_is_a_read_only_loopback_get_and_rejects_redirects(self):
        self.fake_cli(patch_inventory=False)
        provider = OllamaCLIProvider(model="review-example:latest")
        inventory = {
            "models": [
                {"name": "review-example:latest", "model": "review-example:latest"}
            ]
        }
        for status in (200, 301):
            with self.subTest(status=status):
                response = io.BytesIO(json.dumps(inventory).encode())
                response.status = status
                response.length = 0
                connection = Mock()
                connection.getresponse.return_value = response
                with patch(
                    "review_sensei.providers.ollama_cli._CancellationSafeHTTPConnection",
                    return_value=connection,
                ) as factory:
                    if status == 200:
                        self.assertEqual(
                            provider._inventory(monotonic() + 10), inventory
                        )
                    else:
                        with self.assertRaisesRegex(
                            ProviderError, "inventory is unavailable"
                        ):
                            provider._inventory(monotonic() + 10)
                self.assertEqual(factory.call_args.args, ("127.0.0.1:11445",))
                connection.request.assert_called_once_with("GET", "/api/tags")
                connection.close.assert_called_once_with()
                self.assertTrue(response.closed)

    def test_inventory_conflicting_alias_and_unverified_cloud_origin_are_held(self):
        model = "decision-example:cloud"
        self.fake_cli(model=model, capability="decision")
        provider, _, _ = self.decision(model)
        good = {
            "name": model,
            "model": model,
            "remote_model": "decision-example",
            "remote_host": "https://ollama.com",
        }
        for models, message in (
            ([good, dict(good)], "model identity conflicts"),
            ([{**good, "model": "other"}], "model identity conflicts"),
            (
                [{**good, "remote_host": "https://other.invalid"}],
                "cloud model origin is unverified",
            ),
        ):
            with (
                self.subTest(models=models),
                self.assertRaisesRegex(ProviderError, message),
            ):
                provider._installed_model({"models": models})

    def test_preflight_refuses_missing_models_old_versions_and_wrong_capability(self):
        for options, message in (
            ({"installed": False}, "already be installed"),
            ({"version": "0.40.5"}, "0.40.6 or later"),
            ({"capability": "decision"}, "requested capability"),
            ({"remote_model": "other-model"}, "resolves to a cloud model"),
        ):
            with self.subTest(options=options):
                self.fake_cli(**options)
                provider = OllamaCLIProvider(model="review-example:latest")
                with self.assertRaisesRegex(ProviderError, message):
                    provider.complete(ProviderRequest(prompt="synthetic prompt"))
        self.assertFalse(any(call["argv"][0] == "run" for call in self.observed()))

    def test_preflight_checks_client_mismatch_on_both_streams(self):
        request = ProviderRequest(prompt="synthetic prompt")
        for stream in ("stdout", "stderr"):
            for client_version, supported in (
                ("0.40.5", False),
                ("0.40.6-rc.1", False),
                ("0.40.6", True),
            ):
                with self.subTest(stream=stream, client_version=client_version):
                    self.fake_cli(
                        client_version=client_version, client_version_stream=stream
                    )
                    provider = OllamaCLIProvider(model="review-example:latest")
                    before = len(self.observed())
                    if not supported:
                        with self.assertRaisesRegex(ProviderError, "0.40.6 or later"):
                            provider.complete(request)
                        self.assertEqual(
                            [call["argv"] for call in self.observed()[before:]],
                            [["--version"]],
                        )
                    else:
                        response = provider.complete(request)
                        self.assertEqual(response.text.strip(), '{"findings": []}')
                        self.assertEqual(self.observed()[-1]["argv"][0], "run")

    def test_preflight_holds_invalid_or_oversized_version_diagnostics(self):
        for client_version, message in (
            ("invalid-client", "version metadata is invalid"),
            ("a" * 4096, "response exceeded its byte limit"),
        ):
            with self.subTest(message=message):
                self.fake_cli(client_version=client_version)
                provider = OllamaCLIProvider(model="review-example:latest")
                before = len(self.observed())
                with self.assertRaisesRegex(ProviderError, message):
                    provider.complete(ProviderRequest(prompt="synthetic prompt"))
                self.assertEqual(
                    [call["argv"] for call in self.observed()[before:]],
                    [["--version"]],
                )

    def test_incompatible_route_fails_before_any_process_starts(self):
        with self.assertRaisesRegex(ProviderError, "executable is unavailable"):
            OllamaCLIProvider(model="review-example:latest")
        self.fake_cli()
        with patch.dict(os.environ, {"OLLAMA_HOST": "https://example.invalid"}):
            with self.assertRaisesRegex(ProviderError, "loopback daemon"):
                OllamaCLIProvider(model="review-example:latest")
        with self.assertRaisesRegex(ProviderError, "output token cap"):
            OllamaCLIProvider(model="review-example:latest", max_output_tokens=1024)
        provider = OllamaCLIProvider(model="review-example:latest")
        self.fake_cli(response='{"updated": true}')
        with self.assertRaisesRegex(ProviderError, "executable changed"):
            provider.complete(ProviderRequest(prompt="synthetic prompt"))
        self.assertFalse(self.observed())

    def test_malformed_oversized_and_timed_out_output_remain_held(self):
        for fake, request_limits, message in (
            ({"response": '{"findings":['}, {}, "one complete JSON"),
            ({"run": "print('a' * 1000000)"}, {"max_response_bytes": 80}, "byte limit"),
            ({"run": "time.sleep(30)"}, {"timeout_seconds": 2}, "timed out"),
        ):
            with self.subTest(fake=fake):
                self.fake_cli(**fake)
                provider = OllamaCLIProvider(model="review-example:latest")
                with self.assertRaisesRegex(ProviderError, message):
                    provider.complete(
                        ProviderRequest(prompt="synthetic prompt", **request_limits)
                    )
                run = self.observed()[-1]
                self.assertEqual(run["argv"][0], "run")
                with self.assertRaises(ProcessLookupError):
                    os.kill(run["pid"], 0)

    def test_deadline_terminates_descendant_that_inherits_both_pipes(self):
        fifo = self.directory / "descendant-witness"
        pids = self.directory / "pids"
        os.mkfifo(fifo)
        self.executable.write_text(
            f"#!{sys.executable}\n"
            "import os, time\n"
            f"witness = os.open({str(fifo)!r}, os.O_WRONLY)\n"
            "os.write(witness, b'x')\n"
            "descendant = os.fork()\n"
            "if descendant == 0:\n"
            "    time.sleep(4)\n"
            "    os._exit(0)\n"
            f"with open({str(pids)!r}, 'w') as target:\n"
            "    print(os.getpid(), descendant, file=target)\n",
            encoding="utf-8",
        )
        self.executable.chmod(0o755)
        provider = OllamaCLIProvider(model="review-example:latest")
        witness = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, witness)
        started = monotonic()
        with self.assertRaisesRegex(ProviderError, "timed out"):
            provider._command(
                ["run"], deadline=started + 1.0, maximum=80, stdin=b"x" * 1_048_576
            )
        self.assertLess(monotonic() - started, 3.0)
        leader, descendant = map(int, pids.read_text().split())
        self.assertNotEqual(leader, descendant)
        with self.assertRaises(ProcessLookupError):
            os.kill(leader, 0)
        # EOF on a separate pipe proves the descendant released its own fd;
        # the platform may still be reaping that orphaned exit status.
        self.assertEqual(os.read(witness, 2), b"x")
        self.assertEqual(select([witness], [], [], 1.0)[0], [witness])
        self.assertEqual(os.read(witness, 1), b"")

    def test_unsupported_subprocess_platform_held_before_executable_lookup(self):
        with (
            patch("review_sensei.providers.ollama_cli.os.name", "nt"),
            patch(
                "review_sensei.providers.ollama_cli.shutil.which"
            ) as executable_lookup,
            self.assertRaisesRegex(ProviderError, "requires POSIX"),
        ):
            OllamaCLIProvider(model="review-example:latest")
        executable_lookup.assert_not_called()

    def test_native_decision_binds_ordered_questions_actual_model_and_usage(self):
        model = "decision-example:cloud"

        def answer(choice, other):
            return {
                "type": "choice",
                "choice": choice,
                "probabilities": {choice: 0.8, other: 0.2},
                "confidence": 0.6,
            }

        reply = {
            "model": "decision-example:27b",
            "answers": {
                "q2": answer("in_scope", "out_of_scope"),
                "q1": answer("supported", "unsupported"),
            },
            "usage": {"input_tokens": 23, "output_tokens": 0},
        }
        self.fake_cli(
            model=model,
            capability="decision",
            remote_model="decision-example:27b",
            response=json.dumps(reply),
            thinking=False,
        )
        provider, request, work = self.decision(model)
        state = {"file": "/docs/logo.PNG", "weight": 0.25, "example": r"\u002e"}
        request = replace(request, state=json.dumps(state))
        encoded = provider.encode_request(request)
        self.assertFalse(self.observed())
        result = provider.evaluate(request, work)
        self.assertEqual(
            (result.requested_model, result.actual_model),
            (model, "decision-example:27b"),
        )
        self.assertEqual(result.request_sha256, request.digest())
        self.assertEqual(
            {a.name: a.choice for a in result.answers},
            {"finding": "supported", "scope": "in_scope"},
        )
        self.assertEqual((result.input_tokens, result.output_tokens), (23, 0))
        self.assertEqual((work.calls, work.input_bytes), (1, len(encoded.body)))
        run = self.observed()[-1]
        self.assertEqual(run["argv"], json.loads(encoded.body)["argv"])
        self.assertEqual(run["argv"].count("--ask"), 2)
        self.assertEqual(run["argv"].count("--choice"), 4)
        self.assertNotIn("logo.PNG", run["stdin"])
        self.assertEqual(json.loads(run["stdin"]), state)

        for returned_model in ("decision-example", "unbound-model", None):
            with self.subTest(returned_model=returned_model):
                reply["model"] = returned_model
                self.fake_cli(
                    model=model,
                    capability="decision",
                    remote_model="decision-example:27b",
                    response=json.dumps(reply),
                    thinking=False,
                )
                provider, request, work = self.decision(model)
                with (
                    capture_provider_usage() as captured,
                    self.assertRaisesRegex(DecisionAnswerError, "invalid_response"),
                ):
                    provider.evaluate(request, work)
                (attempt,) = captured.snapshot()
                self.assertEqual(attempt.observed_model, returned_model)
                self.assertEqual(work.calls, 1)

    def test_untagged_local_decision_binds_verified_default_tag(self):
        configured = "decision-example"
        registered = f"{configured}:latest"
        for response_model in (registered, configured):
            with self.subTest(response_model=response_model):
                self.fake_cli(
                    model=registered,
                    show_alias=configured,
                    capability="decision",
                    thinking=False,
                    response=json.dumps(
                        {
                            "model": response_model,
                            "answers": {
                                "q1": {
                                    "type": "choice",
                                    "choice": "supported",
                                    "probabilities": {
                                        "supported": 0.8,
                                        "unsupported": 0.2,
                                    },
                                    "confidence": 0.6,
                                }
                            },
                            "usage": {"input_tokens": 23, "output_tokens": 0},
                        }
                    ),
                )
                provider, request, work = self.decision(configured)
                request = replace(request, questions=request.questions[:1])
                encoded = provider.encode_request(request)
                if response_model == registered:
                    result = provider.evaluate(request, work)
                    self.assertEqual(result.requested_model, configured)
                    self.assertEqual(result.actual_model, registered)
                else:
                    with self.assertRaises(DecisionAnswerError):
                        provider.evaluate(request, work)
                self.assertEqual(work.calls, 1)
                capability, run = self.observed()[-2:]
                self.assertEqual(capability["argv"], ["show", registered])
                self.assertEqual(run["argv"][:2], ["run", registered])
                self.assertEqual(run["argv"], json.loads(encoded.body)["argv"])
                self.assertEqual(encoded.model, configured)

    def test_revision_qualified_decision_requires_exact_inventory_model(self):
        reply = {
            "answers": {
                "q1": {
                    "type": "choice",
                    "choice": "supported",
                    "probabilities": {"supported": 0.8, "unsupported": 0.2},
                    "confidence": 0.6,
                }
            },
            "usage": {"input_tokens": 23, "output_tokens": 0},
        }
        for selected_model, inventory_model, returned_model in (
            ("decision-example:27b-cloud", "decision-example:27b", "decision-example"),
            (
                "decision-example:27b-cloud",
                "decision-example:27b",
                "decision-example:47b",
            ),
            (
                "decision-example:27b-cloud",
                "decision-example:27b",
                "decision-example:27b",
            ),
            ("clef:cloud", "clef:27b", "clef"),
        ):
            with self.subTest(
                selected_model=selected_model, returned_model=returned_model
            ):
                reply["model"] = returned_model
                self.fake_cli(
                    model=selected_model,
                    capability="decision",
                    remote_model=inventory_model,
                    response=json.dumps(reply),
                    thinking=False,
                )
                provider, request, work = self.decision(selected_model)
                request = replace(request, questions=request.questions[:1])
                if returned_model == inventory_model:
                    result = provider.evaluate(request, work)
                    self.assertEqual(result.requested_model, selected_model)
                    self.assertEqual(result.actual_model, inventory_model)
                else:
                    with self.assertRaises(DecisionAnswerError):
                        provider.evaluate(request, work)
                self.assertEqual(work.calls, 1)

    def test_generative_choice_lookalike_is_not_a_native_decision(self):
        model = "decision-example:latest"
        self.fake_cli(
            model=model,
            capability="decision",
            response='{"finding":"supported","scope":"in_scope"}',
        )
        provider, request, work = self.decision(model)
        with self.assertRaises(DecisionAnswerError):
            provider.evaluate(request, work)
        self.assertEqual(work.calls, 1)
        self.assertEqual(sum(call["argv"][0] == "run" for call in self.observed()), 1)

    def test_rejected_native_decision_retains_only_bounded_reported_usage(self):
        model = "decision-example:latest"
        for observed, usage, expected in (
            (model, {"input_tokens": 23, "output_tokens": 0}, (23, 0)),
            (
                "other-observed:latest",
                {"input_tokens": True, "output_tokens": 0},
                (None, 0),
            ),
            (None, {"input_tokens": 2**53, "output_tokens": -1}, (None, None)),
        ):
            with self.subTest(usage=usage):
                self.fake_cli(
                    model=model,
                    capability="decision",
                    response=json.dumps(
                        {"model": observed, "answers": {}, "usage": usage}
                    ),
                )
                provider, request, work = self.decision(model)
                with (
                    capture_provider_usage() as captured,
                    self.assertRaises(DecisionAnswerError),
                ):
                    provider.evaluate(request, work)
                (attempt,) = captured.snapshot()
                counts = attempt.token_counts()
                self.assertEqual(
                    (counts["prompt_tokens"], counts["completion_tokens"]), expected
                )
                self.assertEqual((attempt.state, work.calls), ("response_received", 1))
                self.assertEqual(attempt.requested_model, model)
                self.assertEqual(attempt.observed_model, observed)
                self.assertIsNone(attempt.charge)
