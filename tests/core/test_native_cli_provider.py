"""Offline POSIX native CLI processes through the installed adapter and CLI."""

import json
import os
import signal
import subprocess
import sys
from dataclasses import replace
from hashlib import sha256
from importlib.resources import files

import pytest
from jsonschema import Draft202012Validator

from review_sensei import cli
from review_sensei.configuration import load_configuration
from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.hosted import resolve_hosted_execution
from review_sensei.inference_transport_eval import (
    ReviewProviderTransportAdapter,
    TransportRequest,
)
from review_sensei.models import ProviderRequest
from review_sensei.providers import native_cli
from review_sensei.providers.native_cli import NativeCLIBinding, NativeCLIProvider

PATCH = (
    "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
    "@@ -1 +1 @@\n-old = 1\n+old = 2\n"
)

ROUTES = {
    "codex": ("gpt-6.2-sol", "medium", "0.163.0", "codex-cli 0.163.0"),
    "gemini-cli": ("gemini-3.8-flash", None, "1.0.0", "1.0.0"),
    "muse-cli": (
        "muse-wonder-full-1.0",
        "high",
        "1.4.10",
        "Muse Code 1.4.10 (1.4.10-R6427.1)",
    ),
}


def _terminal_events(route, model, *, text=None):
    if text is None:
        text = json.dumps({"summary": "Synthetic review", "comments": []})
    if route == "codex":
        return [
            {"type": "thread.started", "thread_id": "synthetic"},
            {"type": "turn.started"},
            {"type": "item.completed", "item": {"type": "agent_message", "text": text}},
            {
                "type": "turn.completed",
                "usage": {
                    "input_tokens": 22,
                    "output_tokens": 7,
                    "cached_input_tokens": 5,
                },
            },
        ]
    if route == "gemini-cli":
        return [
            {"type": "init", "model": model},
            {"type": "message", "role": "assistant", "content": text, "delta": True},
            {
                "type": "result",
                "status": "success",
                "model": model,
                "stats": {"input_tokens": 22, "output_tokens": 7, "tool_calls": 0},
            },
        ]
    return [
        {
            "payload_type": "task.lifecycle.proposed",
            "payload": {"task_id": "id", "event": {"task_kind": "model.meta.response"}},
        },
        {
            "payload_type": "task.lifecycle.started",
            "payload": {"task_id": "id", "event": {}},
        },
        {
            "payload_type": "task.lifecycle.completed",
            "payload": {"task_id": "id", "event": {}},
        },
        {
            "payload_type": "run.terminal.completed",
            "payload": {"terminal": "completed", "text": text},
        },
    ]


def _model_arguments(route, model, effort):
    if route == "codex":
        return [
            "--no-daemon",
            "--ask-for-approval",
            "never",
            "exec",
            "--json",
            "--ephemeral",
            "--ignore-user-config",
            "--ignore-rules",
            "--sandbox",
            "read-only",
            "--skip-git-repo-check",
            "--disable",
            "shell_tool",
            "--disable",
            "plugins",
            "-c",
            'web_search="disabled"',
            "-c",
            'model_provider="openai"',
            "-c",
            f'model_reasoning_effort="{effort}"',
            "--model",
            model,
            "-",
        ]
    if route == "gemini-cli":
        return [
            "--output-format",
            "stream-json",
            "--approval-mode",
            "default",
            "--sandbox",
            "--model",
            model,
            "--prompt",
            "Return the review JSON requested in stdin. Do not use tools.",
        ]
    assert route == "muse-cli"
    return [
        "exec",
        "--provider",
        "meta",
        "--preset",
        "empty",
        "--json",
        "--disable-shell",
        "--disable-write",
        "--disable-web-tools",
        "--disable-reminders",
        "--disable-request-user-input",
        "--no-foreign-personal-context",
        "--no-session-log",
        "--approval-mode",
        "never",
        "--approval-judge",
        "off",
        "--max-model-steps",
        "1",
        "--model",
        model,
        "--reasoning-effort",
        effort,
        "--prompt-file",
        "/dev/stdin",
    ]


def _binding(
    tmp_path,
    monkeypatch,
    route,
    *,
    events=None,
    version_banner=None,
    extra=None,
    model_id=None,
    additional_models=(),
    configured_version=None,
):
    model, effort, version, banner = ROUTES[route]
    model = model if model_id is None else model_id
    if configured_version is not None:
        banner = banner.replace(version, configured_version)
        version = configured_version
    log = tmp_path / "launches"
    probes = log.with_suffix(".probes")
    home = tmp_path / "native-account"
    home.mkdir()
    executable = tmp_path / "review-cli-fixture"
    executable.write_text(
        f"#!{sys.executable}\n"
        "import json,os,sys\n"
        "from pathlib import Path\n"
        "if sys.argv[1:] == ['--version']:\n"
        f"    Path({str(probes)!r}).open('a').write('probe\\n')\n"
        f"    print({(version_banner or banner)!r})\n    sys.exit(0)\n"
        f"Path({str(log)!r}).open('a').write('launch\\n')\n"
        "request=sys.stdin.read()\n"
        "assert request.strip()\n"
        "assert 'OPENAI_API_KEY' not in os.environ and 'OLLAMA_API_KEY' not in os.environ\n"
        f"assert sys.argv[1:] in {[_model_arguments(route, item, effort) for item in (model, *additional_models)]!r}\n"
        + (extra or "")
        + f"for event in {(events if events is not None else _terminal_events(route, model))!r}:\n"
        "    print(json.dumps(event, ensure_ascii=False))\n"
    )
    executable.chmod(0o700)
    prefix = "REVIEWSENSEI_" + route.removesuffix("-cli").upper() + "_CLI_"
    monkeypatch.setenv(prefix + "EXECUTABLE", str(executable))
    monkeypatch.setenv(prefix + "SHA256", sha256(executable.read_bytes()).hexdigest())
    monkeypatch.setenv(prefix + "HOME", str(home))
    monkeypatch.setenv(prefix + "VERSION", version)
    monkeypatch.setenv("OPENAI_API_KEY", "must-not-reach-native-fixture")
    return (
        NativeCLIBinding.from_environment(route, os.environ),
        log,
        model,
        effort,
    )


def _active_config(tmp_path, route, model, effort):
    config = tmp_path / "review.yml"
    config.write_text(f"schema: 1\ninference:\n  backend: {route}\n  model: {model}\n")
    if effort is not None:
        tmp_path.joinpath(".sensei.yml").write_text(
            f"schema: 1\nllm:\n  tools:\n    review:\n      stages:\n"
            f"        primary:\n          reasoning: {effort}\n"
        )
    return config


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
@pytest.mark.parametrize("native_route", ROUTES)
@pytest.mark.parametrize(
    ("configured_model", "configured_version"),
    [("example-review-a", "4.28.17"), ("team/example-review-b", "8.3.29")],
)
def test_standalone_native_provider_routes_dispatch_bound_process_once(
    tmp_path, monkeypatch, capsys, native_route, configured_model, configured_version
):
    monkeypatch.chdir(tmp_path)
    for key in tuple(os.environ):
        if key.startswith(("SENSEI_", "REVIEWSENSEI_")):
            monkeypatch.delenv(key)
    _, log, model, effort = _binding(
        tmp_path,
        monkeypatch,
        native_route,
        model_id=configured_model,
        configured_version=configured_version,
    )
    config = _active_config(tmp_path, native_route, model, effort)
    diff = tmp_path / "diff.patch"
    diff.write_text(PATCH)
    if native_route == "gemini-cli":
        for args in (
            ["config", "show", "--explain"],
            ["plan", "--diff", str(diff), "--json"],
            ["--diff", str(diff), "--format", "json"],
        ):
            assert cli.main([*args, "--config", str(config)]) == 2
            output = capsys.readouterr()
            assert (
                "Gemini CLI primary model attribution is unqualified"
                in output.err + output.out
            )
        assert not log.exists()
        assert not log.with_suffix(".probes").exists()
        return
    assert cli.main(["config", "show", "--explain", "--config", str(config)]) == 0
    assert "native CLI host binding: configured-not-probed" in capsys.readouterr().out
    assert not log.exists()
    assert not log.with_suffix(".probes").exists()
    assert (
        cli.main(["plan", "--config", str(config), "--diff", str(diff), "--json"]) == 0
    ), capsys.readouterr().err
    assert not log.exists()
    assert not log.with_suffix(".probes").exists()
    plan = json.loads(capsys.readouterr().out)
    assert plan["provider_configuration"]["host_binding"] == "configured-not-probed"
    result = tmp_path / "result.json"
    outcome = tmp_path / "outcome.json"
    assert (
        cli.main(
            [
                "--config",
                str(config),
                "--diff",
                str(diff),
                "--format",
                "json",
                "--output",
                str(result),
                "--outcome",
                str(outcome),
            ]
        )
        == 0
    ), capsys.readouterr().err
    assert json.loads(result.read_text())["comments"] == []
    receipt = json.loads(outcome.read_text())
    schema = files("review_sensei").joinpath("schemas/run-outcome.schema.json")
    Draft202012Validator(json.loads(schema.read_text())).validate(receipt)
    assert receipt["provider_calls"] == 1
    assert log.with_suffix(".probes").read_text() == "probe\n"
    assert log.read_text() == "launch\n"


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
@pytest.mark.parametrize("mode", ["legacy", "unified"])
def test_cli_reconfigures_one_native_stage_without_changing_its_sibling(
    tmp_path,
    monkeypatch,
    capsys,
    mode,
):
    monkeypatch.chdir(tmp_path)
    for key in tuple(os.environ):
        if key.startswith(("SENSEI_", "REVIEWSENSEI_")):
            monkeypatch.delenv(key)
    model_log = tmp_path / "models"
    _, launch_log, primary, effort = _binding(
        tmp_path,
        monkeypatch,
        "codex",
        model_id="synthetic-fixed",
        additional_models=("synthetic-first", "synthetic-next"),
        extra=f"Path({str(model_log)!r}).open('a').write(sys.argv[sys.argv.index('--model')+1]+'\\n')\n",
    )
    config = _active_config(tmp_path, "codex", primary, effort)
    with config.open("a") as stream:
        stream.write(f"advanced:\n  review_work:\n    mode: {mode}\n")
    stages = tmp_path / "stages"
    stages.mkdir()
    for number, stage in enumerate(("fixed", "variant")):
        (stages / f"{number}.json").write_text(
            json.dumps(
                {
                    "id": stage,
                    "name": stage,
                    "prompt_template": "{diff}",
                    "outputs": ["summary", "comments"],
                }
            )
        )
    diff = tmp_path / "diff.patch"
    diff.write_text(PATCH)
    receipt_data = []
    schema = files("review_sensei").joinpath("schemas/run-outcome.schema.json")
    validator = Draft202012Validator(json.loads(schema.read_text()))
    for i, model in enumerate(("synthetic-first", "synthetic-next")):
        monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_VARIANT_MODEL", model)
        monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_VARIANT_REASONING", effort)
        receipt = tmp_path / f"receipt-{i}.json"
        assert (
            cli.main(
                [
                    "--config",
                    str(config),
                    "--stages-dir",
                    str(stages),
                    "--diff",
                    str(diff),
                    "--outcome",
                    str(receipt),
                    "--format",
                    "json",
                ]
            )
            == 0
        ), capsys.readouterr().err
        value = json.loads(receipt.read_text())
        validator.validate(value)
        assert value["provider_calls"] == 2
        receipt_data.append((receipt, value))
    assert model_log.read_text().splitlines() == [
        "synthetic-fixed",
        "synthetic-first",
        "synthetic-fixed",
        "synthetic-next",
    ]
    assert launch_log.with_suffix(".probes").read_text().splitlines() == ["probe"] * 4
    for receipt, value in receipt_data:
        assert json.loads(receipt.read_text()) == value


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_native_plan_binding_uses_supplied_environment(tmp_path, monkeypatch):
    from review_sensei.diagnostics import _diagnostic_provider_configuration

    monkeypatch.chdir(tmp_path)
    _, log, model, effort = _binding(tmp_path, monkeypatch, "codex")
    config = _active_config(tmp_path, "codex", model, effort)
    binding = {
        key: value
        for key, value in os.environ.items()
        if key.startswith("REVIEWSENSEI_CODEX_CLI_")
    }

    def preview(environ):
        _, route = _diagnostic_provider_configuration(
            config=config,
            profile=None,
            provider=None,
            base_url=None,
            allow_custom_endpoint=False,
            model=None,
            api_key_env=None,
            provider_mode=None,
            environ=environ,
        )
        return route["host_binding"]

    assert preview({}) == "not-configured-or-unavailable"
    for key in binding:
        monkeypatch.delenv(key)
    assert preview(binding) == "configured-not-probed"
    assert not log.exists()
    assert not log.with_suffix(".probes").exists()


def test_native_checkpoint_identity_includes_installation_path(tmp_path):
    home = tmp_path / "native-account"
    binding = NativeCLIBinding(tmp_path / "first" / "launcher", "a" * 64, "1.2.3", home)
    relocated = replace(binding, executable=tmp_path / "second" / "launcher")
    first = binding.route_identity("codex", "medium")
    second = relocated.route_identity("codex", "medium")
    assert first != second
    assert str(tmp_path) not in first and str(tmp_path) not in second


@pytest.mark.parametrize("model", ["", "--help", "model\x00bad", "x" * 257])
def test_native_requires_model_identifier_before_dispatch(model):
    with pytest.raises(ProviderError, match="explicit model identifier"):
        native_cli.native_cli_effort("codex", model, "medium", {})


@pytest.mark.parametrize("attribution", ["match", "mismatch", "aggregate-only"])
def test_gemini_primary_attribution_keeps_aggregate_usage(attribution):
    from review_sensei.provider_usage import (
        admit_provider_usage,
        capture_provider_usage,
        new_usage_route,
        observe_usage_route,
    )

    model = "synthetic-primary"
    events = _terminal_events("gemini-cli", model)
    result = events[-1]
    result["stats"].update({"cached": 4, "models": {model: {}, "utility": {}}})
    if attribution == "aggregate-only":
        result.pop("model")
    elif attribution == "mismatch":
        result["model"] = "synthetic-other"
    with capture_provider_usage() as capture:
        route = new_usage_route(None, model)
        admit_provider_usage(route)
        with observe_usage_route(route):
            if attribution == "match":
                completion = native_cli._gemini_completion(events, model)
                assert completion.observed_model == model
                assert completion.usage.cached_prompt_tokens == 4
            else:
                with pytest.raises(
                    ProviderError, match="attest the primary|different model"
                ):
                    native_cli._gemini_completion(events, model)
                (observed,) = capture.snapshot()
                assert observed.observed_model is None
                assert observed.tokens.prompt_tokens == 22
                assert observed.tokens.cached_prompt_tokens == 4


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_unattested_native_model_is_not_relabelled_as_observed(tmp_path, monkeypatch):
    binding, log, model, effort = _binding(tmp_path, monkeypatch, "codex")
    provider = NativeCLIProvider(
        name="codex",
        model=model,
        reasoning_effort=effort,
        timeout_seconds=15,
        binding=binding,
    )
    result = provider.complete(
        ProviderRequest("Explain this synthetic diff", model=model)
    )
    assert result.model is None
    assert result.observed_model is None
    assert result.token_usage is not None and result.token_usage.prompt_tokens == 22
    assert log.read_text() == "launch\n"
    bound = ReviewProviderTransportAdapter(provider)
    outcome = bound.send(
        TransportRequest(
            request_id="synthetic-native",
            prompt="Synthetic review",
            requested_model=model,
        )
    )
    assert outcome.actual_model is None
    assert outcome.requested_model == model
    assert outcome.usage.cost_usd is None


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
@pytest.mark.parametrize(
    "failure", ["digest", "version", "tool", "truncated", "model", "large"]
)
def test_native_provider_holds_invalid_before_or_after_the_only_launch(
    tmp_path, monkeypatch, failure
):
    route = "codex"
    expected = ROUTES[route][0]
    events = _terminal_events(route, expected)
    if failure == "tool":
        events.insert(
            2, {"type": "item.completed", "item": {"type": "command_execution"}}
        )
    if failure == "truncated":
        events = events[:-1]
    if failure == "model":
        events[-1]["model"] = "not-the-requested-model"
    binding, log, model, effort = _binding(
        tmp_path,
        monkeypatch,
        route,
        events=events,
        version_banner="codex-cli 0.0.1" if failure == "version" else None,
        extra="print('x' * 1000000, flush=True)\n" if failure == "large" else None,
    )
    if failure == "digest":
        binding.executable.write_text("#!/bin/sh\nfalse\n")
    provider = NativeCLIProvider(
        name=route,
        model=model,
        reasoning_effort=effort,
        timeout_seconds=15,
        binding=binding,
    )
    with pytest.raises(ProviderError):
        provider.complete(ProviderRequest("Synthetic review", model=model))
    assert log.exists() is (failure not in {"digest", "version"})
    if log.exists():
        assert log.read_text() == "launch\n"


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_native_jsonl_keeps_unicode_line_separator_inside_review_text(
    tmp_path, monkeypatch
):
    text = json.dumps(
        {"summary": "Before\u2028after", "comments": []}, ensure_ascii=False
    )
    binding, _, model, effort = _binding(
        tmp_path,
        monkeypatch,
        "codex",
        events=_terminal_events("codex", ROUTES["codex"][0], text=text),
    )
    provider = NativeCLIProvider(
        name="codex",
        model=model,
        reasoning_effort=effort,
        timeout_seconds=15,
        binding=binding,
    )
    assert (
        provider.complete(ProviderRequest("Synthetic review", model=model)).text == text
    )


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
@pytest.mark.parametrize("limit", ["deadline", "size"])
def test_native_executable_admission_limits_do_not_launch_even_version_probe(
    tmp_path, monkeypatch, limit
):
    binding, log, model, effort = _binding(tmp_path, monkeypatch, "codex")
    if limit == "deadline":
        monotonic = iter([0.0, 20.0])
        monkeypatch.setattr(native_cli, "monotonic", lambda: next(monotonic))
        expected = "time allowance"
    else:
        monkeypatch.setattr(native_cli, "_MAX_EXECUTABLE_BYTES", 1)
        expected = "executable exceeded its size"
    provider = NativeCLIProvider(
        name="codex",
        model=model,
        reasoning_effort=effort,
        timeout_seconds=15,
        binding=binding,
    )
    with pytest.raises(ProviderError, match=expected):
        provider.complete(ProviderRequest("Synthetic review", model=model))
    assert not log.exists()
    assert not log.with_suffix(".probes").exists()


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_native_executable_stalled_open_respects_deadline(tmp_path, monkeypatch):
    from time import monotonic

    binding, log, model, effort = _binding(tmp_path, monkeypatch, "codex")
    stalled = tmp_path / "stalled-executable"
    os.mkfifo(stalled)
    binding = replace(binding, executable=stalled)
    provider = NativeCLIProvider(
        name="codex",
        model=model,
        reasoning_effort=effort,
        timeout_seconds=1,
        binding=binding,
    )
    started = []
    original_popen = subprocess.Popen

    def record_verifier(*args, **kwargs):
        process = original_popen(*args, **kwargs)
        started.append(process)
        return process

    monkeypatch.setattr(native_cli.subprocess, "Popen", record_verifier)
    before = monotonic()
    with pytest.raises(ProviderError, match="time allowance was exhausted"):
        provider.complete(ProviderRequest("Synthetic review", model=model))
    assert monotonic() - before < 4
    assert len(started) == 1
    reap_deadline = monotonic() + 2.0
    while started[0].returncode is None and monotonic() < reap_deadline:
        import time

        time.sleep(0.02)
    assert started[0].returncode is not None
    assert not log.exists()
    assert not log.with_suffix(".probes").exists()


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_native_executable_deferred_kill_keeps_a_background_reaper(
    tmp_path, monkeypatch
):
    from threading import Event
    from time import monotonic

    binding, _, _, _ = _binding(tmp_path, monkeypatch, "codex")
    released = Event()
    reaped = Event()

    class DeferredVerifier:
        returncode = None
        killed = False
        waits = 0

        def wait(self, timeout=None):
            self.waits += 1
            if self.waits == 1:
                raise subprocess.TimeoutExpired("digest verifier", timeout)
            released.wait()
            self.returncode = -signal.SIGKILL
            reaped.set()
            return self.returncode

        def kill(self):
            self.killed = True

    verifier = DeferredVerifier()
    monkeypatch.setattr(native_cli.subprocess, "Popen", lambda *a, **kw: verifier)
    try:
        started = monotonic()
        with pytest.raises(ProviderError, match="time allowance was exhausted"):
            binding.check_digest(monotonic() + 1)
        assert monotonic() - started < 2
        assert verifier.killed
        assert verifier.waits == 2
        assert not reaped.is_set()
    finally:
        released.set()
        assert reaped.wait(2), "digest verifier reaper did not finish"


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_oversized_native_answer_preserves_reported_usage(tmp_path, monkeypatch):
    from review_sensei.provider_usage import (
        admit_provider_usage,
        capture_provider_usage,
        new_usage_route,
        observe_usage_route,
    )

    model = ROUTES["codex"][0]
    events = _terminal_events("codex", model)
    events[-1]["model"] = model
    binding, log, _, effort = _binding(tmp_path, monkeypatch, "codex", events=events)
    provider = NativeCLIProvider(
        name="codex",
        model=model,
        reasoning_effort=effort,
        timeout_seconds=15,
        binding=binding,
    )
    with capture_provider_usage() as capture:
        route = new_usage_route(provider, model)
        admit_provider_usage(route)
        with observe_usage_route(route):
            with pytest.raises(
                ProviderError, match="answer exceeded its response limit"
            ):
                provider.complete(
                    ProviderRequest(
                        "Synthetic review",
                        model=model,
                        max_response_bytes=8,
                    )
                )
        (attempt,) = capture.snapshot()
    assert attempt.state == "response_received"
    assert attempt.observed_model == model
    assert attempt.tokens is not None
    assert attempt.tokens.prompt_tokens == 22
    assert attempt.tokens.completion_tokens == 7
    assert log.read_text() == "launch\n"


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_native_cli_child_without_pipes_is_stopped_after_valid_terminal_output(
    tmp_path, monkeypatch
):
    import fcntl
    from time import monotonic, sleep

    pidfile = tmp_path / "child-pid"
    child_lock = tmp_path / "child-lock"
    child_ready = tmp_path / "child-ready"
    child_script = (
        "import fcntl, time; from pathlib import Path; "
        f"lock = open({str(child_lock)!r}, 'a'); "
        "fcntl.flock(lock, fcntl.LOCK_EX); "
        f"Path({str(child_ready)!r}).touch(); time.sleep(30)"
    )
    binding, log, model, effort = _binding(
        tmp_path,
        monkeypatch,
        "codex",
        extra=(
            "import subprocess, time\n"
            f"child = subprocess.Popen([sys.executable, '-c', {child_script!r}], "
            "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            f"Path({str(pidfile)!r}).write_text(str(child.pid))\n"
            "ready_deadline = time.monotonic() + 3\n"
            f"while not Path({str(child_ready)!r}).exists():\n"
            "    assert time.monotonic() < ready_deadline\n"
            "    time.sleep(0.01)\n"
        ),
    )
    provider = NativeCLIProvider(
        name="codex",
        model=model,
        reasoning_effort=effort,
        timeout_seconds=15,
        binding=binding,
    )
    released = False
    try:
        with pytest.raises(ProviderError, match="child processes stopped"):
            provider.complete(ProviderRequest("Synthetic review", model=model))
        assert log.read_text() == "launch\n"
        assert child_ready.is_file()
        with child_lock.open("r+") as stream:
            deadline = monotonic() + 2
            while True:
                try:
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    assert monotonic() < deadline, "native CLI leaked a running child"
                    sleep(0.01)
                else:
                    released = True
                    break
    finally:
        if not released and pidfile.is_file():
            try:
                os.kill(int(pidfile.read_text()), signal.SIGKILL)
            except ProcessLookupError:
                pass


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_native_deadline_terminates_a_stalled_model_process(tmp_path, monkeypatch):
    from time import monotonic

    pid_file = tmp_path / "stalled-pid"
    binding, log, model, effort = _binding(
        tmp_path,
        monkeypatch,
        "codex",
        extra=f"import time\nPath({str(pid_file)!r}).write_text(str(os.getpid()))\ntime.sleep(30)\n",
    )
    provider = NativeCLIProvider(
        name="codex",
        model=model,
        reasoning_effort=effort,
        timeout_seconds=2,
        binding=binding,
    )
    started = monotonic()
    with pytest.raises(ProviderError, match="time allowance was exhausted"):
        provider.complete(ProviderRequest("Synthetic review", model=model))
    assert monotonic() - started < 10
    assert log.with_suffix(".probes").read_text() == "probe\n"
    assert log.read_text() == "launch\n"
    stalled_pid = int(pid_file.read_text())
    reap_deadline = monotonic() + 2.0
    while monotonic() < reap_deadline:
        try:
            os.kill(stalled_pid, 0)
        except ProcessLookupError:
            break
        import time

        time.sleep(0.02)
    with pytest.raises(ProcessLookupError):
        os.kill(stalled_pid, 0)


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_malformed_native_review_never_retries_or_replaces_transport(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.chdir(tmp_path)
    for key in tuple(os.environ):
        if key.startswith(("SENSEI_", "REVIEWSENSEI_")):
            monkeypatch.delenv(key)
    route = "codex"
    _, log, model, effort = _binding(
        tmp_path,
        monkeypatch,
        route,
        events=_terminal_events(route, ROUTES[route][0], text="not review JSON"),
    )
    config = _active_config(tmp_path, route, model, effort)
    diff = tmp_path / "diff.patch"
    diff.write_text(PATCH)
    assert (
        cli.main(["--config", str(config), "--diff", str(diff), "--format", "json"])
        == 2
    )
    assert log.read_text() == "launch\n"
    assert "invalid_provider_output" in capsys.readouterr().err


@pytest.mark.parametrize("route", ROUTES)
def test_hosted_and_generic_endpoints_never_activate_native_cli(
    tmp_path, monkeypatch, route
):
    monkeypatch.chdir(tmp_path)
    model, effort, _, _ = ROUTES[route]
    configuration = load_configuration(
        _active_config(tmp_path, route, model, effort), include_shared_routing=True
    )
    message = (
        "attribution is unqualified" if route == "gemini-cli" else "standalone only"
    )
    with pytest.raises(ReviewInputError, match=message):
        resolve_hosted_execution(configuration, environ={})


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_native_blocker_and_two_cold_replays_keep_one_process_launch(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    for key in tuple(os.environ):
        if key.startswith(("SENSEI_", "REVIEWSENSEI_")):
            monkeypatch.delenv(key)
    route = "codex"
    raw_result = json.dumps(
        {
            "summary": "Synthetic counterexample.",
            "comments": [
                {
                    "path": "app.py",
                    "line": 1,
                    "body": "The synthetic counter changed from 1 to 2.",
                    "severity": "high",
                    "category": "correctness",
                }
            ],
        }
    )
    _, log, model, effort = _binding(
        tmp_path,
        monkeypatch,
        route,
        events=_terminal_events(route, ROUTES[route][0], text=raw_result),
    )
    config = _active_config(tmp_path, route, model, effort)
    diff = tmp_path / "diff.patch"
    diff.write_text(PATCH)
    common = [
        "--config",
        str(config),
        "--diff",
        str(diff),
        "--format",
        "json",
        "--local-session",
        "--sensei-dir",
        str(tmp_path / "checkpoint-workspace"),
    ]
    for index, expected in enumerate((1, 2, 2)):
        outcome = tmp_path / f"outcome-{index}.json"
        run = subprocess.run(
            [sys.executable, "-m", "review_sensei", *common, "--outcome", str(outcome)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
            timeout=30,
        )
        assert run.returncode == expected, run.stderr
        result = json.loads(outcome.read_text())
        assert result["provider_calls"] == (1 if index == 0 else 0)
    assert log.read_text() == "launch\n"


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_native_cli_refuses_to_resume_unfinished_transaction(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for key in tuple(os.environ):
        if key.startswith(("SENSEI_", "REVIEWSENSEI_")):
            monkeypatch.delenv(key)
    route = "codex"
    raw_result = json.dumps(
        {
            "summary": "Synthetic counterexample.",
            "comments": [
                {
                    "path": "app.py",
                    "line": 1,
                    "body": "The synthetic counter changed from 1 to 2.",
                    "severity": "high",
                    "category": "correctness",
                }
            ],
        }
    )
    _, log, model, effort = _binding(
        tmp_path,
        monkeypatch,
        route,
        events=_terminal_events(route, ROUTES[route][0], text=raw_result),
    )
    config = _active_config(tmp_path, route, model, effort)
    diff = tmp_path / "diff.patch"
    diff.write_text(PATCH)
    sensei_dir = tmp_path / "checkpoint-workspace"
    common = [
        "--config",
        str(config),
        "--diff",
        str(diff),
        "--format",
        "json",
        "--local-session",
        "--sensei-dir",
        str(sensei_dir),
    ]
    first = subprocess.run(
        [
            sys.executable,
            "-m",
            "review_sensei",
            *common,
            "--outcome",
            str(tmp_path / "o1.json"),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        timeout=30,
    )
    assert first.returncode == 1, first.stderr
    assert log.read_text() == "launch\n"

    from review_sensei.session.record import SessionRecord, _digest_payload

    mutated = 0
    for path in sensei_dir.rglob("*.json"):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if (
            isinstance(payload, dict)
            and "record_sha256" in payload
            and isinstance(payload.get("transaction"), dict)
        ):
            record = SessionRecord.from_dict(payload)
            assert record.transaction is not None
            raw_payload = record._payload()
            tx_dict = dict(record.transaction.to_dict())
            tx_dict["phase"] = "publication_failed"
            raw_payload["transaction"] = tx_dict
            raw_payload["failed_attempts"] = 1
            raw_payload["failed_attempts_head_sha"] = record.transaction.head_sha
            raw_payload["record_sha256"] = _digest_payload(raw_payload)
            SessionRecord.from_dict(raw_payload)
            path.write_text(json.dumps(raw_payload), encoding="utf-8")
            mutated += 1
    assert mutated == 1

    resumed = subprocess.run(
        [
            sys.executable,
            "-m",
            "review_sensei",
            *common,
            "--outcome",
            str(tmp_path / "o2.json"),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        timeout=30,
    )
    assert resumed.returncode != 0
    assert (
        "unfinished native CLI review transactions cannot be resumed" in resumed.stderr
    )
    assert log.read_text() == "launch\n"


def test_native_checkpoint_identity_is_zero_io_and_stable_across_auth_refresh(
    tmp_path, monkeypatch
):
    from pathlib import Path

    home = tmp_path / "native-account"
    home.mkdir()
    auth = home / "auth.json"
    auth.write_text('{"account":"first"}', encoding="utf-8")
    monkeypatch.delenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH", raising=False)
    monkeypatch.delenv("GEMINI_CLI_SYSTEM_DEFAULTS_PATH", raising=False)
    binding = NativeCLIBinding(tmp_path / "launcher", "a" * 64, "1.2.3", home)
    monkeypatch.setattr(
        Path,
        "read_bytes",
        lambda _self: (_ for _ in ()).throw(AssertionError("unexpected file read")),
    )
    first = binding.route_identity("codex", "medium")
    auth.write_text('{"account":"second"}', encoding="utf-8")
    second = binding.route_identity("codex", "medium")
    assert first == second
    assert str(tmp_path) not in first
    monkeypatch.setenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH", "/etc/gemini/policy-a.json")
    third = binding.route_identity("gemini-cli", "medium")
    monkeypatch.setenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH", "/etc/gemini/policy-b.json")
    fourth = binding.route_identity("gemini-cli", "medium")
    assert third != fourth
    assert "policy-a" not in third and "policy-b" not in fourth


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_native_cli_isolates_temp_workspace_outside_repo_when_tmpdir_is_in_repo(
    tmp_path, monkeypatch
):
    import tempfile

    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    in_repo_tmp = repo / "tmp"
    in_repo_tmp.mkdir()
    monkeypatch.chdir(repo)
    monkeypatch.setenv("TMPDIR", str(in_repo_tmp))
    monkeypatch.setattr(tempfile, "tempdir", None)
    temp_root, cwd_resolved, repo_root = native_cli._isolated_temp_root()
    assert repo_root == repo.resolve()
    assert cwd_resolved == repo.resolve()
    assert temp_root != repo_root and repo_root not in temp_root.parents
    captured_cwds = []

    def _fake_exec(args, **kwargs):
        captured_cwds.append(kwargs["directory"].resolve())
        if "--version" in args:
            return b"codex-cli 1.2.3\n"
        return b""

    monkeypatch.setattr(native_cli, "_execute", _fake_exec)
    home = tmp_path / "native-home"
    home.mkdir()
    exe = tmp_path / "codex"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)
    binding = NativeCLIBinding(exe, "a" * 64, "1.2.3", home)
    monkeypatch.setattr(NativeCLIBinding, "check_digest", lambda _self, _deadline: None)
    provider = NativeCLIProvider(
        name="codex",
        model="gpt-5",
        reasoning_effort="medium",
        timeout_seconds=10.0,
        binding=binding,
    )
    from review_sensei.models import ProviderRequest

    with pytest.raises(ProviderError):
        provider.complete(ProviderRequest(prompt="test", model="gpt-5"))
    assert captured_cwds
    for child_cwd in captured_cwds:
        assert child_cwd != repo_root and repo_root not in child_cwd.parents


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_native_bounded_reap_returns_immediately_when_deadline_exhausted():
    from threading import Event
    from time import monotonic

    released = Event()
    reaped = Event()

    class _Stuck:
        returncode = None

        def wait(self, timeout=None):
            if timeout is not None:
                raise AssertionError("wait must not be called after deadline")
            released.wait()
            self.returncode = -signal.SIGKILL
            reaped.set()
            return self.returncode

    fake = _Stuck()
    try:
        started = monotonic()
        result = native_cli._bounded_reap(fake, deadline=monotonic() - 1.0)
        elapsed = monotonic() - started
        assert result is None
        assert elapsed < 0.05
        assert not reaped.is_set()
    finally:
        released.set()
        assert reaped.wait(2), "native CLI reaper thread did not finish"


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_native_execute_bounded_reap_does_not_block_on_stuck_wait(
    tmp_path, monkeypatch
):
    from threading import Event
    from time import monotonic

    released = Event()
    reaped = Event()
    signals = []
    read_fd, write_fd = os.pipe()
    os.close(write_fd)

    class _FakePipe:
        def __init__(self, fd):
            self._fd = fd

        def fileno(self):
            return self._fd

        def close(self):
            try:
                os.close(self._fd)
            except OSError:
                pass

    class _StuckProcess:
        args = ("fake",)
        pid = 999999
        returncode = None

        def __init__(self):
            self.stdin = _FakePipe(os.dup(read_fd))
            self.stdout = _FakePipe(read_fd)

        def wait(self, timeout=None):
            if timeout is not None:
                raise subprocess.TimeoutExpired("fake", timeout)
            released.wait()
            self.returncode = -signal.SIGKILL
            reaped.set()
            return self.returncode

    fake = _StuckProcess()
    monkeypatch.setattr(native_cli.subprocess, "Popen", lambda *a, **kw: fake)
    monkeypatch.setattr(
        native_cli,
        "_wait_leader_unreaped",
        lambda _proc, _deadline: (_ for _ in ()).throw(
            subprocess.TimeoutExpired("fake", 0)
        ),
    )
    monkeypatch.setattr(
        native_cli.os, "killpg", lambda pid, sig: signals.append((pid, sig))
    )
    try:
        started = monotonic()
        with pytest.raises(ProviderError, match="time allowance was exhausted"):
            native_cli._execute(
                ("fake",),
                body=b"",
                deadline=monotonic() + 0.05,
                maximum=1024,
                directory=tmp_path,
                environment={"PATH": os.defpath},
            )
        assert monotonic() - started < 2
        assert signals == [(999999, signal.SIGKILL)]
        assert not reaped.is_set()
    finally:
        released.set()
        assert reaped.wait(2), "native CLI reaper thread did not finish"


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_native_cli_rejects_temp_root_nested_inside_separate_git_checkout(
    tmp_path, monkeypatch
):
    import tempfile

    current_repo = tmp_path / "reviewed-repo"
    (current_repo / ".git").mkdir(parents=True)
    other_repo = tmp_path / "other-repo"
    (other_repo / ".git").mkdir(parents=True)
    nested_tmp = other_repo / "deep" / "tmp"
    nested_tmp.mkdir(parents=True)
    monkeypatch.chdir(current_repo)
    monkeypatch.setenv("TMPDIR", str(nested_tmp))
    monkeypatch.setattr(tempfile, "tempdir", None)
    temp_root, cwd_resolved, repo_root = native_cli._isolated_temp_root()
    assert repo_root == current_repo.resolve()
    assert cwd_resolved == current_repo.resolve()
    assert not native_cli._inside_git_checkout(temp_root)
    assert temp_root != nested_tmp.resolve()


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_native_has_live_group_children_fails_closed_on_nonzero_ps(monkeypatch):
    from pathlib import Path
    from time import monotonic

    orig_is_dir = Path.is_dir
    monkeypatch.setattr(
        Path,
        "is_dir",
        lambda self: False if str(self) == "/proc" else orig_is_dir(self),
    )
    monkeypatch.setattr(
        native_cli.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(
            args=a[0] if a else (), returncode=1, stdout=""
        ),
    )
    assert native_cli._has_live_group_children(12345, monotonic() + 5.0) is True
