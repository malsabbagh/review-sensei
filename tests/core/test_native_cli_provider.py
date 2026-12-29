"""Offline POSIX native CLI processes through the installed adapter and CLI."""

import json
import os
import subprocess
import sys
from hashlib import sha256

import pytest

from review_sensei import cli
from review_sensei.configuration import load_configuration
from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.hosted import resolve_hosted_execution
from review_sensei.inference_transport_eval import (
    ReviewProviderTransportAdapter,
    TransportRequest,
)
from review_sensei.models import ProviderRequest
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


def _binding(
    tmp_path, monkeypatch, route, *, events=None, version_banner=None, extra=None
):
    model, effort, version, banner = ROUTES[route]
    log = tmp_path / "launches"
    home = tmp_path / "native-account"
    home.mkdir()
    executable = tmp_path / "review-cli-fixture"
    executable.write_text(
        f"#!{sys.executable}\n"
        "import json,os,sys\n"
        "from pathlib import Path\n"
        f"if '--version' in sys.argv:\n    print({(version_banner or banner)!r})\n    sys.exit(0)\n"
        f"Path({str(log)!r}).open('a').write('launch\\n')\n"
        "request=sys.stdin.read()\n"
        "assert request.strip()\n"
        "assert 'OPENAI_API_KEY' not in os.environ and 'OLLAMA_API_KEY' not in os.environ\n"
        f"assert '--model' in sys.argv and {model!r} in sys.argv\n"
        + (extra or "")
        + f"for event in {(events if events is not None else _terminal_events(route, model))!r}:\n"
        "    print(json.dumps(event))\n"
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
def test_standalone_native_provider_routes_dispatch_bound_process_once(
    tmp_path, monkeypatch, capsys, native_route
):
    monkeypatch.chdir(tmp_path)
    for key in tuple(os.environ):
        if key.startswith(("SENSEI_", "REVIEWSENSEI_")):
            monkeypatch.delenv(key)
    _, log, model, effort = _binding(tmp_path, monkeypatch, native_route)
    config = _active_config(tmp_path, native_route, model, effort)
    diff = tmp_path / "diff.patch"
    diff.write_text(PATCH)
    assert cli.main(["config", "show", "--explain", "--config", str(config)]) == 0
    assert "native CLI host binding: configured-not-probed" in capsys.readouterr().out
    assert not log.exists()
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
    assert json.loads(outcome.read_text())["provider_calls"] == 1
    assert log.read_text() == "launch\n"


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
    with pytest.raises(ReviewInputError, match="standalone only"):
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
