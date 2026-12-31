"""Deadline checks at the final send of an adapted transport."""

import io
import json
import os
from time import monotonic

import pytest

from review_sensei import request_packing
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import capture_provider_usage
from review_sensei.providers import native_cli, ollama
from review_sensei.providers import transport as http_transport
from review_sensei.request_packing import RequestHeld, dispatch_primary
from tests.core.test_native_cli_provider import _binding
from tests.core.test_sensei_core_4 import (
    TEXT,
    _native_journal,
    _native_ollama,
    _prepare,
)

pytestmark = pytest.mark.skipif(
    os.name != "posix", reason="native dispatch journals require POSIX"
)


@pytest.mark.parametrize(
    (
        "budget_seconds",
        "transport_seconds",
        "authorization_seconds",
        "expected_timeout",
    ),
    [(10, 3, 4, None), (3, 10, 4, None), (10, 3, 1, 2), (3, 10, 1, 2)],
)
def test_adapted_http_uses_only_time_left_after_send_authorization(
    tmp_path,
    monkeypatch,
    budget_seconds,
    transport_seconds,
    authorization_seconds,
    expected_timeout,
):
    now = 100.0
    outbound_verified = False
    send_checks = 0
    timeouts = []

    def clock():
        return now

    verify = ollama.verify_http_outbound

    def observe_verification(*args, **kwargs):
        nonlocal outbound_verified
        timeout = verify(*args, **kwargs)
        outbound_verified = True
        return timeout

    def current(_grant):
        nonlocal send_checks, now
        if outbound_verified:
            send_checks += 1
            now += authorization_seconds
        return True

    def opener(request, *, timeout, context=None):
        timeouts.append(timeout)
        return io.BytesIO(json.dumps({"response": TEXT}).encode())

    monkeypatch.setattr(request_packing, "monotonic", clock)
    monkeypatch.setattr(http_transport, "monotonic", clock)
    monkeypatch.setattr(ollama, "verify_http_outbound", observe_verification)
    tracker = ResourceBudgetTracker(
        ResourceBudget.create(timeout_ms=budget_seconds * 1000), monotonic=clock
    )
    provider = _native_ollama(monkeypatch, opener, timeout_seconds=transport_seconds)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal, current=current)
    with capture_provider_usage() as usage:
        if expected_timeout is None:
            with pytest.raises(RequestHeld, match="deadline_exceeded"):
                dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)
            assert timeouts == []
            (observation,) = usage.snapshot()
            assert observation.state == "not_dispatched"
            assert observation.dispatched_at_ms is None
            assert journal.observe(adapted.grant)[0] == "not_sent"
        else:
            response = dispatch_primary(
                provider, request, tracker, plan=plan, adapted=adapted
            )
            assert response.text == TEXT
            assert timeouts == [expected_timeout]
            assert journal.observe(adapted.grant)[0] == "response_received"
    assert send_checks == 1
    assert tracker.response_bytes_reserved == 0


@pytest.mark.parametrize("version_probe", ["synthetic", "subprocess"])
def test_adapted_native_cli_does_not_launch_after_send_authorization_expires(
    tmp_path, monkeypatch, version_probe
):
    binding, launches, model, effort = _binding(tmp_path, monkeypatch, "codex")
    probes = launches.with_suffix(".probes")
    provider = native_cli.NativeCLIProvider(
        name="codex",
        model=model,
        reasoning_effort=effort,
        binding=binding,
        timeout_seconds=25,
    )
    elapsed = 0.0

    def clock():
        return monotonic() + elapsed

    def current(_grant):
        nonlocal elapsed
        if probes.exists():
            elapsed = 60.0
        return True

    original_popen = native_cli.subprocess.Popen
    original_execute = native_cli._execute

    def execute(args, **kwargs):
        if version_probe == "synthetic" and args[1:] == ("--version",):
            probes.write_text("probe\n")
            return f"codex-cli {binding.version}\n".encode()
        return original_execute(args, **kwargs)

    def watch_model_launch(args, **kwargs):
        if args[0] == str(binding.executable) and args[1:] != ("--version",):
            pytest.fail("model process launched after the authorization deadline")
        return original_popen(args, **kwargs)

    monkeypatch.setattr(native_cli, "monotonic", clock)
    monkeypatch.setattr(native_cli, "_execute", execute)
    monkeypatch.setattr(native_cli.subprocess, "Popen", watch_model_launch)
    tracker = ResourceBudgetTracker(ResourceBudget.create(), monotonic=clock)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal, current=current)
    with (
        capture_provider_usage() as usage,
        pytest.raises(RequestHeld, match="deadline_exceeded"),
    ):
        dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    assert elapsed == 60.0
    assert probes.read_text().splitlines() == ["probe"]
    assert not launches.exists()
    (observation,) = usage.snapshot()
    assert observation.state == "not_dispatched"
    assert observation.dispatched_at_ms is None
    assert journal.observe(adapted.grant)[0] == "not_sent"
    assert tracker.response_bytes_reserved == 0
