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
@pytest.mark.parametrize(
    "budget_seconds,authorization_seconds,expected_timeout",
    [(120, 60, None), (120, 6, 19), (10, 10, None), (10, 6, 4)],
)
def test_adapted_native_cli_uses_only_time_left_after_send_authorization(
    tmp_path,
    monkeypatch,
    version_probe,
    budget_seconds,
    authorization_seconds,
    expected_timeout,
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
    # Keep the fake clock in the digest subprocess's monotonic time domain.
    now = float(int(monotonic()))
    send_checks = 0
    model_launched = False
    model_timeouts = set()
    started_processes = []

    def clock():
        return now

    def current(_grant):
        nonlocal now, send_checks
        if probes.exists():
            send_checks += 1
            now += authorization_seconds
        return True

    original_popen = native_cli.subprocess.Popen
    original_execute = native_cli._execute

    def execute(args, **kwargs):
        if version_probe == "synthetic" and args[1:] == ("--version",):
            probes.write_text("probe\n")
            return f"codex-cli {binding.version}\n".encode()
        return original_execute(args, **kwargs)

    def watch_model_launch(args, **kwargs):
        nonlocal model_launched
        if args[0] == str(binding.executable) and args[1:] != ("--version",):
            if expected_timeout is None:
                pytest.fail("model process launched after the authorization deadline")
            model_launched = True
        process = original_popen(args, **kwargs)
        started_processes.append(process)
        return process

    def wait_for_fixture(process, deadline):
        # The fixture never spawns descendants, so it can be reaped directly.
        return process.wait(timeout=deadline - clock()), False

    class ObservedSelector(native_cli.selectors.DefaultSelector):
        def select(self, timeout=None):
            if model_launched:
                model_timeouts.add(timeout)
            return super().select(timeout)

    monkeypatch.setattr(native_cli, "monotonic", clock)
    monkeypatch.setattr(native_cli, "_execute", execute)
    monkeypatch.setattr(native_cli, "_wait_leader_unreaped", wait_for_fixture)
    monkeypatch.setattr(native_cli.subprocess, "Popen", watch_model_launch)
    monkeypatch.setattr(native_cli.selectors, "DefaultSelector", ObservedSelector)
    tracker = ResourceBudgetTracker(
        ResourceBudget.create(timeout_ms=budget_seconds * 1000), monotonic=clock
    )
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal, current=current)
    with capture_provider_usage() as usage:
        if expected_timeout is None:
            with pytest.raises(RequestHeld, match="deadline_exceeded"):
                dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)
        else:
            response = dispatch_primary(
                provider, request, tracker, plan=plan, adapted=adapted
            )
            assert response.text == TEXT

    assert send_checks == 1
    assert probes.read_text().splitlines() == ["probe"]
    assert all(process.returncode is not None for process in started_processes)
    (observation,) = usage.snapshot()
    if expected_timeout is None:
        assert model_timeouts == set()
        assert not launches.exists()
        assert observation.state == "not_dispatched"
        assert observation.dispatched_at_ms is None
        assert journal.observe(adapted.grant)[0] == "not_sent"
    else:
        assert model_timeouts == {expected_timeout}
        assert launches.read_text().splitlines() == ["launch"]
        assert observation.state == "response_received"
        assert journal.observe(adapted.grant)[0] == "response_received"
    assert tracker.response_bytes_reserved == 0
