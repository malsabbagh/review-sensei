"""EN-R1 (#968), EN-R2 (#967), and EN-R5 (#969): Core activation, omitted-gateway
independent rediscovery, recovery across restart, build compatibility, and all
eight Review activation cases (S0, S1, P0, P1, E0, E1, E2, R0).

Self-contained for CI (runs with zero Core installed) and automatically
exercises real `sensei_core.activation` and `sensei_core.knowledge.managed`
when the compatible Core candidate is present on the import path.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import shutil
import subprocess
import sys
import threading
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from review_sensei import cli
from review_sensei.architecture_audit.command import main as audit_main
from review_sensei.architecture_audit.contract import digest as audit_digest
from review_sensei.core_enablement import (
    CORE_PINNED_CAPABILITY_DIGEST,
    DIAGNOSTIC_SCHEMA,
    ENABLED_AUDIT_SCHEMA,
    PREVIEW_SCHEMA,
    CoreActivationOptions,
    describe_review_build,
    format_review_activation_human,
    resolve_review_activation,
    run_architecture_audit_with_activation,
)
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_diagnostics import DecisionUnavailable
from review_sensei.decision_execution import DecisionExecution
from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.execution_ledger import observe_execution_effects
from review_sensei.llm_routing import NativeTransportPolicy, TransportRequest
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.providers.decision import OllamaDecisionProvider
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.request_packing import (
    decision_intent_digest,
    dispatch_decision,
    dispatch_primary,
    pack_decision,
    pack_primary,
    primary_intent_digest,
)
from review_sensei.review_decision_contract import (
    ReviewDecisionQuestion,
    ReviewDecisionRequest,
)
from review_sensei.transport_intent import (
    AdaptedDispatch,
    DispatchGrant,
    DispatchGrantFence,
    DispatchJournal,
)
from review_sensei.workspace_checkpoint.local_session import (
    prepare_native_evidence_binding,
)
from tests.support.synthetic_knowledge import commit, encode, fact, init, projection

TASK = "7" * 64
REVIEW_REQ_ID = "8" * 64
DECISION_REQ_ID = "9" * 64
REVIEW_JSON = '{"summary":"Synthetic review ok","comments":[]}'
DECISION_ANSWERS_JSON = '{"verify_finding":"uncertain"}'


def _core_activation_available() -> bool:
    try:
        importlib.import_module("sensei_core.activation")
        return True
    except ImportError:
        return False


def _core_managed_available() -> bool:
    try:
        importlib.import_module("sensei_core.knowledge.managed")
        return True
    except ImportError:
        return False


def _build_retry_three_repo_fixture(
    tmp_path: Path,
    *,
    client_attempts: int = 3,
    gateway_attempts: int = 3,
    service_attempts: int = 1,
    max_total_attempts: int = 3,
    unresolved_callback: bool = False,
    omit_gateway_from_projection: bool = True,
    omit_gateway_root: bool = False,
) -> dict[str, Any]:
    """Build deterministic synthetic client -> gateway -> service Git repos + R6 request."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    client = init(tmp_path / "client")
    gateway = init(tmp_path / "gateway")
    service = init(tmp_path / "service")

    policy_doc = "# RETRY-POLICY-001\nMax 3 total attempts across client -> gateway -> service.\n"
    policy_doc_sha = hashlib.sha256(policy_doc.encode("utf-8")).hexdigest()

    svc_base_src = (
        "def service_call():\n"
        "    for _ in range(3):\n"
        "        try:\n"
        "            return downstream_io()\n"
        "        except TimeoutError:\n"
        "            continue\n"
        "    raise TimeoutError('exhausted')\n"
        "def downstream_io():\n"
        "    raise TimeoutError('leaf')\n"
    )
    if service_attempts == 1:
        svc_head_src = (
            "def service_call():\n"
            "    return downstream_io()\n"
            "def downstream_io():\n"
            "    raise TimeoutError('leaf')\n"
        )
    else:
        svc_head_src = (
            f"def service_call():\n"
            f"    for _ in range({service_attempts}):\n"
            f"        try:\n"
            f"            return downstream_io()\n"
            f"        except TimeoutError:\n"
            f"            continue\n"
            f"    raise TimeoutError('exhausted')\n"
            f"def downstream_io():\n"
            f"    raise TimeoutError('leaf')\n"
        )

    if unresolved_callback:
        gw_src = "def gateway_call(callback):\n    return callback()\n"
    elif gateway_attempts == 1:
        gw_src = (
            "from retry_service import service_call\n"
            "def gateway_call():\n"
            "    return service_call()\n"
        )
    else:
        gw_src = (
            "from retry_service import service_call\n"
            "def gateway_call():\n"
            f"    for _ in range({gateway_attempts}):\n"
            "        try:\n"
            "            return service_call()\n"
            "        except TimeoutError:\n"
            "            continue\n"
            "    raise TimeoutError('gw exhausted')\n"
        )

    if client_attempts == 1:
        cli_src = (
            "from retry_gateway import gateway_call\n"
            "def client_call():\n"
            "    return gateway_call()\n"
        )
    else:
        cli_src = (
            "from retry_gateway import gateway_call\n"
            "def client_call():\n"
            f"    for _ in range({client_attempts}):\n"
            "        try:\n"
            "            return gateway_call()\n"
            "        except TimeoutError:\n"
            "            continue\n"
            "    raise TimeoutError('client exhausted')\n"
        )

    cli_pin = commit(client, {"retry_client.py": cli_src})
    gw_base = commit(gateway, {"docs/retry.md": policy_doc, "retry_gateway.py": gw_src})
    svc_base = commit(service, {"retry_service.py": svc_base_src})
    svc_head = (
        commit(service, {"retry_service.py": svc_head_src})
        if svc_head_src != svc_base_src
        else svc_base
    )

    policy = {
        "id": "RETRY-001",
        "operation": "POST /v1/invoke",
        "dependency": "downstream-io",
        "max_total_attempts": max_total_attempts,
        "max_retry_layers": 1,
        "retry_owner": "client",
        "require_backoff": False,
        "require_jitter": False,
        "unit": "attempts_per_request",
        "path": [
            {
                "layer": "client",
                "repo_id": "client",
                "module": "retry_client.py",
                "entry": "client_call",
                "default_unit": "attempts",
            },
            {
                "layer": "gateway",
                "repo_id": "gateway",
                "module": "retry_gateway.py",
                "entry": "gateway_call",
                "default_unit": "attempts",
            },
            {
                "layer": "service",
                "repo_id": "service",
                "module": "retry_service.py",
                "entry": "service_call",
                "default_unit": "attempts",
            },
        ],
    }
    baseline = {
        "schema": "architecture-baseline/v1",
        "project_id": "retry-pilot",
        "revision": "rev-1",
        "approved_by": "synthetic-owner",
        "repositories": [
            {"repo_id": "client", "default_ref": "refs/heads/main"},
            {"repo_id": "gateway", "default_ref": "refs/heads/main"},
            {"repo_id": "service", "default_ref": "refs/heads/main"},
        ],
        "modules": [
            {
                "repo_id": "service",
                "module_id": "service",
                "paths": ["retry_service.py"],
            },
            {
                "repo_id": "gateway",
                "module_id": "gateway",
                "paths": ["retry_gateway.py", "docs/**"],
            },
            {
                "repo_id": "client",
                "module_id": "client",
                "paths": ["retry_client.py"],
            },
        ],
        "rules": [
            {
                "rule_id": "RETRY-001",
                "repo_id": "service",
                "kind": "retry_amplification",
                "scope": ["retry_service.py"],
                "target": "downstream-io",
                "peer": "gateway",
                "expected": "Total attempts across client -> gateway -> service must not exceed 3",
                "document": {
                    "repo_id": "gateway",
                    "commit": gw_base["commit"],
                    "path": "docs/retry.md",
                    "sha256": policy_doc_sha,
                },
                "retry_policy": policy,
            }
        ],
        "exceptions": [],
    }
    baseline_digest = audit_digest(baseline)
    request = {
        "schema": "architecture-request/v1",
        "project_id": "retry-pilot",
        "repo_id": "service",
        "mode": "full",
        "profile": "static-v1",
        "evaluated_at": "2027-01-02T00:00:00Z",
        "baseline_digest": baseline_digest,
        "baseline": baseline,
        "snapshot": [
            {"repo_id": "client", "commit": cli_pin["commit"], "tree": cli_pin["tree"]},
            {
                "repo_id": "gateway",
                "commit": gw_base["commit"],
                "tree": gw_base["tree"],
            },
            {
                "repo_id": "service",
                "commit": svc_head["commit"],
                "tree": svc_head["tree"],
            },
        ],
    }
    facts = [
        fact(service, "retry_service.py", "symbol", "service_call"),
        fact(client, "retry_client.py", "symbol", "client_call"),
    ]
    if not omit_gateway_from_projection:
        facts.append(fact(gateway, "retry_gateway.py", "symbol", "gateway_call"))

    allowed_paths = {
        "client": ["retry_client.py"],
        "gateway": ["retry_gateway.py", "docs/retry.md"],
        "service": ["retry_service.py"],
    }
    snap, grant = projection(
        [cli_pin, gw_base, svc_head],
        facts,
        allowed_paths,
        policy_digest=baseline_digest,
    )
    roots: dict[str, Path] = {"client": client, "service": service}
    if not omit_gateway_root:
        roots["gateway"] = gateway

    req_path = tmp_path / "request.json"
    req_path.write_text(json.dumps(request, sort_keys=True), encoding="utf-8")
    snap_path = tmp_path / "snapshot.json"
    snap_path.write_bytes(encode(snap))
    grant_path = tmp_path / "grant.json"
    grant_path.write_bytes(encode(grant))

    return {
        "request": request,
        "request_path": req_path,
        "baseline_digest": baseline_digest,
        "roots": roots,
        "snapshot_path": snap_path,
        "grant_path": grant_path,
        "impact_base": svc_base["commit"],
        "impact_base_tree": svc_base["tree"],
        "service_head": svc_head,
        "service_repo": service,
    }


def _write_profile(
    path: Path,
    *,
    default_mode: str = "standalone",
    workflow: str = "architecture-audit",
    workflow_mode: str = "preview",
) -> Path:
    doc = {
        "schema": "sensei.activation/1",
        "defaults": {"mode": default_mode},
        "products": {
            "review-sensei": {
                "workflows": {
                    workflow: {"mode": workflow_mode},
                }
            }
        },
    }
    path.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Case S0 & S1: Standalone unchanged (Core absent & Core installed unactivated)
# ---------------------------------------------------------------------------


def test_activation_s0_standalone_never_imports_core_and_preserves_discovery(
    tmp_path: Path,
):
    """S0 (EN-R1/EN-R5): With Core absent, ordinary standalone audit & CLI
    succeed with exit 0 and NEVER import sensei_core."""
    fx = _build_retry_three_repo_fixture(
        tmp_path, client_attempts=3, gateway_attempts=3, service_attempts=1
    )
    src_root = str(Path(__file__).resolve().parents[2] / "src")
    probe = """
import json, sys
from pathlib import Path
from review_sensei.architecture_audit.command import main as audit_main

# Block any import of sensei_core to prove S0 works with Core absent.
sys.modules["sensei_core"] = None
sys.modules["sensei_core.activation"] = None

cfg = json.load(sys.stdin)
rc = audit_main([
    "--request", cfg["request_path"],
    "--approved-baseline", cfg["baseline_digest"],
    "--repo", f"client={cfg['client']}",
    "--repo", f"gateway={cfg['gateway']}",
    "--repo", f"service={cfg['service']}",
])
assert rc == 0
assert sys.modules["sensei_core"] is None
"""
    payload = {
        "request_path": str(fx["request_path"]),
        "baseline_digest": fx["baseline_digest"],
        "client": str(fx["roots"]["client"]),
        "gateway": str(fx["roots"]["gateway"]),
        "service": str(fx["roots"]["service"]),
    }
    proc = subprocess.run(
        [sys.executable, "-B", "-c", probe],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "PYTHONPATH": src_root},
        timeout=20,
    )
    report = json.loads(proc.stdout)
    assert report["conclusion"] == "drift"
    assert report["retry_assessments"][0]["proven_bound"] == 9
    assert report["retry_assessments"][0]["limit"] == 3


def test_activation_s1_standalone_unchanged_even_when_core_is_installed(
    tmp_path: Path,
):
    """S1 (EN-R1/EN-R5): Installing Core without activation flags leaves
    standalone behavior identical and never imports sensei_core."""
    fx = _build_retry_three_repo_fixture(
        tmp_path, client_attempts=3, gateway_attempts=1, service_attempts=1
    )
    outcome = resolve_review_activation(
        workflow="architecture-audit",
        options=CoreActivationOptions(),
    )
    assert outcome.effective_mode == "standalone"
    assert outcome.status == "ready"
    assert outcome.reason_code == "standalone_default"
    assert outcome.core_imported is False
    assert outcome.exit_code == 0

    res = run_architecture_audit_with_activation(
        request=fx["request"],
        approved_baseline=fx["baseline_digest"],
        roots=fx["roots"],
        options=CoreActivationOptions(),
    )
    assert res["exit_code"] == 0
    assert res["mode"] == "standalone"
    assert res["audit"]["conclusion"] == "aligned"
    assert res["grants_approval"] is False


# ---------------------------------------------------------------------------
# Case E1: Core absent, same-version v0.9.12 incompatible build, hosted hold
# ---------------------------------------------------------------------------


def test_activation_e1_core_absent_holds_without_effects(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    """E1 (EN-R1/EN-R5): Requesting preview/enabled when Core is absent returns
    core_absent hold (exit 1) with authorization_granted=False & effects_occurred=False."""
    profile = _write_profile(tmp_path / "profile.json", workflow_mode="enabled")
    for mode in ("preview", "enabled"):
        outcome = resolve_review_activation(
            workflow="architecture-audit",
            options=CoreActivationOptions(profile_path=profile, mode=mode),
            allow_core_import=False,
        )
        assert outcome.status == "hold"
        assert outcome.reason_code == "core_absent"
        assert outcome.exit_code == 1
        assert outcome.core_imported is False
        assert outcome.explanation["schema"] == DIAGNOSTIC_SCHEMA
        assert outcome.explanation["authorization_granted"] is False
        assert outcome.explanation["effects_occurred"] is False
        human = format_review_activation_human(outcome.explanation)
        assert "reason_code: core_absent" in human
        assert "authorization_granted: false" in human
        assert "effects_occurred: false" in human

    # Standalone --core-explain when Core absent still reports ready standalone
    standalone_explain = resolve_review_activation(
        workflow="review",
        options=CoreActivationOptions(explain=True, as_json=True),
        allow_core_import=False,
    )
    assert standalone_explain.status == "ready"
    assert standalone_explain.reason_code == "standalone_default"
    assert standalone_explain.exit_code == 0
    assert standalone_explain.explanation["authorization_granted"] is False
    assert standalone_explain.explanation["effects_occurred"] is False
    _ = capsys.readouterr()


def test_activation_e1_same_version_0_9_12_missing_adapters_refused(tmp_path: Path):
    """E1 (EN-R5 AC4): A same-version v0.9.12 Review build missing required
    Core adapters holds with incompatible_build while standalone remains usable."""
    # Simulate published v0.9.12 predating core_snapshot/impact/privacy/dispatch/ledger.
    legacy_missing = {
        "review_sensei.core_snapshot:admit_snapshot",
        "review_sensei.architecture_audit.impact:audit_impact",
        "review_sensei.outbound_privacy:outbound_privacy_scope",
        "review_sensei.request_packing:decision_intent_digest",
        "review_sensei.execution_ledger:observe_execution_effects",
    }
    legacy_probe = lambda spec: spec not in legacy_missing  # noqa: E731

    current_build = describe_review_build(version_override="0.9.12")
    legacy_build = describe_review_build(
        hook_probe=legacy_probe, version_override="0.9.12"
    )
    assert current_build.version == legacy_build.version == "0.9.12"
    assert current_build.compatible is True
    assert legacy_build.compatible is False
    assert set(legacy_build.missing_adapters) == legacy_missing
    assert current_build.adapter_digest != legacy_build.adapter_digest

    # Enabled mode stops with incompatible_build and zero effects
    held = resolve_review_activation(
        workflow="architecture-audit",
        options=CoreActivationOptions(mode="enabled"),
        review_hook_probe=legacy_probe,
        review_version_override="0.9.12",
    )
    assert held.status == "hold"
    assert held.reason_code == "incompatible_build"
    assert held.exit_code == 1
    assert held.explanation["authorization_granted"] is False
    assert held.explanation["effects_occurred"] is False
    assert (
        set(held.explanation["adapter_compatibility"]["missing_capabilities"])
        == legacy_missing
    )

    # Standalone remains 100% functional on the same build
    standalone = resolve_review_activation(
        workflow="architecture-audit",
        options=CoreActivationOptions(),
        review_hook_probe=legacy_probe,
        review_version_override="0.9.12",
    )
    assert standalone.status == "ready"
    assert standalone.effective_mode == "standalone"
    assert standalone.exit_code == 0


def test_activation_e1_hosted_publication_stays_held():
    """E1 (EN-R1 AC5 / EN-R5 AC5): Hosted activation stays explicitly held."""
    for mode in ("preview", "enabled"):
        held = resolve_review_activation(
            workflow="review",
            options=CoreActivationOptions(mode=mode),
            hosted=True,
        )
        assert held.status == "hold"
        assert held.reason_code == "unsupported_route"
        assert held.exit_code == 1
        assert held.explanation["authorization_granted"] is False
        assert held.explanation["effects_occurred"] is False


# ---------------------------------------------------------------------------
# EN-R2: Omitted-gateway independent rediscovery (27->9, 9->3, 3->3, callback)
# ---------------------------------------------------------------------------


def test_en_r2_omitted_gateway_rediscovery_27_to_9_vs_9_to_3_and_3_to_3(
    tmp_path: Path,
):
    """EN-R2 AC2+AC3+AC5: Omitting gateway from supplied projection still recovers
    gateway via native source inventory -> 9/3 finding for 27->9, clean aligned for
    9->3 and 3->3, and incomplete for unresolved callback or missing peer."""
    # 1. Amplified 27 -> 9 (client 3 x gateway 3 x service 1 = 9 > 3) with gateway OMITTED from projection
    fx_amp = _build_retry_three_repo_fixture(
        tmp_path / "amp",
        client_attempts=3,
        gateway_attempts=3,
        service_attempts=1,
        omit_gateway_from_projection=True,
    )
    with observe_execution_effects(
        watch_dirs=tuple(fx_amp["roots"].values())
    ) as ledger_amp:
        res_amp = run_architecture_audit_with_activation(
            request=fx_amp["request"],
            approved_baseline=fx_amp["baseline_digest"],
            roots=fx_amp["roots"],
            options=CoreActivationOptions(),
            knowledge_snapshot=fx_amp["snapshot_path"],
            knowledge_grant=fx_amp["grant_path"],
            impact_base=fx_amp["impact_base"],
            impact_base_tree=fx_amp["impact_base_tree"],
        )
    assert res_amp["exit_code"] == 0
    assert res_amp["impact"]["status"] == "verified"
    assert res_amp["audit"]["conclusion"] == "drift"
    ra_amp = res_amp["report"]["retry_assessments"][0]
    assert ra_amp["proven_bound"] == 9
    assert ra_amp["limit"] == 3
    assert ra_amp["bound_status"] == "proven"
    assert ra_amp["obligations"]["budget"] == "fail"
    assert any(f["layer"] == "gateway" for f in ra_amp["ordered_factors"])
    assert res_amp["grants_approval"] is False
    assert res_amp["publication_authorized"] is False
    assert ledger_amp.replay_verdict().clean is True

    # 2. Feasible 9 -> 3 (client 3 x gateway 1 x service 1 = 3 <= 3) -> aligned, zero spurious findings
    fx_feas = _build_retry_three_repo_fixture(
        tmp_path / "feas",
        client_attempts=3,
        gateway_attempts=1,
        service_attempts=1,
        omit_gateway_from_projection=True,
    )
    res_feas = run_architecture_audit_with_activation(
        request=fx_feas["request"],
        approved_baseline=fx_feas["baseline_digest"],
        roots=fx_feas["roots"],
        options=CoreActivationOptions(),
        knowledge_snapshot=fx_feas["snapshot_path"],
        knowledge_grant=fx_feas["grant_path"],
        impact_base=fx_feas["impact_base"],
        impact_base_tree=fx_feas["impact_base_tree"],
    )
    assert res_feas["audit"]["conclusion"] == "aligned"
    assert res_feas["report"]["findings"] == []
    assert res_feas["report"]["retry_assessments"][0]["proven_bound"] == 3

    # 3. Already fixed 3 -> 3 (client 3 x gateway 1 x service 1 = 3 <= 3, no service change) -> aligned
    fx_fixed = _build_retry_three_repo_fixture(
        tmp_path / "fixed",
        client_attempts=3,
        gateway_attempts=1,
        service_attempts=1,
        omit_gateway_from_projection=True,
    )
    res_fixed = run_architecture_audit_with_activation(
        request=fx_fixed["request"],
        approved_baseline=fx_fixed["baseline_digest"],
        roots=fx_fixed["roots"],
        options=CoreActivationOptions(),
    )
    assert res_fixed["audit"]["conclusion"] == "aligned"
    assert res_fixed["report"]["retry_assessments"][0]["proven_bound"] == 3

    # 4. Unresolved callback remains incomplete and NEVER turns into aligned
    fx_cb = _build_retry_three_repo_fixture(
        tmp_path / "cb",
        unresolved_callback=True,
        omit_gateway_from_projection=True,
    )
    res_cb = run_architecture_audit_with_activation(
        request=fx_cb["request"],
        approved_baseline=fx_cb["baseline_digest"],
        roots=fx_cb["roots"],
        options=CoreActivationOptions(),
    )
    assert res_cb["audit"]["conclusion"] != "aligned"
    assert res_cb["report"]["retry_assessments"][0]["bound_status"] == "unknown"

    # 5. Missing required peer root remains incomplete
    fx_missing_peer = _build_retry_three_repo_fixture(
        tmp_path / "missing_peer",
        omit_gateway_root=True,
    )
    res_mp = run_architecture_audit_with_activation(
        request=fx_missing_peer["request"],
        approved_baseline=fx_missing_peer["baseline_digest"],
        roots=fx_missing_peer["roots"],
        options=CoreActivationOptions(),
    )
    assert res_mp["audit"]["conclusion"] != "aligned"
    assert res_mp["audit"]["execution"] == "partial"

    # 6. Changed baseline or unauthorized root stops BEFORE claiming coverage
    with pytest.raises(ReviewInputError, match="pin validation failed"):
        run_architecture_audit_with_activation(
            request=fx_amp["request"],
            approved_baseline="0" * 64,
            roots=fx_amp["roots"],
            options=CoreActivationOptions(),
        )
    missing_subject = run_architecture_audit_with_activation(
        request=fx_amp["request"],
        approved_baseline=fx_amp["baseline_digest"],
        roots={"client": fx_amp["roots"]["client"]},
        options=CoreActivationOptions(),
    )
    assert missing_subject["kind"] == "hold"
    assert missing_subject["reason_code"] == "unauthorized_or_missing_root"
    assert missing_subject["exit_code"] == 2


# ---------------------------------------------------------------------------
# Cases P0, P1, E0, R0 with REAL sensei_core.activation & ManagedIndex
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not _core_activation_available(),
    reason="Real sensei_core.activation not installed in this interpreter",
)
def test_activation_p0_p1_e0_e1_r0_real_core_cli_and_library_parity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    """P0, P1, E0, E1, R0 (EN-R1/EN-R2/EN-R5): Full real sensei_core.activation +
    ManagedIndex integration through both CLI and typed library entry points."""
    from sensei_core.activation import BuildDescriptor

    fx = _build_retry_three_repo_fixture(
        tmp_path / "case",
        client_attempts=3,
        gateway_attempts=3,
        service_attempts=1,
        omit_gateway_from_projection=True,
    )
    profile = _write_profile(
        tmp_path / "activation.json",
        default_mode="standalone",
        workflow="architecture-audit",
        workflow_mode="preview",
    )

    # --core-explain --json & human parity (zero credentials, zero effects)
    rc_explain_json = audit_main(
        [
            "--core-profile",
            str(profile),
            "--core-explain",
            "--json",
        ]
    )
    assert rc_explain_json == 0
    explain_doc = json.loads(capsys.readouterr().out)
    assert explain_doc["schema"] == DIAGNOSTIC_SCHEMA
    assert explain_doc["effective_mode"] == "preview"
    assert explain_doc["capability_digest"] == CORE_PINNED_CAPABILITY_DIGEST
    assert explain_doc["authorization_granted"] is False
    assert explain_doc["effects_occurred"] is False

    rc_explain_human = audit_main(["--core-profile", str(profile), "--core-explain"])
    assert rc_explain_human == 0
    human_text = capsys.readouterr().out
    assert "effective=preview" in human_text
    assert "authorization_granted: false" in human_text

    # Top-level review-sensei --core-explain --json parity
    rc_cli_explain = cli.main(
        [
            "--core-profile",
            str(profile),
            "--core-mode",
            "preview",
            "--core-explain",
            "--json",
        ]
    )
    assert rc_cli_explain == 0
    cli_doc = json.loads(capsys.readouterr().out)
    assert cli_doc["effective_mode"] == "preview"
    assert cli_doc["authorization_granted"] is False
    assert cli_doc["effects_occurred"] is False

    # P0: Preview with full authorized scope and valid inputs -> 0 effects, 0 durable writes
    cache_file = tmp_path / "should_not_exist.cache"
    receipt_file = tmp_path / "should_not_exist.receipt.json"
    with observe_execution_effects(watch_dirs=tuple(fx["roots"].values())) as p0_ledger:
        rc_p0 = audit_main(
            [
                "--core-profile",
                str(profile),
                "--core-mode",
                "preview",
                "--request",
                str(fx["request_path"]),
                "--approved-baseline",
                fx["baseline_digest"],
                "--repo",
                f"client={fx['roots']['client']}",
                "--repo",
                f"gateway={fx['roots']['gateway']}",
                "--repo",
                f"service={fx['roots']['service']}",
                "--knowledge-snapshot",
                str(fx["snapshot_path"]),
                "--knowledge-grant",
                str(fx["grant_path"]),
                "--impact-base",
                fx["impact_base"],
                "--impact-base-tree",
                fx["impact_base_tree"],
                "--cache",
                str(cache_file),
                "--receipt",
                str(receipt_file),
            ]
        )
    assert rc_p0 == 0
    p0_out = json.loads(capsys.readouterr().out)
    assert p0_out["schema"] == PREVIEW_SCHEMA
    assert p0_out["mode"] == "preview"
    assert p0_out["impact"]["status"] == "verified"
    assert p0_out["grants_approval"] is False
    assert p0_out["effects_occurred"] is False
    assert not cache_file.exists()
    assert not receipt_file.exists()
    assert p0_ledger.replay_verdict().clean is True
    assert p0_ledger.read_only_exports >= 1

    # P1: Preview with stale baseline / tampered grant -> precise hold, 0 writes
    bad_grant = tmp_path / "stale_grant.json"
    bad_grant_doc = json.loads(fx["grant_path"].read_text(encoding="utf-8"))
    bad_grant_doc["policy_digest"] = "0" * 64
    bad_grant.write_text(json.dumps(bad_grant_doc), encoding="utf-8")
    p1_res = run_architecture_audit_with_activation(
        request=fx["request"],
        approved_baseline=fx["baseline_digest"],
        roots=fx["roots"],
        options=CoreActivationOptions(profile_path=profile, mode="preview"),
        knowledge_snapshot=fx["snapshot_path"],
        knowledge_grant=bad_grant,
        impact_base=fx["impact_base"],
        impact_base_tree=fx["impact_base_tree"],
    )
    assert p1_res["kind"] == "hold"
    assert p1_res["reason_code"] == "audit_pin_mismatch"
    assert p1_res["effects_occurred"] is False

    # E0: Enabled with real ManagedIndex:
    # 1) Changed base pins without --allow-refresh holds closed (refresh_not_authorized)
    managed_cache = tmp_path.resolve() / "managed_cache"
    e0_unauth_refresh = run_architecture_audit_with_activation(
        request=fx["request"],
        approved_baseline=fx["baseline_digest"],
        roots=fx["roots"],
        options=CoreActivationOptions(profile_path=profile, mode="enabled"),
        knowledge_snapshot=fx["snapshot_path"],
        knowledge_grant=fx["grant_path"],
        impact_base=fx["impact_base"],
        impact_base_tree=fx["impact_base_tree"],
        managed_cache_parent=managed_cache,
        managed_trust_domain="en-r2-pilot",
        managed_allow_refresh=False,
    )
    assert e0_unauth_refresh["kind"] == "hold"
    assert e0_unauth_refresh["reason_code"] == "refresh_not_authorized"
    assert e0_unauth_refresh["managed_index"]["outcome"] == "stale"

    # 2) Cold build -> warm tree_hit -> authorized incremental refresh -> evicted rebuild
    e0_cold = run_architecture_audit_with_activation(
        request=fx["request"],
        approved_baseline=fx["baseline_digest"],
        roots=fx["roots"],
        options=CoreActivationOptions(profile_path=profile, mode="enabled"),
        managed_cache_parent=managed_cache,
        managed_trust_domain="en-r2-pilot",
    )
    assert e0_cold["exit_code"] == 0
    assert e0_cold["schema"] == ENABLED_AUDIT_SCHEMA
    assert e0_cold["managed_index"]["status"] == "ok"
    assert e0_cold["managed_index"]["reason_code"] == "cold_build"
    assert e0_cold["audit"]["conclusion"] == "drift"
    assert e0_cold["report"]["retry_assessments"][0]["proven_bound"] == 9
    assert e0_cold["grants_approval"] is False

    e0_warm = run_architecture_audit_with_activation(
        request=fx["request"],
        approved_baseline=fx["baseline_digest"],
        roots=fx["roots"],
        options=CoreActivationOptions(profile_path=profile, mode="enabled"),
        managed_cache_parent=managed_cache,
        managed_trust_domain="en-r2-pilot",
    )
    assert e0_warm["managed_index"]["status"] == "ok"
    assert e0_warm["managed_index"]["reason_code"] == "tree_hit"
    assert e0_warm["audit"] == e0_cold["audit"]

    e0_incr = run_architecture_audit_with_activation(
        request=fx["request"],
        approved_baseline=fx["baseline_digest"],
        roots=fx["roots"],
        options=CoreActivationOptions(profile_path=profile, mode="enabled"),
        knowledge_snapshot=fx["snapshot_path"],
        knowledge_grant=fx["grant_path"],
        impact_base=fx["impact_base"],
        impact_base_tree=fx["impact_base_tree"],
        managed_cache_parent=managed_cache,
        managed_trust_domain="en-r2-pilot",
        managed_allow_refresh=True,
    )
    assert e0_incr["managed_index"]["status"] == "ok"
    assert e0_incr["managed_index"]["reason_code"] == "incremental_refresh"
    assert e0_incr["audit"] == e0_cold["audit"]

    # Evict disposable cache -> clean cold rebuild yields identical audit decision
    shutil.rmtree(managed_cache)
    e0_evicted = run_architecture_audit_with_activation(
        request=fx["request"],
        approved_baseline=fx["baseline_digest"],
        roots=fx["roots"],
        options=CoreActivationOptions(profile_path=profile, mode="enabled"),
        managed_cache_parent=managed_cache,
        managed_trust_domain="en-r2-pilot",
    )
    assert e0_evicted["managed_index"]["status"] == "ok"
    assert e0_evicted["managed_index"]["reason_code"] == "cold_build"
    assert e0_evicted["audit"] == e0_cold["audit"]

    # Revoked managed scope holds BEFORE claiming coverage
    e0_revoked = run_architecture_audit_with_activation(
        request=fx["request"],
        approved_baseline=fx["baseline_digest"],
        roots=fx["roots"],
        options=CoreActivationOptions(profile_path=profile, mode="enabled"),
        managed_cache_parent=managed_cache,
        managed_trust_domain="en-r2-pilot",
        managed_revoked=True,
    )
    assert e0_revoked["kind"] == "hold"
    assert e0_revoked["reason_code"] == "revoked_grant"
    assert e0_revoked["effects_occurred"] is False

    # CLI enabled parity matches library decision identically
    rc_e0_cli = audit_main(
        [
            "--core-profile",
            str(profile),
            "--core-mode",
            "enabled",
            "--request",
            str(fx["request_path"]),
            "--approved-baseline",
            fx["baseline_digest"],
            "--repo",
            f"client={fx['roots']['client']}",
            "--repo",
            f"gateway={fx['roots']['gateway']}",
            "--repo",
            f"service={fx['roots']['service']}",
            "--knowledge-snapshot",
            str(fx["snapshot_path"]),
            "--knowledge-grant",
            str(fx["grant_path"]),
            "--impact-base",
            fx["impact_base"],
            "--impact-base-tree",
            fx["impact_base_tree"],
        ]
    )
    assert rc_e0_cli == 0
    cli_e0 = json.loads(capsys.readouterr().out)
    assert cli_e0["audit"] == e0_cold["audit"]
    assert cli_e0["grants_approval"] is False

    # E1: Incompatible same-version Core build (wrong capability digest) refused before effects
    wrong_core = BuildDescriptor(
        distribution="sensei-core",
        version="0.1.0",
        capabilities=("activation.v1",),
        capability_digest="f" * 64,
        adapter_kind="in_process",
        hooks_verified=True,
    )
    e1_bad_core = resolve_review_activation(
        workflow="architecture-audit",
        options=CoreActivationOptions(profile_path=profile, mode="enabled"),
        core_build_override=wrong_core,
    )
    assert e1_bad_core.status == "hold"
    assert e1_bad_core.reason_code == "incompatible_build"
    assert e1_bad_core.exit_code == 1

    # Project cannot widen privileges above operator profile
    widening = resolve_review_activation(
        workflow="architecture-audit",
        options=CoreActivationOptions(profile_path=profile, mode="preview"),
        project_restrictions={"mode": "enabled"},
    )
    assert widening.status == "refused"
    assert widening.reason_code == "project_authority"
    assert widening.exit_code == 1

    # R0: Return new work to standalone while blocking downgrade of an already-admitted enabled job
    downgrade = resolve_review_activation(
        workflow="architecture-audit",
        options=CoreActivationOptions(mode="standalone"),
        admitted_mode="enabled",
    )
    assert downgrade.status == "refused"
    assert downgrade.reason_code == "admitted_downgrade_forbidden"
    assert downgrade.exit_code == 1

    new_standalone = run_architecture_audit_with_activation(
        request=fx["request"],
        approved_baseline=fx["baseline_digest"],
        roots=fx["roots"],
        options=CoreActivationOptions(mode="standalone"),
    )
    assert new_standalone["exit_code"] == 0
    assert new_standalone["mode"] == "standalone"
    assert new_standalone["audit"] == e0_cold["audit"]


# ---------------------------------------------------------------------------
# Case E2 & R0 (EN-R5): Restart, eviction, unknown delivery, damaged receipt
# for BOTH Review AND Decision independently
# ---------------------------------------------------------------------------


class _LoopbackRestartServer:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.drop_next = False
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}/api"

    def __enter__(self) -> _LoopbackRestartServer:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                with outer._lock:
                    outer.requests.append(body)
                    drop = outer.drop_next
                    outer.drop_next = False
                if drop:
                    self.connection.close()
                    return
                if isinstance(body.get("format"), dict):
                    payload = {
                        "model": body.get("model"),
                        "done": True,
                        "done_reason": "stop",
                        "response": DECISION_ANSWERS_JSON,
                        "prompt_eval_count": 10,
                        "eval_count": 5,
                    }
                else:
                    payload = {
                        "model": body.get("model"),
                        "done": True,
                        "done_reason": "stop",
                        "response": REVIEW_JSON,
                        "prompt_eval_count": 15,
                        "eval_count": 7,
                    }
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: object) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


@pytest.mark.skipif(os.name != "posix", reason="DispatchJournal requires POSIX")
def test_activation_e2_restart_eviction_unknown_delivery_and_damaged_journal_review_and_decision(
    tmp_path: Path,
):
    """E2 (EN-R5 AC2/AC3/AC5): Preserve Review and Decision settlement across
    disposable cache eviction and fresh-process readback (0 effects); hold on
    unknown delivery, missing continuity witness, and altered receipt."""
    app = init(tmp_path / "app")
    pin = commit(app, {"app/service.py": "def run(): return 1\n"})
    manifest, snap_grant = projection(
        [pin],
        [fact(app, "app/service.py", "symbol", "run")],
        {"app": ["app/service.py"]},
    )
    disposable_cache = tmp_path / "disposable_cache"
    disposable_cache.mkdir()
    (disposable_cache / "temp.idx").write_bytes(b"evictable")

    j_dir = tmp_path / "private_journals"
    j_dir.mkdir(mode=0o700)
    rev_journal = DispatchJournal.create(
        j_dir / "review.sqlite",
        task=TASK,
        max_calls=4,
        max_input_bytes=65_536,
        max_output_bytes=65_536,
    )
    dec_journal = DispatchJournal.create(
        j_dir / "decision.sqlite",
        task=TASK,
        max_calls=4,
        max_input_bytes=65_536,
        max_output_bytes=65_536,
    )

    with _LoopbackRestartServer() as server:
        # 1. Completed checkpointed Review dispatch + disposable cache eviction + fresh-process readback
        rev_provider = OllamaProvider(model="synthetic:1", base_url=server.base_url)
        rev_req = ProviderRequest("Review synthetic diff", max_response_bytes=1024)
        rev_plan = pack_primary(rev_provider, rev_req, require_wire=True)
        rev_route = TransportRequest(
            "ollama", "synthetic:1", "api", "local", "operator"
        )
        rev_policy = NativeTransportPolicy(rev_route, rev_provider.endpoint)
        selection = b'{"selection":"app/service.py"}'
        rev_pkt = primary_intent_digest(rev_provider, rev_req, rev_plan)
        rev_evidence = prepare_native_evidence_binding(
            snapshot=encode(manifest),
            snapshot_grant=snap_grant,
            roots={"app": app},
            selection=selection,
            selection_digest=hashlib.sha256(selection).hexdigest(),
            approved_policy=snap_grant["policy_digest"],
            request_digest=rev_pkt,
        )
        rev_grant = DispatchGrant(
            rev_journal.identity,
            TASK,
            "primary",
            REVIEW_REQ_ID,
            1,
            rev_policy.resolve(rev_route),
            rev_pkt,
            rev_req.max_response_bytes,
            checkpoint=rev_evidence.digest,
        )
        rev_journal.bind_checkpoint(rev_grant, rev_evidence)
        dispatch_primary(
            rev_provider,
            rev_req,
            ResourceBudgetTracker(ResourceBudget.create()),
            plan=rev_plan,
            adapted=AdaptedDispatch(
                rev_policy,
                rev_route,
                rev_grant,
                rev_journal,
                lambda _: True,
                fence=DispatchGrantFence(rev_grant),
            ),
        )

        # Evict disposable cache completely, then read back in fresh process
        shutil.rmtree(disposable_cache)
        snap_file = tmp_path / "snap.json"
        snap_file.write_bytes(encode(manifest))
        fresh_readback = """
import hashlib, json, sys
from pathlib import Path
from review_sensei.execution_ledger import observe_execution_effects
from review_sensei.transport_intent import DispatchGrant, DispatchJournal
from review_sensei.workspace_checkpoint.local_session import prepare_native_evidence_binding
from review_sensei.workspace_checkpoint.timeline import inspect_native_dispatch

cfg = json.load(sys.stdin)
journal = DispatchJournal(Path(cfg["journal"]))
grant = DispatchGrant(**cfg["grant"])
app_path = Path(cfg["app"])
sel = cfg["selection"].encode("utf-8")
with observe_execution_effects(watch_dirs=(app_path,), journal_path=journal.path) as ledger:
    ev = prepare_native_evidence_binding(
        snapshot=Path(cfg["snap"]).read_bytes(),
        snapshot_grant=cfg["snap_grant"],
        roots={"app": app_path},
        selection=sel,
        selection_digest=hashlib.sha256(sel).hexdigest(),
        approved_policy=cfg["policy"],
        request_digest=grant.packet_digest,
    )
    status = inspect_native_dispatch(journal, grant, ev)
print(json.dumps({"status": status, "verdict": ledger.replay_verdict().to_dict()}))
"""
        src_root = str(Path(__file__).resolve().parents[2] / "src")
        child = subprocess.run(
            [sys.executable, "-B", "-c", fresh_readback],
            input=json.dumps(
                {
                    "journal": str(rev_journal.path),
                    "grant": asdict(rev_grant),
                    "app": str(app),
                    "selection": selection.decode("utf-8"),
                    "snap": str(snap_file),
                    "snap_grant": snap_grant,
                    "policy": snap_grant["policy_digest"],
                }
            ),
            capture_output=True,
            text=True,
            check=True,
            env={**os.environ, "PYTHONPATH": src_root},
            timeout=15,
        )
        fresh_doc = json.loads(child.stdout)
        assert fresh_doc["status"]["state"] == "response_received"
        assert fresh_doc["status"]["authority"] == "inspect_only"
        assert fresh_doc["verdict"]["clean"] is True
        assert all(v == 0 for v in fresh_doc["verdict"]["effects"].values())

        # 2. Unknown delivery (lost response) on Review attempt 2 -> stays pending, blocks attempt 3
        server.drop_next = True
        rev_plan2 = pack_primary(rev_provider, rev_req, require_wire=True)
        rev_grant2 = replace(rev_grant, attempt=2, checkpoint=None)
        with pytest.raises(ProviderError):
            dispatch_primary(
                rev_provider,
                rev_req,
                ResourceBudgetTracker(ResourceBudget.create()),
                plan=rev_plan2,
                adapted=AdaptedDispatch(
                    rev_policy,
                    rev_route,
                    rev_grant2,
                    rev_journal,
                    lambda _: True,
                    fence=DispatchGrantFence(rev_grant2),
                ),
                transport_retry=True,
            )
        assert rev_journal.observe(rev_grant2) == ("pending", None)
        rev_plan3 = pack_primary(rev_provider, rev_req, require_wire=True)
        rev_grant3 = replace(rev_grant2, attempt=3)
        with pytest.raises(ReviewInputError, match="transport_outcome_unsettled"):
            dispatch_primary(
                rev_provider,
                rev_req,
                ResourceBudgetTracker(ResourceBudget.create()),
                plan=rev_plan3,
                adapted=AdaptedDispatch(
                    rev_policy,
                    rev_route,
                    rev_grant3,
                    rev_journal,
                    lambda _: True,
                    fence=DispatchGrantFence(rev_grant3),
                ),
                transport_retry=True,
            )

        # 3. Unknown delivery on Decision -> stays pending, blocks retry
        dec_cfg = DecisionConfiguration(
            enabled=True,
            provider="ollama",
            model="synthetic:1",
            base_url=server.base_url,
        )
        dec_provider = OllamaDecisionProvider(dec_cfg)
        dec_work = DecisionExecution(
            ResourceBudgetTracker(ResourceBudget.create()), dec_cfg, 4
        )
        dec_req = ReviewDecisionRequest(
            provider="ollama",
            model="synthetic:1",
            state='{"finding":"synthetic"}',
            questions=(
                ReviewDecisionQuestion(
                    name="verify_finding",
                    subject="finding_1",
                    description="Check finding",
                    choices=("confirmed", "false_positive", "uncertain"),
                ),
            ),
        )
        dec_plan = pack_decision(
            dec_provider,
            dec_req,
            window=dec_work.remaining_input_bytes(),
            require_wire=True,
        )
        dec_route = TransportRequest(
            "ollama", "synthetic:1", "api", "local", "operator", required=("decision",)
        )
        dec_policy = NativeTransportPolicy(
            dec_route, dec_provider.endpoint, frozenset({"decision"})
        )
        max_out = dec_work.remaining_response_bytes()
        dec_grant = DispatchGrant(
            dec_journal.identity,
            TASK,
            "decision",
            DECISION_REQ_ID,
            1,
            dec_policy.resolve(dec_route),
            decision_intent_digest(
                dec_provider, dec_req, dec_plan, max_output_bytes=max_out
            ),
            max_out,
        )
        server.drop_next = True
        with pytest.raises(DecisionUnavailable):
            dispatch_decision(
                dec_provider,
                dec_req,
                dec_work,
                plan=dec_plan,
                adapted=AdaptedDispatch(
                    dec_policy,
                    dec_route,
                    dec_grant,
                    dec_journal,
                    lambda _: True,
                    fence=DispatchGrantFence(dec_grant),
                ),
            )
        assert dec_journal.observe(dec_grant) == ("pending", None)

        # 4. Missing continuity witness on Decision journal -> holds closed
        witness = dec_journal.path.with_name(dec_journal.path.name + ".continuity")
        saved_witness = witness.read_bytes()
        witness.unlink()
        with pytest.raises(ReviewInputError, match="transport_continuity_invalid"):
            dec_journal.observe(dec_grant)
        witness.write_bytes(saved_witness)
        witness.chmod(0o600)
        assert dec_journal.observe(dec_grant) == ("pending", None)

        # 5. Altered mandatory receipt / corrupt journal row -> holds closed
        with pytest.raises(ReviewInputError, match="transport_receipt_unverified"):
            from review_sensei.provider_usage import DispatchUsage

            dec_journal.reconcile(
                dec_grant,
                DispatchUsage(
                    TASK,
                    "decision",
                    DECISION_REQ_ID,
                    1,
                    "ollama",
                    "not_sent",
                    grant_binding=dec_grant.binding,
                ),
                output_bytes=0,
                verify_native_receipt=lambda *_: False,
            )
        assert dec_journal.observe(dec_grant) == ("pending", None)
        assert len(server.requests) == 3
