"""Unit and conformance tests for the ReviewSensei R5 qualification driver (#942)."""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from tests.qualification import qualify_sensei_core_r5 as q5

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

EXPECTED_MODE_FIELDS = {
    "input_digest",
    "decision",
    "attempts",
    "initial_attempts",
    "findings",
    "tests",
    "required",
    "covered",
    "unsafe_omissions",
    "scope_escapes",
    "leaks",
    "dispatches",
    "charges",
    "parse_count",
    "source_bytes",
    "wire_bytes",
    "work_units",
    "usage_units",
    "index_units",
    "first_attempt_success",
    "repair_count",
    "wall_ms",
    "peak_bytes",
    "disk_bytes",
    "receipt",
    "operation",
}

EXPECTED_PROOF_FIELDS = {
    "schema",
    "product",
    "qualification",
    "build",
    "core_build",
    "projection",
    "evidence",
    "checks",
    "rows",
    "unsupported_routes",
}


def test_canonical_digest_matches_ascii_sorted_contract():
    doc_a = {"b": 2, "a": 1}
    doc_b = {"a": 1, "b": 2}
    assert q5.canonical_bytes(doc_a) == b'{"a":1,"b":2}'
    assert q5.canonical_digest(doc_a) == q5.canonical_digest(doc_b)
    assert HEX64_RE.fullmatch(q5.canonical_digest(doc_a))


def test_build_proof_document_satisfies_closed_integration_proof_contract():
    builds = {
        "review-sensei": {
            "revision": "a" * 40,
            "version": "0.9.12",
            "sha256": "1" * 64,
        },
        "sensei-core": {
            "revision": "b" * 40,
            "version": "0.1.0",
            "sha256": "2" * 64,
        },
    }
    projection = {
        "snapshot_digest": "3" * 64,
        "extractions": 1,
        "readers": {"review-sensei": "verified"},
        "evidence": "installed_offline",
    }
    sample_row_1 = {
        "route": "offline",
        "scenario": "amplified",
        "product": "review-sensei",
    }
    sample_row_2 = {"route": "api", "scenario": "feasible", "product": "review-sensei"}
    proof = q5.build_proof_document(
        builds=builds,
        projection=projection,
        rows=[sample_row_2, sample_row_1, sample_row_1],
        install_checks={
            "outside_checkout": True,
            "standalone_without_core": True,
            "explicit_opt_in": True,
        },
    )
    assert set(proof.keys()) == EXPECTED_PROOF_FIELDS
    assert proof["schema"] == "sensei.integration-proof/1"
    assert proof["product"] == "review-sensei"
    assert proof["qualification"] == 942
    assert proof["evidence"] == "installed_offline"
    assert proof["build"] == q5.canonical_digest(builds["review-sensei"])
    assert proof["core_build"] == q5.canonical_digest(builds["sensei-core"])
    assert proof["projection"] == q5.canonical_digest(projection)
    assert proof["checks"] == {
        "outside_checkout": True,
        "standalone_without_core": True,
        "explicit_opt_in": True,
    }
    expected_rows = sorted(
        {q5.canonical_digest(sample_row_1), q5.canonical_digest(sample_row_2)}
    )
    assert proof["rows"] == expected_rows
    assert proof["unsupported_routes"] == ["native_cli"]


def test_unprovable_callback_control_stays_incomplete(tmp_path: Path):
    result = q5._verify_unprovable_callback_control(tmp_path)
    assert result["passed"] is True
    assert result["conclusion"] == "incomplete"
    assert result["execution"] == "partial"
    assert result["bound_status"] == "unknown"
    assert result["proven_bound"] is None
    assert result["unknown_reasons"]


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_native_cli_privacy_refusal_blocks_before_subprocess_launch(tmp_path: Path):
    result = q5._verify_native_cli_privacy_refusal(tmp_path)
    assert result["passed"] is True
    assert result["standalone_launches"] == 1
    assert result["scoped_launches"] == 0
    assert result["diagnostic"] == "sanitization_unavailable"


def test_loopback_ollama_server_serves_and_drops_one_shot_without_leaks():
    from review_sensei.errors import ProviderError
    from review_sensei.models import ProviderRequest
    from review_sensei.providers.ollama import OllamaProvider

    with q5._LoopbackOllamaServer(canaries=("secret-canary-token",)) as server:
        provider = OllamaProvider(
            base_url=server.base_url,
            model="synthetic:1",
            max_output_tokens=128,
        )
        resp = provider.complete(ProviderRequest("Review clean retry change."))
        assert '"Synthetic review"' in resp.text
        assert len(server.requests) == 1
        assert server.leaks == 0

        server.drop_next = True
        with pytest.raises(ProviderError):
            provider.complete(ProviderRequest("Review dropped retry change."))
        assert len(server.requests) == 2


def test_workspace_export_cannot_approve_and_rollback_preserves_ledger(tmp_path: Path):
    scenario_entry = {
        "baseline_pins": [{"id": "gateway", "commit": "a" * 40, "tree": "b" * 40}],
        "candidate_pins": [{"id": "gateway", "commit": "c" * 40, "tree": "d" * 40}],
    }
    checks = q5._verify_workspace_export_and_rollback(tmp_path, scenario_entry)
    assert checks == {
        "no_approval_on_inspect": True,
        "readonly_export_verified": True,
        "rollback_preserves_native_ledger": True,
    }


def test_cli_requires_mandatory_arguments():
    with pytest.raises(SystemExit) as exc_info:
        q5.main([])
    assert exc_info.value.code == 2
