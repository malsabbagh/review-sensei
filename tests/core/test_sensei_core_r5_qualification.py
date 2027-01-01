"""Unit and conformance tests for the ReviewSensei R5 qualification driver (#942)."""

from __future__ import annotations

import copy
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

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


def _sample_complete_row(
    *, route: str = "api", scenario: str = "amplified"
) -> dict[str, Any]:
    inputs = {
        "repositories": [
            {"id": "client", "commit": "1" * 40, "tree": "2" * 40},
            {"id": "gateway", "commit": "3" * 40, "tree": "4" * 40},
            {"id": "service", "commit": "5" * 40, "tree": "6" * 40},
        ],
        "candidate": "a" * 64,
        "policy": "b" * 64,
        "scope": "c" * 64,
        "task": "d" * 64,
        "budget": "e" * 64,
        "oracle": "f" * 64,
        "toolchain": "0" * 64,
    }
    input_digest = q5.canonical_digest(inputs)
    finding = "9" * 64
    operation = "8" * 64
    receipt = "7" * 64
    standalone = {
        "input_digest": input_digest,
        "decision": "finding",
        "attempts": 9,
        "initial_attempts": 27,
        "findings": [finding],
        "tests": [],
        "required": 3,
        "covered": 3,
        "unsafe_omissions": 0,
        "scope_escapes": 0,
        "leaks": 0,
        "dispatches": 1 if route == "api" else 0,
        "charges": 0,
        "parse_count": 12,
        "source_bytes": 5963,
        "wire_bytes": 6744 if route == "api" else 0,
        "work_units": 8,
        "usage_units": 1200 if route == "api" else 0,
        "index_units": 7,
        "first_attempt_success": None,
        "repair_count": 0,
        "wall_ms": None,
        "peak_bytes": None,
        "disk_bytes": None,
        "receipt": receipt,
        "operation": operation,
    }
    integrated = {
        **standalone,
        "parse_count": 8,
        "source_bytes": 942,
        "wire_bytes": 1309 if route == "api" else 0,
        "work_units": 4,
        "usage_units": 300 if route == "api" else 0,
        "index_units": 0,
    }
    zero_effects = {
        "dispatches": 0,
        "charges": 0,
        "tests": 0,
        "approvals": 0,
        "writes": 0,
    }
    checks = {name: True for name in q5.CHECK_FIELDS}
    return {
        "product": "review-sensei",
        "platform": "macos",
        "python": "3.14",
        "route": route,
        "scenario": scenario,
        "evidence": "installed_offline",
        "inputs": inputs,
        "standalone": standalone,
        "integrated": integrated,
        "checks": checks,
        "replay": dict(zero_effects),
        "restart": dict(zero_effects),
    }


def test_canonical_digest_matches_ascii_sorted_contract():
    doc_a = {"b": 2, "a": 1}
    doc_b = {"a": 1, "b": 2}
    assert q5.canonical_bytes(doc_a) == b'{"a":1,"b":2}'
    assert q5.canonical_digest(doc_a) == q5.canonical_digest(doc_b)
    assert HEX64_RE.fullmatch(q5.canonical_digest(doc_a))


def test_complete_emitted_row_and_proof_satisfy_closed_core_contract():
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
    row_offline = _sample_complete_row(route="offline", scenario="amplified")
    row_api = _sample_complete_row(route="api", scenario="amplified")

    assert set(row_offline["standalone"].keys()) == EXPECTED_MODE_FIELDS
    assert set(row_offline["integrated"].keys()) == EXPECTED_MODE_FIELDS
    q5.validate_emitted_row(row_offline)
    q5.validate_emitted_row(row_api)

    proof = q5.build_proof_document(
        builds=builds,
        projection=projection,
        rows=[row_api, row_offline, row_offline],
        install_checks={
            "outside_checkout": True,
            "standalone_without_core": True,
            "explicit_opt_in": True,
        },
    )
    q5.validate_emitted_proof(proof)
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
        {q5.canonical_digest(row_offline), q5.canonical_digest(row_api)}
    )
    assert proof["rows"] == expected_rows
    assert proof["unsupported_routes"] == ["native_cli"]


@pytest.mark.parametrize(
    "mutator",
    [
        lambda r: r["standalone"].pop("work_units"),
        lambda r: r["standalone"].__setitem__("input_digest", "0" * 64),
        lambda r: r["integrated"].__setitem__("covered", 4),
        lambda r: r["integrated"].__setitem__("findings", ["not-a-hex-digest"]),
        lambda r: r["checks"].__setitem__("unexpected_check", True),
        lambda r: r["replay"].pop("writes"),
        lambda r: r.__setitem__("extra_key", 1),
        lambda r: r["standalone"].__setitem__("decision", "invented_decision"),
    ],
)
def test_validate_emitted_row_rejects_malformed_rows(mutator):
    bad_row = copy.deepcopy(_sample_complete_row())
    mutator(bad_row)
    with pytest.raises(ValueError):
        q5.validate_emitted_row(bad_row)


@pytest.mark.parametrize(
    "mutator",
    [
        lambda p: p["checks"].__setitem__("outside_checkout", False),
        lambda p: p.__setitem__("rows", []),
        lambda p: p.__setitem__("unsupported_routes", ["offline"]),
        lambda p: p.__setitem__("unsupported_routes", ["native_cli", "native_cli"]),
        lambda p: p.__setitem__("extra", True),
    ],
)
def test_validate_emitted_proof_rejects_malformed_proofs(mutator):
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
    proof = q5.build_proof_document(
        builds=builds,
        projection=projection,
        rows=[_sample_complete_row()],
        install_checks={
            "outside_checkout": True,
            "standalone_without_core": True,
            "explicit_opt_in": True,
        },
    )
    mutator(proof)
    with pytest.raises(ValueError):
        q5.validate_emitted_proof(proof)


@pytest.mark.parametrize(
    "raw", ["", "   ", "offline,", ",api", "offline,offline", "bogus"]
)
def test_parse_csv_selection_rejects_empty_duplicate_and_unknown_values(raw: str):
    with pytest.raises(ValueError):
        q5.parse_csv_selection(raw, allowed=q5.SUPPORTED_ROUTES, name="routes")


def test_read_repo_blobs_reads_pinned_commit_not_moved_head_and_counts_ast_parses(
    tmp_path: Path,
):
    repo = tmp_path / "gateway"
    repo.mkdir()
    q5._git_output(repo, "init", "-q", "-b", "main", "--object-format=sha1")
    q5._git_output(repo, "config", "user.name", "Fixture")
    q5._git_output(repo, "config", "user.email", "fixture@example.invalid")
    (repo / "retry_gateway.py").write_bytes(b"VALUE = 1\n")
    (repo / "docs").mkdir()
    (repo / "docs" / "retry_policy.md").write_bytes(b"Policy v1\n")
    q5._git_output(repo, "add", "--", ".")
    q5._git_output(repo, "commit", "-qm", "pinned")
    pinned_commit = q5._git_output(repo, "rev-parse", "HEAD").decode("ascii").strip()
    pinned_tree = (
        q5._git_output(repo, "rev-parse", "HEAD^{tree}").decode("ascii").strip()
    )

    # Advance HEAD to a different commit so reading HEAD would yield VALUE = 999.
    (repo / "retry_gateway.py").write_bytes(b"VALUE = 999\n")
    q5._git_output(repo, "add", "--", ".")
    q5._git_output(repo, "commit", "-qm", "moved head")

    pins = [{"id": "gateway", "commit": pinned_commit, "tree": pinned_tree}]
    with q5._count_ast_parses() as counter:
        blobs, parse_count = q5._read_repo_blobs(
            {"gateway": repo},
            {"gateway": ["retry_gateway.py", "docs/retry_policy.md"]},
            pins=pins,
            selected_only=False,
        )
    assert blobs[("gateway", "retry_gateway.py")] == b"VALUE = 1\n"
    assert blobs[("gateway", "docs/retry_policy.md")] == b"Policy v1\n"
    assert parse_count == 1
    assert counter["count"] == 1

    # Missing required blob MUST fail closed rather than silently skipping.
    with pytest.raises(q5.WorkerCodeError) as exc_info:
        q5._read_repo_blobs(
            {"gateway": repo},
            {"gateway": ["retry_gateway.py", "does_not_exist.py"]},
            pins=pins,
            selected_only=False,
        )
    assert exc_info.value.code == "missing_pinned_blob"


def test_environment_and_projection_bindings_reject_mismatched_pins():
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
    good_standalone = {
        "review_sensei_version": "0.9.12",
        "review_sensei_wheel_sha256": "1" * 64,
        "review_sensei_in_prefix": True,
        "review_sensei_outside_checkout": True,
        "review_sensei_record_verified": True,
        "review_sensei_wheel_bound": True,
        "sensei_core_installed": False,
        "sensei_core_version": None,
        "sensei_core_wheel_sha256": None,
        "sensei_core_in_prefix": False,
        "sensei_core_outside_checkout": True,
        "sensei_core_record_verified": False,
        "sensei_core_wheel_bound": False,
    }
    good_integrated = {
        **good_standalone,
        "sensei_core_installed": True,
        "sensei_core_version": "0.1.0",
        "sensei_core_wheel_sha256": "2" * 64,
        "sensei_core_in_prefix": True,
        "sensei_core_record_verified": True,
        "sensei_core_wheel_bound": True,
    }
    assert all(
        q5._check_environment_bindings(
            builds=builds,
            standalone_env=good_standalone,
            integrated_env=good_integrated,
            restart_env=good_integrated,
        ).values()
    )
    wrong_core_ver = {**good_integrated, "sensei_core_version": "0.2.0"}
    checked = q5._check_environment_bindings(
        builds=builds,
        standalone_env=good_standalone,
        integrated_env=wrong_core_ver,
        restart_env=good_integrated,
    )
    assert checked["integrated_core_bound"] is False

    proj = {
        "snapshot_digest": "3" * 64,
        "extractions": 1,
        "readers": {"review-sensei": "verified"},
        "evidence": "installed_offline",
    }
    assert all(
        q5._validate_projection_doc(proj, verified_snapshot_digests={"3" * 64}).values()
    )
    mismatch_proj = q5._validate_projection_doc(
        proj, verified_snapshot_digests={"4" * 64}
    )
    assert mismatch_proj["projection_snapshot_bound"] is False


def test_worker_error_redaction_strips_raw_stdout_and_stderr(tmp_path: Path):
    assert (
        q5._extract_worker_error_code(
            "secret path /Users/alice\nWORKER_ERROR:wheel_binding_failed\n"
        )
        == "wheel_binding_failed"
    )
    assert (
        q5._extract_worker_error_code(
            "secret path /Users/alice\nWORKER_ERROR:unlisted_code\n"
        )
        == "worker_execution_failed"
    )

    bad_proc = subprocess.CompletedProcess(
        args=["python"],
        returncode=1,
        stdout="PRIVATE_STDOUT_SECRET /Users/private/secret",
        stderr="PRIVATE_STDERR_TRACEBACK /Users/private/secret\nWORKER_ERROR:wheel_binding_failed\n",
    )
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(subprocess, "run", lambda *a, **k: bad_proc)
        with pytest.raises(RuntimeError) as exc_info:
            q5._invoke_isolated_worker(
                Path(sys.executable),
                "standalone",
                ["--worker-out", str(tmp_path / "out.json")],
                cwd=tmp_path,
            )
    msg = str(exc_info.value)
    assert msg == "isolated_worker_failed:standalone:exit=1:code=wheel_binding_failed"
    assert "PRIVATE_STDOUT_SECRET" not in msg
    assert "PRIVATE_STDERR_TRACEBACK" not in msg
    assert "/Users/private" not in msg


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


def test_resolve_shared_snapshot_grant_and_roots_handles_wrapped_and_flat(
    tmp_path: Path,
):
    fallback = {"gateway": tmp_path / "gw"}
    flat_grant = {"snapshot_digest": "a" * 64, "producer": "sensei-core"}
    g_flat, r_flat = q5._resolve_shared_snapshot_grant_and_roots(flat_grant, fallback)
    assert g_flat == flat_grant
    assert r_flat == fallback

    app_dir = tmp_path / "app"
    wrapped = {"grant": flat_grant, "roots": {"app": str(app_dir)}}
    g_wrap, r_wrap = q5._resolve_shared_snapshot_grant_and_roots(wrapped, fallback)
    assert g_wrap == flat_grant
    assert r_wrap == {"app": app_dir.resolve()}


def test_cli_requires_mandatory_arguments():
    with pytest.raises(SystemExit) as exc_info:
        q5.main([])
    assert exc_info.value.code == 2


def test_run_qualification_refuses_to_write_proof_when_control_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import json

    row = _sample_complete_row(route="offline", scenario="amplified")
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "scenarios": {
                    "amplified": {
                        "inputs": row["inputs"],
                        "input_digest": row["standalone"]["input_digest"],
                    }
                }
            }
        ),
        encoding="utf-8",
        newline="\n",
    )
    builds_path = tmp_path / "builds.json"
    builds_path.write_text(
        json.dumps(
            {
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
        ),
        encoding="utf-8",
        newline="\n",
    )
    projection_path = tmp_path / "projection.json"
    projection_path.write_text(
        json.dumps(
            {
                "snapshot_digest": "3" * 64,
                "extractions": 1,
                "readers": {"review-sensei": "verified"},
                "evidence": "installed_offline",
            }
        ),
        encoding="utf-8",
        newline="\n",
    )
    good_st_env = {
        "review_sensei_version": "0.9.12",
        "review_sensei_wheel_sha256": "1" * 64,
        "review_sensei_in_prefix": True,
        "review_sensei_outside_checkout": True,
        "review_sensei_record_verified": True,
        "review_sensei_wheel_bound": True,
        "sensei_core_installed": False,
        "sensei_core_version": None,
        "sensei_core_wheel_sha256": None,
        "sensei_core_in_prefix": False,
        "sensei_core_outside_checkout": True,
        "sensei_core_record_verified": False,
        "sensei_core_wheel_bound": False,
    }
    good_in_env = {
        **good_st_env,
        "sensei_core_installed": True,
        "sensei_core_version": "0.1.0",
        "sensei_core_wheel_sha256": "2" * 64,
        "sensei_core_in_prefix": True,
        "sensei_core_record_verified": True,
        "sensei_core_wheel_bound": True,
    }
    zero_eff = {
        "dispatches": 0,
        "charges": 0,
        "tests": 0,
        "approvals": 0,
        "writes": 0,
    }

    def fake_worker(python_exe, worker_kind, extra_args, *, cwd):
        if worker_kind == "standalone":
            return {
                "env": good_st_env,
                "callback_control": {"passed": False},
                "native_cli_refusal": {"passed": True},
                "cells": {
                    "offline:amplified": {
                        "observation": row["standalone"],
                        "diagnostics": {"state_ino": 101},
                    }
                },
                "rollback": {
                    "offline:amplified": {
                        "observation": row["standalone"],
                        "diagnostics": {"state_ino": 102},
                    }
                },
            }
        if worker_kind == "integrated":
            return {
                "env": good_in_env,
                "core_canaries_ok": True,
                "core_canary_leaks": 0,
                "incompatible_core_refused": True,
                "workspace_checks": {
                    "no_approval_on_inspect": True,
                    "readonly_export_verified": True,
                    "rollback_preserves_native_ledger": True,
                },
                "shared_extraction": {
                    "amplified": {
                        "snapshot_digest": "3" * 64,
                        "extractions": 1,
                        "ast_parses": 7,
                        "snapshot_bytes": 1000,
                    }
                },
                "verified_snapshot_digests": ["3" * 64],
                "cells": {
                    "offline:amplified": {
                        "observation": row["integrated"],
                        "diagnostics": {
                            "state_ino": 103,
                            "independent_source_verified": True,
                            "policy_preserved": True,
                            "cold_warm_parity": True,
                            "uncertain_delivery_held": True,
                            "warm_ast_parses": 0,
                            "warm_work_units": 3,
                            "warm_reused_checks": 1,
                        },
                    }
                },
                "restart_targets": {},
            }
        return {
            "env": good_in_env,
            "cells": {
                "offline:amplified": {
                    "receipt_attributed": True,
                    "cache_eviction": True,
                    "missing_receipt_hold": True,
                    "replay": zero_eff,
                    "restart": zero_eff,
                }
            },
        }

    monkeypatch.setattr(q5, "_python_minor", lambda _p: "3.14")
    monkeypatch.setattr(q5, "_invoke_isolated_worker", fake_worker)

    out_rows = tmp_path / "out" / "rows.json"
    out_proof = tmp_path / "out" / "proof.json"
    out_report = tmp_path / "out" / "report.json"
    exit_code = q5.main(
        [
            "--scenario-manifest",
            str(manifest_path),
            "--builds",
            str(builds_path),
            "--projection",
            str(projection_path),
            "--standalone-python",
            sys.executable,
            "--integrated-python",
            sys.executable,
            "--scenarios",
            "amplified",
            "--routes",
            "offline",
            "--out-rows",
            str(out_rows),
            "--out-proof",
            str(out_proof),
            "--out-report",
            str(out_report),
        ]
    )
    assert exit_code == 1
    assert not out_proof.exists()
    rep = json.loads(out_report.read_text(encoding="utf-8"))
    assert rep["status"] == "failed"
    assert rep["proof_written"] is False
    assert "control_failed:unprovable_callback" in rep["failure_reasons"]
    assert rep["proof_digest"] is None
