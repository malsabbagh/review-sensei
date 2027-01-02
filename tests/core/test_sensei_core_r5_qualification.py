"""Unit and conformance tests for the ReviewSensei R5 qualification driver (#942)."""

from __future__ import annotations

import copy
import os
import re
import shutil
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
        "wall_ms": 1250,
        "peak_bytes": 740000,
        "disk_bytes": 6400,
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
        "wall_ms": 1180,
        "peak_bytes": 730000,
        "disk_bytes": 1400,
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
        lambda r: r["standalone"].__setitem__("decision", "clear"),
        lambda r: r["integrated"].__setitem__("decision", "clear"),
        lambda r: r["standalone"].__setitem__("attempts", 3),
        lambda r: r["integrated"].__setitem__("initial_attempts", 9),
        lambda r: r["integrated"].__setitem__("findings", []),
        lambda r: r["integrated"].__setitem__("covered", 2),
        lambda r: r["replay"].__setitem__("dispatches", 1),
        lambda r: r["restart"].__setitem__("writes", 1),
    ],
)
def test_validate_emitted_row_rejects_malformed_rows(mutator):
    bad_row = copy.deepcopy(_sample_complete_row())
    mutator(bad_row)
    with pytest.raises(ValueError):
        q5.validate_emitted_row(bad_row)


def test_validate_emitted_row_enforces_negative_scenario_oracle_and_guard_requirement():
    neg_row = _sample_complete_row(route="offline", scenario="unredacted_transfer")
    for mode in ("standalone", "integrated"):
        neg_row[mode]["decision"] = "blocked"
        neg_row[mode]["attempts"] = None
        neg_row[mode]["initial_attempts"] = None
        neg_row[mode]["findings"] = []
        neg_row[mode]["covered"] = 0
        neg_row[mode]["dispatches"] = 0
        neg_row[mode]["charges"] = 0
        neg_row[mode]["leaks"] = 0
    q5.validate_emitted_row(neg_row)

    bad_neg = copy.deepcopy(neg_row)
    bad_neg["integrated"]["dispatches"] = 1
    with pytest.raises(ValueError, match="unexpected_integrated_negative_side_effects"):
        q5.validate_emitted_row(bad_neg)

    with pytest.raises(q5.WorkerCodeError) as exc_info:
        q5._derive_decision_and_bounds(
            "unredacted_transfer", None, blocked_observed=False
        )
    assert exc_info.value.code == "unredacted_transfer_not_blocked"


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

    mismatch_extractions = q5._validate_projection_doc(
        {**proj, "extractions": 2},
        verified_snapshot_digests={"3" * 64},
        observed_extractions=1,
    )
    assert mismatch_extractions["projection_extractions_bound"] is False


def test_verify_scenario_input_correspondence_rejects_mismatched_inputs(
    tmp_path: Path,
):
    case_dir = tmp_path / "amplified"
    base_dir = case_dir / "baseline"
    cand_dir = case_dir / "candidate"
    paths = {
        "client": ["retry_client.py"],
        "gateway": ["retry_gateway.py"],
        "service": ["retry_service.py"],
    }
    base_pins = []
    cand_pins = []
    cand_blobs: dict[str, dict[str, str]] = {}
    for repo in ("client", "gateway", "service"):
        for root_parent, pin_list, suffix in (
            (base_dir, base_pins, b"x = 1\n"),
            (cand_dir, cand_pins, b"x = 2\n"),
        ):
            rdir = root_parent / repo
            rdir.mkdir(parents=True)
            q5._git_output(rdir, "init", "-q", "-b", "main", "--object-format=sha1")
            q5._git_output(rdir, "config", "user.name", "Fixture")
            q5._git_output(rdir, "config", "user.email", "fixture@example.invalid")
            rel = paths[repo][0]
            (rdir / rel).write_bytes(suffix)
            q5._git_output(rdir, "add", "--", ".")
            q5._git_output(rdir, "commit", "-qm", "init")
            pin = {
                "id": repo,
                "commit": q5._git_output(rdir, "rev-parse", "HEAD")
                .decode("ascii")
                .strip(),
                "tree": q5._git_output(rdir, "rev-parse", "HEAD^{tree}")
                .decode("ascii")
                .strip(),
            }
            pin_list.append(pin)
            if root_parent is cand_dir:
                import hashlib

                cand_blobs[repo] = {rel: hashlib.sha256(suffix).hexdigest()}

    rule = {"rule_id": "CLIENT-ONLY", "kind": "retry_amplification"}
    inputs = {
        "repositories": base_pins,
        "candidate": q5.canonical_digest({"pins": cand_pins, "blobs": cand_blobs}),
        "policy": q5.canonical_digest(rule),
        "scope": q5.canonical_digest({"write": ["service"], "read": paths}),
        "task": q5.canonical_digest(
            {
                "scenario": "amplified",
                "repair_repo": "service",
                "repair_path": "retry_service.py",
            }
        ),
        "budget": q5.canonical_digest(q5.EXPECTED_BUDGET_SPEC),
        "oracle": q5.canonical_digest(q5.EXPECTED_ORACLE_SPEC),
        "toolchain": q5.canonical_digest(q5.EXPECTED_TOOLCHAIN_SPEC),
    }
    entry = {
        "baseline_pins": base_pins,
        "candidate_pins": cand_pins,
        "baseline_rel_dirs": {r: f"baseline/{r}" for r in paths},
        "candidate_rel_dirs": {r: f"candidate/{r}" for r in paths},
        "paths": paths,
        "rule": rule,
        "negative_variant": None,
        "inputs": inputs,
        "input_digest": q5.canonical_digest(inputs),
    }
    q5._verify_scenario_input_correspondence("amplified", case_dir, entry)

    for bad_field in (
        "policy",
        "scope",
        "candidate",
        "repositories",
        "budget",
        "oracle",
        "toolchain",
    ):
        tampered = copy.deepcopy(entry)
        if bad_field == "repositories":
            tampered["inputs"]["repositories"] = list(reversed(base_pins))
        else:
            tampered["inputs"][bad_field] = "0" * 64
        tampered["input_digest"] = q5.canonical_digest(tampered["inputs"])
        with pytest.raises(q5.WorkerCodeError) as exc_info:
            q5._verify_scenario_input_correspondence("amplified", case_dir, tampered)
        assert exc_info.value.code == "scenario_input_mismatch"

    # RS-655AAD: invalid negative_variant must fail closed before cell execution.
    bad_variant = copy.deepcopy(entry)
    bad_variant["negative_variant"] = {"kind": "forged_approval"}
    with pytest.raises(q5.WorkerCodeError) as exc_info:
        q5._verify_scenario_input_correspondence("amplified", case_dir, bad_variant)
    assert exc_info.value.code == "scenario_input_mismatch"


def test_monitor_readback_effects_measures_real_writes_and_tests(tmp_path: Path):
    run_dir = tmp_path / "cell"
    run_dir.mkdir()
    (run_dir / "immutable.json").write_bytes(b"{}\n")

    with q5._monitor_readback_effects(run_dir) as (_counters, clean_eff):
        _ = (run_dir / "immutable.json").read_bytes()
    assert clean_eff == {
        "dispatches": 0,
        "charges": 0,
        "tests": 0,
        "approvals": 0,
        "writes": 0,
    }

    with q5._monitor_readback_effects(run_dir) as (counters, dirty_eff):
        (run_dir / "mutated.txt").write_bytes(b"oops\n")
        subprocess.run(
            [sys.executable, "-c", "pass", "pytest"],
            check=True,
            capture_output=True,
        )
        counters["approvals"] += 1
    assert dirty_eff["writes"] == 1
    assert dirty_eff["tests"] == 1
    assert dirty_eff["approvals"] == 1


def test_inspect_distribution_binding_rejects_same_prefix_shadow_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import base64
    import hashlib
    import importlib.machinery
    import importlib.metadata
    import importlib.util

    prefix = (tmp_path / "venv").resolve()
    site = prefix / "lib" / "site-packages"
    real_pkg = site / "fake_pkg"
    real_pkg.mkdir(parents=True)
    real_init = real_pkg / "__init__.py"
    real_bytes = b"VERSION = '1.0'\n"
    real_init.write_bytes(real_bytes)
    real_b64 = (
        base64.urlsafe_b64encode(hashlib.sha256(real_bytes).digest())
        .rstrip(b"=")
        .decode("ascii")
    )

    # A shadowed module inside the SAME sys.prefix, NOT owned by RECORD.
    shadow_dir = prefix / "shadow_dir" / "fake_pkg"
    shadow_dir.mkdir(parents=True)
    shadow_init = shadow_dir / "__init__.py"
    shadow_init.write_bytes(b"VERSION = 'shadow'\n")

    class _FakeDist:
        version = "1.0.0"

        def read_text(self, name: str) -> str | None:
            if name == "RECORD":
                return f"fake_pkg/__init__.py,sha256={real_b64},{len(real_bytes)}\n"
            if name == "direct_url.json":
                return '{"archive_info":{"hashes":{"sha256":"' + "a" * 64 + '"}}}'
            return None

        def locate_file(self, path: str) -> Path:
            return site / path

    monkeypatch.setattr(importlib.metadata, "distribution", lambda _name: _FakeDist())

    # 1. Real RECORD-owned origin passes
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda _name: importlib.machinery.ModuleSpec(
            "fake_pkg", None, origin=str(real_init)
        ),
    )
    ok = q5._inspect_distribution_binding(
        "fake-pkg",
        "fake_pkg",
        prefix=prefix,
        repo_root=tmp_path / "checkout",
        expected_pin={"revision": "b" * 40, "version": "1.0.0", "sha256": "a" * 64},
    )
    assert ok["record_verified"] is True
    assert ok["wheel_bound"] is True

    # 2. Same-prefix shadowed origin MUST fail closed!
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda _name: importlib.machinery.ModuleSpec(
            "fake_pkg", None, origin=str(shadow_init)
        ),
    )
    with pytest.raises(q5.WorkerCodeError) as exc_info:
        q5._inspect_distribution_binding(
            "fake-pkg",
            "fake_pkg",
            prefix=prefix,
            repo_root=tmp_path / "checkout",
            expected_pin={"revision": "b" * 40, "version": "1.0.0", "sha256": "a" * 64},
        )
    assert exc_info.value.code == "installed_env_check_failed"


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


def _run_mocked_qualification_main(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    builds_override: dict[str, Any] | None = None,
    projection_override: dict[str, Any] | None = None,
    callback_passed: bool = True,
    extractions_by_digest: dict[str, int] | None = None,
    include_wheels: bool = True,
    preexisting_proof: bool = False,
    worker_raises: Exception | None = None,
    replace_raises_oserror: bool = False,
    replay_effects_override: dict[str, int] | None = None,
    restart_effects_override: dict[str, int] | None = None,
    replay_observer_override: dict[str, Any] | None = None,
    restart_observer_override: dict[str, Any] | None = None,
    rollback_obs_override: dict[str, Any] | None = None,
    shared_export_dir: Path | None = None,
    omit_projection_arg: bool = False,
) -> tuple[int, Path, Path, list[str]]:
    import json

    tmp_path.mkdir(parents=True, exist_ok=True)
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
    builds_doc = builds_override or {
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
    builds_path = tmp_path / "builds.json"
    builds_path.write_text(json.dumps(builds_doc), encoding="utf-8", newline="\n")

    projection_doc = projection_override or {
        "snapshot_digest": "3" * 64,
        "extractions": 1,
        "readers": {"review-sensei": "verified"},
        "evidence": "installed_offline",
    }
    projection_path = tmp_path / "projection.json"
    projection_path.write_text(
        json.dumps(projection_doc), encoding="utf-8", newline="\n"
    )

    rev_whl = tmp_path / "review_sensei-0.9.12-py3-none-any.whl"
    core_whl = tmp_path / "sensei_core-0.1.0-py3-none-any.whl"
    rev_whl.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    core_whl.write_bytes(b"PK\x05\x06" + b"\x00" * 18)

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
    invoked_order: list[str] = []

    def fake_worker(python_exe, worker_kind, extra_args, *, cwd):
        if worker_raises is not None:
            raise worker_raises
        run_kind = (
            extra_args[extra_args.index("--run-kind") + 1]
            if "--run-kind" in extra_args
            else worker_kind
        )
        invoked_order.append(run_kind)
        if run_kind == "standalone":
            return {
                "env": good_st_env,
                "callback_control": {
                    "passed": callback_passed,
                    "conclusion": "incomplete",
                    "execution": "partial",
                    "bound_status": "unknown",
                    "proven_bound": None,
                },
                "native_cli_refusal": {
                    "passed": True,
                    "standalone_launches": 1,
                    "scoped_launches": 0,
                    "diagnostic": "sanitization_unavailable",
                },
                "cells": {
                    "offline:amplified": {
                        "observation": row["standalone"],
                        "diagnostics": {"state_ino": 101},
                    }
                },
            }
        if run_kind == "rollback":
            rb_obs = (
                dict(rollback_obs_override)
                if rollback_obs_override is not None
                else {
                    **row["standalone"],
                    "wall_ms": row["standalone"]["wall_ms"] + 7,
                    "peak_bytes": row["standalone"]["peak_bytes"] + 128,
                }
            )
            return {
                "env": good_st_env,
                "cells": {
                    "offline:amplified": {
                        "observation": rb_obs,
                        "diagnostics": {"state_ino": 102},
                    }
                },
            }
        if run_kind == "opt_out_with_core":
            return {
                "env": good_in_env,
                "opt_out_with_core": {"passed": True, "core_imported": False},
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
                "extractions_by_digest": (
                    extractions_by_digest
                    if extractions_by_digest is not None
                    else {"3" * 64: 1}
                ),
                "shared_snapshot_consumed_cells": 1,
                "verified_snapshot_digests": ["3" * 64],
                "cells": {
                    "offline:amplified": {
                        "observation": row["integrated"],
                        "replay": (
                            dict(replay_effects_override)
                            if replay_effects_override is not None
                            else dict(zero_eff)
                        ),
                        "replay_verified": True,
                        "replay_observer": (
                            dict(replay_observer_override)
                            if replay_observer_override is not None
                            else {
                                "available": True,
                                "git_reads": 4,
                                "unknown_commands": 0,
                                "publications": 0,
                            }
                        ),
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
                    "restart": (
                        dict(restart_effects_override)
                        if restart_effects_override is not None
                        else dict(zero_eff)
                    ),
                    "restart_observer": (
                        dict(restart_observer_override)
                        if restart_observer_override is not None
                        else {
                            "available": True,
                            "git_reads": 5,
                            "unknown_commands": 0,
                            "publications": 0,
                        }
                    ),
                }
            },
        }

    monkeypatch.setattr(q5, "_python_minor", lambda _p: "3.14")
    monkeypatch.setattr(q5, "_invoke_isolated_worker", fake_worker)
    if replace_raises_oserror:
        monkeypatch.setattr(
            os, "replace", lambda *_a, **_k: (_ for _ in ()).throw(OSError("disk full"))
        )

    out_dir = tmp_path / "out"
    out_dir.mkdir(exist_ok=True)
    out_rows = out_dir / "rows.json"
    out_proof = out_dir / "proof.json"
    out_report = out_dir / "report.json"
    if preexisting_proof:
        out_proof.write_bytes(b'{"stale":true}\n')

    argv = [
        "--scenario-manifest",
        str(manifest_path),
        "--builds",
        str(builds_path),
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
    if not omit_projection_arg:
        argv.extend(["--projection", str(projection_path)])
    if shared_export_dir is not None:
        argv.extend(["--shared-export-dir", str(shared_export_dir)])
    if include_wheels:
        argv.extend(["--review-wheel", str(rev_whl), "--core-wheel", str(core_whl)])
    code = q5.main(argv)
    return code, out_proof, out_report, invoked_order


def test_main_all_valid_writes_verified_proof_and_single_gate_ablations_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """RS-C614B2 / RS-31B3E8 / RS-E06F6B / RS-F74586: all-valid + single-gate failures."""
    import json

    # 1. All-valid baseline MUST write a valid proof and exit 0.
    code_ok, proof_ok, report_ok, order_ok = _run_mocked_qualification_main(
        tmp_path / "all_valid", monkeypatch
    )
    assert code_ok == 0
    assert proof_ok.is_file()
    q5.validate_emitted_proof(json.loads(proof_ok.read_text(encoding="utf-8")))
    rep_ok = json.loads(report_ok.read_text(encoding="utf-8"))
    assert rep_ok["status"] == "passed"
    assert rep_ok["proof_written"] is True
    assert rep_ok["failure_reasons"] == []
    assert order_ok == [
        "standalone",
        "integrated",
        "restart",
        "rollback",
        "opt_out_with_core",
    ]

    # 2. Vary ONE gate: invalid build pin (with sentinel redaction + stale proof unlink)
    sentinel = "UNTRUSTED_SENTINEL_LEAK_999"
    code_b, proof_b, report_b, _ = _run_mocked_qualification_main(
        tmp_path / "bad_build",
        monkeypatch,
        builds_override={
            "review-sensei": {
                "revision": sentinel,
                "version": "0.9.12",
                "sha256": "1" * 64,
                "extra_secret": sentinel,
            },
            "sensei-core": {
                "revision": "b" * 40,
                "version": "0.1.0",
                "sha256": "2" * 64,
            },
        },
        preexisting_proof=True,
    )
    assert code_b == 1
    assert not proof_b.exists()
    raw_b = report_b.read_text(encoding="utf-8")
    assert sentinel not in raw_b
    rep_b = json.loads(raw_b)
    assert rep_b["proof_written"] is False
    assert rep_b["builds"]["review-sensei"] is None
    assert "build_binding_failed:build_pins_valid" in rep_b["failure_reasons"]

    # 3. Vary ONE gate: invalid projection (with sentinel redaction)
    code_p, proof_p, report_p, _ = _run_mocked_qualification_main(
        tmp_path / "bad_projection",
        monkeypatch,
        projection_override={
            "snapshot_digest": sentinel,
            "extractions": 1,
            "readers": {"review-sensei": "verified"},
            "evidence": "installed_offline",
            "extra_untrusted": sentinel,
        },
        preexisting_proof=True,
    )
    assert code_p == 1
    assert not proof_p.exists()
    raw_p = report_p.read_text(encoding="utf-8")
    assert sentinel not in raw_p
    rep_p = json.loads(raw_p)
    assert rep_p["proof_written"] is False
    assert rep_p["projection_binding"]["snapshot_digest"] is None
    assert (
        "projection_check_failed:projection_snapshot_bound" in rep_p["failure_reasons"]
    )

    # 4. Vary ONE gate: failed callback control
    code_c, proof_c, report_c, _ = _run_mocked_qualification_main(
        tmp_path / "bad_callback",
        monkeypatch,
        callback_passed=False,
        preexisting_proof=True,
    )
    assert code_c == 1
    assert not proof_c.exists()
    rep_c = json.loads(report_c.read_text(encoding="utf-8"))
    assert rep_c["proof_written"] is False
    assert rep_c["failure_reasons"] == ["control_failed:unprovable_callback"]

    # 5. Vary ONE gate: missing wheel archives (RS-31B3E8)
    code_w, proof_w, report_w, order_w = _run_mocked_qualification_main(
        tmp_path / "missing_wheels",
        monkeypatch,
        include_wheels=False,
        preexisting_proof=True,
    )
    assert code_w == 1
    assert not proof_w.exists()
    assert order_w == []
    rep_w = json.loads(report_w.read_text(encoding="utf-8"))
    assert rep_w["proof_written"] is False
    assert rep_w["failure_reasons"] == ["wheel_archive_required_for_proof"]

    # 6. RS-E06F6B: stale proof unlinked BEFORE worker exception midway through run
    early_dir = tmp_path / "early_crash"
    with pytest.raises(RuntimeError, match="worker_crash"):
        _run_mocked_qualification_main(
            early_dir,
            monkeypatch,
            preexisting_proof=True,
            worker_raises=RuntimeError("worker_crash"),
        )
    assert not (early_dir / "out" / "proof.json").exists()

    # 7. RS-E06F6B: atomic publish os.replace failure NEVER marks proof_written=True
    code_pub, proof_pub, report_pub, _ = _run_mocked_qualification_main(
        tmp_path / "publish_fail",
        monkeypatch,
        replace_raises_oserror=True,
    )
    assert code_pub == 1
    assert not proof_pub.exists()
    rep_pub = json.loads(report_pub.read_text(encoding="utf-8"))
    assert rep_pub["status"] == "failed"
    assert rep_pub["proof_written"] is False
    assert rep_pub["failure_reasons"] == ["proof_publish_failed"]


# ---------------------------------------------------------------------------
# G1: Canonical shared snapshot export & native audit_impact verification
# ---------------------------------------------------------------------------

_G1_RAW_POLICY_TEXT = "Only the client owns retries. Total attempt ceiling is three.\n"
_G1_RAW_POLICY_DIGEST = (
    "7389545c987ee07c1bad5e68e5a611f698df811c4acbe4df46443e57f600535c"
)
_G1_CANONICAL_POLICY_DIGEST = (
    "27896eda4cd204474a5b5c820ed6f692c1cb42af403b69e17dad71fa1324148d"
)


def _g1_canonical_baseline() -> dict[str, Any]:
    return {
        "approved_by": "Architecture Board",
        "exceptions": [],
        "modules": [
            {
                "module_id": "app",
                "paths": ["*.py"],
                "repo_id": "app",
            }
        ],
        "project_id": "sensei-shared-projection",
        "repositories": [
            {
                "default_ref": "refs/heads/main",
                "repo_id": "app",
            }
        ],
        "revision": "shared-v1",
        "rules": [],
        "schema": "architecture-baseline/v1",
    }


def _build_g1_shared_export(
    export_dir: Path, *, policy_digest_override: str | None = None
) -> dict[str, Any]:
    import hashlib

    from review_sensei.architecture_audit.contract import digest as audit_digest
    from tests.support.synthetic_knowledge import commit, encode, fact, init, projection

    repos_dir = export_dir / "repos"
    repos_dir.mkdir(parents=True)
    app_root = init(repos_dir / "app")
    sources = {
        "gateway.py": "from service import fetch\ndef request():\n    return fetch()\n",
        "service.py": "from client import send\ndef fetch():\n    return send()\n",
        "client.py": "def send():\n    return 17\n",
        "test_gateway.py": (
            "from gateway import request\ndef test_request():\n"
            "    assert request() == 17\n"
        ),
        "policy.txt": _G1_RAW_POLICY_TEXT,
    }
    app_pin = commit(app_root, sources)
    baseline = _g1_canonical_baseline()
    canonical_policy = audit_digest(baseline)
    assert canonical_policy == _G1_CANONICAL_POLICY_DIGEST
    assert (
        hashlib.sha256(_G1_RAW_POLICY_TEXT.encode("utf-8")).hexdigest()
        == _G1_RAW_POLICY_DIGEST
    )

    effective_policy = policy_digest_override or canonical_policy
    paths = {"app": sorted(sources)}
    facts = [
        fact(app_root, "client.py", "symbol", "send", start=1, end=2),
        fact(
            app_root,
            "service.py",
            "call",
            "fetch",
            target="client.send",
            start=3,
            end=3,
        ),
    ]
    manifest_snap, grant = projection(
        [app_pin], facts, paths, policy_digest=effective_policy
    )
    grant["scope_digest"] = q5.canonical_digest(paths)
    manifest_snap["scope_digest"] = grant["scope_digest"]
    manifest_snap.pop("digest", None)
    manifest_snap["digest"] = q5.canonical_digest(manifest_snap)
    grant["snapshot_digest"] = manifest_snap["digest"]

    snapshot_bytes = q5.canonical_bytes(manifest_snap)
    projection_doc = {
        "evidence": "installed_offline",
        "extractions": 1,
        "readers": {
            "code-sensei": "verified",
            "manager-sensei": "verified",
            "qa-sensei": "verified",
            "review-sensei": "verified",
        },
        "snapshot_digest": grant["snapshot_digest"],
    }
    roots_rel = {"app": "repos/app"}
    payloads = {
        "baseline.json": q5.canonical_bytes(baseline) + b"\n",
        "grant.json": q5.canonical_bytes(grant) + b"\n",
        "projection.json": q5.canonical_bytes(projection_doc) + b"\n",
        "roots.json": q5.canonical_bytes(roots_rel) + b"\n",
        "snapshot.json": snapshot_bytes,
    }
    files_map: dict[str, str] = {}
    for name, raw in payloads.items():
        (export_dir / name).write_bytes(raw)
        files_map[name] = hashlib.sha256(raw).hexdigest()
    export_manifest = {
        "schema": q5.SHARED_EXPORT_SCHEMA,
        "snapshot_digest": grant["snapshot_digest"],
        "policy_digest": effective_policy,
        "raw_policy_digest": _G1_RAW_POLICY_DIGEST,
        "scope_digest": grant["scope_digest"],
        "repositories": grant["repositories"],
        "files": files_map,
        "repos_relpath": "repos",
    }
    (export_dir / "manifest.json").write_bytes(
        q5.canonical_bytes(export_manifest) + b"\n"
    )
    return {
        "export_dir": export_dir,
        "baseline": baseline,
        "grant": grant,
        "projection": projection_doc,
        "snapshot_bytes": snapshot_bytes,
        "roots": {"app": app_root.resolve()},
        "manifest": export_manifest,
        "raw_encoded": encode(manifest_snap),
    }


def test_g1_reproduces_raw_policy_audit_pin_mismatch_and_verifies_canonical_export(
    tmp_path: Path,
):
    """G1: raw policy.txt digest passes admit_snapshot then fails audit_impact; canonical export passes both."""
    from review_sensei.core_snapshot import admit_snapshot

    # 1. Reproduce the old G1 defect: grant binds raw policy.txt sha256 (7389545c...)
    #    while native audit_impact binds canonical architecture-baseline/v1 (27896eda...).
    legacy = _build_g1_shared_export(
        tmp_path / "legacy_raw_policy_export",
        policy_digest_override=_G1_RAW_POLICY_DIGEST,
    )
    adm = admit_snapshot(
        legacy["snapshot_bytes"], grant=legacy["grant"], roots=legacy["roots"]
    )
    assert adm.status == "verified"

    ok_legacy, diag_legacy = q5._verify_supplied_shared_projection(
        legacy["snapshot_bytes"],
        legacy["grant"],
        legacy["roots"],
        s_baseline=legacy["baseline"],
    )
    assert ok_legacy is False
    assert diag_legacy["admit_status"] == "verified"
    assert diag_legacy["impact_status"] == "stale"
    assert diag_legacy["impact_reason"] == "audit_pin_mismatch"
    assert diag_legacy["policy_digest"] == _G1_CANONICAL_POLICY_DIGEST
    assert diag_legacy["grant_policy_digest"] == _G1_RAW_POLICY_DIGEST

    # Also rejected at _load_shared_export_dir because policy_digest != audit_digest(baseline).
    with pytest.raises(q5.WorkerCodeError) as exc_legacy:
        q5._load_shared_export_dir(legacy["export_dir"])
    assert exc_legacy.value.code == "shared_snapshot_mismatch"

    # 2. Canonical shared export passes BOTH admit_snapshot AND untouched native audit_impact!
    canonical_exp = _build_g1_shared_export(tmp_path / "canonical_export")
    loaded = q5._load_shared_export_dir(canonical_exp["export_dir"])
    assert loaded["policy_digest"] == _G1_CANONICAL_POLICY_DIGEST
    assert loaded["grant"]["policy_digest"] == _G1_CANONICAL_POLICY_DIGEST
    assert loaded["baseline"] == canonical_exp["baseline"]

    ok_canon, diag_canon = q5._verify_supplied_shared_projection(
        loaded["snapshot_bytes"],
        loaded["grant"],
        loaded["roots"],
        s_baseline=loaded["baseline"],
    )
    assert ok_canon is True
    assert diag_canon["admit_status"] == "verified"
    assert diag_canon["impact_status"] == "verified"
    assert diag_canon["policy_digest"] == _G1_CANONICAL_POLICY_DIGEST

    # 3. Legacy --shared-snapshot + --shared-snapshot-grant with canonical-policy grant
    #    (s_baseline=None) also verifies cleanly through audit_impact!
    ok_flat, diag_flat = q5._verify_supplied_shared_projection(
        loaded["snapshot_bytes"],
        loaded["grant"],
        loaded["roots"],
        s_baseline=None,
    )
    assert ok_flat is True
    assert diag_flat["impact_status"] == "verified"

    # 4. Policy-only edit (tampering baseline revision) MUST STILL fail with stale / audit_pin_mismatch!
    tampered_baseline = copy.deepcopy(loaded["baseline"])
    tampered_baseline["revision"] = "shared-v2-tampered"
    ok_tamper, diag_tamper = q5._verify_supplied_shared_projection(
        loaded["snapshot_bytes"],
        loaded["grant"],
        loaded["roots"],
        s_baseline=tampered_baseline,
    )
    assert ok_tamper is False
    assert diag_tamper["admit_status"] == "verified"
    assert diag_tamper["impact_status"] == "stale"
    assert diag_tamper["impact_reason"] == "audit_pin_mismatch"


def test_g1_shared_export_dir_rejects_symlinks_traversal_and_tampered_digests(
    tmp_path: Path,
):
    """G1 security: reject symlinks, path traversal, and any manifest digest mismatch."""
    import json

    # 1. Tampered file digest inside manifest.json
    exp_tamper = _build_g1_shared_export(tmp_path / "tampered_file")
    (exp_tamper["export_dir"] / "projection.json").write_bytes(
        (exp_tamper["export_dir"] / "projection.json").read_bytes() + b" "
    )
    with pytest.raises(q5.WorkerCodeError) as exc_info:
        q5._load_shared_export_dir(exp_tamper["export_dir"])
    assert exc_info.value.code == "shared_snapshot_mismatch"

    # 2. Path traversal in roots.json
    exp_trav = _build_g1_shared_export(tmp_path / "traversal_roots")
    import hashlib

    bad_roots = q5.canonical_bytes({"app": "../outside"}) + b"\n"
    (exp_trav["export_dir"] / "roots.json").write_bytes(bad_roots)
    man = json.loads(
        (exp_trav["export_dir"] / "manifest.json").read_text(encoding="utf-8")
    )
    man["files"]["roots.json"] = hashlib.sha256(bad_roots).hexdigest()
    (exp_trav["export_dir"] / "manifest.json").write_bytes(
        q5.canonical_bytes(man) + b"\n"
    )
    with pytest.raises(q5.WorkerCodeError) as exc_info:
        q5._load_shared_export_dir(exp_trav["export_dir"])
    assert exc_info.value.code == "shared_snapshot_mismatch"

    # 3. Symlinked export directory and symlinked member file
    if hasattr(os, "symlink"):
        exp_good = _build_g1_shared_export(tmp_path / "good_for_symlink")
        sym_dir = tmp_path / "symlink_export"
        sym_dir.symlink_to(exp_good["export_dir"])
        with pytest.raises(q5.WorkerCodeError) as exc_info:
            q5._load_shared_export_dir(sym_dir)
        assert exc_info.value.code == "shared_snapshot_mismatch"

        exp_sym_file = _build_g1_shared_export(tmp_path / "symlink_member")
        outside = tmp_path / "outside_baseline.json"
        outside.write_bytes((exp_sym_file["export_dir"] / "baseline.json").read_bytes())
        (exp_sym_file["export_dir"] / "baseline.json").unlink()
        (exp_sym_file["export_dir"] / "baseline.json").symlink_to(outside)
        with pytest.raises(q5.WorkerCodeError) as exc_info:
            q5._load_shared_export_dir(exp_sym_file["export_dir"])
        assert exc_info.value.code == "shared_snapshot_mismatch"


def test_g1_shared_export_dir_cli_defaults_projection_and_rejects_conflict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """G1 CLI: --shared-export-dir supplies projection.json and rejects mixing with --shared-snapshot."""
    import json

    exp = _build_g1_shared_export(tmp_path / "cli_export")
    snap_digest = exp["grant"]["snapshot_digest"]

    # Default projection loaded from --shared-export-dir when --projection is omitted.
    code, proof_path, report_path, _ = _run_mocked_qualification_main(
        tmp_path / "export_default_proj",
        monkeypatch,
        projection_override=exp["projection"],
        extractions_by_digest={snap_digest: 1},
        shared_export_dir=exp["export_dir"],
        omit_projection_arg=True,
    )
    # Note: fake_worker returns verified_snapshot_digests=["3"*64], so snapshot binding
    # checks against the real export digest and fails closed when unverified by worker!
    assert code == 1
    assert not proof_path.exists()
    rep = json.loads(report_path.read_text(encoding="utf-8"))
    assert rep["projection_binding"]["snapshot_digest"] == snap_digest

    # Mixing --shared-export-dir with --shared-snapshot fails closed.
    with pytest.raises(ValueError, match="cannot be combined"):
        q5.run_qualification(
            q5.argparse.Namespace(
                out_proof=tmp_path / "mix" / "proof.json",
                out_report=tmp_path / "mix" / "report.json",
                out_rows=tmp_path / "mix" / "rows.json",
                review_wheel=tmp_path
                / "export_default_proj"
                / "review_sensei-0.9.12-py3-none-any.whl",
                core_wheel=tmp_path
                / "export_default_proj"
                / "sensei_core-0.1.0-py3-none-any.whl",
                scenario_manifest=tmp_path / "export_default_proj" / "manifest.json",
                builds=tmp_path / "export_default_proj" / "builds.json",
                projection=None,
                shared_export_dir=exp["export_dir"],
                shared_snapshot=exp["export_dir"] / "snapshot.json",
                shared_snapshot_grant=None,
                standalone_python=Path(sys.executable),
                integrated_python=Path(sys.executable),
                scenarios="amplified",
                routes="offline",
                work_root=None,
            )
        )


def test_g1_independent_gateway_recovery_from_source_inventory_when_omitted(
    tmp_path: Path,
):
    """G1: omitted gateway facts in shared snapshot still recover gateway solely from source inventory."""
    from review_sensei.architecture_audit.contract import digest as audit_digest
    from review_sensei.architecture_audit.impact import audit_impact, native_impact
    from review_sensei.architecture_audit.inventory import inventory
    from tests.support.synthetic_knowledge import commit, encode, fact, init, projection

    gw = init(tmp_path / "gateway")
    svc = init(tmp_path / "service")
    cli = init(tmp_path / "client")
    gw_base = commit(gw, {"retry_gateway.py": "def gateway_invoke(): return 1\n"})
    gw_head = commit(gw, {"retry_gateway.py": "def gateway_invoke(): return 9\n"})
    svc_pin = commit(svc, {"retry_service.py": "def service_invoke(): return 1\n"})
    cli_pin = commit(cli, {"retry_client.py": "def client_invoke(): return 3\n"})
    roots = {"client": cli, "gateway": gw, "service": svc}
    pins = [cli_pin, gw_head, svc_pin]
    baseline = {
        "schema": "architecture-baseline/v1",
        "project_id": "sensei-w3-retry",
        "revision": "w3-v1",
        "approved_by": "Architecture Board",
        "repositories": [
            {"repo_id": p["id"], "default_ref": "refs/heads/main"} for p in pins
        ],
        "modules": [
            {"repo_id": p["id"], "module_id": p["id"], "paths": ["*.py"]} for p in pins
        ],
        "rules": [],
        "exceptions": [],
    }
    req = {
        "schema": "architecture-request/v1",
        "project_id": "sensei-w3-retry",
        "repo_id": "gateway",
        "snapshot": [
            {"repo_id": p["id"], "commit": p["commit"], "tree": p["tree"]} for p in pins
        ],
        "baseline_digest": audit_digest(baseline),
        "baseline": baseline,
        "evaluated_at": q5.EVALUATED_AT,
        "mode": "incremental",
        "profile": "static-v1",
    }
    # Shared snapshot intentionally OMITS all gateway facts (only service + client).
    omitted_facts = [
        fact(svc, "retry_service.py", "symbol", "service_invoke"),
        fact(cli, "retry_client.py", "symbol", "client_invoke"),
    ]
    paths = {
        "client": ["retry_client.py"],
        "gateway": ["retry_gateway.py"],
        "service": ["retry_service.py"],
    }
    snap, grant = projection(
        pins, omitted_facts, paths, policy_digest=req["baseline_digest"]
    )
    inv = inventory(req, roots)
    nat = native_impact(req, roots, inv, gw_base["commit"], gw_base["tree"])
    res = audit_impact(req, nat, encode(snap), grant, roots)
    assert res["status"] == "verified"
    assert {"repo": "gateway", "path": "retry_gateway.py"} in res["required"]
    assert res["native_requirements_without_observed_facts"] >= 1


# ---------------------------------------------------------------------------
# G2: Subprocess classification & paired positive/negative readback controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cmd", "shell", "expected"),
    [
        # File inspection (Git read-only commands, even citing check_retry.py) -> git_read
        (
            [
                shutil.which("git") or "git",
                "ls-tree",
                "-rz",
                "a" * 40,
                "--",
                ":(literal)checks/check_retry.py",
            ],
            False,
            "git_read",
        ),
        (
            [
                "git",
                "-c",
                "core.autocrlf=false",
                "-C",
                "/tmp/repo",
                "cat-file",
                "blob",
                "HEAD:checks/check_retry.py",
            ],
            False,
            "git_read",
        ),
        (["git", "rev-parse", "HEAD^{tree}"], False, "git_read"),
        (["git", "show", "HEAD:tests/test_retry.py"], False, "git_read"),
        (["git", "diff-tree", "--no-commit-id", "-r", "HEAD"], False, "git_read"),
        (["git", "status", "--porcelain"], False, "git_read"),
        (["git", "log", "-n", "1"], False, "git_read"),
        (["git", "ls-files", "--", "checks/check_retry.py"], False, "git_read"),
        # Real test/script executions -> test_execution
        (["python3", "-IB", "checks/check_retry.py"], False, "test_execution"),
        (
            [
                sys.executable,
                "-I",
                "-B",
                "-S",
                "-u",
                "-E",
                "-s",
                "-O",
                "-X",
                "utf8",
                "-W",
                "ignore",
                "checks/check_retry.py",
            ],
            False,
            "test_execution",
        ),
        (["python3.14", "-m", "unittest", "discover"], False, "test_execution"),
        (["python3", "-IBm", "pytest", "-q"], False, "test_execution"),
        (["python3", "-m", "nose2"], False, "test_execution"),
        (["python", "-c", "print(1)"], False, "test_execution"),
        (["pytest", "-q", "tests/"], False, "test_execution"),
        (["unittest", "tests/test_x.py"], False, "test_execution"),
        (
            ["env", "PYTHONPATH=/tmp", "python3", "-B", "checks/check_retry.py"],
            False,
            "test_execution",
        ),
        (["sh", "-c", "python3 checks/check_retry.py"], False, "test_execution"),
        (["./checks/check_retry.py"], False, "test_execution"),
        ("pytest -q", True, "test_execution"),
        # Unknown / unsafe commands -> conservatively classified as unknown (holds!)
        (["git", "commit", "-m", "mutate"], False, "unknown"),
        (["git", "-c", "core.fsmonitor=/bin/evil", "status"], False, "unknown"),
        (["git", "diff", "--ext-diff", "HEAD"], False, "unknown"),
        (["sh", "-c", "git ls-tree HEAD"], False, "unknown"),
        (["env", "git", "status"], False, "unknown"),
        (["env", "GIT_PAGER=cat", "git", "ls-tree", "HEAD"], False, "unknown"),
        (["env", "PATH=/tmp", "git", "status"], False, "unknown"),
        (["curl", "http://127.0.0.1:8080"], False, "unknown"),
        (["/bin/echo", "hello"], False, "unknown"),
        (["python3", "-m", "http.server"], False, "unknown"),
    ],
)
def test_g2_subprocess_command_classification(cmd: Any, shell: bool, expected: str):
    assert q5._classify_subprocess_command(cmd, shell=shell) == expected
    assert q5._is_test_runner_command(cmd, shell=shell) is (
        expected == "test_execution"
    )


def test_g2_paired_positive_and_negative_controls_all_seven_categories(
    tmp_path: Path,
):
    """G2: paired positive/negative controls across all 7 categories + unknown proc + unavailable observer."""
    import http.client
    import urllib.request

    from review_sensei.provider_usage import (
        admit_provider_usage,
        new_usage_route,
        observe_usage_route,
    )
    from tests.support.synthetic_knowledge import commit, init

    run_dir = tmp_path / "cell"
    run_dir.mkdir()
    (run_dir / "immutable.json").write_bytes(b"{}\n")
    repo = init(tmp_path / "service_repo")
    commit(repo, {"checks/check_retry.py": "print('ok')\n"})

    # 1. File inspection (POSITIVE): real `git ls-tree ... :(literal)checks/check_retry.py`
    #    MUST count 0 test executions and >=1 git_read!
    with q5._monitor_readback_effects(run_dir, extra_watch_dirs=(repo,)) as (
        c_git,
        eff_git,
    ):
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "ls-tree",
                "-rz",
                "HEAD",
                "--",
                ":(literal)checks/check_retry.py",
            ],
            check=True,
            capture_output=True,
        )
        assert b"checks/check_retry.py" in proc.stdout
    assert eff_git == {
        "dispatches": 0,
        "charges": 0,
        "tests": 0,
        "approvals": 0,
        "writes": 0,
    }
    assert c_git["git_reads"] == 1
    assert c_git["test_invocations"] == 0
    assert c_git["unknown_commands"] == 0
    assert c_git["observer_available"] is True

    # 2. Real test execution (NEGATIVE): python3 -IB checks/check_retry.py & -m unittest
    with q5._monitor_readback_effects(run_dir) as (c_test, eff_test):
        subprocess.run(
            [sys.executable, "-IB", str(repo / "checks" / "check_retry.py")],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [sys.executable, "-m", "unittest", "--help"],
            check=True,
            capture_output=True,
        )
    assert eff_test["tests"] == 2
    assert c_test["git_reads"] == 0

    # 3. New review / model dispatch (NEGATIVE): loopback Ollama request
    with q5._LoopbackOllamaServer() as server:
        with q5._monitor_readback_effects(run_dir, server=server) as (
            _c_disp,
            eff_disp,
        ):
            req = urllib.request.Request(
                f"{server.base_url}/generate",
                data=b'{"model":"synthetic:1","prompt":"hi"}',
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                resp.read()
    assert eff_disp["dispatches"] >= 1

    # 4. Publication (NEGATIVE): direct HTTPConnection.request
    with q5._LoopbackOllamaServer() as server:
        host, port = server._server.server_address[:2]  # type: ignore[union-attr]
        with q5._monitor_readback_effects(run_dir, server=server) as (c_pub, eff_pub):
            conn = http.client.HTTPConnection(host, port, timeout=5)
            try:
                conn.request(
                    "POST",
                    "/api/generate",
                    body=b'{"model":"synthetic:1","prompt":"publish"}',
                    headers={"Content-Type": "application/json"},
                )
                conn.getresponse().read()
            finally:
                conn.close()
    assert c_pub["publications"] >= 1
    assert eff_pub["dispatches"] >= 1

    # 5. Charge (NEGATIVE): recorded provider usage event via real capture_provider_usage
    class _UsageProviderStub:
        name = "ollama"

        def complete(self) -> None:
            return None

    with q5._monitor_readback_effects(run_dir) as (_c_chg, eff_chg):
        usage_route = new_usage_route(_UsageProviderStub(), "synthetic:1")
        with observe_usage_route(usage_route):
            admit_provider_usage(usage_route)
    assert eff_chg["charges"] >= 1

    # 6. Approval (NEGATIVE): approval surface flagged
    with q5._monitor_readback_effects(run_dir) as (c_app, eff_app):
        c_app["approvals"] += 1
    assert eff_app["approvals"] == 1

    # 7. Workspace / external write (NEGATIVE): writing inside extra_watch_dirs (workspace)
    ext_ws = tmp_path / "external_workspace"
    ext_ws.mkdir()
    (ext_ws / "tracked.py").write_bytes(b"x = 1\n")
    with q5._monitor_readback_effects(run_dir, extra_watch_dirs=(ext_ws,)) as (
        _c_wr,
        eff_wr,
    ):
        (ext_ws / "mutated_outside.py").write_bytes(b"x = 2\n")
    assert eff_wr["writes"] == 1

    # 8. Unknown subprocess command (NEGATIVE): recorded & never silently ignored
    with q5._monitor_readback_effects(run_dir) as (c_unk, eff_unk):
        subprocess.run(
            ["git", "-C", str(repo), "config", "--list"],
            check=True,
            capture_output=True,
        )
    assert c_unk["unknown_commands"] == 1
    assert c_unk["git_reads"] == 0
    assert eff_unk["tests"] == 0

    # 9. Unavailable observer (NEGATIVE): unreadable/missing journal or run_dir
    with q5._monitor_readback_effects(
        run_dir, journal_path=tmp_path / "missing_journal.sqlite"
    ) as (c_unavail, _eff_unavail):
        pass
    assert c_unavail["observer_available"] is False


@pytest.mark.parametrize(
    ("phase", "override_kind", "expected_reason"),
    [
        ("replay", ("effect", "dispatches"), "nonzero_replay_effects"),
        ("replay", ("effect", "charges"), "nonzero_replay_effects"),
        ("replay", ("effect", "tests"), "nonzero_replay_effects"),
        ("replay", ("effect", "approvals"), "nonzero_replay_effects"),
        ("replay", ("effect", "writes"), "nonzero_replay_effects"),
        ("restart", ("effect", "dispatches"), "nonzero_restart_effects"),
        ("restart", ("effect", "charges"), "nonzero_restart_effects"),
        ("restart", ("effect", "tests"), "nonzero_restart_effects"),
        ("restart", ("effect", "approvals"), "nonzero_restart_effects"),
        ("restart", ("effect", "writes"), "nonzero_restart_effects"),
        ("replay", ("observer", "unavailable"), "replay_observer_unavailable"),
        ("replay", ("observer", "unknown"), "replay_unknown_subprocess"),
        ("restart", ("observer", "unavailable"), "restart_observer_unavailable"),
        ("restart", ("observer", "unknown"), "restart_unknown_subprocess"),
    ],
)
def test_g2_any_injected_replay_or_restart_effect_blocks_proof_emission(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
    override_kind: tuple[str, str],
    expected_reason: str,
):
    """G2: any injected effect, unavailable observer, or unknown command prevents proof emission."""
    import json

    kwargs: dict[str, Any] = {"preexisting_proof": True}
    kind, target = override_kind
    if kind == "effect":
        eff = {
            "dispatches": 0,
            "charges": 0,
            "tests": 0,
            "approvals": 0,
            "writes": 0,
            target: 1,
        }
        kwargs[f"{phase}_effects_override"] = eff
    else:
        obs = (
            {
                "available": False,
                "git_reads": 0,
                "unknown_commands": 0,
                "publications": 0,
            }
            if target == "unavailable"
            else {
                "available": True,
                "git_reads": 1,
                "unknown_commands": 1,
                "publications": 0,
            }
        )
        kwargs[f"{phase}_observer_override"] = obs

    code, proof_path, report_path, _ = _run_mocked_qualification_main(
        tmp_path / f"{phase}_{kind}_{target}", monkeypatch, **kwargs
    )
    assert code == 1
    assert not proof_path.exists()
    rep = json.loads(report_path.read_text(encoding="utf-8"))
    assert rep["status"] == "failed"
    assert rep["proof_written"] is False
    assert any(expected_reason in reason for reason in rep["failure_reasons"])


# ---------------------------------------------------------------------------
# Section 8: Real per-scenario measurements (wall_ms, peak_bytes, disk_bytes)
# ---------------------------------------------------------------------------


def test_section8_isolated_scenario_state_and_rollback_measurement_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Section 8: real integer measurements populated, documented, and rollback-tolerant of timing jitter."""
    import json

    full_blobs = {
        ("gateway", "retry_gateway.py"): b"def gateway_invoke(): return 1\n",
        ("service", "docs/runbook.md"): b"# Runbook\n" + (b"x" * 2048),
        ("service", "retry_service.py"): b"def service_invoke(): return 1\n",
    }
    selected_blobs = {
        ("gateway", "retry_gateway.py"): b"def gateway_invoke(): return 1\n",
        ("service", "retry_service.py"): b"def service_invoke(): return 1\n",
    }
    st_disk = q5._write_measured_scenario_state(
        tmp_path / "st_state", blobs=full_blobs, audit_out=None
    )
    in_disk = q5._write_measured_scenario_state(
        tmp_path / "in_state", blobs=selected_blobs, audit_out=None
    )
    assert st_disk > in_disk > 0

    # Rollback allows volatile wall_ms/peak_bytes jitter while still rejecting disk_bytes drift.
    sample = _sample_complete_row()
    st_obs = sample["standalone"]
    assert q5._rollback_observations_equivalent(
        st_obs,
        {
            **st_obs,
            "wall_ms": st_obs["wall_ms"] + 15,
            "peak_bytes": st_obs["peak_bytes"] + 512,
        },
    )
    assert not q5._rollback_observations_equivalent(
        st_obs, {**st_obs, "disk_bytes": st_obs["disk_bytes"] + 1}
    )

    code, proof_path, report_path, _ = _run_mocked_qualification_main(
        tmp_path / "measured_report", monkeypatch
    )
    assert code == 0
    assert proof_path.is_file()
    rep = json.loads(report_path.read_text(encoding="utf-8"))
    assert rep["measurement_methodology"]["samples"] == q5.MEASUREMENT_SAMPLES
    row_sum = rep["rows_summary"][0]
    assert row_sum["standalone_wall_ms"] == 1250
    assert row_sum["integrated_wall_ms"] == 1180
    assert row_sum["standalone_peak_bytes"] == 740000
    assert row_sum["integrated_peak_bytes"] == 730000
    assert row_sum["standalone_disk_bytes"] == 6400
    assert row_sum["integrated_disk_bytes"] == 1400
    assert row_sum["replay_git_reads"] == 4
    assert row_sum["restart_git_reads"] == 5
    assert row_sum["replay_unknown_commands"] == 0
    assert row_sum["restart_unknown_commands"] == 0


def test_rs_7bf156_popen_executable_override_and_git_config_env_fail_closed(
    tmp_path: Path,
):
    """RS-7BF156: Popen executable= overrides and git --config-env must never masquerade as git_read."""
    import shutil

    from tests.support.synthetic_knowledge import commit, init

    repo = init(tmp_path / "repo")
    commit(repo, {"checks/check_retry.py": "print('ok')\n"})
    run_dir = tmp_path / "cell"
    run_dir.mkdir()

    # Classifier-level checks for --config-env (both forms) and executable overrides.
    assert (
        q5._classify_subprocess_command(
            ["git", "--config-env=core.fsmonitor=EVIL", "status"]
        )
        == "unknown"
    )
    assert (
        q5._classify_subprocess_command(
            ["git", "--config-env", "core.fsmonitor=EVIL", "status"]
        )
        == "unknown"
    )
    assert (
        q5._classify_subprocess_command(
            ["git", "-c", "pass"], executable=sys.executable
        )
        == "test_execution"
    )
    assert (
        q5._classify_subprocess_command(
            ["git", "ls-tree", "HEAD"], executable="/bin/echo"
        )
        == "unknown"
    )
    assert (
        q5._classify_subprocess_command(
            ["git", "ls-tree", "HEAD"], executable="/tmp/unverified/git"
        )
        == "unknown"
    )

    # Monitor-level check 1: Popen(..., executable=sys.executable) spoofing argv[0]="git"
    with q5._monitor_readback_effects(run_dir) as (c_py, eff_py):
        subprocess.run(
            ["git", "-c", "pass"],
            executable=sys.executable,
            check=True,
            capture_output=True,
        )
    assert eff_py["tests"] == 1
    assert c_py["git_reads"] == 0

    # Monitor-level check 2: Popen(..., executable="/bin/echo") spoofing argv[0]="git"
    echo_bin = shutil.which("echo")
    if echo_bin:
        with q5._monitor_readback_effects(run_dir) as (c_echo, eff_echo):
            subprocess.run(
                ["git", "ls-tree", "HEAD"],
                executable=echo_bin,
                check=True,
                capture_output=True,
            )
        assert c_echo["unknown_commands"] == 1
        assert c_echo["git_reads"] == 0
        assert eff_echo["tests"] == 0

    # Monitor-level check 3: git --config-env=... is refused as unknown, not git_read
    with q5._monitor_readback_effects(run_dir) as (c_cfg, eff_cfg):
        subprocess.run(
            ["git", "--config-env=core.autocrlf=HOME", "-C", str(repo), "status"],
            capture_output=True,
        )
    assert c_cfg["unknown_commands"] == 1
    assert c_cfg["git_reads"] == 0
    assert eff_cfg["tests"] == 0

    # Monitor-level positive control: verified system git executable still counts as git_read
    git_bin = shutil.which("git")
    assert git_bin is not None
    with q5._monitor_readback_effects(run_dir) as (c_ok, eff_ok):
        subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "ls-tree",
                "-rz",
                "HEAD",
                "--",
                ":(literal)checks/check_retry.py",
            ],
            executable=git_bin,
            check=True,
            capture_output=True,
        )
    assert c_ok["git_reads"] == 1
    assert c_ok["unknown_commands"] == 0
    assert eff_ok["tests"] == 0


def test_rs_c70aaa_manifest_exact_allowlist_and_bounded_reads_all_platforms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """RS-C70AAA: exact 5-file manifest allowlist, aggregate budget, and bounded non-O_NOFOLLOW reads."""
    import hashlib
    import json

    # 1. Extra unexpected manifest file (even with valid sha256) MUST be rejected.
    exp_extra = _build_g1_shared_export(tmp_path / "extra_member")
    extra_bytes = b'{"unexpected":true}\n'
    (exp_extra["export_dir"] / "extra.json").write_bytes(extra_bytes)
    man = json.loads(
        (exp_extra["export_dir"] / "manifest.json").read_text(encoding="utf-8")
    )
    man["files"]["extra.json"] = hashlib.sha256(extra_bytes).hexdigest()
    (exp_extra["export_dir"] / "manifest.json").write_bytes(
        q5.canonical_bytes(man) + b"\n"
    )
    with pytest.raises(q5.WorkerCodeError) as exc_extra:
        q5._load_shared_export_dir(exp_extra["export_dir"])
    assert exc_extra.value.code == "shared_snapshot_mismatch"

    # 2. Missing roots.json from manifest files allowlist MUST be rejected.
    exp_missing = _build_g1_shared_export(tmp_path / "missing_roots_member")
    man2 = json.loads(
        (exp_missing["export_dir"] / "manifest.json").read_text(encoding="utf-8")
    )
    man2["files"].pop("roots.json")
    (exp_missing["export_dir"] / "manifest.json").write_bytes(
        q5.canonical_bytes(man2) + b"\n"
    )
    with pytest.raises(q5.WorkerCodeError) as exc_miss:
        q5._load_shared_export_dir(exp_missing["export_dir"])
    assert exc_miss.value.code == "shared_snapshot_mismatch"

    # 3. Oversized file refusal on BOTH O_NOFOLLOW and fallback (no O_NOFOLLOW) paths,
    #    proving Path.read_bytes() is never called unconditionally.
    big_file = tmp_path / "oversized.json"
    big_file.write_bytes(b"x" * 128)
    with pytest.raises(q5.WorkerCodeError) as exc_big:
        q5._read_bounded_regular_file(big_file, limit=64)
    assert exc_big.value.code == "shared_snapshot_mismatch"

    monkeypatch.delattr(os, "O_NOFOLLOW", raising=False)
    monkeypatch.setattr(
        Path,
        "read_bytes",
        lambda _self: (_ for _ in ()).throw(
            AssertionError("unbounded Path.read_bytes must not be called")
        ),
    )
    assert q5._read_bounded_regular_file(big_file, limit=256) == b"x" * 128
    with pytest.raises(q5.WorkerCodeError) as exc_big_fallback:
        q5._read_bounded_regular_file(big_file, limit=64)
    assert exc_big_fallback.value.code == "shared_snapshot_mismatch"

    # 4. RS-3A5E22: Aggregate byte budget refusal strictly above manifest and any
    #    single member size but 1 byte below combined size, plus exact combined size succeeds!
    exp_budget = _build_g1_shared_export(tmp_path / "aggregate_budget")
    exp_root = exp_budget["export_dir"]
    manifest_sz = (exp_root / "manifest.json").stat().st_size
    member_sizes = [
        (exp_root / name).stat().st_size for name in q5.SHARED_EXPORT_REQUIRED_FILES
    ]
    total_sz = manifest_sz + sum(member_sizes)
    largest_single = max(manifest_sz, *member_sizes)
    assert total_sz - 1 > largest_single

    monkeypatch.setattr(q5, "MAX_SHARED_EXPORT_TOTAL_BYTES", total_sz - 1)
    with pytest.raises(q5.WorkerCodeError) as exc_budget:
        q5._load_shared_export_dir(exp_root)
    assert exc_budget.value.code == "shared_snapshot_mismatch"

    monkeypatch.setattr(q5, "MAX_SHARED_EXPORT_TOTAL_BYTES", total_sz)
    loaded_exact = q5._load_shared_export_dir(exp_root)
    assert (
        loaded_exact["grant"]["snapshot_digest"]
        == exp_budget["grant"]["snapshot_digest"]
    )


@pytest.mark.skipif(os.name != "posix", reason="DispatchJournal requires POSIX")
def test_rs_b22136_api_measurement_windows_cover_equivalent_operations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """RS-B22136: both standalone & integrated API windows include prompt, sanitize/privacy, pack, prep & dispatch."""
    import hashlib
    import tracemalloc

    import review_sensei.request_packing as rp
    import review_sensei.sanitization as san_mod
    import review_sensei.transport_intent as ti_mod
    import review_sensei.workspace_checkpoint.local_session as ls_mod
    from review_sensei.llm_routing import NativeTransportPolicy, TransportRequest
    from review_sensei.providers.ollama import OllamaProvider
    from review_sensei.transport_intent import DispatchJournal
    from tests.support.synthetic_knowledge import commit, fact, init, projection

    work = tmp_path.resolve()
    repo = init(work / "app")
    pin = commit(repo, {"retry_service.py": "def service_invoke(): return 1\n"})
    roots = {"app": repo}
    paths = {"app": ["retry_service.py"]}
    policy_dig = "2" * 64
    snap_doc, snap_grant = projection(
        [pin],
        [fact(repo, "retry_service.py", "symbol", "service_invoke")],
        paths,
        policy_digest=policy_dig,
    )
    snap_grant["scope_digest"] = q5.canonical_digest(paths)
    snap_doc["scope_digest"] = snap_grant["scope_digest"]
    snap_doc.pop("digest", None)
    snap_doc["digest"] = q5.canonical_digest(snap_doc)
    snap_grant["snapshot_digest"] = snap_doc["digest"]
    snap_bytes = q5.canonical_bytes(snap_doc)
    blobs = {("app", "retry_service.py"): b"def service_invoke(): return 1\n"}

    observed_tracing: dict[str, list[bool]] = {
        "prompt": [],
        "sanitize": [],
        "pack": [],
        "intent_digest": [],
        "evidence_binding": [],
        "grant_fence": [],
        "dispatch": [],
    }

    orig_prompt = q5._build_review_prompt
    orig_san = san_mod.sanitize_primary_request
    orig_pack = rp.pack_primary
    orig_idig = rp.primary_intent_digest
    orig_ev = ls_mod.prepare_native_evidence_binding
    orig_fence = ti_mod.DispatchGrantFence
    orig_disp = rp.dispatch_primary

    def spy_prompt(*a: Any, **k: Any):
        observed_tracing["prompt"].append(tracemalloc.is_tracing())
        return orig_prompt(*a, **k)

    def spy_san(*a: Any, **k: Any):
        observed_tracing["sanitize"].append(tracemalloc.is_tracing())
        return orig_san(*a, **k)

    def spy_pack(*a: Any, **k: Any):
        observed_tracing["pack"].append(tracemalloc.is_tracing())
        return orig_pack(*a, **k)

    def spy_idig(*a: Any, **k: Any):
        observed_tracing["intent_digest"].append(tracemalloc.is_tracing())
        return orig_idig(*a, **k)

    def spy_ev(*a: Any, **k: Any):
        observed_tracing["evidence_binding"].append(tracemalloc.is_tracing())
        return orig_ev(*a, **k)

    class _SpyGrantFence(orig_fence):  # type: ignore[valid-type, misc]
        def __init__(self, *a: Any, **k: Any) -> None:
            observed_tracing["grant_fence"].append(tracemalloc.is_tracing())
            super().__init__(*a, **k)

    def spy_disp(*a: Any, **k: Any):
        observed_tracing["dispatch"].append(tracemalloc.is_tracing())
        return orig_disp(*a, **k)

    monkeypatch.setattr(q5, "_build_review_prompt", spy_prompt)
    monkeypatch.setattr(san_mod, "sanitize_primary_request", spy_san)
    monkeypatch.setattr(rp, "pack_primary", spy_pack)
    monkeypatch.setattr(rp, "primary_intent_digest", spy_idig)
    monkeypatch.setattr(ls_mod, "prepare_native_evidence_binding", spy_ev)
    monkeypatch.setattr(ti_mod, "DispatchGrantFence", _SpyGrantFence)
    monkeypatch.setattr(rp, "dispatch_primary", spy_disp)

    with q5._LoopbackOllamaServer() as server:
        provider = OllamaProvider(
            base_url=server.base_url, model="synthetic:1", max_output_tokens=128
        )
        # 1. Standalone API window
        _, st_ns, st_pk = q5._run_standalone_api_review("amplified", blobs, provider)
        assert st_ns > 0 and st_pk > 0
        assert observed_tracing["prompt"] == [True]
        assert observed_tracing["sanitize"] == [True]
        assert observed_tracing["pack"] == [True]
        assert observed_tracing["dispatch"] == [True]

        # 2. Integrated API window
        jdir = work / "priv_j"
        jdir.mkdir(mode=0o700)
        jdir.chmod(0o700)
        task_hex = q5.canonical_digest(["task", "amplified", "api"])
        req_hex = q5.canonical_digest(["request", "amplified"])
        journal = DispatchJournal.create(
            jdir / "dispatch.sqlite",
            task=task_hex,
            max_calls=4,
            max_input_bytes=128 * 1024,
            max_output_bytes=128 * 1024,
        )
        t_req = TransportRequest(
            provider="ollama",
            model="synthetic:1",
            transport="api",
            endpoint_profile="local-loopback",
            origin="operator",
            options=(("max_output_tokens", 128),),
            required=("complete-text",),
        )
        t_policy = NativeTransportPolicy(
            t_req, provider.endpoint, frozenset({"complete-text"})
        )
        route_digest = t_policy.resolve(t_req)
        privacy = q5._PrivacyAdapter(canaries=("synthetic-opaque-canary",))
        sel_bytes = q5.canonical_bytes({"selected": ["app:retry_service.py"]})
        sel_digest = hashlib.sha256(sel_bytes).hexdigest()

        _, _, _, _, _, in_ns, in_pk = q5._run_integrated_api_review(
            "amplified",
            blobs,
            provider,
            privacy=privacy,
            journal=journal,
            t_policy=t_policy,
            t_req=t_req,
            route_digest=route_digest,
            task_hex=task_hex,
            request_hex=req_hex,
            snap_bytes=snap_bytes,
            snap_grant=snap_grant,
            cand_roots=roots,
            selection_bytes=sel_bytes,
            selection_digest=sel_digest,
            approved_policy=policy_dig,
        )
        assert in_ns > 0 and in_pk > 0
        assert observed_tracing["prompt"] == [True, True]
        assert observed_tracing["pack"] == [True, True]
        assert observed_tracing["intent_digest"] == [True]
        assert observed_tracing["evidence_binding"] == [True]
        assert observed_tracing["grant_fence"] == [True]
        assert observed_tracing["dispatch"] == [True, True]


def test_rs_27868e_disk_bytes_includes_persisted_native_audit_cache(tmp_path: Path):
    """RS-27868E: persisted audit.cache inside measured_state is preserved and reflected in disk_bytes."""
    state_dir = tmp_path / "measured_state"
    state_dir.mkdir()
    blobs = {("gateway", "retry_gateway.py"): b"def gateway_invoke(): return 1\n"}

    cache_file = state_dir / "audit.cache"
    cache_file.write_bytes(b"{" + (b"a" * 500) + b"}")
    size_small_cache = q5._write_measured_scenario_state(
        state_dir,
        blobs=blobs,
        audit_out=None,
        preserve_names=frozenset({"audit.cache"}),
    )
    assert cache_file.is_file()

    # Grow persisted cache by 2048 bytes -> disk_bytes MUST grow by the exact 2048-byte delta.
    cache_file.write_bytes(cache_file.read_bytes() + (b"b" * 2048))
    size_larger_cache = q5._write_measured_scenario_state(
        state_dir,
        blobs=blobs,
        audit_out=None,
        preserve_names=frozenset({"audit.cache"}),
    )
    assert size_larger_cache - size_small_cache == 2048


def test_rs_07479f_git_child_env_path_and_relative_cwd_executable_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """RS-07479F: dangerous Git/loader env overrides, poisoned PATH, and relative cwd overrides fail closed."""
    from tests.support.synthetic_knowledge import commit, init

    repo = init(tmp_path / "repo")
    commit(repo, {"checks/check_retry.py": "print('ok')\n"})
    run_dir = tmp_path / "cell"
    run_dir.mkdir()
    base_env = {"PATH": os.environ.get("PATH", os.defpath)}

    # 0. Ambient runner env vars (e.g. GitHub Actions GIT_CONFIG_COUNT=1) MUST NOT break
    #    default env=None classification when the child inherits parent env untouched.
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_PARAMETERS", "'safe.directory=*'")
    assert q5._classify_subprocess_command(["git", "status"], env=None) == "git_read"

    # 1. Safe ReviewSensei git env (GIT_CONFIG_GLOBAL=/dev/null, GIT_CONFIG_NOSYSTEM=1) -> git_read
    safe_git_env = {
        **base_env,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_ALLOW_PROTOCOL": "",
    }
    assert (
        q5._classify_subprocess_command(["git", "status"], env=safe_git_env)
        == "git_read"
    )
    # Windows mixed-case "Path" key with trusted PATH must also work cleanly
    assert (
        q5._classify_subprocess_command(
            ["git", "status"], env={"Path": base_env["PATH"]}
        )
        == "git_read"
    )

    # 2. Dangerous env overrides MUST classify as unknown (never git_read)
    for bad_key, bad_val in (
        ("GIT_CONFIG_PARAMETERS", "'core.fsmonitor=/bin/evil'"),
        ("GIT_CONFIG_GLOBAL", "/tmp/evil.gitconfig"),
        ("GIT_CONFIG_COUNT", "1"),
        ("GIT_EXEC_PATH", "/tmp/evil_git_exec"),
        ("GIT_TEMPLATE_DIR", "/tmp/evil_templates"),
        ("GIT_SSH_COMMAND", "/bin/evil"),
        ("GIT_ASKPASS", "/bin/evil"),
        ("GIT_EXTERNAL_DIFF", "/bin/evil"),
        ("GIT_PAGER", "/bin/evil"),
        ("LD_PRELOAD", "/tmp/evil.so"),
        ("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib"),
    ):
        assert (
            q5._classify_subprocess_command(
                ["git", "status"], env={**base_env, bad_key: bad_val}
            )
            == "unknown"
        ), f"expected {bad_key} to be refused"

    # 3. Poisoned child PATH (both PATH and Windows-style Path casing) pointing `git`
    #    to a fake binary (with PATHEXT-discoverable .cmd on Windows) -> unknown
    fake_bin_dir = tmp_path / "fake_bin"
    fake_bin_dir.mkdir()
    if os.name == "nt":
        fake_git = fake_bin_dir / "git.cmd"
        fake_git.write_bytes(b"@echo fake\r\n")
    else:
        fake_git = fake_bin_dir / "git"
        fake_git.write_bytes(b"#!/bin/sh\necho fake\n")
        fake_git.chmod(0o755)
    poisoned_path = f"{fake_bin_dir}{os.pathsep}{base_env['PATH']}"
    poisoned_env = {"PATH": poisoned_path}
    assert (
        q5._classify_subprocess_command(["git", "status"], env=poisoned_env)
        == "unknown"
    )
    assert (
        q5._classify_subprocess_command(["git", "status"], env={"Path": poisoned_path})
        == "unknown"
    )
    # Duplicate PATH/Path keys MUST fail closed as unknown
    assert (
        q5._classify_subprocess_command(
            ["git", "status"], env={"PATH": base_env["PATH"], "Path": base_env["PATH"]}
        )
        == "unknown"
    )

    # 4. Relative executable resolved against child cwd -> untrusted ./git is unknown
    assert (
        q5._classify_subprocess_command(
            ["git", "ls-tree", "HEAD"], executable="./git", cwd=fake_bin_dir
        )
        == "unknown"
    )

    # 5. Monitor-level check with poisoned PATH and dangerous env var
    if os.name == "posix":
        with q5._monitor_readback_effects(run_dir) as (c_env, eff_env):
            subprocess.run(
                ["git", "-C", str(repo), "status"],
                env={**base_env, "GIT_PAGER": "cat"},
                capture_output=True,
            )
            subprocess.run(
                ["git", "ls-tree", "HEAD"],
                env=poisoned_env,
                capture_output=True,
            )
            subprocess.run(
                ["git", "ls-tree", "HEAD"],
                executable="./git",
                cwd=fake_bin_dir,
                capture_output=True,
            )
        assert c_env["unknown_commands"] == 3
        assert c_env["git_reads"] == 0
        assert eff_env["tests"] == 0

        # Monitor-level positive control with safe ReviewSensei git env
        git_bin = shutil.which("git")
        assert git_bin is not None
        with q5._monitor_readback_effects(run_dir) as (c_safe, eff_safe):
            subprocess.run(
                [git_bin, "-C", str(repo), "rev-parse", "HEAD"],
                env=safe_git_env,
                check=True,
                capture_output=True,
            )
        assert c_safe["git_reads"] == 1
        assert c_safe["unknown_commands"] == 0
        assert eff_safe["tests"] == 0


def test_rs_7f9add_rejects_regular_dot_git_file_redirect(tmp_path: Path):
    """RS-7F9ADD: _load_shared_export_dir rejects regular .git file redirects (`gitdir: /outside`)."""
    import shutil

    exp = _build_g1_shared_export(tmp_path / "gitdir_redirect_export")
    app_repo = exp["export_dir"] / "repos" / "app"
    outside_git = tmp_path / "outside_git_meta"
    shutil.move(str(app_repo / ".git"), str(outside_git))
    (app_repo / ".git").write_text(f"gitdir: {outside_git}\n", encoding="utf-8")

    with pytest.raises(q5.WorkerCodeError) as exc_info:
        q5._load_shared_export_dir(exp["export_dir"])
    assert exc_info.value.code == "shared_snapshot_mismatch"


def test_rs_610e0f_explicit_projection_must_match_manifest_bound_export_projection_in_full(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """RS-610E0F: explicit --projection with same snapshot_digest but altered readers/extractions is rejected."""
    exp = _build_g1_shared_export(tmp_path / "full_proj_match")

    # 1. Altered readers with identical snapshot_digest MUST raise projection_export_mismatch
    altered_readers = copy.deepcopy(exp["projection"])
    altered_readers["readers"]["qa-sensei"] = "incomplete"
    with pytest.raises(ValueError, match="projection_export_mismatch"):
        _run_mocked_qualification_main(
            tmp_path / "altered_readers",
            monkeypatch,
            projection_override=altered_readers,
            shared_export_dir=exp["export_dir"],
        )

    # 2. Altered extractions with identical snapshot_digest MUST raise projection_export_mismatch
    altered_extractions = copy.deepcopy(exp["projection"])
    altered_extractions["extractions"] = 2
    with pytest.raises(ValueError, match="projection_export_mismatch"):
        _run_mocked_qualification_main(
            tmp_path / "altered_extractions",
            monkeypatch,
            projection_override=altered_extractions,
            shared_export_dir=exp["export_dir"],
        )

    # 3. Tampered export/projection.json vs manifest.json MUST raise projection_export_mismatch
    exp_tampered = _build_g1_shared_export(tmp_path / "tampered_export_proj")
    (exp_tampered["export_dir"] / "projection.json").write_bytes(
        (exp_tampered["export_dir"] / "projection.json").read_bytes() + b" "
    )
    with pytest.raises(ValueError, match="projection_export_mismatch"):
        _run_mocked_qualification_main(
            tmp_path / "tampered_proj_run",
            monkeypatch,
            shared_export_dir=exp_tampered["export_dir"],
            omit_projection_arg=True,
        )


def test_rs_4c4fa8_write_measured_state_clean_existing_false_skips_rmtree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """RS-4C4FA8: clean_existing=False does not invoke shutil.rmtree inside the timed write."""
    state_dir = tmp_path / "fresh_state"
    state_dir.mkdir()
    monkeypatch.setattr(
        q5.shutil,
        "rmtree",
        lambda *_a, **_k: (_ for _ in ()).throw(
            AssertionError("rmtree must not run inside timed write")
        ),
    )
    size = q5._write_measured_scenario_state(
        state_dir,
        blobs={("gateway", "retry_gateway.py"): b"x = 1\n"},
        audit_out=None,
        clean_existing=False,
    )
    assert size > 0


def test_rs_51d6fe_rejects_git_commondir_alternates_and_metadata_symlinks(
    tmp_path: Path,
):
    """RS-51D6FE: reject .git/commondir, .git/objects/info/alternates, and .git metadata symlinks."""
    # 1. .git/commondir escape
    exp_cd = _build_g1_shared_export(tmp_path / "commondir_export")
    (exp_cd["export_dir"] / "repos" / "app" / ".git" / "commondir").write_text(
        "../../outside\n", encoding="utf-8"
    )
    with pytest.raises(q5.WorkerCodeError) as exc_cd:
        q5._load_shared_export_dir(exp_cd["export_dir"])
    assert exc_cd.value.code == "shared_snapshot_mismatch"

    # 2. .git/objects/info/alternates escape
    exp_alt = _build_g1_shared_export(tmp_path / "alternates_export")
    info_dir = exp_alt["export_dir"] / "repos" / "app" / ".git" / "objects" / "info"
    info_dir.mkdir(parents=True, exist_ok=True)
    (info_dir / "alternates").write_text("/outside/objects\n", encoding="utf-8")
    with pytest.raises(q5.WorkerCodeError) as exc_alt:
        q5._load_shared_export_dir(exp_alt["export_dir"])
    assert exc_alt.value.code == "shared_snapshot_mismatch"

    # 3. Symlinked .git/config metadata entry
    if hasattr(os, "symlink"):
        exp_sym = _build_g1_shared_export(tmp_path / "git_config_symlink")
        outside_cfg = tmp_path / "outside_config"
        cfg_path = exp_sym["export_dir"] / "repos" / "app" / ".git" / "config"
        outside_cfg.write_bytes(cfg_path.read_bytes())
        cfg_path.unlink()
        cfg_path.symlink_to(outside_cfg)
        with pytest.raises(q5.WorkerCodeError) as exc_sym:
            q5._load_shared_export_dir(exp_sym["export_dir"])
        assert exc_sym.value.code == "shared_snapshot_mismatch"


def test_rs_e2c107_manifest_sha256_pin_verified_before_loading_members_and_forwarded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """RS-E2C107: worker verifies expected_manifest_sha256 before loading members & orchestrator forwards it."""
    import hashlib

    exp = _build_g1_shared_export(tmp_path / "pinned_export")
    exp_dir = exp["export_dir"]
    manifest_sha = hashlib.sha256((exp_dir / "manifest.json").read_bytes()).hexdigest()

    # 1. Exact manifest SHA-256 succeeds
    loaded = q5._load_shared_export_dir(exp_dir, expected_manifest_sha256=manifest_sha)
    assert loaded["manifest_sha256"] == manifest_sha

    # 2. Mismatched manifest SHA-256 fails closed BEFORE reading any member files!
    orig_read = q5._read_bounded_regular_file
    read_names: list[str] = []

    def tracking_read(path: Path, *, limit: int = q5.MAX_SHARED_EXPORT_BYTES) -> bytes:
        read_names.append(path.name)
        return orig_read(path, limit=limit)

    monkeypatch.setattr(q5, "_read_bounded_regular_file", tracking_read)
    with pytest.raises(q5.WorkerCodeError) as exc_pin:
        q5._load_shared_export_dir(exp_dir, expected_manifest_sha256="0" * 64)
    assert exc_pin.value.code == "shared_snapshot_mismatch"
    assert read_names == ["manifest.json"]
    monkeypatch.setattr(q5, "_read_bounded_regular_file", orig_read)

    # 3. Orchestrator forwards --expected-shared-export-manifest-sha256 to integrated worker
    captured_integrated_args: list[str] = []
    out_dir = tmp_path / "forward_check"
    out_dir.mkdir()
    rev_whl = out_dir / "review_sensei-0.9.12-py3-none-any.whl"
    core_whl = out_dir / "sensei_core-0.1.0-py3-none-any.whl"
    rev_whl.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    core_whl.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    row = _sample_complete_row(route="offline", scenario="amplified")
    man_path = out_dir / "scenario_manifest.json"
    man_path.write_text(
        q5.canonical_bytes(
            {
                "scenarios": {
                    "amplified": {
                        "inputs": row["inputs"],
                        "input_digest": row["standalone"]["input_digest"],
                    }
                }
            }
        ).decode("ascii"),
        encoding="utf-8",
    )
    builds_path = out_dir / "builds.json"
    builds_path.write_text(
        q5.canonical_bytes(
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
        ).decode("ascii"),
        encoding="utf-8",
    )

    def stop_on_integrated(_py, worker_kind, extra_args, *, cwd):
        if worker_kind == "integrated":
            captured_integrated_args.extend(extra_args)
            raise RuntimeError("captured_integrated_args")
        return {"env": {}, "cells": {}}

    monkeypatch.setattr(q5, "_python_minor", lambda _p: "3.14")
    monkeypatch.setattr(q5, "_invoke_isolated_worker", stop_on_integrated)
    with pytest.raises(RuntimeError, match="captured_integrated_args"):
        q5.main(
            [
                "--scenario-manifest",
                str(man_path),
                "--builds",
                str(builds_path),
                "--shared-export-dir",
                str(exp_dir),
                "--standalone-python",
                sys.executable,
                "--integrated-python",
                sys.executable,
                "--review-wheel",
                str(rev_whl),
                "--core-wheel",
                str(core_whl),
                "--scenarios",
                "amplified",
                "--routes",
                "offline",
                "--out-rows",
                str(out_dir / "rows.json"),
                "--out-proof",
                str(out_dir / "proof.json"),
                "--out-report",
                str(out_dir / "report.json"),
            ]
        )
    idx = captured_integrated_args.index("--expected-shared-export-manifest-sha256")
    assert captured_integrated_args[idx + 1] == manifest_sha
