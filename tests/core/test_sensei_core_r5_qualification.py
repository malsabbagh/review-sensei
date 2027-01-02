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
            return {
                "env": good_st_env,
                "cells": {
                    "offline:amplified": {
                        "observation": row["standalone"],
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
                        "replay": dict(zero_eff),
                        "replay_verified": True,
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
                    "restart": dict(zero_eff),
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
