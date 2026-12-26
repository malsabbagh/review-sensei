"""Tests for ReviewSensei durable workspace v1 contract and standalone bindings (#867)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from review_sensei.cli import main as cli_main
from review_sensei.configuration import parse_configuration_text
from review_sensei.models import ReviewTransaction
from review_sensei.session.local_ledger import LocalSessionLedger
from review_sensei.session.record import SessionIdentity
from review_sensei.workspace_checkpoint import (
    CONTRACT_VERSION,
    MANAGER_124_FIXTURE_MANIFEST_SHA256,
    PRODUCT_NAME,
    WORKSPACE_LAYOUT_VERSION,
    WORKSPACE_ROOT_FILENAME,
    WorkspaceContractError,
    adopt_local_session,
    canonical_json_bytes,
    derive_run_namespace,
    export_read_only_bundle,
    initialize_workspace_root,
    inspect_workspace_run,
    order_events_causally,
    project_local_session_run,
    rebuild_derived_status,
    reconcile_local_session_workspace,
    render_timeline_markdown,
    resolve_sensei_root,
    review_sensei_capability_matrix,
    rollback_workspace_adoption,
    run_directory,
    sha256_hex,
    validate_artifact_ref,
    validate_capability_matrix,
    validate_checkpoint,
    validate_derived_status,
    validate_run_manifest,
    validate_run_namespace,
    validate_snapshot_record,
    validate_workspace_root_manifest,
    verify_read_only_export,
    write_derived_status_views,
    write_redacted_artifact,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_PIN = (
    REPO_ROOT / "tests" / "fixtures" / "workspace_v1" / "review_contract_pin.json"
)
_MANAGER_124_ENV = os.environ.get("SENSEI_MANAGER_124_CHECKOUT")
MANAGER_124_WORKTREE = Path(_MANAGER_124_ENV) if _MANAGER_124_ENV else None

HEAD_A = "a" * 40
HEAD_B = "b" * 40
BASE_SHA = "1" * 40
NOW_ISO = "2026-12-25T21:00:00Z"


def _seed_local_ledger(
    ledger_root: Path,
    *,
    repository: str = "acme/demo",
    pull_request: int = 7,
    head_sha: str = HEAD_A,
    base_sha: str = BASE_SHA,
    reservation_id: str | None = None,
    last_committed: str | None = "a" * 64,
    commit_transaction: bool = True,
) -> tuple[LocalSessionLedger, SessionIdentity, Path]:
    ledger = LocalSessionLedger(ledger_root)
    identity = SessionIdentity(repository=repository, pull_request=pull_request)
    now = datetime(2026, 12, 25, 21, 0, 0, tzinfo=timezone.utc)
    expires_at = datetime(2027, 1, 25, 21, 0, 0, tzinfo=timezone.utc)
    current = ledger.initialize(identity, now=now, expires_at=expires_at)
    res_id = reservation_id or last_committed or ("7" * 64)
    current = ledger.reserve(
        identity,
        slot="initial",
        reservation_id=res_id,
        expected_generation=current.generation,
        head_sha=head_sha,
        now=now,
    )
    if reservation_id is None and last_committed is not None:
        current = ledger.commit(
            identity,
            reservation_id=res_id,
            expected_generation=current.generation,
            now=now,
        )
    if commit_transaction:
        policy_d = "2" * 64
        config_d = "3" * 64
        evidence_d = "4" * 64
        tx_id = ReviewTransaction.derive_id(
            repository=repository,
            pull_request=pull_request,
            base_sha=base_sha,
            head_sha=head_sha,
            policy_digest=policy_d,
            configuration_digest=config_d,
            evidence_digest=evidence_d,
            reservation_id=res_id,
        )
        tx = ReviewTransaction(
            transaction_id=tx_id,
            repository=repository,
            pull_request=pull_request,
            base_sha=base_sha,
            head_sha=head_sha,
            policy_digest=policy_d,
            configuration_digest=config_d,
            evidence_digest=evidence_d,
            reservation_id=res_id,
            generation=current.generation,
            phase="publication_succeeded" if reservation_id is None else "analysis",
            result_sha256="5" * 64 if reservation_id is None else None,
        )
        current = ledger.replace(
            identity,
            lambda rec: rec.evolve(transaction=tx, now=now),
            now=now,
        )
    matches = list(ledger_root.rglob(f"{pull_request}.json"))
    assert matches, "expected local session ledger JSON file"
    return ledger, identity, matches[0]


class WorkspaceCheckpointTests(unittest.TestCase):
    def test_root_resolution_precedence_and_fail_closed(self) -> None:
        pin = json.loads(FIXTURE_PIN.read_text(encoding="utf-8"))
        for case in pin["root_resolution_cases"]:
            if case["expected"] == "valid":
                res = resolve_sensei_root(
                    cli_sensei_dir=case.get("cli_sensei_dir"),
                    env=case.get("env", {}),
                    config_path=case.get("config_path"),
                    config_data=case.get("config_data"),
                    explicit_roots=case.get("explicit_roots"),
                    check_filesystem=False,
                )
                self.assertEqual(res["configured"], case["expect_configured"])
                self.assertEqual(res["source"], case["expect_source"])
                if "expect_root" in case:
                    expected_root = os.path.normpath(
                        os.path.abspath(case["expect_root"])
                    )
                    if case.get("config_path") and not os.path.isabs(
                        case["config_data"]["workspace"]["root"]
                    ):
                        expected_root = os.path.normpath(
                            os.path.abspath(
                                str(
                                    Path(case["config_path"]).parent
                                    / case["config_data"]["workspace"]["root"]
                                )
                            )
                        )
                    self.assertEqual(
                        os.path.normpath(os.path.abspath(res["root"])), expected_root
                    )
            else:
                with self.assertRaises(WorkspaceContractError) as exc:
                    resolve_sensei_root(
                        cli_sensei_dir=case.get("cli_sensei_dir"),
                        env=case.get("env", {}),
                        config_path=case.get("config_path"),
                        config_data=case.get("config_data"),
                        explicit_roots=case.get("explicit_roots"),
                        check_filesystem=False,
                    )
                self.assertEqual(exc.exception.code, case["expected_error_code"])

    def test_config_yaml_workspace_root_anchored_to_config_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp) / "project" / "sub"
            cfg_dir.mkdir(parents=True)
            cfg_file = cfg_dir / ".reviewsensei.yml"
            cfg_file.write_text(
                "schema: 1\nworkspace:\n  root: ../../shared-ws\n",
                encoding="utf-8",
            )
            parsed = parse_configuration_text(
                cfg_file.read_text(encoding="utf-8"), source=str(cfg_file)
            )
            self.assertEqual(parsed.workspace.root, "../../shared-ws")
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("SENSEI_DIR", None)
                resolved = resolve_sensei_root(
                    config_path=cfg_file,
                    env={},
                    check_filesystem=False,
                )
            self.assertTrue(resolved["configured"])
            self.assertEqual(resolved["source"], "config")
            self.assertEqual(
                Path(resolved["root"]),
                (cfg_dir / "../../shared-ws").resolve(strict=False),
            )

    def test_symlink_and_file_roots_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target = base / "real"
            target.mkdir()
            link = base / "link"
            link.symlink_to(target)
            with self.assertRaises(WorkspaceContractError) as exc:
                resolve_sensei_root(cli_sensei_dir=link, env={}, check_filesystem=True)
            self.assertEqual(exc.exception.code, "unsafe_workspace_path")

            regular = base / "file.txt"
            regular.write_text("x", encoding="utf-8")
            with self.assertRaises(WorkspaceContractError) as exc2:
                resolve_sensei_root(
                    cli_sensei_dir=regular, env={}, check_filesystem=True
                )
            self.assertEqual(exc2.exception.code, "unsafe_workspace_path")

    def test_run_namespaces_collision_free_and_safe(self) -> None:
        ns_a = derive_run_namespace("run-001", "github:org/repo-a")
        ns_b = derive_run_namespace("run-001", "github:org/repo-b")
        self.assertNotEqual(ns_a, ns_b)
        self.assertEqual(validate_run_namespace(ns_a), ns_a)
        with self.assertRaises(WorkspaceContractError) as exc:
            derive_run_namespace(
                "run-001", "github:org/repo-a", explicit_namespace=ns_b
            )
        self.assertEqual(exc.exception.code, "run_namespace_collision")
        for bad in (
            "../escape--0123456789ab",
            ".hidden--0123456789ab",
            "a/b--0123456789ab",
        ):
            with self.assertRaises(WorkspaceContractError) as exc2:
                validate_run_namespace(bad)
            self.assertEqual(exc2.exception.code, "invalid_run_namespace")

    def test_standalone_project_adopt_rollback_and_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws_root = base / "ws"
            ledger_root = base / "legacy-ledger"
            ledger, identity, ledger_file = _seed_local_ledger(ledger_root)
            original_bytes = ledger_file.read_bytes()
            original_inode = os.lstat(ledger_file).st_ino

            adopted = adopt_local_session(
                ws_root,
                ledger_root=ledger_root,
                repository=identity.repository,
                pull_request=identity.pull_request,
                base_sha=BASE_SHA,
                head_sha=HEAD_A,
                workspace_id="ws-standalone-001",
                recorded_at=NOW_ISO,
            )
            self.assertEqual(adopted["manifest"]["authority_mode"], "adopted_native")
            self.assertEqual(
                adopted["manifest"]["native_store"]["inode"], original_inode
            )
            self.assertEqual(
                adopted["checkpoint"]["acknowledgment_state"], "acknowledged"
            )
            self.assertEqual(adopted["checkpoint"]["next_safe_action"], "replay")
            self.assertEqual(ledger_file.read_bytes(), original_bytes)

            # Replay reconciliation twice yields zero duplicate calls.
            for _ in range(2):
                rec = reconcile_local_session_workspace(
                    ws_root,
                    run_namespace=adopted["run_namespace"],
                    ledger=ledger,
                    identity=identity,
                    target_head_sha=HEAD_A,
                    target_base_sha=BASE_SHA,
                )
                self.assertEqual(rec["next_safe_action"], "replay")
                self.assertEqual(rec["duplicate_provider_calls"], 0)
                self.assertEqual(rec["native_operation_id"], "a" * 64)

            # Changed head marks old artifacts inspect-only, never reusable approval.
            stale = reconcile_local_session_workspace(
                ws_root,
                run_namespace=adopted["run_namespace"],
                ledger=ledger,
                identity=identity,
                target_head_sha=HEAD_B,
                target_base_sha=BASE_SHA,
            )
            self.assertEqual(stale["acknowledgment_state"], "superseded")
            self.assertEqual(stale["next_safe_action"], "inspect")
            self.assertFalse(stale["authoritative_approval"])

            # Rollback removes only projection directory, keeping original ledger untouched.
            rb = rollback_workspace_adoption(ws_root, adopted["run_namespace"])
            self.assertTrue(rb["rolled_back"])
            self.assertFalse(rb["original_store_modified"])
            self.assertFalse(Path(adopted["run_dir"]).exists())
            self.assertEqual(ledger_file.read_bytes(), original_bytes)
            self.assertEqual(os.lstat(ledger_file).st_ino, original_inode)

    def test_uncommitted_reservation_holds_without_duplicate_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws_root = base / "ws"
            ledger_root = base / "ledger"
            ledger, identity, _ = _seed_local_ledger(
                ledger_root, reservation_id="9" * 64, last_committed=None
            )
            proj = project_local_session_run(
                ws_root,
                ledger=ledger,
                identity=identity,
                base_sha=BASE_SHA,
                head_sha=HEAD_A,
                recorded_at=NOW_ISO,
            )
            self.assertEqual(
                proj["checkpoint"]["acknowledgment_state"], "intent_committed"
            )
            self.assertEqual(proj["checkpoint"]["effect_certainty"], "unknown")
            self.assertEqual(proj["checkpoint"]["next_safe_action"], "hold")
            rec = reconcile_local_session_workspace(
                ws_root,
                run_namespace=proj["run_namespace"],
                ledger=ledger,
                identity=identity,
                target_head_sha=HEAD_A,
                target_base_sha=BASE_SHA,
            )
            self.assertEqual(rec["next_safe_action"], "hold")
            self.assertEqual(rec["duplicate_provider_calls"], 0)

            # RS-8EFCA5: committed reservation without transaction head must hold.
            no_tx_root = base / "ledger-no-tx"
            no_tx_ledger, no_tx_id, _ = _seed_local_ledger(
                no_tx_root, commit_transaction=False
            )
            no_tx_proj = project_local_session_run(
                base / "ws-no-tx",
                ledger=no_tx_ledger,
                identity=no_tx_id,
                base_sha=BASE_SHA,
                head_sha=HEAD_A,
                recorded_at=NOW_ISO,
            )
            no_tx_rec = reconcile_local_session_workspace(
                base / "ws-no-tx",
                run_namespace=no_tx_proj["run_namespace"],
                ledger=no_tx_ledger,
                identity=no_tx_id,
                target_head_sha=HEAD_A,
                target_base_sha=BASE_SHA,
            )
            self.assertEqual(no_tx_rec["next_safe_action"], "hold")
            self.assertEqual(
                no_tx_rec["reason"], "committed_reservation_missing_transaction_head"
            )

            # RS-E69ADE / RS-56C7B3: transaction head mismatching target_head_sha when
            # manifest subject_ref matches target_head_sha must return superseded/inspect.
            mismatch_root = base / "ledger-tx-mismatch"
            mismatch_ledger, mismatch_id, _ = _seed_local_ledger(mismatch_root)
            mismatch_proj = project_local_session_run(
                base / "ws-tx-mismatch",
                ledger=mismatch_ledger,
                identity=mismatch_id,
                base_sha=BASE_SHA,
                head_sha=HEAD_B,
                recorded_at=NOW_ISO,
            )
            mismatch_rec = reconcile_local_session_workspace(
                base / "ws-tx-mismatch",
                run_namespace=mismatch_proj["run_namespace"],
                ledger=mismatch_ledger,
                identity=mismatch_id,
                target_head_sha=HEAD_B,
                target_base_sha=BASE_SHA,
            )
            self.assertEqual(mismatch_rec["acknowledgment_state"], "superseded")
            self.assertEqual(mismatch_rec["next_safe_action"], "inspect")
            self.assertEqual(
                mismatch_rec["reason"],
                "transaction_head_mismatch_old_artifacts_inspect_only",
            )

            # RS-E69ADE / RS-3FBB43: corrupt ledger fails closed in both project & reconcile.
            corrupt_root = base / "ledger-corrupt"
            corrupt_ledger, corrupt_id, corrupt_file = _seed_local_ledger(corrupt_root)
            corrupt_file.write_text("{not-valid-json", encoding="utf-8")
            corrupt_proj = project_local_session_run(
                base / "ws-corrupt",
                ledger=corrupt_ledger,
                identity=corrupt_id,
                base_sha=BASE_SHA,
                head_sha=HEAD_A,
                recorded_at=NOW_ISO,
            )
            self.assertEqual(
                corrupt_proj["checkpoint"]["acknowledgment_state"], "unknown"
            )
            self.assertEqual(corrupt_proj["checkpoint"]["next_safe_action"], "hold")
            self.assertEqual(
                corrupt_proj["checkpoint"]["writer_eligibility"],
                "held_requires_reconcile",
            )
            corrupt_rec = reconcile_local_session_workspace(
                base / "ws-corrupt",
                run_namespace=corrupt_proj["run_namespace"],
                ledger=corrupt_ledger,
                identity=corrupt_id,
                target_head_sha=HEAD_A,
                target_base_sha=BASE_SHA,
            )
            self.assertEqual(corrupt_rec["acknowledgment_state"], "unknown")
            self.assertEqual(corrupt_rec["next_safe_action"], "hold")

    def test_causal_timeline_rebuild_and_missing_peers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws_root = base / "ws"
            ledger_root = base / "ledger"
            ledger, identity, _ = _seed_local_ledger(ledger_root)
            proj = project_local_session_run(
                ws_root,
                ledger=ledger,
                identity=identity,
                base_sha=BASE_SHA,
                head_sha=HEAD_A,
                recorded_at=NOW_ISO,
            )
            rdir = Path(proj["run_dir"])
            status_dir = rdir / "status"
            first_json = (status_dir / "derived-status.json").read_bytes()
            first_md = (status_dir / "timeline.md").read_bytes()

            # Destroy status/ and rebuild deterministically.
            for child in status_dir.iterdir():
                child.unlink()
            status_dir.rmdir()
            rebuilt = write_derived_status_views(ws_root, run_dir=rdir)
            self.assertEqual(
                (status_dir / "derived-status.json").read_bytes(), first_json
            )
            self.assertEqual((status_dir / "timeline.md").read_bytes(), first_md)
            self.assertFalse(rebuilt["authoritative"])
            self.assertTrue(rebuilt["disposable"])
            self.assertFalse(rebuilt["dispatch_authority"])
            for peer in ("manager-sensei", "code-sensei", "qa-sensei"):
                self.assertEqual(rebuilt["products"][peer]["presence"], "absent")
                self.assertFalse(rebuilt["products"][peer]["failed_gate"])

            # Concurrent order ignores wall-clock timestamps.
            ev1 = {
                "schema": "sensei.workspace.event/1.0",
                "contract_version": CONTRACT_VERSION,
                "workspace_id": "ws-1",
                "product": "review-sensei",
                "run_id": "r1",
                "run_namespace": derive_run_namespace("r1", "local:a"),
                "event_id": "ev-r1",
                "native_sequence": 1,
                "event_kind": "review.a.v1",
                "stage_id": "review:local-session",
                "revision": 1,
                "subject_ref": "a" * 64,
                "correlation_id": "c1",
                "causal_parent_event_ids": [],
                "native_operation_id": None,
                "artifact_refs": [],
                "acknowledgment_state": "acknowledged",
                "next_safe_action": "inspect",
                "summary": "later clock but independent",
                "emitted_at": "2026-12-25T22:00:00Z",
                "record_authority": "immutable_export",
                "contains_secrets": False,
                "contains_raw_prompt": False,
            }
            ev2 = {
                **ev1,
                "product": "qa-sensei",
                "run_id": "q1",
                "run_namespace": derive_run_namespace("q1", "local:a"),
                "event_id": "ev-q1",
                "emitted_at": "2026-12-25T20:00:00Z",
                "summary": "earlier clock but independent",
            }
            ordered = order_events_causally([ev1, ev2, ev1])
            self.assertEqual(ordered["deduped_duplicates"], 1)
            self.assertEqual(
                ordered["causal_order_status"], "partial_order_unknown_concurrent"
            )
            self.assertEqual(len(ordered["unrelated_pairs"]), 1)

    def test_secret_leak_rejected_and_readonly_export_verified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws_root = base / "ws"
            bundle_dir = base / "portable-bundle"
            ledger_root = base / "ledger"
            ledger, identity, _ = _seed_local_ledger(ledger_root)
            proj = project_local_session_run(
                ws_root,
                ledger=ledger,
                identity=identity,
                base_sha=BASE_SHA,
                head_sha=HEAD_A,
                recorded_at=NOW_ISO,
            )
            rdir = Path(proj["run_dir"])
            with self.assertRaises(WorkspaceContractError) as exc:
                write_redacted_artifact(
                    rdir,
                    {"note": "ghp_" + "A" * 30},
                    kind="bad",
                    producer_run_id="r1",
                    schema_version="test/1.0",
                    subject_ref="a" * 64,
                )
            self.assertEqual(exc.exception.code, "secret_leak_detected")

            exported = export_read_only_bundle(
                ws_root, proj["run_namespace"], bundle_dir, exported_at=NOW_ISO
            )
            self.assertEqual(exported["authority_mode"], "read_only_replica")
            self.assertEqual(exported["writer_eligibility"], "inspect_only")
            verified = verify_read_only_export(
                bundle_dir,
                expected_export_sha256=exported["export_digest_sha256"],
            )
            self.assertTrue(verified["verified"])
            self.assertFalse(verified["authoritative_writer_eligible"])
            self.assertEqual(
                verified["export_digest_sha256"], exported["export_digest_sha256"]
            )

            # RS-0D9461 / RS-E69ADE: rewriting BOTH an artifact blob and its checkpoint
            # digest must fail verification when expected_export_sha256 is supplied.
            tamper_bundle = base / "tamper-bundle"
            tamper_exp = export_read_only_bundle(
                ws_root, proj["run_namespace"], tamper_bundle, exported_at=NOW_ISO
            )
            tb_rdir = run_directory(tamper_bundle, PRODUCT_NAME, proj["run_namespace"])
            tb_ckpt = next((tb_rdir / "checkpoints").glob("*.checkpoint.json"))
            tb_data = json.loads(tb_ckpt.read_text(encoding="utf-8"))
            old_sha = tb_data["output_refs"][0]["sha256"]
            new_blob = b'{"tampered":true}\n'
            new_sha = sha256_hex(new_blob)
            (tb_rdir / "artifacts" / "sha256" / old_sha).unlink()
            (tb_rdir / "artifacts" / "sha256" / new_sha).write_bytes(new_blob)
            tb_data["output_refs"][0]["sha256"] = new_sha
            tb_data["output_refs"][0]["bytes"] = len(new_blob)
            tb_data["output_refs"][0]["relative_path"] = f"artifacts/sha256/{new_sha}"
            tb_ckpt.write_text(json.dumps(tb_data), encoding="utf-8")
            with self.assertRaises(WorkspaceContractError) as exc_dig:
                verify_read_only_export(
                    tamper_bundle,
                    expected_export_sha256=tamper_exp["export_digest_sha256"],
                )
            self.assertEqual(exc_dig.exception.code, "artifact_digest_mismatch")

            info = inspect_workspace_run(
                bundle_dir,
                proj["run_namespace"],
                now=datetime(2026, 12, 25, 21, 5, 0, tzinfo=timezone.utc),
            )
            self.assertEqual(info["freshness_mode"], "offline_archive")
            self.assertEqual(info["last_seen_age_seconds"], 300.0)
            self.assertFalse(info["authoritative_approval"])
            self.assertEqual(info["next_safe_action"], "hold")

            # RS-CAAA0E: tampered checkpoint authority inside portable export must fail closed.
            bundle_ckpt = (
                run_directory(bundle_dir, PRODUCT_NAME, proj["run_namespace"])
                / "checkpoints"
            )
            first_ckpt = next(bundle_ckpt.glob("*.checkpoint.json"))
            tampered = json.loads(first_ckpt.read_text(encoding="utf-8"))
            tampered["authority_mode"] = "native_authoritative"
            tampered["writer_eligibility"] = "eligible_native_owner"
            first_ckpt.write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaises(WorkspaceContractError) as exc_ro:
                verify_read_only_export(bundle_dir)
            self.assertEqual(exc_ro.exception.code, "readonly_copy_cannot_write")

            # RS-E9A48D: missing local ledger uses all-zero sentinel identity_sha256.
            missing_proj = project_local_session_run(
                base / "ws-missing-ledger",
                ledger=LocalSessionLedger(base / "nonexistent-ledger"),
                identity=SessionIdentity(repository="acme/missing", pull_request=99),
                base_sha=BASE_SHA,
                head_sha=HEAD_A,
                recorded_at=NOW_ISO,
            )
            self.assertEqual(
                missing_proj["manifest"]["native_store"]["identity_sha256"], "0" * 64
            )
            self.assertEqual(missing_proj["checkpoint"]["next_safe_action"], "inspect")

    def test_workspace_cli_capabilities_and_resolve(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            import io
            from contextlib import redirect_stdout

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["workspace", "capabilities"])
            self.assertEqual(rc, 0)
            caps = validate_capability_matrix(json.loads(buf.getvalue()))
            self.assertEqual(caps["product"], PRODUCT_NAME)

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main(["workspace", "resolve", "--sensei-dir", tmp])
            self.assertEqual(rc2, 0)
            res = json.loads(buf2.getvalue())
            self.assertTrue(res["configured"])
            self.assertEqual(res["source"], "cli")

    def test_standalone_cli_local_session_workspace_and_two_replays(self) -> None:
        import io
        from contextlib import redirect_stderr, redirect_stdout

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws_root = base / "ws"
            diff_file = base / "change.diff"
            diff_file.write_text(
                "diff --git a/app.py b/app.py\n"
                "index 1111111..2222222 100644\n"
                "--- a/app.py\n"
                "+++ b/app.py\n"
                "@@ -1 +1 @@\n"
                "-x = 1\n"
                "+x = 2\n",
                encoding="utf-8",
                newline="\n",
            )
            resp_file = base / "fixture.json"
            resp_file.write_text(
                json.dumps({"summary": "Clean change.", "comments": []}),
                encoding="utf-8",
            )
            out1 = base / "outcome-1.json"
            out2 = base / "outcome-2.json"
            out3 = base / "outcome-3.json"
            common = [
                "--diff",
                str(diff_file),
                "--provider",
                "fixture",
                "--fixture-response",
                str(resp_file),
                "--no-learning-proposals",
                "--local-session",
                "--sensei-dir",
                str(ws_root),
            ]
            old_cwd = os.getcwd()
            clean_env = {
                "HOME": str(base / "home"),
                "LOCALAPPDATA": str(base / "home" / "AppData" / "Local"),
                "APPDATA": str(base / "home" / "AppData" / "Roaming"),
                "PATH": os.environ.get("PATH", ""),
            }
            for env_key in ("SYSTEMROOT", "TEMP", "TMP", "LANG", "LC_ALL", "TMPDIR"):
                if env_key in os.environ:
                    clean_env[env_key] = os.environ[env_key]
            (base / "home").mkdir(parents=True, exist_ok=True)
            err_buf = io.StringIO()
            try:
                os.chdir(base)
                with (
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(err_buf),
                    patch.dict(os.environ, clean_env, clear=True),
                ):
                    rc1 = cli_main([*common, "--outcome", str(out1)])
                    rc2 = cli_main([*common, "--outcome", str(out2)])
                    rc3 = cli_main([*common, "--outcome", str(out3)])
            finally:
                os.chdir(old_cwd)

            self.assertEqual(rc1, 0, err_buf.getvalue())
            self.assertEqual(rc2, 2)
            self.assertEqual(rc3, 2)
            o1 = json.loads(out1.read_text(encoding="utf-8"))
            o2 = json.loads(out2.read_text(encoding="utf-8"))
            o3 = json.loads(out3.read_text(encoding="utf-8"))
            self.assertEqual(o1["provider_calls"], 1)
            self.assertEqual(o2["provider_calls"], 0)
            self.assertEqual(o3["provider_calls"], 0)

            self.assertTrue((ws_root / WORKSPACE_ROOT_FILENAME).is_file())
            derived = rebuild_derived_status(ws_root, verify_artifacts=True)
            self.assertEqual(derived["issues"], [])
            runs = derived["products"][PRODUCT_NAME]["runs"]
            self.assertEqual(len(runs), 1)
            ns = runs[0]["run_namespace"]
            info = inspect_workspace_run(ws_root, ns)
            self.assertEqual(info["authority_mode"], "native_authoritative")
            self.assertEqual(info["latest_acknowledgment_state"], "acknowledged")
            self.assertIsNotNone(info["latest_native_operation_id"])
            self.assertFalse(info["authoritative_approval"])
            self.assertEqual(info["artifact_errors"], [])
            self.assertGreaterEqual(info["checkpoint_count"], 1)
            rdir = run_directory(ws_root, PRODUCT_NAME, ns)
            self.assertTrue((rdir / "manifest.json").is_file())
            self.assertTrue((rdir / "events" / "events.jsonl").is_file())
            self.assertTrue((rdir / "status" / "derived-status.json").is_file())
            self.assertTrue((rdir / "status" / "timeline.md").is_file())

    def test_manager_124_golden_fixtures_cross_validation(self) -> None:
        if MANAGER_124_WORKTREE is None or not MANAGER_124_WORKTREE.exists():
            self.skipTest("SENSEI_MANAGER_124_CHECKOUT not set or missing locally")
        manifest_path = (
            MANAGER_124_WORKTREE / "fixtures" / "workspace-v1" / "MANIFEST.json"
        )
        self.assertEqual(
            sha256_hex(manifest_path.read_bytes()),
            MANAGER_124_FIXTURE_MANIFEST_SHA256,
        )
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        base_dir = manifest_path.parent
        for entry in manifest["entries"]:
            if entry.get("root_relative") or entry["kind"] in {
                "document",
                "blob",
                "schema",
            }:
                continue
            target = base_dir / entry["path"]
            raw = target.read_bytes()
            self.assertEqual(sha256_hex(raw), entry["sha256"])
            kind = entry["kind"]
            expect = entry["expected"]
            expected_code = entry.get("expected_error_code")

            def _check(
                raw: bytes = raw,
                kind: str = kind,
                artifact_root: Path = (
                    (base_dir / entry["run_dir"]) if entry.get("run_dir") else base_dir
                ),
            ) -> None:
                if kind == "root_resolution_cases":
                    for case in json.loads(raw.decode("utf-8")):
                        if case["expected"] == "valid":
                            resolve_sensei_root(
                                cli_sensei_dir=case.get("cli_sensei_dir"),
                                env=case.get("env", {}),
                                config_path=case.get("config_path"),
                                config_data=case.get("config_data"),
                                explicit_roots=case.get("explicit_roots"),
                                check_filesystem=False,
                            )
                        else:
                            with self.assertRaises(WorkspaceContractError) as exc:
                                resolve_sensei_root(
                                    cli_sensei_dir=case.get("cli_sensei_dir"),
                                    env=case.get("env", {}),
                                    config_path=case.get("config_path"),
                                    config_data=case.get("config_data"),
                                    explicit_roots=case.get("explicit_roots"),
                                    check_filesystem=False,
                                )
                            self.assertEqual(
                                exc.exception.code, case["expected_error_code"]
                            )
                elif kind == "workspace_root":
                    validate_workspace_root_manifest(json.loads(raw.decode("utf-8")))
                elif kind == "run_namespaces":
                    ns_doc = json.loads(raw.decode("utf-8"))
                    if isinstance(ns_doc, list):
                        for item in ns_doc:
                            ns = derive_run_namespace(
                                item["native_run_id"],
                                item["repository_id"],
                                explicit_namespace=item.get("explicit_namespace"),
                            )
                            if "expected_namespace" in item:
                                self.assertEqual(ns, item["expected_namespace"])
                    else:
                        validate_run_namespace(ns_doc["run_namespace"])
                elif kind == "run_manifest":
                    validate_run_manifest(json.loads(raw.decode("utf-8")))
                elif kind == "snapshot":
                    validate_snapshot_record(
                        json.loads(raw.decode("utf-8")),
                        run_dir=artifact_root,
                        verify_bytes=True,
                    )
                elif kind == "artifact_ref":
                    doc = json.loads(raw.decode("utf-8"))
                    for item in doc if isinstance(doc, list) else [doc]:
                        validate_artifact_ref(
                            item, run_dir=artifact_root, verify_bytes=True
                        )
                elif kind == "checkpoint":
                    doc = json.loads(raw.decode("utf-8"))
                    for item in doc if isinstance(doc, list) else [doc]:
                        validate_checkpoint(
                            item, run_dir=artifact_root, verify_bytes=True
                        )
                elif kind == "events_jsonl":
                    evs = [
                        json.loads(line)
                        for line in raw.decode("utf-8").splitlines()
                        if line.strip()
                    ]
                    order_events_causally(evs)
                elif kind == "capability_matrix":
                    doc = json.loads(raw.decode("utf-8"))
                    for item in doc if isinstance(doc, list) else [doc]:
                        validate_capability_matrix(item)
                elif kind == "derived_status":
                    validate_derived_status(json.loads(raw.decode("utf-8")))

            if expect == "valid":
                _check()
            else:
                with self.assertRaises(WorkspaceContractError) as exc:
                    _check()
                if expected_code is not None:
                    self.assertEqual(exc.exception.code, expected_code)

        # Also validate ReviewSensei's own exported standalone run with Manager's validator.
        sys.path.insert(0, str(MANAGER_124_WORKTREE))
        try:
            from manager_sensei import workspace_contract as mc  # type: ignore[import-not-found]
        finally:
            sys.path.remove(str(MANAGER_124_WORKTREE))

        with tempfile.TemporaryDirectory() as tmp:
            ws_root = Path(tmp) / "ws"
            ledger_root = Path(tmp) / "ledger"
            ledger, identity, _ = _seed_local_ledger(ledger_root)
            project_local_session_run(
                ws_root,
                ledger=ledger,
                identity=identity,
                base_sha=BASE_SHA,
                head_sha=HEAD_A,
                workspace_id="ws-cross-001",
                recorded_at=NOW_ISO,
            )
            mc_derived = mc.rebuild_derived_status(ws_root, verify_artifacts=True)
            self.assertEqual(mc_derived["issues"], [])
            self.assertEqual(
                mc_derived["products"]["review-sensei"]["presence"], "present"
            )
            self.assertEqual(
                mc_derived["products"]["manager-sensei"]["presence"], "absent"
            )
            self.assertFalse(mc_derived["products"]["manager-sensei"]["failed_gate"])
            mc.validate_capability_matrix(review_sensei_capability_matrix())

            # Root manifest sanity
            root_doc = json.loads((ws_root / WORKSPACE_ROOT_FILENAME).read_text())
            self.assertEqual(root_doc["layout_version"], WORKSPACE_LAYOUT_VERSION)
            self.assertTrue(
                render_timeline_markdown(mc_derived).startswith(
                    "# Sensei Workspace Timeline"
                )
            )
            self.assertTrue(canonical_json_bytes(mc_derived).startswith(b"{"))
            self.assertTrue(
                run_directory(
                    ws_root,
                    PRODUCT_NAME,
                    derive_run_namespace("pr-7", "local:acme/demo"),
                ).exists()
            )
            self.assertIsNotNone(initialize_workspace_root(ws_root))
            self.assertIsNotNone(rebuild_derived_status(ws_root))


if __name__ == "__main__":
    unittest.main()
