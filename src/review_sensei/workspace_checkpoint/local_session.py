"""Standalone LocalSessionLedger projection, adoption, rollback, and portable export."""

from __future__ import annotations

import os
import shutil
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..core_snapshot import MAX_ARTIFACT_BYTES, verify_snapshot
from ..session.local_ledger import LocalSessionLedger
from ..session.record import SessionIdentity, SessionRecord, _safe_ledger_name
from .contract import (
    CONTRACT_VERSION,
    HEX64_RE,
    PRODUCT_NAME,
    RUN_MANIFEST_FILENAME,
    SCHEMA_ARTIFACT_REF,
    SCHEMA_CHECKPOINT,
    SCHEMA_EVENT,
    SCHEMA_RUN_MANIFEST,
    WORKSPACE_LAYOUT_VERSION,
    WORKSPACE_ROOT_FILENAME,
    NativeEvidenceBinding,
    WorkspaceContractError,
    _atomic_write_bytes,
    _load_json_no_symlink,
    _require,
    _require_regular_non_symlink,
    canonical_json_bytes,
    compute_subject_ref,
    derive_run_namespace,
    initialize_workspace_root,
    parse_iso_utc,
    redact_bounded_text,
    review_sensei_capability_matrix,
    run_directory,
    sha256_hex,
    utc_now_iso,
    validate_artifact_ref,
    validate_checkpoint,
    validate_run_manifest,
    validate_run_namespace,
    validate_workspace_root_manifest,
)
from .timeline import (
    _read_events_dir,
    append_event_jsonl,
    ensure_run_subdirs,
    next_native_sequence,
    rebuild_derived_status,
    write_derived_status_views,
    write_redacted_artifact,
    write_run_manifest_checked,
)


def _ledger_file_stat(path: Path) -> tuple[str, int | None, int | None]:
    if path.exists() and not path.is_symlink():
        st = os.lstat(path)
        raw = path.read_bytes()
        return sha256_hex(raw), int(st.st_ino), int(st.st_dev)
    # Distinct sentinel (never a path hash) when no ledger file exists on disk.
    return "0" * 64, None, None


def _extract_local_finding_instances(
    record: SessionRecord,
    *,
    head_sha: str,
) -> list[dict[str, Any]]:
    instances: list[dict[str, Any]] = []
    for disp in record.dispositions:
        fp = disp.get("fingerprint")
        if not isinstance(fp, str) or not fp.strip():
            continue
        disp_head = disp.get("head_sha")
        head_match = disp_head is None or disp_head == head_sha
        instance_id = disp.get("instance_id") or disp.get("finding_reference") or fp
        instances.append(
            {
                "instance_id": str(instance_id)[:128],
                "fingerprint": fp[:128],
                "disposition": str(
                    disp.get("action") or disp.get("disposition") or "recorded"
                )[:64],
                "head_sha": str(disp_head) if isinstance(disp_head, str) else None,
                "active_for_current_head": bool(head_match),
            }
        )
    return instances


def project_local_session_run(
    sensei_root: str | Path,
    *,
    ledger: LocalSessionLedger,
    identity: SessionIdentity,
    base_sha: str | None,
    head_sha: str,
    workspace_id: str | None = None,
    native_run_id: str | None = None,
    correlation_id: str | None = None,
    story_id: str | None = None,
    ticket_refs: Sequence[str] = (),
    authority_mode: str = "native_authoritative",
    adopted_from: str | None = None,
    provider_calls: int | None = None,
    external_receipt_refs: Sequence[Mapping[str, Any]] = (),
    admitted_revision: int = 1,
    recorded_at: str | None = None,
) -> dict[str, Any]:
    """Project an authoritative standalone ``LocalSessionLedger`` into Review's workspace.

    Never modifies the authoritative ``LocalSessionLedger`` file.
    """
    _require(
        authority_mode in {"native_authoritative", "adopted_native"},
        "invalid_workspace_contract",
        f"Unsupported local session authority_mode {authority_mode!r}.",
    )
    now_iso = recorded_at or utc_now_iso()
    root_manifest = initialize_workspace_root(
        sensei_root,
        workspace_id=workspace_id,
        created_at=now_iso,
    )
    ws_id = root_manifest["workspace_id"]
    repository_id = (
        identity.repository
        if ":" in identity.repository
        else f"local:{identity.repository}"
    )
    run_id = native_run_id or f"pr-{identity.pull_request}"
    ns = derive_run_namespace(run_id, repository_id)
    rdir = run_directory(sensei_root, PRODUCT_NAME, ns)
    ensure_run_subdirs(rdir)

    ledger_path = (
        ledger.root
        / _safe_ledger_name(identity.repository)
        / f"{identity.pull_request}.json"
    )
    store_sha, inode, device = _ledger_file_stat(ledger_path)
    subject_ref = compute_subject_ref(
        repository=identity.repository,
        pull_request=identity.pull_request,
        base_sha=base_sha,
        head_sha=head_sha,
    )

    loaded = ledger.load(identity)
    record: SessionRecord | None = getattr(loaded, "record", None)

    if loaded.status == "integrity-failed" or loaded.status == "corrupt":
        ack_state = "unknown"
        effect_cert = "unknown"
        exec_state = "unknown"
        next_action = "hold"
        writer_elig = "held_requires_reconcile"
        reason = redact_bounded_text(
            f"local session ledger integrity issue: {loaded.status}"
        )
        tx_head: str | None = None
        reservation_id: str | None = None
        last_committed: str | None = None
        finding_instances: list[dict[str, Any]] = []
        completed_initial = 0
        completed_verify = 0
        failed_attempts = 0
        generation = 0
    elif loaded.status == "missing" or record is None:
        ack_state = "not_started"
        effect_cert = "not_sent"
        exec_state = "not_started"
        next_action = "inspect"
        writer_elig = "eligible_native_owner"
        reason = "local session ledger has no committed record yet"
        tx_head = None
        reservation_id = None
        last_committed = None
        finding_instances = []
        completed_initial = 0
        completed_verify = 0
        failed_attempts = 0
        generation = 0
    else:
        tx = record.transaction
        tx_head = tx.head_sha if tx is not None else None
        reservation_id = record.reservation_id
        last_committed = record.last_committed_reservation_id
        completed_initial = record.completed_initial_reviews
        completed_verify = record.completed_verification_rounds
        failed_attempts = record.failed_attempts
        generation = record.generation
        finding_instances = _extract_local_finding_instances(record, head_sha=head_sha)

        if reservation_id is not None:
            ack_state = "intent_committed"
            effect_cert = "unknown"
            exec_state = "running"
            next_action = "hold"
            writer_elig = "held_requires_reconcile"
            reason = redact_bounded_text(
                f"uncommitted reservation {reservation_id}; hold until native reconciliation"
            )
        elif tx_head is not None and tx_head != head_sha:
            ack_state = "superseded"
            effect_cert = "confirmed"
            exec_state = "completed"
            next_action = "inspect"
            writer_elig = "inspect_only"
            reason = redact_bounded_text(
                f"prior transaction head {tx_head[:12]} superseded by {head_sha[:12]}; old approval not reusable"
            )
        elif last_committed is not None:
            ack_state = "acknowledged"
            effect_cert = "confirmed"
            exec_state = "completed"
            next_action = "replay"
            writer_elig = "eligible_native_owner"
            reason = redact_bounded_text(
                f"committed local reservation {last_committed} verified for head {head_sha[:12]}"
            )
        else:
            ack_state = "not_started"
            effect_cert = "not_sent"
            exec_state = "not_started"
            next_action = "inspect"
            writer_elig = "eligible_native_owner"
            reason = "local session initialized with no committed reservation"

    receipt_payload: dict[str, Any] = {
        "schema": "review.local-session-receipt-export/1.0",
        "repository": identity.repository,
        "pull_request": identity.pull_request,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "transaction_head_sha": tx_head,
        "ledger_status": loaded.status,
        "ledger_file_present": inode is not None,
        "generation": generation,
        "completed_initial_reviews": completed_initial,
        "completed_verification_rounds": completed_verify,
        "failed_attempts": failed_attempts,
        "reservation_id": reservation_id,
        "last_committed_reservation_id": last_committed,
        "record_sha256": record.record_sha256 if record is not None else None,
        "provider_calls": provider_calls,
        "finding_instances": finding_instances,
        "external_receipt_refs": [dict(item) for item in external_receipt_refs],
        "contains_raw_diff": False,
        "contains_raw_prompt": False,
    }
    receipt_ref = write_redacted_artifact(
        rdir,
        receipt_payload,
        kind="local_session_receipt_export",
        producer_run_id=run_id,
        schema_version="review.local-session-receipt-export/1.0",
        subject_ref=subject_ref,
        classification="native_receipt_export",
        provenance="review_local_session_ledger",
    )

    manifest_path = rdir / RUN_MANIFEST_FILENAME
    created_at = now_iso
    if manifest_path.exists() and not manifest_path.is_symlink():
        try:
            existing_manifest = _load_json_no_symlink(manifest_path)
            if isinstance(existing_manifest, dict) and isinstance(
                existing_manifest.get("created_at"), str
            ):
                created_at = existing_manifest["created_at"]
        except WorkspaceContractError:
            pass

    manifest: dict[str, Any] = {
        "schema": SCHEMA_RUN_MANIFEST,
        "contract_version": CONTRACT_VERSION,
        "layout_version": WORKSPACE_LAYOUT_VERSION,
        "workspace_id": ws_id,
        "product": PRODUCT_NAME,
        "repository_id": repository_id,
        "native_run_id": run_id,
        "run_namespace": ns,
        "story_id": story_id,
        "ticket_refs": list(ticket_refs),
        "subject_ref": subject_ref,
        "admitted_revision": admitted_revision,
        "authority_mode": authority_mode,
        "writer_eligibility": writer_elig,
        "freshness": {
            "mode": "fresh_readback",
            "observed_at": now_iso,
        },
        "storage_backend": dict(root_manifest["storage_backend"]),
        "native_store": {
            "kind": "frozen_bundle",
            "locator": str(ledger_path),
            "native_schema_version": "review.local-session/1.0",
            "identity_sha256": store_sha,
            "inode": inode,
            "device": device,
            "adopted_from": adopted_from,
        },
        "schema_versions": {
            "checkpoint": SCHEMA_CHECKPOINT,
            "event": SCHEMA_EVENT,
            "artifact_ref": SCHEMA_ARTIFACT_REF,
            "native_receipt": "review.local-session-receipt-export/1.0",
        },
        "created_at": created_at,
        "updated_at": now_iso,
        "record_authority": "immutable_export",
        "contains_secrets": False,
        "contains_raw_prompt": False,
    }
    validated_manifest = write_run_manifest_checked(rdir, manifest)

    seq = next_native_sequence(rdir, product=PRODUCT_NAME, run_id=run_id)
    corr_id = (
        correlation_id or f"review-local:{identity.repository}#{identity.pull_request}"
    )
    op_id = reservation_id or last_committed
    existing_events = _read_events_dir(rdir / "events")
    parent_ids = [existing_events[-1]["event_id"]] if existing_events else []

    checkpoint: dict[str, Any] = {
        "schema": SCHEMA_CHECKPOINT,
        "contract_version": CONTRACT_VERSION,
        "workspace_id": ws_id,
        "product": PRODUCT_NAME,
        "repository_id": repository_id,
        "run_id": run_id,
        "run_namespace": ns,
        "stage_id": "review:local-session",
        "story_id": story_id,
        "revision": admitted_revision,
        "subject_ref": subject_ref,
        "input_refs": [],
        "output_refs": [receipt_ref],
        "native_operation_id": op_id,
        "native_sequence": seq,
        "correlation_id": corr_id,
        "execution_state": exec_state,
        "effect_certainty": effect_cert,
        "acknowledgment_state": ack_state,
        "next_safe_action": next_action,
        "authority_mode": authority_mode,
        "writer_eligibility": writer_elig,
        "freshness": {
            "mode": "fresh_readback",
            "observed_at": now_iso,
        },
        "record_authority": "immutable_export",
        "redacted_reason": reason,
        "contains_secrets": False,
        "contains_raw_prompt": False,
        "recorded_at": now_iso,
    }
    validated_ckpt = validate_checkpoint(checkpoint, run_dir=rdir, verify_bytes=True)
    ckpt_path = rdir / "checkpoints" / f"{seq:04d}-review-local-session.checkpoint.json"
    _atomic_write_bytes(ckpt_path, canonical_json_bytes(validated_ckpt) + b"\n")

    event: dict[str, Any] = {
        "schema": SCHEMA_EVENT,
        "contract_version": CONTRACT_VERSION,
        "workspace_id": ws_id,
        "product": PRODUCT_NAME,
        "run_id": run_id,
        "run_namespace": ns,
        "event_id": f"ev-review-local-{seq}",
        "native_sequence": seq,
        "event_kind": f"review.local_session.{ack_state}.v1",
        "stage_id": "review:local-session",
        "revision": admitted_revision,
        "subject_ref": subject_ref,
        "correlation_id": corr_id,
        "causal_parent_event_ids": parent_ids,
        "native_operation_id": op_id,
        "artifact_refs": [receipt_ref["sha256"]],
        "acknowledgment_state": ack_state,
        "next_safe_action": next_action,
        "summary": reason,
        "emitted_at": now_iso,
        "record_authority": "immutable_export",
        "contains_secrets": False,
        "contains_raw_prompt": False,
    }
    validated_event = append_event_jsonl(rdir, event)
    derived = write_derived_status_views(sensei_root, run_dir=rdir)

    return {
        "run_dir": str(rdir),
        "run_namespace": ns,
        "manifest": validated_manifest,
        "checkpoint": validated_ckpt,
        "event": validated_event,
        "receipt_ref": receipt_ref,
        "derived_status": derived,
    }


def adopt_local_session(
    sensei_root: str | Path,
    *,
    ledger_root: str | Path,
    repository: str,
    pull_request: int,
    head_sha: str,
    base_sha: str | None = None,
    workspace_id: str | None = None,
    native_run_id: str | None = None,
    correlation_id: str | None = None,
    story_id: str | None = None,
    recorded_at: str | None = None,
) -> dict[str, Any]:
    """Explicitly adopt an existing standalone ``LocalSessionLedger`` in place."""
    ledger_dir = Path(ledger_root)
    _require_regular_non_symlink(ledger_dir, allow_missing=False, expect_dir=True)
    identity = SessionIdentity(repository=repository, pull_request=pull_request)
    ledger = LocalSessionLedger(ledger_dir)
    ledger_path = ledger_dir / _safe_ledger_name(repository) / f"{pull_request}.json"
    _require(
        ledger_path.exists() and not ledger_path.is_symlink(),
        "invalid_workspace_root",
        f"Existing local session ledger file not found: {ledger_path}.",
    )
    return project_local_session_run(
        sensei_root,
        ledger=ledger,
        identity=identity,
        base_sha=base_sha,
        head_sha=head_sha,
        workspace_id=workspace_id,
        native_run_id=native_run_id,
        correlation_id=correlation_id,
        story_id=story_id,
        authority_mode="adopted_native",
        adopted_from=str(ledger_path.resolve(strict=False)),
        recorded_at=recorded_at,
    )


def rollback_workspace_adoption(
    sensei_root: str | Path,
    run_namespace: str,
) -> dict[str, Any]:
    """Remove only workspace projection files for an adopted run.

    Never deletes or modifies the original authoritative ``LocalSessionLedger``.
    """
    ns = validate_run_namespace(run_namespace)
    rdir = run_directory(sensei_root, PRODUCT_NAME, ns)
    _require_regular_non_symlink(rdir, allow_missing=False, expect_dir=True)
    manifest = validate_run_manifest(
        _load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME)
    )
    _require(
        manifest["authority_mode"] == "adopted_native",
        "invalid_workspace_contract",
        "Rollback is only allowed for runs with authority_mode='adopted_native'.",
    )
    original_locator = manifest["native_store"]["locator"]
    shutil.rmtree(rdir)
    return {
        "rolled_back": True,
        "run_namespace": ns,
        "removed_projection_dir": str(rdir),
        "original_store_locator": original_locator,
        "original_store_modified": False,
        "destructive_migration": False,
    }


def reconcile_local_session_workspace(
    sensei_root: str | Path,
    *,
    run_namespace: str,
    ledger: LocalSessionLedger,
    identity: SessionIdentity,
    target_head_sha: str,
    target_base_sha: str | None = None,
) -> dict[str, Any]:
    """Reconcile a workspace projection against the authoritative ``LocalSessionLedger``."""
    ns = validate_run_namespace(run_namespace)
    rdir = run_directory(sensei_root, PRODUCT_NAME, ns)
    manifest = validate_run_manifest(
        _load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME)
    )
    expected_subject = compute_subject_ref(
        repository=identity.repository,
        pull_request=identity.pull_request,
        base_sha=target_base_sha,
        head_sha=target_head_sha,
    )
    try:
        loaded = ledger.load(identity)
    except Exception:
        return {
            "run_namespace": ns,
            "acknowledgment_state": "unknown",
            "effect_certainty": "unknown",
            "next_safe_action": "hold",
            "authoritative_approval": False,
            "duplicate_provider_calls": 0,
            "reason": "local_session_ledger_unreadable",
        }

    record: SessionRecord | None = getattr(loaded, "record", None)
    if loaded.status in {"integrity-failed", "corrupt"} or record is None:
        return {
            "run_namespace": ns,
            "acknowledgment_state": "unknown",
            "effect_certainty": "unknown",
            "next_safe_action": "hold",
            "authoritative_approval": False,
            "duplicate_provider_calls": 0,
            "reason": f"local_session_status_{loaded.status}",
        }

    if record.reservation_id is not None:
        return {
            "run_namespace": ns,
            "native_operation_id": record.reservation_id,
            "acknowledgment_state": "intent_committed",
            "effect_certainty": "unknown",
            "next_safe_action": "hold",
            "authoritative_approval": False,
            "duplicate_provider_calls": 0,
            "reason": "uncommitted_reservation_requires_reconcile",
        }

    if manifest["subject_ref"] != expected_subject:
        return {
            "run_namespace": ns,
            "native_operation_id": record.last_committed_reservation_id,
            "acknowledgment_state": "superseded",
            "effect_certainty": "confirmed",
            "next_safe_action": "inspect",
            "authoritative_approval": False,
            "duplicate_provider_calls": 0,
            "reason": "changed_head_old_artifacts_inspect_only",
        }

    tx_head = record.transaction.head_sha if record.transaction is not None else None
    if tx_head is not None and tx_head != target_head_sha:
        return {
            "run_namespace": ns,
            "native_operation_id": record.last_committed_reservation_id,
            "acknowledgment_state": "superseded",
            "effect_certainty": "confirmed",
            "next_safe_action": "inspect",
            "authoritative_approval": False,
            "duplicate_provider_calls": 0,
            "reason": "transaction_head_mismatch_old_artifacts_inspect_only",
        }
    if record.last_committed_reservation_id is not None and tx_head is None:
        return {
            "run_namespace": ns,
            "native_operation_id": record.last_committed_reservation_id,
            "acknowledgment_state": "unknown",
            "effect_certainty": "unknown",
            "next_safe_action": "hold",
            "authoritative_approval": False,
            "duplicate_provider_calls": 0,
            "reason": "committed_reservation_missing_transaction_head",
        }

    ckpt_dir = rdir / "checkpoints"
    if ckpt_dir.exists() and not ckpt_dir.is_symlink() and ckpt_dir.is_dir():
        for cfile in sorted(ckpt_dir.iterdir(), key=lambda p: p.name):
            if not cfile.name.endswith(".checkpoint.json"):
                continue
            try:
                ckpt = validate_checkpoint(
                    _load_json_no_symlink(cfile),
                    run_dir=rdir,
                    verify_bytes=True,
                )
                _require(
                    ckpt["run_namespace"] == ns,
                    "run_namespace_collision",
                    "Checkpoint run_namespace does not match reconciled run.",
                )
                _require(
                    ckpt["subject_ref"] == manifest["subject_ref"],
                    "invalid_workspace_contract",
                    "Checkpoint subject_ref does not match run manifest.",
                )
            except WorkspaceContractError as exc:
                return {
                    "run_namespace": ns,
                    "native_operation_id": record.last_committed_reservation_id,
                    "acknowledgment_state": "unknown",
                    "effect_certainty": "unknown",
                    "next_safe_action": "hold",
                    "authoritative_approval": False,
                    "duplicate_provider_calls": 0,
                    "reason": exc.code,
                }

    if record.last_committed_reservation_id is not None:
        return {
            "run_namespace": ns,
            "native_operation_id": record.last_committed_reservation_id,
            "acknowledgment_state": "acknowledged",
            "effect_certainty": "confirmed",
            "next_safe_action": "replay",
            "authoritative_approval": False,
            "duplicate_provider_calls": 0,
            "reason": "committed_exact_head_result_reusable",
        }
    return {
        "run_namespace": ns,
        "native_operation_id": None,
        "acknowledgment_state": "not_started",
        "effect_certainty": "not_sent",
        "next_safe_action": "inspect",
        "authoritative_approval": False,
        "duplicate_provider_calls": 0,
        "reason": "no_committed_reservation",
    }


def inspect_workspace_run(
    sensei_root: str | Path,
    run_namespace: str,
    *,
    now: datetime | None = None,
    verify_artifacts: bool = True,
) -> dict[str, Any]:
    """Inspect a ReviewSensei workspace run with freshness, age, and integrity checks."""
    ns = validate_run_namespace(run_namespace)
    root = Path(sensei_root)
    root_manifest = validate_workspace_root_manifest(
        _load_json_no_symlink(root / WORKSPACE_ROOT_FILENAME)
    )
    rdir = run_directory(root, PRODUCT_NAME, ns)
    manifest = validate_run_manifest(
        _load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME)
    )
    _require(
        manifest["workspace_id"] == root_manifest["workspace_id"],
        "workspace_id_mismatch",
        "Run manifest workspace_id does not match workspace root.",
    )
    current = now if now is not None else datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    observed_dt = parse_iso_utc(manifest["freshness"]["observed_at"])
    age_seconds = max(0.0, (current - observed_dt).total_seconds())

    verified_artifacts = 0
    artifact_errors: list[str] = []
    checkpoints: list[dict[str, Any]] = []
    ckpt_dir = rdir / "checkpoints"
    if ckpt_dir.exists() and not ckpt_dir.is_symlink() and ckpt_dir.is_dir():
        for cfile in sorted(ckpt_dir.iterdir(), key=lambda p: p.name):
            if not cfile.name.endswith(".checkpoint.json"):
                continue
            try:
                ckpt = validate_checkpoint(
                    _load_json_no_symlink(cfile),
                    run_dir=rdir,
                    verify_bytes=False,
                )
                checkpoints.append(ckpt)
                if verify_artifacts:
                    for ref in (*ckpt["input_refs"], *ckpt["output_refs"]):
                        try:
                            validate_artifact_ref(ref, run_dir=rdir, verify_bytes=True)
                            verified_artifacts += 1
                        except WorkspaceContractError as exc:
                            artifact_errors.append(f"{exc.code}: {exc}")
            except WorkspaceContractError as exc:
                artifact_errors.append(f"{exc.code}: {exc}")

    latest = (
        max(checkpoints, key=lambda c: c["native_sequence"]) if checkpoints else None
    )
    freshness_mode = manifest["freshness"]["mode"]
    # Workspace projections never constitute an authoritative approval by themselves.
    next_safe_action = (
        "hold"
        if artifact_errors or freshness_mode in {"last_seen_export", "offline_archive"}
        else (latest["next_safe_action"] if latest is not None else "inspect")
    )
    return {
        "workspace_id": root_manifest["workspace_id"],
        "run_namespace": ns,
        "product": PRODUCT_NAME,
        "repository_id": manifest["repository_id"],
        "native_run_id": manifest["native_run_id"],
        "subject_ref": manifest["subject_ref"],
        "authority_mode": manifest["authority_mode"],
        "writer_eligibility": manifest["writer_eligibility"],
        "freshness_mode": freshness_mode,
        "observed_at": manifest["freshness"]["observed_at"],
        "last_seen_age_seconds": round(age_seconds, 3),
        "authoritative_approval": False,
        "checkpoint_count": len(checkpoints),
        "latest_stage_id": latest["stage_id"] if latest is not None else None,
        "latest_acknowledgment_state": (
            latest["acknowledgment_state"] if latest is not None else None
        ),
        "latest_native_operation_id": (
            latest["native_operation_id"] if latest is not None else None
        ),
        "next_safe_action": next_safe_action,
        "verified_artifact_count": verified_artifacts,
        "artifact_errors": artifact_errors,
        "capabilities": review_sensei_capability_matrix(),
    }


def _compute_export_digest(root: Path) -> str:
    """Compute a deterministic digest over all immutable files in a portable export."""
    entries: list[dict[str, str]] = []
    root_file = root / WORKSPACE_ROOT_FILENAME
    _require_regular_non_symlink(root_file, allow_missing=False, expect_dir=False)
    entries.append(
        {
            "path": WORKSPACE_ROOT_FILENAME,
            "sha256": sha256_hex(root_file.read_bytes()),
        }
    )
    runs_dir = root / PRODUCT_NAME / f"v{WORKSPACE_LAYOUT_VERSION}" / "runs"
    if runs_dir.exists() and not runs_dir.is_symlink() and runs_dir.is_dir():
        for rdir in sorted(runs_dir.iterdir(), key=lambda p: p.name):
            if not rdir.is_dir() or rdir.is_symlink() or rdir.name.startswith("."):
                continue
            rel_files: list[Path] = []
            mf = rdir / RUN_MANIFEST_FILENAME
            if mf.exists() and not mf.is_symlink():
                rel_files.append(mf)
            for subdir in ("artifacts/sha256", "checkpoints", "events"):
                sdir = rdir / subdir
                if sdir.exists() and not sdir.is_symlink() and sdir.is_dir():
                    for fpath in sorted(sdir.iterdir(), key=lambda p: p.name):
                        if fpath.is_file() and not fpath.is_symlink():
                            rel_files.append(fpath)
            for fpath in sorted(
                rel_files, key=lambda p: p.relative_to(root).as_posix()
            ):
                entries.append(
                    {
                        "path": fpath.relative_to(root).as_posix(),
                        "sha256": sha256_hex(fpath.read_bytes()),
                    }
                )
    return sha256_hex(canonical_json_bytes({"files": entries}))


def export_read_only_bundle(
    sensei_root: str | Path,
    run_namespace: str,
    output_dir: str | Path,
    *,
    exported_at: str | None = None,
) -> dict[str, Any]:
    """Export an immutable, inspect-only portable bundle with zero writer authority.

    Copies only verified immutable exports and rewrites manifest/checkpoint
    authority metadata to ``read_only_replica`` / ``inspect_only`` /
    ``offline_archive``. Never copies live SQLite WAL/SHM/journal sidecars.
    """
    ns = validate_run_namespace(run_namespace)
    src_root = Path(sensei_root)
    src_root_manifest = validate_workspace_root_manifest(
        _load_json_no_symlink(src_root / WORKSPACE_ROOT_FILENAME)
    )
    src_rdir = run_directory(src_root, PRODUCT_NAME, ns)
    src_manifest = validate_run_manifest(
        _load_json_no_symlink(src_rdir / RUN_MANIFEST_FILENAME)
    )

    dst_root = Path(output_dir)
    if dst_root.exists() or dst_root.is_symlink():
        _require_regular_non_symlink(dst_root, allow_missing=False, expect_dir=True)
    else:
        dst_root.mkdir(parents=True, exist_ok=True)
    dst_rdir = run_directory(dst_root, PRODUCT_NAME, ns)
    ensure_run_subdirs(dst_rdir)

    ts = exported_at or utc_now_iso()
    _atomic_write_bytes(
        dst_root / WORKSPACE_ROOT_FILENAME,
        canonical_json_bytes(src_root_manifest) + b"\n",
    )

    ro_manifest = dict(src_manifest)
    ro_manifest["authority_mode"] = "read_only_replica"
    ro_manifest["writer_eligibility"] = "inspect_only"
    ro_manifest["freshness"] = {"mode": "offline_archive", "observed_at": ts}
    ro_manifest["updated_at"] = ts
    validated_ro_manifest = write_run_manifest_checked(dst_rdir, ro_manifest)

    copied_artifacts = 0
    src_blobs = src_rdir / "artifacts" / "sha256"
    if src_blobs.exists() and not src_blobs.is_symlink() and src_blobs.is_dir():
        for blob in sorted(src_blobs.iterdir(), key=lambda p: p.name):
            if not HEX64_RE.fullmatch(blob.name):
                continue
            _require_regular_non_symlink(blob, allow_missing=False, expect_dir=False)
            raw = blob.read_bytes()
            _require(
                sha256_hex(raw) == blob.name,
                "artifact_digest_mismatch",
                f"Source artifact blob {blob.name} failed integrity check before export.",
            )
            _atomic_write_bytes(dst_rdir / "artifacts" / "sha256" / blob.name, raw)
            copied_artifacts += 1

    copied_checkpoints = 0
    src_ckpts = src_rdir / "checkpoints"
    if src_ckpts.exists() and not src_ckpts.is_symlink() and src_ckpts.is_dir():
        for cfile in sorted(src_ckpts.iterdir(), key=lambda p: p.name):
            if not cfile.name.endswith(".checkpoint.json"):
                continue
            ckpt = validate_checkpoint(
                _load_json_no_symlink(cfile),
                run_dir=src_rdir,
                verify_bytes=True,
            )
            ro_ckpt = dict(ckpt)
            ro_ckpt["authority_mode"] = "read_only_replica"
            ro_ckpt["writer_eligibility"] = "inspect_only"
            ro_ckpt["freshness"] = {"mode": "offline_archive", "observed_at": ts}
            if ro_ckpt["next_safe_action"] == "resume":
                ro_ckpt["next_safe_action"] = "inspect"
            validated_ro_ckpt = validate_checkpoint(
                ro_ckpt, run_dir=dst_rdir, verify_bytes=True
            )
            _atomic_write_bytes(
                dst_rdir / "checkpoints" / cfile.name,
                canonical_json_bytes(validated_ro_ckpt) + b"\n",
            )
            copied_checkpoints += 1

    src_events = _read_events_dir(src_rdir / "events")
    for ev in src_events:
        append_event_jsonl(dst_rdir, ev)

    derived = write_derived_status_views(dst_root, run_dir=dst_rdir)
    export_digest = _compute_export_digest(dst_root)
    return {
        "bundle_root": str(dst_root),
        "run_namespace": ns,
        "manifest": validated_ro_manifest,
        "copied_artifacts": copied_artifacts,
        "copied_checkpoints": copied_checkpoints,
        "event_count": len(src_events),
        "writer_eligibility": "inspect_only",
        "authority_mode": "read_only_replica",
        "export_digest_sha256": export_digest,
        "derived_status": derived,
    }


def verify_read_only_export(
    bundle_root: str | Path,
    *,
    expected_export_sha256: str | None = None,
) -> dict[str, Any]:
    """Independently verify a portable read-only export bundle with zero writer authority."""
    root = Path(bundle_root)
    _require_regular_non_symlink(root, allow_missing=False, expect_dir=True)
    root_manifest = validate_workspace_root_manifest(
        _load_json_no_symlink(root / WORKSPACE_ROOT_FILENAME)
    )
    derived = rebuild_derived_status(root, verify_artifacts=True)
    _require(
        not derived["issues"],
        "invalid_workspace_contract",
        f"Read-only export verification failed with {len(derived['issues'])} issue(s).",
    )
    runs_dir = root / PRODUCT_NAME / f"v{WORKSPACE_LAYOUT_VERSION}" / "runs"
    _require_regular_non_symlink(runs_dir, allow_missing=False, expect_dir=True)
    verified_runs: list[str] = []
    for rdir in sorted(runs_dir.iterdir(), key=lambda p: p.name):
        if not rdir.is_dir() or rdir.is_symlink() or rdir.name.startswith("."):
            continue
        manifest = validate_run_manifest(
            _load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME)
        )
        _require(
            manifest["authority_mode"] == "read_only_replica",
            "readonly_copy_cannot_write",
            "Portable read-only export must have authority_mode='read_only_replica'.",
        )
        _require(
            manifest["writer_eligibility"] != "eligible_native_owner",
            "readonly_copy_cannot_write",
            "Portable read-only export must not claim eligible_native_owner.",
        )
        # Refuse live SQLite WAL/SHM/journal sidecars and assert read-only metadata on every checkpoint.
        ckpt_dir = rdir / "checkpoints"
        if ckpt_dir.exists() and not ckpt_dir.is_symlink() and ckpt_dir.is_dir():
            for entry in sorted(ckpt_dir.iterdir(), key=lambda p: p.name):
                if entry.name.endswith(("-wal", "-shm", "-journal")):
                    raise WorkspaceContractError(
                        "unsafe_workspace_path",
                        f"Portable export contains live SQLite sidecar: {entry.name}.",
                    )
                if entry.name.endswith(".checkpoint.json"):
                    ckpt = validate_checkpoint(
                        _load_json_no_symlink(entry),
                        run_dir=rdir,
                        verify_bytes=True,
                    )
                    _require(
                        ckpt["authority_mode"] == "read_only_replica",
                        "readonly_copy_cannot_write",
                        "Portable export checkpoint must have authority_mode='read_only_replica'.",
                    )
                    _require(
                        ckpt["writer_eligibility"] != "eligible_native_owner",
                        "readonly_copy_cannot_write",
                        "Portable export checkpoint must not claim eligible_native_owner.",
                    )
                    _require(
                        ckpt["next_safe_action"] != "resume",
                        "readonly_copy_cannot_write",
                        "Portable export checkpoint must not declare next_safe_action='resume'.",
                    )
        verified_runs.append(rdir.name)
    export_digest = _compute_export_digest(root)
    if expected_export_sha256 is not None:
        _require(
            isinstance(expected_export_sha256, str)
            and export_digest == expected_export_sha256,
            "artifact_digest_mismatch",
            "Portable export digest does not match expected_export_sha256.",
        )
    return {
        "verified": True,
        "workspace_id": root_manifest["workspace_id"],
        "verified_runs": verified_runs,
        "authoritative_writer_eligible": False,
        "export_digest_sha256": export_digest,
        "causal_order_status": derived["causal_order_status"],
        "timeline_event_count": len(derived["timeline"]),
    }


def _capture_snapshot_grant(
    source: Mapping[str, Any],
) -> tuple[dict[str, Any], bytes]:
    """Detach the grant within the same byte limit as an on-disk grant."""
    remaining = MAX_ARTIFACT_BYTES

    def capture(value: Any, depth: int) -> Any:
        nonlocal remaining
        # Charge a lower bound before allocating copied nodes. Grants contain
        # only strings, objects and arrays, with at most three nested levels.
        remaining -= 2 + (len(value) if type(value) is str else 0)
        if remaining < 0 or depth > 3:
            raise ValueError
        if type(value) is str:
            return value
        if type(value) is list:
            return [capture(item, depth + 1) for item in value]
        if type(value) is dict or (depth == 0 and isinstance(value, Mapping)):
            result = {}
            for key, item in value.items():
                if type(key) is not str or key in result:
                    raise ValueError
                result[capture(key, depth + 1)] = capture(item, depth + 1)
            return result
        raise ValueError

    try:
        if not isinstance(source, Mapping):
            raise ValueError
        grant = capture(source, 0)
        raw = canonical_json_bytes(grant)
        if len(raw) > MAX_ARTIFACT_BYTES:
            raise ValueError
    except (ValueError, TypeError, RuntimeError):
        raise WorkspaceContractError(
            "transport_checkpoint_unverified",
            "The pinned snapshot grant is unavailable or unverified.",
        ) from None
    return grant, raw


def prepare_native_evidence_binding(
    *,
    snapshot: bytes,
    snapshot_grant: Mapping[str, Any],
    roots: Mapping[str, str | Path],
    selection: bytes,
    selection_digest: str,
    approved_policy: str,
    request_digest: str,
) -> NativeEvidenceBinding:
    """Revalidate immutable input and keep only its commitments in private state."""
    _require(
        isinstance(selection, bytes)
        and 0 < len(selection) <= MAX_ARTIFACT_BYTES
        and sha256_hex(selection) == selection_digest,
        "transport_checkpoint_changed",
        "The pinned selection is unavailable.",
    )
    grant, grant_bytes = _capture_snapshot_grant(snapshot_grant)
    _require(
        grant.get("policy_digest") == approved_policy,
        "transport_checkpoint_changed",
        "The pinned policy has changed.",
    )
    result = verify_snapshot(snapshot, grant=grant, roots=roots)
    _require(
        result["status"] == "verified",
        "transport_checkpoint_unverified",
        "The pinned snapshot is unavailable or unverified.",
    )
    return NativeEvidenceBinding(
        grant_digest=sha256_hex(grant_bytes),
        scope_digest=grant["scope_digest"],
        policy_digest=approved_policy,
        snapshot_digest=grant["snapshot_digest"],
        selection_digest=selection_digest,
        revisions_digest=sha256_hex(canonical_json_bytes(grant["repositories"])),
        request_digest=request_digest,
    )
