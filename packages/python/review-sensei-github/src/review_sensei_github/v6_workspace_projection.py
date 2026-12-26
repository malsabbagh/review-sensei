"""Hosted v6 workspace checkpoint projections backed by PR-resident authority.

Implements ReviewSensei #867 for hosted v6 while preserving ADR 0144 and #557:
- The authenticated PR-resident ledger plus native single-writer coordinator
  remain the sole publication authority.
- Any local workspace files or Review-owned SQLite projection index
  (``checkpoints/projection.sqlite``) are strictly non-authoritative,
  disposable/rebuildable projections.
- No Actions cache, writable shared network SQLite, local projection, or shared
  timeline may ever authorize publication, retry, or approval reuse.
- Same-fingerprint sibling finding instances are always tracked by their exact
  instance identity (``finding_instance_id`` / ``finding_reference`` /
  ``thread_id``) and never collapsed or cleared by coarse fingerprint alone.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import quote

from review_sensei.workspace_checkpoint import (
    CONTRACT_VERSION,
    FORBIDDEN_AUTHORITATIVE_BACKENDS,
    PRODUCT_NAME,
    RUN_MANIFEST_FILENAME,
    SCHEMA_ARTIFACT_REF,
    SCHEMA_CHECKPOINT,
    SCHEMA_EVENT,
    SCHEMA_RUN_MANIFEST,
    WORKSPACE_LAYOUT_VERSION,
    WorkspaceContractError,
    _load_json_no_symlink,
    _read_events_dir,
    _require,
    append_event_jsonl,
    canonical_json_bytes,
    compute_subject_ref,
    derive_run_namespace,
    ensure_run_subdirs,
    initialize_workspace_root,
    inspect_workspace_run,
    next_native_sequence,
    redact_bounded_text,
    review_sensei_capability_matrix,
    run_directory,
    sha256_hex,
    utc_now_iso,
    validate_checkpoint,
    write_derived_status_views,
    write_redacted_artifact,
    write_run_manifest_checked,
)

from .v6_finding_targets import FindingTargets
from .v6_maintainer_commands import collect_workspace_snapshot
from .v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    DurableHoldRecord,
    MaintainerStateRecord,
    OwnerMarkerRecord,
    UnresolvedResultRecord,
    V6LedgerRecord,
    WriteIntentRecord,
)

PROJECTION_SQLITE_FILENAME = "projection.sqlite"
PROJECTION_SCHEMA_VERSION = "review.v6.projection-sqlite/1.0"
PROJECTION_EXPORT_SCHEMA = "review.v6.receipt-projection-export/1.0"
AUTHORITY_NON_AUTHORITATIVE = "non_authoritative_projection"


class SummaryReason(str, Enum):
    OTHER_EFFECT = "not a review publication"
    LEASE_PENDING = "review lease not released"
    NO_SLOT = "no native PR slot"
    NO_READER = "no workflow reader admitted"


class CheckReadback(str, Enum):
    NOT_OBSERVED = "not_observed"
    UNBOUND = "unbound"
    INCONCLUSIVE = "inconclusive"
    ABSENT = "absent"
    MISMATCHED = "mismatched"
    MATCHED = "matched"


@dataclass(frozen=True)
class NativeApprovalReadback:
    """A fresh reconciled observation bound to the exact PR and native effects."""

    repository: str
    pull_request: int
    operation_id: str
    head_sha: str
    github_effect_id: int
    approval_review_id: int
    check_run_id: int


class V6LocalProjectionIndex:
    """Non-authoritative Review-owned SQLite index for hosted v6 inspection.

    This database never grants publication authority, writer ownership, or
    retry eligibility. It can be deleted and rebuilt completely from the
    authenticated PR-resident ledger and native GitHub App readback.
    """

    def __init__(self, db_path: Path, *, read_only: bool = False) -> None:
        self.db_path = Path(db_path)
        self.read_only = read_only
        if not read_only:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            with closing(self._connect()) as conn:
                self._init_schema(conn)

    def _connect(self) -> sqlite3.Connection:
        if self.read_only:
            encoded = quote(str(self.db_path.resolve()), safe="/:")
            uri = f"file:{encoded}?mode=ro&immutable=1"
            conn = sqlite3.connect(uri, uri=True)
        else:
            conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self, conn: sqlite3.Connection) -> None:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS projection_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS projected_batches (
                operation_id TEXT NOT NULL,
                plan_sha256 TEXT NOT NULL,
                batch_id TEXT NOT NULL,
                attempt INTEGER NOT NULL,
                status TEXT NOT NULL,
                provider_calls INTEGER NOT NULL,
                output_record_id TEXT,
                reusable INTEGER NOT NULL,
                PRIMARY KEY (operation_id, plan_sha256, batch_id, attempt)
            );
            CREATE TABLE IF NOT EXISTS projected_findings (
                finding_instance_id TEXT PRIMARY KEY,
                operation_id TEXT NOT NULL,
                head_sha TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                path TEXT,
                line INTEGER,
                thread_id TEXT,
                status TEXT NOT NULL,
                disposition TEXT,
                policy_digest TEXT
            );
            CREATE TABLE IF NOT EXISTS projected_authorizations (
                auth_id TEXT PRIMARY KEY,
                operation_id TEXT NOT NULL,
                head_sha TEXT NOT NULL,
                policy_digest TEXT,
                finding_instance_id TEXT,
                fingerprint TEXT,
                action TEXT NOT NULL,
                actor TEXT NOT NULL,
                active_for_head INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS projected_receipts (
                operation_id TEXT NOT NULL,
                effect_kind TEXT NOT NULL,
                head_sha TEXT NOT NULL,
                github_effect_id TEXT,
                check_run_id INTEGER,
                approval_review_id INTEGER,
                acknowledgment_state TEXT NOT NULL,
                reconciled_after_lost_write INTEGER NOT NULL,
                payload_sha256 TEXT,
                PRIMARY KEY (operation_id, effect_kind, head_sha)
            );
            """
        )
        conn.execute(
            "INSERT OR REPLACE INTO projection_meta (key, value) VALUES (?, ?)",
            ("authority", AUTHORITY_NON_AUTHORITATIVE),
        )
        conn.execute(
            "INSERT OR REPLACE INTO projection_meta (key, value) VALUES (?, ?)",
            ("schema_version", PROJECTION_SCHEMA_VERSION),
        )
        conn.execute(
            "INSERT OR REPLACE INTO projection_meta (key, value) VALUES (?, ?)",
            ("writer_authority", "false"),
        )
        conn.commit()

    def replace_projection(
        self,
        *,
        operation_id: str,
        head_sha: str,
        batches: Sequence[Mapping[str, Any]],
        findings: Sequence[Mapping[str, Any]],
        authorizations: Sequence[Mapping[str, Any]],
        receipt: Mapping[str, Any],
    ) -> None:
        _require(
            not self.read_only,
            "readonly_copy_cannot_write",
            "Cannot write to a read-only projection SQLite replica.",
        )
        with closing(self._connect()) as conn:
            self._init_schema(conn)
            conn.execute("DELETE FROM projected_batches")
            conn.execute("DELETE FROM projected_findings")
            conn.execute("DELETE FROM projected_authorizations")
            conn.execute("DELETE FROM projected_receipts")

            for batch in batches:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO projected_batches
                    (operation_id, plan_sha256, batch_id, attempt, status,
                     provider_calls, output_record_id, reusable)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(batch["operation_id"]),
                        str(batch["plan_sha256"]),
                        str(batch["batch_id"]),
                        int(batch["attempt"]),
                        str(batch["status"]),
                        int(batch["provider_calls"]),
                        batch.get("output_record_id"),
                        1 if batch.get("reusable") else 0,
                    ),
                )
            for finding in findings:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO projected_findings
                    (finding_instance_id, operation_id, head_sha, fingerprint,
                     path, line, thread_id, status, disposition, policy_digest)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(finding["finding_instance_id"]),
                        str(finding.get("operation_id") or operation_id),
                        str(finding["head_sha"]),
                        str(finding["fingerprint"]),
                        finding.get("path"),
                        finding.get("line"),
                        finding.get("thread_id"),
                        str(finding["status"]),
                        finding.get("disposition"),
                        finding.get("policy_digest"),
                    ),
                )
            for auth in authorizations:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO projected_authorizations
                    (auth_id, operation_id, head_sha, policy_digest,
                     finding_instance_id, fingerprint, action, actor, active_for_head)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(auth["auth_id"]),
                        str(auth.get("operation_id") or operation_id),
                        str(auth["head_sha"]),
                        auth.get("policy_digest"),
                        auth.get("finding_instance_id"),
                        auth.get("fingerprint"),
                        str(auth["action"]),
                        str(auth["actor"]),
                        1 if auth.get("active_for_head") else 0,
                    ),
                )
            conn.execute(
                """
                INSERT OR REPLACE INTO projected_receipts
                (operation_id, effect_kind, head_sha, github_effect_id,
                 check_run_id, approval_review_id, acknowledgment_state,
                 reconciled_after_lost_write, payload_sha256)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    operation_id,
                    str(receipt.get("effect_kind") or "pr_review_publish"),
                    head_sha,
                    (
                        str(receipt["github_effect_id"])
                        if receipt.get("github_effect_id") is not None
                        else None
                    ),
                    receipt.get("check_run_id"),
                    receipt.get("approval_review_id"),
                    str(receipt["acknowledgment_state"]),
                    1 if receipt.get("reconciled_after_lost_write") else 0,
                    receipt.get("payload_sha256"),
                ),
            )
            conn.execute(
                "INSERT OR REPLACE INTO projection_meta (key, value) VALUES (?, ?)",
                ("head_sha", head_sha),
            )
            conn.commit()

    def snapshot(self) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            meta = {
                row["key"]: row["value"]
                for row in conn.execute("SELECT key, value FROM projection_meta")
            }
            batches = [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM projected_batches ORDER BY batch_id, attempt"
                )
            ]
            findings = [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM projected_findings ORDER BY finding_instance_id"
                )
            ]
            authorizations = [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM projected_authorizations ORDER BY auth_id"
                )
            ]
            receipts = [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM projected_receipts ORDER BY operation_id, effect_kind"
                )
            ]
        return {
            "meta": meta,
            "batches": batches,
            "findings": findings,
            "authorizations": authorizations,
            "receipts": receipts,
            "authority_mode": "read_only_replica"
            if self.read_only
            else "projected_from_remote",
            "writer_eligibility": "inspect_only",
        }


def _check_no_live_sqlite_sidecars(db_path: Path) -> None:
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(f"{db_path}{suffix}")
        if sidecar.exists() or sidecar.is_symlink():
            raise WorkspaceContractError(
                "unsafe_workspace_path",
                f"Refusing SQLite backup/restore with live sidecar present: {sidecar.name}.",
            )


def backup_projection_sqlite(src_db: str | Path, dest_db: str | Path) -> dict[str, Any]:
    """Perform a quiescent consistent SQLite backup of a projection index."""
    src = Path(src_db)
    dest = Path(dest_db)
    _require(
        src.exists() and not src.is_symlink(),
        "invalid_workspace_root",
        f"Source SQLite projection does not exist: {src}.",
    )
    _check_no_live_sqlite_sidecars(src)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        dest.unlink()
    encoded_src = quote(str(src.resolve()), safe="/:")
    with closing(
        sqlite3.connect(f"file:{encoded_src}?mode=ro&immutable=1", uri=True)
    ) as src_conn:
        with closing(sqlite3.connect(str(dest))) as dst_conn:
            src_conn.backup(dst_conn)
            dst_meta = {
                str(row[0]): str(row[1])
                for row in dst_conn.execute("SELECT key, value FROM projection_meta")
            }
    _require(
        dst_meta.get("authority") == AUTHORITY_NON_AUTHORITATIVE
        and dst_meta.get("writer_authority") == "false",
        "authority_escalation_refused",
        "Backed-up SQLite projection metadata must remain non-authoritative.",
    )
    raw = dest.read_bytes()
    return {
        "dest": str(dest),
        "bytes": len(raw),
        "sha256": sha256_hex(raw),
        "authority_mode": "read_only_replica",
        "writer_eligibility": "inspect_only",
        "quiescent": True,
    }


def open_restored_projection_readonly(db_path: str | Path) -> dict[str, Any]:
    """Open a restored projection SQLite copy strictly as ``read_only_replica``."""
    path = Path(db_path)
    _require(
        path.exists() and not path.is_symlink(),
        "invalid_workspace_root",
        f"Restored SQLite projection does not exist: {path}.",
    )
    _check_no_live_sqlite_sidecars(path)
    idx = V6LocalProjectionIndex(path, read_only=True)
    snap = idx.snapshot()
    snap["authority_mode"] = "read_only_replica"
    snap["writer_eligibility"] = "inspect_only"
    snap["read_only_copy_resumable"] = False
    return snap


def _validate_hosted_backend(
    storage_backend: Mapping[str, Any] | None,
) -> dict[str, Any]:
    if storage_backend is None:
        return {
            "kind": "hosted_durable_private",
            "durable_across_job_loss": True,
            "single_writer_fenced": True,
            "authoritative_eligible": True,
            "backend_ref": "github:pr-resident-ledger+coordinator",
        }
    kind = storage_backend.get("kind")
    if kind in FORBIDDEN_AUTHORITATIVE_BACKENDS:
        raise WorkspaceContractError(
            "unsupported_storage_backend",
            f"Hosted backend {kind!r} is forbidden as authoritative store (ADR 0144).",
        )
    return dict(storage_backend)


def _extract_batch_projections(
    records: Sequence[V6LedgerRecord],
    *,
    operation_id: str,
) -> tuple[list[dict[str, Any]], int]:
    dispatches: dict[tuple[str, str, int], BatchDispatchRecord] = {}
    outputs: dict[tuple[str, str, int], BatchOutputRecord] = {}
    attempts: dict[tuple[str, str, int], BatchAttemptRecord] = {}
    for rec in records:
        if rec.operation_id != operation_id:
            continue
        if isinstance(rec, BatchDispatchRecord):
            dispatches[(rec.plan_sha256, rec.batch_id, rec.attempt)] = rec
        elif isinstance(rec, BatchOutputRecord):
            outputs[(rec.plan_sha256, rec.batch_id, rec.attempt)] = rec
        elif isinstance(rec, BatchAttemptRecord):
            attempts[(rec.plan_sha256, rec.batch_id, rec.attempt)] = rec

    keys = sorted(set(dispatches) | set(outputs) | set(attempts))
    projected: list[dict[str, Any]] = []
    total_calls = 0
    for key in keys:
        plan_sha, batch_id, attempt = key
        out = outputs.get(key)
        att = attempts.get(key)
        if out is not None:
            calls = int(out.provider_calls)
            total_calls += calls
            projected.append(
                {
                    "operation_id": operation_id,
                    "plan_sha256": plan_sha,
                    "batch_id": batch_id,
                    "attempt": attempt,
                    "status": "completed",
                    "provider_calls": calls,
                    "output_record_id": out.record_id,
                    "reusable": True,
                }
            )
        elif att is not None:
            calls = int(att.provider_calls)
            total_calls += calls
            projected.append(
                {
                    "operation_id": operation_id,
                    "plan_sha256": plan_sha,
                    "batch_id": batch_id,
                    "attempt": attempt,
                    "status": att.status,
                    "provider_calls": calls,
                    "output_record_id": None,
                    "reusable": False,
                }
            )
        else:
            projected.append(
                {
                    "operation_id": operation_id,
                    "plan_sha256": plan_sha,
                    "batch_id": batch_id,
                    "attempt": attempt,
                    "status": "dispatched_unacknowledged",
                    "provider_calls": 0,
                    "output_record_id": None,
                    "reusable": False,
                }
            )
    return projected, total_calls


def _finding_instance_id_for_row(
    row: Mapping[str, Any],
    *,
    head_sha: str,
    index: int,
) -> str:
    """Derive exact instance identity preserving same-fingerprint siblings (#557)."""
    explicit = row.get("finding_instance_id") or row.get("finding_reference")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()[:128]
    thread_id = row.get("thread_id") or row.get("comment_id")
    if thread_id is not None and str(thread_id).strip():
        return f"inst:{thread_id}"[:128]
    fp = str(row.get("fingerprint") or "unknown")
    path = str(row.get("path") or "")
    line = row.get("line")
    return (
        "inst:"
        + sha256_hex(
            canonical_json_bytes(
                {
                    "fingerprint": fp,
                    "head_sha": head_sha,
                    "index": index,
                    "line": line,
                    "path": path,
                }
            )
        )[:20]
    )


def _extract_authorizations_and_findings(
    records: Sequence[V6LedgerRecord],
    *,
    repository: str,
    pull_request: int,
    operation_id: str,
    current_head_sha: str,
    projected_head_sha: str,
    current_policy_digest: str | None,
    resolved_thread_ids: Sequence[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    authorizations: list[dict[str, Any]] = []
    dispositions_by_instance: dict[str, dict[str, Any]] = {}
    auth_counter = 0

    scoped = [rec for rec in records if rec.operation_id == operation_id]
    # Use the same canonical instance and collision-aware labels as commands.
    native = any(
        "_v6_review_envelope" in item
        for rec in scoped
        if isinstance(rec, UnresolvedResultRecord)
        for item in rec.findings_payload
    )
    snapshot = (
        collect_workspace_snapshot(
            records,
            repository=repository,
            pull_request=pull_request,
            operation_id=operation_id,
            head_sha=projected_head_sha,
        )
        if native
        else None
    )
    targets = FindingTargets(snapshot.target_history if snapshot else ())
    labels = targets.identifiers()
    current = (
        {item.target.instance for item in snapshot.findings_on_head}
        if snapshot
        else set()
    )

    for rec in records:
        if not isinstance(rec, MaintainerStateRecord):
            continue
        for disp in rec.dispositions:
            auth_counter += 1
            disp_head = str(disp.get("head_sha") or "")
            disp_policy = disp.get("policy_digest")
            disp_ref = disp.get("finding_reference") or disp.get("finding_instance_id")
            fp = str(disp.get("fingerprint") or "")
            # A native short label is for display. Decisions are keyed by
            # the entire instance digest, never a shared prefix.
            label_matches = True
            # Records-only legacy rows use their literal instance ID. They
            # never expand an RS label into a prefix match or a digest.
            if native:
                label_matches = (
                    isinstance(disp_ref, str)
                    and fp in current
                    and labels.get(fp) == disp_ref
                    and targets.matching_prefix(disp_ref[3:].lower(), displayed=True)
                    == {fp}
                )
                disp_ref = fp if label_matches else None
            bound_to_projection = disp_head == rec.pr_head_sha == projected_head_sha
            policy_matches = current_policy_digest is None or (
                isinstance(disp_policy, str) and disp_policy == current_policy_digest
            )
            matched = bound_to_projection and policy_matches and label_matches
            active = matched and current_head_sha == projected_head_sha
            auth_entry: dict[str, Any] = {
                "auth_id": f"{rec.record_id}:{auth_counter}",
                "operation_id": rec.operation_id,
                "head_sha": disp_head,
                "policy_digest": str(disp_policy) if disp_policy is not None else None,
                "finding_instance_id": str(disp_ref) if disp_ref is not None else None,
                "fingerprint": fp,
                "action": str(disp.get("action") or "recorded"),
                "actor": str(disp.get("actor") or rec.actor),
                # Keep the original current-head contract for offline readers.
                "matched_projected_head": matched,
                "active_for_head": active,
            }
            authorizations.append(auth_entry)
            # Only an exact instance reference scoped to the current head/policy
            # may dispose that specific finding instance (#557 sibling isolation).
            if active and isinstance(disp_ref, str) and disp_ref.strip():
                dispositions_by_instance[disp_ref.strip()] = auth_entry

    resolved_set = {str(tid) for tid in resolved_thread_ids}
    raw_findings: list[tuple[str, str, Mapping[str, Any]]] = []
    # A published envelope contains findings and is not itself a finding.
    if snapshot is not None:
        for finding in snapshot.findings_on_head:
            raw_findings.append(
                (
                    operation_id,
                    finding.head_sha,
                    {
                        "finding_instance_id": finding.target.instance,
                        "fingerprint": finding.target.instance,
                        "path": finding.path,
                        "line": finding.line,
                    },
                )
            )
    else:
        for rec in scoped:
            if isinstance(rec, UnresolvedResultRecord):
                for item in rec.findings_payload:
                    raw_findings.append((rec.operation_id, rec.pr_head_sha, item))
            elif isinstance(rec, BatchOutputRecord):
                for item in rec.findings:
                    raw_findings.append((rec.operation_id, projected_head_sha, item))

    seen_ids: set[str] = set()
    findings: list[dict[str, Any]] = []
    for idx, (op_id, f_head, row) in enumerate(raw_findings):
        inst_id = _finding_instance_id_for_row(row, head_sha=f_head, index=idx)
        if inst_id in seen_ids:
            inst_id = f"{inst_id}-{idx}"[:128]
        seen_ids.add(inst_id)
        thread_id = row.get("thread_id")
        thread_str = str(thread_id) if thread_id is not None else None
        finding_fp = str(row.get("fingerprint") or "unknown")
        matched_auth = dispositions_by_instance.get(inst_id)
        auth_active = (
            matched_auth is not None
            and matched_auth.get("active_for_head") is True
            and matched_auth.get("head_sha") == f_head
            and (
                current_policy_digest is None
                or matched_auth.get("policy_digest") == current_policy_digest
            )
        )
        if (
            auth_active
            and matched_auth is not None
            and isinstance(matched_auth.get("fingerprint"), str)
            and matched_auth["fingerprint"]
            and matched_auth["fingerprint"] == finding_fp
        ):
            status = "disposed"
            disposition: str | None = matched_auth["action"]
        elif thread_str is not None and thread_str in resolved_set:
            status = "resolved_thread"
            disposition = "verified_fixed"
        else:
            status = "open"
            disposition = None
        findings.append(
            {
                "finding_instance_id": inst_id,
                "operation_id": op_id,
                "head_sha": f_head,
                "fingerprint": finding_fp,
                "path": str(row["path"]) if isinstance(row.get("path"), str) else None,
                "line": int(row["line"]) if type(row.get("line")) is int else None,
                "thread_id": thread_str,
                "status": status,
                "disposition": disposition,
                "policy_digest": current_policy_digest,
            }
        )
    return findings, authorizations


def _classify_publish_lane(
    records: Sequence[V6LedgerRecord],
    *,
    operation_id: str,
    projected_head_sha: str,
    current_head_sha: str | None,
    readback_effect: Mapping[str, Any] | None,
    has_active_writer_conflict: bool,
    missing_pr_evidence: Sequence[str],
    expected_payload_sha256: str | None,
) -> dict[str, Any]:
    intents = [
        r
        for r in records
        if isinstance(r, WriteIntentRecord) and r.operation_id == operation_id
    ]
    receipts = [
        r
        for r in records
        if isinstance(r, CompletionReceiptRecord) and r.operation_id == operation_id
    ]
    holds = [
        r
        for r in records
        if isinstance(r, DurableHoldRecord)
        and r.operation_id == operation_id
        and r.resolved_by_record_id is None
    ]

    def held(reason: str, *, dispatched: bool = False) -> dict[str, Any]:
        return {
            "execution_state": "unknown",
            "effect_certainty": "unknown",
            "acknowledgment_state": "dispatched_unacknowledged"
            if dispatched
            else "unknown",
            "next_safe_action": "hold",
            "writer_eligibility": "held_requires_reconcile",
            "github_effect_id": None,
            "receipt_record_id": None,
            "reconciled_after_lost_write": False,
            "reason": redact_bounded_text(reason),
            "payload_sha256": expected_payload_sha256,
        }

    if missing_pr_evidence:
        return held(f"missing required PR evidence: {', '.join(missing_pr_evidence)}")
    if has_active_writer_conflict:
        return held(
            "concurrent writer or stale lease detected; hold until owner reconciles"
        )
    if holds:
        return held(f"durable PR hold active: {holds[-1].reason_code}")

    from .v6_post_delivery import _proved_unsubmitted

    intent = intents[-1] if intents else None
    if any(not _proved_unsubmitted(records, prior) for prior in intents[:-1]):
        return held("more than one possible write intent; hold for reconciliation")
    receipt = receipts[-1] if receipts else None
    if intent is not None:
        if any(
            item.pr_head_sha != projected_head_sha
            or item.effect_kind != intent.effect_kind
            or item.payload_sha256 != intent.payload_sha256
            or item.target_digest != intent.target_digest
            or item.target_location != intent.target_location
            or item.review_event != intent.review_event
            for item in intents
        ):
            return held(
                "write intent does not identify one effect on the projected head"
            )
        if (
            expected_payload_sha256 is not None
            and intent.payload_sha256 != expected_payload_sha256
        ):
            return held("intent payload_sha256 mismatch; hold for reconciliation")
        expected_payload_sha256 = intent.payload_sha256
    if receipt is not None and (
        intent is None
        or receipt.writer_epoch != intent.writer_epoch
        or receipt.payload_sha256 != expected_payload_sha256
        or any(
            item.writer_epoch != receipt.writer_epoch
            or item.github_effect_id != receipt.github_effect_id
            or item.payload_sha256 != receipt.payload_sha256
            for item in receipts
        )
    ):
        return held("receipt missing a matching intent or conflicting with PR evidence")

    if current_head_sha is not None and current_head_sha != projected_head_sha:
        return {
            "execution_state": "completed" if receipt is not None else "unknown",
            "effect_certainty": "confirmed" if receipt is not None else "unknown",
            "acknowledgment_state": "superseded",
            "next_safe_action": "inspect",
            "writer_eligibility": "inspect_only",
            "github_effect_id": receipt.github_effect_id
            if receipt is not None
            else None,
            "receipt_record_id": receipt.record_id if receipt is not None else None,
            "reconciled_after_lost_write": False,
            "reason": redact_bounded_text(
                f"head changed from {projected_head_sha[:12]} to {current_head_sha[:12]}; old approval not reusable"
            ),
            "payload_sha256": expected_payload_sha256,
        }

    if intent is not None:
        effect_id = receipt.github_effect_id if receipt is not None else None
        if readback_effect is not None:
            observed = readback_effect.get("github_effect_id")
            valid_id = (
                isinstance(observed, str) and bool(observed.strip())
                if intent.effect_kind
                in {"review_thread_mutation", "thread_resolve", "thread_unresolve"}
                else type(observed) is int and observed > 0
            )
            if (
                current_head_sha is None
                or readback_effect.get("operation_id") != operation_id
                or readback_effect.get("head_sha") != current_head_sha
                or readback_effect.get("payload_sha256") != intent.payload_sha256
                or not valid_id
                or (receipt is not None and observed != receipt.github_effect_id)
            ):
                return held(
                    "native effect readback incomplete or conflicting with PR evidence"
                )
            effect_id = observed
        if _proved_unsubmitted(records, intent):
            if effect_id is not None:
                return held(
                    "non-submission proof conflicts with observed GitHub effect"
                )
            return {
                "execution_state": "failed",
                "effect_certainty": "not_sent",
                "acknowledgment_state": "not_sent",
                "next_safe_action": "inspect",
                "writer_eligibility": "held_requires_reconcile",
                "github_effect_id": None,
                "receipt_record_id": None,
                "reconciled_after_lost_write": False,
                "reason": "affirmative non-submission proof recorded for this intent",
                "payload_sha256": intent.payload_sha256,
            }
        if effect_id is None:
            return held(
                f"write intent {intent.record_id} has no receipt or confirmed readback; hold without republish",
                dispatched=True,
            )
        return {
            "execution_state": "completed",
            "effect_certainty": "confirmed",
            "acknowledgment_state": "acknowledged",
            "next_safe_action": "replay",
            "writer_eligibility": "inspect_only",
            "github_effect_id": effect_id,
            "receipt_record_id": receipt.record_id if receipt is not None else None,
            "reconciled_after_lost_write": receipt is None,
            "reason": redact_bounded_text(
                f"confirmed PR receipt {receipt.record_id} effect={effect_id}"
                if receipt is not None
                else f"reconciled lost ack against exact-head native effect {effect_id}; zero duplicate publish"
            ),
            "payload_sha256": intent.payload_sha256,
        }

    if readback_effect is not None:
        return held("native effect readback has no matching write intent")

    return {
        "execution_state": "not_started",
        "effect_certainty": "not_sent",
        "acknowledgment_state": "not_started",
        "next_safe_action": "inspect",
        "writer_eligibility": "inspect_only",
        "github_effect_id": None,
        "receipt_record_id": None,
        "reconciled_after_lost_write": False,
        "reason": "no write intent recorded yet for this operation",
        "payload_sha256": expected_payload_sha256,
    }


def project_v6_pr_ledger(
    sensei_root: str | Path,
    *,
    repository: str,
    pull_request: int,
    operation_id: str,
    projected_head_sha: str,
    ledger_records: Sequence[V6LedgerRecord],
    current_head_sha: str | None = None,
    base_sha: str | None = None,
    policy_digest: str | None = None,
    workspace_id: str | None = None,
    correlation_id: str | None = None,
    story_id: str | None = None,
    ticket_refs: Sequence[str] = (),
    storage_backend: Mapping[str, Any] | None = None,
    readback_effect: Mapping[str, Any] | None = None,
    check_run_id: int | None = None,
    check_conclusion: str | None = None,
    approval_review_id: int | None = None,
    native_approval: NativeApprovalReadback | None = None,
    check_readback: CheckReadback = CheckReadback.NOT_OBSERVED,
    resolved_thread_ids: Sequence[str] = (),
    has_active_writer_conflict: bool = False,
    missing_pr_evidence: Sequence[str] = (),
    expected_payload_sha256: str | None = None,
    effect_kind: str = "pr_review_publish",
    admitted_revision: int = 1,
    recorded_at: str | None = None,
    write_sqlite_index: bool = True,
) -> dict[str, Any]:
    """Project authenticated PR-resident v6 ledger records into Review's workspace.

    Strictly ``authority_mode="projected_from_remote"``. Never grants local
    publication or writer authority.
    """
    backend = _validate_hosted_backend(storage_backend)
    now_iso = recorded_at or utc_now_iso()
    effective_head = current_head_sha or projected_head_sha
    root_manifest = initialize_workspace_root(
        sensei_root,
        workspace_id=workspace_id,
        storage_backend=backend,
        created_at=now_iso,
    )
    ws_id = root_manifest["workspace_id"]
    repository_id = repository if ":" in repository else f"github:{repository}"
    ns = derive_run_namespace(operation_id, repository_id)
    rdir = run_directory(sensei_root, PRODUCT_NAME, ns)
    ensure_run_subdirs(rdir)

    subject_ref = compute_subject_ref(
        repository=repository,
        pull_request=pull_request,
        base_sha=base_sha,
        head_sha=effective_head,
    )
    batches, total_batch_calls = _extract_batch_projections(
        ledger_records, operation_id=operation_id
    )
    findings, authorizations = _extract_authorizations_and_findings(
        ledger_records,
        repository=repository,
        pull_request=pull_request,
        operation_id=operation_id,
        current_head_sha=effective_head,
        projected_head_sha=projected_head_sha,
        current_policy_digest=policy_digest,
        resolved_thread_ids=resolved_thread_ids,
    )
    effect_kind = next(
        (
            r.effect_kind
            for r in reversed(ledger_records)
            if isinstance(r, WriteIntentRecord) and r.operation_id == operation_id
        ),
        effect_kind,
    )
    lane = _classify_publish_lane(
        ledger_records,
        operation_id=operation_id,
        projected_head_sha=projected_head_sha,
        current_head_sha=current_head_sha,
        readback_effect=readback_effect,
        has_active_writer_conflict=has_active_writer_conflict,
        missing_pr_evidence=missing_pr_evidence,
        expected_payload_sha256=expected_payload_sha256,
    )

    owners = [
        r
        for r in ledger_records
        if isinstance(r, OwnerMarkerRecord) and r.operation_id == operation_id
    ]
    plans = [
        r
        for r in ledger_records
        if isinstance(r, BatchPlanRecord) and r.operation_id == operation_id
    ]
    identity_sha = sha256_hex(
        canonical_json_bytes(
            {
                "operation_id": operation_id,
                "pull_request": pull_request,
                "repository": repository,
            }
        )
    )

    if (
        check_readback
        in {CheckReadback.INCONCLUSIVE, CheckReadback.MISMATCHED, CheckReadback.UNBOUND}
        and lane["next_safe_action"] != "hold"
    ):
        # Keep the original review receipt visible while withholding any
        # further action on an incomplete or conflicting check observation.
        lane["next_safe_action"] = "hold"
        lane["writer_eligibility"] = "held_requires_reconcile"
        lane["reason"] = redact_bounded_text(
            f"native check readback {check_readback.value}"
        )
    if lane["acknowledgment_state"] != "acknowledged":
        readback_effect = None
    effective_check_run_id = check_run_id
    if effective_check_run_id is None and readback_effect is not None:
        raw_cid = readback_effect.get("check_run_id")
        if type(raw_cid) is int:
            effective_check_run_id = raw_cid
    effective_approval_id = approval_review_id
    if effective_approval_id is None and readback_effect is not None:
        raw_aid = readback_effect.get("approval_review_id")
        if type(raw_aid) is int:
            effective_approval_id = raw_aid

    export_payload: dict[str, Any] = {
        "schema": PROJECTION_EXPORT_SCHEMA,
        "authority_model": "github_pr_resident_ledger",
        "local_projection_authoritative": False,
        "repository": repository,
        "pull_request": pull_request,
        "operation_id": operation_id,
        "base_sha": base_sha,
        "projected_head_sha": projected_head_sha,
        "current_head_sha": effective_head,
        "policy_digest": policy_digest,
        "owner_record_ids": [o.record_id for o in owners],
        "plan_record_ids": [p.record_id for p in plans],
        "batches": batches,
        "total_batch_model_calls": total_batch_calls,
        "finding_instances": findings,
        "authorizations": authorizations,
        "resolved_thread_ids": list(resolved_thread_ids),
        "effect_kind": effect_kind,
        "github_effect_id": lane["github_effect_id"],
        "receipt_record_id": lane["receipt_record_id"],
        "check_run_id": effective_check_run_id,
        "check_conclusion": check_conclusion,
        "check_readback": check_readback.value,
        "check_scan_inconclusive": check_readback is CheckReadback.INCONCLUSIVE,
        "approval_review_id": effective_approval_id,
        "reconciled_after_lost_write": lane["reconciled_after_lost_write"],
        # Receipts and effect IDs record delivery. They do not observe the
        # current native App verdict and check, even for an approval write.
        "current_approval_valid": (
            native_approval is not None
            and effect_kind == "pr_review_publish"
            and check_readback is CheckReadback.MATCHED
            and current_head_sha == projected_head_sha
            and lane["acknowledgment_state"] == "acknowledged"
            and check_conclusion == "success"
            and type(approval_review_id) is int
            and approval_review_id > 0
            and type(check_run_id) is int
            and check_run_id > 0
            and type(lane["github_effect_id"]) is int
            and lane["github_effect_id"] > 0
            and native_approval
            == NativeApprovalReadback(
                repository,
                pull_request,
                operation_id,
                projected_head_sha,
                lane["github_effect_id"],
                approval_review_id,
                check_run_id,
            )
        ),
        "acknowledgment_state": lane["acknowledgment_state"],
        "effect_certainty": lane["effect_certainty"],
        "next_safe_action": lane["next_safe_action"],
        "payload_sha256": lane["payload_sha256"],
        "contains_raw_diff": False,
        "contains_raw_prompt": False,
    }
    receipt_ref = write_redacted_artifact(
        rdir,
        export_payload,
        kind="v6_pr_receipt_projection",
        producer_run_id=operation_id,
        schema_version=PROJECTION_EXPORT_SCHEMA,
        subject_ref=subject_ref,
        classification="native_receipt_export",
        provenance="review_v6_pr_ledger",
    )

    if write_sqlite_index:
        sqlite_index = V6LocalProjectionIndex(
            rdir / "checkpoints" / PROJECTION_SQLITE_FILENAME
        )
        sqlite_index.replace_projection(
            operation_id=operation_id,
            head_sha=effective_head,
            batches=batches,
            findings=findings,
            authorizations=authorizations,
            receipt={
                "effect_kind": effect_kind,
                "github_effect_id": lane["github_effect_id"],
                "check_run_id": effective_check_run_id,
                "approval_review_id": effective_approval_id,
                "acknowledgment_state": lane["acknowledgment_state"],
                "reconciled_after_lost_write": lane["reconciled_after_lost_write"],
                "payload_sha256": lane["payload_sha256"],
            },
        )

    manifest_path = rdir / RUN_MANIFEST_FILENAME
    created_at = now_iso
    if manifest_path.exists() and not manifest_path.is_symlink():
        try:
            existing = _load_json_no_symlink(manifest_path)
            if isinstance(existing, dict) and isinstance(
                existing.get("created_at"), str
            ):
                created_at = existing["created_at"]
        except WorkspaceContractError:
            pass

    manifest: dict[str, Any] = {
        "schema": SCHEMA_RUN_MANIFEST,
        "contract_version": CONTRACT_VERSION,
        "layout_version": WORKSPACE_LAYOUT_VERSION,
        "workspace_id": ws_id,
        "product": PRODUCT_NAME,
        "repository_id": repository_id,
        "native_run_id": operation_id,
        "run_namespace": ns,
        "story_id": story_id,
        "ticket_refs": list(ticket_refs),
        "subject_ref": subject_ref,
        "admitted_revision": admitted_revision,
        "authority_mode": "projected_from_remote",
        "writer_eligibility": lane["writer_eligibility"],
        "freshness": {
            "mode": "fresh_readback",
            "observed_at": now_iso,
        },
        "storage_backend": backend,
        "native_store": {
            "kind": "remote_pr_ledger",
            "locator": f"{repository_id}#pr-{pull_request}",
            "native_schema_version": "review.v6/1.0",
            "identity_sha256": identity_sha,
            "inode": None,
            "device": None,
            "adopted_from": None,
        },
        "schema_versions": {
            "checkpoint": SCHEMA_CHECKPOINT,
            "event": SCHEMA_EVENT,
            "artifact_ref": SCHEMA_ARTIFACT_REF,
            "native_receipt": PROJECTION_EXPORT_SCHEMA,
        },
        "created_at": created_at,
        "updated_at": now_iso,
        "record_authority": "immutable_export",
        "contains_secrets": False,
        "contains_raw_prompt": False,
    }
    validated_manifest = write_run_manifest_checked(rdir, manifest)

    seq = next_native_sequence(rdir, product=PRODUCT_NAME, run_id=operation_id)
    corr_id = correlation_id or f"review-v6:{repository}#{pull_request}:{operation_id}"
    prior_events = _read_events_dir(rdir / "events")
    parent_ids = [prior_events[-1]["event_id"]] if prior_events else []

    checkpoints: list[dict[str, Any]] = []
    if batches:
        batch_all_complete = all(b["status"] == "completed" for b in batches)
        b_ack = "acknowledged" if batch_all_complete else "dispatched_unacknowledged"
        b_cert = "confirmed" if batch_all_complete else "unknown"
        b_exec = "completed" if batch_all_complete else "running"
        b_next = "replay" if batch_all_complete else "hold"
        batch_ckpt = validate_checkpoint(
            {
                "schema": SCHEMA_CHECKPOINT,
                "contract_version": CONTRACT_VERSION,
                "workspace_id": ws_id,
                "product": PRODUCT_NAME,
                "repository_id": repository_id,
                "run_id": operation_id,
                "run_namespace": ns,
                "stage_id": "review:batch",
                "story_id": story_id,
                "revision": admitted_revision,
                "subject_ref": subject_ref,
                "input_refs": [],
                "output_refs": [receipt_ref],
                "native_operation_id": operation_id,
                "native_sequence": seq,
                "correlation_id": corr_id,
                "execution_state": b_exec,
                "effect_certainty": b_cert,
                "acknowledgment_state": b_ack,
                "next_safe_action": b_next,
                "authority_mode": "projected_from_remote",
                "writer_eligibility": (
                    "inspect_only" if batch_all_complete else "held_requires_reconcile"
                ),
                "freshness": {"mode": "fresh_readback", "observed_at": now_iso},
                "record_authority": "immutable_export",
                "redacted_reason": redact_bounded_text(
                    f"projected {sum(1 for b in batches if b['reusable'])}/{len(batches)} reusable batch(es), calls={total_batch_calls}"
                ),
                "contains_secrets": False,
                "contains_raw_prompt": False,
                "recorded_at": now_iso,
            },
            run_dir=rdir,
            verify_bytes=True,
        )
        b_path = rdir / "checkpoints" / f"{seq:04d}-review-batch.checkpoint.json"
        b_path.write_bytes(canonical_json_bytes(batch_ckpt) + b"\n")
        checkpoints.append(batch_ckpt)
        b_ev = append_event_jsonl(
            rdir,
            {
                "schema": SCHEMA_EVENT,
                "contract_version": CONTRACT_VERSION,
                "workspace_id": ws_id,
                "product": PRODUCT_NAME,
                "run_id": operation_id,
                "run_namespace": ns,
                "event_id": f"ev-v6-batch-{seq}",
                "native_sequence": seq,
                "event_kind": f"review.v6.batch.{b_ack}.v1",
                "stage_id": "review:batch",
                "revision": admitted_revision,
                "subject_ref": subject_ref,
                "correlation_id": corr_id,
                "causal_parent_event_ids": parent_ids,
                "native_operation_id": operation_id,
                "artifact_refs": [receipt_ref["sha256"]],
                "acknowledgment_state": b_ack,
                "next_safe_action": b_next,
                "summary": batch_ckpt["redacted_reason"],
                "emitted_at": now_iso,
                "record_authority": "immutable_export",
                "contains_secrets": False,
                "contains_raw_prompt": False,
            },
        )
        parent_ids = [b_ev["event_id"]]
        seq += 1

    pub_ckpt = validate_checkpoint(
        {
            "schema": SCHEMA_CHECKPOINT,
            "contract_version": CONTRACT_VERSION,
            "workspace_id": ws_id,
            "product": PRODUCT_NAME,
            "repository_id": repository_id,
            "run_id": operation_id,
            "run_namespace": ns,
            "stage_id": "review:publish",
            "story_id": story_id,
            "revision": admitted_revision,
            "subject_ref": subject_ref,
            "input_refs": [],
            "output_refs": [receipt_ref],
            "native_operation_id": operation_id,
            "native_sequence": seq,
            "correlation_id": corr_id,
            "execution_state": lane["execution_state"],
            "effect_certainty": lane["effect_certainty"],
            "acknowledgment_state": lane["acknowledgment_state"],
            "next_safe_action": lane["next_safe_action"],
            "authority_mode": "projected_from_remote",
            "writer_eligibility": lane["writer_eligibility"],
            "freshness": {"mode": "fresh_readback", "observed_at": now_iso},
            "record_authority": "immutable_export",
            "redacted_reason": lane["reason"],
            "contains_secrets": False,
            "contains_raw_prompt": False,
            "recorded_at": now_iso,
        },
        run_dir=rdir,
        verify_bytes=True,
    )
    p_path = rdir / "checkpoints" / f"{seq:04d}-review-publish.checkpoint.json"
    p_path.write_bytes(canonical_json_bytes(pub_ckpt) + b"\n")
    checkpoints.append(pub_ckpt)
    pub_ev = append_event_jsonl(
        rdir,
        {
            "schema": SCHEMA_EVENT,
            "contract_version": CONTRACT_VERSION,
            "workspace_id": ws_id,
            "product": PRODUCT_NAME,
            "run_id": operation_id,
            "run_namespace": ns,
            "event_id": f"ev-v6-publish-{seq}",
            "native_sequence": seq,
            "event_kind": f"review.v6.publish.{lane['acknowledgment_state']}.v1",
            "stage_id": "review:publish",
            "revision": admitted_revision,
            "subject_ref": subject_ref,
            "correlation_id": corr_id,
            "causal_parent_event_ids": parent_ids,
            "native_operation_id": operation_id,
            "artifact_refs": [receipt_ref["sha256"]],
            "acknowledgment_state": lane["acknowledgment_state"],
            "next_safe_action": lane["next_safe_action"],
            "summary": lane["reason"],
            "emitted_at": now_iso,
            "record_authority": "immutable_export",
            "contains_secrets": False,
            "contains_raw_prompt": False,
        },
    )
    derived = write_derived_status_views(sensei_root, run_dir=rdir)
    return {
        "run_dir": str(rdir),
        "run_namespace": ns,
        "manifest": validated_manifest,
        "checkpoints": checkpoints,
        "event": pub_ev,
        "receipt_ref": receipt_ref,
        "export_payload": export_payload,
        "derived_status": derived,
        "sqlite_projection_path": (
            str(rdir / "checkpoints" / PROJECTION_SQLITE_FILENAME)
            if write_sqlite_index
            else None
        ),
    }


def reconstruct_v6_workspace_from_pr_evidence(
    sensei_root: str | Path,
    *,
    repository: str,
    pull_request: int,
    operation_id: str,
    projected_head_sha: str,
    ledger_records: Sequence[V6LedgerRecord],
    current_head_sha: str | None = None,
    base_sha: str | None = None,
    policy_digest: str | None = None,
    workspace_id: str | None = None,
    correlation_id: str | None = None,
    story_id: str | None = None,
    readback_effect: Mapping[str, Any] | None = None,
    check_run_id: int | None = None,
    check_conclusion: str | None = None,
    approval_review_id: int | None = None,
    native_approval: NativeApprovalReadback | None = None,
    check_readback: CheckReadback = CheckReadback.NOT_OBSERVED,
    resolved_thread_ids: Sequence[str] = (),
    has_active_writer_conflict: bool = False,
    missing_pr_evidence: Sequence[str] = (),
    expected_payload_sha256: str | None = None,
    recorded_at: str | None = None,
) -> dict[str, Any]:
    """Rebuild local workspace projection and SQLite index after ephemeral disk loss.

    Requires authenticated PR-resident ledger records; never relies on optional
    Actions cache or prior local SQLite state.
    """
    return project_v6_pr_ledger(
        sensei_root,
        repository=repository,
        pull_request=pull_request,
        operation_id=operation_id,
        projected_head_sha=projected_head_sha,
        ledger_records=ledger_records,
        current_head_sha=current_head_sha,
        base_sha=base_sha,
        policy_digest=policy_digest,
        workspace_id=workspace_id,
        correlation_id=correlation_id,
        story_id=story_id,
        readback_effect=readback_effect,
        check_run_id=check_run_id,
        check_conclusion=check_conclusion,
        approval_review_id=approval_review_id,
        native_approval=native_approval,
        check_readback=check_readback,
        resolved_thread_ids=resolved_thread_ids,
        has_active_writer_conflict=has_active_writer_conflict,
        missing_pr_evidence=missing_pr_evidence,
        expected_payload_sha256=expected_payload_sha256,
        recorded_at=recorded_at,
        write_sqlite_index=True,
    )


def inspect_v6_workspace_offline(
    sensei_root: str | Path,
    run_namespace: str,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Inspect last-seen hosted projection when remote PR authority is unavailable.

    Always reports ``freshness_mode="last_seen_export"``, exact
    ``last_seen_age_seconds``, ``authoritative_approval=False``, and
    ``next_safe_action="hold"``.
    """
    info = inspect_workspace_run(
        sensei_root, run_namespace, now=now, verify_artifacts=True
    )
    info["freshness_mode"] = "last_seen_export"
    info["remote_authority_available"] = False
    info["authoritative_approval"] = False
    info["next_safe_action"] = "hold"
    info["capabilities"] = review_sensei_capability_matrix()
    return info


def project_v6_pilot_outcome(
    sensei_root: str | Path,
    *,
    repository: str,
    pull_request: int,
    operation_id: str,
    head_sha: str,
    outcome: Any,
    base_sha: str | None = None,
    workspace_id: str | None = None,
    correlation_id: str | None = None,
    story_id: str | None = None,
    recorded_at: str | None = None,
    summary_reason: SummaryReason | None = None,
) -> dict[str, Any]:
    """Project a ``V6PilotRunOutcome`` into Review's workspace when opted in."""
    now_iso = recorded_at or utc_now_iso()
    root_manifest = initialize_workspace_root(
        sensei_root,
        workspace_id=workspace_id,
        storage_backend=_validate_hosted_backend(None),
        created_at=now_iso,
    )
    ws_id = root_manifest["workspace_id"]
    repository_id = repository if ":" in repository else f"github:{repository}"
    ns = derive_run_namespace(operation_id, repository_id)
    rdir = run_directory(sensei_root, PRODUCT_NAME, ns)
    ensure_run_subdirs(rdir)
    subject_ref = compute_subject_ref(
        repository=repository,
        pull_request=pull_request,
        base_sha=base_sha,
        head_sha=head_sha,
    )
    out_dict = outcome.to_dict()
    status = str(out_dict.get("status") or "unknown")
    raw_effect_id = out_dict.get("github_effect_id")
    raw_receipt_id = out_dict.get("receipt_record_id")
    has_effect_id = (type(raw_effect_id) is int and raw_effect_id > 0) or (
        isinstance(raw_effect_id, str) and bool(raw_effect_id.strip())
    )
    has_receipt_id = isinstance(raw_receipt_id, str) and bool(raw_receipt_id.strip())
    receipt_matches_op = has_receipt_id and (
        not raw_receipt_id.startswith("receipt:v6:")
        or f":{operation_id}:" in raw_receipt_id
    )
    recovery = getattr(outcome, "recovery_outcome", None)
    recovery_bound = True
    if recovery is not None:
        rec_op = getattr(recovery, "operation_id", None)
        rec_head = getattr(recovery, "pr_head_sha", None)
        recovery_bound = (rec_op is None or rec_op == operation_id) and (
            rec_head is None or rec_head == head_sha
        )
    has_confirmed_effect = has_effect_id and receipt_matches_op and recovery_bound
    if status == "completed" and has_confirmed_effect:
        ack_state = "acknowledged"
        effect_cert = "confirmed"
        exec_state = "completed"
        next_action = "replay"
        writer_elig = "inspect_only"
    elif status == "completed":
        ack_state = "unknown"
        effect_cert = "unknown"
        exec_state = "unknown"
        next_action = "hold"
        writer_elig = "held_requires_reconcile"
    elif status in {"paused", "throttled"}:
        ack_state = "intent_committed"
        effect_cert = "pending"
        exec_state = "running"
        next_action = "reconcile"
        writer_elig = "held_requires_reconcile"
    else:
        ack_state = "unknown"
        effect_cert = "unknown"
        exec_state = "unknown"
        next_action = "hold"
        writer_elig = "held_requires_reconcile"

    missing_observation = summary_reason not in (None, SummaryReason.OTHER_EFFECT)
    if missing_observation:
        next_action = "hold"
        writer_elig = "held_requires_reconcile"
    freshness = {
        "mode": "last_seen_export" if missing_observation else "fresh_readback",
        "observed_at": now_iso,
    }
    redacted_payload: dict[str, Any] = {
        "schema": PROJECTION_EXPORT_SCHEMA,
        "authority_model": "github_pr_resident_ledger",
        "local_projection_authoritative": False,
        "projection_mode": "outcome_summary",
        "summary_reason": summary_reason.value if summary_reason else None,
        "next_safe_action": next_action,
        "current_approval_valid": False,
        "repository": repository,
        "pull_request": pull_request,
        "operation_id": operation_id,
        "head_sha": head_sha,
        "status": status,
        "receipt_record_id": out_dict.get("receipt_record_id"),
        "github_effect_id": out_dict.get("github_effect_id"),
        "check_run_id": out_dict.get("check_run_id"),
        "check_conclusion": out_dict.get("check_conclusion"),
        "approval_review_id": out_dict.get("approval_review_id"),
        "resolved_thread_ids": list(getattr(outcome, "resolved_thread_ids", ())),
        "reconciled_from_existing_effect": bool(
            out_dict.get("reconciled_from_existing_effect", False)
        ),
        "reconciled_after_lost_write": bool(
            out_dict.get("reconciled_after_lost_write", False)
        ),
        "model_calls_started": out_dict.get("model_calls_started"),
        "operation_model_calls_total": out_dict.get("operation_model_calls_total"),
        "contains_raw_diff": False,
        "contains_raw_prompt": False,
    }
    receipt_ref = write_redacted_artifact(
        rdir,
        redacted_payload,
        kind="v6_pilot_outcome_projection",
        producer_run_id=operation_id,
        schema_version=PROJECTION_EXPORT_SCHEMA,
        subject_ref=subject_ref,
        classification="native_receipt_export",
        provenance="review_v6_pilot_runner",
    )
    identity_sha = sha256_hex(
        canonical_json_bytes(
            {
                "operation_id": operation_id,
                "pull_request": pull_request,
                "repository": repository,
            }
        )
    )
    manifest_path = rdir / RUN_MANIFEST_FILENAME
    created_at = now_iso
    if manifest_path.exists() and not manifest_path.is_symlink():
        try:
            existing = _load_json_no_symlink(manifest_path)
            if isinstance(existing, dict) and isinstance(
                existing.get("created_at"), str
            ):
                created_at = existing["created_at"]
        except WorkspaceContractError:
            pass
    manifest = write_run_manifest_checked(
        rdir,
        {
            "schema": SCHEMA_RUN_MANIFEST,
            "contract_version": CONTRACT_VERSION,
            "layout_version": WORKSPACE_LAYOUT_VERSION,
            "workspace_id": ws_id,
            "product": PRODUCT_NAME,
            "repository_id": repository_id,
            "native_run_id": operation_id,
            "run_namespace": ns,
            "story_id": story_id,
            "ticket_refs": [],
            "subject_ref": subject_ref,
            "admitted_revision": 1,
            "authority_mode": "projected_from_remote",
            "writer_eligibility": writer_elig,
            "freshness": freshness,
            "storage_backend": _validate_hosted_backend(None),
            "native_store": {
                "kind": "remote_pr_ledger",
                "locator": f"{repository_id}#pr-{pull_request}",
                "native_schema_version": "review.v6/1.0",
                "identity_sha256": identity_sha,
                "inode": None,
                "device": None,
                "adopted_from": None,
            },
            "schema_versions": {
                "checkpoint": SCHEMA_CHECKPOINT,
                "event": SCHEMA_EVENT,
                "artifact_ref": SCHEMA_ARTIFACT_REF,
                "native_receipt": PROJECTION_EXPORT_SCHEMA,
            },
            "created_at": created_at,
            "updated_at": now_iso,
            "record_authority": "immutable_export",
            "contains_secrets": False,
            "contains_raw_prompt": False,
        },
    )
    seq = next_native_sequence(rdir, product=PRODUCT_NAME, run_id=operation_id)
    corr_id = correlation_id or f"review-v6:{repository}#{pull_request}:{operation_id}"
    reason = redact_bounded_text(
        f"v6 pilot outcome status={status}"
        + (f", summary only ({summary_reason.value})" if summary_reason else "")
    )
    ckpt = validate_checkpoint(
        {
            "schema": SCHEMA_CHECKPOINT,
            "contract_version": CONTRACT_VERSION,
            "workspace_id": ws_id,
            "product": PRODUCT_NAME,
            "repository_id": repository_id,
            "run_id": operation_id,
            "run_namespace": ns,
            "stage_id": "review:publish",
            "story_id": story_id,
            "revision": 1,
            "subject_ref": subject_ref,
            "input_refs": [],
            "output_refs": [receipt_ref],
            "native_operation_id": operation_id,
            "native_sequence": seq,
            "correlation_id": corr_id,
            "execution_state": exec_state,
            "effect_certainty": effect_cert,
            "acknowledgment_state": ack_state,
            "next_safe_action": next_action,
            "authority_mode": "projected_from_remote",
            "writer_eligibility": writer_elig,
            "freshness": freshness,
            "record_authority": "immutable_export",
            "redacted_reason": reason,
            "contains_secrets": False,
            "contains_raw_prompt": False,
            "recorded_at": now_iso,
        },
        run_dir=rdir,
        verify_bytes=True,
    )
    (rdir / "checkpoints" / f"{seq:04d}-review-publish.checkpoint.json").write_bytes(
        canonical_json_bytes(ckpt) + b"\n"
    )
    ev = append_event_jsonl(
        rdir,
        {
            "schema": SCHEMA_EVENT,
            "contract_version": CONTRACT_VERSION,
            "workspace_id": ws_id,
            "product": PRODUCT_NAME,
            "run_id": operation_id,
            "run_namespace": ns,
            "event_id": f"ev-v6-pilot-{seq}",
            "native_sequence": seq,
            "event_kind": f"review.v6.pilot.{status}.v1",
            "stage_id": "review:publish",
            "revision": 1,
            "subject_ref": subject_ref,
            "correlation_id": corr_id,
            "causal_parent_event_ids": [],
            "native_operation_id": operation_id,
            "artifact_refs": [receipt_ref["sha256"]],
            "acknowledgment_state": ack_state,
            "next_safe_action": next_action,
            "summary": reason,
            "emitted_at": now_iso,
            "record_authority": "immutable_export",
            "contains_secrets": False,
            "contains_raw_prompt": False,
        },
    )
    derived = write_derived_status_views(sensei_root, run_dir=rdir)
    return {
        "run_dir": str(rdir),
        "run_namespace": ns,
        "manifest": manifest,
        "checkpoint": ckpt,
        "event": ev,
        "receipt_ref": receipt_ref,
        "derived_status": derived,
    }


__all__ = [
    "AUTHORITY_NON_AUTHORITATIVE",
    "PROJECTION_EXPORT_SCHEMA",
    "PROJECTION_SCHEMA_VERSION",
    "PROJECTION_SQLITE_FILENAME",
    "V6LocalProjectionIndex",
    "backup_projection_sqlite",
    "inspect_v6_workspace_offline",
    "open_restored_projection_readonly",
    "project_v6_pilot_outcome",
    "project_v6_pr_ledger",
    "reconstruct_v6_workspace_from_pr_evidence",
]
