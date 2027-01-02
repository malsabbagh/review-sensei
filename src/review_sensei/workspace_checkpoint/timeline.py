"""Run directory creation, content-addressed artifacts, causal events, and status rebuild."""

from __future__ import annotations

import heapq
import json
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..execution_ledger import (
    record_read_only_export,
    record_unresolved_acknowledgement,
)
from .contract import (
    CONTRACT_VERSION,
    DERIVED_STATUS_FILENAME,
    EVENTS_JSONL_FILENAME,
    PRODUCT_NAME,
    PRODUCTS,
    RUN_MANIFEST_FILENAME,
    RUN_SUBDIRS,
    SCHEMA_ARTIFACT_REF,
    SCHEMA_DERIVED_STATUS,
    TIMELINE_MARKDOWN_FILENAME,
    WORKSPACE_LAYOUT_VERSION,
    WORKSPACE_ROOT_FILENAME,
    NativeEvidenceBinding,
    WorkspaceContractError,
    _atomic_write_bytes,
    _load_json_no_symlink,
    _require,
    _require_regular_non_symlink,
    _scan_no_secrets,
    canonical_json_bytes,
    sha256_hex,
    validate_artifact_ref,
    validate_checkpoint,
    validate_derived_status,
    validate_event,
    validate_run_manifest,
    validate_workspace_root_manifest,
)

if TYPE_CHECKING:
    from ..transport_intent import DispatchGrant, DispatchJournal


def ensure_run_subdirs(rdir: Path) -> None:
    if rdir.exists() or rdir.is_symlink():
        _require_regular_non_symlink(rdir, allow_missing=False, expect_dir=True)
    else:
        rdir.mkdir(parents=True, exist_ok=True)
    for sub in RUN_SUBDIRS:
        sub_path = rdir / sub
        if sub_path.exists() or sub_path.is_symlink():
            _require_regular_non_symlink(sub_path, allow_missing=False, expect_dir=True)
        else:
            sub_path.mkdir(parents=True, exist_ok=True)
    (rdir / "artifacts" / "sha256").mkdir(parents=True, exist_ok=True)


def write_redacted_artifact(
    rdir: Path,
    payload: Mapping[str, Any] | bytes,
    *,
    kind: str,
    producer_run_id: str,
    schema_version: str,
    subject_ref: str,
    classification: str = "native_receipt_export",
    provenance: str = "review_sensei_native",
    media_type: str = "application/json",
    producer: str = PRODUCT_NAME,
) -> dict[str, Any]:
    """Write redacted bytes to ``artifacts/sha256/<sha256>`` and return ArtifactRef."""
    if isinstance(payload, bytes):
        raw = payload
        if media_type.lower() == "application/json":
            parsed = json.loads(raw.decode("utf-8"))
            _scan_no_secrets(parsed, f"artifact:{kind}")
        else:
            _scan_no_secrets(raw.decode("utf-8", errors="replace"), f"artifact:{kind}")
    else:
        plain = dict(payload)
        _scan_no_secrets(plain, f"artifact:{kind}")
        raw = canonical_json_bytes(plain)

    digest = sha256_hex(raw)
    rel = f"artifacts/sha256/{digest}"
    dest = rdir / rel
    if not dest.exists():
        _atomic_write_bytes(dest, raw)
    else:
        _require_regular_non_symlink(dest, allow_missing=False, expect_dir=False)
        existing_raw = dest.read_bytes()
        _require(
            sha256_hex(existing_raw) == digest,
            "artifact_digest_mismatch",
            f"Existing artifact blob at {rel} failed digest check.",
        )

    ref: dict[str, Any] = {
        "schema": SCHEMA_ARTIFACT_REF,
        "sha256": digest,
        "bytes": len(raw),
        "media_type": media_type,
        "relative_path": rel,
        "kind": kind,
        "producer": producer,
        "producer_run_id": producer_run_id,
        "schema_version": schema_version,
        "subject_ref": subject_ref,
        "classification": classification,
        "provenance": provenance,
        "contains_secrets": False,
        "contains_raw_prompt": False,
    }
    return validate_artifact_ref(ref, run_dir=rdir, verify_bytes=True)


def _event_key(ev: Mapping[str, Any]) -> str:
    return f"{ev['product']}/{ev['run_id']}/{ev['event_id']}"


def order_events_causally(raw_events: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Deduplicate, verify monotonic sequences, and compute causal partial order.

    Wall-clock timestamps (``emitted_at``) are never used to invent event order.
    """
    deduped: dict[str, dict[str, Any]] = {}
    key_to_digest: dict[str, str] = {}
    event_id_to_keys: dict[str, list[str]] = defaultdict(list)
    by_producer: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for raw_ev in raw_events:
        ev = validate_event(dict(raw_ev))
        key = _event_key(ev)
        digest = sha256_hex(canonical_json_bytes(ev))
        if key in deduped:
            _require(
                key_to_digest[key] == digest,
                "corrupt_event_log",
                f"Conflicting duplicate event payload for {key}.",
            )
            continue
        deduped[key] = ev
        key_to_digest[key] = digest
        event_id_to_keys[ev["event_id"]].append(key)
        by_producer[(ev["product"], ev["run_id"])].append(ev)

    if not deduped:
        return {
            "events": [],
            "causal_order_status": "empty",
            "unrelated_pairs": [],
            "deduped_duplicates": 0,
        }

    edges: dict[str, set[str]] = {k: set() for k in deduped}
    indegree: dict[str, int] = {k: 0 for k in deduped}
    for (prod, rid), evs in by_producer.items():
        evs.sort(key=lambda item: item["native_sequence"])
        seen_seqs: set[int] = set()
        for idx, ev in enumerate(evs):
            seq = ev["native_sequence"]
            _require(
                seq not in seen_seqs,
                "corrupt_event_log",
                f"Duplicate native_sequence {seq} for {prod}/{rid}.",
            )
            seen_seqs.add(seq)
            if idx > 0:
                prev_key = _event_key(evs[idx - 1])
                curr_key = _event_key(ev)
                if curr_key not in edges[prev_key]:
                    edges[prev_key].add(curr_key)
                    indegree[curr_key] += 1

    for key, ev in deduped.items():
        for parent_ref in ev["causal_parent_event_ids"]:
            if parent_ref in deduped:
                parent_key = parent_ref
            else:
                matches = event_id_to_keys.get(parent_ref, [])
                if len(matches) == 1:
                    parent_key = matches[0]
                else:
                    continue
            if parent_key == key:
                raise WorkspaceContractError(
                    "corrupt_event_log",
                    f"Event {key} references itself as causal parent.",
                )
            pev = deduped[parent_key]
            if (pev["product"], pev["run_id"]) == (ev["product"], ev["run_id"]):
                _require(
                    pev["native_sequence"] < ev["native_sequence"],
                    "corrupt_event_log",
                    f"Causal sequence regression in {ev['product']}/{ev['run_id']}: "
                    f"{pev['event_id']} (seq {pev['native_sequence']}) -> "
                    f"{ev['event_id']} (seq {ev['native_sequence']}).",
                )
            if key not in edges[parent_key]:
                edges[parent_key].add(key)
                indegree[key] += 1

    heap: list[str] = [k for k, deg in indegree.items() if deg == 0]
    heapq.heapify(heap)
    ordered_keys: list[str] = []
    while heap:
        cur = heapq.heappop(heap)
        ordered_keys.append(cur)
        for nxt in sorted(edges[cur]):
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                heapq.heappush(heap, nxt)
    _require(
        len(ordered_keys) == len(deduped),
        "corrupt_event_log",
        "Cycle detected in causal event graph.",
    )

    reachable: dict[str, set[str]] = {k: set() for k in ordered_keys}
    for key in reversed(ordered_keys):
        for nxt in edges[key]:
            reachable[key].add(nxt)
            reachable[key].update(reachable[nxt])

    unrelated_pairs: list[list[str]] = []
    sorted_keys = sorted(deduped.keys())
    for i in range(len(sorted_keys)):
        for j in range(i + 1, len(sorted_keys)):
            a, b = sorted_keys[i], sorted_keys[j]
            if b not in reachable[a] and a not in reachable[b]:
                unrelated_pairs.append([a, b])

    timeline = [
        {
            "product": deduped[k]["product"],
            "run_id": deduped[k]["run_id"],
            "run_namespace": deduped[k]["run_namespace"],
            "event_id": deduped[k]["event_id"],
            "native_sequence": deduped[k]["native_sequence"],
            "event_kind": deduped[k]["event_kind"],
            "stage_id": deduped[k]["stage_id"],
            "revision": deduped[k]["revision"],
            "subject_ref": deduped[k]["subject_ref"],
            "correlation_id": deduped[k]["correlation_id"],
            "causal_parent_event_ids": list(deduped[k]["causal_parent_event_ids"]),
            "acknowledgment_state": deduped[k]["acknowledgment_state"],
            "next_safe_action": deduped[k]["next_safe_action"],
            "summary": deduped[k]["summary"],
        }
        for k in ordered_keys
    ]
    status = (
        "partial_order_unknown_concurrent" if unrelated_pairs else "total_causal_order"
    )
    return {
        "events": timeline,
        "causal_order_status": status,
        "unrelated_pairs": unrelated_pairs,
        "deduped_duplicates": len(raw_events) - len(deduped),
    }


def _read_events_dir(events_dir: Path) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    if not events_dir.exists():
        return collected
    _require_regular_non_symlink(events_dir, allow_missing=False, expect_dir=True)
    for entry in sorted(events_dir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith("."):
            continue
        _require_regular_non_symlink(entry, allow_missing=False, expect_dir=False)
        if entry.suffix == ".jsonl":
            raw_text = entry.read_text(encoding="utf-8")
            for lineno, line in enumerate(raw_text.splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise WorkspaceContractError(
                        "corrupt_event_log",
                        f"Malformed JSON in {entry.name}:{lineno}.",
                    ) from exc
                _require(
                    type(obj) is dict,
                    "corrupt_event_log",
                    f"{entry.name}:{lineno} must be a JSON object.",
                )
                collected.append(obj)
        elif entry.suffix == ".json":
            obj = _load_json_no_symlink(entry)
            if type(obj) is list:
                for item in obj:
                    _require(
                        type(item) is dict,
                        "corrupt_event_log",
                        f"{entry.name} elements must be JSON objects.",
                    )
                    collected.append(item)
            elif type(obj) is dict:
                collected.append(obj)
            else:
                raise WorkspaceContractError(
                    "corrupt_event_log",
                    f"{entry.name} must be a JSON object or list.",
                )
    return collected


def append_event_jsonl(rdir: Path, event: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and append an immutable event record idempotently to ``events.jsonl``."""
    validated = validate_event(dict(event))
    events_path = rdir / "events" / EVENTS_JSONL_FILENAME
    existing = _read_events_dir(rdir / "events")
    target_key = _event_key(validated)
    target_digest = sha256_hex(canonical_json_bytes(validated))
    for item in existing:
        if _event_key(item) == target_key:
            _require(
                sha256_hex(canonical_json_bytes(item)) == target_digest,
                "corrupt_event_log",
                f"Conflicting duplicate event payload for {target_key}.",
            )
            return validated
    order_events_causally([*existing, validated])
    line = canonical_json_bytes(validated) + b"\n"
    existing_bytes = events_path.read_bytes() if events_path.exists() else b""
    _atomic_write_bytes(events_path, existing_bytes + line)
    return validated


def next_native_sequence(rdir: Path, *, product: str, run_id: str) -> int:
    """Return the next monotonic ``native_sequence`` for ``(product, run_id)``."""
    max_seq = 0
    for ev in _read_events_dir(rdir / "events"):
        if ev.get("product") == product and ev.get("run_id") == run_id:
            seq = ev.get("native_sequence")
            if type(seq) is int and seq > max_seq:
                max_seq = seq
    ckpt_dir = rdir / "checkpoints"
    if ckpt_dir.exists() and not ckpt_dir.is_symlink() and ckpt_dir.is_dir():
        for cfile in ckpt_dir.iterdir():
            if not cfile.name.endswith(".checkpoint.json"):
                continue
            try:
                ckpt = _load_json_no_symlink(cfile)
            except WorkspaceContractError:
                continue
            if (
                isinstance(ckpt, dict)
                and ckpt.get("product") == product
                and ckpt.get("run_id") == run_id
                and type(ckpt.get("native_sequence")) is int
                and ckpt["native_sequence"] > max_seq
            ):
                max_seq = ckpt["native_sequence"]
    return max_seq + 1


def write_run_manifest_checked(
    rdir: Path, manifest: Mapping[str, Any]
) -> dict[str, Any]:
    """Validate and write ``manifest.json``, refusing namespace/identity collisions."""
    validated = validate_run_manifest(dict(manifest))
    manifest_path = rdir / RUN_MANIFEST_FILENAME
    if manifest_path.exists() or manifest_path.is_symlink():
        existing = validate_run_manifest(_load_json_no_symlink(manifest_path))
        for field_name in ("product", "repository_id", "native_run_id", "workspace_id"):
            if existing[field_name] != validated[field_name]:
                raise WorkspaceContractError(
                    "run_namespace_collision",
                    f"Existing run manifest binds {field_name}={existing[field_name]!r}, "
                    f"conflicts with {validated[field_name]!r}.",
                )
    _atomic_write_bytes(manifest_path, canonical_json_bytes(validated) + b"\n")
    return validated


def rebuild_derived_status(
    sensei_root: str | Path,
    *,
    expected_workspace_id: str | None = None,
    verify_artifacts: bool = True,
) -> dict[str, Any]:
    """Strictly read-only rebuild of derived status and causal timeline."""
    root = Path(sensei_root)
    _require_regular_non_symlink(root, allow_missing=False, expect_dir=True)
    root_manifest = validate_workspace_root_manifest(
        _load_json_no_symlink(root / WORKSPACE_ROOT_FILENAME)
    )
    ws_id = root_manifest["workspace_id"]
    if expected_workspace_id is not None:
        _require(
            ws_id == expected_workspace_id,
            "workspace_id_mismatch",
            f"Expected workspace_id {expected_workspace_id!r}, got {ws_id!r}.",
        )

    products_summary: dict[str, dict[str, Any]] = {}
    all_events: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []

    for product in PRODUCTS:
        runs_dir = root / product / f"v{WORKSPACE_LAYOUT_VERSION}" / "runs"
        if not runs_dir.exists() and not runs_dir.is_symlink():
            prod_dir = root / product
            incompat = False
            if prod_dir.exists() and not prod_dir.is_symlink() and prod_dir.is_dir():
                for child in sorted(prod_dir.iterdir(), key=lambda p: p.name):
                    if (
                        child.name.startswith("v")
                        and child.name != f"v{WORKSPACE_LAYOUT_VERSION}"
                    ):
                        incompat = True
                        issues.append(
                            {
                                "code": "unsupported_layout_version",
                                "product": product,
                                "run_namespace": None,
                                "message": f"Found unsupported layout directory {product}/{child.name}.",
                            }
                        )
            products_summary[product] = {
                "presence": "incompatible_version" if incompat else "absent",
                "failed_gate": False,
                "run_count": 0,
                "runs": [],
            }
            continue

        _require_regular_non_symlink(runs_dir, allow_missing=False, expect_dir=True)
        run_entries = [
            p
            for p in sorted(runs_dir.iterdir(), key=lambda item: item.name)
            if not p.name.startswith(".")
        ]
        if not run_entries:
            products_summary[product] = {
                "presence": "absent",
                "failed_gate": False,
                "run_count": 0,
                "runs": [],
            }
            continue

        run_summaries: list[dict[str, Any]] = []
        prod_presence = "present"

        for rdir in run_entries:
            if not rdir.is_dir() or rdir.is_symlink():
                prod_presence = "corrupt"
                issues.append(
                    {
                        "code": "unsafe_workspace_path",
                        "product": product,
                        "run_namespace": rdir.name,
                        "message": "Run directory is not a regular directory.",
                    }
                )
                run_summaries.append(
                    {
                        "run_namespace": rdir.name,
                        "native_run_id": None,
                        "repository_id": None,
                        "subject_ref": None,
                        "admitted_revision": None,
                        "authority_mode": None,
                        "writer_eligibility": None,
                        "freshness_mode": None,
                        "presence": "corrupt",
                        "last_stage_id": None,
                        "last_safe_action": "hold",
                        "event_count": 0,
                        "verified_artifact_count": 0,
                        "missing_or_corrupt_artifacts": 0,
                    }
                )
                continue

            manifest_path = rdir / RUN_MANIFEST_FILENAME
            try:
                manifest = validate_run_manifest(_load_json_no_symlink(manifest_path))
                _require(
                    manifest["workspace_id"] == ws_id,
                    "workspace_id_mismatch",
                    "Run manifest workspace_id does not match root.",
                )
                _require(
                    manifest["product"] == product,
                    "invalid_workspace_contract",
                    "Run manifest product does not match directory.",
                )
                _require(
                    manifest["run_namespace"] == rdir.name,
                    "run_namespace_collision",
                    "Run manifest run_namespace does not match directory name.",
                )
            except WorkspaceContractError as exc:
                rp = (
                    "incompatible_version"
                    if exc.code
                    in {"unsupported_schema_version", "unsupported_layout_version"}
                    else "corrupt"
                )
                if prod_presence == "present":
                    prod_presence = rp
                issues.append(
                    {
                        "code": exc.code,
                        "product": product,
                        "run_namespace": rdir.name,
                        "message": str(exc)[:512],
                    }
                )
                run_summaries.append(
                    {
                        "run_namespace": rdir.name,
                        "native_run_id": None,
                        "repository_id": None,
                        "subject_ref": None,
                        "admitted_revision": None,
                        "authority_mode": None,
                        "writer_eligibility": None,
                        "freshness_mode": None,
                        "presence": rp,
                        "last_stage_id": None,
                        "last_safe_action": (
                            "unsupported" if rp == "incompatible_version" else "hold"
                        ),
                        "event_count": 0,
                        "verified_artifact_count": 0,
                        "missing_or_corrupt_artifacts": 0,
                    }
                )
                continue

            run_presence = "present"
            verified_artifacts = 0
            bad_artifacts = 0
            seen_artifact_digests: set[str] = set()
            last_stage_id: str | None = None
            last_safe_action = "inspect"
            last_seq = -1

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
                        if ckpt["native_sequence"] >= last_seq:
                            last_seq = ckpt["native_sequence"]
                            last_stage_id = ckpt["stage_id"]
                            last_safe_action = ckpt["next_safe_action"]
                        if verify_artifacts:
                            for ref in (*ckpt["input_refs"], *ckpt["output_refs"]):
                                if ref["sha256"] in seen_artifact_digests:
                                    continue
                                seen_artifact_digests.add(ref["sha256"])
                                try:
                                    validate_artifact_ref(
                                        ref, run_dir=rdir, verify_bytes=True
                                    )
                                    verified_artifacts += 1
                                except WorkspaceContractError as exc:
                                    bad_artifacts += 1
                                    run_presence = "corrupt"
                                    last_safe_action = "hold"
                                    issues.append(
                                        {
                                            "code": exc.code,
                                            "product": product,
                                            "run_namespace": rdir.name,
                                            "message": str(exc)[:512],
                                        }
                                    )
                    except WorkspaceContractError as exc:
                        run_presence = "corrupt"
                        last_safe_action = "hold"
                        issues.append(
                            {
                                "code": exc.code,
                                "product": product,
                                "run_namespace": rdir.name,
                                "message": str(exc)[:512],
                            }
                        )

            if (
                manifest["freshness"]["mode"] in {"last_seen_export", "offline_archive"}
                and run_presence == "present"
            ):
                run_presence = "stale"

            run_events: list[dict[str, Any]] = []
            try:
                run_events = _read_events_dir(rdir / "events")
                for ev in run_events:
                    _require(
                        ev["workspace_id"] == ws_id
                        and ev["product"] == product
                        and ev["run_namespace"] == rdir.name,
                        "corrupt_event_log",
                        "Event identity does not match run manifest.",
                    )
                    all_events.append(ev)
            except WorkspaceContractError as exc:
                run_presence = "corrupt"
                last_safe_action = "hold"
                issues.append(
                    {
                        "code": exc.code,
                        "product": product,
                        "run_namespace": rdir.name,
                        "message": str(exc)[:512],
                    }
                )

            if run_presence == "corrupt":
                prod_presence = "corrupt"
            elif run_presence == "stale" and prod_presence == "present":
                prod_presence = "stale"

            run_summaries.append(
                {
                    "run_namespace": rdir.name,
                    "native_run_id": manifest["native_run_id"],
                    "repository_id": manifest["repository_id"],
                    "subject_ref": manifest["subject_ref"],
                    "admitted_revision": manifest["admitted_revision"],
                    "authority_mode": manifest["authority_mode"],
                    "writer_eligibility": manifest["writer_eligibility"],
                    "freshness_mode": manifest["freshness"]["mode"],
                    "presence": run_presence,
                    "last_stage_id": last_stage_id,
                    "last_safe_action": last_safe_action,
                    "event_count": len(run_events),
                    "verified_artifact_count": verified_artifacts,
                    "missing_or_corrupt_artifacts": bad_artifacts,
                }
            )

        products_summary[product] = {
            "presence": prod_presence,
            "failed_gate": False,
            "run_count": len(run_summaries),
            "runs": run_summaries,
        }

    try:
        ordered = order_events_causally(all_events)
    except WorkspaceContractError as exc:
        ordered = {
            "events": [],
            "causal_order_status": "empty",
            "unrelated_pairs": [],
        }
        issues.append(
            {
                "code": exc.code,
                "product": None,
                "run_namespace": None,
                "message": str(exc)[:512],
            }
        )

    derived: dict[str, Any] = {
        "schema": SCHEMA_DERIVED_STATUS,
        "contract_version": CONTRACT_VERSION,
        "workspace_id": ws_id,
        "authoritative": False,
        "disposable": True,
        "dispatch_authority": False,
        "causal_order_status": ordered["causal_order_status"],
        "products": products_summary,
        "timeline": ordered["events"],
        "unrelated_pairs": ordered["unrelated_pairs"],
        "issues": issues,
    }
    return validate_derived_status(derived)


def render_timeline_markdown(derived_status: Mapping[str, Any]) -> str:
    """Render a deterministic, bounded Markdown summary of derived status."""
    validated = validate_derived_status(dict(derived_status))
    lines = [
        f"# Sensei Workspace Timeline ({validated['workspace_id']})",
        "",
        "> Derived, disposable read-only view (`authoritative: false`, `dispatch_authority: false`).",
        f"> Causal order status: `{validated['causal_order_status']}`",
        "",
        "## Products",
        "",
        "| Product | Presence | Runs | Last Stage | Freshness | Writer Eligibility | Next Safe Action |",
        "| --- | --- | ---: | --- | --- | --- | --- |",
    ]
    for product in PRODUCTS:
        ps = validated["products"][product]
        if not ps["runs"]:
            lines.append(f"| `{product}` | `{ps['presence']}` | 0 | - | - | - | - |")
            continue
        for run in ps["runs"]:
            lines.append(
                f"| `{product}` | `{run['presence']}` | {ps['run_count']} | "
                f"`{run['last_stage_id'] or '-'}` | `{run['freshness_mode'] or '-'}` | "
                f"`{run['writer_eligibility'] or '-'}` | `{run['last_safe_action']}` |"
            )
    lines.extend(["", "## Causal Event Timeline", ""])
    if not validated["timeline"]:
        lines.append("_No events exported._")
    else:
        for ev in validated["timeline"]:
            parents = ", ".join(ev["causal_parent_event_ids"]) or "root"
            lines.append(
                f"- `{ev['product']}` / `{ev['event_id']}` (seq `{ev['native_sequence']}`, "
                f"stage `{ev['stage_id']}`, rev `{ev['revision']}`, "
                f"ack `{ev['acknowledgment_state']}`, next `{ev['next_safe_action']}`, "
                f"parents: `{parents}`): {ev['summary']}"
            )
    if validated["unrelated_pairs"]:
        lines.extend(["", "## Unknown Concurrent Order Pairs", ""])
        for a, b in validated["unrelated_pairs"]:
            lines.append(f"- `{a}` || `{b}` (no causal link; wall clock ignored)")
    if validated["issues"]:
        lines.extend(["", "## Issues", ""])
        for iss in validated["issues"]:
            lines.append(
                f"- `{iss['code']}` ({iss['product'] or 'workspace'}/{iss['run_namespace'] or '-'}): {iss['message']}"
            )
    lines.append("")
    return "\n".join(lines)


def write_derived_status_views(
    sensei_root: str | Path,
    *,
    run_dir: Path | None = None,
    verify_artifacts: bool = True,
) -> dict[str, Any]:
    """Rebuild and write disposable ``status/derived-status.json`` and ``timeline.md``."""
    derived = rebuild_derived_status(sensei_root, verify_artifacts=verify_artifacts)
    rendered_md = render_timeline_markdown(derived)
    status_targets: list[Path] = []
    if run_dir is not None:
        status_targets.append(run_dir / "status")
    else:
        runs_dir = (
            Path(sensei_root) / PRODUCT_NAME / f"v{WORKSPACE_LAYOUT_VERSION}" / "runs"
        )
        if runs_dir.exists() and not runs_dir.is_symlink() and runs_dir.is_dir():
            for child in sorted(runs_dir.iterdir(), key=lambda p: p.name):
                if child.is_dir() and not child.is_symlink():
                    status_targets.append(child / "status")
    for status_dir in status_targets:
        status_dir.mkdir(parents=True, exist_ok=True)
        _atomic_write_bytes(
            status_dir / DERIVED_STATUS_FILENAME,
            canonical_json_bytes(derived) + b"\n",
        )
        _atomic_write_bytes(
            status_dir / TIMELINE_MARKDOWN_FILENAME,
            rendered_md.encode("utf-8"),
        )
    return derived


def inspect_native_dispatch(
    journal: DispatchJournal,
    grant: DispatchGrant,
    current_evidence: NativeEvidenceBinding,
) -> dict[str, str]:
    """Project a redacted, read-only status from freshly verified commitments.

    Rebuild ``current_evidence`` from the pinned inputs with
    ``prepare_native_evidence_binding`` for each inspection. This helper
    compares the resulting binding with the grant before reading the journal.
    """
    _require(
        grant.checkpoint == current_evidence.digest
        and grant.packet_digest == current_evidence.request_digest,
        "transport_checkpoint_changed",
        "The required private checkpoint has changed.",
    )
    status, _ = journal.observe(grant)
    next_action = {
        "unclaimed": "inspect",
        "pending": "hold",
        "not_sent": "inspect",
        # A settled usage receipt verifies accounting only.
        "response_received": "inspect",
    }.get(status)
    _require(
        next_action is not None,
        "transport_checkpoint_invalid",
        "Invalid native dispatch state.",
    )
    assert next_action is not None
    record_read_only_export(boundary="workspace.inspect_native_dispatch", detail=status)
    if status == "pending":
        record_unresolved_acknowledgement(
            boundary="workspace.inspect_native_dispatch", detail="pending"
        )
    return {
        "schema": "review-sensei.private-dispatch-status/1",
        "state": status,
        "next_action": next_action,
        "authority": "inspect_only",
    }
