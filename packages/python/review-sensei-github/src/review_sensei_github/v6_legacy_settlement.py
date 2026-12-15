"""Proof boundary for projecting exact-head legacy Decision dispositions."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import Any

from review_sensei.decision_provider import canonical
from review_sensei.errors import ReviewInputError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewResult
from review_sensei.review_decision_receipt import (
    LEGACY_CLAIMS,
    LEGACY_COMPLETENESS_SCHEMA,
    MAX_RECEIPT_BYTES,
    canonical_decision_receipt,
    strip_legacy_completeness,
    with_legacy_completeness,
)

from .v6_recovery_ledger import (
    BatchOutputRecord,
    BatchPlanManifestRecord,
    BatchPlanPartRecord,
    BatchPlanRecord,
    ReassessmentPartRecord,
    UnresolvedResultRecord,
    _to_json_compatible,
    batch_output_has_complete_analysis_coverage,
    canonical_sha256,
    record_to_dict,
)
from .v6_remaining_review import (
    compute_plan_content_sha256,
    reconstruct_split_batch_plan,
)

LEGACY_SETTLEMENT_BINDING = "legacy_settlement_binding"


def _assessed_exact_rows(
    receipt: object, head_sha: str
) -> dict[str, dict[str, Any]] | None:
    if (
        not isinstance(receipt, Mapping)
        or receipt.get("schema_version") != LEGACY_COMPLETENESS_SCHEMA
        or receipt.get("head_sha") != head_sha
        or receipt.get("primary_complete") is not True
        or receipt.get("candidate_inventory_changed") is not False
        or receipt.get("unprocessed_reasons") != {}
        or receipt.get("partial_reasons") not in ([], ["human_review_required"])
    ):
        return None
    # Callers pass core-validated or App-authenticated rows. Revalidate the
    # closed receipt envelope before admitting it as a settlement input.
    try:
        row = canonical_decision_receipt(receipt)
    except ValueError:
        return None
    rows = row.get("candidates")
    claims = row.get(LEGACY_CLAIMS, [] if not rows else None)
    if (
        not isinstance(rows, list)
        or not isinstance(claims, list)
        or len(rows) != len(claims)
    ):
        return None
    retained: dict[str, dict[str, Any]] = {}
    for i, (claim, raw) in enumerate(zip(claims, rows, strict=True)):
        candidate = dict(raw)
        if (
            candidate.pop("candidate_id", None) != f"c{i:04d}"
            or candidate.get("status") != "assessed"
            or not candidate.get("assessments")
            or candidate.get("action")
            not in {"continue", "optional_suggestion", "human_review"}
            or candidate.get("verification") == "unavailable"
        ):
            return None
        retained[claim] = candidate
    return retained


def build_legacy_settlement_binding(
    *,
    result: ReviewResult,
    repository_id: int | None,
    head_sha: str,
    plan_sha256: str,
    diff_sha256: str,
    covered_hunks: Sequence[str],
) -> dict[str, object] | None:
    """An opt-in proof writer for a freshly evaluated, fully assessed report."""
    dp = result.decision_pass
    if (
        type(repository_id) is not int
        or repository_id < 1
        or not covered_hunks
        or len(set(covered_hunks)) != len(covered_hunks)
        or result.review_status != "partial"
        or result.coverage_only_partial
        or result.coverage_mode != "full"
        or result.bounded_work_receipt is not None
        or result.persistence_status is not None
        or (result.coverage is not None and not result.coverage.fully_reviewed)
        or not isinstance(dp, Mapping)
        or dp.get("partial_reasons") != ["human_review_required"]
        or dp.get(LEGACY_CLAIMS)
        != [finding_instance_fingerprint(c) for c in result.comments]
        or not _assessed_exact_rows(dp, head_sha)
    ):
        return None
    return {
        "schema_version": "1.0",
        "repository_id": repository_id,
        "head_sha": head_sha,
        "plan_sha256": plan_sha256,
        "diff_sha256": diff_sha256,
        "coverage_sha256": canonical_sha256(sorted(covered_hunks)),
        "receipt_sha256": canonical_sha256(dp),
    }


def verify_legacy_settlement_binding(
    *,
    result: UnresolvedResultRecord,
    plan: BatchPlanRecord | None,
    records: Sequence[object],
    repository_id: int,
) -> bool:
    """Verify exact operation, complete hunk outputs, and original assessments.

    Must only be called on App-authored, integrity-checked ledger records and
    with the live current head/base/config/policy publication fence.
    """
    if (
        plan is None
        or plan.operation_id != result.operation_id
        or plan.pr_head_sha != result.pr_head_sha
        or plan.non_text_changes
        or not plan.batches
        or len(result.findings_payload) != 1
    ):
        return False
    envelope = result.findings_payload[0]
    proof = envelope.get(LEGACY_SETTLEMENT_BINDING)
    dp = envelope.get("decision_pass")
    inventory = envelope.get("file_inventory")
    if (
        not isinstance(proof, Mapping)
        or envelope.get("review_status") != "partial"
        or set(proof)
        != {
            "schema_version",
            "repository_id",
            "head_sha",
            "plan_sha256",
            "diff_sha256",
            "coverage_sha256",
            "receipt_sha256",
        }
        or proof.get("schema_version") != "1.0"
        or type(proof.get("repository_id")) is not int
        or proof.get("repository_id") != repository_id
        or proof.get("head_sha") != result.pr_head_sha
        or proof.get("plan_sha256") != canonical_sha256(record_to_dict(plan))
        or "diff:sha256:" + str(proof.get("diff_sha256"))
        not in result.required_evidence_digests
        or "v6:merge_base_sha:" + plan.merge_base_sha
        not in result.required_evidence_digests
        or not isinstance(inventory, (list, tuple))
        or not inventory
        or any(
            not isinstance(row, Mapping) or row.get("disposition") != "text"
            for row in inventory
        )
        or canonical_sha256(inventory) != plan.inventory_sha256
        or not isinstance(dp, Mapping)
        or dp.get("status") != "incomplete"
        or dp.get("partial_reasons") != ["human_review_required"]
        or proof.get("receipt_sha256") != canonical_sha256(dp)
    ):
        return False
    final_rows = _assessed_exact_rows(dp, result.pr_head_sha)
    if not final_rows:
        return False
    planned = {b["batch_id"]: tuple(b["primary_hunk_ids"]) for b in plan.batches}
    if len(planned) != len(plan.batches) or not all(planned.values()):
        return False
    all_hunks = [h for hunks in planned.values() for h in hunks]
    if len(set(all_hunks)) != len(all_hunks) or proof.get(
        "coverage_sha256"
    ) != canonical_sha256(sorted(all_hunks)):
        return False
    from .v6_fresh_analysis import restore_v6_finding

    anchor_content_sha = compute_plan_content_sha256(
        base_sha=plan.base_sha,
        merge_base_sha=plan.merge_base_sha,
        pr_head_sha=plan.pr_head_sha,
        inventory_sha256=plan.inventory_sha256,
        policy_digest=plan.policy_digest,
        configuration_digest=plan.configuration_digest,
        batches=plan.batches,
        non_text_changes=plan.non_text_changes,
    )
    all_plan_parts = [r for r in records if isinstance(r, BatchPlanPartRecord)]
    candidate_plans: list[tuple[BatchPlanRecord, str]] = []
    for rec in records:
        if isinstance(rec, BatchPlanRecord):
            parsed_plan = rec
        elif isinstance(rec, BatchPlanManifestRecord):
            try:
                parsed_plan = reconstruct_split_batch_plan(
                    manifest_rec=rec, plan_parts=all_plan_parts
                )
            except ReviewInputError:
                continue
        else:
            continue
        if (
            parsed_plan.pr_head_sha != plan.pr_head_sha
            or parsed_plan.base_sha != plan.base_sha
            or parsed_plan.merge_base_sha != plan.merge_base_sha
            or parsed_plan.inventory_sha256 != plan.inventory_sha256
            or parsed_plan.policy_digest != plan.policy_digest
            or parsed_plan.configuration_digest != plan.configuration_digest
        ):
            continue
        rec_content_sha = compute_plan_content_sha256(
            base_sha=parsed_plan.base_sha,
            merge_base_sha=parsed_plan.merge_base_sha,
            pr_head_sha=parsed_plan.pr_head_sha,
            inventory_sha256=parsed_plan.inventory_sha256,
            policy_digest=parsed_plan.policy_digest,
            configuration_digest=parsed_plan.configuration_digest,
            batches=parsed_plan.batches,
            non_text_changes=parsed_plan.non_text_changes,
        )
        if rec_content_sha != anchor_content_sha:
            continue
        candidate_plans.append(
            (parsed_plan, canonical_sha256(record_to_dict(parsed_plan)))
        )
    candidate_plans.append((plan, proof["plan_sha256"]))

    plan_shas_by_op: dict[str, set[str]] = {}
    plans_by_op: dict[str, str] = {}
    ordered_ops: list[str] = []
    for p, p_sha in candidate_plans:
        plan_shas_by_op.setdefault(p.operation_id, set()).add(p_sha)
        if p.operation_id not in plans_by_op:
            plans_by_op[p.operation_id] = p_sha
            ordered_ops.append(p.operation_id)
    for op_id, shas in plan_shas_by_op.items():
        if len(shas) != 1 and op_id == plan.operation_id:
            return False
        if len(shas) != 1:
            plans_by_op.pop(op_id, None)
    ordered_ops = [op_id for op_id in ordered_ops if op_id in plans_by_op]
    op_order = {op_id: idx for idx, op_id in enumerate(ordered_ops)}

    seen_attempt_keys: set[tuple[str, str, int]] = set()
    by_op_batch: dict[tuple[str, str], BatchOutputRecord] = {}
    for rec in records:
        if (
            not isinstance(rec, BatchOutputRecord)
            or rec.operation_id not in plans_by_op
        ):
            continue
        attempt_key = (rec.operation_id, rec.batch_id, rec.attempt)
        if attempt_key in seen_attempt_keys:
            return False
        seen_attempt_keys.add(attempt_key)
        expected_plan_sha = plans_by_op[rec.operation_id]
        if (
            rec.batch_id not in planned
            or rec.plan_sha256 != expected_plan_sha
            or rec.hunk_ids_reviewed != planned[rec.batch_id]
            or rec.review_status not in {"complete", "partial"}
            or not batch_output_has_complete_analysis_coverage(rec)
        ):
            return False
        op_batch_key = (rec.operation_id, rec.batch_id)
        prev = by_op_batch.get(op_batch_key)
        if prev is None or rec.attempt > prev.attempt:
            by_op_batch[op_batch_key] = rec

    adopted_by_batch: dict[str, BatchOutputRecord] = {}
    for (op_id, batch_id), rec in by_op_batch.items():
        cur = adopted_by_batch.get(batch_id)
        if cur is None or (op_order[op_id], rec.attempt) >= (
            op_order[cur.operation_id],
            cur.attempt,
        ):
            adopted_by_batch[batch_id] = rec
    if set(adopted_by_batch) != planned.keys():
        return False

    non_adopted_output_ids = {
        r.record_id
        for r in records
        if isinstance(r, BatchOutputRecord) and r.operation_id in plans_by_op
    } - {r.record_id for r in adopted_by_batch.values()}
    non_adopted_intent_ids = {
        rec.record_id
        for rec in records
        if isinstance(rec, ReassessmentPartRecord)
        and rec.pr_head_sha == result.pr_head_sha
        and rec.operation_id in plans_by_op
        and rec.record_id.startswith("deferred-decision:")
        and rec.part_payload.get("kind") == "intent"
        and rec.part_payload.get("originating_output_record_id")
        in non_adopted_output_ids
    }
    def_intents: dict[tuple[str, str, int], ReassessmentPartRecord] = {}
    def_outcomes: dict[tuple[str, str, int], ReassessmentPartRecord] = {}
    for rec in records:
        if (
            not isinstance(rec, ReassessmentPartRecord)
            or rec.pr_head_sha != result.pr_head_sha
            or rec.operation_id not in plans_by_op
            or not rec.record_id.startswith("deferred-decision:")
        ):
            continue
        payload = rec.part_payload
        kind = payload.get("kind")
        bid = payload.get("originating_batch_id")
        seq = payload.get("request_seq")
        if kind not in {"intent", "outcome"}:
            continue
        if kind == "intent" and rec.record_id in non_adopted_intent_ids:
            continue
        if (
            kind == "outcome"
            and payload.get("intent_record_id") in non_adopted_intent_ids
        ):
            continue
        if (
            not isinstance(bid, str)
            or bid not in adopted_by_batch
            or op_order[rec.operation_id] < op_order[adopted_by_batch[bid].operation_id]
            or type(seq) is not int
            or seq < 0
        ):
            return False
        key = (rec.operation_id, bid, seq)
        if kind == "intent":
            raw_cids = payload.get("candidate_ids")
            if (
                payload.get("originating_output_record_id")
                != adopted_by_batch[bid].record_id
                or not isinstance(payload.get("originating_output_sha256"), str)
                or payload.get("request_kind") not in {"decision", "verification"}
                or not isinstance(payload.get("request_digest"), str)
                or not isinstance(raw_cids, (list, tuple))
                or not raw_cids
                or any(not isinstance(cid, str) or not cid for cid in raw_cids)
                or key in def_intents
            ):
                return False
            def_intents[key] = rec
        else:
            if key in def_outcomes:
                return False
            def_outcomes[key] = rec

    if set(def_outcomes) != set(def_intents):
        return False

    updates_by_batch_op: dict[
        tuple[str, str],
        list[tuple[int, ReassessmentPartRecord, ReassessmentPartRecord]],
    ] = {}
    for key, outcome in def_outcomes.items():
        op_id, bid, seq = key
        intent = def_intents[key]
        ip = intent.part_payload
        op = outcome.part_payload
        charge = op.get("actual_charge")
        if (
            outcome.binding != intent.binding
            or op.get("intent_record_id") != intent.record_id
            or op.get("originating_batch_id") != bid
            or op.get("request_kind") != ip.get("request_kind")
            or op.get("request_digest") != ip.get("request_digest")
            or op.get("candidate_ids") != ip.get("candidate_ids")
            or not isinstance(charge, Mapping)
            or any(
                type(charge.get(k)) is not int or int(charge[k]) < 0
                for k in (
                    "calls",
                    "input_bytes",
                    "output_bytes",
                    "output_reserved",
                    "elapsed_ms",
                )
            )
        ):
            return False
        updates_by_batch_op.setdefault((bid, op_id), []).append((seq, intent, outcome))

    source_rows: dict[str, dict[str, Any]] = {}
    for batch_id, rec in adopted_by_batch.items():
        batch_ops = [
            op_id for op_id in ordered_ops if (batch_id, op_id) in updates_by_batch_op
        ]
        if batch_ops:
            orig_dp = _to_json_compatible(rec.decision_pass)
            if (
                not isinstance(orig_dp, dict)
                or orig_dp.get("schema_version") != LEGACY_COMPLETENESS_SCHEMA
                or orig_dp.get("head_sha") != result.pr_head_sha
                or orig_dp.get("primary_complete") is not True
                or orig_dp.get("candidate_inventory_changed") is not False
            ):
                return False
            expected_orig_status = (
                "complete" if orig_dp.get("status") == "complete" else "partial"
            )
            if rec.review_status != expected_orig_status:
                return False
            raw_cands = orig_dp.get("candidates")
            orig_claims = orig_dp.get(LEGACY_CLAIMS)
            if not isinstance(raw_cands, list) or not isinstance(orig_claims, list):
                return False
            out_rec_dict = record_to_dict(rec)
            current_dp: dict[str, Any] = orig_dp
            for op_id in batch_ops:
                expected_orig_sha = canonical_sha256(
                    {
                        "output_record": out_rec_dict,
                        "decision_pass": current_dp,
                    }
                )
                cur_cands = current_dp.get("candidates")
                if not isinstance(cur_cands, list) or any(
                    not isinstance(c, Mapping) for c in cur_cands
                ):
                    return False
                cands = [_to_json_compatible(c) for c in cur_cands]
                idx_by_cid = {
                    c.get("candidate_id"): idx
                    for idx, c in enumerate(cands)
                    if isinstance(c.get("candidate_id"), str)
                }
                raw_models = current_dp.get("models")
                models: list[dict[str, Any]] = (
                    [
                        _to_json_compatible(m)
                        for m in raw_models
                        if isinstance(m, Mapping)
                    ]
                    if isinstance(raw_models, list)
                    else []
                )
                if any(
                    type(current_dp.get(k)) is not int or int(current_dp[k]) < 0
                    for k in (
                        "calls",
                        "input_bytes",
                        "output_bytes",
                        "output_reserved",
                        "elapsed_ms",
                    )
                ):
                    return False
                calls = int(current_dp["calls"])
                input_bytes = int(current_dp["input_bytes"])
                output_bytes = int(current_dp["output_bytes"])
                output_reserved = int(current_dp["output_reserved"])
                elapsed_ms = int(current_dp["elapsed_ms"])
                verification_called = bool(current_dp.get("verification_called"))
                op_reasons: Counter[str] = Counter()
                op_entries = sorted(
                    updates_by_batch_op[(batch_id, op_id)], key=lambda item: item[0]
                )
                for _seq, intent, outcome in op_entries:
                    ip = intent.part_payload
                    op = outcome.part_payload
                    if ip.get("originating_output_sha256") != expected_orig_sha:
                        return False
                    charge = op["actual_charge"]
                    c_calls = int(charge["calls"])
                    calls += c_calls
                    input_bytes += int(charge["input_bytes"])
                    output_bytes += int(charge["output_bytes"])
                    output_reserved += int(charge["output_reserved"])
                    elapsed_ms += int(charge["elapsed_ms"])
                    req_kind = str(ip["request_kind"])
                    if req_kind != "decision" and c_calls > 0:
                        verification_called = True
                    meta = op.get("model_metadata")
                    if isinstance(meta, Mapping) and len(models) < 8:
                        models.append(_to_json_compatible(dict(meta)))
                    req_cids = [str(cid) for cid in ip["candidate_ids"]]
                    req_cids_set = set(req_cids)
                    if op.get("status") in {"assessed", "verified"}:
                        raw_updates = op.get("candidate_updates")
                        if not isinstance(raw_updates, list):
                            return False
                        for upd in raw_updates:
                            if not isinstance(upd, Mapping):
                                return False
                            cid = upd.get("candidate_id")
                            if (
                                not isinstance(cid, str)
                                or cid not in req_cids_set
                                or cid not in idx_by_cid
                            ):
                                return False
                            pos = idx_by_cid[cid]
                            if upd.get("fingerprint") != cands[pos].get("fingerprint"):
                                return False
                            cands[pos] = _to_json_compatible(upd)
                    elif op.get("status") == "failed":
                        if req_kind == "verification":
                            for cid in req_cids:
                                if cid not in idx_by_cid:
                                    return False
                                pos = idx_by_cid[cid]
                                cands[pos]["action"] = "human_review"
                                cands[pos]["verification"] = "unavailable"
                        else:
                            reason_str = str(op.get("reason") or "unknown")
                            op_reasons[reason_str] += len(req_cids)
                    else:
                        return False

                for cand in cands:
                    if cand.get("action") == "verify_further":
                        cand["action"] = "human_review"
                        cand["verification"] = "unavailable"
                all_non_human = all(
                    c.get("status") == "assessed"
                    and c.get("action") in {"continue", "optional_suggestion"}
                    for c in cands
                )
                new_dp: dict[str, object] = {
                    **strip_legacy_completeness(current_dp),
                    "schema_version": "1.0",
                    "status": "complete" if all_non_human else "incomplete",
                    "models": models[:8],
                    "candidates": cands,
                    "calls": calls,
                    "input_bytes": input_bytes,
                    "output_bytes": output_bytes,
                    "output_reserved": output_reserved,
                    "elapsed_ms": elapsed_ms,
                    "verification_called": verification_called,
                }
                new_dp.pop("unprocessed_reasons", None)
                if op_reasons:
                    diag_dp: dict[str, object] = {
                        **new_dp,
                        "schema_version": "1.1",
                        "unprocessed_reasons": dict(op_reasons),
                    }
                    if len(canonical(diag_dp).encode("utf-8")) <= MAX_RECEIPT_BYTES:
                        new_dp = diag_dp
                new_dp = with_legacy_completeness(
                    new_dp,
                    head_sha=result.pr_head_sha,
                    claims=orig_claims,
                    primary_complete=True,
                    inventory_changed=False,
                )
                try:
                    validated_dp = canonical_decision_receipt(new_dp)
                except ValueError:
                    return False
                current_dp = _to_json_compatible(validated_dp)
            rows = _assessed_exact_rows(current_dp, result.pr_head_sha)
            if rows is None or source_rows.keys() & rows.keys():
                return False
        else:
            rows = _assessed_exact_rows(rec.decision_pass, result.pr_head_sha)
            if rows is None or source_rows.keys() & rows.keys():
                return False
            if rec.review_status != (
                "partial"
                if any(row["action"] == "human_review" for row in rows.values())
                else "complete"
            ):
                return False
        try:
            expected_claims = [
                finding_instance_fingerprint(restore_v6_finding(f))
                for f in rec.findings
            ]
        except (ValueError, TypeError):
            return False
        if set(expected_claims) != rows.keys() or len(expected_claims) != len(rows):
            return False
        source_rows.update(rows)
    return source_rows == final_rows


def project_legacy_settlement(
    result: ReviewResult,
    *,
    authenticated: bool,
    head_sha: str,
    accepted_instances: frozenset[str],
    has_carried_obligation: bool,
) -> ReviewResult:
    """Project only the in-memory verdict; never rewrite the stored receipt."""
    receipt = result.decision_pass
    if (
        not authenticated
        or has_carried_obligation
        or result.review_status != "partial"
        or result.coverage_only_partial
        or result.coverage_mode != "full"
        or result.bounded_work_receipt is not None
        or result.persistence_status is not None
        or (result.coverage is not None and not result.coverage.fully_reviewed)
        or result.review_verdict is not None
        or not isinstance(receipt, Mapping)
        or receipt.get("status") != "incomplete"
        or receipt.get("partial_reasons") != ["human_review_required"]
        or receipt.get(LEGACY_CLAIMS)
        != [finding_instance_fingerprint(c) for c in result.comments]
    ):
        return result
    rows = _assessed_exact_rows(receipt, head_sha)
    if not rows:
        return result
    pending = {claim for claim, row in rows.items() if row["action"] == "human_review"}
    if not pending or not pending.issubset(accepted_instances):
        return result
    return replace(result, decision_pass=None, review_status="complete")
