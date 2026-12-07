"""Verify a finalized private snapshot; explicitly replay it read-only in a separate process."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from dataclasses import replace
from pathlib import Path

from review_sensei_github.approval import (
    QUALIFICATION_STATES,
    approval_facts_from_result,
    evaluate_approval_facts,
)
from review_sensei_github.v6_exception_policy import (
    eligible_repository_change,
    project_authenticated_result,
)
from review_sensei_github.v6_exception_shadow import replay_finalized_shadow
from review_sensei_github.v6_fresh_analysis import v6_provider_settings
from review_sensei_github.v6_recovery_ledger import (
    CompletionReceiptRecord,
    WriteIntentRecord,
    parse_v6_record_marker,
)

from review_sensei.configuration import parse_configuration_text
from review_sensei.decision_evidence_sources import local_decision_evidence_fetcher
from review_sensei.decision_provider import digest, sha256
from review_sensei.decision_shadow import shadow_observation
from review_sensei.diff import analyze_diff
from review_sensei.hosted import plan_hosted_execution
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewRequest, ReviewResult
from review_sensei.providers.decision import default_decision_registry
from review_sensei.providers.registry import default_registry
from review_sensei.review_decision_contract import strict_json
from review_sensei.review_decision_receipt import validate_decision_receipt
from review_sensei.validation import read_bounded_utf8

CREDENTIAL_VARS = ("OLLAMA_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY")


def require(ok):
    if not ok:
        raise ValueError("snapshot binding rejected")


def load_pinned(path, expected, limit):
    require(sha256(expected))
    text = read_bounded_utf8(path, maximum=limit)
    require(hashlib.sha256(text.encode()).hexdigest() == expected)
    return text


def inputs(args):
    s = strict_json(load_pinned(args.snapshot, args.snapshot_sha256, 1_048_576))
    require(
        isinstance(s, dict)
        and set(s) - {"native_gates"}
        == {
            "base_sha",
            "head_sha",
            "repository",
            "pull_request",
            "diff_sha256",
            "primary_sha256",
            "config_sha256",
            "publication_intent",
            "publication_receipt",
            "finding_classification",
            "unresolved_carried_blockers",
        }
    )
    require(
        all(
            isinstance(s[key], str) and re.fullmatch("[0-9a-f]{40}", s[key])
            for key in ("base_sha", "head_sha")
        )
    )
    require(
        isinstance(s["repository"], str)
        and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", s["repository"])
    )
    require(type(s["pull_request"]) is int and s["pull_request"] > 0)
    require(s["finding_classification"] in (None, "validated-inputs-v1"))
    require(
        s["unresolved_carried_blockers"] is None
        or type(s["unresolved_carried_blockers"]) is bool
    )
    intent = parse_v6_record_marker(s["publication_intent"])
    receipt = parse_v6_record_marker(s["publication_receipt"])
    require(
        isinstance(intent, WriteIntentRecord)
        and isinstance(receipt, CompletionReceiptRecord)
        and intent.pr_head_sha == s["head_sha"]
        and intent.effect_kind == "pr_review_publish"
        and intent.operation_id == receipt.operation_id
        and intent.writer_epoch == receipt.writer_epoch
        and intent.payload_sha256 == receipt.payload_sha256
    )
    configuration = parse_configuration_text(
        load_pinned(args.config, s["config_sha256"], 131_072)
    )
    # Only a supported, already-configured hosted route. Refuse environment route overrides.
    require(
        not (
            os.environ.get("REVIEWSENSEI_PROVIDER")
            or os.environ.get("REVIEWSENSEI_MODEL")
        )
    )
    require(
        configuration.decision.enabled
        and configuration.decision.verdict_mode == "shadow"
    )
    require(
        configuration.decision.api_key_env is None
        or configuration.decision.api_key_env in CREDENTIAL_VARS
    )
    plan_hosted_execution(configuration, environ={})
    raw = strict_json(load_pinned(args.primary, s["primary_sha256"], 8_388_608))
    require(isinstance(raw, dict))
    primary = ReviewResult.from_dict(raw)
    # An already transformed result is NOT frozen provider-independent discovery.
    require(primary.decision_pass is None)
    if primary.transaction:
        require(
            primary.transaction.base_sha == s["base_sha"]
            and primary.transaction.head_sha == s["head_sha"]
            and primary.transaction.repository.casefold() == s["repository"].casefold()
            and primary.transaction.pull_request == s["pull_request"]
        )
    request = ReviewRequest(
        diff=load_pinned(args.diff, s["diff_sha256"], 8_388_608),
        base_sha=s["base_sha"],
        head_sha=s["head_sha"],
        repository=s["repository"],
        pull_request_number=s["pull_request"],
        limits=primary.limits,
    )
    complete = (
        primary.review_status == "complete"
        and primary.coverage_mode == "full"
        and primary.persistence_status is None
        and not primary.coverage_only_partial
        and (primary.coverage is None or primary.coverage.fully_reviewed)
    )
    return s, request, primary, configuration, complete


def observation(receipt, head, primary):
    validate_decision_receipt(receipt)
    require(receipt["schema_version"] == "2.0" and receipt["head_sha"] == head)
    expected = [finding_instance_fingerprint(c) for c in primary.comments]
    rows = receipt["candidates"]
    require(
        [r["claim_digest"] for r in rows] == expected
        and len(set(expected)) == len(rows)
    )
    # No raw proof, source paths, model text, free-form configuration or credential fields.
    return {
        "receipt_sha256": digest(receipt),
        "status": receipt["status"],
        "calls": receipt["calls"],
        "input_bytes": receipt["input_bytes"],
        "output_bytes": receipt["output_bytes"],
        "rows": {
            r["claim_digest"]: {
                "dispatch_state": r["dispatch_state"],
                "settlement": r["settlement"],
                "reason": r["reason"],
                "unprocessed_reason": (r["dispatch_reason"] or "unclassified")
                if r["status"] == "unprocessed"
                else None,
                "settled_at_round": (
                    r["settled_at_round"]
                    if r["status"] == "assessed"
                    and r["dispatch_state"] == "completed"
                    and r["settlement"] != "needs_human"
                    else None
                ),
                "optional_by_policy": r["optional_by_policy"],
            }
            for r in rows
        },
    }


def frozen_gates(s, request, primary, complete, evidence_binding):
    """Optional pre-inference capture of native gates, not assertions from a model."""
    g = s["native_gates"]
    require(
        isinstance(g, dict)
        and set(g)
        == {
            "pr_sha256",
            "runtime_sha",
            "base_repository_id",
            "head_repository_id",
            "app_authored",
            "open_review_threads",
            "qualification",
            "carried_instances",
        }
    )
    require(
        sha256(g["pr_sha256"])
        and isinstance(g["runtime_sha"], str)
        and re.fullmatch("[0-9a-f]{40}", g["runtime_sha"])
    )
    for name in ("base_repository_id", "head_repository_id"):
        require(type(g[name]) is int and g[name] > 0)
    require(type(g["app_authored"]) is bool)
    require(type(g["open_review_threads"]) is bool or g["open_review_threads"] is None)
    require(g["qualification"] in QUALIFICATION_STATES)
    carried = g["carried_instances"]
    require(
        isinstance(carried, list)
        and len(carried) <= 4096
        and all(map(sha256, carried))
        and len(carried) == len(set(carried))
    )
    require(
        s["unresolved_carried_blockers"] is None
        or bool(carried) == s["unresolved_carried_blockers"]
    )
    meta = {
        ref: {"repo": {"id": g[ref + "_repository_id"]}} for ref in ("head", "base")
    }
    analysis = analyze_diff(request.diff, limits=request.limits)
    paths = analysis.changed_paths
    coverage = primary.coverage
    full_inventory = (
        coverage is not None
        and coverage.fully_reviewed
        and analysis.enumeration_complete
        and set(coverage.enumerated_paths) == set(paths)
        and {(h.index, h.path) for h in coverage.hunks}
        == {(h.index, h.new_path or h.old_path) for h in analysis.hunk_records}
    )
    eligible = (
        complete
        and full_inventory
        and eligible_repository_change(
            meta, [{"path": path} for path in paths], g["base_repository_id"]
        )
    )
    binding = {
        "base_sha": request.base_sha,
        "head_sha": request.head_sha,
        "runtime_sha": g["runtime_sha"],
        "pr_sha256": g["pr_sha256"],
        "diff_sha256": s["diff_sha256"],
        "primary_sha256": s["primary_sha256"],
        **evidence_binding,
        "policy_sha256": digest(
            [
                s["config_sha256"],
                g,
                s["finding_classification"],
                s["unresolved_carried_blockers"],
                evidence_binding,
            ]
        ),
    }
    discovered = [finding_instance_fingerprint(c) for c in primary.comments]
    require(len(set(discovered)) == len(discovered))
    return {
        "binding": binding,
        "eligible": eligible,
        "inventory": sorted(set(discovered) | set(carried)),
    }


def paired_observation(s, reg, primary, configuration, decisions, projection_rows):
    """Counterfactual comparison only. Use the real native gate and proof verifier."""
    g = s["native_gates"]
    bound = reg["binding"]
    carried = frozenset(g["carried_instances"])

    def arm(result, *, hold=False):
        blocks = sorted(
            carried
            | {
                finding_instance_fingerprint(c)
                for c in result.comments
                if c.blocks_approval
            }
        )
        facts = approval_facts_from_result(
            result,
            enabled=configuration.github.reviews == "auto-approve"
            and configuration.github.writes,
            app_authored=g["app_authored"],
            has_open_review_threads=g["open_review_threads"],
            qualification=g["qualification"],
        )
        native = evaluate_approval_facts(facts)
        if hold or s["unresolved_carried_blockers"] is None or not reg["eligible"]:
            verdict = "hold"
        elif native.approved and not blocks:
            verdict = "approve"
        elif blocks and set(native.blockers) <= {
            "blocking-findings-open",
            "review-threads-open",
        }:
            verdict = "request_changes"
        else:
            verdict = "hold"
        return {
            "binding": bound,
            "verdict": verdict,
            "blockers": blocks,
            "handoffs": [digest(["review-head", bound])] if verdict == "hold" else [],
            "operator_seconds": None,
        }

    cleared = frozenset()
    if decisions is None:
        shadow = arm(primary, hold=True)
    else:
        # Use the enforcement projection on a copy in this isolated process. A
        # partial proposal, noneligible input, or failed authentication must not pass.
        candidate = replace(
            primary,
            decision_pass=decisions,
            review_status="partial"
            if decisions["status"] != "complete"
            else primary.review_status,
        )
        policy = configuration.decision.shadow_configuration().digest()
        projection = project_authenticated_result(
            candidate,
            envelope={
                "finding_classification": s["finding_classification"],
                "exception_binding": {
                    "base_sha": bound["base_sha"],
                    "head_sha": bound["head_sha"],
                    "decision_digest": policy,
                    "configuration_digest": s["config_sha256"],
                    "repository_id": g["base_repository_id"],
                    "eligible": reg["eligible"],
                    "primary_complete": decisions["primary_complete"],
                },
            },
            head_sha=bound["head_sha"],
            base_sha=bound["base_sha"],
            policy_digest=policy,
            configuration_digest=s["config_sha256"],
            repository_id=g["base_repository_id"],
            carried_instances=carried,
            has_carried_obligation=s["unresolved_carried_blockers"] is not False,
        )
        cleared = projection.cleared
        shadow = arm(projection.result, hold=not projection.authenticated)
    off = arm(primary)
    records = {}
    for fid in reg["inventory"]:
        row = projection_rows.get(fid)
        clearance = None
        if fid in cleared:
            clearance = "disproven_verified"
        elif (
            row
            and row["optional_by_policy"]
            and row["reason"] == "optional_abstention"
            and shadow["verdict"] == "approve"
            and off["verdict"] != "approve"
        ):
            clearance = "optional_carveout"
        records[fid] = {
            "dispatch": row["dispatch_state"] if row else "unknown",
            "settled_at_round": row["settled_at_round"] if row else None,
            "unprocessed_reason": row["unprocessed_reason"] if row else None,
            "clearance": clearance,
        }
    return {"off": off, "shadow": shadow, "decisions": records}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("snapshot", "diff", "primary", "config"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument(
        "--snapshot-sha256",
        required=True,
        help="digest from the trusted frozen capture",
    )
    parser.add_argument(
        "--evidence-checkout",
        type=Path,
        help="optional private, read-only checkout matching the exact frozen Git diff",
    )
    parser.add_argument(
        "--evidence-scope",
        choices=("changed-only", "configured"),
        default="changed-only",
        help="allow only changed paths (default), or opt into the pinned config's allowlist",
    )
    parser.add_argument(
        "--invoke-configured-providers",
        action="store_true",
        help="make budgeted decision/verifier calls; default only checks inputs",
    )
    args = parser.parse_args(argv)
    if args.evidence_scope == "configured" and args.evidence_checkout is None:
        parser.error("--evidence-scope=configured requires --evidence-checkout")
    reg = None
    try:
        snap, req, primary, configuration, complete = inputs(args)
        fetcher = None
        scope = "none"
        allowed_paths: tuple[str, ...] = ()
        exact_paths: frozenset[str] | None = None
        if args.evidence_checkout is not None:
            analysis = analyze_diff(req.diff, limits=req.limits)
            require(analysis.enumeration_complete)
            changed = analysis.changed_paths
            scope = args.evidence_scope
            allowed_paths = (
                configuration.advanced.context.symbol_context.allowed_paths or ("**",)
            )
            if scope == "changed-only":
                exact_paths = frozenset(changed)
            fetcher = local_decision_evidence_fetcher(
                args.evidence_checkout,
                req.head_sha,
                req.diff,
                base_sha=req.base_sha,
                changed_paths=changed,
                allowed_paths=allowed_paths,
                exact_paths=exact_paths,
            )
            require(fetcher is not None)
        evidence_binding = {
            "evidence_scope": scope,
            "evidence_scope_sha256": digest(
                [
                    scope,
                    sorted(set(allowed_paths)),
                    sorted(exact_paths) if exact_paths is not None else None,
                ]
            ),
        }
        report = {
            **evidence_binding,
            "snapshot_sha256": args.snapshot_sha256,
            "base_sha": req.base_sha,
            "head_sha": req.head_sha,
            "primary_sha256": snap["primary_sha256"],
            "full_diff_sha256": snap["diff_sha256"],
            "status": "verified_inputs",
            "github_writes": 0,
            "projected_pr_verdict": None,
        }
        if "native_gates" in snap:
            reg = frozen_gates(snap, req, primary, complete, evidence_binding)
            report["frozen_case"] = reg
        if reg is not None and not reg["eligible"] and args.invoke_configured_providers:
            report["pair"] = paired_observation(
                snap, reg, primary, configuration, None, {}
            )
            report["status"] = "ineligible_no_dispatch"
        elif args.invoke_configured_providers:
            _, review_settings = v6_provider_settings(configuration)
            decision_provider = default_decision_registry().create(
                configuration.decision,
                {k: os.environ[k] for k in CREDENTIAL_VARS if k in os.environ},
            )
            require(decision_provider is not None)
            replay = replay_finalized_shadow(
                request=req,
                primary_result=primary,
                settings=configuration.decision,
                review_provider=default_registry().create(review_settings),
                decision_provider=decision_provider,
                primary_complete=complete,
                finding_classification=snap["finding_classification"],
                unresolved_carried_blockers=snap["unresolved_carried_blockers"],
                evidence_fetcher=fetcher,
            )
            if replay.status != "completed" or replay.decision_pass is None:
                if reg is None:
                    raise ValueError("incomplete replay")
                report["status"] = "shadow_unavailable"
                report["pair"] = paired_observation(
                    snap, reg, primary, configuration, None, {}
                )
                print(json.dumps(report, sort_keys=True, indent=2))
                return 2
            report["proposed_decision_stage_verdict"] = shadow_observation(
                replay, unresolved_carried_blockers=snap["unresolved_carried_blockers"]
            )["proposed_verdict"]
            report["decision_projection"] = observation(
                replay.decision_pass, req.head_sha, primary
            )
            report["status"] = "observation_only"
            if reg is not None:
                report["pair"] = paired_observation(
                    snap,
                    reg,
                    primary,
                    configuration,
                    replay.decision_pass,
                    report["decision_projection"]["rows"],
                )
                report["projected_pr_verdict"] = report["pair"]["shadow"]["verdict"]
    except Exception:
        # An eligible observed head with a failed/unknown shadow dispatch remains a
        # hold in the paired denominator. Input binding failures cannot create a row.
        if reg is not None and args.invoke_configured_providers:
            report["status"] = "shadow_unavailable"
            report["pair"] = paired_observation(
                snap, reg, primary, configuration, None, {}
            )
            report["projected_pr_verdict"] = "hold"
            print(json.dumps(report, sort_keys=True, indent=2))
        # Provider and parser errors may contain credentials/source. Fail quietly, never retry.
        print(
            "Detached shadow replay unavailable; no verdict or GitHub action",
            file=sys.stderr,
        )
        return 2
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
