"""Explicit read-only command. No default PR parsing, publication or decision."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from ..configuration import ProviderEnvironment, load_configuration, resolve_inference
from ..core_snapshot import read_snapshot_file, read_snapshot_grant
from ..errors import ReviewSenseiError
from ..llm_routing import review_route_environment_names
from ..presentation import escape_markdown_label
from ..providers.registry import (
    ProviderSettings,
    default_registry,
    get_provider_profile,
)
from ..validation import read_bounded_utf8
from .checks import Route, replay, validate_execution
from .contract import Record, digest, read, require, validate_request
from .impact import audit_impact, audit_summary, native_impact
from .incremental import CACHE_REVISION, run, save
from .inventory import inventory
from .planner import impact_plan_summary, plan


def configure(args: argparse.Namespace, q: Record) -> Route:
    route = Route(limit=args.max_calls, budget=args.max_bytes)
    require(not args.allow_data_egress or args.provider_profile, "missing destination")
    if args.provider_profile is None and not args.fixture_response:
        return route
    require(q["profile"] == "semantic-v1" and not args.verify, "unexpected provider")
    if args.fixture_response:
        settings = ProviderSettings(
            name="fixture", fixture_response=args.fixture_response
        )
        route.profile = "fixture"
        response = read_bounded_utf8(args.fixture_response, maximum=4096)
        route.config_digest = digest(["fixture", response])
    else:
        profile = get_provider_profile(args.provider_profile)
        require(
            (profile.endpoint_scope == "local" and args.allow_data_egress is None)
            or (
                profile.endpoint_scope == "remote"
                and args.allow_data_egress == profile.base_url
            ),
            "remote provider requires --allow-data-egress with its exact endpoint",
        )
        if profile.endpoint_scope == "remote":
            # The audited project and invocation cannot expand host policy.
            require(
                os.environ.get("REVIEWSENSEI_ARCHITECTURE_APPROVED_ENDPOINT")
                == profile.base_url,
                "profile is not the operator-approved endpoint",
            )
        backend = profile.provider
        if backend == "ollama":
            backend = (
                "local-ollama" if profile.endpoint_scope == "local" else "cloud-ollama"
            )
        stage = "architecture-semantic"
        selected = resolve_inference(
            load_configuration(args.config, include_shared_routing=True),
            cli_provider=backend,
            cli_model=args.model,
            environ=ProviderEnvironment(
                os.environ, review_route_environment_names(stage)
            ),
            stage=stage,
            defer_credentials=True,
        )
        require(
            selected.reasoning_effort is None,
            "reasoning effort is not supported by the semantic audit admission receipt",
        )
        require(
            selected.model == profile.model,
            "selected model is not the qualified model for the profile",
        )
        route.profile = profile.name
        key = os.environ.get(profile.api_key_env) if profile.api_key_env else None
        settings = ProviderSettings.for_profile(
            profile.name, model=selected.model, api_key=key
        )
        require(
            settings.profile == profile.name
            and settings.name == profile.provider
            and settings.base_url == profile.base_url
            and settings.model == profile.model
            and not settings.allow_custom_endpoint,
            "profile destination mismatch",
        )
        route.config_digest = digest(
            dict(
                profile=settings.profile,
                provider=settings.name,
                endpoint=settings.base_url,
                scope=profile.endpoint_scope,
                model=settings.model,
                timeout=settings.timeout_seconds,
                max_output_tokens=settings.max_output_tokens,
                policy=settings.openrouter_policy.identity_fields()
                if settings.openrouter_policy
                else None,
            )
        )
    route.provider = default_registry().create(settings)
    return route


def markdown(r: Record, q: Record) -> str:
    label = escape_markdown_label
    lines = [
        f"# Architecture audit · {r['repo_id']}",
        f"Execution **{r['execution']}** · **{r['conclusion']}** · {r['evaluated_at']}",
        f"Baseline {label(str(r['baseline_revision']))} / {r['baseline_digest']}",
        f"Receipt `{r['report_digest']}`",
    ]
    for pin in q["snapshot"]:
        lines.append(
            f"- {pin['repo_id']} commit `{pin['commit']}` tree `{pin['tree']}`"
        )
    for rule in (q["baseline"] or {}).get("rules", []):
        if rule["repo_id"] == q["repo_id"]:
            doc = rule["document"]
            lines.append(
                f"- {rule['rule_id']} · {label(rule['expected'])} · {doc['repo_id']}@{doc['commit']}:{label(doc['path'])} SHA256 `{doc['sha256']}`"
            )
    lines.append("## Findings")
    for f in r["findings"]:
        lines.append(
            f"- {f['disposition']} · {f['rule_id']} · {f['finding_id']} "
            + (f["exception_id"] or "")
        )
        for e in f["evidence"]:
            lines.append(
                f"  - {e['repo_id']}:{label(e['path'])}:{e['line']} · {e['blob']}"
            )
    rows = r["coverage"]
    lines.append(
        f"## Coverage · {sum(row['status'] == 'assessed' for row in rows)}/{len(rows)}"
    )
    for row in rows:
        lines.append(
            f"- {row['rule_id']} · {label(row['scope'])} · {row['status']} {row['reason']}"
        )
    if r.get("retry_assessments"):
        lines.append("## Retry Amplification Assessments")
        for ra in r["retry_assessments"]:
            bound_str = (
                "unknown" if ra["proven_bound"] is None else str(ra["proven_bound"])
            )
            lines.append(
                f"- {ra['rule_id']} · {label(ra['operation'])} -> {label(ra['dependency'])} "
                f"· bound `{bound_str}/{ra['limit']}` {ra['unit']} ({ra['bound_status']})"
            )
            obls = " ".join(f"{k}={v}" for k, v in ra["obligations"].items())
            lines.append(f"  - obligations: {obls}")
            if ra["unknown_reasons"]:
                lines.append(
                    f"  - unknown_reasons: {', '.join(label(x) for x in ra['unknown_reasons'])}"
                )
            comp = ra.get("comparison")
            if comp:
                delta = (
                    f"{comp['delta_percent']:+d}%"
                    if comp.get("delta_percent") is not None
                    else "n/a"
                )
                reason_suffix = f" ({comp['reason']})" if comp.get("reason") else ""
                lines.append(
                    f"  - comparison: {comp['status']}{reason_suffix} "
                    f"previous={comp['previous_bound']} current={comp['current_bound']} delta={delta}"
                )
                if comp.get("introducing_layers"):
                    lines.append(
                        f"  - introducing_layers: {', '.join(comp['introducing_layers'])}"
                    )
            for f in ra["ordered_factors"]:
                lines.append(
                    f"  - factor `{f['layer']}` ({f['repo']}:{label(f['file'])}"
                    + (f":{f['line']}" if f["line"] is not None else "")
                    + f"): raw={f['raw_value']} {f['raw_unit']} -> {f['normalized_attempts']} "
                    f"owner={f['is_owner']} backoff={f['backoff']} jitter={f['jitter']} scope={f['budget_scope']}"
                )
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="review-sensei architecture-audit",
        allow_abbrev=False,
        description="Advisory audit of pinned Git objects. No PR status or writes.",
    )
    p.add_argument("--request", type=Path, required=False, default=None)
    p.add_argument("--approved-baseline", metavar="SHA256")
    p.add_argument("--repo", action="append", default=[], metavar="ID=DIR")
    p.add_argument("--format", choices=["markdown", "json"], default="json")
    p.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Format Core activation diagnostics or audit output as canonical JSON",
    )
    p.add_argument(
        "--core-profile",
        type=Path,
        default=None,
        metavar="PATH",
        help="Explicit local sensei.activation/1 operator profile JSON path",
    )
    p.add_argument(
        "--core-mode",
        choices=("standalone", "preview", "enabled"),
        default=None,
        help="Per-invocation Core activation mode (standalone, preview, enabled)",
    )
    p.add_argument(
        "--core-explain",
        action="store_true",
        help="Emit redacted Core activation readiness and refusal diagnostics with zero effects",
    )
    p.add_argument(
        "--managed-cache-dir",
        type=Path,
        default=None,
        help="Optional private parent directory for Core managed index reuse",
    )
    p.add_argument(
        "--managed-trust-domain",
        default=None,
        help="Optional explicit trust domain for Core managed index partitioning",
    )
    p.add_argument(
        "--no-cache",
        action="store_true",
        help="Bypass Core managed index cache reuse (cold no-cache path)",
    )
    p.add_argument(
        "--allow-refresh",
        action="store_true",
        help="Authorize Core managed index refresh on changed source pins",
    )
    p.add_argument(
        "--max-bytes",
        type=int,
        default=262144,
        help="UTF-8 prompt ceiling, 256 through 262144",
    )
    p.add_argument("--max-calls", type=int, default=8)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument("--plan", action="store_true")
    modes.add_argument("--verify", type=Path)
    p.add_argument("--report-digest")
    p.add_argument(
        "--knowledge-snapshot", type=Path, help="Require this offline snapshot"
    )
    p.add_argument(
        "--knowledge-grant", type=Path, help="Independent local snapshot grant"
    )
    p.add_argument("--impact-base", metavar="COMMIT")
    p.add_argument("--impact-base-tree", metavar="TREE")
    p.add_argument(
        "--cache",
        type=Path,
        help="Private reusable complete evidence outside subject trees",
    )
    p.add_argument(
        "--receipt",
        type=Path,
        help="Write private work, coverage and provider accounting outside subject trees",
    )
    p.add_argument(
        "--compare",
        type=Path,
        help="Compare a prior report for this same request in --receipt",
    )
    modes.add_argument(
        "--full",
        action="store_true",
        help="Ignore prior cache entries without changing request identity",
    )
    p.add_argument(
        "--allow-data-egress",
        metavar="URL",
        help="Exact named profile URL, also required in REVIEWSENSEI_ARCHITECTURE_APPROVED_ENDPOINT",
    )
    p.add_argument(
        "--previous-request",
        type=Path,
        help="Pinned prior request for cross-snapshot replay verification",
    )
    p.add_argument(
        "--previous-receipt",
        type=Path,
        help="Pinned execution receipt for semantic replay or comparison",
    )
    p.add_argument(
        "--previous-receipt-digest",
        help="Independent canonical SHA256 of prior execution receipt",
    )
    providers = p.add_mutually_exclusive_group()
    providers.add_argument("--provider-profile")
    providers.add_argument("--fixture-response", type=Path)
    p.add_argument("--config", type=Path)
    p.add_argument(
        "--model", help="Explicit model within the admitted semantic profile"
    )
    args = p.parse_args(argv)
    try:
        core_requested = (
            args.core_explain
            or args.core_profile is not None
            or args.core_mode is not None
        )
        if core_requested:
            from ..core_enablement import (
                CoreActivationOptions,
                format_review_activation_human,
                run_architecture_audit_with_activation,
            )

            options = CoreActivationOptions(
                profile_path=args.core_profile,
                mode=args.core_mode,
                explain=bool(args.core_explain),
                as_json=bool(args.as_json),
            )
            if args.core_explain:
                q_opt = read(args.request) if args.request is not None else None
                res = run_architecture_audit_with_activation(
                    request=q_opt,
                    approved_baseline=args.approved_baseline,
                    roots={},
                    options=options,
                    max_bytes=args.max_bytes,
                )
                doc = res["document"]
                if args.as_json or "--format" in argv and args.format == "json":
                    print(json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=False))
                else:
                    sys.stdout.write(format_review_activation_human(doc))
                return int(res["exit_code"])

            # Non-explain Core mode (standalone | preview | enabled):
            # explicit standalone without profile falls through cleanly to native path.
            if not (args.core_mode == "standalone" and args.core_profile is None):
                require(args.request is not None, "missing --request")
                assert args.request is not None
                require(
                    args.model is None or args.provider_profile is not None,
                    "--model requires --provider-profile",
                )
                require(
                    256 <= args.max_bytes <= 262144 and 0 <= args.max_calls <= 64,
                    "invalid budget",
                )
                q = read(args.request)
                roots = {}
                for binding in args.repo:
                    key, _, value = binding.partition("=")
                    require(key and value and key not in roots, "invalid binding")
                    roots[key] = Path(value)
                outcome = run_architecture_audit_with_activation(
                    request=q,
                    approved_baseline=args.approved_baseline,
                    roots=roots,
                    options=options,
                    max_bytes=args.max_bytes,
                    knowledge_snapshot=args.knowledge_snapshot,
                    knowledge_grant=args.knowledge_grant,
                    impact_base=args.impact_base,
                    impact_base_tree=args.impact_base_tree,
                    cache_path=None if args.core_mode == "preview" else args.cache,
                    receipt_path=None if args.core_mode == "preview" else args.receipt,
                    managed_cache_parent=args.managed_cache_dir,
                    managed_trust_domain=args.managed_trust_domain,
                    managed_no_cache=bool(args.no_cache),
                    managed_allow_refresh=bool(args.allow_refresh),
                    full=bool(args.full),
                )
                if outcome["kind"] == "hold":
                    if args.as_json or args.format == "json":
                        print(
                            json.dumps(
                                outcome, sort_keys=True, indent=2, ensure_ascii=False
                            )
                        )
                    else:
                        sys.stdout.write(
                            format_review_activation_human(outcome["activation"])
                        )
                    return int(outcome["exit_code"])
                if outcome["kind"] == "preview":
                    print(
                        json.dumps(
                            outcome, sort_keys=True, indent=2, ensure_ascii=False
                        )
                    )
                    return int(outcome["exit_code"])
                if outcome["kind"] == "audit":
                    if outcome["mode"] == "standalone" and args.format == "markdown":
                        print(markdown(outcome["report"], q))
                    else:
                        print(
                            json.dumps(
                                {k: v for k, v in outcome.items() if k != "report"},
                                sort_keys=True,
                                indent=2,
                                ensure_ascii=False,
                            )
                        )
                    return int(outcome["exit_code"])
        require(args.request is not None, "missing --request")
        assert args.request is not None
        require(
            args.model is None or args.provider_profile is not None,
            "--model requires --provider-profile",
        )
        q = read(args.request)
        validate_request(q, args.approved_baseline)
        require(
            256 <= args.max_bytes <= 262144 and 0 <= args.max_calls <= 64,
            "invalid budget",
        )
        require(
            bool(args.verify or args.compare) == bool(args.report_digest),
            "verification pin required",
        )
        require(
            not args.compare or (args.receipt and not args.plan and not args.verify),
            "comparison requires receipt output",
        )
        semantic_replay = bool(
            (args.compare or args.verify) and q["profile"] == "semantic-v1"
        )
        has_previous_receipt_args = bool(
            args.previous_receipt or args.previous_receipt_digest
        )
        require(
            bool(args.previous_receipt) == bool(args.previous_receipt_digest),
            "unexpected or missing previous receipt",
        )
        require(
            not semantic_replay or has_previous_receipt_args,
            "unexpected or missing previous receipt",
        )
        require(
            not has_previous_receipt_args or bool(args.compare or args.verify),
            "unexpected or missing previous receipt",
        )
        require(
            not args.previous_request or bool(args.compare),
            "unexpected previous request",
        )
        require(
            not (
                args.provider_profile is not None
                or args.fixture_response
                or args.allow_data_egress
            )
            or q["profile"] == "semantic-v1",
            "unexpected provider",
        )
        roots = {}
        for binding in args.repo:
            key, _, value = binding.partition("=")
            require(key and value and key not in roots, "invalid binding")
            roots[key] = Path(value)
        knowledge_inputs = (
            args.knowledge_snapshot,
            args.knowledge_grant,
            args.impact_base,
            args.impact_base_tree,
        )
        with_impact = any(value is not None for value in knowledge_inputs)
        require(
            not with_impact
            or (
                all(value is not None for value in knowledge_inputs)
                and args.format == "json"
                and q["profile"] == "static-v1"
                and not args.verify
                and not args.compare
            ),
            "impact requires a snapshot, grant, base pins and static JSON output",
        )
        knowledge_files = [
            path.resolve()
            for path in (args.knowledge_snapshot, args.knowledge_grant)
            if path
        ]
        outputs = [path.resolve() for path in [args.cache, args.receipt] if path]
        require(
            len(set(outputs)) == len(outputs)
            and all(
                path not in knowledge_files
                and path != args.request.resolve()
                and (not args.compare or path != args.compare.resolve())
                and (
                    not args.previous_request or path != args.previous_request.resolve()
                )
                and (
                    not args.previous_receipt or path != args.previous_receipt.resolve()
                )
                and (
                    not args.fixture_response or path != args.fixture_response.resolve()
                )
                and not any(
                    path.is_relative_to(root.resolve()) for root in roots.values()
                )
                for path in outputs
            ),
            "outputs must be private and external",
        )
        require(not (args.verify and outputs), "replay is read-only")
        inv = inventory(q, roots)
        impact = None
        if with_impact:
            native = native_impact(
                q, roots, inv, args.impact_base, args.impact_base_tree
            )
            impact = audit_impact(
                q,
                native,
                read_snapshot_file(args.knowledge_snapshot),
                read_snapshot_grant(args.knowledge_grant),
                roots,
            )
            if impact["status"] != "verified":
                print(json.dumps(impact, sort_keys=True))
                return 2
        if args.plan:
            require(args.format == "json", "plan requires JSON")
            result = plan(q, inv, args.max_bytes)
        else:
            prior = (
                read(args.previous_receipt)
                if args.previous_receipt is not None
                else None
            )
            previous_config = prior.get("config") if prior is not None else None
            require(
                prior is None or isinstance(previous_config, dict),
                "invalid prior execution configuration",
            )
            has_retry = bool(
                q.get("baseline")
                and any(
                    rule["kind"] == "retry_amplification"
                    for rule in q["baseline"].get("rules", [])
                )
            )
            if has_retry and previous_config is not None:
                require(
                    previous_config.get("cache_revision") == CACHE_REVISION,
                    "prior R6 proof revision is incompatible; regenerate the prior report",
                )
            previous = None
            cross_snapshot_compare = False
            prev_retry_by_rule: dict[str, Record] | None = None
            if args.compare or args.verify:
                previous = read(args.compare or args.verify)
                if args.compare and previous.get("request_digest") != digest(q):
                    require(
                        has_retry
                        and q["profile"] == "static-v1"
                        and previous["project_id"] == q["project_id"]
                        and previous["repo_id"] == q["repo_id"],
                        "stale or incompatible comparison report",
                    )
                    if (
                        args.previous_request is None
                        or prior is None
                        or args.previous_receipt_digest is None
                    ):
                        raise ValueError("stale or incompatible comparison report")
                    prev_q = read(args.previous_request)
                    validate_request(prev_q, prev_q["baseline_digest"])
                    require(
                        prev_q["project_id"] == q["project_id"]
                        and prev_q["repo_id"] == q["repo_id"]
                        and prev_q["profile"] == "static-v1"
                        and digest(prev_q) == previous["request_digest"],
                        "previous request mismatch",
                    )
                    prev_inv = inventory(prev_q, roots)
                    validate_execution(
                        prev_q,
                        prev_inv,
                        previous,
                        prior,
                        args.previous_receipt_digest,
                    )
                    require(
                        replay(
                            prev_q,
                            prev_inv,
                            previous,
                            args.report_digest,
                            prior=prior,
                            receipt_pin=args.previous_receipt_digest,
                        )
                        == previous,
                        "prior report differs from pinned replay",
                    )
                    prev_retry_by_rule = {
                        ra["rule_id"]: ra
                        for ra in previous.get("retry_assessments", [])
                    }
                    cross_snapshot_compare = True
                else:
                    require(
                        not args.previous_request,
                        "unexpected previous request",
                    )
                    require(
                        semantic_replay or not has_previous_receipt_args,
                        "unexpected or missing previous receipt",
                    )
                    require(
                        replay(
                            q,
                            inv,
                            previous,
                            args.report_digest,
                            prior=prior,
                            receipt_pin=args.previous_receipt_digest,
                        )
                        == previous,
                        "prior report differs from pinned replay",
                    )
            if not args.verify:
                route = configure(args, q)
                if previous_config is not None:
                    # A changed fixture file simulates another answer on the
                    # same transport. Never contact a different named route.
                    require(
                        previous_config["provider_profile"] == route.profile
                        and (
                            route.profile == "fixture"
                            or previous_config["config"] == route.config_digest
                        ),
                        "comparison requires same provider destination",
                    )
                result, receipt = run(
                    q,
                    roots,
                    inv,
                    route,
                    args.cache,
                    args.full or (impact is not None and bool(impact["gaps"])),
                    previous_retry_assessments=prev_retry_by_rule,
                )
                if previous is not None:
                    config_changed = (
                        previous_config != receipt["config"]
                        if previous_config is not None
                        else False
                    )
                    evidence_changed = any(
                        previous.get(k) != result.get(k)
                        for k in (
                            "conclusion",
                            "execution",
                            "coverage",
                            "findings",
                            "retry_assessments",
                        )
                    )
                    receipt["comparison"] = dict(
                        previous=previous["report_digest"],
                        previous_receipt_digest=args.previous_receipt_digest,
                        previous_config_digest=digest(previous_config)
                        if previous_config is not None
                        else None,
                        config_changed=config_changed,
                        evidence_changed=evidence_changed,
                        variation=config_changed or evidence_changed,
                        profile=q["profile"],
                    )
                    if cross_snapshot_compare:
                        receipt["comparison"]["cross_snapshot"] = True
                if args.receipt:
                    save(args.receipt, receipt)
            else:
                require(
                    args.provider_profile is None
                    and not args.fixture_response
                    and not args.allow_data_egress,
                    "replay is offline",
                )
                if previous is None:
                    raise ValueError("missing report")
                result = previous
        if impact is not None:
            result = dict(
                schema="architecture-impact/v1",
                impact=impact,
                **(
                    {"plan": impact_plan_summary(result)}
                    if args.plan
                    else {"audit": audit_summary(result), "native_run": receipt["run"]}
                ),
            )
        print(
            markdown(result, q)
            if args.format == "markdown"
            else json.dumps(result, sort_keys=True, indent=2, ensure_ascii=False)
        )
        return 0
    except (
        ValueError,
        ReviewSenseiError,
        OSError,
        KeyError,
        TypeError,
        RecursionError,
    ):
        print(
            "architecture-audit: invalid input, binding, receipt or unavailable resource",
            file=sys.stderr,
        )
        return 2
