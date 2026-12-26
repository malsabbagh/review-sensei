"""Explicit read-only command. No default PR parsing, publication or decision."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from ..errors import ReviewSenseiError
from ..providers.registry import (
    ProviderSettings,
    default_registry,
    get_provider_profile,
)
from ..validation import read_bounded_utf8
from .checks import Route, replay
from .contract import Record, digest, read, require, validate_request
from .incremental import run, save
from .inventory import inventory
from .planner import plan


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
        route.profile = profile.name
        key = os.environ.get(profile.api_key_env) if profile.api_key_env else None
        settings = ProviderSettings.for_profile(profile.name, api_key=key)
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
    lines = [
        f"# Architecture audit · {r['repo_id']}",
        f"Execution **{r['execution']}** · **{r['conclusion']}** · {r['evaluated_at']}",
        f"Baseline {r['baseline_revision']} / {r['baseline_digest']}",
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
                f"- {rule['rule_id']} · {rule['expected']} · `{doc['repo_id']}@{doc['commit']}:{doc['path']}` SHA256 `{doc['sha256']}`"
            )
    lines.append("## Findings")
    for f in r["findings"]:
        lines.append(
            f"- {f['disposition']} · {f['rule_id']} · {f['finding_id']} "
            + (f["exception_id"] or "")
        )
        for e in f["evidence"]:
            lines.append(f"  - `{e['repo_id']}:{e['path']}:{e['line']}` · {e['blob']}")
    rows = r["coverage"]
    lines.append(
        f"## Coverage · {sum(row['status'] == 'assessed' for row in rows)}/{len(rows)}"
    )
    for row in rows:
        lines.append(
            f"- {row['rule_id']} · `{row['scope']}` · {row['status']} {row['reason']}"
        )
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="review-sensei architecture-audit",
        allow_abbrev=False,
        description="Advisory audit of pinned Git objects. No PR status or writes.",
    )
    p.add_argument("--request", type=Path, required=True)
    p.add_argument("--approved-baseline", metavar="SHA256")
    p.add_argument("--repo", action="append", default=[], metavar="ID=DIR")
    p.add_argument("--format", choices=["markdown", "json"], default="json")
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
        "--previous-receipt",
        type=Path,
        help="Prior execution receipt for semantic comparison",
    )
    p.add_argument(
        "--previous-receipt-digest",
        help="Independent canonical SHA256 of prior execution receipt",
    )
    providers = p.add_mutually_exclusive_group()
    providers.add_argument("--provider-profile")
    providers.add_argument("--fixture-response", type=Path)
    args = p.parse_args(argv)
    try:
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
        semantic_compare = bool(args.compare and q["profile"] == "semantic-v1")
        require(
            bool(args.previous_receipt)
            == bool(args.previous_receipt_digest)
            == semantic_compare,
            "unexpected or missing previous receipt",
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
        outputs = [path.resolve() for path in [args.cache, args.receipt] if path]
        require(
            len(set(outputs)) == len(outputs)
            and all(
                path != args.request.resolve()
                and (not args.compare or path != args.compare.resolve())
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
        if args.plan:
            require(args.format == "json", "plan requires JSON")
            result = plan(q, inv, args.max_bytes)
        else:
            if not args.verify:
                previous = read(args.compare) if args.compare else None
                if previous is not None:
                    # Replay is an offline authenticity check only. Compare
                    # the original document, never a regenerated substitute.
                    require(
                        replay(q, inv, previous, args.report_digest) == previous,
                        "prior report differs from pinned replay",
                    )
                previous_config = None
                if semantic_compare:
                    prior = read(args.previous_receipt)
                    require(
                        digest(prior) == args.previous_receipt_digest
                        and prior["schema"] == "architecture-execution/v1"
                        and prior["request_digest"] == digest(q)
                        and prior["report_digest"] == args.report_digest
                        and isinstance(prior["config"], dict)
                        and prior["config"]["profile"] == q["profile"],
                        "invalid previous receipt",
                    )
                    previous_config = prior["config"]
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
                result, receipt = run(q, roots, inv, route, args.cache, args.full)
                if previous is not None:
                    config_changed = (
                        semantic_compare and previous_config != receipt["config"]
                    )
                    evidence_changed = any(
                        previous[k] != result[k]
                        for k in ("conclusion", "execution", "coverage", "findings")
                    )
                    receipt["comparison"] = dict(
                        previous=previous["report_digest"],
                        previous_receipt_digest=args.previous_receipt_digest,
                        previous_config_digest=digest(previous_config)
                        if semantic_compare
                        else None,
                        config_changed=config_changed,
                        evidence_changed=evidence_changed,
                        variation=config_changed or evidence_changed,
                        profile=q["profile"],
                    )
                if args.receipt:
                    save(args.receipt, receipt)
            else:
                require(
                    args.provider_profile is None
                    and not args.fixture_response
                    and not args.allow_data_egress,
                    "replay is offline",
                )
                result = replay(q, inv, read(args.verify), args.report_digest)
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
