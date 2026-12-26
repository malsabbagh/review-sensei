"""Explicit read-only command. No default PR parsing, publication or decision."""

from __future__ import annotations

import argparse
import hashlib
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
from .contract import Record, read, require, validate_request
from .incremental import run, save
from .inventory import inventory
from .planner import plan


def configure(args: argparse.Namespace, q: Record) -> Route:
    route = Route(limit=args.max_calls, budget=args.max_bytes)
    if not args.provider_profile and not args.fixture_response:
        return route
    require(q["profile"] == "semantic-v1" and not args.verify, "unexpected provider")
    if args.fixture_response:
        settings = ProviderSettings(
            name="fixture", fixture_response=args.fixture_response
        )
        route.profile = "fixture"
        response = read_bounded_utf8(args.fixture_response, maximum=4096)
        route.config_digest = hashlib.sha256(response.encode()).hexdigest()
    else:
        profile = get_provider_profile(args.provider_profile)
        route.profile = profile.name
        key = os.environ.get(profile.api_key_env) if profile.api_key_env else None
        settings = ProviderSettings.for_profile(profile.name, api_key=key)
        route.config_digest = hashlib.sha256(repr(profile).encode()).hexdigest()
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
        help="Compare a prior receipt for this same request in --receipt",
    )
    modes.add_argument(
        "--full",
        action="store_true",
        help="Ignore prior cache entries without changing request identity",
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
            route = configure(args, q)
            if not args.verify:
                previous = (
                    replay(q, inv, read(args.compare), args.report_digest)
                    if args.compare
                    else None
                )
                result, receipt = run(q, roots, inv, route, args.cache, args.full)
                if previous:
                    receipt["comparison"] = dict(
                        previous=previous["report_digest"],
                        variation=any(
                            previous[k] != result[k]
                            for k in ("conclusion", "execution", "coverage", "findings")
                        ),
                        profile=q["profile"],
                    )
                if args.receipt:
                    save(args.receipt, receipt)
            else:
                result = replay(q, inv, read(args.verify), args.report_digest)
        print(
            markdown(result, q)
            if args.format == "markdown"
            else json.dumps(result, sort_keys=True, indent=2, ensure_ascii=False)
        )
        return 0
    except (ValueError, ReviewSenseiError, OSError, KeyError, RecursionError):
        print(
            "architecture-audit: invalid input, binding, receipt or unavailable resource",
            file=sys.stderr,
        )
        return 2
