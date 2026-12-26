"""Private, disposable complete-evidence cache. No PR keys or mutable verdicts."""

from __future__ import annotations

import os
import sys
import tempfile
from collections import defaultdict
from collections.abc import Mapping
from importlib import metadata
from pathlib import Path

from .checks import Route, assemble, check, validate_evidence
from .contract import VERSION, Record, canonical, digest, index, read, require
from .git import git
from .inventory import Inventory
from .planner import lens

CACHE_REVISION = 5


def save(path: Path, record: Record) -> None:
    data = canonical(record)
    require(len(data) <= 32 * 1024 * 1024, "receipt too large")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
    try:
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def changed(old: Record, new: Record) -> set[str]:
    """Transitive consumers in either graph, including removed endpoints."""
    affected = {p for p in old.keys() | new.keys() if old.get(p) != new.get(p)}
    consumers = defaultdict(set)
    for graph in old, new:
        for path, node in graph.items():
            for target in node["edges"]:
                consumers[target].add(path)
    pending = list(affected)
    while pending:
        for path in consumers[pending.pop()] - affected:
            affected.add(path)
            pending.append(path)
    return affected


def identity(q: Record, route: Route) -> Record:
    try:
        version = metadata.version("review-sensei")
    except metadata.PackageNotFoundError:
        version = "source"
    return dict(
        schema="architecture-cache/v1",
        tool_version=version,
        analyzer=VERSION,
        cache_revision=CACHE_REVISION,
        parser=list(sys.version_info[:3]),
        lens=digest(lens()),
        project=q["project_id"],
        repo=q["repo_id"],
        profile=q["profile"],
        provider_profile=route.profile,
        config=route.config_digest,
        provider=route.provider.name if route.provider else None,
        model=route.provider.model if route.provider else None,
        budget=route.budget,
    )


def evidence_key(q: Record, inv: Inventory, rid: str, path: str) -> str:
    rule = inv.rules[rid]
    exceptions = [
        e
        for e in q["baseline"]["exceptions"]
        if e["rule_id"] == rid and e["path"] == path
    ]
    if rule["kind"] == "retry_amplification":
        pins = index(q["snapshot"], "repo_id")
        layer_state = []
        for binding in rule["retry_policy"]["path"]:
            b_repo = binding["repo_id"]
            b_path = binding["module"]
            src = inv.layer_files.get((b_repo, b_path))
            layer_state.append(
                [
                    binding["layer"],
                    b_repo,
                    b_path,
                    pins.get(b_repo),
                    b_repo in inv.present_repos,
                    src.oid if src else None,
                    src.reason if src else None,
                ]
            )
        return digest(
            [
                rule,
                exceptions,
                path,
                inv.files[path].oid if path in inv.files else None,
                layer_state,
                # A newly competing pinned module may be in a repository
                # outside the declared layers. It still affects import proof.
                {name: sorted(keys) for name, keys in inv.layer_modules.items()},
            ]
        )
    endpoint = next(
        (pin for pin in q["snapshot"] if pin["repo_id"] == rule["peer"]), None
    )
    peer = inv.peers.get(rid)
    return digest(
        [
            rule,
            exceptions,
            path,
            inv.files[path].oid if path in inv.files else None,
            endpoint,
            peer.oid if peer else None,
        ]
    )


def eligible(
    cache: Path,
    roots: Mapping[str, Path],
    q: Record,
    inv: Inventory,
    config: Record,
    graph: Record,
    keys: dict[tuple[str, str], str],
) -> tuple[str, dict[tuple[str, str], Record]]:
    if not cache.exists():
        return "cold", {}
    try:
        old = read(cache)
        require(old.pop("digest") == digest(old), "corrupt cache")
        if config != old["config"]:
            return "incompatible", {}
        current = index(q["snapshot"], "repo_id")
        previous = index(old["snapshot"], "repo_id")
        if current.keys() != previous.keys():
            return "snapshot_changed", {}
        for repo, pin in previous.items():
            new = current[repo]
            if new == pin:
                continue
            try:
                require(
                    len(pin["commit"]) == 40
                    and all(x in "0123456789abcdef" for x in pin["commit"]),
                    "invalid pin",
                )
                git(
                    roots[repo],
                    "merge-base",
                    "--is-ancestor",
                    pin["commit"],
                    new["commit"],
                )
            except (ValueError, KeyError):
                return "history_changed", {}
        if (
            inv.gaps
            or not all(inv.documents.values())
            or any(
                s.reason
                and p.endswith((".py", ".pyi"))
                and s.status == "unknown"
                and old["graph"].get(p) != graph[p]
                for p, s in inv.files.items()
            )
        ):
            return "unknown_effects", {}
        affected = changed(old["graph"], graph)
        reused = {}
        for (rid, path), key in keys.items():
            if path in affected or key not in old["checks"]:
                continue
            raw = old["checks"][key]
            require(raw["result"] in ("violation", "clean"), "incomplete cached result")
            validate_evidence(q, inv, rid, path, raw)
            reused[rid, path] = raw
        return "incremental", reused
    except (
        ValueError,
        TypeError,
        AttributeError,
        IndexError,
        OSError,
        KeyError,
        RecursionError,
    ):
        return "invalid_cache", {}


def run(
    q: Record,
    roots: dict[str, Path],
    inv: Inventory,
    route: Route,
    cache: Path | None,
    full: bool = False,
    *,
    previous_retry_assessments: dict[str, Record] | None = None,
) -> tuple[Record, Record]:
    config = identity(q, route)
    graph: Record = {
        path: dict(
            blob=s.oid,
            module=s.module,
            mode=s.mode,
            reason=s.reason,
            edges=s.edges,
            interface=digest(s.interfaces),
        )
        for path, s in inv.files.items()
    }
    keys = {pair: evidence_key(q, inv, *pair) for pair in inv.obligations}
    # Rule, exception and remote endpoint changes affect callers too.
    for (_, path), key in keys.items():
        if path in graph:
            graph[path].setdefault("policy", []).append(key)
    reason = "forced_full" if full or q["mode"] == "full" else "no_cache"
    reused: dict[tuple[str, str], Record] = {}
    if cache and not full and q["mode"] == "incremental":
        reason, reused = eligible(cache, roots, q, inv, config, graph, keys)
    checks = {}
    work = []

    # Run module work first. Independently traverse the original graph even
    # when a local module failed or is absent from the current work window.
    def order(pair: tuple[str, str]):
        rid, path = pair
        return (
            inv.rules[rid]["kind"] in {"contract", "no_cycles", "retry_amplification"},
            graph.get(path, {}).get("module", ""),
            path,
            rid,
        )

    for pair in sorted(keys, key=order):
        key = keys[pair]
        rid, path = pair
        before = route.calls
        checks[pair] = (
            reused[pair] if pair in reused else check(q, inv, rid, path, route)
        )
        work.append(
            dict(
                rule_id=rid,
                scope=path,
                source=graph.get(path, {}).get("blob"),
                key=key,
                provider_calls=route.calls - before,
                reused=pair in reused,
                reason="unchanged"
                if pair in reused
                else "source_dependency_or_policy_changed"
                if reason == "incremental"
                else reason,
            )
        )
    result = assemble(
        q,
        inv,
        checks,
        previous_retry_assessments=previous_retry_assessments,
    )
    if cache and result["execution"] == "completed" and q["baseline"]:
        state = dict(
            config=config,
            snapshot=q["snapshot"],
            graph=graph,
            checks={keys[pair]: raw for pair, raw in checks.items()},
            report_digest=result["report_digest"],
        )
        save(cache, {**state, "digest": digest(state)})
    receipt = dict(
        schema="architecture-execution/v1",
        request_digest=digest(q),
        report_digest=result["report_digest"],
        snapshot=q["snapshot"],
        baseline_digest=q["baseline_digest"],
        evaluated_at=q["evaluated_at"],
        config=config,
        provider_calls=route.calls,
        max_calls=route.limit,
        run=reason,
        work=work,
        rules=[
            dict(rule_id=rid, digest=digest(rule), document=rule["document"])
            for rid, rule in sorted(inv.rules.items())
        ],
        inventory_digest=inv.identity,
        inventory_gaps=inv.inventory_gaps,
        coverage=result["coverage"],
    )
    return result, receipt
