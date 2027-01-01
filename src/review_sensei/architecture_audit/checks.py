"""Assess approved obligations directly from pinned facts, never summaries."""

from __future__ import annotations

import re
import time
from collections import deque
from dataclasses import dataclass
from pathlib import PurePosixPath

from ..errors import ReviewSenseiError
from ..models import ProviderRequest
from ..providers.base import ReviewProvider
from ..request_packing import complete_primary, pack_primary
from ..schemas import validate_public_document
from .contract import (
    RETRY_EVIDENCE_LINES_PER_LAYER,
    Record,
    digest,
    finding,
    parse,
    report,
    require,
    retry_finding,
)
from .inventory import MANIFESTS, Inventory, Source
from .planner import semantic_frames
from .retry_amplification import (
    OBLIGATIONS,
    assess_retry_amplification,
    compare_retry_assessment,
)


@dataclass
class Route:
    provider: ReviewProvider | None = None
    limit: int = 8
    budget: int = 262144
    calls: int = 0
    deadline: float = 0
    profile: str = "none"
    config_digest: str = ""


def semantic(inv: Inventory, rule: Record, s: Source, route: Route) -> tuple[str, int]:
    if not route.provider:
        return "provider_unavailable", 1
    first = None
    try:
        for part, text in semantic_frames(inv, rule, s.path, route.budget):
            if not route.deadline:
                route.deadline = time.monotonic() + 300
            remaining = route.deadline - time.monotonic()
            if route.calls >= route.limit or remaining <= 0:
                return "provider_budget", 1
            request = ProviderRequest(
                prompt=text,
                model=route.provider.model,
                max_prompt_bytes=route.budget,
                max_response_bytes=4096,
                timeout_seconds=min(remaining, 60),
            )
            packed = pack_primary(
                route.provider, request, require_wire=route.provider.name != "fixture"
            )
            route.calls += 1
            response = complete_primary(
                route.provider,
                request,
                packed,
                lambda: route.deadline - time.monotonic(),
            )
            require(time.monotonic() <= route.deadline, "late response")
            require(
                response.provider == route.provider.name
                and response.model == route.provider.model,
                "unexpected route",
            )
            if route.profile == "fixture":
                require(
                    digest(["fixture", response.text]) == route.config_digest,
                    "fixture changed",
                )
            result = parse(response.text)
            require(set(result) == {"verdict", "line"}, "invalid response")
            verdict, line = result["verdict"], result["line"]
            require(
                type(line) is int
                and part["line"]
                <= line
                <= part["line"] + part["text"].rstrip("\n").count("\n"),
                "invalid citation",
            )
            require(verdict in ("clean", "observation", "unknown"), "invalid verdict")
            if verdict == "unknown":
                return "semantic_unknown", 1
            if verdict == "observation" and first is None:
                first = line
    except (
        ReviewSenseiError,
        ValueError,
        OSError,
        KeyError,
        TypeError,
        RecursionError,
    ):
        return "failed_batch", 1
    return ("observation", first) if first else ("clean", 1)


def cycle(inv: Inventory, start: str) -> tuple[list[tuple[str, int]], bool]:
    """Return one directed witness through start, including the closing import."""
    queue = deque([start])
    parent: dict[str, str] = {}
    uncertain = False
    while queue:
        current = queue.popleft()
        source = inv.files[current]
        uncertain |= bool(source.reason)
        for target in sorted(source.edges):
            if target == start:
                chain = [current]
                while chain[-1] != start:
                    chain.append(parent[chain[-1]])
                chain.reverse()
                return [
                    (p, inv.files[p].edges[t])
                    for p, t in zip(chain, [*chain[1:], start])
                ], uncertain
            if target not in parent:
                queue.append(target)
                parent[target] = current
    return [], uncertain


def check(q: Record, inv: Inventory, rid: str, path: str, route: Route) -> Record:
    rule = inv.rules[rid]
    repo = q["repo_id"]
    s = inv.files.get(path)
    kind = rule["kind"]
    target = rule["target"]
    if not inv.documents[digest(rule["document"])]:
        return dict(result="rule_unavailable", evidence=[])
    if not s or s.reason:
        return dict(result=s.reason if s else "unmatched_scope", evidence=[])
    if kind in ("no_cycles", "forbidden_import") and not path.endswith((".py", ".pyi")):
        return dict(result="unsupported_language", evidence=[])
    if kind == "retry_amplification":
        policy = rule["retry_policy"]
        layer_sources: dict[tuple[str, str], tuple[str | None, str, bool]] = {}
        for binding in policy["path"]:
            key = (binding["repo_id"], binding["module"])
            src = inv.layer_files.get(key)
            repo_present = binding["repo_id"] in inv.present_repos
            layer_sources[key] = (
                src.text if (src is not None and not src.reason) else None,
                src.reason if src is not None else "",
                repo_present,
            )
        assessment, witness = assess_retry_amplification(
            q, rule, layer_sources, inv.layer_modules
        )
        has_unknown = assessment["bound_status"] == "unknown" or any(
            v == "unknown" for v in assessment["obligations"].values()
        )
        has_fail = any(v == "fail" for v in assessment["obligations"].values())
        anchors: list[Record] = []
        for f in witness:
            if f["line"] is not None:
                src = inv.layer_files.get((f["repo"], f["file"]))
                if src is not None and not src.reason:
                    anchors.append(src.anchor(f["repo"], f["line"]))
        if not anchors and s is not None and not s.reason:
            anchors.append(s.anchor(repo, 1))
        if has_unknown:
            reason = (
                assessment["unknown_reasons"][0]
                if assessment["unknown_reasons"]
                else "unknown_bound"
            )
            return dict(
                result=reason,
                evidence=[],
                assessment=assessment,
                finding_evidence=anchors,
            )
        if has_fail:
            return dict(result="violation", evidence=anchors, assessment=assessment)
        return dict(result="clean", evidence=anchors, assessment=assessment)
    if kind == "contract":
        peer = inv.peers.get(rid)
        if not peer:
            return dict(result="missing_peer", evidence=[])
        return dict(
            result="clean" if s.oid == peer.oid else "violation",
            evidence=[s.anchor(repo), peer.anchor(rule["peer"])],
        )
    if kind == "no_cycles":
        chain, unknown = cycle(inv, path)
        if unknown:
            return dict(result="incomplete_graph", evidence=[])
        if chain:
            return dict(
                result="violation",
                evidence=[inv.files[p].anchor(repo, n) for p, n in chain],
            )
    if kind == "forbidden_import":
        for token, line in (*s.imports, *s.resolved):
            if token == target or token.startswith(target + "."):
                return dict(result="violation", evidence=[s.anchor(repo, line)])
    if kind == "forbidden_dependency":
        if PurePosixPath(path).name not in MANIFESTS:
            return dict(result="unsupported_manifest", evidence=[])

        def normalize(name: str) -> str:
            return (
                re.sub(r"[-_.]+", "-", name).lower()
                if not path.endswith("package.json")
                else name
            )

        for name, line in s.dependencies:
            if normalize(name) == normalize(target):
                return dict(result="violation", evidence=[s.anchor(repo, line)])
    if kind == "semantic":
        if q["profile"] != "semantic-v1":
            return dict(result="provider_unavailable", evidence=[])
        result, line = semantic(inv, rule, s, route)
        return dict(
            result=result,
            evidence=[s.anchor(repo, line)]
            if result in {"observation", "clean"}
            else [],
        )
    return dict(result="clean", evidence=[s.anchor(repo)])


def validate_evidence(
    q: Record, inv: Inventory, rid: str, path: str, raw: Record
) -> None:
    rule = inv.rules[rid]
    anchors = raw["evidence"]
    result = raw["result"]
    kind = rule["kind"]
    if result not in {"clean", "observation", "violation"}:
        require(not anchors, "unexpected evidence")
        return
    if kind != "retry_amplification":
        require(anchors and anchors[0]["path"] == path, "missing primary anchor")
    else:
        require(bool(anchors), "missing primary anchor")
    require(
        (result != "observation" or kind == "semantic")
        and (
            kind != "semantic"
            or (q["profile"] == "semantic-v1" and result != "violation")
        ),
        "invalid disposition",
    )
    is_cycle = kind == "no_cycles" and result == "violation"
    if kind == "retry_amplification":
        require(
            1
            <= len(anchors)
            <= RETRY_EVIDENCE_LINES_PER_LAYER * len(rule["retry_policy"]["path"]),
            "wrong evidence count",
        )
        for a in anchors:
            src = inv.layer_files.get((a["repo_id"], a["path"])) or inv.files.get(
                a["path"]
            )
            line = a["line"]
            require(
                src is not None
                and not src.reason
                and type(line) is int
                and 1 <= line <= max(1, len(src.text.splitlines()))
                and a == src.anchor(a["repo_id"], line),
                "stale anchor",
            )
        return
    if not is_cycle:
        require(
            len(anchors) == (2 if kind == "contract" else 1), "wrong evidence count"
        )
    for i, a in enumerate(anchors):
        peer = kind == "contract" and i == 1
        s = inv.peers[rid] if peer else inv.files[a["path"]]
        line = a["line"]
        repo = rule["peer"] if peer else q["repo_id"]
        require(
            not s.reason
            and type(line) is int
            and 1 <= line <= max(1, len(s.text.splitlines()))
            and a == s.anchor(repo, line),
            "stale anchor",
        )
        if is_cycle:
            next_path = anchors[(i + 1) % len(anchors)]["path"]
            require(s.edges.get(next_path) == line, "invalid directed edge")


def assemble(
    q: Record,
    inv: Inventory,
    checks: dict[tuple[str, str], Record],
    *,
    previous_retry_assessments: dict[str, Record] | None = None,
) -> Record:
    rows: list[Record] = []
    findings = []
    has_retry_rules = any(
        rule["kind"] == "retry_amplification" for rule in inv.rules.values()
    )
    retry_assessments: list[Record] = []
    seen_retry_rules: set[str] = set()
    for gap in inv.gaps:
        reason, _, path = gap.partition(":")
        rows.append(
            dict(
                rule_id="_inventory",
                repo_id=q["repo_id"],
                scope=path or reason,
                kind="module",
                status="unknown",
                reason=reason,
                evidence=[],
            )
        )
    for rid, path in inv.obligations:
        rule = inv.rules[rid]
        raw = checks[rid, path]
        validate_evidence(q, inv, rid, path, raw)
        result = raw["result"]
        assessed = result in {"clean", "violation"}
        row = dict(
            rule_id=rid,
            repo_id=q["repo_id"],
            scope=path,
            kind="boundary"
            if rule["kind"] in ("no_cycles", "contract", "retry_amplification")
            else "module",
            status="assessed"
            if assessed
            else "failed"
            if result == "failed_batch"
            else "unknown",
            reason="" if assessed else result,
            evidence=raw["evidence"],
        )
        rows.append(row)
        if rule["kind"] == "retry_amplification" and "assessment" in raw:
            assessment = dict(raw["assessment"])
            if previous_retry_assessments is not None:
                assessment["comparison"] = compare_retry_assessment(
                    assessment, previous_retry_assessments.get(rid)
                )
            if rid not in seen_retry_rules:
                retry_assessments.append(assessment)
                seen_retry_rules.add(rid)
            ev = raw["evidence"] or raw.get("finding_evidence", [])
            if ev:
                for obl in OBLIGATIONS:
                    if assessment["obligations"][obl] == "fail":
                        findings.append(
                            retry_finding(q, rule, path, assessment, obl, ev)
                        )
        elif result in {"observation", "violation"}:
            findings.append(finding(q, rule, row, result == "observation"))
    return report(
        q,
        inv.identity,
        rows,
        findings,
        retry_assessments=retry_assessments if has_retry_rules else None,
    )


def validate_execution(
    q: Record, inv: Inventory, saved: Record, prior: Record, pin: str | None
) -> None:
    """Check the separately trusted execution pin before replaying model evidence."""
    require(
        digest(prior) == pin
        and prior["schema"] == "architecture-execution/v1"
        and prior["request_digest"] == digest(q)
        and prior["report_digest"] == saved["report_digest"]
        and prior["coverage"] == saved["coverage"]
        and prior["snapshot"] == q["snapshot"]
        and prior["evaluated_at"] == q["evaluated_at"]
        and prior["baseline_digest"] == q["baseline_digest"]
        and prior["inventory_digest"] == inv.identity
        and prior["config"]["profile"] == q["profile"],
        "unbound execution receipt",
    )
    calls, limit = prior["provider_calls"], prior["max_calls"]
    require(
        type(calls) is int and type(limit) is int and 0 <= calls <= limit <= 64,
        "invalid accounting",
    )
    work = {(w["rule_id"], w["scope"]): w for w in prior["work"]}
    require(
        len(work) == len(prior["work"]) and set(work) == set(inv.obligations),
        "incomplete work",
    )
    rows = {(r["rule_id"], r["scope"]): r for r in saved["coverage"]}
    total = 0
    for pair, w in work.items():
        rid, path = pair
        count = w["provider_calls"]
        reused = w["reused"]
        semantic_rule = inv.rules[rid]["kind"] == "semantic"
        require(
            type(reused) is bool
            and type(count) is int
            and count >= 0
            and w["source"] == (inv.files[path].oid if path in inv.files else None)
            and (not count or (semantic_rule and not reused))
            and (
                not reused
                or (
                    prior["run"] == "incremental"
                    and q["mode"] == "incremental"
                    and w["reason"] == "unchanged"
                    and rows[pair]["status"] == "assessed"
                )
            ),
            "invalid work accounting",
        )
        if semantic_rule and (
            rows[pair]["status"] == "assessed" or rows[pair]["reason"] == "observation"
        ):
            require(
                (count or reused)
                and prior["config"]["provider"]
                and prior["config"]["config"],
                "missing provider evidence",
            )
        total += count
    require(total == calls, "provider call mismatch")


def replay(
    q: Record,
    inv: Inventory,
    saved: Record,
    pin: str,
    *,
    prior: Record | None = None,
    receipt_pin: str | None = None,
) -> Record:
    """Rebuild deterministic witnesses. Preserve independently pinned model observations."""
    validate_public_document(saved, "architecture-report-v1")
    require(
        saved["report_digest"] == pin
        and digest({k: v for k, v in saved.items() if k != "report_digest"}) == pin,
        "wrong report pin",
    )
    if q["profile"] == "semantic-v1":
        if prior is None:
            raise ValueError("missing execution receipt")
        validate_execution(q, inv, saved, prior, receipt_pin)
    rows = {(r["rule_id"], r["scope"]): r for r in saved["coverage"]}
    checks = {}
    for pair in inv.obligations:
        raw = check(q, inv, *pair, Route())
        if raw["result"] == "provider_unavailable" and q["profile"] == "semantic-v1":
            row = rows[pair]
            outcome = "clean" if row["status"] == "assessed" else row["reason"]
            require(
                outcome
                in {
                    "clean",
                    "observation",
                    "failed_batch",
                    "provider_unavailable",
                    "semantic_unknown",
                    "provider_budget",
                },
                "invalid model outcome",
            )
            raw = dict(result=outcome, evidence=row["evidence"])
        checks[pair] = raw
    result = assemble(q, inv, checks)
    require(result["report_digest"] == pin, "replay differs")
    return result


def evaluate(q: Record, inv: Inventory, route: Route) -> Record:
    return assemble(
        q, inv, {key: check(q, inv, *key, route) for key in inv.obligations}
    )
