"""Closed v1 interchange. Approval and current-subject pins come from the caller."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from ..context import repository_path_matches
from ..schemas import validate_public_document
from ..validation import read_bounded_utf8, validate_repository_path

Record = dict[str, Any]
VERSION = "1.0.0"
# R6 cites the actual invocation, retry loop and consumed count definition.
RETRY_EVIDENCE_LINES_PER_LAYER = 3


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()


def digest(value: object) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def require(valid: object, message: str) -> None:
    if not valid:
        raise ValueError(message)


def parse(text: str) -> Record:
    def unique(items):
        obj = dict(items)
        require(len(obj) == len(items), "duplicate field")
        return obj

    def invalid_number(_: str):
        raise ValueError("integer required")

    value = json.loads(
        text,
        object_pairs_hook=unique,
        parse_float=invalid_number,
        parse_constant=invalid_number,
    )
    require(isinstance(value, dict), "object required")
    return value


def read(path: Path) -> Record:
    return parse(
        read_bounded_utf8(path, maximum=32 * 1024 * 1024, label="audit document")
    )


def index(rows: list[Record], key: str) -> dict[str, Record]:
    result = {r[key]: r for r in rows}
    require(len(result) == len(rows), "duplicate identity")
    return result


def instant(value: str) -> None:
    datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


def matches(path: str, patterns: list[str]) -> bool:
    return any(repository_path_matches(path, p) for p in patterns)


def validate_request(q: Record, approval: str | None) -> None:
    validate_public_document(q, "architecture-request-v1")
    for pin in q["snapshot"]:
        require(
            all(re.fullmatch("[a-f0-9]{40}", pin[key]) for key in ("commit", "tree")),
            "invalid Git identifier",
        )
    instant(q["evaluated_at"])
    require(
        all("\n" not in v for p in q["snapshot"] for v in p.values()), "invalid pin"
    )
    pins = index(q["snapshot"], "repo_id")
    require(sorted(pins) == list(pins) and q["repo_id"] in pins, "invalid snapshot")
    b = q["baseline"]
    require(
        approval == q["baseline_digest"] == (digest(b) if b is not None else None),
        "independent approval pin required",
    )
    if b is None:
        return
    require(
        b["project_id"] == q["project_id"] and b["approved_by"].strip(),
        "invalid approval",
    )
    repos = index(b["repositories"], "repo_id")
    require(
        pins.keys() <= repos.keys()
        and all(
            re.fullmatch(r"[^\s\x00-\x1f\x7f]+", r["default_ref"])
            for r in repos.values()
        ),
        "unknown repository",
    )
    rules = index(b["rules"], "rule_id")
    require("_inventory" not in rules, "reserved rule ID")
    seen = set()
    for module in b["modules"]:
        key = (module["repo_id"], module["module_id"])
        require(
            key not in seen and key[0] in repos and key[1] != "_unmapped",
            "invalid module",
        )
        seen.add(key)
        for path in module["paths"]:
            validate_repository_path(path, pattern=True)
    docs: dict[tuple, str] = {}
    for rule in rules.values():
        doc = rule["document"]
        require(
            rule["repo_id"] in repos
            and doc["repo_id"] in repos
            and rule["expected"].strip(),
            "invalid rule",
        )
        validate_repository_path(doc["path"])
        source = (doc["repo_id"], doc["path"])
        require(
            docs.setdefault(source, digest(doc)) == digest(doc),
            "conflicting policy revisions",
        )
        for path in rule["scope"]:
            validate_repository_path(path, pattern=True)
        kind, target, peer = rule["kind"], rule["target"], rule["peer"]
        if kind == "contract":
            require(
                peer in repos and peer != rule["repo_id"], "invalid contract endpoint"
            )
            validate_repository_path(target)
        elif kind == "retry_amplification":
            policy = rule["retry_policy"]
            require(policy["id"] == rule["rule_id"], "policy id mismatch")
            require(
                policy["operation"].strip() and policy["dependency"].strip(),
                "empty operation or dependency",
            )
            require(
                policy["max_total_attempts"] >= 1 and policy["max_retry_layers"] >= 0,
                "invalid retry limits",
            )
            layers = [entry["layer"] for entry in policy["path"]]
            require(len(set(layers)) == len(layers), "duplicate layer")
            require(policy["retry_owner"] in layers, "unknown retry owner")
            for entry in policy["path"]:
                require(entry["repo_id"] in repos, "unknown layer repository")
                validate_repository_path(entry["module"])
            require(target == policy["dependency"], "target dependency mismatch")
            require(not peer or peer in repos, "invalid peer")
        else:
            require(not peer, "unexpected peer")
            if kind in ("no_cycles", "semantic"):
                require(not target, "unexpected target")
            else:
                validate_repository_path(target)
                name_pattern = (
                    r"(?:@[\w.-]+/)?[\w.-]+"
                    if kind == "forbidden_dependency"
                    else r"[^\W\d]\w*(?:\.[^\W\d]\w*)*"
                )
                require(re.fullmatch(name_pattern, target), "invalid package")

    index(b["exceptions"], "exception_id")
    waived = set()
    for e in b["exceptions"]:
        instant(e["expires_at"])
        validate_repository_path(e["path"])
        require(e["rule_id"] in rules, "unknown rule")
        rule = rules[e["rule_id"]]
        key = (e["rule_id"], e["path"])
        require(
            rule
            and rule["repo_id"] == e["repo_id"]
            and matches(e["path"], rule["scope"])
            and key not in waived
            and e["owner"].strip()
            and e["rationale"].strip(),
            "invalid exception",
        )
        waived.add(key)


def finding(q: Record, rule: Record, row: Record, observation: bool = False) -> Record:
    path = row["scope"]
    evidence = row["evidence"]
    key = [
        q["project_id"],
        q["repo_id"],
        rule["rule_id"],
        path,
        [[a["repo_id"], a["path"], a["line"]] for a in evidence],
    ]
    waiver = next(
        (
            e["exception_id"]
            for e in q["baseline"]["exceptions"]
            if e["rule_id"] == rule["rule_id"]
            and e["path"] == path
            and q["evaluated_at"] < e["expires_at"]
        ),
        None,
    )
    return dict(
        finding_id=digest(key),
        rule_id=rule["rule_id"],
        repo_id=q["repo_id"],
        scope=path,
        expected=rule["expected"],
        evidence=evidence,
        disposition="observation"
        if observation
        else "approved_exception"
        if waiver
        else "confirmed_drift",
        exception_id=None if observation else waiver,
    )


def retry_finding(
    q: Record,
    rule: Record,
    path: str,
    assessment: Record,
    obligation: str,
    evidence: list[Record],
) -> Record:
    policy = rule["retry_policy"]
    waiver = next(
        (
            e["exception_id"]
            for e in q["baseline"]["exceptions"]
            if e["rule_id"] == rule["rule_id"]
            and e["path"] == path
            and q["evaluated_at"] < e["expires_at"]
        ),
        None,
    )
    fid = digest(
        [
            rule["rule_id"],
            policy["operation"],
            policy["dependency"],
            obligation,
        ]
    )
    return dict(
        finding_id=fid,
        rule_id=rule["rule_id"],
        repo_id=q["repo_id"],
        scope=path,
        disposition="approved_exception" if waiver else "confirmed_drift",
        exception_id=waiver,
        expected=rule["expected"],
        evidence=evidence,
        operation=policy["operation"],
        dependency=policy["dependency"],
        obligation=obligation,
        unit="attempts_per_request",
        proven_bound=assessment["proven_bound"],
        limit=assessment["limit"],
        ordered_factors=assessment["ordered_factors"],
        obligations=assessment["obligations"],
        bound_status=assessment["bound_status"],
        unknown_reasons=assessment["unknown_reasons"],
        basis=assessment["basis"],
        comparison=assessment["comparison"],
    )


def report(
    q: Record,
    inventory_digest: str,
    rows: list[Record],
    findings: list[Record],
    retry_assessments: list[Record] | None = None,
) -> Record:
    baseline = q["baseline"]
    partial = any(r["status"] != "assessed" for r in rows)
    drift = any(f["disposition"] == "confirmed_drift" for f in findings)
    value = {k: v for k, v in q.items() if k != "baseline"}
    value.update(
        schema="architecture-report/v1",
        request_digest=digest(q),
        analyzer_version=VERSION,
        baseline_revision=baseline and baseline["revision"],
        inventory_digest=inventory_digest,
        execution="partial" if partial else "completed",
        conclusion="inventory_only"
        if not baseline
        else "incomplete"
        if partial
        else "drift"
        if drift
        else "aligned",
        coverage=rows,
        findings=findings,
    )
    if retry_assessments is not None:
        value["retry_assessments"] = retry_assessments
    value["report_digest"] = digest(value)
    validate_public_document(value, "architecture-report-v1")
    return value
