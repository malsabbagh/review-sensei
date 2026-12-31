"""Static R6 proof and reporting for one pinned retry invocation path."""

from __future__ import annotations

from .contract import RETRY_EVIDENCE_LINES_PER_LAYER, Record, digest, require
from .inventory import Key
from .retry_invocation import Unproven, applies, prove

MAX_BOUND = 1_000_000_000
OBLIGATIONS = ("budget", "retry_layers", "owner", "backoff", "jitter")
_UNIVERSAL_PREDICATES = frozenset({"all", "any", "*"})


def _predicates_overlap(a: str | None, b: str | None) -> bool:
    """Return True if two failure predicates may trigger on the same error.

    ``None`` (unspecified predicate on a retrying layer) conservatively overlaps
    every retryable predicate so worst-case bounds are never under-counted.
    ``"non_retryable"`` never overlaps.
    """
    if a == "non_retryable" or b == "non_retryable":
        return False
    if a is None or b is None:
        return True
    al, bl = a.lower(), b.lower()
    if al in _UNIVERSAL_PREDICATES or bl in _UNIVERSAL_PREDICATES:
        return True
    if al == bl:
        return True
    # Check token intersection for comma-separated predicates (e.g. "500,502" vs "502,503").
    ta = {t.strip() for t in al.split(",") if t.strip()}
    tb = {t.strip() for t in bl.split(",") if t.strip()}
    return bool(ta & tb)


def assess_retry_amplification(
    q: Record,
    rule: Record,
    layer_sources: dict[Key, tuple[str | None, str, bool]],
    module_candidates: dict[str, set[Key]],
) -> tuple[Record, list[Record]]:
    """Report a bound only when every declared hop is bound to actual source."""
    policy = rule["retry_policy"]
    bindings = policy["path"]
    owner = policy["retry_owner"]
    require_backoff, require_jitter = (
        policy["require_backoff"],
        policy["require_jitter"],
    )
    traces, reasons = prove(bindings, layer_sources, module_candidates)
    facts = [trace for trace in traces if trace is not None]
    factors: list[Record] = []
    evidence: list[Record] = []
    for binding, trace in zip(bindings, traces):
        layer, repo, path = binding["layer"], binding["repo_id"], binding["module"]
        factors.append(
            dict(
                layer=layer,
                repo=repo,
                file=path,
                line=(trace.line or trace.call_line) if trace else None,
                raw_value=trace.raw if trace else None,
                raw_unit=trace.unit if trace else "unknown",
                normalized_attempts=trace.attempts if trace else None,
                is_owner=layer == owner,
                backoff=trace.backoff if trace else "unknown",
                jitter=trace.jitter if trace else "unknown",
                retryable_predicate=trace.catches
                if trace and not trace.swallow
                else None,
                budget_scope=("local" if trace.attempts > 1 else "none")
                if trace
                else "unknown",
            )
        )
        if trace is not None:
            # Maintain the shared evidence budget when changing these proof anchors.
            anchors = (trace.call_line, trace.line, trace.config_line)
            require(
                len(anchors) == RETRY_EVIDENCE_LINES_PER_LAYER,
                "invalid retry witness shape",
            )
            for line in dict.fromkeys(anchors):
                if line is not None:
                    evidence.append(dict(repo=repo, file=path, line=line))

    bound: int | None = None
    active: list[Record] = []
    if not reasons and facts:
        # Work from the modeled terminal failure back to the entry. Only
        # actually matching handlers retry; swallowing that failure prevents
        # retry by upstream callers. A matching loop exhausts and raises its
        # exact named type, which can widen a caught built-in subclass.
        error = facts[-1].leaf_error
        bound = 1
        for factor, fact in reversed(list(zip(factors, facts))):
            try:
                matches = applies(fact.catches, error)
            except Unproven as exc:
                reasons.append(f"{exc}:{factor['layer']}")
                bound = None
                break
            # Nonmatching exceptions pass through this layer once. They are
            # neither a local multiplier nor a reason to reject a proven path.
            if not matches:
                continue
            if fact.swallow:
                error = None
            else:
                error = fact.catches
                if fact.attempts > 1:
                    active.append(factor)
                    if bound > MAX_BOUND // fact.attempts:
                        reasons.append("bound_overflow")
                        bound = None
                        break
                    bound *= fact.attempts

    def delay_obligation(field: str, required: bool) -> str:
        if not required:
            return "not_applicable"
        if bound is None:
            return "unknown"
        if not active:
            return "not_applicable"
        unknown = [factor for factor in active if factor[field] == "unknown"]
        reasons.extend(
            f"missing_{field}_evidence:{factor['layer']}" for factor in unknown
        )
        if any(factor[field] == "disabled" for factor in active):
            return "fail"
        return "unknown" if unknown else "pass"

    if bound is None:
        budget = layers = ownership = "unknown"
    else:
        budget = "pass" if bound <= policy["max_total_attempts"] else "fail"
        layers = "pass" if len(active) <= policy["max_retry_layers"] else "fail"
        ownership = "pass" if all(factor["is_owner"] for factor in active) else "fail"
    obligations = dict(
        budget=budget,
        retry_layers=layers,
        owner=ownership,
        backoff=delay_obligation("backoff", require_backoff),
        jitter=delay_obligation("jitter", require_jitter),
    )
    assessment: Record = dict(
        rule_id=rule["rule_id"],
        repo_id=q["repo_id"],
        operation=policy["operation"],
        dependency=policy["dependency"],
        unit="attempts_per_request",
        proven_bound=bound,
        limit=policy["max_total_attempts"],
        max_retry_layers=policy["max_retry_layers"],
        active_retry_layers=len(active) if bound is not None else None,
        retry_owner=owner,
        ordered_factors=factors,
        obligations=obligations,
        bound_status="proven" if bound is not None else "unknown",
        unknown_reasons=reasons,
        basis="static_worst_case_bound",
        comparison=None,
    )
    return assessment, evidence


def retry_bound_summary(assessment: Record) -> Record:
    """Project the native proof outcome without source or policy identities."""
    return {
        key: assessment[key]
        for key in ("proven_bound", "limit", "bound_status", "obligations")
    }


def retry_finding_id(
    rule_id: str, operation: str, dependency: str, obligation: str
) -> str:
    """Stable finding identity derived ONLY from (rule_id, operation, dependency, obligation)."""
    return digest([rule_id, operation, dependency, obligation])


def integer_delta_percent(previous: int, current: int) -> int | None:
    """Exact integer round-half-away-from-zero percentage change (no floats)."""
    if previous <= 0:
        return None
    diff = (current - previous) * 100
    if diff >= 0:
        return (diff + previous // 2) // previous
    return -((-diff + previous // 2) // previous)


def compare_retry_assessment(
    current: Record,
    previous: Record | None,
    *,
    previous_policy: Record | None = None,
    current_policy: Record | None = None,
) -> Record | None:
    """Compare current assessment against prior snapshot assessment."""
    if previous is None:
        return None

    prev_b = previous.get("proven_bound")
    curr_b = current.get("proven_bound")

    def unknown_delta(reason: str) -> Record:
        return {
            "status": "unknown_delta",
            "previous_bound": prev_b,
            "current_bound": curr_b,
            "delta_percent": None,
            "introducing_layers": [],
            "reason": reason,
        }

    # Unit & identity compatibility.
    if (
        previous.get("rule_id") != current.get("rule_id")
        or previous.get("operation") != current.get("operation")
        or previous.get("dependency") != current.get("dependency")
    ):
        return unknown_delta("policy_changed")
    if (
        previous.get("unit") != "attempts_per_request"
        or current.get("unit") != "attempts_per_request"
    ):
        return unknown_delta("incompatible_unit")
    if (
        previous.get("limit") != current.get("limit")
        or previous.get("max_retry_layers") != current.get("max_retry_layers")
        or previous.get("retry_owner") != current.get("retry_owner")
    ):
        return unknown_delta("policy_changed")
    if previous_policy is not None and current_policy is not None:
        for key in (
            "max_total_attempts",
            "max_retry_layers",
            "retry_owner",
            "require_backoff",
            "require_jitter",
        ):
            if previous_policy.get(key) != current_policy.get(key):
                return unknown_delta("policy_changed")

    if previous.get("bound_status") != "proven" or prev_b is None:
        return unknown_delta("previous_bound_unknown")

    prev_factors = {
        f["layer"]: f.get("normalized_attempts")
        for f in previous.get("ordered_factors", [])
    }
    introducing = [
        f["layer"]
        for f in current.get("ordered_factors", [])
        if (
            f.get("normalized_attempts") is None
            and (prev_factors.get(f["layer"]) or 1) <= 1
        )
        or (
            f.get("normalized_attempts") is not None
            and f["normalized_attempts"] > (prev_factors.get(f["layer"]) or 1)
        )
    ]

    if current.get("bound_status") != "proven" or curr_b is None:
        return {
            "status": "unknown_delta",
            "previous_bound": prev_b,
            "current_bound": curr_b,
            "delta_percent": None,
            "introducing_layers": introducing,
            "reason": "unknown_bound",
        }

    limit = current["limit"]
    require(type(limit) is int and limit >= 1, "invalid limit")
    delta_pct = integer_delta_percent(prev_b, curr_b)
    prev_violating = prev_b > limit
    curr_violating = curr_b > limit
    has_unknown_obligation = any(
        v == "unknown" for v in current.get("obligations", {}).values()
    )

    if not prev_violating and curr_violating:
        return {
            "status": "introduced",
            "previous_bound": prev_b,
            "current_bound": curr_b,
            "delta_percent": delta_pct,
            "introducing_layers": introducing,
        }
    if prev_violating and curr_violating:
        if curr_b > prev_b:
            return {
                "status": "worsened",
                "previous_bound": prev_b,
                "current_bound": curr_b,
                "delta_percent": delta_pct,
                "introducing_layers": introducing,
            }
        return {
            "status": "unchanged",
            "previous_bound": prev_b,
            "current_bound": curr_b,
            "delta_percent": delta_pct,
            "introducing_layers": introducing,
            "reason": "still_violating",
        }
    if prev_violating and not curr_violating:
        if has_unknown_obligation:
            return {
                "status": "unknown_delta",
                "previous_bound": prev_b,
                "current_bound": curr_b,
                "delta_percent": delta_pct,
                "introducing_layers": introducing,
                "reason": "incomplete_evidence",
            }
        return {
            "status": "resolved",
            "previous_bound": prev_b,
            "current_bound": curr_b,
            "delta_percent": delta_pct,
            "introducing_layers": [],
        }
    return {
        "status": "unchanged",
        "previous_bound": prev_b,
        "current_bound": curr_b,
        "delta_percent": delta_pct,
        "introducing_layers": introducing,
    }
