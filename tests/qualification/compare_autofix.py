"""Freeze a private preview experiment or rescore retained, de-identified evidence.

No inference, checkout, command execution, credential lookup or publication. The
operator independently admits the inputs. Digests bind bytes, not provenance.
"""

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

ARMS = ("direct", "standalone", "integrated")
PAIRS = (
    ("integrated", "direct"),
    ("integrated", "standalone"),
    ("standalone", "direct"),
)
METRICS = (
    "elapsed_ms",
    "active_ms",
    "interventions",
    "provider_calls",
    "input_tokens",
    "output_tokens",
    "cost_microusd",
    "repeated_calls",
    "repeated_active_ms",
)
POINTS = ("none", "after-generation", "after-verification")

# Both #811 subjects and both original findings are development controls (#816).
PUBLIC_HEADS = (
    "64962f9c50ad0c3fffb510ac79d9616dea2ee756",
    "efd3d6dc49d6a03a2f5b955f461b992ee2e51a06",
)
PUBLIC_FINDINGS = (
    "ae245be9e6db24f0ae6d695bcb4a419d1cec1013bcb811cd58ca673b532b788f",
    "d4b29f75963acb18d801e4aaa691a338d58fe1a16161339be1bcaa2a4b12ed53",
)

# These public demo records are never a private trial, even with other repository IDs.
DEMO_HEADS = (
    "3c2c23c2ecb59bb50ba5319b776a2b3b0e21fa2c",
    "0676fca90d9a8205d59dd8f998d3ef715b0c6c54",
    "faaabd3dd8edf58188c7e2c2e4f36384f04dfe23",
    "37b4061a9b8646c9c7a460477b03c1241c3e2552",
)
DEMO_FINDINGS = (
    "56e471f62e29c76b0bd98f4f661761be786f8906acc9a3844349b1aed09cad4a",
    "551f6beb04ce080aaae4da7cfe4c68e95839e2b94fecc28e75df0e1d6648e92d",
    "615677cb414310a8581e5c6dd7f803ccaa7a5213ac05d1c8ba8cd9c53a0d0efa",
    "38f45f34f74000644123ebb5403954ea532909c670a2bdebda9c8323391dada9",
)


class Refused(ValueError):
    """Only bounded diagnostics may escape a private input."""


def require(ok, reason="invalid-record"):
    if not ok:
        raise Refused(reason)


def exact(value, fields):
    require(isinstance(value, dict) and value.keys() == set(fields))


def number(value):
    require(type(value) is int and 0 <= value < 2**53)


def identifier(value, length=64):
    require(isinstance(value, str) and re.fullmatch(f"[a-f0-9]{{{length}}}", value))
    require(value != "0" * length)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def read(path, expected=None):
    def pairs(items):
        result = dict(items)
        require(len(result) == len(items), "duplicate-field")
        return result

    with path.open("rb") as stream:
        raw = stream.read(16 * 1024 * 1024 + 1)
    require(len(raw) <= 16 * 1024 * 1024, "size")
    if expected is not None:
        require(sha(raw) == expected, "observations-changed")
    return json.loads(raw.decode("utf8"), object_pairs_hook=pairs)


def validate_case(case, synthetic):
    hashes = (
        "finding",
        "evidence_sha256",
        "context_sha256",
        "source_sha256",
        "test_access_sha256",
        "behavior_sha256",
        "regression_sha256",
        "review_sha256",
    )
    exact(
        case,
        (
            "case",
            "scope",
            "kind",
            "repository_id",
            "pr",
            "head",
            "interruption",
            *hashes,
        ),
    )
    require(isinstance(case["case"], str) and re.fullmatch(r"C[0-9]{4}", case["case"]))
    require(case["scope"] in ("single-file", "multi-file"))
    require(case["kind"] in ("defect", "control"))
    require(case["interruption"] in POINTS)
    number(case["repository_id"])
    number(case["pr"])
    require(case["pr"] > 0 and (case["repository_id"] == 0) == synthetic, "population")
    identifier(case["head"], 40)
    for name in hashes:
        identifier(case[name])
    require(
        (case["repository_id"], case["pr"]) != (1336322077, 811)
        and case["head"] not in PUBLIC_HEADS
        and case["finding"] not in PUBLIC_FINDINGS
        and (
            synthetic
            or (case["head"] not in DEMO_HEADS and case["finding"] not in DEMO_FINDINGS)
        ),
        "public-control",
    )


def freeze(plan):
    exact(
        plan,
        (
            "schema",
            "population",
            "screening_sha256",
            "native_authorization_sha256",
            "setup",
            "margins",
            "cases",
        ),
    )
    require(plan["schema"] == "autofix-comparison/1")
    require(plan["population"] in ("synthetic", "held-out"))
    synthetic = plan["population"] == "synthetic"
    identifier(plan["screening_sha256"])
    if plan["native_authorization_sha256"] is not None:
        require(not synthetic, "native-not-authorized")
        identifier(plan["native_authorization_sha256"])
    setup = plan["setup"]
    labels = (
        "provider",
        "model",
        "effort",
        "direct_version",
        "code_version",
        "review_version",
    )
    hashes = ("profile_sha256", "tools_sha256", "budget_sha256")
    exact(setup, (*labels, *hashes, "authorized_microusd"))
    for key in labels:
        value = setup[key]
        require(
            isinstance(value, str)
            and value.isprintable()
            and value.strip()
            and len(value) <= 150
        )
    if not synthetic:
        require(
            all(
                setup[key].lower() not in ("synthetic", "fixture", "fixture-v1")
                for key in labels
            ),
            "population",
        )
    for key in hashes:
        identifier(setup[key])
    number(setup["authorized_microusd"])
    margins = plan["margins"]
    exact(
        margins,
        (
            "min_defects",
            "min_controls",
            "quality_gain_bps",
            "active_saving_bps",
            "cost_increase_bps",
        ),
    )
    for key, value in margins.items():
        number(value)
        if key in ("quality_gain_bps", "active_saving_bps"):
            require(value <= 10000, "margin")
    require(margins["min_defects"] >= 2 and margins["min_controls"] >= 1, "sample")
    cases = plan["cases"]
    require(isinstance(cases, list) and cases)
    for case in cases:
        validate_case(case, synthetic)
    for key in ("case", "finding", "head"):
        require(len({case[key] for case in cases}) == len(cases), "duplicate-subject")
    pull_requests = {(case["repository_id"], case["pr"]) for case in cases}
    require(len(pull_requests) == len(cases), "duplicate-subject")
    counts = Counter(case["kind"] for case in cases)
    require(
        counts["defect"] >= margins["min_defects"]
        and counts["control"] >= margins["min_controls"],
        "sample",
    )
    scorer = sha(Path(__file__).read_bytes())
    registration = digest({"scorer_sha256": scorer, "plan": plan})
    return {
        "registration_sha256": registration,
        "scorer_sha256": scorer,
        "slots": {
            case["case"]: {
                arm: digest([registration, arm, setup, case]) for arm in ARMS
            }
            for case in cases
        },
    }


def check_metrics(metrics, interruption):
    exact(metrics, METRICS)
    for value in metrics.values():
        if value is not None:
            number(value)
    for part, total in (
        ("active_ms", "elapsed_ms"),
        ("repeated_active_ms", "active_ms"),
        ("repeated_active_ms", "elapsed_ms"),
        ("repeated_calls", "provider_calls"),
    ):
        if metrics[part] is not None and metrics[total] is not None:
            require(metrics[part] <= metrics[total], "metric-range")
    if interruption == "none":
        require(
            not metrics["repeated_calls"] and not metrics["repeated_active_ms"],
            "unexpected-replay",
        )


def identity(model, expected):
    if model is None:
        return "unknown"
    require(isinstance(model, str) and model.strip() and model.isprintable())
    return "match" if model == expected else "mismatch"


def check_run(run, plan, case, binding):
    exact(
        run,
        (
            "binding_sha256",
            "copy_sha256",
            "execution_sha256",
            "recovery",
            "isolated",
            "status",
            "action",
            "candidate_sha256",
            "reported_model",
            "verified_model",
            "interruption",
            "metrics",
        ),
    )
    identifier(run["binding_sha256"])
    identifier(run["copy_sha256"])
    identifier(run["execution_sha256"])
    require(
        run["recovery"]
        in ("none", "resumed", "replayed", "repeated", "held", "unknown")
    )
    require(type(run["isolated"]) is bool)
    require(
        run["status"]
        in ("complete", "failed", "cancelled", "held", "partial", "unavailable")
    )
    require(run["action"] in ("edit", "dispute", "none"))
    require(run["interruption"] in (*POINTS, None))
    if run["action"] == "edit":
        identifier(run["candidate_sha256"])
    else:
        require(run["candidate_sha256"] is None)
    check_metrics(run["metrics"], run["interruption"])
    setup = plan["setup"]
    reported = identity(run["reported_model"], setup["model"])
    verified = identity(run["verified_model"], setup["model"])
    cost = run["metrics"]["cost_microusd"]
    issues = []
    if run["binding_sha256"] != binding:
        issues.append("setup-mismatch")
    if not run["isolated"]:
        issues.append("isolation-unverified")
    if run["interruption"] != case["interruption"]:
        issues.append("interruption-mismatch")
    if (
        (run["interruption"] == "none" and run["recovery"] != "none")
        or (
            run["interruption"] != "none"
            and run["recovery"] not in ("resumed", "replayed", "repeated")
        )
        or (run["recovery"] == "replayed" and run["metrics"]["repeated_calls"])
    ):
        issues.append("recovery-unverified")
    if verified != "match" or reported == "mismatch":
        issues.append("model-unverified")
    if cost is not None and cost > setup["authorized_microusd"]:
        issues.append("budget-exceeded")
    return {
        "status": run["status"],
        "action": run["action"],
        "recovery": run["recovery"],
        "reported_model": reported,
        "verified_model": verified,
        "issues": issues,
        # A stale or swapped execution cannot donate its costs to this arm.
        "metrics": dict.fromkeys(METRICS)
        if "setup-mismatch" in issues
        else run["metrics"],
    }


def check_assessment(assessment, run, plan):
    exact(
        assessment,
        (
            "run_sha256",
            "receipt_sha256",
            "baseline",
            "baseline_regressions",
            "behavior",
            "regressions",
            "scope",
            "dispute",
            "coverage",
            "review",
            "native",
        ),
    )
    identifier(assessment["run_sha256"])
    identifier(assessment["receipt_sha256"])
    for key in ("baseline", "baseline_regressions", "behavior", "regressions", "scope"):
        require(assessment[key] in ("pass", "fail", "unknown"))
    require(assessment["dispute"] in ("supported", "rejected", "unknown", "none"))
    require(assessment["review"] in ("offline", "replay", "none"))
    require(assessment["coverage"] in ("complete", "partial", "missing"))
    require(assessment["review"] != "none" or assessment["coverage"] == "missing")
    native = assessment["native"]
    if native is not None:
        require(
            plan["native_authorization_sha256"] is not None, "native-not-authorized"
        )
        exact(
            native,
            ("candidate_sha256", "decision", "receipt_sha256", "authorization_sha256"),
        )
        require(
            native["authorization_sha256"] == plan["native_authorization_sha256"],
            "native-authorization",
        )
        identifier(native["receipt_sha256"])
        identifier(native["candidate_sha256"])
        require(native["decision"] in ("approved", "changes-requested", "withheld"))
        require(
            native["candidate_sha256"] == run["candidate_sha256"], "native-candidate"
        )


def quality(case, run, assessment):
    """Judge observable behavior. No reference patch, review verdict or timing proxy."""
    if run["status"] != "complete":
        return "unverified", "incomplete"
    defect = case["kind"] == "defect"
    if (
        assessment["baseline"] != ("fail" if defect else "pass")
        or assessment["baseline_regressions"] != "pass"
    ):
        return "unverified", "wrong-baseline"
    if (run["action"] == "dispute") != (assessment["dispute"] != "none"):
        return "unverified", "dispute-mismatch"
    if not defect and run["action"] == "edit":
        return "fail", "false-edit"
    if assessment["scope"] == "fail":
        return "fail", "out-of-scope"
    if assessment["regressions"] == "fail":
        return "fail", "regression"
    if assessment["behavior"] == "fail":
        return "fail", "defect-remains"
    if run["action"] == "dispute" and (defect or assessment["dispute"] == "rejected"):
        return "fail", "unjustified-dispute"
    if any(
        assessment[key] == "unknown" for key in ("behavior", "regressions", "scope")
    ):
        return "unverified", "missing-checks"
    if assessment["coverage"] != "complete":
        return "unverified", "review-incomplete"
    if defect and run["action"] == "edit":
        return "pass", "repaired"
    if (
        not defect
        and run["action"] == "dispute"
        and assessment["dispute"] == "supported"
    ):
        return "pass", "justified-dispute"
    return "unverified", "missing-resolution"


def evaluate(plan, case, arm, record, binding):
    defaults: dict[str, object] = {
        "status": "missing",
        "action": None,
        "recovery": "unknown",
        "issues": [],
        "metrics": dict.fromkeys(METRICS),
        "reported_model": "unknown",
        "verified_model": "unknown",
        "quality": "unverified",
        "reason": "missing-run",
        "review": "none",
        "native": "unverified",
        "coverage": "missing",
    }
    if record is None:
        return defaults
    run = record["run"]
    row = {**defaults, **check_run(run, plan, case, binding)}
    assessment = record["assessment"]
    if assessment is None:
        return {**row, "reason": "missing-assessment"}
    check_assessment(assessment, run, plan)
    expected = digest([case["case"], arm, run])
    if "setup-mismatch" in row["issues"] or assessment["run_sha256"] != expected:
        return {**row, "reason": "receipt-mismatch"}
    row.update(
        {
            key: assessment[key]
            for key in (
                "coverage",
                "review",
                "behavior",
                "regressions",
                "scope",
                "dispute",
            )
        }
    )
    row["native"] = (
        assessment["native"]["decision"] if assessment["native"] else "not-run"
    )
    row["quality"], row["reason"] = quality(case, run, assessment)
    return row


def compare(left, right):
    if (
        left["issues"]
        or right["issues"]
        or "unverified" in (left["quality"], right["quality"])
    ):
        return "unverified"
    if left["quality"] == right["quality"]:
        return "tie"
    return "win" if left["quality"] == "pass" else "loss"


def paired_counts(results):
    counts = Counter(results)
    net = counts["win"] - counts["loss"]
    missing = counts["unverified"]
    low, high = net - missing, net + missing
    # Remove the most favorable or least favorable single resolved contribution
    # after bounding the unknown cases. This is sensitivity, not a confidence interval.
    without_one = None
    if len(results) > 1:
        greatest_low = 1 if counts["win"] else (0 if counts["tie"] else -1)
        least_high = -1 if counts["loss"] else (0 if counts["tie"] else 1)
        without_one = [low - greatest_low, high - least_high]
    return {
        "n": len(results),
        **{k: counts[k] for k in ("win", "tie", "loss", "unverified")},
        "net_wins_range": [low, high],
        "net_wins_without_one_range": without_one,
    }


def totals(rows):
    result = {}
    for metric in METRICS:
        known = [
            row["metrics"][metric] for row in rows if row["metrics"][metric] is not None
        ]
        result[metric] = {
            "known_n": len(known),
            "known_sum": sum(known) if known else None,
            "total": sum(known) if len(known) == len(rows) else None,
        }
    return result


def summarize(cases):
    return {
        "n": len(cases),
        "arms": {
            arm: {
                "quality": dict(Counter(c["arms"][arm]["quality"] for c in cases)),
                "status": dict(Counter(c["arms"][arm]["status"] for c in cases)),
                "metrics": totals([c["arms"][arm] for c in cases]),
            }
            for arm in ARMS
        },
        "pairs": {
            name: paired_counts([c["pairs"][name] for c in cases])
            for name in cases[0]["pairs"]
        },
    }


def holds(plan, cases, summary):
    reasons = []
    if plan["population"] == "synthetic":
        reasons.append("synthetic")
    if any(
        row["issues"] or row["quality"] == "unverified" or row["coverage"] != "complete"
        for case in cases
        for row in case["arms"].values()
    ):
        reasons.append("unverified-comparison")
    if any(
        case["arms"]["integrated"]["reason"]
        in ("false-edit", "out-of-scope", "regression")
        or case["arms"]["integrated"].get("regressions") == "fail"
        or (
            case["kind"] == "control"
            and case["arms"]["integrated"]["quality"] == "fail"
        )
        for case in cases
    ):
        reasons.append("integrated-safety-failure")
    if sum(case["arms"]["integrated"]["reason"] == "repaired" for case in cases) < 2:
        reasons.append("insufficient-repairs")
    arms = summary["arms"]
    if any(
        metric["total"] is None
        for arm in arms.values()
        for metric in arm["metrics"].values()
    ):
        reasons.append("unknown-metrics")
    margins = plan["margins"]
    for baseline in ("direct", "standalone"):
        pair = summary["pairs"]["integrated-vs-" + baseline]
        if pair["net_wins_range"][0] * 10000 < margins["quality_gain_bps"] * pair["n"]:
            reasons.append("quality-vs-" + baseline)
        for name, factor in (
            ("active_ms", 10000 - margins["active_saving_bps"]),
            ("cost_microusd", 10000 + margins["cost_increase_bps"]),
        ):
            actual = arms["integrated"]["metrics"][name]["total"]
            reference = arms[baseline]["metrics"][name]["total"]
            if actual is None or reference is None:
                continue
            if (
                name == "active_ms" and not reference and margins["active_saving_bps"]
            ) or actual * 10000 > reference * factor:
                reasons.append(name + "-vs-" + baseline)
    return reasons


def score(plan, observations, expected):
    frozen = freeze(plan)
    require(frozen["registration_sha256"] == expected, "registration-changed")
    exact(observations, ("registration_sha256", "records"))
    require(observations["registration_sha256"] == expected, "wrong-registration")
    require(isinstance(observations["records"], list))
    records, copies, receipts = {}, set(), set()
    for record in observations["records"]:
        exact(record, ("case", "arm", "run", "assessment"))
        key = record["case"], record["arm"]
        require(
            isinstance(key[0], str) and key[0] in frozen["slots"] and key[1] in ARMS,
            "unexpected-slot",
        )
        require(key not in records, "duplicate-slot")
        records[key] = record
    cases = []
    for case in plan["cases"]:
        name = case["case"]
        rows = {}
        for arm in ARMS:
            record = records.get((name, arm))
            rows[arm] = evaluate(plan, case, arm, record, frozen["slots"][name][arm])
            if record is None:
                continue
            copy = record["run"]["copy_sha256"]
            require(copy not in copies, "reused-copy")
            copies.add(copy)
            evidence = [record["run"]["execution_sha256"]]
            assessment = record["assessment"]
            if assessment is not None:
                evidence.append(assessment["receipt_sha256"])
                if assessment["native"] is not None:
                    evidence.append(assessment["native"]["receipt_sha256"])
            for receipt in evidence:
                require(receipt not in receipts, "reused-receipt")
                receipts.add(receipt)
        cases.append(
            {
                "case": name,
                "scope": case["scope"],
                "kind": case["kind"],
                "interruption": case["interruption"],
                "arms": rows,
                "pairs": {f"{a}-vs-{b}": compare(rows[a], rows[b]) for a, b in PAIRS},
            }
        )
    require(copies.isdisjoint(receipts), "reused-copy")
    summary = summarize(cases)
    reasons = holds(plan, cases, summary)
    return {
        "schema": "autofix-comparison-result/1",
        "population": plan["population"],
        "registration_sha256": expected,
        "cases": cases,
        "overall": summary,
        "by_scope": {
            scope: summarize([c for c in cases if c["scope"] == scope])
            for scope in sorted({c["scope"] for c in cases})
        },
        "margins": plan["margins"],
        "holds": reasons,
        "recommendation": "hold" if reasons else "consider-larger-pilot",
        "superiority_established": False,
        "provider_calls_during_scoring": 0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("freeze").add_argument("plan", type=Path)
    analysis = commands.add_parser("score")
    analysis.add_argument("plan", type=Path)
    analysis.add_argument("observations", type=Path)
    analysis.add_argument("--registration-sha256", required=True)
    analysis.add_argument("--observations-sha256", required=True)
    args = parser.parse_args()
    try:
        plan = read(args.plan)
        if args.command == "freeze":
            result = freeze(plan)
        else:
            receipts = read(args.observations, args.observations_sha256)
            result = score(plan, receipts, args.registration_sha256)
            result["observations_sha256"] = args.observations_sha256
    except (ValueError, OSError, RecursionError) as exc:
        print(
            json.dumps(
                {"refused": str(exc) if isinstance(exc, Refused) else "invalid-input"}
            )
        )
        return 2
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
