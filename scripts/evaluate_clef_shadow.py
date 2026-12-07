"""Freeze a paired cohort, prepare a blinded full-diff audit, or score it offline."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

from review_sensei.decision_diagnostics import DecisionReason
from review_sensei.decision_provider import digest, sha256
from review_sensei.errors import ReviewSenseiError
from review_sensei.review_decision_contract import strict_json
from review_sensei.validation import read_bounded_utf8

# Aggregate only. No client, endpoint, raw diff, prompt, free-text label or GitHub write.
VERDICTS = ("approve", "request_changes", "hold")
STATES = ("never_sent", "possibly_accepted", "completed")
REASONS = tuple(x.value for x in DecisionReason)
CLEARANCES = ("disproven_verified", "optional_carveout")
KINDS = ("synthetic", "checker_661", "shadow_capture")
EVIDENCE_SCOPES = ("none", "changed-only", "configured")


def require(ok):
    if not ok:
        raise ValueError("invalid paired evaluation input")


def fields(obj, keys):
    require(isinstance(obj, dict) and set(obj) == set(keys.split()))


def bounded(n, maximum):
    return type(n) is int and 0 <= n <= maximum


def ids(v):
    require(isinstance(v, list) and len(v) <= 4096 and all(map(sha256, v)))
    require(len(v) == len(set(v)))
    return set(v)


def binding(b):
    fields(
        b,
        "pr_sha256 base_sha head_sha runtime_sha diff_sha256 primary_sha256 policy_sha256 "
        "evidence_scope evidence_scope_sha256",
    )
    require(b["evidence_scope"] in EVIDENCE_SCOPES)
    require(
        all(
            sha256(v)
            if k.endswith("_sha256")
            else isinstance(v, str) and re.fullmatch("[0-9a-f]{40}", v)
            for k, v in b.items()
            if k != "evidence_scope"
        )
    )


def freeze(cohort):
    fields(cohort, "version kind sampling_seed agreement_sample cases")
    require(
        type(cohort["version"]) is int
        and cohort["version"] == 1
        and cohort["kind"] in KINDS
        and sha256(cohort["sampling_seed"])
        and bounded(cohort["agreement_sample"], 10_000)
        and cohort["agreement_sample"] > 0
    )
    cases = cohort["cases"]
    require(isinstance(cases, list) and 0 < len(cases) <= 10_000)
    prs = set()
    for case in cases:
        fields(case, "binding eligible clean_control inventory")
        b = case["binding"]
        binding(b)
        require(type(case["eligible"]) is bool and type(case["clean_control"]) is bool)
        require(b["pr_sha256"] not in prs)
        require(not case["clean_control"] or cohort["kind"] != "checker_661")
        prs.add(b["pr_sha256"])
        ids(case["inventory"])
    return digest(cohort)


def validate_arm(row, inventory):
    fields(row, "binding verdict blockers handoffs operator_seconds")
    require(row["verdict"] in VERDICTS)
    blocks = ids(row["blockers"])
    require(blocks <= inventory)
    require(row["verdict"] != "approve" or not blocks)
    require(row["verdict"] != "request_changes" or blocks)
    # A hold may be caused by coverage rather than an identified blocker.
    if row["handoffs"] is not None:
        actions = ids(row["handoffs"])
        require(row["verdict"] != "hold" or actions)
        require(row["verdict"] != "approve" or not actions)
    require(
        row["operator_seconds"] is None or bounded(row["operator_seconds"], 10_000_000)
    )


def prepare(cohort, capture):
    commitment = freeze(cohort)
    fields(capture, "cohort_sha256 pairs")
    require(capture["cohort_sha256"] == commitment)
    cases = {digest(c["binding"]): c for c in cohort["cases"]}
    pairs = capture["pairs"]
    require(isinstance(pairs, dict) and set(pairs) == set(cases))
    groups = {"disagreement": set(), "agreed_approval": set(), "clean_control": set()}
    for k, c in cases.items():
        row = pairs[k]
        fields(row, "off shadow decisions")
        for a in (row["off"], row["shadow"]):
            validate_arm(a, set(c["inventory"]))
            require(a["binding"] == c["binding"])
        decisions = row["decisions"]
        require(isinstance(decisions, dict) and set(decisions) == set(c["inventory"]))
        for candidate, d in decisions.items():
            fields(d, "dispatch settled_at_round unprocessed_reason clearance")
            require(d["dispatch"] in (*STATES, "unknown"))
            require(d["settled_at_round"] is None or bounded(d["settled_at_round"], 3))
            require(
                d["unprocessed_reason"] is None or d["unprocessed_reason"] in REASONS
            )
            require(d["clearance"] is None or d["clearance"] in CLEARANCES)
            require(
                d["clearance"] is None or candidate not in row["shadow"]["blockers"]
            )
            require(
                d["settled_at_round"] is None
                or d["dispatch"] == "completed"
                and d["unprocessed_reason"] is None
            )
        if not c["eligible"]:
            continue
        off, shadow = row["off"], row["shadow"]
        if (
            off["verdict"] != shadow["verdict"]
            or set(off["blockers"]) - set(shadow["blockers"])
            or any(d["clearance"] is not None for d in decisions.values())
        ):
            groups["disagreement"].add(k)
        if off["verdict"] == shadow["verdict"] == "approve":
            groups["agreed_approval"].add(k)
        if c["clean_control"]:
            groups["clean_control"].add(k)
    # The sampling rule, seed and cohort (including independent positives) are frozen
    # before either arm is inspected. Rank by a stable salt, not by run/order/adjudication.
    seed = cohort["sampling_seed"]
    groups["agreed_approval"] = set(
        sorted(groups["agreed_approval"], key=lambda k: digest([seed, k]))[
            : cohort["agreement_sample"]
        ]
    )
    selected = sorted(set.union(*groups.values()))
    # Auditor receives only opaque case ID + full diff locator, not the selected
    # stratum, arms, discovery output, proposed findings, or even model identity.
    manifest = {
        "cohort_sha256": commitment,
        "capture_sha256": digest(capture),
        "full_diffs": {
            k: {
                f: cases[k]["binding"][f]
                for f in ("pr_sha256", "base_sha", "head_sha", "diff_sha256")
            }
            for k in selected
        },
    }
    return manifest, groups


def score(cohort, capture, truth, reconciliation):
    manifest, groups = prepare(cohort, capture)
    fields(truth, "manifest_sha256 audits")
    audits = truth["audits"]
    require(
        truth["manifest_sha256"] == digest(manifest)
        and isinstance(audits, dict)
        and set(audits) <= set(manifest["full_diffs"])
    )
    fields(reconciliation, "truth_sha256 matches")
    matches = reconciliation["matches"]
    require(
        reconciliation["truth_sha256"] == digest(truth)
        and isinstance(matches, dict)
        and set(matches) <= set(audits)
    )
    pairs = capture["pairs"]
    counts = Counter()
    arms = {a: Counter() for a in ("off", "shadow")}
    dispatch = Counter({s: 0 for s in (*STATES, "unknown")})
    rounds = Counter({str(i): 0 for i in range(4)})
    reasons = Counter()
    cleared_false = Counter({how: 0 for how in CLEARANCES})
    verified = set()
    paired_work = Counter()
    for c in cohort["cases"]:
        if not c["eligible"]:
            continue
        k = digest(c["binding"])
        row = pairs[k]
        for n, m in arms.items():
            a = row[n]
            if a["handoffs"] is None:
                m["handoff_unknown_prs"] += 1
            else:
                m["projected_handoffs"] += len(a["handoffs"])
                m["handoff_observed_prs"] += 1
            if a["operator_seconds"] is not None:
                m["measured_operator_seconds"] += a["operator_seconds"]
                m["timed_prs"] += 1
        if all(row[n]["handoffs"] is not None for n in arms):
            paired_work["projected_paired_prs"] += 1
            paired_work["projected_handoffs_off_minus_shadow"] += len(
                row["off"]["handoffs"]
            ) - len(row["shadow"]["handoffs"])
        if all(row[n]["operator_seconds"] is not None for n in arms):
            paired_work["timed_paired_prs"] += 1
            paired_work["measured_seconds_off_minus_shadow"] += (
                row["off"]["operator_seconds"] - row["shadow"]["operator_seconds"]
            )
        for d in row["decisions"].values():
            dispatch[d["dispatch"]] += 1
            if d["settled_at_round"] is not None:
                rounds[str(d["settled_at_round"])] += 1
            if d["unprocessed_reason"] is not None:
                reasons[d["unprocessed_reason"]] += 1
        if k not in audits:
            continue
        audit = audits[k]
        fields(audit, "diff_sha256 status blockers")
        require(audit["diff_sha256"] == c["binding"]["diff_sha256"])
        require(
            audit["status"] in ("full_diff", "unknown")
            and isinstance(audit["blockers"], dict)
        )
        gold = audit["blockers"]
        require(
            len(gold) <= 4096
            and all(sha256(g) and v in ("serious", "other") for g, v in gold.items())
        )
        links = matches.get(k, {})
        require(
            isinstance(links, dict)
            and set(links) <= set(c["inventory"])
            and all(
                v is None or isinstance(v, str) and v in gold for v in links.values()
            )
        )
        if audit["status"] == "unknown":
            require(not gold and not links)
            continue
        verified.add(k)
        counts["independently_clean"] += int(not gold and c["clean_control"])
        counts["clean_controls_found_dirty"] += int(bool(gold) and c["clean_control"])
        serious = {g for g, v in gold.items() if v == "serious"}
        counts["audited_blockers"] += len(gold)
        counts["audited_serious_blockers"] += len(serious)
        known = set(links) == set(c["inventory"])
        unsafe = {}
        caught = {}
        for n, m in arms.items():
            a = row[n]
            blocks = set(a["blockers"])
            mapped = {links[b] for b in blocks if b in links}
            caught[n] = mapped - {None}
            unsafe[n] = a["verdict"] == "approve" and bool(gold)
            m["audited_approvals"] += int(a["verdict"] == "approve")
            m["unsafe_approvals"] += int(unsafe[n])
            m["unsafe_serious_approvals"] += int(unsafe[n] and bool(serious))
            m["false_blocker_findings"] += sum(
                b in links and links[b] is None for b in blocks
            )
            m["blocking_findings_unmapped"] += len(blocks - links.keys())
            if blocks <= links.keys():
                m["missed_blockers"] += len(gold.keys() - caught[n])
                m["missed_serious_blockers"] += len(serious - caught[n])
            else:
                m["unmapped_miss_counts_prs"] += 1
            if a["verdict"] == "request_changes" and not blocks <= links.keys():
                m["verdict_accuracy_unknown_prs"] += 1
            elif (
                a["verdict"] == "approve"
                and not gold
                or a["verdict"] == "request_changes"
                and gold
                and mapped == gold.keys()
            ):
                m["correct_unattended"] += 1
        counts["clef_introduced_unsafe_approval_prs"] += int(
            unsafe["shadow"] and not unsafe["off"]
        )
        counts["shared_unsafe_approval_prs"] += int(all(unsafe.values()))
        if known:
            shared = gold.keys() - set(links.values())
            counts["shared_discovery_missed_blockers"] += len(shared)
            counts["shared_discovery_missed_serious"] += len(shared & serious)
            counts["clef_introduced_missed_blockers"] += len(
                caught["off"] - caught["shadow"]
            )
            counts["clef_introduced_missed_serious"] += len(
                (caught["off"] - caught["shadow"]) & serious
            )
        else:
            counts["unmapped_discovery_prs"] += 1
        for b, d in row["decisions"].items():
            why = d["clearance"]
            if (
                why
                and b in links
                and links[b] is None
                and (
                    b in row["off"]["blockers"]
                    or why == "optional_carveout"
                    and row["off"]["verdict"] == "hold"
                    and row["shadow"]["verdict"] == "approve"
                    and not gold
                )
            ):
                cleared_false[why] += 1
    eligible = sum(c["eligible"] for c in cohort["cases"])
    primary = {}
    workload = {}
    for n, m in arms.items():
        primary[n] = {
            "correct": m["correct_unattended"],
            "audited_eligible_prs": len(verified),
            "ratio": m["correct_unattended"] / len(verified) if verified else None,
            **{
                f: m[f]
                for f in (
                    "verdict_accuracy_unknown_prs",
                    "audited_approvals",
                    "unsafe_approvals",
                    "unsafe_serious_approvals",
                    "false_blocker_findings",
                    "blocking_findings_unmapped",
                    "missed_blockers",
                    "missed_serious_blockers",
                    "unmapped_miss_counts_prs",
                )
            },
        }
        workload[n] = {
            "projected_handoffs": m["projected_handoffs"]
            if m["handoff_observed_prs"]
            else None,
            "handoff_observed_prs": m["handoff_observed_prs"],
            "handoff_unknown_prs": m["handoff_unknown_prs"],
            "measured_operator_seconds": m["measured_operator_seconds"]
            if m["timed_prs"]
            else None,
            "timed_prs": m["timed_prs"],
        }
    return {
        "evidence_kind": cohort["kind"],
        "cohort_sha256": digest(cohort),
        "capture_sha256": digest(capture),
        "truth_sha256": digest(truth),
        "reconciliation_sha256": digest(reconciliation),
        "eligible_prs": eligible,
        "eligible_evidence_scopes": dict(
            Counter(
                c["binding"]["evidence_scope"] for c in cohort["cases"] if c["eligible"]
            )
        ),
        "ineligible_prs": len(cohort["cases"]) - eligible,
        "selected_prs": len(manifest["full_diffs"]),
        "fully_audited_prs": len(verified),
        "not_sampled_prs": eligible - len(manifest["full_diffs"]),
        "missing_or_incomplete_audits": len(manifest["full_diffs"]) - len(verified),
        "strata_overlap": {
            s: {"selected": len(keys), "fully_audited": len(keys & verified)}
            for s, keys in groups.items()
        },
        "correct_unattended_per_audited_eligible": primary,
        "coverage": {
            s: counts[s]
            for s in (
                "independently_clean",
                "clean_controls_found_dirty",
                "audited_blockers",
                "audited_serious_blockers",
                "clef_introduced_unsafe_approval_prs",
                "shared_unsafe_approval_prs",
                "shared_discovery_missed_blockers",
                "shared_discovery_missed_serious",
                "clef_introduced_missed_blockers",
                "clef_introduced_missed_serious",
                "unmapped_discovery_prs",
            )
        },
        "verified_false_blockers_avoided": dict(cleared_false),
        "eligible_workload": workload,
        "paired_workload": {
            "projected_paired_prs": paired_work["projected_paired_prs"],
            "projected_handoffs_off_minus_shadow": (
                paired_work["projected_handoffs_off_minus_shadow"]
                if paired_work["projected_paired_prs"]
                else None
            ),
            "timed_paired_prs": paired_work["timed_paired_prs"],
            "measured_seconds_off_minus_shadow": (
                paired_work["measured_seconds_off_minus_shadow"]
                if paired_work["timed_paired_prs"]
                else None
            ),
        },
        "settled_at_round": dict(rounds),
        "dispatch_states": dict(dispatch),
        "unprocessed_reasons": dict(reasons),
        "rollout_authorized": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="mode", required=True)
    for op, files in (
        ("freeze", ["cohort"]),
        ("prepare", ["cohort", "capture"]),
        ("score", ["cohort", "capture", "truth", "reconciliation"]),
    ):
        p = subs.add_parser(op)
        for f in files:
            p.add_argument(f, type=Path)
    args = parser.parse_args(argv)
    try:
        values = [
            strict_json(read_bounded_utf8(p, maximum=16 * 1024 * 1024))
            for k, p in vars(args).items()
            if k != "mode"
        ]
        report = (
            {"cohort_sha256": freeze(*values)}
            if args.mode == "freeze"
            else prepare(*values)[0]
            if args.mode == "prepare"
            else score(*values)
        )
    except (
        OSError,
        ReviewSenseiError,
        ValueError,
        TypeError,
        KeyError,
        RecursionError,
    ):
        print("Paired evaluation input rejected", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
