"""Prepare frozen holdout-v2 Clef packets or score a bounded capture offline."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from importlib.metadata import version
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

from review_sensei.validation import read_bounded_utf8

HELPER = Path(__file__).with_name("evaluate_clef_equivalence.py").resolve()
_spec = spec_from_file_location("clef_equivalence_evaluation", HELPER)
if _spec is None or _spec.loader is None:
    raise RuntimeError(f"Unable to load helper module: {HELPER}")
v1 = module_from_spec(_spec)
_spec.loader.exec_module(v1)

BLIND_HELPER = Path(__file__).with_name("evaluate_clef_blind.py").resolve()
_bspec = spec_from_file_location("clef_blind_evaluation", BLIND_HELPER)
if _bspec is None or _bspec.loader is None:
    raise RuntimeError(f"Unable to load helper module: {BLIND_HELPER}")
blind = module_from_spec(_bspec)
_bspec.loader.exec_module(blind)

ROOT = HELPER.parents[1] / "evaluation/decision-equivalence/holdout-v2"
INPUTS = "0d29739be5939898377aca42512fb5f976e97f62cb061cec8e4864b18b16bed7"
LABELS = "75e0d591db391690ea8d3a3eac88637c9d777537a2e75fb7c89bcff8db80506e"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def frozen(name: str, expected: str) -> dict:
    raw = read_bounded_utf8(ROOT / name, maximum=16384).replace("\r\n", "\n")
    if sha(raw.encode("utf-8")) != expected:
        raise ValueError(f"changed holdout-v2 revision: {name}")
    return blind.strict_json(raw)


def packet_set(inputs: dict) -> dict[str, str]:
    packets: dict[str, str] = {}
    for key, case in inputs.items():
        if key == "triage":
            continue
        wire: dict[str, str] = {}
        v1.evaluate_case(case, "capture_only", replay=b"{}", packet=wire)
        if not wire.get("body"):
            raise ValueError(f"no replayable association dispatch for {key}")
        packets[key] = wire["body"]
    triage_wire: dict[str, str] = {}
    blind.triage(inputs["moved_same_and_sibling"], b"{}", triage_wire)
    if not triage_wire.get("body"):
        raise ValueError("no replayable triage dispatch")
    packets["triage"] = triage_wire["body"]
    if len(set(packets.values())) != len(packets):
        raise ValueError("duplicate frozen request")
    return packets


def run(captures: dict | None = None) -> tuple[dict, int]:
    inputs = frozen("inputs.json", INPUTS)
    packets = packet_set(inputs)
    requests = {sha(body.encode("utf-8")): (key, body) for key, body in packets.items()}
    if captures is None:
        return {k: requests[k][1] for k in sorted(requests)}, 0
    labels = frozen("labels.json", LABELS)
    if not isinstance(captures, dict) or captures.keys() - requests.keys():
        raise ValueError("unknown request digest")
    status: Counter[str] = Counter()
    pairs: Counter[str] = Counter(dict.fromkeys(v1.PAIR_COUNTERS, 0))
    links: Counter[str] = Counter(dict.fromkeys(v1.LINK_COUNTERS, 0))
    rows: dict[str, str] = {}
    associations: dict[str, dict] = {}
    blocker: bool | None = None
    semantic: bool | None = None
    decision_complete: bool | None = None
    for fingerprint, (key, body) in requests.items():
        observed = blind.parse_entry(
            captures.get(fingerprint, {"outcome": "unprocessed"})
        )
        if key == "triage":
            if observed is None:
                state = "unprocessed"
            else:
                wire: dict[str, str] = {}
                outcome = blind.triage(inputs["moved_same_and_sibling"], observed, wire)
                if wire.get("body") != body:
                    raise ValueError("triage replay request drift")
                state = outcome["status"]
                blocker = outcome["blocker_retained"]
                decision_complete = outcome["stage_complete"]
                if state == "validated":
                    semantic = all(
                        outcome["assessment"].get(q) in allowed
                        for q, allowed in labels[key].items()
                    )
        else:
            case = inputs[key]
            if observed is None:
                state = "unprocessed"
                pairs["unobserved"] += len(case["prior"])
                pairs["missed_matches"] += sum(
                    p["label"] == "same" for p in labels[key]["prior"].values()
                )
                links["missed_links"] += int(labels[key]["expected_link"] is not None)
            else:
                scored = dict(
                    case,
                    id=key,
                    expected_link=labels[key]["expected_link"],
                    prior=[
                        {**p, **labels[key]["prior"][p["id"]]} for p in case["prior"]
                    ],
                )
                row = v1.evaluate_case(scored, "replay", replay=observed)
                (receipt,) = row["requests"]
                if receipt.get("wire_sha256") != fingerprint:
                    raise ValueError("association replay request drift")
                state = receipt.get("reason", receipt["status"])
                if state == "validated":
                    associations[fingerprint] = {
                        "case": key,
                        "pairs": row["pairs"],
                        "links": row["linked"],
                    }
                pairs.update(row["pair_scores"])
                link_scores = row["link_scores"]
                if state != "validated":
                    link_scores = {
                        k: v for k, v in link_scores.items() if k != "correct_no_links"
                    }
                links.update(link_scores)
        status[state] += 1
        rows[fingerprint] = state
    report = {
        "evidence": "offline_holdout_v2_replay",
        "inputs_sha256": INPUTS,
        "labels_sha256": LABELS,
        "harness_sha256": sha(Path(__file__).read_bytes()),
        "wheel_versions": {
            p: version(p) for p in ("review-sensei", "review-sensei-github")
        },
        "packets": rows,
        "validated_associations": associations,
        "completion": dict(status),
        "pair_scores": dict(pairs),
        "link_scores": dict(links),
        "primary_blocker": {
            "retention_check_exercised": blocker is not None,
            "preserved": blocker,
            "false_clearances": None if blocker is None else int(not blocker),
            "choices_match_labels": semantic,
            "decision_stage_complete": decision_complete,
        },
    }
    incomplete = status["validated"] != len(requests)
    wrong = (
        semantic is False
        or blocker is False
        or any(
            pairs[n]
            for n in (
                "false_matches",
                "missed_matches",
                "incorrect_distinctions",
                "unnecessary_abstentions",
            )
        )
        or links["false_links"]
        or links["missed_links"]
    )
    if incomplete:
        return report, 2
    if wrong:
        return report, 1
    return report, 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--prepare", action="store_true")
    group.add_argument("--score", type=Path)
    args = parser.parse_args(argv)
    if args.prepare:
        payload, code = run()
    else:
        payload, code = run(json.loads(read_bounded_utf8(args.score, maximum=262144)))
    json.dump(payload, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
