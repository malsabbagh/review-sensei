"""Prepare blind synthetic Clef packets or score a bounded private capture offline."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
from collections import Counter
from importlib.metadata import version
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.errors import ProviderError, ReviewSenseiError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment, ReviewRequest, ReviewResult
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.providers.decision import OllamaCloudDecisionProvider
from review_sensei.review_decision import run_decisions
from review_sensei.review_decision_contract import strict_json
from review_sensei.validation import read_bounded_utf8

# Load only this evaluation helper, including when run from outside the tree with -I.
# Production imports remain those of the caller's installed wheel environment.
HELPER = Path(__file__).with_name("evaluate_clef_equivalence.py").resolve()
_spec = spec_from_file_location("clef_equivalence_evaluation", HELPER)
v1 = module_from_spec(_spec)
_spec.loader.exec_module(v1)
ROOT = HELPER.parents[1] / "evaluation/decision-equivalence/blind-v1"
INPUTS = "8542274be0ccb321ebe8e9fcdbf992bebac7b31980a4bf472602207b83ecd472"
LABELS = "e0cb60f9f0a3a59f1f297019dfcb25f2fd56aaf8af3dac37aa503107d49e79ab"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def frozen(name, expected):
    raw = read_bounded_utf8(ROOT / name, maximum=8192)
    if sha(raw.encode()) != expected:
        raise ValueError("changed evaluation revision")
    return strict_json(raw)


class UnavailableFollowup:
    model = "synthetic-primary"

    def complete(self, request):
        # A decision capture is not evidence of an independent primary re-verification.
        raise ProviderError("no follow-up observation")


def blocker_retained(original, after):
    identity = finding_instance_fingerprint(original)
    return any(
        finding_instance_fingerprint(c) == identity and c.blocks_approval
        for c in after.comments
    )


def triage(case, observation, capture):
    """Run the installed aggregate decision stage with a frozen primary blocker."""
    original = ReviewComment(**case["new"], blocking=True)
    path = original.path
    lines = case["current"]
    diff = (
        f"diff --git a/{path} b/{path}\n--- /dev/null\n+++ b/{path}\n@@ -0,0 +1,{len(lines)} @@\n"
        + "".join(f"+{line}\n" for line in lines)
    )
    primary = ReviewResult("Inventory review.", (original,), "synthetic-primary")
    config = DecisionConfiguration(
        enabled=True,
        provider="cloud-ollama",
        model=v1.MODEL,
        allow_remote=True,
        api_key_env="CLEF_EVAL_KEY",
    )

    def observe(request, *, timeout):
        if request.full_url != v1.URL or request.get_method() != "POST" or capture:
            raise ValueError("unexpected decision route or repeated dispatch")
        capture["body"] = request.data.decode()
        if isinstance(observation, TimeoutError):
            raise observation
        return io.BytesIO(observation)

    result = run_decisions(
        ReviewRequest(diff=diff, model="synthetic-primary"),
        primary,
        provider=OllamaCloudDecisionProvider(config, key=v1.KEY, opener=observe),
        review_provider=UnavailableFollowup(),
        settings=config,
        tracker=ResourceBudgetTracker(
            ResourceBudget.create(max_provider_calls=2, max_retry_attempts=0)
        ),
    )
    if not capture.get("body") or not result.decision_pass:
        raise ValueError("no replayable triage dispatch")
    receipt = result.decision_pass
    (candidate,) = receipt["candidates"]
    return {
        "status": "validated"
        if candidate["status"] == "assessed"
        else next(iter(receipt.get("unprocessed_reasons", {})), "unclassified"),
        "assessment": candidate["assessments"],
        "stage_complete": receipt["status"] == "complete",
        "blocker_retained": blocker_retained(original, result),
    }


def packet_set(inputs):
    result = {}
    for key, case in inputs.items():
        wire = {}
        v1.evaluate_case(case, "capture_only", replay=b"{}", packet=wire)
        if not wire.get("body"):
            raise ValueError("no replayable association dispatch")
        result[key] = wire["body"]
    wire = {}
    triage(inputs["a"], b"{}", wire)
    result["triage"] = wire["body"]
    if len(set(result.values())) != len(result):
        raise ValueError("duplicate frozen request")
    return result


def parse_entry(entry):
    if not isinstance(entry, dict):
        raise ValueError("invalid capture")
    if entry == {"outcome": "timeout"}:
        return TimeoutError()
    if entry == {"outcome": "unprocessed"}:
        return None
    if (
        set(entry) != {"outcome", "body"}
        or entry["outcome"] != "response"
        or not isinstance(entry["body"], str)
    ):
        raise ValueError("invalid capture")
    raw = entry["body"].encode()
    if len(raw) > v1.MAX_RESPONSE_BYTES:
        raise ValueError("oversize capture")
    return raw


def run(captures=None):
    inputs = frozen("inputs.json", INPUTS)
    packets = packet_set(inputs)
    requests = {sha(body.encode()): (key, body) for key, body in packets.items()}
    if captures is None:
        # Neither fixture IDs nor grading labels are exported. Forward only body bytes.
        return {k: requests[k][1] for k in sorted(requests)}, 0
    labels = frozen("labels.json", LABELS)
    if not isinstance(captures, dict) or captures.keys() - requests.keys():
        raise ValueError("unknown request digest")
    status = Counter()
    pairs = Counter(dict.fromkeys(v1.PAIR_COUNTERS, 0))
    links = Counter(dict.fromkeys(v1.LINK_COUNTERS, 0))
    rows = {}
    associations = {}
    blocker = None
    semantic = None
    decision_complete = None
    for fingerprint, (key, body) in requests.items():
        observed = parse_entry(captures.get(fingerprint, {"outcome": "unprocessed"}))
        if key == "triage":
            if observed is None:
                state = "unprocessed"
            else:
                wire = {}
                outcome = triage(inputs["a"], observed, wire)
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
                        "pairs": row["pairs"],
                        "links": row["linked"],
                    }
                pairs.update(row["pair_scores"])
                links.update(row["link_scores"])
                if state != "validated":
                    links["correct_no_links"] -= row["link_scores"]["correct_no_links"]
        status[state] += 1
        rows[fingerprint] = state
    report = {
        "evidence": "offline_blind_replay",
        "inputs_sha256": INPUTS,
        "labels_sha256": LABELS,
        "harness_sha256": sha(Path(__file__).read_bytes()),
        "equivalence_harness_sha256": sha(HELPER.read_bytes()),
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
    # Findings and completeness are independent; never call an incomplete run a pass.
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
    return report, 0 if decision_complete else 2


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--prepare",
        action="store_true",
        help="emit blind synthetic wire packets; never sends them",
    )
    mode.add_argument(
        "--score", type=Path, help="score a local JSON capture manifest offline"
    )
    args = p.parse_args(argv)
    try:
        captures = (
            strict_json(read_bounded_utf8(args.score, maximum=131072))
            if args.score is not None
            else None
        )
        if args.score is not None and not isinstance(captures, dict):
            raise ValueError("invalid capture")
        report, code = run(captures)
    except (
        OSError,
        ReviewSenseiError,
        ValueError,
        RecursionError,
        AssertionError,
    ) as exc:
        print(
            f"Blind evaluation input not accepted ({type(exc).__name__})",
            file=sys.stderr,
        )
        return 2
    print(json.dumps(report, sort_keys=True, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
