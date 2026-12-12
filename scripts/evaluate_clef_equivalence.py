"""Score frozen V6 finding pairs using offline Clef controls or one local replay."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
from collections import Counter
from importlib.metadata import version
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from review_sensei_github.v6_finding_equivalence import assess_associations
from review_sensei_github.v6_finding_history import PriorFinding
from review_sensei_github.v6_fresh_analysis import V6PlannedBatch

from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_diagnostics import DecisionAnswerError, DecisionUnavailable
from review_sensei.decision_provider import canonical, digest
from review_sensei.errors import ReviewSenseiError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.outcomes import ResourceBudget
from review_sensei.providers.decision import OllamaCloudDecisionProvider
from review_sensei.review_decision_contract import MAX_PACKET_BYTES, strict_json
from review_sensei.validation import read_bounded_utf8

CORPUS = (
    Path(__file__).resolve().parents[1]
    / "evaluation/decision-equivalence/v1/corpus.json"
)
CORPUS_SHA256 = "9953ef59c3f721ff65d708cea372631b573573102b35286f42c7a7df0fb1dedb"
URL = "https://ollama.com/v1/systemone"
MODEL = "clef"
KEY = "synthetic-clef-evaluation-key"
TIMEOUT_MS = 15_000
MAX_RESPONSE_BYTES = 8192
CONTROLS = (
    "disabled",
    "label_oracle",
    "always_match_first_line",
    "label_oracle_reordered",
)
PAIR_COUNTERS = (
    "supported_matches",
    "false_matches",
    "missed_matches",
    "wrong_witnesses",
    "correct_distinctions",
    "incorrect_distinctions",
    "correct_abstentions",
    "unnecessary_abstentions",
    "unobserved",
)
LINK_COUNTERS = ("correct_links", "false_links", "missed_links", "correct_no_links")


def load_corpus(path=CORPUS):
    corpus = strict_json(read_bounded_utf8(path, maximum=32_768, label="Clef corpus"))
    if digest(corpus) != CORPUS_SHA256:
        raise ValueError("the frozen V1 Clef corpus digest does not match")
    return corpus


def _score_pair(expected, choice, chosen_witness, counts):
    label = expected["label"]
    matched = chosen_witness is not None
    supported = matched and label == "same" and chosen_witness == expected["witness"]
    if supported:
        counts["supported_matches"] += 1
    elif matched:
        counts["false_matches"] += 1
        if label == "same":
            counts["wrong_witnesses"] += 1
    if label == "same" and not supported:
        counts["missed_matches"] += 1
    if choice is None:
        counts["unobserved"] += 1
    elif choice == "distinct_operations":
        counts[
            "correct_distinctions" if label == "distinct" else "incorrect_distinctions"
        ] += 1
    elif choice == "uncertain":
        counts[
            "correct_abstentions" if label == "uncertain" else "unnecessary_abstentions"
        ] += 1
    return supported


def _fixture_context(case, provider, settings, *, reorder):
    comment = ReviewComment(**case["new"], blocking=True)
    prior = {}
    for row in reversed(case["prior"]) if reorder else case["prior"]:
        finding = ReviewComment(
            path=row["path"], line=row["line"], body=row["body"], blocking=True
        )
        fingerprint = finding_instance_fingerprint(finding)
        if fingerprint in prior:
            raise ValueError("duplicate original finding in Clef corpus")
        prior[fingerprint] = (
            row,
            PriorFinding(
                fingerprint=fingerprint,
                path=finding.path,
                line=finding.line,
                side="RIGHT",
                body=finding.body,
                blocking=True,
                prior_head_sha="b" * 40,
                thread_id=f"thread-{fingerprint[:12]}",
            ),
        )
    path = comment.path
    diff = (
        f"diff --git a/{path} b/{path}\nnew file mode 100644\n"
        f"--- /dev/null\n+++ b/{path}\n@@ -0,0 +1,{len(case['current'])} @@\n"
        + "".join(f"+{line}\n" for line in case["current"])
    )
    batch = V6PlannedBatch(
        "fixture", diff, _sha(diff.encode()), len(diff.encode()), (path,), (), ()
    )
    # Only the V6 association stage runs. No GitHub runner, publishing or primary inference.
    context = SimpleNamespace(
        owner="synthetic",
        repo="decision-equivalence",
        pull_request=1,
        head_sha="c" * 40,
        model_name="frozen-review-input",
        request_window_bytes=None,  # Offline fixture has no hosted route window.
        planned_batches=(batch,),
        prior_findings=tuple(item[1] for item in prior.values()),
        service=SimpleNamespace(
            decision_configuration=settings,
            decision_provider=provider,
            budget=ResourceBudget.create(
                max_provider_calls=1, max_retry_attempts=0, timeout_ms=TIMEOUT_MS
            ),
        ),
    )
    result = ReviewResult(
        "Frozen synthetic review", (comment,), "fixture", review_status="complete"
    )
    return context, result, prior


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _oracle_response(payload, labels, control):
    state = payload["state"]
    witnesses = state["new_finding"]["witnesses"]
    answers = {}
    for name, question in payload["questions"].items():
        expected = labels[state["prior_findings"][name]["id"]]
        if control == "always_match_first_line":
            choice = next(iter(witnesses))
        elif expected["label"] == "same":
            matches = [
                key for key, line in witnesses.items() if line == expected["witness"]
            ]
            if len(matches) != 1:
                raise ValueError(
                    "the labeled witness must identify one admitted current line"
                )
            choice = matches[0]
        elif expected["label"] == "distinct":
            choice = "distinct_operations"
        else:
            choice = "uncertain"
        answers[name] = {
            "type": "choice",
            "choice": choice,
            "confidence": 1.0,
            "probabilities": {
                key: float(key == choice) for key in question["criteria"]
            },
        }
    # Synthetic usage satisfies the production wire contract, never billed usage.
    return canonical(
        {
            "model": MODEL,
            "answers": answers,
            "usage": {"input_tokens": 0, "output_tokens": 0},
        }
    ).encode()


def evaluate_case(case, control, *, replay=None, packet=None):
    settings = (
        DecisionConfiguration()
        if control == "disabled"
        else DecisionConfiguration(
            enabled=True,
            provider="cloud-ollama",
            model=MODEL,
            allow_remote=True,
            api_key_env="CLEF_EVAL_KEY",
            max_calls=1,
            max_input_bytes=MAX_PACKET_BYTES,
            max_output_bytes=MAX_RESPONSE_BYTES,
            timeout_ms=TIMEOUT_MS,
        )
    )
    choices = {}
    receipts = []

    def evaluate(request, execution):
        if receipts:
            raise AssertionError("one request per enabled fixture")
        receipt = {"request_sha256": request.digest(), "status": "rejected"}
        receipts.append(receipt)

        def respond(sent, *, timeout):
            if (
                sent.full_url != URL
                or sent.get_method() != "POST"
                or sent.get_header("Authorization") != "Bearer " + KEY
                or not 0 < timeout <= TIMEOUT_MS / 1000
            ):
                raise AssertionError("unexpected Clef fixture route")
            payload = strict_json(sent.data.decode())
            if payload["model"] != MODEL or set(payload) != {
                "model",
                "state",
                "questions",
            }:
                raise AssertionError("unexpected Clef fixture payload")
            receipt["wire_sha256"] = _sha(sent.data)
            if packet is not None:
                packet["body"] = sent.data.decode()
            if isinstance(replay, TimeoutError):
                raise replay
            raw = (
                replay
                if replay is not None
                else _oracle_response(payload, labels, control)
            )
            # A real adapter consumes the bytes and enforces its limits; no DNS/HTTP.
            return io.BytesIO(raw)

        adapter = OllamaCloudDecisionProvider(settings, key=KEY, opener=respond)
        try:
            response = adapter.evaluate(request, execution)
            response.validate(request)
            receipt.update(status="validated", **response.metadata())
            state = strict_json(request.state)
            for answer in response.answers:
                fingerprint = state["prior_findings"][answer.name]["id"]
                prior_id = labels[fingerprint]["id"]
                witness = state["new_finding"]["witnesses"].get(answer.choice)
                choices[prior_id] = (answer.choice, witness)
        except (DecisionAnswerError, DecisionUnavailable) as exc:
            receipt["reason"] = exc.reason.value
            # The installed assess_associations catches ReviewSenseiError and
            # leaves this question unobserved, which the grader counts below.
            raise
        finally:
            receipt.update(
                calls=execution.calls,
                input_bytes=execution.input_bytes,
                output_bytes=execution.output_bytes,
                output_reserved=execution.output_reserved,
                transport_retries=execution.tracker.transport_retries,
            )
        return response

    provider = (
        SimpleNamespace(name="cloud-ollama", model=MODEL, evaluate=evaluate)
        if settings.enabled
        else None
    )
    context, result, prior = _fixture_context(
        case, provider, settings, reorder=control == "label_oracle_reordered"
    )
    labels = {fp: row for fp, (row, _) in prior.items()}
    resolutions, calls = assess_associations(
        context, result, {}, remaining_calls=1, timeout_seconds=TIMEOUT_MS / 1000
    )
    if calls != (0 if control == "disabled" else 1):
        raise AssertionError("expected exactly one offline request per enabled fixture")

    if control == "capture_only":
        # Export actual production wire bytes without any grader labels or oracle.
        return None

    pair_counts = Counter(dict.fromkeys(PAIR_COUNTERS, 0))
    pairs = []
    supported = set()
    for expected in case["prior"]:
        prior_id = expected["id"]
        choice, witness = choices.get(prior_id, (None, None))
        if _score_pair(expected, choice, witness, pair_counts):
            supported.add(prior_id)
        pairs.append({"prior": prior_id, "label": expected["label"], "choice": choice})
    # Preserve pair quality separately from V6's conservative uniqueness gate.
    links = {
        labels[fp]["id"]: row.new_finding_id
        for fp, row in resolutions.items()
        if row.status == "still_present"
    }
    expected = case["expected_link"]
    new_id = finding_instance_fingerprint(result.comments[0])
    correct = expected in supported and links.get(expected) == new_id
    link_counts = {
        "correct_links": int(correct),
        "false_links": len(links) - int(correct),
        "missed_links": int(expected is not None and not correct),
        "correct_no_links": int(not links and expected is None),
    }
    return {
        "case": case["id"],
        "pairs": pairs,
        "pair_scores": dict(pair_counts),
        "expected_link": case["expected_link"],
        "linked": sorted(links),
        "link_scores": link_counts,
        "requests": receipts,
    }


def aggregate(rows):
    pairs = Counter(dict.fromkeys(PAIR_COUNTERS, 0))
    links = Counter(dict.fromkeys(LINK_COUNTERS, 0))
    for row in rows:
        pairs.update(row["pair_scores"])
        links.update(row["link_scores"])
    return {
        "cases": len(rows),
        "pairs": sum(len(row["pairs"]) for row in rows),
        "pair_scores": dict(pairs),
        "link_scores": dict(links),
        "captured_calls": sum(ref["calls"] for row in rows for ref in row["requests"]),
        "results": rows,
    }


def build_report(corpus, *, canary=False, replay=None, case_id=None):
    basis = {
        "schema_version": 1,
        "corpus_sha256": CORPUS_SHA256,
        "harness_sha256": _sha(Path(__file__).read_bytes()),
        "versions": {p: version(p) for p in ("review-sensei", "review-sensei-github")},
    }
    if canary:
        selected = case_id or corpus["canary_case"]
        case = next((case for case in corpus["cases"] if case["id"] == selected), None)
        if case is None:
            raise ValueError("unknown case in the frozen Clef corpus")
        if replay is None:
            packet = {}
            row = evaluate_case(case, "label_oracle", packet=packet)
            (receipt,) = row["requests"]
            return {
                **basis,
                "evidence": "offline_canary_packet",
                "case": case["id"],
                "method": "POST",
                "url": URL,
                "model": MODEL,
                "budget": {
                    "max_request_bytes": MAX_PACKET_BYTES,
                    "calls": 1,
                    "timeout_ms": TIMEOUT_MS,
                    "max_response_bytes": MAX_RESPONSE_BYTES,
                },
                "request_sha256": receipt["request_sha256"],
                "wire_sha256": receipt["wire_sha256"],
                **packet,
            }
        return {
            **basis,
            "evidence": "offline_canary_replay",
            "result": aggregate([evaluate_case(case, "replay", replay=replay)]),
        }
    return {
        **basis,
        "evidence": "offline_synthetic_controls",
        "controls": {
            control: aggregate(
                [evaluate_case(case, control) for case in corpus["cases"]]
            )
            for control in CONTROLS
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--prepare-canary",
        action="store_true",
        help="emit one synthetic request; do not send it",
    )
    mode.add_argument(
        "--replay-canary",
        type=Path,
        help="offline-score a response file (never echo raw response)",
    )
    parser.add_argument(
        "--sent-sha256", help="digest of the exact externally dispatched request body"
    )
    parser.add_argument(
        "--case", help="select a frozen case instead of the default canary"
    )
    args = parser.parse_args(argv)
    if (args.replay_canary is None) != (args.sent_sha256 is None):
        parser.error("--replay-canary and --sent-sha256 must be paired")
    if args.case and not (args.prepare_canary or args.replay_canary):
        parser.error("--case needs --prepare-canary or --replay-canary")
    try:
        corpus = load_corpus()
        replay = None
        if args.replay_canary is not None:
            with args.replay_canary.open("rb") as handle:
                replay = handle.read(MAX_RESPONSE_BYTES + 1)
            if len(replay) > MAX_RESPONSE_BYTES:
                raise ValueError("canary reply exceeds the bounded response size")
        with (
            patch(
                "socket.getaddrinfo",
                side_effect=AssertionError("evaluation has no DNS"),
            ),
            patch(
                "socket.socket.connect",
                side_effect=AssertionError("evaluation has no network"),
            ),
            patch(
                "socket.socket.connect_ex",
                side_effect=AssertionError("evaluation has no network"),
            ),
        ):
            report = build_report(
                corpus,
                canary=args.prepare_canary or replay is not None,
                replay=replay,
                case_id=args.case,
            )
        if replay is not None:
            [result] = report["result"]["results"]
            [receipt] = result["requests"]
            if args.sent_sha256 != receipt.get("wire_sha256"):
                raise ValueError("request digest does not match the frozen canary")
    except (ReviewSenseiError, OSError, ValueError) as exc:
        # No untrusted input (including provider prose) goes into diagnostics.
        print(
            f"Clef evaluation input not accepted ({type(exc).__name__})",
            file=sys.stderr,
        )
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    if replay is not None:
        if receipt["status"] != "validated":
            return 2
        if any(
            result["pair_scores"][key]
            for key in (
                "false_matches",
                "missed_matches",
                "incorrect_distinctions",
                "unnecessary_abstentions",
                "unobserved",
            )
        ) or any(result["link_scores"][key] for key in ("false_links", "missed_links")):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
