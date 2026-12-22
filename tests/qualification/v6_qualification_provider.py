"""Script only the two Ollama HTTP transports used by installed v6 qualification."""

import io
import json
import re
from functools import partial
from unittest.mock import patch

from review_sensei.providers.decision import OllamaDecisionProvider
from review_sensei.providers.ollama import OllamaProvider
from review_sensei_github import v6_reply_reassessment

_REASSESSMENT_FIELDS = frozenset(
    {
        "head_sha",
        "base_sha",
        "pending_findings",
        "human_reply",
        "current_file_diffs",
    }
)


def _matches_producer_reassessment(packet, candidate, text):
    """Match the producer's complete prompt framing, not only its packet keys."""
    render = getattr(v6_reply_reassessment, "_render_reassessment_prompt", None)
    if render is None:
        return False
    # Reuse the producer's renderer instead of copying its mutable prompt prose.
    attempts = (
        lambda: render(packet),
        lambda: render(**packet),
        lambda: render(packet=packet),
        lambda: render(
            packet["head_sha"],
            packet["base_sha"],
            packet["pending_findings"],
            packet["human_reply"],
            packet["current_file_diffs"],
        ),
        lambda: render(candidate),
    )
    for attempt in attempts:
        try:
            rendered = attempt()
        except Exception:
            continue
        if isinstance(rendered, str) and text == rendered.rstrip():
            return True
    return False


def _parse_reassessment(prompt):
    """Return the packet when ``prompt`` carries the producer's framing."""
    text = prompt.rstrip()
    correction = getattr(v6_reply_reassessment, "_JSON_CORRECTION", "").strip()
    if correction and text.endswith(correction):
        body = text[: -len(correction)]
        stripped = body.rstrip()
        if body[len(stripped) :].count("\n") >= 2:
            text = stripped
    candidate = text.split("\n")[-1].strip()
    try:
        packet = json.loads(candidate)
    except (TypeError, ValueError):
        return None
    if not isinstance(packet, dict) or not _REASSESSMENT_FIELDS.issubset(packet):
        return None
    if not _matches_producer_reassessment(packet, candidate, text):
        return None
    return packet


def install(stack, scenario, events):
    def respond(request, **kwargs):
        if request.full_url != "http://127.0.0.1:11434/api/generate":
            raise AssertionError("unexpected fixture destination")
        if scenario.get("unavailable"):
            raise ConnectionRefusedError("Synthetic provider unavailable")
        query = json.loads(request.data)
        prompt = query["prompt"]
        event = {"model": query["model"]}
        marker = "<untrusted-candidate-findings>\n"
        reassessment = _parse_reassessment(prompt)
        if reassessment is not None:
            event.update(
                kind="infer_reassessment",
                packet={
                    "head_sha": reassessment["head_sha"],
                    "base_sha": reassessment["base_sha"],
                    "current_file_diffs": reassessment["current_file_diffs"],
                },
            )
            result = scenario.get("reassessment_response")
            if result is None:
                # The real producer replies with {reply_body, assessments}; an
                # empty assessment list leaves every pending finding open.
                result = {
                    "reply_body": "No synthetic reassessment reply configured.",
                    "assessments": [],
                }
        elif marker in prompt:
            packet = json.loads(prompt.split(marker)[1].split("\n</untrusted-")[0])
            answers = []
            candidates = packet["candidates"]
            for fixed in scenario.get("assessments", []):
                for candidate in candidates:
                    if (
                        fixed.get("body") == candidate["body"]
                        or fixed.get("fingerprint") == candidate["fingerprint"]
                    ):
                        answer = {k: v for k, v in fixed.items() if k != "body"}
                        answer.update(fingerprint=candidate["fingerprint"])
                        answer.setdefault("status", "fixed")
                        answers.append(answer)
            head = scenario.get("response_head", packet["head_sha"])
            result = {"head_sha": head, "assessments": answers}
            event.update(
                kind="infer_verify",
                head=packet["head_sha"],
                response_head=head,
                candidates=[c["fingerprint"] for c in candidates],
                assessed=[a["fingerprint"] for a in answers],
            )
        elif isinstance(query.get("format"), dict):
            packet = json.loads(prompt)
            state = json.loads(packet["untrusted_state"])
            if "new_finding" in state:
                new = state["new_finding"]
                witnesses = scenario.get("equivalence", {}).get(new["id"], {})
                result = {}
                for key, prior in state["prior_findings"].items():
                    target = witnesses.get(prior["id"])
                    result[key] = (
                        next(
                            k for k, line in new["witnesses"].items() if target in line
                        )
                        if target is not None
                        else "distinct_operations"
                    )
                event["assignments"] = result
                event["prior_targets"] = [
                    prior["thread_id"] for prior in state["prior_findings"].values()
                ]
            else:
                choices = {
                    "kind": "behavioral_defect",
                    "evidence": "supported",
                    "next": "continue",
                    "duplicate": "different_concern",
                }
                result = {
                    q["name"]: choices[q["name"].rsplit("_", 1)[1]]
                    for q in packet["questions"]
                }
            event["kind"] = "infer_decision"
        elif prompt.startswith('{"') and "candidates" in (packet := json.loads(prompt)):
            result = {
                candidate["candidate_id"]: {
                    "outcome": "supported",
                    "evidence_sha256": [e["sha256"] for e in candidate["evidence"]],
                }
                for candidate in packet["candidates"]
            }
            event["kind"] = "infer_candidate_evidence"
        else:
            paths = set(re.findall(r"^\+\+\+ b/(.+)$", prompt, re.MULTILINE))
            result = {
                "summary": "Reviewed the inventory changes.",
                "comments": [
                    f for f in scenario.get("findings", []) if f["path"] in paths
                ],
            }
            event["kind"] = "infer_review"
        events.append(event)
        return io.BytesIO(
            json.dumps(
                {
                    "model": query["model"],
                    "response": json.dumps(result),
                    "done": True,
                    "done_reason": "stop",
                    "eval_count": 1,
                }
            ).encode()
        )

    for name, cls in (
        ("review_sensei.providers.registry.OllamaProvider", OllamaProvider),
        (
            "review_sensei.providers.decision.OllamaDecisionProvider",
            OllamaDecisionProvider,
        ),
    ):
        stack.enter_context(patch(name, partial(cls, opener=respond)))
