"""Offline installed-producer correction oracle, separate from the original capture check.

Invoke with SOURCE_SHA CORE_WHEEL_SHA HOSTED_WHEEL_SHA at a clean candidate. The
malformed first HTTP fixture reply makes the installed consumer construct its OWN
second request; the test neither manufactures that request nor supplies clearance.
"""

import json
import sys
from contextlib import ExitStack
from unittest.mock import patch
from urllib.request import Request

from check_v6_reassessment_capture_qa import (
    BASE,
    DELETE,
    DIFFS,
    HEAD,
    RENAME,
    Blocked,
    bind,
    offline,
    require,
    send,
)


def check():
    from review_sensei_github import v6_reply_reassessment as native

    from review_sensei.errors import ReviewFormatError
    from review_sensei.providers import ollama, registry
    from tests.qualification.v6_qualification_provider import install

    findings = tuple(
        native.V6PendingFinding(char * 64, path, f"Check the edit to {path}.")
        for char, path in (("a", RENAME), ("b", DELETE))
    )
    context = native.V6ReassessmentContext(
        head_sha=HEAD,
        base_sha=BASE,
        pending_findings=findings,
        file_diffs=DIFFS,
        immutable_evidence=True,
        human_reply="The renamed document and the deletion must both be checked against the patch.",
    )
    # Deliberately omit assessments on the first response. On retry use the real
    # fixture default (nothing scripted), so both findings must remain unresolved.
    scenario = {"reassessment_response": {"reply_body": "Incorrect first shape."}}
    events, sent = [], []

    def observe(*args, **kwargs):
        request = Request(*args, **kwargs)
        sent.append(json.loads(request.data)["prompt"])
        if len(sent) == 2:
            scenario.clear()
        return request

    outcome = None
    with ExitStack() as stack:
        install(stack, scenario, events)
        stack.enter_context(patch.object(ollama, "Request", side_effect=observe))
        try:
            outcome = native.reassess_v6_human_reply(
                provider=registry.OllamaProvider(model="qa-fixture"), context=context
            )
        except ReviewFormatError:
            # Verbatim classification below distinguishes the baseline regression
            # from a genuine consumer response-validation failure.
            pass
    require(
        len(sent) == len(events) == 2,
        "expected first request and exactly one native retry",
    )
    first, retry = sent
    require(
        retry == first + "\n\n" + native._JSON_CORRECTION,
        "not the installed correction request",
    )
    expected = {"base_sha": BASE, "head_sha": HEAD, "current_file_diffs": DIFFS}
    for label, event in zip(("first request", "structural retry"), events, strict=True):
        require(
            event.get("kind") == "infer_reassessment",
            f"installed {label} classified as {event.get('kind')!r}",
        )
        require(event.get("packet") == expected, f"{label} lost or altered evidence")
    require(
        outcome is not None
        and outcome.head_sha == HEAD
        and outcome.provider_calls == 2,
        "installed consumer did not accept a head-bound unscripted result",
    )
    pending = {f.fingerprint for f in findings}
    require(
        not outcome.all_pending_cleared
        and not outcome.cleared_fingerprints
        and not outcome.resolved_inline_fingerprints
        and set(outcome.remaining_pending_fingerprints) == pending,
        "empty scripted assessments cleared a real pending finding",
    )
    require(
        len(outcome.assessments) == len(pending)
        and {(a.fingerprint, a.disposition, a.diagnostic) for a in outcome.assessments}
        == {(fp, "unresolved", "unassessed") for fp in pending},
        "installed consumer failed to return one explicit unresolved result per finding",
    )

    # An ordinary review can quote the same title and example packet; those two
    # pieces alone are not the installed multi-line trusted prompt envelope.
    heading = first.split("\n", 1)[0]
    quote = f"{heading}\nDocument this example.\n+++ b/{RENAME}\n{first.rsplit(chr(10), 1)[1]}"
    ordinary = {"path": RENAME, "body": "Documentation observation."}
    event, reply, _ = send(quote, {"findings": [ordinary]})
    require(
        event.get("kind") == "infer_review" and reply.get("comments") == [ordinary],
        "ordinary same-heading example misclassified",
    )
    for prompt in (first, retry):
        event, _, _ = send(prompt + "\n \n", {})
        require(
            event.get("kind") == "infer_reassessment"
            and event.get("packet") == expected,
            "trailing whitespace changed packet classification",
        )
    event, _, _ = send(heading, {})
    require(
        event.get("kind") != "infer_reassessment", "empty heading admitted as a packet"
    )


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.addaudithook(offline)
    try:
        bind(*sys.argv[1:])
        check()
    except Exception as exc:
        status = (
            "blocked"
            if isinstance(exc, (Blocked, ImportError, FileNotFoundError))
            else "failed"
        )
        observed = {"reason": str(exc)}
    else:
        status, observed = "passed", {"retry_capture_verified": True}
    print(
        json.dumps(
            {"version": 1, "status": status, "observed": observed, "effects": []}
        )
    )
