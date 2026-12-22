"""Offline QASensei oracle for the installed Ollama reassessment transport fixture.

Run with the QA interpreter and SOURCE_SHA CORE_WHEEL_SHA HOSTED_WHEEL_SHA.
This checks wire capture, not Git materialization, real inference or a PR verdict.
"""

import json
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request

ROOT = Path(__file__).resolve().parents[2]
BASE, HEAD = "1" * 40, "2" * 40
RENAME, DELETE = "docs/café.txt", "docs/old.txt"
HUMAN, FINDING, REPLY = "human-text-only-4403", "finding-only-0098", "reply-only-6104"
DIFFS = {
    RENAME: (
        "diff --git a/docs/v1.txt b/docs/café.txt\n"
        "rename from docs/v1.txt\nrename to docs/café.txt\n"
        "--- a/docs/v1.txt\n+++ b/docs/café.txt\n"
        "@@ -2 +2 @@\n-été\n+résumé\n@@ -20 +20 @@\n-old {shape}\n+new {shape}\n"
    ),
    DELETE: (
        "diff --git a/docs/old.txt b/docs/old.txt\ndeleted file mode 100644\n"
        "--- a/docs/old.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-last entry\n"
    ),
}


class Blocked(Exception):
    """Candidate, installed packages or QA environment cannot be identified."""


def require(value, why):
    if not value:
        raise ValueError(why)


def bind(source, core, hosted):
    import review_sensei_github

    import review_sensei

    if Path.cwd().resolve() != ROOT or (
        subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
        != source
    ):
        raise Blocked("checkout differs from requested source")
    if not all(
        Path(pkg.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
        for pkg in (review_sensei, review_sensei_github)
    ):
        raise Blocked("expected installed rather than source imports")
    sys.path.insert(0, str(ROOT))
    from tests.qualification.v6_qualification_transport import _qualification_artifacts

    try:
        _qualification_artifacts(
            {"review-sensei": core, "review-sensei-github": hosted}, source
        )
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise Blocked("installed wheel or exact candidate source mismatch") from exc


def send(prompt, scenario):
    from review_sensei.models import ProviderRequest
    from review_sensei.providers import ollama, registry
    from tests.qualification.v6_qualification_provider import install

    events = []
    with ExitStack() as stack:
        install(stack, scenario, events)
        wire = stack.enter_context(patch.object(ollama, "Request", wraps=Request))
        reply = registry.OllamaProvider(model="qa-fixture").complete(
            ProviderRequest(prompt=prompt)
        )
    require(wire.call_count == 1, "expected one Ollama HTTP message")
    body = json.loads(wire.call_args.kwargs["data"])
    require(body["prompt"] == prompt, "sent prompt differs from renderer")
    require(len(events) == 1, "expected one fixture event")
    return events[0], json.loads(reply.text), body["prompt"]


def check():
    from review_sensei_github.v6_reply_reassessment import (
        V6PendingFinding,
        _render_reassessment_prompt,
    )

    fingerprint = "a" * 64
    prompt = _render_reassessment_prompt(
        base_sha=BASE,
        head_sha=HEAD,
        pending=[V6PendingFinding(fingerprint, RENAME, FINDING)],
        human_reply=HUMAN,
        file_diffs=DIFFS,
        max_prompt_bytes=16384,
    )
    scripted = {
        "reply_body": REPLY,
        "assessments": [
            {
                "fingerprint": fingerprint,
                "disposition": "addressed",
                "rationale": "Explicitly scripted outcome for this fixture only.",
                "reply_excerpt": HUMAN,
                "diff_excerpt": "+résumé",
            }
        ],
    }
    ordinary = {"path": RENAME, "body": "ordinary review finding"}
    scenario = {"reassessment_response": scripted, "findings": [ordinary]}
    for configured in (True, False):
        event, reply, sent = send(prompt, scenario if configured else {})
        require(
            event.get("kind") == "infer_reassessment",
            f"canonical reassessment classified as {event.get('kind')!r}",
        )
        packet = json.loads(sent.rsplit("\n", 1)[1])
        expected = {
            key: packet[key] for key in ("base_sha", "head_sha", "current_file_diffs")
        }
        require(
            expected
            == {"base_sha": BASE, "head_sha": HEAD, "current_file_diffs": DIFFS},
            "raw request lost input evidence",
        )
        require(
            event.get("packet") == expected, "retained packet differs from raw request"
        )
        require(
            not any(text in json.dumps(event) for text in (HUMAN, FINDING, REPLY)),
            "retained human reply, pending finding or scripted response",
        )
        if configured:
            require(
                reply == scripted,
                "explicitly scripted response was not returned verbatim",
            )
        else:
            assessments = reply.get("assessments")
            require(
                isinstance(assessments, list)
                and all(
                    isinstance(a, dict) and a.get("disposition") == "unresolved"
                    for a in assessments
                ),
                "unscripted response did not leave all findings unresolved",
            )

    # Same-looking evidence is only a quotation in an ordinary review, not its purpose.
    quotation = (
        f"Review the following change.\n+++ b/{RENAME}\nQuoted example:\n{prompt}"
    )
    event, reply, _ = send(quotation, scenario)
    require(
        event.get("kind") == "infer_review" and reply.get("comments") == [ordinary],
        "quoted reassessment changed an ordinary review",
    )

    # The older structured candidate-evidence path still uses its own event and response.
    packet = {
        "candidates": [{"candidate_id": "old", "evidence": [{"sha256": fingerprint}]}]
    }
    event, reply, _ = send(json.dumps(packet), scenario)
    require(
        event.get("kind") == "infer_candidate_evidence"
        and reply
        == {"old": {"outcome": "supported", "evidence_sha256": [fingerprint]}},
        "legacy candidate-evidence response changed",
    )


def offline(event, _args):
    if event.startswith("socket."):
        raise ValueError("real socket access is not part of this offline fixture")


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
        status, observed = "passed", {"capture_verified": True}
    print(
        json.dumps(
            {"version": 1, "status": status, "observed": observed, "effects": []}
        )
    )
