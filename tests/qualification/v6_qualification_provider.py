"""Script only the two Ollama HTTP transports used by installed v6 qualification."""

import hashlib
import io
import json
import re
import sys
from functools import partial
from unittest.mock import patch

from review_sensei_github import v6_reassessment_evidence, v6_reply_reassessment

from review_sensei.errors import ReviewInputError
from review_sensei.providers.decision import OllamaDecisionProvider
from review_sensei.providers.ollama import OllamaProvider

_REASSESSMENT_FIELDS = frozenset(
    {
        "head_sha",
        "base_sha",
        "pending_findings",
        "human_reply",
        "current_file_diffs",
    }
)

_GROUP_REASSESSMENT_FIELDS = frozenset(
    {
        "head_sha",
        "base_sha",
        "group_sha256",
        "pending_findings",
        "human_reply",
        "literal_patches",
    }
)

_GROUP_PREFIX = v6_reassessment_evidence._REVIEW
_GROUP_DISPOSITIONS = frozenset({"addressed", "dismissed", "unresolved"})
# The public v6 targeted parser admits only one full immutable commit here.
_GIT_COMMIT = re.compile(r"[0-9a-f]{40}", re.ASCII | re.IGNORECASE)
_INVALID_GROUP = object()


class _GroupShapeError(ValueError):
    """A grouped reassessment prompt is not structurally complete."""


class _SerializedFinding:
    """Adapt one packet finding to the producer's renderer interface."""

    __slots__ = ("_payload",)

    def __init__(self, payload):
        self._payload = payload

    def to_dict(self):
        return dict(self._payload)


def _compact_json(value):
    """Serialize exactly as the producer does for its compact wire packet."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _group_digest(head, base, findings, reply, patches):
    """Recompute the producer's grouped identity from the exact literals."""
    digests = [
        (path, hashlib.sha256(patch.encode()).hexdigest())
        for path, patch in sorted(patches.items())
    ]
    return hashlib.sha256(
        _compact_json([head, base, findings, reply, digests]).encode()
    ).hexdigest()


def _group_pending(findings):
    """Round-trip each row through the installed producer's finding schema."""
    pending = {}
    for row in findings:
        paths = row.get("required_paths")
        if (
            not isinstance(paths, list)
            or not all(isinstance(p, str) and p for p in paths)
            or not all(
                isinstance(row.get(k), str) and row[k]
                for k in ("path", "fingerprint", "body")
            )
            or not isinstance(row.get("inline"), bool)
            or row.get("side") not in ("LEFT", "RIGHT")
            or ("line" in row and (type(row["line"]) is not int or row["line"] < 1))
        ):
            raise _GroupShapeError("finding fields")
        finding = v6_reply_reassessment.V6PendingFinding(
            fingerprint=row["fingerprint"],
            path=row["path"],
            body=row["body"],
            line=row.get("line"),
            side=row["side"],
            inline=row["inline"],
            required_paths=tuple(paths),
        )
        if row != {**finding.to_dict(), "required_paths": list(finding.evidence_paths)}:
            raise _GroupShapeError("finding schema")
        if finding.fingerprint in pending:
            raise _GroupShapeError("duplicate finding fingerprint")
        pending[finding.fingerprint] = finding
    return pending


def _validated_group_reassessment(packet, text):
    if not isinstance(packet, dict) or set(packet) != _GROUP_REASSESSMENT_FIELDS:
        raise _GroupShapeError("fields")
    head = packet["head_sha"]
    base = packet["base_sha"]
    group = packet["group_sha256"]
    findings = packet["pending_findings"]
    reply = packet["human_reply"]
    patches = packet["literal_patches"]
    if not isinstance(head, str) or _GIT_COMMIT.fullmatch(head) is None:
        raise _GroupShapeError("head")
    if not isinstance(base, str) or _GIT_COMMIT.fullmatch(base) is None:
        raise _GroupShapeError("base")
    if not isinstance(group, str) or not group:
        raise _GroupShapeError("group")
    if (
        not isinstance(findings, list)
        or not findings
        or any(not isinstance(finding, dict) for finding in findings)
    ):
        raise _GroupShapeError("findings")
    if not isinstance(reply, str):
        raise _GroupShapeError("reply")
    if not isinstance(patches, dict) or not patches:
        raise _GroupShapeError("patches")
    if any(
        not isinstance(path, str) or not path or not isinstance(patch, str) or not patch
        for path, patch in patches.items()
    ):
        raise _GroupShapeError("patches")
    if list(patches) != sorted(patches):
        raise _GroupShapeError("patch order")
    pending = _group_pending(findings)
    finding_paths = tuple(
        sorted({p for f in pending.values() for p in f.evidence_paths})
    )
    try:
        reply_paths = v6_reassessment_evidence.extra_target_paths(reply)
    except ReviewInputError as exc:
        raise _GroupShapeError("evidence scope") from exc
    if set(patches) != set(finding_paths) | set(reply_paths):
        raise _GroupShapeError("finding scope")
    if group != _group_digest(head, base, findings, reply, patches):
        raise _GroupShapeError("group identity")
    expected = _GROUP_PREFIX + _compact_json(
        {
            "head_sha": head,
            "base_sha": base,
            "group_sha256": group,
            "pending_findings": findings,
            "human_reply": reply,
            "literal_patches": patches,
        }
    )
    if text != expected:
        raise _GroupShapeError("envelope")
    return {
        "head_sha": head,
        "base_sha": base,
        "group_sha256": group,
        "pending": pending,
        "human_reply": reply,
        "literal_patches": patches,
        "finding_paths": finding_paths,
        "required_paths": tuple(sorted(patches)),
    }


def _group_reassessment_packet(text):
    """Return the literal group packet only for the producer's exact envelope."""
    if not text.startswith(_GROUP_PREFIX):
        return None
    try:
        packet = json.loads(text[len(_GROUP_PREFIX) :])
    except (TypeError, ValueError, RecursionError):
        return _INVALID_GROUP
    try:
        return _validated_group_reassessment(packet, text)
    except (TypeError, ValueError, RecursionError):
        return _INVALID_GROUP


def _valid_group_response(value, group):
    if (
        not isinstance(value, dict)
        or value.get("group_sha256") != group["group_sha256"]
    ):
        return False
    if not isinstance(value.get("reply_body"), str):
        return False
    assessments = value.get("assessments")
    if not isinstance(assessments, list):
        return False
    pending = group["pending"]
    seen = set()
    for assessment in assessments:
        if not isinstance(assessment, dict):
            return False
        fingerprint = assessment.get("fingerprint")
        if not isinstance(fingerprint, str) or not fingerprint:
            return False
        if fingerprint not in pending:
            return False
        if fingerprint in seen:
            return False
        seen.add(fingerprint)
        disposition = assessment.get("disposition")
        if not isinstance(disposition, str) or disposition not in _GROUP_DISPOSITIONS:
            return False
        finding = pending[fingerprint]
        # A scripted clearance must survive the installed evidence checks.
        _, downgraded = v6_reply_reassessment._validate_single_assessment(
            assessment,
            finding=finding,
            human_reply=group["human_reply"],
            file_diffs=group["literal_patches"],
            joint_paths=finding.evidence_paths,
        )
        if downgraded:
            return False
    return True


def _group_reassessment_response(scenario, group):
    configured = scenario.get("reassessment_response")
    if _valid_group_response(configured, group):
        return configured
    return {
        "group_sha256": group["group_sha256"],
        "reply_body": "No synthetic reassessment reply configured.",
        "assessments": [],
    }


def _unsupported_group_response():
    return {
        "reply_body": "The synthetic group reassessment request was not supported.",
        "assessments": [],
    }


def _reassessment_packet(text):
    """Return the packet only when ``text`` is exactly one producer prompt."""
    payload = text.rsplit("\n", 1)[-1]
    try:
        packet = json.loads(payload)
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(packet, dict) or not _REASSESSMENT_FIELDS <= set(packet):
        return None
    if (
        not isinstance(packet["head_sha"], str)
        or not (packet["base_sha"] is None or isinstance(packet["base_sha"], str))
        or not isinstance(packet["pending_findings"], list)
        or any(not isinstance(item, dict) for item in packet["pending_findings"])
        or not isinstance(packet["human_reply"], str)
        or not isinstance(packet["current_file_diffs"], dict)
        or any(
            not isinstance(path, str) or not isinstance(patch, str)
            for path, patch in packet["current_file_diffs"].items()
        )
    ):
        return None
    rendered = v6_reply_reassessment._render_reassessment_prompt(
        head_sha=packet["head_sha"],
        base_sha=packet["base_sha"],
        pending=[_SerializedFinding(item) for item in packet["pending_findings"]],
        human_reply=packet["human_reply"],
        file_diffs=packet["current_file_diffs"],
        # Framing validation only; the producer enforces the tracker budget.
        max_prompt_bytes=sys.maxsize,
    )
    return packet if text == rendered else None


def _parse_reassessment(prompt):
    """Return the packet when ``prompt`` carries the producer's real framing."""
    text = prompt.rstrip()
    packet = _reassessment_packet(text)
    if packet is not None:
        return packet
    correction = v6_reply_reassessment._JSON_CORRECTION
    if text.endswith(correction):
        primary = text[: -len(correction)]
        if primary.endswith("\n\n"):
            return _reassessment_packet(primary[:-2].rstrip())
    return None


_GIT_ESCAPES = {
    "a": b"\a",
    "b": b"\b",
    "t": b"\t",
    "n": b"\n",
    "v": b"\v",
    "f": b"\f",
    "r": b"\r",
    '"': b'"',
    "\\": b"\\",
}
_HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _unquote_git_path(name):
    """Return the path named by one ``---`` or ``+++`` header field.

    Git separates a header name from optional metadata with a tab and adds
    that tab whenever the name contains a space.  A tab inside a name is
    C-quoted, so an unquoted name ends at the first tab while a quoted name
    ends at its closing quote.  Spaces, including trailing ones, remain
    significant.  Paths are strict UTF-8, independent of the host locale;
    an unrepresentable spelling is not reviewable and yields ``None``.
    """
    if not name.startswith('"'):
        path = name.partition("\t")[0]
        try:
            path.encode("utf-8", "strict")
        except UnicodeEncodeError:
            return None
        return path
    raw = bytearray()
    index = 1
    while index < len(name):
        char = name[index]
        if char == '"':
            try:
                return bytes(raw).decode("utf-8", "strict")
            except UnicodeDecodeError:
                return None
        if char != "\\":
            try:
                raw.extend(char.encode("utf-8", "strict"))
            except UnicodeEncodeError:
                return None
            index += 1
            continue
        index += 1
        if index >= len(name):
            return None
        escape = name[index]
        if escape in _GIT_ESCAPES:
            raw.extend(_GIT_ESCAPES[escape])
            index += 1
        elif escape in "01234567":
            end = index + 3
            digits = name[index:end]
            if len(digits) != 3 or any(digit not in "01234567" for digit in digits):
                return None
            raw.append(int(digits, 8))
            index = end
        else:
            return None
    return None


def _target_path(left, right):
    """Return the review target named by one ---/+++ header pair.

    A deletion has no right-hand blob, so its left-hand name is the target.
    An edited rename publishes only its destination, never its old name.
    """
    if right is None:
        return None
    right_name = _unquote_git_path(right)
    if right_name == "/dev/null":
        name = _unquote_git_path(left) if left is not None else None
        prefix = "a/"
    else:
        name = right_name
        prefix = "b/"
    if name is None or not name.startswith(prefix) or len(name) == len(prefix):
        return None
    return name[len(prefix) :]


def _section_targets(lines):
    """Collect targets from file sections opened by a ``diff --git`` line."""
    targets = set()
    left = None
    in_header = False
    for line in lines:
        if line.startswith("diff --git "):
            in_header = True
            left = None
        elif not in_header:
            continue
        elif line.startswith("--- "):
            left = line[4:]
        elif line.startswith("+++ "):
            path = _target_path(left, line[4:])
            if path is not None:
                targets.add(path)
            in_header = False
    return targets


def _hunk_targets(lines):
    """Collect targets, consuming hunk bodies so content cannot spoof headers."""
    targets = set()
    left = None
    old_count = new_count = 0
    for line in lines:
        if old_count > 0 or new_count > 0:
            if line.startswith("\\"):
                continue
            if line.startswith("-"):
                old_count -= 1
                continue
            if line.startswith("+"):
                new_count -= 1
                continue
            if line.startswith(" "):
                old_count -= 1
                new_count -= 1
                continue
            # A truncated hunk falls back to header parsing for this line.
            old_count = new_count = 0
        if line.startswith("--- "):
            left = line[4:]
        elif line.startswith("+++ "):
            path = _target_path(left, line[4:])
            if path is not None:
                targets.add(path)
            left = None
        else:
            match = _HUNK_HEADER.match(line)
            if match is not None:
                old_count = int(match.group(2) or 1)
                new_count = int(match.group(4) or 1)
    return targets


def _review_targets(prompt):
    """Return the files this ordinary-review prompt genuinely presents."""
    lines = prompt.split("\n")
    if any(line.startswith("diff --git ") for line in lines):
        return _section_targets(lines)
    return _hunk_targets(lines)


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
        group = _group_reassessment_packet(prompt.rstrip())
        reassessment = None if group is not None else _parse_reassessment(prompt)
        # A grouped envelope never falls through to an ordinary review, even
        # when the request or its configured reply is unusable.
        if group is _INVALID_GROUP:
            event.update(
                kind="infer_reassessment",
                packet={"unsupported": True},
            )
            result = _unsupported_group_response()
        elif group is not None:
            event.update(
                kind="infer_reassessment",
                packet={
                    "head_sha": group["head_sha"],
                    "base_sha": group["base_sha"],
                    "group_sha256": group["group_sha256"],
                    "finding_paths": list(group["finding_paths"]),
                    "required_paths": list(group["required_paths"]),
                    "literal_patches": dict(group["literal_patches"]),
                },
            )
            result = _group_reassessment_response(scenario, group)
        elif reassessment is not None:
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
            targets = _review_targets(prompt)
            result = {
                "summary": "Reviewed the inventory changes.",
                "comments": [
                    f for f in scenario.get("findings", []) if f["path"] in targets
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
