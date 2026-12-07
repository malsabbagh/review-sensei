"""Head- and claim-bound exception verdicts; a valid hash is not a proof.

No raw claim, source, verifier prose or model response belongs in a receipt.
The initial supported proof class is deliberately small: a literal return on a
single, anchored Python statement. Claims about callers, absence, all paths or
a whole function require another independently checkable scope contract.
"""

from __future__ import annotations

import ast
import hashlib
import re
from collections.abc import Mapping, Sequence
from typing import Any

from .decision_diagnostics import DecisionReason
from .decision_provider import digest, sha256
from .errors import ReviewInputError
from .human_assessment import finding_instance_fingerprint
from .models import ReviewComment
from .review_decision_evidence import KINDS, PinnedEvidenceExcerpt, safe_source_path

DISPATCH_STATES = frozenset({"never_sent", "possibly_accepted", "completed"})
SETTLEMENTS = frozenset(
    {"supported_blocker", "same_as_open", "disproven_verified", "needs_human"}
)
STOP_REASONS = frozenset(
    {
        "confirmed_defect",
        "incomplete_evidence",
        "unverified_claim_scope",
        "no_new_evidence",
        "duplicate_ambiguity",
        "policy_judgment",
        "budget_exhausted",
        "deadline_exceeded",
        "ambiguous_dispatch",
        "unprocessed",
        "disproven",
        "linked_open",
        "optional_abstention",
        "optional_supported",
    }
)
EXTENSION_KEYS = frozenset(
    {
        "dispatch_state",
        "dispatch_reason",
        "attempt_ids",
        "claim_digest",
        "settlement",
        "reason",
        "settled_at_round",
        "excerpts",
        "proof",
        "optional_by_policy",
        "open_thread_id",
    }
)
_HEAD = re.compile(r"[0-9a-f]{40}\Z")
_REF = frozenset(
    {"head_sha", "path", "start_line", "end_line", "symbol_id", "kind", "sha256"}
)
# Closed grammar, not a prose heuristic: never reinterpret an open-ended finding
# as local merely because it contains a local phrase or has an inline anchor.
_LOCAL_RETURN = re.compile(
    r"(?:(?:this|the) (?:anchored |highlighted )?(?:return statement|statement|line)|"
    r"this (?:return|line of code)) (?:always |unconditionally )?returns "
    r"(None|True|False|[+-]?(?:0|[1-9][0-9]{0,8}))\.?\Z",
    re.IGNORECASE | re.ASCII,
)
_RETURN_SYNTAX = re.compile(
    r"return(?:[ \t]+(?:None|True|False|[+-]?[0-9]{1,9}))?[ \t]*(?:#[^\r\n]*)?\Z"
)


def is_head(value: object) -> bool:
    return isinstance(value, str) and _HEAD.fullmatch(value) is not None


def initialize_exception_record(
    record: dict, comment: ReviewComment, *, finding_classification: str | None = None
) -> None:
    record.update(
        dispatch_state="never_sent",
        dispatch_reason=None,
        attempt_ids=[],
        claim_digest=finding_instance_fingerprint(comment),
        settlement="needs_human",
        reason="unprocessed",
        settled_at_round=0,
        excerpts=[],
        proof=None,
        open_thread_id=None,
        # Explicitly missing original proposal or missing runtime admission is
        # not certified optional. Never use a severity fallback or body label.
        optional_by_policy=(
            finding_classification == "validated-inputs-v1"
            and comment.blocking is not None
            and comment.effective_blocking is False
            and comment.needs_human is False
        ),
    )


def record_dispatch(
    record: dict, request_digest: str | None, state: str, reason: str | None = None
) -> None:
    if state not in DISPATCH_STATES or (
        reason is not None and reason not in {r.value for r in DecisionReason}
    ):
        raise ReviewInputError("invalid decision dispatch accounting")
    if request_digest is not None and state != "never_sent":
        if (
            not sha256(request_digest)
            or request_digest in record["attempt_ids"]
            or len(record["attempt_ids"]) >= 4
        ):
            raise ReviewInputError("repeated or unbound decision attempt")
        record["attempt_ids"].append(request_digest)
    # A denied *new* hop doesn't un-send an earlier completed assessment.
    if state == "never_sent" and record["dispatch_state"] != "never_sent":
        return
    record["dispatch_state"] = state
    record["dispatch_reason"] = reason


def _literal(s: str) -> tuple[str, object]:
    if s.lower() in {"none", "true", "false"}:
        return ("singleton", s.lower())
    return ("integer", int(s))


def _local_witness(
    comment: ReviewComment, refs: Sequence[PinnedEvidenceExcerpt]
) -> PinnedEvidenceExcerpt | None:
    claim = _LOCAL_RETURN.fullmatch(comment.body.strip())
    if (
        not claim
        or comment.side != "RIGHT"
        or not comment.line
        or not comment.path.endswith(".py")
    ):
        return None
    expected = _literal(claim.group(1))
    for ref in refs:
        if (
            ref.path != comment.path
            or not ref.start_line <= comment.line <= ref.end_line
        ):
            continue
        # Parse a *pinned prefix starting at line 1*. Parsing a loose line
        # (or dedenting a hunk) could mistake a triple-quoted string or a
        # continued expression for executing code. Only a direct, unconditional
        # return in a normal function qualifies; try/finally, generators,
        # decorators and conditional paths require a different proof class.
        if ref.start_line != 1:
            continue
        line = ref.text.split("\n")[comment.line - 1].strip(" \t\r")
        if not _RETURN_SYNTAX.fullmatch(line):
            continue
        try:
            tree = ast.parse(ref.text)
        except (SyntaxError, ValueError, RecursionError):
            continue
        statements = [
            stmt
            for fn in tree.body
            if isinstance(fn, ast.FunctionDef)
            and not fn.decorator_list
            and len(fn.body) == 1
            for stmt in fn.body
            if isinstance(stmt, ast.Return)
            and stmt.lineno == comment.line == stmt.end_lineno
        ]
        if len(statements) != 1:
            continue
        expr = statements[0].value
        if expr is None:
            actual = _literal("None")
        elif isinstance(expr, ast.Constant) and (
            expr.value is None or type(expr.value) in {bool, int}
        ):
            actual = _literal(str(expr.value))
        elif (
            isinstance(expr, ast.UnaryOp)
            and isinstance(expr.op, (ast.UAdd, ast.USub))
            and isinstance(expr.operand, ast.Constant)
            and type(expr.operand.value) is int
        ):
            val = expr.operand.value
            actual = _literal(str(-val if isinstance(expr.op, ast.USub) else val))
        else:
            continue
        if actual == expected:
            continue
        return ref
    return None


def verify_claim_answer(
    answer: object,
    comment: ReviewComment,
    *,
    head_sha: str,
    refs: Sequence[PinnedEvidenceExcerpt],
    clef_evidence: str | None,
) -> dict | None:
    """Authenticate exact witness selection *and* test the claimed contradiction.

    A verifier must decide logic and scope separately. Only a host-established
    range that contains the contradictory statement can qualify. It cannot
    assign itself broader scope (e.g. extrapolate to all callers).
    """
    if (
        clef_evidence != "contradicted"
        or not is_head(head_sha)
        or not isinstance(answer, dict)
        or set(answer)
        != {
            "outcome",
            "claim_digest",
            "quantifier",
            "path_check",
            "scope_check",
            "witness_ids",
        }
        or answer["outcome"] != "contradicted"
        or answer["quantifier"] != "single_statement"
        or answer["path_check"] != "contradiction_established"
        or answer["scope_check"] != "complete"
        or answer["claim_digest"] != finding_instance_fingerprint(comment)
        or not isinstance(answer["witness_ids"], list)
        or len(answer["witness_ids"]) != 1
    ):
        return None
    wanted = answer["witness_ids"][0]
    if not sha256(wanted):
        return None
    verified = [
        ref
        for ref in refs
        if ref.head_sha == head_sha
        and digest(ref.provenance()) == wanted
        and hashlib.sha256(ref.text.encode("utf-8")).hexdigest() == ref.sha256
    ]
    if not verified or _local_witness(comment, verified) is None:
        return None
    return {
        "version": "literal-return-contradiction-v1",
        "head_sha": head_sha,
        "claim_digest": answer["claim_digest"],
        "quantifier": "single_statement",
        "path_check": "contradiction_established",
        "scope_check": "complete",
        "witness_ids": [wanted],
    }


def valid_excerpt_metadata(ref: object, *, head_sha: str) -> bool:
    return bool(
        isinstance(ref, dict)
        and set(ref) == _REF
        and is_head(head_sha)
        and ref["head_sha"] == head_sha
        and isinstance(ref["path"], str)
        and safe_source_path(ref["path"])
        and isinstance(ref["kind"], str)
        and ref["kind"] in KINDS
        and sha256(ref["sha256"])
        and type(ref["start_line"]) is int
        and type(ref["end_line"]) is int
        and 1 <= ref["start_line"] <= ref["end_line"] < 2**31
        and (
            ref["symbol_id"] is None
            or (
                isinstance(ref["symbol_id"], str)
                and re.fullmatch(r"[\w.$:#-]{1,256}", ref["symbol_id"])
            )
        )
    )


def proof_binds_record(record: Mapping[str, Any], head_sha: str) -> bool:
    proof = record.get("proof")
    if not isinstance(proof, Mapping) or set(proof) != {
        "version",
        "head_sha",
        "claim_digest",
        "quantifier",
        "path_check",
        "scope_check",
        "witness_ids",
    }:
        return False
    wids = proof["witness_ids"]
    return bool(
        proof["version"] == "literal-return-contradiction-v1"
        and is_head(head_sha)
        and proof["head_sha"] == head_sha
        and sha256(proof["claim_digest"])
        and proof["claim_digest"] == record.get("claim_digest")
        and proof["quantifier"] == "single_statement"
        and proof["path_check"] == "contradiction_established"
        and proof["scope_check"] == "complete"
        and isinstance(wids, list)
        and len(wids) == 1
        and sha256(wids[0])
        and isinstance(record.get("excerpts"), list)
        and len(record["excerpts"]) <= 19
        and all(
            valid_excerpt_metadata(ref, head_sha=head_sha) for ref in record["excerpts"]
        )
        and any(digest(ref) == wids[0] for ref in record["excerpts"])
        and record.get("dispatch_state") == "completed"
        and isinstance(record.get("assessments"), Mapping)
        and record["assessments"].get("evidence") == "contradicted"
        and record.get("verification") == "contradicted"
    )


def verified_fresh_settlement(
    record: Mapping[str, Any], comment: ReviewComment, *, head_sha: str
) -> bool:
    """Consume a runtime-produced or PR-authenticated receipt only, never PR text."""
    return bool(
        record.get("settlement") == "disproven_verified"
        and record.get("reason") == "disproven"
        and record.get("claim_digest") == finding_instance_fingerprint(comment)
        and proof_binds_record(record, head_sha)
        and comment.side == "RIGHT"
        and comment.line is not None
        and _LOCAL_RETURN.fullmatch(comment.body.strip())
        and any(
            ref["path"] == comment.path
            and ref["start_line"] == 1
            and ref["start_line"] <= comment.line <= ref["end_line"]
            and digest(ref) in record["proof"]["witness_ids"]
            for ref in record["excerpts"]
        )
    )


def validate_exception_record(row: dict, head_sha: str) -> None:
    state = row["dispatch_state"]
    attempts, refs = row["attempt_ids"], row["excerpts"]
    if (
        not isinstance(state, str)
        or state not in DISPATCH_STATES
        or not isinstance(row["settlement"], str)
        or row["settlement"] not in SETTLEMENTS
        or not isinstance(row["reason"], str)
        or row["reason"] not in STOP_REASONS
        or not sha256(row["claim_digest"])
        or type(row["optional_by_policy"]) is not bool
        or (
            row["dispatch_reason"] is not None
            and (
                not isinstance(row["dispatch_reason"], str)
                or row["dispatch_reason"] not in {r.value for r in DecisionReason}
            )
        )
        or type(row["settled_at_round"]) is not int
        or not 0 <= row["settled_at_round"] <= 3
        or not isinstance(attempts, list)
        or len(attempts) > 4
        or any(not sha256(a) for a in attempts)
        or len(attempts) != len(set(attempts))
        or bool(attempts) != (state != "never_sent")
        or (
            state != "completed"
            and (row["assessments"] or row["status"] != "unprocessed")
        )
        or (
            state == "completed"
            and row["dispatch_reason"] is None
            and (not row["assessments"] or row["status"] != "assessed")
        )
        or (
            state == "completed"
            and row["dispatch_reason"] is not None
            and (row["dispatch_reason"] != "refusal" or row["assessments"])
        )
        or (state == "possibly_accepted" and row["dispatch_reason"] is None)
        or not isinstance(refs, list)
        or len(refs) > 19
        or any(not valid_excerpt_metadata(ref, head_sha=head_sha) for ref in refs)
        or len({digest(ref) for ref in refs}) != len(refs)
    ):
        raise ReviewInputError("invalid exception settlement provenance")
    if (
        (
            row["settlement"] == "disproven_verified"
            and (row["reason"] != "disproven" or not proof_binds_record(row, head_sha))
        )
        or (row["settlement"] != "disproven_verified" and row["proof"] is not None)
        or (
            row["settlement"] == "same_as_open"
            and not (
                row["reason"] == "linked_open"
                and state == "completed"
                and row["dispatch_reason"] is None
                and row["assessments"].get("duplicate") == "same_concern"
                and row["suspected_duplicate"] is True
                and isinstance(row["open_thread_id"], str)
                and re.fullmatch(r"[A-Za-z0-9_=-]{1,256}", row["open_thread_id"])
            )
        )
        or (row["settlement"] != "same_as_open" and row["open_thread_id"] is not None)
        or (
            row["settlement"] == "supported_blocker"
            and (
                row["reason"] != "confirmed_defect"
                or row["assessments"].get("evidence") != "supported"
                or state != "completed"
            )
        )
        or (
            row["reason"] in {"optional_abstention", "optional_supported"}
            and not row["optional_by_policy"]
        )
    ):
        raise ReviewInputError("invalid exception verdict evidence")


def link_existing_open_record(record: dict, thread_id: str) -> bool:
    """Annotate a completed duplication assessment, never clear its obligation.

    The host owns the authenticated one-to-one open-thread association and
    must refuse ambiguous/moved/closed/stale links before calling.
    """
    if (
        not isinstance(thread_id, str)
        or not re.fullmatch(r"[A-Za-z0-9_=-]{1,256}", thread_id)
        or record.get("dispatch_state") != "completed"
        or record.get("dispatch_reason") is not None
        or not isinstance(record.get("assessments"), Mapping)
        or record["assessments"].get("duplicate") != "same_concern"
        or record["assessments"].get("next") == "human_review"
        or record.get("proof") is not None
        or record.get("open_thread_id") not in (None, thread_id)
    ):
        return False
    record.update(
        settlement="same_as_open",
        reason="linked_open",
        open_thread_id=thread_id,
        suspected_duplicate=True,
        action="human_review",
    )
    return True
