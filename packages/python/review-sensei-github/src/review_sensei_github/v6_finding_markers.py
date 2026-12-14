"""Finding and eligibility marker helpers for ReviewSensei v6."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from typing import Any

from review_sensei.bounded_evidence import canonical_bytes
from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.errors import EvidenceBudgetExhausted, ReviewInputError
from review_sensei.human_assessment import (
    finding_instance_fingerprint,
)
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.validation import validate_bounded_text

from .approval import ReviewApprovalEligibility
from .errors import GitHubPublicationError

FINDING_MARKER_PREFIX = "<!-- reviewsensei:finding:v1"
FINDING_MARKER_PREFIX_V2 = "<!-- reviewsensei:finding:v2"
FINDING_INSTANCE_MARKER_PREFIX = "<!-- reviewsensei:instance:v1"
APPROVAL_ELIGIBILITY_MARKER_PREFIX = "<!-- reviewsensei:eligibility:v1"
MAX_PUBLISHED_REVIEW_BODY_BYTES = 65_536

_FINDING_INSTANCE_RE = re.compile(
    re.escape(FINDING_INSTANCE_MARKER_PREFIX)
    + r" instance=(?P<instance>[a-f0-9]{64}) concern=(?P<concern>[a-f0-9]{64}) -->"
)
_FINDING_MARKER_RE = re.compile(
    r"<!-- reviewsensei:finding:v1 repo=(?P<repository_id>[1-9][0-9]*) "
    r"pr=(?P<pull_request>[1-9][0-9]*) head=(?P<head_sha>[a-f0-9]{40}) "
    r"base=(?P<base_sha>[a-f0-9]{40}) result=(?P<result>[a-f0-9]{64}) "
    r"blocking=(?P<blocking>true|false) -->"
)
_FINDING_MARKER_V2_RE = re.compile(
    r"<!-- reviewsensei:finding:v2 repo=(?P<repository_id>[1-9][0-9]*) "
    r"pr=(?P<pull_request>[1-9][0-9]*) head=(?P<head_sha>[a-f0-9]{40}) "
    r"base=(?P<base_sha>[a-f0-9]{40}) fingerprint=(?P<fingerprint>[a-f0-9]{64}) "
    r"state=(?P<state>new|still-present|fixed|outdated|uncertain) "
    r"blocking=(?P<blocking>true|false)(?: human=(?P<human>true|false))? -->"
)
_APPROVAL_ELIGIBILITY_RE = re.compile(
    re.escape(APPROVAL_ELIGIBILITY_MARKER_PREFIX)
    + r" (?P<payload>[A-Za-z0-9_-]+={0,2}) -->"
)


def review_result_digest(result: ReviewResult) -> str:
    """Bind content and the logical attempt, excluding mutable recovery state."""

    canonical = json.dumps(
        {
            "domain": "reviewsensei:transaction-publication:v1",
            "transaction_id": result.transaction.transaction_id,
            "result_content_sha256": result.content_digest(),
        }
        if result.transaction is not None
        else result.to_dict(),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def finding_marker(
    *,
    repository_id: int,
    pull_request: int,
    head_sha: str,
    base_sha: str,
    result: ReviewResult,
    blocking: bool,
    fingerprint: str | None = None,
    state: str | None = None,
    needs_human: bool = False,
) -> str:
    """Bind one inline finding's approval classification to this review head."""

    if fingerprint is not None:
        lifecycle_state = state or "new"
        human = " human=true" if needs_human else ""
        return (
            f"{FINDING_MARKER_PREFIX_V2} repo={repository_id} pr={pull_request} "
            f"head={head_sha} base={base_sha} fingerprint={fingerprint} "
            f"state={lifecycle_state} blocking={'true' if blocking else 'false'}"
            f"{human} -->"
        )
    return (
        f"{FINDING_MARKER_PREFIX} repo={repository_id} pr={pull_request} "
        f"head={head_sha} base={base_sha} result={review_result_digest(result)} "
        f"blocking={'true' if blocking else 'false'} -->"
    )


def finding_fingerprint_from_body(body: object) -> str | None:
    """Return a stable finding fingerprint from an App-authored root, if present."""

    if not isinstance(body, str):
        return None
    match = _FINDING_MARKER_V2_RE.search(body)
    if match is None:
        return None
    return match.group("fingerprint")


def finding_instance_marker(comment: ReviewComment) -> str:
    """Bind display/target identity separately from the unchanged concern marker."""
    return (
        f"{FINDING_INSTANCE_MARKER_PREFIX} instance={finding_instance_fingerprint(comment)} "
        f"concern={finding_lifecycle_for_comment(comment).fingerprint} -->"
    )


def finding_instance_from_body(body: object) -> str | None:
    if not isinstance(body, str) or body.count(FINDING_INSTANCE_MARKER_PREFIX) != 1:
        return None
    match = _FINDING_INSTANCE_RE.search(body)
    if match is None or match.group("concern") != finding_fingerprint_from_body(body):
        return None
    return match.group("instance")


def finding_publication_scope(
    body: object,
) -> tuple[int, int, str, str, bool, bool | None] | None:
    """Return repo, pull request, head, base, blocking, and human classification.

    ``None`` means the body has no recognizable finding marker. A parsed marker
    for another head is still returned so the caller can tell that scope apart
    from an unreadable root.
    """

    if not isinstance(body, str):
        return None
    match = _FINDING_MARKER_V2_RE.search(body)
    if match is None:
        match = _FINDING_MARKER_RE.search(body)
    if match is None:
        return None
    human = match.groupdict().get("human")
    return (
        int(match.group("repository_id")),
        int(match.group("pull_request")),
        match.group("head_sha"),
        match.group("base_sha"),
        match.group("blocking") == "true",
        None if human is None else human == "true",
    )


def approval_eligibility_marker(eligibility: ReviewApprovalEligibility) -> str:
    """Encode one eligibility document as a hidden, bounded review-body marker."""

    if not isinstance(eligibility, ReviewApprovalEligibility):
        raise GitHubPublicationError("approval eligibility is invalid")
    canonical = json.dumps(
        eligibility.to_dict(),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    payload = base64.urlsafe_b64encode(canonical.encode("utf-8")).decode("ascii")
    marker = f"{APPROVAL_ELIGIBILITY_MARKER_PREFIX} {payload} -->"
    try:
        validate_bounded_text(
            marker,
            MAX_PUBLISHED_REVIEW_BODY_BYTES,
            label="approval eligibility marker",
            allow_empty=False,
        )
    except ReviewInputError as exc:
        raise GitHubPublicationError(
            "approval eligibility exceeds the configured publication limit"
        ) from exc
    return marker


def approval_eligibility_from_body(
    body: object,
    *,
    human_inventory_reader: Any = None,
    partition_reader: Any = None,
    expected_context: Any = None,
    visible_reader: Any = None,
    native_union_reader: Any = None,
) -> ReviewApprovalEligibility | None:
    """Read back one persisted eligibility document, failing closed to ``None``.

    A missing, unreadable, or malformed document returns ``None``: every caller
    withholds approval rather than inferring eligibility from a partial read.
    """

    if not isinstance(body, str) or body.count(APPROVAL_ELIGIBILITY_MARKER_PREFIX) != 1:
        return None
    match = _APPROVAL_ELIGIBILITY_RE.search(body)
    if match is None:
        return None
    payload = match.group("payload").rstrip("=")
    try:
        raw = base64.urlsafe_b64decode(
            (payload + "=" * (-len(payload) % 4)).encode("ascii")
        )
        document = json.loads(raw.decode("utf-8"))
        if (
            isinstance(document, dict)
            and document.get("schema_version") == "8"
            and raw != canonical_bytes(document)
        ):
            return None
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return None
    try:
        return ReviewApprovalEligibility.from_dict(
            document,
            human_inventory_reader=human_inventory_reader,
            partition_reader=partition_reader,
            expected_context=expected_context,
            visible_reader=visible_reader,
            native_union_reader=native_union_reader,
        )
    except EvidenceBudgetExhausted:
        raise
    except ReviewInputError:
        return None


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
