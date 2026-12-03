"""Explicit v6 selection of one current human-assessment finding."""

from __future__ import annotations

import re
from dataclasses import dataclass

from review_sensei.errors import ReviewInputError
from review_sensei.human_assessment import MAX_HUMAN_SOURCE_BYTES
from review_sensei.validation import validate_bounded_text

from .v6_finding_history import carried_forward_target, parse_carried_forward_findings
from .v6_finding_targets import FindingTarget, FindingTargets
from .v6_fresh_analysis import (
    require_classified_review_findings,
    restore_v6_finding,
    v6_review_envelope_from_payloads,
)
from .v6_recovery_ledger import UnresolvedResultRecord, canonical_sha256

_PREFIX = re.compile(
    r"(?ai)\A@(?:reviewsensei|sensei)[ \t]+reassess[ \t]+finding(?=\s|\Z)"
)
_HEADER = re.compile(
    r"(?ai)@(?:reviewsensei|sensei)[ \t]+reassess[ \t]+finding[ \t]+"
    r"(RS-[0-9a-f]{6,64}|[0-9a-f]{64})[ \t]+commit[ \t]+([0-9a-f]{40})[ \t]*"
)


def _refuse(diagnostic: str) -> ReviewInputError:
    return ReviewInputError(
        f"Targeted reassessment withheld ({diagnostic}).", diagnostic=diagnostic
    )


@dataclass(frozen=True)
class V6ReassessmentTarget:
    reference: str
    head_sha: str

    @classmethod
    def parse(cls, body: str) -> tuple[V6ReassessmentTarget, str] | None:
        """Reserve the first-line command; malformed requests never become chat."""
        if _PREFIX.match(body) is None:
            return None
        first, _, explanation = body.partition("\n")
        match = _HEADER.fullmatch(first.removesuffix("\r"))
        if match is None or not explanation.strip():
            raise _refuse("v6_reassessment_target_request_invalid")
        try:
            validate_bounded_text(
                body, MAX_HUMAN_SOURCE_BYTES, label="targeted source", allow_empty=False
            )
        except ReviewInputError:
            raise _refuse("v6_reassessment_target_request_invalid") from None
        return cls(match[1].lower(), match[2].lower()), explanation

    def match(
        self,
        record: UnresolvedResultRecord | None,
        *,
        base_sha: str | None,
        pending: tuple[str, ...],
    ) -> str:
        """Resolve display IDs against the complete review, not a pending subset."""
        if (
            record is None
            or self.head_sha != record.pr_head_sha
            or base_sha is None
            or f"v6:base_sha:{base_sha}" not in record.required_evidence_digests
        ):
            raise _refuse("v6_reassessment_target_inventory_unverified")
        try:
            envelope = v6_review_envelope_from_payloads(record.findings_payload)
            if envelope is None or envelope.get("review_status") not in (
                "complete",
                "partial",
            ):
                raise _refuse("v6_reassessment_target_inventory_unverified")
            require_classified_review_findings(envelope)
            targets = FindingTargets(
                [
                    FindingTarget.for_comment(restore_v6_finding(row))
                    for row in envelope["findings"]
                ]
                + [
                    carried_forward_target(finding, raw)
                    for finding, raw in parse_carried_forward_findings(
                        envelope.get("carried_forward_findings")
                    )
                ]
            )
        except (ReviewInputError, TypeError):
            raise _refuse("v6_reassessment_target_inventory_unverified") from None
        prefix = self.reference.removeprefix("rs-")
        matches = targets.matching_prefix(prefix, displayed=True)
        if len(matches) > 1:
            raise _refuse("v6_reassessment_target_ambiguous")
        if len(prefix) == 64:
            # Only a full instance is an exact target, not its lifecycle alias.
            matches &= {prefix}
        if not matches or not matches.issubset(pending):
            raise _refuse("v6_reassessment_target_not_pending")
        return next(iter(matches))


def v6_reassessment_authority(record: UnresolvedResultRecord) -> str:
    """Bind a selected assessment to a particular immutable review operation."""
    return canonical_sha256(
        [record.operation_id, record.pr_head_sha, record.payload_sha256]
    )
