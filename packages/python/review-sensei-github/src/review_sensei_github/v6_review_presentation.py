"""Display the v6 analysis separately from a native GitHub approval."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.presentation import (
    escape_markdown_label,
    humanize_lens,
    sanitize_finding_markdown,
)
from review_sensei.validation import DEFAULT_REVIEW_LIMITS

from .v6_finding_history import PriorFinding

# An optional field on new envelopes. The stored overview also identifies
# the inline display format to reproduce when verifying a receipted review.
GITHUB_OVERVIEW_V1 = "github_overview_v1"

_REVIEW_STATUS_HEADINGS = {
    "partial": "◐ Partial review",
    "incomplete": "⏸️ Incomplete review",
    "summary-only": "ℹ️ Summary only",
}


def github_review_body(overview: str, review_body: str, guidance: str = "") -> str:
    sections = [overview]
    if guidance:
        sections.append(guidance)
    # The shared Markdown writer escapes headings in provider prose. Its first
    # level-three heading starts the classified rows, including carried findings.
    # Reorder the visible sections only after exact saved-row placement is done.
    notes, heading, findings = review_body.partition("\n\n### ")
    if heading:
        sections.extend(["### " + findings, "### Review notes"])
    sections.append(notes)
    return "\n\n".join(sections)


def _finding_counts(fixes: int, decisions: int, optional: int = 0) -> str:
    labels = (
        (fixes, "required fix", "required fixes"),
        (decisions, "required decision", "required decisions"),
        (optional, "optional finding", "optional findings"),
    )
    return (
        " · ".join(f"{n} {one if n == 1 else many}" for n, one, many in labels if n)
        or "0 findings"
    )


def render_review_overview(
    result: ReviewResult,
    carried: Sequence[PriorFinding],
    inventory: Sequence[Mapping[str, Any]],
    *,
    advisory: bool,
) -> str:
    fixes = sum(c.blocks_approval for c in result.comments)
    decisions = sum(c.needs_human and not c.blocks_approval for c in result.comments)
    optional = len(result.comments) - fixes - decisions
    prior_fixes = sum(f.blocks_approval for f in carried)
    prior_decisions = sum(f.needs_human and not f.blocks_approval for f in carried)
    verdict = result.review_verdict
    outside_selection = []
    if verdict and getattr(verdict, "unselected_blocking_defect", False):
        outside_selection.append("required fixes")
    if verdict and getattr(verdict, "unselected_human_decision", False):
        outside_selection.append("required decisions")
    uncertain = any(f.state == "uncertain" for f in result.finding_lifecycles)
    if result.persistence_status == "capacity-exceeded":
        status = "⏸️ Approval withheld"
    elif result.review_status != "complete":
        status = _REVIEW_STATUS_HEADINGS.get(
            result.review_status, "⏸️ Incomplete review"
        )
    elif advisory:
        status = "ℹ️ Advisory review"
    elif (
        fixes
        or decisions
        or prior_fixes
        or prior_decisions
        or outside_selection
        or uncertain
    ):
        status = "⚠️ Action needed"
    else:
        status = "ℹ️ Analysis complete"

    lines = [
        f"## {status} · ReviewSensei",
        f"**Reported here** · {_finding_counts(fixes, decisions, optional)}",
    ]
    if advisory:
        lines.append("Merge enforcement is disabled for this review.")
    if prior_fixes or prior_decisions:
        lines.append(
            f"**Carried forward** · {_finding_counts(prior_fixes, prior_decisions)}"
        )
    if outside_selection:
        lines.append(
            "**Outside the displayed findings** · " + " and ".join(outside_selection)
        )
    if uncertain:
        lines.append("A finding still needs verification.")
    gaps = {
        row["path"]
        for row in inventory
        if isinstance(row.get("path"), str)
        and row.get("disposition") in ("partial_text", "unsupported", "binary")
    }
    if gaps:
        noun = "file" if len(gaps) == 1 else "files"
        lines.append(f"**Coverage** · {len(gaps)} {noun} with unreviewed changes")
    return "\n\n".join(lines)


def _inline_label(value: str) -> str:
    return sanitize_finding_markdown(escape_markdown_label(value))


def render_inline_finding(comment: ReviewComment, suffix: str, *, styled: bool) -> str:
    """Keep the original marker bytes and placement at the native UTF-8 limit."""
    body = comment.body.replace("<!-- reviewsensei:", "&lt;!-- reviewsensei:")
    original = body + suffix
    if (
        not styled
        or len(original.encode("utf-8")) > DEFAULT_REVIEW_LIMITS.max_comment_body_bytes
    ):
        return original
    if comment.blocks_approval:
        label = "🔧 **Required fix**"
    elif comment.needs_human:
        label = "💬 **Required decision**"
    else:
        label = "ℹ️ **Optional finding**"
    if comment.severity:
        label += f" · {_inline_label(comment.severity)} severity"
    if comment.blocks_approval and comment.needs_human:
        label += " · Needs a human decision"
    detail = sanitize_finding_markdown(body, literal_malformed_fences=True)
    parts = [label]
    title = humanize_lens(comment.defect_kind or "")
    if title and title.lower() != "unknown":
        parts.append(f"**{_inline_label(title)}**")
    else:
        # Promote a short plain opening paragraph. Keep lists, code and other
        # Markdown intact when the author has already structured the finding.
        # `.isalpha()` covers Unicode letters while skipping numbered lists ("1. ...").
        first, separator, rest = detail.partition("\n\n")
        if (
            first[:1].isalpha()
            and len(first) <= 120
            and not any(c in first for c in "\n*`[]_<>~\\")
        ):
            detail = f"**{first}**{separator}{rest}"
    parts.append(detail)
    if comment.evidence_id:
        parts.append(f"**Evidence** · {_inline_label(comment.evidence_id)}")
    rendered = "\n\n".join(parts) + suffix
    return (
        rendered
        if len(rendered.encode("utf-8")) <= DEFAULT_REVIEW_LIMITS.max_comment_body_bytes
        else original
    )
