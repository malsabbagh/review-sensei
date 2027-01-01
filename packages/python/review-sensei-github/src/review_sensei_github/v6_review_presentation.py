"""Display the v6 analysis separately from a native GitHub approval."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from collections.abc import Mapping, Sequence
from enum import Enum
from typing import Any

from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.presentation import (
    escape_markdown_label,
    humanize_lens,
    render_markdown_finding,
    sanitize_finding_markdown,
)
from review_sensei.validation import DEFAULT_REVIEW_LIMITS

from .v6_exception_escalation import exception_summary
from .v6_finding_history import (
    PriorFinding,
    carried_forward_labels,
    carried_forward_origin,
    parse_carried_forward_findings,
)


class ReviewStyle(Enum):
    """The saved overview selects the exact native format for publication and replay."""

    PLAIN = ""
    OVERVIEW = "github_overview_v1"
    METADATA = "github_overview_v2"
    STRUCTURED = "github_overview_v3"

    @property
    def uses_metadata_icons(self) -> bool:
        return self in (ReviewStyle.METADATA, ReviewStyle.STRUCTURED)

    @classmethod
    def from_envelope(cls, envelope: Mapping[str, Any]) -> ReviewStyle:
        for style in (cls.STRUCTURED, cls.METADATA, cls.OVERVIEW):
            if isinstance(envelope.get(style.value), str):
                return style
        return cls.PLAIN


# The renderer escapes heading and label syntax in prose, but preserves bold
# paragraphs. Only a full bold location followed by the writer's classification
# paragraph starts a finding. Section headings can also separate saved content.
_SECTION_BREAK = (
    r"\n\n(?=#{3,4} [^\n]+(?:\n\n|\Z)|"
    r"\*\*[^\n]+\*\*\n\n\[(?:%s)\](?: \[[^\n]*\])?\n\n)"
)
PLAIN_SECTION_BREAK = re.compile(
    _SECTION_BREAK % "required fix|required decision|optional"
)
ICON_SECTION_BREAK = re.compile(
    _SECTION_BREAK % "🔧 required fix|💬 required decision|ℹ️ optional"
)


_REVIEW_STATUS_HEADINGS = {
    "partial": "◐ Partial review",
    "incomplete": "⏸️ Incomplete review",
    "summary-only": "ℹ️ Summary only",
}


_SEVERITY_ICONS = {"critical": "🚨", "high": "🟠", "medium": "🟡", "low": "🔵"}
_LENS_ICONS = {
    "correctness": "🎯",
    "security": "🛡️",
    "architecture": "🏛️",
    "maintainability": "🧰",
    "tests": "🧪",
}
_EFFORT_ICONS = {
    "trivial": "🪶",
    "small": "🔹",
    "moderate": "🔶",
    "large": "🏗️",
    "unknown": "❔",
}


def _disposition(comment: ReviewComment, *, inline: bool) -> str:
    if comment.blocks_approval:
        return "🔧 **Required fix**" if inline else "🔧 required fix"
    if comment.needs_human:
        return "💬 **Required decision**" if inline else "💬 required decision"
    return "ℹ️ **Optional finding**" if inline else "ℹ️ optional"


def _metadata(comment: ReviewComment, *, inline: bool = False) -> str:
    parts = [_disposition(comment, inline=inline)]
    if comment.severity:
        severity = comment.severity.lower()
        value = _inline_label(severity)
        label = f"{value} severity" if inline else f"severity: {value}"
        parts.append(f"{_SEVERITY_ICONS.get(severity, '📊')} {label}")
    if comment.category:
        lens = humanize_lens(comment.category) or comment.category
        parts.append(
            f"{_LENS_ICONS.get(comment.category.lower(), '🔍')} lens: {_inline_label(lens)}"
        )
    if comment.fix_effort:
        effort = comment.fix_effort.lower()
        parts.append(
            f"{_EFFORT_ICONS.get(effort, '📐')} effort: {_inline_label(effort)}"
        )
    if comment.blocks_approval and comment.needs_human:
        parts.append("💬 Needs a human decision" if inline else "💬 needs human")
    return " · ".join(parts) if inline else " ".join(f"[{part}]" for part in parts)


def _with_labels(row: str, labels: str) -> str:
    location, _, detail = row.split("\n\n", 2)
    return f"{location}\n\n{labels}\n\n{detail}"


def github_markdown_finding(comment: ReviewComment) -> str:
    return _with_labels(render_markdown_finding(comment), _metadata(comment))


_CARRIED_ID = re.compile(r"^\*\*RS-[0-9A-F]{6,64} — ")


def _decorate_saved_rows(review_body: str, envelope: Mapping[str, Any]) -> str:
    # Placement uses the saved analysis Markdown. Decorate whole writer rows
    # only at the GitHub sink.
    current_labels: dict[str, deque[str]] = defaultdict(deque)
    findings = envelope.get("findings")
    if isinstance(findings, (list, tuple)):
        for data in findings:
            if not isinstance(data, Mapping):
                continue
            try:
                finding = ReviewComment(**data)
            except (ReviewInputError, TypeError):
                continue
            current_labels[render_markdown_finding(finding).rstrip()].append(
                _metadata(finding)
            )

    carried_labels = {}
    for prior, _ in parse_carried_forward_findings(
        envelope.get("carried_forward_findings")
    ):
        row = _with_labels(
            render_markdown_finding(prior.comment), carried_forward_labels(prior)
        )
        carried_labels[row.rstrip()] = (
            f"{_metadata(prior.comment)} [↪️ {carried_forward_origin(prior)}]"
        )

    sections = PLAIN_SECTION_BREAK.split(review_body)
    for i, section in enumerate(sections):
        key = section.rstrip()
        if candidates := current_labels.get(key):
            sections[i] = _with_labels(section, candidates.popleft())
        elif _CARRIED_ID.match(key):
            # The carried writer includes the RS-id inside its bold location.
            if labels := carried_labels.get(_CARRIED_ID.sub("**", key, count=1)):
                sections[i] = _with_labels(section, labels)
    return "\n\n".join(sections)


_REVIEW_NOTES_PREVIEW_CHARS = 600
_REVIEW_NOTES_WORD_PREVIEW_CHARS = 500
_CLOSING_DETAILS_RE = re.compile(r"</details", re.IGNORECASE)
_ANY_FENCE_DELIMITER_RE = re.compile(r"`{3,}|~{3,}")
_CONTAINER_FENCE_OPEN_RE = re.compile(
    r"^(?P<prefix> *(?:(?:>|[-+*]|\d{1,9}[.)]) +)*)(?P<fence>`{3,}|~{3,})(?P<info>.*)$"
)
_GUIDANCE_HEADING_PREFIX = "### Text requiring human assessment\n\n"
_SECTION_HEADING_ICONS = {
    "### Required fixes": "### 🔴 Required fixes",
    "### Required decisions": "### 🟣 Required decisions",
    "### Carried-forward required fixes": "### ↪️ Carried-forward required fixes",
    "### Carried-forward required decisions": "### ↪️ Carried-forward required decisions",
    "### Optional findings": "### 🔵 Optional findings",
}
_SECTION_HEADING_RE = re.compile(
    r"(?m)(?:\A|(?<=\n\n))"
    r"(### (?:Required fixes|Required decisions|Carried-forward required fixes|"
    r"Carried-forward required decisions|Optional findings))"
    r"(?=\n\n|\Z)"
)

# Repeated on every top-level v3 PR review body (never inline comments).
# Do not advertise `@reviewsensei review remaining` here; it is only emitted
# when verified remaining primary batches exist.
V6_RESPONSE_INSTRUCTIONS = """\
> [!TIP]
> **How to respond**
>
> 1. **Fix in code** for genuine bugs, regressions, or worthwhile improvements, then push and wait for the fresh review before posting overrides.
> 2. **Override a false positive with evidence** or **accept risk with rationale** (maintainer/admin, current commit only, up to 100 IDs per single-line comment):
>    - `@reviewsensei override RS-ABCDEF --reason "<code evidence or accepted-risk rationale>"` *(shorthand: `@reviewsensei override RS-ABCDEF acceptable risk`)*
>    - Approve media/binary files: `@reviewsensei I reviewed the media files and I approve`
>    - Accept coverage gap: `@reviewsensei accept-coverage-uncertainty --reason "<summary>"`
> 3. **Discuss, check status, or re-run:**
>    - Discuss or point to a fix: reply in a finding's thread with `@reviewsensei` (for body-only findings, post a PR comment naming its `RS-` ID).
>    - Check status or recheck approval (no new AI run): `@reviewsensei review status` · `@reviewsensei verify`
>    - Request fresh AI analysis (incomplete reviews): `@reviewsensei rescan` *(optional `commit <sha>`; uses existing budgets)*

<details>
<summary>Command rules</summary>

Post each command as a new, unedited **single-line standalone PR comment** (one command per comment): up to 16,384 UTF-8 bytes for maintainer commands (`override`, `accept-coverage-uncertainty`, media approval) and up to 4,096 UTF-8 bytes for `rescan`. Editing an existing comment does not re-trigger ReviewSensei. Optional findings do not block approval. An engineering reply alone is not approval, and overrides or media approvals apply to the current commit only.

</details>\
"""


def _neutralize_details_close(text: str) -> str:
    return _CLOSING_DETAILS_RE.sub("&lt;/details", text)


def _quote_alert(alert: str, title: str, body: str) -> str:
    lines = [f"> [!{alert}]", f"> **{title}**", ">"]
    for line in body.split("\n"):
        lines.append(f"> {line}" if line else ">")
    return "\n".join(lines)


def _preview_single_paragraph(
    text: str, limit: int = _REVIEW_NOTES_WORD_PREVIEW_CHARS
) -> str:
    preview = text[:limit]
    last_space = preview.rfind(" ")
    if last_space >= limit // 2:
        preview = preview[:last_space]
    preview = preview.rstrip()
    trailing_backslashes = len(preview) - len(preview.rstrip("\\"))
    if trailing_backslashes % 2 == 1:
        preview = preview[:-1]
    return f"{preview}…"


def _has_unclosed_fence(text: str) -> bool:
    """Detect any unclosed CommonMark fence, including list/quote-nested openers."""
    open_fence: tuple[str, int, int] | None = None
    for line in text.split("\n"):
        if open_fence is None:
            match = _CONTAINER_FENCE_OPEN_RE.match(line)
            if match is not None:
                fence = match.group("fence")
                info = match.group("info")
                # CommonMark: backtick fence info strings cannot contain backticks.
                if fence[0] != "`" or "`" not in info:
                    open_fence = (fence[0], len(fence), len(match.group("prefix")))
        else:
            fence_char, fence_len, opener_col = open_fence
            stripped = line.lstrip(" ")
            indent = len(line) - len(stripped)
            if indent <= opener_col + 3:
                run_len = len(stripped) - len(stripped.lstrip(fence_char))
                if run_len >= fence_len and stripped[run_len:].strip() == "":
                    open_fence = None
    return open_fence is not None


def _wrap_literal_fence(text: str) -> str:
    """Wrap text in a closed outer fence strictly longer than inner runs."""
    candidates: list[str] = []
    for ch in ("`", "~"):
        longest = max(
            (len(m.group()) for m in re.finditer(re.escape(ch) + "+", text)),
            default=0,
        )
        fence = ch * max(3, longest + 1)
        candidates.append(f"{fence}\n{text}\n{fence}")
    return min(candidates, key=len)


def _safe_folded_markdown(text: str) -> str:
    return _wrap_literal_fence(text) if _has_unclosed_fence(text) else text


def _preview_before_fence(text: str) -> str:
    """Build a safe plain preview strictly before any fence delimiter line."""
    prefix_lines: list[str] = []
    has_fence = False
    for line in text.split("\n"):
        if _ANY_FENCE_DELIMITER_RE.search(line):
            has_fence = True
            break
        prefix_lines.append(line)
    if not has_fence:
        return _preview_single_paragraph(" ".join(text.split()))
    prefix = " ".join("\n".join(prefix_lines).split())
    if prefix:
        return _preview_single_paragraph(prefix)
    return "Long review notes are folded below."


def _format_review_notes(notes: str) -> str:
    cleaned = _neutralize_details_close(notes.strip())
    if not cleaned:
        return ""
    if len(cleaned) <= _REVIEW_NOTES_PREVIEW_CHARS:
        return _quote_alert("NOTE", "Review notes", cleaned)
    first, sep, rest = cleaned.partition("\n\n")
    if (
        sep
        and first
        and len(first) <= _REVIEW_NOTES_PREVIEW_CHARS
        and not _ANY_FENCE_DELIMITER_RE.search(first)
    ):
        preview, folded = first, _safe_folded_markdown(rest)
    else:
        preview, folded = _preview_before_fence(cleaned), _safe_folded_markdown(cleaned)
    return (
        f"{_quote_alert('NOTE', 'Review notes', preview)}\n\n"
        f"<details>\n<summary>Read full review notes</summary>\n\n{folded}\n\n</details>"
    )


def _format_warning_guidance(guidance: str) -> str:
    stripped = guidance.strip()
    if stripped.startswith(_GUIDANCE_HEADING_PREFIX):
        body = stripped[len(_GUIDANCE_HEADING_PREFIX) :]
    else:
        body = stripped
    return _quote_alert("WARNING", "Text requiring human assessment", body)


def _decorate_section_headings(text: str) -> str:
    return _SECTION_HEADING_RE.sub(
        lambda match: _SECTION_HEADING_ICONS[match.group(1)], text
    )


def github_review_body(
    envelope: Mapping[str, Any], review_body: str, guidance: str = ""
) -> str:
    style = ReviewStyle.from_envelope(envelope)
    if style is ReviewStyle.PLAIN:
        return review_body
    overview = envelope[style.value]
    if style.uses_metadata_icons:
        review_body = _decorate_saved_rows(review_body, envelope)
    # The shared Markdown writer escapes headings in provider prose. Its first
    # level-three heading starts the classified rows, including carried findings.
    # Reorder the visible sections only after exact saved-row placement is done.
    notes, heading, findings = review_body.partition("\n\n### ")
    if style is ReviewStyle.STRUCTURED:
        sections = [overview]
        if notes_block := _format_review_notes(notes):
            sections.append(notes_block)
        if guidance:
            sections.append(_format_warning_guidance(guidance))
        if heading:
            sections.append(_decorate_section_headings("### " + findings))
        sections.extend(["---", V6_RESPONSE_INSTRUCTIONS])
        return "\n\n".join(sections)
    sections = [overview]
    if guidance:
        sections.append(guidance)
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
    verdict_mode: str | None = None,
    head_sha: str | None = None,
    finding_ids: Mapping[str, str] | None = None,
) -> str:
    fixes = sum(c.blocks_approval for c in result.comments)
    decisions = sum(c.needs_human and not c.blocks_approval for c in result.comments)
    optional = len(result.comments) - fixes - decisions
    exception = (
        exception_summary(
            result, carried, inventory, head_sha=head_sha, finding_ids=finding_ids or {}
        )
        if verdict_mode == "enforce"
        else None
    )
    if exception is not None:
        fixes, decisions, optional = (
            exception.fixes,
            exception.decisions,
            exception.optional,
        )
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
        or (exception is not None and exception.needs_action)
    ):
        status = "⚠️ Action needed"
    else:
        status = "ℹ️ Analysis complete"

    counts = _finding_counts(fixes, decisions, optional)
    if exception is not None and exception.cleared:
        cleared = f"{exception.cleared} verified non-blocking"
        counts = f"{counts} · {cleared}" if fixes or decisions or optional else cleared
    lines = [f"## {status} · ReviewSensei", f"**Reported here** · {counts}"]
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
    if exception is not None:
        lines.extend(exception.lines)
    return "\n\n".join(lines)


def _inline_label(value: str) -> str:
    return sanitize_finding_markdown(escape_markdown_label(value))


def render_inline_finding(
    comment: ReviewComment, suffix: str, *, style: ReviewStyle
) -> str:
    """Keep the original marker bytes and placement at the native UTF-8 limit."""
    body = comment.body.replace("<!-- reviewsensei:", "&lt;!-- reviewsensei:")
    original = body + suffix
    if (
        style is ReviewStyle.PLAIN
        or len(original.encode("utf-8")) > DEFAULT_REVIEW_LIMITS.max_comment_body_bytes
    ):
        return original
    if style.uses_metadata_icons:
        label = _metadata(comment, inline=True)
    else:
        # Reproduce the original overview renderer byte-for-byte for old receipts.
        label = _disposition(comment, inline=True)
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
