"""Shared typed renderers for ReviewSensei review presentation.

The package owns published Markdown. Models provide validated structured
content, never authoritative status lines, host instructions, or raw
classification labels. Renderers here consume typed views so every published
surface (inline finding, body finding, review summary) shares one formatting
and escaping path.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from .models import ReviewComment, ReviewInputError, ReviewResult

RENDER_FORMATS = ("text", "markdown", "json")

REQUIRED_FINDING = "required"
OPTIONAL_FINDING = "optional"

FINDING_ID_PREFIX = "RS-"
_FINDING_ID_HEX = 6
_FINDING_ID_MAX_HEX = 16
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]+$")

CHANGES_REQUIRED_STATE = "changes-required"
NO_REQUIRED_FIXES_STATE = "no-required-fixes"
WITHHELD_STATE = "withheld"
INCOMPLETE_STATE = "incomplete"
ADVISORY_STATE = "advisory"

# Fixed text on every published review and mention reply. Later agents copy
# these commands; they do not invent a per-file media checklist.
MAINTAINER_RESPONSE_INSTRUCTIONS = """\
### Discussion and review actions

- Discuss a finding: reply in its thread with `@reviewsensei` and your question or the exact fix commit. For a body-only finding, use a PR comment naming its RS-id. Discussion may generate an AI reply; it does not request a fresh review.
- Recheck approval using existing evidence: post `@reviewsensei verify`. This does not run a new AI review or complete partial analysis.
- Request fresh AI analysis of an incomplete review: post `@reviewsensei rescan` as a standalone PR comment. To bind the current head explicitly, use `@reviewsensei rescan commit <sha>` with its full SHA or a prefix of 7-40 hexadecimal characters. Fresh analysis uses the existing review budgets and does not resolve required human decisions.

Post each command as a new comment of at most 4,096 UTF-8 bytes. Editing a comment does not trigger another run. Keep long reports in ordinary comments without a bot mention and send a short link separately. Mentioning a prior rescan in prose or quoting an example is discussion, not a new analysis request.

### Maintainer commands

A maintainer or admin may record a real assessment with one standalone PR comment. Copy a command exactly; an engineering reply alone is not approval.

- Approve the media files without listing each file: `@reviewsensei I reviewed the media files and I approve`
- Override one finding by its id: `@reviewsensei override RS-ABCDEF acceptable risk` or `@reviewsensei RS-ABCDEF is acceptable risk`. Replace `RS-ABCDEF` with the finding id in this review.
- Override many findings in the same comment, up to 10: `@reviewsensei override RS-ABCDEF RS-123456 acceptable risk`. Separate the IDs with spaces or commas.

An override re-checks approval on this commit without a new AI review. Comment `@reviewsensei verify` to retry that check. An override applies to the current commit only. A new push needs a new override. The override is stored on this pull request as an acceptable-risk decision and does not complete partial AI analysis. Write access alone cannot use these assessment commands.\
"""

_HIGHLIGHTED_OPTIONAL_LIMIT = 3
_REFERENCE_EXCERPT_LIMIT = 160
_UNSPECIFIC_DEFECT_KINDS = frozenset(("", "unknown"))
_MARKDOWN_LABEL_CHARS = re.compile(r"([\\`*_[\]{}()<>#!|~])")
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_MENTION_PREFIX = re.compile(r"(^|\s)@")
_FENCE_LINE = re.compile(r"^\s*(?P<fence>`{3,}|~{3,})")
_INLINE_LINK = re.compile(
    r"(?P<image>!?)\[(?P<label>[^\[\]]*)\]\(\s*(?P<destination>[^\s)]*)"
)
_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")
_SAFE_LINK_SCHEMES = frozenset(("http", "https"))
_DISCUSSION_REFERENCE_INLINE = "See the inline discussion."
_DISCUSSION_REFERENCE_BODY = "See the full explanation below."
_OPTIONAL_NOT_REQUIRED = "This is not required for this PR."
_CHECK_WARNING_REASONS = {
    "check_permission": "The legacy diagnostic does not establish the cause.",
    "check_capability_unavailable": "The check capability was unavailable.",
    "check_access_denied": "An access denial (HTTP 401 or 403) was observed.",
    "check_temporarily_unavailable": "A temporary check capability or publication failure was observed.",
    "check_publication_failed": "A check publication failure was observed; its cause is unconfirmed.",
}

_HEADING_STATES = {
    CHANGES_REQUIRED_STATE: "## ReviewSensei — Changes required",
    NO_REQUIRED_FIXES_STATE: "## ReviewSensei — No required fixes found",
    WITHHELD_STATE: "## ReviewSensei — Approval withheld",
    INCOMPLETE_STATE: "## ReviewSensei — Review incomplete",
    ADVISORY_STATE: "## ReviewSensei — Advisory review (enforcement disabled)",
}


def humanize_lens(category: str) -> str:
    """Turn a stable category id into a readable lens label."""

    words = category.replace("_", " ").replace("-", " ").split()
    return " ".join(word[:1].upper() + word[1:] for word in words)


def _label(value: str) -> str:
    return value.replace("_", " ").replace("-", " ").title()


def escape_markdown_label(value: str) -> str:
    """Escape untrusted text for safe Markdown label or body interpolation."""

    # Classification values are currently rejected when they contain control
    # characters, but keep this renderer safe if it is reused with a less
    # restrictive caller in the future. Escaping line breaks here prevents a
    # label from ever changing the surrounding Markdown line structure.
    escaped = _MARKDOWN_LABEL_CHARS.sub(r"\\\1", value)
    return escaped.replace("\r", r"\r").replace("\n", r"\n")


def render_command_receipt(
    *,
    actor: str,
    source_comment_id: int,
    command_digest: str,
    receipts: tuple[object, ...],
    ledger_written: bool,
) -> str:
    """Render one override receipt. Failure receipts never claim a write."""

    lines = ["### ReviewSensei command receipt", ""]
    if not ledger_written:
        lines.append("The ledger was not written.")
        lines.append("")
    lines.append(f"Actor: {escape_markdown_label(actor)}")
    lines.append("")
    for item in receipts:
        reference = escape_markdown_label(str(getattr(item, "reference", "")))
        outcome = escape_markdown_label(str(getattr(item, "outcome", "")))
        detail = str(getattr(item, "detail", "") or "")
        line = f"- `{reference}`: {outcome}"
        if detail:
            line += f" ({escape_markdown_label(detail)})"
        lines.append(line)
    marker = (
        "<!-- reviewsensei:command-receipt:v1 "
        f"source={source_comment_id} digest={command_digest} -->"
    )
    return "\n".join(lines) + "\n\n" + marker + "\n"


def render_check_warning(diagnostic: str, *, concise: bool = False) -> str:
    """Render closed evidence without inferring missing grants or a live cause."""
    if diagnostic not in _CHECK_WARNING_REASONS:
        diagnostic = "check_publication_failed"
    prefix = (
        "**Warning: ReviewSensei merge gate unconfirmed.** "
        f"Check publication could not be confirmed (`{diagnostic}`). "
    )
    if concise:
        return prefix + "Auto-approval may proceed when otherwise eligible."
    return (
        prefix
        + _CHECK_WARNING_REASONS[diagnostic]
        + " Missing this check does not itself withhold approval: an otherwise "
        "eligible review can still be approved under the configured auto-approval policy."
    )


def render_check_permission_warning(*, concise: bool = False) -> str:
    """Keep the legacy diagnostic readable without claiming a permission cause."""
    return render_check_warning("check_permission", concise=concise)


# Inline Markdown constructs reshape or hide content regardless of position:
# raw HTML tags and comments, code spans and fences, links and images, and the
# escape character itself.
_MARKDOWN_INLINE_CHARS = re.compile(r"([\\`<>\[\]])")

# Block markers only reshape the document when they open a line (after at most
# three spaces, per CommonMark): headings, blockquotes, tables, lists, and
# thematic or setext lines.
_MARKDOWN_BLOCK_MARKER = re.compile(
    r"(?m)^( {0,3})([#>|]|[-+=*_]+\s|[-=*+_]{3,}$|\d{1,9}[.)]\s)"
)


def escape_markdown_text(value: str) -> str:
    """Escape untrusted text so it cannot reshape a rendered Markdown document.

    The Markdown format is a document sink: provider text that opens a fence,
    an HTML comment, or a heading would restructure (or hide parts of) the
    review wherever the document is rendered.  Every inline construct and
    every line-opening block marker is backslash-escaped, mirroring the
    terminal renderer's neutralization.  Line feeds are the format's own line
    structure and stay; the rendered text keeps its plain characters, only the
    Markdown meaning is removed.
    """

    escaped = _MARKDOWN_INLINE_CHARS.sub(r"\\\1", value)
    return _MARKDOWN_BLOCK_MARKER.sub(r"\1\\\2", escaped)


# The control, format, and surrogate categories the repository already rejects
# in paths, configuration, and workflow values.  Provider output is bounded but
# not restricted to printable text, so the terminal renderer neutralizes them
# at the sink instead of rejecting a legitimate review.
_TERMINAL_UNSAFE_CATEGORIES = frozenset(("Cc", "Cf", "Cs"))


def escape_terminal_text(value: str) -> str:
    """Neutralize terminal control characters in untrusted review text.

    The text format is written to a terminal, where a provider-supplied escape
    sequence could move the cursor, recolor the session, or rewrite lines that
    were already printed.  Line feeds and tabs are the format's own line
    structure and stay; every other control, format, or surrogate character is
    rendered as its hexadecimal code point so the text stays readable and inert.
    """

    return "".join(
        character
        if character in "\n\t"
        or unicodedata.category(character) not in _TERMINAL_UNSAFE_CATEGORIES
        else f"\\x{ord(character):02x}"
        for character in value
    )


def finding_identifier(fingerprint: str, *, hex_digits: int = _FINDING_ID_HEX) -> str:
    """Project a concern fingerprint onto one stable human-readable ID.

    The ID is a deterministic projection of the fingerprint, so the same
    concern keeps its ID across reruns without persisted identifier state.
    """

    if not isinstance(fingerprint, str) or not _FINGERPRINT_RE.fullmatch(fingerprint):
        raise ReviewInputError("finding identifier requires a fingerprint digest")
    if hex_digits < _FINDING_ID_HEX or hex_digits > len(fingerprint):
        raise ReviewInputError("finding identifier length is invalid")
    return f"{FINDING_ID_PREFIX}{fingerprint[:hex_digits].upper()}"


def assign_finding_identifiers(
    fingerprints: Iterable[str], *, full_fingerprint_on_collision: bool = False
) -> dict[str, str]:
    """Widen colliding IDs, optionally using full digests for unresolved collisions."""

    unique = list(dict.fromkeys(fingerprints))
    lengths = dict.fromkeys(unique, _FINDING_ID_HEX)
    while True:
        identifiers = {
            fingerprint: finding_identifier(
                fingerprint, hex_digits=lengths[fingerprint]
            )
            for fingerprint in unique
        }
        grouped: dict[str, list[str]] = {}
        for fingerprint, identifier in identifiers.items():
            grouped.setdefault(identifier, []).append(fingerprint)
        collisions = [group for group in grouped.values() if len(group) > 1]
        if not collisions:
            return identifiers
        widened = False
        for group in collisions:
            for fingerprint in group:
                if lengths[fingerprint] < min(_FINDING_ID_MAX_HEX, len(fingerprint)):
                    lengths[fingerprint] = min(
                        lengths[fingerprint] + 2, _FINDING_ID_MAX_HEX, len(fingerprint)
                    )
                    widened = True
        if not widened:
            if not full_fingerprint_on_collision:
                raise ReviewInputError(
                    "finding identifier collision cannot be resolved"
                )
            for group in collisions:
                for fingerprint in group:
                    identifiers[fingerprint] = finding_identifier(
                        fingerprint, hex_digits=len(fingerprint)
                    )
            return identifiers


def _code_spans(line: str) -> list[tuple[str, bool]]:
    """Split a line into (text, is_code) segments using backtick runs."""

    segments: list[tuple[str, bool]] = []
    position = 0
    while position < len(line):
        start = line.find("`", position)
        if start < 0:
            segments.append((line[position:], False))
            break
        run_end = start
        while run_end < len(line) and line[run_end] == "`":
            run_end += 1
        fence = line[start:run_end]
        close = line.find(fence, run_end)
        if close < 0:
            segments.append((line[position:], False))
            break
        segments.append((line[position:start], False))
        segments.append((line[start : close + len(fence)], True))
        position = close + len(fence)
    return segments


def _neutralize_mentions(text: str) -> str:
    return _MENTION_PREFIX.sub(r"\1\\@", text)


def _safe_link_destination(destination: str) -> bool:
    if destination.startswith(("//", "#")):
        return True
    scheme = _SCHEME.match(destination)
    return scheme is None or scheme.group(1).lower() in _SAFE_LINK_SCHEMES


def _neutralize_links(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        destination = match.group("destination")
        if _safe_link_destination(destination):
            return match.group(0)
        # Escaping the opening bracket keeps the visible text identical while
        # preventing a misleading or unsafe destination from becoming a link.
        return f"\\[{match.group('label')}]({destination}"

    return _INLINE_LINK.sub(replace, text)


def _literal_finding_markdown(text: str) -> str:
    """Keep malformed Markdown literal without per-backtick expansion.

    A safe fence is longer than every run of its delimiter. Indentation is
    cheaper when both delimiter runs are long. Selection uses the actual JSON
    encoding consumed by native readers, preserving all text and the existing
    metadata-prefix neutralization. Mentions, links and HTML are inert inside
    either complete code block.
    """
    content = text.replace("<!--", r"<\!--")
    candidates = ["\n".join("    " + line for line in content.split("\n"))]
    for delimiter in ("`", "~"):
        longest = max(
            (
                len(match.group())
                for match in re.finditer(re.escape(delimiter) + "+", content)
            ),
            default=0,
        )
        fence = delimiter * max(3, longest + 1)
        candidates.append(f"{fence}\n{content}\n{fence}")
    # Explicit block boundaries also make this safe when a caller appends
    # trusted prose immediately before or after the sanitized value.
    return "\n\n" + min(candidates, key=lambda value: len(json.dumps(value))) + "\n\n"


def sanitize_finding_markdown(
    value: str, *, literal_malformed_fences: bool = False
) -> str:
    """Escape untrusted explanation text while preserving legitimate Markdown.

    Newlines, balanced code fences, and real links are preserved. Forged
    HTML comment markers, mention notifications, unsafe link destinations,
    and unbalanced fences are made literal so injected text cannot forge
    ReviewSensei metadata, notify users, or swallow later sections.
    """

    if not isinstance(value, str):
        raise ReviewInputError("finding text must be a string")
    text = value.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    fence_lines = [bool(_FENCE_LINE.match(line)) for line in lines]
    unbalanced = sum(fence_lines) % 2 == 1
    if unbalanced and literal_malformed_fences:
        return _literal_finding_markdown(text)
    sanitized: list[str] = []
    in_fence = False
    for line, is_fence_line in zip(lines, fence_lines, strict=True):
        if unbalanced and is_fence_line:
            # Preserve the exact prior producer format for its replay path.
            line = line.replace("`", "\\`").replace("~", "\\~")
        if is_fence_line or in_fence:
            # Inside code fences only marker forging is a hazard; mentions
            # and links are already inert in rendered code.
            sanitized.append(line.replace("<!--", r"<\!--"))
        else:
            segments = _code_spans(line)
            rendered = "".join(
                segment if is_code else _neutralize_links(_neutralize_mentions(segment))
                for segment, is_code in segments
            )
            sanitized.append(rendered.replace("<!--", r"<\!--"))
        if is_fence_line and not unbalanced:
            in_fence = not in_fence
    return "\n".join(sanitized)


def _reference_excerpt(value: str) -> str:
    collapsed = " ".join(value.split())
    if len(collapsed) > _REFERENCE_EXCERPT_LIMIT:
        collapsed = f"{collapsed[: _REFERENCE_EXCERPT_LIMIT - 3]}..."
    return escape_markdown_label(collapsed)


def _excerpt_from_raw_body(value: str) -> str:
    """One-pass excerpt of a raw finding body for short summary references.

    The excerpt is escaped before sanitization so already-sanitized text is
    never escaped twice, while mentions and forged markers stay neutralized.
    """

    return sanitize_finding_markdown(_reference_excerpt(value))


def _impact_label(severity: str | None) -> str | None:
    if severity is None:
        return None
    normalized = severity.strip().lower()
    if not normalized:
        return None
    return f"{_label(normalized)} impact"


def _title_label(defect_kind: str | None) -> str | None:
    if defect_kind is None:
        return None
    normalized = " ".join(defect_kind.split())
    if normalized.lower() in _UNSPECIFIC_DEFECT_KINDS:
        return None
    return escape_markdown_label(_label(normalized))


@dataclass(frozen=True)
class FindingView:
    """Typed presentation input for one published finding."""

    identifier: str
    requirement: str = REQUIRED_FINDING
    severity: str | None = None
    title: str | None = None
    detail: str | None = None
    placement: str = "body"
    lifecycle_state: str = "new"
    advisory: bool = False
    repeat: bool = True
    needs_human: bool = False
    location: str | None = None
    excerpt: str | None = None
    explanation_omitted: bool = False

    def __post_init__(self) -> None:
        if self.requirement not in (REQUIRED_FINDING, OPTIONAL_FINDING):
            raise ReviewInputError("finding requirement is invalid")
        if self.placement not in ("inline", "body"):
            raise ReviewInputError("finding placement is invalid")
        if not self.identifier.startswith(FINDING_ID_PREFIX):
            raise ReviewInputError("finding identifier is invalid")

    @property
    def reference(self) -> str:
        """One-line summary reference that never duplicates the explanation."""

        if self.title is not None:
            subject = self.title
        elif self.excerpt is not None:
            subject = self.excerpt
        elif self.detail is not None:
            subject = _reference_excerpt(self.detail)
        else:
            subject = "Details are in this review body."
        return subject


def _comment_location(comment: ReviewComment, placement: str) -> str | None:
    """Return the reviewed-code reference for findings without a thread."""

    if placement == "inline" or not isinstance(comment.path, str):
        return None
    path = comment.path.strip()
    if not path:
        return None
    escaped = escape_markdown_label(path)
    if isinstance(comment.line, int) and not isinstance(comment.line, bool):
        return f"`{escaped}:{comment.line}`"
    return f"`{escaped}`"


def build_finding_view(
    comment: ReviewComment,
    *,
    fingerprint: str,
    identifier: str | None = None,
    lifecycle_state: str = "new",
    placement: str = "body",
    advisory: bool = False,
    literal_malformed_fences: bool = False,
) -> FindingView:
    """Map a validated comment onto its presentation view."""

    requirement = REQUIRED_FINDING if comment.blocks_approval else OPTIONAL_FINDING
    repeat = not (
        requirement == OPTIONAL_FINDING
        and not comment.needs_human
        and lifecycle_state == "still-present"
    )
    return FindingView(
        identifier=identifier or finding_identifier(fingerprint),
        requirement=requirement,
        severity=comment.severity,
        title=_title_label(comment.defect_kind),
        detail=sanitize_finding_markdown(
            comment.body, literal_malformed_fences=literal_malformed_fences
        ),
        placement=placement,
        lifecycle_state=lifecycle_state,
        advisory=advisory,
        repeat=repeat,
        needs_human=bool(comment.needs_human),
        location=_comment_location(comment, placement),
        excerpt=_excerpt_from_raw_body(comment.body) if comment.body else None,
    )


def render_finding(view: FindingView) -> str:
    """Render one finding as a full published explanation."""

    if view.advisory and view.requirement == REQUIRED_FINDING:
        # Advisory mode keeps the defect wording and severity; only the
        # enforcement is disabled and stated once in the summary. Optional
        # feedback keeps its own wording, which never asserts a defect.
        header = "Defect"
    elif view.requirement == REQUIRED_FINDING:
        header = "Required fix"
    elif view.needs_human:
        header = "Required decision"
    else:
        header = "Optional improvement"
    segments = [header]
    impact = _impact_label(view.severity)
    if impact is not None:
        segments.append(impact)
    text = " · ".join(segments)
    if view.title is not None:
        text = f"{text} — {view.title}"
    lines = [f"**{text}**", ""]
    if view.location is not None:
        lines.extend([view.location, ""])
    lines.append(view.detail or "")
    if view.requirement == OPTIONAL_FINDING and not view.needs_human:
        lines.extend(["", _OPTIONAL_NOT_REQUIRED])
    lines.extend(["", f"`{view.identifier}`"])
    return "\n".join(lines)


def render_finding_reference(view: FindingView) -> str:
    """Render a short summary reference for one finding."""

    if view.explanation_omitted:
        return (
            f"- **{view.identifier}:** This finding remains open. Its explanation "
            "was omitted for the review body size limit."
        )
    reference = (
        _DISCUSSION_REFERENCE_INLINE
        if view.placement == "inline"
        else _DISCUSSION_REFERENCE_BODY
    )
    if (
        view.requirement == OPTIONAL_FINDING
        and not view.needs_human
        and not view.repeat
    ):
        reference = "Previously reported and unchanged."
    subject = view.reference
    if subject and subject[-1] not in ".!?…":
        subject = f"{subject}."
    return f"- **{view.identifier}:** {subject} {reference}"


def order_findings(views: Iterable[FindingView]) -> tuple[FindingView, ...]:
    """Order findings deterministically: required fixes, required decisions, optional, then severity and ID."""

    def sort_key(view: FindingView) -> tuple[int, int, str]:
        tier = (
            0 if view.requirement == REQUIRED_FINDING else 1 if view.needs_human else 2
        )
        severity = _SEVERITY_ORDER.get((view.severity or "").strip().lower(), 4)
        return (tier, severity, view.identifier)

    return tuple(sorted(views, key=sort_key))


def render_body_findings(
    views: Iterable[FindingView],
    *,
    heading: str = "## Findings explained in this review body",
) -> str:
    """Render full explanations for findings the host cannot inline."""

    ordered = order_findings(views)
    lines = [heading]
    for view in ordered:
        if not view.detail:
            continue
        lines.extend(["", render_finding(view)])
    return "\n".join(lines)


def _required_heading(required: Sequence[FindingView], *, advisory: bool) -> str:
    count = len(required)
    if count == 0:
        return "No required fixes"
    if advisory:
        # Enforcement is disabled, so "required fix" would claim gate power
        # this run does not have; the severity itself is not downgraded.
        return "1 defect" if count == 1 else f"{count} defects"
    return f"{count} required fix" if count == 1 else f"{count} required fixes"


def _count_line(
    required: Sequence[FindingView],
    optional_total: int,
    *,
    advisory: bool,
    decisions_total: int = 0,
) -> str | None:
    required_part = _required_heading(required, advisory=advisory)
    decisions_part = (
        "1 required decision"
        if decisions_total == 1
        else f"{decisions_total} required decisions"
        if decisions_total > 1
        else ""
    )
    optional_part = (
        f"{optional_total} optional improvement"
        if optional_total == 1
        else f"{optional_total} optional improvements"
        if optional_total > 1
        else ""
    )
    if not decisions_part and not optional_part:
        return f"**{required_part}**" if len(required) else None
    parts = [required_part, *(p for p in (decisions_part, optional_part) if p)]
    return f"**{' · '.join(parts)}**"


def _next_action(
    *,
    state: str,
    required: Sequence[FindingView],
    decisions: Sequence[FindingView] = (),
    optional_total: int,
    reason: str | None,
) -> str:
    identifiers = [view.identifier for view in required]
    decision_ids = [view.identifier for view in decisions]
    if state == ADVISORY_STATE:
        return (
            "Advisory mode: ReviewSensei enforcement is disabled, so these findings "
            "do not affect the review gate."
        )
    if state == INCOMPLETE_STATE:
        detail = reason or "the review did not complete"
        if "I reviewed the media files and I approve" in detail:
            return detail if detail.endswith(".") else f"{detail}."
        return (
            f"This review is incomplete because {detail}. "
            "If fresh AI analysis is needed, post a new standalone PR comment "
            "`@reviewsensei rescan`; existing review budgets still apply. "
            "Required human decisions need a maintainer assessment. "
            "`@reviewsensei verify` only rechecks approval using existing evidence."
        )
    if state == WITHHELD_STATE:
        detail = reason or "automatic approval is disabled for this repository"
        return f"Approval was withheld because {detail}."
    if state == NO_REQUIRED_FIXES_STATE and not decision_ids:
        # The approval itself is a separate, later review operation, so this
        # summary never claims that an approval has already happened.
        action = "ReviewSensei records its decision in the separate approval review."
        if optional_total:
            action = f"{action} Optional suggestions do not affect the review gate."
        return action
    if identifiers:
        if len(identifiers) <= 4:
            addressed = " and ".join(identifiers)
        else:
            addressed = "the required fixes above"
        if decision_ids:
            decided = (
                " and ".join(decision_ids)
                if len(decision_ids) <= 4
                else "the required decisions above"
            )
            action = f"Address {addressed}, resolve {decided}, and run verification."
        else:
            action = f"Address {addressed} and run verification."
        if optional_total:
            action = f"{action} Optional suggestions do not affect the review gate."
        return action
    if decision_ids:
        decided = (
            " and ".join(decision_ids)
            if len(decision_ids) <= 4
            else "the required decisions above"
        )
        action = f"Resolve {decided} before approval can proceed."
        if optional_total:
            action = f"{action} Optional suggestions do not affect the review gate."
        return action
    if optional_total:
        return "Address the optional improvements at your discretion; they do not affect the review gate."
    return "No further action is required."


@dataclass(frozen=True)
class ReviewSummaryView:
    """Typed presentation input for the published review body."""

    state: str
    head_sha: str
    overview: str | None = None
    coverage_line: str | None = None
    required: tuple[FindingView, ...] = ()
    decisions: tuple[FindingView, ...] = ()
    optional: tuple[FindingView, ...] = ()
    optional_grouped: int = 0
    limitations: tuple[str, ...] = ()
    placement_note: str | None = None
    reason: str | None = None
    omitted_explanations: int = 0
    next_action_text: str | None = None

    def __post_init__(self) -> None:
        if self.state not in _HEADING_STATES:
            raise ReviewInputError("review summary state is invalid")
        if any(item.needs_human for item in self.optional):
            merged_decisions = order_findings(
                (*self.decisions, *(item for item in self.optional if item.needs_human))
            )
            pure_optional = tuple(
                item for item in self.optional if not item.needs_human
            )
            object.__setattr__(self, "decisions", merged_decisions)
            object.__setattr__(self, "optional", pure_optional)
        if len(self.optional) > _HIGHLIGHTED_OPTIONAL_LIMIT:
            raise ReviewInputError("review summary highlights too many optional items")
        if self.next_action_text is not None and not self.next_action_text.strip():
            object.__setattr__(self, "next_action_text", None)
        if (
            isinstance(self.omitted_explanations, bool)
            or not isinstance(self.omitted_explanations, int)
            or self.omitted_explanations < 0
        ):
            raise ReviewInputError("omitted explanation count is invalid")


def build_review_summary_view(
    *,
    state: str,
    head_sha: str,
    overview: str | None = None,
    coverage_line: str | None = None,
    required: Sequence[FindingView] = (),
    decisions: Sequence[FindingView] = (),
    optional: Sequence[FindingView] = (),
    optional_grouped: int = 0,
    limitations: Sequence[str] = (),
    placement_note: str | None = None,
    reason: str | None = None,
    omitted_explanations: int = 0,
    literal_malformed_fences: bool = False,
    next_action_text: str | None = None,
) -> ReviewSummaryView:
    """Order and bound summary content deterministically before rendering."""

    required_views = order_findings(required)
    decision_views = order_findings(
        (*decisions, *(item for item in optional if item.needs_human))
    )
    ordered_optional = order_findings(item for item in optional if not item.needs_human)
    return ReviewSummaryView(
        state=state,
        head_sha=head_sha,
        overview=sanitize_finding_markdown(
            overview, literal_malformed_fences=literal_malformed_fences
        )
        if overview
        else None,
        coverage_line=coverage_line,
        required=required_views,
        decisions=decision_views,
        optional=ordered_optional[:_HIGHLIGHTED_OPTIONAL_LIMIT],
        optional_grouped=max(
            0, optional_grouped + len(ordered_optional[_HIGHLIGHTED_OPTIONAL_LIMIT:])
        ),
        limitations=tuple(limitations),
        placement_note=placement_note,
        reason=reason,
        omitted_explanations=omitted_explanations,
        next_action_text=next_action_text,
    )


def append_response_instructions(text: str) -> str:
    """Attach the maintainer commands unless this response already states them."""

    if "### Maintainer commands" in text or (
        "I reviewed the media files and I approve" in text
        and "override RS-ABCDEF acceptable risk" in text
    ):
        return text
    return f"{text}\n\n{MAINTAINER_RESPONSE_INSTRUCTIONS}"


def render_review_summary(
    view: ReviewSummaryView, *, compact_references: bool = False
) -> str:
    """Render the §9 review summary: heading, facts, counts, references, action."""

    def reference(item: FindingView) -> str:
        # Compact only structured rows; overview and limitation prose may quote
        # an identical reference and must retain their original text.
        if compact_references:
            return f"- **{item.identifier}**"
        return render_finding_reference(item)

    lines = [_HEADING_STATES[view.state], ""]
    lines.append(f"Reviewed head: `{view.head_sha[:7]}`")
    if view.coverage_line:
        lines.append(view.coverage_line)
    if view.placement_note:
        lines.extend(["", view.placement_note])
    optional_total = len(view.optional) + view.optional_grouped
    decisions_total = len(view.decisions)
    advisory = view.state == ADVISORY_STATE
    count_line = _count_line(
        view.required,
        optional_total,
        advisory=advisory,
        decisions_total=decisions_total,
    )
    if count_line:
        lines.extend(["", count_line])
    if view.required:
        lines.extend(["", "### Defects" if advisory else "### Required"])
        lines.extend(reference(item) for item in view.required)
    if view.decisions:
        lines.extend(["", "### Required decisions"])
        lines.extend(reference(item) for item in view.decisions)
    if view.optional or view.optional_grouped:
        lines.extend(["", "### Optional"])
        lines.extend(reference(item) for item in view.optional)
        if view.optional_grouped and view.omitted_explanations:
            label = (
                "1 additional optional suggestion remains open"
                if view.optional_grouped == 1
                else (
                    f"{view.optional_grouped} additional optional suggestions "
                    "remain open"
                )
            )
            lines.append(f"- {label}.")
        elif view.optional_grouped:
            label = (
                "1 additional optional suggestion is"
                if view.optional_grouped == 1
                else f"{view.optional_grouped} additional optional suggestions are"
            )
            lines.append(f"- {label} covered in this review body.")
    if (
        view.optional or view.optional_grouped or view.decisions or view.required
    ) and view.omitted_explanations:
        notice = (
            "1 finding explanation was omitted for size. That finding remains open."
            if view.omitted_explanations == 1
            else (
                f"{view.omitted_explanations} finding explanations were omitted "
                "for size. Those findings remain open."
            )
        )
        lines.extend(["", notice])
    if view.limitations:
        lines.extend(["", "### Limitations"])
        lines.extend(f"- {item}" for item in view.limitations)
    lines.extend(
        [
            "",
            "### Next action",
            view.next_action_text
            if view.next_action_text is not None
            else _next_action(
                state=view.state,
                required=view.required,
                decisions=view.decisions,
                optional_total=optional_total,
                reason=view.reason,
            ),
        ]
    )
    if view.overview:
        lines.extend(
            [
                "",
                "### Provider narrative (not review instructions)",
                "",
                view.overview,
            ]
        )
    return "\n".join(lines)


def _finding_groups(
    result: ReviewResult,
) -> tuple[tuple[str, tuple[ReviewComment, ...]], ...]:
    required = tuple(comment for comment in result.comments if comment.blocks_approval)
    decisions = tuple(
        comment
        for comment in result.comments
        if not comment.blocks_approval and comment.needs_human
    )
    optional = tuple(
        comment
        for comment in result.comments
        if not comment.blocks_approval and not comment.needs_human
    )
    if decisions:
        return (
            ("Required fixes", required),
            ("Required decisions", decisions),
            ("Optional findings", optional),
        )
    return (("Required fixes", required), ("Optional findings", optional))


def _finding_location(comment: ReviewComment) -> str:
    if comment.side == "FILE" or comment.line is None:
        return comment.path
    return f"{comment.path}:{comment.line}"


def _finding_labels(comment: ReviewComment) -> str:
    if comment.blocks_approval:
        primary = "required fix"
    elif comment.needs_human:
        primary = "required decision"
    else:
        primary = "optional"
    labels = [primary]
    if comment.severity is not None:
        labels.append(f"severity: {comment.severity.lower()}")
    if comment.category is not None:
        labels.append(f"lens: {humanize_lens(comment.category)}")
    if comment.fix_effort is not None:
        labels.append(f"effort: {comment.fix_effort.lower()}")
    if comment.needs_human:
        labels.append("needs human")
    return " ".join(f"[{label}]" for label in labels)


def render_review_text(result: ReviewResult) -> str:
    """Render one validated review result as readable terminal text.

    Provider-supplied text reaches a terminal here, so every external string is
    neutralized with :func:`escape_terminal_text` before it is printed.
    """

    groups = _finding_groups(result)
    lines = [
        (
            "ReviewSensei analysis: complete; baseline persistence: capacity exceeded; approval: withheld"
            if result.persistence_status == "capacity-exceeded"
            else f"ReviewSensei review: {result.review_status}"
        ),
        f"provider: {escape_terminal_text(result.provider)}",
    ]
    if result.model:
        lines.append(f"model: {escape_terminal_text(result.model)}")
    if result.coverage_mode != "full":
        lines.append(f"coverage: {result.coverage_mode}")
    for title, group in groups:
        lines.append(f"{title.lower()}: {len(group)}")
    lines.append("")
    lines.append("Summary:")
    lines.append(escape_terminal_text(result.summary))
    index = 0
    for title, group in groups:
        if not group:
            continue
        lines.append("")
        lines.append(f"{title}:")
        for comment in group:
            index += 1
            lines.append("")
            lines.append(f"{index}) {_finding_location(comment)}")
            labels = _finding_labels(comment)
            if labels:
                lines.append(f"   {labels}")
            lines.append("")
            lines.append(escape_terminal_text(comment.body))
    return "\n".join(lines) + "\n"


def render_markdown_finding(comment: ReviewComment) -> str:
    """Render a classified finding for placement in the review body."""

    return "\n\n".join(
        (
            f"**{escape_markdown_label(_finding_location(comment))}**",
            _finding_labels(comment),
            escape_markdown_text(comment.body),
        )
    )


def render_review_markdown(
    result: ReviewResult, *, finding_ids: Mapping[ReviewComment, str] | None = None
) -> str:
    """Render one validated review result as readable Markdown.

    Provider text passes through :func:`escape_markdown_text` at this sink, so
    a provider can neither restructure the document nor hide parts of it; the
    structured finding views reach the published sinks through their own
    neutralizing renderers.
    """

    parts = [escape_markdown_text(result.summary)]
    if result.persistence_status == "capacity-exceeded":
        parts[:0] = [
            "Analysis complete; baseline persistence exceeded capacity; approval withheld.",
            "",
        ]
    for title, group in _finding_groups(result):
        if not group:
            continue
        parts.append("")
        parts.append(f"### {title}")
        for comment in group:
            if finding_ids is not None and (identifier := finding_ids.get(comment)):
                parts.extend(["", f"#### {escape_markdown_label(identifier)}"])
            parts.extend(["", render_markdown_finding(comment)])
    return "\n".join(parts) + "\n"


def render_review(result: ReviewResult, *, output_format: str) -> str:
    """Render one validated review result in the requested explicit format."""

    if output_format == "text":
        return render_review_text(result)
    if output_format == "markdown":
        return render_review_markdown(result)
    if output_format == "json":
        # The versioned ``review-result`` v1 document, unchanged from the
        # historical single-format output.
        return json.dumps(result.to_dict(), indent=2) + "\n"
    raise ReviewInputError(f"unsupported review output format: {output_format}")


__all__ = [
    "ADVISORY_STATE",
    "CHANGES_REQUIRED_STATE",
    "FINDING_ID_PREFIX",
    "FindingView",
    "INCOMPLETE_STATE",
    "NO_REQUIRED_FIXES_STATE",
    "OPTIONAL_FINDING",
    "RENDER_FORMATS",
    "REQUIRED_FINDING",
    "ReviewSummaryView",
    "WITHHELD_STATE",
    "append_response_instructions",
    "assign_finding_identifiers",
    "build_finding_view",
    "build_review_summary_view",
    "escape_markdown_label",
    "escape_markdown_text",
    "escape_terminal_text",
    "finding_identifier",
    "humanize_lens",
    "order_findings",
    "render_body_findings",
    "render_finding",
    "render_finding_reference",
    "render_markdown_finding",
    "render_review",
    "render_review_markdown",
    "render_review_summary",
    "render_review_text",
    "sanitize_finding_markdown",
]


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
