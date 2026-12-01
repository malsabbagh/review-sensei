"""Place v6 comments using GitHub's verified diff and the saved review summary."""

from __future__ import annotations

import json
import re
from collections import Counter, deque
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from review_sensei.diff import DiffFileRecord
from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewComment
from review_sensei.presentation import (
    escape_markdown_label,
    escape_markdown_text,
    render_markdown_finding,
)
from review_sensei.validation import DEFAULT_REVIEW_LIMITS

from .publication import _FINDING_MARKER_V2_RE, finding_instance_marker
from .v6_review_presentation import render_inline_finding

_CLASSIFICATION_FIELDS = ("blocking", "effective_blocking", "needs_human", "severity")
_SavedRow = tuple[ReviewComment, Mapping[str, Any]]

# The renderer escapes heading and label syntax in prose, but preserves bold
# paragraphs. Only a full bold location followed by the writer's classification
# paragraph starts a finding. Section headings can also separate saved content.
_RENDERED_SECTION_BREAK = re.compile(
    r"\n\n(?=#{3,4} [^\n]+(?:\n\n|\Z)|"
    r"\*\*[^\n]+\*\*\n\n\[(?:required fix|required decision|optional)\]"
    r"(?: \[[^\n]*\])?\n\n)"
)


def _matches_retained_body(body: str, finding: ReviewComment, *, styled: bool) -> bool:
    if body == finding.body:
        return True
    # The v6 writer appends two markers to the display text. Recognize only
    # that complete suffix, so extra prose cannot disappear on restoration.
    parts = body.rsplit("\n\n", 2)
    marker = _FINDING_MARKER_V2_RE.fullmatch(parts[2]) if len(parts) == 3 else None
    if marker is None:
        return False
    return (
        (marker["blocking"] == "true") == finding.blocks_approval
        and (marker["human"] == "true") == finding.needs_human
        and parts[1] == finding_instance_marker(finding)
        and body
        == render_inline_finding(
            finding, f"\n\n{parts[1]}\n\n{parts[2]}", styled=styled
        )
    )


def _assign_rows(choices: Mapping[int, list[int]]) -> dict[int, int]:
    """Assign rows in priority order, keeping earlier matches when choices overlap."""
    assigned: dict[int, int] = {}
    owner: dict[int, int] = {}
    for start in choices:
        pending = deque([start])
        # Each visited row remembers which comment could take it. If the row
        # already has an owner, look for an alternative for that owner.
        predecessor: dict[int, int] = {}
        free: int | None = None
        while pending and free is None:
            candidate = pending.popleft()
            for row in choices[candidate]:
                if row in predecessor:
                    continue
                predecessor[row] = candidate
                if row not in owner:
                    free = row
                    break
                pending.append(owner[row])
        while free is not None:
            candidate = predecessor[free]
            owner[free] = candidate
            previous = assigned.get(candidate)
            assigned[candidate] = free
            free = previous
    return assigned


def _match_retained_rows(
    comments: Sequence[tuple[int, dict[str, Any]]], rows: object, *, styled: bool
) -> dict[int, tuple[list[_SavedRow], bool]]:
    """Match all candidates before restoring their display order in the summary."""
    saved: list[_SavedRow] = []
    retained: dict[tuple[str, int | None, str], list[int]] = {}
    if isinstance(rows, (list, tuple)):
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            try:
                fields = dict(row)
                fields.setdefault("line", None)
                finding = ReviewComment(**fields)
            except (ReviewInputError, TypeError):
                continue
            retained.setdefault((finding.path, finding.line, finding.side), []).append(
                len(saved)
            )
            saved.append((finding, row))
    if not saved:
        return {}

    compatible: dict[int, list[int]] = {}
    unique_overrides: dict[int, list[int]] = {}
    for idx, comment in comments:
        path, line = comment.get("path"), comment.get("line")
        body = str(comment.get("body") or "")
        # Legacy serialized findings can omit the default RIGHT side. This
        # lookup only recovers display metadata for an already unplaced row.
        saved_side = comment.get("side", "RIGHT")
        sources = (
            retained.get((path, line, saved_side), [])
            if isinstance(path, str)
            and (type(line) is int or line is None)
            and isinstance(saved_side, str)
            else []
        )
        identities = [
            i
            for i in sources
            if _matches_retained_body(body, saved[i][0], styled=styled)
        ]
        agreeing = [
            i
            for i in identities
            if all(
                key not in comment or comment[key] == saved[i][1].get(key)
                for key in _CLASSIFICATION_FIELDS
            )
        ]
        if agreeing:
            compatible[idx] = agreeing
        elif len(identities) == 1:
            unique_overrides[idx] = identities

    # Satisfy compatible classifications before reusing unique identities
    # with candidate-specific overrides. A later match may reassign earlier
    # rows only if those earlier candidates retain a compatible alternative.
    choices = dict(sorted(compatible.items(), key=lambda item: len(item[1])))
    choices.update(unique_overrides)
    assigned = _assign_rows(choices)
    used = set(assigned.values())
    matched: dict[int, tuple[list[_SavedRow], bool]] = {}
    for idx, row_id in assigned.items():
        sources_to_display = [saved[row_id]]
        # A single legacy candidate can lack the evidence to distinguish
        # surplus saved classifications. Keep those as separate writer rows.
        for alternative in compatible.get(idx, ()):
            if alternative not in used and any(
                saved[alternative][1].get(key) != saved[row_id][1].get(key)
                for key in _CLASSIFICATION_FIELDS
            ):
                sources_to_display.append(saved[alternative])
                used.add(alternative)
        matched[idx] = (sources_to_display, idx in compatible)
    return matched


def _unanchored_summary(
    comments: Sequence[tuple[int, dict[str, Any]]],
    rows: object,
    review_body: str,
    *,
    styled: bool,
) -> str:
    """Retain each unplaced comment, reusing the writer's classified summary row."""
    if not comments:
        return review_body
    matched = _match_retained_rows(comments, rows, styled=styled)
    rendered_sections = _RENDERED_SECTION_BREAK.split(review_body.rstrip("\n"))
    # The writer strips the assembled summary, so only its final section can
    # lose trailing whitespace from the finding body. Consume it at most once.
    final_section: str | None = rendered_sections.pop()
    rendered_rows = Counter(rendered_sections)

    def take_rendered(rendered: str) -> bool:
        nonlocal final_section
        if rendered_rows[rendered]:
            rendered_rows[rendered] -= 1
            return True
        if final_section == rendered or final_section == rendered.rstrip():
            final_section = None
            return True
        return False

    sections = [review_body]
    for idx, comment in comments:
        path, line, side = comment.get("path"), comment.get("line"), comment.get("side")
        body = str(comment.get("body") or "")
        if idx in matched:
            matches, same_classification = matched[idx]
            if len(matches) > 1:
                for finding, _ in matches:
                    rendered = render_markdown_finding(finding)
                    if not take_rendered(rendered):
                        sections.append(rendered)
                continue
            finding, row = matches[0]
            if same_classification and take_rendered(render_markdown_finding(finding)):
                continue
            comment = {**row, **comment}
            body = finding.body
        # Bare/older results may carry prose or classification only in the
        # candidate. Display what was recorded without inferring an absent flag.
        labels = [
            f"{key}={json.dumps(comment[key], ensure_ascii=False)}"
            for key in _CLASSIFICATION_FIELDS
            if key in comment
        ]
        location = str(path or "<general>")
        if type(line) is int:
            location += f":{line}"
        if isinstance(side, str):
            location += f" ({side})"
        section = f"### Finding {idx + 1} — {escape_markdown_label(location)}"
        if labels:
            section += "\n\n" + escape_markdown_text(", ".join(labels))
        sections.append(f"{section}\n\n{escape_markdown_text(body)}")
    return "\n\n".join(sections)


def place_review_comments(
    raw_review_body: str,
    raw_comments: Sequence[dict[str, Any]],
    *,
    saved_findings: object,
    load_diff_files: Callable[[], Mapping[str, DiffFileRecord]] | None,
    max_inline: int,
    styled: bool = False,
) -> tuple[str, list[dict[str, Any]], list[tuple[int, dict[str, Any]]]]:
    """Separate proven single-line comments from body findings and bounded overflow."""
    inline_kept: list[dict[str, Any]] = []
    overflow_comments: list[tuple[int, dict[str, Any]]] = []
    unanchored: list[tuple[int, dict[str, Any]]] = []
    files: Mapping[str, DiffFileRecord] | None = None
    for idx, comment in enumerate(raw_comments):
        c_body = comment.get("body")
        c_path = comment.get("path")
        c_line = comment.get("line")
        side = comment.get("side")
        if not (
            isinstance(c_path, str)
            and type(c_line) is int
            and c_line > 0
            and side in ("LEFT", "RIGHT")
            and not {
                "start_line",
                "start_side",
                "position",
                "subject_type",
            }.intersection(comment)
            and isinstance(c_body, str)
            and c_body.strip()
        ):
            unanchored.append((idx, comment))
            continue
        if files is None:
            files = load_diff_files() if load_diff_files is not None else {}
        file = files.get(c_path)
        if file is None or c_line not in (
            file.deleted_lines if side == "LEFT" else file.added_lines
        ):
            unanchored.append((idx, comment))
        elif (
            len(inline_kept) < max_inline
            and len(c_body.encode("utf-8"))
            <= DEFAULT_REVIEW_LIMITS.max_comment_body_bytes
        ):
            inline_kept.append(
                {"path": c_path, "line": c_line, "side": side, "body": c_body}
            )
        else:
            overflow_comments.append((idx, comment))

    return (
        _unanchored_summary(unanchored, saved_findings, raw_review_body, styled=styled),
        inline_kept,
        overflow_comments,
    )
