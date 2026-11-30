"""Place v6 comments using GitHub's verified diff and the saved review summary."""

from __future__ import annotations

import json
import re
from collections import Counter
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

from .publication import _FINDING_MARKER_V2_RE, finding_instance_marker

_CLASSIFICATION_FIELDS = ("blocking", "effective_blocking", "needs_human", "severity")

# The renderer escapes heading and label syntax in prose, but preserves bold
# paragraphs. Only a full bold location followed by the writer's classification
# paragraph starts a finding. Section headings can also separate saved content.
_RENDERED_SECTION_BREAK = re.compile(
    r"\n\n(?=### [^\n]+(?:\n\n|\Z)|"
    r"\*\*[^\n]+\*\*\n\n\[(?:required fix|required decision|optional)\]"
    r"(?: \[[^\n]*\])?\n\n)"
)


def _matches_retained_body(body: str, finding: ReviewComment) -> bool:
    if body == finding.body:
        return True
    # The v6 writer appends two markers to the display text. Recognize only
    # that complete suffix, so extra prose cannot disappear on restoration.
    parts = body.rsplit("\n\n", 2)
    if len(parts) != 3:
        return False
    marker = _FINDING_MARKER_V2_RE.fullmatch(parts[2])
    return (
        marker is not None
        and (marker["blocking"] == "true") == finding.blocks_approval
        and (marker["human"] == "true") == finding.needs_human
        and parts[0]
        == finding.body.replace("<!-- reviewsensei:", "&lt;!-- reviewsensei:")
        and parts[1] == finding_instance_marker(finding)
    )


def _unanchored_summary(
    comments: Sequence[tuple[int, dict[str, Any]]],
    rows: object,
    review_body: str,
) -> str:
    """Retain each unplaced comment, reusing the writer's classified summary row."""
    if not comments:
        return review_body
    retained: dict[
        tuple[str, int | None, str], list[tuple[ReviewComment, Mapping[str, Any]]]
    ] = {}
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
                (finding, row)
            )

    rendered_sections = _RENDERED_SECTION_BREAK.split(review_body.rstrip("\n"))
    # The writer strips the assembled summary, so only its final section can
    # lose trailing whitespace from the finding body. Consume it at most once.
    final_section: str | None = rendered_sections.pop()
    rendered_rows = Counter(rendered_sections)
    sections = [review_body]
    for idx, comment in comments:
        path, line, side = comment.get("path"), comment.get("line"), comment.get("side")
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
        matches = [
            (
                index,
                all(
                    key not in comment or comment[key] == row.get(key)
                    for key in _CLASSIFICATION_FIELDS
                ),
            )
            for index, (finding, row) in enumerate(sources)
            if _matches_retained_body(body, finding)
        ]
        matched = next((match for match in matches if match[1]), None)
        if matched is None and len(matches) == 1:
            # The identity is unambiguous. Keep all supplied fields, including
            # any candidate-specific classification, in a separate body row.
            matched = matches[0]
        if matched is not None:
            source_index, same_classification = matched
            finding, row = sources.pop(source_index)
            rendered = render_markdown_finding(finding)
            if same_classification:
                if rendered_rows[rendered]:
                    rendered_rows[rendered] -= 1
                    continue
                if final_section == rendered or final_section == rendered.rstrip():
                    final_section = None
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
        elif len(inline_kept) < max_inline and len(c_body.encode("utf-8")) <= 16_384:
            inline_kept.append(
                {"path": c_path, "line": c_line, "side": side, "body": c_body}
            )
        else:
            overflow_comments.append((idx, comment))

    return (
        _unanchored_summary(unanchored, saved_findings, raw_review_body),
        inline_kept,
        overflow_comments,
    )
