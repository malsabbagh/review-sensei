"""Read-only guidance helpers for V6 PR commentary."""

from __future__ import annotations

from collections.abc import Mapping

from review_sensei.human_file_review import display_path

_UNSUPPORTED_PREVIEW_LIMIT = 10


def unsupported_hunk_guidance(inventory: object) -> str:
    """Show a bounded preview of the exact unreviewed ranges retained on the PR."""
    if not isinstance(inventory, (list, tuple)):
        return ""
    counts: dict[str, int] = {}
    previews: dict[str, list[str]] = {}
    for entry in inventory:
        if not isinstance(entry, Mapping):
            continue
        path = entry.get("path")
        gaps = entry.get("unsupported_hunks")
        if not isinstance(path, str) or not isinstance(gaps, list) or not gaps:
            continue
        counts[path] = counts.get(path, 0) + len(gaps)
        if path not in previews and len(previews) >= _UNSUPPORTED_PREVIEW_LIMIT:
            continue
        path_ranges = previews.get(path, [])
        remaining_slots = _UNSUPPORTED_PREVIEW_LIMIT - len(path_ranges)
        for gap in gaps[:remaining_slots]:
            if not isinstance(gap, Mapping):
                continue
            coords = [
                gap.get(k) for k in ("old_start", "old_count", "new_start", "new_count")
            ]
            if all(type(n) is int and n >= 0 for n in coords):
                path_ranges.append(
                    f"  - `@@ -{coords[0]},{coords[1]} +{coords[2]},{coords[3]} @@`"
                )
        if path_ranges:
            previews[path] = path_ranges
    if not counts:
        return ""
    lines = [
        "### Text requiring human assessment",
        "",
        "These ranges exceeded the automated review limits.",
        "",
    ]
    # Reserve one location for each listed file before spending the extra slots.
    extra_slots = _UNSUPPORTED_PREVIEW_LIMIT - len(previews)
    shown = 0
    for path, path_ranges in previews.items():
        displayed = path_ranges[: 1 + extra_slots]
        extra_slots -= len(displayed) - 1
        shown += len(displayed)
        lines.append(
            f"- {display_path(path)} ({len(displayed)} of {counts[path]} shown)"
        )
        lines.extend(displayed)
    total = sum(counts.values())
    if shown < total:
        lines.append("")
        if len(previews) < len(counts):
            unlisted_ranges = total - sum(counts[path] for path in previews)
            lines.append(
                f"Showing {len(previews)} of {len(counts)} affected files. "
                f"Unlisted files account for {unlisted_ranges} of the {total} ranges."
            )
        lines.append(f"The saved PR inventory lists all {total} unsupported ranges.")
    return "\n".join(lines)


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
