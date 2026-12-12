"""A strict text inventory for independently checking native review coverage."""

from __future__ import annotations

from hashlib import sha256

from .diff import DiffFileRecord, analyze_diff
from .errors import ReviewInputError

_SCHEMA_VERSION = "1.0"
_REGULAR_MODES = {"100644", "100755"}


def _require_regular_file_mode(record: DiffFileRecord) -> None:
    expected = (
        "new file mode "
        if record.old_path is None
        else "deleted file mode "
        if record.new_path is None
        else "index "
    )
    mode_found = False
    index_seen = False
    for line in record.header.split("\n"):
        # Only file metadata, never source lines within a hunk, can declare a mode.
        if line.startswith(("copy from ", "copy to ")):
            raise ReviewInputError("diff inventory does not support copy changes")
        if line.startswith(("old mode ", "new mode ")):
            raise ReviewInputError("diff inventory does not support mode changes")
        if line.startswith("index "):
            fields = line.split()
            if index_seen or len(fields) not in (2, 3):
                raise ReviewInputError(
                    "diff inventory has ambiguous file mode metadata"
                )
            index_seen = True
            if len(fields) == 2:
                # Git does not repeat the mode here on additions and deletions.
                continue
            declaration, mode = "index ", fields[-1]
        elif line.startswith("new file mode "):
            declaration, mode = "new file mode ", line.removeprefix("new file mode ")
        elif line.startswith("deleted file mode "):
            declaration, mode = (
                "deleted file mode ",
                line.removeprefix("deleted file mode "),
            )
        else:
            continue
        if mode not in _REGULAR_MODES:
            raise ReviewInputError("diff inventory requires regular files")
        if mode_found or declaration != expected:
            raise ReviewInputError("diff inventory has ambiguous file mode metadata")
        mode_found = True
    if not mode_found:
        raise ReviewInputError(
            "diff inventory requires explicit regular file mode metadata"
        )


def build_diff_inventory(diff: str) -> dict[str, object]:
    """Return the bounded original text inventory, never a review result."""

    analysis = analyze_diff(diff)
    if not analysis.enumeration_complete or not analysis.file_records:
        raise ReviewInputError("diff inventory requires complete text file records")
    if analysis.binary_paths or any(record.binary for record in analysis.file_records):
        raise ReviewInputError("diff inventory does not support binary changes")
    if analysis.renamed_paths:
        raise ReviewInputError("diff inventory does not support rename or copy changes")

    paths: dict[str, None] = {}
    hunks: list[dict[str, object]] = []
    for record in analysis.file_records:
        path = record.canonical_path
        if path is None or not record.hunks:
            raise ReviewInputError("diff inventory requires text hunks for every file")
        if path in paths:
            raise ReviewInputError("diff inventory requires unique file records")
        _require_regular_file_mode(record)
        paths[path] = None
        for hunk in record.hunks:
            hunk_path = hunk.new_path if hunk.new_path is not None else hunk.old_path
            if path != hunk_path or hunk.index != len(hunks) + 1:
                raise ReviewInputError(
                    "diff inventory could not bind its original hunks"
                )
            hunks.append({"index": hunk.index, "path": path})
    if set(paths) != set(analysis.changed_paths) or len(hunks) != analysis.diff_hunks:
        raise ReviewInputError("diff inventory is incomplete")

    return {
        "schema_version": _SCHEMA_VERSION,
        # CLI input uses read_bounded_utf8: strict UTF-8 read in binary mode.
        # Re-encoding therefore preserves every byte, including CR and final LF.
        "diff_sha256": sha256(diff.encode("utf-8")).hexdigest(),
        "paths": list(paths),
        "hunks": hunks,
    }
