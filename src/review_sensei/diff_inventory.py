"""A strict text inventory for independently checking native review coverage."""

from __future__ import annotations

from hashlib import sha256

from .diff import analyze_diff
from .errors import ReviewInputError

_SCHEMA_VERSION = "1.0"
_REGULAR_MODES = {"100644", "100755"}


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
        for line in record.header.split("\n"):
            # The canonical parser permits these Git metadata records, but
            # they cannot be represented as regular-file text coverage.
            if line.startswith(("copy from ", "copy to ")):
                raise ReviewInputError("diff inventory does not support copy changes")
            if line.startswith(("old mode ", "new mode ")):
                raise ReviewInputError("diff inventory does not support mode changes")
            if line.startswith(("new file mode ", "deleted file mode ")):
                if line.rsplit(" ", 1)[-1] not in _REGULAR_MODES:
                    raise ReviewInputError("diff inventory requires regular files")
            elif line.startswith("index "):
                fields = line.split()
                if len(fields) not in (2, 3) or (
                    len(fields) == 3 and fields[-1] not in _REGULAR_MODES
                ):
                    raise ReviewInputError("diff inventory requires regular files")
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
