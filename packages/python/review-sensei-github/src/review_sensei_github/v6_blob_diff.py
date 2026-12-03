"""Reconcile one file's unified diff with both immutable Git blobs."""

from __future__ import annotations

import difflib
from io import StringIO

from review_sensei.diff import DiffFileRecord

_NO_NEWLINE = "\\ No newline at end of file"


class BlobLineEvidence:
    def __init__(self, base_text: str | None, head_text: str | None) -> None:
        # Git counts LF-delimited lines, not Python's larger set of Unicode
        # line separators. Preserve CR and whether the final LF is present.
        self.base = list(StringIO(base_text or "", newline="\n"))
        self.head = list(StringIO(head_text or "", newline="\n"))

    def matches(self, record: DiffFileRecord) -> bool:
        """Check hunk positions, both sides of every edit, and all unchanged gaps."""
        if record.binary:
            return False
        old = new = 0
        for hunk in record.hunks:
            # A zero-length range names the line *before* its boundary.
            old_start = hunk.old_start - int(hunk.old_count != 0)
            new_start = hunk.new_start - int(hunk.new_count != 0)
            gap = old_start - old
            if (
                gap < 0
                or gap != new_start - new
                or old_start + hunk.old_count > len(self.base)
                or new_start + hunk.new_count > len(self.head)
                or self.base[old:old_start] != self.head[new:new_start]
            ):
                return False
            old, new = old_start, new_start
            rows = hunk.text.removesuffix("\n").split("\n")
            i = 1  # skip the unified hunk header
            while i < len(rows):
                row = rows[i]
                i += 1
                if not row or row[0] not in " +-":
                    return False
                content = row[1:]
                if i < len(rows) and rows[i] == _NO_NEWLINE:
                    i += 1
                else:
                    content += "\n"
                if row[0] in " -":
                    if old >= len(self.base) or self.base[old] != content:
                        return False
                    old += 1
                if row[0] in " +":
                    if new >= len(self.head) or self.head[new] != content:
                        return False
                    new += 1
            if old != old_start + hunk.old_count or new != new_start + hunk.new_count:
                return False
        return self.base[old:] == self.head[new:]

    def unified_diff(self, fromfile: str, tofile: str) -> str:
        # difflib returns the final source line unterminated, but does not add
        # Git's EOF marker. Frame each record without inventing a source LF.
        return "".join(
            row if row.endswith("\n") else f"{row}\n{_NO_NEWLINE}\n"
            for row in difflib.unified_diff(
                self.base, self.head, fromfile=fromfile, tofile=tofile
            )
        )
