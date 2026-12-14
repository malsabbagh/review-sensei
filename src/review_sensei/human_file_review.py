"""Explicit human review of unsupported blobs; never model authorization.

Existing AI coverage stays intact. These records are reference data until a
host authenticates the current review, immutable blobs and live human sources.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from html import escape
from typing import Mapping

from .coverage import CoverageManifest, FileCoverage, HunkCoverage
from .errors import ReviewInputError
from .evidence import evidence_digest
from .validation import validate_repository_path

MAX_FILES = 32
MAX_DOCUMENT_BYTES = 32 * 1024
MAX_SOURCE_BYTES = 8192
_DIGEST = re.compile(r"[a-f0-9]{64}")
_SHA = re.compile(r"[a-f0-9]{40}")
_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


def canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def positive(value: object) -> bool:
    return type(value) is int and value > 0


def digest(value: object) -> bool:
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def sha(value: object) -> bool:
    return isinstance(value, str) and _SHA.fullmatch(value) is not None


def display_path(path: str) -> str:
    """Display exact names without making mentions, links or Markdown commands."""
    return (
        "<code>"
        + escape(canonical(path)).replace("@", "&#64;").replace("`", "&#96;")
        + "</code>"
    )


def _closed(value: object, fields: set[str]) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ReviewInputError("human file review document shape is invalid")
    return value


@dataclass(frozen=True)
class UnsupportedFile:
    """One exact old/new regular blob change, including rename or deletion."""

    path: str
    change: str
    old_blob: str | None
    new_blob: str | None
    old_path: str | None = None
    old_mode: str | None = None
    new_mode: str | None = None

    def __post_init__(self) -> None:
        validate_repository_path(
            self.path, label="human file path", allow_glob_chars=True
        )
        if not isinstance(self.change, str) or self.change not in {
            "added",
            "modified",
            "removed",
            "renamed",
        }:
            raise ReviewInputError("human file change type is invalid")
        for value in (self.old_blob, self.new_blob):
            if value is not None and not sha(value):
                raise ReviewInputError("human file blob identity is invalid")
        for mode, blob in (
            (self.old_mode, self.old_blob),
            (self.new_mode, self.new_blob),
        ):
            if mode is not None and (
                not isinstance(mode, str)
                or mode not in {"100644", "100755"}
                or blob is None
            ):
                raise ReviewInputError("human file mode is invalid")
        if self.change == "added" and (
            self.old_blob is not None or self.new_blob is None
        ):
            raise ReviewInputError("human added file evidence is invalid")
        if self.change == "removed" and (
            self.old_blob is None or self.new_blob is not None
        ):
            raise ReviewInputError("human deleted file evidence is invalid")
        if self.change in {"modified", "renamed"} and (
            self.old_blob is None or self.new_blob is None
        ):
            raise ReviewInputError("human changed file evidence is missing")
        if self.change == "renamed":
            if not isinstance(self.old_path, str) or self.old_path == self.path:
                raise ReviewInputError("human renamed file evidence is invalid")
            validate_repository_path(
                self.old_path, label="human previous path", allow_glob_chars=True
            )
        elif self.old_path is not None:
            raise ReviewInputError("human file previous path is unexpected")

    @property
    def paths(self) -> tuple[str, ...]:
        return (self.old_path, self.path) if self.old_path is not None else (self.path,)

    @property
    def file_id(self) -> str:
        return evidence_digest(
            {"domain": "reviewsensei:unsupported-file:v1", **self.to_dict()}
        )

    def to_dict(self) -> dict[str, object]:
        return dict(
            path=self.path,
            change=self.change,
            old_blob=self.old_blob,
            new_blob=self.new_blob,
            old_path=self.old_path,
            old_mode=self.old_mode,
            new_mode=self.new_mode,
        )

    @classmethod
    def from_dict(cls, value: object) -> UnsupportedFile:
        x = _closed(
            value,
            {
                "path",
                "change",
                "old_blob",
                "new_blob",
                "old_path",
                "old_mode",
                "new_mode",
            },
        )
        if not isinstance(x["path"], str) or not isinstance(x["change"], str):
            raise ReviewInputError("human file fields are invalid")
        optional = {
            k: x[k]
            for k in ("old_blob", "new_blob", "old_path", "old_mode", "new_mode")
        }
        if any(v is not None and not isinstance(v, str) for v in optional.values()):
            raise ReviewInputError("human file fields are invalid")
        return cls(x["path"], x["change"], **optional)  # type: ignore[arg-type]


def is_human_confirmable_file(entry: FileCoverage) -> bool:
    return (entry.outcome == "unsupported" and entry.reason == "binary") or (
        entry.outcome == "excluded-by-policy" and entry.reason == "generated"
    )


def is_human_confirmable_hunk(entry: HunkCoverage) -> bool:
    return entry.outcome == "excluded-by-policy" and entry.reason == "generated"


def coverage_only_binary(coverage: CoverageManifest) -> bool:
    """Return whether human file review can satisfy the remaining coverage.

    Unsupported binary files and generated files excluded by policy qualify.
    Reviewable text hunks do not.
    """
    if not coverage.enumeration_complete or not coverage.files:
        return False
    confirmable_paths = {
        entry.path for entry in coverage.files if is_human_confirmable_file(entry)
    }
    excluded_paths = {
        entry.path
        for entry in coverage.files
        if entry.outcome == "excluded-by-policy" and entry.reason == "generated"
    }
    return (
        bool(confirmable_paths)
        and all(
            entry.outcome == "reviewed" or is_human_confirmable_file(entry)
            for entry in coverage.files
        )
        and all(
            entry.outcome == "reviewed"
            or (entry.path in excluded_paths and is_human_confirmable_hunk(entry))
            for entry in coverage.hunks
        )
    )
