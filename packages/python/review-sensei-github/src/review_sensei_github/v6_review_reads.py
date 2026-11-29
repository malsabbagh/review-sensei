"""Incremental decoding for v6 workflow-token reads using private runner-local scratch."""

from __future__ import annotations

import codecs
import hashlib
import io
import json
import re
import tempfile
import weakref
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from decimal import Decimal
from threading import Lock
from types import MappingProxyType
from typing import Any, BinaryIO

import ijson
from ijson.common import ObjectBuilder

from review_sensei.errors import ReviewInputError

CHUNK_BYTES = 64 * 1024
RAW_BLOB_MEDIA = "application/vnd.github.raw+json"


def _incomplete() -> ReviewInputError:
    return ReviewInputError(
        "GitHub returned incomplete or invalid review input",
        diagnostic="v6_github_response_incomplete",
    )


class _ResponseChunks:
    """Check HTTP framing even when urllib reads a Content-Length body in pieces."""

    def __init__(self, response: BinaryIO, length: str | None) -> None:
        self.response = response
        if length is not None and not (length.isascii() and length.isdecimal()):
            raise _incomplete()
        self.expected = int(length) if length is not None else None
        self.received = 0

    def read(self, size: int) -> bytes:
        if size == 0:
            return b""
        chunk = self.response.read(min(size, CHUNK_BYTES) if size > 0 else CHUNK_BYTES)
        self.received += len(chunk)
        if self.expected is not None and (
            self.received > self.expected
            or (not chunk and self.received != self.expected)
        ):
            raise _incomplete()
        return chunk


class _RecordFile:
    """Share one private temporary file while any decoded page records are in use."""

    def __init__(self) -> None:
        self.file: BinaryIO = tempfile.TemporaryFile()
        weakref.finalize(self, self.file.close)
        self.lock = Lock()
        self.offset = -1
        self.cached: dict[str, Any] = {}

    def append(self, record: dict[str, Any]) -> Mapping[str, Any]:
        encoded = json.dumps(
            record, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode()
        with self.lock:
            offset = self.file.seek(0, io.SEEK_END)
            self.file.write(encoded)
        return MappingProxyType(_StoredRecord(self, offset, len(encoded)))

    def load(self, offset: int, length: int) -> dict[str, Any]:
        with self.lock:
            if self.offset != offset:
                self.file.seek(offset)
                self.cached = json.loads(self.file.read(length))
                self.offset = offset
            return self.cached


@dataclass(frozen=True, eq=False)
class _StoredRecord(Mapping[str, Any]):
    store: _RecordFile
    offset: int
    length: int

    def __getitem__(self, key: str) -> Any:
        return self.store.load(self.offset, self.length)[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self.store.load(self.offset, self.length))

    def __len__(self) -> int:
        return len(self.store.load(self.offset, self.length))


class ReviewJSONReader:
    """Keep an offset per record and at most the current record's decoded fields in memory."""

    def __init__(self) -> None:
        self._records: weakref.ReferenceType[_RecordFile] | None = None

    def read(self, response: BinaryIO, length: str | None) -> Any:
        source = _ResponseChunks(response, length)
        records = self._records() if self._records else None
        document = ObjectBuilder()
        # Inside an array, build and store each object independently, including
        # objects in nested connections such as GraphQL nodes or a Git tree.
        containers: list[str] = []
        record = None
        record_depth = 0
        try:
            for event, value in ijson.basic_parse(source, buf_size=CHUNK_BYTES):
                if event == "number" and isinstance(value, Decimal):
                    value = float(value)
                if (
                    record is None
                    and event == "start_map"
                    and containers[-1:] == ["start_array"]
                ):
                    record = ObjectBuilder()
                    record_depth = len(containers)
                if event in ("start_map", "start_array"):
                    containers.append(event)
                elif event in ("end_map", "end_array"):
                    containers.pop()
                if record is None:
                    document.event(event, value)
                else:
                    record.event(event, value)
                    if len(containers) == record_depth:
                        if records is None:
                            records = _RecordFile()
                            self._records = weakref.ref(records)
                        document.event("string", records.append(record.value))
                        record = None
        except (ijson.JSONError, UnicodeError, ValueError, OverflowError) as exc:
            raise _incomplete() from exc
        # Exhausting the parser validates the closing delimiter, trailing bytes and EOF.
        return document.value


def complete_tree_entries(
    body: Mapping[str, Any],
) -> Iterator[tuple[str, str, str, str]]:
    """A partial tree cannot establish that an omitted path is unchanged."""

    entries = body.get("tree")
    if body.get("truncated") is not False or not isinstance(entries, list):
        raise _incomplete()
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise _incomplete()
        path, sha, mode, kind = (entry.get(k) for k in ("path", "sha", "mode", "type"))
        if (
            not isinstance(path, str)
            or not path
            or path in seen
            or not isinstance(sha, str)
            or re.fullmatch(r"[0-9a-f]{40}", sha) is None
            or not isinstance(mode, str)
            or not mode
            or kind not in ("blob", "tree", "commit")
        ):
            raise _incomplete()
        seen.add(path)
        yield path, sha, mode, kind


@dataclass(frozen=True)
class GitBlob:
    text: str | None


def read_git_blob(response: BinaryIO, length: str | None, sha: str) -> GitBlob:
    """Read raw Git bytes, including binary blobs, and verify the immutable object before use."""

    source = _ResponseChunks(response, length)
    # Git's object hash includes the size before the content. Chunked responses
    # need a complete byte count first. The file closes on every return or error.
    with tempfile.TemporaryFile() as raw, io.StringIO() as text:
        while chunk := source.read(CHUNK_BYTES):
            raw.write(chunk)
        digest = hashlib.sha1(
            f"blob {source.received}\0".encode("ascii"), usedforsecurity=False
        )
        decoder = codecs.getincrementaldecoder("utf-8")()
        binary = False
        raw.seek(0)
        while chunk := raw.read(CHUNK_BYTES):
            digest.update(chunk)
            if not binary:
                try:
                    if b"\0" in chunk:
                        binary = True
                    else:
                        text.write(decoder.decode(chunk))
                except UnicodeDecodeError:
                    binary = True
        if digest.hexdigest() != sha:
            raise _incomplete()
        if not binary:
            try:
                text.write(decoder.decode(b"", final=True))
            except UnicodeDecodeError:
                binary = True
        return GitBlob(None if binary else text.getvalue())
