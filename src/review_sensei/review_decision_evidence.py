"""Bounded, host-owned evidence. Nothing here executes or imports reviewed source."""

from __future__ import annotations

import hashlib
import io
import math
import re
import time
from collections.abc import Callable, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from .context import _is_secret_like
from .decision_configuration import DecisionConfiguration
from .decision_provider import digest
from .errors import ReviewInputError
from .evidence import EvidenceRecord
from .models import ReviewComment
from .validation import validate_repository_path

KINDS = frozenset(
    ("enclosing_scope", "symbol_definition", "caller", "test_file", "related_diff_hunk")
)
_HEAD = re.compile(r"[0-9a-f]{40}\Z")
_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: |\r?$)")
MAX_SOURCE_BLOB = 256 * 1024
MAX_READ_PATHS_PER_HOP = 8
MAX_EXCERPTS_PER_HOP = 6
_FETCH_DEADLINE = ContextVar[float | None]("decision_evidence_deadline", default=None)


def evidence_read_timeout(maximum: float) -> float:
    """Limit underlying Git and GitHub reads to this decision's remaining time."""
    deadline = _FETCH_DEADLINE.get()
    return (
        maximum
        if deadline is None
        else min(maximum, max(0.0, deadline - time.monotonic()))
    )


def _lines(text: str) -> list[str]:
    """Git line numbers use LF only (including CR in a CRLF line)."""
    return list(io.StringIO(text, newline="\n"))


def safe_source_path(path: str) -> bool:
    try:
        validate_repository_path(path, label="evidence path", allow_glob_chars=True)
    except (ValueError, TypeError, ReviewInputError):
        return False
    return not any(
        part.startswith(".") or _is_secret_like(Path(part)) for part in path.split("/")
    )


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PinnedEvidenceExcerpt:
    path: str
    head_sha: str
    start_line: int
    end_line: int
    symbol_id: str | None
    kind: str
    text: str
    sha256: str

    def __post_init__(self) -> None:
        if (
            not safe_source_path(self.path)
            or not _HEAD.fullmatch(self.head_sha)
            or self.kind not in KINDS
            or type(self.start_line) is not int
            or type(self.end_line) is not int
            or self.start_line < 1
            or self.end_line < self.start_line
            or not self.text
            or "\0" in self.text
            or len(self.text.encode("utf-8")) > MAX_SOURCE_BLOB
            or len(_lines(self.text)) != self.end_line - self.start_line + 1
            or self.sha256 != _sha(self.text)
            or (
                self.symbol_id is not None
                and re.fullmatch(r"[\w.$:#-]{1,256}", self.symbol_id) is None
            )
        ):
            raise ReviewInputError("invalid pinned decision evidence")

    def provenance(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "head_sha": self.head_sha,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "symbol_id": self.symbol_id,
            "sha256": self.sha256,
            "kind": self.kind,
        }

    def as_evidence(self) -> dict[str, Any]:
        return {**self.provenance(), "text": self.text}


def original_head_excerpts(
    path: str, head_sha: str, evidence: Sequence[Mapping[str, Any]]
) -> tuple[PinnedEvidenceExcerpt, ...]:
    """Extract exactly the RHS bytes of complete authenticated unified hunk records."""
    if (
        not isinstance(head_sha, str)
        or not _HEAD.fullmatch(head_sha)
        or not safe_source_path(path)
    ):
        return ()
    result = []
    for item in evidence:
        hunk = item.get("text")
        if (
            item.get("kind") != "reviewed_diff_hunk"
            or not isinstance(hunk, str)
            or len(hunk.encode("utf-8")) > MAX_SOURCE_BLOB
            or digest(hunk) != item.get("sha256")
        ):
            continue
        lines = _lines(hunk)
        match = _HEADER.match(lines[0]) if lines else None
        if match is None:
            continue
        rhs: list[str] = []
        lhs_count = 0
        previous = ""
        valid = True
        for line in lines[1:]:
            op = line[:1]
            if op in ("+", " "):
                rhs.append(line[1:])
            if op in ("-", " "):
                lhs_count += 1
            if (
                op == "\\"
                and line.rstrip("\r\n") == "\\ No newline at end of file"
                and previous in ("+", " ", "-")
            ):
                if previous in ("+", " "):
                    rhs[-1] = rhs[-1].removesuffix("\n")
                previous = ""
                continue
            if op not in ("+", "-", " "):
                valid = False
                break
            previous = op
        start = int(match[3])
        text = "".join(rhs)
        if (
            not valid
            or start < 1
            or not text
            or lhs_count != int(match[2] or "1")
            or len(rhs) != int(match[4] or "1")
        ):
            continue
        result.append(
            PinnedEvidenceExcerpt(
                path,
                head_sha,
                start,
                start + len(rhs) - 1,
                None,
                "related_diff_hunk",
                text,
                _sha(text),
            )
        )
    return tuple(result)


def original_head_range(
    record: EvidenceRecord, start_line: int, end_line: int
) -> PinnedEvidenceExcerpt | None:
    """Read a contiguous range entirely present in one verified changed-file hunk."""
    head = record.snapshot.head_sha
    if not head or not record.complete or record.analysis is None:
        return None
    for hunk in record.analysis.hunk_records:
        if hunk.new_start <= start_line <= end_line < hunk.new_start + hunk.new_count:
            excerpts = original_head_excerpts(
                record.path,
                head,
                [
                    {
                        "kind": "reviewed_diff_hunk",
                        "text": hunk.text,
                        "sha256": digest(hunk.text),
                    }
                ],
            )
            if len(excerpts) != 1:
                return None
            first = excerpts[0].start_line
            if start_line < first or end_line > excerpts[0].end_line:
                return None
            sliced = _lines(excerpts[0].text)[start_line - first : end_line - first + 1]
            if len(sliced) != end_line - start_line + 1:
                return None
            text = "".join(sliced)
            return PinnedEvidenceExcerpt(
                record.path,
                head,
                start_line,
                end_line,
                None,
                "related_diff_hunk",
                text,
                _sha(text),
            )
    return None


def _substantive(line: str) -> bool:
    s = line.strip()
    return bool(
        s
        and not s.startswith(("#", "//", "/*", "*", "*/"))
        and any(c.isalnum() for c in s)
    )


@dataclass
class CoveredEvidenceIndex:
    """Coverage is local to one finding and one immutable revision."""

    head_sha: str
    lines: dict[str, set[int]] = field(default_factory=dict)
    symbols: set[tuple[str, str]] = field(default_factory=set)

    @classmethod
    def from_hunks(
        cls, path: str, head_sha: str, evidence: Sequence[Mapping[str, Any]]
    ) -> CoveredEvidenceIndex:
        index = cls(head_sha)
        for item in original_head_excerpts(path, head_sha, evidence):
            index.record(item)
        return index

    def would_advance(self, item: PinnedEvidenceExcerpt) -> bool:
        if self.head_sha != item.head_sha:
            return False
        shown = self.lines.get(item.path, set())
        # A symbol label cannot relabel the same already-shown body as new.
        # Likewise, a window that merely pads it with trivia does not advance.
        return any(
            n not in shown and _substantive(line)
            for n, line in enumerate(_lines(item.text), item.start_line)
        )

    def record(self, item: PinnedEvidenceExcerpt) -> None:
        self.lines.setdefault(item.path, set()).update(
            range(item.start_line, item.end_line + 1)
        )
        if item.symbol_id:
            self.symbols.add((item.path, item.symbol_id))

    def add(self, item: PinnedEvidenceExcerpt) -> bool:
        if not self.would_advance(item):
            return False
        self.record(item)
        return True


@dataclass(frozen=True)
class EvidenceFetchBudget:
    calls: int
    files: int
    bytes: int
    # Previously admitted distinct files can yield new executable lines even at
    # the distinct-file ceiling.
    known_paths: frozenset[str] = frozenset()


class DecisionEvidenceFetcher(Protocol):
    def fetch(
        self,
        *,
        head_sha: str,
        candidate_comment: ReviewComment,
        covered_evidence_index: CoveredEvidenceIndex,
        fetch_round: int,
        remaining_finding_budget: EvidenceFetchBudget,
        remaining_review_budget: EvidenceFetchBudget,
    ) -> Sequence[PinnedEvidenceExcerpt]: ...


@dataclass
class _Candidate:
    index: CoveredEvidenceIndex
    comment: ReviewComment
    calls: int = 0
    bytes: int = 0
    paths: set[str] = field(default_factory=set)
    reason: str | None = None


class DecisionEvidenceSession:
    """One review's allowance shared across all candidates/batches.

    Callers must only invoke this after verified dispatch + policy eligibility.
    A failed/empty read consumes a fetch call, never a new provider permission.
    """

    def __init__(
        self,
        config: DecisionConfiguration,
        fetcher: DecisionEvidenceFetcher,
        head_sha: str,
        *,
        total_calls_used: int = 0,
        total_bytes_used: int = 0,
        checkpoint: Callable[[int, int], None] | None = None,
    ) -> None:
        if not _HEAD.fullmatch(head_sha) or any(
            type(v) is not int or v < 0 or v > maximum
            for v, maximum in (
                (total_calls_used, config.max_total_evidence_fetch_calls),
                (total_bytes_used, config.max_total_evidence_fetch_bytes),
            )
        ):
            raise ReviewInputError(
                "invalid decision fetch session identity or counters"
            )
        self.config = config
        self.fetcher = fetcher
        self.head_sha = head_sha
        self.total_calls_used = total_calls_used
        self.total_bytes_used = total_bytes_used
        self.checkpoint = checkpoint
        self._candidates: dict[str, _Candidate] = {}

    def restore_spend(self, calls: int, nbytes: int) -> None:
        """Add an authenticated completed batch's charge exactly once on cold restore."""
        if any(type(v) is not int or v < 0 for v in (calls, nbytes)):
            raise ReviewInputError("invalid recovered decision fetch counters")
        if (
            calls + self.total_calls_used > self.config.max_total_evidence_fetch_calls
            or nbytes + self.total_bytes_used
            > self.config.max_total_evidence_fetch_bytes
        ):
            raise ReviewInputError("recovered evidence spend exceeds review limit")
        self.total_calls_used += calls
        self.total_bytes_used += nbytes

    def round_count(self, candidate_key: str) -> int:
        c = self._candidates.get(candidate_key)
        return c.calls if c else 0

    def stop_reason(self, candidate_key: str) -> str | None:
        c = self._candidates.get(candidate_key)
        return c.reason if c else None

    def fetch_next(
        self,
        candidate_key: str,
        comment: ReviewComment,
        evidence: Sequence[Mapping[str, Any]],
        *,
        remaining_seconds: float | None = None,
    ) -> tuple[PinnedEvidenceExcerpt, ...]:
        c = self._candidates.get(candidate_key)
        if c is None:
            c = self._candidates[candidate_key] = _Candidate(
                CoveredEvidenceIndex.from_hunks(comment.path, self.head_sha, evidence),
                comment,
            )
        if c.comment != comment:
            raise ReviewInputError("reused decision fetch candidate identity")
        if c.reason:
            return ()
        cfg = self.config
        remaining = EvidenceFetchBudget(
            cfg.max_evidence_fetch_rounds - c.calls,
            cfg.max_evidence_fetch_files - len(c.paths),
            cfg.max_evidence_fetch_bytes - c.bytes,
            frozenset(c.paths),
        )
        review = EvidenceFetchBudget(
            cfg.max_total_evidence_fetch_calls - self.total_calls_used,
            remaining.files,
            cfg.max_total_evidence_fetch_bytes - self.total_bytes_used,
            remaining.known_paths,
        )
        if min(remaining.calls, review.calls, remaining.bytes, review.bytes) <= 0:
            c.reason = "budget_exhausted"
            return ()
        seconds = (
            cfg.timeout_ms / 1000 if remaining_seconds is None else remaining_seconds
        )
        if not math.isfinite(seconds) or seconds <= 0:
            c.reason = "deadline_exceeded"
            return ()
        deadline = time.monotonic() + min(seconds, cfg.timeout_ms / 1000)
        self.total_calls_used += 1
        c.calls += 1
        if self.checkpoint:
            self.checkpoint(self.total_calls_used, self.total_bytes_used)
        # Give the host a snapshot, not a write handle into the authenticated index.
        snapshot = CoveredEvidenceIndex(
            self.head_sha,
            {k: set(v) for k, v in c.index.lines.items()},
            set(c.index.symbols),
        )
        token = _FETCH_DEADLINE.set(deadline)
        try:
            reply = self.fetcher.fetch(
                head_sha=self.head_sha,
                candidate_comment=comment,
                covered_evidence_index=snapshot,
                fetch_round=c.calls,
                remaining_finding_budget=remaining,
                remaining_review_budget=review,
            )
        except (ReviewInputError, ValueError, TypeError, OSError):
            c.reason = "incomplete_evidence"
            return ()
        finally:
            _FETCH_DEADLINE.reset(token)
        if time.monotonic() >= deadline:
            c.reason = "deadline_exceeded"
            return ()
        accepted: list[PinnedEvidenceExcerpt] = []
        seen_new: set[str] = set()
        spent = 0
        size_refusal = False
        for item in reply[:MAX_EXCERPTS_PER_HOP]:
            if not isinstance(item, PinnedEvidenceExcerpt) or not c.index.would_advance(
                item
            ):
                continue
            new_path = item.path not in c.paths and item.path not in seen_new
            charge = len(item.text.encode("utf-8"))
            if (new_path and len(seen_new) >= remaining.files) or spent + charge > min(
                remaining.bytes, review.bytes
            ):
                size_refusal = True
                continue
            if new_path:
                seen_new.add(item.path)
            c.index.record(item)
            accepted.append(item)
            spent += charge
        if not accepted:
            c.reason = "budget_exhausted" if size_refusal else "no_new_evidence"
        c.paths.update(seen_new)
        c.bytes += spent
        self.total_bytes_used += spent
        if self.checkpoint and spent:
            self.checkpoint(self.total_calls_used, self.total_bytes_used)
        return tuple(accepted)
