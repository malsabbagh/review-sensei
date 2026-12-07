"""Selection over immutable source objects. No workspace imports or model-chosen paths."""

from __future__ import annotations

import ast
import hashlib
import os
import re
import subprocess
import threading
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path, PurePosixPath

from .context import _base_identifier, _matches, _symbol_span
from .models import ReviewComment
from .review_decision_evidence import (
    _HEAD,
    MAX_EXCERPTS_PER_HOP,
    MAX_READ_PATHS_PER_HOP,
    MAX_SOURCE_BLOB,
    CoveredEvidenceIndex,
    EvidenceFetchBudget,
    PinnedEvidenceExcerpt,
    _lines,
    evidence_read_timeout,
    safe_source_path,
)

_SOURCE_EXT = frozenset((".py", ".pyi", ".ts", ".tsx", ".js", ".jsx"))
_DEF = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_IDENT = re.compile(r"^[A-Za-z_]\w{0,100}$")


def _allowed(path: str, patterns: Sequence[str]) -> bool:
    return (
        safe_source_path(path)
        and PurePosixPath(path).suffix.lower() in _SOURCE_EXT
        and any(_matches(path, pattern) for pattern in patterns)
    )


class PinnedSourceDecisionEvidenceFetcher:
    """Seek an enclosing definition and related named definitions, callers or tests.

    Inventory, anchor and actual static references are host data. The model cannot
    supply arbitrary repository paths, selectors, URLs, or commands. This is a
    bounded search for witnesses, never proof that a caller or test does not exist.
    """

    def __init__(
        self,
        *,
        head_sha: str,
        read: Callable[[str], str | None],
        paths: Iterable[str],
        validate_head: Callable[[], bool],
        allowed_paths: Sequence[str] = ("**",),
        exact_paths: frozenset[str] | None = None,
    ) -> None:
        self.head_sha = head_sha
        self.read = read
        self.validate_head = validate_head
        self.allowed_paths = tuple(allowed_paths)
        self.exact_paths = exact_paths
        self.paths = tuple(sorted({p for p in paths if self._allows(p)}))[:4000]

    def _allows(self, path: str) -> bool:
        return (self.exact_paths is None or path in self.exact_paths) and _allowed(
            path, self.allowed_paths
        )

    def fetch(
        self,
        *,
        head_sha: str,
        candidate_comment: ReviewComment,
        covered_evidence_index: CoveredEvidenceIndex,
        fetch_round: int,
        remaining_finding_budget: EvidenceFetchBudget,
        remaining_review_budget: EvidenceFetchBudget,
    ) -> tuple[PinnedEvidenceExcerpt, ...]:
        c = candidate_comment
        if (
            head_sha != self.head_sha
            or head_sha != covered_evidence_index.head_sha
            or not self._allows(c.path)
            or not self.validate_head()
            or min(remaining_review_budget.bytes, remaining_finding_budget.bytes) <= 0
        ):
            return ()
        source = self.read(c.path)
        if source is None:
            return ()
        paths = [c.path]
        origin = PurePosixPath(c.path)
        target: set[str] = set()
        caller_targets: set[str] = set()
        imports: list[str] = []
        anchor_span: tuple[int, int] | None = None
        anchor_symbol: str | None = None

        def tree(path: str, text: str) -> ast.Module | None:
            if PurePosixPath(path).suffix not in (".py", ".pyi"):
                return None
            try:
                return ast.parse(text)
            except (ValueError, SyntaxError, RecursionError):
                return None

        parsed = tree(c.path, source)
        if parsed:
            defs = [n for n in ast.walk(parsed) if isinstance(n, _DEF)]
            matches = [
                n
                for n in defs
                if c.side == "RIGHT"
                and c.line is not None
                and n.lineno <= c.line <= (n.end_lineno or n.lineno)
            ]
            if not matches and c.symbol:
                # FILE/symbol anchors must bind to a unique actual declaration.
                named = [n for n in defs if n.name == c.symbol.split(".")[-1]]
                matches = named if len(named) == 1 else []
            if matches:
                anchor = min(
                    matches, key=lambda n: (n.end_lineno or n.lineno) - n.lineno
                )
                anchor_span = _symbol_span(anchor)
                anchor_symbol = anchor.name
                caller_targets.add(anchor.name)
                target.add(anchor.name)
                target.update(
                    _base_identifier(n.func)
                    for n in ast.walk(anchor)
                    if isinstance(n, ast.Call)
                )
                target.discard("")
                for n in ast.walk(parsed):
                    if (
                        isinstance(n, ast.ImportFrom)
                        and n.module
                        and any(
                            (alias.asname or alias.name) in target for alias in n.names
                        )
                    ):
                        imports.append(n.module.replace(".", "/") + ".py")
                        for alias in n.names:
                            if (alias.asname or alias.name) in target:
                                target.add(alias.name)
        elif c.side == "RIGHT" and c.line is not None:
            # For languages without a trusted parser, use a small, explicitly
            # local line witness, not fabricated function control-flow or scope.
            anchor_span = (max(1, c.line - 4), min(len(_lines(source)), c.line + 4))
        if not anchor_span:
            # A FILE finding without a unique declaration has no safe location.
            # Select only current-head ranges from the originally reviewed hunks.
            for line_no in sorted(covered_evidence_index.lines.get(c.path, ())):
                if parsed:
                    m = [
                        d
                        for d in defs
                        if d.lineno <= line_no <= (d.end_lineno or d.lineno)
                    ]
                    if m:
                        d = min(m, key=lambda d: (d.end_lineno or d.lineno) - d.lineno)
                        anchor_span, anchor_symbol = _symbol_span(d), d.name
                        caller_targets.add(d.name)
                        target.add(d.name)
                        break
        for rel in sorted(set(imports)):
            paths.extend(
                str(p / rel) if str(p) != "." else rel
                for p in (
                    origin.parent,
                    *list(origin.parents)[1:3],
                    PurePosixPath("."),
                    PurePosixPath("src"),
                )
            )
            paths.extend(p for p in self.paths if p == rel or p.endswith("/" + rel))
            paths.append(str(origin.with_name(PurePosixPath(rel).name)))
        test_filename = f"test_{origin.stem}.py"
        paths.extend(p for p in self.paths if PurePosixPath(p).name == test_filename)
        paths.extend(
            [f"tests/{test_filename}", str(origin.parent / "tests" / test_filename)]
        )
        paths.extend(p for p in self.paths if p != c.path)
        candidates = list(dict.fromkeys(p for p in paths if self._allows(p)))[
            :MAX_READ_PATHS_PER_HOP
        ]
        excerpts = []
        used = 0
        new_paths: set[str] = set()
        for p in candidates:
            if (
                p not in remaining_finding_budget.known_paths
                and p not in new_paths
                and len(new_paths) >= remaining_finding_budget.files
            ):
                continue
            data = source if p == c.path else self.read(p)
            if not data or len(data.encode("utf-8")) > MAX_SOURCE_BLOB:
                continue
            lines = _lines(data)
            ranges: list[tuple[int, int, str | None, str]] = []
            if p == c.path and anchor_span:
                ranges.append((*anchor_span, anchor_symbol, "enclosing_scope"))
            ptree = parsed if p == c.path else tree(p, data)
            if ptree and target:
                for node in ast.walk(ptree):
                    if not isinstance(node, _DEF):
                        continue
                    span = _symbol_span(node)
                    if span is None or (p == c.path and span == anchor_span):
                        continue
                    if node.name in target:
                        kind = "symbol_definition"
                    elif caller_targets and any(
                        isinstance(x, ast.Call)
                        and _base_identifier(x.func) in caller_targets
                        for x in ast.walk(node)
                    ):
                        kind = (
                            "test_file" if node.name.startswith("test_") else "caller"
                        )
                    else:
                        continue
                    ranges.append((*span, node.name, kind))
            for start, end, symbol, kind in ranges:
                if not (1 <= start <= end <= len(lines)):
                    continue
                text = "".join(lines[start - 1 : end])
                raw = text.encode("utf-8")
                if (
                    len(raw) + used
                    > min(remaining_review_budget.bytes, remaining_finding_budget.bytes)
                    or not raw
                ):
                    continue
                item = PinnedEvidenceExcerpt(
                    p,
                    head_sha,
                    start,
                    end,
                    symbol,
                    kind,
                    text,
                    hashlib.sha256(raw).hexdigest(),
                )
                if not covered_evidence_index.would_advance(item) or item in excerpts:
                    continue
                if p not in remaining_finding_budget.known_paths:
                    new_paths.add(p)
                used += len(raw)
                excerpts.append(item)
                # One new semantic block per hop lets Clef stop before extra reads.
                break
            if excerpts:
                break
        return tuple(excerpts[:MAX_EXCERPTS_PER_HOP]) if self.validate_head() else ()


class LocalGitSource:
    """Read only regular blobs under one pinned Git tree, not the checkout."""

    def __init__(self, root: Path, head_sha: str):
        self.root, self.head_sha = Path(root).resolve(), head_sha

    def run_git(self, *args: str, limit: int = MAX_SOURCE_BLOB) -> bytes | None:
        # Avoid replacement refs, external diff/textconv, shell, prompt, or a
        # partial-clone's implicit network fetch. Only inherited locale and PATH
        # are useful to this local immutable object reader.
        env = {
            "PATH": os.defpath,
            "LC_ALL": "C",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_ALLOW_PROTOCOL": "",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
        timeout = evidence_read_timeout(4)
        if timeout <= 0:
            return None
        try:
            with subprocess.Popen(
                ["git", "--literal-pathspecs", "-C", str(self.root), *args],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                env=env,
            ) as process:
                assert process.stdout is not None
                timer = threading.Timer(timeout, process.kill)
                timer.daemon = True
                timer.start()
                try:
                    raw = process.stdout.read(limit + 1)
                    if len(raw) > limit:
                        process.kill()
                        return None
                    return raw if process.wait() == 0 else None
                finally:
                    timer.cancel()
        except (OSError, subprocess.SubprocessError):
            return None

    def live(self) -> bool:
        return bool(
            _HEAD.fullmatch(self.head_sha)
            and self.run_git("rev-parse", "--verify", "HEAD^{commit}", limit=42)
            == (self.head_sha + "\n").encode()
        )

    def read(self, path: str) -> str | None:
        if not safe_source_path(path) or not _HEAD.fullmatch(self.head_sha):
            return None
        # ls-tree does not traverse gitlinks or symlinks. The size check is
        # before 'cat-file' so no multi-GB blob is buffered before clipping.
        row = self.run_git("ls-tree", "-lz", self.head_sha, "--", path, limit=8192)
        if not row or row.count(b"\0") != 1:
            return None
        meta, sep, name = row[:-1].partition(b"\t")
        fields = meta.split()
        if (
            not sep
            or name != path.encode()
            or len(fields) != 4
            or fields[0] not in (b"100644", b"100755")
            or fields[1] != b"blob"
            or not fields[3].isdigit()
            or int(fields[3]) > MAX_SOURCE_BLOB
            or not re.fullmatch(b"[0-9a-f]{40}", fields[2])
        ):
            return None
        raw = self.run_git("cat-file", "blob", fields[2].decode("ascii"))
        if raw is None or b"\0" in raw or len(raw) != int(fields[3]):
            return None
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return None


def local_decision_evidence_fetcher(
    root: Path,
    head_sha: str | None,
    diff: str,
    *,
    base_sha: str | None,
    changed_paths: Iterable[str],
    allowed_paths: Sequence[str] = ("**",),
    exact_paths: frozenset[str] | None = None,
) -> PinnedSourceDecisionEvidenceFetcher | None:
    """Raw CLI input is not authenticated just because it was given a commit ID."""
    if head_sha is None:
        resolved = LocalGitSource(root, "").run_git(
            "rev-parse", "--verify", "HEAD^{commit}", limit=42
        )
        if resolved is None:
            return None
        head_sha = resolved.strip().decode("ascii", errors="replace")
    if not _HEAD.fullmatch(head_sha) or (
        base_sha is not None and not _HEAD.fullmatch(base_sha)
    ):
        return None
    store = LocalGitSource(root, head_sha)
    if not store.live():
        return None
    # Compare against Git's exact immutable commit-to-commit diff; never
    # bless a synthetic local-session fingerprint or the current dirty tree.
    raw = store.run_git(
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        base_sha or head_sha + "^",
        head_sha,
        "--",
        limit=8_388_608,
    )
    if raw is None or raw != diff.encode("utf-8"):
        return None
    return PinnedSourceDecisionEvidenceFetcher(
        head_sha=head_sha,
        read=store.read,
        validate_head=store.live,
        paths=changed_paths,
        allowed_paths=allowed_paths,
        exact_paths=exact_paths,
    )
