"""Product-level subprocess role classification and native execution effect ledger.

Promotes the proven PR #963 (`565260c69d1c710045d5e57780b22a7fd9e7de93`) Git vs.
test-execution subprocess classifier into ``review_sensei`` and records native
review, provider, Decision, charge, test, approval, publication, and workspace
write events separately from read-only inspection and private journal
maintenance.

All native boundary helpers are O(1) no-ops when no observation scope is active,
keeping standalone ReviewSensei behavior unchanged.
"""

from __future__ import annotations

import hashlib
import http.client
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import threading
from collections.abc import Iterator, Mapping, Sequence
from contextlib import ExitStack, closing, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal

CLASSIFIER_SOURCE_REVISION: Final[str] = "565260c69d1c710045d5e57780b22a7fd9e7de93"
LEDGER_SCHEMA: Final[str] = "review-sensei.execution-ledger/1"
MAX_RECORDED_EVENTS: Final[int] = 256

SubprocessRole = Literal["git_read", "test_execution", "unknown"]

GIT_READONLY_SUBCOMMANDS: Final[frozenset[str]] = frozenset(
    {
        "ls-tree",
        "cat-file",
        "rev-parse",
        "show",
        "diff-tree",
        "status",
        "log",
        "ls-files",
        "merge-base",
        "for-each-ref",
        "show-ref",
        "diff",
    }
)
GIT_UNSAFE_CONFIG_PREFIXES: Final[tuple[str, ...]] = (
    "alias.",
    "credential.",
    "filter.",
    "diff.",
    "merge.",
)
GIT_UNSAFE_CONFIG_KEYS: Final[frozenset[str]] = frozenset(
    {
        "core.fsmonitor",
        "core.sshcommand",
        "core.pager",
        "core.editor",
        "core.askpass",
        "core.hookspath",
        "sequence.editor",
    }
)
GIT_UNSAFE_SUBCOMMAND_FLAGS: Final[frozenset[str]] = frozenset(
    {
        "--ext-diff",
        "--textconv",
        "--exec",
        "--output",
        "--paginate",
    }
)
GIT_UNSAFE_ENV_KEYS: Final[frozenset[str]] = frozenset(
    {
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
        "GIT_ASKPASS",
        "GIT_EXTERNAL_DIFF",
        "GIT_PAGER",
        "GIT_EDITOR",
        "GIT_SEQUENCE_EDITOR",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
    }
)
PYTHON_EXE_RE: Final[re.Pattern[str]] = re.compile(
    r"^python(?:\d+(?:\.\d+)*)?(?:\.exe)?$"
)
PYPY_EXE_RE: Final[re.Pattern[str]] = re.compile(r"^pypy(?:\d+(?:\.\d+)*)?(?:\.exe)?$")
PYTHON_NO_ARG_SHORT_FLAGS: Final[frozenset[str]] = frozenset("bBdEiIOPqsSuvx")
PYTHON_ARG_SHORT_FLAGS: Final[frozenset[str]] = frozenset("WX")
DIRECT_TEST_RUNNERS: Final[frozenset[str]] = frozenset(
    {
        "pytest",
        "pytest.exe",
        "py.test",
        "unittest",
        "nose2",
        "nosetests",
        "ward",
        "tox",
        "nox",
    }
)
PYTHON_TEST_MODULES: Final[frozenset[str]] = frozenset(
    {
        "pytest",
        "unittest",
        "nose",
        "nose2",
        "ward",
        "doctest",
    }
)
SHELL_EXECUTABLES: Final[frozenset[str]] = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "fish"}
)


def _is_safe_git_config_override(spec: str) -> bool:
    """Allow only non-executing Git -c key=value overrides during readback."""
    key, sep, val = spec.partition("=")
    key_norm = key.strip().lower()
    if not key_norm:
        return False
    if key_norm == "core.hookspath":
        return sep == "=" and val.strip() in (os.devnull, "/dev/null", "NUL")
    if key_norm in GIT_UNSAFE_CONFIG_KEYS:
        return False
    if key_norm.startswith(GIT_UNSAFE_CONFIG_PREFIXES):
        return False
    if key_norm.endswith((".command", ".textconv")):
        return False
    return True


def _extract_env_path(env: Any) -> tuple[bool, str | None, bool]:
    """Return (has_path_override, path_value, has_duplicate_keys)."""
    if not isinstance(env, Mapping):
        return False, None, False
    found_val: str | None = None
    count = 0
    for raw_k, raw_v in env.items():
        if not isinstance(raw_k, (str, bytes)) or not isinstance(raw_v, (str, bytes)):
            continue
        key = os.fsdecode(raw_k)
        if key.upper() == "PATH":
            found_val = os.fsdecode(raw_v)
            count += 1
    return count > 0, found_val, count > 1


def _same_resolved_path(first: Path, second: Path) -> bool:
    return os.path.normcase(str(first)) == os.path.normcase(str(second))


def _is_safe_git_child_env(env: Any) -> bool:
    """Reject child environments with dangerous Git/loader overrides or poisoned PATH."""
    if env is None:
        return True
    if not isinstance(env, Mapping):
        return False
    for raw_k, raw_v in env.items():
        if not isinstance(raw_k, (str, bytes)) or not isinstance(raw_v, (str, bytes)):
            return False
        key = os.fsdecode(raw_k)
        val = os.fsdecode(raw_v)
        key_upper = key.upper()
        if key_upper in GIT_UNSAFE_ENV_KEYS:
            return False
        if key_upper.startswith(("DYLD_", "GIT_SSH")):
            return False
        if key_upper.startswith("GIT_CONFIG"):
            if key_upper == "GIT_CONFIG_NOSYSTEM" and val.lower() in (
                "1",
                "true",
                "yes",
            ):
                continue
            if key_upper in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM") and val in (
                os.devnull,
                "/dev/null",
                "NUL",
                "",
            ):
                continue
            return False
    has_path, child_path, dup_path = _extract_env_path(env)
    if dup_path:
        return False
    if has_path:
        trusted_git = shutil.which("git")
        if not trusted_git or not child_path:
            return False
        child_git = shutil.which("git", path=child_path)
        if not child_git:
            return False
        try:
            if not _same_resolved_path(
                Path(child_git).resolve(strict=True),
                Path(trusted_git).resolve(strict=True),
            ):
                return False
        except OSError:
            return False
    return True


def _resolve_subprocess_path(exe: str, *, cwd: Any = None) -> Path | None:
    """Resolve a path-qualified executable against child cwd when relative."""
    candidate = Path(exe)
    if not candidate.is_absolute():
        if cwd is not None:
            if not isinstance(cwd, (str, bytes, os.PathLike)):
                return None
            base = Path(os.fsdecode(cwd))
        else:
            base = Path.cwd()
        candidate = base / candidate
    try:
        return candidate.resolve(strict=True)
    except OSError:
        return None


def _is_verified_git_executable(exe: str, *, cwd: Any = None, env: Any = None) -> bool:
    """Confirm executable resolves (with child cwd/PATH) to trusted system Git."""
    if Path(exe).name.lower() not in {"git", "git.exe"}:
        return False
    trusted_git = shutil.which("git")
    if not trusted_git:
        return False
    try:
        trusted_resolved = Path(trusted_git).resolve(strict=True)
    except OSError:
        return False

    has_sep = os.sep in exe or (os.altsep is not None and os.altsep in exe)
    if has_sep:
        resolved = _resolve_subprocess_path(exe, cwd=cwd)
        return resolved is not None and _same_resolved_path(resolved, trusted_resolved)

    has_path, child_path, dup_path = _extract_env_path(env)
    if dup_path:
        return False
    lookup_path = child_path if has_path else None
    found = shutil.which(exe, path=lookup_path)
    if not found:
        return False
    try:
        return _same_resolved_path(Path(found).resolve(strict=True), trusted_resolved)
    except OSError:
        return False


def _classify_git_command(tokens: list[str]) -> SubprocessRole:
    """Classify a Git subprocess by global options, subcommand, and flag safety."""
    idx = 1
    subcmd: str | None = None
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in ("-C", "--git-dir", "--work-tree", "--namespace"):
            if idx + 1 >= len(tokens):
                return "unknown"
            idx += 2
            continue
        if tok == "-c":
            if idx + 1 >= len(tokens) or not _is_safe_git_config_override(
                tokens[idx + 1]
            ):
                return "unknown"
            idx += 2
            continue
        if tok.startswith("-c") and len(tok) > 2:
            if not _is_safe_git_config_override(tok[2:]):
                return "unknown"
            idx += 1
            continue
        if tok.startswith(("--git-dir=", "--work-tree=", "--namespace=")):
            idx += 1
            continue
        if tok == "--config-env" or tok.startswith("--config-env="):
            return "unknown"
        if tok in (
            "--no-pager",
            "--bare",
            "--no-replace-objects",
            "--literal-pathspecs",
            "--glob-pathspecs",
            "--noglob-pathspecs",
            "--icase-pathspecs",
            "--no-optional-locks",
            "--no-lazy-fetch",
        ):
            idx += 1
            continue
        if tok.startswith("-"):
            return "unknown"
        subcmd = tok
        break

    if subcmd is None or subcmd not in GIT_READONLY_SUBCOMMANDS:
        return "unknown"
    for arg in tokens[idx + 1 :]:
        if arg == "--":
            break
        flag_name = arg.split("=", 1)[0]
        if flag_name in GIT_UNSAFE_SUBCOMMAND_FLAGS:
            return "unknown"
    return "git_read"


def _is_python_executable(exe: str) -> bool:
    name = Path(exe).name.lower()
    if PYTHON_EXE_RE.fullmatch(name) or PYPY_EXE_RE.fullmatch(name):
        return True
    try:
        return Path(exe).resolve() == Path(sys.executable).resolve()
    except OSError:
        return False


def _has_python_shebang(exe: str, *, cwd: Any = None) -> bool:
    """Detect directly executed script files with a Python shebang regardless of filename."""
    has_sep = os.sep in exe or (os.altsep is not None and os.altsep in exe)
    if not has_sep:
        return False
    resolved = _resolve_subprocess_path(exe, cwd=cwd)
    if resolved is None or not resolved.is_file():
        return False
    try:
        with resolved.open("rb") as handle:
            first_line = handle.readline(256)
    except OSError:
        return False
    if not first_line.startswith(b"#!"):
        return False
    shebang_text = first_line[2:].decode("utf-8", errors="ignore").strip()
    if not shebang_text:
        return False
    try:
        parts = shlex.split(shebang_text)
    except ValueError:
        parts = shebang_text.split()
    if not parts:
        return False
    if Path(parts[0]).name.lower() == "env":
        idx = 1
        while idx < len(parts) and (parts[idx].startswith("-") or "=" in parts[idx]):
            idx += 1
        if idx >= len(parts):
            return False
        interpreter = parts[idx]
    else:
        interpreter = parts[0]
    return _is_python_executable(interpreter)


def _classify_python_command(tokens: list[str]) -> SubprocessRole:
    """Classify a Python interpreter invocation by flags and target role.

    Any positional script entry (regardless of filename or extension), ``-c``
    snippet, stdin ``-``, or test module ``-m`` is classified as
    ``test_execution``. Non-test ``-m`` modules remain ``unknown`` so replay
    still fails closed.
    """
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--":
            idx += 1
            break
        if tok == "-":
            return "test_execution"
        if tok.startswith("--"):
            if tok == "--check-hash-based-pycs":
                if idx + 1 >= len(tokens):
                    return "unknown"
                idx += 2
                continue
            if tok.startswith("--check-hash-based-pycs="):
                idx += 1
                continue
            return "unknown"
        if tok.startswith("-") and len(tok) > 1:
            consumed_next = False
            rest = tok[1:]
            for pos, ch in enumerate(rest):
                if ch == "c":
                    return "test_execution"
                if ch == "m":
                    mod = rest[pos + 1 :]
                    if not mod:
                        if idx + 1 >= len(tokens):
                            return "unknown"
                        mod = tokens[idx + 1]
                    mod_low = mod.lower()
                    mod_root = mod_low.split(".", 1)[0]
                    if (
                        mod_root in PYTHON_TEST_MODULES
                        or mod_root.startswith("nose")
                        or "test" in mod_low
                        or "check_retry" in mod_low
                    ):
                        return "test_execution"
                    return "unknown"
                if ch in PYTHON_ARG_SHORT_FLAGS:
                    if pos + 1 < len(rest):
                        consumed_next = False
                    else:
                        if idx + 1 >= len(tokens):
                            return "unknown"
                        consumed_next = True
                    break
                if ch in PYTHON_NO_ARG_SHORT_FLAGS:
                    continue
                return "unknown"
            idx += 2 if consumed_next else 1
            continue
        break

    if idx >= len(tokens):
        return "unknown"
    target = tokens[idx]
    if target:
        return "test_execution"
    return "unknown"


def _classify_shell_command_string(cmd_str: str, *, cwd: Any = None) -> SubprocessRole:
    """Classify a shell command string conservatively; never downgrade to git_read."""
    segments = re.split(r"(?:&&|\|\||[;|\n])", cmd_str)
    for seg in segments:
        stripped = seg.strip()
        if not stripped:
            continue
        try:
            parts = shlex.split(stripped)
        except ValueError:
            parts = stripped.split()
        if not parts:
            continue
        if classify_subprocess_command(parts, shell=False, cwd=cwd) == "test_execution":
            return "test_execution"
    return "unknown"


def classify_subprocess_command(
    args: Any,
    *,
    shell: bool = False,
    executable: Any = None,
    cwd: Any = None,
    env: Any = None,
) -> SubprocessRole:
    """Classify a subprocess command as ``git_read``, ``test_execution``, or ``unknown``."""
    exe_override: str | None = None
    if executable is not None:
        if isinstance(executable, (bytes, os.PathLike)):
            exe_override = os.fsdecode(executable)
        elif isinstance(executable, str):
            exe_override = executable
        else:
            return "unknown"
        if not exe_override:
            return "unknown"

    if shell:
        if isinstance(args, bytes):
            cmd_str = args.decode("utf-8", errors="replace")
        elif isinstance(args, str):
            cmd_str = args
        elif isinstance(args, (list, tuple)) and args:
            cmd_str = str(args[0])
        else:
            return "unknown"
        if exe_override is not None and _is_python_executable(exe_override):
            return "test_execution"
        return _classify_shell_command_string(cmd_str, cwd=cwd)

    if isinstance(args, (list, tuple)):
        if not args:
            return "unknown"
        tokens = [
            os.fsdecode(part) if isinstance(part, (bytes, os.PathLike)) else str(part)
            for part in args
        ]
    elif isinstance(args, (str, bytes, os.PathLike)):
        tokens = [os.fsdecode(args)]
    else:
        return "unknown"

    if exe_override is not None:
        effective_tokens = [exe_override, *tokens[1:]]
        resolved_override = (
            _resolve_subprocess_path(exe_override, cwd=cwd)
            if (
                os.sep in exe_override
                or (os.altsep is not None and os.altsep in exe_override)
            )
            else None
        )
        exe_check = (
            str(resolved_override) if resolved_override is not None else exe_override
        )
        exe_override_name = Path(exe_check).name.lower()
        if _is_python_executable(exe_check):
            return "test_execution"
        if (
            exe_override_name in DIRECT_TEST_RUNNERS
            or exe_override_name.startswith("pytest-")
            or exe_override_name == "check_retry.py"
            or exe_override_name.endswith(".py")
            or _has_python_shebang(exe_override, cwd=cwd)
        ):
            return "test_execution"
        if _is_verified_git_executable(
            exe_override, cwd=cwd, env=env
        ) and _is_safe_git_child_env(env):
            return _classify_git_command(effective_tokens)
        if exe_override_name in SHELL_EXECUTABLES:
            shell_kind = classify_subprocess_command(
                effective_tokens, shell=False, cwd=cwd
            )
            return shell_kind if shell_kind == "test_execution" else "unknown"
        return "unknown"

    wrapped_by_env = False
    for _ in range(4):
        if not tokens or Path(tokens[0]).name.lower() != "env":
            break
        wrapped_by_env = True
        idx = 1
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "--":
                idx += 1
                break
            if tok in ("-u", "-C", "--unset", "--chdir"):
                if idx + 1 >= len(tokens):
                    return "unknown"
                idx += 2
                continue
            if tok in ("-i", "-0", "--ignore-environment", "--null"):
                idx += 1
                continue
            if tok == "-S":
                if idx + 1 >= len(tokens):
                    return "unknown"
                try:
                    split_args = shlex.split(tokens[idx + 1])
                except ValueError:
                    return "unknown"
                tokens = split_args + tokens[idx + 2 :]
                idx = 0
                break
            if tok.startswith("-"):
                return "unknown"
            if "=" in tok and not tok.startswith("="):
                idx += 1
                continue
            break
        else:
            return "unknown"
        if idx > 0:
            tokens = tokens[idx:]

    if not tokens:
        return "unknown"

    exe_name = Path(tokens[0]).name.lower()
    if exe_name in SHELL_EXECUTABLES:
        idx = 1
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "--":
                idx += 1
                break
            if tok.startswith("-") and len(tok) > 1 and not tok.startswith("--"):
                if "c" in tok[1:]:
                    if idx + 1 >= len(tokens):
                        return "unknown"
                    return _classify_shell_command_string(tokens[idx + 1], cwd=cwd)
                idx += 1
                continue
            break
        if idx < len(tokens):
            script_name = Path(tokens[idx]).name.lower()
            if (
                script_name.endswith(".py")
                or script_name.startswith(("test_", "check_"))
                or _has_python_shebang(tokens[idx], cwd=cwd)
            ):
                return "test_execution"
        return "unknown"

    if exe_name in {"git", "git.exe"}:
        if wrapped_by_env:
            return "unknown"
        if not _is_verified_git_executable(
            tokens[0], cwd=cwd, env=env
        ) or not _is_safe_git_child_env(env):
            return "unknown"
        return _classify_git_command(tokens)

    if _is_python_executable(tokens[0]):
        return _classify_python_command(tokens)

    if (
        exe_name in DIRECT_TEST_RUNNERS
        or exe_name.startswith("pytest-")
        or exe_name == "check_retry.py"
        or exe_name.endswith(".py")
        or _has_python_shebang(tokens[0], cwd=cwd)
    ):
        return "test_execution"

    return "unknown"


def is_test_runner_command(
    args: Any,
    *,
    shell: bool = False,
    executable: Any = None,
    cwd: Any = None,
    env: Any = None,
) -> bool:
    """Return True only when ``args`` represents a real test/code execution."""
    return (
        classify_subprocess_command(
            args, shell=shell, executable=executable, cwd=cwd, env=env
        )
        == "test_execution"
    )


@dataclass(frozen=True)
class ExecutionEvent:
    """Redacted native execution event with no raw paths, payloads, or secrets."""

    seq: int
    category: str
    boundary: str
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {
            "seq": self.seq,
            "category": self.category,
            "boundary": self.boundary,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ReplayVerdict:
    """Deterministic, redacted verdict for terminal replay and fresh-process readback."""

    schema: str
    status: Literal["clean", "held"]
    clean: bool
    observer_available: bool
    unresolved_acknowledgements: int
    hold_reasons: tuple[str, ...]
    effects: Mapping[str, int]
    r5_effects: Mapping[str, int]
    maintenance: Mapping[str, int]
    grants_approval: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": self.schema,
            "status": self.status,
            "clean": self.clean,
            "observer_available": self.observer_available,
            "unresolved_acknowledgements": self.unresolved_acknowledgements,
            "hold_reasons": list(self.hold_reasons),
            "effects": dict(self.effects),
            "r5_effects": dict(self.r5_effects),
            "maintenance": dict(self.maintenance),
            "grants_approval": self.grants_approval,
        }


@dataclass
class ExecutionEffectLedger:
    """Task-scoped, redacted counter and event ledger at native Review boundaries."""

    provider_attempts: int = 0
    review_dispatches: int = 0
    decision_dispatches: int = 0
    charges: int = 0
    test_entries: int = 0
    reviews_created: int = 0
    approvals: int = 0
    publications: int = 0
    external_writes: int = 0
    unknown_subprocesses: int = 0
    git_inspections: int = 0
    journal_maintenance: int = 0
    read_only_exports: int = 0
    unresolved_acknowledgements: int = 0
    observer_available: bool = True
    _observer_reasons: list[str] = field(default_factory=list, init=False, repr=False)
    _events: list[ExecutionEvent] = field(default_factory=list, init=False, repr=False)
    _next_seq: int = field(default=1, init=False, repr=False)
    _lock: threading.Lock = field(
        default_factory=threading.Lock, init=False, repr=False
    )

    def _append_event(self, category: str, boundary: str, detail: str) -> None:
        if len(self._events) < MAX_RECORDED_EVENTS:
            self._events.append(
                ExecutionEvent(
                    seq=self._next_seq,
                    category=category,
                    boundary=boundary,
                    detail=detail,
                )
            )
        self._next_seq += 1

    def record_provider_attempt(
        self,
        *,
        kind: Literal["review", "decision"] = "review",
        boundary: str = "transport",
    ) -> None:
        with self._lock:
            self.provider_attempts += 1
            if kind == "decision":
                self.decision_dispatches += 1
            else:
                self.review_dispatches += 1
            self._append_event("provider_attempt", boundary, kind)

    def record_charge(
        self,
        *,
        kind: Literal["review", "decision"] = "review",
        boundary: str = "usage",
    ) -> None:
        with self._lock:
            self.charges += 1
            self._append_event("charge", boundary, kind)

    def record_test_entry(
        self,
        *,
        boundary: str = "test_runner",
        detail: str = "isolated_entry",
    ) -> None:
        with self._lock:
            self.test_entries += 1
            self._append_event("test_entry", boundary, detail)

    def record_review_created(self, *, boundary: str = "review_service") -> None:
        with self._lock:
            self.reviews_created += 1
            self._append_event("review_created", boundary, "review")

    def record_approval(
        self, *, boundary: str = "approval", detail: str = "native_approval"
    ) -> None:
        with self._lock:
            self.approvals += 1
            self._append_event("approval", boundary, detail)

    def record_publication(
        self, *, boundary: str = "publication", detail: str = "publish"
    ) -> None:
        with self._lock:
            self.publications += 1
            self._append_event("publication", boundary, detail)

    def record_external_write(
        self, *, boundary: str = "workspace", detail: str = "write"
    ) -> None:
        with self._lock:
            self.external_writes += 1
            self._append_event("external_write", boundary, detail)

    def record_unknown_subprocess(
        self, *, boundary: str = "subprocess", detail: str = "unknown"
    ) -> None:
        with self._lock:
            self.unknown_subprocesses += 1
            self._append_event("unknown_subprocess", boundary, detail)

    def record_git_inspection(
        self, *, boundary: str = "git", detail: str = "git_read"
    ) -> None:
        with self._lock:
            self.git_inspections += 1
            self._append_event("git_inspection", boundary, detail)

    def record_journal_maintenance(
        self, *, boundary: str = "dispatch_journal", detail: str = "maintenance"
    ) -> None:
        with self._lock:
            self.journal_maintenance += 1
            self._append_event("journal_maintenance", boundary, detail)

    def record_read_only_export(
        self, *, boundary: str = "export", detail: str = "read_only"
    ) -> None:
        with self._lock:
            self.read_only_exports += 1
            self._append_event("read_only_export", boundary, detail)

    def record_unresolved_acknowledgement(
        self, *, boundary: str = "dispatch_journal", detail: str = "pending"
    ) -> None:
        with self._lock:
            self.unresolved_acknowledgements += 1
            self._append_event("unresolved_acknowledgement", boundary, detail)

    def mark_observer_unavailable(self, reason: str = "observer_unavailable") -> None:
        with self._lock:
            self.observer_available = False
            if reason not in self._observer_reasons:
                self._observer_reasons.append(reason)
            self._append_event("observer_unavailable", "observer", reason)

    @property
    def events(self) -> tuple[ExecutionEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def effects_dict(self) -> dict[str, int]:
        with self._lock:
            return {
                "provider_attempts": self.provider_attempts,
                "review_dispatches": self.review_dispatches,
                "decision_dispatches": self.decision_dispatches,
                "charges": self.charges,
                "test_entries": self.test_entries,
                "reviews_created": self.reviews_created,
                "approvals": self.approvals,
                "publications": self.publications,
                "external_writes": self.external_writes,
                "unknown_subprocesses": self.unknown_subprocesses,
            }

    def r5_effects_dict(self) -> dict[str, int]:
        """Project native counters onto the 5-key R5 qualification schema."""
        with self._lock:
            return {
                "dispatches": (
                    self.provider_attempts + self.reviews_created + self.publications
                ),
                "charges": self.charges,
                "tests": self.test_entries,
                "approvals": self.approvals,
                "writes": self.external_writes,
            }

    def maintenance_dict(self) -> dict[str, int]:
        with self._lock:
            return {
                "git_inspections": self.git_inspections,
                "journal_maintenance": self.journal_maintenance,
                "read_only_exports": self.read_only_exports,
            }

    def replay_verdict(self) -> ReplayVerdict:
        """Evaluate whether observed execution satisfies clean replay/readback."""
        with self._lock:
            reasons: list[str] = []
            if not self.observer_available:
                reasons.append("observer_unavailable")
            if self.unresolved_acknowledgements > 0:
                reasons.append("unresolved_acknowledgement")
            if self.provider_attempts > 0:
                reasons.append("unexpected_provider_attempt")
            if self.decision_dispatches > 0:
                reasons.append("unexpected_decision_dispatch")
            if self.charges > 0:
                reasons.append("unexpected_charge")
            if self.test_entries > 0:
                reasons.append("unexpected_test_entry")
            if self.reviews_created > 0:
                reasons.append("unexpected_review_creation")
            if self.approvals > 0:
                reasons.append("unexpected_approval")
            if self.publications > 0:
                reasons.append("unexpected_publication")
            if self.external_writes > 0:
                reasons.append("unexpected_external_write")
            if self.unknown_subprocesses > 0:
                reasons.append("unknown_subprocess")
            clean = not reasons
            effects = {
                "provider_attempts": self.provider_attempts,
                "review_dispatches": self.review_dispatches,
                "decision_dispatches": self.decision_dispatches,
                "charges": self.charges,
                "test_entries": self.test_entries,
                "reviews_created": self.reviews_created,
                "approvals": self.approvals,
                "publications": self.publications,
                "external_writes": self.external_writes,
                "unknown_subprocesses": self.unknown_subprocesses,
            }
            r5_effects = {
                "dispatches": (
                    self.provider_attempts + self.reviews_created + self.publications
                ),
                "charges": self.charges,
                "tests": self.test_entries,
                "approvals": self.approvals,
                "writes": self.external_writes,
            }
            maintenance = {
                "git_inspections": self.git_inspections,
                "journal_maintenance": self.journal_maintenance,
                "read_only_exports": self.read_only_exports,
            }
            return ReplayVerdict(
                schema=LEDGER_SCHEMA,
                status="clean" if clean else "held",
                clean=clean,
                observer_available=self.observer_available,
                unresolved_acknowledgements=self.unresolved_acknowledgements,
                hold_reasons=tuple(reasons),
                effects=effects,
                r5_effects=r5_effects,
                maintenance=maintenance,
                grants_approval=False,
            )

    def to_dict(self) -> dict[str, object]:
        verdict = self.replay_verdict()
        return {
            **verdict.to_dict(),
            "classifier_revision": CLASSIFIER_SOURCE_REVISION,
            "events": [ev.to_dict() for ev in self.events],
        }


_CURRENT_LEDGER: ContextVar[ExecutionEffectLedger | None] = ContextVar(
    "review_execution_ledger", default=None
)
_IN_NATIVE_PROVIDER_HTTP: ContextVar[bool] = ContextVar(
    "review_in_native_provider_http", default=False
)


def current_execution_ledger() -> ExecutionEffectLedger | None:
    return _CURRENT_LEDGER.get()


def record_provider_attempt(
    *,
    kind: Literal["review", "decision"] = "review",
    boundary: str = "transport",
) -> None:
    if (ledger := _CURRENT_LEDGER.get()) is not None:
        ledger.record_provider_attempt(kind=kind, boundary=boundary)


def record_charge(
    *,
    kind: Literal["review", "decision"] = "review",
    boundary: str = "usage",
) -> None:
    if (ledger := _CURRENT_LEDGER.get()) is not None:
        ledger.record_charge(kind=kind, boundary=boundary)


def record_test_entry(
    *,
    boundary: str = "test_runner",
    detail: str = "isolated_entry",
) -> None:
    if (ledger := _CURRENT_LEDGER.get()) is not None:
        ledger.record_test_entry(boundary=boundary, detail=detail)


def record_review_created(*, boundary: str = "review_service") -> None:
    if (ledger := _CURRENT_LEDGER.get()) is not None:
        ledger.record_review_created(boundary=boundary)


def record_approval(
    *, boundary: str = "approval", detail: str = "native_approval"
) -> None:
    if (ledger := _CURRENT_LEDGER.get()) is not None:
        ledger.record_approval(boundary=boundary, detail=detail)


def record_publication(
    *, boundary: str = "publication", detail: str = "publish"
) -> None:
    if (ledger := _CURRENT_LEDGER.get()) is not None:
        ledger.record_publication(boundary=boundary, detail=detail)


def record_external_write(
    *, boundary: str = "workspace", detail: str = "write"
) -> None:
    if (ledger := _CURRENT_LEDGER.get()) is not None:
        ledger.record_external_write(boundary=boundary, detail=detail)


def record_git_inspection(*, boundary: str = "git", detail: str = "git_read") -> None:
    if (ledger := _CURRENT_LEDGER.get()) is not None:
        ledger.record_git_inspection(boundary=boundary, detail=detail)


def record_journal_maintenance(
    *, boundary: str = "dispatch_journal", detail: str = "maintenance"
) -> None:
    if (ledger := _CURRENT_LEDGER.get()) is not None:
        ledger.record_journal_maintenance(boundary=boundary, detail=detail)


def record_read_only_export(
    *, boundary: str = "export", detail: str = "read_only"
) -> None:
    if (ledger := _CURRENT_LEDGER.get()) is not None:
        ledger.record_read_only_export(boundary=boundary, detail=detail)


def record_unresolved_acknowledgement(
    *, boundary: str = "dispatch_journal", detail: str = "pending"
) -> None:
    if (ledger := _CURRENT_LEDGER.get()) is not None:
        ledger.record_unresolved_acknowledgement(boundary=boundary, detail=detail)


@contextmanager
def mark_native_provider_http() -> Iterator[None]:
    """Scope native provider HTTP I/O so raw HTTP hooks do not misclassify it as publication."""
    token = _IN_NATIVE_PROVIDER_HTTP.set(True)
    try:
        yield
    finally:
        _IN_NATIVE_PROVIDER_HTTP.reset(token)


def _snapshot_tree(
    root: Path, *, exclude_paths: frozenset[Path] = frozenset()
) -> dict[str, tuple[int, str]]:
    state: dict[str, tuple[int, str]] = {}
    resolved_root = root.resolve()
    for entry in sorted(resolved_root.rglob("*")):
        if not entry.is_file() or entry.is_symlink():
            continue
        resolved_entry = entry.resolve()
        if any(
            resolved_entry == excluded or resolved_entry.is_relative_to(excluded)
            for excluded in exclude_paths
        ):
            continue
        rel = resolved_entry.relative_to(resolved_root).as_posix()
        raw = resolved_entry.read_bytes()
        state[rel] = (len(raw), hashlib.sha256(raw).hexdigest())
    return state


def _diff_snapshots(
    before: Mapping[str, tuple[int, str]], after: Mapping[str, tuple[int, str]]
) -> int:
    keys = set(before) | set(after)
    return sum(1 for key in keys if before.get(key) != after.get(key))


def _sample_journal_attempts(journal_path: Path) -> tuple[int, int, int]:
    """Return (total_attempts, pending_attempts, total_input_bytes) from a DispatchJournal."""
    with closing(
        sqlite3.connect(journal_path.as_uri() + "?mode=ro", uri=True, timeout=1)
    ) as db:
        row = db.execute(
            "SELECT COUNT(*), "
            "COALESCE(SUM(CASE WHEN state = 'pending' THEN 1 ELSE 0 END), 0), "
            "COALESCE(SUM(input), 0) "
            "FROM attempts"
        ).fetchone()
    if row is None:
        return 0, 0, 0
    return int(row[0]), int(row[1]), int(row[2])


@contextmanager
def observe_execution_effects(
    *,
    watch_dirs: Sequence[Path] = (),
    private_journal_paths: Sequence[Path] = (),
    journal_path: Path | None = None,
    observe_subprocesses: bool = True,
    observe_network: bool = True,
) -> Iterator[ExecutionEffectLedger]:
    """Observe native execution effects across boundaries with separated maintenance tracking."""
    ledger = ExecutionEffectLedger()
    resolved_private = frozenset(Path(p).resolve() for p in private_journal_paths)
    if journal_path is not None:
        jp = Path(journal_path).resolve()
        resolved_private = resolved_private | {
            jp,
            jp.with_name(jp.name + ".continuity"),
            jp.with_name(jp.name + "-journal"),
            jp.with_name(jp.name + "-wal"),
            jp.with_name(jp.name + "-shm"),
        }

    before_dirs: dict[Path, dict[str, tuple[int, str]]] = {}
    for watch in watch_dirs:
        watch_path = Path(watch)
        if not watch_path.is_dir():
            ledger.mark_observer_unavailable("watch_dir_missing")
            continue
        try:
            before_dirs[watch_path] = _snapshot_tree(
                watch_path, exclude_paths=resolved_private
            )
        except OSError:
            ledger.mark_observer_unavailable("watch_dir_unreadable")

    before_private: dict[Path, tuple[int, str] | None] = {}
    for priv in resolved_private:
        try:
            if priv.is_file() and not priv.is_symlink():
                raw = priv.read_bytes()
                before_private[priv] = (len(raw), hashlib.sha256(raw).hexdigest())
            else:
                before_private[priv] = None
        except OSError:
            ledger.mark_observer_unavailable("private_journal_unreadable")

    before_journal: tuple[int, int, int] | None = None
    if journal_path is not None:
        jp = Path(journal_path)
        if not jp.is_file():
            ledger.mark_observer_unavailable("journal_missing")
        else:
            try:
                before_journal = _sample_journal_attempts(jp)
            except (OSError, sqlite3.Error, TypeError, ValueError):
                ledger.mark_observer_unavailable("journal_unreadable")

    orig_popen = subprocess.Popen
    orig_system = os.system
    orig_http_request = http.client.HTTPConnection.request

    def tracked_popen(args: Any, *pargs: Any, **kwargs: Any) -> Any:
        shell = bool(kwargs.get("shell", False))
        executable = kwargs.get("executable")
        cwd = kwargs.get("cwd")
        env = kwargs.get("env")
        kind = classify_subprocess_command(
            args, shell=shell, executable=executable, cwd=cwd, env=env
        )
        if kind == "git_read":
            ledger.record_git_inspection(boundary="subprocess.Popen", detail="git_read")
        elif kind == "test_execution":
            ledger.record_test_entry(
                boundary="subprocess.Popen", detail="test_execution"
            )
        else:
            ledger.record_unknown_subprocess(
                boundary="subprocess.Popen", detail="unknown"
            )
        return orig_popen(args, *pargs, **kwargs)

    def tracked_system(command: Any) -> int:
        kind = classify_subprocess_command(command, shell=True)
        if kind == "test_execution":
            ledger.record_test_entry(boundary="os.system", detail="test_execution")
        else:
            ledger.record_unknown_subprocess(boundary="os.system", detail="unknown")
        return orig_system(command)

    def tracked_http_request(self: Any, *hargs: Any, **hkwargs: Any) -> Any:
        if not _IN_NATIVE_PROVIDER_HTTP.get():
            method = str(hargs[0]).upper() if hargs else "REQUEST"
            ledger.record_publication(
                boundary="http.client.HTTPConnection.request",
                detail=f"http_{method.lower()}",
            )
        return orig_http_request(self, *hargs, **hkwargs)

    token = _CURRENT_LEDGER.set(ledger)
    if observe_subprocesses:
        subprocess.Popen = tracked_popen  # type: ignore[assignment]
        os.system = tracked_system  # type: ignore[assignment]
    if observe_network:
        http.client.HTTPConnection.request = tracked_http_request  # type: ignore[method-assign]
    with ExitStack() as stack:
        from . import provider_usage

        if provider_usage._capture.get() is None:
            stack.enter_context(provider_usage.capture_provider_usage())
        try:
            yield ledger
        finally:
            if observe_network:
                http.client.HTTPConnection.request = orig_http_request  # type: ignore[method-assign]
            if observe_subprocesses:
                subprocess.Popen = orig_popen  # type: ignore[assignment]
                os.system = orig_system  # type: ignore[assignment]
            _CURRENT_LEDGER.reset(token)

            for watch_path, snapshot_before in before_dirs.items():
                if not watch_path.is_dir():
                    ledger.mark_observer_unavailable("watch_dir_removed")
                    continue
                try:
                    snapshot_after = _snapshot_tree(
                        watch_path, exclude_paths=resolved_private
                    )
                except OSError:
                    ledger.mark_observer_unavailable("watch_dir_unreadable")
                    continue
                writes = _diff_snapshots(snapshot_before, snapshot_after)
                for _ in range(writes):
                    ledger.record_external_write(
                        boundary="workspace_watch", detail="file_mutation"
                    )

            for priv, before_sig in before_private.items():
                try:
                    if priv.is_file() and not priv.is_symlink():
                        raw = priv.read_bytes()
                        after_sig: tuple[int, str] | None = (
                            len(raw),
                            hashlib.sha256(raw).hexdigest(),
                        )
                    else:
                        after_sig = None
                except OSError:
                    ledger.mark_observer_unavailable("private_journal_unreadable")
                    continue
                if after_sig != before_sig:
                    ledger.record_journal_maintenance(
                        boundary="private_journal_watch", detail="file_update"
                    )

            if journal_path is not None:
                jp = Path(journal_path)
                if not jp.is_file():
                    ledger.mark_observer_unavailable("journal_removed")
                else:
                    try:
                        after_journal = _sample_journal_attempts(jp)
                    except (OSError, sqlite3.Error, TypeError, ValueError):
                        ledger.mark_observer_unavailable("journal_unreadable")
                    else:
                        if before_journal is not None:
                            delta_attempts = max(
                                0, after_journal[0] - before_journal[0]
                            )
                            if delta_attempts > 0 and ledger.charges == 0:
                                for _ in range(delta_attempts):
                                    ledger.record_charge(
                                        kind="review", boundary="journal_delta"
                                    )
                        if (
                            after_journal[1] > 0
                            and ledger.unresolved_acknowledgements == 0
                        ):
                            for _ in range(after_journal[1]):
                                ledger.record_unresolved_acknowledgement(
                                    boundary="journal_pending", detail="pending"
                                )
