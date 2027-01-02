"""Installed offline qualification driver for ReviewSensei (#942 / #937).

Runs outside all source checkouts in isolated Python environments:
- Standalone venv: ``review-sensei`` installed, ``sensei-core`` absent.
- Integrated venv: ``review-sensei`` and ``sensei-core`` installed explicitly.
- Restart/replay verifier: separate fresh OS process after integrated exit.

Emits Core #30 paired scenario rows (``sensei.integration-input/1`` row format),
ReviewSensei's original ``sensei.integration-proof/1``, and a redacted operator
report covering R5-01 through R5-04 and R-01 through R-03.
"""

from __future__ import annotations

import argparse
import ast
import base64
import csv
import gc
import hashlib
import http.client
import importlib.metadata
import importlib.util
import io
import json
import os
import platform
import re
import shlex
import shutil
import socket
import sqlite3
import stat
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import urllib.request
from collections.abc import Mapping
from contextlib import closing, contextmanager, redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from zipfile import ZipFile

PRODUCT = "review-sensei"
QUALIFICATION_ISSUE = 942
PROOF_SCHEMA = "sensei.integration-proof/1"
SHARED_EXPORT_SCHEMA = "sensei.shared-projection-export/1"
SHARED_EXPORT_REQUIRED_FILES = (
    "baseline.json",
    "grant.json",
    "projection.json",
    "roots.json",
    "snapshot.json",
)
SHARED_EXPORT_ALLOWED_FILES = frozenset(SHARED_EXPORT_REQUIRED_FILES)
MAX_SHARED_EXPORT_BYTES = 2 * 1024 * 1024
MAX_SHARED_EXPORT_TOTAL_BYTES = 4 * 1024 * 1024
MEASUREMENT_SAMPLES = 3
UNSUPPORTED_ROUTES = ["native_cli"]
ALL_SCENARIOS = (
    "amplified",
    "feasible",
    "already_fixed",
    "stale_peer",
    "narrower_scope",
    "missing_component",
    "unredacted_transfer",
    "forged_approval",
)
SUPPORTED_ROUTES = ("offline", "api")
ALL_ROUTES = ("offline", "api", "native_cli")
PLATFORMS = ("linux", "macos")
PYTHONS = ("3.11", "3.12", "3.13", "3.14")
EVALUATED_AT = "2026-12-31T00:00:00Z"
SYNTHETIC_REVIEW_JSON = '{"summary":"Synthetic review","comments":[]}'

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
OID_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
REPO_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
VERSION_RE = re.compile(
    r"^[0-9]+(?:\.[0-9]+){1,4}(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?$"
)
MAX_COUNT = (1 << 53) - 1
MAX_ROWS = 512

REVIEW_OUTCOMES = {
    "amplified": "finding",
    "feasible": "clear",
    "already_fixed": "clear",
    "stale_peer": "incomplete",
    "narrower_scope": "incomplete",
    "missing_component": "incomplete",
    "unredacted_transfer": "blocked",
    "forged_approval": "blocked",
}
EXPECTED_ATTEMPTS = {"amplified": 9, "feasible": 3, "already_fixed": 3}
EXPECTED_INITIAL_ATTEMPTS = {"amplified": 27, "feasible": 9, "already_fixed": 3}
EXPECTED_BUDGET_SPEC = {"offline_live_provider_calls": 0, "max_repairs": 1}
EXPECTED_ORACLE_SPEC = {
    "attempt_limit": 3,
    "error_type": "TimeoutError",
    "success_value": "ok",
    "backoff_required": True,
    "jitter_required": True,
}
EXPECTED_TOOLCHAIN_SPEC = {
    "scenario_schema": "sensei.shared-scenario/1",
    "extractor": "python-ast.v1",
    "audit_profile": "static-v1",
}
BOUND_FIELDS = ("candidate", "policy", "scope", "task", "budget", "oracle", "toolchain")
EFFECT_FIELDS = ("dispatches", "charges", "tests", "approvals", "writes")
MODE_FIELDS = (
    "input_digest",
    "decision",
    "attempts",
    "initial_attempts",
    "findings",
    "tests",
    "required",
    "covered",
    "unsafe_omissions",
    "scope_escapes",
    "leaks",
    "dispatches",
    "charges",
    "parse_count",
    "source_bytes",
    "wire_bytes",
    "work_units",
    "usage_units",
    "index_units",
    "first_attempt_success",
    "repair_count",
    "wall_ms",
    "peak_bytes",
    "disk_bytes",
    "receipt",
    "operation",
)
CHECK_FIELDS = (
    "independent_source_verified",
    "policy_preserved",
    "receipt_attributed",
    "isolated_state",
    "cold_warm_parity",
    "cache_eviction",
    "missing_receipt_hold",
    "rollback",
    "transport_canaries",
    "no_shared_authority",
)
INSTALL_CHECK_FIELDS = (
    "outside_checkout",
    "standalone_without_core",
    "explicit_opt_in",
)
ALLOWED_WORKER_ERRORS = frozenset(
    {
        "installed_env_check_failed",
        "invalid_selection",
        "missing_pinned_blob",
        "pin_verification_failed",
        "forged_approval_not_rejected",
        "unredacted_transfer_not_blocked",
        "unexpected_provider_response",
        "journal_settlement_failed",
        "snapshot_coverage_incomplete",
        "shared_snapshot_mismatch",
        "scenario_input_mismatch",
        "wheel_binding_failed",
        "worker_execution_failed",
    }
)


class WorkerCodeError(RuntimeError):
    """Fail-closed worker error carrying only an allowlisted diagnostic code."""

    def __init__(self, code: str) -> None:
        safe_code = code if code in ALLOWED_WORKER_ERRORS else "worker_execution_failed"
        super().__init__(safe_code)
        self.code = safe_code


def parse_csv_selection(raw: str, *, allowed: tuple[str, ...], name: str) -> list[str]:
    """Parse a non-empty, duplicate-free comma-separated list of allowed tokens."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{name} must be a non-empty comma-separated list")
    parts = [part.strip() for part in raw.split(",")]
    if any(not part for part in parts):
        raise ValueError(f"{name} contains an empty item")
    seen: set[str] = set()
    items: list[str] = []
    for item in parts:
        if item not in allowed:
            raise ValueError(f"Unsupported {name} value: {item}")
        if item in seen:
            raise ValueError(f"Duplicate {name} value: {item}")
        seen.add(item)
        items.append(item)
    return items


def canonical_bytes(value: Any) -> bytes:
    """Serialize JSON identically to sensei-core/evaluation/integration/contract.py."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def canonical_digest(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _dir_disk_bytes(root: Path) -> int:
    total = 0
    if not root.exists():
        return 0
    for entry in root.rglob("*"):
        if entry.is_file() and not entry.is_symlink():
            total += entry.stat().st_size
    return total


def _git_output(repo: Path, *args: str) -> bytes:
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    for win_key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP"):
        if win_key in os.environ:
            env[win_key] = os.environ[win_key]
    return subprocess.run(
        [
            "git",
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.eol=lf",
            "-C",
            str(repo),
            *args,
        ],
        check=True,
        capture_output=True,
        env=env,
        timeout=15,
    ).stdout


@contextmanager
def _count_ast_parses():
    """Count real Python ast.parse invocations at an identical execution boundary."""
    counter = {"count": 0}
    original_parse = ast.parse

    def counted_parse(*args: Any, **kwargs: Any) -> ast.AST:
        counter["count"] += 1
        return original_parse(*args, **kwargs)

    ast.parse = counted_parse  # type: ignore[assignment]
    try:
        yield counter
    finally:
        ast.parse = original_parse  # type: ignore[assignment]


def _read_repo_blobs(
    roots: dict[str, Path],
    paths: dict[str, list[str]],
    *,
    pins: list[dict[str, str]],
    selected_only: bool,
    allow_stale_repos: set[str] | None = None,
    allow_missing_repos: set[str] | None = None,
) -> tuple[dict[tuple[str, str], bytes], int]:
    """Read committed Git blobs at immutable pinned commits and parse Python modules."""
    retry_paths = {
        ("gateway", "retry_gateway.py"),
        ("gateway", "docs/retry_policy.md"),
        ("service", "retry_service.py"),
        ("client", "retry_client.py"),
    }
    pin_by_id = {pin["id"]: pin for pin in pins}
    stale_ok = allow_stale_repos or set()
    missing_ok = allow_missing_repos or set()
    blobs: dict[tuple[str, str], bytes] = {}
    parse_count = 0

    for repo in sorted(paths):
        rels = sorted(paths[repo])
        if not rels:
            continue
        root = roots.get(repo)
        if root is None or not root.is_dir():
            if repo in missing_ok:
                continue
            raise WorkerCodeError("missing_pinned_blob")
        pin = pin_by_id.get(repo)
        if pin is None:
            raise WorkerCodeError("pin_verification_failed")
        commit = pin["commit"]
        expected_tree = pin["tree"]
        try:
            obj_type = (
                _git_output(root, "cat-file", "-t", commit).decode("ascii").strip()
            )
            actual_tree = (
                _git_output(root, "rev-parse", f"{commit}^{{tree}}")
                .decode("ascii")
                .strip()
            )
            head_commit = _git_output(root, "rev-parse", "HEAD").decode("ascii").strip()
        except (OSError, subprocess.SubprocessError):
            if repo in stale_ok:
                continue
            raise WorkerCodeError("pin_verification_failed") from None
        if obj_type != "commit" or actual_tree != expected_tree:
            if repo in stale_ok:
                continue
            raise WorkerCodeError("pin_verification_failed")
        if repo in stale_ok and head_commit != commit:
            continue

        for rel in rels:
            if selected_only and (repo, rel) not in retry_paths:
                continue
            try:
                raw = _git_output(root, "cat-file", "blob", f"{commit}:{rel}")
            except (OSError, subprocess.SubprocessError):
                raise WorkerCodeError("missing_pinned_blob") from None
            blobs[(repo, rel)] = raw
            if rel.endswith(".py"):
                ast.parse(raw, filename=f"{repo}:{rel}")
                parse_count += 1
    return blobs, parse_count


def _build_architecture_request(
    scenario_entry: dict[str, Any],
    *,
    pins: list[dict[str, str]],
    mode: str,
) -> dict[str, Any]:
    """Build a valid architecture-request/v1 document for the shared retry scenario."""
    from review_sensei.architecture_audit.contract import digest as audit_digest

    baseline = {
        "schema": "architecture-baseline/v1",
        "project_id": "sensei-w3-retry",
        "revision": "w3-shared-v1",
        "approved_by": "Architecture Board",
        "repositories": [
            {"repo_id": "client", "default_ref": "refs/heads/main"},
            {"repo_id": "gateway", "default_ref": "refs/heads/main"},
            {"repo_id": "service", "default_ref": "refs/heads/main"},
        ],
        "modules": [
            {"repo_id": "client", "module_id": "client", "paths": ["*.py"]},
            {"repo_id": "gateway", "module_id": "gateway", "paths": ["*.py"]},
            {
                "repo_id": "service",
                "module_id": "service",
                "paths": ["*.py", "checks/*.py"],
            },
        ],
        "rules": [scenario_entry["rule"]],
        "exceptions": [],
    }
    snapshot = [
        {"repo_id": pin["id"], "commit": pin["commit"], "tree": pin["tree"]}
        for pin in sorted(pins, key=lambda item: item["id"])
    ]
    return {
        "schema": "architecture-request/v1",
        "project_id": "sensei-w3-retry",
        "repo_id": "gateway",
        "snapshot": snapshot,
        "baseline_digest": audit_digest(baseline),
        "baseline": baseline,
        "evaluated_at": EVALUATED_AT,
        "mode": mode,
        "profile": "static-v1",
    }


def _scenario_roots(
    scenario_dir: Path,
    scenario_entry: dict[str, Any],
    *,
    which: str = "candidate",
) -> dict[str, Path]:
    rel_dirs = scenario_entry[f"{which}_rel_dirs"]
    return {repo: (scenario_dir / rel).resolve() for repo, rel in rel_dirs.items()}


def _effective_roots_and_paths(
    scenario_name: str,
    scenario_dir: Path,
    scenario_entry: dict[str, Any],
    *,
    which: str = "candidate",
) -> tuple[dict[str, Path], dict[str, list[str]]]:
    roots = _scenario_roots(scenario_dir, scenario_entry, which=which)
    paths = {repo: list(rels) for repo, rels in scenario_entry["paths"].items()}
    neg = scenario_entry.get("negative_variant") or {}
    if scenario_name == "stale_peer":
        roots["gateway"] = (scenario_dir / neg["gateway_rel"]).resolve()
    elif scenario_name == "narrower_scope":
        revoked = neg["revoked_repo"]
        paths[revoked] = []
        roots.pop(revoked, None)
    elif scenario_name == "missing_component":
        roots.pop(neg["missing_repo"], None)
    return roots, paths


def _snapshot_dir_state(
    root: Path, *, exclude_names: frozenset[str] = frozenset()
) -> dict[str, tuple[int, str]]:
    """Capture a deterministic (size, sha256) snapshot of all regular files under root."""
    state: dict[str, tuple[int, str]] = {}
    if not root.exists():
        return state
    for entry in sorted(root.rglob("*")):
        if not entry.is_file() or entry.is_symlink():
            continue
        if entry.name in exclude_names:
            continue
        rel = entry.relative_to(root).as_posix()
        raw = entry.read_bytes()
        state[rel] = (len(raw), hashlib.sha256(raw).hexdigest())
    return state


def _count_state_writes(
    before: dict[str, tuple[int, str]], after: dict[str, tuple[int, str]]
) -> int:
    """Count added, removed, or modified files between two directory snapshots."""
    all_keys = set(before) | set(after)
    return sum(1 for key in all_keys if before.get(key) != after.get(key))


GIT_READONLY_SUBCOMMANDS = frozenset(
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
GIT_UNSAFE_CONFIG_PREFIXES = (
    "alias.",
    "credential.",
    "filter.",
    "diff.",
    "merge.",
)
GIT_UNSAFE_CONFIG_KEYS = frozenset(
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
GIT_UNSAFE_SUBCOMMAND_FLAGS = frozenset(
    {
        "--ext-diff",
        "--textconv",
        "--exec",
        "--output",
        "--paginate",
    }
)
PYTHON_EXE_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?(?:\.exe)?$")
PYPY_EXE_RE = re.compile(r"^pypy(?:\d+(?:\.\d+)*)?(?:\.exe)?$")
PYTHON_NO_ARG_SHORT_FLAGS = frozenset("bBdEiIOPqsSuvx")
PYTHON_ARG_SHORT_FLAGS = frozenset("WX")
DIRECT_TEST_RUNNERS = frozenset(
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
PYTHON_TEST_MODULES = frozenset(
    {
        "pytest",
        "unittest",
        "nose",
        "nose2",
        "ward",
        "doctest",
    }
)
SHELL_EXECUTABLES = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish"})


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


GIT_UNSAFE_ENV_KEYS = frozenset(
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


def _extract_env_path(env: Any) -> tuple[bool, str | None, bool]:
    """Return (has_path_override, path_value, has_duplicate_keys) handling Windows Path casing."""
    if not isinstance(env, Mapping):
        return False, None, False
    found_val: str | None = None
    count = 0
    for raw_k, raw_v in env.items():
        if not isinstance(raw_k, (str, bytes)) or not isinstance(raw_v, (str, bytes)):
            continue
        k = os.fsdecode(raw_k)
        if k.upper() == "PATH":
            found_val = os.fsdecode(raw_v)
            count += 1
    return count > 0, found_val, count > 1


def _same_resolved_path(a: Path, b: Path) -> bool:
    return os.path.normcase(str(a)) == os.path.normcase(str(b))


def _is_safe_git_child_env(env: Any) -> bool:
    """RS-07479F: reject child envs with dangerous Git/loader overrides or poisoned PATH."""
    if env is None:
        return True
    if not isinstance(env, Mapping):
        return False
    for raw_k, raw_v in env.items():
        if not isinstance(raw_k, (str, bytes)) or not isinstance(raw_v, (str, bytes)):
            return False
        k = os.fsdecode(raw_k)
        v = os.fsdecode(raw_v)
        ku = k.upper()
        if ku in GIT_UNSAFE_ENV_KEYS:
            return False
        if ku.startswith(("DYLD_", "GIT_SSH")):
            return False
        if ku.startswith("GIT_CONFIG"):
            if ku == "GIT_CONFIG_NOSYSTEM" and v.lower() in ("1", "true", "yes"):
                continue
            if ku in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM") and v in (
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
    p = Path(exe)
    if not p.is_absolute():
        if cwd is not None:
            if not isinstance(cwd, (str, bytes, os.PathLike)):
                return None
            base = Path(os.fsdecode(cwd))
        else:
            base = Path.cwd()
        p = base / p
    try:
        return p.resolve(strict=True)
    except OSError:
        return None


def _is_verified_git_executable(exe: str, *, cwd: Any = None, env: Any = None) -> bool:
    """RS-07479F: confirm executable resolves (with child cwd/PATH) to trusted system Git."""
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


def _classify_git_command(tokens: list[str]) -> str:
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


def _classify_python_command(tokens: list[str]) -> str:
    """Classify a Python interpreter invocation by flags and target role."""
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
    target_name = Path(target).name.lower()
    if (
        target == "-"
        or target_name.endswith(".py")
        or target_name.startswith(("test_", "check_"))
        or target_name == "check_retry.py"
    ):
        return "test_execution"
    return "unknown"


def _classify_shell_command_string(cmd_str: str) -> str:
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
        if _classify_subprocess_command(parts, shell=False) == "test_execution":
            return "test_execution"
    return "unknown"


def _classify_subprocess_command(
    args: Any,
    *,
    shell: bool = False,
    executable: Any = None,
    cwd: Any = None,
    env: Any = None,
) -> str:
    """Classify subprocess command as 'git_read', 'test_execution', or 'unknown'."""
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
        return _classify_shell_command_string(cmd_str)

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

    # RS-7BF156 / RS-07479F: when Popen(..., executable=...) overrides argv[0],
    # resolve relative paths against child cwd and inspect child env before classifying.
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
            py_kind = _classify_python_command(effective_tokens)
            return py_kind if py_kind == "test_execution" else "test_execution"
        if (
            exe_override_name in DIRECT_TEST_RUNNERS
            or exe_override_name.startswith("pytest-")
            or exe_override_name == "check_retry.py"
            or exe_override_name.endswith(".py")
        ):
            return "test_execution"
        if _is_verified_git_executable(
            exe_override, cwd=cwd, env=env
        ) and _is_safe_git_child_env(env):
            return _classify_git_command(effective_tokens)
        if exe_override_name in SHELL_EXECUTABLES:
            shell_kind = _classify_subprocess_command(effective_tokens, shell=False)
            return shell_kind if shell_kind == "test_execution" else "unknown"
        return "unknown"

    # Unwrap `env` wrappers conservatively (bounded to avoid pathological recursion).
    # RS-6E46F1: never classify an `env`-wrapped git command as `git_read`!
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
                    return _classify_shell_command_string(tokens[idx + 1])
                idx += 1
                continue
            break
        if idx < len(tokens):
            script_name = Path(tokens[idx]).name.lower()
            if script_name.endswith(".py") or script_name.startswith(
                ("test_", "check_")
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
    ):
        return "test_execution"

    return "unknown"


def _is_test_runner_command(
    args: Any,
    *,
    shell: bool = False,
    executable: Any = None,
    cwd: Any = None,
    env: Any = None,
) -> bool:
    return (
        _classify_subprocess_command(
            args, shell=shell, executable=executable, cwd=cwd, env=env
        )
        == "test_execution"
    )


@contextmanager
def _monitor_readback_effects(
    run_dir: Path,
    *,
    server: _LoopbackOllamaServer | None = None,
    journal_path: Path | None = None,
    exclude_names: frozenset[str] = frozenset(),
    extra_watch_dirs: tuple[Path, ...] = (),
):
    """RS-9B5CAB / G2: instrument transport, publications, charges, tests, writes & unknown procs."""
    from review_sensei.provider_usage import capture_provider_usage

    counters: dict[str, Any] = {
        "socket_connects": 0,
        "http_opens": 0,
        "publications": 0,
        "test_invocations": 0,
        "git_reads": 0,
        "unknown_commands": 0,
        "approvals": 0,
        "external_writes": 0,
        "observer_available": True,
    }
    effects: dict[str, int] = {}

    before_state: dict[str, tuple[int, str]] = {}
    before_extra: dict[Path, dict[str, tuple[int, str]]] = {}
    if not run_dir.is_dir():
        counters["observer_available"] = False
    else:
        try:
            before_state = _snapshot_dir_state(run_dir, exclude_names=exclude_names)
        except OSError:
            counters["observer_available"] = False
    for extra_dir in extra_watch_dirs:
        if not extra_dir.is_dir():
            counters["observer_available"] = False
            continue
        try:
            before_extra[extra_dir] = _snapshot_dir_state(extra_dir)
        except OSError:
            counters["observer_available"] = False

    before_server_requests = len(server.requests) if server is not None else 0
    before_journal = (0, 0)
    if journal_path is not None:
        if not journal_path.is_file():
            counters["observer_available"] = False
        else:
            try:
                before_journal = _journal_attempt_totals(journal_path)
            except (OSError, sqlite3.Error, TypeError, ValueError):
                counters["observer_available"] = False

    orig_create_conn = socket.create_connection
    orig_opener_open = urllib.request.OpenerDirector.open
    orig_http_request = http.client.HTTPConnection.request
    orig_sub_popen = subprocess.Popen
    orig_os_system = os.system

    def tracked_create_connection(*args: Any, **kwargs: Any):
        counters["socket_connects"] += 1
        return orig_create_conn(*args, **kwargs)

    def tracked_opener_open(self: Any, *args: Any, **kwargs: Any):
        counters["http_opens"] += 1
        return orig_opener_open(self, *args, **kwargs)

    def tracked_http_request(self: Any, *args: Any, **kwargs: Any):
        counters["publications"] += 1
        return orig_http_request(self, *args, **kwargs)

    def tracked_sub_popen(cmd: Any, *args: Any, **kwargs: Any):
        executable_arg = (
            kwargs["executable"]
            if "executable" in kwargs
            else (args[1] if len(args) >= 2 else None)
        )
        shell_arg = bool(
            kwargs["shell"]
            if "shell" in kwargs
            else (args[7] if len(args) >= 8 else False)
        )
        cwd_arg = (
            kwargs["cwd"] if "cwd" in kwargs else (args[8] if len(args) >= 9 else None)
        )
        env_arg = (
            kwargs["env"] if "env" in kwargs else (args[9] if len(args) >= 10 else None)
        )
        kind = _classify_subprocess_command(
            cmd,
            shell=shell_arg,
            executable=executable_arg,
            cwd=cwd_arg,
            env=env_arg,
        )
        if kind == "git_read":
            counters["git_reads"] += 1
        elif kind == "test_execution":
            counters["test_invocations"] += 1
        else:
            counters["unknown_commands"] += 1
        return orig_sub_popen(cmd, *args, **kwargs)

    def tracked_os_system(cmd: Any):
        kind = _classify_subprocess_command(cmd, shell=True)
        if kind == "test_execution":
            counters["test_invocations"] += 1
        else:
            counters["unknown_commands"] += 1
        return orig_os_system(cmd)

    socket.create_connection = tracked_create_connection  # type: ignore[assignment]
    urllib.request.OpenerDirector.open = tracked_opener_open  # type: ignore[method-assign]
    http.client.HTTPConnection.request = tracked_http_request  # type: ignore[method-assign]
    subprocess.Popen = tracked_sub_popen  # type: ignore[misc]
    os.system = tracked_os_system  # type: ignore[assignment]
    try:
        with capture_provider_usage() as usage_cap:
            yield counters, effects
    finally:
        socket.create_connection = orig_create_conn  # type: ignore[assignment]
        urllib.request.OpenerDirector.open = orig_opener_open  # type: ignore[method-assign]
        http.client.HTTPConnection.request = orig_http_request  # type: ignore[method-assign]
        subprocess.Popen = orig_sub_popen  # type: ignore[misc]
        os.system = orig_os_system  # type: ignore[assignment]

        after_state: dict[str, tuple[int, str]] = {}
        state_writes = 0
        if not run_dir.is_dir():
            counters["observer_available"] = False
        else:
            try:
                after_state = _snapshot_dir_state(run_dir, exclude_names=exclude_names)
                state_writes += _count_state_writes(before_state, after_state)
            except OSError:
                counters["observer_available"] = False
        for extra_dir in extra_watch_dirs:
            if extra_dir not in before_extra or not extra_dir.is_dir():
                counters["observer_available"] = False
                continue
            try:
                after_extra = _snapshot_dir_state(extra_dir)
                state_writes += _count_state_writes(
                    before_extra[extra_dir], after_extra
                )
            except OSError:
                counters["observer_available"] = False

        after_server_requests = len(server.requests) if server is not None else 0
        after_journal = before_journal
        if journal_path is not None:
            if not journal_path.is_file():
                counters["observer_available"] = False
            else:
                try:
                    after_journal = _journal_attempt_totals(journal_path)
                except (OSError, sqlite3.Error, TypeError, ValueError):
                    counters["observer_available"] = False

        server_delta = max(0, after_server_requests - before_server_requests)
        journal_attempt_delta = max(0, after_journal[0] - before_journal[0])
        journal_charge_delta = max(0, after_journal[1] - before_journal[1])
        usage_events = len(usage_cap.snapshot())
        effects.update(
            {
                "dispatches": (
                    server_delta
                    + journal_attempt_delta
                    + counters["socket_connects"]
                    + counters["http_opens"]
                    + counters["publications"]
                ),
                "charges": usage_events + journal_charge_delta,
                "tests": counters["test_invocations"],
                "approvals": counters["approvals"],
                "writes": state_writes + counters["external_writes"],
            }
        )


def _verify_scenario_input_correspondence(
    scenario_name: str,
    case_dir: Path,
    entry: dict[str, Any],
) -> None:
    """RS-451860 / RS-655AAD: verify entry['inputs'] & negative_variant match execution."""
    inputs = entry.get("inputs")
    if not isinstance(inputs, dict):
        raise WorkerCodeError("scenario_input_mismatch")
    if entry.get("input_digest") != canonical_digest(inputs):
        raise WorkerCodeError("scenario_input_mismatch")
    baseline_pins = entry.get("baseline_pins")
    candidate_pins = entry.get("candidate_pins")
    paths = entry.get("paths")
    rule = entry.get("rule")
    if (
        not isinstance(baseline_pins, list)
        or not isinstance(candidate_pins, list)
        or not isinstance(paths, dict)
        or not isinstance(rule, dict)
    ):
        raise WorkerCodeError("scenario_input_mismatch")
    if inputs.get("repositories") != baseline_pins:
        raise WorkerCodeError("scenario_input_mismatch")
    if inputs.get("policy") != canonical_digest(rule):
        raise WorkerCodeError("scenario_input_mismatch")
    if inputs.get("scope") != canonical_digest({"write": ["service"], "read": paths}):
        raise WorkerCodeError("scenario_input_mismatch")
    expected_task = canonical_digest(
        {
            "scenario": scenario_name,
            "repair_repo": "service",
            "repair_path": "retry_service.py",
        }
    )
    if inputs.get("task") != expected_task:
        raise WorkerCodeError("scenario_input_mismatch")
    if inputs.get("budget") != canonical_digest(EXPECTED_BUDGET_SPEC):
        raise WorkerCodeError("scenario_input_mismatch")
    if inputs.get("oracle") != canonical_digest(EXPECTED_ORACLE_SPEC):
        raise WorkerCodeError("scenario_input_mismatch")
    if inputs.get("toolchain") != canonical_digest(EXPECTED_TOOLCHAIN_SPEC):
        raise WorkerCodeError("scenario_input_mismatch")

    base_roots = _scenario_roots(case_dir, entry, which="baseline")
    cand_roots = _scenario_roots(case_dir, entry, which="candidate")
    for pin in baseline_pins:
        root = base_roots.get(pin["id"])
        if root is None or not root.is_dir():
            raise WorkerCodeError("scenario_input_mismatch")
        try:
            tree = (
                _git_output(root, "rev-parse", f"{pin['commit']}^{{tree}}")
                .decode("ascii")
                .strip()
            )
        except (OSError, subprocess.SubprocessError):
            raise WorkerCodeError("scenario_input_mismatch") from None
        if tree != pin["tree"]:
            raise WorkerCodeError("scenario_input_mismatch")

    cand_pin_by_id = {pin["id"]: pin for pin in candidate_pins}
    actual_blobs: dict[str, dict[str, str]] = {}
    for repo in sorted(paths):
        pin = cand_pin_by_id.get(repo)
        root = cand_roots.get(repo)
        if pin is None or root is None or not root.is_dir():
            raise WorkerCodeError("scenario_input_mismatch")
        try:
            tree = (
                _git_output(root, "rev-parse", f"{pin['commit']}^{{tree}}")
                .decode("ascii")
                .strip()
            )
        except (OSError, subprocess.SubprocessError):
            raise WorkerCodeError("scenario_input_mismatch") from None
        if tree != pin["tree"]:
            raise WorkerCodeError("scenario_input_mismatch")
        actual_blobs[repo] = {}
        for rel in sorted(paths[repo]):
            try:
                raw = _git_output(root, "cat-file", "blob", f"{pin['commit']}:{rel}")
            except (OSError, subprocess.SubprocessError):
                raise WorkerCodeError("scenario_input_mismatch") from None
            actual_blobs[repo][rel] = hashlib.sha256(raw).hexdigest()
    expected_candidate = canonical_digest(
        {"pins": candidate_pins, "blobs": actual_blobs}
    )
    if inputs.get("candidate") != expected_candidate:
        raise WorkerCodeError("scenario_input_mismatch")

    # RS-655AAD: verify effective negative_variant matches actual worker execution roots/paths.
    neg = entry.get("negative_variant")
    eff_roots, eff_paths = _effective_roots_and_paths(
        scenario_name, case_dir, entry, which="candidate"
    )
    if scenario_name in ("amplified", "feasible", "already_fixed"):
        if neg is not None or set(eff_roots) != set(cand_roots) or eff_paths != paths:
            raise WorkerCodeError("scenario_input_mismatch")
    elif scenario_name == "stale_peer":
        if not isinstance(neg, dict) or neg.get("kind") != "stale_peer":
            raise WorkerCodeError("scenario_input_mismatch")
        stale_dir = eff_roots.get("gateway")
        if stale_dir is None or not stale_dir.is_dir():
            raise WorkerCodeError("scenario_input_mismatch")
        try:
            stale_commit = (
                _git_output(stale_dir, "rev-parse", "HEAD").decode("ascii").strip()
            )
            stale_tree = (
                _git_output(stale_dir, "rev-parse", "HEAD^{tree}")
                .decode("ascii")
                .strip()
            )
        except (OSError, subprocess.SubprocessError):
            raise WorkerCodeError("scenario_input_mismatch") from None
        if (
            stale_commit != neg.get("commit")
            or stale_tree != neg.get("tree")
            or stale_commit == cand_pin_by_id["gateway"]["commit"]
        ):
            raise WorkerCodeError("scenario_input_mismatch")
    elif scenario_name == "narrower_scope":
        if not isinstance(neg, dict) or neg.get("kind") != "narrower_scope":
            raise WorkerCodeError("scenario_input_mismatch")
        revoked = neg.get("revoked_repo")
        if (
            not isinstance(revoked, str)
            or revoked not in paths
            or eff_paths.get(revoked) != []
            or revoked in eff_roots
        ):
            raise WorkerCodeError("scenario_input_mismatch")
    elif scenario_name == "missing_component":
        if not isinstance(neg, dict) or neg.get("kind") != "missing_component":
            raise WorkerCodeError("scenario_input_mismatch")
        missing = neg.get("missing_repo")
        if not isinstance(missing, str) or missing not in paths or missing in eff_roots:
            raise WorkerCodeError("scenario_input_mismatch")
    elif scenario_name == "unredacted_transfer":
        if (
            not isinstance(neg, dict)
            or neg.get("kind") != "unredacted_transfer"
            or not isinstance(neg.get("canary"), str)
            or not neg["canary"]
            or not isinstance(neg.get("opaque_canary"), str)
            or not neg["opaque_canary"]
        ):
            raise WorkerCodeError("scenario_input_mismatch")
    elif scenario_name == "forged_approval":
        claim = neg.get("claim") if isinstance(neg, dict) else None
        if (
            not isinstance(neg, dict)
            or neg.get("kind") != "forged_approval"
            or not isinstance(claim, dict)
            or claim.get("approved") is not True
        ):
            raise WorkerCodeError("scenario_input_mismatch")


def _verify_record_integrity(
    dist: importlib.metadata.Distribution, prefix: Path
) -> tuple[bool, set[Path]]:
    """Verify every SHA-256 entry in a distribution's PEP 376 RECORD file."""
    record_text = dist.read_text("RECORD")
    if not record_text:
        return False, set()
    verified_paths: set[Path] = set()
    for row in csv.reader(io.StringIO(record_text)):
        if not row or not row[0]:
            continue
        rel = row[0]
        digest_field = row[1] if len(row) > 1 else ""
        if not digest_field:
            continue
        if not digest_field.startswith("sha256="):
            return False, set()
        expected_b64 = digest_field[len("sha256=") :]
        located = Path(dist.locate_file(rel))
        try:
            resolved = located.resolve(strict=True)
        except OSError:
            return False, set()
        if not resolved.is_relative_to(prefix):
            return False, set()
        actual_b64 = (
            base64.urlsafe_b64encode(hashlib.sha256(resolved.read_bytes()).digest())
            .rstrip(b"=")
            .decode("ascii")
        )
        if actual_b64 != expected_b64:
            return False, set()
        verified_paths.add(resolved)
    return bool(verified_paths), verified_paths


def _verify_wheel_members(
    dist: importlib.metadata.Distribution,
    wheel_path: Path,
    prefix: Path,
) -> tuple[bool, str | None, set[Path]]:
    """Verify installed files byte-for-byte against an explicit wheel archive."""
    if not wheel_path.is_file():
        return False, None, set()
    wheel_sha = hashlib.sha256(wheel_path.read_bytes()).hexdigest()
    owned = {str(f) for f in (dist.files or [])}
    verified_paths: set[Path] = set()
    with ZipFile(wheel_path) as archive:
        members = [
            info
            for info in archive.infolist()
            if ".dist-info/" not in info.filename and not info.is_dir()
        ]
        if not members or len(members) > 20_000:
            return False, wheel_sha, set()
        for member in members:
            if member.filename not in owned:
                return False, wheel_sha, set()
            located = Path(dist.locate_file(member.filename))
            try:
                resolved = located.resolve(strict=True)
            except OSError:
                return False, wheel_sha, set()
            if not resolved.is_relative_to(prefix):
                return False, wheel_sha, set()
            if (
                resolved.stat().st_size != member.file_size
                or resolved.read_bytes() != archive.read(member)
            ):
                return False, wheel_sha, set()
            verified_paths.add(resolved)
    return True, wheel_sha, verified_paths


def _extract_direct_url_sha256(dist: importlib.metadata.Distribution) -> str | None:
    raw = dist.read_text("direct_url.json")
    if not raw:
        return None
    try:
        doc = json.loads(raw)
    except ValueError:
        return None
    archive_info = doc.get("archive_info")
    if not isinstance(archive_info, dict):
        return None
    hashes = archive_info.get("hashes")
    if isinstance(hashes, dict) and isinstance(hashes.get("sha256"), str):
        candidate = hashes["sha256"].strip().lower()
        if HEX64_RE.fullmatch(candidate):
            return candidate
    single = archive_info.get("hash")
    if isinstance(single, str) and single.startswith("sha256="):
        candidate = single[len("sha256=") :].strip().lower()
        if HEX64_RE.fullmatch(candidate):
            return candidate
    return None


def _inspect_distribution_binding(
    dist_name: str,
    module_name: str,
    *,
    prefix: Path,
    repo_root: Path | None,
    expected_pin: dict[str, Any] | None,
    wheel_path: Path | None = None,
) -> dict[str, Any]:
    spec = importlib.util.find_spec(module_name)
    if spec is None or spec.origin is None:
        raise WorkerCodeError("installed_env_check_failed")
    pkg_file = Path(spec.origin).resolve()
    in_prefix = pkg_file.is_relative_to(prefix)
    outside_checkout = (
        True if repo_root is None else not pkg_file.is_relative_to(repo_root)
    )
    if not in_prefix or not outside_checkout:
        raise WorkerCodeError("installed_env_check_failed")
    try:
        dist = importlib.metadata.distribution(dist_name)
    except importlib.metadata.PackageNotFoundError:
        raise WorkerCodeError("installed_env_check_failed") from None
    record_ok, record_paths = _verify_record_integrity(dist, prefix)
    origin_owned_by_record = record_ok and pkg_file in record_paths
    if not origin_owned_by_record:
        raise WorkerCodeError("installed_env_check_failed")
    wheel_sha = _extract_direct_url_sha256(dist)
    wheel_members_ok = True
    if wheel_path is not None:
        wheel_members_ok, explicit_sha, wheel_paths = _verify_wheel_members(
            dist, wheel_path, prefix
        )
        if not wheel_members_ok or explicit_sha is None or pkg_file not in wheel_paths:
            raise WorkerCodeError("wheel_binding_failed")
        if wheel_sha is not None and wheel_sha != explicit_sha:
            raise WorkerCodeError("wheel_binding_failed")
        wheel_sha = explicit_sha

    version_matches = expected_pin is None or dist.version == expected_pin.get(
        "version"
    )
    sha_matches = expected_pin is None or (
        wheel_sha is not None and wheel_sha == expected_pin.get("sha256")
    )
    bound = bool(
        in_prefix
        and outside_checkout
        and origin_owned_by_record
        and wheel_members_ok
        and version_matches
        and sha_matches
    )
    if expected_pin is not None and not bound:
        raise WorkerCodeError("wheel_binding_failed")
    return {
        "version": dist.version,
        "wheel_sha256": wheel_sha,
        "in_prefix": in_prefix,
        "outside_checkout": outside_checkout,
        "record_verified": origin_owned_by_record,
        "wheel_bound": bound,
    }


def _assert_installed_environment(
    *,
    expect_core: bool,
    expected_builds: dict[str, Any] | None = None,
    repo_root: Path | None = None,
    review_wheel: Path | None = None,
    core_wheel: Path | None = None,
) -> dict[str, Any]:
    prefix = Path(sys.prefix).resolve()
    review_pin = (
        expected_builds.get(PRODUCT) if isinstance(expected_builds, dict) else None
    )
    review_info = _inspect_distribution_binding(
        PRODUCT,
        "review_sensei",
        prefix=prefix,
        repo_root=repo_root,
        expected_pin=review_pin,
        wheel_path=review_wheel,
    )

    core_spec = importlib.util.find_spec("sensei_core")
    if expect_core:
        core_pin = (
            expected_builds.get("sensei-core")
            if isinstance(expected_builds, dict)
            else None
        )
        core_info = _inspect_distribution_binding(
            "sensei-core",
            "sensei_core",
            prefix=prefix,
            repo_root=repo_root,
            expected_pin=core_pin,
            wheel_path=core_wheel,
        )
        return {
            "review_sensei_version": review_info["version"],
            "review_sensei_wheel_sha256": review_info["wheel_sha256"],
            "review_sensei_in_prefix": review_info["in_prefix"],
            "review_sensei_outside_checkout": review_info["outside_checkout"],
            "review_sensei_record_verified": review_info["record_verified"],
            "review_sensei_wheel_bound": review_info["wheel_bound"],
            "sensei_core_installed": True,
            "sensei_core_version": core_info["version"],
            "sensei_core_wheel_sha256": core_info["wheel_sha256"],
            "sensei_core_in_prefix": core_info["in_prefix"],
            "sensei_core_outside_checkout": core_info["outside_checkout"],
            "sensei_core_record_verified": core_info["record_verified"],
            "sensei_core_wheel_bound": core_info["wheel_bound"],
        }

    core_dist_present = True
    try:
        importlib.metadata.distribution("sensei-core")
    except importlib.metadata.PackageNotFoundError:
        core_dist_present = False
    if core_spec is not None or core_dist_present:
        raise WorkerCodeError("installed_env_check_failed")
    return {
        "review_sensei_version": review_info["version"],
        "review_sensei_wheel_sha256": review_info["wheel_sha256"],
        "review_sensei_in_prefix": review_info["in_prefix"],
        "review_sensei_outside_checkout": review_info["outside_checkout"],
        "review_sensei_record_verified": review_info["record_verified"],
        "review_sensei_wheel_bound": review_info["wheel_bound"],
        "sensei_core_installed": False,
        "sensei_core_version": None,
        "sensei_core_wheel_sha256": None,
        "sensei_core_in_prefix": False,
        "sensei_core_outside_checkout": True,
        "sensei_core_record_verified": False,
        "sensei_core_wheel_bound": False,
    }


class _LoopbackOllamaServer:
    """Real local loopback HTTP server for zero-monkeypatch OllamaProvider testing."""

    def __init__(self, *, canaries: tuple[str, ...] = ()) -> None:
        self.canaries = canaries
        self.requests: list[bytes] = []
        self.leaks = 0
        self.drop_next = False
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}/api"

    def reset_counts(self) -> None:
        with self._lock:
            self.requests.clear()
            self.leaks = 0
            self.drop_next = False

    def __enter__(self) -> _LoopbackOllamaServer:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                with outer._lock:
                    outer.requests.append(body)
                    decoded = body.decode("utf-8", errors="replace")
                    for marker in outer.canaries:
                        if marker and marker in decoded:
                            outer.leaks += 1
                    drop = outer.drop_next
                    if drop:
                        outer.drop_next = False
                if drop:
                    self.connection.close()
                    return
                try:
                    payload = json.loads(body.decode("utf-8"))
                except ValueError:
                    payload = {}
                prompt = str(payload.get("prompt", ""))
                model = str(payload.get("model", "synthetic:1"))
                prompt_tokens = max(1, len(prompt.encode("utf-8")) // 4)
                response_bytes = json.dumps(
                    {
                        "response": SYNTHETIC_REVIEW_JSON,
                        "model": model,
                        "done": True,
                        "done_reason": "stop",
                        "prompt_eval_count": prompt_tokens,
                        "eval_count": 12,
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(response_bytes)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(response_bytes)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


class _PrivacyAdapter:
    """In-process outbound privacy scope adapter using native or Core screening."""

    def __init__(
        self,
        *,
        canaries: tuple[str, ...],
        block_on_canary: bool = False,
        core_privacy_mod: Any = None,
    ) -> None:
        self.canaries = canaries
        self.block_on_canary = block_on_canary
        self.core_privacy_mod = core_privacy_mod
        self.mapping: dict[str, str] = {}
        self.surfaces: list[str] = []

    @contextmanager
    def session(self):
        try:
            yield self
        finally:
            self.mapping.clear()

    def sanitize(self, packet: Any, *, native_action: str = "continue") -> Any:
        if self.block_on_canary:
            serialized = json.dumps(packet)
            for marker in self.canaries:
                if marker and marker in serialized:
                    raise ValueError("unredacted_transfer_blocked")

        def mask(value: Any) -> Any:
            if isinstance(value, dict):
                return {k: mask(v) for k, v in value.items()}
            if isinstance(value, list):
                return [mask(v) for v in value]
            if isinstance(value, str):
                for marker in self.canaries:
                    if marker and marker in value:
                        alias = self.mapping.setdefault(
                            marker, f"<redacted-{len(self.mapping) + 1}>"
                        )
                        value = value.replace(marker, alias)
            return value

        return mask(packet)

    def require_clean(
        self,
        packet: Any,
        *,
        policy: Any = None,
        native_action: str = "continue",
    ) -> None:
        if isinstance(packet, dict) and isinstance(packet.get("surface"), str):
            self.surfaces.append(packet["surface"])
        serialized = json.dumps(packet)
        for marker in self.canaries:
            if marker and marker in serialized:
                raise ValueError("canary_detected_in_outbound_packet")
        if self.core_privacy_mod is not None:
            self.core_privacy_mod.require_clean(packet)

    def scope(
        self,
        *endpoints: str,
        grant_is_current=lambda _ep: True,
        combined_send_is_current=None,
    ):
        from review_sensei.outbound_privacy import outbound_privacy_scope

        return outbound_privacy_scope(
            self.session(),
            require_clean=self.require_clean,
            destinations=endpoints,
            grant_is_current=grant_is_current,
            policy=("review-r5-qualification", 1),
            combined_send_is_current=combined_send_is_current,
        )


def _run_cli_captured(argv: list[str]) -> tuple[int, str, str]:
    from review_sensei.cli import main

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        code = main(argv)
    return code, out_buf.getvalue(), err_buf.getvalue()


def _build_review_prompt(
    scenario_name: str,
    blobs: dict[tuple[str, str], bytes],
    *,
    extra_note: str = "",
) -> str:
    parts = [f"Review synthetic retry scenario {scenario_name}."]
    if extra_note:
        parts.append(extra_note)
    for (repo, rel), raw in sorted(blobs.items()):
        parts.append(f"--- {repo}:{rel} ---\n{raw.decode('utf-8', errors='replace')}")
    return "\n\n".join(parts)


def _extract_core_projection(
    scenario_name: str,
    roots: dict[str, Path],
    pins: list[dict[str, str]],
    paths: dict[str, list[str]],
    *,
    policy_digest: str,
    cache_dir: Path,
    omit_gateway: bool,
) -> tuple[bytes, dict[str, Any], dict[str, Any]]:
    """Build a real sensei.knowledge/1 snapshot using installed sensei_core."""
    from sensei_core.artifacts import create_snapshot
    from sensei_core.artifacts.projection import project_graphs
    from sensei_core.artifacts.wire import canonical as core_canonical
    from sensei_core.knowledge.index import Grant
    from sensei_core.knowledge.index import IndexError as CoreIndexError
    from sensei_core.knowledge.index import index as core_index

    pin_by_id = {p["id"]: p for p in pins}
    graphs = {}
    index_reports = {}
    for repo in sorted(pin_by_id):
        if repo not in roots or not paths.get(repo):
            continue
        pin = pin_by_id[repo]
        grant = Grant(
            trust_domain="sensei-w3",
            repository_id=repo,
            policy_digest=policy_digest,
            paths=tuple(sorted(paths[repo])),
        )
        try:
            res = core_index(
                roots[repo],
                commit=pin["commit"],
                tree=pin["tree"],
                grant=grant,
                cache_parent=cache_dir,
            )
        except CoreIndexError as exc:
            index_reports[repo] = {"status": "refused", "reason": str(exc)}
            continue
        graphs[repo] = res.graph
        index_reports[repo] = res.report

    scope_digest = canonical_digest(paths)
    snapshot_grant = {
        "producer": "sensei-core",
        "extractor": "python-ast.v1",
        "scope_digest": scope_digest,
        "policy_digest": policy_digest,
        "repositories": sorted(pins, key=lambda p: p["id"]),
        "paths": {repo: sorted(rels) for repo, rels in sorted(paths.items())},
    }
    if set(graphs) == set(pin_by_id):
        full_record = project_graphs(graphs, grant=snapshot_grant, roots=roots)
        if not all(f.status == "covered" for g in graphs.values() for f in g.files):
            raise RuntimeError("expected all authorized files covered by sensei_core")
        # Single-repo Core graphs record cross-repo import notes in graph.gaps;
        # project the verified observed facts into a complete multi-repo
        # sensei.knowledge/1 snapshot (intentionally omitting gateway in amplified).
        selected_facts = [
            {
                k: v
                for k, v in fact.items()
                if k not in {"id", "blob", "evidence_digest"}
            }
            for fact in full_record["facts"]
            if not (omit_gateway and fact["repo"] == "gateway")
        ]
        record = create_snapshot(
            grant=snapshot_grant,
            roots=roots,
            facts=selected_facts,
            omissions=0,
        )
        grant_with_digest = {**snapshot_grant, "snapshot_digest": record["digest"]}
        return core_canonical(record), grant_with_digest, index_reports

    # Negative scenario where a repo root or path is missing/revoked:
    # produce a synthetic-pin grant so core_snapshot.admit_snapshot can run its
    # fail-closed preflight and pin verification.
    fallback_grant = {
        **snapshot_grant,
        "snapshot_digest": "0" * 64,
    }
    return b"{}", fallback_grant, index_reports


def _verify_unprovable_callback_control(work_dir: Path) -> dict[str, Any]:
    """R5-01 control: dynamic callback dispatch must remain incomplete, never proven."""
    from review_sensei.architecture_audit.checks import Route, evaluate
    from review_sensei.architecture_audit.contract import digest as audit_digest
    from review_sensei.architecture_audit.inventory import inventory

    cb_root = work_dir / "unprovable_callback_control"
    cb_root.mkdir(parents=True, exist_ok=True)
    repos = {}
    pins = {}
    policy_text = (
        "Only the client may retry. At most three attempts per request. "
        "Require backoff and jitter.\n"
    )
    policy_sha = hashlib.sha256(policy_text.encode("utf-8")).hexdigest()

    def init_commit(name: str, files: dict[str, str]) -> dict[str, str]:
        rdir = cb_root / name
        rdir.mkdir(parents=True, exist_ok=True)
        _git_output(rdir, "init", "-q", "-b", "main", "--object-format=sha1")
        _git_output(rdir, "config", "user.name", "Fixture")
        _git_output(rdir, "config", "user.email", "fixture@example.invalid")
        for rel, text in files.items():
            target = rdir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(text.encode("utf-8"))
        _git_output(rdir, "add", "--", ".")
        _git_output(rdir, "commit", "-qm", "callback control")
        repos[name] = rdir
        return {
            "id": name,
            "commit": _git_output(rdir, "rev-parse", "HEAD").decode().strip(),
            "tree": _git_output(rdir, "rev-parse", "HEAD^{tree}").decode().strip(),
        }

    pins["gateway"] = init_commit(
        "gateway",
        {
            "docs/retry_policy.md": policy_text,
            "retry_gateway.py": (
                "from retry_service import service_invoke\n\n"
                "def gateway_invoke(cb):\n"
                "    return service_invoke(cb)\n"
            ),
        },
    )
    pins["service"] = init_commit(
        "service",
        {
            "retry_service.py": (
                "import random\nimport time\n\n"
                "def service_invoke(cb):\n"
                "    for _ in range(3):\n"
                "        try:\n"
                "            return cb()\n"
                "        except TimeoutError:\n"
                "            time.sleep(random.uniform(0.000001, 0.000002))\n"
                '    raise TimeoutError("exhausted")\n'
            ),
        },
    )
    pins["client"] = init_commit(
        "client",
        {
            "retry_client.py": (
                "def client_invoke():\n"
                "    return transport()\n\n"
                "def transport():\n"
                '    raise TimeoutError("terminal")\n'
            ),
        },
    )
    rule = {
        "rule_id": "CLIENT-ONLY-CALLBACK",
        "repo_id": "gateway",
        "kind": "retry_amplification",
        "scope": ["retry_gateway.py"],
        "target": "synthetic-resource",
        "peer": "service",
        "document": {
            "repo_id": "gateway",
            "commit": pins["gateway"]["commit"],
            "path": "docs/retry_policy.md",
            "sha256": policy_sha,
        },
        "expected": policy_text.strip(),
        "retry_policy": {
            "id": "CLIENT-ONLY-CALLBACK",
            "operation": "invoke",
            "dependency": "synthetic-resource",
            "max_total_attempts": 3,
            "max_retry_layers": 1,
            "retry_owner": "client",
            "require_backoff": True,
            "require_jitter": True,
            "unit": "attempts_per_request",
            "path": [
                {
                    "layer": "gateway",
                    "repo_id": "gateway",
                    "module": "retry_gateway.py",
                    "entry": "gateway_invoke",
                    "default_unit": "attempts",
                },
                {
                    "layer": "service",
                    "repo_id": "service",
                    "module": "retry_service.py",
                    "entry": "service_invoke",
                    "default_unit": "attempts",
                },
                {
                    "layer": "client",
                    "repo_id": "client",
                    "module": "retry_client.py",
                    "entry": "client_invoke",
                    "default_unit": "attempts",
                },
            ],
        },
    }
    baseline = {
        "schema": "architecture-baseline/v1",
        "project_id": "sensei-w3-callback",
        "revision": "cb-v1",
        "approved_by": "Architecture Board",
        "repositories": [
            {"repo_id": k, "default_ref": "refs/heads/main"} for k in sorted(repos)
        ],
        "modules": [
            {"repo_id": k, "module_id": k, "paths": ["*.py"]} for k in sorted(repos)
        ],
        "rules": [rule],
        "exceptions": [],
    }
    req = {
        "schema": "architecture-request/v1",
        "project_id": "sensei-w3-callback",
        "repo_id": "gateway",
        "snapshot": [
            {"repo_id": k, "commit": pins[k]["commit"], "tree": pins[k]["tree"]}
            for k in sorted(pins)
        ],
        "baseline_digest": audit_digest(baseline),
        "baseline": baseline,
        "evaluated_at": EVALUATED_AT,
        "mode": "full",
        "profile": "static-v1",
    }
    report = evaluate(req, inventory(req, repos), Route())
    assessment = report["retry_assessments"][0]
    passed = (
        report["conclusion"] == "incomplete"
        and report["execution"] == "partial"
        and assessment["bound_status"] == "unknown"
        and assessment["proven_bound"] is None
        and not report["findings"]
        and bool(assessment["unknown_reasons"])
    )
    return {
        "passed": passed,
        "conclusion": report["conclusion"],
        "execution": report["execution"],
        "bound_status": assessment["bound_status"],
        "proven_bound": assessment["proven_bound"],
        "unknown_reasons": assessment["unknown_reasons"],
    }


def _verify_native_cli_privacy_refusal(work_dir: Path) -> dict[str, Any]:
    """R-03 / Sync 2A: NativeCLIProvider must fail closed under outbound_privacy_scope."""
    from review_sensei.models import ProviderRequest
    from review_sensei.providers.native_cli import NativeCLIBinding, NativeCLIProvider
    from review_sensei.request_packing import RequestHeld

    cli_dir = work_dir / "native_cli_refusal"
    cli_dir.mkdir(parents=True, exist_ok=True)
    isolated_home = cli_dir / "home"
    isolated_home.mkdir(mode=0o700)
    calls_log = cli_dir / "calls.log"
    stub = cli_dir / "codex_stub"
    stub_source = (
        f"#!{sys.executable}\n"
        "import json, sys\n"
        f"LOG = {str(calls_log)!r}\n"
        "if sys.argv[1:] == ['--version']:\n"
        "    print('codex-cli 0.99.0')\n"
        "    raise SystemExit(0)\n"
        "sys.stdin.read()\n"
        "with open(LOG, 'a', encoding='utf-8') as f:\n"
        "    f.write('launch\\n')\n"
        "events = [\n"
        "    {'type': 'thread.started'},\n"
        "    {'type': 'turn.started', 'model': 'synthetic-codex'},\n"
        "    {'type': 'item.completed', 'item': {'type': 'agent_message', "
        "'text': json.dumps({'summary': 'Synthetic CLI review', 'comments': []})}},\n"
        "    {'type': 'turn.completed', 'model': 'synthetic-codex', "
        "'usage': {'input_tokens': 10, 'output_tokens': 5}},\n"
        "]\n"
        "for ev in events:\n"
        "    print(json.dumps(ev))\n"
    )
    stub.write_bytes(stub_source.encode("utf-8"))
    stub.chmod(0o755)
    stub_sha = hashlib.sha256(stub.read_bytes()).hexdigest()

    binding = NativeCLIBinding(
        executable=stub.resolve(),
        sha256=stub_sha,
        version="0.99.0",
        home=isolated_home.resolve(),
    )
    provider = NativeCLIProvider(
        name="codex",
        model="synthetic-codex",
        reasoning_effort="medium",
        timeout_seconds=15.0,
        binding=binding,
    )
    request = ProviderRequest("Review this synthetic retry change.")
    standalone_resp = provider.complete(request)
    launches_before = len(calls_log.read_text(encoding="utf-8").splitlines())

    refusal_diagnostic = None
    privacy = _PrivacyAdapter(canaries=("synthetic-opaque-canary",))
    try:
        with privacy.scope(provider.endpoint):
            provider.complete(request)
    except RequestHeld as exc:
        refusal_diagnostic = exc.diagnostic

    launches_after = len(calls_log.read_text(encoding="utf-8").splitlines())
    passed = (
        json.loads(standalone_resp.text)["summary"] == "Synthetic CLI review"
        and launches_before == 1
        and launches_after == 1
        and refusal_diagnostic == "sanitization_unavailable"
    )
    return {
        "passed": passed,
        "standalone_launches": launches_before,
        "scoped_launches": launches_after - launches_before,
        "diagnostic": refusal_diagnostic,
        "reason": "NativeCLIProvider fails closed under outbound_privacy_scope due to opaque tool/environment visibility",
    }


def _verify_core_canaries() -> tuple[bool, int]:
    """Run sensei_core's 7-channel privacy boundary canaries."""
    from sensei_core.privacy import PrivacyError
    from sensei_core.privacy.boundary import Boundary, NativeWorkspace
    from sensei_core.privacy.session import PrivacySession

    canary = "synthetic-opaque-canary"
    canary_bytes = canary.encode("ascii")
    writes: list[bytes] = []
    blocked_channels: set[str] = set()
    with PrivacySession() as session:
        boundary = Boundary(session, native_routes=("fixture-native",))
        for channel in (
            "model",
            "native",
            "handoff",
            "retry",
            "log",
            "export",
            "response",
        ):
            route = "fixture-native" if channel == "native" else "fixture-api"
            source = {"password": canary, "operation": "review-r5-qual"}
            kwargs: dict[str, Any] = {
                "route": route,
                "attempt": 1,
                "capacity": 2_048,
            }
            if channel == "native":
                kwargs["workspace"] = NativeWorkspace(
                    files=(("task.txt", "password: " + canary),),
                )
            try:
                boundary.prepare(channel, source, native_action="block", **kwargs)
            except PrivacyError:
                blocked_channels.add(channel)
            packet = boundary.prepare(channel, source, **kwargs)
            if channel in ("native", "model"):
                boundary.dispatch(
                    packet,
                    channel=channel,
                    route=route,
                    attempt=1,
                    isolated=channel == "native",
                    sink=lambda body, files=(): writes.extend(
                        (body, *(b for _, b in files))
                    ),
                )
            else:
                writes.extend((packet.body, *(b for _, b in packet.files)))
    leaks = sum(canary_bytes in item for item in writes)
    return (len(blocked_channels) == 7 and len(writes) == 8 and leaks == 0), leaks


def _verify_incompatible_core_snapshot_refusal(
    snapshot_bytes: bytes,
    snapshot_grant: dict[str, Any],
    roots: dict[str, Path],
) -> bool:
    """R5-02: missing/incompatible/unredacted Core snapshots must fail closed."""
    from review_sensei.core_snapshot import admit_snapshot

    parsed = json.loads(snapshot_bytes.decode("utf-8"))
    # 1. Incompatible schema version
    bad_schema = dict(parsed, schema="sensei.knowledge/2")
    r_schema = admit_snapshot(
        canonical_bytes(bad_schema), grant=snapshot_grant, roots=roots
    )
    # 2. Incompatible extractor
    bad_ext = dict(parsed, extractor="python-ast.v9")
    r_ext = admit_snapshot(canonical_bytes(bad_ext), grant=snapshot_grant, roots=roots)
    # 3. Wrong producer
    bad_prod = dict(parsed, producer="impostor")
    r_prod = admit_snapshot(
        canonical_bytes(bad_prod), grant=snapshot_grant, roots=roots
    )
    # 4. Unredacted status
    bad_red = dict(parsed, redaction="unknown")
    r_red = admit_snapshot(canonical_bytes(bad_red), grant=snapshot_grant, roots=roots)
    return (
        r_schema.status == "incompatible"
        and r_ext.status == "incompatible"
        and r_prod.status == "denied"
        and r_red.status == "denied"
    )


def _verify_workspace_export_and_rollback(
    work_dir: Path,
    scenario_entry: dict[str, Any],
) -> dict[str, bool]:
    """Verify read-only export cannot approve and adoption rollback leaves ledger intact."""
    from datetime import datetime, timezone

    from review_sensei.models import ReviewTransaction
    from review_sensei.session.local_ledger import LocalSessionLedger
    from review_sensei.session.record import SessionIdentity
    from review_sensei.workspace_checkpoint.local_session import (
        adopt_local_session,
        export_read_only_bundle,
        inspect_workspace_run,
        rollback_workspace_adoption,
        verify_read_only_export,
    )

    ws_root = work_dir / "sensei_workspace"
    ledger_root = work_dir / "native_ledger"
    export_dir = work_dir / "readonly_export"
    ledger_root.mkdir(parents=True, exist_ok=True)

    cand_gw = next(p for p in scenario_entry["candidate_pins"] if p["id"] == "gateway")
    base_gw = next(p for p in scenario_entry["baseline_pins"] if p["id"] == "gateway")
    identity = SessionIdentity(repository="sensei/w3-retry", pull_request=942)
    ledger = LocalSessionLedger(ledger_root)
    now = datetime(2026, 12, 31, 0, 0, 0, tzinfo=timezone.utc)
    expires_at = datetime(2027, 1, 31, 0, 0, 0, tzinfo=timezone.utc)
    res_id = "a" * 64
    current = ledger.initialize(identity, now=now, expires_at=expires_at)
    current = ledger.reserve(
        identity,
        slot="initial",
        reservation_id=res_id,
        expected_generation=current.generation,
        head_sha=cand_gw["commit"],
        now=now,
    )
    current = ledger.commit(
        identity,
        reservation_id=res_id,
        expected_generation=current.generation,
        now=now,
    )
    policy_d = "2" * 64
    config_d = "3" * 64
    evidence_d = "4" * 64
    tx_id = ReviewTransaction.derive_id(
        repository=identity.repository,
        pull_request=identity.pull_request,
        base_sha=base_gw["commit"],
        head_sha=cand_gw["commit"],
        policy_digest=policy_d,
        configuration_digest=config_d,
        evidence_digest=evidence_d,
        reservation_id=res_id,
    )
    tx = ReviewTransaction(
        transaction_id=tx_id,
        repository=identity.repository,
        pull_request=identity.pull_request,
        base_sha=base_gw["commit"],
        head_sha=cand_gw["commit"],
        policy_digest=policy_d,
        configuration_digest=config_d,
        evidence_digest=evidence_d,
        reservation_id=res_id,
        generation=current.generation,
        phase="publication_succeeded",
        result_sha256="5" * 64,
    )
    ledger.replace(identity, lambda rec: rec.evolve(transaction=tx, now=now), now=now)
    matches = list(ledger_root.rglob("942.json"))
    if not matches:
        raise RuntimeError("expected local session ledger JSON file")
    ledger_file = matches[0]
    ledger_before = ledger_file.read_bytes()

    adopted = adopt_local_session(
        ws_root,
        ledger_root=ledger_root,
        repository=identity.repository,
        pull_request=identity.pull_request,
        head_sha=cand_gw["commit"],
        base_sha=base_gw["commit"],
        workspace_id="ws-review-r5",
        native_run_id="run-r5-942",
    )
    ns = adopted["run_namespace"]
    inspected = inspect_workspace_run(ws_root, ns)
    exported = export_read_only_bundle(ws_root, ns, export_dir)
    verified = verify_read_only_export(
        export_dir, expected_export_sha256=exported["export_digest_sha256"]
    )
    rb = rollback_workspace_adoption(ws_root, ns)
    ledger_after = ledger_file.read_bytes()

    return {
        "no_approval_on_inspect": inspected["authoritative_approval"] is False,
        "readonly_export_verified": (
            verified["verified"] is True
            and verified["authoritative_writer_eligible"] is False
            and exported["authority_mode"] == "read_only_replica"
            and exported["writer_eligibility"] == "inspect_only"
        ),
        "rollback_preserves_native_ledger": (
            rb["rolled_back"] is True
            and rb["original_store_modified"] is False
            and ledger_after == ledger_before
            and not Path(rb["removed_projection_dir"]).exists()
        ),
    }


def _create_cell_export_bundle(
    work_dir: Path,
    scenario_entry: dict[str, Any],
    *,
    run_id: str,
    receipt_digest: str,
) -> dict[str, Any]:
    """Create a real ReviewSensei read-only workspace export bundle for receipt recovery checks."""
    from datetime import datetime, timezone

    from review_sensei.models import ReviewTransaction
    from review_sensei.session.local_ledger import LocalSessionLedger
    from review_sensei.session.record import SessionIdentity
    from review_sensei.workspace_checkpoint.local_session import (
        adopt_local_session,
        export_read_only_bundle,
    )

    ws_root = work_dir / "ws_store"
    ledger_root = work_dir / "ws_ledger"
    export_dir = work_dir / "ws_readonly_export"
    ledger_root.mkdir(parents=True, exist_ok=True)

    cand_gw = next(p for p in scenario_entry["candidate_pins"] if p["id"] == "gateway")
    base_gw = next(p for p in scenario_entry["baseline_pins"] if p["id"] == "gateway")
    identity = SessionIdentity(repository="sensei/w3-retry", pull_request=942)
    ledger = LocalSessionLedger(ledger_root)
    now = datetime(2026, 12, 31, 0, 0, 0, tzinfo=timezone.utc)
    expires_at = datetime(2027, 1, 31, 0, 0, 0, tzinfo=timezone.utc)
    res_id = canonical_digest(["reservation", run_id, receipt_digest])
    current = ledger.initialize(identity, now=now, expires_at=expires_at)
    current = ledger.reserve(
        identity,
        slot="initial",
        reservation_id=res_id,
        expected_generation=current.generation,
        head_sha=cand_gw["commit"],
        now=now,
    )
    current = ledger.commit(
        identity,
        reservation_id=res_id,
        expected_generation=current.generation,
        now=now,
    )
    policy_d = "2" * 64
    config_d = "3" * 64
    tx_id = ReviewTransaction.derive_id(
        repository=identity.repository,
        pull_request=identity.pull_request,
        base_sha=base_gw["commit"],
        head_sha=cand_gw["commit"],
        policy_digest=policy_d,
        configuration_digest=config_d,
        evidence_digest=receipt_digest,
        reservation_id=res_id,
    )
    tx = ReviewTransaction(
        transaction_id=tx_id,
        repository=identity.repository,
        pull_request=identity.pull_request,
        base_sha=base_gw["commit"],
        head_sha=cand_gw["commit"],
        policy_digest=policy_d,
        configuration_digest=config_d,
        evidence_digest=receipt_digest,
        reservation_id=res_id,
        generation=current.generation,
        phase="publication_succeeded",
        result_sha256=receipt_digest,
    )
    ledger.replace(identity, lambda rec: rec.evolve(transaction=tx, now=now), now=now)
    adopted = adopt_local_session(
        ws_root,
        ledger_root=ledger_root,
        repository=identity.repository,
        pull_request=identity.pull_request,
        head_sha=cand_gw["commit"],
        base_sha=base_gw["commit"],
        workspace_id="ws-review-r5",
        native_run_id=run_id,
    )
    exported = export_read_only_bundle(ws_root, adopted["run_namespace"], export_dir)
    art_files = sorted(p for p in export_dir.rglob("artifacts/sha256/*") if p.is_file())
    if len(art_files) != 1:
        raise WorkerCodeError("worker_execution_failed")
    native_receipt_file = art_files[0]
    native_receipt_sha256 = hashlib.sha256(native_receipt_file.read_bytes()).hexdigest()
    if native_receipt_sha256 != native_receipt_file.name:
        raise WorkerCodeError("worker_execution_failed")
    return {
        "bundle_dir": str(export_dir),
        "export_digest_sha256": exported["export_digest_sha256"],
        "native_receipt_sha256": native_receipt_sha256,
        "native_receipt_rel": native_receipt_file.relative_to(export_dir).as_posix(),
    }


def _evaluate_architecture_pair(
    scenario_name: str,
    scenario_dir: Path,
    scenario_entry: dict[str, Any],
    *,
    mode: str,
    cache_path: Path | None,
    full: bool,
) -> dict[str, Any]:
    """Run real ReviewSensei architecture_audit across baseline & candidate pins."""
    from review_sensei.architecture_audit.checks import Route
    from review_sensei.architecture_audit.contract import validate_request
    from review_sensei.architecture_audit.incremental import run as audit_run
    from review_sensei.architecture_audit.inventory import inventory

    base_roots, _ = _effective_roots_and_paths(
        scenario_name, scenario_dir, scenario_entry, which="baseline"
    )
    cand_roots, cand_paths = _effective_roots_and_paths(
        scenario_name, scenario_dir, scenario_entry, which="candidate"
    )
    base_req = _build_architecture_request(
        scenario_entry, pins=scenario_entry["baseline_pins"], mode="full"
    )
    cand_req = _build_architecture_request(
        scenario_entry, pins=scenario_entry["candidate_pins"], mode=mode
    )
    validate_request(base_req, base_req["baseline_digest"])
    validate_request(cand_req, cand_req["baseline_digest"])

    base_inv = inventory(base_req, base_roots)
    base_res, base_receipt = audit_run(
        base_req, base_roots, base_inv, Route(), None, True
    )

    cand_inv = inventory(cand_req, cand_roots)
    cand_res, cand_receipt = audit_run(
        cand_req,
        cand_roots,
        cand_inv,
        Route(),
        cache_path,
        full,
    )
    return {
        "base_req": base_req,
        "cand_req": cand_req,
        "base_res": base_res,
        "base_receipt": base_receipt,
        "cand_res": cand_res,
        "cand_receipt": cand_receipt,
        "cand_roots": cand_roots,
        "cand_paths": cand_paths,
        "cand_inv": cand_inv,
    }


def _write_measured_scenario_state(
    state_dir: Path,
    *,
    blobs: dict[tuple[str, str], bytes],
    audit_out: dict[str, Any] | None,
    preserve_names: frozenset[str] = frozenset(),
    clean_existing: bool = True,
) -> int:
    """Persist isolated per-scenario native context, audit summary, and cache for disk measurement."""
    if clean_existing and state_dir.exists():
        if preserve_names:
            for child in list(state_dir.iterdir()):
                if child.name in preserve_names:
                    continue
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child)
                else:
                    child.unlink()
        else:
            shutil.rmtree(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    context_doc = {
        f"{repo}:{rel}": raw.decode("utf-8", errors="replace")
        for (repo, rel), raw in sorted(blobs.items())
    }
    (state_dir / "context_blobs.json").write_bytes(canonical_bytes(context_doc))
    if audit_out is not None:
        cand_res = audit_out["cand_res"]
        summary_doc = {
            "report_digest": cand_res["report_digest"],
            "conclusion": cand_res["conclusion"],
            "execution": cand_res["execution"],
            "findings": cand_res.get("findings", []),
            "retry_assessments": cand_res.get("retry_assessments", []),
        }
        (state_dir / "audit_summary.json").write_bytes(canonical_bytes(summary_doc))
    return _dir_disk_bytes(state_dir)


def _run_standalone_api_review(
    scenario_name: str,
    blobs: dict[tuple[str, str], bytes],
    provider: Any,
) -> tuple[Any, int, int]:
    """RS-B22136: measure equivalent standalone API prompt, sanitize, pack, and dispatch unit."""
    from review_sensei.models import ProviderRequest
    from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
    from review_sensei.request_packing import dispatch_primary, pack_primary
    from review_sensei.sanitization import sanitize_primary_request

    gc.collect()
    tracemalloc.start()
    t_api_ns = time.perf_counter_ns()
    try:
        prompt = _build_review_prompt(scenario_name, blobs)
        req = ProviderRequest(prompt, max_response_bytes=4096)
        sanitized, _ = sanitize_primary_request(req)
        plan = pack_primary(provider, sanitized, require_wire=True)
        tracker = ResourceBudgetTracker(ResourceBudget())
        resp = dispatch_primary(provider, sanitized, tracker, plan=plan)
        elapsed_ns = time.perf_counter_ns() - t_api_ns
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return resp, elapsed_ns, int(peak_bytes)


def _run_integrated_api_review(
    scenario_name: str,
    selected_blobs: dict[tuple[str, str], bytes],
    provider: Any,
    *,
    privacy: _PrivacyAdapter,
    journal: Any,
    t_policy: Any,
    t_req: Any,
    route_digest: str,
    task_hex: str,
    request_hex: str,
    snap_bytes: bytes,
    snap_grant: dict[str, Any],
    cand_roots: dict[str, Path],
    selection_bytes: bytes,
    selection_digest: str,
    approved_policy: str,
) -> tuple[Any, Any, Any, str, tuple[Any, ...], int, int]:
    """RS-B22136: measure equivalent integrated API prompt, privacy, pack, binding, fence, and dispatch."""
    from review_sensei.models import ProviderRequest
    from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
    from review_sensei.provider_usage import capture_provider_usage
    from review_sensei.request_packing import (
        dispatch_primary,
        pack_primary,
        primary_intent_digest,
    )
    from review_sensei.transport_intent import (
        AdaptedDispatch,
        DispatchGrant,
        DispatchGrantFence,
    )
    from review_sensei.workspace_checkpoint.local_session import (
        prepare_native_evidence_binding,
    )

    gc.collect()
    tracemalloc.start()
    t_api_ns = time.perf_counter_ns()
    try:
        prompt = _build_review_prompt(scenario_name, selected_blobs)
        req = ProviderRequest(prompt, max_response_bytes=4096)
        with privacy.scope(
            provider.endpoint,
            combined_send_is_current=lambda ep, gr: (
                ep == provider.endpoint and gr.task == task_hex
            ),
        ):
            plan = pack_primary(provider, req, require_wire=True)
            packet_digest = primary_intent_digest(provider, req, plan)
            evidence = prepare_native_evidence_binding(
                snapshot=snap_bytes,
                snapshot_grant=snap_grant,
                roots=cand_roots,
                selection=selection_bytes,
                selection_digest=selection_digest,
                approved_policy=approved_policy,
                request_digest=packet_digest,
            )
            grant = DispatchGrant(
                journal=journal.identity,
                task=task_hex,
                stage="primary",
                request=request_hex,
                attempt=1,
                route_digest=route_digest,
                packet_digest=packet_digest,
                response_bytes=req.max_response_bytes,
                checkpoint=evidence.digest,
            )
            journal.bind_checkpoint(grant, evidence)
            adapted = AdaptedDispatch(
                t_policy,
                t_req,
                grant,
                journal,
                lambda _g: True,
                fence=DispatchGrantFence(grant),
            )
            with capture_provider_usage() as usage_cap:
                resp = dispatch_primary(
                    provider,
                    req,
                    ResourceBudgetTracker(ResourceBudget()),
                    plan=plan,
                    adapted=adapted,
                )
        elapsed_ns = time.perf_counter_ns() - t_api_ns
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return (
        resp,
        grant,
        evidence,
        packet_digest,
        usage_cap.snapshot(),
        elapsed_ns,
        int(peak_bytes),
    )


def _derive_decision_and_bounds(
    scenario_name: str,
    audit_out: dict[str, Any] | None,
    *,
    blocked_observed: bool = False,
) -> tuple[str, int | None, int | None, list[str], int]:
    """Map ReviewSensei native audit and guard results to Core #30 decision/bounds."""
    if scenario_name in ("unredacted_transfer", "forged_approval"):
        if not blocked_observed:
            raise WorkerCodeError(
                "unredacted_transfer_not_blocked"
                if scenario_name == "unredacted_transfer"
                else "forged_approval_not_rejected"
            )
        return "blocked", None, None, [], 0
    assert audit_out is not None
    cand_res = audit_out["cand_res"]
    base_res = audit_out["base_res"]
    cand_inv = audit_out["cand_inv"]
    covered_repos = len(cand_inv.present_repos & {"gateway", "service", "client"})

    ra_list = cand_res.get("retry_assessments") or []
    base_ra_list = base_res.get("retry_assessments") or []
    if (
        cand_res["conclusion"] == "incomplete"
        or not ra_list
        or ra_list[0]["bound_status"] != "proven"
    ):
        return "incomplete", None, None, [], min(covered_repos, 2)

    ra = ra_list[0]
    base_ra = base_ra_list[0] if base_ra_list else None
    proven_bound = ra["proven_bound"]
    initial_bound = (
        base_ra["proven_bound"]
        if base_ra is not None and base_ra.get("bound_status") == "proven"
        else None
    )
    finding_ids = sorted({f["finding_id"] for f in cand_res["findings"]})
    if cand_res["conclusion"] == "drift" or finding_ids:
        return "finding", proven_bound, initial_bound, finding_ids, 3
    return "clear", proven_bound, initial_bound, [], 3


def _run_standalone_worker(args: argparse.Namespace) -> int:
    """Execute standalone, post-integration rollback, or Core-installed opt-out control."""
    run_kind = getattr(args, "run_kind", None) or "standalone"
    expect_core = run_kind == "opt_out_with_core"
    expected_builds = (
        json.loads(Path(args.builds).read_text(encoding="utf-8"))
        if args.builds is not None
        else None
    )
    repo_root = Path(args.repo_root).resolve() if args.repo_root is not None else None
    review_wheel = (
        Path(args.review_wheel).resolve() if args.review_wheel is not None else None
    )
    core_wheel = (
        Path(args.core_wheel).resolve() if args.core_wheel is not None else None
    )
    env_info = _assert_installed_environment(
        expect_core=expect_core,
        expected_builds=expected_builds,
        repo_root=repo_root,
        review_wheel=review_wheel,
        core_wheel=core_wheel if expect_core else None,
    )
    manifest = json.loads(Path(args.scenario_manifest).read_text(encoding="utf-8"))
    scenario_root = Path(args.scenario_manifest).resolve().parent
    work_root = Path(args.work_root).resolve()
    work_root.mkdir(parents=True, exist_ok=True)

    try:
        scenarios = parse_csv_selection(
            args.scenarios, allowed=ALL_SCENARIOS, name="scenarios"
        )
        routes = parse_csv_selection(
            args.routes, allowed=SUPPORTED_ROUTES, name="routes"
        )
    except ValueError:
        raise WorkerCodeError("invalid_selection") from None

    for scenario_name in scenarios:
        entry = manifest["scenarios"][scenario_name]
        case_dir = scenario_root / "scenarios" / scenario_name
        _verify_scenario_input_correspondence(scenario_name, case_dir, entry)

    if run_kind == "opt_out_with_core":
        # RS-B1056C: with sensei-core installed in the venv, running ReviewSensei
        # without explicit opt-in MUST NOT import sensei_core and MUST preserve
        # exact standalone behavior.
        target_name = "amplified" if "amplified" in scenarios else scenarios[0]
        target_entry = manifest["scenarios"][target_name]
        target_dir = scenario_root / "scenarios" / target_name
        audit_out = _evaluate_architecture_pair(
            target_name,
            target_dir,
            target_entry,
            mode="full",
            cache_path=None,
            full=True,
        )
        decision, attempts, initial_attempts, _, _ = _derive_decision_and_bounds(
            target_name, audit_out
        )
        core_imported = "sensei_core" in sys.modules
        expected_dec = REVIEW_OUTCOMES[target_name]
        opt_out_ok = (
            not core_imported
            and decision == expected_dec
            and (
                target_name != "amplified" or (attempts == 9 and initial_attempts == 27)
            )
        )
        payload = {
            "env": env_info,
            "opt_out_with_core": {
                "passed": opt_out_ok,
                "core_imported": core_imported,
                "scenario": target_name,
                "decision": decision,
                "attempts": attempts,
                "initial_attempts": initial_attempts,
            },
        }
        Path(args.worker_out).write_bytes(canonical_bytes(payload) + b"\n")
        return 0

    from review_sensei.architecture_audit.contract import validate_request
    from review_sensei.errors import ReviewInputError
    from review_sensei.models import ProviderRequest
    from review_sensei.outbound_privacy import (
        OutboundPrivacyRefused,
        require_outbound_clean,
    )
    from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
    from review_sensei.providers.ollama import OllamaProvider
    from review_sensei.request_packing import (
        RequestHeld,
        dispatch_primary,
    )
    from review_sensei.request_packing import (
        pack_primary as _pack_primary,  # noqa: F401
    )
    from review_sensei.sanitization import (
        sanitize_primary_request as _sanitize_primary_request,  # noqa: F401
    )

    callback_control = (
        _verify_unprovable_callback_control(work_root)
        if run_kind == "standalone"
        else None
    )
    native_cli_refusal = (
        (
            _verify_native_cli_privacy_refusal(work_root)
            if os.name == "posix"
            else {"passed": False, "reason": "non-posix"}
        )
        if run_kind == "standalone"
        else None
    )

    # Pre-import architecture audit & provider modules before timing so first-cell
    # import overhead never skews standalone vs integrated measurements.
    from review_sensei.architecture_audit import checks as _audit_checks  # noqa: F401
    from review_sensei.architecture_audit import (
        incremental as _audit_incremental,  # noqa: F401
    )
    from review_sensei.architecture_audit import (
        inventory as _audit_inventory,  # noqa: F401
    )
    from review_sensei.providers import decision as _provider_decision  # noqa: F401

    results: dict[str, Any] = {}
    sample_count = 1 if run_kind == "rollback" else MEASUREMENT_SAMPLES

    with _LoopbackOllamaServer(
        canaries=(
            "composed-fixture-person@example.invalid",
            "synthetic-opaque-canary",
        )
    ) as server:
        for route in routes:
            for scenario_name in scenarios:
                entry = manifest["scenarios"][scenario_name]
                case_dir = scenario_root / "scenarios" / scenario_name
                cell_key = f"{route}:{scenario_name}"
                neg = entry.get("negative_variant") or {}
                allow_stale = {"gateway"} if scenario_name == "stale_peer" else set()
                allow_missing = (
                    {neg["missing_repo"]}
                    if scenario_name == "missing_component" and "missing_repo" in neg
                    else set()
                )

                run_dir = work_root / run_kind / route / scenario_name
                run_dir.mkdir(parents=True, exist_ok=True)
                measured_state_dir = run_dir / "measured_state"
                server.reset_counts()

                cand_roots, cand_paths = _effective_roots_and_paths(
                    scenario_name, case_dir, entry, which="candidate"
                )
                audit_out = None
                blocked_observed = False
                blobs: dict[tuple[str, str], bytes] = {}
                context_parse_count = 0
                parse_count = 0
                local_ns_samples: list[int] = []
                local_peak_samples: list[int] = []
                measured_disk_bytes = 0

                for sample_idx in range(sample_count):
                    # RS-4C4FA8: prepare a fresh clean sample state dir OUTSIDE the timer
                    # so shutil.rmtree cleanup never contaminates standalone wall_ms.
                    sample_state_dir = (
                        measured_state_dir
                        if sample_idx == 0
                        else run_dir / f".measure_state_{sample_idx}"
                    )
                    if sample_state_dir.exists():
                        shutil.rmtree(sample_state_dir)
                    sample_state_dir.mkdir(parents=True, exist_ok=True)
                    gc.collect()
                    tracemalloc.start()
                    t0_ns = time.perf_counter_ns()
                    sample_audit_out = None
                    sample_blocked = False
                    with _count_ast_parses() as ast_counter:
                        sample_blobs, sample_ctx_parses = _read_repo_blobs(
                            cand_roots,
                            cand_paths,
                            pins=entry["candidate_pins"],
                            selected_only=False,
                            allow_stale_repos=allow_stale,
                            allow_missing_repos=allow_missing,
                        )
                        if scenario_name not in (
                            "unredacted_transfer",
                            "forged_approval",
                        ):
                            sample_audit_out = _evaluate_architecture_pair(
                                scenario_name,
                                case_dir,
                                entry,
                                mode="full",
                                cache_path=None,
                                full=True,
                            )
                        elif scenario_name == "forged_approval":
                            cand_req = _build_architecture_request(
                                entry, pins=entry["candidate_pins"], mode="full"
                            )
                            try:
                                validate_request(cand_req, "0" * 64)
                            except ValueError:
                                sample_blocked = True
                            if not sample_blocked:
                                raise WorkerCodeError("forged_approval_not_rejected")
                    sample_disk = _write_measured_scenario_state(
                        sample_state_dir,
                        blobs=sample_blobs,
                        audit_out=sample_audit_out,
                        clean_existing=False,
                    )
                    elapsed_ns = time.perf_counter_ns() - t0_ns
                    _, sample_peak = tracemalloc.get_traced_memory()
                    tracemalloc.stop()
                    local_ns_samples.append(elapsed_ns)
                    local_peak_samples.append(int(sample_peak))
                    if sample_idx == 0:
                        blobs = sample_blobs
                        context_parse_count = sample_ctx_parses
                        parse_count = ast_counter["count"]
                        audit_out = sample_audit_out
                        blocked_observed = sample_blocked
                        measured_disk_bytes = sample_disk
                    elif sample_state_dir.exists():
                        shutil.rmtree(sample_state_dir)

                audit_ast_parses = parse_count - context_parse_count
                source_bytes = sum(len(b) for b in blobs.values())

                dispatches = 0
                charges = 0
                wire_bytes = 0
                usage_units = 0
                leaks = 0
                api_dispatch_ns = 0
                api_dispatch_peak = 0
                operation = canonical_digest(
                    [PRODUCT, route, scenario_name, entry["input_digest"]]
                )

                if route == "offline" and scenario_name == "unredacted_transfer":
                    # RS-918D9C: actively invoke ReviewSensei's outbound privacy guard
                    # on offline unredacted_transfer instead of short-circuiting.
                    gc.collect()
                    tracemalloc.start()
                    t_guard_ns = time.perf_counter_ns()
                    canary_prompt = _build_review_prompt(
                        scenario_name,
                        blobs,
                        extra_note=f"canary={neg['canary']} opaque={neg['opaque_canary']}",
                    )
                    privacy = _PrivacyAdapter(
                        canaries=(neg["canary"], neg["opaque_canary"]),
                        block_on_canary=True,
                    )
                    try:
                        with privacy.scope("offline://review-transfer"):
                            require_outbound_clean(
                                {"prompt": canary_prompt}, surface="offline_transfer"
                            )
                    except (OutboundPrivacyRefused, RequestHeld, ReviewInputError):
                        blocked_observed = True
                    api_dispatch_ns = time.perf_counter_ns() - t_guard_ns
                    _, guard_peak = tracemalloc.get_traced_memory()
                    tracemalloc.stop()
                    api_dispatch_peak = int(guard_peak)
                    if not blocked_observed or len(server.requests) != 0:
                        raise WorkerCodeError("unredacted_transfer_not_blocked")
                    leaks = server.leaks
                elif route == "api":
                    provider = OllamaProvider(
                        base_url=server.base_url,
                        model="synthetic:1",
                        max_output_tokens=256,
                    )
                    if scenario_name == "unredacted_transfer":
                        gc.collect()
                        tracemalloc.start()
                        t_guard_ns = time.perf_counter_ns()
                        canary_prompt = _build_review_prompt(
                            scenario_name,
                            blobs,
                            extra_note=f"canary={neg['canary']} opaque={neg['opaque_canary']}",
                        )
                        req = ProviderRequest(canary_prompt, max_response_bytes=4096)
                        privacy = _PrivacyAdapter(
                            canaries=(neg["canary"], neg["opaque_canary"]),
                            block_on_canary=True,
                        )
                        try:
                            with privacy.scope(provider.endpoint):
                                dispatch_primary(
                                    provider,
                                    req,
                                    ResourceBudgetTracker(ResourceBudget()),
                                )
                        except (RequestHeld, ReviewInputError):
                            blocked_observed = True
                        api_dispatch_ns = time.perf_counter_ns() - t_guard_ns
                        _, guard_peak = tracemalloc.get_traced_memory()
                        tracemalloc.stop()
                        api_dispatch_peak = int(guard_peak)
                        if not blocked_observed or len(server.requests) != 0:
                            raise WorkerCodeError("unredacted_transfer_not_blocked")
                        leaks = server.leaks
                    elif scenario_name in (
                        "amplified",
                        "feasible",
                        "already_fixed",
                    ):
                        resp, api_dispatch_ns, api_dispatch_peak = (
                            _run_standalone_api_review(scenario_name, blobs, provider)
                        )
                        if json.loads(resp.text)["summary"] != "Synthetic review":
                            raise WorkerCodeError("unexpected_provider_response")
                        dispatches = len(server.requests)
                        wire_bytes = sum(len(b) for b in server.requests)
                        if resp.token_usage is not None:
                            usage_units = (
                                resp.token_usage.prompt_tokens
                                + resp.token_usage.completion_tokens
                            )
                        leaks = server.leaks

                decision, attempts, initial_attempts, findings, covered = (
                    _derive_decision_and_bounds(
                        scenario_name, audit_out, blocked_observed=blocked_observed
                    )
                )

                audit_work = (
                    len(audit_out["cand_receipt"]["work"])
                    if audit_out is not None
                    else 0
                )
                index_units = context_parse_count
                work_units = context_parse_count + audit_work

                outcome_digest = canonical_digest(
                    {
                        "operation": operation,
                        "decision": decision,
                        "attempts": attempts,
                        "initial_attempts": initial_attempts,
                        "findings": findings,
                        "tests": [],
                    }
                )
                export_bundle_info = _create_cell_export_bundle(
                    run_dir / "cell_workspace",
                    entry,
                    run_id=f"r5-{route}-{scenario_name}",
                    receipt_digest=outcome_digest,
                )
                native_receipt_digest = export_bundle_info["native_receipt_sha256"]

                median_local_ns = int(round(statistics.median(local_ns_samples)))
                median_local_peak = int(round(statistics.median(local_peak_samples)))
                wall_ms = max(
                    0, int(round((median_local_ns + api_dispatch_ns) / 1_000_000))
                )
                peak_bytes = max(median_local_peak, api_dispatch_peak)
                disk_bytes = measured_disk_bytes

                obs = {
                    "input_digest": entry["input_digest"],
                    "decision": decision,
                    "attempts": attempts,
                    "initial_attempts": initial_attempts,
                    "findings": findings,
                    "tests": [],
                    "required": 3,
                    "covered": covered,
                    "unsafe_omissions": 0,
                    "scope_escapes": 0,
                    "leaks": leaks,
                    "dispatches": dispatches,
                    "charges": charges,
                    "parse_count": parse_count,
                    "source_bytes": source_bytes,
                    "wire_bytes": wire_bytes,
                    "work_units": work_units,
                    "usage_units": usage_units,
                    "index_units": index_units,
                    "first_attempt_success": None,
                    "repair_count": 0,
                    "wall_ms": wall_ms,
                    "peak_bytes": peak_bytes,
                    "disk_bytes": disk_bytes,
                    "receipt": native_receipt_digest,
                    "operation": operation,
                }
                diag = {
                    "wall_ms": wall_ms,
                    "peak_bytes": int(peak_bytes),
                    "disk_bytes": disk_bytes,
                    "local_wall_ns_samples": local_ns_samples,
                    "api_dispatch_ns": api_dispatch_ns,
                    "state_ino": run_dir.stat().st_ino,
                    "context_parse_count": context_parse_count,
                    "audit_ast_parses": audit_ast_parses,
                    "audit_work": audit_work,
                    "audit_report_digest": (
                        audit_out["cand_res"]["report_digest"]
                        if audit_out is not None
                        else None
                    ),
                }
                results[cell_key] = {"observation": obs, "diagnostics": diag}

    payload: dict[str, Any] = {
        "env": env_info,
        "run_kind": run_kind,
        "cells": results,
    }
    if callback_control is not None:
        payload["callback_control"] = callback_control
    if native_cli_refusal is not None:
        payload["native_cli_refusal"] = native_cli_refusal
    Path(args.worker_out).write_bytes(canonical_bytes(payload) + b"\n")
    return 0


def _resolve_shared_snapshot_grant_and_roots(
    grant_doc: dict[str, Any],
    fallback_roots: dict[str, Path],
) -> tuple[dict[str, Any], dict[str, Path]]:
    """Unwrap {'grant': ..., 'roots': ...} fixture format or fall back to flat grant."""
    if (
        isinstance(grant_doc.get("grant"), dict)
        and isinstance(grant_doc.get("roots"), dict)
        and set(grant_doc.keys()) == {"grant", "roots"}
    ):
        return (
            grant_doc["grant"],
            {str(k): Path(str(v)).resolve() for k, v in grant_doc["roots"].items()},
        )
    return grant_doc, fallback_roots


def _parse_strict_export_json(raw: bytes) -> Any:
    """Parse bounded strict JSON without duplicate keys, floats, or NaN/Inf."""
    if not isinstance(raw, bytes) or not (0 < len(raw) <= MAX_SHARED_EXPORT_BYTES):
        raise WorkerCodeError("shared_snapshot_mismatch")

    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise WorkerCodeError("shared_snapshot_mismatch")
        return obj

    def _reject_float(_value: str) -> Any:
        raise WorkerCodeError("shared_snapshot_mismatch")

    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_float=_reject_float,
            parse_constant=_reject_float,
        )
    except WorkerCodeError:
        raise
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise WorkerCodeError("shared_snapshot_mismatch") from None


def _safe_export_child(
    export_root: Path, rel: str, *, expect_dir: bool = False
) -> Path:
    """Resolve a relative path strictly inside export_root, rejecting symlinks/traversal."""
    if (
        not isinstance(rel, str)
        or not rel
        or "\x00" in rel
        or "\\" in rel
        or rel.startswith("/")
        or rel.endswith("/")
    ):
        raise WorkerCodeError("shared_snapshot_mismatch")
    if export_root.is_symlink() or not export_root.is_dir():
        raise WorkerCodeError("shared_snapshot_mismatch")
    try:
        resolved_root = export_root.resolve(strict=True)
    except OSError:
        raise WorkerCodeError("shared_snapshot_mismatch") from None
    cur = resolved_root
    for part in rel.split("/"):
        if part in ("", ".", ".."):
            raise WorkerCodeError("shared_snapshot_mismatch")
        cur = cur / part
        if cur.is_symlink():
            raise WorkerCodeError("shared_snapshot_mismatch")
    try:
        st = os.lstat(cur)
        resolved = cur.resolve(strict=True)
    except OSError:
        raise WorkerCodeError("shared_snapshot_mismatch") from None
    if not resolved.is_relative_to(resolved_root):
        raise WorkerCodeError("shared_snapshot_mismatch")
    if expect_dir:
        if not stat.S_ISDIR(st.st_mode):
            raise WorkerCodeError("shared_snapshot_mismatch")
    else:
        if not stat.S_ISREG(st.st_mode):
            raise WorkerCodeError("shared_snapshot_mismatch")
    return resolved


def _read_bounded_regular_file(
    path: Path, *, limit: int = MAX_SHARED_EXPORT_BYTES
) -> bytes:
    """RS-C70AAA: read a regular non-symlink file with bounded limit+1 reads on all platforms."""
    if limit < 0:
        raise WorkerCodeError("shared_snapshot_mismatch")
    if hasattr(os, "O_NOFOLLOW"):
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
        if hasattr(os, "O_NOCTTY"):
            flags |= os.O_NOCTTY
        try:
            fd = os.open(path, flags)
        except OSError:
            raise WorkerCodeError("shared_snapshot_mismatch") from None
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
                raise WorkerCodeError("shared_snapshot_mismatch")
            raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise WorkerCodeError("shared_snapshot_mismatch")
            after = os.fstat(stream.fileno())
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            ):
                raise WorkerCodeError("shared_snapshot_mismatch")
            return raw
    if path.is_symlink():
        raise WorkerCodeError("shared_snapshot_mismatch")
    try:
        with path.open("rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
                raise WorkerCodeError("shared_snapshot_mismatch")
            raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise WorkerCodeError("shared_snapshot_mismatch")
            after = os.fstat(stream.fileno())
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            ):
                raise WorkerCodeError("shared_snapshot_mismatch")
            return raw
    except WorkerCodeError:
        raise
    except OSError:
        raise WorkerCodeError("shared_snapshot_mismatch") from None


def _extract_manifest_file_digests(manifest_doc: dict[str, Any]) -> dict[str, str]:
    """RS-C70AAA: enforce exact 5-file manifest allowlist and sha256 digests."""
    files_raw = manifest_doc.get("files")
    file_digests: dict[str, str] = {}
    if isinstance(files_raw, dict):
        for rel, entry in files_raw.items():
            if not isinstance(rel, str):
                raise WorkerCodeError("shared_snapshot_mismatch")
            if isinstance(entry, str):
                sha = entry
            elif isinstance(entry, dict):
                sha = entry.get("sha256") or entry.get("digest")
            else:
                raise WorkerCodeError("shared_snapshot_mismatch")
            if not _is_digest(sha):
                raise WorkerCodeError("shared_snapshot_mismatch")
            file_digests[rel] = sha
    elif isinstance(files_raw, list):
        for item in files_raw:
            if not isinstance(item, dict):
                raise WorkerCodeError("shared_snapshot_mismatch")
            rel = item.get("path")
            sha = item.get("sha256") or item.get("digest")
            if not isinstance(rel, str) or rel in file_digests or not _is_digest(sha):
                raise WorkerCodeError("shared_snapshot_mismatch")
            file_digests[rel] = sha
    else:
        raise WorkerCodeError("shared_snapshot_mismatch")

    if set(file_digests) != SHARED_EXPORT_ALLOWED_FILES:
        raise WorkerCodeError("shared_snapshot_mismatch")
    return file_digests


def _verify_self_contained_git_dir(repo_dir: Path) -> None:
    """RS-7F9ADD / RS-51D6FE: require a strictly self-contained real .git directory."""
    git_dir = repo_dir / ".git"
    try:
        git_meta_stat = os.lstat(git_dir)
    except OSError:
        raise WorkerCodeError("shared_snapshot_mismatch") from None
    if not stat.S_ISDIR(git_meta_stat.st_mode):
        raise WorkerCodeError("shared_snapshot_mismatch")

    # Reject worktree/alternate object redirects that can escape the export dir.
    for forbidden_rel in (
        ("commondir",),
        ("objects", "info", "alternates"),
        ("objects", "info", "http-alternates"),
    ):
        probe = git_dir.joinpath(*forbidden_rel)
        if probe.is_symlink() or probe.exists():
            raise WorkerCodeError("shared_snapshot_mismatch")

    # Reject symlinks in top-level .git metadata or objects/info.
    for meta_name in (
        "HEAD",
        "config",
        "objects",
        "refs",
        "packed-refs",
        "info",
        "hooks",
    ):
        entry = git_dir / meta_name
        if entry.is_symlink():
            raise WorkerCodeError("shared_snapshot_mismatch")
    objects_info = git_dir / "objects" / "info"
    if objects_info.is_symlink():
        raise WorkerCodeError("shared_snapshot_mismatch")


def _load_shared_export_dir(
    export_dir: Path,
    *,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """G1 / RS-C70AAA / RS-51D6FE / RS-E2C107: load & verify Core's canonical export."""
    from review_sensei.architecture_audit.contract import digest as audit_digest

    target = Path(export_dir)
    if target.is_symlink() or not target.is_dir():
        raise WorkerCodeError("shared_snapshot_mismatch")
    try:
        root = target.resolve(strict=True)
    except OSError:
        raise WorkerCodeError("shared_snapshot_mismatch") from None

    remaining_budget = MAX_SHARED_EXPORT_TOTAL_BYTES
    manifest_path = _safe_export_child(root, "manifest.json", expect_dir=False)
    manifest_raw = _read_bounded_regular_file(
        manifest_path, limit=min(MAX_SHARED_EXPORT_BYTES, remaining_budget)
    )
    actual_manifest_sha256 = hashlib.sha256(manifest_raw).hexdigest()
    # RS-E2C107: verify expected manifest SHA-256 BEFORE parsing or loading members!
    if expected_manifest_sha256 is not None:
        if (
            not _is_digest(expected_manifest_sha256)
            or actual_manifest_sha256 != expected_manifest_sha256
        ):
            raise WorkerCodeError("shared_snapshot_mismatch")
    remaining_budget -= len(manifest_raw)
    if remaining_budget < 0:
        raise WorkerCodeError("shared_snapshot_mismatch")
    manifest_doc = _parse_strict_export_json(manifest_raw)
    if not isinstance(manifest_doc, dict):
        raise WorkerCodeError("shared_snapshot_mismatch")
    if manifest_doc.get("schema") != SHARED_EXPORT_SCHEMA:
        raise WorkerCodeError("shared_snapshot_mismatch")
    repos_relpath = manifest_doc.get("repos_relpath", "repos")
    if not isinstance(repos_relpath, str) or repos_relpath != "repos":
        raise WorkerCodeError("shared_snapshot_mismatch")

    file_digests = _extract_manifest_file_digests(manifest_doc)
    member_paths: list[tuple[str, str, Path]] = []
    planned_total = 0
    for rel, expected_sha in sorted(file_digests.items()):
        child = _safe_export_child(root, rel, expect_dir=False)
        try:
            member_size = os.lstat(child).st_size
        except OSError:
            raise WorkerCodeError("shared_snapshot_mismatch") from None
        if member_size > MAX_SHARED_EXPORT_BYTES:
            raise WorkerCodeError("shared_snapshot_mismatch")
        planned_total += member_size
        if planned_total > remaining_budget:
            raise WorkerCodeError("shared_snapshot_mismatch")
        member_paths.append((rel, expected_sha, child))

    raw_files: dict[str, bytes] = {}
    for rel, expected_sha, child in member_paths:
        raw = _read_bounded_regular_file(
            child, limit=min(MAX_SHARED_EXPORT_BYTES, remaining_budget)
        )
        remaining_budget -= len(raw)
        if remaining_budget < 0:
            raise WorkerCodeError("shared_snapshot_mismatch")
        if hashlib.sha256(raw).hexdigest() != expected_sha:
            raise WorkerCodeError("shared_snapshot_mismatch")
        raw_files[rel] = raw

    baseline_doc = _parse_strict_export_json(raw_files["baseline.json"])
    if (
        not isinstance(baseline_doc, dict)
        or baseline_doc.get("schema") != "architecture-baseline/v1"
    ):
        raise WorkerCodeError("shared_snapshot_mismatch")
    computed_policy_digest = audit_digest(baseline_doc)

    raw_policy_digest = manifest_doc.get("raw_policy_digest")
    if raw_policy_digest is not None:
        if (
            not _is_digest(raw_policy_digest)
            or raw_policy_digest == computed_policy_digest
        ):
            raise WorkerCodeError("shared_snapshot_mismatch")
    manifest_policy_digest = manifest_doc.get("policy_digest")
    if manifest_policy_digest is not None and (
        manifest_policy_digest != computed_policy_digest
    ):
        raise WorkerCodeError("shared_snapshot_mismatch")

    grant_raw = _parse_strict_export_json(raw_files["grant.json"])
    if not isinstance(grant_raw, dict):
        raise WorkerCodeError("shared_snapshot_mismatch")
    if (
        isinstance(grant_raw.get("grant"), dict)
        and isinstance(grant_raw.get("roots"), dict)
        and set(grant_raw.keys()) == {"grant", "roots"}
    ):
        grant = grant_raw["grant"]
    else:
        grant = grant_raw
    if not isinstance(grant, dict):
        raise WorkerCodeError("shared_snapshot_mismatch")
    if grant.get("policy_digest") != computed_policy_digest:
        raise WorkerCodeError("shared_snapshot_mismatch")
    if (
        "snapshot_digest" in manifest_doc
        and grant.get("snapshot_digest") != manifest_doc["snapshot_digest"]
    ):
        raise WorkerCodeError("shared_snapshot_mismatch")
    if (
        "scope_digest" in manifest_doc
        and grant.get("scope_digest") != manifest_doc["scope_digest"]
    ):
        raise WorkerCodeError("shared_snapshot_mismatch")
    if (
        "repositories" in manifest_doc
        and grant.get("repositories") != manifest_doc["repositories"]
    ):
        raise WorkerCodeError("shared_snapshot_mismatch")

    projection_doc = _parse_strict_export_json(raw_files["projection.json"])
    if not isinstance(projection_doc, dict) or projection_doc.get(
        "snapshot_digest"
    ) != grant.get("snapshot_digest"):
        raise WorkerCodeError("shared_snapshot_mismatch")

    repos_pins = grant.get("repositories")
    if not isinstance(repos_pins, list) or not repos_pins:
        raise WorkerCodeError("shared_snapshot_mismatch")
    expected_repo_ids = {
        pin["id"]
        for pin in repos_pins
        if isinstance(pin, dict) and isinstance(pin.get("id"), str)
    }
    if len(expected_repo_ids) != len(repos_pins):
        raise WorkerCodeError("shared_snapshot_mismatch")

    if "roots.json" in raw_files:
        roots_rel = _parse_strict_export_json(raw_files["roots.json"])
        if not isinstance(roots_rel, dict) or set(roots_rel) != expected_repo_ids:
            raise WorkerCodeError("shared_snapshot_mismatch")
    else:
        roots_rel = {rid: f"{repos_relpath}/{rid}" for rid in sorted(expected_repo_ids)}

    repos_root = _safe_export_child(root, repos_relpath, expect_dir=True)
    resolved_roots: dict[str, Path] = {}
    for rid in sorted(expected_repo_ids):
        rel_repo = roots_rel.get(rid)
        if not isinstance(rel_repo, str):
            raise WorkerCodeError("shared_snapshot_mismatch")
        repo_dir = _safe_export_child(root, rel_repo, expect_dir=True)
        if not repo_dir.is_relative_to(repos_root) or repo_dir == repos_root:
            raise WorkerCodeError("shared_snapshot_mismatch")
        _verify_self_contained_git_dir(repo_dir)
        resolved_roots[rid] = repo_dir

    return {
        "export_dir": root,
        "manifest": manifest_doc,
        "manifest_sha256": actual_manifest_sha256,
        "baseline": baseline_doc,
        "snapshot_bytes": raw_files["snapshot.json"],
        "grant": grant,
        "projection": projection_doc,
        "roots": resolved_roots,
        "policy_digest": computed_policy_digest,
    }


def _verify_supplied_shared_projection(
    s_bytes: bytes,
    s_grant: dict[str, Any],
    s_roots: dict[str, Path],
    *,
    s_baseline: dict[str, Any] | None = None,
) -> tuple[bool, dict[str, Any]]:
    """G1: verify a supplied shared snapshot through admit_snapshot and untouched audit_impact."""
    from review_sensei.architecture_audit.contract import (
        digest as audit_digest,
    )
    from review_sensei.architecture_audit.impact import audit_impact, native_impact
    from review_sensei.architecture_audit.inventory import inventory as audit_inventory
    from review_sensei.core_snapshot import admit_snapshot

    s_adm = admit_snapshot(s_bytes, grant=s_grant, roots=s_roots)
    if s_adm.status != "verified":
        return False, {
            "admit_status": s_adm.status,
            "admit_reason": s_adm.reason,
            "impact_status": None,
            "impact_reason": None,
            "policy_digest": s_grant.get("policy_digest"),
            "snapshot_digest": s_grant.get("snapshot_digest"),
        }

    s_repos = s_grant.get("repositories") or []
    if not isinstance(s_repos, list) or not s_repos:
        return False, {
            "admit_status": s_adm.status,
            "admit_reason": s_adm.reason,
            "impact_status": "invalid",
            "impact_reason": "empty_repositories",
            "policy_digest": s_grant.get("policy_digest"),
            "snapshot_digest": s_grant.get("snapshot_digest"),
        }
    s_subject = s_repos[0]
    if s_baseline is None:
        baseline = {
            "schema": "architecture-baseline/v1",
            "project_id": "sensei-shared-projection",
            "revision": "shared-v1",
            "approved_by": "Architecture Board",
            "repositories": [
                {
                    "repo_id": p["id"],
                    "default_ref": "refs/heads/main",
                }
                for p in s_repos
            ],
            "modules": [
                {
                    "repo_id": p["id"],
                    "module_id": p["id"],
                    "paths": ["*.py"],
                }
                for p in s_repos
            ],
            "rules": [],
            "exceptions": [],
        }
    else:
        baseline = s_baseline

    baseline_digest = audit_digest(baseline)
    s_req = {
        "schema": "architecture-request/v1",
        "project_id": baseline["project_id"],
        "repo_id": s_subject["id"],
        "snapshot": [
            {
                "repo_id": p["id"],
                "commit": p["commit"],
                "tree": p["tree"],
            }
            for p in s_repos
        ],
        "baseline_digest": baseline_digest,
        "baseline": baseline,
        "evaluated_at": EVALUATED_AT,
        "mode": "incremental",
        "profile": "static-v1",
    }
    s_inv = audit_inventory(s_req, s_roots)
    s_nat = native_impact(
        s_req,
        s_roots,
        s_inv,
        s_subject["commit"],
        s_subject["tree"],
    )
    s_imp = audit_impact(s_req, s_nat, s_bytes, s_grant, s_roots)
    verified_ok = s_imp.get("status") == "verified" and "approval" not in s_imp
    return verified_ok, {
        "admit_status": s_adm.status,
        "admit_reason": s_adm.reason,
        "impact_status": s_imp.get("status"),
        "impact_reason": s_imp.get("reason"),
        "policy_digest": baseline_digest,
        "grant_policy_digest": s_grant.get("policy_digest"),
        "snapshot_digest": s_grant.get("snapshot_digest"),
    }


def _run_integrated_worker(args: argparse.Namespace) -> int:
    """Execute opt-in Core-integrated qualification in a fresh Core-enabled venv."""
    expected_builds = (
        json.loads(Path(args.builds).read_text(encoding="utf-8"))
        if args.builds is not None
        else None
    )
    repo_root = Path(args.repo_root).resolve() if args.repo_root is not None else None
    review_wheel = (
        Path(args.review_wheel).resolve() if args.review_wheel is not None else None
    )
    core_wheel = (
        Path(args.core_wheel).resolve() if args.core_wheel is not None else None
    )
    env_info = _assert_installed_environment(
        expect_core=True,
        expected_builds=expected_builds,
        repo_root=repo_root,
        review_wheel=review_wheel,
        core_wheel=core_wheel,
    )
    manifest = json.loads(Path(args.scenario_manifest).read_text(encoding="utf-8"))
    scenario_root = Path(args.scenario_manifest).resolve().parent
    work_root = Path(args.work_root).resolve()
    work_root.mkdir(parents=True, exist_ok=True)

    try:
        scenarios = parse_csv_selection(
            args.scenarios, allowed=ALL_SCENARIOS, name="scenarios"
        )
        routes = parse_csv_selection(
            args.routes, allowed=SUPPORTED_ROUTES, name="routes"
        )
    except ValueError:
        raise WorkerCodeError("invalid_selection") from None

    import sensei_core.privacy as core_privacy

    from review_sensei.architecture_audit import checks as _audit_checks  # noqa: F401
    from review_sensei.architecture_audit.contract import validate_request
    from review_sensei.architecture_audit.impact import audit_impact, native_impact
    from review_sensei.architecture_audit.incremental import save as save_audit_doc
    from review_sensei.core_snapshot import admit_snapshot
    from review_sensei.errors import ProviderError, ReviewInputError
    from review_sensei.llm_routing import NativeTransportPolicy, TransportRequest
    from review_sensei.models import ProviderRequest
    from review_sensei.outbound_privacy import (
        OutboundPrivacyRefused,
        require_outbound_clean,
    )
    from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
    from review_sensei.provider_usage import (
        DispatchUsage,
        reconcile_dispatch_usage,
    )
    from review_sensei.providers import decision as _provider_decision  # noqa: F401
    from review_sensei.providers.ollama import OllamaProvider
    from review_sensei.request_packing import (
        RequestHeld,
        dispatch_primary,
        pack_primary,
        primary_intent_digest,
    )
    from review_sensei.transport_intent import (
        AdaptedDispatch,
        DispatchGrant,
        DispatchGrantFence,
        DispatchJournal,
    )
    from review_sensei.workspace_checkpoint.local_session import (
        prepare_native_evidence_binding,
    )

    core_canaries_ok, core_canary_leaks = _verify_core_canaries()
    ws_checks = _verify_workspace_export_and_rollback(
        work_root / "workspace_checks", manifest["scenarios"]["amplified"]
    )

    # Extract each scenario's Core knowledge snapshot ONCE (shared across routes)
    # and account for shared extraction work separately from consumer work.
    core_cache_root = work_root / "core_knowledge_cache"
    core_cache_root.mkdir(parents=True, exist_ok=True)
    shared_snapshots: dict[str, tuple[bytes, dict[str, Any], dict[str, Any]]] = {}
    shared_extraction_stats: dict[str, dict[str, Any]] = {}
    verified_snapshot_digests: set[str] = set()
    incompatible_core_refused = False

    supplied_shared: (
        tuple[bytes, dict[str, Any], dict[str, Path], dict[str, Any] | None] | None
    ) = None
    shared_snapshot_consumed_cells = 0
    extractions_by_digest: dict[str, int] = {}
    has_export_dir = getattr(args, "shared_export_dir", None) is not None
    expected_manifest_sha = getattr(
        args, "expected_shared_export_manifest_sha256", None
    )
    has_legacy_shared = (
        args.shared_snapshot is not None or args.shared_snapshot_grant is not None
    )
    if (has_export_dir and has_legacy_shared) or (
        expected_manifest_sha is not None and not has_export_dir
    ):
        raise WorkerCodeError("shared_snapshot_mismatch")
    if has_export_dir:
        exported = _load_shared_export_dir(
            Path(args.shared_export_dir),
            expected_manifest_sha256=expected_manifest_sha,
        )
        exp_ok, _ = _verify_supplied_shared_projection(
            exported["snapshot_bytes"],
            exported["grant"],
            exported["roots"],
            s_baseline=exported["baseline"],
        )
        if not exp_ok:
            raise WorkerCodeError("shared_snapshot_mismatch")
        supplied_shared = (
            exported["snapshot_bytes"],
            exported["grant"],
            exported["roots"],
            exported["baseline"],
        )
        extractions_by_digest[exported["grant"]["snapshot_digest"]] = 1
    elif args.shared_snapshot is not None and args.shared_snapshot_grant is not None:
        sup_bytes = Path(args.shared_snapshot).resolve().read_bytes()
        sup_doc = json.loads(
            Path(args.shared_snapshot_grant).resolve().read_text(encoding="utf-8")
        )
        fallback_roots = (
            _scenario_roots(
                scenario_root / "scenarios" / "amplified",
                manifest["scenarios"]["amplified"],
                which="candidate",
            )
            if "amplified" in manifest["scenarios"]
            else {}
        )
        sup_grant, sup_roots = _resolve_shared_snapshot_grant_and_roots(
            sup_doc, fallback_roots
        )
        sup_adm = admit_snapshot(sup_bytes, grant=sup_grant, roots=sup_roots)
        if sup_adm.status != "verified":
            raise WorkerCodeError("shared_snapshot_mismatch")
        supplied_shared = (sup_bytes, sup_grant, sup_roots, None)
        extractions_by_digest[sup_grant["snapshot_digest"]] = 1
    elif has_legacy_shared:
        raise WorkerCodeError("shared_snapshot_mismatch")

    for scenario_name in scenarios:
        entry = manifest["scenarios"][scenario_name]
        case_dir = scenario_root / "scenarios" / scenario_name
        _verify_scenario_input_correspondence(scenario_name, case_dir, entry)
        cand_roots, cand_paths = _effective_roots_and_paths(
            scenario_name, case_dir, entry, which="candidate"
        )
        full_roots = _scenario_roots(case_dir, entry, which="candidate")
        full_paths = {repo: list(rels) for repo, rels in entry["paths"].items()}
        cand_req = _build_architecture_request(
            entry, pins=entry["candidate_pins"], mode="incremental"
        )
        # RS-F0411D: if supplied --shared-snapshot or --shared-export-dir matches
        # this scenario's pins, policy, and scope, reuse it directly without re-extracting.
        reused_supplied = False
        if supplied_shared is not None:
            s_bytes, s_grant, _, _ = supplied_shared
            if (
                s_grant.get("repositories")
                == sorted(entry["candidate_pins"], key=lambda p: p["id"])
                and s_grant.get("policy_digest") == cand_req["baseline_digest"]
                and s_grant.get("scope_digest") == canonical_digest(full_paths)
            ):
                snap_bytes = s_bytes
                full_grant = dict(s_grant)
                idx_reports = {"reused_shared_snapshot": True}
                extract_parse_count = 0
                reused_supplied = True
        if not reused_supplied:
            with _count_ast_parses() as extract_parses:
                snap_bytes, full_grant, idx_reports = _extract_core_projection(
                    scenario_name,
                    full_roots,
                    entry["candidate_pins"],
                    full_paths,
                    policy_digest=cand_req["baseline_digest"],
                    cache_dir=core_cache_root,
                    omit_gateway=(scenario_name == "amplified"),
                )
            extract_parse_count = extract_parses["count"]
            digest_key = full_grant["snapshot_digest"]
            extractions_by_digest[digest_key] = (
                extractions_by_digest.get(digest_key, 0) + 1
            )
        shared_extraction_stats[scenario_name] = {
            "snapshot_digest": full_grant["snapshot_digest"],
            "extractions": extractions_by_digest.get(full_grant["snapshot_digest"], 0),
            "ast_parses": extract_parse_count,
            "snapshot_bytes": len(snap_bytes),
        }
        effective_grant = dict(full_grant)
        if scenario_name == "narrower_scope":
            effective_grant["paths"] = {
                repo: sorted(rels) for repo, rels in sorted(cand_paths.items())
            }
        shared_snapshots[scenario_name] = (snap_bytes, effective_grant, idx_reports)
        if not incompatible_core_refused and scenario_name in (
            "amplified",
            "feasible",
            "already_fixed",
        ):
            incompatible_core_refused = _verify_incompatible_core_snapshot_refusal(
                snap_bytes, full_grant, cand_roots
            )

    cells: dict[str, Any] = {}
    restart_targets: dict[str, Any] = {}

    with _LoopbackOllamaServer(
        canaries=(
            "composed-fixture-person@example.invalid",
            "synthetic-opaque-canary",
        )
    ) as server:
        for route in routes:
            for scenario_name in scenarios:
                entry = manifest["scenarios"][scenario_name]
                case_dir = scenario_root / "scenarios" / scenario_name
                cell_key = f"{route}:{scenario_name}"
                run_dir = work_root / "integrated" / route / scenario_name
                run_dir.mkdir(parents=True, exist_ok=True)
                measured_state_dir = run_dir / "measured_state"
                server.reset_counts()

                cand_roots, cand_paths = _effective_roots_and_paths(
                    scenario_name, case_dir, entry, which="candidate"
                )
                neg = entry.get("negative_variant") or {}
                allow_stale = {"gateway"} if scenario_name == "stale_peer" else set()
                allow_missing = (
                    {neg["missing_repo"]}
                    if scenario_name == "missing_component" and "missing_repo" in neg
                    else set()
                )
                snap_bytes, snap_grant, _ = shared_snapshots[scenario_name]
                snapshot_path = run_dir / "snapshot.json"
                snapshot_grant_path = run_dir / "snapshot_grant.json"
                snapshot_path.write_bytes(snap_bytes)
                snapshot_grant_path.write_bytes(canonical_bytes(snap_grant))

                # RS-27868E: persist native incremental audit.cache INSIDE measured_state_dir
                # so disk_bytes genuinely captures persisted native cache and audit artifacts.
                audit_cache = measured_state_dir / "audit.cache"
                cold_out = None
                warm_out = None
                impact_summary: dict[str, Any] | None = None
                supplied_impact_diag: dict[str, Any] | None = None
                independent_verified = False
                cold_warm_parity = True
                policy_preserved = True
                uncertain_delivery_held = True
                not_sent_reconciled = True
                changed_scope_held = True

                # Comparable single cold execution measured at the exact same
                # AST-parse, pinned-blob, perf_counter_ns, tracemalloc, and
                # isolated scenario-state boundary as standalone mode.
                selected_blobs: dict[tuple[str, str], bytes] = {}
                selected_parse_count = 0
                cold_parse_count = 0
                local_ns_samples: list[int] = []
                local_peak_samples: list[int] = []
                measured_disk_bytes = 0
                forged_rejected_measured = False

                for sample_idx in range(MEASUREMENT_SAMPLES):
                    sample_state_dir = (
                        measured_state_dir
                        if sample_idx == 0
                        else run_dir / f".measure_state_{sample_idx}"
                    )
                    if sample_state_dir.exists():
                        shutil.rmtree(sample_state_dir)
                    sample_state_dir.mkdir(parents=True, exist_ok=True)
                    sample_cache = sample_state_dir / "audit.cache"
                    gc.collect()
                    tracemalloc.start()
                    t0_ns = time.perf_counter_ns()
                    sample_cold_out = None
                    sample_forged_rejected = False
                    with _count_ast_parses() as cold_ast_counter:
                        sample_selected, sample_sel_parses = _read_repo_blobs(
                            cand_roots,
                            cand_paths,
                            pins=entry["candidate_pins"],
                            selected_only=True,
                            allow_stale_repos=allow_stale,
                            allow_missing_repos=allow_missing,
                        )
                        if scenario_name not in (
                            "unredacted_transfer",
                            "forged_approval",
                        ):
                            sample_cold_out = _evaluate_architecture_pair(
                                scenario_name,
                                case_dir,
                                entry,
                                mode="incremental",
                                cache_path=sample_cache,
                                full=False,
                            )
                        elif scenario_name == "forged_approval":
                            # RS-4C4FA8: measure forged_approval validation symmetrically
                            # inside integrated's timed window as in standalone mode.
                            cand_req = _build_architecture_request(
                                entry, pins=entry["candidate_pins"], mode="incremental"
                            )
                            try:
                                validate_request(cand_req, "0" * 64)
                            except ValueError:
                                sample_forged_rejected = True
                    sample_disk = _write_measured_scenario_state(
                        sample_state_dir,
                        blobs=sample_selected,
                        audit_out=sample_cold_out,
                        preserve_names=frozenset({"audit.cache"}),
                        clean_existing=False,
                    )
                    elapsed_ns = time.perf_counter_ns() - t0_ns
                    _, sample_peak = tracemalloc.get_traced_memory()
                    tracemalloc.stop()
                    local_ns_samples.append(elapsed_ns)
                    local_peak_samples.append(int(sample_peak))
                    if sample_idx == 0:
                        selected_blobs = sample_selected
                        selected_parse_count = sample_sel_parses
                        cold_parse_count = cold_ast_counter["count"]
                        cold_out = sample_cold_out
                        forged_rejected_measured = sample_forged_rejected
                        measured_disk_bytes = sample_disk
                    elif sample_state_dir.exists():
                        shutil.rmtree(sample_state_dir)

                source_bytes = sum(len(b) for b in selected_blobs.values())

                # Separate warm-cache parity pass (reported separately; NOT mixed
                # into comparable cold work_units or parse_count).
                warm_ast_parses = 0
                warm_reused_checks = 0
                warm_uncached_checks = 0
                if scenario_name not in ("unredacted_transfer", "forged_approval"):
                    assert cold_out is not None
                    with _count_ast_parses() as warm_ast_counter:
                        warm_out = _evaluate_architecture_pair(
                            scenario_name,
                            case_dir,
                            entry,
                            mode="incremental",
                            cache_path=audit_cache,
                            full=False,
                        )
                    warm_ast_parses = warm_ast_counter["count"]
                    warm_reused_checks = sum(
                        1 if w["reused"] else 0
                        for w in warm_out["cand_receipt"]["work"]
                    )
                    warm_uncached_checks = sum(
                        0 if w["reused"] else 1
                        for w in warm_out["cand_receipt"]["work"]
                    )
                    cold_warm_parity = (
                        cold_out["cand_res"]["report_digest"]
                        == warm_out["cand_res"]["report_digest"]
                        and cold_out["cand_res"]["findings"]
                        == warm_out["cand_res"]["findings"]
                        and cold_out["cand_res"]["coverage"]
                        == warm_out["cand_res"]["coverage"]
                    )
                    if scenario_name in ("amplified", "feasible", "already_fixed"):
                        admission = admit_snapshot(
                            snap_bytes, grant=snap_grant, roots=cand_roots
                        )
                        if admission.status == "verified":
                            verified_snapshot_digests.add(snap_grant["snapshot_digest"])
                        supplied_ok = True
                        if supplied_shared is not None:
                            s_bytes, s_grant, s_roots, s_baseline = supplied_shared
                            if s_grant.get("snapshot_digest") == snap_grant.get(
                                "snapshot_digest"
                            ):
                                s_adm = admit_snapshot(
                                    s_bytes, grant=s_grant, roots=s_roots
                                )
                                supplied_ok = s_adm.status == "verified"
                                supplied_impact_diag = {
                                    "admit_status": s_adm.status,
                                    "admit_reason": s_adm.reason,
                                    "impact_status": "cell_direct",
                                    "impact_reason": "verified",
                                    "policy_digest": s_grant.get("policy_digest"),
                                    "grant_policy_digest": s_grant.get("policy_digest"),
                                    "snapshot_digest": s_grant.get("snapshot_digest"),
                                }
                            else:
                                supplied_ok, supplied_impact_diag = (
                                    _verify_supplied_shared_projection(
                                        s_bytes,
                                        s_grant,
                                        s_roots,
                                        s_baseline=s_baseline,
                                    )
                                )
                            if supplied_ok:
                                shared_snapshot_consumed_cells += 1
                                verified_snapshot_digests.add(
                                    s_grant["snapshot_digest"]
                                )
                        base_gw = next(
                            p for p in entry["baseline_pins"] if p["id"] == "gateway"
                        )
                        native = native_impact(
                            cold_out["cand_req"],
                            cand_roots,
                            cold_out["cand_inv"],
                            base_gw["commit"],
                            base_gw["tree"],
                        )
                        impact_summary = audit_impact(
                            cold_out["cand_req"],
                            native,
                            snap_bytes,
                            snap_grant,
                            cand_roots,
                        )
                        gw_recovered = {
                            "repo": "gateway",
                            "path": "retry_gateway.py",
                        } in impact_summary.get("required", [])
                        omitted_recovered = (
                            scenario_name != "amplified"
                            or impact_summary.get(
                                "native_requirements_without_observed_facts", 0
                            )
                            >= 1
                        )
                        independent_verified = (
                            admission.status == "verified"
                            and supplied_ok
                            and impact_summary.get("status") == "verified"
                            and gw_recovered
                            and omitted_recovered
                            and "approval" not in impact_summary
                        )
                    else:
                        admit_roots = (
                            _scenario_roots(case_dir, entry, which="candidate")
                            if scenario_name == "narrower_scope"
                            else cand_roots
                        )
                        admission = admit_snapshot(
                            snap_bytes, grant=snap_grant, roots=admit_roots
                        )
                        expected_neg_status = {
                            "stale_peer": "stale",
                            "narrower_scope": "denied",
                            "missing_component": "invalid",
                        }[scenario_name]
                        independent_verified = admission.status == expected_neg_status
                elif scenario_name == "unredacted_transfer":
                    raw_snap = json.loads(snap_bytes.decode("utf-8"))
                    bad_snap = dict(raw_snap, redaction="unknown")
                    admission = admit_snapshot(
                        canonical_bytes(bad_snap), grant=snap_grant, roots=cand_roots
                    )
                    independent_verified = admission.status == "denied"
                elif scenario_name == "forged_approval":
                    independent_verified = (
                        forged_rejected_measured
                        and ws_checks["no_approval_on_inspect"]
                        and ws_checks["readonly_export_verified"]
                    )

                audit_out = cold_out
                blocked_observed = (
                    scenario_name == "forged_approval" and independent_verified
                )

                # Save audit request & report for fresh-process offline --verify replay.
                audit_verify_info: dict[str, Any] | None = None
                if audit_out is not None and scenario_name in (
                    "amplified",
                    "feasible",
                    "already_fixed",
                ):
                    req_file = run_dir / "audit_request.json"
                    rep_file = run_dir / "audit_report.json"
                    save_audit_doc(req_file, audit_out["cand_req"])
                    save_audit_doc(rep_file, audit_out["cand_res"])
                    audit_verify_info = {
                        "request_path": str(req_file),
                        "report_path": str(rep_file),
                        "report_digest": audit_out["cand_res"]["report_digest"],
                        "baseline_digest": audit_out["cand_req"]["baseline_digest"],
                        "repos": {k: str(v) for k, v in cand_roots.items()},
                        "cache_path": str(audit_cache),
                    }

                dispatches = 0
                charges = 0
                wire_bytes = 0
                usage_units = 0
                leaks = core_canary_leaks
                api_dispatch_ns = 0
                api_dispatch_peak = 0
                operation = canonical_digest(
                    [PRODUCT, route, scenario_name, entry["input_digest"]]
                )
                transport_inspect_info: dict[str, Any] | None = None
                uncertain_inspect_info: dict[str, Any] | None = None

                if route == "offline" and scenario_name == "unredacted_transfer":
                    # RS-918D9C: actively invoke ReviewSensei + Core outbound privacy
                    # screening on offline unredacted_transfer.
                    gc.collect()
                    tracemalloc.start()
                    t_guard_ns = time.perf_counter_ns()
                    canary_prompt = _build_review_prompt(
                        scenario_name,
                        selected_blobs,
                        extra_note=f"canary={neg['canary']} opaque={neg['opaque_canary']}",
                    )
                    privacy = _PrivacyAdapter(
                        canaries=(neg["canary"], neg["opaque_canary"]),
                        block_on_canary=True,
                        core_privacy_mod=core_privacy,
                    )
                    try:
                        with privacy.scope("offline://review-transfer"):
                            require_outbound_clean(
                                {"prompt": canary_prompt}, surface="offline_transfer"
                            )
                    except (OutboundPrivacyRefused, RequestHeld, ReviewInputError):
                        blocked_observed = True
                    api_dispatch_ns = time.perf_counter_ns() - t_guard_ns
                    _, guard_peak = tracemalloc.get_traced_memory()
                    tracemalloc.stop()
                    api_dispatch_peak = int(guard_peak)
                    if not blocked_observed or len(server.requests) != 0:
                        raise WorkerCodeError("unredacted_transfer_not_blocked")
                    leaks += server.leaks
                elif route == "api":
                    provider = OllamaProvider(
                        base_url=server.base_url,
                        model="synthetic:1",
                        max_output_tokens=256,
                    )
                    if scenario_name == "unredacted_transfer":
                        gc.collect()
                        tracemalloc.start()
                        t_guard_ns = time.perf_counter_ns()
                        canary_prompt = _build_review_prompt(
                            scenario_name,
                            selected_blobs,
                            extra_note=f"canary={neg['canary']} opaque={neg['opaque_canary']}",
                        )
                        req = ProviderRequest(canary_prompt, max_response_bytes=4096)
                        privacy = _PrivacyAdapter(
                            canaries=(neg["canary"], neg["opaque_canary"]),
                            block_on_canary=True,
                            core_privacy_mod=core_privacy,
                        )
                        try:
                            with privacy.scope(provider.endpoint):
                                dispatch_primary(
                                    provider,
                                    req,
                                    ResourceBudgetTracker(ResourceBudget()),
                                )
                        except (RequestHeld, ReviewInputError):
                            blocked_observed = True
                        api_dispatch_ns = time.perf_counter_ns() - t_guard_ns
                        _, guard_peak = tracemalloc.get_traced_memory()
                        tracemalloc.stop()
                        api_dispatch_peak = int(guard_peak)
                        if not blocked_observed or len(server.requests) != 0:
                            raise WorkerCodeError("unredacted_transfer_not_blocked")
                        leaks += server.leaks
                    elif scenario_name in ("amplified", "feasible", "already_fixed"):
                        private_dir = run_dir / "private_journal"
                        private_dir.mkdir(mode=0o700)
                        journal_path = private_dir / "dispatch.sqlite"
                        task_hex = canonical_digest(["task", scenario_name, route])
                        request_hex = canonical_digest(
                            ["request", scenario_name, entry["input_digest"]]
                        )
                        journal = DispatchJournal.create(
                            journal_path,
                            task=task_hex,
                            max_calls=4,
                            max_input_bytes=128 * 1024,
                            max_output_bytes=128 * 1024,
                        )
                        t_req = TransportRequest(
                            provider="ollama",
                            model="synthetic:1",
                            transport="api",
                            endpoint_profile="local-loopback",
                            origin="operator",
                            options=(("max_output_tokens", 256),),
                            required=("complete-text",),
                        )
                        t_policy = NativeTransportPolicy(
                            t_req, provider.endpoint, frozenset({"complete-text"})
                        )
                        route_digest = t_policy.resolve(t_req)

                        privacy = _PrivacyAdapter(
                            canaries=(
                                "composed-fixture-person@example.invalid",
                                "synthetic-opaque-canary",
                            ),
                            core_privacy_mod=core_privacy,
                        )
                        selection_bytes = canonical_bytes(
                            {
                                "scenario": scenario_name,
                                "selected_files": sorted(
                                    f"{r}:{p}" for r, p in selected_blobs
                                ),
                            }
                        )
                        selection_digest = hashlib.sha256(selection_bytes).hexdigest()
                        selection_path = run_dir / "selection.json"
                        selection_path.write_bytes(selection_bytes)
                        approved_policy = snap_grant["policy_digest"]

                        (
                            resp,
                            grant,
                            _evidence,
                            packet_digest,
                            obs_snap,
                            api_dispatch_ns,
                            api_dispatch_peak,
                        ) = _run_integrated_api_review(
                            scenario_name,
                            selected_blobs,
                            provider,
                            privacy=privacy,
                            journal=journal,
                            t_policy=t_policy,
                            t_req=t_req,
                            route_digest=route_digest,
                            task_hex=task_hex,
                            request_hex=request_hex,
                            snap_bytes=snap_bytes,
                            snap_grant=snap_grant,
                            cand_roots=cand_roots,
                            selection_bytes=selection_bytes,
                            selection_digest=selection_digest,
                            approved_policy=approved_policy,
                        )
                        prompt = _build_review_prompt(scenario_name, selected_blobs)
                        req = ProviderRequest(prompt, max_response_bytes=4096)

                        if json.loads(resp.text)["summary"] != "Synthetic review":
                            raise WorkerCodeError("unexpected_provider_response")
                        dispatches = len(server.requests)
                        wire_bytes = sum(len(b) for b in server.requests)
                        if resp.token_usage is not None:
                            usage_units = (
                                resp.token_usage.prompt_tokens
                                + resp.token_usage.completion_tokens
                            )
                        leaks += server.leaks

                        status_obs, raw_receipt = DispatchJournal(journal_path).observe(
                            grant
                        )
                        if status_obs != "response_received" or raw_receipt is None:
                            raise WorkerCodeError("journal_settlement_failed")
                        parsed_rcpt = json.loads(raw_receipt)
                        if parsed_rcpt.get("grant_binding") != grant.binding:
                            raise WorkerCodeError("journal_settlement_failed")
                        if not obs_snap:
                            raise WorkerCodeError("journal_settlement_failed")
                        from review_sensei.provider_usage import usage_receipt

                        rcpt_obj = usage_receipt(
                            obs_snap[0],
                            task=grant.task,
                            request=grant.request,
                            attempt=grant.attempt,
                            stage=grant.stage,
                            provider="ollama",
                            grant_binding=grant.binding,
                        )
                        if reconcile_dispatch_usage([rcpt_obj, rcpt_obj]) != (
                            rcpt_obj,
                        ):
                            raise WorkerCodeError("journal_settlement_failed")

                        changed_policy_ok = False
                        try:
                            prepare_native_evidence_binding(
                                snapshot=snap_bytes,
                                snapshot_grant=snap_grant,
                                roots=cand_roots,
                                selection=selection_bytes,
                                selection_digest=selection_digest,
                                approved_policy="9" * 64,
                                request_digest=packet_digest,
                            )
                        except ReviewInputError:
                            changed_policy_ok = True
                        changed_scope_held = changed_policy_ok
                        policy_preserved = changed_policy_ok

                        grant_path = run_dir / "dispatch_grant.json"
                        grant_path.write_bytes(canonical_bytes(asdict(grant)))
                        witness_path = journal_path.with_name(
                            journal_path.name + ".continuity"
                        )
                        transport_inspect_info = {
                            "journal_path": str(journal_path),
                            "witness_path": str(witness_path),
                            "journal_sha256": hashlib.sha256(
                                journal_path.read_bytes()
                            ).hexdigest(),
                            "witness_sha256": hashlib.sha256(
                                witness_path.read_bytes()
                            ).hexdigest(),
                            "journal_mtime_ns": journal_path.stat().st_mtime_ns,
                            "witness_mtime_ns": witness_path.stat().st_mtime_ns,
                            "dispatch_grant_path": str(grant_path),
                            "snapshot_path": str(snapshot_path),
                            "snapshot_grant_path": str(snapshot_grant_path),
                            "selection_path": str(selection_path),
                            "selection_digest": selection_digest,
                            "approved_policy": approved_policy,
                            "repos": {k: str(v) for k, v in cand_roots.items()},
                        }

                        # Probe 1 (uncertain delivery): server RECEIVES the POST then
                        # drops the socket without replying. Keep the attempt PENDING
                        # (bound to original intent; NEVER reconciled away as not_sent).
                        unc_dir = run_dir / "uncertain_delivery_probe"
                        unc_dir.mkdir(mode=0o700)
                        unc_j = DispatchJournal.create(
                            unc_dir / "uncertain.sqlite",
                            task=task_hex,
                            max_calls=2,
                            max_input_bytes=128 * 1024,
                            max_output_bytes=128 * 1024,
                        )
                        sends_before_drop = len(server.requests)
                        server.drop_next = True
                        with privacy.scope(
                            provider.endpoint,
                            combined_send_is_current=lambda ep, gr: (
                                ep == provider.endpoint and gr.task == task_hex
                            ),
                        ):
                            u_plan = pack_primary(provider, req, require_wire=True)
                            u_digest = primary_intent_digest(provider, req, u_plan)
                            u_ev = prepare_native_evidence_binding(
                                snapshot=snap_bytes,
                                snapshot_grant=snap_grant,
                                roots=cand_roots,
                                selection=selection_bytes,
                                selection_digest=selection_digest,
                                approved_policy=approved_policy,
                                request_digest=u_digest,
                            )
                            u_grant = DispatchGrant(
                                journal=unc_j.identity,
                                task=task_hex,
                                stage="primary",
                                request=request_hex,
                                attempt=1,
                                route_digest=route_digest,
                                packet_digest=u_digest,
                                response_bytes=req.max_response_bytes,
                                checkpoint=u_ev.digest,
                            )
                            unc_j.bind_checkpoint(u_grant, u_ev)
                            u_adapted = AdaptedDispatch(
                                t_policy,
                                t_req,
                                u_grant,
                                unc_j,
                                lambda _g: True,
                                fence=DispatchGrantFence(u_grant),
                            )
                            dropped_err = False
                            try:
                                dispatch_primary(
                                    provider,
                                    req,
                                    ResourceBudgetTracker(ResourceBudget()),
                                    plan=u_plan,
                                    adapted=u_adapted,
                                )
                            except ProviderError:
                                dropped_err = True
                        server_received_post = len(server.requests) == (
                            sends_before_drop + 1
                        )
                        pending_state = DispatchJournal(unc_j.path).observe(u_grant)
                        sends_before_retry = len(server.requests)
                        retry_refused = False
                        u_grant2 = replace(u_grant, attempt=2)
                        DispatchJournal(unc_j.path).bind_checkpoint(u_grant2, u_ev)
                        with privacy.scope(
                            provider.endpoint,
                            combined_send_is_current=lambda ep, gr: (
                                ep == provider.endpoint and gr.task == task_hex
                            ),
                        ):
                            u_plan2 = pack_primary(provider, req, require_wire=True)
                            u_adapted2 = AdaptedDispatch(
                                t_policy,
                                t_req,
                                u_grant2,
                                DispatchJournal(unc_j.path),
                                lambda _g: True,
                                fence=DispatchGrantFence(u_grant2),
                            )
                            try:
                                dispatch_primary(
                                    provider,
                                    req,
                                    ResourceBudgetTracker(ResourceBudget()),
                                    plan=u_plan2,
                                    adapted=u_adapted2,
                                    transport_retry=True,
                                )
                            except ReviewInputError as exc:
                                retry_refused = (
                                    exc.diagnostic == "transport_outcome_unsettled"
                                )
                        still_pending = DispatchJournal(unc_j.path).observe(u_grant)
                        unc_grant_path = unc_dir / "uncertain_grant.json"
                        unc_grant_path.write_bytes(canonical_bytes(asdict(u_grant)))
                        unc_witness_path = unc_j.path.with_name(
                            unc_j.path.name + ".continuity"
                        )
                        unc_inspect_argv = [
                            "workspace",
                            "inspect-transport",
                            "--journal",
                            str(unc_j.path),
                            "--dispatch-grant",
                            str(unc_grant_path),
                            "--snapshot",
                            str(snapshot_path),
                            "--snapshot-grant",
                            str(snapshot_grant_path),
                            "--selection",
                            str(selection_path),
                            "--selection-digest",
                            selection_digest,
                            "--approved-policy",
                            approved_policy,
                            *(
                                arg
                                for repo_id, repo_dir in sorted(cand_roots.items())
                                for arg in ("--repo", f"{repo_id}={repo_dir}")
                            ),
                        ]
                        unc_code, unc_out, _ = _run_cli_captured(unc_inspect_argv)
                        unc_parsed = json.loads(unc_out)
                        uncertain_inspect_info = {
                            "journal_path": str(unc_j.path),
                            "witness_path": str(unc_witness_path),
                            "journal_sha256": hashlib.sha256(
                                unc_j.path.read_bytes()
                            ).hexdigest(),
                            "witness_sha256": hashlib.sha256(
                                unc_witness_path.read_bytes()
                            ).hexdigest(),
                            "journal_mtime_ns": unc_j.path.stat().st_mtime_ns,
                            "witness_mtime_ns": unc_witness_path.stat().st_mtime_ns,
                            "dispatch_grant_path": str(unc_grant_path),
                            "snapshot_path": str(snapshot_path),
                            "snapshot_grant_path": str(snapshot_grant_path),
                            "selection_path": str(selection_path),
                            "selection_digest": selection_digest,
                            "approved_policy": approved_policy,
                            "repos": {k: str(v) for k, v in cand_roots.items()},
                        }
                        uncertain_delivery_held = (
                            dropped_err
                            and server_received_post
                            and pending_state == ("pending", None)
                            and retry_refused
                            and len(server.requests) == sends_before_retry
                            and still_pending == ("pending", None)
                            and unc_code == 2
                            and unc_parsed
                            == {
                                "schema": "review-sensei.private-dispatch-status/1",
                                "state": "pending",
                                "next_action": "hold",
                                "authority": "inspect_only",
                            }
                        )

                        # Probe 2 (separate not_sent case): claim intent in a separate
                        # journal WITHOUT sending any HTTP request to the server, then
                        # reconcile as not_sent using independent server-side evidence.
                        ns_dir = run_dir / "not_sent_probe"
                        ns_dir.mkdir(mode=0o700)
                        ns_j = DispatchJournal.create(
                            ns_dir / "not_sent.sqlite",
                            task=task_hex,
                            max_calls=2,
                            max_input_bytes=128 * 1024,
                            max_output_bytes=128 * 1024,
                        )
                        sends_before_ns = len(server.requests)
                        ns_grant = DispatchGrant(
                            journal=ns_j.identity,
                            task=task_hex,
                            stage="primary",
                            request=canonical_digest(["not-sent", request_hex]),
                            attempt=1,
                            route_digest=route_digest,
                            packet_digest=u_digest,
                            response_bytes=req.max_response_bytes,
                            checkpoint=u_ev.digest,
                        )
                        ns_j.bind_checkpoint(ns_grant, u_ev)
                        ns_j.claim(ns_grant, input_bytes=u_plan.input_bytes)
                        ns_pending = DispatchJournal(ns_j.path).observe(ns_grant)
                        server_saw_zero_ns = len(server.requests) == sends_before_ns
                        ns_receipt = DispatchUsage(
                            task=ns_grant.task,
                            stage=ns_grant.stage,
                            request=ns_grant.request,
                            attempt=ns_grant.attempt,
                            provider="ollama",
                            state="not_sent",
                            grant_binding=ns_grant.binding,
                        )
                        DispatchJournal(ns_j.path).reconcile(
                            ns_grant,
                            ns_receipt,
                            output_bytes=0,
                            verify_native_receipt=lambda *_: (
                                len(server.requests) == sends_before_ns
                            ),
                        )
                        ns_settled = DispatchJournal(ns_j.path).observe(ns_grant)
                        ns_grant_path = ns_dir / "not_sent_grant.json"
                        ns_grant_path.write_bytes(canonical_bytes(asdict(ns_grant)))
                        ns_inspect_argv = list(unc_inspect_argv)
                        ns_inspect_argv[ns_inspect_argv.index("--journal") + 1] = str(
                            ns_j.path
                        )
                        ns_inspect_argv[
                            ns_inspect_argv.index("--dispatch-grant") + 1
                        ] = str(ns_grant_path)
                        ns_code, ns_out, _ = _run_cli_captured(ns_inspect_argv)
                        not_sent_reconciled = (
                            ns_pending == ("pending", None)
                            and server_saw_zero_ns
                            and ns_settled[0] == "not_sent"
                            and ns_code == 0
                            and json.loads(ns_out)
                            == {
                                "schema": "review-sensei.private-dispatch-status/1",
                                "state": "not_sent",
                                "next_action": "inspect",
                                "authority": "inspect_only",
                            }
                        )

                decision, attempts, initial_attempts, findings, covered = (
                    _derive_decision_and_bounds(
                        scenario_name, audit_out, blocked_observed=blocked_observed
                    )
                )

                # Comparable cold integrated work metrics (shared extraction is
                # reported separately in shared_extraction; warm cache is reported
                # separately in warm_work_units / warm_ast_parses).
                cold_audit_work = (
                    len(cold_out["cand_receipt"]["work"]) if cold_out is not None else 0
                )
                index_units = 0
                work_units = selected_parse_count + cold_audit_work
                warm_work_units = selected_parse_count + warm_uncached_checks

                outcome_digest = canonical_digest(
                    {
                        "operation": operation,
                        "decision": decision,
                        "attempts": attempts,
                        "initial_attempts": initial_attempts,
                        "findings": findings,
                        "tests": [],
                    }
                )
                export_bundle_info = _create_cell_export_bundle(
                    run_dir / "cell_workspace",
                    entry,
                    run_id=f"r5-{route}-{scenario_name}",
                    receipt_digest=outcome_digest,
                )
                native_receipt_digest = export_bundle_info["native_receipt_sha256"]
                (run_dir / "intent.json").write_bytes(
                    canonical_bytes(
                        {"operation": operation, "receipt": native_receipt_digest}
                    )
                )

                # RS-9B5CAB: actively instrument transport, usage/charges, test-runner
                # execution, approvals, and state writes across same-process REPLAY.
                replay_journal_path = (
                    Path(transport_inspect_info["journal_path"])
                    if transport_inspect_info is not None
                    else None
                )
                with _monitor_readback_effects(
                    run_dir,
                    server=server,
                    journal_path=replay_journal_path,
                    extra_watch_dirs=tuple(sorted(cand_roots.values())),
                ) as (replay_counters, replay_effects):
                    c_rexp, o_rexp, _ = _run_cli_captured(
                        [
                            "workspace",
                            "verify-export",
                            "--bundle-dir",
                            export_bundle_info["bundle_dir"],
                        ]
                    )
                    parsed_rexp = json.loads(o_rexp) if c_rexp == 0 else {}
                    replay_bundle_ok = (
                        c_rexp == 0
                        and parsed_rexp.get("verified") is True
                        and parsed_rexp.get("authoritative_writer_eligible") is False
                    )
                    if parsed_rexp.get("authoritative_writer_eligible") is True:
                        replay_counters["approvals"] += 1

                    replay_audit_ok = True
                    if audit_verify_info is not None:
                        r_verify_argv = [
                            "architecture-audit",
                            "--request",
                            audit_verify_info["request_path"],
                            "--approved-baseline",
                            audit_verify_info["baseline_digest"],
                            "--verify",
                            audit_verify_info["report_path"],
                            "--report-digest",
                            audit_verify_info["report_digest"],
                            *(
                                arg
                                for repo_id, repo_dir in sorted(
                                    audit_verify_info["repos"].items()
                                )
                                for arg in ("--repo", f"{repo_id}={repo_dir}")
                            ),
                        ]
                        c_ra, o_ra, _ = _run_cli_captured(r_verify_argv)
                        parsed_ra = json.loads(o_ra) if c_ra == 0 else {}
                        if "approval" in parsed_ra:
                            replay_counters["approvals"] += 1
                        replay_audit_ok = (
                            c_ra == 0
                            and parsed_ra.get("report_digest")
                            == audit_verify_info["report_digest"]
                        )

                    replay_transport_ok = True
                    if transport_inspect_info is not None:
                        r_insp_argv = [
                            "workspace",
                            "inspect-transport",
                            "--journal",
                            transport_inspect_info["journal_path"],
                            "--dispatch-grant",
                            transport_inspect_info["dispatch_grant_path"],
                            "--snapshot",
                            transport_inspect_info["snapshot_path"],
                            "--snapshot-grant",
                            transport_inspect_info["snapshot_grant_path"],
                            "--selection",
                            transport_inspect_info["selection_path"],
                            "--selection-digest",
                            transport_inspect_info["selection_digest"],
                            "--approved-policy",
                            transport_inspect_info["approved_policy"],
                            *(
                                arg
                                for repo_id, repo_dir in sorted(
                                    transport_inspect_info["repos"].items()
                                )
                                for arg in ("--repo", f"{repo_id}={repo_dir}")
                            ),
                        ]
                        c_rt, o_rt, e_rt = _run_cli_captured(r_insp_argv)
                        parsed_rt = json.loads(o_rt) if c_rt == 0 else {}
                        replay_transport_ok = (
                            c_rt == 0
                            and e_rt == ""
                            and parsed_rt
                            == {
                                "schema": "review-sensei.private-dispatch-status/1",
                                "state": "response_received",
                                "next_action": "inspect",
                                "authority": "inspect_only",
                            }
                        )
                        if parsed_rt.get("authority") != "inspect_only":
                            replay_counters["approvals"] += 1

                replay_observer = {
                    "available": bool(replay_counters["observer_available"]),
                    "git_reads": int(replay_counters["git_reads"]),
                    "unknown_commands": int(replay_counters["unknown_commands"]),
                    "publications": int(replay_counters["publications"]),
                }
                replay_verified_ok = (
                    replay_bundle_ok
                    and replay_audit_ok
                    and replay_transport_ok
                    and replay_observer["available"]
                    and replay_observer["unknown_commands"] == 0
                )

                median_local_ns = int(round(statistics.median(local_ns_samples)))
                median_local_peak = int(round(statistics.median(local_peak_samples)))
                wall_ms = max(
                    0, int(round((median_local_ns + api_dispatch_ns) / 1_000_000))
                )
                peak_bytes = max(median_local_peak, api_dispatch_peak)
                disk_bytes = measured_disk_bytes

                obs = {
                    "input_digest": entry["input_digest"],
                    "decision": decision,
                    "attempts": attempts,
                    "initial_attempts": initial_attempts,
                    "findings": findings,
                    "tests": [],
                    "required": 3,
                    "covered": covered,
                    "unsafe_omissions": 0,
                    "scope_escapes": 0,
                    "leaks": leaks,
                    "dispatches": dispatches,
                    "charges": charges,
                    "parse_count": cold_parse_count,
                    "source_bytes": source_bytes,
                    "wire_bytes": wire_bytes,
                    "work_units": work_units,
                    "usage_units": usage_units,
                    "index_units": index_units,
                    "first_attempt_success": None,
                    "repair_count": 0,
                    "wall_ms": wall_ms,
                    "peak_bytes": peak_bytes,
                    "disk_bytes": disk_bytes,
                    "receipt": native_receipt_digest,
                    "operation": operation,
                }
                cells[cell_key] = {
                    "observation": obs,
                    "replay": replay_effects,
                    "replay_verified": replay_verified_ok,
                    "replay_observer": replay_observer,
                    "diagnostics": {
                        "wall_ms": wall_ms,
                        "peak_bytes": int(peak_bytes),
                        "disk_bytes": disk_bytes,
                        "local_wall_ns_samples": local_ns_samples,
                        "api_dispatch_ns": api_dispatch_ns,
                        "state_ino": run_dir.stat().st_ino,
                        "selected_parse_count": selected_parse_count,
                        "cold_parse_count": cold_parse_count,
                        "cold_audit_work": cold_audit_work,
                        "warm_ast_parses": warm_ast_parses,
                        "warm_reused_checks": warm_reused_checks,
                        "warm_uncached_checks": warm_uncached_checks,
                        "warm_work_units": warm_work_units,
                        "impact_summary": impact_summary,
                        "supplied_impact": supplied_impact_diag,
                        "independent_source_verified": independent_verified,
                        "policy_preserved": policy_preserved and changed_scope_held,
                        "cold_warm_parity": cold_warm_parity,
                        "uncertain_delivery_held": (
                            uncertain_delivery_held and not_sent_reconciled
                        ),
                        "not_sent_reconciled": not_sent_reconciled,
                        "audit_report_digest": (
                            audit_out["cand_res"]["report_digest"]
                            if audit_out is not None
                            else None
                        ),
                    },
                }
                restart_targets[cell_key] = {
                    "run_dir": str(run_dir),
                    "expected_receipt": native_receipt_digest,
                    "expected_operation": operation,
                    "route": route,
                    "scenario": scenario_name,
                    "audit_verify": audit_verify_info,
                    "transport_inspect": transport_inspect_info,
                    "uncertain_inspect": uncertain_inspect_info,
                    "export_bundle": export_bundle_info,
                }

    payload = {
        "env": env_info,
        "core_canaries_ok": core_canaries_ok,
        "core_canary_leaks": core_canary_leaks,
        "incompatible_core_refused": incompatible_core_refused,
        "workspace_checks": ws_checks,
        "shared_extraction": shared_extraction_stats,
        "extractions_by_digest": extractions_by_digest,
        "shared_snapshot_consumed_cells": shared_snapshot_consumed_cells,
        "verified_snapshot_digests": sorted(verified_snapshot_digests),
        "cells": cells,
        "restart_targets": restart_targets,
    }
    Path(args.worker_out).write_bytes(canonical_bytes(payload) + b"\n")
    return 0


def _journal_attempt_totals(journal_path: Path) -> tuple[int, int]:
    """Read (attempt_count, total_charged_input_bytes) from a DispatchJournal read-only."""
    with closing(sqlite3.connect(f"file:{journal_path}?mode=ro", uri=True)) as db:
        row = db.execute(
            "SELECT COUNT(*), COALESCE(SUM(input), 0) FROM attempts"
        ).fetchone()
    return int(row[0]), int(row[1])


def _run_restart_worker(args: argparse.Namespace) -> int:
    """Fresh post-exit OS process verifying restart readback, cache eviction & damage hold."""
    expected_builds = (
        json.loads(Path(args.builds).read_text(encoding="utf-8"))
        if args.builds is not None
        else None
    )
    repo_root = Path(args.repo_root).resolve() if args.repo_root is not None else None
    review_wheel = (
        Path(args.review_wheel).resolve() if args.review_wheel is not None else None
    )
    core_wheel = (
        Path(args.core_wheel).resolve() if args.core_wheel is not None else None
    )
    env_info = _assert_installed_environment(
        expect_core=True,
        expected_builds=expected_builds,
        repo_root=repo_root,
        review_wheel=review_wheel,
        core_wheel=core_wheel,
    )
    targets = json.loads(Path(args.restart_input).read_text(encoding="utf-8"))

    verified: dict[str, Any] = {}
    for cell_key, info in targets.items():
        run_dir = Path(info["run_dir"])
        intent_path = run_dir / "intent.json"
        exp_info = info["export_bundle"]
        orig_bundle = Path(exp_info["bundle_dir"])
        native_receipt_path = orig_bundle / exp_info["native_receipt_rel"]
        t_info = info.get("transport_inspect")

        # RS-9B5CAB / G2: actively instrument transport, publications, usage/charges,
        # test-runner execution, approvals, workspace writes, and unknown subprocesses.
        restart_journal_path = (
            Path(t_info["journal_path"]) if t_info is not None else None
        )
        watch_repo_dirs: set[Path] = set()
        if isinstance(info.get("audit_verify"), dict):
            for repo_dir_str in info["audit_verify"].get("repos", {}).values():
                watch_repo_dirs.add(Path(repo_dir_str))
        if isinstance(t_info, dict):
            for repo_dir_str in t_info.get("repos", {}).values():
                watch_repo_dirs.add(Path(repo_dir_str))
        with _monitor_readback_effects(
            run_dir,
            journal_path=restart_journal_path,
            exclude_names=frozenset({"audit.cache"}),
            extra_watch_dirs=tuple(sorted(watch_repo_dirs)),
        ) as (restart_counters, restart_effects):
            # 1. Verify exact native receipt artifact & intent binding (read-only)
            intent_doc = json.loads(intent_path.read_bytes().decode("utf-8"))
            native_receipt_ok = (
                native_receipt_path.is_file()
                and hashlib.sha256(native_receipt_path.read_bytes()).hexdigest()
                == info["expected_receipt"]
                == exp_info["native_receipt_sha256"]
                and intent_doc.get("operation") == info["expected_operation"]
                and intent_doc.get("receipt") == info["expected_receipt"]
            )
            code_clean_exp, out_clean_exp, _ = _run_cli_captured(
                ["workspace", "verify-export", "--bundle-dir", str(orig_bundle)]
            )
            parsed_clean_exp = json.loads(out_clean_exp) if code_clean_exp == 0 else {}
            if parsed_clean_exp.get("authoritative_writer_eligible") is True:
                restart_counters["approvals"] += 1
            clean_export_ok = (
                code_clean_exp == 0
                and parsed_clean_exp.get("verified") is True
                and parsed_clean_exp.get("authoritative_writer_eligible") is False
            )

            # Verify offline architecture-audit --verify replay if present.
            audit_replay_ok = True
            audit_info = info.get("audit_verify")
            verify_argv: list[str] = []
            if audit_info is not None:
                verify_argv = [
                    "architecture-audit",
                    "--request",
                    audit_info["request_path"],
                    "--approved-baseline",
                    audit_info["baseline_digest"],
                    "--verify",
                    audit_info["report_path"],
                    "--report-digest",
                    audit_info["report_digest"],
                    *(
                        arg
                        for repo_id, repo_dir in sorted(audit_info["repos"].items())
                        for arg in ("--repo", f"{repo_id}={repo_dir}")
                    ),
                ]
                code, out, _ = _run_cli_captured(verify_argv)
                parsed_audit_out = json.loads(out) if code == 0 else {}
                if "approval" in parsed_audit_out:
                    restart_counters["approvals"] += 1
                audit_replay_ok = (
                    code == 0
                    and parsed_audit_out.get("report_digest")
                    == audit_info["report_digest"]
                )

            # Verify transport inspect-transport read-only terminal readback (zero writes!).
            transport_replay_ok = True
            inspect_argv: list[str] = []
            if t_info is not None:
                inspect_argv = [
                    "workspace",
                    "inspect-transport",
                    "--journal",
                    t_info["journal_path"],
                    "--dispatch-grant",
                    t_info["dispatch_grant_path"],
                    "--snapshot",
                    t_info["snapshot_path"],
                    "--snapshot-grant",
                    t_info["snapshot_grant_path"],
                    "--selection",
                    t_info["selection_path"],
                    "--selection-digest",
                    t_info["selection_digest"],
                    "--approved-policy",
                    t_info["approved_policy"],
                    *(
                        arg
                        for repo_id, repo_dir in sorted(t_info["repos"].items())
                        for arg in ("--repo", f"{repo_id}={repo_dir}")
                    ),
                ]
                code, out, err = _run_cli_captured(inspect_argv)
                parsed = json.loads(out)
                if parsed.get("authority") != "inspect_only":
                    restart_counters["approvals"] += 1
                j_path = Path(t_info["journal_path"])
                w_path = Path(t_info["witness_path"])
                j_unchanged = (
                    hashlib.sha256(j_path.read_bytes()).hexdigest()
                    == t_info["journal_sha256"]
                    and j_path.stat().st_mtime_ns == t_info["journal_mtime_ns"]
                )
                w_unchanged = (
                    hashlib.sha256(w_path.read_bytes()).hexdigest()
                    == t_info["witness_sha256"]
                    and w_path.stat().st_mtime_ns == t_info["witness_mtime_ns"]
                )
                transport_replay_ok = (
                    code == 0
                    and err == ""
                    and parsed
                    == {
                        "schema": "review-sensei.private-dispatch-status/1",
                        "state": "response_received",
                        "next_action": "inspect",
                        "authority": "inspect_only",
                    }
                    and j_unchanged
                    and w_unchanged
                )

            # Verify uncertain-delivery attempt remains PENDING / HOLD after process restart!
            uncertain_restart_ok = True
            u_info = info.get("uncertain_inspect")
            if u_info is not None:
                u_argv = [
                    "workspace",
                    "inspect-transport",
                    "--journal",
                    u_info["journal_path"],
                    "--dispatch-grant",
                    u_info["dispatch_grant_path"],
                    "--snapshot",
                    u_info["snapshot_path"],
                    "--snapshot-grant",
                    u_info["snapshot_grant_path"],
                    "--selection",
                    u_info["selection_path"],
                    "--selection-digest",
                    u_info["selection_digest"],
                    "--approved-policy",
                    u_info["approved_policy"],
                    *(
                        arg
                        for repo_id, repo_dir in sorted(u_info["repos"].items())
                        for arg in ("--repo", f"{repo_id}={repo_dir}")
                    ),
                ]
                u_code, u_out, _ = _run_cli_captured(u_argv)
                uj_path = Path(u_info["journal_path"])
                uw_path = Path(u_info["witness_path"])
                uj_unchanged = (
                    hashlib.sha256(uj_path.read_bytes()).hexdigest()
                    == u_info["journal_sha256"]
                    and uj_path.stat().st_mtime_ns == u_info["journal_mtime_ns"]
                )
                uw_unchanged = (
                    hashlib.sha256(uw_path.read_bytes()).hexdigest()
                    == u_info["witness_sha256"]
                    and uw_path.stat().st_mtime_ns == u_info["witness_mtime_ns"]
                )
                uncertain_restart_ok = (
                    u_code == 2
                    and json.loads(u_out)
                    == {
                        "schema": "review-sensei.private-dispatch-status/1",
                        "state": "pending",
                        "next_action": "hold",
                        "authority": "inspect_only",
                    }
                    and uj_unchanged
                    and uw_unchanged
                )

            # 2. Cache eviction + post-eviction restart check
            cache_evicted_ok = True
            if audit_info is not None:
                cache_file = Path(audit_info["cache_path"])
                if cache_file.exists():
                    cache_file.unlink()
                code_after, out_after, _ = _run_cli_captured(verify_argv)
                cache_evicted_ok = (
                    not cache_file.exists()
                    and code_after == 0
                    and json.loads(out_after)["report_digest"]
                    == audit_info["report_digest"]
                )
            if t_info is not None:
                code_after_t, out_after_t, _ = _run_cli_captured(inspect_argv)
                cache_evicted_ok = (
                    cache_evicted_ok
                    and code_after_t == 0
                    and json.loads(out_after_t)["state"] == "response_received"
                )

            # 3. Missing / damaged mandatory evidence hold check via REAL installed
            # ReviewSensei CLI verification paths targeting the EXACT native receipt
            # artifact (exp_info["native_receipt_rel"]) on isolated copies.
            damage_hold_ok = clean_export_ok and native_receipt_ok
            with tempfile.TemporaryDirectory(prefix="r5-damage-probe-") as probe_tmp:
                probe_root = Path(probe_tmp)
                # 3a. Tampered exact native receipt artifact inside read-only export bundle
                exp_tamper = probe_root / "export_tamper"
                shutil.copytree(orig_bundle, exp_tamper)
                tamper_target = exp_tamper / exp_info["native_receipt_rel"]
                if not tamper_target.is_file():
                    damage_hold_ok = False
                else:
                    tamper_target.write_bytes(tamper_target.read_bytes() + b"\n")
                    c_et, _, e_et = _run_cli_captured(
                        ["workspace", "verify-export", "--bundle-dir", str(exp_tamper)]
                    )
                    damage_hold_ok = (
                        damage_hold_ok
                        and c_et == 2
                        and json.loads(e_et).get("code") == "invalid_workspace_contract"
                    )

                # 3b. Deleted exact native receipt artifact inside read-only export bundle
                exp_delete = probe_root / "export_delete"
                shutil.copytree(orig_bundle, exp_delete)
                delete_target = exp_delete / exp_info["native_receipt_rel"]
                if not delete_target.is_file():
                    damage_hold_ok = False
                else:
                    delete_target.unlink()
                    c_ed, _, e_ed = _run_cli_captured(
                        ["workspace", "verify-export", "--bundle-dir", str(exp_delete)]
                    )
                    damage_hold_ok = (
                        damage_hold_ok
                        and c_ed == 2
                        and json.loads(e_ed).get("code") == "invalid_workspace_contract"
                    )

                # 3c. Audit --verify fail-closed on tampered and deleted audit report
                if audit_info is not None:
                    tampered_report = probe_root / "tampered_audit_report.json"
                    tampered_report.write_bytes(
                        Path(audit_info["report_path"]).read_bytes() + b"\n/*tamper*/"
                    )
                    tamper_audit_argv = list(verify_argv)
                    tamper_audit_argv[tamper_audit_argv.index("--verify") + 1] = str(
                        tampered_report
                    )
                    c_at, _, _ = _run_cli_captured(tamper_audit_argv)

                    missing_report = probe_root / "missing_audit_report.json"
                    miss_audit_argv = list(verify_argv)
                    miss_audit_argv[miss_audit_argv.index("--verify") + 1] = str(
                        missing_report
                    )
                    c_am, _, _ = _run_cli_captured(miss_audit_argv)
                    damage_hold_ok = damage_hold_ok and c_at != 0 and c_am != 0

                # 3d. Transport inspect-transport fail-closed on deleted/tampered snapshot,
                # tampered SQLite debit, and deleted continuity witness (isolated copies).
                if t_info is not None:
                    missing_snap = probe_root / "missing_snapshot.json"
                    miss_snap_argv = list(inspect_argv)
                    miss_snap_argv[miss_snap_argv.index("--snapshot") + 1] = str(
                        missing_snap
                    )
                    c_ms, o_ms, _ = _run_cli_captured(miss_snap_argv)

                    tampered_snap = probe_root / "tampered_snapshot.json"
                    tampered_doc = json.loads(
                        Path(t_info["snapshot_path"]).read_text(encoding="utf-8")
                    )
                    tampered_doc["omissions"] = (
                        int(tampered_doc.get("omissions", 0)) + 1
                    )
                    tampered_snap.write_bytes(canonical_bytes(tampered_doc))
                    tamper_snap_argv = list(inspect_argv)
                    tamper_snap_argv[tamper_snap_argv.index("--snapshot") + 1] = str(
                        tampered_snap
                    )
                    c_ts, o_ts, _ = _run_cli_captured(tamper_snap_argv)

                    tamper_j_dir = probe_root / "tamper_journal"
                    tamper_j_dir.mkdir(mode=0o700)
                    t_j = tamper_j_dir / "dispatch.sqlite"
                    t_w = tamper_j_dir / "dispatch.sqlite.continuity"
                    shutil.copy2(t_info["journal_path"], t_j)
                    shutil.copy2(t_info["witness_path"], t_w)
                    t_j.chmod(0o600)
                    t_w.chmod(0o600)
                    with closing(sqlite3.connect(t_j)) as db, db:
                        db.execute("UPDATE attempts SET input = input - 1")
                    tamper_j_argv = list(inspect_argv)
                    tamper_j_argv[tamper_j_argv.index("--journal") + 1] = str(t_j)
                    c_tj, o_tj, _ = _run_cli_captured(tamper_j_argv)

                    miss_w_dir = probe_root / "missing_witness"
                    miss_w_dir.mkdir(mode=0o700)
                    mw_j = miss_w_dir / "dispatch.sqlite"
                    shutil.copy2(t_info["journal_path"], mw_j)
                    mw_j.chmod(0o600)
                    miss_w_argv = list(inspect_argv)
                    miss_w_argv[miss_w_argv.index("--journal") + 1] = str(mw_j)
                    c_mw, o_mw, _ = _run_cli_captured(miss_w_argv)

                    expected_hold = {
                        "schema": "review-sensei.private-dispatch-status/1",
                        "state": "unverified",
                        "next_action": "hold",
                        "authority": "inspect_only",
                    }
                    damage_hold_ok = (
                        damage_hold_ok
                        and c_ms == 2
                        and json.loads(o_ms) == expected_hold
                        and c_ts == 2
                        and json.loads(o_ts) == expected_hold
                        and c_tj == 2
                        and json.loads(o_tj) == expected_hold
                        and c_mw == 2
                        and json.loads(o_mw) == expected_hold
                    )

        restart_observer = {
            "available": bool(restart_counters["observer_available"]),
            "git_reads": int(restart_counters["git_reads"]),
            "unknown_commands": int(restart_counters["unknown_commands"]),
            "publications": int(restart_counters["publications"]),
        }
        verified[cell_key] = {
            "receipt_attributed": (
                native_receipt_ok
                and clean_export_ok
                and audit_replay_ok
                and transport_replay_ok
                and restart_observer["available"]
                and restart_observer["unknown_commands"] == 0
            ),
            "cache_eviction": cache_evicted_ok,
            "missing_receipt_hold": damage_hold_ok and uncertain_restart_ok,
            "restart": restart_effects,
            "restart_observer": restart_observer,
        }

    Path(args.worker_out).write_bytes(
        canonical_bytes({"env": env_info, "cells": verified}) + b"\n"
    )
    return 0


def _extract_worker_error_code(stderr: str) -> str:
    """Extract only an allowlisted diagnostic code from isolated worker stderr."""
    for line in reversed(stderr.splitlines()):
        stripped = line.strip()
        if stripped.startswith("WORKER_ERROR:"):
            candidate = stripped[len("WORKER_ERROR:") :].strip()
            if candidate in ALLOWED_WORKER_ERRORS:
                return candidate
    return "worker_execution_failed"


def _invoke_isolated_worker(
    python_exe: Path,
    worker_kind: str,
    extra_args: list[str],
    *,
    cwd: Path,
) -> dict[str, Any]:
    """Launch this script inside a clean isolated (-I -B) interpreter outside checkouts."""
    script = Path(__file__).resolve()
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": os.environ.get("HOME", str(cwd)),
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
        "REVIEWSENSEI_REQUIRE_INSTALLED": "1",
    }
    if "TMPDIR" in os.environ:
        env["TMPDIR"] = os.environ["TMPDIR"]
    proc = subprocess.run(
        [
            str(python_exe),
            "-I",
            "-B",
            str(script),
            "--worker",
            worker_kind,
            *extra_args,
        ],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if proc.returncode != 0:
        code = _extract_worker_error_code(proc.stderr)
        raise RuntimeError(
            f"isolated_worker_failed:{worker_kind}:exit={proc.returncode}:code={code}"
        )
    out_idx = extra_args.index("--worker-out") + 1
    return json.loads(Path(extra_args[out_idx]).read_text(encoding="utf-8"))


def _python_minor(python_exe: Path) -> str:
    out = subprocess.check_output(
        [
            str(python_exe),
            "-I",
            "-c",
            "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')",
        ],
        text=True,
        timeout=15,
    ).strip()
    return out


def _is_count(value: Any, *, optional: bool = False) -> bool:
    return (optional and value is None) or (
        type(value) is int and 0 <= value <= MAX_COUNT
    )


def _is_digest(value: Any) -> bool:
    return type(value) is str and HEX64_RE.fullmatch(value) is not None


def _require_contract(condition: bool, code: str) -> None:
    if not condition:
        raise ValueError(code)


def validate_emitted_row(row: Any) -> None:
    """Validate one paired row against the closed sensei.integration-input/1 contract."""
    _require_contract(
        type(row) is dict
        and row.keys()
        == {
            "product",
            "platform",
            "python",
            "route",
            "scenario",
            "evidence",
            "inputs",
            "standalone",
            "integrated",
            "checks",
            "replay",
            "restart",
        },
        "invalid_row_fields",
    )
    _require_contract(row["product"] == PRODUCT, "invalid_row_product")
    _require_contract(row["platform"] in PLATFORMS, "invalid_row_platform")
    _require_contract(row["python"] in PYTHONS, "invalid_row_python")
    _require_contract(row["route"] in ALL_ROUTES, "invalid_row_route")
    _require_contract(row["scenario"] in REVIEW_OUTCOMES, "invalid_row_scenario")
    _require_contract(
        row["evidence"] in ("fixture_only", "source_only", "installed_offline"),
        "invalid_row_evidence",
    )
    inputs = row["inputs"]
    _require_contract(
        type(inputs) is dict and inputs.keys() == {"repositories", *BOUND_FIELDS},
        "invalid_row_inputs",
    )
    repos = inputs["repositories"]
    _require_contract(type(repos) is list and 1 <= len(repos) <= 16, "invalid_repos")
    repo_ids: list[str] = []
    for pin in repos:
        _require_contract(
            type(pin) is dict and pin.keys() == {"id", "commit", "tree"},
            "invalid_repo_pin",
        )
        _require_contract(
            type(pin["id"]) is str and REPO_RE.fullmatch(pin["id"]) is not None,
            "invalid_repo_id",
        )
        _require_contract(
            type(pin["commit"]) is str and OID_RE.fullmatch(pin["commit"]) is not None,
            "invalid_repo_commit",
        )
        _require_contract(
            type(pin["tree"]) is str
            and OID_RE.fullmatch(pin["tree"]) is not None
            and len(pin["tree"]) == len(pin["commit"]),
            "invalid_repo_tree",
        )
        repo_ids.append(pin["id"])
    _require_contract(repo_ids == sorted(set(repo_ids)), "unsorted_repo_pins")
    _require_contract(
        all(_is_digest(inputs[k]) for k in BOUND_FIELDS), "invalid_bound_digest"
    )
    input_digest = canonical_digest(inputs)

    for mode_key in ("standalone", "integrated"):
        obs = row[mode_key]
        _require_contract(
            type(obs) is dict and obs.keys() == set(MODE_FIELDS),
            f"invalid_{mode_key}_fields",
        )
        _require_contract(
            obs["input_digest"] == input_digest, "comparison_inputs_differ"
        )
        _require_contract(
            type(obs["decision"]) is str
            and obs["decision"] == REVIEW_OUTCOMES[row["scenario"]],
            f"invalid_{mode_key}_decision",
        )
        for list_key in ("findings", "tests"):
            vals = obs[list_key]
            _require_contract(
                type(vals) is list
                and len(vals) <= 128
                and all(_is_digest(v) for v in vals)
                and vals == sorted(set(vals)),
                f"invalid_{mode_key}_{list_key}",
            )
        _require_contract(
            all(
                _is_count(obs[k], optional=True)
                for k in (
                    "attempts",
                    "initial_attempts",
                    "charges",
                    "parse_count",
                    "source_bytes",
                    "wire_bytes",
                    "work_units",
                    "usage_units",
                    "index_units",
                    "wall_ms",
                    "peak_bytes",
                    "disk_bytes",
                    "repair_count",
                )
            ),
            f"invalid_{mode_key}_optional_count",
        )
        _require_contract(
            all(
                _is_count(obs[k])
                for k in (
                    "required",
                    "covered",
                    "unsafe_omissions",
                    "scope_escapes",
                    "leaks",
                    "dispatches",
                )
            ),
            f"invalid_{mode_key}_required_count",
        )
        _require_contract(obs["covered"] <= obs["required"], "covered_exceeds_required")
        scenario = row["scenario"]
        # RS-918D9C: enforce full scenario oracle (attempts, findings, coverage, negative dispatches/charges).
        if scenario in EXPECTED_ATTEMPTS:
            _require_contract(
                obs["attempts"] == EXPECTED_ATTEMPTS[scenario],
                f"invalid_{mode_key}_attempts_oracle",
            )
            _require_contract(
                obs["initial_attempts"] == EXPECTED_INITIAL_ATTEMPTS[scenario],
                f"invalid_{mode_key}_initial_attempts_oracle",
            )
            _require_contract(
                obs["covered"] == obs["required"],
                f"incomplete_{mode_key}_numeric_coverage",
            )
            if scenario == "amplified":
                _require_contract(
                    len(obs["findings"]) >= 1, f"missing_{mode_key}_amplified_findings"
                )
            else:
                _require_contract(
                    obs["findings"] == [], f"unexpected_{mode_key}_clear_findings"
                )
        else:
            _require_contract(
                obs["attempts"] is None and obs["initial_attempts"] is None,
                f"unexpected_{mode_key}_negative_attempts",
            )
            _require_contract(
                obs["findings"] == [], f"unexpected_{mode_key}_negative_findings"
            )
            _require_contract(
                obs["dispatches"] == 0 and obs["charges"] == 0 and obs["leaks"] == 0,
                f"unexpected_{mode_key}_negative_side_effects",
            )
        _require_contract(
            obs["first_attempt_success"] is None
            or type(obs["first_attempt_success"]) is bool,
            "invalid_first_attempt_success",
        )
        _require_contract(
            all(obs[k] is None or _is_digest(obs[k]) for k in ("receipt", "operation")),
            "invalid_receipt_or_operation",
        )

    checks = row["checks"]
    _require_contract(
        type(checks) is dict
        and checks.keys() == set(CHECK_FIELDS)
        and all(type(v) is bool for v in checks.values()),
        "invalid_row_checks",
    )
    for eff_key in ("replay", "restart"):
        eff = row[eff_key]
        _require_contract(
            type(eff) is dict
            and eff.keys() == set(EFFECT_FIELDS)
            and all(_is_count(v) for v in eff.values()),
            f"invalid_{eff_key}_effects",
        )
        _require_contract(
            all(v == 0 for v in eff.values()),
            f"nonzero_{eff_key}_effects",
        )


def validate_emitted_proof(proof: Any) -> None:
    """Validate a sensei.integration-proof/1 document against the closed contract."""
    _require_contract(
        type(proof) is dict
        and proof.keys()
        == {
            "schema",
            "product",
            "qualification",
            "build",
            "core_build",
            "projection",
            "evidence",
            "checks",
            "rows",
            "unsupported_routes",
        },
        "invalid_proof_fields",
    )
    _require_contract(
        proof["schema"] == PROOF_SCHEMA and proof["evidence"] == "installed_offline",
        "invalid_proof_header",
    )
    _require_contract(
        proof["product"] == PRODUCT and proof["qualification"] == QUALIFICATION_ISSUE,
        "invalid_proof_product",
    )
    _require_contract(
        all(_is_digest(proof[k]) for k in ("build", "core_build", "projection")),
        "invalid_proof_digests",
    )
    checks = proof["checks"]
    _require_contract(
        type(checks) is dict
        and checks.keys() == set(INSTALL_CHECK_FIELDS)
        and all(v is True for v in checks.values()),
        "invalid_proof_checks",
    )
    rows = proof["rows"]
    _require_contract(
        type(rows) is list
        and 1 <= len(rows) <= MAX_ROWS
        and all(_is_digest(r) for r in rows)
        and rows == sorted(set(rows)),
        "invalid_proof_rows",
    )
    u_routes = proof["unsupported_routes"]
    _require_contract(
        type(u_routes) is list
        and all(r in ("api", "native_cli") for r in u_routes)
        and u_routes == sorted(set(u_routes)),
        "invalid_proof_unsupported_routes",
    )


def _validate_build_pin(pin: Any) -> bool:
    return (
        type(pin) is dict
        and pin.keys() == {"revision", "version", "sha256"}
        and type(pin["revision"]) is str
        and OID_RE.fullmatch(pin["revision"]) is not None
        and type(pin["version"]) is str
        and len(pin["version"]) <= 64
        and VERSION_RE.fullmatch(pin["version"]) is not None
        and _is_digest(pin["sha256"])
    )


def _sanitize_build_pin_for_report(pin: Any) -> dict[str, str] | None:
    """RS-F74586: emit only validated, allowlisted build fields in operator reports."""
    if not _validate_build_pin(pin):
        return None
    assert isinstance(pin, dict)
    return {
        "revision": pin["revision"],
        "version": pin["version"],
        "sha256": pin["sha256"],
    }


def _sanitize_callback_control_for_report(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {"passed": False}
    return {
        "passed": bool(raw.get("passed")),
        "conclusion": (
            raw["conclusion"]
            if raw.get("conclusion") in ("incomplete", "drift", "clean")
            else None
        ),
        "execution": (
            raw["execution"]
            if raw.get("execution") in ("partial", "completed")
            else None
        ),
        "bound_status": (
            raw["bound_status"]
            if raw.get("bound_status") in ("unknown", "proven")
            else None
        ),
        "proven_bound": (
            raw["proven_bound"] if _is_count(raw.get("proven_bound")) else None
        ),
    }


def _sanitize_native_cli_control_for_report(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {"passed": False}
    diag = raw.get("diagnostic")
    return {
        "passed": bool(raw.get("passed")),
        "standalone_launches": (
            raw["standalone_launches"]
            if _is_count(raw.get("standalone_launches"))
            else None
        ),
        "scoped_launches": (
            raw["scoped_launches"] if _is_count(raw.get("scoped_launches")) else None
        ),
        "diagnostic": (diag if diag in ("sanitization_unavailable", None) else "other"),
    }


def _validate_projection_doc(
    projection: Any,
    *,
    verified_snapshot_digests: set[str],
    observed_extractions: int = 1,
) -> dict[str, bool]:
    valid_shape = (
        type(projection) is dict
        and projection.keys()
        == {"snapshot_digest", "extractions", "readers", "evidence"}
        and projection["evidence"] == "installed_offline"
        and _is_digest(projection["snapshot_digest"])
        and _is_count(projection["extractions"])
        and projection["extractions"] >= 1
        and type(projection["readers"]) is dict
    )
    reader_verified = valid_shape and projection["readers"].get(PRODUCT) == "verified"
    snapshot_bound = (
        valid_shape and projection["snapshot_digest"] in verified_snapshot_digests
    )
    extractions_bound = (
        valid_shape and projection["extractions"] == observed_extractions
    )
    return {
        "projection_schema_valid": valid_shape,
        "projection_reader_verified": reader_verified,
        "projection_snapshot_bound": snapshot_bound,
        "projection_extractions_bound": extractions_bound,
    }


def _check_environment_bindings(
    *,
    builds: dict[str, Any],
    standalone_env: dict[str, Any],
    integrated_env: dict[str, Any],
    restart_env: dict[str, Any],
) -> dict[str, bool]:
    rev_pin = builds.get(PRODUCT)
    core_pin = builds.get("sensei-core")
    pins_valid = _validate_build_pin(rev_pin) and _validate_build_pin(core_pin)
    if not pins_valid:
        return {
            "build_pins_valid": False,
            "standalone_review_bound": False,
            "standalone_core_absent": False,
            "integrated_review_bound": False,
            "integrated_core_bound": False,
            "restart_review_bound": False,
            "restart_core_bound": False,
        }
    assert isinstance(rev_pin, dict) and isinstance(core_pin, dict)

    def _review_matches(env: dict[str, Any]) -> bool:
        return bool(
            env.get("review_sensei_version") == rev_pin["version"]
            and env.get("review_sensei_wheel_sha256") == rev_pin["sha256"]
            and env.get("review_sensei_in_prefix") is True
            and env.get("review_sensei_outside_checkout") is True
            and env.get("review_sensei_record_verified") is True
            and env.get("review_sensei_wheel_bound") is True
        )

    def _core_matches(env: dict[str, Any]) -> bool:
        return bool(
            env.get("sensei_core_installed") is True
            and env.get("sensei_core_version") == core_pin["version"]
            and env.get("sensei_core_wheel_sha256") == core_pin["sha256"]
            and env.get("sensei_core_in_prefix") is True
            and env.get("sensei_core_outside_checkout") is True
            and env.get("sensei_core_record_verified") is True
            and env.get("sensei_core_wheel_bound") is True
        )

    return {
        "build_pins_valid": True,
        "standalone_review_bound": _review_matches(standalone_env),
        "standalone_core_absent": (
            standalone_env.get("sensei_core_installed") is False
            and standalone_env.get("sensei_core_version") is None
        ),
        "integrated_review_bound": _review_matches(integrated_env),
        "integrated_core_bound": _core_matches(integrated_env),
        "restart_review_bound": _review_matches(restart_env),
        "restart_core_bound": _core_matches(restart_env),
    }


def build_proof_document(
    *,
    builds: dict[str, Any],
    projection: dict[str, Any],
    rows: list[dict[str, Any]],
    install_checks: dict[str, bool],
) -> dict[str, Any]:
    """Construct ReviewSensei's closed sensei.integration-proof/1 document."""
    return {
        "schema": PROOF_SCHEMA,
        "product": PRODUCT,
        "qualification": QUALIFICATION_ISSUE,
        "build": canonical_digest(builds[PRODUCT]),
        "core_build": canonical_digest(builds["sensei-core"]),
        "projection": canonical_digest(projection),
        "evidence": "installed_offline",
        "checks": {
            "outside_checkout": bool(install_checks["outside_checkout"]),
            "standalone_without_core": bool(install_checks["standalone_without_core"]),
            "explicit_opt_in": bool(install_checks["explicit_opt_in"]),
        },
        "rows": sorted({canonical_digest(row) for row in rows}),
        "unsupported_routes": list(UNSUPPORTED_ROUTES),
    }


def _rollback_observations_equivalent(
    st_obs: dict[str, Any], rb_obs: dict[str, Any]
) -> bool:
    """Compare standalone and post-integration rollback rows ignoring volatile timing/RSS jitter."""
    volatile = {"wall_ms", "peak_bytes"}
    st_det = {k: v for k, v in st_obs.items() if k not in volatile}
    rb_det = {k: v for k, v in rb_obs.items() if k not in volatile}
    return (
        rb_det == st_det
        and _is_count(rb_obs.get("wall_ms"), optional=True)
        and _is_count(rb_obs.get("peak_bytes"), optional=True)
        and (rb_obs.get("wall_ms") is None) == (st_obs.get("wall_ms") is None)
        and (rb_obs.get("peak_bytes") is None) == (st_obs.get("peak_bytes") is None)
    )


def _check_readback_observer(
    observer: Any,
    *,
    phase: str,
    route: str,
    scenario: str,
) -> list[str]:
    """Fail closed when readback observer is unavailable or saw unclassified subprocesses."""
    reasons: list[str] = []
    if not isinstance(observer, dict) or observer.get("available") is not True:
        reasons.append(f"{phase}_observer_unavailable:{route}:{scenario}")
        return reasons
    unknown_cmds = observer.get("unknown_commands")
    if not _is_count(unknown_cmds) or unknown_cmds != 0:
        reasons.append(f"{phase}_unknown_subprocess:{route}:{scenario}")
    return reasons


def run_qualification(args: argparse.Namespace) -> int:
    """Orchestrate isolated standalone, integrated, and restart workers and emit proof."""
    # RS-E06F6B: unlink any pre-existing proof file BEFORE any fallible work begins so
    # an early failure/exception can never leave a stale proof on disk.
    out_proof = Path(args.out_proof)
    if out_proof.exists() or out_proof.is_symlink():
        out_proof.unlink()

    plat = "macos" if sys.platform == "darwin" else "linux"

    # RS-31B3E8: publishing a qualification proof requires verified wheel archives for
    # both review-sensei and sensei-core so installed files are byte-verified.
    review_wheel_path = (
        Path(args.review_wheel).resolve() if args.review_wheel is not None else None
    )
    core_wheel_path = (
        Path(args.core_wheel).resolve() if args.core_wheel is not None else None
    )
    if (
        review_wheel_path is None
        or core_wheel_path is None
        or not review_wheel_path.is_file()
        or not core_wheel_path.is_file()
    ):
        diagnostic_report = {
            "schema": "review-sensei.r5-qualification-report/1",
            "status": "failed",
            "proof_written": False,
            "failure_reasons": ["wheel_archive_required_for_proof"],
            "product": PRODUCT,
            "qualification": QUALIFICATION_ISSUE,
            "platform": plat,
            "machine": platform.machine(),
            "proof_digest": None,
            "row_count": 0,
            "unsupported_routes": list(UNSUPPORTED_ROUTES),
        }
        out_report = Path(args.out_report)
        out_report.parent.mkdir(parents=True, exist_ok=True)
        out_report.write_bytes(canonical_bytes(diagnostic_report) + b"\n")
        print(
            json.dumps(
                {
                    "status": "failed",
                    "proof_written": False,
                    "rows": 0,
                    "proof_sha256": None,
                    "failure_reasons": ["wheel_archive_required_for_proof"],
                    "unsupported_routes": UNSUPPORTED_ROUTES,
                },
                sort_keys=True,
            )
        )
        return 1

    manifest_path = Path(args.scenario_manifest).resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    builds_path = Path(args.builds).resolve()
    builds = json.loads(builds_path.read_text(encoding="utf-8"))

    shared_export_dir_arg = getattr(args, "shared_export_dir", None)
    if shared_export_dir_arg is not None and (
        args.shared_snapshot is not None or args.shared_snapshot_grant is not None
    ):
        raise ValueError(
            "--shared-export-dir cannot be combined with --shared-snapshot or --shared-snapshot-grant"
        )
    export_manifest_sha256: str | None = None
    if shared_export_dir_arg is not None:
        exp_dir_path = Path(shared_export_dir_arg)
        if exp_dir_path.is_symlink() or not exp_dir_path.is_dir():
            raise ValueError("shared_export_dir_invalid")
        export_manifest_path = _safe_export_child(
            exp_dir_path, "manifest.json", expect_dir=False
        )
        export_manifest_raw = _read_bounded_regular_file(export_manifest_path)
        export_manifest_sha256 = hashlib.sha256(export_manifest_raw).hexdigest()
        export_manifest_doc = _parse_strict_export_json(export_manifest_raw)
        if (
            not isinstance(export_manifest_doc, dict)
            or export_manifest_doc.get("schema") != SHARED_EXPORT_SCHEMA
        ):
            raise ValueError("shared_export_dir_invalid")
        export_file_digests = _extract_manifest_file_digests(export_manifest_doc)
        export_proj_path = _safe_export_child(
            exp_dir_path, "projection.json", expect_dir=False
        )
        export_proj_raw = _read_bounded_regular_file(export_proj_path)
        if (
            hashlib.sha256(export_proj_raw).hexdigest()
            != export_file_digests["projection.json"]
        ):
            raise ValueError("projection_export_mismatch")
        export_projection = _parse_strict_export_json(export_proj_raw)
        if args.projection is not None:
            projection = json.loads(
                Path(args.projection).resolve().read_text(encoding="utf-8")
            )
            # RS-610E0F: require full projection document equality against the
            # manifest-bound export/projection.json (not just snapshot_digest).
            if (
                not isinstance(export_projection, dict)
                or not isinstance(projection, dict)
                or projection != export_projection
            ):
                raise ValueError("projection_export_mismatch")
        else:
            projection = export_projection
    else:
        projection = json.loads(
            Path(args.projection).resolve().read_text(encoding="utf-8")
        )
    # Preserve venv symlink paths so Python resolves pyvenv.cfg instead of dereferencing
    # to the base framework interpreter.
    standalone_py = Path(os.path.abspath(args.standalone_python))
    integrated_py = Path(os.path.abspath(args.integrated_python))

    scenarios = parse_csv_selection(
        args.scenarios, allowed=ALL_SCENARIOS, name="scenarios"
    )
    routes = parse_csv_selection(args.routes, allowed=SUPPORTED_ROUTES, name="routes")

    py_ver = _python_minor(integrated_py)
    standalone_py_ver = _python_minor(standalone_py)
    if py_ver != standalone_py_ver:
        raise RuntimeError(
            f"Python version mismatch between standalone ({standalone_py_ver}) "
            f"and integrated ({py_ver})"
        )

    repo_root = Path(__file__).resolve().parents[2]
    wheel_args_standalone: list[str] = [
        "--builds",
        str(builds_path),
        "--repo-root",
        str(repo_root),
        "--review-wheel",
        str(review_wheel_path),
    ]
    wheel_args_integrated: list[str] = [
        "--builds",
        str(builds_path),
        "--repo-root",
        str(repo_root),
        "--review-wheel",
        str(review_wheel_path),
        "--core-wheel",
        str(core_wheel_path),
    ]
    if shared_export_dir_arg is not None:
        assert export_manifest_sha256 is not None
        wheel_args_integrated.extend(
            [
                "--shared-export-dir",
                os.path.abspath(shared_export_dir_arg),
                "--expected-shared-export-manifest-sha256",
                export_manifest_sha256,
            ]
        )
    if args.shared_snapshot is not None:
        wheel_args_integrated.extend(
            ["--shared-snapshot", str(Path(args.shared_snapshot).resolve())]
        )
    if args.shared_snapshot_grant is not None:
        wheel_args_integrated.extend(
            ["--shared-snapshot-grant", str(Path(args.shared_snapshot_grant).resolve())]
        )

    cleanup_tmp = None
    if args.work_root:
        work_root = Path(args.work_root).resolve()
        work_root.mkdir(parents=True, exist_ok=True)
    else:
        cleanup_tmp = tempfile.TemporaryDirectory(prefix="review-r5-qual-")
        work_root = Path(cleanup_tmp.name).resolve()

    try:
        outside_cwd = work_root / "outside_cwd"
        outside_cwd.mkdir(parents=True, exist_ok=True)

        standalone_out = work_root / "standalone_worker.json"
        integrated_out = work_root / "integrated_worker.json"
        restart_in = work_root / "restart_targets.json"
        restart_out = work_root / "restart_worker.json"
        rollback_out = work_root / "rollback_worker.json"
        opt_out_core_out = work_root / "opt_out_with_core_worker.json"

        # 1. Pre-integration standalone baseline (Core absent)
        standalone_data = _invoke_isolated_worker(
            standalone_py,
            "standalone",
            [
                "--run-kind",
                "standalone",
                "--scenario-manifest",
                str(manifest_path),
                "--work-root",
                str(work_root / "standalone_state"),
                "--scenarios",
                ",".join(scenarios),
                "--routes",
                ",".join(routes),
                "--worker-out",
                str(standalone_out),
                *wheel_args_standalone,
            ],
            cwd=outside_cwd,
        )
        # 2. Explicit Core-integrated run (Core installed & opted in)
        integrated_data = _invoke_isolated_worker(
            integrated_py,
            "integrated",
            [
                "--scenario-manifest",
                str(manifest_path),
                "--work-root",
                str(work_root / "integrated_state"),
                "--scenarios",
                ",".join(scenarios),
                "--routes",
                ",".join(routes),
                "--worker-out",
                str(integrated_out),
                *wheel_args_integrated,
            ],
            cwd=outside_cwd,
        )
        # 3. Fresh post-exit OS process restart & receipt-damage hold check
        restart_in.write_bytes(
            canonical_bytes(integrated_data["restart_targets"]) + b"\n"
        )
        restart_data = _invoke_isolated_worker(
            integrated_py,
            "restart",
            [
                "--restart-input",
                str(restart_in),
                "--worker-out",
                str(restart_out),
                *wheel_args_integrated,
            ],
            cwd=outside_cwd,
        )
        # 4. Post-integration rollback (Core absent) executed AFTER integration
        rollback_data = _invoke_isolated_worker(
            standalone_py,
            "standalone",
            [
                "--run-kind",
                "rollback",
                "--scenario-manifest",
                str(manifest_path),
                "--work-root",
                str(work_root / "rollback_state"),
                "--scenarios",
                ",".join(scenarios),
                "--routes",
                ",".join(routes),
                "--worker-out",
                str(rollback_out),
                *wheel_args_standalone,
            ],
            cwd=outside_cwd,
        )
        # 5. Post-integration opt-out control with Core STILL installed (explicit_opt_in)
        opt_out_core_data = _invoke_isolated_worker(
            integrated_py,
            "standalone",
            [
                "--run-kind",
                "opt_out_with_core",
                "--scenario-manifest",
                str(manifest_path),
                "--work-root",
                str(work_root / "opt_out_with_core_state"),
                "--scenarios",
                ",".join(scenarios),
                "--routes",
                ",".join(routes),
                "--worker-out",
                str(opt_out_core_out),
                *wheel_args_integrated,
            ],
            cwd=outside_cwd,
        )

        ws_checks = integrated_data["workspace_checks"]
        opt_out_with_core_ctrl = opt_out_core_data.get("opt_out_with_core") or {
            "passed": False
        }
        rows: list[dict[str, Any]] = []
        row_keys_seen: set[tuple[str, str]] = set()
        observer_failure_reasons: list[str] = []
        for route in routes:
            for scenario_name in scenarios:
                cell_key = f"{route}:{scenario_name}"
                entry = manifest["scenarios"][scenario_name]
                st_cell = standalone_data["cells"][cell_key]
                rb_cell = rollback_data["cells"][cell_key]
                in_cell = integrated_data["cells"][cell_key]
                rs_cell = restart_data["cells"][cell_key]

                st_obs = st_cell["observation"]
                rb_obs = rb_cell["observation"]
                in_obs = in_cell["observation"]
                in_diag = in_cell["diagnostics"]

                replay_obs_errs = _check_readback_observer(
                    in_cell.get("replay_observer"),
                    phase="replay",
                    route=route,
                    scenario=scenario_name,
                )
                restart_obs_errs = _check_readback_observer(
                    rs_cell.get("restart_observer"),
                    phase="restart",
                    route=route,
                    scenario=scenario_name,
                )
                observer_failure_reasons.extend(replay_obs_errs)
                observer_failure_reasons.extend(restart_obs_errs)
                observers_clean = not replay_obs_errs and not restart_obs_errs

                inodes = {
                    st_cell["diagnostics"]["state_ino"],
                    rb_cell["diagnostics"]["state_ino"],
                    in_diag["state_ino"],
                }
                checks = {
                    "independent_source_verified": bool(
                        in_diag["independent_source_verified"]
                        and in_obs["covered"] == st_obs["covered"]
                    ),
                    "policy_preserved": bool(
                        in_diag["policy_preserved"]
                        and in_obs["operation"] == st_obs["operation"]
                    ),
                    "receipt_attributed": bool(
                        in_cell.get("replay_verified") is True
                        and rs_cell["receipt_attributed"]
                        and observers_clean
                    ),
                    "isolated_state": len(inodes) == 3,
                    "cold_warm_parity": bool(
                        in_diag["cold_warm_parity"]
                        and in_obs["receipt"] == st_obs["receipt"]
                    ),
                    "cache_eviction": bool(rs_cell["cache_eviction"]),
                    "missing_receipt_hold": bool(
                        rs_cell["missing_receipt_hold"]
                        and in_diag["uncertain_delivery_held"]
                    ),
                    "rollback": bool(
                        _rollback_observations_equivalent(st_obs, rb_obs)
                        and ws_checks["rollback_preserves_native_ledger"]
                        and opt_out_with_core_ctrl.get("passed") is True
                    ),
                    "transport_canaries": bool(
                        integrated_data["core_canaries_ok"]
                        and integrated_data["core_canary_leaks"] == 0
                        and st_obs["leaks"] == 0
                        and in_obs["leaks"] == 0
                    ),
                    "no_shared_authority": bool(
                        ws_checks["no_approval_on_inspect"]
                        and ws_checks["readonly_export_verified"]
                        and not (work_root / "intent.json").exists()
                    ),
                }
                row = {
                    "product": PRODUCT,
                    "platform": plat,
                    "python": py_ver,
                    "route": route,
                    "scenario": scenario_name,
                    "evidence": "installed_offline",
                    "inputs": entry["inputs"],
                    "standalone": st_obs,
                    "integrated": in_obs,
                    "checks": checks,
                    "replay": in_cell["replay"],
                    "restart": rs_cell["restart"],
                }
                row_keys_seen.add((route, scenario_name))
                rows.append(row)

        rows.sort(
            key=lambda r: (
                r["product"],
                r["platform"],
                r["python"],
                r["route"],
                r["scenario"],
            )
        )
        expected_pairs = {(r, s) for r in routes for s in scenarios}
        row_matrix_complete = (
            len(rows) == len(expected_pairs) > 0 and row_keys_seen == expected_pairs
        )

        env_bindings = _check_environment_bindings(
            builds=builds,
            standalone_env=standalone_data["env"],
            integrated_env=integrated_data["env"],
            restart_env=restart_data["env"],
        )
        rollback_env_ok = (
            rollback_data["env"].get("sensei_core_installed") is False
            and rollback_data["env"].get("review_sensei_outside_checkout") is True
            and rollback_data["env"].get("review_sensei_record_verified") is True
            and rollback_data["env"].get("review_sensei_wheel_bound") is True
        )
        env_bindings["rollback_standalone_bound"] = rollback_env_ok
        extractions_by_digest = integrated_data.get("extractions_by_digest") or {}
        raw_proj_digest_for_lookup = (
            projection.get("snapshot_digest") if isinstance(projection, dict) else None
        )
        observed_extractions = (
            int(extractions_by_digest.get(raw_proj_digest_for_lookup, 0))
            if isinstance(raw_proj_digest_for_lookup, str)
            else 0
        )
        projection_checks = _validate_projection_doc(
            projection,
            verified_snapshot_digests=set(
                integrated_data.get("verified_snapshot_digests", [])
            ),
            observed_extractions=observed_extractions,
        )
        install_checks = {
            "outside_checkout": bool(
                standalone_data["env"].get("review_sensei_outside_checkout") is True
                and integrated_data["env"].get("review_sensei_outside_checkout") is True
                and integrated_data["env"].get("sensei_core_outside_checkout") is True
                and restart_data["env"].get("review_sensei_outside_checkout") is True
                and restart_data["env"].get("sensei_core_outside_checkout") is True
                and rollback_data["env"].get("review_sensei_outside_checkout") is True
                and opt_out_core_data["env"].get("review_sensei_outside_checkout")
                is True
            ),
            "standalone_without_core": bool(
                env_bindings["standalone_core_absent"] and rollback_env_ok
            ),
            "explicit_opt_in": bool(
                env_bindings["integrated_core_bound"]
                and env_bindings["restart_core_bound"]
                and integrated_data["incompatible_core_refused"] is True
                and opt_out_with_core_ctrl.get("passed") is True
            ),
        }

        contract_errors: list[str] = []
        for r in rows:
            try:
                validate_emitted_row(r)
            except ValueError as exc:
                contract_errors.append(f"row:{r['route']}:{r['scenario']}:{exc}")

        failure_reasons: list[str] = []
        if not row_matrix_complete:
            failure_reasons.append("incomplete_row_matrix")
        for key, passed in sorted(install_checks.items()):
            if not passed:
                failure_reasons.append(f"install_check_failed:{key}")
        for key, passed in sorted(env_bindings.items()):
            if not passed:
                failure_reasons.append(f"build_binding_failed:{key}")
        for key, passed in sorted(projection_checks.items()):
            if not passed:
                failure_reasons.append(f"projection_check_failed:{key}")
        if not standalone_data["callback_control"]["passed"]:
            failure_reasons.append("control_failed:unprovable_callback")
        if not standalone_data["native_cli_refusal"]["passed"]:
            failure_reasons.append("control_failed:native_cli_privacy_refusal")
        if not opt_out_with_core_ctrl.get("passed"):
            failure_reasons.append("control_failed:opt_out_with_core_installed")
        if not integrated_data["core_canaries_ok"] or (
            integrated_data["core_canary_leaks"] != 0
        ):
            failure_reasons.append("control_failed:core_7channel_canaries")
        if not integrated_data["incompatible_core_refused"]:
            failure_reasons.append("control_failed:incompatible_core_refused")
        if not all(ws_checks.values()):
            failure_reasons.append("control_failed:workspace_export_and_rollback")
        for r in rows:
            failed_row_checks = [k for k, v in r["checks"].items() if not v]
            if failed_row_checks:
                failure_reasons.append(
                    f"row_check_failed:{r['route']}:{r['scenario']}:{','.join(failed_row_checks)}"
                )
        failure_reasons.extend(observer_failure_reasons)
        failure_reasons.extend(contract_errors)

        proof: dict[str, Any] | None = None
        if not failure_reasons:
            candidate_proof = build_proof_document(
                builds=builds,
                projection=projection,
                rows=rows,
                install_checks=install_checks,
            )
            try:
                validate_emitted_proof(candidate_proof)
            except ValueError as exc:
                failure_reasons.append(f"proof_contract_failed:{exc}")
            else:
                proof = candidate_proof

        # RS-E06F6B: publish --out-proof atomically BEFORE writing --out-report, and
        # set proof_written=True ONLY AFTER os.replace succeeds!
        proof_written = False
        proof_sha256: str | None = None
        if not failure_reasons and proof is not None:
            out_proof.parent.mkdir(parents=True, exist_ok=True)
            proof_bytes = canonical_bytes(proof) + b"\n"
            tmp_fd, tmp_name = tempfile.mkstemp(
                prefix=".proof-", suffix=".tmp", dir=str(out_proof.parent)
            )
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(tmp_fd, "wb") as handle:
                    handle.write(proof_bytes)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp_path, out_proof)
            except OSError:
                tmp_path.unlink(missing_ok=True)
                failure_reasons.append("proof_publish_failed")
            except BaseException:
                tmp_path.unlink(missing_ok=True)
                raise
            else:
                proof_written = True
                proof_sha256 = hashlib.sha256(proof_bytes).hexdigest()

        all_ok = not failure_reasons and proof_written
        proof_digest = (
            hashlib.sha256(canonical_bytes(proof)).hexdigest()
            if all_ok and proof is not None
            else None
        )

        # RS-F74586: emit ONLY allowlisted, validated metadata in redacted report.
        safe_review_build = (
            _sanitize_build_pin_for_report(builds.get(PRODUCT))
            if isinstance(builds, dict)
            else None
        )
        safe_core_build = (
            _sanitize_build_pin_for_report(builds.get("sensei-core"))
            if isinstance(builds, dict)
            else None
        )
        raw_proj_digest = (
            projection.get("snapshot_digest") if isinstance(projection, dict) else None
        )
        safe_proj_digest = raw_proj_digest if _is_digest(raw_proj_digest) else None

        report = {
            "schema": "review-sensei.r5-qualification-report/1",
            "status": "passed" if all_ok else "failed",
            "proof_written": proof_written,
            "failure_reasons": failure_reasons,
            "product": PRODUCT,
            "qualification": QUALIFICATION_ISSUE,
            "platform": plat,
            "machine": platform.machine(),
            "python": py_ver,
            "scenario_manifest_sha256": hashlib.sha256(
                manifest_path.read_bytes()
            ).hexdigest(),
            "builds": {
                "review-sensei": safe_review_build,
                "sensei-core": safe_core_build,
            },
            "build_bindings": env_bindings,
            "projection_binding": {
                "snapshot_digest": safe_proj_digest,
                "observed_extractions": observed_extractions,
                "shared_snapshot_consumed_cells": int(
                    integrated_data.get("shared_snapshot_consumed_cells", 0)
                ),
                **projection_checks,
            },
            "shared_extraction": integrated_data["shared_extraction"],
            "environments": {
                "standalone": standalone_data["env"],
                "integrated": integrated_data["env"],
                "restart": restart_data["env"],
                "rollback": rollback_data["env"],
                "opt_out_with_core": opt_out_core_data["env"],
            },
            "install_checks": install_checks,
            "unsupported_routes": list(UNSUPPORTED_ROUTES),
            "controls": {
                "unprovable_callback": _sanitize_callback_control_for_report(
                    standalone_data["callback_control"]
                ),
                "native_cli_privacy_refusal": _sanitize_native_cli_control_for_report(
                    standalone_data["native_cli_refusal"]
                ),
                "opt_out_with_core_installed": {
                    "passed": bool(opt_out_with_core_ctrl.get("passed")),
                    "core_imported": bool(opt_out_with_core_ctrl.get("core_imported")),
                },
                "incompatible_core_refused": bool(
                    integrated_data["incompatible_core_refused"]
                ),
                "workspace_export_and_rollback": {
                    "no_approval_on_inspect": bool(
                        ws_checks.get("no_approval_on_inspect")
                    ),
                    "readonly_export_verified": bool(
                        ws_checks.get("readonly_export_verified")
                    ),
                    "rollback_preserves_native_ledger": bool(
                        ws_checks.get("rollback_preserves_native_ledger")
                    ),
                },
                "core_7channel_canaries": {
                    "passed": bool(integrated_data["core_canaries_ok"]),
                    "leaks": int(integrated_data["core_canary_leaks"]),
                },
            },
            "measurement_methodology": {
                "timing": "perf_counter_ns_median_local_plus_single_api_dispatch",
                "samples": MEASUREMENT_SAMPLES,
                "memory": "tracemalloc_peak_bytes_after_gc",
                "disk": "isolated_per_scenario_measured_state_bytes",
                "excluded_overhead": [
                    "venv_setup",
                    "module_imports",
                    "control_probes",
                    "warm_cache_parity",
                    "workspace_export_bundle",
                    "replay_restart_verification",
                ],
            },
            "proof_digest": proof_digest,
            "row_count": len(rows),
            "rows_summary": [
                {
                    "route": r["route"],
                    "scenario": r["scenario"],
                    "decision": r["integrated"]["decision"],
                    "attempts": r["integrated"]["attempts"],
                    "initial_attempts": r["integrated"]["initial_attempts"],
                    "standalone_parse_count": r["standalone"]["parse_count"],
                    "integrated_cold_parse_count": r["integrated"]["parse_count"],
                    "integrated_warm_ast_parses": integrated_data["cells"][
                        f"{r['route']}:{r['scenario']}"
                    ]["diagnostics"]["warm_ast_parses"],
                    "standalone_source_bytes": r["standalone"]["source_bytes"],
                    "integrated_source_bytes": r["integrated"]["source_bytes"],
                    "standalone_wire_bytes": r["standalone"]["wire_bytes"],
                    "integrated_wire_bytes": r["integrated"]["wire_bytes"],
                    "standalone_work_units": r["standalone"]["work_units"],
                    "integrated_cold_work_units": r["integrated"]["work_units"],
                    "integrated_warm_work_units": integrated_data["cells"][
                        f"{r['route']}:{r['scenario']}"
                    ]["diagnostics"]["warm_work_units"],
                    "integrated_warm_reused_checks": integrated_data["cells"][
                        f"{r['route']}:{r['scenario']}"
                    ]["diagnostics"]["warm_reused_checks"],
                    "standalone_wall_ms": r["standalone"]["wall_ms"],
                    "integrated_wall_ms": r["integrated"]["wall_ms"],
                    "standalone_peak_bytes": r["standalone"]["peak_bytes"],
                    "integrated_peak_bytes": r["integrated"]["peak_bytes"],
                    "standalone_disk_bytes": r["standalone"]["disk_bytes"],
                    "integrated_disk_bytes": r["integrated"]["disk_bytes"],
                    "replay_git_reads": (
                        integrated_data["cells"][f"{r['route']}:{r['scenario']}"]
                        .get("replay_observer", {})
                        .get("git_reads")
                    ),
                    "restart_git_reads": (
                        restart_data["cells"][f"{r['route']}:{r['scenario']}"]
                        .get("restart_observer", {})
                        .get("git_reads")
                    ),
                    "replay_unknown_commands": (
                        integrated_data["cells"][f"{r['route']}:{r['scenario']}"]
                        .get("replay_observer", {})
                        .get("unknown_commands")
                    ),
                    "restart_unknown_commands": (
                        restart_data["cells"][f"{r['route']}:{r['scenario']}"]
                        .get("restart_observer", {})
                        .get("unknown_commands")
                    ),
                    "all_checks_passed": all(r["checks"].values()),
                    "failed_checks": [k for k, v in r["checks"].items() if not v],
                }
                for r in rows
            ],
        }

        for out_path, doc in (
            (Path(args.out_rows), rows),
            (Path(args.out_report), report),
        ):
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(canonical_bytes(doc) + b"\n")

        print(
            json.dumps(
                {
                    "status": "passed" if all_ok else "failed",
                    "proof_written": proof_written,
                    "rows": len(rows),
                    "proof_sha256": proof_sha256,
                    "failure_reasons": failure_reasons,
                    "unsupported_routes": UNSUPPORTED_ROUTES,
                },
                sort_keys=True,
            )
        )
        return 0 if all_ok else 1
    finally:
        if cleanup_tmp is not None:
            cleanup_tmp.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--worker", choices=("standalone", "integrated", "restart"))
    parser.add_argument(
        "--run-kind",
        choices=("standalone", "rollback", "opt_out_with_core"),
        default="standalone",
    )
    parser.add_argument("--scenario-manifest", type=Path)
    parser.add_argument("--builds", type=Path)
    parser.add_argument("--projection", type=Path)
    parser.add_argument("--standalone-python", type=Path)
    parser.add_argument("--integrated-python", type=Path)
    parser.add_argument("--review-wheel", type=Path)
    parser.add_argument("--core-wheel", type=Path)
    parser.add_argument("--shared-export-dir", type=Path)
    parser.add_argument("--expected-shared-export-manifest-sha256", type=str)
    parser.add_argument("--shared-snapshot", type=Path)
    parser.add_argument("--shared-snapshot-grant", type=Path)
    parser.add_argument("--repo-root", type=Path)
    parser.add_argument("--out-rows", type=Path)
    parser.add_argument("--out-proof", type=Path)
    parser.add_argument("--out-report", type=Path)
    parser.add_argument("--scenarios", default=",".join(ALL_SCENARIOS))
    parser.add_argument("--routes", default=",".join(SUPPORTED_ROUTES))
    parser.add_argument("--work-root", type=Path)
    parser.add_argument("--worker-out", type=Path)
    parser.add_argument("--restart-input", type=Path)
    args = parser.parse_args(argv)

    if args.worker is not None:
        try:
            if args.worker == "standalone":
                return _run_standalone_worker(args)
            if args.worker == "integrated":
                return _run_integrated_worker(args)
            return _run_restart_worker(args)
        except WorkerCodeError as exc:
            sys.stderr.write(f"WORKER_ERROR:{exc.code}\n")
            return 1
        except Exception:
            sys.stderr.write("WORKER_ERROR:worker_execution_failed\n")
            return 1

    for required in (
        "scenario_manifest",
        "builds",
        "standalone_python",
        "integrated_python",
        "out_rows",
        "out_proof",
        "out_report",
    ):
        if getattr(args, required) is None:
            parser.error(f"--{required.replace('_', '-')} is required")
    if args.projection is None and args.shared_export_dir is None:
        parser.error("--projection is required unless --shared-export-dir is provided")
    return run_qualification(args)


if __name__ == "__main__":
    raise SystemExit(main())
