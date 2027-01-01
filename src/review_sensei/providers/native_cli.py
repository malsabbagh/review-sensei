"""Standalone, bounded native CLI completion transports (no shell wrapper)."""

from __future__ import annotations

import os
import re
import selectors
import signal
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
from pathlib import Path
from tempfile import TemporaryDirectory, gettempdir
from threading import Thread
from time import monotonic
from typing import Any, cast

from ..errors import ProviderError, ReviewInputError
from ..models import (
    ProviderRequest,
    ProviderResponse,
    ProviderTokenUsage,
    _validate_observed_identifier,
)
from ..provider_usage import (
    mark_provider_response_received,
    mark_provider_sent,
    normalize_usage,
    report_provider_usage,
    require_provider_send_authorized,
)
from ..request_packing import (
    EncodedRequest,
    bound_send_timeout,
    consume_transport,
    observes_provider_transport,
    primary_adapter,
)
from ..review_decision_contract import strict_json
from ..stage_limits import StageLimits
from ..validation import DEFAULT_REVIEW_LIMITS
from .transport import bounded_transport_timeout

NATIVE_CLI_BACKENDS = frozenset({"codex", "gemini-cli", "muse-cli"})
_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9.]+)?")
_EFFORTS = frozenset({"low", "medium", "high"})
_MAX_EVENT_FRAMING = 65_536
_MAX_EXECUTABLE_BYTES = 512 * 1024 * 1024
_DIGEST_CHUNK_BYTES = 1024 * 1024
_DIGEST_WORKER_SWITCH = "--_review_sensei_digest_worker"
_DIGEST_PYTHON_BOOT = (
    "import sys; sys.path.insert(0, sys.argv[1]); "
    "from review_sensei.providers.native_cli import _digest_verifier_main; "
    "raise SystemExit(_digest_verifier_main(sys.argv[2:]))"
)


def _digest_verifier_main(argv: list[str]) -> int:
    """Read only the bound executable; never receive a review prompt."""
    if len(argv) != 5:
        return 3
    path, expected, maximum_text, chunk_text, deadline_text = argv
    try:
        maximum = int(maximum_text)
        chunk_size = int(chunk_text)
        deadline = float(deadline_text)
    except ValueError:
        return 3
    if (
        re.fullmatch(r"[0-9a-f]{64}", expected) is None
        or not 0 < maximum <= _MAX_EXECUTABLE_BYTES
        or not 0 < chunk_size <= _DIGEST_CHUNK_BYTES
        or not isfinite(deadline)
    ):
        return 3
    if deadline <= monotonic():
        return 4
    digest = sha256()
    count = 0
    try:
        with open(path, "rb") as stream:
            if os.fstat(stream.fileno()).st_size > maximum:
                return 2
            while True:
                if deadline <= monotonic():
                    return 4
                chunk = stream.read(chunk_size)
                if not chunk:
                    break
                count += len(chunk)
                if count > maximum:
                    return 2
                digest.update(chunk)
    except OSError:
        return 3
    if deadline <= monotonic():
        return 4
    return 0 if digest.hexdigest() == expected else 1


def native_cli_endpoint(backend: str) -> str:
    # A route identity, not a URL accepting a user-supplied upstream.
    return f"native-cli://{backend}"


def native_cli_effort(
    backend: str,
    model: str,
    reasoning: str | None,
    options: Mapping[str, object],
) -> str | None:
    if options:
        raise ProviderError("native CLI does not accept HTTP provider options")
    if backend not in NATIVE_CLI_BACKENDS:
        raise ProviderError("native CLI transport is not supported")
    try:
        _validate_observed_identifier(
            model, DEFAULT_REVIEW_LIMITS.max_model_bytes, label="native CLI model"
        )
    except ReviewInputError as exc:
        raise ProviderError("native CLI requires an explicit model identifier") from exc
    if backend == "gemini-cli":
        if reasoning is not None:
            raise ProviderError("Gemini CLI has no qualified portable effort setting")
        raise ProviderError("Gemini CLI primary model attribution is unqualified")
    if reasoning not in _EFFORTS:
        raise ProviderError(
            "native CLI requires an explicit low, medium or high effort"
        )
    return reasoning


@dataclass(frozen=True)
class NativeCLIBinding:
    executable: Path
    sha256: str
    version: str
    home: Path

    @classmethod
    def from_environment(
        cls, backend: str, environ: Mapping[str, str]
    ) -> NativeCLIBinding:
        root = "REVIEWSENSEI_" + backend.removesuffix("-cli").upper() + "_CLI_"
        keys = {"EXECUTABLE", "SHA256", "VERSION", "HOME"}
        if os.name != "posix":
            raise ProviderError("native CLI review is qualified for POSIX launch only")
        values = {key: environ.get(root + key, "") for key in keys}
        if not all(values.values()):
            raise ProviderError(
                f"{backend} needs an explicit operator binding: "
                f"{root}EXECUTABLE, SHA256, VERSION and HOME"
            )
        if not re.fullmatch(
            r"[0-9a-f]{64}", values["SHA256"]
        ) or not _VERSION.fullmatch(values["VERSION"]):
            raise ProviderError(
                "native CLI requires a pinned executable digest and version"
            )
        executable, home = Path(values["EXECUTABLE"]), Path(values["HOME"])
        if not executable.is_absolute() or not home.is_absolute():
            raise ProviderError("native CLI binding paths must be absolute")
        try:
            executable, home = (
                executable.resolve(strict=True),
                home.resolve(strict=True),
            )
            if (
                not executable.is_file()
                or not os.access(executable, os.X_OK)
                or not home.is_dir()
                or home == Path.home().resolve()
                or home.parent == home
            ):
                raise ValueError
        except (OSError, RuntimeError, ValueError) as exc:
            raise ProviderError(
                "native CLI requires an isolated operator login home"
            ) from exc
        return cls(executable, values["SHA256"], values["VERSION"], home)

    @classmethod
    def preview(cls, backend: str, environ: Mapping[str, str]) -> str:
        """Describe a host binding without invoking a command or a model."""
        try:
            cls.from_environment(backend, environ)
        except ProviderError:
            return "not-configured-or-unavailable"
        return "configured-not-probed"

    def _policy_env_digest(self) -> str:
        # Pure in-memory identity: never touch profile files during identity
        # construction, and stay stable across routine credential refreshes.
        digest = sha256()
        for key in (
            "GEMINI_CLI_SYSTEM_SETTINGS_PATH",
            "GEMINI_CLI_SYSTEM_DEFAULTS_PATH",
        ):
            configured = os.environ.get(key)
            digest.update(f"|{key}=".encode("ascii"))
            if configured:
                digest.update(sha256(os.fsencode(configured)).digest())
        return digest.hexdigest()

    def identity(self) -> dict[str, str]:
        return {
            "executable_sha256": self.sha256,
            "version": self.version,
            "home_binding_sha256": sha256(os.fsencode(self.home)).hexdigest(),
            "executable_path_sha256": sha256(os.fsencode(self.executable)).hexdigest(),
            "operator_context_sha256": self._policy_env_digest(),
        }

    def route_identity(self, backend: str, effort: str | None) -> str:
        identity = self.identity()
        return (
            f"{native_cli_endpoint(backend)}/{self.version}/{self.sha256}/"
            f"{identity['home_binding_sha256']}/{effort or 'unreported'}/"
            f"{identity['executable_path_sha256']}/"
            f"{identity['operator_context_sha256']}"
        )

    def environment(self, directory: Path, backend: str) -> dict[str, str]:
        values = {
            "HOME": str(self.home),
            "PATH": os.pathsep.join((str(self.executable.parent), os.defpath)),
            "CI": "1",
            "TMPDIR": str(directory),
            "XDG_CACHE_HOME": str(directory / "cache"),
        }
        if backend == "codex":
            values["CODEX_HOME"] = str(self.home / ".codex")
        elif backend == "gemini-cli":
            values["GEMINI_CLI_HOME"] = str(self.home)
            # Inherit an existing administrator policy reference, never
            # replace it with a generated settings file.
            for key in (
                "GEMINI_CLI_SYSTEM_SETTINGS_PATH",
                "GEMINI_CLI_SYSTEM_DEFAULTS_PATH",
            ):
                if configured := os.environ.get(key):
                    values[key] = configured
        return values

    def check_digest(self, deadline: float) -> None:
        if deadline <= monotonic():
            raise ProviderError("native CLI time allowance was exhausted")
        operands = (
            os.fspath(self.executable),
            self.sha256,
            str(_MAX_EXECUTABLE_BYTES),
            str(_DIGEST_CHUNK_BYTES),
            repr(deadline),
        )
        command: tuple[str, ...]
        if getattr(sys, "frozen", False):
            command = (sys.executable, _DIGEST_WORKER_SWITCH, *operands)
        else:
            command = (
                sys.executable,
                "-I",
                "-c",
                _DIGEST_PYTHON_BOOT,
                os.fspath(Path(__file__).parents[2]),
                *operands,
            )
        try:
            verifier = subprocess.Popen(
                command,
                env={"PATH": os.defpath},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError as exc:
            raise ProviderError("native CLI executable is unavailable") from exc
        try:
            code = verifier.wait(timeout=max(0.0, deadline - monotonic()))
        except subprocess.TimeoutExpired:
            raise ProviderError("native CLI time allowance was exhausted")
        finally:
            if verifier.returncode is None:
                verifier.kill()
                # A kernel-stalled read may defer SIGKILL. Keep an owned
                # waiter until it exits without holding the review caller.
                reaper = Thread(
                    target=verifier.wait,
                    name="review-sensei-native-digest-reaper",
                    daemon=True,
                )
                reaper.start()
                remaining = deadline - monotonic()
                if remaining > 0:
                    reaper.join(timeout=min(0.2, remaining))
        if code == 0:
            return
        if code == 1:
            raise ProviderError(
                "native CLI executable does not match the pinned digest"
            )
        if code == 2:
            raise ProviderError("native CLI executable exceeded its size limit")
        if code == 4:
            raise ProviderError("native CLI time allowance was exhausted")
        raise ProviderError("native CLI executable is unavailable")


def _has_live_group_children(leader_pid: int, deadline: float) -> bool:
    """Check whether another process shares leader_pid's PGID while unreaped."""
    if deadline <= monotonic():
        raise subprocess.TimeoutExpired("group-check", 0)
    proc_root = Path("/proc")
    if proc_root.is_dir():
        for entry in proc_root.iterdir():
            if deadline <= monotonic():
                raise subprocess.TimeoutExpired("group-check", 0)
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid == leader_pid:
                continue
            try:
                stat_text = (entry / "stat").read_text(
                    encoding="ascii", errors="ignore"
                )
                after_comm = stat_text.rsplit(")", 1)[1].split()
                if len(after_comm) > 2 and int(after_comm[2]) == leader_pid:
                    return True
            except (OSError, ValueError, IndexError):
                continue
        if deadline <= monotonic():
            raise subprocess.TimeoutExpired("group-check", 0)
        return False
    ps_bin = "/bin/ps" if os.path.exists("/bin/ps") else "ps"
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired(ps_bin, 0)
    try:
        result = subprocess.run(
            (ps_bin, "-o", "pid=", "-g", str(leader_pid)),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=max(0.05, min(2.0, remaining)),
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise
    except (OSError, subprocess.SubprocessError):
        return True
    if deadline <= monotonic():
        raise subprocess.TimeoutExpired(ps_bin, 0)
    if result.returncode != 0:
        return True
    for token in result.stdout.split():
        try:
            if int(token) != leader_pid:
                return True
        except ValueError:
            continue
    return False


def _group_snapshot(leader_pid: int, deadline: float) -> tuple[bool, bool]:
    """Return (leader_exited, has_other_live_members) without reaping leader_pid."""
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired("ps", 0)
    ps_bin = "/bin/ps" if os.path.exists("/bin/ps") else "ps"
    try:
        result = subprocess.run(
            (ps_bin, "-o", "pid=,stat=", "-g", str(leader_pid)),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=max(0.05, min(2.0, remaining)),
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise
    except (OSError, subprocess.SubprocessError):
        return (False, True)
    leader_exited = False
    other_live = False
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            pid = int(parts[0])
        except ValueError:
            continue
        stat_flag = parts[1]
        if pid == leader_pid:
            if stat_flag.startswith("Z"):
                leader_exited = True
        elif not stat_flag.startswith("Z"):
            other_live = True
    return (leader_exited, other_live)


def _wait_leader_unreaped(
    process: subprocess.Popen[bytes], deadline: float
) -> tuple[int | None, bool]:
    """Wait for leader exit without reaping so its PGID stays reserved.

    Returns (exit_code_or_none_if_not_yet_reaped, has_other_live_members).
    """
    from time import sleep

    if hasattr(os, "waitid") and hasattr(os, "WNOWAIT"):
        while True:
            if deadline <= monotonic():
                raise subprocess.TimeoutExpired(process.args, 0)
            info = os.waitid(
                os.P_PID, process.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG
            )
            if info is not None:
                code = (
                    info.si_status
                    if info.si_code == os.CLD_EXITED
                    else (-info.si_status if info.si_status > 0 else -1)
                )
                return (code, _has_live_group_children(process.pid, deadline))
            sleep(min(0.01, max(0.0, deadline - monotonic())))
    while True:
        if deadline <= monotonic():
            raise subprocess.TimeoutExpired(process.args, 0)
        leader_exited, other_live = _group_snapshot(process.pid, deadline)
        if leader_exited:
            return (None, other_live)
        sleep(min(0.02, max(0.0, deadline - monotonic())))


def _bounded_reap(
    process: subprocess.Popen[bytes], *, deadline: float | None = None
) -> int | None:
    """Reap a stopped process without holding the caller past the remaining deadline."""
    if process.returncode is not None:
        return process.returncode
    wait_timeout = (
        0.2 if deadline is None else max(0.0, min(0.2, deadline - monotonic()))
    )
    if wait_timeout > 0:
        try:
            return process.wait(timeout=wait_timeout)
        except (OSError, subprocess.TimeoutExpired):
            pass
    reaper = Thread(
        target=process.wait,
        name="review-sensei-native-cli-reaper",
        daemon=True,
    )
    reaper.start()
    join_timeout = (
        0.2 if deadline is None else max(0.0, min(0.2, deadline - monotonic()))
    )
    if join_timeout > 0:
        reaper.join(timeout=join_timeout)
    return process.returncode


def _is_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _inside_git_checkout(path: Path) -> bool:
    return any((ancestor / ".git").exists() for ancestor in (path, *path.parents))


def _isolated_temp_root() -> tuple[Path, Path, Path]:
    """Return (temp_root, cwd_resolved, repo_root) with temp_root outside any repo."""
    cwd_resolved = Path.cwd().resolve()
    repo_root = cwd_resolved
    for candidate_root in (cwd_resolved, *cwd_resolved.parents):
        if (candidate_root / ".git").exists():
            repo_root = candidate_root
            break
    candidate = Path(gettempdir()).resolve()
    if (
        _is_within(candidate, repo_root)
        or _is_within(candidate, cwd_resolved)
        or _inside_git_checkout(candidate)
    ):
        fallback = Path("/tmp").resolve()
        if (
            fallback.is_dir()
            and not _is_within(fallback, repo_root)
            and not _is_within(fallback, cwd_resolved)
            and not _inside_git_checkout(fallback)
        ):
            return fallback, cwd_resolved, repo_root
        raise ProviderError(
            "native CLI temporary workspace must lie outside the reviewed repository"
        )
    return candidate, cwd_resolved, repo_root


def _execute(
    args: tuple[str, ...],
    *,
    body: bytes,
    deadline: float,
    maximum: int,
    directory: Path,
    environment: dict[str, str],
) -> bytes:
    """Drain and cap the process streams concurrently, then stop group before reap."""
    if deadline <= monotonic():
        raise ProviderError("native CLI time allowance was exhausted")
    if body and require_provider_send_authorized():
        now = monotonic()
        deadline = now + bound_send_timeout(deadline - now)
    try:
        process = subprocess.Popen(
            args,
            cwd=directory,
            env=environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as exc:
        raise ProviderError("native CLI could not start") from exc
    assert process.stdin is not None and process.stdout is not None
    buffer = bytearray()
    offset = 0
    group_cleaned = False
    try:
        if body:
            # The model process was authorized immediately before launch.
            mark_provider_sent(preauthorized=True)
        with selectors.DefaultSelector() as selector:
            os.set_blocking(process.stdout.fileno(), False)
            selector.register(process.stdout, selectors.EVENT_READ)
            if body:
                os.set_blocking(process.stdin.fileno(), False)
                selector.register(process.stdin, selectors.EVENT_WRITE)
            else:
                process.stdin.close()
            while selector.get_map():
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise ProviderError("native CLI time allowance was exhausted")
                for selected, events in selector.select(remaining):
                    if events & selectors.EVENT_WRITE:
                        try:
                            offset += os.write(
                                selected.fd, memoryview(body)[offset : offset + 65536]
                            )
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            offset = -1
                        if offset == len(body) or offset < 0:
                            selector.unregister(process.stdin)
                            process.stdin.close()
                    else:
                        try:
                            chunk = os.read(
                                selected.fd, min(maximum - len(buffer) + 1, 65536)
                            )
                        except BlockingIOError:
                            continue
                        if not chunk:
                            selector.unregister(process.stdout)
                        elif len(buffer) + len(chunk) > maximum:
                            raise ProviderError(
                                "native CLI exceeded the response envelope"
                            )
                        else:
                            buffer.extend(chunk)
            code, has_children = _wait_leader_unreaped(process, deadline)
            if has_children:
                # Signal descendants while the unreaped leader still reserves PGID.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                group_cleaned = True
                if code is None:
                    code = _bounded_reap(process, deadline=deadline)
                if code != 0 or offset != len(body):
                    raise ProviderError(
                        "native CLI did not complete the admitted invocation"
                    )
                raise ProviderError(
                    "native CLI exited before its child processes stopped"
                )
            group_cleaned = True
            if code is None:
                code = _bounded_reap(process, deadline=deadline)
            if code != 0 or offset != len(body):
                raise ProviderError(
                    "native CLI did not complete the admitted invocation"
                )
            if deadline <= monotonic():
                raise ProviderError("native CLI time allowance was exhausted")
            return bytes(buffer)
    except subprocess.TimeoutExpired as exc:
        raise ProviderError("native CLI time allowance was exhausted") from exc
    finally:
        if not group_cleaned and process.returncode is None:
            # Leader has not been reaped yet, so its numeric PGID cannot be reused.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        _bounded_reap(process, deadline=deadline)
        process.stdin.close()
        process.stdout.close()


def _events(raw: bytes) -> list[dict[str, Any]]:
    try:
        result = [strict_json(line) for line in raw.decode("utf-8").split("\n") if line]
    except (UnicodeError, ReviewInputError) as exc:
        raise ProviderError("invalid native CLI event stream") from exc
    if not result or not all(isinstance(item, dict) for item in result):
        raise ProviderError("invalid native CLI event stream")
    return cast(list[dict[str, Any]], result)


@dataclass(frozen=True)
class _Completion:
    text: str
    observed_model: str | None = None
    usage: ProviderTokenUsage | None = None


def _usage(value: object) -> ProviderTokenUsage | None:
    if not isinstance(value, dict):
        return None
    return normalize_usage(
        prompt=value.get("input_tokens"),
        output=value.get("output_tokens"),
        total=value.get("total_tokens"),
        cached=value.get("cached_input_tokens"),
        reasoning=value.get("reasoning_output_tokens"),
        reasoning_in_completion=True,
    )


def _codex_completion(events: list[dict[str, Any]], model: str) -> _Completion:
    started = False
    message: str | None = None
    for index, event in enumerate(events):
        kind = event.get("type")
        if not isinstance(kind, str):
            break
        if kind == "thread.started" and index == 0:
            continue
        if kind == "turn.started" and not started and message is None:
            if event.get("model") not in (None, model):
                break
            started = True
            continue
        if started and kind in {"item.started", "item.updated", "item.completed"}:
            item = event.get("item")
            if not isinstance(item, dict):
                break
            if item.get("type") == "reasoning":
                continue
            if item.get("type") != "agent_message" or message is not None:
                break
            if kind == "item.completed":
                text = item.get("text")
                if not isinstance(text, str) or not text.strip():
                    break
                message = text
            continue
        if (
            kind == "turn.completed"
            and started
            and message is not None
            and index == len(events) - 1
            and event.get("model") in (None, model)
        ):
            reported = event.get("model")
            return _Completion(message, reported, _usage(event.get("usage")))
        break
    raise ProviderError("Codex did not return a single completed text-only turn")


def _gemini_completion(events: list[dict[str, Any]], model: str) -> _Completion:
    if events[0].get("type") != "init" or events[0].get("model") != model:
        raise ProviderError("Gemini CLI selected a different or unknown model")
    chunks: list[str] = []
    for index, event in enumerate(events[1:], start=1):
        kind = event.get("type")
        if kind == "message" and event.get("role") == "user" and not chunks:
            continue
        if kind == "message" and event.get("role") == "assistant":
            text = event.get("content")
            if not isinstance(text, str):
                break
            chunks.append(text)
            continue
        if (
            kind == "result"
            and event.get("status") == "success"
            and index == len(events) - 1
            and "".join(chunks).strip()
        ):
            stats = event.get("stats")
            if isinstance(stats, dict) and (
                stats.get("tool_calls", 0) != 0
                or stats.get("models") is not None
                and not isinstance(stats["models"], dict)
            ):
                break
            # Init reports the planned route. Aggregate stats can include
            # utility models, so only terminal attribution binds the result.
            usage = None
            if isinstance(stats, dict):
                usage = normalize_usage(
                    prompt=stats.get("input_tokens"),
                    output=stats.get("output_tokens"),
                    total=stats.get("total_tokens"),
                    cached=stats.get("cached", stats.get("cached_input_tokens")),
                )
            if event.get("model") != model:
                if usage is not None:
                    report_provider_usage(tokens=usage)
                if event.get("model") is None:
                    raise ProviderError("Gemini CLI did not attest the primary model")
                raise ProviderError("Gemini CLI completed with a different model")
            return _Completion("".join(chunks), model, usage)
        break
    raise ProviderError("Gemini CLI did not return a single completed text-only turn")


_MUSE_BOOKKEEPING = frozenset(
    {
        "runtime.command.accepted",
        "session.run.linked",
        "turn.input.user",
        "run.lifecycle.started",
        "task.stream.linked",
        "run.output.delta",
    }
)


def _muse_completion(events: list[dict[str, Any]], model: str) -> _Completion:
    model_tasks: set[str] = set()
    completed_tasks: set[str] = set()
    for index, event in enumerate(events):
        kind, payload = event.get("payload_type"), event.get("payload")
        if not isinstance(kind, str) or not isinstance(payload, dict):
            break
        if kind in _MUSE_BOOKKEEPING:
            continue
        if kind.startswith("task.lifecycle."):
            task, record = payload.get("task_id"), payload.get("event")
            if not isinstance(task, str) or not isinstance(record, dict):
                break
            if kind == "task.lifecycle.proposed":
                task_kind = record.get("task_kind")
                if (
                    model_tasks
                    or not isinstance(task_kind, str)
                    or not task_kind.startswith("model.")
                ):
                    break
                model_tasks.add(task)
            elif task not in model_tasks or task in completed_tasks:
                break
            elif kind == "task.lifecycle.side_effect_intent":
                operation = record.get("operation")
                if not isinstance(operation, str) or not operation.startswith("model."):
                    break
            elif kind == "task.lifecycle.completed":
                completed_tasks.add(task)
            elif kind not in {
                "task.lifecycle.accepted",
                "task.lifecycle.scheduled",
                "task.lifecycle.started",
            }:
                break
            continue
        if (
            kind == "run.terminal.completed"
            and payload.get("terminal") == "completed"
            and len(model_tasks) == 1
            and completed_tasks == model_tasks
            and index == len(events) - 1
        ):
            body, observed = payload.get("text"), payload.get("model")
            if isinstance(body, str) and body.strip() and observed in (None, model):
                return _Completion(body, observed, _usage(payload.get("usage")))
        break
    raise ProviderError("Muse did not return a single completed text-only turn")


class NativeCLIProvider:
    """Own the process transport; the engine still validates all review JSON."""

    model: str | None

    def __init__(
        self,
        *,
        name: str,
        model: str,
        reasoning_effort: str | None,
        timeout_seconds: float,
        binding: NativeCLIBinding,
        stage_limits: StageLimits = StageLimits(),
    ) -> None:
        self.name = name
        self.model = model
        self._bound_model = model
        self.reasoning_effort = native_cli_effort(name, model, reasoning_effort, {})
        self.binding = binding
        self.timeout_seconds = timeout_seconds
        self.stage_limits = stage_limits
        self.allow_model_override = False
        self.allow_automatic_retry = False
        self.completion_contract = "standalone-native-cli-text/1"
        self.endpoint = binding.route_identity(name, self.reasoning_effort)

    def _arguments(self) -> tuple[str, ...]:
        cmd = str(self.binding.executable)
        if self.name == "codex":
            return (
                cmd,
                "--no-daemon",
                "--ask-for-approval",
                "never",
                "exec",
                "--json",
                "--ephemeral",
                "--ignore-user-config",
                "--ignore-rules",
                "--sandbox",
                "read-only",
                "--skip-git-repo-check",
                "--disable",
                "shell_tool",
                "--disable",
                "plugins",
                "-c",
                'web_search="disabled"',
                "-c",
                'model_provider="openai"',
                "-c",
                f'model_reasoning_effort="{self.reasoning_effort}"',
                "--model",
                self._bound_model,
                "-",
            )
        if self.name == "gemini-cli":
            return (
                cmd,
                "--output-format",
                "stream-json",
                "--approval-mode",
                "default",
                "--sandbox",
                "--model",
                self._bound_model,
                "--prompt",
                "Return the review JSON requested in stdin. Do not use tools.",
            )
        assert self.name == "muse-cli"
        assert self.reasoning_effort is not None
        return (
            cmd,
            "exec",
            "--provider",
            "meta",
            "--preset",
            "empty",
            "--json",
            "--disable-shell",
            "--disable-write",
            "--disable-web-tools",
            "--disable-reminders",
            "--disable-request-user-input",
            "--no-foreign-personal-context",
            "--no-session-log",
            "--approval-mode",
            "never",
            "--approval-judge",
            "off",
            "--max-model-steps",
            "1",
            "--model",
            self._bound_model,
            "--reasoning-effort",
            self.reasoning_effort,
            "--prompt-file",
            "/dev/stdin",
        )

    def encode_request(self, request: ProviderRequest) -> EncodedRequest:
        if (
            self.model != self._bound_model
            or request.model not in (None, self._bound_model)
            or request.max_output_tokens is not None
        ):
            raise ProviderError(
                "native CLI cannot override model or enforce an HTTP token cap"
            )
        return EncodedRequest(
            self.name, self.model, self.endpoint, request.prompt.encode("utf-8")
        )

    @observes_provider_transport
    @primary_adapter
    def complete(self, request: ProviderRequest) -> ProviderResponse:
        body, timeout = consume_transport(
            self.encode_request(request),
            bounded_transport_timeout(
                self.timeout_seconds, request.timeout_seconds, label=self.name
            ),
        )
        deadline = monotonic() + timeout
        self.binding.check_digest(deadline)
        temp_root, cwd_resolved, repo_root = _isolated_temp_root()
        with TemporaryDirectory(
            prefix="review-sensei-cli-", dir=str(temp_root)
        ) as directory:
            cwd = Path(directory).resolve(strict=True)
            if _is_within(cwd, repo_root) or _is_within(cwd, cwd_resolved):
                raise ProviderError(
                    "native CLI temporary workspace must lie outside the reviewed repository"
                )
            if _inside_git_checkout(cwd):
                raise ProviderError(
                    "native CLI temporary workspace must lie outside any git checkout"
                )
            env = self.binding.environment(cwd, self.name)
            version = (
                _execute(
                    (str(self.binding.executable), "--version"),
                    body=b"",
                    deadline=deadline,
                    maximum=1024,
                    directory=cwd,
                    environment=env,
                )
                .decode("ascii", errors="replace")
                .strip()
            )
            versions = {
                "codex": f"codex-cli {self.binding.version}",
                "gemini-cli": self.binding.version,
                "muse-cli": f"Muse Code {self.binding.version}",
            }
            expected = versions[self.name]
            if version != expected and not (
                self.name == "muse-cli"
                and re.fullmatch(re.escape(expected) + r" \([A-Za-z0-9.-]+\)", version)
            ):
                raise ProviderError(
                    "native CLI version does not match its operator binding"
                )
            raw = _execute(
                self._arguments(),
                body=body,
                deadline=deadline,
                maximum=request.max_response_bytes + len(body) + _MAX_EVENT_FRAMING,
                directory=cwd,
                environment=env,
            )
            if raw:
                mark_provider_response_received()
        decode = {
            "codex": _codex_completion,
            "gemini-cli": _gemini_completion,
            "muse-cli": _muse_completion,
        }[self.name]
        completion = decode(_events(raw), self._bound_model)
        if len(completion.text.encode("utf-8")) > request.max_response_bytes:
            report_provider_usage(
                model=completion.observed_model, tokens=completion.usage
            )
            raise ProviderError("native CLI review answer exceeded its response limit")
        return ProviderResponse(
            text=completion.text,
            provider=self.name,
            model=completion.observed_model,
            observed_model=completion.observed_model,
            token_usage=completion.usage,
            limits=request.limits,
            finish_reason="stop",
        )
