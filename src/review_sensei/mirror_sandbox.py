"""Local container boundary for deterministic mirror generators."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path, PurePosixPath
from typing import Collection, Sequence

# Use the same immutable Python runtime as the native Linux build.
MIRROR_SANDBOX_IMAGE = (
    "public.ecr.aws/docker/library/python:3.11-bookworm"
    "@sha256:b99029c95d3d37fb1e4e76d287f7984373dca77c665885986e31b2c95260c13c"
)
_MIRROR_SANDBOX_IMAGES = (
    MIRROR_SANDBOX_IMAGE,
    MIRROR_SANDBOX_IMAGE.replace(
        "public.ecr.aws/docker/library/", "docker.io/library/", 1
    ),
)
_POLICY_MOUNT = "/generator"
_PINNED_PYTHON = "/usr/local/bin/python3"
_MANAGEMENT_TIMEOUT = 15
_MIN_DOCKER_MAJOR = 24
_PYTHON_COMMANDS = frozenset(
    {
        "python",
        "python3",
        "python3.11",
        "/usr/bin/python3",
        _PINNED_PYTHON,
        sys.executable,
    }
)


# Start this in the pinned image with isolated Python imports. The native-ABI
# filter stacks with Docker's seccomp policy and remains active after exec.
_DENY_SOCKET_BOOTSTRAP = """\
import ctypes as c
import errno
import os
import sys

ALLOW = 0x7fff0000
DENY = 0x00050000 | errno.EPERM
KILL_PROCESS = 0x80000000
BAD_ARCHITECTURE = 2

seccomp = c.CDLL("libseccomp.so.2")
seccomp.seccomp_init.argtypes = [c.c_uint32]
seccomp.seccomp_init.restype = c.c_void_p
seccomp.seccomp_attr_set.argtypes = [c.c_void_p, c.c_int, c.c_uint32]
seccomp.seccomp_syscall_resolve_name.argtypes = [c.c_char_p]
seccomp.seccomp_rule_add.argtypes = [c.c_void_p, c.c_uint32, c.c_int, c.c_uint]
seccomp.seccomp_load.argtypes = [c.c_void_p]
seccomp.seccomp_release.argtypes = [c.c_void_p]
seccomp.seccomp_release.restype = None

policy = seccomp.seccomp_init(ALLOW)
if not policy or seccomp.seccomp_attr_set(policy, BAD_ARCHITECTURE, KILL_PROCESS):
    sys.exit(125)
for name in (b"socket", b"socketpair", b"socketcall", b"io_uring_setup", b"pidfd_getfd"):
    number = seccomp.seccomp_syscall_resolve_name(name)
    if number < 0 and name in (b"socket", b"socketpair"):
        sys.exit(125)
    if number >= 0 and seccomp.seccomp_rule_add(policy, DENY, number, 0):
        sys.exit(125)
if seccomp.seccomp_load(policy):
    sys.exit(125)
seccomp.seccomp_release(policy)
os.execv(sys.argv[1], sys.argv[1:])
"""


def sandbox_generator_command(
    command: Sequence[str], declared_files: Collection[str]
) -> tuple[str, ...] | None:
    """Resolve the entrypoint in the pinned image or the trusted policy tree."""
    executable, *arguments = command
    if executable in _PYTHON_COMMANDS:
        if not arguments or arguments[0].startswith("-"):
            return None
        script, *script_arguments = arguments
        script = script.removeprefix("./")
        if script not in declared_files:
            return None
        return (
            _PINNED_PYTHON,
            "-B",
            "-s",
            f"{_POLICY_MOUNT}/{script}",
            *script_arguments,
        )
    executable = executable.removeprefix("./")
    if executable not in declared_files:
        return None
    return (f"{_POLICY_MOUNT}/{executable}", *arguments)


def _docker_endpoint() -> Path | None:
    if sys.platform == "linux":
        return Path("/var/run/docker.sock")
    if sys.platform == "darwin":
        return Path.home() / ".docker" / "run" / "docker.sock"
    return None


def run_mirror_generator(
    command: Sequence[str],
    *,
    policy_dir: Path,
    work_dir: Path,
    timeout: int,
) -> str | None:
    """Run against two narrow mounts and return a closed diagnostic on failure."""
    try:
        socket_path = _docker_endpoint()
        docker = shutil.which("docker", path="/usr/local/bin:/usr/bin:/bin")
        policy_source, work_source = str(policy_dir.resolve()), str(work_dir.resolve())
        if (
            socket_path is None
            or not socket_path.is_socket()
            or docker is None
            or os.getuid() == 0
            or any(char in policy_source + work_source for char in ',"\r\n')
        ):
            return "generator-isolation-unavailable"
    except (OSError, RuntimeError):
        return "generator-isolation-unavailable"

    # An explicit local endpoint, empty client config and empty environment
    # keep runner context selection and credentials out of the Docker client.
    client = (
        docker,
        "--host",
        f"unix://{socket_path}",
        "--config",
        str(work_dir.parent / "docker-config"),
    )
    container = f"rs-mirror-{uuid.uuid4().hex}"

    def call(
        args: Sequence[str], deadline: int, *, stdout: int = subprocess.DEVNULL
    ) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            (*client, *args),
            cwd=work_dir.parent,
            env={},
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=subprocess.DEVNULL,
            timeout=deadline,
            check=False,
        )

    def remove_container() -> bool:
        try:
            result = call(
                ("container", "rm", "--force", "--volumes", container),
                _MANAGEMENT_TIMEOUT,
            )
            return result.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    try:
        info = call(
            (
                "info",
                "--format",
                "{{.OSType}} {{.Architecture}} {{.ServerVersion}} {{json .SecurityOptions}}",
            ),
            _MANAGEMENT_TIMEOUT,
            stdout=subprocess.PIPE,
        )
        if info.returncode:
            return "generator-isolation-unavailable"
        operating_system, architecture, version, options = info.stdout.decode().split(
            maxsplit=3
        )
        security_options = json.loads(options)
        if (
            operating_system != "linux"
            or architecture not in {"x86_64", "aarch64"}
            or int(version.split(".", 1)[0]) < _MIN_DOCKER_MAJOR
            or not isinstance(security_options, list)
            or "name=seccomp,profile=builtin" not in security_options
        ):
            return "generator-isolation-unavailable"
        image = next(
            (
                reference
                for reference in _MIRROR_SANDBOX_IMAGES
                if not call(
                    ("image", "inspect", reference), _MANAGEMENT_TIMEOUT
                ).returncode
            ),
            None,
        )
        if image is None:
            return "generator-isolation-unavailable"
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return "generator-isolation-unavailable"

    python_path = _POLICY_MOUNT
    if command[0] == _PINNED_PYTHON:
        script_dir = PurePosixPath(command[3]).parent.as_posix()
        if ":" in script_dir:
            return "trusted-generator-unavailable"
        python_path = f"{script_dir}:{_POLICY_MOUNT}"
    create = (
        "container",
        "create",
        "--name",
        container,
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--ipc=none",
        "--pids-limit=64",
        "--memory=512m",
        "--memory-swap=512m",
        "--log-driver=none",
        "--hostname=reviewsensei-mirror",
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=32m",
        "--mount",
        f"type=bind,src={policy_source},dst={_POLICY_MOUNT},readonly",
        "--mount",
        f"type=bind,src={work_source},dst=/work",
        "--workdir=/work",
        "--env=HOME=/tmp",
        "--env=LC_ALL=C.UTF-8",
        "--env=TZ=UTC",
        "--env=PYTHONHASHSEED=0",
        "--env=PYTHONSAFEPATH=1",
        f"--env=PYTHONPATH={python_path}",
        "--env=NO_COLOR=1",
        "--entrypoint",
        _PINNED_PYTHON,
        image,
        "-I",
        "-S",
        "-c",
        _DENY_SOCKET_BOOTSTRAP,
        *command,
    )
    created = False
    result: str | None
    try:
        if call(create, _MANAGEMENT_TIMEOUT).returncode != 0:
            return "generator-isolation-unavailable"
        created = True
        start = call(("container", "start", "--attach", container), timeout)
        if start.returncode == 125:
            result = "generator-isolation-unavailable"
        else:
            result = None if start.returncode == 0 else "generator-failed"
    except subprocess.TimeoutExpired:
        result = "generator-timeout" if created else "generator-isolation-unavailable"
    except OSError:
        result = "generator-error" if created else "generator-isolation-unavailable"
    finally:
        stopped = remove_container()
    # Consume output only after the daemon confirms all processes stopped.
    return result if stopped else "generator-cleanup-unconfirmed"
