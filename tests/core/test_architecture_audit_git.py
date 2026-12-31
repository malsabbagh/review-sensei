"""Exercise the audit Git stream and deadline with real offline child processes."""

import os
import signal
import subprocess
import sys
import time
from unittest.mock import Mock

import pytest

from review_sensei.architecture_audit import git as git_io


@pytest.fixture
def child_processes(monkeypatch):
    children = []
    original = subprocess.Popen

    def capture(*args, **kwargs):
        child = original(*args, **kwargs)
        children.append(child)
        return child

    monkeypatch.setattr(git_io, "git_executable", lambda: sys.executable)
    monkeypatch.setattr(git_io.subprocess, "Popen", capture)
    return children


@pytest.mark.parametrize("data", [b"", b"first\x00second\xff"])
def test_binary_output_at_limit_needs_no_temporary_file(
    tmp_path, monkeypatch, child_processes, data
):
    def refuse_temporary_file():
        pytest.fail("an output-only Git call must not write temporary files")

    monkeypatch.setattr(git_io.tempfile, "TemporaryFile", refuse_temporary_file)
    command = f"import sys; sys.stdout.buffer.write({data!r})"
    assert git_io.git(tmp_path, "-I", "-B", "-c", command, limit=len(data)) == data
    assert child_processes[0].returncode == 0


def test_batch_input_and_output_can_both_exceed_a_pipe_buffer(
    tmp_path, child_processes
):
    data = b"a" * (128 * 1024)
    command = (
        "import sys; sys.stdout.buffer.write(b'X' * 131072); sys.stdout.buffer.flush(); "
        "sys.stdout.buffer.write(sys.stdin.buffer.read())"
    )
    expected = b"X" * len(data) + data
    assert (
        git_io.git(tmp_path, "-I", "-B", "-c", command, data=data, limit=len(expected))
        == expected
    )
    assert child_processes[0].returncode == 0


@pytest.mark.parametrize(
    "group_signal_denied",
    [
        False,
        pytest.param(
            True,
            marks=pytest.mark.skipif(os.name != "posix", reason="POSIX process group"),
        ),
    ],
)
def test_overflow_terminates_and_reaps_before_normal_exit(
    tmp_path, monkeypatch, child_processes, group_signal_denied
):
    if group_signal_denied:
        kill_group = Mock(side_effect=PermissionError("group signal denied"))
        monkeypatch.setattr(git_io.os, "killpg", kill_group)
    command = "import sys,time; sys.stdout.buffer.write(b'x' * 65536); sys.stdout.buffer.flush(); time.sleep(10)"
    with pytest.raises(git_io.GitOutputLimit, match="^Git inventory over limit$"):
        git_io.git(tmp_path, "-I", "-B", "-c", command, limit=31)
    (child,) = child_processes
    assert child.returncode not in (None, 0)
    assert child.stdout is not None and child.stdout.closed
    if group_signal_denied:
        kill_group.assert_called_once_with(child.pid, signal.SIGKILL)


@pytest.mark.parametrize("before_wait", ["", "import os; os.close(1); "])
def test_deadline_reaps_silent_and_early_eof_children(
    tmp_path, monkeypatch, child_processes, before_wait
):
    monkeypatch.setattr(git_io, "_GIT_TIMEOUT", 0.35)
    with pytest.raises(ValueError, match="^Git object unavailable$"):
        git_io.git(
            tmp_path, "-I", "-B", "-c", before_wait + "import time; time.sleep(10)"
        )
    (child,) = child_processes
    assert child.returncode not in (None, 0)
    assert child.stdout is not None and child.stdout.closed


def test_nonzero_exit_keeps_safe_failure(tmp_path, child_processes):
    command = "import sys; print('fixture output'); print('fixture detail', file=sys.stderr); sys.exit(7)"
    with pytest.raises(ValueError, match="^Git object unavailable$"):
        git_io.git(tmp_path, "-I", "-B", "-c", command)
    assert child_processes[0].returncode == 7


def test_deadline_when_exited_git_leaves_stdout_inherited(
    tmp_path, monkeypatch, child_processes
):
    monkeypatch.setattr(git_io, "_GIT_TIMEOUT", 1.25)
    if os.name == "posix":
        kill_group = Mock(wraps=os.killpg)
        monkeypatch.setattr(git_io.os, "killpg", kill_group)
    closed = tmp_path / "pipe-closed"
    # The inherited writer lives well past the deadline and exits on a broken
    # pipe, including on Windows where the caller closes the read handle.
    writer = (
        "import os, time\n"
        "from pathlib import Path\n"
        "for _ in range(160):\n"
        "    time.sleep(0.025)\n"
        "    try:\n"
        "        os.write(1, b'x')\n"
        "    except OSError:\n"
        f"        Path({str(closed)!r}).touch()\n"
        "        break\n"
    )
    command = (
        "import subprocess, sys; "
        f"subprocess.Popen([sys.executable, '-I', '-B', '-c', {writer!r}])"
    )
    started = time.monotonic()
    with pytest.raises(ValueError, match="^Git object unavailable$"):
        git_io.git(tmp_path, "-I", "-B", "-c", command)
    assert time.monotonic() - started < 3.0
    (child,) = child_processes
    assert child.returncode == 0
    assert child.stdout is not None and child.stdout.closed
    if os.name == "posix":
        kill_group.assert_called_once_with(child.pid, signal.SIGKILL)
    else:
        end = time.monotonic() + 1.0
        while not closed.exists() and time.monotonic() < end:
            time.sleep(0.025)
        assert closed.is_file()
