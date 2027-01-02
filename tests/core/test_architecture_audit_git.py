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


def _init_real_repo(path):
    path.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP"):
        if key in os.environ:
            env[key] = os.environ[key]

    def run(*args, cwd=path):
        return (
            subprocess.run(
                [git_io.git_executable(), *args],
                cwd=cwd,
                env=env,
                check=True,
                capture_output=True,
            )
            .stdout.decode("ascii")
            .strip()
        )

    run("init", "--template=", "-b", "main")
    (path / "sub").mkdir()
    (path / "sub" / "mod.py").write_text("value = 1\n", encoding="utf-8")
    run("add", "sub/mod.py")
    run(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-m",
        "init",
    )
    run(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "tag",
        "-a",
        "v1",
        "-m",
        "annotated",
    )
    return {
        "commit": run("rev-parse", "HEAD"),
        "tree": run("rev-parse", "HEAD^{tree}"),
        "blob": run("rev-parse", "HEAD:sub/mod.py"),
        "tag": run("rev-parse", "v1"),
        "run": run,
    }


def test_validate_roots_single_call_and_boundary_enforcement(tmp_path, monkeypatch):
    app = tmp_path / "app"
    meta = _init_real_repo(app)
    bare = tmp_path / "bare.git"
    meta["run"]("clone", "--bare", str(app), str(bare), cwd=tmp_path)
    worktree = tmp_path / "wt"
    meta["run"]("worktree", "add", "-b", "wt-branch", str(worktree))
    (worktree / "sub").mkdir(exist_ok=True)
    plain = tmp_path / "plain"
    plain.mkdir()
    missing = tmp_path / "does-not-exist"

    real_git = git_io.git
    calls = []

    def observe_git(root, *args, **kwargs):
        calls.append((root, args))
        return real_git(root, *args, **kwargs)

    monkeypatch.setattr(git_io, "git", observe_git)

    # Single rev-parse call per existing directory across bare, non-bare, and worktree roots.
    git_io.validate_roots(
        {"app": app, "bare": bare, "wt": worktree, "missing": missing}
    )
    assert len(calls) == 3
    assert all(args[0] == "rev-parse" for _, args in calls)

    # Reject bare subdir, non-bare subdir, worktree subdir, .git dir, .git/objects, and non-git dir.
    for label, bad_root in [
        ("bare_subdir", bare / "objects"),
        ("non_bare_subdir", app / "sub"),
        ("worktree_subdir", worktree / "sub"),
        ("dot_git", app / ".git"),
        ("dot_git_objects", app / ".git" / "objects"),
        ("plain_dir", plain),
    ]:
        with pytest.raises(ValueError, match="repository root"):
            git_io.validate_roots({label: bad_root})

    # Overlapping roots must fail before touching Git.
    calls.clear()
    for pair in (
        {"a": app, "b": app},
        {"a": app, "b": app / "sub"},
        {"a": app / "sub", "b": app},
    ):
        with pytest.raises(ValueError, match="overlapping repositories"):
            git_io.validate_roots(pair)
    assert calls == []


def test_entries_verifies_commit_and_tree_in_single_batch_check(tmp_path, monkeypatch):
    app = tmp_path / "app"
    meta = _init_real_repo(app)
    real_git = git_io.git
    calls = []

    def observe_git(root, *args, **kwargs):
        calls.append(args)
        return real_git(root, *args, **kwargs)

    monkeypatch.setattr(git_io, "git", observe_git)

    found = git_io.entries(app, meta["commit"], meta["tree"])
    assert found == {"sub/mod.py": ("100644", meta["blob"])}
    assert [args[:2] for args in calls] == [
        ("cat-file", "--batch-check"),
        ("ls-tree", "-rz"),
    ]

    with pytest.raises(ValueError, match="wrong tree"):
        git_io.entries(app, meta["commit"], "0" * 40)

    for non_commit in (meta["tree"], meta["blob"], meta["tag"]):
        with pytest.raises(ValueError, match="expected commit"):
            git_io.entries(app, non_commit, meta["tree"])


@pytest.mark.skipif(os.name != "posix", reason="POSIX pipe stdin fast path")
def test_small_stdin_uses_pipe_without_tempfile(tmp_path, monkeypatch, child_processes):
    def refuse_temporary_file():
        pytest.fail("small batch stdin should not create temporary files on POSIX")

    monkeypatch.setattr(git_io.tempfile, "TemporaryFile", refuse_temporary_file)
    data = b"small-payload\n"
    command = "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"
    assert git_io.git(tmp_path, "-I", "-B", "-c", command, data=data) == data
    assert child_processes[0].returncode == 0


def test_batch_blob_reader_reads_verified_blobs_and_reaps_on_abort(tmp_path):
    app = tmp_path / "app"
    meta = _init_real_repo(app)
    expected = (app / "sub" / "mod.py").read_bytes()

    with git_io._BatchBlobReader(app, ceiling=app.parent) as reader:
        blobs = reader.read(
            [meta["blob"]], expected_sizes={meta["blob"]: len(expected)}
        )
        assert blobs == {meta["blob"]: expected}
        assert reader._child is None

    # Aborting before calling read() must cleanly reap the pre-warmed child.
    with git_io._BatchBlobReader(app, ceiling=app.parent) as reader:
        child = reader._child
        assert child is not None
    assert child.returncode is not None
    assert child.stdout is not None and child.stdout.closed


def test_batch_blob_reader_fallback_enforces_ceiling_on_removed_dot_git(tmp_path):
    import shutil

    # Parent repo contains the same blob object; child is a nested repo.
    parent = tmp_path / "parent"
    parent_meta = _init_real_repo(parent)
    child = parent / "child"
    child_meta = _init_real_repo(child)
    assert child_meta["blob"] == parent_meta["blob"]
    expected = (child / "sub" / "mod.py").read_bytes()

    # Remove child/.git after initialization and force the _read_blob_chunks fallback.
    shutil.rmtree(child / ".git")
    reader = git_io._BatchBlobReader(child, ceiling=git_io._root_ceiling(child))
    with pytest.raises(ValueError, match="Git object unavailable"):
        reader.read(
            [child_meta["blob"]], expected_sizes={child_meta["blob"]: len(expected)}
        )


@pytest.mark.skipif(
    os.name != "posix", reason="POSIX supports embedded newlines in paths"
)
def test_validate_roots_handles_embedded_newline_in_repo_path(tmp_path):
    repo = tmp_path / "repo\nwith-newline"
    _init_real_repo(repo)
    git_io.validate_roots({"nl": repo})
    with pytest.raises(ValueError, match="repository root"):
        git_io.validate_roots({"nl": repo / "sub"})
