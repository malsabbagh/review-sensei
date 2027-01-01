"""Private preview evidence lives in a separate, operator-owned POSIX store."""

import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from review_sensei.autofix import private
from review_sensei.autofix.contract import canonical, parse_document
from review_sensei.errors import ReviewInputError

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX operator store")
KEY = bytes(range(32))


@pytest.fixture
def store(tmp_path):
    root = tmp_path.resolve() / "private"
    root.mkdir(mode=0o700)
    return root


def test_immutable_file_survives_conflicting_create(store):
    target = store / "intent"
    assert not private.exists(target)
    private.create(target, b"first")
    assert private.exists(target)
    assert stat.S_IMODE(target.stat().st_mode) == 0o400
    with pytest.raises(FileExistsError):
        private.create(target, b"different")
    assert private.read(target, maximum=5) == b"first"
    with pytest.raises(ReviewInputError, match="unsafe_file"):
        private.read(target, maximum=4)


def test_sync_failure_never_permits_replacement(store, monkeypatch):
    target = store / "partial"

    def interrupted(_):
        raise OSError("simulated loss of acknowledgement")

    with monkeypatch.context() as scoped:
        scoped.setattr(private.os, "fsync", interrupted)
        with pytest.raises(OSError, match="simulated"):
            private.create(target, b"incomplete")
    with pytest.raises(FileExistsError):
        private.create(target, b"retry")
    assert private.read(target) == b"incomplete"
    with pytest.raises(ReviewInputError):
        private.reopen(target, KEY)


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "directory", "shared"])
def test_private_reads_require_one_owner_and_one_regular_file(store, kind):
    target = store / "entry"
    source = store / "source"
    private.create(source, b"private")
    if kind == "symlink":
        target.symlink_to(source)
    elif kind == "hardlink":
        target.hardlink_to(source)
    elif kind == "fifo":
        os.mkfifo(target)
    elif kind == "directory":
        target.mkdir()
    else:
        private.create(target, b"public")
        target.chmod(0o644)
        assert private.read(target, private=False) == b"public"
    with pytest.raises(ReviewInputError, match="unsafe_file"):
        private.read(target)
    if kind == "hardlink":
        with pytest.raises(ReviewInputError, match="unsafe_file"):
            private.read(source, private=False)


@pytest.mark.parametrize(
    "kind,flag",
    [
        ("directory", stat.S_ISUID),
        ("directory", stat.S_ISGID),
        ("file", stat.S_ISUID),
        ("file", stat.S_ISGID),
        ("file", stat.S_ISVTX),
    ],
)
def test_private_store_rejects_special_mode_bits(store, monkeypatch, kind, flag):
    target = store / "journal"
    private.create(target, b"record")
    changed = store if kind == "directory" else target
    ordinary = Path.lstat

    def mode(path):
        info = ordinary(path)
        if path == changed:
            return os.stat_result((info.st_mode | flag, *info[1:]))
        return info

    # Simulate the reported mode without creating a privileged file or directory.
    monkeypatch.setattr(Path, "lstat", mode)
    with pytest.raises(ReviewInputError, match="unsafe_" + kind):
        private.read(target)
    assert private.read(target, private=False) == b"record"


def test_no_overlapping_controls_or_noncanonical_parent(store, monkeypatch):
    target = store / "record"
    private.create(target, b"record")
    alias = store.parent / "alias"
    alias.symlink_to(store, target_is_directory=True)
    for parent in (Path("relative"), store / "..", alias, target):
        with pytest.raises(ReviewInputError, match="unsafe_directory"):
            private.directory(parent)
    with pytest.raises(ReviewInputError, match="unsafe_directory"):
        private.create(alias / "substitute", b"bad")
    assert not (store / "substitute").exists()
    for left, right in ((target, store), (store, target), (store, store)):
        with pytest.raises(ReviewInputError, match="overlapping_controls"):
            private.separate(store.parent / "peer", left, right)
    private.separate(store, store.parent / "peer")
    store.chmod(0o750)
    with pytest.raises(ReviewInputError, match="unsafe_directory"):
        private.read(target)
    assert private.directory(store, private=False) == store
    store.chmod(0o700)
    monkeypatch.setattr(private.os, "getuid", lambda: -1)
    with pytest.raises(ReviewInputError, match="unsafe_directory"):
        private.directory(store)


@pytest.mark.parametrize("when", ["before-open", "after-open"])
def test_same_bytes_on_another_inode_are_rejected(store, monkeypatch, when):
    target, other = store / "record", store / "other"
    for path in (target, other):
        private.create(path, b"same")
    original_open = os.open

    def swapping_open(path, flags):
        assert path == target
        if when == "after-open":
            fd = original_open(path, flags)
        target.rename(store / "original")
        other.rename(target)
        return fd if when == "after-open" else original_open(path, flags)

    with monkeypatch.context() as scoped:
        scoped.setattr(private.os, "open", swapping_open)
        with pytest.raises(ReviewInputError, match="file_changed"):
            private.read(target)


def test_record_authenticates_canonical_bytes_and_key(store):
    body = {"phase": "verify", "request_sha256": "a" * 64}
    target = store / "phase"
    private.record(target, KEY, body)
    assert private.reopen(target, KEY) == body
    with pytest.raises(ReviewInputError, match="record_changed"):
        private.reopen(target, b"x" * 32)
    for bad in (b"", b"y" * 31, b"z" * 33):
        with pytest.raises(ReviewInputError, match="seal_key_invalid"):
            private.record(store / "invalid", bad, body)
    assert not (store / "invalid").exists()
    raw = private.read(target)
    obj = parse_document(raw)
    for i, data in enumerate(
        (
            raw + b"\n",
            canonical(obj | {"extra": None}),
            canonical(obj | {"body": None}),
            raw.replace(b"verify", b"submit"),
        )
    ):
        changed = store / f"changed-{i}"
        private.create(changed, data)
        with pytest.raises(ReviewInputError, match="record_changed"):
            private.reopen(changed, KEY)


def test_lock_blocks_another_writer_and_releases_after_failure(store):
    with pytest.raises(RuntimeError, match="interrupt"):
        with private.exclusive(store):
            with pytest.raises(ReviewInputError, match="operation_in_progress"):
                with private.exclusive(store):
                    pytest.fail("second writer admitted")
            raise RuntimeError("interrupt")
    with private.exclusive(store):
        assert not list(store.iterdir())


def test_lock_checks_directory_identity_after_acquisition(store, monkeypatch):
    import fcntl

    acquire = fcntl.flock

    def move(fd, flags):
        acquire(fd, flags)
        store.rename(store.parent / "previous")
        store.mkdir(mode=0o700)

    monkeypatch.setattr(fcntl, "flock", move)
    with pytest.raises(ReviewInputError, match="control_changed"):
        with private.exclusive(store):
            pytest.fail("lock on a replaced directory")


def test_unsupported_platform_does_not_degrade_to_unlocked(store, monkeypatch):
    monkeypatch.setattr(private, "os", SimpleNamespace(name="unsupported"))
    with pytest.raises(ReviewInputError, match="platform_unsupported"):
        with private.exclusive(store):
            pytest.fail("missing lock")


def test_post_write_check_rejects_a_different_file_after_directory_sync(
    store, monkeypatch
):
    target, other = store / "evidence", store / "other"
    private.create(other, b"other")
    sync = os.fsync

    def replace_after_sync(fd):
        sync(fd)
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            target.rename(store / "original")
            other.rename(target)

    monkeypatch.setattr(private.os, "fsync", replace_after_sync)
    with pytest.raises(ReviewInputError, match="file_changed"):
        private.create(target, b"first")
    assert private.read(target) == b"other"
    assert private.read(store / "original") == b"first"
