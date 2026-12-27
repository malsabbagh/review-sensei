"""Bounded trusted checkout inputs for hosted ReviewSensei routing."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path

from review_sensei.configuration import (
    CATEGORIES_DIRECTORY_NAME,
    CONVENTIONAL_DIRECTORY_NAME,
    DEFAULT_CONFIG_FILENAME,
    STAGE_OVERLAYS_DIRECTORY_NAME,
    STAGES_DIRECTORY_NAME,
    ProductConfiguration,
    default_configuration,
    parse_configuration_text,
    with_shared_routing,
)
from review_sensei.errors import ReviewInputError
from review_sensei.llm_routing import SHARED_ROUTING_FILENAME
from review_sensei.stages import (
    MAX_CATEGORY_FILE_BYTES,
    MAX_CATEGORY_FILES,
    MAX_STAGE_FILE_BYTES,
    MAX_STAGE_FILES,
)

from .v6_hosted_roles import _read_bounded_file, _read_policy

_FILES = (DEFAULT_CONFIG_FILENAME, SHARED_ROUTING_FILENAME)
_REGISTRIES = {
    f"{CONVENTIONAL_DIRECTORY_NAME}/{STAGES_DIRECTORY_NAME}/": (
        MAX_STAGE_FILES,
        MAX_STAGE_FILE_BYTES,
    ),
    f"{CONVENTIONAL_DIRECTORY_NAME}/{STAGE_OVERLAYS_DIRECTORY_NAME}/": (
        MAX_STAGE_FILES,
        MAX_STAGE_FILE_BYTES,
    ),
    f"{CONVENTIONAL_DIRECTORY_NAME}/{CATEGORIES_DIRECTORY_NAME}/": (
        MAX_CATEGORY_FILES,
        MAX_CATEGORY_FILE_BYTES,
    ),
}


def _blob_id(raw: bytes) -> bytes:
    return (
        hashlib.sha1(b"blob %d\0" % len(raw) + raw, usedforsecurity=False)
        .hexdigest()
        .encode()
    )


def _stage_blob_ids(root: Path) -> dict[str, bytes]:
    """Only the bounded, flat JSON inputs consumed by the trusted stage loader."""
    result: dict[str, bytes] = {}
    if (root / CONVENTIONAL_DIRECTORY_NAME).is_symlink():
        raise _invalid()
    for prefix, (count, size) in _REGISTRIES.items():
        directory = root / prefix
        if directory.is_symlink():
            raise _invalid()
        if not directory.exists():
            continue
        for index, path in enumerate(directory.glob("*.json")):
            if index >= count:
                raise _invalid()
            result[prefix + path.name] = _blob_id(_read_bounded_file(path, size))
    return result


def _invalid() -> ReviewInputError:
    return ReviewInputError(
        "Trusted routing policy is unavailable or changed",
        diagnostic="v6_untrusted_policy_root",
    )


def _verify_revision(root: Path, revision: str, documents: dict[str, bytes]) -> None:
    """Match both presence and exact Git blob bytes in the planner's checkout."""
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise _invalid()

    def git(*args: str) -> bytes:
        return subprocess.run(
            [
                "git",
                "--no-optional-locks",
                "--no-replace-objects",
                "-C",
                str(root),
                *args,
            ],
            env={
                "PATH": os.defpath,
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_NO_LAZY_FETCH": "1",
                "GIT_TERMINAL_PROMPT": "0",
            },
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=10,
        ).stdout

    try:
        if git("rev-parse", "--show-prefix", "HEAD").splitlines() != [
            b"",
            revision.encode(),
        ]:
            raise _invalid()
        entries = git("ls-tree", "-z", revision, "--", *_FILES, *_REGISTRIES).split(
            b"\0"
        )
        pinned: dict[str, bytes] = {}
        for entry in entries:
            if not entry:
                continue
            metadata, name = entry.split(b"\t", 1)
            relative = os.fsdecode(name)
            if relative not in _FILES and not relative.endswith(".json"):
                continue
            mode, kind, oid = metadata.split()
            if mode not in (b"100644", b"100755") or kind != b"blob":
                raise _invalid()
            pinned[relative] = oid
        actual = {name: _blob_id(raw) for name, raw in documents.items()}
        actual.update(_stage_blob_ids(root))
    except (OSError, ValueError, subprocess.SubprocessError):
        raise _invalid() from None
    if pinned != actual:
        raise _invalid()


def load_policy(root: Path, *, revision: str | None = None) -> ProductConfiguration:
    """Load routing at the trusted root and pin any custom stage registrations."""
    if root.is_symlink() or not root.is_dir():
        raise _invalid()
    root = root.resolve(strict=True)
    documents: dict[str, bytes] = {}
    for name in _FILES:
        try:
            (root / name).lstat()
        except FileNotFoundError:
            continue
        except OSError:
            raise _invalid() from None
        try:
            documents[name] = _read_policy(root, filename=name)
        except ReviewInputError:
            raise _invalid() from None
    if revision is not None:
        _verify_revision(root, revision, documents)
    native = documents.get(DEFAULT_CONFIG_FILENAME)
    shared = documents.get(SHARED_ROUTING_FILENAME)
    try:
        configuration = (
            default_configuration(root=root)
            if native is None
            else parse_configuration_text(
                native.decode("utf-8"),
                root=root,
                source=str(root / DEFAULT_CONFIG_FILENAME),
            )
        )
        if shared is not None:
            try:
                configuration = with_shared_routing(
                    configuration, shared.decode("utf-8")
                )
            except ReviewInputError:
                raise _invalid() from None
    except UnicodeError:
        raise _invalid() from None
    return configuration
