"""Check trusted, wheel-installed Python packages and invoke a closed Code CLI."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path

from ..errors import ReviewInputError
from . import private
from .admission import refuse
from .contract import MAX_DOCUMENT, Document, parse_document


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_build(site: Path, package: str, wheel: Path, expected: str) -> None:
    """Compare installed files to an independently pinned wheel, never extract it."""
    private.directory(site, private=False)
    if (site / package).is_symlink():
        refuse("installation_changed")
    # Keep both the reference and the installation outside the checkout.
    private.directory(wheel.parent, private=False)
    if wheel.is_symlink() or not wheel.is_file():
        refuse("untrusted_wheel")
    with wheel.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
            refuse("wheel_changed")
        stream.seek(0)
        with zipfile.ZipFile(stream) as archive:
            names = [
                name
                for name in archive.namelist()
                if name.startswith(package + "/") and not name.endswith("/")
            ]
            if not names or len(set(names)) != len(names):
                refuse("wheel_incompatible")
            observed = set()
            for path in (site / package).rglob("*"):
                if path.is_symlink():
                    refuse("installation_changed")
                if path.is_file() and "__pycache__" not in path.relative_to(site).parts:
                    observed.add(path.relative_to(site).as_posix())
            if set(names) != observed:
                refuse("installation_changed")
            for name in names:
                path = site / name
                if not path.is_file() or path.read_bytes() != archive.read(name):
                    refuse("installation_changed")


@dataclass(frozen=True)
class Installation:
    executable: Path
    executable_sha256: str
    version: str
    wheel: Path
    build_sha256: str
    state: Path
    repository: Path
    home: Path | None

    def check(self, root: Path) -> None:
        if (
            sys.platform not in ("linux", "darwin")
            or self.executable.name != "code-sensei"
            or self.executable.parent.name != "bin"
            or self.version != "0.1.0a1"
            or sha(private.read(self.executable, private=False))
            != self.executable_sha256
        ):
            refuse("code_installation_unqualified")
        venv = self.executable.parent.parent
        locations = list((venv / "lib").glob("python*/site-packages/code_sensei"))
        if len(locations) != 1:
            refuse("code_installation_unqualified")
        paths = [
            root,
            private.directory(self.state),
            private.directory(self.repository, private=False),
            venv,
        ]
        if self.home is not None:
            paths.append(private.directory(self.home))
        private.separate(*paths)
        if self.wheel.is_relative_to(self.repository):
            refuse("untrusted_wheel")
        verify_build(locations[0].parent, "code_sensei", self.wheel, self.build_sha256)

    def invoke(
        self,
        action: str,
        *,
        root: Path,
        request_path: Path | None = None,
        key: str | None = None,
        read_only: bool = False,
        output: Path | None = None,
    ) -> Document:
        self.check(root)
        args = ["autofix", action]
        if action == "capabilities":
            if (
                request_path is not None
                or key is not None
                or read_only
                or output is not None
            ):
                refuse("invalid_command")
        else:
            if (
                action not in ("propose", "baseline", "read", "verify")
                or request_path is None
                or key is None
            ):
                refuse("invalid_command")
            args.extend(
                ["--repository", str(self.repository), "--request", str(request_path)]
            )
            if action in ("baseline", "verify"):
                args.extend(["--oracle", str(root / "oracle.json")])
                if read_only:
                    args.append("--read-only")
            elif read_only:
                refuse("invalid_command")
            if output is not None:
                if action != "read":
                    refuse("invalid_command")
                args.extend(["--patch-output", str(output)])
        return self.command(args, key=key)

    def command(
        self, args: list[str], *, key: str | None, hosted: bool = False
    ) -> Document:
        env = {
            "PATH": os.defpath,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
        if self.home is not None:
            env["HOME"] = str(self.home)
        cli = self.executable
        # The operator enrolls a dedicated, trusted virtual environment.
        # Use its interpreter in isolated mode so the checkout is never an import root.
        argv = [
            str(cli.with_name("python")),
            "-I",
            "-B",
            str(cli),
            "--state-dir",
            str(self.state),
            *args,
            "--json",
        ]
        with subprocess.Popen(
            argv,
            cwd=cli.parent,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        ) as process:
            assert process.stdout is not None
            raw = process.stdout.read(MAX_DOCUMENT + 1)
            if len(raw) > MAX_DOCUMENT:
                process.stdout.close()
                refuse("code_response_too_large")
            status = process.wait()
        try:
            envelope = parse_document(raw)
        except ReviewInputError:
            refuse("code_observation_unavailable")
        if status != 0:
            refuse("code_command_unconfirmed")
        payload = envelope.get("data")
        if type(payload) is not dict:
            refuse("code_response_invalid")
        expected: Document = {
            "kind": "command_result",
            "schema_version": "1.0",
            "command": "autofix-host" if hosted else "autofix",
            "operation_key": key,
            "ok": True,
            "disposition": "observed",
            "run_id": payload.get("run_id"),
            "run_revision": None,
            "state": payload.get("state"),
            "data": payload,
            "errors": [],
            "warnings": [],
            "next_actions": [],
            "extensions": envelope.get("extensions") if hosted else {},
        }
        if envelope != expected or envelope["ok"] is not True:
            refuse("code_response_invalid")
        return envelope if hosted else payload
