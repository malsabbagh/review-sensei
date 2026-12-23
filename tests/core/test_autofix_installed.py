"""Exercise the isolated subprocess boundary with a data-only synthetic CLI."""

import io
import os
import subprocess
import sys
import zipfile
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from review_sensei.autofix import installed
from review_sensei.autofix.contract import MAX_DOCUMENT, canonical, digest
from review_sensei.autofix.installed import Installation, sha
from review_sensei.errors import ReviewInputError

pytestmark = pytest.mark.skipif(
    sys.platform not in ("linux", "darwin"), reason="POSIX installation"
)
KEY = digest("synthetic request")


def envelope(data, *, key=KEY):
    return dict(
        kind="command_result",
        schema_version="1.0",
        command="autofix",
        operation_key=key,
        ok=True,
        disposition="observed",
        run_id=data.get("run_id"),
        run_revision=None,
        state=data.get("state"),
        data=data,
        errors=[],
        warnings=[],
        next_actions=[],
        extensions={},
    )


def package(site, name, wheel):
    folder = site / name
    folder.mkdir(parents=True)
    module = folder / "__init__.py"
    module.write_bytes(b'"""Synthetic installation."""\n')
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.write(module, f"{name}/__init__.py")
        archive.writestr(f"{name}.dist-info/METADATA", b"synthetic")
    return module, sha(wheel.read_bytes())


def install_code(base):
    venv = base / "venv"
    cli = venv / "bin/code-sensei"
    cli.parent.mkdir(parents=True)
    cli.with_name("python").symlink_to(Path(sys.executable).resolve())
    # An isolated local child observes command shape only. No account lookup.
    program = (
        "import json, os, sys\n"
        "assert sys.flags.isolated and sys.dont_write_bytecode\n"
        "assert sys.stdin.read() == ''\n"
        "assert os.getcwd() == os.path.dirname(sys.argv[0])\n"
        "assert 'SYNTHETIC_PARENT_ONLY' not in os.environ\n"
        "print('private-child-stderr', file=sys.stderr)\n"
        f"out={envelope({}, key=None)!r}\n"
        "out['data']={'args':sys.argv[1:]}\n"
        "print(json.dumps(out))\n"
    ).encode()
    cli.write_bytes(program)
    cli.chmod(0o700)
    wheel = base / "code.whl"
    site = venv / "lib/python3/site-packages"
    _, build = package(site, "code_sensei", wheel)
    state, repo = base / "state", base / "checkout"
    state.mkdir(mode=0o700)
    repo.mkdir(mode=0o700)
    return Installation(cli, sha(program), "0.1.0a1", wheel, build, state, repo, None)


@pytest.fixture
def pair(tmp_path):
    base = tmp_path.resolve()
    root = base / "enrollment"
    root.mkdir(mode=0o700)
    return root, install_code(base)


@pytest.mark.parametrize("dedicated_home", [False, True])
def test_real_isolated_child_has_only_the_enrolled_environment(
    pair, monkeypatch, capsys, dedicated_home
):
    root, code = pair
    cache = (
        code.executable.parent.parent
        / "lib/python3/site-packages/code_sensei/__pycache__"
    )
    cache.mkdir()
    (cache / "stale.pyc").write_bytes(b"ignored")
    expected = {
        "PATH": os.defpath,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    if dedicated_home:
        home = root.parent / "operator-home"
        home.mkdir(mode=0o700)
        code = replace(code, home=home)
        expected["HOME"] = str(home)
    monkeypatch.setenv("SYNTHETIC_PARENT_ONLY", "private-parent")
    original = subprocess.Popen

    def invoke(argv, **options):
        assert argv[:4] == [
            str(code.executable.with_name("python")),
            "-I",
            "-B",
            str(code.executable),
        ]
        assert options == dict(
            cwd=code.executable.parent,
            env=expected,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        return original(argv, **options)

    monkeypatch.setattr(installed.subprocess, "Popen", invoke)
    assert code.invoke("capabilities", root=root) == {
        "args": ["--state-dir", str(code.state), "autofix", "capabilities", "--json"]
    }
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize(
    "action,read_only,export",
    [
        ("baseline", False, False),
        ("baseline", True, False),
        ("verify", False, False),
        ("verify", True, False),
        ("propose", False, False),
        ("read", False, False),
        ("read", False, True),
    ],
)
def test_explicit_argv_and_no_publish_or_key_in_arguments(
    pair, monkeypatch, action, read_only, export
):
    root, code = pair
    request = root / "request.json"
    output = root / "proposal.patch" if export else None

    def capture(self, args, *, key):
        assert key == KEY
        return args

    monkeypatch.setattr(Installation, "command", capture)
    observed = code.invoke(
        action,
        root=root,
        request_path=request,
        key=KEY,
        read_only=read_only,
        output=output,
    )
    expected = [
        "autofix",
        action,
        "--repository",
        str(code.repository),
        "--request",
        str(request),
    ]
    if action in ("baseline", "verify"):
        expected += ["--oracle", str(root / "oracle.json")]
    if read_only:
        expected += ["--read-only"]
    if export:
        expected += ["--patch-output", str(output)]
    assert observed == expected


@pytest.mark.parametrize(
    "action,options",
    [
        ("capabilities", {"key": KEY}),
        ("capabilities", {"output": Path("any")}),
        ("publish", {}),
        ("apply", {}),
        ("read", {"key": None}),
        ("propose", {"request_path": None}),
        ("read", {"read_only": True}),
        ("propose", {"read_only": True}),
        ("verify", {"output": Path("not-allowed")}),
        ("propose", {"output": Path("not-allowed")}),
    ],
)
def test_rejects_unsupported_commands_before_subprocess(
    pair, monkeypatch, action, options
):
    root, code = pair
    monkeypatch.setattr(
        Installation, "command", lambda *_a, **_kw: pytest.fail("unexpected command")
    )
    normal = (
        {} if action == "capabilities" else dict(request_path=root / "request", key=KEY)
    )
    with pytest.raises(ReviewInputError, match="invalid_command"):
        code.invoke(action, root=root, **(normal | options))


@pytest.mark.parametrize(
    "fault",
    [
        "missing",
        "executable",
        "version",
        "wheel",
        "module",
        "linked-wheel",
        "missing-wheel",
        "additional",
        "symlink",
        "second-site",
        "overlap",
        "in-repository",
        "invalid-archive",
        "empty-package",
        "duplicate-module",
    ],
)
def test_reject_incomplete_or_inconsistent_install_before_dispatch(
    pair, monkeypatch, fault
):
    root, code = pair
    package_dir = (
        code.executable.parent.parent / "lib/python3/site-packages/code_sensei"
    )
    denied: tuple[type[Exception], ...] = (ReviewInputError,)
    if fault == "missing":
        code.executable.unlink()
        denied = (FileNotFoundError, ReviewInputError)
    elif fault == "version":
        code = replace(code, version="different")
    elif fault == "executable":
        code.executable.write_bytes(b"changed")
    elif fault == "wheel":
        code = replace(code, build_sha256=digest("other build"))
    elif fault == "module":
        (package_dir / "__init__.py").write_bytes(b"different")
    elif fault == "linked-wheel":
        shadow = code.wheel.rename(code.repository / "shadow.whl")
        code.wheel.symlink_to(shadow)
    elif fault == "missing-wheel":
        code.wheel.unlink()
    elif fault == "additional":
        (package_dir / "other.py").write_bytes(b"extra")
    elif fault == "symlink":
        (package_dir / "redirect").symlink_to(code.repository)
    elif fault == "second-site":
        (
            code.executable.parent.parent / "lib/python-alt/site-packages/code_sensei"
        ).mkdir(parents=True)
    elif fault == "overlap":
        code = replace(code, home=code.state)
    elif fault == "in-repository":
        code = replace(code, wheel=code.wheel.rename(code.repository / "wheel.whl"))
    else:
        if fault == "invalid-archive":
            code.wheel.write_bytes(b"invalid")
            denied = (zipfile.BadZipFile, ReviewInputError)
        elif fault == "duplicate-module":
            with (
                pytest.warns(UserWarning, match="Duplicate name"),
                zipfile.ZipFile(code.wheel, "a") as archive,
            ):
                archive.writestr("code_sensei/__init__.py", "other")
        else:
            with zipfile.ZipFile(code.wheel, "w") as archive:
                archive.writestr("different/__init__.py", "unrelated")
        code = replace(code, build_sha256=sha(code.wheel.read_bytes()))
    monkeypatch.setattr(
        Installation, "command", lambda *_a, **_kw: pytest.fail("unexpected command")
    )
    with pytest.raises(denied):
        code.invoke("capabilities", root=root)


class Output:
    def __init__(self, raw, status):
        self.stdout = io.BytesIO(raw)
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.stdout.close()

    def wait(self):
        return self.status


@pytest.mark.parametrize(
    "change,reason",
    [
        (b"{broken", "observation_unavailable"),
        (b"x" * (MAX_DOCUMENT + 1), "response_too_large"),
        ({"operation_key": digest("other")}, "response_invalid"),
        ({"run_revision": 1}, "response_invalid"),
        ({"data": []}, "response_invalid"),
        ({"ok": 1}, "response_invalid"),
        ({"state": "other"}, "response_invalid"),
        ({"run_id": "other"}, "response_invalid"),
        ({"command": "autofix-host"}, "response_invalid"),
        ({"extensions": {"private": "never"}}, "response_invalid"),
        ({"extra": True}, "response_invalid"),
        ({"next_actions": ["publish"]}, "response_invalid"),
        (None, "command_unconfirmed"),
    ],
    ids=lambda x: (
        "oversize" if isinstance(x, bytes) and len(x) > MAX_DOCUMENT else None
    ),
)
def test_untrusted_output_cannot_confirm_a_command(pair, monkeypatch, change, reason):
    _, code = pair
    raw = (
        change
        if isinstance(change, bytes)
        else canonical(envelope({"state": "held"}) | (change or {}))
    )
    monkeypatch.setattr(
        installed,
        "subprocess",
        SimpleNamespace(
            Popen=lambda *_a, **_kw: Output(raw, int(change is None)),
            DEVNULL=-1,
            PIPE=-2,
        ),
    )
    with pytest.raises(ReviewInputError, match=reason):
        code.command(["autofix", "read"], key=KEY)


def test_linked_package_root_is_rejected_even_when_every_file_matches(pair):
    root, code = pair
    code.check(root)
    package_dir = (
        code.executable.parent.parent / "lib/python3/site-packages/code_sensei"
    )
    relocated = package_dir.rename(code.repository / "code_sensei")
    package_dir.symlink_to(relocated, target_is_directory=True)
    with pytest.raises(ReviewInputError, match="installation_changed"):
        code.check(root)
