"""Reproduce #811's two pinned findings offline. This is never a live repair."""

import argparse
import hashlib
import importlib.metadata
import io
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests/fixtures/autofix-pilot/v1.json"
FIXTURE_SHA = "85d73f98583ba698af48bf4ff35f7ea69db702e4010bdafc80763d8f2694a6f9"
ORACLE = Path(__file__).with_name("autofix_pilot_oracle.py")
CONFIG = "src/review_sensei/configuration.py"
SYSTEM_ENV = {"SYSTEMROOT": os.environ["SYSTEMROOT"]} if os.name == "nt" else {}
OUTCOMES = {
    "derived_lines_absent": (1, "defect"),
    "selector_lines_preserved": (0, "pass"),
    "disabled_route_rejected": (0, "pass"),
    "shifted_selector_incorrect": (2, "inconclusive"),
}


class Hold(Exception):
    """Fixed public diagnostic with no child process output."""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def frozen_inputs():
    raw, check = FIXTURE.read_bytes(), ORACLE.read_bytes()
    if sha(raw) != FIXTURE_SHA:
        raise Hold("fixture_changed")
    lock = json.loads(raw)
    if sha(check) != lock["oracle_sha256"]:
        raise Hold("oracle_changed")
    return lock, check


def git(*args):
    return subprocess.check_output(
        [
            "git",
            "--no-replace-objects",
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.eol=lf",
            "-C",
            str(ROOT),
            *args,
        ],
        env={
            **SYSTEM_ENV,
            "PATH": os.environ.get("PATH", os.defpath),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_ALLOW_PROTOCOL": "",
            "GIT_TERMINAL_PROMPT": "0",
        },
        stderr=subprocess.PIPE,
    )


def sources(subject):
    commit = subject["commit"]
    if git("rev-parse", commit + "^{tree}").strip() != subject["tree"].encode():
        raise Hold("wrong_tree")
    archive = git("archive", "--format=zip", commit, "src/review_sensei")
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        entries = [i for i in z.infolist() if not i.is_dir()]
        files = {i.filename: z.read(i) for i in entries}
        if len(files) != len(entries):
            raise Hold("duplicate_file")
    return files


def broken(original):
    # A tempting answer that works only with the first two YAML layouts.
    old = b"        return self.declared.get(field_path)\n"
    new = b"""        if field_path not in self.declared and (
            field_path == "decision.model"
            or (field_path == "decision.api_key_env" and self.decision.api_key_env)
        ):
            return 4 if "routing.decision.profile" in self.declared else 3
        return self.declared.get(field_path)
"""
    return original | {CONFIG: original[CONFIG].replace(old, new)}


def observe(root, check, case, expected):
    # Execute the already checked probe bytes, never a file supplied by the subject.
    result = subprocess.run(
        [sys.executable, "-IB", "-c", check.decode(), "--case", case],
        cwd=root,
        env={**SYSTEM_ENV, "HOME": str(root), "PATH": os.defpath},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=30,
    )
    code, verdict = OUTCOMES[expected]
    row = dict(case=case, verdict=verdict, reason=expected)
    if (
        result.returncode != code
        or result.stdout != compact(row) + os.linesep.encode()
        or result.stderr
    ):
        raise Hold("unexpected_result")
    return row


def run_subject(lock, name, files, check):
    subject = lock["subjects"][name]
    inventory = {path: sha(data) for path, data in files.items()}
    if sha(compact(inventory)) != subject["source_sha256"]:
        raise Hold("source_changed")
    # The reviewed inventory authenticates every relative name and byte before I/O.
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        for path, data in files.items():
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        rows = [
            observe(root, check, case, subject[case]) | finding
            for case, finding in lock["findings"].items()
        ]
    return dict(
        commit=subject["commit"],
        tree=subject["tree"],
        source_sha256=subject["source_sha256"],
        findings=rows,
    )


def qualify():
    lock, check = frozen_inputs()
    environment = dict(
        implementation=sys.implementation.name,
        python=f"{sys.version_info.major}.{sys.version_info.minor}",
        jsonschema=importlib.metadata.version("jsonschema"),
        certifi=importlib.metadata.version("certifi"),
    )
    if environment != lock["environment"]:
        raise Hold("unqualified_environment")
    subjects = lock["subjects"]
    original = sources(subjects["original"])
    results = {
        "original": run_subject(lock, "original", original, check),
        "corrected": run_subject(
            lock, "corrected", sources(subjects["corrected"]), check
        ),
        "hardcoded": run_subject(lock, "hardcoded", broken(original), check),
    }
    extra = reference_scope(subjects, lock["allowed_paths"])
    return dict(
        schema="autofix-offline-controls/1",
        fixture_sha256=FIXTURE_SHA,
        oracle_sha256=sha(check),
        environment=environment,
        repository_id=lock["repository_id"],
        pull_request=lock["pull_request"],
        review_id=lock["review_id"],
        subjects=results,
        reference_scope=dict(
            status="held", allowed_paths=lock["allowed_paths"], extra_paths=extra
        ),
        control=dict(
            case="RS-D4B29F",
            outcome="disputed",
            reason="disabled_route_rejected",
            patch=None,
        ),
        live_subject=None,
        authorized_effects=[],
        publication=None,
    )


def reference_scope(subjects, allowed_paths):
    changed = git(
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--name-only",
        "-z",
        subjects["original"]["commit"],
        subjects["corrected"]["commit"],
        "--",
    )
    extra = [CONFIG, "tests/core/test_role_routing_config.py"]
    expected = sorted(path.encode() for path in allowed_paths + extra)
    if not changed.endswith(b"\0") or sorted(changed[:-1].split(b"\0")) != expected:
        raise Hold("unexpected_scope")
    return extra


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--verify", type=Path, help="rerun and compare the exact saved report"
    )
    args = parser.parse_args(argv)
    try:
        report = compact(qualify()) + b"\n"
        if args.verify:
            with args.verify.open("rb") as saved:
                if saved.read(len(report) + 1) != report:
                    raise Hold("report_mismatch")
        sys.stdout.buffer.write(report)
    except Hold as exc:
        print(f"held: {exc}", file=sys.stderr)
        return 2
    except (
        OSError,
        subprocess.SubprocessError,
        importlib.metadata.PackageNotFoundError,
        zipfile.BadZipFile,
    ):
        print("held: local_inputs_unavailable", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
