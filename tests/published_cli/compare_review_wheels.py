"""Reproduce the offline #680 observations; not a production admission function.

Use a separate clean environment per version. See docs/validation/.
Only the verified release tree supplies Python test helpers, never runtime code.
"""

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

VALIDATION = Path(__file__).resolve().parents[2] / "docs/validation"
BASE, HEAD = "a" * 40, "b" * 40
CLI = Path(sys.executable).parent / "review-sensei"
# Run the installed console script, not an imported approximation of main.
OFFLINE_RUN = """
import os, runpy, sys
from unittest.mock import patch
def deny(event, args):
    if event.startswith("socket."):
        os._exit(97)
sys.addaudithook(deny)
timeout = sys.argv[1] == 'timeout'
sys.argv = sys.argv[2:]
if timeout:
    with patch('urllib.request.OpenerDirector.open', side_effect=TimeoutError) as transport:
        try:
            runpy.run_path(sys.argv[0], run_name='__main__')
        finally:
            if not transport.called:
                os._exit(98)
else:
    runpy.run_path(sys.argv[0], run_name='__main__')
"""


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def check_install(row, wheelhouse, release, typed):
    if typed:
        from tests.qualification.v6_qualification_transport import (
            _verify_candidate_source,
        )
    else:
        from tests.v6_qualification_transport import _verify_candidate_source

    from tests.published_cli.v6_workflow_smoke import installed_digest

    name = row["name"]
    wheel = wheelhouse / row["filename"]
    if digest(wheel.read_bytes()) != row["sha256"]:
        raise ValueError(f"{name}: wheel digest does not match the published lock")
    assert installed_digest(name, wheel) == row["sha256"]
    dist = importlib.metadata.distribution(name)
    assert (dist.metadata["Name"], dist.version) == (name, row["version"])
    with ZipFile(wheel) as archive:
        _verify_candidate_source(archive, name, row["commit"], release)
        for path in archive.namelist():
            if not path.endswith(".dist-info/RECORD"):
                assert dist.locate_file(path).read_bytes() == archive.read(path), path
    module = importlib.import_module(name.replace("-", "_"))
    prefix = Path(sys.prefix).resolve()
    origin = Path(module.__file__).resolve().relative_to(prefix)
    executable = (CLI.parent / name).resolve(strict=True).relative_to(prefix)
    print(name, dist.version, row["sha256"], executable, origin)


def matrix(typed):
    if typed:
        from tests.core import test_plan_diff_inventory
        from tests.github import test_review_verdict, test_v6_installed_provider_matrix
        from tests.qualification import test_cli_review_evidence

        suites = (
            (test_v6_installed_provider_matrix, 16),
            (test_review_verdict, 16),
            (test_plan_diff_inventory, 9),
            (test_cli_review_evidence, 13),
        )
    else:
        from tests import test_review_verdict, test_v6_installed_provider_matrix

        suites = ((test_v6_installed_provider_matrix, 16), (test_review_verdict, 22))
    for module, total in suites:
        suite = unittest.defaultTestLoader.loadTestsFromModule(module)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        assert result.wasSuccessful() and result.testsRun == total
        assert not result.skipped and not result.expectedFailures


def fixtures(release, lock, typed):
    root = release / "tests/fixtures"
    files = {
        "candidate.patch": (
            root / "standalone-smoke/blocking-review.patch"
        ).read_bytes(),
        "blocking.json": (root / "standalone-smoke/blocking-review.json").read_bytes(),
        "clean.json": b'{"summary":"Synthetic clean","comments":[]}\n',
        "partial.patch": b"diff --git a/a.png b/a.png\nBinary files a/a.png and b/a.png differ\n",
        "config.yml": b"schema: 1\n",
        "ordinary-text.patch": json.loads(
            (root / "diff-inventory/ordinary-text.json").read_bytes()
        )["diff_utf8"].encode(),
        "diff-inventory.json": (
            root / "schemas/golden/diff-inventory.json"
        ).read_bytes(),
    }
    paths = (
        (
            "github/test_v6_installed_provider_matrix.py",
            "github/test_review_verdict.py",
            "core/test_plan_diff_inventory.py",
            "qualification/test_cli_review_evidence.py",
            "fixtures/review-correspondence/v1/candidate.patch",
            "fixtures/review-correspondence/v1/candidate.json",
            "fixtures/review-protocol/v1/snapshot.json",
            "fixtures/review-protocol/v1/finding/finding-1.json",
            "fixtures/review-protocol/v1/finding/verification-1.json",
        )
        if typed
        else ("test_v6_installed_provider_matrix.py",)
    )
    for path in paths:
        files[path] = (release / "tests" / path).read_bytes()
    assert {k: digest(v) for k, v in files.items()} == lock["fixture_sha256"]
    return files


def invoke(wd, args, code, case="normal"):
    proc = subprocess.run(
        [sys.executable, "-I", "-B", "-c", OFFLINE_RUN, case, CLI, *args],
        capture_output=True,
        cwd=wd,
        timeout=30,
        env={"HOME": str(wd), "PATH": os.defpath, "LANG": "en_US.UTF-8"},
    )
    assert proc.returncode == code, (case, proc.returncode)
    return proc


def check_plan(wd, current, golden):
    plan = ["plan", "--diff", "candidate.patch", "--json"]
    if golden is not None:
        inventory = invoke(wd, plan + ["--diff-inventory-only"], 0 if current else 2)
        if current:
            assert json.loads(inventory.stdout) == golden
        else:
            assert b"unrecognized arguments: --diff-inventory-only" in inventory.stderr
        print("inventory:", "supported" if current else "unsupported")
        return
    model = "deepseek-v4.1-flash:cloud"
    args = "--config config.yml --provider cloud-ollama --profile deep-verification --model".split()
    args.append(model)
    doc = json.loads(invoke(wd, plan + args, 0).stdout)
    policy = doc["provider_configuration"]
    assert (policy["provider"], policy["profile"], policy["model"]) == (
        "ollama",
        "deep-verification",
        model,
    )
    assert (
        policy["qualification_status"] == "qualified"
        and not policy["credential_present"]
    )
    assert (
        policy["base_url"] == "https://ollama.com/api"
        and policy["timeout_seconds"] == 900
    )
    assert (
        doc["operations"]["provider_calls"] == doc["operations"]["github_writes"] == 0
    )
    assert not policy.get("decision", {}).get("enabled")
    print("qualified plan:", model)


def check_cli(wd, data, case, version, lock):
    current = version == lock["core"]["version"]
    from review_sensei.schemas import validate_public_document

    patch = {"partial": "partial.patch", "complex": "ordinary-text.patch"}.get(
        case, "candidate.patch"
    )
    wd.mkdir()
    (wd / "candidate.patch").write_bytes(data[patch])
    (wd / "config.yml").write_bytes(data["config.yml"])
    (wd / "response.json").write_bytes(
        data["blocking.json" if case == "blocking" else "clean.json"]
    )
    if case == "complex":
        check_plan(wd, current, json.loads(data["diff-inventory.json"]))
    if case == "clean":
        check_plan(wd, current, None)
    args = [
        *"--diff candidate.patch --config config.yml".split(),
        "--base-sha",
        BASE,
        "--head-sha",
        HEAD,
        *"--exit-semantics review --format json --no-learning-proposals".split(),
        *"--output result.json --outcome outcome.json".split(),
    ]
    if case == "timeout":
        args.extend("--provider local-ollama --profile local-private".split())
    else:
        args.extend(
            "--provider fixture --model fixture-v1 --fixture-response response.json".split()
        )
    unsupported = case == "complex" and version == "0.8.8"
    code = (
        2 if unsupported or case in {"partial", "timeout"} else int(case == "blocking")
    )
    proc = invoke(wd, args, code, case)
    result, outcome = wd / "result.json", wd / "outcome.json"
    if unsupported:
        assert (
            b"reason=invalid-input" in proc.stderr
            and not result.exists()
            and not outcome.exists()
        )
        print(case, code, "unsupported")
        return
    o = json.loads(outcome.read_bytes())
    validate_public_document(o, "run-outcome")
    assert (o["base_sha"], o["head_sha"]) == (BASE, HEAD)
    print(case, code, o["status"], o["diagnostic"], o["provider_calls"])
    if case == "timeout":
        expected = (1, "output_budget") if current else (3, "transport_retry_exhausted")
        assert (o["provider_calls"], o["diagnostic"]) == expected
        assert o["status"] == "budget_exhausted" and not result.exists()
        return
    r = json.loads(result.read_bytes())
    c = r["coverage"]
    for obj, schema in ((r, "review-result"), (c, "coverage-manifest")):
        validate_public_document(obj, schema)
    assert r["provider"] == "fixture" and r["model"] == "fixture-v1"
    assert r["evidence_policy"] == "legacy" and "review_verdict" not in r
    assert ("continuation_scope_digest" in r) == (version != "0.8.8")
    assert c["enumeration_complete"] and c["fully_reviewed"] == (case != "partial")
    assert o["provider_calls"] == 1
    assert o["stage_summary"] == {"Default Review Stage": "complete"}
    if case == "partial":
        assert not r["comments"] and r["review_status"] == o["status"] == "partial"
        assert (
            o["diagnostic"] == "partial_coverage"
            and c["files"][0]["reason"] == "binary"
        )
        return
    assert r["review_status"] == "complete" and o["status"] == "reviewed"
    assert all(i["outcome"] == "reviewed" for i in c["files"] + c["hunks"])
    paths = ["src/pagination.py"]
    expected = (
        json.loads(data["diff-inventory.json"])
        if case == "complex"
        else {"paths": paths, "hunks": [{"index": 1, "path": paths[0]}]}
    )
    assert c["enumerated_paths"] == expected["paths"]
    assert sorted(x["path"] for x in c["files"]) == sorted(expected["paths"])
    assert [{"index": x["index"], "path": x["path"]} for x in c["hunks"]] == expected[
        "hunks"
    ]
    if case == "blocking":
        assert len(r["comments"]) == 1 and r["comments"][0]["blocking"]
        assert r["finding_lifecycles"] == [
            {
                "fingerprint": "852d68f835f61644de9485512f7d4d437d5ef1ba7dc4b06e158f09b3ada1bdc6",
                "state": "new",
            }
        ]
    else:
        assert not r["comments"] and not r.get("finding_lifecycles")
    if case == "clean":
        # Corrupt a local observation after capture. This checks the fixture
        # oracle, not the behavior of either downstream importer.
        def matches(head, raw):
            return (
                result.is_file()
                and o["head_sha"] == head
                and digest(raw) == lock["fixture_sha256"][patch]
            )

        assert matches(HEAD, data[patch])
        assert not matches("c" * 40, data[patch]) and not matches(
            HEAD, data[patch] + b"\n"
        )
        result.rename(wd / "lost-result.json")
        assert not matches(HEAD, data[patch])


def main():
    if not sys.flags.isolated or sys.flags.optimize:
        raise SystemExit("run with python -I -B and assertions enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("release", type=Path)
    parser.add_argument("wheels", type=Path)
    parser.add_argument(
        "version", help="installed target or historical control (0.8.8, 0.9.0)"
    )
    parser.add_argument("--target", choices=("0.9.4", "0.9.5"), default="0.9.4")
    args = parser.parse_args()
    release, wheels = args.release.resolve(), args.wheels.resolve()
    version, typed = args.version, args.target == "0.9.5"
    lock = json.loads((VALIDATION / f"review-{args.target}.lock.json").read_bytes())
    assert lock["core"]["version"] == args.target
    # The historical wheels deliberately run against the target's frozen inputs.
    # Never treat the other target or an arbitrary version as a control.
    controls = {row["version"]: row for row in lock["comparison_only"]}
    assert len(lock["comparison_only"]) == 2 and set(controls) == {"0.8.8", "0.9.0"}
    if version != args.target and version not in controls:
        parser.error(
            "installed version must match --target or a locked historical control"
        )
    row = lock["core"] if version == args.target else controls[version]
    assert sys.prefix != sys.base_prefix
    assert not Path.cwd().resolve().is_relative_to(release)
    assert (
        subprocess.check_output(["git", "-C", release, "rev-parse", "HEAD"])
        .decode()
        .strip()
        == lock["core"]["commit"]
    )
    assert not subprocess.check_output(
        ["git", "-C", release, "status", "--porcelain", "--ignored", "--", "tests"]
    )
    data = fixtures(release, lock, typed)
    assert CLI.resolve(strict=True).is_relative_to(Path(sys.prefix).resolve())
    print(platform.system(), platform.machine(), platform.python_version())

    def deny(event, args):
        if event.startswith("socket."):
            raise SystemExit("offline matrix attempted network access")

    sys.addaudithook(deny)
    sys.path.append(str(release))
    import tests

    assert Path(tests.__file__).resolve() == release / "tests/__init__.py"
    check_install(row, wheels, release, typed)
    # Same name, metadata, members and version; only the ZIP comment differs.
    with tempfile.TemporaryDirectory() as other:
        changed = Path(other) / row["filename"]
        changed.write_bytes((wheels / row["filename"]).read_bytes())
        with ZipFile(changed, "a") as archive:
            archive.comment = b"different distribution"
        try:
            check_install(row, Path(other), release, typed)
        except ValueError as exc:
            assert "wheel digest does not match" in str(exc)
        else:
            raise AssertionError("same-version replacement accepted")
    if version == lock["core"]["version"]:
        check_install(lock["hosted"], wheels, release, typed)
        assert "review-sensei==" + version in importlib.metadata.requires(
            "review-sensei-github"
        )
        matrix(typed)
    else:
        assert not (CLI.parent / "review-sensei-github").exists()
    with tempfile.TemporaryDirectory() as directory:
        wd = Path(directory)
        assert invoke(wd, ["--version"], 0).stdout.decode().strip() == version
        for case in ["clean", "blocking", "partial", "timeout", "complex"]:
            check_cli(wd / case, data, case, version, lock)


if __name__ == "__main__":
    main()
