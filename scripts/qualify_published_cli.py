#!/usr/bin/env python3
"""Install exact PyPI engine and hosted wheels and qualify them without credentials."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import tomllib
import venv
from pathlib import Path

VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:rc[0-9]+)?\Z")
ENGINE = "review-sensei"
HOSTED = "review-sensei-github"
HOSTED_MANIFEST = "packages/python/review-sensei-github/pyproject.toml"
# Suites that exercise the hosted runtime also verify its exact version.
HOSTED_SUITES = frozenset({"qualify", "operations", "operation_state", "lifecycle"})

SUITES = (
    "qualify",
    "transports",
    "seam_boundaries",
    "operations",
    "operation_state",
    "lifecycle",
)

HISTORICAL_PAIR = ("0.6.23", "0.1.1")
HISTORICAL_DIGESTS = (
    "e3966ccc999fad1cfdc0b278f22e43b570d8c3f809acd3a507ad075517f2bf37",
    "139f40dc5778af743e868616a1eb9a3cd2d8ab4eda564ab514f35720edaed0ba",
)
HISTORICAL_SUITES = SUITES[:-1]


def expected_review_deadline_ceiling(version, *, called_source):
    """Select the expected contract from provenance, not the wheel's code."""
    version = exact_version(version)
    if version == HISTORICAL_PAIR[0]:
        return 600
    release = tuple(map(int, version.partition("rc")[0].split(".")))
    # The called-source launcher and the candidate are checked out together.
    # The 0.9.3 candidate can share metadata with the pre-change PyPI wheel.
    if called_source and release == (0, 9, 3):
        return 1800
    return 900 if release <= (0, 9, 3) else 1800


def deadline_suite_options(suite, *, deadline_ceiling):
    if suite in {"qualify", "seam_boundaries"}:
        return ["--review-deadline-ceiling-seconds", str(deadline_ceiling)]
    return []


def qualification_mode(args, suites):
    """An explicit pinned regression is never a fallback for a current release."""
    if not args.historical_baseline:
        return "current-lifecycle", "operations.py"
    if (
        (args.version, args.github_version) != HISTORICAL_PAIR
        or (args.expected_wheel_sha256, args.expected_github_wheel_sha256)
        != HISTORICAL_DIGESTS
        or suites != HISTORICAL_SUITES
    ):
        raise ValueError(
            "historical baseline requires exactly 0.6.23 / 0.1.1, both pinned wheel digests and all five explicit historical suites"
        )
    return "historical-regression", "historical_operations.py"


def selected_suites(requested):
    """Default to every contract; explicit subsets remain visible in receipts."""
    if requested is None:
        return SUITES
    names = tuple(requested)
    if (
        not names
        or len(set(names)) != len(names)
        or any(name not in SUITES for name in names)
    ):
        raise ValueError("suite selection must be nonempty, known and distinct")
    return names


def wheel_sha256(value):
    if not re.fullmatch(r"[a-f0-9]{64}", value):
        raise argparse.ArgumentTypeError("an exact lowercase wheel SHA-256 is required")
    return value


def require_wheel_digest(actual, expected):
    if expected is not None and actual != expected:
        raise ValueError(
            "downloaded PyPI wheel differs from the verified release digest"
        )


def require_installed_distribution(identity, version, environment):
    if (
        not isinstance(identity, dict)
        or not isinstance(identity.get("origin"), str)
        or not identity["origin"]
    ):
        raise ValueError("installed identity must include a non-empty origin path")
    origin = Path(identity["origin"]).resolve()
    if (
        identity.get("version") != version
        or "site-packages" not in origin.parts
        or not origin.is_relative_to(environment.resolve())
    ):
        raise ValueError(
            "installed version/origin differs from the isolated distribution"
        )


def require_hosted_pin(requires, version):
    """The hosted wheel must pin exactly the engine version being qualified."""
    pins = [
        r for r in requires or [] if re.match(r"review[-_.]sensei\s*[=<>!~(]", r, re.I)
    ]
    if pins != [ENGINE + "==" + version]:
        raise ValueError(HOSTED + " does not pin " + ENGINE + "==" + version)


def hosted_version(content, version):
    """Return the hosted version a released source manifest pins to the engine."""
    project = tomllib.loads(content)["project"]
    if project.get("name") != HOSTED:
        raise ValueError("hosted release manifest names a different distribution")
    require_hosted_pin(project.get("dependencies"), version)
    return exact_version(project["version"])


def wheel_for(wheels, project, version):
    identity = [project.replace("-", "_"), version]
    matching = [w for w in wheels if w.name.split("-")[:2] == identity]
    if len(matching) != 1:
        raise RuntimeError("expected exactly one " + project + " wheel")
    return matching[0]


def exact_version(value):
    if not VERSION.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "an exact X.Y.Z (or X.Y.ZrcN) version is required"
        )
    return value


def clean_environment(home):
    keep = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "SSL_CERT_FILE")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.update(
        HOME=str(home),
        USERPROFILE=str(home),
        XDG_CONFIG_HOME=str(home / "config"),
        XDG_STATE_HOME=str(home / "state"),
        PYTHONUTF8="1",
        PYTHONDONTWRITEBYTECODE="1",
    )
    return env


def download_command(python, version, destination, project=ENGINE):
    return [
        str(python),
        "-I",
        "-m",
        "pip",
        "--isolated",
        "--disable-pip-version-check",
        "download",
        "--no-cache-dir",
        "--no-deps",
        "--only-binary=:all:",
        "--index-url",
        "https://pypi.org/simple",
        "--retries",
        "0",
        "--timeout",
        "15",
        "--dest",
        str(destination),
        project + "==" + exact_version(version),
    ]


def propagation_download(
    command, cwd, env, attempts=6, delay=15, run=subprocess.run, sleep=time.sleep
):
    """At most six 45s attempts and five 15s pauses; never change the version."""
    receipts = []
    for attempt in range(1, attempts + 1):
        start = time.monotonic()
        try:
            proc = run(
                command, cwd=cwd, env=env, capture_output=True, text=True, timeout=45
            )
            code = proc.returncode
        except subprocess.TimeoutExpired:
            code = "TIMEOUT"
        receipts.append(
            {
                "attempt": attempt,
                "exit": code,
                "elapsed_seconds": round(time.monotonic() - start, 3),
            }
        )
        if code == 0:
            return True, receipts
        if attempt < attempts:
            sleep(delay)
    return False, receipts


def validate_receipt(data, version):
    """Reject empty, stale or internally inconsistent suite evidence."""
    if not isinstance(data, dict) or data.get("version") != version:
        raise ValueError("missing or wrong-version qualification receipt")
    for key in ("total", "pass", "fail"):
        if type(data.get(key)) is not int or data[key] < 0:
            raise ValueError("invalid qualification counts")
    rows = data.get("rows")
    if (
        data["total"] < 1
        or data["pass"] + data["fail"] != data["total"]
        or not isinstance(rows, list)
        or len(rows) != data["total"]
    ):
        raise ValueError("incomplete qualification receipt")
    if any(
        not isinstance(row, dict) or row.get("status") not in ("PASS", "FAIL")
        for row in rows
    ):
        raise ValueError("invalid qualification row")
    if sum(row["status"] == "PASS" for row in rows) != data["pass"]:
        raise ValueError("qualification rows disagree with counts")
    return data


def summarize_suite(name, code, result, version, github_version):
    """Keep the process outcome even when the child cannot produce a receipt."""
    entry = {"name": name, "exit": code, "total": None, "pass": None, "fail": None}
    if not result.is_file():
        entry["receipt_error"] = (
            "suite timed out before writing results.json"
            if code == "TIMEOUT"
            else "suite did not write results.json"
        )
        return entry
    try:
        data = validate_receipt(json.loads(result.read_text(encoding="utf-8")), version)
        if name == "lifecycle":
            if data.get("github_version") != github_version:
                raise ValueError("wrong hosted version in lifecycle receipt")
            if code == 0:
                validate_completed_lifecycle(data)
    except (OSError, UnicodeError, ValueError) as error:
        entry["receipt_error"] = (
            str(error)
            if type(error) is ValueError
            else "unreadable qualification receipt"
        )
        return entry
    return {**entry, **{key: data[key] for key in ("total", "pass", "fail")}}


def validate_completed_lifecycle(data):
    # The child independently discovers and verifies each declared contract.
    # Never turn a partial worker inventory into success based on row totals.
    ids = data.get("expected_inventory")
    contracts = data.get("expected_contracts")
    submitted = data.get("submitted_contracts")
    if (
        data.get("execution_complete") is not True
        or not isinstance(ids, list)
        or not ids
        or not all(isinstance(identity, str) and identity for identity in ids)
        or len(set(ids)) != len(ids)
        or data.get("executed_ids") != ids
        or [row.get("id") for row in data["rows"]] != ids
        or any(
            type(data.get(key)) is not int or data[key] != len(ids)
            for key in ("tests_run", "known_tests_run", "total")
        )
        or not isinstance(contracts, list)
        or not contracts
        or not all(isinstance(name, str) and name for name in contracts)
        or len(set(contracts)) != len(contracts)
        or data.get("confirmed_contracts") != contracts
        or not isinstance(submitted, list)
        or not all(isinstance(name, str) for name in submitted)
        or sorted(submitted) != sorted(contracts)
        or data.get("unsubmitted_contracts") != []
        or data.get("unconfirmed_contracts") != []
    ):
        raise ValueError("lifecycle receipt does not confirm its exact inventory")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, type=exact_version)
    parser.add_argument("--github-version", required=True, type=exact_version)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--suite",
        action="append",
        choices=SUITES,
        help="Explicit contract subset; default runs all suites",
    )
    parser.add_argument("--expected-wheel-sha256", type=wheel_sha256)
    parser.add_argument("--expected-github-wheel-sha256", type=wheel_sha256)
    parser.add_argument("--historical-baseline", action="store_true")
    args = parser.parse_args()
    try:
        suites = selected_suites(args.suite)
        mode, operation_script = qualification_mode(args, suites)
    except ValueError as error:
        parser.error(str(error))
    if args.output.exists():
        parser.error("output must be a new directory to prevent stale receipts")
    return qualify_installed(
        args.output,
        args.version,
        args.github_version,
        suites=suites,
        mode=mode,
        operation_script=operation_script,
        expected_wheel_sha256=args.expected_wheel_sha256,
        expected_github_wheel_sha256=args.expected_github_wheel_sha256,
    )


def qualify_installed(
    output,
    version=None,
    github_version=None,
    *,
    suites=SUITES,
    mode="current-lifecycle",
    operation_script="operations.py",
    expected_wheel_sha256=None,
    expected_github_wheel_sha256=None,
    workflow_source=None,
):
    """Exercise either wheel pair through the same clean consumer and suite inventory."""
    root = output.resolve()
    root.mkdir(parents=True)
    home = root / "isolated-home"
    home.mkdir()
    env = clean_environment(home)
    scripts = Path(__file__).resolve().parents[1] / "tests/published_cli"
    report = {
        "requested_version": version,
        "requested_github_version": github_version,
        "source": "exact PyPI wheels",
        "mode": mode,
        "operation_fixture": None,
        "credential_free": True,
        "status": "NOT_EXECUTED",
        "suites": [],
        "selected_suites": list(suites),
        "excluded_suites": [name for name in SUITES if name not in suites],
        "gaps": [
            "No live providers or GitHub writes; loopback and fixture providers only",
            "Native/npm packaging is outside this installed-wheel lane",
            "Nine large total-work packing cases excluded from the default bounded lane",
            "Supplemental release-source reply/regression suites are outside this portable lane",
            "Windows cancellation and Linux/macOS architectures other than the runner are not proven",
        ],
    }
    if workflow_source is not None:
        report.update(
            source="wheels built from the called workflow commit",
            source_sha=workflow_source.sha,
        )
    exit_code = 1
    try:
        if workflow_source is not None:
            version, github_version = workflow_source.versions(env)
            report.update(
                requested_version=version, requested_github_version=github_version
            )
        child = (
            "operation_child.py" if mode == "historical-regression" else "run_child.py"
        )
        fixtures = (operation_script, child)
        if mode != "historical-regression":
            fixtures += ("run_fixture.py", "entry_child.py")
        for name in fixtures:
            if not (scripts / name).is_file():
                raise ValueError("qualification fixture is missing: " + name)
        digests = {
            name: hashlib.sha256((scripts / name).read_bytes()).hexdigest()
            for name in fixtures
        }
        report["operation_fixture"] = {
            "file": operation_script,
            "sha256": digests[operation_script],
            "child_file": child,
            "child_sha256": digests[child],
            "support_sha256": {name: digests[name] for name in fixtures[2:]},
        }
        environment = root / "environment"
        # Match `python -m venv`: on POSIX keep relocatable interpreter
        # launchers bound to their base runtime. Copies can lose libpython.
        venv.EnvBuilder(with_pip=True, symlinks=os.name != "nt").create(environment)
        python = environment / (
            "Scripts/python.exe" if os.name == "nt" else "bin/python"
        )
        wheels = root / "wheels"
        wheels.mkdir()
        if workflow_source is not None:
            workflow_source.build_wheels(python, wheels, env)
        else:
            for project, project_version, key in (
                (ENGINE, version, "propagation_attempts"),
                (HOSTED, github_version, "github_propagation_attempts"),
            ):
                ok, report[key] = propagation_download(
                    download_command(python, project_version, wheels, project),
                    root,
                    env,
                )
                if not ok:
                    raise RuntimeError(
                        "exact PyPI " + project + " wheel unavailable after bounded "
                        "propagation attempts"
                    )
        wheel_files = list(wheels.glob("*.whl"))
        if len(wheel_files) != 2:
            raise RuntimeError("expected exactly the two requested wheels")
        wheel = wheel_for(wheel_files, ENGINE, version)
        github_wheel = wheel_for(wheel_files, HOSTED, github_version)
        report["wheel"] = {
            "name": wheel.name,
            "sha256": hashlib.sha256(wheel.read_bytes()).hexdigest(),
        }
        report["github_wheel"] = {
            "name": github_wheel.name,
            "sha256": hashlib.sha256(github_wheel.read_bytes()).hexdigest(),
        }
        require_wheel_digest(report["wheel"]["sha256"], expected_wheel_sha256)
        require_wheel_digest(
            report["github_wheel"]["sha256"], expected_github_wheel_sha256
        )
        report["expected_wheel_sha256"] = expected_wheel_sha256
        report["expected_github_wheel_sha256"] = expected_github_wheel_sha256
        command = [
            str(python),
            "-I",
            "-m",
            "pip",
            "--isolated",
            "--disable-pip-version-check",
            "install",
            "--no-cache-dir",
            "--index-url",
            "https://pypi.org/simple",
            "--retries",
            "1",
            "--timeout",
            "15",
            str(wheel),
            str(github_wheel),
        ]
        installed = subprocess.run(
            command, cwd=root, env=env, capture_output=True, text=True, timeout=180
        )
        report["installation_exit"] = installed.returncode
        if installed.returncode:
            raise RuntimeError("isolated exact-wheel dependency installation failed")
        inspect = "import importlib.metadata,json,review_sensei;print(json.dumps({'version':importlib.metadata.version('review-sensei'),'origin':review_sensei.__file__,'dependencies':{d.metadata['Name']:d.version for d in importlib.metadata.distributions()}}))"
        identity = subprocess.check_output(
            [str(python), "-I", "-c", inspect], cwd=root, env=env, text=True, timeout=15
        )
        report["installed"] = json.loads(identity)
        require_installed_distribution(report["installed"], version, environment)
        inspect = "import importlib.metadata,json,review_sensei_github;print(json.dumps({'version':importlib.metadata.version('review-sensei-github'),'origin':review_sensei_github.__file__,'requires':importlib.metadata.requires('review-sensei-github')}))"
        identity = subprocess.check_output(
            [str(python), "-I", "-c", inspect], cwd=root, env=env, text=True, timeout=15
        )
        report["installed_github"] = json.loads(identity)
        require_installed_distribution(
            report["installed_github"], github_version, environment
        )
        require_hosted_pin(report["installed_github"].get("requires"), version)
        if workflow_source is not None:
            report["v6_entry"] = workflow_source.smoke(
                python, root, env, wheel, github_wheel
            )
            if report["v6_entry"].get("installed_wheel_sha256") != {
                ENGINE: report["wheel"]["sha256"],
                HOSTED: report["github_wheel"]["sha256"],
            }:
                raise ValueError(
                    "installed v6 wheel digests differ from the source build"
                )
        deadline_ceiling = expected_review_deadline_ceiling(
            version, called_source=workflow_source is not None
        )
        report["expected_review_deadline_ceiling_seconds"] = deadline_ceiling
        for name in suites:
            destination = root / name
            command = [
                str(python),
                str(
                    scripts
                    / (operation_script if name == "operations" else name + ".py")
                ),
                "--expected-version",
                version,
                "--report",
                str(destination),
            ]
            command += deadline_suite_options(name, deadline_ceiling=deadline_ceiling)
            if name in HOSTED_SUITES:
                command += ["--expected-github-version", github_version]
            try:
                proc = subprocess.run(
                    command, cwd=root, env=env, capture_output=True, timeout=300
                )
                code, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
            except subprocess.TimeoutExpired as error:
                code, stdout, stderr = (
                    "TIMEOUT",
                    error.stdout or b"",
                    error.stderr or b"",
                )
            (root / (name + ".stdout.txt")).write_bytes(stdout)
            (root / (name + ".stderr.txt")).write_bytes(stderr)
            report["suites"].append(
                summarize_suite(
                    name,
                    code,
                    destination / "results.json",
                    version,
                    github_version,
                )
            )
        receipt_errors = [
            s["name"] + ": " + s["receipt_error"]
            for s in report["suites"]
            if "receipt_error" in s
        ]
        passed = not receipt_errors and all(
            x["exit"] == 0 and x["total"] > 0 and x["fail"] == 0
            for x in report["suites"]
        )
        report["status"] = "ERROR" if receipt_errors else "PASS" if passed else "FAIL"
        if receipt_errors:
            report["error"] = "; ".join(receipt_errors)
        exit_code = 0 if passed else 1
    except Exception as error:
        report["status"] = "ERROR"
        report["error"] = type(error).__name__ + ": " + str(error)
    finally:
        (root / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
