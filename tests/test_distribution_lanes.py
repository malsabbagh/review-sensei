from __future__ import annotations

import ast
import fnmatch
import importlib.util
import io
import json
import shlex
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = json.loads(
    (ROOT / "tests" / "fixtures" / "distribution-contract.json").read_text(
        encoding="utf-8"
    )
)


def _load_script(name: str):
    path = ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _manifest_directives() -> list[str]:
    manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    return [line.strip() for line in manifest.splitlines() if line.strip()]


def _manifest_covers(relative: str) -> bool:
    directives = _manifest_directives()
    for directive in directives:
        if directive.startswith("include "):
            pattern = directive.removeprefix("include ").strip()
            if fnmatch.fnmatchcase(relative, pattern):
                return True
            continue
        if not directive.startswith("graft "):
            continue
        grafted = directive.removeprefix("graft ").strip()
        if relative == grafted or relative.startswith(f"{grafted}/"):
            return True
    return False


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names


def _lane_modules() -> list[Path]:
    modules: list[Path] = []
    for relative in CONTRACT["lanes"]["dist_safe"]["discover"]:
        modules.extend(sorted((ROOT / relative).rglob("*.py")))
    return modules


class DistributionLaneTests(unittest.TestCase):
    def test_checkout_only_modules_exist_and_are_excluded_from_the_contract_lane(self):
        modules = CONTRACT["lanes"]["checkout_only"]["modules"]
        self.assertTrue(modules)
        for relative in modules:
            with self.subTest(relative=relative):
                self.assertTrue((ROOT / relative).is_file())
        for relative in CONTRACT["lanes"]["dist_safe"]["helpers"]:
            with self.subTest(helper=relative):
                self.assertTrue((ROOT / relative).is_file())
        for relative in CONTRACT["lanes"]["dist_safe"]["discover"]:
            with self.subTest(discover=relative):
                self.assertTrue((ROOT / relative).is_dir())

    def test_ci_and_manifest_match_the_recorded_distribution_contract(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        command = CONTRACT["supported_command"]
        self.assertIn(command["build"], ci)
        self.assertIn(command["record_digests"], ci)
        self.assertIn("pip install dist/*.whl", ci)
        self.assertIn('-I "$GITHUB_WORKSPACE/scripts/run_installed_test_suites.py"', ci)
        self.assertIn('--start-directory "$suite/dist_safe"', ci)
        self.assertIn('unittest discover -s "$suite/downstream" -v', ci)
        for excluded in (
            "docs",
            "examples",
            "evaluation",
            "scripts",
            "tests",
            ".github",
        ):
            self.assertIn(f"prune {excluded}", manifest)
        self.assertNotIn("graft tests/dist_safe", manifest)
        self.assertNotIn("graft tests/downstream", manifest)
        canary = ROOT / CONTRACT["canary"]["workflow"]
        self.assertTrue(canary.is_file())
        canary_text = canary.read_text(encoding="utf-8")
        self.assertIn(CONTRACT["canary"]["environment"], canary_text)

    def test_ci_lane_commands_match_the_contract_modulo_the_extracted_suite(self):
        """Tie CI's isolated runner and downstream command to the contract.

        Compared as argument lists rather than substrings, so shell quoting and
        the interpreter path are free to change while a dropped or reordered
        flag still fails. The canonical dist-safe command remains a supported
        sequential reproduction; CI uses a wrapper-preserving parallel runner
        over the same extracted directory and discovery pattern.
        """

        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        command = CONTRACT["supported_command"]
        self.assertEqual(
            shlex.split(command["run_dist_safe"]),
            [
                "python",
                "-I",
                "-m",
                "unittest",
                "discover",
                "-s",
                "tests/dist_safe",
                "-v",
            ],
        )
        invocations = [
            shlex.split(line.strip())
            for line in ci.replace("\\\n", " ").splitlines()
            if "scripts/run_installed_test_suites.py" in line
        ]
        self.assertEqual(len(invocations), 1)
        self.assertEqual(
            ["python", *invocations[0][1:]],
            [
                "python",
                "-I",
                "$GITHUB_WORKSPACE/scripts/run_installed_test_suites.py",
                "--start-directory",
                "$suite/dist_safe",
                "--workers",
                "4",
                "--pattern",
                "test*.py",
                "--split-module",
                "test_quarantine_contract.py",
                "--reviewed-local-hook",
                "test_approval_lifecycle_contract",
                "--reviewed-local-hook",
                "test_controlled_restart_contract",
                "--reviewed-local-hook",
                "test_default_human_inventory_contract",
                "--reviewed-local-hook",
                "test_native_group_contract",
                "--reviewed-local-hook",
                "test_provider_common_flow_contract",
                "--reviewed-local-hook",
                "test_quarantine_contract",
                "--costs",
                "$GITHUB_WORKSPACE/tests/fixtures/installed-unit-seconds.json",
                "--shard",
                "${{ matrix.shard }}/6",
                "--report",
                "$RUNNER_TEMP/installed-suite-timings.json",
            ],
        )
        invocations = [
            shlex.split(line.strip())
            for line in ci.splitlines()
            if "unittest discover" in line
        ]
        self.assertTrue(invocations)
        for key, lane in (("run_downstream", "downstream"),):
            canonical = shlex.split(command[key])
            self.assertIn(f"tests/{lane}", canonical)
            matching = [
                argv
                for argv in invocations
                if f"$suite/{lane}" in argv or f"tests/{lane}" in argv
            ]
            with self.subTest(lane=lane):
                self.assertEqual(len(matching), 1)
                normalised = [
                    "python" if index == 0 else argument
                    for index, argument in enumerate(matching[0])
                ]
                normalised = [
                    f"tests/{lane}" if argument == f"$suite/{lane}" else argument
                    for argument in normalised
                ]
                self.assertEqual(normalised, canonical)

    def test_core_only_negative_boundary_precedes_hosted_installation(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        canonical = shlex.split(CONTRACT["supported_command"]["assert_no_hosted"])
        commands = [
            shlex.split(line.strip())
            for line in ci.replace("\\\n", " ").splitlines()
            if line.strip().startswith('"$wheel_venv/bin/python"')
        ]
        negative = next(
            index
            for index, command in enumerate(commands)
            if ["python", *command[1:]] == canonical
        )
        hosted_install = next(
            index
            for index, command in enumerate(commands)
            if any("dist/github/" in argument for argument in command)
        )
        self.assertLess(negative, hosted_install)

    def test_installed_launcher_qualification_is_required_after_bare_wheel_checks(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        lane = CONTRACT["lanes"]["launcher_qualification"]
        self.assertFalse(lane["packaged"])
        self.assertEqual(lane["requirements"], "requirements/major-tag-validation.txt")
        bare = ci.index('"$wheel_venv/bin/python" -m pip check')
        tools = ci.index(
            '"$wheel_venv/bin/python" -m pip install -r "$GITHUB_WORKSPACE/requirements/major-tag-validation.txt"'
        )
        qualification = ci.index(
            '"$wheel_venv/bin/python" -I -m unittest discover -s "$suite/launcher_qualification" -v'
        )
        self.assertLess(bare, tools)
        self.assertLess(tools, qualification)
        for relative in lane["helpers"]:
            self.assertTrue((ROOT / relative).is_file(), relative)
        for directory in lane["discover"]:
            self.assertTrue(list((ROOT / directory).glob("test_*.py")))

    def test_ci_verifies_the_sdist_through_the_contract_verifier(self):
        """CI must not repeat the packaged allowlist as inline tar assertions."""

        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        verifier = CONTRACT["sdist_entries"]["verifier"]
        self.assertTrue((ROOT / verifier).is_file())
        self.assertIn(f"python {verifier}", ci)
        self.assertNotIn("tar -tzf dist/*.tar.gz | grep", ci)

    def test_manifest_covers_required_assets_and_prunes_excluded_directories(self):
        """Every required runtime schema stays in MANIFEST.in while repo bloat is pruned."""

        for relative in CONTRACT["sdist_entries"]["required"]:
            with self.subTest(required=relative):
                self.assertTrue((ROOT / relative).is_file())
                self.assertTrue(_manifest_covers(relative), relative)
        directives = _manifest_directives()
        for prefix in CONTRACT["sdist_entries"]["forbidden_prefixes"]:
            directory = prefix.rstrip("/")
            self.assertIn(f"prune {directory}", directives)
        self.assertFalse(any(d.startswith("graft ") for d in directives))

    def test_dist_safe_lane_imports_only_declared_helpers(self):
        """Every tests-root import in the lane must be a packaged helper."""

        helpers = set(CONTRACT["lanes"]["dist_safe"]["helpers"])
        lane_modules = _lane_modules()
        self.assertTrue(lane_modules)
        for module in lane_modules:
            for name in sorted(_top_level_imports(module)):
                candidate = ROOT / "tests" / f"{name}.py"
                if not candidate.is_file():
                    continue
                with self.subTest(module=module.name, imported=name):
                    self.assertIn(f"tests/{name}.py", helpers)

    def test_packaged_helper_closure_is_installation_safe(self):
        """Every installed journey resolves only declared extracted helpers."""
        helpers = set(CONTRACT["lanes"]["dist_safe"]["helpers"])
        pending = _lane_modules()
        inspected: set[Path] = set()
        runtime = {"review_sensei", "review_sensei_github"}
        while pending:
            module = pending.pop()
            if module in inspected:
                continue
            inspected.add(module)
            for name in _top_level_imports(module) - sys.stdlib_module_names - runtime:
                relative = f"tests/{name}.py"
                with self.subTest(module=module.name, imported=name):
                    self.assertIn(relative, helpers)
                    self.assertTrue((ROOT / relative).is_file())
                if relative in helpers and (ROOT / relative).is_file():
                    pending.append(ROOT / relative)
        self.assertIn(ROOT / "tests/test_override_metadata_integration.py", inspected)
        self.assertIn(ROOT / "tests/test_review_run.py", inspected)
        self.assertIn(ROOT / "tests/test_action_run.py", inspected)
        self.assertIn(ROOT / "tests/test_action_reply_entry.py", inspected)

    def test_dist_safe_lane_imports_nothing_beyond_the_installed_artifact(self):
        """The lane proves the artifact is self-sufficient, so bound its imports.

        The wheel venv installs ``dist/*.whl`` and its runtime dependencies only,
        never ``requirements/ci.txt``, so an import outside the standard library,
        the package itself, and the declared helpers would rely on something the
        lane does not install.
        """

        declared = {
            Path(relative).stem
            for relative in CONTRACT["lanes"]["dist_safe"]["helpers"]
            if relative.endswith(".py")
        }
        allowed = (
            set(sys.stdlib_module_names)
            | {
                "review_sensei",
                "review_sensei_github",
            }
            | declared
        )
        for module in _lane_modules():
            for name in sorted(_top_level_imports(module)):
                with self.subTest(module=module.name, imported=name):
                    self.assertIn(name, allowed)

    def test_sdist_verifier_fails_closed_on_missing_and_forbidden_entries(self):
        verifier = _load_script(Path(CONTRACT["sdist_entries"]["verifier"]).name)
        required = verifier.required_entries(CONTRACT)
        forbidden = verifier.forbidden_entries(CONTRACT)
        self.assertIn("src/review_sensei/schemas/review-category.schema.json", required)
        self.assertIn("tests/test_ci_policy.py", forbidden)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            complete = self._write_archive(root / "complete.tar.gz", required)
            self.assertEqual(verifier.check(complete, CONTRACT), [])
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(verifier.main([str(complete)]), 0)
            self.assertIn("required entries present", stdout.getvalue())

            dropped = sorted(
                set(required)
                - {"src/review_sensei/schemas/review-category.schema.json"}
            )
            incomplete = self._write_archive(root / "incomplete.tar.gz", dropped)
            problems = verifier.check(incomplete, CONTRACT)
            self.assertEqual(
                problems,
                [
                    "missing from sdist: src/review_sensei/schemas/review-category.schema.json"
                ],
            )
            self.assertEqual(verifier.main([str(incomplete)]), 1)

            leaked = self._write_archive(
                root / "leaked.tar.gz",
                [*required, "docs/README.md", "tests/test_ci_policy.py"],
            )
            self.assertEqual(
                verifier.check(leaked, CONTRACT),
                [
                    "excluded repository path packaged in sdist: docs/README.md",
                    "excluded repository path packaged in sdist: tests/test_ci_policy.py",
                    "checkout-only module packaged in sdist: tests/test_ci_policy.py",
                ],
            )

    def test_sdist_verifier_resolves_one_archive_and_rejects_stale_archives(self):
        verifier = _load_script(Path(CONTRACT["sdist_entries"]["verifier"]).name)
        glob = CONTRACT["archive_identification"]["sdist_glob"]
        with tempfile.TemporaryDirectory() as directory:
            fake_root = Path(directory)
            (fake_root / "dist").mkdir()
            with mock.patch.object(verifier, "ROOT", fake_root):
                explicit = fake_root / "explicit.tar.gz"
                self.assertEqual(verifier.resolve_archive(CONTRACT, explicit), explicit)
                with self.assertRaises(SystemExit) as empty:
                    verifier.resolve_archive(CONTRACT, None)
                self.assertIn(glob, str(empty.exception))
                built = fake_root / "dist" / "review_sensei-1.2.3.tar.gz"
                built.touch()
                self.assertEqual(verifier.resolve_archive(CONTRACT, None), built)
                (fake_root / "dist" / "review_sensei-0.9.0.tar.gz").touch()
                with self.assertRaises(SystemExit) as stale:
                    verifier.resolve_archive(CONTRACT, None)
                self.assertIn("remove stale archives", str(stale.exception))

    def test_sdist_verifier_requires_a_single_review_sensei_root(self):
        verifier = _load_script(Path(CONTRACT["sdist_entries"]["verifier"]).name)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            loose = self._write_archive(
                root / "loose.tar.gz",
                ["tests/packaging_guard.py"],
                extra_members=["PKG-INFO"],
            )
            with self.assertRaises(SystemExit) as caught:
                verifier.archive_entries(loose)
            self.assertIn(
                "exactly one top-level sdist directory", str(caught.exception)
            )
            renamed = self._write_archive(
                root / "renamed.tar.gz",
                ["tests/packaging_guard.py"],
                prefix="other-1.0",
            )
            with self.assertRaises(SystemExit) as rejected:
                verifier.archive_entries(renamed)
            self.assertIn("unexpected sdist root", str(rejected.exception))

    def _write_archive(
        self,
        path: Path,
        entries: list[str],
        *,
        prefix: str = "review_sensei-0.0.0",
        extra_members: list[str] | None = None,
    ) -> Path:
        payload = b"placeholder\n"
        members = [f"{prefix}/{relative}" for relative in entries]
        members.extend(extra_members or [])
        with tarfile.open(path, "w:gz") as tar:
            for name in members:
                info = tarfile.TarInfo(name)
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
        return path


if __name__ == "__main__":
    unittest.main()
