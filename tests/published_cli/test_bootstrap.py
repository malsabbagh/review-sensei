"""Credential-free publication/installer contracts; no network or package install."""

import argparse
import ast
import base64
import hashlib
import io
import json
import os
import runpy
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from itertools import product
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from published_cli_release_gate import (
    main as gate_main,
)
from published_cli_release_gate import (
    published_job,
    recheck,
    release_identity,
)
from qualify_published_cli import (
    HISTORICAL_DIGESTS,
    HISTORICAL_PAIR,
    HISTORICAL_SUITES,
    HOSTED_MANIFEST,
    OPERATION_CONTRACTS,
    SOURCE_ROOT,
    ReviewResourceContract,
    clean_environment,
    deadline_suite_options,
    download_command,
    exact_version,
    expected_review_resources,
    operation_fixture,
    operation_inventory,
    propagation_download,
    qualification_mode,
    require_hosted_pin,
    require_installed_distribution,
    require_wheel_digest,
    selected_suites,
    summarize_suite,
    validate_receipt,
    wheel_for,
)
from qualify_published_cli import (
    main as qualify_main,
)

# Do not use the next patch number. A prepared release can acquire a
# recognized source profile before its published regression lane runs.
UNCATALOGUED = "999.999.999"


def _find_unstaged_operation_fixture_imports(
    source_root: Path,
    manifest: dict[str, str],
    contracts: dict[str, tuple[tuple[str, str], ...]],
) -> list[tuple[str, int, str]]:
    """Find static ``tests.*`` imports missing from a staged operation manifest.

    Follows top-level statements (outside ``tests/github/*.py`` ``__main__``
    guards), class-definition-time code for every class, non-``TestCase``
    helpers, and contract classes with their transitive local and cross-module
    imported bases and helper classes. Dynamic imports (such as ``importlib``)
    remain covered by the isolated wheel qualification lane.
    """
    staged_modules: set[str] = set()
    for rel in manifest:
        if not (rel.startswith("tests/") and rel.endswith(".py")):
            continue
        dotted = rel[:-3].replace("/", ".")
        staged_modules.add(dotted)
        if dotted.endswith(".__init__"):
            staged_modules.add(dotted[: -len(".__init__")])

    contract_classes: dict[str, set[str]] = {}
    for entries in contracts.values():
        for module, contract in entries:
            contract_classes.setdefault(f"tests/github/{module}.py", set()).add(
                contract
            )

    def _module_exists_in_source(module_name: str) -> bool:
        base = source_root.joinpath(*module_name.split("."))
        return base.with_suffix(".py").is_file() or (base / "__init__.py").is_file()

    def _resolve_import_from(current_pkg: str, node: ast.ImportFrom) -> str:
        if node.level > 0:
            parts = current_pkg.split(".")
            up = node.level - 1
            base_parts = parts[: len(parts) - up] if up else parts
            return ".".join(
                [*base_parts, *(node.module.split(".") if node.module else [])]
            )
        return node.module or ""

    def _package_for_rel(rel: str) -> str:
        current_pkg = rel[:-3].replace("/", ".")
        if current_pkg.endswith(".__init__"):
            return current_pkg[: -len(".__init__")]
        return current_pkg.rsplit(".", 1)[0]

    def _is_main_guard(node: ast.AST) -> bool:
        if not isinstance(node, ast.If):
            return False
        test = node.test
        if (
            not isinstance(test, ast.Compare)
            or len(test.ops) != 1
            or not isinstance(test.ops[0], ast.Eq)
            or len(test.comparators) != 1
        ):
            return False
        left, right = test.left, test.comparators[0]
        return (
            isinstance(left, ast.Name)
            and left.id == "__name__"
            and isinstance(right, ast.Constant)
            and right.value == "__main__"
        ) or (
            isinstance(right, ast.Name)
            and right.id == "__name__"
            and isinstance(left, ast.Constant)
            and left.value == "__main__"
        )

    def _class_definition_time_nodes(cls: ast.ClassDef) -> list[ast.AST]:
        nodes: list[ast.AST] = [*cls.bases, *cls.keywords, *cls.decorator_list]
        for stmt in cls.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                nodes.extend(stmt.decorator_list)
                nodes.extend(stmt.args.defaults)
                nodes.extend(d for d in stmt.args.kw_defaults if d is not None)
            elif isinstance(stmt, ast.ClassDef):
                nodes.extend(_class_definition_time_nodes(stmt))
            else:
                nodes.append(stmt)
        return nodes

    py_rels = [
        rel
        for rel in sorted(manifest)
        if rel.startswith("tests/") and rel.endswith(".py")
    ]
    trees = {
        rel: ast.parse((source_root / rel).read_bytes(), filename=rel)
        for rel in py_rels
    }
    github_rels = [rel for rel in py_rels if rel.startswith("tests/github/")]

    module_class_defs: dict[str, dict[str, ast.ClassDef]] = {}
    non_class_roots: dict[str, list[ast.AST]] = {}
    class_def_time_roots: dict[str, list[ast.AST]] = {}
    for rel in github_rels:
        tree = trees[rel]
        class_defs = {
            node.name: node for node in tree.body if isinstance(node, ast.ClassDef)
        }
        module_class_defs[rel] = class_defs
        top_roots: list[ast.AST] = []
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                continue
            if _is_main_guard(node):
                assert isinstance(node, ast.If)
                top_roots.extend(node.orelse)
                continue
            top_roots.append(node)
        non_class_roots[rel] = top_roots
        def_time: list[ast.AST] = []
        for cls_node in class_defs.values():
            def_time.extend(_class_definition_time_nodes(cls_node))
        class_def_time_roots[rel] = def_time

    imported_symbols: dict[str, dict[str, tuple[str, str]]] = {
        rel: {} for rel in github_rels
    }
    imported_modules: dict[str, dict[str, str]] = {rel: {} for rel in github_rels}
    for rel in github_rels:
        current_pkg = _package_for_rel(rel)
        for root in non_class_roots[rel]:
            for node in ast.walk(root):
                if isinstance(node, ast.ImportFrom):
                    module_name = _resolve_import_from(current_pkg, node)
                    target_rel = f"{module_name.replace('.', '/')}.py"
                    for alias in node.names:
                        if alias.name == "*":
                            continue
                        bound_name = alias.asname or alias.name
                        if (
                            target_rel in module_class_defs
                            and alias.name in module_class_defs[target_rel]
                        ):
                            imported_symbols[rel][bound_name] = (
                                target_rel,
                                alias.name,
                            )
                        child_rel = f"{module_name.replace('.', '/')}/{alias.name}.py"
                        if child_rel in module_class_defs:
                            imported_modules[rel][bound_name] = child_rel
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        target_rel = f"{alias.name.replace('.', '/')}.py"
                        if target_rel in module_class_defs:
                            bound_name = alias.asname or alias.name.split(".", 1)[0]
                            if alias.asname:
                                imported_modules[rel][bound_name] = target_rel

    def _referenced_classes(rel: str, root: ast.AST) -> list[tuple[str, str]]:
        refs: list[tuple[str, str]] = []
        local_defs = module_class_defs[rel]
        sym_map = imported_symbols[rel]
        mod_map = imported_modules[rel]
        for sub in ast.walk(root):
            if isinstance(sub, ast.Name):
                if sub.id in local_defs:
                    refs.append((rel, sub.id))
                if sub.id in sym_map:
                    refs.append(sym_map[sub.id])
            elif isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name):
                target_rel = mod_map.get(sub.value.id)
                if target_rel and sub.attr in module_class_defs[target_rel]:
                    refs.append((target_rel, sub.attr))
        return refs

    testcase_classes: set[tuple[str, str]] = set()
    changed = True
    while changed:
        changed = False
        for rel in github_rels:
            for cls_name, cls_node in module_class_defs[rel].items():
                key = (rel, cls_name)
                if key in testcase_classes:
                    continue
                for base in cls_node.bases:
                    is_tc = (
                        (isinstance(base, ast.Name) and base.id == "TestCase")
                        or (isinstance(base, ast.Attribute) and base.attr == "TestCase")
                        or (
                            isinstance(base, ast.Name)
                            and (
                                (rel, base.id) in testcase_classes
                                or imported_symbols[rel].get(base.id)
                                in testcase_classes
                            )
                        )
                        or (
                            isinstance(base, ast.Attribute)
                            and isinstance(base.value, ast.Name)
                            and (
                                imported_modules[rel].get(base.value.id),
                                base.attr,
                            )
                            in testcase_classes
                        )
                    )
                    if is_tc:
                        testcase_classes.add(key)
                        changed = True
                        break

    queue: list[tuple[str, str]] = []
    for rel, names in contract_classes.items():
        for name in names:
            queue.append((rel, name))
    for rel in github_rels:
        for cls_name in module_class_defs[rel]:
            key = (rel, cls_name)
            if key not in testcase_classes:
                queue.append(key)
        for root in (*non_class_roots[rel], *class_def_time_roots[rel]):
            queue.extend(_referenced_classes(rel, root))

    reachable: set[tuple[str, str]] = set()
    while queue:
        key = queue.pop()
        target_rel, cls_name = key
        if key in reachable or cls_name not in module_class_defs.get(target_rel, {}):
            continue
        reachable.add(key)
        queue.extend(
            _referenced_classes(target_rel, module_class_defs[target_rel][cls_name])
        )

    missing: list[tuple[str, int, str]] = []
    for rel in py_rels:
        if rel.startswith("tests/github/"):
            roots: list[ast.AST] = [
                *non_class_roots[rel],
                *class_def_time_roots[rel],
                *(
                    module_class_defs[rel][name]
                    for name in module_class_defs[rel]
                    if (rel, name) in reachable
                ),
            ]
        else:
            roots = [trees[rel]]

        current_pkg = _package_for_rel(rel)
        for root in roots:
            for node in ast.walk(root):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "tests" or alias.name.startswith("tests."):
                            if alias.name not in staged_modules:
                                missing.append((rel, node.lineno, alias.name))
                elif isinstance(node, ast.ImportFrom):
                    module_name = _resolve_import_from(current_pkg, node)
                    if not (module_name == "tests" or module_name.startswith("tests.")):
                        continue
                    if module_name not in staged_modules:
                        missing.append((rel, node.lineno, module_name))
                        continue
                    for alias in node.names:
                        if alias.name == "*":
                            continue
                        candidate = f"{module_name}.{alias.name}"
                        if (
                            _module_exists_in_source(candidate)
                            and candidate not in staged_modules
                        ):
                            missing.append((rel, node.lineno, candidate))
    return missing


class BootstrapContracts(unittest.TestCase):
    def test_comparison_rejects_crossed_targets_before_inspecting_a_release(self):
        probe = Path(__file__).with_name("compare_review_wheels.py")
        for target, installed in (
            ("0.9.4", "0.9.5"),
            ("0.9.5", "0.9.4"),
            ("0.9.5", UNCATALOGUED),
        ):
            with self.subTest(target=target, installed=installed):
                result = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        str(probe),
                        "unused-release",
                        "unused-wheels",
                        installed,
                        "--target",
                        target,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(
                    "installed version must match --target or a locked historical control",
                    result.stderr,
                )

    def test_checkout_profile_admits_its_exact_version_only(self):
        version = tomllib.loads((SOURCE_ROOT / "pyproject.toml").read_text())[
            "project"
        ]["version"]
        for source in ("published", "called-source", "stable-published"):
            with self.subTest(source=source):
                self.assertEqual(
                    expected_review_resources(version, wheel_source=source),
                    ReviewResourceContract(64, 600, 1800, 4, 2),
                )
                with self.assertRaisesRegex(ValueError, "No review resource contract"):
                    expected_review_resources(UNCATALOGUED, wheel_source=source)

    def test_review_resources_distinguish_same_version_wheels(self):
        for version, source, calls, default, ceiling, attempts, rejections in (
            (HISTORICAL_PAIR[0], "published", 32, 120, 600, 2, 1),
            ("0.8.14", "published", 32, 120, 600, 2, 1),
            ("0.9.0", "published", 32, 120, 600, 2, 1),
            ("0.9.3", "published", 64, 120, 600, 2, 1),
            ("0.9.3", "called-source", 64, 600, 1800, 4, 2),
            ("0.9.3", "signed-v6-baseline", 64, 600, 900, 2, 1),
        ):
            with self.subTest(version=version, source=source):
                self.assertEqual(
                    expected_review_resources(version, wheel_source=source),
                    ReviewResourceContract(
                        calls, default, ceiling, attempts, rejections
                    ),
                )
        for version, source in (
            (UNCATALOGUED, "published"),
            (UNCATALOGUED, "called-source"),
            ("0.9.5", "signed-v6-baseline"),
            ("0.6.23", "called-source"),
            ("0.9.3", "other"),
        ):
            with (
                self.subTest(version=version, source=source),
                self.assertRaisesRegex(ValueError, "No review resource contract"),
            ):
                expected_review_resources(version, wheel_source=source)

    def test_new_wheel_profiles_have_independent_exact_version_expectations(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "tests/published_cli").mkdir(parents=True)
            (root / "pyproject.toml").write_text(
                '[project]\nname = "review-sensei"\nversion = "0.9.5"\n'
            )
            profile = root / "tests/published_cli/source-resource-profile.txt"
            profile.write_bytes(b"review-resource-profile:v1:deadline-1800\n")
            with patch("qualify_published_cli.SOURCE_ROOT", root):
                for source in ("published", "called-source", "stable-published"):
                    self.assertEqual(
                        expected_review_resources("0.9.5", wheel_source=source),
                        ReviewResourceContract(64, 600, 1800, 4, 2),
                    )
                with self.assertRaisesRegex(ValueError, "No review resource contract"):
                    expected_review_resources("0.9.6", wheel_source="stable-published")
                profile.write_bytes(b"arbitrary profile")
                with self.assertRaisesRegex(ValueError, "No review resource contract"):
                    expected_review_resources("0.9.5", wheel_source="called-source")

    def test_stable_cli_requires_both_digest_pins_before_running(self):
        with tempfile.TemporaryDirectory() as d, redirect_stderr(io.StringIO()) as out:
            with (
                self.assertRaises(SystemExit) as result,
                patch.object(
                    sys,
                    "argv",
                    [
                        "qualify_published_cli.py",
                        "--stable-published",
                        "--version",
                        "0.9.5",
                        "--github-version",
                        "0.3.40",
                        "--output",
                        d + "/out",
                        "--expected-wheel-sha256",
                        "a" * 64,
                    ],
                ),
            ):
                qualify_main()
            self.assertEqual(result.exception.code, 2)
            self.assertIn("requires both wheel digests", out.getvalue())

    def test_resource_suites_receive_wheel_source(self):
        for suite in ("qualify", "seam_boundaries", "transports", "operations"):
            with self.subTest(suite=suite):
                self.assertEqual(
                    deadline_suite_options(suite, wheel_source="called-source"),
                    ["--wheel-source", "called-source"]
                    if suite != "operations"
                    else [],
                )
        with self.assertRaisesRegex(argparse.ArgumentTypeError, "exact X.Y.Z"):
            expected_review_resources("0.9", wheel_source="called-source")

    def test_valid_resource_contracts_reach_wheel_check(self):
        # Exercise each real parser, stopping at the first package lookup so
        # this bootstrap test never needs to install or execute a wheel. Use
        # the driver's pin so a drifted standalone baseline fails this test.
        contracts = (
            (*HISTORICAL_PAIR, "published", 600),
            ("0.8.14", "0.3.20", "published", 600),
            ("0.9.3", "0.3.38", "published", 600),
            ("0.9.3", "0.3.38", "called-source", 1800),
            ("0.9.3", "0.3.38", "signed-v6-baseline", 900),
        )
        for suite, (version, github, source, ceiling) in product(
            ("qualify", "seam_boundaries", "transports"), contracts
        ):
            with (
                self.subTest(suite=suite, version=version, source=source),
                tempfile.TemporaryDirectory() as directory,
            ):
                script = Path(__file__).with_name(suite + ".py")
                argv = [
                    str(script),
                    "--expected-version",
                    version,
                    "--wheel-source",
                    source,
                    "--review-deadline-ceiling-seconds",
                    str(ceiling),
                    "--report",
                    directory,
                ]
                if suite == "qualify":
                    argv += ["--expected-github-version", github]
                with (
                    patch.object(sys, "argv", argv),
                    patch(
                        "importlib.metadata.version", side_effect=LookupError
                    ) as lookup,
                    self.assertRaises(LookupError),
                ):
                    runpy.run_path(str(script), run_name="__main__")
                lookup.assert_called_once_with("review-sensei")

    def test_standalone_deadline_suites_reject_invalid_contracts_before_loading_wheels(
        self,
    ):
        for suite in ("qualify", "seam_boundaries"):
            script = Path(__file__).with_name(suite + ".py")
            for version, source, ceiling, message in (
                ("0.9.3", "published", "0", "requires a 600-second"),
                ("0.9.3", "published", "-1", "requires a 600-second"),
                ("0.9.3", "called-source", "1200", "requires a 1800-second"),
                ("0.9.3", "called-source", "600", "requires a 1800-second"),
                ("0.9.3", "signed-v6-baseline", "1800", "requires a 900-second"),
                ("0.9.3", "published", "1800", "requires a 600-second"),
                ("0.6.23", "published", "900", "requires a 600-second"),
                ("0.6.23", "called-source", "600", "No review resource contract"),
                (UNCATALOGUED, "published", "1800", "No review resource contract"),
            ):
                with self.subTest(
                    suite=suite, version=version, source=source, ceiling=ceiling
                ):
                    with tempfile.TemporaryDirectory() as directory:
                        report = Path(directory) / "report"
                        command = [
                            sys.executable,
                            "-IS",
                            str(script),
                            "--expected-version",
                            version,
                            "--wheel-source",
                            source,
                            "--review-deadline-ceiling-seconds",
                            ceiling,
                            "--report",
                            str(report),
                        ]
                        if suite == "qualify":
                            command += ["--expected-github-version", "0.3.38"]
                        result = subprocess.run(
                            command, capture_output=True, text=True, timeout=20
                        )
                        self.assertEqual(result.returncode, 2, result.stderr)
                        self.assertIn(message, result.stderr)
                        self.assertFalse(report.exists())

    def test_standalone_resource_check_refuses_same_version_wheel_swaps(self):
        # Version lookup alone succeeds on a swapped 0.9.3 wheel. Simulate
        # the installed seam independently of the expectation catalog.
        for suite, (source, installed_default, installed_ceiling) in product(
            ("qualify", "seam_boundaries"),
            (
                ("published", 600_000, 1_800_000),
                ("called-source", 120_000, 600_000),
                ("called-source", 600_000, 900_000),
                ("signed-v6-baseline", 600_000, 1_800_000),
            ),
        ):
            with (
                self.subTest(suite=suite, source=source),
                tempfile.TemporaryDirectory() as temp,
            ):
                report = Path(temp) / "report"
                module = Path(temp) / "site-packages" / "review_sensei" / "outcomes.py"
                package = ModuleType("review_sensei")
                package.outcomes = SimpleNamespace(
                    __file__=str(module),
                    RESOURCE_BUDGET_MAX_PROVIDER_CALLS_CEILING=64,
                    RESOURCE_BUDGET_TIMEOUT_MS_CEILING=installed_ceiling,
                    ResourceBudget=lambda: SimpleNamespace(
                        timeout_ms=installed_default
                    ),
                )
                script = Path(__file__).with_name(suite + ".py")
                argv = [
                    str(script),
                    "--expected-version",
                    "0.9.3",
                    "--wheel-source",
                    source,
                    "--report",
                    str(report),
                ]
                if suite == "qualify":
                    argv += ["--expected-github-version", "0.3.38"]
                stderr = io.StringIO()
                with (
                    patch.object(sys, "argv", argv),
                    patch.dict(sys.modules, {"review_sensei": package}),
                    patch("importlib.metadata.version", return_value="0.9.3"),
                    patch(
                        "importlib.metadata.distribution",
                        return_value=SimpleNamespace(locate_file=lambda _: module),
                    ),
                    redirect_stderr(stderr),
                    self.assertRaises(SystemExit) as refused,
                ):
                    runpy.run_path(str(script), run_name="__main__")
                self.assertEqual(refused.exception.code, 2)
                self.assertIn(
                    f"installed ResourceBudget differs from the {source}",
                    stderr.getvalue(),
                )
                self.assertFalse(report.exists())

    def test_uncatalogued_release_refuses_before_installing_any_wheels(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "qualification"
            with (
                patch.object(
                    sys,
                    "argv",
                    [
                        "qualify_published_cli.py",
                        "--version",
                        UNCATALOGUED,
                        "--github-version",
                        "0.3.40",
                        "--output",
                        str(output),
                    ],
                ),
                patch("qualify_published_cli.venv.EnvBuilder") as install,
                redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(qualify_main(), 1)
            install.assert_not_called()
            report = json.loads((output / "summary.json").read_text())
            self.assertIn(
                f"No review resource contract for published {UNCATALOGUED}",
                report["error"],
            )
            self.assertFalse((output / "environment").exists())

    def test_missing_current_fixture_fails_before_install_with_error_receipt(self):
        import shutil

        source = (
            Path(__file__).resolve().parents[2] / "scripts/qualify_published_cli.py"
        )
        for missing in (
            "operations.py",
            "operation_state.py",
            "v6_operations.py",
            "v6_workflow_smoke.py",
            "lifecycle.py",
            "test_v6_installed_recovery.py",
            "test_v6_installed_reply_receipts.py",
            "test_v6_restartable_batching_and_delivery.py",
        ):
            with (
                self.subTest(missing=missing),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                driver = root / "scripts/qualify_published_cli.py"
                driver.parent.mkdir()
                shutil.copyfile(source, driver)
                original = SOURCE_ROOT
                fixtures = operation_fixture(
                    original, selected_suites(None), "current-lifecycle"
                )
                for name in fixtures:
                    if Path(name).name != missing:
                        path = root / name
                        path.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(original / name, path)
                output = root / "qualification"
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        str(driver),
                        "--version",
                        "0.8.14",
                        "--github-version",
                        "0.3.20",
                        "--output",
                        str(output),
                    ],
                    env=clean_environment(root / "home"),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(proc.returncode, 1)
                self.assertNotIn("Traceback", proc.stderr)
                report = json.loads((output / "summary.json").read_text())
                self.assertEqual(report["status"], "ERROR")
                self.assertIn(missing, report["error"])
                self.assertFalse((output / "environment").exists())

    def test_current_operations_launch_isolated_children_with_the_selected_wheels(self):
        from qualify_published_cli import run_installed_suite

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, mode, isolated in (
                ("operations", "current-lifecycle", True),
                ("operation_state", "stable-published", True),
                ("operations", "historical-regression", False),
                ("operation_state", "historical-regression", False),
            ):
                with (
                    self.subTest(name=name, mode=mode),
                    patch(
                        "subprocess.run",
                        return_value=subprocess.CompletedProcess([], 0, b"", b""),
                    ) as launch,
                ):
                    run_installed_suite(
                        sys.executable,
                        root,
                        clean_environment(root),
                        name,
                        "1",
                        "2",
                        mode=mode,
                        wheel_source="published",
                    )
                    args = launch.call_args.args[0]
                    self.assertEqual("-I" in args, isolated)
                    self.assertEqual("--wheels" in args, isolated)
                    if isolated:
                        self.assertEqual(
                            args[args.index("--wheels") + 1], str(root / "wheels")
                        )

    def test_operation_wheels_match_the_installed_bytes(self):
        from zipfile import ZipFile

        fixtures = Path(__file__).resolve().parent
        with patch.object(sys, "path", [str(fixtures), *sys.path]):
            from v6_operations import verified_product_files

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            wheel = root / "example.whl"
            path = "example/main.py"
            (root / "example").mkdir()
            (root / path).write_bytes(b"original")
            with ZipFile(wheel, "w") as archive:
                archive.writestr(path, b"original")
                archive.writestr("example.dist-info/RECORD", b"rewritten by pip")
            info = {
                "url": wheel.resolve().as_uri(),
                "archive_info": {
                    "hashes": {"sha256": hashlib.sha256(wheel.read_bytes()).hexdigest()}
                },
            }
            dist = SimpleNamespace(
                locate_file=lambda name: root / name,
                read_text=lambda name: json.dumps(info),
            )
            with (
                patch.object(sys, "prefix", str(root)),
                patch("importlib.metadata.distribution", return_value=dist),
            ):
                self.assertEqual(verified_product_files("example", wheel), 1)
                with self.assertRaisesRegex(ValueError, "no product files"):
                    verified_product_files("empty", wheel)
                (root / path).write_bytes(b"edited")
                with self.assertRaisesRegex(ValueError, "main.py"):
                    verified_product_files("example", wheel)
                info["archive_info"]["hashes"]["sha256"] = "0" * 64
                with self.assertRaisesRegex(ValueError, "selected local wheel"):
                    verified_product_files("example", wheel)

    def test_operation_socket_guard_records_swallowed_errors(self):
        import socket

        fixtures = Path(__file__).resolve().parent
        with patch.object(sys, "path", [str(fixtures), *sys.path]):
            from v6_operations import offline

        with socket.socket() as sock:
            for target, method in (
                (socket, "create_connection"),
                (sock, "connect"),
                (sock, "connect_ex"),
            ):
                with (
                    self.subTest(method=method),
                    self.assertRaisesRegex(AssertionError, "network attempted"),
                    offline(),
                ):
                    with self.assertRaisesRegex(AssertionError, "unexpected network"):
                        getattr(target, method)(("127.0.0.1", 1))

    def test_operation_bootstrap_failure_keeps_diagnostics_without_test_counts(self):
        for name in ("operations", "operation_state"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / name
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(Path(__file__).with_name(name + ".py").resolve()),
                        "--expected-version",
                        UNCATALOGUED,
                        "--expected-github-version",
                        UNCATALOGUED,
                        "--report",
                        str(output),
                    ],
                    env=clean_environment(Path(directory) / "home"),
                    cwd=directory,
                    capture_output=True,
                    timeout=15,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(b"Traceback", proc.stderr)
                result = output / "results.json"
                raw = json.loads(result.read_text())
                self.assertIs(raw["execution_complete"], False)
                self.assertNotIn("total", raw)
                entry = summarize_suite(
                    name, proc.returncode, result, UNCATALOGUED, UNCATALOGUED
                )
                self.assertIsNone(entry["total"])
                self.assertIn(raw["error_type"], entry["receipt_error"])

    def test_operation_support_is_scoped_to_the_selected_lane(self):
        source = ("qualify", "transports", "seam_boundaries", "lifecycle")
        with tempfile.TemporaryDirectory() as empty:
            self.assertIsNone(
                operation_fixture(Path(empty), source, "v6-workflow-source")
            )
        checkout = SOURCE_ROOT
        current = operation_fixture(
            checkout, selected_suites(None), "current-lifecycle"
        )
        self.assertEqual(
            current,
            operation_fixture(checkout, selected_suites(None), "stable-published"),
        )
        self.assertIn("tests/published_cli/operation_state.py", current)
        self.assertIn("tests/github/test_v6_installed_recovery.py", current)
        replies = "tests/github/test_v6_installed_reply_receipts.py"
        self.assertIn(replies, current)
        for path, digest in current.items():
            self.assertEqual(
                digest, hashlib.sha256((checkout / path).read_bytes()).hexdigest()
            )
            self.assertNotIn("historical", path)
        review = operation_fixture(checkout, ("operations",), "current-lifecycle")
        self.assertNotIn("tests/published_cli/operation_state.py", review)
        self.assertNotIn("tests/github/test_v6_installed_recovery.py", review)
        self.assertNotIn(replies, review)
        state = operation_fixture(checkout, ("operation_state",), "current-lifecycle")
        self.assertNotIn("tests/published_cli/operations.py", state)
        self.assertIn("tests/published_cli/operation_state.py", state)
        self.assertIn(replies, state)
        for shared in (
            "tests/support/framed_response.py",
            "tests/support/v6_decision_fixture.py",
            "tests/published_cli/v6_operations.py",
            "tests/published_cli/v6_workflow_smoke.py",
            "tests/published_cli/lifecycle.py",
        ):
            self.assertIn(shared, state)
            self.assertIn(shared, review)
        historical = operation_fixture(
            checkout, HISTORICAL_SUITES, "historical-regression"
        )
        self.assertEqual(
            set(historical),
            {
                "tests/published_cli/qualify.py",
                "tests/published_cli/historical_operations.py",
                "tests/published_cli/historical_operation_state.py",
                "tests/published_cli/operation_child.py",
            },
        )

    def test_staged_operations_can_import_their_shared_fixture_identity(self):
        from qualify_published_cli import stage_operations

        with tempfile.TemporaryDirectory() as temp:
            for suite in ("operations", "operation_state"):
                with self.subTest(suite=suite):
                    stage = Path(temp) / suite
                    archive = operation_fixture(
                        SOURCE_ROOT, (suite,), "stable-published"
                    )
                    stage_operations(stage, archive)
                    # -I -S rules out the checkout, an editable install, and site-packages.
                    result = subprocess.run(
                        [
                            sys.executable,
                            "-I",
                            "-S",
                            "-c",
                            "import sys; from pathlib import Path;"
                            "root = Path(sys.argv[1]).resolve(); sys.path.insert(0, str(root));"
                            "from tests.support import v6_fixture_identity as ident;"
                            "assert Path(ident.__file__).resolve() == "
                            "root / 'tests/support/v6_fixture_identity.py'",
                            str(stage),
                        ],
                        cwd=temp,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_operation_fixture_tests_imports_are_self_contained(self):
        for suite in ("operations", "operation_state"):
            with self.subTest(suite=suite):
                manifest = operation_fixture(SOURCE_ROOT, (suite,), "stable-published")
                missing = _find_unstaged_operation_fixture_imports(
                    SOURCE_ROOT, manifest, {suite: OPERATION_CONTRACTS[suite]}
                )
                self.assertEqual(
                    missing,
                    [],
                    f"Unstaged tests.* imports found in {suite} fixtures: {missing}",
                )

    def test_operation_fixture_import_check_catches_composed_helper_class(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            github_dir = root / "tests/github"
            github_dir.mkdir(parents=True)
            (root / "tests/__init__.py").write_text("", encoding="utf-8")
            (github_dir / "__init__.py").write_text("", encoding="utf-8")
            (github_dir / "unstaged_helper.py").write_text(
                "secret = 1\n", encoding="utf-8"
            )
            (github_dir / "class_body_unstaged.py").write_text(
                "at_import = 3\n", encoding="utf-8"
            )
            (github_dir / "other_unstaged.py").write_text(
                "ignored = 2\n", encoding="utf-8"
            )
            (github_dir / "test_selected.py").write_text(
                "import unittest\n\n"
                "class _ComposedHelper:\n"
                "    def build(self):\n"
                "        from tests.github.unstaged_helper import secret\n"
                "        return secret\n\n"
                "class SelectedContractTests(unittest.TestCase):\n"
                "    def test_uses_helper(self):\n"
                "        return _ComposedHelper().build()\n\n"
                "class UnselectedClassBodyImportTests(unittest.TestCase):\n"
                "    from tests.github.class_body_unstaged import at_import\n\n"
                "class UnselectedCheckoutOnlyTests(unittest.TestCase):\n"
                "    def test_other(self):\n"
                "        from tests.github.other_unstaged import ignored\n"
                "        return ignored\n",
                encoding="utf-8",
            )
            manifest = {
                "tests/__init__.py": "",
                "tests/github/__init__.py": "",
                "tests/github/test_selected.py": "",
            }
            missing = _find_unstaged_operation_fixture_imports(
                root,
                manifest,
                {"operation_state": (("test_selected", "SelectedContractTests"),)},
            )
        self.assertEqual(
            {(rel, mod) for rel, _line, mod in missing},
            {
                ("tests/github/test_selected.py", "tests.github.unstaged_helper"),
                ("tests/github/test_selected.py", "tests.github.class_body_unstaged"),
            },
        )

    def test_operation_fixture_import_check_follows_cross_module_base_class(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            github_dir = root / "tests/github"
            github_dir.mkdir(parents=True)
            (root / "tests/__init__.py").write_text("", encoding="utf-8")
            (github_dir / "__init__.py").write_text("", encoding="utf-8")
            (github_dir / "base_unstaged.py").write_text(
                "needed = 1\n", encoding="utf-8"
            )
            (github_dir / "unused_base_unstaged.py").write_text(
                "unused = 2\n", encoding="utf-8"
            )
            (github_dir / "test_base.py").write_text(
                "import unittest\n\n"
                "class _CrossModuleBase(unittest.TestCase):\n"
                "    def setUp(self):\n"
                "        from tests.github.base_unstaged import needed\n"
                "        self.needed = needed\n\n"
                "class UnselectedBaseModuleTests(unittest.TestCase):\n"
                "    def test_unused(self):\n"
                "        from tests.github.unused_base_unstaged import unused\n"
                "        return unused\n",
                encoding="utf-8",
            )
            (github_dir / "test_selected.py").write_text(
                "from tests.github.test_base import _CrossModuleBase\n\n"
                "class SelectedChildTests(_CrossModuleBase):\n"
                "    def test_child(self):\n"
                "        return self.needed\n",
                encoding="utf-8",
            )
            manifest = {
                "tests/__init__.py": "",
                "tests/github/__init__.py": "",
                "tests/github/test_base.py": "",
                "tests/github/test_selected.py": "",
            }
            missing = _find_unstaged_operation_fixture_imports(
                root,
                manifest,
                {"operation_state": (("test_selected", "SelectedChildTests"),)},
            )
        self.assertEqual(
            {(rel, mod) for rel, _line, mod in missing},
            {("tests/github/test_base.py", "tests.github.base_unstaged")},
        )

    def test_operation_stage_binds_executed_files_and_rejects_mutation(self):
        from qualify_published_cli import stage_operations

        mode = "stable-published"
        suites = ("operation_state",)
        manifest = operation_fixture(SOURCE_ROOT, suites, mode)
        with tempfile.TemporaryDirectory() as temp:
            stage = Path(temp) / "fixtures"
            stage_operations(stage, manifest)
            self.assertEqual(operation_fixture(stage, suites, mode), manifest)
            self.assertFalse((stage / "tests/published_cli/operations.py").exists())
            helper = "tests/github/test_v6_restartable_batching_and_delivery.py"
            (stage / helper).write_text("raise RuntimeError")
            self.assertNotEqual(operation_fixture(stage, suites, mode), manifest)
            with self.assertRaisesRegex(ValueError, "fixture changed"):
                stage_operations(Path(temp) / "changed", {**manifest, helper: "0" * 64})

    def test_duplicate_operation_methods_cannot_collapse_into_one_result(self):
        import qualify_published_cli as driver

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "tests/github/test_fixture.py"
            path.parent.mkdir(parents=True)
            path.write_text(
                "class Contract:\n    def test_same(self): pass\n    def test_same(self): pass\n"
            )
            with (
                patch.object(driver, "SOURCE_ROOT", root),
                patch.dict(
                    driver.OPERATION_CONTRACTS,
                    {"operations": (("test_fixture", "Contract"),)},
                ),
                self.assertRaisesRegex(ValueError, "invalid operation inventory"),
            ):
                operation_inventory("operations")

    def test_current_operation_receipts_require_the_declared_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "results.json"
            for name, count in (("operations", 63), ("operation_state", 138)):
                ids = operation_inventory(name)
                self.assertEqual(len(ids), count)
                if name == "operations":
                    for method in (
                        "test_first_party_empty_findings_require_a_complete_generation",
                        "test_gateway_truncated_empty_review_charges_attempt_without_verdict",
                    ):
                        self.assertIn(
                            "tests.github.test_v6_operation_provider_routes."
                            "InstalledOperationProviderRoutesTest." + method,
                            ids,
                        )
                if name == "operation_state":
                    expected = {
                        "tests.github.test_v6_wave2b_integration.V6Wave2BIntegrationTests."
                        + method
                        for method in (
                            "test_approved_rescan_of_partial_review_stays_superseded_on_next_head",
                            "test_historical_rescan_proofs_are_loaded_only_for_the_requested_head",
                            "test_approved_rescan_cannot_retire_a_reopened_partial_blocker",
                            "test_complete_review_without_confirmed_rescan_keeps_partial_blocker_open",
                            "test_rescan_with_tied_or_missing_submission_order_keeps_blocker_open",
                            "test_third_tied_or_unattributed_review_blocks_live_rescan_supersession",
                            "test_retry_with_existing_approval_rejects_newly_reopened_root",
                            "test_mismatched_approval_receipt_payload_rejects_same_head_rescan_root",
                            "test_different_writer_owner_cannot_mint_linked_rescan_approval",
                            "test_verify_after_reopened_partial_blocker_without_root_proof_holds",
                            "test_competing_approval_blocks_same_head_rescan_replay",
                            "test_authenticated_same_head_rescan_root_allows_verify_replay",
                            "test_non_clean_confirmed_rescan_cannot_skip_open_partial_blocker",
                            "test_rewriting_approval_intent_id_cannot_claim_resolved_root_superseded",
                            "test_rescan_with_changed_policy_cannot_retire_partial_finding",
                            "test_rescan_with_changed_config_cannot_retire_partial_finding",
                            "test_rescan_proof_requires_matching_policy_and_config_binding",
                            "test_lost_linked_approval_recovers_without_reposting_at_tied_time",
                            "test_historical_rescan_requires_unambiguous_submission_order",
                            "test_historical_rescan_must_retain_its_publication_and_approval_proof",
                            "test_duplicate_open_blocking_threads_block_rescan_approval",
                            "test_duplicate_open_advisory_threads_allow_rescan_without_supersedes",
                            "test_resolved_duplicate_does_not_block_superseding_the_remaining_open_root",
                            "test_approval_supersession_capacity_holds_at_intent_boundary",
                            "test_ambiguous_origin_threads_cannot_share_a_rescan_proof",
                            "test_duplicate_classified_advisories_stay_open_without_blocking",
                            "test_dismissed_rescan_approval_does_not_satisfy_next_head",
                            "test_an_approval_on_the_origin_does_not_retire_a_different_open_thread",
                            "test_workspace_rebuild_reports_native_approval_and_preserves_batches",
                            "test_workspace_rebuild_uses_the_two_native_instances_without_copying_prose",
                            "test_reportable_comment_outcomes_exit_zero_across_policies",
                            "test_tampered_comment_review_state_still_fails_closed",
                            "test_mixed_coverage_approval_requires_finding_review_in_final_readback",
                            "test_workspace_rebuild_needs_both_native_surfaces_and_a_stable_writer",
                        )
                    }
                    expected.update(
                        "tests.github.test_v6_installed_provider_matrix."
                        "InstalledRestartCoverageAndLedgerReconciliationTests." + method
                        for method in (
                            "test_usage_keeps_the_unknown_first_transport_attempt",
                            "test_usage_overflow_follows_publication_and_replays_without_new_spend",
                            "test_usage_survives_replay_and_distinct_same_head_rescan",
                        )
                    )
                    self.assertFalse(expected.difference(ids))
                valid = {
                    "version": "1",
                    "github_version": "2",
                    "suite": name,
                    "total": count,
                    "pass": count,
                    "fail": 0,
                    "tests_run": count,
                    "verified_product_files": {
                        "review-sensei": 1,
                        "review-sensei-github": 1,
                    },
                    "executed_ids": ids,
                    "execution_complete": True,
                    "rows": [{"id": test, "status": "PASS"} for test in ids],
                }
                path.write_text(json.dumps(valid))
                self.assertEqual(
                    summarize_suite(name, 0, path, "1", "2")["pass"], count
                )
                for change in (
                    {"github_version": "3"},
                    {"suite": "wrong"},
                    {"execution_complete": False},
                    {"tests_run": count - 1},
                    {"verified_product_files": None},
                    {"verified_product_files": {"review-sensei": 1}},
                    {
                        "verified_product_files": {
                            "review-sensei": True,
                            "review-sensei-github": 1,
                        }
                    },
                    {
                        "verified_product_files": {
                            "review-sensei": 1,
                            "review-sensei-github": 0,
                        }
                    },
                    {"executed_ids": ids[::-1]},
                    {"rows": [valid["rows"][0]] * count},
                    {
                        "total": 1,
                        "pass": 1,
                        "tests_run": 1,
                        "executed_ids": ids[:1],
                        "rows": valid["rows"][:1],
                    },
                ):
                    with self.subTest(name=name, fields=tuple(change)):
                        path.write_text(json.dumps({**valid, **change}))
                        self.assertIn(
                            "receipt_error", summarize_suite(name, 0, path, "1", "2")
                        )

    def test_invalid_historical_cli_refuses_before_installation(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "not-created"
            argv = [
                "qualify_published_cli.py",
                "--historical-baseline",
                "--version",
                "0.8.14",
                "--github-version",
                "0.3.20",
                "--output",
                str(output),
            ]
            with patch.object(sys, "argv", argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    qualify_main()
            self.assertEqual(raised.exception.code, 2)
            self.assertFalse(output.exists())

    def test_historical_operation_fixtures_keep_original_bytes(self):
        root = Path(__file__).parent
        # These are immutable historical inputs, not formatting snapshots. Do
        # not refresh hashes to accept routine edits: a changed baseline needs
        # separate source/artifact review and an explicit baseline-mode change.
        expected = {
            "historical_operation_state.py": "8d4c960afed34f61bb9e701424060dc8cc97148d8ed891e6221ebd055d2e3589",
            "historical_operations.py": "e42b435753425f9a055ac9a14fc3c2b5bba2f17a0541c3af9458e009685b84d9",
            "operation_child.py": "e9b5f50e1ff777c342031d768fef9e18d9ab718ffb462624808e78f442bd587a",
        }
        for name, digest in expected.items():
            with self.subTest(name=name):
                self.assertEqual(
                    hashlib.sha256((root / name).read_bytes()).hexdigest(), digest
                )

    def test_historical_fixture_requires_exact_explicit_identity_and_inventory(self):
        args = argparse.Namespace(
            historical_baseline=True,
            version="0.6.23",
            github_version="0.1.1",
            expected_wheel_sha256=HISTORICAL_DIGESTS[0],
            expected_github_wheel_sha256=HISTORICAL_DIGESTS[1],
        )
        self.assertEqual(
            qualification_mode(args, HISTORICAL_SUITES),
            "historical-regression",
        )
        for field, value in (
            ("version", "0.8.14"),
            ("github_version", "0.3.20"),
            ("expected_wheel_sha256", None),
            ("expected_github_wheel_sha256", "f" * 64),
        ):
            with self.subTest(field=field), patch.object(args, field, value):
                with self.assertRaisesRegex(ValueError, "historical baseline requires"):
                    qualification_mode(args, HISTORICAL_SUITES)
        for suites in (HISTORICAL_SUITES[:-1], (*HISTORICAL_SUITES, "lifecycle")):
            with self.subTest(suites=suites), self.assertRaises(ValueError):
                qualification_mode(args, suites)
        args.historical_baseline = False
        self.assertEqual(
            qualification_mode(args, HISTORICAL_SUITES),
            "current-lifecycle",
        )

    def test_default_suite_set_includes_lifecycle_and_subsets_are_explicit(self):
        self.assertIn("lifecycle", selected_suites(None))
        original = [
            "qualify",
            "transports",
            "seam_boundaries",
            "operations",
            "operation_state",
        ]
        self.assertEqual(selected_suites(original), tuple(original))
        for invalid in ([], ["qualify", "qualify"], ["unknown"]):
            with self.assertRaises(ValueError):
                selected_suites(invalid)

    def test_real_symlink_escape_is_rejected_after_resolution(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            environment = root / "environment"
            environment.mkdir()
            outside = root / "outside/site-packages/review_sensei"
            outside.mkdir(parents=True)
            (outside / "__init__.py").write_text("")
            link = environment / "linked"
            try:
                link.symlink_to(root / "outside", target_is_directory=True)
            except OSError as error:
                self.skipTest("symlink creation unavailable: " + type(error).__name__)
            with self.assertRaises(ValueError):
                require_installed_distribution(
                    {
                        "version": "0.6.21",
                        "origin": str(link / "site-packages/review_sensei/__init__.py"),
                    },
                    "0.6.21",
                    environment,
                )

    def test_missing_empty_or_wrong_type_origin_has_explicit_identity_error(self):
        for identity in [
            None,
            {"version": "0.6.21"},
            {"version": "0.6.21", "origin": None},
            {"version": "0.6.21", "origin": 123},
            {"version": "0.6.21", "origin": ""},
        ]:
            with (
                self.subTest(identity=identity),
                self.assertRaisesRegex(ValueError, "origin"),
            ):
                require_installed_distribution(
                    identity, "0.6.21", Path("/isolated/environment")
                )

    def test_origin_must_be_inside_the_new_environment_not_a_source_checkout(self):
        environment = Path("/isolated/environment")
        valid = {
            "version": "0.6.21",
            "origin": str(
                environment / "lib/python3.14/site-packages/review_sensei/__init__.py"
            ),
        }
        require_installed_distribution(valid, "0.6.21", environment)
        for origin in [
            "/source/review_sensei/__init__.py",
            "/source/site-packages/review_sensei/__init__.py",
            "/isolated/environment-other/lib/site-packages/review_sensei/__init__.py",
            "/isolated/environment/not-site-packages/review_sensei/__init__.py",
        ]:
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                require_installed_distribution(
                    {**valid, "origin": origin}, "0.6.21", environment
                )
        with self.assertRaises(ValueError):
            require_installed_distribution(valid, "0.6.20", environment)

    def test_expected_release_digest_is_optional_but_exact_when_supplied(self):
        require_wheel_digest("a" * 64, None)
        require_wheel_digest("a" * 64, "a" * 64)
        with self.assertRaises(ValueError):
            require_wheel_digest("a" * 64, "b" * 64)

    def test_exact_version_never_accepts_latest_or_ranges_or_shell_text(self):
        for value in [
            "latest",
            "0.6",
            "0.6.20 ",
            "v0.6.20",
            ">=0.6.20",
            "0.6.20; echo bad",
            "0.6.20\n",
        ]:
            with (
                self.subTest(value=value),
                self.assertRaises(argparse.ArgumentTypeError),
            ):
                exact_version(value)
        self.assertEqual(exact_version("0.6.20"), "0.6.20")
        self.assertEqual(exact_version("0.7.0rc1"), "0.7.0rc1")

    def test_clean_environment_drops_credentials_and_pip_overrides(self):
        with patch.dict(
            os.environ,
            {
                "OLLAMA_API_KEY": "synthetic",
                "GITHUB_TOKEN": "synthetic",
                "PIP_INDEX_URL": "https://wrong.invalid",
                "PYTHONPATH": "/source",
            },
            clear=True,
        ):
            env = clean_environment(Path("/isolated"))
        for name in ["OLLAMA_API_KEY", "GITHUB_TOKEN", "PIP_INDEX_URL", "PYTHONPATH"]:
            self.assertNotIn(name, env)
        self.assertEqual(env["HOME"], "/isolated")

    def test_download_binds_exact_public_wheel_and_ignores_pip_config(self):
        command = download_command("python", "0.6.20", Path("wheels"))
        self.assertEqual(command[-1], "review-sensei==0.6.20")
        hosted = download_command(
            "python", "0.1.1", Path("wheels"), "review-sensei-github"
        )
        self.assertEqual(hosted[-1], "review-sensei-github==0.1.1")
        for value in [
            "--isolated",
            "--no-deps",
            "--only-binary=:all:",
            "https://pypi.org/simple",
        ]:
            self.assertIn(value, command)
            self.assertIn(value, hosted)

    def test_propagation_stops_on_first_success_without_changing_command(self):
        calls, pauses = [], []

        def run(command, **kwargs):
            calls.append((command[:], kwargs["timeout"]))
            return subprocess.CompletedProcess(command, 0 if len(calls) == 3 else 1)

        ok, receipts = propagation_download(
            ["pip", "review-sensei==0.6.20"],
            Path("."),
            {},
            run=run,
            sleep=pauses.append,
        )
        self.assertTrue(ok)
        self.assertEqual(len(receipts), 3)
        self.assertEqual(pauses, [15, 15])
        self.assertTrue(all(c == (["pip", "review-sensei==0.6.20"], 45) for c in calls))

    def test_propagation_timeout_is_bounded_and_non_success(self):
        calls, pauses = [], []

        def run(command, **kwargs):
            calls.append(command)
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        ok, receipts = propagation_download(
            ["pip"], Path("."), {}, run=run, sleep=pauses.append
        )
        self.assertFalse(ok)
        self.assertEqual(len(calls), 6)
        self.assertEqual(len(pauses), 5)
        self.assertTrue(all(r["exit"] == "TIMEOUT" for r in receipts))

    def test_gate_requires_exact_successful_publication_job(self):
        self.assertEqual(
            published_job(
                [
                    {
                        "id": 1,
                        "name": "Publish to PyPI with Trusted Publishing",
                        "conclusion": "success",
                    }
                ]
            ),
            1,
        )
        for jobs in [
            [],
            [
                {
                    "name": "Publish to PyPI with Trusted Publishing",
                    "conclusion": "failure",
                }
            ],
            [
                {
                    "name": "Publish to PyPI with Trusted Publishing",
                    "conclusion": "skipped",
                }
            ],
            [
                {
                    "name": "Publish npm packages with Trusted Publishing",
                    "conclusion": "success",
                }
            ],
        ]:
            with self.subTest(jobs=jobs), self.assertRaises(ValueError):
                published_job(jobs)

    def test_gate_rejects_forks_wrong_workflows_and_nonpush_events(self):
        original = {
            "repository": {"full_name": "owner/repo"},
            "head_repository": {"full_name": "owner/repo"},
            "event": "push",
            "path": ".github/workflows/release-github.yml",
            "status": "completed",
            "conclusion": "success",
            "head_sha": "a" * 40,
            "id": 1,
            "run_attempt": 1,
        }
        self.assertEqual(
            release_identity({"workflow_run": original}, "owner/repo"), original
        )
        for key, value in [
            ("head_repository", {"full_name": "fork/repo"}),
            ("event", "pull_request"),
            ("path", ".github/workflows/other.yml"),
            ("status", "in_progress"),
            ("conclusion", "failure"),
            ("conclusion", "cancelled"),
            ("head_sha", "main"),
            ("id", True),
            ("run_attempt", 0),
        ]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                release_identity(
                    {"workflow_run": {**original, key: value}}, "owner/repo"
                )

    def test_receipt_accepts_consistent_pass_and_failure_evidence(self):
        for status in ("PASS", "FAIL"):
            data = {
                "version": "0.6.20",
                "total": 1,
                "pass": int(status == "PASS"),
                "fail": int(status == "FAIL"),
                "rows": [{"status": status}],
            }
            self.assertEqual(validate_receipt(data, "0.6.20"), data)

    def test_receipt_rejects_missing_stale_and_invalid_type_evidence(self):
        for data in (
            {},
            [],
            {"version": "0.7.0"},
            {"version": "0.6.20", "total": True},
        ):
            with self.subTest(data=data), self.assertRaises(ValueError):
                validate_receipt(data, "0.6.20")

    def test_receipt_rejects_empty_truncated_and_inconsistent_counts(self):
        valid = {
            "version": "0.6.20",
            "total": 1,
            "pass": 1,
            "fail": 0,
            "rows": [{"status": "PASS"}],
        }
        for changed in (
            {"total": 0, "pass": 0, "rows": []},
            {"rows": []},
            {"pass": 0},
            {"rows": [{"status": "FAIL"}]},
            {"rows": [{"status": "UNKNOWN"}]},
        ):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                validate_receipt({**valid, **changed}, "0.6.20")

    def test_suite_errors_keep_the_exit_and_never_invent_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "results.json"
            for code, message in (("TIMEOUT", "timed out"), (1, "did not write")):
                with self.subTest(code=code):
                    entry = summarize_suite("lifecycle", code, path, "1", "2")
                    self.assertEqual(
                        (entry["name"], entry["exit"]), ("lifecycle", code)
                    )
                    self.assertIn(message, entry["receipt_error"])
                    self.assertEqual(
                        [entry[k] for k in ("total", "pass", "fail")], [None] * 3
                    )
            path.write_text("{")
            self.assertIn(
                "unreadable",
                summarize_suite("qualify", 0, path, "1", "2")["receipt_error"],
            )

    def test_successful_lifecycle_exit_requires_exact_inventories_and_versions(self):
        valid = {
            "version": "1",
            "github_version": "2",
            "pass": 2,
            "fail": 0,
            "total": 2,
            "rows": [{"id": i, "status": "PASS"} for i in ("A.test", "B.test")],
            "expected_inventory": ["A.test", "B.test"],
            "executed_ids": ["A.test", "B.test"],
            "expected_contracts": ["A", "B"],
            "submitted_contracts": ["A", "B"],
            "confirmed_contracts": ["A", "B"],
            "unsubmitted_contracts": [],
            "unconfirmed_contracts": [],
            "known_tests_run": 2,
            "tests_run": 2,
            "execution_complete": True,
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "results.json"
            path.write_text(json.dumps(valid))
            self.assertEqual(summarize_suite("lifecycle", 0, path, "1", "2")["pass"], 2)
            for altered in (
                {"version": "3"},
                {"github_version": "3"},
                {"execution_complete": False},
                {"tests_run": None},
                {"known_tests_run": 1},
                {"expected_inventory": ["A.test"] * 2},
                {"executed_ids": ["A.test"] * 2},
                {"confirmed_contracts": ["B", "A"]},
                {"submitted_contracts": ["A", "A"]},
                {"unconfirmed_contracts": ["B"]},
                {"rows": [{"id": "A.test", "status": "PASS"}] * 2},
            ):
                with self.subTest(altered=altered):
                    path.write_text(json.dumps({**valid, **altered}))
                    self.assertIn(
                        "receipt_error", summarize_suite("lifecycle", 0, path, "1", "2")
                    )

    def run_gate(self, pages, manifest=None, hosted=None, core_source=None):
        run = {
            "repository": {"full_name": "owner/repo"},
            "head_repository": {"full_name": "owner/repo"},
            "event": "push",
            "path": ".github/workflows/release-github.yml",
            "status": "completed",
            "conclusion": "success",
            "head_sha": "a" * 40,
            "id": 42,
            "run_attempt": 3,
            "head_branch": "github-v0.1.1",
        }
        manifest = manifest or {
            "encoding": "base64",
            "size": 34,
            "content": base64.b64encode(b'[project]\nversion="0.6.20"\n').decode(),
        }
        hosted = hosted or (
            b'[project]\nname="review-sensei-github"\nversion="0.1.1"\n'
            b'dependencies=["cryptography>=44,<51","review-sensei==0.6.20"]\n'
        )
        urls = []
        core_source = core_source or "a" * 40

        def read(request, **kwargs):
            urls.append(request.full_url)
            self.assertEqual(kwargs["timeout"], 15)
            if "/jobs?" in request.full_url:
                data = pages[len(urls) - 1]
            elif "/git/ref/tags/" in request.full_url:
                tag = request.full_url.rsplit("/", 1)[-1]
                data = {
                    "ref": "refs/tags/" + tag,
                    "object": {
                        "type": "tag",
                        "sha": ("c" if tag.startswith("v") else "d") * 40,
                    },
                }
            elif "/git/tags/" in request.full_url:
                core = request.full_url.endswith("c" * 40)
                data = {
                    "sha": ("c" if core else "d") * 40,
                    "tag": "v0.6.20" if core else "github-v0.1.1",
                    "object": {
                        "type": "commit",
                        "sha": core_source if core else "a" * 40,
                    },
                    "verification": {"verified": True},
                }
            elif HOSTED_MANIFEST in request.full_url:
                data = {
                    "encoding": "base64",
                    "size": len(hosted),
                    "content": base64.b64encode(hosted).decode(),
                }
            else:
                data = manifest
            return io.BytesIO(json.dumps(data).encode())

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "event.json").write_text(json.dumps({"workflow_run": run}))
            with (
                patch.dict(
                    os.environ,
                    {
                        "GITHUB_EVENT_NAME": "workflow_run",
                        "GITHUB_REPOSITORY": "owner/repo",
                        "GITHUB_EVENT_PATH": str(root / "event.json"),
                        "GITHUB_OUTPUT": str(root / "output"),
                        "GH_TOKEN": "synthetic-test-only",
                    },
                    clear=True,
                ),
                patch("sys.argv", ["gate", "--report", str(root / "receipt.json")]),
                patch("published_cli_release_gate.urlopen", side_effect=read),
                patch("sys.stdout", new_callable=io.StringIO),
            ):
                code = gate_main()
            receipt = json.loads((root / "receipt.json").read_text())
            output = (root / "output").read_text() if (root / "output").exists() else ""
        return code, receipt, output, urls

    def test_full_gate_binds_same_attempt_and_exact_sha_with_later_page_job(self):
        filler = [{"name": "other", "id": n} for n in range(100)]
        job = {
            "name": "Publish review-sensei-github to PyPI",
            "id": 99,
            "conclusion": "success",
        }
        code, receipt, output, urls = self.run_gate([{"jobs": filler}, {"jobs": [job]}])
        self.assertEqual(code, 0)
        self.assertEqual(receipt["release_attempt"], 3)
        self.assertEqual(receipt["publication_job_id"], 99)
        self.assertEqual(
            output,
            "version=0.6.20\ngithub_version=0.1.1\ncore_source_sha=" + "a" * 40 + "\n",
        )
        self.assertEqual(receipt["github_version"], "0.1.1")
        self.assertIn("runs/42/attempts/3/jobs?per_page=100&page=2", urls[1])
        manifests = [url for url in urls if "/contents/" in url]
        self.assertTrue(
            manifests[-2].endswith("contents/pyproject.toml?ref=" + "a" * 40)
        )
        self.assertTrue(
            manifests[-1].endswith("contents/" + HOSTED_MANIFEST + "?ref=" + "a" * 40)
        )

    def test_full_gate_requires_hosted_manifest_to_pin_the_exact_engine(self):
        job = {
            "name": "Publish review-sensei-github to PyPI",
            "id": 99,
            "conclusion": "success",
        }
        for hosted in [
            b'[project]\nname="review-sensei-github"\nversion="0.1.1"\n'
            b'dependencies=["review-sensei==0.6.19"]\n',
            b'[project]\nname="review-sensei-github"\nversion="0.1.1"\n'
            b'dependencies=["review-sensei>=0.6.20"]\n',
            b'[project]\nname="other"\nversion="0.1.1"\n'
            b'dependencies=["review-sensei==0.6.20"]\n',
            b'[project]\nname="review-sensei-github"\nversion="latest"\n'
            b'dependencies=["review-sensei==0.6.20"]\n',
        ]:
            with self.subTest(hosted=hosted):
                code, receipt, output, _ = self.run_gate(
                    [{"jobs": [job]}], hosted=hosted
                )
                self.assertEqual(code, 1)
                self.assertEqual(receipt["status"], "ERROR")
                self.assertEqual(output, "")

    def test_hosted_only_event_resolves_existing_signed_core_source(self):
        job = {
            "name": "Publish review-sensei-github to PyPI",
            "id": 99,
            "conclusion": "success",
        }
        code, receipt, output, _ = self.run_gate(
            [{"jobs": [job]}], core_source="b" * 40
        )
        self.assertEqual(code, 0)
        self.assertEqual(receipt["source_sha"], "a" * 40)
        self.assertEqual(receipt["core_source_sha"], "b" * 40)
        self.assertIn("core_source_sha=" + "b" * 40, output)

    def test_after_core_wait_both_immutable_identities_and_run_attempts_are_rechecked(
        self,
    ):
        core, hosted = "b" * 40, "a" * 40
        report = {
            "mode": "confirmed-hosted-pypi-publish",
            "version": "0.8.6",
            "github_version": "0.3.12",
            "core_tag_object": "c" * 40,
            "github_tag_object": "d" * 40,
            "core_source_sha": core,
            "source_sha": hosted,
            "release_run_id": 42,
            "release_attempt": 1,
        }
        peer = {
            "status": "PASS",
            "workflow": "release.yml",
            "tag": "v0.8.6",
            "source": core,
            "run_id": 41,
            "run_attempt": 2,
        }

        def original(identifier):
            is_core = identifier == 41
            return {
                "id": identifier,
                "run_attempt": 2 if is_core else 1,
                "status": "completed",
                "conclusion": "success",
                "event": "push",
                "head_sha": core if is_core else hosted,
                "head_branch": "v0.8.6" if is_core else "github-v0.3.12",
                "path": ".github/workflows/"
                + ("release.yml" if is_core else "release-github.yml"),
                "repository": {"full_name": "owner/repo"},
                "head_repository": {"full_name": "owner/repo"},
            }

        def get(path):
            return original(int(path.rsplit("/", 1)[-1]))

        def identity(get, tag):
            return ("c" * 40, core) if tag == "v0.8.6" else ("d" * 40, hosted)

        with patch("published_cli_release_gate.signed_identity", side_effect=identity):
            recheck(report, peer, get, "owner/repo")
            proof = {
                "run_id": 41,
                "run_attempt": 2,
                "mode": "combined-core-python",
                "workflow": "release.yml",
                "publication_job_id": 100,
                "publication_attempt": 1,
            }
            combined = {**peer, **proof}

            def failed_run(path):
                return {**get(path), "status": "completed", "conclusion": "failure"}

            def failed_core(path):
                return failed_run(path) if path.endswith("/41") else get(path)

            with patch(
                "published_cli_release_gate.combined_core_publication",
                return_value=proof,
            ) as verify:
                recheck(report, combined, failed_core, "owner/repo")
                verify.assert_called_once_with("v0.8.6", core)
                for receipt, read in [
                    (combined, failed_run),
                    ({**combined, "publication_job_id": 1}, failed_core),
                ]:
                    with self.assertRaisesRegex(ValueError, "changed"):
                        recheck(report, receipt, read, "owner/repo")
                verify.return_value = None
                with self.assertRaisesRegex(ValueError, "changed"):
                    recheck(report, combined, failed_core, "owner/repo")
            for identifier in (41, 42):

                def changed(path):
                    value = get(path)
                    return (
                        {**value, "run_attempt": value["run_attempt"] + 1}
                        if value["id"] == identifier
                        else value
                    )

                with self.subTest(run=identifier), self.assertRaises(ValueError):
                    recheck(report, peer, changed, "owner/repo")
        for changed_tag in ("v0.8.6", "github-v0.3.12"):

            def moved(get, tag):
                obj, source = identity(get, tag)
                return ("f" * 40, source) if tag == changed_tag else (obj, source)

            with (
                patch("published_cli_release_gate.signed_identity", side_effect=moved),
                self.assertRaises(ValueError),
            ):
                recheck(report, peer, get, "owner/repo")

    def test_hosted_pin_is_exact_and_unique(self):
        require_hosted_pin(["cryptography<51,>=44", "review-sensei==0.6.23"], "0.6.23")
        for requires in [
            None,
            [],
            ["review-sensei==0.6.22"],
            ["review-sensei>=0.6.23"],
            ["review_sensei==0.6.23", "review-sensei==0.6.23"],
        ]:
            with self.subTest(requires=requires), self.assertRaises(ValueError):
                require_hosted_pin(requires, "0.6.23")

    def test_manual_gate_outputs_both_exact_versions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            argv = ["--version", "0.6.23", "--github-version", "0.1.1"]
            with (
                patch.dict(
                    os.environ,
                    {
                        "GITHUB_EVENT_NAME": "workflow_dispatch",
                        "GITHUB_OUTPUT": str(root / "output"),
                    },
                    clear=True,
                ),
                patch("sys.argv", ["gate", *argv, "--report", str(root / "r.json")]),
                patch("published_cli_release_gate.urlopen") as urlopen,
                patch("sys.stdout", new_callable=io.StringIO),
            ):
                self.assertEqual(gate_main(), 0)
            urlopen.assert_not_called()
            self.assertEqual(
                (root / "output").read_text(), "version=0.6.23\ngithub_version=0.1.1\n"
            )
            receipt = json.loads((root / "r.json").read_text())
            self.assertEqual(
                (receipt["status"], receipt["mode"], receipt["github_version"]),
                ("PASS", "manual-exact-version", "0.1.1"),
            )

    def test_wheel_selection_matches_exact_name_and_version(self):
        wheels = [
            Path("review_sensei-0.6.23-py3-none-any.whl"),
            Path("review_sensei_github-0.1.1-py3-none-any.whl"),
        ]
        self.assertEqual(wheel_for(wheels, "review-sensei", "0.6.23"), wheels[0])
        self.assertEqual(wheel_for(wheels, "review-sensei-github", "0.1.1"), wheels[1])
        for project, version in [
            ("review-sensei", "0.1.1"),
            ("review-sensei-github", "0.6.23"),
            ("review-sensei", "0.6.2"),
        ]:
            with self.subTest(project=project, version=version):
                with self.assertRaises(RuntimeError):
                    wheel_for(wheels, project, version)

    def test_manual_gate_requires_both_exact_versions(self):
        for argv in [
            ["--version", "0.6.23"],
            ["--github-version", "0.1.1"],
            ["--version", "0.6.23", "--github-version", "latest"],
        ]:
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                with (
                    self.subTest(argv=argv),
                    patch.dict(
                        os.environ,
                        {
                            "GITHUB_EVENT_NAME": "workflow_dispatch",
                            "GITHUB_OUTPUT": str(root / "output"),
                        },
                        clear=True,
                    ),
                    patch(
                        "sys.argv", ["gate", *argv, "--report", str(root / "r.json")]
                    ),
                    patch("sys.stdout", new_callable=io.StringIO),
                ):
                    self.assertEqual(gate_main(), 1)
                    self.assertFalse((root / "output").exists())

    def test_full_gate_exhausted_inventory_never_outputs_version(self):
        page = {"jobs": [{"name": "other"}] * 100}
        code, receipt, output, urls = self.run_gate([page] * 10)
        self.assertEqual(code, 1)
        self.assertEqual(receipt["status"], "ERROR")
        self.assertEqual(output, "")
        self.assertEqual(len(urls), 10)

    def test_full_gate_malformed_later_page_never_reads_manifest(self):
        code, receipt, output, urls = self.run_gate(
            [
                {"jobs": [{"name": "other"}] * 100},
                {"jobs": None},
            ]
        )
        self.assertEqual(code, 1)
        self.assertEqual(receipt["status"], "ERROR")
        self.assertEqual(output, "")
        self.assertEqual(len(urls), 2)

    def test_full_gate_oversized_manifest_never_outputs_version(self):
        job = {
            "name": "Publish to PyPI with Trusted Publishing",
            "id": 99,
            "conclusion": "success",
        }
        code, receipt, output, _ = self.run_gate(
            [{"jobs": [job]}],
            {
                "encoding": "base64",
                "size": 65537,
                "content": "",
            },
        )
        self.assertEqual(code, 1)
        self.assertEqual(receipt["status"], "ERROR")
        self.assertEqual(output, "")


class LifecycleModuleLoadingContracts(unittest.TestCase):
    def lifecycle_module(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "published_lifecycle_execution", Path(__file__).with_name("lifecycle.py")
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_expensive_first_dispatch_preserves_the_declared_inventory(self):
        module = self.lifecycle_module()
        for version, first_pair in (
            (
                (3, 11),
                (
                    "test_conversation_deadline_contract",
                    "test_provider_deadline_contract",
                ),
            ),
            (
                (3, 14),
                (
                    "test_provider_deadline_contract",
                    "test_conversation_deadline_contract",
                ),
            ),
        ):
            with (
                self.subTest(version=version),
                patch.object(module.sys, "version_info", version),
            ):
                order = module.submission_order(module.CONTRACTS)
                self.assertCountEqual(order, module.CONTRACTS)
                self.assertEqual(len(order), len(set(order)))
                self.assertEqual(order[:2], first_pair)
                self.assertEqual(
                    module.submission_order(("new", order[1], "newer")),
                    (order[1], "new", "newer"),
                )

    def test_stale_or_duplicate_priorities_refuse_before_filtering_subsets(self):
        module = self.lifecycle_module()
        subset = (module.CONTRACTS[0],)
        for version, config in (
            ((3, 11), "_PY311_LONG_CONTRACTS"),
            ((3, 14), "_LONG_CONTRACTS"),
        ):
            declared = getattr(module, config)
            for bad in ("test_renamed_contract", declared[0]):
                with (
                    self.subTest(version=version, bad=bad),
                    patch.object(module.sys, "version_info", version),
                    patch.object(module, config, (*declared, bad)),
                    self.assertRaisesRegex(
                        ValueError, "invalid lifecycle contract priorities"
                    ),
                ):
                    module.submission_order(subset)

    def test_pool_startup_failure_is_distinct_from_a_stall_or_shutdown(self):
        module = self.lifecycle_module()
        for boundary in ("constructor", "enter"):
            with self.subTest(boundary=boundary):
                error = RuntimeError("private startup detail")
                stderr = io.StringIO()
                with (
                    patch.object(sys, "stderr", stderr),
                    patch.object(
                        module.concurrent.futures, "ProcessPoolExecutor"
                    ) as executor,
                ):
                    target = (
                        executor
                        if boundary == "constructor"
                        else executor.return_value.__enter__
                    )
                    target.side_effect = error
                    with (
                        self.assertRaises(RuntimeError) as caught,
                        module.worker_pool(module.time.monotonic()),
                    ):
                        self.fail("pool opened despite startup failure")
                self.assertIs(caught.exception, error)
                self.assertEqual(
                    [line.split()[1] for line in stderr.getvalue().splitlines()],
                    ["stage=pool-start", "stage=pool-start-failed"],
                )
                self.assertNotIn(str(error), stderr.getvalue())
                executor.return_value.__exit__.assert_not_called()

    def test_pool_shutdown_is_bracketed_even_after_a_worker_error(self):
        module = self.lifecycle_module()
        stages = []
        with (
            patch.object(
                module,
                "progress",
                side_effect=lambda stage, _origin: stages.append(stage),
            ),
            patch.object(module.concurrent.futures, "ProcessPoolExecutor") as executor,
        ):
            executor.return_value.__exit__.side_effect = lambda *args: stages.append(
                "shutdown"
            )
            with (
                self.assertRaisesRegex(RuntimeError, "worker error"),
                module.worker_pool(0),
            ):
                stages.append("body")
                raise RuntimeError("worker error")
        self.assertEqual(
            stages,
            ["pool-start", "body", "pool-exit-begin", "shutdown", "pool-exit-end"],
        )
        self.assertEqual(executor.call_args.kwargs["max_workers"], 2)
        self.assertEqual(
            executor.call_args.kwargs["mp_context"].get_start_method(), "spawn"
        )

    def test_worker_progress_is_flushed_sanitized_and_not_a_receipt(self):
        module = self.lifecycle_module()
        name = module.CONTRACTS[0]

        class Output(io.StringIO):
            def flush(self):
                self.flushed.append(self.getvalue())

        for successful in (True, False, None):
            with self.subTest(successful=successful):
                output = Output()
                output.flushed = []
                record = {"tests_run": 1, "successful": successful}
                with (
                    patch.object(sys, "stderr", output),
                    patch.object(
                        module.time, "monotonic", side_effect=[12.0, 12.0, 13.0]
                    ),
                    patch.object(module, "assert_installed"),
                    patch.object(module, "load_contracts"),
                    patch.object(module, "execute_suite", return_value=record) as run,
                ):
                    if successful is None:
                        run.side_effect = RuntimeError("private exception detail")
                        with self.assertRaises(RuntimeError):
                            module.run_contract("tests", name, "1", "2", 10.0)
                        terminal = f"worker-error elapsed_ms=3000 contract={name}"
                    else:
                        self.assertIs(
                            module.run_contract("tests", name, "1", "2", 10.0), record
                        )
                        status = "worker-pass" if successful else "worker-fail"
                        terminal = f"{status} elapsed_ms=3000 contract={name} tests=1"
                entry = (
                    f"lifecycle stage=worker-enter elapsed_ms=2000 contract={name}\n"
                )
                self.assertEqual(
                    output.flushed,
                    [
                        entry,
                        entry + "lifecycle stage=" + terminal + " duration_ms=1000\n",
                    ],
                )

    def test_worker_success_requires_every_assigned_test_and_result_once(self):
        from copy import deepcopy

        module = self.lifecycle_module()
        expected = ["contract.Case.test_one", "contract.Case.test_two"]
        record = {
            "executed_ids": expected,
            "tests_run": 2,
            "successful": True,
            "rows": [{"id": name, "status": "PASS"} for name in expected],
        }
        self.assertTrue(module.validate_execution(record, expected))
        other_contract = ["other.Case.test_one", expected[1]]
        superset = expected + ["other.Case.test_three"]
        for mutation in (
            {"executed_ids": expected[:1]},
            {"executed_ids": expected[::-1]},
            {"executed_ids": [expected[0], expected[0]]},
            {
                "executed_ids": other_contract,
                "rows": [{"id": name, "status": "PASS"} for name in other_contract],
            },
            {
                "executed_ids": superset,
                "tests_run": len(superset),
                "rows": [{"id": name, "status": "PASS"} for name in superset],
            },
            {"tests_run": 1},
            {"rows": record["rows"][:1]},
            {"rows": [record["rows"][0], record["rows"][0]]},
            {"rows": [{"id": name, "status": "unknown"} for name in expected]},
        ):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                module.validate_execution(deepcopy(record) | mutation, expected)
        failed = deepcopy(record) | {"successful": False}
        failed["rows"][1]["status"] = "FAIL"
        self.assertFalse(module.validate_execution(failed, expected))
        for rows in (failed["rows"][:1], [failed["rows"][1]] * 2):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                module.validate_execution(failed | {"rows": rows}, expected)
        with self.assertRaises(ValueError):
            module.validate_execution(record | {"successful": False}, expected)

    def test_worker_records_subtest_failures_and_skips_as_failure(self):
        module = self.lifecycle_module()

        class Contract(unittest.TestCase):
            def test_clean(self):
                pass

            def test_subtest(self):
                for case in (1, 2):
                    with self.subTest(case=case):
                        self.fail("synthetic failure")

            def test_skip(self):
                self.skipTest("synthetic skip")

            def test_skipped_subtests(self):
                for case in (1, 2):
                    with self.subTest(case=case):
                        self.skipTest("synthetic subtest skip")

            @unittest.expectedFailure
            def test_expected_failure(self):
                self.fail("synthetic expected failure")

            @unittest.expectedFailure
            def test_unexpected_success(self):
                pass

        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Contract)
        expected = module.test_ids(suite)
        result = module.execute_suite(suite)
        self.assertEqual(result["executed_ids"], expected)
        self.assertEqual(result["tests_run"], 6)
        self.assertEqual(len(result["rows"]), 6)
        self.assertFalse(module.validate_execution(result, expected))
        self.assertEqual(
            {row.get("kind") for row in result["rows"] if row["status"] == "FAIL"},
            {"subtest", "skipped", "expected-failure", "unexpected-success"},
        )
        self.assertEqual(
            next(row for row in result["rows"] if row.get("kind") == "subtest")[
                "subtest_failures"
            ],
            2,
        )
        skipped = next(
            row
            for row in result["rows"]
            if row["id"].endswith(".test_skipped_subtests")
        )
        self.assertEqual(skipped["kind"], "skipped")
        self.assertEqual(skipped["skip_events"], 2)

    def test_contract_files_win_over_same_named_modules_on_the_search_path(self):
        import importlib.util
        from types import ModuleType

        path = Path(__file__).with_name("lifecycle.py")
        spec = importlib.util.spec_from_file_location(
            "published_lifecycle_loader", path
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        names = module.CONTRACTS
        previous = dict(sys.modules)
        try:
            with tempfile.TemporaryDirectory() as scratch:
                root = Path(scratch)
                lane = root / "dist_safe"
                lane.mkdir()
                for name in names:
                    (root / (name + ".py")).write_text(
                        'raise RuntimeError("shadow module executed")\n'
                    )
                    (lane / (name + ".py")).write_text(
                        "import unittest\nclass Contract(unittest.TestCase):\n    def test_contract(self): pass\n"
                        + (
                            "def preserved_case(): pass\n"
                            "def load_tests(loader, tests, pattern):\n"
                            "    tests.addTest(unittest.FunctionTestCase(preserved_case))\n"
                            "    return tests\n"
                            if name == names[0]
                            else ""
                        )
                    )
                    shadow = ModuleType(name)
                    shadow.__file__ = str(root / (name + ".py"))
                    sys.modules[name] = shadow
                with patch.object(sys, "path", [str(root), *sys.path]):
                    suite = module.load_contracts(root)
                    self.assertIn("preserved_case", module.test_ids(list(suite)[0]))
                    result = unittest.TextTestRunner(stream=io.StringIO()).run(suite)
                self.assertTrue(result.wasSuccessful())
                self.assertEqual(result.testsRun, len(names) + 1)
                for name in names:
                    self.assertEqual(
                        Path(sys.modules[name].__file__).resolve(),
                        (lane / (name + ".py")).resolve(),
                    )
        finally:
            sys.modules.clear()
            sys.modules.update(previous)

    @unittest.skipIf(os.name == "nt", "symlink creation requires Windows privileges")
    def test_contract_symlink_escape_is_rejected_before_any_module_executes(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "published_lifecycle_loader", Path(__file__).with_name("lifecycle.py")
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            tests = root / "tests"
            lane = tests / "dist_safe"
            lane.mkdir(parents=True)
            marker = root / "executed"
            code = f"from pathlib import Path\nPath({str(marker)!r}).touch()\n"
            (lane / "test_baseline_recovery_contract.py").write_text(code)
            outside = root / "test_local_review_contract.py"
            outside.write_text(code)
            (lane / outside.name).symlink_to(outside)
            with self.assertRaisesRegex(ImportError, "escapes its declared path"):
                module.load_contracts(tests)
            self.assertFalse(marker.exists())
            (lane / outside.name).unlink()
            (lane / "test_baseline_recovery_contract.py").unlink()
            lane.rmdir()
            lane.symlink_to(root, target_is_directory=True)
            with self.assertRaisesRegex(ImportError, "directory escapes"):
                module.load_contracts(tests)
            self.assertFalse(marker.exists())
            lane.unlink()
            alternate = tests / "alternate"
            alternate.mkdir()
            for name in (
                "test_baseline_recovery_contract.py",
                "test_local_review_contract.py",
            ):
                (alternate / name).write_text(code)
            lane.symlink_to(alternate, target_is_directory=True)
            with self.assertRaisesRegex(ImportError, "directory escapes"):
                module.load_contracts(tests)
            self.assertFalse(marker.exists())

    def test_main_load_error_and_empty_discovery_write_failed_receipts(self):
        import importlib.util
        from types import ModuleType

        spec = importlib.util.spec_from_file_location(
            "published_lifecycle_receipt", Path(__file__).with_name("lifecycle.py")
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        names = module.CONTRACTS
        guard = ModuleType("packaging_guard")
        guard.assert_distribution_import = lambda: None
        adapter = ModuleType("review_sensei_github")
        adapter.__file__ = str(
            Path(sys.prefix) / "review_sensei_github" / "__init__.py"
        )
        previous = dict(sys.modules)
        try:
            with tempfile.TemporaryDirectory() as scratch:
                root = Path(scratch)
                tests = root / "tests"
                lane = tests / "dist_safe"
                lane.mkdir(parents=True)
                # Let the real file loader raise, then load the declared real empty files.
                for fault in (
                    "load-error",
                    "empty-suite",
                    "pool-enter-error",
                    "worker-error",
                    "partial-worker-error",
                ):
                    with self.subTest(fault=fault):
                        worker_error = fault.endswith("worker-error")
                        worker_layer = worker_error or fault == "pool-enter-error"
                        confirmed = 1 if fault == "partial-worker-error" else 0
                        for name in names:
                            (lane / (name + ".py")).write_text(
                                "raise RuntimeError('private module detail')\n"
                                if fault == "load-error"
                                else "import unittest\nclass Contract(unittest.TestCase):\n    def test_contract(self): pass\n"
                                if worker_layer
                                else ""
                            )
                        report = root / fault
                        argv = [
                            "lifecycle.py",
                            "--expected-version",
                            "0.8.1",
                            "--expected-github-version",
                            "0.3.1",
                            "--report",
                            str(report),
                        ]
                        with (
                            patch.object(
                                module,
                                "__file__",
                                str(tests / "published_cli" / "lifecycle.py"),
                            ),
                            patch.dict(
                                sys.modules,
                                {
                                    "packaging_guard": guard,
                                    "review_sensei_github": adapter,
                                },
                            ),
                            patch.object(
                                module.importlib.metadata,
                                "version",
                                return_value="0.8.1",
                            ) as version,
                            patch.object(sys, "argv", argv),
                            patch.object(sys, "path", list(sys.path)),
                            patch.object(sys, "stderr", io.StringIO()) as stderr,
                            patch.object(
                                module.concurrent.futures, "ProcessPoolExecutor"
                            ) as pool,
                        ):
                            pool.return_value.__enter__.return_value.submit.return_value.result.side_effect = TimeoutError(
                                "private worker detail"
                            )
                            if fault == "pool-enter-error":
                                pool.return_value.__enter__.side_effect = RuntimeError(
                                    "private pool detail"
                                )
                            if confirmed:

                                def submitted(_function, _tests, name, *_versions):
                                    future = module.concurrent.futures.Future()
                                    if name == names[0]:
                                        identity = name + ".Contract.test_contract"
                                        future.set_result(
                                            {
                                                "rows": [
                                                    {"id": identity, "status": "PASS"}
                                                ],
                                                "executed_ids": [identity],
                                                "tests_run": 1,
                                                "successful": True,
                                                "log": "",
                                            }
                                        )
                                    else:
                                        future.set_exception(
                                            TimeoutError("private worker detail")
                                        )
                                    return future

                                pool.return_value.__enter__.return_value.submit.side_effect = submitted
                            version.side_effect = lambda name: (
                                "0.8.1" if name == "review-sensei" else "0.3.1"
                            )
                            self.assertEqual(module.main(), 1)
                            if fault in {"load-error", "empty-suite"}:
                                pool.assert_not_called()
                        receipt = json.loads((report / "results.json").read_text())
                        self.assertIs(validate_receipt(receipt, "0.8.1"), receipt)
                        marks = [
                            line
                            for line in stderr.getvalue().splitlines()
                            if line.startswith("lifecycle ")
                        ]
                        stages = [line.split()[1] for line in marks]
                        self.assertEqual(
                            stages[-2:],
                            ["stage=receipt-write-begin", "stage=receipt-write-end"],
                        )
                        self.assertFalse(any("private " in line for line in marks))
                        if worker_error:
                            expected_stages = ["stage=pool-start"]
                            if confirmed:
                                expected_stages.extend(
                                    ["stage=parent-wait", "stage=parent-accepted"]
                                )
                            expected_stages.extend(
                                [
                                    "stage=parent-wait",
                                    "stage=pool-exit-begin",
                                    "stage=pool-exit-end",
                                ]
                            )
                            self.assertEqual(stages[:-2], expected_stages)
                            self.assertIn(f"contract={names[confirmed]}", marks[-5])
                            self.assertNotIn("stage=worker-pass", stages)
                        if worker_error:
                            self.assertIsNone(receipt["tests_run"])
                        else:
                            self.assertEqual(receipt["tests_run"], 0)
                        self.assertEqual(receipt["known_tests_run"], confirmed)
                        self.assertFalse(receipt["execution_complete"])
                        self.assertEqual(receipt["pass"], confirmed)
                        self.assertEqual(receipt["fail"], 1)
                        self.assertEqual(
                            receipt["rows"][-1]["kind"],
                            "TimeoutError"
                            if worker_error
                            else "RuntimeError"
                            if fault == "pool-enter-error"
                            else fault,
                        )
                        if fault == "pool-enter-error":
                            self.assertEqual(
                                stages[:-2],
                                ["stage=pool-start", "stage=pool-start-failed"],
                            )
                            self.assertFalse(receipt["workers_started"])
                            self.assertEqual(receipt["submitted_contracts"], [])
                            self.assertEqual(
                                receipt["unsubmitted_contracts"], list(names)
                            )
                            self.assertEqual(
                                receipt["rows"][-1]["stage"], "worker-pool"
                            )
                            self.assertNotIn("private pool detail", json.dumps(receipt))
                        if worker_error:
                            self.assertEqual(
                                pool.call_args.kwargs["mp_context"].get_start_method(),
                                "spawn",
                            )
                            self.assertEqual(
                                len(receipt["expected_inventory"]), len(names)
                            )
                            self.assertEqual(receipt["expected_contracts"], list(names))
                            self.assertEqual(
                                receipt["unconfirmed_contracts"],
                                list(names[confirmed:]),
                            )
                            self.assertEqual(
                                receipt["submitted_contracts"], list(names)
                            )
                            self.assertEqual(receipt["unsubmitted_contracts"], [])
                            self.assertEqual(
                                receipt["confirmed_contracts"], list(names[:confirmed])
                            )
                            self.assertEqual(
                                receipt["rows"][-1]["contract"], names[confirmed]
                            )
                            self.assertNotIn(
                                "private worker detail", json.dumps(receipt)
                            )
                        self.assertEqual(
                            receipt["load_error"],
                            "RuntimeError" if fault == "load-error" else None,
                        )
                        self.assertNotIn("private module detail", json.dumps(receipt))
        finally:
            sys.modules.clear()
            sys.modules.update(previous)


if __name__ == "__main__":
    unittest.main()
