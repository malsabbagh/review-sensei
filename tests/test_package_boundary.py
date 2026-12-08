"""The review engine does not import the hosted GitHub runtime."""

from __future__ import annotations

import ast
import re
import tomllib
import unittest
from collections.abc import Iterable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / "src" / "review_sensei"
HOSTED = (
    ROOT
    / "packages"
    / "python"
    / "review-sensei-github"
    / "src"
    / "review_sensei_github"
)
FORBIDDEN = ("review_sensei_github", "review_sensei.hosting")
_DEP_NAME_RE = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(.*)$")
_REQ_PIN_RE = re.compile(r"^cryptography==(\d+(?:\.\d+)*)\s*$")
_CLAUSE_RE = re.compile(r"^(>=|<=|!=|==|>|<)\s*(\d+(?:\.\d+)*)\s*$")


def _parse_dependency(spec: str) -> tuple[str, str]:
    match = _DEP_NAME_RE.match(spec)
    if match is None:
        raise AssertionError(f"invalid dependency specifier: {spec!r}")
    normalized = re.sub(r"[-_.]+", "-", match.group(1)).lower()
    version_spec = match.group(2).split(";", 1)[0].strip()
    return normalized, version_spec


def _dependency_names(dependencies: Iterable[str]) -> set[str]:
    return {_parse_dependency(spec)[0] for spec in dependencies}


def _specifier_matches(version_text: str, spec_text: str) -> bool:
    if not spec_text:
        return False
    raw_version = tuple(int(part) for part in version_text.split("."))
    for raw_clause in spec_text.split(","):
        clause_match = _CLAUSE_RE.match(raw_clause.strip())
        if clause_match is None:
            raise AssertionError(f"unsupported version clause: {raw_clause!r}")
        op, raw_target_text = clause_match.groups()
        raw_target = tuple(int(part) for part in raw_target_text.split("."))
        width = max(len(raw_version), len(raw_target))
        v = raw_version + (0,) * (width - len(raw_version))
        t = raw_target + (0,) * (width - len(raw_target))
        checks = {
            ">=": v >= t,
            "<=": v <= t,
            "==": v == t,
            "!=": v != t,
            ">": v > t,
            "<": v < t,
        }
        if not checks[op]:
            return False
    return True


def _imported_roots(tree: ast.AST) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module)
        elif isinstance(node, ast.Call):
            func = node.func
            imported = func.attr if isinstance(func, ast.Attribute) else None
            if imported == "import_module" or (
                isinstance(func, ast.Name) and func.id == "__import__"
            ):
                if node.args and isinstance(node.args[0], ast.Constant):
                    value = node.args[0].value
                    if isinstance(value, str):
                        roots.add(value)
    return roots


class PackageBoundaryTests(unittest.TestCase):
    def test_engine_does_not_import_the_hosted_runtime(self) -> None:
        offenders: list[str] = []
        for path in ENGINE.rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for root in _imported_roots(tree):
                if root == "review_sensei_github" or root.startswith(
                    "review_sensei_github."
                ):
                    offenders.append(path.relative_to(ROOT).as_posix())
                if root == "review_sensei.hosting" or root.startswith(
                    "review_sensei.hosting."
                ):
                    offenders.append(path.relative_to(ROOT).as_posix())
        self.assertEqual(offenders, [])

    def test_trigger_shim_matches_the_hosted_resolver(self) -> None:
        shim = ENGINE / "hosting" / "github" / "trigger.py"
        hosted = HOSTED / "trigger.py"
        self.assertEqual(shim.read_bytes(), hosted.read_bytes())

    def test_hosted_package_pins_the_engine_version(self) -> None:
        engine = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        hosted = tomllib.loads(
            (
                ROOT / "packages" / "python" / "review-sensei-github" / "pyproject.toml"
            ).read_text(encoding="utf-8")
        )
        version = engine["project"]["version"]
        hosted_dependencies = hosted["project"]["dependencies"]
        self.assertIn(f"review-sensei=={version}", hosted_dependencies)
        hosted_specs = {
            name: spec
            for name, spec in (_parse_dependency(d) for d in hosted_dependencies)
        }
        self.assertIn("cryptography", hosted_specs)
        self.assertNotIn(
            "cryptography", _dependency_names(engine["project"]["dependencies"])
        )

        test_reqs = (ROOT / "requirements" / "test.txt").read_text(encoding="utf-8")
        pinned = next(
            (
                m.group(1)
                for line in test_reqs.splitlines()
                if (m := _REQ_PIN_RE.match(line.strip())) is not None
            ),
            None,
        )
        self.assertIsNotNone(pinned)
        assert pinned is not None
        self.assertTrue(
            _specifier_matches(pinned, hosted_specs["cryptography"]),
            f"hosted cryptography specifier {hosted_specs['cryptography']!r} "
            f"must allow requirements/test.txt cryptography=={pinned}",
        )


if __name__ == "__main__":
    unittest.main()
