"""Inventory, source locations, and directed imports at a single pinned tree."""

from __future__ import annotations

import ast
import re
import tomllib
import warnings
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from ..context import _is_secret_like
from ..errors import ReviewSenseiError
from .contract import Record, digest, index, matches, parse
from .git import entries, policy_text, read_blobs, validate_roots

MANIFESTS = {"pyproject.toml", "package.json", "requirements.txt"}
EXCLUDED = {"vendor", "node_modules", "generated", ".venv", "dist", "__pycache__"}


Key = tuple[str, str]


def source_exclusion(path: str) -> str:
    if EXCLUDED.intersection(PurePosixPath(path).parts) or ".generated." in path:
        return "vendor_or_generated"
    if _is_secret_like(Path(path)):
        return "sensitive_path"
    return ""


def module_name(path: str) -> str | None:
    """Use explicit root-relative or src-layout module names, never suffix matching."""
    p = PurePosixPath(path)
    if p.suffix != ".py":
        return None
    parts = list(p.with_suffix("").parts)
    if len(parts) > 1 and parts[0] == "src":
        parts.pop(0)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts) if parts and all(p.isidentifier() for p in parts) else None


@dataclass
class Source:
    path: str
    mode: str
    oid: str
    module: str = "_unmapped"
    reason: str = ""
    text: str = ""
    imports: list[tuple[str, int]] = field(default_factory=list)
    interfaces: list[tuple[str, int]] = field(default_factory=list)
    dependencies: list[tuple[str, int]] = field(default_factory=list)
    resolved: list[tuple[str, int]] = field(default_factory=list)
    edges: dict[str, int] = field(default_factory=dict)

    @property
    def status(self) -> str:
        if self.reason in {"vendor_or_generated", "binary", "sensitive_path"}:
            return "excluded"
        return "unknown" if self.reason or self.module == "_unmapped" else "assessed"

    def anchor(self, repo: str, line: int = 1) -> Record:
        return dict(
            repo_id=repo, path=self.path, blob=self.oid, line=line, end_line=line
        )

    def describe(self) -> Record:
        return dict(
            path=self.path,
            mode=self.mode,
            blob=self.oid,
            module=self.module,
            status=self.status,
            reason=self.reason,
            imports=self.imports,
            resolved=self.resolved,
            edges=self.edges,
            interfaces=self.interfaces,
            dependencies=self.dependencies,
        )


def python_facts(s: Source) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(s.text)
    for node in tree.body:
        if isinstance(
            node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        ) and not node.name.startswith("_"):
            s.interfaces.append((node.name, node.lineno))
    loaders = {"__import__", "import_module"}
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.module in ("importlib", "builtins"):
            loaders.update(a.asname or a.name for a in n.names if a.name in loaders)
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            s.imports.extend((a.name, a.lineno) for a in n.names)
        elif isinstance(n, ast.ImportFrom):
            prefix = "." * n.level + (n.module or "")
            if n.module:
                s.imports.append((prefix, n.lineno))
            for a in n.names:
                if a.name == "*":
                    s.reason = s.reason or "wildcard_import"
                else:
                    s.imports.append(
                        (prefix + ("." if n.module else "") + a.name, n.lineno)
                    )
        elif isinstance(n, ast.Call) and (
            getattr(n.func, "id", "") in loaders
            or getattr(n.func, "attr", "") == "import_module"
        ):
            s.reason = s.reason or "dynamic_import"
    s.imports.sort(key=lambda pair: pair[1])


def manifest(s: Source) -> None:
    name = PurePosixPath(s.path).name
    lines = s.text.splitlines()
    names = []
    if name == "package.json":
        data = parse(s.text)
        for key in (
            "dependencies",
            "devDependencies",
            "peerDependencies",
            "optionalDependencies",
        ):
            names.extend(data.get(key, {}).keys())
    else:
        if name == "pyproject.toml":
            project = tomllib.loads(s.text).get("project", {})
            if "dependencies" in project.get("dynamic", []):
                s.reason = "dynamic_dependencies"
            if not isinstance(project.get("dependencies", []), list):
                raise ValueError("unsupported dependencies")
            deps = list(project.get("dependencies", []))
            for group in project.get("optional-dependencies", {}).values():
                if not isinstance(group, list):
                    raise ValueError("unsupported group")
                deps.extend(group)
        else:
            deps = [
                x.strip() for x in lines if x.strip() and not x.strip().startswith("#")
            ]
        for dep in deps:
            m = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", dep.strip())
            if not m:
                s.reason = "unsupported_dependency"
            else:
                names.append(m.group())
    for package in sorted(set(names)):
        token = re.escape(package)
        if name == "package.json":
            pattern = r'"' + token + r'"\s*:'
        elif name == "pyproject.toml":
            pattern = r'["\x27]' + token + r'(?=[<>=\[; ~!@\x27"])'
        else:
            pattern = r"^\s*" + token + r"(?=[<>=\[; ~!@]|$)"
        line = next(
            (
                i
                for i, x in enumerate(lines, 1)
                if re.search(pattern, x) and not x.strip().startswith("#")
            ),
            None,
        )
        if not line:
            s.reason = "missing_dependency_anchor"
        else:
            s.dependencies.append((package, line))


def inspect_source(s: Source, data: bytes | None, contract: bool) -> None:
    path = PurePosixPath(s.path)
    if data is None:
        s.reason = "missing_or_oversized_blob"
        return
    if b"\0" in data:
        s.reason = "binary"
        return
    try:
        s.text = data.decode()
        if path.suffix in {".py", ".pyi"}:
            python_facts(s)
        elif path.name in MANIFESTS:
            manifest(s)
        elif not contract and path.suffix not in {".md", ".rst", ".txt"}:
            s.reason = "unsupported_language"
    except (
        ValueError,
        TypeError,
        AttributeError,
        SyntaxError,
        RecursionError,
        OverflowError,
    ):
        s.reason = "unreadable_source"


def resolve(files: dict[str, Source]) -> None:
    aliases = defaultdict(set)
    for name in files:
        if not name.endswith((".py", ".pyi")):
            continue
        parts = list(PurePosixPath(name).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts.pop()
        # Respect package roots instead of treating every leaf with the
        # same basename as an importable top-level module.
        for i in range(len(parts)):
            if (
                i
                and parts[i - 1] != "src"
                and "/".join(parts[:i] + ["__init__.py"]) in files
            ):
                continue
            aliases[".".join(parts[i:])].add(name)
    for s in files.values():
        for token, line in s.imports:
            module = token.lstrip(".")
            level = len(token) - len(module)
            if level:
                parts = list(PurePosixPath(s.path).parts[:-level])
                if not parts:
                    s.reason = s.reason or "unresolved_relative_import"
                    continue
                module = ".".join((*parts, module))
                root = 0
                while (
                    root < len(parts)
                    and "/".join(parts[: root + 1] + ["__init__.py"]) not in files
                ):
                    root += 1
                if root < len(parts):
                    s.resolved.append((".".join(module.split(".")[root:]), line))
            candidates = aliases[module]
            if len(candidates) > 1:
                local = {p for p in candidates if files[p].module == s.module}
                candidates = local or candidates
            if len(candidates) == 1:
                target = next(iter(candidates))
                if target != s.path:
                    s.edges.setdefault(target, line)
            elif candidates:
                s.reason = s.reason or "ambiguous_import"
            elif level and not aliases[module.rpartition(".")[0]]:
                s.reason = s.reason or "unresolved_relative_import"


def transitive_callers(
    seeds: Iterable[str], *graphs: Mapping[str, Iterable[str]]
) -> set[str]:
    """Walk native reverse edges in the old and new graph."""
    reached = set(seeds)
    callers = defaultdict(set)
    for graph in graphs:
        for source, edges in graph.items():
            for target in edges:
                callers[target].add(source)
    pending = list(reached)
    while pending:
        for caller in callers[pending.pop()] - reached:
            reached.add(caller)
            pending.append(caller)
    return reached


@dataclass
class Inventory:
    files: dict[str, Source]
    rules: dict[str, Record]
    documents: dict[str, str]
    peers: dict[str, Source]
    gaps: list[str]
    obligations: list[tuple[str, str]]
    layer_files: dict[tuple[str, str], Source] = field(default_factory=dict)
    present_repos: set[str] = field(default_factory=set)
    layer_modules: dict[str, set[Key]] = field(default_factory=dict)

    @property
    def inventory_gaps(self) -> list[str]:
        """All inventory unknowns, including files outside approved rule scopes."""
        return [
            *self.gaps,
            *(
                f"{s.reason}:{s.path}"
                for s in self.files.values()
                if s.status == "unknown" and s.reason
            ),
        ]

    @property
    def identity(self) -> str:
        return digest([[s.path, s.mode, s.oid] for s in self.files.values()])


def inventory(q: Record, roots: dict[str, Path]) -> Inventory:
    validate_roots(roots)
    repo = q["repo_id"]
    pins = index(q["snapshot"], "repo_id")
    base = q["baseline"] or {}
    rules = index([r for r in base.get("rules", []) if r["repo_id"] == repo], "rule_id")
    gaps = []
    if q["baseline"] and not rules:
        gaps.append("no_applicable_rules")
    if any(r["repo_id"] not in pins for r in base.get("repositories", [])):
        gaps.append("incomplete_snapshot")
    files = {}
    try:
        root = roots[repo]
        listing = entries(root, pins[repo]["commit"], pins[repo]["tree"])
    except (KeyError, ValueError, OSError):
        gaps.append("subject_unavailable")
        listing = {}
    for path, (mode, oid) in listing.items():
        s = files[path] = Source(path, mode, oid)
        if mode not in {"100644", "100755"}:
            s.reason = "symlink_or_submodule"
        else:
            s.reason = source_exclusion(path)
    ids = sorted({s.oid for s in files.values() if not s.reason})
    try:
        blobs = read_blobs(roots[repo], ids) if ids else {}
    except (ValueError, OSError):
        blobs = {}
    roots_set = {
        PurePosixPath(p).parent
        for p in files
        if PurePosixPath(p).name in MANIFESTS | {"__init__.py"}
    }
    for s in files.values():
        path_obj = PurePosixPath(s.path)
        overrides = [
            m["module_id"]
            for m in base.get("modules", [])
            if m["repo_id"] == repo and matches(s.path, m["paths"])
        ]
        if len(overrides) > 1:
            s.reason = s.reason or "overlapping_modules"
        elif overrides:
            s.module = overrides[0]
        else:
            package = next((p for p in path_obj.parents if p in roots_set), None)
            s.module = (
                str(package)
                if package is not None
                else path_obj.parts[0]
                if len(path_obj.parts) > 1
                else "."
                if path_obj.suffix in {".md", ".rst", ".txt"}
                else "_unmapped"
            )
        if s.module == "_unmapped":
            gaps.append(f"unmapped_module:{s.path}")
        if not s.reason:
            inspect_source(
                s,
                blobs.get(s.oid),
                any(
                    r["kind"] == "contract" and matches(s.path, r["scope"])
                    for r in rules.values()
                ),
            )
    resolve(files)
    documents = {}
    peers = {}
    layer_files: dict[tuple[str, str], Source] = {}
    present_repos: set[str] = set()
    layer_modules: dict[str, set[Key]] = defaultdict(set)
    retry_names = {
        name
        for r in rules.values()
        if r["kind"] == "retry_amplification"
        for binding in r["retry_policy"]["path"]
        if (name := module_name(binding["module"])) is not None
    }
    candidate_names = {
        ".".join(name.split(".")[:depth])
        for name in retry_names
        for depth in range(1, name.count(".") + 2)
    }
    if retry_names:
        prefixes = tuple(candidate_names)
        candidate_names.update(("time", "random"))
        candidate_names.update(
            f"{prefix}.{name}" for prefix in prefixes for name in ("time", "random")
        )
    for r_id, pin in pins.items():
        if r_id in roots and roots[r_id].is_dir():
            try:
                pinned = entries(roots[r_id], pin["commit"], pin["tree"], path=None)
                present_repos.add(r_id)
                if candidate_names:
                    for path in pinned:
                        name = module_name(path)
                        if name is not None and name in candidate_names:
                            layer_modules[name].add((r_id, path))
            except (KeyError, ValueError, OSError):
                pass
    obligations: list[tuple[str, str]] = []
    for rid, rule in sorted(rules.items()):
        doc = rule["document"]
        key = digest(doc)
        try:
            if key not in documents:
                documents[key] = policy_text(roots[doc["repo_id"]], doc)
        except (ValueError, KeyError, OSError, ReviewSenseiError):
            documents[key] = ""
        paths = set()
        for pattern in rule["scope"]:
            paths.update([p for p in files if matches(p, [pattern])] or [pattern])
        obligations.extend((rid, p) for p in sorted(paths))
        if rule["kind"] == "contract":
            peer = rule["peer"]
            target = rule["target"]
            try:
                pin = pins[peer]
                mode, oid = entries(roots[peer], pin["commit"], pin["tree"], target)[
                    target
                ]
                if mode in ("100644", "100755") and not _is_secret_like(Path(target)):
                    raw = read_blobs(roots[peer], [oid])[oid]
                    if b"\0" not in raw:
                        peers[rid] = Source(target, mode, oid, text=raw.decode())
            except (KeyError, ValueError, OSError):
                pass
        elif rule["kind"] == "retry_amplification":
            for binding in rule["retry_policy"]["path"]:
                b_repo = binding["repo_id"]
                b_path = binding["module"]
                if (b_repo, b_path) in layer_files:
                    continue
                if b_repo == repo and b_path in files:
                    layer_files[(b_repo, b_path)] = files[b_path]
                    continue
                if b_repo not in pins or b_repo not in roots:
                    continue
                try:
                    pin = pins[b_repo]
                    found = entries(roots[b_repo], pin["commit"], pin["tree"], b_path)
                    if b_path not in found:
                        continue
                    mode, oid = found[b_path]
                    src = Source(b_path, mode, oid)
                    if mode not in ("100644", "100755"):
                        src.reason = "symlink_or_submodule"
                    elif _is_secret_like(Path(b_path)):
                        src.reason = "sensitive_path"
                    else:
                        raw_map = read_blobs(roots[b_repo], [oid])
                        inspect_source(src, raw_map.get(oid), contract=False)
                    layer_files[(b_repo, b_path)] = src
                except (KeyError, ValueError, OSError):
                    pass
    return Inventory(
        files,
        rules,
        documents,
        peers,
        gaps,
        obligations,
        layer_files=layer_files,
        present_repos=present_repos,
        layer_modules=dict(layer_modules),
    )
