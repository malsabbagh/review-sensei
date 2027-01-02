"""Inventory, source locations, and directed imports at a single pinned tree."""

from __future__ import annotations

import ast
import re
import tomllib
import warnings
from collections import defaultdict
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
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
    pinned_listings: dict[str, dict[str, tuple[str, str]]] = {}

    def _load_repo_listing(r_id: str) -> tuple[str, dict[str, tuple[str, str]] | None]:
        root = roots.get(r_id)
        if root is None or not root.is_dir():
            return r_id, None
        pin = pins[r_id]
        try:
            return r_id, entries(root, pin["commit"], pin["tree"])
        except (KeyError, ValueError, OSError):
            return r_id, None

    pin_ids = list(pins)
    if len(pin_ids) <= 1:
        listed_pairs = [_load_repo_listing(r_id) for r_id in pin_ids]
    else:
        with ThreadPoolExecutor(max_workers=min(4, len(pin_ids))) as pool:
            listed_pairs = list(pool.map(_load_repo_listing, pin_ids))
    for r_id, found in listed_pairs:
        if found is not None:
            pinned_listings[r_id] = found

    files = {}
    if repo in pinned_listings:
        listing = pinned_listings[repo]
    else:
        gaps.append("subject_unavailable")
        listing = {}
    for path, (mode, oid) in listing.items():
        s = files[path] = Source(path, mode, oid)
        if mode not in {"100644", "100755"}:
            s.reason = "symlink_or_submodule"
        else:
            s.reason = source_exclusion(path)

    # Identify all read-only Git blob and policy-document reads upfront so
    # independent repositories can be fetched concurrently. Keep bulk subject
    # blob reads in a separate read_blobs budget from targeted contract and
    # retry-layer evidence so unrelated subject files cannot starve required
    # evidence. When a peer's full ls-tree failed (e.g. GitOutputLimit), fall
    # back to pin-verified targeted entries for required paths.
    ids = sorted({s.oid for s in files.values() if not s.reason})
    unique_docs: dict[str, Record] = {}
    peer_targets: dict[str, tuple[str, str, str, str]] = {}
    layer_pending: list[tuple[str, str, str, str]] = []
    seen_layers: set[Key] = set()
    obligations: list[tuple[str, str]] = []
    targeted_fallback_cache: dict[tuple[str, str], tuple[str, str] | None] = {}

    def _lookup_entry(r_id: str, target_path: str) -> tuple[str, str] | None:
        full_listing = pinned_listings.get(r_id)
        if full_listing is not None:
            return full_listing.get(target_path)
        cache_key = (r_id, target_path)
        if cache_key in targeted_fallback_cache:
            return targeted_fallback_cache[cache_key]
        if r_id not in pins or r_id not in roots or not roots[r_id].is_dir():
            targeted_fallback_cache[cache_key] = None
            return None
        pin = pins[r_id]
        try:
            found = entries(roots[r_id], pin["commit"], pin["tree"], target_path)
        except (KeyError, ValueError, OSError):
            targeted_fallback_cache[cache_key] = None
            return None
        entry = found.get(target_path)
        targeted_fallback_cache[cache_key] = entry
        return entry

    for rid, rule in sorted(rules.items()):
        doc = rule["document"]
        unique_docs.setdefault(digest(doc), doc)
        paths = set()
        for pattern in rule["scope"]:
            paths.update([p for p in files if matches(p, [pattern])] or [pattern])
        obligations.extend((rid, p) for p in sorted(paths))
        if rule["kind"] == "contract":
            peer = rule["peer"]
            target = rule["target"]
            entry = _lookup_entry(peer, target)
            if entry is not None:
                mode, oid = entry
                if mode in ("100644", "100755") and not _is_secret_like(Path(target)):
                    peer_targets[rid] = (peer, target, mode, oid)
        elif rule["kind"] == "retry_amplification":
            for binding in rule["retry_policy"]["path"]:
                b_repo = binding["repo_id"]
                b_path = binding["module"]
                if (b_repo, b_path) in seen_layers:
                    continue
                seen_layers.add((b_repo, b_path))
                if b_repo == repo and b_path in files:
                    continue
                entry = _lookup_entry(b_repo, b_path)
                if entry is None:
                    continue
                mode, oid = entry
                layer_pending.append((b_repo, b_path, mode, oid))

    targeted_blob_oids: dict[str, set[str]] = defaultdict(set)
    for peer, _target, _mode, oid in peer_targets.values():
        if peer in roots:
            targeted_blob_oids[peer].add(oid)
    for b_repo, b_path, mode, oid in layer_pending:
        if (
            b_repo in roots
            and mode in ("100644", "100755")
            and not _is_secret_like(Path(b_path))
        ):
            targeted_blob_oids[b_repo].add(oid)

    def _fetch_blobs(
        bucket: str, r_id: str, oids: list[str]
    ) -> tuple[str, str, dict[str, bytes]]:
        try:
            return bucket, r_id, read_blobs(roots[r_id], oids) if oids else {}
        except (KeyError, ValueError, OSError):
            return bucket, r_id, {}

    def _fetch_doc(doc_key: str, doc: Record) -> tuple[str, str]:
        try:
            return doc_key, policy_text(roots[doc["repo_id"]], doc)
        except (ValueError, KeyError, OSError, ReviewSenseiError):
            return doc_key, ""

    blob_jobs: list[tuple[str, str, list[str]]] = []
    if ids and repo in roots:
        blob_jobs.append(("subject", repo, ids))
    for r_id, oid_set in sorted(targeted_blob_oids.items()):
        blob_jobs.append(("targeted", r_id, sorted(oid_set)))
    doc_jobs = list(unique_docs.items())
    subject_blobs: dict[str, bytes] = {}
    targeted_blobs_by_repo: dict[str, dict[str, bytes]] = {}
    documents: dict[str, str] = {}
    total_jobs = len(blob_jobs) + len(doc_jobs)
    if total_jobs <= 1:
        for bucket, r_id, job_oids in blob_jobs:
            _, _, fetched = _fetch_blobs(bucket, r_id, job_oids)
            if bucket == "subject":
                subject_blobs = fetched
            else:
                targeted_blobs_by_repo[r_id] = fetched
        for doc_key, doc in doc_jobs:
            _, text = _fetch_doc(doc_key, doc)
            documents[doc_key] = text
    else:
        with ThreadPoolExecutor(max_workers=min(4, total_jobs)) as pool:
            blob_futures = [
                pool.submit(_fetch_blobs, bucket, r_id, job_oids)
                for bucket, r_id, job_oids in blob_jobs
            ]
            doc_futures = [
                pool.submit(_fetch_doc, doc_key, doc) for doc_key, doc in doc_jobs
            ]
            for blob_fut in blob_futures:
                bucket, r_id, fetched = blob_fut.result()
                if bucket == "subject":
                    subject_blobs = fetched
                else:
                    targeted_blobs_by_repo[r_id] = fetched
            for doc_fut in doc_futures:
                doc_key, text = doc_fut.result()
                documents[doc_key] = text

    # If bulk subject reads exhausted MAX_TOTAL and starved a subject-repo
    # retry-layer module, fetch that targeted module in its own budget.
    missing_subject_layers = sorted(
        {
            files[binding["module"]].oid
            for rule in rules.values()
            if rule["kind"] == "retry_amplification"
            for binding in rule["retry_policy"]["path"]
            if binding["repo_id"] == repo
            and binding["module"] in files
            and not files[binding["module"]].reason
            and files[binding["module"]].oid not in subject_blobs
        }
    )
    if missing_subject_layers and repo in roots:
        _, _, recovered_layers = _fetch_blobs("targeted", repo, missing_subject_layers)
        if recovered_layers:
            subject_blobs = {**subject_blobs, **recovered_layers}

    blobs = subject_blobs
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
    peers = {}
    for rid, (peer, target, mode, oid) in peer_targets.items():
        raw = targeted_blobs_by_repo.get(peer, {}).get(oid)
        if raw is not None and b"\0" not in raw:
            try:
                peers[rid] = Source(target, mode, oid, text=raw.decode())
            except UnicodeError:
                pass
    layer_files: dict[tuple[str, str], Source] = {}
    for rid, rule in sorted(rules.items()):
        if rule["kind"] == "retry_amplification":
            for binding in rule["retry_policy"]["path"]:
                b_repo = binding["repo_id"]
                b_path = binding["module"]
                if b_repo == repo and b_path in files:
                    layer_files.setdefault((b_repo, b_path), files[b_path])
    for b_repo, b_path, mode, oid in layer_pending:
        src = Source(b_path, mode, oid)
        if mode not in ("100644", "100755"):
            src.reason = "symlink_or_submodule"
        elif _is_secret_like(Path(b_path)):
            src.reason = "sensitive_path"
        else:
            inspect_source(
                src, targeted_blobs_by_repo.get(b_repo, {}).get(oid), contract=False
            )
        layer_files[(b_repo, b_path)] = src
    present_repos: set[str] = set(pinned_listings)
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
    if candidate_names:
        for r_id, pinned in pinned_listings.items():
            for path in pinned:
                name = module_name(path)
                if name is not None and name in candidate_names:
                    layer_modules[name].add((r_id, path))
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
