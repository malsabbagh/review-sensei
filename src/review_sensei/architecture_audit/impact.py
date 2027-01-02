"""Compare optional snapshot leads with independently inventoried audit sources."""

from __future__ import annotations

import ast
import hashlib
import re
import sys
import warnings
from collections import Counter, defaultdict
from collections.abc import Iterator, Mapping, Set
from dataclasses import dataclass, field
from heapq import heapify, heappop, heappush
from itertools import islice
from pathlib import Path, PurePosixPath

from ..core_snapshot import SnapshotAdmission, admit_snapshot
from ..errors import EvidenceBudgetExhausted, ReviewSenseiError
from ..execution_ledger import record_read_only_export
from ..primary_diff_planner import build_group_keys, impact_diff_paths
from ..validation import DEFAULT_TOTAL_WORK_BUDGET
from .contract import Record, digest
from .git import GitOutputLimit, git, read_blobs
from .inventory import (
    Inventory,
    Key,
    inventory,
    module_name,
    source_exclusion,
    transitive_callers,
)
from .retry_amplification import retry_bound_summary

# Advisory work uses a separate source budget and holds one bounded index.
MAX_LEAD_SOURCE_BYTES = 2 * 1024 * 1024
MAX_LEAD_BLOB_BYTES = 64 * 1024
MAX_LEAD_AST_NODES = 8_192
MAX_LEAD_OWNER_LOOKUPS = 8_192

_AliasNode = str | ast.expr
_AliasEdges = dict[_AliasNode, set[tuple[_AliasNode, str]]]


@dataclass
class _ModulePrefix:
    children: dict[str, _ModulePrefix] = field(default_factory=dict)
    target: str = ""


@dataclass(frozen=True)
class NativeImpact:
    diff: set[Key]
    required: set[Key]
    targets: dict[str, set[Key]]
    sources: set[Key]
    gaps: set[str]
    head_targets: dict[str, set[Key]] | None = None


def _collect_targets(
    targets: defaultdict[str, set[Key]], paths: set[str], inv: Inventory, repo: str
) -> None:
    for path in paths:
        source = inv.files.get(path)
        if (
            source is None
            or source.status != "assessed"
            or not (module := module_name(path))
        ):
            continue
        targets[module].add((repo, path))
        for name, _ in source.interfaces:
            targets[f"{module}.{name}"].add((repo, path))


def native_impact(
    q: Record, roots: dict[str, Path], current: Inventory, base: str, base_tree: str
) -> NativeImpact:
    """Inventory the diff, current policy dependencies and both native import graphs."""
    subject = q["repo_id"]
    head = next(pin for pin in q["snapshot"] if pin["repo_id"] == subject)
    diff: set[str] = set()
    gaps = {"native_inventory_incomplete"} if current.inventory_gaps else set()
    pin_pattern = r"[a-f0-9]{40}"
    if not re.fullmatch(pin_pattern, base) or not re.fullmatch(pin_pattern, base_tree):
        raise ValueError("invalid base pin")
    try:
        root = roots[subject]
        base_type = git(root, "cat-file", "-t", base)
        actual_tree = git(root, "rev-parse", base + "^{tree}").strip()
    except (KeyError, ValueError, OSError):
        actual_tree = None
        gaps.add("base_unavailable")
    previous = None
    if actual_tree is not None:
        if base_type != b"commit\n" or actual_tree != base_tree.encode():
            raise ValueError("invalid base tree")
        previous = inventory(
            {
                **q,
                "snapshot": [
                    {**head, "commit": base, "tree": base_tree} if pin == head else pin
                    for pin in q["snapshot"]
                ],
            },
            roots,
        )
        if previous.inventory_gaps:
            gaps.add("base_inventory_incomplete")
    if previous is not None and subject in current.present_repos:
        try:
            diff = impact_diff_paths(
                git(
                    roots[subject],
                    "diff",
                    "--name-only",
                    "-z",
                    "--no-renames",
                    "--no-ext-diff",
                    "--no-textconv",
                    base,
                    head["commit"],
                    "--",
                    limit=DEFAULT_TOTAL_WORK_BUDGET.max_total_diff_bytes,
                )
            )
        except (GitOutputLimit, EvidenceBudgetExhausted):
            gaps.add("diff_inventory_over_budget")
        except (ValueError, OSError, ReviewSenseiError):
            gaps.add("diff_inventory_unavailable")
        if gaps & {"diff_inventory_over_budget", "diff_inventory_unavailable"}:
            # Preserve the complete file inventory from the two pinned trees.
            diff = {
                path
                for path in current.files.keys() | previous.files.keys()
                if path not in current.files
                or path not in previous.files
                or (current.files[path].mode, current.files[path].oid)
                != (previous.files[path].mode, previous.files[path].oid)
            }

    graphs = [{p: s.edges for p, s in current.files.items()}]
    head_targets: defaultdict[str, set[Key]] = defaultdict(set)
    _collect_targets(head_targets, diff, current, subject)
    targets: defaultdict[str, set[Key]] = defaultdict(
        set, {target: set(keys) for target, keys in head_targets.items()}
    )
    if previous is not None:
        graphs.append({p: s.edges for p, s in previous.files.items()})
        _collect_targets(targets, diff, previous, subject)
    local = transitive_callers(diff, *graphs)
    grouped_tests: set[str] = set()
    for pinned in (current, previous):
        if pinned is None:
            continue
        group_keys = build_group_keys(list(pinned.files))
        impacted_groups = {key[:2] for path in local if (key := group_keys.get(path))}
        grouped_tests.update(
            path
            for path, key in group_keys.items()
            if key[2] and key[:2] in impacted_groups and path in current.files
        )
    local.update(grouped_tests)

    subject_sources = {**(previous.files if previous else {}), **current.files}
    sources = {
        (subject, path)
        for path, source in subject_sources.items()
        if source.mode in {"100644", "100755"} and source.status != "excluded"
    }
    sources.update(
        key
        for key, source in current.layer_files.items()
        if source.mode in {"100644", "100755"} and source.status != "excluded"
    )
    required = {(subject, path) for path in local}
    required.update((subject, path) for _, path in current.obligations)
    for rule in current.rules.values():
        doc = rule["document"]
        document_key = (doc["repo_id"], doc["path"])
        required.add(document_key)
        if current.documents.get(digest(doc)):
            sources.add(document_key)
        if rule["kind"] == "contract":
            peer_key = (rule["peer"], rule["target"])
            required.add(peer_key)
            if rule["rule_id"] in current.peers:
                sources.add(peer_key)
        if rule["kind"] == "retry_amplification":
            required.update(
                (hop["repo_id"], hop["module"]) for hop in rule["retry_policy"]["path"]
            )
    return NativeImpact(
        {(subject, path) for path in diff},
        required,
        targets,
        sources,
        gaps,
        dict(head_targets),
    )


def _call_name(
    node: ast.expr,
    *,
    follow_assignment: bool = False,
    follow_local_returns: bool = False,
    namespace_accessors: Set[str] | None = None,
) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if follow_assignment and isinstance(node, ast.NamedExpr):
        node = node.target
    if isinstance(node, ast.Name):
        return ".".join([node.id, *reversed(parts)])
    if (
        follow_local_returns
        and isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
    ):
        return ".".join([f"{node.func.id}()", *reversed(parts)])
    if namespace_accessors is not None and isinstance(node, ast.Subscript):
        if member := _alias_reference(node, namespace_accessors=namespace_accessors):
            return ".".join([member, *reversed(parts)])
        # An unknown member could be any object in the namespace.
        return _alias_reference(
            node, opaque=True, namespace_accessors=namespace_accessors
        )
    return ""


def _namespace_receiver(node: ast.expr, accessors: Set[str]) -> str:
    if isinstance(node, ast.Attribute) and node.attr == "__dict__":
        return _call_name(node.value, follow_assignment=True, follow_local_returns=True)
    if (
        isinstance(node, ast.Call)
        and len(node.args) == 1
        and not node.keywords
        and _call_name(node.func, follow_assignment=True) in accessors
    ):
        return _call_name(
            node.args[0], follow_assignment=True, follow_local_returns=True
        )
    return ""


def _written_attribute(
    node: ast.Attribute | ast.Call | ast.Subscript,
    indexed_values: set[ast.expr],
    *,
    mutators: Set[str] = frozenset(),
    namespace_accessors: Set[str] = frozenset(),
) -> str:
    if isinstance(node, ast.Attribute):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            return _call_name(
                node,
                follow_assignment=True,
                follow_local_returns=True,
                namespace_accessors=namespace_accessors,
            )
        if node.attr == "__dict__" and node not in indexed_values:
            # Indexing does not expose the namespace itself. Other uses can
            # mutate it directly or hand it to code we cannot analyze here.
            return _call_name(
                node.value, follow_assignment=True, follow_local_returns=True
            )
        return ""
    if isinstance(node, ast.Subscript):
        if not isinstance(node.ctx, (ast.Store, ast.Del)):
            return ""
        receiver = _namespace_receiver(node.value, namespace_accessors)
        attribute = node.slice
    else:
        if len(node.args) == 1 and node not in indexed_values:
            return _namespace_receiver(node, namespace_accessors)
        if (
            len(node.args) < 2
            or _call_name(node.func, follow_assignment=True) not in mutators
        ):
            return ""
        receiver = _call_name(
            node.args[0], follow_assignment=True, follow_local_returns=True
        )
        attribute = node.args[1]
    if not receiver or not isinstance(attribute, ast.Constant):
        # A dynamic name can change any attribute of this receiver.
        return receiver
    if isinstance(attribute.value, str) and attribute.value.isidentifier():
        return f"{receiver}.{attribute.value}"
    # A literal name containing a dot does not traverse nested attributes.
    return ""


def _alias_reference(
    node: ast.expr, *, opaque: bool = False, namespace_accessors: Set[str] = frozenset()
) -> str:
    if not isinstance(node, ast.Subscript):
        return _call_name(node, follow_assignment=True, follow_local_returns=True)
    receiver = _namespace_receiver(node.value, namespace_accessors)
    if not receiver:
        return ""
    key = node.slice
    if (
        isinstance(key, ast.Constant)
        and isinstance(key.value, str)
        and key.value.isidentifier()
    ):
        return f"{receiver}.{key.value}"
    # An unresolved slot may contain any member. The opaque alias graph
    # withholds that receiver only if this value can reach a write.
    return receiver if opaque else ""


def _assignment_aliases(
    nodes: list[ast.AST],
    assignment_sites: set[ast.Name],
    stored_values: set[ast.expr],
) -> _AliasEdges | None:
    aliases: _AliasEdges = defaultdict(set)
    opaque_values: set[ast.expr] = set()
    qualified_values: dict[ast.expr, str] = {}
    sequences = (ast.Tuple, ast.List)
    remaining = MAX_LEAD_AST_NODES
    for node in nodes:
        pairs: list[tuple[ast.expr | str, ast.expr]]
        opaque_iterator = None
        if isinstance(node, ast.Assign):
            pairs = [(target, node.value) for target in node.targets]
        elif isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Name):
                # In-place operations may retain RHS values without yielding
                # the RHS itself or establishing a trusted helper alias.
                aliases[node.value].add((node.target.id, ""))
                opaque_values.add(node.value)
            else:
                stored_values.add(node.value)
            continue
        elif (
            isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None
        ):
            pairs = [(node.target, node.value)]
        elif isinstance(node, ast.arguments):
            positional = node.posonlyargs + node.args
            pairs = [
                (arg.arg, value)
                for arg, value in zip(
                    positional[len(positional) - len(node.defaults) :],
                    node.defaults,
                    strict=True,
                )
            ]
            pairs.extend(
                (arg.arg, value)
                for arg, value in zip(node.kwonlyargs, node.kw_defaults, strict=True)
                if value is not None
            )
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            if isinstance(node.iter, sequences) and not any(
                isinstance(item, ast.Starred) for item in node.iter.elts
            ):
                pairs = [(node.target, item) for item in node.iter.elts]
            else:
                # Iteration does not bind the container itself to the target.
                # Reuse opaque flow when the yielded value is unresolved.
                opaque_iterator = node.iter
                pairs = [(node.target, node.iter)]
        elif isinstance(node, ast.Match):
            pairs = []
            for case in node.cases:
                for capture in ast.walk(case.pattern):
                    remaining -= 1
                    if remaining < 0:
                        return None
                    if isinstance(capture, (ast.MatchAs, ast.MatchStar)):
                        binding = capture.name
                    elif isinstance(capture, ast.MatchMapping):
                        binding = capture.rest
                    else:
                        continue
                    if binding is None:
                        continue
                    if capture is case.pattern and isinstance(capture, ast.MatchAs):
                        pairs.append((binding, node.subject))
                    else:
                        # Nested captures may come from any part of the subject.
                        aliases[node.subject].add((binding, ""))
                        opaque_values.add(node.subject)
        else:
            continue
        while pairs:
            destination, value = pairs.pop()
            remaining -= 1
            if remaining < 0:
                return None
            if isinstance(destination, sequences):
                if (
                    value is not opaque_iterator
                    and isinstance(value, sequences)
                    and len(destination.elts) == len(value.elts)
                    and not any(
                        isinstance(item, ast.Starred) for item in destination.elts
                    )
                    and not any(isinstance(item, ast.Starred) for item in value.elts)
                ):
                    pairs.extend(zip(destination.elts, value.elts, strict=True))
                    continue
                for item in ast.walk(destination):
                    remaining -= 1
                    if remaining < 0:
                        return None
                    if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store):
                        assignment_sites.add(item)
                        aliases[value].add((item.id, ""))
                        opaque_values.add(value)
                    elif isinstance(
                        item, (ast.Attribute, ast.Subscript)
                    ) and isinstance(item.ctx, ast.Store):
                        stored_values.add(value)
            elif isinstance(destination, (ast.Attribute, ast.Subscript)):
                stored_values.add(value)
            elif isinstance(destination, (str, ast.Name)):
                if isinstance(destination, ast.Name):
                    assignment_sites.add(destination)
                binding = (
                    destination if isinstance(destination, str) else destination.id
                )
                if value is opaque_iterator:
                    qualified = ""
                else:
                    if value not in qualified_values:
                        qualified_values[value] = _alias_reference(value)
                    qualified = qualified_values[value]
                if qualified:
                    name = qualified.partition(".")[0]
                    aliases[name].add((binding, qualified[len(name) :]))
                else:
                    aliases[value].add((binding, ""))
                    opaque_values.add(value)

    # Model opaque assignments through a shared RHS node. A single large
    # unpacking must not create an edge for every source/destination pair.
    for value in opaque_values:
        pending: list[ast.AST] = [value]
        while pending:
            item = pending.pop()
            remaining -= 1
            if remaining < 0:
                return None
            if isinstance(
                item, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)
            ) and (qualified := _alias_reference(item, opaque=True)):
                name = qualified.partition(".")[0]
                aliases[name].add((value, qualified[len(name) :]))
                if not isinstance(item, ast.Call):
                    continue
            pending.extend(ast.iter_child_nodes(item))
    return aliases


def _opaque_mutation_sources(
    aliases: _AliasEdges, writes: dict[str, set[str]]
) -> set[ast.expr]:
    """Find unresolved values that may reach a mutated receiver."""
    if not any(isinstance(source, ast.expr) for source in aliases):
        return set()
    incoming: dict[_AliasNode, set[_AliasNode]] = defaultdict(set)
    for source, assignments in aliases.items():
        for destination, _ in assignments:
            incoming[destination].add(source)
    pending: list[_AliasNode] = list(writes)
    seen = set(pending)
    affected: set[ast.expr] = set()
    while pending:
        node = pending.pop()
        if isinstance(node, ast.expr):
            affected.add(node)
        for source in incoming.get(node, set()):
            if source not in seen:
                seen.add(source)
                pending.append(source)
    return affected


def _mutation_helpers(
    direct: dict[str, set[str]],
    modules: set[str],
    aliases: _AliasEdges,
    untrusted: set[str],
    writes: dict[str, set[str]],
) -> dict[str, set[str]] | None:
    """Resolve builtin aliases only when every observed binding supports them."""
    origins: dict[_AliasNode, set[str | None]] = defaultdict(set)
    seen: set[tuple[_AliasNode, str | None]] = {
        (name, builtin) for builtin, names in direct.items() for name in names
    }
    seen.update((name, None) for name in modules)
    pending = list(seen)
    recognized_edges: set[tuple[_AliasNode, _AliasNode, str]] = set()
    remaining = MAX_LEAD_AST_NODES
    while pending:
        node, builtin = pending.pop()
        origins[node].add(builtin)
        destinations = aliases.get(node, set())
        remaining -= len(destinations)
        if remaining < 0:
            return None
        for name, suffix in destinations:
            operation = builtin
            if suffix:
                operation = suffix[1:]
                if builtin is not None or operation not in direct:
                    continue
            # The opaque graph can carry possible values out of arbitrary
            # expressions. Only simple names and singleton literals can
            # preserve a known builtin through an indirect assignment.
            if not isinstance(name, (str, ast.Name)) and not (
                isinstance(name, (ast.List, ast.Tuple)) and len(name.elts) == 1
            ):
                continue
            recognized_edges.add((node, name, suffix))
            binding = name, operation
            if binding not in seen:
                seen.add(binding)
                pending.append(binding)

    uncertain: set[_AliasNode] = set(untrusted)
    uncertain.update(
        node for node, operations in origins.items() if len(operations) > 1
    )
    uncertain.update(
        name
        for node, destinations in aliases.items()
        for name, suffix in destinations
        if (node, name, suffix) not in recognized_edges
    )
    worklist = list(uncertain)
    while worklist:
        for name, _ in aliases.get(worklist.pop(), ()):
            if name not in uncertain:
                uncertain.add(name)
                worklist.append(name)

    module_aliases = {
        name
        for name, operations in origins.items()
        if isinstance(name, str) and operations == {None} and name not in uncertain
    }
    helpers: dict[str, set[str]] = {builtin: set() for builtin in direct}
    for builtin, names in helpers.items():
        if any(
            writes.get(name, set()) & {"", "." + builtin} for name in module_aliases
        ):
            continue
        names.update(f"{name}.{builtin}" for name in module_aliases)
        names.update(
            name
            for name, operations in origins.items()
            if isinstance(name, str)
            and operations == {builtin}
            and name not in uncertain
        )
    return helpers


def _mutated_import_paths(
    aliases: _AliasEdges,
    import_roots: dict[str, set[str]],
    writes: dict[str, set[str]],
    targets: set[str],
) -> set[str] | None:
    if not writes:
        return set()
    uncertain_mutations = _opaque_mutation_sources(aliases, writes)

    # Only paths that can affect a cited call need expansion. Treat assignments
    # as possible aliases wherever they occur, without trying to prove order.
    prefixes: set[str] = set()
    for target in targets:
        prefix = target
        while prefix and prefix not in prefixes:
            if len(prefixes) >= MAX_LEAD_AST_NODES:
                return None
            prefixes.add(prefix)
            prefix = prefix.rpartition(".")[0]

    seen = {
        (name, path)
        for name, paths in import_roots.items()
        for path in paths
        if path in prefixes
    }
    pending = list(seen)
    mutated: set[str] = set()
    remaining = MAX_LEAD_AST_NODES
    while pending:
        name, path = pending.pop()
        attributes = writes.get(name, set())
        assignments = aliases.get(name, set())
        remaining -= len(attributes) + len(assignments)
        if remaining < 0:
            return None
        mutated.update(
            qualified
            for suffix in attributes
            if (qualified := path + suffix) in prefixes
        )
        for alias, suffix in assignments:
            qualified = path + suffix
            if qualified not in prefixes:
                continue
            if isinstance(alias, ast.expr):
                if alias in uncertain_mutations:
                    mutated.add(qualified)
                continue
            binding = alias, qualified
            if binding not in seen:
                seen.add(binding)
                pending.append(binding)
    return mutated


def _record_escapes(
    calls: list[ast.Call],
    stored_values: set[ast.expr],
    mutators: set[str],
    accessors: set[str],
    writes: dict[str, set[str]],
    return_aliases: Set[str] = frozenset(),
) -> bool:
    """Treat values passed to unresolved code or stored in objects as escaped."""
    pending: list[ast.AST] = list(stored_values)
    remaining = MAX_LEAD_AST_NODES
    for call in calls:
        args = call.args
        name = _call_name(call.func, follow_assignment=True)
        first_arg = (
            _call_name(
                args[0],
                follow_assignment=True,
                follow_local_returns=bool(return_aliases),
            )
            if args
            else ""
        )
        first_root = first_arg.partition(".")[0]
        if (
            first_arg
            and (not first_root.endswith("()") or first_root in return_aliases)
            and (
                (name in mutators and len(args) >= 2)
                or (name in accessors and len(args) == 1 and not call.keywords)
            )
        ):
            # The known builtin and receiver have a specific mutation check.
            args = args[1:]
        pending.extend(args)
        pending.extend(keyword.value for keyword in call.keywords)
    while pending:
        node = pending.pop()
        remaining -= 1
        if remaining < 0:
            return False
        if isinstance(node, ast.Call):
            if (
                return_aliases
                and (returned := _call_name(node, follow_local_returns=True))
                and returned in return_aliases
            ):
                writes[returned].add("")
            # Its arguments are checked separately. Do not equate a
            # function or receiver with the result of calling it.
            continue
        if isinstance(node, (ast.Name, ast.Attribute)) and (
            path := _call_name(
                node,
                follow_assignment=True,
                follow_local_returns=bool(return_aliases),
            )
        ):
            name, dot, suffix = path.partition(".")
            if not name.endswith("()") or name in return_aliases:
                writes[name].add(dot + suffix)
                continue
        pending.extend(ast.iter_child_nodes(node))
    return True


def _eager_nodes(
    body: list[ast.stmt], *, eager_annotations: bool
) -> Iterator[tuple[ast.AST, bool]]:
    """Walk eager code and distinguish definitions inside class namespaces."""
    pending: list[tuple[ast.AST, bool]] = [(node, True) for node in body]
    while pending:
        node, module_scope = pending.pop()
        yield node, module_scope
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            pending.append((node.args, module_scope))
            if not isinstance(node, ast.Lambda):
                pending.extend((expr, module_scope) for expr in node.decorator_list)
                if eager_annotations and node.returns is not None:
                    pending.append((node.returns, module_scope))
            continue
        if isinstance(node, ast.arg) and not eager_annotations:
            continue
        child_scope = module_scope and not isinstance(node, ast.ClassDef)
        pending.extend((child, child_scope) for child in ast.iter_child_nodes(node))


def _eager_calls(node: ast.AST) -> Iterator[tuple[tuple[int, int], str]]:
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        yield (node.lineno, node.col_offset), node.func.id
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        # Applying a bare decorator calls it after evaluating the defaults.
        first_statement = node.body[0]
        position = first_statement.lineno, first_statement.col_offset
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Name):
                yield position, decorator.id
    elif isinstance(node, ast.ClassDef):
        # Applying a bare class decorator calls it after the class body executes.
        last_statement = node.body[-1]
        position = (
            last_statement.end_lineno or last_statement.lineno,
            last_statement.end_col_offset or last_statement.col_offset,
        )
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Name):
                yield position, decorator.id


def _record_return_aliases(
    body: list[ast.stmt], aliases: _AliasEdges
) -> set[str] | None:
    """Link a local helper's possible returned names to its result."""
    recorded: set[str] = set()
    remaining = MAX_LEAD_AST_NODES
    for function, module_scope in _eager_nodes(body, eager_annotations=False):
        if not module_scope or not isinstance(function, ast.FunctionDef):
            continue
        result = f"{function.name}()"
        for node, _ in _eager_nodes(function.body, eager_annotations=False):
            if not isinstance(node, ast.Return) or node.value is None:
                continue
            pending: list[ast.expr] = [node.value]
            while pending:
                value = pending.pop()
                remaining -= 1
                if remaining < 0:
                    return None
                if isinstance(value, ast.IfExp):
                    pending.extend((value.body, value.orelse))
                    continue
                if isinstance(value, ast.BoolOp):
                    pending.extend(value.values)
                    continue
                if path := _call_name(value, follow_local_returns=True):
                    name, dot, suffix = path.partition(".")
                    aliases.setdefault(name, set()).add((result, dot + suffix))
                    recorded.add(result)
                    continue
                if isinstance(value, ast.Constant):
                    continue
                # Preserve possible receivers inside unresolved return expressions.
                linked = False
                opaque: list[ast.AST] = [value]
                while opaque:
                    item = opaque.pop()
                    remaining -= 1
                    if remaining < 0:
                        return None
                    if isinstance(
                        item, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)
                    ) and (qualified := _alias_reference(item, opaque=True)):
                        name = qualified.partition(".")[0]
                        aliases.setdefault(name, set()).add(
                            (value, qualified[len(name) :])
                        )
                        linked = True
                        if not isinstance(item, ast.Call):
                            continue
                    opaque.extend(ast.iter_child_nodes(item))
                if linked:
                    aliases.setdefault(value, set()).add((result, ""))
                    recorded.add(result)
    return recorded


def _from_module(node: ast.ImportFrom, source_package: tuple[str, ...]) -> str:
    if node.level == 0:
        return node.module or ""
    if node.level > len(source_package):
        return ""
    package = source_package[: len(source_package) - node.level + 1]
    return ".".join((*package, node.module) if node.module else package)


def _possible_interface_loads(
    tree: ast.Module, interface_targets: Set[str], source_package: tuple[str, ...]
) -> dict[str, tuple[int, int]]:
    """Observe possible package-member replacement during module execution."""
    loads: dict[str, tuple[int, int]] = {}
    if not interface_targets:
        return loads
    eager_annotations = sys.version_info < (3, 14) and not any(
        isinstance(node, ast.ImportFrom)
        and node.module == "__future__"
        and any(alias.name == "annotations" for alias in node.names)
        for node in tree.body
    )
    imports: list[tuple[ast.Import | ast.ImportFrom, tuple[int, int]]] = []
    bindings: dict[
        str, list[tuple[tuple[int, int], ast.FunctionDef | ast.AsyncFunctionDef | str]]
    ] = defaultdict(list)
    calls: list[tuple[tuple[int, int], str]] = []
    for node, module_scope in _eager_nodes(
        tree.body, eager_annotations=eager_annotations
    ):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            imports.append(
                (
                    node,
                    (
                        node.end_lineno or node.lineno,
                        node.end_col_offset or node.col_offset,
                    ),
                )
            )
        elif module_scope and isinstance(
            node,
            (
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.Assign,
                ast.AnnAssign,
                ast.NamedExpr,
            ),
        ):
            assigned = (
                node.end_lineno or node.lineno,
                node.end_col_offset or node.col_offset,
            )
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                bindings[node.name].append((assigned, node))
            elif isinstance(node.value, ast.Name):
                destinations = (
                    node.targets if isinstance(node, ast.Assign) else [node.target]
                )
                for destination in destinations:
                    if isinstance(destination, ast.Name):
                        bindings[destination.id].append((assigned, node.value.id))
        calls.extend(_eager_calls(node))

    # Attribute reachable imports to the earliest module call. Consume each
    # possible binding once so recursive calls and alias cycles stay bounded.
    for entries in bindings.values():
        entries.sort(key=lambda item: item[0], reverse=True)
    heapify(calls)
    while calls:
        position, name = heappop(calls)
        candidates = bindings.get(name)
        while candidates and candidates[-1][0] <= position:
            _, binding = candidates.pop()
            if isinstance(binding, str):
                if bindings.get(binding):
                    heappush(calls, (position, binding))
                continue
            for node, _ in _eager_nodes(
                binding.body, eager_annotations=eager_annotations
            ):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    imports.append((node, position))
                for _, callee in _eager_calls(node):
                    if bindings.get(callee):
                        heappush(calls, (position, callee))

    prefixes = _ModulePrefix()
    for target in interface_targets:
        prefix = prefixes
        for part in target.split("."):
            prefix = prefix.children.setdefault(part, _ModulePrefix())
        prefix.target = target
    for node, position in imports:
        if isinstance(node, ast.Import):
            modules = tuple(alias.name for alias in node.names)
        else:
            modules = (_from_module(node, source_package),)
        for module in modules:
            prefix = prefixes
            for part in module.split("."):
                child = prefix.children.get(part)
                if child is None:
                    break
                if child.target:
                    loads[child.target] = min(
                        loads.get(child.target, position), position
                    )
                prefix = child
    return loads


def _deferred_function_nodes(nodes: list[ast.AST]) -> set[ast.AST]:
    """Identify function bodies independently of definition-time expressions."""
    pending: list[ast.AST] = []
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            pending.extend(node.body)
        elif isinstance(node, ast.Lambda):
            pending.append(node.body)
    deferred = set()
    while pending:
        node = pending.pop()
        if node not in deferred:
            deferred.add(node)
            pending.extend(ast.iter_child_nodes(node))
    return deferred


def _references(
    text: str,
    targets: set[str],
    *,
    ambiguous_members: Set[str] = frozenset(),
    target_modules: Mapping[str, str] | None = None,
    source_package: tuple[str, ...] = (),
) -> dict[tuple[str, str], set[int]]:
    """Recognize only simple absolute imports and calls on unambiguous imports."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(text)
        nodes = list(islice(ast.walk(tree), MAX_LEAD_AST_NODES + 1))
        if len(nodes) > MAX_LEAD_AST_NODES:
            return {}
        try:
            compile(tree, "<impact-source>", "exec", dont_inherit=True)
        except SyntaxError:
            return {}
    target_modules = target_modules or {}
    interface_targets = {
        target
        for target in targets
        if (owner := target_modules.get(target)) is not None and target != owner
    }
    interface_loads = _possible_interface_loads(tree, interface_targets, source_package)
    # Bindings are keyed by their full local spelling and carry the import kind.
    imports: dict[str, dict[tuple[str, bool], tuple[int, int]]] = defaultdict(dict)
    lines: dict[tuple[str, str], set[int]] = defaultdict(set)
    member_imports: list[tuple[str, int]] = []
    supported_imports: set[int] = set()
    shadowed: set[str] = set()
    for statement in tree.body:
        end = (
            statement.end_lineno or statement.lineno,
            statement.end_col_offset or statement.col_offset,
        )
        if isinstance(statement, ast.Import):
            supported_imports.add(id(statement))
            for alias in statement.names:
                local = alias.asname or alias.name
                imports[local].setdefault((alias.name, True), end)
                if alias.name in targets and alias.name not in interface_targets:
                    lines["import", alias.name].add(statement.lineno)
        elif (
            isinstance(statement, ast.ImportFrom)
            and statement.level == 0
            and statement.module
        ):
            supported_imports.add(id(statement))
            if (
                statement.module in targets
                and statement.module not in interface_targets
            ):
                lines["import", statement.module].add(statement.lineno)
            for alias in statement.names:
                if alias.name == "*":
                    continue
                target = f"{statement.module}.{alias.name}"
                local = alias.asname or alias.name
                imports[local].setdefault((target, False), end)
                if target in ambiguous_members:
                    shadowed.add(local)
                elif target in targets:
                    loaded = interface_loads.get(target)
                    if loaded is None or end < loaded:
                        member_imports.append((target, statement.lineno))

    # Unaliased dotted imports bind their first component. Resolve ambiguity
    # at that root before comparing the call's more specific spelling.
    import_roots: dict[str, set[str]] = defaultdict(set)
    builtin_helpers = {name: {name} for name in ("setattr", "delattr", "vars")}
    builtin_modules = set()
    untrusted_bindings = set()
    for local, bindings in imports.items():
        root = local.partition(".")[0]
        for target, module_import in bindings:
            import_roots[root].add(target if local == root else root)
            if module_import and target == "builtins":
                builtin_modules.add(local)
            else:
                module, _, member = target.rpartition(".")
                if (
                    not module_import
                    and module == "builtins"
                    and member in builtin_helpers
                ):
                    builtin_helpers[member].add(local)
                else:
                    untrusted_bindings.add(root)
    shadowed.update(name for name, roots in import_roots.items() if len(roots) > 1)
    writes: dict[str, set[str]] = defaultdict(set)
    indexed_values = {node.value for node in nodes if isinstance(node, ast.Subscript)}
    calls_with_arguments = []
    name_writes = set()
    helper_uses: list[ast.Attribute | ast.Call | ast.Subscript] = []
    wildcard = False
    for node in nodes:
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            shadowed.add(node.id)
            name_writes.add(node)
        elif isinstance(node, ast.Call):
            if node.args or node.keywords:
                calls_with_arguments.append(node)
            if len(node.args) >= 2 or (
                len(node.args) == 1 and not node.keywords and node not in indexed_values
            ):
                helper_uses.append(node)
        elif (
            isinstance(node, ast.Subscript)
            and isinstance(node.ctx, (ast.Store, ast.Del))
            and isinstance(node.value, ast.Call)
            and len(node.value.args) == 1
            and not node.value.keywords
        ):
            helper_uses.append(node)
        elif isinstance(node, (ast.Attribute, ast.Subscript)) and (
            path := _written_attribute(node, indexed_values)
        ):
            name, dot, suffix = path.partition(".")
            writes[name].add(dot + suffix)
        elif isinstance(node, ast.Attribute) and isinstance(
            node.ctx, (ast.Store, ast.Del)
        ):
            # Resolve vars() members or conservatively follow indexed receivers.
            helper_uses.append(node)
        elif isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            untrusted_bindings.add(node.name)
            shadowed.add(node.name)
        elif isinstance(node, ast.arg):
            untrusted_bindings.add(node.arg)
            shadowed.add(node.arg)
        elif (
            isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar))
            and node.name
        ):
            untrusted_bindings.add(node.name)
            shadowed.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            untrusted_bindings.add(node.rest)
            shadowed.add(node.rest)
        elif isinstance(node, ast.ImportFrom) and any(
            a.name == "*" for a in node.names
        ):
            wildcard = True
        elif (
            isinstance(node, (ast.Import, ast.ImportFrom))
            and id(node) not in supported_imports
        ):
            for alias in node.names:
                local = alias.asname or alias.name.partition(".")[0]
                untrusted_bindings.add(local)
                shadowed.add(local)
                # These bindings can carry mutations without proving a call.
                if isinstance(node, ast.Import):
                    import_roots[local].add(alias.name if alias.asname else local)
                elif module := _from_module(node, source_package):
                    import_roots[local].add(f"{module}.{alias.name}")

    def _with_member_imports(
        mutated: Set[str],
    ) -> dict[tuple[str, str], set[int]]:
        for target, lineno in member_imports:
            prefix = target
            while prefix and prefix not in mutated:
                prefix = prefix.rpartition(".")[0]
            if not prefix:
                lines["import", target].add(lineno)
        return dict(lines)

    if wildcard:
        return dict(lines)
    assignment_sites: set[ast.Name] = set()
    stored_values: set[ast.expr] = set()
    has_object_store = any(
        isinstance(node, (ast.Attribute, ast.Subscript))
        and isinstance(node.ctx, ast.Store)
        for node in nodes
    )
    aliases = (
        _assignment_aliases(nodes, assignment_sites, stored_values)
        if writes or calls_with_arguments or helper_uses or has_object_store
        else {}
    )
    if aliases is None:
        return dict(lines)
    return_aliases: set[str] | None = None
    if calls_with_arguments or stored_values or helper_uses:
        untrusted_bindings.update(node.id for node in name_writes - assignment_sites)
        helpers = _mutation_helpers(
            builtin_helpers, builtin_modules, aliases, untrusted_bindings, writes
        )
        if helpers is None:
            return dict(lines)
        mutators = helpers["setattr"] | helpers["delattr"]
        for use in helper_uses:
            if path := _written_attribute(
                use,
                indexed_values,
                mutators=mutators,
                namespace_accessors=helpers["vars"],
            ):
                name, dot, suffix = path.partition(".")
                writes[name].add(dot + suffix)
            elif isinstance(use, ast.Attribute):
                receiver = use.value
                while isinstance(receiver, ast.Attribute):
                    receiver = receiver.value
                if isinstance(receiver, ast.Subscript):
                    # Any value reachable through the container may be mutated.
                    stored_values.add(receiver.value)
        return_aliases = _record_return_aliases(tree.body, aliases)
        if return_aliases is None:
            return dict(lines)
        if not _record_escapes(
            calls_with_arguments,
            stored_values,
            mutators,
            helpers["vars"],
            writes,
            return_aliases,
        ):
            return dict(lines)
    if writes and return_aliases is None:
        if _record_return_aliases(tree.body, aliases) is None:
            return dict(lines)
    mutated_attributes = _mutated_import_paths(aliases, import_roots, writes, targets)
    if mutated_attributes is None:
        return dict(lines)
    deferred = _deferred_function_nodes(nodes) if interface_loads else set()
    for node in nodes:
        if isinstance(node, ast.Call):
            qualified = _call_name(node.func)
            name = qualified.partition(".")[0]
            if name in shadowed:
                continue
            # Earlier module statements establish which bindings can be used.
            # A deferred body before an import has no proven invocation order.
            position = (node.lineno, node.col_offset)
            matches = set()
            local = qualified
            while local:
                suffix = qualified[len(local) :]
                for (target, module_import), end in imports.get(local, {}).items():
                    if end <= position:
                        qualified_target = target + suffix
                        owner = target_modules.get(qualified_target)
                        if (
                            owner is not None
                            and target != owner
                            and not target.startswith(owner + ".")
                        ):
                            # Importing a parent package does not bind its submodule.
                            continue
                        # A direct from-import captures the value at import.
                        # A deferred lookup can see a later submodule load.
                        loaded = interface_loads.get(qualified_target)
                        captured = not module_import and not suffix
                        lookup = end if captured else position
                        module_collision = (
                            module_import and not suffix and target in interface_targets
                        ) or (
                            loaded is not None
                            and (
                                loaded <= lookup or (not captured and node in deferred)
                            )
                        )
                        matches.add((qualified_target, module_collision))
                local = local.rpartition(".")[0]
            if len(matches) == 1:
                target, module_collision = matches.pop()
                if module_collision or target not in targets:
                    continue
                prefix = target
                while prefix and prefix not in mutated_attributes:
                    prefix = prefix.rpartition(".")[0]
                if not prefix:
                    lines["call", target].add(node.lineno)
    return _with_member_imports(mutated_attributes)


def _unique_module_targets(
    targets: dict[str, set[Key]], pins: list[Record], roots: dict[str, Path]
) -> tuple[dict[str, str], set[str]]:
    """Resolve pinned module owners and member imports that may bind package exports."""
    origins = {
        target: next(iter(keys)) for target, keys in targets.items() if len(keys) == 1
    }
    modules = {key: name for key in origins.values() if (name := module_name(key[1]))}
    prefixes = {
        name: tuple(name[: match.start()] for match in re.finditer(r"\.", name))
        for name in modules.values()
    }
    probes = {}
    limit = MAX_LEAD_OWNER_LOOKUPS // max(1, len(pins))
    for name, parents in prefixes.items():
        for prefix in (*parents, name):
            path = prefix.replace(".", "/")
            for root in ("", "src/"):
                probes[f"{root}{path}.py"] = prefix
                probes[f"{root}{path}/__init__.py"] = prefix
            if len(probes) > limit:
                return {}, set()
    owners: dict[str, set[Key]] = defaultdict(set)
    # Changed modules can also belong to the independently pinned base.
    for key, name in modules.items():
        owners[name].add(key)
    paths = sorted(probes)
    try:
        for pin in pins:
            repo = pin["id"]
            for start in range(0, len(paths), 64):
                batch = paths[start : start + 64]
                rows = git(
                    roots[repo],
                    "ls-tree",
                    "-z",
                    "--full-tree",
                    pin["commit"],
                    "--",
                    *(":(literal)" + path for path in batch),
                    limit=sum(len(path.encode()) + 96 for path in batch),
                )
                for row in rows.split(b"\0"):
                    if not row:
                        continue
                    _, raw_path = row.split(b"\t", 1)
                    path = raw_path.decode()
                    if path not in batch:
                        return {}, set()
                    owners[probes[path]].add((repo, path))
    except (KeyError, OSError, ValueError):
        return {}, set()

    resolved = {
        key
        for key, name in modules.items()
        if owners[name] == {key}
        and all(
            len(owners[parent]) <= 1
            and all(
                repo == key[0] and path.endswith("/__init__.py")
                for repo, path in owners[parent]
            )
            for parent in prefixes[name]
        )
    }
    # A pinned package initializer can supply its own member binding.
    # Tree ownership alone proves which file an explicit module import names.
    ambiguous_members = {
        member
        for key in resolved
        for member in (*prefixes[modules[key]], modules[key])
        if owners.get(member.rpartition(".")[0])
    }
    target_modules = {
        target: modules[owner] for target, owner in origins.items() if owner in resolved
    }
    return target_modules, ambiguous_members


def _verified_leads(
    native: NativeImpact,
    snapshot: SnapshotAdmission,
    pins: list[Record],
    roots: dict[str, Path],
) -> tuple[set[Key], int]:
    candidates: dict[str, dict[str, list[Record]]] = defaultdict(
        lambda: defaultdict(list)
    )
    relevant = [
        fact
        for fact in snapshot.facts
        if fact["kind"] in {"import", "call", "test", "hint"}
        and fact["target"] in native.targets
    ]
    head_targets = (
        native.targets if native.head_targets is None else native.head_targets
    )
    unconfirmed = len(relevant)
    python_facts = [
        fact
        for fact in relevant
        if PurePosixPath(fact["path"]).suffix in {".py", ".pyi"}
        and fact["target"] in head_targets
        and head_targets[fact["target"]] == native.targets[fact["target"]]
    ]
    resolved, ambiguous_members = _unique_module_targets(
        {fact["target"]: native.targets[fact["target"]] for fact in python_facts},
        pins,
        roots,
    )
    for fact in python_facts:
        if fact["target"] in resolved:
            candidates[fact["repo"]][fact["blob"]].append(fact)
    leads: set[Key] = set()
    remaining = MAX_LEAD_SOURCE_BYTES
    for repo, facts_by_blob in candidates.items():
        if remaining <= 0:
            break
        try:
            blobs = read_blobs(
                roots[repo], sorted(facts_by_blob), total_limit=remaining
            )
        except (ValueError, OSError):
            continue
        remaining -= sum(map(len, blobs.values()))
        for oid, blob in blobs.items():
            if len(blob) > MAX_LEAD_BLOB_BYTES:
                continue
            facts_by_package: dict[tuple[str, ...], list[Record]] = defaultdict(list)
            for fact in facts_by_blob[oid]:
                package = PurePosixPath(fact["path"]).parent.parts
                if package[:1] == ("src",):
                    package = package[1:]
                facts_by_package[package].append(fact)
            signature = hashlib.sha256(blob).hexdigest()
            for index, (package, facts) in enumerate(facts_by_package.items()):
                # Identical blobs in different packages have different relative
                # bindings. Charge each additional scan to the advisory budget.
                if index:
                    if len(blob) > remaining:
                        break
                    remaining -= len(blob)
                try:
                    names = _references(
                        blob.decode(),
                        {fact["target"] for fact in facts},
                        ambiguous_members=ambiguous_members,
                        target_modules=resolved,
                        source_package=package,
                    )
                except (ValueError, SyntaxError, RecursionError, MemoryError):
                    continue
                for fact in facts:
                    kinds = (
                        (fact["kind"],)
                        if fact["kind"] in {"import", "call"}
                        else ("import", "call")
                    )
                    if signature == fact["evidence_digest"] and any(
                        fact["start"] <= n <= fact["end"]
                        for kind in kinds
                        for n in names.get((kind, fact["target"]), ())
                    ):
                        leads.add((repo, fact["path"]))
                        unconfirmed -= 1
                del names
    return leads, unconfirmed


def audit_impact(
    q: Record, native: NativeImpact, raw: bytes, grant: Record, roots: dict[str, Path]
) -> Record:
    """Produce a redacted supplemental result; it does not change audit obligations."""
    expected = [
        {"id": p["repo_id"], "commit": p["commit"], "tree": p["tree"]}
        for p in q["snapshot"]
    ]
    if expected != grant.get("repositories") or digest(q["baseline"]) != grant.get(
        "policy_digest"
    ):
        record_read_only_export(boundary="architecture_audit.impact", detail="stale")
        return SnapshotAdmission("stale", "audit_pin_mismatch").summary()
    snapshot = admit_snapshot(raw, grant=grant, roots=roots)
    result = snapshot.summary()
    record_read_only_export(
        boundary="architecture_audit.impact", detail=str(result["status"])
    )
    if snapshot.status != "verified":
        return result
    leads, unconfirmed = _verified_leads(native, snapshot, expected, roots)
    allowed = {repo: set(paths) for repo, paths in grant["paths"].items()}
    visible_sources = native.sources | leads

    def visible(paths: set[Key]) -> list[Record]:
        return [
            dict(repo=repo, path=path)
            for repo, path in sorted(paths)
            if path in allowed.get(repo, set())
            and not source_exclusion(path)
            and (repo, path) in visible_sources
        ]

    cited = {
        (f["repo"], f["path"]) for f in snapshot.facts if f["origin"] == "observed"
    }
    return dict(
        **result,
        coverage="incomplete" if native.gaps else "native_inventory",
        gaps=sorted(native.gaps),
        changed=visible(native.diff),
        required=visible(native.required),
        supplemental=visible(leads - native.required),
        affected=visible(native.required | leads),
        native_required_count=len(native.required),
        native_requirements_without_observed_facts=len(native.required - cited),
        uncorroborated_leads=unconfirmed,
    )


def audit_summary(result: Record) -> Record:
    """Only fixed native outcomes and counters cross the opt-in stdout boundary."""
    return dict(
        execution=result["execution"],
        conclusion=result["conclusion"],
        coverage=dict(Counter(row["status"] for row in result["coverage"])),
        findings=dict(Counter(row["disposition"] for row in result["findings"])),
        retry_assessments=[
            retry_bound_summary(row) for row in result.get("retry_assessments", [])
        ],
    )
