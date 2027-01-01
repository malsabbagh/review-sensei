"""Prove one pinned retry path in a deliberately small Python subset.

This is a static trace, not an interpreter: arbitrary code, callbacks, shared
state and unknown imports have no numeric proof. Never import subject modules.
"""

from __future__ import annotations

import ast
import math
import sys
import warnings
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace

from .inventory import Key, module_name

# Exact built-in exception types only; unpinned subclasses/translations are unknown.
ERRORS: dict[str, type[Exception]] = {
    error.__name__: error
    for error in (
        Exception,
        OSError,
        TimeoutError,
        ConnectionError,
        ConnectionRefusedError,
        ConnectionResetError,
        ValueError,
        RuntimeError,
    )
}


class Unproven(ValueError):
    pass


@dataclass(frozen=True)
class Trace:
    call_line: int
    attempts: int = 1
    raw: int = 0
    unit: str = "retries"
    line: int | None = None
    config_line: int | None = None
    catches: str | None = None
    swallow: bool = False
    backoff: str = "not_applicable"
    jitter: str = "not_applicable"
    leaf_error: str | None = None
    terminal_invoked: bool = False


def _literal(node: ast.expr) -> object:
    if any(isinstance(part, ast.Call) for part in ast.walk(node)):
        raise Unproven("unsupported_expression")
    try:
        return ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, RecursionError):
        raise Unproven("unsupported_expression") from None


def _same_scope_nodes(body: list[ast.stmt]) -> Iterator[ast.AST]:
    pending: list[ast.AST] = list(body)
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
        ):
            pending.extend(ast.iter_child_nodes(node))


@dataclass
class _Scope:
    module: _Module
    assigned: set[str]
    arguments: set[str]

    def builtin(self, node: ast.expr | None, name: str) -> bool:
        return (
            isinstance(node, ast.Name)
            and node.id == name
            and name not in self.assigned
            and name not in self.arguments
            and name not in self.module.bindings
        )

    def exception(self, node: ast.expr | None) -> str:
        if (
            isinstance(node, ast.Name)
            and node.id in ERRORS
            and self.builtin(node, node.id)
        ):
            return node.id
        raise Unproven("unproven_failure_predicate")

    def raised(self, stmt: ast.Raise) -> str:
        if stmt.cause is not None:
            raise Unproven("unsupported_failure_translation")
        if isinstance(stmt.exc, ast.Call):
            if (
                stmt.exc.keywords
                or len(stmt.exc.args) > 1
                or (stmt.exc.args and type(_literal(stmt.exc.args[0])) is not str)
            ):
                # OSError(errno, msg), e.g., can construct a different subtype.
                raise Unproven("unsupported_failure_translation")
            return self.exception(stmt.exc.func)
        return self.exception(stmt.exc)

    def value(self, node: ast.expr) -> object:
        if isinstance(node, ast.Name):
            if node.id in self.assigned or node.id in self.arguments:
                raise Unproven("dynamic_retry_bound")
            bound = self.module.one(node.id)
            if isinstance(bound, ast.expr):
                return _literal(bound)
            raise Unproven("dynamic_retry_bound")
        if isinstance(node, ast.Subscript):
            mapping = self.value(node.value)
            key = _literal(node.slice)
            if isinstance(mapping, dict) and isinstance(key, str) and key in mapping:
                return mapping[key]
            raise Unproven("dynamic_retry_bound")
        return _literal(node)

    def integer(self, node: ast.expr) -> int:
        val = self.value(node)
        if type(val) is int:
            return val
        raise Unproven("dynamic_retry_bound")

    def call_path(self, node: ast.expr) -> str | None:
        attrs: list[str] = []
        while isinstance(node, ast.Attribute):
            attrs.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        if node.id in self.assigned or node.id in self.arguments:
            raise Unproven("dynamic_dispatch")
        binding = self.module.one(node.id)
        if not isinstance(binding, _Import):
            return None
        attrs.reverse()
        if not binding.module:
            # A symbol imported from a module is not itself a proven module.
            return None if attrs else binding.path
        if attrs[:-1] == list(binding.prefix) and len(attrs) == len(binding.prefix) + 1:
            return f"{binding.path}.{attrs[-1]}"
        return None

    def count_source(self, node: ast.expr) -> int | None:
        while isinstance(node, ast.Subscript):
            node = node.value
        if isinstance(node, ast.Name):
            bound = self.module.one(node.id)
            if isinstance(bound, ast.expr):
                return bound.lineno
        return None

    def interval(self, loop: ast.For) -> tuple[int, int, str, int | None]:
        call = loop.iter
        if (
            not isinstance(call, ast.Call)
            or not self.builtin(call.func, "range")
            or call.keywords
            or len(call.args) not in (1, 2)
        ):
            raise Unproven("dynamic_retry_bound")
        end = call.args[-1]
        if (
            len(call.args) == 1
            and isinstance(end, ast.BinOp)
            and isinstance(end.op, ast.Add)
        ):
            if self.integer(end.right) == 1:
                retries = self.integer(end.left)
                if retries >= 0:
                    return retries + 1, retries, "retries", self.count_source(end.left)
        start = self.integer(call.args[0]) if len(call.args) == 2 else 0
        count = self.integer(end) - start
        if count < 1:
            raise Unproven("invalid_attempts_value")
        return count, count, "attempts", self.count_source(end)

    def retry_delay(self, handler: ast.ExceptHandler) -> tuple[str, str]:
        """Only delay executed by the matching handler is evidence."""
        body = list(handler.body)
        if body and isinstance(body[-1], (ast.Pass, ast.Continue)):
            body.pop()
        if not body:
            return "unknown", "unknown"
        if len(body) != 1 or not isinstance(body[0], ast.Expr):
            raise Unproven("unsupported_retry_handler")
        call = body[0].value
        if (
            not isinstance(call, ast.Call)
            or self.call_path(call.func) != "time.sleep"
            or "time" not in self.module.stdlib
            or len(call.args) != 1
            or call.keywords
        ):
            raise Unproven("unsupported_retry_handler")
        delay = call.args[0]
        if (
            isinstance(delay, ast.Call)
            and self.call_path(delay.func) == "random.uniform"
            and "random" in self.module.stdlib
            and len(delay.args) == 2
            and not delay.keywords
        ):
            a, b = map(self.value, delay.args)
            if (
                isinstance(a, (int, float))
                and isinstance(b, (int, float))
                and not isinstance(a, bool)
                and not isinstance(b, bool)
                and math.isfinite(b)
                and 0 < a < b
            ):
                return "enabled", "enabled"
            raise Unproven("unsupported_retry_delay")
        value = self.value(delay)
        if (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(value)
            and value >= 0
        ):
            return ("enabled" if value else "disabled"), "disabled"
        raise Unproven("unsupported_retry_delay")


@dataclass(frozen=True)
class _Import:
    path: str
    module: bool
    prefix: tuple[str, ...] = ()


_Binding = ast.expr | ast.FunctionDef | ast.AsyncFunctionDef | _Import | None
_Target = tuple[str, int]


def _arity(fn: ast.FunctionDef) -> int:
    args = fn.args
    if args.vararg or args.kwarg or args.kwonlyargs or args.defaults:
        raise Unproven("unsupported_arguments")
    return len(args.args) + len(args.posonlyargs)


class _Module:
    def __init__(self, source: str, path: str, stdlib: frozenset[str]):
        self.stdlib = stdlib
        self.name = module_name(path)
        if not self.name:
            raise Unproven("unproved_module_identity")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source)
        self.bindings: dict[str, list[_Binding]] = {}
        deferred_annotations = any(
            isinstance(stmt, ast.ImportFrom)
            and stmt.module == "__future__"
            and any(alias.name == "annotations" for alias in stmt.names)
            for stmt in tree.body
        )
        for stmt in tree.body:
            if (
                isinstance(stmt, ast.ImportFrom)
                and stmt.module == "__future__"
                and not stmt.level
            ):
                continue
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                for alias in stmt.names:
                    name = alias.asname or alias.name.split(".")[0]
                    if name == "*":
                        raise Unproven("dynamic_dispatch")
                    if isinstance(stmt, ast.Import):
                        prefix = (
                            () if alias.asname else tuple(alias.name.split(".")[1:])
                        )
                        value = _Import(alias.name, True, prefix)
                    else:
                        if stmt.level:
                            parts = self.name.split(".")
                            base = (
                                parts if path.endswith("/__init__.py") else parts[:-1]
                            )
                            if stmt.level > len(base):
                                raise Unproven("unproved_module_identity")
                            parts = [*base[: len(base) - stmt.level + 1]]
                            if stmt.module:
                                parts.extend(stmt.module.split("."))
                            parts.append(alias.name)
                            value = _Import(".".join(parts), False)
                        else:
                            value = _Import(f"{stmt.module}.{alias.name}", False)
                    self.bindings.setdefault(name, []).append(value)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if stmt.decorator_list:
                    raise Unproven("unsupported_module_control_flow")
                for default in [*stmt.args.defaults, *stmt.args.kw_defaults]:
                    if default is not None:
                        _literal(default)
                if not deferred_annotations and (
                    stmt.returns is not None
                    or any(
                        isinstance(node, ast.arg) and node.annotation is not None
                        for node in ast.walk(stmt.args)
                    )
                ):
                    raise Unproven("unsupported_module_control_flow")
                self.bindings.setdefault(stmt.name, []).append(stmt)
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                targets = (
                    stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                )
                if len(targets) != 1 or not isinstance(targets[0], ast.Name):
                    raise Unproven("unsupported_module_binding")
                if isinstance(stmt, ast.AnnAssign) and not deferred_annotations:
                    raise Unproven("unsupported_module_control_flow")
                if stmt.value is not None:
                    _literal(stmt.value)
                self.bindings.setdefault(targets[0].id, []).append(stmt.value)
            elif not (
                isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
            ):
                raise Unproven("unsupported_module_control_flow")

    def one(self, name: str) -> _Binding:
        values = self.bindings.get(name, ())
        if len(values) > 1:
            raise Unproven("ambiguous_binding")
        return values[0] if values else None

    def function(self, name: str) -> ast.FunctionDef:
        value = self.one(name)
        if value is None:
            raise Unproven("missing_entry_function")
        if not isinstance(value, ast.FunctionDef) or value.decorator_list:
            raise Unproven("unsupported_entry_function")
        return value

    def trace(
        self, name: str, target: _Target | None, seen: frozenset[str] = frozenset()
    ) -> Trace:
        if name in seen:
            raise Unproven("recursive_invocation")
        fn = self.function(name)
        args = fn.args
        _arity(fn)
        arguments = {arg.arg for arg in [*args.posonlyargs, *args.args]}
        assigned: set[str] = set()
        for node in _same_scope_nodes(fn.body):
            if isinstance(node, ast.Name) and isinstance(
                node.ctx, (ast.Store, ast.Del)
            ):
                assigned.add(node.id)
            elif isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            ):
                assigned.add(node.name)
            elif isinstance(node, ast.ExceptHandler) and node.name is not None:
                assigned.add(node.name)
        scope = _Scope(self, assigned, arguments)
        body = fn.body
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
        ):
            body = body[1:]
        if not body:
            raise Unproven("unproved_invocation")
        # An unentered nested definition or a local literal assignment cannot
        # retry the tracked operation. Binding analysis still checks shadowing.
        while len(body) > 1 and isinstance(body[0], ast.FunctionDef):
            local = body[0]
            if (
                local.decorator_list
                or local.args.defaults
                or local.args.kw_defaults
                or local.returns is not None
                or any(
                    isinstance(node, ast.arg) and node.annotation is not None
                    for node in ast.walk(local.args)
                )
            ):
                raise Unproven("unsupported_callable_binding")
            scope.assigned.add(local.name)
            body = body[1:]
        while len(body) > 1 and isinstance(body[0], ast.Assign):
            assignment = body[0]
            if len(assignment.targets) != 1 or not isinstance(
                assignment.targets[0], ast.Name
            ):
                raise Unproven("unsupported_callable_binding")
            _literal(assignment.value)
            body = body[1:]

        while len(body) == 1 and isinstance(body[0], ast.If):
            branch = body[0]
            condition = scope.value(branch.test)
            if type(condition) is not bool:
                raise Unproven("unsupported_control_flow")
            body = branch.body if condition else branch.orelse

        def child(stmt: ast.stmt) -> Trace:
            if not isinstance(stmt, ast.Return) or not isinstance(stmt.value, ast.Call):
                raise Unproven("unproved_invocation")
            call = stmt.value
            for arg in call.args:
                if not (isinstance(arg, ast.Name) and arg.id in arguments):
                    _literal(arg)
            if call.keywords:
                raise Unproven("unsupported_arguments")
            imported = scope.call_path(call.func)
            if target is not None and imported == target[0]:
                if len(call.args) != target[1]:
                    raise Unproven("unsupported_arguments")
                return Trace(call_line=call.lineno)
            if isinstance(call.func, ast.Name):
                ident = call.func.id
                bound = self.one(ident)
                if isinstance(bound, ast.FunctionDef) and ident not in scope.assigned:
                    if _arity(bound) != len(call.args):
                        raise Unproven("unsupported_arguments")
                    fact = self.trace(ident, target, seen | {name})
                    if target is None and not fact.terminal_invoked:
                        return replace(
                            fact, call_line=call.lineno, terminal_invoked=True
                        )
                    return fact
                if scope.builtin(call.func, ident) and ident in {
                    "getattr",
                    "globals",
                    "locals",
                    "eval",
                    "exec",
                    "__import__",
                }:
                    raise Unproven("dynamic_dispatch")
                if ident in {"Retry", "HTTPAdapter", "Session", "RetryConfig"}:
                    raise Unproven("unknown_sdk_default")
            if isinstance(call.func, ast.Call):
                raise Unproven("dynamic_dispatch")
            raise Unproven("unproved_invocation")

        loop = body[0] if body else None
        raised = body[1] if len(body) == 2 else None
        if isinstance(loop, ast.For) and isinstance(raised, ast.Raise):
            if (
                loop.orelse
                or len(loop.body) != 1
                or not isinstance(loop.body[0], ast.Try)
            ):
                raise Unproven("unsupported_retry_loop")
            attempt = loop.body[0]
            if (
                len(attempt.body) != 1
                or len(attempt.handlers) != 1
                or attempt.orelse
                or attempt.finalbody
            ):
                raise Unproven("unsupported_retry_loop")
            handler = attempt.handlers[0]
            error = scope.exception(handler.type)
            if scope.raised(raised) != error:
                raise Unproven("unsupported_failure_translation")
            fact = child(attempt.body[0])
            if fact.catches is not None:
                raise Unproven("multiple_retry_scopes_in_layer")
            attempts, raw, unit, config_line = scope.interval(loop)
            backoff, jitter = scope.retry_delay(handler)
            return replace(
                fact,
                attempts=attempts,
                raw=raw,
                unit=unit,
                line=loop.lineno,
                config_line=config_line,
                catches=error,
                backoff=backoff,
                jitter=jitter,
            )

        if len(body) == 1 and isinstance(body[0], ast.Try):
            attempt = body[0]
            if (
                len(attempt.body) != 1
                or len(attempt.handlers) != 1
                or attempt.orelse
                or attempt.finalbody
            ):
                raise Unproven("unsupported_failure_barrier")
            handler = attempt.handlers[0]
            if len(handler.body) != 1 or not isinstance(handler.body[0], ast.Return):
                raise Unproven("unsupported_failure_barrier")
            tail = handler.body[0]
            if tail.value is not None:
                _literal(tail.value)
            fact = child(attempt.body[0])
            if fact.catches is not None:
                raise Unproven("multiple_retry_scopes_in_layer")
            return replace(fact, catches=scope.exception(handler.type), swallow=True)

        if len(body) != 1:
            raise Unproven("unsupported_control_flow")
        stmt = body[0]
        if target is None:
            # The policy's terminal entry defines the attempt boundary; a
            # local leaf or leaf wrapper must have a fully modeled outcome.
            if isinstance(stmt, ast.Raise):
                return Trace(call_line=stmt.lineno, leaf_error=scope.raised(stmt))
            if isinstance(stmt, ast.Return) and not isinstance(stmt.value, ast.Call):
                if stmt.value is not None:
                    _literal(stmt.value)
                return Trace(call_line=stmt.lineno)
        return child(stmt)


def prove(
    bindings: list[dict],
    sources: Mapping[Key, tuple[str | None, str, bool]],
    candidates: Mapping[str, set[Key]],
) -> tuple[list[Trace | None], list[str]]:
    """Trace each adjacent invocation; no factor is numeric without the entire path."""
    # A non-builtin standard-library name can be ambiguous at a route root
    # or a layer's package. A separate audited project is not on this route.
    path_repos = {binding["repo_id"] for binding in bindings}

    def supported_stdlib(key: Key) -> frozenset[str]:
        name = module_name(key[1]) or ""
        package_parts = name.split(".")[:-1]
        package_prefixes = [
            ".".join(package_parts[:depth])
            for depth in range(1, len(package_parts) + 1)
        ]
        return frozenset(
            name
            for name in ("time", "random")
            if name in sys.builtin_module_names
            or (
                not any(repo in path_repos for repo, _ in candidates.get(name, set()))
                and not any(
                    repo == key[0]
                    for prefix in package_prefixes
                    for repo, _ in candidates.get(f"{prefix}.{name}", set())
                )
            )
        )

    modules: dict[Key, _Module | str] = {}

    def load(key: Key) -> _Module:
        if key not in modules:
            text, reason, present = sources.get(key, (None, "", False))
            try:
                if not present:
                    raise Unproven("missing_peer_repo")
                if reason or text is None:
                    raise Unproven(reason or "missing_layer_file")
                modules[key] = _Module(text, key[1], supported_stdlib(key))
            except Unproven as err:
                modules[key] = str(err)
            except (SyntaxError, ValueError, RecursionError, OverflowError):
                modules[key] = "unreadable_source"
        module = modules[key]
        if isinstance(module, str):
            raise Unproven(module)
        return module

    def resolved(key: Key) -> str:
        name = module_name(key[1])
        if not name or candidates.get(name) != {key}:
            raise Unproven("unproved_module_identity")
        # A module at a package prefix, or a package provided by another pinned
        # repository, can shadow the intended namespace.
        parts = name.split(".")
        for size in range(1, len(parts)):
            prefix = ".".join(parts[:size])
            prefix_candidates = candidates.get(prefix, set())
            if len(prefix_candidates) > 1 or any(
                repo != key[0] or not path.endswith("/__init__.py")
                for repo, path in prefix_candidates
            ):
                raise Unproven("unproved_module_identity")
        return name

    facts: list[Trace | None] = []
    reasons: list[str] = []
    visited: set[tuple[Key, str]] = set()
    for i, binding in enumerate(bindings):
        key = (binding["repo_id"], binding["module"])
        try:
            module = load(key)
            resolved(key)
            entry = binding.get("entry")
            if not entry:
                raise Unproven("missing_entry_function")
            if (key, entry) in visited:
                raise Unproven("recursive_invocation")
            visited.add((key, entry))
            target = None
            if i + 1 < len(bindings):
                nxt = bindings[i + 1]
                dest = (nxt["repo_id"], nxt["module"])
                name = resolved(dest)
                next_entry = nxt.get("entry")
                if not next_entry:
                    raise Unproven("unproved_invocation")
                try:
                    arity = _arity(load(dest).function(next_entry))
                except Unproven:
                    # The next layer reports the original failure against its
                    # own identity, alongside this unproved edge.
                    raise Unproven("unproved_invocation") from None
                target = (f"{name}.{next_entry}", arity)
            fact = module.trace(entry, target)
            if target is None and not fact.terminal_invoked:
                raise Unproven("unproved_terminal_invocation")
            facts.append(fact)
            continue
        except Unproven as err:
            reason = str(err)
        except (ValueError, RecursionError, OverflowError):
            reason = "unreadable_source"
        facts.append(None)
        reasons.append(f"{reason}:{binding['layer']}")
    return facts, reasons


def applies(catches: str | None, error: str | None) -> bool:
    if catches is None or error is None:
        return False
    handled, raised = ERRORS.get(catches), ERRORS.get(error)
    if handled is None or raised is None:
        raise Unproven("unproven_failure_predicate")
    return issubclass(raised, handled)
