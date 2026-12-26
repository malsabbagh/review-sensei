"""Pure Python AST static analyzer for R6 ``retry_amplification`` rules.

Zero execution of candidate code. All facts come from pinned Git blob text
parsed via ``ast.parse``. Unknown reachability, dynamic dispatch, unknown SDK
defaults, missing peer repositories/files, or missing backoff/jitter evidence
always stay explicitly ``unknown`` — never fabricated bounds or silent clean.
"""

from __future__ import annotations

import ast
import warnings
from dataclasses import dataclass, field
from typing import Any

from .contract import Record, digest, require

MAX_BOUND = 1_000_000_000
OBLIGATIONS = ("budget", "retry_layers", "owner", "backoff", "jitter")

_RETRY_CALL_NAMES = frozenset(
    {
        "Retry",
        "retry",
        "retrying",
        "with_retries",
        "retry_call",
        "execute_with_retry",
        "call_with_retry",
        "fetch_with_retry",
        "HTTPAdapter",
    }
)
_UNKNOWN_SDK_CALL_NAMES = frozenset(
    {
        "Retry",
        "HTTPAdapter",
        "Session",
        "client",
        "insecure_channel",
        "secure_channel",
        "RetryPolicy",
        "RetryConfig",
    }
)
_DYNAMIC_DISPATCH_NAMES = frozenset(
    {"getattr", "globals", "locals", "eval", "exec", "__import__", "import_module"}
)
_RETRY_CONFIG_VAR_HINTS = frozenset(
    {
        "RETRY_POLICY",
        "RETRY_CONFIG",
        "RETRY_SETTINGS",
        "RETRY_OPTIONS",
        "retry_policy",
        "retry_config",
        "retry_settings",
        "retry_options",
        "retry",
    }
)
_ATTEMPT_KEYS = frozenset({"max_attempts", "attempts", "total_attempts"})
_RETRY_KEYS = frozenset({"max_retries", "retries", "retry_count"})
_ALL_COUNT_KEYS = _ATTEMPT_KEYS | _RETRY_KEYS | {"total", "stop_after_attempt"}
_DISABLED_STRINGS = frozenset({"none", "disabled", "off", "false", "no"})
_NON_RETRYABLE_STRINGS = frozenset({"non_retryable", "none", "never", "false"})
_UNIVERSAL_PREDICATES = frozenset({"all", "any", "*"})


@dataclass
class _FactorExtraction:
    raw_value: int | None
    raw_unit: str
    normalized_attempts: int | None
    backoff: str
    jitter: str
    retryable_predicate: str | None
    budget_scope: str
    budget_id: str | None = None
    line: int | None = None
    swallows_error: bool = False
    unknown_reasons: list[str] = field(default_factory=list)


def _int_value(node: ast.AST, consts: dict[str, Any]) -> tuple[bool, int | None]:
    """Return (resolved, value). Booleans are rejected as retry integers."""
    if isinstance(node, ast.Constant):
        if type(node.value) is int:
            return True, node.value
        return False, None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        ok, val = _int_value(node.operand, consts)
        if ok and val is not None:
            return True, -val
        return False, None
    if isinstance(node, ast.Name) and node.id in consts:
        val = consts[node.id]
        if type(val) is int:
            return True, val
    return False, None


def _const_value(node: ast.AST, consts: dict[str, Any]) -> tuple[bool, Any]:
    if isinstance(node, ast.Constant):
        if type(node.value) in (int, float, bool, str, type(None)):
            return True, node.value
        return False, None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        ok, val = _const_value(node.operand, consts)
        if ok and type(val) in (int, float):
            return True, -val
        return False, None
    if isinstance(node, ast.Name) and node.id in consts:
        return True, consts[node.id]
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        items = []
        for elt in node.elts:
            ok, val = _const_value(elt, consts)
            if not ok:
                return False, None
            items.append(val)
        return True, tuple(items)
    if isinstance(node, ast.Dict):
        out: dict[str, Any] = {}
        for k, v in zip(node.keys, node.values):
            if k is None:
                return False, None
            ok_k, kv = _const_value(k, consts)
            ok_v, vv = _const_value(v, consts)
            if not (ok_k and ok_v and isinstance(kv, str)):
                return False, None
            out[kv] = vv
        return True, out
    return False, None


def _collect_constants(
    stmts: list[ast.stmt], base: dict[str, Any] | None = None
) -> dict[str, Any]:
    consts: dict[str, Any] = dict(base) if base else {}
    for stmt in stmts:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
            if isinstance(target, ast.Name):
                ok, val = _const_value(stmt.value, consts)
                if ok:
                    consts[target.id] = val
                else:
                    consts.pop(target.id, None)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            if stmt.value is not None:
                ok, val = _const_value(stmt.value, consts)
                if ok:
                    consts[stmt.target.id] = val
                else:
                    consts.pop(stmt.target.id, None)
    return consts


def _eval_bool_or_mode(raw: Any, *, numeric: bool = False) -> str:
    if raw is False:
        return "disabled"
    if raw is True:
        return "enabled"
    if raw is None:
        return "disabled" if numeric else "unknown"
    if isinstance(raw, str):
        norm = raw.strip().lower()
        if not norm:
            return "unknown"
        return "disabled" if norm in _DISABLED_STRINGS else "enabled"
    if numeric and type(raw) in (int, float):
        return "enabled" if raw > 0 else "disabled"
    return "unknown"


def _normalize_predicate(raw: Any) -> str | None:
    if raw is None:
        return None
    if raw is False:
        return "non_retryable"
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        if text.lower() in _NON_RETRYABLE_STRINGS:
            return "non_retryable"
        return text
    if isinstance(raw, (tuple, list, set)):
        tokens = sorted({str(x).strip() for x in raw if str(x).strip()})
        if not tokens:
            return "non_retryable"
        return ",".join(tokens)
    return None


def _matches_scope_tag(data: dict[str, Any], operation: str, dependency: str) -> bool:
    op = data.get("operation")
    if isinstance(op, str) and op.strip() and op.strip() != operation:
        return False
    dep = data.get("dependency")
    if isinstance(dep, str) and dep.strip() and dep.strip() != dependency:
        return False
    return True


def _extract_from_mapping(
    mapping: dict[str, Any],
    line: int | None,
    layer: str,
    default_unit: str,
    operation: str,
    dependency: str,
) -> _FactorExtraction | None:
    if not _matches_scope_tag(mapping, operation, dependency):
        return None
    if mapping.get("use_default_sdk") is True or mapping.get("sdk_default") is True:
        return _FactorExtraction(
            raw_value=None,
            raw_unit="unknown",
            normalized_attempts=None,
            backoff="unknown",
            jitter="unknown",
            retryable_predicate=_normalize_predicate(
                mapping.get("retryable_predicate", mapping.get("retry_on"))
            ),
            budget_scope="unknown",
            line=line,
            unknown_reasons=[f"unknown_sdk_default:{layer}"],
        )

    explicit_unit = mapping.get("unit")
    unit: str | None = (
        explicit_unit if explicit_unit in ("attempts", "retries") else None
    )
    raw_value: int | None = None
    found_count = False
    reasons: list[str] = []

    for key in _ATTEMPT_KEYS:
        if key in mapping:
            found_count = True
            val = mapping[key]
            if type(val) is int and val >= 0:
                raw_value = val
                unit = unit or "attempts"
            else:
                reasons.append(f"dynamic_retry_value:{layer}")
            break
    if not found_count:
        for key in _RETRY_KEYS:
            if key in mapping:
                found_count = True
                val = mapping[key]
                if type(val) is int and val >= 0:
                    raw_value = val
                    unit = unit or "retries"
                else:
                    reasons.append(f"dynamic_retry_value:{layer}")
                break
    if not found_count and "stop_after_attempt" in mapping:
        found_count = True
        val = mapping["stop_after_attempt"]
        if type(val) is int and val >= 0:
            raw_value = val
            unit = "attempts"
        else:
            reasons.append(f"dynamic_retry_value:{layer}")
    if not found_count and "total" in mapping:
        found_count = True
        val = mapping["total"]
        if type(val) is int and val >= 0:
            raw_value = val
            unit = unit or default_unit
        else:
            reasons.append(f"dynamic_retry_value:{layer}")

    if not found_count:
        return None

    predicate = _normalize_predicate(
        mapping.get(
            "retryable_predicate",
            mapping.get(
                "retry_on",
                mapping.get(
                    "retryable", mapping.get("on_status", mapping.get("statuses"))
                ),
            ),
        )
    )

    if reasons or raw_value is None or unit not in ("attempts", "retries"):
        norm: int | None = None
        final_unit = "unknown"
    elif predicate == "non_retryable":
        norm = 1
        final_unit = unit
    elif unit == "retries":
        norm = raw_value + 1
        final_unit = "retries"
    else:
        if raw_value < 1:
            return _FactorExtraction(
                raw_value=raw_value,
                raw_unit="attempts",
                normalized_attempts=None,
                backoff="unknown",
                jitter="unknown",
                retryable_predicate=predicate,
                budget_scope="unknown",
                line=line,
                unknown_reasons=[f"invalid_attempts_value:{layer}"],
            )
        norm = raw_value
        final_unit = "attempts"

    swallows = mapping.get("swallows_error") is True

    # Backoff & jitter evaluated only when actively retrying.
    if norm == 1:
        backoff = "not_applicable"
        jitter = "not_applicable"
    else:
        if "backoff" in mapping:
            backoff = _eval_bool_or_mode(mapping["backoff"], numeric=False)
        elif "exponential_backoff" in mapping:
            backoff = _eval_bool_or_mode(mapping["exponential_backoff"], numeric=False)
        elif "backoff_factor" in mapping:
            backoff = _eval_bool_or_mode(mapping["backoff_factor"], numeric=True)
        elif "backoff_seconds" in mapping:
            backoff = _eval_bool_or_mode(mapping["backoff_seconds"], numeric=True)
        elif "backoff_ms" in mapping:
            backoff = _eval_bool_or_mode(mapping["backoff_ms"], numeric=True)
        else:
            backoff = "unknown"

        if "jitter" in mapping:
            jitter = _eval_bool_or_mode(mapping["jitter"], numeric=False)
        elif "jitter_ratio" in mapping:
            jitter = _eval_bool_or_mode(mapping["jitter_ratio"], numeric=True)
        elif "jitter_ms" in mapping:
            jitter = _eval_bool_or_mode(mapping["jitter_ms"], numeric=True)
        else:
            jitter = "unknown"

    # Budget scope.
    budget_id: str | None = None
    for bkey in ("budget_id", "shared_budget", "shared_budget_id"):
        bval = mapping.get(bkey)
        if isinstance(bval, str) and bval.strip():
            budget_id = bval.strip()
            break
    raw_scope = mapping.get("budget_scope")
    if budget_id is not None:
        budget_scope = "shared"
    elif isinstance(raw_scope, str) and raw_scope in (
        "local",
        "shared",
        "none",
        "unknown",
    ):
        budget_scope = raw_scope
        if budget_scope == "shared":
            budget_id = "default"
    elif norm == 1:
        budget_scope = "none"
    elif norm is None:
        budget_scope = "unknown"
    else:
        budget_scope = "local"

    if (
        norm is not None
        and norm > 1
        and budget_scope == "unknown"
        and f"unknown_budget_scope:{layer}" not in reasons
    ):
        reasons.append(f"unknown_budget_scope:{layer}")

    return _FactorExtraction(
        raw_value=raw_value,
        raw_unit=final_unit,
        normalized_attempts=norm,
        backoff=backoff,
        jitter=jitter,
        retryable_predicate=predicate,
        budget_scope=budget_scope,
        budget_id=budget_id,
        line=line,
        swallows_error=swallows,
        unknown_reasons=reasons,
    )


def _call_name(call: ast.Call) -> str:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _extract_from_call(
    call: ast.Call,
    consts: dict[str, Any],
    layer: str,
    default_unit: str,
    operation: str,
    dependency: str,
) -> _FactorExtraction | None:
    name = _call_name(call)
    has_retry_kw = any(
        kw.arg
        in (
            "max_retries",
            "retries",
            "max_attempts",
            "attempts",
            "retry_count",
            "total_attempts",
            "sdk_default",
            "use_default_sdk",
        )
        for kw in call.keywords
    )
    if (
        name not in _RETRY_CALL_NAMES
        and name not in _UNKNOWN_SDK_CALL_NAMES
        and not has_retry_kw
    ):
        return None
    if call.keywords:
        mapping: dict[str, Any] = {}
        unresolved_count = False
        for kw in call.keywords:
            if kw.arg is None:
                # **kwargs spread prevents static proof of retry config.
                if name in _RETRY_CALL_NAMES:
                    return _FactorExtraction(
                        raw_value=None,
                        raw_unit="unknown",
                        normalized_attempts=None,
                        backoff="unknown",
                        jitter="unknown",
                        retryable_predicate=None,
                        budget_scope="unknown",
                        line=call.lineno,
                        unknown_reasons=[f"dynamic_retry_value:{layer}"],
                    )
                continue
            ok, val = _const_value(kw.value, consts)
            if ok:
                mapping[kw.arg] = val
            elif kw.arg in _ALL_COUNT_KEYS:
                # Handle stop=stop_after_attempt(N) style or dynamic expression.
                if (
                    isinstance(kw.value, ast.Call)
                    and _call_name(kw.value) == "stop_after_attempt"
                    and len(kw.value.args) == 1
                ):
                    ok_i, iv = _int_value(kw.value.args[0], consts)
                    if ok_i and iv is not None:
                        mapping["stop_after_attempt"] = iv
                    else:
                        unresolved_count = True
                else:
                    unresolved_count = True
            elif kw.arg in ("backoff", "backoff_factor", "jitter"):
                mapping[kw.arg] = None
        if unresolved_count:
            return _FactorExtraction(
                raw_value=None,
                raw_unit="unknown",
                normalized_attempts=None,
                backoff="unknown",
                jitter="unknown",
                retryable_predicate=None,
                budget_scope="unknown",
                line=call.lineno,
                unknown_reasons=[f"dynamic_retry_value:{layer}"],
            )
        # Also support tenacity's stop=stop_after_attempt(N)
        for kw in call.keywords:
            if (
                kw.arg == "stop"
                and isinstance(kw.value, ast.Call)
                and _call_name(kw.value) == "stop_after_attempt"
                and len(kw.value.args) == 1
            ):
                ok_i, iv = _int_value(kw.value.args[0], consts)
                if ok_i and iv is not None:
                    mapping["stop_after_attempt"] = iv
                else:
                    return _FactorExtraction(
                        raw_value=None,
                        raw_unit="unknown",
                        normalized_attempts=None,
                        backoff="unknown",
                        jitter="unknown",
                        retryable_predicate=None,
                        budget_scope="unknown",
                        line=call.lineno,
                        unknown_reasons=[f"dynamic_retry_value:{layer}"],
                    )
        extracted = _extract_from_mapping(
            mapping, call.lineno, layer, default_unit, operation, dependency
        )
        if extracted is not None:
            return extracted

    if name in _UNKNOWN_SDK_CALL_NAMES:
        # e.g. Retry() / HTTPAdapter() / Session() / boto3.client() with no explicit cap
        return _FactorExtraction(
            raw_value=None,
            raw_unit="unknown",
            normalized_attempts=None,
            backoff="unknown",
            jitter="unknown",
            retryable_predicate=None,
            budget_scope="unknown",
            line=call.lineno,
            unknown_reasons=[f"unknown_sdk_default:{layer}"],
        )
    return None


def _iter_same_scope(root: ast.AST):
    """Yield AST nodes in ``root`` without descending into nested defs/classes."""
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            stack.append(child)


def _handler_swallows(handler: ast.ExceptHandler) -> bool:
    """True when an except handler finishes without re-raising in the same scope."""
    for stmt in handler.body:
        for node in _iter_same_scope(stmt):
            if isinstance(node, ast.Raise):
                return False
    return True


def _detect_error_swallowing(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Detect top-level try/except in entry function that guarantees swallowing errors.

    Mixed handlers (some swallow, some re-raise) conservatively return False so
    worst-case propagation is preserved.
    """
    for stmt in func.body:
        if isinstance(stmt, ast.Try) and stmt.handlers:
            if all(_handler_swallows(h) for h in stmt.handlers):
                return True
    return False


def _detect_retry_loop(
    func: ast.FunctionDef | ast.AsyncFunctionDef,
    consts: dict[str, Any],
    layer: str,
) -> _FactorExtraction | None:
    """Detect ``for _ in range(N): try: ... except ...:`` retry loops."""
    for node in _iter_same_scope(func):
        if isinstance(node, ast.For):
            has_try = any(isinstance(s, ast.Try) for s in node.body)
            if not has_try:
                continue
            if (
                isinstance(node.iter, ast.Call)
                and _call_name(node.iter) == "range"
                and len(node.iter.args) in (1, 2)
            ):
                if len(node.iter.args) == 1:
                    ok, n = _int_value(node.iter.args[0], consts)
                    count = n if (ok and n is not None) else None
                else:
                    ok0, a = _int_value(node.iter.args[0], consts)
                    ok1, b = _int_value(node.iter.args[1], consts)
                    count = (
                        (b - a)
                        if (ok0 and ok1 and a is not None and b is not None)
                        else None
                    )
                if count is None or count < 1:
                    return _FactorExtraction(
                        raw_value=None,
                        raw_unit="unknown",
                        normalized_attempts=None,
                        backoff="unknown",
                        jitter="unknown",
                        retryable_predicate=None,
                        budget_scope="unknown",
                        line=node.lineno,
                        unknown_reasons=[f"dynamic_retry_bound:{layer}"],
                    )
                has_backoff = any(
                    isinstance(c, ast.Call) and _call_name(c) == "sleep"
                    for c in _iter_same_scope(node)
                )
                has_jitter = any(
                    isinstance(c, ast.Call)
                    and _call_name(c) in {"uniform", "random", "randint", "jitter"}
                    for c in _iter_same_scope(node)
                )
                return _FactorExtraction(
                    raw_value=count,
                    raw_unit="attempts",
                    normalized_attempts=count,
                    backoff="enabled" if has_backoff else "unknown",
                    jitter="enabled" if has_jitter else "unknown",
                    retryable_predicate="exception",
                    budget_scope="local" if count > 1 else "none",
                    line=node.lineno,
                )
            return _FactorExtraction(
                raw_value=None,
                raw_unit="unknown",
                normalized_attempts=None,
                backoff="unknown",
                jitter="unknown",
                retryable_predicate=None,
                budget_scope="unknown",
                line=node.lineno,
                unknown_reasons=[f"dynamic_retry_bound:{layer}"],
            )
    return None


def _detect_dynamic_dispatch(
    node: ast.AST, param_names: set[str] | None = None
) -> bool:
    for sub in _iter_same_scope(node):
        if isinstance(sub, ast.Call):
            if _call_name(sub) in _DYNAMIC_DISPATCH_NAMES:
                return True
            if (
                param_names
                and isinstance(sub.func, ast.Name)
                and sub.func.id in param_names
            ):
                return True
            if isinstance(sub.func, ast.Subscript) and isinstance(
                sub.func.value, ast.Call
            ):
                if _call_name(sub.func.value) in ("globals", "locals"):
                    return True
    return False


def _merge_exclusive_branch_factors(
    branches: list[_FactorExtraction],
) -> _FactorExtraction:
    """Take worst-case (max) across mutually exclusive branches, never product."""
    unknowns = [f for f in branches if f.normalized_attempts is None]
    if unknowns:
        merged_reasons: list[str] = []
        for f in branches:
            for r in f.unknown_reasons:
                if r not in merged_reasons:
                    merged_reasons.append(r)
        return _FactorExtraction(
            raw_value=None,
            raw_unit="unknown",
            normalized_attempts=None,
            backoff="unknown",
            jitter="unknown",
            retryable_predicate=None,
            budget_scope="unknown",
            line=unknowns[0].line,
            unknown_reasons=merged_reasons,
        )
    worst = max(branches, key=lambda f: f.normalized_attempts or 0)
    return worst


def _extract_from_stmts(
    stmts: list[ast.stmt],
    consts: dict[str, Any],
    layer: str,
    default_unit: str,
    operation: str,
    dependency: str,
) -> list[_FactorExtraction]:
    found: list[_FactorExtraction] = []
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(stmt, ast.If):
            then_f = _extract_from_stmts(
                stmt.body, consts, layer, default_unit, operation, dependency
            )
            else_f = _extract_from_stmts(
                stmt.orelse, consts, layer, default_unit, operation, dependency
            )
            if then_f and else_f:
                found.append(_merge_exclusive_branch_factors([*then_f, *else_f]))
            elif then_f:
                found.extend(then_f)
            elif else_f:
                found.extend(else_f)
            continue
        if isinstance(stmt, ast.Assign):
            # Recognize RETRY_POLICY = {...}
            if isinstance(stmt.value, ast.Dict) and any(
                isinstance(t, ast.Name) and t.id in _RETRY_CONFIG_VAR_HINTS
                for t in stmt.targets
            ):
                ok, val = _const_value(stmt.value, consts)
                if ok and isinstance(val, dict):
                    ext = _extract_from_mapping(
                        val, stmt.lineno, layer, default_unit, operation, dependency
                    )
                    if ext is not None:
                        found.append(ext)
                        continue
                found.append(
                    _FactorExtraction(
                        raw_value=None,
                        raw_unit="unknown",
                        normalized_attempts=None,
                        backoff="unknown",
                        jitter="unknown",
                        retryable_predicate=None,
                        budget_scope="unknown",
                        line=stmt.lineno,
                        unknown_reasons=[f"dynamic_retry_value:{layer}"],
                    )
                )
                continue
        for sub in _iter_same_scope(stmt):
            if isinstance(sub, ast.Call):
                ext = _extract_from_call(
                    sub, consts, layer, default_unit, operation, dependency
                )
                if ext is not None:
                    found.append(ext)
    return found


def _extract_layer_factor(
    binding: Record,
    source_text: str | None,
    source_reason: str,
    is_owner: bool,
    operation: str,
    dependency: str,
) -> tuple[Record, bool]:
    """Return (factor_record, swallows_error) for one layer in policy.path."""
    layer = binding["layer"]
    repo = binding["repo_id"]
    path = binding["module"]
    entry = binding.get("entry")
    default_unit = binding.get("default_unit", "retries")

    def unknown_factor(line: int | None = None) -> tuple[Record, bool]:
        rec = {
            "layer": layer,
            "repo": repo,
            "file": path,
            "line": line,
            "raw_value": None,
            "raw_unit": "unknown",
            "normalized_attempts": None,
            "is_owner": is_owner,
            "backoff": "unknown",
            "jitter": "unknown",
            "retryable_predicate": None,
            "budget_scope": "unknown",
        }
        return rec, False

    if source_reason:
        return unknown_factor()
    if source_text is None:
        return unknown_factor()

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source_text)
    except (SyntaxError, ValueError, RecursionError):
        return unknown_factor()

    module_consts = _collect_constants(tree.body)
    target_func: ast.FunctionDef | ast.AsyncFunctionDef | None = None
    if entry:
        for node in tree.body:
            if (
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name == entry
            ):
                target_func = node
                break
        if target_func is None:
            return (
                {
                    "layer": layer,
                    "repo": repo,
                    "file": path,
                    "line": None,
                    "raw_value": None,
                    "raw_unit": "unknown",
                    "normalized_attempts": None,
                    "is_owner": is_owner,
                    "backoff": "unknown",
                    "jitter": "unknown",
                    "retryable_predicate": None,
                    "budget_scope": "unknown",
                },
                False,
            )

    swallows = _detect_error_swallowing(target_func) if target_func else False
    scope_node: ast.AST = target_func if target_func is not None else tree
    param_names = (
        {a.arg for a in target_func.args.args + target_func.args.kwonlyargs}
        if target_func is not None
        else set()
    )
    if _detect_dynamic_dispatch(scope_node, param_names):
        return (
            {
                "layer": layer,
                "repo": repo,
                "file": path,
                "line": target_func.lineno if target_func else 1,
                "raw_value": None,
                "raw_unit": "unknown",
                "normalized_attempts": None,
                "is_owner": is_owner,
                "backoff": "unknown",
                "jitter": "unknown",
                "retryable_predicate": None,
                "budget_scope": "unknown",
            },
            swallows,
        )

    candidates: list[_FactorExtraction] = []
    # 1. Module-level RETRY_POLICY / RETRY_CONFIG mappings matching operation/dependency.
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Dict):
            if any(
                isinstance(t, ast.Name) and t.id in _RETRY_CONFIG_VAR_HINTS
                for t in stmt.targets
            ):
                ok, val = _const_value(stmt.value, module_consts)
                if ok and isinstance(val, dict):
                    ext = _extract_from_mapping(
                        val, stmt.lineno, layer, default_unit, operation, dependency
                    )
                    if ext is not None:
                        candidates.append(ext)
                else:
                    candidates.append(
                        _FactorExtraction(
                            raw_value=None,
                            raw_unit="unknown",
                            normalized_attempts=None,
                            backoff="unknown",
                            jitter="unknown",
                            retryable_predicate=None,
                            budget_scope="unknown",
                            line=stmt.lineno,
                            unknown_reasons=[f"dynamic_retry_value:{layer}"],
                        )
                    )
        # Also detect module-level list of policy dicts, e.g. RETRY_POLICIES = [{...}, {...}]
        elif (
            isinstance(stmt, ast.Assign)
            and isinstance(stmt.value, (ast.List, ast.Tuple))
            and any(
                isinstance(t, ast.Name)
                and ("RETRY" in t.id.upper() or "retry" in t.id.lower())
                for t in stmt.targets
            )
        ):
            for elt in stmt.value.elts:
                if isinstance(elt, ast.Dict):
                    ok, val = _const_value(elt, module_consts)
                    if ok and isinstance(val, dict):
                        ext = _extract_from_mapping(
                            val, elt.lineno, layer, default_unit, operation, dependency
                        )
                        if ext is not None:
                            candidates.append(ext)

    # 2. Decorators & body of target function (or full module if no entry).
    if target_func is not None:
        local_consts = _collect_constants(target_func.body, module_consts)
        for dec in target_func.decorator_list:
            if isinstance(dec, ast.Call):
                ext = _extract_from_call(
                    dec, local_consts, layer, default_unit, operation, dependency
                )
                if ext is not None:
                    candidates.append(ext)
        candidates.extend(
            _extract_from_stmts(
                target_func.body,
                local_consts,
                layer,
                default_unit,
                operation,
                dependency,
            )
        )
        loop_ext = _detect_retry_loop(target_func, local_consts, layer)
        if loop_ext is not None:
            candidates.append(loop_ext)
    else:
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Dict):
                if any(
                    isinstance(t, ast.Name) and t.id in _RETRY_CONFIG_VAR_HINTS
                    for t in stmt.targets
                ):
                    continue
            candidates.extend(
                _extract_from_stmts(
                    [stmt], module_consts, layer, default_unit, operation, dependency
                )
            )
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                local_consts = _collect_constants(node.body, module_consts)
                loop_ext = _detect_retry_loop(node, local_consts, layer)
                if loop_ext is not None:
                    candidates.append(loop_ext)

    if not candidates:
        # Clean pass-through function with no retries, no dynamic dispatch, no unknown SDK defaults.
        return (
            {
                "layer": layer,
                "repo": repo,
                "file": path,
                "line": target_func.lineno if target_func else 1,
                "raw_value": 0,
                "raw_unit": "retries",
                "normalized_attempts": 1,
                "is_owner": is_owner,
                "backoff": "not_applicable",
                "jitter": "not_applicable",
                "retryable_predicate": None,
                "budget_scope": "none",
            },
            swallows,
        )

    # Prefer unknown if any candidate is unknown; otherwise take highest normalized_attempts.
    unknown_cands = [c for c in candidates if c.normalized_attempts is None]
    if unknown_cands:
        chosen = unknown_cands[0]
    else:
        chosen = max(candidates, key=lambda c: c.normalized_attempts or 0)
        swallows = swallows or any(c.swallows_error for c in candidates)

    rec: Record = {
        "layer": layer,
        "repo": repo,
        "file": path,
        "line": chosen.line
        if chosen.line is not None
        else (target_func.lineno if target_func else 1),
        "raw_value": chosen.raw_value,
        "raw_unit": chosen.raw_unit,
        "normalized_attempts": chosen.normalized_attempts,
        "is_owner": is_owner,
        "backoff": chosen.backoff,
        "jitter": chosen.jitter,
        "retryable_predicate": chosen.retryable_predicate,
        "budget_scope": chosen.budget_scope,
    }
    if chosen.budget_id is not None:
        rec["budget_id"] = chosen.budget_id
    return rec, swallows


def _predicates_overlap(a: str | None, b: str | None) -> bool:
    """Return True if two failure predicates may trigger on the same error.

    ``None`` (unspecified predicate on a retrying layer) conservatively overlaps
    every retryable predicate so worst-case bounds are never under-counted.
    ``"non_retryable"`` never overlaps.
    """
    if a == "non_retryable" or b == "non_retryable":
        return False
    if a is None or b is None:
        return True
    al, bl = a.lower(), b.lower()
    if al in _UNIVERSAL_PREDICATES or bl in _UNIVERSAL_PREDICATES:
        return True
    if al == bl:
        return True
    # Check token intersection for comma-separated predicates (e.g. "500,502" vs "502,503").
    ta = {t.strip() for t in al.split(",") if t.strip()}
    tb = {t.strip() for t in bl.split(",") if t.strip()}
    return bool(ta & tb)


def _multiply_group(factors: list[Record]) -> int | None:
    """Multiply active factors respecting shared global budgets, bounded."""
    total = 1
    shared_max: dict[str, int] = {}
    for f in factors:
        n = f["normalized_attempts"]
        if n is None:
            return None
        if n <= 1:
            continue
        if f["budget_scope"] == "shared":
            bid = f.get("budget_id") or "default"
            shared_max[bid] = max(shared_max.get(bid, 1), n)
        else:
            if total > MAX_BOUND // n:
                return None
            total *= n
    for cap in shared_max.values():
        if cap > 1:
            if total > MAX_BOUND // cap:
                return None
            total *= cap
    return total


def _post_barrier_slice(
    factors: list[Record], swallows_flags: list[bool]
) -> list[Record]:
    """Return the effective factor slice after the deepest error-swallowing barrier."""
    barrier = 0
    for i, flag in enumerate(swallows_flags):
        if flag:
            barrier = i
    return factors[barrier:]


def compute_worst_case_bound(
    factors: list[Record], swallows_flags: list[bool]
) -> tuple[int | None, list[str]]:
    """Compute bounded multiplicative worst-case attempts across ordered layers."""
    active_slice = _post_barrier_slice(factors, swallows_flags)
    if not active_slice:
        return 1, []

    # Partition by distinct retryable predicates so disjoint predicates do not multiply.
    distinct_preds: list[str] = []
    for f in active_slice:
        n = f["normalized_attempts"]
        pred = f["retryable_predicate"]
        if n is None:
            return None, []
        if (
            n > 1
            and pred
            and pred != "non_retryable"
            and pred.lower() not in _UNIVERSAL_PREDICATES
        ):
            if pred not in distinct_preds:
                distinct_preds.append(pred)

    if not distinct_preds:
        val = _multiply_group(active_slice)
        if val is None:
            return None, ["bound_overflow"]
        return val, []

    best = 1
    for mode in distinct_preds:
        mode_factors = [
            f
            for f in active_slice
            if (f["normalized_attempts"] or 0) > 1
            and _predicates_overlap(f["retryable_predicate"], mode)
        ]
        val = _multiply_group(mode_factors)
        if val is None:
            return None, ["bound_overflow"]
        if val > best:
            best = val
    return best, []


def _evaluate_unknown_reasons(
    binding: Record,
    factor: Record,
    source_text: str | None,
    source_reason: str,
    repo_present: bool,
    swallows: bool,
) -> list[str]:
    layer = binding["layer"]
    reasons: list[str] = []
    if not repo_present:
        return [f"missing_peer_repo:{layer}"]
    if source_reason:
        return [f"{source_reason}:{layer}"]
    if source_text is None:
        return [f"missing_layer_file:{layer}"]
    if factor["normalized_attempts"] is None:
        # Distinguish missing entry, dynamic dispatch, unknown SDK default, dynamic value.
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(source_text)
        except (SyntaxError, ValueError, RecursionError):
            return [f"unreadable_source:{layer}"]
        entry = binding.get("entry")
        target_func = None
        if entry:
            for node in tree.body:
                if (
                    isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and node.name == entry
                ):
                    target_func = node
                    break
            if target_func is None:
                return [f"missing_entry_function:{layer}"]
        scope_node: ast.AST = target_func if target_func is not None else tree
        param_names = (
            {a.arg for a in target_func.args.args + target_func.args.kwonlyargs}
            if target_func is not None
            else set()
        )
        if _detect_dynamic_dispatch(scope_node, param_names):
            return [f"dynamic_dispatch:{layer}"]
        # Look for explicit sdk_default / unknown SDK call vs dynamic value
        for sub in _iter_same_scope(scope_node):
            if isinstance(sub, ast.Call):
                cname = _call_name(sub)
                if cname in _UNKNOWN_SDK_CALL_NAMES and not sub.keywords:
                    return [f"unknown_sdk_default:{layer}"]
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Dict):
                for k in stmt.value.keys:
                    if isinstance(k, ast.Constant) and k.value in (
                        "sdk_default",
                        "use_default_sdk",
                    ):
                        return [f"unknown_sdk_default:{layer}"]
        return [f"unknown_retry_bound:{layer}"]
    if (factor["normalized_attempts"] or 0) > 1:
        if factor["backoff"] == "unknown":
            reasons.append(f"missing_backoff_evidence:{layer}")
        if factor["jitter"] == "unknown":
            reasons.append(f"missing_jitter_evidence:{layer}")
        if factor["budget_scope"] == "unknown":
            reasons.append(f"unknown_budget_scope:{layer}")
    return reasons


def assess_retry_amplification(
    q: Record,
    rule: Record,
    layer_sources: dict[tuple[str, str], tuple[str | None, str, bool]],
) -> tuple[Record, list[Record]]:
    """Assess one ``retry_amplification`` rule.

    ``layer_sources`` maps ``(repo_id, module_path)`` to
    ``(source_text_or_none, source_reason, repo_present)``.
    Returns ``(assessment_record, ordered_evidence_anchors_meta)``.
    """
    policy = rule["retry_policy"]
    operation = policy["operation"]
    dependency = policy["dependency"]
    limit = policy["max_total_attempts"]
    max_layers = policy["max_retry_layers"]
    owner = policy["retry_owner"]
    require_backoff = policy["require_backoff"]
    require_jitter = policy["require_jitter"]

    factors: list[Record] = []
    swallows_flags: list[bool] = []
    unknown_reasons: list[str] = []

    for binding in policy["path"]:
        key = (binding["repo_id"], binding["module"])
        text, src_reason, repo_present = layer_sources.get(key, (None, "", False))
        is_owner = binding["layer"] == owner
        if not repo_present:
            factor, swallows = _extract_layer_factor(
                binding, None, "", is_owner, operation, dependency
            )
        else:
            factor, swallows = _extract_layer_factor(
                binding, text, src_reason, is_owner, operation, dependency
            )
        factors.append(factor)
        swallows_flags.append(swallows)
        for reason in _evaluate_unknown_reasons(
            binding, factor, text, src_reason, repo_present, swallows
        ):
            if (
                reason.startswith("missing_backoff_evidence:") and not require_backoff
            ) or (reason.startswith("missing_jitter_evidence:") and not require_jitter):
                continue
            if reason not in unknown_reasons:
                unknown_reasons.append(reason)

    has_unknown_bound = any(f["normalized_attempts"] is None for f in factors) or any(
        r.startswith("unknown_budget_scope:") for r in unknown_reasons
    )

    effective_slice = _post_barrier_slice(factors, swallows_flags)
    known_active = [f for f in effective_slice if (f["normalized_attempts"] or 0) > 1]

    if has_unknown_bound:
        bound_status = "unknown"
        proven_bound: int | None = None
        active_retry_layers: int | None = None
    else:
        computed, overflow_reasons = compute_worst_case_bound(factors, swallows_flags)
        if computed is None:
            bound_status = "unknown"
            proven_bound = None
            active_retry_layers = None
            unknown_reasons.extend(overflow_reasons)
        else:
            bound_status = "proven"
            proven_bound = computed
            active_retry_layers = len(known_active)

    # Independent obligation verdicts.
    # Barrier neutralization assumption: when bound_status == "proven" and a
    # downstream layer guarantees swallowing errors (never re-raising), layers
    # strictly upstream of that barrier cannot amplify downstream failures.
    # Whenever bound_status == "unknown", an unknown non-owner layer anywhere on
    # the full path prevents proving owner compliance.
    any_factor_unknown = any(f["normalized_attempts"] is None for f in factors)
    effective_factor_unknown = any(
        f["normalized_attempts"] is None for f in effective_slice
    )
    if bound_status == "unknown" or proven_bound is None:
        budget_verdict = "unknown"
    else:
        budget_verdict = "pass" if proven_bound <= limit else "fail"

    if len(known_active) > max_layers:
        retry_layers_verdict = "fail"
    elif has_unknown_bound:
        retry_layers_verdict = "unknown"
    else:
        retry_layers_verdict = "pass"

    if any(not f["is_owner"] for f in known_active):
        owner_verdict = "fail"
    elif bound_status == "unknown" and any(
        not f["is_owner"] and f["normalized_attempts"] is None for f in factors
    ):
        owner_verdict = "unknown"
    elif any(
        not f["is_owner"] and f["normalized_attempts"] is None for f in effective_slice
    ):
        owner_verdict = "unknown"
    else:
        owner_verdict = "pass"

    # Reconcile backoff/jitter checks directly against factor evidence so an
    # unknown_budget_scope on a factor with known normalized_attempts does not
    # contradict explicit backoff/jitter evidence in unknown_reasons.
    if not require_backoff:
        backoff_verdict = "not_applicable"
    elif any(f["backoff"] == "disabled" for f in known_active):
        backoff_verdict = "fail"
    elif any(f["backoff"] == "unknown" for f in known_active):
        backoff_verdict = "unknown"
    elif effective_factor_unknown or (any_factor_unknown and not known_active):
        backoff_verdict = "unknown"
    elif not known_active:
        backoff_verdict = "not_applicable"
    else:
        backoff_verdict = "pass"

    if not require_jitter:
        jitter_verdict = "not_applicable"
    elif any(f["jitter"] == "disabled" for f in known_active):
        jitter_verdict = "fail"
    elif any(f["jitter"] == "unknown" for f in known_active):
        jitter_verdict = "unknown"
    elif effective_factor_unknown or (any_factor_unknown and not known_active):
        jitter_verdict = "unknown"
    elif not known_active:
        jitter_verdict = "not_applicable"
    else:
        jitter_verdict = "pass"

    obligations = {
        "budget": budget_verdict,
        "retry_layers": retry_layers_verdict,
        "owner": owner_verdict,
        "backoff": backoff_verdict,
        "jitter": jitter_verdict,
    }

    assessment: Record = {
        "rule_id": rule["rule_id"],
        "repo_id": q["repo_id"],
        "operation": operation,
        "dependency": dependency,
        "unit": "attempts_per_request",
        "proven_bound": proven_bound,
        "limit": limit,
        "max_retry_layers": max_layers,
        "active_retry_layers": active_retry_layers,
        "retry_owner": owner,
        "ordered_factors": factors,
        "obligations": obligations,
        "bound_status": bound_status,
        "unknown_reasons": unknown_reasons,
        "basis": "static_worst_case_bound",
        "comparison": None,
    }
    return assessment, factors


def retry_finding_id(
    rule_id: str, operation: str, dependency: str, obligation: str
) -> str:
    """Stable finding identity derived ONLY from (rule_id, operation, dependency, obligation)."""
    return digest([rule_id, operation, dependency, obligation])


def integer_delta_percent(previous: int, current: int) -> int | None:
    """Exact integer round-half-away-from-zero percentage change (no floats)."""
    if previous <= 0:
        return None
    diff = (current - previous) * 100
    if diff >= 0:
        return (diff + previous // 2) // previous
    return -((-diff + previous // 2) // previous)


def compare_retry_assessment(
    current: Record,
    previous: Record | None,
    *,
    previous_policy: Record | None = None,
    current_policy: Record | None = None,
) -> Record | None:
    """Compare current assessment against prior snapshot assessment."""
    if previous is None:
        return None

    prev_b = previous.get("proven_bound")
    curr_b = current.get("proven_bound")

    def unknown_delta(reason: str) -> Record:
        return {
            "status": "unknown_delta",
            "previous_bound": prev_b,
            "current_bound": curr_b,
            "delta_percent": None,
            "introducing_layers": [],
            "reason": reason,
        }

    # Unit & identity compatibility.
    if (
        previous.get("rule_id") != current.get("rule_id")
        or previous.get("operation") != current.get("operation")
        or previous.get("dependency") != current.get("dependency")
    ):
        return unknown_delta("policy_changed")
    if (
        previous.get("unit") != "attempts_per_request"
        or current.get("unit") != "attempts_per_request"
    ):
        return unknown_delta("incompatible_unit")
    if (
        previous.get("limit") != current.get("limit")
        or previous.get("max_retry_layers") != current.get("max_retry_layers")
        or previous.get("retry_owner") != current.get("retry_owner")
    ):
        return unknown_delta("policy_changed")
    if previous_policy is not None and current_policy is not None:
        for key in (
            "max_total_attempts",
            "max_retry_layers",
            "retry_owner",
            "require_backoff",
            "require_jitter",
        ):
            if previous_policy.get(key) != current_policy.get(key):
                return unknown_delta("policy_changed")

    if previous.get("bound_status") != "proven" or prev_b is None:
        return unknown_delta("previous_bound_unknown")

    prev_factors = {
        f["layer"]: f.get("normalized_attempts")
        for f in previous.get("ordered_factors", [])
    }
    introducing = [
        f["layer"]
        for f in current.get("ordered_factors", [])
        if (
            f.get("normalized_attempts") is None
            and (prev_factors.get(f["layer"]) or 1) <= 1
        )
        or (
            f.get("normalized_attempts") is not None
            and f["normalized_attempts"] > (prev_factors.get(f["layer"]) or 1)
        )
    ]

    if current.get("bound_status") != "proven" or curr_b is None:
        return {
            "status": "unknown_delta",
            "previous_bound": prev_b,
            "current_bound": curr_b,
            "delta_percent": None,
            "introducing_layers": introducing,
            "reason": "unknown_bound",
        }

    limit = current["limit"]
    require(type(limit) is int and limit >= 1, "invalid limit")
    delta_pct = integer_delta_percent(prev_b, curr_b)
    prev_violating = prev_b > limit
    curr_violating = curr_b > limit
    has_unknown_obligation = any(
        v == "unknown" for v in current.get("obligations", {}).values()
    )

    if not prev_violating and curr_violating:
        return {
            "status": "introduced",
            "previous_bound": prev_b,
            "current_bound": curr_b,
            "delta_percent": delta_pct,
            "introducing_layers": introducing,
        }
    if prev_violating and curr_violating:
        if curr_b > prev_b:
            return {
                "status": "worsened",
                "previous_bound": prev_b,
                "current_bound": curr_b,
                "delta_percent": delta_pct,
                "introducing_layers": introducing,
            }
        return {
            "status": "unchanged",
            "previous_bound": prev_b,
            "current_bound": curr_b,
            "delta_percent": delta_pct,
            "introducing_layers": introducing,
            "reason": "still_violating",
        }
    if prev_violating and not curr_violating:
        if has_unknown_obligation:
            return {
                "status": "unknown_delta",
                "previous_bound": prev_b,
                "current_bound": curr_b,
                "delta_percent": delta_pct,
                "introducing_layers": introducing,
                "reason": "incomplete_evidence",
            }
        return {
            "status": "resolved",
            "previous_bound": prev_b,
            "current_bound": curr_b,
            "delta_percent": delta_pct,
            "introducing_layers": [],
        }
    return {
        "status": "unchanged",
        "previous_bound": prev_b,
        "current_bound": curr_b,
        "delta_percent": delta_pct,
        "introducing_layers": introducing,
    }
