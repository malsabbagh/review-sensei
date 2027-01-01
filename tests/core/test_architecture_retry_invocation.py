"""Independent execution of test-owned fixtures; the auditor never executes them."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from review_sensei.architecture_audit.command import main
from review_sensei.schemas import validate_public_document
from tests.core.test_architecture_retry_amplification import _make_setup

# Profiling counts real boundaries without adding any observation calls to the
# pinned source analyzed by ReviewSensei.
COUNTER = """
import sys
sys.path[:0] = sys.argv[1:]
from gateway.handler import handle_payment
count = 0
def observe(frame, event, arg):
    global count
    if event == 'call' and frame.f_code.co_name == 'ledger_transport':
        assert frame.f_globals['__name__'] == 'client.ledger'
        count += 1
sys.setprofile(observe)
try:
    handle_payment()
except (OSError, ValueError):
    pass
finally:
    sys.setprofile(None)
print(count)
"""


def _hop(
    name: str,
    child: str,
    count: int | None,
    *,
    prefix: str = "",
    error: str = "TimeoutError",
    retries: bool = False,
    helper: bool = True,
) -> str:
    if count is None:
        return f"{prefix}\ndef {name}():\n    return {child}()\n"
    bound = str(count)
    if retries:
        prefix += f'\nRETRY_POLICY = {{"retries": {count}, "jitter": True}}\n'
        bound = 'RETRY_POLICY["retries"] + 1'
    if helper:
        prefix += f"\ndef {name}():\n    return retry_next()\n"
        name = "retry_next"
    return (
        f"{prefix}\ndef {name}():\n"
        f"    for _ in range({bound}):\n"
        "        try:\n"
        f"            return {child}()\n"
        f"        except {error}:\n"
        "            pass\n"
        f"    raise {error}('exhausted')\n"
    )


def sources(
    stages: tuple[int | None, int | None, int | None],
    *,
    retries: bool = False,
    errors: tuple[str, str, str] = ("TimeoutError",) * 3,
    unused: bool = False,
) -> tuple[str, str, str]:
    unused_policy = (
        '\nRETRY_OPTIONS = {"retries": 8, "shared_budget": "unused"}\n'
        if unused
        else ""
    )
    return (
        _hop(
            "handle_payment",
            "charge",
            stages[0],
            prefix="from service.billing import charge_ledger as charge\n"
            + unused_policy,
            error=errors[0],
            retries=retries,
        ),
        _hop(
            "charge_ledger",
            "ledger.post_ledger",
            stages[1],
            prefix="import client.ledger as ledger\n" + unused_policy,
            error=errors[1],
            retries=retries,
        ),
        _hop(
            "post_ledger",
            "ledger_transport",
            stages[2],
            prefix=unused_policy,
            error=errors[2],
            retries=retries,
        )
        + f"\ndef ledger_transport():\n    raise {errors[2]}('fixed failure')\n",
    )


def observe(roots: dict[str, Path]) -> int:
    return int(
        subprocess.check_output(
            [sys.executable, "-I", "-c", COUNTER, *map(str, roots.values())],
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            text=True,
        )
    )


def audit(tmp_path, req, roots, capsys):
    request = tmp_path / "request.json"
    request.write_text(json.dumps(req))
    args = ["--request", str(request), "--approved-baseline", req["baseline_digest"]]
    for repo_id, root in roots.items():
        args += ["--repo", f"{repo_id}={root}"]
    assert main(args) == 0
    report = json.loads(capsys.readouterr().out)
    validate_public_document(report, "architecture-report-v1")
    return report


@pytest.mark.parametrize(
    "stages,retries,count",
    [
        ((None, None, None), False, 1),
        ((None, None, 3), False, 3),
        ((None, 3, 3), False, 9),
        ((3, 3, 3), False, 27),
        ((3, 3, 3), True, 64),
    ],
)
def test_r6_proves_actual_canonical_attempts(tmp_path, capsys, stages, retries, count):
    gateway, service, client = sources(stages, retries=retries, unused=True)
    req, roots, *_ = _make_setup(
        tmp_path,
        gw_src=gateway,
        svc_src=service,
        cli_src=client,
        retry_owner="client",
        require_backoff=False,
        require_jitter=False,
    )
    assert observe(roots) == count
    report = audit(tmp_path, req, roots, capsys)
    assessment = report["retry_assessments"][0]
    assert assessment["proven_bound"] == count
    assert assessment["bound_status"] == "proven"
    assert assessment["obligations"]["budget"] == ("pass" if count <= 3 else "fail")
    assert report["conclusion"] == ("aligned" if count <= 3 else "drift")


def test_r6_disconnected_mappings_are_not_proof(tmp_path, capsys):
    config = 'RETRY_POLICY = {"retries": 2, "backoff": True, "jitter": True}\n'
    req, roots, *_ = _make_setup(
        tmp_path,
        gw_src=config + "def handle_payment():\n    return 41\n",
        svc_src=config + "def charge_ledger():\n    return 41\n",
        cli_src=config + "def post_ledger():\n    return 41\n",
    )
    report = audit(tmp_path, req, roots, capsys)
    assessment = report["retry_assessments"][0]
    assert assessment["proven_bound"] is None
    assert assessment["bound_status"] == "unknown"
    assert assessment["unknown_reasons"]
    assert report["conclusion"] == "incomplete"
    assert not report["findings"]


@pytest.mark.parametrize(
    "kind",
    [
        "unproved_alias",
        "terminal_constant",
        "import_only",
        "wrong_module",
        "rebound_import",
        "shadowed_parameter",
        "wrong_arity",
        "recursive_helper",
        "unbounded_loop",
        "two_sequential_calls",
        "unproved_branch",
        "unsupported_rethrow",
        "duplicate_module",
        "shadowed_namespace",
    ],
)
def test_r6_never_proves_an_unbound_or_unsupported_path(tmp_path, capsys, kind):
    from review_sensei.architecture_audit.contract import digest
    from tests.core.test_architecture_retry_amplification import _commit

    gateway, service, client = sources((3, 3, 3))
    if kind == "unproved_alias":
        gateway = gateway.replace("service.billing", "reexport")
    elif kind == "terminal_constant":
        client = "def post_ledger():\n    return 41\n"
    elif kind == "import_only":
        gateway = "from service.billing import charge_ledger\n\ndef handle_payment():\n    return 41\n"
    elif kind == "wrong_module":
        gateway = gateway.replace("service.billing", "unrelated.billing")
    elif kind == "rebound_import":
        gateway += "\ncharge = None\n"
    elif kind == "shadowed_parameter":
        gateway = gateway.replace("def retry_next():", "def retry_next(charge):")
    elif kind == "wrong_arity":
        gateway = gateway.replace("return charge()", "return charge(1)")
    elif kind == "recursive_helper":
        gateway = gateway.replace("return charge()", "return retry_next()")
    elif kind == "unbounded_loop":
        gateway = gateway.replace("for _ in range(3):", "while True:")
    elif kind == "two_sequential_calls":
        gateway = gateway.replace(
            "return charge()", "charge()\n            return charge()"
        )
    elif kind == "unproved_branch":
        gateway = gateway.replace(
            "return retry_next()",
            "if SWITCH:\n        return retry_next()\n    return charge()",
        )
    elif kind == "unsupported_rethrow":
        gateway = gateway.replace(
            "raise TimeoutError('exhausted')", "raise ValueError('translated')"
        )
    req, roots, (gw, _, _), *_ = _make_setup(
        tmp_path,
        gw_src=gateway,
        svc_src=service,
        cli_src=client,
        require_backoff=False,
        require_jitter=False,
    )
    if kind in {"duplicate_module", "shadowed_namespace"}:
        path = "service/billing.py" if kind == "duplicate_module" else "service.py"
        new = _commit(gw, {path: "def charge_ledger():\n    return 41\n"}, "shadow")
        for pin in req["snapshot"]:
            if pin["repo_id"] == "gateway":
                pin.update(new)
        assert req["baseline_digest"] == digest(req["baseline"])
    report = audit(tmp_path, req, roots, capsys)
    assessment = report["retry_assessments"][0]
    assert assessment["proven_bound"] is None
    assert assessment["bound_status"] == "unknown"
    assert assessment["unknown_reasons"]
    assert report["conclusion"] == "incomplete"
    assert not report["findings"]


@pytest.mark.parametrize(
    ("errors", "expected", "owner", "layers"),
    [
        (("TimeoutError", "ValueError", "TimeoutError"), 2, "gateway", 1),
        (("TimeoutError", "OSError", "TimeoutError"), 3, "service", 1),
        (("OSError", "OSError", "TimeoutError"), 6, "service", 2),
    ],
)
def test_r6_matches_actual_failure_type_through_exhaustion(
    tmp_path,
    capsys,
    errors,
    expected,
    owner,
    layers,
):
    # Distinct factors prove a swapped retrying layer cannot produce the same
    # total. In the one-layer cases the owner obligation independently checks
    # which layer actually retried.
    gateway, service, client = sources((2, 3, None), errors=errors)
    req, roots, *_ = _make_setup(
        tmp_path,
        gw_src=gateway,
        svc_src=service,
        cli_src=client,
        retry_owner=owner,
        require_backoff=False,
        require_jitter=False,
    )
    assert observe(roots) == expected
    report = audit(tmp_path, req, roots, capsys)
    assessment = report["retry_assessments"][0]
    assert assessment["proven_bound"] == expected
    assert assessment["bound_status"] == "proven"
    assert assessment["active_retry_layers"] == layers
    assert assessment["obligations"]["owner"] == ("pass" if layers == 1 else "fail")


def test_r6_terminal_handler_does_not_retry_a_different_leaf_failure(tmp_path, capsys):
    gateway, service, client = sources(
        (None, None, 3),
        errors=("TimeoutError", "TimeoutError", "ValueError"),
    )
    client = client.replace(
        "raise ValueError('fixed failure')", "raise TimeoutError('fixed failure')"
    )
    req, roots, *_ = _make_setup(
        tmp_path, gw_src=gateway, svc_src=service, cli_src=client
    )
    assert observe(roots) == 1
    report = audit(tmp_path, req, roots, capsys)
    assessment = report["retry_assessments"][0]
    assert assessment["proven_bound"] == 1
    assert assessment["active_retry_layers"] == 0
    assert report["conclusion"] == "aligned"


@pytest.mark.parametrize(
    ("errors", "origin"),
    [
        (("OSError", "TimeoutError", "ConnectionAbortedError"), "client"),
        (("TimeoutError", "ConnectionAbortedError", "TimeoutError"), "service"),
    ],
    ids=["unsupported-leaf-raise", "unsupported-middle-handler"],
)
def test_r6_reports_unmodeled_failure_at_its_origin(tmp_path, capsys, errors, origin):
    gateway, service, client = sources((2, 3, None), errors=errors)
    req, roots, *_ = _make_setup(
        tmp_path, gw_src=gateway, svc_src=service, cli_src=client
    )
    assert observe(roots) == 2
    report = audit(tmp_path, req, roots, capsys)
    assessment = report["retry_assessments"][0]
    assert assessment["proven_bound"] is None
    assert assessment["bound_status"] == "unknown"
    assert [
        reason
        for reason in assessment["unknown_reasons"]
        if reason.startswith("unproven_failure_predicate:")
    ] == [f"unproven_failure_predicate:{origin}"]
    assert report["conclusion"] == "incomplete"
    assert not report["findings"]


def test_r6_shared_runtime_counter_holds_without_shared_state_proof(tmp_path, capsys):
    # Real shared request state limits observed transport attempts to three;
    # multiplying the two enclosing loops would contradict the counter.
    gateway = """
from service.billing import charge_ledger

def handle_payment():
    budget = [3]
    for _ in range(3):
        try:
            return charge_ledger(budget)
        except TimeoutError:
            pass
    raise TimeoutError('exhausted')
"""
    service = """
from client.ledger import post_ledger

def charge_ledger(budget):
    while budget[0] > 0:
        budget[0] -= 1
        try:
            return post_ledger()
        except TimeoutError:
            pass
    raise TimeoutError('exhausted')
"""
    _, _, client = sources((None, None, None))
    req, roots, *_ = _make_setup(
        tmp_path,
        gw_src=gateway,
        svc_src=service,
        cli_src=client,
        require_backoff=False,
        require_jitter=False,
    )
    assert observe(roots) == 3
    report = audit(tmp_path, req, roots, capsys)
    assert report["conclusion"] == "incomplete"
    assert report["retry_assessments"][0]["proven_bound"] is None
    assert not report["findings"]


def test_r6_does_not_execute_pinned_source(tmp_path, capsys):
    mark = tmp_path / "not-executed"
    gateway, service, client = sources((None, None, None))
    gateway = f"open({str(mark)!r}, 'w').close()\n" + gateway
    req, roots, *_ = _make_setup(
        tmp_path, gw_src=gateway, svc_src=service, cli_src=client
    )
    report = audit(tmp_path, req, roots, capsys)
    assert not mark.exists()
    assert report["conclusion"] == "incomplete"
    assert report["retry_assessments"][0]["proven_bound"] is None


@pytest.mark.parametrize(
    ("shadow_in", "shadow_path"),
    [
        ("other", "random.py"),
        ("gateway", "random.py"),
        ("gateway", "src/random.py"),
        ("gateway", "random/__init__.py"),
        ("client", "client/random.py"),
        ("gateway", "src/time.py"),
    ],
)
def test_r6_stdlib_delay_respects_the_declared_import_context(
    tmp_path,
    capsys,
    shadow_in,
    shadow_path,
):
    from review_sensei.architecture_audit.contract import digest
    from tests.core.test_architecture_retry_amplification import _commit, _init_repo

    gateway, service, client = sources((None, None, 3))
    client = ("import time\nimport random\n" + client).replace(
        "except TimeoutError:\n            pass",
        "except TimeoutError:\n            time.sleep(random.uniform(0.000001, 0.000002))",
    )
    req, roots, *_ = _make_setup(
        tmp_path,
        gw_src=gateway,
        svc_src=service,
        cli_src=client,
        retry_owner="client",
    )
    shadow = {shadow_path: "def uniform(a, b):\n    return 0\n"}
    if shadow_in != "other":
        new = _commit(roots[shadow_in], shadow, "in-route shadow")
        for pin in req["snapshot"]:
            if pin["repo_id"] == shadow_in:
                pin.update(new)
    else:
        other = _init_repo(tmp_path / "other")
        new = _commit(other, shadow, "unrelated project")
        roots["other"] = other
        req["snapshot"].append({"repo_id": "other", **new})
        req["snapshot"].sort(key=lambda pin: pin["repo_id"])
        req["baseline"]["repositories"].append(
            {"repo_id": "other", "default_ref": "refs/heads/main"}
        )
        req["baseline_digest"] = digest(req["baseline"])
        assert observe({k: v for k, v in roots.items() if k != "other"}) == 3
    report = audit(tmp_path, req, roots, capsys)
    assessment = report["retry_assessments"][0]
    if shadow_in != "other" and not shadow_path.endswith("/time.py"):
        assert assessment["proven_bound"] is None
        assert report["conclusion"] == "incomplete"
    else:
        assert assessment["proven_bound"] == 3
        assert assessment["obligations"]["backoff"] == "pass"
        assert assessment["obligations"]["jitter"] == "pass"
        assert report["conclusion"] == "aligned"


def test_r6_unmodeled_failure_is_not_a_known_mismatch():
    from review_sensei.architecture_audit.retry_invocation import Unproven, applies

    with pytest.raises(Unproven, match="unproven_failure_predicate"):
        applies("TimeoutError", "UnknownFailure")


def test_r6_cache_rechecks_unbound_repo_import_collision(tmp_path):
    from review_sensei.architecture_audit.checks import Route
    from review_sensei.architecture_audit.contract import digest
    from review_sensei.architecture_audit.incremental import run
    from review_sensei.architecture_audit.inventory import inventory
    from tests.core.test_architecture_retry_amplification import _commit, _init_repo

    gateway, service, client = sources((None, None, None))
    req, roots, *_ = _make_setup(
        tmp_path,
        gw_src=gateway,
        svc_src=service,
        cli_src=client,
        mode="incremental",
    )
    other = _init_repo(tmp_path / "other")
    roots["other"] = other
    req["snapshot"].append(
        {"repo_id": "other", **_commit(other, {"note.md": "# unrelated"}, "initial")}
    )
    req["snapshot"].sort(key=lambda pin: pin["repo_id"])
    req["baseline"]["repositories"].append(
        {"repo_id": "other", "default_ref": "refs/heads/main"}
    )
    req["baseline_digest"] = digest(req["baseline"])
    cache = tmp_path / "cache.json"
    current, _ = run(req, roots, inventory(req, roots), Route(), cache)
    assert current["retry_assessments"][0]["proven_bound"] == 1
    assert current["conclusion"] == "aligned"
    for pin in req["snapshot"]:
        if pin["repo_id"] == "other":
            pin.update(
                _commit(
                    other,
                    {"service/billing.py": "def charge_ledger():\n    return 41\n"},
                    "shadow",
                )
            )
    refreshed, receipt = run(req, roots, inventory(req, roots), Route(), cache)
    full, _ = run(req, roots, inventory(req, roots), Route(), None, full=True)
    assert refreshed == full
    assert refreshed["retry_assessments"][0]["proven_bound"] is None
    assert refreshed["conclusion"] == "incomplete"
    assert not receipt["work"][0]["reused"]


def test_r6_src_layout_normalizes_exact_pinned_imports(tmp_path, capsys):
    from review_sensei.architecture_audit.contract import digest
    from tests.core.test_architecture_retry_amplification import _git

    gateway, service, client = sources((None, 3, 3))
    req, roots, *_ = _make_setup(
        tmp_path,
        gw_src=gateway,
        svc_src=service,
        cli_src=client,
        require_backoff=False,
        require_jitter=False,
    )
    rule = req["baseline"]["rules"][0]
    rule["scope"] = ["src/gateway/handler.py"]
    for binding in rule["retry_policy"]["path"]:
        root = roots[binding["repo_id"]]
        before = binding["module"]
        after = f"src/{before}"
        (root / after).parent.mkdir(parents=True)
        _git(root, "mv", before, after)
        _git(root, "commit", "-m", "move to canonical src layout")
        binding["module"] = after
        for pin in req["snapshot"]:
            if pin["repo_id"] == binding["repo_id"]:
                pin.update(
                    commit=_git(root, "rev-parse", "HEAD"),
                    tree=_git(root, "rev-parse", "HEAD^{tree}"),
                )
    req["baseline_digest"] = digest(req["baseline"])
    assert observe({key: root / "src" for key, root in roots.items()}) == 9
    report = audit(tmp_path, req, roots, capsys)
    assert report["retry_assessments"][0]["proven_bound"] == 9
    assert report["conclusion"] == "drift"


def test_r6_nonzero_range_start_counts_iterations_not_endpoint(tmp_path, capsys):
    gateway, service, client = sources((None, None, 3))
    client = client.replace("range(3)", "range(4, 7)")
    req, roots, *_ = _make_setup(
        tmp_path,
        gw_src=gateway,
        svc_src=service,
        cli_src=client,
        retry_owner="client",
        require_backoff=False,
        require_jitter=False,
    )
    assert observe(roots) == 3
    report = audit(tmp_path, req, roots, capsys)
    assert report["retry_assessments"][0]["proven_bound"] == 3
    assert report["conclusion"] == "aligned"
