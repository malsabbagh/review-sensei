"""Native audit and independently verified advisory impact over disposable histories."""

import hashlib
import json
from copy import deepcopy
from types import SimpleNamespace

import pytest

from review_sensei import primary_diff_planner
from review_sensei.architecture_audit import impact as architecture_impact
from review_sensei.architecture_audit.checks import Route
from review_sensei.architecture_audit.contract import digest, validate_request
from review_sensei.architecture_audit.incremental import run
from review_sensei.architecture_audit.inventory import inventory
from review_sensei.cli import main
from tests.support.synthetic_knowledge import (
    commit,
    encode,
    fact,
    init,
    pin,
    projection,
)


def _request(roots, subject, rules):
    baseline = dict(
        schema="architecture-baseline/v1",
        project_id="synthetic",
        revision="initial",
        approved_by="Synthetic policy owner",
        repositories=[
            dict(repo_id=repo, default_ref="refs/heads/main") for repo in sorted(roots)
        ],
        modules=[],
        rules=rules,
        exceptions=[],
    )
    return dict(
        schema="architecture-request/v1",
        project_id="synthetic",
        repo_id=subject,
        snapshot=[
            dict(repo_id=repo, commit=(p := pin(roots[repo]))["commit"], tree=p["tree"])
            for repo in sorted(roots)
        ],
        baseline_digest=digest(baseline),
        baseline=baseline,
        evaluated_at="2026-12-31T00:00:00Z",
        mode="incremental",
        profile="static-v1",
    )


def _policy(root, name):
    doc = root / name
    return dict(
        repo_id=root.name,
        commit=pin(root)["commit"],
        path=name,
        sha256=hashlib.sha256(doc.read_bytes()).hexdigest(),
    )


def _cli(tmp_path, q, roots, base, facts, paths, *options):
    req, snap, grant = (
        tmp_path / f"{name}.json" for name in ("request", "snapshot", "grant")
    )
    req.write_bytes(encode(q))
    doc, authority = projection(
        [pin(root) for root in roots.values()],
        facts,
        paths,
        policy_digest=q["baseline_digest"],
    )
    snap.write_bytes(encode(doc))
    grant.write_bytes(encode(authority))
    return [
        "architecture-audit",
        "--request",
        str(req),
        "--approved-baseline",
        q["baseline_digest"],
        "--knowledge-snapshot",
        str(snap),
        "--knowledge-grant",
        str(grant),
        "--impact-base",
        base["commit"],
        "--impact-base-tree",
        base["tree"],
        *(arg for k, path in roots.items() for arg in ("--repo", f"{k}={path}")),
        *options,
    ]


def test_impact_adds_scoped_leads_and_keeps_audit_coverage(
    tmp_path, capsys, monkeypatch
):
    app, peer = [init(tmp_path / key) for key in ("app", "peer")]
    roots = {"app": app, "peer": peer}
    policy_doc = "docs/policy.md"
    initial = commit(
        app,
        {
            "app/api.py": "def get_item(item):\n    return item\n",
            "app/caller.py": "from app.api import get_item\nimport blocked_lib\n",
            "app/steady.py": "def foo(): pass\n",
            "tests/test_api.py": "def test_example(): pass\n",
            "app/contract.txt": "Stable contract shape\n",
            policy_doc: "# Synthetic dependencies\n",
            "generated/hidden.py": "synthetic private-name fixture\n",
        },
    )
    commit(
        peer,
        {
            "bridge/caller.py": "from app.api import get_item\n\ndef invoke():\n    return get_item(1)\n",
            "bridge/misquoted.py": "from app.api import get_item\n\ndef unrelated():\n    return 0\n",
            "bridge/rebound.py": (
                "from app.api import get_item as retrieve\n"
                "from .replacement import get_item as retrieve\n\n"
                "def invoke():\n    return retrieve(1)\n"
            ),
            "bridge/dotted_rebound.py": (
                "import app.api as api\nimport api.routes\n"
                "def invoke():\n    return api.get_item(1)\n"
            ),
            "bridge/shared_root.py": (
                "import app.api\nimport app.routes\n"
                "def invoke():\n    return app.api.get_item(1)\n"
            ),
            "bridge/replacement.py": "def get_item(item): return 0\n",
            "bridge/hidden.py": "from app.api import get_item\n",
            "bridge/contract.txt": "Stable contract shape\n",
        },
    )
    rule = dict(
        rule_id="APPS-001",
        repo_id="app",
        kind="forbidden_import",
        scope=["app/*.py"],
        target="blocked_lib",
        peer="",
        document=_policy(app, policy_doc),
        expected="Avoid the blocked library.",
    )
    contract = dict(
        rule_id="API-CONTRACT",
        repo_id="app",
        kind="contract",
        scope=["app/contract.txt"],
        target="bridge/contract.txt",
        peer="peer",
        document=_policy(app, policy_doc),
        expected="Both sides share the exact contract.",
    )
    before = _request(roots, "app", [rule, contract])
    validate_request(before, before["baseline_digest"])
    cache = tmp_path / "audit.cache"
    _, _ = run(before, roots, inventory(before, roots), Route(), cache)
    (app / "app/caller.py").rename(app / "app/consumer.py")
    commit(
        app, {"app/api.py": "def get_item(item, region):\n    return item, region\n"}
    )
    after = _request(roots, "app", [rule, contract])
    assert before["baseline_digest"] == after["baseline_digest"]

    facts = [
        fact(app, "app/api.py", "symbol", "get_item"),
        fact(
            peer,
            "bridge/caller.py",
            "call",
            "invoke",
            target="app.api.get_item",
            start=4,
            end=4,
        ),
        # The line has a real import, so it must never corroborate this call.
        fact(
            peer, "bridge/misquoted.py", "call", "unrelated", target="app.api.get_item"
        ),
        fact(
            peer,
            "bridge/rebound.py",
            "call",
            "invoke",
            target="app.api.get_item",
            start=5,
            end=5,
        ),
        *(
            fact(
                peer, path, "call", "invoke", target="app.api.get_item", start=4, end=4
            )
            for path in ("bridge/dotted_rebound.py", "bridge/shared_root.py")
        ),
        fact(app, policy_doc, "rule", "ProducerClaimsAllImportsAllowed"),
    ]
    paths = {
        "app": [
            "app/api.py",
            "app/caller.py",
            "app/consumer.py",
            "tests/test_api.py",
            policy_doc,
            "generated/hidden.py",
        ],
        "peer": [
            "bridge/caller.py",
            "bridge/misquoted.py",
            "bridge/rebound.py",
            "bridge/dotted_rebound.py",
            "bridge/shared_root.py",
        ],
    }

    receipt = tmp_path / "incremental.json"
    args = _cli(tmp_path, after, roots, initial, facts, paths)
    assert main([*args, "--cache", str(cache), "--receipt", str(receipt)]) == 0
    output = capsys.readouterr().out
    incremental = json.loads(output)
    assert incremental["native_run"] == "incremental"
    assert "hidden.py" not in output and "ProducerClaimsAllImportsAllowed" not in output
    work = json.loads(receipt.read_bytes())["work"]
    assert any(row["scope"] == "app/steady.py" and row["reused"] for row in work)
    assert any(row["scope"] == "app/consumer.py" and not row["reused"] for row in work)
    impact = incremental["impact"]
    assert {row["path"] for row in impact["changed"]} == {
        "app/api.py",
        "app/caller.py",
        "app/consumer.py",
    }
    assert {"repo": "app", "path": "tests/test_api.py"} in impact["required"]
    assert impact["supplemental"] == [
        {"repo": "peer", "path": "bridge/caller.py"},
        {"repo": "peer", "path": "bridge/shared_root.py"},
    ]
    assert impact["uncorroborated_leads"] == 3
    assert incremental["audit"]["conclusion"] == "drift"

    assert main([*args, "--full"]) == 0
    full = json.loads(capsys.readouterr().out)
    assert full["audit"] == incremental["audit"]
    assert full["impact"] == impact
    inv = inventory(after, roots)
    complete, _ = run(after, roots, inv, Route(), None, True)
    reused, _ = run(after, roots, inv, Route(), cache)
    assert complete["findings"] == reused["findings"]
    assert complete["coverage"] == reused["coverage"]

    assert main([*args, "--plan"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["plan"]["provider_calls"] == 0
    assert plan["impact"]["affected"] == impact["affected"]

    cache_bytes = cache.read_bytes()
    (tmp_path / "snapshot.json").write_bytes(b"{}")
    assert main([*args, "--cache", str(cache)]) == 2
    assert cache.read_bytes() == cache_bytes
    assert json.loads(capsys.readouterr().out)["status"] == "incompatible"

    # A supplied but wrong peer root/pin cannot use a cache to earn coverage.
    stale_peer = init(tmp_path / "stale_peer")
    commit(stale_peer, {"other.py": "pass\n"})
    args = _cli(tmp_path, after, roots, initial, facts, paths, "--cache", str(cache))
    args[args.index(f"peer={peer}")] = f"peer={stale_peer}"
    assert main(args) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "stale"
    assert cache.read_bytes() == cache_bytes
    stale_roots = {**roots, "peer": stale_peer}
    stale, _ = run(after, stale_roots, inventory(after, stale_roots), Route(), cache)
    assert stale["execution"] == "partial"
    assert complete["findings"] == stale["findings"]
    assert cache.read_bytes() == cache_bytes

    # Changing the approved rule invalidates the cached checks on its consumers.
    changed_policy = deepcopy(after)
    changed_policy["baseline"]["revision"] = "next"
    changed_policy["baseline"]["rules"][0]["expected"] = "The dependency is forbidden."
    changed_policy["baseline_digest"] = digest(changed_policy["baseline"])
    validate_request(changed_policy, changed_policy["baseline_digest"])
    _, execution = run(
        changed_policy, roots, inventory(changed_policy, roots), Route(), cache
    )
    policy_work = [row for row in execution["work"] if row["rule_id"] == "APPS-001"]
    assert sorted(row["scope"] for row in policy_work) == [
        "app/api.py",
        "app/consumer.py",
        "app/steady.py",
    ]
    assert all(not row["reused"] for row in policy_work)

    args = _cli(tmp_path, after, roots, initial, facts, paths)
    with monkeypatch.context() as scoped:
        scoped.setattr(
            architecture_impact,
            "DEFAULT_TOTAL_WORK_BUDGET",
            SimpleNamespace(max_total_diff_bytes=1),
        )
        assert main(args) == 0
        over_byte_limit = json.loads(capsys.readouterr().out)
    assert "diff_inventory_over_budget" in over_byte_limit["impact"]["gaps"]
    assert over_byte_limit["impact"]["changed"] == impact["changed"]
    assert over_byte_limit["audit"] == full["audit"]

    monkeypatch.setattr(
        primary_diff_planner,
        "DEFAULT_TOTAL_WORK_BUDGET",
        SimpleNamespace(max_total_files=1),
    )
    args = _cli(tmp_path, after, roots, initial, facts, paths)
    assert main(args) == 0
    over_budget = json.loads(capsys.readouterr().out)
    assert "diff_inventory_over_budget" in over_budget["impact"]["gaps"]
    assert over_budget["impact"]["changed"] == impact["changed"]
    assert over_budget["audit"] == full["audit"]


@pytest.mark.parametrize(
    ("budget", "limit"),
    [
        ("MAX_LEAD_BLOB_BYTES", 128),
        ("MAX_LEAD_AST_NODES", 32),
        ("MAX_LEAD_SOURCE_BYTES", 128),
    ],
)
def test_advisory_corroboration_budget_preserves_native_audit(
    tmp_path, capsys, monkeypatch, budget, limit
):
    app, peer = [init(tmp_path / name) for name in ("app", "peer")]
    roots = {"app": app, "peer": peer}
    policy = "docs/policy.md"
    base = commit(app, {"app/api.py": "def get_item(): pass\n", policy: "# Rule\n"})
    rule = dict(
        rule_id="APPS-001",
        repo_id="app",
        kind="forbidden_import",
        scope=["app/api.py"],
        target="blocked_lib",
        peer="",
        document=_policy(app, policy),
        expected="Avoid the blocked library.",
    )
    commit(app, {"app/api.py": "import blocked_lib\ndef get_item(): pass\n"})
    small, dense = "bridge/small.py", "bridge/dense.py"
    caller = "from app.api import get_item\nget_item()\n"
    cumulative = budget == "MAX_LEAD_SOURCE_BYTES"
    sources = {
        small: caller,
        dense: caller + "get_item()\n" * (5 if cumulative else 30),
    }
    if cumulative:
        sizes = [len(source.encode()) for source in sources.values()]
        assert max(sizes) <= limit < sum(sizes)
    commit(peer, sources)
    q = _request(roots, "app", [rule])
    facts = [
        fact(peer, path, "call", "get_item", target="app.api.get_item", start=2, end=2)
        for path in (small, dense)
    ]
    args = _cli(
        tmp_path,
        q,
        roots,
        base,
        facts,
        {"app": ["app/api.py", policy], "peer": [small, dense]},
    )
    assert main(args) == 0
    control = json.loads(capsys.readouterr().out)
    assert {row["path"] for row in control["impact"]["supplemental"]} == {small, dense}
    assert control["impact"]["uncorroborated_leads"] == 0
    assert control["audit"]["conclusion"] == "drift"

    monkeypatch.setattr(architecture_impact, budget, limit)
    assert main(args) == 0
    limited = json.loads(capsys.readouterr().out)
    assert limited["audit"] == control["audit"]
    assert limited["native_run"] == control["native_run"]
    impact = limited["impact"]
    assert impact["status"] == "verified"
    assert impact["coverage"] == control["impact"]["coverage"] == "native_inventory"
    assert impact["required"] == control["impact"]["required"]
    (lead,) = impact["supplemental"]
    assert lead["repo"] == "peer"
    assert lead["path"] in (sources if cumulative else {small})
    assert impact["uncorroborated_leads"] == 1


@pytest.mark.parametrize("shadow", [None, "src/client/api.py", "client/__init__.py"])
def test_peer_impact_requires_unambiguous_pinned_module_owner(tmp_path, capsys, shadow):
    app, peer = [init(tmp_path / name) for name in ("app", "peer")]
    roots = {"app": app, "peer": peer}
    module, independent = "client/api.py", "util/other.py"
    policy = "docs/policy.md"
    original = "def run(): return 1\n"
    changed = "def run(): return 2\n"
    base = commit(app, {module: original, independent: original, policy: "# Rule\n"})
    commit(app, {module: changed, independent: changed})
    leaf, control = "bridge/caller.py", "bridge/control.py"
    peer_sources = {
        leaf: "from client.api import run\nrun()\n",
        control: "from util import other\nother.run()\n",
    }
    if shadow:
        peer_sources[shadow] = original
    commit(peer, peer_sources)
    rule = dict(
        rule_id="APPS-001",
        repo_id="app",
        kind="forbidden_import",
        scope=[module],
        target="blocked_lib",
        peer="",
        document=_policy(app, policy),
        expected="Avoid the blocked library.",
    )
    q = _request(roots, "app", [rule])
    facts = [
        fact(peer, leaf, "import", "run", target="client.api.run"),
        fact(peer, leaf, "call", "run", target="client.api.run", start=2, end=2),
        fact(peer, control, "call", "run", target="util.other.run", start=2, end=2),
    ]
    args = _cli(
        tmp_path,
        q,
        roots,
        base,
        facts,
        {"app": [module, independent, policy], "peer": [leaf, control]},
    )
    assert main(args) == 0
    result = json.loads(capsys.readouterr().out)["impact"]
    assert result["status"] == "verified"
    assert result["verified_facts"] == 3
    assert result["coverage"] == "native_inventory"
    assert {row["path"] for row in result["required"]} == {module, independent, policy}
    assert [row["path"] for row in result["supplemental"]] == (
        [control] if shadow else [leaf, control]
    )
    assert result["uncorroborated_leads"] == (2 if shadow else 0)


def test_native_impact_keeps_grouped_tests_for_deleted_sources(tmp_path):
    root = init(tmp_path / "app")
    roots = {"app": root}
    source = "app/api.py"
    grouped_test = "tests/test_api.py"
    base = commit(
        root,
        {
            source: "def get_item(): pass\n",
            grouped_test: "def test_synthetic_contract(): pass\n",
            "tests/test_unrelated.py": "def test_unrelated(): pass\n",
        },
    )
    (root / source).unlink()
    commit(root, {})
    request = {**_request(roots, "app", []), "baseline": None, "baseline_digest": None}
    current = inventory(request, roots)

    impact = architecture_impact.native_impact(
        request, roots, current, base["commit"], base["tree"]
    )

    assert not impact.gaps
    assert impact.diff == {("app", source)}
    assert impact.required == {("app", source), ("app", grouped_test)}


def _hop(name, child, imported, attempts):
    prefix = f"from {imported} import {child}\n" if imported else ""
    if attempts == 1:
        return prefix + f"\ndef {name}():\n    return {child}()\n"
    return prefix + (
        f"import random\nimport time\n\ndef {name}():\n"
        f"    for index in range({attempts}):\n"
        f"        try:\n            return {child}()\n"
        "        except TimeoutError:\n            time.sleep(random.uniform(0.01, 0.02))\n"
        "    raise TimeoutError('exhausted')\n"
    )


@pytest.mark.parametrize(
    "before_factors, after_factors, expected_before, expected_bound, expected_budget, expected_owner",
    [
        ((3, 3, 3), (3, 1, 3), 27, 9, "fail", "fail"),
        ((3, 1, 3), (1, 1, 3), 9, 3, "pass", "pass"),
        ((1, 1, 3), (1, 1, 3), 3, 3, "pass", "pass"),
        ((1, 1, 3), (3, 1, 1), 3, 3, "pass", "fail"),
    ],
)
def test_client_owner_controls_with_gateway_omitted(
    tmp_path,
    capsys,
    before_factors,
    after_factors,
    expected_before,
    expected_bound,
    expected_budget,
    expected_owner,
):
    roots = {name: init(tmp_path / name) for name in ("edge", "service", "client")}
    modules = ("edge/gateway.py", "service/runner.py", "client/ledger.py")
    entries = ("handle", "charge", "post")
    repos = ("edge", "service", "client")
    policy_doc = "docs/retry.md"

    def sources(factors):
        return (
            _hop("handle", "charge", "service.runner", factors[0]),
            _hop("charge", "post", "client.ledger", factors[1]),
            _hop("post", "transport", "", factors[2])
            + "\ndef transport():\n    raise TimeoutError('synthetic terminal failure')\n",
        )

    previous = sources(before_factors)
    updated = sources(after_factors)
    for repo, path, text in zip(repos, modules, previous, strict=True):
        data = {path: text}
        if repo == "edge":
            data[policy_doc] = (
                "# Owner policy\nOnly the client may retry. At most three total attempts.\n"
            )
        commit(roots[repo], data)
    base = pin(roots["edge"])
    layers = ("gateway", "service", "client")
    rule = dict(
        rule_id="RETRY-CLIENT",
        repo_id="edge",
        kind="retry_amplification",
        scope=[modules[0]],
        target="ledger-api",
        peer="service",
        document=_policy(roots["edge"], policy_doc),
        expected="Only the client retries, for at most three attempts.",
        retry_policy=dict(
            id="RETRY-CLIENT",
            operation="POST /items",
            dependency="ledger-api",
            max_total_attempts=3,
            max_retry_layers=1,
            retry_owner="client",
            require_backoff=True,
            require_jitter=True,
            unit="attempts_per_request",
            path=[
                dict(
                    layer=layer,
                    repo_id=repo,
                    module=path,
                    entry=entry,
                    default_unit="attempts",
                )
                for layer, repo, path, entry in zip(
                    layers, repos, modules, entries, strict=True
                )
            ],
        ),
    )
    before = _request(roots, "edge", [rule])
    validate_request(before, before["baseline_digest"])
    prior, _ = run(before, roots, inventory(before, roots), Route(), None, True)
    for repo, path, old, new in zip(repos, modules, previous, updated, strict=True):
        if old != new:
            commit(roots[repo], {path: new})
    after = _request(roots, "edge", [rule])
    current, _ = run(
        after,
        roots,
        inventory(after, roots),
        Route(),
        None,
        True,
        previous_retry_assessments={"RETRY-CLIENT": prior["retry_assessments"][0]},
    )
    assessment = current["retry_assessments"][0]
    assert assessment["retry_owner"] == "client"
    assert assessment["comparison"]["previous_bound"] == expected_before
    assert assessment["comparison"]["current_bound"] == expected_bound
    assert assessment["ordered_factors"][0]["normalized_attempts"] == after_factors[0]

    args = _cli(
        tmp_path,
        after,
        roots,
        base,
        [
            fact(roots[repo], path, "symbol", entry)
            for repo, path, entry in zip(
                repos[1:], modules[1:], entries[1:], strict=True
            )
        ],
        {repo: [path] for repo, path in zip(repos, modules, strict=True)},
    )
    assert main(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert {"repo": "edge", "path": modules[0]} in report["impact"]["required"]
    assert report["impact"]["native_requirements_without_observed_facts"] >= 1
    projected = report["audit"]["retry_assessments"][0]
    assert projected["proven_bound"] == expected_bound
    assert projected["bound_status"] == "proven"
    assert projected["obligations"]["budget"] == expected_budget
    assert projected["obligations"]["owner"] == expected_owner
    assert report["audit"]["execution"] == "completed"
    assert report["audit"]["conclusion"] == (
        "aligned" if expected_budget == expected_owner == "pass" else "drift"
    )
    assert "approval" not in report


def test_unavailable_base_forces_full_native_checks(tmp_path, capsys):
    root = init(tmp_path / "app")
    at = commit(
        root, {"app/api.py": "def get_item(): pass\n", "docs/policy.md": "# Rule\n"}
    )
    roots = {"app": root}
    q = _request(
        roots,
        "app",
        [
            dict(
                rule_id="APPS-001",
                repo_id="app",
                kind="forbidden_import",
                scope=["app/api.py"],
                target="blocked_lib",
                peer="",
                document=_policy(root, "docs/policy.md"),
                expected="Avoid the blocked library.",
            )
        ],
    )
    facts = [fact(root, "app/api.py", "symbol", "get_item")]
    paths = {"app": ["app/api.py"]}
    cache = tmp_path / "audit.cache"
    receipt = tmp_path / "execution.json"
    options = ("--cache", str(cache), "--receipt", str(receipt))
    valid_args = _cli(tmp_path, q, roots, at, facts, paths, *options)
    assert main(valid_args) == 0
    capsys.readouterr()
    assert main(valid_args) == 0
    assert json.loads(capsys.readouterr().out)["native_run"] == "incremental"
    work = json.loads(receipt.read_bytes())["work"]
    assert [(row["scope"], row["reused"]) for row in work] == [("app/api.py", True)]

    no_base = {**at, "commit": "0" * 40}
    args = _cli(tmp_path, q, roots, no_base, facts, paths, *options)
    assert main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["impact"]["coverage"] == "incomplete"
    assert result["impact"]["gaps"] == ["base_unavailable"]
    assert result["native_run"] == "forced_full"
    assert result["audit"]["coverage"] == {"assessed": 1}
    work = json.loads(receipt.read_bytes())["work"]
    assert [(row["scope"], row["reused"]) for row in work] == [("app/api.py", False)]
