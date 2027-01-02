import json
import runpy
from pathlib import Path

import pytest

from review_sensei.architecture_audit.checks import Route, evaluate
from review_sensei.architecture_audit.command import main
from review_sensei.architecture_audit.contract import (
    digest,
    finding,
    parse,
    report,
    validate_request,
)
from review_sensei.architecture_audit.incremental import run
from review_sensei.architecture_audit.inventory import inventory
from review_sensei.architecture_audit.planner import plan
from review_sensei.providers.fixture import FixtureProvider
from review_sensei.schemas import validate_public_document

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures/architecture/v1"


def fixture(name):
    return json.loads((FIXTURES / (name + ".json")).read_bytes())


@pytest.mark.parametrize(
    "case",
    ["absent", "before", "expiry", "clean", "drift", "boundary", "partial", "renamed"],
)
def test_exchange(case):
    q = fixture(case + ".request")
    validate_request(q, q["baseline_digest"])
    r = fixture(case + ".report")
    validate_public_document(r, "architecture-report-v1")
    assert report(q, r["inventory_digest"], r["coverage"], r["findings"]) == r
    for f in r["findings"]:
        rule = next(x for x in q["baseline"]["rules"] if x["rule_id"] == f["rule_id"])
        assert f == finding(q, rule, f)


def test_reject_invalid_authority():
    q = fixture("drift.request")
    with pytest.raises(ValueError):
        validate_request(q, None)
    with pytest.raises(ValueError):
        parse('{"a":1,"a":2}')
    for patch in (
        {"schema": "architecture-request/v2"},
        {"pr": 1},
        {"evaluated_at": "2026-02-30T00:00:00Z"},
    ):
        with pytest.raises(ValueError):
            validate_request({**q, **patch}, q["baseline_digest"])
    for bad in ("duplicate", "scope", "approval", "doc"):
        q = fixture("before.request")
        b = q["baseline"]
        if bad == "duplicate":
            b["rules"] *= 2
        if bad == "scope":
            b["exceptions"][0]["path"] = "different.py"
        if bad == "approval":
            b["approved_by"] = " "
        if bad == "doc":
            b["rules"][0]["document"]["path"] = "../not-approved"
        q["baseline_digest"] = digest(b)
        with pytest.raises(ValueError):
            validate_request(q, q["baseline_digest"])


helpers = runpy.run_path(str(FIXTURES / "repositories.py"))
commit = helpers["commit"]


@pytest.fixture()
def roots(tmp_path):
    root = tmp_path / "demo"
    helpers["build"](root)
    return {p.name: p for p in root.iterdir()}


def repin(q, pin):
    q["snapshot"][0] = pin
    q["baseline_digest"] = digest(q["baseline"])
    validate_request(q, q["baseline_digest"])
    return q


def test_inventory(roots):
    q = fixture("drift.request")
    app = roots["app"]
    (app / "link.py").symlink_to("core/new.py")
    pin = commit(
        app,
        {
            "core/pkg/__init__.py": b"",
            "core/pkg/sub/__init__.py": b"",
            "core/pkg/sub/long.py": ("# 🐍" * 500 + "\ndef public(): pass\n").encode(),
            "vendor/ex.py": b"x",
            "x.bin": b"\0",
            "x.go": b"package x",
            "generated/g.py": b"",
            "setup.py": b"pass",
        },
        "large",
    )
    repin(q, pin)
    inv = inventory(q, roots)
    first = plan(q, inv, 512)
    (app / "core/pkg/sub/long.py").write_text("changed")
    assert plan(q, inventory(q, roots), 512) == first
    assert first["provider_calls"] == 0
    assert sum(first["totals"].values()) == len(inv.files)
    assert inv.files["link.py"].reason == "symlink_or_submodule"
    assert (
        inv.files["vendor/ex.py"].status
        == inv.files["generated/g.py"].status
        == "excluded"
    )
    assert inv.files["x.bin"].reason == "binary"
    assert inv.files["x.go"].status == "unknown"
    _, receipt = run(q, roots, inv, Route(), None)
    assert receipt["inventory_gaps"] == first["gaps"]
    for source in inv.files.values():
        if source.status == "unknown" and source.reason:
            assert f"{source.reason}:{source.path}" in first["gaps"]
    assert inv.files["setup.py"].module == "_unmapped"
    path = "core/pkg/sub/long.py"
    assert inv.files[path].module == "core/pkg/sub"
    assert inv.files[path].interfaces == [("public", 2)]
    ranges = [
        (x["start"], x["end"])
        for b in first["batches"]
        for x in b["primary"]
        if x["path"] == path
    ]
    assert (
        len(ranges) > 2
        and ranges[0][0] == 0
        and ranges[-1][1] == len(inv.files[path].text.encode())
    )
    assert all(left[1] == right[0] for left, right in zip(ranges, ranges[1:]))
    assert all(b["bytes"] <= 512 for b in first["batches"])
    q["baseline"]["modules"] = [
        dict(repo_id="app", module_id=m, paths=[pattern])
        for m, pattern in (("a", "core/**"), ("b", "core/pkg/**"))
    ]
    inv = inventory(repin(q, pin), roots)
    assert inv.files[path].reason == "overlapping_modules"
    assert inv.files["core/new.py"].module == "a"


@pytest.mark.parametrize(
    "case",
    ["absent", "before", "expiry", "clean", "drift", "boundary", "partial", "renamed"],
)
def test_native_vectors(roots, case, capsys, tmp_path):
    q = fixture(case + ".request")
    args = [
        "--request",
        str(FIXTURES / (case + ".request.json")),
        "--repo",
        f"app={roots['app']}",
    ]
    if case == "boundary":
        args += ["--repo", f"peer={roots['peer']}"]
    if q["baseline"]:
        args += ["--approved-baseline", q["baseline_digest"]]
    assert main(args) == 0
    r = json.loads(capsys.readouterr().out)
    assert r == fixture(case + ".report")
    if case == "boundary":
        path = tmp_path / "receipt"
        args += ["--verify", str(path), "--report-digest", r["report_digest"]]
        path.write_text(json.dumps(r))
        assert main(args) == 0
        r["coverage"][1]["evidence"].pop()
        r["report_digest"] = digest(
            {k: v for k, v in r.items() if k != "report_digest"}
        )
        path.write_text(json.dumps(r))
        args[-1] = r["report_digest"]
        assert main(args) == 2


def test_cross_batch(roots):
    q = fixture("clean.request")
    pin = commit(
        roots["app"],
        {
            "core/new.py": b"import sdk_tools\n",
            "a/x.py": b"import b.y\n",
            "b/y.py": b"import c.z\n",
            "c/z.py": b"import a.x\n",
            "pyproject.toml": b'[project]\ndependencies=["Some-sdk>=1"]\n',
        },
        "cycle",
    )
    rules = q["baseline"]["rules"]
    rules.extend(
        [
            {
                **rules[0],
                "kind": "no_cycles",
                "scope": ["[abc]/*.py"],
                "target": "",
                "rule_id": "cycle",
            },
            {
                **rules[0],
                "kind": "forbidden_dependency",
                "scope": ["pyproject.toml"],
                "target": "some_sdk",
                "rule_id": "dep",
            },
        ]
    )
    inv = inventory(repin(q, pin), roots)
    assert len(plan(q, inv, 256)["batches"]) >= 3
    report = evaluate(q, inv, Route())
    assert report["conclusion"] == "drift"
    assert [len(f["evidence"]) for f in report["findings"]] == [3, 3, 3, 1]
    assert report["findings"][-1]["evidence"][0]["line"] == 2
    rules[1]["document"]["sha256"] = "a" * 64
    assert (
        evaluate(q, inventory(repin(q, pin), roots), Route())["conclusion"]
        == "incomplete"
    )


def test_missing_and_dynamic(roots):
    q = fixture("clean.request")
    pin = commit(roots["app"], {"core/new.py": b'__import__("unknown")'}, "dynamic")
    assert (
        evaluate(q, inventory(repin(q, pin), roots), Route())["coverage"][0]["reason"]
        == "dynamic_import"
    )
    q["snapshot"][0]["tree"] = "0" * 40
    assert evaluate(q, inventory(q, roots), Route())["execution"] == "partial"


def test_semantic(roots, tmp_path, capsys):
    q = fixture("clean.request")
    q["profile"] = "semantic-v1"
    q["baseline"]["rules"][0].update(kind="semantic", target="")
    repin(q, q["snapshot"][0])
    path = tmp_path / "request"
    path.write_text(json.dumps(q))
    response = tmp_path / "response"
    args = [
        "--request",
        str(path),
        "--approved-baseline",
        q["baseline_digest"],
        "--repo",
        f"app={roots['app']}",
        "--fixture-response",
        str(response),
    ]
    assert main([*args, "--plan"]) == 0
    assert json.loads(capsys.readouterr().out)["provider_calls"] == 0
    for verdict, line, expected in [
        ("clean", 1, "aligned"),
        ("clean", 89, "incomplete"),
        ("observation", 1, "incomplete"),
        ("bad", 1, "incomplete"),
    ]:
        response.write_text(json.dumps(dict(verdict=verdict, line=line)))
        assert main(args) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["conclusion"] == expected
        if verdict == "observation":
            assert report["findings"][0]["disposition"] == "observation"


def test_cache_expiry_and_recovery(roots, tmp_path):
    cache = tmp_path / "cache"

    def audit(case, full=False):
        q = fixture(case + ".request")
        q["mode"] = "incremental"
        return run(q, roots, inventory(q, roots), Route(), cache, full)

    before, cold = audit("before")
    assert cold["run"] == "cold"
    assert before["conclusion"] == "aligned"
    expired, warm = audit("expiry")
    assert warm["work"][0]["reused"]
    assert expired["conclusion"] == "drift"
    assert expired == audit("expiry", True)[0]
    assert before == audit("before")[0]
    cache.write_text("{")
    assert audit("before")[1]["run"] == "invalid_cache"
    state = json.loads(cache.read_bytes())
    next(iter(state["checks"].values()))["evidence"][0]["line"] = 9
    del state["digest"]
    cache.write_text(json.dumps({**state, "digest": digest(state)}))
    assert audit("before")[1]["run"] == "invalid_cache"
    assert audit("clean")[1]["run"] == "history_changed"


def test_incremental_reverse_edges(roots, tmp_path):
    q = fixture("drift.request")
    q["mode"] = "incremental"
    rule = q["baseline"]["rules"][0]
    rule["scope"] = ["core/*.py"]
    cache = tmp_path / "cache"

    def step(changes):
        repin(q, commit(roots["app"], changes, "step"))
        inv = inventory(q, roots)
        result, receipt = run(q, roots, inv, Route(), cache)
        assert result == evaluate(q, inv, Route())
        return {w["scope"] for w in receipt["work"] if not w["reused"]}

    assert (
        len(
            step(
                {
                    "core/new.py": b"import core.lib\n",
                    "core/lib.py": b"def api(): pass\n",
                    "core/other.py": b"pass",
                }
            )
        )
        == 3
    )
    assert step({"core/lib.py": b"def api(arg): pass\n"}) == {
        "core/lib.py",
        "core/new.py",
    }
    assert step({"core/lib.py": None}) == {"core/new.py"}
    rule["target"] = "core"
    assert step({"readme.md": b"more"}) == {"core/new.py", "core/other.py"}


def test_cross_repo_invalidation(roots, tmp_path):
    q = fixture("boundary.request")
    q["mode"] = "incremental"
    cache = tmp_path / "cache"
    run(q, roots, inventory(q, roots), Route(), cache)
    old = cache.read_bytes()
    partial, receipt = run(
        q, roots, inventory(q, {"app": roots["app"]}), Route(), cache
    )
    assert partial["conclusion"] == "incomplete" and cache.read_bytes() == old
    q["snapshot"][1] = commit(roots["peer"], {"public/api.txt": b"v1\n"}, "match")
    result, receipt = run(q, roots, inventory(q, roots), Route(), cache)
    assert result["conclusion"] == "aligned"
    assert {w["rule_id"]: w["reused"] for w in receipt["work"]} == {
        "core": True,
        "wire": False,
    }


def test_zero_inference_replay(roots, tmp_path):
    q = fixture("clean.request")
    q.update(mode="incremental", profile="semantic-v1")
    q["baseline"]["rules"][0].update(kind="semantic", target="")
    inv = inventory(repin(q, q["snapshot"][0]), roots)
    path = tmp_path / "response"
    path.write_text('{"verdict":"clean","line":1}')

    def go(full=False):
        return run(
            q,
            roots,
            inv,
            Route(
                provider=FixtureProvider(path),
                profile="fixture",
                config_digest=digest(["fixture", path.read_text()]),
            ),
            tmp_path / "cache",
            full,
        )

    assert go()[1]["provider_calls"] == 1
    from review_sensei.architecture_audit.checks import replay

    cached, execution = go()
    assert execution["provider_calls"] == 0
    assert (
        replay(
            q,
            inv,
            cached,
            cached["report_digest"],
            prior=execution,
            receipt_pin=digest(execution),
        )
        == cached
    )
    assert go(True)[1]["provider_calls"] == 1


def test_relative_import_and_rule_change(roots, tmp_path):
    q = fixture("clean.request")
    q["mode"] = "incremental"
    rules = q["baseline"]["rules"]
    rules[0].update(scope=["core/new.py"], target="core.lib")
    rules.append(
        {**rules[0], "rule_id": "lib", "scope": ["core/lib.py"], "target": "sdk"}
    )
    pin = commit(
        roots["app"],
        {
            "core/__init__.py": b"",
            "core/new.py": b"from . import lib\n",
            "core/lib.py": b"pass",
        },
        "local",
    )
    cache = tmp_path / "cache"

    def check():
        inv = inventory(repin(q, pin), roots)
        return run(q, roots, inv, Route(), cache)

    assert check()[0]["conclusion"] == "drift"
    assert all(row["reused"] for row in check()[1]["work"])
    rules[1]["target"] = "other"
    assert not any(row["reused"] for row in check()[1]["work"])


def test_historical_semantic_and_variation(roots, tmp_path, capsys):
    q = fixture("clean.request")
    q["profile"] = "semantic-v1"
    q["baseline"]["rules"][0].update(kind="semantic", target="")
    repin(q, q["snapshot"][0])
    args = [
        "--request",
        str(tmp_path / "q"),
        "--approved-baseline",
        q["baseline_digest"],
        "--repo",
        f"app={roots['app']}",
    ]
    (tmp_path / "q").write_text(json.dumps(q))
    response = tmp_path / "response"
    response.write_text('{"verdict":"clean","line":1}')
    model = ["--fixture-response", str(response)]
    assert main([*args, *model, "--plan", "--max-bytes", "256"]) == 0
    assert (
        json.loads(capsys.readouterr().out)["semantic_frames"][0]["reason"]
        == "admission_failed"
    )
    prior = tmp_path / "prior"
    assert main([*args, *model, "--receipt", str(prior)]) == 0
    saved = capsys.readouterr().out
    ref = tmp_path / "saved"
    ref.write_text(saved)
    pin = ["--report-digest", json.loads(saved)["report_digest"]]
    verify = [*args, "--verify", str(ref), *pin]
    assert main(verify) == 2
    assert main([*args, *model, "--full", "--cache", str(roots["app"] / "cache")]) == 2
    assert not (roots["app"] / "cache").exists()
    original = json.loads(prior.read_bytes())
    from review_sensei.architecture_audit.checks import replay

    inv = inventory(q, roots)
    forged = json.loads(saved)
    forged["coverage"][0]["evidence"][0].update(line=888, end_line=888)
    forged.pop("report_digest")
    forged["report_digest"] = digest(forged)
    altered = {
        **original,
        "report_digest": forged["report_digest"],
        "coverage": forged["coverage"],
    }
    with pytest.raises(ValueError, match="stale anchor"):
        replay(
            q,
            inv,
            forged,
            forged["report_digest"],
            prior=altered,
            receipt_pin=digest(altered),
        )
    verify.extend(["--previous-receipt", str(prior), "--previous-receipt-digest"])
    assert main([*verify, digest(original)]) == 0
    assert capsys.readouterr().out == saved
    for patch in [
        dict(provider_calls=0),
        dict(report_digest="0" * 64),
        dict(request_digest="f" * 64),
        dict(coverage=[]),
        dict(work=[]),
        dict(max_calls=0),
    ]:
        bad = {**original, **patch}
        prior.write_text(json.dumps(bad))
        assert main([*verify, digest(bad)]) == 2
    prior.write_text(json.dumps(original))
    receipt = tmp_path / "receipt"
    compare = [
        *args,
        *model,
        "--full",
        "--compare",
        str(ref),
        *pin,
        "--receipt",
        str(receipt),
    ]
    assert main(compare) == 2
    compare.extend(["--previous-receipt", str(prior), "--previous-receipt-digest"])
    assert main([*compare, "0" * 64]) == 2
    compare.append(digest(json.loads(prior.read_bytes())))
    switched = compare.copy()
    switched[
        switched.index("--fixture-response") : switched.index("--fixture-response") + 2
    ] = ["--provider-profile", "local"]
    assert main(switched) == 2
    assert not receipt.exists()
    assert main(compare) == 0
    assert not json.loads(receipt.read_bytes())["comparison"]["variation"]
    response.write_text('{"verdict":"clean", "line":1}')
    assert main(compare) == 0
    comparison = json.loads(receipt.read_bytes())["comparison"]
    assert comparison["variation"] and comparison["config_changed"]
    assert not comparison["evidence_changed"]
    assert comparison["previous"] == json.loads(saved)["report_digest"]
    response.write_text('{"verdict":"observation","line":1}')
    assert main(compare) == 0
    assert json.loads(receipt.read_bytes())["comparison"]["evidence_changed"]
    assert main([*args, *model, "--format", "markdown"]) == 0
    assert "## Findings" in capsys.readouterr().out


def test_inactive_policy_and_missing_blob(roots, monkeypatch):
    q = fixture("clean.request")
    data = b"# ADR\n- Status: Superseded\n"
    import hashlib

    pin = commit(roots["app"], {"docs/rule.md": data}, "inactive")
    q["baseline"]["rules"][0]["document"].update(
        commit=pin["commit"], sha256=hashlib.sha256(data).hexdigest()
    )
    inv = inventory(repin(q, pin), roots)
    assert evaluate(q, inv, Route())["coverage"][0]["reason"] == "rule_unavailable"
    q = fixture("drift.request")
    monkeypatch.setattr(
        "review_sensei.architecture_audit.inventory.read_blobs", lambda *_: {}
    )
    assert evaluate(q, inventory(q, roots), Route())["conclusion"] == "incomplete"


def test_semantic_admits_encoded_request_before_charging(roots):
    from review_sensei.request_packing import EncodedRequest

    class Oversized:
        name = "test"
        model = "test"

        def encode_request(self, request):
            assert len(request.prompt.encode()) < request.max_prompt_bytes
            return EncodedRequest(
                self.name, self.model, "local", b"x" * (request.max_prompt_bytes + 1)
            )

        def complete(self, request):
            pytest.fail("over-budget wire reached provider")

    q = fixture("clean.request")
    q["profile"] = "semantic-v1"
    q["baseline"]["rules"][0].update(kind="semantic", target="")
    inv = inventory(repin(q, q["snapshot"][0]), roots)
    route = Route(provider=Oversized(), budget=4096)
    result = evaluate(q, inv, route)
    assert route.calls == 0
    assert result["conclusion"] == "incomplete"
    assert result["coverage"][0]["reason"] == "failed_batch"


@pytest.mark.parametrize("changed", [False, True])
def test_semantic_binds_wire_to_transport(roots, changed):
    from review_sensei.models import ProviderResponse
    from review_sensei.request_packing import EncodedRequest, consume_transport

    class Adapter:
        name = "test"
        model = "test"

        def encode_request(self, request):
            return EncodedRequest(
                self.name, self.model, "local", request.prompt.encode()
            )

        def complete(self, request):
            from dataclasses import replace

            wire = self.encode_request(request)
            if changed:
                wire = replace(wire, body=wire.body + b" ")
            body, timeout = consume_transport(wire, request.timeout_seconds)
            assert body == request.prompt.encode() and 0 < timeout <= 60
            return ProviderResponse(
                '{"verdict":"clean","line":1}', self.name, self.model
            )

    q = fixture("clean.request")
    q["profile"] = "semantic-v1"
    q["baseline"]["rules"][0].update(kind="semantic", target="")
    inv = inventory(repin(q, q["snapshot"][0]), roots)
    route = Route(provider=Adapter())
    result = evaluate(q, inv, route)
    assert route.calls == 1
    assert result["conclusion"] == ("incomplete" if changed else "aligned")


def test_static_and_absent_providers(roots, tmp_path, capsys, monkeypatch):
    from review_sensei.architecture_audit import command

    monkeypatch.setattr(
        command, "default_registry", lambda: pytest.fail("unexpected provider")
    )
    q = fixture("clean.request")
    path = tmp_path / "q"
    path.write_text(json.dumps(q))
    args = [
        "--request",
        str(path),
        "--repo",
        f"app={roots['app']}",
        "--approved-baseline",
        q["baseline_digest"],
    ]
    assert q["profile"] == "static-v1"
    response = tmp_path / "private-fixture"
    response.write_text("should-never-be-printed")
    for flag, value in [
        ("--provider-profile", "local"),
        ("--fixture-response", str(response)),
    ]:
        receipt = tmp_path / "not-created"
        assert main([*args, flag, value, "--receipt", str(receipt)]) == 2
        assert not receipt.exists()
        output = capsys.readouterr()
        assert not output.out and "invalid input" in output.err
        assert (
            str(response) not in output.err and response.read_text() not in output.err
        )
    q["profile"] = "semantic-v1"
    q["baseline"]["rules"][0].update(kind="semantic", target="")
    repin(q, q["snapshot"][0])
    args[-1] = q["baseline_digest"]
    path.write_text(json.dumps(q))
    assert main(args) == 0
    assert (
        json.loads(capsys.readouterr().out)["coverage"][0]["reason"]
        == "provider_unavailable"
    )
    assert main([*args, "--allow-data-egress", "https://example.invalid"]) == 2


def test_profile_opt_in_and_cache_binding(roots, tmp_path, monkeypatch):
    from argparse import Namespace
    from dataclasses import replace

    from review_sensei.architecture_audit.command import configure
    from review_sensei.providers.profiles import PROVIDER_PROFILES
    from review_sensei.providers.registry import ProviderSettings

    args = Namespace(
        max_calls=1,
        max_bytes=4096,
        fixture_response=None,
        provider_profile="local",
        model="qwen3.5:4b",
        config=None,
        verify=None,
        allow_data_egress=None,
    )
    q = fixture("clean.request")
    q.update(profile="semantic-v1", mode="incremental")
    inv = inventory(q, roots)
    cache = tmp_path / "cache"
    local = configure(args, q)
    assert local.provider.name == "ollama"
    run(q, roots, inv, local, cache)
    name = local.profile
    profile = PROVIDER_PROFILES[name]
    monkeypatch.setitem(
        PROVIDER_PROFILES, name, replace(profile, base_url="http://127.0.0.1:11435/api")
    )
    moved = configure(args, q)
    assert local.config_digest != moved.config_digest
    assert run(q, roots, inv, moved, cache)[1]["run"] == "incompatible"
    for name in ("openrouter-gpt", "fast-triage", "deep-verification"):
        args.provider_profile = name
        args.model = PROVIDER_PROFILES[name].model
        args.allow_data_egress = None
        key = PROVIDER_PROFILES[name].api_key_env
        monkeypatch.setenv(key, "test-only")
        with pytest.raises(ValueError, match="allow-data-egress"):
            configure(args, q)
        args.allow_data_egress = "https://example.invalid/api"
        with pytest.raises(ValueError, match="allow-data-egress"):
            configure(args, q)
        args.allow_data_egress = PROVIDER_PROFILES[name].base_url
        destination = "REVIEWSENSEI_ARCHITECTURE_APPROVED_ENDPOINT"
        monkeypatch.delenv(destination, raising=False)
        with pytest.raises(ValueError, match="approved endpoint"):
            configure(args, q)
        monkeypatch.setenv(destination, "https://example.invalid/api")
        with pytest.raises(ValueError, match="approved endpoint"):
            configure(args, q)
        monkeypatch.setenv(destination, PROVIDER_PROFILES[name].base_url)
        route = configure(args, q)
        monkeypatch.setenv(key, "changed")
        assert configure(args, q).config_digest == route.config_digest
        assert route.calls == 0
        assert run(q, roots, inv, route, cache)[1]["run"] == "incompatible"
    selected = ProviderSettings.for_profile(name, model=args.model, api_key="test")
    for patch in (
        dict(base_url="https://example.invalid/api"),
        dict(model="wrong"),
        dict(allow_custom_endpoint=True),
    ):
        monkeypatch.setattr(
            ProviderSettings,
            "for_profile",
            lambda *a, change=patch, **k: replace(selected, **change),
        )
        with pytest.raises(ValueError, match="destination mismatch"):
            configure(args, q)


def test_unmapped_source_gap_and_resolution(roots):
    q = fixture("clean.request")
    pin = commit(
        roots["app"], {"core/new.py": b"pass", "other.py": b"pass"}, "root source"
    )
    inv = inventory(repin(q, pin), roots)
    assert "unmapped_module:other.py" in plan(q, inv, 4096)["gaps"]
    r = evaluate(q, inv, Route())
    assert r["conclusion"] == "incomplete"
    assert (r["coverage"][0]["scope"], r["coverage"][0]["reason"]) == (
        "other.py",
        "unmapped_module",
    )
    absent = fixture("absent.request")
    absent["snapshot"] = [pin]
    inventory_only = evaluate(absent, inventory(absent, roots), Route())
    assert inventory_only["conclusion"] == "inventory_only"
    assert inventory_only["execution"] == "partial"
    assert inventory_only["coverage"][0]["reason"] == "unmapped_module"
    q["baseline"]["modules"] = [
        dict(module_id="tools", repo_id="app", paths=["other.py"])
    ]
    assert (
        evaluate(q, inventory(repin(q, pin), roots), Route())["conclusion"] == "aligned"
    )


def test_contract_self_target_and_missing_pin(roots):
    q = fixture("boundary.request")
    q["snapshot"].pop()
    repin(q, q["snapshot"][0])
    report = evaluate(q, inventory(q, roots), Route())
    assert report["execution"] == "partial"
    assert {row["reason"] for row in report["coverage"]} >= {
        "incomplete_snapshot",
        "missing_peer",
    }
    unregistered = fixture("boundary.request")
    unregistered["baseline"]["repositories"].pop()
    with pytest.raises(ValueError):
        repin(unregistered, unregistered["snapshot"][0])
    for patch in [
        dict(peer="app"),
        dict(peer="unknown"),
        dict(target="public/*.txt"),
        dict(target="../api"),
        dict(target="public/"),
        dict(target="public//file.txt"),
        dict(kind="forbidden_dependency", peer="", target=".."),
        dict(kind="forbidden_import", peer="", target="parent/child"),
    ]:
        q = fixture("boundary.request")
        q["baseline"]["rules"][1].update(patch)
        with pytest.raises(ValueError):
            repin(q, q["snapshot"][0])


def test_semantic_budget_and_bad_adapter(roots, tmp_path, monkeypatch):
    q = fixture("clean.request")
    q["profile"] = "semantic-v1"
    q["baseline"]["rules"][0].update(kind="semantic", target="")
    inv = inventory(
        repin(
            q,
            commit(
                roots["app"],
                {"core/new.py": b"#" + b"x" * 10000, "core/other.py": b"pass"},
                "multi",
            ),
        ),
        roots,
    )
    path = tmp_path / "response"
    path.write_text('{"verdict":"clean","line":1}')
    route = Route(provider=FixtureProvider(path), limit=1, budget=4096)
    r = evaluate(q, inv, route)
    assert route.calls == 1 and len(r["coverage"]) == 2
    assert all(
        row["reason"] == "provider_budget" and not row["evidence"]
        for row in r["coverage"]
    )

    def malformed(*args):
        raise TypeError("bad provider result")

    monkeypatch.setattr(route.provider, "complete", malformed)
    r = evaluate(q, inv, Route(provider=route.provider))
    assert all(row["reason"] == "failed_batch" for row in r["coverage"])


def test_document_paths_and_invalid_input(tmp_path, monkeypatch, capsys):
    from review_sensei.architecture_audit import command
    from review_sensei.architecture_audit.git import policy_text

    for name in ("/outside.md", "..\\outside.md", "../outside.md"):
        with pytest.raises(ValueError):
            policy_text(tmp_path, dict(path=name))

    def invalid(*args):
        raise TypeError("malformed input")

    monkeypatch.setattr(command, "read", invalid)
    assert main(["--request", "input"]) == 2
    assert "invalid input" in capsys.readouterr().err


def test_import_gap_priority_and_anchor_equality(roots):
    from review_sensei.architecture_audit.checks import replay

    q = fixture("clean.request")
    inv = inventory(
        repin(
            q,
            commit(
                roots["app"],
                {"core/new.py": b"from foo import *\n__import__('bar')\n"},
                "both",
            ),
        ),
        roots,
    )
    assert inv.files["core/new.py"].reason == "wildcard_import"
    assert "wildcard_import:core/new.py" in plan(q, inv, 4096)["gaps"]
    assert evaluate(q, inv, Route())["coverage"][0]["reason"] == "wildcard_import"
    q = fixture("drift.request")
    saved = fixture("drift.report")
    saved["coverage"][0]["evidence"][0]["end_line"] = 2
    saved.pop("report_digest")
    saved["report_digest"] = digest(saved)
    with pytest.raises(ValueError):
        replay(q, inventory(q, roots), saved, saved["report_digest"])


def test_static_request_cannot_dispatch_internally(roots, tmp_path):
    from review_sensei.architecture_audit.checks import replay

    q = fixture("clean.request")
    q["baseline"]["rules"][0].update(kind="semantic", target="")
    inv = inventory(repin(q, q["snapshot"][0]), roots)
    path = tmp_path / "response"
    path.write_text('{"verdict":"clean","line":1}')
    route = Route(provider=FixtureProvider(path))
    r = evaluate(q, inv, route)
    assert route.calls == 0
    assert r["coverage"][0]["reason"] == "provider_unavailable"
    assert r["conclusion"] == "incomplete"
    assert replay(q, inv, r, r["report_digest"]) == r
    # An internally consistent digest cannot promote a static unknown.
    from review_sensei.architecture_audit.checks import validate_evidence

    anchor = inv.files["core/service.py"].anchor("app")
    fake = dict(result="clean", evidence=[anchor])
    with pytest.raises(ValueError, match="invalid disposition"):
        validate_evidence(q, inv, "core", "core/service.py", fake)
    row = {**r["coverage"][0], "status": "assessed", "reason": "", "evidence": [anchor]}
    forged = report(q, inv.identity, [row], [])
    assert forged["conclusion"] == "aligned"
    with pytest.raises(ValueError, match="replay differs"):
        replay(q, inv, forged, forged["report_digest"])


@pytest.mark.parametrize(
    "provider, response", [("local", None), (None, Path("absent"))]
)
def test_configure_static_profile_rejected(provider, response, monkeypatch):
    from argparse import Namespace

    from review_sensei.architecture_audit import command

    monkeypatch.setattr(
        command, "default_registry", lambda: pytest.fail("unexpected registry")
    )
    args = Namespace(
        max_calls=1,
        max_bytes=4096,
        provider_profile=provider,
        fixture_response=response,
        allow_data_egress=None,
        verify=None,
    )
    with pytest.raises(ValueError, match="unexpected provider"):
        command.configure(args, fixture("clean.request"))


def test_external_bindings_and_escaped_markdown(roots):
    from review_sensei.architecture_audit.command import markdown

    q = fixture("boundary.request")
    q["baseline"]["rules"][0]["expected"] = "Text\n# Fake\n<aside>[link](here)"
    inv = inventory(repin(q, q["snapshot"][0]), roots)
    rendered = markdown(evaluate(q, inv, Route()), q)
    assert "\n# Fake" not in rendered and "<aside>" not in rendered
    with pytest.raises(ValueError):
        inventory(q, {"app": roots["app"], "peer": roots["app"]})
    with pytest.raises(ValueError):
        inventory(q, {"app": roots["app"] / "core", "peer": roots["peer"]})


def test_semantic_sanitization_keeps_citation_lines(roots, monkeypatch):
    from review_sensei.architecture_audit import planner

    q = fixture("clean.request")
    q["profile"] = "semantic-v1"
    rule = q["baseline"]["rules"][0]
    rule.update(kind="semantic", target="")
    inv = inventory(repin(q, q["snapshot"][0]), roots)

    def collapse(text, **kwargs):
        payload = json.loads(text)
        payload["primary"][0]["text"] = payload["primary"][0]["text"].rstrip()
        return json.dumps(payload), None

    monkeypatch.setattr(planner, "sanitize_text", collapse)
    assert plan(q, inv, 4096)["semantic_frames"][0]["reason"] == "admission_failed"


def test_inventory_targeted_evidence_has_separate_budget_from_bulk_subject(
    roots, monkeypatch
):
    from review_sensei.architecture_audit import git as git_io
    from review_sensei.architecture_audit import inventory as inv_mod

    q = fixture("boundary.request")
    # Add large unrelated subject blobs with distinct OIDs that exhaust the
    # bulk read_blobs cap, while peer contract and retry layer modules stay
    # small and must still load cleanly in separate budgets.
    filler_1 = b"# 1 " + (b"x" * 200) + b"\n"
    filler_2 = b"# 2 " + (b"y" * 200) + b"\n"
    filler_3 = b"# 3 " + (b"z" * 200) + b"\n"
    subject_pin = commit(
        roots["app"],
        {
            "aaa_filler_1.py": filler_1,
            "aaa_filler_2.py": filler_2,
            "aaa_filler_3.py": filler_3,
            "core/retry_layer.py": b"def send():\n    return 'ok'\n",
        },
        "bulk-filler",
    )
    peer_pin = commit(
        roots["peer"],
        {"peer_retry.py": b"def downstream():\n    return 'ok'\n"},
        "peer-retry",
    )
    q["snapshot"] = [subject_pin, peer_pin]
    rule = {
        **q["baseline"]["rules"][0],
        "rule_id": "retry",
        "kind": "retry_amplification",
        "scope": ["core/retry_layer.py"],
        "target": "peer-api",
        "peer": "",
        "retry_policy": {
            "id": "retry",
            "operation": "POST /v1/send",
            "dependency": "peer-api",
            "max_total_attempts": 3,
            "max_retry_layers": 1,
            "retry_owner": "gateway",
            "require_backoff": False,
            "require_jitter": False,
            "unit": "attempts_per_request",
            "path": [
                {
                    "layer": "gateway",
                    "repo_id": "app",
                    "module": "core/retry_layer.py",
                    "entry": "send",
                },
                {
                    "layer": "service",
                    "repo_id": "peer",
                    "module": "peer_retry.py",
                    "entry": "downstream",
                },
            ],
        },
    }
    q["baseline"]["rules"].append(rule)
    q["baseline_digest"] = digest(q["baseline"])
    validate_request(q, q["baseline_digest"])

    real_read_blobs = git_io.read_blobs
    observed_calls = []

    def capped_read_blobs(root, oids, *, total_limit=git_io.MAX_TOTAL):
        observed_calls.append((root.name, len(oids)))
        # Cap each read_blobs call at 260 bytes so bulk subject reads drop
        # later blobs after one filler, while separate targeted reads succeed.
        return real_read_blobs(root, oids, total_limit=min(total_limit, 260))

    monkeypatch.setattr(inv_mod, "read_blobs", capped_read_blobs)
    inv = inventory(q, roots)

    # Unrelated bulk subject files hit the cap, but contract peer and retry layers loaded.
    assert any(
        s.reason == "missing_or_oversized_blob"
        for p, s in inv.files.items()
        if p.startswith("aaa_filler_")
    )
    assert "wire" in inv.peers and inv.peers["wire"].text
    assert inv.layer_files[("app", "core/retry_layer.py")].reason == ""
    assert "def send" in inv.layer_files[("app", "core/retry_layer.py")].text
    assert inv.layer_files[("peer", "peer_retry.py")].reason == ""
    assert "def downstream" in inv.layer_files[("peer", "peer_retry.py")].text


def test_inventory_falls_back_to_targeted_peer_entries_on_full_listing_limit(
    roots, monkeypatch
):
    from review_sensei.architecture_audit import git as git_io
    from review_sensei.architecture_audit import inventory as inv_mod

    q = fixture("boundary.request")
    peer_pin = commit(
        roots["peer"],
        {"peer_retry.py": b"def downstream():\n    return 'ok'\n"},
        "peer-retry",
    )
    q["snapshot"][1] = peer_pin
    q["baseline"]["rules"].append(
        {
            **q["baseline"]["rules"][0],
            "rule_id": "retry",
            "kind": "retry_amplification",
            "scope": ["core/service.py"],
            "target": "peer-api",
            "peer": "",
            "retry_policy": {
                "id": "retry",
                "operation": "POST /v1/send",
                "dependency": "peer-api",
                "max_total_attempts": 3,
                "max_retry_layers": 1,
                "retry_owner": "gateway",
                "require_backoff": False,
                "require_jitter": False,
                "unit": "attempts_per_request",
                "path": [
                    {
                        "layer": "gateway",
                        "repo_id": "app",
                        "module": "core/service.py",
                        "entry": "service",
                    },
                    {
                        "layer": "service",
                        "repo_id": "peer",
                        "module": "peer_retry.py",
                        "entry": "downstream",
                    },
                ],
            },
        }
    )
    q["baseline_digest"] = digest(q["baseline"])
    validate_request(q, q["baseline_digest"])

    real_entries = git_io.entries
    targeted_peer_calls = []

    def limited_peer_entries(root, commit_oid, tree_oid=None, path=None):
        if root.resolve() == roots["peer"].resolve():
            if path is None:
                raise git_io.GitOutputLimit("Git inventory over limit")
            targeted_peer_calls.append(path)
        return real_entries(root, commit_oid, tree_oid, path)

    monkeypatch.setattr(inv_mod, "entries", limited_peer_entries)
    inv = inventory(q, roots)

    assert "peer" not in inv.present_repos
    assert "public/api.txt" in targeted_peer_calls
    assert "peer_retry.py" in targeted_peer_calls
    assert "wire" in inv.peers and inv.peers["wire"].text
    assert inv.layer_files[("peer", "peer_retry.py")].reason == ""
    assert "def downstream" in inv.layer_files[("peer", "peer_retry.py")].text
