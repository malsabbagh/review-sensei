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
from review_sensei.architecture_audit.inventory import inventory
from review_sensei.architecture_audit.planner import plan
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
