"""Tests for R6 retry_amplification static analysis contract and CLI (#900)."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from review_sensei.architecture_audit.checks import Route, evaluate
from review_sensei.architecture_audit.command import main, markdown
from review_sensei.architecture_audit.contract import digest, validate_request
from review_sensei.architecture_audit.incremental import run
from review_sensei.architecture_audit.inventory import inventory
from review_sensei.architecture_audit.planner import plan
from review_sensei.architecture_audit.retry_amplification import (
    _predicates_overlap,
    compare_retry_assessment,
    integer_delta_percent,
    retry_finding_id,
)
from review_sensei.schemas import validate_public_document

R6_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures/architecture/r6"


def _git(repo: Path, *args: str) -> str:
    return (
        subprocess.check_output(
            ["git", "-C", str(repo), *args],
            stderr=subprocess.DEVNULL,
        )
        .decode()
        .strip()
    )


def _init_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "-b", "main")
    _git(path, "config", "user.name", "Test")
    _git(path, "config", "user.email", "test@example.com")
    return path


def _commit(repo: Path, files: dict[str, bytes | str], message: str) -> dict[str, str]:
    for rel, content in files.items():
        dest = repo / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(
            content if isinstance(content, bytes) else content.encode("utf-8")
        )
        _git(repo, "add", rel)
    _git(repo, "commit", "--allow-empty", "-m", message)
    commit = _git(repo, "rev-parse", "HEAD")
    tree = _git(repo, "rev-parse", "HEAD^{tree}")
    return {"commit": commit, "tree": tree}


def _policy_doc_bytes() -> bytes:
    return b"# RESILIENCE-001\nMax 3 total attempts per request across gateway -> service -> client.\n"


def _make_setup(
    tmp_path: Path,
    *,
    gw_src: str,
    svc_src: str,
    cli_src: str,
    max_total_attempts: int = 3,
    max_retry_layers: int = 1,
    retry_owner: str = "gateway",
    require_backoff: bool = True,
    require_jitter: bool = True,
    evaluated_at: str = "2026-12-26T00:00:00Z",
    exceptions: list[dict] | None = None,
    mode: str = "full",
    include_cli_repo: bool = True,
    include_svc_repo: bool = True,
):
    gw = _init_repo(tmp_path / "gateway")
    svc = _init_repo(tmp_path / "service")
    cli = _init_repo(tmp_path / "client")
    doc_bytes = _policy_doc_bytes()
    doc_sha = hashlib.sha256(doc_bytes).hexdigest()
    doc_pin = _commit(
        gw,
        {"docs/resilience.md": doc_bytes, "gateway/handler.py": gw_src},
        "init gateway",
    )
    svc_pin = _commit(svc, {"service/billing.py": svc_src}, "init service")
    cli_pin = _commit(cli, {"client/ledger.py": cli_src}, "init client")

    policy = {
        "id": "RESILIENCE-001",
        "operation": "POST /v1/payments",
        "dependency": "ledger-api",
        "max_total_attempts": max_total_attempts,
        "max_retry_layers": max_retry_layers,
        "retry_owner": retry_owner,
        "require_backoff": require_backoff,
        "require_jitter": require_jitter,
        "unit": "attempts_per_request",
        "path": [
            {
                "layer": "gateway",
                "repo_id": "gateway",
                "module": "gateway/handler.py",
                "entry": "handle_payment",
                "default_unit": "retries",
            },
            {
                "layer": "service",
                "repo_id": "service",
                "module": "service/billing.py",
                "entry": "charge_ledger",
                "default_unit": "retries",
            },
            {
                "layer": "client",
                "repo_id": "client",
                "module": "client/ledger.py",
                "entry": "post_ledger",
                "default_unit": "retries",
            },
        ],
    }
    baseline = {
        "schema": "architecture-baseline/v1",
        "project_id": "payments",
        "revision": "r6-v1",
        "approved_by": "Architecture Board",
        "repositories": [
            {"repo_id": "client", "default_ref": "refs/heads/main"},
            {"repo_id": "gateway", "default_ref": "refs/heads/main"},
            {"repo_id": "service", "default_ref": "refs/heads/main"},
        ],
        "modules": [],
        "rules": [
            {
                "rule_id": "RESILIENCE-001",
                "repo_id": "gateway",
                "kind": "retry_amplification",
                "scope": ["gateway/handler.py"],
                "target": "ledger-api",
                "peer": "service",
                "document": {
                    "repo_id": "gateway",
                    "commit": doc_pin["commit"],
                    "path": "docs/resilience.md",
                    "sha256": doc_sha,
                },
                "expected": "Max 3 total attempts; only gateway retries with backoff and jitter.",
                "retry_policy": policy,
            }
        ],
        "exceptions": exceptions or [],
    }
    snapshot = []
    if include_cli_repo:
        snapshot.append({"repo_id": "client", **cli_pin})
    snapshot.append({"repo_id": "gateway", **doc_pin})
    if include_svc_repo:
        snapshot.append({"repo_id": "service", **svc_pin})
    req = {
        "schema": "architecture-request/v1",
        "project_id": "payments",
        "repo_id": "gateway",
        "snapshot": sorted(snapshot, key=lambda x: x["repo_id"]),
        "baseline_digest": digest(baseline),
        "evaluated_at": evaluated_at,
        "mode": mode,
        "profile": "static-v1",
        "baseline": baseline,
    }
    roots = {"gateway": gw}
    if include_svc_repo:
        roots["service"] = svc
    if include_cli_repo:
        roots["client"] = cli
    return req, roots, (gw, svc, cli), doc_pin["commit"], doc_sha


_HOPS = {
    "handle_payment": ("from service.billing import charge_ledger\n", "charge_ledger"),
    "charge_ledger": ("from client.ledger import post_ledger\n", "post_ledger"),
    "post_ledger": ("", "ledger_transport"),
}
_TERMINAL = '\n\ndef ledger_transport():\n    raise TimeoutError("fixed failure")\n'


def _no_retry(fn: str) -> str:
    imports, child = _HOPS[fn]
    return f"{imports}\ndef {fn}():\n    return {child}()\n" + (
        _TERMINAL if fn == "post_ledger" else ""
    )


def _with_retries(
    fn: str,
    count: int,
    *,
    unit: str = "retries",
    backoff: str | None = "True",
    jitter: str | None = "True",
    predicate: str = "TimeoutError",
    leading_blank_lines: int = 0,
    unused_policy: str = "",
) -> str:
    imports, child = _HOPS[fn]
    imports += "import time\nimport random\n"
    count_expr = f'RETRY_POLICY["{unit}"]' + (" + 1" if unit == "retries" else "")
    if backoff == "False":
        delay = "time.sleep(0)"
    elif backoff == "True" and jitter == "True":
        delay = "time.sleep(random.uniform(0.000001, 0.000002))"
    elif backoff == "True":
        delay = "time.sleep(0.000001)"
    else:
        delay = "pass"
    return (
        "\n" * leading_blank_lines
        + imports
        + unused_policy
        + f'\nRETRY_POLICY = {{"{unit}": {count}}}\n'
        + f"\ndef {fn}():\n"
        + f"    for _ in range({count_expr}):\n"
        + "        try:\n"
        + f"            return {child}()\n"
        + f"        except {predicate}:\n"
        + f"            {delay}\n"
        + f'    raise {predicate}("exhausted")\n'
        + (_TERMINAL if fn == "post_ledger" else "")
    )


@pytest.mark.parametrize(
    "name,expected_bound,expected_status,expected_conclusion,expected_cmp",
    [
        ("1", 1, "proven", "aligned", None),
        ("3", 3, "proven", "aligned", "unchanged"),
        ("9", 9, "proven", "drift", "introduced"),
        ("27", 27, "proven", "drift", "worsened"),
        ("9_still_violating", 9, "proven", "drift", "unchanged"),
        ("3_resolved", 3, "proven", "aligned", "resolved"),
        ("64", 64, "proven", "drift", "introduced"),
        ("non_retryable", 3, "proven", "aligned", None),
        ("unknown_bound", None, "unknown", "incomplete", "unknown_delta"),
    ],
)
def test_historical_r6_reports_remain_valid_v1_wire_examples(
    name, expected_bound, expected_status, expected_conclusion, expected_cmp
):
    # These immutable cross-tool examples have no source trees and cannot
    # qualify the current proof. Current native output and independent counts
    # are covered by test_progression_* and test_r6_proves_actual_* instead.
    baseline = json.loads((R6_FIXTURES / "baseline.json").read_bytes())
    validate_public_document(baseline, "architecture-baseline-v1")
    doc = json.loads((R6_FIXTURES / f"{name}.json").read_bytes())
    validate_public_document(doc, "architecture-report-v1")
    assert doc["report_digest"] == digest(
        {k: v for k, v in doc.items() if k != "report_digest"}
    )
    assert doc["conclusion"] == expected_conclusion
    ra = doc["retry_assessments"][0]
    assert ra["proven_bound"] == expected_bound
    assert ra["bound_status"] == expected_status
    assert ra["unit"] == "attempts_per_request"
    assert ra["basis"] == "static_worst_case_bound"
    if expected_cmp is None:
        assert ra["comparison"] is None
    else:
        assert ra["comparison"]["status"] == expected_cmp
    if name == "9_still_violating":
        assert ra["comparison"]["reason"] == "still_violating"
        assert ra["comparison"]["delta_percent"] == -67
    if name == "3_resolved":
        assert ra["comparison"]["delta_percent"] == -67
    for f in doc["findings"]:
        assert f["finding_id"] == retry_finding_id(
            f["rule_id"], f["operation"], f["dependency"], f["obligation"]
        )


def test_invalid_retry_policy_rejected(tmp_path):
    req, _, _, _, _ = _make_setup(
        tmp_path,
        gw_src=_no_retry("handle_payment"),
        svc_src=_no_retry("charge_ledger"),
        cli_src=_no_retry("post_ledger"),
    )
    validate_request(req, req["baseline_digest"])

    for mutator in (
        lambda r: r["retry_policy"].update(max_total_attempts=0),
        lambda r: r["retry_policy"].update(max_retry_layers=-1),
        lambda r: r["retry_policy"].update(retry_owner="nonexistent"),
        lambda r: r["retry_policy"].update(id="OTHER-ID"),
        lambda r: r.update(target="wrong-dep"),
        lambda r: r["retry_policy"]["path"].append(dict(r["retry_policy"]["path"][0])),
        lambda r: r.pop("retry_policy"),
    ):
        bad = json.loads(json.dumps(req))
        mutator(bad["baseline"]["rules"][0])
        bad["baseline_digest"] = digest(bad["baseline"])
        with pytest.raises((ValueError, Exception)):
            validate_request(bad, bad["baseline_digest"])


def test_progression_1_3_9_27_9_3_and_stable_finding_ids(tmp_path, capsys):
    from tests.core.test_architecture_retry_invocation import observe

    req, roots, (gw, svc, cli), doc_commit, doc_sha = _make_setup(
        tmp_path,
        gw_src=_no_retry("handle_payment"),
        svc_src=_no_retry("charge_ledger"),
        cli_src=_no_retry("post_ledger"),
    )

    step = 0

    def run_cli(
        current_req,
        prev_report=None,
        prev_path=None,
        prev_req_path=None,
        prev_receipt_path=None,
    ):
        nonlocal step
        step += 1
        req_path = tmp_path / f"req_{step}.json"
        req_path.write_text(json.dumps(current_req))
        receipt_path = tmp_path / f"receipt_{step}.json"
        args = [
            "--request",
            str(req_path),
            "--approved-baseline",
            current_req["baseline_digest"],
            "--repo",
            f"gateway={gw}",
            "--repo",
            f"service={svc}",
            "--repo",
            f"client={cli}",
            "--receipt",
            str(receipt_path),
        ]
        if prev_report is not None:
            prev_receipt_data = json.loads(prev_receipt_path.read_bytes())
            args += [
                "--compare",
                str(prev_path),
                "--report-digest",
                prev_report["report_digest"],
                "--previous-request",
                str(prev_req_path),
                "--previous-receipt",
                str(prev_receipt_path),
                "--previous-receipt-digest",
                digest(prev_receipt_data),
            ]
        assert main(args) == 0
        out = json.loads(capsys.readouterr().out)
        validate_public_document(out, "architecture-report-v1")
        saved_rc = json.loads(receipt_path.read_bytes())
        # RS-399DAE: report and receipt digests must agree identically with no post-hoc mutation.
        assert out["report_digest"] == saved_rc["report_digest"]
        assert out["report_digest"] == digest(
            {k: v for k, v in out.items() if k != "report_digest"}
        )
        return out, req_path, receipt_path

    def update_snap(gw_s=None, svc_s=None, cli_s=None, msg="step"):
        new_snap = []
        for pin in req["snapshot"]:
            rid = pin["repo_id"]
            if rid == "gateway" and gw_s is not None:
                p = _commit(gw, {"gateway/handler.py": gw_s}, msg)
                new_snap.append({"repo_id": rid, **p})
            elif rid == "service" and svc_s is not None:
                p = _commit(svc, {"service/billing.py": svc_s}, msg)
                new_snap.append({"repo_id": rid, **p})
            elif rid == "client" and cli_s is not None:
                p = _commit(cli, {"client/ledger.py": cli_s}, msg)
                new_snap.append({"repo_id": rid, **p})
            else:
                new_snap.append(pin)
        req["snapshot"] = sorted(new_snap, key=lambda x: x["repo_id"])

    # Step 1: 1 attempt (standalone snapshot report)
    assert observe(roots) == 1
    r1, q1_path, rc1 = run_cli(req)
    assert r1["conclusion"] == "aligned"
    ra1 = r1["retry_assessments"][0]
    assert ra1["proven_bound"] == 1
    assert ra1["obligations"]["backoff"] == "not_applicable"
    assert ra1["obligations"]["jitter"] == "not_applicable"
    p1 = tmp_path / "r1.json"
    p1.write_text(json.dumps(r1))

    # Step 2: 3 attempts (gateway retries=2)
    update_snap(gw_s=_with_retries("handle_payment", 2), msg="gw retries=2")
    assert observe(roots) == 3
    r3_raw, q3_path, rc3_raw = run_cli(req)
    r3, _, _ = run_cli(req, r1, p1, q1_path, rc1)
    assert r3["conclusion"] == "aligned"
    assert r3["retry_assessments"][0]["proven_bound"] == 3
    assert r3["retry_assessments"][0]["comparison"]["status"] == "unchanged"
    assert r3["retry_assessments"][0]["comparison"]["delta_percent"] == 200
    p3 = tmp_path / "r3.json"
    p3.write_text(json.dumps(r3_raw))

    # Step 3: 9 attempts (service retries=2) -> introduced (+200%)
    update_snap(svc_s=_with_retries("charge_ledger", 2), msg="svc retries=2")
    assert observe(roots) == 9
    r9_raw, q9_path, rc9_raw = run_cli(req)
    r9, _, _ = run_cli(req, r3_raw, p3, q3_path, rc3_raw)
    assert r9["conclusion"] == "drift"
    ra9 = r9["retry_assessments"][0]
    assert ra9["proven_bound"] == 9
    assert ra9["comparison"]["status"] == "introduced"
    assert ra9["comparison"]["delta_percent"] == 200
    assert ra9["comparison"]["introducing_layers"] == ["service"]
    ids_9 = {f["obligation"]: f["finding_id"] for f in r9["findings"]}
    p9 = tmp_path / "r9.json"
    p9.write_text(json.dumps(r9_raw))

    # Step 4: 27 attempts (client retries=2, shift line numbers in gateway!) -> worsened (+200%)
    update_snap(
        gw_s=_with_retries("handle_payment", 2, leading_blank_lines=5),
        cli_s=_with_retries("post_ledger", 2),
        msg="cli retries=2",
    )
    assert observe(roots) == 27
    r27_raw, q27_path, rc27_raw = run_cli(req)
    r27, _, _ = run_cli(req, r9_raw, p9, q9_path, rc9_raw)
    assert r27["conclusion"] == "drift"
    ra27 = r27["retry_assessments"][0]
    assert ra27["proven_bound"] == 27
    assert ra27["comparison"]["status"] == "worsened"
    assert ra27["comparison"]["delta_percent"] == 200
    assert ra27["comparison"]["introducing_layers"] == ["client"]
    ids_27 = {f["obligation"]: f["finding_id"] for f in r27["findings"]}
    assert ids_27 == ids_9  # Stable across count & line number changes!
    p27 = tmp_path / "r27.json"
    p27.write_text(json.dumps(r27_raw))

    # Step 5: 27 -> 9 (remove client retries) -> STILL VIOLATING (NOT resolved!)
    update_snap(cli_s=_no_retry("post_ledger"), msg="remove cli retries")
    assert observe(roots) == 9
    r9a_raw, q9a_path, rc9a_raw = run_cli(req)
    r9_again, _, _ = run_cli(req, r27_raw, p27, q27_path, rc27_raw)
    assert r9_again["conclusion"] == "drift"
    ra9a = r9_again["retry_assessments"][0]
    assert ra9a["proven_bound"] == 9
    assert ra9a["comparison"]["status"] == "unchanged"
    assert ra9a["comparison"]["reason"] == "still_violating"
    assert ra9a["comparison"]["delta_percent"] == -67
    p9a = tmp_path / "r9_again.json"
    p9a.write_text(json.dumps(r9a_raw))

    # Step 6: 9 -> 3 (remove service retries) -> RESOLVED with complete evidence!
    update_snap(svc_s=_no_retry("charge_ledger"), msg="remove svc retries")
    assert observe(roots) == 3
    r3_res, _, _ = run_cli(req, r9a_raw, p9a, q9a_path, rc9a_raw)
    assert r3_res["conclusion"] == "aligned"
    ra3r = r3_res["retry_assessments"][0]
    assert ra3r["proven_bound"] == 3
    assert ra3r["comparison"]["status"] == "resolved"
    assert ra3r["comparison"]["delta_percent"] == -67
    assert ra3r["comparison"]["introducing_layers"] == []

    # Security (RS-FDA32B / RS-F9EE37 / RS-C488D9): reject missing/mismatched receipt,
    # missing --previous-request, wrong receipt schema, wrong request_digest, and crafted prior report.
    req_path = tmp_path / "req_final.json"
    req_path.write_text(json.dumps(req))
    bad_rc = tmp_path / "bad_receipt.json"
    base_cmp = [
        "--request",
        str(req_path),
        "--approved-baseline",
        req["baseline_digest"],
        "--repo",
        f"gateway={gw}",
        "--repo",
        f"service={svc}",
        "--repo",
        f"client={cli}",
        "--compare",
        str(p9a),
        "--report-digest",
        r9a_raw["report_digest"],
        "--receipt",
        str(bad_rc),
    ]
    # Missing both --previous-request and --previous-receipt
    assert main(base_cmp) == 2
    # Missing --previous-request
    rc9a_data = json.loads(rc9a_raw.read_bytes())
    assert (
        main(
            [
                *base_cmp,
                "--previous-receipt",
                str(rc9a_raw),
                "--previous-receipt-digest",
                digest(rc9a_data),
            ]
        )
        == 2
    )
    # Mismatched --previous-receipt-digest
    assert (
        main(
            [
                *base_cmp,
                "--previous-request",
                str(q9a_path),
                "--previous-receipt",
                str(rc9a_raw),
                "--previous-receipt-digest",
                "0" * 64,
            ]
        )
        == 2
    )
    # Wrong schema in --previous-receipt
    wrong_schema_rc = tmp_path / "wrong_schema_rc.json"
    wrong_schema_data = {**rc9a_data, "schema": "architecture-execution/v0"}
    wrong_schema_rc.write_text(json.dumps(wrong_schema_data))
    assert (
        main(
            [
                *base_cmp,
                "--previous-request",
                str(q9a_path),
                "--previous-receipt",
                str(wrong_schema_rc),
                "--previous-receipt-digest",
                digest(wrong_schema_data),
            ]
        )
        == 2
    )
    # Wrong request_digest in --previous-receipt
    wrong_req_rc = tmp_path / "wrong_req_rc.json"
    wrong_req_data = {**rc9a_data, "request_digest": "f" * 64}
    wrong_req_rc.write_text(json.dumps(wrong_req_data))
    assert (
        main(
            [
                *base_cmp,
                "--previous-request",
                str(q9a_path),
                "--previous-receipt",
                str(wrong_req_rc),
                "--previous-receipt-digest",
                digest(wrong_req_data),
            ]
        )
        == 2
    )
    no_revision = {
        key: value
        for key, value in rc9a_data["config"].items()
        if key != "cache_revision"
    }
    malformed_result = tmp_path / "malformed-result.json"
    capsys.readouterr()
    for invalid_config in (None, [], "invalid", {}, no_revision):
        malformed = dict(rc9a_data)
        if invalid_config is None:
            malformed.pop("config")
        else:
            malformed["config"] = invalid_config
        bad_rc.write_text(json.dumps(malformed))
        invalid_comparison = [
            *base_cmp[:-2],
            "--receipt",
            str(malformed_result),
            "--previous-request",
            str(q9a_path),
            "--previous-receipt",
            str(bad_rc),
            "--previous-receipt-digest",
            digest(malformed),
        ]
        assert main(invalid_comparison) == 2
        captured = capsys.readouterr()
        assert "invalid input, binding, receipt or unavailable resource" in captured.err
        assert captured.out == ""
        assert not malformed_result.exists()

    # The old algorithm's receipts cannot be used as an R6 comparison basis.
    old_proof_receipt = tmp_path / "old_proof.json"
    old_proof = {
        **rc9a_data,
        "config": {**rc9a_data["config"], "cache_revision": 4},
    }
    old_proof_receipt.write_text(json.dumps(old_proof))
    assert (
        main(
            [
                *base_cmp,
                "--previous-request",
                str(q9a_path),
                "--previous-receipt",
                str(old_proof_receipt),
                "--previous-receipt-digest",
                digest(old_proof),
            ]
        )
        == 2
    )

    # Crafted prior report (tampered proven_bound with recomputed digest + matching receipt fields)
    crafted = json.loads(json.dumps(r9a_raw))
    crafted["retry_assessments"][0]["proven_bound"] = 27
    crafted["report_digest"] = digest(
        {k: v for k, v in crafted.items() if k != "report_digest"}
    )
    crafted_path = tmp_path / "crafted.json"
    crafted_path.write_text(json.dumps(crafted))
    crafted_rc = {**rc9a_data, "report_digest": crafted["report_digest"]}
    crafted_rc_path = tmp_path / "crafted_rc.json"
    crafted_rc_path.write_text(json.dumps(crafted_rc))
    assert (
        main(
            [
                "--request",
                str(req_path),
                "--approved-baseline",
                req["baseline_digest"],
                "--repo",
                f"gateway={gw}",
                "--repo",
                f"service={svc}",
                "--repo",
                f"client={cli}",
                "--compare",
                str(crafted_path),
                "--report-digest",
                crafted["report_digest"],
                "--previous-request",
                str(q9a_path),
                "--previous-receipt",
                str(crafted_rc_path),
                "--previous-receipt-digest",
                digest(crafted_rc),
                "--receipt",
                str(bad_rc),
            ]
        )
        == 2
    )

    # Check Markdown rendering contains key assessment & comparison fields
    md = markdown(r9_again, req)
    assert "Retry Amplification Assessments" in md
    assert "bound `9/3` attempts_per_request" in md
    assert "still_violating" in md
    assert "-67%" in md


def test_64_retries_unit_normalization(tmp_path):
    req, roots, _, _, _ = _make_setup(
        tmp_path,
        gw_src=_with_retries("handle_payment", 3, unit="retries"),
        svc_src=_with_retries("charge_ledger", 3, unit="retries"),
        cli_src=_with_retries("post_ledger", 3, unit="retries"),
    )
    r = evaluate(req, inventory(req, roots), Route())
    ra = r["retry_assessments"][0]
    assert ra["proven_bound"] == 64
    assert [f["normalized_attempts"] for f in ra["ordered_factors"]] == [4, 4, 4]


def test_unauthorized_owner_fails_even_under_limit(tmp_path):
    req, roots, _, _, _ = _make_setup(
        tmp_path,
        gw_src=_no_retry("handle_payment"),
        svc_src=_with_retries("charge_ledger", 3, unit="attempts"),
        cli_src=_no_retry("post_ledger"),
        max_total_attempts=3,
        max_retry_layers=1,
        retry_owner="gateway",
    )
    r = evaluate(req, inventory(req, roots), Route())
    ra = r["retry_assessments"][0]
    assert ra["proven_bound"] == 3
    assert ra["obligations"]["budget"] == "pass"
    assert ra["obligations"]["retry_layers"] == "pass"
    assert ra["obligations"]["owner"] == "fail"
    assert r["conclusion"] == "drift"
    assert [f["obligation"] for f in r["findings"]] == ["owner"]


def test_backoff_and_jitter_independent_and_unknown(tmp_path):
    # A zero-length sleep is independently disabled, not a positive delay.
    req, roots, _, _, _ = _make_setup(
        tmp_path / "disabled",
        gw_src=_with_retries("handle_payment", 2, backoff="False"),
        svc_src=_no_retry("charge_ledger"),
        cli_src=_no_retry("post_ledger"),
    )
    r = evaluate(req, inventory(req, roots), Route())
    ra = r["retry_assessments"][0]
    assert ra["proven_bound"] == 3
    assert ra["obligations"]["budget"] == "pass"
    assert ra["obligations"]["backoff"] == "fail"
    assert ra["obligations"]["jitter"] == "fail"
    assert r["conclusion"] == "drift"

    # A fixed positive delay is backoff, not jitter.
    req2, roots2, _, _, _ = _make_setup(
        tmp_path / "fixed",
        gw_src=_with_retries("handle_payment", 2, jitter=None),
        svc_src=_no_retry("charge_ledger"),
        cli_src=_no_retry("post_ledger"),
    )
    ra2 = evaluate(req2, inventory(req2, roots2), Route())["retry_assessments"][0]
    assert ra2["proven_bound"] == 3
    assert ra2["obligations"]["backoff"] == "pass"
    assert ra2["obligations"]["jitter"] == "fail"

    # An undocumented wait is not evidence either way; keep the numeric proof.
    req3, roots3, _, _, _ = _make_setup(
        tmp_path / "missing_evidence",
        gw_src=_with_retries("handle_payment", 2, backoff=None),
        svc_src=_no_retry("charge_ledger"),
        cli_src=_no_retry("post_ledger"),
    )
    r3 = evaluate(req3, inventory(req3, roots3), Route())
    ra3 = r3["retry_assessments"][0]
    assert ra3["proven_bound"] == 3
    assert ra3["bound_status"] == "proven"
    assert ra3["obligations"]["budget"] == "pass"
    assert ra3["obligations"]["backoff"] == ra3["obligations"]["jitter"] == "unknown"
    assert "missing_jitter_evidence:gateway" in ra3["unknown_reasons"]
    assert r3["execution"] == "partial"
    assert r3["conclusion"] == "incomplete"


def test_non_multiplying_cases(tmp_path):
    # Named but unused shared budget metadata cannot masquerade as shared state.
    shared = 'SHARED = {"budget_id": "req_budget", "retries": 2}\n'
    req, roots, _, _, _ = _make_setup(
        tmp_path / "not_shared",
        gw_src=_with_retries("handle_payment", 2, unused_policy=shared),
        svc_src=_with_retries("charge_ledger", 2, unused_policy=shared),
        cli_src=_no_retry("post_ledger"),
        max_retry_layers=2,
    )
    ra = evaluate(req, inventory(req, roots), Route())["retry_assessments"][0]
    assert ra["proven_bound"] == 9
    assert ra["obligations"]["budget"] == "fail"

    # A ValueError handler never retries the observed TimeoutError.
    req2, roots2, _, _, _ = _make_setup(
        tmp_path / "disjoint",
        gw_src=_with_retries("handle_payment", 2),
        svc_src=_with_retries("charge_ledger", 2, predicate="ValueError"),
        cli_src=_no_retry("post_ledger"),
        max_retry_layers=2,
    )
    ra2 = evaluate(req2, inventory(req2, roots2), Route())["retry_assessments"][0]
    assert ra2["proven_bound"] == 3
    assert ra2["active_retry_layers"] == 1

    # Caught target failure stops propagation to the upstream retry layer.
    swallow_src = (
        "from client.ledger import post_ledger\n"
        "def charge_ledger():\n"
        "    try:\n"
        "        return post_ledger()\n"
        "    except TimeoutError:\n"
        "        return None\n"
    )
    req3, roots3, _, _, _ = _make_setup(
        tmp_path / "swallow",
        gw_src=_with_retries("handle_payment", 2),
        svc_src=swallow_src,
        cli_src=_with_retries("post_ledger", 2),
        max_retry_layers=1,
        retry_owner="client",
    )
    ra3 = evaluate(req3, inventory(req3, roots3), Route())["retry_assessments"][0]
    assert ra3["proven_bound"] == 3
    assert ra3["active_retry_layers"] == 1
    assert ra3["obligations"]["retry_layers"] == "pass"
    assert ra3["obligations"]["owner"] == "pass"

    req4, roots4, _, _, _ = _make_setup(
        tmp_path / "swallow_neutralize",
        gw_src=_with_retries("handle_payment", 2),
        svc_src=swallow_src,
        cli_src=_no_retry("post_ledger"),
        max_retry_layers=1,
        retry_owner="client",
    )
    ra4 = evaluate(req4, inventory(req4, roots4), Route())["retry_assessments"][0]
    assert ra4["proven_bound"] == 1
    assert ra4["active_retry_layers"] == 0
    assert ra4["obligations"]["budget"] == "pass"
    assert ra4["obligations"]["retry_layers"] == "pass"
    assert ra4["obligations"]["owner"] == "pass"
    assert ra4["obligations"]["backoff"] == "not_applicable"
    assert ra4["obligations"]["jitter"] == "not_applicable"

    # Catching a different failure does not neutralize the upstream retry.
    req5, roots5, _, _, _ = _make_setup(
        tmp_path / "unrelated_catch",
        gw_src=_with_retries("handle_payment", 2),
        svc_src=swallow_src.replace("TimeoutError", "ValueError"),
        cli_src=_with_retries("post_ledger", 2),
    )
    ra5 = evaluate(req5, inventory(req5, roots5), Route())["retry_assessments"][0]
    assert ra5["proven_bound"] == 9
    assert ra5["active_retry_layers"] == 2


def test_unknown_sdk_default_dynamic_and_missing_peer(tmp_path):
    # Unknown SDK default
    req, roots, _, _, _ = _make_setup(
        tmp_path / "sdk",
        gw_src=_with_retries("handle_payment", 2),
        svc_src="def charge_ledger():\n    return Retry()\n",
        cli_src=_no_retry("post_ledger"),
    )
    r = evaluate(req, inventory(req, roots), Route())
    ra = r["retry_assessments"][0]
    assert ra["bound_status"] == "unknown"
    assert ra["proven_bound"] is None
    assert "unknown_sdk_default:service" in ra["unknown_reasons"]
    assert r["conclusion"] == "incomplete"

    # Dynamic dispatch
    req2, roots2, _, _, _ = _make_setup(
        tmp_path / "dyn",
        gw_src=_with_retries("handle_payment", 2),
        svc_src="def charge_ledger(name):\n    return getattr(client, name)()\n",
        cli_src=_no_retry("post_ledger"),
    )
    r2 = evaluate(req2, inventory(req2, roots2), Route())
    assert r2["retry_assessments"][0]["bound_status"] == "unknown"
    assert "dynamic_dispatch:service" in r2["retry_assessments"][0]["unknown_reasons"]

    # Missing peer repo
    req3, roots3, _, _, _ = _make_setup(
        tmp_path / "missing_peer",
        gw_src=_with_retries("handle_payment", 2),
        svc_src=_no_retry("charge_ledger"),
        cli_src=_no_retry("post_ledger"),
        include_svc_repo=False,
    )
    r3 = evaluate(req3, inventory(req3, roots3), Route())
    assert r3["retry_assessments"][0]["bound_status"] == "unknown"
    assert "missing_peer_repo:service" in r3["retry_assessments"][0]["unknown_reasons"]
    assert r3["execution"] == "partial"

    # Unknown delta when comparing policy change / incompatible unit / incomplete evidence
    prev_ok = {
        "rule_id": "RESILIENCE-001",
        "operation": "POST /v1/payments",
        "dependency": "ledger-api",
        "unit": "attempts_per_request",
        "limit": 3,
        "max_retry_layers": 1,
        "retry_owner": "gateway",
        "bound_status": "proven",
        "proven_bound": 9,
        "ordered_factors": [],
        "obligations": {"budget": "fail"},
    }
    curr_incomplete = {
        **prev_ok,
        "proven_bound": 3,
        "obligations": {"budget": "pass", "jitter": "unknown"},
    }
    assert (
        compare_retry_assessment(curr_incomplete, prev_ok)["status"] == "unknown_delta"
    )
    curr_policy = {**prev_ok, "limit": 9, "proven_bound": 9}
    assert compare_retry_assessment(curr_policy, prev_ok)["status"] == "unknown_delta"
    curr_unit = {**prev_ok, "unit": "retries_per_request", "proven_bound": 3}
    assert compare_retry_assessment(curr_unit, prev_ok)["status"] == "unknown_delta"
    assert integer_delta_percent(3, 9) == 200
    assert integer_delta_percent(27, 9) == -67


def test_exception_expiry_boundary(tmp_path):
    exc = [
        {
            "exception_id": "EXC-001",
            "rule_id": "RESILIENCE-001",
            "repo_id": "gateway",
            "path": "gateway/handler.py",
            "owner": "SRE",
            "rationale": "Temporary migration window",
            "expires_at": "2026-12-26T00:00:00Z",
        }
    ]
    req, roots, _, _, _ = _make_setup(
        tmp_path,
        gw_src=_with_retries("handle_payment", 2),
        svc_src=_with_retries("charge_ledger", 2),
        cli_src=_no_retry("post_ledger"),
        evaluated_at="2026-12-25T23:59:59Z",
        exceptions=exc,
    )
    r_before = evaluate(req, inventory(req, roots), Route())
    assert r_before["conclusion"] == "aligned"
    assert all(f["disposition"] == "approved_exception" for f in r_before["findings"])

    req["evaluated_at"] = "2026-12-26T00:00:00Z"
    r_at = evaluate(req, inventory(req, roots), Route())
    assert r_at["conclusion"] == "drift"
    assert all(f["disposition"] == "confirmed_drift" for f in r_at["findings"])

    req["evaluated_at"] = "2026-12-26T00:00:01Z"
    r_after = evaluate(req, inventory(req, roots), Route())
    assert r_after["conclusion"] == "drift"


def test_sibling_merge_3_plus_3_equals_9_and_stale_compare_rejected(tmp_path, capsys):
    # Single monorepo holding all 3 layers to test Git branch merge cleanly
    repo = _init_repo(tmp_path / "mono")
    doc_bytes = _policy_doc_bytes()
    doc_sha = hashlib.sha256(doc_bytes).hexdigest()
    base_pin = _commit(
        repo,
        {
            "docs/resilience.md": doc_bytes,
            "gateway/handler.py": _no_retry("handle_payment"),
            "service/billing.py": _no_retry("charge_ledger"),
            "client/ledger.py": _no_retry("post_ledger"),
        },
        "base",
    )
    # Branch A adds gateway retries=2 (bound=3)
    _git(repo, "checkout", "-b", "branch-a")
    pin_a = _commit(
        repo, {"gateway/handler.py": _with_retries("handle_payment", 2)}, "a"
    )
    # Branch B adds service retries=2 (bound=3)
    _git(repo, "checkout", "main")
    _git(repo, "checkout", "-b", "branch-b")
    pin_b = _commit(
        repo, {"service/billing.py": _with_retries("charge_ledger", 2)}, "b"
    )
    # Combined merge tree (bound=9)
    _git(repo, "checkout", "-b", "combined", "branch-a")
    _git(repo, "merge", "--no-ff", "branch-b", "-m", "merge a and b")
    pin_combined = {
        "commit": _git(repo, "rev-parse", "HEAD"),
        "tree": _git(repo, "rev-parse", "HEAD^{tree}"),
    }
    baseline = {
        "schema": "architecture-baseline/v1",
        "project_id": "payments",
        "revision": "r6-mono",
        "approved_by": "Architecture Board",
        "repositories": [{"repo_id": "mono", "default_ref": "refs/heads/main"}],
        "modules": [],
        "rules": [
            {
                "rule_id": "RESILIENCE-001",
                "repo_id": "mono",
                "kind": "retry_amplification",
                "scope": ["gateway/handler.py"],
                "target": "ledger-api",
                "peer": "",
                "document": {
                    "repo_id": "mono",
                    "commit": base_pin["commit"],
                    "path": "docs/resilience.md",
                    "sha256": doc_sha,
                },
                "expected": "Max 3 attempts",
                "retry_policy": {
                    "id": "RESILIENCE-001",
                    "operation": "POST /v1/payments",
                    "dependency": "ledger-api",
                    "max_total_attempts": 3,
                    "max_retry_layers": 1,
                    "retry_owner": "gateway",
                    "require_backoff": True,
                    "require_jitter": True,
                    "unit": "attempts_per_request",
                    "path": [
                        {
                            "layer": "gateway",
                            "repo_id": "mono",
                            "module": "gateway/handler.py",
                            "entry": "handle_payment",
                        },
                        {
                            "layer": "service",
                            "repo_id": "mono",
                            "module": "service/billing.py",
                            "entry": "charge_ledger",
                        },
                        {
                            "layer": "client",
                            "repo_id": "mono",
                            "module": "client/ledger.py",
                            "entry": "post_ledger",
                        },
                    ],
                },
            }
        ],
        "exceptions": [],
    }

    def eval_pin(pin):
        q = {
            "schema": "architecture-request/v1",
            "project_id": "payments",
            "repo_id": "mono",
            "snapshot": [{"repo_id": "mono", **pin}],
            "baseline_digest": digest(baseline),
            "evaluated_at": "2026-12-26T00:00:00Z",
            "mode": "full",
            "profile": "static-v1",
            "baseline": baseline,
        }
        return q, evaluate(q, inventory(q, {"mono": repo}), Route())

    _, r_a = eval_pin(pin_a)
    _, r_b = eval_pin(pin_b)
    assert r_a["retry_assessments"][0]["proven_bound"] == 3
    assert r_b["retry_assessments"][0]["proven_bound"] == 3

    q_comb, _ = eval_pin(pin_combined)
    req_a_path = tmp_path / "qa.json"
    q_a, _ = eval_pin(pin_a)
    req_a_path.write_text(json.dumps(q_a))
    receipt_a_path = tmp_path / "rc_a.json"
    assert (
        main(
            [
                "--request",
                str(req_a_path),
                "--approved-baseline",
                q_a["baseline_digest"],
                "--repo",
                f"mono={repo}",
                "--receipt",
                str(receipt_a_path),
            ]
        )
        == 0
    )
    r_a = json.loads(capsys.readouterr().out)
    rc_a_digest = digest(json.loads(receipt_a_path.read_bytes()))

    req_path = tmp_path / "comb.json"
    req_path.write_text(json.dumps(q_comb))
    prev_path = tmp_path / "ra.json"
    prev_path.write_text(json.dumps(r_a))
    receipt_path = tmp_path / "receipt.json"
    assert (
        main(
            [
                "--request",
                str(req_path),
                "--approved-baseline",
                q_comb["baseline_digest"],
                "--repo",
                f"mono={repo}",
                "--compare",
                str(prev_path),
                "--report-digest",
                r_a["report_digest"],
                "--previous-request",
                str(req_a_path),
                "--previous-receipt",
                str(receipt_a_path),
                "--previous-receipt-digest",
                rc_a_digest,
                "--receipt",
                str(receipt_path),
            ]
        )
        == 0
    )
    r_comb = json.loads(capsys.readouterr().out)
    assert r_comb["retry_assessments"][0]["proven_bound"] == 9
    assert r_comb["retry_assessments"][0]["comparison"]["status"] == "introduced"
    assert r_comb["retry_assessments"][0]["comparison"]["introducing_layers"] == [
        "service"
    ]

    # Reject stale/wrong digest pin
    assert (
        main(
            [
                "--request",
                str(req_path),
                "--approved-baseline",
                q_comb["baseline_digest"],
                "--repo",
                f"mono={repo}",
                "--compare",
                str(prev_path),
                "--report-digest",
                "0" * 64,
                "--previous-request",
                str(req_a_path),
                "--previous-receipt",
                str(receipt_a_path),
                "--previous-receipt-digest",
                rc_a_digest,
                "--receipt",
                str(receipt_path),
            ]
        )
        == 2
    )


def test_multi_repo_incremental_full_parity(tmp_path):
    req, roots, (gw, svc, cli), _, _ = _make_setup(
        tmp_path,
        gw_src=_with_retries("handle_payment", 2),
        svc_src=_no_retry("charge_ledger"),
        cli_src=_no_retry("post_ledger"),
        mode="incremental",
    )
    cache = tmp_path / "cache.json"
    r1_inc, _ = run(req, roots, inventory(req, roots), Route(), cache, full=False)
    r1_full, _ = run(req, roots, inventory(req, roots), Route(), None, full=True)
    assert r1_inc == r1_full
    assert r1_inc["retry_assessments"][0]["proven_bound"] == 3
    assert len(plan(req, inventory(req, roots), 256)["batches"]) >= 1

    # Historical numeric proofs are invalidated even when the tree is unchanged.
    old_state = json.loads(cache.read_bytes())
    old_state["config"]["cache_revision"] = 4
    old_state.pop("digest")
    cache.write_text(json.dumps({**old_state, "digest": digest(old_state)}))
    refreshed, refresh_receipt = run(
        req, roots, inventory(req, roots), Route(), cache, full=False
    )
    assert refreshed == r1_full
    assert refresh_receipt["run"] == "incompatible"
    assert not refresh_receipt["work"][0]["reused"]

    # Change peer repo (service) to add retries=2 -> incremental must invalidate and match full!
    new_svc = _commit(
        svc, {"service/billing.py": _with_retries("charge_ledger", 2)}, "svc retries"
    )
    req["snapshot"] = sorted(
        [
            {"repo_id": "service", **new_svc} if p["repo_id"] == "service" else p
            for p in req["snapshot"]
        ],
        key=lambda x: x["repo_id"],
    )
    r2_inc, rc2 = run(req, roots, inventory(req, roots), Route(), cache, full=False)
    r2_full, _ = run(req, roots, inventory(req, roots), Route(), None, full=True)
    assert r2_inc == r2_full
    assert r2_inc["retry_assessments"][0]["proven_bound"] == 9
    assert rc2["work"][0]["reused"] is False


def test_review_fixes_scope_predicates_nested_and_sensitive_peer(tmp_path):
    # RS-4FEC92: single-attempt layer with unused_policy='UNUSED_BUDGET = {"budget_scope": "unknown"}\n' must not flip report to incomplete
    req, roots, _, _, _ = _make_setup(
        tmp_path / "single_unknown_scope",
        gw_src=_with_retries(
            "handle_payment",
            0,
            unused_policy='UNUSED_BUDGET = {"budget_scope": "unknown"}\n',
        ),
        svc_src=_no_retry("charge_ledger"),
        cli_src=_no_retry("post_ledger"),
    )
    r = evaluate(req, inventory(req, roots), Route())
    assert r["conclusion"] == "aligned"
    assert r["retry_assessments"][0]["proven_bound"] == 1
    assert r["retry_assessments"][0]["bound_status"] == "proven"

    # RS-C9AFCE: nested helper def inside entry function must not be attributed to outer function
    nested_src = (
        "from client.ledger import post_ledger\n"
        "def charge_ledger():\n"
        "    def _unused_helper():\n"
        "        post_ledger = None\n"
        "        return retry_call(post_ledger, retries=5, backoff=True, jitter=True)\n"
        "    return post_ledger()\n"
    )
    req2, roots2, _, _, _ = _make_setup(
        tmp_path / "nested",
        gw_src=_with_retries("handle_payment", 2),
        svc_src=nested_src,
        cli_src=_no_retry("post_ledger"),
    )
    r2 = evaluate(req2, inventory(req2, roots2), Route())
    assert r2["retry_assessments"][0]["proven_bound"] == 3
    assert r2["conclusion"] == "aligned"

    # RS-442570: secret-like peer path yields bound_status == "unknown"
    req3, roots3, _, _, _ = _make_setup(
        tmp_path / "secret_peer",
        gw_src=_with_retries("handle_payment", 2),
        svc_src=_no_retry("charge_ledger"),
        cli_src=_no_retry("post_ledger"),
    )
    req3["baseline"]["rules"][0]["retry_policy"]["path"][1]["module"] = "service/.env"
    req3["baseline_digest"] = digest(req3["baseline"])
    r3 = evaluate(req3, inventory(req3, roots3), Route())
    assert r3["retry_assessments"][0]["bound_status"] == "unknown"
    assert r3["conclusion"] == "incomplete"

    # RS-1C8DB0: introducing_layers includes layer that became unknown from <= 1
    prev_known = {
        "rule_id": "RESILIENCE-001",
        "operation": "POST /v1/payments",
        "dependency": "ledger-api",
        "unit": "attempts_per_request",
        "limit": 3,
        "max_retry_layers": 1,
        "retry_owner": "gateway",
        "bound_status": "proven",
        "proven_bound": 3,
        "ordered_factors": [
            {"layer": "gateway", "normalized_attempts": 3},
            {"layer": "service", "normalized_attempts": 1},
        ],
        "obligations": {"budget": "pass"},
    }
    curr_unknown = {
        **prev_known,
        "bound_status": "unknown",
        "proven_bound": None,
        "ordered_factors": [
            {"layer": "gateway", "normalized_attempts": 3},
            {"layer": "service", "normalized_attempts": None},
        ],
        "obligations": {"budget": "unknown"},
    }
    cmp_res = compare_retry_assessment(curr_unknown, prev_known)
    assert cmp_res["status"] == "unknown_delta"
    assert cmp_res["introducing_layers"] == ["service"]

    # RS-018: _predicates_overlap behavior with None / universal / disjoint / non_retryable
    assert _predicates_overlap(None, "5xx_timeout") is True
    assert _predicates_overlap("all", "429_rate_limit") is True
    assert _predicates_overlap("500,502", "502,503") is True
    assert _predicates_overlap("5xx_timeout", "429_rate_limit") is False
    assert _predicates_overlap("non_retryable", None) is False
    assert _predicates_overlap("non_retryable", "5xx_timeout") is False

    # An unconsumed budget declaration does not obscure the actual local loop.
    req_bs, roots_bs, _, _, _ = _make_setup(
        tmp_path / "active_unused_budget_scope",
        gw_src=_with_retries(
            "handle_payment",
            2,
            unused_policy='UNUSED_BUDGET = {"budget_scope": "unknown"}\n',
        ),
        svc_src=_no_retry("charge_ledger"),
        cli_src=_no_retry("post_ledger"),
    )
    ra_bs = evaluate(req_bs, inventory(req_bs, roots_bs), Route())["retry_assessments"][
        0
    ]
    assert ra_bs["bound_status"] == "proven"
    assert ra_bs["proven_bound"] == 3
    assert ra_bs["ordered_factors"][0]["budget_scope"] == "local"
    assert ra_bs["obligations"]["backoff"] == "pass"
    assert ra_bs["obligations"]["jitter"] == "pass"

    # RS-EEEBE2 / RS-C488D9: swallowing barrier + unknown non-owner upstream must NOT pass owner/retry_layers
    swallow_src = (
        "from client.ledger import post_ledger\n"
        "def charge_ledger():\n"
        "    try:\n"
        "        return post_ledger()\n"
        "    except TimeoutError:\n"
        "        return None\n"
    )
    req_bu, roots_bu, _, _, _ = _make_setup(
        tmp_path / "barrier_unknown_upstream",
        gw_src="def handle_payment():\n    return Retry()\n",
        svc_src=swallow_src,
        cli_src=_no_retry("post_ledger"),
        retry_owner="client",
    )
    ra_bu = evaluate(req_bu, inventory(req_bu, roots_bu), Route())["retry_assessments"][
        0
    ]
    assert ra_bu["bound_status"] == "unknown"
    assert ra_bu["obligations"]["owner"] == "unknown"
    assert ra_bu["obligations"]["retry_layers"] == "unknown"

    # RS-2F4340: partial R6 fields on finding and observation disposition on retry finding rejected
    sample_r9 = json.loads((R6_FIXTURES / "9.json").read_bytes())
    bad_partial = json.loads(json.dumps(sample_r9))
    bad_partial["findings"][0].pop("comparison")
    with pytest.raises(Exception):
        validate_public_document(bad_partial, "architecture-report-v1")
    bad_obs = json.loads(json.dumps(sample_r9))
    bad_obs["findings"][0]["disposition"] = "observation"
    with pytest.raises(Exception):
        validate_public_document(bad_obs, "architecture-report-v1")
