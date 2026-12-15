"""Tests for >=300-file renames and bounded merge."""

from __future__ import annotations

import os
import unittest
from collections.abc import Mapping, Sequence
from dataclasses import replace
from types import SimpleNamespace as NS
from typing import Any
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import review_sensei_github.approval as ap
import review_sensei_github.checks as ck
import review_sensei_github.v6_fresh_analysis as fa
import review_sensei_github.v6_large_pr_merge as lpm
import review_sensei_github.v6_recovery_engine as reng

import review_sensei.context as rctx
import review_sensei.convergence as rcv
import review_sensei.decision_diagnostics as dd
import review_sensei.errors as rse
import review_sensei.models as rsm
import review_sensei.review_decision_exception as rde
import review_sensei.review_verdict as rv
import review_sensei.validation as rsv
import tests.github.test_v6_fresh_analysis_fidelity as ff
import tests.github.test_v6_one_writer_runner as ow

_EVT = ow.GitHubEventKind.PULL_REQUEST
_VIS = ow.RepositoryVisibility.PRIVATE
_SC, _P, _M = ow.WORKFLOW_READ_ONLY_SCOPES, "openai-compatible", "gpt-4o-mini"
_PFX = f"/repos/{ff.OWNER}/{ff.REPO}"
_BASE: dict[str, Any] = dict(
    owner=ff.OWNER, repo=ff.REPO, pull_request=ff.PR_NUMBER, granted_scopes=_SC
)


def _clk() -> float:
    return 100.0


_EV: dict[str, Any] = {"event": _EVT, "visibility": _VIS, "clock": _clk}


def _cli(tr: Any) -> Any:
    return ow.DualCredentialGitHubClient(
        workflow_token_transport=tr, broker_app_transport=fa._ReadOnlyAppTransport()
    )


def _rkw(b: str, h: str, pr: int = ff.PR_NUMBER) -> dict[str, Any]:
    return {
        **_BASE,
        "pull_request": pr,
        "expected_base_sha": b,
        "expected_head_sha": h,
        **_EV,
    }


def _prep(tr: Any, h: str) -> Any:
    with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}):
        return fa.prepare_v6_fresh_analysis_context(
            **_BASE,
            head_sha=h,
            workflow_token_transport=tr,
            provider=_P,
            model=_M,
            allow_custom_endpoint=True,
        )


def _reassess(tr: Any, b: str, h: str, paths: Sequence[str]) -> dict[str, str]:
    return fa.materialize_v6_reassessment_diffs(
        workflow_token_transport=tr,
        **_BASE,
        base_sha=b,
        head_sha=h,
        required_paths=paths,
        **_EV,
    )


def _hints(tr: Any, b: str, h: str, *, pr: int = ff.PR_NUMBER) -> Any:
    return lpm.fetch_pr_file_rename_hints(read_client=_cli(tr), **_rkw(b, h, pr))


def _c(
    p: str,
    body: str = "N",
    *,
    blk: bool = False,
    sev: str = "low",
    eff: bool | None = None,
) -> Any:
    return rsm.ReviewComment(
        p, 1, body, blk, sev, side="RIGHT", effective_blocking=eff, needs_human=False
    )


def _r(s: str, c: Any, *, st: str = "complete", **kw: Any) -> Any:
    return rsm.ReviewResult(s, c, _P, _M, review_status=st, **kw)


def _v(c: Any, *, blk: bool = False, pd: str = "a" * 64) -> Any:
    return rv.ReviewVerdict(
        pd, rv.comment_selection_digest(c), blk, False, rv.comment_admission(c)
    )


class _Tr(ff._GitTransport):
    def __init__(
        self,
        cmp_f: list[dict[str, Any]],
        pr_f: list[dict[str, Any]],
        *,
        edited: int = 0,
        heads: list[str] | None = None,
        err: tuple[int, Any] | None = None,
    ) -> None:
        b, h, tb, th = "1" * 40, "2" * 40, "3" * 40, "4" * 40
        blobs: dict[str, bytes] = {}
        be, he = [], []

        def _e(ent: list[dict[str, Any]], p: str, t: str) -> None:
            s = f"{len(blobs) + 1:040x}"
            blobs[s] = t.encode()
            ent.append({"path": p, "type": "blob", "sha": s, "mode": "100644"})

        for i in range(edited):
            s0 = f"def fn_{i}(): return {i}\n"
            _e(be, f"old_d/m_{i:03d}.py", s0)
            _e(he, f"new_d/m_{i:03d}.py", s0 + f"def g_{i}(): return 1\n")
        for i in range(305):
            _e(be, f"pl/p_{i:03d}.py", f"V_{i} = {i}\n")
            _e(he, f"pl/p_{i:03d}.py", f"V_{i} = {i + 100}\n")
        dt = "2026-12-09T00:00:00Z"
        cm = {
            s: {"sha": s, "tree": {"sha": ts}, "committer": {"date": dt}, "parents": p}
            for s, ts, p in ((b, tb, []), (h, th, [{"sha": b}]))
        }
        pb = {"sha": tb, "truncated": False, "tree": be}
        ph = {"sha": th, "truncated": False, "tree": he}
        tr = {(tb, True): pb, (b, True): pb, (th, True): ph, (h, True): ph}
        super().__init__(
            commits=cm,
            trees=tr,
            blobs=blobs,
            pr_base_sha=b,
            pr_head_sha=h,
            merge_base_sha=b,
        )
        self.cmp_f, self.pr_f = cmp_f, pr_f
        self.heads, self.err, self.pf, self.pm = heads or [h], err, 0, 0

    def request(
        self, m: str, p_url: str, **kw: Any
    ) -> tuple[int, Mapping[str, str], Any]:
        p = urlsplit(p_url)
        if p.path == f"{_PFX}/pulls/{ff.PR_NUMBER}":
            sha = self.heads[min(self.pm, len(self.heads) - 1)]
            self.pm += 1
            meta = {
                "number": ff.PR_NUMBER,
                "title": "P",
                "state": "open",
                "head": {"sha": sha},
                "base": {"sha": self.pr_base_sha, "repo": {"id": 9001}},
            }
            return 200, {}, meta
        if p.path.startswith(f"{_PFX}/compare/"):
            res_cmp = {
                "merge_base_commit": {"sha": self.merge_base_sha},
                "files": self.cmp_f,
            }
            return 200, {}, res_cmp
        if p.path == f"{_PFX}/pulls/{ff.PR_NUMBER}/files":
            self.pf += 1
            if self.err is not None:
                return self.err[0], {}, self.err[1]
            qs = parse_qs(p.query)
            pg, pp = int(qs.get("page", ["1"])[0]), int(qs.get("per_page", ["100"])[0])
            s, e = (pg - 1) * pp, pg * pp
            nxt = f'<https://api.github.com{_PFX}/pulls/{ff.PR_NUMBER}/files?per_page={pp}&page={pg + 1}>; rel="next"'
            return 200, ({"Link": nxt} if e < len(self.pr_f) else {}), self.pr_f[s:e]
        return super().request(m, p_url, **kw)


def _seq(r: list[tuple[int, Mapping[str, str], Any]]) -> Any:
    return NS(request=lambda *_a, **_k: r.pop(0))


def _eng(store: Any, bounds: list[int], adopted: tuple[Any, ...]):
    def _mk(*args: Any, **kwargs: Any) -> Any:
        real = ow.V6RecoveryEngine(*args, **kwargs)
        if (mb := kwargs.get("mutation_bound")) is not None:
            bounds.append(mb.max_writes)
        rc = ow.CompletionReceiptRecord(
            "r-1", "op-b", store.lease_epoch or 1, 901, "a" * 64, "2026-12-09T00:00:00Z"
        )
        m = {"old_generation": 1, "intent_resolutions": []}
        trr = reng.TakeoverReconciliationResult(
            "clean_receipts", adopted, (), (), (), (), (), m, None
        )
        return mock.Mock(
            wraps=real,
            summarize_operation_provider_calls_read_only=lambda **_k: (0, False),
            reconcile_takeover_read_only=lambda **_k: trr,
            recover_or_execute=lambda req, **_k: ow.RecoveryCompleted(
                req.operation_id, req.pr_head_sha, rc, 901, False, False
            ),
        )

    return _mk


class V6LargePRAndBoundedMergeTests(unittest.TestCase):
    def test_nonlegacy_receipt_error_is_not_a_capacity_fallback(self) -> None:
        from review_sensei_github.v6_fresh_analysis import decision_scoping

        # The v2 size error has the same message, but no legacy diagnostic.
        error = rse.ReviewInputError("decision receipt exceeds its byte bound")
        with mock.patch.object(
            decision_scoping, "build_result_with_legacy_diagnostics", side_effect=error
        ) as build_result_mock:
            with self.assertRaises(rse.ReviewInputError) as raised:
                fa._merge_batch_results(
                    (_r("Reviewed", ()),),
                    provider_name=_P,
                    model_name=_M,
                    has_unsupported=False,
                )
        build_result_mock.assert_called_once()
        self.assertIsNone(build_result_mock.call_args.args[0])
        self.assertIs(raised.exception, error)

        # Unrelated ReviewInputError with a non-None merged receipt also re-raises.
        other_error = rse.ReviewInputError("unexpected receipt validation error")
        batch_comment = _c("src/a.py", "Check", eff=False)
        with mock.patch.object(
            decision_scoping,
            "build_result_with_legacy_diagnostics",
            side_effect=other_error,
        ) as other_build:
            with self.assertRaises(rse.ReviewInputError) as other_raised:
                fa._merge_batch_results(
                    (
                        _r(
                            "Reviewed",
                            (batch_comment,),
                            decision_pass=ff._sample_decision_pass(
                                comments=(batch_comment,)
                            ),
                        ),
                    ),
                    provider_name=_P,
                    model_name=_M,
                    has_unsupported=False,
                )
        other_build.assert_called_once()
        self.assertIsNotNone(other_build.call_args.args[0])
        self.assertIs(other_raised.exception, other_error)

    def test_oversize_legacy_decision_merge_preserves_findings_and_capacity_hold(
        self,
    ) -> None:
        from review_sensei_github.v6_post_delivery import (
            _reconstruct_review_envelope_details,
        )

        # The 222 findings fit the selection limit; each individual legacy
        # receipt fits too. Only the merged Decision receipt is too large.
        comments = tuple(_c(f"file{i}.py", f"Note {i}", eff=False) for i in range(222))
        batches = tuple(
            _r(
                "Reviewed",
                group,
                decision_pass=ff._sample_decision_pass(comments=group),
            )
            for group in (comments[:111], comments[111:])
        )
        originals = [batch.content_digest() for batch in batches]
        options: dict[str, Any] = dict(
            provider_name=_P, model_name=_M, has_unsupported=False
        )
        merged = fa._merge_batch_results(batches, **options)
        self.assertEqual([batch.content_digest() for batch in batches], originals)
        self.assertIn("Decision receipt", merged.summary)
        payload, _ = fa._review_result_to_unresolved_payload(
            merged, diff_sha256="a" * 64
        )
        restored, has_envelope, _, _ = _reconstruct_review_envelope_details(payload)
        self.assertTrue(has_envelope)
        self.assertEqual(restored.content_digest(), merged.content_digest())
        for result in (merged, restored):
            self.assertEqual(result.comments, comments)
            self.assertIsNone(result.decision_pass)
            self.assertEqual(result.review_status, "partial")
            self.assertEqual(result.persistence_status, "capacity-exceeded")
            self.assertEqual(result.coverage_mode, "full")
            self.assertEqual(result.evidence_policy, "legacy")
            facts = ap.approval_facts_from_result(
                result, enabled=True, app_authored=False, has_open_review_threads=False
            )
            self.assertFalse(
                ap.evaluate_approval_facts(
                    facts, coverage_uncertainty_accepted=True
                ).approved
            )
        small = fa._merge_batch_results(batches[:1], **options)
        self.assertEqual(small.decision_pass, batches[0].decision_pass)
        self.assertEqual(small.review_status, "complete")
        self.assertIsNone(small.persistence_status)

    def test_large_pr_rename_pairing_gating_and_errors(self) -> None:
        eq = self.assertEqual
        cmp_t = [
            {"filename": f"pl/p_{i:03d}.py", "status": "modified"} for i in range(300)
        ]
        ren = [
            {
                "filename": f"new_d/m_{i:03d}.py",
                "previous_filename": f"old_d/m_{i:03d}.py",
                "status": "renamed",
            }
            for i in range(3)
        ]
        pf = ren + [
            {"filename": f"pl/p_{i:03d}.py", "status": "modified"} for i in range(305)
        ]
        tr = _Tr(cmp_t, pf, edited=3)
        b, h = tr.pr_base_sha, tr.pr_head_sha
        inv = {r["path"]: r for r in _prep(tr, h).inventory}
        eq((tr.pf, inv["new_d/m_000.py"]["status"]), (4, "renamed"))
        self.assertNotIn("old_d/m_000.py", inv)
        df = _reassess(tr, b, h, ("new_d/m_001.py",))["new_d/m_001.py"]
        self.assertIn("diff --git a/old_d/m_001.py b/new_d/m_001.py", df)
        eq(
            _hints(_Tr(cmp_t, pf[:5], edited=3, heads=["f" * 40]), b, h).status,
            "ref_mismatch",
        )

        err_tr = _Tr(cmp_t, [], edited=3, err=(500, {"message": "err"}))
        with self.assertRaises(rse.ReviewInputError) as exc:
            _reassess(err_tr, b, h, ("new_d/m_000.py",))
        eq(exc.exception.diagnostic, "v6_github_response_status")
        with self.assertLogs("review_sensei_github.v6_large_pr_merge", level="WARNING"):
            deg = _prep(err_tr, h)
        eq({r["path"]: r["status"] for r in deg.inventory}["new_d/m_000.py"], "added")

        tr2 = _Tr(cmp_t, [])
        _prep(tr2, tr2.pr_head_sha)
        eq(tr2.pf, 0)

    def test_pr_files_validation_and_live_ref_fencing(self) -> None:
        b, h, m = "a" * 40, "b" * 40, lpm._live_pr_refs_match
        kw = _rkw(b, h)
        self.assertFalse(
            m(read_client=_cli(_seq([])), **{**kw, "expected_base_sha": "bad"})
        )
        for st, body in (
            (404, {}),
            (200, {"head": {"sha": "bad"}, "base": {"sha": b}}),
        ):
            self.assertFalse(m(read_client=_cli(_seq([(st, {}, body)])), **kw))
        bads: Any = [
            {"x": 1},
            ["x"],
            [{"filename": ""}],
            [{"filename": "a.py"}, {"filename": "a.py"}],
            [{"filename": "bad_\ud800.py"}],
        ]
        for bad in bads:
            res = _hints(_seq([(200, {}, bad)]), b, h)
            self.assertEqual(
                (res.status, res.diagnostic),
                ("unavailable", "v6_invalid_pagination_body"),
            )
        self.assertEqual(
            _hints(_seq([]), b, h, pr=0).diagnostic, "v6_pr_metadata_invalid"
        )

    def test_bounded_summary_and_merge_limits_contracts(self) -> None:
        eq, le, bms = self.assertEqual, self.assertLessEqual, lpm.bound_merged_summary
        mb, sel_fn = fa._merge_batch_results, lpm.select_bounded_merge_entries
        mk: dict[str, Any] = {
            "provider_name": _P,
            "model_name": _M,
            "has_unsupported": False,
        }
        eq(lpm.utf8_prefix("é" * 5, 3), "é")
        eq(bms(["abc"], max_bytes=0), "")
        eq(bms(["One"], max_bytes=64), "One")
        le(len(bms(["S"], max_bytes=10, capacity_note="LONG").encode()), 10)
        bnd = bms(
            [f"B{i}: " + ("é" * 200) for i in range(6)],
            max_bytes=512,
            capacity_note="CAP",
        )
        self.assertTrue(len(bnd.encode()) <= 512 and "CAP" in bnd)
        le(len(bms(["A" * 500, "B" * 500], max_bytes=32).encode()), 32)

        def _adv(i: int) -> rsm.ReviewResult:
            c = _c(f"a_{i}.py", f"N{i}", eff=False)
            lp = rsm.LearningProposal(f"R{i}", "M.", (c.path,), f"Enf {i}.")
            return _r(
                f"Sum {i} " + ("X" * 180),
                (c,),
                learning_proposals=(lp,),
                review_verdict=_v((c,)),
            )

        m_adv = mb(tuple(_adv(i) for i in range(255)), **mk)
        eq(
            (m_adv.review_status, len(m_adv.comments), len(m_adv.learning_proposals)),
            ("complete", 250, 100),
        )
        eq(
            ck.check_outcome_for_result(m_adv, policy="auto-approve").conclusion,
            "success",
        )

        tight = rsv.ReviewLimits(max_comments=3)
        ps = ("p0.py", "p1.py", "p2.py", "p3.py")
        blk = [
            tuple(
                _c(ps[2 * i + j], f"B{i}{j}", blk=True, sev="high", eff=True)
                for j in range(2)
            )
            for i in range(2)
        ]
        pair = tuple(
            _r(f"B{i}", blk[i], decision_pass=ff._sample_decision_pass(comments=blk[i]))
            for i in range(2)
        )
        m_blk = mb(pair, **mk, limits=tight)
        out = ck.check_outcome_for_result(m_blk, policy="auto-approve")
        eq(
            (m_blk.persistence_status, m_blk.review_status),
            ("capacity-exceeded", "partial"),
        )
        self.assertTrue(
            out.conclusion != "success" and "capacity exceeded" in out.title.lower()
        )
        facts = ap.approval_facts_from_result(m_blk, enabled=True, app_authored=True)
        self.assertFalse(ap.evaluate_approval_facts(facts).approved)

        bs = tuple(
            NS(
                batch_id=f"b{i}",
                paths=ps[2 * i : 2 * i + 2],
                alias_paths=(),
                diff_text="",
            )
            for i in range(2)
        )
        ctx = NS(
            planned_batches=bs,
            inventory=tuple({"path": p} for p in ps),
            changed_lines={p: frozenset({1}) for p in ps},
            deleted_lines={},
            **mk,
            review_quality="high-signal",
            review_mode="auto-approve",
            service=None,
        )
        pd = rcv.resolve_review_convergence_policy(quality="high-signal").digest()
        vr = tuple(
            replace(r, review_verdict=_v(r.comments, blk=True, pd=pd)) for r in pair
        )
        eq(
            fa._merge_and_admit_batch_results(ctx, vr, limits=tight).persistence_status,
            "capacity-exceeded",
        )

        FLR = rsm.FindingLifecycleRecord
        carry = tuple(FLR(ow.canonical_sha256({"c": i}), "fixed") for i in range(5))
        kept = tuple(_c(f"k{i}.py", f"K{i}", blk=True, sev="high") for i in range(3))
        kl = tuple(
            FLR(rctx.finding_lifecycle_for_comment(c).fingerprint, "new") for c in kept
        )
        rs = (
            _r("B0", (kept[0],), finding_lifecycles=(*carry, kl[0])),
            _r("B1", kept[1:], finding_lifecycles=kl[1:]),
        )
        sel = sel_fn(rs, limits=tight, has_unsupported=False)
        eq({x.fingerprint for x in sel.merged_lifecycles}, {x.fingerprint for x in kl})

        z: Any = ()
        bad: Any = NS(
            summary="B",
            comments=z,
            learning_proposals=z,
            finding_lifecycles=z,
            review_status="complete",
            decision_pass={"schema_version": "2.0", "candidates": ["x"]},
        )
        with self.assertRaises(fa.V6FreshAnalysisError) as v2e:
            mb((bad,), **mk)
        eq(v2e.exception.diagnostic, "v6_batch_decision_inventory_conflict")

        v2c = _c("v2.py", "V2", eff=False)
        dp0 = ff._sample_decision_pass(
            comments=(v2c,), summary="V2", status="incomplete"
        )
        c0 = dict(dp0["candidates"][0])
        rde.initialize_exception_record(c0, v2c)
        dp = {
            **dp0,
            "schema_version": "2.0",
            "head_sha": "b" * 40,
            "primary_complete": True,
            "evidence_fetch_calls": 0,
            "evidence_fetch_bytes": 0,
            "unprocessed_reasons": {dd.DecisionReason.UNKNOWN.value: 1},
            "candidates": [c0],
        }
        mx = (
            _r("L", (_c("l.py", "L"),)),
            _r("V2", (v2c,), st="partial", decision_pass=dp),
        )
        eq(
            sel_fn(
                mx, limits=rsv.ReviewLimits(max_comments=1), has_unsupported=False
            ).merged_comments,
            (v2c,),
        )

    def test_pilot_runner_mutation_bound_scales_with_adopted_count(self) -> None:
        bounds: list[int] = []
        h, T = ow.HEAD_A, ow._ScriptedTransport
        pr = ow._SimulatedPRSurface(head_sha=h)
        st = ow._SimulatedCoordinatorStore(pr=pr, clock=_clk)
        coord = ow.V6CoordinatorClient(
            base_url="https://c.invalid",
            oidc_token_provider=lambda: "t",
            opener=st.opener,
            clock=_clk,
        )
        w = ow.WriteIntentRecord(
            "i", "p", 1, h, "pr_review_publish", "b" * 64, "c" * 64, 1, "/r"
        )
        runner = ow.V6PilotRunner(
            coordinator=coord,
            workflow_token_transport=T(pr.handle_wf),
            app_transport_factory=lambda _g: T(pr.handle_app),
            clock=_clk,
        )
        cfg = ow.V6PilotRunConfig(
            ow.OWNER,
            ow.REPO,
            ow.REPO_ID,
            ow.PR_NUMBER,
            h,
            "op-0",
            expected_app_id=ow.APP_ID,
            expected_bot_login=ow.BOT_LOGIN,
            expected_bot_user_id=ow.BOT_USER_ID,
        )
        for ad, op, exp in (((), "op-0", 512), (((w, 1), (w, 2), (w, 3)), "op-3", 518)):
            if op == "op-3":
                (
                    st.pr,
                    st.state,
                    st.token_cleared,
                    st.generation,
                    st.lease_epoch,
                    st.owner_head_sha,
                ) = None, "RECONCILING", True, 1, 1, h
            with mock.patch(
                "review_sensei_github.v6_pilot_runner.V6RecoveryEngine",
                side_effect=_eng(st, bounds, ad),
            ):
                runner.run(replace(cfg, operation_id=op))
            self.assertEqual(bounds[-1], exp)

    def test_v12_decision_merge_over_64kb_preserves_decision_pass_and_settlement(
        self,
    ) -> None:
        from review_sensei_github.v6_legacy_settlement import (
            project_legacy_settlement,
        )

        from review_sensei.human_assessment import finding_instance_fingerprint
        from review_sensei.review_decision_receipt import (
            LEGACY_COMPLETENESS_SCHEMA,
            MAX_RECEIPT_BYTES,
            canonical_decision_receipt,
            with_legacy_completeness,
        )

        head_sha = "a" * 40
        # 240 findings across batches mirrors PR #732: exceeds the legacy 64 KiB
        # v1.0/v1.1 cap when encoded as v1.2, yet fits max_comments=250 & max_result_bytes.
        comments = tuple(
            rsm.ReviewComment(
                path=f"src/module_{i}.py",
                line=10 + i,
                side="RIGHT",
                body=f"Verify behavior on removal slice {i} with detailed context.",
                severity="medium",
                category="correctness",
                effective_blocking=False,
                needs_human=False,
            )
            for i in range(240)
        )
        batch_a_comments = comments[:120]
        batch_b_comments = comments[120:]

        def _v12_dp(group: tuple[rsm.ReviewComment, ...]) -> dict[str, object]:
            raw = ff._sample_decision_pass(comments=group, action="human_review")
            raw["status"] = "incomplete"
            return with_legacy_completeness(
                raw,
                head_sha=head_sha,
                primary_complete=True,
                claims=[finding_instance_fingerprint(c) for c in group],
            )

        merged = fa._merge_batch_results(
            (
                _r(
                    "Batch 1",
                    batch_a_comments,
                    st="partial",
                    decision_pass=_v12_dp(batch_a_comments),
                ),
                _r(
                    "Batch 2",
                    batch_b_comments,
                    st="partial",
                    decision_pass=_v12_dp(batch_b_comments),
                ),
            ),
            provider_name=_P,
            model_name=_M,
            has_unsupported=False,
        )
        self.assertIsNone(merged.persistence_status)
        self.assertEqual(merged.review_status, "partial")
        self.assertIsNotNone(merged.decision_pass)
        assert merged.decision_pass is not None
        self.assertEqual(
            merged.decision_pass["schema_version"], LEGACY_COMPLETENESS_SCHEMA
        )
        self.assertGreater(
            len(str(merged.decision_pass).encode("utf-8")), MAX_RECEIPT_BYTES
        )
        validated = canonical_decision_receipt(merged.decision_pass)
        self.assertEqual(len(validated["candidate_claims"]), 240)

        accepted = frozenset(finding_instance_fingerprint(c) for c in comments)
        settled = project_legacy_settlement(
            merged,
            authenticated=True,
            head_sha=head_sha,
            accepted_instances=accepted,
            has_carried_obligation=False,
        )
        self.assertEqual(settled.review_status, "complete")


if __name__ == "__main__":
    unittest.main()
