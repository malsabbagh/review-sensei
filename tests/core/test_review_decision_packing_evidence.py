"""Core exact-evidence packing, wire-size metering, and boundary tests across adapters."""

from __future__ import annotations

import json
import unittest
from dataclasses import replace

from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_diagnostics import DecisionReason, DecisionUnavailable
from review_sensei.decision_provider import canonical, digest
from review_sensei.errors import ReviewInputError
from review_sensei.models import (
    ProviderRequest,
    ProviderResponse,
    ReviewComment,
    ReviewRequest,
    ReviewResult,
)
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.providers.decision import (
    OllamaCloudDecisionProvider,
    OllamaDecisionProvider,
    OpenAIDecisionProvider,
    OpenRouterDecisionProvider,
)
from review_sensei.providers.gemini_decision import GeminiDecisionProvider
from review_sensei.review_decision import (
    build_authenticated_packets,
    build_decision_context,
    measure_decision_request,
    run_decisions,
)
from review_sensei.review_decision_contract import (
    MAX_PACKET_BYTES,
    ReviewDecisionAnswer,
    ReviewDecisionQuestion,
    ReviewDecisionRequest,
    ReviewDecisionResponse,
)


class _AdapterHarness:
    """Wraps a real adapter's wire serializer offline with recorded fake responses."""

    def __init__(self, inner):
        self.inner = inner
        self.name = inner.name
        self.model = inner.model
        self.recorded_wire: list[str] = []
        self.recorded_requests: list[ReviewDecisionRequest] = []

    def serialize_request(self, request: ReviewDecisionRequest) -> str:
        return self.inner.serialize_request(request)

    def evaluate(
        self, request: ReviewDecisionRequest, execution
    ) -> ReviewDecisionResponse:
        raw_wire = self.serialize_request(request)
        self.recorded_wire.append(raw_wire)
        self.recorded_requests.append(request)

        def _send(_timeout: float, _maximum: int) -> str:
            return '{"ok": true}'

        execution.execute(raw_wire, _send)
        answers = tuple(
            ReviewDecisionAnswer(
                q.name,
                (
                    "continue"
                    if q.name.endswith("_next")
                    else "supported"
                    if q.name.endswith("_evidence")
                    else "different_concern"
                    if q.name.endswith("_duplicate")
                    else "behavioral_defect"
                ),
            )
            for q in request.questions
        )
        return ReviewDecisionResponse(
            request.digest(),
            self.name,
            self.model,
            self.model,
            answers,
            actual_provider=None
            if self.name in {"ollama", "gemini", "cloud-ollama", "openai"}
            else "deepinfra/fp8",
            input_tokens=120,
            output_tokens=16,
        )


class _DummyReviewProvider:
    name = "cloud-ollama"
    model = "deepseek-v4.1-flash:cloud"
    allow_model_override = True

    def __init__(self, verification_outcome: str = "supported") -> None:
        self.verification_outcome = verification_outcome
        self.calls = 0

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls += 1
        payload = json.loads(request.prompt)
        return ProviderResponse(
            text=canonical(
                {
                    c["candidate_id"]: {
                        "outcome": self.verification_outcome,
                        "evidence_sha256": [
                            e if isinstance(e, str) else e["sha256"]
                            for e in c["evidence"][:1]
                        ],
                    }
                    for c in payload["candidates"]
                }
            ),
            provider=self.name,
            model=self.model,
        )


def _real_adapters() -> list[tuple[str, DecisionConfiguration, object]]:
    cfgs = [
        DecisionConfiguration(
            enabled=True,
            provider="cloud-ollama",
            model="clef",
            allow_remote=True,
            api_key_env="OLLAMA_API_KEY",
        ),
        DecisionConfiguration(
            enabled=True,
            provider="openrouter",
            model="clef",
            allow_remote=True,
            api_key_env="OPENROUTER_API_KEY",
            upstream_provider="deepinfra/fp8",
        ),
        DecisionConfiguration(
            enabled=True,
            provider="openai",
            model="gpt-5-mini",
            allow_remote=True,
            api_key_env="OPENAI_API_KEY",
        ),
        DecisionConfiguration(
            enabled=True,
            provider="gemini",
            model="gemini-2.5-flash",
            allow_remote=True,
            api_key_env="GEMINI_API_KEY",
        ),
        DecisionConfiguration(
            enabled=True,
            provider="ollama",
            model="qwen2.5:14b",
        ),
    ]
    instances = [
        OllamaCloudDecisionProvider(cfgs[0], key="offline-key"),
        OpenRouterDecisionProvider(cfgs[1], key="offline-key"),
        OpenAIDecisionProvider(cfgs[2], key="offline-key"),
        GeminiDecisionProvider(cfgs[3], key="offline-key"),
        OllamaDecisionProvider(cfgs[4]),
    ]
    return [
        (cfg.provider or "", cfg, inst)
        for cfg, inst in zip(cfgs, instances, strict=True)
    ]


class ReviewDecisionPackingEvidenceTests(unittest.TestCase):
    def test_default_request_bound_remains_16384_for_non_triage_callers(self) -> None:
        self.assertEqual(MAX_PACKET_BYTES, 16_384)
        q = (
            ReviewDecisionQuestion(
                "same",
                "pair",
                "Compare pair.",
                ("same", "distinct_operations", "uncertain"),
            ),
        )
        ok_state = canonical({"k": "a" * (MAX_PACKET_BYTES - len('{"k":""}'))})
        self.assertEqual(len(ok_state.encode("utf-8")), MAX_PACKET_BYTES)
        req_ok = ReviewDecisionRequest(ok_state, q, "ollama", "decision-v1")
        self.assertEqual(len(req_ok.state.encode("utf-8")), MAX_PACKET_BYTES)

        too_big = canonical({"k": "a" * (MAX_PACKET_BYTES + 1 - len('{"k":""}'))})
        self.assertEqual(len(too_big.encode("utf-8")), MAX_PACKET_BYTES + 1)
        with self.assertRaises(ReviewInputError):
            ReviewDecisionRequest(too_big, q, "ollama", "decision-v1")

    def test_measure_separate_evidence_state_and_wire_bytes_across_all_adapters(
        self,
    ) -> None:
        # 22 KiB file hunk shared by 3 FILE-level candidates, reproducing shared dedup shape.
        hunks = [
            f"@@ -{i * 20 + 1},5 +{i * 20 + 1},12 @@ fn_{i}()\n"
            + "\n".join(
                f'+  const item_{i}_{j} = "value_{i}_{j}_' + ("x" * 60) + '";'
                for j in range(15)
            )
            for i in range(18)
        ]
        path = "deploy/cloudflare/src/v6-pr-coordinator.ts"
        comments = [
            ReviewComment(
                path=path,
                line=None,
                side="FILE",
                body=f"File issue {idx}.",
                blocking=True,
            )
            for idx in range(3)
        ]
        packets, withheld = build_authenticated_packets(
            [(f"c{idx:04d}", c, hunks) for idx, c in enumerate(comments)]
        )
        self.assertEqual(withheld, {})
        ctx = build_decision_context(
            repository="malsabbagh/review-sensei",
            base_sha="a" * 40,
            head_sha="b" * 40,
            diff_sha256="c" * 64,
            comments=comments,
        )
        raw_ev_bytes = sum(len(h.encode("utf-8")) for h in hunks)
        wire_by_provider: dict[str, int] = {}
        state_sizes: set[int] = set()
        for name, _cfg, adapter in _real_adapters():
            m = measure_decision_request(packets, ctx, adapter)
            self.assertEqual(m.evidence_bytes, raw_ev_bytes)
            self.assertGreater(m.state_bytes, MAX_PACKET_BYTES)
            assert m.wire_bytes is not None
            self.assertGreater(m.wire_bytes, m.state_bytes)
            state_sizes.add(m.state_bytes)
            wire_by_provider[name] = m.wire_bytes
        self.assertEqual(len(state_sizes), 1)
        # Escaped string wrappers on ollama/gemini produce strictly larger wire bodies than JSON-native routes.
        self.assertLess(wire_by_provider["cloud-ollama"], wire_by_provider["gemini"])
        self.assertLess(wire_by_provider["gemini"], wire_by_provider["ollama"])

    def test_route_limit_one_byte_boundary_and_adapter_framing_enforced(self) -> None:
        hunk = "@@ -1 +1 @@\n-old\n+" + ("a\\" * 22_000) + "\n"
        diff = f"diff --git a/src/mod.py b/src/mod.py\n--- a/src/mod.py\n+++ b/src/mod.py\n{hunk}"
        c0 = ReviewComment(
            path="src/mod.py",
            line=1,
            side="RIGHT",
            body="Check escaping.",
            blocking=True,
        )
        req = ReviewRequest(
            diff=diff,
            repository="o/r",
            pull_request_number=1,
            base_sha="a" * 40,
            head_sha="b" * 40,
            model="deepseek-v4.1-flash:cloud",
        )
        res = ReviewResult("Summary", (c0,), "cloud-ollama", review_status="complete")
        packets, withheld = build_authenticated_packets([("c0000", c0, [hunk])])
        self.assertEqual(withheld, {})
        ctx = build_decision_context(
            repository="o/r",
            base_sha="a" * 40,
            head_sha="b" * 40,
            diff_sha256=digest(diff),
            comments=(c0,),
        )

        # Measure exact wire bytes for cloud-ollama vs ollama on this backslash-heavy hunk.
        adapters = dict((name, (cfg, adp)) for name, cfg, adp in _real_adapters())
        clef_cfg, clef_adp = adapters["cloud-ollama"]
        loc_cfg, loc_adp = adapters["ollama"]
        m_clef = measure_decision_request(packets, ctx, clef_adp)
        m_loc = measure_decision_request(packets, ctx, loc_adp)
        assert m_clef.wire_bytes is not None and m_loc.wire_bytes is not None
        self.assertGreater(m_loc.wire_bytes, m_clef.wire_bytes)

        # Only an explicit Decision allowance can admit this larger exact state.
        self.assertGreater(m_clef.state_bytes, 65_536)
        self.assertLess(m_clef.state_bytes, m_clef.wire_bytes - 1)
        budget = ResourceBudget.create(max_provider_calls=8, max_prompt_bytes=262_144)
        default = _AdapterHarness(clef_adp)
        held = run_decisions(
            req,
            res,
            provider=default,
            review_provider=_DummyReviewProvider(),
            settings=clef_cfg,
            tracker=ResourceBudgetTracker(budget),
        )
        self.assertEqual(
            held.decision_pass["unprocessed_reasons"], {"packet_too_large": 1}
        )
        self.assertEqual(default.recorded_wire, [])

        # The full serialized request fits exactly at the opted-in limit.
        h_clef = _AdapterHarness(clef_adp)
        out_fit = run_decisions(
            req,
            res,
            provider=h_clef,
            review_provider=_DummyReviewProvider(),
            settings=replace(clef_cfg, max_input_bytes=m_clef.wire_bytes),
            tracker=ResourceBudgetTracker(budget),
        )
        self.assertEqual(out_fit.decision_pass["calls"], 1)
        [wire] = h_clef.recorded_wire
        self.assertEqual(len(wire.encode("utf-8")), m_clef.wire_bytes)
        self.assertEqual(out_fit.decision_pass["input_bytes"], m_clef.wire_bytes)
        self.assertEqual(out_fit.decision_pass["candidates"][0]["status"], "assessed")

        # Changing the serialized body after admission cannot replace the
        # original plan with a freshly encoded, differently charged one.
        class Drifting(_AdapterHarness):
            serializations = 0

            def serialize_request(self, request):
                self.serializations += 1
                return super().serialize_request(request) + (
                    " " if self.serializations > 1 else ""
                )

        drift = Drifting(clef_adp)
        mismatched = run_decisions(
            req,
            res,
            provider=drift,
            review_provider=_DummyReviewProvider(),
            settings=replace(clef_cfg, max_input_bytes=m_clef.wire_bytes + 100),
            tracker=ResourceBudgetTracker(budget),
        )
        self.assertEqual(drift.serializations, 2)
        self.assertEqual(mismatched.decision_pass["calls"], 0)
        self.assertNotEqual(
            mismatched.decision_pass["candidates"][0]["status"], "assessed"
        )
        self.assertTrue(mismatched.comments[0].blocks_approval)

        # ...while 1 byte lower holds with packet_too_large without calling provider!
        h_over = _AdapterHarness(clef_adp)
        out_over = run_decisions(
            req,
            res,
            provider=h_over,
            review_provider=_DummyReviewProvider(),
            settings=replace(clef_cfg, max_input_bytes=m_clef.wire_bytes - 1),
            tracker=ResourceBudgetTracker(budget),
        )
        self.assertEqual(out_over.decision_pass["calls"], 0)
        self.assertEqual(
            out_over.decision_pass["unprocessed_reasons"], {"packet_too_large": 1}
        )
        self.assertEqual(h_over.recorded_wire, [])
        self.assertTrue(out_over.comments[0].blocks_approval)

        # Using the exact same ceiling m_clef.wire_bytes, local ollama rejects due to wire escaping > cap!
        h_loc = _AdapterHarness(loc_adp)
        out_loc = run_decisions(
            req,
            res,
            provider=h_loc,
            review_provider=_DummyReviewProvider(),
            settings=replace(loc_cfg, max_input_bytes=m_clef.wire_bytes),
            tracker=ResourceBudgetTracker(budget),
        )
        self.assertEqual(out_loc.decision_pass["calls"], 0)
        self.assertEqual(
            out_loc.decision_pass["unprocessed_reasons"], {"packet_too_large": 1}
        )
        self.assertEqual(h_loc.recorded_wire, [])

    def test_distinguishes_budget_deadline_oversized_and_verifier_abstention(
        self,
    ) -> None:
        diff = (
            "diff --git a/src/shared.py b/src/shared.py\n"
            "--- a/src/shared.py\n+++ b/src/shared.py\n"
            "@@ -1 +1 @@\n-old\n+" + ("q" * 18_500) + "\n"
        )
        c0 = ReviewComment(
            path="src/shared.py", line=1, side="RIGHT", body="First.", blocking=True
        )
        c1 = ReviewComment(
            path="src/shared.py", line=1, side="RIGHT", body="Second.", blocking=True
        )
        req = ReviewRequest(
            diff=diff,
            repository="o/r",
            pull_request_number=2,
            base_sha="a" * 40,
            head_sha="b" * 40,
            model="deepseek-v4.1-flash:cloud",
        )
        res = ReviewResult(
            "Summary", (c0, c1), "cloud-ollama", review_status="complete"
        )
        cfg, adp = next(
            (cfg, adp) for name, cfg, adp in _real_adapters() if name == "cloud-ollama"
        )

        # 1) Expired deadline returns deadline_exceeded with zero calls and blocker intact.
        t_clock = [0.0]

        def _mono() -> float:
            return t_clock[0]

        expired_tracker = ResourceBudgetTracker(
            ResourceBudget.create(max_provider_calls=8, timeout_ms=100), monotonic=_mono
        )
        t_clock[0] = 1.0
        h_dl = _AdapterHarness(adp)
        out_dl = run_decisions(
            req,
            res,
            provider=h_dl,
            review_provider=_DummyReviewProvider(),
            settings=cfg,
            tracker=expired_tracker,
        )
        self.assertEqual(out_dl.decision_pass["calls"], 0)
        self.assertEqual(
            out_dl.decision_pass["unprocessed_reasons"], {"deadline_exceeded": 2}
        )
        self.assertEqual(out_dl.review_status, "partial")
        self.assertTrue(all(c.blocks_approval for c in out_dl.comments))

        # 2) Remaining budget allows c0 singleton, insufficient for pair/c1 -> budget_exhausted on c1 (not packet_too_large).
        singleton_pkt, _ = build_authenticated_packets(
            [("c0000", c0, [diff.split("+++ b/src/shared.py\n", 1)[1]])]
        )
        ctx = build_decision_context(
            repository="o/r",
            base_sha="a" * 40,
            head_sha="b" * 40,
            diff_sha256=digest(diff),
            comments=(c0, c1),
        )
        m_one = measure_decision_request(singleton_pkt, ctx, adp)
        pair_pkt, _ = build_authenticated_packets(
            [
                ("c0000", c0, [diff.split("+++ b/src/shared.py\n", 1)[1]]),
                ("c0001", c1, [diff.split("+++ b/src/shared.py\n", 1)[1]]),
            ]
        )
        m_pair = measure_decision_request(pair_pkt, ctx, adp)
        assert m_one.wire_bytes is not None and m_pair.wire_bytes is not None
        # Allow single request (route_limit=65_536) via settings, cap total_input_limit at m_pair.wire_bytes - 1!
        h_split = _AdapterHarness(adp)
        out_split = run_decisions(
            req,
            res,
            provider=h_split,
            review_provider=_DummyReviewProvider(),
            settings=cfg,
            tracker=ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=8)),
            total_input_limit=m_pair.wire_bytes - 1,
        )
        self.assertEqual(out_split.decision_pass["calls"], 1)
        self.assertEqual(out_split.decision_pass["candidates"][0]["status"], "assessed")
        self.assertEqual(
            out_split.decision_pass["candidates"][1]["status"], "unprocessed"
        )
        self.assertEqual(
            out_split.decision_pass["unprocessed_reasons"], {"budget_exhausted": 1}
        )
        self.assertTrue(all(c.blocks_approval for c in out_split.comments))

        # 3) Explicit insufficient_evidence from verifier stays distinct from pre-dispatch skips and never clears blocker.
        class _NeedVerify(_AdapterHarness):
            def evaluate(self, request, execution):
                raw_wire = self.serialize_request(request)
                self.recorded_wire.append(raw_wire)
                self.recorded_requests.append(request)
                execution.execute(raw_wire, lambda _t, _m: '{"ok": true}')
                answers = tuple(
                    ReviewDecisionAnswer(
                        q.name,
                        "verify_further"
                        if q.name.endswith("_next")
                        else "insufficient_evidence"
                        if q.name.endswith("_evidence")
                        else "different_concern"
                        if q.name.endswith("_duplicate")
                        else "behavioral_defect",
                    )
                    for q in request.questions
                )
                return ReviewDecisionResponse(
                    request.digest(),
                    self.name,
                    self.model,
                    self.model,
                    answers,
                    input_tokens=50,
                    output_tokens=10,
                )

        h_ver = _NeedVerify(adp)
        rev_ver = _DummyReviewProvider(verification_outcome="insufficient_evidence")
        out_ver = run_decisions(
            req,
            res,
            provider=h_ver,
            review_provider=rev_ver,
            settings=cfg,
            tracker=ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=8)),
        )
        self.assertEqual(out_ver.decision_pass["calls"], 2)
        self.assertEqual(out_ver.decision_pass["unprocessed_reasons"], {})
        self.assertTrue(
            all(
                c["status"] == "assessed"
                and c["verification"] == "insufficient_evidence"
                and c["action"] == "human_review"
                for c in out_ver.decision_pass["candidates"]
            )
        )
        self.assertTrue(all(c.blocks_approval for c in out_ver.comments))

    def test_origin_provenance_records_deadline_and_dispatch_state(self) -> None:
        cfg = DecisionConfiguration(
            enabled=True,
            provider="cloud-ollama",
            model="clef",
            allow_remote=True,
            api_key_env="OLLAMA_API_KEY",
            timeout_ms=30_000,
        )
        adp = OllamaCloudDecisionProvider(cfg, key="k")
        diff = (
            "diff --git a/src/a.py b/src/a.py\n"
            "--- a/src/a.py\n+++ b/src/a.py\n"
            "@@ -1,2 +1,3 @@\n x = 1\n+y = 2\n z = 3\n"
            "diff --git a/src/b.py b/src/b.py\n"
            "--- a/src/b.py\n+++ b/src/b.py\n"
            "@@ -1,2 +1,3 @@\n a = 1\n+b = 2\n c = 3\n"
        )
        c_ok = ReviewComment(
            path="src/a.py", line=2, side="RIGHT", body="Valid finding.", blocking=True
        )
        c_fail = ReviewComment(
            path="src/b.py",
            line=None,
            side="FILE",
            body="Split file finding.",
            blocking=True,
        )
        c_skip = ReviewComment(
            path="src/c.py",
            line=None,
            side="FILE",
            body="Missing file.",
            blocking=True,
        )
        res = ReviewResult("Summary.", (c_ok, c_fail, c_skip), "cloud-ollama")
        req = ReviewRequest(
            diff=diff,
            repository="o/r",
            pull_request_number=1,
            base_sha="a" * 40,
            head_sha="b" * 40,
            decision_whole_diff_paths=("src/a.py",),
        )

        # Track wall clock advancing +18s during provider calls; origin deadline stays anchored at start (1_000_000 + 30_000).
        now_ms = [1_000_000]

        class _FailingHarness(_AdapterHarness):
            def evaluate(self, request, execution):
                raw = self.serialize_request(request)
                self.recorded_wire.append(raw)
                self.recorded_requests.append(request)
                now_ms[0] += 18_000
                execution.execute(raw, lambda _t, _m: "{}")
                raise DecisionUnavailable(
                    DecisionReason.UNKNOWN, "simulated paid failure"
                )

        tracker = ResourceBudgetTracker(
            ResourceBudget.create(max_provider_calls=8, timeout_ms=25_000),
            monotonic=lambda: 0.0,
        )
        out = run_decisions(
            req,
            res,
            provider=_FailingHarness(adp),
            review_provider=_DummyReviewProvider(),
            settings=cfg,
            tracker=tracker,
            wall_clock_ms=lambda: now_ms[0],
            outer_deadline_ms=1_020_000,
        )
        prov = out.decision_origin_provenance
        assert prov is not None
        self.assertEqual(prov["absolute_deadline_ms"], 1_020_000)
        self.assertEqual(
            prov["candidates"]["c0000"],
            {"dispatched": True, "reason": "unclassified"},
        )
        # Disjoint c0001 cannot join c0000 above? Here both are small (<16KB) and share batch or batch sequentially.
        self.assertEqual(prov["candidates"]["c0001"]["reason"], "analysis_incomplete")
        self.assertFalse(prov["candidates"]["c0001"]["dispatched"])
        self.assertEqual(
            prov["candidates"]["c0002"],
            {"dispatched": False, "reason": "analysis_incomplete"},
        )
        # Serialization of ReviewResult must never emit runtime-only provenance.
        self.assertNotIn("decision_origin_provenance", out.to_dict())


if __name__ == "__main__":
    unittest.main()
