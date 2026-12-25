"""Hosted v6 sanitization tests confirming secrets/PII never leave v6 runners."""

from __future__ import annotations

import json
from types import SimpleNamespace

from review_sensei_github.v6_finding_equivalence import assess_associations
from review_sensei_github.v6_finding_history import PriorFinding
from review_sensei_github.v6_prior_finding_verification import (
    verify_carried_forward_prior_findings,
)
from review_sensei_github.v6_reply_reassessment import (
    V6PendingFinding,
    V6ReassessmentContext,
    reassess_v6_human_reply,
)

from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.models import (
    ProviderRequest,
    ProviderResponse,
    ReviewComment,
    ReviewResult,
)
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.review_decision_contract import (
    ReviewDecisionAnswer,
    ReviewDecisionRequest,
    ReviewDecisionResponse,
)
from review_sensei.sanitization import sanitization_scope

SYNTH_GH_TOKEN = "ghp_0123456789abcdef0123456789abcdef0123"
SYNTH_EMAIL = "hosted.user@synthetic.example"
SYNTH_SSN = "123-45-6789"


class _RecordingPrimary:
    name = "fake-primary"
    model = "fake-model"

    def __init__(self, reply: str) -> None:
        self.prompts: list[str] = []
        self._reply = reply

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.prompts.append(request.prompt)
        return ProviderResponse(text=self._reply, provider=self.name, model=self.model)


class _RecordingDecision:
    name = "fake-decision"
    model = "other-decision-model"

    def __init__(self) -> None:
        self.states: list[str] = []

    def evaluate(
        self, request: ReviewDecisionRequest, execution: object
    ) -> ReviewDecisionResponse:
        self.states.append(request.state)
        execution._reserve(request.state, decision_api=True)  # type: ignore[attr-defined]
        return ReviewDecisionResponse(
            request_sha256=request.digest(),
            provider=request.provider,
            requested_model=request.model,
            actual_model=request.model,
            answers=tuple(
                ReviewDecisionAnswer(name=q.name, choice=q.choices[0])
                for q in request.questions
            ),
        )


def _assert_clean(text: str) -> None:
    for needle in (SYNTH_GH_TOKEN, SYNTH_EMAIL, SYNTH_SSN):
        assert needle not in text


def test_v6_prior_finding_verification_sanitizes_prompt() -> None:
    head = "a" * 40
    prior_head = "b" * 40
    pf = PriorFinding(
        fingerprint="1" * 64,
        path="app.py",
        line=1,
        side="RIGHT",
        body=f"Secret exposed for {SYNTH_EMAIL}: {SYNTH_GH_TOKEN}",
        thread_id="thread-1",
    )
    provider = _RecordingPrimary(reply=json.dumps({"assessments": []}))
    merged = ReviewResult(
        summary="ok",
        comments=(),
        provider=provider.name,
        review_status="complete",
    )
    diff = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1 +1 @@\n"
        f"-x = '{SYNTH_GH_TOKEN}'\n"
        f"+x = '{SYNTH_SSN}'\n"
    )
    verify_carried_forward_prior_findings(
        head_sha=head,
        prior_head_sha=prior_head,
        prior_findings=[pf],
        merged_result=merged,
        incremental_changed_paths=["app.py"],
        incremental_diff_text=diff,
        provider=provider,
        remaining_provider_calls=1,
        timeout_seconds=30.0,
    )
    assert provider.prompts
    for prompt in provider.prompts:
        _assert_clean(prompt)


def test_v6_finding_equivalence_sanitizes_decision_state() -> None:
    head = "a" * 40
    dec_provider = _RecordingDecision()
    settings = DecisionConfiguration(
        enabled=True,
        provider=dec_provider.name,
        model=dec_provider.model,
        base_url="https://example.invalid/decision",
        allow_remote=True,
        api_key_env="FAKE_DECISION_KEY",
    )
    comment = ReviewComment(
        path="app.py",
        line=1,
        side="RIGHT",
        severity="high",
        body=f"Leaked {SYNTH_GH_TOKEN} for {SYNTH_EMAIL}",
    )
    result = ReviewResult(
        summary="ok",
        comments=(comment,),
        provider="fake-primary",
        review_status="complete",
    )
    pf = PriorFinding(
        fingerprint="2" * 64,
        path="app.py",
        line=1,
        side="RIGHT",
        body=f"Prior leak {SYNTH_SSN}",
        thread_id="t-1",
    )
    context = SimpleNamespace(
        owner="owner",
        repo="repo",
        pull_request=1,
        head_sha=head,
        prior_findings=(pf,),
        planned_batches=(
            SimpleNamespace(
                paths=("app.py",),
                diff_text=(
                    "diff --git a/app.py b/app.py\n"
                    "--- a/app.py\n"
                    "+++ b/app.py\n"
                    "@@ -1 +1 @@\n"
                    "-pass\n"
                    f"+x = '{SYNTH_GH_TOKEN}'\n"
                ),
            ),
        ),
        exception_eligible=False,
        has_unsupported=False,
        request_window_bytes=None,
        model_name="primary-model",
        service=SimpleNamespace(
            decision_configuration=settings,
            decision_provider=dec_provider,
            budget=ResourceBudget.create(),
        ),
    )
    assess_associations(
        context,  # type: ignore[arg-type]
        result,
        {},
        remaining_calls=2,
        timeout_seconds=30.0,
    )
    assert dec_provider.states
    for state in dec_provider.states:
        _assert_clean(state)


def test_v6_reply_reassessment_sanitizes_and_preserves_head_sha() -> None:
    head = "c" * 40
    base = "d" * 40
    fp = "3" * 64
    pending = V6PendingFinding(
        fingerprint=fp,
        path="app.py",
        line=1,
        side="RIGHT",
        body=f"Check {SYNTH_EMAIL} token {SYNTH_GH_TOKEN}",
    )
    provider = _RecordingPrimary(
        reply=json.dumps(
            {
                "body": "checked",
                "assessments": [
                    {
                        "fingerprint": fp,
                        "status": "unresolved",
                        "rationale": "still open",
                    }
                ],
            }
        )
    )
    context = V6ReassessmentContext(
        head_sha=head,
        base_sha=base,
        pending_findings=(pending,),
        file_diffs={"app.py": f"@@ -1 +1 @@\n+token = '{SYNTH_GH_TOKEN}'\n"},
        human_reply=f"Asked {SYNTH_EMAIL} with SSN {SYNTH_SSN}",
    )
    with sanitization_scope(task_id=f"v6-test:{head}", surface="reassessment"):
        outcome = reassess_v6_human_reply(
            provider=provider,
            context=context,
            tracker=ResourceBudgetTracker(ResourceBudget.create()),
        )
    assert outcome.head_sha == head
    assert provider.prompts
    for prompt in provider.prompts:
        _assert_clean(prompt)
