"""Installed-wheel contract test for local fail-closed sanitization."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from packaging_guard import assert_distribution_import  # noqa: E402

assert_distribution_import()

from review_sensei.models import ProviderRequest, ProviderResponse  # noqa: E402
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker  # noqa: E402
from review_sensei.request_packing import dispatch_primary  # noqa: E402
from review_sensei.sanitization import (  # noqa: E402
    DEFAULT_SANITIZER_POLICY,
    SANITIZER_VERSION,
    STAGE_RECEIPT_SCHEMA,
    build_stage_receipt,
    project_stage_input,
    sanitization_scope,
    sanitize_text,
)

# Reviewed deterministic process-local construction; runtime wrappers stay intact.
INSTALLED_SUITE_HOOK_CONTRACT = ("reproducible-module-local-v1", ())


class _WheelCaptureProvider:
    name = "wheel-capture"
    model = "wheel-model"

    def __init__(self) -> None:
        self.prompts: list[str] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.prompts.append(request.prompt)
        return ProviderResponse(text="ok", provider=self.name, model=self.model)


def test_installed_wheel_sanitizes_before_dispatch_and_projects_receipts() -> None:
    secret = "ghp_0123456789abcdef0123456789abcdef0123"
    email = "wheel.user@synthetic.example"
    clean, prov = sanitize_text(
        f"token={secret} email={email}", surface="primary_review"
    )
    assert secret not in clean
    assert email not in clean
    assert prov.sanitizer_version == SANITIZER_VERSION
    assert prov.policy_id == DEFAULT_SANITIZER_POLICY

    provider = _WheelCaptureProvider()
    with sanitization_scope(task_id="wheel-task", surface="primary_review"):
        dispatch_primary(
            provider,
            ProviderRequest(prompt=f"diff: +{secret}\n+{email}"),
            ResourceBudgetTracker(ResourceBudget.create()),
        )
    assert len(provider.prompts) == 1
    assert secret not in provider.prompts[0]
    assert email not in provider.prompts[0]

    env, env_prov = project_stage_input(
        stage="primary_review",
        subject={"repository": "owner/repo"},
        payload={"diff": f"+{secret}", "drop_me": "sentinel"},
        allowed_fields=frozenset({"diff"}),
        surface="primary_review",
    )
    assert "drop_me" not in env["payload"]
    assert secret not in env["payload"]["diff"]
    receipt = build_stage_receipt(
        stage="primary_review",
        operation_id="op-wheel",
        attempt_id="att-wheel",
        requested_route={"provider": "wheel-capture", "model": "wheel-model"},
        observed_route=None,
        method_version="m1",
        prompt_version="p1",
        input_digest=env["request_digest"],
        output_digest=None,
        predecessor_digests=(),
        provenance=env_prov,
        calls=1,
        usage=None,
        cost=None,
        status="completed",
        limitations=(),
    )
    assert receipt["schema"] == STAGE_RECEIPT_SCHEMA
    assert receipt["requested_route"] == "wheel-capture:wheel-model"
    assert receipt["observed_route"] == "unknown"
    assert receipt["usage"] is None
    from review_sensei.schemas import validate_public_document

    validate_public_document(receipt, "stage-receipt-1.0")
