"""Exercise service construction and durable setup holds through the hosted CLI."""

import os
from copy import deepcopy
from unittest.mock import patch

import pytest
from review_sensei_github import v6_fresh_analysis
from review_sensei_github.v6_recovery_ledger import (
    CompletionReceiptRecord,
    DurableHoldRecord,
    OwnerMarkerRecord,
    WriteIntentRecord,
    extract_v6_record_markers,
)

from review_sensei.errors import ReviewInputError
from review_sensei.service import ReviewService
from tests.github import test_v6_operation_provider_routes as routes


@pytest.mark.parametrize("failure", ["disabled_adapter", "untrusted_detail"])
def test_rejected_service_setup_records_only_a_bounded_hold_before_the_check(failure):
    fixture = routes.InstalledOperationProviderRoutesTest()
    kind = "pull_request"

    def rejected_service(provider, **kwargs):
        if failure == "untrusted_detail":
            raise ReviewInputError(
                "private-fixture-detail", diagnostic="untrusted_diagnostic"
            )
        assert not kwargs["decision_configuration"].enabled
        kwargs["verification_provider"] = provider
        return ReviewService(provider, **kwargs)

    with fixture.fixture(routes.ROUTES[0], kind) as (h, requests):
        plan = fixture.plan(h, kind)
        with (
            patch.dict(os.environ, {"V6_EXPECTED_PLAN_SHA": plan["plan_sha"]}),
            patch.object(
                v6_fresh_analysis, "ReviewService", side_effect=rejected_service
            ) as setup,
        ):
            rc, result = h._invoke_cli(kind, require_published_verdict=True)
        assert setup.call_count == 1
        assert rc == 1 and result["status"] == "hold"
        assert requests == [] and not h.pr.reviews
        assert (
            result["model_calls_started"] == result["operation_model_calls_total"] == 0
        )
        records = [
            record
            for comment in h.pr.comments
            for record in extract_v6_record_markers(comment["body"])
        ]
        assert [type(record) for record in records] == [
            DurableHoldRecord,
            OwnerMarkerRecord,
            WriteIntentRecord,
            CompletionReceiptRecord,
        ]
        hold, owner, intent, receipt = records
        assert hold.reason_code == result["diagnostic"] == "v6_service_setup_rejected"
        assert hold.missing_evidence == ("review_service_configuration",)
        assert hold.slot_key == owner.slot_key
        assert hold.pr_head_sha == owner.pr_head_sha == routes.HEAD_A
        assert hold.operation_id == owner.operation_id
        assert hold.generation == owner.generation == intent.generation
        assert hold.lease_epoch == owner.lease_epoch == intent.writer_epoch
        assert (
            intent.effect_kind == "check_run"
            and intent.pr_head_sha == owner.pr_head_sha
        )
        assert receipt.operation_id == intent.operation_id
        assert receipt.payload_sha256 == intent.payload_sha256
        assert len(h.pr.check_runs) == 1
        check = h.pr.check_runs[0]
        assert receipt.github_effect_id == check["id"]
        assert check["head_sha"] == routes.HEAD_A
        assert check["conclusion"] == result["check_conclusion"] == "action_required"
        assert h.store.state == "RECONCILING" and h.store.token_cleared
        published = str((h.pr.comments, h.pr.check_runs, result))
        assert "private-fixture-detail" not in published
        assert "untrusted_diagnostic" not in published
        fixture.assert_no_secret_outputs(h, result)

        # Correcting the configuration is not proof of the earlier operation.
        # A later job may observe the hold but must not replace it or its check.
        prior = deepcopy((h.pr.comments, h.pr.check_runs, h.pr.reviews))
        h.pr.run_id += 1
        with patch.dict(
            os.environ,
            {
                "GITHUB_RUN_ID": str(h.pr.run_id),
                "V6_EXPECTED_PLAN_SHA": plan["plan_sha"],
            },
        ):
            rc, blocked = h._invoke_cli(kind, require_published_verdict=True)
        assert rc == 1 and blocked["status"] == "hold"
        assert blocked["diagnostic"] == "unresolved_durable_hold"
        assert requests == [] and blocked["model_calls_started"] == 0
        assert (h.pr.comments, h.pr.check_runs, h.pr.reviews) == prior


def test_typed_analysis_failure_keeps_its_existing_diagnostic():
    fixture = routes.InstalledOperationProviderRoutesTest()
    kind = "pull_request"
    with fixture.fixture(routes.ROUTES[0], kind) as (h, requests):
        plan = fixture.plan(h, kind)
        error = v6_fresh_analysis.V6FreshAnalysisError(
            "v6_existing_failure", "existing_evidence", provider_calls=0
        )
        with (
            patch.dict(os.environ, {"V6_EXPECTED_PLAN_SHA": plan["plan_sha"]}),
            patch.object(v6_fresh_analysis, "ReviewService", side_effect=error),
        ):
            rc, result = h._invoke_cli(kind, require_published_verdict=True)
        assert rc == 1 and result["status"] == "hold"
        holds = [
            record
            for comment in h.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, DurableHoldRecord)
        ]
        assert len(holds) == 1
        assert holds[0].reason_code == result["diagnostic"] == "v6_existing_failure"
        assert holds[0].missing_evidence == ("existing_evidence",)
        assert not requests and not h.pr.reviews


def test_disabled_decision_omits_verification_provider_during_service_setup():
    fixture = routes.InstalledOperationProviderRoutesTest()
    kind = "pull_request"
    seen: list[tuple[bool, object]] = []
    real_service = ReviewService

    def capture_service(provider, **kwargs):
        seen.append(
            (
                kwargs["decision_configuration"].enabled,
                kwargs["verification_provider"],
            )
        )
        return real_service(provider, **kwargs)

    with fixture.fixture(routes.ROUTES[0], kind) as (h, requests):
        plan = fixture.plan(h, kind)
        with (
            patch.dict(os.environ, {"V6_EXPECTED_PLAN_SHA": plan["plan_sha"]}),
            patch.object(
                v6_fresh_analysis, "ReviewService", side_effect=capture_service
            ),
        ):
            rc, result = h._invoke_cli(kind, require_published_verdict=True)
        assert rc == 0, result
        assert result["status"] == "completed", result
        assert seen == [(False, None)]
        assert requests == [routes.ROUTES[0].endpoint]
