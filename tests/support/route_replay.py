"""Replay a real local analysis checkpoint after operator routing changes."""

import json
from functools import partial
from io import BytesIO
from unittest.mock import Mock

from review_sensei import cli
from review_sensei.models import ReviewResult, ReviewTransaction
from review_sensei.providers import OpenAICompatibleProvider
from review_sensei.session import (
    LocalSessionLedger,
    SessionIdentity,
    load_review_transaction_for_publication,
)


def assert_replayed_route(tmp_path, monkeypatch, provider, model, changed_env):
    diff = tmp_path / "review.patch"
    diff.write_text("--- a/file.py\n+++ b/file.py\n@@ -1 +1 @@\n-old\n+new\n")
    ledger = tmp_path / "ledger"
    result_path = tmp_path / "review.json"
    context = tmp_path / "context.json"
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic")
    monkeypatch.setenv("SENSEI_PROVIDER", provider)
    monkeypatch.setenv("SENSEI_MODEL", model)
    content = json.dumps({"summary": "ok", "comments": []})
    complete = Mock(
        spec=[],
        return_value=BytesIO(
            json.dumps({"choices": [{"message": {"content": content}}]}).encode()
        ),
    )
    monkeypatch.setattr(
        "review_sensei.providers.registry.OpenAICompatibleProvider",
        partial(OpenAICompatibleProvider, opener=complete),
    )
    args = [
        "--diff",
        str(diff),
        "--repository",
        "owner/repo",
        "--pull-request",
        "1",
        "--base-sha",
        "b" * 40,
        "--head-sha",
        "a" * 40,
        "--review-mode",
        "merge-focused",
        "--session-ledger",
        str(ledger),
        "--format",
        "json",
        "--output",
        str(result_path),
        "--configuration-context-output",
        str(context),
        "--no-learning-proposals",
    ]
    assert cli.main(args) == 0
    complete.assert_called_once()
    complete.reset_mock()
    complete.side_effect = AssertionError("replay may not infer")
    for key, value in changed_env.items():
        monkeypatch.setenv(key, value)
    saved = ReviewResult.from_dict(json.loads(result_path.read_text()))
    original = json.loads(context.read_text())
    assert (original["provider"]["name"], original["model"]) == (provider, model)
    assert (saved.provider, saved.model) == (provider, model)
    tx = saved.transaction
    assert tx is not None
    replayed = load_review_transaction_for_publication(
        LocalSessionLedger(ledger),
        SessionIdentity("owner/repo", 1),
        saved,
        base_sha="b" * 40,
        head_sha="a" * 40,
        policy_digest=tx.policy_digest,
        configuration_digest=ReviewTransaction.compute_configuration_digest(original),
        evidence_digest=tx.evidence_digest,
        commit_analysis=False,
    )
    assert replayed.transaction == tx
    assert replayed.completed_initial_reviews == 1
    complete.assert_not_called()
