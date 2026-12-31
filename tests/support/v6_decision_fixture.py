"""Shared synthetic Decision pass fixture for v6 integration tests."""

from __future__ import annotations

from typing import Any

from review_sensei.decision_provider import digest as decision_digest
from review_sensei.models import ReviewComment


def sample_decision_pass(
    *,
    comments: tuple[ReviewComment, ...],
    summary: str = "Summary",
    status: str = "incomplete",
    action: str = "human_review",
    calls: int = 1,
) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "policy_digest": "a" * 64,
        "input_sha256": decision_digest(
            {"summary": summary, "comments": [c.to_dict() for c in comments]}
        ),
        "inventory_sha256": decision_digest([c.to_dict() for c in comments]),
        "status": status,
        "provider": "cloud-ollama",
        "model": "clef",
        "models": [
            {
                "provider": "cloud-ollama",
                "requested_model": "clef",
                "actual_model": "clef",
                "actual_provider": None,
                "input_tokens": None,
                "output_tokens": None,
            }
        ],
        "candidates": [
            {
                "candidate_id": f"c{idx:04d}",
                "fingerprint": "b" * 64,
                "action": action,
                "status": "assessed",
                "assessments": {
                    "kind": (
                        "optional_improvement"
                        if action == "optional_suggestion"
                        else "behavioral_defect"
                    ),
                    "evidence": "supported",
                    "duplicate": "different_concern",
                    "next": ("continue" if action == "optional_suggestion" else action),
                },
                "suspected_duplicate": False,
                "verification": "not_requested",
            }
            for idx, _c in enumerate(comments)
        ],
        "calls": calls,
        "input_bytes": 128,
        "output_bytes": 64,
        "output_reserved": 0,
        "elapsed_ms": 10,
        "verification_called": False,
    }
