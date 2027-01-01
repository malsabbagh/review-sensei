"""Synthetic v6 canary approvals. The source SHA is independent of REST commit_id."""

import hashlib
import json


def approval(review_id, head, *, pr=4, submitted="2026-12-23T17:32:32Z"):
    text = f"✅ **ReviewSensei approved** commit `{head[:12]}`."
    payload = dict(body=text, commit_id=head, event="APPROVE")
    wire = json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    digest = hashlib.sha256(wire.encode()).hexdigest()
    marker = f"<!-- reviewsensei:v6:effect op=v6:1492927857:{pr}:{head}:approval sha256={digest} -->"
    return {
        "id": review_id,
        "state": "APPROVED",
        "user": {"login": "reviewsensei[bot]", "type": "Bot", "id": 317764649},
        "submitted_at": submitted,
        "commit_id": head,
        "body": f"{text}\n\n{marker}",
    }
