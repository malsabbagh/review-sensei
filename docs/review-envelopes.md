# Review Envelopes (`sensei.review.request/1.0` & `sensei.review/1.0`)

Closed, provider-neutral envelopes wrapping native ReviewSensei contracts (`review-sensei#681`) for consumption by `manager-sensei` (`#8`, `#9`, `#81`) and `code-sensei` (`#74`, `#101`).

## Schemas

- `src/review_sensei/schemas/sensei-review-request-1.0.schema.json` (`sensei.review.request/1.0`)
- `src/review_sensei/schemas/sensei-review-1.0.schema.json` (`sensei.review/1.0`)

## Offline Validation CLI

No inference, batching, or PR write capability is required:

```sh
review-sensei envelope request --input request.json
review-sensei envelope result --input result-envelope.json --request request.json
review-sensei envelope capability --input capabilities.json
review-sensei plan --diff candidate.patch --json --diff-inventory-only
```

## Contract Guarantees

- Reuses `build_diff_inventory` directly: preserves additions, modifications, whole-file text deletions, spaces in paths, Unicode, and U+2028 in source; rejects binary, copy, rename, mode-only, duplicate, and malformed diffs without inference.
- Separates trusted `policy_sha256` / `generation_profile` / `budget` from untrusted `task_context_sha256`.
- Preserves native `exit_code`, exact `result_sha256` / `outcome_sha256` / `inventory_sha256` / `request_sha256`, `coverage_complete`, `covered_paths`, `covered_hunks`, `findings` fingerprints, `verification`, `verdict`, `obligations`, `publication_status`, `effect_certainty`, and `recovery_state` (`none`, `resumable`, `paused`, `held`).
- Rejects empty-but-partial approvals, missing hunks, stale subjects, conflicting policy digests, and same-version artifacts lacking the `diff_inventory_v1` capability.
