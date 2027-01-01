# ADR 0144 — GitHub-governed v6 recovery architecture

Status: Proposed
Date: 2026-11-26
Decision owner: ReviewSensei maintainers

## Context

Under the `v5` (`caller-requests-v2`) architecture, `owner_allocations()` partitions a fixed `DEFAULT_API_REQUEST_LIMIT = 512` ceiling (`startup=130`, `successor=191`, `terminal=50`, leaving `first_work=141`) alongside static `MAX_PAGINATION_PAGES` recovery caps. Multi-round pull requests routinely hit that artificial read cliff even while unused caller budget and thousands of GitHub API requests remain available. Raising static request caps merely relocates the cliff, while relying on single-comment `PATCH` updates as pseudo-CAS risks losing pending write intents or completion receipts if two writers ever overlap.

## Decision

ReviewSensei v6 replaces fixed recovery read and page-count ceilings with GitHub-governed, progress-guarded recovery built on seven architectural invariants:

1. **Dual credentials with an explicit 5-item broker App-read allowlist.** Bulk PR and repository scans execute exclusively on the workflow's read-only `GITHUB_TOKEN` (`contents: read`, `pull-requests: read`, `issues: read`, `checks: read`, `actions: read` — never `contents: write` and never falling back to the App token). Mutations and a strictly enumerated 5-item `O(1)` App-read allowlist (`GET /app`, live PR binding/head/base/state fence, collaborator permission lookup, active-writer run-liveness fence, and targeted effect verification on ambiguous/lost writes) stay behind the stateless Cloudflare App broker (`deploy/cloudflare/wrangler.jsonc` migration `v3`).
2. **Exclusive writer ownership and immutable intent/receipt records.** GitHub comment `PATCH` provides no compare-and-swap precondition. Every write boundary proves exclusive writer ownership against live PR state and workflow run identity (`repository_id`, `pull_request`, `operation_id`, `run_id`, `run_attempt`, `writer_epoch`, `head_sha`). Non-idempotent external writes record immutable App-authored write intents beforehand and immutable completion receipts upon confirmation or reconciliation; compact read-phase progress hints never hold the sole copy of an unresolved intent, receipt, or review result.
3. **Stability-verified pagination with rescan-and-deduplicate fallback.** Pagination scans in deterministic ascending order and resumes from a saved position only when prefix and position stability are provable (e.g., GraphQL `totalCount` plus verified prefix digest/anchor chain). Whenever stability cannot be proven (REST offset shifts, earlier comment deletions, changed counts, or head drift), recovery rescans the affected range and deduplicates deterministically by `(stable_record_id, content_sha256)`.
4. **Persistent cross-restart no-progress loop guard.** Measurable progress requires verifying a new distinct `(stable_record_id, content_sha256)` record, reconciling an immutable intent to a receipt, or advancing to a later recovery phase. `stall_count`, `last_progress_digest`, and `transient_error_count` persist on the PR so restarts cannot reset the loop guard.
5. **PR-resident unresolved results with zero fallback model calls.** The pull request is the sole durable ledger for unresolved findings, pending obligations, overflow companion prose reviews, and immutable intents/receipts. Actions Artifacts are strictly optional cache copies; if an artifact is missing or expired, recovery hydrates from the PR, and if required PR evidence itself is missing, recovery holds and identifies the exact missing evidence without ever starting a fresh model call as a fallback.
6. **REST and GraphQL HTTP 200 throttling separated from 403 permission errors.** Quota tracking separates `GITHUB_TOKEN` and the App installation token. REST `403`/`429` rate-limit headers and GraphQL HTTP `200` `RATE_LIMITED` responses are classified as throttling, whereas `403` responses without rate-limit indicators fail closed immediately as permission errors without retry or App fallback.
7. **Bounded workflow resume for a checkpointed GitHub throttle.** Short waits use the existing in-job backoff. For a long wait during a bound review, the writer saves an App-authored PR comment with the exact operation, full head, input binding, owner generation, progress hint, digest of the verified ledger prefix and earliest eligible time. A depleted primary bucket and a `Retry-After` both constrain that time. [GitHub rate-limit guidance](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api#exceeding-the-rate-limit)

   The existing serialized workflow releases its installation token and can wait up to one hour on its runner. It attempts one continuation. A fresh lease reconciles prior writes and claims the PR checkpoint before any new review work. Redelivery reads the same checkpoint and claim. Every continuation rechecks the event, PR head and base, trusted policy, inputs and PR-resident evidence. For a review that can reuse paid batches, the checkpoint also covers the batch records for earlier plans on that head. A missing result, ambiguous native write or superseding writer keeps the review held. Checkpoints use a separate HTML marker prefix so a prior runner can still read its original review records.

   A hard limit on the App can prevent saving the checkpoint. That pause, a delay beyond the wait limit, or another throttle on the continuation returns to maintainer recovery after the reported time. Provider budgets retain their existing recovery rules. This route uses the callable workflow's existing permissions and PR records.

### Incomplete analysis on a PR head

Inline and multipart completed-batch outputs persist each validated finding
with its `blocking`, `effective_blocking` and `needs_human` fields. An explicit
null records an unset blocking flag. Restoring an older output with findings
that lack classification evidence holds publication and retains the call
charge. An empty findings list needs no per-finding classification.

The assembly writer records `finding_classification: validated-inputs-v1`
inside the digested review envelope, alongside the three fields for each
selected finding. This records the validation of inputs before selection can
discard a finding. Complete and partial batch reviews require that evidence
for verdict reuse, including after a maintainer accepts a coverage limit. A
bare inline thread also requires classification from its original receipted
review before it can contribute to a later approval decision. Historical
reviews and receipts retain their original digests.

The envelope stores the validated model summary in `review_summary` and the
rendered Markdown, including finding details, in `review_body`. Reassessment
validates the saved summary under the model's 32,768-byte limit. For earlier
envelopes that only contain Markdown, it uses that text if it fits the limit
or a short description otherwise. The full Markdown stays in the authenticated
record. Findings, coverage and publication receipts determine eligibility.

A paid batch attempt can establish incomplete coverage without leaving a
publication in doubt. The runner records a bounded reason from the review
service and reuses a validated coverage receipt only within its original
resource tracker. It withholds publication until every planned batch is covered.
The next head gets independent analysis after normal writer reconciliation.
Legacy partial markers recorded call counts without the response accounting
needed to classify a stop. An existing durable writer hold therefore still
requires reconciliation even after a push.

An accounted unified-discovery attempt stores the validated partial result and
its per-stage chunk, call, retry and byte counters in App-authored result parts.
After readback, an `incomplete` v1 batch attempt binds their digest to its
dispatch, plan and snapshot. Hunk-aware plans include their checkpoint format in
the batch layout. Older readers can read the call charge and hold before adopting
coverage from a plan with a different format.
The current reader verifies the digest, continuation scope and exact batch-local
hunk inventory before resuming. A partial attempt cannot activate publication.
The original deadline and charges apply until a separately authorized
remaining-work request opens a new window.

### Verifying open findings across pushes

The runner reconstructs open findings from publication on the same PR. A native
review needs an App-authored result, write intent, completion receipt and the
matching GitHub review. An overflow detail has its own intent and receipt. Its
published rows remain eligible when the parent write fails or goes on hold.
A held writer retains the existing read-only admission rules for a later head.

The classified review envelope records one `prior_finding_dispositions` row for
each open finding. Each row identifies the original fingerprint, instance,
publication head and thread (when present), the assessed head, status and reason.
A `fixed` row also records the path and a bounded current-code or test excerpt.
The writer checks the current PR head and the original receipted thread, then
rechecks its active lease and the PR head immediately before each automatic
resolution. GitHub accepts a thread ID without an expected head, so this check
and the mutation are not atomic. Legacy resolved-fingerprint lists lack this
evidence. Missing claims, conflicting identities, incomplete coverage and
human-clearance requirements retain the finding and its policy effect.
Publication replay uses the saved result and the thread's current resolved state.

### Exact current evidence for a human reassessment

The installed runner rebuilds the pending findings' file patches from the same
merge-base and head tree/blob reads as fresh review. It does not use a possibly
truncated PR Files patch or the historical inline hunk. Only pending paths'
blobs are fetched. The exact path-to-patch map must fit one reassessment request
under the existing rendered prompt budget. Missing or oversized evidence
withholds before inference instead of submitting a prefix. Citation checks use
that same map. The existing PR-resident result and base/head binding govern
retry and clearance. This does not authorize separate fragment decisions as an
atomic group, change approval policy, or introduce a PR-wide read budget.

## Consequences

The Python runner decodes REST and GraphQL records incrementally, checks the
end of the response and keeps a runner-local temporary index of the evidence.
Each scratch file retains the records appended to it until its last record
reference is released. The diff engine still holds
the decoded text for the files it compares. An oversized optional Compare
response triggers the merge-base and tree walk. A server-truncated recursive
tree requires a complete directory walk. Raw blobs must match their Git
object IDs. A Compare patch counts toward coverage only after the runner
reconciles it with the immutable file contents. A missing or refused required
blob leaves coverage incomplete. Streaming applies to workflow-token bulk
reads. The App broker's authority checks and write responses retain their
existing response bounds. GitHub can still refuse a page, throttle a read or
reject a write.
When a text hunk exceeds the review limits, the planner preserves every
admitted range in the file. The plan's `non_text_changes` records each
affected path with the unsupported primary IDs. Its `unsupported_hunks`
entries identify the parent hunk, the fragment, both sides of its unified
diff range, and the subdivision stop reason. The file inventory binds these
entries into its digest. Only admitted primary IDs can appear in batch
outputs. The final review remains partial even when every batch completes.

The installed runner qualification covers the review of changed text past
512 KiB, a late pause record, an incomplete page and a refused review POST.

- Long-lived and multi-round PRs recover without artificial 75-call or 512-call read ceilings and without burning App installation quota on bulk pagination.
- Permission misconfigurations (`403`) fail closed with exact `(endpoint_id, credential, missing_scope)` diagnostics instead of masking scope gaps behind App fallback.
- Stale or overlapping runners cannot overwrite active intents or receipts, and lost write responses reconcile idempotently without duplicate reviews or fallback model calls.
- Because `checks: read` and `actions: read` are new read-only `GITHUB_TOKEN` scopes, the v6 reusable workflow and `tests/test_ci_policy.py` must admit them explicitly while preserving zero `contents: write` on `GITHUB_TOKEN`.

### Targeted check of a cross-file finding

A multipart targeted reassessment uses `reviewsensei:v6:reassessment-part:v1` on
the PR. An immutable anchor pins the App's dispatch-cursor comment ID and original
deadline. Before a paid dispatch the fenced writer records the pending request
in that cursor. After validating the response it creates an immutable, hash-only
part proof and confirms that physical comment ID and content digest in the cursor.
The cursor can veto replay; by itself it cannot attest coverage or clear a finding.
Restoring requires both the proofs and exact current source. Partial checks are
not result-inventory parts or native approval authority.

## Validation and rollout

Rollout keeps `PUBLIC_WORKFLOW_TAG` pinned to `v5` on `caller-requests-v2` until the v6 release gates pass and proceeds in gated phases:

1. **Phase 0 (Credential & Permission Matrix):** Codify and exhaustively test `V6_ENDPOINT_CREDENTIAL_MATRIX`, `BROKER_APP_READ_ALLOWLIST`, and `authorize_v6_endpoint_credential` across all endpoints, workflow events (`pull_request`, `issue_comment`, `workflow_dispatch`), and repository visibilities (`public`, `private`, `fork_pull_request`).
2. **Phase 1 (Dual-Credential Transport & Classifiers):** Track independent quotas and verify REST `403`/`429` plus GraphQL HTTP `200` `RATE_LIMITED` throttling separate from `403` permission failures.
3. **Phase 2–3 (Writer Fencing, Stability Pagination & Reconciliation):** Enforce exclusive writer fencing, immutable intents/receipts, stability-verified pagination with rescan+dedup, cross-restart loop guards, write-response-as-readback, and reconcile-before-retry.
4. **Phase 4 (Release Gate):** Require green end-to-end tests covering >512-call recovery, mid-recovery comment deletion, loop-guard halting, throttling on both credentials, stale-writer rejection, lost-write reconciliation, missing-evidence holds, and artifact-free restarts before unpinning `v5`.

## Amendment proposed 2026-12-26 · hosted workspace observation

ReviewSensei maintainers are reviewing [#867](https://github.com/malsabbagh/review-sensei/issues/867).
A job summary cannot reconstruct batch identities after the worker disappears,
and an acknowledgment alone cannot establish approval. For an opted-in review
job, read the authenticated ledger and PR-scoped native surfaces after lease
release. Compare the PR subject and idle coordinator generation around the
read. Use existing receipt identities and command finding keys. The observer
has a workflow reader and no App writer. Its output is disposable.

A disposition for the live head cannot dispose a finding in an older
projection. The record, disposition and projection need the same head and
matching policy. `matched_projected_head` preserves the historical match.
`active_for_head` also requires that the PR still has that head. Legacy rows
keep literal instance references. Native envelopes bind the displayed label
to one current instance using the command reader. This projection change
does not rewrite prior decisions or the PR ledger.

When a review job lacks its lease release, native slot or admitted reader,
the summary records the reason, reports last-seen evidence and holds action.
Other effect kinds retain their summary path. An intent binds the target and
head. A receipt names the operation and original writer epoch and carries the
intent's payload digest. Native readback checks the PR, head, effect ID and
App writer independently.

The extra GitHub reads consume the existing workflow read budget. Reusing
cached IDs would cost less but could miss a dismissal or a failed check.
A failed observation leaves the native outcome unchanged. Disable workspace
opt-in to roll back these reads. No migration or deployment is required to
stop projecting. The CLI integration tests cover current and changed verdicts.
Use the installed candidate harness with `--check-contract ledger`,
`--cold-write-recovery-only --check-workspace` and exact source and wheel
digests to check fresh processes against simulated PR and coordinator state.
A sanctioned disposable hosted exercise remains a separate qualification.
