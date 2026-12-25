# ADR 0145 — Narrow Per-PR Coordinator Durable Object for v6 One-Writer Fencing

Status: Proposed
Date: 2026-11-27
Decision owner: ReviewSensei maintainers
Frozen contract: [src/review_sensei/schemas/v6-coordinator-contract.json](../../src/review_sensei/schemas/v6-coordinator-contract.json)
Amends: [ADR 0020](0020-cloudflare-github-app-package.md), [ADR 0073](archive/0073-authenticated-feedback-mutation-grants.md), [ADR 0144](0144-github-governed-recovery.md)

## Context

Under [ADR 0020](0020-cloudflare-github-app-package.md) (migration `v3`) and [ADR 0073](archive/0073-authenticated-feedback-mutation-grants.md), the Cloudflare Worker (`deploy/cloudflare/`) removed `DeliveryLedger` and `BrokerLedger` and persisted zero state across invocations. [ADR 0144](0144-github-governed-recovery.md) subsequently defined ReviewSensei v6's PR-resident recovery ledger (`reviewsensei:v6:intent:v1`, `receipt:v1`, `unresolved:v1`, `progress:v1`) and dual-credential split, keeping the Cloudflare broker stateless.

However, a purely stateless Worker cannot prevent two concurrent or overlapping runners from simultaneously holding valid, unrevoked GitHub App installation tokens for the same pull request, nor can it remember an issued token's handle long enough to deterministically revoke it via `DELETE /installation/token` before admitting a successor writer. GitHub Actions workflow concurrency (`cancel-in-progress: false`) is best-effort routing and does not protect against delayed retries, manual dispatches, or network timeouts at the token mint boundary.

Furthermore, revoking or expiring the prior token (**Gate 1 — Token Clearance**) does not by itself prove that every write intent recorded by the prior generation has a confirmed receipt, adopted native effect, or affirmative non-submission proof (**Gate 2 — Write Reconciliation**). Allowing `DRAINING -> IDLE` directly on HTTP `204` or post-expiry `401` would let a clean-looking release or takeover bypass write reconciliation. Therefore, Gate 1 and Gate 2 must be strictly separated in the coordinator state machine.

At the same time, ReviewSensei must NOT turn the Cloudflare Worker into a second review database or proxy PR writes:

- The pull request remains the **sole durable recovery ledger** for review findings, unresolved obligations, write intents, completion receipts, non-submission proofs, and hold markers.
- No PR diffs, source files, comment bodies, provider responses, provider keys, or plaintext installation tokens may ever be stored in Cloudflare Durable Object storage.
- `PUBLIC_WORKFLOW_TAG` remains pinned to `v5` (`40b4f52f`, `v0.8.28` / `github-v0.3.34`), and non-pilot repositories continue on the untouched `v5` path.

## Decision

Amend [ADR 0020](0020-cloudflare-github-app-package.md), [ADR 0073](archive/0073-authenticated-feedback-mutation-grants.md), and [ADR 0144](0144-github-governed-recovery.md) to authorize **only** a narrow, per-PR SQLite Durable Object (`V6PrCoordinator`) in the Cloudflare Worker for **temporary per-PR credential custody, exclusive writer fencing, deterministic token revocation, and two-gate clearance/reconciliation**:

1. **Canonical per-PR coordination slot:**
   `V6PrCoordinator` is keyed strictly by `v6-pr:{host}:{app_id}:{installation_id}:{base_repo_id}:{pr_number}`, where `host` is canonicalized to a lowercase ASCII hostname with no port or path (`^v6-pr:[a-z0-9.-]+:[1-9][0-9]*:[1-9][0-9]*:[1-9][0-9]*:[1-9][0-9]*$`). Because GitHub installation tokens are scoped to a repository plus permissions (not a pull request), this per-PR key is a **ReviewSensei coordination boundary** that requires trusted, pinned v6 workflow code, no independent write credentials on pilot repos, and zero PR-controlled code execution in the write job.
2. **Strict Keep vs. Never-Keep separation:**
   - **Coordinator SQLite storage keeps only:** slot state (`IDLE`, `RESERVED`, `MINTING`, `ACTIVE`, `DRAINING`, `RECONCILING`, `HOLD`), monotonic `generation` and `lease_epoch`, reservation and owner workflow/head metadata, `acquired_at_ms`, `token_expires_at_ms`, `token_cleared` (`boolean`), `clock_margin_ms` (default `300000`), sanitized `last_reason_code`, and `encrypted_escrow` (installation token encrypted with `AES-GCM-256` using a key derived via `HKDF-SHA256` from `REVIEWSENSEI_SIGNING_KEY` and bound with AAD `{slot_key, generation, reservation_id}`).
   - **HKDF-SHA256 domain separation & rotation:** Token escrow (`salt="v6-pr-coordinator-escrow-v1"`, `info="reviewsensei:v6:token-escrow:v1"`) and owner-anchor attestation (`salt="v6-pr-coordinator-owner-attestation-v1"`, `info="reviewsensei:v6:owner-attestation:v1"`) use distinct HKDF domain-separation constants. Rotating `REVIEWSENSEI_SIGNING_KEY` requires quiescing acquisitions, draining/expiring all active slots to `IDLE` or `HOLD` first; any unrotated ciphertext fails closed to `HOLD` with `v6_lease_escrow_lost` until expiry + `clock_margin_ms`.
   - **Coordinator SQLite storage never keeps:** plaintext installation tokens, GitHub App private keys, `REVIEWSENSEI_SIGNING_KEY`, raw AES/HKDF key material, OIDC JWTs, `GITHUB_TOKEN`, provider API keys, PR diffs, source contents, review comment bodies, or raw GitHub error bodies.
   - **PR ledger keeps only:** App-authored `reviewsensei:v6:{owner,intent,receipt,non-submission,hold,unresolved,progress}:v1` HTML markers (`<= 65536` UTF-8 bytes, with `<` and `>` escaped as `\u003c` and `\u003e` so literal `-->` / `<!--` never appear in payload). It never keeps tokens, keys, or encrypted escrow payloads.
3. **Two-gate fencing, guarded transitions, and deterministic revocation:**
   - A pre-dispatch validation refusal returns the caller's own reservation to `IDLE`. If a caller is still validating a proposed replacement, a refusal preserves the interrupted `RESERVED` row. After a definitive token refusal, the slot returns to `IDLE`. Its private `unissued_predecessor` field binds the refused reservation epoch to the prior owner's lease epoch and PR head. A replacement recovers those owner values from the attested comment matching the retained ID and digest. If a later-generation replacement has no provable predecessor, the next acquire reports `v6_lease_slot_continuity_unproved`. With a proven fence, the next reservation reuses the unissued generation and takes a fresh reservation ID and epoch. An available predecessor comment must still match its attestation, generation, original fence and any retained ID and digest.
   - Reconciliation can use an inherited owner's timestamp to bound its scan. When settling the current generation, the coordinator drops an inherited comment ID and digest that belong to an earlier generation.
   - Older rows can identify a first-generation refusal from its reason alone. For later generations, recovery of an older refusal requires its retained owner ID and digest, a verified owner in the immediately preceding generation and an earlier epoch. A historical continuity failure or an indistinguishable clean release and 429 supplies insufficient evidence to reconstruct a lost fence.
   - **Pre-mint fencing:** `RESERVED -> MINTING` persistence prevents unescrowed mint races; uncertain mints enter `RECONCILING` (`v6_lease_mint_uncertain`, `token_cleared=false`).
   - **Gate 1 — Token Clearance (`DRAINING -> RECONCILING | HOLD`, never `DRAINING -> IDLE`):**
     - `/github/v6/lease/release` is valid **only** in `ACTIVE` for the matching verified owner (`slot_key`, `generation`, `lease_epoch`, `reservation_id`); non-`ACTIVE` states fail closed with HTTP `409`. Both `/release` and `/drain` transition `ACTIVE -> DRAINING` and never skip directly to `IDLE`.
     - `DRAINING` revokes the escrowed token via `DELETE /installation/token` and transitions **only** to `RECONCILING` or `HOLD` (never `IDLE`):
       - `204` confirmed -> clear escrow, set `token_cleared = true`, transition `DRAINING -> RECONCILING`.
       - `401` with `null`/invalid `token_expires_at_ms` -> fail closed to `HOLD` with `v6_lease_escrow_lost`.
       - `401` with valid `token_expires_at_ms > 0` -> if `now_ms >= token_expires_at_ms + clock_margin_ms`, clear escrow, set `token_cleared = true`, transition `DRAINING -> RECONCILING`; else keep `token_cleared = false`, transition `DRAINING -> RECONCILING` (`v6_lease_revocation_uncertain`).
       - `429`/rate-limit `403` -> bounded reset backoff (distinct from permission `403`), then `RECONCILING` (`token_cleared = false`).
       - Permission `403` and `http_other_4xx` -> fail closed to `HOLD` (`token_cleared = false`, `v6_lease_revocation_uncertain`) without clearing escrow.
       - `5xx`/timeout -> bounded retry then `RECONCILING` (`token_cleared = false`).
   - **Gate 2 — Write Reconciliation (`RECONCILING -> IDLE | HOLD`):**
     - `RECONCILING -> IDLE` is valid **only** via `/github/v6/lease/complete-reconcile` when `slot.token_cleared === true` **and** the Worker independently verifies `reconciliation_evidence` covering `old_generation` and 100% of App-authored `intent:v1` records for that generation (via O(1) owner verification, bounded `GET /issues/{pr}/comments?per_page=100&since={slot_acquired_at}` failing closed on truncation/`Link: rel="next"`, O(1) intent verification, and O(1) verification of each receipt, adopted native GitHub effect, `reviewsensei:v6:non-submission:v1` proof, or post-revocation stale-head zero-effect check when `head_sha !== intent.pr_head_sha` — never trusting a bare runner claim and performing zero Worker PR writes).
     - Non-terminal outcomes (`"ambiguous_hold"`, `"incomplete"`) or invalid evidence (`v6_lease_reconciliation_evidence_invalid`) transition `RECONCILING -> HOLD` without clearing obligations or advancing generation.
     - Clean-exit runners record all completion receipts before calling `/release` (`ACTIVE -> DRAINING -> RECONCILING` with `token_cleared=true`), then call `/complete-reconcile` (`RECONCILING -> IDLE`) with `clean_receipts` evidence. Interrupted runs adopt landed effects and attach missing receipts (or `non-submission:v1` proofs) under the successor or reconciliation pass before Gate 2 clears `RECONCILING -> IDLE`. When an interrupted writer left an orphaned `intent:v1` without a receipt or `non-submission:v1` proof and is sitting in `RECONCILING` or `HOLD` (`v6_lease_hold`) after token revocation (`token_cleared=true`), once the PR moves to a new open head (`head_sha !== intent.pr_head_sha`) a successor pass or `@reviewsensei rescan` may clear `HOLD -> RECONCILING` via `/resolve-hold` (`enter_reconcile` with verified `anchor_comment_id`) and resolve `proved_not_submitted` (`stale_head_zero_effect=true`) after Worker-verified complete zero-effect scanning of the relevant GitHub surface.
   - `HOLD -> RECONCILING` is valid **only** via `/github/v6/lease/resolve-hold` with `token_cleared === true` and a verified named hold proof, a current-generation intent anchor for an ownerless evidence-invalid hold, a current-generation owner anchor for a stale-head `v6_lease_hold`, or the immediately preceding generation's authenticated owner retained by an ownerless `v6_lease_hold` or `v6_lease_slot_continuity_unproved` slot. The ownerless predecessor route also requires the retained owner digest to match, its lease epoch to precede the slot's, no active reservation or escrow, and an open PR on a different head in the same base repository. The slot's run and head fields describe the ownerless current generation and may differ from the inherited owner's. Every route enters `RECONCILING` (never directly `IDLE`) and requires independent full Gate 2 verification of current-generation intents before `IDLE` or another token.
   - A verified automatic review on a different PR head can use this transition when the old hold identifies a batch-analysis stop under the old App owner and plan. The coordinator still verifies the previous writer's GitHub intents. After it admits the new writer, the runner plans the entire PR diff at the new head with its own configured budget. The PR retains the old hold, coverage and provider-call history. Replaying the held head does not open a new budget.
   - If the predecessor's GitHub write is still uncertain, the new head can receive a read-only review in its Actions summary. The coordinator atomically reserves the automatic analysis once per PR and full head SHA, recording only the responsible Actions run ID. This reservation grants no writer token. The publication check stays held, the previous intent stays on the PR, and replaying the same head cannot spend its automatic budget again. After reconciling the prior write, a maintainer can request a fresh rescan to publish if the read-only result has no PR receipt.
   - Independent Worker proof sources use only OIDC claims, `GET /app`, `GET /repos/{owner}/{repo}/installation`, `GET /repos/{owner}/{repo}`, `GET /repos/{owner}/{repo}/pulls/{pr}`, `GET /repos/{owner}/{repo}/actions/runs/{run_id}`, `GET /repos/{owner}/{repo}/actions/runs/{run_id}/attempts/{attempt}`, bounded `since={slot_acquired_at}` intent-inventory checks, and O(1) comment/effect verification — requiring zero new GitHub App permissions and zero new Wrangler secrets.
4. **Strict `v5` preservation, pilot isolation, and rollback invariant:**
   - `v5` remains pinned (`PUBLIC_WORKFLOW_TAG: "v5"`).
   - Opt-in pilot repositories listed in `V6_PILOT_REPOSITORIES` are rejected by v5 `TokenBroker.exchange` with `broker_v6_pilot_v5_writer_disabled` after a pre-admission 1-hour token drain so v5 and v6 writers can never overlap on the same PR.
   - Rollback (`v6 -> v5`) must add the repo to `V6_PILOT_ROLLBACK_REPOSITORIES` first to block new v6 acquisitions, drain/reconcile every slot for that repo until all slots are `IDLE` with zero unresolved `HOLD` obligations, and only then remove the repo from `V6_PILOT_REPOSITORIES` (and `V6_PILOT_ROLLBACK_REPOSITORIES`).

## Scope

In scope for this ADR:

- Authorizing `V6PrCoordinator` SQLite Durable Object custody strictly for per-PR lease fencing and encrypted token escrow for revocation.
- Freezing the two-records split, two-gate state machine (`Gate 1: Token Clearance` + `Gate 2: Write Reconciliation`), transition guards, HKDF/AES-GCM escrow and owner-attestation domain separation, `DELETE /installation/token` rules, 6 HTTP lease routes, independent `reconciliation_evidence` verification, and 16 sanitized diagnostic codes in [v6-coordinator-contract.json](../../src/review_sensei/schemas/v6-coordinator-contract.json).

Out of scope:

- Modifying or unpinning the `v5` tag (`40b4f52f`) or deploying live Worker changes in Phase 0–1.
- Adding GitHub App permissions, Wrangler secrets, or bulk PR reads/PR write proxying inside the Cloudflare Worker.
- Storing review findings, diffs, or recovery queues in Durable Object storage.

## Rollback and Validation

- Until all four Phase 0 blockers (`callable v6 workflow`, `fenced issuance`, `reproducible ambiguous-write recovery`, `opt-in GitHub qualification`) are closed and pilot validation passes, `V6_PILOT_REPOSITORIES` stays empty and `PUBLIC_WORKFLOW_TAG` stays `v5`.
- Rolling back a pilot repository follows the ordered `V6_PILOT_ROLLBACK_REPOSITORIES` drain invariant above so no v5 and v6 tokens can overlap and PR-resident recovery history stays intact.
