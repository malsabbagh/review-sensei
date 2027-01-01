# Public Contracts

## Sensei Protocol v1 qualification

[Review request and result projections](protocol/review/v1/) bind the shared
core wheel, original native bytes, ordered coverage and finding decisions.
The source-only checker does not change the published CLI or authorize import.

## Controlled restart source tools

`review-sensei-github restart-caller` prints an explicit manual launcher caller;
it does not install, dispatch, register or grant access. Normal setup output is
unchanged. `restart-handoff` accepts bounded archive/publication body files and
optional semantic notes, and prints a `controlled-restart-review-worksheet-v1`.
Its matches are reviewer suggestions, never authenticated current inventory,
successor dispositions or approval. Both tools are optional and perform no HTTP.
The actual `restart-run` still requires its verified installed compiled row and
all existing live admission checks. See [ADR0120](adr/archive/0120-controlled-serialized-restart.md).

## npm launcher contract (issue #103)

`@reviewsensei/cli` exposes exactly one `review-sensei` bin and five exact
version optional dependencies: `@reviewsensei/cli-darwin-arm64`,
`@reviewsensei/cli-darwin-x64`, `@reviewsensei/cli-linux-arm64-gnu`,
`@reviewsensei/cli-linux-x64-gnu`, and `@reviewsensei/cli-win32-x64`. Node.js
22+ is required. Platform packages declare their `os`/`cpu` constraints and
contain a one-folder native payload; no package has lifecycle scripts or a
runtime download.

The launcher uses only `process.platform`, `process.arch`, and the Linux
glibc runtime report to select a target. It resolves the installed package's
own metadata, checks exact version and a regular in-package executable, then
spawns with raw argv, `shell: false`, inherited stdio/cwd/env, and bounded
credential-free errors. It forwards supported termination signals and
preserves child exit status. Review behavior, provider configuration, and
`prepare-diff` semantics remain those of `review_sensei.cli:main`.

The public target and release-order decision is recorded in [ADR 0031](adr/0031-npm-launcher-and-standalone-platform-packages.md) and tracked by
internal issue #103.

ReviewSensei exposes a small set of public contracts: Python objects, CLI
behavior, configuration JSON files, provider protocol expectations, and
publisher-facing review JSON. These contracts are versioned so integrators can
depend on stable behavior without parsing internal code.

## Versioning And Deprecation Policy

The package uses semantic versioning for releases. Public schemas use a path
version in the `$id`, for example `/v1/`. Within a major version, additive JSON
fields are allowed when they do not change existing field meanings. Breaking
changes to JSON shapes require a new schema version, a new `$id`, and a new
major package release or an explicit deprecation window documented in the
changelog.

Deprecated fields and CLI flags should remain accepted for at least one minor
release after announcement. Removal is a breaking change and follows the
versioning policy above.

## JSON Schemas

`ReviewResult.persistence_status` is optional. Its only value is
`capacity-exceeded`, and it is permitted only with `review_status: partial`.
This combination means the analysis completed but its full baseline could not
be persisted; `baseline_capacity_exceeded` is the corresponding run diagnostic.
A partial result without this field keeps its existing incomplete-analysis
meaning. Neither condition permits approval. Human adjudication remains a
separate requirement. The field participates in the exact result content digest.

Checkpoint diagnostics are numeric, non-authoritative evidence. Current readers
accept both the historical two-finding/256-character-path/128-character-defect
profile and the whole-inventory 512-finding/4,096-character-path/256-character-
defect profile; writers emit the latter. Delayed approval does not reconstruct
authority from diagnostics. The bounded-evidence encoded byte allowance covers
the complete canonical JSON envelope, including its base64 and metadata framing.
The inner data-string check is an early rejection using the same ceiling.

With trusted `review.quality: high-signal`, `ReviewResult.review_verdict` is
an optional host-derived document. It binds the policy digest and the SHA-256
of selected comment JSON and one classification byte per selected comment
(`A` advisory, `B` blocking, `H` human decision; existing 250-comment ceiling),
plus two booleans: `unselected_blocking_defect` and
`unselected_human_decision`. It retains no unselected candidate identities,
prose, counts, or publication queue. Omitted/current quality keeps the historical
result bytes and digest projection. Verdict-bearing results use the explicit
`reviewsensei:review-content:verdict:v1` digest domain. The result constructor
checks selected-comment and admission binding and, when present, transaction
policy binding; selected admission is restored on cold replay and is not
reclassified from model fields;
a sealed transaction also rejects removal or alteration of the verdict.

Trusted admission runs before the accepted-operation encoder. Publication
selection must call `project_review_comments` on that admitted result before
retention; directly replacing its comment set fails the binding check. Projection
retains positive verdict bits, rejects changes to admitted candidates, preserves
prior lifecycle obligations, and removes only omitted new lifecycle records.
Evidence verification may explicitly rebind selected bytes while preserving
already-excluded requirements. Replay reads the frozen result without running
selection or inference again. Same-review continuation and broader-review
composition retain prior verdict bits.

Approval facts version `3` carries this verdict independently from published
blocking comments and `PendingHumanReview`. No synthetic human inventory item
is created. A fix or explicit override can clear the corresponding selected
finding through existing proof rules; it cannot clear an excluded requirement.
The additional gate diagnostics expose neither candidate counts nor a deferred
list. Execution failure continues to use review status and coverage. A new
qualifying complete review may produce a fresh clean verdict; narrowed or
no-provider reuse is not evidence that an excluded requirement has disappeared.
Each new high-signal review runs one full discovery pass over the review input,
retaining the authenticated baseline for reconciliation. This can cost more than
incremental discovery, but uses the existing call, time, token, and work budgets;
no retry or automatic review loop is added. Exact partial/remaining continuations
reuse authenticated completed work and retain prior verdict bits. Public checks
consume the same bits, including after selected findings resolve, without
publishing unselected prose or counts.

Published schemas live under `src/review_sensei/schemas/` and are included in the
installed package. Each schema has a draft 2020-12 `$schema` and an `$id`
containing `/v1/` for established documents. The opt-in authenticated work
recovery document has its own `/v2/` identity and does not extend the v1
publication-only recovery format. This is a new v2 schema family: its
HMAC-authenticated `document` explicitly requires `schema_version: "2.0"` so the
closed recovery reader can reject unsupported payload versions. Established v1
documents are not given a new discriminator. This follows ADR 0008's new `$id`
requirement for a new major shape; the v2 discriminator is intentional.

| Schema | Document |
| --- | --- |
| `review-result.schema.json` | Publisher-facing validated review output |
| `review-verdict.schema.json` | Bounded current-review gates for required findings excluded by publication selection |
| `review-comment.schema.json` | One inline review comment |
| `learning-entry.schema.json` | Approved repository-local learning entry |
| `learning-proposal.schema.json` | Unapproved provider-proposed learning entry |
| `learning-feedback.schema.json` | Opt-in finding feedback; not trusted review context |
| `review-category.schema.json` | Review category/lens configuration |
| `stage.schema.json` | Stage configuration |
| `concurrency-plan.schema.json` | Host-enforced concurrency policy |
| `evaluation-corpus.schema.json` | Versioned synthetic evaluation corpus |
| `evaluation-report.schema.json` | Privacy-safe evaluation result and metrics |
| `promotion-record.schema.json` | Real-provider promotion evidence |
| `recovery-artifact.schema.json` | Publication-only recovery artifact |
| `work-recovery-artifact.schema.json` | Opt-in v2 authenticated work receipts, evidence and consumed admission; requires current evidence and semantic revalidation |
| `run-outcome.schema.json` | Structured run outcome and diagnostics |
| `checkpoint-diagnostics.schema.json` | Closed sanitized baseline overflow counts, lengths and exact byte limits |
| `checkpoint-evidence.schema.json` | Opt-in full validated pre-checkpoint result; explicitly not publication authority |
| `candidate-finding.schema.json` | Provider-neutral candidate finding with bounded evidence; canonical path rules are enforced by `CandidateFinding.from_dict`, not the schema |
| `verification-result.schema.json` | Candidate evidence verification result |
| `coverage-manifest.schema.json` | Per-file and per-hunk review coverage |
| `review-convergence-policy.schema.json` | Trusted review-loop mode, per-head failed-attempt bound, and enforcement (`display-only` or `publication`) |
| `blocker-admission.schema.json` | Effective blocker disposition computed from trusted policy |
| `review-round-decision.schema.json` | Round admission, live handoff reason, and human handoff; no remaining-allowance fields |
| `session-record.schema.json` | Durable diagnostic round counters, CAS generation, reservation, expiry, operator pause, and bounded human dispositions |
| `review-transaction.schema.json` | Identity-bound analysis checkpoint and publication phase metadata; no source or result body |
| `verification-scope.schema.json` | Baseline-aware re-review scope, late-admission flag, and invalidation reason |
| `later-finding-classification.schema.json` | Later-finding classification, late reason, and optional causal parent |
| `convergence-sequence-report.schema.json` | Offline C7 sequence replay metrics, counted-history counters, and limitations; no cap or remaining-allowance field |
| `observed-convergence-report.schema.json` | F6 real-component evidence events and explicitly measured or unknown metrics |
| `compatibility-manifest.schema.json` | Cross-runtime release compatibility manifest |
| `canary-binding.schema.json` | Canary evidence bound to one compatibility-manifest digest |
| `channel-promotion.schema.json` | Audited workflow-channel promotion or rollback record (`v4_promotion` schema name is historical) |

Compatibility-manifest worker ranges support bounded numeric, caret, tilde, and
wildcard forms. An unqualified `x` or `*` is intentionally an explicit
all-non-negative-semver range; releases that need a compatibility gate should
prefer a bounded range. The manifest may also record the exact 40-character
workflow commit and a closed `provenance_kind`
(`github-artifact-attestation`, `pypi-trusted-publishing`, or
`npm-oidc-provenance`) while keeping the legacy open `provenance` string for
v1 schema compatibility. The JSON schema still accepts legacy open `provenance`
values such as `"signed"`, but the binding loader in
`validate_compatibility_manifest` is intentionally stricter: new binding
manifests must include `workflow_commit` and a trusted `provenance_kind`, and
legacy open provenance strings that are not trusted kinds fail at load time. A
checksum fetched beside an untrusted artifact is rejected.

Implemented now: validating and building that manifest, proving PyPI-primary
and executing-commit install identity, binding fixture/downstream canary
evidence from the #34 contract, recording serialized workflow-channel promotion/rollback,
and failing closed on mismatched digests, outdated Worker ranges, partial
publication, and in-flight tag movement. Operator-only / future: assembling
the complete multi-lane artifact set, live disposable-repository canary,
attestation verification at consumer install time, and actually moving `v5`.

The `$id` policy is fixed: the path after the package namespace must include
`/v1/` for v1 documents. Schema identity is the `$id`. Legacy review-result
documents do not carry `schema_version`; the newer operational contracts emit
their explicit `schema_version` marker.

The validation entry point is `review_sensei.schemas`:

```python
from review_sensei.schemas import validate_public_document

validate_public_document(review_dict, "review-result")
```

Invalid documents raise `ReviewInputError` with a stable error category and do
not expose untrusted content in the message.

## Evaluation CLI contract

`review-sensei evaluate` accepts `--mode fixture|live` and a versioned
`--corpus`. Fixture mode is credential-free and rejects live/egress
acknowledgement flags. Live mode requires `--allow-live-model`, a non-empty
`--provider-version`, and `--allow-data-egress` for remote endpoints before a
provider is constructed. A report exits zero only when every applicable
deterministic and quality threshold passes.

The corpus and report documents use `/v1/` schema ids. Matching is transparent:
expected findings match one actual comment by canonical path, changed line,
category, and normalized body terms. Quality metrics are actionable precision,
false-positive rate, expected-finding recall, location validity, and category
coverage. Byte counts, provider calls, elapsed time, and `ceil(bytes / 4)` are
non-monetary performance proxies. Reports also emit bounded `engine_digest` and
`prompt_digest` values used by promotion evidence.

`review-sensei promotion emit|validate` reads evaluation report files and
promotion records only. It never constructs a provider, never accepts live-model
or egress flags, and cannot mint `status=supported` from fixture reports.
`require_supported_promotion` is the fail-closed Python gate for promoting a
model, prompt, generation setting, or routing configuration.

## Stable Python Imports

These imports are public and stable within a major version:

- `review_sensei.ReviewRequest`
- `review_sensei.ReviewResult`
- `review_sensei.ReviewComment`
- `review_sensei.LearningEntry`
- `review_sensei.LearningProposal`
- `review_sensei.ReviewLimits`
- `review_sensei.ReviewCategory`
- `review_sensei.ReviewCategoryCatalog`
- `review_sensei.Stage`
- `review_sensei.ReviewConcurrencyPlan`
- `review_sensei.ConcurrencyGroup`
- `review_sensei.ProviderAdmission`
- `review_sensei.AdmissionLease`
- `review_sensei.AdmissionOutcome`
- `review_sensei.AdmissionRejected`
- `review_sensei.AdmissionCancelled`
- `review_sensei.ReviewService`
- `review_sensei.FindingLifecycle`
- `review_sensei.IncrementalReviewPlan`
- `review_sensei.ReviewContextCache`
- `review_sensei.ReviewRun`
- `review_sensei.ReviewTransaction`
- `review_sensei.RunOutcome`
- `review_sensei.ResourceBudget`
- `review_sensei.RecoveryArtifact`
- `review_sensei.CandidateFinding`
- `review_sensei.EvidenceReference`
- `review_sensei.VerificationResult`
- `review_sensei.PublishableReview`
- `review_sensei.CoverageManifest`
- `review_sensei.TotalWorkBudget`
- `review_sensei.ReviewConvergencePolicy`
- `review_sensei.BlockerCandidate`
- `review_sensei.BlockerAdmissionDecision`
- `review_sensei.RoundSessionState`
- `review_sensei.RoundAdmissionDecision`
- `review_sensei.resolve_review_convergence_policy`
- `review_sensei.evaluate_blocker_admission`
- `review_sensei.derive_blocker_candidate`
- `review_sensei.admit_review_result`
- `review_sensei.evaluate_round_admission`
- `review_sensei.observe_shadow_admission`
- `review_sensei.resolve_shadow_review_mode`
- `review_sensei.SequenceReport`
- `review_sensei.ObservedSequenceReport`
- `review_sensei.ObservedEvidenceIdentity`
- `review_sensei.ObservedExecutionMetrics`
- `review_sensei.ObservedFindingMetrics`
- `review_sensei.ObservedSequenceEvent`
- `review_sensei.SequenceStep`
- `review_sensei.replay_review_sequence`
- `review_sensei_github.observed.run_observed_review_sequence`
- `review_sensei.compare_sequence_policies`
- `review_sensei.SessionIdentity`
- `review_sensei.SessionRecord`
- `review_sensei.SessionLoadError`
- `review_sensei.SessionLoadReason`
- `review_sensei.SessionLoadResult`
- `review_sensei.LocalSessionLedger`
- `review_sensei.InMemorySessionLedger`
- `review_sensei.load_session_status`
- `review_sensei.mutate_reserved`
- `review_sensei.mutate_commit`
- `review_sensei.mutate_abort`
- `review_sensei.prepare_session_round`
- `review_sensei.complete_session_round`
- `review_sensei.prepare_review_transaction`
- `review_sensei.checkpoint_review_analysis`
- `review_sensei.load_review_transaction_for_publication`
- `review_sensei.complete_review_publication`
- `review_sensei.reclaim_abandoned_review_transaction`
- `review_sensei.plan_change`
- `review_sensei.verify_candidate`
- `review_sensei.verify_candidates`
- `review_sensei.PromotionRecord`
- `review_sensei.engine_digest`
- `review_sensei.prompt_digest`
- `review_sensei.promotion_record_from_reports`
- `review_sensei.validate_promotion_against_report`
- `review_sensei.require_supported_promotion`
- `review_sensei.validate_promotion_record`
- `review_sensei.prepare_publishable_review`
- `review_sensei.format_candidate_finding`
- `review_sensei.load_repository_learnings`
- `review_sensei.load_learning_feedback`
- `review_sensei.summarize_learning_feedback`
- `review_sensei.learning_digest`
- `review_sensei.LearningFeedback`
- `review_sensei.LearningDiagnostic`
- `review_sensei.load_review_categories_from_dir`
- `review_sensei.load_stages_from_dir`
- `review_sensei.SymbolAwareContextSelector`
- `review_sensei.SymbolAwareContextPolicy`
- `review_sensei.SourceContextSelection`
- `review_sensei.SourceContextCoverage`
- `review_sensei.plan_review_execution`
- `review_sensei.outcome_for_plan`
- `review_sensei.errors.ReviewSenseiError`
- `review_sensei.CompatibilityManifest`
- `review_sensei.validate_compatibility_manifest`
- `review_sensei.build_compatibility_manifest`
- `review_sensei.prove_release_identity`
- `review_sensei.CanaryBinding`
- `review_sensei.ChannelPromotionRecord`

`RunOutcome.to_dict()` produces a JSON-compatible document that validates
against `run-outcome.schema.json`; `run_outcome_exit_code` maps every
`FAILURE_RUN_STATUSES` value, including `action_required`, to exit code 1.
A live-cause handoff is an `action_required` result: an operator pause, a
no-progress verdict, or the per-head failed-attempt retry bound never yields a
clean review, and the outcome is never approval. Reviews are not bounded by a
PR-wide count, so there is no allowance to spend and no runner pre-check: the
reusable GitHub Actions workflow starts the review command directly and treats
the handoff as a non-passing check, skipping its publication and artifact
steps. The CLI reports the outcome and exit code and posts no maintainer
notice itself; a caller that wants an informational comment renders it from
the public diagnostics.
`emit_host_outcome` emits one sanitized stderr diagnostic line even without an
outcome artifact. Its reserved `stage_summary.baseline_recovery` field uses
`BASELINE_RECOVERY_REASONS`; `baseline_refresh` uses the explicit
`RECOVERABLE_FALLBACK_REASONS` subset defined in `review_sensei.baseline`.
Unknown values in either reserved field become `unverifiable-scope` on emitted
JSON, Actions summary and stderr surfaces. Other stage names retain their
existing schema contract. A successful outcome without a diagnostic emits no
stderr line.
`GitHubIssueCommentSessionLedger` is the hosted runner's own adapter and is
not part of this list, so removing its notice-publishing method is not a
contract change; a caller that relied on it posts the notice itself.
`ReviewConvergencePolicy.to_dict()`,
`BlockerAdmissionDecision.to_dict()`, and `RoundAdmissionDecision.to_dict()`
validate against the review-convergence schemas. `SessionRecord.to_dict()`
validates against `session-record.schema.json`. The record also carries the
operator pause bit and bounded finding dispositions, each protected by the
record digest. Operator modes apply
`admit_review_result` before GitHub publication; `legacy` keeps ADR 0032/0035
events. C3 persists PR-wide counters without refusing publication. C4 plans
verification from a complete compatible baseline and classifies later
findings before C2 admission. C7 replays frozen sequences and may shadow an
operator policy without changing GitHub events; the `github.reviews` approval policy is unchanged.
When an operator-ledger analysis uses the F1 handoff, `ReviewResult.to_dict()`
may include a `transaction` envelope validated by
`review-transaction.schema.json`. Its canonical result digest excludes that
envelope; `SessionRecord` stores the same identity and phase metadata but never
stores the result body. Publication must recompute and match the trusted
policy, effective configuration (including the provider identity/profile,
endpoint, timeout/output budget, and routing policy), evidence context, exact
base/head, and result
digest before broker exchange or publisher writes. Publication retries advance
the existing transaction and never increment completed-round counters.
The legacy `mutate_commit` / `complete_session_round` reservation APIs reject a
transaction-bearing record; transaction callers must use
`checkpoint_review_analysis` and `complete_review_publication` so the result
digest and publication phase remain bound.
An expired or witness-only session is recovered explicitly, never silently
reinitialized. Ledger loading reports `expired`, or reports unreadable state
when the enrollment witness has no record; every admission path then fails
closed with the recovery instruction. Only `SessionLedger.reenroll` may retire
that state, reachable as the authenticated maintainer command
`@reviewsensei review reenroll` (a write command, so it requires `--allow-write`).
The local ledger removes its enrollment witness before the record, so an
interrupted recovery leaves a loadable expired record rather than a witness
without a record. The GitHub-backed ledger rewrites its own expired marker
comment in place and re-creates the marker when it is absent, so the artifact
the broker witnessed is restored rather than left missing; no broker enrollment
has to be purged alongside it. A live, unreadable-but-present, or ambiguous
record is never re-enrolled, and a run that never obtained the publication
capability never records an enrollment witness at all. The broker's witness is
keyed by the verified head and its 90-day retention slides with each use, so an
active pull request that keeps extending its session is never mistaken for a
first enrollment.
`ReviewService.run` always returns a
`ReviewRun` with that envelope. `ReviewService.review` raises
`ReviewInputError` when resource budgets are exhausted; other failures surface
as `ReviewFormatError` or `ProviderError`. Statuses distinguish a clean review,
partial coverage, an intentional skip, provider or budget failure, publication
failure, and an already-published head. Resource budgets cap provider calls,
transport retries, structural retries, prompt/output bytes, and elapsed time.
When an unbound request supplies `current_key`, callers must also supply the
matching trusted `trusted_base_sha` and `trusted_head_sha`; the service rejects
an incomplete identity binding before orchestration.
For an identity-bound result whose local ledger already records
`publication_succeeded`, `github review` may return `already_published`
before broker exchange; this is an idempotent local-ledger recovery signal,
not a fresh publication.
An operator-ledger analysis retry for an identical committed transaction in
`publication_pending` or `publication_failed` returns
`action_required: publication_recovery_required`, with zero provider calls and
no ledger/budget mutation. A committed analysis does not prove a GitHub review
exists. Publication-only recovery must supply the original validated result,
matching trusted configuration/admission contexts, and reviewed diff to
`github review`; the ordinary freshness, ledger identity, policy, and marker
reconciliation gates still apply. Missing output is not reconstructed from
baseline findings or digests, and abandoned-analysis `review continue` does not
recover a completed analysis.
Local `--local-session` reviews retain their existing analysis-only duplicate
behavior; they do not promise GitHub publication.

Reusable runners publish only when analysis produced a result file. When
diagnostic retention is explicitly enabled, they retain the result, recovery
artifact, configuration/admission contexts, reviewed diff, and publication
outcome even after publication failure. Retention remains disabled for
`artifacts: none`; a plain workflow rerun cannot restore those discarded bytes.
Review-create failures report only a bounded HTTP status or transport category,
never response bodies, credentials, or raw exception details. A transport
failure remains ambiguous; reconciliation does not authorize a blind POST loop.

Closed diagnostic tokens are enumerated by `PUBLIC_DIAGNOSTICS` in
`review_sensei.outcomes`; `cancelled` is reserved for host-layer cancellation
and is not emitted by `ReviewService` today. The `structural_retries` field counts admitted corrections separately from
transport retries. Primary review permits up to three corrections on the shared
tracker. Discovery recovery records can retain all three. Reassessment retains
its existing limit. See [primary output corrections](shared-review-work.md#primary-output-corrections). Publication recovery loads an opt-in
`RecoveryArtifact`, revalidates
identity, expiry, integrity, and current publication policy, and never invokes
a model or writes trusted learnings or configuration.

`github review` accepts the matching `--configuration-context` JSON emitted
alongside an operator-ledger analysis, an optional `--evidence-context`
JSON, and an optional `--admission-context` JSON. These are trusted admission
inputs from the authenticated workflow or operator boundary, not arbitrary
request data; integrations crossing that boundary must derive them from the
trusted checkout and effective settings.
Only their canonical digests are persisted in the session ledger. Review
limits and stage prompt/source details are intentionally not part of the
configuration digest because publication does not re-run analysis; the
canonical result digest binds the bounded output instead.
The evidence context is a closed two-field identity (`evidence_policy` and
`snapshot_sha256`): `legacy` requires a null snapshot, while `confirmed`
requires the reviewed snapshot SHA-256. Unknown fields and inconsistent
policy/snapshot pairs are rejected before publication admission.
Hosted integrations that restore a durable baseline must also construct the
`current_key` for the exact repository, pull request, base/head pair, and
effective provider/model/profile/stage settings used by that request; the
GitHub application rejects a key bound to a different publication identity.

The admission context is the closed two-field document that carries those
verification-round inputs across the analysis/publication boundary:
`baseline` is the durable baseline document (or null on an initial round) and
`current_key` is the cache key the analysis actually admitted the round with.
Neither is reconstructible from the ledger record alone — the durable
transaction binds configuration, evidence, and policy digests, not the stage,
context, and learning digests that identify a review context — so an
operator-ledger analysis emits them for the publication of the same run. It
carries no prompt, diff, provider output, or rendered finding text.
`--admission-context` requires `--configuration-context`: the identity-bound
transaction is what makes the inputs meaningful, so a caller cannot supply the
classification state without it. On an initial round the null baseline makes
the key inert, and passing the artifact is harmless.

The analysis CLI keeps the existing `--session-ledger` reservation path
compatible by default. Pass `--transaction` to opt into the identity-bound
checkpoint independently of filesystem artifact export. Passing
`--configuration-context-output` also opts into that transaction and writes the
secret-free context artifact; omitting it is supported when the later
publisher can obtain the same trusted context through another operator
boundary. `--admission-context-output` writes the admission context described
above and, like the configuration artifact, opts into the transaction; both
artifacts are written before the round is checkpointed, so a failed write
cannot leave a durable round that publication cannot reconstruct. A round that
cannot be checkpointed (a review that is not `complete`) writes neither
artifact and fails with a non-zero exit, because a caller that publishes from
those artifacts cannot be told the round succeeded while they are missing.
`--transaction` without an artifact-output flag still returns the unusable
result together with its structured outcome.

An analysis that runs inside a GitHub-hosted job can resolve its session
ledger from the broker instead of the runner filesystem. `--github-session-ledger`
opens a broker-attested `review_session` for `--repository-id`, pull request,
and head, and reads and writes the same issue-comment marker the hosted
publication boundary uses, so rounds, baselines, and dispositions stay durable
across jobs that share no local disk. `--repository-id` and `--oidc-token`
are valid only with `--github-session-ledger`, and the broker session needs an
operator `--review-mode`; a session whose broker verdict is `known` but whose
marker is absent fails closed and requires a maintainer
`@reviewsensei review reenroll` rather than silently re-enrolling.
The local `--session-ledger` file stays the default for operator diagnostics.
An optional `reservation_owner` object carries the broker-authenticated
`run_id` and reviewed `head_sha` only while a reservation is held. It is covered
by the record digest and omitted for legacy records. Authenticated continuation
can reclaim abandoned analysis using the separate read-only `review_actions`
capability and live completion proof; it preserves PR-wide completed counters,
records one failure on the abandoned head, and cannot discard saved publication
work. See [ADR 0063](adr/archive/0063-authenticated-reservation-recovery.md).

`ReviewResult.to_dict()` produces a JSON-compatible document that validates
against `review-result.schema.json`.

Service-produced results also carry optional `continuation_scope_digest`, a
lowercase SHA-256 identity of the complete review request and effective execution
configuration. Reusing a partial result requires the same scope before planning
or provider execution. Missing or mismatching scope refuses continuation, so
legacy results remain readable but cannot supply reusable coverage. Same-source
continuation survives a fresh service instance and JSON round trip. This field
does not change the frozen v1 content digest, grant publication authority, or
replace independent transaction checks. Its serialized bytes count toward the
existing result limit. See [ADR 0102](adr/archive/0102-bind-partial-continuation-to-review-input.md).

Operational results always include the optional `review_status` key. Directly
constructed results default to `incomplete`; the trusted review service marks
its stage aggregate `complete`. Results parsed from legacy JSON without the
key are classified as `incomplete` and serialize explicitly, so approval paths
fail closed. Consumers that enforce the original v1 shape should treat this
additive field as an optional extension during the deprecation window.

When `--enable-symbol-context` is set, results may also include optional
`source_context` coverage (enabled flag, completeness, trusted-base snapshot,
languages, excerpt counts, and per-path outcomes). Per-path outcomes name the
bound that was reached, including `directory-truncated` for a capped
caller-directory listing and `relations-truncated` for a capped import or
caller candidate set. This field is omitted on the default document/learning
path. It never includes source text and does not change GitHub write, egress,
or approval defaults. The loader requires the schema's exact types and rejects
a malformed record rather than coercing it to defaults.

Results also serialize `evidence_policy`. Omitted or `legacy` identifies the
compatible single-pass comment mode. `confirmed` means `prepare_publishable_review`
replaced comments with candidates whose evidence exists in the exact reviewed
snapshot. Candidate text, excerpts, and source remain untrusted data: they
cannot expand tool, write, or egress permissions. Rejected, duplicate,
malformed, and insufficient-evidence candidates are unpublished, and
incomplete coverage is `partial` rather than a clean review. Published
confirmed findings include the claim, triggering conditions, severity
rationale, and bounded evidence locations—not hidden reasoning transcripts.

A second model's agreement is not proof and is not part of this contract.
Production enablement still depends on the evaluation policy in issue #33 and
the run/budget contract in issue #36. Automatic approval remains unchanged
except that an incompletely verified `confirmed` review cannot be approved.

`coverage_mode` is an additive v1 field (`full`, `incremental`, or
`fallback-full`) and is omitted for the default `full` mode.
`finding_lifecycles` is an optional array of `{fingerprint, state}` objects
and is serialized whenever records exist, including on a `full` review, so a
round trip does not reset lifecycle state. `ReviewComment` may include
`symbol`, `defect_kind`, and `evidence_id` for stable concern identity.
`category` is a presentation lens and is not part of that identity, so
reclassifying a finding does not open a second discussion; a comment without
`defect_kind` buckets under the canonical `unknown` kind. Legacy documents
without those keys remain valid.

`ReviewService.context_cache_key(request, *, profile="default", provider_override=None)`
resolves execution-aware incremental identity. It honors fixed-model adapter policy
and per-stage selections. Unknown effective models return `None`; callers may run
ordinary bounded analysis but cannot claim cache reuse. The pure
`build_review_context_cache_key` accepts an explicit/effective model and optional
exact stage bindings; routed stages require those bindings. The closed ten-field
serialized key shape is unchanged. Legacy keys remain readable and require full
bounded fallback rather than being assigned today's execution identity.

An incremental pass whose reviewed set is empty returns without calling a
provider. Its `summary` is engine-authored rather than provider output and
carries no findings, and the pass charges no provider call to the resource
budget. Approval is unchanged: the shared finalizer remains the sole approval
writer and still refuses to approve while unresolved blocking ReviewSensei
threads exist.

### Coverage and finding locations

`ReviewResult.coverage` is an optional additive v1 object. `ReviewService`
always emits it. Legacy or third-party results that omit the field keep the
compatible approval path and are not blocked solely for missing coverage; once
`coverage` is present, incomplete or partial states block auto-approval. Every enumerated changed path has one outcome:
`reviewed`, `partially-reviewed`, `excluded-by-policy`, `unsupported`, or
`budget-exhausted`. Incomplete enumeration marks the plan incomplete and is
never fully reviewed. When enumeration is incomplete, ``ReviewService`` sets
``review_status`` to ``incomplete``; partial per-path outcomes with complete
enumeration use ``partial``. Both values block auto-approval via
``review-incomplete`` / ``review-partial`` and ``coverage-incomplete`` /
``coverage-partial`` blockers.

`ReviewComment.side` is optional. Omitted or `RIGHT` is a new-file line, the
legacy right-side contract. `LEFT` is a deleted old-file line. `FILE` is a
path-level concern and omits `line`. The GitHub publisher validates those
locations against the exact snapshot and retains unrepresentable findings in
the review body instead of dropping them. That retention is a placement
downgrade only: the concern stays in the result and the reviewed paths keep
their coverage, so it never changes `review_status` or the coverage outcome.
File-level (`FILE`) findings are
always folded into the review summary body for every review event: GitHub's
batch create-review request type defines no file subject type and requires a
`position`, so a file-level entry is rejected with HTTP 422 regardless of the
review event. Inline threads are reserved for findings that carry a valid
snapshot line.

Placement is decided from host facts read through the adapter, not from a
finding's label alone. The publisher reads whether the target branch requires
conversation resolution — branch rules
(`pull_request.required_review_thread_resolution`) first, then classic branch
protection (`required_conversation_resolution.enabled`). A positive
requirement is conclusive, and only a conclusive absence permits optional
inline threads; an unreadable, unparseable, or unexpected response leaves the
state unknown, which fails closed to the body and never creates a thread the
branch would require to be resolved. A finding that blocks approval, or a finding awaiting a human assessment, keeps
its inline thread when it carries a valid `RIGHT` or `LEFT` snapshot line,
including when the branch requires conversation resolution. The review body
keeps a finding when the review is advisory, the anchor is `FILE` or otherwise
unpublishable (missing path, missing line, or a binary file), the finding is
optional and advisory threads are disabled, the finding is optional and
conversation resolution is required or unknown, or the formatted inline comment
exceeds its configured byte limit. That oversized comment moves to the body as
one finding; it is not split, and the rest of the review stays eligible for
inline placement. A line is never invented to force an inline comment. The
body states placement once, using the rule that decided it, so a reader learns
why the feedback is not an inline thread without re-deriving the planner's
order; the explanation is not repeated per finding.

Per-request `ReviewLimits` are unchanged. Opt-in `--orchestrate-large-changes`
partitions a larger change into bounded chunks under a separate
`TotalWorkBudget` (default 8 chunks and 8 provider calls, each with a ceiling
of 64). `ResourceBudget` defaults to 8 provider calls and a 600-second run
deadline, with ceilings of 64 calls and 1,800 seconds. The CLI and
`plan_change` read ceiling widens to `TotalWorkBudget.max_total_diff_bytes`
(8 MiB) in orchestration mode; the default single-request path remains bounded
by `ReviewLimits.max_diff_bytes` (1 MiB). Related changed paths are named in
chunk instructions; trusted context and write permissions are not expanded.

### Finding classification and presentation

`ReviewComment` accepts optional, independent classification fields. `blocking`
is a boolean that determines whether the finding prevents approval;
when omitted, only case-insensitive preferred `critical`/`high` values are
blocking; missing, lower-severity, and legacy free-form values are non-blocking.
`severity` uses the preferred `critical`, `high`, `medium`, or `low`
values to describe likely impact; `fix_effort` uses `trivial`, `small`,
`moderate`, `large`, or `unknown` to describe remediation scope; and `category`
remains the configured lens id that produced the finding.
Classification labels are bounded by the provider-text limit, must be
printable, and are Markdown-escaped at render time; this keeps legacy values
readable without allowing control-character or structural injection or
oversized formatted publication bodies.

The provider-neutral presentation layer renders available labels on inline
comments and appends deterministic summary counts grouped by blocking state,
severity, and lens, plus a quick-win count for trivial/small effort. Results without classification
metadata keep their existing summary and inline body text byte-for-byte. The
GitHub publisher applies this rendering without changing marker hashing, exact
head checks, event selection, location validation, or duplicate reconciliation.

Advisory mode changes enforcement, not severity or disposition. Its summary
heading states that enforcement is disabled and its next action states that the
findings do not affect the review gate; the heading, count line, and section
heading describe a serious finding as a defect rather than relabeling it as an
optional improvement, and optional feedback keeps its explicit "This is not
required for this PR." statement. The summary claims an approval only after an
actual successful approval operation; every other run distinguishes no required
fixes found, approval withheld (with the reason), and an incomplete review, and
an advisory review never claims an approval it did not perform.

## Provider Protocol

Provider adapters implement a small protocol and live under
`src/review_sensei/providers/`:

```python
class ReviewProvider(Protocol):
    name: str
    model: str | None

    def complete(self, request: ProviderRequest) -> ProviderResponse: ...
```

Providers translate a validated `ProviderRequest` into their native API and
return a normalized `ProviderResponse`. They must not import GitHub SDKs, must
read bounded response bodies, and must sanitize transport errors before they
reach the review service. Timeout and network failures should raise
`ProviderError(transient=True)`.

The `openai` selector fixes Chat Completions to the first-party HTTPS
endpoint. The `openai-compatible` selector also supports an explicitly
authorized [gateway](explicit-llm-routing.md#choosing-a-chat-endpoint).
Both require a key and reject redirects and incomplete generations.
The built-in `openrouter` adapter targets the allowlisted
`https://openrouter.ai/api/v1` Chat Completions endpoint, requires
`OPENROUTER_API_KEY` (resolved only at the CLI boundary), and applies a typed
`OpenRouterRoutingPolicy` (upstream provider slug, no fallbacks, deny data
collection, ZDR). Named registry profiles are deterministic presets:
`local-private`, `fast-triage`, `deep-verification`, `openrouter-sonnet`, and
`openrouter-gpt` (with `local`, `private`, and `local/private` aliases for the
first). Profiles carry bounded timeout/output-token budgets, `json_object`
structured output, endpoint/credential policy, optional OpenRouter routing
policy, `qualification_status`, and `permitted_fallback: none`. New OpenRouter
profiles start `unqualified` and cannot pass `validate_profile_promotion` until
separate qualification evidence exists. A stage JSON file may set
`provider_profile` to a canonical profile name. Unprofiled and `local-private`
runs cannot select a remote stage profile; a remote run may narrow a stage to
`local-private`. Routing never forwards one profile's credential to another
endpoint and never escalates models after a failure.
`ProviderSettings.for_profile()` never reads the environment or forwards a
credential to a profile that disallows it.

Ollama, fixture, and `openai-compatible` share a conformance suite covering
request/result shape, malformed envelopes, resource limits, timeout/cancellation,
redirects, missing credentials, rate limits, and sanitized errors. Observed
provider/model values are recorded on `ProviderResponse`; an optional
`revision` is recorded when the adapter can observe one (`system_fingerprint` or
response model id). `revision` is internal adapter metadata bounded by
`ReviewLimits.max_revision_bytes`; it is not part of the public evaluation-report
or `ReviewResult` schemas and is not persisted in run outcomes. Promotion flows
may aggregate an observed revision separately as `observed_revision`.
Fixture-only promotion records cannot certify a named profile;
`validate_profile_promotion` requires supported live evidence that matches the
profile's adapter and allowed models.

The adapter's default endpoint allowlist contains only `https://api.openai.com`.
An operator who intentionally owns a different HTTPS-compatible service must
construct the adapter with `allow_custom_endpoint=True`, use an unprofiled
`--allow-custom-endpoint` invocation, or declare `advanced.endpoint.base_url`
and `advanced.endpoint.allow_custom_endpoint: true` in the selected canonical
configuration. YAML permission applies only to that endpoint; a different
`--base-url` requires its own CLI opt-in. Named profiles keep their fixed
endpoint policy. The reusable workflow exports permission from the frozen
trusted policy commit into both review and reply commands; pull-request head
configuration and workflow caller inputs cannot grant it. This explicit opt-in
acknowledges that review data and the supplied bearer credential leave the
machine. The default opener rejects redirects and reuses a verified TLS context
from the system CA store (or a regular file named by `SSL_CERT_FILE`). Injected
openers are test/transport seams and are responsible for preserving the same
no-redirect policy. Ollama local and Cloud profiles are independent paths; the
Cloud profile is the explicit Ollama egress option.

## Architecture audit v1

The [advisory exchange](architecture-audit.md) defines the pinned baseline, request, report, standalone command and replay contract. The plan and execution receipt are diagnostic sidecars. Neither has PR authority.

## CLI Contract

The command is `review-sensei`. Supported flags are:

| Flag | Environment | Purpose |
| --- | --- | --- |
| `--version` | none | Print the installed ReviewSensei version and exit |
| `--diff` | none | Required unified diff file path |
| `--profile` | none | Named provider profile (`local-private`, `fast-triage`, `deep-verification`, `openrouter-sonnet`, `openrouter-gpt`). A profile selects its own provider, model, endpoint, credential, and timeout, so `--profile` alone is a complete invocation; an explicit `--provider` is optional and must match it when supplied |
| `--provider` | `REVIEWSENSEI_PROVIDER` | Canonical backends are `local-ollama`, `cloud-ollama`, `openai`, `openai-compatible`, `openrouter`, `gemini` (core CLI), and `fixture` |
| `--base-url` | none | Explicit endpoint override. A non-allowlisted OpenAI-compatible endpoint requires an explicit CLI opt-in or permission bound to the same URL in YAML; no environment variable can move a review endpoint |
| `--allow-custom-endpoint` | none | Allow an `openai-compatible` base URL outside `api.openai.com`; CLI opt-in authorizes the invocation URL; YAML permission authorizes only its declared `base_url`. Never valid with `--profile` |
| `--model` | `REVIEWSENSEI_MODEL` | Explicit model override validated against the selected backend |
| `--api-key-env` | none | Name of environment variable holding the API key |
| `--timeout-seconds` | none | Finite positive provider timeout; defaults to the selected backend's documented timeout. NaN/infinity are rejected before dispatch. The 3,600-second YAML ceiling does not add a new CLI override ceiling; existing request/run budget bounds still apply |
| `--review-evidence` | none | Additional private [one-stage evidence](protocol/review/v1/typed-cli.md) output. Local CLI only; also requires `--output`, `--outcome`, `--evidence-request`, `--format json`, `--exit-semantics review` and `--no-learning-proposals` |
| `--evidence-request` | none | Frozen trusted admission and bounded postimage snapshot; valid only with `--review-evidence` |
| `--format` | none | Review output format: `text` (default, readable terminal text), `markdown`, or `json` (the versioned `review-result` document) |
| `--exit-semantics` | none | `review` (default) selects the 0/1/2 review exit contract; `operational` keeps the host/launcher 0/1 contract |
| `--local-session` | none | Run one explicit persistent-local session: opt into the identity-bound transaction and store its ledger in the platform per-user state directory |
| `--repository` | none | Repository identifier |
| `--pull-request` | none | Pull request number |
| `--title` | none | Review title metadata |
| `--instructions` | none | Additional reviewer instructions |
| `--learning-root` | none | Trusted target-branch checkout root |
| `--learning-directory` | none | Repository-relative learnings directory |
| `--context-root` | `REVIEWSENSEI_CONTEXT_ROOT` | Trusted target-branch context root |
| `--enable-symbol-context` | `REVIEWSENSEI_ENABLE_SYMBOL_CONTEXT` | Opt in to bounded Python symbol-aware source context from trusted base |
| `--base-sha` | none | Trusted base commit SHA required when symbol-aware context is enabled |
| `--head-sha` | none | Untrusted head SHA recorded only as coverage metadata |
| `--symbol-context-allowed-path` | none | Allowed repository-relative path pattern for symbol-aware context |
| `--symbol-context-max-files` | none | Maximum files selected by symbol-aware context (default 16) |
| `--symbol-context-max-bytes` | none | Maximum total bytes selected by symbol-aware context (default 131072) |
| `--symbol-context-max-depth` | none | Maximum relationship depth (default 1) |
| `--no-learning-proposals` | none | Do not request durable learning proposals |
| `--orchestrate-large-changes` | none | Opt in to bounded chunk orchestration under the total-work budget |
| `--review-mode` | `REVIEWSENSEI_REVIEW_MODE` | Review-convergence mode for doctor/plan/github: `merge-focused` (default), `advisory`, or `strict`. Explicit historical `legacy` configuration must migrate to `merge-focused` before inference or writes; resolution raises `ReviewModeRetiredError` (a `ReviewInputError` subclass) at flag/env resolution time, before `run_doctor`, `build_plan`, or inference work begins. |
| `--session` / `--ci` | none | For `doctor`, check session-backed PR automation admission (`automation-admission`). Enabled automatically when `--session-ledger` or `REVIEWSENSEI_SESSION_LEDGER` is set. Without these flags, `doctor` checks local workstation readiness only and exits `0` when configured checks pass |
| `--session-ledger` | `REVIEWSENSEI_SESSION_LEDGER` | Local directory for the C3 durable session ledger (doctor/plan display; `github review` write-through). The GitHub review flag does not affect `reply` or other GitHub subcommands. Requires repository and pull-request identity |
 | none | `REVIEWSENSEI_REVIEW_SHADOW` | Observation-only operator mode (`advisory`, `merge-focused`, or `strict`). Never changes GitHub publication; `legacy` is rejected |
| `--categories-dir` | `REVIEWSENSEI_CATEGORIES_DIR` | Review category directory |
| `--stages-dir` | `REVIEWSENSEI_STAGES_DIR` | Trusted-base stage directory |
| `--output` | none | Write JSON to a file instead of stdout |
| `--configuration-context-output` | none | Write the trusted, secret-free configuration context needed to publish an identity-bound result; requires an operator `--review-mode` and a session ledger (`--session-ledger` or `--github-session-ledger`). Protect the emitted file because it becomes trusted admission input for the later `github review` command |
| `--admission-context-output` | none | Write the trusted admission context (durable baseline plus current cache key) that the later `github review` of the same run needs to classify a verification round; implies the identity-bound transaction and shares its ledger, mode, and identity requirements |
| `--transaction` | none | Explicitly opt into the identity-bound analysis/publication checkpoint without requiring a local configuration-context file; requires an operator `--review-mode`, a session ledger (`--session-ledger` or `--github-session-ledger`), and exact repository/PR/base/head identity |
| `--github-session-ledger` | none | Resolve the identity-bound session ledger from a broker-attested `review_session` for the comment marker of `--repository-id`/`--pull-request`/`--head-sha` instead of the runner filesystem; requires `--transaction` (or an artifact-output flag) and an operator `--review-mode` |
| `--repository-id` | none | Numeric repository id the hosted session marker is scoped to; valid only with `--github-session-ledger` |
| `--oidc-token` | none | OIDC token used to open the hosted session; the environment's token request is used when omitted; valid only with `--github-session-ledger` |
| `--app-slug` | none | App login whose comments are trusted as session markers (default `reviewsensei[bot]`); consulted only when `--github-session-ledger` resolves a hosted ledger |

Stage and category catalogs are trusted operator configuration. Hosted reviews
read them only from the reviewed trusted base checkout (the validated base
SHA), never from the pull-request head. Manual dispatch `stages_dir` /
`categories_dir` override repository variables `REVIEWSENSEI_STAGES_DIR` /
`REVIEWSENSEI_CATEGORIES_DIR`. Empty values keep the packaged defaults. Unsafe
paths, symlinks, malformed schemas, unknown keys or category references, and
budgets above the public ceilings fail before any provider call.

A pipeline stage whose configured lenses are all inactive for the changed paths
makes zero provider calls. A category-less stage that declares an independent
output (for example a summary-only stage) still makes one provider call. Cloud
and local CLI/workflow invocation share this applicability rule.

Generated callers pass `stages_dir` and `categories_dir` only when those inputs
exist on the public reusable runner they reference. Compatibility tests fail
before release if a caller `with:` key is absent from
`review-sensei-run.yml` `workflow_call.inputs`.

A local review writes one document in the selected format to stdout or
`--output`: readable terminal text by default, GitHub-flavored Markdown with
`--format markdown`, or the versioned `review-result` document with
`--format json`. Warnings, diagnostics, and the final status and reason lines
stay on stderr, so machine output is never polluted. Stdout and stderr carry
UTF-8 regardless of the platform's default codec, so a legacy console codec
cannot fail an otherwise completed review. Provider text is escaped
in the Markdown format, so it cannot restructure the document or hide parts of
it. Only an invocation rejected before inference writes no
document: a review that was admitted writes the bounded document it produced,
including one that could not complete, and a repeated local session whose
round is already published writes no new document. The review exit contract is
`0` for a completed review with no required fixes or required decisions, `1`
for a completed review with required fixes remaining and no pending human
decisions, and `2` when the review could not complete, its input was invalid,
or a human decision (`required_decisions`) or operator intervention is
required (including when both required fixes and required decisions remain). An unchanged repeated local
session exits `2` with `already_published`: the persisted round is served
instead of paying for a second inference call. Exits `1` and `2` add one
`review-sensei: reason=<token>` line on stderr, and the exit is unchanged by
the selected format. `--exit-semantics operational` keeps the host/launcher
`0`/`1` contract for callers that select a lane from it.

Ctrl+C is a separate cancellation outcome: all Python and native CLI entry
points return `130` after command-specific cleanup, with one
`review-sensei: cancelled` stderr line and no traceback or PyInstaller failure
banner. Cancellation does not authorize approval, complete coverage, or a
fresh durable budget.

A local review needs no GitHub identity, OIDC token endpoint, broker, or hosted
state. `--local-session` is the one explicit persistent-local-session
operation: it stores the durable session ledger in the platform per-user state
directory (`~/Library/Application Support/review-sensei` on macOS,
`%LOCALAPPDATA%\review-sensei` on Windows, `$XDG_STATE_HOME/review-sensei` or
`~/.local/state/review-sensei` elsewhere) so repeated runs of the same change
reuse one session, and `--session-ledger` still overrides that location. The
session identity follows the working copy root, so invoking the CLI from a
subdirectory of one Git checkout keeps one session, while renaming or moving
that root starts a new one. A local session binds derived 40-character content
digests, not Git object ids, as its base and head revisions (`base_sha` and
`head_sha` in the outcome document); repeated runs of one change keep the same
revision. Local replay hashing also binds effective review inputs (such as
configuration, model, review mode, instructions, and context/learning trees)
under finite streaming bounds (`1 MiB` per config file, `512` files and `8 MiB`
total per tree); when a tree or file exceeds those bounds or is unreadable,
replay reuse is disabled for that invocation with a fresh non-reusable digest
and an explicit `replay_disabled_reason` (`file_count_exceeded`,
`byte_budget_exceeded`, or `io_error`).

`REVIEWSENSEI_PROVIDER` selects the canonical backend and `REVIEWSENSEI_MODEL`
overrides its model. Those are the two supported environment overrides for
backend resolution; endpoint, timeout, and credential selection come from flags
or backend defaults, and a backend that needs no credential never receives one
implicitly. Selecting hosted `openrouter` is the operator egress
acknowledgement; the reusable workflow rejects `allow_unqualified_profile=true`,
does not forward `--allow-unqualified-profile`, and only runs models on the
published hosted allowlist. OpenRouter requires the customer-owned
`OPENROUTER_API_KEY` secret; Ollama Cloud requires `OLLAMA_API_KEY`.

`review-sensei --version` reads package metadata and prints an exact `X.Y.Z`
version. This is the version recorded by the portable manual GitHub Actions
workflow before a review runs.

The command also supports workflow helper subcommands for hosted runs:

```bash
review-sensei resolve-hosted-openrouter both
```

`resolve-hosted-openrouter` accepts `model`, `upstream`, or `both`. It reads
hosted workflow environment variables (`MODE`, `CALLER_MODEL`,
`HOSTED_REVIEWSENSEI_MODEL`, optional `BACKEND_MODEL`/`BACKEND_DEFAULT`, and
`OPENROUTER_UPSTREAM_PROVIDER`), validates the model against the published
hosted OpenRouter allowlist, and prints the resolved value to stdout. The
`both` action emits `model<TAB>upstream` with no trailing newline; the reusable
workflow depends on that exact tab-separated format when deriving
`OPENROUTER_UPSTREAM_PROVIDER`.

The command also supports a `prepare-diff` subcommand for portable diff
preparation in consumer repositories:

```bash
review-sensei prepare-diff \
  --base-ref main \
  --head-ref feature \
  --head-repository owner/repo \
  --repository . \
  --output pr.patch \
  --max-diff-bytes 1048576 \
  --max-diff-lines 50000 \
  --max-diff-files 500 \
  --max-diff-hunks 5000
```

| Flag | Purpose |
| --- | --- |
| `--base-ref` | Base ref to validate and resolve |
| `--head-ref` | Head ref to validate and resolve |
| `--head-repository` | Optional `owner/repo` slug for fork review |
| `--repository` | Local target repository root |
| `--output` | Unified diff output path |
| `--max-diff-bytes` | Tighten the public diff byte ceiling |
| `--max-diff-lines` | Tighten the public diff line ceiling |
| `--max-diff-files` | Tighten the public diff file ceiling |
| `--max-diff-hunks` | Tighten the public diff hunk ceiling |
| `--version` | Print the installed ReviewSensei version and exit |

`prepare-diff` validates refs and optional repository slugs before invoking
git, fetches only explicit refs with list-based argv, resolves base/head to
commit OIDs, verifies a merge base exists, and writes a bounded triple-dot diff.
It never checks out or executes head code. The `head_remote` parameter exists
only as a Python test seam; the workflow does not expose it. The example
workflow additionally binds checkout to the repository default branch and
requires a maintainer-controlled `ollama` self-hosted runner for its local
provider default.

The command also supports bounded offline `doctor` and `plan` subcommands.
They share the same top-level command dispatch as `prepare-diff`, `evaluate`,
and `github` (`argv[0]` selects the parser) and never construct a provider or
write to GitHub.

```bash
review-sensei doctor --json
review-sensei plan --diff pr.patch --repository owner/repo --json
```

`plan` analyzes a supplied diff with the same bounded `analyze_diff` path as
review. Without `--diff`, the plan is incomplete rather than ready. Optional
`--base-sha` and `--head-sha` record snapshot identity when supplied.

Consumers checking a frozen local candidate may request only the original
text diff inventory:

```bash
review-sensei plan --diff candidate.patch --json --diff-inventory-only
```

The wheel's `diff-inventory.schema.json` defines this standalone JSON record.
`diff_sha256` hashes the exact supplied UTF-8 bytes, including line endings.
`paths` and the original 1-based `hunks` (`index`, `path`) are in patch
order, before any review batching. A textual deletion uses its old path.
Consumers must compare the digest with the frozen diff, then compare these
paths with `CoverageManifest.enumerated_paths` and the hunk keys with the
complete native coverage. This record does not prove a snapshot's commit IDs,
coverage, or approval.

This mode takes only `--diff` and `--json`. It does not load review configuration,
provider settings, or the session ledger. It emits no patch text, makes no
provider calls, and does not write to GitHub. It refuses malformed or incomplete
inventories, binary, rename/copy, non-regular and mode changes, records without
text hunks, and inputs or outputs beyond 1 MiB. Each file must declare its
regular Git mode (`100644` or `100755`): on the `index` line for a modification,
or on the matching `new file mode` or `deleted file mode` header. A mode-less
patch cannot establish file type and is refused, even if its text hunks parse.
A refusal exits 2 without emitting a partial inventory. Ordinary plan still
accepts plain unified diffs, and ordinary plan output and review behavior are
unchanged.

Doctor and plan also report the resolved review-convergence policy
(`merge-focused` by default via `REVIEWSENSEI_REVIEW_MODE` / `--review-mode`).
By default, `review-sensei doctor` checks local workstation readiness and exits
`0` when package, packaged-asset, provider, and directory checks pass. Pass
`--session` or `--ci` (or set `--session-ledger` / `REVIEWSENSEI_SESSION_LEDGER`)
to evaluate the `automation-admission` session-ledger check, which exits `2`
when no ready session ledger exists. When `--session-ledger` or
`REVIEWSENSEI_SESSION_LEDGER` is set with a repository and pull-request
identity, doctor and plan also report the C3 session counters or an explicit
missing/expired/tampered status. Doctor and plan never write the ledger.
`legacy` remains compatible with ADR 0032/0035 publication; when a session
ledger is configured, publication may initialize a display-only record but
never reserves or counts a round.
Operator modes also report C4 verification scope:
`legacy` stays unscoped; after a completed initial review the next pass is
`verification` over existing concerns plus changed and related paths, and
late blockers need `new-regression` or `substantiated-missed-defect`.
Operator modes apply `evaluate_blocker_admission` before GitHub review events
and do not change the `github.reviews` approval policy.
`REVIEWSENSEI_REVIEW_SHADOW`
displays an observation-only operator policy in doctor/plan without changing
publication. See [ADR 0046](adr/archive/0046-evidence-based-blocker-admission-and-review-loop-convergence.md)
and [ADR 0051](adr/archive/0051-sequential-evaluation-and-shadowing.md).
`doctor --network` performs read-only GET probes and never mints a token or
sends a generation request.

The command also supports a `learnings` subcommand for advisory lifecycle
diagnostics and opt-in finding feedback. It never mutates approved knowledge,
never constructs a provider, and never treats missing feedback as approval.

```bash
review-sensei learnings diagnose --learning-root /path/to/target-branch --json
review-sensei learnings feedback --file feedback.json --json
review-sensei evaluate --mode fixture --corpus evaluation/v1/corpus.json \
  --compare-learnings --learning-root /path/to/target-branch
```

`--compare-learnings` is fixture-only. Selection reuses the same
`LearningStore.selectable_entries` rule a review uses, so active entries that
are superseded stay out of both. Reported precision/recall/false-positive
deltas are estimates from the same synthetic cases with and without selected
approved learnings, not causal proof from production feedback.

The `--compare-learnings` exit code is the with-learnings fixture result
(`with_learnings_passed`), matching plain `evaluate --mode fixture`.
`without_learnings_passed` is reported in the document but deliberately does
not affect the exit code: the without-learnings arm is a baseline that may
legitimately fail, and failing the command on it would block the very
comparison an operator runs to judge a learning. Read both fields when using
the comparison as promotion evidence.

`learnings diagnose` requires an explicit `--learning-root`. Per
[ADR 0005](adr/0005-lens-context-sources.md) the trusted target/base checkout
is always supplied; the CLI never implicitly scans the current directory.

`learnings feedback` reports `known_learning_ids_scope`. It is `store` when
`--learning-root` supplied an approved store and `unset` otherwise; when it is
`unset`, `known_learning_ids_without_feedback` is empty because no store was
loaded and must not be read as "every known learning has feedback".

The command also supports offline `evaluate-convergence` replay of a frozen
synthetic sentinel against a convergence policy. It never constructs a
provider or writes to GitHub. The publication default is `merge-focused`;
`--compare-default` reports both arms. Rounds are uncounted, so the replay
payload carries no cap or remaining-allowance fields. See
[ADR 0051](adr/archive/0051-sequential-evaluation-and-shadowing.md) and
[ADR 0055](adr/archive/0055-merge-focused-default-and-legacy-retirement.md).

`--observed` writes an observed-convergence report through
`review_sensei_github.observed.run_observed_review_sequence`.
That runner is not a package-root import, so `import review_sensei` does
not load the GitHub host adapter. Import it from
`review_sensei_github.observed`. The `hosting.github` package
does not re-export it. A completed `--observed` run with unmet gates
writes the report and exits 1. Invalid input, including `--review-mode
legacy`, exits 1 without a report. In that report, `approval_events` is
the measured whole-run approval total and is never a remaining allowance,
and `completed_verification_rounds` is counted history the harness reports;
the report carries no round-cap field because no round is bounded by count.
`--source-identity` and `--workflow-identity` are recorded as the operator
asserts them. The harness does not authenticate those values as a Git SHA
or workflow ref.

```bash
review-sensei evaluate-convergence --json --compare-default
```

The review exit contract is stable:

| Code | Meaning |
| --- | --- |
| `0` | The review completed and no required fixes or required decisions remain |
| `1` | The review completed with required fixes remaining and no pending human decisions |
| `2` | The review could not complete or requires human intervention: invalid input, partial coverage, a failed provider or publication, an exhausted budget, an already-published session round (`already_published`), or a human decision (`required_decisions`, including when required fixes also remain) |

A review that could not complete writes a structured
`review-sensei: reason=<token>` line to stderr naming the cause, and it still
writes the bounded `review-result` document it produced to stdout or
`--output` when it has one; only an invocation rejected before inference leaves
no document, and an already-published round leaves no new document.
`--format` never changes an exit code. Hosts and launchers that
select a lane from the historical contract pass `--exit-semantics operational`
instead: it returns `1` only for the failure statuses (`provider_failed`,
`budget_exhausted`, `publication_failed`, `action_required`) and `0` otherwise,
including a completed review with required fixes.

The operator subcommands keep their own codes:

| Code | Meaning |
| --- | --- |
| `0` | `doctor` configured checks passed (local workstation checks by default, plus session admission with `--session` / `--ci` / `--session-ledger`); `plan` ready; `learnings` diagnostics/feedback rendered; `evaluate-convergence` replayed |
| `1` | Input, validation, provider, formatting, or filesystem failure |
| `2` | `doctor` action required (including missing/unready session ledger under `--session` / `--ci`) or diagnostic validation error; `plan` validation error |
| `3` | `doctor` requested probe unverifiable with current permissions; `plan` incomplete (no diff) |

## Error Categories

Expected failures expose `error_category` on the exception class:

| Class | Category |
| --- | --- |
| `ReviewInputError` | `input` |
| `ReviewModeRetiredError` (subclass of `ReviewInputError`) | `input` |
| `ReviewFormatError` | `format` |
| `LearningLoadError` | `learning` |
| `ContextLoadError` | `context` |
| `ProviderError` | `provider` |
| `GitHubAuthConfigurationError` | `github_auth_configuration` |
| `GitHubAuthUnavailableInstallationError` | `github_auth_unavailable_installation` |
| `GitHubAuthInsufficientPermissionError` | `github_auth_insufficient_permission` |
| `GitHubAuthTransientError` | `github_auth_transient` |
| `GitHubAuthError` | `github_auth` |
| `GitHubWebhookSignatureError` | `github_webhook_signature` |
| `GitHubWebhookError` | `github_webhook` |
| `GitHubSetupError` | `github_setup` |
| `GitHubSetupTransientError` | `github_setup_transient` |
| `GitHubOIDCError` | `github_oidc` |
| `GitHubOIDCInvalidTokenError` | `github_oidc_invalid_token` |
| `GitHubOIDCAudienceError` | `github_oidc_audience` |
| `GitHubOIDCIssuerError` | `github_oidc_issuer` |
| `GitHubOIDCExpiredError` | `github_oidc_expired` |
| `GitHubOIDCSignatureError` | `github_oidc_signature` |
| `GitHubOIDCClaimsError` | `github_oidc_claims` |
| `BrokerPolicyError` | `broker_policy` |
| `BrokerRateLimitError` | `broker_rate_limit` |
| `BrokerRejectionError` | `broker_rejection` |
| `ReviewSenseiError` | `unknown` |

`ProviderError` also exposes `transient`:

```python
try:
    response = provider.complete(request)
except ProviderError as exc:
    if exc.transient:
        # Retry only after a bounded delay.
        ...
```

Transient failures are network timeouts and equivalent transport errors.
Malformed provider envelopes, oversize responses, and invalid HTTP statuses are
not transient.

## GitHub App Auth Contract

Optional GitHub App-identity publication uses the narrow authentication
adapter documented in [`docs/github-app-auth.md`](github-app-auth.md):

```python
from review_sensei_github import (
    EnvPrivateKeySource,
    GitHubAppAuth,
    RequestedPermissions,
)

auth = GitHubAppAuth(
    app_id=123456,
    private_key_source=EnvPrivateKeySource("GITHUB_APP_PRIVATE_KEY"),
)
token = auth.installation_token(
    installation_id=789,
    repository="owner/repo",
    requested_permissions=RequestedPermissions({"pull_requests"}),
)
```

`GitHubAppAuth` signs short-lived App JWTs with an injectable private-key
source and exchanges them for installation access tokens scoped to a
repository and requested permission set. Cached tokens are keyed by
installation, repository, and permission scope and refresh before expiry.
Installation tokens are opaque variable-length strings. Auth errors expose the
stable categories listed above and do not include private keys, JWTs,
installation tokens, authorization headers, or API bodies.

## GitHub App Webhook And Setup Bootstrap Contract

Optional App installation bootstrap uses webhook signature verification and an
idempotent setup pull request service. Public entry points include:

```python
from review_sensei_github import (
    EnvWebhookSecretSource,
    SetupPullRequestService,
    WebhookVerifier,
)
```

`WebhookVerifier` accepts a `X-Hub-Signature-256` header, validates the
delivery body with a bounded read, rejects empty or missing webhook secrets,
rejects duplicate delivery ids, and returns `VerifiedDelivery` metadata for
supported installation events. Setup writes only happen for
`installation.created`, `installation.new_permissions_accepted`, and
`installation_repositories.added`. The service creates one setup branch/PR per
selected repository from `VerifiedDelivery.repositories` (or the single
`repository` fallback), checks for existing branches and pull requests before
writing, and never includes private keys, installation tokens, raw webhook
bodies, authorization headers, or GitHub API bodies in generated files or PR
bodies.

`SetupPullRequestService` talks to GitHub through a transport that implements
the documented setup protocol. A transport that implements
`ensure_repository_variables` must also implement
`migrate_retired_review_mode_variable`, added by the merge-focused cutover:
the method rewrites only an exact retired `REVIEWSENSEI_REVIEW_MODE` value to
its supported replacement and reads the stored value back, because the Actions
variables API has no conditional write and a write status is not evidence of
what was stored. A transport that predates the method fails setup with an
explicit `github_setup` error naming the required method instead of an
attribute error, so the added method is a detectable, required protocol change
when upgrading.

The structured setup result carries `review_mode_migration` when a retired
value was present: `"observed"` when the rewrite read back as the replacement
and `"not_observed"` when it did not (which also emits a
`review_mode_migration_not_observed` warning). The field is absent when there
was no retired value to migrate.

Setup and webhook errors expose the stable categories listed above. Webhook
signature failures use `github_webhook_signature`; malformed or duplicate
deliveries use `github_webhook`; setup validation failures use `github_setup`;
transient GitHub setup transport failures use `github_setup_transient`.
Sanitized messages do not include secret markers or untrusted response bodies.

## Migration And Rollback

Schema migrations are source-compatible when possible: add optional fields
inside v1 without changing required field meaning. For breaking changes,
introduce a new schema version and keep the old schema importable until the
next major release.

Concurrency keys are part of host behavior. If a key encoding changes, older
runs and newer runs can create separate workflow/provider groups. Treat that as
a migration event, drain or cancel active older runs deliberately, and update
host configuration before rollback.

Rollback is code-only for review limits, schemas, and error metadata: revert
the package change and restore the prior imports/configuration. No stored
review data migration is required.

## Issue-64 and Issue-97 publication contracts

`ReviewPublisher` reconstructs a typed `ReviewResult`, applies
`prepare_publishable_review` for the configured evidence policy, revalidates all
locations against the exact diff, rereads the open non-draft same-repository PR
head, and submits one App-authored review whose formatted summary and inline
comments append the fixed follow-up instruction `To discuss this finding, reply
with @reviewsensei followed by your question.` and the maintainer commands
`@reviewsensei I reviewed the media files and I approve` and
`@reviewsensei override RS-ABCDEF acceptable risk` and
`@reviewsensei override RS-ABCDEF RS-123456 acceptable risk`. Up to 10 IDs
can be named in the same comment, separated by spaces or commas. An override re-checks approval on this commit
without a new AI review. Use `@reviewsensei review status` to inspect the saved
state. In v6, `@reviewsensei verify` rechecks approval without new inference
when there is an authenticated complete current review to reuse; otherwise it
can start fresh bounded analysis.
An override applies to the current commit only. A new push needs a new override. Those bodies carry the marker
`<!-- reviewsensei:review:v1 repo=<id> pr=<n> head=<sha> result=<sha256> -->`.
The default evidence policy is `legacy` single-pass mode. `confirmed` publishes
only snapshot-bound confirmed candidates; unverified comments never become
findings. The formatted summary and inline bodies must fit their configured
`ReviewLimits`. Each formatted inline comment keeps its own ceiling, including
its instruction and markers; a comment over that ceiling is published in the
review body instead of failing the review. The complete framed review body must
also fit the GitHub transport ceiling of 65,536 bytes before any POST is
attempted. Placement is fixed before the finding index is written. Required
framing, the finding index, and every blocking or human-assessment explanation
that stays in the body are retained. Only optional, non-blocking, non-human
body prose may be omitted for size, lowest severity first. The body then counts
those omitted explanations. If the body or summary still cannot fit, or the
finding index cannot be represented, publication is refused. An eligibility
marker that cannot be encoded keeps its own error.
The marker, App slug, exact head commit, and repository identity form the
idempotency boundary; stale, fork, duplicate, ambiguous, or invalid writes
fail closed.

The media sentence requires an authenticated current result, owned file-review
request and qualified publisher composition. Missing context or an invalid
assessment is an evaluation failure and exits nonzero; a completed evaluation
that withholds approval remains distinct. Hosted composition reconstructs the
canonical retained transaction/result after broker authorization and supplies
fresh snapshot, source, thread and qualification facts. A v1 request/receipt
still admits at most 32 changes; versioned groups bind ordered v1 parts to one
complete inventory under the unchanged 32 KiB document cap. No source carries
across heads or results. The whole command keeps one 64-call budget, with four
calls reserved for finalization, and its original 60-second deadline. Explicit
retries reconcile owned publications and repeat current authority checks. Source
qualification and actual deployment remain separate evidence. See
[ADR 0103](adr/archive/0103-bounded-hosted-media-confirmation.md) and
[ADR 0077](adr/archive/0077-explicit-human-file-review.md).

The publication boundary resolves an omitted convergence policy to the
`merge-focused` default and binds the same policy digest as preparation; a
prepared result bound to a different policy is rejected rather than silently
republished. One deliberate exception exists, and it is internal to this
package's own tests and to historical-fixture replay: an explicitly supplied
`ReviewConvergencePolicy(mode="legacy")` is honored only when the caller also
passes `allow_retired_legacy_policy=True`; without that opt-in the publication
fails closed with `GitHubPublicationError`, so passing the retired policy
object alone can never re-enable `legacy` (ADR 0055). The flag is not part of
any supported hosting contract and no hosted path may pass it: the CLI,
generated configuration, and the hosted workflow all resolve `legacy` to the
actionable migration error before preparation or writes, and
`tests/test_github_publication.py` asserts the identifier appears nowhere
outside `review_sensei/hosting/github/publication.py`.

Learning proposal files remain content-addressed by their full canonical
SHA-256 digest at
`.github/review-sensei/learnings/sensei-<16-hex>.json`. The publisher now keeps
one ReviewSensei-owned draft per source PR: its preferred branch is
`review-sensei/learnings/pr-<number>`, with a deterministic `-g-<digest>`
generation only when a merged generation still owns the stable ref. Every
generated body ends with the exact v2 marker
`<!-- reviewsensei:learning:v2 repo=<id> pr=<number> batch=<sha256> head=<sha> -->`.
The body also carries one sanitized `Source title: ...` line, binding the
descriptive title envelope to the source metadata used for that generation.
When a source PR is renamed, an existing draft is refreshed only after a
bounded authoritative issue-timeline read proves the old-to-current rename
chain using strictly chronological `created_at` values after the candidate
draft's immutable `created_at` boundary. Historical events before that
boundary, matching mutable PR text, or recomputed hashes alone never
authorize a metadata overwrite.
The batch digest covers the sorted, de-duplicated files that are still pending
against the latest default head, so identical reruns are no-ops and changed
batches refresh the same open draft.

Before any write, the publisher rereads the repository, source PR, and default
branch ref; validates same-repository non-fork ownership; and proves candidate
PR metadata, immutable commit provenance, complete tree delta, and canonical
learning entries. Commit provenance binds repository id, source PR, latest
base SHA, source head, batch, and SHA-256 hashes of the exact title and body.
Refresh commits use non-force ref updates. Merged history starts a fresh
generation and omits files already byte-identical on the latest base. Closed-
unmerged, deleted-unproven, fork-owned, manually edited, ambiguous, malformed,
or pagination-incomplete artifacts fail closed without creating a duplicate or
overwriting maintainer content. A deleted branch from a provably canonical
merged artifact is treated as retired, so a fresh generation may be created.
PRs are always drafts and are never merged automatically.

Historical learning-PR discovery scans at most 1,000 entries. It starts with 20
pull requests per page and, only for the transport's typed response-too-large
error, retries the same item offset with page sizes 10, 5, and 1. This preserves
the GitHub HTTP client's 512 KiB per-response ceiling without skipping or
duplicating candidates. An oversized single-item response, an overfull page, or
incomplete pagination fails closed.

The canonical handle is `@reviewsensei`, matched without ASCII case sensitivity
(including `@ReviewSensei`). `@sensei` remains a supported alias: its command and
re-scan gates retain the historical lowercase requirement, and its conversational
matching remains case-insensitive. Commands require ASCII whitespace before the
handle (or start of body) and after it, retain first-mention parsing and the exact
command grammar, and remain subject to the 4096-byte hosted body and 512-byte
reason bounds. Conversation mentions require start/whitespace before the handle
and end/whitespace or `. , ! ?` after it; prefixes, suffixes and alternate spellings
such as `@review-sensei`, `@review sensei`, and `@reviewsensei-bot` do not qualify.
Caller `contains` filters are intentionally broad routing gates, followed by the
authoritative syntax and actor checks. See [caller rollout](mention-handle-rollout.md).

Conversation and re-scan mention boundaries preserve Python's Unicode whitespace
semantics (`\s`), including U+00A0, U+2003 and U+3000. Command separators remain
the explicit ASCII set space, tab, CR and LF. The stdlib trigger resolver and
embedded caller command prefilter may route Unicode-separated command-shaped
text, but the full command parser and broker reject it before any command write.
The canonical handle's `(?ai:...)` scope changes only letter matching, not these
boundaries: ASCII case variants qualify, Unicode lookalikes do not.

A standalone issue comment can request a full review with
`@reviewsensei review` or its alias `@reviewsensei rescan`, optionally followed
by `commit <7-40 hex SHA>`. The canonical handle is ASCII case-insensitive,
and the lowercase `@sensei` alias is accepted. Full-review commands also accept
the standalone `re-scan` and `re scan` spellings. The mention must start at
index 0, and tokens use ASCII spaces or tabs. Trailing ASCII spaces, tabs, CR
and LF count toward the 4,096 UTF-8 byte limit. Narratives, quoted or fenced
examples, trailing prose and malformed selectors remain discussion. A valid
selector must match the current head. The Worker’s read-only authorizer accepts
the full-review spellings above and enforces the 4,096-byte command limit.
The v6 trigger separately routes `review remaining` to the bounded continuation
workflow. It reports a size error for oversized comments that satisfy the
standalone analysis grammar within GitHub’s comment size ceiling. Comments with
Unicode padding or trailing prose remain discussion, as do oversized `review
pause` and `review status` commands. The Worker returns a denied read-only
authorization for over-limit comments. Hosted authorization retains independent
freshness, actor, permission, replay and budget checks.
See [the user actions](installation.md#discuss-verify-or-request-fresh-analysis).

Conversation replies require a standalone case-insensitive `@reviewsensei` mention
from a human OWNER, MEMBER, or COLLABORATOR. Reply bodies are bounded and
validated before marker append; source update time, exact head, root-thread
identity, PR state, and fork state are reread before publication. The inline
reply marker binds source comment, updated-time digest, PR, and head.
The provider may return an optional boolean `resolve` decision. Missing or
false keeps the thread open; true is honored only for an inline thread whose
root comment is authored by the ReviewSensei App. The publisher maps that root
comment to GitHub's GraphQL review-thread id, rechecks the exact head, and then
performs an idempotent `resolveReviewThread` mutation. Issue-only comments,
human-authored roots, stale heads, ambiguous mappings, and malformed or failed
GraphQL responses never resolve a thread. A successful resolution is reported
as `replied_and_resolved`; the reply marker still permits a later retry to
complete a resolution that followed an already-published reply.
Generated review and comment-event execution supports both provider modes.
Cloud operations use GitHub-hosted compute and send bounded review or
conversation context to Ollama Cloud; local operations use the labelled
self-hosted runner and configured local Ollama service. After authorization and
before provider execution, ReviewSensei adds an App-authored `eyes` reaction to
the source comment. It removes that reaction after reply publication or another
terminal outcome. Each subsequent standalone `@reviewsensei` mention is a new bounded,
idempotent conversation turn over the current thread and exact PR head. When a
reply returns `resolve: true` for a blocking root and the resolution mutation
succeeds, the same provider job invokes the deterministic exact-head approval
finalizer. It does not call the provider again.

Setup-v5 resolves every policy from `.reviewsensei.yml`; the packaged defaults
are `github.reviews: auto-approve`, `github.automatic_reviews: true`, and
`github.writes: false` (see the defaults table in `docs/installation.md`).
`github.operation_entry` defaults to `enabled`. The measured P1 profile does
not fit 60 ordinary dispatches (#267). `disabled` keeps the previous review
paths. Caps stay 60 ordinary dispatches, 64 total, and 60 seconds.
Actions publication reads accepted operation receipts with the existing
read-only metadata token (`GITHUB_TOKEN` or `GH_TOKEN`); both publication steps
expose `github.token` without adding permissions. GitHub mutations remain
broker-authorized. The receipt scan uses the existing bounds of ten pages of
100 comments, 512 KiB per response, and one 60-second read deadline. A short
final page must establish completion. API errors, invalid or oversized pages,
timeouts, and a full final page at the limit refuse publication with
`operation record inventory is incomplete or unavailable`; an unread tail
cannot authorize the legacy no-record path. Only a complete scan can establish
an absent record or compare the result with an accepted operation digest.
Automatic approval can be disabled with `github.reviews: blocking` (publish and
enforce, never approve) or `github.reviews: advisory` (no ReviewSensei merge
gate). When automatic review and GitHub writes are
enabled, ReviewSensei publishes one exact-head review and one stable
`ReviewSensei` check run that is the head-bound enforcement authority for that
head (ADR 0057). A completed `auto-approve` or `blocking` review publishes
`failure` on the check when required fixes remain, `action_required` when
required human decisions remain without required fixes, and `success` when no
required fixes or required decisions remain; `auto-approve` submits
`REQUEST_CHANGES` when required fixes remain and `COMMENT` otherwise, while
`blocking` stays `COMMENT`. `advisory` publishes `neutral`, stays `COMMENT`, and never
fails the check. `action_required` also covers a partial, incomplete, or
unpublished review in `auto-approve` and `blocking`, and `cancelled` is a run
that ended without a conclusion.
A new review first writes `in_progress`, so an earlier conclusion on the same
head cannot stand for a review that has not finished. A
repository administrator must mark the check required for it to gate merges
in `blocking` mode;
`review-sensei doctor` reports the expected check identity and producing App,
and `Checks: write` is a scoped broker capability. A missing permission leaves
the check unpublished and reports `check_capability_unavailable`, but does not prevent
approval for an otherwise eligible review. Repositories that require the check
must grant the permission and broker capability for that merge gate to apply.

The shared finalizer emits `APPROVE` only for an eligible exact head with a
complete, qualified review and no unresolved ReviewSensei root classified
blocking, deciding from the persisted eligibility document rather than a
caller-supplied boolean. Non-blocking ReviewSensei follow-ups and human threads
may remain open; blocking or unclassified ReviewSensei roots and `@reviewsensei`
replies remain ordinary comments. Partial, incomplete, or summary-only
artifacts never approve. Draft, closed, stale, fork, or App-authored pull
requests are never approved; GitHub does not run required checks on App-authored
pull requests, so those withhold approval with `app_authored` instead of
claiming enforcement. A malformed, unauthorized, incomplete, or over-limit
thread response fails closed before the write, and the withheld decision
carries a bounded diagnostic. The approval marker deduplicates each exact-head
approval while repeated comments and approvals remain no-ops. The finalizer
runs after review publication and after an AI resolution of a blocking root,
and it never calls a merge endpoint or enables auto-merge. Manual thread
resolution alone does not trigger a workflow run. The generated caller may
contain only the name-only secret mapping
`OLLAMA_API_KEY: ${{ secrets.OLLAMA_API_KEY }}`; no secret value is generated or
handled by the App setup boundary.

The approval decision is deterministic: explicit blocking findings or
unclassified canonical `critical`/`high` severity block approval; malformed or
unknown ReviewSensei roots fail closed. Inline comments and review summaries
render that same effective merge-impact classification. The policy exposes stable
blocker reasons for diagnostics while the GraphQL query requests only bounded
`isResolved` fields.


### Human-reply reassessment eligibility

The hidden App-authored eligibility document may add `human_review` to its
strict version-1 shape: `base_sha`, complete bounded `findings` (fingerprint,
path, body) and `resolved` fingerprints. Its human-adjudication flag must equal
whether any inventoried concern remains pending. Old documents are readable
but cannot clear human findings without this inventory. The document is not a
provider-controlled public result; only the App publisher records it. Literal
evidence validation and authenticated source/base/head checks precede every
update. See [ADR 0061](adr/archive/0061-human-reply-reassessment.md).


## OpenRouter response observations and usage (#119–#121)

`ProviderResponse.model` keeps the effective requested OpenRouter model.
Optional `observed_model` and `observed_upstream` retain independent reported
identifiers. `revision` uses only the response fingerprint, with
`revision_source="provider-system-fingerprint"`; neither a mutable model alias
nor requested routing policy supplies missing observations. These values are
provider claims, not immutable-build proof, operator attestations or approval.
Other adapters retain their existing model/revision behavior.

`ProviderTokenUsage` optionally reports `prompt_tokens`, `completion_tokens` and
`total_tokens`. Each counter is an integer from 0 through 2^63-1, excluding
booleans. Missing or malformed protocol counters remain unknown; constructors
reject invalid typed caller data. Only bounded ASCII observation identifiers and
these counters are retained. Nested usage, prices, reasoning and arbitrary
provider structures are discarded; no extra API request is made.

Live evaluation's optional v1 `metrics.provider_reported_usage` identifies its
source and attempted/reported call counts. A counter total is null if any attempt
lacks that counter or its aggregate exceeds the bound. `complete` requires all
three totals and at least one attempt. Partial sums are never emitted as complete
run totals. Failed, truncated and cancelled calls remain attempts. This telemetry
is separate from local work budgets and `token_proxy_4_bytes`.
Old reports without the optional object remain valid. Strict readers should load
the updated packaged v1 schema; additive v1 fields follow the existing policy.
An older closed reader rejects new live reports containing the object; this is
not a claim of compatibility with an unchanged strict reader. Update the reader
before consuming new reports. Retained qualification evidence bytes must not be
rewritten to remove telemetry: their digests bind the original artifact.
Fixture outputs are unchanged. No monetary fields or support claims are added.

OpenRouter routing policies accept one to four lowercase ASCII slug segments,
up to 64 characters per segment and 128 bytes total. The full prefix is serialized
and hashed without dropping suffixes. A family prefix can select multiple
eligible endpoints; syntax validation does not prove the endpoint exists or
qualifies. Privacy, TLS, no-fallback and credential boundaries are unchanged.

Canonical `advanced.routing.upstream_provider` accepts those same bounded
prefixes. For a model with a published upstream mapping, only that family or a
suffix within it is accepted; a different family fails before adapter construction.
Offline/hosted plans and actual CLI requests preserve the selected prefix. Typed
`ProviderSettings` is trusted explicit configuration, so the registry does not
consult retired routing environment variables. Named-profile routing restrictions
remain exact. The legacy evaluation command still resolves its environment policy
at the CLI boundary. Selecting a suffix does not inherit family qualification;
unknown endpoint capabilities remain unverified.

Live OpenRouter evaluation reports optionally expose
`run.openrouter_routing_policy_digest` and `run.openrouter_base_url`, derived
from the actual adapter's requested policy/endpoint. The qualification gate
requires both fields to equal its independent target for every live report;
absence, another upstream/suffix or another endpoint fails closed. Historical
v1 documents still validate structurally, but unbound live reports cannot newly
mint/load support. Retained evidence bytes must not be migrated by adding fields.
The case-status enum also admits the live producer's existing `skipped` status;
a skipped case is not converted to a passed deterministic check.

## Live evaluation conformance and quality (#122)

Optional v1 `evaluation_control` has a closed, bounded fixture-conformance
protocol, a distinct fixture provider/model/configuration identity, matching
engine/prompt/corpus identities, the complete fixture case inventory, and all
original corpus thresholds. Each live quality case optionally records
`execution_complete`. New live evaluations always supply these fields; old
documents without them still parse but cannot newly authorize supported
promotion. Strict readers require the updated schema. Never rewrite retained
historical report bytes to add conformance evidence.

The deterministic section comes from exact local fixture execution; actual live
findings supply quality metrics through the existing one-to-one oracle. Recall
counts every expected finding. Full fixture JSON identity is never a live-model
quality assertion. The overall verdict requires all original numerical
thresholds plus a nonempty complete live quality inventory with provider
attempts. Live usage excludes fixture work. The protocol participates in new
live configuration digests, leaving fixture output unchanged.

Report readers and promotion gates cross-check inventories, expected counts,
identity, metrics, rates and verdicts; a passing fixture control cannot rescue
failed live quality. These checks establish consistency of retained reports,
not cryptographic producer attestation. Three independent live invocations and
OpenRouter target/retained-byte bindings remain required. See proposed ADR 0082.

## Bounded default publication and result retention

`github.publication_inventory` is `legacy` by default and accepts only `legacy`
or `complete`. Updated v1 index readers accept at most 250 entries. The default
writer remains limited to 64 until trusted configuration explicitly selects
`complete`; both reusable-workflow lanes forward that policy. The complete writer
preserves full finding prose and identities or refuses before review/check writes.
Existing 65,536-byte review, individual-item, future-assessment and path limits
still apply. Compact 250-entry acceptance is not qualification of every rich
250-finding review. Complete-profile replay checks authenticated actual prose and
placement rather than treating an identity-only old review as complete.

An identity-bound GitHub session-ledger publication stores the final validated
canonical ReviewResult using existing owned PR result parts before advancing its
transaction to `publication_pending` or publishing a review/check. This retention
is mandatory even when `github.operation_entry: disabled`; that setting selects
operation routing and receipts rather than disabling the transaction checkpoint.
No raw diff, provider prompt or credential is stored, and `github.artifacts: none`
continues to disable diagnostics artifacts. Writes-disabled callers still perform
no GitHub writes. Legacy unbound paths do not acquire durable checkpoint authority
from this rule.
`github review --recover-retained` loads these bytes without inference and requires
the exact repository/PR/base/head, trusted configuration/evidence contexts and an
independent session ledger. The accepted-operation guard remains in force. Only
a validated durable transaction permits removing its mutable envelope when
comparing the exact precheckpoint operation-accepted content. Other differences
refuse. Transaction-bound publication identity includes its logical transaction
and content, excluding mutable phase/generation; unbound legacy identity is
unchanged. Existing older transaction-hash publications cannot be silently adopted.

Retention, acceptance reads, ledger reads and publication share one 60-second,
60 ordinary / 64 total dispatch budget per publication attempt. A failed or
interrupted initial retention write enters an unconfirmed publication phase;
fresh owners reconcile complete owned parts and cannot blindly recreate missing
parts. This is conservative serial recovery, not distributed atomic compare-and-swap
for comment-ledger concurrent writers. See [the rollout and recovery runbook](validation/default-publication-recovery.md).


## Default human inventory reference eligibility (schema 5)

The closed document contains `schema_version: "5"`, `head_sha`, `result_digest`,
ordinary `facts`, `human_inventory_reference` and `human_resolution`. The reference
has closed fields `schema_version: "1.0"`, `purpose: "default-human-inventory"`,
`event_key` and `payload_digest`. The event key is two lowercase 64-hex digests
separated by one tab; the payload digest is lowercase 64-hex. References never
supply trusted transaction or repository authority. Resolution contains the
immutable inventory digest and the complete sorted resolved-ID subset; pending
IDs and ordinary human-pending facts must agree. Unknown fields, unresolved
references and mismatched digests fail closed without falling back to an older
clean root. Legacy human documents keep their original 24 KiB bound.

The complete profile may select this format after initial and largest-future
framing preflight. Owned parts preserve the closed admitted human inventory,
canonical original index and bounded visible-prose receipt list. The store binds
purpose, repository identity, PR, base/head, configured numeric Bot, original
transaction/content/publication and policy/configuration/evidence digests.
Initial-write authorization is explicit and comes from live admission. A durable
purpose-specific intent precedes data writes. Fresh recovery reconciles a complete
owned set; missing, conflicting or uncertain incomplete storage remains held.
Fresh consumer operations share one budget and revalidate mutable authority and
the original complete visible explanation before applying decisions. Standard
approval gates, including legitimately `not-required` provider qualification,
remain unchanged. See [ADR 0094](adr/archive/0094-default-human-inventory-reference.md).

For schema 5, initial inference, decision persistence and final approval require
fresh complete visible-prose validation. Nonauthoritative pending-receipt pages
may use fresh transaction/head/owned-root/index metadata fences between those
full proofs. A metadata fence never permits a decision or approval. Pending
reports retain every full ID and path; repeated common guidance is stated once.
The original explanations remain in their verified body/inline placements.

The packaged `eligibility-v5.schema.json` validates this closed public structure.
The adapter validates schema 5 before calling its trusted inventory reader and
validates generated documents too. Structural validity does not authenticate a
reference, resolution subset, ledger, root, visible prose, or approval facts.
Those semantic and live-authority checks remain mandatory.

Reader cache scope includes effective credential identity and the original read
budget. The default finalizer follows each call's token; optional
`human_inventory_read_token` binds an existing operation's metadata credential
separately from mutation tokens. No credential or credential digest is serialized,
and changing credentials does not refill the original allowance.

Explicit rescan verifies schema 5 through the independent session ledger and
complete current root/prose proof before authorizing incomplete-review reanalysis.
It reuses a supplied ledger allowance across all command reads. If no operation
allowance exists yet, command entry creates one bounded read allowance and binds
only a command-local ledger copy; it does not install a deadline on the caller's
later inference/checkpoint lifecycle. This is not an approval grant. Default
finalization, conversation, maintainer decisions and explicit rescan use schema 5
readers. Maintainer legacy-inventory fallback applies only when the complete
finding index is absent; a default schema 5 publication retains that index.
The bare opt-in human-file-review adapter uses inline roots unless the trusted
host supplies an eligibility reader. Hosted media composition supplies the
existing independent schema 5 reader with current ledger, scope and root/prose
proof. Partitioned schema 4 roots remain unsupported.


## Inactive publication selection

`publication-selection.schema.json` describes optional trusted
`ReviewResult.publication_selection`. Its `inactive-publication-selection-v1`
record binds the source result and original admission criteria, selected result
projection, policy, exact occupancy, supplied finite N and ordered target actions.
Only selected actions retain identities and comment hashes; no unselected queue
or public deferred count is present. Source validation requires independent
original candidates and occupancy. These hashes alone authenticate no census,
disposition or native transition.

Selected action records use `create`, `reuse` or `reopen`. Existing targets bind
state and proof; uncertain targets must reconcile first. Reopening from released
state consumes a slot. Contingent reopening is only inert intent backed by an
existing reservation, and requires separate native transition proof before any
future implementation can execute it. Every current publisher refuses all
handoff-bearing results before effects, including create-only and empty plans.

The explicit `reviewsensei:review-content:publication-selection:v1` digest domain
includes the whole handoff and its selected result projection. Accepted-operation
cold replay preserves bytes without reselection. Old bytes and digest domains
remain unchanged when the field is absent. This is not an enabled strict cap or
complete lifecycle qualification; see proposed ADR 0119.
