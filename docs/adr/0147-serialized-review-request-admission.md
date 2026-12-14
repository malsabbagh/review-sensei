# ADR 0147: Admit serialized review requests before provider dispatch

Status: Proposed
Date: 2026-12-11
Decision owner: ReviewSensei maintainers
Related work: Unified review request packing. No separate issue was assigned.
Extends: [ADR 0124](archive/0124-review-engine-decision-providers.md) and [ADR 0144](0144-github-governed-recovery.md).
Amended by: [ADR 0149](0149-remove-unqualified-48k-prompt-ceiling.md) (unqualified ceiling is the configured target, at least 262,144 bytes).

## Context

A review stage can produce a prompt within its text limit while the provider
receives a larger request. JSON string escaping, model options, Decision
questions and routing all use space. The same diff can fit initial analysis
and exceed the window once the model asks to evaluate a relationship with
additional evidence. The existing exact-wire primary and follow-up planner
already preserves path-scoped required history, independent evidence requests
and compact advisory display. This change extends its admission to the other
provider-facing paths and restores the original allowance across hosted batches.

## Decision

Resolve one input ceiling for unified discovery using the actual primary
stage bindings and the enabled Decision route. Intersect the application and
transport limits with qualified native context headroom when available. Native
headroom reserves output, framing and the configured safety margin. Conversion
to bytes requires the qualified estimator. The unqualified unified discovery
ceiling is 49,152 bytes. The Decision state, question and cumulative input
limits remain separate from the shared serialized-request ceiling.
Detached shadow replay resolves its own window from its separately authorized
bindings and budget. Its settings leave the live window and policy digest
identical to the corresponding legacy review.

The core packer measures the complete body using each adapter's existing
encoder. It binds immutable bytes to a route, evidence IDs and the input
window. The transport checks that binding immediately before opening the
request. Every retry or correction requires an admission and retains the
original call limit, deadline, charged input and output reservation. Decision
adapters and primary-model verification debit the Decision tracker once.

An ordinary discovery reference carries its assigned evidence. An explicit
whole-file request requires whole-file evidence. A targeted relationship
remains pending unless its full evidence fits one assessment. Model results
from isolated pieces cannot settle the relationship. Subdivision preserves the
bytes and old and new coordinates of owned work. Borrowed context adds no
coverage and cannot supply a publication anchor.

### Adding work to the planner

1. Declare one independently decidable unit. The primary inventory may supply
   reversible hunk fragments. A follow-up unit includes its reference, required
   paths and exact ranges together. A Decision unit retains every question for
   one candidate. A verifier keeps the complete claim and its evidence. The
   stage owns these boundaries and cannot derive extra authority by splitting.
2. Use `request_packing.plan_atomic_batches` with a side-effect-free admission
   callback. The callback renders the actual proposed group, including framing
   and any required correction space, and uses `pack_primary` or `pack_decision`
   for provider bytes. An unfit singleton stays pending without forcing its
   neighbors apart. Mark a static plan only when no dispatch occurs between
   groups. Live plans remeasure speculative work after each accepted yield.
3. Pass the accepted `PlannedRequest` into the matching dispatch helper.
   Reuse the same bytes for any intent and charge, not a second serialization
   for the ledger. A correction or transport retry is a fresh attempt under
   the same tracker. Recheck the shared window and remaining resources. Never
   reinterpret a journal on route, layout or request mismatch.

A narrower configured stage, fallback verifier or live Decision transport
constrains the entire run. A pre-existing tighter window cannot be widened by
continuation. An individually oversized relationship is not permission to
switch models or settings. Without an explicitly qualified route, hold it.
For example, two independent relationships may produce two final requests;
a single 78,342-byte relationship under a 49,152-byte limit must not produce
two votes or spend an extra attempt on incomplete evidence.

## Scope

The core owns packing, dispatch and response validation. Adapters own
transport encodings, endpoints, headers and transport limits. The GitHub host
owns authenticated evidence, batch authority, attempt accounting and
publication eligibility. Existing in-process provider integrations can still
use the legacy callback contract. That contract supplies no wire proof, so a
deferred request that requires such proof holds unless its adapter supplies
an exact encoder or a Decision serializer checked at its guarded boundary.

## Consequences

Reviewers can see different batch groupings when mandatory context, escaping
or routing consumes more of the same budget. Large relationships can stay
pending even when some of their evidence has been reviewed. New planning and
attempt digests bind the packing policy. Existing rendered prompt counts are
still readable. The GitHub host records the original absolute deadline
and running usage before and after each packed batch under
`v6-packed-batch-usage-v1`. A resumed operation verifies the ordered dispatch
and outcome pairs against the immutable plan. Subsequent batches start with
the existing input charges, observed output, unresolved reservations,
retry counts and subdivision use. Hunk checkpoints retain their remaining
chunks and expansion state. The deferred pass counts authenticated replay
charges across its batches before considering new requests. Carried-finding
verification and association share the remaining allowance. A durable
intent fences that pass until its result is recorded. An unconfirmed attempt
keeps the affected work pending.

### Versioned LLM-only call quota

New packed v6 hosted plans bind `primary_call_budget: true` into the immutable
plan and split-plan manifest. Accounting policy `v6-packed-primary-call-usage-v2`
retains total calls and the exact Decision API subset. Only the other calls
use `advanced.resources.max_provider_calls` (including LLM fallback,
reassessment and carried verification). Deriving the route from the wire
dispatcher rather than its vendor or workflow stage means a Clef call and an
LLM verification call to the same provider are charged differently.

Decision API calls still debit the same input/output window, elapsed time
and configured per-pass work. No fresh resource window is granted. Deferred
checkpoints bind the LLM debit alongside the total attempt charge, including
when an enforce-mode Decision intent contains an LLM verifier. Before resuming
or publishing, the coordinator checks each batch's Decision API delta against
its receipt, including receipts stored in parts. Enforce-mode replay counts
each distinct Decision request once across its candidates and checks the
remaining calls against verifier evidence. Missing or inconsistent route
charges hold. Old plans retain their original combined cap. An
older runtime that cannot read the new plan or accounting marker must hold
rather than resume it as a fresh review.

## Alternatives considered

Fixed-size estimates miss adapter-specific serialization and encoded
corrections. Raising limits changes the budget and still cannot guarantee
native model capacity. Independent judgments over fragments leave the joint
claim untested.

## Validation

Use installed core and GitHub entry points with synthetic Git inputs and
recording transports. Compare actual POST data with its admission. Check the
boundary byte, expired and reused admissions, reversibility of hunk splits,
targeted proof with incomplete relationships and cold recovery after
unconfirmed attempts. These tests do not establish the outcome of a live
hosted review.

## Rollout and rollback

Roll out through normal exact-head source CI and a separate authorized
activation. The plan readers accept records without the packing witness.
A legacy plan whose original partition or spend cannot be reconstructed
stays held. Reverting this extension returns fresh operations to the previous
primary/follow-up exact-wire path, without this shared Decision, verification
and durable accounting layer. Preserve persisted evidence and reconcile
in-flight operations from their original receipts.

## Follow-up

Qualify additional extension encoders for durable wire admission.
Check retained checkpoint generations and required exact-head CI before
authorizing rollout.
