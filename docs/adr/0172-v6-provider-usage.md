# ADR 0172 — Retain per-dispatch provider usage in the V6 PR ledger

- Status: Proposed
- Date: 2026-12-28
- Reviewers: ReviewSensei maintainers
- Related issue: [#927](https://github.com/malsabbagh/review-sensei/issues/927)
- PR: [#928](https://github.com/malsabbagh/review-sensei/pull/928)

## Context

A review can use multiple model routes, retries and deferred packets. The V6
ledger tracks the resource allowances for that work. Its aggregate snapshots
and per-candidate decisions cannot establish the number of paid requests or
recover provider token counts.

## Decision

Capture one observation per admitted provider dispatch with an ordinal
allocated under the existing dispatch lock. Attach it to the App-authored
batch attempt or output, deferred packet outcome, mention part or result that
records the work. A replay reads the existing observation. A rescan uses its
own operation identity. The dispatch state distinguishes a local preflight
refusal, an unobserved dispatch, a witnessed send with an unknown outcome, and
a received response. An unobserved dispatch leaves the physical inventory
incomplete. A received response can still carry usage when its send time is unknown.
A confirmed HTTP rejection records response receipt without inferring counters or cost.
An adapter can report bounded usage from a response whose review output is
later rejected. A cache hit uses an existing result and creates no observation.

The optional `reviewsensei:usage:v1` comment marker binds each part to the
digest of its canonical V6 source record and to the repository ID, PR number
and full head SHA. The source record supplies the operation and batch attempt,
deferred packet, or mention identity. The App-authored comment history must
show a complete plan before a matching dispatch, followed by its batch attempt
or output. Part indexes, row counts and digests support lossless partitioning
and exact duplicate readback. Oversized
annotations and annotations for whole-body-verified result roots use
ancillary App comments after normal delivery writes. A reporting-only intent
commits to the exact source and part. An authenticated readback can settle an
append after a lost response. An unsettled append leaves the inventory incomplete.
The reader accepts a part beside its canonical source or through an intent
that commits to the exact bytes of a standalone part's marker. Standalone evidence
must follow the source and then the intent in the App-authored comment history.
New standalone comments put a visible HTML summary after the marker on the same
line. Older writers count these comments toward the existing per-PR cap because
the body still starts with the marker prefix and contains no newline. A usage
part that fits only without the summary keeps its marker-only body. Updated
runners read both layouts. Older readers may report usage gaps for new comments.
Standalone reporting comments across all heads are limited to one existing
REST comment page per PR. Before attaching or appending usage, the writer
checks that the workflow read quota can cover the comment scan through every
adaptive page size. Inline admission includes the existing maximum mutation
allowance for the operation. The reader verifies cross-operation adoption
against the retained coverage available when the destination plan was posted.
The source, window, intent and outcome must appear in order. Any source
partitions must already exist when the destination plan is posted. For
same-operation packets, the source and its partitions must predate the window,
which precedes the intent and outcome. Plan partitions must also precede a
destination that adopts the plan.
The summary can retain verified portions of a missing manifest. Its complete
totals require the whole inventory. Canonical V6 records and resource
accounting still govern recovery, allowance and approval.

## Scope

The V6 `--outcome` output can include `provider_usage` with exact-head and
per-operation totals, plus groupings by stage, retry and requested and
observed route. The record carries allowlisted identities, counts, time and
currency amounts. See [provider cost reporting](../approval-recovery.md#provider-cost-reporting).

## Consequences

The output separates dispatch-inventory completeness, observed response
outcomes and completeness for each token count or cost. Missing usage,
legacy records, conflicting copies, and a crash before an outcome is retained
can leave an incomplete total. GitHub App authorship and the exact source
binding qualify retained observations. Provider-reported amounts are
account-level usage evidence, with their own currency subtotals. Opt-in
estimates use an offline explicit rate table.

## Alternatives considered

Summing batch snapshots would count prior attempts more than once. Summing
candidate receipts would multiply the cost of shared Decision packets. A
second ledger would create an additional source of review state. An Actions
artifact would lose usage when retention is disabled or the run is interrupted.

## Validation

Scripted HTTP fixtures exercise full and partial usage, zero, missing values,
rejected responses, cache hits and cancellation. Installed entry-point
fixtures exercise an interrupted multi-batch review, replay, duplicate
annotations, same-head rescan and a failed transport retry. The deferred
restart fixture checks that a shared Clef packet for two findings is counted
once. The pricing fixture checks cached input, inclusive output, effective
times and separate currencies with independently calculated totals.

## Rollout and rollback

The source and installed-wheel lanes qualify this change. The optional
annotation namespace lets an older runner read the canonical comments.
Historical observations remain on the PR and the reader reports gaps where
historical records lack measurements.

## Follow-up work

Live provider accounting, invoice reconciliation and native candidate parity
need separate qualification. Analysis during a read-only publication hold
has no App checkpoint for its provider usage.
