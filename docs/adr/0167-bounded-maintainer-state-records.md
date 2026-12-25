# ADR 0167: Bound v6 maintainer state records

Status: Proposed
Date: 2026-12-25
Decision owner and reviewers: ReviewSensei maintainers
Related issue: [#872](https://github.com/malsabbagh/review-sensei/issues/872)
Related PR: [#873](https://github.com/malsabbagh/review-sensei/pull/873)

## Context

The v6 App writes an immutable `maintainer-state:v1` PR comment for each
maintainer command. The writer currently repeats every prior disposition and
its full reason in the next record. Legitimate targeted commands eventually
cross the 65,536-byte marker limit. At that point the next command cannot be
recorded, so verification and exact-head approval cannot proceed. The reader
already folds all authenticated state records by disposition identity and
unions coverage, media and reassessment entries.

## Decision

Keep the existing `maintainer-state:v1` schema and App-authored immutable
comments. A new writer records only the dispositions, coverage/media tokens
and human reassessments added or changed by its command; it still records the
current pause value. The reader folds both older cumulative snapshots and new
incremental records in authenticated comment order. A later disposition for
the same fingerprint and head replaces the earlier one. No reason is shortened
or removed, and no missing record is inferred from a later incremental record.
The builder returns a durable record without a paired state snapshot. One
application function computes the cumulative in-memory view and is also used
by the cold reader. The persisted `paused` field remains the current pause
value on every record.

## Scope

This changes v6 maintainer-command persistence and its cold reader only. It
does not change the command grammar, finding policy, App permissions, writer
lease, budget, native approval rules or the global marker size limit.

## Consequences

Each normal targeted command has bounded record growth independent of earlier
commands. Reconstruction requires the relevant historical App comments; losing
an older record loses its decision and cannot count it as accepted. Existing
cumulative comments remain readable. Readers must support incremental records
before this writer is installed; the current v6 fold already has that behavior.

## Alternatives considered

Increasing the marker limit moves the failure and breaks old readers. Trimming
reasons loses the human audit. Rewriting or deleting old comments breaks
immutable evidence. A multipart state format could retain snapshots but would
require a new manifest, write protocol and reader rollout; this proposal uses
the existing additive reader.

## Validation

Exercise a synthetic 95-disposition legacy record near the marker ceiling,
write one additional decision, and reconstruct all decisions and tokens in a
cold read. Run maintainer-command and writer-reconciliation tests. Validate
installed candidate behavior before changing a hosted workflow.

## Rollout and rollback

Release the reader-compatible writer through the normal protected source and
release process. Do not retry an active held command until its original writer
and lease have been reconciled. A version rollback can still parse incremental
records because the existing reader folds each record. Keep all old comments
and run receipts; do not reset a held PR to make it appear clean.

## Follow-up work

Qualify large single-command reassessment and coverage payloads separately.
Track any cold-read performance cost from longer immutable comment histories.
