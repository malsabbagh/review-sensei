# Qualifying a producer for independent CLI review

[Review #682](https://github.com/malsabbagh/review-sensei/issues/682) needs a
verified native finding set as well as exact coverage. The
[0.9.4 wheel](../../../validation/review-0.9.4.md) qualifies the native inventory,
not the independent review route. Keep independent CLI acceptance held for this wheel. Neither a
GitHub App approval nor a separate QA result can supply the missing local evidence.

## Verified boundary

Both the released single-pass and unified CLI routes produce a complete legacy
result for a covered text patch when the stage explicitly reports no comments.
They produce the **same original result bytes** when the stage omits the
collection. The coverage and provider-call count cannot distinguish the two.
The [CLI qualification test](../../../../tests/qualification/test_review_protocol.py)
uses a local fixture provider and verifies that both cases stay held.

A [stage](../../../../src/review_sensei/schemas/stage.schema.json) can
declare comments, a summary and learning proposals. Neither intake records a
complete sequence of native `CandidateFinding` observations. The unified route
validates its stage fields and may also hold pending context scope. The native
`prepare_publishable_review` API can verify a typed candidate against a reviewed
snapshot, but an empty invocation proves no candidate was checked. Its
publication result doesn't retain the analysis coverage.

Getting this proof from today's result would require guessing an upstream
collection or copying coverage onto a different assessment. Neither is a
valid conversion. The released result, outcome and policy label stay as
originally observed.

## Proposed producer prerequisite

Add a separate, opt-in typed output to the Review-owned analysis path, not a
converter in Manager or Code. [ADR 0039](../../../adr/0039-verify-candidate-findings-before-publication.md)
left typed stage output out of scope; this is a proposal for that missing
boundary, not a supported provider or a new wire version.

1. **Admit the run.** A trusted runner binds one invocation to its own
   authorization and pins the Review build, effective policy, route, immutable
   head and merge base, original diff and inventory, bounded source snapshot,
   approved stages/lenses, exact work plan and existing limits before dispatch.
   Snapshot bytes must come from the admitted immutable candidate, not an
   open working tree or a digest asserted by a stage. Do not add paths,
   tools, destinations or calls.
2. **Capture at intake.** Each required stage/work unit must finish with a
   validated, explicit typed collection. Retain its bounded original accepted
   records, identifiers and digest in deterministic order. Capture before
   deduplication, suppression and publication selection. A missing collection,
   type error, incomplete batch, unsettled retry or unresolved context is not
   an empty collection. Scope changes must stay within the admitted plan and
   have an independently checked correspondence; defer those routes in the
   first slice.
3. **Verify separately.** Reuse Review's deterministic verifier against the
   same snapshot and changed lines. Account for every typed candidate in its
   original unit, including duplicate, rejected, unresolved and omitted
   decisions. Preserve all required findings and decisions. Keep original
   result, outcome, coverage, typed input and derived verification bytes
   distinct. None replaces another or receives a different evidence label.
4. **Bind and replay.** Independently verify the union of covered original
   ordered hunks and the completed required stages before accepting a complete
   set. Persist the digests and usage in the trusted runner's journal for that
   invocation. An explicit empty set can qualify only if **every** required
   unit completed with a validated empty collection and coverage agrees.
   Completeness means every admitted unit produced a retained observation,
   not that a model found every defect. Import reads evidence, not source authority; it starts no review, writes
   no PR state, and cannot substitute for the separate App verdict.

The first qualification can restrict itself to one complete full-text work unit,
one approved stage and one fixed snapshot. Unsupported inputs, omitted units,
stale snapshots, unknown effects, incomplete verification, unsupported finding
anchors and missing artifacts hold. Expand to independent batches, incremental
work or resumed execution only with their own completeness and provenance
tests. No existing route is promoted by this proposal.

## Evidence before promotion

Test the actual opt-in CLI on a verified installed build first. Require explicit
empty, at least one verified typed finding, unsupported or absent collection,
incomplete coverage, stale candidate, swapped inputs or policy, and interrupted
replay with no duplicate submission. Use only synthetic examples in Git: native
evidence can carry provider-written text and excerpts and belongs in the
runner's private store. Retain the original observations on rollback and stop
admitting new captures rather than rerunning them. Code and Manager should not
accept a new producer pin until both independently validate those bytes. The
joint live experiment is separate and still requires its own authorization.
