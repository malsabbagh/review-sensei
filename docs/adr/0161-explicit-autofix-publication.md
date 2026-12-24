# ADR 0161 — Explicit confirmation for one verified repair

Status: Proposed

Date: 2026-12-22

Decision owner: ReviewSensei and CodeSensei maintainers

Issue: [ReviewSensei #822](https://github.com/malsabbagh/review-sensei/issues/822) with [CodeSensei #124](https://github.com/malsabbagh/code-sensei/issues/124)

## Context

Inspecting a repair preview and changing a branch are different actions.
Events can arrive twice, a PR can move and the original actor can lose
permission before publication. A timeout can follow a successful write.

## Decision

The trusted Review owner obtains a fresh human confirmation, reopens the
retained preview and compares its full request to current admission. It signs
one bounded authorization and persists it before invoking the pinned
standalone Code publisher. Every confirmation for the same proposal names
the same publication operation. Only Code can perform the conditional update.
Review checks the entire response and authenticates the receipt against the
original authorization. It reports the current head separately.

Under the exclusive subject lock, the owner stages the proposal, authorization
and sealed claim together. A single directory rename makes that confirmation
visible to recovery. The owner checks fresh authority again before installing
it under `publication/` and retains a separate copy of the claim outside that
directory. An interrupted installation may resume only with those same bytes.
A read-only observation never installs a handoff or requests a new grant.

## Scope

The [operator contract](../autofix-publication.md) covers explicit local
push intent and a fresh issue comment. Exclude provider calls, wider App
permissions, one-step delegation and automatic approval, merge or resolution.

## Consequences

The two owners require compatible builds, private state and independent keys.
Losing the original authenticated inputs can prevent automatic recovery. A
refusal or uncertain effect may require operator reconciliation. The existing
manual preview remains usable when no publisher is configured.

## Alternatives considered

- Giving the review runner a branch token exposes write authority to unrelated
  review jobs.
- Authorizing a patch digest alone loses the target, actor and validation
  evidence.
- Retrying after a timeout risks duplicating a successful change.

## Validation

Run `tests/core/test_autofix_publish.py` against synthetic CLI acknowledgements.
Exercise a disposable receiver with a separately installed Code publisher.
Check exact ancestry and tree, distinct confirmations sharing one operation,
receipt substitution, withheld consent and read-only recovery after revocation.

## Rollout and rollback

Default to disabled. Require explicit enrollment and independent qualification
before a live canary. Disable new admissions and revoke pending grants to stop
publication. Retain history for reconciliation and use normal revert procedures
for an existing commit.

## Follow-up work

Track independent confirmation of fresh review and CI in
[#823](https://github.com/malsabbagh/review-sensei/issues/823). Any delegation
without a second human action requires a separate maintainer decision.
