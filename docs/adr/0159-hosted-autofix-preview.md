# ADR 0159 — Reserve the autofix namespace before v6 dispatch

Status: Proposed

Date: 2026-12-22

Decision owner: ReviewSensei and CodeSensei maintainers

Issue: [#820](https://github.com/malsabbagh/review-sensei/issues/820)

## Context

The existing v6 caller forwards top-level PR mentions. A malformed or
disabled command can otherwise enter ordinary conversation. The event
SHA points at the default branch. A repeated job can lose the previous
runner, its response and any unsaved state.

## Decision

Reserve the namespace before discussion, reassessment, review and reaction.
Validate a newly created human PR comment and the compatible caller. Keep
the standard handler unset. A separately selected trusted synthetic job
uses the planner's autofix router on one event with no review fallback.
Its handler rechecks the PR, original comment, authority and policy
using the common adapter and authenticates
the installed Code controller with the enrolled service. Preserve the
canonical source and signed phase records between jobs. Only an authorized
private reader can export an inspected patch.

## Scope

The operator-managed controller is limited to a synthetic, same-repository
fixture. Source-controlled settings, arguments and environment cannot
register a controller or select a live backend. Each later command needs
its own handler. The planner exposes only closed result fields.

## Consequences

Rolling out the guard must precede advertising the namespace. A recognized
caller alone cannot establish trust in runner code. Shared private storage,
protected keys and a retained Code ledger are mandatory for recovery.
Hosted credentials, forks, publication and native approval remain outside
this preview.

## Alternatives considered

A second listener could double-dispatch mentions. Reusing the runner
checkout would mix PR inputs and controller state. A downloadable patch
artifact would bypass access checks at inspection time.

## Validation

Run the [planner and controller checks](../autofix-hosted-ingress.md#offline-validation).
Include disabled, quoted, malformed, edited, mismatched and replayed events,
private inspection after restart, a dispute and revocation. Ordinary
review and discussion must keep their established behavior.

## Rollout and rollback

Keep standard v6 consumers disabled and reject unknown command variants.
Remove a handler and revoke its controller to stop new work. Preserve the
namespace guard, private source and receipts through reconciliation.

## Follow-up work

Require separate approval and a pinned deployment before live same-repository
qualification. Confirm replay from a second job and requester-only inspection
on the deployed pair.
