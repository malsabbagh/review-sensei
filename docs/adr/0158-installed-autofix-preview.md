# ADR 0158 — Recover one private preview through installed CLIs

Status: Proposed

Date: 2026-12-22

Decision owner: ReviewSensei and CodeSensei maintainers

Issue: [#819](https://github.com/malsabbagh/review-sensei/issues/819)

## Context

An interrupted command may already have used an implementation budget.
Rebuilding a request after an event, actor or profile change can select a
new Code operation. A digest supplied by the caller cannot prove ownership.

## Decision

The trusted GitHub adapter loads pinned wheels and scoped controls
outside the checkout. It admits the subject through current reads. Core
records the original request under an exclusive directory lock before
a frozen baseline check. Each effect has a separate authenticated
intent. A repeat reads the original native records. A missing receipt
after an intent requires reconciliation. Only a reproduced defect admits
implementation. After fresh verification and a hash-matched private
export, check current authority again before sealing and on inspection.

## Scope

The [local command](../autofix-preview.md) accepts one same-repository
finding. Its initial verifier understands a data-only JSON contract.
Only a trusted operator provisions the durable subject directory, isolated
installations and profile. Approval and publication require other decisions.

## Consequences

The operator must protect a single durable store on a cooperative POSIX
filesystem. This arrangement cannot defend against the operator replacing
the entire store or a compromised interpreter. Missing evidence halts
progress. A returned private copy is a new sensitive file.

## Alternatives considered

An SDK import would couple the review installation to the coding runtime.
A stateless retry could repeat an incurred charge. Uploading an ordinary
Actions artifact would disclose private work to a larger audience.

## Validation

Run the [installed qualification](../autofix-preview.md#reproduce-the-synthetic-check)
and the preview, private storage, installation, enrollment and CLI tests.
Exercise process restart, ambiguous effects, file loss, changed routes,
expired permission, changed exports, disagreement and a stale head.

## Rollout and rollback

Keep the integration off until a pair and a scoped route are enrolled.
Disable new starts by removing the grant or disabling trusted policy.
Retain the original state, keys and builds for reconciliation.

## Follow-up work

Qualify a separately approved real finding using its actual route.
Require a distinct authority and protected process before publication.
