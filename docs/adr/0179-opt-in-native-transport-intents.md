# ADR 0179 · One-use native transport intents

- Status: Proposed
- Date: 2026-12-31
- Reviewers: ReviewSensei maintainers
- Issue: [#941](https://github.com/malsabbagh/review-sensei/issues/941)

## Context

An embedded operator may select an optional route compatibility checker.
ReviewSensei owns native capability, disclosure, dispatch and budget decisions.

## Decision

Compare a versioned, credential-free request against an already selected native
route. Bind an explicitly issued grant to the exact screened request and
route digests. An embedded native primary call uses the existing request
gateway, budget tracker and delivery observations. A private local sidecar
commits its claim before entering the adapter. It durably accounts for calls
and bytes even after process loss. Subject identity, grant state and budgets
remain local to the product.

## Scope

The host API accepts an optional checker during route resolution and an
explicit grant at primary dispatch. Supported transports use instrumented
native HTTP and CLI adapters. Hosted workflow, approval, retry and usage
publication contracts keep their existing entry points.

## Consequences

An uncertain attempt holds the original reservation. Later observations need
independent native verification before they can settle it. Replaying the same
usage receipt is neutral. Estimated prices and provider charges retain their
own provenance, and absent pricing remains unknown.

## Alternatives considered

Centralize credentials and transport in the compatibility checker. This would
give the checker unrelated privileges and obscure native effect recovery.
A process-local claim would lose the dispatch fence after a crash.

## Validation

Use offline API and native CLI fixtures. Compare standalone and opted-in
requests and outcomes. Exercise changed destinations and grants, unsupported
features, zero budgets, launch refusal, loss after sending and receipt replay.

## Rollout and rollback

Native hosts opt in per call. Omitting the adapted context for new invocations
disables the route. Retain admitted grants and their original local journals
for recovery, then purge them after the independent operator retention window.

## Follow-up work

[#942](https://github.com/malsabbagh/review-sensei/issues/942) binds private
evidence checkpoints to these intents and exercises installed qualification.

## Amendment · Private evidence checkpoint

For [#942](https://github.com/malsabbagh/review-sensei/issues/942), bind the
approved scope, policy, selected bytes, snapshot, repository revision vector,
review role and screened packet to a private native checkpoint. Retain only
canonical commitments, the irreversible claim marker and the terminal usage
receipt digest. Workspace v1 remains unchanged.

The inspector verifies the supplied original evidence and reads the native
journal without obtaining writer authority. Changed or damaged evidence holds
even after a terminal response. A crash after a claim retains the original
reservation and requires native reconciliation. A derived cache can be removed
once the original evidence has been retained.

Validate in fresh local wheel environments using a standalone review fixture,
synthetic route and ledger checks, and an explicitly installed optional snapshot
producer where available. Record provider and platform cells only when exercised.
