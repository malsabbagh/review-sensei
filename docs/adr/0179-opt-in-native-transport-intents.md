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

For adapted HTTP inside a privacy scope, ReviewSensei requires the host's
[joint authorization callback](../data-handling.md#optional-final-outbound-verification)
before claiming the intent. After approval it rechecks scope, request
integrity and the deadline before sending.

## Consequences

An uncertain attempt holds the original reservation. To settle a pending
attempt, provide an independently verified native receipt carrying the exact
`DispatchGrant.binding`. A recorded legacy receipt can replay byte-for-byte.
Estimated prices and provider charges retain their own provenance, and absent
pricing remains unknown.

The native sender holds a nonblocking lock on the original continuity witness
from before claim through settlement. Recovery takes the same lock before
verifying native evidence and returns `transport_sender_active` if a sender
still owns it. Complete local sender shutdown before reconciling, including
any writer from an older version. A `not_sent` observation must prove that the
original writer never sent and can no longer send. Read-only inspection can
observe a pending row while a sender owns the lock.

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

## Amendment · Private evidence checkpoint

For [#942](https://github.com/malsabbagh/review-sensei/issues/942), bind the
approved scope, policy, selected bytes, snapshot, repository revision vector,
review role and screened packet to a private native checkpoint. Retain only
canonical commitments, the irreversible claim marker and the terminal usage
receipt digest. Workspace v1 remains unchanged.

The [read-only inspector](../native-cli-review.md#inspect-a-checkpointed-transport-attempt)
requires the original evidence even after settlement. A usage receipt
alone cannot authorize content replay. Retain the original inputs before
clearing a derived cache. A crash after a claim holds the reservation for
native reconciliation.

Validate in fresh local wheel environments using a standalone review fixture,
synthetic route and ledger checks, and an explicitly installed optional snapshot
producer where available. Record provider and platform cells only when exercised.

## Amendment · Effective options and durable debits

The transport claim compares the approved mode and options with the concrete
adapter and final packed wire before creating a durable reservation. HTTP routes
verify their encoded JSON mode and output token allowance. Where applicable,
they also verify native reasoning effort or the single pinned OpenRouter
upstream and its existing routing restrictions. Native CLI routes reobserve
the executable binding's route identity and effective reasoning. In the optional
transport policy, JSON mode defaults to enabled. Declare a nondefault mode and
each effective token limit, reasoning effort, or OpenRouter upstream. An
unsupported adapter or option holds before the transport is entered.

An attempt commits its request identity, binding, state, receipt, and input
and output byte debits as one accounting record. A checkpoint terminal
commitment includes those debits. Verify accounting records before counting
them toward a new claim as well as before replay or settlement.

The journal commits its original task and call, input-byte and output-byte
ceilings at creation. The grant's journal identity incorporates this settings
commitment, the private journal nonce and the original file identity. The
journal validates the retained settings and their commitment before admitting
or recovering a grant.

A separate commitment records the complete inventory of request, attempt and
grant-binding identities, including claims without an evidence checkpoint.
Each debit commits to whether a checkpoint was required and to its identity.
Removing or replacing a settled attempt's checkpoint therefore blocks a later
claim, even when the new grant has a different request and binding.
The reservation, inventory update and any checkpoint claim marker commit in
one SQLite transaction. Settlement preserves the claimed identity. A missing
attempt or inventory blocks inspection, settlement and new admission.

At journal creation, ReviewSensei also creates an owner-only
`<journal>.continuity` file beside the database. It contains the original
journal identity and the latest claim inventory digest. Each claim syncs this
witness before committing the SQLite transaction and entering the adapter.
Inspection only reads the witness. A missing witness or a mismatch, including an
interruption between the two durable writes, holds the journal.

Admission is checked again after the witness sync, before the database
commit. If the grant expires or is revoked during that sync, no adapter
is invoked and SQLite rolls back. The durable witness can then be ahead
of the database. Treat this as a continuity hold even if the original
process reported a pre-send refusal. Preserve both files. Do not rewrite
the witness, reissue that grant, or retry through the held journal.

Keep the witness under host control and exclude it from database restores. A
database-only rollback then leaves a mismatch even when the database inode is
unchanged. If a host or volume restore may have rolled back both files, suspend
grant use and reconcile the original attempts against independent native evidence
before issuing fresh grants.

The sender lock belongs to the original witness inode. Never replace, rename,
or restore the witness while a sender or recovery operation might still be
running. Even a byte-identical copy has a separate lock. If replacement is
suspected, stop all senders and independently reconcile before using a new
journal. A successful lock on the replacement cannot establish that the
previous sender stopped.

Retain the original private journal on a hold. Journals with valid earlier
commitments and a witness can still settle and inspect existing attempts.
If they lack per-debit checkpoint identities, new claims and new bindings
stop with `transport_checkpoint_history_unverified`. Reconcile the existing
attempts before creating a fresh journal. For older sidecars missing the
commitments or witness, retain the original tooling for reconciliation.
Workspace v1 still uses the existing checkpoint format.
