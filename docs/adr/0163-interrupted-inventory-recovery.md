# ADR 0163 — Reconcile a proven interruption before review planning

Status: Proposed

Date: 2026-12-23

Decision owner: ReviewSensei maintainers

The affected [issue #818](https://github.com/malsabbagh/review-sensei/issues/818)
and [PR #829](https://github.com/malsabbagh/review-sensei/pull/829) illustrate
the failure. The recovery change is a separate proposal.

## Context

A GitHub connection can close during the first blob read. The runner may
record an inventory hold, the owner and a completed action-required check
even though it never constructed a plan. The check has a real write receipt.
The operator cannot conclude that nothing was written from a zero model-call
count. A read-only summary made later is a separate operation with its own
cost. It conveys no publication authority.

## Decision

Require two independent confirmations before an ordinary review can proceed
on a different head.

1. The runner reads the authenticated PR ledger, review history and original
   check. Only the two pre-plan failures below are eligible.
   Confirm that the original owner and the cleared coordinator slot
   agree. Following a confirmed drain, read the slot again and require the
   same writer, generation and epoch. Submit only the original check intent
   and matching receipt through the existing reconciliation protocol.
2. The coordinator validates its own owner attestation and the original
   operation's effects. Require a matching response for that slot, generation
   and epoch. An independent lease for the new head and fresh event
   verification are still required. Under that lease, reconstruct and compare
   the evidence before preparing the review. Stop if the evidence changed.

Retain the original hold and every prior charge. For subsequent operations,
recognize an earlier transition only through the immediately following
owner's distinct head, accounted result and matching publication receipt.
An owner marker by itself proves no completed review.

## Scope

The first transition requires an authenticated `pull_request` review with a
different head and operation. Recognize either an interrupted blob read
(`v6_diff_inventory_incomplete` caused by `RemoteDisconnected`) or a rejected
review service constructor (`v6_service_setup_rejected` with the single
`review_service_configuration` witness). Service construction must explicitly
report zero calls. Charged or unknown work remains on hold. An older check
without an authenticated hold cannot establish which failure occurred.

Require a single unresolved hold
written before the original owner, followed by a single check intent and
receipt in the same generation. Verify the native check's App, identity,
head, content, receipt and `action_required` conclusion. Require zero known
calls and no plan, dispatch, result, competing review or other effect for the
interrupted operation.

Owners before the interruption must have complete inline histories. Every
dispatch needs a recorded outcome and every intent must have one matching
receipt. Carried finding work requires an explicit post-batch charge,
including when that charge is zero.

A later automatic review can publish a result large enough to require a
manifest and parts. On the next event, read that result with the existing
aggregate verifier. Use the later review's own authenticated plan to bind
the repository, PR, base, head, inventory, policy and configuration. Check
the part IDs, digests and order against the original comments. Require both
the published review and its check, each with an ordered intent and matching
receipt from the same writer. Account for calls on the original records
without adding a second copy of the reconstructed result.

This exception covers only the final result of a later automatic review.
Split plans, partitioned batch outputs, mixed inline and partitioned copies,
missing or ambiguous evidence and other holds stay blocked. The coordinator
remains the authority for writer identity, revocation and analysis claims.

## Consequences

No new permission, manual command, budget, ledger schema or fallback is
introduced. The old check and any previous findings remain. A new head can
still receive a blocking or partial review. A missing acknowledgment after
reconciliation, a refused lease or an already claimed successor can leave
a hold requiring separate investigation. Idle status alone cannot establish
an accepted handoff. A published partial review keeps its findings and
approval status regardless of how the result was stored.

## Alternatives considered

Blind retries can duplicate inference. Rewriting a marker discards history.
Inferring an approval from the check receipt confuses a recorded hold with
a completed review. Replaying an unbound read-only summary cannot establish
the new head's review.

## Validation

Exercise both failures through the CLI with simulated GitHub and coordinator
transports. Check
the four-generation history, original check identity, historical charges,
owner attestation refusal, drain and lease changes, incomplete evidence,
the previously claimed successor and a lost response. On refusal, assert
that no analysis or replacement publication occurs. Check the repeated
event and a separately settled later review. Force the later aggregate
through the partition writer. Exercise a missing part, a wrong binding,
an altered charge and missing write receipts. When a subsequent attempt
stops before persisting its owner marker, require independent coordinator
reconciliation before a new event can start work.

## Rollout and rollback

This is an offline proposal. A future rollout requires normal review,
signed distribution and qualification against the coordinator in a
separately authorized environment. If those gates fail, retain the
existing runner and all holds. A rollback must preserve the ledger,
writer state, call totals and completed effects.

## Follow-up work

Qualify actual coordinator attestation and charged history independently
before enabling recovery. Evaluate other network failures and partitioned
plans or batches separately. Keep manual resolution of an uncertain
coordinator acknowledgment outside this path.
