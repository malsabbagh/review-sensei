# ADR 0162 — A separate authority for one-step PR repair

Status: Proposed

Date: 2026-12-22

Decision owner: ReviewSensei and CodeSensei maintainers

Issue: [ReviewSensei #824](https://github.com/malsabbagh/review-sensei/issues/824) after [#823](https://github.com/malsabbagh/review-sensei/issues/823)

## Context

A maintainer might permit one bounded correction without seeing the final
patch first. Reusing an ordinary apply event would misrepresent the consent
given and could allow a second update for the same proposal.

## Decision

Keep [delegation](../autofix-delegation.md) off by default. Require owner
opt-in, an accepted authorization design, prior explicit-apply qualification
and a dedicated role key. Seal the complete human instruction before
generation. Recheck the same source, current admission and independent
result before binding the proposal. Require Code to verify its own signed
policy and reconstruct the same instruction. Both modes use the same
proposal-based publication key. A delegated receipt identifies its source
without asserting a human inspected the patch.

## Scope

Only one current same-repository finding and a fresh authorized PR
conversation comment are eligible. Preserve all existing manual Code
workflows. Exclude new grants from bot replies, reviews, CI, pushes,
subsequent findings and provider output.

## Consequences

The two owners need distinct role material, matching eligibility pins and a
durable record of the original request. Revocation can leave an otherwise
valid preview unpublished. End users retain their earlier evidence and
must resolve any unknown effect before proceeding.

## Alternatives considered

- Treating a delegated action as a synthetic preview and confirmation would
  misstate the human decision.
- A separate queue and writer for one-step repairs could duplicate an
  explicit publication racing with the same operation.

## Validation

Run `tests/core/test_autofix_delegation.py` together with the explicit
adapter tests and the Code publisher's synthetic transport tests. Exercise
changed events, withdrawn approval, altered qualification, duplicate
delivery across modes and a lost acknowledgement. Verify that an
unqualified hosted installation cannot write.

## Rollout and rollback

Maintain a disabled default and require separate approval for a live
canary. Revoke eligibility at both owners to stop pending publication.
Preserve signed records, private role keys and the original writer ledger
for readback. Reverting a published commit is a separate human decision.

## Follow-up work

Record the maintainer decision and independently qualified explicit runtime.
A separately authorized canary must demonstrate one trigger, one correction,
one commit, fresh independent gates and no automatic follow-up.
