# ADR 0150 · Optional reserve for hosted primary calls

Status: Proposed

Date: 2026-12-12

Decision owner: ReviewSensei maintainers

Related issue: User request during [PR #727](https://github.com/malsabbagh/review-sensei/pull/727)

Implementation in [PR #728](https://github.com/malsabbagh/review-sensei/pull/728).

Amends [ADR 0147](0147-serialized-review-request-admission.md) and the primary
correction limits in [ADR 0028](archive/0028-bounded-review-output-recovery.md),
[ADR 0043](archive/0043-structured-run-outcomes-budgets-and-publication-recovery.md)
and [ADR 0067](archive/0067-shared-review-work-mechanics.md).

## Context

A review can run out of primary calls with only a few hunks left. One
retry can take the final slot. A maintainer may want to fund that work in
advance while keeping a visible threshold and an absolute limit on cost.

## Decision

Accept `advanced.resources.provider_call_reserve` from trusted configuration.
The value is an integer from 0 through 32 and defaults to zero. The original
`max_provider_calls` remains the base allowance, at most 64. A new packed
v6 primary plan can use both allowances, up to 96 primary dispatches in all.
The Actions summary warns when the review draws on the reserve and shows
the amount used. Enabling a reserve does not reserve money or send requests.

Count each attempted primary dispatch, including a failed transport, a retry,
a structural correction, a targeted follow-up or an LLM verification. Continue
to track actual Decision API calls separately. Preserve each Decision pass's
call and time limits, the shared byte limits and the original deadline.

Charge the base allowance first. Persist nonzero reserve permission in the
v1 batch plan and its split manifest. An absent field means zero. Bind it
to the trusted configuration. Subtract confirmed charges before new work.
A restart cannot replenish either allowance. A separately authorized
remaining-work window receives its existing base allowance only. Unverified
accounting or missing evidence still prevents completion.

### Correcting primary responses

Allow up to three corrections after the original primary response, even
when a repairable error repeats. Use the same tracker for the shared
structural count and keep the two transport retries independent. Revalidate
the complete corrected response against the original assignment. Invalid
scope metadata requires a fully verifiable, unchanged selector set. A
finding outside the assigned paths can be corrected on the existing
evidence only. Reject any attempt to open another evidence wave.

This correction policy also applies without a reserve. Each admitted
correction consumes one primary call. Discovery recovery records now
accept up to three structural retries. Other work retains its existing
limits. Older readers can reject records with a third correction.

## Scope

Any repository using hosted v6 unified review with serialized requests and
separate primary accounting can opt in. Legacy plans, direct CLI reviews and
combined call accounting retain their original limits. The base quota still
governs the ordinary public resource budget. The reserve does not enlarge
individual request, chunk, retry, GitHub API or provider rate limits.

Unified execution keeps the failed attempt and its input charged when a
bound adapter reports an HTTP rejection before opening a response body.
It releases the corresponding unused output reservation, matching primary
dispatch. A timeout or lost response retains its full output reservation.

## Consequences

A maintainer can authorize up to 32 more billable primary calls per eligible
review. The warning exposes actual use without including evidence or provider
responses. A permanent provider failure, invalid output, exhausted retry
allowance, deadline or insufficient evidence can still leave a review on hold.

## Alternatives considered

Raising the base quota for everyone would change existing cost limits.
Automatically rescanning after failure could repeat completed work and
fund repeated failures. Neither approach bounds additional work separately.

## Validation

Exercise the config parser, signed plan representation, split reconstruction,
replay, mixed Decision and primary calls, transport failures and the first
refused call. Check zero-reserve compatibility and exact warning counts in
the hosted pilot using synthetic transports.

## Rollout and rollback

Upgrade all readers and writers before enabling the setting. Older readers
can reject the new field. Omit it or set it to zero for new reviews to
disable the reserve. Keep compatible runners available to settle existing
plans without rewriting their receipts.

## Follow-up work

Check real-world warning frequency and the share of reviews completed within
the reserve before considering a change to the default.
