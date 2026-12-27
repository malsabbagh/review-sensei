# ADR 0171 — Separate generation allowances from review work budgets

- Status: Proposed
- Date: 2026-12-27
- Reviewers: ReviewSensei maintainers.
- Related issue: [#42](https://github.com/malsabbagh/review-sensei/issues/42) (provider adapters and stage profiles, background).
- PR: [#911](https://github.com/malsabbagh/review-sensei/pull/911)

## Context

An operator could select a model and reasoning level but could not control
the adapter's implicit 2,048-token completion limit on a normal hosted route.
Verification and compact discovery also applied smaller fixed limits. A response
can exhaust its generation allowance before it contains a complete review.
Separately, an eight-call inner plan and equal shares across stages could
strand eligible work while the enclosing review still had capacity.

## Decision

Resolve the operational fields independently for each admitted generation
stage. Use the [routing precedence](../explicit-llm-routing.md#operational-allowances)
for each field. Report the source, requested value and effective bound.
An explicit integer selects a wire ceiling. On a supporting adapter,
leaving the allowance unset omits the field. An explicit `provider_default`
also clears an inherited integer. Verification and evidence follow-ups use
the same rule. Require an explicit positive integer when the adapter needs
a numeric limit. Immutable profiles keep their own limits. Require the
existing provider and model selection.

Keep context reservation, response bytes, stage calls and retries, aggregate
calls, deadline and delivery limits separate. Only a qualified provider contract
can turn token headroom into prompt admission. A stage cannot enlarge an
enclosing budget. Debit actual attempts and retain uncertain response liability.
Keep a future call available per later discovery stage when capacity permits.
Pack complete evidence groups using the rendered request and the response
envelope. A group that cannot fit remains pending with a reason.

Bind the selected route, allowance, work coverage and request to reuse.
Validate completion before accepting or caching normalized results. A valid
empty findings list is a completed review. Truncated, incomplete or missing
text cannot establish a clean review.

## Scope

This decision covers ordinary Review generation in the CLI and hosted v6
runner, shared work planning, and accounting for metered stages. Native
Decision keeps its own protocol and authority. Provider access, approval
rules, publishing, the signed channel and secrets remain outside this change.

## Consequences

Operators can choose an allowance above the old application ceiling. The
selected model and endpoint can still reject it. Omitting a wire field may
increase cost. Operators who want the previous ceiling can explicitly set
`max_output_tokens: 2048` before upgrading.
No retry can raise the requested allowance automatically. Reuse fails closed
when the bound request or its policy changes. Existing metered work must
retain its original counters and deadline.

## Alternatives considered

A fixed fallback hides a wire constraint from operators who select only a
model and effort. Even a larger number can cut off reasoning. A table of
model sizes would require the application to guess the capacity of gateways
and private deployments. Equal stage shares would still strand capacity.
Discarding evidence would make coverage unverifiable.

## Validation

Offline tests exercise field precedence, named routes, omitted and numeric
wire fields, qualified context fit, response reservations, no-retry policy,
checkpoint accounting, adaptive discovery, atomic reassessment and completed
empty output. Hosted CI qualifies the exact source and installed artifacts.
Fixture results do not establish live provider capacity.

## Rollout and rollback

Deploy matching workflow and runner versions through the normal release
process before setting new hosted variables. Preview with `config show
--explain`. To revert, restore the previous policy and remove new fields
before rolling back the reader. Preserve outstanding receipts and holds.
Never replay a paid call to migrate its recorded budget.

## Follow-up work

Qualify workload-specific settings with an explicitly authorized provider
run. Keep the ordinary generation contract aligned with future adapters.
